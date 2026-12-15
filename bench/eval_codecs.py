#!/usr/bin/env python3
"""Compare gzip, xz and pzip on a set of pcaps (stdlib only).

Every codec runs single-threaded at its strongest standard preset
(gzip -9, xz -9, pzip -l 9), so throughput numbers are comparable.
pzip output is verified byte-for-byte against the original.

Inputs are pcap files and/or zip archives of pcaps (members are extracted
to --extract-dir once and reused). Results go to a CSV with one row per
capture; plot with bench/plot_eval.py.

    bench/eval_codecs.py --pzip target/release/pzip -o bench/eval/first-2015.csv \\
        bench/data/FIRST-2015_Hands-on_Network_Forensics_PCAP.zip
"""

import argparse
import csv
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed

FIELDS = [
    "name", "bytes", "packets", "flows",
    "gz_bytes", "gz_comp_s", "gz_decomp_s",
    "xz_bytes", "xz_comp_s", "xz_decomp_s",
    "pz_bytes", "pz_comp_s", "pz_decomp_s",
    "pz_headers", "pz_payloads", "pz_meta", "pz_index", "pz_flow_ids", "pz_dedup",
]


def timed(cmd, stdin_path, stdout_path):
    with open(stdin_path, "rb") as i, open(stdout_path, "wb") as o:
        t = time.perf_counter()
        subprocess.run(cmd, stdin=i, stdout=o, stderr=subprocess.DEVNULL, check=True)
        return time.perf_counter() - t


def run_one(pzip, pzip_args, reuse, path, name, workdir):
    tmp = tempfile.mkdtemp(dir=workdir)
    try:
        row = {"name": name, "bytes": os.path.getsize(path)}
        out, back = os.path.join(tmp, "c"), os.path.join(tmp, "d")
        if reuse:
            row.update({k: v for k, v in reuse.items() if k.startswith(("gz_", "xz_"))})
        for codec, comp, decomp in [] if reuse else [
            ("gz", ["gzip", "-9", "-c"], ["gzip", "-dc"]),
            ("xz", ["xz", "-9", "-T1", "-c"], ["xz", "-dc", "-T1"]),
        ]:
            row[f"{codec}_comp_s"] = round(timed(comp, path, out), 3)
            row[f"{codec}_bytes"] = os.path.getsize(out)
            row[f"{codec}_decomp_s"] = round(timed(decomp, out, back), 3)

        t = time.perf_counter()
        level = [] if "-l" in pzip_args else ["-l", "9"]
        subprocess.run([pzip, "compress", "-k", "-j", "1", *level, *pzip_args, path, "-o", out],
                       stderr=subprocess.DEVNULL, check=True)
        row["pz_comp_s"] = round(time.perf_counter() - t, 3)
        row["pz_bytes"] = os.path.getsize(out)
        t = time.perf_counter()
        subprocess.run([pzip, "decompress", "-j", "1", out, "-o", back],
                       stderr=subprocess.DEVNULL, check=True)
        row["pz_decomp_s"] = round(time.perf_counter() - t, 3)
        if subprocess.run(["cmp", "-s", path, back]).returncode != 0:
            raise RuntimeError(f"{name}: pzip round trip differs")

        info = subprocess.run([pzip, "info", out], capture_output=True, text=True, check=True).stdout
        m = re.search(r"(\d+) packets, (\d+) flows", info)
        row["packets"], row["flows"] = int(m.group(1)), int(m.group(2))
        sec = {k: int(c) for k, c in re.findall(r"^([a-z ]+?)\s{2,}(\d+)\s+\d+", info, re.M)}
        row["pz_headers"] = sec.get("headers", 0) + sec.get("hdr lens", 0)
        row["pz_payloads"] = sec.get("payloads", 0)
        row["pz_meta"] = sum(sec.get(k, 0) for k in ("block meta", "timestamps", "caplens", "origlens"))
        row["pz_index"] = sec.get("flow index", 0) + sec.get("directory", 0)
        row["pz_flow_ids"] = sec.get("flow ids", 0)
        row["pz_dedup"] = sum(sec.get(k, 0) for k in ("dedup store", "dedup refs", "chunk table"))
        return row
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def gather(inputs, extract_dir):
    """Yield (name, path) for every pcap, extracting zip members as needed."""
    for inp in inputs:
        if zipfile.is_zipfile(inp):
            with zipfile.ZipFile(inp) as z:
                for m in z.infolist():
                    if m.is_dir() or m.file_size == 0:
                        continue
                    name = m.filename.replace("/", "_")
                    dest = os.path.join(extract_dir, name)
                    if not os.path.exists(dest) or os.path.getsize(dest) != m.file_size:
                        print(f"extracting {m.filename}", file=sys.stderr)
                        with z.open(m) as src, open(dest + ".tmp", "wb") as dst:
                            shutil.copyfileobj(src, dst, 1 << 20)
                        os.replace(dest + ".tmp", dest)
                    yield name, dest
        else:
            yield os.path.basename(inp), inp


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--pzip", default="target/release/pzip")
    ap.add_argument("-o", "--out", required=True, help="CSV output path")
    ap.add_argument("-P", "--parallel", type=int, default=3, help="files processed concurrently")
    ap.add_argument("--extract-dir", default="bench/corpus/extracted")
    ap.add_argument("--pzip-args", default="", help="extra pzip compress flags; use the = form, e.g. --pzip-args=--no-dedup")
    ap.add_argument("--reuse", help="take gzip/xz results from this CSV and only run pzip")
    a = ap.parse_args()
    os.makedirs(a.extract_dir, exist_ok=True)
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)

    done = {}
    if os.path.exists(a.out):  # resume
        with open(a.out) as f:
            done = {r["name"]: r for r in csv.DictReader(f)}
    files = [(n, p) for n, p in gather(a.inputs, a.extract_dir) if n not in done]
    reuse = {}
    if a.reuse:
        with open(a.reuse) as f:
            reuse = {r["name"]: r for r in csv.DictReader(f)}
    print(f"{len(done)} done, {len(files)} to go", file=sys.stderr)

    rows = list(done.values())
    with ThreadPoolExecutor(a.parallel) as ex:
        futs = {ex.submit(run_one, a.pzip, a.pzip_args.split(), reuse.get(n), p, n, a.extract_dir): n
                for n, p in files}
        for f in as_completed(futs):
            r = f.result()
            rows.append(r)
            print(f"{r['name']}: {r['bytes']} -> gz {r['gz_bytes']}  xz {r['xz_bytes']}  pz {r['pz_bytes']}",
                  file=sys.stderr)
            rows.sort(key=lambda r: r["name"])
            with open(a.out + ".tmp", "w", newline="") as fh:
                w = csv.DictWriter(fh, FIELDS)
                w.writeheader()
                w.writerows(rows)
            os.replace(a.out + ".tmp", a.out)


if __name__ == "__main__":
    main()
