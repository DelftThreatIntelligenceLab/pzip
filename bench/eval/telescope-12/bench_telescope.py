#!/usr/bin/env python3
"""gzip -9 / xz -9 / pzip (master vs low-memory-compress) on telescope traces.

All single-threaded. Per codec: size, compress/decompress wall time and peak
RSS (from /usr/bin/time -l, macOS). Every archive is round-trip verified, and
master's and the low-memory branch's archives are compared byte for byte.

    PZIP_MASTER=path/to/master/pzip PZIP_LOWMEM=path/to/lowmem/pzip \\
        bench/eval/telescope-12/bench_telescope.py testdata/12 bench/corpus/telescope-12 \\
        bench/eval/telescope-12/telescope-12.csv 3

Arguments: directory of .pcap.gz traces, directory to unpack them into, output
CSV, files processed concurrently. Resumes from an existing CSV.
"""
import csv, gzip, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor, as_completed

M, L = os.environ["PZIP_MASTER"], os.environ["PZIP_LOWMEM"]

# name -> (compress cmd, decompress cmd, mode); "pipe": stdin->stdout, "file": paths
VARIANTS = [
    ("gz", lambda i, o: ["gzip", "-9", "-c"], lambda i, o: ["gzip", "-dc"], "pipe"),
    ("xz", lambda i, o: ["xz", "-9", "-T1", "-c"], lambda i, o: ["xz", "-dc", "-T1"], "pipe"),
    ("pzm", lambda i, o: [M, "compress", "-k", "-j", "1", i, "-o", o], lambda i, o: [M, "decompress", "-j", "1", i, "-o", o], "file"),
    ("pzl", lambda i, o: [L, "compress", "-k", "-j", "1", i, "-o", o], lambda i, o: [L, "decompress", "-j", "1", i, "-o", o], "file"),
    ("pzmt", lambda i, o: [M, "compress", "-k", "-j", "1", "-p", "telescope", i, "-o", o], lambda i, o: [M, "decompress", "-j", "1", i, "-o", o], "file"),
    ("pzlt", lambda i, o: [L, "compress", "-k", "-j", "1", "-p", "telescope", i, "-o", o], lambda i, o: [L, "decompress", "-j", "1", i, "-o", o], "file"),
    ("pzltM", lambda i, o: [L, "compress", "-k", "-j", "1", "-p", "telescope", "-M", "512M", i, "-o", o], lambda i, o: [L, "decompress", "-j", "1", "-M", "512M", i, "-o", o], "file"),
    ("pzma", lambda i, o: [M, "compress", "-k", "-j", "1", "-p", "archive", i, "-o", o], lambda i, o: [M, "decompress", "-j", "1", i, "-o", o], "file"),
]
FIELDS = ["name", "bytes", "packets", "flows", "src_gz_bytes"]
for v, *_ in VARIANTS:
    FIELDS += [f"{v}_bytes", f"{v}_comp_s", f"{v}_comp_rss", f"{v}_decomp_s", f"{v}_decomp_rss"]
FIELDS += ["pz_identical", "pzt_identical"]


def run(cmd, stdin=None, stdout=None):
    fi = open(stdin, "rb") if stdin else subprocess.DEVNULL
    fo = open(stdout, "wb") if stdout else subprocess.DEVNULL
    t = time.perf_counter()
    p = subprocess.run(["/usr/bin/time", "-l", *cmd], stdin=fi, stdout=fo, stderr=subprocess.PIPE, text=True)
    dt = time.perf_counter() - t
    for f in (fi, fo):
        if f is not subprocess.DEVNULL:
            f.close()
    if p.returncode:
        raise RuntimeError(f"{cmd} failed: {p.stderr[-2000:]}")
    rss = int(re.search(r"(\d+)\s+maximum resident set size", p.stderr).group(1))  # bytes on macOS
    return round(dt, 3), rss


def one(src_gz, raw_dir, work):
    name = os.path.basename(src_gz)[:-3]
    raw = os.path.join(raw_dir, name)
    if not os.path.exists(raw):
        with gzip.open(src_gz) as a, open(raw + ".tmp", "wb") as b:
            shutil.copyfileobj(a, b, 1 << 22)
        os.replace(raw + ".tmp", raw)
    tmp = tempfile.mkdtemp(dir=work)
    try:
        row = {"name": name, "bytes": os.path.getsize(raw), "src_gz_bytes": os.path.getsize(src_gz)}
        back = os.path.join(tmp, "back")
        for v, comp, decomp, mode in VARIANTS:
            out = os.path.join(tmp, v)
            if mode == "pipe":
                row[f"{v}_comp_s"], row[f"{v}_comp_rss"] = run(comp(raw, out), raw, out)
                row[f"{v}_decomp_s"], row[f"{v}_decomp_rss"] = run(decomp(out, back), out, back)
            else:
                row[f"{v}_comp_s"], row[f"{v}_comp_rss"] = run(comp(raw, out))
                row[f"{v}_decomp_s"], row[f"{v}_decomp_rss"] = run(decomp(out, back))
            row[f"{v}_bytes"] = os.path.getsize(out)
            if subprocess.run(["cmp", "-s", raw, back]).returncode:
                raise RuntimeError(f"{name}: {v} round trip differs")
            os.remove(back)
        same = lambda a, b: int(subprocess.run(["cmp", "-s", os.path.join(tmp, a), os.path.join(tmp, b)]).returncode == 0)
        row["pz_identical"], row["pzt_identical"] = same("pzm", "pzl"), same("pzmt", "pzlt")
        info = subprocess.run([M, "info", os.path.join(tmp, "pzm")], capture_output=True, text=True, check=True).stdout
        m = re.search(r"(\d+) packets, (\d+) flows", info)
        row["packets"], row["flows"] = int(m.group(1)), int(m.group(2))
        for v in ("pzm", "pzmt", "pzma"):
            with open(os.path.join(work, f"{name}.{v}.info"), "w") as f:
                f.write(subprocess.run([M, "info", os.path.join(tmp, v)], capture_output=True, text=True, check=True).stdout)
        return row
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    src_dir, raw_dir, out_csv, par = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
    work = os.path.join(os.path.dirname(out_csv), "info")
    os.makedirs(raw_dir, exist_ok=True); os.makedirs(work, exist_ok=True)
    done = {}
    if os.path.exists(out_csv):
        with open(out_csv) as f:
            done = {r["name"]: r for r in csv.DictReader(f)}
    srcs = sorted(os.path.join(src_dir, f) for f in os.listdir(src_dir) if f.endswith(".pcap.gz"))
    todo = [s for s in srcs if os.path.basename(s)[:-3] not in done]
    print(f"{len(done)} done, {len(todo)} to go", flush=True)
    rows = list(done.values())
    with ThreadPoolExecutor(par) as ex:
        futs = {ex.submit(one, s, raw_dir, work): s for s in todo}
        for f in as_completed(futs):
            try:
                r = f.result()
            except Exception as e:
                print(f"FAIL {futs[f]}: {e}", flush=True); continue
            rows.append(r); rows.sort(key=lambda r: r["name"])
            print(f"{r['name']}: gz {r['gz_bytes']} xz {r['xz_bytes']} pzm {r['pzm_bytes']} pzmt {r['pzmt_bytes']} ident {r['pz_identical']}{r['pzt_identical']}", flush=True)
            with open(out_csv + ".tmp", "w", newline="") as fh:
                w = csv.DictWriter(fh, FIELDS); w.writeheader(); w.writerows(rows)
            os.replace(out_csv + ".tmp", out_csv)


if __name__ == "__main__":
    main()
