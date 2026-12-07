#!/usr/bin/env python3
"""Multi-threading speedup: pzip -j N vs. xz -T N (stdlib only).

Runs every configuration alone (no concurrent jobs), records wall time,
output size and peak memory (max RSS) for compression and decompression,
and verifies every round trip byte for byte. Plot with bench/plot_threads.py.

xz only parallelises by splitting its input into blocks. At -9 the default
block is 192 MiB, larger than typical capture files, so plain `xz -T N`
cannot use more than one thread. `xz-16M` adds --block-size=16MiB, the
granularity of pzip's default blocks.

    bench/eval_threads.py -t 1,2,4,6 -o bench/eval/threads.csv FILE...
"""

import argparse
import csv
import os
import shutil
import subprocess
import sys
import tempfile
import time

FIELDS = ["name", "bytes", "codec", "threads", "size", "comp_s", "decomp_s", "comp_rss_mb", "decomp_rss_mb"]


def run(cmd, stdin=None, stdout=None):
    """Run a command; return (seconds, peak RSS in MB) of that child alone."""
    fin = open(stdin, "rb") if stdin else subprocess.DEVNULL
    fout = open(stdout, "wb") if stdout else subprocess.DEVNULL
    try:
        t = time.perf_counter()
        p = subprocess.Popen(cmd, stdin=fin, stdout=fout, stderr=subprocess.DEVNULL)
        _, status, ru = os.wait4(p.pid, 0)
        dt = time.perf_counter() - t
        p.returncode = os.waitstatus_to_exitcode(status)
        if p.returncode != 0:
            raise RuntimeError(f"{cmd} failed with {p.returncode}")
        return dt, ru.ru_maxrss / 1024
    finally:
        for f in (fin, fout):
            if hasattr(f, "close"):
                f.close()


def configs(pzip, n, comp, back):
    return {
        "xz": (["xz", "-9", f"-T{n}", "-c"], ["xz", "-dc", f"-T{n}"], True),
        "xz-16M": (["xz", "-9", f"-T{n}", "--block-size=16MiB", "-c"], ["xz", "-dc", f"-T{n}"], True),
        "pzip": ([pzip, "compress", "-k", "-j", str(n), "-l", "9", "{in}", "-o", comp],
                 [pzip, "decompress", "-j", str(n), comp, "-o", back], False),
        **{f"pzip-deflate{lvl}": ([pzip, "compress", "-k", "-j", str(n), "-c", "deflate", "-l", lvl, "{in}", "-o", comp],
                                  [pzip, "decompress", "-j", str(n), comp, "-o", back], False) for lvl in ("6", "9")},
        **{f"pzip-zstd{lvl}": ([pzip, "compress", "-k", "-j", str(n), "-c", "zstd", "-l", lvl, "{in}", "-o", comp],
                               [pzip, "decompress", "-j", str(n), comp, "-o", back], False) for lvl in ("3", "9", "19")},
        # zstd CLI: -T N compresses in parallel jobs; decompression is single-threaded.
        **{f"zstd{lvl}": (["zstd", "-q", f"-{lvl}", f"-T{n}", "-c"], ["zstd", "-q", "-dc"], True) for lvl in ("3", "19")},
        # pigz: parallel gzip; at 1 thread equivalent to gzip. Decompression is single-threaded by design.
        **{f"pigz{lvl}": (["pigz", f"-{lvl}", "-p", str(n), "-c"], ["pigz", "-dc", "-p", str(n)], True)
           for lvl in ("6", "9")},
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--pzip", default="target/release/pzip")
    ap.add_argument("-t", "--threads", default="1,2,4,6")
    ap.add_argument("-c", "--codecs", default="xz,xz-16M,pzip")
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    threads = [int(x) for x in a.threads.split(",")]
    codecs = a.codecs.split(",")

    rows = []
    if os.path.exists(a.out):  # resume
        with open(a.out) as f:
            rows = list(csv.DictReader(f))
    done = {(r["name"], r["codec"], r["threads"]) for r in rows}
    tmp = tempfile.mkdtemp(prefix="pzip-threads-")
    try:
        for path in a.inputs:
            name = os.path.basename(path)
            for codec in codecs:
                for n in threads:
                    if (name, codec, str(n)) in done:
                        continue
                    comp, back = os.path.join(tmp, "c"), os.path.join(tmp, "d")
                    ccmd, dcmd, piped = configs(a.pzip, n, comp, back)[codec]
                    if piped:
                        ct, crss = run(ccmd, stdin=path, stdout=comp)
                        dt, drss = run(dcmd, stdin=comp, stdout=back)
                    else:
                        ct, crss = run([path if x == "{in}" else x for x in ccmd])
                        dt, drss = run(dcmd)
                    if subprocess.run(["cmp", "-s", path, back]).returncode != 0:
                        raise RuntimeError(f"{name} {codec} -T{n}: round trip differs")
                    row = {"name": name, "bytes": os.path.getsize(path), "codec": codec, "threads": n,
                           "size": os.path.getsize(comp), "comp_s": round(ct, 3), "decomp_s": round(dt, 3),
                           "comp_rss_mb": round(crss), "decomp_rss_mb": round(drss)}
                    rows.append(row)
                    print(f"{name} {codec:7} -T{n}: {row['size']:>11} B  comp {ct:7.2f}s ({crss:.0f} MB)  "
                          f"decomp {dt:6.2f}s ({drss:.0f} MB)", file=sys.stderr)
                    with open(a.out + ".tmp", "w", newline="") as fh:
                        w = csv.DictWriter(fh, FIELDS)
                        w.writeheader()
                        w.writerows(rows)
                    os.replace(a.out + ".tmp", a.out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
