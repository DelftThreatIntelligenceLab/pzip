#!/usr/bin/env python3
"""Ratio vs. speed across codecs and levels (stdlib only). Plot with bench/plot_pareto.py.

Every configuration runs alone and single-threaded, so the numbers measure
algorithmic efficiency, not parallelism. Every round trip is verified.

    bench/eval_levels.py --pzip target/release/pzip -o bench/eval/levels.csv FILE...
"""

import argparse
import csv
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from eval_threads import run  # noqa: E402

FIELDS = ["name", "bytes", "tool", "coder", "level", "size", "comp_s", "decomp_s", "comp_rss_mb", "decomp_rss_mb"]

LEVELS = {"deflate": (1, 6, 9), "xz": (1, 6, 9), "zstd": (1, 3, 6, 9, 12, 15, 19)}


def configs(pzip, comp, back):
    """(tool, coder, level, compress cmd, decompress cmd, piped)."""
    out = []
    for lvl in LEVELS["deflate"]:
        out.append(("gzip", "deflate", lvl, ["pigz", f"-{lvl}", "-p", "1", "-c"], ["pigz", "-dc", "-p", "1"], True))
    for lvl in LEVELS["xz"]:
        out.append(("xz", "xz", lvl, ["xz", f"-{lvl}", "-T1", "-c"], ["xz", "-dc", "-T1"], True))
    for lvl in LEVELS["zstd"]:
        out.append(("zstd", "zstd", lvl, ["zstd", "-q", f"-{lvl}", "-T1", "-c"], ["zstd", "-q", "-dc"], True))
    for coder, levels in LEVELS.items():
        for lvl in levels:
            out.append(("pzip", coder, lvl,
                        [pzip, "compress", "-k", "-j", "1", "-c", coder, "-l", str(lvl), "{in}", "-o", comp],
                        [pzip, "decompress", "-j", "1", comp, "-o", back], False))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--pzip", default="target/release/pzip")
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    rows = []
    if os.path.exists(a.out):  # resume
        with open(a.out) as f:
            rows = list(csv.DictReader(f))
    done = {(r["name"], r["tool"], r["coder"], r["level"]) for r in rows}
    tmp = tempfile.mkdtemp(prefix="pzip-levels-")
    try:
        comp, back = os.path.join(tmp, "c"), os.path.join(tmp, "d")
        for path in a.inputs:
            name = os.path.basename(path)
            for tool, coder, lvl, ccmd, dcmd, piped in configs(a.pzip, comp, back):
                if (name, tool, coder, str(lvl)) in done:
                    continue
                if piped:
                    ct, crss = run(ccmd, stdin=path, stdout=comp)
                    dt, drss = run(dcmd, stdin=comp, stdout=back)
                else:
                    ct, crss = run([path if x == "{in}" else x for x in ccmd])
                    dt, drss = run(dcmd)
                if subprocess.run(["cmp", "-s", path, back]).returncode != 0:
                    raise RuntimeError(f"{name} {tool} {coder}-{lvl}: round trip differs")
                row = {"name": name, "bytes": os.path.getsize(path), "tool": tool, "coder": coder, "level": lvl,
                       "size": os.path.getsize(comp), "comp_s": round(ct, 3), "decomp_s": round(dt, 3),
                       "comp_rss_mb": round(crss), "decomp_rss_mb": round(drss)}
                rows.append(row)
                print(f"{name} {tool:5} {coder:7} -{lvl:<2}: {row['size']:>11} B  comp {ct:7.2f}s  decomp {dt:6.2f}s",
                      file=sys.stderr)
                with open(a.out + ".tmp", "w", newline="") as fh:
                    w = csv.DictWriter(fh, FIELDS)
                    w.writeheader()
                    w.writerows(rows)
                os.replace(a.out + ".tmp", a.out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
