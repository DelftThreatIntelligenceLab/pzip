#!/usr/bin/env python3
"""Ablation chart: size relative to xz as pzip techniques are added one at a time.

Reads `pzip bench` JSON reports, averages the per-capture size relative to xz
over all given captures, and writes a CSV plus an SVG next to it:

    bench/plot_ablation.py -o bench/eval/tap-ablation bench/results/run4/*hpktap*.json
"""

import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from plot_eval import MB, ML, MR, MT, W, escape, hbar_path, svg  # noqa: E402

STEPS = [
    ("xz", "xz -9 (baseline)"),
    ("sort", "+ sort by flow"),
    ("sort+columns", "+ columns (headers / payloads / metadata)"),
    ("sort+columns+delta", "+ TCP seq/ack, IP id deltas"),
    ("sort+columns+delta+csum", "+ checksum rank coding"),
    ("indexed@single", "+ flow index, local metadata (1 block)"),
    ("indexed@16M/no-dedup", "  … in 16M blocks, no dedup"),
    ("indexed@16M", "  … in 16M blocks + dedup (default)"),
    ("indexed@4M", "  … in 4M blocks + dedup"),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("reports", nargs="+")
    ap.add_argument("-o", "--out", required=True, help="output path without extension")
    ap.add_argument("--title", default="What each technique contributes")
    a = ap.parse_args()

    reports = [json.load(open(p)) for p in a.reports]
    rows = []
    for key, label in STEPS:
        rels = []
        for r in reports:
            v = {x["name"]: x for x in r["variants"]}
            rels.append(v[key]["size"] / v["xz"]["size"])
        rows.append({"variant": key, "label": label, "pct_of_xz": 100 * sum(rels) / len(rels),
                     **{os.path.basename(r["input"]): round(100 * x, 2) for r, x in zip(reports, rels)}})

    with open(a.out + ".csv", "w", newline="") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)

    h = 120 + 40 * len(rows)
    x0, x1 = ML + 250, W - MR - 70
    xmap = lambda v: x0 + (x1 - x0) * v / 100
    body, y = [], MT
    for t in (0, 25, 50, 75, 100):
        body.append(f'<line class="grid" x1="{xmap(t):.1f}" x2="{xmap(t):.1f}" y1="{MT - 6}" y2="{h - MB + 8}"/>'
                    f'<text class="muted" x="{xmap(t):.1f}" y="{h - MB + 24}" font-size="11" text-anchor="middle">'
                    f'{t}%</text>')
    for r in rows:
        cls = "xz" if r["variant"] == "xz" else "pz"
        per = ", ".join(f"{k}: {v:.1f}%" for k, v in r.items() if k not in ("variant", "label", "pct_of_xz"))
        body.append(f'<g class="m"><title>{escape(r["label"].strip())}: {r["pct_of_xz"]:.1f}% of xz\n{escape(per)}</title>'
                    f'<rect class="hit" x="{ML - 10}" y="{y - 4}" width="{W - ML - MR + 10}" height="36"/>'
                    f'<text class="ink2" x="{x0 - 10}" y="{y + 17}" font-size="12.5" text-anchor="end">'
                    f'{escape(r["label"])}</text>'
                    f'<path class="{cls}" d="{hbar_path(x0, xmap(r["pct_of_xz"]), y + 3, 24)}"/>'
                    f'<text class="ink" x="{xmap(r["pct_of_xz"]) + 8:.1f}" y="{y + 19}" font-size="12.5" '
                    f'style="font-variant-numeric: tabular-nums">{r["pct_of_xz"]:.1f}%</text></g>')
        y += 40
    body.append(f'<line class="axis" x1="{x0}" x2="{x0}" y1="{MT - 6}" y2="{y - 4}"/>')
    body.append(f'<text class="muted" x="{(x0 + x1) / 2:.1f}" y="{h - 12}" font-size="11.5" text-anchor="middle">'
                f'archive size as % of xz -9 (mean over {len(reports)} captures; lower is better)</text>')
    with open(a.out + ".svg", "w") as f:
        f.write(svg(a.title, f"pzip techniques added one at a time; every variant verified lossless", "".join(body), h))
    print(f"wrote {a.out}.csv and {a.out}.svg")


if __name__ == "__main__":
    main()
