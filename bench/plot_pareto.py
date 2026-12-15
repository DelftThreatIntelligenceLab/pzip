#!/usr/bin/env python3
"""Ratio vs. speed scatter with the Pareto frontier, from bench/eval_levels.py output.

    bench/plot_pareto.py bench/eval/levels.csv --group "Tap captures=hpktap" \\
        --group "FIRST outliers=2015" -o bench/eval/pareto

One panel per group. Colour: pzip vs. the plain tool; shape: the coder.
The frontier is the staircase through configurations that no other
configuration beats on both speed and ratio. Writes <out>-compress.svg,
<out>-decompress.svg and <out>.md.
"""

import argparse
import csv
import math
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from plot_eval import MB, ML, MR, MT, W, escape, fmt_num, nice_ticks, svg  # noqa: E402

CODER_SHAPE = {"deflate": "circle", "xz": "square", "zstd": "triangle"}
PLAIN_NAME = {"deflate": "gzip", "xz": "xz", "zstd": "zstd"}


def label(p):
    return f"{'pzip ' if p['tool'] == 'pzip' else ''}{PLAIN_NAME[p['coder']] if p['tool'] != 'pzip' else p['coder']} -{p['level']}"


def aggregate(rows):
    agg = defaultdict(lambda: {"bytes": 0, "size": 0, "comp_s": 0.0, "decomp_s": 0.0})
    for r in rows:
        a = agg[(r["tool"], r["coder"], int(r["level"]))]
        a["bytes"] += int(r["bytes"])
        a["size"] += int(r["size"])
        a["comp_s"] += float(r["comp_s"])
        a["decomp_s"] += float(r["decomp_s"])
    pts = []
    for (tool, coder, lvl), a in agg.items():
        pts.append({"tool": tool, "coder": coder, "level": lvl, "ratio": a["bytes"] / a["size"], "size": a["size"],
                    "comp": a["bytes"] / 1e6 / max(a["comp_s"], 1e-4),
                    "decomp": a["bytes"] / 1e6 / max(a["decomp_s"], 1e-4)})
    return pts


def frontier(pts, speed):
    """Points not dominated on (speed, ratio), ordered by speed descending."""
    best, out = -1.0, []
    for p in sorted(pts, key=lambda p: (-p[speed], -p["ratio"])):
        if p["ratio"] > best:
            out.append(p)
            best = p["ratio"]
    return out


def marker(shape, x, y, cls):
    if shape == "circle":
        return f'<circle class="{cls}" cx="{x:.1f}" cy="{y:.1f}" r="5"/>'
    if shape == "square":
        return f'<rect class="{cls}" x="{x - 4.5:.1f}" y="{y - 4.5:.1f}" width="9" height="9" rx="1.5"/>'
    return f'<path class="{cls}" d="M{x:.1f},{y - 6:.1f} L{x + 5.5:.1f},{y + 4:.1f} L{x - 5.5:.1f},{y + 4:.1f} Z"/>'


def panel(pts, speed, x0, x1, y0, y1, title):
    lo = min(p[speed] for p in pts)
    hi = max(p[speed] for p in pts)
    llo, lhi = math.floor(math.log10(lo)), math.ceil(math.log10(hi))
    xmap = lambda v: x0 + (x1 - x0) * (math.log10(v) - llo) / (lhi - llo)
    rlo = min(p["ratio"] for p in pts)
    rhi = max(p["ratio"] for p in pts)
    pad = (rhi - rlo) * 0.08 or 0.1
    yt = nice_ticks(rlo - pad, rhi + pad)
    step = yt[1] - yt[0] if len(yt) > 1 else 1
    while yt[0] > rlo - pad / 2:
        yt.insert(0, round(yt[0] - step, 10))
    while yt[-1] < rhi + pad / 2:
        yt.append(round(yt[-1] + step, 10))
    ymin, ymax = yt[0], yt[-1]
    ymap = lambda v: y1 - (y1 - y0) * (v - ymin) / (ymax - ymin)
    out = [f'<text class="ink" x="{x0}" y="{y0 - 10}" font-size="13" font-weight="600">{escape(title)}</text>']
    for t in yt:
        out.append(f'<line class="grid" x1="{x0}" x2="{x1}" y1="{ymap(t):.1f}" y2="{ymap(t):.1f}"/>'
                   f'<text class="muted" x="{x0 - 6}" y="{ymap(t) + 4:.1f}" font-size="11" text-anchor="end">'
                   f'{t:g}×</text>')
    for d in range(llo, lhi + 1):
        for m in ((1, 2, 5) if lhi - llo <= 3 else (1,)):
            v = m * 10 ** d
            if 10 ** llo <= v <= 10 ** lhi:
                out.append(f'<line class="grid" x1="{xmap(v):.1f}" x2="{xmap(v):.1f}" y1="{y0}" y2="{y1}"/>'
                           f'<text class="muted" x="{xmap(v):.1f}" y="{y1 + 15}" font-size="11" '
                           f'text-anchor="middle">{fmt_num(v)}</text>')
    front = frontier(pts, speed)
    # Staircase: from each frontier point, go left (slower) at its ratio, then up.
    steps = []
    for i, p in enumerate(front):
        steps.append((xmap(p[speed]), ymap(p["ratio"])))
        if i + 1 < len(front):
            steps.append((xmap(front[i + 1][speed]), ymap(p["ratio"])))
    out.append(f'<polyline class="front" points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in steps)}" fill="none" '
               f'stroke-width="2" stroke-dasharray="6 4"/>')
    on_front = {id(p) for p in front}
    for p in sorted(pts, key=lambda p: id(p) in on_front):  # frontier points drawn last
        cls = ("pz" if p["tool"] == "pzip" else "plain") + (" ring" if id(p) in on_front else " faded ring")
        x, y = xmap(p[speed]), ymap(p["ratio"])
        tip = (f"{label(p)}\nratio {p['ratio']:.3f}× · output {p['size'] / 1e6:.2f} MB\n"
               f"compress {p['comp']:.1f} MB/s · decompress {p['decomp']:.1f} MB/s"
               + ("\non the Pareto frontier" if id(p) in on_front else ""))
        out.append(f'<g class="m"><title>{escape(tip)}</title><circle class="hit" cx="{x:.1f}" cy="{y:.1f}" r="10"/>'
                   f'{marker(CODER_SHAPE[p["coder"]], x, y, cls)}</g>')
    # Direct labels for frontier points. Above and to the right of the
    # frontier nothing exists by definition, so labels go there; a label is
    # nudged up only if it would overlap one already placed.
    placed = []
    for p in sorted(front, key=lambda p: p["ratio"]):
        x, y = xmap(p[speed]), ymap(p["ratio"])
        text = label(p)
        w = 6.2 * len(text)
        right = x + 7 + w <= x1 + 40
        lx = x + 7 if right else x - 7 - w
        ly = y - 7
        while any(abs(ly - py) < 12 and lx < px + pw and px < lx + w for px, py, pw in placed):
            ly -= 12
        placed.append((lx, ly, w))
        out.append(f'<text class="ink2" x="{lx:.1f}" y="{ly:.1f}" font-size="10.5" font-weight="600">'
                   f'{escape(text)}</text>')
    return out, front


def chart(groups, speed):
    h = 470
    gap = 56
    pw = (W - ML - MR - gap) / len(groups)
    y0, y1 = MT + 40, h - MB - 6
    css = (".plain { fill: #898781; } .faded { opacity: 0.55; } .front { stroke: #52514e; } "
           "@media (prefers-color-scheme: dark) { .plain { fill: #9b9a94; } .front { stroke: #c3c2b7; } }")
    body = [f"<style>{css}</style>"]
    # Legend: colour = tool, shape = coder.
    lx, ly = ML, MT - 10
    for cls, text in (("pz", "pzip"), ("plain", "plain tool")):
        body.append(marker("circle", lx + 5, ly - 4, cls) +
                    f'<text class="ink2" x="{lx + 15}" y="{ly}" font-size="12">{text}</text>')
        lx += 30 + 7 * len(text)
    lx += 12
    for coder, shape in CODER_SHAPE.items():
        text = {"deflate": "deflate / gzip", "xz": "xz", "zstd": "zstd"}[coder]
        body.append(marker(shape, lx + 5, ly - 4, "muted-fill") +
                    f'<text class="ink2" x="{lx + 15}" y="{ly}" font-size="12">{text}</text>')
        lx += 30 + 7 * len(text)
    body.append(f'<line class="front" x1="{lx + 10}" x2="{lx + 34}" y1="{ly - 4}" y2="{ly - 4}" stroke-width="2" '
                f'stroke-dasharray="6 4"/><text class="ink2" x="{lx + 40}" y="{ly}" font-size="12">Pareto frontier</text>')
    body.append('<style>.muted-fill { fill: #898781; }</style>')
    fronts = {}
    for i, (name, pts) in enumerate(groups):
        x0 = ML + i * (pw + gap)
        out, fr = panel(pts, speed, x0, x0 + pw, y0, y1, name)
        body += out
        fronts[name] = fr
    what = "compression" if speed == "comp" else "decompression"
    body.append(f'<text class="ink2" x="{(ML + W - MR) / 2:.1f}" y="{h - 14}" font-size="12" text-anchor="middle">'
                f'{what} speed, MB/s of original data (log scale, single thread)</text>')
    body.append(f'<text class="muted" x="{ML - 6}" y="{y0 - 26}" font-size="11" text-anchor="end">ratio</text>')
    return svg(f"Ratio vs. {what} speed", "every codec at several levels · up and to the right is better · "
               "hover a point for numbers", "".join(body), h), fronts


def table(groups, fronts_c, fronts_d):
    out = ["# Ratio vs. speed: codecs and levels\n",
           "Generated by `bench/plot_pareto.py` from `levels.csv` (`bench/eval_levels.py`). Single-threaded; "
           "aggregate over each group's captures. ★ = on the Pareto frontier (compression / decompression).\n"]
    for name, pts in groups:
        fc = {id(p) for p in fronts_c[name]}
        fd = {id(p) for p in fronts_d[name]}
        out += [f"## {name}\n", "| configuration | ratio | output | compress MB/s | decompress MB/s | frontier |",
                "|---|---:|---:|---:|---:|:---:|"]
        for p in sorted(pts, key=lambda p: -p["ratio"]):
            star = ("★" if id(p) in fc else "·") + " / " + ("★" if id(p) in fd else "·")
            out.append(f"| {label(p)} | {p['ratio']:.3f}× | {p['size'] / 1e6:.2f} MB | {p['comp']:.1f} | "
                       f"{p['decomp']:.1f} | {star} |")
        out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("--group", action="append", required=True, help="NAME=PREFIX (one panel per group)")
    ap.add_argument("-o", "--out", required=True, help="output path without extension")
    a = ap.parse_args()
    with open(a.csv) as f:
        rows = list(csv.DictReader(f))
    groups = []
    for g in a.group:
        name, prefix = g.split("=", 1)
        groups.append((name, aggregate([r for r in rows if r["name"].startswith(prefix)])))
    svg_c, fronts_c = chart(groups, "comp")
    svg_d, fronts_d = chart(groups, "decomp")
    with open(a.out + "-compress.svg", "w") as f:
        f.write(svg_c)
    with open(a.out + "-decompress.svg", "w") as f:
        f.write(svg_d)
    stem = os.path.basename(a.out)
    with open(a.out + ".md", "w") as f:
        f.write(table(groups, fronts_c, fronts_d) + f"\n![compression]({stem}-compress.svg)\n\n"
                f"![decompression]({stem}-decompress.svg)\n")
    print(f"wrote {a.out}-compress.svg, {a.out}-decompress.svg and {a.out}.md")
