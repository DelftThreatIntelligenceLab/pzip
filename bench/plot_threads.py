#!/usr/bin/env python3
"""Plot a CSV from bench/eval_threads.py: speedup vs. threads (SVG) + Markdown table.

    bench/plot_threads.py bench/eval/outliers-threads.csv --title "FIRST 2015 outliers"

Throughput is aggregated over all captures in the CSV (total bytes / total
time); speedup is relative to the same codec at 1 thread.
"""

import argparse
import csv
import math
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from plot_eval import ML, MR, MT, MB, W, escape, fmt_bytes, legend, nice_ticks, svg, y_axis  # noqa: E402

# key -> (label, css class, dashed, short label). A tool keeps its colour across
# settings; dashes mark the variant (xz with 16 MiB blocks, pzip with deflate).
KNOWN = {
    "xz": ("xz -9 -T N", "xz", False, "xz"),
    "xz-16M": ("xz -9 -T N --block-size=16MiB", "xz", True, "xz 16M"),
    "pzip": ("pzip -j N (xz)", "pz", False, "pzip xz"),
    "pzip-deflate6": ("pzip -j N -c deflate -l 6", "pz", True, "pzip defl-6"),
    "pzip-deflate9": ("pzip -j N -c deflate -l 9", "pz", True, "pzip defl-9"),
    "pzip-zstd3": ("pzip -j N -c zstd -l 3", "pz", True, "pzip zstd-3"),
    "pzip-zstd9": ("pzip -j N -c zstd -l 9", "pz", True, "pzip zstd-9"),
    "pzip-zstd19": ("pzip -j N -c zstd -l 19", "pz", True, "pzip zstd-19"),
    "zstd3": ("zstd -3 -T N", "zs", False, "zstd -3"),
    "zstd19": ("zstd -19 -T N", "zs", True, "zstd -19"),
    "pigz6": ("pigz -6 -p N", "gz", False, "pigz -6"),
    "pigz9": ("pigz -9 -p N", "gz", False, "pigz -9"),
}
SERIES = [(k, *KNOWN[k][:3]) for k in ("xz", "xz-16M", "pzip")]
SHORT = {k: v[3] for k, v in KNOWN.items()}
STROKE = {"xz": "#eb6834", "pz": "#1baf7a", "gz": "#2a78d6", "zs": "#eda100"}
STROKE_DARK = {"xz": "#d95926", "pz": "#199e70", "gz": "#3987e5", "zs": "#c98500"}


def aggregate(rows):
    agg = defaultdict(lambda: {"bytes": 0, "size": 0, "comp_s": 0.0, "decomp_s": 0.0, "comp_rss": 0, "decomp_rss": 0})
    for r in rows:
        a = agg[(r["codec"], int(r["threads"]))]
        a["bytes"] += int(r["bytes"])
        a["size"] += int(r["size"])
        a["comp_s"] += float(r["comp_s"])
        a["decomp_s"] += float(r["decomp_s"])
        a["comp_rss"] = max(a["comp_rss"], int(r["comp_rss_mb"]))
        a["decomp_rss"] = max(a["decomp_rss"], int(r["decomp_rss_mb"]))
    return agg


def line_legend(x, y):
    out = []
    for _, label, cls, dashed in SERIES:
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        out.append(f'<line class="ln-{cls}" x1="{x}" x2="{x + 22}" y1="{y - 4}" y2="{y - 4}" stroke-width="2"{dash}/>'
                   f'<text class="ink2" x="{x + 28}" y="{y}" font-size="12">{escape(label)}</text>')
        x += 40 + 7 * len(label)
    return "".join(out)


def chart(agg, threads, title, ncaptures, metric="speedup"):
    h = 420
    lab = 78  # room for end-of-line labels
    gap = 40 + lab
    fw = (W - ML - MR - lab - gap) / 2
    tmax = max(threads)
    if metric == "speedup":
        speedups = {(c, k): [agg[(c, 1)][f"{k}_s"] / agg[(c, n)][f"{k}_s"] for n in threads]
                    for c, *_ in SERIES for k in ("comp", "decomp") if (c, 1) in agg}
        ymax = max(max(max(v) for v in speedups.values()), tmax) * 1.05
        yt = nice_ticks(0, ymax)
        ymap = lambda v: h - MB - (h - MB - MT) * v / yt[-1]
        yfmt = lambda t: f"{t:g}×"
    else:  # absolute throughput, log scale
        speedups = {(c, k): [agg[(c, n)]["bytes"] / 1e6 / agg[(c, n)][f"{k}_s"] for n in threads]
                    for c, *_ in SERIES for k in ("comp", "decomp") if (c, 1) in agg}
        lo = min(min(v) for v in speedups.values())
        hi = max(max(v) for v in speedups.values())
        llo, lhi = math.floor(math.log10(lo)), math.ceil(math.log10(hi))
        yt = [m * 10 ** d for d in range(llo, lhi + 1) for m in (1, 2, 5) if 10 ** llo <= m * 10 ** d <= 10 ** lhi]
        ymap = lambda v: h - MB - (h - MB - MT) * (math.log10(v) - llo) / (lhi - llo)
        yfmt = lambda t: f"{t:g}"
    css_lines = "".join(
        f".ln-{cls} {{ stroke: {STROKE[cls]}; }} " for cls in STROKE
    ) + "@media (prefers-color-scheme: dark) { " + "".join(
        f".ln-{cls} {{ stroke: {STROKE_DARK[cls]}; }} " for cls in STROKE_DARK) + "}"
    body = [f"<style>{css_lines} .ideal {{ stroke: #898781; }}</style>",
            line_legend(ML, MT - 16)]
    for f, (k, label) in enumerate((("comp", "compression"), ("decomp", "decompression"))):
        x0 = ML + f * (fw + gap)
        xmap = lambda n, x0=x0: x0 + fw * (n - 1) / (tmax - 1)
        body.append(y_axis(yt, ymap, yfmt if f == 0 else (lambda t: ""), x0, x0 + fw))
        for n in threads:
            body.append(f'<text class="muted" x="{xmap(n):.1f}" y="{h - MB + 16}" font-size="11" '
                        f'text-anchor="middle">{n}</text>')
        body.append(f'<text class="ink2" x="{x0 + fw / 2:.1f}" y="{h - 18}" font-size="12" text-anchor="middle">'
                    f'{label}: threads</text>')
        if metric == "speedup":
            body.append(f'<line class="ideal" x1="{xmap(1):.1f}" y1="{ymap(1):.1f}" x2="{xmap(tmax):.1f}" '
                        f'y2="{ymap(tmax):.1f}" stroke-width="1" stroke-dasharray="2 4"/>'
                        f'<text class="muted" x="{xmap(tmax) - 4:.1f}" y="{ymap(tmax) - 6:.1f}" font-size="11" '
                        f'text-anchor="end">ideal</text>')
        ends = []
        for c, clabel, cls, dashed in SERIES:
            if (c, k) not in speedups:
                continue
            sp = speedups[(c, k)]
            pts = " ".join(f"{xmap(n):.1f},{ymap(s):.1f}" for n, s in zip(threads, sp))
            dash = ' stroke-dasharray="7 5"' if dashed else ""
            body.append(f'<polyline class="ln-{cls}" points="{pts}" fill="none" stroke-width="2"{dash}/>')
            for n, s in zip(threads, sp):
                a = agg[(c, n)]
                mbps = a["bytes"] / 1e6 / a[f"{k}_s"]
                tip = (f"{clabel}, {n} thread(s)\n{label}: {s:.2f}× speedup, {mbps:.1f} MB/s\n"
                       f"peak memory {a[f'{k}_rss']} MB · output {fmt_bytes(a['size'])}")
                body.append(f'<g class="m"><title>{escape(tip)}</title>'
                            f'<circle class="hit" cx="{xmap(n):.1f}" cy="{ymap(s):.1f}" r="10"/>'
                            f'<circle class="{cls} ring" cx="{xmap(n):.1f}" cy="{ymap(s):.1f}" r="4" stroke-width="2"/></g>')
            end = f"{sp[-1]:.1f}×" if metric == "speedup" else f"{sp[-1]:.0f}"
            ends.append((ymap(sp[-1]), f"{SHORT[c]} {end}"))
        prev = -1e9
        for y, txt in sorted(ends):
            y = max(y, prev + 13)
            prev = y
            body.append(f'<text class="ink2" x="{xmap(tmax) + 8:.1f}" y="{y + 4:.1f}" font-size="11">{txt}</text>')
    ylabel = "speedup" if metric == "speedup" else "MB/s"
    body.append(f'<text class="muted" x="{ML - 8}" y="{MT - 8}" font-size="11" text-anchor="end">{ylabel}</text>')
    sub = ("relative to the same codec at 1 thread" if metric == "speedup"
           else "MB/s of original data, log scale")
    dashed = [KNOWN[c][0] for c, *_ in SERIES if KNOWN[c][2]]
    return svg(f"{title}: multi-threading {'speedup' if metric == 'speedup' else 'throughput'}",
               f"{sub} · aggregate over {ncaptures} captures" + (" · dashed = variant" if dashed else ""),
               "".join(body), h)


def table(agg, threads, title, rows):
    """Markdown table; one section per --group if given."""
    names = sorted({r["name"] for r in rows})
    total = sum(int(r["bytes"]) for r in rows if r["codec"] == rows[0]["codec"] and r["threads"] == rows[0]["threads"])
    out = [f"# {title}: multi-threading\n",
           f"{len(names)} captures ({fmt_bytes(total)}): {', '.join(names)}. Generated by `bench/plot_threads.py`.\n",
           "| codec | threads | output | compress MB/s | speedup | decompress MB/s | speedup | peak RSS comp / decomp |",
           "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for c, label, _, _ in [(k, *KNOWN[k][:3]) for k in KNOWN]:
        if (c, 1) not in agg:
            continue
        for n in threads:
            a, b = agg[(c, n)], agg[(c, 1)]
            out.append(f"| {label} | {n} | {fmt_bytes(a['size'])} | {a['bytes'] / 1e6 / a['comp_s']:.1f} | "
                       f"{b['comp_s'] / a['comp_s']:.2f}× | {a['bytes'] / 1e6 / a['decomp_s']:.1f} | "
                       f"{b['decomp_s'] / a['decomp_s']:.2f}× | {a['comp_rss']} / {a['decomp_rss']} MB |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("--title", default="Threads")
    ap.add_argument("--series", default="xz,xz-16M,pzip", help="codecs to draw, in legend order")
    ap.add_argument("--metric", choices=("speedup", "throughput", "both"), default="speedup")
    ap.add_argument("--group", action="append", default=[],
                    help="NAME=PREFIX: extra table for captures whose name starts with PREFIX (repeatable)")
    ap.add_argument("--suffix", default="", help="added to output file names")
    a = ap.parse_args()
    SERIES[:] = [(k, *KNOWN[k][:3]) for k in a.series.split(",")]
    with open(a.csv) as f:
        rows = list(csv.DictReader(f))
    agg = aggregate(rows)
    threads = sorted({int(r["threads"]) for r in rows})
    stem = os.path.splitext(a.csv)[0] + a.suffix
    ncap = len({r["name"] for r in rows})
    md = table(agg, threads, a.title, rows)
    for g in a.group:
        name, prefix = g.split("=", 1)
        sub = [r for r in rows if r["name"].startswith(prefix)]
        md += "\n" + table(aggregate(sub), threads, f"{a.title}, {name}", sub).replace("# ", "## ", 1)
    for metric in (("speedup", "throughput") if a.metric == "both" else (a.metric,)):
        with open(f"{stem}-{metric}.svg", "w") as f:
            f.write(chart(agg, threads, a.title, ncap, metric))
        md += f"\n![{metric}]({os.path.basename(stem)}-{metric}.svg)\n"
        print(f"wrote {stem}-{metric}.svg")
    with open(stem + ".md", "w") as f:
        f.write(md)
    print(f"wrote {stem}.md")
