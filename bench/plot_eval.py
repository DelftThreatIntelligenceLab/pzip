#!/usr/bin/env python3
"""Plot a CSV written by bench/eval_codecs.py (stdlib only; writes SVG + Markdown).

    bench/plot_eval.py bench/eval/first-2015.csv --title "FIRST 2015 forensics captures"

Charts follow one palette: codecs gzip/xz/pzip are categorical slots 1-3
(blue, orange, aqua; validated all-pairs in light and dark), the pzip section
breakdown uses slots 5-8 (validated adjacent). SVGs carry their own dark-mode
stylesheet and native hover tooltips (<title>).
"""

import argparse
import csv
import math
import os
from html import escape

CSS = """
svg { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
.bg { fill: #fcfcfb; } .ink { fill: #0b0b0b; } .ink2 { fill: #52514e; } .muted { fill: #898781; }
.grid { stroke: #e1e0d9; stroke-width: 1; } .axis { stroke: #c3c2b7; stroke-width: 1; }
.ring { stroke: #fcfcfb; } .gap { stroke: #fcfcfb; }
.orig { fill: #898781; } .gz { fill: #2a78d6; } .xz { fill: #eb6834; } .pz { fill: #1baf7a; } .zs { fill: #eda100; }
.s-hdr { fill: #e87ba4; } .s-pay { fill: #008300; } .s-meta { fill: #6250d6; } .s-idx { fill: #e34948; }
.hit { fill: transparent; } g.m:hover .hit { fill: rgba(11,11,11,0.06); }
@media (prefers-color-scheme: dark) {
  .bg { fill: #1a1a19; } .ink { fill: #f0efec; } .ink2 { fill: #c3c2b7; }
  .grid { stroke: #2c2c2a; } .axis { stroke: #383835; } .ring, .gap { stroke: #1a1a19; }
  .gz { fill: #3987e5; } .xz { fill: #d95926; } .pz { fill: #199e70; } .zs { fill: #c98500; }
  .s-hdr { fill: #d55181; } .s-pay { fill: #008300; } .s-meta { fill: #9085e9; } .s-idx { fill: #e66767; }
  g.m:hover .hit { fill: rgba(255,255,255,0.08); }
}
"""

CODECS = [("gz", "gzip -9"), ("xz", "xz -9"), ("pz", "pzip")]
SECTIONS = [("pz_headers", "s-hdr", "headers"), ("pz_payloads", "s-pay", "payloads (incl. dedup store)"),
            ("pz_meta", "s-meta", "timestamps + lengths"), ("pz_idx_ids", "s-idx", "index + flow ids")]
W, H = 960, 380
ML, MR, MT, MB = 70, 24, 84, 56


def fmt_bytes(b):
    for unit, div in (("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if b >= div:
            return f"{b / div:.2f} {unit}" if b < 10 * div else f"{b / div:.1f} {unit}"
    return f"{b} B"


def fmt_num(v):
    return f"{v / 1000:g}k" if v >= 1000 else f"{v:g}"


def nice_ticks(lo, hi, n=5):
    span = hi - lo or 1
    step = 10 ** math.floor(math.log10(span / n))
    for m in (1, 2, 2.5, 5, 10):
        if span / (step * m) <= n:
            step *= m
            break
    start = math.floor(lo / step) * step
    ticks, t = [], start
    while t <= hi + step * 1e-9:
        if t >= lo - step * 1e-9:
            ticks.append(round(t, 10))
        t += step
    return ticks


def svg(title, subtitle, body, h=H):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" '
            f'role="img" aria-label="{escape(title)}">\n<style>{CSS}</style>\n'
            f'<rect class="bg" width="{W}" height="{h}" rx="8"/>\n'
            f'<text class="ink" x="{ML}" y="26" font-size="16" font-weight="600">{escape(title)}</text>\n'
            f'<text class="ink2" x="{ML}" y="46" font-size="12.5">{escape(subtitle)}</text>\n'
            f'{body}</svg>\n')


def legend(items, x, y):
    out = []
    for cls, label in items:
        out.append(f'<rect class="{cls}" x="{x}" y="{y - 9}" width="10" height="10" rx="2"/>'
                   f'<text class="ink2" x="{x + 15}" y="{y}" font-size="12">{escape(label)}</text>')
        x += 24 + 7 * len(label)
    return "".join(out)


def y_axis(ticks, ymap, fmt, x0=ML, x1=W - MR):
    out = []
    for t in ticks:
        y = ymap(t)
        out.append(f'<line class="grid" x1="{x0}" x2="{x1}" y1="{y:.1f}" y2="{y:.1f}"/>'
                   f'<text class="muted" x="{x0 - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end" '
                   f'style="font-variant-numeric: tabular-nums">{fmt(t)}</text>')
    return "".join(out)


def capture_labels(rows, xmap):
    """Label the first capture of each day, skipping labels that would collide."""
    out, last_x, last_day = [], -1e9, None
    for i, r in enumerate(rows):
        day = r["name"].split("_")[0]
        if day != last_day and xmap(i) - last_x >= 44:
            out.append(f'<text class="muted" x="{xmap(i):.1f}" y="{H - MB + 18}" font-size="11" '
                       f'text-anchor="middle">{escape(day[5:])}</text>')
            last_x = xmap(i)
        last_day = day
    out.append(f'<text class="muted" x="{(ML + W - MR) / 2}" y="{H - 14}" font-size="11.5" text-anchor="middle">'
               f'capture (chronological; labels mark the first capture of each day, MM-DD)</text>')
    return "".join(out)


def bar_path(x, w, y0, y1, r=4):
    """Bar from baseline y0 to data end y1 with only the data end rounded."""
    r = min(r, w / 2, abs(y1 - y0))
    if y1 < y0:  # upward
        return (f"M{x},{y0} V{y1 + r} Q{x},{y1} {x + r},{y1} H{x + w - r} "
                f"Q{x + w},{y1} {x + w},{y1 + r} V{y0} Z")
    return (f"M{x},{y0} V{y1 - r} Q{x},{y1} {x + r},{y1} H{x + w - r} "
            f"Q{x + w},{y1} {x + w},{y1 - r} V{y0} Z")


def hbar_path(x0, x1, y, h, r=4):
    """Horizontal bar from baseline x0 to data end x1, only the data end rounded."""
    r = min(r, h / 2, max(x1 - x0, 0))
    return (f"M{x0},{y} H{x1 - r} Q{x1},{y} {x1},{y + r} V{y + h - r} "
            f"Q{x1},{y + h} {x1 - r},{y + h} H{x0} Z")


def chart_totals(rows, title):
    tot = {"orig": sum(r["bytes"] for r in rows)}
    for c, _ in CODECS:
        tot[c] = sum(r[f"{c}_bytes"] for r in rows)
    items = [("orig", "original", tot["orig"])] + [(c, label, tot[c]) for c, label in CODECS]
    h = 300
    x0, x1 = ML + 60, W - MR - 150
    xmap = lambda v: x0 + (x1 - x0) * v / tot["orig"]
    body, y = [], MT + 16
    for cls, label, v in items:
        ratio = "" if cls == "orig" else f" · {tot['orig'] / v:.2f}× · {100 * v / tot['orig']:.1f}% of original"
        body.append(f'<g class="m"><title>{escape(label)}: {v:,} bytes{ratio}</title>'
                    f'<rect class="hit" x="{ML - 10}" y="{y - 4}" width="{W - ML - MR + 10}" height="40"/>'
                    f'<text class="ink2" x="{x0 - 10}" y="{y + 20}" font-size="12.5" text-anchor="end">{escape(label)}</text>'
                    f'<path class="{cls}" d="{hbar_path(x0, xmap(v), y + 2, 28)}"/>'
                    f'<text class="ink" x="{xmap(v) + 8}" y="{y + 20}" font-size="12.5" '
                    f'style="font-variant-numeric: tabular-nums">{fmt_bytes(v)}{ratio}</text></g>')
        y += 50
    body.append(f'<line class="axis" x1="{x0}" x2="{x0}" y1="{MT + 8}" y2="{y - 6}"/>')
    sub = f"Total over {len(rows)} captures ({fmt_bytes(tot['orig'])}); every codec single-threaded, strongest preset"
    return svg(title + ": total size", sub, "".join(body), h)


def chart_ratio(rows, title):
    n = len(rows)
    mr = 64  # room for direct labels
    ratios = {c: [r["bytes"] / r[f"{c}_bytes"] for r in rows] for c, _ in CODECS}
    hi = max(max(v) for v in ratios.values())
    ticks = nice_ticks(0, hi * 1.05)
    ymap = lambda v: H - MB - (H - MB - MT) * v / ticks[-1]
    band = (W - ML - mr) / n
    xmap = lambda i: ML + band * (i + 0.5)
    body = [y_axis(ticks, ymap, lambda t: f"{t:g}×", ML, W - mr),
            f'<line class="axis" x1="{ML}" x2="{W - mr}" y1="{ymap(0)}" y2="{ymap(0)}"/>']
    for i, r in enumerate(rows):
        tip = f"{r['name']} ({fmt_bytes(r['bytes'])}, {r['packets']:,} packets, {r['flows']:,} flows)\n" + "\n".join(
            f"{label}: {ratios[c][i]:.2f}× ({fmt_bytes(r[f'{c}_bytes'])})" for c, label in CODECS)
        dots = "".join(f'<circle class="{c} ring" cx="{xmap(i):.1f}" cy="{ymap(ratios[c][i]):.1f}" r="4" '
                       f'stroke-width="2"/>' for c, _ in CODECS)
        body.append(f'<g class="m"><title>{escape(tip)}</title><rect class="hit" x="{xmap(i) - band / 2:.1f}" '
                    f'y="{MT}" width="{band:.1f}" height="{H - MB - MT}"/>{dots}</g>')
    # Direct labels at the last capture (identity never by colour alone).
    last = n - 1
    ys = sorted(((ymap(ratios[c][last]), c, label) for c, label in CODECS))
    prev = -1e9
    for y, c, label in ys:
        y = max(y, prev + 14)
        prev = y
        body.append(f'<text class="ink2" x="{W - mr + 8}" y="{y + 4:.1f}" font-size="11.5" '
                    f'font-weight="600">{escape(label)}</text>')
    body.append(capture_labels(rows, xmap))
    body.append(legend([(c, label) for c, label in CODECS], ML, MT - 16))
    return svg(title + ": compression ratio per capture",
               "original size ÷ compressed size (higher is better); hover a column for the numbers",
               "".join(body))


def chart_vs_xz(rows, title):
    n = len(rows)
    rel = [100 * (r["pz_bytes"] / r["xz_bytes"] - 1) for r in rows]
    lo, hi = min(min(rel), 0), max(max(rel), 0)
    ticks = nice_ticks(lo, hi)
    step = ticks[1] - ticks[0] if len(ticks) > 1 else 1
    while ticks[-1] < hi:
        ticks.append(round(ticks[-1] + step, 10))
    while ticks[0] > lo:
        ticks.insert(0, round(ticks[0] - step, 10))
    lo, hi = ticks[0], ticks[-1]
    ymap = lambda v: MT + (H - MB - MT) * (hi - v) / (hi - lo)
    band = (W - ML - MR) / n
    xmap = lambda i: ML + band * (i + 0.5)
    bw = max(2.0, min(18.0, band - 2))
    body = [y_axis(ticks, ymap, lambda t: f"{t:+g}%" if t else "0%")]
    for i, r in enumerate(rows):
        tip = (f"{r['name']}\npzip {fmt_bytes(r['pz_bytes'])} vs xz {fmt_bytes(r['xz_bytes'])}: {rel[i]:+.1f}%")
        body.append(f'<g class="m"><title>{escape(tip)}</title><rect class="hit" x="{xmap(i) - band / 2:.1f}" '
                    f'y="{MT}" width="{band:.1f}" height="{H - MB - MT}"/>'
                    f'<path class="pz" d="{bar_path(xmap(i) - bw / 2, bw, ymap(0), ymap(rel[i]))}"/></g>')
    body.append(f'<line class="axis" x1="{ML}" x2="{W - MR}" y1="{ymap(0):.1f}" y2="{ymap(0):.1f}"/>')
    body.append(capture_labels(rows, xmap))
    tot = 100 * (sum(r["pz_bytes"] for r in rows) / sum(r["xz_bytes"] for r in rows) - 1)
    med = sorted(rel)[n // 2]
    return svg(title + ": pzip size relative to xz -9",
               f"below zero = pzip smaller · total {tot:+.1f}% · median capture {med:+.1f}% · hover a bar for sizes",
               "".join(body))


def chart_speed(rows, title):
    """Two facets sharing the ratio axis: compression and decompression throughput."""
    h = 400
    ratios = {c: [r["bytes"] / r[f"{c}_bytes"] for r in rows] for c, _ in CODECS}
    yt = nice_ticks(0, max(max(v) for v in ratios.values()) * 1.05)
    ymap = lambda v: h - MB - (h - MB - MT) * v / yt[-1]
    gap = 56
    fw = (W - ML - MR - gap) / 2
    body = [legend([(c, label) for c, label in CODECS], ML, MT - 16)]
    for f, (kind, label) in enumerate((("comp", "compression"), ("decomp", "decompression"))):
        x0 = ML + f * (fw + gap)
        speeds = {c: [r["bytes"] / 1e6 / max(r[f"{c}_{kind}_s"], 1e-6) for r in rows] for c, _ in CODECS}
        lo = min(min(v) for v in speeds.values())
        hi = max(max(v) for v in speeds.values())
        llo, lhi = math.floor(math.log10(lo)), math.ceil(math.log10(hi))
        xmap = lambda v, x0=x0, llo=llo, lhi=lhi: x0 + fw * (math.log10(v) - llo) / (lhi - llo)
        body.append(y_axis(yt, ymap, (lambda t: f"{t:g}×") if f == 0 else (lambda t: ""), x0, x0 + fw))
        mults = (1, 2, 5) if lhi - llo <= 3 else (1,)
        for d in range(llo, lhi + 1):
            for m in mults:
                v = m * 10 ** d
                if 10 ** llo <= v <= 10 ** lhi:
                    x = xmap(v)
                    body.append(f'<line class="grid" x1="{x:.1f}" x2="{x:.1f}" y1="{MT}" y2="{h - MB}"/>'
                                f'<text class="muted" x="{x:.1f}" y="{h - MB + 16}" font-size="11" '
                                f'text-anchor="middle">{fmt_num(v)}</text>')
        body.append(f'<text class="ink2" x="{x0 + fw / 2}" y="{h - 18}" font-size="12" text-anchor="middle">'
                    f'{label} throughput, MB/s of original data (log scale)</text>')
        for c, clabel in CODECS:
            for i, r in enumerate(rows):
                tip = f"{clabel} · {r['name']}\n{ratios[c][i]:.2f}× · {label} {speeds[c][i]:.1f} MB/s"
                body.append(f'<g class="m"><title>{escape(tip)}</title>'
                            f'<circle class="hit" cx="{xmap(speeds[c][i]):.1f}" cy="{ymap(ratios[c][i]):.1f}" r="8"/>'
                            f'<circle class="{c} ring" cx="{xmap(speeds[c][i]):.1f}" cy="{ymap(ratios[c][i]):.1f}" '
                            f'r="4" stroke-width="2"/></g>')
    body.append(f'<text class="muted" x="{ML - 8}" y="{MT - 8}" font-size="11" text-anchor="end">ratio</text>')
    return svg(title + ": speed vs. ratio", "each dot is one capture; up and to the right is better", "".join(body), h)


def chart_breakdown(rows, title):
    n = len(rows)
    band = (W - ML - MR) / n
    xmap = lambda i: ML + band * (i + 0.5)
    bw = max(2.0, min(18.0, band - 2))
    ymap = lambda v: H - MB - (H - MB - MT) * v
    body = [y_axis([0, 0.25, 0.5, 0.75, 1.0], ymap, lambda t: f"{t * 100:g}%")]
    for i, r in enumerate(rows):
        total = sum(r[k] for k, _, _ in SECTIONS) or 1
        acc, segs, tip = 0.0, [], [f"{r['name']} · pzip {fmt_bytes(r['pz_bytes'])}"]
        for j, (k, cls, label) in enumerate(SECTIONS):
            frac = r[k] / total
            y0, y1 = ymap(acc), ymap(acc + frac)
            if frac > 0:
                if j == len(SECTIONS) - 1 or all(r[kk] == 0 for kk, _, _ in SECTIONS[j + 1:]):
                    segs.append(f'<path class="{cls}" d="{bar_path(xmap(i) - bw / 2, bw, y0, y1)}"/>')
                else:
                    segs.append(f'<rect class="{cls} gap" x="{xmap(i) - bw / 2:.1f}" y="{y1:.1f}" width="{bw:.1f}" '
                                f'height="{max(y0 - y1, 0):.1f}" stroke-width="1"/>')
            tip.append(f"{label}: {fmt_bytes(r[k])} ({100 * frac:.1f}%)")
            acc += frac
        body.append(f'<g class="m"><title>{escape(chr(10).join(tip))}</title><rect class="hit" '
                    f'x="{xmap(i) - band / 2:.1f}" y="{MT}" width="{band:.1f}" height="{H - MB - MT}"/>{"".join(segs)}</g>')
    body.append(capture_labels(rows, xmap))
    body.append(legend([(cls, label) for _, cls, label in SECTIONS], ML, MT - 16))
    return svg(title + ": where pzip's bytes go", "share of each archive by stream (compressed bytes); hover a bar",
               "".join(body))


def chart_compare(rows, other, title, label, other_label, full_title=None):
    """Per-capture size change when switching from this run's pzip to `other`'s."""
    by = {r["name"]: r for r in other}
    rows = [r for r in rows if r["name"] in by]
    n = len(rows)
    rel = [100 * (by[r["name"]]["pz_bytes"] / r["pz_bytes"] - 1) for r in rows]
    ticks = nice_ticks(min(min(rel), 0), max(max(rel), 0))
    step = ticks[1] - ticks[0] if len(ticks) > 1 else 1
    while ticks[-1] < max(rel):
        ticks.append(round(ticks[-1] + step, 10))
    while ticks[0] > min(rel):
        ticks.insert(0, round(ticks[0] - step, 10))
    lo, hi = ticks[0], ticks[-1]
    ymap = lambda v: MT + (H - MB - MT) * (hi - v) / (hi - lo)
    band = (W - ML - MR) / n
    xmap = lambda i: ML + band * (i + 0.5)
    bw = max(2.0, min(18.0, band - 2))
    body = [y_axis(ticks, ymap, lambda t: f"{t:+g}%" if t else "0%")]
    for i, r in enumerate(rows):
        o = by[r["name"]]
        tip = (f"{r['name']}\n{label}: {fmt_bytes(r['pz_bytes'])} ({100 * (r['pz_bytes'] / r['xz_bytes'] - 1):+.1f}% vs xz)\n"
               f"{other_label}: {fmt_bytes(o['pz_bytes'])} ({100 * (o['pz_bytes'] / o['xz_bytes'] - 1):+.1f}% vs xz)\n"
               f"change: {rel[i]:+.1f}%")
        body.append(f'<g class="m"><title>{escape(tip)}</title><rect class="hit" x="{xmap(i) - band / 2:.1f}" '
                    f'y="{MT}" width="{band:.1f}" height="{H - MB - MT}"/>'
                    f'<path class="pz" d="{bar_path(xmap(i) - bw / 2, bw, ymap(0), ymap(rel[i]))}"/></g>')
    # Name the three biggest movers directly.
    for i in sorted(range(n), key=lambda i: rel[i])[:3]:
        if rel[i] < -1:
            body.append(f'<text class="ink2" x="{xmap(i) + bw / 2 + 4:.1f}" y="{ymap(rel[i]) + 4:.1f}" font-size="11">'
                        f'{rel[i]:+.1f}%</text>')
    body.append(f'<line class="axis" x1="{ML}" x2="{W - MR}" y1="{ymap(0):.1f}" y2="{ymap(0):.1f}"/>')
    body.append(capture_labels(rows, xmap))
    tot = 100 * (sum(by[r["name"]]["pz_bytes"] for r in rows) / sum(r["pz_bytes"] for r in rows) - 1)
    med = sorted(rel)[n // 2]
    return svg(full_title or f"{title}: {other_label} vs. {label}",
               f"pzip size change per capture (below zero = {other_label} smaller) · total {tot:+.1f}% · median {med:+.1f}%",
               "".join(body))


def summary_md(rows, title, svgs):
    tot = lambda k: sum(r[k] for r in rows)
    orig = tot("bytes")
    out = [f"# {title}\n", f"{len(rows)} captures, {fmt_bytes(orig)}, {tot('packets'):,} packets, "
           f"{tot('flows'):,} flows. Generated by `bench/plot_eval.py` from `{os.path.basename(args.csv)}`.\n",
           "| codec | total size | ratio | vs xz | comp MB/s | decomp MB/s |", "|---|---:|---:|---:|---:|---:|",
           f"| original | {fmt_bytes(orig)} | 1.00× | | | |"]
    for c, label in CODECS:
        b = tot(f"{c}_bytes")
        out.append(f"| {label} | {fmt_bytes(b)} | {orig / b:.2f}× | {100 * (b / tot('xz_bytes') - 1):+.1f}% | "
                   f"{orig / 1e6 / tot(f'{c}_comp_s'):.1f} | {orig / 1e6 / tot(f'{c}_decomp_s'):.1f} |")
    out.append("\nThroughput is aggregate: total original bytes ÷ total time. Every codec runs single-threaded.\n")
    out += [f"![{alt}]({fn})\n" for fn, alt in svgs]
    out += ["\n<details><summary>Per-capture table</summary>\n",
            "| capture | original | packets | flows | gzip | xz | pzip | pzip vs xz |",
            "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for r in rows:
        out.append(f"| {r['name']} | {r['bytes']:,} | {r['packets']:,} | {r['flows']:,} | {r['gz_bytes']:,} | "
                   f"{r['xz_bytes']:,} | {r['pz_bytes']:,} | {100 * (r['pz_bytes'] / r['xz_bytes'] - 1):+.1f}% |")
    out.append("\n</details>\n")
    return "\n".join(out)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("--title", default="Codec comparison")
    ap.add_argument("--out-dir", help="default: the CSV's directory")
    ap.add_argument("--compare", help="another eval CSV of the same captures; adds a pzip-vs-pzip chart")
    ap.add_argument("--labels", default="this run,other run", help="'label,other label' for --compare")
    ap.add_argument("--compare-title", help="title of the --compare chart")
    args = ap.parse_args()
    with open(args.csv) as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for k, v in list(r.items()):
            if k != "name":
                r[k] = float(v) if "_s" in k else int(v)
        r["pz_idx_ids"] = r["pz_index"] + r["pz_flow_ids"]
        # Payload bytes = everything else: inline payloads plus, for dedup
        # archives, the shared chunk store (older CSVs have no pz_dedup column).
        r["pz_payloads"] = r["pz_bytes"] - r["pz_headers"] - r["pz_meta"] - r["pz_idx_ids"]
    rows.sort(key=lambda r: r["name"])

    def load(path):
        with open(path) as f:
            rs = list(csv.DictReader(f))
        for r in rs:
            for k, v in list(r.items()):
                if k != "name":
                    r[k] = float(v) if "_s" in k else int(v)
        return rs
    out_dir = args.out_dir or os.path.dirname(args.csv) or "."
    stem = os.path.splitext(os.path.basename(args.csv))[0]
    charts = [("totals", chart_totals, "total size per codec"), ("ratio", chart_ratio, "ratio per capture"),
              ("vs-xz", chart_vs_xz, "pzip relative to xz"), ("speed", chart_speed, "speed vs ratio"),
              ("breakdown", chart_breakdown, "pzip archive composition")]
    svgs = []
    for key, fn, alt in charts:
        name = f"{stem}-{key}.svg"
        with open(os.path.join(out_dir, name), "w") as f:
            f.write(fn(rows, args.title))
        svgs.append((name, alt))
    if args.compare:
        label, other_label = args.labels.split(",", 1)
        name = f"{stem}-compare.svg"
        with open(os.path.join(out_dir, name), "w") as f:
            f.write(chart_compare(rows, load(args.compare), args.title, label, other_label, args.compare_title))
        svgs.append((name, f"{other_label} vs {label}"))
    with open(os.path.join(out_dir, f"{stem}.md"), "w") as f:
        f.write(summary_md(rows, args.title, svgs))
    print(f"wrote {len(svgs)} charts and {stem}.md to {out_dir}")
