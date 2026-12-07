#!/usr/bin/env python3
"""Where the bytes are: original captures vs. pzip archives, per category.

    bench/plot_composition.py --composition bench/eval/composition.csv \\
        --corpus "tap=hpktap:bench/eval/tap.csv" --corpus "FIRST 2015=2015:bench/eval/first-2015.csv" \\
        -o bench/eval/composition

`composition.csv` comes from `examples/composition.rs` (original bytes per
category); the eval CSVs from `bench/eval_codecs.py` (pzip section sizes).
Category mapping, original -> pzip:
  protocol headers (+ undissectable frames) -> header streams
  payload                                   -> payload streams + dedup store
  pcap record headers (timestamps, lengths) -> timestamp/length columns
  (nothing)                                 -> flow index + flow ids
"""

import argparse
import csv
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from plot_eval import MB, ML, MR, MT, W, escape, fmt_bytes, legend, svg  # noqa: E402

CATS = [("hdr", "s-hdr", "protocol headers"), ("pay", "s-pay", "payload"),
        ("meta", "s-meta", "pcap record headers → timestamps + lengths"), ("idx", "s-idx", "flow index + flow ids")]
SERVICES = [("pay_tls443", "TLS (port 443)"), ("pay_http", "HTTP (port 80/8080)"), ("pay_tcp_other", "other TCP"),
            ("pay_udp", "UDP"), ("pay_other", "other")]


def load(path):
    with open(path) as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for k in list(r):
            if k != "name":
                r[k] = float(r[k]) if "_s" in k else int(r[k])
    return rows


def corpus(name, prefix, comp_rows, eval_path):
    comp = [r for r in comp_rows if r["name"].startswith(prefix)]
    ev = {r["name"]: r for r in load(eval_path)}
    comp = [r for r in comp if r["name"] in ev]
    S = lambda rs, k: sum(r[k] for r in rs)
    evs = [ev[r["name"]] for r in comp]
    orig = {"hdr": S(comp, "protocol_headers") + S(comp, "unparsed"), "pay": S(comp, "payload"),
            "meta": S(comp, "record_headers"), "idx": 0}
    pz_total = S(evs, "pz_bytes")
    pz = {"hdr": S(evs, "pz_headers"), "meta": S(evs, "pz_meta"), "idx": S(evs, "pz_index") + S(evs, "pz_flow_ids")}
    pz["pay"] = pz_total - pz["hdr"] - pz["meta"] - pz["idx"]
    return {"name": name, "n": len(comp), "orig": orig, "orig_total": S(comp, "bytes"), "pz": pz, "pz_total": pz_total,
            "xz_total": S(evs, "xz_bytes"), "gz_total": S(evs, "gz_bytes"), "packets": S(comp, "packets"),
            "services": {k: S(comp, k) for k, _ in SERVICES}}


def stacked(x0, x1, y, h, parts, total, tips):
    """100% stacked horizontal bar; 2px surface gaps; labels inside wide segments."""
    out, x = [], x0
    for (key, cls, _), v in zip(CATS, parts):
        if v <= 0:
            continue
        w = (x1 - x0) * v / total
        pct = 100 * v / total
        out.append(f'<g class="m"><title>{escape(tips[key])}</title>'
                   f'<rect class="{cls} gap" x="{x:.1f}" y="{y}" width="{max(w, 0.8):.1f}" height="{h}" stroke-width="1"/>')
        if w >= 44:
            out.append(f'<text x="{x + 6:.1f}" y="{y + h / 2 + 4:.1f}" font-size="11.5" fill="#ffffff" '
                       f'font-weight="600">{pct:.1f}%</text>')
        out.append("</g>")
        x += w
    return "".join(out)


def chart_before_after(corpora):
    rowh, gap = 30, 10
    h = MT + 20 + len(corpora) * (2 * rowh + gap + 40) + 30
    x0, x1 = ML + 110, W - MR - 120
    body, y = [legend([(cls, label) for _, cls, label in CATS], ML, MT - 16)], MT + 14
    for c in corpora:
        body.append(f'<text class="ink" x="{ML}" y="{y + 4}" font-size="13" font-weight="600">{escape(c["name"])}</text>')
        y += 14
        for which, total, label in (("orig", c["orig_total"], "original"), ("pz", c["pz_total"], "pzip")):
            parts = [c[which][k] for k, _, _ in CATS]
            tips = {}
            for k, _, clabel in CATS:
                v = c[which][k]
                o, p = c["orig"][k], c["pz"][k]
                fac = f" · {o / p:,.1f}× smaller than in the original" if which == "pz" and o and p else ""
                tips[k] = f"{c['name']}, {label}: {clabel}\n{fmt_bytes(v)} ({100 * v / total:.1f}%){fac}"
            body.append(f'<text class="ink2" x="{x0 - 10}" y="{y + rowh / 2 + 4}" font-size="12" text-anchor="end">'
                        f'{label}</text>')
            body.append(stacked(x0, x1, y, rowh, parts, sum(parts), tips))
            body.append(f'<text class="ink" x="{x1 + 8}" y="{y + rowh / 2 + 4}" font-size="12" '
                        f'style="font-variant-numeric: tabular-nums">{fmt_bytes(total)}</text>')
            y += rowh + gap
        y += 30
    return svg("Where the bytes are: original capture vs. pzip archive",
               "share of each file by category (both bars are 100%; sizes at the right) · hover a segment for bytes and factors",
               "".join(body), h)


def chart_factors(corpora):
    """Compression factor per category, log scale, grouped by corpus."""
    items = [(c, k, cls, label) for c in corpora for k, cls, label in CATS[:3] if c["pz"][k] > 0]
    facs = [c["orig"][k] / c["pz"][k] for c, k, _, _ in items]
    lo, hi = 1, 10 ** math.ceil(math.log10(max(facs)))
    rowh = 24
    h = MT + 10 + len(corpora) * 30 + len(items) * (rowh + 6) + MB
    x0, x1 = ML + 210, W - MR - 70
    xmap = lambda v: x0 + (x1 - x0) * math.log10(v) / math.log10(hi)
    body = []
    d = 0
    while 10 ** d <= hi:
        v = 10 ** d
        body.append(f'<line class="grid" x1="{xmap(v):.1f}" x2="{xmap(v):.1f}" y1="{MT - 4}" y2="{h - MB + 4}"/>'
                    f'<text class="muted" x="{xmap(v):.1f}" y="{h - MB + 20}" font-size="11" text-anchor="middle">'
                    f'{v:,}×</text>')
        d += 1
    y = MT
    for c in corpora:
        body.append(f'<text class="ink" x="{ML}" y="{y + 12}" font-size="13" font-weight="600">{escape(c["name"])}</text>')
        y += 22
        for (cc, k, cls, label), f in zip(items, facs):
            if cc is not c:
                continue
            tip = f"{c['name']}: {label}\n{fmt_bytes(c['orig'][k])} → {fmt_bytes(c['pz'][k])} ({f:,.1f}×)"
            x = max(xmap(f), x0 + 2)
            body.append(f'<g class="m"><title>{escape(tip)}</title>'
                        f'<rect class="hit" x="{ML}" y="{y - 3}" width="{W - ML - MR}" height="{rowh + 6}"/>'
                        f'<text class="ink2" x="{x0 - 10}" y="{y + rowh / 2 + 4}" font-size="12" text-anchor="end">'
                        f'{escape(label.split(" →")[0])}</text>'
                        f'<path class="{cls}" d="M{x0},{y} H{x - 4} Q{x},{y} {x},{y + 4} V{y + rowh - 4} '
                        f'Q{x},{y + rowh} {x - 4},{y + rowh} H{x0} Z"/>'
                        f'<text class="ink" x="{x + 8:.1f}" y="{y + rowh / 2 + 4}" font-size="12" '
                        f'style="font-variant-numeric: tabular-nums">{f:,.1f}×</text></g>')
            y += rowh + 6
        y += 8
    body.append(f'<line class="axis" x1="{x0}" x2="{x0}" y1="{MT - 4}" y2="{h - MB + 4}"/>')
    body.append(f'<text class="muted" x="{(x0 + x1) / 2:.1f}" y="{h - 12}" font-size="11.5" text-anchor="middle">'
                f'original bytes ÷ pzip bytes for that category (log scale)</text>')
    return svg("How much each category shrinks", "pzip default (xz, 16M blocks, dedup)", "".join(body), h)


def tables(corpora):
    out = ["# Capture composition: original vs. pzip\n",
           "Generated by `bench/plot_composition.py` from `composition.csv` (`examples/composition.rs`) "
           "and the evaluation CSVs.\n",
           "| corpus | category | original | share | pzip | share | factor |", "|---|---|---:|---:|---:|---:|---:|"]
    for c in corpora:
        for k, _, label in CATS:
            o, p = c["orig"][k], c["pz"][k]
            out.append(f"| {c['name']} | {label} | {fmt_bytes(o) if o else '—'} | "
                       f"{100 * o / c['orig_total']:.1f}% | {fmt_bytes(p)} | {100 * p / c['pz_total']:.1f}% | "
                       f"{f'{o / p:,.1f}×' if o and p else '—'} |")
        out.append(f"| {c['name']} | **total** | **{fmt_bytes(c['orig_total'])}** | | **{fmt_bytes(c['pz_total'])}** | | "
                   f"**{c['orig_total'] / c['pz_total']:,.1f}×** |")
    out += ["\n## Payload by service (original bytes; service guessed from the lower port)\n",
            "| corpus | " + " | ".join(l for _, l in SERVICES) + " |", "|---|" + "---:|" * len(SERVICES)]
    for c in corpora:
        tot = sum(c["services"].values()) or 1
        out.append(f"| {c['name']} | " + " | ".join(
            f"{fmt_bytes(c['services'][k])} ({100 * c['services'][k] / tot:.1f}%)" for k, _ in SERVICES) + " |")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--composition", required=True)
    ap.add_argument("--corpus", action="append", required=True, help="NAME=PREFIX:EVAL_CSV")
    ap.add_argument("-o", "--out", required=True, help="output path without extension")
    a = ap.parse_args()
    comp = load(a.composition)
    corpora = []
    for spec in a.corpus:
        name, rest = spec.split("=", 1)
        prefix, path = rest.split(":", 1)
        corpora.append(corpus(name, prefix, comp, path))
    with open(a.out + ".svg", "w") as f:
        f.write(chart_before_after(corpora))
    with open(a.out + "-factors.svg", "w") as f:
        f.write(chart_factors(corpora))
    stem = os.path.basename(a.out)
    with open(a.out + ".md", "w") as f:
        f.write(tables(corpora) + f"\n![before and after]({stem}.svg)\n\n![factors]({stem}-factors.svg)\n")
    print(f"wrote {a.out}.svg, {a.out}-factors.svg and {a.out}.md")
