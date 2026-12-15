#!/usr/bin/env bash
# The bench/eval figure set for the telescope traces (testdata/12), following
# the commands in bench/eval/README.md "Reproduce". Outputs stay in this dir.
set -euo pipefail
cd "$(dirname "$0")/../../../.."          # repo root
export PATH="$HOME/.cargo/bin:$PATH"
E=bench/eval/telescope-12/eval; P=target/release/pzip; C=bench/corpus/telescope-12
SUB="$C/trace_2026-12-01_05:28:10.pcap $C/trace_2026-12-01_06:43:10.pcap $C/trace_2026-12-01_07:13:10.pcap"
SUBT="$C/trace_2026-12-01_05:28:10.pcap $C/trace_2026-12-01_06:43:10.pcap"
mkdir -p $E/x $E/shim
log() { echo "$(date '+%H:%M:%S') $*"; }

# 0. main run -> eval_codecs.py format (gzip/xz reused, pzip = default profile, master)
python3 - <<'EOF'
import csv, re
W = "bench/eval/telescope-12"
F = ["name","bytes","packets","flows","gz_bytes","gz_comp_s","gz_decomp_s","xz_bytes","xz_comp_s","xz_decomp_s",
     "pz_bytes","pz_comp_s","pz_decomp_s","pz_headers","pz_payloads","pz_meta","pz_index","pz_flow_ids","pz_dedup"]
out = []
for r in csv.DictReader(open(f"{W}/telescope-12.csv")):
    sec = {k: int(c) for k, c in re.findall(r"^([a-z ]+?)\s{2,}(\d+)\s+\d+", open(f"{W}/info/{r['name']}.pzm.info").read(), re.M)}
    g = lambda *ks: sum(sec.get(k, 0) for k in ks)
    out.append({"name": r["name"], "bytes": r["bytes"], "packets": r["packets"], "flows": r["flows"],
        **{f"{c}_{m}": r[f"{c}_{m}"] for c in ("gz", "xz") for m in ("bytes", "comp_s", "decomp_s")},
        "pz_bytes": r["pzm_bytes"], "pz_comp_s": r["pzm_comp_s"], "pz_decomp_s": r["pzm_decomp_s"],
        "pz_headers": g("headers", "hdr lens"), "pz_payloads": g("payloads"),
        "pz_meta": g("block meta", "timestamps", "caplens", "origlens"), "pz_index": g("flow index", "directory"),
        "pz_flow_ids": g("flow ids"), "pz_dedup": g("dedup store", "dedup refs", "chunk table")})
w = csv.DictWriter(open(f"{W}/eval/telescope.csv", "w", newline=""), F); w.writeheader(); w.writerows(out)
EOF
log "base csv written"

# A. sizes-only work, concurrent
log "A: single-block, no-dedup, composition, ablation"
( for v in "single-block:-l 12 -b 0" "no-dedup:-l 12 --no-dedup"; do
    python3 bench/eval_codecs.py --pzip $P --extract-dir $E/x -P 3 --pzip-args="${v#*:}" \
      --reuse $E/telescope.csv -o $E/telescope-${v%%:*}.csv $C/*.pcap
  done ) > $E/a-variants.log 2>&1 &
[ "$(wc -l < $E/composition.csv 2>/dev/null || echo 0)" -eq 30 ] || (cargo run --quiet --release -p libpzip --example composition -- $C/*.pcap > $E/composition.csv 2> $E/a-composition.log) &
# Ablation with pzip's default coder (zstd 12): xz in every variant would take most of a day.
( $P bench --runs 1 -j 4 -c zstd:12 --block-sizes 4M,16M --variants plain,sort,no-sort,indexed@single,indexed@4M,indexed@16M,telescope@16M \
    --out $E/ablation $SUB > $E/a-ablation.log 2>&1 ) &
wait
log "A done"

# B. level sweep, alone. Apple gzip stands in for pigz -p 1 (single-threaded gzip either way).
printf '#!/bin/sh\nargs=""; skip=0\nfor a in "$@"; do if [ $skip = 1 ]; then skip=0; continue; fi; if [ "$a" = "-p" ]; then skip=1; continue; fi; args="$args $a"; done\nexec gzip $args\n' > $E/shim/pigz
chmod +x $E/shim/pigz
log "B: levels"
PATH="$PWD/$E/shim:$PATH" python3 bench/eval_levels.py --pzip $P -o $E/levels.csv $SUB > $E/b-levels.log 2>&1
log "B done"

# C. threading, alone (no pigz: not installed, and a gzip stand-in cannot thread)
log "C: threads"
python3 bench/eval_threads.py --pzip $P -t 1,2,4,6 -c xz,xz-16M,pzip -o $E/xz-threads.csv $SUBT > $E/c-xz.log 2>&1
python3 bench/eval_threads.py --pzip $P -t 1,2,4,6 -c zstd3,zstd19,pzip-deflate6,pzip-zstd3,pzip-zstd9,pzip-zstd19 \
    -o $E/codecs-threads.csv $SUBT > $E/c-codecs.log 2>&1
log "C done"
