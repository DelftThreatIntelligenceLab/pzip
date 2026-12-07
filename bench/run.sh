#!/usr/bin/env bash
# Benchmark every pcap in bench/corpus (or the files given) and store the
# JSON reports plus a Markdown summary in bench/results/.
# Extra pzip-bench flags can be passed via PZIP_BENCH_ARGS, e.g.
#   PZIP_BENCH_ARGS="--runs 3 -c xz:9,zstd:12,zstd:19" bench/run.sh
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cargo build --quiet --release --manifest-path "$root/Cargo.toml"
if [[ $# -eq 0 ]]; then
    [[ -d "$root/bench/corpus" ]] || "$root/bench/prepare-corpus.sh"
    set -- "$root"/bench/corpus/*
fi
# shellcheck disable=SC2086
"$root/target/release/pzip" bench --out "$root/bench/results" ${PZIP_BENCH_ARGS:-} "$@"
