#!/usr/bin/env bash
# Populate bench/corpus/ (gitignored):
#  - real captures from bench/data/ (gitignored): *.pcap*.xz are unpacked,
#    uncompressed *.pcap* are hard-linked
#  - synthetic captures generated deterministically by examples/gen_corpus.rs
# The FIRST-2015 zip in bench/data is evaluated separately by bench/eval-codecs.sh.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
data="$root/bench/data"
corpus="$root/bench/corpus"
mkdir -p "$corpus"

shopt -s nullglob
for f in "$data"/*.pcap*; do
    case "$f" in
        *.xz)
            out="$corpus/$(basename "${f%.xz}")"
            if [[ ! -f "$out" || "$f" -nt "$out" ]]; then
                echo "unpacking $(basename "$f")"
                xz -dc "$f" > "$out.tmp" && mv "$out.tmp" "$out"
            fi
            ;;
        *.pz) ;;
        *) ln -f "$f" "$corpus/$(basename "$f")" ;;
    esac
done

cargo run --quiet --release --manifest-path "$root/Cargo.toml" -p libpzip --example gen_corpus -- "$corpus" "${SYNTH_SCALE:-400}"
