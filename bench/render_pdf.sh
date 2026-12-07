#!/usr/bin/env bash
# Render a Markdown report (with its SVG charts) to PDF.
#   bench/render_pdf.sh [bench/eval/README.md] [output.pdf]
# Needs pandoc and weasyprint (apt-get install pandoc weasyprint).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
md="${1:-$here/eval/README.md}"
pdf="${2:-${md%.md}.pdf}"
dir="$(cd "$(dirname "$md")" && pwd)"
title="$(grep -m1 '^# ' "$md" | sed 's/^# //')"
html="$(mktemp -p "$dir" .render-XXXXXX.html)"
trap 'rm -f "$html"' EXIT
pandoc "$md" -f gfm -t html5 --standalone --metadata pagetitle="$title" \
    --css "$here/report.css" -o "$html"
weasyprint --base-url "$dir/" "$html" "$pdf" 2> >(grep -v -E "^WARNING: (Ignored|Invalid)" >&2 || true)
echo "wrote $pdf"
