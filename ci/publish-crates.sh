#!/usr/bin/env bash
# Usage: ci/publish-crates.sh [cargo publish options...]
#
# Publishes every publishable workspace crate (libpzip, pzip-cli) to
# crates.io, dependencies first, skipping crates whose current version is
# already there. A crates.io version can never be replaced, so re-running
# after a partial failure carries on where it stopped instead of failing
# on the crates that did go out.
# Extra options go to cargo publish (e.g. --dry-run).
# Needs CARGO_REGISTRY_TOKEN, curl and jq.
set -euo pipefail

# Path of a crate's file in the crates.io sparse index.
index_path() {
  local n="${1,,}"
  case "${#n}" in
    1) echo "1/$n" ;;
    2) echo "2/$n" ;;
    3) echo "3/${n:0:1}/$n" ;;
    *) echo "${n:0:2}/${n:2:2}/$n" ;;
  esac
}

# Whether crates.io already has version $2 of crate $1. The index file has
# one JSON line per version, so read them all at once (-s): jq -e on a
# stream only looks at the last line, and a new crate's 404 is no input.
index_has() {
  curl -fsS "https://index.crates.io/$(index_path "$1")" 2>/dev/null \
    | jq -se --arg v "$2" 'any(.[]; .vers == $v)' >/dev/null
}

exclude=()
pending=0
while read -r name version; do
  if index_has "$name" "$version"; then
    echo "$name $version is already on crates.io; skipping it" >&2
    exclude+=(--exclude "$name")
  else
    pending=$((pending + 1))
  fi
done < <(cargo metadata --no-deps --format-version 1 --locked \
  | jq -r '.packages[] | select(.publish != []) | "\(.name) \(.version)"')

if [ "$pending" -eq 0 ]; then
  echo "Every crate is already on crates.io; nothing to publish" >&2
  exit 0
fi
cargo publish --workspace --locked "${exclude[@]}" "$@"
