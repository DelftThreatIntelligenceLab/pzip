#!/usr/bin/env bash
# Usage: ci/check-version.sh <tag>
#
# Checks that a release tag (vX.Y.Z) matches the pzip version in Cargo.toml
# and prints the version (X.Y.Z). Exits non-zero on a mismatch.
set -euo pipefail

tag="${1:?usage: $0 <tag>}"
version="${tag#v}"
crate_version="$(cargo metadata --no-deps --format-version 1 --locked \
  | jq -r '.packages[] | select(.name == "pzip-cli") | .version')"

if [ "$version" != "$crate_version" ]; then
  echo "::error::Tag $tag does not match pzip version $crate_version in Cargo.toml" >&2
  exit 1
fi
echo "$version"
