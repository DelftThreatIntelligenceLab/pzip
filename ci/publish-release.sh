#!/usr/bin/env bash
# Usage: ci/publish-release.sh <tag> <file>...
#
# Creates a GitHub release for <tag> with the given files attached. For an
# annotated tag, the subject line of the tag message becomes the release
# title and the rest becomes the release description; a lightweight tag
# gets its name as the title and an empty description.
# Needs the gh CLI, authenticated (GH_TOKEN in CI).
set -euo pipefail

tag="${1:?usage: $0 <tag> <file>...}"
shift

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT

if [ "$(git cat-file -t "$tag")" = tag ]; then
  title="$(git tag -l --format='%(contents:subject)' "$tag")"
  git tag -l --format='%(contents:body)' "$tag" > "$notes"
else
  echo "::warning::$tag is a lightweight tag; using the tag name as the release title" >&2
  title="$tag"
fi

gh release create "$tag" "$@" --verify-tag --title "${title:-$tag}" --notes-file "$notes"
