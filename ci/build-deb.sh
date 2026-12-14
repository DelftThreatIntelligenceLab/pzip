#!/usr/bin/env bash
# Usage: ci/build-deb.sh <version> [binary] [outdir]
#
# Packages a built pzip binary (default: target/release/pzip) as
# <outdir>/pzip_<version>_<arch>.deb (default outdir: dist) for the
# architecture of the machine it runs on, and prints the path of the .deb.
# Needs dpkg-dev (dpkg-deb, dpkg-shlibdeps).
set -euo pipefail

version="${1:?usage: $0 <version> [binary] [outdir]}"
binary="${2:-target/release/pzip}"
outdir="${3:-dist}"

# The packaged binary must report the same version as the package. A
# mismatch means it was built from a dirty tree or a commit other than
# the tag (see pzip-cli/build.rs).
reported="$("$binary" --version)"
if [ "$reported" != "pzip $version" ]; then
  echo "::error::$binary reports '$reported', expected 'pzip $version'" >&2
  exit 1
fi

arch="$(dpkg --print-architecture)"
pkg="pzip_${version}_${arch}"
root="$outdir/$pkg"
rm -rf "$root"

install -Dm755 "$binary" "$root/usr/bin/pzip"
install -Dm644 README.md "$root/usr/share/doc/pzip/README.md"

# Work out shared-library dependencies (libc etc.) from the binary.
# dpkg-shlibdeps insists on running next to a debian/control file.
shlibs="$(mktemp -d)"
trap 'rm -rf "$shlibs"' EXIT
mkdir -p "$shlibs/debian"
printf 'Source: pzip\n\nPackage: pzip\nArchitecture: any\n' > "$shlibs/debian/control"
bin_path="$(realpath "$root/usr/bin/pzip")"
depends="$(cd "$shlibs" && dpkg-shlibdeps -O "$bin_path" 2>/dev/null \
  | sed -n 's/^shlibs:Depends=//p')"

homepage=""
if [ -n "${GITHUB_REPOSITORY:-}" ]; then
  homepage="Homepage: ${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY"
fi

mkdir -p "$root/DEBIAN"
{
  echo "Package: pzip"
  echo "Version: $version"
  echo "Section: utils"
  echo "Priority: optional"
  echo "Architecture: $arch"
  echo "Maintainer: Zohar Cochavi <z.cochavi@tudelft.nl>, Harm Griffioen <h.j.griffioen@tudelft.nl>"
  echo "Depends: $depends"
  echo "Installed-Size: $(du -sk "$root" | cut -f1)"
  if [ -n "$homepage" ]; then echo "$homepage"; fi
  echo "Description: Flow-aware pcap compressor"
  echo " Command-line tool for compressing packet captures into the .pz"
  echo " archive format, with filtered reads."
} > "$root/DEBIAN/control"

dpkg-deb --root-owner-group --build "$root" "$outdir/$pkg.deb" >&2
dpkg-deb --info "$outdir/$pkg.deb" >&2
echo "$outdir/$pkg.deb"
