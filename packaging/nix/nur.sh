#!/usr/bin/env bash
# Write the contents of cantainer/nur-packages, the repository NUR reads, for a release
# (design/NIX.md).
#
#   packaging/nix/nur.sh VERSION DISTDIR OUTDIR
#
# DISTDIR holds the release's cantainer-VERSION.tar.xz (packaging/obs/sources.sh), checked by the
# caller against the signed SHA256SUMS. OUTDIR may be a clone of the repository: every file is
# written again. Stable releases only.
set -euo pipefail
umask 022

version="${1:?usage: packaging/nix/nur.sh VERSION DISTDIR OUTDIR}"
dist="${2:?missing DISTDIR}"
out="${3:?missing OUTDIR}"
root="$(cd "$(dirname "$0")/../.." && pwd)"

[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "nur.sh: '$version' is not a release version" >&2; exit 1; }
name="cantainer-$version.tar.xz"
[ -s "$dist/$name" ] || { echo "nur.sh: no $name in $dist" >&2; exit 1; }
if command -v sha256sum >/dev/null; then
  sha256="$(sha256sum "$dist/$name" | cut -d' ' -f1)"
else
  sha256="$(shasum -a 256 "$dist/$name" | cut -d' ' -f1)"
fi

mkdir -p "$out/pkgs/cantainer"
cp -R "$root/packaging/nix/nur/." "$out/"
cp "$root/packaging/nix/package.nix" "$out/pkgs/cantainer/package.nix"
cp "$root/LICENSE-MIT" "$out/LICENSE"
cat > "$out/pkgs/cantainer/release.json" <<EOF
{
  "version": "$version",
  "url": "https://github.com/cantainer/cantainer/releases/download/v$version/$name",
  "sha256": "$sha256"
}
EOF
