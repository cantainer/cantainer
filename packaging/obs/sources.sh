#!/usr/bin/env bash
# The packaging inputs the Open Build Service builds cantainer from (design/OBS.md), made from
# one immutable release commit:
#
#   packaging/obs/sources.sh VERSION OUTDIR [REF]
#
#   OUTDIR/cantainer-VERSION.tar.zst         `git archive` of REF (default vVERSION), prefix
#                                            cantainer-VERSION/
#   OUTDIR/cantainer-VERSION-vendor.tar.zst  vendor/: every crate Cargo.lock pins, from
#                                            `cargo vendor --locked` (each checked against the
#                                            lock's checksum), for an offline --frozen build
#
# Both are reproducible from REF: files sorted, owned by 0:0, dated REF's commit time, zstd at
# a fixed level on one thread. The release workflow attaches them to the GitHub release (signed
# in SHA256SUMS), and OBS's download_files service fetches them by the spec's Source URLs.
# The spec at REF must already say `Version: VERSION`. Needs GNU tar (gtar on macOS), zstd,
# git and cargo; reads crates.io.
set -euo pipefail
version=${1:?usage: packaging/obs/sources.sh VERSION OUTDIR [REF]}
out=$(mkdir -p "${2:?missing OUTDIR}" && cd "$2" && pwd)
ref=${3:-v$version}
root=$(cd "$(dirname "$0")/../.." && pwd)
tar=tar
command -v gtar >/dev/null 2>&1 && tar=gtar
"$tar" --version 2>/dev/null | grep -q 'GNU tar' || { echo "sources: GNU tar is needed" >&2; exit 1; }

commit=$(git -C "$root" rev-parse --verify "$ref^{commit}")
spec_version=$(git -C "$root" show "$commit:packaging/obs/cantainer.spec" | sed -n 's/^Version:[[:space:]]*//p')
if [ "$spec_version" != "$version" ]; then
  echo "sources: packaging/obs/cantainer.spec at $ref says Version: $spec_version, not $version" >&2
  exit 1
fi
epoch=$(git -C "$root" log -1 --format=%ct "$commit")
name=cantainer-$version
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
zst() { zstd -q -19 -T1 --no-progress -c; }
reproducible=(--sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --format=gnu)

# The source: git archive dates every file at the commit's time and lists them in order.
git -C "$root" archive --format=tar --prefix="$name/" "$commit" | zst > "$out/$name.tar.zst"

# The crates, vendored from the same commit's Cargo.lock, with a CARGO_HOME of their own so no
# local configuration changes what's fetched.
mkdir -p "$work/src"
git -C "$root" archive --format=tar "$commit" | "$tar" -x -C "$work/src"
(cd "$work/src" && CARGO_HOME="$work/cargo-home" cargo vendor --quiet --locked --versioned-dirs vendor >/dev/null)
"$tar" "${reproducible[@]}" -C "$work/src" -cf - vendor | zst > "$out/$name-vendor.tar.zst"

echo "sources: $name from $commit ($ref)"
(cd "$out" && sha256sum "$name.tar.zst" "$name-vendor.tar.zst")
