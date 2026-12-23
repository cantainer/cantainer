#!/usr/bin/env bash
# The one upstream input the openSUSE Build Service builds cantainer from, for RPM and Debian
# packages alike (design/OBS.md), made from one immutable release commit:
#
#   packaging/obs/sources.sh VERSION OUTDIR [REF]
#
#   OUTDIR/cantainer-VERSION.tar.xz   REF's files (`git archive`, default ref vVERSION) under
#                                     cantainer-VERSION/, with vendor/: every crate Cargo.lock
#                                     pins, from `cargo vendor --locked` (each checked against
#                                     the lock's checksum), for an offline --frozen build
#
# One tarball, not two: OBS's debtransform takes a single upstream archive for Debian sources.
# Reproducible from REF: files sorted, owned by 0:0, dated REF's commit time, xz at a fixed
# level on one thread. The release workflow attaches it to the GitHub release (signed in
# SHA256SUMS); OBS's download_files fetches it by the spec's Source0. The spec and the .dsc at
# REF must already name VERSION. Needs GNU tar (gtar on macOS), xz, git and cargo; reads
# crates.io.
set -euo pipefail
version=${1:?usage: packaging/obs/sources.sh VERSION OUTDIR [REF]}
out=$(mkdir -p "${2:?missing OUTDIR}" && cd "$2" && pwd)
ref=${3:-v$version}
root=$(cd "$(dirname "$0")/../.." && pwd)
tar=tar
command -v gtar >/dev/null 2>&1 && tar=gtar
grep -q 'GNU tar' <<<"$("$tar" --version 2>/dev/null)" || { echo "sources: GNU tar is needed" >&2; exit 1; }

commit=$(git -C "$root" rev-parse --verify "$ref^{commit}")
at() { git -C "$root" show "$commit:packaging/obs/$1"; }
spec_version=$(at cantainer.spec | sed -n 's/^Version:[[:space:]]*//p')
dsc_version=$(at cantainer.dsc | sed -n 's/^Version:[[:space:]]*//p')
dsc_tar=$(at cantainer.dsc | sed -n 's/^DEBTRANSFORM-TAR:[[:space:]]*//p')
[ "$spec_version" = "$version" ] \
  || { echo "sources: cantainer.spec at $ref says Version: $spec_version, not $version" >&2; exit 1; }
[ "$dsc_version" = "$version-1" ] && [ "$dsc_tar" = "cantainer-$version.tar.xz" ] \
  || { echo "sources: cantainer.dsc at $ref says $dsc_version / $dsc_tar, not $version-1 / cantainer-$version.tar.xz" >&2; exit 1; }
epoch=$(git -C "$root" log -1 --format=%ct "$commit")
name=cantainer-$version
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The commit's files, then the crates its Cargo.lock pins, vendored with a CARGO_HOME of their
# own so no local configuration changes what's fetched.
mkdir -p "$work/$name"
git -C "$root" archive --format=tar "$commit" | "$tar" -x -C "$work/$name"
(cd "$work/$name" && CARGO_HOME="$work/cargo-home" cargo vendor --quiet --locked --versioned-dirs vendor >/dev/null)
"$tar" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --format=gnu \
  -C "$work" -cf - "$name" | xz -9e -T1 -c > "$out/$name.tar.xz"

echo "sources: $name from $commit ($ref)"
(cd "$out" && sha256sum "$name.tar.xz")
