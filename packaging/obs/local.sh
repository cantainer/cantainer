#!/usr/bin/env bash
# Builds packaging/obs/cantainer.spec as the openSUSE Build Service would, in a container of
# one of its target distributions, from the inputs packaging/obs/sources.sh makes:
#
#   packaging/obs/local.sh IMAGE SOURCES_DIR [OUT_DIR]
#
# IMAGE is fedora:44, fedora:45, opensuse/tumbleweed or opensuse/leap:16.0. The build runs with
# no network (--network none), like OBS's. The RPMs go to OUT_DIR (default SOURCES_DIR/rpms),
# then rpmlint's findings are printed (not gating: they're read and fixed by hand). Needs docker
# or podman; obs-spec.yml runs it in CI.
set -euo pipefail
image=${1:?usage: packaging/obs/local.sh IMAGE SOURCES_DIR [OUT_DIR]}
src=$(cd "${2:?missing SOURCES_DIR}" && pwd)
out=${3:-$src/rpms}
mkdir -p "$out"
out=$(cd "$out" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
engine=$(command -v docker || command -v podman)
case "$image" in
  fedora:*) install='dnf -y -q install rpm-build rpmlint cargo rust gcc zstd tar shadow-utils' ;;
  opensuse/*) install='zypper -n -q install rpm-build rpmlint cargo rust gcc zstd tar gzip shadow' ;;
  *) echo "local: $image isn't one of the OBS targets" >&2; exit 2 ;;
esac
cp "$root/packaging/obs/cantainer.spec" "$src/"

# The build dependencies, with the network; then the build itself, without.
name=cantainer-obs-$$
trap '"$engine" rm -f "$name" >/dev/null 2>&1 || true' EXIT
# OBS builds as an unprivileged user (abuild); so does this.
"$engine" run --name "$name" "$image" sh -c "$install && rpm -q cargo rust >/dev/null && cargo --version && useradd -m abuild"
"$engine" commit "$name" "$name-image" >/dev/null
"$engine" rm -f "$name" >/dev/null
trap '"$engine" rm -f "$name" >/dev/null 2>&1 || true; "$engine" rmi -f "$name-image" >/dev/null 2>&1 || true' EXIT
chmod 0777 "$out"
"$engine" run --rm --network none --user abuild -v "$src:/src:ro" -v "$out:/out" "$name-image" sh -ec '
  rpmbuild -ba --define "_topdir /tmp/rpm" --define "_sourcedir /src" /src/cantainer.spec
  find /tmp/rpm/RPMS /tmp/rpm/SRPMS -name "*.rpm" -exec cp {} /out/ \;
  rpmlint /out/*.rpm /src/cantainer.spec || true
'
ls -l "$out"
