#!/usr/bin/env bash
# Builds cantainer as the openSUSE Build Service would (design/OBS.md), in a container of one of
# its target distributions, from the tarball packaging/obs/sources.sh makes:
#
#   packaging/obs/local.sh IMAGE SOURCES_DIR [OUT_DIR]
#
# IMAGE: an RPM target (fedora:44, fedora:45, opensuse/tumbleweed, opensuse/leap:16.0,
# almalinux:10), built from cantainer.spec with rpmbuild; or a Debian one (debian:13,
# ubuntu:24.04, ubuntu:26.04), built the way OBS builds a .dsc: obs-build's own debtransform
# (pinned below) turns cantainer.dsc and the debian.* files into a source package, then
# dpkg-source -x and dpkg-buildpackage. The build runs as an unprivileged user with no network
# (--network none) and no CA certificates, like OBS's; the packages go to OUT_DIR (default
# SOURCES_DIR/out), then rpmlint's or lintian's findings are printed (read, not gating). Needs
# docker or podman;
# obs-spec.yml runs it in CI.
set -euo pipefail
image=${1:?usage: packaging/obs/local.sh IMAGE SOURCES_DIR [OUT_DIR]}
src=$(cd "${2:?missing SOURCES_DIR}" && pwd)
out=${3:-$src/out}
mkdir -p "$out"
out=$(cd "$out" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
engine=$(command -v docker || command -v podman)
# openSUSE's obs-build, for debtransform (the commit read for design/OBS.md, 2026-12-23).
obs_build=https://raw.githubusercontent.com/openSUSE/obs-build/a774ddb03e60a1bdb7c6562433bad423bee60bf7
case "$image" in
  fedora:*) kind=rpm; install='dnf -y -q install rpm-build rpmlint cargo rust gcc tar xz shadow-utils' ;;
  # rpmlint is in EPEL, not in AlmaLinux 10 itself.
  almalinux:*) kind=rpm; install='dnf -y -q install rpm-build cargo rust gcc tar xz shadow-utils' ;;
  opensuse/*) kind=rpm; install='zypper -n -q install rpm-build rpmlint cargo rust gcc tar xz gzip shadow' ;;
  # The toolchain debian.control picks on each distribution (its first alternative there).
  debian:13) kind=deb; toolchain='cargo-web rustc-web' ;;
  ubuntu:24.04) kind=deb; toolchain='cargo-1.97 rustc-1.97' ;;
  ubuntu:26.04) kind=deb; toolchain='cargo-1.92 rustc-1.92' ;;
  *) echo "local: $image isn't one of the OBS targets" >&2; exit 2 ;;
esac
if [ "$kind" = deb ]; then
  install="apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    build-essential debhelper dpkg-dev fakeroot lintian perl curl ca-certificates xz-utils $toolchain >/dev/null \
    && for t in debtransform debtransformarchive; do curl -fsSL -o /usr/local/bin/\$t $obs_build/\$t && chmod 755 /usr/local/bin/\$t; done"
fi
# The build descriptions beside the tarball, as obs_scm extracts them into the OBS package.
cp "$root"/packaging/obs/cantainer.spec "$root"/packaging/obs/cantainer.dsc "$root"/packaging/obs/debian.* "$src/"

# The build dependencies, with the network; then the build itself, without, as `abuild`.
name=cantainer-obs-$$
trap '"$engine" rm -f "$name" >/dev/null 2>&1 || true; "$engine" rmi -f "$name-image" >/dev/null 2>&1 || true' EXIT
"$engine" run --name "$name" "$image" sh -c "$install && useradd -m abuild"
"$engine" commit "$name" "$name-image" >/dev/null
"$engine" rm -f "$name" >/dev/null
chmod 0777 "$out"
# No CA certificates either: OBS's Debian, Ubuntu and openSUSE builders install only the build
# dependencies, so they have none (0.0.56's registry test failed there on that alone), and the
# images (or the curl above) bring them. Empty directories over every place they're read from.
nocerts=()
for d in /etc/ssl /etc/pki /usr/share/ca-certificates /var/lib/ca-certificates; do
  nocerts+=(--tmpfs "$d")
done
if [ "$kind" = rpm ]; then
  "$engine" run --rm --network none "${nocerts[@]}" --user abuild -v "$src:/src:ro" -v "$out:/out" "$name-image" sh -ec '
    rpmbuild -ba --define "_topdir /tmp/rpm" --define "_sourcedir /src" /src/cantainer.spec
    find /tmp/rpm/RPMS /tmp/rpm/SRPMS -name "*.rpm" -exec cp {} /out/ \;
    if command -v rpmlint >/dev/null; then rpmlint /out/*.rpm /src/cantainer.spec || true; fi
  '
else
  "$engine" run --rm --network none "${nocerts[@]}" --user abuild -v "$src:/src:ro" -v "$out:/out" "$name-image" sh -ec '
    mkdir /tmp/pkg /tmp/dsc && cp /src/cantainer.dsc /src/debian.* /src/cantainer-*.tar.xz /tmp/pkg/
    debtransform /tmp/pkg /tmp/pkg/cantainer.dsc /tmp/dsc
    cd /tmp && dpkg-source -x /tmp/dsc/cantainer_*.dsc build
    cd build && dpkg-buildpackage -b -uc -us
    cp /tmp/*.deb /tmp/dsc/* /out/
    lintian /tmp/*.changes || true
  '
fi
ls -l "$out"
