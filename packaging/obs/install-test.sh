#!/bin/sh
# What a user of one OBS target does with cantainer VERSION (design/OBS.md), in a container of
# that distribution, as root (obs-watch.yml's install job):
#
#   IMAGE=fedora:44 packaging/obs/install-test.sh VERSION
#
#   1. installs VERSION from Cantainer's own APT or RPM repository (the static build), as an
#      existing user has it;
#   2. adds the OBS repository as docs/getting-started/install.md says, and upgrades to its
#      build of the same version, which sorts after the channel's (OBS's build counter; on
#      Leap below it, so with --oldpackage);
#   3. checks the files, that the binary is now the distribution's dynamic build, and that a
#      cant runs: a file it was given is read, one under ~/.ssh is refused even when named;
#   4. removes the package and checks it's gone.
#
# Mirrors take a while to carry what OBS published: step 2 waits up to an hour.
set -eu
V=${1:?usage: IMAGE=... packaging/obs/install-test.sh VERSION}
: "${IMAGE:?set IMAGE to the container image}"
obs=https://download.opensuse.org/repositories/home:/arieradle:/cantainer
arch=$(uname -m)
case "$IMAGE" in
  opensuse/tumbleweed) pm=zypper; [ "$arch" = aarch64 ] && repo=openSUSE_Factory_ARM || repo=openSUSE_Tumbleweed ;;
  opensuse/leap:16.0) pm=zypper; repo=16.0 ;;
  fedora:*) pm=dnf; repo=Fedora_${IMAGE#fedora:} ;;
  almalinux:10) pm=dnf; repo=AlmaLinux_10 ;;
  debian:13) pm=apt; repo=Debian_13 ;;
  ubuntu:*) pm=apt; repo=xUbuntu_${IMAGE#ubuntu:} ;;
  *) echo "install-test: $IMAGE isn't an OBS target" >&2; exit 2 ;;
esac
say() { printf '\n== %s\n' "$*"; }

say "1. cantainer $V from Cantainer's own repository"
case $pm in
  zypper)
    zypper -n -q install curl >/dev/null
    zypper -n --gpg-auto-import-keys addrepo https://cantainer.github.io/packages/rpm/cantainer.repo
    zypper -n --gpg-auto-import-keys install "cantainer = $V" ;;
  dnf)
    curl -fsSLo /etc/yum.repos.d/cantainer.repo https://cantainer.github.io/packages/rpm/cantainer.repo
    dnf -y install "cantainer-$V" ;;
  apt)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq curl gpg ca-certificates >/dev/null
    mkdir -p /etc/apt/keyrings
    curl -fsSLo /etc/apt/keyrings/cantainer.asc https://cantainer.github.io/packages/signing-key.asc
    echo "deb [signed-by=/etc/apt/keyrings/cantainer.asc] https://cantainer.github.io/packages/apt stable main" \
      > /etc/apt/sources.list.d/cantainer.list
    apt-get update -qq && apt-get install -y "cantainer=$V-1" ;;
esac
test "$(cant --version)" = "cant $V"

say "2. the OBS repository ($repo), and its build of $V"
case $pm in
  zypper)
    zypper -n --gpg-auto-import-keys addrepo "$obs/$repo/home:arieradle:cantainer.repo"
    have() { zypper -n --gpg-auto-import-keys refresh >/dev/null && zypper -n search -s -r home_arieradle_cantainer cantainer | grep -q " $V-"; }
    # --oldpackage: on Leap, OBS's release (lp160.N.M) sorts below the channel's (1).
    upgrade() { zypper -n --gpg-auto-import-keys install --oldpackage --from home_arieradle_cantainer cantainer; }
    built_by_obs() { rpm -q --qf '%{VENDOR}' cantainer | grep -q '^obs://build.opensuse.org/home:arieradle'; }
    remove() { zypper -n remove cantainer; } ;;
  dnf)
    if dnf --version 2>/dev/null | grep -q dnf5; then
      dnf -y config-manager addrepo --from-repofile="$obs/$repo/home:arieradle:cantainer.repo"
    else
      dnf -y install dnf-plugins-core >/dev/null && dnf config-manager --add-repo "$obs/$repo/home:arieradle:cantainer.repo"
    fi
    have() { dnf -q --refresh list --available cantainer 2>/dev/null | grep -q " $V-"; }
    upgrade() { dnf -y upgrade cantainer; }
    built_by_obs() { rpm -q --qf '%{VENDOR}' cantainer | grep -q '^obs://build.opensuse.org/home:arieradle'; }
    remove() { dnf -y remove cantainer; } ;;
  apt)
    curl -fsSL "$obs/$repo/Release.key" | gpg --dearmor > /etc/apt/keyrings/cantainer-obs.gpg
    echo "deb [signed-by=/etc/apt/keyrings/cantainer-obs.gpg] $obs/$repo/ /" > /etc/apt/sources.list.d/cantainer-obs.list
    have() { apt-get update -qq && apt-cache madison cantainer | grep -q " $V-1+"; }
    upgrade() { apt-get install -y cantainer; }
    built_by_obs() { dpkg-query -W -f '${Version}' cantainer | grep -q "^$V-1+"; }
    remove() { apt-get remove -y cantainer; } ;;
esac
i=0
until have; do
  i=$((i + 1))
  [ "$i" -le 60 ] || { echo "install-test: $V isn't in $repo after an hour" >&2; exit 1; }
  sleep 60
done
upgrade
built_by_obs || { echo "install-test: the upgrade didn't install OBS's build" >&2; exit 1; }
test "$(cant --version)" = "cant $V"
# The channel's binary is static; OBS's is the distribution's own, dynamically linked.
ldd /usr/bin/cant >/dev/null || { echo "install-test: /usr/bin/cant isn't the dynamic build" >&2; exit 1; }

say "3. files, and a cant that runs"
# AlmaLinux's container image has coreutils-single, whose cat is a shebang script, which a
# cant can't be yet: the full coreutils, as on an installed system.
case "$IMAGE" in
  almalinux:*) dnf -y -q swap coreutils-single coreutils >/dev/null ;;
esac
test "$(readlink /usr/bin/canx)" = cant
# The man pages from the package's file list: container images often leave /usr/share/man
# out of what they install (Tumbleweed's excludedocs, Ubuntu's minimized images).
case $pm in
  apt) files() { dpkg -L cantainer; } ;;
  *) files() { rpm -ql cantainer; } ;;
esac
for man in cant.1 canx.1; do
  files | grep -q "/usr/share/man/man1/$man" || { echo "install-test: the package has no $man" >&2; exit 1; }
done
test -f /usr/share/bash-completion/completions/cant
test -f /usr/share/cantainer/cant-seccomp.json && test -f /usr/share/cantainer/apparmor/cant
test -d /etc/cantainer/cants
canx --help >/dev/null
cant check || true
work=$(mktemp -d) && cd "$work"
echo hello > notes.txt
test "$(cant run cat notes.txt)" = hello
# A protected path, refused even when named on the command line (a named file is granted, so
# /etc/shadow, which root may read, proves nothing here).
mkdir -p "$HOME/.ssh" && echo secret > "$HOME/.ssh/id_test"
if cant run cat "$HOME/.ssh/id_test" > out.txt 2> err.txt; then
  echo "install-test: a cant read ~/.ssh" >&2; exit 1
fi
rm -f "$HOME/.ssh/id_test"
grep -q "can't" err.txt || { cat err.txt; echo "install-test: no denial message" >&2; exit 1; }
cd / && rm -rf "$work"

say "4. removed"
remove
if [ -e /usr/bin/cant ] || [ -e /usr/bin/canx ]; then
  echo "install-test: cant is still installed" >&2; exit 1
fi
echo "$IMAGE $arch: upgraded to OBS's cantainer $V, ran a cant, removed"
