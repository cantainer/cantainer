#!/usr/bin/env bash
# Build .deb and .rpm packages from the release tarballs.
#
#   packaging/packages.sh VERSION DISTDIR
#
# Reads DISTDIR/cant-vVERSION-{x86_64,aarch64}-unknown-linux-musl.tar.gz (from tarball.sh)
# and writes cantainer_VERSION-1_{amd64,arm64}.deb and cantainer-VERSION-1.{x86_64,aarch64}.rpm
# next to them. Uses only dpkg-deb and rpmbuild, so no packaging tool is downloaded.
#
# ARCHES (default "x86_64 aarch64") picks the architectures, e.g. ARCHES=x86_64 in CI.
#
# Both formats ship cant-seccomp.json (Docker: --security-opt seccomp=...) and the AppArmor
# profile in /usr/share/cantainer. The .deb's postinst copies the profile to
# /etc/apparmor.d/cant and loads it where AppArmor 4 is in use (Ubuntu 24.04+ allows user
# namespaces, which network allow lists need, only to programs with a profile); postrm unloads
# and deletes it.
#
# When SIGNING_KEY_FPR is set, the .rpm files are signed with that key from the GnuPG keyring.
# (APT signs the repository metadata, not the .deb files; see update-repos.sh.)
set -euo pipefail
umask 022

version="${1:?usage: packaging/packages.sh VERSION DISTDIR}"
dist="$(cd "${2:?missing DISTDIR}" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"

# Package managers sort pre-releases before the release only with `~` (1.0.0~rc.1 < 1.0.0).
pkgversion="${version//-/\~}"
release=1
maintainer="Arie Radle <arie.radle@gmail.com>"
summary="Run every executable as a least-privilege capsule"
homepage="https://github.com/cantainer/cantainer"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Stage the file tree a package installs: binary, docs, licenses.
stage() { # stage SRC DEST ZSHDIR (Debian and Fedora look for zsh completions in different places)
  local src="$1" dest="$2" zshdir="$3"
  install -Dm755 "$src/cant" "$dest/usr/bin/cant"
  ln -s cant "$dest/usr/bin/canx"
  local c
  for c in cant canx; do
    install -Dm644 "$src/completions/$c.bash" "$dest/usr/share/bash-completion/completions/$c"
    install -Dm644 "$src/completions/_$c" "$dest$zshdir/_$c"
    install -Dm644 "$src/completions/$c.fish" "$dest/usr/share/fish/vendor_completions.d/$c.fish"
  done
  install -Dm644 -t "$dest/usr/share/man/man1" "$src"/man/*.1.gz
  install -dm755 "$dest/etc/cantainer/cants"
  install -Dm644 "$root/packaging/apparmor/cant" "$dest/usr/share/cantainer/apparmor/cant"
  install -Dm644 "$root/dist/cant-seccomp.json" "$dest/usr/share/cantainer/cant-seccomp.json"
  install -Dm644 -t "$dest/usr/share/doc/cantainer" "$src/README.md" "$src/CHANGELOG.md"
  install -Dm644 -t "$dest/usr/share/licenses/cantainer" "$src/LICENSE-MIT" "$src/LICENSE-APACHE"
}

build_deb() { # build_deb SRC DEBARCH
  local src="$1" arch="$2" pkg="$work/deb-$2"
  stage "$src" "$pkg" /usr/share/zsh/vendor-completions
  # Debian policy wants the license text in /usr/share/doc/PACKAGE/copyright.
  {
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: cantainer"
    echo "Source: $homepage"
    echo
    echo "Files: *"
    echo "Copyright: The Cantainer authors"
    echo "License: MIT or Apache-2.0"
    echo
    echo "License: MIT"
    sed 's/^$/./; s/^/ /' "$src/LICENSE-MIT"
    echo
    echo "License: Apache-2.0"
    echo " On Debian systems, the full text is in /usr/share/common-licenses/Apache-2.0."
  } > "$pkg/usr/share/doc/cantainer/copyright"
  chmod 0644 "$pkg/usr/share/doc/cantainer/copyright"
  local size
  size="$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)"
  mkdir -p "$pkg/DEBIAN"
  find "$pkg" -type d -exec chmod 0755 {} +
  cat > "$pkg/DEBIAN/control" <<EOF
Package: cantainer
Version: $pkgversion-$release
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $size
Section: utils
Priority: optional
Homepage: $homepage
Description: $summary
 Cantainer runs a program as a "cant": it can touch only what its manifest
 declares and the files named on its command line. The kernel enforces this
 with Landlock and seccomp. No daemon, no root. Installs the \`cant\` and
 \`canx\` commands.
EOF
  cat > "$pkg/DEBIAN/postinst" <<'EOF'
#!/bin/sh
# Network allow lists need user namespaces; Ubuntu 24.04+ allows them only to programs with an
# AppArmor profile. Load cant's where AppArmor 4 is in use (an ABI 4.0 profile doesn't parse on
# AppArmor 3, which doesn't restrict user namespaces anyway). Never fail the install over it:
# without the profile, cant warns and limits allow lists to their ports.
set -e
if [ "$1" = configure ] \
  && [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] \
  && [ -e /etc/apparmor.d/abi/4.0 ] \
  && command -v apparmor_parser >/dev/null 2>&1; then
  if ! { cp /usr/share/cantainer/apparmor/cant /etc/apparmor.d/cant \
    && apparmor_parser -r -W /etc/apparmor.d/cant; }; then
    echo "cantainer: couldn't load the AppArmor profile /etc/apparmor.d/cant;" \
      "cant will warn that network allow lists' hosts aren't enforced" >&2
  fi
fi
exit 0
EOF
  cat > "$pkg/DEBIAN/postrm" <<'EOF'
#!/bin/sh
# Unload and delete the AppArmor profile postinst installed (kept on upgrade).
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
  if [ -e /etc/apparmor.d/cant ]; then
    if command -v apparmor_parser >/dev/null 2>&1; then
      apparmor_parser -R /etc/apparmor.d/cant 2>/dev/null || true
    fi
    rm -f /etc/apparmor.d/cant
  fi
fi
exit 0
EOF
  chmod 0755 "$pkg/DEBIAN/postinst" "$pkg/DEBIAN/postrm"
  find "$pkg" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
  dpkg-deb --root-owner-group -Zxz --build "$pkg" "$dist/cantainer_${pkgversion}-${release}_${arch}.deb" >/dev/null
}

build_rpm() { # build_rpm SRC RPMARCH
  local src="$1" arch="$2" top="$work/rpm-$2"
  mkdir -p "$top"/{SPECS,RPMS,BUILD,BUILDROOT}
  cat > "$top/SPECS/cantainer.spec" <<EOF
Name:           cantainer
Version:        $pkgversion
Release:        $release
Summary:        $summary
License:        MIT OR Apache-2.0
URL:            $homepage
# A static binary: no library dependencies, nothing to strip or split out.
AutoReqProv:    no
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%description
Cantainer runs a program as a "cant": it can touch only what its manifest
declares and the files named on its command line. The kernel enforces this
with Landlock and seccomp. No daemon, no root. Installs the \`cant\` and
\`canx\` commands.

%install
mkdir -p %{buildroot}
cp -a $top/stage/. %{buildroot}/

%files
/usr/bin/cant
/usr/bin/canx
%dir /etc/cantainer
%dir /etc/cantainer/cants
/usr/share/bash-completion/completions/cant
/usr/share/bash-completion/completions/canx
/usr/share/zsh/site-functions/_cant
/usr/share/zsh/site-functions/_canx
/usr/share/fish/vendor_completions.d/cant.fish
/usr/share/fish/vendor_completions.d/canx.fish
/usr/share/man/man1/cant*.1.gz
/usr/share/man/man1/canx.1.gz
/usr/share/cantainer
%doc /usr/share/doc/cantainer
%license /usr/share/licenses/cantainer
EOF
  stage "$src" "$top/stage" /usr/share/zsh/site-functions
  find "$top/stage" -type d -exec chmod 0755 {} +
  rpmbuild --quiet -bb --target "$arch-linux" \
    --define "_topdir $top" \
    --define "_buildhost reproducible" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    "$top/SPECS/cantainer.spec"
  cp "$top/RPMS/$arch/cantainer-$pkgversion-$release.$arch.rpm" "$dist/"
}

for arch in ${ARCHES:-x86_64 aarch64}; do
  case "$arch" in x86_64) debarch=amd64 ;; aarch64) debarch=arm64 ;; esac
  name="cant-v$version-$arch-unknown-linux-musl"
  tar -xzf "$dist/$name.tar.gz" -C "$work"
  build_deb "$work/$name" "$debarch"
  build_rpm "$work/$name" "$arch"
done

if [ -n "${SIGNING_KEY_FPR:-}" ]; then
  # rpm 6 (Ubuntu 26.04 runners) signs in its new header tag only, which rpm 4 (Fedora 42, RHEL
  # 9 and 10, openSUSE) doesn't read: dnf there said "The package is not signed" (0.0.20-0.0.21).
  # --rpmv4 adds the legacy signature; rpm 4.18 doesn't know the option and makes only that one.
  legacy=()
  if rpmsign --help 2>&1 | grep -q -- --rpmv4; then legacy=(--rpmv4); fi
  rpmsign --addsign "${legacy[@]}" --define "_gpg_name $SIGNING_KEY_FPR" \
    "$dist"/cantainer-"$pkgversion"-"$release".*.rpm >/dev/null
  for f in "$dist"/cantainer-"$pkgversion"-"$release".*.rpm; do
    if [ "$(rpm -qp --qf '%{RSAHEADER:pgpsig}' "$f")" = "(none)" ]; then
      echo "packages: $f has no rpm v4 signature (rpm 4 would call it unsigned)" >&2
      exit 1
    fi
  done
fi

ls -1 "$dist"/cantainer[_-]"$pkgversion"*
