#!/bin/sh
# Installs Cantainer (`cant` and `canx`) on Linux (x86_64, aarch64) or a Mac with Apple
# silicon (macOS 14 or later), without root:
#
#   curl -fsSL https://cantainer.github.io/packages/install.sh | sh
#   curl -fsSL https://cantainer.github.io/packages/install.sh | sh -s -- --version 0.0.47
#
# Read it first if you like (it's short):
#
#   curl -fsSLO https://cantainer.github.io/packages/install.sh && less install.sh && sh install.sh
#
# What it does: downloads the release's tarball for this machine and its SHA256SUMS from
# GitHub; with gpg, checks that SHA256SUMS is signed by Cantainer's package key (fingerprint
# below, the one https://cantainer.github.io/cantainer/latest/getting-started/install/ names);
# checks the tarball against SHA256SUMS; then runs the release's own `cant install`, which puts
# cant and canx in ~/.local/bin, and `cant check`. It never runs sudo unless you pass --system.
#
# Options (after `sh -s --` when piped):
#   --version V          a release (0.0.47) or `latest`; default: the release that published
#                        this script (CANT_VERSION also sets it)
#   --dir DIR            install there instead of ~/.local/bin (CANT_INSTALL_DIR also sets it)
#   --system             for every user: `sudo cant install --system` (/usr/local/bin, and on
#                        Ubuntu the AppArmor profile host allow lists need); as root (in a
#                        container) this is what happens anyway, without sudo
#   --require-signature  fail when gpg isn't installed, instead of checking the checksum only
#   --force              replace a newer cant
#   --help
#
# For tests only: CANT_INSTALL_TEST_BASE_URL (the releases' download URL),
# CANT_INSTALL_TEST_KEY_URL and CANT_INSTALL_TEST_KEY_FPR (another signing key),
# CANT_INSTALL_TEST_LATEST_URL (a script whose PUBLISHED_VERSION is `latest`).
#
# Everything runs from main, called on the last line: a download cut off halfway runs nothing.

set -eu

KEY_FPR=93B111A25A4873A32AFAEF6DDEC03DB83F0D540B
KEY_URL=https://cantainer.github.io/packages/signing-key.asc
RELEASES=https://github.com/cantainer/cantainer/releases
# `latest` is the release that published the script on the packages site (GitHub's API limits
# unauthenticated callers, and shared CI runners hit that limit).
LATEST_URL=https://cantainer.github.io/packages/install.sh
DOCS=https://cantainer.github.io/cantainer/latest/getting-started
# The release that published this script (written in by the release); `latest` from a checkout.
PUBLISHED_VERSION=@VERSION@

say() { printf 'install.sh: %s\n' "$*" >&2; }
fail() {
  say "$*"
  exit 1
}

usage() {
  sed -n '2,/^$/s/^# \{0,1\}//p' "$0" 2>/dev/null ||
    echo "usage: sh install.sh [--version V] [--dir DIR] [--system] [--require-signature] [--force]"
}

# fetch URL FILE: with curl (HTTPS only, TLS 1.2+) or wget, with retries.
fetch() {
  if [ "${downloader:-}" != curl ]; then
    wget -q -O "$2" "$1"
  elif $https_only; then
    curl -fsSL --proto =https --tlsv1.2 --retry 3 --retry-delay 2 -o "$2" "$1"
  else
    curl -fsSL --retry 3 --retry-delay 2 -o "$2" "$1"
  fi
}

# Runs a command as root: directly when this is root, else with sudo (only for --system).
as_root() {
  if [ "$(id -u)" = 0 ]; then
    "$@"
  else
    say "sudo $*"
    sudo "$@"
  fi
}

# The SHA-256 of a file, in hex.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | sed 's/^.*= *//'
  else
    fail "no sha256sum, shasum or openssl to check the download with"
  fi
}

main() {
  version="${CANT_VERSION:-}"
  dir="${CANT_INSTALL_DIR:-}"
  system=false
  require_sig=false
  force=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --version)
        [ $# -ge 2 ] || fail "--version needs a version (0.0.47, or latest)"
        version="$2"
        shift 2
        ;;
      --version=*)
        version="${1#--version=}"
        shift
        ;;
      --dir)
        [ $# -ge 2 ] || fail "--dir needs a directory"
        dir="$2"
        shift 2
        ;;
      --dir=*)
        dir="${1#--dir=}"
        shift
        ;;
      --system)
        system=true
        shift
        ;;
      --require-signature)
        require_sig=true
        shift
        ;;
      --force)
        force=--force
        shift
        ;;
      -h | --help)
        usage
        return 0
        ;;
      *) fail "unknown option '$1' (--help lists them)" ;;
    esac
  done

  # --- this machine ----------------------------------------------------------------------
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os/$arch" in
    Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
    Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
    Darwin/arm64) target=aarch64-apple-darwin ;;
    Darwin/*) fail "Cantainer runs on Macs with Apple silicon only; this one is $arch. Use a Linux VM." ;;
    Linux/*) fail "no Cantainer release for $arch (x86_64 and aarch64 only); see $DOCS/install/" ;;
    *) fail "Cantainer runs on Linux and macOS only, not $os (Windows: use WSL 2)" ;;
  esac

  if command -v curl >/dev/null 2>&1; then
    downloader=curl
  elif command -v wget >/dev/null 2>&1; then
    downloader=wget
  else
    fail "curl or wget is needed to download Cantainer"
  fi
  base="${CANT_INSTALL_TEST_BASE_URL:-$RELEASES/download}"
  key_url="${CANT_INSTALL_TEST_KEY_URL:-$KEY_URL}"
  key_fpr="${CANT_INSTALL_TEST_KEY_FPR:-$KEY_FPR}"
  latest_url="${CANT_INSTALL_TEST_LATEST_URL:-$LATEST_URL}"
  # HTTPS only, except where a test points at local files.
  if [ -n "${CANT_INSTALL_TEST_BASE_URL:-}" ]; then
    https_only=false
  else
    https_only=true
  fi

  tmp="$(mktemp -d 2>/dev/null || mktemp -d -t cantainer)"
  trap 'rm -rf "$tmp"' EXIT
  trap 'rm -rf "$tmp"; exit 130' INT TERM

  # --- the version -----------------------------------------------------------------------
  if [ -z "$version" ]; then
    case "$PUBLISHED_VERSION" in
      @*) version=latest ;;
      *) version="$PUBLISHED_VERSION" ;;
    esac
  fi
  version="${version#v}"
  if [ "$version" = latest ]; then
    fetch "$latest_url" "$tmp/latest.sh" || fail "couldn't find the latest release ($latest_url)"
    version="$(sed -n 's/^PUBLISHED_VERSION=//p' "$tmp/latest.sh" | head -n 1)"
  fi
  case "$version" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "'$version' is not a release version (0.0.47, or latest)" ;;
  esac
  case "$version" in
    *[!0-9.]*) fail "'$version' is not a release version (0.0.47, or latest)" ;;
  esac

  # --- download and check ----------------------------------------------------------------
  file="cant-v$version-$target.tar.gz"
  url="$base/v$version"
  say "downloading Cantainer $version for $target"
  for f in SHA256SUMS "$file"; do
    fetch "$url/$f" "$tmp/$f" ||
      fail "couldn't download $url/$f (is $version a release with a build for $target?)"
  done
  if command -v gpg >/dev/null 2>&1; then
    fetch "$url/SHA256SUMS.asc" "$tmp/SHA256SUMS.asc" || fail "couldn't download $url/SHA256SUMS.asc"
    fetch "$key_url" "$tmp/key.asc" || fail "couldn't download the signing key ($key_url)"
    GNUPGHOME="$tmp/gnupg"
    export GNUPGHOME
    mkdir -m 0700 "$GNUPGHOME"
    gpg --batch --quiet --import "$tmp/key.asc" 2>/dev/null || fail "couldn't read the signing key"
    # VALIDSIG ends with the primary key's fingerprint, also when a subkey signed.
    if ! gpg --batch --status-fd 1 --verify "$tmp/SHA256SUMS.asc" "$tmp/SHA256SUMS" 2>/dev/null |
      grep -Eq "^\[GNUPG:\] VALIDSIG .* $key_fpr\$"; then
      fail "SHA256SUMS of $version is not signed by Cantainer's key $key_fpr; nothing was installed"
    fi
    say "SHA256SUMS is signed by Cantainer's key $key_fpr"
  elif $require_sig; then
    fail "--require-signature: gpg isn't installed, so SHA256SUMS's signature can't be checked"
  else
    say "note: gpg isn't installed, so SHA256SUMS's signature wasn't checked (only that the"
    say "      download matches it); install gnupg and run this again to check it too"
  fi
  expected="$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS" | head -n 1)"
  [ -n "$expected" ] || fail "SHA256SUMS of $version doesn't list $file"
  actual="$(sha256 "$tmp/$file")"
  [ "$actual" = "$expected" ] || fail "$file doesn't match SHA256SUMS; nothing was installed"

  # --- install ---------------------------------------------------------------------------
  (cd "$tmp" && tar -xzf "$file") || fail "couldn't unpack $file"
  cant="$tmp/cant-v$version-$target/cant"
  got="$("$cant" --version 2>/dev/null || true)"
  [ "$got" = "cant $version" ] || fail "the download says '$got', not 'cant $version'"
  set --
  [ -n "$dir" ] && set -- --dir "$dir"
  [ -n "$force" ] && set -- "$@" "$force"
  # As root (a container, a Dockerfile's RUN) cant installs only for every user: --system.
  if [ "$(id -u)" = 0 ] && ! $system; then
    say "running as root: installing for every user (cant install --system)"
    system=true
  fi
  if $system; then
    if [ -n "$dir" ]; then as_root mkdir -p "$dir" || fail "couldn't create $dir"; fi
    as_root "$cant" install --system "$@" || fail "cant install --system failed"
    [ -n "$dir" ] || dir=/usr/local/bin
  else
    if [ -n "$dir" ]; then mkdir -p "$dir" || fail "couldn't create $dir"; fi
    "$cant" install "$@" || fail "cant install failed"
    [ -n "$dir" ] || dir="$HOME/.local/bin"
  fi

  # --- what this machine enforces --------------------------------------------------------
  if ! "$dir/cant" check; then
    say "cant is installed, but cants can't run here (above says why); see $DOCS/troubleshooting/"
    return 0
  fi
  if [ "$os" = Darwin ]; then
    say "next: $DOCS/macos/"
  else
    say "next: $DOCS/first-cant/"
  fi
}

main "$@"
