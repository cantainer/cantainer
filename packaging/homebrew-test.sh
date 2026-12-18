#!/usr/bin/env bash
# Tests for packaging/homebrew.sh.
#
#   packaging/homebrew-test.sh                       # the formula's text, from fake tarballs
#                                                    # (ruby needed; Linux or macOS)
#   packaging/homebrew-test.sh --install VERSION DIST
#       macOS: the formula for DIST's real tarballs (the darwin one at least; missing Linux
#       ones are faked) installed through Homebrew from a temporary local tap, then run,
#       tested and removed. Leaves no tap behind; trust goes to a scratch trust store.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0

ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }
sha() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

if [ "${1:-}" = --install ]; then
  version="${2:?usage: packaging/homebrew-test.sh --install VERSION DIST}"
  dist="$(cd "${3:?missing DIST}" && pwd)"
  [ "$(uname -s)" = Darwin ] || fail "--install runs on macOS"
  for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    [ -f "$dist/cant-v$version-$target.tar.gz" ] || : > "$dist/cant-v$version-$target.tar.gz"
  done
  export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 XDG_CONFIG_HOME="$work/config"
  tap=cantainer-test/local
  formula="$tap/cantainer"
  cleanup() {
    brew uninstall --formula "$formula" > /dev/null 2>&1 || true
    brew untap "$tap" > /dev/null 2>&1 || true
    rm -rf "$work"
  }
  trap cleanup EXIT
  brew tap-new --no-git "$tap" > /dev/null
  HOMEBREW_URL_BASE="file://$dist" "$root/packaging/homebrew.sh" "$version" "$dist" \
    > "$(brew --repository "$tap")/Formula/cantainer.rb"
  # A tap of one's own isn't trusted by default (Homebrew 7); this store is the scratch one.
  brew trust --formula "$formula" > /dev/null
  brew install --formula "$formula"
  ok "brew install"
  bin="$(brew --prefix)/bin"
  "$bin/cant" --version | grep -qx "cant $version" || fail "cant --version"
  "$bin/canx" --version | grep -qx "canx $version" || fail "canx --version"
  ok "cant and canx on Homebrew's PATH"
  "$bin/cant" check
  printf 'hello\n' > "$work/notes.txt"
  [ "$(cd "$work" && "$bin/cant" run cat notes.txt)" = hello ] || fail "a cant runs"
  ok "cant check passes and a cant runs"
  brew test "$formula"
  ok "brew test"
  [ -f "$(brew --prefix)/share/zsh/site-functions/_cant" ] || fail "zsh completion"
  ls "$(brew --prefix cantainer)/share/man/man1/" | grep -q '^cant\.1' || fail "man page"
  ok "completions and man pages"
  brew uninstall --formula "$formula" > /dev/null
  [ ! -e "$bin/cant" ] || fail "uninstalled"
  ok "brew uninstall"
  echo "homebrew-test: $passed passed"
  exit 0
fi

# Fake release tarballs: hashes are all homebrew.sh reads.
version=9.8.7
dist="$work/dist"
mkdir -p "$dist"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin; do
  printf 'fake %s\n' "$target" > "$dist/cant-v$version-$target.tar.gz"
done
url="https://github.com/cantainer/cantainer/releases/download/v$version"

f="$work/with-darwin.rb"
"$root/packaging/homebrew.sh" "$version" "$dist" > "$f"
ruby -c "$f" > /dev/null || fail "the formula with a darwin build is Ruby"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin; do
  grep -q "url \"$url/cant-v$version-$target.tar.gz\"" "$f" || fail "names $target"
  grep -q "sha256 \"$(sha "$dist/cant-v$version-$target.tar.gz")\"" "$f" || fail "hashes $target"
done
grep -q 'depends_on arch: :arm64' "$f" || fail "Apple silicon only"
grep -q 'depends_on macos: :sonoma' "$f" || fail "macOS 14 or later"
if grep -q 'depends_on :linux' "$f"; then fail "not Linux-only"; fi
# on_macos before on_linux, depends_on inside on_macos (brew audit --strict's order).
[ "$(grep -n '^  on_macos do' "$f" | cut -d: -f1)" -lt "$(grep -n '^  on_linux do' "$f" | cut -d: -f1)" ] ||
  fail "on_macos comes first"
ok "a release with a darwin build: Linux and Apple silicon, macOS 14+"

rm "$dist/cant-v$version-aarch64-apple-darwin.tar.gz"
f="$work/linux-only.rb"
"$root/packaging/homebrew.sh" "$version" "$dist" > "$f"
ruby -c "$f" > /dev/null || fail "the Linux-only formula is Ruby"
if grep -q 'apple-darwin\|on_macos' "$f"; then fail "no macOS in a release without a darwin build"; fi
grep -q '^  depends_on :linux' "$f" || fail "Linux-only"
ok "a release without a darwin build (before 0.0.45): Linux only, as before"

HOMEBREW_URL_BASE="file://$work/local" "$root/packaging/homebrew.sh" "$version" "$dist" > "$work/local.rb"
grep -q "url \"file://$work/local/cant-v$version-x86_64-unknown-linux-musl.tar.gz\"" "$work/local.rb" ||
  fail "HOMEBREW_URL_BASE"
ok "HOMEBREW_URL_BASE replaces the download URL"

if "$root/packaging/homebrew.sh" "$version" "$work/empty" > /dev/null 2>&1; then
  fail "missing tarballs are an error"
fi
ok "missing Linux tarballs are an error"

echo "homebrew-test: $passed passed"
