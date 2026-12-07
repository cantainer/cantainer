#!/usr/bin/env bash
# Install the npm packages packaging/npm.sh wrote and use them as a user would, on this Linux
# machine (a container needs seccomp unconfined, as in CI):
#
#   packaging/npm-test.sh VERSION OUT
#
# Checks: `canx` and `cant` start (argv0 reaches the binary), the sandbox works and refuses a
# protected path, exit statuses pass through, a nested `cant` inside a cant finds the binary
# rather than the launcher, and `npm exec` (what `npx` runs) works from the packed files.
set -euo pipefail

version="${1:?usage: packaging/npm-test.sh VERSION OUT}"
out="$(cd "${2:?missing OUT}" && pwd)"
case "$(uname -m)" in
x86_64) cpu=x64 ;;
aarch64) cpu=arm64 ;;
*) echo "npm-test: no package for $(uname -m)" >&2; exit 1 ;;
esac
main="$out/cantainer-canx-$version.tgz"
platform="$out/cantainer-canx-linux-$cpu-$version.tgz"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
step() { echo "npm-test: $*"; }
fail() { echo "npm-test: FAILED: $*" >&2; exit 1; }

# A home of our own, with a secret in it, and a project directory.
export HOME="$work/home" npm_config_cache="$work/npm-cache" npm_config_update_notifier=false
mkdir -p "$HOME/.ssh" "$work/proj" "$work/install"
echo "PRIVATE KEY" > "$HOME/.ssh/id_rsa"
echo hello > "$work/proj/notes.txt"

step "npm install $(basename "$main") $(basename "$platform")"
(cd "$work/install" && npm init -y > /dev/null &&
  npm install --no-save --no-audit --no-fund --loglevel=error "$main" "$platform")
bin="$work/install/node_modules/.bin"
cd "$work/proj"

step "canx and cant start as themselves"
"$bin/cant" --version | grep -qx "cant $version" || fail "cant --version: $("$bin/cant" --version)"
"$bin/canx" --version | grep -q "$version" || fail "canx --version"
"$bin/canx" --help | grep -q "^Usage: canx" || fail "canx --help doesn't say Usage: canx"
"$bin/cant" check > /dev/null || fail "cant check"

step "the sandbox: a named file, a protected one, exit statuses"
[ "$("$bin/cant" run cat notes.txt)" = hello ] || fail "cant run cat notes.txt"
status=0
"$bin/cant" run cat "$HOME/.ssh/id_rsa" > /dev/null 2>&1 || status=$?
[ "$status" = 125 ] || fail "reading ~/.ssh/id_rsa: exit $status, expected 125"
status=0
"$bin/cant" run cat missing.txt 2> /dev/null || status=$?
[ "$status" = 1 ] || fail "cat of a missing file: exit $status, expected 1"

step "a nested cant finds the binary, not the launcher"
nested="$("$bin/cant" run agent-sh -c 'command -v cant; cant run cat notes.txt')"
printf '%s\n' "$nested" | grep -q "/node_modules/@cantainer/canx-linux-$cpu/bin/cant$" ||
  fail "nested: $nested"
printf '%s\n' "$nested" | grep -qx hello || fail "nested: $nested"

step "npm exec (npx) from the packed files"
got="$(npm exec --yes --package="$main" --package="$platform" -- canx --version)"
printf '%s\n' "$got" | grep -q "$version" || fail "npm exec canx --version: $got"

step "all passed ($(uname -m), node $(node --version), npm $(npm --version))"
