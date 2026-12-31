#!/usr/bin/env bash
# Tests for packaging/nix/watch.sh's wait for NUR, with files instead of GitHub's. nix-watch.yml
# exercises its installs.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }

export NUR_RAW="file://$work/raw" WATCH_POLL=0 WATCH_LIMIT=2
nur="$work/raw/nix-community/NUR/HEAD"
rev=0123456789012345678901234567890123456789
ours="$work/raw/cantainer/nur-packages/$rev/pkgs/cantainer"
mkdir -p "$nur" "$ours"
watch() { "$root/packaging/nix/watch.sh" "$@" 2> "$work/log"; }

echo '{"repos": {"mic92": {}}}' > "$nur/repos.json"
[ "$(watch nur 9.8.7)" = unlisted ] || fail "not listed"
ok "without Cantainer in NUR's list there is nothing to wait for"

echo '{"repos": {"cantainer": {}}}' > "$nur/repos.json"
echo '{"repos": {}}' > "$nur/repos.json.lock"
if watch nur 9.8.7; then fail "listed but not evaluated yet"; fi
grep -q 'it has nothing' "$work/log" || fail "the message: $(cat "$work/log")"
ok "listed but not offered yet is waited for, then an error"

echo "{\"repos\": {\"cantainer\": {\"rev\": \"$rev\"}}}" > "$nur/repos.json.lock"
echo '{"version": "9.8.6"}' > "$ours/release.json"
if watch nur 9.8.7; then fail "took the old version"; fi
grep -q 'it has 9.8.6' "$work/log" || fail "the message: $(cat "$work/log")"
echo '{"version": "9.8.7"}' > "$ours/release.json"
[ "$(watch nur 9.8.7)" = listed ] || fail "the new version"
ok "the version is the one NUR's lock points to"

rm "$nur/repos.json"
if watch nur 9.8.7; then fail "passed without an answer"; fi
if watch; then fail "took no words"; fi
if watch install x; then fail "took install without a version"; fi
ok "no answer, and wrong words, are errors"

echo "watch-test: $passed passed"
