#!/usr/bin/env bash
# Tests for packaging/nix/nur.sh: the files it writes, and what it refuses. nix.yml evaluates and
# builds them.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }
nur() { "$root/packaging/nix/nur.sh" "$@"; }

mkdir "$work/dist"
printf 'fake 1\n' > "$work/dist/cantainer-9.8.7.tar.xz"
printf 'fake 2\n' > "$work/dist/cantainer-9.8.8.tar.xz"
out="$work/out"
json() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$out/pkgs/cantainer/release.json" "$1"; }

nur 9.8.7 "$work/dist" "$out"
[ "$(json version)" = 9.8.7 ] || fail "version"
[ "$(json url)" = https://github.com/cantainer/cantainer/releases/download/v9.8.7/cantainer-9.8.7.tar.xz ] || fail "url"
[ "$(json sha256)" = "$(python3 -I -c 'import hashlib; print(hashlib.sha256(b"fake 1\n").hexdigest())')" ] || fail "sha256"
ok "release.json names the release, its tarball and the hash"

cmp "$root/packaging/nix/package.nix" "$out/pkgs/cantainer/package.nix" || fail "package.nix"
cmp "$root/LICENSE-MIT" "$out/LICENSE" || fail "LICENSE"
[ "$(cd "$out" && find . -type f | LC_ALL=C sort | tr '\n' ' ')" = \
  "./.github/workflows/build.yml ./LICENSE ./README.md ./check.sh ./default.nix ./pkgs/cantainer/package.nix ./pkgs/cantainer/release.json " ] || fail "files"
[ -x "$out/check.sh" ] || fail "check.sh runs"
ok "the package is the flake's, and nothing else is written"

nur 9.8.8 "$work/dist" "$out"
[ "$(json version)" = 9.8.8 ] || fail "updated"
cp -R "$out" "$work/before"
nur 9.8.8 "$work/dist" "$out"
diff -r "$work/before" "$out" || fail "written twice"
ok "an existing copy is updated, and writing it again changes nothing"

for version in 9.8.7-rc.1 v9.8.7 9.8 '9.8.7"'; do
  if nur "$version" "$work/dist" "$work/refused" 2> /dev/null; then fail "took version $version"; fi
done
if nur 1.2.3 "$work/dist" "$work/refused" 2> /dev/null; then fail "took a missing tarball"; fi
[ ! -e "$work/refused" ] || fail "a refusal wrote something"
ok "pre-releases, other words and a missing tarball are refused, and write nothing"

echo "nur-test: $passed passed"
