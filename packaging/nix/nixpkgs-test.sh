#!/usr/bin/env bash
# Tests for packaging/nix/nixpkgs.sh: what it writes into a checkout, and what it refuses. nix.yml
# evaluates and builds the result in the real Nixpkgs.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }
nixpkgs() { "$root/packaging/nix/nixpkgs.sh" "$@"; }

# checkout DIR: the two lists, as Nixpkgs writes them.
checkout() {
  mkdir -p "$1/nixos/tests" "$1/maintainers"
  cat > "$1/nixos/tests/all-tests.nix" <<'NIX'
let
  callTest = x: x;
  discoverTests = x: x;
in
{
  caddy = runTest ./caddy.nix;
  canaille = runTest ./canaille.nix;
  cassandra = runTest {
    imports = [ ./cassandra.nix ];
  };
  zfs = runTest ./zfs.nix;
}
NIX
  cat > "$1/maintainers/maintainer-list.nix" <<'NIX'
{
  Arian = {
    name = "A";
  };
  arichtman = {
    name = "B";
  };
  arikgrahl = {
    name = "C";
  };
}
NIX
}
# refused DIR WHY: it fails, says WHY and changes nothing.
refused() {
  cp -R "$1" "$work/before"
  if out=$(nixpkgs "$1" 2>&1); then fail "took a checkout where $2"; fi
  grep -qF -- "$2" <<< "$out" || fail "another reason than '$2': $out"
  diff -r "$work/before" "$1" || fail "a refusal wrote something"
  rm -rf "$work/before"
}

checkout "$work/a"
checkout "$work/plain"
nixpkgs "$work/a" > /dev/null
cmp "$root/packaging/nix/nixpkgs/package.nix" "$work/a/pkgs/by-name/ca/cantainer/package.nix" || fail "package.nix"
cmp "$root/packaging/nix/nixpkgs/test.nix" "$work/a/nixos/tests/cantainer.nix" || fail "test.nix"
ok "the package and its test are ours"

added() { diff "$work/plain/$1" "$work/a/$1" | sed -n 's/^> //p'; }
removed() { diff "$work/plain/$1" "$work/a/$1" | grep '^<' || true; }
tests=nixos/tests/all-tests.nix people=maintainers/maintainer-list.nix
[ -z "$(removed $tests)$(removed $people)" ] || fail "a line was lost"
[ "$(added $tests)" = "  cantainer = runTest ./cantainer.nix;" ] || fail "the test's line"
[ "$(grep -A1 '^  canaille' "$work/a/$tests" | tail -n1)" = "$(added $tests)" ] || fail "the test's place"
[ "$(added $people | head -n1)" = "  arieradle = {" ] || fail "the maintainer"
[ "$(grep -A5 '^  arieradle' "$work/a/$people" | tail -n1)" = "  arikgrahl = {" ] || fail "the maintainer's place"
if grep -qi 'email\|@' <<< "$(added $people)"; then fail "an email address"; fi
ok "the lists get one entry each, in order, without an email address"

refused "$work/a" "already exists"
checkout "$work/b"
sed 's/arikgrahl/arieradle/' "$work/b/$people" > "$work/list" && mv "$work/list" "$work/b/$people"
refused "$work/b" "already has arieradle"
checkout "$work/c"
printf '{ }\n' > "$work/c/$tests"
refused "$work/c" "isn't a sorted list"
mkdir "$work/d"
refused "$work/d" "can't read"
ok "a second run, a known maintainer and changed or missing lists are refused, and nothing is written"

echo "nixpkgs-test: $passed passed"
