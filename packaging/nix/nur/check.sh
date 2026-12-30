#!/usr/bin/env bash
# Checks this repository on the current machine: NUR's evaluation, the build with its tests, and
# a cant that reads the file it was given and nothing else. Needs Nix with <nixpkgs> on NIX_PATH.
set -euo pipefail
cd "$(dirname "$0")"
version=$(sed -n 's/^ *"version": "\(.*\)",*$/\1/p' pkgs/cantainer/release.json)

# As NUR evaluates every repository (its ci/nur/eval.py): no network and no file outside this
# directory and Nixpkgs. Stricter in one thing: nothing is built during the evaluation either.
evaluated=$(nix-env -f . -qa '*' --meta --xml --drv-path --show-trace \
  --option restrict-eval true --option allow-import-from-derivation false \
  -I nixpkgs="$(nix-instantiate --find-file nixpkgs)" -I "$PWD")
grep -q "name=\"cantainer-$version\"" <<<"$evaluated" \
  || { echo "check: NUR wouldn't list cantainer-$version" >&2; echo "$evaluated" >&2; exit 1; }
echo "check: evaluates as NUR does it"

bin=$(nix-build --no-out-link -A cantainer)/bin
[ "$("$bin/cant" --version)" = "cant $version" ]
[ "$("$bin/canx" --version)" = "canx $version" ]
echo "check: built, cant and canx are $version"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$bin/cant" check
cd "$work"
echo granted > notes.txt
echo hidden > other.txt
# `cat other.txt FILE`: only FILE, named on the command line, is granted.
cat > two.toml <<TOML
manifest_version = 1
name = "two"
version = "0.1.0"
[entrypoint]
path = "$(command -v cat)"
args = ["other.txt"]
[args]
operands = "r"
TOML
"$bin/cant" run --explain ./two.toml notes.txt
out=$("$bin/cant" run ./two.toml notes.txt 2>&1) || true
echo "$out"
grep -qx granted <<<"$out" || { echo "check: the cant couldn't read the file it was given" >&2; exit 1; }
if grep -qx hidden <<<"$out"; then echo "check: the cant read a file it wasn't given" >&2; exit 1; fi
echo "check: a cant reads the file it was given and nothing else"
