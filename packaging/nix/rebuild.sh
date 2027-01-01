#!/usr/bin/env bash
# Builds a Nix package twice and compares the two, bit by bit (design/NIX.md, "Reproducible").
#
#   packaging/nix/rebuild.sh REPORT NIX_BUILD_ARGS...     (such as REPORT .#cantainer)
#
# 0: identical. 1: they differ, and REPORT (a text file) says where. 2: a build failed, which
# says nothing about reproducibility.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: packaging/nix/rebuild.sh REPORT NIX_BUILD_ARGS..." >&2; exit 2; }
root="$(cd "$(dirname "$0")/../.." && pwd)"
report="$1"
shift

out="$(nix build --no-link --print-out-paths --print-build-logs "$@")" || exit 2
echo "rebuild: first build: $out ($(nix-store --query --hash "$out"))"
# --keep-failed keeps a second build that differs, as $out.check.
if nix build --no-link --rebuild --keep-failed "$@"; then
  echo "rebuild: the second build is identical"
  exit 0
fi
if [ ! -e "$out.check" ]; then
  echo "rebuild: the second build failed" >&2
  exit 2
fi
echo "rebuild: the two builds differ; comparing them" >&2
diffoscope="$(nix build --no-link --print-out-paths --inputs-from "$root" "nixpkgs#diffoscopeMinimal^out")"
"$diffoscope/bin/diffoscope" --text "$report" "$out" "$out.check" || true
head -n 60 "$report" >&2
exit 1
