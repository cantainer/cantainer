#!/bin/sh
# Builds dev/repro/Canfile and writes the can's manifest digest to $1 (default digest.txt).
# CI runs it on Ubuntu and in a Fedora container and requires the same digest: a can must be
# the same wherever it's built (docs/reference/canfile.md §4.4, §6).
set -eu
CANT=${CANT:-cant}
out=${1:-digest.txt}
dir=$(mktemp -d)
"$CANT" build dev/repro/Canfile -o "$dir/repro.can" | tee "$dir/log"
grep -o 'manifest sha256:[0-9a-f]*' "$dir/log" | cut -d' ' -f2 > "$out"
if grep -q 'not reproducible' "$dir/log"; then
    echo "repro: the build says it isn't reproducible" >&2
    exit 1
fi
echo "repro: $(cat "$out")"
