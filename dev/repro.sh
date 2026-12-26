#!/bin/sh
# Builds a Canfile (CANFILE, default dev/repro/Canfile) for PLATFORM (default: this machine's)
# and writes the can's manifest digest to $1 (default digest.txt). CI runs it on Ubuntu and in
# a Fedora container, and macos.yml for darwin on Linux and on a Mac, and requires the same
# digest: a can must be the same wherever it's built (docs/reference/canfile.md §4.4, §6).
set -eu
CANT=${CANT:-cant}
CANFILE=${CANFILE:-dev/repro/Canfile}
out=${1:-digest.txt}
dir=$(mktemp -d)
set -- "$CANFILE" -o "$dir/repro.can"
if [ -n "${PLATFORM:-}" ]; then set -- "$@" --platform "$PLATFORM"; fi
# Not `| tee`: a pipeline's status is tee's, so a failed build would pass with no digest.
status=0
"$CANT" build "$@" > "$dir/log" || status=$?
cat "$dir/log"
if [ "$status" -ne 0 ]; then
    echo "repro: the build failed (exit $status)" >&2
    exit 1
fi
if grep -q 'not reproducible' "$dir/log"; then
    echo "repro: the build says it isn't reproducible" >&2
    exit 1
fi
digest=$(grep -o 'manifest sha256:[0-9a-f]*' "$dir/log" | cut -d' ' -f2)
if [ -z "$digest" ]; then
    echo "repro: the build printed no manifest digest" >&2
    exit 1
fi
printf '%s\n' "$digest" > "$out"
echo "repro: $digest"
