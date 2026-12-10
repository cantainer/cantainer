#!/usr/bin/env bash
# Phase 6.1 spike: the same checks on every environment (design/NETWORK-ALLOWLIST.md §10).
#
#   run-matrix.sh SPIKE [CANT]
#
# SPIKE is a built netns-spike binary; CANT (optional) a cant binary for the launch-cost and
# nested-exec checks. Needs curl and getent. Prints a results block; exit 0 even when a check
# fails, so every check runs (the block says which failed).
set -uo pipefail

spike=${1:?usage: run-matrix.sh SPIKE [CANT]}
cant=${2:-}
log=$(mktemp)
cd "$(mktemp -d)"

say() { printf '%s\n' "$*"; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
# Mean wall time of 200 runs of a command, in microseconds.
mean_us() {
  local t0
  t0=$(date +%s%N)
  for _ in $(seq 200); do "$@" >/dev/null 2>&1; done
  echo $(( ($(date +%s%N) - t0) / 200000 ))
}

say "== probe"
"$spike" probe --repeat 200
usable=$?

if [ "$usable" -eq 0 ]; then
  say "== proxy"
  code=$("$spike" run --allow example.com --log "$log" -- curl -sS -o /dev/null -w '%{http_code}' https://example.com)
  say "allowed host (example.com): HTTP $code"
  code=$("$spike" run --allow example.com --log "$log" -- curl -sS -o /dev/null -w '%{http_code}' https://example.org 2>/dev/null)
  say "host not allowed (example.org): HTTP $code (000 = refused by the proxy)"
  t=$(date +%s%N)
  "$spike" run --allow example.com --log "$log" -- curl -sS --noproxy '*' -o /dev/null --connect-timeout 20 https://example.com 2>/dev/null
  say "no proxy, by name: exit $? after $(ms_since "$t") ms"
  t=$(date +%s%N)
  "$spike" run --allow example.com --log "$log" -- curl -sS --noproxy '*' -o /dev/null --connect-timeout 20 https://1.1.1.1 2>/dev/null
  say "no proxy, by IP: exit $? after $(ms_since "$t") ms"
  "$spike" run --allow example.com --log "$log" -- getent hosts example.com >/dev/null
  say "DNS inside: getent exit $? (2 = no answer)"
  say "proxy log:"
  sed 's/^/  /' "$log"

  say "== churn"
  "$spike" churn 1000
  "$spike" churn 1000 --parallel 8

  say "== abstract Unix sockets"
  "$spike" abstract

  if [ -n "$cant" ]; then
    say "== cant inside the namespace"
    "$spike" run --allow example.com -- "$cant" run cat /etc/os-release >/dev/null
    say "cant run cat inside: exit $?"
    say "mean of 200: cat $(mean_us cat /dev/null) us; cant run cat $(mean_us "$cant" run cat /dev/null) us; spike + cant run cat $(mean_us "$spike" run --allow example.com -- "$cant" run cat /dev/null) us"
  fi
fi
say "== done"
