#!/usr/bin/env bash
# Has Cantainer been built with Nix from this commit? For dev/release.sh, before the tag.
#
#   run=$(dev/nix-check.sh start COMMIT)   the commit's nix.yml run, started now if it needs one
#   dev/nix-check.sh wait RUN              0 once its Linux jobs passed, 1 when one didn't
#
# nix.yml runs by itself only when the Nix files or Cargo.lock change, so a release asks for it.
# Only the Linux jobs decide: macOS runners are often missing, and one must not hold up a release.
# COMMIT must be the head of main, where a run is started.
set -euo pipefail

usage() { echo "usage: dev/nix-check.sh start COMMIT | wait RUN" >&2; exit 2; }
say() { echo "nix-check: $*" >&2; }
poll="${NIX_CHECK_POLL:-30}"         # seconds between questions
limit="${NIX_CHECK_LIMIT:-120}"      # questions before giving up (an hour)
jobs="build (ubuntu-latest)
build (ubuntu-24.04-arm)
nur (ubuntu-latest)
nur (ubuntu-24.04-arm)"

# The run's Linux jobs: passed, failed (which ones), or pending. GitHub not answering is pending.
linux_verdict() { # linux_verdict RUN
  local answer status job line verdict=passed
  answer="$(gh run view "$1" --json status,jobs \
    --jq '"run\t\(.status)\t", (.jobs[] | "\(.name)\t\(.status)\t\(.conclusion)")' 2>/dev/null)" \
    || { echo pending; return; }
  status="$(sed -n '1s/^run	\(.*\)	$/\1/p' <<< "$answer")"
  while IFS= read -r job; do
    line="$(grep -F "$job	" <<< "$answer" | head -n1 || true)"
    case "$line" in
      *"	completed	success") ;;
      *"	completed	"*) echo "failed: $job, ${line##*	}"; return ;;
      "") # Not listed: not created yet, or never will be.
        if [ "$status" = completed ]; then echo "failed: $job didn't run"; return; fi
        verdict=pending ;;
      *) verdict=pending ;;
    esac
  done <<< "$jobs"
  echo "$verdict"
}

newest_run() { # newest_run COMMIT
  gh run list --workflow nix.yml --commit "$1" --limit 1 --json databaseId --jq '.[0].databaseId // empty' 2>/dev/null || true
}

case "${1:-}" in
  start)
    commit="${2:-}"
    [ -n "$commit" ] || usage
    before="$(newest_run "$commit")"
    if [ -n "$before" ]; then
      verdict="$(linux_verdict "$before")"
      case "$verdict" in
        failed*) say "run $before $verdict; starting another" ;;
        *) say "run $before: $verdict"; echo "$before"; exit 0 ;;
      esac
    fi
    gh workflow run nix.yml --ref main >/dev/null || { say "couldn't start nix.yml"; exit 1; }
    for _ in $(seq 1 30); do
      run="$(newest_run "$commit")"
      if [ -n "$run" ] && [ "$run" != "$before" ]; then
        say "run $run started"; echo "$run"; exit 0
      fi
      sleep "${NIX_CHECK_START_POLL:-5}"
    done
    say "nix.yml didn't start on $commit"
    exit 1
    ;;
  wait)
    run="${2:-}"
    [ -n "$run" ] || usage
    for _ in $(seq 1 "$limit"); do
      verdict="$(linux_verdict "$run")"
      case "$verdict" in
        passed) say "run $run: built and tested on both Linux platforms"; exit 0 ;;
        failed*) say "run $run $verdict"; exit 1 ;;
      esac
      sleep "$poll"
    done
    say "run $run: still not done; giving up"
    exit 1
    ;;
  *) usage ;;
esac
