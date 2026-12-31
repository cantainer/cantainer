#!/usr/bin/env bash
# Tests for dev/nix-check.sh, with a `gh` that answers from files.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }

# `run list` prints the newest run; `workflow run` makes run 200 the newest; `run view N` prints
# jobs-N, then jobs-N.next from the second question on.
mkdir "$work/bin"
cat > "$work/bin/gh" <<'GH'
#!/usr/bin/env bash
case "$1 $2" in
  "run list") cat "$FAKE/newest" ;;
  "workflow run") [ ! -e "$FAKE/refuse" ] && touch "$FAKE/started" && { [ -e "$FAKE/lost" ] || echo 200 > "$FAKE/newest"; } ;;
  "run view") cat "$FAKE/jobs-$3" || exit 1
    if [ -e "$FAKE/jobs-$3.next" ]; then mv "$FAKE/jobs-$3.next" "$FAKE/jobs-$3"; fi ;;
  *) exit 1 ;;
esac
GH
chmod +x "$work/bin/gh"
export PATH="$work/bin:$PATH" FAKE="$work/fake" NIX_CHECK_POLL=0 NIX_CHECK_START_POLL=0 NIX_CHECK_LIMIT=3
check() { "$root/dev/nix-check.sh" "$@"; }
reset() { rm -rf "$FAKE"; mkdir "$FAKE"; echo "$1" > "$FAKE/newest"; }
# jobs RUN STATUS X86 ARM NUR-X86 NUR-ARM MACOS, each "status conclusion"
jobs() {
  local file="$FAKE/jobs-$1"
  printf 'run\t%s\t\n' "$2" > "$file"
  local names=("build (macos-15)" "build (ubuntu-latest)" "build (ubuntu-24.04-arm)" "nur (ubuntu-latest)" "nur (ubuntu-24.04-arm)")
  local states=("$7" "$3" "$4" "$5" "$6") i
  for i in 0 1 2 3 4; do printf '%s\t%s\t%s\n' "${names[$i]}" "${states[$i]% *}" "${states[$i]#* }" >> "$file"; done
}
yes="completed success" no="completed failure" gone="completed cancelled" busy="in_progress "

reset 100
jobs 100 completed "$yes" "$yes" "$yes" "$yes" "$yes"
[ "$(check start abc 2>/dev/null)" = 100 ] && [ ! -e "$FAKE/started" ] || fail "a passed run"
check wait 100 2>/dev/null || fail "waiting for a passed run"
ok "a run that passed on the commit counts, and none is started"

jobs 100 completed "$yes" "$yes" "$yes" "$yes" "$gone"
[ "$(check start abc 2>/dev/null)" = 100 ] && [ ! -e "$FAKE/started" ] || fail "macOS cancelled"
jobs 100 queued "$yes" "$yes" "$yes" "$yes" "queued "
check wait 100 2>/dev/null || fail "waited for macOS"
ok "a missing macOS runner decides nothing"

jobs 100.next in_progress "$yes" "$yes" "$yes" "$yes" "$busy"; mv "$FAKE/jobs-100.next" "$work/next"
jobs 100 in_progress "$yes" "$busy" "$yes" "$yes" "$busy"; mv "$work/next" "$FAKE/jobs-100.next"
[ "$(check start abc 2>/dev/null)" = 100 ] && [ ! -e "$FAKE/started" ] || fail "a running run"
check wait 100 2>/dev/null || fail "waiting for a running run"
ok "a run still going is waited for, not started twice"

jobs 100 in_progress "$yes" "$busy" "$no" "$yes" "$busy"
out="$(check wait 100 2>&1)" && fail "passed a failure"
grep -q 'failed: nur (ubuntu-latest), failure' <<< "$out" || fail "names the job: $out"
jobs 200 queued "queued " "queued " "queued " "queued " "queued "
[ "$(check start abc 2>/dev/null)" = 200 ] && [ -e "$FAKE/started" ] || fail "a failed run"
ok "a failed Linux job fails at once, and another start tries again"

reset ""
jobs 200 queued "queued " "queued " "queued " "queued " "queued "
[ "$(check start abc 2>/dev/null)" = 200 ] || fail "no run yet"
if check wait 200 2>/dev/null; then fail "passed without an end"; fi
ok "without a run one is started; one that never ends is given up"

printf 'run\tcompleted\t\nbuild (ubuntu-latest)\tcompleted\tsuccess\n' > "$FAKE/jobs-200"
if check wait 200 2>/dev/null; then fail "passed with jobs missing"; fi
rm "$FAKE/jobs-200"
if check wait 200 2>/dev/null; then fail "passed without an answer"; fi
ok "jobs that never ran, or no answer from GitHub, don't pass"

reset ""; touch "$FAKE/refuse"
if check start abc > "$work/out" 2>/dev/null; then fail "couldn't start, but passed"; fi
reset ""; touch "$FAKE/lost"
if check start abc >> "$work/out" 2>/dev/null; then fail "started nothing, but passed"; fi
[ ! -s "$work/out" ] || fail "printed a run it doesn't have"
for args in "" "start" "wait" "stop 1"; do
  # shellcheck disable=SC2086 # words on purpose
  if check $args 2>/dev/null; then fail "took '$args'"; fi
done
ok "a run that can't be started, and wrong words, are errors"

echo "nix-check-test: $passed passed"
