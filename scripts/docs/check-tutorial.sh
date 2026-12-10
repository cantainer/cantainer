#!/usr/bin/env bash
# Run the commands of the getting-started tutorials (docs/getting-started/first-cant.md and
# first-can.md) and check that they behave as the pages say. Linux with Landlock only.
#
#   scripts/docs/check-tutorial.sh CANT
#
# Everything happens under a temporary HOME, so your manifests and store aren't touched.
set -euo pipefail

cant="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME= XDG_DATA_HOME= XDG_STATE_HOME= XDG_CACHE_HOME=
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME
mkdir -p "$HOME/.ssh" "$work/project"
echo "github.com ssh-ed25519 AAAA" > "$HOME/.ssh/known_hosts"
cd "$work/project"

failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }
expect_out() { # expect_out WANT CMD...: stdout of CMD equals WANT
  local want="$1"; shift
  local got
  got="$("$@" 2>"$work/err")" || { fail "$* exited $?: $(cat "$work/err")"; return; }
  [ "$got" = "$want" ] || fail "$*: got [$got], want [$want]"
}
expect_status() { # expect_status STATUS PATTERN CMD...: exit STATUS, stderr matching PATTERN
  local want="$1" pattern="$2"; shift 2
  local status=0
  "$@" >"$work/out" 2>"$work/err" || status=$?
  [ "$status" = "$want" ] || fail "$*: exit $status, want $want ($(cat "$work/err"))"
  grep -qE -- "$pattern" "$work/err" || fail "$*: stderr doesn't match /$pattern/: $(cat "$work/err")"
}

# --- first-cant.md ----------------------------------------------------------------------
"$cant" list | grep -q '^cat .*built in' || fail "cant list doesn't show the built-in cat"

echo "meeting notes" > notes.txt
expect_out "meeting notes" "$cant" run cat notes.txt

explain="$("$cant" run --explain cat notes.txt)"
for want in "network:      denied" "argument 1" "executable" "everything else: denied"; do
  grep -qF -- "$want" <<<"$explain" || fail "--explain lacks '$want'"
done

expect_status 125 "~/.ssh is protected\); to allow it anyway: cant run --grant ~/.ssh/known_hosts:r" \
  "$cant" run cat "$HOME/.ssh/known_hosts"

status=0
"$cant" run curl -sS --max-time 10 https://example.com >/dev/null 2>"$work/err" || status=$?
[ "$status" != 0 ] && [ "$status" != 125 ] ||
  fail "curl with no network exited $status (want curl's own error): $(cat "$work/err")"

"$cant" new sort >"$work/out"
grep -q "It denies everything" "$work/out" || fail "cant new: $(cat "$work/out")"
manifest="$HOME/.config/cantainer/cants/sort.toml"
printf "pear\napple\n" > fruit.txt
expect_status 2 "Permission denied" "$cant" run sort fruit.txt

sed -i 's/^operands = .*/operands = "r"/' "$manifest"
expect_out "$(printf 'apple\npear')" "$cant" run sort fruit.txt
expect_status 2 "Permission denied" "$cant" run sort -o out.txt fruit.txt

sed -i 's/^# "-o" = "rw"$/"-o" = "rw"/' "$manifest"
grep -q '^"-o" = "rw"$' "$manifest" || fail "cant new's manifest no longer has the -o example line"
expect_out "" "$cant" run sort -o out.txt fruit.txt
[ "$(cat out.txt 2>/dev/null)" = "$(printf 'apple\npear')" ] || fail "sort -o didn't write out.txt"

# --- first-can.md -----------------------------------------------------------------------
"$cant" pack grep -o grep.can >"$work/out"
grep -q "^packed grep .* into grep.can" "$work/out" || fail "cant pack: $(cat "$work/out")"
[ -f grep.can/index.json ] && [ -f grep.can/oci-layout ] && [ -d grep.can/blobs ] ||
  fail "grep.can isn't an OCI layout"
expect_out "2:apple" "$cant" run ./grep.can -n apple fruit.txt
"$cant" inspect ./grep.can >"$work/out"
for want in "it may:" "no network" "manifest_version = 2"; do
  grep -qF -- "$want" "$work/out" || fail "cant inspect lacks '$want'"
done

if [ "$failures" -gt 0 ]; then
  echo "check-tutorial.sh: $failures failures" >&2
  exit 1
fi
echo "check-tutorial.sh: the tutorials' commands behave as documented"
