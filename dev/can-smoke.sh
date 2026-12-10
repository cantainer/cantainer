#!/usr/bin/env bash
# Cross-distribution check for cans (CI jobs `cans-*`). A can carries its own libc and ELF
# loader, so a can packed on one distribution must run on another.
#
#   dev/can-smoke.sh pack DIR   # pack the built-in grep and git cants into DIR
#
# grep rather than cat: on Ubuntu 26.04 cat is a uutils multi-call program that refuses to run
# when /proc/self/exe isn't itself, as happens through a can's loader (design/CANS.md, Decision C).
#   dev/can-smoke.sh run DIR    # run the cans in DIR here
#   dev/can-smoke.sh merge DIR A B   # merge the cans packed in A and B (two architectures) into DIR
#
# Uses `cant` from PATH, or $CANT.
set -euo pipefail

cant=${CANT:-cant}
cmd=${1:?usage: can-smoke.sh pack|run|merge DIR}
mkdir -p "${2:?usage: can-smoke.sh pack|run|merge DIR}"
dir=$(cd "$2" && pwd)
. /etc/os-release
here=$PRETTY_NAME

fail() {
  echo "can-smoke: $*" >&2
  exit 1
}

case $cmd in
pack)
  for c in grep git; do
    rm -rf "$dir/$c.can"
    "$cant" pack "$c" -o "$dir/$c.can"
  done
  echo "$here ($(uname -m))" >"$dir/packed-on"
  ;;
merge)
  a=${3:?usage: can-smoke.sh merge DIR A B}
  b=${4:?usage: can-smoke.sh merge DIR A B}
  for c in grep git; do
    rm -rf "$dir/$c.can"
    "$cant" merge "$a/$c.can" "$b/$c.can" -o "$dir/$c.can"
  done
  # The same build twice is refused: a platform may appear only once.
  if "$cant" merge "$a/grep.can" "$a/grep.can" -o "$dir/dup.can" 2>/dev/null; then
    fail "merging a can with itself was accepted"
  fi
  [ ! -e "$dir/dup.can" ] || fail "a refused merge left $dir/dup.can behind"
  echo "merged: $(cat "$a/packed-on") + $(cat "$b/packed-on")" >"$dir/packed-on"
  ;;
run)
  packed_on=$(cat "$dir/packed-on")
  echo "cans packed on: $packed_on"
  echo "running on:     $here ($(uname -m))"
  "$cant" check
  work=$(mktemp -d)
  cd "$work"
  echo hello >notes.txt
  out=$("$cant" run "$dir/grep.can" hello notes.txt) || fail "grep.can failed"
  [ "$out" = hello ] || fail "grep.can printed '$out'"
  # The can must not use the host's libraries: none may be granted.
  if "$cant" run --explain "$dir/grep.can" hello notes.txt | grep -E ' library$'; then
    fail "host libraries were granted to grep.can"
  fi
  mkdir repo
  cd repo
  git init -q
  echo x >a.txt
  out=$("$cant" run "$dir/git.can" status --short) || fail "git.can failed"
  [ "$out" = "?? a.txt" ] || fail "git.can status printed '$out'"
  "$cant" run "$dir/git.can" --version
  echo "can-smoke: cans packed on $packed_on run on $here"
  ;;
*)
  fail "unknown command $cmd"
  ;;
esac
