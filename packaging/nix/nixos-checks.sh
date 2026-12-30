#!/usr/bin/env bash
# Cantainer on NixOS, as a user: the built-in cants find their programs and work, and what they
# weren't granted is refused. Each refused action is first shown to work outside the cant, so a
# refusal means the sandbox and not a broken test.
#
#   nixos-checks.sh ALLOWED_URL OTHER_URL     (two HTTPS servers this machine reaches and trusts)
#
# Runs in the NixOS test (nixos-test.nix) and by hand on any NixOS with git, vim, curl, jq and
# tree in its configuration, hello in the user's packages, and `cant` on PATH or in $CANT.
set -euo pipefail

allowed=$1 other=$2
cant=$(command -v "${CANT:-cant}")
export LANG=C.UTF-8 TERM=xterm-256color
home=$(mktemp -d "$HOME/nixos-checks.XXXXXX")
trap 'rm -rf "$home"' EXIT
export HOME=$home XDG_CONFIG_HOME=$home/.config XDG_DATA_HOME=$home/.local/share
mkdir -p "$HOME/work" "$HOME/.ssh" "$XDG_CONFIG_HOME/cantainer/cants"
cd "$HOME/work"

failed=0
pass() { echo "ok      $1"; }
fail() {
  echo "FAILED  $1"
  head -n 20 <<<"$2"
  failed=1
}
# works NAME WANTED COMMAND...: it succeeds and prints WANTED.
works() {
  local name=$1 wanted=$2 out
  shift 2
  if out=$("$@" 2>&1 </dev/null) && grep -qF -- "$wanted" <<<"$out"; then pass "$name"; else fail "$name" "$out"; fi
}
# refused NAME REASON COMMAND...: it fails and says REASON.
refused() {
  local name=$1 reason=$2 out
  shift 2
  if out=$("$@" 2>&1 </dev/null); then
    fail "$name: it worked" "$out"
  elif grep -qiE -- "$reason" <<<"$out"; then
    pass "$name"
  else
    fail "$name: refused for another reason" "$out"
  fi
}
# label NAME PROGRAM [LINES]: a manifest of our own.
label() {
  printf 'manifest_version = 1\nname = "%s"\nversion = "0.1.0"\n[entrypoint]\npath = "%s"\n%s\n' \
    "$1" "$2" "${3:-}" >"$XDG_CONFIG_HOME/cantainer/cants/$1.toml"
}

echo "== $("$cant" --version)"
works "the kernel can sandbox" "ok: cants can run here" "$cant" check

echo "== programs are found, in the system's and the user's packages"
echo hello >notes.txt
works "cat reads the file it was given" hello "$cant" run cat notes.txt
works "ls" notes.txt "$cant" run ls
works "jq" 2 "$cant" run jq -n 1+1
works "tree" notes.txt "$cant" run tree
label hi hello
works "a program from users.users.NAME.packages" "Hello, world!" "$cant" run hi
label none no-such-program
refused "a missing program: the message names NixOS's directory" /run/current-system/sw/bin \
  "$cant" run none
mkdir -p "$HOME/.nix-profile/bin"
ln -s "$(readlink -f "$(command -v hello)")" "$HOME/.nix-profile/bin/only-in-profile"
label mine only-in-profile
refused "a program only in the user's own Nix profile isn't found by name" "not found" \
  "$cant" run mine

echo "== files"
echo secret >"$HOME/.ssh/id_test"
works "outside: a file in ~/.ssh is readable" secret cat "$HOME/.ssh/id_test"
refused "cat can't read ~/.ssh" "is protected" "$cant" run cat "$HOME/.ssh/id_test"
label sh bash $'args = ["--norc", "--noprofile"]\n[args]\noperands = "none"\n[args.options]\n"-c" = "value"'
elsewhere=$(readlink -f /etc/systemd/system/nix-daemon.service)
[[ $elsewhere == /nix/store/* ]]
works "outside: another package's file is readable" "[" bash -c "echo \"[\$(<$elsewhere)\""
refused "a cant can't read another package in /nix/store" "Permission denied" \
  "$cant" run sh -c "read -r x <$elsewhere"
works "outside: the store can be listed" "$(basename "$(dirname "$(dirname "$(readlink -f "$(command -v bash)")")")")" \
  bash -c 'printf "%s\n" /nix/store/*'
works "a cant can't list the store" "[/nix/store/*]" "$cant" run sh -c 'printf "[%s]" /nix/store/*'

echo "== git, vim, terminals, locales, time zones"
git init -q repo
cd repo
git config user.name test
git config user.email test@example.invalid
echo one >file
works "git add" "" "$cant" run git add file
works "git commit" "1 file changed" "$cant" run git commit -m first
if out=$("$cant" run git commit --allow-empty -m second 2>&1) && ! grep -q 'cannot exec' <<<"$out"; then
  pass "git runs its own helpers"
else
  fail "git runs its own helpers" "$out"
fi
cd ..
works "vim edits the file it was given" "" "$cant" run vim -es -u NONE -c 's/hello/edited/' -c wq notes.txt
works "vim's change is there" edited cat notes.txt
label term tput $'[args]\noperands = "none"\n[env]\npass = ["TERM"]'
works "the terminal is known" 256 "$cant" run term colors
label day date $'[args]\noperands = "none"\n[env]\npass = ["LC_ALL", "TZ", "TZDIR"]'
works "a locale of the system" "$(LC_ALL=en_US.UTF-8 date -d @0 +%c)" \
  env LC_ALL=en_US.UTF-8 "$cant" run day -d @0 +%c
works "a time zone" CET env TZ=Europe/Paris TZDIR=/etc/zoneinfo "$cant" run day -d @0 +%Z

echo "== Home Manager: a configuration file that is a link into the store"
config=$(find -L /etc/static -maxdepth 1 -type f | head -n 1)
config=$(readlink -f "$config")
ln -sf "$config" "$HOME/.vimrc"
works "the label's ~/.vimrc is readable through the link" "$config" "$cant" run --explain vim notes.txt

echo "== network"
host=${allowed#https://} host=${host%%/*}
works "outside: the first server answers" "" curl -sSf -o /dev/null "$allowed"
works "outside: the second server answers" "" curl -sSf -o /dev/null "$other"
refused "curl has no network" "could not resolve|not permitted|denied|failed to connect|couldn't connect" \
  "$cant" run curl -sSf "$allowed"
works "with network, the system's certificates verify the server" "" \
  "$cant" run curl-net -sSf "$allowed"
label one-host curl $'[args]\noperands = "none"\n[capabilities]\nnetwork = { allow = [] }'
works "an allowed host" "" "$cant" run --allow-host "$host" one-host -sSf "$allowed"
refused "a host that isn't allowed" "403|not allowed|denied|proxy" \
  "$cant" run --allow-host "$host" one-host -sSf "$other"

echo "== a cant inside a cant"
# shellcheck disable=SC2016 # the manifest's own $CWD
label outer bash $'args = ["--norc", "--noprofile"]\n[args]\noperands = "none"\n[args.options]\n"-c" = "value"\n[capabilities]\nfs.ro = ["$CWD"]\ncants = ["cat"]\n[env]\npass = ["HOME", "PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME"]'
works "it reads what both may" edited "$cant" run outer -c "'$cant' run cat notes.txt"
echo outside >"$HOME/outside.txt"
works "alone, cat may read it" outside "$cant" run cat "$HOME/outside.txt"
refused "inside, it can't read what the outer cant can't" "denied|can't|not granted" \
  "$cant" run outer -c "'$cant' run cat '$HOME/outside.txt'"

echo "== a can"
cat >pack.toml <<'EOF'
manifest_version = 2
name = "packed"
version = "0.1.0"
[entrypoint]
path = "hello"
EOF
works "hello packs" "" "$cant" pack pack.toml -o packed.can
works "the can runs" "Hello, world!" "$cant" run ./packed.can

[ "$failed" = 0 ] && echo "== all passed"
exit "$failed"
