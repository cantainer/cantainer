#!/usr/bin/env bash
# Tests for packaging/install.sh against a fake release on disk: tarballs holding a stub `cant`,
# SHA256SUMS signed with a key made here. Needs gpg; wget and python3 for the wget case.
#
#   packaging/install-test.sh              # the installer run by sh
#   SH=dash packaging/install-test.sh      # by another shell (dash, "busybox sh")
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
installer="$root/packaging/install.sh"
work="$(mktemp -d)"
server=""
cleanup() {
  [ -z "$server" ] || kill "$server" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
read -r -a shell <<<"${SH:-sh}"
passed=0
ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) target=x86_64-unknown-linux-musl other=aarch64-unknown-linux-musl ;;
  Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl other=x86_64-unknown-linux-musl ;;
  Darwin/arm64) target=aarch64-apple-darwin other=x86_64-unknown-linux-musl ;;
  *) echo "skip: no release target for this machine"; exit 0 ;;
esac

# --- keys: Cantainer's stand-in and a stranger's ---------------------------------------------
keys="$work/keys"
mkdir -m 700 "$keys"
newkey() {
  GNUPGHOME="$keys/$1" && export GNUPGHOME && mkdir -m 700 "$GNUPGHOME"
  gpg --batch --quiet --passphrase '' --quick-gen-key "$1 <$1@example.invalid>" ed25519 sign never 2>/dev/null
  gpg --batch --list-keys --with-colons 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }'
}
fpr="$(newkey release)"
GNUPGHOME="$keys/release" gpg --batch --armor --export "$fpr" > "$work/key.asc"
newkey stranger > /dev/null

# --- releases --------------------------------------------------------------------------------
rel="$work/releases"
# release VERSION [SAYS] [TARGETS...]: a tarball per target whose stub cant says `cant SAYS`.
release() {
  local v="$1" says="${2:-$1}" t d
  shift 2 || shift $#
  d="$rel/v$v"
  mkdir -p "$d"
  for t in "${@:-$target}"; do
    local name="cant-v$v-$t" stage="$work/stage/cant-v$v-$t"
    mkdir -p "$stage"
    cat > "$stage/cant" <<EOF
#!/bin/sh
case "\$1" in
  --version) echo "cant $says" ;;
  install)
    shift; d="\$HOME/.local/bin"
    while [ \$# -gt 0 ]; do case "\$1" in --dir) d="\$2"; shift 2 ;; *) shift ;; esac; done
    mkdir -p "\$d" && cp "\$0" "\$d/cant" && ln -sf cant "\$d/canx" && echo "installed cant $says in \$d" ;;
  check) echo "ok: cants can run here" ;;
esac
EOF
    chmod 755 "$stage/cant"
    tar -C "$work/stage" -czf "$d/$name.tar.gz" "$name"
  done
  (cd "$d" && for f in *.tar.gz; do echo "$(sha "$f")  $f"; done > SHA256SUMS)
  sign "$v" release
}
sign() { GNUPGHOME="$keys/$2" gpg --batch --yes --quiet --armor --detach-sign -o "$rel/v$1/SHA256SUMS.asc" "$rel/v$1/SHA256SUMS"; }

release 1.2.3
release 1.2.4
release 2.0.0 2.0.0 "$other"          # no build for this machine
release 3.0.0 9.9.9                   # says another version than it is
release 4.0.0 && echo tampered >> "$rel/v4.0.0/cant-v4.0.0-$target.tar.gz"
release 5.0.0 && echo "0000  extra" >> "$rel/v5.0.0/SHA256SUMS"   # changed after signing
release 6.0.0 && sign 6.0.0 stranger

# run [ENV=VALUE...] -- ARGS...: the installer, as `curl … | sh -s -- ARGS` would run it.
run() {
  local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done
  shift
  env HOME="$work/home" CANT_INSTALL_TEST_BASE_URL="file://$rel" \
    CANT_INSTALL_TEST_KEY_URL="file://$work/key.asc" CANT_INSTALL_TEST_KEY_FPR="$fpr" \
    ${envs[@]+"${envs[@]}"} "${shell[@]}" -s -- "$@" < "$installer"
}
mkdir -p "$work/home"

out="$(run -- --version 1.2.3 --dir "$work/a" 2>&1)" || fail "install: $out"
[ "$("$work/a/cant" --version)" = "cant 1.2.3" ] || fail "cant in --dir"
[ -L "$work/a/canx" ] || fail "canx next to it"
grep -q "signed by Cantainer's key $fpr" <<<"$out" || fail "signature checked: $out"
grep -q "ok: cants can run here" <<<"$out" || fail "cant check ran: $out"
ok "installs a signed, matching release into --dir, then runs cant check"

run -- --version v1.2.4 --dir "$work/a" > /dev/null 2>&1 || fail "--version v1.2.4"
[ "$("$work/a/cant" --version)" = "cant 1.2.4" ] || fail "1.2.4 installed"
run CANT_VERSION=1.2.3 CANT_INSTALL_DIR="$work/b" -- > /dev/null 2>&1 || fail "the environment"
[ "$("$work/b/cant" --version)" = "cant 1.2.3" ] || fail "CANT_VERSION and CANT_INSTALL_DIR"
run -- --version 1.2.3 > /dev/null 2>&1 || fail "default directory"
[ -x "$work/home/.local/bin/cant" ] || fail "~/.local/bin by default"
ok "--version (with or without v), the environment, ~/.local/bin by default"

refused() { # refused WHAT PATTERN ARGS...: fails, says PATTERN, installs nothing
  local what="$1" pattern="$2" out
  shift 2
  rm -rf "$work/r"
  if out="$(run "$@" 2>&1)"; then fail "$what: not refused"; fi
  grep -q -- "$pattern" <<<"$out" || fail "$what: '$pattern' not in: $out"
  [ ! -e "$work/r/cant" ] || fail "$what: installed anyway"
}
refused "a tampered tarball" "doesn't match SHA256SUMS" -- --version 4.0.0 --dir "$work/r"
refused "SHA256SUMS changed after signing" "not signed by Cantainer's key" -- --version 5.0.0 --dir "$work/r"
refused "a stranger's signature" "not signed by Cantainer's key" -- --version 6.0.0 --dir "$work/r"
ok "a tampered tarball, a changed SHA256SUMS and another key's signature are refused"
refused "no build here" "couldn't download" -- --version 2.0.0 --dir "$work/r"
refused "a release that doesn't exist" "couldn't download" -- --version 7.7.7 --dir "$work/r"
refused "another version inside" "not 'cant 3.0.0'" -- --version 3.0.0 --dir "$work/r"
refused "an unknown option" "unknown option '--nope'" -- --nope
refused "not a version" "not a release version" -- --version 1.2 --dir "$work/r"
refused "--version without a value" "needs a version" -- --version
ok "no build for this machine, a missing release, a wrong binary, bad options are refused"

# Without gpg: the checksum only, said so; --require-signature refuses.
nogpg="$work/nogpg"
mkdir "$nogpg"
for t in sh dash busybox bash env curl wget tar gzip awk sed grep cut head mktemp rm mkdir \
  uname sha256sum shasum perl openssl cp ln cat chmod dirname printf; do
  p="$(command -v "$t" 2>/dev/null)" && ln -s "$p" "$nogpg/$t"
done
out="$(run PATH="$nogpg" -- --version 1.2.3 --dir "$work/c" 2>&1)" || fail "without gpg: $out"
grep -q "signature wasn't checked" <<<"$out" || fail "without gpg, says so: $out"
[ -x "$work/c/cant" ] || fail "without gpg, installed"
refused "--require-signature without gpg" "can't be checked" PATH="$nogpg" -- --version 1.2.3 \
  --require-signature --dir "$work/r"
refused "a tampered tarball without gpg" "doesn't match SHA256SUMS" PATH="$nogpg" -- \
  --version 4.0.0 --dir "$work/r"
ok "without gpg: the checksum is still checked and the missing signature check is said"

# wget instead of curl (busybox, Alpine): over HTTP from a local server.
if command -v wget > /dev/null && command -v python3 > /dev/null; then
  nocurl="$work/nocurl"
  mkdir "$nocurl"
  for f in "$nogpg"/*; do [ "$(basename "$f")" = curl ] || ln -s "$(readlink "$f")" "$nocurl/"; done
  ln -s "$(command -v gpg)" "$nocurl/gpg"
  port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
  (cd "$work" && exec python3 -m http.server "$port" --bind 127.0.0.1 > /dev/null 2>&1) &
  server=$!
  for _ in $(seq 50); do curl -fs "http://127.0.0.1:$port/" > /dev/null 2>&1 && break; sleep 0.1; done
  out="$(run PATH="$nocurl" CANT_INSTALL_TEST_BASE_URL="http://127.0.0.1:$port/releases" \
    CANT_INSTALL_TEST_KEY_URL="http://127.0.0.1:$port/key.asc" -- --version 1.2.3 --dir "$work/d" 2>&1)" ||
    fail "with wget: $out"
  [ -x "$work/d/cant" ] || fail "with wget, installed"
  ok "wget when there's no curl"
else
  echo "skip - wget (no wget or python3 here)"
fi

# A download cut off halfway runs nothing: main is called on the last line only.
for n in 400 2000 6000; do
  out="$(head -c "$n" "$installer" | env HOME="$work/home2" "${shell[@]}" -s -- --dir "$work/e" 2>&1)" || true
  ! grep -q downloading <<<"$out" || fail "a script cut at $n bytes ran: $out"
done
[ ! -e "$work/e" ] && [ ! -e "$work/home2" ] || fail "a cut-off script installed something"
ok "a script cut off halfway does nothing"

# latest: the version the packages site's script was published with.
sed 's/^PUBLISHED_VERSION=@VERSION@$/PUBLISHED_VERSION=1.2.4/' "$installer" > "$work/latest.sh"
run CANT_INSTALL_TEST_LATEST_URL="file://$work/latest.sh" -- --version latest --dir "$work/f" \
  > /dev/null 2>&1 || fail "--version latest"
[ "$("$work/f/cant" --version)" = "cant 1.2.4" ] || fail "latest is the published version"
refused "latest that isn't published" "not a release version" \
  CANT_INSTALL_TEST_LATEST_URL="file://$installer" -- --version latest --dir "$work/r"
ok "--version latest reads the packages site's script"

out="$(run -- --help 2>&1)" || fail "--help"
grep -q -- "--require-signature" <<<"$out" || fail "--help lists the options: $out"
ok "--help"

echo "install-test: $passed passed (${SH:-sh})"
