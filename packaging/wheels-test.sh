#!/usr/bin/env bash
# Install the wheels packaging/wheels.py wrote and use them as a user would, on this Linux
# machine (a container needs seccomp unconfined, as in CI):
#
#   packaging/wheels-test.sh VERSION OUT
#
# With pip (a venv), and with pipx and uv where they are installed (WHEELS_TEST_REQUIRE="pipx uv"
# makes them required): `canx` is the binary, `cant` the shim that execs it, the sandbox works
# and refuses a protected path; `uvx --from … cant install` puts a working native copy in a
# directory; `cantainer` pulls `canx`; the fallback wheel refuses with 125.
set -euo pipefail

version="${1:?usage: packaging/wheels-test.sh VERSION OUT}"
out="$(cd "${2:?missing OUT}" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"
case "$(uname -m)" in
x86_64 | aarch64) arch="$(uname -m)" ;;
*) echo "wheels-test: no wheel for $(uname -m)" >&2; exit 1 ;;
esac
pyversion="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import wheels; print(wheels.pep440(sys.argv[2]))' "$root/packaging" "$version")"
wheel="$(ls "$out"/canx-"$pyversion"-py3-none-manylinux_*"$arch"*.whl)"
fallback="$out/canx-$pyversion-py3-none-any.whl"
meta="$out/cantainer-$pyversion-py3-none-any.whl"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
step() { echo "wheels-test: $*"; }
fail() { echo "wheels-test: FAILED: $*" >&2; exit 1; }

# A home of our own, with a secret in it, and a project directory.
export HOME="$work/home" PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
export UV_CACHE_DIR="$work/uv-cache" UV_TOOL_DIR="$work/uv-tools" UV_TOOL_BIN_DIR="$work/uv-bin"
export PIPX_HOME="$work/pipx" PIPX_BIN_DIR="$work/pipx-bin"
mkdir -p "$HOME/.ssh" "$work/proj"
echo "PRIVATE KEY" > "$HOME/.ssh/id_rsa"
echo hello > "$work/proj/notes.txt"

# uses DIR: canx and cant in DIR work as they should.
uses() {
  local bin="$1"
  "$bin/canx" --version | grep -q "^canx $version$" || fail "$bin/canx --version: $("$bin/canx" --version)"
  "$bin/canx" --help | grep -q "^Usage: canx" || fail "$bin/canx --help doesn't say Usage: canx"
  "$bin/cant" --version | grep -qx "cant $version" || fail "$bin/cant --version: $("$bin/cant" --version)"
  "$bin/cant" check > /dev/null || fail "$bin/cant check"
  [ "$(cd "$work/proj" && "$bin/cant" run cat notes.txt)" = hello ] || fail "$bin/cant run cat notes.txt"
  local status=0
  (cd "$work/proj" && "$bin/cant" run cat "$HOME/.ssh/id_rsa") > /dev/null 2>&1 || status=$?
  [ "$status" = 125 ] || fail "$bin: reading ~/.ssh exited $status, not 125"
}

step "pip install $(basename "$wheel")"
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q "$wheel"
head -c 4 "$work/venv/bin/canx" | grep -q ELF || fail "the venv's canx isn't the binary"
python3 -c 'import sys, zipfile
sys.exit(zipfile.ZipFile(sys.argv[1]).read(sys.argv[2]) != open(sys.argv[3], "rb").read())' \
  "$wheel" "canx-$pyversion.data/scripts/canx" "$work/venv/bin/canx" ||
  fail "the installed canx differs from the wheel's"
uses "$work/venv/bin"

step "pip install cantainer pulls canx"
python3 -m venv "$work/meta"
"$work/meta/bin/pip" install -q --no-index --find-links "$out" "cantainer==$pyversion"
"$work/meta/bin/canx" --version | grep -q "^canx $version$" || fail "cantainer didn't bring canx"

step "the fallback wheel refuses"
python3 -m venv "$work/fallback"
"$work/fallback/bin/pip" install -q "$fallback"
status=0
"$work/fallback/bin/canx" --version 2> "$work/err" || status=$?
[ "$status" = 125 ] || fail "fallback canx exited $status"
grep -q "didn't pick the Linux wheel" "$work/err" || fail "fallback said: $(cat "$work/err")"

for tool in ${WHEELS_TEST_REQUIRE:-}; do
  command -v "$tool" > /dev/null || fail "$tool is required (WHEELS_TEST_REQUIRE) but not installed"
done

if command -v pipx > /dev/null; then
  step "pipx install"
  pipx install "$wheel" > /dev/null 2>&1 || fail "pipx install"
  uses "$work/pipx-bin"
else
  step "pipx isn't installed: skipped"
fi

if command -v uv > /dev/null; then
  step "uv tool install, uvx"
  uv tool install -q "$wheel"
  uses "$work/uv-bin"
  got="$(cd "$work/proj" && uvx -q --from "$wheel" canx --version)"
  [ "$got" = "canx $version" ] || fail "uvx canx --version: $got"
  if [ -n "${WHEELS_TEST_SKIP_INSTALL:-}" ]; then
    step "cant install: skipped (WHEELS_TEST_SKIP_INSTALL; releases before 0.0.26 don't have it)"
    step "all passed ($(uname -m), $(python3 --version))"
    exit 0
  fi
  step "uvx --from … cant install puts the native binary and canx in a directory"
  ibin="$(mkdir -p "$work/bin" && cd "$work/bin" && pwd -P)"
  uvx -q --from "$wheel" cant install --dir "$ibin" > "$work/installed.txt" ||
    fail "cant install: $(cat "$work/installed.txt")"
  grep -q "installed cant $version in $ibin" "$work/installed.txt" ||
    fail "cant install said: $(cat "$work/installed.txt")"
  [ "$(readlink "$ibin/canx")" = cant ] || fail "canx isn't a link to cant"
  "$ibin/canx" --help | grep -q "^Usage: canx" || fail "installed canx --help"
  [ "$(cd "$work/proj" && "$ibin/cant" run cat notes.txt)" = hello ] || fail "installed cant run cat"
else
  step "uv isn't installed: skipped"
fi

step "all passed ($(uname -m), $(python3 --version))"
