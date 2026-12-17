#!/usr/bin/env bash
# Tests for packaging/npm.sh and packaging/npm-verify.sh, with fake release tarballs (no build
# needed; npm and node required):  packaging/npm/test/npm-sh.test.sh
set -euo pipefail
# Every platform, whatever the job running these tests limits its own builds to.
unset NPM_PLATFORMS

root="$(cd "$(dirname "$0")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
version=9.8.7
passed=0

ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }
sha() { if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# Release tarballs as packaging/tarball.sh lays them out, each with a different "binary".
dist="$work/dist"
mkdir -p "$dist"
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl aarch64-apple-darwin; do
  name="cant-v$version-$target"
  mkdir -p "$work/$name"
  printf 'fake %s binary\n' "$target" > "$work/$name/cant"
  chmod 755 "$work/$name/cant"
  cp "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$work/$name/"
  tar -C "$work" -czf "$dist/$name.tar.gz" "$name"
done

# Builds, verifies, and is reproducible.
"$root/packaging/npm.sh" "$version" "$dist" "$work/out" > "$work/log" || fail "npm.sh: $(cat "$work/log")"
grep -q "the 4 packages of $version are as expected" "$work/log" || fail "no verification"
for f in canx canx-linux-x64 canx-linux-arm64 canx-darwin-arm64; do
  [ -f "$work/out/cantainer-$f-$version.tgz" ] || fail "$f missing"
done
"$root/packaging/npm.sh" "$version" "$dist" "$work/again" > /dev/null
for f in canx canx-linux-x64 canx-linux-arm64 canx-darwin-arm64; do
  [ "$(sha "$work/out/cantainer-$f-$version.tgz")" = "$(sha "$work/again/cantainer-$f-$version.tgz")" ] ||
    fail "$f is not reproducible"
done
ok "npm.sh builds four verified, reproducible packages"

# The packed binary is the release's, per architecture.
grep -q "fake aarch64-unknown-linux-musl" <<< "$(tar -xzOf "$work/out/cantainer-canx-linux-arm64-$version.tgz" package/bin/cant)" ||
  fail "arm64 package has the wrong binary"
grep -q '"os": \["darwin"\]' <<< "$(tar -xzOf "$work/out/cantainer-canx-darwin-arm64-$version.tgz" package/package.json)" ||
  fail "the darwin package isn't for darwin"
grep -q "fake aarch64-apple-darwin" <<< "$(tar -xzOf "$work/out/cantainer-canx-darwin-arm64-$version.tgz" package/bin/cant)" ||
  fail "darwin package has the wrong binary"
ok "each platform package holds its architecture's binary"

# npm-verify.sh refuses tampered packages. tamper NAME WHAT EXPECTED-MESSAGE
tamper() {
  local name="$1" what="$2" expected="$3"
  rm -rf "$work/t" && mkdir -p "$work/t/out" "$work/t/x"
  cp "$work/out"/*.tgz "$work/t/out/"
  local tgz="$work/t/out/cantainer-$name-$version.tgz"
  tar -xzf "$tgz" -C "$work/t/x"
  (cd "$work/t/x" && eval "$what")
  tar -C "$work/t/x" -czf "$tgz" package
  local status=0
  "$root/packaging/npm-verify.sh" "$version" "$dist" "$work/t/out" > /dev/null 2> "$work/t/err" || status=$?
  [ "$status" != 0 ] || fail "verify accepted: $what"
  grep -q -- "$expected" "$work/t/err" || fail "verify said $(cat "$work/t/err"), expected $expected"
  ok "verify refuses: $expected"
}
tamper canx-linux-x64 'printf x >> package/bin/cant' "bin/cant differs from"
tamper canx-linux-x64 'chmod 644 package/bin/cant' "bin/cant has mode -rw-r--r--"
tamper canx-darwin-arm64 'printf x >> package/bin/cant' "canx-darwin-arm64: bin/cant differs from"
tamper canx 'node -e "const f = \"package/package.json\", p = JSON.parse(require(\"fs\").readFileSync(f)); delete p.optionalDependencies[\"@cantainer/canx-darwin-arm64\"]; require(\"fs\").writeFileSync(f, JSON.stringify(p))"' "optionalDependencies"
tamper canx-linux-arm64 'sed -i.bak "s/\"$version\"/\"1.0.0\"/" package/package.json && rm package/package.json.bak' "version is 1.0.0"
tamper canx 'sed -i.bak "s/\"files\"/\"scripts\": {\"postinstall\": \"x\"}, \"files\"/" package/package.json && rm package/package.json.bak' "has scripts"
tamper canx "sed -i.bak 's/\"@cantainer\\/canx-linux-x64\": \"$version\"/\"@cantainer\\/canx-linux-x64\": \"1.0.0\"/' package/package.json && rm package/package.json.bak" "optional dependency at 1.0.0"
tamper canx 'echo extra > package/extra.js' "holds:"
tamper canx 'printf "//\n" >> package/lib/launcher.js' "lib/launcher.js differs from the checkout"

# NPM_PLATFORMS: only the platforms named (macos.yml has only the darwin tarball).
mkdir -p "$work/darwin-only"
cp "$dist/cant-v$version-aarch64-apple-darwin.tar.gz" "$work/darwin-only/"
NPM_PLATFORMS=darwin-arm64 "$root/packaging/npm.sh" "$version" "$work/darwin-only" "$work/d" > "$work/log" ||
  fail "npm.sh, darwin only: $(cat "$work/log")"
grep -q "the 2 packages of $version are as expected" "$work/log" || fail "darwin only: $(cat "$work/log")"
[ "$(cd "$work/d" && ls | tr '\n' ' ')" = "cantainer-canx-$version.tgz cantainer-canx-darwin-arm64-$version.tgz " ] ||
  fail "darwin only: $(ls "$work/d")"
ok "NPM_PLATFORMS builds and checks only the platforms named"

# Bad input.
for args in "1.2 $dist $work/o" "0.0.1 - $work/o --placeholder" "$version $dist $work/o --other"; do
  status=0
  # shellcheck disable=SC2086
  "$root/packaging/npm.sh" $args > /dev/null 2>&1 || status=$?
  [ "$status" = 2 ] || fail "npm.sh $args: exit $status"
done
ok "npm.sh refuses a bad version, a non-0.0.0 placeholder and unknown options"

# Placeholders: four 0.0.0 packages with only package.json and README.md.
"$root/packaging/npm.sh" 0.0.0 - "$work/ph" --placeholder > /dev/null
for f in canx canx-linux-x64 canx-linux-arm64 canx-darwin-arm64; do
  [ "$(tar -tzf "$work/ph/cantainer-$f-0.0.0.tgz" | LC_ALL=C sort | tr '\n' ' ')" = "package/README.md package/package.json " ] ||
    fail "placeholder $f: $(tar -tzf "$work/ph/cantainer-$f-0.0.0.tgz")"
done
grep -q '"bin"' <<< "$(tar -xzOf "$work/ph/cantainer-canx-0.0.0.tgz" package/package.json)" && fail "placeholder has bin"
ok "placeholders hold only package.json and README.md"

echo "npm-sh.test: $passed passed"
