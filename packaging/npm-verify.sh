#!/usr/bin/env bash
# Check the npm packages packaging/npm.sh wrote, before anything is published:
#
#   packaging/npm-verify.sh VERSION DIST OUT
#
# NPM_PLATFORMS limits the platform packages checked, as in packaging/npm.sh.
#
# - each package holds exactly the expected files;
# - each platform package's bin/cant is the release tarball's binary, byte for byte, mode 0755;
# - the main package's launcher is this checkout's;
# - every package.json has this version, no lifecycle scripts and no dependencies, and the main
#   package's optionalDependencies name exactly this version.
# Exits non-zero, naming the problem, on the first mismatch.
set -euo pipefail

version="${1:?usage: packaging/npm-verify.sh VERSION DIST OUT}"
dist="${2:?missing DIST}"
out="${3:?missing OUT}"
root="$(cd "$(dirname "$0")/.." && pwd)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() {
  echo "npm-verify: $*" >&2
  exit 1
}
sha() { # sha FILE
  if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

check() { # check PACKAGE-NAME EXPECTED-FILES...
  local name="$1"
  shift
  local file="$out/cantainer-$name-$version.tgz"
  [ -f "$file" ] || fail "$file is missing"
  local listed expected
  listed="$(tar -tzf "$file" | grep -v "/$" | sort)" # files; directory entries don't matter
  expected="$(printf 'package/%s\n' "$@" | sort)"
  [ "$listed" = "$expected" ] || fail "$file holds:
$listed
expected:
$expected"
  rm -rf "${work:?}/$name" && mkdir -p "$work/$name"
  tar -xzf "$file" -C "$work/$name"
  NAME="@cantainer/$name" VERSION="$version" node -e '
    const p = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    const bad = (why) => { console.error(`npm-verify: ${process.env.NAME}: ${why}`); process.exit(1); };
    if (p.name !== process.env.NAME) bad(`name is ${p.name}`);
    if (p.version !== process.env.VERSION) bad(`version is ${p.version}`);
    for (const key of ["scripts", "dependencies", "peerDependencies", "bundleDependencies"]) {
      if (key in p) bad(`has ${key}`);
    }
    if (p.repository?.url !== "git+https://github.com/cantainer/cantainer.git") bad("repository.url");
    const optional = p.optionalDependencies || {};
    if (p.name === "@cantainer/canx") {
      const want = ["@cantainer/canx-darwin-arm64", "@cantainer/canx-linux-arm64", "@cantainer/canx-linux-x64"];
      if (JSON.stringify(Object.keys(optional).sort()) !== JSON.stringify(want)) bad("optionalDependencies");
      for (const v of Object.values(optional)) if (v !== process.env.VERSION) bad(`optional dependency at ${v}`);
    } else if (Object.keys(optional).length) {
      bad("has optionalDependencies");
    }
  ' "$work/$name/package/package.json"
}

common=(package.json README.md LICENSE-MIT LICENSE-APACHE)
n=0
for p in "linux-x64 x86_64-unknown-linux-musl" "linux-arm64 aarch64-unknown-linux-musl" \
  "darwin-arm64 aarch64-apple-darwin"; do
  read -r osarch target <<< "$p"
  case " ${NPM_PLATFORMS:-$osarch} " in *" $osarch "*) ;; *) continue ;; esac
  n=$((n + 1))
  check "canx-$osarch" "${common[@]}" bin/cant
  mode="$(tar -tvzf "$out/cantainer-canx-$osarch-$version.tgz" package/bin/cant | cut -c1-10)"
  [ "$mode" = "-rwxr-xr-x" ] || fail "canx-$osarch: bin/cant has mode $mode"
  release="cant-v$version-$target"
  tar -xzf "$dist/$release.tar.gz" -C "$work" "$release/cant"
  [ "$(sha "$work/canx-$osarch/package/bin/cant")" = "$(sha "$work/$release/cant")" ] ||
    fail "canx-$osarch: bin/cant differs from $release.tar.gz"
done
check canx "${common[@]}" bin/canx.js bin/cant.js lib/launcher.js
for f in bin/canx.js bin/cant.js lib/launcher.js; do
  cmp -s "$work/canx/package/$f" "$root/packaging/npm/$f" || fail "canx: $f differs from the checkout"
done
echo "npm-verify: the $((n + 1)) packages of $version are as expected"
ls -1 "$out"/cantainer-canx*-"$version".tgz
