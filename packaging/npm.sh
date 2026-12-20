#!/usr/bin/env bash
# Build the npm packages from the release tarballs: @cantainer/canx (the launcher, with the
# `canx` and `cant` commands), @cantainer/canx-linux-{x64,arm64} (the static binary) and
# @cantainer/canx-darwin-arm64 (the macOS binary, Apple silicon).
#
#   packaging/npm.sh VERSION DIST OUT              # from DIST/cant-vVERSION-TARGET.tar.gz
#   packaging/npm.sh 0.0.0 - OUT --placeholder     # the one-time placeholders (design/RELEASING.md)
#
# Writes OUT/cantainer-canx-VERSION.tgz and OUT/cantainer-canx-OS-CPU-VERSION.tgz for each
# platform (`npm pack`: fixed timestamps, so reproducible), then checks them with
# packaging/npm-verify.sh. No lifecycle scripts, no downloads: the binary in each platform
# package is the one in the release tarball, byte for byte.
#
# NPM_PLATFORMS (tests only; default every platform) limits the platform packages to those named,
# as "linux-x64 darwin-arm64": macos.yml has only the darwin tarball. The main package names
# every platform either way.
set -euo pipefail
umask 022

version="${1:?usage: packaging/npm.sh VERSION DIST OUT [--placeholder]}"
dist="${2:?missing DIST}"
out="${3:?missing OUT}"
placeholder=false
case "${4:-}" in
"") ;;
--placeholder) placeholder=true ;;
*) echo "npm.sh: unknown option ${4}" >&2; exit 2 ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"

if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "npm.sh: '$version' is not a version" >&2
  exit 2
fi
if $placeholder && [ "$version" != 0.0.0 ]; then
  echo "npm.sh: placeholders are version 0.0.0" >&2
  exit 2
fi
command -v npm > /dev/null || { echo "npm.sh: npm is not installed" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
out="$(cd "$out" && pwd)"

# The fields every package.json shares, as JSON object members.
common() { # common DESCRIPTION
  cat <<EOF
  "description": "$1",
  "license": "MIT OR Apache-2.0",
  "homepage": "https://cantainer.github.io/cantainer/latest/",
  "repository": {
    "type": "git",
    "url": "git+https://github.com/cantainer/cantainer.git",
    "directory": "packaging/npm"
  },
  "bugs": "https://github.com/cantainer/cantainer/issues",
EOF
}

pack() { # pack DIR
  (cd "$1" && npm pack --pack-destination "$out" --silent > /dev/null)
}

# OS-CPU, the release tarball's target, what the binary is, and the first release with it.
all_platforms=(
  "linux-x64 x86_64-unknown-linux-musl Linux_x86_64 0.0.26"
  "linux-arm64 aarch64-unknown-linux-musl Linux_aarch64 0.0.26"
  "darwin-arm64 aarch64-apple-darwin macOS_on_Apple_silicon_(14_or_later) 0.0.45"
)
platforms=()
for p in "${all_platforms[@]}"; do
  case " ${NPM_PLATFORMS:-${p%% *}} " in *" ${p%% *} "*) platforms+=("$p") ;; esac
done

# The can picture at the top of packaging/npm/README.md, for the platform packages too.
icon=$(grep -m1 '^<img ' "$root/packaging/npm/README.md")
for p in "${platforms[@]}"; do
  read -r osarch target what first <<< "$p"
  os=${osarch%-*} cpu=${osarch#*-} what=${what//_/ } static=""
  [ "$os" = linux ] && static="static "
  pkg="$work/canx-$osarch"
  mkdir -p "$pkg"
  if $placeholder; then
    description="Placeholder for the ${static}cant binary for $what; the first release is $first"
    files='[]'
  else
    description="The ${static}cant binary for $what, started by @cantainer/canx"
    files='["bin/cant", "LICENSE-MIT", "LICENSE-APACHE"]'
    name="cant-v$version-$target"
    tar -xzf "$dist/$name.tar.gz" -C "$work" "$name/cant" "$name/LICENSE-MIT" "$name/LICENSE-APACHE"
    mkdir -p "$pkg/bin"
    install -m 755 "$work/$name/cant" "$pkg/bin/cant"
    install -m 644 "$work/$name/LICENSE-MIT" "$work/$name/LICENSE-APACHE" "$pkg/"
  fi
  {
    printf '{\n  "name": "@cantainer/canx-%s",\n  "version": "%s",\n' "$osarch" "$version"
    common "$description"
    printf '  "os": ["%s"],\n  "cpu": ["%s"],\n  "files": %s\n}\n' "$os" "$cpu" "$files"
  } > "$pkg/package.json"
  printf '# @cantainer/canx-%s\n\n%s\n\n%s.\nInstall [@cantainer/canx](https://www.npmjs.com/package/@cantainer/canx) instead.\n' \
    "$osarch" "$icon" "$description" > "$pkg/README.md"
  pack "$pkg"
done

main="$work/canx"
mkdir -p "$main"
if $placeholder; then
  {
    printf '{\n  "name": "@cantainer/canx",\n  "version": "0.0.0",\n'
    common "Placeholder: cant and canx, Cantainer's sandbox for executables; the first release is 0.0.26"
    printf '  "files": []\n}\n'
  } > "$main/package.json"
  printf '# @cantainer/canx\n\nA placeholder. The first release is 0.0.26: see https://github.com/cantainer/cantainer.\n' \
    > "$main/README.md"
else
  cp -R "$root/packaging/npm/bin" "$root/packaging/npm/lib" "$main/"
  chmod 755 "$main"/bin/*.js
  install -m 644 "$root/packaging/npm/README.md" "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$main/"
  {
    printf '{\n  "name": "@cantainer/canx",\n  "version": "%s",\n' "$version"
    common "Run signed, sandboxed programs (cans) on Linux and macOS: canx REF, by default you can't"
    cat <<EOF
  "keywords": ["sandbox", "landlock", "seccomp", "mcp", "mcp-server", "model-context-protocol", "security"],
  "bin": {
    "canx": "bin/canx.js",
    "cant": "bin/cant.js"
  },
  "files": ["bin/", "lib/", "LICENSE-MIT", "LICENSE-APACHE"],
  "engines": {
    "node": ">=18"
  },
  "optionalDependencies": {
    "@cantainer/canx-linux-x64": "$version",
    "@cantainer/canx-linux-arm64": "$version",
    "@cantainer/canx-darwin-arm64": "$version"
  }
}
EOF
  } > "$main/package.json"
fi
pack "$main"

if $placeholder; then
  ls -1 "$out"/cantainer-canx*-0.0.0.tgz
else
  "$root/packaging/npm-verify.sh" "$version" "$dist" "$out"
fi
