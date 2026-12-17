#!/usr/bin/env bash
# The npm channel of a release: build the packages from the release tarballs, install and use
# them on this machine, then publish them (only a dry run with NPM_DRY_RUN=1).
#
#   packaging/npm-release.sh VERSION DIST
#
# Used by .github/workflows/release.yml and channels.yml (the `release` environment; npm's
# trusted publishing authenticates through GitHub's OIDC token). See design/RELEASING.md, "npm".
set -euo pipefail

version="${1:?usage: packaging/npm-release.sh VERSION DIST}"
dist="${2:?missing DIST}"
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/npm-$version"

# Trusted publishing needs npm 11.5.1 or newer.
npm_version="$(npm --version)"
if [ "$(printf '%s\n11.5.1\n' "$npm_version" | sort -V | head -n1)" != 11.5.1 ]; then
  echo "npm-release: npm $npm_version is too old for trusted publishing (11.5.1 or newer)" >&2
  exit 1
fi

# Releases before 0.0.45 have no macOS tarball (channels.yml re-publishes old ones too).
if [ "$(printf '%s\n0.0.45\n' "$version" | sort -V | head -n1)" != 0.0.45 ]; then
  export NPM_PLATFORMS="linux-x64 linux-arm64"
fi

rm -rf "$out"
"$root/packaging/npm.sh" "$version" "$dist" "$out"
"$root/packaging/npm-test.sh" "$version" "$out"
"$root/packaging/npm-publish.sh" "$version" "$out"
