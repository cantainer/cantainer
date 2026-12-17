#!/usr/bin/env bash
# The PyPI channel of a release, up to the upload: build the wheels from the release tarballs,
# then install and use them on this machine.
#
#   packaging/pypi-release.sh VERSION DIST OUT
#
# The upload is pypa/gh-action-pypi-publish in .github/workflows/release.yml and channels.yml
# (trusted publishing, the `release` environment). See design/RELEASING.md, "PyPI".
set -euo pipefail

version="${1:?usage: packaging/pypi-release.sh VERSION DIST OUT}"
dist="${2:?missing DIST}"
out="${3:?missing OUT}"
root="$(cd "$(dirname "$0")/.." && pwd)"

# Releases before 0.0.45 have no macOS tarball (channels.yml re-publishes old ones too).
if [ "$(printf '%s\n0.0.45\n' "$version" | sort -V | head -n1)" != 0.0.45 ]; then
  export PYPI_PLATFORMS="x86_64 aarch64"
fi

rm -rf "$out"
python3 "$root/packaging/wheels.py" "$version" "$dist" "$out"
"$root/packaging/wheels-test.sh" "$version" "$out"
