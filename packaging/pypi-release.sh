#!/usr/bin/env bash
# The PyPI channel of a release, up to the upload: build the wheels from the release tarballs,
# then install and use them on this machine.
#
#   packaging/pypi-release.sh VERSION DIST OUT
#
# The upload is pypa/gh-action-pypi-publish in .github/workflows/release.yml, channels.yml and
# testpypi.yml (trusted publishing, the `release` environment). See docs/RELEASING.md, "PyPI".
set -euo pipefail

version="${1:?usage: packaging/pypi-release.sh VERSION DIST OUT}"
dist="${2:?missing DIST}"
out="${3:?missing OUT}"
root="$(cd "$(dirname "$0")/.." && pwd)"

rm -rf "$out"
python3 "$root/packaging/wheels.py" "$version" "$dist" "$out"
"$root/packaging/wheels-test.sh" "$version" "$out"
