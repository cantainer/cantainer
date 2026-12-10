#!/usr/bin/env bash
# The documentation site: the same commands locally and in CI.
#
#   dev/docs.sh setup    # a virtualenv in .venv-docs with the pinned tools (Python >= 3.11)
#   dev/docs.sh serve    # preview at http://127.0.0.1:8000, rebuilt on save
#   dev/docs.sh build    # strict build into site/ (any warning fails)
#
# The tools are pinned with hashes in requirements-docs.txt (regenerate it from
# requirements-docs.in, as that file says) and Zensical's mike fork by commit in
# requirements-mike.txt. None of this is part of cant.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
venv="${DOCS_VENV:-$root/.venv-docs}"
cd "$root"

python() {
  local p
  for p in python3.14 python3.13 python3.12 python3.11 python3; do
    if command -v "$p" >/dev/null &&
       "$p" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
      echo "$p"
      return
    fi
  done
  echo "dev/docs.sh: needs Python 3.11 or later (Zensical); none found on PATH" >&2
  exit 1
}

setup() {
  if [ ! -x "$venv/bin/zensical" ] || [ requirements-docs.txt -nt "$venv/.stamp" ] ||
     [ requirements-mike.txt -nt "$venv/.stamp" ]; then
    "$(python)" -m venv "$venv"
    "$venv/bin/pip" install --quiet --require-hashes -r requirements-docs.txt
    "$venv/bin/pip" install --quiet --no-deps -r requirements-mike.txt
    touch "$venv/.stamp"
  fi
}

case "${1:-}" in
  setup) setup ;;
  serve) setup; exec "$venv/bin/zensical" serve ;;
  build) setup; NO_COLOR=1 "$venv/bin/zensical" build --clean --strict ;;
  *) sed -n '2,7p' "$0" >&2; exit 2 ;;
esac
