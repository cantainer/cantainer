#!/usr/bin/env bash
# The documentation site: the same commands locally and in CI.
#
#   dev/docs.sh setup    # a virtualenv in .venv-docs with the pinned tools (Python >= 3.11)
#   dev/docs.sh serve    # generate the reference, preview at http://127.0.0.1:8000
#   dev/docs.sh build    # generate the reference, strict build into site/ (any warning fails)
#   dev/docs.sh check    # build, then check the manifest examples, the pages' description
#                        # lengths, old paths, and what the pages say about cans against Can
#                        # Hub's catalog (scripts/docs/check-claims.py); warn about comparison
#                        # pages not reviewed for 180 days
#   dev/docs.sh tutorial # run the getting-started tutorials' commands and Cantainer's side of
#                        # the comparison examples (Linux with Landlock)
#
# The CLI reference (docs/reference/cli/) and llms.txt/llms-full.txt (not committed) are
# generated at build time; the CLI reference from a cant binary:
# $CANT_BIN if set (a release build uses that release's binary), else `cargo build -p
# cantainer`. The tools are pinned with hashes in requirements-docs.txt (regenerate it from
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
    local py
    py=$(python) || exit 1   # its exit only leaves the $(...) subshell
    "$py" -m venv "$venv"
    "$venv/bin/pip" install --quiet --require-hashes -r requirements-docs.txt
    "$venv/bin/pip" install --quiet --no-deps -r requirements-mike.txt
    touch "$venv/.stamp"
  fi
}

cant_bin() {
  if [ -n "${CANT_BIN:-}" ]; then
    echo "$CANT_BIN"
  else
    cargo build --quiet -p cantainer >&2
    echo "${CARGO_TARGET_DIR:-$root/target}/debug/cant"
  fi
}

reference() {
  rm -rf docs/reference/cli
  "$venv/bin/python" scripts/docs/cli.py "$1" docs/reference/cli
  "$venv/bin/python" scripts/docs/llms.py docs mkdocs.yml
}

# Repository paths that moved in step 6.9 (design/DOCS-SITE.md, D2). Past CHANGELOG entries
# keep them as history.
old_paths() {
  local pattern='docs/(ARCHITECTURE|PLAN-MCP-CANS|AI-CANS|CANS|NETWORK-ALLOWLIST|MCP-RUNTIMES|RELEASING|VISION|INSTALL|MANIFEST|CANFILE|USING-CANS|AGENTS|COMPARISON)\.md|docs/research/'
  if git grep -nE "$pattern" -- . ':!CHANGELOG.md' ':!dev/docs.sh' ':!design/DOCS-SITE.md'; then
    echo "dev/docs.sh: the paths above moved (docs/ is the site, design notes are in design/)" >&2
    return 1
  fi
}

# Comparison pages (docs/comparisons/) say when they were last checked against the projects they
# describe (front matter `last_reviewed`); an old review is a warning, never a failure, so a
# release isn't blocked by another project's documentation (docs/comparisons/methodology.md).
reviewed() {
  "$venv/bin/python" - <<'PY'
import datetime, pathlib, re
today = datetime.date.today()
for page in sorted(pathlib.Path("docs/comparisons").glob("*.md")):
    m = re.search(r"^last_reviewed:\s*(\d{4}-\d{2}-\d{2})\s*$", page.read_text(), re.M)
    if not m:
        print(f"::warning::{page} has no last_reviewed date")
        continue
    age = (today - datetime.date.fromisoformat(m.group(1))).days
    if age > 180:
        print(f"::warning::{page} was last reviewed {age} days ago ({m.group(1)}); see docs/comparisons/methodology.md")
PY
}

case "${1:-}" in
  setup) setup ;;
  serve) setup; reference "$(cant_bin)"; exec "$venv/bin/zensical" serve ;;
  build) setup; reference "$(cant_bin)"; NO_COLOR=1 "$venv/bin/zensical" build --clean --strict ;;
  check)
    setup
    cant="$(cant_bin)"
    reference "$cant"
    NO_COLOR=1 "$venv/bin/zensical" build --clean --strict
    "$venv/bin/python" scripts/docs/check-examples.py "$cant" docs
    "$venv/bin/python" scripts/docs/check-descriptions.py site
    "$venv/bin/python" scripts/docs/check-claims.py
    old_paths
    reviewed
    ;;
  tutorial)
    cant="$(cant_bin)"
    scripts/docs/check-tutorial.sh "$cant"
    scripts/docs/check-comparisons.sh "$cant"
    ;;
  *) sed -n '2,14p' "$0" >&2; exit 2 ;;
esac
