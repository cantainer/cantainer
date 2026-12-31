#!/usr/bin/env bash
# What nix-watch.yml does after a release (design/NIX.md).
#
#   packaging/nix/watch.sh nur VERSION            wait until NUR offers VERSION; prints `listed`,
#                                                 or `unlisted` when NUR doesn't have Cantainer
#   packaging/nix/watch.sh install REF VERSION    install the flake output REF as a user does, and
#                                                 run a cant: it reads its file and no other
#
# NUR_RAW, WATCH_POLL and WATCH_LIMIT are for tests.
set -euo pipefail

usage() { echo "usage: packaging/nix/watch.sh nur VERSION | install REF VERSION" >&2; exit 2; }
fail() { echo "::error::$*" >&2; exit 1; }
raw="${NUR_RAW:-https://raw.githubusercontent.com}"
get() { curl -fsSL --retry 3 --max-time 60 "$raw/$1"; }

# The version NUR's lock points to: `unlisted`, a version, or nothing while it has none yet.
offered() {
  local listed rev
  listed="$(get nix-community/NUR/HEAD/repos.json \
    | python3 -I -c 'import json, sys; print("cantainer" in json.load(sys.stdin)["repos"])')" || return 0
  if [ "$listed" = False ]; then echo unlisted; return; fi
  rev="$(get nix-community/NUR/HEAD/repos.json.lock \
    | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["repos"].get("cantainer", {}).get("rev", ""))')" || return 0
  [[ "$rev" =~ ^[0-9a-f]{40}$ ]] || return 0
  get "cantainer/nur-packages/$rev/pkgs/cantainer/release.json" \
    | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["version"])' || return 0
}

case "${1:-}" in
  nur)
    version="${2:-}"
    [ -n "$version" ] || usage
    for _ in $(seq 1 "${WATCH_LIMIT:-60}"); do
      now="$(offered)"
      case "$now" in
        unlisted) echo unlisted; exit 0 ;;
        "$version") echo listed; exit 0 ;;
      esac
      echo "NUR offers ${now:-nothing yet}, waiting for $version" >&2
      sleep "${WATCH_POLL:-120}"
    done
    fail "NUR still doesn't offer $version (it has ${now:-nothing})"
    ;;
  install)
    ref="${2:-}" version="${3:-}"
    [ -n "$ref" ] && [ -n "$version" ] || usage
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    nix profile install --print-build-logs --profile "$work/profile" "$ref"
    cant="$work/profile/bin/cant"
    [ "$("$cant" --version)" = "cant $version" ] || fail "$ref is $("$cant" --version), not $version"
    [ "$("$work/profile/bin/canx" --version)" = "canx $version" ] || fail "canx isn't $version"
    "$cant" check
    mkdir "$work/project"
    cd "$work/project"
    echo granted > notes.txt
    echo hidden > other.txt
    # As nur-packages' check.sh: `cat other.txt FILE`, where only FILE, named on the command line,
    # is granted. `cat` by its path, since not every system with Nix has it in /bin.
    cat > two.toml <<TOML
manifest_version = 1
name = "two"
version = "0.1.0"
[entrypoint]
path = "$(command -v cat)"
args = ["other.txt"]
[args]
operands = "r"
TOML
    out="$("$cant" run ./two.toml notes.txt 2>&1)" || true
    echo "$out"
    grep -qx granted <<< "$out" || fail "the cant couldn't read the file it was given"
    if grep -qx hidden <<< "$out"; then fail "the cant read a file it wasn't given"; fi
    echo "watch: $ref is cant $version, and a cant reads the file it was given and nothing else"
    ;;
  *) usage ;;
esac
