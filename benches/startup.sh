#!/usr/bin/env bash
# Startup overhead of `cant run cat` versus plain `cat`.
#
#   benches/startup.sh            # 1000 runs each (needs hyperfine)
#   RUNS=200 benches/startup.sh
#
# Both commands read the same small file. The difference in mean time is cant's overhead:
# parsing the manifest, resolving libraries, building Landlock and seccomp rules (on macOS the
# Seatbelt profile), and the extra execve. On macOS a third command runs with the compiled-profile
# cache off (CANT_PROFILE_CACHE=0), so the compile shows beside a cached start.
set -euo pipefail

RUNS="${RUNS:-1000}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

command -v hyperfine >/dev/null || {
  echo "hyperfine is required (apt install hyperfine, or brew install hyperfine)"
  exit 1
}

cargo build --release --quiet --manifest-path "$ROOT/Cargo.toml"
CANT="$ROOT/target/release/cant"
"$CANT" check >/dev/null || { echo "this kernel cannot sandbox cants (see: $CANT check)"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
echo "hello" > "$WORK/notes.txt"
cd "$WORK"

if [ "$(uname -s)" = Darwin ]; then
  echo "macOS: $(sw_vers -productVersion) ($(sw_vers -buildVersion))  cpu: $(sysctl -n machdep.cpu.brand_string)"
  # The cache is per user: keep this run's entries out of the user's own.
  export XDG_DATA_HOME="$WORK/data"
  hyperfine --shell=none --warmup 50 --runs "$RUNS" --export-markdown "$WORK/result.md" \
    -n "cat" "cat notes.txt" \
    -n "cant run cat, profile compiled" "env CANT_PROFILE_CACHE=0 $CANT run cat notes.txt" \
    -n "cant run cat, profile cached" "$CANT run cat notes.txt"
else
  echo "kernel: $(uname -r)  cpu: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
  hyperfine --shell=none --warmup 50 --runs "$RUNS" --export-markdown "$WORK/result.md" \
    -n "cat" "cat notes.txt" \
    -n "cant run cat" "$CANT run cat notes.txt"
fi
cat "$WORK/result.md"
