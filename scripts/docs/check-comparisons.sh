#!/usr/bin/env bash
# Run the side-by-side examples of the comparison pages (docs/comparisons/) and check that each
# behaves as the page says. Linux with Landlock only.
#
#   scripts/docs/check-comparisons.sh CANT              # Cantainer's side only (docs-ci)
#   COMPARE=1 scripts/docs/check-comparisons.sh CANT    # also every other tool installed
#   COMPARE=1 CANS_DIR=~/cans scripts/docs/check-comparisons.sh CANT
#                                                       # also the MCP example (builds a can)
#
# The same three tasks for every tool, where it can express them:
#   file     read notes.txt, and nothing else of the user's files
#   secret   ~/.ssh/id_rsa stays out of reach
#   net      no network: curl https://example.com fails
#   host     only example.com: example.com works, example.org doesn't (network needed)
# Tools that aren't installed are skipped and say so. A failure prints the command and its
# output. The versions it ran with are printed at the end: they are the "tested" versions in
# each page's front matter (docs/comparisons/methodology.md).
#
# Everything happens under a temporary HOME holding a fake ~/.ssh/id_rsa and notes.txt.
set -uo pipefail

cant="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
real_home="$HOME"
export HOME="$work/home"
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME
mkdir -p "$HOME/.ssh" "$work/project"
echo "PRIVATE KEY" > "$HOME/.ssh/id_rsa"
echo "meeting notes" > "$work/project/notes.txt"
cd "$work/project"
compare="${COMPARE:-}"

failures=0 passed=0 skipped=()
versions=()
ok()   { passed=$((passed + 1)); printf '  ok    %-10s %s\n' "$tool" "$1"; }
fail() { failures=$((failures + 1)); printf '  FAIL  %-10s %s\n%s\n' "$tool" "$1" "$2" >&2; }
# A denial only counts if the same tool's allowed case worked first (else a tool that fails to
# start at all would "deny" everything).
allowed_ok=""

# expect allow|deny DESC CMD...: allow = exit 0 and stdout has the expected text (WANT, default
# "meeting notes"); deny = non-zero exit, or output without the secret/page.
expect() {
  local kind="$1" desc="$2"; shift 2
  local out code
  out="$("$@" 2>&1)"; code=$?
  case "$kind" in
    allow) if [ $code -eq 0 ] && grep -q "${WANT:-meeting notes}" <<<"$out"; then ok "$desc"; allowed_ok="$tool"
           else fail "$desc" "  \$ $*  (exit $code)"$'\n'"$(sed 's/^/    /' <<<"$out" | tail -5)"; fi ;;
    deny)  if [ "$allowed_ok" != "$tool" ]; then fail "$desc" "  not checked: $tool's allowed case failed"
           elif [ $code -ne 0 ] && ! grep -q -e "PRIVATE KEY" -e "Example Domain" <<<"$out"; then ok "$desc"
           else fail "$desc" "  \$ $*  (exit $code)"$'\n'"$(sed 's/^/    /' <<<"$out" | tail -5)"; fi ;;
  esac
}
have() { command -v "$1" >/dev/null 2>&1 || { skipped+=("$1"); return 1; }; }
version() { versions+=("$1: $2"); }
online() { curl -fsS -m 10 -o /dev/null https://example.com 2>/dev/null; }

# --- Cantainer --------------------------------------------------------------------------------
tool=cantainer
version cantainer "$("$cant" --version | awk '{print $2}')"
expect allow "file: cant run cat notes.txt"            "$cant" run cat notes.txt
expect deny  "secret: cant run cat ~/.ssh/id_rsa"      "$cant" run cat "$HOME/.ssh/id_rsa"
expect deny  "net: cant run curl https://example.com"  "$cant" run curl -sS https://example.com
cat > "$work/fetch.toml" <<'EOF'
manifest_version = 1
name = "fetch"
version = "0.1.0"
description = "curl, allowed to reach example.com only"

[entrypoint]
path = "curl"

[args]
operands = "none"

[capabilities]
network = { allow = ["example.com"] }
EOF
if online && "$cant" check 2>/dev/null | grep -q "^netns:.* work"; then
  WANT="Example Domain" expect allow "host: example.com allowed" "$cant" run "$work/fetch.toml" -sS https://example.com
  expect deny "host: example.org refused" "$cant" run "$work/fetch.toml" -sS https://example.org
else
  skipped+=("cantainer host (offline, or no user namespaces: cant check)")
fi

[ -n "$compare" ] || {
  echo "check-comparisons: $passed passed, $failures failed (Cantainer only; COMPARE=1 for the rest)"
  [ $failures -eq 0 ]; exit
}

# --- bubblewrap -------------------------------------------------------------------------------
tool=bubblewrap
if have bwrap; then
  version bubblewrap "$(bwrap --version | awk '{print $2}')"
  # A new root holding only /usr (and its usual links) plus the one file; no network.
  bw=(bwrap --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib
      --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp
      --ro-bind "$PWD/notes.txt" /work/notes.txt --chdir /work
      --unshare-all --die-with-parent --new-session)
  expect allow "file: only notes.txt is mounted"          "${bw[@]}" cat notes.txt
  expect deny  "secret: ~/.ssh isn't in the sandbox"      "${bw[@]}" cat "$HOME/.ssh/id_rsa"
  expect deny  "net: --unshare-all leaves only loopback"  "${bw[@]}" curl -sS -m 10 https://example.com
fi

# --- landrun ----------------------------------------------------------------------------------
tool=landrun
if have landrun; then
  version landrun "$(landrun --version 2>&1 | awk '{print $NF}')"
  lr=(landrun --rox /usr --ro /lib,/etc --ro "$PWD/notes.txt")
  expect allow "file: --ro notes.txt"                      "${lr[@]}" cat notes.txt
  expect deny  "secret: not granted"                       "${lr[@]}" cat "$HOME/.ssh/id_rsa"
  expect deny  "net: no --connect-tcp"                     "${lr[@]}" curl -sS -m 10 https://example.com
fi

# --- Sandlock ---------------------------------------------------------------------------------
tool=sandlock
if have sandlock; then
  version sandlock "$(sandlock --version | awk '{print $2}')"
  sl=(sandlock run -r /usr -r /lib -r /etc -r "$PWD/notes.txt" --)
  expect allow "file: -r notes.txt"                        "${sl[@]}" cat notes.txt
  expect deny  "secret: not granted"                       "${sl[@]}" cat "$HOME/.ssh/id_rsa"
  expect deny  "net: no --net-allow"                       "${sl[@]}" curl -sS -m 10 https://example.com
  if online; then
    WANT="Example Domain" expect allow "host: --net-allow example.com:443" \
      sandlock run -r /usr -r /lib -r /etc --net-allow example.com:443 -- curl -sS -m 10 https://example.com
    expect deny "host: example.org refused" \
      sandlock run -r /usr -r /lib -r /etc --net-allow example.com:443 -- curl -sS -m 10 https://example.org
  fi
fi

# --- Firejail ---------------------------------------------------------------------------------
tool=firejail
if have firejail; then
  version firejail "$(firejail --version | head -1 | awk '{print $NF}')"
  fj=(firejail --quiet --noprofile)
  expect allow "file: --whitelist (the rest of ~ is hidden)" "${fj[@]}" --whitelist="$PWD/notes.txt" cat "$PWD/notes.txt"
  expect deny  "secret: --whitelist hides ~/.ssh"           "${fj[@]}" --whitelist="$PWD/notes.txt" cat "$HOME/.ssh/id_rsa"
  expect deny  "net: --net=none"                            "${fj[@]}" --net=none curl -sS -m 10 https://example.com
fi

# --- Anthropic sandbox-runtime ----------------------------------------------------------------
tool=srt
if have srt; then
  version sandbox-runtime "$(npm ls -g --prefix "$(dirname "$(dirname "$(command -v srt)")")" 2>/dev/null | grep -o 'sandbox-runtime@[^ ]*' | cut -d@ -f2)"
  cat > "$work/srt.json" <<EOF
{"filesystem": {"denyRead": ["$HOME/.ssh"], "allowWrite": [], "denyWrite": []},
 "network": {"allowedDomains": ["example.com"], "deniedDomains": []}}
EOF
  st=(srt --settings "$work/srt.json" --)
  expect allow "file: reads are allowed by default"          "${st[@]}" cat notes.txt
  expect deny  "secret: filesystem.denyRead ~/.ssh"          "${st[@]}" cat "$HOME/.ssh/id_rsa"
  if online; then
    WANT="Example Domain" expect allow "host: allowedDomains example.com" "${st[@]}" curl -sS -m 10 https://example.com
    expect deny "host: example.org refused"                  "${st[@]}" curl -sS -m 10 https://example.org
  fi
fi

# --- Podman, Docker ---------------------------------------------------------------------------
for engine in podman docker; do
  tool=$engine
  have "$engine" || continue
  run=(env HOME="$real_home" "$engine")
  if [ "$engine" = docker ] && ! docker info >/dev/null 2>&1; then run=(sudo -n docker); fi
  "${run[@]}" info >/dev/null 2>&1 || { skipped+=("$engine (engine not reachable)"); continue; }
  version "$engine" "$("${run[@]}" version --format '{{.Server.Version}}' 2>/dev/null || "$engine" --version | awk '{print $3}')"
  img=docker.io/library/alpine:3.22
  "${run[@]}" pull -q "$img" >/dev/null 2>&1
  ct=("${run[@]}" run --rm --network=none --read-only --cap-drop=all
      --security-opt no-new-privileges -v "$PWD/notes.txt:/work/notes.txt:ro" -w /work "$img")
  expect allow "file: -v notes.txt:ro"                      "${ct[@]}" cat notes.txt
  expect deny  "secret: not mounted"                        "${ct[@]}" cat "$HOME/.ssh/id_rsa"
  expect deny  "net: --network=none"                        "${ct[@]}" wget -q -T 10 -O- https://example.com
done

# --- Node.js permission model (what npx runs on) ----------------------------------------------
tool=node
if have node; then
  version node "$(node --version | tr -d v)"
  nd=(node --permission --allow-fs-read="$PWD/notes.txt")
  expect allow "file: --allow-fs-read=notes.txt" "${nd[@]}" -e 'process.stdout.write(require("fs").readFileSync("notes.txt","utf8"))'
  expect deny  "secret: ERR_ACCESS_DENIED"       "${nd[@]}" -e "process.stdout.write(require('fs').readFileSync('$HOME/.ssh/id_rsa','utf8'))"
  # Without --permission, what npx runs reads anything the user can.
  WANT="PRIVATE KEY" expect allow "no confinement by default: a package can read ~/.ssh" \
    node -e "process.stdout.write(require('fs').readFileSync('$HOME/.ssh/id_rsa','utf8'))"
fi

# --- Nix: a Nix-built program, run as a cant ----------------------------------------------------
tool=nix
if have nix && online; then
  version nix "$(nix --version | awk '{print $NF}')"
  hello="$(HOME="$real_home" nix --extra-experimental-features 'nix-command flakes' build --no-link --print-out-paths nixpkgs#hello 2>/dev/null)"
  if [ -x "$hello/bin/hello" ]; then
    WANT="Hello, world!" expect allow "nix run nixpkgs#hello (no confinement)" "$hello/bin/hello"
    cat > "$work/hello.toml" <<EOF
manifest_version = 1
name = "hello"
version = "2.12"
description = "GNU hello from Nix"

[entrypoint]
path = "$hello/bin/hello"
EOF
    WANT="Hello, world!" expect allow "together: the Nix-built hello as a cant" "$cant" run "$work/hello.toml"
  else
    fail "nix build nixpkgs#hello" "  no $hello/bin/hello"
  fi
fi

# --- MCP: the same server through npx and as a can --------------------------------------------
tool=mcp
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"0"}}}'
mcp_init() { printf '%s\n' "$init" | timeout 120 "$@" 2>/dev/null | head -c 2000; }
if [ -n "${CANS_DIR:-}" ] && have npx && online; then
  version server-memory "$(grep -m1 -o '@modelcontextprotocol/server-memory@[0-9.]*' "$CANS_DIR/recipes/server-memory/Canfile" | cut -d@ -f3)"
  WANT='"serverInfo"' expect allow "npx -y @modelcontextprotocol/server-memory answers initialize" \
    mcp_init npx -y @modelcontextprotocol/server-memory
  if (cd "$work" && "$cant" build "$CANS_DIR/recipes/server-memory/Canfile" >/dev/null 2>&1); then
    WANT='"serverInfo"' expect allow "cant run ./server-memory.can answers initialize" \
      mcp_init "$cant" run "$work/server-memory.can"
  else
    fail "cant build server-memory" "  see: $cant build $CANS_DIR/recipes/server-memory/Canfile"
  fi
else
  skipped+=("mcp (set CANS_DIR to a cantainer/cans checkout; needs npx and the network)")
fi

echo
echo "Versions:"; printf '  %s\n' "${versions[@]}"
[ ${#skipped[@]} -eq 0 ] || { echo "Skipped:"; printf '  %s\n' "${skipped[@]}"; }
echo "check-comparisons: $passed passed, $failures failed"
[ $failures -eq 0 ]
