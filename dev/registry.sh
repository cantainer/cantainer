#!/usr/bin/env bash
# A local OCI registry for testing `cant push`/`cant pull`, in the dev container, on a Mac and
# in CI: CNCF distribution on Linux; zot on macOS, for which distribution publishes no build.
# Pinned releases, checksums checked against the values below. Bash 3.2 (macOS's) is enough.
#
#   dev/registry.sh install   # download the registry binary to $REGISTRY_BIN (default ~/.local/bin)
#   dev/registry.sh start     # serve on 127.0.0.1:5000 (storage in $REGISTRY_DIR), in the background
#   dev/registry.sh stop
#   dev/registry.sh status
set -euo pipefail

bin_dir=${REGISTRY_BIN:-$HOME/.local/bin}
state=${REGISTRY_DIR:-${TMPDIR:-/tmp}/cant-registry}
addr=${REGISTRY_ADDR:-127.0.0.1:5000}

case "$(uname -s)/$(uname -m)" in
Linux/x86_64)
  kind=distribution VERSION=3.1.2
  asset=registry_${VERSION}_linux_amd64.tar.gz
  sha=40df2224d410f72ae425c3371873b078bbdbda3b8b612be9571f0e6751f3acc8
  ;;
Linux/aarch64)
  kind=distribution VERSION=3.1.2
  asset=registry_${VERSION}_linux_arm64.tar.gz
  sha=09d26f88d2c0f161bd1b8bfc6c123571cc3d291dcca8af5477b3cacc4ec95e73
  ;;
Darwin/arm64)
  kind=zot VERSION=2.1.24
  asset=zot-darwin-arm64
  sha=4c3f68ed783aee768bca52293db9e6bb8b7813cd7cb161a7977023037b34acef
  ;;
*) echo "registry.sh: no pinned registry build for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac
bin=$bin_dir/$kind
marker=$bin_dir/.$kind-version

check_sha() {
  if command -v sha256sum >/dev/null; then
    echo "$sha  $1" | sha256sum -c --quiet -
  else
    echo "$sha  $1" | shasum -a 256 -c --quiet -
  fi
}

install() {
  if [ -x "$bin" ] && [ "$(cat "$marker" 2>/dev/null)" = "$VERSION" ]; then
    echo "$kind v$VERSION already in $bin_dir"
    return
  fi
  local tmp
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  if [ "$kind" = distribution ]; then
    curl -fsSL -o "$tmp/$asset" \
      "https://github.com/distribution/distribution/releases/download/v${VERSION}/${asset}"
    check_sha "$tmp/$asset"
    tar -xzf "$tmp/$asset" -C "$tmp" registry
    mv "$tmp/registry" "$tmp/bin"
  else
    curl -fsSL -o "$tmp/bin" \
      "https://github.com/project-zot/zot/releases/download/v${VERSION}/${asset}"
    check_sha "$tmp/bin"
  fi
  mkdir -p "$bin_dir"
  mv "$tmp/bin" "$bin"
  chmod 0755 "$bin"
  echo "$VERSION" >"$marker"
  echo "installed $kind v$VERSION to $bin_dir"
}

start() {
  if status >/dev/null; then
    echo "$kind already running on $addr"
    return
  fi
  mkdir -p "$state/data"
  if [ "$kind" = distribution ]; then
    cat >"$state/config.yml" <<YAML
version: 0.1
log:
  level: warn
storage:
  filesystem:
    rootdirectory: $state/data
  delete:
    enabled: true
http:
  addr: $addr
YAML
    "$bin" serve "$state/config.yml" >"$state/log" 2>&1 &
  else
    cat >"$state/config.json" <<JSON
{
  "distSpecVersion": "1.1.1",
  "storage": { "rootDirectory": "$state/data", "gc": false },
  "http": { "address": "${addr%:*}", "port": "${addr##*:}" },
  "log": { "level": "warn" }
}
JSON
    "$bin" serve "$state/config.json" >"$state/log" 2>&1 &
  fi
  echo $! >"$state/pid"
  for _ in $(seq 100); do
    if curl -fsS "http://$addr/v2/" >/dev/null 2>&1; then
      echo "$kind running on $addr (log: $state/log)"
      return
    fi
    sleep 0.1
  done
  echo "registry.sh: registry didn't start; log:" >&2
  cat "$state/log" >&2
  exit 1
}

stop() {
  if [ -f "$state/pid" ]; then
    kill "$(cat "$state/pid")" 2>/dev/null || true
    rm -f "$state/pid"
  fi
}

status() {
  curl -fsS "http://$addr/v2/" >/dev/null 2>&1 && echo "running on $addr"
}

case ${1:-} in
install | start | stop | status) "$1" ;;
*) echo "usage: dev/registry.sh install|start|stop|status" >&2; exit 2 ;;
esac
