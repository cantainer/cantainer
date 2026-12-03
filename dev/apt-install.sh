#!/usr/bin/env bash
# Install Debian/Ubuntu packages in CI, retrying `apt-get update` when a mirror is mid-sync.
#
#   dev/apt-install.sh PACKAGE...
#
# A mirror that is publishing a new index serves a Release file that doesn't match its package
# lists ("File has unexpected size ... Mirror sync in progress?"), and `apt-get update` fails.
# That is transient: ports.ubuntu.com (the arm64 runners' mirror) did it on 2026-12-02 and
# failed two CI jobs. Up to three attempts, 30 s apart, then the install. Runs as root through
# sudo unless it already is root.
set -euo pipefail

[ "$#" -gt 0 ] || { echo "usage: dev/apt-install.sh PACKAGE..." >&2; exit 2; }

sudo=()
[ "$(id -u)" -eq 0 ] || sudo=(sudo)

# A mirror that stops answering must fail the attempt, not hang the job (2026-12-03: a cross
# job sat in apt for over 7 minutes).
net=(-o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o Acquire::Retries=3)

attempts=3
for i in $(seq 1 "$attempts"); do
  if "${sudo[@]}" apt-get "${net[@]}" update; then
    break
  fi
  if [ "$i" -eq "$attempts" ]; then
    echo "apt-install: apt-get update failed $attempts times" >&2
    exit 1
  fi
  echo "apt-install: apt-get update failed (attempt $i of $attempts), retrying in 30 s" >&2
  sleep 30
done

"${sudo[@]}" apt-get "${net[@]}" install -y --no-install-recommends "$@"
