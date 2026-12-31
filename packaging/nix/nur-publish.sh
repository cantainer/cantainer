#!/usr/bin/env bash
# Publish a release to the Nix User Repository: write cantainer/nur-packages again (nur.sh) and
# ask NUR to look at it (design/NIX.md).
#
#   packaging/nix/nur-publish.sh VERSION DISTDIR
#
# DISTDIR holds the release's cantainer-VERSION.tar.xz, checked by the caller against the signed
# SHA256SUMS. Environment:
#   NUR_DEPLOY_KEY   SSH deploy key for cantainer/nur-packages (required)
#   NUR_REMOTE, NUR_REFRESH
#                    override the git remote and NUR's refresh address (for tests)
#
# Used by release.yml (stable releases, where a failure is only a warning) and nur.yml. Running it
# twice adds no commit; a repository that already has a newer version is left alone.
set -euo pipefail
umask 022

version="${1:?usage: packaging/nix/nur-publish.sh VERSION DISTDIR}"
dist="$(cd "${2:?missing DISTDIR}" && pwd)"
root="$(cd "$(dirname "$0")/../.." && pwd)"
[ -n "${NUR_DEPLOY_KEY:-}" ] || { echo "nur-publish: NUR_DEPLOY_KEY is not set (design/RELEASING.md, \"NUR\")" >&2; exit 1; }
remote="${NUR_REMOTE:-git@github.com:cantainer/nur-packages.git}"
refresh="${NUR_REFRESH:-https://nur-update.nix-community.org/update?repo=cantainer}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(umask 077 && printf '%s\n' "$NUR_DEPLOY_KEY" > "$work/key")
# GitHub's host key, from https://api.github.com/meta, as in packaging/publish-channels.sh.
echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$work/known_hosts"
export GIT_SSH_COMMAND="ssh -i $work/key -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/known_hosts -o StrictHostKeyChecking=yes"

repo="$work/nur-packages"
git clone -q --depth 1 "$remote" "$repo"
published="$(sed -n 's/^ *"version": "\(.*\)",*$/\1/p' "$repo/pkgs/cantainer/release.json" 2>/dev/null || true)"
newest="$(printf '%s\n%s\n' "$published" "$version" | sort -V | tail -n1)"
if [ "$newest" != "$version" ]; then
  echo "::notice::nur-packages has $published, newer than $version; left alone"
  exit 0
fi

# From nothing, so a file nur.sh no longer writes goes too.
find "$repo" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
"$root/packaging/nix/nur.sh" "$version" "$dist" "$repo"
git -C "$repo" add -A
if git -C "$repo" diff --cached --quiet; then
  echo "nur-publish: nur-packages: no changes"
else
  git -C "$repo" -c user.name="Cantainer release" \
    -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit -q -m "cantainer $version"
  git -C "$repo" push -q origin HEAD
  echo "nur-publish: nur-packages: pushed $version"
fi

# NUR looks by itself about once a day; this only makes it sooner.
curl -fsS -X POST --retry 3 --max-time 60 -o /dev/null "$refresh" \
  || echo "::warning::NUR didn't take the refresh request; it looks for updates by itself about once a day"
