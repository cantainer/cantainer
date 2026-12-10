#!/usr/bin/env bash
# Publish the npm packages packaging/npm.sh wrote, platform packages first:
#
#   packaging/npm-publish.sh VERSION OUT
#
# A version already on npm is skipped, so a re-run continues where one stopped. Prereleases
# (VERSION with a `-`) get the `next` dist-tag instead of `latest`. Authentication is npm's
# trusted publishing (GitHub Actions OIDC; provenance is added by npm), set up as in
# design/RELEASING.md, "npm". With NPM_DRY_RUN=1, `npm publish --dry-run` only.
set -euo pipefail

version="${1:?usage: packaging/npm-publish.sh VERSION OUT}"
# Absolute: npm reads a relative `dir/file.tgz` as a GitHub repository (user/repo).
out="$(cd "${2:?missing OUT}" && pwd)"

flags=(--access public)
[[ "$version" == *-* ]] && flags+=(--tag next)
[ "${NPM_DRY_RUN:-}" = 1 ] && flags+=(--dry-run)

for name in canx-linux-x64 canx-linux-arm64 canx; do
  file="$out/cantainer-$name-$version.tgz"
  [ -f "$file" ] || { echo "npm-publish: $file is missing" >&2; exit 1; }
  if [ "$(npm view "@cantainer/$name@$version" version 2> /dev/null)" = "$version" ]; then
    echo "npm-publish: @cantainer/$name $version is already on npm"
    continue
  fi
  npm publish "$file" "${flags[@]}"
done
