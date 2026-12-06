#!/usr/bin/env bash
# Builds the ghcr.io/cantainer/cant image (packaging/image/Dockerfile).
#
#   packaging/image.sh push VERSION DIST DIGEST_FILE
#                                          release: amd64 + arm64 from DIST's tarballs, pushed as
#                                          :VERSION, and :latest unless VERSION is a prerelease
#                                          (docker must be logged in to ghcr.io); writes the
#                                          pushed index's digest to DIGEST_FILE, for signing
#   packaging/image.sh load TAG BINARY     CI: the Docker server's architecture from BINARY, loaded
#                                          into the local docker as TAG
set -euo pipefail
umask 022

root="$(cd "$(dirname "$0")/.." && pwd)"
repo=ghcr.io/cantainer/cant
die() { echo "image: $*" >&2; exit 1; }

ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp "$root/packaging/image/Dockerfile" "$root/dist/cant-seccomp.json" \
  "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$ctx/"
# canx is cant under another name: a symlink (copied as one from a directory; scratch has no ln).
mkdir "$ctx/links" && ln -s cant "$ctx/links/canx"
labels=(
  --label "org.opencontainers.image.source=https://github.com/cantainer/cantainer"
  --label "org.opencontainers.image.description=cant, the Cantainer CLI: a static binary to copy into any image"
  --label "org.opencontainers.image.licenses=MIT OR Apache-2.0"
)

case "${1:-}" in
  push)
    version="${2:?usage: packaging/image.sh push VERSION DIST DIGEST_FILE}"
    dist="${3:?missing DIST}"
    digest_file="${4:?missing DIGEST_FILE}"
    for pair in amd64:x86_64 arm64:aarch64; do
      arch="${pair%%:*}"
      tarball="$dist/cant-v$version-${pair#*:}-unknown-linux-musl.tar.gz"
      [ -f "$tarball" ] || die "no $tarball"
      tar -xzf "$tarball" -O "cant-v$version-${pair#*:}-unknown-linux-musl/cant" > "$ctx/cant-$arch"
    done
    tags=(--tag "$repo:$version")
    [[ "$version" == *-* ]] || tags+=(--tag "$repo:latest")
    # Reproducible: file times and the image's created time from the release commit.
    export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}"
    docker buildx create --use --name cant-image >/dev/null 2>&1 || docker buildx use cant-image
    docker buildx build --platform linux/amd64,linux/arm64 "${tags[@]}" "${labels[@]}" \
      --label "org.opencontainers.image.version=$version" \
      --provenance=false --output type=registry,rewrite-timestamp=true \
      --metadata-file "$ctx/metadata.json" "$ctx"
    digest="$(jq -r '."containerimage.digest"' "$ctx/metadata.json")"
    [[ "$digest" == sha256:* ]] || die "no digest in buildx's metadata"
    echo "$repo@$digest" | tee "$digest_file"
    ;;
  load)
    tag="${2:?usage: packaging/image.sh load TAG BINARY}"
    binary="${3:?missing BINARY}"
    # The Docker server's architecture (it builds and runs the image), not this shell's.
    machine="$(docker info --format '{{.Architecture}}')"
    case "$machine" in
      x86_64 | amd64) arch=amd64 ;;
      aarch64 | arm64) arch=arm64 ;;
      *) die "no image for $machine" ;;
    esac
    cp "$binary" "$ctx/cant-$arch"
    docker build --tag "$tag" "${labels[@]}" "$ctx"
    ;;
  *) die "usage: packaging/image.sh push VERSION DIST DIGEST_FILE | load TAG BINARY" ;;
esac
