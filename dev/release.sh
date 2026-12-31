#!/usr/bin/env bash
# Prepare a release: bump the version, stamp the changelog, run every check, commit and tag.
#
#   dev/release.sh 0.0.2
#
# Nothing is pushed or published. To release, push the commit and the tag:
#
#   git push origin main v0.0.2
#
# The tag starts .github/workflows/release.yml, which waits for approval before publishing.
# See design/RELEASING.md.
set -euo pipefail

new="${1:?usage: dev/release.sh X.Y.Z}"
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
repo_url="https://github.com/cantainer/cantainer"

die() { echo "release: $*" >&2; exit 1; }

[[ "$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "'$new' is not a version (X.Y.Z)"

# --- Preconditions -------------------------------------------------------------------------
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die "not on main"
[ -z "$(git status --porcelain)" ] || die "working tree is not clean"
git fetch --quiet origin main --tags
[ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || die "main is not in sync with origin/main"
git rev-parse -q --verify "refs/tags/v$new" >/dev/null && die "tag v$new already exists"

# CI (all targets, arm64 tests, sandbox tests) must have passed on exactly this commit. When it
# has, clippy and the tests aren't run again here: the bump below changes only version numbers,
# `cargo publish --dry-run` still builds every crate, and the tag's verify job runs them all.
ci_passed=
if [ -z "${RELEASE_SKIP_CI_CHECK:-}" ]; then
  command -v gh >/dev/null || die "gh is needed to check CI (or set RELEASE_SKIP_CI_CHECK=1)"
  ci="$(gh run list --workflow ci.yml --commit "$(git rev-parse HEAD)" --limit 1 \
    --json status,conclusion --jq '.[0] | "\(.status) \(.conclusion)"' 2>/dev/null || true)"
  [ "$ci" = "completed success" ] \
    || die "CI has not passed on HEAD (${ci:-no run found}); wait for it or fix it"
  ci_passed=1
fi

# The OBS packages (obs-spec.yml: all 16 distribution/architecture builds, as the openSUSE
# Build Service makes them) must build from this commit too, stable releases only (the only
# ones that go to OBS). They run only here, not on every push: started now, waited for before
# the commit and tag below. A run that already passed on this commit counts.
obs_run=
if [ -z "${RELEASE_SKIP_OBS_CHECK:-}" ] && [[ "$new" != *-* ]]; then
  command -v gh >/dev/null || die "gh is needed for the OBS builds (or set RELEASE_SKIP_OBS_CHECK=1)"
  head="$(git rev-parse HEAD)"
  obs_run="$(gh run list --workflow obs-spec.yml --commit "$head" --status success --limit 1 \
    --json databaseId --jq '.[0].databaseId // empty' 2>/dev/null || true)"
  if [ -n "$obs_run" ]; then
    echo "release: the OBS builds passed on this commit (run $obs_run)"
    obs_run=passed
  else
    gh workflow run obs-spec.yml --ref main >/dev/null || die "couldn't start obs-spec.yml"
    for _ in $(seq 1 30); do
      obs_run="$(gh run list --workflow obs-spec.yml --commit "$head" --event workflow_dispatch --limit 1 \
        --json databaseId,status --jq '.[0] | select(.status != "completed") | .databaseId' 2>/dev/null || true)"
      [ -n "$obs_run" ] && break
      sleep 5
    done
    [ -n "$obs_run" ] || die "obs-spec.yml didn't start; run it by hand (or set RELEASE_SKIP_OBS_CHECK=1)"
    echo "release: the OBS builds are running ($repo_url/actions/runs/$obs_run); waited for before tagging"
  fi
fi

# The Nix package (nix.yml: the flake's and NUR's, design/NIX.md) must build from this commit on
# Linux too: asked for now, waited for before the commit and tag. macOS runners are often missing,
# so macOS doesn't decide.
nix_run=
if [ -z "${RELEASE_SKIP_NIX_CHECK:-}" ] && [[ "$new" != *-* ]]; then
  command -v gh >/dev/null || die "gh is needed for the Nix builds (or set RELEASE_SKIP_NIX_CHECK=1)"
  nix_run="$(dev/nix-check.sh start "$(git rev-parse HEAD)")" \
    || die "no Nix build for this commit; run nix.yml by hand (or set RELEASE_SKIP_NIX_CHECK=1)"
fi

# The workspace version is the first `version = "..."` line, in [workspace.package].
current="$(sed -n 's/^version = "\([^"]*\)"$/\1/p' Cargo.toml | head -n1)"
[ -n "$current" ] || die "cannot find the workspace version in Cargo.toml"
[ "$new" != "$current" ] || die "version is already $current"
highest="$(printf '%s\n%s\n' "$current" "$new" | sort -V | tail -n1)"
[ "$highest" = "$new" ] || die "$new is not higher than the current version $current"

dev/changelog-section.sh Unreleased >/dev/null \
  || die "add entries under '## [Unreleased]' in CHANGELOG.md first"

echo "release: $current -> $new"

# --- Bump ------------------------------------------------------------------------------------
# Workspace version and the exact pins on the internal crates.
perl -0pi -e "s/^version = \"\Q$current\E\"\$/version = \"$new\"/m" Cargo.toml
perl -pi -e "s/version = \"=\Q$current\E\"/version = \"=$new\"/g" Cargo.toml
# The OBS spec builds this release (design/OBS.md); rpm wants `~` for a pre-release's `-`.
perl -pi -e "s/^Version:(\s+).*\$/Version:\${1}${new//-/\~}/" packaging/obs/cantainer.spec
grep -qx "Version: *${new//-/\~}" packaging/obs/cantainer.spec || die "couldn't set the spec's Version"
perl -pi -e "s/^Version: .*\$/Version: ${new//-/\~}-1/; s/^DEBTRANSFORM-TAR: .*\$/DEBTRANSFORM-TAR: cantainer-$new.tar.xz/" packaging/obs/cantainer.dsc
grep -qx "Version: ${new//-/\~}-1" packaging/obs/cantainer.dsc || die "couldn't set the .dsc's Version"
cargo update --workspace --quiet

# Changelog: new section under Unreleased, and comparison links.
today="$(date -u +%Y-%m-%d)"
perl -pi -e "s/^## \[Unreleased\]\$/## [Unreleased]\n\n## [$new] - $today/" CHANGELOG.md
# Compare against the version the Unreleased link starts from (the last published one).
base="$(sed -n 's|^\[Unreleased\]: .*/compare/\(v[^/]*\)\.\.\.HEAD$|\1|p' CHANGELOG.md)"
base="${base:-v$current}"
perl -pi -e "s|^\[Unreleased\]: .*\$|[Unreleased]: $repo_url/compare/v$new...HEAD\n[$new]: $repo_url/compare/$base...v$new|" CHANGELOG.md

# --- Checks ----------------------------------------------------------------------------------
cargo fmt --all -- --check
if [ -n "$ci_passed" ]; then
  echo "release: CI passed on this commit; clippy and tests not run again"
else
  cargo clippy --workspace --all-targets --quiet -- -D warnings
  cargo test --workspace --quiet
fi
cargo publish --dry-run --workspace --quiet --allow-dirty   # the bump is committed below

if [ -n "$obs_run" ] && [ "$obs_run" != passed ]; then
  echo "release: waiting for the OBS builds ($repo_url/actions/runs/$obs_run), about 20 minutes"
  gh run watch "$obs_run" --exit-status --interval 60 >/dev/null \
    || die "the OBS builds failed: $repo_url/actions/runs/$obs_run (the bump is left uncommitted: git checkout -- .)"
  echo "release: the OBS builds passed"
fi

if [ -n "$nix_run" ]; then
  echo "release: checking the Nix builds ($repo_url/actions/runs/$nix_run)"
  dev/nix-check.sh wait "$nix_run" \
    || die "the Nix builds didn't pass: $repo_url/actions/runs/$nix_run (the bump is left uncommitted: git checkout -- .)"
fi

# --- Commit and tag --------------------------------------------------------------------------
git add Cargo.toml Cargo.lock CHANGELOG.md packaging/obs/cantainer.spec packaging/obs/cantainer.dsc
git commit --quiet -m "Release $new"
git tag -a "v$new" -m "cantainer $new"

cat <<MSG

release: committed "Release $new" and tagged v$new. Nothing has been pushed.

  Review:   git show --stat HEAD
  Release:  git push origin main v$new
  Undo:     git tag -d v$new && git reset --hard HEAD~1
MSG
