#!/usr/bin/env bash
# Tests for packaging/nix/nur-publish.sh, against a local git repository instead of GitHub's and a
# file instead of NUR's refresh address.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
passed=0
ok() { passed=$((passed + 1)); echo "ok - $*"; }
fail() { echo "not ok - $*" >&2; exit 1; }

export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1
git config --global init.defaultBranch main
export NUR_REMOTE="$work/remote.git" NUR_DEPLOY_KEY="not a key"
echo refreshed > "$work/refresh"
export NUR_REFRESH="file://$work/refresh"
mkdir "$work/dist"
for version in 9.8.9 9.8.10 9.8.11; do echo "fake $version" > "$work/dist/cantainer-$version.tar.xz"; done

git init -q --bare "$NUR_REMOTE"
git clone -q "$NUR_REMOTE" "$work/seed" 2> /dev/null
echo old > "$work/seed/dropped.nix"
git -C "$work/seed" add -A
git -C "$work/seed" -c user.name=t -c user.email=t@example.invalid commit -q -m seed
git -C "$work/seed" push -q origin HEAD

publish() { "$root/packaging/nix/nur-publish.sh" "$@" 2>&1; }
commits() { git -C "$NUR_REMOTE" rev-list --count main; }
published() { git -C "$NUR_REMOTE" show main:pkgs/cantainer/release.json | sed -n 's/^ *"version": "\(.*\)",$/\1/p'; }

publish 9.8.9 "$work/dist" > "$work/log" || fail "first release: $(cat "$work/log")"
[ "$(published)" = 9.8.9 ] && [ "$(commits)" = 2 ] || fail "first release"
[ "$(git -C "$NUR_REMOTE" log -1 --format=%s main)" = "cantainer 9.8.9" ] || fail "commit message"
grep -q '^100755 .*check\.sh$' <<< "$(git -C "$NUR_REMOTE" ls-tree -r main)" || fail "check.sh isn't executable"
ok "a release is committed and pushed"

if grep -qx dropped.nix <<< "$(git -C "$NUR_REMOTE" ls-tree -r --name-only main)"; then fail "kept an old file"; fi
"$root/packaging/nix/nur.sh" 9.8.9 "$work/dist" "$work/expected"
git clone -q "$NUR_REMOTE" "$work/copy"
diff -r -x .git "$work/expected" "$work/copy" || fail "content"
ok "the repository is exactly what nur.sh writes"

grep -q 'no changes' <<< "$(publish 9.8.9 "$work/dist")" || fail "second run"
[ "$(commits)" = 2 ] || fail "second run committed"
ok "the same release again changes nothing"

publish 9.8.10 "$work/dist" > /dev/null
[ "$(published)" = 9.8.10 ] || fail "9.8.10 after 9.8.9"
grep -q 'left alone' <<< "$(publish 9.8.9 "$work/dist")" || fail "an older release"
[ "$(published)" = 9.8.10 ] && [ "$(commits)" = 3 ] || fail "went back to an older release"
ok "versions are compared as numbers, and an older release is left out"

out="$(NUR_REFRESH="file://$work/nowhere" publish 9.8.11 "$work/dist")" || fail "a failed refresh failed the run"
grep -q '^::warning::NUR' <<< "$out" || fail "no warning"
[ "$(published)" = 9.8.11 ] || fail "not pushed"
ok "a failed refresh only warns"

if NUR_DEPLOY_KEY='' publish 9.8.11 "$work/dist" > "$work/log"; then fail "ran without a key"; fi
grep -q 'NUR_DEPLOY_KEY is not set' "$work/log" || fail "the message without a key"
if publish 9.8.12 "$work/dist" > /dev/null; then fail "took a missing tarball"; fi
[ "$(published)" = 9.8.11 ] || fail "a refusal pushed something"
ok "without a key or a tarball nothing is pushed"

echo "nur-publish-test: $passed passed"
