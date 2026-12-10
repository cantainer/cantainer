#!/usr/bin/env python3
"""Publish one version of the documentation site to the gh-pages branch, with mike.

    scripts/docs/publish.py VERSION [--push] [--remote origin] [--branch gh-pages]

VERSION is `dev` (built from main) or a release version such as 0.0.28 or 0.1.0-rc.1.

- The working tree must be clean: mike builds the files on disk, not the commit, so an
  uncommitted edit would end up in the published version.
- Only VERSION's directory is written; every other version stays as it was.
- `latest` moves to VERSION only if VERSION is a stable release (no `-`) at least as high as
  every stable version already published, so a backfill of an older release or a prerelease
  never moves it backwards. The site's root redirects to `latest`; before any release, to
  `dev` (or to the only version there is).
- After deploying, the version's pages are checked to name the version they were built for
  (a meta tag from overrides/main.html) before anything is pushed.

Needs git, and mike and zensical on PATH (dev/docs.sh setup). Python standard library only.
"""
import argparse
import json
import os
import re
import subprocess
import sys

STABLE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
RELEASE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
LATEST = "latest"


def stable_key(version):
    m = STABLE.match(version)
    return tuple(int(x) for x in m.groups()) if m else None


def plan(version, published):
    """What to deploy: (aliases, default). `published` is versions.json as a list of dicts."""
    if version != "dev" and not RELEASE.match(version):
        raise ValueError(f"not a version: {version!r} (want dev or X.Y.Z[-pre])")
    stable = [stable_key(v["version"]) for v in published if stable_key(v["version"])]
    aliases = []
    key = stable_key(version)
    if key and all(key >= other for other in stable):
        aliases = [LATEST]
    has_latest = bool(aliases) or any(LATEST in v.get("aliases", []) for v in published)
    if has_latest:
        return aliases, LATEST
    has_dev = version == "dev" or any(v["version"] == "dev" for v in published)
    return aliases, ("dev" if has_dev else version)


def git(*args, check=True, capture=True):
    out = subprocess.run(["git", *args], check=False, text=True,
                         capture_output=capture)
    if check and out.returncode != 0:
        sys.exit(f"publish.py: git {' '.join(args)} failed:\n{out.stderr}")
    return out


def published_versions(branch):
    out = git("show", f"{branch}:versions.json", check=False)
    return json.loads(out.stdout) if out.returncode == 0 else []


def deployed_version(branch, version):
    out = git("show", f"{branch}:{version}/index.html", check=False)
    if out.returncode != 0:
        return None
    m = re.search(r'<meta name="cantainer-docs-version" content="([^"]*)"', out.stdout)
    return m.group(1) if m else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("version")
    ap.add_argument("--push", action="store_true", help="push the branch after checking it")
    ap.add_argument("--remote", default="origin")
    ap.add_argument("--branch", default="gh-pages")
    a = ap.parse_args()

    dirty = git("status", "--porcelain", "--untracked-files=no").stdout.strip()
    if dirty:
        sys.exit("publish.py: the working tree has changes; mike would publish them:\n" + dirty)

    published = published_versions(a.branch)
    try:
        aliases, default = plan(a.version, published)
    except ValueError as e:
        sys.exit(f"publish.py: {e}")

    env = dict(os.environ, CANT_DOCS_VERSION=a.version, NO_COLOR="1")
    cmd = ["mike", "deploy", "--branch", a.branch, "--remote", a.remote,
           "--title", a.version, "--alias-type", "symlink"]
    if aliases:
        cmd.append("--update-aliases")
    cmd += [a.version, *aliases]
    print("publish.py:", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env)
    subprocess.run(["mike", "set-default", "--branch", a.branch, "--remote", a.remote, default],
                   check=True, env=env)

    found = deployed_version(a.branch, a.version)
    if found != a.version:
        sys.exit(f"publish.py: {a.branch}:{a.version}/index.html names version {found!r}, "
                 f"not {a.version!r}; nothing pushed")
    print(f"publish.py: {a.version} deployed to {a.branch}"
          f"{' as ' + ', '.join(aliases) if aliases else ''}; the root goes to {default}")

    if a.push:
        git("push", a.remote, f"{a.branch}:{a.branch}", capture=False)


if __name__ == "__main__":
    main()
