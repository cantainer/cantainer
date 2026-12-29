#!/usr/bin/env python3
"""Publish one version of the documentation site to the gh-pages branch, with mike.

    scripts/docs/publish.py VERSION [--push] [--remote origin] [--branch gh-pages] [--keep 10]

VERSION is `dev` (built from main) or a release version such as 0.0.28 or 0.1.0-rc.1.

- The working tree must be clean: mike builds the files on disk, not the commit, so an
  uncommitted edit would end up in the published version.
- Only VERSION's directory is written; every other version stays as it was, except that
  releases more than --keep (10) back from the newest are removed: GitHub Pages takes 1 GB
  for a site. Their addresses lead to the same page in `latest` (the root's 404.html). A
  removed version stays in gh-pages' history and its docs in its tag; one that old is refused
  here, since it would be removed at once.
- `latest` moves to VERSION only if VERSION is a stable release (no `-`) at least as high as
  every stable version already published, so a backfill of an older release or a prerelease
  never moves it backwards. The site's root redirects to `latest`; before any release, to
  `dev` (or to the only version there is).
- After deploying, the version's pages are checked to name the version they were built for
  (a meta tag from overrides/main.html) before anything is pushed.
- The site's root gets sitemap.xml and llms.txt for `latest` (with /latest/ URLs, the pages'
  canonical ones; nothing before the first release), and robots.txt (ROBOTS below). A crawler
  reads robots.txt only at a domain's root, so it takes effect with a custom domain; until
  then, submit the sitemap in the search consoles (design/RELEASING.md, "Documentation").
  With extra.indexnow_key set, the root also serves <key>.txt, the IndexNow key file
  (scripts/docs/indexnow.py).

Needs git, and mike and zensical on PATH (dev/docs.sh setup). Python standard library only.
"""
import argparse
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse

STABLE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
RELEASE = re.compile(r"^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$")
LATEST = "latest"
# Releases kept besides the newest one (maintainer, 2026-12-29).
KEEP = 10


def stable_key(version):
    m = STABLE.match(version)
    return tuple(int(x) for x in m.groups()) if m else None


def retired(versions, keep=KEEP):
    """The versions more than `keep` stable releases back from the newest, prereleases among
    them included. Never dev."""
    stable = sorted(filter(None, map(stable_key, versions)), reverse=True)
    if len(stable) <= keep + 1:
        return []
    oldest = stable[keep]
    # A prerelease goes with the release it came before.
    return [v for v in versions if RELEASE.match(v) and stable_key(v.partition("-")[0]) < oldest]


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


# Search engines and AI search assistants may read everything; so may AI training crawlers
# (the documentation is open source). To keep training crawlers out, add a group per agent,
# e.g. "User-agent: GPTBot", "User-agent: ClaudeBot", "User-agent: Google-Extended",
# "User-agent: CCBot", each followed by "Disallow: /". Maintainer's choice (DOCS-SITE.md, D6).
ROBOTS = """User-agent: *
Allow: /

Sitemap: {root}sitemap.xml
"""


def verification_tags():
    """The search consoles' ownership tags configured in mkdocs.yml (extra.*_verification)."""
    with open("mkdocs.yml", encoding="utf-8") as f:
        text = f.read()
    tags = []
    for key, name in [("google_site_verification", "google-site-verification"),
                      ("bing_site_verification", "msvalidate.01")]:
        m = re.search(rf"^\s*{key}:\s*\"?([A-Za-z0-9_=-]+)\"?\s*$", text, re.M)
        if m:
            tags.append(f'<meta name="{name}" content="{m.group(1)}">')
    return tags


def indexnow_key():
    """extra.indexnow_key from mkdocs.yml, or None."""
    with open("mkdocs.yml", encoding="utf-8") as f:
        m = re.search(r"^\s*indexnow_key:\s*\"?([0-9a-f]{8,128})\"?\s*$", f.read(), re.M)
    return m.group(1) if m else None


def site_description():
    """site_description from mkdocs.yml (a folded `>-` block or one line), as one line."""
    with open("mkdocs.yml", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"^site_description:[ \t]*>-?[ \t]*\n((?:[ \t]+\S.*\n)+)", text, re.M)
    if m:
        return " ".join(line.strip() for line in m.group(1).splitlines())
    m = re.search(r"^site_description:[ \t]*(\S.*)$", text, re.M)
    return m.group(1).strip().strip('"') if m else ""


# Where a page says which address is the one to index: canonical link, og:url, JSON-LD "url".
CANONICAL = re.compile(r'(<link rel="?canonical"? href="?|<meta property="?og:url"? content="?|^\s*"url": ")'
                       r'(https?://[^"\s>]*?/)(?=latest/)', re.M)


def move_canonical(tree, primary):
    """Point the canonical addresses of every page under `tree` to `primary`: the versions
    already published keep the address they were built with otherwise, and `latest` is only
    built again at the next release. Returns how many pages changed."""
    moved = 0
    for folder, dirs, files in os.walk(tree):  # doesn't follow `latest`, a link to its version
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = os.path.join(folder, name)
            if not name.endswith(".html") or os.path.islink(path):
                continue
            with open(path, encoding="utf-8", newline="") as f:
                old = f.read()
            new = CANONICAL.sub(lambda m: m[1] + primary, old)
            if new != old:
                with open(path, "w", encoding="utf-8", newline="") as f:
                    f.write(new)
                moved += 1
    return moved


def root_page(target, root):
    """The site's root page: a redirect to `target` (latest/ or dev/), readable by crawlers."""
    target = html.escape(target, quote=True)
    head = [
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Cantainer documentation: run each Linux program with only what it declares</title>",
        f'<meta name="description" content="{html.escape(site_description(), quote=True)}">',
        f'<link rel="canonical" href="{html.escape(root, quote=True)}{target}">',
        *verification_tags(),
        f'<meta http-equiv="refresh" content="0; url={target}">',
        "<script>window.location.replace(" + json.dumps(target)
        + " + window.location.search + window.location.hash);</script>",
    ]
    return ("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n" + "\n".join(head)
            + "\n</head>\n<body>\n<h1>Cantainer documentation</h1>\n"
            + f'<p>The documentation is at <a href="{target}">{target}</a>.</p>\n'
            + "</body>\n</html>\n")


# GitHub Pages serves this for any address that isn't there, so it also gets the versions no
# longer kept: /0.0.28/faq/ goes to /latest/faq/. Only for a version that isn't published: a page
# missing from one that is stays missing.
NOT_FOUND = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Page not found - Cantainer</title>
<script>
(function () {
  var m = /^(.*?\\/)(\\d+\\.\\d+\\.\\d+[^\\/]*)(?:\\/(.*))?$/.exec(window.location.pathname);
  if (!m) return;
  fetch(m[1] + "versions.json").then(function (r) { return r.json(); }).then(function (all) {
    if (all.some(function (v) { return v.version === m[2]; })) return;
    window.location.replace(m[1] + "latest/" + (m[3] || "") + window.location.search + window.location.hash);
  });
})();
</script>
</head>
<body>
<h1>Page not found</h1>
<p>The documentation is kept for the newest releases. Read
<a href="{path}latest/">the latest release's</a>; an older one's is in the
<a href="https://github.com/cantainer/cantainer/tags">repository, at its tag</a>.</p>
</body>
</html>
"""


def root_files(branch, root, primary, latest_version):
    """{name: text} for the site's root, from the version `latest` points to."""
    files = {"robots.txt": ROBOTS.format(root=root),
             "404.html": NOT_FOUND.replace("{path}", urllib.parse.urlsplit(root).path)}
    key = indexnow_key()
    if key:
        files[f"{key}.txt"] = key + "\n"
    # The root page replaces mike's redirect: same target, but a page search engines' site
    # audits accept (language, title, description, canonical, h1) with the consoles'
    # ownership tags. GitHub Pages can't send an HTTP redirect, so it keeps a meta refresh.
    page = git("show", f"{branch}:index.html", check=False)
    m = re.search(r'url=([^"\s]+)', page.stdout) if page.returncode == 0 else None
    if m:
        files["index.html"] = root_page(m.group(1), primary)
    if latest_version:
        own, alias = f"{root}{latest_version}/", f"{root}latest/"
        for name in ["sitemap.xml", "llms.txt"]:
            out = git("show", f"{branch}:{latest_version}/{name}", check=False)
            if out.returncode == 0:
                files[name] = out.stdout.replace(own, alias)
    return files


def commit_root_files(branch, files, primary):
    """Commit files at the root of `branch`, and every page's canonical address (a worktree, so the checkout isn't touched)."""
    with tempfile.TemporaryDirectory() as tmp:
        wt = os.path.join(tmp, "pages")
        git("worktree", "add", "--quiet", wt, branch)
        try:
            for name, text in files.items():
                with open(os.path.join(wt, name), "w", encoding="utf-8") as f:
                    f.write(text)
            moved = move_canonical(wt, primary)
            if moved:
                print(f"publish.py: {moved} pages now name {primary} as canonical")
            git("-C", wt, "add", "--all")
            if git("-C", wt, "diff", "--cached", "--quiet", check=False).returncode != 0:
                git("-C", wt, "commit", "--quiet", "-m", "Site root: robots.txt, sitemap.xml, llms.txt, IndexNow key; canonical addresses")
        finally:
            git("worktree", "remove", "--force", wt)


def git(*args, check=True, capture=True):
    out = subprocess.run(["git", *args], check=False, text=True,
                         capture_output=capture)
    if check and out.returncode != 0:
        sys.exit(f"publish.py: git {' '.join(args)} failed:\n{out.stderr}")
    return out


def published_versions(branch):
    out = git("show", f"{branch}:versions.json", check=False)
    return json.loads(out.stdout) if out.returncode == 0 else []


def site_root(key="site_root"):
    """extra.site_root from mkdocs.yml: the site's address without a version; or, with
    "canonical_root", the address search engines should index."""
    with open("mkdocs.yml", encoding="utf-8") as f:
        m = re.search(rf"^\s*{key}:\s*(\S+)", f.read(), re.M)
    if not m:
        sys.exit(f"publish.py: mkdocs.yml has no extra.{key}")
    return m.group(1).rstrip("/") + "/"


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
    ap.add_argument("--keep", type=int, default=KEEP, help="releases kept besides the newest")
    a = ap.parse_args()

    dirty = git("status", "--porcelain", "--untracked-files=no").stdout.strip()
    if dirty:
        sys.exit("publish.py: the working tree has changes; mike would publish them:\n" + dirty)

    published = published_versions(a.branch)
    try:
        aliases, default = plan(a.version, published)
    except ValueError as e:
        sys.exit(f"publish.py: {e}")
    if a.version in retired({a.version, *(v["version"] for v in published)}, a.keep):
        sys.exit(f"publish.py: {a.version} is more than {a.keep} releases back; its docs aren't kept")

    env = dict(os.environ, CANT_DOCS_VERSION=a.version, NO_COLOR="1")
    # llms.txt and llms-full.txt name the version in their URLs: write them for this one.
    # (They are generated, not committed, so the tree stays clean.)
    subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "llms.py"),
                    "docs", "mkdocs.yml"], check=True, env=env)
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
    gone = retired([v["version"] for v in published_versions(a.branch)], a.keep)
    if gone:
        subprocess.run(["mike", "delete", "--branch", a.branch, "--remote", a.remote, *gone],
                       check=True, env=env)
        print(f"publish.py: no longer kept: {', '.join(gone)}")
    latest = next((v["version"] for v in published_versions(a.branch)
                   if LATEST in v.get("aliases", [])), None)
    root, primary = site_root(), site_root("canonical_root")
    commit_root_files(a.branch, root_files(a.branch, root, primary, latest), primary)
    print(f"publish.py: {a.version} deployed to {a.branch}"
          f"{' as ' + ', '.join(aliases) if aliases else ''}; the root goes to {default}")

    if a.push:
        git("push", a.remote, f"{a.branch}:{a.branch}", capture=False)


if __name__ == "__main__":
    main()
