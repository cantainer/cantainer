#!/usr/bin/env python3
"""Tests for scripts/docs/publish.py.

    python3 scripts/docs/test_publish.py              # the alias rules only (any machine)
    DOCS_LIFECYCLE=1 python3 scripts/docs/test_publish.py
        # also the publishing lifecycle, with the real site, mike and zensical (on PATH),
        # in scratch git repositories: two releases, a dev update, a backfill, a prerelease,
        # a repeat, a dirty tree, a failed build, and two publishers racing.

Python standard library only.
"""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
spec = importlib.util.spec_from_file_location("publish", HERE / "publish.py")
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)


def v(version, *aliases):
    return {"version": version, "title": version, "aliases": list(aliases)}


class Plan(unittest.TestCase):
    def test_first_dev(self):
        self.assertEqual(publish.plan("dev", []), ([], "dev"))

    def test_first_release_becomes_latest(self):
        self.assertEqual(publish.plan("0.0.28", [v("dev")]), (["latest"], "latest"))

    def test_newer_release_moves_latest(self):
        self.assertEqual(publish.plan("0.0.29", [v("dev"), v("0.0.28", "latest")]),
                         (["latest"], "latest"))

    def test_backfill_keeps_latest(self):
        self.assertEqual(publish.plan("0.0.27", [v("0.0.29", "latest"), v("0.0.28")]),
                         ([], "latest"))

    def test_versions_compare_as_numbers(self):
        self.assertEqual(publish.plan("0.0.10", [v("0.0.9", "latest")]), (["latest"], "latest"))
        self.assertEqual(publish.plan("0.0.9", [v("0.0.10", "latest")]), ([], "latest"))

    def test_prerelease_never_takes_latest(self):
        self.assertEqual(publish.plan("0.1.0-rc.1", [v("0.0.28", "latest")]), ([], "latest"))
        self.assertEqual(publish.plan("0.1.0-rc.1", []), ([], "0.1.0-rc.1"))
        self.assertEqual(publish.plan("0.1.0-rc.1", [v("dev")]), ([], "dev"))

    def test_republishing_latest_keeps_it(self):
        self.assertEqual(publish.plan("0.0.29", [v("0.0.29", "latest"), v("0.0.28")]),
                         (["latest"], "latest"))

    def test_dev_never_takes_latest(self):
        self.assertEqual(publish.plan("dev", [v("0.0.28", "latest")]), ([], "latest"))

    def test_bad_versions_are_refused(self):
        for bad in ["latest", "v0.0.28", "0.0", "0.0.28/../x", ""]:
            with self.assertRaises(ValueError, msg=bad):
                publish.plan(bad, [])


class Retired(unittest.TestCase):
    def test_keeps_the_newest_and_ten_back(self):
        versions = ["dev"] + [f"0.0.{i}" for i in range(28, 62) if i != 31]
        self.assertEqual(publish.retired(versions), [f"0.0.{i}" for i in range(28, 51) if i != 31])
        self.assertEqual(publish.retired(["dev"] + [f"0.0.{i}" for i in range(51, 62)]), [])
        self.assertEqual(publish.retired([]), [])

    def test_numbers_and_prereleases(self):
        self.assertEqual(publish.retired(["0.0.9", "0.0.10", "0.1.0", "0.0.9-rc.1", "0.0.10-rc.1", "0.2.0-rc.1"], 1),
                         ["0.0.9", "0.0.9-rc.1"])


class MoveCanonical(unittest.TestCase):
    OLD = "https://cantainer.github.io/cantainer/"
    NEW = "https://cantainer.pages.dev/docs/"

    def test_moves_only_the_canonical_addresses(self):
        page = (f'<link rel="canonical" href="{{0}}latest/faq/">\n<meta property="og:url" content="{{0}}latest/faq/">\n'
                f'        "url": "{{0}}latest/",\n<meta property="og:image" content="{self.OLD}latest/assets/social.jpg">\n'
                f'<a href="{self.OLD}latest/">latest</a> "url": "https://github.com/cantainer"\n')
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "0.0.1").mkdir()
            (root / "0.0.1/index.html").write_text(page.replace("{0}", self.OLD))
            (root / "0.0.1/other.txt").write_text(page.replace("{0}", self.OLD))
            (root / "latest").symlink_to("0.0.1")
            self.assertEqual(publish.move_canonical(tmp, self.NEW), 1)
            self.assertEqual((root / "0.0.1/index.html").read_text(), page.replace("{0}", self.NEW))
            self.assertIn(self.OLD + "latest/faq/", (root / "0.0.1/other.txt").read_text())
            self.assertEqual(publish.move_canonical(tmp, self.NEW), 0)


def run(*cmd, cwd, env=None, check=True):
    out = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)
    if check and out.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} failed:\n{out.stdout}\n{out.stderr}")
    return out


@unittest.skipUnless(os.environ.get("DOCS_LIFECYCLE"), "set DOCS_LIFECYCLE=1 (needs mike)")
class Lifecycle(unittest.TestCase):
    """Publishing for real into scratch repositories, as docs-publish.yml does."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.remote = self.tmp / "remote.git"
        run("git", "init", "-q", "--bare", str(self.remote), cwd=self.tmp)
        # No background gc after a push: a detached `git gc --auto` still writing into the
        # remote made tearDown's rmtree fail ("Directory not empty") on 2026-12-26.
        for key, value in [("receive.autogc", "false"), ("gc.auto", "0"), ("gc.autoDetach", "false")]:
            run("git", "config", key, value, cwd=self.remote)
        self.repo = self.clone("repo")
        for name in ["mkdocs.yml", "docs", "overrides", "CHANGELOG.md"]:  # docs as last built
            src = ROOT / name
            (shutil.copytree if src.is_dir() else shutil.copy)(src, self.repo / name)
        shutil.copytree(ROOT / "scripts" / "docs", self.repo / "scripts" / "docs")
        (self.repo / ".gitignore").write_text(
            "/site/\n/.cache/\n/docs/llms.txt\n/docs/llms-full.txt\n__pycache__/\n")
        self.commit(self.repo, "site")
        run("git", "push", "-q", "origin", "HEAD:main", cwd=self.repo)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def clone(self, name):
        path = self.tmp / name
        run("git", "clone", "-q", str(self.remote), str(path), cwd=self.tmp)
        run("git", "config", "user.name", "docs test", cwd=path)
        run("git", "config", "user.email", "docs@example.invalid", cwd=path)
        run("git", "config", "gc.auto", "0", cwd=path)
        return path

    def commit(self, repo, message):
        run("git", "add", "-A", cwd=repo)
        run("git", "commit", "-q", "-m", message, cwd=repo)

    def publish(self, version, repo=None, check=True, keep=publish.KEEP):
        repo = repo or self.repo
        run("git", "fetch", "-q", "origin", "+gh-pages:gh-pages", cwd=repo, check=False)
        return run(sys.executable, str(HERE / "publish.py"), version, "--push",
                   "--keep", str(keep), cwd=repo, check=check)

    def remote_json(self):
        out = run("git", "show", "gh-pages:versions.json", cwd=self.remote)
        return {e["version"]: e["aliases"] for e in json.loads(out.stdout)}

    def show(self, path):
        return run("git", "show", f"gh-pages:{path}", cwd=self.remote).stdout

    def tree(self, path):
        return run("git", "rev-parse", f"gh-pages:{path}", cwd=self.remote).stdout.strip()

    def root_target(self):
        html = run("git", "show", "gh-pages:index.html", cwd=self.remote).stdout
        return html.split('url=')[1].split('"')[0].strip("/")

    def test_lifecycle(self):
        self.publish("dev")
        self.assertEqual(self.remote_json(), {"dev": []})
        self.assertEqual(self.root_target(), "dev")
        self.assertIn("Allow: /", self.show("robots.txt"))
        key = publish.indexnow_key()
        if key:  # the IndexNow key file, at the root so it covers every version
            self.assertEqual(self.show(f"{key}.txt"), key + "\n")
        # The search consoles' ownership tag is on the root page too (mike's redirect).
        if "google_site_verification: i" in (self.repo / "mkdocs.yml").read_text():
            self.assertIn('<meta name="google-site-verification"', self.show("index.html"))
        self.assertEqual(run("git", "cat-file", "-e", "gh-pages:sitemap.xml", cwd=self.remote,
                             check=False).returncode != 0, True)  # no release yet: no sitemap

        self.publish("0.0.28")
        self.assertEqual(self.remote_json(), {"dev": [], "0.0.28": ["latest"]})
        self.assertEqual(self.root_target(), "latest")
        # The root page passes the search consoles' site audits.
        root = self.show("index.html")
        self.assertIn('<html lang="en">', root)
        self.assertIn("<h1>", root)
        self.assertIn('<meta name="description" content="Cantainer runs each', root)
        self.assertIn('<link rel="canonical" href="https://cantainer.pages.dev/docs/latest/">',
                      root)
        self.assertEqual(root.count('http-equiv="refresh"'), 1)
        first = self.tree("0.0.28")
        # The root files describe latest, with /latest/ URLs (the canonical ones).
        sitemap = self.show("sitemap.xml")
        self.assertIn("https://cantainer.github.io/cantainer/latest/", sitemap)
        self.assertNotIn("/0.0.28/", sitemap)
        self.assertIn("/latest/", self.show("llms.txt"))
        self.assertIn("Sitemap: https://cantainer.github.io/cantainer/sitemap.xml",
                      self.show("robots.txt"))

        # The next release keeps the first one, byte for byte, and takes latest.
        (self.repo / "docs" / "index.md").write_text(
            (self.repo / "docs" / "index.md").read_text() + "\nNew in 0.0.29.\n")
        self.commit(self.repo, "0.0.29 docs")
        self.publish("0.0.29")
        self.assertEqual(self.remote_json()["0.0.29"], ["latest"])
        self.assertEqual(self.remote_json()["0.0.28"], [])
        self.assertEqual(self.tree("0.0.28"), first)

        # A dev update touches only dev.
        before = {x: self.tree(x) for x in ["0.0.28", "0.0.29"]}
        self.publish("dev")
        self.assertEqual({x: self.tree(x) for x in ["0.0.28", "0.0.29"]}, before)

        # A backfill of an older release doesn't move latest.
        self.publish("0.0.27")
        self.assertEqual(self.remote_json()["0.0.29"], ["latest"])
        self.assertEqual(self.remote_json()["0.0.27"], [])

        # A prerelease gets no alias.
        self.publish("0.1.0-rc.1")
        self.assertEqual(self.remote_json()["0.1.0-rc.1"], [])
        self.assertEqual(self.remote_json()["0.0.29"], ["latest"])

        # Releases too far back go; what's left is as it was, and one that old isn't taken.
        kept = {x: self.tree(x) for x in ["0.0.28", "0.0.29", "0.1.0-rc.1"]}
        self.publish("dev", keep=1)
        self.assertEqual(set(self.remote_json()), {"dev", *kept})
        self.assertEqual({x: self.tree(x) for x in kept}, kept)
        self.assertEqual(self.remote_json()["0.0.29"], ["latest"])
        self.assertNotEqual(run("git", "cat-file", "-e", "gh-pages:0.0.27/index.html",
                                cwd=self.remote, check=False).returncode, 0)
        self.assertIn('<a href="/cantainer/latest/">', self.show("404.html"))
        self.assertIn("aren't kept", self.publish("0.0.27", check=False, keep=1).stderr)
        self.publish("0.0.27")

        # Repeating a publish changes nothing but the version itself.
        others = {x: self.tree(x) for x in ["0.0.27", "0.0.28", "0.1.0-rc.1"]}
        self.publish("0.0.29")
        self.assertEqual({x: self.tree(x) for x in others}, others)
        self.assertEqual(self.remote_json()["0.0.29"], ["latest"])

        # A dirty tree is refused, and nothing is pushed.
        head = self.tree("")
        (self.repo / "docs" / "index.md").write_text("uncommitted\n")
        out = self.publish("0.0.30", check=False)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("has changes", out.stderr)
        self.assertEqual(self.tree(""), head)
        run("git", "checkout", "-q", "--", ".", cwd=self.repo)

        # A build that fails pushes nothing.
        (self.repo / "mkdocs.yml").write_text("site_name: [unclosed\n")
        self.commit(self.repo, "broken config")
        out = self.publish("0.0.30", check=False)
        self.assertNotEqual(out.returncode, 0)
        self.assertEqual(self.tree(""), head)
        run("git", "revert", "--no-edit", "HEAD", cwd=self.repo)

        # Two publishers racing: the second push is refused (not a fast-forward), so it can't
        # overwrite the first; docs-publish.yml also runs one at a time (concurrency group).
        other = self.clone("other")
        run("git", "fetch", "-q", "origin", "+gh-pages:gh-pages", cwd=other)
        self.publish("0.0.30")
        out = self.publish_without_fetch("0.0.31", other)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("0.0.30", self.remote_json())
        self.assertNotIn("0.0.31", self.remote_json())

    def publish_without_fetch(self, version, repo):
        return run(sys.executable, str(HERE / "publish.py"), version, "--push", cwd=repo,
                   check=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
