#!/usr/bin/env python3
"""Tests for scripts/docs/indexnow.py (no network: a fake opener stands in for urllib).

    python3 scripts/docs/test_indexnow.py
"""
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("indexnow", HERE / "indexnow.py")
indexnow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(indexnow)

ROOT = "https://cantainer.github.io/cantainer/"
KEY = "0123456789abcdef0123456789abcdef"
SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>https://cantainer.github.io/cantainer/latest/</loc></url>
<url><loc>https://cantainer.github.io/cantainer/latest/faq/</loc></url>
<url><loc>https://cantainer.github.io/cantainer/latest/faq/</loc></url>
<url><loc>https://example.com/elsewhere/</loc></url>
</urlset>
"""


class Response:
    def __init__(self, status=200, body=b""):
        self.status, self.body = status, body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener:
    """Answers the key file with key_body and the POST with post_status; records requests."""

    def __init__(self, post_status=200, key_body=KEY.encode(), fail=None):
        self.post_status, self.key_body, self.fail, self.posts = post_status, key_body, fail, []

    def __call__(self, req, timeout=None):
        if self.fail:
            raise self.fail
        if isinstance(req, str):
            if self.key_body is None:
                raise urllib.error.HTTPError(req, 404, "Not Found", {}, None)
            return Response(body=self.key_body)
        self.posts.append(json.loads(req.data))
        if self.post_status >= 400:
            raise urllib.error.HTTPError(req.full_url, self.post_status, "", {}, None)
        return Response(self.post_status)


class Config(unittest.TestCase):
    def write(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(pathlib.Path(f.name).unlink)
        return f.name

    def test_reads_root_and_key(self):
        path = self.write(f"extra:\n  site_root: {ROOT.rstrip('/')}\n  indexnow_key: {KEY}\n")
        self.assertEqual(indexnow.config(path), (ROOT, KEY))

    def test_no_key(self):
        self.assertEqual(indexnow.config(self.write(f"extra:\n  site_root: {ROOT}\n")),
                         (ROOT, None))
        self.assertEqual(indexnow.config(self.write(f"  site_root: {ROOT}\n  indexnow_key:\n")),
                         (ROOT, None))

    def test_bad_key_or_no_root(self):
        for text in [f"  site_root: {ROOT}\n  indexnow_key: short\n",
                     f"  site_root: {ROOT}\n  indexnow_key: {KEY.upper()}\n",
                     f"  indexnow_key: {KEY}\n"]:
            with self.assertRaises(ValueError, msg=text):
                indexnow.config(self.write(text))

    def test_the_repository_key_is_valid(self):
        root, key = indexnow.config(HERE.parent.parent / "mkdocs.yml")
        self.assertEqual(root, ROOT)
        self.assertIsNotNone(key)


class Request(unittest.TestCase):
    def test_sitemap_urls_under_root_only_once(self):
        self.assertEqual(indexnow.sitemap_urls(SITEMAP, ROOT),
                         [ROOT + "latest/", ROOT + "latest/faq/"])

    def test_payload(self):
        self.assertEqual(indexnow.payload(ROOT, KEY, [ROOT + "latest/"]), {
            "host": "cantainer.github.io", "key": KEY,
            "keyLocation": f"{ROOT}{KEY}.txt", "urlList": [ROOT + "latest/"]})

    def test_responses(self):
        body = indexnow.payload(ROOT, KEY, [ROOT])
        self.assertEqual(indexnow.submit(body, Opener(200)), (True, "IndexNow: 1 URLs submitted"))
        self.assertTrue(indexnow.submit(body, Opener(202))[0])
        for status in [400, 403, 422, 429, 500]:
            ok, message = indexnow.submit(body, Opener(status))
            self.assertFalse(ok)
            self.assertIn(f"HTTP {status}", message)
        ok, message = indexnow.submit(body, Opener(fail=urllib.error.URLError("down")))
        self.assertFalse(ok)
        self.assertIn("unreachable", message)

    def test_key_served(self):
        self.assertTrue(indexnow.key_served(ROOT, KEY, Opener()))
        self.assertTrue(indexnow.key_served(ROOT, KEY, Opener(key_body=KEY.encode() + b"\n")))
        self.assertFalse(indexnow.key_served(ROOT, KEY, Opener(key_body=b"other")))
        self.assertFalse(indexnow.key_served(ROOT, KEY, Opener(key_body=None)))


class Main(unittest.TestCase):
    def files(self, key=KEY, sitemap=SITEMAP):
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "mkdocs.yml").write_text(f"extra:\n  site_root: {ROOT}\n  indexnow_key: {key}\n")
        (d / "sitemap.xml").write_text(sitemap)
        return ["--config", str(d / "mkdocs.yml"), "--sitemap", str(d / "sitemap.xml")]

    def run_main(self, args, opener):
        out = io.StringIO()
        with redirect_stdout(out):
            code = indexnow.main(args, opener)
        return code, out.getvalue()

    def test_submits_the_sitemap(self):
        opener = Opener()
        code, out = self.run_main(self.files(), opener)
        self.assertEqual(code, 0)
        self.assertEqual(opener.posts[0]["urlList"], [ROOT + "latest/", ROOT + "latest/faq/"])
        self.assertIn("2 URLs submitted", out)

    def test_refusal_is_a_warning(self):
        code, out = self.run_main(self.files(), Opener(403))
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)

    def test_key_not_served_sends_nothing(self):
        opener = Opener(key_body=None)
        code, out = self.run_main(self.files(), opener)
        self.assertEqual((code, opener.posts), (0, []))
        self.assertIn("doesn't serve the key", out)

    def test_dry_run_and_empty_cases_send_nothing(self):
        opener = Opener()
        _, out = self.run_main(self.files() + ["--dry-run"], opener)
        self.assertEqual(json.loads(out)["host"], "cantainer.github.io")
        _, out = self.run_main(self.files(key=""), opener)
        self.assertIn("nothing submitted", out)
        empty = '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>'
        _, out = self.run_main(self.files(sitemap=empty), opener)
        self.assertIn("no URLs", out)
        self.assertEqual(opener.posts, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
