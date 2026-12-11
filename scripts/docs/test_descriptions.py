#!/usr/bin/env python3
"""Tests for the pages' meta descriptions: cli.py's meta_description and
check-descriptions.py.

    python3 scripts/docs/test_descriptions.py
"""
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cli = load("cli", "cli.py")
check = load("check_descriptions", "check-descriptions.py")


class MetaDescription(unittest.TestCase):
    def test_short_enough_is_kept_without_backticks(self):
        self.assertEqual(cli.meta_description("cant run", "Run a cant: `cant run cat notes.txt`"),
                         "Run a cant: cant run cat notes.txt")

    def test_too_short_gets_the_command(self):
        self.assertEqual(cli.meta_description("cant x", "Run a published can."),
                         "cant x: Run a published can.")

    def test_cut_after_the_last_sentence_that_fits(self):
        about = "First sentence here. " + "Second one is a bit longer than that. " + "x " * 80
        self.assertEqual(cli.meta_description("c", about),
                         "First sentence here. Second one is a bit longer than that.")

    def test_a_clause_ends_with_a_full_stop(self):
        about = "Push a can to a registry: " + "y " * 80
        self.assertEqual(cli.meta_description("c", about), "Push a can to a registry.")

    def test_abbreviations_are_not_sentence_ends(self):
        about = "Give this cant (if root owns it, e.g. /usr/bin/cant) a profile " + "z " * 80
        out = cli.meta_description("c", about)
        self.assertTrue(out.endswith("…"), out)
        self.assertIn("e.g. /usr/bin/cant", out)
        self.assertLessEqual(len(out), 160)

    def test_no_sentence_cut_at_words(self):
        out = cli.meta_description("c", "word " * 60)
        self.assertLessEqual(len(out), 160)
        self.assertTrue(out.endswith("word…"), out)

    def test_page_uses_it(self):
        node = {"command": "cant x", "about": "Run a published can.", "usage": "cant x REF",
                "sections": {}, "footer": "", "children": []}
        self.assertIn('description: "cant x: Run a published can."\n',
                      cli.page(node, "0.0.0"))


class CheckDescriptions(unittest.TestCase):
    def site(self, pages):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for name, desc in pages.items():
            path = pathlib.Path(tmp.name, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            meta = "" if desc is None else f'<meta name="description" content="{desc}">'
            path.write_text(f"<html><head>{meta}</head></html>")
        return tmp.name

    def test_problems(self):
        site = self.site({"ok/index.html": "A description of a good length.",
                          "short/index.html": "Too short.",
                          "long/index.html": "x" * 161,
                          "entity/index.html": "&#x27;" * 30 + "y" * 140,  # 170 once unescaped
                          "none/index.html": None})
        found = check.problems(site)
        self.assertEqual(len(found), 3, found)
        self.assertTrue(any(p.startswith("short") and "10 characters" in p for p in found))
        self.assertTrue(any(p.startswith("long") and "161 characters" in p for p in found))
        self.assertTrue(any(p.startswith("entity") and "170 characters" in p for p in found))

    def test_command_exit_codes(self):
        script = str(HERE / "check-descriptions.py")
        good = self.site({"index.html": "A description of a good length."})
        bad = self.site({"index.html": "Short."})
        run = lambda *a: subprocess.run([sys.executable, script, *a], capture_output=True,
                                        text=True)
        self.assertEqual(run(good).returncode, 0)
        out = run(bad)
        self.assertEqual(out.returncode, 1)
        self.assertIn("index.html: description is 6 characters", out.stderr)
        self.assertNotEqual(run().returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
