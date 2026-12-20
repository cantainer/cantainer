#!/usr/bin/env python3
"""Tests for check-claims.py (no network).

    python3 scripts/docs/test_claims.py
"""
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_claims", HERE / "check-claims.py")
claims = importlib.util.module_from_spec(spec)
spec.loader.exec_module(claims)

CATALOG = {
    "cans": [
        {"name": "server-memory", "versions": [{"version": "2.2.3"}, {"version": "2.2.1"}],
         "tags": {"latest": "2.2.3", "2": "2.2.3"}, "rights": {"write": ["~/.local/share/mcp-memory"]}},
        {"name": "github-mcp-server", "versions": [{"version": "2.3.0"}], "tags": {"latest": "2.3.0"},
         "rights": {"network": {"hosts": {"hosts": ["api.github.com:443", "*.ghe.com:443"],
                                          "from_env": ["GITHUB_HOST"]}}}},
    ]
}
CANS = {e["name"]: e for e in CATALOG["cans"]}
LABEL = """<!-- checked against the catalog by scripts/docs/check-claims.py -->
```toml
[capabilities]          # github-mcp-server's label: no files, and only these hosts
network = { allow = [%s], allow_env = ["GITHUB_HOST"] }
```
"""


class Retired(unittest.TestCase):
    def test_counts_of_servers(self):
        for text in ("Sixteen servers have recipes", "recipes (16 MCP servers)", "for 19 servers", "(16 official MCP cans)"):
            self.assertTrue(claims.retired("x.md", text), text)

    def test_other_counts_pass(self):
        self.assertEqual(claims.retired("x.md", "12 tool pages, 1 CPU, a server per client, "
                                                "libc shared by ten cans, 1,000 cans at most"), [])

    def test_linux_only(self):
        (p,) = claims.retired("x.md", "a\nCantainer runs on Linux, so the client")
        self.assertIn("x.md:2:", p)


class Cans(unittest.TestCase):
    def check(self, text):
        return claims.unknown_cans("x.md", text, CANS)

    def test_known_names_and_versions(self):
        self.assertEqual(self.check("`canx server-memory:2.2.1` and `canx --refresh server-memory` "
                                    "and `ghcr.io/cantainer/server-memory:latest`, `cant approve server-memory:2`"), [])

    def test_unknown_name(self):
        (p,) = self.check("```sh\ncanx server-everything\n```")
        self.assertIn("x.md:2: server-everything isn't a can", p)

    def test_unknown_version(self):
        (p,) = self.check("`ghcr.io/cantainer/github-mcp-server:9.9.9`")
        self.assertIn("github-mcp-server:9.9.9 isn't a version", p)

    def test_prose_and_other_registries_ignored(self):
        self.assertEqual(self.check("canx in prose, `canx ghcr.io/you/x:1`, "
                                    "```sh\nnpx cant install   # cant and canx in ~/.local/bin\n```, "
                                    "`ghcr.io/cantainer/cant:0.0.27`, `canx cat`"), [])

    def test_approve_if_within_value_skipped(self):
        self.assertEqual(self.check("`canx --approve-if-within agent server-memory`"), [])


class QuotedLabel(unittest.TestCase):
    def test_same_hosts_pass(self):
        text = LABEL % '"api.github.com", "*.ghe.com"'
        self.assertEqual(claims.quoted_labels("x.md", text, CANS), [])

    def test_different_hosts_fail(self):
        (p,) = claims.quoted_labels("x.md", LABEL % '"api.github.com"', CANS)
        self.assertIn("github-mcp-server's label is", p)

    def test_unnamed_label_fails(self):
        text = LABEL.replace("github-mcp-server's label", "a label") % '"api.github.com"'
        (p,) = claims.quoted_labels("x.md", text, CANS)
        self.assertIn("must say whose", p)


class Main(unittest.TestCase):
    def test_tree_and_offline(self):
        with tempfile.TemporaryDirectory() as d:
            root = pathlib.Path(d)
            (root / "docs").mkdir()
            (root / "README.md").write_text("`canx server-memory`\n")
            (root / "docs" / "a.md").write_text("`canx nope`\n")
            cat = root / "c.json"
            cat.write_text(json.dumps(CATALOG))
            self.assertEqual(claims.main(["--catalog", str(cat), d]), 1)
            (root / "docs" / "a.md").write_text("`canx server-memory:2.2.3`\n")
            self.assertEqual(claims.main(["--catalog", str(cat), d]), 0)
            missing = str(root / "missing.json")
            ci = os.environ.pop("CI", None)
            try:
                self.assertEqual(claims.main(["--catalog", missing, d]), 0)
                os.environ["CI"] = "true"
                self.assertEqual(claims.main(["--catalog", missing, d]), 1)
            finally:
                os.environ.pop("CI", None)
                if ci is not None:
                    os.environ["CI"] = ci


if __name__ == "__main__":
    unittest.main()
