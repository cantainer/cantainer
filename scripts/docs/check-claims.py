#!/usr/bin/env python3
"""Check what the documentation says about cans against Can Hub's catalog, and that retired
claims stay retired.

    scripts/docs/check-claims.py [--catalog FILE_OR_URL] [ROOT]

- Retired claims: sentences that were true once and are wrong now (RETIRED, each with why).
  Counts of servers among them: Can Hub counts, the docs don't.
- Cans named in code (`canx NAME[:VERSION]`, `cant approve NAME`, `ghcr.io/cantainer/NAME`)
  must be cans in the catalog, and a version must be one of the can's versions.
- A label quoted after `<!-- checked against the catalog ... -->` must list the same hosts as
  the can's published label.

ROOT is the repository (default: the current directory); it checks README.md, docs/ (not the
generated CLI reference or llms*.txt) and the npm and PyPI READMEs. The catalog defaults to
https://cantainer.github.io/cans/index.json. When it can't be fetched the check is skipped with
a warning, except in CI (CI set), where that fails. Python standard library only; the tests are
scripts/docs/test_claims.py.
"""
import json
import pathlib
import re
import sys
import tomllib
import urllib.request

CATALOG = "https://cantainer.github.io/cans/index.json"

# (pattern, why it's retired). Matched in prose and code alike, case-insensitively.
RETIRED = [
    # "16 MCP servers", "sixteen servers", "16 official MCP cans"; not "shared by ten cans" or
    # a format's limit ("1,000 cans at most").
    (r"(?<![\d,])\b(?:\d+|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|"
     r"seventeen|eighteen|nineteen|twenty)\s+(?:(?:(?:official|public)\s+)?(?:MCP\s+)?servers"
     r"|(?:official|public|MCP)\s+(?:MCP\s+)?cans)\b",
     "a count of servers or cans goes stale with every recipe: link to Can Hub, which counts them"),
    (r"runs on Linux, so", "Cantainer runs on macOS too (0.0.45)"),
    (r"once the official cans are public", "the official cans are public (0.0.33)"),
]

# Names that look like cans in code but aren't, each with why.
NOT_CANS = {
    "cant": "ghcr.io/cantainer/cant is the container image with the binary",
    "cat": "the example of a plain name that is still a short name (canx cat)",
}
# canx's reserved words (cant_registry::catalog::RESERVED): commands, or refused, never cans.
NOT_CANS.update({w: "a word canx reserves for its commands, never a can's name"
                 for w in ("help", "info", "list", "run", "search", "source", "update", "x")})

CAN_REF = re.compile(
    # An option is - or -- and a word that doesn't start with -: one way only to split a run of
    # them (a [a-z-]+ word could split "-- -" many ways: exponential backtracking, CodeQL py/redos).
    r"(?:\bcanx(?:\s+--?[a-z][a-z0-9-]*(?:\s+(?!ghcr\.io)[a-z]+)?)*|\bcant\s+approve(?:\s+--?[a-z][a-z0-9-]*)*)"
    r"\s+(?:ghcr\.io/cantainer/)?([a-z0-9][a-z0-9._-]*)(?![a-z0-9._/-])(?::([A-Za-z0-9._+-]+))?"
    r"|\bghcr\.io/cantainer/([a-z0-9][a-z0-9._-]*)(?![a-z0-9._/-])(?::([A-Za-z0-9._+-]+))?"
)
CODE = re.compile(r"```.*?```|`[^`\n]+`", re.S)
# A shell comment in code is prose ("# cant and canx in ~/.local/bin").
COMMENT = re.compile(r"(?:^|\s)#\s.*$", re.M)
QUOTED = re.compile(
    r"<!-- checked against the catalog[^>]*-->\s*```toml\n(.*?)```", re.S)
# Words a prose-like code span may put after canx: not names.
OPTION_VALUES = {"agent", "ci"}


def files(root):
    root = pathlib.Path(root)
    out = [root / "README.md", root / "packaging/npm/README.md", root / "packaging/pypi/README.md"]
    for p in sorted((root / "docs").rglob("*.md")):
        if "reference/cli" not in p.as_posix():
            out.append(p)
    return [p for p in out if p.exists()]


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def retired(path, text):
    out = []
    for pattern, why in RETIRED:
        for m in re.finditer(pattern, text, re.I):
            out.append(f"{path}:{line_of(text, m.start())}: {m.group(0)!r}: {why}")
    return out


def refs(text):
    """(position, name, version or None) of every can named in code."""
    out = []
    for block in CODE.finditer(text):
        code = COMMENT.sub(lambda c: " " * len(c.group(0)), block.group(0))
        for m in CAN_REF.finditer(code):
            name, version = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            out.append((block.start() + m.start(), name, version))
    return out


def unknown_cans(path, text, cans):
    out = []
    for pos, name, version in refs(text):
        if name in NOT_CANS or name in OPTION_VALUES:
            continue
        where = f"{path}:{line_of(text, pos)}"
        if name not in cans:
            out.append(f"{where}: {name} isn't a can in the catalog")
            continue
        e = cans[name]
        known = {v["version"] for v in e["versions"]} | set(e.get("tags", {}))
        if version and version not in known:
            out.append(f"{where}: {name}:{version} isn't a version or tag of it "
                       f"(the catalog has {', '.join(sorted(known))})")
    return out


def hosts_of(rights):
    net = (rights or {}).get("network")
    if not isinstance(net, dict) or "hosts" not in net:
        return None
    return sorted(h.removesuffix(":443") for h in net["hosts"].get("hosts", [])), \
        sorted(net["hosts"].get("from_env", []))


def quoted_labels(path, text, cans):
    out = []
    for m in QUOTED.finditer(text):
        where = f"{path}:{line_of(text, m.start())}"
        name = re.search(r"#\s*([a-z0-9][a-z0-9._-]*)'s label", m.group(1))
        if not name or name.group(1) not in cans:
            out.append(f"{where}: a checked label must say whose (`# NAME's label`), a can in the catalog")
            continue
        quoted = tomllib.loads(m.group(1)).get("capabilities", {}).get("network")
        if not isinstance(quoted, dict):
            out.append(f"{where}: the checked label has no network allow list")
            continue
        mine = (sorted(h.removesuffix(":443") for h in quoted.get("allow", [])),
                sorted(quoted.get("allow_env", [])))
        theirs = hosts_of(cans[name.group(1)]["rights"])
        if mine != theirs:
            out.append(f"{where}: {name.group(1)}'s label is {theirs} in the catalog, quoted as {mine}")
    return out


def check(root, catalog):
    cans = {e["name"]: e for e in catalog["cans"]}
    out = []
    for p in files(root):
        text = p.read_text(encoding="utf-8")
        rel = p.relative_to(root)
        out += retired(rel, text) + unknown_cans(rel, text, cans) + quoted_labels(rel, text, cans)
    return out


def load(source):
    if re.match(r"^https?://", source):
        with urllib.request.urlopen(source, timeout=30) as r:
            return json.load(r)
    return json.loads(pathlib.Path(source).read_text(encoding="utf-8"))


def main(argv):
    source, rest = CATALOG, list(argv)
    if rest[:1] == ["--catalog"]:
        source, rest = rest[1], rest[2:]
    root = rest[0] if rest else "."
    try:
        catalog = load(source)
    except (OSError, ValueError) as e:
        import os
        if os.environ.get("CI"):
            print(f"check-claims.py: can't read the catalog {source}: {e}", file=sys.stderr)
            return 1
        print(f"check-claims.py: warning: can't read the catalog {source} ({e}); skipped",
              file=sys.stderr)
        return 0
    problems = check(root, catalog)
    for p in problems:
        print(p, file=sys.stderr)
    print(f"check-claims.py: {len(files(root))} files, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
