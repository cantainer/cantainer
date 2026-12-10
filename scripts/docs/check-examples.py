#!/usr/bin/env python3
"""Check the documentation's complete manifest examples with the real parser.

    scripts/docs/check-examples.py CANT [DOCS_DIR]

A code block is checked when the line before its opening fence is

    <!-- check: manifest -->

Each one is written to a temporary file and loaded with `CANT inspect FILE`, which parses and
validates it exactly as `cant run` would. Fragments (a table or two of a manifest) are not
marked. Python standard library only.
"""
import os
import pathlib
import subprocess
import sys
import tempfile

MARK = "<!-- check: manifest -->"


def blocks(path):
    """(line number, text) of each marked fenced block in a Markdown file."""
    lines = path.read_text(encoding="utf-8").split("\n")
    i = 0
    while i < len(lines):
        if lines[i].strip() == MARK:
            start = i + 1
            if start >= len(lines) or not lines[start].lstrip().startswith("```"):
                yield start + 1, None  # a mark with no block after it
                i += 1
                continue
            fence = lines[start].lstrip()[:3]
            end = start + 1
            while end < len(lines) and not lines[end].lstrip().startswith(fence):
                end += 1
            yield start + 1, "\n".join(lines[start + 1:end]) + "\n"
            i = end
        i += 1


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    cant = os.path.abspath(sys.argv[1])
    docs = pathlib.Path(sys.argv[2] if len(sys.argv) == 3 else "docs")
    checked, failed = 0, 0
    with tempfile.TemporaryDirectory() as tmp:
        for md in sorted(docs.rglob("*.md")):
            for line, text in blocks(md):
                where = f"{md}:{line}"
                if text is None:
                    print(f"{where}: '{MARK}' must be followed by a code block")
                    failed += 1
                    continue
                manifest = pathlib.Path(tmp, "example.toml")
                manifest.write_text(text, encoding="utf-8")
                out = subprocess.run([cant, "inspect", str(manifest)],
                                     capture_output=True, text=True)
                checked += 1
                if out.returncode != 0:
                    failed += 1
                    print(f"{where}: cant inspect refused this manifest:\n{out.stderr}")
    print(f"check-examples.py: {checked} manifests checked, {failed} failed")
    sys.exit(1 if failed or not checked else 0)


if __name__ == "__main__":
    main()
