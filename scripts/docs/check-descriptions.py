#!/usr/bin/env python3
"""Check every built page's meta description is 25-160 characters long.

    scripts/docs/check-descriptions.py SITE_DIR

Search engines show about 160 characters of a description and Bing's site scan flags one
outside 25-160 (design/DOCS-SITE.md). A page's description is its front matter's
`description:` or, without one, mkdocs.yml's site_description; the CLI reference's come from
scripts/docs/cli.py. Python standard library only.
"""
import html
import pathlib
import re
import sys

LOW, HIGH = 25, 160
META = re.compile(r'<meta\s+name="description"\s+content="([^"]*)"')


def problems(site):
    out = []
    for page in sorted(pathlib.Path(site).rglob("*.html")):
        m = META.search(page.read_text(encoding="utf-8", errors="replace"))
        if not m:
            continue
        n = len(html.unescape(m.group(1)))
        if not LOW <= n <= HIGH:
            out.append(f"{page.relative_to(site)}: description is {n} characters "
                       f"(keep it {LOW}-{HIGH})")
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip().splitlines()[2].strip())
    found = problems(sys.argv[1])
    for line in found:
        print(f"check-descriptions: {line}", file=sys.stderr)
    if found:
        sys.exit(1)


if __name__ == "__main__":
    main()
