#!/usr/bin/env python3
"""Write llms.txt and llms-full.txt for the documentation site (https://llmstxt.org).

    scripts/docs/llms.py [DOCS_DIR] [MKDOCS_YML]

Both files are generated from the site's own sources, for the version being built
(CANT_DOCS_VERSION, default dev), into DOCS_DIR, so they are served next to the pages:

- llms.txt: the site's name and summary, then every page in navigation order, as a link to the
  page with its description;
- llms-full.txt: the Markdown of every page in navigation order (front matter removed), each
  preceded by its title and URL, then the generated command-line reference.

They are a convenience for agents, never a second copy to maintain. Not committed (.gitignore).
Python standard library only; reads mkdocs.yml with a small parser for its `nav:` and a few
top-level keys, so the YAML tags in it don't matter.
"""
import os
import pathlib
import re
import sys


def read_config(path):
    lines = pathlib.Path(path).read_text(encoding="utf-8").split("\n")
    top = {}
    nav = []
    stack = []  # (indent, section title)
    in_nav = False
    for i, line in enumerate(lines):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_nav = line.startswith("nav:")
            m = re.match(r"^(\w+):\s*(.*)$", line)
            if m and m.group(2) and m.group(2) != ">-":
                top[m.group(1)] = m.group(2).strip().strip('"')
            elif m and m.group(2) == ">-":
                folded = []
                for nxt in lines[i + 1:]:
                    if not nxt.startswith("  "):
                        break
                    folded.append(nxt.strip())
                top[m.group(1)] = " ".join(folded)
            continue
        if not in_nav:
            continue
        m = re.match(r"^(\s*)- (.+?):\s*(\S.*)?$", line)
        if not m:
            # A page without a title in the nav (a section's index page): titled from its H1.
            m = re.match(r"^(\s*)- (\S+\.md)\s*$", line)
            if m:
                while stack and stack[-1][0] >= len(m.group(1)):
                    stack.pop()
                nav.append((" / ".join([s for _, s in stack]), None, m.group(2)))
            continue
        indent, title, target = len(m.group(1)), m.group(2), m.group(3)
        while stack and stack[-1][0] >= indent:
            stack.pop()
        if target:
            nav.append((" / ".join([s for _, s in stack]), title, target.strip()))
        else:
            stack.append((indent, title))
    return top, nav


def front_matter(text):
    """(description, body) of a Markdown page."""
    if not text.startswith("---\n"):
        return "", text
    end = text.index("\n---\n", 4)
    head, body = text[4:end], text[end + 5:]
    m = re.search(r"^description:\s*>-\s*\n((?:\s+.*\n?)+)", head, re.M)
    if m:
        desc = " ".join(l.strip() for l in m.group(1).split("\n") if l.strip())
    else:
        m = re.search(r'^description:\s*"?(.*?)"?\s*$', head, re.M)
        desc = m.group(1) if m else ""
    return desc, body.lstrip("\n")


# Descriptions of the nav's links out of the site, for llms.txt.
EXTERNAL = {
    "https://cantainer.github.io/cans/": "The catalog of public cans: MCP servers and "
    "tools, each with its permissions, versions, signature and how to run it",
}


def page_url(base, target):
    stem = target[:-3]
    if stem == "index":
        return base
    if stem.endswith("/index"):
        return base + stem[: -len("index")]
    return base + stem + "/"


def main():
    docs = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "docs")
    config = sys.argv[2] if len(sys.argv) > 2 else "mkdocs.yml"
    version = os.environ.get("CANT_DOCS_VERSION", "dev")
    top, nav = read_config(config)
    root = re.search(r"site_root:\s*(\S+)", pathlib.Path(config).read_text()).group(1)
    base = f"{root}{version}/"

    pages = []
    for section, title, target in nav:
        if re.match(r"^https?://", target):
            # A link out of the site in the nav (Can Hub): listed in llms.txt, not a page here.
            pages.append((section, title, target, EXTERNAL.get(target, ""), None))
            continue
        path = docs / target
        desc, body = front_matter(path.read_text(encoding="utf-8"))
        if title is None:
            h1 = re.search(r"^# (.+)$", body, re.M)
            title = h1.group(1).strip() if h1 else target
        pages.append((section, title, target, desc, body))
    listed = {t for _, _, t, _, _ in pages}
    cli = sorted(p for p in (docs / "reference" / "cli").glob("*.md")
                 if str(p.relative_to(docs)) not in listed)

    short = [f"# {top.get('site_name', 'Cantainer')}", "",
             f"> {top.get('site_description', '')}", "",
             f"Documentation of Cantainer {version}. The full text of every page: "
             f"{base}llms-full.txt", ""]
    current = None
    for section, title, target, desc, body in pages:
        heading = section or title
        if heading != current:
            short += ["", f"## {heading}", ""]
            current = heading
        url = target if body is None else page_url(base, target)
        short.append(f"- [{title}]({url})" + (f": {desc}" if desc else ""))
    short += ["", "## Optional", "",
              f"- [Command-line reference]({base}reference/cli/): every `cant` and `canx` "
              "command and option, generated from the binary's help",
              f"- [Command-line metadata]({base}reference/cli/cli.json): the same as JSON", ""]

    full = [f"# {top.get('site_name', 'Cantainer')} {version}: full documentation", "",
            f"> {top.get('site_description', '')}", ""]
    for _, title, target, _, body in pages:
        if body is None:
            continue
        full += ["", "---", "", f"Page: {title}", f"URL: {page_url(base, target)}", "", body]
    for p in cli:
        _, body = front_matter(p.read_text(encoding="utf-8"))
        full += ["", "---", "", f"URL: {page_url(base, str(p.relative_to(docs)))}", "", body]

    (docs / "llms.txt").write_text("\n".join(short).rstrip() + "\n", encoding="utf-8")
    (docs / "llms-full.txt").write_text("\n".join(full).rstrip() + "\n", encoding="utf-8")
    print(f"llms.py: llms.txt ({len(pages)} pages) and llms-full.txt for {version} in {docs}")


if __name__ == "__main__":
    main()
