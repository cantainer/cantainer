#!/usr/bin/env bash
# Puts Cantainer into a Nixpkgs checkout, as a pull request there would (design/NIX.md, "Nixpkgs").
#
#   packaging/nix/nixpkgs.sh CHECKOUT
#
# Writes the package, its NixOS test and the test's line in all-tests.nix, and the maintainer entry
# (no email: it's optional there). Refuses a checkout that already has one of them, or whose lists
# don't look as expected, and then writes nothing. It never commits or pushes.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: packaging/nix/nixpkgs.sh CHECKOUT" >&2; exit 2; }
exec python3 -I - "$(cd "$(dirname "$0")" && pwd)/nixpkgs" "$1" <<'PY'
import pathlib
import re
import sys

ours, checkout = map(pathlib.Path, sys.argv[1:])


def refuse(message):
    sys.exit(f"nixpkgs.sh: {message}; nothing was written")


def with_entry(path, name, prefix, entry):
    """The list with our entry in its alphabetical place, among the names that start with prefix."""
    try:
        lines = path.read_text().splitlines(keepends=True)
    except OSError as e:
        refuse(f"can't read {path} ({e.strerror})")
    names = [
        (m[1].lower(), number)
        for number, line in enumerate(lines)
        if (m := re.match(rf"  ({prefix}[\w'-]*) =", line))
    ]
    if any(n == name for n, _ in names):
        refuse(f"{path} already has {name}")
    before = [number for n, number in names if n < name]
    after = [number for n, number in names if n > name]
    if not before or not after or max(before) > min(after):
        refuse(f"{path} isn't a sorted list around {name}")
    lines.insert(min(after), entry)
    return "".join(lines)


package = checkout / "pkgs/by-name/ca/cantainer/package.nix"
test = checkout / "nixos/tests/cantainer.nix"
tests = checkout / "nixos/tests/all-tests.nix"
maintainers = checkout / "maintainers/maintainer-list.nix"

for path in (package, test):
    if path.exists():
        refuse(f"{path} already exists")
files = {
    maintainers: with_entry(
        maintainers,
        "arieradle",
        "ari",
        "  arieradle = {\n"
        '    github = "arieradle";\n'
        "    githubId = 16779750;\n"
        '    name = "Arie Radle";\n'
        "  };\n",
    ),
    tests: with_entry(tests, "cantainer", "ca", "  cantainer = runTest ./cantainer.nix;\n"),
    package: (ours / "package.nix").read_text(),
    test: (ours / "test.nix").read_text(),
}
for path, text in files.items():
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    print(path)
PY
