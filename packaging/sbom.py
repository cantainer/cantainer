#!/usr/bin/env python3
"""The release's SBOM: CycloneDX 1.6 JSON of the crates linked into `cant` (design/OMG-SECURITY.md).

    packaging/sbom.py VERSION > dist/cantainer-VERSION.cdx.json
    packaging/sbom.py --check VERSION SBOM   it is VERSION's, and every component is a package
                                             of Cargo.lock at that version, with its hash
    packaging/sbom.py --self-test

The components are the `cantainer` package's normal dependencies, transitively, for each shipped
target, as `cargo tree -p cantainer -e normal --target T` resolves them: what the binary is
built from, with the features its own build turns on (`cargo metadata` resolves the whole
workspace's, dev-dependencies included, and would list test-only crates). Build scripts' and
tests' dependencies aren't in the binary and aren't listed. Each component has its name,
version, `pkg:cargo` purl, license expression, the crates.io SHA-256 from Cargo.lock, and the
targets that link it. No timestamp or serial number: the same commit gives the same bytes.

Needs `cargo` (metadata and tree read Cargo.lock with --locked; they may download crate
manifests). Stdlib only.
"""

import json
import os
import re
import subprocess
import sys
import tomllib

TARGETS = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl", "aarch64-apple-darwin"]
ROOT_PACKAGE = "cantainer"
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cargo_metadata():
    """Every package's license and source (`cargo metadata`, all features of the workspace)."""
    out = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=ROOT,
                         capture_output=True, text=True, check=True)
    return {(p["name"], p["version"]): p for p in json.loads(out.stdout)["packages"]}


def cargo_tree(target):
    """`cargo tree` of what the cantainer package links for a target: its normal dependencies,
    with the features this package's build resolves (not the workspace's, whose dev-dependencies
    turn on more), as lines `DEPTHname vVERSION ...`."""
    return subprocess.run(["cargo", "tree", "--locked", "-p", ROOT_PACKAGE, "-e", "normal",
                           "--target", target, "--prefix", "depth", "--format", "{p}"],
                          cwd=ROOT, capture_output=True, text=True, check=True).stdout


def parse_tree(text):
    """(root (name, version), {(name, version)}, {(parent, child)}) from `cargo tree --prefix depth`."""
    root, found, edges, stack = None, set(), set(), []
    for line in text.splitlines():
        m = re.match(r"^(\d+)(\S+) v(\S+)", line)
        if not m:
            continue
        depth, node = int(m.group(1)), (m.group(2), m.group(3))
        del stack[depth:]
        if depth == 0:
            root = node
        else:
            found.add(node)
            edges.add((stack[-1], node))
        stack.append(node)
    return root, found, edges


def purl(name, version):
    return f"pkg:cargo/{name}@{version}"


def build_sbom(version, trees, packages, lock):
    """The SBOM from {target: `cargo tree` text}, the packages' metadata and Cargo.lock's text."""
    checksums = {(p["name"], p["version"]): p.get("checksum")
                 for p in tomllib.loads(lock).get("package", [])}
    components, targets_of, edges, root = {}, {}, set(), None
    for target, text in sorted(trees.items()):
        root, found, links = parse_tree(text)
        edges |= links
        for node in found:
            targets_of.setdefault(node, set()).add(target)
    for node in targets_of:
        name, ver = node
        p = packages.get(node, {})
        ref = purl(name, ver)
        c = {"type": "library", "bom-ref": ref, "name": name, "version": ver, "purl": ref}
        if p.get("license"):
            c["licenses"] = [{"expression": p["license"]}]
        if p.get("source") == CRATES_IO and checksums.get(node):
            c["hashes"] = [{"alg": "SHA-256", "content": checksums[node]}]
        if p.get("source") is None:
            c["description"] = "a crate of the Cantainer workspace"
        c["properties"] = [{"name": "cantainer:targets", "value": " ".join(sorted(targets_of[node]))}]
        components[ref] = c
    main_ref = purl(ROOT_PACKAGE, version)
    main = {"type": "application", "bom-ref": main_ref, "name": ROOT_PACKAGE, "version": version,
            "purl": main_ref,
            "licenses": [{"expression": packages.get(root, {}).get("license") or "MIT OR Apache-2.0"}],
            "externalReferences": [{"type": "vcs", "url": "https://github.com/cantainer/cantainer"}]}
    by_parent = {}
    for parent, child in edges:
        ref = main_ref if parent == root else purl(*parent)
        by_parent.setdefault(ref, set()).add(purl(*child))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": main,
            "tools": {"components": [{"type": "application", "name": "packaging/sbom.py",
                                      "externalReferences": [{"type": "vcs",
                                                              "url": "https://github.com/cantainer/cantainer"}]}]},
            "properties": [{"name": "cantainer:targets", "value": " ".join(sorted(trees))}],
        },
        "components": sorted(components.values(), key=lambda c: (c["name"], c["version"])),
        "dependencies": [{"ref": ref, "dependsOn": sorted(to)} for ref, to in sorted(by_parent.items())],
    }


def check(sbom, version, lock):
    """Problems with a release SBOM (empty when none): the format, the release's version, and
    every component a package of Cargo.lock at that version, with Cargo.lock's hash."""
    problems = []
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.6":
        problems.append("not a CycloneDX 1.6 document")
    main = (sbom.get("metadata") or {}).get("component") or {}
    if main.get("purl") != purl(ROOT_PACKAGE, version):
        problems.append(f"its component is {main.get('purl')}, not {purl(ROOT_PACKAGE, version)}")
    locked = {(p["name"], p["version"]): p for p in tomllib.loads(lock).get("package", [])}
    comps = sbom.get("components") or []
    if not comps:
        problems.append("no components")
    for c in comps:
        node = (c.get("name"), c.get("version"))
        if node not in locked:
            problems.append(f"{node[0]} {node[1]} isn't in Cargo.lock")
            continue
        want = locked[node].get("checksum")
        have = next((h["content"] for h in c.get("hashes", []) if h.get("alg") == "SHA-256"), None)
        if want != have:
            problems.append(f"{node[0]} {node[1]}: hash {have} isn't Cargo.lock's {want}")
        if c.get("purl") != purl(*node):
            problems.append(f"{node[0]} {node[1]}: purl {c.get('purl')}")
    return problems


def self_test():
    linux = """0cantainer v1.0.0 (/w/crates/cantainer)
1cant-launch v1.0.0 (/w/crates/cant-launch)
2serde v1.0.0
2libc v0.2.0
1serde v1.0.0 (*)
"""
    mac = """0cantainer v1.0.0 (/w/crates/cantainer)
1cant-launch v1.0.0 (/w/crates/cant-launch)
2serde v1.0.0
"""
    root, found, edges = parse_tree(linux)
    assert root == ("cantainer", "1.0.0") and found == {("cant-launch", "1.0.0"), ("serde", "1.0.0"),
                                                         ("libc", "0.2.0")}, found
    assert (("cant-launch", "1.0.0"), ("libc", "0.2.0")) in edges and (root, ("serde", "1.0.0")) in edges
    crates = "registry+https://github.com/rust-lang/crates.io-index"
    packages = {("cantainer", "1.0.0"): {"license": "MIT OR Apache-2.0", "source": None},
                ("cant-launch", "1.0.0"): {"license": "MIT OR Apache-2.0", "source": None},
                ("serde", "1.0.0"): {"license": "MIT", "source": crates},
                ("libc", "0.2.0"): {"license": None, "source": crates}}
    lock = ('[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "' + crates + '"\nchecksum = "ab"\n'
            '[[package]]\nname = "libc"\nversion = "0.2.0"\nsource = "' + crates + '"\nchecksum = "cd"\n'
            '[[package]]\nname = "cant-launch"\nversion = "1.0.0"\n')
    trees = {"x86_64-unknown-linux-musl": linux, "aarch64-apple-darwin": mac}
    sbom = build_sbom("1.0.0", trees, packages, lock)
    assert [c["name"] for c in sbom["components"]] == ["cant-launch", "libc", "serde"]
    serde = next(c for c in sbom["components"] if c["name"] == "serde")
    assert serde["hashes"] == [{"alg": "SHA-256", "content": "ab"}] and serde["purl"] == "pkg:cargo/serde@1.0.0"
    assert serde["properties"][0]["value"] == "aarch64-apple-darwin x86_64-unknown-linux-musl"
    libc = next(c for c in sbom["components"] if c["name"] == "libc")
    assert libc["properties"][0]["value"] == "x86_64-unknown-linux-musl" and "licenses" not in libc
    assert {"ref": "pkg:cargo/cantainer@1.0.0",
            "dependsOn": ["pkg:cargo/cant-launch@1.0.0", "pkg:cargo/serde@1.0.0"]} in sbom["dependencies"]
    assert "timestamp" not in sbom["metadata"] and "serialNumber" not in sbom
    assert check(sbom, "1.0.0", lock) == [], check(sbom, "1.0.0", lock)
    assert any("not pkg:cargo/cantainer@2.0.0" in p for p in check(sbom, "2.0.0", lock))
    bad = json.loads(json.dumps(sbom))
    bad["components"][2]["hashes"][0]["content"] = "ff"
    bad["components"].append({"name": "made-up", "version": "1", "purl": "pkg:cargo/made-up@1"})
    problems = check(bad, "1.0.0", lock)
    assert any("hash ff" in p for p in problems) and any("made-up 1 isn't in Cargo.lock" in p for p in problems), problems
    print("sbom.py: self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    with open(os.path.join(ROOT, "Cargo.lock"), encoding="utf-8") as f:
        lock = f.read()
    if len(argv) == 3 and argv[0] == "--check":
        with open(argv[2], encoding="utf-8") as f:
            problems = check(json.load(f), argv[1], lock)
        for p in problems:
            print(f"sbom: {p}", file=sys.stderr)
        if problems:
            return 1
        print(f"sbom: {argv[2]} is the release {argv[1]}'s, every component from Cargo.lock")
        return 0
    if len(argv) != 1 or argv[0].startswith("-"):
        print(__doc__, file=sys.stderr)
        return 2
    trees = {t: cargo_tree(t) for t in TARGETS}
    sbom = build_sbom(argv[0], trees, cargo_metadata(), lock)
    json.dump(sbom, sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
