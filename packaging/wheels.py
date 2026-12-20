#!/usr/bin/env python3
"""Build the PyPI wheels from the release tarballs, then check them:

    packaging/wheels.py VERSION DIST OUT                # from DIST/cant-vVERSION-TARGET.tar.gz
    packaging/wheels.py VERSION DIST OUT --verify-only  # check wheels already in OUT

Writes into OUT:
- canx-V-py3-none-manylinux_2_17_ARCH.manylinux2014_ARCH.musllinux_1_1_ARCH.whl (x86_64,
  aarch64) and canx-V-py3-none-macosx_14_0_arm64.whl (macOS 14 or later on Apple silicon): the
  release's binary as the `canx` command (`.data/scripts`, byte for byte), and `cant`, a
  console script that execs it (packaging/pypi/canx/__init__.py);
- canx-V-py3-none-any.whl: the fallback pip and uv pick where no other wheel fits; both
  commands say why there is no binary and exit 125.

PYPI_PLATFORMS (tests only; default all) limits the binary wheels to those named, as
"x86_64 darwin-arm64": macos.yml has only the darwin tarball.

V is VERSION in PEP 440 form (1.2.3-rc.1 -> 1.2.3rc1). Fixed timestamps and sorted entries make
the wheels reproducible. Python standard library only. See design/ARCHITECTURE.md, "PyPI wheels".
"""

import base64
import hashlib
import io
import os
import re
import sys
import tarfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIM = os.path.join(ROOT, "packaging", "pypi", "canx", "__init__.py")
README = os.path.join(ROOT, "packaging", "pypi", "README.md")
LICENSES = ("LICENSE-MIT", "LICENSE-APACHE")
# The binary wheels: key -> (the release tarball's target, the wheel's platform tags).
PLATFORMS = {
    "x86_64": (
        "x86_64-unknown-linux-musl",
        ["manylinux_2_17_x86_64", "manylinux2014_x86_64", "musllinux_1_1_x86_64"],
    ),
    "aarch64": (
        "aarch64-unknown-linux-musl",
        ["manylinux_2_17_aarch64", "manylinux2014_aarch64", "musllinux_1_1_aarch64"],
    ),
    "darwin-arm64": ("aarch64-apple-darwin", ["macosx_14_0_arm64"]),
}
EPOCH = (1980, 1, 1, 0, 0, 0)
REPO = "https://github.com/cantainer/cantainer"


class Refused(Exception):
    """A bad argument (exit 2) or a wheel that isn't as expected (exit 1)."""

    def __init__(self, message, status=1):
        super().__init__(message)
        self.status = status


def pep440(version):
    """1.2.3 -> 1.2.3; 1.2.3-rc.1 -> 1.2.3rc1; -alpha.N -> aN; -beta.N -> bN; else refused."""
    m = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-(alpha|beta|rc)\.(\d+))?", version)
    if not m:
        raise Refused("'%s' is not a version this script can name for PyPI" % version, 2)
    core, pre, n = m.groups()
    return core + ({"alpha": "a", "beta": "b", "rc": "rc"}[pre] + n if pre else "")


def platform_tags(arch):
    return PLATFORMS[arch][1]


def arches():
    """The binary wheels to build: every platform, or those PYPI_PLATFORMS names."""
    named = os.environ.get("PYPI_PLATFORMS", "").split()
    return [a for a in PLATFORMS if not named or a in named]


def wheel_name(dist, version, arch=None):
    tags = ".".join(platform_tags(arch)) if arch else "any"
    return "%s-%s-py3-none-%s.whl" % (dist, pep440(version), tags)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def tarball_binary(dist_dir, version, arch):
    name = "cant-v%s-%s" % (version, PLATFORMS[arch][0])
    path = os.path.join(dist_dir, name + ".tar.gz")
    try:
        with tarfile.open(path) as t:
            return t.extractfile(name + "/cant").read()
    except (OSError, KeyError, tarfile.TarError) as e:
        raise Refused("%s: no %s/cant (%s)" % (path, name, e))


def metadata(dist, version, summary):
    lines = [
        "Metadata-Version: 2.4",
        "Name: " + dist,
        "Version: " + pep440(version),
        "Summary: " + summary,
        "Keywords: sandbox,landlock,seccomp,mcp,mcp-server,model-context-protocol,security",
        "License-Expression: MIT OR Apache-2.0",
    ]
    lines += ["License-File: " + name for name in LICENSES]
    lines += [
        "Project-URL: Homepage, " + REPO,
        "Project-URL: Documentation, https://cantainer.github.io/cantainer/latest/",
        "Project-URL: Issues, %s/issues" % REPO,
        "Project-URL: Can Hub, https://cantainer.github.io/cans/",
        "Classifier: Development Status :: 3 - Alpha",
        "Classifier: Operating System :: MacOS",
        "Classifier: Operating System :: POSIX :: Linux",
        "Classifier: Topic :: Security",
        "Requires-Python: >=3.8",
    ]
    lines.append("Description-Content-Type: text/markdown")
    return ("\n".join(lines) + "\n\n").encode() + read(README)


def wheel_file(purelib, tags):
    lines = [
        "Wheel-Version: 1.0",
        "Generator: cantainer packaging/wheels.py",
        "Root-Is-Purelib: " + ("true" if purelib else "false"),
    ]
    lines += ["Tag: py3-none-" + t for t in tags]
    return ("\n".join(lines) + "\n").encode()


def record_hash(data):
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return "sha256=" + digest.decode()


def contents(dist, version, arch, dist_dir):
    """The files of one wheel, as {path: (bytes, mode)}, RECORD excluded. `arch` None with dist
    canx is the fallback wheel."""
    info = "%s-%s.dist-info" % (dist, pep440(version))
    files = {}
    for name in LICENSES:
        files["%s/licenses/%s" % (info, name)] = (read(os.path.join(ROOT, name)), 0o644)
    files["canx/__init__.py"] = (read(SHIM), 0o644)
    summary = (
        "Run signed, sandboxed programs (cans) on Linux and macOS: canx REF, by default you can't"
    )
    files[info + "/METADATA"] = (metadata(dist, version, summary), 0o644)
    if arch:
        scripts = "%s-%s.data/scripts/canx" % (dist, pep440(version))
        files[scripts] = (tarball_binary(dist_dir, version, arch), 0o755)
        entry = "[console_scripts]\ncant = canx:cant\n"
        files[info + "/WHEEL"] = (wheel_file(False, platform_tags(arch)), 0o644)
    else:
        entry = "[console_scripts]\ncant = canx:unsupported\ncanx = canx:unsupported\n"
        files[info + "/WHEEL"] = (wheel_file(True, ["any"]), 0o644)
    files[info + "/entry_points.txt"] = (entry.encode(), 0o644)
    return files


def write_wheel(path, files, info):
    """Writes `files` and a RECORD: package files first, then .data, then .dist-info, each
    sorted, RECORD last; fixed timestamps and modes."""

    def order(name):
        group = 2 if name.startswith(info + "/") else 1 if ".data/" in name else 0
        return (group, name)

    names = sorted(files, key=order)
    record = "".join(
        "%s,%s,%d\n" % (n, record_hash(files[n][0]), len(files[n][0])) for n in names
    )
    record += info + "/RECORD,,\n"
    entries = [(n, files[n]) for n in names] + [(info + "/RECORD", (record.encode(), 0o644))]
    with zipfile.ZipFile(path, "w") as z:
        for name, (data, mode) in entries:
            zi = zipfile.ZipInfo(name, EPOCH)
            zi.create_system = 3
            zi.external_attr = (0o100000 | mode) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data, compresslevel=9)


def expected():
    """(dist, arch) of every wheel, arch None for the fallback."""
    return [("canx", a) for a in arches()] + [("canx", None)]


def build(version, dist_dir, out):
    os.makedirs(out, exist_ok=True)
    for dist, arch in expected():
        files = contents(dist, version, arch, dist_dir)
        info = "%s-%s.dist-info" % (dist, pep440(version))
        write_wheel(os.path.join(out, wheel_name(dist, version, arch)), files, info)


def check_record(name, data, want, record, listed):
    rows = [r.split(",") for r in data.decode().splitlines()]
    for row in rows:
        if row[0] != record and row[1:] != [
            record_hash(want[row[0]][0]), str(len(want[row[0]][0]))
        ]:
            raise Refused("%s: RECORD is wrong for %s" % (name, row[0]))
    if sorted(r[0] for r in rows) != listed:
        raise Refused("%s: RECORD doesn't list every file" % name)


def check_file(name, zi, data, wanted):
    content, mode = wanted
    if data != content:
        raise Refused("%s: %s differs from what it should be" % (name, zi.filename))
    got = (zi.external_attr >> 16) & 0o7777
    if got != mode:
        raise Refused("%s: %s has mode %o, not %o" % (name, zi.filename, got, mode))


def verify(version, dist_dir, out):
    """Each wheel holds exactly what `contents` says (so the binary is the tarball's and the
    shim is the checkout's), with those modes, a RECORD that matches, and nothing else in OUT."""
    names = []
    for dist, arch in expected():
        name = wheel_name(dist, version, arch)
        names.append(name)
        path = os.path.join(out, name)
        if not os.path.isfile(path):
            raise Refused("%s is missing" % path)
        info = "%s-%s.dist-info" % (dist, pep440(version))
        want = contents(dist, version, arch, dist_dir)
        with zipfile.ZipFile(path) as z:
            listed = sorted(z.namelist())
            if listed != sorted(list(want) + [info + "/RECORD"]):
                raise Refused("%s holds %s, expected %s" % (name, listed, sorted(want)))
            for zi in z.infolist():
                data = z.read(zi)
                if zi.filename == info + "/RECORD":
                    check_record(name, data, want, zi.filename, listed)
                else:
                    check_file(name, zi, data, want[zi.filename])
    extra = sorted(set(os.listdir(out)) - set(names))
    if extra:
        raise Refused("%s holds other files too: %s" % (out, ", ".join(extra)))
    return names


def main(argv):
    args = [a for a in argv if a != "--verify-only"]
    unknown = [a for a in args if a.startswith("--")]
    if len(args) != 3 or unknown:
        sys.stderr.write("usage: packaging/wheels.py VERSION DIST OUT [--verify-only]\n")
        return 2
    version, dist_dir, out = args
    try:
        pep440(version)
        if "--verify-only" not in argv:
            build(version, dist_dir, out)
        names = verify(version, dist_dir, out)
    except Refused as e:
        sys.stderr.write("wheels: %s\n" % e)
        return e.status
    print("wheels: the %d wheels of %s are as expected" % (len(names), version))
    for n in names:
        print(os.path.join(out, n))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
