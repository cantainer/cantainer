"""Tests for packaging/wheels.py, with fake release tarballs (standard library only):

    python3 -m unittest discover -s packaging/pypi/test
"""

import contextlib
import hashlib
import io
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
import wheels  # noqa: E402

VERSION = "9.8.7"


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def tarballs(dist, version=VERSION):
    """Release tarballs as packaging/tarball.sh lays them out, a different binary each."""
    os.makedirs(dist, exist_ok=True)
    for arch, (target, _) in wheels.PLATFORMS.items():
        name = "cant-v%s-%s" % (version, target)
        with tarfile.open(os.path.join(dist, name + ".tar.gz"), "w:gz") as t:
            data = b"\x7fELF fake " + arch.encode()
            info = tarfile.TarInfo(name + "/cant")
            info.size, info.mode = len(data), 0o755
            t.addfile(info, io.BytesIO(data))


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = wheels.main(argv)
    return status, out.getvalue(), err.getvalue()


def rewrite(path, change):
    """Rewrites the wheel at `path`, passing each (ZipInfo, data) through `change`."""
    with zipfile.ZipFile(path) as z:
        entries = [(zi, z.read(zi)) for zi in z.infolist()]
    with zipfile.ZipFile(path, "w") as z:
        for zi, data in entries:
            got = change(zi, data)
            if got is not None:
                z.writestr(*got)


class Wheels(unittest.TestCase):
    def setUp(self):
        # Every platform, whatever the job running these tests limits its own builds to.
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PYPI_PLATFORMS", None)
        self.tmp = tempfile.TemporaryDirectory()
        self.dist = os.path.join(self.tmp.name, "dist")
        self.out = os.path.join(self.tmp.name, "out")
        tarballs(self.dist)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, out=None):
        status, said, err = run([VERSION, self.dist, out or self.out])
        self.assertEqual(status, 0, err)
        return said

    def test_builds_four_verified_reproducible_wheels(self):
        said = self.build()
        self.assertIn("the 4 wheels of 9.8.7 are as expected", said)
        again = os.path.join(self.tmp.name, "again")
        self.build(again)
        names = sorted(os.listdir(self.out))
        self.assertEqual(len(names), 4)
        self.assertEqual(names, sorted(os.listdir(again)))
        for n in names:
            self.assertEqual(sha(os.path.join(self.out, n)), sha(os.path.join(again, n)), n)
        self.assertEqual(run([VERSION, self.dist, self.out, "--verify-only"])[0], 0)

    def test_the_linux_wheels_hold_the_binary_as_canx(self):
        self.build()
        name = wheels.wheel_name("canx", VERSION, "aarch64")
        self.assertEqual(
            name,
            "canx-9.8.7-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64."
            "musllinux_1_1_aarch64.whl",
        )
        with zipfile.ZipFile(os.path.join(self.out, name)) as z:
            zi = z.getinfo("canx-9.8.7.data/scripts/canx")
            self.assertEqual(z.read(zi), b"\x7fELF fake aarch64")
            self.assertEqual((zi.external_attr >> 16) & 0o777, 0o755)
            self.assertEqual(zi.date_time, (1980, 1, 1, 0, 0, 0))
            wheel = z.read("canx-9.8.7.dist-info/WHEEL").decode()
            self.assertIn("Root-Is-Purelib: false\n", wheel)
            self.assertIn("Tag: py3-none-musllinux_1_1_aarch64\n", wheel)
            entry = z.read("canx-9.8.7.dist-info/entry_points.txt").decode()
            self.assertEqual(entry, "[console_scripts]\ncant = canx:cant\n")
            meta = z.read("canx-9.8.7.dist-info/METADATA").decode()
            self.assertIn("License-Expression: MIT OR Apache-2.0\n", meta)
            self.assertIn("Requires-Python: >=3.8\n", meta)
            self.assertTrue(z.namelist()[-1].endswith("/RECORD"))

    def test_the_macos_wheel_holds_the_darwin_binary(self):
        self.build()
        name = wheels.wheel_name("canx", VERSION, "darwin-arm64")
        self.assertEqual(name, "canx-9.8.7-py3-none-macosx_14_0_arm64.whl")
        with zipfile.ZipFile(os.path.join(self.out, name)) as z:
            self.assertEqual(z.read("canx-9.8.7.data/scripts/canx"), b"\x7fELF fake darwin-arm64")
            wheel = z.read("canx-9.8.7.dist-info/WHEEL").decode()
            self.assertIn("Tag: py3-none-macosx_14_0_arm64\n", wheel)
            meta = z.read("canx-9.8.7.dist-info/METADATA").decode()
            self.assertIn("Classifier: Operating System :: MacOS\n", meta)

    def test_pypi_platforms_limits_the_binary_wheels(self):
        with mock.patch.dict(os.environ, {"PYPI_PLATFORMS": "darwin-arm64"}):
            said = self.build()
        self.assertIn("the 2 wheels of 9.8.7 are as expected", said)
        self.assertEqual(
            sorted(os.listdir(self.out)),
            ["canx-9.8.7-py3-none-any.whl", "canx-9.8.7-py3-none-macosx_14_0_arm64.whl"],
        )

    def test_the_fallback_wheel(self):
        self.build()
        with zipfile.ZipFile(os.path.join(self.out, "canx-9.8.7-py3-none-any.whl")) as z:
            entry = z.read("canx-9.8.7.dist-info/entry_points.txt").decode()
            self.assertIn("canx = canx:unsupported\n", entry)
            self.assertFalse([n for n in z.namelist() if ".data/" in n])

    def test_versions_in_pep_440_form(self):
        self.assertEqual(wheels.pep440("0.0.26"), "0.0.26")
        self.assertEqual(wheels.pep440("1.2.3-rc.1"), "1.2.3rc1")
        self.assertEqual(wheels.pep440("1.2.3-alpha.2"), "1.2.3a2")
        self.assertEqual(wheels.pep440("1.2.3-beta.3"), "1.2.3b3")
        for bad in ["1.2", "1.2.3-dev", "1.2.3-rc", "v1.2.3", "1.2.3-rc.1.2"]:
            status, _, err = run([bad, self.dist, self.out])
            self.assertEqual(status, 2, bad)
            self.assertIn("is not a version", err)
        # Prereleases build too.
        tarballs(self.dist, "1.0.0-rc.1")
        status, said, err = run(["1.0.0-rc.1", self.dist, os.path.join(self.tmp.name, "rc")])
        self.assertEqual(status, 0, err)
        self.assertIn("canx-1.0.0rc1-py3-none-any.whl", said)

    def test_bad_arguments(self):
        for argv in [[], [VERSION, self.dist], [VERSION, self.dist, self.out, "--other"]]:
            self.assertEqual(run(argv)[0], 2, argv)
        # As a program.
        import runpy
        from unittest import mock
        err = io.StringIO()
        with mock.patch.object(sys, "argv", [wheels.__file__]), \
                contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as exit:
            runpy.run_path(wheels.__file__, run_name="__main__")
        self.assertEqual(exit.exception.code, 2)
        self.assertIn("usage: packaging/wheels.py", err.getvalue())

    def test_a_missing_tarball_or_wheel(self):
        status, _, err = run([VERSION, os.path.join(self.tmp.name, "nothing"), self.out])
        self.assertEqual(status, 1)
        self.assertIn("no cant-v9.8.7-x86_64-unknown-linux-musl/cant", err)
        self.build()
        os.remove(os.path.join(self.out, wheels.wheel_name("canx", VERSION)))
        status, _, err = run([VERSION, self.dist, self.out, "--verify-only"])
        self.assertEqual(status, 1)
        self.assertIn("is missing", err)

    def tampered(self, name, change, expected):
        self.build()
        work = os.path.join(self.tmp.name, "t")
        shutil.rmtree(work, ignore_errors=True)
        shutil.copytree(self.out, work)
        rewrite(os.path.join(work, name), change)
        status, _, err = run([VERSION, self.dist, work, "--verify-only"])
        self.assertEqual(status, 1, expected)
        self.assertIn(expected, err)

    def test_verify_refuses_tampered_wheels(self):
        x86 = wheels.wheel_name("canx", VERSION, "x86_64")
        binary = "canx-9.8.7.data/scripts/canx"
        record = "canx-9.8.7.dist-info/RECORD"

        def data(name, new):
            return lambda zi, d: (zi, new if zi.filename == name else d)

        self.tampered(x86, data(binary, b"\x7fELF other"), "scripts/canx differs")

        def mode(zi, d):
            if zi.filename == binary:
                zi.external_attr = (0o100644) << 16
            return zi, d

        self.tampered(x86, mode, "has mode 644, not 755")
        self.tampered(x86, data(record, b"canx/__init__.py,sha256=x,1\n"), "RECORD is wrong")
        self.tampered(x86, lambda zi, d: (zi, d.splitlines(True)[0] if zi.filename == record
                                          else d), "RECORD doesn't list every file")
        self.tampered(x86, lambda zi, d: None if zi.filename == binary else (zi, d), "holds")
        with open(os.path.join(self.out, "extra.whl"), "w") as f:
            f.write("x")
        status, _, err = run([VERSION, self.dist, self.out, "--verify-only"])
        self.assertEqual(status, 1)
        self.assertIn("holds other files too: extra.whl", err)


if __name__ == "__main__":
    unittest.main()
