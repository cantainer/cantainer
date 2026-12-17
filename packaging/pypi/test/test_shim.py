"""Tests for packaging/pypi/canx/__init__.py (standard library only):

    python3 -m unittest discover -s packaging/pypi/test
"""

import io
import os
import stat
import sys
import sysconfig
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import canx  # noqa: E402


def write(path, data, mode=0o755):
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)
    return path


class Shim(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self.tmp.name)
        self.script = write(os.path.join(self.dir, "cant"), b"#!/usr/bin/python3\n")
        self.other = os.path.join(self.dir, "other")
        os.mkdir(self.other)
        paths = {"scripts": self.other}
        self.patches = [
            mock.patch.object(sysconfig, "get_path", lambda name, scheme=None: paths[name]),
            mock.patch.object(sys, "argv", [self.script, "run", "cat", "a b"]),
            mock.patch.object(sys, "stderr", io.StringIO()),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def test_execs_the_binary_next_to_the_script_as_cant(self):
        binary = write(os.path.join(self.dir, "canx"), b"\x7fELF static")
        with mock.patch.object(os, "execv") as execv:
            canx.cant()
        execv.assert_called_once_with(binary, ["cant", "run", "cat", "a b"])

    def test_a_symlinked_script_looks_next_to_its_target(self):
        binary = write(os.path.join(self.dir, "canx"), b"\x7fELF static")
        link = os.path.join(self.other, "cant")
        os.symlink(self.script, link)
        self.assertEqual(canx.find_binary(link), binary)

    def test_falls_back_to_the_scripts_directories(self):
        binary = write(os.path.join(self.other, "canx"), b"\x7fELF static")
        self.assertEqual(canx.find_binary(self.script), binary)
        self.assertEqual(canx.find_binary(""), binary)
        with mock.patch.object(sysconfig, "get_scheme_names", lambda: ("posix_prefix",)):
            self.assertEqual(canx.find_binary(""), binary)

    def test_a_macos_program_is_the_binary_too(self):
        binary = write(os.path.join(self.dir, "canx"), b"\xcf\xfa\xed\xfe arm64")
        self.assertEqual(canx.find_binary(self.script), binary)

    def test_only_an_elf_file_is_the_binary(self):
        write(os.path.join(self.dir, "canx"), b"#!/bin/sh\n")  # a script, not the binary
        os.mkdir(os.path.join(self.other, "canx"))  # a directory
        self.assertIsNone(canx.find_binary(self.script))
        write(os.path.join(self.dir, "canx"), b"\x7fELF", mode=0)  # unreadable (unless root)
        if os.geteuid() != 0:
            self.assertIsNone(canx.find_binary(self.script))

    def test_no_binary_is_an_error_with_exit_125(self):
        self.assertEqual(canx.cant(), 125)
        self.assertIn("can't find the canx binary", sys.stderr.getvalue())

    def test_unsupported_platforms_say_why(self):
        with mock.patch.object(canx.platform, "system", lambda: "Darwin"), \
                mock.patch.object(canx.platform, "machine", lambda: "x86_64"):
            self.assertEqual(canx.unsupported(), 125)
        self.assertIn("cant: it runs on Linux (x86_64, arm64) and on macOS on Apple silicon "
                      "only; this is darwin x86_64", sys.stderr.getvalue())

    def test_a_mac_that_should_have_a_wheel_is_told_why_it_got_none(self):
        with mock.patch.object(canx.platform, "system", lambda: "Darwin"), \
                mock.patch.object(canx.platform, "machine", lambda: "arm64"):
            self.assertEqual(canx.unsupported(), 125)
        self.assertIn("cant: this installer didn't pick the macOS wheel", sys.stderr.getvalue())

    def test_a_linux_that_should_have_a_wheel_is_told_to_upgrade_pip(self):
        with mock.patch.object(canx.platform, "system", lambda: "Linux"), \
                mock.patch.object(canx.platform, "machine", lambda: "x86_64"), \
                mock.patch.object(sys, "argv", []):
            self.assertEqual(canx.unsupported(), 125)
        self.assertIn("canx: this installer didn't pick the Linux wheel", sys.stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
