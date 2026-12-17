"""canx on PyPI: the `cant` command, and the refusal on platforms without a binary.

In the Linux and macOS wheels, the `canx` command is the binary itself (installed from the
wheel's `.data/scripts`); `cant` is this module's `cant()`, which replaces itself with that binary
under the name `cant` (`os.execv`: no Python process stays). In the fallback wheel, which pip and
uv pick only where no other wheel fits, both commands are `unsupported()`.

Python standard library only. See design/ARCHITECTURE.md, "PyPI wheels".
"""

import os
import platform
import sys
import sysconfig

EXIT_CANT = 125
_DOCS = "https://cantainer.github.io/cantainer/latest/getting-started/install/"


def _candidates(script):
    """Where the `canx` binary may be: next to this `cant` script, then the scripts directories
    of this Python and of its user scheme."""
    dirs = [os.path.dirname(os.path.realpath(script))] if script else []
    dirs.append(sysconfig.get_path("scripts"))
    if "posix_user" in sysconfig.get_scheme_names():
        dirs.append(sysconfig.get_path("scripts", "posix_user"))
    return [os.path.join(d, "canx") for d in dirs if d]


# The first bytes of a Linux (ELF) and a 64-bit macOS (Mach-O) program.
_MAGIC = (b"\x7fELF", b"\xcf\xfa\xed\xfe")


def _is_binary(path):
    """A regular file that is an ELF or Mach-O program (not a script, not this shim)."""
    try:
        with open(path, "rb") as f:
            return os.path.isfile(path) and f.read(4) in _MAGIC
    except OSError:
        return False


def find_binary(script):
    for path in _candidates(script):
        if _is_binary(path):
            return path
    return None


def cant():
    path = find_binary(sys.argv[0] if sys.argv else "")
    if path is None:
        sys.stderr.write(
            "cant: can't find the canx binary this package installs (looked next to this "
            "script and in Python's scripts directories); reinstall canx\n"
        )
        return EXIT_CANT
    os.execv(path, ["cant"] + sys.argv[1:])
    return EXIT_CANT  # not reached: execv replaces this process or raises


def unsupported():
    name = os.path.basename(sys.argv[0]) if sys.argv and sys.argv[0] else "canx"
    system, machine = platform.system().lower(), platform.machine().lower()
    if system == "linux" and machine in ("x86_64", "amd64", "aarch64", "arm64"):
        why = (
            "this installer didn't pick the Linux wheel, so there is no binary: upgrade pip "
            "(21.3 or newer) or use uv, then install canx again"
        )
    elif system == "darwin" and machine == "arm64":
        why = (
            "this installer didn't pick the macOS wheel, so there is no binary: it needs macOS "
            "14 or later and an arm64 Python (not one under Rosetta); upgrade pip or use uv, "
            "then install canx again"
        )
    else:
        why = (
            "it runs on Linux (x86_64, arm64) and on macOS on Apple silicon only; this is "
            "%s %s (%s)" % (system, machine, _DOCS)
        )
    sys.stderr.write("%s: %s\n" % (name, why))
    return EXIT_CANT
