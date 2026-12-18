---
description: >-
  What Cantainer needs: Linux 6.2 or later with Landlock, x86_64 or aarch64, no root and no
  daemon. How to check a machine with cant check.
---

# Requirements

Cantainer runs on Linux, and experimentally on macOS 14 or later with Apple silicon
([Cantainer on a Mac](macos.md)).
It needs no root, no daemon and no container runtime.

| | Required | Notes |
|---|---|---|
| **Kernel** | Linux 6.2 or later, with Landlock enabled | Landlock ABI 3 is the minimum; `cant` refuses to run below it. |
| **Network rules** | Linux 6.7 or later (Landlock ABI 4) | Below it, seccomp blocks the network for cants without network access, and port limits aren't available. |
| **Architecture** | x86_64 or aarch64 | Release binaries and packages are built for both. riscv64 builds from source; other architectures are unsupported. |
| **Host allow lists** | unprivileged user and network namespaces | Needed to limit a cant to named hosts. On Ubuntu 24.04 and later this needs Cantainer's `.deb` or `cant setup apparmor`; in Docker, a seccomp profile. See [Install](install.md#network-allow-lists-apparmor-and-docker). |
| **macOS** | 14 or later, Apple silicon | Experimental (`cant` 0.0.45 and later): see [macOS](#macos-experimental) and [Cantainer on a Mac](macos.md). Intel Macs aren't supported. |
| **Windows** | not supported | Use WSL 2 with a recent kernel. |

Newer kernels add protections that `cant` uses automatically: signal and abstract-socket scoping
from Landlock ABI 6 (Linux 6.12), and pathname Unix socket rules from ABI 9. The
[security page](../security/index.md#known-limitations) lists what each one closes.

## macOS (experimental)

On macOS, `cant` enforces a cant's label with macOS's own sandbox (Seatbelt): it generates a
profile from the same rights Landlock gets on Linux, applies it to itself, and then starts the
program. No VM, no daemon. Install it with Homebrew (0.0.46 and later), npm, PyPI or the release
binary: [Cantainer on a Mac](macos.md).

What works so far:

- `cant run` of installed programs (`cat`, `grep`, `head`, `curl`, your own manifests), with
  files, `exec` targets, `fs.ensure_dirs` and `network = true` or `false` enforced, and
  `--explain` showing the profile;
- network allow lists (`network = { allow = [...] }`, `--allow-host`, `--allow-loopback`, your
  own proxy through `HTTPS_PROXY` or `ALL_PROXY`), enforced on every Mac: no namespace or
  AppArmor setup is needed;
- cans: `cant pack` of a program you built or installed yourself (a Mach-O; macOS's own
  programs can't be packed, see below), `cant push` and `cant pull` with signatures checked
  against your trust policy, approval on the terminal, `cant run REF`, `canx`, `cant inspect`,
  `cant scan`, `cant rm` and `cant gc`. A can holds a build for each system: darwin builds are
  made by `cant build --platform darwin/arm64` on Linux. Every public can in
  `ghcr.io/cantainer` has one, signed and with its scan reports; a can built for Linux only says
  "has no build for darwin/arm64" on a Mac;
- `cant check`.

Not yet on macOS, each refused with a clear message: cants that may write the project directory
(git, cargo, agent-sh), `cant lint` and `cant build` (which builds darwin cans on Linux).

Differences from Linux:

- **A cant run by a cant keeps the enclosing cant's sandbox.** macOS doesn't let a sandboxed
  program narrow its sandbox further, so the inner cant gets what the outer one may do, never
  more, and `cant` says so when it starts.
- **`cant` refuses to run inside a sandbox it didn't make** (another tool's), rather than run a
  cant without one.
- **An allow list's proxy listens on this machine's loopback** while the cant runs, on a port
  of its own. Other cants can't reach it, but any program you run outside a cant could use it,
  and only to reach the hosts on the list. (On Linux the proxy is inside the cant's own
  network.)
- **Without `--allow-loopback`, a direct connection to a loopback host you added fails
  silently** (the program sees "connection refused"); through the proxy, the refusal says how
  to allow it.
- **An allowlisted cant may still look up users and groups** (`id`, `getpwuid`, which git and
  ssh call) through macOS's directory service, which can also resolve names. Its own name
  lookups fail, and its connections go only to the proxy.
- **A cant may list the names in its working directory** (not read the files in it or anything
  below): macOS's `getcwd` opens the directory, and programs such as Node call it at start. On
  Linux that needs a grant. From a protected directory (`~/.ssh`) it can't, and `getcwd` fails
  there.
- **`/bin/sh` is a stub** that runs the shell the system chose (`/private/var/select/sh`, bash
  by default): a cant that may run `sh` may run that shell too.
- **macOS's own programs can't go into a can.** macOS starts its programs (`/usr/bin`, `/bin`,
  `/System`) only from where they're installed, so `cant pack` refuses them; pack a program you
  built or installed (Homebrew's, your own).
- **On a case-insensitive volume** (macOS's default), a can with two paths that differ only in
  case or Unicode normalization can't be installed, and `cant` says so.
- Also protected on macOS: `~/Library/Keychains`, `~/Library/Cookies`, Mail, Messages, Safari,
  browsers' profiles and the privacy database (secret), and `~/Library/LaunchAgents` (read-only).

## Check a machine

`cant check` reports what this kernel supports and exits with status 1 if cants can't run:

```console
$ cant check
kernel:   7.2.12-orbstack-00394-gbecdd6130068
landlock: ABI 9 (filesystem and TCP rules)
seccomp:  supported on aarch64
netns:    user + network namespaces work (host allowlists are enforced)
pkgtrees: node_modules and .venv are mounted read-only for cants that write the project
ok: cants can run here
```

| Line | What it means |
|---|---|
| `landlock` | The Landlock ABI version. `filesystem and TCP rules` is ABI 4 or later; `filesystem rules; no TCP rules` is ABI 3; `not available` means the kernel was built without Landlock or it isn't in the `lsm=` boot parameter. |
| `seccomp` | Whether `cant` has seccomp filters for this architecture. |
| `netns` | Whether cants with a host allow list can be limited to those hosts here. If not, the line says why and how to fix it. |
| `pkgtrees` | Whether `node_modules` and `.venv` can be made read-only for cants that may write the project (hard-linked package stores; see [security](../security/index.md#known-limitations)). |

If something is missing, [Troubleshooting](troubleshooting.md) explains each message.
