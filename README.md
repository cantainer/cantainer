# Cantainer

![Cantainer. By default, you can't. Run native executables in lightweight, locked-down capsules with explicitly declared permissions: cant run cat notes.txt reaches notes.txt, and nothing in /etc, /home, /proc, /sys or the network.](misc/banner.png)

[![CI](https://github.com/cantainer/cantainer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cantainer/cantainer/actions/workflows/ci.yml)
[![codecov](https://codecov.io/github/cantainer/cantainer/graph/badge.svg?token=5LIS944P4C)](https://codecov.io/github/cantainer/cantainer)
[![crates.io](https://img.shields.io/crates/v/cantainer.svg)](https://crates.io/crates/cantainer)
[![Downloads](https://img.shields.io/crates/d/cantainer.svg)](https://crates.io/crates/cantainer)
[![License: MIT OR Apache-2.0](https://img.shields.io/crates/l/cantainer.svg)](#license)
[![Linux ≥ 6.2](https://img.shields.io/badge/linux-%E2%89%A5%206.2-blue)](#install)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org)
[![Status: experimental](https://img.shields.io/badge/status-experimental-red)](SECURITY.md)

**By default, you can't.**

Cantainer runs every executable as a lightweight capsule called a *cant*. A cant can touch only
what its manifest declares and the files you name on its command line. The kernel enforces this
with Landlock and seccomp. Cants run like ordinary commands, with about a millisecond of extra
startup, and need no root.

There is no cantainerd. No daemon. You cant.

```console
$ cant run cat ~/.ssh/id_rsa
cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...

$ cant run cat notes.txt
meeting notes

$ cant run curl https://example.com
curl: (6) Could not resolve host: example.com

$ cant run vim notes.txt       # vim works normally, but can write only notes.txt
```

> **Status: experimental.** Cantainer is a young, unaudited security tool. Read
> [SECURITY.md](SECURITY.md) for the threat model and known limitations before relying on it.

## The words

- **`cant`** is the command-line tool. **A cant** is one program running in the sandbox: an
  ordinary executable plus a **manifest**, a short TOML file that declares what it may read,
  write, run and reach.
- **A can** is a cant packed for distribution: the program, its libraries, its manifest and an
  SBOM in one signed, pinned OCI artifact. **`canx`** runs published cans: `canx server-memory`.

## Why

On a normal Linux system every program you run can read your SSH keys, talk to the network and
start any other program. That matters more now that AI agents run tools on our behalf. Cantainer
makes the **executable** the unit of isolation:

- **The command line is the permission.** `cant run vim notes.txt` grants vim `notes.txt`. No
  prompts, no `allow *`.
- **Unmodified native binaries.** No images to build, nothing to recompile.
- **Rights only shrink.** A cant that runs another cant can pass on only rights it holds.
- **Secrets stay out of reach.** `~/.ssh`, `~/.aws`, `~/.gnupg` and other credentials can't be
  granted by a manifest or an argument, only by an explicit `--grant`.

## Install

Linux ≥ 6.2 (≥ 6.7 for Landlock network rules), x86_64 or aarch64. The package is
`cantainer`; the commands are `cant` and `canx` (for published cans).

| You use | Install with |
|---|---|
| Debian, Ubuntu | `sudo apt-get install cantainer` after [adding the APT repository](docs/getting-started/install.md#debian-and-ubuntu-apt) |
| Fedora, RHEL, openSUSE | `sudo dnf install cantainer` after [adding the RPM repository](docs/getting-started/install.md#fedora-rhel-opensuse-rpm) |
| Homebrew (Linux, WSL) | `brew install cantainer/tap/cantainer` |
| cargo | `cargo binstall cantainer` or `cargo install cantainer` |
| npm (Node.js) | `npx -y -p @cantainer/canx cant install`: `cant` and `canx` in `~/.local/bin` ([npm](docs/getting-started/install.md#npm)) |
| PyPI (pip, pipx, uv) | `uvx --from canx cant install`: `cant` and `canx` in `~/.local/bin` ([PyPI](docs/getting-started/install.md#pypi)) |
| a container image | `COPY --from=ghcr.io/cantainer/cant /usr/bin/cant /usr/bin/cant` in your Dockerfile ([signed](docs/getting-started/install.md#container-image)) |
| anything else | a signed [static binary](docs/getting-started/install.md#static-binary) |

Then `cant check` says whether this kernel can sandbox cants and enforce network allow lists.
On macOS, use a Linux VM. Details: [docs/getting-started/install.md](docs/getting-started/install.md).

## MCP servers in a can

<p align="center">
  <img src="misc/can.png" width="360" alt="A can labelled cantainer, grep 3.11: program + libc + ld.so, manifest + SBOM. MAY: read (args only); not net; not ~/.ssh. sha256:71e5b8...">
</p>

Most MCP servers start as `npx -y some-server`: whatever npm resolves that day, running with
all your rights. As a can, a server gets only the files, hosts and variables its label declares,
and the kernel holds it to that: GitHub's server reaches only `api.github.com` and a few related
hosts, so your token can't go anywhere else. Recipes for sixteen servers are in
[cantainer/cans](https://github.com/cantainer/cans); the published cans are private for now, and
`cant build` makes the identical can from a recipe.
[MCP servers in a can](docs/mcp/index.md) shows how to use them with Claude Code and other
clients.

## Documentation

The [documentation](docs/index.md) covers everything else:

- [Your first cant](docs/getting-started/first-cant.md), a ten-minute tutorial, and
  [your first can](docs/getting-started/first-can.md)
- [How it works](docs/concepts/index.md) and [permissions](docs/concepts/permissions.md)
- [Sandboxing a command-line tool](docs/guides/write-a-manifest.md),
  [using cans](docs/guides/using-cans.md), [AI agents](docs/agents/index.md)
- Reference: [the manifest](docs/reference/manifest.md), [the Canfile](docs/reference/canfile.md),
  [the can format](spec/can-format.md)
- [Security](docs/security/index.md): the threat model and known limitations
- [Comparisons](docs/comparisons/index.md) with Docker, bubblewrap, Firejail, Nix and others

Design decisions and plans are in [design/](design/ARCHITECTURE.md);
[VISION](design/VISION.md) is where this is going: a Linux where every command is a cant.

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) (development setup, benchmarks, repository layout).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution you submit for inclusion is dual-licensed as above, without additional terms.
