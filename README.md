# Cantainer

[![Listed on Best MCP](https://bestmcp.it/badge/listed.svg)](https://bestmcp.it/security/cantainer/)
[![CI](https://github.com/cantainer/cantainer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cantainer/cantainer/actions/workflows/ci.yml)
[![codecov](https://codecov.io/github/cantainer/cantainer/graph/badge.svg?token=5LIS944P4C)](https://codecov.io/github/cantainer/cantainer)
[![openSUSE Build Service](https://build.opensuse.org/projects/home:arieradle:cantainer/packages/cantainer/badge.svg)](https://build.opensuse.org/package/show/home:arieradle:cantainer/cantainer)
[![crates.io](https://img.shields.io/crates/v/cantainer.svg)](https://crates.io/crates/cantainer)
[![Downloads](https://img.shields.io/crates/d/cantainer.svg)](https://crates.io/crates/cantainer)
[![License: MIT OR Apache-2.0](https://img.shields.io/crates/l/cantainer.svg)](#license)
[![Linux ≥ 6.2](https://img.shields.io/badge/linux-%E2%89%A5%206.2-blue)](#install)
[![macOS 14+ on Apple silicon (experimental)](https://img.shields.io/badge/macOS-14%2B%20Apple%20silicon-blue)](https://cantainer.github.io/cantainer/latest/getting-started/macos/)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org)
[![Docs](https://img.shields.io/badge/docs-cantainer.github.io-a3e635)](https://cantainer.github.io/cantainer/)
[![Status: experimental](https://img.shields.io/badge/status-experimental-red)](SECURITY.md)
[![OMG Security: cantainer on crates.io](https://security.getomg.dev/badge/crates.io/cantainer.svg)](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security)
[![OMG Security: @cantainer/canx on npm](https://security.getomg.dev/badge/npm/@cantainer/canx.svg)](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security)
[![OMG Security: canx on PyPI](https://security.getomg.dev/badge/PyPI/canx.svg)](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security)

<sub>The OMG Security badges are OMG's live view of the published packages by name. They show
"clean" for names OMG doesn't know too, so they're no evidence on their own. The record is our own
scans of every channel, each change and weekly: [how and what](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security),
[the runs](https://github.com/cantainer/cantainer/actions/workflows/omg.yml).</sub>

![Cantainer. By default, you can't. Run native executables in lightweight, locked-down capsules with explicitly declared permissions: cant run cat notes.txt reaches notes.txt, and nothing in /etc, /home, /proc, /sys or the network.](misc/banner.png)

**By default, you can't.**

Cantainer runs every executable as a lightweight capsule called a *cant*. A cant can touch only
what its manifest declares and the files you name on its command line. The kernel enforces this:
Landlock and seccomp on Linux, and macOS's own sandbox (Seatbelt) on Macs with Apple silicon
(experimental). Cants run like ordinary commands, with about a millisecond of extra
startup on Linux (a few on a Mac), and need no root.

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

On a normal Linux or macOS system every program you run can read your SSH keys, talk to the network and
start any other program. That matters more now that AI agents run tools on our behalf. Cantainer
makes the **executable** the unit of isolation:

- **The command line is the permission.** `cant run vim notes.txt` grants vim `notes.txt`. No
  prompts, no `allow *`.
- **Unmodified native binaries.** No images to build, nothing to recompile.
- **Rights only shrink.** A cant that runs another cant can pass on only rights it holds.
- **Secrets stay out of reach.** `~/.ssh`, `~/.aws`, `~/.gnupg` and other credentials can't be
  granted by a manifest or an argument, only by an explicit `--grant`.

## Install

Linux ≥ 6.2 (≥ 6.7 for Landlock network rules), x86_64 or aarch64; or, experimentally, macOS 14
or later on Apple silicon. The package is
`cantainer`; the commands are `cant` and `canx` (for published cans).

| You use | Install with |
|---|---|
| any Linux, or a Mac with Apple silicon | `curl -fsSL https://cantainer.github.io/packages/install.sh \| sh` (0.0.47 and later; checks the signed checksums; [read it first](https://cantainer.github.io/cantainer/latest/getting-started/install/#install-script)) |
| Debian, Ubuntu | `sudo apt-get install cantainer` after [adding the APT repository](https://cantainer.github.io/cantainer/latest/getting-started/install/#debian-and-ubuntu-apt) |
| Fedora, RHEL, openSUSE | `sudo dnf install cantainer` after [adding the RPM repository](https://cantainer.github.io/cantainer/latest/getting-started/install/#fedora-rhel-opensuse-rpm) |
| openSUSE, Fedora, AlmaLinux 10, Debian 13, Ubuntu 24.04/26.04, built from source | `zypper`, `dnf` or `apt` after adding the [Open Build Service repository](https://software.opensuse.org/download.html?project=home%3Aarieradle%3Acantainer&package=cantainer) (0.0.52 and later) |
| Homebrew (Linux, WSL; macOS on Apple silicon from 0.0.46) | `brew install cantainer/tap/cantainer` |
| Nix, NixOS (built from source) | `nix run github:cantainer/cantainer -- check`, or the flake as an input ([Nix and NixOS](https://cantainer.github.io/cantainer/latest/getting-started/install/#nix-and-nixos); 0.0.65 and later) |
| cargo | `cargo binstall cantainer` or `cargo install cantainer` |
| npm (Node.js) | `npx -y -p @cantainer/canx cant install`: `cant` and `canx` in `~/.local/bin` ([npm](https://cantainer.github.io/cantainer/latest/getting-started/install/#npm)) |
| PyPI (pip, pipx, uv) | `uvx --from canx cant install`: `cant` and `canx` in `~/.local/bin` ([PyPI](https://cantainer.github.io/cantainer/latest/getting-started/install/#pypi)) |
| a container image | `COPY --from=ghcr.io/cantainer/cant /usr/bin/cant /usr/bin/cant` in your Dockerfile ([signed](https://cantainer.github.io/cantainer/latest/getting-started/install/#container-image)) |
| GitHub Actions | `uses: cantainer/setup-cant@v0` ([Setup Cantainer](https://cantainer.github.io/cantainer/latest/getting-started/install/#github-actions)) |
| anything else | a signed [static binary](https://cantainer.github.io/cantainer/latest/getting-started/install/#static-binary) |

Then `cant check` says whether this kernel can sandbox cants and enforce network allow lists.
On macOS 14 or later with Apple silicon, `cant` runs natively, experimentally (npm, PyPI, the
binary, or Homebrew from 0.0.46): cants, the public cans, Homebrew's programs, `cant lint`,
and `cant build` for macOS cans. [Cantainer on a Mac](https://cantainer.github.io/cantainer/latest/getting-started/macos/).
Details: [Install](https://cantainer.github.io/cantainer/latest/getting-started/install/).

## MCP servers in a can

<p align="center">
  <img src="misc/can.png" width="360" alt="A can labelled cantainer, grep 3.11: program + libc + ld.so, manifest + SBOM. MAY: read (args only); not net; not ~/.ssh. sha256:71e5b8...">
</p>

Most MCP servers start as `npx -y some-server`: whatever npm resolves that day, running with
all your rights. As a can, a server gets only the files, hosts and variables its label declares,
and the kernel holds it to that: GitHub's server reaches only `api.github.com` and a few related
hosts, so your token can't go anywhere else. **[Can Hub](https://cantainer.github.io/cans/)** lists the public cans, with
what each may access, its versions and signer, and the commands to approve and run it; their
recipes are in [cantainer/cans](https://github.com/cantainer/cans), the published cans are public
(`canx server-memory`), and `cant build` makes the identical can from a recipe.
[MCP servers in a can](https://cantainer.github.io/cantainer/latest/mcp/) shows how to use them with Claude Code and other
clients. Can Hub's guides: [sandbox MCP servers without Docker](https://cantainer.github.io/cans/mcp-without-docker/),
[a Docker MCP Toolkit alternative](https://cantainer.github.io/cans/docker-mcp-toolkit-alternative/),
[Claude Code MCP security](https://cantainer.github.io/cans/claude-code-mcp-security/),
[offline MCP servers](https://cantainer.github.io/cans/offline-mcp-servers/) and [MCP servers on macOS](https://cantainer.github.io/cans/macos-mcp-servers/).

## Documentation

The [documentation](https://cantainer.github.io/cantainer/latest/) covers everything else:

- [Your first cant](https://cantainer.github.io/cantainer/latest/getting-started/first-cant/), a ten-minute tutorial, and
  [your first can](https://cantainer.github.io/cantainer/latest/getting-started/first-can/)
- [How it works](https://cantainer.github.io/cantainer/latest/concepts/) and [permissions](https://cantainer.github.io/cantainer/latest/concepts/permissions/)
- [Sandboxing a command-line tool](https://cantainer.github.io/cantainer/latest/guides/write-a-manifest/),
  [using cans](https://cantainer.github.io/cantainer/latest/guides/using-cans/), [AI agents](https://cantainer.github.io/cantainer/latest/agents/)
- Reference: [the manifest](https://cantainer.github.io/cantainer/latest/reference/manifest/), [the Canfile](https://cantainer.github.io/cantainer/latest/reference/canfile/),
  [the can format](spec/can-format.md)
- [Can Hub](https://cantainer.github.io/cans/), the catalog of public cans
- [Security](https://cantainer.github.io/cantainer/latest/security/): the threat model and known limitations
- [Comparisons](https://cantainer.github.io/cantainer/latest/comparisons/) with npx and uvx, Docker and Docker MCP
  Toolkit, Podman, Sandlock, landrun, bubblewrap, Nix, Flatpak and others

Work is tracked in the [Cantainer project](https://github.com/orgs/cantainer/projects/1): every
phase and step is an issue (phases carry the `phase` label). Design decisions and plans are in
[design/](design/ARCHITECTURE.md);
[VISION](design/VISION.md) is where this is going: a Linux where every command is a cant.

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) (development setup, benchmarks, repository layout).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution you submit for inclusion is dual-licensed as above, without additional terms.
