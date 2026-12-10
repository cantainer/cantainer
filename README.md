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

- **Cantainer** is the project: the runtime, its packages and its docs.
- **`cant`** is the command-line tool you install. `cant run`, `cant list`, `cant pull` and the
  rest are its subcommands.
- **`canx`** runs a published can: `canx server-memory`. It is `cant` under another name,
  installed with it.
- **A cant** is one program running in the sandbox: an ordinary executable plus a
  **manifest**, a short TOML file that declares what the program may read, write, run and
  reach. `cant` ships manifests for common tools; you can write your own.
- **A can** is a cant packed for distribution: the program, its runtime and libraries, its
  manifest and an SBOM in one pinned OCI artifact. You `cant pull` it from a registry and
  `cant run` it like any other cant. A **Canfile** is the recipe `cant build` makes a can from.
- **The label** is what a can's manifest says it may do. `cant inspect` shows it before you
  run anything.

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

## Using it

```sh
cant run cat notes.txt                  # a built-in cant: reads only notes.txt
cant run --explain git status           # what it may touch, and why, without running it
cant run --grant ~/.aws/config:r tool   # the only way to reach a protected path
cant list                               # cants you can run by name
cant show cat > ~/.config/cantainer/cants/cat.toml   # copy one to customize
```

`cant` comes with manifests for `cat`, `grep`, `rg`, `find`, `jq`, `sed`, `vim`, `git`, `cargo`,
`curl` and others, and for `agent-sh`, a shell for AI agents that works in the current
directory, has no network, and runs those tools as cants ([docs/agents/index.md](docs/agents/index.md)). A
manifest is a short TOML file ([docs/reference/manifest.md](docs/reference/manifest.md)):

```toml
manifest_version = 1
name = "cat"
version = "0.1.0"
description = "Concatenate files to standard output"

[entrypoint]
path = "cat"

[args]
operands = "r"        # non-option arguments are files to read

[env]
pass = ["LANG", "LC_*"]
```

## MCP servers in a can

<p align="center">
  <img src="misc/can.png" width="360" alt="A can labelled cantainer, grep 3.11: program + libc + ld.so, manifest + SBOM. MAY: read (args only); not net; not ~/.ssh. sha256:71e5b8...">
</p>

Most MCP servers start as `npx -y some-server`: whatever npm resolves that day, running with
all your rights. A **can** packs a program, its runtime and libraries, an SBOM and its
permissions into one pinned, reproducible OCI artifact, and the kernel enforces those
permissions:

| | `npx -y @modelcontextprotocol/server-memory` | `cant run ghcr.io/cantainer/server-memory:2.2.1` |
|---|---|---|
| **What runs** | whatever npm resolves at that moment | Node, 7 npm packages and Debian's `libc`, each pinned by hash; the same bytes wherever it's built |
| **Your files** | everything you can read | one directory, `~/.local/share/mcp-memory` |
| **Network** | unrestricted | none |
| **Who enforces it** | nobody | the kernel, with no daemon and no root |

```console
$ cant approve server-memory:2.2.1      # pulls it, checks its signature, approves its label
$ claude mcp add memory -- canx server-memory:2.2.1
$ claude mcp add memory -- cant run ghcr.io/cantainer/server-memory:2.2.1   # the same, longer
```

### MCP servers with the network

Most useful servers talk to one API, and the key you give them is only as safe as the hosts
they can reach. So a can's label names them, and the server reaches those and nothing else,
whatever its dependencies try. GitHub's server, as a can:

```toml
[capabilities]          # its label: no files, and only these hosts
network = { allow = ["api.github.com", "uploads.github.com", "raw.githubusercontent.com", "*.ghe.com"], allow_env = ["GITHUB_HOST"] }
```

```console
$ claude mcp add github -e GITHUB_PERSONAL_ACCESS_TOKEN=… -- cant run ghcr.io/cantainer/github-mcp-server:2.3.0
$ GITHUB_HOST=https://ghe.corp.example cant run --explain ghcr.io/cantainer/github-mcp-server:2.3.0
network:      only api.github.com:443, uploads.github.com:443, raw.githubusercontent.com:443, *.ghe.com:443, ghe.corp.example:443 (GITHUB_HOST)
host limits:  enforced here (a private network whose only way out is a filtering proxy)
```

The server runs in its own network namespace whose only way out is a proxy that checks each
host by name before any DNS lookup. Anything else is refused, and the refusal says how to allow
it:

```console
cant: mcp-grafana may not reach stats.grafana.org:443 (not in its allow list; to allow it: cant run --allow-host stats.grafana.org ...)
```

Hosts only you know join for one run: `cant run --allow-host grafana.corp.example`, a variable
the label names (`GRAFANA_URL`, `GITHUB_HOST`), or the URL you give `mcp-remote`. They may be on
your private network; a service on your own machine also needs `--allow-loopback`. On Ubuntu
24.04 and later this needs the `.deb` (it loads an AppArmor profile); where it isn't available,
`cant` limits the server to the listed ports instead and says so
([docs/guides/using-cans.md](docs/guides/using-cans.md#the-network)).

### Getting them

Sixteen servers are built and tested this way, on amd64 and arm64, from recipes in
[cantainer/cans](https://github.com/cantainer/cans): the official memory, filesystem,
sequential-thinking, fetch and time servers, GitHub, Grafana, Terraform, Kubernetes, Context7,
Brave Search, Exa, Firecrawl, Notion, Supabase and `mcp-remote`.

> **How it goes:** the first `canx REF` (or `cant run REF`) pulls the can, checks its
> signature against your [trust policy](docs/guides/using-cans.md#trust-policy), shows what it asks
> for and asks you once, on the terminal ([approval](docs/guides/using-cans.md#approval)). The official cans at `ghcr.io/cantainer` stay private until their sources are
> published with them. Build the same can, with the identical digest, from its recipe:
> `cant build recipes/server-memory/Canfile` in a clone of
> [cantainer/cans](https://github.com/cantainer/cans).

Make your own with `cant pack` (any program on this machine) or `cant build` (a Canfile: Node
and Python MCP servers, release binaries): [docs/guides/using-cans.md](docs/guides/using-cans.md),
[docs/reference/canfile.md](docs/reference/canfile.md).

## How it works

`cant` reads the manifest and builds a policy: the executable, its loader and libraries (found
without running anything), the manifest's paths and the files named on the command line. It
applies a Landlock ruleset that denies everything else and seccomp filters that refuse sockets,
namespace creation, `ptrace`, `io_uring` and other rarely needed interfaces, then `exec`s the
program. No process stays behind, so exit codes, signals and the terminal behave as without
`cant`.

Two cases keep a small supervisor: cants that may write your project (`git`, `cargo`,
`agent-sh`), so `cant` can report changes to hooks and config afterwards (`cant diff`,
`cant revert`), and cants with a host allow list, which run behind a proxy that lets through
only those hosts. Details and rejected alternatives: [design/ARCHITECTURE.md](design/ARCHITECTURE.md).

## Documentation

| | |
|---|---|
| [INSTALL](docs/getting-started/install.md) | every install channel; network allow lists on Ubuntu and in Docker |
| [MANIFEST](docs/reference/manifest.md) | the manifest format |
| [AGENTS](docs/agents/index.md) | running AI agents' tools in cants; `agent-sh` |
| [USING-CANS](docs/guides/using-cans.md) | packing, pushing, pulling and running cans; the network |
| [CANFILE](docs/reference/canfile.md) | recipes for `cant build` |
| [COMPARISON](docs/comparisons/index.md) | Docker, Flatpak, bubblewrap, Nix, pkgx, WASI |
| [SECURITY](SECURITY.md) | threat model and known limitations |
| [ARCHITECTURE](design/ARCHITECTURE.md), [CANS](design/CANS.md), [spec](spec/can-format.md) | design decisions; the can format |
| [VISION](design/VISION.md) | where this is going: a Linux where every command is a cant |

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) (development setup, benchmarks, repository layout).
Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution you submit for inclusion is dual-licensed as above, without additional terms.
