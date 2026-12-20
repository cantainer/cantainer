---
title: Cantainer compared with Docker, npx, bubblewrap, Nix and other tools
description: >-
  Cantainer compared with npx, uvx, Docker, Docker MCP Toolkit, Podman, Sandlock, landrun,
  bubblewrap, Nix, Flatpak, Snap, Whalebrew and MCP runners.
last_reviewed: 2026-12-11
---

# Comparisons

Cantainer packages a Linux executable with its libraries and a manifest of the files, network
and programs it may use. It distributes the result as a signed artifact (a *can*) through OCI
registries and runs it with exactly those permissions, enforced by Landlock and seccomp, without
a daemon or root. Most tools on these pages do one or two of those things, often better: they
**package**, **distribute** or **isolate**. Cantainer's difference is that it does all three
for one executable at a time, and the permissions travel with the program.

These pages say where each tool fits, including where it fits better than Cantainer. Every claim
about another project comes from its own documentation, cited on each page; the side-by-side
examples were run as shown ([methodology](methodology.md)).

!!! info "Cantainer's status"
    Cantainer is **experimental** and hasn't had a security audit. Everything on these pages
    marked as Cantainer's is in **0.0.28** unless it says *planned*. The official cans at
    `ghcr.io/cantainer` are public; their recipes are in
    [cantainer/cans](https://github.com/cantainer/cans), and `cant build` makes the same can
    from one.

## Pages

| Compared with | The question it answers |
|---|---|
| [npx and uvx](npx-uvx.md) | Running MCP servers and CLI tools from npm and PyPI without giving them your whole account |
| [Docker and Docker MCP Toolkit](docker.md) | Containers, and Docker's way of running MCP servers |
| [Podman](podman.md) | Rootless, daemonless containers (and Apptainer) |
| [Sandlock](sandlock.md) | Another Landlock + seccomp process sandbox, with resource limits and an MCP SDK |
| [landrun](landrun.md) | A Landlock-only command-line sandbox |
| [bubblewrap, Firejail and nsjail](bubblewrap.md) | Namespace sandboxes |
| [Nix and Guix](nix-guix.md) | Reproducible packages and closures |
| [AppImage, Flatpak and Snap](app-formats.md) | Application packaging formats |
| [Whalebrew](whalebrew.md) | Docker images as commands |
| [AI agent sandboxes](agent-sandboxes.md) | Anthropic's sandbox-runtime, Claude Code and Codex sandboxing |
| [MCP runners](mcp-runners.md) | ToolHive, Wassette, Docker's MCP Gateway |
| [WebAssembly (WASI)](wasm.md) | Capability-based runtimes for recompiled programs |

Also reviewed, more briefly: [nsjail](bubblewrap.md#nsjail), [Apptainer](podman.md#apptainer),
the [Node.js permission model](npx-uvx.md#what-a-package-can-read), and
[Deno](https://docs.deno.com/runtime/fundamentals/security/), whose runtime denies file, network
and environment access unless a flag grants it (`deno run --allow-net=example.com main.ts`), for
JavaScript and TypeScript programs. [pkgx](https://docs.pkgx.sh/) runs packages without
installing them, like npx for any language; its documentation describes no sandbox.

## Feature matrix: isolation

What confines a running program. "Measured here" is the mean time of `cat notes.txt` under the
tool, on one machine, measured for these pages; plain `cat` took 0.67 ms
([how](methodology.md#startup)). Blank means the tool doesn't do this.

| | Unit | Filesystem | Network | System calls | Needs | Measured here |
|---|---|---|---|---|---|---|
| **Cantainer** | one executable | Landlock, per file and directory; files named on the command line are granted | off, on, or a host allow list[^allow] | seccomp deny list | Linux ≥ 6.2, macOS 14+ on Apple silicon (experimental); no root, no daemon | 1.5 ms |
| **[npx, uvx](npx-uvx.md)** | a package | | | | Node.js or uv | |
| **[Docker](docker.md)** | a container | its image; host paths you mount | own network namespace, or none | seccomp profile (blocks ~44 of 300+) | a daemon (root or rootless) | 150 ms[^sudo] |
| **[Docker MCP Toolkit](docker.md#docker-mcp-toolkit-and-gateway)** | an MCP server's container | no host files unless selected | `--block-network`, off by default | container defaults | Docker Desktop (the Gateway also runs on Engine) | |
| **[Podman](podman.md)** | a container | its image; host paths you mount | own network namespace, or none | seccomp profile | rootless, no daemon | 74 ms |
| **[Sandlock](sandlock.md)** | a process | Landlock paths, copy-on-write workdir | `host:port`, UDP, HTTP rules | seccomp + user notification | Linux 6.12 (README) | 3.0 ms |
| **[landrun](landrun.md)** | a process | Landlock paths | TCP and UDP ports | | Linux ≥ 5.13 | 1.6 ms |
| **[bubblewrap](bubblewrap.md)** | what you configure | only what you bind-mount exists | loopback only, or the host's | optional, your own filter | unprivileged user namespaces | 2.0 ms |
| **[Firejail](bubblewrap.md#firejail)** | an application, by profile | namespaces, whitelists, blacklists | none, or its own | seccomp | a setuid-root program | 32 ms |
| **[sandbox-runtime](agent-sandboxes.md)** | a command | reads allowed except `denyRead`; writes allow-listed | domain allow list (proxy) | optional (Unix sockets) | bubblewrap on Linux; Node.js | 163 ms |
| **[Nix](nix-guix.md)** | a package | | | | the Nix store | |
| **[Guix](nix-guix.md)** `shell -C` | a container | current directory and a dummy home | none unless `-N` | | user namespaces | |
| **[Flatpak](app-formats.md#flatpak)** | a desktop app | none by default; `finish-args`, portals | none by default | seccomp | bubblewrap, runtimes | |
| **[Snap](app-formats.md#snap)** | an app | AppArmor, mount namespace, interfaces | interfaces | seccomp | snapd | |
| **[AppImage](app-formats.md#appimage)** | an app | | | | | |
| **[Whalebrew](whalebrew.md)** | a container | current directory (read-write), label volumes | Docker's | Docker's | Docker | |
| **[ToolHive](mcp-runners.md#toolhive)** | an MCP server's container | mounts from a permission profile | host and port allow list (HTTP/HTTPS proxy) | container defaults | Docker or Podman | |
| **[Wassette](mcp-runners.md#wassette)** | a Wasm component | per-component policy | per-component policy | (Wasm) | Wasmtime | |

[^allow]: Enforced by host where user namespaces work (the cant runs behind `cant`'s filtering
    proxy); elsewhere limited to the list's ports, with a warning. See
    [permissions](../concepts/permissions.md).
[^sudo]: Run through `sudo` on the test machine, which adds a little.

## Feature matrix: packaging and supply chain

| | Distribution | Dependencies | Reproducible builds | Signatures | Permissions travel with it | MCP |
|---|---|---|---|---|---|---|
| **Cantainer** | cans in any OCI registry, one blob per file; `canx NAME` | the program's closure, in the can | yes: same digest on any distribution, checked in CI | Sigstore bundles, verified against a trust policy; required | yes: the manifest, approved on first run | stdio servers as cans ([guide](../mcp/index.md)) |
| **npx, uvx** | npm, PyPI | resolved when run | | registry provenance; checked by separate commands | | the usual way servers start |
| **Docker, Podman** | OCI images (layers) | the image's userland | depends on the build | Podman: `policy.json` (GPG, Sigstore) | | through the tools below |
| **Docker MCP Toolkit** | `mcp/` images on Docker Hub | the image | | Docker-signed images, SBOMs; `--verify-signatures` | catalog configuration | yes |
| **Sandlock** | | the host's | | | local profiles | Python SDK and server |
| **landrun** | | the host's | | | | |
| **bubblewrap, Firejail** | Firejail ships profiles | the host's | | | Firejail profiles | Firejail: agent profiles |
| **sandbox-runtime** | | the host's | | | a per-user settings file | wraps a server's command |
| **Nix, Guix** | binary caches, flakes, `guix pack` | the full closure | a design goal of both | signed binary caches and substitutes | | |
| **Flatpak, Snap** | Flathub, Snap Store | runtimes or bases plus the app | | signed repositories, signed assertions | yes: `finish-args`, interfaces | |
| **AppImage** | one file | bundled | | optional GPG signature | | |
| **Whalebrew** | Docker images | the image | | Docker's | image labels | |
| **ToolHive** | a registry of servers (images) | the image | | not documented | permission profiles | yes |
| **Wassette** | OCI components | the component | | not documented | bundled policy, opt-in | yes |

## Implemented and planned in Cantainer

| Implemented (0.0.28) | Planned (not in a release) |
|---|---|
| Landlock + seccomp confinement, powerbox, protected paths, attenuation | A composefs / fs-verity store (today: a digest-verified store cants can't write) |
| Host allow lists (namespace + proxy), ports-only fallback with a warning | `cant audit`: known vulnerabilities (OSV) from a can's SBOM |
| Cans: build, pack, push, pull; reproducible builds; SBOM | Public official cans, once their GPL/LGPL sources are published alongside |
| Sigstore verification, trust policy, first-run approval, `--approve-if-within` | Shell integration, cached sandboxes, Docker/Kubernetes integration ([vision](https://github.com/cantainer/cantainer/blob/main/design/VISION.md)) |
| `canx`; installs through APT, RPM, Homebrew, cargo, npm, PyPI, a container image | |

Cantainer runs on Linux, and experimentally on macOS 14 or later on Apple silicon, natively ([Cantainer on a Mac](../getting-started/macos.md)). Windows needs WSL 2.

## Short answers

### Docker and Podman

Containers isolate a whole environment: its own userland, process tree, network and resource
limits. Cantainer confines one program on the host you already have, granting host files one by
one, and starts in about a millisecond. Use a container for services and full environments; use
a cant for a command-line tool that works on your files. [Docker](docker.md),
[Podman](podman.md).

### bubblewrap

bubblewrap builds a sandbox from the arguments you give it and can hide paths entirely;
Cantainer is higher-level and declarative, needs no user namespaces for its core, and ships the
permissions with the program. [More](bubblewrap.md).

### Firejail

Firejail confines desktop and command-line applications with a large set of profiles, as a
setuid-root program. [More](bubblewrap.md#firejail).

### Anthropic sandbox-runtime

Sandboxes a whole command environment for an agent, on Linux and macOS, with a domain allow
list. [More](agent-sandboxes.md).

### Flatpak

Packaging and sandboxing for desktop applications, with portals. [More](app-formats.md).

### Nix and Guix

Reproducible packages and closures, without runtime confinement (except `guix shell
--container`). They combine well with a cant. [More](nix-guix.md).

### npx and uvx

Run whatever the registry resolves, with all your rights. `canx` is the confined, signed,
pinned counterpart for programs published as cans. [More](npx-uvx.md).

### MCP-specific runners

Docker MCP Toolkit, ToolHive and Wassette. [More](mcp-runners.md).

### WASI

Stronger capability semantics, for programs compiled to WebAssembly. [More](wasm.md).

## Questions people ask

### How do I run MCP servers securely without Docker?

Run each server with only the files and hosts it needs. With Cantainer, build or pull the server
as a can and give the MCP client `cant run ./server.can` or `canx NAME` as the command: the
server gets its declared files and hosts, nothing else, and no daemon is involved
([MCP servers in a can](../mcp/index.md)). Without packaging, sandbox-runtime, Sandlock and
bubblewrap can wrap an `npx` command. [npx and uvx](npx-uvx.md), [MCP runners](mcp-runners.md).

### What is a lightweight Docker alternative for command-line tools?

If you need the tool's own userland, a container is the right answer. If you need to stop a
tool from reaching your files and network, a process sandbox (Cantainer, landrun, Sandlock,
bubblewrap) starts in milliseconds and works on host files directly. [Docker](docker.md).

### How do I sandbox a command-line tool on Linux without root?

Landlock-based tools (Cantainer, landrun, Sandlock) need neither root nor user namespaces for
file and port rules (Cantainer's host allow lists use them where available);
bubblewrap needs unprivileged user namespaces; Firejail is setuid root. Cantainer's built-in
cants cover common tools (`cat`, `grep`, `rg`, `jq`, `git`, `curl`, `cargo`, `vim` and more),
and [writing a manifest](../guides/write-a-manifest.md) covers the rest.

### How can I limit what an AI agent's tools can access?

Confine the tools the agent runs, not only the agent. Cantainer gives each tool its own rights
and attenuates them down the chain; agent sandboxes confine the whole shell the agent uses.
They combine. [AI agents](../agents/index.md), [agent sandboxes](agent-sandboxes.md).

### What does least-privilege execution of a single binary look like?

The program gets only what it declared and what you named when you ran it: `cant run cat
notes.txt` can read `notes.txt` and nothing else of yours. [Permissions](../concepts/permissions.md).

### How do I distribute an executable reproducibly with its permissions?

Package it as a can: the binary, its libraries, its manifest and an SBOM, built reproducibly from
a Canfile, signed in CI and pushed to an OCI registry. Users get the permissions with the
program and approve them on first run. Nix and Guix reproduce builds; Flatpak and Snap attach
permissions to desktop apps. [Your first can](../getting-started/first-can.md),
[Nix and Guix](nix-guix.md).
