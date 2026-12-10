---
description: >-
  How Cantainer compares with Docker and Podman, bubblewrap, Firejail, Anthropic's sandbox
  runtime, Flatpak, Nix and Guix, npx and uvx, WASI, and MCP-specific runners, including when
  each is the better choice.
---

# How Cantainer compares

These tools solve different problems, and several are excellent at theirs. This page says where
each fits, including where it fits better than Cantainer. Descriptions of other projects come from
their own documentation, linked below; no benchmarks are claimed.

## At a glance

| | Unit | Isolation | Needs | Programs | Distribution |
|---|---|---|---|---|---|
| **Cantainer** | one executable | Landlock + seccomp, per-file grants from the command line | Linux ≥ 6.2, no root, no daemon | unmodified native binaries | cans in OCI registries, one blob per file, permissions attached (experimental) |
| **Docker, Podman** | a whole environment (image) | namespaces, cgroups, seccomp | a daemon (Docker) or a rootless runtime, images | anything in the image | images in OCI registries, tar layers |
| **bubblewrap** | whatever you configure | namespaces, bind mounts, seccomp | unprivileged user namespaces (or setuid) | unmodified native binaries | none |
| **Firejail** | an application, by profile | namespaces, seccomp, filesystem overlays | a setuid-root program | unmodified native binaries | none (profiles ship with it) |
| **Anthropic sandbox-runtime** | a command or process | bubblewrap (Linux), `sandbox-exec` (macOS), a filtering proxy | Node.js | unmodified native binaries | none |
| **Flatpak** | a desktop application | bubblewrap namespaces, portals | runtimes, app packaging | apps built for Flatpak | OSTree repositories (Flathub) |
| **Nix, Guix** | a package and its closure | none at runtime (build sandbox only) | the store | packages built with Nix or Guix | binary caches |
| **npx, uvx** | a package | none | Node.js or Python | packages from npm or PyPI | npm, PyPI |
| **WASI** | a WebAssembly module | capability-based by construction | a Wasm runtime | programs recompiled to Wasm | varies (OCI artifacts possible) |

## Docker and Podman

[Docker](https://docs.docker.com/engine/security/) and [Podman](https://podman.io/) isolate far
more than a cant: their own process tree, network stack, filesystem and resource limits. They are
the right tool for services, reproducible environments and anything that needs its own
userland. A tool running in a container still gets everything inside the container, though, and
reaching your files means mounting them in. Cantainer doesn't build or ship images; it confines
one command on the host you already have, with access to exactly the host files it's granted, and
starts in about a millisecond.

**Choose a container** for services, full environments, resource limits, or isolation from the
host's userland. **Choose a cant** to confine a command-line tool that works on your files.

## bubblewrap

[bubblewrap](https://github.com/containers/bubblewrap) is a flexible, mature low-level sandbox
used by Flatpak and others. It builds a new mount namespace from bind mounts, so it can hide
paths entirely, which Landlock can't (a cant can still `stat` paths it can't open). Cantainer is
narrower and higher-level: a declarative manifest, the powerbox, protected paths and
attenuation, with no user namespace needed except for host allow lists.

**Choose bubblewrap** to build your own sandbox with full control over the filesystem view.
**Choose Cantainer** for per-program manifests and file grants from the command line.

## Firejail

[Firejail](https://firejail.wordpress.com/) sandboxes applications with namespaces, seccomp and
filesystem restrictions, and ships profiles for a large number of desktop and command-line
programs. It is a setuid-root program. Cantainer needs no privileges and grants files per run
from the command line rather than per profile directory.

**Choose Firejail** for desktop applications that already have a profile. **Choose Cantainer**
when you can't or won't install a setuid binary, or want grants that follow the files you name.

## Anthropic sandbox-runtime

[sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime) (`srt`), a research
preview, restricts the filesystem and network of an arbitrary process, using bubblewrap on Linux
and `sandbox-exec` on macOS, with a proxy that filters network hosts. It works on macOS as well as
Linux and is configured per user in a settings file. It doesn't package or distribute software.

Cantainer is Linux only, and adds per-program manifests, file grants from the command line,
protected paths, and cans: signed, pinned artifacts whose permissions travel with them.

**Choose sandbox-runtime** on macOS, or to sandbox an agent's whole command environment with one
configuration. **Choose Cantainer** for per-tool rights and for distributing tools with their
permissions.

## Flatpak

Flatpak targets desktop applications, with portals for user-mediated access to files and
devices. Cantainer has no portals; the command line plays that role, which suits command-line
tools.

## Nix and Guix

[Nix](https://nixos.org/) and [Guix](https://guix.gnu.org/) are mature at reproducible builds,
distribution and dependency closures. Cans also ship a program with its closure, reproducibly,
but per executable, with its permissions attached, as plain OCI artifacts. Unlike Nix and Guix,
cans don't rebuild or relocate anything, and they aren't a package manager. Neither Nix nor Guix
sandboxes programs at runtime; they can be combined with a sandbox, and a Nix-built program can
run as a cant.

## npx and uvx

[`npx`](https://docs.npmjs.com/cli/commands/npx) and [`uvx`](https://docs.astral.sh/uv/guides/tools/)
run a package from npm or PyPI without installing it: whatever the registry resolves at that
moment, with all your rights. They're excellent for trying tools quickly. `canx` covers the same
"run it by name" need for published cans, with a signature check, a pinned digest and enforced
permissions; see [canx, npm and PyPI](../canx.md). It only runs cans, not npm or PyPI packages.

## MCP-specific runners

[Docker's MCP Catalog and Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/) and its
[MCP gateway](https://github.com/docker/mcp-gateway) run MCP servers in containers managed by
Docker. They bring the container's isolation and a catalog of servers, and they need Docker.
Cantainer runs MCP servers as cans: no daemon, near-native startup, host-level file grants and
per-server host allow lists. See [MCP servers in a can](../mcp/index.md).

## WASI

WASI offers stronger, cleaner capability semantics, but programs must be compiled for it.
Cantainer runs the binaries you already have, so it inherits Linux's larger attack surface.
