---
title: Run Linux executables with least privilege
description: >-
  Cantainer runs each Linux executable with only the files, network and programs it declares, enforced by the kernel. No daemon, no root.
---

# Cantainer

**By default, you can't.**

Cantainer is an open-source Linux runtime that runs each executable with least privilege. A
program runs as a *cant*: it can touch only what its manifest declares and the files you name on
its command line, and the kernel enforces this with Landlock and seccomp. Cants run like ordinary
commands, with about a millisecond of extra startup on Linux (a few on a Mac), and need no root
and no daemon.

```console
$ cant run cat ~/.ssh/id_rsa
cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...

$ cant run cat notes.txt
meeting notes

$ cant run curl https://example.com
curl: (6) Could not resolve host: example.com
```

There is no cantainerd. No daemon. You cant.

## Why

Every program you run can normally read your SSH keys, reach the network and start any other
program. That matters more now that AI agents run tools for us, and MCP servers arrive as
`npx -y some-server`: whatever the registry resolves, with all your rights. Containers isolate
whole environments; Cantainer isolates **one executable**, on the host you already have:

- **The command line is the permission.** `cant run vim notes.txt` grants vim `notes.txt`, and
  nothing else.
- **Secrets stay out of reach.** `~/.ssh`, `~/.aws` and other credentials can't be granted by a
  manifest, only by an explicit `--grant`.
- **Rights only shrink.** A cant that runs another cant can pass on only what it holds.
- **Unmodified binaries.** Nothing to rebuild.

A **can** packs a program with its libraries, its manifest and an SBOM into one signed, pinned
OCI artifact, so a tool or an MCP server arrives with its permissions attached.

## Start here

<div class="grid cards" markdown>

- **[Install](getting-started/install.md)**: APT, DNF, Homebrew, Nix, cargo, npm, PyPI or a static
  binary.
- **[Your first cant](getting-started/first-cant.md)**: a ten-minute tutorial, from the first
  denial to your own manifest.
- **[MCP servers in a can](mcp/index.md)**: run MCP servers with only the files and hosts they
  declare.
- **[Can Hub](https://cantainer.github.io/cans/)**: the catalog of public cans, searchable by what each may access.
- **[AI agents](agents/index.md)**: let an agent run `git` and `cargo` without reaching `~/.ssh`
  or the network.

</div>

## Status

Cantainer is **experimental** and has not had a security audit. It runs on Linux 6.2 or later,
x86_64 and aarch64, and experimentally on macOS 14 or later on Apple silicon
([Cantainer on a Mac](getting-started/macos.md)). The official cans at `ghcr.io/cantainer` are public and signed, listed on
[Can Hub](https://cantainer.github.io/cans/); their recipes are in [cantainer/cans](https://github.com/cantainer/cans), and `cant build` makes the
identical can from one. Read the [security page](security/index.md) before relying on it.

Cantainer is dual-licensed under MIT and Apache-2.0, on
[GitHub](https://github.com/cantainer/cantainer).
