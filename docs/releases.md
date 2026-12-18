---
description: >-
  Cantainer releases, the changelog, compatibility notes, and the roadmap, kept apart from
  what ships today.
---

# Releases and roadmap

## Releases

Every release is on [GitHub](https://github.com/cantainer/cantainer/releases), with static
binaries, `.deb` and `.rpm` packages and a signed `SHA256SUMS`, and in every
[install channel](getting-started/install.md). What changed in each version, including anything
that needs action (a can to pull again, a lock to remake), is in the
[changelog](https://github.com/cantainer/cantainer/blob/main/CHANGELOG.md).

Versions are `0.0.x`: the project is experimental, and formats and options may still change
between releases. When they do, the changelog says so, and `cant` refuses what it can't read
rather than misreading it.

## Roadmap

What's planned, in rough order. None of it is available yet.

- **Public official cans**, with the sources of their GPL and LGPL programs published alongside.
- **AI models as cans**: an inference engine and model weights as one can, run with no network
  and only the files named (`canx qwen3-0.6b "…"`).
- **Resource limits** for every cant: memory, CPU, processes, time.
- **Can reports**: known vulnerabilities and licenses of what's inside a can.
- **Package-manager install scripts as cants** (npm, pip): the code a package runs at install,
  confined.
- **A stable Canfile format** (`canfile_version = 1`).
- **macOS**: shipped experimentally in 0.0.45 ([Cantainer on a Mac](getting-started/macos.md));
  next there: cants that write the project directory, and `cant lint`.

## The long-term vision

A minimal Linux with no shared userland: no `/usr/bin`, every command, even `ls` and `sh`, a
cant with its own identity and rights. That is a direction, not something Cantainer does today.
The runtime ships first, as a tool on the Linux you already have.
