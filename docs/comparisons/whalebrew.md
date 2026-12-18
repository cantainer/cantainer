---
title: "Cantainer vs Whalebrew: Docker images as commands"
description: >-
  Whalebrew installs Docker images as commands. Cantainer runs packaged executables natively,
  confined by Landlock and seccomp, without Docker.
last_reviewed: 2026-12-11
---

# Cantainer vs Whalebrew

**Summary.** [Whalebrew](https://github.com/whalebrew/whalebrew) "creates aliases for Docker
images": `whalebrew install whalebrew/wget` puts a `wget` command in `/usr/local/bin` that runs
the image with `docker run`, mounting the current directory at `/workdir`. Like a can, a
Whalebrew package declares what it needs (volumes, ports, networks, environment) in its image's
labels. Unlike a can, it needs Docker, and each command starts a container.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · Whalebrew 0.5.0 (2024-08-02, latest release) read,
not run ([methodology](methodology.md)).*

## At a glance

| | Whalebrew | Cantainer |
|---|---|---|
| A command is | a file in `/usr/local/bin` describing a `docker run` | a cant: a manifest, run by `cant` |
| Runs in | a Docker container | the host, under Landlock and seccomp |
| Needs | Docker (Docker Desktop on macOS) | Linux ≥ 6.2, or macOS 14+ on Apple silicon (experimental) |
| Files | the current directory, mounted read-write at `/workdir`, plus label volumes | files named on the command line, plus the manifest's paths |
| Declared in | image labels: `io.whalebrew.config.volumes`, `…ports`, `…networks`, `…environment`, `…working_dir` | the can's manifest |
| Packages from | Docker Hub (or a configured registry) | any OCI registry |
| Signatures | Docker's; Whalebrew documents none of its own | Sigstore bundles, verified on every pull |
| Startup | a container per command; the README says it "isn't for everything (e.g. where commands must start instantly)" | about a millisecond |

## Side by side

From Whalebrew's README (not run here):

```console
$ whalebrew install whalebrew/wget
$ wget https://example.com      # runs: docker run -it -v "$(pwd)":/workdir -w /workdir whalebrew/wget …
```

Cantainer, tested (a manifest for `curl` that may reach only `example.com`; see
[Sandlock](sandlock.md#side-by-side) for the file):

```console
$ cant run ./fetch.toml -sS https://example.com
```

## Differences and trade-offs

- **Working directory.** Whalebrew mounts the whole current directory read-write by default;
  a cant gets the files named on its command line, or what its manifest says.
- **Startup and dependencies.** Whalebrew needs Docker and starts a container per call;
  Cantainer runs the program directly.
- **Maintenance.** Whalebrew's latest release is 0.5.0, from August 2024.

## When to choose which

- **Whalebrew:** tools already published as images, on machines that run Docker, including
  macOS.
- **Cantainer:** native speed, no Docker, per-file grants, signed distribution.

## References

- [Whalebrew README](https://github.com/whalebrew/whalebrew),
  [releases](https://github.com/whalebrew/whalebrew/releases)
- Cantainer: [using cans](../guides/using-cans.md), [canx](../canx.md)
