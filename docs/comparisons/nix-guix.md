---
title: "Cantainer vs Nix and Guix: reproducible packages and confined executables"
description: >-
  Nix and Guix build reproducible packages; Cantainer ships one executable with its permissions
  and confines it at run time. How they combine.
last_reviewed: 2026-12-11
---

# Cantainer vs Nix and Guix

**Summary.** [Nix](https://nixos.org/) and [Guix](https://guix.gnu.org/) are functional package
managers: every package is built from a precise description, in a build sandbox, into a store
path that names its exact inputs, and is shared through signed binary caches. They are mature at
reproducibility and closures, far beyond Cantainer's scope. They don't confine programs at run
time (Guix offers containers through `guix shell --container`). Cantainer ships one executable's
closure with a manifest, and enforces the manifest when the program runs. The two combine: a
Nix-built binary runs fine as a cant.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · Nix 2.34.3 tested (2.36.0 current); Guix manual read,
not run ([methodology](methodology.md)).*

## At a glance

| | Nix | Guix | Cantainer |
|---|---|---|---|
| Unit | a package (derivation) and its closure | the same | one executable and its closure |
| Build isolation | build sandbox, on by default on Linux | isolated builds by the daemon | `cant build` from pinned inputs (Debian packages at a snapshot, npm, PyPI) |
| Reproducibility | a design goal: "Nix tries very hard to ensure that Nix expressions are deterministic" | a design goal; `guix time-machine` for past revisions | same digest on any distribution, checked in CI for the published recipes |
| Distribution | binary caches (cache.nixos.org), flakes | substitutes (bordeaux, ci.guix.gnu.org), `guix pack` (tarball, Docker image, relocatable) | cans in OCI registries |
| Signing | binary caches signed; `require-sigs` true by default | substitutes signed; unsigned ones ignored | Sigstore bundles, trust policy |
| Run-time confinement | none documented for `nix run` | `guix shell --container`: only the current directory and a dummy home, no network unless `-N` | Landlock + seccomp, per the manifest |
| Permissions | none | per invocation: `--expose`, `--share`, `--network` | the manifest, shipped with the program |
| Package set | Nixpkgs, "more than 140,000" packages | Guix's channel | what you build as cans |
| Platforms | Linux and macOS ([supported platforms](https://nix.dev/manual/nix/2.25/installation/supported-platforms)) | not reviewed | Linux ≥ 6.2; macOS 14+ on Apple silicon (experimental) |

## Side by side

Running a program, tested with Nix 2.34.3:

```console
$ nix --extra-experimental-features 'nix-command flakes' run nixpkgs#hello
Hello, world!
```

`nix run` is part of the experimental `nix-command` feature and documents no confinement: the
program runs with your rights.

**Together**, tested: the Nix-built `hello` as a cant. Cantainer reads the binary's ELF headers,
finds its libraries in `/nix/store` and grants exactly those. (The store path is the one Nix
built on the test machine; yours will differ.)

```toml
manifest_version = 1
name = "hello"
version = "2.12"
description = "GNU hello from Nix"

[entrypoint]
path = "/nix/store/cwn3i5s0ad1p1rn9ydg1wd3ql0rm2lri-hello-2.12.3/bin/hello"
```

```console
$ cant run ./hello.toml
Hello, world!
```

Guix's container, from its manual (not run here):

```console
$ guix shell --container --expose=$HOME=/exchange guile -- guile
```

## Where they overlap

Pinned inputs, closures that carry their libraries, signed distribution, and reproducible builds
are the goal of all three. Guix's `--container` and Cantainer both confine at run time.

## Differences and trade-offs

- **Scope.** Nix and Guix manage whole systems, development environments and tens of thousands
  of packages. Cantainer packages single executables and isn't a package manager: it doesn't
  rebuild or relocate anything, and a can's closure comes from Debian packages, npm or PyPI.
- **Permissions.** In Nix and Guix, no permissions travel with a package. A can carries its
  manifest, and the kernel enforces it each run.
- **Confinement style.** `guix shell -C` builds a container (namespaces, a new root); a cant
  stays on the host's file tree with Landlock grants.
- **Registries.** Cans use ordinary OCI registries; Nix and Guix use their own cache protocols
  (Guix can also produce Docker images).

## Limits on each side

- Nix: `nix run` and flakes are experimental features; no run-time confinement.
- Guix: its containers need user namespaces; not run for these pages.
- Cantainer: far smaller package set (the published recipes are MCP servers); Linux and
  macOS on Apple silicon; experimental.

## When to choose which

- **Nix or Guix:** reproducible environments, whole systems, development shells, a large package
  set, macOS (Nix).
- **Cantainer:** confining a program at run time, shipping it with its permissions, MCP servers.
- **Together:** build with Nix or Guix, run as a cant with a manifest. A Canfile can't consume a
  Nix derivation yet, so a Nix-built program runs as a cant from the store, not as a can.

## References

- Nix 2.36.0 manual: [`nix run`](https://nix.dev/manual/nix/latest/command-ref/new-cli/nix3-run.html),
  [configuration](https://nix.dev/manual/nix/latest/command-ref/conf-file.html),
  [overview](https://nix.dev/manual/nix/latest/); [nixos.org](https://nixos.org/)
- Guix manual source:
  [doc/guix.texi](https://codeberg.org/guix/guix/raw/branch/master/doc/guix.texi) (Invoking
  `guix shell`, Invoking `guix pack`, Substitute Authentication)
- Cantainer: [Canfile](../reference/canfile.md), [your first can](../getting-started/first-can.md)
