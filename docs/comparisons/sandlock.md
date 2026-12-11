---
title: "Cantainer vs Sandlock: two Landlock and seccomp sandboxes"
description: >-
  Sandlock and Cantainer both confine processes with Landlock and seccomp. Sandlock adds
  resource limits and an agent SDK; Cantainer adds signed cans.
last_reviewed: 2026-12-11
---

# Cantainer vs Sandlock

**Summary.** [Sandlock](https://github.com/multikernel/sandlock) is a Rust process sandbox
built on Landlock, seccomp-bpf and seccomp user notification, with no root, containers or
cgroups ([paper](https://arxiv.org/abs/2605.26298)). Its rights are given as command-line flags,
TOML profiles or a Python, Rust or Go API, and it targets confining AI-agent code. It's the
closest tool to Cantainer's sandbox. The difference is scope: Sandlock is a sandbox with a rich
runtime (resource limits, copy-on-write, HTTP rules); Cantainer is a sandbox plus a package
format, signed distribution and per-program manifests.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · Sandlock 0.9.2 tested and current
([methodology](methodology.md)).*

## At a glance

| | Sandlock 0.9.2 | Cantainer 0.0.28 |
|---|---|---|
| Mechanisms | Landlock (files, TCP ports, IPC scoping), seccomp-bpf, seccomp user notification with a supervisor | Landlock, seccomp-bpf; a supervisor only for watched cants; user + network namespace and a proxy for host allow lists |
| Kernel | Linux 6.12+ (Landlock ABI 6) per its README; its PyPI page says 6.7+ | Linux 6.2+ (ABI 3); scoping features when the kernel has them |
| Rights declared by | CLI flags (`-r`, `-w`, `--net-allow`), TOML profiles, `sandlock learn`, Python/Rust/Go API | a TOML manifest per program, plus files named on the command line |
| Network | `--net-allow host:port`, UDP, ICMP; HTTP method/host/path rules through a MITM proxy | off, on, or a host allow list (`CONNECT` proxy; no TLS interception) |
| Resource limits | memory, processes, open files, CPU | none |
| Filesystem extras | copy-on-write workdir (commit or abort on exit), checkpoints | protected paths (`~/.ssh`…) no manifest can grant; read-only `node_modules`/`.venv` for cants that write the project |
| Child processes | inherit the sandbox | inherit it; a cant started by a cant gets the intersection of both |
| Packaging, distribution | none: it sandboxes programs already installed | cans: program, libraries, manifest and SBOM in an OCI artifact |
| Signing | none documented | Sigstore bundles, trust policy, first-run approval |
| MCP and agents | `sandlock[mcp]`: per-tool sandboxed MCP tools, an MCP server, a prompt-injection scanner | runs stdio MCP servers as cans |
| Status | pre-1.0, SDK API changes between releases | experimental, unaudited |
| Startup, measured here | 3.0 ms (upstream: ~5 ms over bare `echo`) | 1.5 ms |

## Side by side

Tested; Sandlock's flags are from its README.

=== "Sandlock"

    ```console
    $ sandlock run -r /usr -r /lib -r /etc -r "$PWD/notes.txt" -- cat notes.txt
    meeting notes
    $ sandlock run -r /usr -r /lib -r /etc -r "$PWD/notes.txt" -- cat ~/.ssh/id_rsa   # denied
    $ sandlock run -r /usr -r /lib -r /etc -- curl https://example.com                 # no network
    $ sandlock run -r /usr -r /lib -r /etc --net-allow example.com:443 -- curl https://example.com
    ```

=== "Cantainer"

    ```console
    $ cant run cat notes.txt
    meeting notes
    $ cant run cat ~/.ssh/id_rsa          # refused: protected path
    $ cant run curl https://example.com   # no network
    $ cant run ./fetch.toml https://example.com   # manifest: network = { allow = ["example.com"] }
    ```

    `fetch.toml`, a manifest for `curl` that may reach only `example.com`:

    <!-- check: manifest -->
    ```toml
    manifest_version = 1
    name = "fetch"
    version = "0.1.0"
    description = "curl, allowed to reach example.com only"

    [entrypoint]
    path = "curl"

    [args]
    operands = "none"

    [capabilities]
    network = { allow = ["example.com"] }
    ```

In both, `example.org` is refused while `example.com` works.

## Where they overlap

Unprivileged process confinement with Landlock and seccomp, inherited by child processes; a
deny-by-default network with per-host exceptions; a focus on AI agents' tools.

## Differences and trade-offs

- **Where the rights live.** Sandlock's rights are given by whoever starts the sandbox (flags,
  profile, code). A cant's rights are the program's manifest, shipped inside its can and
  approved by the user, so the same program gets the same rights everywhere.
- **Distribution.** Cantainer builds, signs, pushes and pulls programs; Sandlock runs what is
  installed.
- **Runtime features.** Sandlock limits memory, CPU and processes, can discard writes
  (copy-on-write), and filters HTTP requests by method and path. Cantainer does none of these.
- **TLS.** Sandlock's HTTP rules use a MITM proxy, so they see inside HTTPS once its CA is
  trusted; Cantainer's proxy filters `CONNECT` host names and never decrypts.
- **Kernel range.** Cantainer runs from Linux 6.2; Sandlock asks for 6.12 per its README.

## Limits on each side

- Sandlock is pre-1.0 and its own sources disagree on the minimum kernel; it doesn't ship
  programs or verify signatures.
- Cantainer has no resource limits and no copy-on-write workspace, can't filter HTTP by path,
  and is experimental.

## When to choose which

- **Sandlock:** sandboxing code an agent generates, from Python; resource limits; throwaway
  writes; HTTP-level rules.
- **Cantainer:** distributing tools and MCP servers with their permissions, signed and pinned;
  per-program manifests; older kernels (6.2+).
- **Together:** nothing prevents running `cant` inside a Sandlock sandbox or the reverse; rights
  only intersect. Not tested here.

## References

- [Sandlock README](https://github.com/multikernel/sandlock),
  [releases](https://github.com/multikernel/sandlock/releases) (0.9.2, 2026-11-22),
  [PyPI](https://pypi.org/project/sandlock/),
  [sandlock-cli](https://docs.rs/crate/sandlock-cli/latest/source/README.md),
  [paper](https://arxiv.org/abs/2605.26298)
- Cantainer: [permissions](../concepts/permissions.md), [manifest](../reference/manifest.md)
