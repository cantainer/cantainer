---
title: "Cantainer vs Docker and Docker MCP Toolkit: containers or confined executables"
description: >-
  Docker isolates whole environments; Cantainer confines one executable on the host. Isolation,
  signing, overhead and MCP servers compared.
last_reviewed: 2026-12-11
---

# Cantainer vs Docker and Docker MCP Toolkit

**Summary.** [Docker](https://docs.docker.com/) runs programs in containers: an image's own
userland, its own process tree and network namespace, resource limits, managed by a daemon.
Cantainer runs one program on the host you already have, with Landlock and seccomp limiting it
to the host files, hosts and programs it declared. Docker isolates *environments*; Cantainer
confines *executables*. For MCP servers, Docker offers the
[MCP Catalog, Toolkit and Gateway](https://docs.docker.com/ai/mcp-catalog-and-toolkit/).

*Reviewed 2026-12-11 · Cantainer 0.0.28 · Docker Engine 29.1.3 tested (29.10.1 current), Docker
Desktop 4.102.0 docs ([methodology](methodology.md)).*

## At a glance

| | Docker | Cantainer |
|---|---|---|
| Architecture | `dockerd` daemon (root by default, or [rootless](https://docs.docker.com/engine/security/rootless/)), containerd, runc | `cant` sets up the sandbox and `exec`s the program; no daemon, no root |
| Unit | a container from an image | one executable |
| Userland | the image's own | the host's, or the can's closure |
| Host files | none, unless mounted (`-v`) | none of yours, except the manifest's paths and files named on the command line |
| Network | own network namespace; `--network=none`; no host allow list built in | off, on, or a host allow list |
| System calls | a [seccomp profile](https://docs.docker.com/engine/security/seccomp/) that disables about 44 of 300+ | a seccomp deny list |
| Resource limits | cgroups (`--cpus`, `--memory`, `--pids-limit`) | none |
| Distribution | OCI images in layers, Docker Hub and any registry | cans: OCI artifacts, one blob per file, any registry |
| Signing | Docker Content Trust [is being retired](https://docs.docker.com/engine/security/trust/) | Sigstore bundles verified on every pull, against a trust policy |
| Permissions travel with it | no: the person running `docker run` chooses flags | yes: the manifest, approved on first run |
| Platforms | Linux; macOS and Windows through a VM (Docker Desktop) | Linux ≥ 6.2; macOS 14+ on Apple silicon (experimental), natively |
| Startup, measured here | 150 ms (`sudo docker run --rm alpine cat …`) | 1.5 ms (`cant run cat …`) |

## Architecture

```mermaid
flowchart LR
  subgraph Docker
    cli[docker CLI] --> d[dockerd] --> c[containerd + runc]
    c --> ct["container: own rootfs, PID, network namespaces, cgroups"]
  end
  subgraph Cantainer
    cant["cant run tool file"] -- "Landlock + seccomp, then exec" --> p["tool, on the host, with its grants"]
  end
```

A container sees its image's files; host files appear only where you mount them. A cant sees the
host's files, but the kernel refuses every path it wasn't granted.

## Side by side

The same three tasks: read `notes.txt` and nothing else, keep `~/.ssh` out of reach, no
network. Tested.

=== "Docker"

    ```console
    $ docker run --rm --network=none --read-only --cap-drop=all \
        --security-opt no-new-privileges \
        -v "$PWD/notes.txt:/work/notes.txt:ro" -w /work alpine:3.22 cat notes.txt
    meeting notes
    $ docker run --rm … alpine:3.22 cat ~/.ssh/id_rsa       # not mounted: no such file
    $ docker run --rm --network=none … alpine:3.22 wget -q -O- https://example.com   # fails
    ```

=== "Cantainer"

    ```console
    $ cant run cat notes.txt
    meeting notes
    $ cant run cat ~/.ssh/id_rsa
    cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...
    $ cant run curl https://example.com
    curl: (6) Could not resolve host: example.com
    ```

The container runs Alpine's `cat` from the image; the cant runs the host's `cat`.

## Docker MCP Toolkit and Gateway

Per Docker's documentation:

- The **Catalog** is "a curated collection of verified MCP servers, packaged as Docker images".
  The **Toolkit** is part of Docker Desktop. The open-source
  **[MCP Gateway](https://github.com/docker/mcp-gateway)** (`docker mcp gateway run`) sits
  between clients and servers; it also runs with Docker Engine when installed separately.
- Each MCP tool runs in its own container, limited to 1 CPU and 2 GB, with no access to the host
  filesystem unless the user selects a mount.
- The `mcp/` images "are built by Docker and digitally signed", each with an SBOM; the Gateway
  verifies signatures by default (`--verify-signatures`).
- The Gateway blocks requests carrying secrets by default (`--block-secrets`). Network blocking
  (`--block-network`) is off by default.
- Clients connect with `docker mcp client connect claude-code` (or Cursor, VS Code and others),
  or by running `docker mcp gateway run` as a stdio command.
- Docker's FAQ calls its catalog measures "a best-effort approach" and "not yet exhaustive".

Not run for these pages (it needs Docker Desktop).

| | Docker MCP Toolkit | Cantainer |
|---|---|---|
| Server isolation | a container per server, CPU and memory limits | Landlock + seccomp per server; no resource limits |
| Host files | none by default; mounts chosen in Docker Desktop | the server's own data directories; files and directories named on its command line |
| Network | open by default; `--block-network` blocks "forbidden network resources" | off, on, or a per-server host allow list |
| Secrets | stored by Docker Desktop; secret-carrying requests blocked | environment variables you pass; never `CANT_REGISTRY_*` |
| Signatures | Docker-signed images, SBOM, verified by default | Sigstore bundles, a trust policy, first-run approval |
| Catalog | Docker's, including third-party servers | [Can Hub](https://cantainer.github.io/cans/): public, signed cans built from [recipes](https://github.com/cantainer/cans) |
| Needs | Docker Desktop (or Engine plus the Gateway) | Linux ≥ 6.2, or macOS 14+ on Apple silicon (experimental) |

Can Hub's [Docker MCP Toolkit alternative](https://cantainer.github.io/cans/docker-mcp-toolkit-alternative/) page lists the MCP
servers you can run this way, with what each may access.

## Where they overlap

Both distribute through OCI registries, both use seccomp, and both can keep a program away from
your files and the network. A cant can run inside a container too: Cantainer ships a seccomp
profile for Docker that allows what `cant` needs
([CI and containers](../guides/ci-and-containers.md)).

## Differences and trade-offs

- **Isolation strength and kind.** A container also isolates processes, IPC, hostname and
  resources, and hides the host filesystem entirely. Landlock refuses access but doesn't hide
  existence: a cant can `stat()` paths it can't open ([security](../security/index.md#known-limitations)).
- **Working on host files.** A cant works on your files where they are, with your user and
  paths; a container needs mounts, user mapping and path translation.
- **Overhead.** Process sandboxes start in milliseconds; a container takes tens to hundreds of
  milliseconds on the same machine ([measured here](methodology.md#startup)).
- **Who decides the rights.** With Docker, whoever writes `docker run` chooses the mounts and
  network. A can carries its rights, shown and approved once.

## Limits on each side

- Docker's root daemon is a privileged service; rootless mode needs `newuidmap`, `newgidmap`
  and subordinate IDs. Docker on macOS runs in a VM.
- Cantainer has no resource limits, can't hide paths, depends on the kernel's Landlock ABI, and
  runs on Linux and macOS on Apple silicon, not Windows. It is experimental.

## When to choose which

- **Docker:** services, databases, full environments, anything that needs its own userland or
  resource limits, macOS and Windows hosts, and teams already standardised on images.
- **Cantainer:** command-line tools and MCP servers that work on your files, where startup time
  matters, where no daemon is wanted, and where the permissions should ship with the program.
- **Docker MCP Toolkit:** you already use Docker Desktop and want a managed catalog with resource
  limits. **Cantainer for MCP:** Linux hosts, per-server host allow lists, no daemon.

## References

- [Docker Engine security](https://docs.docker.com/engine/security/),
  [rootless mode](https://docs.docker.com/engine/security/rootless/),
  [seccomp](https://docs.docker.com/engine/security/seccomp/),
  [content trust](https://docs.docker.com/engine/security/trust/),
  [release notes](https://docs.docker.com/engine/release-notes/) (29.10.1)
- [MCP Catalog and Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/),
  [Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/toolkit/),
  [Gateway](https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/),
  [FAQ](https://docs.docker.com/ai/mcp-catalog-and-toolkit/faqs/),
  [gateway run flags](https://github.com/docker/mcp-gateway/blob/main/docs/generator/reference/mcp_gateway_run.md)
- Cantainer: [MCP servers in a can](../mcp/index.md), [security](../security/index.md),
  [CI and containers](../guides/ci-and-containers.md)
