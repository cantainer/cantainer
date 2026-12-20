---
title: "Running MCP servers securely: Cantainer vs ToolHive, Wassette and Docker MCP"
description: >-
  Running MCP servers with least privilege: Cantainer compared with ToolHive, Microsoft
  Wassette, Docker MCP Toolkit, Sandlock and plain npx.
last_reviewed: 2026-12-11
---

# Running MCP servers: Cantainer and MCP runners

**Summary.** A local MCP server is a program your AI client starts, usually with `npx` or `uvx`,
and it runs with all your rights. Several projects now confine MCP servers. Containers per server
([Docker MCP Toolkit](docker.md#docker-mcp-toolkit-and-gateway),
[ToolHive](#toolhive)), WebAssembly components ([Wassette](#wassette)), process sandboxes
([Sandlock](sandlock.md), [sandbox-runtime](agent-sandboxes.md)), and executable capsules
(Cantainer). They differ in what a server can be, what it needs installed, and where its
permissions come from.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · ToolHive 0.78.1, Wassette 0.8.1, Docker MCP docs
read, not run ([methodology](methodology.md)).*

## At a glance

| | Isolation | Servers it runs | Permissions come from | Network control | Signatures | Needs |
|---|---|---|---|---|---|---|
| **npx, uvx** | none | any npm or PyPI package | | | registry provenance, not checked at run | Node.js, uv |
| **Docker MCP Toolkit** | a container per server, 1 CPU, 2 GB | images in Docker's catalog | the catalog, and mounts chosen in Docker Desktop | `--block-network`, off by default | Docker-signed images, verified by default | Docker Desktop, or Engine plus the Gateway |
| **ToolHive** | a container per server | its registry, or any image or package | JSON permission profiles (`read`, `write`, `network.outbound`) | host and port allow lists through an egress proxy (HTTP and HTTPS), on by default | not documented | Docker, Podman or Colima |
| **Wassette** | WebAssembly (Wasmtime) | Wasm components, from OCI | a per-component policy; bundled policies need `--trust-bundled-policy` | per-component policy | not documented | Wassette |
| **Sandlock** | Landlock, seccomp, supervisor | Python tools in its SDK; any command | code, flags or profiles | `host:port`, HTTP rules | | Linux 6.12 |
| **Cantainer** | Landlock, seccomp (Linux); Seatbelt (macOS) | stdio servers built as cans (Node.js, Python, native binaries) | the can's manifest, approved on first run | host allow list per server | Sigstore, trust policy, required | Linux ≥ 6.2; macOS 14+ on Apple silicon (experimental) |

## ToolHive

[ToolHive](https://docs.stacklok.com/toolhive) (Stacklok, Apache 2.0) runs MCP servers in
containers through Docker, Podman or Colima, and can proxy remote servers. Permission profiles
are JSON files naming paths to read and write and the outbound hosts and ports allowed; the
built-in profiles are `network` (all outbound) and `none`. Since 0.30.1, `thv run` isolates the
network by default: an egress proxy (Squid by default), a DNS sidecar, and proxy variables in the
server's environment. Its docs note that "ToolHive does not transparently redirect all traffic"
and that only HTTP and HTTPS are supported.

```console
$ thv run --isolate-network --permission-profile none <SERVER>     # from ToolHive's docs
```

**Choose ToolHive** where a container runtime is already in use, for servers published as
images, and for proxying remote servers. **Choose Cantainer** for no daemon or container
runtime, millisecond startup, and signed cans with their permissions inside.

## Wassette

[Wassette](https://github.com/microsoft/wassette) (Microsoft, MIT) runs WebAssembly components
as MCP tools on Wasmtime, loaded from OCI references such as
`oci://ghcr.io/microsoft/time-server-js:latest`, each with its own policy. A component without a
policy gets no environment values or secrets. Its README warns it is "not production ready yet".
Wasm gives cleaner capability semantics than any native sandbox, but servers must be built as
Wasm components. **Choose Wassette** for tools you can build as components. **Choose
Cantainer** for existing native, Node.js and Python servers.

## The same server, three ways

Tested for npx and Cantainer (`@modelcontextprotocol/server-memory` 2.2.1, answering an MCP
`initialize`):

```console
$ claude mcp add --transport stdio memory -- npx -y @modelcontextprotocol/server-memory
$ claude mcp add --transport stdio memory -- cant run /home/you/cans/server-memory.can
```

Docker (from Docker's documentation, not run here): the client runs the gateway, which starts
the server's container.

```json
{"command": "docker", "args": ["mcp", "gateway", "run"]}
```

## What none of them solve

Confining a server limits what it can touch. It doesn't make the server's output trustworthy: a
server allowed to reach `api.github.com` with your token can do anything that token allows there,
and text it returns can carry prompt injections to the agent. See
[security](../security/index.md) and [AI agents](../agents/index.md).

## References

- ToolHive: [documentation](https://docs.stacklok.com/toolhive),
  [custom permissions](https://docs.stacklok.com/toolhive/guides-cli/custom-permissions),
  [network isolation](https://docs.stacklok.com/toolhive/guides-cli/network-isolation),
  [releases](https://github.com/stacklok/toolhive/releases) (0.78.1)
- Wassette: [README](https://github.com/microsoft/wassette),
  [releases](https://github.com/microsoft/wassette/releases) (0.8.1)
- Docker: [MCP Catalog and Toolkit](https://docs.docker.com/ai/mcp-catalog-and-toolkit/)
- Cantainer: [MCP servers in a can](../mcp/index.md), [Can Hub](https://cantainer.github.io/cans/), [recipes](https://github.com/cantainer/cans)
