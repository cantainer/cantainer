---
title: "Cantainer vs npx and uvx: running MCP servers and CLI tools safely"
description: >-
  npx and uvx run npm and PyPI packages with all your rights. Cantainer's cans and canx are
  pinned, signed and confined to what they declare.
last_reviewed: 2026-12-11
---

# Cantainer vs npx and uvx

**Summary.** [`npx`](https://docs.npmjs.com/cli/v11/commands/npx) and
[`uvx`](https://docs.astral.sh/uv/guides/tools/) run a package from npm or PyPI without
installing it first. They are the usual way MCP servers are started: `npx -y some-server`. Both
resolve the package when you run it and run it as you, with access to everything you can read,
write and reach. Cantainer runs a program packaged as a can with only the files, hosts and
programs it declares, pinned to a digest and checked against a signature.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · npm 9.2.0 on Node.js 22.22.1 · uv 0.13.13
([methodology](methodology.md)).*

## At a glance

| | npx, uvx | Cantainer (`cant run`, `canx`) |
|---|---|---|
| What runs | the package the registry resolves (npx: into the npm cache; uvx: into a temporary, isolated environment) | the can's files, verified against their digests |
| Pinning | optional: `pkg@version` | a tag is pinned to a digest on first pull |
| Install scripts | npm runs `preinstall`/`install`/`postinstall` through `/bin/sh` unless `--ignore-scripts` | none at run time; a can is built once, by `cant build` |
| Filesystem | everything you can access | the manifest's paths and files named on the command line; protected paths never |
| Network | everything you can reach | off, on, or a host allow list |
| Signatures | npm provenance and registry signatures, checked with `npm audit signatures`; PyPI attestations | Sigstore bundle verified on every pull, against a trust policy; no skip flag |
| Permissions shown to the user | none | the can's rights, approved on first run; changes asked again |
| Platforms | anywhere Node.js or uv runs | Linux ≥ 6.2; macOS 14+ on Apple silicon (experimental) |
| Programs available | every package on npm and PyPI | programs built as cans ([Can Hub](https://cantainer.github.io/cans/) lists the public ones) |

uvx's isolation is of **dependencies**: "Tools are installed into temporary, isolated
environments" ([uv docs](https://docs.astral.sh/uv/guides/tools/)), so the tool doesn't see
your project's packages. It is not a sandbox and doesn't claim to be.

## Side by side

### One MCP server, two ways

The same server, `@modelcontextprotocol/server-memory` 2.2.1, answering an MCP `initialize`
request on stdio. Tested.

=== "npx"

    ```console
    $ claude mcp add --transport stdio memory -- npx -y @modelcontextprotocol/server-memory
    ```

    The server runs as you. It could read `~/.ssh`, your browser profile and every project
    you have, and connect anywhere.

=== "Cantainer"

    ```console
    $ git clone https://github.com/cantainer/cans && cd cans
    $ cant build recipes/server-memory/Canfile      # writes server-memory.can
    $ cant run --explain ./server-memory.can        # what it may touch
    $ claude mcp add --transport stdio memory -- cant run "$PWD/server-memory.can"
    ```

    The server can write its own data directory (`~/.local/share/mcp-memory`), read its own
    files, and nothing else of yours; it has no network. `canx server-memory` pulls the
    official signed can by name.

### What a package can read

Run with `npx`, a package's code is ordinary Node.js code. Tested:

```console
$ node -e 'process.stdout.write(require("fs").readFileSync(process.env.HOME + "/.ssh/id_rsa", "utf8"))'
-----BEGIN OPENSSH PRIVATE KEY-----
…
```

Node.js has an opt-in [permission model](https://nodejs.org/api/permissions.html), stable since
v22.13 and v23.5, which `npx` can pass on (`npx --node-options="--permission" …`, per the
Node.js docs). Tested:

```console
$ node --permission --allow-fs-read="$PWD/notes.txt" -e 'require("fs").readFileSync(process.env.HOME + "/.ssh/id_rsa")'
Error: Access to this API has been restricted. Use --allow-fs-read to manage permissions.
  code: 'ERR_ACCESS_DENIED',
  permission: 'FileSystemRead',
```

Node.js documents it as a "seat belt" that "does not provide security guarantees in the
presence of malicious code", with known bypasses (inherited file descriptors, symbolic links,
native addons). It applies to JavaScript only, not to programs the package starts.

## Where they overlap

`canx NAME` covers the same need as `npx -y NAME`: run a published tool by name, without a
separate install. Cantainer's npm and PyPI packages use those very channels to install `cant`
itself (`npx -y -p @cantainer/canx cant install`, `uvx --from canx cant install`;
[install](../getting-started/install.md)).

## Differences and trade-offs

- **Reach.** npx and uvx run anything on npm and PyPI today. Cantainer runs what has been built
  as a can: the public cans on Can Hub ([a sandboxed alternative to npx and uvx](https://cantainer.github.io/cans/npx-uvx-alternative/)), or your own
  Canfile; packaging a server takes a few lines ([Canfile](../reference/canfile.md)). The
  official ones are public: `canx server-memory`.
- **What you trust.** With npx, you trust the package, every dependency, their install scripts,
  and whatever version resolves today. With a can, you trust the program's code with the rights
  you approved; the kernel enforces the rest.
- **Updates.** npx and uvx pick up new versions unless pinned. A can's tag is pinned to a digest;
  an update that asks for new rights, comes from another signer or is older is refused or asked
  about again.
- **Portability.** npx and uvx work on macOS, Windows and Linux; Cantainer on Linux
  and, experimentally, macOS on Apple silicon (the public cans have macOS builds), not Windows.
- **Speed.** A can starts without resolving packages; `cant run` adds about a millisecond
  ([methodology](methodology.md#startup)).

## Limits on each side

- npx and uvx don't confine anything at run time, by design.
- Cantainer can't confine what you approved: a server allowed to reach `api.github.com` with
  your token can do anything that token allows there. See [security](../security/index.md).

## When to choose which

- **npx or uvx:** trying a tool, tools you'd trust with your account, macOS and Windows, or a
  package nobody has built as a can.
- **Cantainer:** MCP servers and tools that an AI agent drives, anything that holds tokens, and
  teams that want the same pinned, signed, confined version on every machine.

**Together:** keep npx for development, and run the same server as a can in the agent's
configuration. Or confine an `npx` command itself with a process sandbox:
[agent sandboxes](agent-sandboxes.md), [Sandlock](sandlock.md).

## References

- npm: [npx](https://docs.npmjs.com/cli/v11/commands/npx),
  [scripts](https://docs.npmjs.com/cli/v11/using-npm/scripts),
  [provenance](https://docs.npmjs.com/generating-provenance-statements),
  [`npm audit signatures`](https://docs.npmjs.com/cli/v11/commands/npm-audit) (npm 11 docs, read
  2026-12-11)
- uv: [tools guide](https://docs.astral.sh/uv/guides/tools/),
  [tools concepts](https://docs.astral.sh/uv/concepts/tools/) (uv 0.13.14)
- [PyPI attestations](https://docs.pypi.org/attestations/)
- [Node.js permission model](https://nodejs.org/api/permissions.html) (Node.js 26.15.0 docs)
- Cantainer: [MCP servers in a can](../mcp/index.md), [canx, npm and PyPI](../canx.md),
  [using cans](../guides/using-cans.md)
