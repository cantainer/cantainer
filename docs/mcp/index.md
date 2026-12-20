---
description: >-
  Sandbox MCP servers without Docker: run each server as a can with only the files, hosts and secrets it declares. Setup for Claude Code and other clients.
---

# MCP servers in a can

Most MCP servers are started as `npx -y some-server` or `uvx some-server`: whatever the package
registry resolves that day, running with all your rights. Every server you add can read your
SSH keys, your cloud credentials and every project you have, and send them anywhere. A
dependency of a dependency is enough.

A **can** gives an MCP server only what it declares, and the kernel holds it to that:

| | `npx -y @modelcontextprotocol/server-memory` | the `server-memory` can |
|---|---|---|
| **What runs** | whatever npm resolves at that moment | Node, the server's npm packages and Debian's libc, each pinned by hash; the same bytes wherever it's built |
| **Your files** | everything you can read | one directory, `~/.local/share/mcp-memory` |
| **Network** | unrestricted | none |
| **Who enforces it** | nobody | the kernel, with no daemon and no root |

The server runs where the MCP client starts it: on Linux, or experimentally on a Mac with Apple
silicon ([Cantainer on a Mac](../getting-started/macos.md)). A client on another system can start
it on a Linux machine it runs commands on: a VM, a dev container or a remote host.

## Get a server as a can

**Find it on [Can Hub](https://cantainer.github.io/cans/).** The catalog of public cans: search and filter MCP servers by
what they may access (files, network hosts, credentials), and see each one's versions, signer
and the commands to approve and run it. [Sandboxed MCP servers](https://cantainer.github.io/cans/sandboxed-mcp-servers/) compares
what each may access; [Claude Code MCP security](https://cantainer.github.io/cans/claude-code-mcp-security/) covers scopes and
shared `.mcp.json` files.

**Build it from a recipe.** Every can on Can Hub has its recipe (a Canfile) in
[cantainer/cans](https://github.com/cantainer/cans). A recipe pins every source by hash, so the
build gives the same can, to the digest, as the official one:

```sh
git clone https://github.com/cantainer/cans && cd cans
cant build --explain recipes/server-memory/Canfile   # its sources and its full label
cant build recipes/server-memory/Canfile             # writes server-memory.can
cant run ./server-memory.can                         # an MCP server on stdio
```

**Pull it from a registry.** `canx server-memory` pulls `ghcr.io/cantainer/server-memory`,
checks its signature and asks you to approve its label on first use.

**Pack your own.** A server distributed as a static binary can be packed with `cant pack` and a
manifest; Node and Python servers need a Canfile, which pins their runtime and packages
([the Canfile reference](../reference/canfile.md)).

## Configure the client

An MCP client starts a stdio server by running a command. Make that command `cant run` (or
`canx`) followed by the can.

**Claude Code:**

```sh
claude mcp add --transport stdio memory -- cant run /home/you/cans/server-memory.can
claude mcp add --transport stdio memory -- canx server-memory:2.2.3   # a pulled, approved can
```

Everything after `--` is the command Claude Code runs
([Claude Code's MCP documentation](https://code.claude.com/docs/en/mcp)).

**Clients that take an `mcpServers` JSON block** (Claude Code's `.mcp.json` and many others):

```json
{
  "mcpServers": {
    "memory": {
      "command": "canx",
      "args": ["server-memory:2.2.3"]
    }
  }
}
```

**VS Code:** add a server with **Command (stdio)** and enter `canx server-memory:2.2.3` as its
launch command ([VS Code's MCP documentation](https://code.visualstudio.com/docs/agent-customization/mcp-servers)).

The Claude Code setup is tested; the others follow each client's own documentation. Each can's
page on [Can Hub](https://cantainer.github.io/cans/) has its own configuration for each client, with its version and the
variables it receives. Any client
that runs a stdio server by command works the same way, because the can is just a command.

!!! tip "Approve before the client starts it"
    The first run of a registry can asks you to approve its label on the terminal. An MCP
    client starts servers without a terminal, so the run would be refused. Run
    `cant approve server-memory:2.2.3` once in a terminal, then add the server to the client.
    Local `./x.can` cans need no approval (and have no signature).

## Secrets

A server receives only the environment variables its manifest passes (`[env] pass`), and
`cant inspect` marks each one with `!`. Pass a token the way the client passes environment
variables:

```sh
claude mcp add --transport stdio github -e GITHUB_PERSONAL_ACCESS_TOKEN=... -- canx github-mcp-server
```

A token is only as safe as the hosts the server can reach. That's why servers with network
access name their hosts:

<!-- checked against the catalog by scripts/docs/check-claims.py -->
```toml
[capabilities]          # github-mcp-server's label: no files, and only these hosts
network = { allow = ["api.github.com", "uploads.github.com", "raw.githubusercontent.com", "*.ghe.com"], allow_env = ["GITHUB_HOST"] }
```

The server reaches those hosts and nothing else, whatever its dependencies try, and the token
can't be sent elsewhere. Within an allowed host, the server can do anything the token allows:
give it a token scoped to what you want it to do.

## Files

A server that works on files (`server-filesystem`) gets the directories you name on its command
line, and only those:

```sh
claude mcp add --transport stdio files -- canx server-filesystem:latest /home/you/notes
```

Its manifest declares its operands as directories to read and write, so `/home/you/notes` is
granted and nothing else. Protected paths such as `~/.ssh` can't be granted this way.

## Updates and changed permissions

A registry can is pinned to the digest it resolved to first. `cant pull REF` or `--refresh`
moves it to what the tag names now. If the new version asks for more, only the difference is
shown and asked about again; a new signer is asked about in full; an older signature is refused.
An MCP client never gets a prompt, so an update that needs approval fails until you approve it
in a terminal.

## Debugging

- `cant run --explain REF` shows everything the server may touch, its network and its
  variables, without starting it.
- `cant`'s own refusals go to stderr, which MCP clients show in their server logs; stdout stays
  the protocol stream.
- A server that needs a host its label doesn't list is refused with the host's name and the
  option that allows it for one run (`--allow-host`).

## Limits

- Linux, and experimentally macOS 14 or later on Apple silicon, where the public cans have
  their own build ([Cantainer on a Mac](../getting-started/macos.md)). Not Windows.
- Remote (HTTP) MCP servers aren't affected: they run elsewhere. `mcp-remote`, as a can, is the
  local bridge to one, with only its own token cache.
- A server is confined, not made trustworthy: what it does with the rights it has (your token,
  your notes directory) is up to it. Cantainer doesn't inspect MCP messages or tool calls, and
  it doesn't protect against prompt injection through a server's output.
- Client-side sandboxes and permission prompts in your agent still matter; a can confines the
  server process, not the agent.

## Other ways to run MCP servers

Docker MCP Toolkit, ToolHive, Wassette, Sandlock and sandbox-runtime also confine MCP servers;
[MCP runners](../comparisons/mcp-runners.md) compares them, and
[npx and uvx](../comparisons/npx-uvx.md) shows the same server run both ways.
