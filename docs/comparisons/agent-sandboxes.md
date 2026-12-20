---
title: "Cantainer vs AI agent sandboxes: sandbox-runtime, Claude Code and Codex"
description: >-
  Anthropic's sandbox-runtime, Claude Code and Codex confine an agent's commands; Cantainer
  gives each tool its own rights. How they differ and combine.
last_reviewed: 2026-12-11
---

# Cantainer vs AI agent sandboxes

**Summary.** Coding agents run shell commands. Agent sandboxes confine *the agent's whole
command environment* with one policy: Anthropic's
[sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (`srt`),
[Claude Code's sandboxing](https://code.claude.com/docs/en/sandboxing) built on it, and the
[Codex CLI's sandbox](https://learn.chatgpt.com/codex/sandboxing). On Linux all three use
bubblewrap. Cantainer confines *each tool* with that tool's own rights (`git` may write `.git`,
`curl` may not reach the network), and a tool started by another gets only what both allow.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · sandbox-runtime 0.0.83 tested; Claude Code and Codex
documentation read ([methodology](methodology.md)).*

## At a glance

| | sandbox-runtime (`srt`) | Cantainer |
|---|---|---|
| Status | "Beta Research Preview" | experimental |
| Confines | a command and its children, with one settings file | each program, with its own manifest |
| Linux mechanism | bubblewrap, network namespace removed; host-side HTTP and SOCKS5 proxies | Landlock and seccomp; a namespace and proxy for host allow lists |
| macOS, Windows | macOS: `sandbox-exec`; Windows: alpha | macOS 14+ on Apple silicon, experimental (Seatbelt, applied in-process); Windows: no |
| Reads | allowed, except `filesystem.denyRead` | only the manifest's paths and the files named |
| Writes | only `filesystem.allowWrite`, minus `denyWrite` | only the manifest's `fs.rw` and files granted `rw` |
| Network | `network.allowedDomains` (wildcards, ports), `deniedDomains` checked first; deny by default; resolved addresses checked against private ranges | off, on, or a host allow list; a manifest's hosts never reach private addresses, link-local never |
| Unix sockets | unrestricted without its seccomp filter | refused by seccomp unless `unix_sockets = true` |
| Credentials | what `denyRead` lists | protected paths no manifest can grant |
| Needs | Node.js ≥ 22.12, bubblewrap, socat, ripgrep (Linux) | Linux ≥ 6.2; macOS 14+ on Apple silicon (experimental) |
| Startup, measured here | 163 ms | 1.5 ms |

**Claude Code's sandbox** confines the Bash tool and its children: writes to the working
directory, reads most of the machine except credential locations, network through an allow-list
proxy that starts empty. It's off by default (`/sandbox`). MCP servers, hooks and the built-in
file tools run outside it; the docs suggest routing MCP servers through `srt`, and say
sandboxing "is not a complete isolation boundary". **The Codex CLI** offers `read-only`,
`workspace-write` and `danger-full-access` modes, using bubblewrap on Linux.

## Side by side

The same policy: read `notes.txt`, keep `~/.ssh` unreadable, reach only `example.com`. Tested.

=== "sandbox-runtime"

    `srt.json`:

    ```json
    {"filesystem": {"denyRead": ["~/.ssh"], "allowWrite": [], "denyWrite": []},
     "network": {"allowedDomains": ["example.com"], "deniedDomains": []}}
    ```

    ```console
    $ srt --settings srt.json -- cat notes.txt
    meeting notes
    $ srt --settings srt.json -- cat ~/.ssh/id_rsa                      # No such file or directory
    $ srt --settings srt.json -- curl -sS https://example.com           # allowed
    $ srt --settings srt.json -- curl -sS https://example.org           # CONNECT tunnel failed, response 403
    ```

=== "Cantainer"

    ```console
    $ cant run cat notes.txt
    meeting notes
    $ cant run cat ~/.ssh/id_rsa                        # refused: protected path
    $ cant run ./fetch.toml -sS https://example.com     # allowed
    $ cant run ./fetch.toml -sS https://example.org     # refused: not in the allow list
    ```

    `fetch.toml` is shown on the [Sandlock page](sandlock.md#side-by-side).

An MCP server, from sandbox-runtime's README: `"command": "srt", "args": ["npx", "-y",
"@modelcontextprotocol/server-filesystem"]`. The Cantainer equivalent is `cant run ./server.can`
or `canx NAME` ([MCP servers in a can](../mcp/index.md)).

## Differences and trade-offs

- **One policy or many.** An agent sandbox gives every command the same rights: what `git`
  needs, `curl` gets too. Cantainer gives each tool its own, and attenuates down the chain.
- **Defaults.** srt allows reads by default and lists what to deny; Cantainer denies by default
  and lists what to allow.
- **Platforms.** srt and Claude Code work on macOS; Cantainer runs on Linux and, experimentally,
  on macOS on Apple silicon, where cants that write the project directory aren't supported yet.
- **Packaging.** Agent sandboxes confine what is installed; Cantainer also ships tools as signed
  cans with their rights.

## When to choose which

- **An agent sandbox:** one switch for everything an agent runs, on Linux and macOS.
- **Cantainer:** per-tool rights, MCP servers with their own permissions, agents that run
  tools you also distribute.
- **Together:** run the agent in its sandbox and its tools as cants: rights intersect. Cantainer's
  [AI agents guide](../agents/index.md) shows `agent-sh`, a shell whose commands are all cants.

## References

- [sandbox-runtime](https://github.com/anthropics/sandbox-runtime) (npm
  `@anthropic-ai/sandbox-runtime` 0.0.83)
- [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing)
- [Codex CLI sandboxing](https://learn.chatgpt.com/codex/sandboxing)
- Cantainer: [AI agents](../agents/index.md), [security](../security/index.md)
