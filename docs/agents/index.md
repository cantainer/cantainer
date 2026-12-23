---
description: >-
  Restrict AI agents' tools: run them as cants with agent-sh, so git and cargo work in the project but ~/.ssh, credentials and the network stay closed.
---

# Running an AI agent's tools in cants

An agent that runs shell commands runs them with all your rights: it can read `~/.ssh`, push to
your remotes, and send anything to the network. Prompt injection, a confused model, or a
malicious dependency's build script is all it takes. Cantainer's answers:

- **`agent-sh`**, a shell for the agent that is itself a cant (this page);
- **watched cants**, which report when an agent changes files that run code later, with a
  one-command undo ([below](#noticing-planted-files-sessions));
- **cans**, tools that carry their permissions, so an agent can be allowed to install tools
  within limits you set (experimental, [below](#tools-for-agents-as-cans)).

```sh
cd ~/src/myproject
cant run agent-sh -c 'cant run rg TODO && cant run cargo test && cant run git diff'
```

## What agent-sh allows

`cant show agent-sh` prints the manifest. In short:

| | |
|---|---|
| Files | read and write the current directory; nothing else of yours |
| Secrets | `~/.ssh`, `~/.aws`, `~/.gnupg`, credentials, shell startup files: never |
| Network | none (no sockets at all) |
| Programs | the tools listed in `cants`, either as `cant run TOOL` or directly |
| Tools | `cat`, `head`, `tail`, `wc`, `diff`, `sed`, `jq`, `grep`, `rg`, `find`, `ls`, `tree`, `git`, `cargo` |

Each `cant run TOOL` inside agent-sh is a nested cant: it gets the intersection of the tool's
manifest and agent-sh's rights, enforced by the kernel. So `cant run git` can't reach the
network, and `cant run cat ~/.ssh/id_rsa` is refused before anything runs:

```console
$ cant run agent-sh -c 'cant run cat ~/.ssh/id_rsa'
cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...
$ cant run agent-sh -c 'cat ~/.ssh/id_rsa'
cat: /home/you/.ssh/id_rsa: Permission denied
$ cant run agent-sh -c 'cant run curl-net https://example.com'
cant: curl-net isn't available here: the enclosing cant may not run /usr/bin/curl (list `curl-net` in its capabilities.cants)
```

The tests in `crates/cantainer/tests/sandbox.rs` (`agent_sh_runs_tools_only_as_cants`,
`cargo_builds_but_build_scripts_cannot_reach_secrets`) check these behaviours against the
kernel on every CI run.

Things to know:

- **It refuses to start in a directory that contains a protected path**, such as your home
  directory. Run it in a project directory.
- **`cant` must be on `PATH`** inside agent-sh (it passes `PATH` through).
- **Programs can also run directly**, without `cant run`: `cat notes.txt` works. They then have
  agent-sh's rights, which are the boundary. Because agent-sh may run `cargo`, it can execute
  files in the current directory (build scripts, tests), and it can read the Rust toolchain and
  `/usr/lib`.
- **The agent can modify the project, including `.git`, `.envrc` and `.vscode`.** That lets it
  commit, which agents need, but it also lets it plant code that runs later with your full
  rights, outside any cant: `core.fsmonitor`, `core.pager` or an alias in `.git/config`, a hook
  in `.git/hooks`, an `.envrc`, a VS Code task. Landlock can't make those read-only inside a
  writable directory, so `cant` **detects** it instead and tells you, with a one-command
  undo. See [Noticing planted files](#noticing-planted-files-sessions). It can't push: there's
  no network.

## Wiring it into an agent

agent-sh is a command, so it fits any agent whose command execution you control. Run each
command the agent asks for as:

```
cant run agent-sh -c '<the command>'
```

with the project as the working directory and stdin closed or connected to the agent. For
example, in a tool you implement for an agent (Python):

```python
import subprocess

def run_shell(command: str, project: str) -> str:
    result = subprocess.run(
        ["cant", "run", "agent-sh", "-c", command],
        cwd=project, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600,
    )
    return f"exit {result.returncode}\n{result.stdout}{result.stderr}"
```

`cant` exits with 125 when it refuses something; the message on stderr says what and why, which
is useful feedback for the model.

**Agents with their own shell tool** (Claude Code, and others) don't let you swap the shell
out from under them. Their permission rules can restrict which commands run without asking,
for example Claude Code's `"permissions": {"allow": ["Bash(cant run agent-sh *)"]}`. But
Claude Code's documentation is explicit that Bash permission rules are not a security
boundary, and that read-only commands such as `cat` run without approval in every mode. Treat
such rules as convenience, not containment. Use the agent's own sandbox if it has one, and
agent-sh for the commands you route through it.

Running a whole agent (its own process, network access to its API, its config directory) inside
a cant is not tested yet.

## Noticing planted files: sessions

agent-sh (like any cant that may write the project directory, such as `git` and `cargo`) runs
**watched**: `cant` records the files that run code outside the sandbox before the run, waits
until the program and everything it started have finished, and compares. If something changed,
it says so and opens a **session**:

```console
$ cant run agent-sh -c '…'
…
cant: agent-sh changed files that can run code outside the sandbox:
  changed: .git/config
    RUNS CODE: core.fsmonitor = /tmp/evil.sh
  new: .git/hooks/post-checkout
    RUNS CODE: git runs this hook (post-checkout)
review: cant diff 7f3a2c    undo: cant revert 7f3a2c    accept: cant keep 7f3a2c
```

Nothing is undone automatically: you (or the agent, if you let it run `cant` outside agent-sh)
decide.

| Command | What it does |
|---|---|
| `cant diff ID` | The changed files, with `+`/`-` lines and what each change can run |
| `cant revert ID` | Puts the files back as they were before the session. Refuses if they changed again since (`--force` overwrites); never follows symlinks |
| `cant keep ID` | Accepts the changes |
| `cant log [DIR]` | Sessions, newest first |
| `cant verify [DIR]` | Lists unresolved sessions; exits 1 if there are any (for a shell prompt or CI) |

Until you decide, every `cant run` in that directory starts with a one-line reminder. IDs are
the first six digits of a random ID; four are enough when unique.

What is watched, in the project directory and in subdirectories up to three levels deep
(skipping `node_modules`, `target` and virtualenvs): `.git/config`, `.git/hooks/`, `.git` when it
is a file pointing elsewhere, `.envrc`, `.pre-commit-config.yaml`, `.cargo/config(.toml)`,
`.githooks/`, `.husky/`, `.vscode/` and `.idea/runConfigurations/`.

- **Inside a cant, a session can't be read or accepted.** The copies live in
  `~/.local/state/cantainer/sessions/`, a protected path (they may hold tokens from
  `.git/config`). An agent can't `cant keep` its own change; `cant revert` and `cant keep` run
  outside the sandbox.
- **Processes left running** are given two seconds after the program exits, then stopped, so
  nothing can change files after the check (`cant: stopped what agent-sh left running: npm`).
  A watched cant can't leave a server running in the background.
- **It is detection with a window, not prevention.** A shell prompt or IDE that runs
  `git status` while the agent works can run a planted `core.fsmonitor` before the session ends.
- Harmless changes aren't reported: new remotes or branches in `.git/config`, new repositories
  (`git init`), git's sample hooks. Settings `cant` doesn't recognise are reported.
- Other files that run later (`Makefile`, `package.json` scripts, `build.rs`, tests) aren't
  watched; they change all the time. Review the diff before running them outside a cant.
- If `cant` itself is killed during the run (on kernels before 6.12 the cant can signal it),
  the next `cant run` or `cant verify` in that directory finishes the check.

## Giving the agent more, or less

Copy the manifest and edit it; your copy takes precedence:

```sh
mkdir -p ~/.config/cantainer/cants
cant show agent-sh > ~/.config/cantainer/cants/agent-sh.toml
```

- **More tools:** add names to `cants` (any cant from `cant list`, including your own from
  `cant new`). A listed cant whose program isn't installed is skipped.
- **Network:** adding `curl-net` or `cargo-net` gives agent-sh the network too, and so
  everything inside it, including programs run directly. Prefer fetching dependencies yourself
  (`cant run cargo-net fetch`) and keeping the agent offline.
- **Less:** remove tools, or make a read-only variant with `fs.ro = ["$CWD"]` instead of
  `fs.rw`.

`cant run --explain agent-sh -c true` shows every grant and which cant it came from.

## Tools for agents, as cans

Agents install tools for themselves. MCP servers are the clearest case: today they come from
`npx` or `uvx`, unsigned, and run with all your rights. A **can**
([Using cans](../guides/using-cans.md)) is a tool packed with its libraries and its manifest, so what
it may do is written on it and enforced by the kernel wherever it runs.

**Today (experimental):** you can pack a tool, push it to a registry, pull it on another machine
and run it there under its manifest. **Node MCP servers build as cans** from a Canfile
(`cant build`, [the Canfile reference](../reference/canfile.md)): `@modelcontextprotocol/server-memory` runs as a can
with no network and one data directory, and answers MCP requests; its recipe is in
[cantainer/cans](https://github.com/cantainer/cans). Configure it in a client as
`"command": "cant", "args": ["run", "/path/to/server-memory.can"]`. A can from a registry is
pulled on first use, only if its signature is the one your trust policy asks for
([trust policy](../guides/using-cans.md#trust-policy)), and runs only once *you* approved what it asks
for ([approval](../guides/using-cans.md#approval)): the question goes to your terminal, never to the
program's stdin, so a tool's input stream can't answer it, and without a terminal the run is
refused. An agent can't change the trust policy or the approvals (both protected paths).
Running a can inside agent-sh isn't supported yet.

**For agents: `--approve-if-within NAME`.** A can that isn't approved runs only if
everything it asks for fits a policy you wrote (paths, network, environment variables, trusted
signers), and is refused otherwise; nothing outside the policy runs without you. The policy is
`~/.config/cantainer/approve/NAME.toml` (or `/etc/cantainer/approve/NAME.toml`), never a file
named on the command line, so an agent that writes the command line can't write the policy too.
Protected paths stay unreachable, whatever a can or a policy says. An MCP client config can use
it: `"command": "canx", "args": ["--approve-if-within", "agent", "server-memory:2.2.1"]`.

This separates you from an agent that runs **inside a cant**, which can't write
`~/.config/cantainer`. An agent running as you, outside any cant, can do whatever you can:
run `cant approve`, edit the policies and approvals, or point `XDG_CONFIG_HOME` elsewhere.

**MCP servers as cans.** The same applies to the MCP servers an agent uses: each runs as a can
with only the files, hosts and variables its label declares. GitHub's server reaches only
`api.github.com` and a few related hosts, so the token it holds can't be sent anywhere else. See
[MCP servers in a can](../mcp/index.md); [Can Hub](https://cantainer.github.io/cans/) lists each public can's permissions.

**Finding a tool: `cant search --json`.** An agent can look a can up itself:
`cant search --json --network none memory` prints the matching catalog entries, and
`cant info --verify --json NAME` adds what the can itself asks for and any difference from the
catalog ([Discovery JSON](../reference/discovery-json.md)). Treat the entries as the publisher's
claims, which they are: a catalog can't make a can run, and the can still needs your approval,
or a policy of yours (`--approve-if-within`), before it does. Results from
[other catalogs](../guides/using-cans.md#other-catalogs) you added carry their `source`, and
`lookalike` names an official can one of theirs is named like: an agent should prefer the
official one, or ask.

## Limits

agent-sh inherits Cantainer's limits ([Security](../security/index.md)): the kernel is trusted,
file metadata (names, sizes) outside the grants can still be seen with `stat`, inherited file
descriptors stay usable, and seccomp is a deny list. Signals to your other processes are only
blocked on Linux ≥ 6.12 (Landlock ABI 6).

**Projects installed with pnpm, Bun or uv.** Their `node_modules` and `.venv` hold hard links
into a store shared by all your projects, and a writable project would let agent-sh change
that store. From 0.0.21, `cant` mounts `node_modules` and `.venv` read-only for agent-sh and
the other cants that write the project (caches such as `node_modules/.cache` stay writable), so
install packages outside agent-sh. Where user namespaces don't work, `cant` warns instead
([security: known limitations](../security/index.md#known-limitations)).

## Other agent sandboxes

Anthropic's sandbox-runtime, Claude Code's sandbox and the Codex CLI confine an agent's whole
command environment; [AI agent sandboxes](../comparisons/agent-sandboxes.md) compares them
with per-tool cants, and how they combine.
