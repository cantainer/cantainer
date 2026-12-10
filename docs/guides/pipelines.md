---
description: >-
  Cants in shell pipelines: standard input, output and error, exit codes, signals and the
  terminal behave as without cant.
---

# Pipes, exit codes and the terminal

`cant` sets up the sandbox and then replaces itself with the program (`exec`). Nothing stays
between the program and your shell, so cants compose like ordinary commands.

## Standard input and output

Standard input, output and error are the program's own. Pipes and redirections work unchanged:

```console
$ cat fruit.txt | cant run grep ap
apple
apricot
$ cant run grep ap fruit.txt | cant run wc -l
2
$ cant run head -n1 fruit.txt > first.txt
```

Files that are already open when `cant` starts stay usable: a redirection (`> first.txt`) is
opened by your shell, so the program can write it without a grant. That's the shell's
permission, not the cant's. `-` as an argument means standard input or output and is never a
file grant.

`cant`'s own messages always go to standard error and start with `cant:` (or `canx:`), so they
never mix with a program's output, including an MCP server's protocol stream on stdout.

## Exit codes

The program's exit status passes through unchanged:

```console
$ cant run grep zzz fruit.txt; echo $?
1
```

`cant` uses three statuses of its own, chosen like `env`'s and container runtimes':

| Status | Meaning |
|---|---|
| 125 | `cant` refused or failed before starting the program (a protected path, an invalid manifest, a can that isn't approved) |
| 126 | the program was found but couldn't be executed |
| 127 | the program wasn't found |

A program that itself exits with 125-127 is indistinguishable from these; `cant`'s message on
stderr tells them apart.

## Signals and the terminal

The program is the process your shell started, so Ctrl-C, Ctrl-Z, `kill` and job control reach it
directly, and a program killed by a signal reports that to the shell as usual. Full-screen
programs (`vim`, `less`, `htop`) work, because the terminal is the program's own.

One thing is different: a cant can't push keystrokes into your terminal's input (`TIOCSTI`),
which some exploits use to type commands into the shell after the program exits.

**Watched cants** (those that may write your project, such as `git` and `agent-sh`) and cants
with a host allow list run under a small supervisor instead of plain `exec`. It passes on the
exit status (and `128 + N` for a signal), so scripts see the same results.

## In scripts

```sh
#!/bin/sh
set -e
cant run git status --short           # offline, confined to the current directory
cant run jq '.items[]' data.json > items.json
```

Prefer `cant run NAME` over a path to a manifest in scripts that others run: it uses their
configured manifests, including their own restrictions.
