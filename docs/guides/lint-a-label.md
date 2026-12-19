---
description: >-
  Check a cant's label against a real run with cant lint: what the sandbox refused, and what the label grants that the run never used.
---

# Checking a label

A cant's label (its manifest's capabilities) is written by hand, so it can be wrong in two
ways:

- **Too tight:** the program needs something the label doesn't grant. It breaks, or works
  less well, and the sandbox's refusals are easy to miss (a program that can't read
  `/etc/ssl/openssl.cnf` often carries on with its defaults).
- **Too loose:** the label grants more than the program needs, and everyone who approves it
  approves too much.

`cant lint` runs the cant once, exactly as `cant run` would, and then tells you both:

```console
$ cant lint ghcr.io/cantainer/mcp-server-fetch < session.jsonl
…the program's own output…
lint: refused to mcp-server-fetch (too tight, or rightly denied):
  read /etc/ssl/openssl.cnf
  read /proc/self/maps
  read /usr/lib/aarch64-linux-gnu/gconv/gconv-modules
lint: granted to mcp-server-fetch but not used in this run (one run is one path through the program; unused is not unneeded):
  network: granted, no network socket opened
lint: report ~/.local/share/cantainer/cans/a52b88…/reports/20261216T100753Z-lint.sarif
```

> **Status: experimental** (`cant` 0.0.43). Linux on x86_64 or aarch64, and macOS 14 or
> later on Apple silicon since 0.0.48 ([on macOS](#on-macos)).

## Running it

`cant lint` takes everything `cant run` takes: the cant or can, its arguments and the same
options (`--grant`, `--allow-host`, `--approve-if-within`, `--offline`…). Standard input,
output and the terminal are the program's, so an MCP server can be driven by its client as
usual, and the exit status is the program's.

What it reports is only as good as the run: lint sees what this run did. Run what the program
is for, such as a test suite, an MCP session that calls each tool, or the commands you'd type,
and read "unused" as "not needed **in this run**".

## What the lists mean

**Refused** lists what the sandbox said no to:

- a file the program tried to read, write, create, remove or run (Landlock's and the seccomp
  filter's refusals, or Seatbelt's on macOS);
- a socket it wasn't allowed to open: a network socket without `network`, a Unix socket
  without `unix_sockets`;
- a host the network proxy refused, for a cant with an allow list;
- on macOS, a macOS service the program looked up (the pasteboard, LaunchServices), which no
  label can grant, and any other operation Seatbelt refused, in its own words
  (`system-info net.link.addr`, `iokit-open`).

A refusal you would get outside the sandbox too (a file only root may read) isn't listed:
that's the file's permissions, not the label. Not every refusal is a mistake in the label.
Many programs probe for files they can do without (`/proc/self/maps`, locale files), and a
denial of `~/.ssh` is the point. Each one is a question: does the program need this to do
its job?

**Unused** lists what the label grants and the run never touched:

- a path in `capabilities.fs` (`~/.local/share/mcp-memory: never used`), or a writable path
  that was only read (`granted for writing, only read`);
- a program in `capabilities.exec`, or a cant in `capabilities.cants` that never ran;
- `network` with no network socket opened, a host in the allow list never reached, and
  `unix_sockets` with no Unix socket opened.

The can's own files, its libraries and the files every program gets (`/dev/null`, the CPU
count) aren't the label's choice, so they're never listed. Neither are your own `--grant`s.

## The report

For a can (a published one, or a can directory), the findings are also kept as a report beside
it, like a scanner's: SARIF 2.1.0 from the tool `cant lint`, with refusals as warnings
(`refused-path`, `refused-socket`, `refused-host`, and on macOS `refused-service` and
`refused-other`) and unused grants as notes (`unused-grant`).
`cant inspect` shows the newest, and `cant scan --list` lists them all
([Scanning a can](scan-a-can.md#reading-the-reports)). A cant that runs this system's files
has no fixed contents to keep a report beside; its findings are only printed.

## How it works, and its limits

On Linux, `cant lint` starts `cant run` as its child and traces it with `ptrace`, from outside the
sandbox. The traced `cant` stops itself before it does anything, the tracer attaches, and
from then on every process and thread is followed. Nothing is recorded until the cant's program
starts: `cant`'s own setup isn't the label's business. Every other `cant run` stays as it
always is, with no tracer and no supervisor.

- It needs `ptrace` of one's own child: `kernel.yama.ptrace_scope` 0 or 1 (the default on
  most distributions), and a container that allows `ptrace` (Docker's default profile does on
  kernels from 4.8). With scope 2 or 3, `cant lint` says so and runs nothing.
- Linux on x86_64 or aarch64: the tracer reads those processors' registers. On other
  processors `cant lint` refuses.
- A traced program runs slower, which matters only for timing-sensitive programs. The cans
  CI's MCP tests take about a second more.
- What the program leaves running when it exits stays stopped, and is killed when `cant lint`
  ends.
- A cant started by this one (`capabilities.cants`) counts as run when one of its programs
  starts. Its own label is checked by linting it on its own.

## On macOS

There is no tracer on a Mac. The linted run's sandbox profile has macOS's sandbox (Seatbelt)
report every refusal and every use of a grant, each report tagged with a random word for this
run, and `cant lint` reads them from the system log with `log stream`. Only this run's
processes carry the tag, so other programs' sandbox reports never mix in. A marker before and
after the run tells lint exactly where its reports start and end. The program runs at full
speed, and `cant`'s own setup isn't reported.

- It needs an account that may read the system log with `log stream`: an administrator,
  as the first account on most Macs is. Otherwise `cant lint` says so and runs nothing.
- Paths are the real ones macOS checks: `/private/etc/hosts`, not `/etc/hosts`.
- Three things every program on a Mac touches through the system's loader are left out:
  `/dev/dtracehelper`, the syslog socket `/private/var/run/syslog`, and
  `/System/Volumes/Preboot/Cryptexes/Rosetta`.
- Refusals list more than on Linux: macOS services and operations such as
  `system-info net.link.addr` that Linux has no equivalent for. A `curl` without `network`,
  for example, shows the user and network-configuration services it asked for.
- A report the run made just before it ended can reach the log after the end marker (macOS
  logs through a buffer per processor), so lint reads on for half a second more.
