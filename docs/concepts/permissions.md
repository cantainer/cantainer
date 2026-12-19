---
description: >-
  What a cant may do and how each right is granted: files and the powerbox, protected paths, network and host allow lists, sockets, exec and environment.
---

# Permissions

A cant starts with nothing. Every right comes from one of four places, and `cant run --explain`
shows which one granted each path:

| Source | Example | Shown as |
|---|---|---|
| The manifest | `fs.ro = ["/usr/share/vim"]` | `manifest` |
| The command line | `cant run vim notes.txt` | `argument 1` |
| A grant for one run | `cant run --grant ~/.aws/config:r aws ...` | `--grant` |
| What every program needs | the program, its libraries, `/dev/null`, locales | `executable`, `library`, `runtime` |

## Files

**Fixed paths** come from the manifest: `fs.ro` (read), `fs.rw` (read and write) and
`fs.ensure_dirs` / `fs.ensure_files` (created before the run if missing). Paths are absolute,
start with `~/`, or use `$CWD`, the directory `cant` runs in. A directory grants everything
beneath it.

**Files you name** are granted through the manifest's `[args]` table: `operands = "r"` says the
non-option arguments are files to read, `"rw"` to read and write, `"none"` that they're not
files; `[args.options]` does the same for options that take a value (`"-o" = "rw"`). Only the
paths actually on the command line are granted. Parsing follows getopt conventions, and anything
`cant` can't interpret fails closed: the file isn't granted. The
[manifest reference](../reference/manifest.md#args-the-powerbox) has the details.

**Protected paths** can't be reached through a manifest or an argument, only with `--grant`:

- **no access:** credentials (`~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`, `~/.kube`,
  `~/.docker`, `~/.netrc`, `~/.config/gh`, package registry tokens, ...), password stores and
  keyrings, browser profiles and shell histories;
- **read-only:** what runs code later or records what cants did: shell startup files,
  `~/.gitconfig`, `~/.local/bin`, editor configs, systemd user units, and Cantainer's own
  configuration, sessions and store.

They follow `XDG_CONFIG_HOME` and the other XDG variables. A grant that *contains* one, such as
`$CWD` when you run from your home directory, is refused too. The full list is in the
[manifest reference](../reference/manifest.md#protected-paths).

**What Landlock can't hide.** A cant can't open or list what it isn't granted, but it can learn
that a path exists, its size and its timestamps (`stat`). And Landlock grants follow the path a
file is opened by: an existing hard link to a protected file inside a granted directory is
reachable.

## Projects: writing where code runs later

Some cants must write your project (`git`, `cargo`, `agent-sh`). A write to `.git/hooks`,
`.git/config`, `.envrc` or `.vscode/tasks.json` doesn't harm anything during the run, but the
planted file runs later, outside any sandbox, with your rights. Cantainer handles this in two
ways:

- **`$CWD/*`** in `fs.rw` grants every entry in the directory except `.git`, `.envrc`,
  `.vscode`, `.idea` and `.githooks`, which stay read-only. The built-in `cargo` uses it.
- **Sessions.** Cants that may write those files run under a supervisor that compares them
  before and after the run and reports changes: `cant verify` lists them, `cant diff` shows
  them, `cant revert` puts them back and `cant keep` accepts them. Nothing is reverted
  automatically. [Agents](../agents/index.md#noticing-planted-files-sessions) explains the
  workflow and its limits. On macOS, whose disks ignore case by default, a file the session
  watches is found whatever case it was written in (`.ENVRC` is the `.envrc` direnv loads).

`node_modules` and `.venv` trees made of hard links to a shared store (pnpm, Bun, uv) are mounted
read-only for such cants where user namespaces work, so a cant can't change a package every
other project shares.

## The network

| Manifest | What the cant gets |
|---|---|
| `network = false` (the default) | No IP sockets at all: seccomp refuses to create them. |
| `network = true` | Any host, any port. |
| `network = { allow = ["api.github.com", "*.example.com:8443"] }` | Only those hosts and ports. |

A cant with an allow list runs in its own user and network namespace, where the only way out is
a proxy run by `cant` that checks each host by name before any DNS lookup. `HTTPS_PROXY` is set
for the program. Anything else is refused, and the refusal says how to allow a host for one run
(`--allow-host`). Hosts only you know (a company's server) can also come from a URL argument or
a variable the label names (`allow_env = ["GITHUB_HOST"]`). A manifest's own entries never
reach private addresses; hosts you name may, and loopback needs `--allow-loopback`.

Where the namespace can't be made (Ubuntu without Cantainer's AppArmor profile, Docker's default
seccomp profile), `cant run` limits the cant to the list's **ports** only, to any host, and says
so on every run; `canx` refuses instead. [Using cans](../guides/using-cans.md#the-network) has the
details, and [Install](../getting-started/install.md#network-allow-lists-apparmor-and-docker) how
to enable it.

On macOS there is no namespace to make, and hosts are enforced on every Mac: the proxy listens on
this machine's loopback, and the cant's sandbox profile allows connections to its port and
nothing else, not even name lookups. A program that ignores `HTTPS_PROXY` gets no network at all,
never a direct one. [Requirements](../getting-started/requirements.md#macos-experimental) lists
how this differs from Linux.

## Unix sockets

`unix_sockets = false` (the default) refuses to create Unix domain sockets, which shuts out the
Docker socket, SSH agents, D-Bus and other local services. `unix_sockets = true` allows them;
on kernels with Landlock ABI 9 a cant can then connect only to socket paths it is granted.

## Running other programs

`exec = ["sh", "/usr/bin/make"]` lists programs a cant may start. They run with the cant's own
rights, and need their own files granted. To run another **cant**, with its own manifest, list
it in `capabilities.cants = ["grep"]`: that adds what `cant run grep` needs (its grants, program
and libraries, and the `cant` executable). The nested cant gets the intersection of what the
parent holds and what its own manifest declares, so it can never gain a right. A cant not listed
can't be run inside.

## Environment variables

Everything not listed in `[env] pass` is removed, so tokens in your shell don't leak into a
program that doesn't need them. `LD_*` never passes. `[env] set` sets fixed values. Variables a
can receives are marked with `!` in `cant inspect`, because a token in a variable goes wherever
the cant's network allows.

## The runtime base

Every cant can read what nearly every program needs, so manifests don't repeat it:

- `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` and the cant's own
  terminal (`/dev/tty`);
- locales, time zones, terminfo, `/etc/ld.so.cache`;
- the host's public CA certificates (`/etc/ssl/certs` and where its entries point), so TLS works,
  but not `/etc/ssl/private`;
- the CPU count and topology (`/sys/devices/system/cpu/{online,possible,present}` and each
  `cpuN/topology`), so programs pick the same thread count as outside. Not `/proc/stat` or
  `/proc/cpuinfo`.

`--explain` lists the runtime base for each run.
