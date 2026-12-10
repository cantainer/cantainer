---
description: >-
  A tutorial: run a program as a cant, see what it is refused and why, grant files from the
  command line, and write a manifest for a program of your own.
---

# Your first cant

This tutorial takes about ten minutes. You run programs as cants, see what they are refused,
and write a manifest for a program that has none. You need `cant` [installed](install.md) on a
machine where `cant check` ends with `ok: cants can run here`.

## 1. Run a built-in cant

`cant` ships manifests for common tools. `cant list` shows them:

```console
$ cant list
agent-sh     A shell for AI agents: the current directory, tools only as cants built in
cat          Concatenate files to standard output                         built in
curl         Transfer a URL (no network access)                           built in
git          Version control, confined to the current directory, offline  built in
grep         Search files for a pattern                                   built in
vim          Edit the files named on the command line, and only those     built in
...
```

Run one the way you'd run the program, with `cant run` in front:

```console
$ echo "meeting notes" > notes.txt
$ cant run cat notes.txt
meeting notes
```

`cat` read `notes.txt` because you named it. Its manifest says that `cat`'s operands are files
to read, so each file on the command line is granted, and nothing else is. This is the
**powerbox**: the command line is the permission.

## 2. See what it may touch

`--explain` prints the policy a run would get, without running anything:

```console
$ cant run --explain cat notes.txt
cant:         cat (built in)
program:      /usr/bin/cat
argv:         cat notes.txt
network:      denied
unix sockets: denied
env:          LANG, LC_*
files:
  r    /home/you/notes.txt                              argument 1
  rx   /usr/bin/cat                                     executable
  rx   /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2   library
  r    /usr/lib/x86_64-linux-gnu/libc.so.6              library
  rw   /dev/null                                        runtime
  r    /etc/ssl/certs                                   runtime
  ...
  everything else: denied
```

Each line says why the path is there: an argument you named, the program and its libraries
(found by reading the ELF file, without running it), or the small runtime base every program
needs (devices, locales, time zones, CA certificates, the CPU count). Everything else is
denied by the kernel.

## 3. Get refused

Some paths are **protected**: no manifest and no argument can grant them.

```console
$ cant run cat ~/.ssh/known_hosts
cant: cat can't read ~/.ssh/known_hosts (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/known_hosts:r cat ...
$ echo $?
125
```

`cant` refused before starting `cat`, and exited with 125, the status it uses for its own
refusals (the program's own statuses pass through unchanged). The message says how to allow it
for this one run: `--grant PATH:r`. A grant on the command line is the only way to reach a
protected path such as `~/.ssh`, `~/.aws` or `~/.gnupg`.

The network is off unless a manifest turns it on:

```console
$ cant run curl -sS https://example.com
curl: (6) Could not resolve host: example.com
```

Here `cant` didn't refuse anything itself: it started `curl`, and the kernel denied the
connection, so `curl` reports its own error. The `curl-net` cant is the one with network
access.

## 4. Write a manifest

`sort` has no built-in manifest. `cant new` writes one that denies everything:

```console
$ cant new sort
wrote /home/you/.config/cantainer/cants/sort.toml
It denies everything. Edit it, then check a run with: cant run --explain sort ARGS...
```

The file explains each field. As written, `sort` can't read the file you give it, because its
operands are declared as `"none"` (not files):

```console
$ printf "pear\napple\n" > fruit.txt
$ cant run sort fruit.txt
sort: cannot read: fruit.txt: Permission denied
```

Declare that operands are files to read. In `~/.config/cantainer/cants/sort.toml`:

```toml
[args]
operands = "r"
```

```console
$ cant run sort fruit.txt
apple
pear
```

`sort -o out.txt` would write a file, so it is still refused until the option is declared too:

```console
$ cant run sort -o out.txt fruit.txt
sort: open failed: out.txt: Permission denied
```

```toml
[args.options]
"-o" = "rw"
```

Now `-o out.txt` grants `out.txt`, read-write, and only it. The same pattern covers most
command-line tools: say which arguments are files and how they're used, add the few fixed paths
the program reads (`fs.ro`), and nothing else. The [manifest reference](../reference/manifest.md)
lists every field, and [Sandboxing a command-line tool](../guides/write-a-manifest.md) goes
further.

## What you have now

- `cant run NAME ARGS...` runs a program with only what its manifest and your command line
  grant.
- `--explain` shows that policy; `--grant PATH:ACCESS` adds a path for one run.
- Manifests in `~/.config/cantainer/cants/` are yours; they take precedence over
  `/etc/cantainer/cants/` and the built-in ones. `cant show NAME` prints any manifest, for
  example to copy and change a built-in one.

Next: [your first can](first-can.md), a program packed with its libraries and its manifest.
