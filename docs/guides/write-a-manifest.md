---
description: >-
  How to sandbox a Linux command-line tool: write its manifest, declare which arguments are
  files, add the paths it always needs, and debug what it's refused.
---

# Sandboxing a command-line tool

This guide writes a manifest for a tool that has none, step by step, and shows how to find what
it needs. [Your first cant](../getting-started/first-cant.md) is the short version; the
[manifest reference](../reference/manifest.md) lists every field. The examples use a made-up
tool, `mytool`.

## Start from nothing

```sh
cant new mytool     # writes ~/.config/cantainer/cants/mytool.toml
```

`cant new` finds the program in the system's bin directories (`/usr/local/bin`, `/usr/bin`,
`/bin` and the `sbin` ones); give an absolute path for one elsewhere. It writes a commented
manifest that denies everything: no files, no network, no other programs, and only `LANG`,
`LC_*` and `TERM` in the environment. Every field has a comment.

## 1. Say what its arguments are

Most of what a tool touches is named on its command line. Declare it in `[args]`:

```toml
[args]
operands = "r"          # positional arguments are files to read

[args.options]
"-o" = "rw"             # an option whose value is a file to write
"--output" = "rw"
"--config" = "r"
"-n" = "value"          # an option that takes a value that isn't a file
```

Options that take a value must be listed, even when the value isn't a file (`"value"`), so that
`cant` knows the next argument belongs to the option. A tool whose first operand isn't a file
(grep's pattern) uses `value_operands = 1`. Anything `cant` can't interpret fails closed: the
file isn't granted, and the tool reports "Permission denied".

## 2. Add the paths it always needs

Run it, and see what it's refused:

```sh
cant run mytool data.json
```

When a tool fails on a path you didn't name, that path belongs in the manifest:

```toml
[capabilities]
fs.ro = ["/usr/share/mytool", "~/.config/mytool"]   # data and config it reads
fs.rw = ["~/.cache/mytool"]                          # a cache it writes
fs.ensure_dirs = ["~/.cache/mytool"]                 # created if missing, before the run
```

Grant the narrowest path that works: a file rather than its directory, read rather than write.
`$CWD` grants the directory you run `cant` in, for tools that work on a project.

`strace` shows exactly which paths a tool opens, when its own errors don't say:

```sh
strace -f -e trace=%file -o trace.txt cant run mytool data.json
grep -E 'EACCES|EPERM' trace.txt
```

## 3. Network, sockets, other programs

```toml
[capabilities]
network = false                       # or true, or { allow = ["api.example.com"] }
unix_sockets = false
exec = []                             # programs it may start, e.g. ["git"]
cants = []                            # other cants it may run, e.g. ["grep"]
```

Prefer a host list to `network = true`: the tool then reaches those hosts only
([the network](../concepts/permissions.md#the-network)). Tools that shell out (`sh -c ...`)
need `exec = ["sh"]` and whatever the shell runs.

## 4. Environment

```toml
[env]
pass = ["LANG", "LC_*", "TERM", "MYTOOL_COLORS"]
set = { MYTOOL_NO_UPDATE_CHECK = "1" }
```

Only listed variables reach the tool. Don't pass tokens unless the tool needs them, and then
limit its network.

A tool that makes TLS connections with the system's OpenSSL needs `HOME` on Ubuntu 26.04:
OpenSSL's certificate revocation check (upki) looks for a per-user configuration there, and
without `HOME` it reads `/etc/passwd`, which a cant can't, so every certificate fails to verify
(`curl: (60) ... unspecified certificate verification error`). Pass `HOME`, or set it to a
directory that doesn't exist, as the built-in `curl` does: `set = { HOME = "/nonexistent" }`.

## 5. Check the result

```sh
cant run --explain mytool data.json   # the full policy, without running
cant inspect mytool                    # the manifest, the binary, its digest, its rights
```

`--explain` lists every path with the reason it's there (`manifest`, `argument 1`,
`executable`, `library`, `runtime`). If a path appears that you didn't expect, the manifest is
wider than it should be.

## Changing a built-in manifest

Copy it and edit the copy; yours takes precedence:

```sh
cant show git > ~/.config/cantainer/cants/git.toml
```

`/etc/cantainer/cants/` does the same for every user on the machine.

## Debugging a denial

1. **`cant:` at the start of the message, exit status 125**: `cant` refused before starting
   the program, and the message says why (a protected path, a grant containing one, an unknown
   cant) and, where possible, how to allow it.
2. **The program's own error ("Permission denied", "Could not resolve host")**: the kernel
   refused an operation. `--explain` shows whether the path or network was granted.
3. **A plugin or helper that won't load**: libraries loaded with `dlopen` and programs a tool
   runs aren't discovered automatically. Grant their files (`fs.ro`) or list them in `exec`.

Once it works, consider [packing it as a can](../getting-started/first-can.md) so it runs the
same elsewhere.
