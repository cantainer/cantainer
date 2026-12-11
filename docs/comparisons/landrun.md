---
title: "Cantainer vs landrun: Landlock sandboxes for commands"
description: >-
  landrun runs commands under Landlock rules given as flags. Cantainer adds seccomp, host allow
  lists, manifests, protected paths and signed cans.
last_reviewed: 2026-12-11
---

# Cantainer vs landrun

**Summary.** [landrun](https://github.com/Zouuup/landrun) is a small Go tool that runs a command
under Landlock: "No root. No containers." You list what the command may read, write, execute
and connect to as flags; everything else is denied. Cantainer uses Landlock the same way, and
adds a seccomp filter, per-program manifests, files granted from the command line, host-level
network allow lists, and cans for distribution.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · landrun 0.1.15 tested (Ubuntu package; 0.2.0 current)
([methodology](methodology.md)).*

## At a glance

| | landrun | Cantainer |
|---|---|---|
| Mechanism | Landlock only | Landlock and seccomp; namespaces for host allow lists |
| Kernel | 5.13+; TCP rules 6.7+; UDP rules 7.2+ (ABI 10) | 6.2+ (ABI 3); TCP port rules 6.7+ |
| Rights declared by | flags: `--ro`, `--rox`, `--rw`, `--rwx`, `--connect-tcp`, `--bind-tcp`, `--connect-udp`, `--unix`, `--env` | a manifest per program, plus files named on the command line |
| Default | maximum restriction | nothing of yours but the manifest's paths |
| Network | by port, TCP and UDP | off; on; or a host allow list |
| Environment | none passed unless `--env` | the manifest's `[env] pass` list, plus `set` |
| Unix sockets | per path with `--unix` (ABI 9) | `unix_sockets = true`; refused by seccomp otherwise |
| Credentials | whatever you don't grant | protected paths (`~/.ssh`, `~/.aws`, …) that no manifest can grant |
| Older kernels | `--best-effort` runs with what the kernel supports, and without Landlock unsandboxed, with a warning | refuses to run below ABI 3; degrades only host allow lists, with a warning |
| Distribution, signing | release binaries with GitHub attestations; no program packaging | cans, Sigstore verification, approval |
| Startup, measured here | 1.6 ms | 1.5 ms |

## Side by side

Tested.

=== "landrun"

    ```console
    $ landrun --rox /usr --ro /lib,/etc --ro "$PWD/notes.txt" cat notes.txt
    meeting notes
    $ landrun --rox /usr --ro /lib,/etc --ro "$PWD/notes.txt" cat ~/.ssh/id_rsa   # Permission denied
    $ landrun --rox /usr --ro /lib,/etc curl https://example.com                 # fails: Could not resolve host
    ```

=== "Cantainer"

    ```console
    $ cant run cat notes.txt
    meeting notes
    $ cant run cat ~/.ssh/id_rsa          # refused: protected path
    $ cant run curl https://example.com   # no network
    ```

    The `cat` and `curl` cants are built in; their manifests say what each may touch
    (`cant show cat`), so the command line names only the work.

## Where they overlap

Both are unprivileged Landlock sandboxes that run unmodified binaries with about a millisecond of
overhead and deny by default.

## Differences and trade-offs

- **Flags or manifests.** landrun needs the full list each time (or a wrapper script).
  Cantainer keeps it in a manifest per program and grants the files you name: `cant run vim
  notes.txt` grants `notes.txt`.
- **System calls.** landrun relies on Landlock alone. Cantainer also blocks IP sockets without
  network rights, Unix sockets without socket rights, `ptrace`, `io_uring`, `bpf`, namespace
  creation, `TIOCSTI` and more ([security](../security/index.md)).
- **Network.** landrun allows ports, on any host, and can restrict UDP on 7.2+. Cantainer
  allows hosts where user namespaces work; it limits only ports where they don't (with a
  warning), and doesn't limit UDP in that case.
- **Fail-open option.** landrun's `--best-effort` can run unsandboxed; Cantainer has no such
  mode.
- **Packaging.** landrun doesn't package programs; cans carry the program, its libraries and its
  rights.

## Limits on each side

- landrun's README notes that Multipath TCP isn't restricted (Go uses MPTCP for `net.Listen`
  by default since 1.24) and that files opened before sandboxing stay usable.
- Cantainer shares the second limit (inherited file descriptors), can't hide paths, and is
  experimental.

## When to choose which

- **landrun:** a quick, explicit sandbox for one command or a systemd service; UDP port rules;
  kernels down to 5.13; no other tooling.
- **Cantainer:** the same tool run often with the same rights; tools and MCP servers you
  distribute; host allow lists; seccomp.

## References

- [landrun README](https://github.com/Zouuup/landrun),
  [releases](https://github.com/Zouuup/landrun/releases) (0.2.0)
- [Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html)
- Cantainer: [permissions](../concepts/permissions.md), [security](../security/index.md)
