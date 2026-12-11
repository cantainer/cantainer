---
title: "Cantainer vs bubblewrap, Firejail and nsjail: namespace sandboxes"
description: >-
  bubblewrap, Firejail and nsjail build sandboxes from Linux namespaces. How they compare with
  Cantainer's Landlock and seccomp confinement and signed cans.
last_reviewed: 2026-12-11
---

# Cantainer vs bubblewrap, Firejail and nsjail

**Summary.** These three build a sandbox from Linux namespaces: a new mount namespace in which
only chosen paths exist, optionally new PID, IPC, network and user namespaces, and seccomp.
They can *hide* the host's files, which Landlock can't. Cantainer instead keeps the host's file
tree and has the kernel refuse every path that wasn't granted, which needs no namespaces for its
core and keeps paths, users and terminals as they are.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · bubblewrap 0.11.1 (0.13.1 current), Firejail 0.9.72
(0.9.82.2 current) tested; nsjail 3.6 read, not run ([methodology](methodology.md)).*

## bubblewrap

[bubblewrap](https://github.com/containers/bubblewrap) (`bwrap`) is the low-level sandbox under
Flatpak, and under the Linux sandboxes of Anthropic's sandbox-runtime, Claude Code and the Codex
CLI. Its README is explicit: it "is not a complete, ready-made sandbox with a specific security
policy"; the protection "is entirely determined by the arguments passed to bubblewrap". It uses
unprivileged user namespaces; setuid builds were removed in 0.12.0.

| | bubblewrap | Cantainer |
|---|---|---|
| Mechanism | mount namespace on a tmpfs root, bind mounts; optional user, PID, IPC, network, UTS namespaces; seccomp filters you supply | Landlock and seccomp; namespaces only for host allow lists and read-only package trees |
| Needs | unprivileged user namespaces (restricted by default on Ubuntu 24.04+ unless an AppArmor profile allows them) | Landlock ABI 3 (Linux 6.2) |
| Policy | the command line | a manifest per program, plus files named on the command line |
| Files | only what you mount exists | host paths; only granted ones open |
| Network | `--unshare-net`: loopback only | off, on, or a host allow list |
| Packaging, signing | none | cans, Sigstore verification, approval |
| Startup, measured here | 2.0 ms | 1.5 ms |

Side by side, tested:

=== "bubblewrap"

    ```console
    $ bwrap --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib \
        --symlink usr/lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp \
        --ro-bind "$PWD/notes.txt" /work/notes.txt --chdir /work \
        --unshare-all --die-with-parent --new-session cat notes.txt
    meeting notes
    ```

    In that sandbox `~/.ssh` doesn't exist, and `curl https://example.com` fails: `Could not
    resolve host`.

=== "Cantainer"

    ```console
    $ cant run cat notes.txt
    meeting notes
    ```

    `~/.ssh` exists but can't be opened; `cant run curl https://example.com` fails the same way.

**Choose bubblewrap** to build your own sandbox with full control of the filesystem view, or
when paths must be invisible. **Choose Cantainer** for declarative per-program rights, file
grants from the command line, protected paths and attenuation, without user namespaces.

## Firejail

[Firejail](https://github.com/netblue30/firejail) is "an SUID sandbox program" using "Linux
namespaces, seccomp-bpf and Linux capabilities", with Landlock support marked experimental. It
ships profiles for over 900 applications (its README; its documentation page says over 1000),
and 0.9.82 added profiles for Claude and LLM agents.

| | Firejail | Cantainer |
|---|---|---|
| Privileges | setuid root | none |
| Policy | profiles shipped with Firejail, or options | a manifest per program, shipped in its can |
| Files | whitelists and blacklists, private directories, overlays | Landlock grants; protected paths |
| Network | `--net=none`, its own network namespaces | off, on, or a host allow list |
| Startup, measured here | 32 ms | 1.5 ms |

Side by side, tested, in a directory under your home:

```console
$ cd ~/project
$ firejail --quiet --noprofile --whitelist="$PWD/notes.txt" cat notes.txt
meeting notes
$ firejail --quiet --noprofile --whitelist="$PWD/notes.txt" cat ~/.ssh/id_rsa   # No such file or directory
$ firejail --quiet --noprofile --net=none curl https://example.com               # no network
```

A whitelisted path inside your home directory hides the rest of it. The same command with
`notes.txt` in `/tmp` left `~/.ssh/id_rsa` readable: whitelisting a file in `/tmp` doesn't
hide your home directory. A profile, not `--noprofile`, is how Firejail is meant to be used.

**Choose Firejail** for desktop applications that already have a profile. **Choose Cantainer**
when a setuid binary isn't acceptable, or when the grants should follow the files you name.

## nsjail

[nsjail](https://github.com/google/nsjail) isolates processes with namespaces, cgroups,
resource limits and seccomp policies written in Kafel, configured by protobuf or JSON files or
flags, with modes for a single run, re-runs, `execve` and one jail per TCP connection. It suits
services and untrusted workloads that need strong, configurable isolation and resource
limits, such as judges and network services. It wasn't run for these pages. Cantainer is
narrower: per-program manifests for command-line tools, no resource limits.

## Where they overlap

All of them confine unmodified binaries without changing them, and all can deny the network and
keep a program away from your credentials. None of the three packages or signs programs.

## Limits on each side

- Namespace sandboxes need user namespaces (bubblewrap, nsjail) or setuid (Firejail).
  "Everything mounted into the sandbox can potentially be used to escalate privileges"
  (bubblewrap's README).
- Cantainer can't hide that a path exists, has no resource limits, and is experimental
  ([known limitations](../security/index.md#known-limitations)).

## References

- [bubblewrap](https://github.com/containers/bubblewrap),
  [releases](https://github.com/containers/bubblewrap/releases) (0.13.1)
- [Firejail](https://github.com/netblue30/firejail),
  [releases](https://github.com/netblue30/firejail/releases) (0.9.82.2),
  [documentation](https://firejail.wordpress.com/documentation-2/)
- [nsjail](https://github.com/google/nsjail), [releases](https://github.com/google/nsjail/releases) (3.6)
- Cantainer: [architecture](../architecture/index.md), [security](../security/index.md)
