---
description: >-
  How Cantainer works: executable-level isolation with Landlock and seccomp, cants and cans,
  manifests, the powerbox, attenuation, and why there is no daemon.
---

# How Cantainer works

On a normal Linux system, every program you run can do anything you can: read your SSH keys,
talk to the network, start any other program. Containers solve a different problem: they
isolate a whole environment, and a tool you run inside one still gets everything in it.
Cantainer isolates **one executable at a time**, with exactly what it needs.

## The words

**cant**
:   One program running in the sandbox: an ordinary executable plus a **manifest**, a short
    TOML file that declares what it may read, write, run and reach. `cant` ships manifests for
    common tools, and you can write your own.

**can**
:   A cant packed for distribution: the program, its libraries and runtime, its manifest and an
    SBOM, in one OCI artifact identified by a digest. [Cans and trust](cans-and-trust.md)
    explains them.

**label**
:   What a can's manifest says it may do, shown in plain words by `cant inspect` and asked
    about before the first run.

**`cant`, `canx`**
:   The command-line tool, and the same tool under another name for running published cans
    (`canx server-memory`).

## What happens on `cant run`

```mermaid
flowchart LR
    A["cant run grep -n TODO main.rs"] --> B["read the manifest"]
    B --> C["build the policy:<br/>program + libraries,<br/>manifest paths,<br/>files on the command line"]
    C --> D["Landlock ruleset<br/>(deny everything else)"]
    D --> E["seccomp filters"]
    E --> F["exec grep"]
```

1. **Resolve the manifest** by name (`~/.config/cantainer/cants/`, then `/etc/cantainer/cants/`,
   then the built-in ones), by path, or from a can.
2. **Build the policy.** The executable, its dynamic loader and libraries (found by reading the
   ELF headers, without running anything), the paths the manifest declares, the files you named
   on the command line, and a small runtime base every program needs (`/dev/null`, locales,
   time zones, CA certificates, the CPU count).
3. **Restrict itself.** `cant` applies a [Landlock](https://docs.kernel.org/userspace-api/landlock.html)
   ruleset that denies every other path, and seccomp filters that refuse sockets when there's
   no network, and interfaces programs rarely need but exploits often use (`ptrace`,
   `io_uring`, `bpf`, user namespaces, keystroke injection into the terminal).
4. **`exec` the program.** `cant` replaces itself with the program, so no process stays behind:
   exit codes, signals, pipes and the terminal behave as they do without `cant`, and starting
   costs about a millisecond.

The restrictions are the kernel's, and they are inherited by everything the program starts.
Nothing can lift them from inside.

Two kinds of cant keep a small supervisor instead of plain `exec`: cants that may write your
project (`git`, `cargo`, `agent-sh`), so `cant` can report changes to files that run code later
(hooks, `.envrc`, editor tasks), and cants limited to named hosts, which run behind a filtering
proxy. [Permissions](permissions.md) covers both.

## The ideas that make it different

**The executable is the unit.** Not an application, not an environment. `git` and `curl` in the
same shell get different rights.

**The command line is the permission.** A manifest declares which arguments are files and how
they're used. `cant run vim notes.txt` grants vim `notes.txt`, read-write, and nothing else:
you already said which file you meant by typing it. There are no prompts and no "allow all".
This idea is called a *powerbox*.

**Secrets are protected by default.** `~/.ssh`, `~/.aws`, `~/.gnupg`, browser profiles and
other credentials can't be granted by any manifest or argument, only by an explicit `--grant`
on the command line, and shell startup files and Cantainer's own configuration stay read-only.

**Rights only shrink.** When a cant runs another cant, the child gets at most what both the
parent holds and the child declares. The kernel enforces it: Landlock rulesets stack, so a
child can't regain what its parent lost.

**Unmodified binaries.** Nothing is recompiled or repackaged. `cant run` works on the programs
already installed, and a can carries the same native binaries with their libraries.

**No daemon, no root.** `cant` is one static binary. It uses user namespaces only for host
allow lists and read-only package trees, and runs without them elsewhere.

## What it isn't

- **Not a container runtime.** There is no image, no separate filesystem, no process or network
  isolation beyond what a cant's manifest declares. A cant sees your real files, and only the
  ones it is granted.
- **Not a VM.** The kernel is shared. A kernel exploit escapes the sandbox.
- **Not audited.** Cantainer is experimental. The [security page](../security/index.md) says
  what it protects against and what it doesn't.
