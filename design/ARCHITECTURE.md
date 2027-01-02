# Architecture

This document records how Cantainer works, the decisions behind it, and the alternatives we
rejected. Update it when a decision changes.

## Crates

```
cantainer      `cant` binary: argument parsing, manifest lookup, output; watched cants
               (watch.rs: snapshots, session.rs: cant diff/revert/keep/log/verify,
               supervise.rs: the supervisor).
  ├─ cant-manifest   TOML types and strict validation. No I/O except reading the file.
  ├─ cant-policy     What is allowed: access model, powerbox, protected paths, attenuation,
  │                  building a Policy from manifest + command line. Pure logic plus path
  │                  canonicalization; fully unit-tested, portable.
  ├─ cant-launch     How it is enforced: ELF library resolution, Landlock, seccomp, exec
  │                  (and a can's start through its own loader). Linux-only internals.
  ├─ cant-store      Content digests and FsStore, the verified content-addressed store.
  ├─ cant-pack       Cans: the tree format and its validation, the OCI layout, packing,
  │                  installing into the store.
  └─ cant-registry   Cans through OCI registries: push, pull (oci-client, rustls + ring).
```

The split keeps the security decisions (`cant-policy`) separate from the kernel mechanics
(`cant-launch`). The policy code can then be tested exhaustively, including property tests,
without a sandbox-capable kernel, and the launcher stays small enough to audit.

## The run path

```
cant run vim notes.txt
  1. locate manifest      ~/.config/cantainer/cants/vim.toml, /etc/cantainer/cants/vim.toml,
                          then the built-in vim manifest
  2. validate             cant-manifest (strict; all problems reported)
  3. build policy         cant-policy::build
       --grant paths      (unlock protected paths explicitly)
       executable         rx on its canonical path
       manifest fs/exec   resolved (~, $CWD), canonicalized; missing paths skipped
       powerbox           files named in argv per [args]; refused if protected
  4. plan                 cant-launch::plan
       ELF interpreter + shared libraries (+ exec targets' libraries)
       runtime base (ld.so.cache, locale, terminfo, CPU count, /dev/null, /dev/tty, ...)
       attenuation against CANT_POLICY if nested; filtered env; argv
  5. --explain?           print plan.effective and stop
  6. enforce              create pending rw files → Landlock restrict_self → seccomp
  7. execve               the program replaces cant; exit status, signals, TTY are its own
```

## Decisions

### Enforcement: Landlock + seccomp, no namespaces

Landlock gives unprivileged, path-based access control that is inherited across `exec` and can
only be tightened. seccomp covers what Landlock does not. Together they need neither root nor
user namespaces, and they add about 1.4 ms to a launch (see CONTRIBUTING.md, "Startup benchmark").

*Rejected:* mount namespaces with bind mounts (bubblewrap-style). They need user namespaces,
which Ubuntu 24.04 restricts for unprivileged users by default. They also add startup cost and
complicate TTY and job control. Namespaces remain an option for features Landlock can't express,
such as hiding paths entirely.

### No supervisor: `cant` execs the program (except for watched cants)

`cant` restricts itself and calls `execve`. Nothing stays behind, so exit codes, signals,
job control (`^Z`) and the terminal behave exactly as without `cant`. The one exception is a
**watched** cant (one that may write the project directory), which runs under a supervisor; see
"Project directories" below.

*Consequence:* Landlock returns `EACCES` without telling an unprivileged process which path was
refused, so `cant` can't print a branded message for denials that happen at runtime. Branded
messages (`cant: cat can't read ~/.ssh/id_rsa (...)`) cover pre-launch refusals; runtime denials
appear as the program's own "Permission denied". `--explain` shows the policy.

*Rejected:* staying as a parent process to print hints after failures. That means signal
forwarding and process-group handling for little gain, since the parent still doesn't know which
path was refused.

`cant` uses exit status 125 for its own refusals and errors (like `env` and container
runtimes), 126 if the program can't be executed, and 127 if it isn't found.

### Protected paths

Landlock rules can only add access; there are no deny rules. Granting `~` would therefore expose
`~/.ssh`. `cant-policy` keeps a built-in list of secrets (no access) and persistence points
(read-only). It refuses any implicit grant (manifest or command-line file) that is, is inside, or
contains one of them, even if the path doesn't exist yet. Symlinks are resolved first, so
`ln -s ~/.ssh/id_rsa x; cant run cat x` is refused too. Only `--grant PATH` unlocks a protected
path, and only for the access it names.

This is also what makes the demo's `cant run cat ~/.ssh/id_rsa` fail even though `cat` declares its
operands readable: the command line is the permission, except for paths a user would never mean
to hand over implicitly.

*Rejected:* only granting command-line paths under the current directory. That is simpler, but it
breaks `cat /etc/os-release` and doesn't stop a manifest's own grants from covering secrets.

### Network: seccomp first, Landlock second, no network namespace

`network = false` is enforced by a seccomp rule that refuses `socket()` for every non-Unix address
family. That covers TCP, UDP (so DNS fails, which is what you see from curl), raw and netlink
sockets, on every kernel. When the kernel's Landlock ABI is ≥ 4, Landlock TCP bind/connect rules
are added as a second layer. Below ABI 4, `cant` prints a note that only seccomp applies.

*Rejected:* falling back to a network namespace, as the original brief suggested. The seccomp
rule already blocks everything a namespace would, without user namespaces. The fallback would
never be needed.

### Unix sockets are a separate capability

Landlock before ABI 9 can't stop `connect()` to a pathname Unix socket, so a cant with network off
could still talk to `docker.sock`, D-Bus or ssh-agent. `unix_sockets = false` (the default) makes
seccomp refuse `socket(AF_UNIX)`. `socketpair()` stays allowed because it creates no reachable
endpoint. On newer kernels Landlock also scopes abstract Unix sockets (ABI 6), and pathname socket
connects (ABI 9) are added best-effort.

### seccomp baseline

The baseline is a deny list on top of Landlock, not an allow list, so unmodified programs work.
It refuses:

- debugging and cross-process memory access: `ptrace`, `process_vm_*`;
- kernel and system state: modules, kexec, reboot, swap, clocks, `syslog`, `acct`, `quotactl`;
- large attack surface: `bpf`, `perf_event_open`, `userfaultfd`, keyrings, and `io_uring`
  (it can open files and sockets without the syscalls filtered here);
- namespaces and mounts: `unshare`, `setns`, `mount` and the new mount API, `pivot_root`,
  `chroot`, and `clone` with any `CLONE_NEW*` flag;
- file handles: `open_by_handle_at`, `name_to_handle_at`;
- path-based metadata changes, which Landlock does not control: `chmod`, `fchmodat(2)`,
  `chown`/`lchown`/`fchownat`, `*setxattr`/`*removexattr` on paths, `utime(s)`, `futimesat`, and
  `utimensat` with a path. The fd-based variants stay allowed because they need a file the cant
  could already open. vim and git work with this.
- terminal injection: `ioctl(TIOCSTI)` and `ioctl(TIOCLINUX)`.

**`chmod_by_path`.** GNU ld writes a program and then sets its executable bit with
`chmod(path)`. Rust links with it on aarch64 (rust-lld on x86_64 since 1.90), and gcc links C
programs with it everywhere, so inside a cant every build script came out without the
executable bit (found by the first 0.0.2 release build on arm64). Manifests that run linkers
(`cargo`, `cargo-net`) declare `capabilities.chmod_by_path = true`, which lets path-based chmod
through unless the mode has setuid, setgid, sticky or other-write bits; seccomp checks the mode
argument. Group write is allowed because Ubuntu's default umask for users with a private group
is 002, and GNU ld then asks for 0775. Nested cants get it only if every level has it.

Rejected:

- **Allowing it for every cant**: weakens every cant to fix linkers.
- **Forcing lld in the cargo cant**: not installed everywhere, and gcc links C programs with
  GNU ld anyway.
- **Making chmod pretend to succeed** (`SECCOMP_RET_ERRNO` with 0): the file still lacks the
  executable bit.

`clone3` returns `ENOSYS`: its flags are in memory seccomp can't read, and glibc falls back to
`clone`, whose flags *can* be checked. On x86_64, a hand-written guard filter refuses x32 syscall
numbers (`nr ≥ 0x40000000`). They share the x86_64 audit arch, and seccompiler only checks the
arch, so a number-based deny list wouldn't see them otherwise.

### Minimum Landlock ABI 3

Below ABI 3 (Linux 6.2), `truncate` isn't controlled, so a read-only grant wouldn't stop a cant
from emptying a file. `cant` refuses to run instead of pretending. The ruleset targets the newest
ABI the `landlock` crate knows (9) on a best-effort basis: rights the kernel doesn't support are
dropped, except that the ABI ≥ 3 floor is checked. The exact ABI comes from `RestrictionStatus`,
because the crate has no public probe; `cant check` applies a no-op ruleset to itself to learn it.

### Libraries: our own ELF reader

Deny-by-default means the loader and every shared library must be granted. `cant-launch` reads
`PT_INTERP` and the `DT_NEEDED`/`DT_RPATH`/`DT_RUNPATH` entries with a few bounds-checked
positioned reads per file. It then searches like glibc: RPATH (without RUNPATH), RUNPATH with
`$ORIGIN`, the directories in `/etc/ld.so.conf`, then the system defaults. `glibc-hwcaps`
variants are included. The interpreter gets `rx`; libraries get `r` (Landlock's execute right
governs `execve`, not `mmap`).

*Rejected:* `goblin`, which needs the whole file in memory (megabytes per launch for large
programs). Also rejected: running `ldd`/`ld.so --list`, which costs a process per launch and
executes the loader against the target. Granting all of `/usr/lib` was rejected as too broad.

*Limitations:* `ld.so.cache`, `$LIB`/`$PLATFORM` and `dlopen()`ed modules aren't resolved. Add
the latter to `fs.ro` in the manifest. Libraries of `exec` targets given as directories aren't
resolved (so git's HTTPS helper can't load libcurl in the example; it would have no network
anyway).

### Bare program names use a fixed search path

`entrypoint.path = "vim"` is resolved in `/usr/local/bin`, `/usr/bin`, `/bin` and the `sbin`
equivalents, never in `$PATH`. In the situations a sandbox exists for, `$PATH` is controlled by
whoever wants out.

**NixOS (22.3, 2026-12-30).** Also `/run/current-system/sw/bin` and
`/etc/profiles/per-user/USER/bin`, where they exist, with USER from the user ID and never `$USER`.
Only root can change either. *Rejected* (maintainer): `~/.nix-profile/bin`, which any program
running as the user can write. (Homebrew's directories on macOS have that weakness; they are
searched because Apple's `git` shim can't run in a cant with Xcode selected.) `/run/wrappers/bin` is left out: setuid does nothing in
a cant.

### A Nix program's own package (22.3, 2026-12-30)

Labels name `/usr/share/vim` or `/usr/libexec/git-core`; Nix has these in the program's package.
For a program in `/nix/store/PKG/`, a label's `/usr/X` is also `/nix/store/PKG/X`, with the same
access. The result must stay in PKG after links are followed. So the label's meaning is the same
on every system, and nothing it doesn't name is granted.

Three links into the store are followed in the runtime base: the CA bundle, the description of
the terminal in `TERM`, and the terminal descriptions in the package of a library the program
links (Nix's ncurses reads those).

*Rejected:* granting the whole package (more than the label says); granting `/nix/store` (every
user's packages, and configuration files with whatever is in them); a new manifest variable for
the package (every label would need a second line for Nix).

*Limitations:* programs behind Nix's wrapper scripts are refused like any script. The `cargo`
labels expect rustup and `/usr`'s compilers.

### Writable files that don't exist yet

Landlock grants attach to existing inodes. For `vim new.txt` with `operands = "rw"`, `cant` creates
`new.txt` empty with `O_CREAT|O_EXCL` (which won't follow a planted symlink) right before
applying the rules. *Rejected:* granting the parent directory, which would expose every sibling.

### Environment

Only variables matching `[env] pass` reach the program. Patterns that could match `LD_*` are
rejected at validation time.

### Attenuation

When a cant runs `cant run other`, the inner `cant` adds a new Landlock domain and new seccomp
filters on top of the inherited ones. The kernel enforces the intersection: rights can only
shrink. `cant-policy::intersect(parent, child)` computes the same intersection. A property test
checks that `intersect(p, c).permits(x, a) == p.permits(x, a) && c.permits(x, a)` for random
policies, paths and rights.

`cant` puts its effective policy in `CANT_POLICY` (TOML). A nested `cant` uses it to:

- refuse early, with a clear message, when the user names a file the enclosing cant can't access
  (`cat can't read ~/proj/notes.txt (not granted by the enclosing cant)`);
- show the intersection in `--explain`.

The value is informational. A cant that forges it can only change what the nested `cant` prints,
never what the kernel allows.

### Composing cants: `capabilities.cants`

Attenuation means an enclosing cant needs the union of what its nested cants need. Writing
that union by hand (git's config files, rg's NSS files, every library) is error-prone and
breaks whenever a manifest changes. `cants = [...]` computes it at launch from the listed
manifests, using the same policy builder as `cant run`, and labels the grants. It also grants
the `cant` executable and the manifest directories, which the nested `cant` reads.

The nested cant is still narrower than the enclosing one: its own Landlock ruleset is stacked
on top, and the kernel enforces both. Programs in the listed cants can also be run directly by
the enclosing cant; they then run with the enclosing cant's rights, which is why those rights
should stay small (agent-sh: the current directory, no network).

Rejected:

- **Union by hand in each manifest**: duplicated, drifts.
- **Granting the enclosing cant "everything its children could need" (e.g. `/usr`)**: hides
  the actual rights and grows the attack surface for programs run directly.
- **A supervisor that launches nested cants on request**: contradicts "no daemon, no
  supervisor" and adds an IPC surface.

### Project directories: detect and report, don't prevent (sessions)

A writable project directory lets a tool plant code that other programs run later with the
user's full rights: `.git/config` (`core.fsmonitor`, `core.pager`, aliases), `.git/hooks`,
`.envrc` (direnv), `.vscode` and `.idea` (tasks). Landlock can't make a subpath of a writable
directory read-only, and git creates files inside `.git` (`index.lock`), so no Landlock rule can
allow "git writes `.git` but not `.git/hooks`".

Decision: `git` and `agent-sh` keep `fs.rw = ["$CWD"]` (agents must commit and create files).
A cant is **watched** when its manifest, or a cant it may run, grants write access to the
current directory, a parent of it, or anything inside it. Command-line files and `--grant`
don't count; they are the user's own choice. The manifest can't opt out, so a can from a
stranger can't either.

A watched cant runs under a supervisor (`src/supervise.rs`): the `cant` the user started stays
outside the sandbox, becomes a child subreaper, and starts `cant` again (same arguments, plus
`CANT_SUPERVISED`), which restricts itself and execs as usual. No `fork` in Rust code and no
`unsafe`. The child shares the supervisor's process group, so terminal signals and `^Z` reach it
directly. The exit status is passed through, and death by a signal is reproduced.
Two seconds after the program exits, processes it left behind are killed and named.

**Signals and supervisors** (maintainer, 2027-01-02). The same rules hold for every `cant` that
waits for a child instead of exec'ing: a watched cant's supervisor, an allow-listed cant's
supervisor (which runs the proxy), `cant lint` and `cant scan`. A signal sent to the `cant` you
started means the program (`supervise::handling`):

| Signal | Passed to the child | Why |
|---|---|---|
| TERM, HUP, USR1, USR2 | yes | sent to "this command" |
| ALRM | yes | the supervisor sets no timers, so it came from outside |
| CONT | yes | resuming must reach the program; twice under job control is harmless |
| INT, QUIT | only when stdin isn't a terminal | a terminal sends them to the whole group; with one, the supervisor catches and drops them so it can report |
| TSTP | only when stdin isn't a terminal | with a terminal, the supervisor keeps the default and stops with the group, so the shell sees the job stop |
| KILL | can't be caught | the child dies with its parent instead (below) |
| STOP | can't be caught | only the supervisor stops; it only waits |
| WINCH, TTIN, TTOU | no | the terminal sends them to the group itself |
| CHLD, PIPE, URG, IO, XCPU, XFSZ, VTALRM, PROF | no | the supervisor's own state |
| SEGV, BUS, FPE, ILL, TRAP, SYS, ABRT | no | the supervisor's own faults |
| real-time | no | `rustix` and `nix` can't name them without `unsafe`; no cant uses them |

A supervisor killed with SIGKILL can't forward anything, and its program used to run on,
orphaned: without its proxy, or changing files after the check (the cans CI's test harness left
a server running for a day). So the parent sets `CANT_SUPERVISOR` to its own PID, and the
`cant` it starts, first thing, asks Linux for SIGKILL when its parent dies
(`PR_SET_PDEATHSIG`, kept across `execve`; through `rustix`, no `unsafe`). It then checks that
its parent is still the one named; if the parent died before the request, it refuses to run.
SIGKILL, not TERM: a supervisor dies before its child only when it was killed or crashed, and
nothing would follow a TERM the program ignored with a KILL. Linux sends the signal when the
*thread* that started the child ends, so the child is started on the thread that waits for it.
The variable never reaches the program (the environment allow list drops it).

*Limits:*
- Processes the program started itself don't inherit the parent-death signal, and go to init
  as before. Catching those would take a PID namespace with an init of its own (backlog).
- macOS has no parent-death signal, and after `exec` nothing of `cant` is left in the child to
  watch for one. A SIGKILLed supervisor's program runs on there.
- `cant lint`'s tracees already died with it (`PTRACE_O_EXITKILL`); forwarding lets a TERM end
  the program cleanly instead.

Around the run, `src/watch.rs` snapshots the watched files (contents compared byte for byte,
plus mode and type; symlinks recorded, never followed) and `src/session.rs` records a session in
`~/.local/state/cantainer/sessions/` (protected). A reportable change leaves the session open:
`cant diff`, `cant revert` (refuses files changed again since, writes with
`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and rename), `cant keep`, `cant log`,
`cant verify`. Every later top-level `cant run` in the directory reminds the user. A
supervisor that dies before checking leaves a `running` marker; the next check finishes it.

Costs, accepted: an extra `cant` process and exec for watched cants (unwatched cants are
unchanged); no background processes survive a watched cant; detection has a window during the
run; the watch list is fixed.

Where untrusted code runs by design, prevention is used instead: `cargo` and `cargo-net` grant
`$CWD/*` (each existing entry separately; `.git`, `.envrc`, `.vscode`, `.idea`, `.githooks`
read-only), with `fs.ensure_dirs`/`ensure_files` creating `target/` and `Cargo.lock`.

*Tried and replaced:* making git read-only on `.git` (`d4b8eaa`): agents couldn't commit. A
per-directory baseline checked at the next `cant run` (`760dfff`): trust on first use, noise from
the user's own edits, and the check came only at the next run.

Rejected:

- **Reverting automatically**: it would also revert the user's own edits made during the run
  and legitimate git operations; the maintainer chose report-and-decide.
- **Comparing inode, ctime and size only**: timestamps are coarse, so a same-size rewrite in the
  same tick looks unchanged; the files are copied anyway, so comparing bytes is free.
- **Waiting for every leftover process**: an agent's `npm run dev &` would hang the command.
- **Letting the agent accept its own changes**: sessions are a protected path.
- **Read-only bind mounts in a user namespace**: strongest, but needs user namespaces
  (restricted on Ubuntu 24.04). Revisited in 0.0.21 for package-manager trees only (below),
  where a write is never part of the work and the risk outlives the run.

### Package-manager trees: read-only mounts (2026-12-06, `cant` 0.0.21)

pnpm, Bun and uv (and Yarn's `nmMode: hardlinks-*`) fill `node_modules` and `.venv` with hard
links into one store shared by all of the user's projects. Landlock checks the path a file is
opened by, not the file, and can't take files out of a writable directory, so a cant that may
write the project could change a stored package for every project
([research](research/PM-SCRIPTS-AS-CANS.md) §3.5, reproduced with pnpm 10 in hardlink mode).

Decision: for each writable directory a cant gets (manifest, argument, `--grant`), `cant` looks
for `node_modules` and virtualenvs (`.venv`/`venv` with `pyvenv.cfg`) at the top and one level
down, plus trees the manifest grants directly (`$CWD/*` grants each entry). That's one
`read_dir` and a few `stat` calls, no walk. Each tree is bound onto itself and remounted
read-only in the cant's own mount namespace, before Landlock (a restricted process may not
change mounts) and seccomp (which keeps the program from undoing them). Tool caches inside
`node_modules` (`.cache`, created if missing; `.vite`, `.vite-temp`, `.vitest`) get their own
writable mounts first: a bind mount copies the flags of the mount its source is on. The remount
keeps the flags the user namespace locks (`nosuid`, `nodev`, `noexec`, atime). A tree the user
named (`--grant`, an argument) stays writable. The cost was measured at about 0.45 ms per launch
when a tree exists (probe child included) and nothing otherwise
([CONTRIBUTING.md](../CONTRIBUTING.md#startup-benchmark)).

Where it runs: the allow-list child is already in its own user namespace and only unshares
`CLONE_NEWNS`; otherwise the single-threaded launching process enters a user and mount
namespace. Ubuntu without cant's AppArmor profile allows `unshare(CLONE_NEWUSER)` but refuses
the mounts, which would leave the cant half set up, so a child (`cant __probe-readonly`) tries
first, only when a tree exists; the supervisor passes the result to its child
(`CANT_READONLY`). If the probe fails, `cant` warns and names the trees; after a successful
probe, a failing mount is an error (fail closed). Nested cants inherit the mounts. Docker's
`cant-seccomp.json` allowed only `CLONE_NEWUSER|CLONE_NEWNET` until 0.0.54, so in Docker the
guard warned. Since 0.0.54 (8.0 follow-up, 2026-12-24) it also allows `CLONE_NEWNS` and
`mount`. The kernel permits those mounts only in a mount namespace owned by the cant's own user
namespace, so the container gains nothing over its root. Spike: in Docker without AppArmor
(OrbStack, its VM) the trees are mounted read-only and cans start themselves; `docker-default`
denies `mount`, which the probe and `enter_direct` already treat as "mounts refused" (warn,
loader launch), so Ubuntu hosts behave as before. Rejected: a second, opt-in profile (two files
and two instructions for one gain; the maintainer's OK to extend the one profile, 2026-12-24).

Rejected:

- **Checking every file's link count at launch**: covers all hard links, but walking a large
  `node_modules` takes about 100 ms (maintainer: no).
- **Refusing to run in such projects**: agents work in them all day.
- **Detecting and reverting changes afterwards**: the store is changed during the run, and
  other projects may use it in the meantime.
- **Package managers' copy modes**: only cover future installs, and cost disk space.

Not covered: hard links elsewhere (`git clone --local` objects, links the user made) and trees
deeper than one level below a writable directory.

### `canx`: one binary, two names (2026-12-06, `cant` 0.0.23, Phase 11.1)

`canx REF` runs a published can. It is the `cant` binary started under the name `canx`
(packages install a relative symlink; `cant x` is the same command): `main` looks at the base
name of `argv[0]` and parses `canx [OPTIONS] REF [ARGS...]`, sharing `cant run`'s option
definitions and its whole run path. Processes `cant` starts again keep that choice: the
supervisor restarts with its own `argv[0]`, and the probe children always start as `cant`
(PyPI's wheel installs the binary itself as `canx`; its `cant` is a script that execs it as
`cant`). Short names resolve in one namespace
fixed in the code (`ghcr.io/cantainer`), never searched across registries and not configurable,
so nothing can redirect `canx server-memory`. Where `cant run` warns and limits an allow list to
its ports (no user namespaces), `canx` refuses unless `--allow-ports-only`: it's the command for
running other people's software, so it doesn't trade guarantees away silently. Until signing
(Phase 11.2-11.4), `canx` runs only cans already pulled.

Also fixed with it: options after the cant name belonged to `cant` (`cant run grep --explain
x` lost `--explain`); now everything after the name or `REF` is the program's.

Rejected: a second binary (twice the size in every package, and two things to keep in step); a
shell or JS wrapper around `cant run` (a process between an MCP client and the server, and
another language in the trusted path); short names that fall back to a local cant (ambiguous);
an environment variable to change the short-name namespace (dependency confusion by
environment).

### npm packages: a launcher and the binary per platform (2026-12-07, Phase 11.5)

`npx -y @cantainer/canx REF` is how MCP clients start most servers, so `canx` is on npm. The
main package `@cantainer/canx` holds a launcher of about 60 lines (Node built-ins only); its
exact-version `optionalDependencies` are `@cantainer/canx-linux-x64` and `-arm64` (with
`os`/`cpu`, so npm installs only this machine's), each holding the release's static binary, byte
for byte. Since 0.0.45 (step 12.3) `@cantainer/canx-darwin-arm64` (`os: darwin`, `cpu: arm64`)
holds the darwin binary the same way; no `darwin-x64`, as `cant` supports Apple silicon only.
This is how esbuild, Biome and Turbo ship native tools. No package has lifecycle
scripts or dependencies; `packaging/npm-verify.sh` checks that, the file lists, and each binary
against its release tarball before anything is published.

The launcher `spawn`s the binary with `argv0` set to `canx` or `cant` (`main` dispatches on it),
`stdio: "inherit"` (the file descriptors go straight to the binary, so MCP stdio passes through
untouched) and no shell. That does put a Node process between the client and the server, which
the `canx` section rejected as a *wrapper*: here it decides nothing (no parsing, no policy), and
npm can't install a native executable as a command any other way. Signals follow the `system()`
convention: SIGTERM and SIGHUP are forwarded; SIGINT and SIGQUIT only when stdin isn't a
terminal, since on a terminal the foreground process group delivers them to the binary already
(forwarding too would turn one Ctrl-C into two). The binary's exit status becomes the
launcher's; a signal is re-raised (except SIGUSR1, which would start Node's inspector), with
`128 + n` as the status where Node ignores the signal (SIGPIPE). The launcher puts the binary's
directory first on the program's `PATH`: a cant that runs `cant run ...` (agent-sh) then finds
the binary, which composition already grants (`current_exe`), not the launcher, which would need
Node inside the sandbox.

Rejected: a `postinstall` that downloads or links the binary (scripts are often disabled, and
it's a download at install time); a symlink `canx -> cant` in the platform package (npm drops
symlinks); an environment variable naming the binary to start (a second way to choose what runs,
for whoever sets the environment); always forwarding SIGINT. Publishing: trusted publishing from
`release.yml` and `channels.yml` (environment `release`, whose approval is the gate); the first
versions were 0.0.0 placeholders published by hand, because a trusted publisher can only be
added to a package that exists.

### `cant gc` and the store lock (2026-12-07, Phase 10.2)

The store only grew: every pull, every `--refresh` to a new digest, every `./x.can` run. `cant gc`
is a mark and sweep (CANS.md §2): kept are the cans a pin points to, cans run in the last 14
days, and the objects their `tree.json` files name; removed are other cans (renamed to `.gc-*`
first, so a crash never leaves a half-removed can under its name), unused objects, and leftovers
of interrupted work. A pinned can stays until `cant rm REF` forgets the pin: removing it on its
own would change what the tag means at the next run. Last use is the mtime of
`cans/<digest>/used`, set when a run resolves its can.

`data/locks/store` (flock) is shared by pulls, installs and the start of a run, and exclusive for
gc, so gc never removes an object between a pull's "the store has it" and its hard link, and a
run has recorded its use before gc looks or finds its can gone and pulls it again. A run drops
the lock before the program starts, and the file is close-on-exec. Inside a cant the data
directory is read-only: no lock, no use record (the outer run made both), and gc can't run.

Rejected: atime (often `noatime`/`relatime`); a `state/` index of last uses (one more file to
keep consistent with `cans/`); holding the lock while the program runs (gc would wait as long as
an MCP server runs; the 14 days protect running programs instead, which keep their open files
anyway but could fail to `dlopen` later); the "newest two versions per repository" rule of §2
(approvals keep digests and rights, not files; old versions are what gc is for); collecting
pinned cans that went unused (it would silently re-resolve a tag on the next run).

### CPU facts, file by file (2026-12-09, Phase 13.1 R4)

A cant read none of `/sys/devices/system/cpu`, so glibc and llama.cpp guessed the CPU count and
picked a different thread count than outside (AI-CANS.md F3). The data they need is in small
files that hold nothing else: `online`, `possible` and `present` (glibc 2.35 and later read
these without listing the directory; musl, Go and Rust use `sched_getaffinity`) and
`cpuN/topology` (physical cores). Every cant gets exactly those, read-only, found at launch, as
runtime grants (no new `Origin`, so `CANT_POLICY` keeps its format for an older nested `cant`);
`--explain` shows one line. Measured: `getconf _NPROCESSORS_ONLN` gives 12 inside a cant, as outside, on the 12-CPU VM.

Rejected: all of `/sys/devices/system/cpu` (caches, frequency limits and the `vulnerabilities`
reports, for no gain); `/proc/stat` (per-interrupt counts are a keystroke-timing side channel)
and `/proc/cpuinfo` (fingerprinting; not needed); generated files, which Landlock can't serve
(it only allows or denies a file), seccomp can't either without user notification (a supervisor
for every cant and a round trip on every `open`), and a mount namespace could only where
unprivileged user namespaces work. Generated files come back in 13.6, where a limited cant must
see its limits in `/proc/meminfo`. CPUs hot-plugged after launch aren't in the list. The cost
is one Landlock rule per CPU: `cant run cat` went from 1.46 to 1.49 ms on the 12-CPU VM (1000
runs each, within noise), about 2.5 µs per CPU, so roughly 0.3 ms on a 128-CPU machine.

### AI in a can: a model is a can (2026-12-13, Phase 13.1)

An inference engine and its weights ship as an ordinary can: the engine is the program, the
weights are files in it, the label says what it may do (no network, files only when named), and
it is signed, approved and pulled like any other can. The spike ran llama.cpp with Qwen3 0.6B
this way with no change to `cant`, byte-identical to native and within 1% of native speed at
equal thread counts (AI-CANS.md). What models needed was generic and went in for every can:
CPU facts (R4), sampling before compressing and cloning into the store (R2-R3).

Rejected (the brief, §4 and §14, confirmed by the spike): a model daemon; a separate artifact
type or AI-specific media types (a raw file layer is already named by the file's sha256, as in
Docker's and ModelPack's formats, so the blob is shared anyway); downloading weights at run
time; GPU access by opening devices wholesale. Prior art and the open choices (resources in
Canfiles, the engine's CPU backend) are in AI-CANS.md "13.1 assessment".

### Resources in Canfiles (2026-12-13, Phase 13.2)

A Canfile had one source, so a recipe couldn't take an inference engine and a model (or a tool
and its dictionary). `[[build.resources]]` adds pinned files to any preset: each is fetched over
HTTPS, checked against the `sha256` written in the Canfile, pinned in `[lock.resources]`, placed
under the app directory byte for byte (never stripped; an `exclude` that matches one fails the
build; it can't replace a source file), and listed in the SBOM as its own component.

- **Files, not a layer kind:** a large file that doesn't compress is already stored raw as its
  own layer named by its SHA-256 (R2), which is what a separate "resource layer" would give;
  so the can format doesn't change, and an older `cant` runs cans with resources.
- **The hash is in the human part**, unlike a `url` source, which `--lock` pins on first fetch:
  a resource is usually a file someone publishes with its hash (Hugging Face shows the LFS
  SHA-256), and naming it makes a swapped file fail the lock instead of being pinned.
- **64 GiB per resource**, against 2 GiB for other downloads: the hash is known before the
  download, which is streamed to disk.
- **Compatible:** the new lock fields are skipped when empty, so existing locks are byte for byte
  what they were; a Canfile with resources needs a `cant` that knows them.

Rejected: AI-specific fields (a "model" table); unpacking archives as resources (the `url`
source does that); `{arch}` in resource URLs, copyleft resources and OCI-blob sources until a
recipe needs them; Docker's or ModelPack's media types for the layer (a raw layer is already
named by the file's digest in all three, so the blob is shared anyway).

### Cans start their program itself (2026-12-14, Phase 13.3a, Decision C v2)

A dynamic can ran as `<can loader> --library-path … PROGRAM`, so `/proc/self/exe` was the
loader. That broke programs that find files next to themselves (llama.cpp's CPU variants, which
blocked 13.3), programs that check their own name (Ubuntu 26.04's uutils), and helpers a
program starts from the can (they got the host's loader).

Now, where a user namespace can be made, `cant run` enters a user and mount namespace and does
three things:
- binds the can's loader over the path the program's `PT_INTERP` names;
- binds an empty file over `/etc/ld.so.cache` (as the loader launch's `--inhibit-cache`);
- sets `LD_LIBRARY_PATH` to the can's library directories.

Then it applies Landlock and seccomp and `exec`s the program itself.

- **Landlock follows the path the kernel opens:** the interpreter is reached through the bind
  mount's path, not the can's root. So that path gets an execute grant, added only after the
  bind succeeded, when it is the can's loader.
- **Choosing:** whether to try is predicted from `/proc` alone (`netns::predict_userns`), with
  no child probe on every run. It refuses only where trying would fail half-way: Ubuntu's
  AppArmor lets an unconfined process `unshare` and then refuses `setgroups`, which can't be
  undone. A refusal at `unshare` itself (a container's seccomp profile, a limit) changes
  nothing, and the launch falls back to the loader launch. A failure after that is an error
  (125), never a half-started program.
- **Nested cants** keep the loader launch: they stay in the enclosing cant's mounts, and its
  seccomp filter refuses namespaces.
- **`own_exe`:** a can that needs its own `/proc/self/exe` says so (Canfile `[build] own_exe`,
  manifest `entrypoint.own_exe`). It is refused, with the fix, where it can't have it. An older
  `cant` refuses its manifest outright.
- **No format change:** every published can starts this way once users update `cant`, without
  a rebuild.

Rejected:
- `PT_INTERP` rewritten to `/proc/self/fd/9` with the loader passed as that fd (spike B). It
  works without namespaces, but changes the program's bytes, needs a format version and a
  rebuild of every can, leaks the fd, and breaks programs that close all fds before starting a
  helper.
- Probing in a child on every run, as the read-only `node_modules` mounts do: about 1 ms on
  every dynamic can.
- A per-architecture file feature in the `binary` preset, to pin one CPU variant at a fixed
  path. It fixes only llama.cpp, gives up its automatic CPU choice, and leaves uutils and
  helpers broken.

**A can's program gets its path as `argv[0]` (2026-12-30, `cant` 0.0.65, Linux).** It was the
bare file name (`python3.12`), as for a host cant. CPython on Linux derives `sys.executable`
from `argv[0]`, looking a bare name up on `PATH`, where a can's program isn't; it was `''`, so
a server that starts Python in a subprocess failed (mcp-server-fetch 2026.12.25, cans#167).
Now `argv[0]` is the path inside the can's root, the one `/proc/self/exe` names in the direct
start, in both starts. A host cant keeps the name it was found by. The program can run itself
again by that path where it starts itself; through the loader only the loader is executable,
as with `own_exe`. macOS is unchanged: CPython finds itself through `_NSGetExecutablePath`.
Rejected:
- The can's `bin` on `PATH`: it changes which programs bare names find.
- `PYTHONEXECUTABLE`: CPython honours it only on macOS.
- A manifest field: older `cant` would refuse every python can.

### Programs of this machine in a can (2026-12-24, Phase 6.8)

`mcp-server-git` runs the host's git (maintainer, 2026-12-02): GitPython runs one executable
path, so neither a git cant nor a git inside the can works. A can's `exec` targets outside its
root are programs of this machine (`Plan::host_exec`): `cant` resolves and grants their loader
and libraries as for a plain cant (Linux: ELF; macOS: Mach-O, Homebrew's included). On Linux
such a can never starts directly: the mount that binds the can's loader over its `PT_INTERP`
would put that loader under the host program too, with the host's libc (the spike: "error
while loading shared libraries: libpcre2-8.so.0"). It starts through its loader instead, and
`--explain` names the reason; `own_exe` with a host target is refused (`OwnExe`). The host
program runs in the can's Landlock and seccomp domain, so it has the can's rights and no more.

Rejected:
- Binding the can's loader only for the can's own program: the mount works on a path, and both
  share it.
- Shipping git in the can: the loader problem the other way round (its helpers), and Debian
  programs as recipes is deferred (10.5).

### Plugins beside the can's loader (2026-12-14, Phase 13.3b)

Where a can's program can't start itself (Docker's seccomp profile and AppArmor, hosts without
user namespaces, a cant inside another), it starts through the can's loader, and
`/proc/self/exe` is the loader. ggml looks for its CPU variants in the directory of
`/proc/self/exe` (then the current directory), so `qwen3-0.6b` had to be refused there
(`own_exe`), Docker included.

Canfile `[build] beside_loader` takes glob patterns of the package's files and also places
them in the directory of the program's loader in the can (`lib/` or `lib64/`, from its
`PT_INTERP`). The program finds them through either launch, and ggml still picks the variant.

- **The copies are blobs already in the can:** they are made after stripping, so each copy has
  its original's bytes, and the store keeps one file (`qwen3-0.6b`: the same 649.5 MB
  compressed). The program's package claims each copy in the SBOM, with the original's pedigree.
- **No format or runtime change:** the copies are ordinary files under the can's root, which the
  program may already read and execute. Any `cant` that runs cans runs these.
- **Refused:** a static program (no loader), a pattern that matches nothing for an
  architecture, and a name the loader's directory already has. The can's system libraries are
  under `usr/`, so only the loader and other copies can clash.

Rejected:
- One artifact per CPU variant (the maintainer's first idea), each pinning its variant with
  `GGML_BACKEND_PATH`: about eight cans per architecture to build, sign and test, and someone
  must choose. The user would choose by tag, or `cant` would detect CPU features, duplicating
  ggml's scoring and breaking when llama.cpp adds a variant.
- A fallback pin to the baseline variant where the program can't start itself: it runs, but
  several times slower, without saying so.

### Can reports: `cant scan` (2026-12-15, Phase 7.1)

A can carries the results of checks run on its exact contents (PLAN-MCP-CANS.md Phase 7). 7.1
runs a scanner on an installed can and keeps its report. The maintainer asked for **any
scanner, through adapters per scanner**: `cant` knows none.

- **Scanner definitions are the adapters.** `~/.config/cantainer/scanners/NAME.toml` (then
  `/etc/cantainer/scanners/`), named, never a path (like `--approve-if-within`): `run` (a cant
  or can), `args` with placeholders, `ok_exit`, and an optional `[convert]` cant that turns the
  scanner's output into SARIF on stdin/stdout. Placeholders are the only grants a scan adds:
  `{root}` and `{sbom}` read, `{out}` a fresh private directory read-write, `{here}` the
  definition's directory read. Network, caches and environment are the scanner's own manifest:
  its reach is in its label, approved like any can's. `cant scan CAN -- CANT ARGS` is the same
  without a file.
- **The scanner runs as a child `cant run`** (`std::env::current_exe`, as the supervisor does),
  so Landlock, seccomp, allow lists, approval and attenuation apply unchanged; `cant scan`
  itself only resolves, expands, reads and stores. Scanner output is read with a 64 MiB cap.
- **SARIF 2.1.0 or nothing.** The output must parse as SARIF (version, runs, driver names,
  known levels); anything else, an exit code outside `ok_exit`, a signal, or `cant` refusing to
  start the scanner (125) is a failed scan: exit 1, nothing stored. A failed scan never reads
  as clean.
- **Reports live under the can's digest**, `<data>/cans/<digest>/reports/TIME-NAME.{sarif,json}`
  (the record is written last, both atomically): only unsandboxed `cant` writes the store, a new
  version starts with no reports, and `cant gc` removes them with the can. The store's shared
  lock is held for the whole scan.

Proven with gitleaks (SARIF, published as `ghcr.io/cantainer/gitleaks`) and GuardDog 3.2 (JSON
only, through the built-in `jq` and a filter beside the definition).

Rejected: built-in knowledge of particular scanners (formats, flags; it would tie `cant` to
their releases); running scanners outside the sandbox (they parse untrusted code); a separate
reports store keyed by digest (two things for `gc` to keep in step); accepting JSON or text
reports as they are (no way to tell a clean scan from a broken one); `{root}` for the converter
(it should see the scanner's output, nothing else). Running an MCP server live for scanners that
need it is left to 7.6.

### Debian security updates (2026-12-15)

`cant build --lock` reads the main archive (`debian`) of snapshot.debian.org, which takes
Debian's security fixes only at point releases, about every two months. The first OSV reports of
the public cans (cantainer/cans#11) showed what that costs: after the weekly bump to the
2026-12-15 snapshot, every Debian-based can still had 9 glibc advisories fixed in
`2.41-12+deb13u6` (DSA-6693-1), and qwen3-0.6b 8 more (openssl 3.5.10, libzstd).

`--lock` now also reads `<suite>-security` from `archive/debian-security` at the same snapshot
time and takes a package from there when its version is newer (Debian's version order,
`dpkg --compare-versions`); its source package comes from that archive's `Sources`. The
security archive's `Contents` is empty, so library names are still looked up in the main
archive's, then resolved to whichever version is newer. Suites without security support (`sid`,
`unstable`, `experimental`) read the main archive only; a suite that should have one and
doesn't serve it is an error, never a silent fallback. The pins carry the security archive's
URL, so builds need nothing new and an older `cant` builds a relocked Canfile.

Index files are fetched by hash (`dists/<suite>/main/…/by-hash/SHA256/<sha>`) where `InRelease`
says `Acquire-By-Hash: yes`, as apt does: snapshot.debian.org served
trixie-security's arm64 `Packages.xz` from a different moment than its `InRelease` at the same
time, so the plain path failed the hash check.

Rejected: a separate base (`debian-security:…`) or opt-in Canfile field (every recipe wants the
fixes; one more thing to forget); `proposed-updates` (not yet released by Debian);
taking the security version whenever it exists (after a point release the main archive's can be
newer).

### Policies that require reports (2026-12-16, Phase 7.7)

`approve/NAME.toml` gains `[[require.report]]`: `scanner` (the report's label: a definition
name, `lint`), `max_age_days`, `max_severity` (none/low/medium/high; counts by
`security-severity` band, as `cant inspect`), `max_level` (none/note/warning; SARIF levels) and
`from` (`publisher` or `any`). After the rights fit, `Within::check_reports` takes the newest
stored report per rule (`scan::stored`, newest first; a pulled report has a signer, and only
reports signed by the can's own signer are ever stored) and refuses with the first failure.
Checked only on the policy path: a can the user approved isn't held to a policy it wasn't run
under.

Rejected: requiring reports in the interactive prompt (approval stays the user's call; the
prompt can show them later); counting results without a `security-severity` as high (scanners
that don't rate would block everything; `max_level` covers them); taking any report rather than
the newest (an old failing scan would block a fixed can forever, an old clean one would hide a
new finding).

### Label lint: a tracer only for `cant lint` (2026-12-16, Phase 7.4)

`cant lint CANT [ARGS]` runs `cant run` with the same arguments as a child that stops itself
(`SIGSTOP`, hidden `--lint-log FILE`), attaches with `PTRACE_SEIZE` (TRACESYSGOOD, EXEC,
FORK/VFORK/CLONE, EXITKILL) and resumes it. Syscall stops record opens (`openat`, `openat2`,
x86_64's `open`/`creat`), the calls Landlock governs (`mkdirat`, `unlinkat`, `renameat*`,
`linkat`, `symlinkat`, `mknodat`, `truncate`), `execve*` and `socket` with their results.
Paths are made absolute through `/proc/PID/cwd` or `/proc/PID/fd/N`, canonical outside
`/proc`. A process counts once it executes something other than `cant`, and so do its
children; `cant`'s own setup isn't recorded. Registers come from `nix`'s safe `getregs`
(x86_64 and aarch64 on musl; its arch-neutral `PTRACE_GET_SYSCALL_INFO` wrapper is glibc-only),
strings from `process_vm_readv`: no unsafe code. riscv64 refuses.

The findings are a pure function of the events, the effective policy's label grants
(`Origin::Manifest`, `ManifestExec`, `Cant`; never the can's files, libraries, runtime files or
`--grant`) and the proxy's decisions, which the supervisor logs as JSON lines to the
`--lint-log` file:

- refused: `EACCES`/`EPERM` on a path that `access(2)` from the tracer allows (otherwise it's
  file permissions), refused socket families, hosts the proxy refused;
- unused: label paths no successful event fell under (the label's own grants are credited
  before those of the cants it may run), writable paths only read, cants never executed,
  allow-list hosts never reached, `network` or `unix_sockets` with no socket opened.

For a can they are stored as a report (`definition.name = "lint"`, tool `cant lint`, SARIF
rules `refused-path`, `refused-socket`, `refused-host`, `unused-grant`), so 7.2's listing and
7.5's attestations take them as they are.

Rejected: Landlock's audit log (kernel 6.15+, root to read, and it says nothing about unused
grants); strace (an external tool, output to parse); seccomp user notification (unsafe ioctls
or libseccomp in C); fanotify (unprivileged marks aren't recursive and never see refusals);
static analysis (paths built at run time); a tracer in every `cant run` (the no-supervisor
decision stands: only lint traces).

### macOS can roots are clones, not hard links (2026-12-30, `cant` 0.0.64)

On macOS, `install` places each file of a can's root as an APFS clone of its store object
(`std::fs::copy`: `fclonefileat`, a copy where the volume can't clone), never a hard link; Linux
keeps hard links. Found by cantainer/cans#163: qwen3-0.6b's darwin test aborted with
`Library not loaded: @rpath/libllama-completion-impl.dylib`, dyld looking beside the store object.

- **Why:** macOS names a hard-linked file by whichever of its paths was looked up lately, and the
  kernel hands dyld that name as the executable path; dyld resolves `@executable_path`,
  `@loader_path` and `@rpath` from it. A lookup of the store object's name while the program
  started (on CI runners, something scanning newly written files) sent dyld to the store. Measured
  on a Mac: no failures in 200 runs with no other lookups; 9 to 32 failures in 50 runs right after
  a `stat`, `cat` or run of the store name; none with a clone. `cant`'s own stamp check looks
  up the root names just before exec, so only a concurrent lookup triggers it
  (`sandbox_macos`'s `@rpath` test reproduces it with a thread).
- A clone has its own inode and one name, shares the object's blocks (no extra space on APFS)
  and keeps the code signature (the same bytes).
- The case-folding check stays exact: the clone is made under a temporary name and hard-linked to
  its own name, which fails with "already exists" where the volume folds two names; the
  temporary name is then removed.
- Roots installed by 0.0.63 or earlier are repaired when the can is next opened: a root file
  with more than one link is replaced by a clone of itself (renamed over it), then hashed and
  stamped as a new file. No download.
- `cant gc` counts a root file on the store's file system as freeing nothing on macOS (a clone
  shares the object's blocks; a copy where APFS can't clone is under-counted).

Rejected:
- **Running the program by its store path:** its libraries aren't beside it.
- **`DYLD_LIBRARY_PATH` and friends:** macOS strips them for protected processes, and they'd let
  the environment pick a can's libraries.
- **Full copies per can:** the disk the store exists to save, on volumes that can clone.
- **Looking the root path up again just before exec:** narrows the race, doesn't close it.

### Mach-O libraries on macOS (2026-12-19, Phase 12.14)

A program outside macOS (Homebrew's) links its own libraries, which the Seatbelt profile
refused dyld until 12.14: `darwin::plan` granted none, since Apple's programs load theirs from
the shared cache. Now `cant_launch::macho::resolve` (our own reader, as for ELF; moved from
cant-pack, compiled everywhere) reads the arm64 slice's load commands (`LC_LOAD_DYLIB`, the
weak, re-export, lazy and upward kinds, `LC_RPATH`) and finds each library as dyld does: an
absolute name as it is, `@executable_path/` and `@loader_path/` from the program's and the
loading image's directories (real paths), `@rpath/` through the loading image's run paths and
then the program's; names under `/usr/lib` and `/System/Library` are the shared cache's and
skipped; a missing weak library is fine, others go to `missing_libs`. Each library is granted
read-only (`Origin::Library`) at its real path, with each symlink on the way granted alone
(`links_on`; Seatbelt checks every link), for the program and, best effort, its `exec` targets;
never for a can, whose root is granted. Read grants are enough: dyld needs no
`file-map-executable` rule (checked with Homebrew's git). Then bare names search
`/opt/homebrew/bin` and `/opt/homebrew/sbin` before `/usr/bin` and `/usr/sbin` on macOS
(maintainer left it to Claude), so the built-in `git` is Homebrew's where installed. Rejected:
a Mach-O crate (none in the tree; the reader is small and bounded, like the ELF one); granting
`/opt/homebrew` whole (every package's files for every cant).

### Watched cants on macOS (2026-12-19, Phase 12.12)

The supervisor, snapshots and sessions are the Linux ones. Three things differ:

- **Leftovers by sandbox membership.** macOS has no child subreaper, and an orphan's parent
  becomes launchd. The supervisor makes a private directory with two empty files, passes the
  first (`CANT_MEMBER`, withheld from the program) to the `cant` it starts, whose profile then
  allows reading it (`(allow file-read-data (literal (param "CANT_MEMBER")))`; the text is the
  same every run, so it caches). After the program exits it lists this user's processes with
  `/bin/ps` and keeps those `sandbox_check` says are sandboxed, allow the member file and
  refuse the other (a sandbox that allows everything allows both). The same two-second grace,
  then `SIGKILL`, each PID confirmed again right before. `sandbox_check` answers "refused" for a
  path that doesn't exist, whatever the profile says, so the files must be real. A cant can't
  signal the supervisor: the profile allows signals only within its own sandbox.
- **Revert** opens each directory one name at a time with `openat(O_DIRECTORY|O_NOFOLLOW)`,
  refusing `.`, `..` and paths, where Linux uses `openat2(RESOLVE_BENEATH|NO_SYMLINKS)`.
- **Names as the disk folds them.** A listed name equal to a watched one ignoring ASCII case,
  or any non-ASCII name, makes the watcher `lstat` the watched name, so the filesystem's own
  folding (APFS: case and Unicode) decides; `.ENVRC` is recorded as `.envrc`.

The session's supervisor is recognised by `ps -o lstart=` (fixed locale and time zone) where
Linux reads `/proc/PID/stat`. Rejected: process groups (a `setsid` escapes them); kqueue
`NOTE_TRACK` (unsupported since 10.5, says `sys/event.h`); `proc_listallpids` (one more unsafe function for what `ps`
gives); coalitions and audit sessions (private or root-only).

### Label lint on macOS: Seatbelt's own reports (2026-12-19, Phase 12.10)

On macOS `cant lint` traces nothing. The linted `cant run` (hidden `--lint-tag TAG`, a random
word per run) applies its usual profile with `(deny default (with message (param
"CANT_LINT_TAG")))` and `(with report) (with message …)` on the grant rules and the network's
allow rules; the tag is a parameter, so the text is the same for every linted run and caches
(12.9). The kernel then reports every refusal and every use of a grant, `Sandbox: NAME(PID)
deny(1)|allow OPERATION TARGET`, with the tag on the next line, for every process of that
sandbox; `log stream --style ndjson` with a predicate on the tag delivers only those.
Markers make the window exact: a probe (`cant` with `CANT_LINT_MARK`/`CANT_LINT_TAG`) applies
`(allow default)` but a tagged refusal of one file and execs `/bin/cat FILE` before and after
the run. Seatbelt reports nothing for the process that applied a profile until it executes a
program (checked on macOS 27), which is also why `cant`'s own setup goes unreported.

The reports become the same events as the tracer's (`deny` = `EPERM`, `allow` = 0; file
operations to `Kind`, `network-*` to sockets by a path or an address), plus two macOS-only
ones: `mach-lookup` services and any other operation in Seatbelt's words. Three loader probes
every program makes are dropped (`/dev/dtracehelper`, the syslog socket, the Rosetta cryptex).
A symlink's own grant (macOS's `/etc` link grants) is left out of the label everywhere:
uses are judged by real paths. The proxy on macOS logs its decisions to `--lint-log` as the
Linux supervisor does. 3,000 reported reads in one run arrived complete.

Needs an account that may run `log stream` (an administrator); otherwise lint refuses and
runs nothing. Rejected: `log show` after the run (the persisted store, flush delays, a time
window instead of markers); waiting for the log to go quiet instead of markers.

### Reports as attestations (2026-12-16, Phase 7.5)

Scan reports travel with a can as **cosign attestations** of its index digest, predicate type
`https://cantainer.github.io/cantainer/spec/report/v1`, predicate `{record, sarif}`. cosign
signs them (keyless in CI), logs them in Rekor and stores them as Sigstore-bundle referrers, the
same transport as signatures, with the predicate type in the referrer manifest's annotations,
so `cant pull` lists the referrers once and picks signatures (16 of 1 MiB at most) and reports
(32 of 16 MiB) apart without downloading the rest. `sigstore::verify_attestation` shares the
signature check and differs only in the predicate type.

A pulled report is kept only if signed by the signer the trust policy requires **for the can
itself**: who may publish the can may vouch for what is in it. A `signature = "none"` entry
keeps none. Kept reports pass the checks a local scan's do (record version 1, SARIF 2.1.0),
must be about this platform's manifest digest, and get `from` (signer, issuer, logged, bundle
digest: a re-pull doesn't duplicate). Labels from someone else's record go into file names only
if they are a plain name. `cant` still signs nothing: `cant scan --predicate` prints what to
attest.

Rejected: reports inside the can (a new digest, and the publisher's signature would no longer
match); `cant push` uploading unsigned report referrers (anyone with push access could vouch);
a separate list of report signers now (a policy field when a third party scans cans);
predicates holding only a SARIF digest (Rekor accepted a 1.2 MB predicate in the spike).

### Unknown licenses get their source pinned (2026-12-15)

`cant build --lock` pinned a source pointer (CANS.md §8) only for a package whose SPDX
expression is copyleft, so a package whose license it couldn't read got none. GuardDog's
dependency pygit2 is GPL-2.0 with a linking exception, but its metadata says so only in words
("GPLv2 with linking exception"): its can would have shipped a GPL binary with no source, and
the SBOM wouldn't even have marked it copyleft for `cant push` to catch.

Now the decision is `cant_pack::sbom::needs_source`: copyleft **or unknown**, for PyPI wheels,
npm packages and Go modules alike. Failing closed costs one download per such package (an
sdist, a tarball already fetched for its hash, a module zip). A compiled wheel with an unknown
license and no sdist can't be locked, as a copyleft one couldn't. Go modules built from the
program's own checkout (`(devel)`, `v2.4.0+dirty`) aren't on the proxy; their source is the
program's (`source_url`). For a wheel with an unknown license, the SBOM names its own license
file in `.dist-info` (`licenses/` first, LICENSE/COPYING before NOTICE), which
`sbom::library` already reads for copyleft words, so pygit2 is marked copyleft and `cant push`
checks its source.

Rejected: guessing SPDX identifiers from free text or trove classifiers ("GPLv2" matches
nothing exact, "BSD" is several licenses; a wrong guess looks authoritative); a Canfile field
to state a package's license by hand (one more thing to keep in step); reading license files at
lock time (the wheels aren't unpacked then, and a guess from text is still a guess).

*Amended 2026-12-25 (0.0.55, plan approved by the maintainer for 19.1):* a classifier is read
when it isn't a guess.
- **The rule.** The package has no expression and no SPDX-like `License`, and exactly one
  license classifier, and that classifier names a single license and version: MIT, MIT-0, ISC,
  MPL-2.0, Unlicense, 0BSD, Zlib. The table is checked against the trove-classifiers package.
- **Why.** onnxruntime (`License :: OSI Approved :: MIT License`, no sdist) made
  `markitdown-mcp` unlockable under the fail-closed rule.
- **Still unknown, so the source is still pinned:** "BSD License", "Apache Software License"
  (no version), the PSF license and the GPL family (no only/or-later). That's the same
  ambiguity this decision rejected. Free text is still never read.


### Can import: one engine, ordinary Canfiles (2026-12-27, Phase 15.1)

Approved by the maintainer 2026-12-27, as recommended in [CAN-IMPORT.md](CAN-IMPORT.md) (the
ADR: measurements, sources, threat model).

- `cant import` is one deterministic Rust engine (`cant-import`), with no model, API or agent.
  Its output is an ordinary Canfile and an import plan for the existing builder.
- The builder moves out of the CLI crate into **one** `cant-build` crate, which holds the
  Canfile model too. The CLI passes in what the library used to find itself: the `cant` to
  sandbox with, the environment, and a progress callback. Neither crate depends on the CLI.
- References carry their ecosystem (`npm://`, `pypi://`, `github://`) and nothing is guessed
  from a bare name. Catalog entries are pointers, verified against the package registry. The
  MCP Registry's descriptions aren't republished until its terms are clear.
- Planning is pure. The same recorded metadata, ruleset and overrides give byte-identical
  Canfile text and plan JSON, and the golden tests are offline replays. Locks stay the
  builder's, so a re-import never changes an existing lock.
- Rights are proposals with evidence: an upstream claim, a `cant lint` observation, or a
  reviewed override. Only a reviewed override or a person editing the recipe grants one.
- Reason codes are a public contract from 15.4, versioned with the ruleset; codes are added,
  never renamed. The exit codes are 0 ready, 1 needs review, 3 unsupported, 2 usage, 125 an
  error of `cant` itself.
- **The factory:**
  - its queue is `factory/queue.json` in `cantainer/cans`, changed only through factory PRs
    (one per candidate);
  - runs are serialised, with at most 5 candidates per run and at most one run a day;
  - the qualification levels are built, tested and qualified, and publishing takes
    "qualified" plus a human merge.
- **Rejected:**
  - an importer in Python under `cans/ci/`;
  - a separate schema crate;
  - `cant-import` calling `cant build` as a subprocess;
  - issues, an orphan branch or Actions artifacts as the queue.

**Decided with the 15.4 plan (maintainer, 2026-12-27):**
- **The runtime table** is a crate file, ordered by preference: node 24.22.3 (what every node
  recipe in cans uses), 26.15.1, 22.24.0, plus the Debian base drafts name. The first runtime
  `engines.node` allows wins, so imported cans share runtimes. Any change gives the table a new
  version, which every plan records.
- **Overrides apply from 15.4.** The one matching the package and version gives the draft its
  `args`, `capabilities` and `env`, and may settle an unknown license with a reviewed `spdx`.
  It must cover every planned target. Without an override, a draft is deny-all.
- **Classification:** `stdio_mcp` when the package declares `mcpName` or depends on an MCP
  SDK, with the evidence in the plan. `[test] mcp = true` then proves it, or fails in CI.
- **One new code:** `DEPENDENCY_UNSUPPORTED`, in ruleset 2.
- **`cant-import` is published** with the CLI. Like `cant-build`, its first crates.io publish
  and Trusted Publishing are the maintainer's.
- **The npm document:** the per-version one (`/NAME/VERSION`), never the full packument. The
  tarball, checked against `dist.integrity`, is the authority.
  - *Rejected:* the abbreviated packument. It is 228 KB for prettier, and it lacks `license`
    and `scripts`.

**Decided with the 15.8 plan (maintainer, 2026-12-28):**
- **Recipe pull requests for new packages only**; updates of existing recipes are 15.9's.
- **Two jobs:** the one that drafts (locks packages) holds no secret; the one holding the
  `cantainer-bot` App's token runs no package code, checks the drafts (`cant factory
  check-draft`) and commits files.
- **Recipe pull requests carry no queue change**, unlike CAN-IMPORT.md §8's "recipe plus its
  queue entry": a `factory/queue.json` change rebuilds every can, and five pull requests would
  conflict on one file. The bookkeeping pull request records them; each run finds them by
  branch (`factory/recipe/NAME`).
- **Levels from facts:** `built` (every build check), `startup_tested` (every check, a test
  that calls no tool), `qualified` (every check, a `[[test.call]]` in the Canfile). A factory
  draft calls no tool, so a reviewer adds one; a handshake is never functional coverage.
- **At most five recipe pull requests open at once**, not five a run: each takes macOS runners.
- **`DEPENDENCY_INSTALL_SCRIPT`** (ruleset 5): the lock records npm's `hasInstallScript`, and
  a dependency with one needs review, since its script never runs in a can.
- **No candidate index on Can Hub**: merged recipes appear as every recipe does.
  - *Rejected:* auto-merging qualified pull requests (ADR §9.2: no level publishes without
    review at first).

**Decided with the 15.7 plan (maintainer, 2026-12-28):**
- **The factory's engine** is `cant_import::catalog` and `cant_import::queue`, pure where it
  can be (an explicit date, never the clock); **`cant factory`** is a hidden subcommand that
  cans's `factory.yml` drives (design/CAN-FACTORY-OPS.md).
  - *Rejected:* a separate binary (cans would build it), a public command (the factory's
    internals frozen as user CLI).
- **Discovery:** the MCP Registry's local stdio npm and PyPI packages at exact versions, the
  rest counted by kind; the backlog's packages, or the repository for a native route. Catalog
  text is data: no descriptions kept, strings checked or capped.
- **Who comes into the queue** (maintainer's choice, after a full read showed 109,406 entries
  and 30,576 candidates, an 8.3 MB queue): what the backlog lists or cans has always; a
  registry-only identity only with a **verified namespace** (`io.github.OWNER/...`, repository
  under github.com/OWNER), at most 500 new a run; the rest held and counted.
  - *Rejected:* queueing all of it (16 years at 5 a day; an 8.3 MB reviewed file), and only
    matched candidates (no coverage beyond the backlog).
- **The queue:** one item per canonical identity, states checked against one table, idempotent
  bytes, fingerprints that skip unchanged settled outcomes, transient failures retried after
  `2^attempts` days up to 5, updates to existing cans first.
- **Incremental discovery** lists only what changed: its other items keep their state; the
  registry is read in full weekly, which also lets held candidates in and marks stale items.
- **The workflow-injection test** forbids any `${{ }}` in a `run:` script of the factory's
  workflows; values come through `env:`. It lives in cans's `factory/`, not `ci/`, which would
  rebuild every can.

**Decided with the 15.6 plan (maintainer, 2026-12-28):**
- **What is read for GitHub releases:** the release by tag (`/releases/latest` only chooses
  it), the repository, its license at the tag, and one asset per target, each checked against
  the release's digest, from a pin of `api.github.com`, `github.com` and
  `release-assets.githubusercontent.com`; no token (60 requests an hour).
- **Assets by documented patterns** of their names (OS, architecture, nothing else's
  platform, no packages, signatures or text); several for a target is `ASSET_AMBIGUOUS`, and a
  reviewed override's `assets` settles it.
  - *Rejected:* taking the first match, or preferring musl or glibc on our own.
- **One URL pattern per OS** (`{version}`, `{arch}`), checked against every asset's URL; the
  program found by the builder's own `check_program`, named after the repository or alone.
- **`[build] strip_top_dir`** in the builder: gh's and cargo-dist's archives keep their files
  in a directory named after the version and platform, which the `binary` preset's single
  `run` couldn't express. Off by default; no recipe changes.
  - *Rejected:* `{version}` and `{arch}` in `run` (the label's entrypoint would differ per
    platform, and `cant merge` needs one label).
- **Overrides say what a release can't:** `program_args` (the draft's `[build] args`), `mcp`,
  `program` and `assets`. A release's draft is a `cli` until one does.
- **Ruleset 4, descriptor schema 2** (1 still reads): `mutable`, `prerelease`, and a binary
  layout the planner turns into the Canfile; new codes `ASSET_AMBIGUOUS` and `PRERELEASE`;
  `MUTABLE_RELEASE` wired. A release with only macOS assets is `PLATFORM_UNSUPPORTED` (a
  `binary` Canfile builds for Linux).

**Decided with the 15.5 plan (maintainer, 2026-12-28):**
- **What is read for PyPI:** the per-version JSON (`/pypi/NAME/VERSION/json`;
  `/pypi/NAME/json` only chooses the version) and one wheel, the pure one if there is one,
  checked against PyPI's SHA-256. The wheel's `METADATA` and `entry_points.txt` are the
  authority, as `package.json` is for npm; nothing else in it is written, and nothing runs.
- **One rule for which wheels fit:** `cant_build::wheels` holds the python preset's platform
  list and the tags pip takes with the builder's options; the importer checks wheels against
  it, so it can't call a wheel usable that `--lock` would refuse.
- **The Python** is the table's first that `requires_python` allows (pep440_rs 0.7.3) with
  wheels for the most targets; targets without one are dropped.
- **The closure is checked at `--lock`, not in the plan.** pip resolves markers and ranges,
  wheels only, per target; the plan checks the package's own Requires-Dist for direct
  references (`DEPENDENCY_UNSUPPORTED`).
  - *Rejected:* resolving the closure in the planner (a second resolver to keep in step with
    pip's).
- **Classification:** `stdio_mcp` from an `mcp-name:` line (the MCP Registry's PyPI marker)
  or an unconditional dependency on `mcp` or `fastmcp`.
- **`LICENSE_COPYLEFT_NO_SOURCE`** is wired: a copyleft or unknown license, no sdist and
  platform wheels; a person names the source in `[build.sources]`.
- **Ruleset 3**; the descriptor's schema is unchanged: sdists are artifacts under `any` (the
  builder downloads one as a copyleft wheel's source), and the planner reads wheel tags from
  the file names.
- **PyPI references are normalised** by PEP 440 (`1.0-alpha1` is `1.0a1`).

**Decided with the 15.9 plans (maintainer, 2026-12-29):**
- **An update is the recipe relocked at a newer version**, never a re-import: a reviewer's tests,
  rights and `[about]` stay. The version is the package index's latest, compared per ecosystem
  (semver, PEP 440); never a lower one.
- **Stale license exceptions are removed by the factory, only removed** (`precheck.py --subset`
  checks it): a script never widens what was reviewed.
- **Quarantine is Can Hub's listing, not a revocation.** A person lists a published version in
  `factory/quarantine.toml`; it leaves the signed catalog and the lists, its page stays, the
  build won't publish it again. `cant` doesn't check it: copies already pulled keep running.
  The factory only flags candidates.
  - *Rejected:* `cant` warning or refusing on a quarantined can from the catalog (a revocation
    that holds only online, needing an override and its own design).
  - *Rejected:* the factory opening quarantine pull requests itself.
- **Metrics are the factory's own data**, one row a day in `factory/metrics.json`, computed from
  the queue alone. No telemetry from users.

### A wheel's source may be another project's (2026-12-27)

psycopg-binary (LGPL-3.0, pulled in by Postgres MCP Pro's `psycopg[binary]`) has no source
distribution on PyPI: its wheels are built from psycopg-c's, released with it at the same
version. `--lock` refused it (no source to pin), correctly. Decided (maintainer, 2026-12-27):
Canfile `[build.sources]` (python preset) names, per package, the PyPI project whose source
distribution at the same version is its source; `--lock` pins that one (by PyPI's SHA-256) and
the SBOM points to it. The gate is unchanged: a source is still pinned, never skipped; the
named project must have that version's source distribution (no fallback to the wheel), and an
entry for no package that needs a source is refused as stale. Rejected: an arbitrary source URL
per package (unverifiable against the release), and leaving such servers out.

### Overrides of npm packages (2026-12-25, 0.0.55)

The latest releases of several MCP servers pin dependencies with high-severity advisories that
have fixed versions: `@modelcontextprotocol/sdk` 1.26, `handlebars` 4.7.8, `node-forge` 1.3.1.
The cans' osv gate (cantainer/cans `ci/gate.py`) blocks them, and the maintainer's rule is that
a gate is never loosened to publish.

`[build.overrides]` (node preset) raises a package to an **exact** version wherever it is in
the tree, through npm's own top-level `overrides`:
- it's written into the scratch `package.json` for `--lock` and for `npm ci`, and into the
  rebuilt lock's root entry;
- it's part of `[lock.inputs]`, so a change makes the lock stale;
- an override that matches nothing in the resolved tree is refused, so a Canfile never claims a
  fix it doesn't make;
- the recipe's comment names the advisory, and the can's tests show the server still works.

Rejected:
- **An accepted-finding entry for each advisory.** That explains a risk instead of removing it,
  so it's kept for findings that truly can't be reached.
- **Ranges or nested selectors (`a > b`).** An exact version is what the lock and a reviewer
  can check.
- **Overrides for PyPI.** Not needed yet: no python can hit the gate.

### License files in another package (2026-12-14, #135)

A Debian package's license statement is its `usr/share/doc/<package>/copyright`, shipped in the
can and named as its `cantainer:license-file`. Debian Policy §12.5 lets a package's
documentation directory be a symlink to another package's of the same source package that it
depends on: `libgcc-s1`, `libstdc++6` and `libgomp1` link to `gcc-14-base`, which owns no
library, so no lock pinned it and those packages had no license in any can's SBOM.

`cant build --lock` now follows such a link for the libraries a can ships (not the strip tool):
the target, a plain sibling name, is pinned in `[lock.libs.<arch>]` like any package if the
snapshot has it with the same `Source` (name and version); otherwise the lock says why it
didn't follow it. The build names the target's copyright as the linking package's license
file, and the SBOM attributes the shared file to the package it sits in.

Rejected: a new lock table for documentation packages (`Lock` denies unknown fields, so every
`cant` before it would refuse a relocked Canfile; in `[lock.libs]`, an older `cant` still builds
it, only without the link); reading `debian/copyright` from the source package (gcc's sources at
build time, for one file the binary packages already carry).

### Release archives with their own libraries (2026-12-13, Phase 13.2b)

Upstream builds such as llama.cpp's ship libraries next to their programs (found through
`RUNPATH $ORIGIN…`), soname links between them, and plugins loaded with `dlopen`. The `binary`
preset refused all three: the library resolver only looked in the Debian sysroot, archives with
links were refused, and only `run` got its libraries resolved.

- **`$ORIGIN` resolves in the program's own files:** the sysroot resolver takes a second
  directory (the unpacked source at `--lock`, the staging root at build time); a `RUNPATH`
  entry that expands inside it is searched there, as the loader does at run time, and a file
  found there counts. Nothing else searches it, and a link out of both directories is still
  missing.
- **Links become copies:** a wanted link is written as a regular copy of the unpacked file it
  ends at (followed like the `.deb` reader's links: relative to the link, at most 40 hops).
  Same bytes, same blob, so a copy costs nothing in the can, and the tree, the packer and the
  launcher stay without links.
- **`include` is an ELF root:** every ELF file under `include` (checked to be for the
  architecture) has its libraries pinned at `--lock` and packed at build time.

Rejected: symbolic links in cans (a tree format and launcher change, and links are what lets an
archive point outside itself); searching the whole app directory for libraries (the real
loader doesn't, so the can would work only by accident); following a link's target when the
recipe didn't ask for the target (an unasked file appearing in the can).

### Packing large files: sample first, clone into the store (2026-12-09, Phase 13.1 R2-R3)

A 640 MB model went through a full xz pass (5-8 minutes, about 680 MiB of memory) whose result
was thrown away, because weights don't compress. Files over 64 MiB are now sampled: eight
256 KiB slices, one from the middle of each eighth, compressed together with the same preset; if
they save less than a tenth, the file is stored as it is. The slices stay away from the start:
a first version sampled start, middle and end, and the GGUF's tokenizer (megabytes of text at
the start) made the model look compressible. Measured: the 640 MB model samples at 0.97 and
packs in 5 s with 82 MiB peak memory (it was 5-8 minutes); the 77-117 MB programs in our
published cans sample at 0.19-0.33, so they take the full pass as before and their digests
don't change. The decision depends only on the bytes, so builds stay reproducible; a big file
that compresses overall but not in its samples would be stored raw, a larger can but a valid
one. Rejected: a size cutoff alone (programs over 100 MB compress to a third); a list of
extensions (`.gguf`), which is model-specific.

Installing a local can copied each uncompressed file into the store, so `cant run ./x.can` kept
the model twice. `FsStore::put_file` now tries `FICLONE` first: on btrfs and XFS the store's
file shares the blocks, and it is still read back and hashed before it gets its name. Rejected:
a hard link (the `.can` directory is the user's and writable, so writing to it would change the
store object).

### `cant install`: npm and PyPI are install channels (2026-12-07, Phase 11.5b)

Running every command through the npm launcher costs a Node start per run, keeps a Node process
between an MCP client and the server, and can never get the AppArmor profile (the binary sits in
a directory its user can write). So the launcher is the "try it" path, and the documented one is
`npx -y -p @cantainer/canx cant install`, as `claude install` does for Claude Code. `cant install`
is a subcommand of the Rust binary, so npm, PyPI and the tarball share it and its tests. It copies
`current_exe` (for npm, the platform package's file, which npm checked against its integrity
hash) to `~/.local/bin/cant` (or `--dir`), next to a `canx -> cant` symlink: a hidden file
written, synced and read back, then renamed over the old one. It never downloads.

The version of a `cant` already in the target is read from a marker the binary carries
(`\0cantainer-version=X.Y.Z\0`, kept by reading it through `black_box` for `--version`), never by
running it: an installer running as root must not execute what it finds. An older copy is
replaced; a newer one, or a file without the marker (another program called `cant`), only with
`--force`. `/usr/bin/cant` (the package manager's) isn't copied, and root must say `--system`.

`--system` (as root; `cant` never calls sudo) installs to `/usr/local/bin`, refused unless every
directory up to `/` belongs to root and only root can write it (the check `cant setup apparmor`
uses), then loads the AppArmor profile for the installed path. A user installs first and then
runs `sudo ~/.local/bin/cant install --system`, so sudo needs no Node.

Rejected: a `postinstall` script (see above); running the target's `--version` (executes
whatever is there, as root with `--system`); a launcher warning when its package is newer than
the installed `cant` (a `PATH` search and a 15 MB read on every `npx` run, and the launcher
would inspect binaries outside its package; `cant install` reports versions instead);
self-update (a separate decision).

### PyPI wheels: the binary as the command (2026-12-07, Phase 11.6)

`packaging/wheels.py` (Python standard library only) writes the wheels from the release
tarballs; nothing is compiled. The `canx` wheel for each architecture holds the static binary as
`canx-V.data/scripts/canx`, which pip, pipx and uv install as the `canx` command itself, as Ruff
and uv ship theirs: no Python process between an MCP client and the program. `cant` is a console
script (`canx/__init__.py`, about 40 lines) that finds that binary next to itself and
`os.execv`s it with `argv[0] = "cant"`, so the 11 MB binary is stored once. The binary is
static, so one wheel per architecture carries both the manylinux (glibc) and musllinux tags.
A `py3-none-any` wheel, which installers pick only where no Linux wheel fits, makes both
commands say why (another OS, or a pip too old for these tags) and exit 125, as the npm launcher
does. Wheels are reproducible (fixed timestamps, sorted entries, explicit modes) and checked against
the tarballs before upload; `pypa/gh-action-pypi-publish` uploads them with attestations.

Since 0.0.45 (step 12.3) a fourth wheel, `macosx_14_0_arm64`, holds the darwin binary the same
way (the shim accepts a Mach-O file as the binary). The tag is the minimum macOS `cant`
supports, so pip on macOS 13 and Pythons running under Rosetta (x86_64) get the fallback, which
names both reasons. Apple silicon only, as the darwin tarball.

Rejected: maturin (it would build the binary again instead of shipping the release's); the
binary twice (as `canx` and `cant`: wheels can't hold symlinks); a Python launcher for `canx`
(the npm launcher's costs, without npm's reason); an sdist (it could build nothing useful); a
shell script for `cant` (POSIX `sh` can't set `argv[0]`); a `cantainer` package requiring
`canx` (PyPI allows a workflow only one pending project, and it adds nothing a user needs; the
name can be taken once `canx` exists); TestPyPI first (`ziglang` already publishes static
binaries with the same mixed tags, and the PyPI step runs last in the release job, so a
first-upload failure leaves the other channels done).

### Signed cans: cosign in CI, sigstore-verify in `cant` (2026-12-06, `cant` 0.0.24, Phase 11.2)

Publishers sign with **cosign 3** (`cosign sign REF@DIGEST`, keyless in CI or with a key); `cant`
only verifies. cosign 3 stores a Sigstore bundle (DSSE envelope, in-toto statement whose subject
is the can's index digest, predicate `https://sigstore.dev/cosign/sign/v1`) as an OCI referrer of
the index, through the referrers tag `sha256-<hex>` where the registry has no referrers API
(GHCR and CNCF distribution don't). `cant pull` reads it with `oci-client`'s `pull_referrers`
(which falls back to the tag) and verifies it with **`sigstore-verify` 0.18.0** (pinned exactly:
pre-1.0, its API moves between minors) against Sigstore's trust root, fetched through its TUF
client and cached in the data directory, a protected path. Then it checks the **signer** against
the trust policy's entry for the repository, not merely that someone signed it.

**Crypto on ring.** `sigstore-verify`'s crypto defaults to `aws-lc-rs`, the C build we declined
for TLS (below). Its crypto crate takes a provider at run time, so ours is a ~100-line
verification-only provider on `ring` (`cant-registry/src/sigstore.rs`); `ring` has no P-521,
ML-DSA, Ed25519ph or prehashed ECDSA, which Sigstore's public instance and cosign's DSSE
signatures don't use, and those are refused. CI fails if `aws-lc-sys` enters the tree.

**Verify at pull, check a record at run.** `cant pull` verifies before downloading any blob and
records the signer beside the reference; `cant run` / `canx` compare that record with the policy
as it is (string comparison, no network, no crypto), so starting a can costs nothing more, and a
policy change takes effect at once ("pull it again").

**Policy: require, opt out by file** (maintainer). An entry covers a repository or a prefix
(`/*`), first match wins (user file, system file, built-in `ghcr.io/cantainer/*`), and names a
keyless identity + issuer (exact), a key, or `signature = "none"`. No entry, no pull.

**No offline key signatures** (a library limit, maintainer's decision): `sigstore-verify` accepts
no bundle without a transparency log entry or an RFC 3161 timestamp, even with log checks
skipped, so key entries require the log like keyless ones; `cosign sign --key` logs by default.

*Rejected:* a `--allow-unsigned` flag (an agent could pass it); verifying the bundle on every
run (~ms and a cached trust root on the hot path, for nothing the record doesn't give); the
`sigstore` 0.15 crate (older cosign layout, no bundles); `aws-lc-rs`; patterns with wildcards
inside a path (an entry should cover only what its author can see); signing in `cant push`
(cosign does it well, and keyless signing needs an OIDC flow `cant` would have to carry).

### Approval, and pulls on first use (2026-12-06, `cant` 0.0.25, Phases 11.3-11.4)

**What is approved is the manifest's rights** (`cant_policy::Rights`): paths as written
(`$CWD/src`, `~/.cache/x`), network, sockets, exec targets, cants, environment names. Not the
effective policy of one run: that depends on the directory and on the files named on the
command line, which are the user's choice each time. Kept per repository and signer
(`approvals/<registry>/<repository>.toml` in the config directory, a protected path) with the
digests accepted; an update is covered when each of its rights is (a path by itself or a
directory above it, a host by itself or a `*.` pattern, a variable by itself or a `PREFIX*`).

**The terminal, or nothing.** The question goes to `/dev/tty`; stdin is the program's. A `cant`
inside a cant, or started by a supervisor, never asks: a sandboxed program mustn't be able to
put a prompt in front of the user. They (and runs without a terminal) need a stored approval or
`--approve-if-within`, which is checked again by the supervised child (same argv), so no
environment variable skips it.

**Approval policies are names, read from protected directories.** `--approve-if-within NAME`
reads `<config>/cantainer/approve/NAME.toml`, else `/etc/cantainer/approve/NAME.toml`; a path is
refused when the command line is parsed, and the file is located before anything is pulled, so a
misspelt name fails even for an approved can. Whoever writes the command line (an agent, an MCP
config, a CI job's inputs) can't write those directories from inside a cant, so it can't widen
the envelope. (0.0.25 took a path: an agent could write `network = "any"` into the project and
pass it.) The lookup uses the same configuration directory as approvals and the trust policy,
`XDG_CONFIG_HOME` included (see "Protected paths follow XDG" below).

**Pull on first use, then pinned.** The ref file a pull writes is the tag's pin: later runs use
it with no network until `--refresh`. Only the outermost `cant` pulls. Two pulls of one can
take turns (an `flock` per index digest); before, they wrote the same staging files.

**Protected paths follow XDG.** `cant_policy::Xdg` resolves the configuration, data and state
directories once, for what `cant` reads and for what it protects: a home-relative protected
path under `~/.config`, `~/.local/share` or `~/.local/state` is protected at both places. A
parent cant can set `XDG_*` for a nested `cant`, which then reads another policy, but the
nested run stays inside the parent's Landlock domain, so it gains nothing.

*Rejected:* approving per digest only (every update would ask again, which trains people to say
yes); an "always allow" answer; asking on stdin (an MCP client's stream would answer); storing
`--approve-if-within` approvals (a later run without the policy would inherit them); a policy
path checked for being protected (symlinks, races, and a second copy of the protected-path
logic); a policy digest on the command line (whoever writes the command line writes the digest);
ignoring `XDG_CONFIG_HOME` for policies only (inconsistent with approvals and trust, and a
nested run gains nothing from it); the union
of all approved rights (an approval should describe one can someone looked at); pulling inside
a cant (the store is read-only there, by design).

### Manifest lookup

Order: `~/.config/cantainer/cants/` (the user), `/etc/cantainer/cants/` (the administrator),
then the manifests compiled into `cant` from `crates/cantainer/cants/`. The first match wins.

**Built in, not installed as files.** `cargo install` and `cargo binstall` install only the
binary, so a data directory (`/usr/share/cantainer/cants`, or one found relative to the
executable) would leave those installations without manifests, and finding it relative to the
executable is fragile across packaging layouts. Compiling them in costs a few kilobytes and
keeps each manifest in step with the `cant` that understands its format. Packages create an
empty `/etc/cantainer/cants` for administrators.

**Rejected: the current directory.** 0.0.1 fell back to `./examples/`. That let a repository you
`cd` into choose the manifest for a name such as `git`: it couldn't reach protected paths, but
it could grant itself the network or more of the file system. Removed in 0.0.2; a path such as
`cant run ./cants/x.toml` is still explicit.

### TLS for registries: rustls with ring, and a C toolchain

`cant push`/`pull` talk HTTPS to registries through `oci-client` (reqwest, rustls). rustls needs
a crypto provider, and the mature ones contain C and assembly: `aws-lc-rs` (the default) and
`ring`. We use **ring**: widely used and reviewed, and it builds with clang or the target's
gcc without CMake. Consequence: the workspace is no longer pure Rust. Building for another
target needs a C compiler for it: the cross GCC packages for aarch64/riscv64 glibc, `musl-gcc`
for x86_64 musl and native aarch64 musl, clang for aarch64 musl from x86_64. CI, the release
jobs and the dev container install them; `dev/check.sh` lists them.

*Rejected:* `aws-lc-rs` (needs CMake and more toolchain for cross builds); a pure-Rust
provider (`rustls-rustcrypto`), experimental and unaudited, not for security software; making
the registry an optional feature, which leaves the shipped configuration unlinted on most
targets. Also accepted: the release binary grows from 3.1 to 8.9 MB; startup of `cant run` is
unchanged.

### macOS: native, no VMs (direction decided 2026-12-16; design pending, Phase 12.2)

`cant` on macOS will enforce a can's label with Seatbelt profiles generated from the same
`Rights` that Landlock gets, applied in-process (`sandbox_init_with_parameters`, through one
documented unsafe shim; the maintainer prefers it to chaining `/usr/bin/sandbox-exec`) before
`cant` execs the program, and cans gain darwin builds. The
12.1 spike (design/research/MACOS.md) found this enforces what a label says, files, exec, network
through `cant-proxy` and macOS services, with two differences from Linux:
- nested cants can't narrow (Seatbelt doesn't stack);
- inherited stdio files need path grants.

As built (12.4, `crates/cant-launch/src/darwin/`):
- `profile.rs` (pure, tested on every platform) turns the `Policy` into SBPL: deny default; each
  grant as `subpath` read/write/exec; stat of the directories above them; a fixed base
  (process-fork, signals within the sandbox, sysctl-read, `/` and the `/etc` `/var` `/tmp`
  links); `mach-lookup` of logging only, plus trust, network configuration and opendirectoryd's
  libinfo (name resolution) with `network = true`. Paths are parameters, never literals.
- `mod.rs` plans like Linux minus ELF resolution: macOS's libraries (`/usr/lib`,
  `/System/Library`, the cryptexes) are runtime grants. At exec: pending files, then
  `sys::apply` with the standard descriptors that are files or terminals granted by path
  (`F_GETPATH`), then `execve`.
- `sys.rs` is the shim: `sandbox_check`, `sandbox_init_with_parameters`, `sandbox_free_error`.
- Nesting: already sandboxed with `CANT_POLICY` set means a cant inside a cant: nothing is
  applied, a notice is printed. Already sandboxed without it: refused (`ForeignSandbox`).
- Cans, supervised (project-writing) cants and `lint` are refused on macOS until their steps
  (12.6-12.12). Refused at launch, not when planning, so `inspect` and `--explain` work.

Allow lists (12.5, decisions by the maintainer 2026-12-17):
- The `cant` the user started supervises, as on Linux: it binds `cant-proxy` on
  `127.0.0.1:0`, then starts `cant` again with `CANT_PROXY_PORT`. That child plans, calls
  `Plan::use_proxy` (the proxy variables) and applies a profile whose only network rule is
  `(remote ip (string-append "localhost:" (param "PROXY_PORT")))`, plus `localhost:N` for the
  user's loopback hosts with `--allow-loopback`. The port is a parameter, so the text is the
  same every run (the 12.9 cache). No handshake: the listener exists before the child starts.
  Without a port an allowlisted cant is refused (`LaunchError::NoProxy`), never run open.
- Hosts are enforced on every Mac; there is no ports-only fallback.
- Mach services for an allow list: trust and configuration (TLS through the tunnel) and libinfo
  (user and group lookups), not mDNSResponder or the DNS configuration. In tests a program's
  own name lookups fail.
- The proxy refuses this machine's own addresses, read with `getifaddrs` (`nix`, safe).
- The supervisor (`supervise.rs`) is shared: signal forwarding and the re-exec are portable;
  the subreaper, orphan reaping and the leftovers kill stay Linux-only (sessions are 12.12).
- Accepted: an unsandboxed local process could use the proxy while it runs (only to the list's
  hosts); macOS can't tell who is on the other end of a TCP connection.
- Nested: an allowlisted cant inside a cant starts no proxy; it keeps the enclosing sandbox,
  and the enclosing proxy's variables if any.
- Rejected: `fork` (or `pre_exec`) to apply the profile in the child without starting `cant`
  again. Both need `unsafe`.

Cans (12.6, decisions by the maintainer 2026-12-17: test cans from `cant pack` on a Mac, zot as
the macOS test registry):
- Almost all of the can stack was Linux-only by `cfg` convenience; it is now built for Linux and
  macOS. Linux-only by nature: FICLONE, `cant pack`'s ELF closure, the loader launch, `lint`
  (ptrace) and `build` (Debian sysroots).
- The OCI platform is `darwin/arm64` (`oci_os`: Rust's `macos` is OCI's `darwin`).
- `cant pack` on macOS: a Mach-O program is its own closure (macOS's libraries are the
  system's), no loader, upstream bytes and signatures kept. ELF programs and scripts are
  refused, and so are programs on the sealed system volume (`/System`, `/bin`, `/sbin`, `/usr`
  but `/usr/local`): macOS starts Apple's platform binaries only from where they're installed
  (launch constraints), so a copy is killed at start (found building 12.6: a `cp` of
  `/usr/bin/grep` exits 137, a program built with `cc` runs from anywhere).
- A darwin can runs like a manifest cant, from its installed root (hard links into the store,
  which keep code signatures; clones since 0.0.64, see "macOS can roots are clones"). A can with a loader on macOS is a Linux can: `LinuxCan`.
- The store clones on APFS through `std::fs::copy` (`fclonefileat`; 195 MB stored used no
  space), no new unsafe code.
- Case and normalization: the root is built in an empty directory from distinct tree paths, so
  "already exists" while building it means the file system folded two names into one; the can
  is refused (spec §4.1). This detects exactly what the volume folds, with no probe file and no
  Unicode tables. The hard-link fallback no longer copies over an existing path.
- macOS's `/bin/sh` runs the shell `/private/var/select/sh` names: a cant that may exec `sh`
  gets that link and its target too.
- The working directory itself is readable on macOS (maintainer, 2026-12-17, building 12.8; it
  was rejected in 12.4): macOS's `getcwd` opens the directory, and Node calls it at start, so
  without it every node can failed unless started from `/` or a granted directory, and MCP
  clients start servers in a project directory. The rule is `file-read*` on the directory as a
  `literal`: its names can be listed, no file in it or directory below can be read. Not when
  the working directory is a protected path a cant may not read or inside one (`~/.ssh`): there
  `getcwd` still fails. The home directory only contains protected paths, so its names are
  listable. A difference from Linux, where `getcwd` needs nothing and listing needs a grant.
  Rejected: stat only (`file-read-metadata`), which `getcwd` doesn't accept (`/bin/pwd` only
  seemed to work through `$PWD`); an opt-in label field (a spec change for every node recipe).
- A manifest path that goes through symlinks (Homebrew's `/opt/homebrew/opt/NAME`, a link to
  `../Cellar/NAME/VERSION`) also grants reading each link, at its real location: Seatbelt
  checks every link a lookup follows, Landlock none. A link's path is never a directory, so
  the grant covers the link alone. Linux grants are unchanged.
- So are the symlinks `cant` itself was started through, for a cant with `cants` (2026-12-31):
  Homebrew links the program, Nix the directory, and the inner `cant` wasn't found. Each link
  alone, read-only. Rejected: telling users to name `cant` by its real path.

darwin cans from `cant build` (12.7, decisions by the maintainer 2026-12-17: opt in with
`[build.darwin]`; the same rights on every platform, `[pack]` may differ):
- Built on Linux, `cant build --platform darwin/arm64`, from upstream's darwin files: nodejs.org,
  python-build-standalone's `aarch64-apple-darwin`, or `[build.darwin]`'s archive for `binary`.
  No Debian packages, no loader, **nothing stripped or re-signed**: a Mach-O changed after
  signing is killed at start, and keeping upstream's signatures avoids carrying a signer
  (apple-codesign) in `cant`. Lock keys stay `amd64`/`arm64` for Linux (existing locks are
  unchanged); darwin's is `"darwin/arm64"`.
- **Checked when built, not when run:** every Mach-O the system loads must be arm64 (or
  universal with an arm64 slice) and carry `LC_CODE_SIGNATURE`, and no ELF file may be in a
  darwin tree (`cant_pack::macho`, a small reader, no crate). This catches a Linux wheel or
  archive that slipped in.
- npm runs on the build machine's Node with `--os=darwin --cpu=arm64`, so optional native
  packages are the Mac's (esbuild's `@esbuild/darwin-arm64`, checked 2026-12-17). pip and
  `compileall` run on the build machine's CPython of the same release: wheels are picked with
  `--platform macosx_{11..14}_0_{arm64,universal2}` (macOS 14 is `cant`'s minimum), and
  bytecode is the same on every platform of one CPython version.
- `binary`: `[build.darwin] run` is where the program is in the darwin archive; it is placed at
  `build.run`, so the entrypoint, and with it the label, is every platform's.
- **Same rights, `[pack]` may differ** (spec §2.1): a darwin build has no Debian copyright files
  (`/usr/share/doc` in `include`), and a binary's darwin `include` names `.dylib`s. Configs
  with equal digests are equal; otherwise the runtime (pull, install, merge) reads each config
  and compares them without `[pack]`, naming the first field that differs. Consequence:
  `cant` 0.0.44 and earlier compare digests and refuse such a can ("every platform must declare
  the same rights"), failing closed; a can only gets a darwin build once its users have 0.0.45.
  Rejected: writing the Linux `[pack]` into the darwin config (an empty `/usr/share/doc` in the
  darwin tree) to keep digests equal, which can't express a binary whose darwin files have
  other names.
- The SBOM names the platform (`cantainer:platform`) on every can, and for darwin the oldest
  macOS (`cantainer:requires`); macOS's frameworks are the platform, not components, and the
  build machine's package database is never asked about a darwin can's files.
- Checked 2026-12-17: server-memory (node), github-mcp-server (Go binary) and mcp-server-fetch
  (python), built on arm64 Linux, answer MCP `initialize` on a Mac.
- **Built on a Mac too (12.13, 2026-12-19).** `cant build` compiles on macOS; there its default
  and only platform is darwin/arm64 (a Linux target is refused: a Linux can's tools are Linux
  programs). The tools are the darwin runtime the lock already pins (`tools_key()`), run by
  `run_in_cant` in a Seatbelt cant, the same release as Linux's, so their output is the same:
  the three recipes above built byte for byte the same on a Mac and on arm64 Linux, and
  macos.yml's `repro-darwin` compares a Node and a Python Canfile on every change. `--lock`
  works on a Mac for every platform: the ELF reader (`cant_launch::elf`) now compiles
  everywhere for the Linux targets' sysroots, and a Mac's lock was identical to Linux's. Found
  on the way, and fixed for Linux too: pip writes this machine into a Python can
  (`direct_url.json` with the wheel's scratch path, and `RECORD` lines hashing `bin/` scripts
  that start with this machine's Python), so Python cans differed between machines or
  temporary directories; `forget_this_machine` removes both. Files are written with their mode
  set explicitly (no umask), and a darwin can with two paths that differ only in case is
  refused (one file on a Mac's disk). Rejected: running the Linux tools on a Mac (they're Linux
  programs; no VMs on macOS).

#### Compiled Seatbelt profiles are cached (2026-12-18, Phase 12.9)

Compiling a profile is most of a cant's start on macOS (`cant run cat FILE`: 13.5 ms with the
compile, 5.1 ms without; bare `cat` 1.2 ms; hyperfine, 300 runs, M-series, macOS 27.2). So
`cant` keeps the bytecode (`crates/cant-launch/src/darwin/cache.rs`):

- **The shim** (`darwin/sys.rs`) gains `sandbox_compile_string` with a params object,
  `sandbox_free_profile` and `sandbox_apply`, as WebKit uses them. `sandbox_apply` takes the
  private `sandbox_profile_t` (`{builtin, data, size}`); `compile` refuses a result of another
  shape (a builtin name, no bytecode, over 1 MiB), so a changed layout is never cached.
- **Key:** sha256 of a format tag, the whole `SystemVersion.plist`, `cant`'s version, the
  profile text and each parameter, length-prefixed. Paths are compiled into the bytecode, so
  other files or another working directory are another key: repeated identical runs hit (an MCP
  client restarting its server, `canx NAME`, a script's loop), new arguments compile as before.
- **Where:** `$XDG_DATA_HOME/cantainer/profiles/<build>/<key>`, 0600 in 0700 directories,
  written to a temporary file and renamed *before* the profile is applied (afterwards the
  process can't reach the directory). `profiles/` is a **secret** protected path on macOS, not
  read-only like the rest of the data directory: its entries name the paths other cants were
  run on.
- **Never weaker:** an entry is used only if it is a regular file (not a symlink) of this user,
  writable by no one else, at most 1 MiB, matching its sha256 header. Anything else, bytecode
  the kernel refuses (EINVAL; checked), a failed compile or a failed write falls back to
  `sandbox_init_with_parameters` as before 12.9. The cache costs speed at worst.
- `CANT_PROFILE_CACHE=0` turns it off; `--explain` says `cached`, `not cached yet` or
  `cache off`; `cant gc` removes other builds' entries and those not used for 30 days (a hit
  sets the entry's mtime), `--now` all.

*Rejected:* `~/Library/Caches` (not protected, a cant could plant bytecode); a profile with the
run's paths left out for more hits (the paths would then need enforcing some other way, i.e. a
weaker profile); signing or MACing entries (a process that can write the protected directory
is the user outside any cant, who can already change `cant`'s configuration).

*Rejected (maintainer, 2026-12-16: "No vms. Not an option"):* running the Linux cans in a per-run
micro-VM (Virtualization.framework, libkrun, Apple's Containerization). It was the earlier
recommendation, for keeping one artifact and one security model.

### Self-scans with OMG Security, monitoring first (2026-12-31, maintainer; design/OMG-SECURITY.md)

Cantainer's dependencies (`Cargo.lock`, the docs' pinned Python, the npm launcher), its
workflows, what every registry serves for the last release, the delivery repositories'
workflows and the release's own SBOM (`cantainer-X.Y.Z.cdx.json`, CycloneDX 1.6, signed in
`SHA256SUMS` from 0.0.67) are scanned by OMG Security on each change and weekly (`omg.yml`).
The results go to code scanning.

- **Three results:** clean, findings, or incomplete; an incomplete scan is never shown as clean
  (`executionSuccessful: false` in its SARIF).
- **Monitoring mode:** nothing blocks. Rules come after the coverage is measured, with the
  maintainer's OK.
- **The SBOM is what the binary links:** `cargo tree -p cantainer -e normal --target T` per
  shipped target. `cargo metadata`'s graph was rejected: it resolves the workspace's features,
  dev-dependencies included, and listed about 20 test-only crates. The release's `verify` and
  ci.yml check it against `Cargo.lock` (every component, version and hash). It's reproducible:
  no timestamp, no serial number.
- **Least privilege in release.yml:** no job holds more than two write scopes. The image is its
  own job; obs-watch.yml starts on `workflow_run` rather than being dispatched.
- **Every action is pinned by commit SHA.**

**Rejected:**
- OMG's own GitHub Action: no published release or SHA to pin, and it wants
  `pull-requests: write`.
- OMG's badges as evidence: they're name-level and say "clean" for unknown names. They're shown
  with that caveat.
- Replacing OSV, CodeQL or the cans' scanners: OMG is an additional view.
- Trusting OMG's "partial" flag as an advisory gap: it reflects its sampled behaviour analysis.
  Advisory completeness is judged by the match scope, result limit, count and unresolved
  advisories; OSV settles those.

## Cans (design only)

### `cant build`: recipes for cans (2026-11-29, in progress)

`cant build` turns a Canfile ([CANFILE.md](../docs/reference/canfile.md)) into a can. Decisions, with the
maintainer's approval (design/PLAN-MCP-CANS.md, Phase 3):

- **Declarative, presets instead of build steps.** A Canfile names pinned inputs and the label;
  a preset (`node`, `binary`, later `python`) is fixed code that knows how to stage that runtime.
  A preset may set environment variables and pass `HOME`, never widen the label (file grants
  outside the can, network, programs); `--explain` and `inspect` show what it added and why.
- **`cant build` downloads everything itself and checks every hash; npm and pip then run inside
  a cant with no network** (`npm ci --offline`, `pip install --no-index`). Only `--lock`, which
  resolves a new tree, runs them with network, still inside a cant and without `~`. Rejected:
  "network only to the lock's hosts", which can't be enforced (Landlock filters ports, not
  hosts); running npm on the host (install scripts and the network with the builder's rights).
- **One file, lock embedded** after a marker line, with `[lock.inputs]` recording what it was
  made from; a lock made from other inputs is stale and refused. Rejected: a separate
  `Canfile.lock` (maintainer's choice); a format-preserving TOML rewrite (the generator owns
  everything below the marker and rewrites only that).
- **Code in the `cantainer` crate** (`src/build/`), not a new crate: it needs the packer and the
  sandbox, which that crate already has, and a new crate needs a first manual publish. It can
  move out if another tool needs it. **Amended 2026-12-27 (Phase 15.2):** `cant import` needs
  it, so it is the `cant-build` crate now (design/CAN-IMPORT.md §2); the caller passes the
  `cant` that sandboxes package managers and `strip` (`cant_build::Context`).
- **Labels with `$CAN` paths, staged under `/opt/can/<name>`** inside the can, so every can lays
  out its files the same way.

### Installed cans: hash a file when its stamp changes (2026-11-28)

`cant run` used to hash a can's entrypoint and loader on every run and check only the size of
every other file. For a Node can that cost ~55 ms per start (hashing a 99 MB `node`) while the
code that actually runs, the JavaScript, got only the size check. Now install records each file's
device, inode, size, mtime and ctime (`stamps.json` beside `tree.json`), every run compares them,
and a file whose stamp changed is hashed again: refused if wrong, re-recorded if right. Startup
overhead for that can went from ~50 ms to ~3-5 ms.

This is the comparison rejected above for sessions, so why here: timestamps are coarse, and a
same-size rewrite in the same clock tick as the stamp would go unnoticed. For sessions that
window is the agent's whole run, against a writer that is running right then; here it is the
moment `cant` records a stamp, and the only writer that matters is software running as you, which
can rewrite `stamps.json` as well (SECURITY.md: local store tampering). The check is for
accidents; fs-verity is the fix for attackers.

**Amended 2026-12-24 (0.0.53): a stamp vouches for a file only once the file has settled.** The
window above wasn't rare: install opens the can at once, so every file's stamp was recorded in
the tick of its own writing, and a same-size rewrite in that tick kept the stamp. 0.0.52's OBS
builds hit it in a unit test on 3 of 8 x86_64 machines. Now `open_installed` reads the clock
once before it looks at any file, and records (and trusts) a file's stamp only if the file's
ctime is more than 2 s older (`settled` in `cant-pack/src/install.rs`). A write after that moment
gets a later ctime than the one recorded, whatever the filesystem's timestamp granularity (2 s
covers FAT's); a write during the run is caught by this run's hash or the next. A file changed
less than 2 s ago, in practice a just-installed one, is hashed on every open until it settles.
`stamps.json` carries a version (2): an older record vouches for nothing, so every file is hashed
once and stamped again. A clock set back makes files look unsettled: hashed, the safe direction.

Rejected: a probe file written on each open, its time the reference (exact on any filesystem,
but a write on every `cant run`); comparing ctimes with the coarse clock exactly (truncated
differently on 1-second filesystems); hashing every file on every run (the start-up cost stamps
exist to avoid).

Rejected: hashing the entrypoint every run (cost grows with the runtime, protects the wrong file
for interpreters); hashing at pack time only (install already verifies every blob against the
digests from pack time; what the run-time check guards is the installed copy afterwards).

Redistributable, signed cants as OCI artifacts are designed in [CANS.md](CANS.md) and
[spec/can-format.md](../spec/can-format.md). Decisions recorded there, with rejected alternatives
in CANS.md section 11:

- **One blob per file**, not tar layers (rejected: tar layers, Nix-style relocation,
  AppImage-style squashfs, mount namespaces by default).
- **The can runs through its bundled loader**, with a hard-link view of its own files, so v1 still
  needs no namespaces. Mount namespaces are an opt-in v2.
- **Host allowlists need a network namespace and a proxy**; Landlock network rules are
  port-only. Open decision for the maintainer (CANS.md, Decision A).

### Network host allowlists: a namespace and a filtering proxy (2026-12-03, `cant` 0.0.18, Phase 6)

**Decided** after the 6.1 spike (design/NETWORK-ALLOWLIST.md §10): a cant with `network = { allow
= [...] }` will run in a user + network namespace with only loopback; a listener made inside it
is handed out over SCM_RIGHTS to a filtering `CONNECT` proxy in the supervisor, its only way out
(6.4). Landlock filters ports, never addresses, and seccomp can't read a `sockaddr`, so nothing
weaker can enforce a host. Where the namespace can't be made, an allow list limits TCP connects
to its ports (Landlock) and `cant` warns (maintainer's choice over refusing to run, 2026-12-03).

**As built (6.4, `cant` 0.0.19).** The `cant` the user starts supervises (as for watched cants)
and starts `cant` again. The listener handoff goes over a Unix socket in a fresh 0700
directory named by `CANT_NETNS`, not an inherited socketpair: claiming an inherited descriptor
by number needs `unsafe` (`OwnedFd::from_raw_fd`), which the crates forbid. The supervisor
accepts only its own child (`SO_PEERCRED`) and removes the socket at once. `lo` comes up over
netlink (`RTM_NEWLINK`), not `ioctl(SIOCSIFFLAGS)`, for the same reason. Inside, Landlock allows
TCP connects only to the proxy's port; the user maps to itself (not root), so `execve` leaves
the program no capabilities in its namespace. Rejected: refusing allow lists where namespaces
don't work (breaks every networked can on stock Ubuntu until 6.5); letting `unix_sockets` with
an allow list (systemd-resolved's socket resolves names around the proxy): refused in the
manifest.

**Hosts the user names (6.6, `cant` 0.0.20).** Several servers reach hosts only their user
knows (Grafana, a Kubernetes API server, a remote MCP server), often private and sometimes by
IP. Three sources, each for one run: `--allow-host`, `allow_env` variables, URL arguments
(`operands = "url"`: the powerbox for hosts). The proxy treats them apart from the manifest's
entries: private addresses and exact IP `CONNECT`s allowed, loopback and own addresses only
with `--allow-loopback` (maintainer's choice, 2026-12-03, over refusing loopback outright:
local services are a real use case, and the flag keeps DNS from pointing a name at them
unasked). Rejected: a fixed list per recipe (can't name the user's hosts), a "public internet"
mode for mcp-server-fetch (it stays `network = true`).

**Loopback hosts inside the namespace (6.6c, `cant` 0.0.21).** With `--allow-loopback` and a
loopback host (`localhost:3000`), 0.0.20 still set `NO_PROXY=localhost,127.0.0.1,::1`, so
clients dialed the cant's own empty loopback and failed. Emptying `NO_PROXY` fixes Node,
Python and curl, but Go's `httpproxy` never proxies `localhost` or loopback addresses. So for
each such port the allow-list child binds `127.0.0.1:PORT` and `[::1]:PORT` in its namespace
(listeners passed to the supervisor over the existing socket, `SCM_RIGHTS`), and the supervisor
forwards each connection to the same address and port on the host (`127.0.0.1` and `::1` for
`localhost`, else the address the user named). The proxy's own checks don't apply there: the
user named exactly that port. Forwarding inside the namespace was the maintainer's choice
(2026-12-05).

**Empty allow lists (6.6c).** `allow = []` is accepted: kubernetes-mcp-server's API server is
in the user's kubeconfig, so only `--allow-host` can name it. Without a host, the cant reaches
nothing, and `--explain` says `no host yet (add one with --allow-host)`.

**The user's proxy (6.6b, `cant` 0.0.21).** The cant's proxy reaches allowed hosts through the
user's own proxy when one is set: `http://` from `HTTPS_PROXY`, else SOCKS5 from `ALL_PROXY`
(both `socks5://` and `socks5h://` send the host name, so the SOCKS server resolves it, as the
proxy never resolves names for a host it forwards). Logins from the URL go as Basic or RFC 1929
user/password and are redacted in every message. `NO_PROXY` follows Go's rules (suffix match,
leading dot, `*`, ports, CIDR for IP hosts); matching hosts are dialed directly, after the
allow-list check, which `NO_PROXY` never bypasses. Honoring `NO_PROXY`, and logins for both
upstream kinds, were the maintainer's choices (2026-12-05). Not supported: SOCKS4, and
`HTTP_PROXY` (clients use it for plain HTTP, not for `CONNECT`).

**Nested allow lists (6.7, 2026-12-24, `cant` 0.0.54).** A nested cant with a narrower list
runs a proxy of its own on a loopback port the outermost cant reserved, chained through the
enclosing proxy; Landlock's TCP rules (stacked) leave its program only that port. No second
namespace: seccomp keeps refusing `CLONE_NEW*` inside a cant. Where it can't be narrowed
(ABI < 4, more than 8 levels, no enclosing proxy) the label and a warning say what applies, and
`canx` refuses. Details and rejected alternatives: design/NETWORK-ALLOWLIST.md §7.

**Coverage of the exec path (2026-12-03).** A successful `cant run` ends in `exec`, which
skips the profiler's exit handler, so the code that ran in that process was never measured.
In coverage builds only, `cant_launch::flush_coverage` calls `__llvm_profile_write_file` before
`exec` and before the supervisor dies from a signal (the sandbox keeps the profile directory
writable, and nested cants get `LLVM_PROFILE_FILE`). It is the one `unsafe` call, never compiled
into shipped binaries (maintainer's decision). Rejected: a hidden self-test command (covers
Landlock and seccomp but not the run path), leaving the path unmeasured.

**Distribution (6.5).** The `.deb` ships the profile in `/usr/share/cantainer/apparmor/cant`
and its postinst copies it to `/etc/apparmor.d/cant` and loads it only where AppArmor 4 is in
use (`/etc/apparmor.d/abi/4.0`): an ABI 4.0 profile doesn't parse on AppArmor 3, which has no
user-namespace restriction anyway; a failure never fails the install. Not a conffile, so
AppArmor-3 systems never have it. `cant setup apparmor` covers other paths only when root alone
can write the binary and every directory above it (GitHub's runners make `/usr/local/bin`
writable by others: refused, correctly). One source: `packaging/apparmor/cant` equals
`apparmor::profile` for `/usr/bin/cant`, tested. Rejected: `dh_apparmor` (no debhelper in the
dpkg-deb build), shipping a profile for user-writable paths, recommending `aa-exec`, the
sysctl, or `apparmor=unconfined` in Docker.

**The proxy is its own crate, `cant-proxy`** (maintainer's choice): it parses bytes from the
sandboxed program and decides where to connect, so it is kept small (threads and `std::net`, no
async runtime), depends only on the manifest's canonicaliser (proxy and manifest agree on what a
name is), and is covered 100%. Its rules (NETWORK-ALLOWLIST.md §6): `CONNECT host:port` only,
strict names, the allow list before any DNS lookup, resolve once, refuse any special-purpose
answer (the IANA registries, checked 2026-12-03), dial the checked address. Wildcards over a
public suffix are refused with the `psl` crate.

Rejected: eBPF cgroup hooks and systemd `IPAddressAllow=` (need privileges; systemd fails open
in user managers), seccomp user notification as the main mechanism (IP-shaped policy, a resident
syscall-emulating supervisor; kept as a fallback idea), TLS interception, sandbox-runtime's
bind-mounted Unix sockets (need a mount namespace), and a module in `cant-launch` for the proxy.

**Amended 2026-12-25 (0.0.56): TCP endpoints.** Programs that ignore the proxy (database
drivers) reach allowed names through endpoints. Each exact allowed name gets an address of its
own on the cant's loopback, in a hosts file of the cant's own (bound read-only over `/etc/hosts`
in its mount namespace). Its connections are tunnelled by the supervisor under the proxy's own
rules (`Proxy::serve_endpoint`, the same checks as `CONNECT`). Names are kept, so TLS name
checks work. `allow_env` reads database URLs (logins never quoted) and `{ host, port }` items.
Linux only: on macOS a host only a direct client reaches is refused. Rejected: rewriting env
values to loopback addresses (breaks TLS name checks), endpoints only for hosts the user adds.
Details and the rest in NETWORK-ALLOWLIST.md §12.

### Compression and source formats (2026-12-01, `cant` 0.0.17)

**Cans: xz at preset 9 (can format 4).** Measured on an 83 MB Go binary: gzip -6 (formats 2-3)
29.9% of the size, gzip -9 29.6%, xz -6 19.9%, xz -9 19.6%; unpacking 0.18 s (gzip) against
0.66 s (xz). The maintainer chose the best ratio by default. The dictionary is capped at the file
rounded up to a power of two (deterministic, and small files don't allocate 64 MiB); installing
refuses an xz stream that needs more than 256 MiB. Rejected: gzip -9 (gains almost nothing);
zstd (pure-Rust `ruzstd` encodes only at its fastest level; `zstd` binds the C library); a
`--compress` option with gzip by default until users upgrade (the maintainer chose xz now).
Older cants refuse format 4 cans with "a newer cant may".

**Release sources: tar in any of none/gzip/xz/bzip2/zstd, zip, one compressed file.** One
member writer for tar and zip (normalized paths, no links, limits, exact sizes). Zip archives are
read with the `zip` crate for their structure only (`by_index_raw`, no compression features),
and members are decompressed here with the same decoders as tar, then checked against their
CRC-32: no second copy of `lzma-rust2` (zip 9.7 wants 0.25), no C zstd, and none of the crate's
extract helpers, where its 2026 advisories were. Every `zip` without those advisories (>= 9.0.5)
needs Rust 1.88, so the minimum Rust version went from 1.85 to 1.88 (maintainer's choice over a
hand-written zip reader). Decoders are all pure Rust: flate2, lzma-rust2, bzip2 (libbz2-rs-sys
backend), ruzstd.

## Where the code is

| Concern | File |
|---|---|
| Manifest types and validation | `crates/cant-manifest/src/lib.rs` |
| Access rights | `crates/cant-policy/src/access.rs` |
| Policy, `intersect` | `crates/cant-policy/src/policy.rs` |
| Powerbox argument parsing | `crates/cant-policy/src/powerbox.rs` |
| Protected paths | `crates/cant-policy/src/protect.rs` |
| Building a policy | `crates/cant-policy/src/build.rs` |
| ELF library resolution | `crates/cant-launch/src/linux/elf.rs` |
| Landlock | `crates/cant-launch/src/linux/landlock.rs` |
| seccomp | `crates/cant-launch/src/linux/seccomp.rs` |
| Plan and exec | `crates/cant-launch/src/linux/mod.rs` |
| Watched cants: snapshots, sessions, supervisor | `crates/cantainer/src/{watch,session,supervise}.rs` |
| Content-addressed store | `crates/cant-store/src/fs.rs` |
| Can format, packing, installing | `crates/cant-pack/src/{tree,layout,pack,install}.rs` |
| Push and pull | `crates/cant-registry/src/lib.rs` |
| `cant build`: Canfiles, locks, presets | `crates/cant-build/src/` |
| `cant import`: references, descriptor, sources, planner | `crates/cant-import/src/` |
| Host-pinned metadata GETs | `crates/cant-registry/src/meta.rs` |
| CLI | `crates/cantainer/src/main.rs` |
| `cant scan`: definitions, SARIF checks, reports | `crates/cantainer/src/scan.rs` |
