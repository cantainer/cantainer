---
description: >-
  Cantainer's threat model: what Landlock, seccomp and cant enforce, what depends on
  configuration and kernel version, how it fails, and its known limitations.
---

# Security

!!! warning "Experimental and unaudited"
    Cantainer has not had a security audit. Don't rely on it as your only defence for anything
    that matters. Report vulnerabilities privately (below).

## Who enforces what

| Layer | Enforces | Notes |
|---|---|---|
| **The Linux kernel: Landlock** | which paths a cant may read, write or execute; TCP ports (ABI 4+); signals and abstract sockets to other processes (ABI 6+); Unix socket paths (ABI 9+) | Inherited by every process the cant starts; nothing inside can lift it. |
| **The Linux kernel: seccomp** | no IP sockets without network rights, no Unix sockets without socket rights, no `ptrace`, `io_uring`, `bpf`, namespace creation, `TIOCSTI` and other rarely needed interfaces | A deny list: system calls not listed are allowed. x86_64, aarch64 and riscv64. |
| **The Linux kernel: namespaces** | host allow lists (a private network whose only way out is `cant`'s proxy); read-only `node_modules` and `.venv` for cants that write the project; a dynamic can's program starting itself, with the can's loader bound over its interpreter path (`cant` 0.0.35) | Only where unprivileged user namespaces work. |
| **macOS: Seatbelt** (experimental) | the same file, exec and network rights, from a profile `cant` generates and applies to itself before starting the program; deny by default, including macOS services (LaunchServices, AppleEvents, the pasteboard); only logging, and for network cants certificate trust and name resolution (with an allow list, certificate trust and user lookups; its only connection is to `cant`'s proxy), are reachable | Inherited by every process the cant starts. Applied through libsystem_sandbox, which Apple deprecated without a replacement (Chromium, Firefox and Nix use it the same way). See [macOS](#macos-experimental). |
| **`cant` itself** | building the policy (the program's libraries, the powerbox, protected paths, attenuation); the host check in its proxy; signature verification and the trust policy; approval; the store's digests | Runs before the sandbox starts, as you. |
| **Your configuration** | what manifests, trust policy entries and approvals allow | A manifest that grants `network = true` is honoured. |
| **Nothing** | see [Known limitations](#known-limitations) | |

`cant lint` ([Checking a label](../guides/lint-a-label.md)) traces a cant with `ptrace` from
outside its sandbox, with your rights, and only reads what the cant's processes ask of the
kernel. The traced cant is confined exactly as under `cant run`, and its seccomp filter still
denies it `ptrace`. Every other `cant run` is untraced.

## How it fails

`cant` fails closed where weakening would be silent, and degrades only with a warning:

| Situation | What happens |
|---|---|
| Kernel below Landlock ABI 3 | `cant` refuses to run anything. |
| An argument `cant` can't interpret | The file isn't granted. |
| A protected path in a manifest or an argument | Refused, with the `--grant` that would allow it. |
| A registry can without a matching trust policy entry, or with a bad signature | Refused; there is no flag to skip the check. |
| The install script's download doesn't match the release's signed `SHA256SUMS`, or `SHA256SUMS` isn't signed by Cantainer's key | Refused, nothing installed. Without `gpg` the signature isn't checked, and the script says so (`--require-signature` refuses instead). |
| A registry can that isn't approved, without a terminal | Refused (exit 125), saying to run `cant approve`. |
| A host allow list where user namespaces don't work | `cant run`: limited to the list's ports, with a warning on every run. `canx`: refused unless `--allow-ports-only`. |
| Read-only package trees where user namespaces don't work | They stay writable, with a warning. |
| A dynamic can where user namespaces don't work, or mounts in them are refused | Its program starts through the can's loader, as before 0.0.35 (`/proc/self/exe` is then the loader). A can that needs its own `/proc/self/exe` (`own_exe`) is refused, with the fix. |
| Kernel without Landlock ABI 6 or 9 | Signal, abstract-socket and socket-path scoping are missing; `cant check` shows the ABI. |

## Threat model

**What a cant is meant to stop.** A program you choose to run, and anything it starts, that is
buggy, compromised or malicious (a tool driven by an AI agent, a dependency's build script, a
download you don't fully trust) from:

- reading or writing files outside what its manifest and your command line grant;
- reading credentials such as `~/.ssh`, `~/.aws` and `~/.gnupg`, even if a manifest is careless;
- opening network connections when `network = false`;
- connecting to local services over Unix sockets when `unix_sockets = false`;
- gaining rights by running other programs, including `cant` itself;
- using a set of kernel interfaces with a history of exploits (`io_uring`, `bpf`, user namespaces,
  `ptrace` and others; see [ARCHITECTURE.md](https://github.com/cantainer/cantainer/blob/main/design/ARCHITECTURE.md));
- injecting keystrokes into your terminal (`TIOCSTI`).

**What it trusts.**

- **The kernel.** Landlock and seccomp are only as strong as the kernel that enforces them. A
  kernel exploit escapes the sandbox.
- **On macOS, Apple's sandbox.** The kernel's Sandbox extension enforces the profile, and
  libsandbox compiles it. Neither is documented, and Apple deprecated the interface `cant` calls.
  A compiled profile `cant` cached earlier is applied only as described under
  [macOS](#macos-experimental).
- **The manifest.** A manifest that grants `network = true` and `fs.rw = ["~/src"]` is honoured.
  Read manifests before you install them. Protected paths are the exception: no manifest can
  reach them, wherever the XDG variables put them.
- **You, at launch.** Files you name on the command line are granted. That is the design.
- **`cant` itself and the files it reads before restricting itself.**

## Cans: signatures, approval and the network

`cant pack`, `cant run ./x.can`, `cant push` and `cant pull` work, and `cant run REF` / `canx`
pull a can on first use. **`cant pull` checks
signatures** (cosign 3's Sigstore bundles) against a trust policy: the first entry of
`~/.config/cantainer/policy.toml`, `/etc/cantainer/policy.toml` or the built-in one
(`ghcr.io/cantainer/*`, signed by cantainer/cans's build workflow on `main`) that covers the
repository names the signer it needs (a keyless identity and issuer, or a key), or accepts
unsigned cans. Nothing covers a repository by default; there is no flag to skip the check, and
cants can't write the policy files. Every accepted signature has a transparency log entry
(Rekor), checked with Sigstore's TUF-distributed keys. The result is recorded, and every
`cant run REF` checks it against the policy as it is then. Registry credentials
(`CANT_REGISTRY_*`) are never passed to a cant.

What a signature proves: that the can (its index digest, so every platform's files) is the one
the named signer published, in the named workflow. Not that it's safe: that is what the
**approval** is for. A registry can runs only once you approved the rights its manifest asks
for (asked on `/dev/tty`, never stdin; refused without a terminal or inside a cant), per
repository and signer; an update with new rights, another signer or an older signature is
asked about or refused again. `--approve-if-within NAME` approves a run only if every right
is within the policy NAME, and stores nothing; the policy is read only from
`~/.config/cantainer/approve/` or `/etc/cantainer/approve/`, never from a file named on the
command line. What approval doesn't do: judge whether a right is
used well. A server you allow to reach `api.github.com` with your token can do anything that
token allows there. Local `./x.can` cans aren't signed at all: only run those you made or
trust. Registries other than `localhost` are reached over HTTPS only. Installed cans live in
`~/.local/share/cantainer` (read-only for cants); a changed program or loader is refused when
the can is opened, and blobs are checked against their digests when installed.

[design/CANS.md](https://github.com/cantainer/cantainer/blob/main/design/CANS.md) designs redistributable, signed cans. Their threats, and what the
design does about each, are in its section 10. In short:

- **Malicious publisher:** the kernel enforces the manifest, the user sees it in plain language
  before the first run, and protected paths can't be granted by any manifest. A user can still
  approve a can that asks for too much; a network capability plus a token in its environment
  means the token can go anywhere the network label allows.
- **Registry compromise and downgrades:** digests inside a signed manifest, identity-based
  signature policy, and refusal of older signed versions. A compromised **signer** can still
  ship a malicious update that asks for no new rights.
- **Approval fatigue:** short labels, diff-only updates, default no, no "allow all", and
  `--approve-if-within` policies so that agents and CI don't depend on clicking.
- **Local store tampering:** cants can't write the store, and files are verified when written.
  Software running as you can still edit it until the store moves to fs-verity or composefs.
- **Catalogs (`cant search`, `cant source`) are claims, never trust.** No catalog changes what
  a name runs: short names are always `ghcr.io/cantainer`, and `SOURCE/NAME` goes through the
  namespace you recorded in `sources.toml` (which no cant can write) when you added the source,
  so a compromised catalog can't point a name elsewhere. A source's catalog must be signed by
  the identity you gave, and can't claim Cantainer's namespace; adding one trusts none of its
  cans (that still takes a `policy.toml` rule and your approval). A can named like an official
  one (one letter off) is flagged. What a compromised catalog can still do is describe cans
  wrongly, to people and to agents that read `cant search --json`: `cant info --verify` checks
  the claims against the can. The cached copy in `~/.cache/cantainer/catalogs/` is checked when
  fetched, not on every read, so software running as you can edit it; it can only change what
  `cant search` describes, not what runs.
- **A quarantined can is taken off Can Hub, not revoked.** When a published version turns out
  vulnerable with no fix, or deprecated or withdrawn upstream, a maintainer can quarantine it:
  it leaves Can Hub's lists and signed catalog (so `cant search` no longer shows it), its page
  stays with the reason, and the build won't publish that version again. Copies already pulled
  keep running, and `cant` doesn't check quarantine when it pulls or runs a can: a pinned
  reference still pulls it. Check the can's page, or `cant search`, before relying on an old
  pin.
- **Network host limits need user namespaces.** Landlock filters ports, not addresses, so a
  `network = { allow = [...] }` cant runs in its own user + network namespace with only
  loopback, behind a filtering `CONNECT` proxy run by `cant` outside it (`cant-proxy`). Where
  the namespace can't be made (Ubuntu's AppArmor restriction, Docker's default seccomp
  profile), the list limits TCP connects to its **ports** only (kernel Landlock ABI ≥ 4), to any
  host, UDP is not limited, and `cant` warns on every run. The proxy trusts the name in
  `CONNECT`, not the TLS SNI or `Host` header inside the tunnel: an allowed host that relays
  (a CDN front, an open proxy) is as far as a cant can reach. An allow list can't be combined
  with `unix_sockets = true` (local services such as systemd-resolved reach the network).
- **Hosts the user names** (`--allow-host`, URL arguments, `allow_env` variables) may resolve to
  private addresses or be IP addresses, since corporate services live there; whoever controls
  such a name's DNS can point it at another private host on that port. Loopback and this
  machine's own addresses need `--allow-loopback`: services on loopback often trust any local
  caller. Link-local (cloud metadata, 169.254.169.254) is refused even then. A manifest's own
  entries never reach private addresses. A loopback host the user allows is reachable by its
  port from inside the cant's namespace (forwarded by `cant`), so any program in that cant can
  connect to it, not only proxy-aware clients.
- **`canx` fails closed** where `cant run` degrades: a can whose allow list can't be enforced
  (no user namespaces) is refused unless the user passes `--allow-ports-only`. Short names
  resolve only in `ghcr.io/cantainer`, fixed in the binary.
- **The user's proxy** (`HTTPS_PROXY`, `ALL_PROXY`) is used for allowed hosts only; `NO_PROXY`
  makes `cant` dial a host directly but never allows one. A login in the proxy URL stays with
  `cant`: the program gets `cant`'s own proxy URL, and messages show the URL without the
  password.
- **The AppArmor profile** (`/etc/apparmor.d/cant`, from the `.deb`, or `cant setup
  apparmor`) is `flags=(unconfined)` plus `userns`, attached to the `cant` binary's path only:
  it lets `cant` create the user namespace Ubuntu otherwise refuses, and confines nothing (cant
  confines what it runs with Landlock and seccomp). `cant setup apparmor` refuses a binary that
  anyone but root could replace (the file or any directory above it not root-owned, or
  writable by group or others), since whoever replaces it would get `userns`. `cant install
  --system` applies the same check to its target directory before copying, and only then loads
  the profile; it reads the version of a `cant` already there from a marker in the file and
  never runs it, so an install as root executes nothing it finds.
  `cant-seccomp.json` is Docker's default profile plus `unshare` with only
  `CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS`, and `mount`, which the kernel allows only in a mount
  namespace of the cant's own user namespace (Docker gives the container no `CAP_SYS_ADMIN`);
  0.0.53's allowed user and network namespaces only.

## macOS (experimental)

On macOS (Apple silicon, 14 or later) a Seatbelt profile does what Landlock and seccomp do on
Linux. It's deny by default, so unlike seccomp's deny list everything not named is refused,
macOS services included. Its limits, beyond those listed below:

- **Nested cants aren't narrowed.** macOS can't add a sandbox to a sandboxed process, so a cant
  run by a cant keeps the enclosing cant's sandbox: it never gets more than the outer cant, but
  isn't held to its own, narrower label. `cant` prints a notice when this happens. `cant`
  refuses to run at all inside a sandbox some other tool made.
- **The sandbox's interface is unsupported.** Apple deprecated libsystem_sandbox without a
  replacement and documents neither it nor the profile language; a macOS release could change
  them. The macOS CI runs on the oldest supported macOS and the latest.
- **Host allow lists through a loopback proxy.** The profile allows only the port of `cant`'s
  proxy, so hosts are enforced on every Mac (no namespaces needed). The proxy listens on this
  machine's loopback while the cant runs: other cants can't reach it, but an unsandboxed program
  of yours could use it, and only to reach the list's hosts. An allowlisted cant keeps
  user and group lookups (macOS's directory service, which can resolve names too).
- **The working directory's names are visible.** macOS's `getcwd` needs to read the directory
  (Node calls it at start), so every cant may list the names in its working directory, never
  the files in it or anything below. On Linux that needs a grant. Not from a protected
  directory (`~/.ssh`); started in your home directory, a cant could list its names.
- **Compiled profiles are cached.** Compiling a profile is most of a cant's start, so `cant` keeps the
  compiled form in `~/.local/share/cantainer/profiles/`, keyed by the profile's whole text and
  paths, `cant`'s version and the macOS build: a cant run again the same way skips the compile.
  No cant can read or write that directory; an entry that isn't yours, is writable by others or
  doesn't match its digest is ignored, and so is one macOS refuses: the profile is compiled
  again. The cache can only cost speed, never the sandbox. `CANT_PROFILE_CACHE=0` turns it off.
- **Cans:** a darwin can's program runs from the store under the same profile; signatures,
  the trust policy and approval work as on Linux. macOS's own programs can't be packed (macOS
  runs them only from where they're installed).
- **Inside another sandbox, `cant` refuses.** A process already in a macOS sandbox (an agent's
  sandbox mode, `sandbox-exec`, `brew test`) can't get a cant's sandbox on top of it, so `cant`
  refuses rather than run the program in that other sandbox alone.
- **Libraries a program links** outside macOS (Homebrew's) are granted read-only, as on Linux,
  and a bare program name finds Homebrew's `/opt/homebrew/bin` before `/usr/bin` (`cant`
  0.0.49). Like Intel Homebrew's `/usr/local/bin`, searched first everywhere, those directories
  are writable by you: a program running as you could replace what a label's bare name runs,
  as it could replace your cants' labels themselves.
- **Cants that write the project run watched**, as on Linux (`cant` 0.0.48). With no child
  subreaper on macOS, the supervisor finds what a cant left running by its sandbox: the
  cant's profile alone may read an empty file the supervisor made for that run, and macOS's
  `sandbox_check` tells which of your processes it allows, however they detached. Those still
  running two seconds after the program exits are stopped. A cant can't signal the supervisor
  (Seatbelt allows signals only within the cant's own sandbox). On a disk that ignores case,
  `.ENVRC` is `.envrc`, and the session sees it as such.

## Dependency scanning (OMG Security)

Cantainer's own dependencies, workflows and releases are scanned by
[OMG Security](https://security.getomg.dev), a free supply-chain API. The scans run on every
change that touches them and weekly, and the results go to GitHub code scanning. This is
**monitoring mode**: nothing blocks a build or release yet. Blocking rules come after a few
weeks' results are measured. These scans run beside CodeQL and the cans' own scanners
(OSV, gitleaks, GuardDog); they replace nothing.

What is scanned, and how each channel is covered:

| Scan | What | Channels it covers |
|---|---|---|
| `deps` | `Cargo.lock`'s crates, the documentation's pinned Python packages, the `@cantainer/canx` launcher | the source of every build |
| `release-sbom` | the release's SBOM, `cantainer-X.Y.Z.cdx.json` (CycloneDX 1.6, signed in `SHA256SUMS`, from 0.0.67): the crates linked into `cant` | the GitHub release, `.deb`, `.rpm`, the APT/RPM repositories, Homebrew, the container image, OBS, NUR, setup-cant: they all ship this binary |
| `published` | what crates.io, npm and PyPI serve for the last release | crates.io, npm, PyPI |
| `workflows` | this repository's GitHub workflows | the release pipeline |
| `channel-workflows` | the workflows of setup-cant, homebrew-tap, packages and nur-packages, and setup-cant's `action.yml` | the GitHub Action, Homebrew, APT/RPM and `install.sh`, NUR |

Each scan has one of three results:

- **clean:** every package was looked up by its exact version and nothing was found;
- **findings:** something was found;
- **incomplete:** the answer doesn't cover everything. For example the service didn't answer,
  a match wasn't by exact version, or a package can't be looked up. An incomplete scan is
  reported as such, **never as clean**.

Advisories that OMG can't resolve for a version are settled by [OSV](https://osv.dev) for that
exact version. A dependency pinned to a git commit is looked up by its commit in OSV.

**Limitations:**
- OMG is a third-party service. Its documentation names no company, publishes no terms, and
  claims no certifications. Uptime is best effort. A scan that can't reach it is incomplete,
  and nothing else depends on it.
- What leaves our CI: only public package names and versions, and the public repositories'
  workflow files. OMG says it keeps none of it.
- OMG's malware heuristics analyse only a sample of each batch. Known malware records are looked
  up for every package.
- **The badges** in the README and on npm and PyPI are OMG's live view of a package by name.
  They show "clean" for names it doesn't know too, so they're no evidence on their own. These
  scans are the record.
- A distribution package is only placed correctly with its release (Debian 13, not "Debian").
  Without it the service answers with no advisories, which would read as clean. The scans always
  name the release, and treat any package they can't place as incomplete.

To check a release's SBOM yourself:

```console
$ curl -fsSLO https://github.com/cantainer/cantainer/releases/download/v0.0.68/cantainer-0.0.68.cdx.json
$ curl -fsSLO https://github.com/cantainer/cantainer/releases/download/v0.0.68/SHA256SUMS
$ sha256sum --check --ignore-missing SHA256SUMS     # and SHA256SUMS.asc as in Install
```

## Known limitations

(Functional limitations, such as `git config` in the `git` cant and programs that check
`/proc/self/exe` inside a can, are listed in [Using cans](../guides/using-cans.md#limitations-today).)

These are current gaps. Most are kernel limits, and some are planned work.

- **A supervisor killed with SIGKILL.** A watched cant, or one with a host allow list on Linux,
  runs under a supervisor: the `cant` you started, which stays to check files or run the
  proxy. It passes the signals you send it on to the program. It can't pass on SIGKILL, so on
  Linux (from 0.0.70) the program dies with it instead. Two cases aren't covered:
  - Processes the program started itself run on after such a kill.
  - On macOS, the program runs on too: macOS has no parent-death signal.

  Both lose what the supervisor gave them: an allow-listed cant loses its network, and a
  watched cant's changes aren't checked. Stop a cant with SIGTERM when you can.

- **`cant gc --now` and running programs.** gc removes a can no pin keeps once it went unused
  for 14 days, or at once with `--now`. A program still running from that can keeps the files
  it has open, but loading another library or program from the can later fails. Nothing is
  weakened (the program just can't find files), but a long-running MCP server started from a
  `./x.can` can break; `cant gc` without `--now` waits the 14 days.

- **Hardlinked package stores (fixed in 0.0.21 where user namespaces work).** Landlock checks
  the path a file is opened by, not the file itself, and can't take single files out of a
  writable directory. pnpm, Bun and uv (and Yarn with `nmMode: hardlinks-*`) fill
  `node_modules` or `.venv` with hard links to one shared store in your home directory, so a
  cant that may write the project (`agent-sh`, `git`, `cargo`, a filesystem MCP server given
  the project) could change a stored package for every other project that uses it. From
  0.0.21, `cant` mounts those trees read-only for such cants, in a private mount namespace
  (tool caches such as `node_modules/.cache` stay writable); where user namespaces don't work
  it warns and the trees stay writable (`cant check` says which applies). Hard links elsewhere
  (`git clone --local` objects, links you made) aren't covered: `cant check --hardlinks DIR`
  (`cant` 0.0.54) lists the files under DIR with other names, and which of them cants get
  read-only.
- **No sandbox below Landlock ABI 3** (Linux 6.2). `cant` refuses to run there. `cant check`
  tells you what your kernel supports.
- **Every cant can read the host's public CA trust store** (`/etc/ssl/certs`,
  `/etc/pki/tls/certs` and where their entries point), so TLS works without a grant in each
  label. It holds only public certificates; `/etc/ssl/private` and `/etc/pki/tls/private` are
  not granted. A cant can therefore see which CAs the host trusts, including a company's own.
- **On NixOS**, a cant can read its program's own libraries and, where the label names a
  `/usr/...` path, that path in the program's own package. It can't list `/nix/store` or read
  other packages, unless its label or the command line names them. A bare program name is
  found only in the directories of the system configuration, which only root can change.
- **Every cant can read the CPU count and topology**
  (`/sys/devices/system/cpu/{online,possible,present}` and each `cpuN/topology`), so programs
  choose their thread count as they would outside. A program learns about as much from
  `sched_getaffinity`. Caches, frequency limits, the `vulnerabilities` reports, `/proc/stat`
  (its per-interrupt counts are a known keystroke-timing side channel) and `/proc/cpuinfo` are
  not granted.
- **Metadata reads aren't hidden.** A cant can `stat()` any path, so it learns that
  `~/.ssh/id_rsa` exists, its size and its timestamps, though not its contents. It can't list
  directories it has no read grant for.
- **Signals** to other processes of the same user are only blocked on kernels with Landlock ABI 6
  or later (Linux 6.12).
- **Abstract Unix sockets** are only blocked by Landlock ABI 6+ scoping. With
  `unix_sockets = false` seccomp blocks Unix socket creation altogether, so this matters only
  for cants granted Unix sockets.
- **Pathname Unix sockets:** a cant with `unix_sockets = true` can connect to any Unix socket
  whose path it can reach, unless the kernel has Landlock ABI 9.
- **Inherited file descriptors.** Files and sockets that are already open when `cant` starts
  (stdin, stdout, stderr, anything else the caller passes) stay usable. Landlock checks access
  when a file is opened, not when it is used.
- **Hard links.** A pre-existing hard link to a protected file, placed in a granted directory, is
  reachable, because Landlock grants are per inode. A cant can't create such links itself.
- **Time-of-check races.** `cant` canonicalizes paths, then opens them to build the Landlock
  rules. A process of the same user that swaps directories in between could redirect a grant. If
  such a process exists, it already has your rights.
- **Manifests you install are trusted.** `cant run NAME` uses `~/.config/cantainer/cants`, then
  `/etc/cantainer/cants`, then the built-in manifests. Anything that can write those directories
  outside a cant (you, root) decides what a name may do. Cants themselves can't write them.
- **`chmod_by_path` reaches files the cant can't open.** Cants that declare it (`cargo`,
  `cargo-net`, and `agent-sh` through them) can change permissions of any path to modes within
  `0775`, for example make `~/.ssh/id_rsa` readable by your group or by others. They still can't
  read, write or create such files, or make anything setuid or world-writable. Landlock doesn't
  control permission changes, and seccomp can't see paths.
- **The dynamic loader runs any readable ELF file.** A cant running a dynamically linked
  program (or allowed to execute a directory) may execute the system's dynamic loader, and
  `ld.so ./file` runs any ELF file the cant can read, even one it has no execute grant for.
  Landlock checks execute rights when a file is executed, not when it is mapped. The program
  still has only the cant's rights.
- **`dlopen`ed libraries** aren't discovered automatically. Plugins fail to load unless the
  manifest grants them; this fails closed.
- **seccomp is a deny list.** System calls not listed are allowed, and Landlock is the primary
  filesystem control. Architectures other than x86_64, aarch64 and riscv64 are unsupported.
- **Delayed execution is detected, not prevented, for `git` and `agent-sh`.** They can write
  `.git`, `.envrc` and `.vscode` in the project, so they can plant `core.fsmonitor`, a hook or
  a task that runs later, outside any cant, with your rights. Watched cants run under a
  supervisor that compares those files before and after the run (including what detached
  processes did, up to two seconds after exit, after which they are stopped) and reports a
  session to review and revert. Nothing is reverted automatically. Limits: there is a window
  (a prompt or IDE running `git status` during the run executes a planted `core.fsmonitor`);
  only a fixed list of files is watched, three directory levels deep; a cant can kill the
  supervisor on kernels before 6.12 (Landlock signal scoping), which postpones the check to the
  next `cant run` or `cant verify` in that directory; and settings `cant` doesn't recognise are
  reported, not understood. `cargo` and `cargo-net` prevent it for the top-level names
  (`$CWD/*`). Review what an agent changed before running a `Makefile`, `package.json` script,
  `build.rs` or test outside a cant.
- **`CANT_POLICY` is informational.** A cant can forge it to change what a nested `cant` prints,
  but not what the kernel enforces.
- **Approval separates you from a sandboxed program, not from software running as you.** Trust
  policy, approvals and approval policies live in `~/.config/cantainer`, which no cant can
  write. A program running as you outside any cant (an agent with a plain shell, for example)
  can run `cant approve`, edit those files, or set `XDG_CONFIG_HOME` to read others. A cant can
  set `XDG_CONFIG_HOME` for a `cant` it starts, but that run stays inside the cant's own rights.

## How other tools compare

Containers, namespace sandboxes and other Landlock tools make different trade-offs (hiding paths,
resource limits, setuid helpers, kernel range); [comparisons](../comparisons/index.md) has the
details, tool by tool.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/cantainer/cantainer/security/advisories/new). Don't open
a public issue. We'll acknowledge the report, work on a fix with you, and credit you unless you
prefer otherwise.
