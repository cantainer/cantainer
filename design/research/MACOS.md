# macOS, natively: the 12.1 spike

Status: **spike done 2026-12-16; recommendation below, decision pending (12.2).**

The question: can `cant` run cans on macOS with **no VM** (maintainer, 2026-12-16), enforcing a
can's label with macOS's own sandbox (Seatbelt) as faithfully as Landlock + seccomp do on Linux?
And what do darwin cans take? Everything below was run on one Mac: macOS 27.2, Apple M3 Pro. The
profiles and scripts are in [`macos-spike/`](macos-spike/README.md).

## Summary

**Recommendation: go**, with three limits stated up front:
- nested cants can't narrow;
- the stdio files a cant inherits need grants of their own;
- a can's binaries must stay signed.

| # | Question | Answer |
|---|---|---|
| 1 | Enforcement | **Yes.** A deny-by-default profile runs real MCP servers (Node, Go, Python), and every escape tried was refused: files, exec, network, Unix sockets, and macOS services (LaunchServices, AppleEvents, pasteboard, launchctl). |
| 2 | Attenuation | **No stacking.** A sandboxed process can't apply a second profile (`sandbox_apply: Operation not permitted`, even under `(allow default)`). |
| 3 | Network allow lists | **Yes, without namespaces.** The profile allows only `localhost:PORT` of a `cant proxy`, which enforces the allow list; direct connections, other loopback ports and DNS fail. |
| 4 | Darwin cans | **Yes.** Each runtime's closure is the program plus macOS system libraries. Store-style copies keep their signatures; a stripped binary needs re-signing, and `rcodesign` (pure Rust, runs on Linux) does it. |
| 5 | Process behaviour | **Yes.** `sandbox-exec` execs the program in place: same PID, signals, exit codes and EOF pass through, and vim works in a pty. Overhead about 6 ms per start (1.8 → 7.6 ms for `true`). |
| 6 | Distribution | **Yes**, for npm, PyPI, Homebrew, curl and `cant install` (no quarantine mark). A browser download is quarantined and Gatekeeper rejects it unless it's Developer ID-signed and notarized. |
| 7 | What doesn't carry over | ptrace `cant lint` (but Seatbelt's own reports can replace it), the CPU `/proc` allow list, `own_exe` (not needed), nested narrowing. |

## Method

**Applying profiles.** In the spike, `sandbox-exec -f PROFILE -D NAME=VALUE… PROGRAM ARGS`, the
same mechanism Codex CLI and Anthropic's sandbox-runtime use. `cant` itself would apply the
profile in-process (§8). Profiles are SBPL (`(version 1) (deny default) (allow …)`), written by
hand here. In `cant` they would be generated from `cant_policy::Rights`.

**Watching what a program does:**
- `(allow (with report) default)` logs every operation the program performs;
- `(deny default)` logs every refusal;
- both are read with `/usr/bin/log stream --predicate 'sender == "Sandbox"'`.

`log show` didn't return these entries; only `log stream` did.

**The cans** (outside any store, laid out like an installed can):
- **Node:** nodejs.org's `node-v24.22.3-darwin-arm64` (SHASUMS256 checked) and
  `@modelcontextprotocol/server-memory@2.2.3`.
- **Go:** github-mcp-server 2.3.0's `Darwin_arm64` release (checksums checked).
- **Python:** python-build-standalone `cpython-3.12.16+20261124-aarch64-apple-darwin` (SHA256SUMS
  checked) and `mcp-server-time==2026.11.27`.

These are the same versions as the Linux cans.

## 1. Enforcement

**What Node needs.** Logging every operation of server-memory through a full MCP session
(initialize, tools/list, two saves, a search) gives:
- **Reads:** its can, `/usr/lib` and `/System/Library` (the dyld shared cache), the time zone
  database, a few devices, and metadata of the directories above the can and the grant.
- **Writes:** only inside its grant.
- **Mach services:** `logd`, `diagnosticd`, `notification_center` and `opendirectoryd.libinfo`.
  The last two can be refused: the server still works. `opendirectoryd` is user and group lookup,
  the macOS counterpart of `/etc/passwd`, which a Linux cant doesn't get either.

The profile in [`profiles/memory.sb`](macos-spike/profiles/memory.sb) is deny by default with
exactly that, and the server's whole session works under it (`initialize` in 92 ms, all calls ok).

**Escape attempts** ([`escape.js`](macos-spike/escape.js)), each in its own sandboxed Node, all
refused:

| Attempt | Result |
|---|---|
| read `~/.ssh`, `~/.zshrc`; stat `~/.ssh`; list `~` | EPERM |
| write `/tmp`; write beside the grant | EPERM |
| a symlink in the grant to `~/.zshrc`, then read through it | the link is created; reading through it is EPERM (Seatbelt checks the resolved path) |
| a hard link of `~/.zshrc` into the grant | EPERM |
| exec `/bin/sh`, `/usr/bin/open` (LaunchServices), `osascript` (AppleEvents), `pbpaste` (pasteboard), `launchctl`, Node itself | EPERM |
| TCP to 1.1.1.1:443, to localhost:22; listen on 127.0.0.1 | EPERM |
| DNS | ENOTFOUND (no `mDNSResponder`) |
| Unix socket `/var/run/mDNSResponder` | EPERM |
| user lookup (`os.userInfo()`) | refused |

Unlike Linux, macOS exposes services over Mach IPC (XPC) rather than files and sockets. With
`(deny default)`, a `mach-lookup` not listed is refused, so the services a can may reach are an
explicit list:
- **Every can:** `logd` and `diagnosticd`, for logging.
- **A can with network:** for macOS TLS, `trustd`, `TrustEvaluationAgent`, `configd`, plus the
  keychain files they read. A can that brings its own CA bundle (Node does) doesn't need them.

That list is the part of the profile to review most carefully: each allowed service is code
outside the sandbox acting on the can's behalf.

**Paths are matched after symlinks are resolved:**
- `/etc/hosts` is `/private/etc/hosts` to Seatbelt, so a profile must name the real paths (`/etc`,
  `/var` and `/tmp` all live in `/private`).
- A generator has to resolve each grant, as `cant` already does for Landlock.

## 2. Attenuation: no stacking

```console
$ sandbox-exec -f outer.sb /usr/bin/sandbox-exec -f inner.sb /bin/sh -c …
sandbox-exec: sandbox_apply: Operation not permitted
```

This holds even when the outer profile is `(allow default)`. macOS doesn't stack sandboxes: a
sandboxed process can't sandbox itself or its children further. On Linux, a nested cant gets
`intersect(parent granted, child declared)` because Landlock stacks; on macOS it can only keep the
parent's profile.

**What that means for design (12.2):**
- **The guarantee that survives:** a nested cant never gets more than its parent (it inherits the
  parent's profile).
- **The guarantee that doesn't:** the child's own label isn't enforced inside the parent. It
  needs to be stated in SECURITY.md.
- **Options for when a cant runs a cant:**
  - (a) refuse nested cants on macOS when the child's label is narrower than the parent's;
  - (b) run them under the parent's profile and say so;
  - (c) compute the parent's profile as already narrowed for the children it may run. Seatbelt
    rules can't be made per program within one sandbox, so (c) only works when the parent itself
    needs no more than the child.

  Recommended: (b) with a notice, and (a) as an option for policies.

## 3. Network allow lists without namespaces

[`profiles/net.sb`](macos-spike/profiles/net.sb) allows only
`(network-outbound (remote ip "localhost:18080"))`, where `cant proxy --allow example.com` listens
(`cant proxy` builds and runs on macOS unchanged). With macOS's `curl`:

| Try | Result |
|---|---|
| allowed host through the proxy | **200**; `cant proxy: allow CONNECT example.com:443` |
| other host through the proxy | proxy 403 (`not in the allow list`), curl exit 56 |
| direct by name | no DNS, exit 6 |
| direct by IP | refused, exit 7 |
| another loopback port (22) | refused, exit 7 |

github-mcp-server, with `HTTPS_PROXY` and `--allow api.github.com`, reached GitHub through the
proxy with TLS verified (GitHub answered `401 Bad credentials` to a fake token). The proxy logged
`close api.github.com:443 up=1948 down=5241`. A stale proxy with another allow list refused the
same server earlier (403): the allow list is what decides.

**This is stronger than Linux without namespaces.** There, a host allow list is ports-only (with a
warning) wherever user namespaces are blocked. Here it needs only the profile.

**Two limits to carry into the design:**
- A program that ignores `HTTPS_PROXY` gets no network at all, rather than direct access.
- `--allow-loopback PORT` becomes one more `remote ip "localhost:PORT"` rule.

## 4. Darwin cans

| Runtime | Dependencies outside the can (`otool -L`) | Signature as shipped |
|---|---|---|
| Node 24.22.3 | CoreFoundation, Security, libc++, libSystem | Developer ID, hardened runtime |
| github-mcp-server 2.3.0 (Go) | libSystem, libresolv, CoreFoundation, Security | ad hoc, linker-signed |
| CPython 3.12.16 (python-build-standalone) | CoreFoundation, libSystem, libz, libedit, ncurses, SystemConfiguration | ad hoc, linker-signed; every `.so`, including wheels' native extensions, signed |

**The closure is the program and its own files.** Everything else comes from macOS itself (the
dyld shared cache), as the kernel does on Linux. No Debian packages, no loader to bind:
- `cant build` for darwin is simpler than for Linux;
- the SBOM lists macOS frameworks as platform, not as packages.

**Signing:**
- Apple silicon kills an unsigned or modified Mach-O: `strip -x` on Node, then running it, gives
  exit 137.
- `codesign -s -` re-signs it ad hoc, and **`rcodesign sign`** (`apple-codesign` 0.29.0, pure
  Rust, MPL-2.0) does too. macOS accepted its signature (`codesign -v`: valid) and ran the
  binary. So `cant build` can keep building every platform on Linux. Two options:
  - re-sign after stripping (using apple-codesign as a library, or the `rcodesign` binary);
  - simpler: never strip darwin binaries, and keep upstream bytes and signatures, as `cant build`
    already does for stripped Linux binaries.
- A digest-named clone (`cp -c`, APFS clonefile) of the program, hard-linked to another name, keeps
  its signature and runs. The content-addressed store works as on Linux.

## 5. Process behaviour and cost

- `sandbox-exec` execs the program: `ps` shows the program at the same PID. SIGTERM reached
  Node's handler (exit 7 as coded), exit codes pass through (42), stdin EOF is seen.
- **stdio as libuv socketpairs** (how Node-based MCP clients spawn servers,
  [`spawn-node.js`](macos-spike/spawn-node.js)): works.
- **stdio as regular files outside the grant:** Node **aborts at start-up** (SIGABRT). Seatbelt
  checks even an inherited, already-open descriptor by its path, so `fstat` on stdout is refused.
  On Linux, Landlock doesn't look at descriptors opened before the sandbox. So `cant run prog >
  out.txt` needs the launcher to add each stdio file's path as a literal grant (read or write as
  the descriptor is opened). Pipes, sockets and ttys need nothing.
- **A TTY:** `/usr/bin/vim` in a pty edited a granted file and exited 0, with the pty devices
  (`/dev/ttys*`) granted. Vim's default backup write next to the file was refused and vim waited
  at the error prompt; `set nowritebackup` (or a grant of the directory) fixes it.
- **Start-up**, medians of 100 runs (30 for Node):

  | Command | Bare | Under `sandbox-exec` |
  |---|---|---|
  | `/usr/bin/true` | 1.75 ms | 7.52 ms (`allow default`), 7.64 ms (the real profile) |
  | `node -e 0` | 24.3 ms | 30.5 ms |

  The cost is mostly compiling the profile: `sandbox_compile_string` alone takes about 5-13 ms for
  a small profile (§8). Applying the profile in-process (§8) saves only `sandbox-exec`'s own
  start-up, not the compile. Only caching the compiled bytecode, as WebKit and Chromium do, would
  remove the compile, and that depends on private structures.
  **Since 12.9 (2026-12-18)** `cant` caches the bytecode (ARCHITECTURE.md, "Compiled Seatbelt
  profiles are cached"). `benches/startup.sh`, hyperfine, 300 runs, macOS 27.2: `cat notes.txt`
  1.2 ms; `cant run cat notes.txt` with the profile compiled 13.5 ms, from the cache 5.1 ms.
  Applying cached bytecode was checked first in C: a copy of `sandbox_compile_string`'s bytes
  in a fresh `{NULL, data, size}` applies and enforces; random bytes are refused with EINVAL.

## 6. Distribution

- **`cant` on macOS is a plain Mach-O with no entitlements.** Seatbelt needs none.
- **Quarantine decides:**
  - npm, pip, Homebrew, curl and `cant install` write files without `com.apple.quarantine`, and an
    ad hoc-signed binary runs.
  - A copy marked as a browser download is rejected (`spctl`: rejected), and Gatekeeper shows its
    dialog. Running such downloads needs a **Developer ID signature and notarization** (an Apple
    Developer account, USD 99 a year). That's only for the GitHub release's macOS archive; the
    package channels don't need it.
- **Minimum macOS:** only tested on 27.2. The SBPL features used (`deny default`, `remote ip
  "localhost:PORT"`, `with report`) are long-standing, but not checked on older releases here.
  Node 24 itself needs 13.5. Recommended minimum: **macOS 14**, to be confirmed on the oldest
  arm64 runner image GitHub offers when 12.2 sets up CI.
- **Intel (`darwin/amd64`):** the profiles are the same. It would add a fourth platform to every
  can and to the CI, for a shrinking share of Macs. Recommended: **Apple silicon only** at first.

## 7. What doesn't carry over

| Linux feature | On macOS |
|---|---|
| Landlock + seccomp | Seatbelt profile, generated from the same `Rights` |
| Nested cants narrow (stacking) | Not possible (§2) |
| Host allow lists via netns | Via the profile, on every Mac (§3) |
| `cant lint` (ptrace) | Not ptrace, but Seatbelt's reports give the same lists (done in 12.10): `(with report)` on the grants for "what was used", `(deny default)` refusals for "what was refused", both tagged `(with message …)` per run |
| CPU-count `/proc` allow list | `sysctl-read` (allowed whole here; could be narrowed per name) |
| `own_exe`, the loader launch | Not needed: a darwin can runs its program directly |
| Debian system libraries, `[lock.libs]` | Not needed: macOS frameworks |
| Watched cants' supervisor and sessions | Done in 12.12: snapshots as on Linux; leftovers found by sandbox membership (`sandbox_check`), not a subreaper; revert one name at a time with `O_NOFOLLOW`; case-folded names |
| `/proc/self/exe` limits | None |

## 8. Applying the profile in-process (research, 2026-12-16)

The maintainer prefers `cant` to apply the profile to its own process and then exec the program,
as on Linux, over chaining `/usr/bin/sandbox-exec`. Research of the projects that do this
(sources below; the claims marked "tested" were reproduced with small C programs on this Mac):

**The API.** There's no public kernel interface: libsandbox compiles SBPL in user space and hands
the kernel undocumented bytecode. The usable layer is libsystem_sandbox (part of libSystem):
- `int sandbox_init_with_parameters(const char *profile, uint64_t flags, const char *const params[], char **errorbuf)`:
  - compiles and applies in one call;
  - `params` is a flat NULL-terminated `{"KEY", "VALUE", …, NULL}` array;
  - returns 0, or -1 with `*errorbuf` set, freed with `void sandbox_free_error(char *)`.
  - It isn't declared in the SDK's `sandbox.h`; callers declare it themselves.
- `int sandbox_check(pid_t, const char *op, int type, ...)`: `sandbox_check(getpid(), NULL, 0)`
  returns 1 when the process is already sandboxed.
- `sandbox_compile_string` + `sandbox_apply` (in `libsandbox.1`) only help when caching
  compiled bytecode, which needs the private `sandbox_profile_t` layout.

All are exported on macOS 27.2 and work (tested). No report was found of them breaking in macOS
14, 15 or 26.

**Who uses it:**

| Project | How |
|---|---|
| Nix (`darwin-derivation-builder.cc`) | `sandbox_init_with_parameters` in the forked child, then exec: the pattern `cant` wants |
| Firefox (`security/sandbox/mac/Sandbox.mm`) | `sandbox_init_with_parameters`, raw profile string |
| Chromium (`sandbox/mac/seatbelt.cc`) | `sandbox_init_with_parameters`, or compiled bytecode (`sandbox_compile_string`) sent to the helper, which applies it before loading any framework |
| WebKit (`AuxiliaryProcessMac.mm`) | `sandbox_compile_*` + `sandbox_apply`, bytecode cached on disk |
| Codex CLI, sandbox-runtime, Bazel | `/usr/bin/sandbox-exec` |

**Their documentation states the status plainly:**
- Chromium: Apple "deprecated the sandbox functions, and did not supply replacements"; SBPL has
  "no official OS-provided documentation".
- The SDK's `sandbox.h`: "deprecated and may be removed in a future release".
- Apple's DTS on the forums calls this use unsupported.
- The named profiles (`kSBXProfile*`) are killed when built against SDK 27+; raw profile strings
  are unaffected.

**Behaviour confirmed (tested):**
- The sandbox is inherited across `fork` and `execve`.
- The exec itself is checked: the profile must allow `process-exec` of the program and reads of
  dyld and the system libraries.
- A second `sandbox_init_with_parameters` in a sandboxed process fails with EPERM (so §2 is the
  kernel's rule, not `sandbox-exec`'s).
- `fstat` of an inherited descriptor is checked by path (§5).

**Limits other projects hit:**
- Patterns over 65535 bytes serialized, and string literals over about 1 KB, are rejected (Nix
  #4119; an Apple forum report). Paths go in as `(param …)` and the profile must stay small.
- A syntax error's message points into Apple's prelude, not the profile's line, so `cant` must
  generate profiles it has tested, never user-written text.

**Design for 12.2.** One `unsafe` FFI shim in `cant-launch`, macOS only (a second documented
exception to `#![forbid(unsafe_code)]`, after `flush_coverage`):
1. `sandbox_check(getpid(), NULL, 0)`: already sandboxed means refuse clearly, since nesting
   always fails. That's how a nested cant is detected.
2. `sandbox_init_with_parameters(profile, 0, params, &err)`, with every path canonicalized and
   passed as a parameter; an error becomes `cant: …` and `sandbox_free_error`.
3. `execve` the program, exactly as on Linux.

This matches Linux's "no supervisor, `cant` execs the program". There's no dependence on
`/usr/bin/sandbox-exec`, and no gain in security or speed: the same compiled profile is enforced
by the same kernel code. The Rust crates that wrap this (`birdcage`, archived; `gaol`, 2019;
`macos-sandbox-sys`, unaudited) aren't worth a dependency for three functions.

Sources: Chromium `sandbox/mac/seatbelt.cc`, `seatbelt.h`, `sandbox_serializer.cc`,
`seatbelt_exec.cc`, `seatbelt_sandbox_design.md`, `README.md`; WebKit
`Source/WebKit/Shared/mac/AuxiliaryProcessMac.mm`, `Source/WTF/wtf/spi/darwin/SandboxSPI.h`;
Firefox `security/sandbox/mac/Sandbox.mm`; Nix
`src/libstore/darwin/build/darwin-derivation-builder.cc`; Codex
`codex-rs/sandboxing/src/seatbelt.rs`; sandbox-runtime `src/sandbox/macos-sandbox-utils.ts`;
https://bdash.net.nz/posts/sandboxing-on-macos/ ; https://developer.apple.com/forums/thread/777509 ;
the macOS SDK's `sandbox.h`, `libsystem_sandbox.tbd`, `libsandbox.1.tbd`, `man 3 sandbox_init`.

## Not answered in the timebox

- Whether GitHub's macOS arm64 runners allow `sandbox-exec`, and on which macOS versions the
  profiles work unchanged: to check first in 12.2.
- A real `cant` code path: profile generation from `Rights`, the store and pull on macOS,
  `darwin/arm64` in the can format.
- Per-name `sysctl-read` and the smallest `mach-lookup` list for Python and Go: both ran with the
  lists above, but these weren't minimized one by one.

## Recommendation for 12.2

**Go for native macOS on Apple silicon, minimum macOS 14:**

1. **`cant-launch` gets a darwin backend:** a Seatbelt profile from `Rights`, applied in-process
   with `sandbox_init_with_parameters` through one documented unsafe shim (§8), then `execve`:
   - paths resolved;
   - stdio files granted by path;
   - a fixed, reviewed `mach-lookup` list (logging for all; TLS trust only with network).
2. **Network:** `cant-proxy` beside the cant, the profile allowing only its port. Host allow lists
   are enforced on every Mac.
3. **The can format gains `darwin/arm64`.** `cant build` builds it on Linux:
   - upstream darwin archives (Go, Rust and other binaries), nodejs.org and python-build-standalone
     runtimes;
   - no system libraries;
   - binaries never stripped, or re-signed with apple-codesign.

   `cant merge` carries three platforms.
4. **Nested cants:** the parent's profile, stated plainly (SECURITY.md); a policy may refuse them.
5. **`cant lint` on macOS** from Seatbelt reports: done in 12.10 (ARCHITECTURE.md, "Label
   lint on macOS").
6. **CI:** builds stay on Linux; the cans CI tests darwin cans on a macOS arm64 runner.
7. **Channels:**
   - `darwin-arm64` npm and PyPI packages, and the Homebrew formula on macOS (12.3);
   - notarization only if the GitHub release should carry a macOS archive for browsers.

**What changes in CLAUDE.md:**
- "Linux only at runtime" becomes "Linux and macOS (Apple silicon)";
- "Landlock + seccomp" becomes per-platform enforcement with one capability model.
