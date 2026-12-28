# Cantainer: project brief

This file is the project's source of truth for goals, constraints and working rules.
Keep it current. Move decisions into `design/ARCHITECTURE.md` once they are made.

## What Cantainer is

Cantainer runs every executable as a lightweight **capsule** (one capsule is "a cant"). Each cant has
its own content-addressed identity, its own dependency closure, and a declared set of capabilities.
The kernel enforces those capabilities using Landlock, seccomp and namespaces. You run cants like
ordinary commands, with near-native startup, no daemon and no root.

- **Crate name:** `cantainer` · **CLI binary:** `cant` (`cant run vim`, `cant inspect git`)
- **Tagline:** "By default, you can't."
- **README joke to keep:** "There is no cantainerd. No daemon. You cant."
- **Error voice:** `cant: vim can't write ~/.ssh/config (not granted)`

### What makes it different
1. **The unit is the executable.** Not an app (Flatpak) or an environment (Docker).
2. **Unmodified native Linux binaries.** Unlike WASI, nothing needs recompiling.
3. **Attenuation across exec.** When cant A runs cant B, B gets `intersect(A granted, B declared)`.
   Rights only shrink down the chain.
4. **Powerbox file grants.** The launcher grants exactly the files named on the command line
   (`vim notes.txt` → only `notes.txt`). The command line is the permission: no prompts, no `allow *`.
5. **OCI-native distribution, file-level dedup.** OCI registries as transport; storage is
   content-addressed per file (composefs/fs-verity later), not tar layers.
6. **First killer use case: AI agents running tools safely.** An agent may run `git` and `cargo`,
   but can't read `~/.ssh` or reach the network.

### Long-term vision (not now)
A minimal Linux OS with no shared userland: no `/usr/bin`, every command (even `ls`, `sh`) is a cant.
**The runtime ships first, as a standalone tool on ordinary Linux.**

Roadmap, out of scope for now (list in `design/VISION.md`): OCI registry pull/push, composefs store,
sigstore signing, cached sandboxes, shell integration, bootable OS image, Docker/Kubernetes integration.

## Hard constraints
- **Rust only.** Edition 2024, stable toolchain. `#![forbid(unsafe_code)]` everywhere except small,
  documented syscall shims (prefer `rustix` so there are none). Exceptions: (maintainer,
  2026-12-03) `cant_launch::flush_coverage`, compiled only in coverage builds (`cfg(coverage)`),
  writes the profile before `exec`; (maintainer, 2026-12-16, Phase 12) one macOS-only shim in
  `cant-launch` for libsystem_sandbox's `sandbox_check`, `sandbox_init_with_parameters` and
  `sandbox_free_error`, and since 12.9 libsandbox's `sandbox_compile_string`, the params
  functions, `sandbox_free_profile` and `sandbox_apply` (cached compiled profiles); since 12.12
  `sandbox_check` also with a path (`SANDBOX_FILTER_PATH`), to find a supervised cant's
  processes.
- **Linux at runtime, and macOS 14+ on Apple silicon since 0.0.45, experimental** (maintainer,
  2026-12-16: native, no VMs; Seatbelt applied in-process, design/research/MACOS.md; the user
  path is docs/getting-started/macos.md). The maintainer develops on macOS: keep a Lima/OrbStack
  VM config and `.devcontainer/`, both with kernel ≥ 6.7 (Landlock ABI v4 network rules), for
  the Linux checks. Document the macOS build/test path exactly.
- **Compiles everywhere**: gate Linux modules with `cfg(target_os = "linux")` and the macOS
  backend with `cfg(target_os = "macos")`, with stub errors elsewhere. Tests run on Linux and,
  for the macOS backend, on macOS (`sandbox_macos`, `macos.yml`).
- **No daemon, no root** for the core path. User namespaces only where needed.
- **Verify crate names, versions and APIs** on crates.io and docs.rs before using them; never rely on
  memory. Candidates: `rustix`, `landlock`, `seccompiler`, `oci-spec`, `oci-client`, `clap`,
  `serde`/`toml`, `thiserror`/`anyhow`, `tracing`. Study `youki` for namespace/mount patterns, but
  don't depend on it.
- **License:** dual MIT/Apache-2.0.

## Milestone 0 → early Milestone 1 scope

### Workspace layout
```
Cargo.toml                 # workspace
crates/
  cantainer/               # published crate: `cant` binary (thin CLI)
  cant-manifest/           # manifest types + validation
  cant-launch/             # sandbox setup + exec (Landlock, seccomp, namespaces)
  cant-policy/             # capability model, attenuation, powerbox arg grants
  cant-store/              # content digests + FsStore (verified content-addressed store)
  cant-pack/               # cans: format, packing, installing
  cant-registry/           # cans: push/pull through OCI registries
  cant-build/              # cant build: Canfiles, locks, presets (a library since 15.2)
  cant-import/             # cant import: references, descriptors, the pure planner (15.3; unpublished)
crates/cantainer/cants/    # built-in manifests (were examples/ until 0.0.2)
docs/                      # the user documentation site only (published; step 6.9)
design/                    # design notes, ADRs, plans, research (not published)
dev/                       # lima.yaml, scripts
.devcontainer/
.github/workflows/ci.yml   # fmt, clippy -D warnings, test, Landlock integration tests
```

### Features
1. **Manifest (TOML):** name, version, entrypoint, args schema (which positional args are files,
   `r`/`rw`), capabilities (fs paths ro/rw, network on/off, allowed exec targets), env passthrough
   allowlist. Strict validation. Documented in `docs/reference/manifest.md`.
2. **`cant run <name|path-to-manifest> [args...]`:** resolve from `~/.config/cantainer/cants/` and
   `./examples/` (no registry yet). Landlock deny-by-default, then allow manifest paths, the binary
   and its libs, plus powerbox grants for declared file args. Landlock network rules when supported,
   else warn clearly and fall back to a network namespace. Baseline seccomp filter. `exec` the real
   binary; pass exit codes through; keep stdin/stdout/stderr and TTY intact (vim must work).
3. **Clear denial messages** in the brand voice; `--explain` shows the effective policy.
4. **`cant inspect <name>`:** manifest, resolved binary path, sha256 digest, effective capabilities.
5. **Attenuation:** `effective = intersect(parent_granted, child_declared)` as a tested library
   function. Wire into exec only if clean; otherwise TODO + design note.
6. **Startup benchmark:** `cant run cat` vs `cat`, 1k runs, in `benches/` or a script. Record the
   measured result in the README. Target: low single-digit ms overhead. Measure, don't guess.

### Demo (acceptance test + vhs/asciinema script for the README GIF)
```
cant run cat ~/.ssh/id_rsa        # denied: not granted
cant run cat notes.txt            # works: powerbox grant
cant run curl https://example.com # denied: no network capability
cant run vim notes.txt            # vim works, can only touch notes.txt
```

## Quality bar
- `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test` all clean.
- **Test coverage of new code** (maintainer's guideline, 2026-11-29): every new or changed
  function comes with tests, aiming at 100% of its lines. Measure on Linux with
  `cargo llvm-cov --workspace --summary-only --show-missing-lines -- --include-ignored` (in the
  `cant-ubuntu` VM; `--include-ignored` runs the network tests). Prefer tests to exceptions;
  refactor code that can't be reached rather than test around it (no `unreachable!` for states a
  type could rule out). Lines that truly can't run in a test (spawning `cant` itself fails, the
  HTTPS client fails to build) are listed in the commit message, not hidden. End-to-end tests
  that clear the environment pass `LLVM_PROFILE_FILE` through, or the `cant` processes' coverage
  is lost. Raising the rest of the workspace is deferred work (design/PLAN-MCP-CANS.md, Backlog).
- CI green on GitHub Actions (ubuntu-latest), plus a job that checks the kernel's Landlock ABI and
  skips sandbox tests gracefully if missing.
- Unit tests for manifest validation and policy intersection; Linux-gated integration tests for the sandbox.
- **User documentation** (maintainer's brief, 2026-12-11; design/DOCS-SITE.md): `docs/` is the
  published site. A change to public CLI behaviour, configuration, permissions, security
  guarantees, installation, packaging, distribution, integrations or anything users see isn't
  done until its page is updated. `dev/docs.sh check` (strict build, examples, old paths) and
  `dev/docs.sh tutorial` must pass; help text lives in the clap definitions (the CLI reference
  is generated). Design notes go to `design/`, not `docs/`.
- README: pitch, quickstart (incl. Mac → Lima), demo, benchmark numbers, "status: experimental",
  and an honest (not hype) comparison with Docker, Flatpak, Nix, bubblewrap, pkgx and WASI.
- CONTRIBUTING.md; SECURITY.md honest about the threat model and current limitations.
- Keep `design/ARCHITECTURE.md` updated with decisions and rejected alternatives.

## Publishing
Prepare `crates/cantainer` to publish as `cantainer` 0.0.1 with real, working functionality
(the `cant-*` dependency crates must be published too, or merged in).

## How to work on this project
- Propose a plan and wait for the maintainer's OK before building larger pieces.
- **Work is tracked in the org project [Cantainer](https://github.com/orgs/cantainer/projects/1)**
  (since 2026-12-13): one issue per phase with sub-issues per step, issues in `cantainer/cantainer`
  and `cantainer/cans`, fields Status (Todo, In Progress, Waiting on maintainer, Deferred, Done),
  Phase and Release. Move an item to In Progress when starting it, close its issue when done;
  new work gets an issue on the board. Design and decisions stay in `design/`. `gh` needs the
  maintainer's login: `env -u GITHUB_TOKEN gh …` (scopes include `project`).
- When a library or kernel limitation forces a design change, **stop and say so**; never work
  around it quietly.
- Prefer boring, explicit code. This is security software: correctness and clear errors beat cleverness.
- Commit in small, logical steps with clear messages.
- Run `dev/check.sh` before every push of code (all targets, not just the host); CI checks
  x86_64, aarch64 and riscv64, and a host-only check missed a lint on 2026-11-12.
- Push each commit to `main` (the maintainer asked for small commits and pushes, 2026-11-11).
- **Never run `cargo publish` without asking first.**

## Design decisions
Recorded in `design/ARCHITECTURE.md` (decisions and rejected alternatives); keep it current.
Highlights: Landlock + seccomp, no namespaces, no supervisor (`exec`), protected paths with
`--grant` override, seccomp-first network blocking (no netns fallback), `unix_sockets`
capability, path-based metadata syscalls blocked, x32 guard, minimum Landlock ABI 3, own ELF
reader, attenuation via kernel stacking + `CANT_POLICY`.

## Status (2026-11-12)
Milestone 0 is implemented and pushed: all five crates, `cant run/inspect/list/check`,
`--explain`, `--grant`, attenuation wired into nested `cant`, 13 sandbox integration tests,
CI (lint, test, sandbox, macOS), docs, Lima config, vhs tape, benchmark (~1.4 ms overhead).
Published 2026-11-12: `cantainer`, `cant-manifest`, `cant-policy`, `cant-launch`, `cant-store`
0.0.1 on crates.io (tag `v0.0.1`). The maintainer ran `cargo publish` from the codespace with the
`CRATES_TOKEN` secret.

Release process (2026-11-12, see `design/RELEASING.md`): `dev/release.sh` + tag-triggered
`.github/workflows/release.yml` with the `release` environment as approval gate. Channels:
crates.io (Trusted Publishing), GitHub release (static musl binaries, .deb, .rpm, signed
SHA256SUMS), signed APT/RPM repos in `cantainer/packages` on Pages, Homebrew tap
`cantainer/homebrew-tap`, AUR `cantainer-bin`. External setup is done except the AUR.

0.0.2 work (plan approved 2026-11-12), all done and pushed: built-in manifests +
`/etc/cantainer/cants`, no `./examples` lookup, `cant show`, `cant new`, completions + man pages,
`value_operands`, `~/` entrypoints, `[env] set`, `capabilities.cants`, 20 built-in cants
(including `cargo`, `cargo-net`, `agent-sh`) with sandbox tests, `docs/agents/index.md`, broken-pipe
fix. Claude Code's Bash allow rules are not a security boundary (read-only commands always
run); AGENTS.md says so. Running a whole agent inside a cant is untested.

Released 2026-11-12: **0.0.3** (0.0.2 was tagged but never published: its aarch64 build
failed). crates.io via Trusted Publishing, GitHub release, signed APT/RPM repos on Pages, Homebrew
tap. Verified: `apt-get install cantainer` from the repo on Ubuntu 24.04, formula sha256 = signed
SHA256SUMS. Lessons now enforced: CI `cross` + native `arm64` jobs, `dev/check.sh`, release.sh
requires green CI, `channels.yml` re-publishes the channels of an existing release.

Phase 0 for cans (2026-11-16): more read-only protected paths, offline `cargo` registry read-only,
`cargo`/`cargo-net` use `$CWD/*` + `fs.ensure_dirs/ensure_files`. Watched cants (write access to
the project dir: `git`, `cargo`, `agent-sh`) run under a supervisor that snapshots `.git/config`,
hooks, `.envrc`, `.vscode` etc. before/after and opens a session (`cant diff/revert/keep/log/
verify`); no auto-revert (maintainer's decision, 2026-11-16); leftovers killed after 2 s.
Cans Phase 1 (design) written 2026-11-16: `design/CANS.md`, `spec/can-format.md`. Decisions A-C
made 2026-11-16 (CANS.md section 0): host allowlist backlogged (field kept, shown as unrestricted
network); Go MCP servers first, per-package bundles, base cans backlogged; `/proc/self/exe`
documented in v1. Phase 2 follows CANS.md section 13; propose each step's plan before building. Step 1 done
2026-11-16 (store, manifest v2, `cant-pack`, `cant pack`, `cant run ./x.can`; deviations in
CANS.md "Status"). Step 2 done 2026-11-16 (CI `cans-*`: Ubuntu 26.04 <-> Fedora 42). The
maintainer created `cantainer/cans` (empty) for pack manifests and the signing CI; GHCR pushes
come with step 3. Decided 2026-11-16: `/proc/self/exe` (uutils coreutils) and `git config` in
the git cant are documented limitations for 0.1.0, both backlogged (CANS.md §14, VISION.md).
CI: check the run after every push (`gh run list`); it was red unnoticed after d45a30c.

## Next steps (as of 2026-11-29)

**Since 2026-12-13 the board is the status: https://github.com/orgs/cantainer/projects/1.** The
paragraphs below are history up to that date.

**MCP servers as cans: follow [design/PLAN-MCP-CANS.md](design/PLAN-MCP-CANS.md).** It is the
execution plan (phases, done criteria, decisions, open questions, working notes) and supersedes
the order of steps 4-7 below where they overlap. Read it before any cans or MCP work; tick steps
there as they land. **0.0.5 released 2026-11-28** (`$CAN` in `entrypoint.args`, stamp-based
verification of installed cans) through every channel. **0.0.6 released 2026-11-29**
(`cant merge`, one manifest for every platform). Phase 2 (docs/reference/canfile.md) and Phase 3
(`cant build`: Canfiles, `node` and `binary` presets, reproducible builds; first recipe in
`cantainer/cans`) done 2026-11-29. **0.0.7 released 2026-11-29** (`cant build`) through every channel (the crates.io job needed a
re-run: the index lagged behind `cant-policy`). Phase 4 (CI in `cantainer/cans`: build,
merge, push to GHCR, pull and test on both architectures) done 2026-11-29. **0.0.8 released
2026-11-29** (concurrent push/pull with progress, retries, resumable pull; merged cans pull).
**0.0.9 released 2026-11-29** (`~/` data directories in `fs.ensure_dirs`, resolver files for
cants with network, source/revision annotations). **0.0.10 released 2026-11-29**: system libraries and `strip` from pinned Debian packages (plan
5.1); a can builds to the same digest on any distribution, checked in CI (`repro-*` jobs).
**0.0.11-0.0.13 released 2026-11-29/30** (`[test] args`; `python` preset and gzip compression; per-package bundles, `backon` retries with a shared pause on 429, pull skips bundles already in the store). The cans CI runs on 0.0.13 and publishes server-memory, server-filesystem, github-mcp-server and mcp-server-fetch. **0.0.14 released 2026-11-30** (`cant push --tag`; already-stripped binaries kept byte for byte); the cans CI publishes five servers, one push each. **0.0.15 released 2026-12-01** (node preset keeps the server's own package Markdown and TypeScript). **0.0.16 and 0.0.17 released 2026-12-01** (download retries; xz cans, format 4; zip/bzip2/zstd sources; `[test] home` and `grant`; Rust 1.88). The cans CI on 0.0.17 publishes 16 servers (batches A-D but mcp-server-git). The macOS build check is weekly (`macos.yml`); its runners were often unavailable. Next: **Phase 6, network host allowlists** (maintainer 2026-12-03; design in design/NETWORK-ALLOWLIST.md, plan in PLAN-MCP-CANS.md Phase 6, 6.1-6.3 done: allow lists parse and limit ports, namespace probe, `cant-proxy` crate and `cant proxy`; **0.0.18 released 2026-12-03** through every channel, `cant-proxy` first published then on Trusted Publishing; **0.0.19 released 2026-12-03** through every channel with 6.4 launch and 6.5 distribution: hosts enforced where namespaces work (the `.deb` loads an AppArmor profile on Ubuntu, `cant setup apparmor`, `cant-seccomp.json` for Docker), ports-only with a warning elsewhere, `unix_sockets` + allow list refused; CI caches compiled dependencies (rust-cache, saved only from main; not in release.yml); next 6.6). **0.0.20 released 2026-12-03** through every channel with 6.6 Part A: `cant run --allow-host`/`--allow-loopback`, `allow_env`, `url` argument kinds (coverage 92.31% -> 94.23%); 6.6 Parts B (recipes' real lists) and C (cans CI installs the .deb) next, then 6.6b SOCKS5 upstream. **0.0.21 released 2026-12-06**: `--allow-loopback` fixed for Go clients (ports forwarded inside the namespace), empty allow lists, SOCKS5 upstream + proxy logins + `NO_PROXY`, read-only `node_modules`/`.venv` for cants that write the project (hardlinked stores), container image `ghcr.io/cantainer/cant` (signed); coverage 94.23% -> 94.51%. Its RPMs (like 0.0.20's) carry only rpm 6 signatures, which Fedora 42 rejects; fixed in 78320eb and **released as 0.0.22 on 2026-12-06** (verified: `dnf install` on Fedora 42, signature by our key). **0.0.23 released 2026-12-06** with Phase 11.1: `canx` (a symlink to `cant`, `cant x`; short names in ghcr.io/cantainer; store-only until signing; fails closed on allow lists it can't enforce unless `--allow-ports-only`), and options after the cant name now go to the program. Coverage 94.51% -> 94.55%. The cans CI tests every can through `canx` too (cantainer/cans#4, merged). **0.0.24 released 2026-12-06** with Phase 11.2: `cant pull` verifies cosign 3 Sigstore bundles (sigstore-verify 0.18.0 on our own `ring` provider, no aws-lc) against a trust policy (`policy.toml`: keyless identity+issuer, key, or `signature = "none"`; built-in `ghcr.io/cantainer/*` = cans build.yml on main; require by default, no flag), records the signer, and `cant run`/`canx` check the record (re-pull after 0.0.23). Key signatures need Rekor (library limit). Coverage 94.55% -> 94.71%. Verified on every channel. cantainer/cans#5 signs every can in CI (merged; all 16 cans signed). **0.0.25 released 2026-12-06** through every channel (the crates.io token step failed once with "fetch failed" and passed on a re-run): protected paths follow XDG_CONFIG_HOME/XDG_DATA_HOME/XDG_STATE_HOME; Phase 11.3 approval (`cant_policy::Rights`, prompt on /dev/tty only, diff on update, signer change and downgrade checks, `cant approve`/`revoke`, `--approve-if-within`; never asks inside a cant); Phase 11.4 pulls on first use with tags pinned (`--refresh`, `--offline`); concurrent pulls of one can take turns (flock); `CANT_REGISTRY_*` never reaches a cant. Coverage 94.71% -> 94.89%. **11.4b done 2026-12-07** (unreleased, part of 0.0.26): `--approve-if-within NAME` reads only `~/.config/cantainer/approve/NAME.toml` or `/etc/cantainer/approve/NAME.toml`, a path is refused; coverage 94.89% -> 94.91%. **11.5 done 2026-12-07** (npm: `@cantainer/canx` and platform packages, 0.0.0 placeholders published and trusted publishers for release.yml and channels.yml (environment `release`) added by the maintainer 2026-12-07; every release publishes to npm, RELEASING.md "npm"). **11.5b done 2026-12-07**: npm and PyPI are install channels, `cant install [--dir] [--system] [--force]` copies the native binary (+ `canx` link) onto PATH (`--system`: root-owned dir + AppArmor profile; versions read from an embedded marker, never by running the target), the `npx` launcher is the try-it fallback. **11.6 done 2026-12-07** (PyPI: `canx` wheels with the binary as the command and a `cant` execv shim, fallback wheel; only `canx` on PyPI, pending publisher set up by the maintainer, no TestPyPI; PyPI runs last in the release job, RELEASING.md "PyPI"). **10.2 done 2026-12-07** (`cant inspect REF` with pin, approval verdict, plain-language label, contents; `cant gc [--dry-run] [--now]` with a store lock and `cans/<d>/used`; `cant rm REF`). **0.0.26 released 2026-12-07** through every channel, plus npm (`@cantainer/canx` + platform packages, provenance) and PyPI (`canx`, attestations) for the first time; npm needed two re-runs of `publish` (each package's trusted publisher had to match `release.yml` + environment `release`). Verified: `npx -p @cantainer/canx@0.0.26 cant install` (node:22) and `pip install canx==0.0.26` (python:3.13-slim) run cants. `channels.yml` added as a second PyPI publisher for `canx` by the maintainer 2026-12-09. 13.1 spike done 2026-12-07 (AI-CANS.md "13.1 spike results": works unchanged; findings F1-F6). **R1-R4 built 2026-12-09, 0.0.27 released 2026-12-09** through every channel (crates.io, GitHub release, image, APT/RPM, Homebrew, npm, PyPI) with the `cant install` PATH fix and the README picture for PyPI/npm): `cant pack` accepts `$ORIGIN/../lib` and checks paths before compressing; files over 64 MiB whose eight samples don't compress are stored raw (640 MB model: 5 s instead of minutes); `FsStore::put_file` clones (FICLONE) on btrfs/XFS; every cant reads the CPU count and topology (`online`, `possible`, `present`, `cpuN/topology`; maintainer 2026-12-09: an allow list, file by file, `/proc/stat` and `/proc/cpuinfo` closed; generated files wait for 13.6). The cans CI runs on 0.0.27 (cantainer/cans#7, merged 2026-12-10; `cant approve` in its canx step). **Step 6.9, the documentation site** (maintainer 2026-12-11; plan design/DOCS-SITE.md: Zensical, `docs/` = the site, design notes in `design/`): done 2026-12-11; GitHub Pages on (source Actions, `v*` tags on `github-pages`), Google and Bing verification tags set. **0.0.28 released 2026-12-11** through every channel with the site (https://cantainer.github.io/cantainer/, `latest` = 0.0.28, `dev` from main), links from messages and packages to it; coverage 95.07% -> 95.24%. IndexNow submissions when a release takes `latest` (c73efe7; 0.0.28's pages submitted 2026-12-11); sitemap submitted to Bing and Google by the maintainer (2026-12-11). Comparison section (maintainer's brief 2026-12-11): `docs/comparisons/` (overview + matrices, 12 tool pages, methodology), sources in design/COMPARISONS.md, examples in `scripts/docs/check-comparisons.sh` (36/36 with COMPARE=1 in the VM; Cantainer's side in docs-ci); **0.0.29 released 2026-12-12** through every channel to bring the comparisons to `latest` (IndexNow: 68 URLs submitted by the release); SBOM skips dpkg diversion lines; coverage 95.24% -> 95.33%. **0.0.30 released 2026-12-13** through every channel with 10.3b-c (licenses and copyleft marks in the SBOM, Go modules and Python bundled libraries listed, source pointers pinned in the lock, `cant pull --sources`, `cant push` refuses copyleft without a source; `binary` Canfiles' `spdx`/`source_url`); coverage 95.36% -> 95.47%; IndexNow: 68 URLs. **0.0.32 released 2026-12-13** through every channel (0.0.31 tagged, never published: its verify failed on the Go build-info reader taking the first aligned marker, fixed in a5e0c81): copyleft PyPI wheels point to their sdist (or a pure wheel to itself), copyleft npm packages to their tarball; coverage 95.47% -> 95.52%. **10.3d done 2026-12-13** (cantainer/cans#8, merged: relock on 0.0.32, `spdx`/`source_url` on the Go recipes, ci/licenses.py with reviewed exceptions, weekly ci/sources.py). **10.3e done 2026-12-13**: the maintainer made the 16 GHCR packages public (hand-packed `grep`/`git` stay private; Debian programs as recipes, 10.5, deferred); docs drop "private"; **0.0.33 released 2026-12-13** through every channel to bring them to `latest` (coverage 95.53% -> 95.68%; IndexNow: 68 URLs); cantainer/cans#9 pulls and runs each can without a token after its push. Next after 10.3: a scheduled snapshot bump in cans (every can's libc is frozen at its snapshot). **13.1 done 2026-12-13** (AI-CANS.md "13.1 assessment"; all five decisions approved as recommended): next 13.2 (resources in Canfiles), then 13.3 (the first AI can), then Phase 7, then 12. **0.0.34 released 2026-12-13** through every channel with 13.2 (`[[build.resources]]`: pinned files such as model weights, placed byte for byte, in the SBOM) and 13.2b (`binary` archives with libraries beside the program, soname links as copies, `include`'s ELF files as roots), so llama.cpp's upstream archive builds as a can; coverage 95.68% -> 95.79%; IndexNow: 68 URLs. Next: the cans CI on 0.0.34, then 13.3. **0.0.35 released 2026-12-14** through every channel with 13.3a (Decision C v2: a dynamic can's program starts itself, the can's loader bound over its PT_INTERP in a private mount namespace, so `/proc/self/exe` is the program; the loader launch is the fallback where namespaces or mounts are refused, as in Docker; `own_exe` refuses a can that needs it there); coverage 95.79% -> 95.80%; IndexNow: 68 URLs. **13.3 done 2026-12-14** (cantainer/cans#20: `ghcr.io/cantainer/qwen3-0.6b`, llama.cpp b13171 + Qwen3 0.6B Q8_0, published and signed). **0.0.36 released 2026-12-14** through every channel with 13.3b (#133, maintainer's choice over per-CPU artifacts): Canfile `[build] beside_loader` places files (ggml's CPU variants) beside the can's loader too, so a plugin-loading program runs in the loader launch (Docker, no user namespaces); coverage 95.80% -> 95.82%; IndexNow: 68 URLs. **0.0.37 released 2026-12-14** through every channel: `cant merge` accepts cans built with `beside_loader` (the copies are packed, not recorded in `[pack] include`, whose names differ per architecture); coverage 95.82% -> 95.92%. cantainer/cans#21 merged 2026-12-14 (13.3b done, #133 closed). **0.0.38 released 2026-12-14** through every channel with a new one, the GitHub Action **Setup Cantainer** (`cantainer/setup-cant`, #134): composite action, SHA256SUMS checked against the package key, the .deb or (with root) `cant install --system` into /usr/lib/cantainer/bin (GitHub's images leave /usr/local/bin and /opt world-writable), fails where hosts can't be enforced unless `require-hosts-enforced: false`; every release writes its VERSION and tags vX.Y.Z + v0 (`SETUP_CANT_DEPLOY_KEY`, release environment), its own release.yml makes the GitHub release; Marketplace listing is a manual tick on that release by the maintainer (no API). v0.0.37's action.yml had a description over 125 characters, so the listing starts at v0.0.38 (published tags are never moved). The cans CI uses `cantainer/setup-cant@v0` (cantainer/cans#22); ci/get-cant.sh only builds from CANTAINER_REF. Coverage 95.92% -> 95.97%. **0.0.39 released 2026-12-14** through every channel (setup-cant v0.0.39 too) with #135: a Debian package whose `usr/share/doc/<name>` links to a same-source package's (Policy §12.5, the gcc runtime -> `gcc-14-base`) gets that package pinned in `[lock.libs]` and its copyright as license file in the SBOM; links that don't qualify are printed as notes by `cant build --lock`. The docs deploy failed on a duplicate `github-pages` artifact after a job re-run: retry with a fresh `gh workflow run docs-publish.yml`, not a re-run. cantainer/cans#23 relocks the 13 affected cans. **Weekly Debian bump and OSV reports done 2026-12-15** (cantainer/cans#24, #25; cans#17, #11): `bump-base.yml` opens a PR as the `cantainer-bot` App (secrets `CANS_BOT_APP_ID`/`CANS_BOT_PRIVATE_KEY`; PRs from `GITHUB_TOKEN` start no CI) when a Debian package the cans pin has a newer version; `ci/osv.py` reports known advisories per can (OSV API by Debian source package; osv-scanner can't match Debian). The first bump fixed 31 advisories. Unreleased for 0.0.40: the SBOM records each Debian package's source package and version. **0.0.40 released 2026-12-15** through every channel (setup-cant v0.0.40 too): SBOM source packages; `cant build --lock` also reads `<suite>-security` and takes newer packages from it (PLAN-MCP-CANS.md 7.3's open question, answered); index files fetched by hash (`Acquire-By-Hash`; snapshot.debian.org served a trixie-security index from another moment than its InRelease); TLS in cants on Ubuntu 26.04 (OpenSSL's upki revocation check: `/etc/upki` and `/var/cache/upki` in the runtime base, `HOME` set in the curl cants). Coverage 95.97% -> 96.05%, measured with the local registry, cosign 3.1.4 and `kernel.apparmor_restrict_unprivileged_userns=0` (as CI; without them tests skip and coverage reads ~92-95%). The docs deploy failed twice on a missing `github-pages` artifact; a fresh dispatch fixed it. cantainer/cans#26 moves the cans to 0.0.40 and adds `bump-base --relock`. cans#26 and #27 merged 2026-12-15: every can on the security archive (libc6 deb13u6), 56 advisories fixed in the two bumps. **7.1 `cant scan` done 2026-12-15** (unreleased, 0.0.41; Phase 7 chosen over 13.6 by the maintainer): any scanner through scanner definitions (`~/.config/cantainer/scanners/NAME.toml`, the maintainer's "adapters per scanner"), placeholders `{root}`/`{sbom}`/`{out}`/`{here}` as the only grants, `[convert]` cants for non-SARIF scanners, SARIF 2.1.0 or a failed scan, reports under `cans/<digest>/reports/`; coverage 96.05% -> 96.15%. cantainer/cans#28 publishes gitleaks as a can with its definition; GuardDog (verified locally through jq) waited on pygit2's license (GPL-2.0, in words only): since 5047552 a package whose license `cant` can't read gets its source pinned like a copyleft one (PyPI, npm, Go; ARCHITECTURE.md "Unknown licenses get their source pinned"). **0.0.41 released 2026-12-15** through every channel (setup-cant v0.0.41 too) with `cant scan` and that fix; coverage 96.05% -> 96.16%. cans#28 (gitleaks) merged; cantainer/cans#29: GuardDog as a can, the cans on 0.0.41, relocks of gitleaks and mcp-server-fetch (sse-starlette 3.7.2 -> 4.0.1 drifted in). Release timing proposals (cache in `verify`, builds parallel to it, no duplicate tests in release.sh) offered to the maintainer, not decided. Left: a browser check of the selector/banners/mobile, the robots policy for AI training crawlers (allowed for now). **7.2 done 2026-12-15** (unreleased, 0.0.42): `cant inspect` shows each scanner's newest report; `cant scan --list [--json] CAN` lists all (maintainer's choice over `inspect --json`). Reports stay in the local store, beside the can, not in it; shipping them is 7.5. **7.5 done 2026-12-16**: reports travel as cosign attestations (`--type https://cantainer.github.io/cantainer/spec/report/v1`, predicate `{record, sarif}` from `cant scan --predicate`); `cant pull` keeps those signed by the can's own trusted signer for this platform (spec/can-format.md §7.1). **0.0.42 released 2026-12-16** through every channel with 7.2 and 7.5; coverage 96.16% -> 96.20%. First release with the faster process: release.sh 32 s on the Mac (CI already green), builds beside verify (tag to approval 7 min instead of 13); verify's cache missed because release.yml lacked RUST_BACKTRACE (fixed in 3e632d6, first effect at 0.0.43). cantainer/cans#30 (merged 2026-12-16): a reports job scans every can with gitleaks on both architectures and attests the reports; #31 re-attests when the other architecture's push dropped one (GHCR rewrites the referrers tag whole). All 16 cans carry signed reports for both platforms; #23 closed. **7.4 done 2026-12-16**: `cant lint CANT [ARGS]` runs `cant run` as a ptrace-traced child (`nix` 0.32, safe wrappers; x86_64/aarch64, riscv64 refuses) and lists what the sandbox refused and what the label grants unused; for a can, kept as the report `lint`. **0.0.43 released 2026-12-16** through every channel with `cant lint`; coverage 96.20% -> 96.26% (the reflink test ran on a btrfs loop mount in the VM). cantainer/cans#32 (merged): every can's `[test]` also runs under `cant lint` (findings in the test job summary, report-only), CI on 0.0.43, mcp-server-time may read /etc/timezone; the host's openssl.cnf and gconv modules stay out of cans (host files for the can's own OpenSSL/glibc). #22 closed. **7.6 and 7.7 done 2026-12-16; 0.0.44 released 2026-12-16** through every channel (`[[require.report]]` in approval policies, Canfile `[[test.call]]`); coverage 96.26% -> 96.29%. cantainer/cans#33 (merged): gitleaks, osv and GuardDog reports per can, signed and in code scanning; a gate on PRs with `accepted.toml` baselines; tool calls in five recipes' tests. cans#34 (merged): server-memory 2.2.3, no `chmod_by_path`. #136 and #24 closed. cantainer/cans#35: the cans CI builds only the recipes a change touches (when it stays inside `recipes/NAME/`). **Phase 12 (macOS) is next, natively** (maintainer 2026-12-16: no VMs; memory note `macos-no-vms`): **12.1 spike done 2026-12-16**, design/research/MACOS.md (Seatbelt via `sandbox-exec` enforces labels incl. macOS services; host allow lists through `cant-proxy` on every Mac; darwin cans need no system libraries; `rcodesign` re-signs from Linux; nested cants can't narrow; stdio files need path grants; ~6 ms start-up); recommends go on Apple silicon, macOS 14+. Decided 2026-12-16: the profile is applied in-process through libsystem_sandbox (one documented unsafe shim, MACOS.md §8), not `sandbox-exec`; a compiled-profile cache is step 12.9; Apple silicon only, no Intel. Minimum macOS 14 (12.2 done 2026-12-16). Steps 12.4-12.11 are issues #137-#144 under Phase 12 (#14). **12.4 done 2026-12-16** (unreleased): `cant run`, `--explain` and `cant check` on macOS, a Seatbelt profile generated from the policy and applied in-process (`cant-launch/src/darwin/`), nested cants keep the enclosing sandbox, a foreign sandbox is refused; cans, `canx`, allow lists, watched cants and `cant lint` refuse on macOS until their steps; `macos.yml` runs the macOS tests; coverage 96.29% -> 97.17% (the maintainer settled for that over +1%). **12.5 done 2026-12-17** (unreleased): host allow lists on macOS through `cant-proxy` on this machine's loopback, the Seatbelt profile allowing only its port (a parameter), enforced on every Mac; decisions 2026-12-17: the loopback listener accepted and documented, nested allowlisted cants keep the enclosing sandbox, own addresses via `nix` getifaddrs, libinfo kept for user lookups (no DNS services); the supervisor is shared with Linux; watched cants refused on macOS until 12.12 (new plan step). Phase 16 (native Windows, #145-#154) is on the board. **12.6 done 2026-12-17** (unreleased): cans on macOS (pull, trust, approval, `canx`, inspect, scan, rm, gc; `cant pack` of a Mach-O as `darwin/arm64`, macOS's own programs refused because of launch constraints; case-folded paths refused; zot as the macOS test registry in `dev/registry.sh` and `macos.yml`). **12.7 done 2026-12-17** (unreleased): `cant build --platform darwin/arm64` on Linux for Canfiles with `[build.darwin]` (decisions 2026-12-17: opt-in table; same rights on every platform, `[pack]` may differ, so `cant` <= 0.0.44 refuses cans with a darwin build); upstream bytes and signatures kept, signed arm64 Mach-O checked at build time; node, Go binary and python servers built on Linux run on the Mac. **12.3 done and 0.0.45 released 2026-12-17** through every channel with 12.4-12.7, 12.8's cantainer side (the darwin tarball, `aarch64-apple-darwin` on `macos-15`, signed in SHA256SUMS; cwd names readable and symlinked grants on macOS; a can's root by its real path) and 12.3 (npm `@cantainer/canx-darwin-arm64`, placeholder and trusted publishers by the maintainer; PyPI `macosx_14_0_arm64` wheel); setup-cant v0.0.45 installs on macOS runners (setup-cant#1). Coverage 97.12% -> 97.15% (baseline remeasured with `CANT_TEST_REGISTRY` and `CANT_TEST_REFLINK_DIR`; without them it reads ~93%). The darwin build waited 15 min for a macOS runner and was cancelled once ("not acquired"); `gh run rerun --failed` got it through. Verified on this Mac: `npx -p @cantainer/canx@0.0.45 cant install` and `uvx --from canx==0.0.45 cant install` run cants. **12.8 done 2026-12-17**: cans#38/#39/#40/#42 merged, every public can is published for linux/amd64, linux/arm64 and darwin/arm64 with darwin reports (gitleaks, osv; GuardDog Linux-only, it can't start its own sandbox inside a macOS cant); verified on this Mac (`canx server-memory`, github-mcp-server, mcp-server-fetch from GHCR, no token). cans#41 merged 2026-12-17: Linux cans publish when no macOS runner is free, `retry-macos.yml` re-runs the macOS job and then publishes the full cans (its `workflow_run` trigger and the token's right to re-run are first exercised by a real shortage; fallback: the `cantainer-bot` App token); the macOS test job stops at its first failure; cans#43 merged 2026-12-18: a job no runner picked up reaches `needs` as `abandoned` (the jobs API says `cancelled`), so the verdict takes both. **12.9 done 2026-12-18** (unreleased, 0.0.46): compiled Seatbelt profiles cached in `<data>/cantainer/profiles` (a secret path on macOS), keyed by the whole profile, `cant` version and macOS build; any cache trouble falls back to compiling; `cant run cat` 13.5 ms -> 5.1 ms on a hit. **12.11 done 2026-12-18** (unreleased, 0.0.46): docs/getting-started/macos.md, SECURITY.md and the security page on macOS, stale "Linux only" pages fixed, Homebrew formula with the darwin tarball (`packaging/homebrew-test.sh`; reaches the tap with 0.0.46; Homebrew 7 needs `brew trust` only for a plain `brew upgrade`). **0.0.46 released 2026-12-18** through every channel with 12.9 and 12.11 (Homebrew installs on Apple silicon from the real tap, checked on a Mac; crates.io, GitHub release with the darwin tarball, npm, PyPI, image, setup-cant v0.0.46, docs); coverage 97.13% -> 97.20% (mostly macOS-only branches made cfg code, one new test). Repository description names Linux and macOS (maintainer's request). **Install script done 2026-12-18** (#155, unreleased, goes live with 0.0.47): `packaging/install.sh` (POSIX sh; signed SHA256SUMS, gpg when present; `cant install` into ~/.local/bin; no root unless `--system`), served from cantainer/packages by update-repos.sh and attached to each release; `packaging/install-test.sh` under dash/busybox/macOS sh plus real-release runs in ci.yml and macos.yml; docs on the install, Mac, update/uninstall, FAQ, containers and security pages. **0.0.47 released 2026-12-18** through every channel with the install script (live at cantainer.github.io/packages/install.sh, byte for byte the release's signed copy; the one-liner checked on this Mac and in the VM); coverage 97.20% -> 97.21%. Unreleased (0.0.48): `--version latest` reads the packages site's script, not GitHub's API (rate-limited 403 on macOS runners). **12.10 done 2026-12-19** (#143 closed): `cant lint` on macOS from Seatbelt's own reports (`log stream` filtered by a per-run tag, markers made again until delivered, half a second's drain for reports delivered out of order; macOS services listed; an administrator account needed); coverage 97.21% -> 97.23%. **12.12 done 2026-12-19** (#156): watched cants on macOS (leftovers by sandbox membership through `sandbox_check` and `/bin/ps`, revert one name at a time, case-folded names, the built-in git/cargo labels' Command Line Tools paths); follow-up: Apple's git shim prints an xcrun cache error in a cant. **0.0.48 released 2026-12-19** through every channel with 12.10, 12.12, the built-in labels' macOS paths and the install script's `latest` fix (verified: the one-liner installs 0.0.48 on this Mac, `cant lint` and a watched `agent-sh` run from it; crates.io, GitHub release, npm incl. darwin, PyPI, image, tap, setup-cant v0.0.48, docs `latest`); coverage 97.21% -> 97.26%. **12.14 done 2026-12-19** (#158): Homebrew programs in cants on macOS (Mach-O libraries granted, `/opt/homebrew/bin` searched for bare names). **12.13 done 2026-12-19** (#157): `cant build` and `--lock` on a Mac (darwin cans, byte for byte as on Linux; pip's machine-specific files removed, so Python cans are reproducible across machines; macos.yml `repro-darwin`). **0.0.49 released 2026-12-20** through every channel with 12.13 and 12.14 (verified: crates.io, GitHub release, npm incl. darwin, PyPI, image, tap, setup-cant v0.0.49, docs `latest`, the one-liner installs 0.0.49 on this Mac); coverage 97.26% -> 97.29%. The docker job's allow-list test failed once with "Address already in use" (passed on a re-run). **0.0.50 released 2026-12-23** through every channel with Phase 17's cantainer side (npm/PyPI keywords, homepage and Can Hub links; docs links to Can Hub's guides; the built-in `git` labels grant only `~/.config/git/config`, `ignore`, `attributes`); coverage 97.29% -> 97.32%; IndexNow: 76 URLs. The darwin build was cancelled once for want of a macOS runner (`gh run rerun --failed`); npm's package listing lagged ~5 minutes behind the publish (`npx --prefer-online`). Phase 17 (Can Hub discoverability, #163) closed with it. **14.3 done 2026-12-23** (#46, unreleased, 0.0.51): `cant search`, `cant info [--verify]`, `canx search|info` from Can Hub's signed catalog (design/CAN-HUB-CLI.md); the catalog is now a cosign attestation (cans#75), since `ring` can't check sign-blob's prehashed ECDSA; coverage 97.32% -> 97.33%. **14.6 done 2026-12-23** (#48, unreleased, 0.0.51): `cant source add|list|remove`, `SOURCE/NAME` through the namespace the user recorded, `cant catalog build|check`, docs/guides/publishing-cans.md, the template and real second catalog `arieradle/cans-template` (design/CAN-HUB-SOURCES.md); Can Hub's Community section is 14.6b (cantainer/cans#77); coverage 97.33% -> 97.28%. **0.0.51 released 2026-12-23** through every channel (setup-cant v0.0.51 too) with 14.3 and 14.6; coverage 97.32% -> 97.33%; the darwin build waited through four cancelled attempts for a macOS runner (`gh run rerun --failed` until one came). Phase 14's status checked step by step 2026-12-23 (14.1, 14.2, 14.4 done); 14.6c (downloads) deferred: GitHub counts every manifest GET, one `cant pull` adds ~13 (cans#79, draft). **14.6b done 2026-12-24** (cans#81): Can Hub's Community section, `hub/community.toml` by PR, `community.yml` check, first source `arieradle/cans-template`. **Phase 18, OBS** (design/OBS.md): fire and forget at the end of `publish`, `obs-watch.yml` in its own run, `obs-spec.yml` (16 package builds) only before releases, started by `dev/release.sh`. **0.0.52 released 2026-12-24** through every channel, the first on OBS (16 targets: openSUSE, Fedora, AlmaLinux 10, Debian, Ubuntu); its `fire` step missed OBS's `_service:` file names (fixed in cd44c6a) and 3 of 8 x86_64 OBS builds failed a test on the stamp check's same-tick window; coverage 97.33% -> 97.34%. **0.0.53 released 2026-12-24** through every channel: a stamp vouches for an installed file only once the file has settled (2 s; ARCHITECTURE.md "Installed cans", amended), `obs.py watch` reports every target; coverage 97.34% -> 97.35%; OBS fire and forget worked end to end (obs-watch started by itself). **0.0.54 released 2026-12-24** through every channel (setup-cant v0.0.54 too) with Can Hub fields C1-C4 (#159-#162), nested allow lists (6.7), programs of this machine in cans (6.8's cantainer side), package-manager token files protected (8.1), `cant check --hardlinks`, `cant-seccomp.json` with mount namespaces (read-only package trees in Docker without AppArmor), and `cant x` reserved words; coverage 97.35% -> 97.36%. The darwin build waited through two cancelled attempts for a macOS runner. Next: the cans follow-up PR (hub fields, mcp-server-git recipe; #18 closes with it). **0.0.55 released 2026-12-25** through every channel (setup-cant v0.0.55 too) with Canfile `[build.overrides]` for npm (exact versions, tree-wide, refused when they match nothing), python `run = "module:function"` and licenses from a single unambiguous OSI trove classifier (Phase 19.1, design/research/PHASE-19.1-TRIAGE.md); coverage 97.36% -> 97.37%. The darwin build was cancelled once for want of a macOS runner. **0.0.56 released 2026-12-26** through every channel (setup-cant v0.0.56 too) with TCP endpoints (Linux: each exact allowed name gets a loopback address of its own in a private hosts file, tunnelled under the proxy's rules, so database drivers that ignore `HTTPS_PROXY` reach allowed hosts; refused on macOS for direct clients), `allow_env` database URLs (login never shown) and `{ host, port, default }` items, and registry read timeouts (60 s; a GHCR push had hung 73 min); design/NETWORK-ALLOWLIST.md §12. Coverage 97.37% -> 97.39%. The darwin build was cancelled twice for want of a macOS runner; `dev/repro.sh` now fails on a failed build (a 503 had passed as an empty digest). **0.0.57 released 2026-12-26** through every channel (setup-cant v0.0.57 too): `[build] exclude` also drops files from the lock's library search and from `strip` (MarkItDown's bundled flac programs), the registry timeout test skips where the machine has no CA certificates (OBS builders; 0.0.56 failed 12 of 16 OBS targets), `packaging/obs/local.sh` builds without CA certificates as OBS does, pip may read the host's MIME tables with a local wheel index; coverage 97.39% -> 97.43%. OBS published all 16 targets (obs-watch); one OBS spec build before the tag failed on an openSUSE mirror mid-sync and passed on a re-run. The docs examples pin 0.0.57 (were 0.0.27). MarkItDown published (cans#97). **0.0.58 released 2026-12-27** through every channel (setup-cant v0.0.58 too), found building 19.1 batch C: plain `http://` from a cant with an allow list works on Linux (where it has TCP endpoints, `HTTP_PROXY`/`http_proxy` aren't set, so clients that honour them reach the name's endpoint; the CONNECT-only proxy had answered them 405; maintainer's choice 2026-12-27, NETWORK-ALLOWLIST.md §12), Canfile `[build.sources]` (python: a wheel's source is another PyPI project's sdist, psycopg-binary -> psycopg-c; ARCHITECTURE.md), and `cant build --lock` on a Mac for a python Canfile without `[build.darwin]` (panicked). Coverage 97.43% -> 97.44%. OBS published all 16 targets; one OBS spec build before the tag hit a 503 and passed on a re-run. 19.1's servers are sub-issues of cans#82 (#98-#126, since 2026-12-27). Phase 15 re-scoped by the second Can Factory brief (#174-#177 new) and Phase 20, the local runner (#178-#182), added 2026-12-27. Batch C done 2026-12-27 (cans#127: Qdrant, ClickHouse, Postgres, MySQL, Redis, tested against real databases by `ci/db-test.py`; cans#128: Can Hub reads `allow_env`'s split form; cans#108-#112 closed, MarkItDown's sub-issue #129). **15.1 done 2026-12-27**: the Can import ADR (design/CAN-IMPORT.md), approved as recommended. **15.2 done 2026-12-27**: the builder is the `cant-build` crate (every cans digest identical; coverage 97.44% -> 97.45%; unreleased: its first crates.io publish and Trusted Publishing come first). **15.3 done 2026-12-27**: the `cant-import` skeleton (references, descriptor, fixture and host-pinned live sources, the pure planner with ruleset 1 and eleven golden plans; `cant_build::canfile::write`; `cant_registry::meta`; unpublished, `publish = false` until 15.4); coverage 97.45% -> 97.48%. **15.4 done 2026-12-27**: `cant import npm://NAME[@VERSION]` (`--json`, `-o`, `--lock`, `--build`, `--force`, `--targets`, `--overrides`, `--record`/`--replay`; exit 0/1/3/2/125), the npm adapter (per-version document, tarball by `dist.integrity`, unpacked with the builder's limits), ruleset 2 (runtime table with base, engines via nodejs-semver, overrides applied, `DEPENDENCY_UNSUPPORTED`); pilots: prettier built and run, server-memory's import has its recipe's label; docs/reference/import.md, docs/guides/import-a-package.md; coverage 97.48% -> 97.51%. `cant-build` and `cant-import` 0.0.0 placeholders published to crates.io 2026-12-28 (from the scratchpad with the maintainer's token); Trusted Publishing for both (release.yml, environment `release`) set up by the maintainer 2026-12-28, the token revoked. **0.0.59 released 2026-12-28** through every channel (setup-cant v0.0.59 too) with `cant import` (15.4); `cant-build` and `cant-import` published by Trusted Publishing for the first time; coverage 97.44% -> 97.51%. Verified: the one-liner installs 0.0.59 on this Mac and `cant import` runs from it; OBS published all 16 targets (obs-watch's Tumbleweed install test hit a mirror without metadata once). **15.5 done 2026-12-28** (#176; unreleased, 0.0.60): `cant import pypi://NAME[==VERSION]` (the version's JSON and one wheel's METADATA and entry_points.txt, nothing run), `cant_build::wheels` (the builder's wheel-tag and license rules, shared), ruleset 3 (the Python by `requires_python` and wheel coverage, `LICENSE_COPYLEFT_NO_SOURCE`), the closure checked at `--lock`; pilots: yamllint built and run, mcp-server-fetch built and its `fetch` tool called; coverage 97.51% -> 97.58%. Go and .NET adapters are 15.9 candidates (#183, #184, Deferred). **15.6 done 2026-12-28** (#177; unreleased, 0.0.60): `cant import github://OWNER/REPO[@TAG]` (the release, repository and license through the GitHub pin, no token; one asset per target by documented patterns or an override's `assets`, checked against the release's digest, opened with the builder's limits, its program by `check_program`), `[build] strip_top_dir` for wrapped archives (gh, cargo-dist), ruleset 4 and descriptor schema 2, overrides with `program_args`, `mcp`, `program`, `assets`; pilots: gh built and run, github-mcp-server's draft has its recipe's label and lists 48 tools; coverage 97.58% -> 97.66%. Next: 15.7 (discovery and reconciliation), propose its plan first; batch D after. Phase 12 was left with 12.13 (#157, maintainer 2026-12-19: `cant build --platform darwin/arm64` on macOS, after 0.0.48, spike and plan first) and 12.14 (#158, maintainer 2026-12-19: Homebrew programs in cants on macOS, their Mach-O libraries granted, then /opt/homebrew/bin searched; plan with 12.13). **Phase 14, Can Hub** (maintainer, 2026-12-11): a $0 catalog of cans (`index.json` + README in `cantainer/cans`, `canx search/list/info/source`, can pages on the site, third-party catalogs); plan in PLAN-MCP-CANS.md Phase 14, goes public after 10.3 licensing, place in the order decided at 14.1. Decided order: Phase 11 before Phases 7-8. **Next phase after 11 (maintainer, 2026-12-07): Phase 13, AI in a Can** ([design/AI-CANS.md](design/AI-CANS.md), steps in PLAN-MCP-CANS.md Phase 13; 13.1 assessment and spike first). 0.0.26 = 11.4b + 11.5 npm + 11.6 PyPI + 10.2 `inspect` label and `cant gc`. Phase 5's leftovers (mcp-server-git with host exec targets in cans, the README table) are its last step, 6.8. Next: the popular-server batches in PLAN-MCP-CANS.md Phase 5, then Phase 6.

Earlier list (as of 2026-11-16):

1. **0.0.4 released 2026-11-16** through every channel (crates.io: all 7 crates; GitHub release
   with static binaries, .deb, .rpm, signed SHA256SUMS; APT and RPM repos; Homebrew tap).
   `cant-pack` and `cant-registry` were first published by the `publish-new-crates` workflow
   with a `CRATES_TOKEN` repository secret. Still to do by the maintainer: Trusted Publishing for
   `cant-pack` and `cant-registry` on crates.io, then delete the `CRATES_TOKEN` secret.
2. **Done 2026-11-16:** `cantainer/cans` has the pack workflow (`dev/cans-repo/` removed). The codespace token can't write other repositories (Codespaces grants repository
   permissions only when a codespace is *created*); the maintainer logged `gh` in with their
   own account: use `env -u GITHUB_TOKEN gh …`, and for git pushes to other repos
   `env -u GITHUB_TOKEN git -c credential.helper= -c credential.helper='!gh auth git-credential' push`.
   Prebuilds are unavailable: the org is on the Free plan (a prebuilt devcontainer image on
   GHCR is the alternative, not decided).
3. **Done 2026-11-16:** GHCR. `ghcr.io/cantainer/grep:3.11` and `git:2.56.1`, **private**,
   linked to `cantainer/cans`; pulled and run from here with a token. Packages stay private
   until steps 4 and 6 are done (maintainer's decision: GPL/LGPL binaries need their sources).
4. **Cans step 4: signing and approval.** Propose a plan first. Sigstore keyless signing in the
   `cantainer/cans` workflow (signer identity = that workflow); verification in `cant` with
   `sigstore-verify` 0.16 (verify crate versions again); bundles as OCI referrers, with the tag
   fallback ghcr.io needs (test against GHCR); signature policy file; first-run approval
   prompt on /dev/tty, diff on update, `--approve-if-within`; then drop the "pull it yourself"
   rule for signed cans.
5. **Cans step 5:** `cant inspect REF` (label, signer, SBOM, closure age), `cant gc`,
   `cant audit` (OSV).
6. **Minimal licensing (CANS.md §8) before any can goes public:** source packages pushed as a
   referrer of each can (`apt-get source` / SRPMs), licenses in the SBOM. Then make the GHCR
   packages public.
7. **Cans steps 6-7:** 3-5 MCP servers as cans (Go first), `docs/MCP.md`, demo tape, 0.1.0.

Backlog: CANS.md §14 and VISION.md (host allowlist, `/proc/self/exe` and bundled helpers,
`git config` in the git cant, base cans, composefs).
Host allowlist research and recommended approach (2026-12-02, proposal awaiting the maintainer's
OK): design/NETWORK-ALLOWLIST.md (netns + CONNECT proxy on the watched-cant supervisor, AppArmor
profile in the `.deb`, spike first).

Open items:
- The old `CRATES_TOKEN` was revoked (2026-11-16). The new one (repository secret, for the
  first publish of new crates) should be deleted once Trusted Publishing is set up for
  `cant-pack` and `cant-registry`.
- Not yet verified by hand: `dnf install cantainer` from the RPM repo, `brew install
  cantainer/tap/cantainer` on Linux. (On macOS it refuses cleanly, "Linux is required",
  verified by the maintainer after the formula fix in 907a34c.)
- AUR: registration was closed on 2026-11-12. When it reopens: account, SSH key, secret
  `AUR_SSH_KEY` (steps in `design/RELEASING.md`).
- Distro submissions (each needs the maintainer's OK before any external PR or issue):
  nixpkgs, Alpine, then Fedora review and Debian ITP (including the landlock and seccompiler
  crates), homebrew-core later.
- Package signing key expires 2029-11-11.
- Render `demo/demo.gif` with vhs (not installed in the dev container) and add it to the README.
- `dev/lima.yaml` has not been tested on a Mac yet.
- Git LFS hooks in `.git/hooks` without git-lfs installed: `git push` fails; pushes use
  `--no-verify`. Install git-lfs or delete the hooks.
