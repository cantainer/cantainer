# Contributing

Thanks for helping. Cantainer is security software, so correctness and clear errors beat
cleverness. Boring, explicit code is welcome.

## How work is tracked

All work on Cantainer and [cantainer/cans](https://github.com/cantainer/cans) is managed in one
GitHub project, [Cantainer](https://github.com/orgs/cantainer/projects/1) (for now visible to
organization members only). Every piece of work is an issue in one of the two repositories:

- **Phases** are issues with the `phase` label (Phase 13, AI in a Can, is
  [#15](https://github.com/cantainer/cantainer/issues/15)); each open step of a phase is a
  sub-issue of it.
- The project's **Status** field says where each item is: Todo, In Progress, Waiting on
  maintainer (a decision, an approval or a setting only the maintainer can give), Deferred, or
  Done. **Phase** and **Release** say where it belongs.
- **Design stays in [`design/`](design/)**: why and how (plans, decisions, research, findings).
  [design/PLAN-MCP-CANS.md](design/PLAN-MCP-CANS.md) holds each phase's design and links its
  issue; it no longer tracks status.

New work starts as an issue. Larger pieces get their plan written down (in the issue, or in
`design/` for design work) and agreed before they're built. A pull request names the issue it
closes (`Closes #NN`).

## Setup

Cantainer runs on Linux (kernel ≥ 6.2, ideally ≥ 6.7). On macOS the workspace compiles, but
nothing can be sandboxed. Use one of these:

- **Dev container:** open the repository in VS Code with the Dev Containers extension (or in
  GitHub Codespaces). The container runs without Docker's own seccomp profile so that `cant`
  can install its own.
- **Lima VM (macOS):** the workspace compiles on macOS, so you can edit and `cargo check`
  natively; build and test inside a VM ([`dev/lima.yaml`](dev/lima.yaml): Ubuntu 24.04,
  Linux 6.8, Rust):

  ```sh
  brew install lima                                  # Lima >= 2.0
  limactl start --name=cantainer dev/lima.yaml
  limactl shell cantainer
  cd /Users/$USER/path/to/cantainer                  # your Mac home is mounted at the same path
  ```

  Inside the VM, build output goes to `~/cantainer-target` (set by the VM's `~/.profile`), so
  it doesn't mix with macOS builds in `target/`.

Then:

```sh
cargo run -p cantainer -- check    # can this kernel sandbox cants?
cargo test --workspace             # unit + integration tests
```

The dev container also installs what the full checks need, and you can install it yourself
elsewhere:

- **C compilers for every target.** The registry client's TLS uses `ring`, which contains C and
  assembly: `clang llvm musl-tools gcc-aarch64-linux-gnu libc6-dev-arm64-cross
  gcc-riscv64-linux-gnu libc6-dev-riscv64-cross` on Debian/Ubuntu (see `dev/check.sh`).
- **A local OCI registry** for the push/pull test: `dev/registry.sh install && dev/registry.sh
  start`, then `export CANT_TEST_REGISTRY=127.0.0.1:5000`. Without it, that test is skipped.
- **Cross-distribution cans:** `dev/can-smoke.sh pack DIR` and `dev/can-smoke.sh run DIR` pack
  cans on one machine and run them on another (CI does Ubuntu ⇄ Fedora).

Built-in manifests resolve from `~/.config/cantainer/cants/NAME.toml`, then
`/etc/cantainer/cants/NAME.toml`, then the copy built into `cant`
([`crates/cantainer/cants/`](crates/cantainer/cants)); `cant show NAME` prints one to start from.

## Startup benchmark

`benches/startup.sh` runs `cat notes.txt` and `cant run cat notes.txt` 1000 times each with
hyperfine (release build, 50 warm-up runs). On 2026-11-12, in a dev container on an Azure VM
(Intel Xeon Platinum 8370C, Linux 6.8):

| Command | Mean | Min | Max |
|:---|---:|---:|---:|
| `cat notes.txt` | 0.71 ms ± 0.26 | 0.52 ms | 3.86 ms |
| `cant run cat notes.txt` | 2.13 ms ± 0.53 | 1.79 ms | 5.97 ms |

About **1.4 ms** per launch: manifest parsing, library resolution, building the Landlock and
seccomp rules, and the extra `execve`. Watched cants cost more (the launch is planned twice and
the project's hooks are snapshotted): `cant run git status` took about 8 ms and
`cant run agent-sh -c true` about 12 ms on the same machine (2026-11-16, mean of 50 runs). A
network allow list adds well under a millisecond. Mounting `node_modules` and `.venv` read-only
for a cant that writes the project added about 0.45 ms (2.24 ms → 2.69 ms, mean of 500 runs of a
`cat` with `fs.rw = ["$CWD"]`, probe child included; 2026-12-06, OrbStack VM on Apple silicon);
without such a tree nothing changes.

On macOS (`benches/startup.sh` runs there too, with `brew install hyperfine`) compiling the
Seatbelt profile dominates: `cant run cat notes.txt` took 13.5 ms with the profile compiled and
5.1 ms with it from `cant`'s cache, against 1.2 ms for `cat` (2026-12-18, macOS 27.2, Apple
silicon, mean of 300 runs). The cache hits when a cant runs again with the same arguments in
the same directory.

## Demo recording

`demo/demo.tape` renders the README demo as a GIF with [vhs](https://github.com/charmbracelet/vhs):
`cargo build --release && PATH="$PWD/target/release:$PATH" vhs demo/demo.tape`. The GIF isn't
committed yet.

## Repository layout

```
crates/cantainer       the `cant` CLI (published as `cantainer`)
crates/cantainer/cants built-in manifests
crates/cant-build      `cant build`: Canfiles, locks, presets, staging (Linux, macOS)
crates/cant-import     `cant import`'s engine: references, descriptors, the pure planner
crates/cant-manifest   manifest types and validation
crates/cant-policy     capability model, powerbox, protected paths, attenuation
crates/cant-launch     ELF resolution, Landlock, seccomp, namespaces, exec
crates/cant-proxy      the CONNECT proxy that enforces network allow lists
crates/cant-store      content digests and the verified content-addressed store
crates/cant-pack       cans: format, packing, installing
crates/cant-registry   cans: push and pull through OCI registries
docs/                  the user documentation site (Zensical; `dev/docs.sh serve`)
design/                design notes, decisions, plans and research (not published)
spec/can-format.md     the open can format specification
benches/startup.sh     startup benchmark
dev/                   Lima VM config, kernel check, release script, local OCI registry,
                       cross-distribution can test
packaging/             release tarball, .deb/.rpm, APT/RPM repos, Homebrew, AUR, AppArmor;
                       signing key
demo/demo.tape         README demo recording
```

## Before you open a pull request

```sh
cargo fmt --all
dev/check.sh        # fmt check, clippy for every supported target, tests: what CI runs
```

`dev/check.sh` checks x86_64 and aarch64 (glibc and musl) and riscv64; it says which targets it
skipped because their standard library isn't installed. CI runs the same checks, the sandbox
tests on x86_64 and natively on arm64 (both with a local registry), cans packed on Ubuntu and
run on Fedora and the reverse, and a macOS build. After pushing, check that CI is green.

**Documentation is part of the change.** A change to what users see (a command or option, a
manifest field, a permission, a security property, installation, packaging, distribution, an
integration, a message) isn't finished until the pages in `docs/` say so. `dev/docs.sh check`
builds the site strictly (a broken link or anchor fails), checks the marked manifest examples,
and regenerates the command-line reference from `cant --help`, so help text is written in the
code, not in a page. `dev/docs.sh tutorial` runs the getting-started tutorials' commands and
Cantainer's side of the comparison examples. A change that affects how Cantainer compares
with other tools (a shipped feature that was planned, a new limit) updates
`docs/comparisons/` and its fact sheet, `design/COMPARISONS.md`; claims about other projects
cite their own documentation (`docs/comparisons/methodology.md`).
`dev/docs.sh serve` previews the site.

## Rules of the road

- `#![forbid(unsafe_code)]` in every crate. If you need a syscall nobody wraps safely, propose a
  small, documented shim in an issue first.
- Verify crate names, versions and APIs on crates.io and docs.rs. Don't add dependencies from
  memory.
- New capabilities or relaxed checks need a test that shows the sandbox still denies what it
  should, and an entry in `design/ARCHITECTURE.md` explaining the decision and the alternatives.
- When a kernel or library limitation forces a design change, say so in the PR. Don't work around
  it quietly.
- Changes to the can format go into [spec/can-format.md](spec/can-format.md) first, which is
  versioned separately from the code.
- Error messages are part of the interface. Keep the voice: `cant: vim can't write ~/.ssh/config (…)`.
- Keep commits small and logical, with clear messages.
- Add a line to `CHANGELOG.md` under `## [Unreleased]` for anything users notice: features,
  fixes, behaviour changes, and anything security-relevant (under **Security**). Releases are
  described in [design/RELEASING.md](design/RELEASING.md).

## License

By contributing you agree that your contributions are licensed under both the MIT and Apache-2.0
licenses, as the rest of the project is.
