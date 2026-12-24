# Phase 18: the openSUSE Build Service (OBS) as a distribution channel

Status: plan approved by the maintainer 2026-12-23, with their decisions, then extended to Debian, Ubuntu and AlmaLinux 10 (16 builds) the same day. In progress: #172,
steps #168-#171. How a release goes there day to day: [RELEASING.md](RELEASING.md),
"openSUSE Build Service".

## Decisions (maintainer, 2026-12-23)

- A dedicated `obs-release` branch, kept by GitHub Actions. It holds only stable releases
  (their `packaging/obs/`, below) and is never synchronized with `main`.
- The built-in `GITHUB_TOKEN` with the least permission needed (`contents: write` on that one
  job), and the existing package-scoped `OBS_SERVICE_TOKEN`, a `release` environment secret.
- No bot account, no personal access token, no other permanent credential.
- The OBS job runs in the `release` environment.
- Publishing is serialized, retries are idempotent, builds are offline with vendored crates,
  and the sources are checked.

## Differs from the approved plan

- **The inputs come from the release workflow, not from OBS's `cargo_vendor`.** The plan had
  `obs_scm` + `tar` + `cargo_vendor` on OBS. While writing `_service` I found two problems
  with that:
  - `cargo_vendor` also runs a RustSec audit and fails on any advisory not waived with
    `i-accept-the-risk`;
  - it reads a directory, a tarball or a git URL, not `obs_scm`'s cpio, so it would have
    cloned the repository a second time.

  The maintainer's correction asks for exactly this anyway: "the release workflow must
  generate reproducible RPM packaging inputs from an immutable stable release commit".
  - `packaging/obs/sources.sh` makes the input from the tag's commit: at first two zst
    tarballs, source and vendored crates, then (with Debian, below) one `.tar.xz` holding
    both;
  - `publish` signs them in `SHA256SUMS` and attaches them to the release;
  - OBS's `download_files` fetches them by the spec's Source URLs;
  - `obs.yml` compares OBS's stored copies with them.

  `obs_scm` still takes the spec from `obs-release`, so OBS's `.obsinfo` names the commit.
- **`obs-release` holds packaging-only commits, not the release commits** (maintainer's
  choice, 2026-12-23). `GITHUB_TOKEN` can't move a branch from one release commit to the next:
  every release changes some `.github/workflows` file, and GitHub refuses such ref updates
  without the `workflows` permission, which `GITHUB_TOKEN` can't have. So each release adds one
  commit to `obs-release` whose tree is exactly the tag's `packaging/obs/` (the same git tree
  object), subject the version (`obs_scm`'s `versionformat` is `%s`), body the tag's commit.
  The sources stay pinned to the release commit: the tarball is made from it and signed, and
  the build descriptions are its own tree.
- **Fire and forget** (maintainer, 2026-12-23: "don't block or fail the main release
  channels"). Instead of an `obs` job with its own approval, the last steps of `publish`
  (already approved, holding `OBS_SERVICE_TOKEN`) run `obs.py fire`, continuing on error, with
  retries; the watch and the install tests are `obs-watch.yml`, a run of their own with no
  secret. `obs.yml` is the manual path. Details: RELEASING.md.
- **The package builds run only before a release** (maintainer, 2026-12-23: day-to-day CI
  stays as it was). `obs-spec.yml` is started by `dev/release.sh` for each stable release and
  must pass before the tag; it no longer runs on pushes, pull requests or weekly. `ci.yml`'s
  lint job keeps the seconds-long checks (the spec and `.dsc` versions, `obs.py --self-test`).
- **0.0.51 can't go to OBS.** Its tag has no spec, and the branch may only point at release
  commits. The first OBS release is 0.0.52.
- **Not checked.** The release tags aren't GPG-signed; the sources are trusted through the tag
  on `main`, the signed `SHA256SUMS` and the md5 check on OBS. That's recorded as a gap, not
  changed here.

## Found on OBS before starting (2026-12-23)

- The project has 5 repositories, 8 repository/arch pairs:
  - `openSUSE_Tumbleweed` (x86_64);
  - `openSUSE_Factory_ARM` (aarch64, Tumbleweed's arm64 path);
  - `16.0`, `Fedora_44` and `Fedora_45` (x86_64, aarch64).
- The package was empty ("no source uploaded").
- 12 phantom entries named after the repository's top-level directories ("unknown package",
  "excluded" everywhere): leftovers of a project-level scmsync, which build nothing.
- Rust on the targets (cantainer needs ≥ 1.88): Leap 16.0 and Tumbleweed rust1.99; Fedora 44
  1.100.1 (1.94.1 at release); Fedora 45 1.100.1.
- Only `ring` needs a C compiler.

## The plan as approved

(As first approved, for RPM only. The sections above and the extension at the end replace its
`_service` and its source and vendor tarballs.)

### Design

### Sources: the immutable release commit, vendored on OBS

- **`packaging/obs/cantainer.spec`**, a single spec for openSUSE and Fedora (`%if
  0%{?suse_version}` where they differ).
  - `Version` is the release's own. `dev/release.sh` bumps it with the crates, and a test in
    `ci.yml` checks that it equals the workspace version.
  - `Release: 0` (OBS counts its rebuilds itself).
  - `ExclusiveArch: x86_64 aarch64`.
  - `BuildRequires: cargo >= 1.88, rust >= 1.88, gcc, zstd`.
  - `%prep` unpacks `vendor.tar.zst` and writes `.cargo/config.toml` that replaces crates.io
    with `vendor/`.
  - `%build`: `cargo build --release --offline --frozen -p cantainer`, with line-table debug
    info so both distributions' debuginfo split works.
  - `%install`:
    - the same tree as `packages.sh`, using the `%{_bindir}`-style macros;
    - completions and man pages generated by the built `cant`;
    - `%dir` for the zsh and fish directories on openSUSE.
  - `%check`: build-environment tests only (below).
- **`packaging/obs/_service`**, the reference copy. You put it into the OBS package once. It
  runs:
  - `obs_scm`: git `https://github.com/cantainer/cantainer.git`, revision `obs-release`, the
    spec extracted, `versionformat` from the tag;
  - `tar` and `recompress` (zst), at build time;
  - `cargo_vendor`: `update = false`, so `Cargo.lock` stays exactly as released, compressed
    with zst.

  The build then runs fully offline: vendored crates, checked against `Cargo.lock`'s
  checksums.
- **`obs-release` points only at a release tag's commit.** The workflow:
  - refuses a version that isn't `X.Y.Z`;
  - refuses a tag that isn't on `main`;
  - refuses to move the branch backwards, unless a manual run passes `older: true` to
    republish an older release;
  - never touches `main`.

  `GITHUB_TOKEN` pushes start no workflows, so the branch triggers nothing on GitHub.

### `.github/workflows/obs.yml`, reusable and manual

Triggered by `workflow_call` from `release.yml` (stable releases only: no `-` in the version),
or `workflow_dispatch` with a `version` (and `older`) to publish or rebuild an existing
release. `concurrency: obs`, never cancelled, so runs are serialized.

**Job `publish`** (environment `release`, which holds `OBS_SERVICE_TOKEN`; `contents: write`
only, for the branch push):
1. Resolve `vX.Y.Z` to its commit. Check:
   - the tag is on `main`;
   - the spec at that commit says `Version: X.Y.Z`.
2. `git push origin <commit>:refs/heads/obs-release`. It's a no-op when the branch is already
   there, which makes a re-run safe.
3. `POST https://api.opensuse.org/trigger/runservice?project=…&package=cantainer` with
   `Authorization: Token $OBS_SERVICE_TOKEN`. The header is passed to curl through a config
   file on stdin, so the token is never in an argument, a log or the repository. GitHub masks
   it as well.
4. **Verify what OBS fetched.** Poll the public `cantainer.obsinfo` until its `commit` is the
   tag's commit and its version is `X.Y.Z`. Anything else fails the job: a wrong commit, or a
   token that doesn't reach this package.
5. **Watch the build.** Poll the public `_result?package=cantainer` until all 8 pairs are
   final.
   - `succeeded` everywhere and published: pass.
   - `failed`, `unresolvable` or `broken` on any pair: the job fails and prints that pair's
     log tail (public `_log`).
   - A pair still building after 4 hours fails as "timed out", naming it.

   The summary is a table of the 8 pairs.

**Job `install`** (after `publish`), a matrix of containers:
- `opensuse/tumbleweed`, `opensuse/leap:16.0`, `fedora:44` and `fedora:45`;
- on `ubuntu-24.04` (x86_64) and `ubuntu-24.04-arm` (aarch64).

Each one:
- adds the OBS repository the way the docs say, importing its signing key;
- installs `cantainer` and checks `cant --version` = X.Y.Z;
- checks that `canx`, a man page and the completions are in place, and runs `cant check`
  (printed; a container's kernel isn't the target);
- removes the package and checks it's gone.

Mirrors lag behind OBS publishing, so it retries for up to an hour.

**The logic lives in `packaging/obs.py`**, standard library only, with `--self-test` on saved
fixture XML: results, obsinfo, the failure states, timeouts. That follows the style of the
other `packaging/` and `ci/` scripts.

**`release.yml`:** a job `obs` after `publish`, calling `obs.yml`, `if:` not a pre-release.
- It uses the `release` environment, so it asks for its own approval after `publish`'s.
- A failure is its own red job, re-runnable on its own, and it blocks no other channel.

**Atomic and idempotent:** the branch moves in one push, to the tag's commit, and only after
every check has passed. Re-running a step that already happened finds the branch in place
and the same sources on OBS, so OBS doesn't rebuild.

**`channels.yml`** stays as it is; republishing to OBS is `obs.yml` by hand.

### Tests: build environment versus kernel isolation

- `%check` runs what needs no kernel isolation:
  - `cargo test --offline --frozen --workspace --lib --bins`, with the sandbox tests left to
    CI;
  - `cant --version`;
  - `cant check` (printed, never gating: OBS build VMs aren't the target kernel).

  Any unit test that needs Landlock or namespaces and fails in an OBS VM gets the same skip
  the sandbox tests have. No security check is weakened to make a build pass.
- **`.github/workflows/obs-spec.yml`** runs on PRs touching `packaging/obs/**`, on
  `Cargo.lock`, and weekly. `packaging/obs/local.sh` makes the same sources the services make
  (a `git archive` tarball and `cargo vendor`), then runs `rpmbuild -ba` in `fedora:44`,
  `opensuse/tumbleweed` and `opensuse/leap:16.0` (x86_64). It also runs `rpmlint` and prints
  its findings. A spec mistake is caught before a release.
- The full sandbox and isolation tests stay in `ci.yml` as they are.

### Security and compatibility

- The same code, built dynamically against glibc instead of static musl. Landlock, seccomp
  (including the x32 guard) and the protected paths are syscalls, unaffected.
- Nothing in the spec turns a feature off. `cant check` reports the kernel at runtime as it
  does now.
- **AppArmor:** the profile ships as a file, as in the current RPM, with no scriptlet. Leap 16
  and Tumbleweed default to SELinux, and `cant setup apparmor` remains for AppArmor systems.
- **Integrity:**
  - sources are a tag commit, checked after every service run;
  - crates are checked against `Cargo.lock`;
  - OBS signs the repositories with the project's key, which `zypper` and `dnf` import from
    the `.repo` file.

  The release tags aren't GPG-signed. I'll record that as a gap, not change it here.
- **Coexisting with `cantainer/packages`.** Both provide `cantainer`. The docs say to use one
  repository. OBS's release numbers (`0.0.52-1.1`) sort after ours (`-1`), so an upgrade path
  from ours to OBS works and the reverse doesn't. Except on Leap 16.0 (found by the first full
  install run, 2026-12-24): OBS's release there is `lp160.N.M`, which sorts below `1`, so
  switching needs `zypper install --oldpackage` (the install page says so).
- **riscv64** builds in CI but isn't among the OBS targets. That's noted, not added.

### Docs and metadata

- `docs/getting-started/install.md`: an "openSUSE and Fedora (Open Build Service)" section:
  - `zypper addrepo` for Tumbleweed x86_64 (`openSUSE_Tumbleweed`), Tumbleweed aarch64
    (`openSUSE_Factory_ARM`, a different path) and Leap 16.0;
  - `dnf config-manager addrepo --from-repofile=…` for Fedora 44 and 45;
  - the links to the OBS package and to software.opensuse.org;
  - how it differs from the existing RPM repository.
- Also updated:
  - the README's install section;
  - `design/RELEASING.md` ("OBS": the flow, one-time setup, how to republish or rebuild);
  - the update/uninstall page;
  - the CHANGELOG (0.0.52);
  - the CLAUDE.md status line.
- The spec's metadata: `Summary`, a `%description` of what it does, `License: MIT OR
  Apache-2.0`, `URL`. OBS's package description and keywords already exist, and I won't
  change OBS settings.
- **Build-status badges** (OBS's `badge.svg`) in the README and on the install page, added
  after the first green build.

### Board

- A new **Phase 18** issue in `cantainer/cantainer`, plus a Phase field option "18", with
  sub-issues:
  - 18.1 the spec and its local build check;
  - 18.2 `obs.yml` and the release integration;
  - 18.3 the first OBS release and the install checks;
  - 18.4 docs and badges.
- Design notes in `design/OBS.md`; this plan, and the decisions as made.


## Extension (maintainer, 2026-12-23): DEB and AlmaLinux 10, 16 builds

The repositories are configured; I don't recreate them.
- **RPM:** `openSUSE_Tumbleweed` (x86_64), `openSUSE_Factory_ARM` (aarch64), and these on
  x86_64 and aarch64: `16.0`, `Fedora_44`, `Fedora_45`, `AlmaLinux_10`.
- **DEB:** `Debian_13`, `xUbuntu_24.04`, `xUbuntu_26.04`, each on amd64 and arm64.

**One shared input for both formats:** `cantainer-X.Y.Z.tar.xz`, the tag's source with
`vendor/` (`cargo vendor --locked`) inside, made by `sources.sh` and signed in `SHA256SUMS`.
OBS's `debtransform` takes exactly one upstream tarball (read in obs-build's source), so
there's no separate vendor tarball. I use xz, which `debtransform` and `dpkg-source` 3.0
handle; zst isn't certain for Debian sources.

**How OBS picks the build description:** it builds a repository by its type, the `.spec` for
RPM repositories and the `.dsc` for Debian ones. One package therefore holds both:
- `cantainer.spec`;
- `cantainer.dsc`, a template: `Format: 3.0 (quilt)`, `DEBTRANSFORM-TAR:
  cantainer-X.Y.Z.tar.xz`;
- `debian.control`, `debian.rules`, `debian.changelog`, `debian.copyright`, `debian.postinst`
  and `debian.postrm`. `debtransform` turns these into `debian/`.

`obs_scm` extracts all of them from `obs-release`, and `download_files` fetches the spec's
Source0 for both formats. `dev/release.sh` sets the versions in the spec and the `.dsc`.

**Rust per target** (checked in OBS's own copies of each distribution):

| Target | Toolchain |
|---|---|
| Debian 13 | `rustc` is 1.85, too old; uses `rustc-web`/`cargo-web` (1.96, trixie main) |
| Ubuntu 26.04 | `cargo-1.92`/`rustc-1.92` |
| Ubuntu 24.04 | OBS's `Ubuntu:24.04/universe` has only 1.74; `rustc-1.97` is in `Ubuntu:24.04/universe-update`, which `xUbuntu_24.04` doesn't use (fix below) |
| AlmaLinux 10 | `rust` 1.97 in appstream |

`Build-Depends: cargo-web | cargo-1.97 | cargo-1.92` (OBS takes the first a repository has).
`debian/rules` uses the matching `rustc` and refuses anything below 1.88, never a
silently older one.

**Debian package contents:** the same as the RPM's. The postinst and postrm are the current
`.deb`'s (load the AppArmor profile on AppArmor 4 systems, where Ubuntu restricts user
namespaces). They move to `packaging/obs/debian.postinst`/`.postrm`, and `packages.sh` reads
them from there, so both `.deb`s behave the same.

**Tests:**
- `obs-spec.yml` adds `debian:13` and `ubuntu:26.04` builds. They follow OBS's own steps:
  obs-build's `debtransform`, then `dpkg-source -x`, then `dpkg-buildpackage`, offline.
- The install matrix covers all 9 distributions × 2 architectures:
  - install, check the files and `cant --version`, a real `cant run`, and removal;
  - an upgrade from the release's own channel package (our APT/RPM repositories) to the OBS
    build, as an existing user would make it.
- **EL10:** a job boots an AlmaLinux 10 cloud image under KVM on the runner, so with its own
  kernel and SELinux enforcing. It installs from OBS and checks:
  - `cant check`: Landlock ABI and seccomp;
  - a cant that reads only what it's granted;
  - that a denied read is denied;
  - `getenforce`, and no SELinux AVC denials for `cant` (`ausearch`).

**`obs.py watch`** already reads every repository and arch from the project meta, which now
gives 16.

**Your one-time steps, added:**
- the extended `_service` (below);
- **`xUbuntu_24.04` needs the path `Ubuntu:24.04/universe-update` added** (in addition to
  `universe`). It's an OBS repository setting, so it's yours to change. Until then that
  target is unresolvable, and is reported as the documented blocker.

**Done by the maintainer, 2026-12-23:** `xUbuntu_24.04` builds against
`Ubuntu:24.04/universe-update` first, then `universe`.

## Tests by environment

| What | Where | Kernel |
|---|---|---|
| Unit tests (`%check`, `dh_auto_test`) | OBS's build VM, and `obs-spec.yml`'s containers | the builder's: no sandbox tests |
| The sandbox: Landlock, seccomp, namespaces | `ci.yml` (unchanged) | GitHub's Ubuntu, and the VM |
| Install, upgrade from the channel, a cant, removal | `obs-watch.yml` install: 8 distributions × 2 architectures, in containers | the runner's Ubuntu kernel |
| Landlock and seccomp on EL10's own kernel, under SELinux enforcing | `obs-watch.yml` el10: AlmaLinux 10 in KVM | AlmaLinux 10's (x86-64; the arm64 runners have no KVM) |
