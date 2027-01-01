# Phase 22: Cantainer through Nix

Status: 22.1 and 22.3 done 2026-12-30; 22.4 approved and started the same day. One decision is open. Issue
[#199](https://github.com/cantainer/cantainer/issues/199), steps #200-#206 (their checklists hold
the details and the status).

## Goal

Install Cantainer with Nix, built from source, on Linux x86_64, Linux arm64 and Apple silicon
Macs: from a flake in this repository, from the Nix User Repository (NUR) and from official
Nixpkgs. Releases update it automatically. Nothing costs anything to host.

## Steps

| Step | Issue | What | Needs |
|---|---|---|---|
| 22.1 | #200 | `flake.nix`, `flake.lock`, one package expression | |
| 22.2 | #201 | CI on the three platforms, reproducibility | 22.1 |
| 22.3 | #202 | NixOS: enforcement tested in a VM, `/nix/store` programs | 22.1 |
| 22.4 | #203 | NUR: the repository and the registration | 22.1, 22.3 |
| 22.5 | #204 | Nixpkgs: the package, `arieradle` as maintainer | 22.1, 22.3; submitted once it has users |
| 22.6 | #205 | Releases update and check all of it | 22.2, 22.4 (22.5 for its part) |
| 22.7 | #206 | Documentation, alongside each channel as it goes live | |

## Design

- **One recipe.** A single `rustPlatform.buildRustPackage` expression. The flake builds it from
  the checkout with the committed `Cargo.lock` (every crate is from crates.io, so no extra
  hash); NUR builds the release's source tarball, crates included; Nixpkgs will build the
  release tag with fixed hashes. It installs what
  `packaging/obs/cantainer.spec` installs: `cant`, `canx`, completions, man pages, licenses,
  `cant-seccomp.json`.
- **Source builds only.** No prebuilt binary, no binary cache of ours. Until Nixpkgs has the
  package, its users compile it; then cache.nixos.org serves it.
- **Never in another channel's way.** The build must pass before a tag, as OBS's does. After
  `publish`, the NUR push is fire and forget and a separate run without secrets watches it.
- **Nixpkgs updates come from its own bot** (r-ryantm, through `passthru.updateScript`), which its
  policy exempts. Nothing of ours writes to Nixpkgs.
- **No wider rights for NixOS.** A cant gets its own libraries from `/nix/store`, never the whole
  store: it's readable by every user and may hold configuration.

## What was checked (2026-12-30)

- Nixpkgs has no `cantainer`. Its Rust is 1.100.1 on `master`, and 26.05 and 26.11 both carry it;
  we need 1.88.
- From the code, not tried on NixOS yet:
  - `RUNTIME_READ` (cant-launch) lists the time zone, locale and terminfo directories of other
    distributions. NixOS has `/etc/zoneinfo`, and the certificates in `/etc/ssl/certs` are links
    that end in the store.
  - A dynamic can's loader is bound over the program's interpreter path. NixOS puts a stub at
    `/lib64/ld-linux-x86-64.so.2` by default (`environment.stub-ld`); without it the loader
    launch is the fallback.
  - The AppArmor profile names `/usr/bin/cant`.
- A Nix-built `hello` already ran as a cant (docs/comparisons/nix-guix.md).
- NUR wants small repositories with a top-level `default.nix`, checks for updates once a day and
  has a public address that asks for a refresh.

## Found building it (22.1, 2026-12-30)

- **`cant` won't find programs by name on NixOS.** It looks for a bare name (`cat`, `git`) only in
  `SYSTEM_BIN_DIRS` (cant-policy), never on PATH, on purpose. NixOS has its programs in
  `/run/current-system/sw/bin` and per-user profiles, so the built-in cants don't start there; an
  absolute path does work. Which directories to add is a security decision (who can write them),
  for 22.3's plan.
- `cant setup apparmor` refuses a `cant` in `/nix/store`: the store is writable by Nix's build
  users' group. It matters for host allow lists on Ubuntu with Nix (22.3).
- 44 unit tests assumed `/usr/bin` and `/bin`, or directories owned by root. They now also run in
  Nix's build sandbox on Linux, none skipped.
- Ten unit tests are skipped by name in the macOS build (packaging/nix/package.nix): Nix builds
  inside a macOS sandbox, which allows no second one and starts no setuid program (`/bin/ps`).
  macos.yml runs them.
- On x86_64, glibc's `libc.so.6` needs the loader by name, and the library search (cant-launch
  `elf.rs`) called it missing: in `/nix/store` it's in no searched directory. Fixed: the
  program's own loader answers for its name. arm64's glibc doesn't have this.
- `cant install` refuses to copy a `cant` out of `/nix/store` (the copy would lose its libraries).

## NixOS (22.3, 2026-12-30)

`packaging/nix/nixos-checks.sh` is what must work and what must stay refused. `nixos-test.nix`
runs it on two virtual machines: a plain NixOS, and one with AppArmor on and the stub loader off.
x86_64 only, since GitHub's arm64 runners have no KVM; arm64 was checked by hand on an OrbStack
machine, with a signed can from GHCR too. The design is in ARCHITECTURE.md ("Bare program names",
"A Nix program's own package").

- Works: the built-in labels but `cargo`, cans (started by themselves with the stub loader,
  through their own loader without it), host allow lists with AppArmor on and off.
- Doesn't: the `cargo` labels (they expect rustup and `/usr`'s compilers), and programs behind
  Nix's wrapper scripts (the message says to name the program the script starts).
- `cant setup apparmor` still refuses a `cant` in `/nix/store`, and the message says why. On
  Ubuntu with Nix, host allow lists need the `.deb`.
- A cant that passes `TZ` needs `TZDIR` too.

## NUR (22.4)

NUR is a list of repositories (`repos.json`); each keeps its own packages and NUR hosts nothing.
Ours is `cantainer/nur-packages` (maintainer, 2026-12-30), and `packaging/nix/nur.sh` writes every
file in it for a release: nothing there is edited by hand.

- **The source is `cantainer-VERSION.tar.xz`**, the release file made for OBS. It holds every crate
  (`vendor/`), and its hash is in the signed `SHA256SUMS`. So there is one download and one hash,
  and none that needs Nix to compute. Rejected: the tag's archive with a copy of `Cargo.lock`,
  which adds a hash of Nix's own kind and hundreds of downloads.
- `package.nix` is a copy of the flake's. It takes the crates as `cargoDeps` (flake) or as
  `cargoVendorDir` (NUR).
- `check.sh` there runs NUR's evaluation (no network, no other files), the build and a cant.
  `nix.yml` here runs the same script on what the next release would write, so a broken package
  shows before the tag.
- 0.0.66 is the first version for it: 0.0.64 has none of the Nix fixes, and a unit test of 0.0.65
  fails at random (about 1 build in 150), which would fail a user's install.
- The repository's files are MIT, which NUR's form asks contributors to confirm.
- 0.0.66 to 0.0.68 were brought there by hand; since 22.6 a release does it.

## Releases (22.6, approved 2026-12-31)

How it runs and its setup are in RELEASING.md ("Nix User Repository"). The decisions:

- **Built before the tag, not in `publish`.** That job holds the signing key, so it gets no Nix and
  no build; it only commits text to `nur-packages`. Rejected: building there first, as #205 said.
- **Linux decides before a tag; macOS is only reported.** Its runners are missing too often.
- **`nur.yml` publishes a release again, not `channels.yml`**, which goes through npm first.
- **The watch has no secrets** and installs what users install. One Linux job waits for NUR, so no
  macOS runner is held meanwhile. While NUR doesn't list Cantainer, that part is skipped.
- **`flake.lock` moves monthly**, by a pull request from `cantainer-bot` (maintainer, 2026-12-31).
  Rejected: GitHub's own token, which may not open pull requests here and whose pull requests start
  no CI. The job that runs Nix never holds the App's key.
- Watching and updating Nixpkgs moved to 22.5: there is no package there yet.

## CI (22.2, approved 2026-12-31)

- **The sandbox tests run against the installed Nix build** in `nix.yml`'s `build` jobs (82 on
  Linux, with host allow lists enforced; 37 on macOS). `cant check` must pass first: the tests skip
  where cants can't run. One needs `cosign` and skips here, as in `ci.yml`'s sandbox job.
- **Reproducible.** The `rebuild` job builds the package twice on one machine and compares bit by
  bit (`packaging/nix/rebuild.sh`; `diffoscope` says what differs). It doesn't show differences
  between machines. It runs weekly, by hand and when a release asks, not on pull requests; a
  difference doesn't stop a release, because the package still works.
- **macOS builds in a directory with a new name each time**, so no two builds were the same.
  `package.nix` maps it to `/build`, its name on Linux, for the paths in panic messages, and has the
  linker leave out its debug entries (`-S`; Nix strips them later anyway): `LC_UUID` is a hash
  over them, and the ad hoc signature covers it. Rejected: `-no_uuid`, since macOS expects one.
- **Found:** on macOS a cant that runs other cants didn't find a `cant` installed through symlinks
  (Homebrew's too). Fixed; ARCHITECTURE.md, the macOS backend.
- **When:** also on changes to `cant-launch`, `cant-policy` and the sandbox tests, and weekly. Runs on
  `main` don't cancel each other: `dev/release.sh` may be waiting for one.
- **Cost** (2026-12-31): the sandbox tests add about 2 minutes to a `build` job. A pull request that
  starts `nix.yml` waits 10 to 16 minutes, against `ci.yml`'s 6; others pay nothing. In the week
  before, 10 of 171 commits touched `cant-launch` or `cant-policy`. `rebuild` takes 14 to 25.

## Nixpkgs: prepared, not submitted (22.5, approved 2027-01-01)

Everything technical is done and kept working here; submitting waits until Cantainer has users.

- **Why wait.** `pkgs/README.md` asks for a package ready for general use with a user base, and tells
  authors: "Consider waiting for another user of your project to submit it instead." Cantainer is
  two months old, experimental and unaudited. A refusal now would be on record at the next try.
- **Submit when** someone else asks for it there or offers to submit it; or people we don't know use
  it (issues, pull requests, packages by others); or 0.1.0 is out and the maintainer considers it
  ready for general use. Each submission needs the maintainer's yes.
- **`packaging/nix/nixpkgs/`** holds the package and its NixOS test as they'd be in Nixpkgs, and
  `packaging/nix/nixpkgs.sh CHECKOUT` puts them there with the maintainer entry (no email). It's a
  second recipe beside `package.nix`: Nixpkgs wants one that names its own source, hashes and
  maintainer. A change to how `cant` is built goes into both.
- **The `nixpkgs` job in `nix.yml`** tries it in that day's Nixpkgs, weekly and by hand, with their
  formatter and maintainer check, and runs the NixOS test on x86_64. It stops no release. It builds
  the version the file names, which releases don't change: `nix-update` moves it before submitting.
- **Submitting:** update the version and hashes, run `nixpkgs-review`, then two commits
  (`maintainers: add arieradle`, `cantainer: init at X.Y.Z`), each with an `Assisted-by:` trailer.
  The maintainer reads the package and writes the PR's text and every reply.
- **After a merge,** `nix-watch.yml` gets a check that Nixpkgs isn't behind; its bot does the updates.

## Nixpkgs' rules (read 2026-12-30, again 2027-01-01)

From its [Automation/AI policy](https://github.com/NixOS/nixpkgs/blob/master/CONTRIBUTING.md#automationai-policy)
and `pkgs/README.md`:

- A person reviews and answers for each contribution. An AI agent can't be a maintainer.
- PR descriptions, comments and commit message bodies must not be AI-written. **The maintainer
  writes them.**
- AI-assisted commits carry an `Assisted-by:` trailer with the tool and model
  (`Co-authored-by:` doesn't count), and the PR discloses it separately.
- A new package should be ready for general use and have users beyond a small niche; authors
  submitting their own project is named as a frequent sign that it's too early. Cantainer is
  0.0.x, experimental and unaudited: a refusal is possible, and nothing else depends on it.

## Open decision (maintainer)

1. **When to submit to Nixpkgs.** Recommended: when it has users, by the signs in "Nixpkgs:
   prepared, not submitted".

External PRs (NUR, Nixpkgs) each need the maintainer's OK before they're sent.

## Out of scope

A NixOS module, Intel Macs, riscv64, a hosted binary cache, building cans with Nix.
