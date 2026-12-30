# Phase 22: Cantainer through Nix

Status: **proposed 2026-12-30**, at the maintainer's request; decisions below are open. Issue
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
| 22.5 | #204 | Nixpkgs: the package, `arieradle` as maintainer | 22.1, 22.3; better after 22.4 |
| 22.6 | #205 | Releases update and check all of it | 22.2, 22.4 (22.5 for its part) |
| 22.7 | #206 | Documentation, alongside each channel as it goes live | |

## Design

- **One recipe.** A single `rustPlatform.buildRustPackage` expression. The flake builds it from
  the checkout with the committed `Cargo.lock` (every crate is from crates.io, so no extra
  hash); NUR and Nixpkgs build the release tag with fixed hashes. It installs what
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
  - Some unit tests expect `/bin/cat` or `/usr/bin/coreutils`, which a Nix build doesn't have.
  - The AppArmor profile names `/usr/bin/cant`.
- A Nix-built `hello` already ran as a cant (docs/comparisons/nix-guix.md).
- NUR wants small repositories with a top-level `default.nix`, checks for updates once a day and
  has a public address that asks for a refresh.

## Nixpkgs' rules (read 2026-12-30)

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

## Open decisions (maintainer)

1. **NUR's home.** Recommended: a new `cantainer/nur-packages`, written by the release with a
   deploy key of its own (`NUR_DEPLOY_KEY`, `release` environment), like the Homebrew tap.
   Registering this repository instead needs no key, but it isn't small.
2. **When to submit to Nixpkgs.** Recommended: once 22.3 passes and NUR is live.

External PRs (NUR, Nixpkgs) each need the maintainer's OK before they're sent.

## Out of scope

A NixOS module, Intel Macs, riscv64, a hosted binary cache, building cans with Nix.
