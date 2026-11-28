# Plan: MCP servers as cans

The execution plan for getting MCP servers (Node, Python, Go) into cans and building a community
around contributed cans. Background, survey and measurements: [MCP-RUNTIMES.md](MCP-RUNTIMES.md).
Format design: [CANS.md](CANS.md), [spec/can-format.md](../spec/can-format.md).

**How to use this file:** it is the single source of truth for this work. Before starting any
step, read its entry, propose the step's plan to the maintainer and wait for an OK (CLAUDE.md).
When a step is done, tick it here in the same commit series, with the commit hashes. If reality
forces a change, change this file first and say so; don't drift from it silently.

Status as of 2026-11-29: **Phase 3: 3a-3f done and pushed (last: 6789023). 3g half done,
uncommitted. Paused for usage limits; see "Resume here".**

## Resume here (2026-11-29)

Work in progress, **not committed**, in `cantainer` (working tree):

- 3g, SBOM: `cant-pack/src/sbom.rs` has `SourcePackage` and `build_with` (known packages with
  purl and license, longest prefix wins; `pedigree` ancestors for stripped files) and a test;
  `pack.rs` `PackOptions` has `packages` and `pedigree`; `build/make.rs` `strip()` returns the
  upstream digest per can path and `build()` passes packages and pedigree; `build/node.rs` has
  `sbom_packages` and a test; `canfile.rs` has `preset_additions` and a test.
- **Known compile error to fix first:** `crates/cant-pack/src/lib.rs` line 17 says `mod sbom;`;
  it must be `pub mod sbom;` (make.rs uses `cant_pack::sbom::SourcePackage`). Then
  `cargo fmt --all`, clippy and tests in `cant-ubuntu`.
- 3g, still to write: `cant inspect` on a can reads `org.cantainer.can.preset` from the
  installed `manifest.json` (`<data>/cans/<hex>/`) and lists `canfile::preset_additions` with
  the reasons, as `--explain` does. Add a test in `tests/build.rs`
  (`a_binary_can_is_locked_built_stripped_and_runs` already runs `inspect`).
- Then tick 3g here, CHANGELOG (SBOM packages and pedigree; inspect shows preset additions),
  `dev/check.sh`, commit, push, check CI.

`cantainer/cans` (`../cans`): commit 8a0455d (`.gitattributes`, `recipes/server-memory/Canfile`,
locked) is **local, not pushed**.

Remaining, in order:

1. Finish 3g (above).
2. 3h: push `../cans`; add a README section there (what a recipe is, `cant build --lock`,
   `cant build`, "add a can" in short).
3. Documentation at the end of the phase (maintainer's request): README (cant build, Canfile,
   Node cans, the cans repo), docs/USING-CANS.md (building from a Canfile), docs/AGENTS.md (MCP
   servers as cans: what works now), MCP-RUNTIMES.md (Phase 3 results), this file.
4. Release 0.0.7 (`dev/release.sh` in `cant-ubuntu`, maintainer approves the gate).
5. Phase 4 (CI in `cans`).

Facts found in Phase 3 to keep: `npm ci` needs dependency edges in a rebuilt lock; npm reads a
`file:` path without `.tgz` as a directory; npm needs `chmod_by_path`; GNU tar under Rosetta
can't extract, and x86_64 programs there have no Landlock; `Path::components` drops a middle `.`;
`server-memory` builds reproducibly (same digest twice, and from an empty cache), 727 files,
115 MB; network cans need the resolver files (decision before `github-mcp-server`, Phase 5).


## Goal

A contributor adds an MCP server by sending one small PR to `cantainer/cans`: one `Canfile`
(TOML, no extension) whose generated lock section sits at its end. CI builds the can for amd64 and arm64, merges them into one
multi-platform can, pushes it, pulls it back into an empty store and runs an MCP smoke test.
Users run it with `cant run ghcr.io/cantainer/<name>:<version>` and see a label they can trust:
"can't read `~/.ssh`, can't touch your files, its network access is on the label".

## Decisions made

| Date | Decision | Where recorded |
|---|---|---|
| 2026-11-16 | Go servers first, then Node, then Python; per-package bundles; base cans backlogged | CANS.md Decision B |
| 2026-11-22 | Lead adoption with MCP servers as cans; community through contributed recipes | MCP-RUNTIMES.md §1 |
| 2026-11-22 | Runtime is one more per-package bundle, not a base can (`FROM node`) | MCP-RUNTIMES.md §5 |
| 2026-11-28 | `$CAN` expands in `entrypoint.args` (6c5f64f) | MANIFEST.md, spec §3 |
| 2026-11-28 | Re-hash an installed file only when its stat stamp changes (9502f86) | ARCHITECTURE.md "Installed cans" |
| 2026-11-28 | Cans ship stripped: no debug info, no symbol tables ("bare bones") | this file, Phase 3 |
| 2026-11-29 | Multi-arch through a local `cant merge`, not tags per architecture or registry append | this file, Phase 1 |
| 2026-11-29 | A declarative Can file: no `RUN` steps, no patches, runtime presets, `[test]` smoke test | this file, Phase 2 |
| 2026-11-29 | One file named `Canfile` (TOML, no extension); the lock is embedded as a generated section after a marker line, not a separate `Canfile.lock` (maintainer's choice) | this file, Phase 2 |
| 2026-11-29 | Stripping happens in `cant build`, not `cant pack`: pack stays byte-faithful; the SBOM records each stripped file's upstream digest (CycloneDX `pedigree`) | this file, Phase 3 |
| 2026-11-29 | The builder is Rust from the start (`cant build`), not a script in `cans` that would be thrown away; npm/pip stay external tools run inside a cant | this file, Phase 3 |
| 2026-11-29 | Recipes live at `recipes/<name>/Canfile` in `cantainer/cans`; the manifest is no longer called "Cantfile" anywhere | this file |
| 2026-11-29 | The org-owner bypass on the `main` ruleset stays (maintainer's choice) | working notes |
| 2026-11-29 | Canfile spec approved; CA trust store in the runtime base; Docker tag conventions; preset additions shown | CANFILE.md §3.5, §8 |

## Open decisions (ask the maintainer; don't assume)

None as of 2026-11-29. Add new ones here as they come up.

## Better than Docker: the bar for `Canfile` + `cant build`

Docker's strength is one tool that builds and runs. Ours has to match that and beat it where a
Dockerfile is weak. Each line is a goal with a check, not a claim until the check passes:

| Dockerfile | Canfile + `cant build` | Check |
|---|---|---|
| No lock; `FROM node:24` and `npm install` float | Every input pinned by hash in the file's lock section | build refuses an unpinned input |
| `RUN` has the network and the whole build context | Build steps are fixed by the preset; `cant build` downloads and hash-checks every input, then npm/pip run inside a cant with no network | a probe in a test recipe can't reach the network or `~` |
| Image digest changes on every build | Reproducible: same Canfile, same can digest | build twice on two machines, compare digests (`SOURCE_DATE_EPOCH` exists; Phase 3 checks the rest) |
| An image has no permission label | The label is the policy the kernel enforces, at the top of the file | already true (`cant run`) |
| Layers dedupe only when identical | Per-file dedupe across all cans | already true (store, registry) |
| SBOM and signature are add-ons | SBOM always; signature from the `cans` workflow identity | SBOM now; signing in Phase 7 |
| Debug info and dev files ship by default | Stripped, maps and TypeScript excluded by the preset | size per can in the CI log |

Where Docker stays better, and we don't compete: arbitrary build steps, non-Linux-native
programs, long-running services with their own network. Cans are for one tool with a label.

## Phase 0: proof (done)

- [x] Survey of MCP server packaging: 90% of registry entries remote-only; npm ~76% pure JS;
      every Python server needs native wheels (MCP-RUNTIMES.md §2). 2026-11-22.
- [x] Node server packed by hand and run as a can on Ubuntu 26.04 and Fedora 42
      (`server-memory` 2.2.1 on Node 24.22.3, arm64). 6dc263b. 2026-11-28.
- [x] `$CAN` in `entrypoint.args`. 6c5f64f, spec 4aaac2d.
- [x] Stripped and slimmed: 1,627 files / 146 MB to 729 files / 115 MB. 7bf3f11.
- [x] Stamp-based verification: startup overhead ~50 ms to ~3-5 ms. 9502f86.
- [x] **0.0.5 released** 2026-11-28 on every channel (48d1912, tag v0.0.5).

## Phase 1: `cant merge` (multi-platform cans) → release 0.0.6 (done)

**What:** `cant merge a.can b.can … -o out.can` combines single-platform layouts into one layout
whose index lists every platform. `cant push` then pushes it once; `pull`/`run` already pick this
machine's platform.

**Rules:** every input has the same name and version and a **byte-identical manifest**
(`config.toml`), so the label can't differ by architecture; platforms are distinct; blobs are
copied once (shared files dedupe); the output index is deterministic (platforms sorted).

**Where:** `crates/cant-pack` (layout read/write, merge), `crates/cantainer` (CLI command, man
page, completions), `spec/can-format.md` (an index MAY list several platforms; their configs
MUST be identical), `docs/USING-CANS.md`, CHANGELOG.

**Done when:** unit tests (merge two layouts; refuse differing manifests, names, versions,
duplicate platforms); a can merged from an amd64 and an arm64 pack pushes to GHCR (private),
and pulls and runs on both architectures; `dev/check.sh` and CI green; 0.0.6 released through
`dev/release.sh` with the maintainer's approval at the `release` gate.

Progress:

- [x] `cant merge`, the same-manifest rule in the spec (§2.1) and in readers (`Reader::can`,
      `cant pull`), unit tests (3 new, 137 total), docs, CHANGELOG. 50d1933.
- [x] By hand: `grep` and `server-memory` packed on amd64 and arm64, merged, run on arm64; a
      build with `network = true` refused. The amd64 VM (Rosetta) can pack but not run cans:
      Landlock syscalls are unavailable to x86_64 programs there (see working notes).
- [x] CI jobs `cans-cant-arm64`, `cans-pack-arm64`, `cans-merge`, `cans-run-merged` (x86_64
      and arm64 runners). 50d1933.
- [x] CI green (19 jobs, including the merged cans run on x86_64 and arm64 runners). b55e33c.
- [x] **0.0.6 released** 2026-11-29 on every channel (2f988f3, tag v0.0.6). The published
      binary merges the Node cans to the same index digest as a local build.
- Moved to Phase 4: pushing a merged can to GHCR and pulling it on both architectures. A push
  from here would create a new `ghcr.io/cantainer` package whose visibility can't be checked
  first; the `cans` workflow pushes into packages that are private and linked to the repo.

## Phase 2: the Can file format (spec only) (done)

**What:** `docs/CANFILE.md` defines one file, `Canfile` (TOML; `.gitattributes`
`Canfile linguist-language=TOML` for highlighting), in two parts:

- The part above the marker, written by a person: `name`, `version`, `description`; `[build]` with
  `runtime` (a preset: `node@<ver>`, later `python@<ver>`, `binary`), the package (`npm = …` /
  `pypi = …` / `url = …` for a release binary), `run` (script inside the package), `license`
  (source URL when the package lacks one); the label as in a manifest (`[capabilities]`, `[args]`,
  `[env]`); `[test]` (`mcp = true`: `initialize` + `tools/list` from an empty store).
- The generated part, after the line
  `# --- generated by \`cant build --lock\`; do not edit below this line ---`: `[lock.runtime]`
  (tarball URL + SHA-256 per architecture), `[lock.license]` (SHA-256), `[lock.npm]` (one line per
  package: path, version, integrity) or the Python hashes. The generator rewrites only what is
  below the marker, so it needs no format-preserving TOML editor. **Risk to check first in
  Phase 3:** `npm ci` needs a real `package-lock.json`, rebuilt from those lines; if npm refuses
  a rebuilt lock, embed npm's lock verbatim as a string instead.
- **Presets** carry what every can of that runtime needs. `node`: verified official tarball,
  strip `node`, `OPENSSL_CONF=/dev/null`, pass `HOME`, exclude `**/*.map`, `**/*.ts`,
  `**/*.mts`, `**/*.cts`, `**/*.md`, `npm ci --ignore-scripts`, stage under `/opt/can/<name>`.
- **Not in the format:** build steps (`RUN`), patches to upstream code.

**Done when:** the maintainer approves the spec, with `server-memory` and `github-mcp-server`
written in it as examples.

Progress:

- [x] Draft [CANFILE.md](CANFILE.md), both examples, three open questions (CA certificates,
      `VERSION-REVISION` tags, where preset label additions are shown). 2026-11-29.
- [ ] Not verified: `github-mcp-server` running in a can. Running the downloaded release binary
      with network access was blocked by the session's safety classifier (2026-11-29); it needs
      the maintainer's go-ahead, or it waits for Phase 5 (CI runs it).
- [x] Approved 2026-11-29 with answers to CANFILE.md §8: CA certificates join the runtime base;
      Docker tag conventions (upstream version, moving tags, `image.revision` = Canfile commit);
      preset additions shown by `--explain` and `inspect`.

## Phase 3: `cant build` (Rust), first recipe

**What:** `cant build recipes/<name>/Canfile [-o x.can]` reads the Canfile, downloads and
verifies the pinned inputs, stages them under `/opt/can/<name>`, writes the pack manifest and
calls the packer in-process. `cant build --lock` regenerates the section below the marker. The
format stays `canfile_version = 0` until Phase 5 is done. Plan approved 2026-11-29.

Design (approved): `cant build` downloads everything itself and checks every hash; npm and pip
then run inside a cant **with no network** (`npm ci --offline` from a local cache, `pip install
--no-index`). Only `--lock` runs npm/pip with network, inside a cant without `~`. Code lives in
a `build` module of the `cantainer` crate (no new crate to publish). Design note in
ARCHITECTURE.md, written with 3b.

Steps, one commit each, with tests:

- [x] **3a** CA trust store in the runtime base (`/etc/ssl/certs`, `/etc/pki/tls/certs`,
      `/etc/ssl/cert.pem`), SECURITY.md note. `cant-launch`.
- [x] **3b** Canfile parser and validation, marker split, lock/human mismatch check,
      `cant build --explain` (label with the preset's additions). No downloads.
- [x] **3c** Verified downloader with a content-addressed cache (`~/.cache/cantainer/build`),
      SHA-256 and npm's SHA-512 `integrity`, using `cant-registry`'s HTTPS client.
- [x] **3d** `binary` preset end to end (fetch, unpack, strip in a cant with the host's
      `strip`, manifest, pack). Test fixture: `cant`'s own static binary in a tarball from a
      `file://` URL, allowed only in tests.
- [x] **3e** `node` preset: first the experiment (does `npm ci` accept a lock rebuilt from
      `[lock.npm]`? if not, embed npm's lock verbatim); `--lock` (npm in a cant with network);
      offline `npm ci` in a cant without network; excludes; label additions.
- [x] **3f** Reproducibility: `SOURCE_DATE_EPOCH` from the Canfile's last commit; two builds,
      same digest (per build-machine image; `strip` versions differ across distros).
- [ ] **3g** `cant inspect` lists the preset's additions (the `org.cantainer.can.preset`
      annotation is written since 3d); the SBOM records each stripped file's upstream digest
      (CycloneDX `pedigree`), which CANFILE.md §6 promises and 3d doesn't do yet.
- [ ] **3h** First recipe in `../cans`: `recipes/server-memory/Canfile`, `.gitattributes`,
      README.

Not in Phase 3: the `python` preset (Phase 5), CI in `cans` (Phase 4), npm packages with
platform-specific dependencies such as `sharp` (one lock per architecture; when a recipe needs
it).

**Done when:** on the arm64 VM, `cant build recipes/server-memory/Canfile` gives a can with the
same label and file list as the Phase 0 can, and two builds give the same digest; `dev/check.sh`
and CI green; 0.0.7 released with the maintainer's approval at the gate.

## Phase 4: CI in `cantainer/cans`

**What:** `pack.yml` gets a recipe matrix × `ubuntu-24.04` (amd64) and `ubuntu-24.04-arm`
(arm64): build `cant` from a git ref, run `cant build`, upload each single-platform can as an
artifact; a final job runs `cant merge`, pushes to `ghcr.io/cantainer/<name>:<version>`
(**private**), pulls into an empty store and runs `[test]` on both architectures.

**Done when:** a manual run is green for `server-memory` on both architectures, including the
GHCR push of the merged can and `cant pull` + run of it on both (moved here from Phase 1).

## Phase 5: more recipes, testing the format

In order, each a separate PR in `cans`, fixing the format (Phase 2) when a recipe doesn't fit:

1. `@modelcontextprotocol/server-filesystem` (Node; the file grants come from arguments).
2. `@modelcontextprotocol/server-sequential-thinking` (Node, trivial).
3. `github-mcp-server` (Go, static, `binary` preset; needs network: label says unrestricted,
   CANS.md Decision A). **Decide first** (found 2026-11-29): a cant with `network = true` can't
   resolve host names unless it may read `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`,
   `/etc/host.conf` and `/etc/gai.conf` (the network cants list them in `fs.ro`). Either the
   runtime base grants them to every cant with network access, or each such Canfile lists them.
4. `mcp-server-fetch` (Python, `python` preset with python-build-standalone, wheels only,
   precompiled `.pyc`, `.so` closure scan). Expect new problems; record them in MCP-RUNTIMES.md.

**Watch for:** servers that re-exec (`process.execPath`, CANS.md Decision C) or write next to
their code; trees large enough to need per-package bundles (the packer writes none yet, spec
§4.3), which would become their own step.

## Phase 6: `Canfile` stable

**What:** after Phase 5's recipes, freeze the format as `canfile_version = 1`, spec it under
`spec/`, write the "add a can" contributor guide in `cans`, and release `cant` with `cant build`
out of experimental.

## Phase 7: public (existing CLAUDE.md steps 4-7)

1. Signing and approval (CLAUDE.md step 4): Sigstore keyless in `cans`, verification in `cant`,
   first-run approval prompt, diff on update, `--approve-if-within`.
2. `cant inspect REF`, `cant gc`, `cant audit` (step 5).
3. Licensing (step 6): GPL/LGPL sources as referrers (glibc, libstdc++ are in every Node can),
   licenses in the SBOM. Then make the GHCR packages public.
4. `docs/MCP.md`, the demo (an agent tries to read `~/.ssh` through an MCP can and fails),
   README, 0.1.0 (step 7). Then the community pieces: a can directory with label cards, the
   "add a can" contributor guide, the "break the can" challenge.

## Backlog touched by this plan

- **Test coverage of the whole workspace (deferred 2026-11-29, maintainer's call).** New code
  follows the guideline in CLAUDE.md (Quality bar). Baseline measured 2026-11-29 in
  `cant-ubuntu`: 80.9% of lines (77.8% of regions) before Phase 3's tests, 84.5% (81.5%) after.
  Lowest files then: `cant-registry/src/lib.rs` 17% (push/pull need a registry; a local
  `registry:2` in the test would cover them), `cant-launch/src/linux/landlock.rs` 52% and
  `linux/mod.rs` 51% (code after the fork runs in a process that `exec`s, which never writes its
  profile: needs another way to measure, or tests that observe it), `cantainer/src/main.rs` 65%,
  `supervise.rs` 66%, `cant-pack/src/layout.rs` 78%, `pack.rs` 77%. New Phase 3 code: `build/`
  91-99%, `fetch.rs` 93%. A CI coverage job (and whether it gates) is a decision for the
  maintainer. Prepared but not applied when coverage was paused: tests for a Canfile that passes
  `HOME` itself, a truncated archive, symlinks in `walk`, `merge` with a missing input, the
  `$CAN`-argument note in `pack`; `Env::with` is in, its test still reads the real variable.

- `cant run --paranoid` (documented as planned, not implemented).
- Per-package bundles and per-package SBOM components (spec §4.3).
- Decision C fix (user namespaces) if a server needs re-exec.
- Browser-launching servers (Playwright, Puppeteer, chrome-devtools): out of scope.
- macOS path beyond Lima.

## Working notes (for whoever executes this)

- **Git identity:** commits must be `Arie Radle <arieradle@gmail.com>`; set it in each clone's
  `.git/config` before the first commit (this Mac has no global identity; 2026-11-28).
- **Linux checks:** OrbStack VMs `cant-ubuntu` (Ubuntu 26.04) and `cant-fedora` (Fedora 42),
  arm64. `cant-ubuntu-amd64` (Ubuntu 26.04, x86_64 under Rosetta) builds and **packs** amd64
  cans, but can't **run** cants (no Landlock for x86_64 programs under Rosetta) and its GNU tar
  can't extract (use Python `tarfile`); amd64 runs are checked in CI only. Run `dev/check.sh` in `cant-ubuntu` with `CARGO_TARGET_DIR=$HOME/target`; the repo is
  visible there at the same path. x86_64 and riscv64 are checked by CI only.
- **After every push:** check CI (`env -u GITHUB_TOKEN gh run list`), per CLAUDE.md.
- **Releases:** `dev/release.sh X.Y.Z` in `cant-ubuntu` with `RELEASE_SKIP_CI_CHECK=1` after
  confirming CI on HEAD from the Mac (the VM has no `gh`); push `main` and the tag; the
  maintainer approves the `release` gate. Never `cargo publish` by hand without asking.
- **`main` is protected** against force-pushes by a ruleset. The org owner can bypass it (kept
  on purpose, 2026-11-28); never force-push without the maintainer asking for it.
