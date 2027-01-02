# Plan: MCP servers as cans

The execution plan for getting MCP servers (Node, Python, Go) into cans and building a community
around contributed cans. Background, survey and measurements: [MCP-RUNTIMES.md](MCP-RUNTIMES.md).
Format design: [CANS.md](CANS.md), [spec/can-format.md](../spec/can-format.md).

**How to use this file** (changed 2026-12-13): this file keeps the **design**: goals, plans,
decisions, findings and deviations. The **status** of the work is tracked in the org project
[Cantainer](https://github.com/orgs/cantainer/projects/1): one issue per phase (label `phase`)
with a sub-issue per open step, plus maintenance items. Before starting a step, read its entry
here and its issue, propose the step's plan to the maintainer and wait for an OK (CLAUDE.md).
When a step is done, close its issue (the commits or PR named in it) and record findings and
deviations here; the checkboxes below are no longer updated. If reality forces a change, change
this file first and say so; don't drift from it silently.

| Phase | Issue | | Phase | Issue |
|---|---|---|---|---|
| 0-5 (done) | #2-#7 | | 10 public | #13 |
| 6 network allow lists | #9 | | 11 canx, npm, PyPI (done) | #8 |
| 7 can reports | #10 | | 12 macOS | #14 |
| 8 install scripts | #11 | | 13 AI in a Can | #15 |
| 9 Canfile stable | #12 | | 14 Can Hub | #16 |

(Issue numbers are in cantainer/cantainer.)

Status as of 2026-12-02: **Phases 0-4 and Phase 5 steps 5.0-5.2 done; batches A-D published except mcp-server-git. 0.0.16 (download retries) and 0.0.17 (xz cans, format 4; zip, bzip2, zstd sources; `[test] home` and `grant`) released 2026-12-01. The cans CI on 0.0.17 (run 46741673926) publishes and tests 16 servers. Next: Phase 6 (network host allowlists, maintainer 2026-12-03; 6.1-6.3 done, 0.0.18 released 2026-12-03, next 6.4); Phase 5's leftovers (mcp-server-git, the README table) are its step 6.8, after the network steps. Coverage 91.70% of lines (0.0.17).**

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
| 2026-11-29 | Push/pull fixes released alone as 0.0.8; the rest of 5.0 becomes 0.0.9 | Phase 5, 5.0 |
| 2026-11-29 | Builds must be reproducible on any host: closure libraries pinned in the lock (option 1 of 3), not taken from the build machine | Phase 5, 5.1 |
| 2026-12-06 | Trust policy: `require` from the start; unsigned cans only through a `signature = "none"` entry in a policy file, never a flag | Phase 11.2, ARCHITECTURE.md "Signed cans" |
| 2026-12-06 | Key signatures need a transparency log entry (sigstore-verify accepts none without, or a timestamp); no offline key signing | Phase 11.2 |
| 2026-12-07 | npm and PyPI are install channels first: `cant install [--system]` (in the Rust binary) puts the native `cant` and the `canx` symlink on PATH; `npx … REF` through the launcher stays as a documented try-it fallback; `--system` (root-owned binary + AppArmor profile) in the same step; no self-update | Phase 11.5b |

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
| SBOM and signature are add-ons | SBOM always; signature from the `cans` workflow identity | SBOM now; signing in Phase 10 |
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
MUST be identical), `docs/guides/using-cans.md`, CHANGELOG.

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

**What:** `docs/reference/canfile.md` defines one file, `Canfile` (TOML; `.gitattributes`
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

- [x] Draft [CANFILE.md](../docs/reference/canfile.md), both examples, three open questions (CA certificates,
      `VERSION-REVISION` tags, where preset label additions are shown). 2026-11-29.
- [x] Verified by the cans CI since 2026-11-29 (`initialize`, 46 tools, both architectures; not yet with a real token against the API). Was: not verified: `github-mcp-server` running in a can. Running the downloaded release binary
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
- [x] **3g** `cant inspect` lists the preset's additions (the `org.cantainer.can.preset`
      annotation is written since 3d); the SBOM records each stripped file's upstream digest
      (CycloneDX `pedigree`), which CANFILE.md §6 promises and 3d doesn't do yet.
- [x] **3h** First recipe in `../cans`: `recipes/server-memory/Canfile`, `.gitattributes`,
      README.

Not in Phase 3: the `python` preset (Phase 5), CI in `cans` (Phase 4), npm packages with
platform-specific dependencies such as `sharp` (one lock per architecture; when a recipe needs
it).

**Done when:** on the arm64 VM, `cant build recipes/server-memory/Canfile` gives a can with the
same label and file list as the Phase 0 can, and two builds give the same digest; `dev/check.sh`
and CI green; 0.0.7 released with the maintainer's approval at the gate.

## Phase 4: CI in `cantainer/cans` (done)

**What:** `pack.yml` gets a recipe matrix × `ubuntu-24.04` (amd64) and `ubuntu-24.04-arm`
(arm64): build `cant` from a git ref, run `cant build`, upload each single-platform can as an
artifact; a final job runs `cant merge`, pushes to `ghcr.io/cantainer/<name>:<version>`
(**private**), pulls into an empty store and runs `[test]` on both architectures.

**Done when:** a manual run is green for `server-memory` on both architectures, including the
GHCR push of the merged can and `cant pull` + run of it on both (moved here from Phase 1).

**Done 2026-11-29:** `cans` workflow `build.yml` (cans 4d1f2cd and e0bf99a: build, merge, push, test;
`ci/get-cant.sh` checks the release's signed SHA256SUMS against the key fingerprint;
`ci/can-test.py` runs `[test]`; pull requests push nothing). Run 46280128601 with released
`cant` 0.0.8: green in 1 min 37 s, `ghcr.io/cantainer/server-memory:2.2.1` (private). Found on
the way and fixed in 0.0.8: one-blob-at-a-time push/pull (first run cancelled after 15 min),
merged cans failing to install after pull. Found and planned: host libraries make builds
differ across OS images (5.1). Not done here: moving tags and source/revision annotations
(5.0 items 4-5).

## Phase 5: more recipes, testing the format

**5.0 first: `cant` 0.0.8 and 0.0.9**, the fixes Phases 3 and 4 found (each with tests, then a
release). Item 1 and the merged-can pull fix (`e08a583`) are 0.0.8 (done 2026-11-29: `697c503`,
`e08a583`; 676 blobs to GHCR in about 1 min 45 s instead of over 15 min); items 2-5 are 0.0.9
(done 2026-11-29: `2b0f6cd`, `f2037cf`, `8bc0f67`, and in cans the moving tags). **0.0.9
released 2026-11-29**; the `server-memory` recipe uses `fs.ensure_dirs`, the cans CI runs on
0.0.9 and pushes `2.2.1`, `2.2`, `2` and `latest`.

1. **Concurrent push and pull, with progress.** Done in `697c503` (the output wasn't shown for
   OK first: the maintainer asked for the fix and rebuild directly after the 15-minute stop). `cant push` and `cant pull` move one blob at a
   time (`cant-registry/src/lib.rs`: a `blob_exists` + `push_blob` per file, in a loop). A can
   has one blob per file, so `server-memory` (about 1,450 blobs for both architectures) took
   20-30 minutes to push to GHCR in the first Phase 4 run (2026-11-29), silently. Fix: 8-16
   transfers in flight (bounded). Measure before and after against GHCR and record it in
   MCP-RUNTIMES.md.

   **UX, the same for upload (`push`) and download (`pull`)** (maintainer's requirement,
   2026-11-29). Propose the exact output for OK before building it:
   - **Before:** one line saying what will move: `pushing server-memory 2.2.1 (2 platforms) to
     ghcr.io/cantainer/server-memory:2.2.1: 1,450 blobs, 230 MB`.
   - **During, on a terminal:** one progress line on stderr, redrawn in place: phase (checking,
     uploading or downloading, verifying, installing), blobs done/total, bytes done/total,
     rate, ETA. Blobs the registry or the store already has count as done at once and are
     reported as reused.
   - **During, not on a terminal** (CI logs, pipes): no redraws or escape codes; a plain line
     every few seconds or every 10%, so a log shows it's moving.
   - **After:** one summary line: what was uploaded/downloaded vs reused, bytes, time, the
     digest, and (for pull) where it was installed.
   - **Errors:** name the blob (its file in the can) and the registry's answer in plain words
     (`denied: the token can't write ghcr.io/cantainer/server-memory`, `429 rate limited,
     retrying in 4 s`). Transient failures (timeouts, 5xx, 429) retry with backoff, a few times,
     and say so; auth failures don't retry.
   - **Interruption:** Ctrl-C stops cleanly, leaves nothing half-installed (pull writes to a
     temporary directory and renames), and a re-run resumes: everything already moved is
     skipped by digest.
   - **Flags:** `--quiet` (summary and errors only); output goes to stderr, so stdout stays
     scriptable. `NO_COLOR` respected if colour is ever used.
   - **Tests:** the non-terminal output and the summary are tested end to end against a local
     registry (`registry:2`, which also covers the coverage gap in `cant-registry/src/lib.rs`);
     retry and resume with a registry that fails on purpose.
2. **`fs.ensure_dirs` for `~/` paths**, so a can creates its own data directory
   (`~/.local/share/mcp-memory`; today the user must `mkdir` it first, README and CANFILE.md
   say so). Same rules as `$CWD`: one level under a granted parent, never a protected path.
3. **Resolver files for cans with network** (the decision in item 3 below; recommended: the
   runtime base grants them read-only whenever `network = true`).
4. **Traceability annotations** (CANFILE.md §3.5): `cant build` writes
   `org.opencontainers.image.source` and `org.opencontainers.image.revision` (the Canfile's
   repository URL and last commit), still reproducible.
5. **CI, moving tags** (`cans` workflow, no `cant` change needed): push `2.2.1`, `2.2`, `2` and
   `latest` per §3.5, the last three only if no newer version is published.

**5.1: reproducible on any host (decided 2026-11-29, option 1; plan below approved 2026-11-29). Done 2026-11-29** (`c5b3a65`, `d559c50`, `8e673ec`, `ccd0ef1`): CI builds `dev/repro/Canfile` on Ubuntu and in Fedora 42 and requires the same digest (first run: both `fb08cbd2…`). **0.0.10 released 2026-11-29**; `server-memory` re-locked, cans CI on 0.0.10 green, and the arm64 can built in `cant-ubuntu` (Ubuntu 26.04) and on GitHub (Ubuntu 24.04) has the same digest, `bf7603f7…`. Found by
the first CI build: the arm64 `server-memory` built on GitHub's Ubuntu 24.04 and in
`cant-ubuntu` (26.04) differ in 10 files, all native: Node's closure libraries (`libc`,
`libstdc++`, `libm`, `libgcc_s`, `ld.so`, …) are copied from the build host, and the host's
`strip` version changes the stripped `node`. The 727 JavaScript files, the label and the
annotations match. Until this lands, "same digest" holds only on the same OS image (README and
USING-CANS say so). Draft plan:

1. **Lock the closure as distro packages.** `cant build --lock` reads the program's
   `DT_NEEDED` (own ELF reader, recursively), maps each soname to the Debian package that ships
   it (a pinned `snapshot.debian.org` timestamp, so URLs never change; Contents and Packages
   indexes for the architecture), and writes `[lock.libs.<arch>]`: package, version, URL,
   SHA-256, and the files taken from it. Debian because snapshot URLs are immutable and glibc's
   ABI covers what Node's official builds need (glibc ≥ 2.28).
2. **Build from the lock only.** Fetch each `.deb` (verified by SHA-256, cached like the other
   inputs), read it (`ar`, then `data.tar.xz` with the existing archive code and its safety
   checks), and stage only the locked files. Nothing is read from the host's `/lib` or `/usr`.
3. **Strip deterministically.** Either don't strip upstream binaries that are pinned by hash (the
   official `node` is the upstream's bytes, and its SBOM hash stays meaningful), or run a pinned
   `strip` (binutils from the same snapshot, inside a cant with only the pinned libraries). To
   decide with measurements: size with and without, and whether the pinned strip gives the same
   bytes on both hosts. **Decided 2026-11-29: pinned strip** (maintainer, option A). Measured:
   official `node` 24.22.3 arm64 is 123.4 MB, stripped 103.4 MB (`--strip-all` and
   `--strip-unneeded` alike). The snapshot (Debian 13 trixie) has `binutils` 2.44 with
   `libbinutils`, `libc6` 2.41, `libstdc++6`/`libgcc-s1` 14.2, all with SHA-256 in Packages.
4. **SBOM:** each package as `pkg:deb/debian/<name>@<version>?arch=<arch>`, with its license
   from `/usr/share/doc/<name>/copyright`, which is also what the source-publishing step (CANS.md
   §8) needs.
5. **Both presets:** `node` and dynamic `binary` cans use it; static binaries need nothing.
6. **Proof:** a CI job (in cantainer) builds a fixture Canfile on Ubuntu and Fedora and compares
   digests; `cans` CI compares the amd64/arm64 build digests against a second build on another
   runner image. README goes back to "the same digest on any machine" only after that's green.

Then the recipes, in order, each a separate PR in `cans`, fixing the format (Phase 2) when a
recipe doesn't fit:

1. `@modelcontextprotocol/server-filesystem` (Node; the file grants come from arguments).
   **Done 2026-11-29** (cans `recipes/server-filesystem`, 2.4.1): `operands = "rw"` and
   `"--read-only-dir" = "r"`; tested through MCP (reads and writes inside, refusals for the
   read-only directory, other directories, a symlink out and `~/.ssh`). The format needed
   `[test] args` (the server exits without a directory), added in 0.0.11. Known limit: the
   global `--read-only` flag is enforced by the server only; the recipe says so.
2. `@modelcontextprotocol/server-sequential-thinking` (Node, trivial).
   **Done 2026-11-30** (cans `recipes/server-sequential-thinking`, 2.2.0): no network, no
   files; `initialize`, `tools/list` and a `sequentialthinking` call answer.
3. `github-mcp-server` (Go, static, `binary` preset; needs network: label says unrestricted,
   CANS.md Decision A). **Decide first** (found 2026-11-29): a cant with `network = true` can't
   resolve host names unless it may read `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`,
   `/etc/host.conf` and `/etc/gai.conf` (the network cants list them in `fs.ro`). Either the
   runtime base grants them to every cant with network access, or each such Canfile lists them.
4. `mcp-server-fetch` (Python, `python` preset with python-build-standalone, wheels only,
   precompiled `.pyc`, `.so` closure scan). Expect new problems; record them in MCP-RUNTIMES.md.
   **Done 2026-11-30** (0.0.12: `python` preset; 0.0.13: bundles). The cans CI on 0.0.13
   (run 46378658650) built, merged, pushed and tested all four servers on both architectures,
   no 429s: `mcp-server-fetch` 296 blobs (was about 3,600 files), `server-memory` 46,
   `server-filesystem` 53, `github-mcp-server` 8.

**More popular servers** (maintainer, 2026-11-30: "plan more popular MCPs in a can"), after
item 2 and 5.2, in batches; each recipe a separate commit in `cans`, published by its CI with
the MCP test. Names and versions are checked on npm/PyPI/GitHub at lock time, not taken from
here. Chosen from the survey (MCP-RUNTIMES.md §2) by popularity and by what each one proves:

- **Batch A, Node, network + one API key, no files** (the presets as they are; each label is
  `network = true` and an `[env] pass` for its key): Context7 (`@upstash/context7-mcp`, the
  most-downloaded in the survey), Brave Search, Firecrawl, Exa, Notion, Stripe, Supabase.
  Test: `initialize` and `tools/list` with a dummy key, as for `github-mcp-server`.
  **Status 2026-11-30:** context7, brave-search-mcp-server, firecrawl-mcp, notion-mcp-server and
  supabase-mcp-server published and tested by the cans CI (run 46451323463). Found:
  `exa-mcp-server` reads `skills/exa-agent/SKILL.md` from its own package at startup, and the
  node preset dropped every `*.md`: fixed in 0.0.15, released 2026-12-01 (the server's own package keeps
  everything but source maps; maintainer's choice). `@stripe/mcp` is a relay to
  `mcp.stripe.com` and answers nothing without a real key: moved to batch B (maintainer).
  **Done 2026-12-01:** the cans CI on 0.0.15 (run 46711261755) published and tested all six,
  exa included. The cans CI now merges every recipe in parallel and pushes three at a time
  (no 429s with 11 cans). GitHub's download servers sometimes answer HTTP 618; `get-cant.sh`
  retries, but `cant build`'s own downloads (`cant-registry` `fetch`) don't yet.
- **Batch B, a bridge to remote servers:** `mcp-remote` (stdio to a hosted server). With it: `@stripe/mcp` (also a relay; its recipe is in cans `ce04127`).
  Decide here how to test a can that needs a live remote (a test-mode key as a CI secret, or
  a test that only checks the remote was reached). 90% of
  the registry is remote-only, so one can that gives an agent "this one remote server and
  nothing local" covers most of it. Needs a writable token cache under `~/.mcp-auth`
  (`fs.ensure_dirs`); the host allowlist (CANS.md Decision A) would make it much stronger.
  **Done 2026-12-01** (cans `01dc9cc`): `mcp-remote` 0.17.2, tested through DeepWiki's public
  server (no account, no secret). Its cache is `~/.local/state/mcp-remote`
  (`MCP_REMOTE_CONFIG_DIR`): `ensure_dirs` allows only XDG directories. `@stripe/mcp` dropped:
  it only relays to `mcp.stripe.com`, which `mcp-remote` reaches.
- **Batch C, Python:** `mcp-server-time` (no network, no files; needs the IANA time zone data,
  from `tzdata` or the host's `/usr/share/zoneinfo` read-only), `mcp-server-git` (runs the
  `git` program: either `git` inside the can or `capabilities.cants = ["git"]`, which is the
  attenuation-across-exec case; decide when we get there).
  **Status 2026-12-02:** `mcp-server-time` published (cans `4bd36ab`; tzdata in the can, the
  wheel's LICENSE from the servers repository). `mcp-server-git`: git inside the can fails
  (a program the can starts loads with the host's loader: CANS.md, bundled helpers); the git
  cant fails (GitPython runs one executable path, so nothing puts `cant run` in front of it).
  The maintainer chose the host's git (2026-12-02): `exec = ["git", ...]` and
  `GIT_PYTHON_GIT_EXECUTABLE=/usr/bin/git`. That needs `cant` to grant a host exec target's
  loader and libraries in a can, which `cant-launch` skips on purpose for cans today
  (`if can.is_none()`); proposed for the next `cant`, waiting for the maintainer's OK.
- **Batch D, Go static binaries** (`binary` preset, like `github-mcp-server`): HashiCorp's
  `terraform-mcp-server`, Grafana's `mcp-grafana`, `kubernetes-mcp-server` (reads
  `~/.kube/config`: a read-only file grant in the label).
  **Done 2026-12-01** (cans `eff703d`, `e13bc1b`, `79d2985`, `0603fe5`): all three. terraform
  ships only `.zip` (0.0.17 reads zip); its HCP tools need `TFE_TOKEN` (no HOME needed then).
  kubernetes: `~/.kube` is protected, so only `--grant` gives it (the test uses `[test] grant`
  and a throwaway kubeconfig in `[test] home`); `KUBECONFIG` is set, since a can gets no
  HOME. mcp-grafana reports usage statistics unless `GRAFANA_USAGE_STATS=disabled` or
  `DO_NOT_TRACK=1`.
- **Not now:** native npm modules (`better-sqlite3`, `sharp`, `node-pty`: the node preset
  would need prebuilt binaries per architecture, its own step), browser servers (Playwright,
  Chrome DevTools: need a host browser), servers that are only hosted.

Done when: batches A-D are published by the cans CI on both architectures, the README table
lists each with its label in one line, and every problem found is fixed in `cant` or recorded
here. (2026-12-03: done but mcp-server-git and the README table, moved to Phase 6, step 6.8.)

**Watch for:** servers that re-exec (`process.execPath`, CANS.md Decision C) or write next to
their code; trees large enough to need per-package bundles (done in 0.0.13: can format 3, spec §4.3).

**5.2: one push for every tag** (maintainer, 2026-11-30; next `cant` release, 0.0.14). **Done 2026-11-30**: `6b5133e`, released in 0.0.14; the cans CI (run 46385123220) pushes each can once, `also tagged: 2.4, 2, latest`. Also in 0.0.14 (`b58a45d`): already-stripped binaries are no longer stripped again; `github-mcp-server`'s binary in the can now has upstream's digest on both architectures. The
cans CI runs `cant push` once per tag (`2.4.1`, `2.4`, `2`, `latest`): the blobs go up once, but
each extra push asks the registry about every blob again before writing one manifest (run
46378658650: 3-7 s and up to 296 HEAD requests per extra tag, which count against GHCR's rate
limit). Plan:

1. `cant push CAN REF [--tag TAG]...`: upload the blobs once, then PUT the same index manifest
   under `REF` and each extra tag in the same repository (one request per tag, no blob checks).
   A tag must be a valid OCI tag; the summary lists every tag written.
2. Tests: against the local registry, extra tags send no blob requests (count them), and every
   tag resolves to the same digest; a bad tag is refused before anything is uploaded.
3. Docs: USING-CANS / man page; CHANGELOG.
4. cans CI: one `cant push` per can with `--tag` for the moving tags (after the release).

## Phase 6: network host allowlists (maintainer, 2026-12-03: "the next phase")

**What:** enforce `network.allow` (hosts and ports) instead of showing every networked can as
"unrestricted network" (CANS.md Decision A). The research and the design are in
[NETWORK-ALLOWLIST.md](NETWORK-ALLOWLIST.md): a user + network namespace with only `lo`, and a
filtering HTTP `CONNECT` proxy in the watched-cant supervisor, whose listener is created inside
the namespace and handed out over SCM_RIGHTS (Codex's design). Where the namespace can't be
made (Ubuntu 24.04+ without the AppArmor profile, Docker), the can runs with the label saying
**unrestricted network**, never pretending. The decision moves to ARCHITECTURE.md once the
spike confirms it. Steps, each its own plan for the maintainer first:

**6.1 Spike (P0). Done 2026-12-03** (`dev/spikes/netns`, results in NETWORK-ALLOWLIST.md §10):
the design works on Fedora 42, Debian 13 and Ubuntu with the AppArmor profile (nested exec
included); stock Ubuntu fails at `setgroups` (EACCES), Docker at `unshare` (EPERM). All 12
networked recipes reach their APIs through the proxy once `cant` injects the proxy variables
(it drops them today) and `NODE_USE_ENV_PROXY=1`. New: on Fedora/Debian systemd-resolved's Unix
socket resolves names inside the namespace; `cant`'s AF_UNIX block closes it, so 6.4 must keep
it closed for allowlisted cans. Cost +0.13-0.7 ms per launch. A throwaway program (not in `cant`) that does NETWORK-ALLOWLIST.md §8 steps
1-5 around one recipe, measured on: Ubuntu 26.04 (`cant-ubuntu`) with and without the profile,
Fedora 42 (`cant-fedora`), Debian 13 and a default Docker container (Ubuntu 24.04 and WSL2 if
available). Done when §10 of NETWORK-ALLOWLIST.md records, per system: where EPERM occurs,
whether the profile attaches and survives a nested exec, whether the sysctl is readable, launch
cost and teardown under churn, and, with an empty `resolv.conf`, that each of the 12 networked
recipes reaches its API through the proxy while a proxy-unaware connect fails at once. Every
**[unverified]** claim the spike can check is checked.

**6.2 Probe and degrade (P0). Done 2026-12-03** (0.0.18): `network = { allow = [...] }`
parses (`cant_manifest::net`, the shared canonicaliser), intersects for nested cants, limits
TCP connects to its ports; `cant check`, `--explain` and `cant inspect` report namespace
support with the failing step and fix; `dist/cant-seccomp.json`. Plan text as approved: `cant check` and every launch probe namespace support (a forked
child, ~1 ms) and report the failing step; without it the effective network is unrestricted,
shown so in `--explain`, the label and session records. **Docker and other containers
(maintainer, 2026-12-03):** where the namespace can't be made, still enforce the allow list's
*ports* with Landlock (ABI ≥ 4): the label and `--explain` say "any host, port 443 only (hosts
not enforced here: …)", never a host list they can't enforce. `cant check` names the cause
(container seccomp, Ubuntu AppArmor) and the fix (the profile from 6.5). Manifest: `network.allow` validated with
the §6 canonicaliser (wildcards `*.suffix` only).

**6.3 `cant proxy` (P1). Done 2026-12-03** (ships in 0.0.18 with 6.2): the `cant-proxy` crate
(100% covered), `cant proxy` (experimental), public-suffix check for wildcards; 11 networked
recipes reach their APIs through it (exa's analytics and Grafana's statistics refused). Plan
text as approved: NETWORK-ALLOWLIST.md §6 rules: allowlist before DNS, resolve once and
dial the checked address, the deny table, strict canonicalisation, limits, one log line per
decision; chaining through an inherited `HTTPS_PROXY` (corporate proxies, nesting).
Property-tested canonicaliser shared with the manifest.

**6.4 Launch (P1).** **Done 2026-12-03** (released in 0.0.19): as built in ARCHITECTURE.md; the handoff uses a Unix socket path, not an inherited socketpair (no `unsafe`); seccomp unchanged (datagram, raw and netlink sockets reach only the namespace's `lo`, the program has no capabilities there, and `io_uring`, `setns`, `unshare` were already refused); `unix_sockets` with an allow list refused. The supervisor path for cans with `network.allow`: namespace, listener
handoff, injected proxy environment (`HTTPS_PROXY` and friends, `NODE_USE_ENV_PROXY=1`),
Landlock connect only to the proxy port, seccomp closing datagram/raw/netlink sockets,
`io_uring`, `setns` and `unshare`.

**6.5 Distribution and CI (P1).** **Done 2026-12-03** (released in 0.0.19): as planned, plus
`cant setup apparmor` refusing binaries others can write (GitHub's runners make
`/usr/local/bin` writable by others, so CI uses `/usr/lib/cant-ci`); CI jobs `apparmor` (the
`.deb` on stock Ubuntu: enforced, purge, setup) and `docker` (default seccomp: fallback;
`cant-seccomp.json`: enforced). The `.deb` ships `/etc/apparmor.d/cant` (loaded in postinst,
skipped on AppArmor 3); `cant setup apparmor` for `/usr/local/bin`; clear errors for `$HOME`
installs. **Docker:** ship `cant-seccomp.json` (Moby's default plus `unshare` with only
`CLONE_NEWUSER|CLONE_NEWNET`; in the repository as `dist/cant-seccomp.json`, made by `dev/docker-seccomp.py`) with the
`.deb` and the release files, document `docker run --security-opt seccomp=cant-seccomp.json`
(enough on Ubuntu hosts too, spike §10.4; never with `apparmor=unconfined`, which brings
Ubuntu's restriction back), and never recommend `seccomp=unconfined`, `SYS_ADMIN` or
`--privileged`. CI runs cant's tests in a
container with that profile. CI: a job that installs the `.deb` (or relaxes the sysctl) runs the namespace tests,
and a stock-runner job tests the fallback on purpose.

**6.6 Recipes (P1).** Each networked recipe's `network = true` becomes its real `allow` list;
mcp-remote gets `--enable-proxy`; Kiali/NetObserv toolsets and exa's telemetry documented as
unsupported behind the proxy; the cans CI tests every can through the proxy.
- [x] Part A, `cant` 0.0.20 (released 2026-12-03): hosts the user names (`--allow-host`, `allow_env`, `url` arguments; private allowed, loopback only with `--allow-loopback`), refusal hints, `--explain` origins. Coverage 92.31% -> 94.23%.
- [x] Part B, the recipes' real lists (cantainer/cans). Ten in cantainer/cans#2 (hosts read
  from each pinned source, one real tool call per can through 0.0.20's proxy), merged by the
  maintainer 2026-12-03 and published on 0.0.20. kubernetes-mcp-server waits for fix 6.6c-2;
  mcp-server-fetch stays `network = true`.
- [x] Part C, the cans CI installs the release `.deb` and fails unless `cant check` reports
  hosts enforced (#2; 97 jobs green with hosts enforced).

**6.6c Fixes found testing the recipes (0.0.21, with 6.6b).**
- [x] 1. `--allow-loopback` for `localhost`, `127.0.0.1`, `::1`: `proxy_environment` sets
  `NO_PROXY=localhost,127.0.0.1,::1`, so proxy-aware clients (Go, Node, Python, curl) dial those
  directly and the sandbox refuses it (mcp-grafana with `GRAFANA_URL=http://localhost:3999`:
  `dial tcp [::1]:3999: connect: permission denied`). A name resolving to loopback works. Fix:
  with `--allow-loopback`, leave the loopback names out of `NO_PROXY`. The sandbox test passed
  only because it gives curl an empty `--noproxy`; test with the client's defaults instead.
- [x] 2. An allow list only the user fills: 0.0.20 refuses `allow = []` unless `allow_env` or
  URL arguments can add hosts, but kubernetes-mcp-server's API server comes only from
  `--allow-host` (it is in the kubeconfig). Accept `allow = []`; `--explain` and a refusal say
  "no host yet (add one with --allow-host)". Then kubernetes-mcp-server gets
  `network = { allow = [] }` and drops its proxy variables from `[env] pass`.
  Done 2026-12-05 (509b5f7): `NO_PROXY` empty with a loopback host, and its ports forwarded
  inside the namespace (Go never proxies loopback); empty lists accepted.
- [x] Then in cantainer/cans: kubernetes-mcp-server's list, `CANT_VERSION` 0.0.21, publish
  (cantainer/cans#3, merged and published 2026-12-06).

**6.10 Container image channel** (maintainer, 2026-12-03; 0.0.21). `ghcr.io/cantainer/cant`:
`FROM scratch` with the release's static binary (amd64 + arm64 in one index; no per-distribution
images: the binary has no dependencies) and `cant-seccomp.json`, used as
`COPY --from=ghcr.io/cantainer/cant:VERSION /usr/bin/cant /usr/bin/cant`. Built by
`packaging/image.sh` in the gated publish job, reproducible, signed by digest with cosign
keyless (the maintainer asked for signing). CI copies it into Ubuntu and Fedora images and
checks hosts are enforced with `cant-seccomp.json`. Docs: README (one table row), INSTALL.md
(use and `cosign verify`), RELEASING.md. The maintainer makes the GHCR package public after its
first push.
- [x] Built and checked locally 2026-12-03: Ubuntu, Fedora and Alpine images with the layer
  enforce hosts; two multi-arch builds give the same digest.
- [x] First push and signature with 0.0.21; package made public by the maintainer 2026-12-06
  (the org had to allow public packages first). Checked without logging in: pull, `COPY --from`
  into ubuntu:24.04, `cosign verify` (needs cosign 3; cosign 2 finds no signature).

**6.6b SOCKS5 upstream for `cant-proxy`** (maintainer, 2026-12-03). Some networks give only a
SOCKS proxy. Add a SOCKS5 upstream next to the HTTP one: the same allow-list check first, then a
SOCKS5 CONNECT that sends the host *name* (address type 3), so the SOCKS server resolves DNS as
`socks5h` does, optionally with a user name and password (RFC 1929). Chosen from the user's
`ALL_PROXY`/`all_proxy` (`socks5h://` or `socks5://`, both sending the name) when there is no
http:// `HTTPS_PROXY`. Small, fits `Upstream`/`through`; tests against a local fake SOCKS server
keep `cant-proxy` at 100%. Scheduled right after 6.6 (maintainer, 2026-12-03).
- [x] Done 2026-12-05 (5264995): SOCKS5 and HTTP upstreams with logins (maintainer: both),
  the user's `NO_PROXY` honored (maintainer's choice), `cant proxy --no-upstream`, `upstream:`
  in `--explain`; fake SOCKS server tests.

**6.7 Nesting (P2).** A nested can keeps its parent's allowlist and the label says so; whether
to allow `unshare(USER|NET)` for allowlisted children is decided after the spike.
- [x] Done 2026-12-24 (#17, 0.0.54): narrowed instead, without `unshare`: a chained proxy on a
  reserved loopback port and Landlock's TCP rules (NETWORK-ALLOWLIST.md §7, "As built"); the
  spike found nested allowlisted cants reached nothing before, labelled "any host".

**6.8 Leftovers from Phase 5** (moved here, maintainer 2026-12-03), after the network steps:
- `mcp-server-git` with the host's git (the maintainer's choice, 2026-12-02; Phase 5, batch C
  status). Needs `cant` to grant the loader and libraries of an `exec` target outside the can,
  which `cant-launch` skips for cans today (`if can.is_none()`); propose that change first. The
  recipe draft: `exec = ["git", ...]` with the git cant's reads, `--repository` rw,
  `GIT_PYTHON_GIT_EXECUTABLE=/usr/bin/git`.
- The README table: every published can with its label in one line (Phase 5's done
  criterion).
- [x] README table done in 17.3 (cans#67; cans#10 closed 2026-12-24).
- [x] `cant` side done 2026-12-24 (#18, 0.0.54): a can's `exec` targets outside it get this
  machine's loader and libraries (Linux and macOS), and on Linux such a can starts through its
  loader (ARCHITECTURE.md "Programs of this machine in a can"). Verified with a local build of
  the recipe on Linux and macOS (`git_log`, `git_add`, `git_commit`). Found: GitPython's commit
  needs `chmod_by_path`; on macOS the label passes `PATH` (Homebrew's git) and git's identity
  variables (no user lookups in a macOS cant). Left: the recipe in `cantainer/cans` after
  0.0.54.

**6.9 User documentation site** (maintainer, 2026-12-03: "phase 6 or later"; brief and plan
approved 2026-12-11, before 13.1). The plan, with stages D1-D7: [DOCS-SITE.md](DOCS-SITE.md).
Zensical (reads `mkdocs.yml`; Material for MkDocs is in maintenance) with its `mike` fork for
versions; `docs/` is the site only, design notes in `design/`; one snapshot per release from
0.0.28, `latest` and `dev` aliases; `docs-ci.yml` and `docs-publish.yml`, called by
`release.yml`.
- [x] D2 the move (2026-12-11, 54680e5)
- [x] D1 tooling and skeleton (2026-12-11): pinned tools, theme, `dev/docs.sh`, strict build
  (fails on missing pages and anchors); versions, aliases and the default redirect checked
  with mike in a scratch repository. Still to see in a browser: the version selector and the
  outdated banner (D5).
- [x] D3 generated reference and docs CI (2026-12-11): `scripts/docs/cli.py` (pages + `cli.json` from the binary's --help, never committed), `check-examples.py` (`cant inspect` on marked manifests), old-path check, `docs-ci.yml` (weekly external links with lychee)
- [x] D4 content: pages written 2026-12-11 (getting started, concepts, guides, MCP, canx, reference, security, architecture, comparisons, FAQ, development, releases; README and SECURITY.md shrunk); `dev/docs.sh tutorial` runs both tutorials' commands in docs-ci
- [x] D5 versioned publishing and the release hook (2026-12-11): `scripts/docs/publish.py` (aliases, clean tree, version check before push), `test_publish.py` (rules + lifecycle in scratch repos, in docs-ci), `docs-publish.yml` (release binary checked against signed SHA256SUMS; deploys gh-pages head; warns while Pages is off), `release.yml` `docs` job, verify-time docs check, release-notes link; RELEASING.md "Documentation". Waiting on the maintainer: Pages source = Actions, `v*` tags on the `github-pages` environment
- [x] D6 discoverability (2026-12-11): descriptions, Open Graph, canonical to `latest`, `noindex` on dev and prereleases, JSON-LD on the home page, `llms.txt`/`llms-full.txt` per version (`scripts/docs/llms.py`), root sitemap/llms/robots from `publish.py`; robots.txt only works at a domain root (custom domain), so the sitemap goes through the search consoles (RELEASING.md). Robots policy allows training crawlers: maintainer's choice
- [ ] D7 final check: the docs rule is in CLAUDE.md and CONTRIBUTING.md (2026-12-11); Pages on and 0.0.28 published as `latest` (2026-12-11); left: the version selector, banners and mobile layout in a browser

Done when: a can with `network.allow = ["api.github.com"]` reaches only that host on Ubuntu (with
the `.deb`), Fedora and Debian, shows "unrestricted network" where it can't be enforced, and the
cans CI publishes the networked recipes with real allow lists. Release as 0.2.0 (the
recommendation) or earlier as experimental, the maintainer's call.

Not in this phase: transparent mode (TUN + userspace stack), the seccomp-notify fallback, TLS
checks (P3 in NETWORK-ALLOWLIST.md §8).

## Phase 7: can reports (generic; after the 0.0.21 release)

Maintainer, 2026-12-05: a generic improvement, not MCP-specific. The idea came from scanning MCP
servers with mcp-scanner (github.com/devlab-group/mcp-scanner); generalized: **a can carries the
results of checks run on its exact contents**, from any scanner that writes SARIF (osv-scanner,
grype, trivy, semgrep, CodeQL, mcp-scanner). `cant` stays neutral: it runs scanners, keeps and
shows their reports, and lets a policy require them; it ships no scanner and no scanner rules.
Propose each step's plan before building it.

- [x] 7.1 **`cant scan CAN SCANNER`** (and `cant scan CAN -- SCANNER ARGS...`): runs the scanner
  as a cant with read-only access to the can's installed files (the bytes that run), and
  otherwise only what its own manifest grants. Captures SARIF, checks it parses, stores it next
  to the can, keyed by the can's digest, with a record (scanner name, version, digest, network,
  arguments, grants, exit code, times, counts). Scanning untrusted code is a sandbox's job, so
  the scanner is confined too.
  Done 2026-12-15 (ARCHITECTURE.md "Can reports: `cant scan`"): any scanner, through scanner
  definitions (the maintainer's "adapters per scanner"): placeholders `{root}`, `{sbom}`,
  `{out}`, `{here}` are the only grants, and a `[convert]` cant turns other formats into SARIF.
  Proven with gitleaks (SARIF to `{out}`; published as a can, cantainer/cans `recipes/gitleaks`,
  `scanners/gitleaks.toml`) and GuardDog (JSON through the built-in `jq`, built and run as a can
  in the VM). GuardDog isn't published yet: its dependency pygit2 is GPL-2.0 (linking
  exception) but its wheel's metadata names no license, so `cant build` pins no source pointer
  for it. Answered 2026-12-15 (0.0.41, ARCHITECTURE.md "Unknown licenses get their source
  pinned"): a package whose license `cant` can't read gets its source pinned like a copyleft
  one, and a wheel's SBOM entry names its own license file. The GuardDog recipe follows in the
  cans once 0.0.41 is out.
- [x] 7.2 **`cant inspect` shows reports**: one line each (`osv-scanner 2.x, 2026-12-10: 0 high,
  2 medium`); `--json` for tools.
  Done 2026-12-15: `cant inspect` shows the newest report per scanner (definition name, or
  "ad hoc: SCANNER"), then how many older ones and unreadable records; `cant scan --list CAN`
  lists all, `--json` prints the records (maintainer's choice over `cant inspect --json`).
- [x] 7.3 **Known vulnerabilities of every can's SBOM** in the cans CI: known vulnerabilities in
  the can's packages (what the backlogged `cant audit` was for). Report-only first.
  Done 2026-12-15 (cantainer/cans#11, #24): `ci/osv.py` queries the OSV API, not osv-scanner,
  which looks Debian packages up by binary name (`libc6`) while OSV lists them by source
  (`glibc`) and ignores purl qualifiers; npm, PyPI and Go matched fine. Debian packages are
  queried by source package (from the SBOM's `cantainer:source-package`/`-version`, cant 0.0.40,
  or else the `.dsc` URL). The table goes into each test job's summary; no SARIF upload yet (7.6).
  Open question, with evidence: `cant` reads only the `debian` archive on snapshot.debian.org,
  not `debian-security`, so DSA fixes arrive at point releases. After the first bump
  (2026-12-15) every Debian-based can still had 9 glibc advisories (fixed in 2.41-12+deb13u6,
  DSA-6693-1) and qwen3-0.6b 8 more (openssl 3.5.10, libzstd), all in proposed-updates. Reading
  the security archive too would be a `cant` change (a second archive in `base`); plan separately.
  **Answered in 0.0.40** (2026-12-15): `--lock` reads `<suite>-security` at the same time and
  takes newer packages from it (ARCHITECTURE.md "Debian security updates").
- [x] 7.4 **Label lint from test runs**: run a can's `[test]` (or a scripted session) and collect
  what `cant` refused and what the label granted but the run never used (paths, hosts, exec
  targets). Too tight shows as refusals, too loose as unused grants. Needs no scanner; works for
  every can.
  Done 2026-12-16 (ARCHITECTURE.md "Label lint: a tracer only for `cant lint`"): `cant lint`
  traces a `cant run` child with ptrace (`nix`, safe wrappers; x86_64 and aarch64), stores the
  findings as the report `lint`. Spike: traced through the plain, mount-namespace and
  network-namespace launches; server-memory's MCP test 0.44 s traced. First findings:
  mcp-server-fetch is refused `/etc/ssl/openssl.cnf` and gconv modules, and never opens a
  socket in its test; server-memory's test never touches `~/.local/share/mcp-memory`. The cans
  CI runs each `[test]` under lint next (report-only).
- [x] 7.5 **Reports travel with the can**: `cant push` attaches them as OCI referrers (with the
  ghcr.io tag fallback, as planned for signatures), `cant pull` fetches them. Rides on Phase 10's
  signing work: a report is signed by whoever produced it (the cans CI identity).
  Done 2026-12-16 (ARCHITECTURE.md "Reports as attestations"): a report is a cosign
  attestation (`cosign attest --type .../spec/report/v1`, predicate `{record, sarif}` from
  `cant scan --predicate`), not uploaded by `cant push`; `cant pull` keeps those signed by the
  can's own trusted signer for this platform. Spike: cosign 3.1.4 writes them as bundle
  referrers with a predicate-type annotation, Rekor took a 1.2 MB predicate. The cans CI
  producing them comes with 0.0.42.
- [x] 7.6 **More scanners per recipe and gating**: recipes name extra scanners (semgrep for cans
  with source; mcp-scanner for MCP servers, on the staged tree, never a fresh download; for
  release-binary recipes, the source at the binary's recorded commit, e.g. Go's `vcs.revision`).
  Report-only with SARIF in GitHub code scanning first; then per-recipe baselines (each accepted
  finding with its reason) and CI fails only on new high findings. A scan that can't finish is
  reported as such, never as clean.
  Done 2026-12-16 (cantainer/cans#33, #34): gitleaks and osv on every can, GuardDog on node and
  python cans (ci/scanners.toml); osv through a `cans-osv` cant; the gate in the test job
  (gitleaks: any finding; others: SARIF error or security-severity >= 7) with
  `recipes/NAME/accepted.toml` baselines and stale-entry reports; GuardDog and lint report-only;
  SARIF uploaded to code scanning from main; `[[test.call]]` (cant 0.0.44) in five recipes, which
  found server-memory 2.2.1's chmod by path (fixed upstream in 2.2.3). Not done: semgrep on
  sources and mcp-scanner (a binary can has no source; mcp-scanner needs an LLM key).
- [x] 7.7 **Policy**: `--approve-if-within NAME` (Phase 10) may require reports ("osv-scanner,
  no high findings, at most 30 days old").
  Done 2026-12-16 (ARCHITECTURE.md "Policies that require reports"): `[[require.report]]` with
  `scanner`, `max_age_days`, `max_severity`, `max_level`, `from = "publisher"`; the newest
  report per scanner counts; approved cans aren't held to it.

Scanner versions are pinned and their release attestations checked, like any other input.

## Phase 8: package-manager install scripts as cants (generic; after the 0.0.21 release)

**Shared with Phases 15 and 20** (maintainer, 2026-12-27): Phase 8 stays separate, and reuses
their package identity, provenance, cache and resolution pieces where they fit; it is not a
prerequisite for them (CAN-FACTORY.md, second brief, section 12). Its CLI must not change what
`cant install` does today (it installs Cantainer itself).

Maintainer, 2026-12-05: research first, adopt as a phase if it fits. The research
([design/research/PM-SCRIPTS-AS-CANS.md](research/PM-SCRIPTS-AS-CANS.md), experiments in
`cant-ubuntu` with cant 0.0.20) found a **good match**: the existing primitives confined real
npm 12 installs in both phases (no trojaned sibling package, no token, no network, no `.bin`,
`.github/workflows`, systemd unit or `.pth` writes, no `/proc/<pid>/environ` reads). Shape: a
`cant install` subcommand outside the sandbox (like the supervisor) that reads the lockfile and
the package manager's own approval list (`allowScripts`, `allowBuilds`, `trustedDependencies`,
`dependenciesMeta`), then runs **phase 1** (fetch: network and registry token, no package
code) and **phase 2** (one offline cant per approved package, writing only that package's
directory, private `TMPDIR`, no hardlinked files, leftovers killed). Host package managers
(npm, Yarn, pip) first; the native-binary managers (pnpm 12, Bun, uv) also as cans. Not
MCP-specific. Propose each step's plan before building it; the open questions are in the
report's §12.

- [x] 8.0 **Hardlinked stores (G1, an existing hole, high priority).** Any cant with write
  access to the project (`agent-sh` today) can rewrite pnpm's global store, Bun's cache or a
  hardlinked uv cache through `node_modules`: Landlock checks paths, not inodes (report §3.5,
  reproduced). Document now (SECURITY.md, AGENTS.md); then mitigate (copy/clone modes for
  the built-in cants, an `st_nlink` check before rw grants, `cant check` warning). The
  maintainer may want this before Phase 8 proper.
  Done in 0.0.21 (maintainer: now, no ~100 ms walk; 9300a92, b43925a): `node_modules` and
  virtualenvs under writable directories (and one level down) mounted read-only in a mount
  namespace, caches writable, a warning where user namespaces don't work. Follow-ups: Docker
  (`cant-seccomp.json` allows only the network namespace), `cant check --hardlinks DIR`
  (done 2026-12-24, 0.0.54: a walk of DIR, one filesystem, no symlinks; covered vs not).
  Docker done 2026-12-24 (0.0.54): `cant-seccomp.json` allows `CLONE_NEWNS` and `mount`;
  read-only trees and direct can starts where Docker has no AppArmor (ARCHITECTURE.md
  "Package-manager trees").
- [x] 8.1 **Protected token files (G7):** `~/.config/pnpm/auth.ini`, `~/.yarnrc.yml`,
  `~/.bunfig.toml`, uv credentials, `pip.conf`, Composer `auth.json`.
  Done 2026-12-24 (0.0.54): those secret at their XDG and macOS places, plus pnpm's
  `config.yaml` (pnpm 11 before 11.25 saved logins there) and `~/.config/.npmrc` (Bun);
  `~/.config/uv/uv.toml` read-only. Not covered: tools' own location variables
  (`PNPM_CONFIG_HOME`, `UV_CREDENTIALS_DIR`, `COMPOSER_HOME`).
- [ ] 8.2 **Runtime prerequisites:** supervised per-package cants (G2: a detached child
  survived), `utime_by_path` (G5: setuptools builds fail with EPERM), Yarn's proxy variables
  (G6), per-run `TMPDIR` (G3), a file granted by a variable's value (G8, setup-node's
  `NPM_CONFIG_USERCONFIG`).
- [ ] 8.3 **`cant install` for npm:** built-in `npm-fetch` / `npm-scripts`, refusals (npm < 11
  with git deps, non-registry entries), `npm rebuild ./node_modules/<path> --no-bin-links` per
  package; the malicious-fixture suite (report §11, ten cases) on Ubuntu with namespaces, the
  stock-runner fallback and Fedora.
- [ ] 8.4 **pnpm, Bun, Yarn adapters**, then 8.5 **uv and pip** (wheels only by default;
  approved sdists built offline per package), 8.6 **watch-list additions** (G10:
  `.github/workflows`, `.npmrc`, `.yarnrc.yml`, `.pnpmfile.cjs`, `package.json` scripts,
  `*.pth`), 8.7 **package managers as cans** in cantainer/cans (pnpm, uv, Bun), 8.8 **CI and
  docs** (`docs/INSTALL-SCRIPTS.md`).

## Phase 9: `Canfile` stable

**What:** after Phase 5's recipes, freeze the format as `canfile_version = 1`, spec it under
`spec/`, write the "add a can" contributor guide in `cans`, and release `cant` with `cant build`
out of experimental.

## Phase 10: public (existing CLAUDE.md steps 4-7)

1. Signing and approval (CLAUDE.md step 4): Sigstore keyless in `cans`, verification in `cant`,
   first-run approval prompt, diff on update, `--approve-if-within`.
2. `cant inspect REF`, `cant gc` (step 5); `cant audit` is Phase 7's osv-scanner report.
   **Done 2026-12-07 (10.2a/b, for 0.0.26):** inspect shows the pin, signature, approval
   verdict, label in plain words and contents; `cant gc` (pins and 14 days of use keep a can;
   store lock; leftovers) and `cant rm REF`. Deviations in CANS.md "Inspect and gc".
3. Licensing (step 6): GPL/LGPL sources as referrers (glibc, libstdc++ are in every Node can),
   licenses in the SBOM. Then make the GHCR packages public. **Plan written 2026-12-12 (10.3a-e
   below); propose each step before building it.**

### 10.3 Licensing, then public cans (plan, 2026-12-12)

**Goal.** Every official can carries what redistribution requires: license notices, licenses
in its SBOM, and, for copyleft parts, the corresponding source, published from the same place
as the can (GHCR). Then the GHCR packages go public, so `canx server-memory` works for anyone,
and Phase 14 (Can Hub) can start. This is a design, not legal advice: the maintainer decides
what is enough. CANS.md §8 described an earlier design (`cant pack` asking the host's dpkg/rpm,
`apt-get source`). Since 0.0.10, official cans take their system libraries from pinned Debian
snapshot packages, so the sources can come from the same snapshot, pinned the same way. §8 gets
rewritten in 10.3a.

**What the 16 recipes ship (read from their locks, 2026-12-12).**
- **Debian packages** (from `snapshot.debian.org`, pinned in `[lock.libs.<arch>]`). These come
  from three source packages: `glibc` (LGPL-2.1+ and others), `gcc-14` (GPL-3+ with the GCC
  Runtime Library Exception) and `libxcrypt` (LGPL-2.1+). They are the only copyleft binaries
  found so far.

  | Package | Cans that ship it |
  |---|---|
  | `libc6` | 12 |
  | `libgcc-s1` | 12 |
  | `libstdc++6` | 10 |
  | `libcrypt1` | 2 |

  Their `usr/share/doc/<pkg>/copyright` files are already in each can (`make.rs`). In the
  SBOM, the Debian packages have `license: None`.
- **Runtimes:**
  - **Node.js:** 20 lock entries (10 recipes × 2 architectures). The official build is recorded
    as `"MIT"`. The licenses of what Node bundles are listed in its own LICENSE file.
  - **python-build-standalone:** 4 lock entries (2 recipes × 2 architectures). The components
    it bundles and their licenses are to verify.
  - **Static upstream binaries:** 8 lock entries (4 Go programs × 2 architectures). The
    program's own license is in the can. Its Go modules are **not** recorded in the SBOM.
- **npm and PyPI dependencies:** about 820 locked packages, with their licenses already in the
  lock and the SBOM. Most are MIT, BSD, Apache-2.0 or ISC. The others:
  - MPL-2.0: `certifi`, shipped as Python source, so its source form is the shipped file;
  - "SEE LICENSE IN LICENSE": three `@modelcontextprotocol` packages, where the license file is
    fetched through `build.license`;
  - "UNKNOWN": `socksio`, to check.

**Steps** (each with tests, `dev/check.sh`, CI green and docs; part of the next release):
- [x] **10.3a Research, then CANS.md §8 rewritten.** Done 2026-12-12; findings in CANS.md
  §8:
  - The Debian sources come to about 118 MB once for all cans (`gcc-14` 97 MB).
  - GHCR has no referrers API: it returns 404, and cosign owns the fallback tag. So the
    sources go in a separate repository.
  - Making a package public is web-UI only.
  - Debian copyright files don't give an SPDX expression, so the SBOM refers to them instead.
  - Node.js bundles nothing copyleft.
  - The Go programs have no GPL modules, but 16 are MPL-2.0.
  - **The Python runtime's `_dbm` statically links Berkeley DB 6.0.19 (Sleepycat, copyleft).**

  What was researched: Each item is checked against primary
  sources:
  - **Go modules.** List each Go can's modules from its build info (`go version -m`, or our own
    ELF reader), and their licenses via deps.dev or the modules' LICENSE files. Is there any
    copyleft module? MPL-2.0 is common in HashiCorp code (`terraform-mcp-server` is MPL-2.0).
    MPL asks that recipients be told where the source is. GPL would need the module sources
    pushed too.
  - **python-build-standalone:** what it bundles, with licenses. Its docs list the components,
    and some may be GPL.
  - **Node.js:** confirm its official binary bundles nothing copyleft.
  - **Debian copyright files:** which of the shipped packages' files are machine-readable
    (DEP-5). glibc's and gcc's may not be.
  - **GHCR:**
    - whether it serves the OCI referrers API or only the tag fallback, and how that tag
      coexists with cosign 3's signature bundles on the same digest;
    - whether `mount_blob` works across repositories in the org;
    - whether making a package public is possible through the API or only in the web UI.
  - **Sizes:** the source packages (`gcc-14`'s orig tarball is large; measure it) and the total
    on GHCR. Public packages are free, but check the documented limits.
  - **The licence texts:** what the GPL-3/LGPL-2.1 "same place" rule (GPLv3 §6(d), LGPL-2.1
    §6) asks of a registry that serves both the can and its sources, and for how long the
    sources must stay available.
- [x] **10.3b Licenses in the SBOM** (`cant build`, every can). **Done 2026-12-12** (48d1c09,
  0ca52d5, e5d68cb):
  - Debian packages: the SBOM names their copyright file, `cantainer:license-file`.
  - A `cantainer:copyleft` mark, which `cant inspect` lists.
  - Go modules in `[lock.gomod]`: build info plus deps.dev, nested in the program's component.
    The real terraform recipe has 57 per architecture.
  - The python runtime's sources and linked libraries in `[lock.bundled]`: `PYTHON.json` from
    the full archive plus `downloads.json`, nested in `cpython`. The real fetch recipe has 18,
    Berkeley DB among them.

  Deviations from the steps below:
  - The copyleft mark comes from the license expression or the copyright file's text, as
    planned. Debian packages get no SPDX expression, by design (CANS.md §8).
  - The python runtime's license sources come from python-build-standalone's own metadata,
    not a list kept in cant.

  The planned steps:
  - **Debian packages:** an SPDX expression where the copyright file is DEP-5; otherwise a
    `LicenseRef` that points at the file inside the can. Either way, a conservative *copyleft*
    flag: any GPL, LGPL, AGPL, MPL or EPL text sets it, so a misread errs toward publishing
    source.
  - **Runtimes:** licenses for the runtime and what it bundles, as found in 10.3a.
  - **Go modules:** one component per module, from the binary's build info. This is generic: any
    Go binary in any can benefits.
  - **`cant inspect REF`** lists the licenses, marks the copyleft components, and says where
    their source is.
  - Tests: the copyright parser (DEP-5 and free-form) and the build-info reader, on fixtures.
- [x] **10.3c Sources, pinned and pointed to** (decided 2026-12-12: point, and bundle only if
  asked; CANS.md §8). **Done 2026-12-13** (976059e, ea2f224, 9a4bcc7 and the push check):
  - `[lock.sources]` from the snapshot's `Sources` index. The real server-memory recipe gives
    glibc and gcc-14, six files.
  - Copyleft Go modules' proxy zips. The real terraform recipe has five MPL modules.
  - Python runtime sources from `[lock.bundled]`.
  - `source-distribution` references in the SBOM.
  - `cant pull --sources`, which writes to `./NAME-VERSION-sources`.
  - `cant push` refuses a copyleft package without a source, checking every platform's build.

  Deviations:
  - **No `--source-offer`:** host-packed cans get no license data from dpkg, so they are never
    marked copyleft and the check never stops them. Add the flag when something needs it.
  - The program's own license and source for `binary` recipes moved to 10.3d.

  The planned steps:
  - **Pinning.** `cant build --lock` pins, for each shipped Debian package, its source package
    from the same snapshot: `.dsc`, orig and debian tarballs, from `Sources.xz` checked against
    `InRelease`, with URLs and SHA-256s in `[lock.sources."<src>_<version>"]`. MPL-2.0 Go
    modules are pinned at their proxy.golang.org zip URLs with the module hash. The `python`
    runtime adds Berkeley DB's and CPython's source URLs, as python-build-standalone's
    `downloads.json` pins them at the runtime's tag. Existing locks
    then show as stale, and `--lock` remakes them, which is the migration.
  - **Linking.** The can's SBOM lists each source file's URL and SHA-256 (`externalReferences`,
    `source-distribution`).
  - **`cant pull --sources REF`** downloads them and checks the hashes.
  - **`cant push` refuses** a can with copyleft components and no source reference. The way
    out is `--source-offer URL` for cans not built by `cant build` (host-packed). The offer is
    recorded in the can and checked to answer.
  - **Bundling when asked** is a documented procedure, not code yet: push the files into the
    can's GHCR package as `sources-…` tags, and point the SBOM there in the next build.
  - Tests: lock and build against the test mirror (`CANT_BUILD_DEBIAN_MIRROR`), and
    `--sources` against a local HTTP server.
- [x] **10.3d The cans CI** (`cantainer/cans`). **Done 2026-12-13** (cantainer/cans#8, merged;
  all 16 cans relocked on 0.0.32, pushed and signed; 13 reviewed license exceptions):
  - recipes relocked on the new release;
  - a weekly check that every published can's source URLs answer with the right hash (red =
    bundle that source, CANS.md §8);
  - **the program's own license and source, for `binary` recipes.** Found in 10.3c:
    `terraform-mcp-server` is itself MPL-2.0. The `binary` preset records only the program's
    LICENSE file, with no expression and no source. Proposed: optional `[build]` fields for
    the program's SPDX license and its source archive (pinned in the lock). The gate then
    requires the source when that license is copyleft.
  - a license gate: a PR fails on an unknown or non-redistributable license unless the
    Canfile names a reviewed override, with a reason;

  `socksio`'s "UNKNOWN" is settled there.
- [x] **10.3e Public:** **Done 2026-12-13**: the maintainer made the 16 packages public (the
  hand-packed `grep` and `git` stay private, 10.5); after each push the cans CI pulls and runs
  the can through `canx` without a token (cantainer/cans#9); `server-memory` checked by hand
  the same way. The planned items:
  - the maintainer switches the 16 GHCR packages to public, in the UI
    if the API can't (10.3a);
  - a CI job pulls and runs a can **without a token**;
  - the docs drop "private": `canx.md`, the MCP page, the comparisons ("the official cans are
    private"), the README and CLAUDE.md;
  - then 10.4 (the MCP docs, demo, README, 0.1.0) and Phase 14.

**Decisions for the maintainer (at 10.3a's review).**
1. ~~Where sources live~~ **Decided 2026-12-12: point to them** (snapshot.debian.org,
   proxy.golang.org) with URLs and hashes in the SBOM. Bundle into the can's own package only
   if asked, or if a URL stops answering.
2. **Decided 2026-12-12:** point to sources for every Debian package in a can, not only those
   flagged copyleft.
3. Go modules are recorded in any case. MPL-2.0 ones are pointed to (follows from 1).
4. ~~Berkeley DB in `_dbm`~~ **Decided 2026-12-12: keep `_dbm`, and point to BDB's source**
   (the URL and SHA-256 that python-build-standalone pins), with CPython's source alongside.
5. **Decided 2026-12-12:** the license gate fails on "UNKNOWN", "SEE LICENSE IN…" and any
   license not on a known list, unless the Canfile records a reviewed exception with a reason;
   the maintainer reviews each one in the PR.

(Phase 10, continued.)

4. `docs/MCP.md`, the demo (an agent tries to read `~/.ssh` through an MCP can and fails),
   README, 0.1.0 (step 7). Then the community pieces: a can directory with label cards, the
   "add a can" contributor guide, the "break the can" challenge.

### 10.5 Debian programs as recipes (plan, 2026-12-13; **deferred by the maintainer, 2026-12-13**)

**Deferred (maintainer, 2026-12-13: too much work for now).** The hand-packed `grep` and `git`
cans stay private and unrefreshed. Conclusions reached before deferring, for when it's picked up:
- Make it "Debian packages in a recipe": the main program for `binary`, and additions to any
  preset (`debs = ["git"]`). Then `mcp-server-git` can carry its own git and point GitPython
  at it, which removes 6.8's `cant-launch` change (granting a host program's libraries).
- No `deb_extra` until a recipe needs one. git reads the host's trust store (a label question,
  to verify on fedora:42) rather than shipping certificates; its helpers are in `git` itself.
- The git can starts with local repositories and HTTPS. SSH waits until one can execs another
  cleanly (ssh as its own cant, never `~/.ssh` in git's label).
- Official cans stay MCP-first; jq and ripgrep don't need this (static upstream binaries,
  plain `binary` recipes); more programs belong in Can Hub (Phase 14).
- Separately, and not deferred with this: a scheduled snapshot bump in the cans repo (move
  `base`, relock, open a PR), since every public can's libc is frozen at its snapshot.
  **Done 2026-12-15** (cantainer/cans#17, #24, #25): `bump-base.yml` every Tuesday runs
  `ci/bump-base.py` (sets `[build] base`, relocks a copy, takes back only the Debian tables,
  writes nothing when no Debian version moved) and opens the PR as the `cantainer-bot` App, so
  its CI runs. The first, #25 (snapshot 20261215T000000Z), fixed 31 known advisories.

**Why.** Recipes take a program from npm, PyPI or an upstream release archive (`binary`). Many
programs have none of these: GNU grep, git, jq's distro builds, coreutils ship source only.
`cant pack` still packs any program on the machine (getting-started/first-can.md), but that
can depends on the packing machine: it doesn't rebuild to the same digest, and no source is
pinned. That's why `ghcr.io/cantainer/grep:3.11` and `git:2.56.1` (packed by hand on
2026-11-16) can't be refreshed by the cans CI. Most of what's needed exists already:
`cant build` downloads, checks and pins Debian packages for system libraries, with their
source packages (`debian.rs`, 5.1 and 10.3c). This step takes the program itself from the same
snapshot.

**The Canfile** (`docs/reference/canfile.md` §3.2, §5):

```toml
name = "grep"
version = "3.11"                 # upstream version; the lock checks Debian's matches
[build]
runtime = "binary"
deb = "grep"                     # a binary package of the base's suite (a fourth source)
run = "usr/bin/grep"             # a path inside the package
# include = ["usr/lib/git-core"] # more of the package, as for archives
# base = "debian:trixie@…"       # which snapshot: also what moves the version
```

- `deb` is one source among `npm`, `pypi`, `url` (exactly one), with `runtime = "binary"`.
  No `arch` table: Debian's `amd64`/`arm64` are the OCI names.
- **Version.** Debian's version (`1:2.47.3-1+deb13u1`) is set by the snapshot, not the
  Canfile. `--lock` refuses when its upstream part (epoch and revision dropped) isn't
  `version`, so moving `base` to a newer snapshot shows up as a version change in review.
  `version` stays what the tags say (`3.11`), and the Debian version goes into the lock and a
  label annotation.

**What `--lock` and a build do.**
1. `--lock`: look `deb` up in the snapshot's `Packages` index (already read for libraries,
   checked against `InRelease`), pin it in `[lock.source.<arch>]` with its Debian version and
   source package, unpack it, check `run` is an ELF for the architecture, and resolve its
   library closure from the snapshot as today. Its source package joins `[lock.sources]` like
   every library's, so `cant push` accepts a GPL program without `spdx` or `source_url`.
2. Build: unpack exactly the pinned package with `deb.rs`'s rules (regular files only, links
   followed inside the package, merged `/usr`), keep `run`, `include` and the package's
   `usr/share/doc/<pkg>/copyright`; strip; libraries from the sysroot as today.
3. Only ELF dependencies are followed, never Debian's `Depends`. What a program needs at
   runtime that isn't a library (helpers, data, scripts' interpreters, certificates) comes
   through `include`, or through extra packages (`deb_extra = ["openssh-client"]`: an open
   question below). That keeps cans small and their contents explicit.
4. SBOM: the package is the program's component, with its copyright file and copyleft mark
   (10.3b's Debian rules) and its source pointer.

**Fedora and other distributions.** The can carries its own loader and libraries, so it runs
anywhere `cant` does (checked today by cantainer's `cans-*` jobs). What a Debian program adds
is Debian's built-in paths, which a recipe must handle and test:
- data under `/usr/share/<pkg>` and helpers under `/usr/lib/<pkg>`: point the program at its
  copy in the can through `env.set` with `$CAN` (manifest.md: `GIT_EXEC_PATH =
  "$CAN/…/usr/lib/git-core"`), or `entrypoint.args`;
- certificates: Debian's libcurl/OpenSSL look for `/etc/ssl/certs/ca-certificates.crt`, which
  Fedora doesn't have under that name (to verify on fedora:42); the recipe sets the
  program's CA variable or ships `ca-certificates` (open question);
- locales: Debian's paths; without them a program falls back to the C locale.

**Steps** (tests, `dev/check.sh`, CI, docs, part of the next release):
- [ ] **10.5a `deb` source in `cant build`.** Canfile field and validation; lock and stage in
  `binary.rs` reusing `debian.rs`'s index, pins and unpacking; the version check; SBOM entry.
  Tests against the test mirror (`CANT_BUILD_DEBIAN_MIRROR`): lock, build, reproducible
  digest, a version mismatch, a missing package, a `run` that isn't in the package or isn't
  ELF, `include`, and the source pin. Docs: canfile.md §3.2, §5 `binary`, an example (§7).
- [ ] **10.5b A Fedora test in the cans CI.** Each can's `[test]` runs today on Ubuntu runners
  only; add a job that runs it in `fedora:42` (both architectures), for every recipe, not only
  `deb` ones.
- [ ] **10.5c Recipes:** `grep` first (no helpers, no network), then `git` (`GIT_EXEC_PATH`,
  templates, `ssh` for SSH remotes, HTTPS certificates; the `git config` limitation in
  CANS.md §14 stays documented). Both tested on Ubuntu and Fedora before publishing, with
  labels matching the built-in `grep` and `git` cants. The old hand-packed tags are then
  replaced by the recipes' builds (same repositories, new digests).

**Open questions for the maintainer.**
1. Extra packages in one can (`deb_extra`), for git's `ssh` and certificates, or one package
   per can, with `ssh` as its own can that git's label lets it `exec`.
2. Whether `mcp-server-git` (6.8, decided 2026-12-02: the host's git) could use the git can
   instead, once it exists.
3. Which non-MCP cans to publish beyond grep and git (jq, ripgrep, coreutils), or keep the
   cans repo MCP-first and add these as examples.

## Phase 11: `canx`, and `cant` through npm and PyPI (maintainer, 2026-12-06; runs before Phases 7-8)

**Goal.** `canx REF`, `npx -y … canx REF` and `uvx canx REF` all run the same static `cant`
binary with the same guarantees: run a signed can on demand, as conveniently as `npx`/`uvx`,
without their run-anything model. "By default, you can't" holds for `canx` too.

**Facts checked 2026-12-06.**
- Names: npm `canx` is **taken** (an abandoned 2019 package, "permission management", 2 versions,
  no `bin`, ~30 downloads a month). npm `cantainer`, the `@cantainer` scope, and PyPI `canx`
  and `cantainer` are free. No distribution ships a `canx` command (Debian sources, repology,
  Homebrew), so `/usr/bin/canx` collides with nothing.
- npm Trusted Publishing: GitHub Actions OIDC (`id-token: write`), npm CLI ≥ 11.5.1, Node ≥
  22.14; the package must exist before a trusted publisher can be set (or be created by staged
  publishing and approved by a maintainer); `repository.url` must match; a new configuration
  expires unless used within 48 hours; provenance is automatic with trusted publishing.
- PyPI Trusted Publishing: a *pending publisher* creates the project on first publish (it does
  not reserve the name until then); `pypa/gh-action-pypi-publish` ≥ 1.11 uploads PEP 740
  attestations by default.
- How others ship native tools: esbuild, Biome and Turbo use per-platform npm packages selected
  by `optionalDependencies` with `os`/`cpu` and a small JS launcher (esbuild also has a
  `postinstall`, which we won't); Ruff and uv put the native binary straight into the wheel's
  `.data/scripts/`, so pip/uv install it as the command itself, with no Python launcher.
- Signing and approval (CANS.md §4-5, Phase 10.1) are **designed, not built**: `cant run REF`
  refuses a registry reference that the user didn't `cant pull` ("cans from registries aren't
  signed yet"). `sigstore-verify` is now 0.18.0 (MSRV 1.86 ≤ ours, 1.88). The GHCR cans are
  **private** until licensing (Phase 10.3).

**Consequences.**
1. `canx`'s pull-on-demand needs signing, trust policy and approval first. So this phase does
   Phase 10.1 (and `cant inspect REF` from 10.2) as its own first steps. Until they're done,
   `canx` runs only what `cant pull` already put in the store, exactly as `cant run` does today.
2. Public use (`canx server-memory` for anyone) also needs the GHCR cans public, i.e. Phase 10.3
   licensing. Docs won't promise public cans before that.
3. On Ubuntu ≥ 24.04, a `cant` from npm or pip is user-writable, so it can't get the AppArmor
   `userns` profile (`cant setup apparmor` already refuses such paths): no network namespace,
   so no host allow lists and no read-only package trees there. `canx` refuses such cans with a
   message naming the fix (the `.deb`), instead of quietly running them with ports only.

**Design.**
- *One binary, dispatched on `argv[0]`.* `canx` is `cant` under another name: the native
  channels install a symlink (`/usr/bin/canx -> cant`; AppArmor matches the resolved path, so the
  profile covers both), the tarball and image carry the symlink, Homebrew `bin.install_symlink`,
  the AUR the same. `canx ARGS` is exactly `cant x ARGS` (a new `cant x` subcommand, also usable
  directly), so there is one code path and `cant` keeps every existing behavior.
- *`canx [OPTIONS] REF [ARGS...]`*, options shared with `cant run` where they apply: `--explain`,
  `--grant`, `--allow-host`, `--allow-loopback`, `--version`, `--help`, plus `--offline`,
  `--refresh`, `--allow-ports-only` (below). Everything `canx` prints goes to stderr; stdout and
  stdin belong to the program (MCP stdio).
- *Lifecycle:* resolve REF → look in the store (no separate cache) → pull what's missing with
  the existing registry code (auth, resumable concurrent pulls, dedup) → verify the signature and
  the signer against the trust policy → build the effective policy → check the approval → launch
  with the existing runtime (`exec`, or the supervisor for watched/allow-list cans), passing the
  exit status and signals through as `cant run` does.
- *References and tags.* Digests (`@sha256:…`) never touch the network once stored. A tag is
  resolved on first use and **pinned locally** (recorded beside the approval); later runs use
  the pinned digest, offline included, until `--refresh` (or `cant pull`) re-resolves it. A
  refreshed digest that asks for more rights (files, network, env, exec, unix sockets) doesn't
  run until approved again: never a silent upgrade to more permissions.
- *Short names.* `canx NAME` (no `/`, no `.`) means `ghcr.io/cantainer/NAME:latest`, one
  namespace defined in `cant` and in the trust policy, never searched across registries (no
  dependency confusion). Fully qualified references always work. A short name goes through the
  same signature check and approval as any other reference.
- *Trust policy* (CANS.md §4): `policy.toml` with `require` as the default; the built-in entry
  trusts `ghcr.io/cantainer/*` signed by `cantainer/cans`'s workflow identity (keyless, GitHub
  OIDC issuer). The signer is checked, not just the presence of a signature. Unsigned or
  untrusted → refused (125), naming the reference, the signer found and the policy entry.
- *Approval* (CANS.md §5): stored under `~/.config/cantainer/approvals/` (protected), bound to
  repository, signer identity, digest and the canonical effective capabilities; prompt on
  `/dev/tty` only, never stdin; no terminal → exit 125 with "approve once: `cant approve REF`";
  `--approve-if-within NAME` for agents and CI; protected paths can't be approved. For MCP,
  the user approves once in a terminal and the client config then just runs `canx REF`.
- *Fail closed.* For `canx`, a requested restriction that can't be enforced refuses to run: an
  allow list without namespaces exits 125 unless the user passes `--allow-ports-only` (named for
  what it gives up). `cant run`'s warn-and-limit-ports behavior stays as it is.
- *Credentials.* Registry credentials stay in `cant`: the program's environment is built from
  the manifest's `[env]`, which never includes `CANT_REGISTRY_*`, and the Docker config is a
  protected path; tested.
- *npm* (name decision below): a main package with `bin: { canx, cant }` pointing to a small JS
  launcher, and two platform packages (`linux-x64`, `linux-arm64`) with `os`/`cpu`, each holding
  the release's static binary, unpacked byte for byte from the release tarball (checked against
  the signed `SHA256SUMS`). Exact-version `optionalDependencies`, no dependencies, no lifecycle
  scripts, no downloads. The launcher (~40 lines, Node built-ins only) resolves the platform
  package, `spawn`s the binary with `argv0` set to `canx` or `cant`, `stdio: "inherit"` (fds go
  straight through, so MCP stdio is untouched) and no shell; it forwards SIGINT/SIGTERM/SIGHUP
  and exits with the child's status or re-raises its signal. Other platforms: a clear "cant runs
  on Linux only" error. Published with `npm publish --provenance` by trusted publishing,
  platform packages first, each step skipped if that version already exists (retries are safe).
  Prereleases go to the `next` dist-tag.
- *PyPI:* wheels written by a script from the same tarballs (no maturin, no compiling): the
  binary as `canx-VERSION.data/scripts/canx`, installed as the command itself, as Ruff does (no
  Python launcher, nothing between the MCP client and the program). `cant` is a 10-line console
  script that `os.execv`s that binary with `argv[0] = "cant"`, so the 11 MB binary isn't stored
  twice. Tags `py3-none-manylinux_2_17_{x86_64,aarch64}.manylinux2014_….musllinux_1_1_…` (the
  binary is static); PEP 440 versions (`0.1.0-rc.1` → `0.1.0rc1`); reproducible (fixed
  timestamps, sorted entries). Published with `pypa/gh-action-pypi-publish` (pinned by SHA)
  through a pending publisher; attestations on by default; `skip-existing` for retries.
- *Release integration:* one tag, one version, built once. New steps in `release.yml`'s gated
  `publish` job, after the GitHub release: `packaging/npm.sh` and `packaging/wheels.sh` build
  from `dist/`, a check compares each packaged binary with the tarball's byte for byte and
  installs the npm package and the wheels in Ubuntu and Fedora containers (`npx`, `pipx`, `uvx`,
  `--version`, an MCP handshake against a local registry) before anything is published.
  `channels.yml` gains the two channels; `dev/release.sh` and RELEASING.md cover them.

**Steps** (each with tests, `dev/check.sh`, CI green, and docs as it lands; propose the details
of each before building it):
- [ ] 11.0 Decisions (below), and the maintainer's one-time setup: npm org/name, PyPI pending
  publishers, the `npm` and `pypi` GitHub environments.
- [x] 11.1 (done 2026-12-06: 587d5ed, c512c87, 1ba3318 and the docs) `cant x` / `canx` dispatch on `argv[0]`, the options above, store-only (no pulling
  yet), stderr-only output; symlinks in `.deb`, `.rpm`, tarball, image, Homebrew, AUR;
  completions and man page for `canx`. Shippable alone.
- [x] 11.2 Signing (= Phase 10.1, part 1): cosign keyless in `cantainer/cans` (bundle as an
  OCI referrer of the index, the tag fallback GHCR needs); verification in `cant` with
  `sigstore-verify` (interop-tested against cosign's bundles), `policy.toml`, `cant pull`
  verifies, `cant inspect REF` shows the signer. Done 2026-12-06 in `cant` (cb5d1f2, cdf7c1e,
  cbf3abf and the docs): ring crypto provider instead of aws-lc-rs; verified at pull, the
  record checked at run; key signatures need Rekor (library limit, no offline key tests:
  the key test is a network test). The cans CI signing follows with 0.0.24.
- [x] 11.3 Approval (= Phase 10.1, part 2): approval store, `/dev/tty` prompt, `cant approve` /
  `revoke`, the difference on update, `--approve-if-within`, exit 125 without a terminal. Done
  2026-12-06 for 0.0.25 (76cf9d6, a4be012, 5879a0d; the XDG protected-path fix it needs in
  65d1864). Approvals keep the newest approved can's rights;
  no `max_closure_age_days` until Phase 7.
- [x] 11.4 `canx` pulls on demand (only now): tag pinning, `--refresh`, `--offline`, short
  names, fail-closed allow lists with `--allow-ports-only`; `cant run REF` gets the same
  verified pull, and the "pull it yourself" rule goes. Done 2026-12-06 for 0.0.25 (5bed1a9); concurrent
  pulls of one can were broken (shared staging files) and now take turns (flock);
  `CANT_REGISTRY_*` is never passed to a cant.
- [x] 11.4b **Next (maintainer, 2026-12-06): `--approve-if-within` takes only protected
  policies.** In 0.0.25 it takes any path, so an agent (even one inside a cant that may write
  the project) can write a lenient policy (`network = "any"`) and pass it, skipping the
  approval for everything but protected paths: the injected prompt that wants the install
  argues for the wider envelope too. Fix: `--approve-if-within NAME` reads only
  `~/.config/cantainer/approve/NAME.toml` or `/etc/cantainer/approve/NAME.toml` (both
  protected); a path is refused. Tests: a policy in the project directory is refused, a named
  one works, inside a cant too. Docs: USING-CANS.md, AGENTS.md (the MCP config example),
  SECURITY.md, stating plainly that approval separates the user from a *sandboxed* agent only:
  an agent running as the user (outside any cant) can run `cant approve` or edit the approvals.
  Ships as the next minor release (0.0.26). Done 2026-12-07 (0d87e89): names only, a path is
  refused with a hint, the file is found before any pull; the lookup follows `XDG_CONFIG_HOME`
  like approvals and trust (a nested run gains nothing, ARCHITECTURE.md). Coverage 94.89% -> 94.91%.
- [x] 11.5 npm packages, launcher and publishing (dry run in CI until the maintainer enables it).
  Done 2026-12-07 (910b46f, 3bdfe92, CI and release steps, docs): `@cantainer/canx` +
  `-linux-x64`/`-arm64`; launcher tests cover every line; CI installs and uses the packages on
  both architectures and in Fedora 42 and Debian, dry-run publish. Decided 2026-12-07: the
  launcher puts the binary's directory first on `PATH` (nested cants work); the first versions
  are 0.0.0 placeholders the maintainer publishes by hand (RELEASING.md "npm"), then trusted
  publishers (added 2026-12-07; the `NPM_PUBLISH` gate was removed then, the `release`
  environment's approval is the gate).
- [x] 11.5b **Done 2026-12-07** (`cant install`; deviations: the launcher version warning was
  dropped, see ARCHITECTURE.md "cant install"; `--dir` must exist unless it is the default
  `~/.local/bin`). npm and PyPI as install channels (maintainer, 2026-12-07). Running every
  command through the Node launcher puts a Node process between an MCP client and the server
  (what the `canx` section of ARCHITECTURE.md rejected for a wrapper), costs a Node start per
  run, and can never get the AppArmor profile: on Ubuntu ≥ 24.04 a binary in `node_modules` (or
  any user-writable directory) can't have host allow lists enforced. So the primary path
  becomes an explicit install, as Claude Code's `claude install`:
  - **`cant install [--dir DIR] [--system]`**, a subcommand of the Rust binary, so npm, PyPI
    and the tarball share it and its tests. It copies the running binary (`current_exe`; for
    npm, the platform package's file that npm already checked against its integrity hash) to
    `~/.local/bin/cant` (default; `--dir` to choose) and makes `canx -> cant` next to it,
    atomically (write beside, `rename`), replacing an older copy; it says where it went and
    whether that directory is on PATH. Never a `postinstall` script, never a download.
  - **`--system`**: installs to root-owned `/usr/local/bin` and loads the AppArmor profile
    (the `.deb`'s `packaging/apparmor/cant`, through the existing `cant setup apparmor` path),
    so host allow lists are enforced on Ubuntu. Needs root: run as `sudo cant install
    --system` (or `sudo "$(command -v cant)" …` from npm); `cant` never calls sudo itself.
    Refuses a target directory a non-root user can write.
  - **The launcher stays**, documented as "try it without installing" (`npx -y
    @cantainer/canx REF`), with its limits; `npx @cantainer/canx install` and `pipx install
    canx && cant install` lead the docs. MCP configs use `"command": "canx"`.
  - **Updates**: `cant install` replaces an older copy (and refuses a downgrade without
    `--force`); the launcher warns on stderr when its package is newer than the installed
    `cant` on PATH. No self-update (a separate decision).
  - **PyPI (11.6)** follows the same model: the wheel already installs the binary itself as the
    command, so `cant install` matters there only for `--system` and a stable location outside
    the tool's virtual environment.
  - Tests: install to a temp dir (copy, symlink, replace, downgrade refused, not on PATH note),
    `--system` refusals without root and for a user-writable directory; the AppArmor load is
    tested in CI's `apparmor` job; npm-test.sh runs `npx … install --dir` and then the
    installed binary. Docs: INSTALL.md (npm and PyPI sections lead with install), AGENTS.md
    and USING-CANS.md MCP configs (`canx`), ARCHITECTURE.md (the launcher becomes the
    fallback), CHANGELOG. Ships in 0.0.26, before 11.6. Propose the details before building.
- [x] 11.6 PyPI wheels and publishing. **Done 2026-12-07** (`packaging/wheels.py`,
  `wheels-test.sh`, CI `pypi`/`pypi-arm64`, release.yml/channels.yml steps; shim and builder
  100% line and branch coverage). Added to the design: a `py3-none-any` fallback wheel that
  refuses with 125. Decided with the maintainer: only `canx` on PyPI (a workflow can be pending
  for one project only; `cantainer` can be taken later), no TestPyPI run (ziglang ships the same
  mixed tags), PyPI is the last step of the release job. Pending publisher for `canx` set up.
- [ ] 11.7 Docs: README (one table row per channel, MCP configs for native, npm and uvx),
  INSTALL.md (what npm/pip installs give up on Ubuntu, WSL 2 notes, macOS needs a Linux VM),
  USING-CANS.md, SECURITY.md (trust policy, approvals, fail closed), RELEASING.md (first-time
  registry steps), ARCHITECTURE.md (decisions below, with rejected alternatives), CHANGELOG; the
  glossary: Cantainer (project), `cant` (management CLI), `canx` (verified on-demand runs), a
  cant (a sandboxed executable), a can (the artifact), a Canfile (its recipe).

**Tests.** `cant` unchanged (the existing suites); `canx` parsing, forwarding, help, version,
exit codes and signals; store hits, offline runs, a missing can, two concurrent first runs;
unsigned, wrong signer, tampered blob, bad signature, more rights after `--refresh`, a moved
tag, attenuation for nested cants, protected paths, allow lists with and without namespaces,
no terminal for approval, registry credentials not visible to the program; packaged binaries
equal the release's, npm/npx/pipx/uvx installs on x86_64 and arm64, an unsupported platform,
the same version everywhere; MCP `initialize` + `tools/list` through `canx` for server-memory
(state, no network), server-time (nothing), server-filesystem (argument grants) and
github-mcp-server or context7 (allow list), with progress shown only on stderr. The registry
tests use the local registry and key-based signatures; keyless signing is tested in the cans CI.

**Rejected.** Pull-and-run before signatures exist (an unsigned remote run with a convenient
face); a JS or Python reimplementation of anything beyond starting the binary; a `postinstall`
that downloads or links the binary (scripts are often disabled, and it's a download from a URL
at install time); two copies of the binary in the wheel; auto-approving a refreshed digest whose
rights grew; resolving short names across several registries; letting an npm/pip-installed
`cant` ask for the AppArmor exemption.

**Decided 2026-12-06 (maintainer):** npm `@cantainer/canx` now and a transfer request for
`canx` to npm support (alias if granted); this phase before Phases 7 and 8; no hand-off to
`/usr/bin/cant` (point to the `.deb`); PyPI also reserves `cantainer` (an empty project pointing
to `canx`).

**Decisions as proposed (for 11.0).**
1. npm name, since `canx` is taken: `@cantainer/canx` (`npx -y @cantainer/canx REF`; needs a
   free npm org "cantainer") now, and ask npm support to transfer the abandoned `canx`, then
   publish `canx` as a thin alias if granted. Alternative: unscoped `cantainer`
   (`npx -y -p cantainer canx REF`).
2. Order: this phase before Phases 7-8 (it pulls Phase 10.1 forward), or after them.
3. Whether a user-writable `canx` (npm/pip) may hand off to a root-owned `/usr/bin/cant` of the
   same version when one exists, to get the AppArmor profile on Ubuntu. Recommended: no for now
   (a second binary in the trust path; the message points to the `.deb` instead).
4. PyPI also reserves `cantainer` (an empty project pointing to `canx`), or not.

## Phase 12: macOS (maintainer, 2026-12-06: a separate phase; research first)

**Why.** Most people who put `npx`/`uvx` in an MCP client config are on macOS (Claude Desktop,
Claude Code, Cursor), where `cant` doesn't run: today the docs say "use a Linux VM". Without a
macOS answer, Phase 11's npm and PyPI channels mostly reach people who get an error. This phase
lifts CLAUDE.md's "Linux only at runtime" constraint, so the maintainer decides after the spike.

**Route: native (maintainer, 2026-12-16: "No vms. Not an option").** Running Linux cans in a VM
(Virtualization.framework, libkrun, Apple's Containerization) was the earlier recommendation and is
rejected (ARCHITECTURE.md). macOS gets its own enforcement from Seatbelt (`sandbox-exec`
profiles generated from the same `Rights`), and cans gain darwin builds. The spike's results and
recommendation are in [design/research/MACOS.md](research/MACOS.md).

**Steps:**
- [x] 12.1 Spike, native route (#35): Seatbelt against the Linux guarantees, nesting, network
  through `cant-proxy`, darwin cans (Go, Node, Python), signing from Linux, process behaviour,
  distribution. Done 2026-12-16: [design/research/MACOS.md](research/MACOS.md) recommends go on
  Apple silicon (minimum macOS 14), with nested cants keeping the parent's profile (Seatbelt
  doesn't stack), stdio files granted by path, and host allow lists enforced on every Mac.
- [x] 12.2 Decision with the maintainer (route, minimum macOS, what changes in CLAUDE.md's
  constraints), then a design and step plan here, proposed before building.
  Decided so far (maintainer, 2026-12-16): the profile is applied **in-process through
  libsystem_sandbox** (`sandbox_check`, `sandbox_init_with_parameters`, `sandbox_free_error`, one
  documented unsafe shim; MACOS.md §8), not by chaining `/usr/bin/sandbox-exec`; and a cache of
  compiled profiles is a step of this phase (12.9); **Apple silicon only, no Intel**; **minimum
  macOS 14**. Done 2026-12-16.
- [x] 12.3 Then Phase 11's npm and PyPI packages gain a `darwin-arm64` package (no `darwin-x64`:
  Apple silicon only). Done 2026-12-17, released in 0.0.45: `@cantainer/canx-darwin-arm64` (its
  0.0.0 placeholder and trusted publishers set up by the maintainer) and a `macosx_14_0_arm64`
  `canx` wheel, each the release's darwin binary byte for byte; `macos.yml` installs and uses
  both (npm, npx, pip, pipx, uv); `NPM_PLATFORMS`/`PYPI_PLATFORMS` limit builds to the tarballs
  at hand, and releases before 0.0.45 re-publish Linux only. npm showed its first staged
  publishes for two packages before they went live by themselves.

**Proposed steps after 12.2** (each planned and approved before it's built; order may change):
- [x] 12.4 (#137, done 2026-12-16) **Launch on macOS:** `cant-launch` darwin backend. An SBPL profile generated from
  `Rights` (resolved paths, protected paths, powerbox grants, `exec` targets, a reviewed
  `mach-lookup` list); the shim (refuse when `sandbox_check` says already sandboxed); stdio files
  granted by path; `cant run` of manifests (system programs as cants), `--explain`, denial messages.
- [x] 12.5 (#138, done 2026-12-17) **Network on macOS:** `cant-proxy` beside the cant, the profile allowing only its port;
  allow lists, `--allow-host`, `--allow-loopback`, upstream proxies; `network = false` and `true`.
- [x] 12.6 (#139, done 2026-12-17) **Cans on macOS:** store, pull, signature and trust policy, approval prompt, `canx`,
  `inspect`, `gc`, `rm`, `scan` (the Linux-only code paths, made portable).
- [x] 12.7 (#140, done 2026-12-17) **Darwin cans:** (`cant pack` of a Mach-O on a Mac and the `darwin/arm64` platform landed in 12.6) `darwin/arm64` in the can format (spec §2.1, §4.5), `cant build --platform darwin/arm64` on
  Linux for Canfiles with `[build.darwin]` (binary archives, nodejs.org and python-build-standalone runtimes, no system libraries,
  binaries never stripped or re-signed; signed arm64 Mach-O checked at build time), SBOM platform, `cant merge` with three
  platforms (manifests equal apart from `[pack]`; decisions 2026-12-17 in ARCHITECTURE.md).
- [x] 12.8 (#141) **CI:** cantainer's tests on a macOS arm64 runner; the cans CI builds darwin variants and
  tests them there (through `canx` too). A can with a darwin build is refused by `cant` 0.0.44
  and earlier (its platforms' `[pack]` differ): the cans CI and users need 0.0.45 first, so
  darwin variants are published only after that release. Plan approved 2026-12-17 (decisions:
  release 0.0.45 first with a darwin binary and setup-cant on macOS; every recipe whose darwin
  build passes; darwin reports too): Part 1 cantainer (darwin tarball in releases), Part 2
  setup-cant on macOS runners, Part 3 the cans CI (darwin build row on Linux, test and reports
  rows on macos-15, zot instead of Docker, osv on macOS).
  **Done 2026-12-17:** 0.0.45 released (darwin tarball, setup-cant v0.0.45 on macOS); cans#38,
  #39 (on 0.0.45), #40, #42 merged. All 19 recipes build for darwin/arm64 on Linux and are tested
  on macOS in one job (`test-darwin`, recipes side by side, qwen3 alone; macOS runners are
  scarce) and published as three-platform cans, signed, with darwin reports (`reports-darwin`:
  gitleaks and osv). Verified on a Mac with `cant` 0.0.45 from npm, no token: server-memory,
  github-mcp-server and mcp-server-fetch pull signed with their darwin reports and answer MCP
  through `canx`. Decisions on the way (maintainer, 2026-12-17): qwen3's speed check once, on the
  direct run (cans#40; noise on slow macOS runners failed a run); **GuardDog Linux-only** (cans#42:
  on macOS it starts a sandbox of its own, which a program already in a cant's Seatbelt sandbox
  may not, "Sandbox initialization failed: Operation not permitted"; a cantainer limit to look
  into: a program that sandboxes itself can't run in a macOS cant); no macOS runner never
  holds back publishing (cans#41: the Linux-only cans go out, `retry-macos.yml` re-runs the
  macOS job after a growing wait and then publishes the full cans under the same tags; the
  macOS test job stops at its first failure).
- [x] 12.9 (#142) **Compiled-profile cache** (maintainer, 2026-12-16): `sandbox_compile_string` +
  `sandbox_apply` with compiled profiles kept in the protected store, keyed by the macOS build and
  the profile's digest; a run whose profile isn't cached compiles as usual. Measured before and
  after (target: the 5-13 ms compile gone on a hit).
  **Done 2026-12-18** (plan approved 2026-12-18 with decisions A-D as recommended: WebKit's
  private struct with a shape check and the macOS build in the key; the whole profile, paths
  included, as the key; `CANT_PROFILE_CACHE=0`; `<data>/cantainer/profiles`). `cant run cat`:
  13.5 ms -> 5.1 ms on a hit. Deviation: the data directory is read-only protected (cants read
  the store), so `profiles/` became a secret path of its own on macOS. ARCHITECTURE.md
  "Compiled Seatbelt profiles are cached".
- [x] 12.10 (#143) **`cant lint` on macOS** from Seatbelt's own reports (`with report`, the refusal log),
  in place of ptrace. **Done 2026-12-19** (plan approved 2026-12-19; decisions: `log stream`
  with a per-run tag, markers before and after, macOS services and other operations listed,
  dyld's probes left out, an administrator account needed): the same command, text, SARIF and
  stored report as on Linux; the proxy's decisions on macOS reach lint too; symlink grants
  are no longer judged (ARCHITECTURE.md "Label lint on macOS").
- [x] 12.11 (#144) **Docs and security:** install and usage on macOS, SECURITY.md's macOS guarantees and
  limits (nested cants keep the parent's profile; unsupported Apple API), CLAUDE.md's constraints.
  **Done 2026-12-18** (plan approved 2026-12-18; decisions: Homebrew reaches the tap with 0.0.46;
  site title stays about Linux; comparisons change only Cantainer's facts): "Cantainer on a Mac"
  (docs/getting-started/macos.md, every command checked on a Mac), SECURITY.md and the security
  page's trust and foreign-sandbox notes, README, index, FAQ, requirements, install, MCP,
  development, CI guide, releases and six comparison pages corrected; `packaging/homebrew.sh`
  writes the darwin formula (arm64, macOS 14+; `brew audit --strict` clean), tested by
  `packaging/homebrew-test.sh` (text in ci.yml, a local-tap install in macos.yml). Found on the
  way: Homebrew 7 trusts a third-party formula only when named in full on install/upgrade, so
  the docs give `brew trust --formula cantainer/tap/cantainer` for plain `brew upgrade`.
- [x] 12.12 (#156) **Watched cants on macOS:** the supervisor, sessions and `cant
  diff/revert/keep/log` for cants that write the project directory (`git`, `cargo`,
  `agent-sh`); 12.4 refused them on macOS. **Done 2026-12-19** (plan approved 2026-12-19;
  decisions: leftovers by sandbox membership, `sandbox_check` with a per-run member file and
  `/bin/ps`, no new unsafe function; revert one name at a time with `O_NOFOLLOW`; names
  matched as the disk folds them; the built-in labels' macOS paths): the supervisor finds and
  stops what a cant left running however it detached; the session's supervisor is recognised
  by `ps`'s start time; `cant revert` works; `.ENVRC` is seen as `.envrc`. Found on the way:
  `sandbox_check` refuses a path that doesn't exist whatever the profile says, so the member
  is a real empty file. Follow-up: Apple's `/usr/bin/git` shim prints "couldn't create cache
  file" in a cant (xcrun's cache needs the `com.apple.bsd.dirhelper` service, which labels
  can't grant; the commands work, Homebrew's git is unaffected); with an Xcode.app selected
  (GitHub's runners), the shim also stats that Xcode's Info.plist and runs its `xcodebuild`
  from a versioned path, so Apple's git doesn't run in a cant there (docs say so). A manifest's bare program name resolves only in `SYSTEM_BIN_DIRS` (`/usr/local/bin`,
  `/usr/bin`, `/bin`, sbin), so Homebrew's `/opt/homebrew/bin` isn't searched. Adding it was
  tried (maintainer left it to Claude, 2026-12-19) and reverted: Homebrew's programs link
  their own libraries (`/opt/homebrew/opt/pcre2/lib/…` for git), and on macOS `cant` doesn't
  grant a program's libraries yet (no Mach-O counterpart of the ELF closure), so dyld is
  refused and the built-in git would get worse than Apple's. Follow-up, before searching
  `/opt/homebrew/bin`: read a host program's Mach-O load commands (`LC_LOAD_DYLIB`, with
  `@rpath`, `@loader_path`, `@executable_path`) and grant its libraries outside the shared
  cache, as the Linux builder does for ELF. That also makes Homebrew programs (`jq`, `rg`,
  `tree`) usable in cants by absolute path.
- [x] 12.13 (#157) **`cant build --platform darwin/arm64` on macOS** (maintainer, 2026-12-19:
  agreed, after the 0.0.48 release; plan before building). So a Canfile written on a Mac can be
  built and run there without CI or a Linux machine (Can Hub contributors). Only darwin
  builds: no Debian packages or `strip`, upstream files checked against hashes; Linux cans stay
  Linux-built. Spike first: build a Node, a Go binary and a Python recipe on a Mac and compare
  digests with the CI builds. Open questions for the plan: the same digest from Linux and macOS
  (file order, metadata, modes on APFS); whether the node and python presets' install step
  leans on Linux for darwin builds (if so, it runs in a Seatbelt cant with the darwin
  runtime); package trees with case-only name differences, refused with a clear message (as
  12.6 refuses such cans). Done when: the build works on macOS, and a macOS CI job checks its
  digests match Linux's.
  **Done 2026-12-19** (plan approved 2026-12-19; after the spike, the maintainer approved the
  pip fix and `--lock` on macOS): `cant build` on a Mac builds darwin cans, byte for byte as
  on Linux (server-memory, github-mcp-server, mcp-server-fetch checked), `--lock` locks every
  platform (the ELF reader compiled everywhere); pip's machine-specific files removed (Python
  cans weren't reproducible across machines, Linux included); macos.yml `repro-darwin`
  compares a Node and a Python Canfile built on Linux and on a Mac; ARCHITECTURE.md "Built on
  a Mac too".
- [x] 12.14 (#158) **Homebrew programs in cants on macOS: their libraries granted** (maintainer,
  2026-12-19: added as a step; plan before building, with 12.13 after 0.0.48). A host program
  outside the system (Homebrew's `git`, `jq`, `rg`, `tree`) links its own libraries
  (`/opt/homebrew/opt/pcre2/lib/…`), and dyld is refused them in a cant, since macOS has no
  counterpart of the Linux builder's ELF library closure. Read the program's Mach-O load
  commands (`LC_LOAD_DYLIB` and kin, with `@rpath`, `@loader_path`, `@executable_path`; fat
  binaries' arm64 slice) and grant the libraries outside the dyld shared cache, read-only, as
  the ELF closure does. Then search `/opt/homebrew/bin` and `/opt/homebrew/sbin` for bare
  names before `/usr/bin` and `/usr/sbin`, so the built-in `git` is Homebrew's where
  installed (tried without the closure and reverted, see 12.12). Open questions for the plan:
  a Mach-O reader of our own (as for ELF) or a crate; frameworks and `@rpath` chains; what
  `--explain` shows. Done when: Homebrew's git, jq and rg run in cants on a Mac and on the
  macOS CI runners, and the built-in git works with Xcode selected.
  **Done 2026-12-19** (plan approved 2026-12-19; decisions: our own reader moved from
  cant-pack to `cant_launch::macho`; dyld's lookup minus the shared cache; libraries and each
  link granted read-only as `library`; then Homebrew's directories for bare names): Homebrew's
  git runs in a cant with exactly its two libraries and their two links granted; ARCHITECTURE.md
  "Mach-O libraries on macOS".
- Then 12.3 and a release.

## Phase 13: AI in a Can (maintainer, 2026-12-07; brief in design/AI-CANS.md)

**Goal.** A model runs the way any utility does: `canx qwen3-0.6b "…"`, `git diff | canx
code-review`, `canx whisper recording.wav`. The inference engine, weights, tokenizer, templates,
licenses and provenance ship as one regular can, run with no network and only the files named,
offline after the first pull, with no daemon, no Python and no Docker. The runtime stays
model-agnostic: whatever this needs is a generic improvement (resources, large layers,
resource limits, hardware capabilities) that every can gets. Not an inference platform:
llama.cpp, whisper.cpp and friends do the inference. The brief, with requirements, the
deliverables and a first reading against 0.0.25, is [AI-CANS.md](AI-CANS.md).

**Order.** After Phase 11 (0.0.26 is 11.4b, 11.5, 11.6 and 10.2a/b, as agreed 2026-12-06).
Relative to Phases 7, 8 and 12, the maintainer decides at 13.1's review.

**Steps** (propose each before building it, as in Phase 11; each with tests, `dev/check.sh`,
CI green and docs):
- [ ] 13.1 **Assessment and feasibility.**
  - Read both repositories against the brief's §2 list, checking the code rather than the
    docs.
  - **Spike done 2026-12-07** (AI-CANS.md "13.1 spike results", dev/spikes/ai): works
    unchanged, no measurable inference cost at equal thread counts; findings F1-F6 (pack
    refuses `$ORIGIN/../lib`, xz pass over the model, CPU topology hidden, two copies for
    `./x.can`) and recommended fixes R1-R5 (R1-R3 small; R4, decided 2026-12-09: an allow list
    of CPU facts, file by file, with `/proc/stat` and `/proc/cpuinfo` closed). **R1-R4 built
    2026-12-09** (unreleased, part of 0.0.27; measured again in AI-CANS.md). Still open in 13.1:
    the first-numbers table, prior art, licensing and the 13.2-13.3 acceptance criteria.
    A spike: llama.cpp (static or with its libraries, CPU only) packed with `cant pack` and a
    small GGUF, run under the current sandbox on amd64 and arm64. What do seccomp and Landlock
    refuse (CPU-feature probes in `/proc` and `/sys`, huge pages, thread affinity)? What does
    installing copy, as opposed to hard-link? Does mmap from the store work?
  - First numbers, native against the can: cold start, warm start, time to first token,
    tokens/s, peak RSS.
  - Prior art (brief §11: Ollama, llama.cpp, Hugging Face, Docker Model Runner, CNCF
    ModelPack, LocalAI, BentoML, ONNX Runtime, OCI model distribution), with what each does
    that we shouldn't redo, and where to interoperate.
  - Licensing of the candidate model and engine (Qwen3 0.6B, llama.cpp).
  - Deliverables: an assessment and an architecture proposal in AI-CANS.md, ADRs in
    ARCHITECTURE.md, measurable acceptance criteria for 13.2-13.3, and the decisions the
    maintainer needs to make (below).
- [x] 13.2 **Generic resources in Canfiles and cans** (only what 13.1 shows is needed).
  Several pinned remote resources per Canfile (`url`, `sha256` required, a destination path),
  fetched and cached at build time, recorded in `[lock]` and the SBOM (upstream identity and
  license). Large incompressible files in their own layer (uncompressed or a fast codec), so
  the same weights are one blob across cans, versions and architectures, and are pulled once.
  Backward compatible: older cans and Canfiles unchanged; the can format version only moves if
  the layer change needs it (spec/can-format.md).

  **13.2 build plan (2026-12-13, for the maintainer's OK; issue #39).** Resources generalize what
  `build.license` already does (one extra file, fetched at `--lock`, pinned, placed at build time).

  *The Canfile* (`[[build.resources]]`, any preset):

  ```toml
  [[build.resources]]
  name = "qwen3-0.6b-q8_0"              # [a-z0-9._-]; messages, the SBOM, the license file's name
  url = "https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/<rev>/Qwen3-0.6B-Q8_0.gguf"
  sha256 = "9465e63a…"                   # required: the file the author means, checked at lock and build
  path = "models/Qwen3-0.6B-Q8_0.gguf"   # under the app directory (/opt/can/<name>/), so $CAN/opt/can/<name>/models/…
  spdx = "Apache-2.0"                    # optional; the SBOM's license
  license = "https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/<rev>/LICENSE"   # optional; pinned, shipped
  ```

  - Refused at parse: a missing `name`, `url` or `sha256`; a malformed hash; a non-HTTPS URL
    (`file://` only in tests); a `path` that isn't a plain relative path (`is_inside`); two
    resources with the same `name` or `path`, or one path inside another; a path named like a
    license file (`LICENSE*`, which would hide a missing program license).
  - **Not in this step:** `{arch}` or `{version}` in a resource URL (one file for every
    architecture; per-architecture files belong in the source), copyleft resources (`cant push`
    would refuse them anyway: no source pointer field yet), resources from OCI blobs.

  *The lock.* `[lock.resources."<name>"]` = `url`, `sha256`, `size`, and `license = { url, sha256 }`
  when given. `[lock.inputs]` gains `resources` (each as written), so editing one makes the lock
  stale. Both fields are skipped when empty, so the 16 published locks stay byte-identical (no
  relock); a Canfile with resources needs the new `cant` (the lock structs deny unknown fields,
  as with 10.3).

  *Fetching.* `--lock` and the build fetch with the existing verified downloader and cache
  (`Expect::Sha256`, streamed to disk, retries). A mismatch fails naming the resource and both
  hashes. The download cap (`MAX_DOWNLOAD`, 2 GiB) becomes an option: resources may be up to
  64 GiB, since their hash is known before the download (larger models later).

  *Staging and packing* (`make.rs`, after the preset stages and before `add_license`):
  - Each resource is copied (or cloned) to `staged.app/<path>`, mode 0644; a path that already
    exists in the staged tree (the program, a package file) fails the build, naming both.
  - Its license, if any, goes to `staged.app/licenses/<name>/LICENSE`.
  - **Kept byte for byte:** `strip()` skips resource paths (it walks the staged tree), and a
    `build.exclude` pattern matching a resource fails the build.
  - Packing is unchanged: an incompressible resource is stored raw as its own layer, named by
    its sha256 (R2), so the same file in two cans, versions or architectures is one blob; a
    small compressible one goes into a bundle. No can format change (decision 3).

  *SBOM.* One component per resource: `pkg:generic/<name>?download_url=<url>&checksum=sha256:<hex>`,
  its `spdx` as the license, the shipped license file, and its path as the component's files.

  *Docs.* `docs/reference/canfile.md` (§3.2's table, the lock table §4, an example with a model);
  CHANGELOG; `cant build --help` unchanged.

  *Tests* (local file URLs, as today's build tests):
  - parse: every refusal above, one test each; a Canfile without resources parses and its lock
    serializes exactly as before;
  - lock: pins url, sha256, size and the license; a wrong `sha256` fails naming the resource;
    changing a resource makes the lock stale;
  - build: two resources land at their paths with mode 0644 and their bytes; an ELF resource is
    not stripped; a collision with a staged file fails; a resource matched by `exclude` fails;
    the license file is shipped;
  - reproducibility: two builds give the same digest; a resource over the sampling threshold is
    stored raw and its layer digest is its sha256; after `cant merge` of two architectures it is
    one blob;
  - SBOM: the component with purl, license and files.
  CI's `repro-*` jobs already compare Ubuntu and Fedora builds; their fixture Canfile gains a
  small resource.

  *Done when:* the above passes with `dev/check.sh`, `dev/docs.sh check` and CI green, coverage
  raised, and it ships in the next release; 13.3's recipe then uses it.

  **Built 2026-12-13** (unreleased, part of 0.0.34), as planned, with these differences:
  - *Merge test:* not written. The raw blob is named by the file's sha256, which the test
    checks; a merged can and a second can reference that same blob by construction.
  - *SBOM:* a package's `license_file` now belongs to it wherever it is
    (`cant_pack::sbom`), since a resource's license (`licenses/<name>/LICENSE`) is outside
    its path prefix. Found in the end-to-end check, where it was attributed to the program.
  - *`dev/repro/Canfile`* gained a small resource (the servers repository's README); its
    relock also moved two npm dependencies (2.4.0 -> 2.5.0). The published lock it was
    copied from is kept as `crates/cant-build/src/testdata/server-memory.Canfile` (`crates/cantainer/src/build/` until 15.2) for
    the byte-for-byte round-trip test.

  *End to end (VM, arm64):* a `binary` Canfile with llama.cpp's `llama-completion` (built
  static against ggml in a Debian trixie container) and the Qwen3 0.6B Q8_0 GGUF as a
  resource locked in 32 s (the model fetched once), built in 7 s (the model stored raw, blob
  named by its sha256), and with `-p "The capital of France is" -n 8 --temp 0` printed the
  same text as the native binary. The SBOM lists the model with Apache-2.0, owning its file
  and its license file.

  *Found for 13.3, not fixed here (`binary` preset gaps, all pre-existing; no published
  recipe hits them):*
  1. Libraries next to the program (`RUNPATH=$ORIGIN`, as in llama.cpp's upstream
     archives) aren't found: the resolver maps `$ORIGIN` into the sysroot and requires
     files inside it, so `--lock` asks Debian for `libllama…so`.
  2. Archives with symbolic links are refused (upstream's have soname links).
  3. `--lock` looks only at `run`'s libraries, not at ELF files under `include`.
  A host-built binary also needs the can's glibc (Debian trixie, 2.41) or older: the VM's
  Ubuntu 26.04 build needed `GLIBC_2.43`. Upstream's archives are built on older systems.

- [x] 13.2b **`binary` preset: libraries next to the program, links in archives, `include`'s
  ELF files** (maintainer 2026-12-13; issue #132). Found in 13.2's end-to-end check; needed
  for 13.3, which uses llama.cpp's upstream archives (13.1 decision 5).
  1. `$ORIGIN` directories inside the can's own files resolve there, not in the Debian
     sysroot (today `--lock` asks Debian for `libllama…so`, and the build's closure fails).
  2. Symbolic links that stay inside the archive are kept (upstream's soname links); links
     that leave it stay refused.
  3. ELF files under `include` are roots of the system-library closure, as `run` is, and
     `--lock` unpacks them (a partial diff exists from 13.2).

  *Done when:* llama.cpp's upstream arm64 and amd64 archives lock and build with `run` and
  `include` alone; a link leaving the archive, or a library outside the can that no Debian
  package provides, still fails clearly; tests and coverage for each; the 16 published recipes
  relock unchanged.

  **Built 2026-12-13** (unreleased, part of 0.0.34), as planned (ADR "Release archives with
  their own libraries"), with these differences:
  - *Packing:* an ELF root inside an included path (a binary's `include` within its app
    directory) wasn't treated as one: `cant pack` only knew roots equal to or outside an
    `include`. Roots are now checked file by file (path components, not string prefixes).
    Found by the integration test: libz was pinned but not packed.
  - *Plain sources:* a plain or compressed source unpacks nothing, so it has no own files;
    passing the empty directory failed `kubernetes-mcp-server`'s relock. Found by the relock
    comparison, fixed before commit.
  - *Tests:* the resolver test uses the existing synthetic ELF builder, not `cc`; the
    integration test compiles with `cc` (a library beside the program through a soname link,
    and a `dlopen`ed plugin that needs libz) and runs the plugin in the can.

  *Checks:* all 16 published recipes relock identically with this `cant` and with 0.0.33
  (`diff -r`, VM, arm64). End to end: llama.cpp's upstream `llama-b13171-bin-ubuntu-arm64`
  archive by its release URL, `run = "llama-b13171/llama-completion"`,
  `include = ["llama-b13171"]`, `GGML_BACKEND_PATH` pinning `armv8.2_1`, and the Qwen3
  resource: locks in 21 s (7 Debian packages, none for llama.cpp's own libraries), builds in
  20 s (72 files), and prints the same greedy text as native. Without `GGML_BACKEND_PATH` it
  loads no backend (F7), as expected.

- [ ] 13.3a **A true `/proc/self/exe` in cans** (Decision C v2; maintainer 2026-12-13; issue
  #109). Needed by 13.3: a merged llama.cpp can can't pin one CPU variant (the file name differs
  per architecture, `cant merge` needs one manifest). Spike done 2026-12-13 (CANS.md "Decision C
  v2: spike results", branch `spike/exe-launch`): mount-namespace launch recommended, with today's
  launch as the fallback. Decided by the maintainer 2026-12-13 (A).

  **Built 2026-12-14** (unreleased, part of 0.0.35; ADR "Cans start their program itself"):
  - `cant run` predicts from `/proc` whether to try (four values; the full facts only for the
    message), falls back cleanly when `unshare` is refused, and refuses (125) only after a
    half-way failure or for an `own_exe` can. `--explain` shows the start (`start:`).
  - CI found (5f4f0a5): in a container under `docker-default` AppArmor, `unshare` works and
    mounts are refused, so a plain can failed. Any failure before the loader is bound now falls
    back too (the loader launch is sound in a user namespace); only a user namespace left
    unusable (setgroups or the id maps refused) or a failure after the bind stops the run.
  - The interpreter path's execute grant is added after the bind, so the fallback never grants
    the host's loader; `/etc/ld.so.cache` is hidden (an empty file), as `--inhibit-cache` did.
  - Deviation: Docker with `cant-seccomp.json` still falls back (it allows `CLONE_NEWNET`, not
    `CLONE_NEWNS`); widening it is left for later.
  - Checks: the llama.cpp upstream archive with `own_exe = true` and no pin loads native's
    variant (`armv8.2_2`) and prints native's text, on Ubuntu 26.04 and Fedora 42 (static musl
    `cant`); with `user.max_user_namespaces = 0` a plain can starts through the loader and the
    `own_exe` can is refused with the reason. Startup: +0.1-0.2 ms per dynamic can start (500
    runs, noisy; the spike measured up to +0.09 ms without hiding `ld.so.cache` or reading the
    interpreter at plan time).

- [x] 13.3 **The first AI can** in `cantainer/cans`: llama.cpp plus Qwen3 0.6B (a quantization
  chosen by measured size, memory and quality), amd64 and arm64, built, signed and published by
  the existing CI.
  - **Done 2026-12-14** (cantainer/cans#20, merged; cans CI on 0.0.35; published, signed and
    public as `ghcr.io/cantainer/qwen3-0.6b:13171` and `latest`): `qwen3-0.6b`, version
    = llama.cpp's build (`13171`). `llama-completion` and only what it loads (every CPU
    variant), `own_exe = true` and no pin; Q8_0 GGUF + license as resources; 32 files, 673 MB.
    Rights: no network, no environment, files only after `-f`/`-m`. Interactive mode not
    shipped (`-no-cnv`); `llama-cli` left for later.
  - `recipes/qwen3-0.6b/test.py` (run by build.yml after can-test.py, for any recipe with one)
    checks against the same archive run natively: identical greedy output and CPU variant,
    `-p`/`-f`, missing model, SIGINT 130, denials (network, unnamed file, `~/.ssh` 125,
    `LLAMA_ARG_*`), `--offline` through canx, speed.
  - Runners, best of 3, 4 threads: generation and prompt within 4% on both architectures;
    time to first token within 2% on arm64 but 31-35% slower on most amd64 runners (12%
    faster on one). It is the model load, decided by the can's glibc (Debian 2.41) against
    the host's (Ubuntu 2.39), not the sandbox: native under `cant` with host libraries loads
    as fast as native, the can's files without the sandbox as slowly as the can. So the test
    checks generation and prompt speed (10%, goal 5%) and only reports time to first token:
    a deviation from AI-CANS.md's criterion. Follow-up: find the glibc difference (a tunable?).
  - Found: the gcc runtime packages (`libgcc-s1`, `libgomp1`, `libstdc++6`) get no license in
    any can's SBOM: their `/usr/share/doc/<pkg>` links to `gcc-14-base`, which no lock pins.
    Fixed in 0.0.39 (#135): the lock pins the package a documentation link names (same source).
  - In Docker, and wherever user namespaces are refused, the can was refused (`own_exe`).
    Decided by the maintainer 2026-12-14: the variant libraries also in the can's loader
    directory, over one artifact per CPU variant. See 13.3b.
- [x] 13.3b **Plugins beside the can's loader** (#133, 0.0.36, 0.0.37): Canfile `[build] beside_loader`
  copies files of the package into the directory of the program's loader in the can, which is
  `/proc/self/exe` in the loader launch; `qwen3-0.6b` drops `own_exe` and runs everywhere.
  - Built 2026-12-14: `make.rs` `place_beside_loader` after stripping (same blobs; the program's
    package claims each copy in the SBOM, with the original's pedigree); refused for a static
    program, a pattern matching nothing, a clash with the loader or another copy.
  - Checked in the VM with `qwen3-0.6b` rebuilt this way: output identical to native, with the
    same CPU variant, when started directly, in Docker (default seccomp: the loader launch), and
    with `user.max_user_namespaces=0`; compressed size unchanged (649.5 MB).
  - Done 2026-12-14: 0.0.36 released; the cans PR failed `cant merge` (the copies' names, per
    architecture, were recorded in `[pack] include`), fixed and released as 0.0.37 (copies packed,
    not recorded). cantainer/cans#21 merged: `qwen3-0.6b` without `own_exe`, `test.py` runs it in
    Docker (ubuntu:24.04, default seccomp) on both architectures: same output and CPU variant as
    native, generation and prompt speed within 1.5%, time to first token 2-6% behind.
    Published can pulled and run without a token (cant 0.0.37, arm64): signed by the cans
    workflow, right answer, the eight CPU variants beside `lib/ld-linux-aarch64.so.1`.
  - Behavior: the prompt from an argument or stdin; streamed output; interactive mode if
    llama.cpp's own works cleanly under the sandbox; exit codes and signals passed through.
  - Rights: no network, no exec, no environment, files only when named (powerbox).
  - Tests in the cans CI: offline runs, an attempted network connection, an unnamed file, an
    environment leak, a cached rerun.
  - The README demo.
- [ ] 13.4 **Benchmarks**: the same model, parameters and hardware natively and as a can (brief
  §13), separating model loading from `cant`'s own overhead; a reproducible script, published
  numbers, including unfavorable ones.
- [ ] 13.5 **More AI utilities**, each testing a different part of the architecture: `whisper`
  (audio files as powerbox grants), `embed` (machine-readable output), and `ocr` or `translate`.
  Pipelines, and use alongside the MCP cans.
- [ ] 13.6 **Resource governance** (generic, for every can): memory, CPU, threads, time, temp
  storage, processes. Use `setrlimit` where it is reliable, and cgroup v2 only where it is
  available without root or a daemon (to verify: delegated user slices). Never promise what the
  kernel won't enforce.
- [ ] 13.7 **Hardware capabilities** (research first, its own decision): a generic
  `[capabilities.hardware]`, never "all of `/dev`". The device nodes, ioctl filtering, the
  driver-sharing risks, and a CPU fallback.
- [ ] 13.8 **Agents** (brief §10): agents using model, MCP and CLI cans through the existing
  attenuation and approval. Model output never grants rights; delegation and audit trails as
  designs first.

**Decided 2026-12-13 (13.1's review, all as recommended in AI-CANS.md "13.1 assessment"):** 13.2
and 13.3 next, then Phase 7, then Phase 12, Phase 8 on demand; Qwen3-0.6B Q8_0 from Qwen's
repository; no new layer kind (resources are files, raw when incompressible); short names as
arguments to one model can first; llama.cpp's upstream archive with a CPU variant pinned per
architecture, and an upstream request for a run-time search directory in parallel.

**Decisions for the maintainer (at 13.1's review).**
1. Where it sits relative to Phases 7, 8 and 12.
2. The first model and quantization, and whether its license allows redistribution (Qwen3 is
   Apache-2.0 upstream, to verify for the exact files).
3. A new layer kind for resources (and a can format version), or resources kept as ordinary
   files in bundles.
4. Whether short names like `summarize` or `code-review` are cans of their own (a model plus a
   prompt template) or arguments to one model can.

**Rejected up front (brief §4, §14).** A model daemon as a requirement; downloading or
replacing weights at run time; Python in the core; a separate AI repository or artifact type;
GPU access by opening host devices wholesale or loosening the sandbox; treating model output as
authorization.

## Phase 14: Can Hub, a catalog of cans at no cost (maintainer, 2026-12-11)

**Goal.** People and agents can discover, inspect, approve and run a published can within
seconds: `canx search postgres`, `canx info server-memory`, `canx server-memory`. A contributor
publishes a new can by opening a PR with a Canfile. Anyone can run a catalog of their own: a
static JSON file anywhere, cans in their own OCI registry. The official ecosystem costs $0 to
host and run, within GitHub's allowances for public repositories: no website, backend,
database, paid service or self-hosted registry. Can Hub is an open catalog format plus
discovery commands, not a marketplace.

**What exists to reuse (read 2026-12-11).**
- `cantainer/cans` (public): 16 recipes in `recipes/<name>/Canfile`. `build.yml`, `can.yml` and
  `pack.yml` build, test (also through `canx`), sign (cosign keyless) and push to
  `ghcr.io/cantainer/<name>`. The GHCR packages are **private until Phase 10.3** (licensing).
- A Canfile already gives the name, version, description, license (`[build] license`,
  `[lock.license]`), the upstream source (`npm`/`pypi`/`url` in `[build]`, `[lock.inputs]
  source`), the capabilities and the test. A pushed can adds the digest, the architectures, a
  CycloneDX SBOM layer (`cant-pack` layout) and its signature.
- `cant pull` verifies Sigstore bundles against `policy.toml` (built-in rule: `ghcr.io/cantainer/*`
  signed by the cans `build.yml` on main), and records the signer. `cant run`/`canx` require
  approval of the rights (Phase 11.3). `cant inspect REF` shows the pin, signer, verdict and
  the rights in plain words (10.2).
- `canx` (`crates/cantainer/src/canx.rs`): a short name is a can in `DEFAULT_NAMESPACE`
  (`ghcr.io/cantainer`), hardcoded "so a short name can't be pointed at another registry". Any
  other registry needs a full reference.
- The docs site (Zensical, versioned with mike, on GitHub Pages) already makes a sitemap,
  canonical URLs, `llms.txt`/`llms-full.txt`, and submits to IndexNow when a release takes
  `latest`.
- No command prints JSON yet.

**Principles (from the brief, and how they meet this design).**
- **A catalog is untrusted metadata.** It helps people find things. It never grants rights,
  never establishes trust in a publisher, and never changes what a name resolves to. Trust
  comes only from what exists today: the can's signature checked against `policy.toml`, the
  digest pin, and the approval prompt. What a catalog says about a can's rights, signer or
  digest is shown as *claimed* until the can is pulled, then checked against the verified can.
  A mismatch is reported and the catalog entry is marked as wrong.
- **Short names stay in one namespace.** `canx NAME` keeps meaning `ghcr.io/cantainer/NAME`. A
  third-party catalog's cans are run by their full reference (or as `SOURCE/NAME`, decided in
  14.1), never as a bare short name. A catalog can't shadow an official name, and adding a
  source doesn't make its registry trusted: that still takes a `policy.toml` rule, which the
  user writes (dependency confusion and impersonation).
- **Generated, not hand-written.** The README table, `index.json` and the can pages are all
  generated from the Canfiles and the verified pushed cans, in CI.
- **Minimal.** Python standard library or Rust code already in the workspace. No new services,
  and dependencies only if 14.1 shows they are needed.

**Prerequisite.** Phase 10.3 (licensing: sources of GPL/LGPL parts as referrers, licenses in
the SBOM). That step is what makes the GHCR packages public. The catalog lists only cans anyone
can pull, so it goes live with or after 10.3. Steps 14.1-14.3 can be built before then and
tested against a private catalog.

**Steps** (propose each before building it; each with tests, `dev/check.sh`, CI green and docs):
- [x] 14.1 **Research and design.** *Done (status checked 2026-12-23).* No single
  `design/CAN-HUB.md` was written; the parts landed where they are used: the format in
  `spec/catalog-format.md` v1 (A1, §6 reading a catalog safely), `[about]` in the Canfile (A2),
  the index on Pages over HTTPS, signed as an attestation (CAN-HUB-SITE.md, CAN-HUB-CLI.md),
  reserved names (`cant_registry::catalog::RESERVED`, `canx -- NAME`, refused by the cans CI
  since cans#76), the external directories (CAN-HUB-DISTRIBUTION.md, 17.8), the threat-model
  rows on the security page and in CAN-HUB-CLI.md and CAN-HUB-SOURCES.md. The original list:
  - **Catalog format v1** (`catalog_version = 1`): the publisher's name and its registry
    namespace, then one entry per can with:
    - name, description, version and tags;
    - digest for each tag, and architectures;
    - category and keywords;
    - upstream project and license (SPDX);
    - rights summary (network, hosts, files, exec), derived from the can's config;
    - signer identity as the publisher claims it;
    - SBOM reference;
    - availability, and when the entry was generated.

    Limits: a size cap, length caps on fields, and a required order. Unknown fields are
    ignored; an unknown major version is refused.
  - **Where `index.json` lives.** One option is a GitHub Pages URL of `cantainer/cans`, fetched
    over HTTPS with ETag. The other is an OCI artifact (`ghcr.io/cantainer/catalog`) pulled and
    signature-checked with the code that exists. Recommendation: HTTPS for sources, because any
    publisher can host a file. The official index is also signed (a cosign bundle next to it),
    so `canx` can say the index came from the cans CI. The signature never makes the index
    trusted.
  - **Name clashes with `canx NAME`.** `search`, `list`, `info` and `source` are also possible
    can names. Proposal:
    - these words, plus `help`, `run`, `x` and `update`, become reserved names in the official
      namespace; the cans CI refuses them, and no current recipe uses them;
    - `canx -- NAME` runs a can whatever its name;
    - the same commands are under `cant` (`cant search`, …) for scripts.

    Verify the cost of each alternative before deciding.
  - **Metadata the Canfile lacks:** category, keywords, upstream homepage. Either optional
    `[about]` fields in the Canfile (before Phase 9 freezes the format) or a `catalog.toml` in
    `cans`. Recommendation: `[about]` in the Canfile, so a PR stays one file.
  - **Where the can pages live.** Decided (maintainer, 2026-12-16): a site of their own,
    GitHub Pages of `cantainer/cans` (`https://cantainer.github.io/cans/`), built by the cans
    CI whenever a can is published. See 14.4. (Considered and rejected: an unversioned
    `/cantainer/cans/` section of the docs site, regenerated by a `repository_dispatch` from
    the cans CI; and pages generated at every docs build. Both tie the catalog to the docs'
    release-versioned publishing and need a cross-repository trigger.)
  - **Threat model** (in CAN-HUB.md):
    - catalog poisoning: wrong digests, rights or signers;
    - typosquatting near official names: an edit-distance check in the cans CI;
    - a third-party name that matches an official one;
    - terminal escape sequences in descriptions: printed text is sanitised;
    - huge or slow catalogs;
    - HTTP downgrade: sources are HTTPS only;
    - a stale cache;
    - a compromised source used to steer agents.
  - **External ecosystems**, each checked against its own current documentation:
    - Artifact Hub: does an OCI artifact kind fit cans, and how does `artifacthub-repo.yml`
      work?
    - the official MCP Registry: does its `server.json` accept OCI packages that aren't Docker
      images, and is there namespace verification for `io.github.cantainer/*`?
    - Glama;
    - the MCP clients' own directories.

    Record what is eligible and what each would need.
- [x] 14.2 **The official catalog in `cantainer/cans`.** *Done (status checked 2026-12-23).*
  `cant inspect --json` (A3); `ci/hub_collect.py` and `ci/hub.py` build the signed
  `index.json` from the pulled cans in `hub.yml` on main (B4, cans#44); a Canfile whose label
  differs from its published can's is refused (`label_differences`); the README table is
  generated (17.3, cans#67). The original list:
  - `cant inspect --json` (and `--json` where 14.3 needs it): the verified facts about a can, in
    a stable, documented shape.
  - After a successful push, a CI job:
    - pulls each can with signature verification;
    - builds `index.json` from the Canfiles plus `cant inspect --json`, so rights, digests and
      the signer come from the verified can and not from the Canfile;
    - signs it;
    - publishes it;
    - regenerates the README catalog table.

    It runs from main only, with one writer at a time. Fork PRs never get publishing
    permissions.
  - Tests: the generator on fixture cans; a can whose Canfile and pushed rights differ is
    refused.
- [x] 14.3 **Discovery in the CLI** (`cant`, and `canx` as the short form). *Done 2026-12-23*
  as `cant search`, `cant info [--verify]` and `canx search|info` (design/CAN-HUB-CLI.md, which
  records what changed from the list below: `cant list` stays the local cants' list; `source
  add/list/remove` moved to 14.6; the catalog is signed as an attestation, cantainer/cans#75;
  reserved names refused by the hub generator, cans#76). Coverage 97.32% -> 97.33%. Unreleased,
  goes out with 0.0.51. The original list:
  - commands: `canx search QUERY`, `canx list`, `canx info NAME`, `canx source add URL [--name
    N]`, `canx source list`, `canx source remove N`;
  - the official source is built in and can't be removed or replaced;
  - the cache lives in `~/.cache/cantainer/catalogs/`. `--offline` uses only the cache;
    otherwise the cache is refreshed when older than a set age, and the cache's age is always
    shown;
  - filters: `--category`, `--no-network`, `--network hosts|any`, `--arch`, `--source`;
  - `--json` on all of them, with a documented schema for agents;
  - `canx info` shows the catalog's claims, labelled as claimed. `--verify` pulls the can
    without running it and shows the verified rights, using `cant inspect`'s label and marking
    any differences;
  - running a can is unchanged: its pin, signature check and approval prompt;
  - tests: the parser, with hostile input (size, escapes, versions), the cache, offline mode,
    the filters, names that clash, and a poisoned entry detected on `--verify`;
  - coverage reported before and after.
- [x] 14.4 **Can Hub, the catalog site** *Done (status checked 2026-12-23): B1-B4b, cans#37,
  #44-#47; B5 went into 14.4c's M5.* (maintainer, 2026-12-16: a Pages site of its own on
  `cantainer/cans`, where people search for cans and each can has its page). Lives in
  `cantainer/cans` (cantainer/cans#36, moved from cantainer#47); serves `https://cantainer.github.io/cans/`.
  **Detailed plan: [CAN-HUB-SITE.md](CAN-HUB-SITE.md)** (steps 14.4a-e, decisions).
  Builds on 14.2: it renders `index.json` and the verified facts behind it, and never reads a
  Canfile for rights, digests or signers. It can be built and tested against a fixture index
  before 14.2 lands.
  - **Why a site of its own.** The catalog changes whenever a can is published, the docs only
    when cant is released; the cans CI that publishes a can also rebuilds its page, with no
    `repository_dispatch` across repositories and no change to the docs' versioned publishing
    (`scripts/docs/publish.py`). The site and `index.json` (with its cosign bundle) share one
    host, so the website and `canx search` show the same data. Same host as the docs
    (`cantainer.github.io`), still $0, still static.
  - **Generator** `ci/hub.py` (Python standard library, like the other `ci/` scripts): reads
    `index.json` plus, per can, `cant inspect --json` and `cant scan --list --json` from the
    verified pulled can; writes Markdown pages for a Zensical build (`hub/`, `hub/mkdocs.yml`).
    The same Zensical version as `requirements-docs.txt`, the same theme, palette, logo and
    stylesheet (copied from `cantainer` with the commit recorded; a check flags drift), a
    header link back to the docs.
  - **Pages.**
    - `/cans/`: a search box and filters over `index.json` (name, description, keywords;
      category, network none/hosts/any, architecture, kind: MCP server, tool, model), one small
      script (`hub/assets/hub.js`), no framework, no third-party requests. Without JavaScript
      it's the full list, grouped by category.
    - `/cans/<name>/`: what it is; the rights in plain words, the same text as `cant inspect`'s
      label; how to run it (`canx NAME`) and MCP client config snippets ready to copy (clients
      chosen at the step's review, each snippet's format checked against the client's current
      docs); versions with digests per architecture and dates; signer identity; license,
      upstream and source pointer for copyleft parts; the SBOM (component and license
      summary, the command to fetch it); the newest signed reports (gitleaks, osv, GuardDog:
      findings and date); the tool calls the CI runs; a link to the recipe. Each page says
      when it was generated and that `cant pull` checks all of it again.
    - `/cans/category/<category>/`; `/cans/index.json` and its bundle (14.2), `llms.txt`,
      `sitemap.xml`.
  - **Untrusted text.** Descriptions, keywords and names come from Canfiles, contributors' PRs
    included: the generator escapes HTML and Markdown in every field it didn't write itself
    (links only to `https://` URLs it builds), drops control characters, and caps lengths
    (14.1's limits); a Content-Security-Policy `<meta>` tag allows only the site's own scripts
    and styles (check the theme's inline scripts against it). Tests with hostile fixtures:
    `<script>`, `javascript:` links, Markdown and HTML injection, ANSI escapes, oversized
    fields, unknown fields.
  - **Deploy.** A `hub` job in `build.yml` after the reports job, on main only, and a
    `hub.yml` for manual runs and changes under `hub/` or `ci/hub.py`. It always rebuilds the
    whole site from every published can (Pages replaces the site whole, and `build.yml` builds
    only the recipes a change touches). Only that job gets `pages: write` and `id-token: write`;
    `concurrency: pages` keeps one writer. Pull requests build the site with `--strict` and
    check its links, and upload it as an artifact to look at; they never deploy. The maintainer
    turns on Pages for `cantainer/cans` (source: GitHub Actions).
  - **Search engines.** Canonical URLs, descriptions of at most 160 characters (the docs'
    check, ported), sitemap, `llms.txt`, and IndexNow after a deploy for the pages whose
    sitemap `lastmod` changed (`ci/indexnow.py`, the docs' script adapted; key file under
    `/cans/`). The maintainer adds the site to Bing and Google Search Console.
  - **Links in.** The docs (in `cantainer`): a "Cans" entry in the nav to the hub;
    `docs/mcp/`, `docs/canx.md` and the comparisons link to can pages; `dev/docs.sh check`
    accepts links to the hub. The cans README and 14.2's README table link each can to its
    page; `canx info` (14.3) prints the page's URL.
  - **Tests and done.** `ci/hub.py` unit tests (fixture index and inspect output, hostile
    input, golden page), a strict build and a link check in CI; the live site shows every
    published can; `design/CAN-HUB.md` records the design and the threat-model rows for it.
  - **To decide at this step's review:** Zensical (look and search shared with the docs) or
    plain generated HTML (no Python dependency, full control of the CSP), recommendation
    Zensical; which MCP clients get snippets; whether the page lists macOS availability once
    Phase 12 ships darwin cans.
- [ ] 14.4c **Can Hub, permissions first** (maintainer's brief, 2026-12-20: UX, trust, adoption and
  discoverability). Plan: [CAN-HUB-UX.md](CAN-HUB-UX.md), approved 2026-12-20; cantainer/cans#50.
  **Status (checked 2026-12-23): in progress.** Done: M5's P0-P3 (cans#58-#62) and, through
  Phase 17, its homepage, Atom feed, topic pages and links (P4, P6); M1's release dates and
  approve-before-run; M2's access summary on can pages and M4's checked client tabs (17.6).
  Open: C1-C4 (cantainer#159-#162, not built: they missed 0.0.50 and 0.0.51); the rest of
  M1 (unknowns marked in the catalog, a test for unresolved `{version}`/`{arch}`), M2's filters
  beyond network and writes, aliases; M3; M4's version selector; M5's per-can JSON and JSON
  Schema; M6; M7. Permissions become
  the way to find and choose a can (summaries, filters, diffs between versions); correct dates
  and commands; client tabs checked against each client's docs; the homepage, search engines
  and badges (absorbs B5); the contribute page (with 14.5 and 14.6); a supply-chain tab.
  Milestones M1-M7, one cans PR each. Needs `cantainer` changes C1-C4 (display name, required
  and optional variables, signature evidence, argument kinds), released as 0.0.50.
- [x] 14.5 **Contributing a can.** In `cantainer/cans`. **Done 2026-12-23** (cantainer/cans#80, merged; cans#16 closed). *Status (checked 2026-12-23): partly
  there.* PRs already build and test the recipes they touch (`build.yml`, `ci/test-can.sh`),
  check licenses (`ci/licenses.py`), the README table and canx's reserved names, and gate on
  scan findings (`ci/gate.py`). Missing: the PR template, `CONTRIBUTING.md`, example
  Canfiles, a lookalike check, the rights diff in the PR. The step:
  - a PR template, `CONTRIBUTING.md` with acceptance criteria, and example Canfiles;
  - a PR workflow that validates the recipe: the Canfile schema, reserved names and lookalikes,
    the license, a build without secrets, the `[test]` checks, and the rights diff shown in the
    PR;
  - merging is the maintainer's review, and publishing happens on main.
- [x] 14.6 **Third-party catalogs.** *Done 2026-12-23.* Plan approved 2026-12-23:
  [CAN-HUB-SOURCES.md](CAN-HUB-SOURCES.md) (cantainer#48, unreleased, 0.0.51): `cant source
  add|list|remove`, `SOURCE/NAME` through the user's recorded namespace, `cant catalog
  build|check`, the publisher guide (docs/guides/publishing-cans.md) and the template and real
  second catalog `arieradle/cans-template` (the maintainer's choice of place; tested end to end,
  `a_real_second_catalog_end_to_end`). Coverage 97.33% -> 97.28%. The listing on Can Hub moved
  to 14.6b (cantainer/cans#77). The original list:
  - A publisher guide: a static `index.json`, cans in any OCI registry, signing, and the
    `policy.toml` rule users add.
  - A reusable workflow, or `cant catalog build`, so a publisher can generate the same index.
  - Tested end to end with a second catalog in a test repository; the maintainer chooses where.
- [x] 14.6b **Community catalogs on Can Hub** (moved out of 14.6, maintainer 2026-12-23; after
  0.0.51, whose `cant catalog check` its CI runs). In `cantainer/cans`. **Done 2026-12-24**
  (cantainer/cans#81, closes cans#77):
  - `hub/community.toml` (by PR) and `community.yml`, which runs `cant source add` and
    `cant catalog check --pull` per source; what would be listed goes to the job summary;
  - `hub_collect.py --community` pulls each listed can against the publisher's own signer and
    the catalog's index digest; a failing source or can is left out with a warning, never
    stopping the hub;
  - community pages with a "community" badge, the real signer, the reference, `cant source
    add`, the `policy.toml` rule and `canx SOURCE/NAME`;
  - search through `community.json`, after Cantainer's cans in every order (maintainer's
    choice); `index.json` stays Cantainer's only;
  - the first source is `arieradle/cans-template` (maintainer's choice), and the publisher
    guide's "Being listed on Can Hub" section.

  Left: argument kinds show as unknown on community pages until `cant inspect --json` carries
  them (cantainer#162).
  - **Listing on Can Hub** (maintainer, 2026-12-20: curated by pull request for now, and it must
    be easy and well documented). A publisher opens a PR to `cantainer/cans` adding its catalog
    to a sources file (URL, namespace, signer identity); CI checks it (the catalog parses, its
    cans pull with that signer, no name close to an official one) and shows what would be
    listed; the maintainer merges. The hub lists those cans in a **Community** section, apart
    from the official ones: collected and verified like ours (pulled, checked against the
    publisher's own signer, never the catalog's word), each page showing the real signer, the
    full reference and the `policy.toml` rule to trust it. Community badges say "community",
    never anything that reads as Cantainer's endorsement. Short names stay official. Done
    means: a step-by-step publisher guide (build, push, sign in CI with `setup-cant`, generate
    the catalog, open the PR), a template repository or reusable workflow that does it in one
    file, and an end-to-end test with a real second catalog.
- [ ] 14.6c **Downloads on Can Hub** (maintainer, 2026-12-23; cantainer/cans#78). **Deferred
  by the maintainer, 2026-12-23**: built in cantainer/cans#79 (now a draft: `ci/hub_downloads.py`,
  `downloads.yml`, counts on cards and pages, a "Most downloaded" sort), then held because
  GitHub's count isn't downloads. Measured on `terraform-mcp-server`:
  - every manifest GET counts, and HEAD requests don't;
  - one `cant pull` added 13, for the index, the platform manifest and each signature and
    report attestation;
  - so the CI's own pulls dominate: each hub deploy pulls every can on 3 platforms, and every
    scan job pulls the scanner cans.

  Before going on: cut the CI's pulls (cache the scanner cans between jobs; the collect job
  checks the published digest with HEAD and reuses unchanged facts), then choose what to
  show: the raw count, estimated pulls, or the order only. The original step: In `cantainer/cans`: a scheduled
  workflow collects each can's download count from its GHCR package and commits it as JSON in
  the repository (one file, per can, with the date collected); Can Hub shows the count on each
  can's card and page. To check first (plan before building): where the count comes from. The
  Packages REST API's package and version objects don't seem to carry one; the package page on
  github.com shows "Total downloads". Reading that page is scraping, so it is fragile and
  should fail loudly, never silently show zero. A count is a popularity hint, not a trust
  signal, and the hub says when it was collected.
- [ ] 14.7 **Submissions to external directories** chosen in 14.1. Each needs the maintainer's
  OK before any external PR or listing.
- [ ] 14.8 **Release and migration.** Nothing breaks: `canx NAME` and full references work as
  before. Reserved names are documented. The CHANGELOG, `docs/canx.md` and the reference pages
  are updated, plus a migration note for anyone whose can uses a reserved name.
- [x] 14.9 **The Cloudflare Pages mirror** (maintainer, 2026-12-29; live the same day, cans#155): the documentation and Can Hub
  as one site at `cantainer.pages.dev`, deployed after either is published; the copy search
  engines should index since the same day (maintainer). Design: CLOUDFLARE-MIRROR.md. The first deployment and a rollback by hand were checked on
  the live project.

**Decisions for the maintainer (at 14.1's review).**
1. ~~Where the index lives: HTTPS on Pages, or an OCI artifact, or both.~~ Decided: HTTPS
   on Pages, `https://cantainer.github.io/cans/index.json`, signed (CAN-HUB-SITE.md, 14.3).
2. ~~Reserved names, or a different way to tell commands apart from cans.~~ Decided: reserved
   names, and `canx -- NAME` (14.3).
3. ~~`[about]` in the Canfile, or a separate catalog file.~~ Decided 2026-12-16: `[about]` in
   the Canfile (CAN-HUB-SITE.md).
4. ~~Can pages unversioned under `/cantainer/cans/`, or inside the versioned docs.~~ Decided
   2026-12-16: a site of their own on `cantainer/cans`'s Pages (14.4).
5. ~~How third-party cans are named on the command line: a full reference only, or
   `SOURCE/NAME`.~~ Decided 2026-12-23: both; `SOURCE/NAME` only through a source the user
   added, by the namespace recorded then (CAN-HUB-SOURCES.md).
6. ~~Where Phase 14 sits relative to Phases 7, 8, 12 and 13, given that it waits on 10.3 to go
   public.~~ Settled in practice: Phase 14 went public after 10.3 and runs after Phases 12
   and 13.

**Rejected up front (brief).**
- Any hosted backend, database, search service or self-hosted registry.
- Trust or rights derived from catalog contents.
- Third-party names that shadow official short names.
- A website outside GitHub Pages of the `cantainer` organization (hosting, a domain or a
  service of its own). The hub on `cantainer/cans`'s Pages (14.4) shares the docs' host and look.

## Phase 15: Can Factory, continuous ecosystem ingestion (maintainer, 2026-12-13; re-scoped 2026-12-27)

**Briefs:** [design/CAN-FACTORY.md](CAN-FACTORY.md): the first (2026-12-13) and the second,
"Deterministic Can Import and Can Factory" (2026-12-26), which holds where they differ; the
decisions of 2026-12-27 are at the top of that file. Issue cantainer/cantainer#125.
**Goal.** One deterministic import engine (`cant-import`, Rust, no AI) turns packages from
existing ecosystems into ordinary Canfiles for the existing builder. A GitHub Actions factory
in `cantainer/cans` feeds it from catalogs, qualifies the results through the existing gates,
signs and publishes them, lists them on Can Hub and keeps them current. Measured by qualified
cans kept current without per-package research, not by packages discovered. $0 infrastructure.
**Build the factory, not the inventory.**

**Order** (maintainer, 2026-12-27): after 19.1 batch C. Phase 19 from 19.2 on goes through
`cant import` once 15.4 and 15.5 work; 19.1's servers are 15.4's real-world fixtures.

**Steps** (the second brief's phases A-H; propose each before building it; each with tests,
coverage, `dev/check.sh`, CI green and docs):
- [x] 15.1 (#126) **Research and ADR** (A): measure the builder's coupling to the CLI crate (Canfile
  types, platform code, progress output, nested `cant` launches); check the npm, PyPI, MCP
  Registry and GitHub release schemas and today's free-tier limits; threat model (brief
  section 8); determinism and replay spec (7.1); CLI compatibility plan (`cant import`, the
  reason codes); where the factory's queue lives. Ends with the maintainer's approval.
  Done 2026-12-27: [CAN-IMPORT.md](CAN-IMPORT.md), approved with every decision as recommended
  (queue file, levels, pilots `prettier` and server-memory, reason codes, MCP Registry as
  pointers, batches of 5). Its section 10 details 15.2-15.9.
- [x] 15.2 (#174) **One Canfile model, then `cant-build`** (4.3): the typed Canfile shared first, then
  the builder moved out of the CLI crate in small steps. Same outputs, cache and digests for
  the same inputs; one schema; no reverse dependency on the CLI. Done 2026-12-27
  (CAN-IMPORT.md §2.4): `crates/cant-build`, every cans recipe's digest identical on
  linux/arm64 and darwin/arm64, coverage 97.44% -> 97.45%; unreleased until its first
  crates.io publish and Trusted Publishing (the maintainer's).
- [x] 15.3 (#175) **`cant-import` skeleton** (B, 5): references, canonical identity, package
  descriptor, import plan with statuses (`ready_for_lock`, `needs_review`, `unsupported`) and
  stable reason codes, a fixture metadata source, golden Canfile and plan output; pure planning
  separated from I/O. Done 2026-12-27 (CAN-IMPORT.md §4 "Built in 15.3"): `crates/cant-import`
  (unpublished until 15.4), `cant_build::canfile::write`, the host-pinned
  `cant_registry::meta`, eleven golden plans; coverage 97.45% -> 97.48%.
- [x] 15.4 (#127) **npm adapter, end to end** (C): `cant import npm://NAME[@VERSION]` with `--plan
  [--json]`, `--lock`, `--build`; `bin` and engine checks, pinned Node runtime table, refusals
  for ambiguous or unsafe packages; the pilot is one plain CLI and one stdio MCP server. Done
  2026-12-27 (CAN-IMPORT.md §7 "Built in 15.4", docs/reference/import.md): prettier 3.10.3
  imported, built and run; server-memory's import has its recipe's label; ruleset 2;
  coverage 97.48% -> 97.51%; unreleased (`cant-build` and `cant-import` need their first publish).
- [x] 15.5 (#176) **PyPI adapter** (D): wheels only, console-script entry points read without
  importing (`run = "module:function"` since 0.0.55), the whole closure as wheels or refused.
  Done 2026-12-28 (CAN-IMPORT.md §7 "Built in 15.5"): `cant import pypi://NAME[==VERSION]`,
  `cant_build::wheels` shared with the builder, ruleset 3; the closure is refused at `--lock`
  (pip, wheels only), not in the plan; yamllint built and run, mcp-server-fetch built, its
  `fetch` tool called, with its recipe's rights; coverage 97.51% -> 97.58%.
- [x] 15.6 (#177) **GitHub release binaries** (D): immutable releases, per-platform asset maps
  (documented patterns or reviewed mappings), archive checks; the existing `binary` preset.
  Done 2026-12-28 (CAN-IMPORT.md §7 "Built in 15.6"): `cant import github://OWNER/REPO[@TAG]`,
  `[build] strip_top_dir` in the builder, ruleset 4 (`ASSET_AMBIGUOUS`, `PRERELEASE`), overrides
  with `program_args`, `mcp`, `program`, `assets`; gh built and run, github-mcp-server's draft has
  its recipe's label and lists 48 tools; coverage 97.58% -> 97.66%.
- [x] 15.7 (#128) **Discovery and reconciliation** (E): the official MCP Registry and the 150-server
  backlog as inputs; canonical deduplication; a durable, reviewed queue in `cantainer/cans`;
  fingerprints, priority, bounded retries, resume; dry-run reports.
  Done 2026-12-28 (CAN-IMPORT.md "Built in 15.7", design/CAN-FACTORY-OPS.md): `cant_import::catalog`
  and `queue`, the hidden `cant factory discover|reconcile|run|report`; registry-only candidates
  only with a verified namespace, at most 500 new a run (maintainer's choice); daily incremental
  reads, in full on Sundays; cantainer/cans#130 (`factory/`, `factory.yml`, `factory-check.yml`);
  coverage 97.66% -> 97.70%.
- [x] 15.8 (#129) **Qualification and controlled publishing** (F): recipe PRs through the existing
  gates (test, lint, licenses, sources, scanners, rights diff); qualification reports and
  levels; the existing signing and Can Hub; candidates, if shown, in a separate untrusted index.
  Done 2026-12-29 (CAN-IMPORT.md "Built in 15.8", CAN-FACTORY-OPS.md "Recipe pull requests" and
  "The first pilot"): `cant factory draft|check-draft|sync` and levels in 0.0.61, factory.yml's
  `propose` job; no candidate index (not shown). Acceptance: arxiv-mcp-server from the MCP
  Registry to a signed can on Can Hub (cans#149); the browser servers failed and stayed
  unpublished. The pilot's weaknesses (preset rights missing from the PR text, no license or
  start-up checks before drafting, network servers drafted without network) go to 15.9.
  Coverage 97.70% -> 97.73%.
- [x] 15.9 (#130) **Maintenance and more adapters** (H): updates, advisories, quarantine semantics,
  metrics, more catalogs only once their reuse terms are checked. Done 2026-12-30 (CAN-IMPORT.md
  "Built in 15.9", CAN-FACTORY-OPS.md "Pre-draft checks", "Updates", "Advisories, re-checks,
  quarantine and metrics"): pre-draft checks, updates and `hold` in 0.0.62 (cans#162);
  `advise`, re-checks, quarantine and metrics in 0.0.63 (cans#163); the factory's first update
  PRs cans#166-#170. Coverage 97.73% -> 97.80%. The adapters below stay Deferred. Candidates (maintainer asked
  2026-12-28; not decided; #183, #184, Deferred): **Go** from source (`go://MODULE@VERSION` via proxy.golang.org)
  needs a decision against "sources are never built automatically" (CAN-IMPORT.md §3.2): a
  pinned Go toolchain in the runtime table and a sandboxed, reproducible `go build`; Go
  servers that ship release binaries are 15.6's already. **.NET** (NuGet `dotnet tool`
  packages, e.g. Azure MCP Server) needs a `dotnet` preset first: a pinned .NET runtime,
  restore without scripts, locks and SBOM; then an adapter of 15.5's size. Plan the preset
  before the adapter.
- [ ] 15.10 (#131) **Beyond MCP servers** (H): general command-line software.
- [ ] 15.11 (#210) **External discoverability and distribution of MCP cans** (maintainer,
  2026-12-30; issues only, nothing built): 17.8's checklist (CAN-HUB-DISTRIBUTION.md) made a
  generated, gated and tracked factory output. Every external send needs the maintainer's OK;
  listings are third-party builds under `io.github.cantainer/…`; deterministic, $0, no AI.
  Steps: 15.11.1 `server.json` and the registry eligibility spike (#211); 15.11.2 registry
  publishing, a pilot of 3-5 cans (cans#174, after .1); 15.11.3 upstream README snippets,
  `canx` beside `npx`/`uvx`/Docker (cans#175); 15.11.4 Glama, Smithery, PulseMCP, MCP Market,
  MCP.so (#212, after .1); 15.11.5 a proposal for native `canx` support in the registry spec
  (#213, after .1); 15.11.6 lifecycle sync and upstream deprecations (cans#176, after .2 and
  15.9); 15.11.7 per-can tracking (cans#177, after .2-.4).

**Decided at 15.1 (2026-12-27):** see CAN-IMPORT.md section 9 and ARCHITECTURE.md "Can import".

## Phase 17: Can Hub discoverability and organic growth (maintainer, 2026-12-20)

**Plan:** [design/CAN-HUB-GROWTH.md](CAN-HUB-GROWTH.md) (approved 2026-12-20). Issue #163;
children #164-#167 here and cantainer/cans#63-#66. Absorbs 14.4c M5 P4-P6, M2's permission
summary on can pages and M4's client tabs ([CAN-HUB-UX.md](CAN-HUB-UX.md)). External
distribution: [CAN-HUB-DISTRIBUTION.md](CAN-HUB-DISTRIBUTION.md), nothing sent without the
maintainer's OK.

- [x] 17.2 cans description, homepage, topics (2026-12-20).
- [x] 17.1 Cross-links: docs, README, org profile (`cantainer/.github`, org description and
  URL) done 2026-12-20; npm/PyPI READMEs and metadata released in 0.0.50 (2026-12-23).
- [x] 17.3 Stale claims: docs, and the cans README table generated (cans#67, merged 2026-12-20).
- [x] 17.4 Hub homepage and Atom feed (cans#68, merged).
- [x] 17.5 Seven topic pages (cans#69, merged).
- [x] 17.6 Can pages: upstream names, access summary, client tabs checked by the collect job
  (cans#70, merged; first run: 13 of 16 MCP servers answered from their page's configuration,
  3 need credentials to start). Cursor left out: its documentation couldn't be read.
- [x] 17.7 Validation: docs `scripts/docs/check-claims.py`, hub checks (cans#71, merged);
  IndexNow by content hash, every page once (cans#72, merged; maintainer 2026-12-20). The
  weekly link checks' first runs (2026-12-21) found no broken link: they skip the private
  project board (c7f852f) and npmjs.com, which answers 403 to automated clients (cans#74).
- Phase 17 closed 2026-12-23 with 0.0.50. Left, each the maintainer's: the listings and
  announcements in CAN-HUB-DISTRIBUTION.md; making the project board public (the README
  links to it, and it answers 404 to anyone signed out).
- [x] 17.8 Distribution checklist (design/CAN-HUB-DISTRIBUTION.md) and the upstream README
  section on each can page (cans#70). Nothing external sent.

## Phase 19: Can Hub Expansion, 150 MCP servers (maintainer, 2026-12-24)

**Goal.** Package 150 more MCP servers as cans and list each on Can Hub, in five steps by
priority. Issue #173; steps cantainer/cans#82-#86, whose checklists (one line per server, by
technology and domain) hold the status; 19.1's servers are sub-issues of cantainer/cans#82
(#98-#126 and MarkItDown's, since 2026-12-27). **Source of truth:**
[research/Can-Hub-MCP-Backlog-150.json](research/Can-Hub-MCP-Backlog-150.json), a list of
candidates: nothing in it has been built, tested or license-cleared.

| Step | Priority | Theme | Ranks | Node.js | Python | Go | Other |
|---|---|---|---|---|---|---|---|
| 19.1 | P0 | Flagship demand & fit | 1-30 | 13 | 14 | 2 | 1 |
| 19.2 | P1 | Broad developer/enterprise demand | 31-60 | 14 | 14 | 2 | 0 |
| 19.3 | P2 | Expansion & infrastructure | 61-90 | 17 | 12 | 0 | 1 |
| 19.4 | P3 | Security/offline differentiation | 91-120 | 18 | 10 | 2 | 0 |
| 19.5 | P4 | Long-tail ecosystem coverage | 121-150 | 16 | 12 | 1 | 1 |

- [ ] 19.1 P0 (cantainer/cans#82)
- [ ] 19.2 P1 (cantainer/cans#83)
- [ ] 19.3 P2 (cantainer/cans#84)
- [ ] 19.4 P3 (cantainer/cans#85)
- [ ] 19.5 P4 (cantainer/cans#86)

**Done, per server:** the standards of cantainer/cans' CONTRIBUTING.md, unchanged (reproducible
Canfile and lock, licenses, narrowest label, `[test]` with `[[test.call]]`s, scanner gates), then
signed, published and pulled back by CI, with its generated Can Hub page live.

**Automation.** Package lookup, draft Canfile, lock and `[about]` are generated where possible,
and reviewed like any recipe; a script never widens rights. From 19.2 on, servers are built
through Phase 15's `cant import` once 15.4 and 15.5 work (maintainer, 2026-12-27), not by hand.

**Blockers** are recorded on the server's line in its checklist; a label, gate or license check
is never loosened to publish. Known before starting: browsers (Playwright, Chrome DevTools; the
backlog below had them out of scope), no Java or .NET preset (SonarQube, Druid, Azure MCP
Server), servers documented only from source. `mcp-server-git` is step 6.8 (#18).

## Phase 20: the local package runner (maintainer, 2026-12-27; brief: CAN-FACTORY.md, second brief, section 11)

**Goal.** Run a supported upstream package that has no can on Can Hub: import it with Phase
15's engine, lock and build it with the existing builder, show its rights and provenance, and
run it only after an explicit approval bound to the built artifact and its rights. Locally
imported cans are visibly distinct from published, signed ones and never borrow their trust.
Plain `canx NAME` and every existing reference keep their meaning.

**Depends on** 15.4 and 15.5. Issue #178.

- [ ] 20.1 (#179) **Reference syntax and CLI design:** explicit upstream references (`npm://`,
  `pypi://`, `github://`) in `canx`, or a `cant import --run` flow; must not collide with
  existing can names and tags. Decided by the maintainer.
- [ ] 20.2 (#180) **Local trust and cache:** a separate identity and approval namespace for local
  imports, local provenance shown, a cache key bound to the resolved version, entry point,
  inputs, runtime, platform and rules; atomic, locked, verified.
- [ ] 20.3 (#181) **Prepare, approve, run:** first-use progress off the program's stdout; without a
  terminal (agents, MCP, CI) refuse instead of hanging or assuming yes, with a reviewed
  non-interactive policy; updates re-reviewed when rights change.
- [ ] 20.4 (#182) **Benchmark:** cold import, cache hit and warm start against plain `npx` and `uvx`,
  with the environment disclosed.

## Phase 22: Nix distribution (maintainer, 2026-12-30)

**Goal.** Cantainer installed with Nix, built from source, on Linux x86_64, Linux arm64 and Apple
silicon: a flake here, NUR and Nixpkgs, updated by each release, at no hosting cost.
**Plan:** [NIX.md](NIX.md). Issue #199.

- [x] 22.1 (#200) The flake: a source-based package for three platforms (done 2026-12-30;
  `nix.yml` builds, tests and installs it on all three; findings for 22.3 in NIX.md)
- [x] 22.2 (#201) CI: every platform, reproducibility (done 2026-12-31; the sandbox tests run
  against the Nix-built `cant`, two builds are compared bit by bit; both found macOS faults)
- [x] 22.3 (#202) NixOS: the sandbox enforced, `/nix/store` programs working (done 2026-12-30;
  tested in two NixOS virtual machines in `nix.yml` on x86_64, by hand on arm64)
- [ ] 22.4 (#203) NUR: publish and register
- [ ] 22.5 (#204) Nixpkgs: the package and the maintainer entry (prepared 2027-01-01 and built
  weekly in current Nixpkgs; submitted once it has users, NIX.md)
- [x] 22.6 (#205) Releases update and check the Nix packages (done 2027-01-01: 0.0.69 went to
  `nur-packages` by itself and `nix-watch.yml` passed; its NUR installs start once 22.4 is merged)
- [ ] 22.7 (#206) Documentation

## Backlog touched by this plan

- **A supervised cant's whole process tree ends with its supervisor (2027-01-02).** Since 0.0.70
  the program dies with a SIGKILLed supervisor on Linux (`PR_SET_PDEATHSIG`, ARCHITECTURE.md
  "Signals and supervisors"), but what the program started itself goes to init. A PID
  namespace with an init of its own (it reaps and forwards, since PID 1 ignores signals it has
  no handler for) would end them all. On macOS no equivalent is known.
- **darwin: a dynamic can's library looked up from its store blob (seen once, 2026-12-28).**
  After cans#138, qwen3-0.6b's darwin test failed once in `canx` after push and pull: dyld
  looked for `@rpath/libllama-completion-impl.dylib` relative to the hardlinked blob's path,
  not the installed file's. The re-run passed, and three local runs (plain, approve + canx,
  local zot) didn't reproduce it. Watch for it again; suspect `@rpath`/`@loader_path`
  resolution through the store's hardlinks (dyld may resolve the real path of a link).
- **`--approve-if-within` from protected locations only**: done in 11.4b (0.0.26).
- **Test coverage of the whole workspace (deferred 2026-11-29, maintainer's call).** New code
  follows the guideline in CLAUDE.md (Quality bar). Baseline measured 2026-11-29 in
  `cant-ubuntu`: 80.9% of lines (77.8% of regions) before Phase 3's tests, 84.5% (81.5%) after.
  Lowest files then: `cant-registry/src/lib.rs` 17% (push/pull need a registry; a local
  `registry:2` in the test would cover them), `cant-launch/src/linux/landlock.rs` 52% and
  `linux/mod.rs` 51% (code after the fork runs in a process that `exec`s, which never writes its
  profile: needs another way to measure, or tests that observe it), `cantainer/src/main.rs` 65%,
  `supervise.rs` 66%, `cant-pack/src/layout.rs` 78%, `pack.rs` 77%. New Phase 3 code: `build/`
  91-99%, `fetch.rs` 93%. A CI coverage job exists since 2026-11-29 (`coverage` in ci.yml, uploaded to
  Codecov, informational only by the maintainer's choice; see codecov.yml). Prepared but not applied when coverage was paused: tests for a Canfile that passes
  `HOME` itself, a truncated archive, symlinks in `walk`, `merge` with a missing input, the
  `$CAN`-argument note in `pack`; `Env::with` is in, its test still reads the real variable.

- **Documentation reorganisation (deferred 2026-11-29, maintainer's request).** Two problems:
  `README.md` has grown section by section and needs ordering (pitch, install, quickstart, then
  pointers out, with the details moved into the docs); and `docs/` mixes design and internal
  notes (ARCHITECTURE, CANS, PLAN-MCP-CANS, MCP-RUNTIMES, RELEASING, VISION) with user-facing
  guides (USING-CANS, AGENTS, MANIFEST, CANFILE), so it doesn't work as user documentation.
  To do: split into **user docs** (install, quickstart, running cants, cans, writing a manifest,
  writing a Canfile, agents/MCP, reference for the CLI and file formats) and **internal docs**
  (architecture and decisions, format spec, plans, surveys, releasing), and build the user docs
  as a site with MkDocs (Material) or similar, published to GitHub Pages. Choosing the tool, the
  layout (e.g. `docs/` for users, `internal/` or `dev/docs/` for the rest), and where the site
  lives is a plan for the maintainer's OK first. Note `cantainer/packages` already uses Pages for
  the APT/RPM repos: the site needs its own place (a project page or a subpath).

- `cant run --paranoid` (documented as planned, not implemented).
- Per-package bundles and per-package SBOM components (spec §4.3).
- Decision C fix (user namespaces) if a server needs re-exec.
- Browser-launching servers (Playwright, Puppeteer, chrome-devtools): out of scope until
  Phase 19, whose P0 has Playwright and Chrome DevTools.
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
