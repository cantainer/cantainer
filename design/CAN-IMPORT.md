# Can import: ADR for Phase 15 (step 15.1)

**Status: approved by the maintainer 2026-12-27, every decision in section 9 as recommended.** Step 15.1
(cantainer/cantainer#126), the second Can Factory brief's phase A. The brief and the
decisions of 2026-12-27 are in [CAN-FACTORY.md](CAN-FACTORY.md); the plan is
[PLAN-MCP-CANS.md](PLAN-MCP-CANS.md) Phase 15. This file is the research and the proposed
architecture. Decisions move to [ARCHITECTURE.md](ARCHITECTURE.md) once approved. Section 9
lists the open decisions.

Every external fact was checked on 2026-12-27 against the URL given with it. Every claim about
our code names its file and line at commit c1f32b6.

## 1. Decision

`cant import` is one deterministic engine in Rust, with no model, API or agent in it. It turns a
package reference into an **ordinary Canfile** plus an **import plan**. The existing builder
then locks, builds and packs that Canfile, exactly as it does a hand-written one.

- **Two new library crates:**
  - `cant-build` is the builder, moved out of the CLI crate, with the Canfile model inside it;
  - `cant-import` holds the references, adapters, descriptor, rules and generator.
- **Direction:** the CLI depends on both, and `cant-import` depends on `cant-build`. Neither
  depends on the CLI.
- **No new formats:** no second Canfile schema, dependency solver, artifact format, sandbox or
  trust scheme.
- **The factory** is GitHub Actions in `cantainer/cans` driving the `cant` binary. Its state is a
  reviewed file there (section 8), and its output is recipe PRs through today's gates.

```mermaid
flowchart TD
  CLI["cantainer (CLI: cant, canx)"] --> IMP["cant-import: refs, adapters, descriptor, plan, generator"]
  CLI --> BUILD["cant-build: Canfile model, lock, build"]
  IMP --> BUILD
  IMP --> REG["cant-registry: verified fetch"]
  BUILD --> REG
  BUILD --> PACK["cant-pack: pack, SBOM, layout"]
  BUILD --> MAN["cant-manifest / cant-policy"]
  BUILD --> LAUNCH["cant-launch (via cant-pack today)"]
  PACK --> STORE["cant-store"]
```

**Rejected alternatives:**
- **An importer in Python under `cans/ci/`.** The brief forbids it (§3). Scripts would also
  duplicate the Canfile's validation.
- **Generating Canfiles from the CLI crate alone, without extraction.** `cant-import` would then
  depend on the binary crate, or keep a second schema.
- **A separate `cant-canfile` crate** (see 2.3).
- **Calling `cant build --lock` as a subprocess from `cant-import`.** Planning would become
  impure and slow to test. The factory may still drive the CLI, which is fine.

## 2. The builder's coupling to the CLI crate (measured)

### 2.1 What the builder is

The builder is `crates/cantainer/src/build/`: 11,410 lines in 10 files, with 91 unit tests. A
further 21 end-to-end tests are in `crates/cantainer/tests/build.rs`, which runs the `cant`
binary (`CARGO_BIN_EXE_cant`, line 13).

| File | Lines | Unit tests | Role |
|---|---|---|---|
| canfile.rs | 3,058 | 22 | the Canfile model, validation, lock types, `diff_inputs`, `preset_additions` |
| python.rs | 1,922 | 14 | python preset, wheels, `[build.sources]`, own CPython |
| make.rs | 1,792 | 11 | `Env`, fetch, `Staged`, `run_in_cant`, `strip`, packing |
| archive.rs | 1,370 | 16 | tar/zip/xz/zstd/bzip2 extraction with limits |
| node.rs | 937 | 8 | node preset, npm lock and install |
| debian.rs | 841 | 7 | Debian snapshot indexes |
| deb.rs | 531 | 5 | .deb reader |
| gomod.rs | 420 | 4 | Go build info |
| mod.rs | 415 | 4 | `read`, `explain`, `lock`, `build`, base pick |
| binary.rs | 124 | 0 | binary preset |

### 2.2 Its ties to the CLI crate

The builder has exactly five ties to the CLI crate. Everything else it uses is workspace
library crates and external crates.

| Tie | Where | In `cant-build` |
|---|---|---|
| `crate::progress::duration` | make.rs:91 (retry line) | move the two formatting functions (progress.rs:54, :68) into `cant-build`, or a small `fmt` module the CLI re-exports |
| `crate::progress::size` | make.rs:560 | the same |
| `eprintln!` of retry lines | make.rs:69, the only output | a `Report` callback (`&dyn Fn(Event)`) passed in, which the CLI prints. That's the pattern `cant_registry::fetch::fetch_reporting` already uses (make.rs:72) |
| the nested `cant run` | make.rs:196-215 `run_in_cant`, using `current_exe()` at :206; called from make.rs:358 (strip), node.rs:80 and :225 (npm), python.rs:176, :757, :943 (pip, compileall) | an explicit `Runner { cant: PathBuf }` in the build context. The CLI passes `current_exe()`, and tests pass `CARGO_BIN_EXE_cant`. The library never looks for `cant` itself. No shell; a manifest and argv as now |
| `main.rs` calls | main.rs:3398-3532: `build::read`, `explain`, `lock`, `build`, `canfile::preset_additions`, `Recipe` | stays the public API |

Inside `build/`, `crate::build::…` (node.rs:326, python.rs:195) becomes `crate::…`.

**Environment read by the builder.** These become fields of a `BuildEnv` that the CLI fills
from the environment. That keeps the library's behaviour explicit and testable:
- `XDG_CACHE_HOME` (make.rs:20);
- `SOURCE_DATE_EPOCH` (make.rs:1168);
- the test-only mirrors `CANT_BUILD_DEBIAN_MIRROR` and `…_SECURITY_MIRROR` (debian.rs:44, :57);
- `CANT_BUILD_PYPI_FIND_LINKS` (python.rs:326, :622);
- `CANT_BUILD_ALLOW_FILE_URLS` (mod.rs:34, debug builds only);
- the base override (mod.rs:42).

**Workspace crates used:**
- `cant_pack`: `sbom` 25 times, `layout` 6, `pack` 3, `glob` 3, `macho` 2;
- `cant_registry::fetch` 21;
- `cant_store::Digest` 3;
- `cant_launch` 3;
- `cant_manifest` and `cant_policy` 1-2 each.

**External crates used:** serde_json 34, tar 27, flate2 18, toml 13, lzma_rust2 12,
crc32fast 4, serde, ruzstd, bzip2 and zip.

**Platform code:** `cfg(target_os = "linux")` appears only in make.rs tests (1580, 1595), so the
builder is portable already. Since 12.13 it builds on macOS. *Corrected at 15.2:* `mod.rs` also
compiles the build modules only on Linux and macOS (`cfg(any(target_os = "linux", target_os =
"macos"))`), and the crate keeps that gating; elsewhere only the Canfile model and `fmt` compile.

*Also missed in the count above, found at 15.2:* the CLI uses more of the builder than
`main.rs`'s build command. `publish.rs` uses `canfile::{About, Source, AboutVar}` (Can Hub
fields), and `main.rs` also calls `canfile::parse` and `Options` (4219), `allow_file_urls`
(3642, 4222) and `service_base` (3799). They are `pub` in `cant-build`. None of them is a tie
back to the CLI.

### 2.3 One crate, not two

`canfile.rs` needs only these: `cant_manifest`; `cant_pack::layout::Platform`
(canfile.rs:40), whose crate already depends on `cant-launch`; `cant_policy::env_passes`
(:231); and serde.

`cant-import` will fetch metadata and artifacts through `cant_registry::fetch` anyway, which
carries the heavy dependencies (tokio, reqwest, sigstore-verify). A schema-only crate would
therefore save `cant-import` nothing. **Recommendation: one `cant-build` crate holds the model
and the builder**, as the brief's default says.

### 2.4 Steps for 15.2

Each step is its own commit with the same tests. Each is checked by the digests of every
`cantainer/cans` recipe built before and after it (`dev/repro.sh`), plus `dev/check.sh` on
every target.

1. **Inside the CLI crate:**
   - `Runner`, `BuildEnv` and the `Report` callback replace `current_exe()`, the environment
     reads and the `eprintln!`;
   - the two formatting functions move into `build/`.
2. **New crate:** `crates/cant-build` gets `build/` moved as it is, with `pub` items as today's
   `pub mod canfile` plus the `mod.rs` API. The CLI re-exports or calls it, and the unit tests
   move with their code.
3. **`main.rs`** calls `cant_build::…`, and `tests/build.rs` stays in the CLI crate, unchanged.
4. **Publishing:** `cant-build` needs Trusted Publishing set up by the maintainer before the
   release that includes it. A first publish needs the `publish-new-crates` path and the
   maintainer's OK.

**Done 2026-12-27** (32b5da0, f725317, b035262, 3f06149):
- **The ties:** `Context { cant, report }` replaces `current_exe()` and the `eprintln!`. Its
  `report` has cant-registry's `Report` signature, so it is passed straight to the fetch. The
  formatters are `cant_build::fmt`, and `progress::retry_line` is shared with push and pull.
- **The environment reads stayed as they were.** They are test hooks and long-standing user
  variables, and moving them gains `cant-import` nothing. 15.3 can revisit this if the
  planner's purity tests need it.
- **Digests:** every `cantainer/cans` recipe was built with released 0.0.58 and with the new
  `cant`, and every manifest digest was identical: 34 for linux/arm64 (in the VM) and 30 for
  darwin/arm64 (on the Mac).
- **Output:** `cant build --explain` was byte-identical for server-memory, mcp-server-fetch
  and github-mcp-server.
- **Coverage:** 97.44% → 97.45%.

## 3. Upstream sources (checked 2026-12-27)

### 3.1 npm

- **Documents** (https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md):
  - **Full packument:** `GET /{name}` with no Accept header. It carries `license`, `repository`,
    `time`, and `scripts` in each version.
  - **Abbreviated:** sent with `Accept: application/vnd.npm.install-v1+json`. It carries `bin`,
    `engines`, `os`, `cpu`, `dist`, `deprecated` and `hasInstallScript` (abbreviated only).
  - npm asks clients to prefer the abbreviated document when it has what they need.
  - **Live check** of `@modelcontextprotocol/server-memory`: 23 versions, latest 2.2.4.
    - `bin {"mcp-server-memory": "dist/index.js"}`, `engines.node ">=24"`;
    - `license "SEE LICENSE IN LICENSE"`: not SPDX, so it has to be read from the tarball;
    - `dist.integrity` is sha512;
    - `dist.attestations` point to SLSA provenance v1, and `_npmUser.trustedPublisher` is
      GitHub.
- **`bin`** (https://docs.npmjs.com/cli/v12/configuring-npm/package-json): a string means one
  program named after the package, and an object maps names to paths. `engines`, `os`, `cpu`
  and `libc` are advisory to npm, so `cant-import` treats them as constraints.
- **Scripts** (https://docs.npmjs.com/cli/v12/using-npm/scripts):
  - A dependency's `preinstall`, `install` and `postinstall` run on install.
  - A `binding.gyp` with no `install` or `preinstall` script implies `node-gyp rebuild`.
  - `prepare` runs for git dependencies and local installs, not for registry tarballs.
  - The node preset already runs `npm ci --ignore-scripts` (node.rs:87, :218), so packages
    that need their scripts (native addons) are `unsupported` unless a reviewed override says
    otherwise.
- **Terms:**
  - The Open Source Terms (https://docs.npmjs.com/policies/open-source-terms, item 9) allow
    replicating Public Registry data through the public APIs. Item 17 forbids straining the
    service.
  - The crawler policy (https://docs.npmjs.com/policies/crawlers) asks for one request per
    second or less.
  - **For the factory:** fetch only the candidates of a batch, one request at a time, with a
    plain `cantainer` User-Agent. Never crawl.

### 3.2 PyPI

- **APIs** (https://docs.pypi.org/api/):
  - The JSON API (`/pypi/NAME/json`) gives `info.license_expression`, `requires_python`,
    `ownership` and per-file `digests.sha256`.
  - The Simple API JSON (PEP 691; `Accept: application/vnd.pypi.simple.v1+json`, api-version
    1.4) gives `hashes`, `requires-python`, `yanked`, `upload-time`, `provenance`, and
    `core-metadata` (PEP 658/714, its own sha256) for wheels.
  - PyPI recommends the JSON Simple API for new integrations. It has no edge rate limit, but asks
    for a unique User-Agent and no bursts of thousands.
  - **Live check** of `mcp-server-qdrant` 0.9.0: `license_expression: "Apache-2.0"`; the wheel's
    `core-metadata` has its own sha256; and the wheel server answers `accept-ranges: bytes`.
- **Entry points** (https://packaging.python.org/en/latest/specifications/entry-points/):
  - They live in `*.dist-info/entry_points.txt` inside the wheel: INI with `name = module:attr`
    and optional `[extras]`.
  - Since 0.0.55 the preset takes `run = "module:function"`, so reading the wheel's zip (no
    install, no import) gives every console script.
  - Extras in an entry point make it `needs_review`.
- **Wheels run no package code on install** (binary-distribution-format spec). Sdists do, which
  is why the preset passes `--only-binary=:all:` (python.rs:92).
- **Terms:**
  - The PyPI Terms of Service (https://policies.python.org/pypi.org/Terms-of-Service/, effective
    2025-02-25) warn that abusive or excessive API use can lead to suspension.
  - They have no separate clause on reusing metadata.
  - **For the factory:** the same one-request-at-a-time rule as npm, plus the recorded
    package's own license file for what we redistribute (we already do this, 10.3).

### 3.3 The official MCP Registry

- **API** (https://modelcontextprotocol.io/registry/registry-aggregators.md, and the OpenAPI
  file in github.com/modelcontextprotocol/registry):
  - `GET /v0.1/servers`, `/v0.1/servers/{name}/versions[/{version|latest}]`.
  - It has an opaque `cursor` and a `limit`. The live maximum is 100: 500 answered 422.
  - Filters: `search` (a substring of the name), `updated_since` (RFC 3339, always including
    deleted entries) and `version=latest`.
  - The README says v0.1 is frozen (2025-10-24). The about page says the registry is a preview
    with possible breaking changes or data resets.
- **Guidance for aggregators:** poll infrequently ("e.g., once per hour"). Do a full download
  first, then `updated_since` with one timestamp across the pages, checkpointing only after
  every page. Dedupe by name and version, and expect no uptime guarantee.
- **`server.json`** (schema `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json`):
  - `packages[]` has `registryType`, which is not a closed enum (npm, pypi, oci, nuget, mcpb,
    cargo);
  - `identifier`; `version`, exact (no ranges or `latest`); and `transport` (stdio,
    streamable-http, sse);
  - `runtimeHint`, `runtimeArguments`, `packageArguments`;
  - `environmentVariables`, each with `isRequired`, `isSecret`, `format` and `default`;
  - `fileSha256`, which is required only for mcpb.
  - `_meta["io.modelcontextprotocol.registry/official"].status` is active, deprecated or deleted.
- **Namespaces** (https://modelcontextprotocol.io/registry/authentication):
  - `io.github.X/*` proves control of the GitHub account or organisation X, and a reverse-DNS
    name proves control of the domain.
  - Package ownership is claimed by `mcpName` in package.json (npm) or an `mcp-name:` line in
    the README (PyPI).
  - **This proves who published the entry, not that the software is safe or what it needs.**
- **Live check:**
  - A search for `github-mcp-server` returns the official `io.github.github/github-mcp-server`
    as an **OCI image**. It also returns `io.github.crypto-ninja/github-mcp-server`, a **PyPI**
    package of the same name from someone else.
  - The registry has no entry for the official `mcp-server-qdrant`, only third-party
    `*qdrant*` servers.
  - So **names in catalogs aren't identities** (threat 5). Can Hub's own servers are matched by
    canonical package identity and reviewed mappings, never by a search hit.
- **Terms:** none found for the data. The repository's documentation is CC-BY-4.0 and its code
  MIT/Apache-2.0. **To decide (9.5):** the factory treats entries as pointers that it verifies
  against the package registry, and doesn't republish their descriptions until the terms are
  asked about or found.

### 3.4 GitHub releases

- **REST:** `GET /repos/O/R/releases/latest`. Live check of `github/github-mcp-server` v2.4.2:
  - `immutable: true`;
  - each asset has `digest: "sha256:…"` (the REST reference lists `digest` but not its
    algorithm; the live values are sha256);
  - 9 assets, among them a `_checksums.txt`.
  - Unauthenticated requests get 60 per hour per IP (`x-ratelimit-limit: 60`). In Actions,
    `GITHUB_TOKEN` gets 1,000 per hour per repository.
- **Immutable releases**
  (https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases):
  - The tag is locked to its commit, and assets can't be changed or deleted.
  - The release attestation records the tag, commit and assets.
  - 15.6 prefers immutable releases. A mutable release's asset is pinned by our own sha256 and
    marked so in the plan.

### 3.5 Free-tier limits (GitHub Free organisation, public repositories)

| Item | Limit | Source |
|---|---|---|
| Standard hosted runners, macOS included | free and unlimited for public repositories | docs.github.com …/choose-the-runner-for-a-job |
| Concurrent jobs | 20, of which **5 macOS** | docs.github.com/en/actions/reference/limits |
| Job / run time | 6 h per job, 35 days per run | the same |
| Matrix | 256 jobs per run | the same |
| `GITHUB_TOKEN` API | 1,000 requests/h per repository | …/rate-limits-for-the-rest-api |
| Actions cache | 10 GB per repository, evicted after 7 days unused | …/dependency-caching |
| GHCR, public | storage and bandwidth free, with a month's notice before any change | …/product-billing/github-packages |
| Pages | 1 GB site, 100 GB/month soft bandwidth; Actions deploys exempt from 10 builds/h | …/github-pages-limits |

**What this means for the factory:**
- The 5 macOS slots are the real bottleneck, as cans#127 and #128 showed again.
- A factory batch should stay at most at **5 candidates**, each one PR, so one batch never
  starves main's builds.
- The schedule is at most daily, with manual runs for pilots.
- Main's full rebuilds (any `ci/` change) already take one slot per can per platform. The
  factory never edits `ci/`.

## 4. Interfaces (15.3)

```rust
/// A canonical package identity. Parsed from a reference, never from a catalog name alone.
pub enum PackageRef {
    Npm { name: NpmName, version: Option<Version> },      // npm://@scope/name@1.2.3
    Pypi { name: Pep503Name, version: Option<Version> },  // pypi://name==1.2.3
    GithubRelease { owner: String, repo: String, tag: Option<String> }, // github://owner/repo@tag
}

/// Bounded, replayable metadata. Live and fixture implementations; the planner sees only this.
pub trait MetadataSource {
    fn get(&self, req: &MetaRequest) -> Result<MetaDocument, ImportError>; // bytes + sha256 + URL
}

pub struct PackageDescriptor { /* brief §5: schema_version, identity, resolved version,
    artifacts (url, hash, platform), upstream project, runtime constraints, distribution model,
    entry point candidates, declared env names, license evidence, provenance (each field
    tagged with the MetaDocument it came from) */ }

pub fn plan_import(d: &PackageDescriptor, rules: &Ruleset, overrides: &Overrides,
                   targets: &TargetSet) -> ImportPlan;   // pure: no I/O, no clock, no env

pub struct ImportPlan {
    pub status: Status,              // ReadyForLock | NeedsReview | Unsupported
    pub reasons: Vec<Reason>,        // stable codes, sorted
    pub canfile: Option<String>,     // the draft, serialised canonically
    pub proposals: Vec<Proposal>,    // rights proposed, each with its evidence and profile
    pub inputs: PlanInputs,          // what determinism keys on (section 5)
}
```

- **Live sources:** HTTPS only, through `cant_registry::fetch`'s client.
  - Fixed hosts per adapter: registry.npmjs.org, pypi.org, files.pythonhosted.org,
    api.github.com, registry.modelcontextprotocol.io.
  - Metadata documents are capped (8 MiB proposed; the server-memory packument is 88 KiB).
  - **Metadata redirects may not leave the adapter's hosts.** Artifact downloads keep today's
    rule: redirects are followed over HTTPS and the bytes are checked against the pinned hash
    (fetch.rs:288, :500).
- **The planner** reads no files, environment, clock or network. It is the only code that
  writes Canfile text, through the `cant-build` model's serialiser. Free text from upstream
  (descriptions, names) goes only into fields the model validates and escapes.
- **Reason codes** are SCREAMING_SNAKE_CASE, versioned with the ruleset:
  - `ENTRYPOINT_AMBIGUOUS`, `ENTRYPOINT_MISSING`;
  - `INSTALL_SCRIPTS_REQUIRED`, `NATIVE_ADDON`;
  - `SDIST_ONLY`, `ENGINE_UNSUPPORTED`, `PLATFORM_UNSUPPORTED`;
  - `LICENSE_UNKNOWN`, `LICENSE_COPYLEFT_NO_SOURCE`;
  - `IDENTITY_MISMATCH`, `VERSION_YANKED`, `DEPRECATED`;
  - `MUTABLE_RELEASE`, `RIGHTS_NEED_REVIEW`.

**Built in 15.3 (2026-12-27):**
- **The crate:** `crates/cant-import`, with `publish = false` until the CLI depends on it in
  15.4. It has `reference`, `descriptor`, `source` and `plan`, as sketched above, with these
  differences:
  - `plan_import` also takes a `RuntimeTable`, since the pinned runtimes are an input (§5). It
    returns `Err` only for a draft `cant build` would refuse, such as a package name over 64
    characters, which can't be a can's.
  - The plan's JSON carries the draft's sha256, and the draft is its own text file.
  - One more reason code, `DISTRIBUTION_UNSUPPORTED`, for a kind of package the ruleset has no
    draft for (native binaries until 15.6).
  - `ENGINE_UNSUPPORTED` is used already, for a runtime missing from the table.
  - `NATIVE_ADDON`, `MUTABLE_RELEASE` and `LICENSE_COPYLEFT_NO_SOURCE` are defined and wait for
    their adapters.
- **References are stricter than the registries:**
  - npm names are limited to `[a-z0-9._-]` starting with a letter or digit, as every can name
    is;
  - PyPI versions must be in PEP 440's normal form, and normalising other spellings is 15.5's.
- **The serialiser** is `cant_build::canfile::write`. It parses its own text back, so the
  planner can't emit a Canfile the builder refuses.
- **The metadata client** is `cant_registry::meta`: exact hosts per pin, re-checked on every
  redirect (at most 5), the default port, no login, 8 MiB.
- **Goldens:** eleven cases in `crates/cant-import/testdata/plans`, each planned twice and
  compared byte for byte. A changed golden needs a new `RULESET_VERSION`.
- **Checked live:**
  - the ready npm and wheel drafts lock with `cant build --lock`;
  - the npm one (prettier 3.10.3) builds and runs on a Mac;
  - as a deny-all draft, it is refused the file it was given, until a reviewed override grants
    it.
- **Coverage:** 97.45% → 97.48% of lines (the VM, network tests included).

## 5. Determinism and replay (brief §7.1)

**Inputs**, recorded in `PlanInputs` and in the plan's JSON:
- the exact version;
- each `MetaDocument`'s URL and sha256;
- the artifact hashes;
- the `cant-import` version;
- the ruleset version;
- the overrides file's sha256;
- the target set;
- the base snapshot (`debian:trixie@…`) and the runtime table version.

**Not inputs:** dist-tags or `latest`, catalog listings, `updated_since` windows, advisory data
and the clock. These only *choose* what to plan, and the choice is recorded as the exact
version.

**Guarantees:**
- **The same inputs give byte-identical Canfile text and plan JSON.** Keys and lists are sorted,
  there are no timestamps or temporary paths, and the output is LF-terminated UTF-8.
- **Replay** runs the planner on a recorded fixture directory (the `MetaDocument`s by sha256)
  with the network off. The golden tests in 15.3 and 15.4 are replays, and CI fails if a golden
  changes without the ruleset version changing.
- **Locks are the builder's, unchanged:**
  - `cant build --lock` writes them, and then the can's digest is reproducible, as today
    (`repro-*` jobs).
  - A re-import that resolves a new version writes a **new** Canfile proposal.
  - An existing recipe's lock is changed only by the usual relock PR, never by the planner.
- Scan and qualification results live beside the can (Phase 7 reports). They are never part of
  its bytes, so they may change while the can stays byte-identical.

## 6. Threat model (brief §8)

**Stages:**

| Stage | Who runs it | What it may do | Existing mechanism / gap |
|---|---|---|---|
| Discover | factory job, no write token | GET the catalog's API on fixed hosts | **gap:** host-pinned metadata client (15.3) |
| Resolve | `cant import`, PR job | GET package metadata, hash-checked artifacts | `cant_registry::fetch` (https only, hashes, size caps fetch.rs:22) |
| Plan | pure function | none | 15.3 enforces purity: the planner gets no `MetadataSource`, only documents |
| Lock | `cant build --lock` | resolve inside cants (npm, pip) | npm `--ignore-scripts` (node.rs:87), pip `--only-binary=:all:` (python.rs:92), sandboxed `run_in_cant` |
| Build | `cant build` | offline install, pack | pip `--no-index --no-deps` in a cant with no network (python.rs:9), `strip` in a cant |
| Test | cans CI test jobs | run the can under its label | `cant run`, `[test]`, `db-test.py`, `cant lint` (evidence only) |
| Qualify | cans CI gates | licenses, sources, scanners, rights diff | `ci/licenses.py`, `ci/gate.py`, `ci/rights.py`, OSV |
| Publish | `build.yml` on main only | sign and push | cosign keyless, signing only on main after merge; PR jobs have no write token |
| Local execute | the user | approved rights only | signature policy, approval prompt (11.3), `canx` fails closed |

**Threats:**

| # | Threat | Mitigation | Where |
|---|---|---|---|
| 1 | Metadata or workflow injection | typed parsers, the Canfile model's serialiser, no shell. The factory passes candidate data to steps through files, never `${{ }}` in `run:`. Can Hub escapes already (`hub.py` `clean`) | 15.3, 15.7 |
| 2 | Archive or path traversal | `archive.rs` limits: 4 GiB, 100,000 files (:15-23), 40 link hops (:96), link targets ≤ 4 KiB (:389), xz memory cap (:76). The same code for wheels and tarballs | exists |
| 3 | SSRF or network pivots | fixed hosts per adapter for metadata; artifacts only from URLs the metadata gives and hashes pin; https only | 15.3 |
| 4 | Install-time execution | npm scripts off, wheels only, no git or sdist builds. Packages that need them are `unsupported` | exists, plus reason codes |
| 5 | Dependency confusion or squatting | canonical `PackageRef`; catalog entries verified against the package registry (`mcpName` and the like); no fallback from short names; Can Hub names reviewed. Seen live: two `github-mcp-server`s (3.3) | 15.3, 15.7 |
| 6 | Resource exhaustion | metadata caps, fetch caps, archive limits, Actions' 6 h job limit, batch ≤ 5 | 15.3, 15.7 |
| 7 | Cache tampering | `cant-store` verified store, fetch cache keyed by hash (fetch.rs:322), no shared caches between factory candidates' builds | exists |
| 8 | Credential or signing compromise | PR jobs: read-only `GITHUB_TOKEN`, no secrets. Signing only in `build.yml` on main after review. The factory's PR-opening job never runs candidate code | 15.7, 15.8 |
| 9 | Log leakage | `allow_env` logins redacted (0.0.56); `db-test.py` checks `--explain`; `--json` only on stdout | exists, plus 15.4 |
| 10 | Vulnerability changes | weekly OSV and relock PRs (bump-base). Quarantine = remove from Can Hub's index and mark it in the queue. Revocation of offline copies is **not** claimed | 15.9 |
| 11 | Prompt injection or confused deputy | not solved by isolation; documented on the security page; credentials scoped by `allow_env` and the user | docs, 15.8 |

**Gaps** the ADR assigns: the host-pinned metadata client and its caps (15.3); a test that the
factory's workflow passes no `${{ }}` candidate data into shells (15.7); and quarantine
semantics (15.9).

## 7. CLI compatibility (15.4 onward)

- **New subcommand:** `cant import REF [--plan] [--json] [--lock] [--build] [-o DIR]`.
  - `REF` is `npm://NAME[@VERSION]`, `pypi://NAME[==VERSION]` or
    `github://OWNER/REPO[@TAG]`. The scheme is required: there is no guessing from a bare name.
    Phase 20 (20.1) may reuse these references.
  - `--plan` (the default) writes nothing.
  - Without `-o`, the Canfile goes to `./NAME/Canfile`, and an existing file is refused unless
    `--force`.
  - `--lock` and `--build` call the same code as `cant build --lock` and `cant build`.
- **Exit codes**, following `cant`'s own (main.rs:60; `search`/`info` exit 1 for "no" and
  "differ"):
  - 0: `ready_for_lock`, or built;
  - 1: `needs_review`, with the Canfile written only with `--force`;
  - 3: `unsupported`;
  - 2: usage (clap's);
  - 125: an error of `cant` itself (network, I/O), as `EXIT_CANT`.
- **`--json`** writes one JSON document to stdout (the plan, schema-versioned). Diagnostics go
  to stderr.
- **Unchanged:** `canx` and `cant x`, which stay registry-only, so an import is never runnable by
  a short name; `cant install`, which installs Cantainer itself; `cant new`; and
  `cant search`/`info`. `import` was a free subcommand name. It isn't one of `canx`'s reserved
  words (main.rs:719), and it doesn't need to be: `canx` gets no `import`, so `canx import`
  stays a request for a can named `import`.
- **Docs:**
  - the CLI reference is generated from clap;
  - `docs/reference/import.md` lists the reason codes and the plan's JSON schema;
  - `docs/guides/import-a-package.md`;
  - all when 15.4 ships.

**Built in 15.4 (2026-12-27):**
- **The command** is as above, with these differences:
  - there is no `--plan` flag: planning is what happens without `-o`, `--lock` or `--build`;
  - `--targets` takes a comma-separated list;
  - `--overrides`, `--record` and `--replay` were added, and `--lock` and `--build` exclude each
    other.
  - pypi:// and github:// exit 3 until 15.5 and 15.6.
- **The npm adapter** reads the per-version document (`/NAME/VERSION`, 3–6 KB) rather than the
  packument (764 KB for prettier). `/NAME/latest` only chooses the version.
  - The tarball must match `dist.integrity`, and is unpacked with `cant_build::archive`.
  - Its `package.json` is the authority for `bin`, scripts, `binding.gyp`, dependencies,
    `os`/`cpu`, `engines` and the license.
- **Ruleset 2:**
  - the runtime table (`crates/cant-import/runtimes.toml`, version 2026-12-27) is ordered by
    preference and holds the Debian base;
  - `engines.node` is evaluated with nodejs-semver 8.0.1;
  - overrides are applied: `args`, `capabilities`, `env` and a reviewed `spdx`. An override
    must cover every planned target, and two matching ones are an error.
  - One new code, `DEPENDENCY_UNSUPPORTED`.
  - Adapters report diagnostics that become reasons.
- **Classification:** `stdio_mcp` from `mcpName` or a dependency on an MCP SDK.
  server-memory declares `mcpName`.
- **The pilots:**
  - prettier 3.10.3 imports, builds and runs on Linux and on a Mac.
  - server-memory 2.2.3, recorded in `testdata/npm` and imported with the override its
    recipe's rights amount to, has the cans recipe's label (the description aside), runtime,
    source, base and darwin build. 2.2.4 locks live.
- **Not covered:** a dependency's own install scripts never run (`--ignore-scripts`). A package
  that needs them fails its `[test]` in cans CI; reading them from the lock is 15.8's.
- **Coverage:** 97.48% → 97.51% of lines (the VM, network tests included).

**Built in 15.5 (2026-12-28):**
- **`cant import pypi://NAME[==VERSION]`**, through `LiveSource::PYPI` (pypi.org,
  files.pythonhosted.org), with `--record`/`--replay` as for npm.
- **The PyPI adapter** (`cant_import::pypi`) reads the version's JSON and one wheel, the pure
  one if there is one, checked against PyPI's SHA-256 and opened with `cant_build::archive`:
  - only `.dist-info/METADATA` and `entry_points.txt` are written (1 MiB each); every member's
    name is kept, so a console script whose module isn't in the wheel is left out;
  - `METADATA` gives the identity, `Requires-Python`, the license (the builder's rule, now
    `cant_build::wheels::license`), `Requires-Dist` and the `mcp-name:` marker.
- **Ruleset 3:**
  - the Python is the table's first that `requires_python` allows and whose wheels cover the
    most targets, by `cant_build::wheels::fits`, the builder's own tag rule;
  - `LICENSE_COPYLEFT_NO_SOURCE` for a copyleft or unknown license with no sdist and platform
    wheels;
  - PyPI direct references are `DEPENDENCY_UNSUPPORTED`.
  - The golden table is `golden-3` (CPython 3.13, then 3.12), with seven new pypi cases.
- **Deviations from the plan:**
  - no descriptor schema change, as planned, but sdists are artifacts under `any` (the source
    a copyleft wheel's lock pins), and the planner tells wheels from sdists by file name;
  - the plan records the normalised request, not the spelling typed;
  - `reviewed_in` must be a pull request, so the fixture override for mcp-server-fetch cites
    cans#38, which reviewed the recipe for all three targets (the label came with 4a19fa9,
    pushed without one).
- **The pilots:**
  - yamllint 1.38.0 (GPL-3.0-or-later, its pure wheel its own source) imports, locks and builds
    on a Mac, and the can prints its version.
  - mcp-server-fetch 2026.12.25, recorded in `testdata/pypi` and imported with the override its
    recipe's rights amount to, has the recipe's rights: the network, no files.
- **Coverage:** 97.51% → 97.58% of lines (the VM, network tests included); `wheels.rs` and
  `plan.rs` at 100%, `pypi.rs` 98.9%.

**Built in 15.6 (2026-12-28):**
- **`cant import github://OWNER/REPO[@TAG]`**, through the GitHub pin, with `--record` and
  `--replay` as for the other registries.
- **The adapter** (`cant_import::github`) reads the release, the repository and its license,
  chooses one asset per target by the documented patterns or the override's `assets`,
  downloads and checks each, opens it with `cant_build::archive` (its one top directory left
  out), and finds the program with `cant_build::check_program`.
- **The builder:** `[build] strip_top_dir` (binary preset, `[build.darwin]` inherits it or
  sets its own) through `archive::top_dir`/`unpack_stripped`, at lock and build;
  `check_program` exported.
- **Ruleset 4 and schema 2** as decided; overrides gain `program_args`, `mcp`, `program` and
  `assets`.
- **Deviations from the plan:**
  - the override's path field is `program`, not `run`: overrides hold no commands, and a test
    has always refused `run` in them;
  - the adapter sees the overrides, since their `assets` and `program` choose what it downloads
    and opens; the planner still applies everything else;
  - the repository document is read first, and the license only when it names one, since
    GitHub answers 404 for a repository without one and a recording keeps only successes;
  - the asset the program was found in is a document of the descriptor, as npm's tarball is.
- **The pilots, live:**
  - gh v2.108.0 (`cli/cli`): wrapped archives, a tar.gz on Linux and a zip on macOS, imported,
    locked for all three targets with its checksums, built on a Mac, `gh --version` 2.108.0;
  - github-mcp-server v2.4.2 with the override its recipe amounts to: the draft's label and
    build fields equal cans's recipe's (version and description aside); built on a Mac, it
    answers MCP `initialize` and lists 48 tools.
- **Coverage:** 97.58% → 97.66% of lines (the VM, network tests included); `plan.rs` at
  100%, `github.rs` 99.2%.

## 8. Permission proposals and the factory's queue

**Permissions:**
- The brief's profiles (deny-all, explicit-input-ro, explicit-output-rw, private-state,
  restricted-api-client, database-client, browser-automation) are **names for proposals**.
- The generated label starts from deny-all. A proposal carries its evidence: an upstream claim
  (for example `environmentVariables`), a `cant lint` observation from the cans CI, or a
  reviewed override.
- **Only a reviewed override, or a person editing the Canfile in the PR, grants a right.**
- Overrides are TOML in `cantainer/cans`. Each is keyed by canonical identity and a version
  range, with the targets, the rights, a rationale and the reviewer's PR. They have no commands
  or free shell, and upstream metadata can't write them.

**The queue** (recommended; decision 9.1):
- **Where:** `factory/queue.json` in `cantainer/cans`, with the brief's schema (§10.3) and
  states.
- **How it changes:**
  - It changes only through the factory's PRs: one PR per candidate, carrying its recipe and its
    queue entry.
  - Plus one bookkeeping PR per run, for entries that end without a recipe (`unsupported`,
    `failed`, `retry_scheduled`).
- **Runs** are serialised by a `concurrency: factory` group, so two runs never edit the file at
  once. A PR whose entry changed on main is rebased by the next run.
- **Fingerprints** (identity, version, metadata hashes, ruleset and generator versions,
  overrides hash, targets) skip unchanged deterministic failures. Transient failures are
  retried with bounded backoff, recorded as attempts.
- **Actions caches are never state.**
- **Rejected:**
  - issues as the queue (unbounded API calls, not diffable);
  - an orphan state branch (unreviewed writes);
  - Actions artifacts (expire, not reviewed).

**Built in 15.7 (2026-12-28):** the queue, discovery and `cant factory` as in
design/CAN-FACTORY-OPS.md, and cantainer/cans's `factory/` with `factory.yml`.
- **Measured:** a full read of the MCP Registry is 109,406 entries in 18 minutes; 30,576 local
  npm or PyPI candidates; left out 71,702 remote-only, 2,560 mcpb, 1,676 deprecated, 1,184 OCI,
  856 without a package, 411 streamable-http, 214 cargo, 207 NuGet, 20 SSE.
- **Deviations from the plan:**
  - the admission rule (verified namespaces, 500 new a run), the maintainer's choice once the
    registry's size was known;
  - discoveries are full or incremental (only a full read makes items stale);
  - the check is `factory/check.py`, and stricter: no expression in a `run:` script at all;
  - each run starts from the open queue pull request's queue, on one force-pushed branch.
- **First batch, live:** the five most urgent were updates to existing cans (server-git,
  server-filesystem, server-memory, sequential-thinking, Supabase): one ready, four needing
  review (the official servers' `SEE LICENSE IN LICENSE`, Supabase's declared env names).
- **Coverage:** 97.66% -> 97.70%.

**Built in 15.8 (2026-12-29; released in 0.0.61):** recipe pull requests and their read-back,
as in design/CAN-FACTORY-OPS.md "Recipe pull requests (15.8)".
- **In cantainer:** the `testing` and `qualified` states, each item's pull request and level,
  `sync` over a typed list of pull requests, `cant factory draft|check-draft|sync`, the
  report's open pull requests and failed checks; `DEPENDENCY_INSTALL_SCRIPT` at `--lock`
  (ruleset 5).
- **In cantainer/cans:** `factory.yml`'s two jobs (`queue` without secrets, `propose` with the
  `cantainer-bot` App's token, running no package code), cans#139 and #143; build.yml on
  0.0.61 (cans#138).
- **Deviation from the plan:** the level is `startup_tested`, not `tested`, without a tool
  call; such a pull request is `review_required` (`needs_test_call`).
- **Acceptance (stage F), live:** arxiv-mcp-server, never listed before, was discovered in
  the MCP Registry, imported, drafted (cans#149), reviewed (tool calls, rights, license
  exceptions; its override cans#147/#148), built and tested on three platforms, merged by
  the maintainer, signed and published by build.yml, pulled without a token, run (a real
  `get_abstract` call) and listed on Can Hub; no AI in the factory, no paid infrastructure.
  The bad candidates (the browser servers, cans#140/#141) failed and couldn't publish. The
  pilot's outcomes and the weaknesses found are in CAN-FACTORY-OPS.md "The first pilot".
- **Coverage:** 97.70% -> 97.73%.

**Built in 15.9 (2026-12-29/30; released in 0.0.62 and 0.0.63):** maintenance, as in
design/CAN-FACTORY-OPS.md "Pre-draft checks", "Updates" and "Advisories, re-checks, quarantine
and metrics".
- **Part 1 (0.0.62, cans#162):** updates of existing recipes (the index's latest, never lower
  than the published version, compared per ecosystem), `cant factory hold` for drafts that fail
  `factory/precheck.py` (build, licenses, start-up) before any pull request, the label's rights
  and their sources in the PR text, per-recipe `license-exceptions.toml`; python-build-standalone's
  SQLite as `blessing`.
- **Part 2 (0.0.63, cans#163):** `advise` (OSV per published can), re-checks every 7 days,
  `reconcile --quarantine` with a reviewed `factory/quarantine.toml` (Can Hub's index only; the
  factory flags candidates, a person decides), `metrics` and `report --metrics`.
- **Found on the way (0.0.64):** on macOS a can's root held hard links to the store, and the
  kernel could name the program by its store path, so qwen3-0.6b's `@rpath` libraries failed
  to load in cans#163's first test-darwin; roots are APFS clones since (ARCHITECTURE.md
  "macOS can roots are clones").
- **Acceptance, live (2026-12-30, factory run 52740104090):** five update PRs drafted, prechecked
  and opened by the factory (cans#166 arxiv-mcp-server 0.8.5, #167 mcp-server-fetch, #168
  mcp-server-git, #169 mcp-server-time 2026.12.25, #170 server-memory 2.2.4), each touching only
  its recipe, the python ones dropping the exceptions their new locks made stale.
- **Not in 15.9:** the Go and .NET adapters (#183, #184) stay Deferred; more catalogs wait for
  their reuse terms.
- **Coverage:** 97.73% -> 97.80%.

## 9. Decisions (approved 2026-12-27, as recommended)

1. **Where the queue lives:** `factory/queue.json` in `cantainer/cans`, changed only by
   factory PRs (section 8). *Recommended.*
2. **Qualification levels:**
   - `built`: the can is reproducible.
   - `tested`: its `[test]` passes, with tool calls for MCP servers.
   - `qualified`: tested, plus licenses, sources, scanners and the rights diff accepted.
   - Publishing needs `qualified` **and a human merge of the recipe PR**. No level publishes
     without review at first. *Recommended.*
3. **Pilot packages for 15.4:** a plain npm CLI (proposed: `prettier`; 3.10.3 has one `bin`,
   no dependencies, no install script and `engines.node >=14`, checked live) and `@modelcontextprotocol/server-memory`.
   Its hand-written recipe gives a golden comparison: the imported Canfile should match it, apart
   from reviewed rights.
4. **Reason codes as a public contract:** yes from 15.4, versioned with the ruleset and
   documented. Codes are added, never renamed. *Recommended.*
5. **MCP Registry metadata:** used only as pointers (identity, version, env names as evidence)
   and verified against the package registry. Its descriptions aren't republished on Can Hub
   until its terms are clear; Can Hub keeps writing its own. *Recommended.*
6. **Batch size and schedule:** at most 5 candidates per run, at most daily, plus manual runs.
   *Recommended*, because of the 5 macOS slots.

## 10. What changes in the plan

- **15.2:** the four steps in 2.4.
- **15.3:** the host-pinned metadata client and its caps join the skeleton.
- **15.4:** the pilots and exit codes from 9.3 and section 7.
- **15.7:** the queue as in section 8, and the workflow-injection test.
- **15.9:** quarantine semantics.
- None of these steps is new work outside Phase 15; they are details of existing steps.
