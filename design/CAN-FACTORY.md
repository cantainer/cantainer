# Can Factory: continuous ecosystem ingestion

**Status: Phase 15, added 2026-12-13 (the maintainer's first brief) and re-scoped 2026-12-27
(the second brief, "Deterministic Can Import and Can Factory", 2026-12-26); nothing designed
or built yet.** [PLAN-MCP-CANS.md](PLAN-MCP-CANS.md) Phases 15 and 20 turn it into steps. Both
briefs are kept as the maintainer wrote them, the second at the end of this file. Where they
differ, the second one holds.

## Decisions (maintainer, 2026-12-27)

- **The second brief re-scopes Phase 15.** The factory is built on one deterministic import
  engine in Rust (`cant-import`) with package adapters (npm, then PyPI wheels, then GitHub
  release binaries) that write ordinary Canfiles for the existing builder; catalogs (the
  official MCP Registry, the 150-server backlog) feed it in 15.7. Steps 15.1-15.10 in the plan.
- **No AI in the product.** This replaces the first brief's "AI-assisted recipe generation
  optional": no model, API or agent is a dependency of the importer or the factory (AI may
  still help write the code).
- **The builder becomes a library** (`cant-build`, extracted from the CLI crate in small steps,
  one Canfile schema), so `cant-import` doesn't depend on the CLI (15.2).
- **The local runner is its own phase, Phase 20** (brief section 11), after 15.4 and 15.5. Its
  reference syntax is decided at 20.1.
- **Phase 8 stays separate**; it reuses package identity, provenance and the cache where they
  fit.
- **Order:** 19.1 batch C first (Qdrant was in progress), then 15.1. Phase 19 from 19.2 on is
  built through `cant import` once 15.4 and 15.5 work, not by hand; 19.1's servers are 15.4's
  real-world fixtures.
- **New crates** (`cant-import`, `cant-build`) on crates.io need the maintainer's Trusted
  Publishing set-up and, as always, a question before any `cargo publish`.

## First reading (to verify in 15.1)

**Verified in 15.1 (2026-12-27):** [CAN-IMPORT.md](CAN-IMPORT.md) is the ADR: the measured
builder coupling, the upstream schemas and terms, the free-tier limits, the threat model and
the open decisions. Where it differs from this reading, it holds.

What already exists and the factory builds on:

- **Recipes and the build:** `cant build` turns a Canfile (`node`, `python`, `binary` presets)
  into a reproducible can with a lock, SBOM, licenses and source pointers (10.3). The
  `cantainer/cans` CI builds, tests (also through `canx`), signs (cosign keyless, `build.yml`
  on main) and pushes 16 cans to public GHCR packages. A generated Canfile is the same file a
  person writes; the factory's output is a recipe PR or commit, not a new format.
- **Can Hub is Phase 14.** Section 6 of the brief is Phase 14's catalog (`index.json`, can pages,
  `canx search/info`). Phase 15 feeds it; it doesn't build a second catalog. 14.1's decisions
  (format, where the index lives, `[about]` metadata, reserved names) come first or together.
- **Trust stays where it is.** Signature against `policy.toml`, digest pin, approval prompt
  (Phase 11). A catalog or a generated permission set never grants anything (Phase 14
  principle). Permission expansion between versions is already a diff at approval time (11.3).
- **Licensing:** `ci/licenses.py` with reviewed exceptions, `cant push` refuses copyleft without
  a source (10.3c-d).

What it overlaps or depends on:

- Phase 7 (can reports) and Phase 13.2 (resources in Canfiles) shape what a generated Canfile
  can say.
- Section 4's "separate untrusted build execution from signing" matches the cans CI's split
  today (build jobs without write tokens, signing on main); 15.1 checks it holds when the
  recipe itself is machine-generated.
- "Safely constrained runtime observation" for permissions: running the candidate inside a cant
  with everything denied and reading the denials (`--explain`, can reports) is the obvious
  start; it must never be the trusted source of a permission (brief, section 4).

Open questions for 15.1: the place of Phase 15 in the order (it needs 14.1-14.2 at least);
where the queue and state live (a branch or files in `cantainer/cans`, issues, or Actions
caches); which catalogs' licenses allow reusing their metadata; the review-queue form (PRs);
GitHub Actions and GHCR quotas for public repositories.

---

## The maintainer's brief (2026-12-13)

### New Cantainer Phase: Can Factory — Continuous Ecosystem Ingestion

#### Vision

Transform Cantainer from a manually curated collection of executable capsules into a continuously growing software ecosystem.

Build an autonomous, GitHub Actions-driven Can Factory that discovers software across existing package registries and catalogs, processes packages incrementally, generates native Canfiles, builds and validates cans, and publishes successfully qualified artifacts to Can Hub.

The factory should continuously reconcile external ecosystems with the Cantainer ecosystem.

The long-term goal is to make thousands of existing software packages available as reproducible, signed, permission-constrained cans with minimal human intervention.

#### 1. Source adapters

Implement a modular discovery and ingestion framework supporting:

- Official MCP Registry.
- ToolHive Catalog.
- Docker MCP Registry.
- MCPB.
- npm.
- PyPI.
- Cargo.
- Nixpkgs.
- Wolfi.
- Other suitable package catalogs.

Start with MCP servers as the primary use case.

Reuse existing open-source metadata, schemas, implementations, and package definitions wherever legally and technically appropriate.

Normalize external package definitions into a common internal representation containing identity, version, source, runtime, entrypoint, dependencies, configuration, permissions, licensing and provenance.

#### 2. Continuous reconciliation

Implement a scheduled GitHub Actions workflow that:

- Discovers new packages and upstream versions.
- Compares them against existing cans, recipes and previously attempted imports.
- Identifies missing or outdated cans.
- Adds eligible candidates to a persistent processing queue.
- Prioritizes popular, compatible and strategically valuable packages.
- Deduplicates packages appearing in multiple catalogs.

Treat external catalogs as continuously changing desired-state inputs.

Support pagination, incremental discovery, rate limits, checkpoints and resumable processing.

#### 3. Automated Can Factory

Implement a package-processing workflow that handles candidates individually or in small, configurable batches.

For each candidate:

1. Resolve and verify upstream package metadata.
2. Determine the appropriate runtime and build strategy.
3. Generate a candidate Canfile.
4. Derive candidate permissions from available metadata, static analysis and safely constrained runtime observation.
5. Resolve and lock all dependencies and source artifacts.
6. Build the can reproducibly.
7. Generate and validate its SBOM.
8. Verify licensing and source-distribution requirements.
9. Execute functional and security tests.
10. Sign and publish qualified artifacts.
11. Update Can Hub metadata.
12. Record processing results and provenance.

One package's failure must not interrupt processing of other packages.

Prefer deterministic automation. AI-assisted recipe generation may be supported as an optional fallback, but must not be a mandatory dependency or trusted security authority.

#### 4. Qualification and trust

Introduce explicit package lifecycle states:

- Discovered.
- Queued.
- Unsupported.
- Building.
- Build failed.
- Testing.
- Review required.
- Qualified.
- Published.
- Update available.
- Quarantined.

Automatically generated permissions must not be considered trusted simply because an application successfully executes.

Only publish packages to the trusted catalog when they satisfy defined security, reproducibility, licensing and functional qualification criteria.

Candidates requiring broad permissions, native build scripts, uncertain licensing or unsupported runtime features must enter a review queue.

Separate untrusted build execution from signing and publishing credentials.

Never execute imported package code with unrestricted access to GitHub Actions secrets or repository write permissions.

#### 5. MCP-specific qualification

For MCP servers, implement automated protocol-level validation:

- Server startup and shutdown.
- MCP initialization.
- Capability negotiation.
- Tool and resource discovery.
- Configuration schema validation.
- Secret requirements.
- Filesystem confinement.
- Network policy enforcement.
- Correct stdio behavior.

Support mock services and test credentials where external APIs are required.

Do not classify a server as fully validated when essential functionality could not be tested.

#### 6. Can Hub

Build Can Hub as a generated, publicly accessible software catalog.

Each entry should expose:

- Package identity, description and upstream project.
- Available versions and architectures.
- Can digest and signature information.
- Declared permissions.
- Required configuration and secrets.
- SBOM and licensing information.
- Build provenance.
- Qualification status.
- Installation and execution commands.
- MCP client configuration examples, where applicable.

Prefer existing infrastructure:

- GHCR for artifact distribution.
- GitHub repositories for recipes and catalog state.
- GitHub Actions for automation.
- GitHub Pages for the generated catalog.
- Static JSON indexes for machine-readable discovery.

Avoid introducing dedicated servers, databases or paid infrastructure unless genuinely required.

Investigate extending the CLI with native Can Hub search and discovery.

#### 7. Continuous maintenance

The factory must also maintain existing cans.

Implement automated handling of:

- Upstream version changes.
- Dependency updates.
- Security advisories.
- Rebuilds after Cantainer runtime changes.
- Failed and flaky builds.
- Deprecated or abandoned packages.
- Revoked or quarantined artifacts.

Permission expansions between versions must be detected and require renewed qualification and appropriate approval.

Preserve immutable artifacts and historical versions.

#### 8. Operational constraints

Design the system to operate within GitHub Actions and GHCR quotas.

Support configurable limits for packages processed per run, workflow duration, concurrency, storage consumption and retry frequency.

Use content-addressed caching and existing Cantainer deduplication mechanisms.

Do not repeatedly attempt unchanged packages with deterministic failures.

Do not require paid AI APIs.

Make every processing step observable and resumable.

#### 9. Repository architecture

Evaluate implementing the factory primarily within `cantainer/cans`, keeping reusable importer and builder functionality within `cantainer/cantainer` where appropriate.

Avoid unnecessary repository proliferation.

Generated Canfiles should be standard, human-readable, reviewable Cantainer recipes. Preserve the ability for contributors to maintain recipes manually.

#### 10. Implementation phases

Phase A — Research existing catalogs, verify licenses, and design normalized package metadata and persistent queue semantics.

Phase B — Implement one MCP catalog adapter and demonstrate end-to-end generation of multiple native cans.

Phase C — Implement scheduled discovery, reconciliation and incremental package processing.

Phase D — Introduce automated qualification, secure signing, publishing and Can Hub generation.

Phase E — Implement continuous updates, vulnerability handling and additional source adapters.

Phase F — Expand beyond MCP servers into general-purpose native software.

Follow existing repository governance, architectural constraints and `CLAUDE.md`. Obtain maintainer approval for major architectural decisions.

#### Success criteria

Demonstrate that the factory can:

- Discover previously unknown software automatically.
- Generate working native Canfiles without manual package research.
- Process packages continuously across independent workflow runs.
- Recover from failures without losing progress.
- Publish qualified, signed and reproducible cans.
- Keep Can Hub synchronized with upstream ecosystems.
- Maintain strict security and licensing guarantees.
- Operate with minimal or zero infrastructure costs.

The primary measure of success is not the number of discovered packages, but the number of useful, securely qualified cans that can be maintained automatically.

**Build the factory, not the inventory.**

---

## The maintainer's second brief (2026-12-26)

Kept as written (headings moved down two levels to fit this file).

### Cantainer: Deterministic Can Import and Can Factory
#### Comprehensive implementation brief for a coding agent

**Status:** Proposed design and implementation plan. Obtain maintainer approval before major architectural changes.

**Context:** Cantainer, 2026-12-26. The core workspace was at version 0.0.56 when this brief was prepared. Reconcile this plan with the latest checkout, repository instructions, issue tracker, and current security guarantees before implementation.

**Strategic objective:** Make Cantainer the universal, permission-controlled execution layer for third-party command-line software and AI tools. MCP servers are the first adoption wedge, not the boundary of the product.

---

#### 1. Mission and product vision

Cantainer already provides an executable-centric, kernel-enforced sandbox, a declarative Canfile, reproducible packaging, OCI distribution, signature verification, user approval, a content-addressed store, a growing public catalog, and automated security checks. The next step is to remove the manual packaging bottleneck.

Develop a deterministic importer that transforms existing software distributions into Cantainer-native artifacts. Use this engine in two complementary products:

1. **Can Factory:** A continuously operating public-catalog ingestion pipeline. It discovers software, generates draft Canfiles, qualifies them, and publishes approved cans through existing Cantainer infrastructure.
2. **Universal package runner:** A local, on-demand workflow that imports an explicitly selected upstream package, locks its dependencies, builds and caches a can, presents its effective rights, and permits execution only under explicit user or trusted policy authorization.

The first product supplies discoverability, independent qualification and signed public distribution. The second makes the accessible software ecosystem effectively unbounded: an eligible npm or Python CLI need not already have an entry on Can Hub.

A longer-term third consumer is **secure dependency installation**, where package-manager lifecycle hooks execute with per-package permissions. It should reuse relevant metadata, identity, provenance, cache and resolution primitives, but is not identical to building a distributable can.

##### 1.1 Intended user experience

All new commands in this brief are illustrative proposals, not current functionality or final CLI contracts.

~~~sh
# Existing curated experience: preserve it.
canx server-memory

# Explicitly import software from existing ecosystems.
cant import npm://prettier
cant import pypi://ruff

# Produce a deterministic and machine-readable import plan.
cant import npm://prettier --plan --json

# Potential future on-demand execution experience.
canx npm://prettier -- --version
canx pypi://ruff@<version> -- check src/

# Future sources, when supported and qualified.
cant import github://owner/project@<release>
cant import cargo://ripgrep@<version>
~~~

Users should not need to hand-write Canfiles for straightforward packages. Maintainers should not research every new release of an already supported package individually. AI agents should not need unrestricted npm, pip, shell access or host credentials to run third-party tools.

**Primary product principle:** Make the convenient path the permission-controlled path. Never make compatibility or automation an excuse to broaden the execution boundary.

---

#### 2. Repository reconnaissance and project governance

Read the current repository instructions, including CLAUDE.md, any applicable AGENTS.md, CONTRIBUTING, SECURITY, architecture, release guidance, and the current project board. Verify the implementation and version of every interface before depending on it.

Existing project material:

- [Core repository](https://github.com/cantainer/cantainer)
- [Cans repository](https://github.com/cantainer/cans)
- [Project board](https://github.com/orgs/cantainer/projects/1)
- [Phase 15: Can Factory, #125](https://github.com/cantainer/cantainer/issues/125)
- [Existing Can Factory brief](https://github.com/cantainer/cantainer/blob/main/design/CAN-FACTORY.md)
- [Phase 19: 150 MCP servers, #173](https://github.com/cantainer/cantainer/issues/173)
- [Phase 8: package-manager installation scripts, #11](https://github.com/cantainer/cantainer/issues/11)
- [Phase 14: Can Hub, #16](https://github.com/cantainer/cantainer/issues/16)
- [Native Windows, #145](https://github.com/cantainer/cantainer/issues/145)
- [150-server machine-readable backlog](https://github.com/cantainer/cantainer/blob/main/design/research/Can-Hub-MCP-Backlog-150.json)
- [Canfile reference](https://cantainer.github.io/cantainer/latest/reference/canfile/)
- [Architecture](https://github.com/cantainer/cantainer/blob/main/design/ARCHITECTURE.md)
- [Development phase plan](https://github.com/cantainer/cantainer/blob/main/design/PLAN-MCP-CANS.md)
- [Phase 8 research](https://github.com/cantainer/cantainer/blob/main/design/research/PM-SCRIPTS-AS-CANS.md)
- [Can format](https://github.com/cantainer/cantainer/blob/main/spec/can-format.md)
- [Current threat model and limitations](https://cantainer.github.io/cantainer/latest/security/)
- [Can Hub](https://cantainer.github.io/cans/)
- [Cans contribution and CI conventions](https://github.com/cantainer/cans/blob/main/CONTRIBUTING.md)

Extend Phase 15 rather than inventing another factory. Coordinate Phase 19 with the shared importer and use its flagship candidates as real-world fixtures. Do not duplicate existing issues. Propose a follow-on phase for the local universal runner if it exceeds Phase 15's scope. Keep Phase 8 separate while planning reusable interfaces.

Propose a plan and record decisions, migration risks, alternatives, and open questions. Obtain maintainer approval before building larger pieces. Use existing phase/sub-issue and board/status/release conventions. Follow the latest repository rules for small commits, testing, coverage, pushes, review, and release gates. Never publish Rust crates or create new production signing authority without required approval.

---

#### 3. Non-negotiable constraints

- **Deterministic code, no AI dependency.** No paid or free LLM API, inference model, AI-assisted runtime decision, or agent-in-the-loop prerequisite. Use protocol schemas, parsers, typed adapters, documented rules and reviewed overrides. AI may assist implementation, but must not be a dependency of the delivered product.
- Rust for the core engine. Follow workspace edition, MSRV, unsafe-code restrictions, dependency vetting, and dual MIT/Apache-2.0 licensing. Existing CI scripts may orchestrate the Rust executable; do not implement a competing importer in Python or shell.
- No daemon, required root privileges, container engine, paid build service, dedicated hosted service or database for normal use.
- Reuse existing manifest, Canfile, builder, lockfile, can format, store, packer, registry, policy, signing and qualification machinery. Do not create a parallel dependency solver, artifact format, sandbox or trust scheme.
- Treat upstream metadata as evidence, never authority. Software cannot grant itself permissions, run arbitrary host commands, obtain user secrets, mark itself safe, or publish itself.
- Fail closed for required isolation capabilities, invalid metadata, ambiguous package identity or entry point, unsupported build behavior, unverifiable inputs and unapproved rights.
- Preserve existing CLI behavior, short-name resolution, curated package identities, exit codes, stdout/stderr behavior and security guarantees.
- Compile on all existing supported targets. Platform-specific build/execution must follow existing cfg and stub conventions. Do not claim native Windows support before that phase establishes actual guarantees.
- Do not implicitly execute downloaded code. Separate discovery, resolution, building, testing, approval, execution and publication.
- Design **Can Factory for $0 infrastructure cost** within applicable free service policies, quotas and operational limits.
- Never loosen permissions, skip hashes or qualification gates, weaken scanner thresholds, accept uncertain licensing, or misrepresent tests to meet an inventory target.

---

#### 4. Architecture and crate boundaries

##### 4.1 Observed starting point

At the assessed revision, the workspace contains:

- **cantainer**: CLI executable, including src/build/, src/canx.rs, src/discover.rs, src/approve.rs and src/install.rs.
- **cant-manifest**: Manifest types and validation.
- **cant-policy**: Capability model, rights and attenuation.
- **cant-launch**: Platform-specific sandbox planning and enforcement.
- **cant-pack**: Can tree, OCI layout, packing and installation.
- **cant-store**: Content-addressed verified storage.
- **cant-registry**: Fetch, OCI distribution and verification.
- **cant-proxy**: Network allowlist enforcement support.

The existing builder already supports Node/npm, Python wheels and upstream native binary presets, with locking and platform-specific inputs. It performs dependency resolution, verified fetching, sandboxed installation and packing. Keep it.

Important compatibility details:

- The current Python preset invokes a Python module using the -m option. A wheel's console-script callable is not necessarily such a module. Never generate an invalid assumption; either support genuine console entry points in the builder or reject the case.
- The existing native-binary preset supports architecture-specific upstream archive URLs, checksums, licensing and source metadata.
- The CLI's cant new scaffolds a manifest; cant search/info discovers already distributed cans.
- canx currently runs published cans and explicitly refuses local artifacts.
- cant install installs Cantainer itself. Do not accidentally change its behavior.

##### 4.2 Introduce a new Rust library: cant-import

Working crate name: **cant-import**, consistent with existing crate names. The informal feature may be called "can import".

~~~text
crates/cant-import/
  Cargo.toml
  src/
    lib.rs
    identity.rs
    descriptor.rs
    metadata.rs
    resolver.rs
    generator.rs
    profiles.rs
    provenance.rs
    diagnostics.rs
    adapters/
      mod.rs
      npm.rs
      pypi.rs
      github.rs
      cargo.rs        # later
    catalogs/
      mod.rs
      mcp_registry.rs
      toolhive.rs     # later
      mcpb.rs         # later
  tests/
    fixtures/
    golden/
~~~

The layout is illustrative, not a mandate to create empty modules or premature abstractions. Start with abstractions exercised by the first working adapters.

Responsibilities:

- Parse explicit package references and canonicalize identities.
- Discover candidates through supported catalog adapters.
- Resolve bounded, typed metadata through package adapters and record provenance.
- Normalize inputs into a common package descriptor.
- Select existing build presets, pinned compatible runtimes, and supported target platforms with versioned rules.
- Identify valid executable entry points or report ambiguities.
- Generate a **draft typed Canfile**, proposed permissions, diagnostics and import report.
- Support structured, reviewed per-package overrides.
- Distinguish upstream claims, runtime observations and maintainer-authorized permissions.

Not its responsibilities:

- Kernel policy enforcement or bypass.
- Full dependency resolution and artifact installation already handled by existing components.
- Approval persistence, signature policy or publishing decisions.
- Signing and pushing.
- Public factory queue and scheduling.
- Ad hoc shell command execution or arbitrary builds.

##### 4.3 Incrementally extract cant-build

The existing builder lives inside the binary CLI crate. Do not make cant-import depend on the CLI crate and do not duplicate the Canfile schema.

Preferred end state: a reusable **cant-build** library exposing typed Canfile validation, locking and building.

Migration strategy:

1. Measure current code coupling. Identify Canfile parser/types, platform and builder capabilities, progress reporting, existing cache, and process-launch dependencies.
2. Extract/reuse the typed Canfile model first if it simplifies migration. Preserve current schema, strict validation, marker, lock semantics, generated fields and existing recipes.
3. Move builder logic into cant-build in small tested steps. Preserve the current CLI's outputs, cache behavior and existing artifact digests given identical inputs.
4. Separate CLI progress/reporting from library work. Review how the builder invokes cant for sandboxed package-manager operations; define explicit execution context/interfaces without a reverse dependency on the CLI or unrestricted shell.
5. Delegate dependency locking to the existing builder. The importer identifies packages and produces recipes; the builder computes the verified build inputs and constructs the can.

Do not introduce both cant-canfile and cant-build by default. A separate schema-only crate is justified only if measured dependency boundaries require it. If full extraction is risky, first validate generated drafts through the existing build path while sharing the typed model incrementally. Do not leave two independently maintained Canfile schemas.

~~~mermaid
flowchart TD
    CI["Can Factory workflow"] --> CLI["cantainer CLI"]
    CLI --> IMP["cant-import: discover / normalize / plan"]
    CLI --> BUILD["cant-build: validate / lock / build"]
    IMP --> BUILD
    IMP --> REG["cant-registry: fetch / verify / OCI"]
    BUILD --> REG
    BUILD --> PACK["cant-pack: artifact + SBOM"]
    BUILD --> POLICY["cant-manifest / cant-policy: rights"]
    BUILD --> LAUNCH["cant-launch / cant-proxy: enforcement"]
    PACK --> STORE["cant-store: verified cache"]
~~~

This is the proposed conceptual dependency direction, not an instruction to add unused dependencies. No reverse dependency from importer or builder into CLI. Keep package discovery out of the low-level launcher.

##### 4.4 Separate pure planning from effects

Design APIs so deterministic transformations can be tested without network, filesystem or subprocess access.

~~~rust
// Illustrative API. Refine types and signatures to fit the workspace.

pub trait CatalogAdapter {
    fn discover(
        &self,
        input: &CatalogSnapshot,
        cursor: Option<&Cursor>,
    ) -> Result<DiscoveryPage, ImportError>;
}

pub trait PackageAdapter {
    fn resolve(
        &self,
        request: &PackageRef,
        source: &dyn MetadataSource,
    ) -> Result<PackageDescriptor, ImportError>;
}

pub fn plan_import(
    descriptor: &PackageDescriptor,
    rules: &Ruleset,
    overrides: &ReviewedOverrides,
    target: &TargetSet,
) -> Result<ImportPlan, ImportError>;
~~~

Design MetadataSource around injectable, bounded fetch operations, trusted service interfaces and replayable fixtures. Do not give every parser unrestricted network access. The generator should not fetch new data, invoke commands, read credentials, or vary results with the working directory.

Implement structured results, stable error/warning codes and deterministic serialization; library consumers should not parse CLI prose.

---

#### 5. Normalized package descriptor and import plan

Create a versioned canonical descriptor that identifies software, captures the evidence behind every import decision, and permits deduplication when the same package occurs in multiple catalogs.

| Field | Purpose |
| --- | --- |
| Schema version | Strict, versioned internal data model |
| Ecosystem / registry | Canonical source, e.g. npm or PyPI |
| Package identity | Fully qualified coordinate including scope and registry |
| Requested version selector | User/catalog request |
| Resolved version | Exact package version or release/commit |
| Source artifacts | URLs, integrity hashes, expected format, platform |
| Upstream project | Homepage/repository and ownership linkage evidence |
| Runtime constraints | Declared engines/Python versions/architectures |
| Distribution model | npm tarball, wheel, native binary, unsupported source build |
| Entrypoint candidates | Name, file location, callable or documented executable |
| Arguments/configuration | Structured argv and declared environment variable names |
| Dependencies | Constraints and hints; full closure computed by builder |
| License evidence | Declared SPDX data, source pointers and provenance |
| Permission evidence | Catalog claims and reviewed rules with provenance |
| Provenance | Metadata hashes, URLs, schema/version and evidence |
| Classification | CLI, direct stdio MCP, remote bridge, service, unsupported |
| Diagnostics | Missing facts, conflicts, unsupported and review-required reasons |

Use ecosystem-specific identity rules. Preserve npm scopes and registry identity; normalize PyPI names according to packaging standards. Deduplicate by verified coordinates, not display name or repository alone. Avoid namespace/name collisions in public catalog output. Candidate entries from different catalogs may be associated only when package identity and upstream evidence support it.

An immutable version label alone does not guarantee upstream metadata or bytes never change. Record and verify actual file hashes. Reject unexplained hash changes for previously resolved immutable inputs.

Audit timestamps should be independent from canonical plan hashing; a new retrieval timestamp must not change otherwise identical generated recipes or artifact digests.

Suggested plan model:

~~~text
ImportPlan {
  schema_version
  canonical_package
  resolved_version
  input_metadata_digests
  generator_version
  ruleset_digest
  target_platforms
  recipe_draft
  entrypoint_choice + evidence
  runtime_choice + reason
  proposed_rights + evidence
  qualification_requirements
  status
  diagnostics[]
}
~~~

Define explicit statuses (ready_for_lock, needs_review, unsupported). Generating a syntactically valid draft never implies execution or publication authorization.

---

#### 6. Adapters

##### 6.1 Discovery versus resolution

Catalogs provide software discovery and structured integration claims. Package adapters interpret how actual software is distributed. The same npm/PyPI adapter must work whether a package came from the MCP Registry, a manually supplied backlog, or a local user's explicit request.

Treat all catalog content as untrusted data. Parse structured command/argument descriptions against recognized formats; never execute arbitrary catalog-supplied shell commands.

##### 6.2 MVP: npm adapter

- Resolve explicit registry/package/version through documented metadata API; independently verify actual selected tarball integrity.
- Read package.json with a typed parser. Extract name, version, bin, engines, scripts, dependencies, platform constraints, license and upstream links.
- Select one executable when unambiguous. If multiple executable names exist, apply only a documented deterministic matching rule or request explicit selection. Never choose the first arbitrary entry.
- Verify the executable resides within the package; reject path traversal, symlink escapes, malformed launch data and unsupported entrypoint types.
- Select a pinned compatible Node runtime using a versioned allowlisted table. Do not choose "latest Node" during build.
- Generate standard typed Canfile using existing Node preset; extend the builder only for an explicitly reviewed representation that cannot be expressed today.
- Start with registry packages not requiring unsupported native builds or external lifecycle downloads. Refuse or review git/file/URL dependencies, arbitrary extensions, scripts or install behaviors that could execute in an unsafe phase. Verify exact current npm behavior rather than relying on historical flags.
- Delegate full transitive dependency locking to the existing builder. Audit its resolution sandbox, network access, script flags and launch context before widening input acceptance to arbitrary packages.

##### 6.3 Second adapter: PyPI

- Parse normalized package identity/version according to standards; obtain registry and verified wheel metadata.
- Start wheels-only, with target-compatible artifacts for the entire dependency closure; no automatic sdist builds.
- Read console_scripts / entry_points.txt without importing Python code.
- Validate Python version/runtime and target compatibility, source and license metadata.
- Existing Python builder uses module invocation. Do not treat a console-script name as a module name; propose and test a reviewed deterministic callable/entrypoint mechanism or mark unsupported.
- Native wheels may contain shared libraries or executables; validate using existing supported target and runtime logic. Do not execute metadata to infer permissions.
- Refuse ambiguous executable choices, missing wheels, invalid source or licensing evidence, dynamic metadata requiring execution and unsupported entrypoint formats.

##### 6.4 Native GitHub release binaries

Support a narrow explicit class of prebuilt native CLI releases.

- Select immutable release/version references; identify compatible platform assets and verify hashes where available. Record source URLs/commits, upstream links and license/source evidence.
- Use documented deterministic archive naming patterns or explicit reviewed per-package mappings.
- Safely inspect archive members and executable format, reject traversal, unsafe links, unexpected excessive payloads, unsupported platforms, ambiguous executables and uncontrolled system installers.
- Reuse existing binary preset, archive parsing and dependency checks. A release asset name or recorded hash alone is not independent upstream publisher authentication.

##### 6.5 Later ecosystems

Evaluate Cargo, Go, MCPB, distro packages, additional registries and native release formats only when a common model is proven. Prefer upstream runnable artifacts where practical. Source builds (Rust build.rs/procedural macros, cgo, Python sdists, Node native addons) need separately designed, reviewed build-time isolation. Do not introduce general Dockerfile/shell build steps in Canfiles as an escape hatch.

##### 6.6 Catalog adapters

- Start with the official MCP Registry, using the current schema and pagination API. Gather versioned metadata snapshots: packages, transport, structured arguments, env declarations and upstream identity.
- Only accept clearly eligible local stdio candidates initially. Classify remote-only servers separately; a local sandboxed bridge does not sandbox the remote service.
- Add ToolHive, Docker MCP catalog metadata, MCPB and other sources only after verifying reuse licenses, schema, rate limits and metadata/identity quality.
- Use the existing 150-server backlog as a second factory input. Verify every candidate coordinate independently; it is not trusted, tested inventory.
- Do not impersonate upstream publishers or claim their namespaces when presenting downstream registry metadata.

---

#### 7. Determinism, policies and permission evidence

##### 7.1 Definition of determinism

Given identical material input metadata, exact upstream version and selected artifact bytes, reviewed overrides, generator/rules versions, runtime, target set, base snapshot and locked build inputs, produce identical Canfile drafts, plans and reproducible target artifacts.

Latest tags, ranges, live catalog responses, mutable registry metadata, vulnerability databases and wall-clock time are not immutable inputs. Separate resolution from replay. Persist exact version, metadata content hash, lock, source hashes and pinned runtime/base. Re-resolving may produce a new plan; it must not silently mutate a previous lock.

- Use stable ordering and tie-breaking, canonical names and reviewed serialization.
- Avoid arbitrary timestamps, temporary paths and nondeterministic output in recipes.
- Reuse existing timestamp normalization or define canonical SOURCE_DATE_EPOCH for local builds independent of incidental wall-clock timestamps; compare actual digests.
- Test input snapshots and offline replay where all resolved inputs are available.
- Store qualification evidence separately from canonical artifact bytes; scans and results legitimately change over time even if a can is byte-identical.

##### 7.2 Profiles

Start with versioned, reusable permission proposal profiles:

- **deny-all / offline:** No user files, external network, secrets or arbitrary subprocesses.
- **explicit-input-ro:** Only explicitly named paths interpreted by a reviewed argument schema.
- **explicit-output-rw:** Individually authorized output paths, no blanket project/home writes.
- **private-state:** Package-specific isolated state directory.
- **restricted-api-client:** Individually reviewed hosts/ports, explicit env names and scoped credentials.
- **database-client:** Explicit hosts, credential names and review of operation scope.
- **browser-automation:** Separately reviewed browser binary, child-process behavior, disposable profile, local IPC and network. Not auto-approved by classification.

Profiles are proposals, not authority. Only a trusted reviewed rule or explicit authorization can grant access. An upstream permission declaration, network URL, source-code reference, environment variable name or successful test does not authorize permissions.

Generate deny-by-default. Do not assume all positional arguments are filenames or every flag is safe. Reject unknown semantics or ask for explicit rights. Never default to broad current-directory/home access, wildcard hosts, credential inheritance, a shell, arbitrary subprocesses or local service sockets (including privileged sockets).

Use existing manifest and rights types and real policy validation. Never bypass protected paths, attenuation, network fail-closed behavior or platform-specific checks.

##### 7.3 Runtime observation and cant lint

Use existing lint observations for structured evidence and **suggestions** only.

- Start in a disposable staging environment with synthetic files, no real credentials, denied external access by default.
- Record denied operations, target, test identity, platform and evidence. Distinguish incidental optional requests from requirements.
- Present candidate changes for review, preserving least privilege.
- Never automatically widen rights and retry until the test succeeds.
- A malicious package can behave differently outside tests; observation does not establish safety.

Allow structured reviewed per-package overrides with identity, version/range, target platforms, rationale, review provenance and applicable permission restrictions. Never let overrides inject arbitrary shell commands or be controlled by upstream metadata.

---

#### 8. Security and trust architecture

Treat discovery and import as new security-sensitive attack surfaces.

| Stage | Allowed behavior | Forbidden |
| --- | --- | --- |
| Discover | Bounded supported-service metadata fetch | Execution, user tokens, arbitrary redirects |
| Resolve | Verified metadata/artifact input, confined resolution if necessary | Untrusted hooks/extensions, unsandboxed commands |
| Plan | Pure typed transformation | Self-granted permission, shell interpolation, hidden I/O |
| Lock | Existing builder, narrowly scoped dependency fetch | Leaking registry credentials to package code |
| Build | Verified inputs, isolated staging, offline installation | Signing keys, write tokens, unnecessary network |
| Test | Disposable confined environment, synthetic data, bounded resources | Personal data/credentials, destructive external calls |
| Qualify | Verified results and authorization rules | Inferring safety from signature or startup success |
| Publish | Separate trusted workflow, credentials and verified artifacts | Executing candidate code in signing context |
| Local execute | Actual effective rights and explicit approval | Execution without approval or inherited official trust |

If a package or host cannot satisfy a boundary, return unsupported/review-required. Never silently downgrade enforcement.

Required threats and mitigations:

1. **Metadata/workflow injection:** Typed parsers, validated fields, safe serializers, no shell interpretation. Treat generated descriptions, paths, config and outputs as untrusted; safely escape in existing Can Hub generator.
2. **Archive/path traversal:** Hardened existing extraction routines, verified hashes, bounded compressed/expanded size, count/depth/path/link validation and resource limits.
3. **SSRF/network pivots:** Supported service fetch configuration, validate scheme/port/redirect/DNS and private/loopback/link-local destinations. Reuse trusted transport/fetch restrictions; package-provided arbitrary URL is not a privileged network grant.
4. **Install-time execution:** Default resolution must not run untrusted hooks, extensions, git builds or sdist builds. Verify current tool/version-specific behavior. Ensure no credentials in untrusted stages.
5. **Dependency confusion/squatting:** Bind canonical registry, namespace, package, version and hashes. No implicit fallback from curated short names to similarly named upstream software.
6. **Resource exhaustion:** Request and job timeouts, cancellation, bounded metadata/logs, extraction and disk limits, per-candidate process supervision, detached child cleanup, enforce CPU/memory limits where supported.
7. **Cache tampering:** Content-address verification, separate local-import metadata and approvals, atomic writes and concurrent locking. Do not expose mutable shared hardlinks to untrusted builds. Verify artifact integrity before launch.
8. **Credential/signing compromise:** Narrow workflow permissions, trusted workflow/action versions under repository rules, untrusted PR/build/test jobs with no write tokens or signing capability. Trusted publishing must independently validate provenance, digest and qualification; never execute candidate code with elevated token permissions.
9. **Log leakage:** Redact sensitive configuration/credentials, bound logs; no untrusted stdout contamination in machine-readable output or MCP streams.
10. **Vulnerability changes:** Track advisory findings and affected digests; define reviewed quarantine/revocation semantics for online discovery and subsequent execution. Do not claim offline artifacts are revoked unless an implemented policy actually enforces it.
11. **Indirect prompt injection/confused deputy:** A sandboxed MCP server may still send malicious instructions to an agent or misuse a granted token/API. Process isolation is not prompt-injection protection. Document the limitation. Limit credentials and remote permissions independently.

Never add a generic unsafe/skip-verification fallback. Do not infer trust from catalog listing, metadata, package hash, local build, passing scans, successful tests or signatures alone. Each proves something different.

---

#### 9. Qualification engine

An import is not automatically a qualified can. Implement explicit repeatable checks and machine-readable evidence, with orchestration outside cant-import. Reuse existing cans CI, gates, and signing/publication path.

##### 9.1 Stages

1. Validate canonical identity, source schema, version, target and entrypoint.
2. Generate and validate a normal Canfile.
3. Review proposed permissions or match an already trusted, unchanged reviewed template.
4. Lock and verify the real transitive dependency closure for each promised target.
5. Build from pinned inputs; keep package installation offline after input acquisition.
6. Verify deterministic replay for representative target builds; record artifact digest and input/rules/adapter/runtime versions.
7. Generate and validate SBOM, licensing and required source-distribution pointers.
8. Run existing secret, package/code and vulnerability scanners/gates; preserve their failure/exception rules. Record scanner versions and result freshness.
9. Run functional qualification under actual sandbox restrictions.
10. Run security regression tests and collect lint observations where supported.
11. Review actual rights differences from previous qualified version.
12. Produce structured evidence and route to reviewed/qualified, review-required or rejected.
13. Only after trusted workflow approval, sign/publish; verify public pull and execution and regenerate Can Hub from published facts.

##### 9.2 MCP qualification

For local stdio servers:

- Launch, initialize, negotiate capabilities and list tools; list resources/prompts only if supported/appropriate.
- Validate JSON-RPC, stdout protocol purity, stderr separation, startup/response timeouts and shutdown.
- Bound responses and terminate leftover processes.
- Execute at least one meaningful safe tools/call for the pilot where possible, using existing test and test.call Canfile configuration. Do not auto-call arbitrary discovered tools or tool examples supplied by untrusted metadata.
- For API-backed servers, use disposable mock services or explicitly reviewed test environments with least-privilege credentials; no real personal tokens.
- Test confinement using synthetic allowed/disallowed files, variables and network destinations. Check actual enforcement on each claimed platform; do not mark unsupported security guarantees as passed.
- Compare effective rights against the label; identify unnecessary/refused operations with existing lint.

Record honest qualification levels, such as generated, built, startup-tested, functional-fixture-tested and reviewed/qualified. A handshake alone is not functional coverage. For servers whose core functionality needs unavailable credentials/services, record limitations and require reviewed decision against current catalog criteria.

##### 9.3 CLI qualification

For general CLIs use safe help/version tests and representative synthetic functional fixtures. These invocations can execute arbitrary code, so they must also run confined. Do not test a write-capable package against the user's project or execute shell instructions copied from upstream README.

##### 9.4 Updates

Use actual rights comparison, not string-only manifest differences. Expansion, new signer/identity, new build behavior, unresolved licensing, vulnerable dependencies under existing gated policy or other material changes trigger review. Preserve existing trust semantics for same-rights updates only when applicable; never assume a prior safe version proves safety of a new one.

---

#### 10. Can Factory: infrastructure, workflow and catalog

##### 10.1 Zero-cost deployment design

Keep orchestration in cantainer/cans; keep reusable core in cantainer/cantainer.

- Standard GitHub-hosted runners for public repositories.
- Existing GitHub Actions, repository-state queue, existing build and publishing workflows.
- Public GHCR OCI artifacts, content-addressed deduplication, existing Sigstore signatures.
- Current scanners and OSV.
- Existing generated GitHub Pages Can Hub and signed index.

At the proposal date GitHub standard public runners and public package hosting were available without usage charges under applicable usage policies. Verify current provider limits and costs before rollout. No paid runner, paid AI service, hosted database or permanent external service. Free infrastructure is not permission to use unbounded concurrency or storage.

##### 10.2 Incremental reconciliation workflow

1. Discover paginated candidates and upstream updates from configured sources; capture snapshots/digests and persist checkpoints.
2. Compare against existing recipes, published versions and previous attempts. Deduplicate by canonical identity and version.
3. Compute deterministic priority and select a small batch under configured runner/time/disk/network budgets.
4. Run importer, validate draft, lock and build eligible packages and collect qualification reports.
5. Produce reviewable recipe PRs using standard Canfiles and current review workflow. Do not let the factory be an unreviewed privileged direct-commit mechanism.
6. Run existing CI gates. After merge and trusted publication, record published artifact digest/platforms.
7. Regenerate Can Hub from actual published facts through the existing pipeline.
8. Persist structured blockers, errors and reviews. Resume at stable checkpoints; one failure must not stop the rest of the queue.

Support manual pilot runs and scheduled incremental reconciliation. Do not rescan/rebuild the entire ecosystem every day. Use existing policy for new version updates and vulnerability maintenance.

##### 10.3 Durable queue and state transitions

Use a version-controlled or otherwise reviewed durable structured state format in the appropriate repository location, not an Actions cache as authoritative state. Decide path and PR conflict semantics in the ADR.

~~~json
{
  "schema_version": 1,
  "items": [
    {
      "candidate_id": "npm:example-tool@1.2.3",
      "source_refs": ["mcp-registry:example"],
      "priority": "P0",
      "state": "review_required",
      "attempts": 1,
      "fingerprint": "sha256:...",
      "reason_codes": ["ENTRYPOINT_AMBIGUOUS"],
      "recipe_path": null,
      "qualification_report": null,
      "published_digest": null
    }
  ]
}
~~~

States: discovered, queued, planning, building, testing, review-required, qualified, published, unsupported, failed, retry-scheduled, update-available, stale, quarantined. Define allowed state transitions, stable identity and idempotent updates.

Fingerprint attempts with canonical identity/version, source snapshot material hash, target set, adapter/generator/rules/override versions and relevant lock inputs. Skip unchanged deterministic failures; retry transient failures with bounded backoff. Checkpoint completed work; guard against concurrent runs clobbering state or signing/publishing twice.

##### 10.4 Prioritization

Seed the queue from Phase 19 P0–P4 and official registry discovery. At the assessed revision the 150-server backlog contains 78 Node.js, 62 Python, 7 Go and 3 other candidates. Those are candidate classifications, not a verified inventory or prediction of automatic conversion success. The first two adapters address the majority of candidate runtime families.

Use explicit scoring rules based on:

- Maintainer/user requests and flagship priority.
- Proven local stdio/CLI launch.
- Existing supported build preset and compatible targets.
- Narrow reviewed permissions and source/license evidence.
- Feasibility of meaningful safe tests.
- Complexity and availability of inputs/runner.
- Security fixes and existing package maintenance before low-priority inventory growth.

High-priority browser, database and API tooling may need significant review; prefer straightforward representative packages first to validate the engine. Fix common blockers rather than generating a one-off importer for each package.

##### 10.5 Resource governance and maintenance

Use configurable limits: candidates/run, timeout, concurrency, archive size, response bytes, expanded disk, retry count, cache retention and scheduled frequency. Measure throughput and actual limits before scaling.

Rebuild only when material inputs, upstream versions, relevant runtime/base/qualification changes require it. Reuse verified cache and existing storage deduplication. Handle rate limits, unavailable macOS runners, public service usage policies and independent target results. Never claim a platform is tested because its build exists.

Persist metrics for build duration, queue age, cache hits, deterministic failures, retry rate, artifact size, scanner results and manual-review load.

When an existing version becomes vulnerable or abandoned, record status and affected digests, quarantine/revoke under reviewed semantics, prioritize remediation and avoid re-publishing unchanged vulnerable artifacts. Preserve immutable identities and historical evidence even if entries are no longer recommended.

##### 10.6 Can Hub

Can Hub already generates signed catalog metadata from actual published facts, including permissions, target platforms, versions and scan reports. Preserve that pipeline.

Expose, where supported by reviewed schema changes:

- Verified upstream package identity, version, source and repackager attribution.
- Artifact digests, actual supported targets and signer.
- Permission labels, diffs, scan results and functional verification level.
- Clear curated vs local-import distinction.
- Verified installation and client configuration instructions.

If showing candidate or failed imports, put them in a distinct, untrusted experimental/candidate index. Do not introduce unqualified entries into the trusted resolvable namespace. Catalog content does not expand runtime trust or override artifact verification.

Consider downstream MCP Registry interoperability using appropriate public metadata and authorized namespaces, not impersonating upstream maintainers.

---

#### 11. Universal local package runner

Reuse the deterministic engine after normal import/build and factory pilot are stable. This is a practical mass-adoption path: users can run supported third-party software without awaiting central publication.

##### 11.1 Explicit names and compatibility

Current canx resolves signed/published can references and short names, including name:tag, and refuses local cans. Do not hijack that syntax or implement automatic upstream fallback. A new scheme such as npm:foo could conflict with a published can named npm and tag foo.

Propose explicit upstream URI schemes (npm://, pypi://, github://) or an explicit import-run mode. Validate grammar, scoped npm names, version selectors, quoting, option/argument boundaries and existing reference compatibility. Decide with the maintainer whether opt-in upstream support is part of canx or a separate cant import --run flow.

Preserve plain canx foo, canx foo:tag, source/name and trusted OCI references, curated short-name identity, approval, signature verification and fail-closed behavior.

Proposed CLI operations:

~~~sh
cant import npm://prettier --plan --json
cant import npm://prettier --output ./Canfile
cant import npm://prettier --lock
cant import npm://prettier --build
cant import npm://prettier --run -- --version
~~~

Actual flags must fit current clap design and support automation ergonomics, including no accidental overwrite of user-owned Canfiles. Plan-only operation must never execute target code.

##### 11.2 Explicit flow

~~~text
Upstream reference
  -> canonical identity, resolve immutable version
  -> fetch/validate metadata and produce import plan
  -> refuse unsupported/ambiguous plans
  -> lock through established builder
  -> show intended permissions and provenance
  -> build with verified inputs under confined staging
  -> inspect actual artifact and effective rights
  -> explicit local package/digest/rights approval
  -> atomic install/cache record
  -> enforce through existing run/launch path
~~~

A plan may need authorization before any potentially untrusted build step; execution approval must bind to the final artifact and actual rights. Download/plan approval is not target execution consent.

For new unreviewed imports use deny-by-default rights; require explicit approved inputs/output paths, environmental secrets, network and other capabilities. Do not implicitly grant the current project or home simply to improve compatibility.

Keep first-use diagnostics/progress off target stdout. In agents/MCP/CI contexts without terminal, do not hang or assume yes. Provide an explicit preparation/approval workflow or reviewed noninteractive policy scoped to local import identity and bounded permission grants. Preserve existing exit/error handling where applicable.

##### 11.3 Local cache and trust

Locally generated cans are not publicly qualified or signed official cans. Clearly mark local provenance, upstream identity, version, artifact digest, ruleset and lock. A locally pinned digest does not prove upstream publisher endorsement or signature.

Use a separate local identity/approval namespace, protected metadata and appropriate cache reuse through existing store APIs. Do not accidentally reuse or forge curated repository/signer approvals. Existing local cant run ./x.can semantics differ from public can approval; local on-demand mode must not circumvent its own authorization boundary by constructing a local can path and immediately invoking it.

Cache key should bind exact resolved version, entrypoint, relevant build inputs/runtime/base/platform, locked inputs digest, importer/builder/rules versions and meaningful policy material. Verify artifact integrity; atomic writes and concurrent import guards. Reuse verified cached builds without gratuitous new resolutions. Document refresh, update pinning, permission re-review and rollback behavior.

##### 11.4 Product ergonomics and benchmark

- One runner across supported ecosystems and package entrypoint types.
- No need for a user's globally installed Node/Python when builder already provides a pinned runtime.
- First import explains progress and rights; later invocation uses cached verified artifact.
- Structured plan/explain for agents, CI and tooling.
- Existing curated discovery remains easy; arbitrary upstream imports are explicit.
- Compare cold vs cache-hit import and warm startup against ordinary npm/uvx use, with platform, versions, input/cache state, and security configuration disclosed.
- Later consider reproducible project import locks, safe policy management and sharing pinned package coordinates for teams. Do not accidentally share private credentials or approvals.

---

#### 12. Relationship to secure dependency installation (Phase 8)

The existing Phase 8 research is directly relevant. Reuse canonical package coordinates, metadata and provenance, cache, deterministic validation, and applicable resolver primitives. Do not force every project dependency to become a distributed can or require the public factory for normal project installs.

Proposed eventual pipeline:

1. Resolve/fetch verified project dependencies in a narrowly scoped fetch phase restricted to needed registries.
2. Respect the package manager's lockfile and explicit script approval policy. Audit that resolve/fetch cannot execute project/plugin/dependency code unexpectedly.
3. Execute each approved lifecycle script separately inside a cant, offline by default with package-local writes, private temporary space, no fetch credentials, no sibling writes and process supervision/resource limits.
4. Preserve package-manager lockfile, workspace and expected output semantics. Reject unsupported behavior rather than bypass confinement.
5. Address the researched hazards around git-dependency prepare and package-manager extensions, Python source builds/metadata, hardlinked stores and detached descendants.

Important compatibility: cant install currently installs Cantainer itself. Evaluate an explicit distinct CLI such as cant deps install npm, or use another approved Phase 8 design; preserve the existing installation command.

Phase 8 is a separate consumer of shared primitives, not a prerequisite for the Can Factory MVP.

---

#### 13. Phased implementation and acceptance criteria

Align milestones with existing issue/phase structure. Each step independently reviewable, tested and documented. Do not duplicate tracked work.

##### A. Research and architecture approval

- Audit current repository, builder coupling, Canfile and policy types, CLI grammar, phase issues and CI.
- Verify npm, PyPI, MCP Registry and GitHub release schemas, release/runtime limitations, source-reuse licensing and current free infrastructure terms.
- Produce ADR, actual dependency graph, threat model, schema/interface proposal, CLI compatibility plan, determinism/replay specification, trust boundaries and migration strategy.

**Acceptance:** Maintainer approves architecture; decisions and risks recorded; no duplicated build or permission formats.

##### B. Shared types and cant-import skeleton

- Add workspace library, typed references, canonical package identity, descriptors, provenance, diagnostics and plan model.
- Extract/reuse typed Canfile validation per approved approach.
- Implement fixture metadata source, deterministic rules, golden recipe serialization and current recipe compatibility checks.

**Acceptance:** Stable offline fixtures produce byte-identical valid plans/drafts from identical inputs; malformed inputs are refused; current build and CLI unaffected.

##### C. npm end-to-end pilot

- Implement registry adapter, entrypoint/engine validation, verified metadata fetch, deterministic recipe generation and existing builder lock/build integration.
- Choose a simple Node CLI and representative direct-stdio MCP package with verified distribution/version and narrow permissions.
- Add explicit unsupported-case diagnostics: ambiguity, missing bin, malicious paths, identity/hash mismatch, unsafe scripts and incompatible runtime.

**Acceptance:** Input coordinate produces a working normal artifact using existing build path; no code escapes intended confinement; replay is deterministic; existing cans remain compatible.

##### D. PyPI and native binary adapter

- Build wheels-only adapter and safe entrypoint resolution, with explicit reviewed handling of module-vs-console-script limitation.
- Support narrow upstream binary releases with verified target/asset maps.
- Add target and platform qualification tests for the existing supported builder matrix.

**Acceptance:** Representative Python CLI/MCP and native binary follow the approved import path, or specific unsupported blockers are documented/tracked without bypassing policy. Artifacts meet existing build checks.

##### E. MCP discovery and persistent reconciliation

- Add official MCP Registry and backlog discovery adapters, pagination, canonical dedup and bounded durable queue.
- Implement deterministic priority/fingerprints, dry-run reporting, retry and resume.
- Use Phase 19 priority ordering as pilot input.

**Acceptance:** Repeat discovery idempotent; one failed package does not block others; bounded retries; crash/restart resumes; no unqualified public publication.

##### F. Factory qualification and controlled publishing

- Generate recipe PRs; integrate existing test, lint, license, source, security scan and policy-diff gates.
- Produce qualification reports; preserve trusted signing and artifact pull verification; integrate existing Can Hub generator.
- Start with a small handful of qualified representative imports. Measure before expanding.

**Acceptance:** Previously unlisted eligible package is discovered, imported, reviewed, built, verified, signed, published and visible on Can Hub without AI or paid infrastructure. Deliberately bad candidates fail and cannot publish.

##### G. Explicit local runner

- Implement opt-in source reference grammar, plan/prepare/run, local provenance and approval namespace, cache reuse and existing execution integration.
- Test update pinning, actual permission changes, verified cache, noninteractive refusal, process behavior and existing curated compatibility.

**Acceptance:** Supported upstream package runs without prior Hub entry, locally imported trust is visibly distinct, authorization cannot be bypassed, repeated execution reuses verified build, plain canx behavior unchanged.

##### H. Scale and maintain

- Add justified package/catalog adapters, expand Phase 19 through shared blockers, support sustainable updates and advisories.
- Measure qualification success and manual review burden.
- Evaluate project locks, downstream ecosystem interoperability and Phase 8 shared primitives in separately approved work.

**Acceptance:** Supported straightforward packages can be maintained without repeated manual research, with appropriate qualification and resource limits.

---

#### 14. Testing and quality gates

Follow repository's current test and coverage policy. The assessed guidance aims to test each new/changed function, achieve near-complete new-code coverage, document genuinely untestable environment-failure paths, and avoid lowering workspace coverage.

##### Unit and fixture tests

- Ecosystem-specific coordinate parsing, scoped names, registry identity, version selectors and malformed refs.
- Canonical ordering, stable tie-breaking, replay and golden Canfile/plan output across machine contexts.
- Metadata schema variants, pagination, malformed/oversized input and unsupported formats.
- Entry point ambiguity, missing executable, malicious paths/symlinks, archive limits and invalid platform mapping.
- Runtime constraints, profile selection, override precedence, proposed-vs-approved rights.
- Same resolved material inputs and rules yield identical generated files.
- Offline fixtures and mock transport; no ordinary unit test dependency on registry uptime.

##### Integration and adversarial tests

- Import, lock, build, inspect, run safe fixture with established builder and launcher.
- Verify declared supported targets in appropriate CI, distinguishing unavailable target from success.
- Synthetic protected path access, denied network, unapproved host, secrets inheritance, subprocess and IPC checks under real platform confinement.
- Hostile package hooks and extension metadata, malicious archives, forged identities/hashes; no actual sensitive user data.
- Cache corruption, concurrency, atomicity, cancellation, process lifetime and resource caps.
- CLI regressions: curated reference parsing, signature/approval enforcement, exit codes, stdout/JSON/MCP protocol stream, stderr progress, noninteractive approval refusal.
- Factory CI permissions, malicious PR/metadata incapable of obtaining write/signing tokens, privileged workflow artifact validation.
- Negative qualification cases: missing license/source, failed scan, materially expanded rights, missing qualification, invalid signature, digest mismatch, unqualified platform claim.

##### Reproducibility and performance

- Golden Canfile parser round trips; compare independent generation and build replay.
- Compare target digests from independent builds using the same locked inputs.
- Record qualification/scanner versions and time separately from canonical artifacts.
- Measure cold and cached import, warm execution startup, memory/disk/cache footprint, queue throughput, and manual-review rates. State environment and limitations.

Run current dev/check.sh, format/lint/test, cross-target builds, coverage, docs checks and sandbox regression suite before completion. Confirm current commands in repository instructions. Report skips and platform gaps. Never conceal test failures, fake coverage or mark skipped scanning as success.

---

#### 15. Observability and adoption metrics

Provide human-readable errors and versioned machine outputs. Suggested reason codes:

- UNSUPPORTED_ECOSYSTEM
- IDENTITY_MISMATCH
- VERSION_NOT_FOUND
- ENTRYPOINT_AMBIGUOUS
- UNSUPPORTED_RUNTIME
- UNSUPPORTED_BUILD_HOOK
- MISSING_LICENSE_EVIDENCE
- INTEGRITY_MISMATCH
- PERMISSION_REVIEW_REQUIRED
- TARGET_UNSUPPORTED
- QUALIFICATION_FAILED

Errors should explain what was refused and why, whether an artifact was created, and what can be corrected or reviewed. Don't require scripts to parse human prose. Keep secret values out of logs and reports.

Track:

- Discovered, planned, built, startup-tested, functional-fixture-tested, reviewed and published counts separately.
- Automatic planning success and blocker categories by ecosystem.
- Lead time for a new version, duration/cost budget, cache hits, queue age and retry rate.
- Fraction of qualified packages maintained without proportional individual manual research.
- Permission review, reproducibility, gate failure, advisory remediation and quarantine metrics.
- Successful local use/cache hit metrics only if privacy-preserving and explicitly approved. No unsolicited telemetry.

Do not treat raw discovered entries, generated drafts or GitHub stars as success. The primary measure is useful reproducibly qualified packages that can be kept current without proportional workload. Establish real pilot baselines; don't promise an arbitrary automation success percentage or speed SLA.

---

#### 16. Out of scope for the MVP

- LLM-based package analysis or AI permission inference.
- Reimplementing package-manager dependency solvers.
- Arbitrary source builds, Dockerfiles or shell build escapes.
- All ecosystems and every upstream package.
- Eliminating review for high-risk packages or automatic permission widening.
- Remote MCP hosting, full application hosting, multi-service orchestration.
- New daemon, mandatory Docker/WSL, root-dependent local imports or proprietary infrastructure.
- Replacement of existing Can Hub, can format, build system, signer policy or OS enforcement.
- Claiming native Windows support or cross-platform guarantee parity prematurely.
- Combining every Phase 8 dependency-install feature into factory MVP.
- Claiming a signature, scanner pass or sandboxed execution proves that code is safe, or that process isolation solves prompt injection.

---

#### 17. Required deliverables

1. Approved ADR and dependency graph grounded in current code, with compatibility constraints and alternatives.
2. Shared cant-import library with documented typed interfaces, fixture tests and deterministic input/output model.
3. Reused/extracted Canfile/build APIs, verified non-regression, no duplicated schema or solver.
4. Working npm adapter, then PyPI and supported native binary adapter with explicit unsupported classifications.
5. Official MCP Registry and backlog adapters, bounded durable queue and deterministic reconciliation.
6. Machine-readable qualification reports, current security/license/source/build gate integration, trusted publication, verified Can Hub ingestion.
7. Separately approved on-demand local import/runner, explicit references and distinct trust/approval namespace, verified cache.
8. Updated threat model/security docs, architecture, design, user guide, CLI help/reference, examples, contributing docs and CI.
9. Tests, coverage and reproducibility/performance evidence; measured pilot results with blockers and operational limitations.
10. Current project phase plan and issues updated; shared blockers represented as issue(s), no duplicate overlapping phases or premature production publication.

#### 18. Definition of done

A previously unknown, supported upstream package can be discovered through a catalog or explicitly requested, deterministically translated into a normal reviewable Canfile, built using established Cantainer machinery from pinned inputs, executed only under enforceable approved least-privilege policy, and then either cached locally with explicit authorization or admitted to the public catalog through trusted qualification and signing.

The process works without AI, paid infrastructure, unrestricted execution or weakened security guarantees. Unsupported packages and insufficient tests are visible rather than hidden behind a misleading success.

**Build the factory, not the inventory.**

**Build one import engine, not one integration script per package.**

**Preserve the distinction between upstream provenance, public publisher trust, reproducibility, functionality, and permissions.**

Cantainer should become the execution layer existing developer tools and agents rely on. Can Hub is the growing catalog of qualified reusable cans. The original vision of an executable-centric OS remains intact; deterministic imports and universal execution are practical steps toward it.

---

#### Appendix: official specifications and operations references

Verify current schemas and APIs while implementing; this document does not freeze upstream behavior.

- [Official MCP Registry](https://modelcontextprotocol.io/registry/about)
- [MCP Registry namespace authentication](https://modelcontextprotocol.io/registry/authentication)
- [MCP specifications](https://modelcontextprotocol.io/specification/)
- [npm package.json](https://docs.npmjs.com/cli/configuring-npm/package-json/)
- [npm lifecycle scripts](https://docs.npmjs.com/cli/using-npm/scripts/)
- [Python packaging entry points](https://packaging.python.org/en/latest/specifications/entry-points/)
- [Python packaging specifications](https://packaging.python.org/en/latest/specifications/)
- [MCPB](https://github.com/modelcontextprotocol/mcpb)
- [GitHub Actions billing and usage](https://docs.github.com/en/actions/concepts/billing-and-usage)
- [GitHub Packages billing](https://docs.github.com/en/billing/concepts/product-billing/github-packages)
- [OSV](https://osv.dev/)
- [Sigstore](https://www.sigstore.dev/)
