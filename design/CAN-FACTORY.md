# Can Factory: continuous ecosystem ingestion

**Status: added as Phase 15 on 2026-12-13 (maintainer's brief); nothing designed or built
yet.** This is the brief for [PLAN-MCP-CANS.md](PLAN-MCP-CANS.md) Phase 15, which turns it into
steps. The brief (the second part of this file) is kept as the maintainer wrote it. The first
part is a short reading of how it meets what exists, to verify in step 15.1.

## First reading (to verify in 15.1)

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
