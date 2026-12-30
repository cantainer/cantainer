# OMG Security in Cantainer and the Can Factory

Status: monitoring mode, started 2026-12-31 (maintainer's request and approved plan, issue
#215). Nothing blocks a build, release or publish. Blocking rules come in step 6, after the
coverage is measured, and only with the maintainer's OK.

OMG Security (https://security.getomg.dev) is a supply-chain security API: known advisories by
exact version, malware and behaviour signals, workflow audits. It is a second, independent view
beside what we already run: CodeQL, ci/osv.py and the gate in cans, gitleaks, GuardDog, license
and rights checks. It replaces none of them.

## What is sent, and how

- Our own stdlib scripts call the REST API: `dev/omg.py` here, `ci/omg.py` in cans. OMG's GitHub
  Action (`omg-cli/omg-cve/.github/actions/omg-security-gate`) isn't used. It has no published
  release or commit SHA to pin, and it asks for `pull-requests: write` for comments.
- Endpoints:
  - `POST /api/v1/packages/audit`: up to 500 `{ecosystem, name, version}` per call;
  - `POST /api/v1/workflows/audit`: the workflow files.
  OMG states zero retention for both.
- Data: public package coordinates, and the workflow files of public repositories. Nothing
  private. With `OMG_API_KEY` (a repository secret the maintainer added, free account), it is
  sent as a bearer token and never printed. Without it the public tier is used: 5 requests per
  minute per IP, shared with everyone on the runner's address.
- Permissions: the scan jobs have `contents: read`; only the upload job has
  `security-events: write`. Every action is pinned by commit SHA.

## Three results, never two

| Verdict | Means |
|---|---|
| clean | every package was looked up by its exact version and nothing was found |
| findings | something was found (an incomplete scan with findings is `findings, incomplete`) |
| incomplete | the answer doesn't cover everything; reported, never shown as clean |

**What makes a scan incomplete** (`dev/omg.py` `batch_gaps`):
- an HTTP error, a 422 (`incomplete_advisory_lookup`), or a 429 after three waits of its
  `Retry-After`;
- `X-OMG-Audit-Partial` other than `false`, or `X-OMG-Match-Scope` other than `exact_version`;
- a result limit reached, or `queried` differing from what was sent;
- any `scoped_advisories` (advisories it can't resolve for the version asked about);
- a package whose behaviour report says `unavailable` (OMG doesn't know it);
- a package that can't be looked up by version (a git pin, `pkg:generic`).

An incomplete scan's SARIF has `invocations[0].executionSuccessful: false`, with the reasons as
notifications.

## Probes (2026-12-30)

- **Rust by exact version works:** `time` 0.1.43 returns RUSTSEC-2020-0071.
- **A silent false clean for Debian without its release.** `GET /packages/check` with
  `ecosystem=Debian` for glibc 2.41-12 answers HTTP 200 with 0 advisories. `Debian:13` gives 2
  advisories and 172 unresolved. The batch audit flags the bare form as partial. The cans' scans
  must name the release (`Debian:13`) and treat unresolved advisories as incomplete.
- **Unknown packages:** a crate that doesn't exist, or a version that doesn't, answers 200 with
  no findings. The audit is then marked partial and the package's behaviour status is
  `unavailable`. `dev/omg.py` names such packages and calls the scan incomplete.
- **Badges** (`/badge/{ecosystem}/{name}.svg`) are name-level: a package that doesn't exist also
  shows "clean". They're shown with that caveat (maintainer's choice), never as evidence. Our
  scans in code scanning and on Can Hub are the record.
- **Severity:** a CVSS 3 vector string; `dev/omg.py` computes the base score for SARIF's
  `security-severity`.

## First results (2026-12-31, cantainer main)

- **Dependencies:** `findings, incomplete`. 330 packages: Cargo.lock's crates, the docs' Python
  packages, and our npm packages at the last release.
  - serde_json 1.0.154: RUSTSEC-2026-0649, -0650, -0659 (fixed in 1.0.157);
  - url 2.5.8: RUSTSEC-2026-0592 (2.5.9);
  - chrono 0.4.45: RUSTSEC-2026-0543 (unmaintained; no fix).
  - Incomplete because the audit was partial, 26 advisories couldn't be resolved, and mike is
    pinned by git commit.
  Nothing in CI checked the Rust advisories before.
- **Workflows:** 69 findings over 15 files.
  - 68 actions pinned by tag, not commit; 2 of them third-party (taiki-e/install-action,
    codecov/codecov-action). All are pinned by SHA since this step.
  - release.yml's `publish` job has broad write permissions. Each one is needed and commented
    there (GitHub release, Trusted Publishing, the image, obs-watch).

## After the fixes (2026-12-31)

All five scans are **clean**:
- **deps** (319 packages): the five advisories are gone. serde_json 1.0.158, url 2.5.9, and
  oci-client 0.20, which dropped chrono. OSV settled the 26 advisories OMG couldn't resolve
  (none affect our versions). mike's commit was looked up in OSV (none). The npm platform
  packages are noted as covered by Cargo.lock.
- **workflows** (16 files): every action pinned by SHA; release.yml's jobs at two write scopes
  each.
- **published** (15 packages at 0.0.66: crates.io, npm, PyPI).
- **channel-workflows** (4 files of setup-cant, homebrew-tap, packages and nur-packages).
- **release-sbom:** incomplete until 0.0.67, the first release with an SBOM. The SBOM from main
  scans clean (241 components).

## Limitations

- A third-party service: no legal entity is named in its docs, there are no published terms and
  no certifications (SOC 2, ISO 27001). Uptime is best-effort on the free tiers. A scan that
  can't reach it is incomplete; nothing depends on it.
- Advisory coverage is OMG's: OSV, GHSA, the CVE program, KEV, EPSS and others, plus its own
  rules. Advisories without parseable ranges come back unresolved, which makes the scan
  incomplete rather than clean.
- Behaviour analysis (malware heuristics) is reported by OMG per package; `inconclusive` there
  is common for ordinary crates and isn't treated as a gap in the advisory lookup.
- The npm packages are checked at the last release's version: a pull request's version isn't
  published yet.

## Steps (issue #215)

1. `dev/omg.py` and `omg.yml` (this note): dependencies, workflows, published packages, the
   channel repositories, SARIF, weekly, monitoring. Done.
2. A release SBOM (CycloneDX) in the signed SHA256SUMS, scanned in the release. Done (ships
   with 0.0.67).
3. Badges with their caveat; docs, SECURITY.md, ARCHITECTURE.md.
4. cans: omg as a scanner of every can before publication (gate mode `report`).
5. cans: Can Hub's omg row and weekly rescans.
6. Measure coverage for at least two weeks, then propose blocking rules (the maintainer decides).
