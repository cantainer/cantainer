# Third-party catalogs: `cant source`, `SOURCE/NAME`, `cant catalog` (14.6)

Status: plan approved by the maintainer 2026-12-23; **done 2026-12-23** (unreleased, 0.0.51): the real second catalog `arieradle/cans-template` added, searched, verified, checked with `--pull` and its `jq` run through `canx arieradle/jq` on this Mac (`a_real_second_catalog_end_to_end`); coverage 97.33% -> 97.28%. Issue cantainer#48. Format: [spec/catalog-format.md](../spec/catalog-format.md); the reader: [CAN-HUB-CLI.md](CAN-HUB-CLI.md).

## Context

Since 14.3, `cant search` and `cant info` read one catalog, Cantainer's. Anyone can already
publish cans in their own registry and trust them with a `policy.toml` rule. But they can't be
found from the CLI, and a publisher has no tool or guide for making a catalog. 14.6 adds both:
- users add other catalogs (`cant source`);
- publishers generate and check one (`cant catalog build|check`), following a guide and a
  template repository.

The ground rules from Phase 14 still hold:
- a catalog is untrusted metadata;
- short names stay official;
- adding a source never trusts its registry. Running a can still takes a `policy.toml` rule,
  its signature, its pin and approval.

The reader (`cant-registry/src/catalog.rs`: `Source`, `load`, `parse(bytes, namespace)`) is
already generic, so most of the work is commands, naming and publishing.

Maintainer decisions, 2026-12-23:
- the test catalog and template live under the maintainer's account, `arieradle`;
- `SOURCE/NAME` is accepted as well as full references;
- the cantainer side ships in 0.0.51, and Can Hub's Community section becomes a new step,
  **14.6b**, after the release.

## Decisions (recommendations)

1. **What `SOURCE/NAME` means.**
   - `acme/foo` is resolved only through a source the user added: `NAMESPACE/foo`, using the
     namespace recorded in `~/.config/cantainer/sources.toml` when the source was added.
   - It never uses what a catalog says later. A refreshed catalog whose namespace changed is
     refused, so a catalog can't redirect a name.
   - Resolution needs no fetch, and it works whether or not the can is listed.
   - `sources.toml` sits in `~/.config/cantainer`, which is already protected (`protect.rs`),
     so a cant can't add or change a source.
   - Accepted by `canx`, `cant x`, `cant pull`, `cant info` and `cant inspect`.
   - `cant run` keeps taking cants and paths, because `acme/foo` could be a relative path
     there.
   - The approval prompt, `inspect` and every message show the full reference.
2. **Source names:** `[a-z0-9][a-z0-9-]{0,31}`.
   - Refused: `cantainer`, `localhost`, and the reserved words. A source name never contains
     a dot, so `NAME/x` can't be mistaken for `HOST/x`.
   - A source's namespace may not be `ghcr.io/cantainer` or lie under it. The built-in trust
     rule covers everything below it.
   - A source's namespace may not overlap another source's.
3. **A source's catalog must be signed, keyless.**
   - `source add NAME URL --identity I` (`--issuer`, default GitHub Actions) fetches the
     catalog once and accepts the source only if its attestation verifies (spec §5, the
     official catalog's scheme) and it parses with that namespace.
   - Key signatures aren't supported yet (the same Rekor limit as cans). There's no unsigned
     mode.
   - `source add` prints the `policy.toml` rule needed to run the source's cans, unless one
     already matches. It never writes that rule.
   - The official source is built in, can't be removed or replaced, and isn't in the file.
4. **A source's identity is the publisher's own workflow, not a reusable one.** Fulcio puts
   `job_workflow_ref` in the certificate's SAN. A reusable workflow in `cantainer/*` would
   therefore sign every publisher's catalog and cans as cantainer's workflow, so publishers
   couldn't be told apart. The template does the signing in the publisher's own workflow
   file, and the guide says why.
5. **Searching several catalogs.**
   - `cant search` reads every source. `--source NAME` limits it to one.
   - A source that can't be read gives a warning and the others are still shown. It's an
     error only when named with `--source`, or when no source could be read.
   - The NAME column shows official cans as `foo` and other cans as `acme/foo`.
   - Ranking is unchanged; on equal scores, official cans come first.
   - **Lookalikes:** an `acme/` can whose name equals an official name, or is within edit
     distance 1 of one, is flagged as "looks like cantainer's foo" (a `!` in the table, a line
     in `info`, `lookalike` in JSON).
6. **Discovery JSON changes shape now, before anyone depends on it** (`--json` hasn't shipped).
   - `catalog` becomes `catalogs: [{source, url, namespace, generated, fetched, signer,
     warning}]`.
   - Each can gains `source`, `reference` (the full reference) and, when flagged,
     `lookalike`.
7. **`cant catalog build` for publishers**, in Rust, so official and community catalogs come
   from the same code. Usage:

   ```
   cant catalog build --name N --namespace NS --url URL CANFILE… > index.json
   ```

   - Per Canfile, the name, version, description, `[about]` and upstream come from the
     Canfile.
   - Then `NS/name:version` is pulled. Its signature is checked against the user's policy,
     which is the publisher's own rule in CI.
   - `rights`, `label`, `signer`, digests, platforms, sizes, SBOM counts and reports come from
     the verified can, never from the Canfile. Moving tags come from the registry's tag list.
   - Only the latest version is listed in v1; spec §4 allows one.
   - The output goes through `catalog::parse` before it's written.
8. **`cant catalog check URL|FILE --namespace NS --identity I [--pull]`:**
   - checks the signature, the spec rules and lookalikes;
   - with `--pull`, pulls each can's latest version and compares claims with the label, using
     `discover::compare`;
   - exits 1 on any difference.

   Publishers run it in CI, and 14.6b's listing PRs will run it too.

## Implementation (cantainer)

- **`cant-registry/src/catalog.rs`:**
  - `Source::third_party(name, url, namespace, identity, issuer)`, with the name and namespace
    rules (decision 2);
  - `load` unchanged, since each source has its own cache directory, `catalogs/NAME/`;
  - a `build` helper that assembles and validates entries from facts gathered by the CLI;
  - `lookalike(name, official_names)`: Levenshtein ≤ 1 or equal.
- **New `cantainer/src/sources.rs`:**
  - reads and writes `sources.toml`: strict (`deny_unknown_fields`), written atomically, an
    invalid file refused with its path;
  - `add`, `list`, `remove`;
  - `resolve("acme/foo") -> Option<full reference>`;
  - `cache_dir(home)/catalogs/NAME` removed on `remove`.
- **`canx.rs` `resolve`:** one `/` with a first part that's a configured source gives
  `NS/name[:tag|@digest]`. Otherwise the current refusal, now also naming `cant source list`.
  The callers of `resolve` and `cant pull`/`info`/`inspect` route `SOURCE/NAME` through it.
- **`discover.rs`:** many `Loaded`s; a SOURCE-aware NAME column; tie-break official first; the
  lookalike flag; the new JSON shape; `info` takes `NAME`, `SOURCE/NAME` or a full reference,
  and finds the catalog by namespace.
- **`main.rs`:**
  - `Command::Source{Add,List,Remove}` and `Command::Catalog{Build,Check}`;
  - `--source` on `search`; `canx source …` becomes a command (`source` is already reserved);
  - `load_catalog` becomes `load_catalogs`, which keeps `CANT_CATALOG_URL` for the official
    source in debug builds;
  - `catalog build` reuses `installed_or_pulled` and the `cant inspect --json` builder;
    `check --pull` reuses the `info --verify` path.
- **`scripts/docs/check-claims.py`:** accept `SOURCE/NAME` examples in the docs.

## Template and the real second catalog (on `arieradle`)

- **I create `arieradle/cans-template`**, public and marked as a template repository, with
  this plan's approval. Its contents:
  - one small can, `jq` (MIT, a `binary` Canfile from jq's static release; linux/amd64,
    linux/arm64, darwin/arm64);
  - `.github/workflows/publish.yml`, in the publisher's own file:
    - `setup-cant@v0`, then `cant build`, `cant push` and `cosign sign`;
    - `cant catalog build`, then `cosign attest-blob`;
    - a Pages deploy;
  - a README of the steps, and the `policy.toml` rule users need.
- **Until 0.0.51 is out,** the workflow installs `cant` from `cantainer` main
  (`cargo install --git … --rev`), and switches to `setup-cant@v0` after the release.
- **The maintainer's part, in the repo's settings:** turn Pages on (source: Actions), and make the GHCR
  package `ghcr.io/arieradle/jq` public after its first push.
- **The end-to-end test is an ignored test** in `tests/discover.rs`, run with
  `--include-ignored` like the other network tests. It does:
  - `source add` of the real catalog;
  - `search`, `info --verify arieradle/jq`, `canx arieradle/jq --version` (with a policy rule
    in the test's HOME);
  - `catalog check --pull` against the published catalog.

## Docs

- New **`docs/guides/publishing-cans.md`**, the publisher guide. It covers:
  - Canfiles;
  - building, pushing and signing in your own workflow (and why not a reusable one);
  - `cant catalog build`/`check` and attesting the catalog;
  - Pages, the template, and the users' `policy.toml` rule;
  - getting listed on Can Hub, marked "(14.6b, coming)".
- **`using-cans.md`:** "Other catalogs" (`cant source`, `SOURCE/NAME`, trust).
- **`canx.md`:** naming.
- **Reference pages:**
  - `discovery-json.md`: the new shape;
  - `catalog-format.md` and `spec/catalog-format.md` §6: an alias is the user's, never the
    catalog's; third-party namespaces;
  - `environment.md`: `sources.toml` and the per-source caches.
- **Security page:** threat-model rows for sources: lookalikes, a compromised source steering
  agents, redirection refused.
- **Generated:** the CLI reference. **Also:** the CHANGELOG Unreleased entry.
- **Design notes:**
  - this plan as `design/CAN-HUB-SOURCES.md`;
  - `PLAN-MCP-CANS.md`: 14.6 ticked when done; decision 5 answered ("both, `SOURCE/NAME` only
    through a user-added source"); **new step 14.6b**, Can Hub's Community section, moved out
    of 14.6 unchanged (sources file by PR, CI check with `cant catalog check --pull`,
    community pages and badges);
  - `CAN-HUB-UX.md` M6 points to 14.6b.
- **Board:** #48 to In Progress, then Done; a new issue for 14.6b under Phase 14 (it's work,
  not a pending decision).

## Tests

- **Unit:**
  - source names and namespaces (official, under official, overlapping);
  - the `sources.toml` round trip, and invalid or unknown keys;
  - `resolve` for `acme/foo`, `acme/foo:1`, `acme/foo@sha256:…`, an unknown source, a source
    named like a host;
  - lookalike distance;
  - multi-source ranking and tie-break;
  - JSON shape;
  - a refreshed catalog whose namespace changed is refused;
  - `catalog build` on fixture facts (rights from the can, not from the Canfile; output
    passes `parse`).
- **CLI** (`tests/discover.rs`, `file://` catalogs in debug builds, as in 14.3):
  - `source add`, `list` and `remove`, including the refusals;
  - search across two catalogs, one of them failing;
  - `--source`; `info acme/foo`; the lookalike flag;
  - `canx acme/foo` refused offline with its full reference;
  - `catalog check` on a poisoned file.
- **Registry** (`CANT_TEST_REGISTRY`): `catalog build` from a can pushed and signed in the
  local test registry, then `check --pull` finding a doctored claim.
- **Ignored, network:** the real `arieradle/cans-template` catalog (above).
- **Coverage:** before and after, reported with the step.

## Order

1. `sources.rs`, `cant source`, and the `Source` rules.
2. Multi-source `search`/`info`, the JSON shape, lookalikes.
3. `SOURCE/NAME` in `canx`, `pull`, `info` and `inspect`.
4. `cant catalog build` and `check`.
5. The template repository and its first publish (cant from main), plus the end-to-end test.
6. Docs, plan notes, the 14.6b step and issue.

Each lands as a small commit on main. `dev/check.sh` runs on the Mac and in the VM before each
push. I'll ask before releasing 0.0.51.

## Verification

- `dev/check.sh` on the Mac and in `cant-ubuntu`; `dev/docs.sh check`; check-claims passes;
  CI green.
- **By hand on this Mac:**
  - `cant source add arieradle https://arieradle.github.io/cans-template/index.json
    --identity …publish.yml@refs/heads/main`, which prints the policy rule;
  - `cant search jq` shows `arieradle/jq`;
  - after adding the rule, `cant info --verify arieradle/jq` and `canx arieradle/jq --version`;
  - `cant source remove arieradle`, after which `arieradle/jq` no longer resolves;
  - `cant catalog check --pull` on the live catalog.
- The VM is stopped at the end.

## Built (2026-12-23): what differs from the plan

- **`cant inspect` doesn't take `SOURCE/NAME`.** It takes cants' names and full references, not
  short names either (`cant inspect server-memory` is the cant of that name), so it stays as it
  is. Every command that takes short names (`canx`, `cant x`, `pull`, `approve`, `revoke`, `rm`,
  `scan`) takes `SOURCE/NAME` too.
- **Discovery JSON nests the entry:** `cans[]` is `{name, source, reference, lookalike, entry}`,
  `entry` the catalog's as published, rather than members added beside the entry's own. A
  catalog could otherwise publish a member named `source` and have it read as ours.
- **`cant source add` without `--namespace`** reads the namespace from the catalog (unsigned,
  only to know it), then loads it with that namespace and checks the signature before anything
  is written. `--namespace` requires one.
- **The cached copy isn't checked again on read** (as in 14.3): `state.json`'s SHA-256 guards
  against a torn write, not against software running as the user, which can edit both files.
  It can only change what `cant search` describes; names resolve through `sources.toml`, a
  protected path. Recorded on the security page.
