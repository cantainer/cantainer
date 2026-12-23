# Can Hub in the CLI: `cant search`, `list`, `info` (14.3)

Status: plan approved by the maintainer 2026-12-23; **done 2026-12-23** (unreleased, 0.0.51): checked by hand against the live catalog on this Mac (`cant search`, filters, `cant info --verify server-memory`: no differences, `--offline`); coverage 97.32% -> 97.33%. Issue cantainer#46. Format: [spec/catalog-format.md](../spec/catalog-format.md).

## Context

Can Hub (https://cantainer.github.io/cans/) is how people find cans today. The CLI can't find
anything: you must already know a can's name. The docs mention `canx search` as planned.

The data is ready:
- `index.json` (catalog format v1, `spec/catalog-format.md`) is published with Can Hub;
- it is signed by `hub.yml@refs/heads/main` with a cosign blob bundle, `index.json.sigstore.json`;
- GitHub Pages serves an `ETag`.

So 14.3 is client work in `cantainer`. Goal: find a can, see what it claims, and check those
claims, without leaving the terminal. Agents should be able to do the same through `--json`.

Ground rules carried over from the plan (PLAN-MCP-CANS.md Phase 14):
- the catalog is **untrusted metadata**;
- it never changes what a name resolves to;
- running a can is unchanged: its pin, signature check and approval.

## Decisions proposed (recommendations)

1. **Commands.**
   - `cant search QUERY…`, `cant list` and `cant info NAME` are the canonical forms, for scripts.
   - `canx search|list|info …` does the same: when `canx`'s first argument is one of these
     words, it's the command.
   - `canx -- NAME` runs a can whatever its name.
   - *Changed while building (2026-12-23):* `cant list` already lists the local cants, and
     stays. Listing the catalog is `cant search` with no words, and `canx list` is refused as
     not a command yet, like the other reserved words that aren't commands (`source`,
     `update`, `run`, `x`). `canx help` prints canx's help.
   - Reserved names: `search`, `list`, `info`, `source`, `help`, `update`, `run`, `x`. No
     recipe uses them today. A small cans PR makes `ci/recipes.py` refuse them, and the catalog
     spec lists them.
2. **Official catalog only.** `source add/list/remove` (third-party catalogs) moves to 14.6
   (#48), where its threat model is decided. 14.3 builds the reader so a second source is only
   another URL and namespace.
3. **The official catalog's signature is required.** *Changed 2026-12-23 after the spike
   (maintainer's choice):* `cosign sign-blob`'s ECDSA message signature is checked by
   sigstore-verify 0.18 over a digest, which `cant`'s `ring` backend can't do. The cans hub
   now signs `index.json` with `cosign attest-blob` (DSSE, predicate type
   `https://cantainer.github.io/cantainer/spec/catalog/v1`; cantainer/cans#75), checked with
   the existing `sigstore::verify_attestation`. Rejected: RustCrypto `p256` beside `ring`
   (a second crypto library), and no check at all.
   - A new copy is accepted only if `index.json.sigstore.json` verifies against the cans
     `hub.yml` identity on main (the same issuer as cans).
   - If it fails, the cached, earlier-verified copy is kept, with a warning; with no cache, the
     command fails.
   - The output says that the signature shows only who made the file, never that its claims
     are true (spec §5).
4. **Cache:** `~/.cache/cantainer/catalogs/cantainer/` holds `index.json`, the bundle, and
   `state.json` (ETag, fetched, signer).
   - Refreshed when older than **1 hour**, with `If-None-Match`; `--refresh` forces it;
     `--offline` uses only the cache.
   - Every output states the catalog's age, for example "catalog generated 2026-12-21 13:34 UTC,
     fetched 5 min ago".
5. **Claims vs facts.**
   - `info` labels rights, signer and digests as "claimed by the catalog".
   - If the can is already in the local store, `info` compares the claims with it at no network
     cost.
   - `info --verify` pulls it as `cant pull` does (signature, pin, no run) and then compares.
   - Any difference is listed and the exit status is 1. This is the "poisoned entry" check.

## Implementation

**`crates/cant-registry/src/catalog.rs`** (new), the reader of spec §2–§6:
- `parse(bytes) -> Result<Catalog, String>`, which enforces:
  - at most 5 MiB and 1,000 cans;
  - name, category and keyword rules and the string length limits;
  - no control characters;
  - `https:` URLs only;
  - sorted, unique names;
  - `catalog_version == 1`;
  - every entry inside `publisher.namespace`.

  Unknown members are ignored, through serde structs without `deny_unknown_fields`.
- Rights are kept as JSON, then read with `cant_policy::Rights`. If they don't parse (members
  from a newer catalog), the entry shows "rights this cant can't read", never "none".
- `fetch(url, cache_dir, Options{offline, refresh, max_age, allow_file_urls})`:
  - reuses the HTTPS client setup of `fetch.rs`: https-only, timeouts, the user agent, retries;
  - sends `If-None-Match`; reads at most 5 MiB, stopping there;
  - writes the copy and its state atomically (temp file + rename).
  - `file://` only where `build::allow_file_urls()` already allows it (test builds), so tests
    need no server.
- Signature: `sigstore::verify_attestation(bundle, "sha256:…", signer, root,
  CATALOG_PREDICATE)`, and `trust_root` from `signed.rs` (decision 3).

**`crates/cantainer/src/discover.rs`** (new; `catalog.rs` is already the manifest finder):
- **Ranking:** the same scores as Can Hub's `hub.js`, so the site and the CLI agree. Name equal
  100, prefix 60, contains 40; keyword 20; upstream name, homepage or host 15; description 10.
  Every word must match.
- **Filters:** `--category C`, `--network none|hosts|any`, `--platform OS/ARCH`, `--here` (this
  machine's platform).
- **Text output:**
  - `search` and `list` print a table: NAME, NETWORK, PLATFORMS, DESCRIPTION, width-aware. No
    match exits 1, as `grep` does.
  - `info` prints:
    - description, upstream, homepage, the Can Hub page URL;
    - latest version and its tags, platforms with sizes;
    - claimed label lines (`Rights::lines()`, the wording `cant inspect` uses), claimed signer;
    - the reports summary;
    - the commands to approve and run it.
- All catalog text goes through one escaping function before printing, even though parse
  already refused control characters (spec §6). An existing terminal-escape helper is reused if
  there is one.
- **Comparison:** `Rights::added_to` both ways (`cant-policy/src/rights.rs`). The result is
  "the can asks for X that the catalog doesn't claim" or "the catalog claims X the can doesn't
  ask for".
- **`--json` on all three:**

  ```json
  {"catalog": {"url", "generated", "fetched", "signer"}, "cans": [entry as in spec §4]}
  ```

  `info --verify --json` adds `"verified": {"rights", "differences": [...]}`. Documented in
  `docs/reference/discovery-json.md`, linked from `spec/catalog-format.md`.

**`crates/cantainer/src/main.rs`:**
- the clap subcommands `Search`, `List` and `Info`;
- the `canx` dispatch of the first word before clap, plus the `--` escape;
- `pull_can` (main.rs:860) reused for `--verify`;
- `cache_dir` (main.rs:3273) for the cache.

**cans** (one PR): `ci/recipes.py` refuses the reserved names, with a self-test.

**Docs and notes:**
- `docs/getting-started/using-cans` gets a "Finding cans" section, and `docs/canx.md` gets the
  commands.
- The agents page explains `cant search --json` and why claims aren't facts.
- The generated CLI reference; CHANGELOG Unreleased.
- `spec/catalog-format.md`: "planned" becomes a link, plus the reserved names.
- `check-claims.py`: the `NOT_CANS["search"]` reason is updated.
- PLAN-MCP-CANS.md 14.3 ticked; board: #46 In Progress → Done.

## Tests

- **Unit, `catalog.rs`:**
  - limits: size, count, lengths;
  - control and escape characters in descriptions;
  - `http:` URLs; an unknown major version; an entry outside the namespace;
  - unsorted or duplicate names; unknown members ignored; unreadable rights shown as unknown;
  - a bad or missing signature, and a signature by another identity, refused;
  - the live bundle checked against a fixture copy of `index.json`.
- **Unit, cache:** fresh, stale, 304, `--offline` with and without a copy, `--refresh`, a failed
  refresh keeping the verified copy.
- **Unit, `discover.rs`:** ranking parity with `hub.js`, using the same fixture and expected
  order; filters; table width; JSON shape.
- **CLI tests (`tests/cli.rs`):**
  - `cant search` / `list` / `info` against a `file://` fixture catalog;
  - `canx search` and `canx -- search` (the latter runs a can called `search`, which is
    refused as not pulled);
  - `info` reports differences for a poisoned entry against a can in the local test registry
    (`CANT_TEST_REGISTRY`), with exit 1.
- **Coverage:** measured before and after, reported with the step.

## Order

1. Spike `verify_blob` against the live bundle.
2. `catalog.rs`: parse, fetch, cache, signature.
3. `discover.rs` and the commands.
4. `info --verify`.
5. Docs.
6. The cans reserved-names PR.

Each lands as small commits on main; `dev/check.sh` runs on the Mac and in the VM before each
push. The work joins the unreleased 0.0.51, and I'll ask before releasing.

## Verification

- `dev/check.sh` on the Mac and in `cant-ubuntu`; CI green (ci, macos, docs-ci).
- **By hand on this Mac:**
  - `cant search memory`, `canx search github --network hosts`, `cant list --here --json | jq`;
  - `cant info server-memory`, then `cant info server-memory --verify` (no differences);
  - `--offline` after a fetch;
  - a doctored cached catalog: refused for its signature, and the earlier verified copy is used.
- `dev/docs.sh check` passes.
- The VM is stopped at the end.
