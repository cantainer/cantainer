# Step 14.4: Can Hub, the catalog site

Status: approved by the maintainer 2026-12-16 and in progress (see "Steps"). Issue:
cantainer/cans#36, under Phase 14 (#16). Phase plan: [PLAN-MCP-CANS.md](PLAN-MCP-CANS.md), Phase 14.

## Context

Decided by the maintainer (2026-12-16): cans get a site of their own on `cantainer/cans`'s
GitHub Pages, at `https://cantainer.github.io/cans/`. That's where people search for cans, and
each can has its own page. The docs site (`https://cantainer.github.io/cantainer/`) changes only
when cant is released. The catalog changes whenever the cans CI publishes a can. So the site is
built by the cans CI that publishes the can, in the same run.

What the site must never do: be a source of trust. Like every catalog (Phase 14's
principles), it shows facts taken from the verified can and says so. `cant pull` checks
everything again, and approval still happens in the terminal.

## What exists (read 2026-12-16)

- **Cans.** 19 recipes in `cantainer/cans/recipes/` (MCP servers, gitleaks, GuardDog, the
  Qwen model). `build.yml` builds only the recipes a change touches (cans#35), pushes, signs
  each can by digest (cosign keyless, `build.yml@refs/heads/main`), then scans and attests
  the reports on both architectures. The GHCR packages are public.
- **Facts a verified can already gives.**
  - `cant_policy::Rights` (serde, `lines()` with a `notable` flag) is the plain-words label
    that `cant inspect` and the approval prompt print.
  - `cant inspect` prints the pin, the signature record, the contents (preset, SBOM summary)
    and the manifest, all as text. There's **no `--json`** yet: that's 14.2.
  - `cant scan --list --json CAN` lists every signed report.
- **The docs site.**
  - Zensical 0.1.6 (`requirements-docs.txt`, hashed pins), `mkdocs.yml`, `overrides/main.html`
    (canonical URLs, `llms.txt` link), `docs/stylesheets/extra.css` and `docs/assets/logo.svg`.
  - `scripts/docs/indexnow.py` and `check-descriptions.py`.
  - `docs-publish.yml`: a `deploy` job with `pages: write`, its own concurrency group, and the
    `github-pages` environment.
  - Its pages have 5 inline `<script>`s plus a JSON config script. A Content-Security-Policy
    without `'unsafe-inline'` therefore needs a hash for each one.
- **MCP client snippets.** `docs/mcp/index.md` has the tested Claude Code command, the
  `mcpServers` JSON block and VS Code's stdio command, and the "approve before the client
  starts it" tip (a client has no terminal, so `cant approve NAME` comes first).
- **Pages on `cantainer/cans`.** Not enabled (`GET /repos/cantainer/cans/pages` is 404).

## Dependencies and order

The site renders data that 14.1 and 14.2 define. To avoid waiting on all of 14.2, the order is:

1. **14.1a: the catalog format only.** Write `spec/catalog-format.md` v1: the fields below,
   limits and order. The rest of 14.1 (external directories, reserved names) carries on
   alongside.
2. **14.2a: `cant inspect --json`** in `cantainer`: a documented, stable shape. It contains
   the reference, the digest per platform, the pin, the signature record (identity, issuer),
   `Rights` and its lines, `[env] pass` and `allow_env`, the preset, the SBOM summary
   (components, licenses, copyleft parts and their sources) and the manifest's name, version
   and description. Tests, coverage before and after. It ships in the next cant release.
3. **14.4: the site, this plan.** It also builds and serves `index.json` (14.2b): the same
   job, the same data, so 14.2's "publish the index" ends up here.
4. 14.3 (`canx search`) then reads the index from the site.

Steps 1-2 are in `cantainer`; step 3 is in `cantainer/cans`. Each goes in its own worktree.

## Design

### Layout in `cantainer/cans`

```
hub/
  mkdocs.yml            # Zensical config: site_url https://cantainer.github.io/cans/
  requirements.txt      # Zensical, hashed pins, the same version as cantainer's docs
  overrides/main.html   # canonical URLs, CSP <meta>, header link to the docs
  theme/                # extra.css and logo.svg copied from cantainer (THEME_FROM records the commit)
  assets/hub.js         # search and filters, no dependencies
  pages/                # hand-written: about.md (what Can Hub is, how trust works)
ci/
  hub.py                # facts -> pages + index.json (Python standard library)
  hub_test.py           # unit tests, fixtures in ci/fixtures/hub/
.github/workflows/
  hub.yml               # reusable: collect, generate, build, check, deploy
```

### Data flow

```
for each published can (every recipe, not only the ones this run built):
  cant pull ghcr.io/cantainer/NAME:VERSION      # signature checked against the built-in policy
  cant inspect --json ...                        # verified facts
  cant scan --list --json ...                    # signed reports
  + the Canfile: name, description, [about] (category, keywords, homepage; 14.1)
          │
          ▼
ci/hub.py ──► index.json (spec/catalog-format.md v1) + pages/*.md
          │
          ▼
zensical build --strict ──► CSP hashes added ──► link check ──► Pages
```

The Canfile supplies only the words (description, category, keywords). Rights, digests,
signer, licenses and reports come only from the pulled can. If a Canfile's capabilities differ
from the pushed can's, generation fails (14.2's "refused" test).

The whole site is rebuilt on every run. Pages replaces a site whole, and a run that builds
one recipe must not drop the other 18 pages.

### Pages

- **`/cans/`: the hub.**
  - A search box over name, description and keywords.
  - Filters:
    - category;
    - network: none, named hosts, any;
    - writes files: no, its own data directory, granted paths;
    - architecture;
    - kind: MCP server, tool, model.
  - A card per can: name, one-line description, rights badges, latest version.
  - `hub.js` reads `index.json`, filters in the browser, makes no third-party requests and
    puts the query in the URL (`?q=…&network=none`). Without JavaScript, the page is the
    full list grouped by category: the generator writes it.
- **`/cans/NAME/`: a can.**
  1. Name, description, version, category, upstream link.
  2. **What it can do:** the `Rights` lines in plain words, notable ones marked, the same
     text as the approval prompt. Environment variables it receives (`[env] pass`) and those
     that name its hosts (`allow_env`).
  3. **Run it:**
     - `cant approve NAME:VERSION`, with the tip about MCP clients;
     - `canx NAME:VERSION`;
     - for MCP servers: Claude Code (`claude mcp add --transport stdio NAME -- canx
       NAME:VERSION`), the `mcpServers` JSON block and VS Code. These are the snippets
       `docs/mcp/` already documents, with `-e VAR=...` for each passed variable.
  4. **Versions:** tag, digest per architecture, date. Digests can be copied, so they can be
     pinned.
  5. **Trust:** the signer identity and issuer, the trust-policy rule that accepts it, and
     the build run's link.
  6. **Licenses and sources:** SPDX licenses from the SBOM, the copyleft parts and where their
     sources are, `cant pull --sources`.
  7. **Reports:** the newest signed report per scanner (gitleaks, osv, GuardDog): findings,
     date, the command to see them (`cant scan --list`).
  8. **Tested by CI:** the `[test]` checks and `[[test.call]]` tool names.
  9. **Recipe:** a link to `recipes/NAME/Canfile` at the commit that built it.
  10. Footer: when the page was generated, and "`cant pull` checks all of this again".
- **`/cans/category/CATEGORY/`**, **`/cans/about/`** (how trust works, how to contribute,
  linking to 14.5).
- **Machine files:** `index.json` and `index.json.sigstore.json` (cosign bundle, 14.2),
  `llms.txt` (one line per can) and `sitemap.xml`.

### Untrusted text

A Canfile's words come from contributors (14.5 takes PRs). `ci/hub.py` treats every field it
didn't write as untrusted:

- Control characters and ANSI escapes are dropped.
- Lengths are capped (spec limits).
- Text written into Markdown is escaped for both Markdown and HTML, so it can't add links,
  images, raw HTML or attribute lists.
- URLs are built only by the generator from known shapes (`https://github.com/…`,
  `https://www.npmjs.com/package/…`, `https://pypi.org/project/…`, the Canfile's `https://`
  homepage after URL parsing). Other schemes are refused.
- **Content-Security-Policy** as a `<meta>` tag (Pages can't set headers): `default-src
  'self'`, `script-src 'self'` plus a `sha256-…` hash per inline script, computed after the
  build by a post-processing step, `style-src 'self'`, `img-src 'self' data:`, `object-src
  'none'`, `base-uri 'none'`, `form-action 'none'`. The build fails if an inline script has
  no hash.

Tests use hostile fixtures: `<script>`, `<img onerror>`, `[x](javascript:…)`,
`{: onclick=…}`, ANSI escapes, a 1 MB description, unknown fields, a name with Unicode
lookalikes, and a Canfile whose rights differ from the can's.

### Workflows (`cantainer/cans`)

- `build.yml` on main gets a final job, `hub`, after `reports`. It calls `hub.yml`. Only this
  job has `pages: write` and `id-token: write`, plus `concurrency: { group: hub-pages,
  cancel-in-progress: false }` and the `github-pages` environment (main only).
- `hub.yml` (`workflow_call` and `workflow_dispatch`, and a push to main touching `hub/` or
  `ci/hub*`):
  1. Install cant (`cantainer/setup-cant@v0`).
  2. Pull and inspect every published can. Reports are read from the pulled can.
  3. Run `ci/hub.py`.
  4. Run `zensical build --strict`, then add the CSP hashes.
  5. Run the checks:
     - a link check, internal links only;
     - the descriptions check (at most 160 characters; the docs' script ported);
     - the hostile-fixture tests;
     - every published can has a page.
  6. `actions/upload-pages-artifact` and `actions/deploy-pages`.
  7. IndexNow: submit the pages whose `lastmod` changed since the deployed sitemap. The key
     file lives at `/cans/KEY.txt`, sent with `keyLocation`.
- On pull requests, `build.yml` runs `hub.yml` in build-only mode with fixture facts for
  unpublished recipes. It uploads the site as a normal artifact for review and never deploys.
  Fork PRs get no Pages or OIDC permissions.
- The new jobs pin actions by SHA, as `cantainer`'s `docs-publish.yml` does (the cans workflows
  use tags today, e.g. `actions/checkout@v4`).

### In `cantainer`

- `mkdocs.yml` nav: a "Cans" entry linking to `https://cantainer.github.io/cans/`.
- `docs/mcp/index.md`, `docs/canx.md` and `docs/comparisons/mcp-runners.md` link to the hub
  and to can pages where they name a can.
- `dev/docs.sh check` accepts `https://cantainer.github.io/cans/` links.
- `canx info` (14.3) prints the page URL.
- The cans README's table (14.2) links each can's page.

## Steps

Each is proposed and reviewed before it's built. Each step comes with tests, CI green, docs,
a commit per logical change and a push to main.

| Step | Where | What | State |
|---|---|---|---|
| A1 | cantainer | `spec/catalog-format.md` v1, `docs/reference/catalog-format.md` | done, edf6d15 |
| A2 | cantainer | Canfile `[about]` (category, keywords, homepage), checked by `cant build`, never in the can | done, 71906cf |
| A3 | cantainer | `cant inspect --json` (= 14.2a), `docs/reference/inspect-json.md`; the SBOM summary counts licenses | done, 6270435 |
| A4 | cantainer | release (0.0.45) | the maintainer's call |
| B1 | cans | `ci/hub.py` (facts + recipes → `index.json` and pages), fixtures and golden page, `hub/` (Zensical, theme, About, `hub.js`) | done, cans#37 |
| B2 | cans | `ci/hub_csp.py` (CSP with inline-script hashes), `ci/hub_check.py` (links, descriptions, canonical, CSP, no handlers or `javascript:`) | done, cans#37; browser check open |
| B3 | cans | `hub.yml`: self-tests, build from fixtures, CSP, checks, artifact; `build.yml` ignores the hub's own `ci/` files | done, cans#37 |
| B4 | cans | `collect` (linux/amd64, linux/arm64 and macos-15: pull, `inspect --json`, whose `reports` replace `scan --list --json`), the signed `index.json` (keyless, `hub.yml@refs/heads/main`), the Pages deploy from `hub.yml`, called by `build.yml` on main, weekly and by hand | done 2026-12-20, cans#44 (Pages on, maintainer's OK); cans#49: a pull refused for a can being signed is retried |
| B4b | cans | Navigation like Docker Hub's (maintainer, 2026-12-20: "UX-wise, not design-wise"): filters on the left with counts, result count, sort; can pages with a header, Overview and Tags tabs (own pages) and a Run this can box; a Tags page with every version's platforms, digests and download sizes (`hub_collect.py` reads them from the registry); a can icon per entry; platform tags | done 2026-12-20, cans#45 (escaping, icon), cans#46 (`[about]` in every recipe), cans#47; live |
| B5 | both | IndexNow, links from the docs and README, Search Console | absorbed into 14.4c, [CAN-HUB-UX.md](CAN-HUB-UX.md) M5 |

A `build.yml` run calls `hub.yml` as it was at that run's commit: a hub change merged while a
build is publishing is deployed by the hub's own run, then replaced by the build's (older) one;
run `hub.yml` by hand after that build (2026-12-20).

Differences from the first sketch, decided while building: tests are `--self-test` in each
script (the cans repository's convention) instead of `ci/hub_test.py`; untrusted text becomes
character references in raw HTML too (md_in_html may read it as Markdown); front matter drops
`<`, `>` and `&`; a Canfile `version` must be a plain token (it goes into code blocks).

## Decisions (made 2026-12-16)

All five as recommended; `[about]` lives in the Canfile.


1. **Generator: Zensical (recommended) or plain generated HTML.** With Zensical the site
   looks and searches like the docs, and it's the tool the docs already use; it brings 5
   inline scripts that need CSP hashes. Plain HTML has no Python dependency and gives full
   control over the CSP. On the other hand it's a second look to maintain, and it has no
   full-text search beyond `hub.js`.
2. **MCP clients with snippets:** Claude Code (tested), the `mcpServers` JSON block and VS
   Code, as in `docs/mcp/` (recommended). Others only once tested or checked against their
   current documentation.
3. **Order:** 14.1a (the format) → 14.4a-b on fixtures, in parallel with 14.4c (`inspect
   --json`) → 14.4d-e (recommended). The alternative is to finish all of 14.1 and 14.2 first.
4. **macOS on the pages:** show the platforms a can is built for (`linux/amd64`,
   `linux/arm64`, later `darwin/arm64`) from the start, so Phase 12's darwin cans appear
   without a change (recommended).
5. **AI training crawlers:** the docs allow them for now. The hub follows the docs' policy
   (recommended).

## Not in this step

- Third-party catalogs on the hub (14.6). The hub lists only `ghcr.io/cantainer/*`.
- Submissions to external directories (14.7).
- Download counts, stars, comments or anything that needs a backend.
- A custom domain. `site_url` stays in one place, so a domain later is a config change.
