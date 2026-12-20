# Step 14.4c: Can Hub, permissions first (UX, trust, adoption, discoverability)

Status: approved by the maintainer 2026-12-20, with its decisions (C1-C4 in 0.0.50, the six
featured cans); not started: implementation waits for the maintainer's go. Issue: cantainer/cans#50
(M1-M7: cans#51-#57; C1-C4: cantainer#159-#162), under Phase 14 (#16). Brief: the maintainer's
"Phase — Can Hub UX, Trust, Adoption and Discoverability" (2026-12-20), reviewed in the
session that wrote this plan; what's adopted, changed and left out is below. Phase plan:
[PLAN-MCP-CANS.md](PLAN-MCP-CANS.md), Phase 14. Builds on 14.4 B1-B4b
([CAN-HUB-SITE.md](CAN-HUB-SITE.md)) and absorbs B5.

## Goal

Can Hub becomes Cantainer's main entry point, and **what a program can access** becomes the
way people find, compare and choose it: filters by permission, a permission summary on every
card and page, and what changed in the permissions between versions. A new user understands
the value in about ten seconds, and finds a can, understands its permissions and gets correct
instructions in under a minute.

## What exists (read 2026-12-20)

- **Generator.** `cantainer/cans` `ci/hub.py` (catalog and Markdown pages), Zensical with the
  docs' theme, `ci/hub_csp.py` (CSP with script hashes), `ci/hub_check.py` (links,
  descriptions, canonical URLs, CSP, no handlers, no double escaping), `hub/src/assets/hub.js`
  (search, filters, sort, URL state, relative dates), `hub.css`, a can icon.
- **Data.** `ci/hub_collect.py` pulls each recipe's published version on three platforms
  (signature checked) and keeps `cant inspect --json`; it reads every version's platforms,
  digests and download sizes from the registry. `index.json` follows
  `spec/catalog-format.md` v1 and is signed by `hub.yml` on main.
- **Deploy.** `hub.yml`: fixtures on PRs; collect, build, sign, deploy on main (called by
  `build.yml`, on hub changes, weekly, by hand). A macOS runner shortage deploys nothing.
- **Pages.** Search page (filters on the left with counts, sort, count), can page (header,
  Overview/Tags tabs, Run box), Tags page, category pages, About, `llms.txt`, sitemap.
- **Label facts.** `cant_policy::Rights`: `read`, `write`, `network` (none, any, hosts with
  `from_env`), `unix_sockets`, `chmod_by_path`, `exec`, `cants`, `env`; and its plain-words
  `label` lines. `[about]`: `category`, `keywords`, `homepage`.

## Findings (checked on the live site, 2026-12-20)

1. **Every can says "Updated today".** A can's time is its Canfile's last commit, and adding
   `[about]` (cans#46) touched all 19. "Updated" must mean a release: the commit that last
   changed the recipe's `version`.
2. **Run before approve.** The Run box shows `canx NAME` above `cant approve NAME`; an MCP
   client has no terminal, so approving comes first.
3. **Pinned and unpinned mixed.** The Run box says `canx NAME`, the Overview `NAME:VERSION`.
4. **Required and optional variables look alike.** The Canfile can't say which (needs C2).
5. **No unresolved `{version}`/`{arch}` in pages** today (checked); a test keeps it so.
6. **Thin permission display.** Rights appear as two or three tags; hosts, paths and
   variables only in the label lines.

## Adopted, changed, left out

Adopted as written: permission filters and the permission component; "unknown is not none";
local versus remote access (a token authorizes remote actions whatever the local label);
permission diffs between versions with a conservative classification; onboarding in execution
order; a version selector (latest, exact, digest) driving every command on the page; counts
from the catalog; collections from reliable metadata only; the contribute page; badges made
here; RSS; unique titles and descriptions; structured data; accurate last-modified dates;
accessibility (WCAG 2.2 AA) and Lighthouse targets, measured.

Changed:
- **Autonomy.** Plan approved once, then one milestone per cans PR with screenshots, without
  stopping between milestones unless a decision is needed. External PRs, submissions and
  repository settings still need the maintainer's OK; the maintainer merges.
- **No upstream logos.** They are trademarks and suggest the vendor published the can. Category
  icons and the can icon instead.
- **No second API.** Per-can JSON in the catalog format (`/NAME/index.json`) and a JSON Schema
  for the format, instead of a parallel `/api/v1/…`.
- **No per-client landing pages** ("MCP servers for Cursor"): every server works with every
  client, so they would be duplicates. Pages only where content differs (no network, local AI
  models, security tools).
- **Tests without new dependencies.** End-to-end, accessibility and Lighthouse runs drive
  Chrome through its DevTools protocol (a small Node script, as used for the screenshots), in
  CI on the runner's Chrome. Playwright only if that proves insufficient.
- **One social preview image** at first; per-can images need an image library (later).

Left out: device or hardware access (no such right in the label format); popularity, downloads,
stars or any score; analytics.

## Changes needed in `cantainer` (released as 0.0.50, with the maintainer's OK)

- **C1 (#159). A display name**: `[about] title` ("GitHub MCP Server"), checked, never in the label.
- **C2 (#160). Required and optional variables**: a way for the Canfile to say a passed variable is
  optional or required (and what it's for), carried to `cant inspect --json` and the catalog.
  Design at M1; until then pages say "receives".
- **C3 (#161). Signature evidence**: `cant inspect --json` adds what the Sigstore certificate says
  beyond the signer (the workflow ref, the commit, the build run), for the supply-chain tab.
- **C4 (#162). Argument kinds**, if `inspect --json` doesn't already give them: which arguments are
  file or directory grants (the powerbox), for "paths you name" in the permission component.

Each is a small format or JSON addition with tests and docs. The hub shows "unknown" where a
can was built before them.

## Milestones (each a cans PR, unless marked)

**M1 (cans#51). Correctness and metadata.**
- Dates: "Released" from the git commit that last changed `version`; "Recipe changed",
  "Scanned" and "Site generated" kept apart; the sitemap's `lastmod` from them, never the build.
- Run box and Overview: approve first, then run; one pinning mode per page.
- The catalog marks unknown facts as unknown (format note in the spec).
- A test that no page contains `{version}`, `{arch}` or another unresolved template.
- `cantainer`: C1-C4 designed and built (one PR each, docs and tests), then a release when the
  maintainer says.

**M2 (cans#52). Permissions as the way to choose.**
- A permission summary (rows: files read, files written, network, credentials, programs),
  each with text, an icon and a color (none, scoped, sensitive, broad, unknown; never color
  alone), and a fold-out with the exact paths, hosts, ports, variables and programs.
- Text that separates local access from what a credential lets a service do remotely.
- Filters: network (none, named hosts, hosts you set, any), reads, writes, credentials,
  programs; plus publisher, license, signed, scanned. Combined, in the URL, with browser
  history, counts, clear-all, empty states, a filter drawer on phones, keyboard use (`/` to
  search, Escape).
- Search over permissions, hosts, upstream names and aliases (`k8s`, `local llm`), with
  aliases kept in one data file.

**M3 (cans#53). Versions and permission diffs.**
- Collect pulls every published version (not only the latest) and keeps its label; versions
  pulled once are cached by digest between runs.
- Per version: "permissions unchanged / expanded / reduced / changed / unknown", and a diff
  page between any two versions (added, removed, unchanged, by kind). Broader or narrower only
  where it's certain; otherwise the change itself, unclassified.

**M4 (cans#54). Running it.**
- Order: install Cantainer, review, approve, set credentials, run or add to a client.
- Version selector (latest, exact, digest) rewriting every command on the page.
- Client tabs: Claude Code, Claude Desktop, Cursor, VS Code, Codex CLI, generic MCP JSON,
  terminal; each format checked against the client's current documentation and cited in the
  generator; a client whose format can't be checked isn't offered.
- Credentials through each client's own environment settings; never in shell history or
  committed files; the site never asks for one.

**M5 (cans#55). Homepage and discoverability (B5).**
- Headline and short introduction, three actions (install, browse MCP servers, publish a can),
  counts from the catalog, a real first run (a can with no credentials) with `cant`'s actual
  approval text, featured cans from a small data file, collections from metadata.
- Titles and descriptions from the display name and upstream package; JSON-LD; breadcrumbs;
  Open Graph and one preview image; RSS of releases; per-can JSON; JSON Schema for the
  catalog; IndexNow after deploys for changed pages.
- Badges: `/NAME/badge.svg` (version, signed, network) and a shields.io endpoint, made here,
  with Markdown and HTML snippets.
- `cantainer` PR: "Cans" in the docs nav; the README, MCP page and comparisons link to can
  pages; `dev/docs.sh check` accepts hub links.
- Maintainer: Search Console and Bing; the cans repository's homepage field; an org profile
  README.

**M5 in detail** (planned 2026-12-20; checked: `cantainer.github.io` has no root `robots.txt`,
since only an org site repository could serve one and none exists; the hub's sitemap has no
`lastmod`; pages are titled by can name, "server-memory - Can Hub").

- **M5a, search-engine plumbing** (no dependency):
  - Titles built from the upstream name until C1 brings display names, e.g. "server-memory: the
    MCP memory server (@modelcontextprotocol/server-memory), sandboxed | Can Hub". At most 60
    characters before " | Can Hub"; descriptions at most 160 characters (already checked).
  - JSON-LD in each can page: `SoftwareApplication` (name, description, version,
    operatingSystem, license, downloadUrl as the `ghcr.io` reference, publisher), and
    `BreadcrumbList`. It's `application/ld+json`, never executed; `hub_csp.py` and
    `hub_check.py` learn to tell it from scripts, and a test validates its JSON.
  - Open Graph and Twitter cards with one preview image: a PNG made once from an HTML card by
    headless Chrome and committed, so no image library.
  - IndexNow: a key file under `/cans/` (a key covers only its own directory, so the docs' key
    under `/cantainer/` can't be used), and after each deploy the URLs whose `lastmod` changed,
    found by comparing the old live sitemap with the new one. Adapted from
    `scripts/docs/indexnow.py`, never failing the deploy.
  - Verification meta tags for Google and Bing in `hub/mkdocs.yml`, as the docs have, with the
    values from the maintainer.
  - `llms-full.txt`: every can's label, run command and reference in one file, beside the
    existing `llms.txt`.
- **M5b, homepage:** a headline and two sentences; three actions (install, browse MCP servers,
  publish a can); counts from the catalog (cans, MCP servers, platforms, signed, no network);
  a first run with a can that needs no credentials. The run uses `cant`'s exact approval text,
  checked by a test against `cant`'s own messages. Featured cans from `hub/featured.toml`.
  Collections only where the content differs: no network, no credentials, local AI models,
  security tools, recently released.
- **M5c, badges:**
  - `/cans/NAME/badge.svg` (cantainer · VERSION · signed) and `/cans/NAME/badge-network.svg`
    (no network / named hosts / any host);
  - a generic "available on Can Hub" badge;
  - `/cans/NAME/shields.json` for shields.io's endpoint badge.
  - Text widths come from a small per-character table, so no font library. Each can page gets
    Markdown and HTML snippets in a fold-out.
- **M5d, feeds and machine-readable data:**
  - per-can JSON at `/cans/NAME/index.json` (the catalog entry);
  - a JSON Schema for the catalog format, in `cantainer` `spec/`, which the hub validates in CI;
  - an Atom feed of releases.
  - The feed and the sitemap's `lastmod` need M1's release dates.
- **M5e, links in** (a `cantainer` PR): "Can Hub" in the docs nav; the README, `docs/mcp/`,
  `docs/canx.md`, and the MCP and npx comparisons link to the hub and to can pages; the docs'
  `llms.txt` names the hub.
- **M5f, the maintainer:**
  - Google Search Console and Bing Webmaster: a URL-prefix property for
    `https://cantainer.github.io/cans/`, verified by the meta tag (M5a), and the sitemap
    submitted;
  - the cans repository's homepage field;
  - an org profile README (a `cantainer/.github` repository).
  - Not recommended: an org site repository only to serve a root `robots.txt` (both search
    engines take the sitemap without it).
- **Measured:** Lighthouse SEO and Search Console coverage a few weeks after launch, reported
  in the issue.
- **Order:** M5a, M5c and M5e can go first; M5b and M5d after M1's dates. One cans PR each, plus
  one `cantainer` PR for M5d's schema and M5e.

**M6 (cans#56). Contributing and community** (with 14.5 and 14.6).
- A "Publish a can" page: what makes a good can, recipes, declaring permissions, testing, the
  PR, builds, signing and scans, updates, requesting a can; issue templates.
- 14.6: the Community section (curated by PR, maintainer 2026-12-20) and community badges.

**M7 (cans#57). Supply chain** (after C3).
- Per can: upstream, its release and source artifact (resolved URLs), recipe and commit, build
  workflow and run, references and digests, signer and log entry, SBOM summary and how to
  fetch it, attestations, scans with dates and states (none, outdated, failed, unavailable).
  Never a score; a signature or a clean scan is never called "safe".

**Throughout.** Self-tests for every generator function; hostile-input fixtures; a Chrome-driven
check in CI (no JavaScript, phone width, light and dark, filters and URL state, no layout
shift); Lighthouse and an accessibility audit run and reported per milestone; screenshots in
each PR.

## Order and size

M1 → M2 → M3 → M4 → M5 → M6 → M7. M1's `cantainer` changes (C1-C4) run alongside M2; pages show
"unknown" until a release brings them. Each milestone is a few days of work; M2 and M3 are the
largest.

## Decisions (approved 2026-12-20)

1. This plan as a whole, with the changes and exclusions above.
2. C1-C4 in `cantainer`, released together as 0.0.50 when M1-M2 need them.
3. Featured cans: the brief's six (github-mcp-server, context7, kubernetes-mcp-server,
   gitleaks, qwen3-0.6b, server-filesystem) to start.
