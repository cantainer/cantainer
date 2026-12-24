# Step 14.4c: Can Hub, permissions first (UX, trust, adoption, discoverability)

Status: approved by the maintainer 2026-12-20, with its decisions (C1-C4 in 0.0.50, the six
featured cans); in progress (checked 2026-12-23: what's done and open is in PLAN-MCP-CANS.md
14.4c). Issue: cantainer/cans#50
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

Left out (downloads: changed by the maintainer 2026-12-23, step 14.6c, cans#78): device or
hardware access (no such right in the label format); popularity, downloads,
stars or any score; analytics.

## Changes needed in `cantainer` (released as 0.0.50, with the maintainer's OK)

- **C1 (#159). A display name**: `[about] title` ("GitHub MCP Server"), checked, never in the label.
- **C2 (#160). Required and optional variables**: a way for the Canfile to say a passed variable is
  optional or required (and what it's for). Decided 2026-12-24 (maintainer): catalog metadata,
  like the rest of `[about]`: `[about.env]` in the Canfile, `variables` in catalogs, never in
  the can (no can format change; `cant inspect --json` doesn't carry it).

**C1-C4 built 2026-12-24** (unreleased, 0.0.54): `[about] title` and `[about.env]` (catalog
`title` and `variables`, `cant info`, `cant search`, `cant catalog check --pull`); signature
provenance (`signature.build` in `inspect --json`, `provenance:` in `cant inspect`); `args` in
`inspect --json`. The cans side (hub.py reading them, recipes filling them in) follows with the
cans CI on 0.0.54.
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

**Phase 17 (maintainer, 2026-12-20)** takes over P4, P5's Atom feed and P6, M2's permission
summary on can pages and M4's client tabs: [CAN-HUB-GROWTH.md](CAN-HUB-GROWTH.md). Its "Claude
Code MCP security" page is the one per-client page, allowed because its content is specific to
Claude Code. P3 (badges, cans#62) and P2 (cans#61) are merged.

**M5 in detail** (approved by the maintainer 2026-12-20, ahead of M1; in progress): six parts, one
cans PR each.
- **P0.** Release dates: a version's release is the commit that set it in the recipe (git), in
  the catalog as `versions[].released`; pages say "Released".
- **Name** (maintainer, 2026-12-20): "Cantainer Hub" is the site's name for search engines and
  link previews (titles end "| Cantainer Hub", `og:site_name`, JSON-LD `alternateName`), because
  "CAN hub" is also a CAN-bus hardware term; the header and pages say Can Hub.
- **P0** (cans#58), **P1** (cans#59, #60) merged and live 2026-12-20; Search Console and Bing
  verified by the maintainer, both sitemaps submitted. **P2** in cans#61.
- **P1.** Titles from upstream names; JSON-LD (`SoftwareApplication`, `BreadcrumbList`); Open
  Graph with one preview image made once with Chrome; Google/Bing verification tags; a sitemap
  with `lastmod` written by `hub.py`; `llms-full.txt`.
- **P2.** IndexNow with the hub's own key under `/cans/`, submitting only new or changed URLs.
  Changed means changed content since Phase 17 (maintainer, 2026-12-20; cans#72): a hash per
  page of its title, description, structured data and main content, against the live
  `page-hashes.json`, not the sitemap's dates; the first deploy with it submits every page.
- **P3.** Badges made here: `badge.svg`, `badge-network.svg`, `shields.json`, a generic
  "available on Can Hub" badge; snippets on each page.
- **P4.** Homepage: headline, three actions, counts, a first run with `cant approve`'s real
  prompt captured in CI under `script(1)`, featured cans (`hub/featured.toml`), collection
  pages (no network, no credentials, local AI models, security tools, recently released).
- **P5.** Per-can JSON, an Atom feed of releases, a JSON Schema for the catalog format
  (`cantainer` spec), validated in CI without new dependencies.
- **P6.** `cantainer` links (docs nav, README, MCP, canx, comparisons, `llms.txt`). Maintainer:
  Search Console and Bing (meta tag, sitemap), the cans homepage field, an org profile README.
  No org site repository for a root `robots.txt`.

**M6 (cans#56). Contributing and community** (with 14.5 and 14.6).
- A "Publish a can" page: what makes a good can, recipes, declaring permissions, testing, the
  PR, builds, signing and scans, updates, requesting a can; issue templates.
- 14.6b (moved out of 14.6 on 2026-12-23): the Community section (curated by PR, maintainer
  2026-12-20) and community badges. **Done 2026-12-24** (cantainer/cans#81): `community/` and
  `community/SOURCE/NAME/` pages, in search after Cantainer's cans (maintainer's choice).

**Audit 2026-12-24** (maintainer's request, before M7): what's live (cantainer.github.io/cans
and cans main, plus cans#87 for C1, C2 and C4) against M1, M2, M4 and M5.

| Milestone | Done | Left |
|---|---|---|
| M1 (cans#51) | "Released" from the recipe's history (#58); sitemap `lastmod` from it; approve before run; unknown argument kinds shown as unknown; scan dates per report; C1-C4 released in 0.0.54 | "Recipe changed" and "Site generated" on can pages (only the tags page says when it was generated); one pinning mode per page (Run it uses tags, then a digest line under it); a test that no page has `{version}`, `{arch}` or another unresolved template |
| M2 (cans#52) | The access summary with words for each state (none, limited, broad, unknown) and the exact list (#70); local versus remote text for tokens; filters for search, network, writes, category and platform, kept in the URL, with a live count | Filters for reads, credentials, programs, publisher, license, signed and scanned; clear-all; a phone drawer; `/` and Escape; back and forward through filter changes (it uses `replaceState`); search over hosts, permissions and aliases (no aliases file) |
| M4 (cans#54) | Client tabs: Claude Code, Claude Desktop, VS Code, Codex CLI and other `mcpServers` clients, each checked by starting the server (#70); approve, then add | A version selector (latest, exact, digest) for every command; the steps in order with install first; Cursor as its own tab; credentials kept out of shell history (the Claude Code and Codex commands put `-e TOKEN=...` on the command line) |
| M5 (cans#55) | P0-P4 (#58-#62, #68); topic pages, unique titles, structured data (#69-#73); the Atom feed; `llms.txt`; the cantainer docs nav, README and guides link to it; the repository homepage field; the org profile README | Per-can JSON; a JSON Schema for the catalog (the spec has none) |

None of the four is finished, so all stay open. With C1, C2 and C4, cans#87 adds display names,
variable help and argument kinds from the can.

**M7 (cans#57). Supply chain** (after C3).
- Per can: upstream, its release and source artifact (resolved URLs), recipe and commit, build
  workflow and run, references and digests, signer and log entry, SBOM summary and how to
  fetch it, attestations, scans with dates and states (none, outdated, failed, unavailable).
  Never a score; a signature or a clean scan is never called "safe".
- **Built 2026-12-24** (cantainer/cans#88, stacked on #87): `/NAME/supply-chain/`, page-only
  data (no catalog format change). Not shown: the Rekor log index, which `cant inspect --json`
  doesn't carry (only `signature.logged`). It would be a small `cantainer` addition, for the
  maintainer to decide. No weekly re-scan of published cans exists, so osv reports go
  "outdated" after 7 days until a rebuild; a scheduled re-scan is the matching cans follow-up.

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
