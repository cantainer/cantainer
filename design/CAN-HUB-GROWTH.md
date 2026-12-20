# Phase 17: Can Hub discoverability and organic growth

Status: plan approved by the maintainer 2026-12-20; built 2026-12-20, cans side in review
(cans#67-#71, stacked), cantainer side on main (npm/PyPI with 0.0.50). Issue: cantainer#163.
Deviations from this plan, as built: `cant approve` doesn't prompt, so the home page shows its
own output (no `script(1)`); the client check is a handshake in `hub_collect.py`, not
`ci/can-test.py` (which runs a recipe's own test); Cursor isn't offered (its documentation
couldn't be read); VS Code's format is Copilot's `.mcp.json` (`.vscode/mcp.json` is deprecated
there).


## Context

Can Hub (https://cantainer.github.io/cans/) is live with SEO basics: titles ending "| Cantainer
Hub", JSON-LD, sitemap `lastmod`, IndexNow, `llms.txt`, a signed catalog, and badges (#62,
merged). It still gets little traffic, for four reasons:

- Few pages match what people search for. There is one search page, category pages and can pages.
- The cans repository has no description, homepage or topics. The org has no profile README.
- Docs and READMEs repeat facts about cans by hand, and some are now wrong:
  - `docs/mcp/index.md` says Cantainer "runs on Linux, so the MCP client must start the server on
    a Linux machine", but its own Limits section says macOS is supported.
  - `docs/mcp/index.md` lists "sixteen servers"; there are 19 recipes.
  - `docs/comparisons/docker.md` and `npx-uvx.md` say "16 servers".
  - Docs pin versions such as `server-memory:2.2.1` and `github-mcp-server:2.3.0`.
  - The cans README table describes each can's permissions in hand-written prose.
- Can pages say "Built from npm X" but never use the upstream package's name, which is what
  people search for. Their client snippets cover only Claude Code and `mcpServers` JSON, and
  none of them is tested.

**Goal:** pages that answer real searches with facts generated from the catalog, prominent links
into the hub, no hand-kept counts or permission prose, and checks that keep it that way.

## Relation to the approved 14.4c plan (design/CAN-HUB-UX.md)

- **What this phase absorbs:**
  - M5 P4 (homepage), P5's Atom feed, and P6 (links);
  - from M2, the permission summary on can pages (not the filters);
  - from M4, the client tabs (not the version selector).
  CAN-HUB-UX.md will record this, so nothing is built twice.
- **One change to the earlier "no per-client landing pages" rule:** the "Claude Code MCP
  security" page is allowed because its content is specific to Claude Code (`claude mcp add`
  scopes, project `.mcp.json` approval, its permission settings), not a copy with the client's
  name swapped in.

## Issues (created first)

**Parent:** `cantainer/cantainer`, "Phase 17: Can Hub discoverability and organic growth",
label `phase`. Children are sub-issues on the board, with Status Todo. The Phase field gets a new
option, "17".

| # | Repo | Child |
|---|---|---|
| 17.1 | cantainer | Cross-links: README, docs, npm/PyPI READMEs and metadata, org profile |
| 17.2 | cans | Repository description, homepage, topics |
| 17.3 | both | Stale and contradictory claims removed; generated cans table |
| 17.4 | cans | Hub homepage: title, metadata, introduction, actions, counts, featured cans |
| 17.5 | cans | Landing pages (seven topics), filled from the catalog |
| 17.6 | cans | Can pages: upstream names, permission summary, tested client configurations |
| 17.7 | both | Validation: links, metadata, canonical URLs, JSON-LD, stale claims, generated content |
| 17.8 | cantainer | Badge snippets for upstream READMEs and the external distribution checklist |

## 17.1 Cross-links (cantainer; goes out with 0.0.50)

- **Already pushed (2685003):** Can Hub in the docs nav and on the home page, the MCP, canx, Mac
  and Using cans pages, and the README. `llms.py` now lists nav links that point outside the site.
- **Comparisons:** the docker, npx-uvx, mcp-runners and agents pages link to the hub instead of
  counting servers.
- **Package pages:**
  - `packaging/npm/README.md` and `packaging/pypi/README.md` get a "Find cans on Can Hub" line.
  - `npm.sh` gets `"homepage"` set to the docs and keywords `mcp-server` and `model-context-protocol`.
  - The `wheels.py` METADATA gets `Project-URL: Can Hub, …`.
  - These are visible only after a release.
- **Org profile:**
  - Create a new public repository, `cantainer/.github`, with `profile/README.md`: a short pitch,
    install, links to the docs, Can Hub and the recipes, and the badge.
  - Set the org's description and URL (`gh api -X PATCH orgs/cantainer`).
  - These are org settings; approving this plan is the OK.

## 17.2 cans repository settings (approving the plan is the OK)

- **Description:** "Signed, sandboxed MCP servers, AI models and CLI tools for Cantainer: recipes,
  CI and Can Hub".
- **Homepage:** `https://cantainer.github.io/cans/`.
- **Topics:** `mcp`, `mcp-server`, `model-context-protocol`, `sandbox`, `sigstore`, `oci`, `linux`,
  `macos`, `security`, `ai-tools`. All must be real GitHub topics, at most 20.

## 17.3 Stale and contradictory claims

- **cantainer docs:**
  - Remove server counts and lists of server names. Point to Can Hub instead.
  - Replace the contradictory "Linux only" sentence in `docs/mcp/index.md`.
  - Use `NAME` (unpinned) in examples unless the pin itself is the point. Where a version is the
    point, the 17.7 check verifies that the version exists.
  - Keep the github-mcp-server label example, but make it a quote that the 17.7 check compares to
    the catalog's `rights`.
- **cans README:**
  - The can table is generated between `<!-- cans:begin -->` and `<!-- cans:end -->` by a new
    `ci/readme.py`. It reads the Canfiles, which are authoritative, and their published labels
    must match (`hub.py` already refuses a mismatch).
  - Columns: name (linked to its hub page), `[about]` description, network (none / named hosts /
    hosts you set / any), files, variables passed, platforms.
  - The permission columns use the same function as the hub. `readme.py` stays self-contained (no
    imports, as `-I` requires). `hub.py --self-test` checks that both give the same output for
    the fixtures.
  - `readme.py --check` runs on every pull request (in `can.yml` or `hub.yml` fixtures), so a
    recipe change can't leave the README stale.
  - The hand-packed private `grep` and `git` rows stay as a short note below the generated table.

## 17.4 Homepage (cans, `hub_page`)

- **Title:** "Sandboxed MCP servers, AI models and CLI tools | Cantainer Hub".
- **Description:** "Signed MCP servers, local AI models and CLI tools that run with only the
  files, network and secrets they declare, on Linux and macOS, without Docker."
- The JSON-LD `WebSite` stays.
- **Headline and introduction:** what a can is, enforced by the kernel on Linux and by Seatbelt on
  macOS, no Docker, no daemon. Written once, without repeating keywords.
- **Three actions:** Install Cantainer (docs), browse MCP servers (category), publish a can (the
  README's "Adding a can").
- **Counts from the catalog, rendered at build:** cans, MCP servers, platforms, cans with no
  network. Never written in a source file.
- **Featured cans:** read from `hub/featured.toml` (the six approved in 14.4c). A name that is
  missing fails the build.
- **Topic links:** to the seven landing pages (17.5).
- **First run:** the `cant approve` text captured in CI under `script(1)` (P4 as approved).
  - Recorded in the collect job: `script -qec "cant approve server-memory:VER" /dev/null` with
    `y`, normalized (ANSI stripped, home directory replaced with `~`), and stored with the facts.
  - The page shows it as a console block. If the capture is missing, the block is left out
    rather than made up.
- **Atom feed of releases:** `feed.xml`, from `versions[].released`, linked with
  `<link rel="alternate">`.

## 17.5 Landing pages (cans)

- **Source files:** `hub/topics/NAME.md`, each with front matter: `title`, `description`, `slug`,
  `filter`, `docs`. The body is hand-written prose with a few markers that `hub.py` fills:
  - `<!-- cans -->`: cards of the cans matching `filter`;
  - `<!-- table -->`: a permission table of those cans;
  - `<!-- count -->`: the number of matching cans.
- **Filters:** a small, named set in `hub.py`: `mcp`, `network-none`, `platform:darwin/arm64`,
  `category:X`, `env-none`. No free-form expressions.
- **Pages:**

| Page (slug) | Targets | Filled with |
|---|---|---|
| `sandboxed-mcp-servers/` | sandboxed MCP servers | every MCP server with its permission row |
| `mcp-without-docker/` | MCP without Docker | MCP servers; how a can differs from a container (no daemon, no VM on macOS); install |
| `claude-code-mcp-security/` | Claude Code MCP security | `claude mcp add` per can, scopes (`--scope project` writes `.mcp.json`), approving first, tokens via `-e`, what a can does not protect (prompt injection, a token's remote rights) |
| `offline-mcp-servers/` | offline MCP servers | `network-none` cans, plus local models (qwen3) |
| `docker-mcp-toolkit-alternative/` | Docker MCP Toolkit alternatives | an honest short comparison and a link to the docs' `comparisons/docker.md` as the full comparison |
| `npx-uvx-alternative/` | sandboxed npx and uvx | the same server run both ways; links to `comparisons/npx-uvx.md` |
| `macos-mcp-servers/` | running MCP servers on macOS | `platform:darwin/arm64` cans; macOS install; macOS limits from the docs page |

- **Each page includes:**
  - install instructions (one shared block);
  - one worked example using a real can from the filter, not a hardcoded name (the first
    featured can that matches);
  - a "Limits" section in the docs' own words;
  - links to related topic pages and to the docs.
- **Each page's own metadata:**
  - unique title and description;
  - JSON-LD `CollectionPage` with `ItemList` and `BreadcrumbList`;
  - in the sitemap with `lastmod` from its source commit or its newest can;
  - in `llms.txt`;
  - in the nav as a "Topics" section.
- **Duplicate content:** a landing page doesn't copy the docs' comparison tables. It summarizes
  in a few lines and links to the docs, whose canonical URL stays their own.

## 17.6 Can pages (cans)

- **Upstream names:**
  - The H1 subtitle and title use the upstream package (`@modelcontextprotocol/server-memory`,
    `github/github-mcp-server`), as `upstream_label` already does for SEO.
  - The page shows "Also known as": npm or PyPI name, Go module, repository.
  - Search in `hub.js` covers the same names.
- **Permission summary** (M2's component, for the page): rows for files read, files written,
  network, environment variables (credentials), programs, built from `rights`.
  - Each row has a text state: none, scoped, broad, or unknown. The meaning is never carried by
    color alone, and "unknown" is never shown as "none".
  - A fold-out lists the exact paths, hosts, ports, variables and programs.
  - Below it, a sentence on local versus remote: a token lets the server act remotely within its
    allowed hosts.
- **Client configurations:** tabs from one spec (command, args, env), the same one the test
  below runs:
  - Claude Code (`claude mcp add`);
  - Claude Desktop (`claude_desktop_config.json`);
  - Cursor (`.cursor/mcp.json`);
  - VS Code (`.vscode/mcp.json`, `servers` with `type: stdio`);
  - Codex CLI (`~/.codex/config.toml`, `[mcp_servers.NAME]`);
  - generic `mcpServers` JSON.

  Each format is checked against the client's current documentation while building, with the
  source URL cited in `hub.py`. A client whose format can't be confirmed is left out. Tabs are
  CSS radio buttons, so they work without JavaScript.
- **Tested:**
  - The collect job, on Linux amd64 and on macOS, runs each MCP can from exactly that spec:
    `hub.py client-config` prints it as JSON. The job approves the can, starts it, and sends
    `initialize` and `tools/list` through `ci/can-test.py`'s handshake, run as a subprocess.
  - It passes the declared variables with empty values.
  - The result is recorded in the facts. The page says "Started from this configuration on
    PLATFORMS on DATE: N tools", or "not checked" when the server needs a credential to start.
  - Format checks in the self-test: the JSON parses; the TOML parses with `tomllib`; the Claude
    Code command split with `shlex` equals the spec.

## 17.7 Validation

**`ci/hub_check.py`** (every build):
- every page has a unique title and a unique description, within length limits;
- the canonical URL equals the page's own URL;
- JSON-LD parses and has the expected `@type` for its page kind;
- every topic page is in the sitemap, `llms.txt` and the nav;
- internal links and anchors resolve (extends the current check);
- no page contains a can count that differs from `index.json` (topic and home counts recomputed);
- every can named in a topic or homepage block exists;
- no unresolved marker (`<!-- cans -->`, `{version}`).

**`ci/readme.py --check`** (pull requests): the README table matches the recipes.

**`scripts/docs/check-claims.py`** (cantainer; `dev/docs.sh check` and docs CI):
- a list of retired claims (regexes with the reason for each): "runs on Linux, so", spelled-out
  or numeric server counts;
- every `canx NAME[:VER]` and `ghcr.io/cantainer/NAME[:VER]` in `docs/`, `README.md` and the
  package READMEs names a can in the live catalog, and the version, if any, is one of its versions;
- the quoted github-mcp-server label matches the catalog.

The catalog is fetched with `curl`. Offline, `dev/docs.sh` prints a warning and skips this
check; CI never skips it.

**External links, weekly** (both repositories): `ci/links.py` / `scripts/docs/links.py`.
- Standard library only.
- It reads the built site's external links and GETs each with retries, a small timeout and
  courtesy limits.
- A 404 or 410 fails the run and lists the page.
- It runs in the existing weekly workflows (`hub.yml` schedule; a docs schedule), not on every
  pull request.

## 17.8 Upstream badges and distribution (cantainer `design/CAN-HUB-DISTRIBUTION.md`)

- **Per-can upstream snippet:** extends the can page fold-out from #62 with a ready-to-paste
  "Run it sandboxed" README section: the badge, `cant approve`, a Claude Code line, and a link.
  It is also listed in `llms-full.txt`.
- **The checklist**, with the owner, status and the OK needed for each item:
  - upstream README PRs, one per server: a template text, sent only with the maintainer's OK each;
  - MCP directories (the official MCP registry, awesome-mcp-servers, Glama, PulseMCP, mcp.so)
    with their submission rules checked;
  - GitHub topics and the org profile (17.1, 17.2);
  - Search Console and Bing: submit the new sitemap entries; IndexNow covers the rest;
  - a Show HN or blog post (the maintainer decides);
  - docs.rs, crates.io, npm and PyPI links at the next release.

  Nothing external is sent in this phase.

## Order and delivery

1. Issues and the board.
2. 17.2 settings.
3. cantainer commits on main: 17.1 and 17.3 docs, `check-claims.py`, the distribution doc.
   `dev/docs.sh check` and `dev/check.sh` (Mac and VM) are run where code changes.
4. cans PRs, one per child:
   - 17.3 README;
   - 17.4 homepage and feed;
   - 17.5 topics;
   - 17.6 can pages and config tests;
   - 17.7 checks and link workflow.

   Each PR has screenshots (Chrome via CDP: light and dark, phone width, no JavaScript). The
   maintainer merges.
5. The cantainer parts go out with 0.0.50 (unreleased). I'll ask before releasing; coverage is
   measured before and after as usual.
6. CAN-HUB-UX.md and PLAN-MCP-CANS.md record the phase and what it absorbed.

## Verification

- **Self-tests:** `hub.py --self-test` covers the new functions, hostile text in topic front
  matter and filters, and the format checks for each client config. `hub_check.py --self-test`
  covers each new rule (a duplicate title fails, a wrong count fails, a missing topic in the
  sitemap fails).
- **Builds:** a fixture build and a real-facts build, both through the full pipeline: strict
  Zensical build, CSP, `hub_check`.
- **cantainer docs:** `dev/docs.sh check` with `check-claims.py`, run once against a deliberately
  stale line to show it fails.
- **After each deploy:**
  - `curl` the topic pages, `feed.xml` and the sitemap;
  - run IndexNow's log line;
  - test structured data with Google's Rich Results Test (by the maintainer, or via its URL).
- **Config tests:** the collect job's step summary lists each can's handshake result on both
  platforms.
