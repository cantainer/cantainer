# The Can Factory: operations (15.7, 15.8, 15.9)

How the factory runs: discovery, the queue, a planned batch, recipe pull requests for new
packages and their checks read back, the report. Decided in [CAN-IMPORT.md](CAN-IMPORT.md)
§8–§9 and with the 15.7, 15.8 and 15.9 plans (ARCHITECTURE.md "Can import"). 15.9 added
pre-draft checks, updates of existing recipes, advisories, quarantine and metrics.

## Where things are

- **The engine:** `cant_import::catalog` (discovery) and `cant_import::queue` (the queue and
  its rules), in this repository. Pure where it can be: an explicit date, never the clock.
- **The command:** `cant factory`, **hidden** (not in `--help`, the CLI reference or the man
  pages; `canx` has none). It is the factory's tool, not a user feature, so its flags may
  change with the factory.
- **The state:** `factory/queue.json` in cantainer/cans, changed only by pull requests.
- **The workflow:** `.github/workflows/factory.yml` in cantainer/cans, daily and by
  `workflow_dispatch`, `concurrency: factory` (never cancelled in progress).

## The commands

| Command | Does |
|---|---|
| `cant factory discover --source mcp-registry --started TIME [--since TIME] -o FILE` | Reads the MCP Registry's latest version of every server (only those updated since `--since`), writes a discovery file. `--record DIR`/`--replay DIR` as for `cant import`. |
| `cant factory discover --source backlog --backlog FILE -o FILE` | Reads the 150-server backlog. |
| `cant factory reconcile --queue FILE --discovery FILE... [--recipes DIR] [--max-new N] [--quarantine FILE]` | Merges every source's discovery and cans's recipes into the queue (created when missing). Pass every source each run: an item no discovery lists goes stale. `--quarantine` (with `--recipes`): `factory/quarantine.toml` (below). |
| `cant factory run --queue FILE --today DATE [--limit N] [--overrides FILE] [--targets ...]` | Plans the next batch (at most 5) as `cant import` plans, saving the queue after each item. |
| `cant factory sync --queue FILE --prs FILE [--canfiles DIR]` | Reads `gh pr list --state all --json number,headRefName,state,statusCheckRollup` and each open recipe pull request's Canfile (`DIR/NAME.Canfile`) into the queue (below). |
| `cant factory draft --queue FILE --out DIR --recipes DIR [--limit N] [--overrides FILE]` | Drafts the next new ready packages: `DIR/NAME/Canfile` (the factory's header, locked by `cant build --lock`), `title.txt`, `pr.md`; saves the queue after each. |
| `cant factory check-draft DIR` | Checks drafts before their pull requests are opened: recipe names, exactly those three files, sizes (Canfile 8 MiB, body 60,000 bytes, title 200), a Canfile named after its directory whose lock is up to date. |
| `cant factory hold --queue FILE --out DIR NAME --check CHECK --detail TEXT` | Holds a draft that failed a pre-draft check (below). |
| `cant factory advise --queue FILE --osv FILE` | Records the published cans' known advisories from `ci/osv.py --json` (below). |
| `cant factory metrics --queue FILE --today DATE --metrics FILE` | Stamps the day's states into the queue and adds the day's row to `factory/metrics.json` (below). |
| `cant factory report --queue FILE --today DATE [--limit N] [--metrics FILE]` | The queue's report, Markdown: the PR body and the job summary; with `--metrics`, the trend. |

Exit statuses: 0 done, 2 usage, 125 an error of `cant` (a source that can't be read, a broken
file). An item's failure is its state in the queue, never the run's exit status.

## Discovery

- **MCP Registry** (`registry.modelcontextprotocol.io/v0.1/servers?limit=100&version=latest`,
  the cursor percent-encoded): a candidate per local stdio npm or PyPI package at an exact
  version, with the env names it declares as evidence. Everything else is counted by kind and
  never queued.
  - Measured 2026-12-28, a full read: 109,406 entries in 18 minutes, one page at a time;
    30,576 candidates; left out: 71,702 remote-only, 2,560 mcpb, 1,676 deprecated, 1,184 OCI,
    856 without a package, 411 streamable-http, 214 cargo, 207 NuGet, 20 SSE.
  - A full read is a one-off; daily runs pass the last checkpoint as `--since` (the
    registry's guidance to aggregators), which the queue records only once every page was read.
  - At most 5000 pages; a cursor that comes back is an error.
- **The backlog** (`factory/backlog.json`, a copy of
  [research/Can-Hub-MCP-Backlog-150.json](research/Can-Hub-MCP-Backlog-150.json)): an item's
  npm or PyPI package when it names one (31 of 150), its repository for a native-binary route,
  otherwise a `discovered` entry saying why.
- **Catalog text is data:** only references, names and enumerated fields are kept; no
  descriptions; strings are checked or capped; nothing reaches a shell.

## Who comes into the queue

The registry alone would make an 8.3 MB queue of 30,191 items. **Maintainer's choice
(2026-12-28):**
- what the backlog lists or cans has a recipe for always comes in;
- a new identity only the registry lists comes in only when its **namespace is verified**:
  `io.github.OWNER/...` (the registry checked that GitHub login at publishing) with its
  repository under `github.com/OWNER` (the code is that owner's too);
- only on a **full read**, at most `--max-new` (500) of those, by id; the rest are **held**
  (`unverified_namespace`, `over_cap`), counted in the report, and may come in on a later full
  read. An incremental day updates what is already queued and only counts the new ones waiting
  (`next_full_read`): so the queue grows by at most 500 a week (maintainer, 2026-12-28, after
  the first daily run let 207 in within five hours).

## The queue

`factory/queue.json`, schema 1, one item per canonical identity (`npm://…`, `pypi://…`,
`github://…`), sorted, two-space JSON with a final newline: the same inputs, the same bytes.

| State | |
|---|---|
| `discovered` | Known from a source, without a reference `cant import` can plan. |
| `queued` | Waiting to be planned. |
| `ready` / `review_required` / `unsupported` | The last plan's status, with its reason codes. |
| `retry_scheduled` | A transient failure (the network, a registry error, a rate limit): planned again from `next_attempt`, `2^attempts` days later. |
| `failed` | Five transient failures in a row. |
| `published` / `update_available` | cans has a recipe at this version / an older one. |
| `stale` | No source lists it any more (kept for history). |
| `testing` | Drafted (`draft`, the recipe name it got): its pull request's checks are running. |
| `qualified` | Its pull request passed every check, with a tool call in its test: a person may merge it. |
| `quarantined` | cans has a recipe at this version, and a person quarantined that version (15.9, below). |

Every move is checked against one table (`queue::allowed`). A settled outcome is planned again
only when its **fingerprint** changes: the identity, version and sources, the targets, the
cant-import version, the ruleset, the overrides' hash and the runtime table. `planning` and
`building` exist only during a run.

**Priority** of a batch: updates to existing cans first (those of quarantined cans and cans
with advisories an update may fix before the rest), then up to two **re-checks** of published
cans (below), then the backlog's P0–P4 by rank, then catalog-only candidates (P5), ties by id;
more re-checks when there's room.

## Recipe pull requests (15.8)

- **Which:** `ready` items without a pull request open, updates of existing recipes first
  (15.9, below), then new packages whose name is free, by priority; at most `--limit` (5), and
  at most **5 open at once** (each takes macOS runners).
- **The name** is the package's short name, a scoped npm package's scope first unless the name
  has it (`@playwright/mcp` is `playwright-mcp`). A name another recipe has is
  `review_required` (`name_taken`).
- **The draft** is `cant import`'s at the planned version, renamed, with a header naming the
  import and ruleset, locked. A lock that fails, or one that finds
  `DEPENDENCY_INSTALL_SCRIPT`, is `review_required`, the draft dropped.
- **The pull request** (branch `factory/recipe/NAME`, opened as `cantainer-bot`): the Canfile
  and its README row; no queue change (it would rebuild every can, and five would conflict).
  Its body is the plan, the rights and their evidence (proposals, never grants), the level the
  draft can reach and a reviewer's checklist; everything from the package is in a fenced block
  or a code span.
- **Its checks** (`build.yml`'s: build per platform, the test, scanners, the rights diff,
  licenses) are read back by `sync`, the newest pull request per name:

  | Pull request | State | Level |
  |---|---|---|
  | open, a check failed (`checks_failed`, named) | `review_required` | `built` if every `can (NAME) / …` check passed |
  | open, checks running | `testing` | `built` if the builds passed |
  | open, every check passed, a `[[test.call]]` in its Canfile | `qualified` | `qualified` |
  | open, every check passed, no tool call (`needs_test_call`) | `review_required` | `startup_tested` |
  | closed unmerged (`pr_closed`) | `review_required`, not drafted again until its plan changes | |
  | merged | `published` (its recipe, at reconcile) | |
  | never opened | `ready`: drafted again | |

  Cancelled checks (a macOS runner that never came) count as failed: a person re-runs them.
- **Publishing** is `build.yml` on main after a person merges: the factory never signs.
- **The label (15.9):** the body lists every right the drafted can's label holds (the
  Canfile as `cant build` reads it, the preset's additions included), each with where it comes
  from (the preset and its reason, the override, the draft), says that each goes into
  `recipes/NAME/accepted-rights.toml` with its reason, and says "Network: none" when there is
  none. The factory writes no `accepted-rights.toml`: a script never widens rights.

## Pre-draft checks (15.9)

`factory/precheck.py`, in the `queue` job after `draft`, before any pull request: each draft
in a staging directory of its own (with the recipe's `license-exceptions.toml` for an update)

1. `cant build` (Linux amd64): a package without a license file, or one that won't build;
2. `ci/licenses.py`: every license the lock pins is reviewed or excepted;
3. the start-up: `ci/can-test.py`'s handshake (`initialize`, `tools/list`) without the
   recipe's `[[test.call]]`s, in an empty store; a Canfile without an MCP `[test]` skips it.

For an update, the recipe's own exceptions that its new lock made stale (the package now names
a license made only of reviewed ids: SQLite's `blessing`, or an MIT a newer `cant` reads from a
wheel's classifiers) are removed first; the rest go to the draft's `license-exceptions.toml`,
which `check-draft` accepts and `propose` applies only after `precheck.py --subset` shows it
removes and changes nothing else (an empty one deletes the recipe's file). The recipes'
exceptions moved from `ci/license-exceptions.toml` into their own files for this (cans,
2026-12-29): an update's pull request touches only its recipe. Checked on the waiting updates:
mcp-server-fetch lost 4 stale exceptions and kept 2, mcp-server-time its one (the SQLite),
server-memory had none; all three then passed.

A draft that fails one is held: `cant factory hold` makes it `review_required` with the note
`precheck_failed: CHECK: DETAIL` and removes the draft, so `propose` never sees it; it isn't
drafted again until its plan changes (a new `cant`, an override, a new version). The package's
code runs only inside cants, in the job that holds no secret.

Checked on the pilot's failures (2026-12-29, cant at 0.0.62's commits, on a Mac):
mcp-server-duckdb held at `start-up` (it exits without `--db-path`), @toolbox-sdk/server at
`build` (no license file), workspace-mcp at `licenses` (10 unreviewed).

The bundled SQLite every python can links has the license `blessing` since 0.0.62 (its
public-domain dedication; python-build-standalone's downloads.json gives none), so python
drafts no longer fail on it.

## Updates (15.9)

- **When:** reconcile marks an item `update_available` only when a catalog's version is
  ahead of the recipe's (npm and GitHub tags by semver, PyPI by PEP 440; different and not
  comparable counts as ahead, for a person to see). A lower version is never an update:
  catalogs lag the index (the MCP Registry listed tavily-mcp 0.2.15 and perplexity 0.7.0 while
  their recipes were at 0.2.22 and 1.5.0).
- **Which version:** the package index's latest (npm, PyPI, GitHub's latest release), not the
  catalog's. A plan at or below the recipe's version makes the item `published` again.
- **What holds one:** not a new package's reasons (`LICENSE_UNKNOWN`, `RIGHTS_NEED_REVIEW`):
  the recipe settled those. An unsupported plan, the lock (`DEPENDENCY_INSTALL_SCRIPT`, an
  override that no longer matches), a pre-draft check, or a recipe the factory can't move do.
- **The draft** is the recipe itself: its one top-level `version` line and every `npm =`/`pypi =`
  pin of the package moved, the lock made again; tests, tool calls, rights and `[about]` stay.
  A GitHub recipe's URLs use `{version}`; one with the old version written out in a URL or pin
  is `review_required` (`update_by_hand`).
- **The pull request:** branch `factory/update/NAME`, title `NAME: OLD -> NEW (Can Factory)`,
  the upstream's releases page when the recipe's homepage is a GitHub repository, the lock's
  findings and a checklist. Its checks are the recipe's own: a new right shows in the rights
  diff and fails until `accepted-rights.toml` names it. `sync` reads it back as a recipe pull
  request; merged, the recipe catches up and the item is `published`.
- **The report** counts every recipe as a published can, and lists the ones with an update in
  progress (`published 2.15.0 -> 2.15.1: review_required`).

## Advisories, re-checks, quarantine and metrics (15.9)

- **Advisories:** `ci/osv.py --json --locks recipes/*/Canfile` (the OSV lookups the weekly
  reports and bump-base make) feeds `cant factory advise`, which sums each published can's
  findings up in its item: total, with a fixed version, worst severity, and critical or high
  without a fix. The report names the cans with an advisory an update may fix (a fixed version,
  or critical or high) and sums the rest up in one line. Measured 2026-12-29 on the real queue:
  every published can has 18 to 27, all Debian base-package CVEs (glibc, gcc-14) without a fixed
  version or a severity, so none is remedial; the base is bump-base's.
- **Re-checks:** a published can is planned again once it hasn't been for 7 days (two a
  batch before new packages). It finds an update the catalogs don't list yet, and a latest
  version that's deprecated (npm) or yanked (PyPI), recorded as the item's reason codes. A
  re-check that finds the recipe's version leaves the can as it was; a failed one is tried
  again in a week, without counting as a transient failure.
- **Quarantine** (maintainer, 2026-12-29: Can Hub's index only, as the 15.1 ADR says; the
  factory flags, a person decides):
  - `factory/quarantine.toml` in cans, by pull request: `[[can]]` `name`, `versions`,
    `reason`, `since` (`YYYY-MM-DD`), and optionally `advisories` and `instead`. A name that
    isn't a recipe, twice, without a version, reason or date, is refused (exit 2).
  - `reconcile --quarantine`: a recipe at a listed version is `quarantined`; at another version
    (its update merged) or off the list, `published` again. Its update is drafted first.
  - The report's **quarantine candidates**, never applied: a critical or high advisory without
    a fix, a deprecated or yanked latest version, a recipe no source lists any more.
  - Can Hub (`ci/hub.py generate --quarantine`): the can leaves the signed catalog, the lists,
    topics, feed and llms.txt; its page stays with a banner (the reason, the date, the
    advisories, what to use instead) and no way to run it; `hub_check.py` refuses a catalog that
    lists a can whose page says it's quarantined. `build.yml` won't publish a quarantined version
    again.
  - Not a revocation: copies already pulled keep running, a pinned reference still pulls it,
    and `cant` doesn't check quarantine (docs/security, "A quarantined can is taken off Can Hub").
- **Metrics:** `cant factory metrics` stamps each item with the date it entered its state and
  the date a published can's update became known, then adds the day's row to
  `factory/metrics.json` (one per date, 400 at most): items by state, level and ecosystem; the
  reason codes by ecosystem (the blockers); the factory's pull requests as the queue records
  them; how many days items have waited on a person (`ready`, `review_required`, `qualified`:
  median and maximum); updates in progress and those published since the row before with their
  lead time; advisories; quarantined cans. `report --metrics` compares the newest row with the
  one 7 runs back. Only the factory's own data: nothing about users.

## The workflow (cantainer/cans)

1. `discover` both sources: the registry in full on Sundays (which lets the next 500 held
   candidates in and marks what it no longer lists stale), otherwise from the queue's
   checkpoint (`--since`, an incremental discovery: what it doesn't list is unchanged, and
   nothing new comes in from the registry alone);
2. `reconcile` with `recipes/` and `factory/quarantine.toml`, then `advise` with `ci/osv.py`'s
   findings for the recipes' locks;
3. `sync` the factory's pull requests (`gh pr list` with the read-only `GITHUB_TOKEN`, three
   tries, each open one's Canfile at its head);
4. `run --limit 5` with `factory/overrides.toml`;
5. `draft` the next updates and new packages, then the pre-draft checks;
6. `metrics`, then `report --metrics` into the job summary; the queue, the metrics, the report
   and the drafts as an artifact;
7. a second job, `propose`, holding the `cantainer-bot` App's token and running no package
   code: `check-draft`, then a pull request per draft and one bookkeeping PR of
   `factory/queue.json` and `factory/metrics.json`, its body the report (PRs from
   `GITHUB_TOKEN` start no CI).

The first job holds no secret: drafting locks packages (npm and pip in cants, no install
scripts) and that never shares a job with a token that can write.

Catalog data reaches commands only through files, and every value a step uses comes through
`env:`. `factory/check.py` (run by `factory-check.yml` on pull requests) fails when any `run:`
step of the factory's workflows contains `${{`: an expression there is pasted into the script
before it runs, which is how workflow injection happens. It lives in `factory/`, not `ci/`,
because changes under `ci/` rebuild every can.

The workflow gets `cant` through `cantainer/setup-cant@v0` at a pinned `CANT_VERSION` (0.0.61
for recipe pull requests; 0.0.60 first; before it, built from a pinned `CANTAINER_REF`).

## The first pilot (2026-12-29)

Eleven factory runs on cant 0.0.61 drafted eight recipe pull requests (cantainer/cans
#140, #141, #144, #145, #146, #149, #150, #151). arxiv-mcp-server (#149) reached `qualified`
after a reviewer's commit (two real tool calls, its rights accepted, two license exceptions)
and was merged; duckduckgo-mcp-server (#151) got the same review, with unrestricted network
(the maintainer's choice; override cans#152). The others were closed unmerged with the reason:

| Pull request | Package | Why it failed |
|---|---|---|
| #140, #141 | chrome-devtools-mcp, @playwright/mcp | no browser in the can; rights not accepted |
| #144 | mcp-server-duckdb | `mcp>=1.0.0` locks mcp 2.4.1, and the server fails at startup |
| #145 | workspace-mcp | 11 unreviewed licenses; needs Google's hosts |
| #146 | toolbox-sdk-server | the npm package has no license file (`cant build` refuses) |
| #150 | amq-mcp-server-rabbitmq | connects to any broker a call names (no allow list fits); no network in the draft; no broker to test against |

The deliberately bad candidates (the browser servers) failed their tests and couldn't publish.
Two workflow fixes came out of it (cans#143: an empty drafts directory; cans#147/#148: the
arxiv override, then the catalog-declared `ARXIV_STORAGE_PATH` it had to set).

**Weaknesses, for 15.9:**
- **The PR text says "Rights: none"** while the node and python presets add `env pass HOME`;
  every draft then fails `ci/rights.py` until a reviewer accepts HOME. The body should list the
  preset's rights and say they go into `accepted-rights.toml`.
- **No license-file check before drafting:** #146 failed in CI on what `cant import` could
  have seen.
- **No `ci/licenses.py`-style review before drafting:** #145's licenses, and every python
  recipe's bundled sqlite exception, are found only in CI.
- **No start-up check of the locked server before a PR:** #144's crash took a full CI run.
- **Python can't pin a dependency's dependency** (`[build.overrides]` is npm-only), so #144
  couldn't be fixed in its recipe.
- **`cant import` doesn't see catalog-declared env names**, unlike `cant factory run`: a local
  import planned arxiv `ready` while the factory held it.
- **A network server is drafted with `network = false`** when nothing declares its hosts
  (cans#150 RabbitMQ, #151 DuckDuckGo): the plan says `ready`, but the can can't do its job.
  Such a draft should be `review_required` (`network_unknown`) until an override names hosts.
- **The sync step's `gh pr list` (200 pull requests with their check rollups) hit a GraphQL
  504 once** (2026-12-29; a re-run passed): it should retry, or ask for fewer at a time.
- **The report stops counting a can as published once an update is pending:** mcp-searxng
  2.15.0 is published, but 2.15.1 made its item `review_required` (declared env names), and
  the count of `published` dropped by one. Report the published version beside the state.
- **Priority order delays a re-queued item:** an override changes the fingerprint, and the
  item waits behind higher priorities for a run with room.
