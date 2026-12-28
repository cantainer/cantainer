# The Can Factory: operations (15.7)

How the factory's first half runs: discovery, the queue, a planned batch, the report. Decided
in [CAN-IMPORT.md](CAN-IMPORT.md) §8–§9 and with the 15.7 plan (ARCHITECTURE.md "Can
import"). Building, testing and recipe PRs are 15.8.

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
| `cant factory reconcile --queue FILE --discovery FILE... [--recipes DIR] [--max-new N]` | Merges every source's discovery and cans's recipes into the queue (created when missing). Pass every source each run: an item no discovery lists goes stale. |
| `cant factory run --queue FILE --today DATE [--limit N] [--overrides FILE] [--targets ...]` | Plans the next batch (at most 5) as `cant import` plans, saving the queue after each item. |
| `cant factory report --queue FILE --today DATE [--limit N]` | The queue's report, Markdown: the PR body and the job summary. |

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

Every move is checked against one table (`queue::allowed`). A settled outcome is planned again
only when its **fingerprint** changes: the identity, version and sources, the targets, the
cant-import version, the ruleset, the overrides' hash and the runtime table. `building`,
`testing`, `qualified` and `quarantined` come with 15.8 and 15.9.

**Priority:** updates to existing cans first, then the backlog's P0–P4 by rank, then
catalog-only candidates (P5); ties by id.

## The workflow (cantainer/cans)

1. `discover` both sources: the registry in full on Sundays (which lets the next 500 held
   candidates in and marks what it no longer lists stale), otherwise from the queue's
   checkpoint (`--since`, an incremental discovery: what it doesn't list is unchanged, and
   nothing new comes in from the registry alone);
2. `reconcile` with `recipes/`;
3. `run --limit 5` with `factory/overrides.toml`;
4. `report` into the job summary;
5. one bookkeeping PR of `factory/queue.json`, its body the report, opened as the
   `cantainer-bot` App (PRs from `GITHUB_TOKEN` start no CI).

Catalog data reaches commands only through files, and every value a step uses comes through
`env:`. `factory/check.py` (run by `factory-check.yml` on pull requests) fails when any `run:`
step of the factory's workflows contains `${{`: an expression there is pasted into the script
before it runs, which is how workflow injection happens. It lives in `factory/`, not `ci/`,
because changes under `ci/` rebuild every can.

The workflow gets `cant` through `cantainer/setup-cant@v0` at a pinned `CANT_VERSION` (0.0.60
first; before it, built from a pinned `CANTAINER_REF`).
