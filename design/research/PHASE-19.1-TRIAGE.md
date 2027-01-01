# Phase 19.1 triage (cantainer/cans#82), 2026-12-25

The 29 servers of 19.1 still to build (Git, rank 5, is done), looked up in npm, PyPI and GitHub
on 2026-12-25. Nothing here is built yet. Hosts and env vars come from the upstream READMEs and
are checked again when each recipe is built.

Every upstream is MIT, Apache-2.0 or BSD-3-Clause, with stdio transport, and all but the two
in "Weak upstream" were pushed this month.

**Built 2026-12-25, for 0.0.56:** TCP endpoints (Linux), database URLs and `{ host, port }`
items in `allow_env` (design/NETWORK-ALLOWLIST.md §12). Batches C and D can be built once 0.0.56
is out; on macOS their cans are refused until endpoints exist there.

## Decisions (maintainer, 2026-12-25)

- **TCP endpoints:** build them in cantainer, planned first, for 0.0.56 (moved from 0.0.55 on
  2026-12-25, which ships npm overrides first). Batches C and D wait
  for that release. Batches A, B and E go ahead now.
- **Weak upstreams:** swap both.
  - SQLite (rank 6) is covered by DBHub's SQLite mode (rank 20).
  - DuckDB (rank 18) becomes MotherDuck's `mcp-server-motherduck`, once its license is read.

## Found while building batch B (2026-12-25): two more small `cant` changes (built for 0.0.55)

- **Licenses given only as trove classifiers.** MarkItDown's `markitdown[all]` pulls in
  onnxruntime through magika.
  - onnxruntime's metadata says `License: MIT License` and `License :: OSI Approved :: MIT
    License`, with no SPDX expression. `cant`'s `license()` (build/python.rs) accepts only an
    expression or a bare SPDX-like id, so the license reads as unknown.
  - An unknown license needs a pinned source, and PyPI has no sdist for onnxruntime, so
    `cant build --lock` refuses it.
  - Proposal: map an unambiguous OSI classifier (MIT, BSD-2/3, Apache 2.0, ISC, ...) to its
    SPDX id when there's no expression.
- **Console-script entry points.** `mcp-obsidian` has only `mcp_obsidian:main`: no `__main__`
  and no main guard. The python preset starts `python -m <run>`.
  - Proposal: `run = "module:function"` for the python preset.
  - Obsidian's REST API is on loopback, configured by `OBSIDIAN_HOST` and `OBSIDIAN_PORT`, so
    it also wants TCP endpoints' host and port form.

Batch B (cantainer/cans#94) is Excel, AWS Documentation and Home Assistant. MarkItDown and
Obsidian wait for 0.0.55.

## The finding that changes the batches: database drivers don't use the proxy

A cant with an allow list reaches the network only through `cant`'s CONNECT proxy
(`HTTPS_PROXY`). "A program that ignores the proxy can't connect at all"
(docs/reference/manifest.md). HTTP clients honour the proxy. Database drivers open TCP
connections directly and don't: libpq/psycopg, mysql-connector, redis-py, the Node MongoDB
driver, and Go's pgx in MCP Toolbox.

`allow_env` also takes only an `http(s)://` URL or `host[:port]`, and refuses a user name or
password in the value (`UserHost::from_env_value`, cant-manifest/src/net.rs). The database
servers are configured differently:
- by DSNs with credentials (`DATABASE_URI=postgresql://u:p@host:5432/db`, `DBHUB_DSN`, a
  MongoDB connection string, `REDIS_URL`);
- or by a host variable and a port variable (`MYSQL_HOST`/`MYSQL_PORT`,
  `CLICKHOUSE_HOST`/`CLICKHOUSE_PORT`, `OBSIDIAN_HOST`/`OBSIDIAN_PORT`).

So with today's `cant`, a remote-database can works only with `network = true`. The plan's
rules don't allow that where an allow list should do, so these servers need a `cant` feature.

**Proposed (cantainer, 0.0.56; 0.0.55 is npm overrides and the two python gaps):** "TCP endpoints" for allowed hosts.
- For a host the user allows (`allow_env`, `--allow-host`), `cant` maps the name to a loopback
  address in the cant's own hosts file (the mount namespace it already has).
- That address and port are forwarded through `cant-proxy`'s CONNECT, as 0.0.21 already does
  for loopback ports.
- The driver connects as usual, the allow list stays enforced, and the name, so TLS SNI, is
  kept.
- `allow_env` would also read database URLs (`postgres(ql)://`, `mysql://`, `mongodb://`,
  `redis(s)://`, `clickhouse://`), with each scheme's default port. A login in the value is
  accepted and never printed.
- A `{ host = "MYSQL_HOST", port = "MYSQL_PORT", default = 3306 }` form would cover the split
  variables.
- `mongodb+srv://` (DNS SRV) stays unsupported. Its targets aren't known until a lookup, so
  Atlas users give the standard connection string.

## Per server

**Ready:** HTTP APIs or local files. Each goes in batch A, B or E.

| Rank | Server | Package | Label sketch | Notes |
|---|---|---|---|---|
| 23 | Tavily | npm `tavily-mcp` 0.2.22 | `api.tavily.com` | |
| 24 | Perplexity | npm `@perplexity-ai/mcp-server` 1.5.0 | `api.perplexity.ai`, `allow_env PERPLEXITY_BASE_URL` | |
| 16 | Figma | npm `figma-developer-mcp` 0.13.3 | `api.figma.com` | |
| 27 | Postman | npm `@postman/postman-mcp-server` 2.15.0 | Postman API host, `allow_env POSTMAN_API_BASE_URL` | its `preinstall` demands pnpm: check that the node preset doesn't run it |
| 28 | SearXNG | npm `mcp-searxng` 2.15.0 | `allow_env SEARXNG_URL` | self-hosted; no key |
| 15 | AWS Documentation | PyPI `awslabs.aws-documentation-mcp-server` 1.2.8 | AWS docs and search hosts | read-only; tool calls without an account |
| 12 | MarkItDown | PyPI `markitdown-mcp` 0.0.1a9 | none (local files only) | alpha version numbers; URL conversion left off |
| 19 | Excel | PyPI `excel-mcp-server` 2.5.8 | none; `EXCEL_FILES_PATH` directory | tool calls on a test workbook |
| 26 | Home Assistant | PyPI `hass-mcp` 0.8.2 | `allow_env HA_URL` | PyPI license empty: an exception, read from the repo (MIT) |
| 25 | Obsidian | PyPI `mcp-obsidian` 0.2.3 | the vault's REST API on loopback (`OBSIDIAN_HOST`/`PORT`) | split variables; loopback needs `--allow-loopback`. PyPI license empty (repo MIT) |
| 9 | GitLab | npm `@zereight/mcp-gitlab` 3.5.1 | `gitlab.com`, `allow_env GITLAB_API_URL` | |
| 8 | Atlassian | PyPI `mcp-atlassian` 0.24.11 | `allow_env JIRA_URL CONFLUENCE_URL` | 30 dependencies; PyPI license empty (repo MIT) |
| 10 | Azure DevOps | npm `@azure-devops/mcp` 2.11.1 | `dev.azure.com`, Entra login hosts | check its sign-in: a browser flow can't open from a cant |
| 17 | Microsoft 365 | npm `@softeria/ms-365-mcp-server` 0.208.0 | `graph.microsoft.com`, `login.microsoftonline.com` | device-code sign-in; a token cache in a `~/` data dir; `keytar` (optional, native) left out |
| 14 | Slack | Go binaries on the GitHub release | `slack.com` hosts | the release has no checksums file: use npm's platform packages (registry integrity) or pin by hash; decide at build |

**Needs the TCP-endpoints feature:** batches C and D, after 0.0.55.

| Rank | Server | Package | Configured by |
|---|---|---|---|
| 4 | PostgreSQL (Postgres MCP Pro) | PyPI `postgres-mcp` 0.3.0 (last upload 2025-05, repo active) | `DATABASE_URI` DSN |
| 7 | MySQL | PyPI `mysql-mcp-server` 0.5.1 | `MYSQL_HOST`/`MYSQL_PORT` |
| 3 | MongoDB | npm `mongodb-mcp-server` 3.6.0 | connection string; Atlas API (HTTP) works today |
| 13 | Redis | PyPI `redis-mcp-server` 0.5.1 | `REDIS_HOST`/`PORT` or URL |
| 20 | DBHub | npm `@bytebase/dbhub` 2.6.0 | `DBHUB_DSN`; its SQLite mode works today (local file) |
| 22 | MCP Toolbox | Go binary on storage.googleapis.com 1.21.0 | `tools.yaml` sources; **no linux/arm64 build** (amd64 and darwin only) |
| 30 | ClickHouse | PyPI `mcp-clickhouse` 0.10.0 | `CLICKHOUSE_HOST`/`PORT` (HTTP, may honour the proxy: check); chDB (embedded) works offline |
| 29 | Qdrant | PyPI `mcp-server-qdrant` 0.9.0 | `QDRANT_URL` (HTTP, works today) or `QDRANT_LOCAL_PATH`; the embedding model downloads at first use, so pin it as a resource |

Qdrant and ClickHouse may work today over HTTP. They're built first in batch C to find out.

### Batch C built (2026-12-27, cantainer/cans#127, #128)

All five are published for Linux (amd64, arm64), Qdrant also for darwin/arm64. Each is tested in
CI against a real database through `ci/db-test.py`: an image pinned by digest, reached by the
name `db.test` through the can's TCP endpoint, with the login checked to stay out of
`cant run --explain`.

| Server | Version | Network | Found |
|---|---|---|---|
| Qdrant | 0.9.0 | `allow_env = ["QDRANT_URL"]`; local mode offline | plain `http://` got 405 from the CONNECT-only proxy: fixed in cant 0.0.58 (no `HTTP_PROXY` where a cant has endpoints); the embedding model pinned as five `[[build.resources]]`, fastembed offline (`HF_HUB_OFFLINE=1`) |
| ClickHouse | 0.10.0 | `{ host = CLICKHOUSE_HOST, port = CLICKHOUSE_PORT, default = 8443 }` | works over HTTP once 0.0.58 removed `HTTP_PROXY` |
| PostgreSQL | 0.4.0 | `allow_env = ["DATABASE_URI"]` | psycopg-binary's bundled copyleft libraries need psycopg-c's sdist as their source: Canfile `[build.sources]` (0.0.58); `--access-mode=restricted` |
| MySQL | 0.5.1 | `{ host = MYSQL_HOST, port = MYSQL_PORT, default = 3306 }` | |
| Redis | 0.5.1 | `{ host = REDIS_HOST, port = REDIS_PORT, default = 6379 }` | entry point `src.main:main` (the `cli` one ignores `REDIS_HOST`); no license file in the wheel, so `build.license` from the repository at a pinned commit |

The four database cans have no darwin build until macOS has TCP endpoints. Can Hub's
`hub.py` didn't read `allow_env`'s split form, so the first deploy after #127 failed (#128).

**Weak upstream:** replace, with your OK.

| Rank | Backlog's choice | Problem | Proposal |
|---|---|---|---|
| 6 | SQLite, `ofershap/mcp-server-sqlite` (npm `mcp-sqlite-server`) | 4 stars, one release (2026-03) | DBHub's SQLite mode (`@bytebase/dbhub`, rank 20), or drop rank 6 as covered by DBHub |
| 18 | DuckDB, `ktanaka101/mcp-server-duckdb` | last push 2025-05 | MotherDuck's `mcp-server-motherduck` 1.1.1 (2026-11; local DuckDB files too; its license still to be read) |

**Spikes, batch F:** each may end as a blocker.

| Rank | Server | Package | Question |
|---|---|---|---|
| 1 | Playwright | npm `@playwright/mcp` 0.0.88 | browsers are downloaded separately: pin one (Chromium headless shell) as a resource; disposable profile |
| 2 | Chrome DevTools | npm `chrome-devtools-mcp` 1.17.0 | launches the user's installed Chrome: a host program in a can (6.8) and the user's profile, or a pinned Chrome for Testing |
| 11 | Google Workspace | PyPI `workspace-mcp` 2.11.0 | OAuth with a loopback callback server: can a cant listen on loopback? |
| 21 | Azure MCP Server | GitHub release zips per platform (self-contained .NET), 4.0.0-beta.14 | `binary` preset with a zip and no checksums file; only beta versions |

## Batch D/E results (2026-12-31, cantainer/cans#185)

| Rank | Server | Result |
|---|---|---|
| 20 | DBHub 2.9.0 | can, Linux. `postgres://` and `mysql://` DSNs only: `allow_env` doesn't read `sqlserver://` or `mariadb://`. Writable as upstream ships it: its read-only mode is only in a `dbhub.toml`, whose DSN the label can't read. Its SQLite and DuckDB modes need a file, which isn't granted, so rank 6 stays open. oracledb's add-ons and DuckDB's engine excluded. |
| 9 | GitLab 3.6.1 | can, Linux and macOS; `--permission-mode=readonly` by default. |
| 25 | Obsidian 0.2.3 | can, Linux (two variables need a TCP endpoint on macOS). |
| 18 | MotherDuck 1.1.1 | can, Linux and macOS, local DuckDB only: `md:` and S3 make DuckDB download an extension at run time. A file is read-only (DuckDB's `FILE.wal` isn't granted). DuckDB crashes without `/proc/self/cgroup`. |
| 3 | MongoDB 3.6.0 | **waiting on the maintainer**: see below. |

Found on the way, fixed in cantainer (unreleased after 0.0.68): `cant build` couldn't strip
native files in `node_modules` (8c36dd86), and an `allow_env` URL with an unknown scheme was
quoted, password and all, in its refusal (db770b9b).

**Decided 2027-01-01: MongoDB's SSPL dependencies** (option 1). `mongodb-mcp-server` 3.6.0 (Apache-2.0)
depends on `@mongodb-js/hadron-document` 8.13.4 and `@mongodb-js/hadron-type-checker`, both
`SSPL` (from MongoDB Compass). `ci/licenses.py` has never reviewed SSPL: it isn't OSI-approved,
and its section 13 asks anyone offering the program as a service to publish the source of the
whole service stack. A can redistributes the package. It isn't offered as a service, and the
lock pins its source (npm tarball). Npm overrides can only change versions, so the packages
can't be dropped from the recipe. Options:

1. Accept SSPL for this recipe only (an exception in `recipes/mongodb-mcp-server/`, with the
   source pinned like copyleft), and say so on its Can Hub page.
2. Add SSPL to `KNOWN` for every recipe. Not recommended: it would let any SSPL package in
   without a look.
3. Don't publish MongoDB's server, and record why in cans#113.

Recommendation: 1, if the maintainer is content to redistribute SSPL code in a public can.
Otherwise 3. The decision is the maintainer's; nothing is built until then.

**Decision (maintainer, 2027-01-01): option 1.** Checked first: `hadron-document` can't be
left out. `@mongodb-js/mcp-tools-mongodb`'s `bsonToJson` uses its `objectToIdiomaticEJSON`
for every `find`, `aggregate` and `dbStats` result, and avoiding it would mean patching
upstream code. Building the recipe found that `cant` didn't treat SSPL as copyleft, so no
source was pinned and `cant push` didn't check for one. 0.0.69 fixes that (cb9f5355), and the
lock now pins both packages' npm tarballs. `hadron-document`'s tarball holds the compiled
JavaScript, not the TypeScript; its exception records the Compass commit (`gitHead`). It also
found `cant build --lock` panicking on a Mac for a node Canfile without `[build.darwin]`
(17bd4ee1). The recipe is in cantainer/cans#186: read-only, telemetry off, logs to the client
only, Bun excluded; db-test against `mongo:8`.
