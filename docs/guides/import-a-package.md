---
description: >-
  Import an npm or PyPI package or a GitHub release as a can: plan it, write a deny-all Canfile, lock and build it, and give rights by review.
---

# Importing a package

`cant import` writes the [Canfile](../reference/canfile.md) for an npm or PyPI package or a
GitHub release, so you don't
have to: it reads the registry, checks the tarball, and drafts a recipe that `cant build` locks
and builds. The draft grants nothing. What a program may do is still decided by a person.

> **Status: experimental** (npm packages since `cant` 0.0.59, PyPI packages and GitHub releases
> since 0.0.60). The full reference is [cant import](../reference/import.md).

## Plan first

A plan reads the package and writes nothing:

```console
$ cant import npm://prettier@3.10.3
npm://prettier@3.10.3: ready for cant build --lock
  program: prettier (bin/prettier.cjs), the only one
  runtime: node@24.22.3, the table's first that engines.node `>=14` allows
  kind: cli (no mcpName and no MCP SDK dependency)
  targets: darwin/arm64, linux/amd64, linux/arm64
  rights: none (no override applies; the draft is deny-all)
```

Each choice says why it was made. A package `cant` can't import safely (install scripts, a
native addon, a git dependency, no clear program) says so with a
[reason code](../reference/import.md#reason-codes) and exits 3; one a person should look at
first exits 1. `--json` gives the plan as JSON for scripts.

## Build it

```console
$ cant import npm://prettier@3.10.3 --build
npm://prettier@3.10.3: ready for cant build --lock
  ...
wrote prettier/Canfile
locked prettier/Canfile: pinned runtime for amd64, runtime for arm64, runtime for darwin/arm64, 1 npm packages, ...
built prettier 3.10.3 for darwin/arm64 into prettier/prettier.can: 57 files (0 stripped), 134.1 MB (27.6 MB compressed), manifest sha256:...
$ cant run ./prettier/prettier.can --version
3.10.3
```

`-o DIR` only writes the Canfile; `--lock` also locks it. From there it is an ordinary
Canfile: edit it, commit it, and build it with `cant build`.

## Rights come from a review

The draft has no network, no files and no environment, so prettier can print its version but
can't read the file you give it:

```console
$ cant run ./prettier/prettier.can notes.js
[error] EPERM: operation not permitted, lstat '.../notes.js'
```

That is on purpose: neither the package nor a catalog decides what a program may do. Give it
rights by editing the Canfile's `[args]`, `[capabilities]` and `[env]` (the
[manifest](../reference/manifest.md) syntax), or keep them in a reviewed overrides file, which
the next import applies:

```toml
[[override]]
package = "npm://prettier"
versions = "*"
targets = ["linux/amd64", "linux/arm64", "darwin/arm64"]
args = { operands = "rw" }     # the files named on the command line, read and written
rationale = "formats the files it is given, in place"
reviewed_in = "https://github.com/cantainer/cans/pull/1234"
```

```console
$ cant import npm://prettier@3.10.3 --overrides overrides.toml -o prettier --force
```

## MCP servers

An npm MCP server (it declares `mcpName`, or depends on the MCP SDK) gets `[test] mcp = true`,
so `cant build`'s test starts it and lists its tools. The official memory server's license is
`SEE LICENSE IN LICENSE`, which isn't an SPDX expression, so it needs review:

```console
$ cant import npm://@modelcontextprotocol/server-memory
npm://@modelcontextprotocol/server-memory@2.2.4: needs review
  program: mcp-server-memory (dist/index.js), the only one
  runtime: node@24.22.3, the table's first that engines.node `>=24` allows
  kind: stdio_mcp (declares mcpName `io.github.modelcontextprotocol/server-memory`)
  ...
  LICENSE_UNKNOWN: not an SPDX expression: `SEE LICENSE IN LICENSE`
```

With [its override](../reference/import.md#overrides), a reviewed `spdx` and the data directory
it writes, the import is ready, and its label is the one of the
[server-memory can on Can Hub](https://cantainer.github.io/cans/).

## PyPI packages

A PyPI package is read from its wheel, never run or imported:

```console
$ cant import pypi://yamllint==1.38.0 --build
pypi://yamllint==1.38.0: ready for cant build --lock
  program: yamllint (yamllint.cli:run), the only one
  runtime: python@3.13.18+20261124, the table's first that requires_python `>=3.10` allows
  kind: cli (no mcp-name and no MCP SDK dependency)
  targets: darwin/arm64, linux/amd64, linux/arm64
  rights: none (no override applies; the draft is deny-all)
wrote yamllint/Canfile
...
$ cant run ./yamllint/yamllint.can --version
yamllint 1.38.0
```

The program is one of the wheel's console scripts, as `module:function`. The Python is the
first of the runtime table that the package's `requires_python` allows and that it has wheels
for: a package with wheels built only for CPython 3.12 gets 3.12. Only an sdist means it can't
be imported, since building one runs its code. A plan reads the package itself;
its dependencies are resolved at `--lock`, wheels only, so a dependency without a wheel for a
target fails there.

MCP servers on PyPI say so with an `mcp-name:` line, or depend on the `mcp` SDK. The official
fetch server needs the network to fetch pages, which an override grants:

```console
$ cant import pypi://mcp-server-fetch
pypi://mcp-server-fetch==2026.12.25: ready for cant build --lock
  program: mcp-server-fetch (mcp_server_fetch:main), the only one
  runtime: python@3.13.18+20261124, the table's first that requires_python `>=3.11.5` allows
  kind: stdio_mcp (declares mcp-name `io.github.modelcontextprotocol/server-fetch`)
  ...
$ cant import pypi://mcp-server-fetch --overrides overrides.toml --build
```

with an `[[override]]` for `pypi://mcp-server-fetch` that has `capabilities = { network = true }`.

## GitHub releases

A program that ships its own builds on GitHub is imported from its release assets: one per
platform, by the name's OS and architecture, checked against the release's digests and opened
without running anything:

```console
$ cant import github://cli/cli@v2.108.0 --build -o gh
github://cli/cli@v2.108.0: ready for cant build --lock
  program: gh (bin/gh), the only one
  runtime: binary, a native program from the release's assets
  kind: cli (a release doesn't say; a reviewed override can (mcp = true))
  targets: darwin/arm64, linux/amd64, linux/arm64
  rights: none (no override applies; the draft is deny-all)
wrote gh/Canfile
...
$ cant run ./gh/gh.can --version
gh version 2.108.0 (2026-12-16)
```

The draft is a [`binary`](../reference/canfile.md) Canfile: one URL pattern per OS, upstream's
checksums, the repository's license and the tag's source. gh's archives keep their files in a
directory named after the version and platform, so the draft has `strip_top_dir = true` and
`run = "bin/gh"`.

A release can't say that its program is an MCP server or how it starts, so an override does.
GitHub's MCP server, with the override that gives it the rights of its
[Can Hub can](https://cantainer.github.io/cans/):

```toml
[[override]]
package = "github://github/github-mcp-server"
versions = "*"
targets = ["linux/amd64", "linux/arm64", "darwin/arm64"]
program_args = ["stdio"]
mcp = true
capabilities = { network = { allow = ["api.github.com", "uploads.github.com", "raw.githubusercontent.com", "*.ghe.com"], allow_env = ["GITHUB_HOST"] } }
env = { pass = ["GITHUB_PERSONAL_ACCESS_TOKEN", "GITHUB_HOST", "GITHUB_TOOLSETS", "GITHUB_MCP_*"] }
rationale = "GitHub's API and its token; no files"
reviewed_in = "https://github.com/cantainer/cans/pull/38"
```

When several assets fit a platform (a `gnu` and a `musl` build), the plan says
`ASSET_AMBIGUOUS` and leaves it out until the override's `assets` names one. Without a token,
GitHub allows 60 API requests an hour; an import makes three or four.

## Offline and reproducible

The same package, version, overrides and targets give the same plan and Canfile, byte for
byte. `--record DIR` keeps what the registry sent, and `--replay DIR` plans from it again
without the network:

```console
$ cant import --record rec npm://prettier@3.10.3 --json > a.json
$ cant import --replay rec npm://prettier@3.10.3 --json > b.json
$ cmp a.json b.json
```
