---
description: >-
  Import an npm package as a can with cant import: plan it, write a deny-all Canfile, lock and build it, and give it rights only through a reviewed override.
---

# Importing a package

`cant import` writes the [Canfile](../reference/canfile.md) for an npm package, so you don't
have to: it reads the registry, checks the tarball, and drafts a recipe that `cant build` locks
and builds. The draft grants nothing. What a program may do is still decided by a person.

> **Status: experimental** (`cant` 0.0.59; npm packages only). The full reference is
> [cant import](../reference/import.md).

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

## Offline and reproducible

The same package, version, overrides and targets give the same plan and Canfile, byte for
byte. `--record DIR` keeps what the registry sent, and `--replay DIR` plans from it again
without the network:

```console
$ cant import --record rec npm://prettier@3.10.3 --json > a.json
$ cant import --replay rec npm://prettier@3.10.3 --json > b.json
$ cmp a.json b.json
```
