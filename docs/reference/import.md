---
description: >-
  Reference for cant import: npm, PyPI and GitHub references, what is read, statuses and reason codes, the plan's JSON, reviewed overrides, exit statuses.
---

# cant import

`cant import` turns a package in its own registry into a [Canfile](canfile.md) that
`cant build` locks and builds like a hand-written one. It never runs the package: it reads the
registry's metadata, checks the package's tarball against the registry's hash, and plans. The
guide is [Importing a package](../guides/import-a-package.md).

> **Status: experimental** (npm packages since `cant` 0.0.59; PyPI packages and GitHub
> releases since 0.0.60;
> [the plan](https://github.com/cantainer/cantainer/blob/main/design/PLAN-MCP-CANS.md),
> Phase 15).

```console
$ cant import npm://prettier@3.10.3
npm://prettier@3.10.3: ready for cant build --lock
  program: prettier (bin/prettier.cjs), the only one
  runtime: node@24.22.3, the table's first that engines.node `>=14` allows
  kind: cli (no mcpName and no MCP SDK dependency)
  targets: darwin/arm64, linux/amd64, linux/arm64
  rights: none (no override applies; the draft is deny-all)
```

## References

| Form | Example |
|---|---|
| `npm://NAME[@VERSION]` | `npm://prettier@3.10.3`, `npm://@modelcontextprotocol/server-memory` |
| `pypi://NAME[==VERSION]` | `pypi://yamllint==1.38.0`, `pypi://mcp-server-fetch` |
| `github://OWNER/REPO[@TAG]` | `github://cli/cli@v2.108.0`, `github://github/github-mcp-server` |

The scheme is required, so a bare name never resolves to whatever a registry has under it. A
version is exact or left out: ranges (`^3`), dist-tags and `latest` are refused. Without one,
the registry's `latest` *chooses* the version, and the plan records the exact version chosen.
npm names keep their scope and are `[a-z0-9._-]`, starting with a letter or digit. PyPI names
and versions are normalised as PyPI files them (`pypi://MCP_Server.Fetch==2026.12.25` is
`pypi://mcp-server-fetch==2026.12.25`, `1.0-alpha1` is `1.0a1`); a local version (`+local`)
is refused.

## What is read

### npm

For `npm://NAME@VERSION`, two documents from `registry.npmjs.org`, and nothing from any other
host (a redirect elsewhere is refused):

- the version's document, `https://registry.npmjs.org/NAME/VERSION` (at most 8 MiB);
- its tarball, `dist.tarball` (at most 256 MiB), which must match `dist.integrity` (sha512).
  A tarball that doesn't is an error, not a plan.

The tarball is unpacked with `cant build`'s own limits (no paths outside it, no links out of
it, no devices), and its `package.json` is what counts:

- `bin`: the programs. A path outside the package, or that isn't a file in the tarball, is
  left out (`ENTRYPOINT_MISSING`). With several programs, the one named after the package is
  chosen; otherwise the plan needs review. The first by order is never taken.
- `engines.node`: the Node runtime, the first in the runtime table that the range allows.
- `scripts` (`preinstall`, `install`, `postinstall`), `binding.gyp`, `gypfile`: code that would
  run when installed. `cant build` installs with no scripts, so these can't be imported.
- `dependencies`, `optionalDependencies`: each must come from the registry (a version, range,
  tag or `npm:` alias), not git, a file, a link, a URL or a workspace.
- `os`, `cpu`: which targets the package is for.
- `license`: an SPDX expression, or the plan needs review.
- `mcpName` or a dependency on `@modelcontextprotocol/sdk` or `@modelcontextprotocol/server`:
  an MCP server (the draft gets `[test] mcp = true`).

### PyPI

For `pypi://NAME==VERSION`, two documents from `pypi.org` and `files.pythonhosted.org`, and
nothing from any other host:

- the version's document, `https://pypi.org/pypi/NAME/VERSION/json` (at most 8 MiB): its
  wheels and sdists with their SHA-256, `requires_python` and whether it is yanked. Without a
  version, `https://pypi.org/pypi/NAME/json` only *chooses* it (PyPI's latest release);
- one wheel (at most 256 MiB), the pure-Python one (`-none-any`) if there is one, else the
  first by name, which must match PyPI's SHA-256.

The wheel is opened with `cant build`'s own limits. Only two of its files are read, at most
1 MiB each, and nothing in it runs or is imported:

- `.dist-info/entry_points.txt`: the programs, its `console_scripts` (`gui_scripts` are not
  programs). Each is `module:function`, and its module must be in the wheel (`a/b.py`,
  `a/b/__init__.py` or a compiled `a/b.*.so`); one that needs an extra (`[color]`) is left out,
  since a draft installs no extras. Choosing among several is as for npm.
- `.dist-info/METADATA`: its name and version must be the ones asked for; `Requires-Python`
  chooses the Python; the license is `License-Expression`, an SPDX `License`, or a single
  unambiguous OSI classifier (the rule `cant build` records licenses by); `Requires-Dist` must
  name PyPI packages, not URLs (`name @ https://...`).
- An `mcp-name:` line in its description (the MCP Registry's marker for PyPI packages), or a
  dependency on `mcp` or `fastmcp` that needs no extra: an MCP server.

**Which wheels fit** is `cant build`'s rule: CPython's own ABI, `abi3` and pure wheels;
manylinux up to the Debian base's glibc (2.41) on Linux, macOS 11 to 14 arm64 or universal2 on
a Mac. The Python is the runtime table's first that `requires_python` allows and that has
wheels for the most targets; a target without one is left out. A package with only an sdist
can't be imported: building one runs its code.

**Dependencies are checked by `--lock`.** The plan reads the package's own wheel; its
dependencies are resolved by `cant build --lock`, which takes wheels only. A ready plan whose
dependency has no wheel for a target fails at `--lock`, with pip's message.

### GitHub releases

For `github://OWNER/REPO@TAG`, from `api.github.com`, with no login (60 requests an hour from
one address; an import makes three or four):

- the release, `/repos/OWNER/REPO/releases/tags/TAG`: its assets with their digests, and
  whether it is immutable or a prerelease. Without a tag, `/releases/latest` only *chooses* it;
- the repository, `/repos/OWNER/REPO`, and, when it has a license, `/license?ref=TAG`: its
  SPDX id (`NOASSERTION` is unknown) and where its text is.

Then one asset per target (at most 256 MiB each, from `github.com` and
`release-assets.githubusercontent.com`), which must match the release's digest.

**Which asset** is a documented pattern of its name:
- the OS: `linux`; `darwin`, `macos`, `osx` or `apple-darwin`;
- the architecture: `x86_64`, `amd64` or `x64`; `aarch64` or `arm64` (a macOS `universal`
  build when there is no arm64 one);
- never another platform (Windows, the BSDs, 32-bit, armv6/7, ...), and never a package,
  installer, signature, checksum, SBOM or text file (`.deb`, `.rpm`, `.msi`, `.pkg`, `.sig`,
  `.txt`, ...).

Exactly one asset must fit a target. When several do (`_gnu` and `_musl` builds), the target
is left out with `ASSET_AMBIGUOUS`, and a reviewed override's `assets` names one.

**Each asset is opened** with `cant build`'s limits, its one top directory left out when every
file is in one (`gh_2.108.0_linux_amd64/bin/gh` is `bin/gh`; the draft gets
[`strip_top_dir`](canfile.md)). Its programs are the files `cant build` takes for the target:
an ELF executable for the architecture, or a signed arm64 Mach-O. The program is the
override's `program`, the one named after the repository, or the only one; every Linux target
must have it at the same path, macOS under the same name. The can is named after it
(`cli/cli` imports as `gh`).

**The draft's URL** is one pattern per OS, with `{version}` (the tag, `v` left out) and
`{arch}` (upstream's spelling), checked against every asset it stands for; a release whose
names no one pattern fits leaves those targets out. A checksums file listing every chosen
asset becomes `checksums`. `source_url` is the tag's source archive; `license` points to the
repository's license text only when an archive ships no license file. A binary can is built
for Linux, so a release with only macOS assets can't be imported.

A release doesn't say what a program is or how to start it: a draft is a `cli` until a
reviewed override says `mcp = true` and gives its `program_args` (`["stdio"]`).

## The draft

The Canfile names the package (`npm`, `pypi`, or a release's `url` for the `binary` preset),
its program (`run`), the chosen runtime and the Debian snapshot from the runtime table, `[build.darwin]` when darwin/arm64 is a target, and **no rights**: no
network, no files, no environment. A program that needs any gets them only from a reviewed
override, or from a person editing the Canfile, never from what the package or a catalog says
it needs.

## Statuses and exit statuses

| Status | Exit | Meaning |
|---|---|---|
| `ready_for_lock` | 0 | The draft can go to `cant build --lock` as it is. |
| `needs_review` | 1 | A person should look first; the draft is written only with `--force`. |
| `unsupported` | 3 | This version of `cant` can't import it; nothing is written. |
| | 2 | A usage error: a bad reference or option. |
| | 125 | An error of `cant`: the network, a 404, a tarball that doesn't match its hash. |

## Reason codes

The worst reason decides the status. Codes are a stable contract: new ones are added, none are
renamed. The rules that give them are versioned (the plan's `inputs.ruleset`: 2 in 0.0.59, 4
in 0.0.60, 5 since 0.0.61).

| Code | Status | When |
|---|---|---|
| `ASSET_AMBIGUOUS` | needs review | Several release assets fit a target, no one URL pattern fits them, or an asset lacks the program; that target is left out. |
| `DEPENDENCY_INSTALL_SCRIPT` | needs review | Found by `--lock`, not the plan: a locked npm dependency has an install script, which never runs in a can, so the program may not work without it. The draft is written and locked; the status is 1. |
| `DEPENDENCY_UNSUPPORTED` | unsupported | A dependency from git, a file, a link, a URL or a workspace (PyPI: `name @ URL`). |
| `DEPRECATED` | needs review | The registry marks the version deprecated. |
| `DISTRIBUTION_UNSUPPORTED` | unsupported | No draft for this kind of package (a native program without the layout of its release's assets). |
| `ENGINE_UNSUPPORTED` | unsupported | No runtime in the table fits `engines.node` or `requires_python`, or the range can't be read. |
| `ENTRYPOINT_AMBIGUOUS` | needs review | Several programs, none named after the package. |
| `ENTRYPOINT_MISSING` | unsupported | No program to run (each one left out says why: not in the package, needs an extra). |
| `IDENTITY_MISMATCH` | unsupported | The documents or tarball are of another package or version than the one asked for. |
| `INSTALL_SCRIPTS_REQUIRED` | unsupported | The package runs code when installed. |
| `LICENSE_COPYLEFT_NO_SOURCE` | needs review | A copyleft or unknown license without a source to pin: no sdist, and wheels that aren't pure Python. A person names the source in [`[build.sources]`](canfile.md). |
| `LICENSE_UNKNOWN` | needs review | No SPDX license (`SEE LICENSE IN LICENSE`, `UNLICENSED`, none). |
| `MUTABLE_RELEASE` | needs review | A GitHub release that isn't immutable: its assets may change (the lock pins them by SHA-256). |
| `NATIVE_ADDON` | unsupported | A native addon built at install time (`binding.gyp`). |
| `PLATFORM_UNSUPPORTED` | unsupported | Nothing for any of the targets (PyPI: no wheel `cant build` would take; GitHub: no Linux asset). |
| `PRERELEASE` | needs review | The GitHub release is a prerelease. |
| `RIGHTS_NEED_REVIEW` | needs review | Rights are claimed that no override settles, or an override doesn't cover every target. |
| `SDIST_ONLY` | unsupported | Only an sdist exists; sources are never built automatically. |
| `VERSION_YANKED` | needs review | The registry withdrew the version. |

## Options

| Option | |
|---|---|
| `--json` | The plan as JSON on stdout; the summary goes to stderr. |
| `-o DIR` | Write the draft to `DIR/Canfile`. |
| `--lock` | Write the draft (to `./NAME` without `-o`) and lock it, as `cant build --lock` does. |
| `--build` | Write, lock, and build it for this machine into `DIR/NAME.can`. |
| `--force` | Write a draft that needs review, or replace an existing `Canfile`. |
| `--targets OS/ARCH,...` | The platforms the draft is for (default: linux/amd64, linux/arm64, darwin/arm64). |
| `--overrides FILE` | A reviewed overrides file. |
| `--record DIR` | Record what the registry sent into a fixture directory. |
| `--replay DIR` | Plan from a recorded fixture instead of the registry, offline. |

Without `-o`, `--lock` or `--build`, nothing is written.

## The plan's JSON

`cant import --json` writes one document, the same bytes for the same inputs:

| Field | |
|---|---|
| `plan_version` | 1. |
| `package` | The reference at its exact version. |
| `status` | `ready_for_lock`, `needs_review` or `unsupported`. |
| `reasons` | `{code, detail}`, sorted by code. |
| `entry_point` | `{name, target, why}`: the program chosen, and the rule that chose it. |
| `runtime` | `{runtime, why}`. |
| `classification` | `{kind, evidence}`: `cli`, `stdio_mcp`, ... |
| `override` | `{reviewed_in, rationale}` of the override that gave the draft its rights. |
| `targets` | The requested targets the package covers. |
| `proposals` | `{right, profile, evidence}`: rights claimed and not granted. |
| `inputs` | What the plan depends on: the exact version, each document's URL and sha256, the artifacts, `generator`, `ruleset`, `overrides_sha256`, the requested targets, `base` and `runtime_table`. |
| `canfile_sha256` | The draft's sha256, when there is one. |

The same inputs give byte-identical plans and drafts: `--record DIR` keeps the documents, and
`--replay DIR` plans from them again without the network.

## Overrides

An overrides file is reviewed TOML, one `[[override]]` per package:

```toml
[[override]]
package = "npm://@modelcontextprotocol/server-memory"   # a reference without a version
versions = "*"                                            # or one exact version
targets = ["linux/amd64", "linux/arm64", "darwin/arm64"]  # must cover the plan's targets
spdx = "MIT"                                              # the license, as the reviewer read it
capabilities = { network = false, fs = { ensure_dirs = ["~/.local/share/mcp-memory"] } }
env = { set = { MEMORY_FILE_PATH = "~/.local/share/mcp-memory/memory.jsonl" } }
# args = { operands = "r" }
rationale = "its knowledge graph is one file in its own data directory; LICENSE is MIT"
reviewed_in = "https://github.com/cantainer/cans/pull/34"
```

The override matching the package and version gives the draft its `[args]`, `[capabilities]`
and `[env]` as written ([manifest](manifest.md) syntax) and may settle `LICENSE_UNKNOWN`. More
than one matching is an error. It holds no commands, and nothing from the package or a catalog
ever writes one. Since 0.0.60 it may also say:

| Field | |
|---|---|
| `program_args` | Fixed arguments after the program, the draft's `[build] args` (`["stdio"]`): at most 32 words, shown in the label, never a shell. |
| `mcp` | `true`: the program is a stdio MCP server (the draft gets `[test] mcp = true`); `false`: it isn't. |
| `program` | GitHub releases: the program's path in the archive, when the repository's name doesn't say. |
| `assets` | GitHub releases: the asset for a target, by file name: `{ "linux/amd64" = "tool_linux_amd64_musl.tar.gz" }`. |
