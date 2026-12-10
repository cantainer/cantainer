# MCP servers and language runtimes in cans: session notes

Status: **proposal; step 1 (a hand-packed Node server) done 2026-11-28, no code changed.**
Written 2026-11-22 from a design and survey session. It
follows CANS.md Decision B (Go servers first, then Node, then Python) and refines the Node/Python
part. Per CLAUDE.md, each step below needs the maintainer's OK before it is built.

## 1. Adoption: what to lead with

- **Lead with MCP servers as cans.** Agents install them with `npx`/`uvx`, unsigned, with all
  the user's rights. The can's label ("may read its arguments, not `~/.ssh`") answers that.
- **Flagship demo:** an agent tries to read `~/.ssh/id_rsa` and fails. The server's label shows why.
  GitHub's MCP server is a static Go binary and the quickest first can; the filesystem server is
  the one people recognise.
- **Community mechanics (later):** a directory of cans with a generated label card per can; a
  one-PR "add a can" contributor guide; a "break the can" challenge once signing ships.
- **Blockers before any of this spreads:** packages are private, cans are unsigned (steps 4 and 6
  in CLAUDE.md), no macOS path beyond Lima, and `docs/MCP.md` does not exist yet.
- **Network label is coarse** (Decision A): the demo may claim "no `~/.ssh`, no other files,
  network on the label", not "only `api.github.com`".

## 2. Survey: which MCP servers need what

Method: the official registry (`registry.modelcontextprotocol.io`, first 8,000 entries, a cap
set by the script, so more may exist), npm and PyPI download counts, then metadata-only
resolution (`npm install --package-lock-only --ignore-scripts`; `pip download --only-binary`
for `cp312` manylinux x86_64 wheels). No package code was run. Tiers were assigned by hand.

- **90% of registry entries (7,193 of 8,000) are remote-only** hosted servers. They need no can.
  776 ship something installable: 594 npm, 113 PyPI, 65 mcpb, 22 OCI, 10 cargo.
- The registry's most-downloaded packages are a long tail (top npm package ~226k downloads a
  month); the well-known servers (reference servers, Playwright, Context7) are mostly not in it.
  The npm sample is therefore 25 well-known servers plus the 25 best-downloaded registry ones.

### npm (50 servers)

| Tier | Count | Examples |
|---|---|---|
| 2: pure JS, no install scripts | ~38 (76%) | filesystem (12 packages), memory (7), sequential-thinking (8), github (46), postgres, slack, brave-search, supabase, firecrawl, context7 (104), stripe, notion, figma, exa, mcp-remote |
| 3: native code | 6 | auth0 (keytar), node-pty, better-sqlite3 + sharp, Browserbase (sharp), desktop-commander, `@azure/mcp` (prebuilt .NET binary shipped via npm; effectively a static binary) |
| 4: launches a browser | 4 | `@playwright/mcp`, `chrome-devtools-mcp`, puppeteer, executeautomation-playwright |
| unchecked | 2 | own install scripts |

Median tree 96 packages, largest 676. 12 of 50 have install scripts (mostly harmless). Lockfiles
list optional platform packages for every OS (`fsevents`, `esbuild`), which overstates native
code. Browser servers need a host browser or a download at runtime and stay out of scope.

### Python (6 servers: mcp-server-git/fetch/time, mcp-proxy-for-aws, arxyne, unraid-mcp)

- Every one pulls native wheels, because the MCP SDK depends on `pydantic_core`, `cryptography`,
  `cffi` and `rpds_py`. Trees are 32 to 74 wheels, 4 to 14 of them native.
- All had manylinux wheels (no sdist, no compiler). x86_64 only was tested, not aarch64.
- Not verified: how `cffi` finds libffi (bundled `.libs` vs `dlopen`).

### Consequences
1. First npm cans: filesystem, memory, sequential-thinking, github (small and clean).
2. Python cannot wait: the `.so` scan for native extensions is needed from the first Python can.
3. Browser servers are out of scope, or need a "needs host browser" mode.

## 3. What `cant pack` does today (crates/cant-pack/src/pack.rs)

- Copies each `[pack] include` host tree and bundles the `DT_NEEDED` closure of the entrypoint
  and of ELF files under `elf_roots`. `elf.rs` handles `DT_RUNPATH` and `$ORIGIN`.
- `entrypoint.args` and `[env] set` allow `node $CAN/app/server.js` with pinned environment.
- The format and validator accept bundles (spec 4.3), but **the packer always writes
  `bundle: None`**: one blob per file. `MAX_INCLUDED` is 50,000 files.
- Include paths are host paths: a can depends on what is installed on the packing machine.
- The SBOM is per file, not per package.

## 4. Proposed order of work

1. **Prove it by hand, no Rust changes.** Pack `@modelcontextprotocol/server-memory` (7 packages)
   on Linux: `npm ci --ignore-scripts`, the official Node tarball, `include` + `elf_roots` at the
   stage. Run it on the other distro with the `cans-*` CI. Shows whether Decision C bites.
2. **Staging recipe in `cantainer/cans`:** lockfile per can; `--ignore-scripts` for npm;
   wheel-only installs for Python; precompile `.pyc` at pack time. CI does the staging.
3. **Per-package bundles and per-package SBOM components** in `cant-pack` (spec 4.3), runtime included.
4. **Python and the `.so` scan** (`elf_roots` on `site-packages`); test with `mcp-server-fetch`
   (47 wheels, `lxml`, `cryptography`).
5. **Decision C fix if steps 1 or 4 need it** (`process.execPath`/`fork`, Python and Node
   re-exec, single-file builds that read `/proc/self/exe`). This forces the user-namespace design
   and needs the maintainer's sign-off first. Not checked yet: whether the reference servers
   re-exec (grep `execPath`, `fork`, `spawn` in their tarballs).

### Step 1 result (2026-11-28): a Node MCP server runs as a can

`@modelcontextprotocol/server-memory` 2.2.1 on official Node v24.22.3, packed with `cant` 0.0.4
(release binary) on Ubuntu 26.04 and run on Fedora 42, which has no Node and no staging
directory. Both were OrbStack VMs, arm64, kernel 7.0. **No Rust changes.** The server answered
`initialize`, `tools/list` (9 tools), `create_entities` and `read_graph`, and wrote only its
declared memory file.

- **Size:** 1,627 files, 145.7 MB, 1,416 blobs. The `node` binary alone is 118 MB, unstripped,
  with debug info (`strip` was not installed in the VM, so the stripped size is unmeasured). The
  app tree is 1,617 files, 20 MB.
- **Startup:** about 120 to 150 ms per start as a can, against about 63 ms for the same server
  under bare Node on the same VM: roughly 60 ms of overhead, once per MCP session. That is far
  above the ~1.4 ms measured for `cat`. The cause is not measured; per-file checks of 1,627 store
  files are the likely suspect.
- **Sandbox probe** (a script packed in the same tree with the same label): `~/.ssh/id_rsa`,
  another file in `~`, and `/etc/passwd` denied (EACCES); writing the can's own code denied;
  `connect` to 1.1.1.1:443 denied (EPERM); the declared memory file readable and writable.
- **Re-exec (Decision C):** nothing in the server or its dependencies uses `process.execPath`,
  `child_process` or `/proc/self`. Decision C did not bite for this server.

Problems found, in the order they hit:

1. **Node reads the host's `/etc/ssl/openssl.cnf` at startup**, is denied, and exits
   ("OpenSSL configuration error"). Fixed in the manifest with `OPENSSL_CONF = "/dev/null"`, which
   also keeps the can independent of the host's OpenSSL config. A Node can should always set it.
2. **`$CAN` is not expanded in `entrypoint.args`** (it is in `[env] set` and in `fs.*`). An
   interpreter can't be pointed at its script inside the can. Worked around by putting the script
   path in `CAN_ENTRY` and running `node --input-type=module -e "…import(process.env.CAN_ENTRY)…"`,
   which works only because this server exports `run()`. **This needs a `cant` fix:** expand
   `$CAN` in `entrypoint.args`.
3. **`os.homedir()` fails** when `HOME` is not passed: libuv falls back to `/etc/passwd`, which is
   denied. Fixed with `[env] pass = ["HOME"]`. Many Node servers call `os.homedir()`.
4. **The server's default data file is inside its own package** (next to `dist/index.js`), which is
   read-only in a can. Fixed with `MEMORY_FILE_PATH` and `fs.rw` on one directory, which must
   already exist (`fs.ensure_dirs` takes only `$CWD` names). Expect this class of problem: servers
   that write next to their code.

The manifest that worked (host paths are the staging machine's; `$CAN` paths are inside the can):

```toml
manifest_version = 2
name = "server-memory"
version = "2.2.1"
description = "MCP knowledge-graph memory server (stdio)"

[entrypoint]
path = "/home/aryehradle/stage/node/bin/node"
args = ["--input-type=module", "-e", "const m = await import(process.env.CAN_ENTRY); await m.run(process.argv.slice(1));"]

[capabilities]
network = false
fs.ro = ["$CAN/home/aryehradle/stage/app"]
fs.rw = ["~/.local/share/mcp-memory"]

[env]
pass = ["HOME"]
set = { MEMORY_FILE_PATH = "~/.local/share/mcp-memory/memory.jsonl", OPENSSL_CONF = "/dev/null", CAN_ENTRY = "$CAN/home/aryehradle/stage/app/node_modules/@modelcontextprotocol/server-memory/dist/index.js" }

[pack]
include = ["/home/aryehradle/stage/app/node_modules"]
```

Changes to the plan this suggests: add `$CAN` expansion in `entrypoint.args` before step 2 (small,
and every interpreter can needs it); stage under a neutral path such as `/opt/can/<name>` rather
than a home directory; add a Node defaults block to the recipe (`OPENSSL_CONF`, `HOME`); strip
`node` or use a smaller build; measure where the 60 ms startup goes before cans of 2,000+ files.
Not done yet: an x86_64 run, the CI `cans-*` flow, and a server with more dependencies.

### Step 1b (2026-11-28): `$CAN` in `entrypoint.args`, stripped and slimmed

`$CAN` expansion in `entrypoint.args` landed (6c5f64f), so the manifest now runs the script
directly, with no `-e` workaround:

```toml
[entrypoint]
path = "/opt/can/server-memory/bin/node"
args = ["$CAN/opt/can/server-memory/app/node_modules/@modelcontextprotocol/server-memory/dist/index.js"]

[pack]
include = ["/opt/can/server-memory/app/node_modules"]
exclude = ["**/*.map", "**/*.ts", "**/*.mts", "**/*.cts", "**/*.md"]
```

Staged under `/opt/can/<name>` instead of a home directory. Same result on Ubuntu 26.04 and
Fedora 42 (with a static musl `cant` built from main).

| | files | size | start |
|---|---|---|---|
| Step 1 (as shipped by Node and npm) | 1,627 | 145.7 MB | ~120 ms |
| Stripped `node`, no maps/TypeScript/READMEs | 729 | 115.0 MB | ~114 ms |
| Bare `node`, no can | | | ~65 ms |

- **`strip --strip-all` on `node`:** 118 MB to 99 MB (16%), and it still runs. Debug info was
  only ~2 MB (`--strip-debug` gives 116 MB); the rest is the symbol table. Most of the remaining
  99 MB is V8, its snapshot and full ICU data, which stripping can't remove: going further means
  a Node built with `--with-intl=small-icu` or `none`, built from source, not the official binary.
- **Distro libraries** (libc, libstdc++, libm, libgcc_s, ld.so) are already stripped: no change.
- **The app tree:** of 16 MB, about 10 MB is never used at runtime: source maps (4.6 MB),
  TypeScript sources and declarations (~5.7 MB), READMEs. Excluded by pattern. LICENSE files
  are kept.
- **Startup overhead is hashing the entrypoint.** `open_installed` (crates/cant-pack/src/install.rs)
  SHA-256s the entrypoint and the loader on every run. `sha256sum` of the stripped `node` takes
  55 ms, which is the whole overhead; it went down only because the file got smaller. The design
  assumed critical files are small. Options: record (inode, size, mtime, ctime) at install and
  hash only when they change, like the other files; fs-verity (already on the roadmap); or keep
  it and accept ~0.5 ms per MB of entrypoint. **Decided and done 2026-11-28:** every file is
  re-hashed when its recorded stamp changes (ARCHITECTURE.md, "Installed cans"). This can now
  starts in ~64-69 ms against ~61-62 ms for bare Node on the same VM.

Where stripping should happen is also a decision. Stripping changes the file's digest, so the
SBOM no longer matches the upstream release checksum unless it records the original (CycloneDX
`pedigree`). Options: (a) the staging recipe strips, and `cant pack` stays byte-faithful;
(b) `cant pack` strips ELF files itself (`[pack] strip = true`), either by running the host's
`strip` (a binutils dependency, and running a host tool) or with its own ELF rewriter (more
code in security software).

Open questions: where staging lives (proposed: `cantainer/cans`, so `cant` knows nothing about
npm or pip); one pinned CPython build or a few.

## 5. A recipe file (proposal)

A can needs a build recipe, but declarative, not a Dockerfile. `[pack]` today takes absolute host
paths. Add sources pinned by hash, in the same TOML (the spec already says a runtime may ignore
`[pack]`):

```toml
# illustrative, not implemented
name = "filesystem-mcp"
version = "2.4.0"

[pack.runtime]
tarball = "https://nodejs.org/dist/v22.11.0/node-v22.11.0-linux-x64.tar.xz"
sha256  = "…"

[pack.npm]
package  = "@modelcontextprotocol/server-filesystem@2.4.0"
lockfile = "package-lock.json"
scripts  = false

[entrypoint]
path = "$CAN/runtime/bin/node"
args = ["$CAN/app/node_modules/.bin/mcp-server-filesystem"]
```

- Every fetched input has a known hash: reproducible builds, a full SBOM, a meaningful signer.
- Escape hatch: `[pack.build] run = …`, executed in a cant with no network, writing only `$OUT`.

### Runtime as a reusable layer

| Reuse | Status |
|---|---|
| Storage and transfer | Done: one blob per file, deduplicated by digest, cross-repo blob mount on push. |
| Build (no re-download per can) | Pinned `tarball` + `sha256` plus a build cache. |
| Trust and update (sign or patch a runtime once) | Needs base cans. |

Treat the runtime as one more per-package bundle (`node@22.11.0`, same digest in every can). Keep
base cans (`FROM node:22`) in the backlog: they add can-to-can dependencies and two signers, and
a base update fixes nothing until each app can is re-packed against the new digest. Tar layers
would also undermine per-file deduplication. Add base cans when a policy needs them ("only Node
cans signed by the cantainer workflow", fleet-wide runtime updates); the recipe can then offer
`base = "…@sha256:…"` as shorthand for including that bundle set.

## 6. Phase 3 result (2026-11-29): Node MCP servers from a Canfile

`cant build` builds `server-memory` from `recipes/server-memory/Canfile` in `cantainer/cans`
alone: the official Node 24.22.3 build (checked against nodejs.org's checksums) and 7 npm
packages (checked by `integrity`), installed by `npm ci --offline` inside a cant with no network.
727 files, 115 MB, the same files as the hand-packed can of §4 plus the LICENSE, minus npm's own
files. Two builds, and a build from an empty cache, give the same digest. Details and decisions:
[CANFILE.md](../docs/reference/canfile.md), [PLAN-MCP-CANS.md](PLAN-MCP-CANS.md) Phase 3, ARCHITECTURE.md
("`cant build`").

Learned on the way: a lockfile rebuilt for `npm ci` needs the dependency edges; npm reads a
`file:` source without `.tgz` as a directory; npm needs `chmod_by_path` for `bin` scripts;
Node addons (`*.node`) must be stripped as libraries, judged by `PT_INTERP`; and a can with
network access needs the resolver files to look up host names (a decision for Phase 5).

## 7. Python in a can (2026-11-30, `mcp-server-fetch`)

Built with the new python preset (CANFILE.md §5) from python-build-standalone 3.12.16 and 46
wheels per architecture (5 native: `pydantic_core`, `cryptography`, `cffi`,
`charset-normalizer`, `rpds-py`). 3,626 files, 102 MB on arm64; every `.py` has its `.pyc`.
It answers MCP and fetches pages (DNS, TLS, HTTPS from inside the sandbox). What came up:

- **CPython can't find its standard library in a can.** It derives its prefix from its own path,
  through `argv[0]` (a bare name under `cant`) or `/proc/self/exe` (the loader, in a can).
  Fixed with `PYTHONHOME`, a label addition; `-I` is then out (it ignores `PYTHONHOME`) and
  `-s -P -B` give the rest, since `cant` passes none of the user's `PYTHON*` variables anyway.
- **pip reads `/etc/*-release`** (its vendored `distro`, for the user agent) and crashes on a
  denied file. `UNIXCONFDIR` and `UNIXUSRLIBDIR` point it at an empty directory instead.
- **pip `chmod`s the scripts it writes**: `chmod_by_path`, as for npm.
- **`readabilipy` looks for `node`**: none on the can's `PATH`, so it uses its pure-Python
  extractor, as intended.
- **A native extension needed a library the interpreter didn't**: `libcrypt1`, now pinned,
  because the lock resolves every extension's closure, not only the interpreter's.

