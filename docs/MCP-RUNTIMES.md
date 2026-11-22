# MCP servers and language runtimes in cans: session notes

Status: **proposal, nothing built.** Written 2026-11-22 from a design and survey session. It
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
