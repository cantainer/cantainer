---
description: >-
  Pack, push, pull and run cans: executables shipped as OCI artifacts with their libraries and permissions, signed, checked and approved before they run.
---

# Using cans

A **can** is a cant you can hand to someone else. It holds one program, the libraries it needs
(libc and the ELF loader included), its manifest, which says what the program may do, and an
SBOM, packed as one OCI artifact. You can push it to any OCI registry. It runs on any Linux
distribution of the same architecture, and the kernel enforces the same manifest there as on
the machine where it was packed.

What's new is that the permissions travel with the program. A person, an agent or a company
policy can read what a can may do before it runs, and the kernel holds it to that.

> **Status: experimental.** A can from a registry is pulled on first use, and only if its
> signature is the one your [trust policy](#trust-policy) asks for; then it runs only once you
> [approved](#approval) what its manifest asks for. A signature says who published a can, not
> that it's safe: the approval is where you decide. [Security](../security/index.md) has the
> details.

The design is in [CANS.md](https://github.com/cantainer/cantainer/blob/main/design/CANS.md). The file format is an open specification, versioned on its
own so that other runtimes can adopt it: [spec/can-format.md](https://github.com/cantainer/cantainer/blob/main/spec/can-format.md).

## Quickstart

```console
$ cant pack grep                                   # grep, its libraries, its manifest, an SBOM
packed grep 0.1.0 into grep.can: 5 files, 3.4 MB, manifest sha256:e67f76…
run it with: cant run grep.can ARGS...

$ cant run ./grep.can TODO notes.txt               # runs on the can's own libc and loader
TODO: buy milk

$ cant push grep.can ghcr.io/you/grep:3.11         # any OCI registry
pushed grep.can to ghcr.io/you/grep:3.11 (sha256:71e5b8…): 7 blobs uploaded, 0 already there
note: cant push doesn't sign; to sign it: cosign sign ghcr.io/you/grep@sha256:71e5b8…

$ cosign sign --key cosign.key ghcr.io/you/grep@sha256:71e5b8…

# on another machine, even another distribution, with a trust policy entry for ghcr.io/you:
$ cant run ghcr.io/you/grep:3.11 TODO notes.txt
cant: pulled grep 0.1.0 from ghcr.io/you/grep:3.11 (sha256:71e5b8…): 7 blobs downloaded, 0 already here
cant: signature: signed by key sha256:3dccdb…, logged 2026-12-06 14:22 UTC; accepted by entry ghcr.io/you/* in ~/.config/cantainer/policy.toml
grep 0.1.0 (ghcr.io/you/grep:3.11)
signed by key sha256:3dccdb…
wants:
    no network
Allow? [y/N] y
TODO: buy milk
```

Everything that applies to a cant applies to a can. The files named on the command line are its
grants, protected paths such as `~/.ssh` are refused, and nested cants only lose rights.

## Commands

| Command | What it does |
|---|---|
| `cant pack CANT [-o DIR]` | Makes a can from a cant (a built-in name, or a manifest path). The output is an OCI image layout directory (`NAME.can/`). |
| `cant run ./NAME.can ARGS...` | Installs the can into the store, if it isn't there yet, and runs it. |
| `cant merge A.can B.can … -o DIR` | Combines builds of one can for different platforms (each made by `cant pack` or `cant build` for that platform: Linux on amd64 and arm64, macOS on Apple silicon) into one can. Refused unless every build has the same name, version and manifest (apart from `[pack]`, which says how each platform's files were gathered), so the can declares the same rights everywhere. `cant` 0.0.44 and earlier refuse a can whose platforms' `[pack]` differ. |
| `cant push DIR HOST/NAME:TAG [--tag TAG]...` | Uploads a can to a registry. Only blobs the registry doesn't have are sent. Each `--tag` points another tag of the same repository at the same can, one request each (`ghcr.io/you/grep:3.11 --tag 3 --tag latest`). It refuses a can whose SBOM marks a package copyleft (GPL, LGPL, MPL…) without saying where its source is; `cant build` points to every such source. |
| `cant run HOST/NAME:TAG ARGS...` | Runs a can from a registry: pulls it the first time (below), checks that your trust policy still accepts its signature and that you [approved](#approval) it, then runs it. `HOST/NAME@sha256:…` pins a digest. |
| `canx REF ARGS...` | The same, by its reference or a short name (below). |
| `cant pull HOST/NAME:TAG` | Checks the can's signature against your [trust policy](#trust-policy), then downloads the can and installs it, without running it, and keeps the scan reports attached to it by the same signer ([Reports from the publisher](scan-a-can.md#reports-from-the-publisher)): to fetch ahead, or to move a tag to what it names now. Only the files missing from your store are downloaded. With `--sources`, it also downloads the sources the can's SBOM points to (the Debian source packages of its libraries, its runtime's sources, copyleft Go modules and npm or PyPI packages), each checked against its SHA-256, into `./NAME-VERSION-sources`. |
| `cant approve REF` / `cant revoke REF` | Approves what a can asks for (pulling it first if needed), or forgets the approval for its repository. |
| `cant inspect ./NAME.can` or `cant inspect HOST/NAME:TAG` | Shows what the can may do in plain words (as the approval asks), who signed it, the digest its tag is pinned to, whether this version is approved or what approving it would add, what it holds (files, size, packages, build time), which of its packages are under a copyleft license and the newest report of each scanner run on it ([`cant scan`](scan-a-can.md)), then the manifest, the program, the bundled loader and the capabilities. Never downloads: `cant pull` first. |
| `cant search [WORDS]` / `cant info NAME` | Finds cans in [Can Hub](https://cantainer.github.io/cans/)'s catalog and the [other catalogs](#other-catalogs) you added, and shows what one says about a can; see [Finding cans](#finding-cans). |
| `cant source add NAME URL --identity ID` / `list` / `remove NAME` | Adds, lists or removes [another catalog](#other-catalogs); its cans are then named `NAME/CAN`. |
| `cant catalog build` / `cant catalog check` | Makes or checks a catalog of your own cans: [Publishing cans](publishing-cans.md). |
| `cant gc [--dry-run] [--now]` | Removes what the store no longer needs; see [Cleaning up](#cleaning-up). |
| `cant rm REF` | Forgets a pulled can (its pin), so `cant gc` removes it. Its approval stays (`cant revoke`). |

A registry reference must start with a registry host (`ghcr.io/…`, `localhost:5000/…`), so it
can't be mistaken for a cant name or a file. Registries on `localhost` use plain HTTP; all others
need HTTPS.

### `canx`

`canx` is `cant` installed under a second name (a symlink; `cant x` is the same command; from
npm or PyPI, `cant install` makes the link, see [Install](../getting-started/install.md#npm)). It runs
published cans: `canx [OPTIONS] REF [ARGS...]`, with `cant run`'s options (`--explain`,
`--grant`, `--allow-host`, `--allow-loopback`, `--approve-if-within`, `--offline`, `--refresh`).

- **Short names** are cans in `ghcr.io/cantainer`: `canx server-memory` is
  `ghcr.io/cantainer/server-memory:latest`, `canx server-memory:2.2.3` and
  `canx server-memory@sha256:…` pin a version or a digest. That one namespace is built in; no
  setting points short names elsewhere. Any other registry takes a full reference, or
  `SOURCE/NAME` for a catalog you [added](#other-catalogs) (`canx acme/jq` is
  `ghcr.io/acme/jq:latest`, through the namespace recorded when you added it). A plain name
  is always a short name: `canx cat` means `ghcr.io/cantainer/cat`, never the built-in `cat`
  cant (that's `cant run cat`), and local `./x.can` cans are `cant run`'s too.
- **Pulled on first use, then pinned.** The first run of a reference pulls it (verified, as
  `cant pull` does; the report goes to stderr). Later runs use what was pulled, with no network
  at all, even when the tag has moved since: `--refresh` looks the tag up again (and a can that
  asks for more is asked about again), `--offline` never downloads. `cant run REF` does the
  same.
- **It fails closed.** Where a can's allow list can't be enforced (no user namespaces: see
  [the network](#the-network)), `cant run` warns and limits the can to the list's ports; `canx`
  refuses, and says why. `--allow-ports-only` runs it with ports only anyway.
- **Everything `canx` says goes to stderr**, so an MCP server's stdin and stdout carry only the
  protocol. Options go before `REF`; everything after it is the program's. The exit status is
  the program's, or 125 when `canx` refuses.

## Finding cans

`cant search` looks through [Can Hub](https://cantainer.github.io/cans/)'s catalog, the same
list the site shows, ranked the same way: every word must be in a can's name, keywords,
upstream package (`@modelcontextprotocol/server-memory`), hosts or description. With no words
it lists every can.

```sh
cant search memory                  # best match first
cant search github --network hosts  # only cans limited to named hosts
cant search --here                  # only cans built for this machine
cant info server-memory             # what the catalog says about one
cant info --verify server-memory    # pull it and check those claims against the can
```

Filters: `--category` (`mcp-server`, `ai-model`, `security`, …), `--network none|hosts|any`,
`--platform OS/ARCH` or `--here`. `cant search` exits 1 when nothing matches. `canx search`
and `canx info` are the same commands.

**What the catalog says is a claim.** It never changes what a name runs or what a can may do:
`cant pull` checks the can's own signature against your [trust policy](#trust-policy), and you
[approve](#approval) the label the can carries. `cant info` says so, and when the can is in your
store it compares the catalog's claims with the can's label; `--verify` pulls it first (its
signature checked, nothing run). A difference is listed and `cant info` exits 1.

**The catalog itself is signed** by the cans workflow that publishes it, and `cant` uses a new
copy only when that signature checks out; otherwise it keeps the copy it had, and says so. The
signature shows who made the file, not that it's right. The copy is kept in
`~/.cache/cantainer/catalogs/` and fetched again when it is more than an hour old: `--refresh`
fetches it now, `--offline` uses only the copy. Every result says how old the copy is.

`--json` prints one object for scripts and agents: [Discovery JSON](../reference/discovery-json.md).

## Other catalogs

Anyone can publish cans in their own registry, with a catalog of them
([Publishing cans](publishing-cans.md)). Add one, and `cant search` and `cant info` read it
too:

```sh
cant source add arieradle https://arieradle.github.io/cans-template/index.json \
  --identity https://github.com/arieradle/cans-template/.github/workflows/publish.yml@refs/heads/main
cant search --source arieradle      # only its cans
cant info arieradle/jq              # SOURCE/NAME, or the full reference
cant source list                    # Can Hub's (built in) and yours
cant source remove arieradle
```

- **It must be signed.** `cant source add` fetches the catalog and adds it only if its
  signature names `--identity` (a keyless signer: the publisher's workflow; `--issuer` defaults
  to GitHub Actions). Every later copy is checked the same way. Ask the publisher for the
  identity; don't copy it from the catalog.
- **Its cans are named `SOURCE/NAME`.** `arieradle/jq` means the namespace recorded when you
  added the source (`ghcr.io/arieradle/jq`), whatever the catalog says later: a catalog that
  moves to another namespace is refused, never followed. Short names stay Cantainer's. `canx`,
  `cant pull`, `cant approve` and the other commands that take short names take `SOURCE/NAME`
  too.
- **Adding a source trusts nothing.** Its cans run only once your [trust policy](#trust-policy)
  accepts their signer, and you [approve](#approval) what each asks for. `cant source add`
  prints the `[[trust]]` rule to add, filled in with what the catalog claims; `cant` never
  writes it for you.
- **Lookalikes are flagged.** Another source's can whose name is Cantainer's, or one letter away
  from it (`server-memorry`), is marked `!` in `cant search` and named in `cant info`.
- A source's name is 1 to 32 of `a-z`, `0-9` and `-`, and its namespace can't be (or lie under)
  `ghcr.io/cantainer`, or overlap another source's. Sources live in
  `~/.config/cantainer/sources.toml`, which no cant can write.

## Trust policy

`cant pull` accepts a can only if an entry of your trust policy covers its repository and its
signature is the one that entry asks for. Nothing covers a repository by default except
`ghcr.io/cantainer/*`, the [official cans](#official-cans), which must be signed by
cantainer/cans's build workflow on `main`. Anything else is refused until you add an entry:

```console
$ cant pull localhost:5000/tools/grep:1
cant: can't pull localhost:5000/tools/grep:1: no trust policy entry covers localhost:5000/tools/grep, so its cans aren't accepted (…)
```

Entries live in `~/.config/cantainer/policy.toml` (or `$XDG_CONFIG_HOME/cantainer/`), then in
`/etc/cantainer/policy.toml`, then the built-in one; the first entry whose `match` covers the
repository decides, so yours can override the built-in one. There are three kinds:

```toml
# Signed in CI without keys (cosign keyless, GitHub Actions): the workflow and its issuer,
# matched exactly.
[[trust]]
match    = "ghcr.io/acme/*"              # every repository under ghcr.io/acme
identity = "https://github.com/acme/cans/.github/workflows/release.yml@refs/heads/main"
issuer   = "https://token.actions.githubusercontent.com"

# Signed with a key: cosign sign --key cosign.key …; the public key is the policy.
[[trust]]
match = "registry.internal/tools/grep"   # exactly this repository
key   = "keys/internal.pub"              # next to this file; ~/ works too

# Unsigned cans, from a registry you run yourself.
[[trust]]
match     = "localhost:5000/*"
signature = "none"
```

- **There is no flag** to skip the check. An agent can pass flags, but it can't write the policy
  files: `~/.config/cantainer` is a protected path, and `/etc` needs root.
- **Every signature is in Sigstore's public transparency log (Rekor)**, keyless or with a key;
  `cosign sign` does that by default. A signature without a log entry (or a timestamp
  authority's timestamp) can't be verified. `cant` gets Sigstore's keys through its TUF
  repository and caches them in `~/.local/share/cantainer/sigstore`.
- **The policy is checked again on every run**, against what the pull recorded (no network):
  remove an entry or change its signer, and the cans it accepted are pulled again on their next
  run, which checks them under the policy as it is (`--offline`: refused). Cans pulled by `cant`
  0.0.23 or earlier have no record, and are pulled again the same way.
- **Sign by digest**, not by tag: a tag can point at another can by the time someone pulls it.
  `cant push` prints the command.

## Approval

A can from a registry runs only once you approved what its manifest asks for. The first run
asks, on the terminal:

```console
$ canx server-memory
server-memory 2.2.1 (ghcr.io/cantainer/server-memory:latest)
signed by https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main (https://token.actions.githubusercontent.com)
wants:
    read and write ~/.local/share/mcp-memory
    no network
Allow? [y/N]
```

- **The label comes from the manifest alone**, one line per right; `!` marks what deserves a
  second look: any network, writes outside the current directory, shells, Unix sockets,
  permission changes, environment variables passed in (`GITHUB_PERSONAL_ACCESS_TOKEN` is a
  right). Files you name on the command line and `--grant` aren't part of it: they're your
  choice, each run.
- **It's kept per repository and signer** in `~/.config/cantainer/approvals/` (a protected
  path). An update that asks for nothing new runs, with one line on stderr. One that asks for
  more shows only what's new and asks again. Another signer asks again in full, with a warning.
  A can signed earlier than the newest one you approved is refused (a downgrade) unless
  `cant approve --allow-downgrade REF`.
- **The question goes to the terminal (`/dev/tty`), never stdin**, which belongs to the program
  (an MCP server's protocol stream). With no terminal, or inside a cant, nothing is asked: the
  run exits 125 and says to run `cant approve REF`. For an MCP client, approve once in a
  terminal; the client config then just runs `canx REF`.
- **`cant approve REF`** approves ahead of time and prints what it approved; `cant revoke REF`
  forgets it. `cant inspect REF` shows the approval, and what running this version would need:
  inspect it after `cant pull` and before approving.
- **`--approve-if-within NAME`**, for agents and CI: a can that isn't approved runs
  without a question if everything it asks for is within the policy NAME, and is refused
  otherwise, naming the first right outside it. Nothing is stored; each run checks again. Paths
  are compared as the run resolves them; an allow list this machine can't enforce counts as any
  host.

  The policy is a file you write in `~/.config/cantainer/approve/NAME.toml` (or
  `$XDG_CONFIG_HOME/cantainer/approve/`), or that an administrator or a CI image puts in
  `/etc/cantainer/approve/NAME.toml`; the first one found counts. Both are places no cant can
  write. A file named on the command line is refused (`./policy.toml`, `policy.toml`): whoever
  writes the command line, such as an agent, could write a lenient policy too. Don't confuse
  `approve/` (your policies) with `approvals/` (what you approved, written by `cant`).

  ```toml
  # ~/.config/cantainer/approve/agent.toml
  [allow]
  fs_rw         = ["$CWD"]
  fs_ro         = ["/etc/ssl/certs"]
  exec          = []
  cants         = []
  network       = ["api.github.com"]   # or "none" (the default), or "any"
  env           = ["GITHUB_PERSONAL_ACCESS_TOKEN"]
  unix_sockets  = false
  chmod_by_path = false
  # Optional: only cans by these signers (a trailing * is a prefix).
  signers = [{ identity = "https://github.com/cantainer/cans/*", issuer = "https://token.actions.githubusercontent.com" }]
  ```

  A policy may also **require reports** (`cant` 0.0.44): the newest report of a scanner, for
  this can and platform, must exist and be within limits, or the can is refused
  ([Scanning a can](scan-a-can.md#requiring-reports)). An incomplete report is refused too
  (`cant` 0.0.68).

  ```toml
  [[require.report]]
  scanner      = "gitleaks"   # the scanner definition's name ("lint" too)
  max_age_days = 30
  max_severity = "medium"     # no high or critical results; or "none", "low", "high"
  max_level    = "warning"    # no SARIF errors; or "none", "note"
  from         = "publisher"  # only a report pulled with the can, signed by its signer; "any" (the default) also takes one scanned here
  ```

  ```console
  $ canx --approve-if-within agent mcp-server-fetch
  canx: ghcr.io/cantainer/mcp-server-fetch:latest wants to network: any host (not within policy agent, ~/.config/cantainer/approve/agent.toml)
  ```

**Credentials** come from `CANT_REGISTRY_USER` and `CANT_REGISTRY_TOKEN`; no cant ever receives
them, whatever its manifest passes. Without them, `cant`
connects anonymously. For GitHub's registry, use your user name and a token with `read:packages`
to pull, or `write:packages` to push. In GitHub Actions, use `github.actor` and `GITHUB_TOKEN`.

## Packing your own

`cant pack` starts from a manifest (see [the manifest reference](../reference/manifest.md)). It finds the program and
follows its shared libraries the way the loader would, bundling libc and the loader too. It adds
whatever `[pack]` lists:

```toml
manifest_version = 2
name = "mytool"
version = "1.2.0"

[entrypoint]
path = "/opt/mytool/bin/mytool"          # where it is on the packing machine

[capabilities]
fs.ro = ["$CAN/opt/mytool/share"]       # $CAN: the can's own files, when it runs

[pack]
include = ["/opt/mytool/share"]          # copied into the can at the same path
exclude = ["**/*.md"]
elf_roots = ["/opt/mytool/lib/plugins"]  # these ELF files' libraries are bundled too
```

The packed manifest's entrypoint becomes `$CAN/...`, and the result passes the same strict
validation as any manifest. `cant pack` also writes a CycloneDX SBOM, with the package each file
came from (via `dpkg` or `rpm`) and its SHA-256.

## Building from a Canfile

`cant build` makes a can from a recipe instead of from programs installed on your machine
([the Canfile reference](../reference/canfile.md); experimental: Linux cans on Linux, macOS cans on
Linux or a Mac). A Canfile names the program's source pinned by
hash (an npm package on the official Node build, or a release archive) and the label:

| Command | What it does |
|---|---|
| `cant build --explain CANFILE` | Shows the can, its sources, the lock's state and the full label, with what the preset adds and why. Builds nothing; works on any OS. |
| `cant build --lock CANFILE` | Downloads the sources for every architecture, checks them against upstream's checksums, resolves npm dependencies (npm runs inside a cant with network, without `~`), and rewrites the lock at the end of the Canfile. |
| `cant build CANFILE [-o DIR] [--platform darwin/arm64]` | Builds for this machine from the pinned files only (cached under `~/.cache/cantainer/build`, hashed again on use), runs npm inside a cant with **no network**, strips the binaries and packs. With `--platform darwin/arm64` it builds the macOS can of a Canfile with `[build.darwin]` instead, on any Linux machine, from upstream's darwin files as they are ([Canfile reference §3.2.2](../reference/canfile.md#322-macos-builds-builddarwin)). On a Mac (`cant` 0.0.49), `cant build` builds that macOS can, byte for byte the same as Linux's, and refuses Linux targets; `--lock` works there too. |

- Builds of a Canfile committed in git are reproducible: the can's time is the Canfile's last
  commit, and the system libraries a dynamic program needs (`libc`, `libstdc++`, …) and the
  `strip` that strips it come from Debian packages pinned in the lock (`cant` 0.0.10 and
  later), so the same Canfile gives the same digest on any distribution. Outside git,
  `cant build` says it isn't reproducible.
- A stale lock (the top part changed after `--lock`) is refused, with what changed.
- `cant inspect` on a built can shows the preset that built it and what it added to the label;
  its SBOM names every npm package with its license, and the upstream digest of stripped files.
- Build each Linux architecture on its own machine, the darwin build on any of them or on a Mac, and
  `cant merge` the results.
- Recipes are in [cantainer/cans](https://github.com/cantainer/cans).

## Where things live

| Path | What |
|---|---|
| `~/.local/share/cantainer/store/` | Every file of every can, once, named by its SHA-256 and checked when stored |
| `~/.local/share/cantainer/cans/<digest>/` | An installed can: its manifest, tree, SBOM, and `root/` (hard links into the store) |
| `~/.local/share/cantainer/refs/` | Which installed can each pulled reference points at, and who signed it (`*.signature.json`) |
| `~/.local/share/cantainer/sigstore/` | Sigstore's trust root, from its TUF repository |
| `~/.cache/cantainer/catalogs/NAME/` | The copy of each catalog `cant search` uses (Can Hub's is `cantainer`), with its signature |
| `~/.config/cantainer/policy.toml` | Your [trust policy](#trust-policy) |
| `~/.config/cantainer/sources.toml` | The [other catalogs](#other-catalogs) you added |

`$XDG_DATA_HOME` moves all of it. No cant can write there (it's a protected path). An installed
can whose program or loader changed is refused when it's opened.

Cans share files. libc and the loader are stored once, however many cans bundle them, and a pull
downloads only what's missing.

## Cleaning up

`cant gc` removes from the store what nothing keeps:

- a can that no pin (a pulled reference) points to and that wasn't run in the last **14 days**:
  the old version after a tag moved (`cant pull`, `--refresh`), a `./NAME.can` you ran once;
- the stored files only removed cans used;
- leftovers of interrupted work more than a day old (a failed pull's partial downloads).

A pulled can stays until you forget it: `cant rm REF`, then `cant gc`. `--dry-run` lists what
would go; `--now` skips the 14 days and the day for leftovers. gc waits while a pull or a
starting cant uses the store. A program already running keeps the files it has open after its
can is removed, but could fail to load a library later: that's why gc waits 14 days unless you
say `--now`.

## How a can runs

`cant` runs the can's program through the can's **own** loader:

```
<root>/lib64/ld-linux-x86-64.so.2 --inhibit-cache --library-path <root>/usr/lib/x86_64-linux-gnu \
    --argv0 <root>/usr/bin/grep <root>/usr/bin/grep TODO notes.txt
```

Nothing from the host's libraries is used or granted. The can's own files are readable and
executable by it, never writable. Static programs (most Go programs, for example) start directly.
`cant run --explain` shows every grant.

## The network

A can's label says what it may reach:

```toml
[capabilities]
network = { allow = ["api.github.com"] }      # or false (none), or true (any host)
```

| | Where user namespaces work (Fedora, Debian, Ubuntu with the `.deb`, Docker with `cant-seccomp.json`) | Elsewhere (e.g. Ubuntu ≥ 24.04 with `cant` from cargo or Homebrew, Docker's default profile) |
|---|---|---|
| `network = false` | no IP sockets at all (seccomp, Landlock) | the same |
| `network = { allow = [...] }` | only the listed **hosts**: the can runs in its own network namespace with only loopback, and a proxy outside lets through `CONNECT api.github.com:443` and nothing else, before any DNS lookup | TCP connects only to the listed **ports**, to any host, with a warning that says why hosts aren't enforced |

`cant check` says which applies here and how to fix it ([Install](../getting-started/install.md#network-allow-lists-apparmor-and-docker)).
The design and its tests are in [NETWORK-ALLOWLIST.md](https://github.com/cantainer/cantainer/blob/main/design/NETWORK-ALLOWLIST.md).

Hosts only you know join a can's list for one run:

- `cant run --allow-host grafana.corp.com:3000 CAN` (repeatable);
- a variable the label names in `allow_env` (`GRAFANA_URL`, `GITHUB_HOST`): its URL's host;
- a URL argument, when the label says `[args] operands = "url"`
  (`cant run mcp-remote.can https://mcp.example.com/mcp` allows that host).

These may be private hosts or IP addresses; a service on your own machine also needs
`--allow-loopback` (`cant run --allow-loopback --allow-host localhost:3000 CAN`).

**Behind a proxy.** Set your proxy as usual and `cant` sends the can's allowed connections
through it: `HTTPS_PROXY=http://user:pass@proxy.corp:8080`, or
`ALL_PROXY=socks5h://proxy.corp:1080`. Hosts in your `NO_PROXY` are reached directly. Passwords
never appear in `cant`'s messages; `cant run --explain` shows the proxy (`upstream:`). Cloud metadata addresses are always refused. `cant run --explain` shows
every host and where it came from, and a refusal says how to allow the host.

## Limitations today

- **`cant push` doesn't sign**; cosign does (`cosign sign`, version 3).
- **Where user namespaces don't work** (or mounts in them are refused, as Docker's AppArmor
  profile does), a dynamic can's program starts through the can's loader, as before `cant`
  0.0.35. There:
  - `/proc/self/exe` is the loader, so programs that look for files next to themselves or
    check their own name misbehave: Ubuntu 26.04's uutils `cat`, or a program that loads
    plugins from its own directory, unless its can puts them beside the loader too
    (`beside_loader`, as `qwen3-0.6b` does for llama.cpp's CPU code, `cant` 0.0.36);
  - a helper the program starts from the can (git's `git-remote-https`) fails with
    "Permission denied".

  A can that needs its own `/proc/self/exe` says so (`own_exe`) and is refused there, with the
  fix. Elsewhere (Fedora, Debian, Ubuntu with Cantainer's `.deb` or `cant setup apparmor`), the
  program starts itself: `cant run --explain` shows which (`start:`). In Docker with
  `cant-seccomp.json` (0.0.54 or later) it starts itself too where the host has no AppArmor
  (Docker Desktop, OrbStack); on Ubuntu hosts `docker-default` refuses mounts, so cans start
  through the loader.
- **Programs of this machine** (`cant` 0.0.54). A can whose label names a program outside the
  can in `exec` (`mcp-server-git` runs your `git`) runs it with this machine's loader and
  libraries, which `cant` grants, as it does for a plain cant. Such a can starts through its
  loader (`/proc/self/exe` is then the loader), since starting it directly would give that
  program the can's loader; one that also needs its own `/proc/self/exe` (`own_exe`) is
  refused. The program runs inside the can's sandbox, with only the can's rights. `cant` 0.0.53
  and earlier deny it its libraries, so it fails to start.
- **Linux (x86_64, aarch64) and macOS on Apple silicon** (experimental). A can's libraries come
  from the machine it was packed on, so pack on each architecture and `cant merge` the builds;
  one tag then serves both, and `cant pull` and `cant run` pick this machine's. On a Mac,
  `cant pack` makes a `darwin/arm64` can of a program you built or installed (macOS's own
  programs can't be packed); public cans have Linux builds only for now
  ([Requirements](../getting-started/requirements.md#macos-experimental)).
  `cant audit` (known vulnerabilities, closure age) isn't there yet.
- **Licenses:** packing GPL or LGPL programs (which includes glibc) and publishing the cans makes
  you a distributor. Publish the sources too. `cant` will help with this (design: [CANS.md](https://github.com/cantainer/cantainer/blob/main/design/CANS.md) §8);
  today it doesn't.

## Official cans

[cantainer/cans](https://github.com/cantainer/cans) builds MCP servers from Canfiles, tests them
on amd64 and arm64, and publishes them to `ghcr.io/cantainer/<name>`, signed by its build
workflow ([MCP servers in a can](../mcp/index.md)). The packages are public; the recipes are
too, and `cant build` makes the identical can from one. [Can Hub](https://cantainer.github.io/cans/) lists them, each with
its permissions, versions and platforms, its signer, and the commands to approve and run it.
