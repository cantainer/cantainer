# Using cans

A **can** is a cant you can hand to someone else. It holds one program, the libraries it needs
(libc and the ELF loader included), its manifest, which says what the program may do, and an
SBOM, packed as one OCI artifact. You can push it to any OCI registry. It runs on any Linux
distribution of the same architecture, and the kernel enforces the same manifest there as on
the machine where it was packed.

What's new is that the permissions travel with the program. A person, an agent or a company
policy can read what a can may do before it runs, and the kernel holds it to that.

> **Status: experimental.** `cant pull` checks a can's signature against your
> [trust policy](#trust-policy), and a can from a registry runs only after you pulled it. There
> is no approval prompt yet: a signature says who published a can, not that it's safe, so check
> what it may do (`cant inspect`) before you run it. [SECURITY.md](../SECURITY.md) has the
> details.

The design is in [CANS.md](CANS.md). The file format is an open specification, versioned on its
own so that other runtimes can adopt it: [spec/can-format.md](../spec/can-format.md).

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
$ cant pull ghcr.io/you/grep:3.11
pulled grep 0.1.0 from ghcr.io/you/grep:3.11 (sha256:71e5b8…): 7 blobs downloaded, 0 already here
signature: signed by key sha256:3dccdb…, logged 2026-12-06 14:22 UTC; accepted by entry ghcr.io/you/* in ~/.config/cantainer/policy.toml
$ cant run ghcr.io/you/grep:3.11 TODO notes.txt
```

Everything that applies to a cant applies to a can. The files named on the command line are its
grants, protected paths such as `~/.ssh` are refused, and nested cants only lose rights.

## Commands

| Command | What it does |
|---|---|
| `cant pack CANT [-o DIR]` | Makes a can from a cant (a built-in name, or a manifest path). The output is an OCI image layout directory (`NAME.can/`). |
| `cant run ./NAME.can ARGS...` | Installs the can into the store, if it isn't there yet, and runs it. |
| `cant merge A.can B.can … -o DIR` | Combines builds of one can for different architectures (each made by `cant pack` on that architecture) into one can. Refused unless every build has the same name, version and manifest, so the can declares the same rights everywhere. |
| `cant push DIR HOST/NAME:TAG [--tag TAG]...` | Uploads a can to a registry. Only blobs the registry doesn't have are sent. Each `--tag` points another tag of the same repository at the same can, one request each (`ghcr.io/you/grep:3.11 --tag 3 --tag latest`). |
| `cant pull HOST/NAME:TAG` | Checks the can's signature against your [trust policy](#trust-policy), then downloads the can and installs it. Only the files missing from your store are downloaded. `HOST/NAME@sha256:…` pins a digest. |
| `cant run HOST/NAME:TAG ARGS...` | Runs a can you pulled, if your trust policy still accepts its signature. |
| `canx REF ARGS...` | The same, by its reference or a short name (below). |
| `cant inspect ./NAME.can` or `cant inspect HOST/NAME:TAG` | Shows the manifest, who signed it, the program and its digest, the bundled loader, and the capabilities. |

A registry reference must start with a registry host (`ghcr.io/…`, `localhost:5000/…`), so it
can't be mistaken for a cant name or a file. Registries on `localhost` use plain HTTP; all others
need HTTPS.

### `canx`

`canx` is `cant` installed under a second name (a symlink; `cant x` is the same command). It
runs published cans: `canx [OPTIONS] REF [ARGS...]`, with `cant run`'s options (`--explain`,
`--grant`, `--allow-host`, `--allow-loopback`).

- **Short names** are cans in `ghcr.io/cantainer`: `canx server-memory` is
  `ghcr.io/cantainer/server-memory:latest`, `canx server-memory:2.2.1` and
  `canx server-memory@sha256:…` pin a version or a digest. That one namespace is built in; no
  setting points short names elsewhere. Any other registry takes a full reference. A plain name
  is always a short name: `canx cat` means `ghcr.io/cantainer/cat`, never the built-in `cat`
  cant (that's `cant run cat`), and local `./x.can` cans are `cant run`'s too.
- **Pull first, for now.** `canx` runs only what `cant pull` put in your store, like
  `cant run`. Pulling on demand comes with the approval prompt ([plan](PLAN-MCP-CANS.md),
  Phase 11).
- **It fails closed.** Where a can's allow list can't be enforced (no user namespaces: see
  [the network](#the-network)), `cant run` warns and limits the can to the list's ports; `canx`
  refuses, and says why. `--allow-ports-only` runs it with ports only anyway.
- **Everything `canx` says goes to stderr**, so an MCP server's stdin and stdout carry only the
  protocol. Options go before `REF`; everything after it is the program's. The exit status is
  the program's, or 125 when `canx` refuses.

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
- **The policy is checked again on every run**, against what `cant pull` recorded (no network):
  remove an entry or change its signer, and the cans it accepted stop running until you pull them
  again. Cans pulled by `cant` 0.0.23 or earlier have no record: pull them again.
- **Sign by digest**, not by tag: a tag can point at another can by the time someone pulls it.
  `cant push` prints the command.

**Credentials** come from `CANT_REGISTRY_USER` and `CANT_REGISTRY_TOKEN`. Without them, `cant`
connects anonymously. For GitHub's registry, use your user name and a token with `read:packages`
to pull, or `write:packages` to push. In GitHub Actions, use `github.actor` and `GITHUB_TOKEN`.

## Packing your own

`cant pack` starts from a manifest (see [MANIFEST.md](MANIFEST.md)). It finds the program and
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
([CANFILE.md](CANFILE.md); experimental, Linux). A Canfile names the program's source pinned by
hash (an npm package on the official Node build, or a release archive) and the label:

| Command | What it does |
|---|---|
| `cant build --explain CANFILE` | Shows the can, its sources, the lock's state and the full label, with what the preset adds and why. Builds nothing; works on any OS. |
| `cant build --lock CANFILE` | Downloads the sources for every architecture, checks them against upstream's checksums, resolves npm dependencies (npm runs inside a cant with network, without `~`), and rewrites the lock at the end of the Canfile. |
| `cant build CANFILE [-o DIR]` | Builds for this machine from the pinned files only (cached under `~/.cache/cantainer/build`, hashed again on use), runs npm inside a cant with **no network**, strips the binaries and packs. |

- Builds of a Canfile committed in git are reproducible: the can's time is the Canfile's last
  commit, so the same Canfile gives the same digest **on the same OS image**: the system
  libraries a dynamic program needs (`libc`, `libstdc++`, …) are still copied from the build
  machine, and so is `strip`. Pinning them in the lock is planned (PLAN-MCP-CANS.md, 5.1).
  Outside git, `cant build` says it isn't reproducible.
- A stale lock (the top part changed after `--lock`) is refused, with what changed.
- `strip` (binutils) is needed on the build machine.
- `cant inspect` on a built can shows the preset that built it and what it added to the label;
  its SBOM names every npm package with its license, and the upstream digest of stripped files.
- Build each architecture on its own machine and `cant merge` the results.
- Recipes are in [cantainer/cans](https://github.com/cantainer/cans).

## Where things live

| Path | What |
|---|---|
| `~/.local/share/cantainer/store/` | Every file of every can, once, named by its SHA-256 and checked when stored |
| `~/.local/share/cantainer/cans/<digest>/` | An installed can: its manifest, tree, SBOM, and `root/` (hard links into the store) |
| `~/.local/share/cantainer/refs/` | Which installed can each pulled reference points at, and who signed it (`*.signature.json`) |
| `~/.local/share/cantainer/sigstore/` | Sigstore's trust root, from its TUF repository |
| `~/.config/cantainer/policy.toml` | Your [trust policy](#trust-policy) |

`$XDG_DATA_HOME` moves all of it. No cant can write there (it's a protected path). An installed
can whose program or loader changed is refused when it's opened.

Cans share files. libc and the loader are stored once, however many cans bundle them, and a pull
downloads only what's missing.

## How a can runs

`cant` runs the can's program through the can's **own** loader:

```
<root>/lib64/ld-linux-x86-64.so.2 --inhibit-cache --library-path <root>/usr/lib/x86_64-linux-gnu \
    --argv0 grep <root>/usr/bin/grep TODO notes.txt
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

`cant check` says which applies here and how to fix it ([INSTALL.md](INSTALL.md#network-allow-lists-apparmor-and-docker)).
The design and its tests are in [NETWORK-ALLOWLIST.md](NETWORK-ALLOWLIST.md).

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

- **No approval prompt yet.** A signature says who published a can. Planned next: a
  plain-language approval prompt on first run, one showing only what's new when an update asks
  for more, and `--approve-if-within POLICY` for agents. See [CANS.md](CANS.md) §5.
- **`cant push` doesn't sign**; cosign does (`cosign sign`, version 3).
- **`/proc/self/exe` is the loader.** Programs that check it refuse to run, for example Ubuntu
  26.04's coreutils (uutils `cat`, `head`, …). GNU coreutils (Ubuntu 24.04, Fedora) and static
  programs are fine.
- **Bundled helper programs.** When a can's program starts *another* program from the can (git's
  `git-remote-https`, for example), that helper uses the host's loader, which isn't granted, so
  it fails with "Permission denied". Most git commands are built in and work.
- **Linux only**, x86_64 and aarch64. A can's libraries come from the machine it was packed on,
  so pack on each architecture and `cant merge` the builds; one tag then serves both, and
  `cant pull` and `cant run` pick this machine's.
  `cant audit` (known vulnerabilities, closure age) isn't there yet.
- **Licenses:** packing GPL or LGPL programs (which includes glibc) and publishing the cans makes
  you a distributor. Publish the sources too. `cant` will help with this ([CANS.md](CANS.md) §8);
  today it doesn't.

## Official cans

[cantainer/cans](https://github.com/cantainer/cans) packs and publishes cans built from the
built-in cants to `ghcr.io/cantainer/<name>`, signed by its build workflow. They're **private**
until their sources are published alongside them.
