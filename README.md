# Cantainer

![Cantainer. By default, you can't. Run native executables in lightweight, locked-down capsules with explicitly declared permissions: cant run cat notes.txt reaches notes.txt, and nothing in /etc, /home, /proc, /sys or the network.](misc/banner.png)

[![CI](https://github.com/cantainer/cantainer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cantainer/cantainer/actions/workflows/ci.yml)
[![codecov](https://codecov.io/github/cantainer/cantainer/graph/badge.svg?token=5LIS944P4C)](https://codecov.io/github/cantainer/cantainer)
[![crates.io](https://img.shields.io/crates/v/cantainer.svg)](https://crates.io/crates/cantainer)
[![Downloads](https://img.shields.io/crates/d/cantainer.svg)](https://crates.io/crates/cantainer)
[![License: MIT OR Apache-2.0](https://img.shields.io/crates/l/cantainer.svg)](#license)
[![Linux ≥ 6.2](https://img.shields.io/badge/linux-%E2%89%A5%206.2-blue)](#install)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org)
[![Status: experimental](https://img.shields.io/badge/status-experimental-red)](SECURITY.md)

**By default, you can't.**

Cantainer runs every executable as a lightweight capsule called a *cant*. A cant can touch only
what its manifest declares and the files you name on its command line. The kernel enforces this
with Landlock and seccomp. Cants run like ordinary commands, with about a millisecond of extra
startup, and need no root.

There is no cantainerd. No daemon. You cant.

**New: MCP servers in a can.** Most MCP servers start as `npx -y some-server`: whatever npm
resolves that day, running with all your rights, including your SSH keys, cloud credentials and
the network. A **can** packs the server, its runtime and the permissions it runs with into one
pinned, reproducible artifact, and the kernel enforces those permissions. The memory server
from the official MCP servers, as a can, has no network and can write only its own data
directory. A server that needs the network, GitHub's or Brave Search's, gets the network and
none of your files, and a label can name the hosts it may talk to: `cant` already limits it
to their ports, and limiting it to the hosts themselves is being built now (a private network
namespace whose only way out is a filtering proxy). See
[MCP servers in a can](#mcp-servers-in-a-can) and [the network](#the-network-what-a-server-may-reach).
Experimental.

```console
$ cant run cat ~/.ssh/id_rsa
cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...

$ cant run cat notes.txt
meeting notes

$ cant run curl https://example.com
curl: (6) Could not resolve host: example.com

$ cant run vim notes.txt       # vim works normally, but can write only notes.txt
```

> **Status: experimental.** Cantainer is a young, unaudited security tool. Read
> [SECURITY.md](SECURITY.md) for the threat model and known limitations before relying on it.

## Why

On a normal Linux system every program you run can read your SSH keys, talk to the network and
start any other program. That matters more now that AI agents run tools on our behalf. Cantainer
makes the **executable** the unit of isolation:

- **The command line is the permission.** `cant run vim notes.txt` grants vim `notes.txt`. There
  are no prompts and no `allow *`.
- **Unmodified native binaries.** No images to build and nothing to recompile.
- **Rights only shrink.** A cant that runs another cant can only pass on rights it holds, and the
  kernel enforces the intersection.
- **Secrets stay out of reach.** Credentials such as `~/.ssh`, `~/.aws` and `~/.gnupg` can't be
  granted by a manifest or a command-line argument, only by an explicit `--grant`.

For agents there is a ready-made shell, `agent-sh`: it works in the current directory, has no
network, and runs `git`, `cargo`, `rg` and friends as cants. See [docs/AGENTS.md](docs/AGENTS.md).

The long-term goal is a Linux system with no shared userland, where every command is a cant. See
[docs/VISION.md](docs/VISION.md).

## Cans: tools that carry their permissions

<p align="center">
  <img src="misc/can.png" width="360" alt="A can labelled cantainer, grep 3.11: program + libc + ld.so, manifest + SBOM. MAY: read (args only); not net; not ~/.ssh. sha256:71e5b8...">
</p>

A **can** is a cant you can hand to someone else. It holds one program, its libraries (libc and the
ELF loader included), its manifest and an SBOM, packed as an OCI artifact. Push it to any OCI
registry (GitHub's, Docker Hub, your own). Pull it on any Linux distribution of the same
architecture, and it runs on its own libraries, with the same permissions enforced by the kernel.

```console
$ cant pack grep                                 # grep + libraries + manifest + SBOM
packed grep 0.1.0 into grep.can: 5 files, 3.4 MB, manifest sha256:e67f76…
$ cant push grep.can ghcr.io/you/grep:3.11
$ cant pull ghcr.io/you/grep:3.11                # elsewhere: Ubuntu, Fedora, …
$ cant run ghcr.io/you/grep:3.11 TODO notes.txt
```

Distributing command-line tools is mostly a solved problem. What cans add is that **what a tool
may do travels with it**: a machine-readable label that the kernel enforces. A person, an agent
or a company policy can read it before the tool runs. The first target is AI agents and the
tools they install for themselves, starting with MCP servers, which today run unsigned with all
your rights.

### MCP servers in a can

An MCP server is a program your AI agent starts and talks to. The usual setup runs it with your
full rights and fetches it fresh from npm:

| | `npx -y @modelcontextprotocol/server-memory` | `cant run ghcr.io/cantainer/server-memory:2.2.1` |
|---|---|---|
| **What runs** | whatever npm resolves at that moment | Node 24.22.3, 7 npm packages and Debian's `libc`, each pinned by hash; the same can, byte for byte, wherever it's built |
| **Your files** | everything you can read: `~/.ssh`, `~/.aws`, browser profiles, other projects | one directory, `~/.local/share/mcp-memory` |
| **Network** | unrestricted | none |
| **What's inside** | `node_modules` you didn't look at | an SBOM: every file, every package with its license |
| **Who enforces it** | nobody | the kernel (Landlock and seccomp), with no daemon and no root |

Pull it from the registry and add it to your agent:

```console
$ cant pull ghcr.io/cantainer/server-memory:2.2.1     # this machine's build (amd64 or arm64), every file checked
pulled server-memory 2.2.1 from ghcr.io/cantainer/server-memory:2.2.1 (sha256:…): 676 blobs downloaded, 114.9 MB
$ cant inspect ghcr.io/cantainer/server-memory:2.2.1  # read its label first: no network, one data directory
$ claude mcp add memory -- cant run ghcr.io/cantainer/server-memory:2.2.1
```

Any MCP client works the same way:

```json
{ "mcpServers": { "memory": {
    "command": "cant",
    "args": ["run", "ghcr.io/cantainer/server-memory:2.2.1"]
} } }
```

The server works as usual, but it can't read your keys, reach the network or start other
programs, whatever its dependencies try. The filesystem server gets only the directories you
name: `cant run ghcr.io/cantainer/server-filesystem:2.4.1 ~/notes ~/project`.

> **For now:** cans aren't signed yet, so `cant run` uses a can from a registry only after you
> `cant pull` it yourself, and the official cans at `ghcr.io/cantainer` stay private until
> signing is in place. Until then, build the same can from its recipe in
> [cantainer/cans](https://github.com/cantainer/cans), which gives the identical digest:
>
> ```console
> $ git clone https://github.com/cantainer/cans && cd cans
> $ cant build recipes/server-memory/Canfile
> $ claude mcp add memory -- cant run "$PWD/server-memory.can"
> ```

Sixteen servers are packed and tested this way in CI, on amd64 and arm64: the official memory,
filesystem, sequential-thinking, fetch and time servers, and GitHub's, Grafana's, HashiCorp's
Terraform, Kubernetes, Context7, Brave Search, Exa, Firecrawl, Notion, Supabase and
`mcp-remote` (a bridge to hosted MCP servers). Their recipes are in
[cantainer/cans](https://github.com/cantainer/cans). See also [docs/AGENTS.md](docs/AGENTS.md).

### The network: what a server may reach

Most useful MCP servers talk to one API: GitHub's server to `api.github.com`, Brave Search's to
`api.search.brave.com`. The API key you give them is only as safe as the hosts they can reach,
so a can's label says which:

```toml
[capabilities]
network = { allow = ["api.github.com"] }      # or false (none), or true (any host)
```

| | Where user namespaces work (Fedora, Debian, Ubuntu with the `.deb`, Docker with `cant-seccomp.json`) | Elsewhere (e.g. Ubuntu ≥ 24.04 with `cant` from cargo or Homebrew, Docker's default profile) |
|---|---|---|
| `network = false` | no IP sockets at all (seccomp, Landlock) | the same |
| `network = { allow = [...] }` | only the listed **hosts**: the server runs in its own network namespace with only loopback, and a proxy outside lets through `CONNECT api.github.com:443` and nothing else, before any DNS lookup | TCP connects only to the listed **ports**, to any host, with a warning that says why hosts aren't enforced |
| Your files | none | none |

The design was tested first, not assumed ([docs/NETWORK-ALLOWLIST.md](docs/NETWORK-ALLOWLIST.md)
§10): on Ubuntu, Fedora and Debian, with real kernels, all 12 networked servers above reached
their APIs through the proxy by name; anything else was refused, and a program that ignores the
proxy fails at once. It adds well under a millisecond to a launch.

`cant run --explain` shows exactly what is enforced for a can, never more, and `cant check`
says whether this system can make the namespace host limits need, and if not, how to fix it. On
Ubuntu 24.04 and later that takes an AppArmor profile for the `cant` binary: the `.deb` installs
and loads it for `/usr/bin/cant`; for a copy in another directory only root can write (often
`/usr/local/bin`), run `sudo /usr/local/bin/cant setup apparmor` (`--print` shows it first).
A `cant` in a directory anyone but root can write (`cargo install`, Homebrew) can't safely get
one: anything that can replace the binary would get its rights, so `cant` refuses. In Docker, start the container with `--security-opt
seccomp=cant-seccomp.json` (a release file, in the packages as
`/usr/share/cantainer/cant-seccomp.json`, and in [`dist/`](dist/cant-seccomp.json)): Docker's
default profile plus a user and network namespace, nothing more. Don't add
`apparmor=unconfined` (it brings Ubuntu's restriction back), `seccomp=unconfined`, `SYS_ADMIN`
or `--privileged`.

Hosts only you know join a can's list for one run: `cant run --allow-host grafana.corp.com
mcp-grafana.can`, a variable the can names (`GRAFANA_URL`, `GITHUB_HOST`), or a URL on the
command line (`cant run mcp-remote.can https://mcp.example.com/mcp` allows that host). These
may be private hosts or IP addresses; services on your own machine need `--allow-loopback` as
well. `--explain` shows every host and where it came from.

The published cans still say `network = true`; they get their allow lists with cant 0.0.20, so
that no label claims more than `cant` enforces.

### Building cans from recipes: `cant build`

A **Canfile** is a can's recipe: where the program comes from, pinned by hash, and what it may
do. `cant build` turns it into a can, for Node MCP servers (`npm` packages) and native release
binaries ([docs/CANFILE.md](docs/CANFILE.md); experimental):

```toml
# recipes/server-memory/Canfile (top part; `cant build --lock` writes the lock below it)
canfile_version = 0
name = "server-memory"
version = "2.2.1"
description = "MCP knowledge-graph memory server (stdio)"

[build]
runtime = "node@24.22.3"
npm = "@modelcontextprotocol/server-memory@2.2.1"
run = "dist/index.js"
license = "https://raw.githubusercontent.com/modelcontextprotocol/servers/b502fd9…/LICENSE"

[capabilities]          # the label: no network, one data directory
network = false
fs.ensure_dirs = ["~/.local/share/mcp-memory"]

[env]
set = { MEMORY_FILE_PATH = "~/.local/share/mcp-memory/memory.jsonl" }
```

```console
$ cant build --lock Canfile    # pins Node for amd64/arm64 and the 7 npm packages
$ cant build Canfile           # 728 files, 115 MB; the same digest wherever it's built
$ cant run ./server-memory.can # the MCP server on stdio: no network, no ~/.ssh
```

Unlike a Dockerfile there are no build steps: a preset knows how to stage each runtime, every
input is pinned, npm runs inside a cant with no network, and the label at the top of the file is
what the kernel enforces. Recipes live in [cantainer/cans](https://github.com/cantainer/cans).
`cant merge` joins the amd64 and arm64 builds into one can.

| | |
|---|---|
| **Works today** (0.0.11, experimental) | `cant pack`, running local cans, `cant push`/`cant pull` with any OCI registry (concurrent, resumable, with progress), per-file deduplication (libc is stored and downloaded once), an SBOM per can. `cant merge`: one can for amd64 and arm64. `cant build`: cans from Canfiles, Node MCP servers and native binaries, with system libraries from pinned Debian packages, so a Canfile builds to the same can on any distribution (CI checks Ubuntu against Fedora). [cantainer/cans](https://github.com/cantainer/cans) builds `server-memory` and `server-filesystem` for amd64 and arm64 and publishes them to `ghcr.io/cantainer` (private until signed). |
| **Next** | MCP server cans built and published by CI in [cantainer/cans](https://github.com/cantainer/cans); Sigstore signatures with the publisher's identity; a plain-language approval prompt on first run, showing only the difference when an update asks for more; `--approve-if-within POLICY`, so agents can install tools within limits you set; `cant audit` for known vulnerabilities; Python MCP servers; sources for GPL programs. |
| **Not yet** | Cans aren't signed, so a can from a registry runs only after you `cant pull` it yourself. The official cans at `ghcr.io/cantainer` are private until they're signed. |

[docs/USING-CANS.md](docs/USING-CANS.md) is the guide, and [docs/CANS.md](docs/CANS.md) the
design. The format is an open specification versioned on its own, so other runtimes and agent
vendors can adopt it: [spec/can-format.md](spec/can-format.md).

## Install

Cantainer runs on **Linux ≥ 6.2** (≥ 6.7 for Landlock network rules), x86_64 or aarch64. The
package is called **`cantainer`**; the command it installs is **`cant`**. Packages, the APT/RPM
repositories and the Homebrew tap start with version 0.0.2.

| You use | Install with |
|---|---|
| Debian, Ubuntu (`apt-get` / `apt`) | [APT repository](#debian-and-ubuntu-apt) → `sudo apt-get install cantainer` |
| Homebrew (on Linux or WSL) | `brew install cantainer/tap/cantainer` |
| Fedora, RHEL, openSUSE | [RPM repository](#fedora-rhel-opensuse-rpm) → `sudo dnf install cantainer` |
| Arch Linux | `cantainer-bin` on the AUR (coming soon) |
| Rust's cargo | `cargo binstall cantainer` (prebuilt) or `cargo install cantainer` |
| Anything else | [static binary](#static-binary) |

Every channel installs the same static binary, built and signed by the
[release workflow](docs/RELEASING.md), with shell completions and man pages (except cargo).
On Ubuntu 24.04 and later, prefer the `.deb`: it also loads the AppArmor profile network allow
lists need (see [The network](#the-network-what-a-server-may-reach)); `cant check` says whether they are enforced.

### Debian and Ubuntu (APT)

Debian 11+ and Ubuntu 20.04+. Add the repository and its signing key once:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/cantainer.asc https://cantainer.github.io/packages/signing-key.asc
echo "deb [signed-by=/etc/apt/keyrings/cantainer.asc] https://cantainer.github.io/packages/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/cantainer.list
```

Then install, and later update, like any other package:

```sh
sudo apt-get update && sudo apt-get install cantainer     # install
sudo apt-get update && sudo apt-get install --only-upgrade cantainer   # update
sudo apt-get remove cantainer                             # remove
```

The key's fingerprint is `93B1 11A2 5A48 73A3 2AFA  EF6D DEC0 3DB8 3F0D 540B`
(`gpg --show-keys /etc/apt/keyrings/cantainer.asc`).

### Homebrew

On Linux (including WSL), with [Homebrew](https://brew.sh):

```sh
brew install cantainer/tap/cantainer    # install (adds the cantainer/tap tap)
brew upgrade cantainer                  # update
brew uninstall cantainer                # remove
```

**macOS:** cants need a Linux kernel, so the formula is Linux-only and `brew install` refuses on
a Mac. Use Cantainer inside a Linux VM: see [macOS (via Lima)](#macos-via-lima).

### Fedora, RHEL, openSUSE (RPM)

```sh
sudo curl -fsSLo /etc/yum.repos.d/cantainer.repo https://cantainer.github.io/packages/rpm/cantainer.repo
sudo dnf install cantainer          # update: sudo dnf upgrade cantainer
```

openSUSE: `sudo zypper addrepo https://cantainer.github.io/packages/rpm/cantainer.repo`, then
`sudo zypper install cantainer`. Packages and repository metadata are signed with the same key.

### Static binary

Download `cant-vX.Y.Z-<arch>-unknown-linux-musl.tar.gz` from the
[releases](https://github.com/cantainer/cantainer/releases), check it against `SHA256SUMS`
(signed as `SHA256SUMS.asc` with the [package key](packaging/signing-key.asc)), and put `cant`
on your `PATH`. It has no dependencies.

### Check it works

```sh
cant check                          # can this kernel sandbox cants?
cant list                           # the cants you can run by name
```

## Quickstart

### Linux (kernel ≥ 6.2; ≥ 6.7 for Landlock network rules)

Or build from source:

```sh
git clone https://github.com/cantainer/cantainer && cd cantainer
cargo build --release
./target/release/cant check          # can this kernel sandbox cants?
echo "meeting notes" > notes.txt
./target/release/cant run cat notes.txt
```

`cant run NAME` uses `~/.config/cantainer/cants/NAME.toml`, then
`/etc/cantainer/cants/NAME.toml`, then the manifest built into `cant`. To customize one:

```sh
mkdir -p ~/.config/cantainer/cants && cant show git > ~/.config/cantainer/cants/git.toml
```

### macOS (via Lima)

Cants need a Linux kernel. The workspace compiles on macOS, so you can edit and run
`cargo check` natively; build and test inside a Lima VM:

```sh
brew install lima                                  # Lima >= 2.0
limactl start --name=cantainer dev/lima.yaml       # Ubuntu 24.04, Linux 6.8, Rust, vim, curl
limactl shell cantainer
cd /Users/$USER/path/to/cantainer                  # your Mac home is mounted at the same path
cargo run -p cantainer -- check
cargo test --workspace
```

Inside the VM, build output goes to `~/cantainer-target` (set by the VM's `~/.profile`), so it
doesn't mix with macOS builds in `target/`.

### Dev container

Open the repository in VS Code with Dev Containers, or in GitHub Codespaces. The container needs
a host kernel with Landlock. OrbStack, Docker Desktop and Lima all qualify on macOS. See
[`dev/README.md`](dev/README.md).

## Usage

```
Running
  cant run [--explain] [--grant PATH[:ACCESS]]... <CANT> [ARGS]...
  cant inspect <CANT>         manifest, program, sha256 digest, capabilities
  cant show <CANT>            print the manifest (to copy and customize)
  cant new <PROGRAM>          write a deny-everything manifest for a program to fill in
  cant list                   cants you can run by name, and where each comes from
  cant check                  does this kernel support sandboxing?
  cant completions <SHELL>    shell completions (packages install them, and man pages)

Cans (experimental, unsigned)
  cant pack <CANT> [-o DIR]   the program, its libraries (libc and loader too), manifest, SBOM
  cant push DIR HOST/NAME:TAG upload a can to an OCI registry (CANT_REGISTRY_USER/_TOKEN)
  cant pull HOST/NAME:TAG     download and install a can

What watched cants changed
  cant verify [DIR]           unresolved changes to files that run code later (exit 1 if any)
  cant diff|revert|keep <ID>  review, undo or accept a change
  cant log [DIR]              sessions with changes
```

- `--explain` prints the effective policy (every granted path and why) and exits without running.
- `--grant PATH[:r|rw|rx|rwx]` adds a grant. It is the only way to reach a protected path.
- `CANT` is a name, a path to a manifest, a can directory (`./grep.can`) or a pulled can
  (`ghcr.io/you/grep:3.11`).
- `cant` exits with 125 when it refuses or fails. Otherwise the exit status is the program's own.

A manifest declares what a cant may do. Here is the built-in `cat` (`cant show cat`):

```toml
manifest_version = 1
name = "cat"
version = "0.1.0"
description = "Concatenate files to standard output"

[entrypoint]
path = "cat"

[args]
operands = "r"        # non-option arguments are files to read

[env]
pass = ["LANG", "LC_*"]
```

The format is documented in [docs/MANIFEST.md](docs/MANIFEST.md).

### Built-in cants

`cant list` shows them; `cant show NAME` prints one. Sources:
[`crates/cantainer/cants/`](crates/cantainer/cants).

| Cant | May touch |
|---|---|
| `cat`, `head`, `tail`, `wc`, `diff` | the files you name, read-only |
| `sed`, `jq` | the files you name, read-only (the script or filter isn't a file); no `sed -i` |
| `grep`, `rg`, `find`, `ls`, `tree` | the current directory and the paths you name, read-only; `find` can't `-delete` or `-exec` |
| `vim` | the files you name, read-write |
| `git` | the current directory, read-write; no network. Changes to hooks and config are reported (`cant diff`, `cant revert`). `git config` doesn't work yet (see below) |
| `cargo` | the current directory (read; write everything but `.git`, `.envrc` and editor settings; run build scripts and tests), the Rust toolchain, `~/.cargo/registry` (read-only); no network |
| `cargo-net` | the same, plus the network: use it for `cargo fetch` |
| `agent-sh` | a shell for AI agents: the current directory, no network, the tools above (except `vim`, `curl`) as cants |
| `curl` | nothing: no network (files named with `-o` are writable) |
| `curl-net` | the network; writes only files named with `-o`, `-c` or `-D` |

**Known limitation:** `git config`, and other git commands that rewrite `.git/config` (`remote
add`, `branch --set-upstream-to`), fail in the `git` cant with "chmod on .git/config.lock failed:
Operation not permitted": git sets the lock file's permissions by path, which the sandbox
refuses. Run them outside a cant for now.

None of them can read protected paths such as `~/.ssh`. Cants that read the current directory
refuse to start in a directory that contains one, such as your home directory.

## How it works

`cant` reads the manifest and builds a policy. The policy contains the executable, its ELF
interpreter and shared libraries (found without running anything), a small runtime base, the
manifest's paths and the files named on the command line. Then `cant`:

1. applies a Landlock ruleset that denies all filesystem access (and TCP, when the network is off)
   except those grants;
2. installs seccomp filters. They refuse sockets the policy doesn't allow, path-based metadata
   changes, namespace creation, `ptrace`, `io_uring`, `bpf`, terminal injection, and other rarely
   needed kernel interfaces;
3. `exec`s the program.

No process stays behind, so exit codes, signals, job control and the terminal behave exactly as
without `cant`. There is one exception. Cants that may write the project directory (`git`,
`cargo`, `agent-sh`) are **watched**: `cant` stays as a small supervisor, compares the files that
other tools later run code from (git hooks, `.git/config`, `.envrc`, `.vscode`) before and after
the run, and reports any change with a session ID you can `cant diff` or `cant revert`. Exit
codes and signals still pass through. See [docs/AGENTS.md](docs/AGENTS.md#noticing-planted-files-sessions).

A **can** runs through its own bundled loader, with `--library-path` pointing at its own libraries,
so nothing from the host's libraries is used or granted.

The details and the rejected alternatives are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Startup overhead

`benches/startup.sh` runs `cat notes.txt` and `cant run cat notes.txt` 1000 times each with
hyperfine (release build, 50 warm-up runs):

| Command | Mean | Min | Max |
|:---|---:|---:|---:|
| `cat notes.txt` | 0.71 ms ± 0.26 | 0.52 ms | 3.86 ms |
| `cant run cat notes.txt` | 2.13 ms ± 0.53 | 1.79 ms | 5.97 ms |

So the overhead is about **1.4 ms** per launch. Measured on 2026-11-12 in a dev container on an
Azure VM (Intel Xeon Platinum 8370C, Linux 6.8). It covers manifest parsing, library resolution,
building the Landlock and seccomp rules, and the extra `execve`. Run the script on your own
machine; the numbers vary with hardware and kernel.

Watched cants cost more, because `cant` plans the launch twice (supervisor and child) and
snapshots the project's hooks and config before and after. On the same machine on 2026-11-16,
`cant run git status` took about 8 ms and `cant run agent-sh -c true` about 12 ms (release build,
mean of 50 runs).

## Demo recording

`demo/demo.tape` renders the demo above as a GIF with [vhs](https://github.com/charmbracelet/vhs):

```sh
cargo build --release && PATH="$PWD/target/release:$PATH" vhs demo/demo.tape
```

The GIF isn't committed yet.

## How it compares

These tools solve different problems, and several are excellent at theirs.

| | Unit | Isolation | Needs | Programs | Distribution |
|---|---|---|---|---|---|
| **Cantainer** | one executable | Landlock + seccomp, per-file grants from the command line | Linux ≥ 6.2, no root, no daemon | unmodified native binaries | cans in OCI registries, one blob per file, permissions attached (experimental) |
| **Docker / OCI containers** | a whole environment (image) | namespaces, cgroups, seccomp | a daemon (or rootless setup), images | anything in the image | images in OCI registries, tar layers |
| **Flatpak** | a desktop application | bubblewrap namespaces, portals | runtimes, app packaging | apps built for Flatpak | OSTree repositories (Flathub) |
| **bubblewrap** | whatever you configure | namespaces, bind mounts, seccomp | unprivileged user namespaces (or setuid) | unmodified native binaries | none |
| **Nix** | a package and its closure | none at runtime (build sandbox only) | the Nix store | packages built with Nix | binary caches |
| **pkgx** | a tool and its dependencies | none at runtime | the pkgx runtime | packaged tools | pkgx's package servers |
| **WASI** | a WebAssembly module | capability-based by construction | a Wasm runtime | programs recompiled to Wasm | varies (OCI artifacts possible) |

Honest differences:

- **Docker** isolates far more (process tree, network stack, resource limits) and is the right
  tool for services and reproducible environments. Cantainer doesn't build or ship images; it
  confines one command on the host you already have.
- **Flatpak** targets desktop apps, with portals for user-mediated access. Cantainer has no
  portals; the command line plays that role, which suits command-line tools.
- **bubblewrap** is a flexible, mature low-level sandbox. Cantainer is narrower: a declarative
  manifest, the powerbox, protected paths and attenuation, without user namespaces. bubblewrap can
  hide paths entirely, which Landlock can't (a cant can still `stat` paths it can't open).
- **Nix** and **pkgx** are mature at distribution and dependency closure. Cans (experimental)
  also ship a program with its closure, but per executable, with its permissions attached, and as
  plain OCI artifacts. Unlike Nix, they don't rebuild or relocate anything; unlike either, they
  aren't a package manager. Neither Nix nor pkgx sandboxes programs at runtime.
- **Docker images** and cans both live in OCI registries. An image is an environment made of tar
  layers. A can is one executable plus the files it needs, stored one blob per file, so shared
  files such as libc are stored and downloaded once.
- **WASI** offers stronger, cleaner capability semantics, but programs must be compiled for it.
  Cantainer runs the binaries you already have, so it inherits Linux's larger attack surface.

## Repository layout

```
crates/cantainer       the `cant` CLI (published as `cantainer`)
crates/cantainer/cants built-in manifests
crates/cant-manifest   manifest types and validation
crates/cant-policy     capability model, powerbox, protected paths, attenuation
crates/cant-launch     ELF resolution, Landlock, seccomp, exec
crates/cant-store      content digests and the verified content-addressed store
crates/cant-pack       cans: format, packing, installing
crates/cant-registry   cans: push and pull through OCI registries
crates/cantainer/src/build  `cant build`: Canfiles, presets, staging (Linux)
docs/                  VISION, ARCHITECTURE, MANIFEST, AGENTS, USING-CANS, CANS, CANFILE,
                       MCP-RUNTIMES, PLAN-MCP-CANS, RELEASING
spec/can-format.md     the open can format specification
benches/startup.sh     startup benchmark
dev/                   Lima VM config, kernel check, release script, local OCI registry,
                       cross-distribution can test
packaging/             release tarball, .deb/.rpm, APT/RPM repos, Homebrew, AUR; signing key
demo/demo.tape         README demo recording
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any
contribution you submit for inclusion is dual-licensed as above, without additional terms.
