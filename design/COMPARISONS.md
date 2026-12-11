# Comparisons: fact sheet and sources

The source for `docs/comparisons/` (the published pages). Every claim on those pages about
another project comes from that project's own documentation, listed here with the version and
the date it was read. Claims about Cantainer come from its code and its 0.0.28 docs. When a
page changes, change this file in the same commit. The routine for keeping both current is in
`docs/comparisons/methodology.md` and `design/RELEASING.md`.

Last full review: **2026-12-11**, against **Cantainer 0.0.28**.

## How the examples were run

`scripts/docs/check-comparisons.sh` runs every side-by-side example and checks the outcome
(allowed or denied). For the review it ran with `COMPARE=1 CANS_DIR=~/cans` in the `cant-ubuntu`
VM: OrbStack on Apple silicon, 11 vCPUs, Ubuntu 26.04.1, Linux 7.2.12, Landlock ABI 9, user
namespaces available. The result was 36 passed and 0 failed. Without `COMPARE` it runs only
Cantainer's side, in docs-ci.

| Tool | Tested here | Latest upstream (read 2026-12-11) |
|---|---|---|
| Cantainer | 0.0.28 (release tarball, signature checked) | 0.0.28 |
| bubblewrap | 0.11.1 (Ubuntu package) | 0.13.1 |
| landrun | 0.1.15 (Ubuntu package) | 0.2.0 |
| Sandlock | 0.9.2 (`cargo install sandlock-cli`) | 0.9.2 (2026-11-22) |
| Firejail | 0.9.72 (Ubuntu package) | 0.9.82.2 |
| Anthropic sandbox-runtime (`srt`) | 0.0.83 (npm) | 0.0.83 (package.json on main) |
| Podman | 5.7.0 (Ubuntu package) | 6.2.1 |
| Docker Engine | 29.1.3 (Ubuntu package) | 29.10.1 (2026-11-24) |
| Node.js (npx) | 22.22.1, npm 9.2.0 | 26.15.0 LTS |
| uv (uvx) | 0.13.13 | 0.13.14 (2026-12-10) |
| Nix | 2.34.3 (Ubuntu package) | 2.36.0 |
| `@modelcontextprotocol/server-memory` | 2.2.1 (npx, and built as a can from cantainer/cans) | |

These were read but not run: Docker MCP Toolkit and Gateway (Docker Desktop 4.102.0), Guix,
Flatpak 1.18.6, Snap (snapd 2.78), AppImage (appimagetool 1.9.1), Whalebrew 0.5.0
(2024-08-02), nsjail 3.6, ToolHive 0.78.1 (2026-12-08), Wassette 0.8.1, Wasmtime, Apptainer
1.6.0, pkgx, Claude Code sandboxing, and the Codex CLI sandbox.

### Startup (one machine, one task)

The command is `cat notes.txt` under each tool, measured with hyperfine 1.19 in the VM above:
`--shell=none`, warm caches, image already pulled.
- Native tools: 300 runs each, after 20 warmup runs.
- srt, Podman and Docker: 30 runs each, after 3 warmup runs.

| Command | Mean |
|---|---|
| `cat` | 0.67 ms ± 0.10 |
| `cant run cat` | 1.54 ms ± 0.16 |
| landrun | 1.58 ms ± 0.18 |
| bwrap (`--unshare-all`) | 2.02 ms ± 0.48 |
| `sandlock run` | 2.99 ms ± 0.36 |
| firejail (`--noprofile --whitelist`) | 32.0 ms ± 2.1 |
| `podman run --rm` (alpine) | 74 ms ± 7 |
| `sudo docker run --rm` (alpine) | 150 ms ± 18 |
| `srt` | 163 ms ± 37 |

A separate run of 1000 runs gave `cat` 0.70 ms and `cant run cat` 1.4 ms. These numbers measure
different amounts of work: a container creates namespaces, cgroups and a rootfs, and srt starts
Node.js and its proxies. They show the order of magnitude on one machine; they are not a
benchmark of the projects. The earlier "about 1.4 ms of overhead" figure (README,
ARCHITECTURE.md) was measured at 0.0.1 on another machine.

## Cantainer 0.0.28 (ground truth)

Sources: `docs/security/index.md`, `docs/concepts/*`, `docs/reference/manifest.md`,
`docs/guides/using-cans.md`, `docs/canx.md`, `design/ARCHITECTURE.md` and `CHANGELOG.md`.

- **Architecture.** `cant` builds the policy, applies Landlock and seccomp to itself, and
  `exec`s the program. There is no daemon and no root. Two cases add more:
  - Watched cants (`git`, `cargo`, `agent-sh`) run under a supervisor that snapshots sensitive
    project files.
  - Cants with a host allow list run in a user and network namespace, behind `cant`'s
    `CONNECT` proxy.
- **Requirements.** Linux with Landlock ABI 3 (6.2) or later; otherwise `cant` refuses to run.
  - TCP port rules need ABI 4.
  - Signal and abstract-socket scoping need ABI 6 (6.12).
  - Pathname Unix-socket scoping needs ABI 9.
  - Supported on x86_64, aarch64 and riscv64. It builds on macOS but runs only on Linux.
- **Permissions.** A TOML manifest declares the program's rights:
  - fs ro/rw;
  - network (false, true, or an allow list);
  - `unix_sockets`;
  - exec targets (`cants`);
  - env pass/set.

  On top of the manifest:
  - Powerbox: files named on the command line are granted.
  - Protected paths (`~/.ssh`, `~/.aws`, `~/.gnupg` and others, which follow XDG) can't be
    granted by a manifest; only `--grant` grants them.
  - Attenuation: a cant started by another cant gets the intersection of their rights.
- **Filesystem.** Landlock, per file and directory. Metadata (`stat`) isn't hidden, and
  directories without a read grant can't be listed.
- **Network.**
  - With `network = false`, seccomp refuses IP sockets.
  - Allow lists are enforced by host where user namespaces work. Elsewhere they limit only the
    ports (Landlock ABI 4), and `cant` warns; `canx` refuses unless `--allow-ports-only`.
  - The proxy trusts the name in `CONNECT`.
  - UDP is not limited in ports-only mode.
- **Seccomp.** A deny list: io_uring, bpf, ptrace, namespace creation, TIOCSTI and others. An
  x32 guard.
- **Cans.** A program with its library closure and manifest, stored as an OCI artifact with one
  blob per file or bundle. The index covers several platforms.
  - `cant build` builds from Canfiles, with system libraries from pinned Debian packages. The
    same digest comes out on any distribution, checked in CI (`repro-*` jobs).
  - Presets: `node`, `python`, `binary`.
- **Signing.** `cant pull` verifies cosign 3 Sigstore bundles against a trust policy: keyless
  identity plus issuer, a key, or `signature = "none"`. There is no skip flag, and Rekor is
  required. The signer is recorded and checked again on every run.
- **Approval.** A registry can runs only after its rights are approved on `/dev/tty`. Updates
  show a diff, and a signer change or downgrade is refused or asked about again.
  `--approve-if-within` is for CI and agents.
- **canx.** Runs a can by short name (`ghcr.io/cantainer/NAME`), pulling it on first use with
  the tag pinned. npm (`@cantainer/canx`) and PyPI (`canx`) install `cant` and `canx`.
- **SBOM.** Each can carries an SBOM. There is no `cant audit` (OSV) yet; it is planned.
- **Store.** A content-addressed store in `~/.local/share/cantainer`, read-only for cants and
  verified on install. composefs and fs-verity are planned.
- **The official cans** at `ghcr.io/cantainer` are private for now, until the GPL and LGPL
  sources are published alongside. Their recipes are public in cantainer/cans.
- **Status.** Experimental and not audited.

## Other projects (read 2026-12-11)

### npx, uvx
- **npx** runs a command from a local or remote npm package; remote packages are installed into
  the npm cache. It prompts before installing unless given `-y`. Isolation: none documented.
  https://docs.npmjs.com/cli/v11/commands/npx
- **Lifecycle scripts** run on install through `/bin/sh`; `--ignore-scripts` disables them.
  https://docs.npmjs.com/cli/v11/using-npm/scripts
- **Provenance and signatures:** `npm publish --provenance` (Sigstore) and
  `npm audit signatures`. Provenance "does not guarantee the package has no malicious code".
  https://docs.npmjs.com/generating-provenance-statements ,
  https://docs.npmjs.com/cli/v11/commands/npm-audit
- **The Node.js permission model** (`--permission`) is stable since v22.13 and v23.5, and
  covers fs, net, child processes and workers. It is a "seat belt", not a security boundary,
  and has documented bypasses (file descriptors, symlinks).
  https://nodejs.org/api/permissions.html
- **uvx** (`uv tool run`) installs tools into temporary, isolated environments. That isolation
  is of dependencies, not a sandbox. Versions pin with `tool@version`.
  https://docs.astral.sh/uv/guides/tools/ , https://docs.astral.sh/uv/concepts/tools/
- **PyPI attestations** (PEP 740) come from Trusted Publishers. https://docs.pypi.org/attestations/
- **Deno** denies I/O by default and grants it per flag (`--allow-net=host`).
  https://docs.deno.com/runtime/fundamentals/security/

### Docker, Docker MCP Toolkit, Podman
- **Docker Engine**:
  - Rootless mode needs newuidmap/newgidmap and subuids.
    https://docs.docker.com/engine/security/rootless/
  - The default seccomp profile disables around 44 of 300+ syscalls.
    https://docs.docker.com/engine/security/seccomp/
  - Docker Content Trust is being retired; Notary v1 shuts down 2026-12-08.
    https://docs.docker.com/engine/security/trust/
- **MCP Toolkit**:
  - It is part of Docker Desktop. Each MCP tool runs in its own container, limited to 1 CPU
    and 2 GB, with no host filesystem by default (mounts when selected).
  - Requests carrying secrets are blocked.
  - The `mcp/` images are built and signed by Docker, with an SBOM.
  - https://docs.docker.com/ai/mcp-catalog-and-toolkit/toolkit/
- **MCP Gateway** (open source, a `docker mcp` CLI plugin) also works with Docker Engine when
  installed separately. Flags: `--verify-signatures` (default true), `--block-secrets` (default
  true), `--block-network` (default false), `--cpus 1`, `--memory 2Gb`.
  https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/ ,
  https://github.com/docker/mcp-gateway ,
  https://github.com/docker/mcp-gateway/blob/main/docs/generator/reference/mcp_gateway_run.md
- **Catalog**: the FAQ calls its measures "a best-effort approach".
  https://docs.docker.com/ai/mcp-catalog-and-toolkit/faqs/
- **Podman**:
  - Rootless is "not a setuid binary".
    https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md
  - Signature policy is `policy.json`, with signedBy (GPG) and sigstoreSigned.
    https://github.com/containers/image/blob/main/docs/containers-policy.json.5.md
  - Run flags: https://docs.podman.io/en/latest/markdown/podman-run.1.html
  - Quadlet: https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html
- **Apptainer**: SIF images, `apptainer sign`/`verify` (PGP, or X.509 through DSSE).
  https://apptainer.org/docs/user/latest/

### Sandlock, landrun
- **Sandlock**: https://github.com/multikernel/sandlock , https://pypi.org/project/sandlock/ ,
  https://arxiv.org/abs/2605.26298
  - Mechanisms: Rust, Landlock, seccomp-bpf and seccomp user notification. No root, cgroups or
    containers.
  - Kernel: the README says Linux 6.12+ (ABI 6); PyPI says 6.7+ with ABI 6, so the two
    conflict.
  - Network: `--net-allow host:port`, plus UDP and HTTP method/host/path rules through a
    MITM proxy.
  - Also: resource limits, COW workdir, `sandlock learn`, TOML profiles, a Python SDK, and MCP
    support (`sandlock[mcp]`, `McpSandbox`, `sandlock-mcp`).
  - Upstream benchmark: echo startup 7 ms vs 2 ms bare.
  - Status: pre-1.0, with API changes between releases. No signing or distribution of
    programs.
- **landrun**: https://github.com/Zouuup/landrun
  - Go, Landlock only (no seccomp), CLI flags, deny by default.
  - Network by port only (TCP from 6.7, UDP from 7.2 with ABI 10).
  - No env vars unless `--env`.
  - Release binaries carry GitHub attestations.
  - Limits: MPTCP isn't restricted; fds opened before sandboxing stay usable.

### bubblewrap, Firejail, nsjail
- **bubblewrap**: https://github.com/containers/bubblewrap
  - Unprivileged user namespaces. Setuid builds were removed in 0.12.0.
  - Mount namespace on a tmpfs root, optional namespaces and seccomp.
  - "not a complete, ready-made sandbox"; policy = arguments.
- **Firejail**: https://github.com/netblue30/firejail
  - SUID; namespaces, seccomp-bpf and capabilities. Landlock is experimental.
  - Profiles for 900+ applications (README; the documentation page says 1000+).
  - 0.9.82 adds `claude` and `llm-agent-common` profiles.
- **nsjail**: https://github.com/google/nsjail
  - Namespaces, cgroups, rlimits and Kafel seccomp policies.
  - Protobuf or JSON config, and listen/once/execve modes.

### Nix, Guix
- **Nix**:
  - 2.36.0. `nix run` is experimental (`nix-command`) and documents no runtime confinement.
    https://nix.dev/manual/nix/latest/command-ref/new-cli/nix3-run.html
  - The build sandbox is on by default on Linux; `require-sigs` is true by default; the default
    `trusted-public-keys` is cache.nixos.org's.
    https://nix.dev/manual/nix/latest/command-ref/conf-file.html
- **Guix** (manual source: https://codeberg.org/guix/guix/raw/branch/master/doc/guix.texi):
  - `guix shell --container` shares only the cwd and a dummy home, and has no network without
    `-N`. `--expose` mounts read-only and `--share` read-write.
  - `guix pack -f docker` and `-RR` (relocatable).
  - Unsigned substitutes are ignored.
  - The latest version wasn't determined (guix.gnu.org returned 403).

### AppImage, Flatpak, Snap
- **Flatpak 1.18.6**:
  - Isolation: bubblewrap with namespaces, bind mounts, seccomp and cgroups. Under the hood it
    uses OSTree.
  - Default sandbox: no network, no host files. Permissions are in `finish-args`, with portals
    for user choices.
  - Repositories are GPG-signed. Flathub "verified" means the developer proved ownership of the
    app ID.
  - Sources: https://docs.flatpak.org/en/latest/sandbox-permissions.html ,
    https://docs.flatpak.org/en/latest/under-the-hood.html ,
    https://docs.flatpak.org/en/latest/hosting-a-repository.html ,
    https://docs.flathub.org/docs/for-users/verification
- **Snap**:
  - Each command gets an AppArmor profile, a seccomp filter, a device cgroup and a private
    mount namespace. Interfaces auto-connect or are connected by hand. Assertions are signed
    (RSA 4096/8192).
    https://documentation.ubuntu.com/core/explanation/security-and-sandboxing
  - The snapcraft.io confinement pages (strict, classic, devmode) could not be read: they
    redirect to a login. The pages don't rely on them.
- **AppImage**:
  - One app with its dependencies. https://docs.appimage.org/introduction/concepts.html
  - No sandbox documented.
  - GPG signature through `appimagetool --sign`. `--appimage-signature` "does not validate"
    the signature.
    https://docs.appimage.org/packaging-guide/optional/signatures.html

### Whalebrew
- https://github.com/whalebrew/whalebrew
  - Latest release 0.5.0 (2024-08-02); release binaries have checksums, not signatures.
  - It "creates aliases for Docker images". The cwd is mounted at /workdir, read-write.
  - Permissions come from image labels (`io.whalebrew.config.volumes`, `ports`, `networks`,
    `environment`, …).
  - Docker is required, and Docker Desktop on macOS.
  - "isn't for everything (e.g. where commands must start instantly)".

### Agent sandboxes
- **sandbox-runtime**: https://github.com/anthropics/sandbox-runtime
  - Status: beta research preview. npm package `@anthropic-ai/sandbox-runtime`.
  - Linux: bubblewrap plus proxies. macOS: sandbox-exec. Windows: alpha.
  - `allowedDomains` / `deniedDomains`; filesystem `denyRead` / `allowWrite` / `denyWrite`
    (reads are allowed by default).
  - Without seccomp, Unix sockets are unrestricted. The README shows an MCP configuration.
- **Claude Code sandboxing**: https://code.claude.com/docs/en/sandboxing
  - It covers Bash and its children. MCP servers, hooks and built-in tools run outside the
    sandbox.
  - Linux uses bubblewrap. Off by default.
  - "not a complete isolation boundary".
- **Codex CLI**: https://learn.chatgpt.com/codex/sandboxing
  - Linux uses bubblewrap. Modes: read-only, workspace-write and danger-full-access.

### MCP runners
- **ToolHive 0.78.1**: https://docs.stacklok.com/toolhive
  - Runs MCP servers in containers (Docker, Podman or Colima).
  - JSON permission profiles (read, write, `network.outbound.allow_host` and `allow_port`).
  - `--isolate-network` (the default since 0.30.1): Squid egress proxy and DNS sidecar, HTTP
    and HTTPS only.
  - Signing: not documented on the pages read.
- **Wassette 0.8.1**: https://github.com/microsoft/wassette
  - Wasm components on Wasmtime. Not production ready, per the upstream README.
  - Components from OCI references. Bundled policies are rejected unless
    `--trust-bundled-policy`.
  - Signing: not documented.
- **Wasmtime**: https://docs.wasmtime.dev/cli-options.html
  - `--dir` grants a directory, `-S` sets WASI options.
