---
description: >-
  Cantainer's architecture: the crates, how a run is set up, how a can is pulled and verified,
  the content-addressed store, and the supervisor and proxy for watched and networked cants.
---

# Architecture

This page shows how the pieces fit, as built. The decisions behind them, with the alternatives
that were rejected, are in
[design/ARCHITECTURE.md](https://github.com/cantainer/cantainer/blob/main/design/ARCHITECTURE.md).

## Components

`cant` is one static Rust binary built from a workspace of small crates:

```mermaid
flowchart TB
    cli["cantainer<br/>the cant / canx CLI"]
    manifest["cant-manifest<br/>manifest types, validation"]
    policy["cant-policy<br/>capabilities, powerbox,<br/>protected paths, attenuation"]
    launch["cant-launch<br/>ELF resolution, Landlock,<br/>seccomp, namespaces, exec"]
    proxy["cant-proxy<br/>CONNECT proxy for<br/>host allow lists"]
    store["cant-store<br/>content digests,<br/>verified store"]
    pack["cant-pack<br/>can format, packing,<br/>installing, gc"]
    registry["cant-registry<br/>OCI push/pull,<br/>Sigstore verification"]
    cli --> policy --> manifest
    cli --> launch --> policy
    cli --> proxy
    cli --> pack --> store
    cli --> registry --> pack
```

Shipped builds contain no `unsafe` code, there's no daemon, and nothing runs as root except the optional
`cant setup apparmor` and `cant install --system`.

## A run, step by step

```mermaid
sequenceDiagram
    participant U as You
    participant C as cant
    participant K as Kernel
    participant P as Program
    U->>C: cant run git status
    C->>C: find the manifest (yours, /etc, built in)
    C->>C: resolve git, its loader and libraries (ELF headers, no execution)
    C->>C: build the policy: manifest + arguments + runtime base, minus protected paths
    C->>K: Landlock ruleset (deny everything else)
    C->>K: seccomp filters
    C->>P: exec git (same process)
    P->>K: open, connect, exec ...
    K-->>P: allowed, or EACCES / EPERM
```

Building the policy is where most of `cant` lives: parsing the program's arguments the way it
would (getopt rules, per the manifest's `[args]`), expanding `~`, `$CWD` and `$CAN`, refusing
grants that are or contain protected paths, and intersecting with the enclosing cant's rights
(`CANT_POLICY`) when run inside another cant. `--explain` prints this policy and stops.

## Supervised runs

Most cants are a plain `exec`. Two kinds keep `cant` as a small parent process:

```mermaid
flowchart LR
    subgraph ns["the cant's own network namespace (loopback only)"]
        P["program"] -- "HTTPS_PROXY" --> L["loopback port"]
    end
    L -- "socket passed out" --> S["cant (supervisor)"]
    S -- "host allowed?" --> I["api.github.com:443"]
    S -. "refused, with the reason" .-> P
```

- **Host allow lists.** The program runs in a new user and network namespace with only loopback.
  Its proxy port leads to `cant-proxy` in the supervisor, outside, which checks each `CONNECT`
  host against the allow list by name, before any DNS lookup, and connects (directly or through
  your proxy). Loopback ports you allow with `--allow-loopback` are forwarded the same way.
- **Watched cants** (those that may write `.git`, `.envrc`, `.vscode` and other files that run
  code later). The supervisor records those files before the run and compares them after it,
  including what detached processes did up to two seconds after exit, then stops leftovers. A
  difference opens a **session** in `~/.local/state/cantainer/sessions/` for `cant diff`,
  `cant revert` and `cant keep`.

## Pulling a can

```mermaid
flowchart LR
    R["registry"] -->|index, manifests| V{"signature<br/>vs trust policy"}
    V -->|refused| X["stop"]
    V -->|accepted| A{"approved<br/>label?"}
    A -->|ask on /dev/tty| A
    A -->|yes| D["download missing blobs<br/>(concurrent, resumable)"]
    D --> H["check every digest"]
    H --> S["store"]
    S --> E["run"]
```

1. **Resolve** the reference to an index digest and pin it (`--refresh` resolves again).
2. **Verify** the Sigstore bundle attached to the index against the trust policy: signer
   identity and issuer (keyless) or key, with a Rekor transparency log entry checked against
   Sigstore's TUF-distributed keys. The result is recorded and checked again on every run.
3. **Approve** the label: what the manifest asks for, in plain words, on the terminal, unless an
   approval already covers it.
4. **Download** only blobs missing from the store, check each against its digest, and install the
   files.

## The store

`~/.local/share/cantainer` holds files by SHA-256 digest, each written through a temporary file
and checked against its digest before it takes its name. On btrfs and XFS, installing a local
can clones its files (reflinks) instead of copying them. Installed cans are trees of those
files; a run checks the program and loader against their recorded digests before executing
them. `cant gc` removes what no pin keeps and no run used for 14 days, under a lock so it never
races a pull. Cants can read the store but not write it.

## Distribution

Each release is built by GitHub Actions from a signed tag and published to crates.io, GitHub
releases (static musl binaries, `.deb`, `.rpm`, signed `SHA256SUMS`), signed APT and RPM
repositories, a Homebrew tap, a signed container image, npm and PyPI. The binaries in every
channel are the same bytes; npm and PyPI carry them with provenance attestations. The
[cantainer/cans](https://github.com/cantainer/cans) repository builds, signs and publishes the
official cans the same way, from Canfiles.
