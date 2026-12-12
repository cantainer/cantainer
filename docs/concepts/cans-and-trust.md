---
description: >-
  Cans are programs packed with their libraries and permissions as OCI artifacts, signed with Sigstore and run only once their label is approved.
---

# Cans and trust

A **can** is a cant packed for distribution. It answers two questions that running a
downloaded tool usually leaves open: *what exactly is this?* and *what may it do?*

## What's in a can

- The program, and every file it needs: the dynamic loader, libc and other libraries, a
  language runtime (Node, CPython) and its packages.
- The manifest: what the program may read, write, run and reach. In a can it's version 2, with
  paths inside the can written as `$CAN/...`.
- An SBOM listing every package with its version and license, and where its source is. The
  sources aren't copied into the can: the SBOM points to them (Debian's snapshot archive, the
  upstream release, the Go module proxy) with a SHA-256 for each file, and
  `cant pull --sources` downloads them.

It's stored as an [OCI artifact](https://github.com/opencontainers/image-spec), so any OCI
registry (GHCR, Docker Hub, Harbor, a local `registry:2`) holds and serves it, and a
multi-platform can holds a build per architecture under one digest. Unlike a container image,
files aren't stored as tar layers: each file is its own blob, so libc shared by ten cans is
stored and downloaded once. The format is specified in
[spec/can-format.md](https://github.com/cantainer/cantainer/blob/main/spec/can-format.md).

## Identity: digests

Every file, every platform's manifest and the can as a whole are identified by SHA-256 digest.
`ghcr.io/you/grep@sha256:…` names exactly one can; a tag such as `:3.11` is resolved once and
then **pinned** locally, so later runs don't change under you until you ask (`--refresh`).

The local **store** (`~/.local/share/cantainer`) keeps files by digest. Each file is checked
against its digest when it's written, cants can't write the store, and a changed program or
loader is refused when a can is opened.

A can built from a Canfile is **reproducible**: the same recipe gives the same digest on any
machine and distribution, because sources and system libraries are pinned by hash. Anyone can
rebuild a published can and compare.

## Signatures and the trust policy

`cant pull` (and `cant run REF` / `canx` on first use) accepts a can only if your **trust
policy** names who must have signed it:

```toml
# ~/.config/cantainer/policy.toml
[[trust]]
match    = "ghcr.io/you/*"
identity = "https://github.com/you/cans/.github/workflows/build.yml@refs/heads/main"
issuer   = "https://token.actions.githubusercontent.com"
```

Signatures are [Sigstore](https://www.sigstore.dev/) bundles made by cosign, either keyless (a
CI workflow's identity, like above) or with a key, and logged in the Rekor transparency log.
`cant` has a built-in entry for `ghcr.io/cantainer/*`, the official cans, signed by their build
workflow. Nothing else is accepted by default, and there's no flag to skip the check. A cant
can't write the policy.

A signature proves *who published* the can, not that it's safe. That's what approval is for.

## Approval

A can from a registry runs only once you have **approved its label**: what its manifest asks
for, shown in plain words.

```console
$ canx server-memory
server-memory 2.2.1 (ghcr.io/cantainer/server-memory:latest)
signed by https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main (https://token.actions.githubusercontent.com)
wants:
    read and write ~/.local/share/mcp-memory
    no network
Allow? [y/N]
```

The question is asked on the terminal (`/dev/tty`), never on stdin, so a program feeding input
can't answer it, and never inside a cant. Approvals are per repository and signer. An update
that asks for more, comes from another signer, or carries an older signature is asked about
again or refused. Without a terminal (an MCP client, CI), approve beforehand with
`cant approve REF`, or let a policy decide with `--approve-if-within NAME`, which runs a can
only if everything it asks for is within a policy you wrote.

[Using cans](../guides/using-cans.md#approval) shows the exact prompts and policies.

## Official cans

The cans at `ghcr.io/cantainer` (MCP servers such as memory, filesystem, fetch, GitHub, Grafana,
Terraform and Kubernetes) are built, signed and tested on amd64 and arm64 by the
[cantainer/cans](https://github.com/cantainer/cans) repository.

!!! note "Private for now"
    These packages are private until the sources of the GPL and LGPL programs inside them are
    published alongside. Their recipes are public in
    [cantainer/cans](https://github.com/cantainer/cans), and `cant build` makes the identical
    can, digest for digest, from a recipe there.
