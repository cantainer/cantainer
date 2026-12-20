---
description: >-
  Answers to common questions about Cantainer: Docker, root, kernels, containers, networking,
  MCP servers, npx and uvx, and what it doesn't protect against.
---

# FAQ

**Does Cantainer need Docker?**
:   No. `cant` is one static binary that uses kernel features (Landlock, seccomp) directly. It
    can also run inside a Docker container ([CI and containers](guides/ci-and-containers.md)).

**Does it need root?**
:   No. Running cants needs no privileges. Root is needed only for optional system setup:
    installing the package, or `cant setup apparmor` on Ubuntu for host allow lists.

**Which kernels are supported?**
:   Linux 6.2 or later with Landlock enabled; 6.7 or later for network port rules. Newer
    kernels add protections automatically. `cant check` reports what yours supports
    ([Requirements](getting-started/requirements.md)).

**Does it work on macOS or Windows?**
:   macOS on Apple silicon (14 or later): experimentally, natively, with macOS's own sandbox;
    cants, host allow lists, the public cans, `cant lint`, watched cants, Homebrew's programs
    and `cant build` for macOS cans work; install with Homebrew (0.0.46 and later),
    npm, PyPI or the binary ([Cantainer on a Mac](getting-started/macos.md)).
    Windows: use WSL 2.

**Is `curl … | sh` safe?**
:   The [install script](getting-started/install.md#install-script) is short POSIX `sh` you can
    read before running it. It installs only a release binary that matches the release's
    `SHA256SUMS`, checks that file's signature by Cantainer's key when `gpg` is installed (and
    says so when it isn't), and needs no root. Each release carries a signed copy of the script.
    If you'd rather not, every other channel installs the same binary.

**Can it run existing programs?**
:   Yes, unmodified native binaries. `cant run` uses the programs already installed, and a can
    carries the same binaries with their libraries. Nothing is recompiled.

**Can it run inside a container?**
:   Yes. Landlock and seccomp work inside containers without extra privileges. Host allow lists
    need a seccomp profile that permits a user and network namespace (`cant-seccomp.json`).

**How does it handle networking?**
:   A cant has no network unless its manifest asks: no network, any network, or a list of
    hosts and ports. Host lists are enforced with a private network namespace and a filtering
    proxy where user namespaces work, and fall back to ports only, with a warning, where they
    don't ([Permissions](concepts/permissions.md#the-network)).

**How are permissions enforced?**
:   By the kernel. `cant` builds a policy and applies it with Landlock and seccomp, then
    replaces itself with the program. The restrictions can't be lifted from inside and apply to
    everything the program starts.

**Can a cant access my files?**
:   Only the files its manifest and your command line grant, plus a small read-only runtime base
    (locales, time zones, CA certificates). It can learn that other paths exist and their sizes
    (`stat`), but can't read or list them. Credentials such as `~/.ssh` need an explicit
    `--grant`.

**How are cans distributed?**
:   As OCI artifacts in any OCI registry, signed with Sigstore. The official cans at
    `ghcr.io/cantainer` are public, with each package's license and the sources of the copyleft
    ones in their SBOMs; their recipes are in [cantainer/cans](https://github.com/cantainer/cans),
    and `cant build` makes the identical can from one.

**How are signatures verified?**
:   Against your trust policy, which names who must have signed each repository's cans (a CI
    workflow identity or a key). Every accepted signature has a transparency log entry. There is
    no flag to skip the check ([Cans and trust](concepts/cans-and-trust.md)).

**What happens when a can's permissions change?**
:   An update that asks for nothing new runs. One that asks for more shows only what's new and
    asks again; a new signer is asked about in full; an older signature is refused as a
    downgrade.

**Can it run MCP servers?**
:   Yes, any stdio MCP server, as a can or with a manifest. [Can Hub](https://cantainer.github.io/cans/)
    lists the public ones ([MCP servers in a can](mcp/index.md)).

**Is it an alternative to npx or uvx?**
:   For programs published as cans, `canx` replaces `npx some-server`: pinned, signed and
    confined. It doesn't run npm or PyPI packages directly ([canx](canx.md)).

**Is it production-ready?**
:   No. Cantainer is experimental and unaudited. Use it as an additional layer, not your only
    defence.

**What doesn't it protect against?**
:   Kernel exploits; what a program does with rights it was given (a token it may use on an
    allowed host); prompt injection and malicious model output; manifests you install that
    grant too much; software running as you outside any cant. The
    [security page](security/index.md#known-limitations) lists the rest.

**How is it different from a container?**
:   A container gives a program its own environment; a cant gives a program on your host exactly
    the files, network and programs it needs. See [Cantainer vs Docker](comparisons/docker.md) and
    the other [comparisons](comparisons/index.md).
