# Security policy

Cantainer is **experimental**. It has not been audited. Don't rely on it as your only defence for
anything that matters.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/cantainer/cantainer/security/advisories/new) for this
repository. Don't open a public issue. We'll acknowledge the report, work on a fix with you, and
credit you unless you prefer otherwise.

## Scans of Cantainer itself

Cantainer's dependencies, workflows, published packages and release SBOMs are scanned by OMG
Security on each change and weekly. Results go to GitHub code scanning, in monitoring mode for
now; an incomplete scan is reported as incomplete, never as clean. What is scanned per channel,
and the limitations:
[Security: dependency scanning](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security).

## Threat model and limitations

The threat model (what a cant is meant to stop and what it trusts), who enforces what (the
kernel's Landlock, seccomp and namespaces, and `cant` itself), how it fails, signatures and
approval for cans, and the known limitations are in the documentation:
[docs/security/index.md](docs/security/index.md).

Releases are signed: `SHA256SUMS`, the `.rpm` packages and the APT and RPM repositories by
Cantainer's package key; the container image keylessly with Sigstore; crates, npm and PyPI
packages are published through trusted publishing (npm with provenance, PyPI with
attestations). The install script (`curl … | sh`) checks the download against `SHA256SUMS`,
and that file's signature when `gpg` is installed.

In short: a cant can reach only the files its manifest and your command line grant, can't reach
credentials such as `~/.ssh` unless you `--grant` them, has no network unless its manifest asks
for it, and can't gain rights by running other programs. The kernel enforces this. Cantainer
trusts the kernel, the manifests you install, and you at launch; a kernel exploit escapes it.

On macOS (14 or later on Apple silicon; experimental) macOS's own sandbox, Seatbelt, enforces the
same rights, deny by default and macOS services included. There Cantainer also trusts Apple's
sandbox interface, which Apple deprecated without a replacement and doesn't document. A cant run
by a cant keeps the outer cant's sandbox, since macOS can't narrow it further. Cants that write
the project run watched; what they leave running is found by its sandbox (`sandbox_check`)
rather than its parent process. A host allow list's proxy listens on this machine's loopback
while the cant runs. Details:
[docs/security/index.md, macOS](docs/security/index.md#macos-experimental).
