# Security policy

Cantainer is **experimental**. It has not been audited. Don't rely on it as your only defence for
anything that matters.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/cantainer/cantainer/security/advisories/new) for this
repository. Don't open a public issue. We'll acknowledge the report, work on a fix with you, and
credit you unless you prefer otherwise.

## Threat model and limitations

The threat model (what a cant is meant to stop and what it trusts), who enforces what (the
kernel's Landlock, seccomp and namespaces, and `cant` itself), how it fails, signatures and
approval for cans, and the known limitations are in the documentation:
[docs/security/index.md](docs/security/index.md).

In short: a cant can reach only the files its manifest and your command line grant, can't reach
credentials such as `~/.ssh` unless you `--grant` them, has no network unless its manifest asks
for it, and can't gain rights by running other programs. The kernel enforces this. Cantainer
trusts the kernel, the manifests you install, and you at launch; a kernel exploit escapes it.
