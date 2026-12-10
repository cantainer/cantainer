---
description: >-
  Cantainer runs each Linux executable with only the files, network and programs it declares,
  enforced by the kernel with Landlock and seccomp. No daemon, no root.
---

# Cantainer

**By default, you can't.**

Cantainer runs every executable as a lightweight capsule called a *cant*. A cant can touch only
what its manifest declares and the files you name on its command line. The Linux kernel enforces
this with Landlock and seccomp. Cants run like ordinary commands, with about a millisecond of
extra startup, and need no root.

```console
$ cant run cat ~/.ssh/id_rsa
cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...

$ cant run cat notes.txt
meeting notes
```

!!! warning "Experimental"
    Cantainer is experimental and has not had a security audit. Read the
    [threat model and its limits](https://github.com/cantainer/cantainer/blob/main/SECURITY.md)
    before relying on it.

- [Install](getting-started/install.md)
- [Using cans](guides/using-cans.md)
- [Running AI agents' tools in cants](agents/index.md)
- [The manifest](reference/manifest.md)
