---
description: >-
  A tutorial: pack a program with its libraries and manifest into a can, run it, and read its
  label with cant inspect.
---

# Your first can

A **can** is a cant packed for distribution: the program, the libraries it loads (including
libc and the dynamic loader), its manifest and an SBOM, in one OCI artifact. It runs the same on
another Linux machine, even another distribution, because it brings its own libraries. This
tutorial packs one and runs it. It continues [Your first cant](first-cant.md).

## 1. Pack a cant

`cant pack` packs any cant whose program is on this machine:

```console
$ cant pack grep -o grep.can
packed grep 0.1.0 into grep.can: 5 files, 3.0 MB (1.0 MB compressed), manifest sha256:fc2c04b2e1e60630ff4d1edbe6c270e08965fa1f2903bc021aac8d779696a3ba
run it with: cant run grep.can ARGS...
```

`grep.can` is a directory in the [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md):
`index.json`, `oci-layout` and `blobs/`. The digest identifies the can: change one byte of the
program or the manifest and it changes.

## 2. Run it

Run it by path. The `./` (or any path) tells `cant` it's a can, not a cant name:

```console
$ printf "pear\napple\n" > fruit.txt
$ cant run ./grep.can -n apple fruit.txt
2:apple
```

The first run installs the can's files into your store (`~/.local/share/cantainer`), each file
checked against its digest. The program runs from there, with the can's own libraries, under
the can's manifest.

## 3. Read its label

`cant inspect` shows what a can may do, in plain words, before you run it:

```console
$ cant inspect ./grep.can
manifest: can ./grep.can (sha256:fc2c04b2e1e60630ff4d1edbe6c270e08965fa1f2903bc021aac8d779696a3ba)
it may:
    read $CWD
    no network
  ! receive the variable GREP_COLORS
  ! receive the variable LANG
  ...
contents: 5 files, 3.0 MB; 3 packages (0 with a known license)
built:    2026-12-10T22:41:31Z (0 days ago)
---
manifest_version = 2
name = "grep"
...
```

The lines marked `!` are worth a look: here, environment variables the program will see. After
the label comes the full manifest.

!!! warning "Local cans aren't signed"
    A `./x.can` directory runs without any signature check. Run only cans you made or trust.
    Cans from a registry are different: `cant` checks their signature against your trust
    policy and asks you to approve what they may do before the first run.

## Next

- [Using cans](../guides/using-cans.md): pushing to a registry, pulling, the trust policy,
  approval, and the network.
- [The Canfile](../reference/canfile.md): build reproducible cans from a recipe instead of
  from this machine's files, for example Node and Python MCP servers.
- [MCP servers](../mcp/index.md): running MCP servers as cans.

!!! note "The official cans are private for now"
    The cans at `ghcr.io/cantainer` (MCP servers and tools) are private until the sources of
    the GPL and LGPL programs inside them are published alongside them. Their recipes are
    public in [cantainer/cans](https://github.com/cantainer/cans): `cant build` makes the same
    can, with the identical digest, from a recipe there.
