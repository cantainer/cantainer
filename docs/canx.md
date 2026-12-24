---
description: >-
  canx runs published cans by name, like npx or uvx but signed, pinned and confined. How it differs and how to install it from npm or PyPI.
---

# canx, npm and PyPI

`canx` runs a published can: `canx server-memory`. It's the `cant` binary under another name,
installed with it, and `canx REF` is the same as `cant x REF`.

## How it differs from `cant run`

| | `cant run` | `canx` |
|---|---|---|
| Runs | built-in and local cants, local `./x.can` cans, registry cans | registry cans only |
| Short names | no | `server-memory` means `ghcr.io/cantainer/server-memory:latest` |
| A host allow list it can't enforce (no user namespaces) | runs limited to the list's ports, with a warning | refused, unless `--allow-ports-only` |
| Output | `cant:` messages on stderr | `canx:` messages on stderr; stdin and stdout belong to the program |

Short names resolve only in `ghcr.io/cantainer`, fixed in the binary, so a name can't be
redirected to another registry. Everything else works as in `cant run`: the first run pulls the
can, checks its signature against your [trust policy](guides/using-cans.md#trust-policy), and asks
you to [approve](guides/using-cans.md#approval) its label; later runs use the pinned digest and
need no network.

The official cans at `ghcr.io/cantainer` are public: no account or token is needed.
[Can Hub](https://cantainer.github.io/cans/) lists them with their permissions and versions; their
recipes are in [cantainer/cans](https://github.com/cantainer/cans); a can of your own runs the
same way from any registry, `canx ghcr.io/you/server-memory:2.2.3`.

## Finding a can

`canx search WORDS` and `canx info NAME` look a can up in [Can Hub](https://cantainer.github.io/cans/)'s
catalog without leaving the terminal: `canx search github`, `canx info github-mcp-server`. They
are `cant search` and `cant info` ([Finding cans](guides/using-cans.md#finding-cans)). What the
catalog says is a claim; `canx NAME` still runs only the can it names, checked as above.

Other publishers' catalogs are added with `canx source add` (`cant source add`), and their
cans are then run as `canx SOURCE/NAME`: `canx arieradle/jq` is `ghcr.io/arieradle/jq:latest`,
through the namespace recorded when the source was added
([Other catalogs](guides/using-cans.md#other-catalogs)). A plain name is always Cantainer's.

`search`, `info`, `list`, `source`, `help`, `update`, `run` and `x` are reserved: no official
can is named so, and `canx list` is refused rather than run as a can (`search`, `info` and
`source` are commands). `canx -- NAME` runs a can
whatever its name. `cant x` takes the same words: `cant x search memory` is `canx search
memory`, and `cant x -- NAME` runs a can of any name.

## Compared with `npx` and `uvx`

`npx some-server` and `uvx some-server` download a package and run it with all your rights.
`canx` replaces that pattern for programs published as cans:

| | `npx` / `uvx` | `canx` |
|---|---|---|
| What runs | whatever the registry resolves now, plus its dependencies | a can pinned by digest after the first pull |
| Who published it | not checked | the signature is checked against your trust policy |
| Files, network, environment | everything you have | only what the label declares, enforced by the kernel |
| Install scripts | npm may run them | nothing runs at install |
| Runtimes | needs Node or Python | brings its own (Node, CPython) inside the can |

`canx` doesn't install packages from npm or PyPI, and it isn't a package manager: it runs cans.

## Installing from npm or PyPI

`cant` and `canx` are published on npm (`@cantainer/canx`) and PyPI (`canx`) for people who
already have those tools, such as MCP client users:

```sh
npx -y -p @cantainer/canx cant install     # cant and canx in ~/.local/bin
uvx --from canx cant install               # the same, from PyPI
```

Both packages carry the release's static binary, byte for byte, and `cant install` copies it
onto your `PATH`, so later runs don't go through Node or Python. They download nothing else.
[Install](getting-started/install.md#npm) covers the details: AppArmor on Ubuntu
(`sudo ~/.local/bin/cant install --system`), and running without installing
(`npx -y @cantainer/canx server-memory`, which keeps a Node process in between).

## Version pinning

| Reference | Meaning |
|---|---|
| `canx server-memory` | `:latest`, resolved on the first pull and then pinned locally |
| `canx server-memory:2.2.3` | a version tag, pinned the same way |
| `canx ghcr.io/you/x@sha256:…` | exactly this can, never anything else |
| `canx --refresh server-memory` | look the tag up again; new rights are asked about |
| `canx --offline server-memory` | never touch the network; run only what's in the store |

In an MCP client's configuration, prefer a version tag or a digest, so an update happens when you
choose to `cant pull` it.

[Cantainer vs npx and uvx](comparisons/npx-uvx.md) compares them in detail.
