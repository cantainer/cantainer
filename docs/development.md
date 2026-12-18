---
description: >-
  Contributing to Cantainer: building and testing it, the repository layout, contributing cans,
  and working on this documentation.
---

# Development

The full guide is [CONTRIBUTING.md](https://github.com/cantainer/cantainer/blob/main/CONTRIBUTING.md)
in the repository. In short:

## How work is tracked

All work is managed in the GitHub project
[Cantainer](https://github.com/orgs/cantainer/projects/1), for this repository and
[cantainer/cans](https://github.com/cantainer/cans) together. Every phase and step of the plan is
an issue; phases carry the
[`phase` label](https://github.com/cantainer/cantainer/issues?q=label%3Aphase), with a sub-issue
for each open step. New work starts as an issue, and a pull request names the issue it closes.

## Build and test

```sh
git clone https://github.com/cantainer/cantainer && cd cantainer
cargo build                       # the cant binary: target/debug/cant
cargo test                        # unit tests everywhere; sandbox tests on Linux
cargo clippy --all-targets -- -D warnings
dev/check.sh                      # lints for every target CI checks (x86_64, aarch64, riscv64)
```

Cantainer is Rust (edition 2024, stable). On Linux, `cargo test` runs the Landlock and seccomp
tests. On a Mac with Apple silicon it runs the Seatbelt tests natively (`sandbox_macos`; the
registry tests need `dev/registry.sh install && dev/registry.sh start`, which runs zot); the Linux
targets are checked there with `dev/check.sh` in a VM or the dev container (the repository has
a Lima configuration and `.devcontainer/`). New code comes with tests, measured with
`cargo llvm-cov`.

## Repository layout

| Path | What it is |
|---|---|
| `crates/cantainer` | the `cant` and `canx` command-line tool, and the built-in manifests |
| `crates/cant-manifest`, `cant-policy`, `cant-launch` | manifests, policies, and the sandbox |
| `crates/cant-store`, `cant-pack`, `cant-registry`, `cant-proxy` | the store, cans, registries, the network proxy |
| `docs/` | this site |
| `design/` | design notes, decisions and plans (not published) |
| `spec/` | the can format specification |
| `packaging/`, `dev/` | release packaging and development scripts |

## Contributing cans

Recipes live in [cantainer/cans](https://github.com/cantainer/cans): one directory with one
Canfile per can, in a pull request. Its README explains the steps, and
[the Canfile reference](reference/canfile.md) the format.

## Working on the documentation

The site is built with [Zensical](https://zensical.org/) from `docs/` and `mkdocs.yml`:

```sh
dev/docs.sh serve     # preview at http://127.0.0.1:8000
dev/docs.sh check     # what CI runs: strict build, examples, links
```

It needs Python 3.11 or later; the tools are pinned in `requirements-docs.txt`. The
[command-line reference](reference/cli/index.md) is generated from `cant --help` at build time:
change the help text in the code, not the page. A complete manifest example marked with
`<!-- check: manifest -->` before its code block is checked with `cant inspect`. Pages link to
each other by relative path, and a missing page or anchor fails the build.

A change to `cant`'s behaviour, options, manifests, permissions, installation or distribution
isn't finished until these pages say so.

## Security issues

Report them privately through
[GitHub's security advisories](https://github.com/cantainer/cantainer/security/advisories/new),
not in a public issue.
