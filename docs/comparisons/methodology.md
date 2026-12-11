---
title: How the comparisons are made
description: >-
  Sources, tested versions, criteria and review dates behind Cantainer's comparison pages, and
  how the side-by-side examples and startup times were measured.
last_reviewed: 2026-12-11
---

# How the comparisons are made

## Rules

- **Other projects are described from their own documentation**: their docs, README, release
  notes or papers, linked on each page with the version read. Where their documentation
  doesn't say, the pages say "not documented" rather than guess.
- **Cantainer is described from its code and its released documentation.** Features not in a
  release are marked *planned*.
- **No benchmarks are claimed.** The only timings are the startup times below, measured once on
  one machine for these pages, with the method stated.
- **Examples were run.** Each side-by-side example is in
  [`scripts/docs/check-comparisons.sh`](https://github.com/cantainer/cantainer/blob/main/scripts/docs/check-comparisons.sh),
  which runs it and checks the outcome. Examples that weren't run say so.
- **Each page says when the other tool is the better choice.**

## Criteria

Every page compares the same things:

| Criterion | Meaning here |
|---|---|
| Architecture | What runs, and where: daemon, supervisor, a wrapper that `exec`s, a VM |
| Distribution | How programs reach users: registry, store, cache, single file |
| Dependency isolation | Whether the program brings its own libraries and runtime or uses the host's |
| Reproducibility | Whether the same source builds the same bytes, and whether that is checked |
| Permissions | How a program's rights are declared, shown and changed |
| Filesystem isolation | Which host files the program can read, write, execute or see |
| Network isolation | Whether network access can be denied, limited by port, or limited by host |
| Signing | Whether artifacts are signed, and whether the runtime verifies them before running |
| Supply chain | Provenance, SBOMs, pinning, update and downgrade handling |
| Portability | Operating systems, architectures and kernel versions |
| Overhead | Startup time and resident cost |
| Usability | What a user writes and runs |
| MCP support | Running Model Context Protocol servers |

## Tested versions

Examples ran on 2026-12-11 in a VM: OrbStack on Apple silicon, 11 vCPUs, Ubuntu 26.04.1,
Linux 7.2.12, Landlock ABI 9, unprivileged user namespaces available.

| Tool | Tested | Latest upstream when reviewed |
|---|---|---|
| Cantainer | 0.0.28 | 0.0.28 |
| bubblewrap | 0.11.1 (Ubuntu package) | 0.13.1 |
| landrun | 0.1.15 (Ubuntu package) | 0.2.0 |
| Sandlock | 0.9.2 | 0.9.2 |
| Firejail | 0.9.72 (Ubuntu package) | 0.9.82.2 |
| sandbox-runtime | 0.0.83 | 0.0.83 |
| Podman | 5.7.0 (Ubuntu package) | 6.2.1 |
| Docker Engine | 29.1.3 (Ubuntu package) | 29.10.1 |
| Node.js, npm (npx) | 22.22.1, 9.2.0 | Node.js 26.15.0 LTS |
| uv (uvx) | 0.13.13 | 0.13.14 |
| Nix | 2.34.3 (Ubuntu package) | 2.36.0 |

Read but not run: Docker MCP Toolkit and Gateway, Guix, Flatpak, Snap, AppImage, Whalebrew,
nsjail, ToolHive, Wassette, Wasmtime, Apptainer, pkgx, Claude Code sandboxing, the Codex CLI
sandbox.

## Startup

The same task under each tool: `cat notes.txt`, measured with
[hyperfine](https://github.com/sharkdp/hyperfine) 1.19 (`--shell=none`, warm caches, container
image already pulled), 300 runs for the process sandboxes and 30 for the others.

| Command | Mean |
|---|---|
| `cat notes.txt` | 0.67 ms ± 0.10 |
| `cant run cat notes.txt` | 1.54 ms ± 0.16 |
| `landrun --rox /usr --ro /lib,/etc --ro notes.txt cat notes.txt` | 1.58 ms ± 0.18 |
| `bwrap … --unshare-all … cat notes.txt` | 2.02 ms ± 0.48 |
| `sandlock run -r /usr -r /lib -r /etc -r notes.txt -- cat notes.txt` | 2.99 ms ± 0.36 |
| `firejail --quiet --noprofile --whitelist=notes.txt cat notes.txt` | 32.0 ms ± 2.1 |
| `podman run --rm --network=none -v notes.txt:…:ro alpine cat …` | 74 ms ± 7 |
| `sudo docker run --rm --network=none -v notes.txt:…:ro alpine cat …` | 150 ms ± 18 |
| `srt --settings … -- cat notes.txt` | 163 ms ± 37 |

These tools do different amounts of work: a container runtime creates namespaces, cgroups and a
root filesystem; sandbox-runtime starts Node.js and its proxies. The numbers show the order of
magnitude on one machine. They are not a benchmark of any project; other machines, kernels and
versions will differ. Cantainer's own benchmark is `benches/startup.sh` in the repository.

## Keeping the pages current

Each page's front matter has `last_reviewed`. With every Cantainer release:

1. Check Cantainer's column on every page against the release's
   [changelog](https://github.com/cantainer/cantainer/blob/main/CHANGELOG.md): a planned feature
   that shipped moves to implemented.
2. Run `COMPARE=1 scripts/docs/check-comparisons.sh CANT` where the other tools are installed;
   update the tested versions above.

At least twice a year, or when a compared project makes a major release, re-read its
documentation, update the page and its `last_reviewed`, and update the fact sheet
([design/COMPARISONS.md](https://github.com/cantainer/cantainer/blob/main/design/COMPARISONS.md)).
`dev/docs.sh check` warns about pages not reviewed for more than 180 days.

Found something wrong or out of date about another project? Please
[open an issue](https://github.com/cantainer/cantainer/issues) with a link to its documentation.
