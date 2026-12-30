---
description: >-
  Cantainer on a Mac with Apple silicon: install with Homebrew, npm, PyPI or the binary, run a
  first cant and MCP servers as cans, and what differs from Linux.
---

# Cantainer on a Mac

Cantainer runs natively on **macOS 14 or later on Apple silicon**, experimentally (`cant`
0.0.45 and later). There's no VM and no daemon. `cant` turns a cant's label into a profile for
macOS's own sandbox (Seatbelt), applies it to itself, and then starts the program. A cant gets
the same files, programs and network as on Linux, and every macOS service it isn't granted
is closed to it as well. Intel Macs aren't supported.

## Install

Pick one:

```sh
curl -fsSL https://cantainer.github.io/packages/install.sh | sh   # nothing else needed (0.0.47+)
brew install cantainer/tap/cantainer          # Homebrew (cant 0.0.46 and later)
npx -y -p @cantainer/canx cant install        # npm: cant and canx in ~/.local/bin
uvx --from canx cant install                  # PyPI (pip, pipx and uv work too)
```

Each puts `cant` and `canx` on your `PATH`; [Install](install.md) has the details of each. The
[install script](install.md#install-script) needs no Homebrew, Node or Python; it checks the
download against the release's `SHA256SUMS`, and the signature too when `gpg` is installed
(`brew install gnupg`). A download with `curl` isn't quarantined, so the binary starts.

- **Homebrew 7** trusts a formula from a tap you name in full. Run
  `brew trust --formula cantainer/tap/cantainer` once if you want a plain `brew upgrade` to
  update it too.
- **The release binary** (`cant-vX.Y.Z-aarch64-apple-darwin.tar.gz`, see
  [Static binary](install.md#static-binary)) is signed ad hoc, not notarized. Download it with
  `curl`: a copy downloaded with a browser is quarantined, and macOS refuses to start it.

Then check:

```console
$ cant check
system:   macOS 27.2.1 on aarch64
sandbox:  Seatbelt (a profile per cant, applied in-process)
network:  on or off, or host allow lists (enforced: a filtering proxy is the only way out)
ok: cants can run here
```

## A first cant

```console
$ cant run cat ~/.ssh/id_rsa
cant: cat can't read ~/.ssh/id_rsa (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/id_rsa:r cat ...

$ cant run cat notes.txt
hello
```

`cat` may read `notes.txt` because you named it, and nothing else in your home directory.
`cant run --explain cat notes.txt` shows the rights and the Seatbelt profile that enforces
them, without running anything. Its last line says whether the compiled profile is cached:
`cant` keeps compiled profiles, so a cant run again the same way starts in about 5 ms instead of
13. [Your first cant](first-cant.md) goes on from here. Apart from cants that write the
project directory (below), it works the same on a Mac.

## MCP servers

The public cans in `ghcr.io/cantainer` (Can Hub lists the
[MCP servers built for macOS](https://cantainer.github.io/cans/macos-mcp-servers/)) have a build for macOS,
signed in the same CI as the Linux ones, with their scan reports for macOS:

```console
$ cant approve ghcr.io/cantainer/server-memory      # shows what it may do, and asks
$ cant inspect ghcr.io/cantainer/server-memory      # signature, label, reports
$ claude mcp add --transport stdio memory -- canx server-memory
```

Claude Code, Claude Desktop and other clients start `canx` exactly as on Linux;
[MCP servers in a can](../mcp/index.md) has the client configurations, secrets and file
arguments. A can that has no macOS build says `this can has no build for darwin/arm64`. That's
the case for third-party cans built for Linux only.

## What's different from Linux

The [requirements](requirements.md#macos-experimental) and the
[security page](../security/index.md#macos-experimental) give each in full:

- **A cant run by a cant keeps the outer cant's sandbox.** macOS can't narrow a sandbox further.
  The inner cant never gets more than the outer one, but isn't held to its own, narrower label.
- **`cant` refuses to run inside a sandbox it didn't make**, rather than run a cant without one
  (see below).
- **Host allow lists** are enforced on every Mac, through `cant`'s proxy, which listens on this
  machine's loopback while the cant runs. There are no TCP endpoints for programs that ignore
  the proxy yet (Linux has them since 0.0.56): a cant whose host comes from a database URL or an
  `allow_env` `{ host, port }` item, which only a database driver would reach, is refused on a
  Mac, saying so.
- **A cant may list the names in its working directory** (not read the files): macOS's `getcwd`
  needs it.
- **`/bin/sh`** runs the shell the system chose, so a cant that may run `sh` may run that shell.
- **macOS's own programs** (`/bin`, `/usr/bin`) can't be packed into cans, because macOS starts
  them only from where they're installed.
- **Cants that may write the project** (`git`, `cargo`, `agent-sh`) run
  [watched](../concepts/permissions.md#projects-writing-where-code-runs-later) as on Linux.
  What they leave running is found by its sandbox, not its parent process, so a program that
  detached is stopped all the same.
- **Homebrew's programs run in cants** (`cant` 0.0.49): a cant gets read access to the
  libraries its program links outside macOS (`/opt/homebrew/opt/pcre2/lib/…` for git), found
  as macOS's loader finds them, and `--explain` lists them as `library`. A bare program name
  in a label finds `/opt/homebrew/bin` before `/usr/bin`, so the built-in `git` is Homebrew's
  git when it's installed. Without it, the built-in `git` is Apple's `/usr/bin/git`, which works
  when the Command Line Tools are selected (`xcode-select -p` shows
  `/Library/Developer/CommandLineTools`), printing `couldn't create cache file` first; with
  Xcode itself selected it needs that Xcode's `xcodebuild` and doesn't run in a cant
  (`brew install git`, or select the Command Line Tools).
- **[`cant lint`](../guides/lint-a-label.md#on-macos)** reads macOS's own sandbox reports
  from the system log, so it needs an administrator account, and it also lists the macOS
  services a program asked for.
- **`cant build` builds darwin cans** (`cant` 0.0.49): the same can, byte for byte, as Linux
  builds with `--platform darwin/arm64`, and `cant build --lock` locks every platform. Linux
  cans are built on Linux.
- **An installed can's files are copies of the store's**, not hard links (`cant` 0.0.64): on
  APFS they share the store's disk space, on other file systems they take their own. A can
  installed by an earlier `cant` is converted the next time it runs.
- **Apple deprecated the sandbox interface** `cant` uses, without a replacement, as Chromium,
  Firefox and Nix also do. A macOS release could change it.

## Troubleshooting

`… can't run here: this process is already inside a macOS sandbox cant didn't make …`
:   You started `cant` from inside another sandbox: an AI agent's own sandbox mode,
    `sandbox-exec`, an App Store app's terminal, or `brew test`. macOS can't put a second
    sandbox inside the first. Run it from an ordinary terminal, or turn the other sandbox off
    for that command.

`"cant" cannot be opened` right after a download
:   The binary was downloaded with a browser and is quarantined. Download it with `curl`, or
    run `xattr -d com.apple.quarantine cant` once.

Intel Mac
:   `canx` says it isn't supported and Homebrew refuses the formula. Use a Linux VM.

`this can has no build for darwin/arm64`
:   The can was built for Linux only. Its publisher needs to add a macOS build
    (`[build.darwin]` in its Canfile).

A cant behaves differently from before
:   `CANT_PROFILE_CACHE=0 cant run …` compiles the profile afresh instead of using the cache,
    to rule the cache out. `cant gc --now` empties it.

More: [Troubleshooting](troubleshooting.md).
