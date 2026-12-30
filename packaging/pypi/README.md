# canx

[![OMG Security: canx on PyPI](https://security.getomg.dev/badge/PyPI/canx.svg)](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security)

<sub>OMG's live view of this package by name; it shows "clean" for names it doesn't know too. Our own scans of every channel are the record: [Security](https://cantainer.github.io/cantainer/latest/security/#dependency-scanning-omg-security).</sub>

<img src="https://raw.githubusercontent.com/cantainer/cantainer/main/misc/can.png" width="240" alt="A can labelled cantainer, grep 3.11: program + libc + ld.so, manifest + SBOM. MAY: read (args only); not net; not ~/.ssh. sha256:71e5b8...">

`canx` runs a signed program (a *can*) in a sandbox the kernel enforces (Linux, or macOS on Apple silicon): it gets only the
files, network and environment variables its label asks for, and you approve that label once.
**By default, you can't.** This package also installs `cant`, the command that manages cans.

```console
$ uvx --from canx cant install          # cant and canx in ~/.local/bin
$ canx --explain server-memory          # what it may do, before it runs
$ canx server-memory                    # ghcr.io/cantainer/server-memory, signed
```

`cant install` copies the binary this package brought (it downloads nothing) and says whether
the directory is on your `PATH`; run it again with a newer `canx` to update. The first run of a
can asks you, on the terminal, to approve what it asks for. An MCP client then just starts it:

```json
{ "command": "canx", "args": ["server-memory"] }
```

**Find cans on [Can Hub](https://cantainer.github.io/cans/)**: MCP servers, local AI models and
tools, each with what it may access, its versions and signer, and the configuration for your
MCP client.

**Try it without installing:** `uvx canx server-memory` (or `pipx run canx server-memory`).
`uv tool install canx` and `pipx install canx` work too: `canx` is then the binary itself, and
`cant` a small Python script that starts it (a cant that runs `cant` itself, such as
`agent-sh`, needs `cant install`).

The wheels for Linux and macOS hold the `cant` binary of the
[GitHub release](https://github.com/cantainer/cantainer/releases), byte for byte, installed as
the `canx` command: no Python between an MCP client and the program, no install scripts, no
downloads.

- **Linux** (x86_64, arm64), kernel 6.2 or newer (6.7 for network rules), and **macOS 14 or
  later on Apple silicon** with an arm64 Python (experimental: macOS's own sandbox enforces the
  label; cants that write the project directory and `cant lint` don't run there yet). Elsewhere
  `canx` says so and exits.
- **Ubuntu 24.04 and newer:** host allow lists (a can that may reach only `api.github.com`)
  need an AppArmor profile, which only a root-owned copy may have: `sudo ~/.local/bin/cant
  install --system` puts one in `/usr/local/bin` and loads it. Otherwise `canx` refuses such
  cans unless you pass `--allow-ports-only`. See
  [the install guide](https://cantainer.github.io/cantainer/latest/getting-started/install/#pypi).

Status: experimental. Documentation, threat model and limitations:
https://github.com/cantainer/cantainer. Licensed under MIT or Apache-2.0.
