# @cantainer/canx

`canx` runs a signed program (a *can*) in a sandbox the Linux kernel enforces: it gets only the
files, network and environment variables its label asks for, and you approve that label once.
**By default, you can't.** This package also installs `cant`, the command that manages cans.

```console
$ npx -y @cantainer/canx server-memory          # ghcr.io/cantainer/server-memory, signed
$ npx -y @cantainer/canx --explain server-memory  # what it may do, before it runs
```

The first run of a can asks you, on the terminal, to approve what it asks for. An MCP client
then just starts it; pin the version in its configuration:

```json
{ "command": "npx", "args": ["-y", "@cantainer/canx@VERSION", "server-memory"] }
```

This package holds a small launcher (Node built-ins only, no install scripts, no downloads)
and, through an optional dependency for your platform, the static `cant` binary of the
[GitHub release](https://github.com/cantainer/cantainer/releases), byte for byte.

- **Linux only** (x86_64, arm64), kernel 6.2 or newer (6.7 for network rules). On macOS, use
  a Linux VM.
- **Ubuntu 24.04 and newer:** a `cant` installed by npm can't use the AppArmor profile the
  `.deb` installs, so host allow lists (a can that may reach only `api.github.com`) aren't
  enforced and `canx` refuses such cans unless you pass `--allow-ports-only`. Install the `.deb`
  for those: see [INSTALL.md](https://github.com/cantainer/cantainer/blob/main/docs/INSTALL.md).

Status: experimental. Documentation, threat model and limitations:
https://github.com/cantainer/cantainer. Licensed under MIT or Apache-2.0.
