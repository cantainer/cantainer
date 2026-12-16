# macOS spike (12.1): profiles and scripts

What `design/research/MACOS.md` ran, kept to reproduce it. Run them from a directory laid out as in
the report ("Method"): `can-memory/` (nodejs.org's darwin-arm64 Node + `npm install
@modelcontextprotocol/server-memory@2.2.3` in `app/`), `can-github/` (github-mcp-server's
`Darwin_arm64` release), `can-time/` (python-build-standalone's darwin build + `pip install
--target app mcp-server-time`), plus `dl/` and `home/`. `CANT` names a `cant` built on macOS (for
`cant proxy`). Run them with bash, not zsh (zsh doesn't split unquoted variables, and its `log`
is a builtin: use `/usr/bin/log`).

- `profiles/*.sb`: the hand-written Seatbelt profiles.
- `mcp.py`: an MCP stdio client (initialize, tools/list, tool calls).
- `escape.js` + `run-escape.sh`: each escape attempt in its own sandboxed process.
- `run-net.sh`, `run-github.sh`: network only through `cant proxy`.
- `run-time.sh`: the Python can. `proc.sh`: signals, exit codes, EOF. `spawn-node.js`: stdio as
  libuv socketpairs. `bench.py`: start-up overhead.
