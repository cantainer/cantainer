---
description: >-
  cant inspect --json: a cant's label, pin, signature, SBOM summary and newest reports as one
  JSON object, schema 1, for scripts and catalog generators.
---

# `cant inspect --json`

`cant inspect --json NAME` prints what [`cant inspect`](cli/index.md) shows as one JSON object.
Scripts read it, and so does the Can Hub generator, which builds the
[catalog](catalog-format.md) from pulled, verified cans. Everything in it comes from this
machine: the can as `cant pull` checked it, and the store.

```sh
cant pull ghcr.io/cantainer/server-memory:2.2.3
cant inspect --json ghcr.io/cantainer/server-memory:2.2.3
```

```json
{
  "schema": 1,
  "name": "server-memory",
  "version": "2.2.3",
  "description": "MCP knowledge-graph memory server (stdio)",
  "source": { "kind": "can", "digest": "sha256:…" },
  "entrypoint": { "path": "/home/you/.local/share/cantainer/cans/…/root/…", "digest": "sha256:…" },
  "rights": { "write": ["~/.local/share/mcp-memory"], "env": ["HOME"] },
  "label": [
    { "text": "read and write ~/.local/share/mcp-memory", "notable": true },
    { "text": "no network", "notable": false }
  ],
  "args": { "operands": "none" },
  "platform": "linux/arm64",
  "pin": {
    "reference": "ghcr.io/cantainer/server-memory:2.2.3",
    "index": "sha256:…",
    "manifest": "sha256:…",
    "since": 1797456943
  },
  "signature": {
    "index": "sha256:…",
    "signer": "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main",
    "issuer": "https://token.actions.githubusercontent.com",
    "logged": 1797456900,
    "entry": "built-in entry ghcr.io/cantainer/*",
    "build": {
      "repository": "https://github.com/cantainer/cans",
      "commit": "…",
      "ref": "refs/heads/main",
      "workflow": "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main",
      "trigger": "push",
      "run": "https://github.com/cantainer/cans/actions/runs/…/attempts/1",
      "runner": "github-hosted",
      "visibility": "public"
    }
  },
  "preset": "node",
  "sbom": {
    "files": 412, "bytes": 61234567, "packages": 97, "licensed": 97,
    "copyleft": [], "licenses": { "MIT": 88, "ISC": 6, "BSD-3-Clause": 3 },
    "built": "2026-12-16T09:12:00Z"
  },
  "reports": [
    { "label": "gitleaks", "tool": "gitleaks 8.30.1", "started": "2026-12-16T09:40:02Z",
      "summary": { "tools": ["gitleaks 8.30.1"], "results": 0, "levels": {}, "severities": {} },
      "signer": "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main" }
  ]
}
```

| Member | Meaning |
|---|---|
| `schema` | `1`. A new member is added without a change; a changed or removed one raises it. |
| `name`, `version`, `description` | From the manifest. |
| `source` | Where the cant was found: `{"kind": "can", "digest"}` (an installed can, by its manifest digest), `{"kind": "file", "path"}` or `{"kind": "builtin"}`. |
| `entrypoint` | The program that runs and its file digest. |
| `rights` | Everything the label asks for, the form approvals compare (`read`, `write`, `network`, `unix_sockets`, `chmod_by_path`, `exec`, `cants`, `env`); an absent member asks for nothing. `network` is absent (none), `"any"`, or `{"hosts": {"hosts": [...], "from_env": [...]}}`. |
| `label` | `rights` in plain words, as the approval prompt says them; `notable` marks lines that deserve attention. |
| `args` | Which command-line arguments are files or URLs it's given (since 0.0.54): the manifest's `[args]` (`operands`: `none`, `r`, `rw` or `url`; `options`: each option that takes a value and its kind, `value`, `r`, `rw` or `url`; `value_operands`, `value_operands_unless`, `ensure_files`), [the manifest reference](manifest.md). Not rights: what you name on its command line is what it gets. |

Cans only (absent for a manifest file or a built-in cant; `null` when this machine doesn't
have the fact):

| Member | Meaning |
|---|---|
| `platform` | This machine's platform, the build that was inspected. |
| `pin` | For a pulled reference: the index digest it was pulled as, this platform's manifest digest, and when (seconds since the epoch). `null` for a local `.can`. |
| `signature` | How its signature was checked when it was pulled: signer, issuer, transparency-log time, and the trust-policy entry that accepted it. `signer` is `null` for a can accepted unsigned. For a keyless signature (since 0.0.54), `build`: what its verified Sigstore certificate says about the build that signed: `repository`, `commit`, `ref`, `workflow`, `trigger`, `run` (a URL with the run's logs), `runner` (`github-hosted` or `self-hosted`), `visibility` (the repository's, when it signed), each present when the certificate has it. Absent for key signatures and for cans pulled by older versions (pull again). `cant inspect` shows it as `provenance:`. |
| `preset` | The `cant build` preset that built it (`node`, `python`, `binary`), or `null`. |
| `sbom` | From its SBOM and file tree: files, bytes, packages, how many declare a license, copyleft packages (`"name version"`), license → package count, and when it was built. |
| `reports` | The newest report of each scanner: label, tool, start time, counts, and who signed it (`null`: scanned on this machine). `cant scan --list --json` lists them all. |
