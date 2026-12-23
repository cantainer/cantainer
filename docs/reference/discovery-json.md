---
description: >-
  cant search --json and cant info --json: catalog entries from Can Hub and your sources, and
  after --verify what the can itself asks for.
---

# `cant search --json` and `cant info --json`

[`cant search`](../guides/using-cans.md#finding-cans) and `cant info` print one JSON object with
`--json`, for scripts and agents. The entries are the catalogs', as published: what they say is
the publisher's **claim**. Only `verified`, from `cant info --verify` or a can already in the
store, comes from the can itself.

```sh
cant search --json --network none memory
cant info --json --verify server-memory
```

```json
{
  "catalogs": [
    {
      "source": "cantainer",
      "url": "https://cantainer.github.io/cans/index.json",
      "namespace": "ghcr.io/cantainer",
      "generated": "2026-12-21T13:34:23Z",
      "fetched": "2026-12-23T09:12:40Z",
      "signer": "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main",
      "warning": null
    }
  ],
  "cans": [
    {
      "name": "server-memory",
      "source": "cantainer",
      "reference": "ghcr.io/cantainer/server-memory:2.2.3",
      "lookalike": null,
      "entry": { "name": "server-memory", "description": "…", "latest": "2.2.3", "rights": { … }, … }
    }
  ],
  "verified": {
    "from": "just pulled",
    "reference": "ghcr.io/cantainer/server-memory:2.2.3",
    "rights": { "write": ["~/.local/share/mcp-memory"] },
    "differences": []
  }
}
```

| Member | Meaning |
|---|---|
| `catalogs` | every catalog read: Can Hub's (`cantainer`) and the [sources](../guides/using-cans.md#other-catalogs) you added (only `--source`'s, with Can Hub's, when given). A source that couldn't be read is left out, with a warning on stderr |
| `catalogs[].source` | the source's name: `cantainer`, or the name given to `cant source add` |
| `catalogs[].url` | where the catalog was fetched from |
| `catalogs[].namespace` | the registry namespace its cans are in |
| `catalogs[].generated` | when the publisher made it (RFC 3339) |
| `catalogs[].fetched` | when this copy was fetched, or last confirmed unchanged |
| `catalogs[].signer` | who signed this copy, checked when it was fetched: it says who made the file, never that it's right |
| `catalogs[].warning` | why an older copy is used (a refresh failed, or its signature didn't check out), or `null` |
| `cans` | the matching cans, best match first (Can Hub's first on equal scores) |
| `cans[].name` | how the command line names it: `server-memory` for Can Hub's, `SOURCE/NAME` for another source's |
| `cans[].source` | the source it's listed in |
| `cans[].reference` | its full reference, at the newest version |
| `cans[].lookalike` | for another source's can, the official can its name equals or is one letter away from; otherwise `null` |
| `cans[].entry` | the entry exactly as the [catalog format](catalog-format.md) (§4) has it, members this `cant` doesn't know included |
| `verified` | `cant info` only, when the can was compared: absent otherwise |
| `verified.from` | `in the store` or `just pulled` |
| `verified.reference` | the reference compared, at the catalog's newest version |
| `verified.rights` | what the can's own label asks for, as [`cant inspect --json`](inspect-json.md) prints it |
| `verified.differences` | each difference between the claim and the label, in words; empty when they agree |

`cant search` exits 1 when no can matches (with `"cans": []`), and `cant info` exits 1 when
`differences` isn't empty. New members may be added; existing ones keep their meaning.
