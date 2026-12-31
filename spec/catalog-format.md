# The catalog format

**Version:** 1.0-draft (2026-12-16). This document is versioned on its own, apart from the
Cantainer runtime and the [can format](can-format.md). Reference implementation: the Can Hub
generator in [cantainer/cans](https://github.com/cantainer/cans) (`ci/hub.py`), which publishes
`https://cantainer.github.io/cans/index.json`.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. What a catalog is

A **catalog** is one JSON file that lists the cans a publisher offers: what each can is for,
where it is, which versions exist and what its label says. People and agents read it to *find*
cans: a website renders it, and `cant search` reads it.

The official namespace reserves the names `search`, `info`, `list`, `source`, `help`,
`update`, `run` and `x` for `canx`'s commands: its catalog MUST NOT list a can of those names.

**A catalog is untrusted metadata.** It never grants a right, never makes a publisher
trusted and never changes what a reference resolves to. Trust comes only from the can:
- its signature, checked against the user's trust policy when the can is pulled;
- its digest;
- the approval of its label.

Everything a catalog says about a can's rights, digests or signer is what the publisher
*claims*. A reader that shows those claims MUST label them as claims until the can has been
pulled and checked. Once it has, the reader MUST report any difference between claim and can.

## 2. Encoding and limits

- UTF-8 JSON (RFC 8259), one object, served over HTTPS (a reader MUST refuse `http:`).
- The file MUST be at most 5 MiB and list at most 1,000 cans. A reader MUST stop reading at
  5 MiB and refuse the catalog.
- String limits, in Unicode scalar values (a reader MUST refuse a catalog that breaks one):

  | Field | Limit |
  |---|---|
  | `name` | 64, `[a-z0-9][a-z0-9._-]*` (the can format's name rule) |
  | `description` | 300 |
  | `title` | 60 |
  | `variables` | at most 32; each `name` at most 64, `[A-Z_][A-Z0-9_]*`, sorted by name, no repeats; `description` 200 |
  | `category` | 32, `[a-z0-9-]+` |
  | `keywords` | at most 10, each at most 32, `[a-z0-9-]+` |
  | any URL | 2,048, `https:` only |
  | any other string | 1,024 |

- Strings MUST NOT contain control characters (U+0000-U+001F, U+007F-U+009F). A reader that
  prints catalog text to a terminal or a web page MUST still escape it; the rule here only
  helps.
- `cans` MUST be sorted by `name`, and names MUST be unique.
- **Versioning.** `catalog_version` is an integer, the major version. A reader MUST refuse a
  major version it doesn't know. It MUST ignore object members it doesn't know, at any depth,
  so a minor addition doesn't need a new major version.

## 3. Top level

```json
{
  "catalog_version": 1,
  "publisher": {
    "name": "Cantainer",
    "namespace": "ghcr.io/cantainer",
    "url": "https://cantainer.github.io/cans/"
  },
  "generated": "2026-12-16T12:00:00Z",
  "cans": [ ... ]
}
```

| Member | Required | Meaning |
|---|---|---|
| `catalog_version` | yes | `1` |
| `publisher.name` | yes | who publishes the catalog, for display |
| `publisher.namespace` | yes | registry and repository prefix of every can (`REGISTRY/PATH`, no tag) |
| `publisher.url` | no | the publisher's page for people |
| `generated` | yes | when the file was made, RFC 3339 UTC |
| `cans` | yes | the entries (§4) |

Every can's reference MUST be `publisher.namespace` + `/` + its `name`. A reader MUST refuse an
entry that names another registry. A catalog can't point a name somewhere else.

## 4. A can

An entry describes the can's newest version (`latest`) in full. Its other versions are listed
with digests only.

```json
{
  "name": "server-memory",
  "description": "MCP knowledge-graph memory server (stdio)",
  "category": "mcp-server",
  "keywords": ["memory", "knowledge-graph"],
  "homepage": "https://github.com/modelcontextprotocol/servers",
  "upstream": { "type": "npm", "name": "@modelcontextprotocol/server-memory", "version": "2.2.3" },
  "latest": "2.2.3",
  "tags": { "latest": "2.2.3", "2": "2.2.3", "2.2": "2.2.3" },
  "versions": [
    {
      "version": "2.2.3",
      "index": "sha256:…",
      "platforms": [
        { "platform": "linux/amd64", "manifest": "sha256:…", "built": "2026-12-16T09:12:00Z",
          "reports": [
            { "label": "gitleaks", "tool": "gitleaks 8.30.1", "started": "2026-12-16T09:40:02Z",
              "results": 0, "levels": {}, "severities": {} }
          ] },
        { "platform": "linux/arm64", "manifest": "sha256:…", "built": "…", "reports": [] }
      ]
    }
  ],
  "rights": { "write": ["~/.local/share/mcp-memory"] },
  "label": [ { "text": "read and write ~/.local/share/mcp-memory", "notable": true },
             { "text": "no network", "notable": false } ],
  "signer": {
    "identity": "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main",
    "issuer": "https://token.actions.githubusercontent.com"
  },
  "sbom": { "files": 412, "bytes": 61234567, "packages": 97, "licensed": 97,
            "licenses": { "MIT": 88, "ISC": 6, "BSD-3-Clause": 3 } },
  "copyleft": [],
  "tests": ["create_entities", "add_observations", "search_nodes"],
  "recipe": { "url": "https://github.com/cantainer/cans/blob/7ea945c/recipes/server-memory/Canfile" }
}
```

| Member | Required | Meaning |
|---|---|---|
| `name` | yes | the can's name; its reference is `NAMESPACE/name` |
| `description` | yes | one line, from the can's manifest |
| `title` | no | a display name ("GitHub MCP Server"); `name` stays what people type |
| `variables` | no | what the variables it receives are for, as the publisher describes them: `name`, `required` (the program needs it; default `false`), `description`. Each MUST be one the can receives (`rights.env`); `cant catalog check --pull` checks it. Help, not a right |
| `category` | no | one word for browsing (§4.1) |
| `keywords` | no | search words |
| `homepage` | no | the upstream project's page |
| `upstream` | no | what the can was built from: `type` (`npm`, `pypi`, `url`), `name`, `version` |
| `latest` | yes | the version the rest of the entry describes; MUST be in `versions` |
| `tags` | no | moving tag → version (`latest`, `2`, `2.2`) |
| `versions` | yes | newest first; at least one (§4.2) |
| `rights` | yes | the label of `latest`, as the can format's rights object (§4.3) |
| `label` | yes | `rights` in plain words, one line each, `notable` marking those that deserve attention |
| `signer` | no | who signs the can, as the publisher claims it: `identity` and `issuer` (keyless) or `key` (`sha256:…` of the public key) |
| `sbom` | no | counts from the SBOM of `latest`: `files`, `bytes`, `packages`, `licensed`, and `licenses`: license → number of packages |
| `copyleft` | no | packages under a copyleft license, `"name version"`; their sources travel with the can (`cant pull --sources`) |
| `tests` | no | MCP tool names the publisher's CI calls before publishing |
| `recipe` | no | `url` of the source the can was built from, at the commit that built it |

### 4.1 Categories

`category` is one of: `mcp-server`, `developer-tools`, `security`, `data`, `web`, `ai-model`,
`cloud`, `productivity`. A reader MUST accept a category it doesn't know, and show it as
"other". New categories are a minor addition.

### 4.2 Versions

| Member | Required | Meaning |
|---|---|---|
| `version` | yes | the version tag |
| `index` | yes | digest of the can's image index (what `NAME:version` resolves to when the catalog was generated) |
| `released` | no | when the version was released, RFC 3339: for Cantainer's catalog, the commit that first set it in its recipe; a rebuild is no release (added 2026-12-20; a minor addition) |
| `platforms` | yes | one entry per platform in the index |
| `platforms[].platform` | yes | `os/architecture` (`linux/amd64`, `darwin/arm64`) |
| `platforms[].manifest` | yes | that platform's image manifest digest |
| `platforms[].built` | no | the SBOM's timestamp |
| `platforms[].size` | no | bytes a pull of that platform downloads: its manifest's config and layers (added 2026-12-20; a minor addition) |
| `platforms[].reports` | no | the newest signed report per scanner: `label`, `tool`, `started`, `results`, `levels` (SARIF level → count), `severities` (security severity → count), and `incomplete` (up to five reasons, each at most 200 characters) when the scan didn't cover everything; such a report must never be shown as clean |

Digests are `sha256:` followed by 64 lowercase hexadecimal digits. Only `latest` needs
`platforms[].built` and `reports`. Older versions MAY omit them.

### 4.3 Rights

`rights` has the shape `cant inspect --json` prints. Every member is optional, and an absent
member means the can doesn't ask for that right:

| Member | Meaning |
|---|---|
| `read`, `write` | paths, as the manifest writes them (`~/…`, `$CWD/…`) |
| `network` | absent: no network; `"any"`; or `{"hosts": {"hosts": ["host:port"], "from_env": ["VAR"]}}` |
| `unix_sockets`, `chmod_by_path` | `true` when asked for |
| `exec`, `cants` | programs and cants it may run |
| `env` | environment variables it receives |

The can format guarantees that every platform of a can carries the same manifest, so one
`rights` object holds for all of them.

## 5. Signing the catalog

A publisher SHOULD sign the file. Cantainer's catalog is signed with a cosign keyless
attestation, its bundle at the same URL plus `.sigstore.json`: a DSSE envelope over an in-toto
statement whose subject is the file's SHA-256, predicate type
`https://cantainer.github.io/cantainer/spec/catalog/v1`, and predicate
`{"catalog_version", "generated"}` copied from the file (`cosign attest-blob`; check it with
`cosign verify-blob-attestation --type …`). Until 2026-12-23 it was a `sign-blob` message
signature, which `cant`'s verifier can't check (design/CAN-HUB-CLI.md). A valid signature says
only *who generated the file*.
It doesn't make the file's claims true, and a reader MUST NOT treat an entry as verified
because the catalog is signed.

## 6. Reading a catalog safely

A reader:
- MUST refuse a catalog that breaks §2 or §3;
- MUST refuse an entry whose reference leaves `publisher.namespace`;
- MUST NOT let a catalog change what a short name resolves to (in `canx`, a short name always
  means `ghcr.io/cantainer/NAME`). A name a reader gives another publisher's cans
  (`SOURCE/NAME` in `cant`) MUST resolve through what the *user* recorded for that source (its
  namespace), never through what its catalog says; a catalog whose namespace differs from the
  recorded one MUST be refused;
- MUST refuse a catalog from a source other than the official one whose namespace is, or lies
  under, the official namespace (`ghcr.io/cantainer`);
- SHOULD flag another publisher's can whose name equals an official one or is one edit away
  from it;
- MUST escape catalog text for where it prints it: terminal control sequences in a terminal,
  HTML in a page;
- SHOULD cache the file and show how old the copy is.
