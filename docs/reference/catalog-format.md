---
description: >-
  The catalog format: a JSON file listing a publisher's cans, their versions, digests and
  labels, for search. Untrusted metadata; trust comes from the can.
---

# The catalog format

A catalog is one JSON file that lists the cans a publisher offers: name, display name,
description, category, what each variable it receives is for (and whether it's required),
versions with their digests, the label of the newest version in plain words, the
signer it's published with, its SBOM counts and its newest scan reports. Can Hub publishes
Cantainer's own catalog at `https://cantainer.github.io/cans/index.json`, and the Can Hub
pages are rendered from it.

**A catalog only helps you find cans.** It can't grant a right, make a publisher trusted or
change what a name runs:

- `canx NAME` always means `ghcr.io/cantainer/NAME`, whatever any catalog says, and
  `canx SOURCE/NAME` the namespace you recorded when you added that source;
- `cant pull` checks the can's signature against your [trust policy](../guides/using-cans.md#trust-policy),
  not the catalog's;
- you approve the label the can carries, not the one the catalog shows.

What a catalog says about a can's rights, digests or signer is the publisher's claim until the
can is pulled. [`cant search` and `cant info`](../guides/using-cans.md#finding-cans) read
Cantainer's catalog and the [ones you added](../guides/using-cans.md#other-catalogs), show
those claims as claims, and `cant info --verify` checks them against the can.

Anyone can publish a catalog of their own cans: `cant catalog build` makes one from Canfiles
and the pushed cans, and `cant catalog check` checks it as a reader would
([Publishing cans](../guides/publishing-cans.md)).

The catalog is signed with a cosign keyless attestation, `index.json.sigstore.json` beside it
(predicate type `https://cantainer.github.io/cantainer/spec/catalog/v1`), by the cans workflow
that publishes it; `cant` uses a new copy only when it checks out. Another publisher's catalog
is signed the same way, by the identity given to `cant source add`. The names `search`, `info`,
`list`, `source`, `help`, `update`, `run` and `x` are reserved for `canx`'s commands.

Limits a reader enforces:
- 5 MiB and 1,000 cans at most;
- HTTPS only;
- field lengths and character sets;
- no control characters;
- every can under the publisher's own registry namespace.

Unknown fields are ignored; an unknown major version is refused.

The full specification is
[spec/catalog-format.md](https://github.com/cantainer/cantainer/blob/main/spec/catalog-format.md)
in the repository.
