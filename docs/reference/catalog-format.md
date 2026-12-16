---
description: >-
  The catalog format: a JSON file listing a publisher's cans, their versions, digests and
  labels, for search. Untrusted metadata; trust comes from the can.
---

# The catalog format

A catalog is one JSON file that lists the cans a publisher offers: name, description,
category, versions with their digests, the label of the newest version in plain words, the
signer it's published with, its SBOM counts and its newest scan reports. Can Hub publishes
Cantainer's own catalog at `https://cantainer.github.io/cans/index.json`, and the Can Hub
pages are rendered from it.

**A catalog only helps you find cans.** It can't grant a right, make a publisher trusted or
change what a name runs:

- `canx NAME` always means `ghcr.io/cantainer/NAME`, whatever any catalog says;
- `cant pull` checks the can's signature against your [trust policy](../guides/using-cans.md#trust-policy),
  not the catalog's;
- you approve the label the can carries, not the one the catalog shows.

What a catalog says about a can's rights, digests or signer is the publisher's claim until the
can is pulled.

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
