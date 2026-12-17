# The can format

**Version:** 1.0-draft (2026-11-16; `$CAN` in `entrypoint.args` added 2026-11-28; one manifest
for every platform 2026-11-29). This document is versioned on its own, apart from the
Cantainer runtime. Another runtime can implement it without implementing Cantainer. Reference
implementation: [Cantainer](https://github.com/cantainer/cantainer) (`cant pack`, `cant run`).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. What a can is

A **can** is one executable, the files it needs (its dynamic-library closure and data), a
**manifest** that says what the program may do, and an SBOM, distributed as an
[OCI artifact](https://github.com/opencontainers/image-spec/blob/main/manifest.md#guidance-for-an-empty-descriptor)
(OCI image-spec 1.1, distribution-spec 1.1). Its purpose is to carry a machine-readable permission
label with the tool: a person, an agent or a policy can read the label before the tool runs,
and the runtime enforces it.

This specification defines the artifact, the manifest fields that matter to other parties, the
rules for reading a can safely, and how a can is signed. It does **not** define how a runtime
enforces the label. Enforcement is the runtime's business, but §8 says what a runtime MUST tell
the user when it cannot enforce a part of the label.

## 2. Artifact layout

A can is published as an **image index** (`application/vnd.oci.image.index.v1+json`) with one
image manifest per platform.

### 2.1 Image index

- `artifactType` MUST be `application/vnd.cantainer.can.v1`.
- Each entry in `manifests` MUST have `platform.os` and `platform.architecture`
  (`linux/amd64`, `linux/arm64` and `darwin/arm64` at the time of writing; GOOS and GOARCH
  names as in the OCI spec, so macOS is `darwin`). A runtime MUST select the entry matching its
  own platform and MUST refuse a can that has none.
- **Every platform carries the same manifest, apart from `[pack]`.** The configs of every
  entry's image manifest MUST be equal once their `[pack]` tables (§3.1) are removed, so what a
  can may do doesn't depend on the machine it runs on. `[pack]` records how each platform's
  tree was assembled, which differs between platforms (a Linux build ships Debian's copyright
  files, a darwin build has none). Configs with the same digest are equal; otherwise a runtime
  fetches each config and compares them. A runtime MUST check this before running any
  platform's build (every entry's image manifest and, where digests differ, its config; no
  other blobs) and MUST refuse a can that breaks it. Builds for different platforms are
  otherwise independent: their trees, files and SBOMs differ. (Cantainer before 0.0.45
  requires the same config digest, and refuses a can whose platforms' `[pack]` tables differ.)
- A can for a single platform MAY be published as a bare image manifest.

### 2.2 Image manifest (per platform)

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "artifactType": "application/vnd.cantainer.can.v1",
  "config": { "mediaType": "application/vnd.cantainer.can.manifest.v1+toml", "digest": "sha256:…", "size": 812 },
  "layers": [
    { "mediaType": "application/vnd.cantainer.can.tree.v1+json", "digest": "sha256:…", "size": 14211 },
    { "mediaType": "application/vnd.cyclonedx+json",             "digest": "sha256:…", "size": 90314 },
    { "mediaType": "application/vnd.cantainer.can.file.v1",       "digest": "sha256:…", "size": 3456789 },
    { "mediaType": "application/vnd.cantainer.can.bundle.v1",     "digest": "sha256:…", "size": 1048576 }
  ],
  "annotations": {
    "org.cantainer.can.format": "1",
    "org.opencontainers.image.title": "git",
    "org.opencontainers.image.version": "2.47.1",
    "org.opencontainers.image.created": "2026-11-01T00:00:00Z",
    "org.opencontainers.image.source": "https://example.com/acme/git-can"
  }
}
```

| Part | Media type | Rules |
|---|---|---|
| `config` | `application/vnd.cantainer.can.manifest.v1+toml` | The can's **manifest** (§3). Exactly one. |
| layer 0 | `application/vnd.cantainer.can.tree.v1+json` | The **tree** (§4). Exactly one, first. |
| SBOM | `application/vnd.cyclonedx+json` | CycloneDX 1.6 JSON. Exactly one (§6). |
| file | `application/vnd.cantainer.can.file.v1` | The raw bytes of one file. The digest is the SHA-256 of the file. |
| compressed file | `application/vnd.cantainer.can.file.v1+gzip` | One file as a gzip stream (format 2). The descriptor's digest is the SHA-256 of the compressed blob; its annotation `org.cantainer.file.digest` is the SHA-256 of the file it decompresses to, the digest the tree names. |
| bundle | `application/vnd.cantainer.can.bundle.v1` | Concatenated contents of many small files, with no header (§4.3). |
| compressed bundle | `application/vnd.cantainer.can.bundle.v1+gzip` | A bundle as one gzip stream (format 3); `org.cantainer.file.digest` is the bundle's own digest, which the tree's `bundle.digest` names. |
| xz file | `application/vnd.cantainer.can.file.v1+xz` | One file as one xz stream (format 4); otherwise as a compressed file. |
| xz bundle | `application/vnd.cantainer.can.bundle.v1+xz` | A bundle as one xz stream (format 4); otherwise as a compressed bundle. |

- **One blob per file.** Identical files in different cans have the same digest, so a registry
  stores them once and a client downloads only blobs it does not have. A can MUST NOT use tar
  or any other archive layer.
- **Compression (format 2).** A file MAY be stored as one gzip stream instead of its raw bytes,
  which typically makes a can's download a third of its size. A packer SHOULD compress only when
  it saves enough to matter, and MUST compress deterministically (no name or time in the gzip
  header, a fixed level), so the same file always gives the same blob and cans stay
  reproducible. A runtime MUST verify the compressed blob's digest before decompressing it,
  MUST decompress at most the tree's `size` plus one byte, and MUST verify the result against
  the tree's digest. A runtime stores and deduplicates files by their own digest, so a
  compressed and an uncompressed blob of the same file are the same file once installed.
- **xz (format 4).** A file or bundle MAY be one xz stream instead, under the same rules: about a
  third smaller than gzip on executables (an 83 MB Go binary: 19.6% of its size against 29.9%),
  for about four times the decompression time. The reference packer writes xz at preset 9,
  single-threaded, with a CRC-64 check and the dictionary no larger than the file rounded up to
  a power of two (at least 4 KiB, at most 64 MiB), so the output depends only on the file. A
  runtime SHOULD refuse an xz stream that needs much more memory than that (the reference
  runtime: 256 MiB).
- Every digest referenced by the tree MUST appear in `layers`, as a file or bundle layer's digest
  or a compressed layer's `org.cantainer.file.digest`. A registry that garbage-collects
  unreferenced blobs would otherwise delete them. A layer not referenced by the tree (other than
  the tree and the SBOM) MUST be ignored.
- The manifest SHOULD stay under 4 MiB, which distribution-spec 1.1 says clients and registries
  should support. At about 170 bytes per layer descriptor, that is roughly 20,000 files. §4.3
  describes bundles for larger trees.
- The `org.cantainer.can.format` annotation is `"4"` for this version (`"3"`: gzip only;
  `"2"`: no compressed bundles; `"1"`: no compression). A runtime MUST refuse a can with a format it doesn't know, so a runtime that
  reads only format 1 refuses a format 2 can instead of misreading it.

## 3. The manifest

The config blob is a TOML document in the Cantainer manifest format
([docs/reference/manifest.md](../docs/reference/manifest.md)). A can's manifest uses `manifest_version = 2`, which
adds to version 1:

| Addition | Meaning |
|---|---|
| `$CAN` | In any path, the root directory of the can's files (§5). |
| `$CAN` in `entrypoint.args` | An argument that is exactly `$CAN` or starts with `$CAN/` MUST be replaced by that path in the materialized root, so an interpreter can be given a script the can carries (`args = ["$CAN/opt/app/server.js"]`). Nothing else in an argument is expanded: `~`, `$CWD` and `--opt=$CAN/x` are passed as written. Cantainer before 0.0.5 does not expand them and passes the literal text. |
| `[pack]` | Packing instructions. A runtime MAY ignore this table; it records how the can was made (see §3.1). |
| `capabilities.network = { allow = ["api.github.com:443"] }` | Network access limited to the listed `host:port` pairs, as an alternative to `true`/`false`. See §8. |

The label that is shown to people and policies is the manifest's `[capabilities]`, `[env]`,
`[args]` and `[entrypoint]` tables. A reader MUST treat unknown tables and fields as an error
(manifests are strictly validated), so a field a newer format adds cannot be silently ignored
by a runtime that would then enforce less than the publisher declared.

### 3.1 `[pack]`

```toml
[pack]
include  = ["/usr/lib/git-core", "/usr/share/git-core/templates"]  # trees copied into the can
exclude  = ["**/*.pyc", "**/__pycache__"]
elf_roots = ["/usr/lib/git-core"]      # ELF files here also get their DT_NEEDED closure bundled

[pack.sources]                         # copyleft obligations, see design/CANS.md §8
offer = "https://example.com/acme/git-can/sources"
```

`include` paths are absolute paths on the packing machine; each appears at the same path inside
the can's root. `[pack]` describes one platform's build: its paths and `elf_roots` may differ
between the platforms of a can (§2.1).

## 4. The tree

The tree is a JSON document listing everything in the can's root:

```json
{
  "version": 1,
  "entries": [
    { "path": "usr/bin/git", "type": "file", "mode": "0755", "size": 3456789, "digest": "sha256:…" },
    { "path": "usr/lib/x86_64-linux-gnu/libc.so.6", "type": "file", "mode": "0755", "size": 2125328, "digest": "sha256:…" },
    { "path": "usr/share/git-core/templates/description", "type": "file", "mode": "0644", "size": 73,
      "digest": "sha256:…", "bundle": { "digest": "sha256:…", "offset": 4096, "length": 73 } },
    { "path": "usr/bin/git-upload-pack", "type": "symlink", "target": "git" },
    { "path": "usr/share/git-core", "type": "dir", "mode": "0755" }
  ],
  "entrypoint": {
    "path": "usr/bin/git",
    "loader": "lib64/ld-linux-x86-64.so.2",
    "library_path": ["usr/lib/x86_64-linux-gnu"]
  }
}
```

### 4.1 Path and entry rules

A runtime MUST reject the whole can if any of these is violated:

- `path` is relative, uses `/` separators, is normalized (no `.` or `..` components, no empty
  components, no trailing `/`), contains no NUL, and is unique in the tree.
- Every parent directory of an entry is itself an entry of type `dir`.
- `type` is `file`, `dir` or `symlink`. There are no hard links, device nodes, FIFOs or sockets.
- `mode` is `"0755"` or `"0644"` for files and `"0755"` for directories. No other permission
  bits exist, in particular no setuid, setgid, sticky or group/other write. Ownership,
  extended attributes and timestamps are not part of the format. A runtime sets owner to the
  current user and timestamps to a constant.
- A symlink's `target` is relative and, resolved against the symlink's directory, stays inside
  the root. It MUST NOT be absolute, and MUST NOT leave the root through `..`, even if it
  would come back.
- `digest` is the SHA-256 of the file contents, and `size` its length. A runtime MUST verify
  both when it stores the file.
- Paths that differ only in case or Unicode normalization are allowed, and a runtime on a
  filesystem that cannot hold both MUST refuse the can (macOS's default APFS volumes fold
  case: a darwin build SHOULD avoid such paths).

### 4.2 `entrypoint`

- `path` names a `file` entry: the program to run.
- For a dynamically linked program, `loader` names the ELF interpreter's `file` entry (the
  bundled `ld-linux`), and `library_path` lists directories (`dir` entries) searched for
  shared libraries, in order. The runtime runs the program through the bundled loader and
  never through the host's. For a static program both are omitted. A darwin build (§4.5) has
  neither.
- All paths in `entrypoint` are relative to the root, like tree paths.

### 4.3 Bundles

Many small files make a large manifest and many requests. A packer MAY store files smaller
than 64 KiB in **bundles**: blobs with media type `application/vnd.cantainer.can.bundle.v1` that
are the plain concatenation of file contents, with no header or padding. A file entry then
carries `"bundle": {"digest", "offset", "length"}` in addition to its own `digest` and `size`
(`length` MUST equal `size`). A runtime reads the byte range from the bundle and MUST verify the
file's `digest` after extraction.

**One bundle per package.** A packer SHOULD make one bundle per package version (an npm or PyPI
package as listed in the SBOM), containing that package's small files in byte-wise ascending
order of their path *relative to the package root*, so that the same package version produces
the same bundle, with the same digest, in every can. Files that belong to no package MAY be
grouped by directory in the same way. ELF and Mach-O files and anything over 64 KiB SHOULD stay
individual blobs so that they deduplicate across cans. A packer SHOULD use bundles only for trees with many
small files (`node_modules`, `site-packages`).

The order is by path *relative to the package root* so that a package installed at different
places in different cans gives the same bundle; the reference packer orders by the path with the
can's own directory (`opt/can/<name>/`) left out, which is the same thing for the presets'
layouts. A bundle MAY be compressed like a file (§2.2, format 3): the runtime then checks the
compressed blob, decompresses at most the end of its last file plus one byte, and checks the
bundle's digest before reading files from it. Measured 2026-11-30: `mcp-server-fetch` (3,626
files) is 220 blobs with 47 bundles, `server-memory` (728 files) 36 blobs.

### 4.4 The root

The tree describes a root directory. A runtime materializes it on disk (the reference runtime
uses hard links into a content-addressed store) at a location it chooses, and `$CAN` in the
manifest stands for that location. Programs find their own files with `$ORIGIN`-relative
library paths and relative layouts, because the root mirrors the packing machine's directory
structure for every packed path.

### 4.5 Darwin platforms

A `darwin` build runs on macOS with the system's own libraries (libSystem and the frameworks in
the dyld shared cache), as a Linux build runs on the host's kernel:

- Its programs and libraries are Mach-O files with arm64 code (thin, or universal with an
  arm64 slice). Each file of a type the system loads (executables, dylibs, bundles) MUST carry
  a code signature: Apple silicon kills unsigned code at start. A packer SHOULD keep upstream's
  bytes and signatures; changing a signed file (stripping it) breaks its signature.
- It holds no ELF files, no ELF interpreter and no `library_path` (§4.2): the entrypoint is run
  directly.
- The tree holds no files from the macOS system volume (`/System`, `/bin`, `/sbin`, `/usr` but
  `/usr/local`): macOS runs its own programs only from where they're installed.
- The macOS version a build needs is the oldest its files support; the reference builder
  picks wheels and runtimes for macOS 14 and records it in the SBOM (§6).

## 5. Reading a can safely

Everything in a can is untrusted until the signature (§7) and the runtime's policy accept it.
A runtime:

1. MUST verify each blob's SHA-256 against its descriptor before using it, and MUST NOT trust
   sizes from a registry beyond the descriptor.
2. MUST apply §4.1 before writing any file, and MUST write only inside the can's own root. It
   MUST create files without following symlinks (for example `O_NOFOLLOW|O_EXCL`, or
   `openat2` with `RESOLVE_BENEATH`).
3. MUST enforce a limit on the total unpacked size, number of entries and path length, and
   SHOULD default them to values that a normal can fits in comfortably (suggested: 4 GiB,
   100,000 entries, 4,096 bytes).
4. MUST NOT execute anything from the can during unpacking.
5. MUST parse the manifest with the strict rules of §3 and MUST refuse a can whose manifest
   grants access the runtime's own protected-path list forbids, rather than ignoring the
   grant.

## 6. SBOM

The SBOM is a CycloneDX 1.6 JSON document. It MUST list a component for each package that
contributed files (name, version, `purl`, SPDX license identifier or expression, and the
SHA-256 of each shipped file as `hashes`). A component under a copyleft license SHOULD carry an
`externalReferences` entry of type `source-distribution`. The runtime-relevant parts are the
component list (for vulnerability audits) and the licenses and source references (for the
obligations in the publisher's jurisdiction). The SBOM is informative to a runtime; the
manifest is normative.

Where a package's licenses are stated in a file rather than an expression (Debian's
`usr/share/doc/<package>/copyright` lists them file by file), the component's license is
`{"license": {"name": "see <path>"}}` and a property `cantainer:license-file` gives the path in
the can. A component whose license expression or license file names a copyleft license (GPL,
LGPL, AGPL, MPL, EPL, EUPL, CDDL, OSL, CPL, MS-RL, CC-BY-SA, Sleepycat) carries the property
`cantainer:copyleft` = `true`. Each shipped file names its package in the property
`cantainer:package` (its `purl`, or `unknown`). A Debian package's component names the source
package it was built from in `cantainer:source-package` and `cantainer:source-version`
(`libc6` comes from `glibc`): vulnerability databases such as OSV list Debian advisories by
source package.

The document's `metadata.properties` name the platform the build is for in `cantainer:platform`
(`linux/amd64`, `darwin/arm64`). A darwin build's SBOM has no component for macOS itself, which
is the platform rather than part of the can; `cantainer:requires` names the oldest macOS it
needs (`macOS 14`).

## 7. Signatures

A can SHOULD be signed, and a runtime SHOULD refuse an unsigned can unless its user says
otherwise in local policy (never in a per-run flag that a caller such as an agent could set).

- The signature covers the **digest of the image index** (or the bare manifest). That covers
  every platform manifest, config, tree and blob through their digests.
- It is a [Sigstore bundle](https://docs.sigstore.dev/about/bundle/) (version 0.3 or later),
  stored as an OCI 1.1 **referrer** of the signed manifest: an image manifest with `subject`
  set to the signed descriptor, `artifactType`
  `application/vnd.dev.sigstore.bundle.v0.3+json` and the bundle as its single layer. This is
  what `cosign sign` (version 3) writes. A client finds it through the referrers API, falling
  back to the referrers tag schema of distribution-spec 1.1 (tag `sha256-<hex>`) where the
  registry has no such API (ghcr.io and CNCF distribution are two).
- The bundle's content is a DSSE envelope with an in-toto statement (v1) whose subject is the
  signed digest and whose `predicateType` is `https://sigstore.dev/cosign/sign/v1`. Other
  statements about the same digest (attestations: an SBOM, a scan report) are not signatures.
- **Keyless:** the bundle's certificate binds the signer to an OIDC identity (for example a
  GitHub Actions workflow, `https://github.com/acme/git-can/.github/workflows/pack.yml@refs/tags/v2.47.1`,
  issuer `https://token.actions.githubusercontent.com`), and the transparency-log inclusion
  proves it was made while the certificate was valid. **Key-based:** a public key, identified
  by its fingerprint.
- A verifier MUST check the signature against a trust root it obtained through TUF (or the
  user's own), MUST check the signer's identity against policy (a valid signature from *someone*
  is not enough), and SHOULD record the signed time so that it can detect a downgrade (§9).

### 7.1 Scan reports

A scan report about a can (what a scanner found in its files) travels as an **attestation**,
a Sigstore bundle stored and found exactly as a signature is (§7), whose in-toto statement has
the same subject (the index digest) and `predicateType`
`https://cantainer.github.io/cantainer/spec/report/v1`. `cosign attest --type <that URI>
--predicate FILE` writes one; the manifest of its referrer carries the annotation
`dev.sigstore.bundle.predicateType` with the type, so a client can pick reports without
downloading other bundles.

The predicate is `{"record": RECORD, "sarif": SARIF}`:

- `SARIF` is the scanner's report, a SARIF 2.1.0 log.
- `RECORD` describes the scan (`record_version` 1): `can` (`digest`: the **platform manifest**
  the scanner read; one index can carry reports for each platform), `definition`, `scanner`
  and `converter` (each a `tool` with `name`, `version`, `digest`, `network`), `started` and
  `finished` (UTC, `YYYY-MM-DDTHH:MM:SSZ`), `tools`, and the counts `results`, `levels`,
  `security_severity` (the record `cant scan` writes; docs/reference/scanners.md).

A runtime SHOULD keep a report only if its signer is one its policy trusts to vouch for the
can, MUST check that the SARIF is a SARIF 2.1.0 log, and MUST NOT take a report about another
platform's manifest for this one's. A report is evidence about the can's files, never a
permission.

## 8. Honest labels

A runtime that cannot enforce some part of a manifest MUST NOT show the label as if it could.
In particular, for `capabilities.network = { allow = [...] }`:

- If the runtime can enforce host limits, it does, and the label reads "network to
  api.github.com".
- If it cannot, it MUST either refuse to run the can, or show and record the capability as
  **unrestricted network** ("this system cannot limit the can to api.github.com") and apply
  every policy and approval to that stronger capability. (The reference runtime does the
  latter until it has host enforcement.)

The same applies to any future field. Reading `network = false`, `fs.*`, `exec` and `env.pass`
requires only the kernel features the reference runtime already requires.

## 9. Versions and downgrades

`org.opencontainers.image.version` is the can's version. A signed can has a signed time (from
the transparency log). A runtime that keeps state SHOULD refuse a can whose signed time is
earlier than that of a can it has accepted from the same signer under the same name, unless the
user asks for it. Otherwise an attacker who controls a registry could serve an old, signed, but
vulnerable or over-privileged version.

## 10. Media types

| Media type | Used for |
|---|---|
| `application/vnd.cantainer.can.v1` | `artifactType` of can indexes and manifests |
| `application/vnd.cantainer.can.manifest.v1+toml` | config blob |
| `application/vnd.cantainer.can.tree.v1+json` | tree |
| `application/vnd.cantainer.can.file.v1` | one file |
| `application/vnd.cantainer.can.file.v1+gzip` | one file, gzip-compressed (format 2) |
| `application/vnd.cantainer.can.bundle.v1` | concatenated small files |
| `application/vnd.cantainer.can.bundle.v1+gzip` | a bundle, gzip-compressed (format 3) |
| `application/vnd.cantainer.can.file.v1+xz` | one file, xz-compressed (format 4) |
| `application/vnd.cantainer.can.bundle.v1+xz` | a bundle, xz-compressed (format 4) |
| `application/vnd.cantainer.can.sources.v1` | `artifactType` of a source-code referrer (design/CANS.md §8) |
| `application/vnd.cyclonedx+json` | SBOM |
| `application/vnd.dev.sigstore.bundle.v0.3+json` | signature, and scan report (§7.1) |

These names are provisional until the format reaches 1.0.
