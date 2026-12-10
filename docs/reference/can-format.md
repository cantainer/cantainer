---
description: >-
  The can format: an open specification for executables packed with their libraries,
  permissions and SBOM as OCI artifacts.
---

# The can format

A can is an OCI artifact: any OCI registry stores and serves it, and the
[OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md) is its
on-disk form (`cant pack -o x.can` writes one). What makes it a can:

- **An index** with one manifest per platform (`linux/amd64`, `linux/arm64`), so one digest
  names every architecture's build.
- **The cant's manifest** (version 2) as the config blob: entrypoint, arguments, capabilities and
  environment, with paths inside the can written as `$CAN/...`.
- **Files as blobs**, one per file rather than tar layers, so a file shared by many cans (libc,
  a runtime) is stored and downloaded once. Many small files (a package's modules) are grouped
  into **bundles**. A **tree** blob lists every path with its digest.
  Blobs are xz-compressed (gzip in older cans), or stored as they are when they don't
  compress.
- **An SBOM** listing every package with its version and license.
- **Annotations**: the source and revision a can was built from.
- **Signatures** as Sigstore bundles attached to the can, made by cosign.

The format is versioned, and `cant` refuses a can whose format it doesn't know. The full
specification, with the path rules, bundle layout, signature placement and the "honest label"
requirements, is
[spec/can-format.md](https://github.com/cantainer/cantainer/blob/main/spec/can-format.md) in the
repository.
