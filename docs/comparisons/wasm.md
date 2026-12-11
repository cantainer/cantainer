---
title: "Cantainer vs WebAssembly (WASI): capabilities for native binaries or Wasm modules"
description: >-
  WASI runtimes such as Wasmtime grant capabilities to Wasm modules by construction; Cantainer
  approximates that for native Linux binaries.
last_reviewed: 2026-12-11
---

# Cantainer vs WebAssembly (WASI)

**Summary.** A WebAssembly module under WASI can reach only what the runtime hands it: with
[Wasmtime](https://docs.wasmtime.dev/cli-options.html), `wasmtime --dir . foo.wasm` gives the
module the current directory and nothing else. That is capability security by construction, and
cleaner than anything a native sandbox can offer. The cost is that programs must be compiled to
WebAssembly. Cantainer runs the native binaries you already have and approximates capabilities
with Landlock and seccomp, so it inherits the Linux kernel's much larger attack surface.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · Wasmtime CLI docs read, not run
([methodology](methodology.md)).*

| | WASI (Wasmtime) | Cantainer |
|---|---|---|
| Programs | compiled to WebAssembly | unmodified native Linux binaries |
| Capabilities | granted by the runtime (`--dir`, `-S` WASI options) | granted by the kernel's Landlock and seccomp, from a manifest |
| Attack surface | the runtime's | the Linux kernel's system calls (filtered) |
| Platforms | any the runtime supports | Linux ≥ 6.2 |
| Distribution | varies; OCI artifacts possible ([Wassette](mcp-runners.md#wassette) loads components from OCI) | cans in OCI registries |

**Choose WASI** when you can build the program for it, or need to run untrusted code across
platforms. **Choose Cantainer** for existing Linux tools, Node.js and Python programs, and MCP
servers as they are published.

## References

- [Wasmtime CLI options](https://docs.wasmtime.dev/cli-options.html),
  [releases](https://github.com/bytecodealliance/wasmtime/releases)
- Cantainer: [architecture](../architecture/index.md)
