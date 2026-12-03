# How Cantainer compares

These tools solve different problems, and several are excellent at theirs.

| | Unit | Isolation | Needs | Programs | Distribution |
|---|---|---|---|---|---|
| **Cantainer** | one executable | Landlock + seccomp, per-file grants from the command line | Linux ≥ 6.2, no root, no daemon | unmodified native binaries | cans in OCI registries, one blob per file, permissions attached (experimental) |
| **Docker / OCI containers** | a whole environment (image) | namespaces, cgroups, seccomp | a daemon (or rootless setup), images | anything in the image | images in OCI registries, tar layers |
| **Flatpak** | a desktop application | bubblewrap namespaces, portals | runtimes, app packaging | apps built for Flatpak | OSTree repositories (Flathub) |
| **bubblewrap** | whatever you configure | namespaces, bind mounts, seccomp | unprivileged user namespaces (or setuid) | unmodified native binaries | none |
| **Nix** | a package and its closure | none at runtime (build sandbox only) | the Nix store | packages built with Nix | binary caches |
| **pkgx** | a tool and its dependencies | none at runtime | the pkgx runtime | packaged tools | pkgx's package servers |
| **WASI** | a WebAssembly module | capability-based by construction | a Wasm runtime | programs recompiled to Wasm | varies (OCI artifacts possible) |

Honest differences:

- **Docker** isolates far more (process tree, network stack, resource limits) and is the right
  tool for services and reproducible environments. Cantainer doesn't build or ship images; it
  confines one command on the host you already have.
- **Flatpak** targets desktop apps, with portals for user-mediated access. Cantainer has no
  portals; the command line plays that role, which suits command-line tools.
- **bubblewrap** is a flexible, mature low-level sandbox. Cantainer is narrower: a declarative
  manifest, the powerbox, protected paths and attenuation, and user namespaces only for network
  allow lists. bubblewrap can hide paths entirely, which Landlock can't (a cant can still `stat`
  paths it can't open).
- **Nix** and **pkgx** are mature at distribution and dependency closure. Cans (experimental)
  also ship a program with its closure, but per executable, with its permissions attached, and as
  plain OCI artifacts. Unlike Nix, they don't rebuild or relocate anything; unlike either, they
  aren't a package manager. Neither Nix nor pkgx sandboxes programs at runtime.
- **Docker images** and cans both live in OCI registries. An image is an environment made of tar
  layers. A can is one executable plus the files it needs, stored one blob per file, so shared
  files such as libc are stored and downloaded once.
- **WASI** offers stronger, cleaner capability semantics, but programs must be compiled for it.
  Cantainer runs the binaries you already have, so it inherits Linux's larger attack surface.
