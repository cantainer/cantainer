# cant-build

The builder behind [Cantainer](https://github.com/cantainer/cantainer)'s `cant build`: it reads
and validates a Canfile, locks its sources (`cant build --lock`) and builds a reproducible can
from npm packages, Python wheels or upstream release archives, with an SBOM, licenses and
source pointers. The Canfile format is
[docs/reference/canfile.md](https://cantainer.github.io/cantainer/latest/reference/canfile/).

Package managers and `strip` run sandboxed by a `cant` the caller names. Part of Cantainer; not
meant to be used on its own. Licensed MIT OR Apache-2.0.
