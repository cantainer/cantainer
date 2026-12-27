# cant-import

The engine behind [Cantainer](https://github.com/cantainer/cantainer)'s `cant import`: package
references (`npm://`, `pypi://`, `github://`) with their canonical identities, the package
descriptor an adapter builds from a registry's documents, metadata sources that read only their
registry's hosts or a recorded fixture, and a pure planner that turns a descriptor into an
import plan (status, reason codes, proposed rights) and a draft Canfile for `cant-build`.

Part of Cantainer; not meant to be used on its own. Licensed MIT OR Apache-2.0.
