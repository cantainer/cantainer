# cant-proxy

The filtering HTTP `CONNECT` proxy behind [Cantainer](https://github.com/cantainer/cantainer)'s
network allow lists (`capabilities.network = { allow = ["api.github.com"] }`).

It accepts `CONNECT host:port` only, checks the name against the allow list before any DNS
lookup, resolves once, refuses names that resolve to private, loopback, link-local or other
special-purpose addresses, connects to the checked address and splices bytes both ways. It
logs one line per decision and never the payload. The rules are in
[design/NETWORK-ALLOWLIST.md](https://github.com/cantainer/cantainer/blob/main/design/NETWORK-ALLOWLIST.md) §6.

Part of Cantainer; not meant to be used on its own. Licensed MIT OR Apache-2.0.
