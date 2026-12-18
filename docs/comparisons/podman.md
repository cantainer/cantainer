---
title: "Cantainer vs Podman: rootless containers or confined executables"
description: >-
  Podman runs rootless, daemonless containers with signature policies; Cantainer confines one
  executable on the host. Compared, with Apptainer.
last_reviewed: 2026-12-11
---

# Cantainer vs Podman

**Summary.** [Podman](https://podman.io/) runs OCI containers without a central daemon, and
rootless Podman "is not, and will never be, root; it's not a setuid binary"
([rootless tutorial](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md)).
Like Cantainer, it needs no root service; unlike Cantainer, it gives the program its own userland
and namespaces. Podman verifies image signatures through a `policy.json` trust policy, an idea
Cantainer's trust policy shares.

*Reviewed 2026-12-11 · Cantainer 0.0.28 · Podman 5.7.0 tested (6.2.1 current)
([methodology](methodology.md)).*

## At a glance

| | Podman (rootless) | Cantainer |
|---|---|---|
| Architecture | `podman` forks the container runtime directly; user namespace with subordinate IDs | `cant` applies Landlock and seccomp and `exec`s the program |
| Needs | `/etc/subuid` and `/etc/subgid` entries, `newuidmap`/`newgidmap`; `pasta` for networking | Linux ≥ 6.2; user namespaces only for host allow lists |
| Userland | the image's | the host's, or the can's closure |
| Host files | mounts (`--volume src:dst:ro`) | manifest paths and files named on the command line |
| Network | `--network=none`, or pasta/bridge; no host allow list built in | off, on, or a host allow list |
| Resource limits | `--memory`, `--cpus`, `--pids-limit` (cgroups v2 for rootless) | none |
| Signature policy | [`policy.json`](https://github.com/containers/image/blob/main/docs/containers-policy.json.5.md): `signedBy` (GPG) or `sigstoreSigned` (keys, Fulcio, Rekor), per registry scope | `policy.toml`: keyless identity and issuer, or a key, per repository; Rekor required |
| Default policy | whatever `policy.json` says; its documentation strongly recommends `reject` as the default | registry cans need a matching entry; nothing is accepted by default except `ghcr.io/cantainer/*` |
| Services | Quadlet units for systemd | not a service manager |
| Startup, measured here | 74 ms (`podman run --rm alpine cat …`) | 1.5 ms |

## Side by side

Read `notes.txt` and nothing else, keep `~/.ssh` out of reach, no network. Tested.

=== "Podman"

    ```console
    $ podman run --rm --network=none --read-only --cap-drop=all \
        --security-opt no-new-privileges \
        -v "$PWD/notes.txt:/work/notes.txt:ro" -w /work docker.io/library/alpine:3.22 cat notes.txt
    meeting notes
    ```

    `~/.ssh` isn't mounted, so it doesn't exist in the container; `--network=none` leaves no
    network interface.

=== "Cantainer"

    ```console
    $ cant run cat notes.txt
    meeting notes
    $ cant run cat ~/.ssh/id_rsa       # refused: ~/.ssh is protected
    $ cant run curl https://example.com   # no network: curl can't resolve the host
    ```

**Signature policy, side by side.** Podman, accepting only images from one registry namespace
signed with a key (format from `containers-policy.json(5)`; not run here):

```json
{
  "default": [{"type": "reject"}],
  "transports": {"docker": {"ghcr.io/you": [
    {"type": "sigstoreSigned", "keyPath": "/etc/containers/you.pub",
     "signedIdentity": {"type": "matchRepository"}}]}}
}
```

Cantainer, accepting cans from one namespace signed by one CI workflow
([trust policy](../guides/using-cans.md#trust-policy)):

```toml
[[trust]]
match = "ghcr.io/you/*"
identity = "https://github.com/you/cans/.github/workflows/build.yml@refs/heads/main"
issuer = "https://token.actions.githubusercontent.com"
```

## Where they overlap

No root service, OCI registries, Sigstore signatures with a policy, seccomp. Podman's
`--network=none` plus a read-only mount reaches much the same outcome as a cant for a single
command, at the cost of an image and container startup.

## Differences and trade-offs

- **The program's world.** In Podman, the program sees its image; you bring host files in with
  mounts and map users. A cant sees host paths but can open only what it was granted.
- **Who decides the rights.** Podman's flags are chosen by whoever runs it (or a Quadlet unit);
  a can carries its rights and asks for approval.
- **Hiding.** Podman hides everything not mounted. Landlock refuses access but doesn't hide that
  a path exists.
- **Resources.** Podman limits memory, CPU and processes; Cantainer doesn't.

## Limits on each side

- Rootless Podman needs subordinate IDs configured (the test machine needed `usermod
  --add-subuids` before an image would unpack) and cgroups v2 for resource limits.
- Cantainer: no resource limits, Linux and macOS on Apple silicon only, experimental.

## When to choose which

- **Podman:** containers without a root daemon, services under systemd (Quadlet), programs that
  need their own userland, resource limits.
- **Cantainer:** individual tools and MCP servers working on host files, millisecond startup,
  permissions shipped with the program.

## Apptainer

[Apptainer](https://apptainer.org/docs/user/latest/) (formerly Singularity) runs SIF container
images, common in HPC. It signs and verifies images with `apptainer sign` and `apptainer verify`
(PGP keys, or X.509 certificates through DSSE), and pulls from `docker://` and `oras://`
registries. Its isolation options weren't reviewed for these pages. It suits shared clusters
running whole software environments; Cantainer targets single executables on a workstation or
CI runner.

## References

- [Podman releases](https://github.com/containers/podman/releases) (6.2.1),
  [`podman run`](https://docs.podman.io/en/latest/markdown/podman-run.1.html),
  [rootless tutorial](https://github.com/containers/podman/blob/main/docs/tutorials/rootless_tutorial.md),
  [Quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html),
  [`containers-policy.json(5)`](https://github.com/containers/image/blob/main/docs/containers-policy.json.5.md)
- [Apptainer user guide](https://apptainer.org/docs/user/latest/) (1.6.0)
- Cantainer: [using cans](../guides/using-cans.md), [security](../security/index.md)
