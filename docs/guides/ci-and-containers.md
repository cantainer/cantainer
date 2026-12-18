---
description: >-
  Running Cantainer in CI (GitHub Actions) and in Docker containers: installing cant, approving
  cans without a terminal, and enabling host allow lists.
---

# CI and containers

`cant` is one static binary with no daemon, so it runs in CI jobs and containers the same way as
on a desktop. Two things differ: there's no terminal to approve a can on, and the environment
may block the user namespaces that host allow lists need.

## GitHub Actions

```yaml
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install cant
        run: |
          npx -y -p @cantainer/canx@0.0.27 cant install
          sudo ~/.local/bin/cant install --system   # /usr/local/bin, with the AppArmor profile
          cant check
      - name: Run a tool confined to the checkout
        run: cant run git log --oneline -5
```

- Pin the version (`@0.0.27`) so CI doesn't change under you. The static binary from the
  [release](https://github.com/cantainer/cantainer/releases), checked against `SHA256SUMS`
  ([Install](../getting-started/install.md#static-binary)), works the same and needs no Node.
- GitHub's Ubuntu runners restrict user namespaces with AppArmor. `cant install --system` copies
  `cant` into a root-owned directory and loads its profile, so host allow lists are enforced.
  Without it, `cant run` limits such cants to their ports, and `canx` refuses them.
- `cant check` in the log records what the runner supports.

## Cans from a registry, without a terminal

A registry can runs only once its label is approved, and the question needs a terminal. In CI,
decide ahead of time:

```sh
cant approve ghcr.io/you/linter:1.4      # pulls it, checks the signature, approves its label
cant run ghcr.io/you/linter:1.4 src/
```

or write an approval policy and let each run check against it, storing nothing:

```toml
# ~/.config/cantainer/approve/ci.toml: what any can in this job may ask for, at most
[allow]
fs_ro   = ["$CWD"]
fs_rw   = []
network = "none"
env     = []
```

```sh
canx --approve-if-within ci ghcr.io/you/linter:1.4 src/
```

A can that asks for more than the policy allows is refused, with what it asked for. The policy is
read only from `~/.config/cantainer/approve/` or `/etc/cantainer/approve/`; see
[Approval](using-cans.md#approval) for the format. Registry logins go in `CANT_REGISTRY_USER`
and `CANT_REGISTRY_TOKEN`, which `cant` never passes to a cant.

## Docker and other containers

The image `ghcr.io/cantainer/cant` holds the static binary for amd64 and arm64:

```dockerfile
FROM debian:trixie
COPY --from=ghcr.io/cantainer/cant:0.0.27 /usr/bin/cant /usr/bin/cant
RUN ln -s cant /usr/bin/canx
```

Or install the release with the [install script](../getting-started/install.md#install-script)
(it needs `curl` or `wget`, and checks the signature too when `gpg` is in the image):

```dockerfile
RUN curl -fsSL https://cantainer.github.io/packages/install.sh | sh -s -- --dir /usr/local/bin
```

In GitHub Actions, [`cantainer/setup-cant`](#github-actions) stays the simpler way.

Landlock and seccomp work inside a container without extra privileges: `cant` restricts the
process it starts, within whatever the container already allows. Host allow lists need a user
and network namespace, which Docker's default seccomp profile refuses. Run the container with
the profile from the release, Docker's default plus `unshare` for those two namespaces only:

```sh
docker run --security-opt seccomp=cant-seccomp.json my-image cant check
```

Don't use `--privileged`, `seccomp=unconfined`, `apparmor=unconfined` or `SYS_ADMIN` for this:
they give the whole container far more than `cant` needs. In a container, `node_modules` and
`.venv` aren't mounted read-only for cants that write the project (the profile allows only the
network namespace).

Podman and other runtimes that use Docker's default seccomp profile need the same profile; the
`netns` line of `cant check` says whether host allow lists are enforced.

## Dev containers and VMs

On Windows, run `cant` in WSL 2 with a kernel of 6.2 or later, a dev container, or a Linux VM.
On a Mac with Apple silicon `cant` runs natively ([Cantainer on a Mac](../getting-started/macos.md));
`cantainer/setup-cant` installs it on `macos-15` and later runners. An Intel Mac needs a VM. The repository's
[`.devcontainer/`](https://github.com/cantainer/cantainer/tree/main/.devcontainer) and
[`dev/lima.yaml`](https://github.com/cantainer/cantainer/blob/main/dev/lima.yaml) are working
configurations.
