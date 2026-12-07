# Installing Cantainer

Cantainer runs on **Linux ≥ 6.2** (≥ 6.7 for Landlock network rules), x86_64 or aarch64. The
package is called **`cantainer`**; it installs the command **`cant`**, and **`canx`**, the same
binary under another name for running published cans ([USING-CANS.md](USING-CANS.md#canx)).

| You use | Install with |
|---|---|
| Debian, Ubuntu | [APT repository](#debian-and-ubuntu-apt) → `sudo apt-get install cantainer` |
| Fedora, RHEL, openSUSE | [RPM repository](#fedora-rhel-opensuse-rpm) → `sudo dnf install cantainer` |
| Homebrew (on Linux or WSL) | `brew install cantainer/tap/cantainer` |
| Arch Linux | `cantainer-bin` on the AUR (coming soon) |
| Rust's cargo | `cargo binstall cantainer` (prebuilt) or `cargo install cantainer` |
| Node.js (npm, npx) | [`npx -y @cantainer/canx REF`](#npm) or `npm install -g @cantainer/canx` |
| A container image | [`COPY --from=ghcr.io/cantainer/cant`](#container-image) in your Dockerfile |
| Anything else | [static binary](#static-binary) |

Every channel installs the same static binary, built and signed by the
[release workflow](RELEASING.md), with shell completions and man pages (except cargo and npm). On
Ubuntu 24.04 and later, prefer the `.deb`: it also loads the AppArmor profile that network
allow lists need ([below](#network-allow-lists-apparmor-and-docker)).

## Debian and Ubuntu (APT)

Debian 11+ and Ubuntu 20.04+. Add the repository and its signing key once:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/cantainer.asc https://cantainer.github.io/packages/signing-key.asc
echo "deb [signed-by=/etc/apt/keyrings/cantainer.asc] https://cantainer.github.io/packages/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/cantainer.list
```

Then install, and later update, like any other package:

```sh
sudo apt-get update && sudo apt-get install cantainer     # install
sudo apt-get update && sudo apt-get install --only-upgrade cantainer   # update
sudo apt-get remove cantainer                             # remove
```

The key's fingerprint is `93B1 11A2 5A48 73A3 2AFA  EF6D DEC0 3DB8 3F0D 540B`
(`gpg --show-keys /etc/apt/keyrings/cantainer.asc`).

## Fedora, RHEL, openSUSE (RPM)

```sh
sudo curl -fsSLo /etc/yum.repos.d/cantainer.repo https://cantainer.github.io/packages/rpm/cantainer.repo
sudo dnf install cantainer          # update: sudo dnf upgrade cantainer
```

openSUSE: `sudo zypper addrepo https://cantainer.github.io/packages/rpm/cantainer.repo`, then
`sudo zypper install cantainer`. Packages and repository metadata are signed with the same key.

## Homebrew

On Linux (including WSL), with [Homebrew](https://brew.sh):

```sh
brew install cantainer/tap/cantainer    # install (adds the cantainer/tap tap)
brew upgrade cantainer                  # update
brew uninstall cantainer                # remove
```

**macOS:** cants need a Linux kernel, so the formula is Linux-only and `brew install` refuses on
a Mac. Use Cantainer inside a Linux VM ([CONTRIBUTING.md](../CONTRIBUTING.md#setup) has a Lima
setup).

## npm

For MCP clients and anyone who has Node.js (18 or newer) on Linux:

```sh
npx -y @cantainer/canx server-memory     # run a can, as an MCP client would
npm install -g @cantainer/canx           # or install `canx` and `cant` as commands
```

In an MCP client's configuration, pin the version, so an update is your choice:
`{"command": "npx", "args": ["-y", "@cantainer/canx@X.Y.Z", "server-memory"]}`.

`@cantainer/canx` is a small launcher (Node built-ins only, no install scripts, no downloads)
that starts the static binary from `@cantainer/canx-linux-x64` or `@cantainer/canx-linux-arm64`,
which npm picks for your machine. That binary is the release's, byte for byte (checked when the
packages are built), published with npm provenance by the release workflow. What an npm install
gives up:

- **Ubuntu 24.04 and later:** the binary lives in a directory you can write, so it can't get the
  AppArmor profile the `.deb` loads, and network allow lists aren't enforced. `canx` refuses a can
  with an allow list there unless you pass `--allow-ports-only`; install the `.deb` for those.
- **Linux only.** On macOS and Windows `canx` says so and exits; run it in a Linux VM (or WSL 2).
- **No shell completions or man pages.** `cant completions` and `cant man` write them.
- `--omit=optional` leaves out the binary; `canx` then names the missing package.

A cant that runs other cants (such as `agent-sh`) works: the launcher puts the binary's
directory first on the program's `PATH`, so a nested `cant` is the binary, not the launcher.

## Static binary

Download `cant-vX.Y.Z-<arch>-unknown-linux-musl.tar.gz` from the
[releases](https://github.com/cantainer/cantainer/releases), check it against `SHA256SUMS`
(signed as `SHA256SUMS.asc` with the [package key](../packaging/signing-key.asc)), and put `cant`
on your `PATH` (and `canx`, a symlink to it, if you want that command). It has no
dependencies.

## Container image

`ghcr.io/cantainer/cant:VERSION` (and `:latest`) holds only the static binary, for amd64 and
arm64, so the same layer works in a Debian, Ubuntu, Fedora, Alpine or distroless image:

```dockerfile
FROM debian:trixie
COPY --from=ghcr.io/cantainer/cant:0.0.23 /usr/bin/cant /usr/bin/cant
RUN ln -s cant /usr/bin/canx    # optional: COPY --from of /usr/bin/canx would copy the binary again
```

The image also has `/usr/share/cantainer/cant-seccomp.json`; run the container with it to
enforce network allow lists ([below](#network-allow-lists-apparmor-and-docker)). Each image is
signed by the release workflow with Sigstore (keyless). To check one with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later (cosign 2
doesn't read the newer signature format and says "no signatures found"):

```sh
cosign verify ghcr.io/cantainer/cant:0.0.22 \
  --certificate-identity https://github.com/cantainer/cantainer/.github/workflows/release.yml@refs/tags/v0.0.22 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Check it works

```sh
cant check      # can this kernel sandbox cants? are network allow lists enforced?
cant list       # the cants you can run by name
```

## Network allow lists: AppArmor and Docker

A can whose label lists hosts (`network = { allow = ["api.github.com"] }`) runs in its own
network namespace behind a filtering proxy. That takes an unprivileged user namespace. Where
`cant` can't make one, it still limits the can to the listed **ports**, says so with a warning,
and `cant check` explains how to fix it:

- **Ubuntu 24.04 and later** restrict user namespaces to programs with an AppArmor profile. The
  `.deb` installs and loads one for `/usr/bin/cant`. For a copy in another directory only root
  can write (often `/usr/local/bin`), run `sudo /usr/local/bin/cant setup apparmor` (`--print`
  shows it first). A `cant` in a directory anyone but root can write (`cargo install`,
  Homebrew) can't safely get one: anything that could replace the binary would get its rights,
  so `cant` refuses.
- **Docker:** start the container with `--security-opt seccomp=cant-seccomp.json` (a release
  file, in the packages as `/usr/share/cantainer/cant-seccomp.json`, and in
  [`dist/`](../dist/cant-seccomp.json)): Docker's default profile plus a user and network
  namespace, nothing more. Don't add `apparmor=unconfined` (it brings Ubuntu's restriction
  back), `seccomp=unconfined`, `SYS_ADMIN` or `--privileged`.
- **Fedora, Debian** and most other distributions need nothing.

The same user namespace lets `cant` mount `node_modules` and `.venv` read-only for cants that
write a project ([SECURITY.md](../SECURITY.md#known-limitations)); where it can't, `cant` warns.
In Docker they stay writable for now: `cant-seccomp.json` allows the network namespace only.

Behind a proxy (`HTTPS_PROXY=http://...`, or `ALL_PROXY=socks5h://...`, with a login if needed),
cans with an allow list reach their hosts through it; `NO_PROXY` is honored.
