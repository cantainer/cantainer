---
description: >-
  Install Cantainer with curl | sh, APT, DNF, Homebrew, Nix, cargo, npm, PyPI, a container image or a signed binary, on Linux and Apple silicon Macs.
---

# Installing Cantainer

Cantainer runs on **Linux ≥ 6.2** (≥ 6.7 for Landlock network rules), x86_64 or aarch64, and,
experimentally, on **macOS 14 or later on Apple silicon** (the install script from 0.0.47,
Homebrew from 0.0.46, npm, PyPI, the binary; [Cantainer on a Mac](macos.md)). The
package is called **`cantainer`**; it installs the command **`cant`**, and **`canx`**, the same
binary under another name for running published cans ([canx](../canx.md)).

| You use | Install with |
|---|---|
| Any Linux, or a Mac with Apple silicon | [`curl -fsSL https://cantainer.github.io/packages/install.sh \| sh`](#install-script) (0.0.47 and later; `cant` and `canx` in `~/.local/bin`) |
| Debian, Ubuntu | [APT repository](#debian-and-ubuntu-apt) → `sudo apt-get install cantainer` |
| Fedora, RHEL, openSUSE | [RPM repository](#fedora-rhel-opensuse-rpm) → `sudo dnf install cantainer` |
| openSUSE, Fedora, AlmaLinux 10, Debian 13, Ubuntu 24.04 and 26.04, built from source | [Open Build Service](#opensuse-fedora-almalinux-debian-and-ubuntu-open-build-service) → `zypper`, `dnf` or `apt` (0.0.52 and later) |
| Homebrew (Linux, WSL, Apple silicon Macs) | `brew install cantainer/tap/cantainer` |
| Nix, NixOS (Linux, Apple silicon Macs), built from source | [`nix run github:cantainer/cantainer -- check`](#nix-and-nixos) (0.0.65 and later) |
| Arch Linux | `cantainer-bin` on the AUR (coming soon) |
| Rust's cargo | `cargo binstall cantainer` (prebuilt) or `cargo install cantainer` |
| Node.js (npm, npx) | [`npx -y -p @cantainer/canx cant install`](#npm) (puts `cant` and `canx` in `~/.local/bin`) |
| Python (pip, pipx, uv) | [`uvx --from canx cant install`](#pypi) (puts `cant` and `canx` in `~/.local/bin`) |
| A container image | [`COPY --from=ghcr.io/cantainer/cant`](#container-image) in your Dockerfile |
| GitHub Actions | [`uses: cantainer/setup-cant@v0`](#github-actions) |
| Anything else | [static binary](#static-binary) |

Every channel but two installs the same static binary, built and signed by the
[release workflow](https://github.com/cantainer/cantainer/blob/main/design/RELEASING.md), with shell completions and man pages (except cargo, npm and
PyPI). The exceptions build each release from its source: the [Open Build Service](#opensuse-fedora-almalinux-debian-and-ubuntu-open-build-service)
for each distribution, and [Nix](#nix-and-nixos) on your machine. On Ubuntu 24.04 and later, prefer the `.deb`: it also loads the AppArmor profile that
network allow lists need ([below](#network-allow-lists-apparmor-and-docker)).

## Install script

One command, on any Linux (x86_64, aarch64) or a Mac with Apple silicon, with nothing but a
shell and `curl` or `wget` (`cant` 0.0.47 and later):

```sh
curl -fsSL https://cantainer.github.io/packages/install.sh | sh
```

It downloads the release's binary for this machine from GitHub, checks it, and runs that
binary's own `cant install`: `cant` and `canx` go into `~/.local/bin` (it says if that isn't on
your `PATH`), and then `cant check` says what this machine enforces. It needs no root and never
runs `sudo` unless you ask for `--system`. Run as root (in a container, a Dockerfile's `RUN`), it
installs for every user, into `/usr/local/bin` or the `--dir` you give, as `--system` does.

**What it checks:**

- the download against the release's `SHA256SUMS`, always;
- that `SHA256SUMS` is signed by Cantainer's package key (fingerprint
  `93B1 11A2 5A48 73A3 2AFA EF6D DEC0 3DB8 3F0D 540B`), when `gpg` is installed. Without `gpg`
  it says that it didn't check the signature and goes on; `--require-signature` makes that an
  error;
- that the binary is the version asked for.

**Read it first,** if you'd rather not pipe a script into your shell (it's short, and POSIX
`sh`):

```sh
curl -fsSLO https://cantainer.github.io/packages/install.sh
less install.sh
sh install.sh
```

Each release also has its `install.sh` attached and listed in its signed `SHA256SUMS`: check a
copy with `gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum --check --ignore-missing
SHA256SUMS` in the directory you downloaded them to (`shasum -a 256 -c` on a Mac).

**Options**, after `sh -s --` when piped (`curl … | sh -s -- --version 0.0.47`):

| Option | |
|---|---|
| `--version V` | a release (`0.0.47`) or `latest`; default: the release that published the script. `CANT_VERSION` also sets it. |
| `--dir DIR` | install into `DIR` instead of `~/.local/bin`. `CANT_INSTALL_DIR` also sets it. |
| `--system` | for every user: runs `sudo cant install --system` (`/usr/local/bin`, and on Ubuntu 24.04+ the AppArmor profile that [host allow lists](#network-allow-lists-apparmor-and-docker) need) |
| `--require-signature` | fail when `gpg` isn't installed, rather than check the checksum only |
| `--force` | replace a newer `cant` |

To update, run it again; to remove what it installed, `rm ~/.local/bin/cant ~/.local/bin/canx`
([Updating and uninstalling](update-uninstall.md)).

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

## openSUSE, Fedora, AlmaLinux, Debian and Ubuntu (Open Build Service)

[![The OBS build of the latest release, on all 16 targets](https://build.opensuse.org/projects/home:arieradle:cantainer/packages/cantainer/badge.svg)](https://build.opensuse.org/package/show/home:arieradle:cantainer/cantainer)

From 0.0.52, the [openSUSE Build Service](https://build.opensuse.org/package/show/home:arieradle:cantainer/cantainer)
builds each release from its own source and vendored crates, offline, on x86-64 and arm64:
RPMs for openSUSE Tumbleweed and Leap 16.0, Fedora 44 and 45 and AlmaLinux 10, and `.deb`s
for Debian 13 and Ubuntu 24.04 and 26.04
([all download options](https://software.opensuse.org/download.html?project=home%3Aarieradle%3Acantainer&package=cantainer)).
They're built against each distribution's own libraries, where the other channels install one
static binary; what `cant` enforces is the same.

The repositories are under
`https://download.opensuse.org/repositories/home:/arieradle:/cantainer/`, one per
distribution:

| Distribution | Repository |
|---|---|
| openSUSE Tumbleweed | `openSUSE_Tumbleweed` (x86-64), `openSUSE_Factory_ARM` (arm64) |
| openSUSE Leap 16.0 | `16.0` |
| Fedora 44, 45 | `Fedora_44`, `Fedora_45` |
| AlmaLinux 10 (and other Enterprise Linux 10) | `AlmaLinux_10` |
| Debian 13 | `Debian_13` |
| Ubuntu 24.04, 26.04 | `xUbuntu_24.04`, `xUbuntu_26.04` |

openSUSE (for Leap 16.0, `16.0` instead of `openSUSE_Tumbleweed`):

```sh
sudo zypper addrepo https://download.opensuse.org/repositories/home:/arieradle:/cantainer/openSUSE_Tumbleweed/home:arieradle:cantainer.repo
sudo zypper refresh && sudo zypper install cantainer   # update: sudo zypper update cantainer
```

Fedora (for 45, `Fedora_45`) and AlmaLinux 10 (`AlmaLinux_10`):

```sh
sudo dnf config-manager addrepo --from-repofile=https://download.opensuse.org/repositories/home:/arieradle:/cantainer/Fedora_44/home:arieradle:cantainer.repo
sudo dnf install cantainer                              # update: sudo dnf upgrade cantainer
```

Debian 13 (for Ubuntu, `xUbuntu_24.04` or `xUbuntu_26.04` instead of `Debian_13`):

```sh
repo=https://download.opensuse.org/repositories/home:/arieradle:/cantainer/Debian_13
curl -fsSL "$repo/Release.key" | gpg --dearmor | sudo tee /etc/apt/keyrings/cantainer-obs.gpg > /dev/null
echo "deb [signed-by=/etc/apt/keyrings/cantainer-obs.gpg] $repo/ /" | sudo tee /etc/apt/sources.list.d/cantainer-obs.list
sudo apt-get update && sudo apt-get install cantainer
```

OBS signs this project's packages and metadata with its own key, not Cantainer's release key:
`zypper` and `dnf` ask you to trust it the first time, and APT reads it from `Release.key`.
Use either these or the [APT](#debian-and-ubuntu-apt) and [RPM](#fedora-rhel-opensuse-rpm)
repositories above, not both: both provide `cantainer`. To switch, add this repository and
install from it (`sudo dnf upgrade cantainer`, `sudo zypper install --from
home_arieradle_cantainer cantainer`, `sudo apt-get install cantainer`), then remove the other
one; on Leap 16.0 add `--oldpackage`, since OBS's release number there sorts below the other's. The `.deb` loads the AppArmor profile
network allow lists need on Ubuntu, as the other `.deb` does.

## Homebrew

On Linux (including WSL), and on macOS 14 or later on Apple silicon (`cant` 0.0.46 and later),
with [Homebrew](https://brew.sh):

```sh
brew install cantainer/tap/cantainer    # install (adds the cantainer/tap tap)
brew upgrade cantainer                  # update
brew uninstall cantainer                # remove
```

Homebrew 7 trusts a formula you name in full on `brew install`; to have a plain `brew upgrade`
update it too, trust it once: `brew trust --formula cantainer/tap/cantainer`.

**macOS** (experimental): the formula installs the release's Apple silicon binary; on an Intel
Mac or macOS 13 Homebrew refuses it. Before 0.0.46 the formula was Linux-only: install 0.0.45
with [npm](#npm), [PyPI](#pypi) or the [binary](#static-binary).
[Cantainer on a Mac](macos.md) goes on from the install.

## Nix and NixOS

On Linux (x86_64, arm64) and on macOS 14 or later on Apple silicon, with
[Nix](https://nixos.org) and flakes (`cant` 0.0.65 and later). Nix compiles Cantainer on your
machine from the release's source, running its unit tests; there is no binary cache of ours, so
the first build takes a few minutes. The package has `cant`, `canx`, completions, man pages and
`cant-seccomp.json`.

```sh
nix run github:cantainer/cantainer -- check            # try it: is this kernel able to sandbox cants?
nix run github:cantainer/cantainer/v0.0.68 -- check    # a release, by its tag
```

On NixOS, or with Home Manager, take the flake as an input, pinned to a release tag:

```nix
# flake.nix
inputs.cantainer.url = "github:cantainer/cantainer/v0.0.68";

# configuration.nix (or home.packages)
environment.systemPackages = [ inputs.cantainer.packages.${pkgs.stdenv.hostPlatform.system}.default ];
```

The flake also has `overlays.default` (adds `pkgs.cantainer`) and the apps `cant` and `canx`.

**NUR.** [cantainer/nur-packages](https://github.com/cantainer/nur-packages) builds each release
from its source tarball, whose hash is the one in the release's signed `SHA256SUMS` (0.0.66 and
later). Its listing in the [Nix User Repository](https://github.com/nix-community/NUR), as
`nur.repos.cantainer.cantainer`, is waiting for NUR's review; until then, build it from the
repository itself:

```sh
nix-build https://github.com/cantainer/nur-packages/archive/main.tar.gz -A cantainer
```

**On NixOS** (tested in NixOS virtual machines, with and without AppArmor, whenever the package changes):
- The built-in cants work, but not the `cargo` ones (they expect rustup and `/usr`'s compilers).
  Cans work, and so do host allow lists.
- A bare program name (`cat`, `git`) is looked up in `/run/current-system/sw/bin` and
  `/etc/profiles/per-user/USER/bin` too, never in `~/.nix-profile/bin`, which any program running
  as you can change. Name anything else by its full path.
- A label's `/usr/X` (`/usr/share/vim`, `/usr/libexec/git-core`) also means `X` in the program's
  own package in `/nix/store`, with the same access, never the rest of the store.
- Programs behind Nix's wrapper scripts are refused, like any script: name the program the
  script starts.
- A cant that passes `TZ` needs `TZDIR` too.

`cant install` won't copy a `cant` out of `/nix/store` (the copy would lose its libraries), and
`cant setup apparmor` refuses one there, since Nix's build users can write the store. On Ubuntu
with Nix, use the [`.deb`](#debian-and-ubuntu-apt) for host allow lists.

## npm

For MCP clients and anyone who has Node.js (18 or newer) on Linux, or on macOS 14 or later on
Apple silicon (experimental, `cant` 0.0.45 and later). npm fetches the binary; `cant install`
then copies it onto your `PATH`, so later runs don't go through Node:

```sh
npx -y -p @cantainer/canx cant install     # cant and canx in ~/.local/bin
sudo ~/.local/bin/cant install --system    # optional, Linux: /usr/local/bin, with the AppArmor profile
```

An MCP client's configuration then names the command: `{"command": "canx", "args":
["server-memory"]}`. To update, run the first line again with `@cantainer/canx@latest`; `cant
install` replaces an older copy, refuses to replace a newer one unless you pass `--force`, and
says whether the directory is on your `PATH`.

**Try it without installing:** `npx -y @cantainer/canx server-memory` runs a can through the
launcher (an MCP client can do the same, with the version pinned: `{"command": "npx", "args":
["-y", "@cantainer/canx@X.Y.Z", "server-memory"]}`). It costs a Node start on every run and
keeps a Node process between the client and the server.

`@cantainer/canx` is a small launcher (Node built-ins only, no install scripts, no downloads)
that starts the binary from `@cantainer/canx-linux-x64`, `@cantainer/canx-linux-arm64` or
`@cantainer/canx-darwin-arm64`, which npm picks for your machine. That binary is the release's, byte for byte (checked when the
packages are built), published with npm provenance by the release workflow; `cant install`
copies that file, it downloads nothing. What an npm install gives up:

- **Ubuntu 24.04 and later:** host allow lists need the AppArmor profile, and only a binary in a
  directory only root can write may have one. `sudo ~/.local/bin/cant install --system` makes
  that copy (in `/usr/local/bin`) and loads its profile. Without it, `canx` refuses a can with
  an allow list unless you pass `--allow-ports-only`.
- **Linux and macOS on Apple silicon only.** On an Intel Mac and on Windows `canx` says so and
  exits; run it in a Linux VM (or WSL 2).
- **No shell completions or man pages.** `cant completions` and `cant man` write them.
- `--omit=optional` leaves out the binary; `canx` then names the missing package.

A cant that runs other cants (such as `agent-sh`) works either way on Linux: through the
launcher, the binary's directory comes first on the program's `PATH`, so a nested `cant` is the
binary. (macOS doesn't run such cants yet.)

## PyPI

For MCP clients and anyone who has Python (3.8 or newer) on Linux, or on macOS 14 or later on
Apple silicon (experimental, `cant` 0.0.45 and later, an arm64 Python). The `canx` wheel holds
the binary as the `canx` command itself; `cant install` copies it onto your `PATH`:

```sh
uvx --from canx cant install               # cant and canx in ~/.local/bin (or: pipx run --spec canx cant install)
sudo ~/.local/bin/cant install --system    # optional, Linux: /usr/local/bin, with the AppArmor profile
```

An MCP client's configuration then names the command: `{"command": "canx", "args":
["server-memory"]}`. **Try it without installing:** `uvx canx server-memory` (or `pipx run canx
server-memory`); the binary runs directly, with no Python process in between.

`uv tool install canx` and `pipx install canx` work too: `canx` is the binary, and `cant` a
small Python script that starts it. A cant that runs `cant` itself (such as `agent-sh`) then
finds that script, which can't run inside the sandbox (no Python there): use `cant install`
for those. Don't mix the two in one directory: `cant install` refuses to replace the tool's
`cant` script (it says so; `--force` replaces it).

The wheels are built from the release tarballs, byte for byte, and published with PyPI
attestations by the release workflow. The limits are npm's above: host allow lists on Ubuntu
24.04 and later need `cant install --system`; Linux and macOS on Apple silicon only (elsewhere,
and with a Python running under Rosetta, pip and uv install a fallback that says so and exits);
no shell completions or man pages (`cant completions`, `cant
man`).

## Static binary

Download `cant-vX.Y.Z-<arch>-unknown-linux-musl.tar.gz` from the
[releases](https://github.com/cantainer/cantainer/releases), check it against `SHA256SUMS`
(signed as `SHA256SUMS.asc` with the [package key](https://github.com/cantainer/cantainer/blob/main/packaging/signing-key.asc)), and put `cant`
on your `PATH` with `./cant install` (`~/.local/bin`, with `canx` next to it; `--dir DIR` for
another directory; `sudo ./cant install --system` for `/usr/local/bin` and the AppArmor profile).
It has no dependencies.

**macOS on Apple silicon (14 or later), experimental** (`cant` 0.0.45 and later):
`cant-vX.Y.Z-aarch64-apple-darwin.tar.gz`, checked the same way and installed with
`./cant install`. It links only macOS's own libraries and is signed ad hoc, not notarized: a
copy downloaded with a browser is quarantined and macOS refuses to start it, so download it with
`curl` (or run `xattr -d com.apple.quarantine cant` once). What works on a Mac, and what
doesn't yet: [Requirements](requirements.md).

## Container image

`ghcr.io/cantainer/cant:VERSION` (and `:latest`) holds only the static binary, for amd64 and
arm64, so the same layer works in a Debian, Ubuntu, Fedora, Alpine or distroless image:

```dockerfile
FROM debian:trixie
COPY --from=ghcr.io/cantainer/cant:0.0.68 /usr/bin/cant /usr/bin/cant
RUN ln -s cant /usr/bin/canx    # optional: COPY --from of /usr/bin/canx would copy the binary again
```

The image also has `/usr/share/cantainer/cant-seccomp.json`; run the container with it to
enforce network allow lists ([below](#network-allow-lists-apparmor-and-docker)). Each image is
signed by the release workflow with Sigstore (keyless). To check one with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3 or later (cosign 2
doesn't read the newer signature format and says "no signatures found"):

```sh
cosign verify ghcr.io/cantainer/cant:0.0.68 \
  --certificate-identity https://github.com/cantainer/cantainer/.github/workflows/release.yml@refs/tags/v0.0.68 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## GitHub Actions

The [Setup Cantainer](https://github.com/marketplace/actions/setup-cantainer) action
([cantainer/setup-cant](https://github.com/cantainer/setup-cant)) puts `cant` and `canx` on the
job's `PATH`:

```yaml
steps:
  - uses: actions/checkout@v4
  - uses: cantainer/setup-cant@v0        # @v0 follows every release; @v0.0.68 stays on one
  - run: cant run cat README.md
```

It checks `SHA256SUMS` against the package key and the download against it, installs the
`.deb` where it can and otherwise the static binary (with root through `cant install --system`),
so host allow lists are enforced on GitHub's Ubuntu runners, then runs `cant check`. By default it fails where host allow lists
can't be enforced, as in a container job: set `require-hosts-enforced: false` there. Inputs
`version` (`0.0.37`, `latest`) and `method` (`auto`, `deb`, `tarball`); outputs `version`,
`path`, `method` and `hosts-enforced`. Linux runners, x86_64 and arm64, and (from release
0.0.45) macOS runners on Apple silicon (`macos-15` and later), where it installs the tarball
and host allow lists are always enforced.

A can from a registry needs approval before its first run, and a job has no terminal to ask
on: run `cant approve REF` first (it prints what it approved), or use
`canx --approve-if-within NAME` ([approval](../guides/using-cans.md#approval)).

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
  shows it first); `sudo cant install --system` copies `cant` there and does this in one step. A `cant` in a directory anyone but root can write (`cargo install`,
  Homebrew) can't safely get one: anything that could replace the binary would get its rights,
  so `cant` refuses.
- **Docker:** start the container with `--security-opt seccomp=cant-seccomp.json` (a release
  file, in the packages as `/usr/share/cantainer/cant-seccomp.json`, and in
  [`dist/`](https://github.com/cantainer/cantainer/blob/main/dist/cant-seccomp.json)): Docker's default profile plus user, network and
  mount namespaces and mounts inside them, nothing more. Don't add `apparmor=unconfined` (it brings Ubuntu's restriction
  back), `seccomp=unconfined`, `SYS_ADMIN` or `--privileged`.
- **Fedora, Debian** and most other distributions need nothing.

The same user namespace lets `cant` mount `node_modules` and `.venv` read-only for cants that
write a project ([security: known limitations](../security/index.md#known-limitations)); where it can't, `cant` warns.
In Docker, with `cant-seccomp.json` from 0.0.54, the same works where the host's Docker has no
AppArmor (Docker Desktop and OrbStack on a Mac, for example; checked on OrbStack), and cans'
programs start themselves there too. On Ubuntu hosts, Docker's AppArmor profile
(`docker-default`) refuses mounts: the trees stay writable, with the warning, and cans start
through their loader.

Behind a proxy (`HTTPS_PROXY=http://...`, or `ALL_PROXY=socks5h://...`, with a login if needed),
cans with an allow list reach their hosts through it; `NO_PROXY` is honored.
