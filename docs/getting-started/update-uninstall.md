---
description: How to update Cantainer on each install channel, and how to remove it and its data.
---

# Updating and uninstalling

## Updating

Update `cant` the way you installed it:

| Installed with | Update with |
|---|---|
| the install script | run it again: `curl -fsSL https://cantainer.github.io/packages/install.sh \| sh` |
| APT | `sudo apt-get update && sudo apt-get install --only-upgrade cantainer` |
| DNF | `sudo dnf upgrade cantainer` |
| zypper (openSUSE, from the Open Build Service) | `sudo zypper refresh && sudo zypper update cantainer` |
| Homebrew | `brew upgrade cantainer` |
| cargo | `cargo binstall cantainer` or `cargo install cantainer` again |
| npm | `npx -y -p @cantainer/canx@latest cant install` |
| PyPI | `uvx --from canx@latest cant install` |
| static binary | download the new release and replace the file |
| container image | rebuild with the new tag of `ghcr.io/cantainer/cant` |

`cant install` copies the binary (and the `canx` link) into `~/.local/bin`, or the directory
you name with `--dir`. It replaces an older copy, and refuses to replace a newer one (or a
different program called `cant`) unless you pass `--force`. After `cant install --system`, run
the update with `sudo ... cant install --system` again, so the copy in `/usr/local/bin` and its
AppArmor profile are updated too.

`cant --version` prints the version you have. What changed is in the
[changelog](https://github.com/cantainer/cantainer/blob/main/CHANGELOG.md). Cans you pulled keep
working across updates; a newer `cant` may ask you to pull a can again when the format of what
it records changes, and the changelog says so.

## Uninstalling

Remove the program the way you installed it (`sudo apt-get remove cantainer`,
`sudo dnf remove cantainer`, `sudo zypper remove cantainer`, `brew uninstall cantainer`, `cargo uninstall cantainer`), or delete
`~/.local/bin/cant` and `~/.local/bin/canx` after the install script or `cant install` (or the
`--dir` you gave it; `sudo rm /usr/local/bin/cant /usr/local/bin/canx` after `--system`).

`cant` keeps its data in your home directory, and removing the program leaves it there:

| Path | What it holds |
|---|---|
| `~/.config/cantainer/` | your manifests (`cants/`), trust policy (`policy.toml`), approvals and approval policies |
| `~/.local/share/cantainer/` | the store: installed cans and their files, Sigstore's trust root |
| `~/.local/state/cantainer/` | sessions of cants that wrote to your project (`cant log`) |
| `~/.cache/cantainer/` | downloads and builds of `cant build` |

The XDG variables (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME`) move
them if you set them. Delete these directories to remove everything. A system-wide install also
has `/etc/cantainer/` (manifests and policies for every user) and, from the `.deb` or
`cant setup apparmor`, the AppArmor profile `/etc/apparmor.d/cant`.
