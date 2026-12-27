---
description: >-
  Reference: cant's exit statuses, the environment variables it reads and sets, and the files
  and directories it uses.
---

# Environment, files and exit codes

## Exit statuses

| Status | Meaning |
|---|---|
| the program's | The program ran; its status is passed through unchanged. |
| 125 | `cant` refused or failed before starting the program. The reason is on stderr, after `cant:` (or `canx:`). |
| 126 | The program was found but couldn't be executed. |
| 127 | The program wasn't found. |
| 128 + N | A supervised cant (one that may write the project, or has a host allow list) was killed by signal N. Unsupervised cants are the program itself, so the shell sees the signal directly. |

`cant check` exits 0 when cants can run here and 1 when they can't; `cant verify` exits 1 when
there are unreviewed changes; `cant scan` exits 1 when the scan failed (the scanner didn't
finish, or its report isn't SARIF), and 0 when the report was stored, whatever it found;
`cant search` exits 1 when no can matches, and `cant info` exits 1 when the catalog's claims
differ from the can; `cant import` exits 1 when its plan needs review and 3 when the package
can't be imported ([cant import](import.md#statuses-and-exit-statuses)).

## Environment variables `cant` reads

| Variable | Used for |
|---|---|
| `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_CACHE_HOME` | Where `cant` keeps its files (below). Protected paths follow them too. |
| `HOME` | `~` in manifests and protected paths. |
| `CANT_REGISTRY_USER`, `CANT_REGISTRY_TOKEN` | A registry login for `cant push` and `cant pull`. Never passed to a cant. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` (and lower case) | Your proxy (HTTP, or SOCKS5 with `socks5h://`), through which `cant` reaches the hosts in a cant's allow list. A login in the URL stays with `cant`; the program sees only `cant`'s own proxy. |
| `NO_PROXY` | Hosts `cant` reaches directly rather than through your proxy. It never allows a host. |
| `CANT_PROFILE_CACHE` | macOS: `0` turns off the cache of compiled sandbox profiles (below): every run compiles its profile, and nothing is kept. |

## Environment variables `cant` sets

| Variable | In | Meaning |
|---|---|---|
| `CANT_POLICY` | every cant | The rights this cant holds, so a `cant` run inside it can show the intersection. Informational: the kernel enforces the rights, not this variable. A manifest can't set it. |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` | cants with a host allow list | `cant`'s own filtering proxy, reachable inside the cant's network namespace. With TCP endpoints (Linux) there is no `HTTP_PROXY` (since 0.0.58): plain `http://` goes to each allowed name's endpoint. |

Variables a manifest sets (`[env] set`) and passes (`[env] pass`) are the program's environment;
everything else is removed, and `LD_*` never passes. A few other `CANT_*` variables are internal
(between a supervising `cant` and the one it starts) and not an interface.

## Files and directories

| Path | What it holds | Can a cant write it? |
|---|---|---|
| `~/.config/cantainer/cants/NAME.toml` | your manifests, ahead of `/etc` and the built-in ones | no (read-only) |
| `/etc/cantainer/cants/NAME.toml` | manifests for every user | no |
| `~/.config/cantainer/policy.toml`, then `/etc/cantainer/policy.toml` | the trust policy for registry cans | no |
| `~/.config/cantainer/approvals/` | approved labels, per registry repository and signer | no |
| `~/.config/cantainer/approve/NAME.toml`, `/etc/cantainer/approve/NAME.toml` | approval policies for `--approve-if-within NAME` | no |
| `~/.config/cantainer/scanners/NAME.toml`, `/etc/cantainer/scanners/NAME.toml` | scanner definitions for `cant scan CAN NAME` | no |
| `~/.config/cantainer/sources.toml` | catalogs added with `cant source add`: each one's URL, namespace and signer, and so what `SOURCE/NAME` means | no |
| `~/.local/share/cantainer/` | the store: installed cans and their files, pins, Sigstore's trust root, scan reports (`cans/DIGEST/reports/`) | no (read-only) |
| `~/.local/share/cantainer/profiles/` | macOS: compiled sandbox profiles, one per macOS build and profile, so a cant run again the same way starts faster; `cant gc` removes those of other macOS versions or unused for 30 days | no (nor read) |
| `~/.local/state/cantainer/sessions/` | changes watched cants made to the project (`cant log`, `cant diff`) | no (read-only) |
| `~/.cache/cantainer/build/` | sources and tools downloaded by `cant build` | not protected |
| `~/.cache/cantainer/catalogs/NAME/` | the copy of each catalog `cant search` and `cant info` use (Can Hub's is `cantainer`), its signature, and when it was fetched | not protected |
| `/etc/apparmor.d/cant` | the AppArmor profile (Ubuntu, from the `.deb` or `cant setup apparmor`) | no |

`~/.config`, `~/.local/share`, `~/.local/state` and `~/.cache` move with the XDG variables.

## Configuration precedence

- **Manifests:** a path given to `cant run` is used as is; a name is looked up in
  `~/.config/cantainer/cants/`, then `/etc/cantainer/cants/`, then the built-in manifests. The
  current directory is never searched.
- **Trust policy:** the first entry, in `~/.config/cantainer/policy.toml`, then
  `/etc/cantainer/policy.toml`, then the built-in policy, whose `match` covers the repository.
- **Approval policies:** `~/.config/cantainer/approve/NAME.toml`, then
  `/etc/cantainer/approve/NAME.toml`. A path on the command line is refused.
- **Scanner definitions:** `~/.config/cantainer/scanners/NAME.toml`, then
  `/etc/cantainer/scanners/NAME.toml`. A path on the command line is refused.
- **Per run:** `--grant`, `--allow-host` and `--allow-loopback` add to what the manifest
  declares, for that run only.
