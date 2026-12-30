---
description: >-
  Reference for the cant manifest: entrypoint, arguments and the powerbox, files, network, Unix sockets, exec, environment and validation.
---

# Manifest format

A manifest describes one cant: which executable runs, which of its command-line arguments are
files, and what else it may touch. Manifests are TOML. Parsing is strict: unknown fields, wrong
types and invalid values are errors, and `cant` reports all of them at once.

`cant run NAME` looks for `NAME.toml` in `~/.config/cantainer/cants/` (or
`$XDG_CONFIG_HOME/cantainer/cants/`), then in `/etc/cantainer/cants/`, then among the manifests
built into `cant` (`cant list` shows them all and where each comes from). The current directory
is never searched. `cant run path/to/x.toml` uses that file directly. The file name should match
`name`.

To change a built-in manifest, copy it and edit the copy; it takes precedence:

```sh
mkdir -p ~/.config/cantainer/cants
cant show git > ~/.config/cantainer/cants/git.toml
```

For a program without a manifest, `cant new PROGRAM` writes a commented starting point to
`~/.config/cantainer/cants/PROGRAM.toml`. It denies everything; open up what the program needs
and check the result with `cant run --explain PROGRAM ARGS...`.

Cants can read `~/.config/cantainer` but never write it, so a cant can't change its own or
another cant's manifest.

## Example

<!-- check: manifest -->
```toml
manifest_version = 1
name = "vim"
version = "0.1.0"
description = "Edit the files named on the command line, and only those"

[entrypoint]
path = "vim"
args = ["-n", "-i", "NONE"]

[args]
operands = "rw"

[args.options]
"-c" = "value"
"-S" = "r"

[capabilities]
network = false
unix_sockets = false
fs.ro = ["/usr/share/vim", "/etc/vim", "~/.vimrc", "~/.vim"]
fs.rw = []
exec = []

[env]
pass = ["TERM", "LANG", "LC_*", "HOME"]
```

## Top level

| Field | Required | Meaning |
|---|---|---|
| `manifest_version` | yes | Must be `1`. |
| `name` | yes | 1–64 characters of `[a-z0-9._-]`, starting with a letter or digit. |
| `version` | yes | 1–64 characters of `[A-Za-z0-9.+-]`. |
| `description` | no | One line, at most 512 bytes. |

## `[entrypoint]`

| Field | Required | Meaning |
|---|---|---|
| `path` | yes | An absolute path, `~/...` (a tool installed in your home, such as `~/.cargo/bin/cargo`), or a bare program name. Bare names are looked up in a fixed list of system directories (`/usr/local/bin`, `/usr/bin`, `/bin`, `/usr/local/sbin`, `/usr/sbin`, `/sbin`; on macOS also Homebrew's `/opt/homebrew/bin` and `/opt/homebrew/sbin`, each before `/usr/bin` and `/usr/sbin`; on NixOS also `/run/current-system/sw/bin` and `/etc/profiles/per-user/USER/bin`, but not your own Nix profile), **never** in the caller's `$PATH`. |
| `args` | no | Arguments always placed before the user's arguments. In a can (`manifest_version = 2`), an argument that is exactly `$CAN` or starts with `$CAN/` becomes that path inside the can, so an interpreter can be given its script: `args = ["$CAN/app/server.js"]`. Nothing else is expanded (`~`, `$CWD` and `--opt=$CAN/x` stay literal). |
| `own_exe` | no | In a can: `true` when the program needs `/proc/self/exe` to be itself. A dynamic can's program starts itself, with the can's loader as its interpreter, wherever user namespaces work (`cant` 0.0.35); elsewhere it starts through the loader, so `/proc/self/exe` is the loader. A can with `own_exe = true` is refused there, with the fix. Default `false`. |

The program must be a native ELF executable. Scripts (`#!`) are not supported yet.
`argv[0]` is the name as found (`vim`), even when the file is a symlink (`vim.basic`). In a can on
Linux it's the program's path inside the can (`cant` 0.0.65), so an interpreter finds itself
(Python's `sys.executable`).

## `[args]`: the powerbox

The command line is the permission. This table tells `cant` which arguments name files, so it can
grant exactly those files and nothing else.

| Field | Default | Meaning |
|---|---|---|
| `operands` | `"none"` | How non-option arguments are treated: `"none"` (not files), `"r"` (files or directories to read), `"rw"` (to read and write) or `"url"` (an `http(s)://` URL adds its host to the allow list; see below). |
| `options` | `{}` | Options that take a value, keyed by spelling (`"-o"`, `"--output"`). The value is `"value"` (not a file), `"r"`, `"rw"` or `"url"`. |
| `value_operands` | `0` | The first N operands (at most 4) are values, not files: the pattern in `grep PATTERN FILE`, the filter in `jq FILTER FILE`. |
| `value_operands_unless` | `[]` | Options that supply that value instead (`grep -e PATTERN FILE`). If any of them appears, every operand is a file. Each must be listed in `options`. |

For example, grep:

```toml
[args]
operands = "r"
value_operands = 1
value_operands_unless = ["-e", "--regexp", "-f", "--file"]

[args.options]
"-e" = "value"
"--regexp" = "value"
"-f" = "r"
"--file" = "r"
```

Parsing follows getopt conventions:

- `--` ends the options. Everything after it is an operand.
- `-` alone means stdin or stdout and is never a file grant.
- `--name=value` and `--name value` both work for listed long options.
- `-o value` and `-ovalue` both work for listed short options, including inside clusters (`-sSo out`).
- Abbreviated long options (`--reg` for `--regexp`) aren't recognised. They fail closed: a
  file is then not granted, never granted wrongly.
- Options that aren't listed are treated as flags without a value. If such an option actually takes
  a value, that value is treated as an operand. This can only *add* a grant for something you
  typed. It never hides one.

Grants for files named on the command line:

- A file or directory that exists is granted at its **canonical path** (symlinks resolved). A
  directory grant covers everything beneath it.
- A readable file that doesn't exist is not granted. The program reports the missing file itself.
- A writable file that doesn't exist (`vim new.txt`) is **created empty** before the sandbox
  starts, so the kernel has a file to grant. A dangling symlink at that name is refused.
- A path that is, is inside, or contains a [protected path](#protected-paths) is refused before
  launch, even if it doesn't exist.

## `[capabilities]`

| Field | Default | Meaning |
|---|---|---|
| `network` | `false` | May open IP and other non-Unix sockets (TCP, UDP, raw, netlink…): `false`, `true` (any host), or `{ allow = ["host:port", ...] }` (see below). |
| `unix_sockets` | `false` | May open Unix domain sockets, and so reach local services such as D-Bus, `docker.sock` or ssh-agent. |
| `fs.ro` | `[]` | Paths to read: a file, or a whole directory tree. |
| `fs.rw` | `[]` | Paths to read and write: create, modify, rename and delete within. |
| `exec` | `[]` | Programs this cant may execute: absolute paths, directories (everything beneath), or bare names. |
| `chmod_by_path` | `false` | May change permissions by path (`chmod`), to modes within `0775` (no setuid, setgid, sticky or other-write). Needed by GNU ld, which marks the programs it links executable this way. It applies to any path, including files the cant can't open; see [Security](../security/index.md). |
| `cants` | `[]` | Cants this cant may run with `cant run NAME` (for example an agent's shell: `cants = ["git", "rg"]`). See below. |

`fs.rw` also accepts `$CWD/*`, and `fs.ensure_dirs` / `fs.ensure_files` name entries to create:

| Field | Meaning |
|---|---|
| `fs.rw = ["$CWD/*"]` | Every existing entry directly inside the current directory is granted read-write, **except** `.git`, `.envrc`, `.vscode`, `.idea` and `.githooks`, which stay read-only (the directory itself is readable). Those are what git, direnv and editors run code from later, outside any sandbox, so a write there is a delayed escape. Symlinks are skipped. Only `fs.rw` accepts it. The built-in `cargo` and `cargo-net` use it, because they run untrusted build scripts; `git` and `agent-sh` use plain `$CWD` and rely on [`cant verify`](../agents/index.md#noticing-planted-files-sessions). |
| `fs.ensure_dirs = ["$CWD/target"]` | `cant` creates the directory (empty) if missing, before restricting itself, and grants it read-write. One name, directly in `$CWD`; the names above are refused. |
| `fs.ensure_dirs = ["~/.local/share/NAME"]` | The same for a program's own data directory: one name directly in `~/.local/share`, `~/.local/state` or `~/.cache` (missing parents are created, but not granted). Those hold data; `~/.config` (autostart entries, systemd units) and `~/.local/bin` (on `PATH`) hold things that run later, so they're refused. |
| `fs.ensure_files = ["$CWD/Cargo.lock"]` | The same for a file, created empty. |

With `$CWD/*` a cant **can't create, rename or delete entries directly in the project
directory**, because Landlock attaches those rights to the directory itself, and granting them
would cover `.git/hooks` too. Inside existing subdirectories everything works. Entries created
after launch aren't covered. That is why cargo declares `ensure_dirs` and `ensure_files`: it
must create `target/` and `Cargo.lock` in a fresh project. Only the top level is checked: a
nested `.envrc`, `.vscode` or a submodule's `.git` inside a granted subdirectory is writable
(see [Security](../security/index.md)).

**Package trees stay read-only.** Under each writable directory (from `fs.rw`, an argument or
`--grant`) and one level down, `node_modules` and virtualenvs (`.venv` or `venv` with a
`pyvenv.cfg`) are mounted read-only for the cant, because pnpm, Bun and uv fill them with hard
links into a store that every project shares. Caches inside `node_modules` (`.cache`, `.vite`,
`.vite-temp`, `.vitest`) stay writable. To let a cant change such a tree, name it:
`cant run --grant ./node_modules:rw ...`. Where user namespaces don't work, `cant` warns and the trees stay
writable; `--explain` and `cant check` show which applies. See
[ARCHITECTURE.md](https://github.com/cantainer/cantainer/blob/main/design/ARCHITECTURE.md#package-manager-trees-read-only-mounts-2026-12-06-cant-0021).

Paths in `fs.ro`, `fs.rw` and `exec` take one of these forms:

- `/absolute/path`
- `~` or `~/relative`: your home directory
- `$CWD` or `$CWD/relative`: the directory `cant` runs in

Relative paths, `~user`, other variables and `.`/`..` components are rejected. Paths that don't
exist are skipped; `--explain` lists them.

For a program that Nix installed, a `/usr/...` path also means that path in the program's own
package: `/usr/share/vim` is `/nix/store/HASH-vim-VERSION/share/vim`. Only that one package:
no cant can read `/nix/store` as a whole. A cant that passes `TZ` on NixOS needs `TZDIR` too.

The program's own executable, its ELF interpreter and its shared libraries are granted
automatically. So is a small runtime base: the loader cache, locale, time zone and terminfo
data, the host's public CA trust store (`/etc/ssl/certs`, `/etc/pki/tls/certs` and the
directories their entries point into, never `/etc/ssl/private`), the certificate revocation
data OpenSSL checks on Ubuntu 26.04 (`/etc/upki`, `/var/cache/upki`), the CPU count and topology
(`/sys/devices/system/cpu/{online,possible,present}` and each `cpuN/topology`; not
`/proc/stat` or `/proc/cpuinfo`), plus `/dev/null`, `/dev/tty`, `/dev/zero`, `/dev/full`,
`/dev/random` and `/dev/urandom`.
### `network = { allow = [...] }`

An allow list names the hosts a cant may reach: `["api.github.com"]`, `["api.github.com:443",
"*.example.com:8443"]`. An entry is `host` or `host:port` (a bare host means port 443); the
host is a lowercase DNS name (`a-z`, `0-9`, `-`, `.`; Punycode for international names), or
`*.name` for any name *below* `name` (not `name` itself; `*`, `*.com` and any wildcard over a
public suffix such as `*.co.uk` or `*.github.io` are refused, per the Public Suffix List). IP
addresses, trailing dots, `_`, `%`, `@`, brackets and names a resolver reads as numbers
(`127.1`, `0x7f.1`) are refused, so a list can't say more than it seems to. An empty list
(`allow = []`) allows only the hosts the user adds when running it (below), and nothing
without them (`--explain`: `no host yet (add one with --allow-host)`); for no network at all,
write `network = false`.

**Hosts the user names.** Some servers reach hosts only their user knows: their Grafana, their
Kubernetes API server, a remote MCP server. Three ways add them, each only for that run:

- `cant run --allow-host HOST[:PORT] X` (repeatable), like `--grant` for files.
- `allow_env = ["GRAFANA_URL", "GITHUB_HOST"]` next to `allow`: when such a variable is set,
  the host in its value (a URL or `host[:port]`) is allowed. Each must reach the program
  (`[env] pass` or `set`), so the program uses the host it was allowed. Since `cant` 0.0.56 the
  value may also be a database URL, with each scheme's default port: `postgres://` and
  `postgresql://` (5432), `mysql://` (3306), `mongodb://` (27017), `redis://` and `rediss://`
  (6379), `clickhouse://` (9000). A host list (`mongodb://a.example.com,b.example.com/`) allows
  each host. The database's login in the URL (`postgresql://app:secret@db.example.com/app`) is
  accepted and never shown: no message quotes an `allow_env` value. `mongodb+srv://` is
  refused, since its hosts come from a DNS lookup: give the standard `mongodb://` string.
- For servers configured by two variables (since 0.0.56), an `allow_env` item can name both:
  `{ host = "MYSQL_HOST", port = "MYSQL_PORT", default = 3306 }`. The host variable holds a
  name or an address without a port; `default` is the port when the port variable is unset or
  empty (without it, the host isn't allowed then). Approval and `cant inspect` show it as
  `MYSQL_HOST:MYSQL_PORT`. A label with this form needs `cant` 0.0.56 or later.
- `[args] operands = "url"` (or an option of kind `"url"`): an `http://` or `https://` URL on
  the command line allows its host and port: `cant run mcp-remote.can https://mcp.example.com/mcp`
  allows `mcp.example.com:443`. The command line is the permission, as for files.

Unlike the manifest's entries, these may be IP addresses (`10.0.0.5:6443`, `[fd00::1]:443`)
and may resolve to private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).
Loopback and this machine's own addresses only with `cant run --allow-loopback`. When the user
names a loopback host (`localhost:3000`, `127.0.0.1:9090`), the cant's `NO_PROXY` is empty and
its port is forwarded inside the cant's namespace, so clients that never proxy loopback (Go)
reach it too; link-local
(cloud metadata), multicast and the other special-purpose blocks never. `--explain` lists each
host with where it came from: `only api.github.com:443, ghe.corp.com:443 (GITHUB_HOST),
10.0.0.5:6443 (--allow-host)`.

**What is enforced:** where user + network namespaces work, only the listed **hosts**: the cant
runs in its own network namespace with only loopback, and its one way out is a filtering
`CONNECT` proxy that `cant` runs outside (design/NETWORK-ALLOWLIST.md). The program gets
`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (both cases) and `NODE_USE_ENV_PROXY=1` whatever
`[env] pass` says; with TCP endpoints (below) it gets no `HTTP_PROXY` (since 0.0.58), so plain
`http://` goes to the name's endpoint: the proxy speaks only `CONNECT`, which TLS uses. The user's own proxy is chained through: an `http://` `HTTPS_PROXY`, or a
`socks5://`/`socks5h://` `ALL_PROXY` (the SOCKS server resolves the name), with a login in the URL
if needed; hosts the user's `NO_PROXY` matches are dialed directly, after the same allow-list
check. A program that
ignores the proxy, such as a database driver, reaches the allowed **names** through TCP
endpoints (since 0.0.56, Linux): each exact name in the list or added by the user (not a
wildcard, an IP address or a loopback host) gets an address of its own on the cant's loopback
(127.0.0.2 upward) in a hosts file of the cant's own, bound over `/etc/hosts`, and a listener
there on each of its ports. The driver resolves the name and connects as usual; `cant` tunnels
the connection under the same rules as a `CONNECT` (the allow list, the lookup, the refused
addresses, the user's own proxy), and logs it. The name is kept, so TLS checks of the server's
name still work (`sslmode=verify-full`). At most 64 names get endpoints. Where mounts are refused
(Docker's AppArmor profile), there are no endpoints, with a warning; a cant with a host that
only a direct client reaches (a database URL or a `{ host, port }` item) is refused then. On
macOS there are no TCP endpoints yet: such a cant is refused there; programs that use the proxy
work as before. A nested cant reaches its hosts through the proxy only. Otherwise a program that
ignores the proxy can't connect at all. Refused connections are reported on stderr
(`cant: gh may not reach other.com:443 (not in its allow list; to allow it: cant run
--allow-host other.com ...)`). Where the namespace can't be
made, TCP connections to the list's **ports** only, to any host (Landlock, kernel ABI ≥ 4), with
a warning naming the reason. `--explain` says which applies (`host limits:`); `cant check`
reports it too, with the fix. An allow list can't be combined with `unix_sockets = true`. On
Ubuntu 24.04+, the `.deb` loads the AppArmor profile `/usr/bin/cant` needs; for another
root-only path, `sudo PATH setup apparmor`. In a container, `docker run --security-opt
seccomp=cant-seccomp.json` (a release file, and `/usr/share/cantainer/cant-seccomp.json` in the
packages) lets it be made; don't add `apparmor=unconfined`, which brings Ubuntu's restriction
back.

For nested cants, the inner cant gets only the entries both allow (a name under an allowed
wildcard, the deeper of two wildcards, equal ports). On Linux it stays in the enclosing cant's
private network; when its list is narrower, it runs a filtering proxy of its own, chained
through the enclosing cant's, and the kernel (Landlock's TCP rules) lets its program connect
only to that proxy. Its `--explain` says which applies:

| `host limits:` | when |
|---|---|
| `enforced here (a filtering proxy of its own, chained through the enclosing cant's)` | its list is narrower, and the kernel has Landlock's TCP rules (ABI 4) |
| `enforced by the enclosing cant's filtering proxy (the same list)` | its list allows all the enclosing cant's hosts |
| `its own list can't be enforced here (...); the enclosing cant's applies` | Landlock ABI below 4, or more than 8 levels of nesting: it runs with the enclosing cant's list, and says so when it starts |
| `not possible here (the enclosing cant has no filtering proxy to chain through)` | the enclosing cant has no allow list, or its hosts aren't enforced: the list's ports only, as where namespaces don't work |

`canx` refuses the last two unless you pass `--allow-ports-only`. On macOS, a cant inside a cant
keeps the enclosing cant's sandbox (and its list), as [the security page](../security/index.md)
explains.

A cant with `network = true` (or an allow list) also gets what name resolution reads: `/etc/resolv.conf`,
`/etc/hosts`, `/etc/nsswitch.conf`, `/etc/host.conf` and `/etc/gai.conf`. Behind the proxy on
Linux, `/etc/hosts` is the cant's own (above): `localhost`, its TCP endpoints, and this
machine's other lines.
Libraries of `exec` targets are resolved for files, but not for directories: a cant that runs
programs from a directory must grant their libraries (the `cargo` manifest grants `/usr/lib`).
It does get execute access to the system's dynamic loaders.

In a can, `exec` targets inside the can are its own files. Targets outside it are programs of
this machine: their loader and libraries are resolved and granted as above (`cant` 0.0.54), and
on Linux the can then starts through its loader, so that they keep this machine's loader
(`--explain` says why, under `start:`). A can with `own_exe = true` can't name one.

### `cants`: running other cants

Rights only shrink: a `cant run git` inside another cant gets the intersection of git's
manifest and the enclosing cant's rights. So a cant that runs git must already hold what git
needs. `cants = ["git"]` adds exactly that: git's grants (built as `cant run git` would build
them, without command-line files), its program and libraries, its network and socket rights, its
environment patterns, plus the `cant` executable and the manifest directories. `--explain`
labels these grants `cant git`. A listed cant whose program isn't installed is skipped.

Files later named on the nested cant's command line must still be within the enclosing cant's
own grants, which is why the built-in `agent-sh` has `fs.rw = ["$CWD"]`. A cant that isn't
listed can't run inside it; `cant` says so (`curl-net isn't available here`).

## `[env]`

| Field | Default | Meaning |
|---|---|---|
| `pass` | `[]` | Environment variables that pass through. A trailing `*` matches a prefix (`LC_*`). |
| `set` | `{}` | Variables set to fixed values, replacing the caller's: `set = { CARGO_NET_OFFLINE = "true", TMPDIR = "$CWD/target/tmp" }`. A value that is `$CWD`, `$CWD/...`, `~` or `~/...` is expanded. `LD_*` and `CANT_POLICY` can't be set. |

Everything else is removed from the environment. Patterns that could match a dynamic-linker
variable (`LD_*`, `L*`, `*`) are rejected. `cant` always sets `CANT_POLICY` (see
[ARCHITECTURE.md](https://github.com/cantainer/cantainer/blob/main/design/ARCHITECTURE.md#attenuation)).

## Protected paths

Some paths can't be reached by any manifest grant or command-line file, because Landlock rules
can only add access and a grant on `~` would expose everything inside it:

- **No access:** `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.kube`,
  `~/.docker`, `~/.netrc`, `~/.git-credentials`, `~/.config/git/credentials`, `~/.config/gh`,
  `~/.password-store`, `~/.local/share/keyrings`, `~/.pki`, `~/.mozilla`, browser profiles,
  `~/.cargo/credentials(.toml)`, `~/.npmrc`, `~/.pypirc`, `~/.gem/credentials`, shell histories,
  and package managers' registry tokens (`cant` 0.0.54): `~/.config/.npmrc`, pnpm's
  `~/.config/pnpm/auth.ini` and `config.yaml`, `~/.yarnrc.yml`, Bun's `~/.bunfig.toml` and
  `~/.config/.bunfig.toml`, uv's `~/.local/share/uv/credentials`, pip's
  `~/.config/pip/pip.conf` and `~/.pip/pip.conf`, Composer's `~/.config/composer/auth.json`
  and `~/.composer/auth.json` (on macOS also `~/Library/Preferences/pnpm/auth.ini`,
  `config.yaml` and `~/Library/Application Support/pip/pip.conf`). Locations moved by a tool's
  own variable (`PNPM_CONFIG_HOME`, `UV_CREDENTIALS_DIR`, `COMPOSER_HOME`) aren't known to
  `cant`.
- **Read-only:** `~/.config/cantainer`, shell startup files (`~/.bashrc`, `~/.profile`,
  `~/.zshrc`, …), `~/.config/fish`, `~/.config/autostart`, `~/.config/systemd`,
  `~/.config/environment.d`, `~/.gitconfig`, `~/.config/git`, `~/.local/bin`, `~/bin`,
  `~/.vimrc`, `~/.config/nvim`, `~/.cargo/config.toml`, `~/.config/uv/uv.toml`, `~/.local/state/cantainer` (the
  records of what watched cants changed) and `~/.local/share/cantainer` (installed cans). Writing any of them would run code outside the sandbox later or
  hide that it happened.

Paths under `~/.config`, `~/.local/share` and `~/.local/state` are protected there and also
where `XDG_CONFIG_HOME`, `XDG_DATA_HOME` or `XDG_STATE_HOME` (absolute paths) move them:
with `XDG_CONFIG_HOME=/data/cfg`, `/data/cfg/cantainer` and `/data/cfg/gh` are protected as
well.

A grant that *contains* one of these is refused too. For example, the `git` example grants
`$CWD`, so running it from your home directory is refused. To reach a protected path deliberately,
name it with `cant run --grant PATH[:ACCESS] ...`. The list is built into `cant`; manifests can't
change it.

## Version 2: cans

`manifest_version = 2` is the format of a **can**'s manifest (see [CANS.md](https://github.com/cantainer/cantainer/blob/main/design/CANS.md) and
[spec/can-format.md](https://github.com/cantainer/cantainer/blob/main/spec/can-format.md)). It adds:

- **`$CAN`** in `entrypoint.path`, `fs.ro`, `exec` and `env.set`: the directory holding the can's
  own files, for example `entrypoint.path = "$CAN/usr/bin/git"` or
  `set = { GIT_EXEC_PATH = "$CAN/usr/lib/git-core" }`. A can's files are always readable and
  executable by it and never writable, so `$CAN` is refused in `fs.rw`. Outside a can, `$CAN` is
  an error.
- **`[pack]`**, read by `cant pack`:

  | Field | Meaning |
  |---|---|
  | `include` | Absolute paths (files or trees) copied into the can at the same path. |
  | `exclude` | Glob patterns (`*`, `**`) of paths under `include` to leave out. |
  | `elf_roots` | Absolute paths whose ELF files also get their shared libraries packed. |

A version 1 manifest using either is refused with a message saying so.

## Validation errors

```
$ cant run ./bad.toml
cant: ./bad.toml: invalid manifest:
  - entrypoint.path: `bin/x` is relative; use an absolute path, `~/...` or `$CWD/...`
  - capabilities.fs.ro[1]: `~bob/x`: only `~` and `~/...` are supported, not `~user`
  - env.pass[0]: `LD_PRELOAD` would pass dynamic-linker variables (LD_*), which is not allowed
```
