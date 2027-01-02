# Changelog

All notable changes to Cantainer are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, any release may contain breaking changes.

Security-relevant changes are listed under **Security**.

## [Unreleased]

### Security

- On Linux, a cant run under a supervisor (a watched cant, or one with a host allow list)
  now ends when its supervisor is killed with SIGKILL. The supervisor can't pass that signal
  on, so the program used to run on by itself, without its proxy, or changing files after the
  check. The `cant` the supervisor starts now asks the kernel to kill it when its parent dies,
  and it refuses to run if the supervisor is already gone. `cant scan`'s scanners end with it
  the same way. What the program started itself, and programs on macOS, still run on (see the
  security page).

### Fixed

- A supervisor now also passes on `SIGALRM` and `SIGCONT`, and `SIGTSTP` when stdin isn't a
  terminal. Before, `kill -TSTP` stopped only the supervisor, and `kill -ALRM` killed it,
  while the program ran on. `cant lint` passes signals on to the program it traces, the same
  way.

## [0.0.69] - 2027-01-01

### Security

- An `allow_env` value is never quoted in a message, as the manifest reference says. When a
  value was a URL `cant` couldn't read, the refusal quoted it whole, with its login or token:
  a database URL with an unknown scheme (`sqlserver://user:password@host`, DBHub's), an
  `https://` URL with a login, or a bad host with a token in the query. Now the message names
  the variable and the scheme only.

### Fixed

- A package under MongoDB's Server Side Public License (`SSPL-1.0`) counts as copyleft: the lock
  pins its source, the SBOM points to it and `cant push` refuses the can without one, as for
  AGPL. It was treated like a permissive license.
- `cant build --lock` on a Mac no longer panics on a `node` Canfile without `[build.darwin]`.
  npm runs on this machine's Node, which such a lock doesn't pin: it is now fetched and checked
  against the release's `SHASUMS256.txt` for resolving, as 0.0.58 does for Python.
- `cant build` strips a native file inside `node_modules` (an npm add-on that still has its
  symbols, such as DuckDB's or a bundled `bun`). It failed with "Read-only file system": since
  0.0.21 a cant that may write a directory gets the `node_modules` in it mounted read-only, and
  `strip` ran as one. Now `strip` only reads the staged files and writes each stripped copy into
  a scratch directory beside the stage, and `cant build` moves it into place.
- On macOS, a cant that runs other cants finds `cant` when it was installed through symlinks, as
  Homebrew and Nix do. It failed with `cant: command not found`. Such a cant may now read those
  links themselves, and nothing beside them.

## [0.0.68] - 2026-12-31

### Security

- An incomplete scan is never a clean one. A report whose SARIF says the scan didn't finish
  (`executionSuccessful: false`) is kept with its reasons and shown as incomplete by `cant scan`,
  `cant scan --list` and `cant inspect`, and `[[require.report]]` refuses it whatever its counts.
  Before, it read as "no results". Reports stored by older versions are read from their SARIF.

### Documentation

- Installing with Nix and on NixOS: the flake (`nix run github:cantainer/cantainer`, or as an
  input), the NUR repository, and what works on NixOS. The README lists it. The examples pin
  0.0.68.

## [0.0.67] - 2026-12-31

### Added

- Each release has an SBOM, `cantainer-X.Y.Z.cdx.json` (CycloneDX 1.6): the crates linked into
  `cant`, with their licenses and Cargo.lock hashes, per target. It's signed in `SHA256SUMS` with
  the other files, reproducible from the tag, and checked against `Cargo.lock` before the
  release is approved.

### Security

- Dependencies with known advisories updated: serde_json 1.0.158 (RUSTSEC-2026-0649, -0650,
  -0659: parsing untrusted JSON could overflow the stack, and more) and url 2.5.9
  (RUSTSEC-2026-0592: a stack overflow in `Url::origin()`). chrono, which is unmaintained
  (RUSTSEC-2026-0543), is no longer a dependency: oci-client 0.20 uses jiff.
- Cantainer's own dependencies and workflows are scanned by OMG Security on every change and
  weekly, with the results in GitHub code scanning. Every GitHub Action is pinned by commit, and
  no release job holds more than two write permissions: the container image is pushed and signed
  by a job of its own.

### Changed

- A registry answering HTTP 429 or 5xx with an error body is now retried like one answering
  without a body (oci-client 0.20 reports the status of both).

## [0.0.66] - 2026-12-30

### Fixed

- Building Cantainer from source with its unit tests, as Nix does, could fail at random: two tests
  used the same temporary directory name at the same time.

## [0.0.65] - 2026-12-30

### Added

- A Nix flake that builds Cantainer from source on Linux (x86_64, arm64) and Apple silicon Macs:
  `nix run github:cantainer/cantainer -- check`, or `nix profile install
  github:cantainer/cantainer` for `cant`, `canx`, their completions and man pages.
- NixOS: the built-in cants find the programs of the system configuration and of the user's
  packages in it, `git` and `vim` find their own files, and certificates, locales and terminals
  work. A cant still can't read other packages in `/nix/store`. The `cargo` cants and programs
  behind Nix's wrapper scripts don't work there.

### Changed

- `cant install` refuses to copy a `cant` built by Nix: the copy would stop working once Nix
  removed the libraries it uses. `--force` still copies it.

### Fixed

- On Linux, Python in a can had an empty `sys.executable`, so servers that start Python in a
  subprocess failed (mcp-server-fetch 2026.12.25). A can's program now gets its path inside
  the can as `argv[0]`, and can start itself by it wherever it starts itself (user namespaces);
  through the can's loader (Docker without them) only the loader may run, as before.
- `--explain` said a can would start its program itself where this system has no loader to stand
  in for (NixOS without its stub loader, Alpine). It starts through the can's loader there, and
  `--explain` now says so.
- On x86_64, the dynamic loader of a program built with Nix was reported as a library that
  wasn't found, though the program ran with it, and `cant pack` refused such a program.

## [0.0.64] - 2026-12-30

### Fixed

- On macOS, a can's program sometimes failed to start with `Library not loaded: @rpath/…`
  when it loads libraries from beside itself (llama.cpp's do): its files were hard links to
  the store, and macOS could name the program by its store path. An installed can's files are
  now clones of the store's (no extra space on APFS), and cans installed earlier are converted
  the next time they run.

## [0.0.63] - 2026-12-30

### Added

- `cant factory` (hidden, for cantainer/cans's Can Factory): `advise` records OSV's known
  advisories for each published can, and updates that may fix one (a fixed version, or a
  critical/high advisory) are planned and drafted first; published cans are checked again every
  7 days; `reconcile --quarantine FILE` reads a reviewed quarantine list and moves the listed
  versions to a new `quarantined` state, and the report lists quarantine candidates for a person
  to decide on (nothing is quarantined automatically); `metrics` keeps one row a day of the
  queue's counts, waiting times, update lead times and advisories, and `report --metrics`
  compares it with 7 runs back.

## [0.0.62] - 2026-12-29

### Added

- `cant factory` (hidden, for cantainer/cans's Can Factory): updates of existing recipes (the
  recipe's own Canfile with its version and pin moved to the package index's latest, never a
  lower version than the published one; versions compared per ecosystem), `cant factory hold`
  for drafts that fail the factory's checks before a pull request, and pull request text that
  lists every right of the draft's label and where it comes from. `check-draft` accepts a
  draft's `license-exceptions.toml`.

### Changed

- `cant build --lock` records python-build-standalone's bundled SQLite as `blessing` (SQLite's
  public-domain dedication) when its `downloads.json` gives no license.

## [0.0.61] - 2026-12-28

### Added

- `cant import --lock` reports `DEPENDENCY_INSTALL_SCRIPT` (needs review, exit status 1) for a
  locked npm dependency with an install script, which never runs in a can. The lock records it
  (`hasInstallScript`). Ruleset 5.

## [0.0.60] - 2026-12-28

### Added

- `cant import pypi://NAME[==VERSION]` (experimental): drafts a Canfile for a PyPI package from
  the version's JSON and one wheel's `METADATA` and `entry_points.txt`, nothing run. The Python
  is chosen by `requires_python` and the wheels' platform tags; a copyleft package without a
  source to pin is `LICENSE_COPYLEFT_NO_SOURCE`. The dependency closure is checked at `--lock`.
- `cant import github://OWNER/REPO[@TAG]` (experimental): drafts a `binary` Canfile from a GitHub
  release, without a token. One asset per target, by documented name patterns or an override's
  `assets`, checked against the release's digest and opened with the builder's limits; its
  program found by the builder's checks. Mutable releases and prereleases need review
  (`MUTABLE_RELEASE`, `PRERELEASE`); several matching assets are `ASSET_AMBIGUOUS`.
- `cant import --overrides` files take `program_args`, `mcp`, and for GitHub releases `program`
  and `assets`.
- Canfile `[build] strip_top_dir` (and `[build.darwin] strip_top_dir`) for `binary` archives
  wrapped in one top-level directory, such as gh's and cargo-dist's.

### Changed

- `cant import` plans with ruleset 4 and writes descriptor schema 2 (reads schema 1).

## [0.0.59] - 2026-12-28

### Added

- `cant import npm://NAME[@VERSION]` (experimental): drafts a Canfile for an npm package without
  running any of its code. It reads the version's registry document, checks the tarball against
  `dist.integrity`, and prints a plan: the program, the Node runtime (the first of the runtime
  table that `engines.node` allows), the kind (CLI or stdio MCP server) and the rights, each with
  why. Statuses are exit statuses: 0 ready for `cant build --lock`, 1 needs review, 3 can't be
  imported (install scripts, native addons, git or file dependencies), 2 usage, 125 errors.
  Nothing is written without `-o DIR`, `--lock` or `--build`; the draft grants no rights, which
  come only from a reviewed `--overrides` file or a person editing the Canfile. `--json` gives
  the plan; `--record DIR` and `--replay DIR` plan again offline, byte for byte. See
  docs/reference/import.md and docs/guides/import-a-package.md.
- Two new crates: `cant-build` (the builder behind `cant build`, now a library) and
  `cant-import` (references, descriptors, the planner and the npm adapter).

## [0.0.58] - 2026-12-27

### Added

- Canfile `[build.sources]` (python preset): a package whose source is another PyPI project's
  source distribution at the same version, `"psycopg-binary" = "psycopg-c"`. A copyleft wheel
  whose own release has no source distribution (psycopg-binary, LGPL-3.0) can then be locked:
  that project's source is pinned and the SBOM points to it. An entry that names no package
  needing its source, or a project without that version's source distribution, is refused.

### Fixed

- `cant build --lock` on a Mac no longer panics on a python Canfile without `[build.darwin]`:
  the Mac's CPython, which runs pip, is fetched and checked for resolving without being pinned.

- Plain `http://` from a cant with an allow list works on Linux: where the cant has TCP
  endpoints, `HTTP_PROXY` and `http_proxy` are no longer set, so a client that honours them
  (Python's httpx and requests, curl) connects by name to the host's endpoint. `cant`'s proxy
  speaks only `CONNECT`, and such a client's plain HTTP request got `405` there, so cans
  reaching an `http://` server (Qdrant, ClickHouse's HTTP port, Home Assistant, SearXNG or
  Grafana at an `http://` URL) couldn't. `https://` is unchanged.

## [0.0.57] - 2026-12-26

### Fixed

- Files that `[build] exclude` drops are left alone by `cant build`: `--lock` no longer pins
  system libraries for them (Python cans), and the build no longer strips them. A pure wheel
  that bundled a program for another architecture (an x86-64 `flac` in SpeechRecognition,
  which `markitdown[all]` pulls in) made the arm64 lock and build fail.
- The OBS packages for Debian, Ubuntu and openSUSE build again: 0.0.56's registry timeout test
  needed the system's CA certificates, which those build machines don't have. It now skips
  there, and the pre-release OBS check builds without CA certificates too.

## [0.0.56] - 2026-12-26

### Added

- TCP endpoints (Linux): behind the filtering proxy, a program that ignores `HTTPS_PROXY`
  (a database driver) reaches the allowed names. Each exact name in the allow list, or added by
  the user, gets an address of its own on the cant's loopback (127.0.0.2 upward) in a hosts
  file of the cant's own, and `cant` tunnels its connections under the same rules as a
  `CONNECT` (logged as `allow TCP name:port`). Names are kept, so TLS name checks still work.
  `--explain` has an `endpoints:` line. On macOS a cant whose host only a direct client reaches
  (a database URL, a `{ host, port }` item) is refused for now.

- `allow_env` reads database URLs: `postgres(ql)://`, `mysql://`, `mongodb://`, `redis(s)://`
  and `clickhouse://`, each with its default port, host lists (`mongodb://a,b/`) giving
  several hosts. The database's login in them is accepted and never shown; no message quotes
  an `allow_env` value any more. `mongodb+srv://` is refused (its hosts come from a DNS
  lookup): give the standard connection string.
- `allow_env` items may name a host variable and a port variable:
  `{ host = "MYSQL_HOST", port = "MYSQL_PORT", default = 3306 }`. Shown as
  `MYSQL_HOST:MYSQL_PORT` in approval and `cant inspect`. A label with this form needs
  `cant` 0.0.56 or later.

### Fixed

- Registry and download connections that stop answering time out (60 s without data, 30 s to
  connect) and are tried again, instead of waiting forever: a `cant push` to GHCR hung for 73
  minutes. A timeout reads "the registry stopped answering (timed out)". A slow transfer that
  keeps sending is never cut.

## [0.0.55] - 2026-12-25

### Added

- Canfile `[build.overrides]` (node preset): npm packages raised to an exact version wherever
  they are in the tree, through npm's top-level `overrides`, for a dependency upstream pins at
  a version with a known advisory. They're part of the lock's inputs (changing one makes the
  lock stale), `npm ci` installs with them, `cant build --explain` lists them, and one that
  matches nothing in the resolved tree is refused.
- The python preset's `run` may be a console-script entry point, `module:function`
  (`mcp_obsidian:main`), for a package with no `__main__`. It's started with `python -c`, and
  both names must be dotted Python identifiers.

### Changed

- `cant build --lock` (python preset) reads a package's license from its trove classifier when
  that's its only statement and names exactly one license and version: MIT, MIT-0, ISC,
  MPL-2.0, Unlicense, 0BSD and Zlib. "BSD License", "Apache Software License" without a version,
  PSF and GPL classifiers still count as unknown, so their sources are pinned.

## [0.0.54] - 2026-12-24

### Added

- `cant inspect --json` has `args`: which command-line arguments are files or URLs the cant is
  given (the manifest's `[args]`), so a catalog can say "paths you name" from the can itself.
- A keyless signature's provenance: when `cant pull` checks one, it also keeps what the
  verified Sigstore certificate says about the build that signed (repository, commit, ref,
  workflow, trigger, run, runner, visibility); `cant inspect` shows it as `provenance:`, and
  `--json` as `signature.build`. Cans pulled by earlier versions show it once pulled again.
- Canfile `[about] title`, a display name ("GitHub MCP Server"), and `[about.env]`, what each
  variable the can receives is for and whether it's required, each checked against `[env]
  pass`. Catalog help, never part of the label or the can: `cant catalog build` writes them
  (`title`, `variables`), `cant info` shows them, `cant search` finds title words, and
  `cant catalog check --pull` refuses a catalog describing a variable the can doesn't receive.
- `cant check --hardlinks DIR`: the files under DIR that have other names (hard links), which a
  cant that may write DIR could change through it, grouped by where they are and whether cants
  get them read-only (package trees such as `node_modules`, on Linux where the mounts work);
  exits 1 if any are reachable. It never follows symlinks or leaves DIR's filesystem.
- A can may run programs of this machine: an `exec` target outside the can (your `git`, for
  `mcp-server-git`) gets this machine's loader and libraries granted, as for a plain cant, on
  Linux and macOS. On Linux such a can starts through its loader, so the program keeps this
  machine's loader (`--explain` says why); a can that also needs its own `/proc/self/exe` is
  refused. Before, the program failed to start ("error while loading shared libraries").

### Security

- `cant-seccomp.json`, the Docker seccomp profile, also allows mount namespaces and `mount`
  in them (the kernel allows those only in a namespace of the cant's own user namespace; no
  `CAP_SYS_ADMIN` for the container). Where the host's Docker has no AppArmor (Docker Desktop,
  OrbStack), `node_modules` and virtualenvs are now mounted read-only for cants that write the
  project, as outside containers, and cans' programs start themselves. On Ubuntu hosts
  `docker-default` refuses mounts and nothing changes (the warning, the loader launch).
- Package managers' registry tokens are protected paths, like `~/.npmrc`: pnpm's
  `auth.ini` and `config.yaml`, `~/.yarnrc.yml`, Bun's `.bunfig.toml`, uv's credentials, pip's
  `pip.conf` and Composer's `auth.json` (and `~/.config/.npmrc`), at their XDG and macOS
  locations; `~/.config/uv/uv.toml` is read-only. A grant on a directory holding one (`~`,
  `~/.config`) is refused, and `--grant` still reaches one deliberately.

### Fixed

- `cant x` treats the reserved words as `canx` does: `cant x source list` lists the catalogs
  and `cant x update` is refused with the `cant x -- update` hint, instead of looking for a can
  named `source` or `update` in the registry.
- A cant with a network allow list run inside another cant with one now gets its own list on
  Linux: it runs a filtering proxy of its own, chained through the enclosing cant's, and the
  kernel lets its program connect only to that proxy. Before, it reached no host at all, and
  `--explain` said it could reach any host on its ports. Where it can't be narrowed (Landlock
  below ABI 4, more than 8 levels), it runs with the enclosing cant's list and says so; inside
  a cant without one, with its ports only, as before, and now says so too. `canx` refuses both
  unless `--allow-ports-only`.

### Documentation

- The README and the install page show the Open Build Service's build status for the latest
  release.
- The install page says how to switch between the RPM or APT repository and the Open Build
  Service's, with `--oldpackage` on Leap 16.0, where OBS's release number sorts lower.

## [0.0.53] - 2026-12-24

### Fixed

- An installed can's file rewritten with the same size within a clock tick of its last change
  kept its recorded stamp, so `cant run` didn't hash it again (a known window, made common by
  install opening the can at once: 0.0.52's OBS builds failed a test on it). A stamp now vouches
  for a file only once the file changed more than 2 s earlier; a newer file is hashed on every
  run until then. Stamps recorded by earlier versions are hashed once and recorded again.
- Publishing to the openSUSE Build Service reads the files OBS's services made by OBS's names
  (`_service:download_files:…`), and its watch reports every repository and architecture before
  failing, not only the first that failed.

## [0.0.52] - 2026-12-23

### Added

- Native packages built from each stable release's source by the
  [openSUSE Build Service](https://build.opensuse.org/package/show/home:arieradle:cantainer/cantainer),
  offline from vendored crates locked to `Cargo.lock`, on x86-64 and arm64: RPMs for openSUSE
  Tumbleweed and Leap 16.0, Fedora 44 and 45 and AlmaLinux 10, and `.deb`s for Debian 13 and
  Ubuntu 24.04 and 26.04. Install with `zypper`, `dnf` or `apt`
  ([Open Build Service](https://cantainer.github.io/cantainer/latest/getting-started/install/#opensuse-fedora-almalinux-debian-and-ubuntu-open-build-service)).
  Each release also carries the source tarball those builds use, with its vendored crates,
  signed in `SHA256SUMS`.

## [0.0.51] - 2026-12-23

### Added

- `cant search [WORDS]` and `cant info NAME` (also `canx search`, `canx info`) find cans in
  [Can Hub](https://cantainer.github.io/cans/)'s catalog from the terminal, ranked as the site
  ranks them, with `--category`, `--network none|hosts|any`, `--platform` and `--here`.
  `cant info` shows what the catalog says as claims, and compares them with the can when it is
  in the store; `--verify` pulls it to compare. `--json` for scripts and agents
  ([Discovery JSON](https://cantainer.github.io/cantainer/latest/reference/discovery-json/)).
  The catalog copy is used only when its signature checks out, cached for an hour
  (`--refresh`, `--offline`). `canx` reserves `search`, `info`, `list`, `source`, `help`,
  `update`, `run` and `x`; `canx -- NAME` runs a can of any name.
- Other publishers' catalogs: `cant source add NAME URL --identity ID` adds one only when its
  signature names that identity and its cans live outside `ghcr.io/cantainer`; `cant source
  list` and `remove`. `cant search` and `cant info` read them too (`--source NAME`), list their
  cans as `NAME/CAN`, and flag one named like an official can. `SOURCE/NAME` works wherever a
  short name does (`canx acme/jq`), through the namespace recorded when the source was added.
  A source trusts nothing: its cans still need a `policy.toml` rule, which `cant source add`
  prints and never writes
  ([Other catalogs](https://cantainer.github.io/cantainer/latest/guides/using-cans/#other-catalogs)).
- `cant catalog build` makes a catalog of your own cans from their Canfiles and the cans
  themselves, pulled and checked, and `cant catalog check [--pull]` checks one as a reader
  would ([Publishing cans](https://cantainer.github.io/cantainer/latest/guides/publishing-cans/);
  a template: [arieradle/cans-template](https://github.com/arieradle/cans-template)).

## [0.0.50] - 2026-12-23

### Changed

- The npm package's homepage is the documentation, its keywords and PyPI's add `mcp-server` and
  `model-context-protocol`, PyPI lists Can Hub among the project's links, and both READMEs
  point to [Can Hub](https://cantainer.github.io/cans/), the catalog of public cans.

### Fixed

- The built-in `git` labels grant `~/.config/git/config`, `ignore` and `attributes` instead of
  the whole `~/.config/git`, so `git` runs for people whose git credential store,
  `~/.config/git/credentials` (protected), is in that directory. Before, `cant run git` refused
  to start for them.

## [0.0.49] - 2026-12-19

### Added

- On macOS, a cant gets read access to the libraries its program links outside macOS
  (Homebrew's `git` links `/opt/homebrew/opt/pcre2/lib/…`), found as macOS's loader finds
  them (`@rpath`, `@loader_path`, `@executable_path`) and listed by `--explain`, so Homebrew's
  programs run in cants. A bare program name in a label also looks in `/opt/homebrew/bin` and
  `/opt/homebrew/sbin`, before `/usr/bin` and `/usr/sbin`: the built-in `git` is Homebrew's
  where it's installed.
- `cant build` on a Mac with Apple silicon builds darwin cans (darwin/arm64 is its default and
  only platform there), byte for byte the same as `--platform darwin/arm64` on Linux, and
  `cant build --lock` locks every platform. `npm`, `pip` and `compileall` run on the darwin
  runtime the lock pins, in a cant with no network.

### Fixed

- Python cans are reproducible across machines: pip's `direct_url.json` (the wheel's path in
  the build's scratch directory) and the `RECORD` lines of the scripts `cant build` removes
  (which name the build machine's Python) are left out. Python cans built before get a new
  digest on their next build; their contents are otherwise the same.
- Files unpacked by `cant build` get their mode whatever the umask, and a darwin can with two
  paths that differ only in case is refused (they are one file on a Mac's disk).

## [0.0.48] - 2026-12-19

### Added

- `cant lint` on macOS (14 or later, Apple silicon): the same lists, report and SARIF as on
  Linux, from macOS's own sandbox reports instead of a tracer, so the program runs at full
  speed. It also lists the macOS services a program asked for, which labels can't grant
  (SARIF rules `refused-service`, `refused-other`). Needs an administrator account (it reads
  the system log with `log stream`).
- Cants that may write the project directory (`git`, `cargo`, `agent-sh`) run on macOS,
  watched as on Linux: sessions (`cant diff/revert/keep/log/verify`), and what they leave
  running is found by its sandbox and stopped after two seconds, however it detached. A
  watched file written in another case (`.ENVRC`) is seen as the one tools load. The built-in
  `git`, `cargo` and `cargo-net` labels grant the Command Line Tools paths a Mac needs.

### Fixed

- `cant lint` no longer lists a symlink's own grant as unused (macOS grants `/etc` beside
  `/private/etc/…`).

- The install script's `--version latest` reads the latest release from the packages site
  instead of GitHub's API, which refuses unauthenticated callers past its rate limit (shared CI
  runners hit it).

## [0.0.47] - 2026-12-18

### Added

- An install script for any Linux (x86_64, aarch64) and Macs with Apple silicon:
  `curl -fsSL https://cantainer.github.io/packages/install.sh | sh`. POSIX `sh`, no root; it
  checks the release's tarball against `SHA256SUMS` and, with `gpg`, that file's signature by
  the package key, then runs the release's own `cant install` (`~/.local/bin`) and `cant check`.
  `--version`, `--dir`, `--system`, `--require-signature`, `--force`. Each release carries it,
  signed in `SHA256SUMS`.

## [0.0.46] - 2026-12-18

### Added

- macOS: compiled sandbox profiles are cached (`~/.local/share/cantainer/profiles/`), so a cant
  run again the same way skips the compile: `cant run cat FILE` starts in about 5 ms instead
  of 13.5 ms on an Apple silicon Mac. `--explain` says whether the profile is cached;
  `CANT_PROFILE_CACHE=0` turns the cache off; `cant gc` removes the entries of other macOS
  versions and those unused for 30 days (`--now`: all).
- Homebrew on macOS: `brew install cantainer/tap/cantainer` installs the Apple silicon binary
  (macOS 14 or later); Intel Macs and macOS 13 get Homebrew's refusal.
- Documentation: [Cantainer on a Mac](https://cantainer.github.io/cantainer/latest/getting-started/macos/)
  (install, a first cant, MCP servers, what differs, troubleshooting); SECURITY.md and the
  security page say what Cantainer trusts on macOS; pages that still said "Linux only" or "use a
  Linux VM" are corrected.

### Changed

- On a system other than Linux and macOS, the commands that need cans say they work "on Linux
  and macOS only".

### Security

- macOS: the compiled-profile cache is a protected path no cant can read or write (it names
  the paths other cants were run on). An entry is used only if it is a regular file of yours,
  writable by you alone, and matches its digest; anything else, or bytecode macOS refuses, is
  compiled again.

## [0.0.45] - 2026-12-17

### Added

- A Canfile may say how a catalog files the can: `[about]` with `category` (a fixed list),
  `keywords` and `homepage`. `cant build` checks it; it never reaches the can's label.
- `spec/catalog-format.md`: the catalog format v1, the JSON file Can Hub publishes.
- **macOS on Apple silicon (14 and later), experimental:** `cant run` enforces a cant's label
  with macOS's own sandbox (Seatbelt). `cant` generates a profile from the same rights Landlock
  gets on Linux, deny by default (macOS services included), applies it to itself through
  libsystem_sandbox, and starts the program: no VM, no daemon. Files, `exec` targets,
  `fs.ensure_dirs` and `network = true`/`false` are enforced; `--explain` prints the profile and
  `cant check` reports the macOS version. A cant run by a cant keeps the enclosing cant's
  sandbox (macOS can't narrow it), and `cant` refuses to run inside another tool's sandbox.
  Cans, `canx`, host allow lists, cants that write the project directory and `cant lint`
  refuse on macOS for now. Build from source; packages follow.
- `cant inspect --json`: the label (rights and plain-words lines), pin, signature record,
  preset, SBOM summary (now with license counts) and newest report per scanner, as one JSON
  object with `"schema": 1` (docs/reference/inspect-json.md).

- **macOS: host allow lists** (`network = { allow = [...] }`, `--allow-host`,
  `--allow-loopback`, your own proxy through `HTTPS_PROXY`/`ALL_PROXY`), enforced on every Mac:
  `cant` runs its filtering proxy on this machine's loopback, and the cant's Seatbelt profile
  allows connections to that port only. `--explain` shows the rule and `cant check` reports
  allow lists as enforced.

- **macOS: cans** (experimental). `cant pack` makes a `darwin/arm64` can of a program you built
  or installed (macOS's own programs can't be packed: macOS starts them only from where they're
  installed); `cant push`, `cant pull` with signatures and the trust policy, approval on the
  terminal, `cant run REF`, `canx`, `cant inspect`, `cant scan`, `cant rm` and `cant gc` work
  on a Mac. The store clones files on APFS.
- `cant pull` of a can without a build for this machine names the builds it has.
- **darwin cans from `cant build`** (experimental): a Canfile with `[build.darwin]` also builds
  a `darwin/arm64` can, on any Linux machine: `cant build --platform darwin/arm64`. Node from
  nodejs.org's darwin build (npm picks the Mac's native packages), CPython from
  python-build-standalone with macOS wheels, or upstream's darwin archive for `binary`. Nothing is
  stripped or re-signed: upstream's bytes and signatures are kept, and a Mach-O file that isn't
  signed arm64 code, or a Linux (ELF) file, is refused at build time. The SBOM names the
  platform (`cantainer:platform`, on every can) and, for darwin, the oldest macOS it needs.
- `cant merge` joins a darwin build with the Linux ones (any number of platforms).
- Releases include `cant` for macOS on Apple silicon: `cant-vX.Y.Z-aarch64-apple-darwin.tar.gz`
  (experimental), in the signed `SHA256SUMS`; `cargo binstall cantainer` finds it on a Mac.
- npm and PyPI for macOS on Apple silicon (experimental): `@cantainer/canx-darwin-arm64`, which
  `@cantainer/canx` picks on such a Mac, and a `canx` wheel for macOS 14 or later
  (`macosx_14_0_arm64`), each holding the release's darwin binary byte for byte. `npx -y -p
  @cantainer/canx cant install` and `uvx --from canx cant install` work on a Mac. The fallback
  wheel says why it got no binary (an Intel Mac, or a Python under Rosetta).

### Changed

- Every platform of a can must declare the same rights, as before, but their manifests may now
  differ in `[pack]`, which says how each platform's files were gathered (spec §2.1): a darwin
  build has no Debian copyright files. `cant` 0.0.44 and earlier refuse such a can ("every
  platform must declare the same rights"); cans built only for Linux are unchanged.

### Fixed

- A can with two paths that the file system treats as one name (macOS's case-insensitive
  volumes) is refused instead of installing one file over the other.
- On macOS, a cant that runs `/bin/sh` works: it may also run the shell `/bin/sh` starts.
- `cant pull` suggests running it again only when something was downloaded.
- On macOS, TLS in a cant with network: `/etc/ssl` (LibreSSL's `openssl.cnf` beside the trust
  store) is readable; macOS's `curl` failed on HTTPS without it.
- On macOS, node cans work from any working directory: a cant may read its working directory
  itself, so `getcwd` works (Node calls it at start). It can list the names there, not read the
  files or anything below, and not when the working directory is protected (`~/.ssh`). On Linux
  `getcwd` needs nothing.
- On macOS, a can installed in a store reached through a symlink (`/var/folders`, `/tmp`,
  which are under `/private`) runs: `$CAN` and the grant on the can's files now name its real
  path. Node failed to find its script there.
- On macOS, a manifest path that goes through symlinks works (Homebrew's
  `/opt/homebrew/opt/NAME/lib/...`): Seatbelt checks each link on the way, so the cant may read
  the links themselves too, nothing beside or below them. Linux is unchanged (Landlock doesn't
  check the links).
- The proxy refuses this machine's own addresses on macOS too (read from its interfaces); on
  Linux it read them from `/proc` only.
- On riscv64, a program's libraries are also looked for in the default multiarch directories
  (`/lib/riscv64-linux-gnu`, `/usr/lib/riscv64-linux-gnu`) when `/etc/ld.so.conf` doesn't name
  them; `cant` looked in `/lib/unknown` instead.

### Security

- On macOS, `~/Library/Keychains`, `~/Library/Cookies`, Mail, Messages, Safari, browsers'
  profiles and the privacy database (`com.apple.TCC`) are protected like `~/.ssh`, and
  `~/Library/LaunchAgents` is read-only like the shell's startup files.
- The macOS sandbox shim is the only unsafe code in shipped builds, and only on macOS: three
  libsystem_sandbox functions behind a safe API (CLAUDE.md's documented exception).

## [0.0.44] - 2026-12-16

### Added

- An approval policy (`--approve-if-within NAME`) may require reports: each
  `[[require.report]]` names a scanner, and the newest report of it for the can must exist and
  stay within `max_age_days`, `max_severity`, `max_level`, and `from = "publisher"` (only
  reports signed by the can's own signer). The refusal names what's missing or over the limit.
- A Canfile's MCP `[test]` may call tools: `[[test.call]]` with `tool`, `arguments` and
  `expect`, so a test (and `cant lint` on it) covers real work.

## [0.0.43] - 2026-12-16

### Added

- `cant lint CANT [ARGS]` runs a cant exactly as `cant run` would, traced, then lists what the
  sandbox refused (files, sockets, hosts outside an allow list) and what the label grants that
  the run never used (paths, writable paths only read, programs and cants never run, allow-list
  hosts never reached, `network` or `unix_sockets` unused). For a can, the findings are kept as
  a report beside it (`cant inspect`, `cant scan --list`). Linux on x86_64 and aarch64; it needs
  `ptrace` of one's own child (`kernel.yama.ptrace_scope` 0 or 1).

## [0.0.42] - 2026-12-16

### Added

- `cant inspect` shows a can's scan reports: the newest of each scanner, with its counts, the
  scanner's version and the time. `cant scan --list CAN` lists every stored report with its
  files, and `--json` prints their records for tools. Unreadable records and missing SARIF
  files are shown, never left out.
- Scan reports travel with the can: a publisher attests each report with `cosign attest --type
  https://cantainer.github.io/cantainer/spec/report/v1` (`cant scan --predicate CAN` prints
  the predicates), and `cant pull` keeps those signed by the can's own trusted signer, about
  this platform's build, checked like a local scan's; `cant inspect` and `cant scan --list`
  say who each report comes from. spec/can-format.md §7.1.

## [0.0.41] - 2026-12-15

### Added

- `cant scan CAN SCANNER`: runs any scanner on a can's exact files and keeps its SARIF report
  with the can (`~/.local/share/cantainer/cans/DIGEST/reports/`), with a record of the can,
  the scanner, its arguments, grants and exit code, and the results counted by level and
  `security-severity`. The scanner runs as a cant: the can's files read-only, everything else
  from its own manifest. A scanner definition (`~/.config/cantainer/scanners/NAME.toml` or
  `/etc/cantainer/scanners/NAME.toml`) says how to run one, with placeholders for what it may
  see (`{root}`, `{sbom}`, `{out}`, `{here}`) and an optional converter cant for scanners that
  don't write SARIF; `cant scan CAN -- SCANNER ARGS...` runs one without a definition. A scan
  that doesn't finish, or whose report isn't SARIF 2.1.0, exits 1 and stores nothing. See
  docs/guides/scan-a-can.md.

### Security

- `cant build --lock` pins the source of every package whose license it can't read, as it
  does for copyleft ones: PyPI wheels whose metadata names no SPDX license (pygit2's
  "GPLv2 with linking exception" was missed), npm packages without a `license`, and Go
  modules deps.dev knows no license for. Such a wheel's SBOM entry names its own license file
  (`.dist-info/licenses/…`) and is marked copyleft when that file is. A compiled wheel with
  an unknown license and no source distribution on PyPI can't be locked. Relock to get the
  sources.

## [0.0.40] - 2026-12-15

### Added

- A can's SBOM names each Debian package's source package and its version
  (`cantainer:source-package`, `cantainer:source-version`): OSV and other vulnerability
  databases list Debian advisories by source package (`glibc`, not `libc6`), so scanners can
  now match them. Rebuild a can to get it.

### Security

- `cant build --lock` takes Debian packages from the suite's security archive
  (`trixie-security` on snapshot.debian.org, at the same time as the base) when their version is
  newer than the main archive's, so security fixes reach a can when it's relocked, not at the
  next Debian point release, about every two months. Relock to get them.

### Fixed

- TLS failed in cants on Ubuntu 26.04 (`curl: (60) ... unspecified certificate verification
  error`): its OpenSSL checks revocation with upki, whose data (`/etc/upki`, `/var/cache/upki`)
  is now part of every cant's runtime base, like the CA certificates. upki also needs `HOME`;
  the built-in `curl` and `curl-net` set it to a directory that doesn't exist. Your own
  manifests for OpenSSL programs: pass or set `HOME` (docs/guides/write-a-manifest.md).
- `cant build --lock` fetches Debian index files by their hash where the archive offers it,
  as apt does: snapshot.debian.org can serve an index from another moment than the
  `InRelease` that lists it, which failed the hash check.

## [0.0.39] - 2026-12-14

### Fixed

- Debian packages whose documentation is another package's had no license in a can's SBOM:
  the gcc runtime libraries (`libgcc-s1`, `libstdc++6`, `libgomp1`), whose
  `usr/share/doc/<package>` is `gcc-14-base`'s, in every can that ships them. `cant build
  --lock` now also pins the package such a link names when it comes from the same source
  package, its copyright file ships in the can, and the SBOM names it as their license file.
  Relock to get it.

## [0.0.38] - 2026-12-14

### Added

- A GitHub Action, [Setup Cantainer](https://github.com/cantainer/setup-cant)
  (`uses: cantainer/setup-cant@v0`), as an install channel: it puts `cant` and `canx` on a
  job's `PATH` after checking the release's signature, installs the `.deb` where it can (host
  allow lists enforced on GitHub's Ubuntu runners), and fails where they can't be enforced
  unless told otherwise. Every release updates it.

## [0.0.37] - 2026-12-14

### Fixed

- `cant merge` refused a can built with `beside_loader` for two architectures ("the inputs'
  manifests differ"): the copies were named in the manifest's `[pack] include`, and their names
  differ per architecture (`lib/` or `lib64/`, the CPU variants). They are now packed without
  being recorded there.

## [0.0.36] - 2026-12-14

### Added

- `beside_loader` (Canfile `[build]`): files of the package also placed in the directory of
  the program's loader in the can. Where a can's program can't start itself (Docker, no user
  namespaces, a cant inside another), `/proc/self/exe` is that loader, so a program that loads
  plugins from its own directory (llama.cpp's CPU variants) still finds them, and the can runs
  instead of being refused. The copies are the same blobs as their originals.

## [0.0.35] - 2026-12-14

### Changed

- A dynamic can's program starts itself, with the can's loader as its interpreter (bound over
  the program's interpreter path in a private mount namespace), wherever user namespaces work.
  `/proc/self/exe` is then the program, so programs that check it (Ubuntu 26.04's uutils
  coreutils), helpers a program starts from the can (git's `git-remote-https`) and programs
  that find files next to themselves (llama.cpp's CPU code) now work in cans. Where user
  namespaces don't work or mounts in them are refused (Docker), or inside another cant, the
  program starts through the loader as before; `cant run --explain` shows which (`start:`).

### Added

- `own_exe` (Canfile `[build]`, manifest `[entrypoint]`): a can that needs its own
  `/proc/self/exe` is refused, with the fix, where it can't have it, instead of running broken.

## [0.0.34] - 2026-12-13

### Added

- `cant build`: `[[build.resources]]` adds pinned files to a can, such as model weights, dictionaries
  or datasets, for any preset. Each is checked against the SHA-256 the Canfile names, pinned in
  `[lock.resources]`, placed byte for byte (never stripped), listed in the SBOM, and may be up to
  64 GiB; a large file that doesn't compress is its own layer, shared by every can that uses it.
- `cant build`, `binary` preset: release archives that ship libraries next to the program
  (`RUNPATH $ORIGIN…`, as llama.cpp's do) and soname links. A link `run` or `include` asks
  for is written as a copy of the file it ends at (links leaving the archive, looping or
  ending at a directory are refused), and every ELF file under `include` (plugins loaded with
  `dlopen` too) gets its system libraries pinned and packed.

### Changed

- `cant_launch::resolve_libraries_in` takes the program's own directory, searched where its
  `RUNPATH` points.

### Fixed

- SBOM: a package's license file belongs to that package even when it lies outside the
  package's directory.

## [0.0.33] - 2026-12-13

### Changed

- The official cans at `ghcr.io/cantainer` are public: `canx server-memory` pulls one without
  an account or token. The docs no longer say they are private.

## [0.0.32] - 2026-12-13

0.0.31 was tagged but never published: a test of its release build failed (the Go build
information fix below). Its changes ship in 0.0.32.

### Fixed

- `cant build --lock` points to the source of copyleft PyPI and npm packages too, so
  `cant push` no longer refuses their cans: a wheel's source distribution on PyPI (checked
  against the SHA-256 PyPI lists), or the wheel itself when it is pure Python and PyPI has
  none; an npm package's registry tarball. They are pinned as `source` in `[lock.pypi]` and
  `[lock.npm]` and listed in the SBOM, and `cant pull --sources` downloads them. A compiled
  copyleft wheel without a source distribution can't be locked. (0.0.30 refused the
  `mcp-server-fetch` can for certifi, MPL-2.0.)
- Go build information is found in a program that also carries its marker elsewhere, at a
  16-byte boundary (as a constant, the way `cant` does): every copy is tried, and the first
  that parses as build information is used. Before, the first copy was taken, and its modules
  were missed.

## [0.0.30] - 2026-12-12

### Added

- A can's SBOM states the licenses of the Debian packages `cant build` takes system libraries
  from: their copyright file, which ships in the can (`cantainer:license-file`). Packages under
  a copyleft license (GPL, LGPL, MPL, Sleepycat and others) are marked `cantainer:copyleft`,
  and `cant inspect` lists them.
- `cant build --lock` records the Go modules compiled into a `binary` program (from its build
  information, as `go version -m` lists them) with their licenses from deps.dev, in
  `[lock.gomod]`; the SBOM lists them inside the program's component.
- For the `python` runtime, `cant build --lock` records what python-build-standalone built
  CPython from (`[lock.bundled]`: the CPython source and the libraries its modules link, such
  as OpenSSL and Berkeley DB, with source URLs, hashes and licenses); the SBOM lists the
  libraries inside the `cpython` component.
- A can's SBOM says where the source of each package is (`source-distribution` references
  with SHA-256): the Debian source packages of its system libraries (pinned by `cant build
  --lock` from the snapshot's `Sources` index, `[lock.sources]`) and the sources the Python
  runtime was built from, and the Go module proxy's zip of each copyleft Go module.
- `cant pull --sources` also downloads the sources a can's SBOM points to, each checked
  against its SHA-256, into `./NAME-VERSION-sources`.
- `cant push` refuses a can whose SBOM marks a package copyleft without saying where its
  source is, in any of its builds.
- Canfiles for the `binary` runtime can name the program's license (`spdx`) and where its
  source is (`source_url`, pinned in the lock), for the SBOM.

## [0.0.29] - 2026-12-12

### Added

- The documentation site tells IndexNow search engines (Bing and others) when a release
  updates its pages.
- Comparison pages on the documentation site: an overview with a feature matrix, and a page
  each for npx and uvx, Docker and Docker MCP Toolkit, Podman, Sandlock, landrun, bubblewrap
  with Firejail and nsjail, Nix and Guix, AppImage with Flatpak and Snap, Whalebrew, AI agent
  sandboxes, MCP runners (ToolHive, Wassette) and WebAssembly. Their side-by-side examples are
  run by `scripts/docs/check-comparisons.sh`, with the tested versions and review dates.

### Fixed

- A can's SBOM no longer lists a package named "diversion by …" when a packed file is
  diverted by dpkg on the build host.

## [0.0.28] - 2026-12-10

### Added

- **A documentation site**, https://cantainer.github.io/cantainer/, with a version for every
  release from this one (`latest` is the newest, `dev` follows `main`): requirements,
  installing, tutorials for a first cant and a first can, how it works, permissions, cans and
  trust, guides (writing a manifest, pipes and exit codes, CI and containers), MCP servers in a
  can, `canx`, a command-line reference generated from `cant --help`, the manifest, Canfile
  and can format, security (who enforces what, how it fails, the limits), architecture,
  comparisons, an FAQ, and `llms.txt` / `llms-full.txt` for AI assistants. The release notes
  link to the release's own version.

### Changed

- The documentation moved: user guides are in `docs/` (the site's sources), design notes and
  plans in `design/`. The README is shorter, and SECURITY.md keeps the reporting policy and
  points at the site's security page.
- `cant new`'s manifest template, the "no trust policy entry" error, the npm launcher and the
  PyPI package link to the documentation site instead of files on GitHub; the crates'
  homepage is the site.
- Corrected in the guides: system libraries and `strip` for `cant build` come from pinned
  Debian packages (since 0.0.10), approval of registry cans exists (since 0.0.25), host allow
  lists exist (since 0.0.19), and `server-memory` keeps its data in `~/.local/share/mcp-memory`.

## [0.0.27] - 2026-12-09

### Changed

- **Every cant may read the CPU count and topology**:
  `/sys/devices/system/cpu/{online,possible,present}` and each CPU's `topology` directory, so a
  program picks as many threads inside a cant as outside (llama.cpp picked 5 of 12 before).
  Only those files: the rest of that directory (caches, frequencies, vulnerabilities, its
  listing), `/proc/stat` and `/proc/cpuinfo` stay closed. `--explain` shows them as one line.
- `cant pack` stores a file over 64 MiB as it is when samples from all through it don't
  compress, instead of a full xz pass whose result was thrown away: a 640 MB model packs
  in seconds rather than minutes.
- Installing a local can (`cant run ./x.can`) on btrfs or XFS clones its uncompressed files
  into the store instead of copying them, so a large model isn't on disk twice.

### Fixed

- `cant pack` accepts libraries found through a RUNPATH such as `$ORIGIN/../lib` (it refused
  the `..` in their path), and checks every path in the can before compressing anything.
- `cant install` run from `uvx` (or `pipx run`) no longer warns that PATH finds another `cant`
  first: that was the tool environment's own `cant` script, on PATH for that one run only.

## [0.0.26] - 2026-12-07

### Added

- **`cant install [--dir DIR] [--system] [--force]`** copies this `cant` to `~/.local/bin` with
  `canx` next to it, and says whether that directory is on `PATH`. It replaces an older copy,
  refuses a newer one or another program called `cant` (unless `--force`), and reads the old
  copy's version without running it. `sudo cant install --system` installs to `/usr/local/bin`
  (only if root alone can write it) and loads the AppArmor profile, so host allow lists are
  enforced on Ubuntu 24.04 and later.
- **npm packages**: `npx -y -p @cantainer/canx cant install` puts the native `cant` and `canx`
  on `PATH` (Linux, x86_64 and arm64); `npx -y @cantainer/canx REF` runs a can without
  installing. A small launcher starts the release's static binary from
  `@cantainer/canx-linux-x64` or `-arm64`, byte for byte; no install scripts, no downloads. See
  docs/INSTALL.md.

- **PyPI packages**: `uvx --from canx cant install` puts the native `cant` and `canx` on `PATH`
  (Linux, x86_64 and arm64); `uvx canx REF` runs a can without installing, and `pipx install
  canx` / `uv tool install canx` work too. The wheels hold the release's static binary, byte for
  byte, as the `canx` command. See docs/INSTALL.md.

- **`cant gc [--dry-run] [--now]`** removes what the store no longer needs: cans no pin keeps
  that weren't run in 14 days (old versions after a tag moved, local `.can`s), the files only
  they used, and leftovers of interrupted pulls. **`cant rm REF`** forgets a pulled can's pin so
  gc can remove it (the approval stays). gc waits for pulls and starting cants (a store lock).
- **`cant inspect REF` says more:** the digest the tag is pinned to and since when, what the can
  may do in plain words (as the approval asks), whether this version would run or what
  approving it adds, and what it holds (files, size, packages, build time).

### Changed

- **`--approve-if-within` takes a policy name, not a file** (breaking). `--approve-if-within
  agent` reads `~/.config/cantainer/approve/agent.toml` (or `$XDG_CONFIG_HOME/...`), else
  `/etc/cantainer/approve/agent.toml`. A path is refused, with the place to move the file to.
  A name with no policy is an error at once, even for a can already approved.

### Security

- An approval policy can no longer come from a file the caller wrote. In 0.0.25, whoever wrote
  the command line (an agent inside a cant, for example) could write a lenient policy into the
  project and pass its path, so any can ran without approval. Policies are now read only from
  directories no cant can write.

## [0.0.25] - 2026-12-06

### Added

- **Approval** (CANS.md §5). A can from a registry runs only once you approved what its
  manifest asks for. The first run asks on the terminal (never stdin), in plain words, with the
  notable rights marked; an update with nothing new runs, one that asks for more shows only the
  difference, another signer asks again with a warning, an older signature is refused (`cant
  approve --allow-downgrade`). No terminal, or inside a cant: exit 125 and `cant approve REF`.
- `cant approve REF`, `cant revoke REF`; `cant inspect REF` and `--explain` show the approval.
- `--approve-if-within POLICY.toml` on `cant run` and `canx`, for agents and CI: runs a can that
  stays within the policy without asking, refuses the rest naming the first right outside it,
  stores nothing.
- **Pulls on first use.** `cant run REF`, `canx REF` and `cant approve REF` pull a can that
  isn't in the store (verified, report on stderr). Tags stay pinned to what was pulled first:
  `--refresh` looks them up again, `--offline` never downloads.

### Changed

- A registry can no longer needs a `cant pull` first; one whose recorded signature the trust
  policy no longer accepts (or pulled by 0.0.23 or earlier) is pulled again on its next run.

### Fixed

- Two pulls of the same can at once (two first runs) failed with "doesn't match its digest":
  they wrote the same staging files. They take turns now, and reference files are written whole.

### Security

- Registry credentials (`CANT_REGISTRY_USER`, `CANT_REGISTRY_TOKEN`) are never passed to a cant,
  even when its manifest passes them.

- Protected paths follow `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`. Until now
  only the defaults under `~` were protected, so with `XDG_CONFIG_HOME` pointing elsewhere a
  cant allowed to write there could have changed the trust policy (and with the other two,
  the installed cans and the records of watched cants), as well as other tools' files such as
  `gh`'s token. Both locations are protected now.

## [0.0.24] - 2026-12-06

### Security

- `cant pull` checks signatures. A can's Sigstore bundle (as `cosign sign` 3 writes it) must
  be signed by the signer your trust policy names for its repository: a keyless identity and
  issuer, or a key; `signature = "none"` accepts unsigned cans from a registry you choose.
  Policy entries live in `~/.config/cantainer/policy.toml` and `/etc/cantainer/policy.toml`;
  built in: `ghcr.io/cantainer/*` signed by cantainer/cans's build workflow. A repository no
  entry covers is refused. Sigstore's trust root comes through TUF.
- `cant run REF` and `canx REF` check what `cant pull` recorded against the policy as it is
  now. **Cans pulled with 0.0.23 or earlier must be pulled again.**

### Added

- `cant pull` and `cant inspect REF` show who signed a can, when it was logged, and which policy
  entry accepted it; `cant push` prints the `cosign sign` command for what it pushed.

## [0.0.23] - 2026-12-06

### Added

- `canx REF [ARGS...]`: runs a published can, by full reference or short name
  (`canx server-memory` is `ghcr.io/cantainer/server-memory:latest`). The same binary as `cant`
  under a second name, installed by every package as a symlink, with completions and a man page;
  `cant x` is the same command. It takes `cant run`'s options, runs only cans you pulled (until
  signing), sends all its own output to stderr, and refuses an allow list it can't enforce
  unless `--allow-ports-only`.

### Fixed

- Options after the cant name were taken by `cant` (`cant run grep --explain x` lost
  `--explain`, likewise `--grant`, `--allow-host`, `--allow-loopback`): everything after the
  name now goes to the program.

## [0.0.22] - 2026-12-06

### Fixed

- RPMs carry a legacy (rpm 4) signature as well as rpm 6's: `dnf install cantainer` from the
  repository failed on Fedora 42 with "The package is not signed" for 0.0.20 and 0.0.21, whose
  release runner's rpm 6 signed only in its new header tag.

## [0.0.21] - 2026-12-05

### Security

- A cant that may write a project could change a shared package store (pnpm, Bun, uv, Yarn's
  hardlink modes) through the hard links in `node_modules` or `.venv`: Landlock checks paths, not
  files. `cant` now mounts those trees read-only for such cants where user namespaces work, and
  warns elsewhere. Found by the package-manager research (docs/research/PM-SCRIPTS-AS-CANS.md).

### Added

- Proxies: the user's SOCKS5 proxy (`ALL_PROXY=socks5://` or `socks5h://`, sending host
  names) as the allow-list proxy's upstream, logins in either proxy's URL (Basic, RFC 1929;
  redacted in messages), and the user's `NO_PROXY` for hosts reached directly. `cant run
  --explain` shows an `upstream:` line; `cant proxy --no-upstream` ignores the variables.
- Package-manager trees (`node_modules`, virtualenvs) under a writable directory are mounted
  read-only, with tool caches writable (Security, above); `--explain` shows a `read-only:` line,
  `cant check` a `pkgtrees:` line.
- A container image, `ghcr.io/cantainer/cant`: the static binary (amd64 and arm64) and
  `cant-seccomp.json`, to copy into any distribution's image with `COPY --from`. Signed by the
  release workflow with Sigstore (keyless); `docs/INSTALL.md` shows how to verify it.

### Changed

- `network = { allow = [] }` is accepted: only hosts the user adds (`--allow-host`, `allow_env`,
  URL arguments) are reachable; `--explain` says `no host yet` without them.
- The README is a short front page (pitch, install, first steps, MCP servers in a can, docs
  list). Install details moved to `docs/INSTALL.md`, the comparison to `docs/COMPARISON.md`,
  development setup, the benchmark and the repository layout to `CONTRIBUTING.md`, and the
  network guide to `docs/USING-CANS.md`.

### Fixed

- `--allow-loopback` with `localhost`, `127.0.0.1` or `::1`: `NO_PROXY` no longer sends those
  past the proxy, and their ports are forwarded inside the cant's namespace, so Go clients
  (which never proxy loopback) reach them too.
- A child that exited before reading the forwarded ports no longer fails the run with
  "connection reset".

## [0.0.20] - 2026-12-03

### Added

- Hosts the user names join an allow list for one run: `cant run --allow-host HOST[:PORT]`,
  `allow_env = ["GRAFANA_URL"]` (the host in a variable's value) and URL arguments
  (`[args] operands = "url"`, options of kind `"url"`: `cant run mcp-remote.can
  https://mcp.example.com/mcp` allows that host). They may be IP addresses and private hosts;
  `--allow-loopback` lets them be loopback or this machine's own addresses.
- `--explain` lists each allowed host with where it came from; a refused host's message names
  the `--allow-host` that would allow it.

### Security

- The manifest's own allow-list entries keep the strict rules (public names only); only hosts
  the user names may be private, and loopback only with `--allow-loopback`. Link-local (cloud
  metadata) and the other special-purpose blocks stay refused for everyone.

## [0.0.19] - 2026-12-03

### Added

- Host allow lists are enforced (Phase 6.4): a cant with `network = { allow = [...] }` runs in
  its own user + network namespace with only loopback, and its one way out is `cant-proxy`, run
  by `cant` outside it. The program gets `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` (both cases) and
  `NODE_USE_ENV_PROXY=1`; a user's `http://` `HTTPS_PROXY` is chained through. Refusals are
  reported on stderr (`cant: gh may not reach other.com:443 (not in the allow list)`).
  Where the namespace can't be made, the 0.0.18 behaviour (ports only) with a warning naming
  the reason. `--explain` and `cant check` say which applies.
- `cant_proxy::Decision`: the proxy's log callback gets structured decisions.

- The `.deb` loads an AppArmor profile for `/usr/bin/cant` (Ubuntu 24.04+ allows user
  namespaces, which allow lists need, only to programs with one), where AppArmor 4 is in use;
  removing the package unloads it. Both packages ship it and `cant-seccomp.json` in
  `/usr/share/cantainer`.
- `cant setup apparmor [--print] [--remove]`: the same profile for a `cant` elsewhere, if only
  root can write it and the directories above it.
- The namespace hint names the fix for where `cant` is installed (load the package's profile,
  `sudo PATH setup apparmor`, or why a user-writable path can't be covered).

### Changed

- `cant-proxy` logs a refusal before it answers the client, so the reason comes before the
  program's own error on a shared terminal instead of interleaving with it.

### Security

- An allow list together with `unix_sockets = true` is refused: Unix sockets reach local
  services (systemd-resolved, Docker, D-Bus) that could reach the network around the list.

## [0.0.18] - 2026-12-03

### Added

- `capabilities.network = { allow = ["api.github.com", "*.example.com:8443"] }`, as the can
  format spec has defined it: a strict allow-list syntax (lowercase DNS names, `*.name` for
  subdomains, a bare host meaning port 443; IP addresses and anything ambiguous refused).
  Enforced today: TCP connects only to the list's **ports** (Landlock ABI ≥ 4). Hosts are not
  enforced yet (Phase 6), and `--explain` says so. Nested cants get the entries both allow.
- `cant check` and `--explain` report whether this system can make a user + network
  namespace (what host enforcement will need), and if not, the failing step and the fix:
  Ubuntu's AppArmor restriction, a container's seccomp profile, or sysctls.
- `cant-proxy`, a new crate: the filtering `CONNECT` proxy host allowlists will run behind
  (`CONNECT host:port` only, the allow list checked before any DNS lookup, names that resolve to
  private, loopback, link-local or other special-purpose addresses refused, one log line per
  decision). `cant proxy --allow ...` (experimental) runs it as a plain `HTTPS_PROXY` on
  loopback, to check an allow list by hand.
- Allow-list wildcards over a public suffix (`*.co.uk`, `*.github.io`) are refused.
- `dist/cant-seccomp.json`: Docker's default seccomp profile plus `unshare` of a user + network
  namespace only, for `docker run --security-opt seccomp=cant-seccomp.json`.

## [0.0.17] - 2026-12-01

### Changed

- `cant pack` and `cant build` compress with xz at its best preset (9) instead of gzip: cans
  are about a third smaller (an 83 MB Go binary: 19.6% of its size instead of 29.9%), unpacking
  takes about four times as long. This is can format 4 (`file.v1+xz`, `bundle.v1+xz`); cants
  before 0.0.17 refuse it ("a newer cant may"). This cant still reads formats 1-3.
- The minimum Rust version is 1.88 (the `zip` crate without known advisories needs it).

### Added

- `cant build`, `binary` preset: sources as `.tar` and `.tar.bz2`/`.tbz2`/`.tbz`,
  `.tar.zst`/`.tzst`, `.txz`; zip archives (members stored, deflate, bzip2, LZMA, xz or zstd,
  each checked against its CRC-32), for releases such as HashiCorp's; and a single compressed
  program (`.gz`, `.xz`, `.bz2`, `.zst`). All with the same rules as before (regular files only,
  no links, nothing outside the destination, size limits), and every member must be exactly the
  size it claims. Pure-Rust decoders: no new C code.

- Canfile `[test] grant`: `--grant` options for the test run, for a server whose label names a
  protected path (`~/.kube/config`), which only the user can grant.
- Canfile `[test] home`: files for a throwaway home directory the test runs with, for a server
  that won't start without its configuration (`{ ".kube/config" = "..." }`). Paths must stay
  inside that directory; nothing of it goes into the can.

## [0.0.16] - 2026-12-01

### Fixed

- `cant build` retries downloads that fail for a reason that may pass: a connection error, 408,
  429, 5xx, or a status above 599 (GitHub's release downloads sometimes answer 618). Up to
  four retries, waiting 1, 2, 4 and 8 s, each printed as `cant: <url>: <error>; retrying in
  <wait>`. A 404, a hash mismatch or a file over the size limit fails at once, as before.

## [0.0.15] - 2026-11-30

### Fixed

- `cant build`, node preset: the server's own npm package keeps its Markdown and TypeScript
  files; only dependencies lose them (source maps are still dropped everywhere, license files
  kept everywhere). `exa-mcp-server` reads `skills/exa-agent/SKILL.md` at startup and exited
  in a can.

## [0.0.14] - 2026-11-30

### Added

- `cant push CAN REF --tag TAG ...`: the extra tags point at the same can, written after the
  upload with one request each and no blob checks. Pushing `2.4.1`, `2.4`, `2` and `latest`
  used to take four pushes, each asking the registry about every blob again. A bad tag is
  refused before anything is sent.

### Fixed

- `cant build` no longer runs `strip` on ELF files that are already stripped (no symbol
  table), as CANFILE.md §5 says: an upstream binary such as `github-mcp-server` (a Go release)
  keeps its exact bytes and its upstream digest. `strip --strip-all` on it removed 296 bytes of
  headers and changed the digest for nothing.

## [0.0.13] - 2026-11-30

### Changed

- `cant build` puts the small files of each package into one bundle (can format 3, spec §4.3):
  files under 64 KiB that aren't native code, one gzip-compressed blob per npm package, wheel or
  standard library, the same bundle for the same package in every can. Far fewer blobs to push
  and pull: `mcp-server-fetch` 3,626 files in 220 blobs (was one per file), `server-memory` 728
  files in 36. Native libraries and large files stay single blobs, shared across cans. `cant pull`
  reads the can's tree first and skips a bundle whose files are all in the store already, so a
  package another can brought isn't downloaded again.

### Fixed

- A registry that rate-limits a push or pull (429) slows it down instead of failing it: every
  transfer in flight waits out the same pause, and a 429 is retried up to 8 times, waiting about
  2, 4, 8, 16, 32, then 60 s. Retries now use the `backon` crate, with jitter, so parallel
  transfers don't all retry at once. Found pushing four format-2 cans at once to GHCR.

## [0.0.12] - 2026-11-30

### Added

- `cant build` has a **python preset**: `runtime = "python@3.12.16+20261124"` (CPython from
  python-build-standalone) and `pypi = "package==version"`. `--lock` resolves the tree of wheels
  per architecture with pip inside a cant and pins each by SHA-256 (`[lock.pypi.<arch>]`);
  source distributions are refused. A build installs them offline, compiles everything to
  `.pyc` reproducibly, and pins the system libraries of the interpreter and every native
  extension. The first recipe is `mcp-server-fetch`.

### Changed

- **Cans are compressed** (can format 2, spec §2.2): each file blob that compresses well is a
  gzip stream in the layout and the registry, so a download is about a third of the can's size
  (`server-memory`: 115 MB, 44 MB to download; `mcp-server-fetch`: 102 MB, 38 MB). Compression
  is deterministic, so cans stay reproducible; installed files and the store are unchanged, and
  files are still shared between cans. `cant pack` and `cant build` show both sizes. Older
  `cant` versions refuse a format 2 can with a clear message; this one reads format 1 too.

## [0.0.11] - 2026-11-29

### Added

- A Canfile's `[test]` takes `args` for the MCP test, which runs in a new empty directory:
  `args = ["."]` starts a server that needs a directory (`server-filesystem`) with that empty
  one. `--explain` shows them.

## [0.0.10] - 2026-11-29

### Changed

- `cant build` takes a program's loader and system libraries (`libc`, `libstdc++`, …) from
  pinned Debian packages instead of the build machine, and runs a pinned `strip`. The lock
  gains `[lock.libs.<arch>]` and `[lock.tools.<arch>]` (packages from a snapshot.debian.org
  snapshot, with their SHA-256), and the Canfile an optional `[build] base`
  (default `debian:trixie@20261101T000000Z`). A can is now the same wherever it's built:
  `server-memory` built on Ubuntu 26.04 and Fedora 42 has byte-identical files. Each library is
  a `pkg:deb` package in the SBOM, and its copyright file ships in the can. **Locks made
  before this are stale: remake them with `cant build --lock`.**
- `cant build --lock` checks that each architecture's program is an ELF executable for that
  architecture, so a wrong file is refused when locking rather than when building.

## [0.0.9] - 2026-11-29

### Added

- `fs.ensure_dirs` also takes a program's own data directory under home:
  `~/.local/share/NAME`, `~/.local/state/NAME` or `~/.cache/NAME`. `cant` creates it (and
  missing parents, which aren't granted) before restricting itself. A can such as the MCP
  memory server no longer needs its directory made by hand. `~/.config` and `~/.local/bin`
  are refused: things there run later, outside any sandbox.
- A cant with `network = true` may read what name resolution needs (`/etc/resolv.conf`,
  `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/host.conf`, `/etc/gai.conf`), as part of the runtime
  base. Before, a can with network access couldn't look up a host name unless its manifest
  listed them.
- `cant build` records where a can came from, as CANFILE.md §3.5 says:
  `org.opencontainers.image.source` (the repository's `origin` as a plain https URL, never with
  credentials) and `org.opencontainers.image.revision` (the Canfile's last commit, so unrelated
  commits don't change the digest).

### Fixed

- `cant build` of a Canfile with uncommitted changes no longer calls the can reproducible: the
  last commit's time and revision don't describe what was built. It says so, and leaves the
  revision out.

## [0.0.8] - 2026-11-29

### Changed

- `cant push` and `cant pull` move 16 blobs at a time, and a push sends each blob in one upload
  instead of chunks. A can has a blob per file, so this matters: `server-memory` (676 blobs)
  took over 15 minutes to push to GHCR one blob at a time.
- Both show progress on stderr: what will move, then blobs and bytes done, rate and time left
  (one line redrawn on a terminal, plain lines every few seconds in logs), and a summary with
  bytes and time. `--quiet` shows only the result.
- Timeouts, connection errors, 5xx and 429 answers are retried (1, 2, 4, 8 s) and reported;
  authorisation failures aren't, and say which variables to check.
- An interrupted `cant pull` resumes: blobs are staged in a directory named after the can and
  kept until it's installed, and each is checked against its digest again.

### Fixed

- `cant pull` of a can merged from several platforms (`cant merge`) failed while installing:
  it kept only this machine's platform manifest, and installing reads them all.

## [0.0.7] - 2026-11-29

### Added
- `cant build CANFILE` (experimental): builds a can from a recipe ([docs/CANFILE.md](docs/reference/canfile.md)).
  `--explain` shows the can, its sources, the lock's state and the full label, with what the
  preset added and why. `--lock` downloads the sources, checks them against upstream's checksum
  file, and pins their hashes in the Canfile. A build downloads only pinned files (or takes them
  from its cache, hashed again), unpacks them refusing links and paths that leave the staging
  directory, strips ELF files with the host's `strip` run inside a cant, and packs. This release
  has two presets: `binary` (a native executable from a release archive, `.tar.gz`, `.tar.xz` or
  a plain file) and `node` (an npm package on the official Node build: `--lock` resolves the
  tree with npm inside a cant; a build downloads and checks every package and runs
  `npm ci --offline` inside a cant without network). Builds of a Canfile committed in git are
  reproducible: the can's time is the Canfile's last commit.
- `cant inspect` on a can made by `cant build` says which preset built it and what the preset
  added to the label, and why. The SBOM of such a can names the packages its files come from
  (each npm package with its `purl` and license, Node, the release archive) and, for a stripped
  file, the upstream file's SHA-256 as its pedigree.
- `cant pack` can pack from a staging directory that stands for the can's root, so building
  needs no write access to `/opt`.

### Changed
- Every cant may read the host's public CA trust store (`/etc/ssl/certs`, `/etc/pki/tls/certs`
  and the directories their entries point into), so programs that use TLS work in a cant
  without a grant in their manifest. Private-key directories next to them are not granted.

## [0.0.6] - 2026-11-28

### Added
- `cant merge A.can B.can … -o OUT.can` combines builds of one can for different
  architectures into one multi-platform can, so one tag serves amd64 and arm64. It refuses
  builds whose name, version or manifest differ.

### Security
- A can whose platforms carry different manifests is refused, by `cant merge`, by `cant run` on
  a local can and by `cant pull`, so what a can may do can't depend on the machine it runs on
  (spec §2.1). `cant pull` now fetches every platform's image manifest (small) to check this.

## [0.0.5] - 2026-11-28

### Added
- `entrypoint.args` in a can expand `$CAN` and `$CAN/...` to paths inside the can, so an
  interpreter (`node`, `python3`) can be given a script it carries. `cant pack` notes a `$CAN`
  argument that isn't in the can.

### Changed
- An installed can's files are hashed again only when they changed since they were last hashed
  (device, inode, size, mtime and ctime, recorded in `stamps.json`), instead of hashing the
  program and loader on every run. Every file is covered, not only the program: a same-size
  rewrite of a library or a script is now caught. A Node MCP server starts ~50 ms faster.
- `cant inspect` on a can shows the can's program and its digest, and the bundled loader on a
  line of its own (it used to show the loader as the binary).

### Documentation
- [docs/USING-CANS.md](docs/guides/using-cans.md): a guide to cans. The README, AGENTS, VISION,
  ARCHITECTURE and CONTRIBUTING describe cans and watched cants.
- [docs/MCP-RUNTIMES.md](design/MCP-RUNTIMES.md): MCP servers and Node/Python runtimes in cans, a
  survey of how MCP servers are packaged, and a Node MCP server packed and run as a can.
- [spec/can-format.md](spec/can-format.md): `$CAN` in `entrypoint.args`.

## [0.0.4] - 2026-11-16

### Security
- More home paths are read-only for every cant, because writing them runs code outside the
  sandbox later: `~/.gitconfig`, `~/.config/git`, `~/.local/bin`, `~/bin`, `~/.vimrc`,
  `~/.config/nvim`, `~/.cargo/config.toml`, `~/.config/environment.d`. Read-only protected
  paths stay readable and executable, so a `~/bin` program still runs.
- The offline `cargo` cant can no longer write `~/.cargo/registry` or `~/.cargo/git`, so a build
  script can't tamper with other crates' sources. Only `cargo-net` writes them.
- `cargo` and `cargo-net` can no longer write `.git`, `.envrc`, `.vscode`, `.idea` or
  `.githooks` in the project directory (build scripts could plant hooks there). They grant the
  project's existing entries one by one (`fs.rw = ["$CWD/*"]`) and create `target/` and
  `Cargo.lock` themselves (`fs.ensure_dirs`, `fs.ensure_files`).
- **Watched cants:** cants that may write the project directory (`git`, `cargo`, `agent-sh`)
  run under a supervisor that compares `.git/config`, git hooks, `.envrc`, `.vscode` and
  similar files before and after the run, including what detached processes did. A change is
  reported with a session ID; nothing is reverted automatically. Processes still running two
  seconds after the program exits are stopped. This is detection with a window, not
  prevention; see SECURITY.md.

### Added
- `cant diff ID`, `cant revert ID`, `cant keep ID`, `cant log` and `cant verify`: review, undo or
  accept what a watched cant changed. `cant revert` refuses files that changed again since and
  never writes through symlinks. A cant can't accept its own changes.
- Manifests: `fs.rw = ["$CWD/*"]`, `fs.ensure_dirs` and `fs.ensure_files`.
- **Cans (experimental, unsigned):** redistributable cants that carry their own libraries,
  libc and ELF loader included, so one built on one distribution runs on another.
  `cant pack NAME` makes one (an OCI image layout directory with a CycloneDX SBOM),
  `cant run ./NAME.can` runs it, `cant push`/`cant pull` move it through OCI registries, and
  `cant run HOST/NAME:TAG` runs a pulled can. Cans aren't signed yet: a can from a registry
  runs only after you pull it yourself. Design: docs/CANS.md; format: spec/can-format.md.
- Manifest version 2 for cans: `$CAN` paths and `[pack]`.

### Changed
- Building for other architectures needs a C compiler for the target: the registry client's
  TLS (rustls with ring) contains C and assembly. See docs/ARCHITECTURE.md.
- The `cant` binary is larger (about 9 MB instead of 3 MB) because of the registry client;
  `cant run` starts as fast as before.

### Fixed
- The Homebrew formula failed to load on macOS (`formula requires at least a URL`) instead of
  saying that Cantainer needs Linux.

### Known limitations
- In a can, programs that check `/proc/self/exe` refuse to run, because a can's program starts
  through its bundled loader. Ubuntu 26.04's coreutils (uutils) are such programs.
- `git config` and other commands that rewrite `.git/config` fail in the `git` cant (git sets
  the lock file's permissions by path, which the sandbox refuses).

## [0.0.3] - 2026-11-12

0.0.2 was tagged but never published: its aarch64 release build failed. Its changes ship in
0.0.3.

### Added
- Release process: `dev/release.sh`, a tag-triggered release workflow with an approval gate,
  crates.io Trusted Publishing, and prebuilt static `cant` binaries for x86_64 and aarch64 Linux
  with signed SHA-256 checksums. `cargo binstall cantainer` downloads them.
- Packages: `.deb` and `.rpm` packages, signed APT and RPM repositories at
  <https://cantainer.github.io/packages/>, and a Homebrew tap (`cantainer/tap/cantainer`).
  The AUR package `cantainer-bin` is prepared and follows once AUR registration reopens.

- Built-in cants for everyday tools: `cat`, `head`, `tail`, `wc`, `diff`, `sed`, `jq`, `grep`,
  `rg`, `find`, `ls`, `tree`, `git`, `vim`, `curl` (no network) and `curl-net`. Each has a
  sandbox test showing it works and can't reach `~/.ssh`.
- Manifests are built into `cant`, so every installation can run them by name.
  Lookup order: `~/.config/cantainer/cants`, then `/etc/cantainer/cants` (new), then built in.
- `cant show NAME` prints a manifest, for example to copy and customize it.
- `cant list` shows where each manifest comes from.
- `cant new PROGRAM` writes a commented, deny-everything manifest to fill in.
- Manifests: `[args] value_operands` and `value_operands_unless` for programs whose first
  operand is a pattern, filter or script rather than a file (`grep`, `rg`, `jq`, `sed`).
- Manifests: `entrypoint.path` may be `~/...` (tools installed in your home), and
  `[env] set` sets variables to fixed values (`$CWD` and `~` expand).
- `capabilities.cants = [...]`: a cant may run these cants, and its rights include theirs, so
  nested `cant run` works. Running an unlisted cant inside another fails with a clear message.
- Built-in `cargo` (offline) and `cargo-net` (for `cargo fetch`): build scripts, proc macros
  and tests run sandboxed, so a malicious dependency can't read `~/.ssh` or, offline, reach the
  network. Tested with a build script that tries to read a key.
- Built-in `agent-sh`: a shell for AI agents that works in the current directory, has no
  network, and runs tools as cants. Guide: `docs/AGENTS.md`.
- `cant completions bash|zsh|fish|elvish|powershell`, and man pages. Packages and the Homebrew
  formula install both.

### Changed
- The example manifests moved from `examples/` to `crates/cantainer/cants/`.

### Removed
- **Breaking:** `cant run NAME` no longer looks in `./examples/`. Use a path
  (`cant run ./examples/x.toml`) or put the manifest in `~/.config/cantainer/cants/`.

### Fixed
- Programs linked by GNU ld inside a cant (Rust on aarch64, C everywhere) came out without the
  executable bit, because path-based `chmod` was refused. Manifests can now declare
  `capabilities.chmod_by_path`, limited to modes within `0775`; `cargo` and `cargo-net` do.
- `cant-launch` builds for aarch64 with musl and for riscv64 (it used a syscall constant the
  `libc` crate doesn't define there).
- A static program in a cant (rustup on arm64) can start dynamically linked programs from an
  `exec` directory: such cants now get execute access to the dynamic loaders.
- `cant list | head` and similar no longer panic when the reader closes the pipe.
- Landlock rule paths are opened with `O_PATH` through `rustix` instead of `landlock::PathFd`.
  On musl, Rust's std strips `O_PATH`. Every granted path was then really opened, so `cant`
  failed with "No such device or address" when there was no controlling terminal (for
  `/dev/tty`), and would have blocked on a FIFO.

### Security
- A repository's `./examples/` directory can no longer choose the manifest for a name you run
  inside it.

## [0.0.1] - 2026-11-12

First release.

### Added
- `cant run`: runs a cant under Landlock (deny-by-default filesystem, TCP when the network is off,
  signal and abstract-socket scopes on newer kernels) and seccomp, then `exec`s the program. Exit
  status, signals and the terminal are the program's own. `--explain` prints the effective policy;
  `--grant PATH[:ACCESS]` adds a grant.
- Powerbox: files named on the command line are granted as the manifest's `[args]` declares.
- Protected paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, credentials, shell startup files, …) that no
  manifest or command-line file can reach without `--grant`.
- Attenuation: a nested `cant` gets the intersection of its own and the enclosing cant's rights,
  enforced by the kernel and explained via `CANT_POLICY`.
- `cant inspect`, `cant list`, `cant check`.
- Strict TOML manifests (`docs/MANIFEST.md`) and examples for `cat`, `curl`, `git` and `vim`.
- Crates: `cantainer`, `cant-manifest`, `cant-policy`, `cant-launch`, `cant-store`.

### Security
- Baseline seccomp filter: refuses `ptrace`, `io_uring`, `bpf`, namespace creation, mounts,
  path-based metadata changes, `TIOCSTI`, x32 syscalls, and sockets the policy doesn't allow.
- Refuses to run on kernels below Landlock ABI 3.

[Unreleased]: https://github.com/cantainer/cantainer/compare/v0.0.69...HEAD
[0.0.69]: https://github.com/cantainer/cantainer/compare/v0.0.68...v0.0.69
[0.0.68]: https://github.com/cantainer/cantainer/compare/v0.0.67...v0.0.68
[0.0.67]: https://github.com/cantainer/cantainer/compare/v0.0.66...v0.0.67
[0.0.66]: https://github.com/cantainer/cantainer/compare/v0.0.65...v0.0.66
[0.0.65]: https://github.com/cantainer/cantainer/compare/v0.0.64...v0.0.65
[0.0.64]: https://github.com/cantainer/cantainer/compare/v0.0.63...v0.0.64
[0.0.63]: https://github.com/cantainer/cantainer/compare/v0.0.62...v0.0.63
[0.0.62]: https://github.com/cantainer/cantainer/compare/v0.0.61...v0.0.62
[0.0.61]: https://github.com/cantainer/cantainer/compare/v0.0.60...v0.0.61
[0.0.60]: https://github.com/cantainer/cantainer/compare/v0.0.59...v0.0.60
[0.0.59]: https://github.com/cantainer/cantainer/compare/v0.0.58...v0.0.59
[0.0.58]: https://github.com/cantainer/cantainer/compare/v0.0.57...v0.0.58
[0.0.57]: https://github.com/cantainer/cantainer/compare/v0.0.56...v0.0.57
[0.0.56]: https://github.com/cantainer/cantainer/compare/v0.0.55...v0.0.56
[0.0.55]: https://github.com/cantainer/cantainer/compare/v0.0.54...v0.0.55
[0.0.54]: https://github.com/cantainer/cantainer/compare/v0.0.53...v0.0.54
[0.0.53]: https://github.com/cantainer/cantainer/compare/v0.0.52...v0.0.53
[0.0.52]: https://github.com/cantainer/cantainer/compare/v0.0.51...v0.0.52
[0.0.51]: https://github.com/cantainer/cantainer/compare/v0.0.50...v0.0.51
[0.0.50]: https://github.com/cantainer/cantainer/compare/v0.0.49...v0.0.50
[0.0.49]: https://github.com/cantainer/cantainer/compare/v0.0.48...v0.0.49
[0.0.48]: https://github.com/cantainer/cantainer/compare/v0.0.47...v0.0.48
[0.0.47]: https://github.com/cantainer/cantainer/compare/v0.0.46...v0.0.47
[0.0.46]: https://github.com/cantainer/cantainer/compare/v0.0.45...v0.0.46
[0.0.45]: https://github.com/cantainer/cantainer/compare/v0.0.44...v0.0.45
[0.0.44]: https://github.com/cantainer/cantainer/compare/v0.0.43...v0.0.44
[0.0.43]: https://github.com/cantainer/cantainer/compare/v0.0.42...v0.0.43
[0.0.42]: https://github.com/cantainer/cantainer/compare/v0.0.41...v0.0.42
[0.0.41]: https://github.com/cantainer/cantainer/compare/v0.0.40...v0.0.41
[0.0.40]: https://github.com/cantainer/cantainer/compare/v0.0.39...v0.0.40
[0.0.39]: https://github.com/cantainer/cantainer/compare/v0.0.38...v0.0.39
[0.0.38]: https://github.com/cantainer/cantainer/compare/v0.0.37...v0.0.38
[0.0.37]: https://github.com/cantainer/cantainer/compare/v0.0.36...v0.0.37
[0.0.36]: https://github.com/cantainer/cantainer/compare/v0.0.35...v0.0.36
[0.0.35]: https://github.com/cantainer/cantainer/compare/v0.0.34...v0.0.35
[0.0.34]: https://github.com/cantainer/cantainer/compare/v0.0.33...v0.0.34
[0.0.33]: https://github.com/cantainer/cantainer/compare/v0.0.32...v0.0.33
[0.0.32]: https://github.com/cantainer/cantainer/compare/v0.0.30...v0.0.32
[0.0.30]: https://github.com/cantainer/cantainer/compare/v0.0.29...v0.0.30
[0.0.29]: https://github.com/cantainer/cantainer/compare/v0.0.28...v0.0.29
[0.0.28]: https://github.com/cantainer/cantainer/compare/v0.0.27...v0.0.28
[0.0.27]: https://github.com/cantainer/cantainer/compare/v0.0.26...v0.0.27
[0.0.26]: https://github.com/cantainer/cantainer/compare/v0.0.25...v0.0.26
[0.0.25]: https://github.com/cantainer/cantainer/compare/v0.0.24...v0.0.25
[0.0.24]: https://github.com/cantainer/cantainer/compare/v0.0.23...v0.0.24
[0.0.23]: https://github.com/cantainer/cantainer/compare/v0.0.22...v0.0.23
[0.0.22]: https://github.com/cantainer/cantainer/compare/v0.0.21...v0.0.22
[0.0.21]: https://github.com/cantainer/cantainer/compare/v0.0.20...v0.0.21
[0.0.20]: https://github.com/cantainer/cantainer/compare/v0.0.19...v0.0.20
[0.0.19]: https://github.com/cantainer/cantainer/compare/v0.0.18...v0.0.19
[0.0.18]: https://github.com/cantainer/cantainer/compare/v0.0.17...v0.0.18
[0.0.17]: https://github.com/cantainer/cantainer/compare/v0.0.16...v0.0.17
[0.0.16]: https://github.com/cantainer/cantainer/compare/v0.0.15...v0.0.16
[0.0.15]: https://github.com/cantainer/cantainer/compare/v0.0.14...v0.0.15
[0.0.14]: https://github.com/cantainer/cantainer/compare/v0.0.13...v0.0.14
[0.0.13]: https://github.com/cantainer/cantainer/compare/v0.0.12...v0.0.13
[0.0.12]: https://github.com/cantainer/cantainer/compare/v0.0.11...v0.0.12
[0.0.11]: https://github.com/cantainer/cantainer/compare/v0.0.10...v0.0.11
[0.0.10]: https://github.com/cantainer/cantainer/compare/v0.0.9...v0.0.10
[0.0.9]: https://github.com/cantainer/cantainer/compare/v0.0.8...v0.0.9
[0.0.8]: https://github.com/cantainer/cantainer/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/cantainer/cantainer/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/cantainer/cantainer/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/cantainer/cantainer/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/cantainer/cantainer/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/cantainer/cantainer/compare/v0.0.1...v0.0.3
[0.0.1]: https://github.com/cantainer/cantainer/releases/tag/v0.0.1
