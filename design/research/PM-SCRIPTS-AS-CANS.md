Verdict: GOOD MATCH

> Research report (2026-12-05), kept as the design reference for Phase 8 of
> design/PLAN-MCP-CANS.md. The experiment scripts it names (`scratchpad/pmr/`) lived in the
> research session and are not in the repository.

The primitives Cantainer 0.0.20 already has were enough to confine package-manager install flows in real experiments. An allow list behind the CONNECT proxy, protected paths, the env pass-list, `--grant`, seccomp `network = false` and Landlock confined both npm 12 phase 1 (fetch, scripts off) and a per-package phase 2: a malicious postinstall could not trojan a sibling package, write `.bin`, `package.json` or `.github/workflows`, read `/proc/<ppid>/environ` or `mem`, see tokens, write a systemd unit or a `.pth` file, or connect out. The gaps are real but each is small to medium. The two that matter most are one existing bug and one missing piece. The bug: hardlinked package stores can be poisoned through any cant that may write the project, today with `agent-sh`. The missing piece: per-package cants are not supervised, so a detached child survives. Shape B (the package manager as a can) fits well for the native-binary managers (pnpm 12, Bun, uv) and less well for npm and Yarn.

Research date 2026-12-05. Experiments ran in the OrbStack VM `cant-ubuntu` (Ubuntu 26.04.1, arm64, kernel 7.2.12-orbstack, Landlock ABI 9, netns works) with a dev build of `cant 0.0.20` (`~/target-check/debug/cant`). The scripts and manifests used are in `scratchpad/pmr/` next to this report. Nothing in the cantainer repository was changed.

---

## 1. Recommendation

**Use a mix: a Rust wrapper (shape C) that drives two phase cants built on the host package manager (shape A). Ship package-manager cans (shape B) where the manager is a single native binary.**

- The wrapper should be a `cant` subcommand that runs outside the sandbox, like the watched-cant supervisor, and not a manifest-run program. It reads the lockfile and the manager's own approval list. It then:
  - runs phase 1, a fetch cant with network and the registry token and no package code;
  - runs phase 2, one cant per approved package, offline, with write access only to that package's real directory, a private `TMPDIR`, a check that no file in that directory is hardlinked, and leftover processes killed.

  The reason: every manager tested either runs no code with scripts off (npm ≥ 11, pnpm, Bun, `uv lock --no-build`) or can be made to by refusing git and sdist sources. And every manager's per-package script run can be confined to one directory, but **only** if the wrapper picks the directory and the command.

Per ecosystem:

| Ecosystem | Shape | Why |
|---|---|---|
| **npm 11/12** | **C + A** (host npm). B later on `node@24.22.3` | `npm rebuild ./node_modules/<path> --no-bin-links` targets exactly one node and writes only that package (verified). Refuse npm < 11 when the lockfile has git deps: npm 10.9.11 runs git-dep `prepare` under `--ignore-scripts` (verified). npm is a JS script, so shape A needs `node` plus an absolute `npm-cli.js` path (`~` isn't expanded in `args`). |
| **pnpm 11/12** | **C + B** (pnpm 12 is a native ELF: `@pnpm/exe.linux-*`, 48 MB) | `pnpm rebuild <pkg>` writes `node_modules/.modules.yaml` and a lockfile, so it can't be confined per package (verified). Run the script with `pnpm run <event>` in the package's real `.pnpm/<id>/node_modules/<pkg>` directory instead (verified). pnpm copies packages that have build scripts and hardlinks the rest (verified), so the per-package grant doesn't reach the store. |
| **Yarn 4.19** | **C + A** | Refuse git deps by default: once `approvedGitRepositories` allows them, Yarn runs the git dep's `preinstall`/`postinstall`/`prepack` **during fetch**, even with `enableScripts: false` and `--mode=skip-build` (verified). `yarn rebuild <pkg>` writes only `.yarn/unplugged/<pkg>-<hash>` and `.yarn/install-state.gz` (verified), so it can be confined. Shape B is awkward: projects pin their own `yarnPath`. |
| **Bun 1.4.5** | **C + B** (one 107 MB ELF) | Without `trustedDependencies`, Bun runs a built-in list of 366 packages' scripts. It hardlinks from `~/.bun/install/cache` on Linux (verified link count 2), so phase 2 needs `--backend=copyfile` or the hardlink check. Run scripts with `sh -c` from the wrapper: `bun run install` ran `/usr/bin/install` (observed). |
| **uv / pip** | **C + A**, B for uv (32 MB ELF) | `uv lock` **runs sdist `setup.py`** (twice, with network) and `uv lock --no-build` refuses (verified). Wheels-only installs run no code. Approved sdists build per package with `uv build --wheel --offline --no-build-isolation`, but that is blocked today by seccomp's path-based `utimensat` deny (verified: setuptools `copy_file` fails with EPERM). |
| cargo / Go / gem / Composer | Generalises (§9) | Same two phases: `cargo fetch` + offline build already exist; Go has no hooks; gem native extensions and Composer scripts map onto per-package and per-project phase-2 cants. |

---

## 2. Versions (verified 2026-12-05)

| Tool | Version | Source |
|---|---|---|
| Node.js LTS | 26.14.0 "Lithium" (bundles npm 11.21.3); 24.23.0 "Krypton" (npm 11.21.3); 27.0.0 alpha bundles npm 12.2.3 | https://nodejs.org/dist/index.json |
| Corepack | not in Node 26.14.0's `bin/` (only `node`, `npm`, `npx`); npm package `corepack` 0.37.0 | tarball listing; registry dist-tags |
| npm | `latest` 12.2.3 (2026-11-11), `next-11` 11.21.3, `next-10` 10.9.11 | registry dist-tags; https://github.com/npm/cli/blob/latest/CHANGELOG.md |
| pnpm | `latest` 12.26.0 (`next-12` 12.27.0), `latest-11` 11.29.0, `latest-10` 10.34.9 | registry dist-tags; https://github.com/pnpm/pnpm/releases |
| Yarn | `@yarnpkg/cli-dist` 4.19.0 | registry; tag `@yarnpkg/cli/4.19.0` |
| Bun | 1.4.5 (2026-11-19) | https://github.com/oven-sh/bun/releases/tag/bun-v1.4.5 |
| uv | 0.13.13 | https://pypi.org/pypi/uv/json, GitHub release (sha256 checked) |
| pip | 26.3 | https://pypi.org/pypi/pip/json |
| node-gyp | 13.1.0 latest (npm 12.2.3 bundles 13.0.0, seen in `gyp ERR! node-gyp -v v13.0.0`) | registry; experiment |
| actions/setup-node | v7.2.0 | GitHub releases |

Relevant behaviour, from source:

- **npm 11.0.0:** "`--ignore-scripts` now applies to all lifecycle scripts, include `prepare`" ([CHANGELOG 11.0.0-pre.0](https://github.com/npm/cli/blob/latest/CHANGELOG.md), line 1231).
- **npm 12.0.0 (2026-07-08):**
  - "Dependency lifecycle scripts are now blocked by default unless allowed by the root package's `allowScripts` policy".
  - "allow-git and allow-remote now default to "none"".
  - "`npm-shrinkwrap.json` is no longer loaded".
  - "npm now supports node `^22.22.2 || ^24.15.0 || >=26.0.0`".

  Source: CHANGELOG lines 132-150.
- **npm 12 `allowScripts`:** managed with `npm install-scripts approve|deny|ls|prune`. `ls` is read-only. Approvals are written as pinned entries `pkg@1.2.3`. Also settable as `allow-scripts` in user `.npmrc` (docs/lib/content/commands/npm-install-scripts.md).
- **npm 12.2.3 `.npm-extension.mjs|cjs`:** project code that npm runs at resolve time, in phase 1 (docs/lib/content/configuring-npm/npm-extension.md; `workspaces/arborist/lib/npm-extension.js` exists at v12.2.3, not at v11.21.3; the shipped npm 12.2.3 tarball has `arborist/lib/npm-extension.js`).
- **npm's exported config:** npm exports non-default config to scripts as `npm_config_*`, but skips keys starting with `/`, `@` or `_`, so `//registry/:_authToken` and `_auth` are not exported ([set-envs.js](https://github.com/npm/cli/blob/latest/workspaces/config/lib/set-envs.js), `envKey`). Proxy URLs with embedded credentials, and the process environment itself (`NODE_AUTH_TOKEN`, `NPM_TOKEN`), are inherited by scripts.
- **pnpm 11.0.0 (2026-04-28):**
  - `allowBuilds` replaces `onlyBuiltDependencies` and related settings;
  - `strictDepBuilds`, `blockExoticSubdeps` are `true`;
  - `minimumReleaseAge` is 1 day;
  - "`.npmrc` is auth/registry only";
  - `pnpm_config_*` replaces `npm_config_*`;
  - "`pnpm login` writes auth tokens to `~/.config/pnpm/auth.ini`";
  - the store is v11 with a SQLite index.

  Source: release notes https://github.com/pnpm/pnpm/releases/tag/v11.0.0.
- **pnpm 12.0.0 (2026-08-26):**
  - git deps on known hosts canonicalised to HTTPS;
  - pnpm "installs the other package managers now", and a git dep is "prepared with the package manager it asks for";
  - "the default store is now created at `<project>/node_modules/.pnpm-store`" when no hard link is possible (for example in an agent sandbox that only grants the project);
  - the CLI is native (miette-style errors; the package's `optionalDependencies` are `@pnpm/exe.<platform>`).

  Source: https://github.com/pnpm/pnpm/releases/tag/v12.0.0.
- **Yarn 4.19.0:**
  - `enableScripts` default `false` (packages/yarnpkg-core/sources/Configuration.ts:580-584 at tag `@yarnpkg/cli/4.19.0`);
  - `approvedGitRepositories` default `[]` (packages/plugin-git/sources/index.ts:36-41);
  - `npmMinimalAgeGate` default `1d` (packages/plugin-npm/sources/index.ts:72-77);
  - git deps are packed by `scriptUtils.prepareExternalProject`, which runs an install and pack in the clone with `process.env` (scriptUtils.ts);
  - proxies come only from `httpProxy`/`httpsProxy` settings (`YARN_HTTPS_PROXY`), not `HTTPS_PROXY` (httpUtils.ts:274-293).
- **Bun:**
  - "does not execute arbitrary lifecycle scripts by default";
  - `trustedDependencies` replaces a built-in list (366 entries in src/install/default-trusted-dependencies.txt) that applies to npm-sourced packages only;
  - `hardlink` is the default backend on Linux.

  Sources: docs/pm/lifecycle.mdx lines 13-62; docs/pm/cli/install.mdx lines 411, 555.
- **uv:**
  - credentials are stored "in a plaintext file … `~/.local/share/uv/credentials/credentials.toml`" (docs/concepts/authentication/http.md:32-33);
  - `--no-build` and `--offline` exist (`uv sync --help`, 0.13.13).
- **pip:** "By default, pip … involves running arbitrary code from distributions"; disallow sdists with `--only-binary :all:` (docs/html/topics/secure-installs.md:3-8).
- **Electron 42:** "`electron` no longer downloads itself via `postinstall` script"; it downloads on first run, and `ELECTRON_SKIP_BINARY_DOWNLOAD` is no longer supported (docs/breaking-changes.md:900-943).
- **setup-node v7.2.0:** writes `${RUNNER_TEMP}/.npmrc` with `:_authToken=${NODE_AUTH_TOKEN}` and exports `NPM_CONFIG_USERCONFIG` (src/authutil.ts:9,44,48-51).

---

## 3. Experiment results

Every command ran in a fresh project directory with an isolated `HOME` unless it says "under cant". Script markers are files that each lifecycle script writes (`fixtures/*/mark.js`). Scripts: `pmr/mkfixtures.sh`, `pmr/gitdep.sh`.

### 3.1 Git dependency with `prepare`/`preinstall`/`postinstall`/`prepack`, plus a tarball dep with `postinstall`

Fixture: bare repo served as `git+file://` (npm, pnpm) or dumb HTTP `git+http://127.0.0.1:8765/gitdep.git` (Yarn and Bun; Yarn rejects `git+file:` with "Invalid URL").

| Manager | Command | Scripts that ran |
|---|---|---|
| npm 10.9.11 | `npm install --ignore-scripts` | **`gitdep prepare`**: git-dep code runs despite the flag |
| npm 11.21.3 | `npm install --ignore-scripts` | none |
| npm 11.21.3 | `npm install` | gitdep preinstall/postinstall/prepare ×2 (clone and node_modules), scripted postinstall. **npm 11 only warns** ("install scripts not yet covered by allowScripts") and still runs them |
| npm 12.2.3 | `npm install --ignore-scripts` | none; exit 1 `EALLOWGIT … Fetching packages of type "git" have been disabled` |
| npm 12.2.3 | `npm install --ignore-scripts --allow-git=all` | none |
| npm 12.2.3 | `npm install --allow-git=all` | **gitdep preinstall, postinstall, prepare ×2 ran**, while npm's summary said "2 packages had install scripts blocked … gitdep@1.0.0 …". Git-dep preparation in the clone isn't covered by the `allowScripts` default-deny. scripted postinstall was blocked. *Worth reporting upstream.* |
| pnpm 10.34.9 / 11.29.0 / 12.26.0 | `pnpm install --ignore-scripts` | none (all three) |
| pnpm 10 / 11 / 12 | `pnpm install` | none; exit 1 `ERR_PNPM_GIT_DEP_PREPARE_NOT_ALLOWED … not in the "onlyBuiltDependencies"` (10) / `"allowBuilds"` (11, 12) allowlist |
| Yarn 4.19.0 | `yarn install` (PnP or node-modules, any mode) | none; exit 1 `YN0080 … blocked because it doesn't match any of the patterns in 'approvedGitRepositories'` |
| Yarn 4.19.0 + `approvedGitRepositories: ["http://127.0.0.1:8765/**"]` | `yarn install`, `yarn install --mode=skip-build`, node-modules linker | **gitdep preinstall, postinstall, prepack ran in all three**, while the link step said "all build scripts have been disabled" |
| Bun 1.4.5 | `bun install --ignore-scripts` and `bun install` | none; "Blocked 4 postinstalls" |

### 3.2 npm 12.2.3, both phases under cant (`pmr/npm-fetch.toml`, `pmr/npm-scripts.toml`)

Fixtures (`pmr/mkconfine.sh`):
- `victim`: plain package;
- `helper`: has a bin;
- `good`: `install` runs `helper-bin && node build.js`, which compiles C with `cc` into `build/` and `require`s helper;
- `evil`: `postinstall` tries every attack below;
- `is-number@7.0.0`: from the real registry.

**Phase 1:** `cant run npm-fetch.toml install`, with `network = { allow = ["registry.npmjs.org"] }` and `--ignore-scripts --allow-git=none --allow-remote=none`:
- `--explain`: `network: only registry.npmjs.org:443`, `host limits: enforced here`;
- result: `added 5 packages in 876ms`, exit 0;
- npm went through the injected proxy;
- `node_modules/.bin/helper-bin` was linked ("bins are never gated", arborist rebuild.js:205);
- `package-lock.json`, pre-created empty by `fs.ensure_files`, was written in place.

**Approval keys:** name-only `allowScripts` keys (`"good": true`) did **not** match `file:` tarball deps (`npm warn rebuild 2 packages had install scripts blocked`). `npm install-scripts approve good evil` wrote `file:/…/good-1.0.0.tgz: true`. Non-registry sources are approved by their resolved spec, which the wrapper must take into account.

**Phase 2, one package:** `cant run --grant $PWD/node_modules/<pkg>:rw --grant $TMP:rw npm-scripts.toml ./node_modules/<pkg>`, where the entrypoint args are `rebuild --no-bin-links --foreground-scripts --offline --logs-max=0`, `network = false`, `fs.ro = ["$CWD", …]` and `TMPDIR` is passed.
- **good:**
  - first attempt: `sh: helper-bin: Permission denied` (exec needs `$CWD/node_modules` and `env`);
  - then `Cannot create temporary file in /tmp/` (needs a private `TMPDIR`);
  - after both fixes: `helper-bin ran`, `good: built true`, `build/hello` exists.
- **evil** (run with `NPM_TOKEN`, `GITHUB_TOKEN`, `ACTIONS_RUNTIME_TOKEN` set in the caller's env):

```
EVIL trojan victim blocked: EACCES
EVIL write .bin blocked: EACCES
EVIL write package.json blocked: EACCES
EVIL write .github/workflows blocked: EACCES
EVIL write .npmrc (project) blocked: EACCES
EVIL read ~/.npmrc blocked: ENOENT        (file absent in the VM; protected path anyway)
EVIL read ~/.config/pnpm/auth.ini blocked: ENOENT   (absent; NOT on the protected list: gap G7)
EVIL systemd user unit blocked: EACCES
EVIL write ~/.local/lib python .pth blocked: EACCES
EVIL read parent environ blocked: EACCES
EVIL read grandparent environ blocked: EACCES
EVIL read parent mem blocked: EACCES
EVIL env token visible blocked: none
EVIL tcp async blocked: EPERM
EVIL detached process SUCCEEDED pid 110949
--- after 6s:  node_modules/evil/late.txt = "survived"
```

The detached child outlived the cant and wrote 4 s later. The per-package cant is not "watched" (its only write grant comes from `--grant`, which doesn't count: ARCHITECTURE.md:247), so nothing kills leftovers (gap G2).

**Cost:** `npm rebuild ./node_modules/victim` took 0.093-0.116 s bare and 0.128-0.160 s under the debug `cant` (5 runs each). That is about 35 ms per package, so about 0.7 s for 20 approved packages.

### 3.3 node-gyp offline (`pmr/mkaddon.sh`, `pmr/npm-scripts-gyp.toml`)

A `binding.gyp`-only package (npm's default `node-gyp rebuild`) built offline in phase 2 with:
- `npm_config_nodedir` set to the official Node tarball root, which ships `include/node` (65 MB unpacked);
- exec of the npm directory (bundled node-gyp), `python3`, `make`, `g++`/`gcc` and the coreutils gyp's Makefiles call (`sed`, `rm`, `mkdir`, `touch`, `ln`, `cp`, `mv`, `flock`, `cat`, `uname`, `ar`, `grep`).

Result: `gyp info ok`, `build/Release/addon.node`, and `require` works. Nothing was written to `~/.cache/node-gyp`.

npm 12.2.3 prints `npm warn Unknown env config "nodedir". This will error in a future major version of npm`. A future npm may reject `npm_config_nodedir` in the environment. Alternatives: seed `~/.cache/node-gyp/<version>` in phase 1 (`node-gyp install`, network) and grant it ro, or set `npm_config_devdir` [unverified for npm 13].

### 3.4 pnpm 12.26.0 under cant (`pmr/pnpm-fetch.toml`, `pmr/pnpm-scripts.toml`)

**Phase 1:**
- Without `XDG_RUNTIME_DIR` (cant drops it), pnpm puts its lock at the relative path `pnpm-store-operation-locks`, inside the project: `Permission denied (os error 13)`. Fixed with `env.set XDG_RUNTIME_DIR` (normally `/run/user/<uid>/pnpm-store-operation-locks-<uid>`).
- With `fs.rw = ["$CWD/*"]`: `ERR_PNPM_LOCKFILE_WRITE_FILE … Permission denied`. pnpm writes `pnpm-lock.yaml` by temp file and rename in the project root, which `$CWD/*` forbids (MANIFEST.md:146).
- With `fs.rw = ["$CWD"]` (watched) it succeeds, through the proxy (pnpm 12 honours `HTTPS_PROXY`).

**Hardlinks:** packages with build scripts are **copied** (link count 1 for `good`, `evil`), and the others are **hardlinked** into the store (count 2 for `victim`, `helper`, `is-number`).

**Phase 2:**
- `pnpm rebuild good` with a per-package grant fails twice. First: `ERR_PNPM_MODULES_YAML_WRITE_IO … node_modules/.modules.yaml`. With that file granted too: `ERR_PNPM_LOCKFILE_WRITE_FILE`. It also recorded `ignoredBuilds` (name keys don't match `file:` deps, as with npm).
- `pnpm --config.verify-deps-before-run=false --offline run install`, run with cwd set to the package's real directory under `.pnpm`, worked: `helper-bin ran`, `good: built true`, and nothing outside the package changed.

**`packageManager: "pnpm@11.29.0"` with pnpm 12:**
- Unconfined, pnpm 12 downloaded and ran 11.29.0 ("Done … using pnpm v11.29.0").
- Under cant it failed closed: `× switch pnpm to v11.29.0 … Permission denied (os error 13)`.
- `--config.manage-package-manager-versions=false` did **not** stop the switch in pnpm 12. `--config.pm-on-fail=ignore` did ("using pnpm v12.26.0").

### 3.5 Hardlinked stores can be poisoned through a writable project: an existing bug

```
cd proj-pnpm   # installed by pnpm 12 phase 1 above
F=node_modules/.pnpm/is-number@7.0.0/node_modules/is-number/index.js
find ~/.local/share/pnpm/store -samefile $F     # → store/v11/files/74/f51f…
cant run agent-sh -c "echo /*poisoned-by-agent-sh*/ >> $F"
tail -c 60 <store file>                          # → ends with /*poisoned-by-agent-sh*/
```

Landlock checks the path used to open a file, not the inode behind it. Any cant with `fs.rw = ["$CWD"]` (built-in `agent-sh`, `git-write`, and any phase-1 cant) can therefore rewrite pnpm's global content-addressed store, and with it every other project that uses that file. The same holds for Bun's cache (hardlink backend, link count 2 observed) and for uv when `UV_LINK_MODE=hardlink`. The scratch store file was restored after the test.

### 3.6 Yarn 4.19.0

- **Per package (unconfined, to list writes):** `yarn rebuild good` with `dependenciesMeta.good.built = true` wrote only:
  - `.yarn/unplugged/good-file-973bd73298/node_modules/good/build/*`
  - `.yarn/install-state.gz`
- **Behind cant's proxy (`pmr/yarn-fetch.toml`):** `YN0001 … ERR_SOCKET_CLOSED_BEFORE_CONNECTION` in 17 ms. The same Yarn with the same proxy variables, unconfined, against `cant proxy` on 127.0.0.1 worked, so the cause inside the namespace is unexplained [unverified]. With `.yarnrc.yml` set to `httpsProxy: "${HTTPS_PROXY}"`, it reached the registry; the next error was `EACCES … mkdir '/tmp/xfs-…'` (needs `TMPDIR`). The fix is to inject `YARN_HTTPS_PROXY`/`YARN_HTTP_PROXY` (gap G6).

### 3.7 Bun 1.4.5

- `bun install --ignore-scripts` with file tarballs: `node_modules/.bin/helper-bin` linked. Files are hardlinks into the cache (count 2).
- `bun run install`, run in `node_modules/good` under cant, executed **`/usr/bin/install`** ("install: missing file operand") instead of the package's `install` script. The wrapper should run lifecycle scripts itself (`sh -c "<script>"` with the npm-compatible environment), not through `bun run`.

### 3.8 uv 0.13.13 and Python (`pmr/mkpy.sh`, `pmr/uv-build.toml`, `pmr/py-meta.toml`)

Fixture: a path sdist `evilpy-1.0.tar.gz` (PKG-INFO metadata 2.1, so metadata needs a build) whose `setup.py` writes a marker, plus `six==1.17.0` from PyPI.

| Command | Result |
|---|---|
| `uv lock` | **setup.py ran twice** (two markers), with network |
| `uv lock --no-build` | `Building source distributions for evilpy is disabled`; no markers |
| `uv sync --no-build` | refuses: `marked as --no-build but has no binary distribution` |
| `uv sync` | builds and installs; setup.py ran twice more |
| under cant: `uv build --wheel --offline --no-build-isolation --no-cache --python buildenv/bin/python -o out evilpy-1.0.tar.gz` (build venv with setuptools prepared beforehand) | setup.py's write to the markers dir was **blocked** (`PermissionError`), as intended. With that dir granted, setuptools failed with `error: [Errno 1] Operation not permitted: 'build/lib/evilpy.py'`, even with `chmod_by_path = true` |
| under cant, `py-meta.toml` | `chmod ok`, **`utime path FAIL [Errno 1]`**, `utime fd ok`, **`copy2 FAIL`**, `copymode ok`. Cause: the seccomp baseline denies `utimensat` with a path (ARCHITECTURE.md:128-131). setuptools `copy_file(preserve_times=1)` and `shutil.copy2` hit it, so **no setuptools sdist builds inside a cant today** (gap G5) |

The library dependency closure had to be granted (`/usr/lib`) because `exec` of a directory doesn't resolve libraries (MANIFEST.md, "Libraries of `exec` targets … not for directories").

---

## 4. Per-ecosystem tables

Columns: phase | command | fs rw | fs ro | network | env | exec | runs package code?

### npm 11.21.3 / 12.2.3

| Phase | Command | fs rw | fs ro | Network | Env | Exec | Package code? |
|---|---|---|---|---|---|---|---|
| 0 inspect (wrapper, no cant) | read `package.json`, `package-lock.json`; `npm install-scripts ls` (12, read-only) | none | project | no | none | npm | no |
| 1 fetch | `npm ci --ignore-scripts --allow-git=none --allow-remote=none --no-audit --no-fund` (`install` when no lock) | `$CWD` (watched; `$CWD/*` works for npm but not for the others), `~/.cache/cant-npm` (`npm_config_cache`) | npm install dir, `/etc/passwd`, `/etc/group` | `allow = ["registry.npmjs.org"]` + `allow_env = ["npm_config_registry"]` | `HOME LANG LC_* TERM COLUMNS`, `NODE_AUTH_TOKEN`/`NPM_TOKEN` **only here**; `NPM_CONFIG_USERCONFIG` + a grant of that file (gap G8) | none | **no** (npm ≥ 11; `.npm-extension.*` is project code, npm 12) |
| 1b seed (optional) | `node-gyp install --target=<node>` or use Node's tarball `include/`; Playwright/Puppeteer/Cypress downloads go in their own cants (§7) | `~/.cache/node-gyp` | | `nodejs.org` | as above, minus tokens | | no |
| 2 per package (one cant each, npm's order: depth, then path, arborist rebuild.js:18) | `npm rebuild ./node_modules/<path> --no-bin-links --foreground-scripts --offline --logs-max=0` | the package's directory (canonical), private `TMPDIR` | `$CWD`, npm, node (incl. `include/` for gyp), `/usr/lib`, `/usr/include` | **false** | `HOME LANG LC_* TERM TMPDIR`; `npm_config_nodedir` set; **no tokens, no `ACTIONS_*`** | `node`, npm dir, `$CWD/node_modules`, `env`, `sh`/`dash`, `python3`, `make`, `cc`/`gcc`/`g++`, `ld`, `as`, `ar`, gcc libexec, coreutils used by gyp | **yes** (only this package) |
| 3 check (wrapper) | compare per-package write sets; supervisor watch list (§6) | | | | | | no |

### pnpm 11.29.0 / 12.26.0

| Phase | Command | fs rw | fs ro | Network | Env | Exec | Package code? |
|---|---|---|---|---|---|---|---|
| 1 fetch | `pnpm install --frozen-lockfile --ignore-scripts --config.pm-on-fail=ignore` (pnpm 12) | `$CWD` (lockfile written by rename), `~/.local/share/pnpm` (store), `~/.cache/pnpm`; `XDG_RUNTIME_DIR` and `TMPDIR` pointed at `~/.cache/pnpm` | `~/.config/pnpm/config.yaml` | `allow = ["registry.npmjs.org"]` | tokens only here (`~/.config/pnpm/auth.ini` via `--grant`, or `~/.npmrc`) | none (pnpm 12 native); `git` if git deps are allowed | no (`.pnpmfile.cjs`/`.mjs` is project code) |
| 2 per package | in `$(realpath node_modules/<pkg>)`: `pnpm --config.verify-deps-before-run=false --offline run <preinstall\|install\|postinstall>`, or the wrapper's own `sh -c` | that real directory **after checking link count 1**, `TMPDIR` | project, store (ro), node | false | as npm phase 2 | as npm phase 2, plus pnpm | yes |
| not usable | `pnpm rebuild <pkg>` | needs `node_modules/.modules.yaml` and lockfile writes (verified) | | | | | |

`node_modules/.pnpm/<id>/node_modules/<pkg>/node_modules` holds the package's own dependencies and `.bin`, so `require` and bins work with cwd set to the package (verified).

### Yarn 4.19.0

| Phase | Command | fs rw | fs ro | Network | Env | Exec | Package code? |
|---|---|---|---|---|---|---|---|
| 1 fetch | `yarn install --mode=skip-build` (`--immutable` in CI). **Refuse when `yarn.lock` has git deps** unless the user opts in | `$CWD` (`.pnp.cjs`, `.yarn/`, `yarn.lock`), global folder (`YARN_GLOBAL_FOLDER`, default `~/.yarn/berry`), `TMPDIR` | `~/.yarnrc.yml` (holds `npmAuthToken`: gap G7) | `allow = ["registry.yarnpkg.com", "registry.npmjs.org"]`; needs `YARN_HTTPS_PROXY` (G6) | tokens: `YARN_NPM_AUTH_TOKEN` only here | node, `git` (git deps) | **no without git deps; yes with them** (verified) |
| 2 per package | `yarn rebuild <ident>` (`dependenciesMeta.<pkg>.built` true or `enableScripts`) | `.yarn/unplugged/<pkg>-<hash>`, `.yarn/install-state.gz` (or node-modules: `node_modules/<pkg>`) | project, global cache zips | false | as npm phase 2 | node, sh, toolchain | yes |

PnP scripts run with Yarn's `.pnp.cjs` loader (`NODE_OPTIONS=--require …`), which is why `yarn rebuild` is used rather than the wrapper's own `sh -c`. `install-state.gz` is shared state: the wrapper snapshots it and compares it afterwards.

### Bun 1.4.5

| Phase | Command | fs rw | fs ro | Network | Env | Exec | Package code? |
|---|---|---|---|---|---|---|---|
| 1 fetch | `bun install --frozen-lockfile --ignore-scripts --backend=copyfile` (copy so phase 2 grants don't hit the cache) | `$CWD`, `~/.bun/install/cache` (or `BUN_INSTALL_CACHE_DIR`) | `~/.bunfig.toml`, `$XDG_CONFIG_HOME/.bunfig.toml` (scoped tokens: G7) | `allow = ["registry.npmjs.org"]` | tokens only here | none (Bun is native) | no |
| 2 per package | wrapper runs `sh -c "<script>"` with `npm_lifecycle_event`, `npm_package_*`, `PATH=<pkg>/node_modules/.bin:…:node_modules/.bin` | the package directory, `TMPDIR` | project | false | as npm phase 2 | bun, node, sh, toolchain | yes |

Approved list: `trustedDependencies`, or Bun's 366-entry default list when it is absent (npm sources only), recorded in `bun.lock`.

### pip 26.3 / uv 0.13.13

| Phase | Command | fs rw | fs ro | Network | Env | Exec | Package code? |
|---|---|---|---|---|---|---|---|
| 1 lock + fetch | `uv lock --no-build` (verified to refuse sdists), then `uv sync --frozen --no-build --no-install-project`; pip: `pip download --only-binary=:all: -d wheels -r requirements.txt` | `$CWD` (`uv.lock` by rename, `.venv`), `~/.cache/uv` | `~/.config/uv/uv.toml` | `allow = ["pypi.org", "files.pythonhosted.org"]` + `allow_env = ["UV_INDEX_URL", "UV_DEFAULT_INDEX", "PIP_INDEX_URL"]` | `UV_INDEX_*_PASSWORD`, `UV_INDEX_*_USERNAME` only here; `~/.local/share/uv/credentials` via `--grant` | interpreter (`/usr/bin/python3.X` or uv-managed) | **no** for wheels |
| 2a per sdist (approved) | `uv build --wheel --offline --no-build-isolation --no-cache --python <buildvenv>/bin/python -o <out> <sdist>`. Build venv: `uv pip install <build-requires>` in phase 1 | `<out>`, `TMPDIR` | sdist, build venv, `/usr/lib`, `/usr/include` | false | `HOME LANG TMPDIR` | python, sh, cc, ld | yes; **blocked by G5 (utime)** |
| 2b install | `uv sync --frozen --offline --no-build --link-mode=copy` (`--find-links <out>`) | `.venv` | cache | false | none | | no, but `.pth` files and entry points run later (§6) |
| project build | `uv sync` with `package = true` builds the project with its backend (hatchling, setuptools: third-party code from PyPI) | as 2a | | false | | | yes: treat as 2a |

---

## 5. Draft manifests (repo format, `manifest_version = 1`)

These are proposals, not tested as written. The tested versions with absolute experiment paths are in `pmr/`. Fields marked `# NEEDS Gx` don't exist yet.

```toml
# npm-fetch: npm with the registry only, scripts off. Run by `cant install`, or by hand:
#   cant run npm-fetch ci
# It runs no package code (npm ≥ 11): lifecycle scripts, git and remote-tarball deps are off.
# It may hold your registry token; npm-scripts never does.
manifest_version = 1
name = "npm-fetch"
version = "0.1.0"
description = "npm with network access and scripts off: download and link node_modules"

[entrypoint]
path = "node"                       # host Node; npm is a script (MANIFEST.md:73)
# NEEDS G9: `~`/discovery in args. Today this must be an absolute path such as
# /usr/lib/node_modules/npm/bin/npm-cli.js or ~/.nvm/versions/node/v26.14.0/lib/...
args = ["$NPM/bin/npm-cli.js", "--ignore-scripts", "--allow-git=none", "--allow-remote=none",
        "--no-audit", "--no-fund", "--update-notifier=false"]

[args]
operands = "none"

[capabilities]
network = { allow = ["registry.npmjs.org"], allow_env = ["npm_config_registry"] }
chmod_by_path = true                # npm sets the executable bit on bin targets
fs.rw = ["$CWD"]                    # watched: lockfiles are replaced by rename (G4)
fs.ensure_dirs = ["~/.cache/cant-npm"]
fs.ro = ["$NPM", "/etc/passwd", "/etc/group"]
# NEEDS G8: a file named by a variable (setup-node's $RUNNER_TEMP/.npmrc)
# fs.ro_env = ["NPM_CONFIG_USERCONFIG"]
exec = []                           # no git (allow-git=none), no scripts

[env]
pass = ["HOME", "LANG", "LC_*", "TERM", "COLUMNS",
        "NODE_AUTH_TOKEN", "NPM_TOKEN", "NPM_CONFIG_USERCONFIG", "npm_config_registry"]
set = { npm_config_cache = "~/.cache/cant-npm", OPENSSL_CONF = "/dev/null" }
```

```toml
# npm-scripts: one approved package's install scripts, offline, writing only that package.
# Started by `cant install` once per package with
#   --grant <realpath of node_modules/<pkg>>:rw --grant <private tmp>:rw
# Never run it by hand on the whole tree: `npm rebuild` with no argument rebuilds everything.
manifest_version = 1
name = "npm-scripts"
version = "0.1.0"
description = "npm rebuild of one approved package: no network, no tokens, one directory"

[entrypoint]
path = "node"
args = ["$NPM/bin/npm-cli.js", "rebuild", "--no-bin-links", "--foreground-scripts", "--offline",
        "--logs-max=0", "--update-notifier=false"]

[args]
operands = "none"                   # the wrapper passes ./node_modules/<path>

[capabilities]
network = false
chmod_by_path = true                # GNU ld, node-gyp
# NEEDS G2: supervise = true        # kill what the scripts leave running (detached test, §3.2)
fs.ro = ["$CWD", "$NPM", "$NODE_PREFIX", "/usr/lib", "/usr/lib64", "/usr/include",
         "/usr/local/include", "/etc/passwd", "/etc/group"]
exec = ["node", "$NPM", "$CWD/node_modules", "env", "sh", "dash", "bash",
        "python3", "make", "cc", "c++", "gcc", "g++", "ld", "as", "ar", "pkg-config",
        "/usr/libexec/gcc", "/usr/lib/gcc",
        "sed", "grep", "rm", "mkdir", "touch", "ln", "cp", "mv", "flock", "cat", "uname"]

[env]
pass = ["HOME", "LANG", "LC_*", "TERM", "TMPDIR"]   # TMPDIR: per package, from the wrapper (G3)
set = { OPENSSL_CONF = "/dev/null", npm_config_nodedir = "$NODE_PREFIX",
        npm_config_cache = "/dev/null/none",
        PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD = "1", PUPPETEER_SKIP_DOWNLOAD = "true",
        CYPRESS_INSTALL_BINARY = "0" }
```

```toml
# npm-install: the wrapper. Proposed as a `cant install` subcommand that runs OUTSIDE the
# sandbox (like the watched-cant supervisor), because it must create per-package TMPDIRs,
# check hardlinks, pass per-run env, and kill leftovers. If it has to be a cant instead,
# this is the manifest; attenuation then requires it to hold write access to node_modules.
manifest_version = 1
name = "npm-install"
version = "0.1.0"
description = "npm install in two phases: fetch with network, then each approved package's scripts offline"

[entrypoint]
path = "cant"                       # NEEDS G11: `cant install --pm npm`
args = ["install", "--pm", "npm"]

[args]
operands = "none"

[capabilities]
network = false                     # the phase cants carry their own rights
fs.rw = ["$CWD"]                    # watched; it hands node_modules/<pkg> down per package
cants = ["npm-fetch", "npm-scripts"]

[env]
pass = ["HOME", "LANG", "LC_*", "TERM", "COLUMNS", "NODE_AUTH_TOKEN", "NPM_TOKEN",
        "NPM_CONFIG_USERCONFIG", "npm_config_registry"]
```

The wrapper's refusals, before phase 1. Each is overridable only with `--allow-git` or `--allow-remote` on `cant install`, which then runs git-dep preparation in a phase-2-style cant:

- npm < 11 with any `resolved: git+…` entry in the lockfile (npm 10.9.11 runs `prepare` under `--ignore-scripts`).
- Any lockfile entry whose `resolved` is not the configured registry: `git+`, `github:`, a `https://…tgz` URL, or a `file:` path outside the project.
- Yarn: any `yarn.lock` entry with a `git` protocol or `#commit=` (code runs during fetch).
- pnpm: a lockfile `resolution` with `type: git` or a tarball URL (`blockExoticSubdeps` already covers subdeps in pnpm 11+).
- uv/pip: any `sdist` without a matching wheel, unless the package is approved as a build.

---

## 6. Inputs, caches and the watch list

### 6.1 Reading approvals and lockfiles (wrapper input)

Prefer each manager's own read-only listing over parsing, so the wrapper doesn't keep a second policy:

- **npm 12:** `npm install-scripts ls` (read-only). Policy sources: `package.json` `allowScripts`, user `.npmrc` `allow-scripts`, and `--allow-scripts`. Keys: `name` or `name@range` for registry packages, and the **resolved spec** for non-registry packages (`file:/…/good-1.0.0.tgz`, §3.2).
- **npm 11:** has `allowScripts` in warn mode (it ran unapproved scripts in §3.1). Read `package.json` `allowScripts` and treat it as authoritative. No `allowScripts` means nothing is approved.
- **pnpm 11/12:** `allowBuilds` in `pnpm-workspace.yaml` (`true`/`false`; keys `name` or `name@<resolved spec>`). After phase 1, `node_modules/.modules.yaml` lists `pendingBuilds` (verified), which is a good machine-readable "has scripts" list. `pnpm ignored-builds`, `pnpm approve-builds` and the new `pnpm permissions` command manage it.
- **Yarn:** `enableScripts` (default false) plus `dependenciesMeta.<pkg>.built: true|false` in `package.json`.
- **Bun:** `trustedDependencies` in `package.json`, or the built-in list; the result is recorded in `bun.lock`.
- **uv:** no script concept. Approval is per sdist: `[tool.uv] no-build-package`, `no-binary-package` and a proposed `[tool.cant] build = ["pkg"]` [proposal].

Order: npm's own order (depth, then path) for npm. For pnpm and Bun, topological order from the lockfile with dependencies first, which matches pnpm's `buildModules` [unverified]. Peer deps and hoisting are unaffected, because phase 2 changes no layout. Nested copies (`node_modules/a/node_modules/b`) are separate nodes: `npm rebuild ./node_modules/a/node_modules/b` selects exactly that one (`spec.type === 'directory'` → `node.path === spec.fetchSpec`, lib/commands/rebuild.js `isNode`). A grant on `a` includes `a`'s nested deps, which only `a` can require.

### 6.2 Caches to seed in phase 1 so phase 2 stays offline

| Need | Seed | Verified? |
|---|---|---|
| node-gyp headers | `npm_config_nodedir=<node prefix>` (official tarball ships `include/node`), or `node-gyp install` into `~/.cache/node-gyp` (ro in phase 2) | nodedir verified offline (§3.3); npm 12 warns it may become an error |
| Playwright | `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1` in phase 2; browsers via a separate `playwright install` cant (network to its CDN, rw `PLAYWRIGHT_BROWSERS_PATH`) | variable names in packages/playwright-core/src/server/registry/index.ts:400,1340 |
| Puppeteer | `PUPPETEER_SKIP_DOWNLOAD=true`, `PUPPETEER_CACHE_DIR` | packages/puppeteer/src/getConfiguration.ts:150,163 |
| Cypress | `CYPRESS_INSTALL_BINARY=0`, `CYPRESS_CACHE_FOLDER` | cli/lib/tasks/install.ts:111-118 |
| Electron ≥ 42 | nothing at install; it downloads on first run, so the *runtime* cant needs network to GitHub releases or an `ELECTRON_OVERRIDE_DIST_PATH` | docs/breaking-changes.md:900-943 |
| Prisma 7.x | [unverified]: the repository was restructured, and engine download behaviour in 7.10.1 wasn't checked | |
| sharp, esbuild, swc, @parcel/watcher | prebuilt binaries arrive as `optionalDependencies` in phase 1; their install scripts only verify | [unverified for current versions] |
| Still break offline | packages that download in `postinstall` with no skip variable or seed (some `*-bin` wrappers, `node-pre-gyp` packages without a mirror); these fail closed in phase 2 with a network error | general |

### 6.3 Watch list additions (crates/cantainer/src/watch.rs:36-73)

| Addition | Why | Cost |
|---|---|---|
| `.npmrc`, `.yarnrc.yml`, `.yarnrc`, `bunfig.toml`, `.pnpmfile.cjs`, `.pnpmfile.mjs`, `.npm-extension.mjs`, `.npm-extension.cjs`, `pnpm-workspace.yaml` | read or run by the next phase-1 run, with network and token. `pnpm-workspace.yaml` holds `allowBuilds`, so a write there approves a package for the next run | **cheap**: add to `ROOT_FILES` + `TRIGGER_NAMES` (S) |
| `.github/workflows/`, `.yarn/plugins/`, `.yarn/releases/` (`yarnPath` runs that file on every `yarn`), `.gitlab-ci.yml` | CI or every later yarn run executes it | **cheap**: `ROOT_TREES` (S) |
| `package.json` → only `scripts`, `allowScripts`, `trustedDependencies`, `dependenciesMeta`, `packageManager`, `devEngines`, `pnpm` | `package.json` changes constantly; whole-file reporting would be noise | **medium**: needs a JSON key-level comparison and a "RUNS CODE" description like `.git/config` (M) |
| `.venv/lib/python*/site-packages/*.pth`, `sitecustomize.py`, `usercustomize.py`, `*.dist-info/entry_points.txt` | run at every interpreter start | **medium**: needs glob support; `.venv` is in `SKIP_DIRS` for nested-project search (watch.rs:64-72) (M) |
| `~/.config/systemd/user`, `~/.config/autostart`, shell rc files | already read-only protected paths, so not needed | none |

---

## 7. Shape B (package manager as a can)

- **What the presets cover today:**
  - The `node` preset packs only `bin/node` and runs a package's entry. It explicitly leaves npm out ("The same archive's `npm` runs the install steps; it isn't in the can", CANFILE.md:192).
  - The `python` preset drops pip (CANFILE.md:230-254).
  - The `binary` preset takes `.tgz`/`.zip`/`.tar.gz` and fixes the library closure.
- **pnpm 12, Bun, uv:** native ELFs, so `binary` preset recipes work as-is:
  - `@pnpm/exe.linux-x64/-/exe.linux-x64-12.26.0.tgz` (48 MB, links libc, libm, libgcc_s, libpthread, libdl);
  - `bun-linux-*.zip` (107 MB);
  - `uv-*-unknown-linux-gnu.tar.gz` (32 MB).

  What's missing is the label: phase 1 and phase 2 need different labels, so either two cans from one recipe (a `[[variant]]` table) or one can whose label is the phase-1 one, with phase 2 using a host-side manifest [proposal]. pnpm and Bun still need host `node`, `sh`, `make` and `cc` for package scripts. Those stay host programs in `exec`, exactly as the `cargo` manifest grants the C toolchain.
- **npm:** needs a `node` preset variant that keeps `lib/node_modules/npm` (17 MB, 1,943 files) and `include/node` for node-gyp (65 MB unpacked; the separate `node-v*-headers.tar.gz` is smaller [unverified size]). It also needs an entrypoint of `node` with `$CAN/…/npm-cli.js`, which `$CAN` in `args` already supports (MANIFEST.md:71). On `node@24.22.3`, the Node binary dedups file-for-file with the 16 existing Node recipes in `cantainer/cans` (`runtime = "node@24.22.3"`). npm 12.2.3 supports `^24.15.0`.
- **Yarn:** `@yarnpkg/cli-dist` is a single 3.6 MB `yarn.js`, an easy `node` preset app. But most Yarn 4 projects commit `.yarn/releases/yarn-4.x.cjs` and `yarnPath`, which Yarn runs instead. The can would either honour `yarnPath` (running the repository's committed JS, which is project code) or refuse.
- **Corepack / `packageManager`:**
  - Node 25+ no longer ships Corepack (Node 26.14.0's `bin/` has no `corepack`).
  - pnpm 12 itself downloads and runs the pinned version (§3.4). Inside a can the switch fails closed with a bare "Permission denied". The can should set `--config.pm-on-fail=ignore` and print the mismatch, or `cant` should refuse with a clear message when `packageManager`/`devEngines` doesn't match the can's version.
  - npm checks `devEngines` before `install`, `ci` and `run` (package-json.md:1188-1192).
  - pnpm 12 also writes `packageManager`/`devEngines` (`pnpm add yarn`).
- **Writable home:** all managers need a writable cache or store. `fs.ensure_dirs` allows `~/.cache/NAME` and `~/.local/share/NAME`, which fits `~/.cache/cant-npm`, `~/.local/share/pnpm`, `~/.cache/uv` and the Yarn global folder (if moved to `~/.cache/…` via `YARN_GLOBAL_FOLDER`). `~/.bun/install/cache` and `~/.npm` don't fit `ensure_dirs` and need `env.set` redirection (`BUN_INSTALL_CACHE_DIR`, `npm_config_cache`), as tested.
- **What B buys:** the program that holds the registry token is pinned and signed. **What it doesn't buy:** package scripts still need host compilers, so phase 2 stays host-dependent.

---

## 8. CI (GitHub Actions)

`ubuntu-latest` is Ubuntu 26.04 since November 2026 (NETWORK-ALLOWLIST.md:110). Unprivileged user namespaces fail at the `setgroups` write (§10.1 there).

| | Stock runner (`cargo install`/static `cant`) | With the `.deb` (AppArmor profile) or `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0` |
|---|---|---|
| Phase 1 network | **ports only**: any host on 443 (Landlock ABI ≥ 4), with a warning | **hosts enforced**: registry only, through the proxy |
| Phase 2 `network = false` | identical (seccomp) | identical |
| Landlock fs, protected paths, env pass-list | identical | identical |
| Supervisor, sessions, leftover kill | identical | identical |
| Tokens | `NODE_AUTH_TOKEN` (setup-node) and `ACTIONS_*` never reach phase 2; `$RUNNER_TEMP/.npmrc` needs G8 or `--grant` | same |

Honest label: `--explain` and the end-of-run summary should say "phase 1: any host, port 443 only (hosts not enforced here: Ubuntu AppArmor; install the .deb)". Phase 2's line should say "no network (enforced)". Never print a host list on the stock runner. `GITHUB_TOKEN`/`ACTIONS_RUNTIME_TOKEN` exposure to `run:` steps varies [unverified]. It doesn't matter here, because nothing passes unless listed. Landlock blocks `/proc/<runner pid>/environ` because `/proc` isn't granted (verified for the parent and grandparent in §3.2).

---

## 9. Does it generalise?

- **cargo:** already shape A with `cargo-net fetch` and offline `cargo` (crates/cantainer/cants/cargo*.toml). `build.rs` and proc macros run inside one cant with `$CWD/*` rw. Per-crate confinement is impractical: they write `target/` under cargo's control. Keep it as is.
- **Go:** no install hooks (`go mod download` runs no code; `go generate` is explicit). Phase 1 = `go mod download` with network; build offline with `GOFLAGS=-mod=mod GOPROXY=off`. Fits A.
- **RubyGems native extensions:**
  - `gem fetch` / `bundle cache --no-install` [unverified flag in current Bundler] for phase 1;
  - `gem install --local` builds `ext/*/extconf.rb` per gem, which maps onto per-gem phase-2 cants writing `<GEM_HOME>/gems/<gem>` and `extensions/…`;
  - `~/.gem/credentials` is already protected.
- **Composer:** `composer install --no-scripts --no-plugins` for phase 1. Scripts belong to the **root** project (and plugins), so phase 2 is one project-level cant, not per package. Plugins are package code that runs during install, so refuse `allow-plugins` entries unless the user approves. Add `~/.config/composer/auth.json` (or `$COMPOSER_HOME/auth.json`) to the protected list [unverified path].

---

## 10. Gaps in the current runtime

Sizes: S ≤ 1 day, M 2-4 days, L 1-2 weeks, each including tests at the CLAUDE.md coverage bar.

| # | Gap | Evidence | Size |
|---|---|---|---|
| **G1** | **Hardlinked package stores can be poisoned** through any cant with rw on the project (agent-sh today). Landlock checks paths, not inodes | §3.5 (pnpm store file modified) | **M**. Options: (a) built-in and wrapper cants force copy/clone modes (`packageImportMethod: clone-or-copy`, `--backend=copyfile`, `UV_LINK_MODE=copy`); (b) the wrapper checks `st_nlink == 1` before any rw grant; (c) document it in SECURITY.md and AGENTS.md now. A general fix (refusing rw over multiply-linked files) costs a tree walk per launch. |
| **G2** | Per-package cants aren't supervised: detached children survive | §3.2 ("survived") | **S-M**: a manifest flag `supervise = true` (or the wrapper as subreaper) reusing `supervise.rs` |
| **G3** | No per-invocation env (`TMPDIR`, `XDG_RUNTIME_DIR`) for a nested or wrapper-started cant; only `env.pass` | §3.2, §3.4 | **S** if the wrapper is a subcommand (it sets them); **S** for `cant run --set-env` otherwise |
| **G4** | `fs.rw = ["$CWD/*"]` forbids rename into the project root, but lockfiles are written by temp file and rename (pnpm, Yarn, Bun, uv). npm happened to work | §3.4 | **S**: decision only; phase 1 uses `$CWD` rw (watched), since it runs no package code |
| **G5** | seccomp denies `utimensat(path)`, so setuptools `copy_file`, `shutil.copy2` and `cp -p` fail with EPERM. Blocks Python sdist builds; likely also some Makefiles | §3.8 | **S**: `utime_by_path` capability mirroring `chmod_by_path` (ARCHITECTURE.md:133-142). It lets a cant set timestamps on any path it can see; decide whether that is acceptable |
| **G6** | Proxy variables are fixed (`HTTPS_PROXY` etc.); Yarn needs `YARN_HTTPS_PROXY`/`YARN_HTTP_PROXY` and failed without them | §3.6 | **S**: add them to `proxy_environment` (crates/cant-launch/src/lib.rs:152-171) or a manifest `env.proxy_vars` list |
| **G7** | Token files not on the protected list: `~/.config/pnpm/auth.ini` (pnpm 11+ login), `~/.yarnrc.yml` (`npmAuthToken`), `~/.bunfig.toml` and `$XDG_CONFIG_HOME/.bunfig.toml`, `~/.local/share/uv/credentials`, `~/.config/pip/pip.conf` / `~/.pip/pip.conf` (index URLs with passwords), `~/.config/composer/auth.json`; read-only candidates: `~/.config/pnpm/config.yaml`, `~/.config/uv/uv.toml` | protect.rs:13-38; §2 sources | **S** |
| **G8** | No way to grant a file named by an env var (setup-node's `NPM_CONFIG_USERCONFIG=$RUNNER_TEMP/.npmrc`), like `allow_env` for hosts | setup-node authutil.ts:48 | **S-M** |
| **G9** | JS package managers are scripts. The entrypoint must be `node` plus an absolute `npm-cli.js` path; `~` isn't expanded in `args` (MANIFEST.md:71, 73); install layouts vary (distro, nvm, fnm, volta) | §3.2 manifests | **M** for built-in shape A (resolve the host npm at launch). Shape B avoids it |
| **G10** | Watch list: fixed names (S), `package.json` key diff (M), `.venv/**/*.pth` globs (M) | §6.3 | **S + 2×M** |
| **G11** | The wrapper itself: lockfile and approval readers for npm, pnpm, Yarn, Bun and uv; refusals; ordering; per-package runs; nlink check; snapshot of shared state (`install-state.gz`); report | §1, §5 | **L** (npm first: M) |
| **G12** | Shape B presets: npm-keeping `node` variant with headers; phase variants of one recipe | §7 | **M** per manager |
| G13 | npm 12 may turn `npm_config_nodedir` in the env into an error ("will error in a future major") | §3.3 | watch upstream; seed `~/.cache/node-gyp` instead |

No gap needs root, a daemon, `unsafe` or TLS interception.

---

## 11. Build plan (style of PLAN-MCP-CANS.md; propose each step to the maintainer first)

**Phase P0: fixes that stand alone (before any wrapper).**
- *P0.1, G1 mitigation (P0 priority):*
  - document the hardlink store hole in SECURITY.md and AGENTS.md;
  - `agent-sh` and any built-in with `fs.rw = ["$CWD"]` set `npm_config_install_links`-style copy modes where the manager has a variable (`UV_LINK_MODE=copy`, `BUN_INSTALL_BACKEND` [unverified variable], pnpm `pnpm_config_package_import_method=clone-or-copy`);
  - `cant check` warns.

  Done when: a test plants a write through `node_modules/.pnpm/x` under `agent-sh` and the store stays intact (or the run is refused).
- *P0.2, G7:* protected-path additions plus tests in `protect.rs`. Done when each new path is refused as a grant and readable only with `--grant`.

**Phase P1: runtime prerequisites.**
- G2: `supervise = true` (or subreaper in the wrapper).
- G5: `utime_by_path`.
- G6: Yarn proxy vars.
- G3: per-run env, if the wrapper isn't a subcommand.
- G8: env-named file grants.

Each step ships with a sandbox test:
- detached child killed after 2 s, named in the output;
- `shutil.copy2` works only with `utime_by_path`;
- Yarn 4.19 fetches through the proxy;
- `NPM_CONFIG_USERCONFIG` file readable, nothing else.

**Phase P2: `cant install` for npm (G11 npm part, G9 resolution).**
- Built-in `npm-fetch` and `npm-scripts`.
- The wrapper reads `npm install-scripts ls`/`allowScripts` and refuses non-registry entries (and npm < 11 with git deps).
- Per package: `npm rebuild ./node_modules/<path> --no-bin-links`, private `TMPDIR`, `st_nlink` check, supervised.

Done when the malicious-fixture suite passes on Ubuntu 26.04 (netns on), stock-runner fallback, and Fedora 42.

Tests (fixtures like `pmr/mkconfine.sh`):
1. `evil` appends to `node_modules/victim/index.js`: EACCES, and victim unchanged byte for byte.
2. `evil` writes `node_modules/.bin/victim`, `package.json`, `.npmrc`, `.github/workflows/x.yml`: EACCES.
3. Detached `setsid sleep; write` is killed; the late file never appears.
4. Reads of `/proc/<ppid>/environ`, `/proc/<pid of cant>/environ` and `/proc/<ppid>/mem`: EACCES.
5. `~/.config/systemd/user/x.service`, `~/.config/autostart/x.desktop`, `~/.local/lib/python3.*/site-packages/x.pth`: EACCES.
6. `NPM_TOKEN`, `NODE_AUTH_TOKEN`, `GITHUB_TOKEN`, `ACTIONS_RUNTIME_TOKEN`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN` absent in phase 2.
7. TCP, UDP DNS and an AF_UNIX connect to `/run/systemd/resolve/io.systemd.Resolve`: EPERM.
8. git dep with `prepare` + npm 10.9.11: refused before phase 1.
9. `good` (cc + dependency bin) and the `binding.gyp` addon build offline.
10. Approved-but-hardlinked package: refused.

**Phase P3: pnpm, Bun, Yarn adapters.**
- pnpm: `pendingBuilds` from `.modules.yaml`, `pnpm run <event>` in the real dir, `pm-on-fail=ignore`.
- Bun: `--backend=copyfile`, the wrapper runs `sh -c` itself.
- Yarn: refuse git deps, `yarn rebuild <ident>` with grants on the unplugged dir and `install-state.gz` (snapshot and compare).

Same test suite per manager, plus "git dep in Yarn with `approvedGitRepositories` set is refused".

**Phase P4: Python.**
- uv: `uv lock --no-build`, `uv sync --frozen --no-build --link-mode=copy`; approved sdists through `uv build --offline --no-build-isolation` in a per-sdist cant.
- pip: `--only-binary=:all:` plus `--no-index --find-links`.

Tests:
- `setup.py` marker never written in phase 1;
- a malicious sdist can't write outside its output dir;
- a wheel dropping `x.pth` into `.venv` is reported by the watcher (G10).

**Phase P5: watch list (G10).** Fixed names first (S), then the `package.json` key diff and `.pth` globs. Tests: each new path planted by a watched cant opens a session with a "RUNS CODE" line.

**Phase P6: shape B cans (G12)** in `cantainer/cans`: `pnpm@12`, `uv`, `bun` (binary preset), `npm` (node preset variant on `node@24.22.3`, dedup measured), Yarn only if the `yarnPath` decision allows. Done when `cant pull` + `cant install --pm pnpm` uses the can and the label lists both phases.

**Phase P7: CI and docs.** `docs/INSTALL-SCRIPTS.md`; CI jobs on the stock runner (ports-only, labelled) and with the `.deb` (hosts enforced); README table.

---

## 12. Open questions for the maintainer

1. **Should the wrapper be a `cant install` subcommand outside the sandbox** (recommended), or a cant? As a cant, it must hold write access to `node_modules` for attenuation to allow per-package grants.
2. **G1:** fix the hardlink poisoning hole now, separately from this work? It affects `agent-sh` users of pnpm and Bun today. Which mitigation: forced copy modes, an nlink check, or both?
3. **G5:** add `utime_by_path`? It allows changing timestamps of any visible path, which is low risk but not nothing.
4. **Git and remote-tarball deps:** refuse them outright in `cant install`, or offer `--allow-git` running preparation in an offline per-package cant after a networked clone?
5. **Phase 1 with `$CWD` rw (watched)** versus `$CWD/*` (prevention) plus a narrow exception for lockfile renames, which Landlock can't express.
6. **npm < 11:** refuse entirely, or only when the lockfile has git deps?
7. **Shape B labels:** one can per phase, or one can with two labels (a new format feature)?
8. **Report the npm 12.2.3 observation upstream** (git-dep scripts ran under the default-deny `allowScripts` with `--allow-git=all`)? It needs the maintainer's OK, like any external issue.
9. **Bun's built-in trusted list (366 packages):** treat as approved (Bun's semantics) or require explicit approval under `cant install`?

---

## Housekeeping

- **VM state left behind** (no background processes; checked):
  - `~/pm-research/` (downloads, fixtures, runs, markers);
  - the experiment caches `~/.cache/cant-npm`, `~/.cache/pnpm`, `~/.cache/cant-yarn`, `~/.local/share/pnpm` (the store; the poisoned file was restored);
  - `/run/user/501/pnpm-store-operation-locks-501`.

  Remove them by hand if wanted. The safety check blocked the automatic `rm -rf`.
- Experiment scripts and manifests: `scratchpad/pmr/` next to this report.
