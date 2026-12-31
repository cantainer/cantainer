# Releasing

A release is one tag. `dev/release.sh` prepares it locally; `.github/workflows/release.yml`
builds and publishes everything after a maintainer approves.

## Cutting a release

1. Make sure `CHANGELOG.md` has entries under `## [Unreleased]`. Contributors add them in their
   pull requests.
2. On an up-to-date, clean `main`:

   ```sh
   dev/release.sh 0.0.2
   ```

   This bumps the workspace version and the internal `=X.Y.Z` pins, turns `[Unreleased]` into
   `[0.0.2] - <today>`, runs fmt and `cargo publish --dry-run`, then commits `Release 0.0.2` and
   creates the annotated tag `v0.0.2`. It pushes nothing. It first checks with `gh` that CI
   passed on exactly this commit (run it where `gh` is logged in: `env -u GITHUB_TOKEN
   dev/release.sh X.Y.Z` in the dev container or on the Mac); then it doesn't run clippy and
   the tests again, since the bump changes only version numbers and the tag's `verify` job runs
   them. With `RELEASE_SKIP_CI_CHECK=1` (no `gh`) it runs clippy and the tests itself.
   For a stable release it also starts `obs-spec.yml` on that commit (the 16 OBS package
   builds, ~20 minutes, which run only before releases: maintainer, 2026-12-23) and tags only
   when they pass; a passed run on the commit counts. `RELEASE_SKIP_OBS_CHECK=1` skips it.
   The Nix builds (`nix.yml`) are asked for and waited for the same way, Linux only;
   `RELEASE_SKIP_NIX_CHECK=1` skips them (see "Nix User Repository").
3. Review the commit (`git show`), then push both:

   ```sh
   git push origin main v0.0.2
   ```

4. The **release** workflow starts. `verify` and `build` run on their own, at the same time. `publish` waits for
   approval: open the run under Actions and click **Review deployments → release → Approve**.
   Check that `verify` and `build` are green first.

## What the workflow does

| Job | What | Notes |
|---|---|---|
| `verify` | tag = crate version, tag is on `main`, changelog section exists, fmt, clippy, tests, `cargo publish --dry-run` | restores main's compiled dependencies from ci.yml's `test` job (`shared-key: test`), never saves |
| `build` | (alongside `verify`, not after it) static musl binaries for x86_64 (`ubuntu-latest`) and aarch64 (`ubuntu-24.04-arm`), checks they are static and print the right version, runs the sandbox tests against them; since 0.0.45 also `aarch64-apple-darwin` on `macos-15` (only macOS's own libraries, signed ad hoc by the linker, `cant check`, the `sandbox_macos` tests; checked on every change by `macos.yml` too). Packs `cant-vX-TARGET.tar.gz` (GNU tar, `gtar` on macOS). Only the GitHub release and `cargo binstall` use the darwin tarball: every other channel names its Linux tarballs | `packaging/tarball.sh` |
| `publish` | environment `release`, after approval; `contents: write` and `id-token: write` only | steps below, in order |
| `image` | after `publish` (so after the approval); `packages: write` and `id-token: write` only (since 0.0.67: least privilege, two write scopes per job) | the container image, below |

`publish` steps:

1. Build `.deb` and `.rpm` packages (`packaging/packages.sh`; both carry
   `/usr/share/cantainer/{apparmor/cant,cant-seccomp.json}`, and the `.deb` loads the AppArmor
   profile in postinst), sign the `.rpm` files, write `SHA256SUMS` and its signature
   `SHA256SUMS.asc`. `cant-seccomp.json` (from the repository's `dist/`) is a release file too;
   the step fails without it. So is `install.sh` (0.0.47 and later): `packaging/install.sh` with
   this release as its default version, signed in `SHA256SUMS` with the rest.
2. **crates.io**: publish the seven crates in dependency order via Trusted Publishing (no stored
   token). Versions already on crates.io are skipped. A crate never published before stops the
   job (see "A new crate").
3. **GitHub release** with the tarballs, packages and checksums; notes from the changelog.
   A version with a `-` (e.g. `0.1.0-rc.1`) is marked as a pre-release.
4. **npm**: `packaging/npm-release.sh` builds `@cantainer/canx` and
   `@cantainer/canx-linux-{x64,arm64}` from the tarballs (`packaging/npm.sh`, checked by
   `npm-verify.sh`: each binary equals the tarball's, no scripts, exact versions), installs and
   uses them on the runner (`npm-test.sh`), then publishes through trusted publishing with
   provenance, platform packages first, `next` dist-tag for pre-releases. Versions already on
   npm are skipped. Needs the trusted publishers (see "npm" below).
5. **Container image** (the `image` job): `packaging/image.sh push` packs the two static binaries from the
   tarballs into `ghcr.io/cantainer/cant:VERSION` (and `:latest` for a non-pre-release), one
   index for amd64 and arm64, reproducible from the tag's commit time. `cosign sign` then signs
   it by digest, keyless: the certificate names `release.yml` at this tag.
6. **APT and RPM repositories**: `packaging/update-repos.sh` adds the packages to
   [cantainer/packages](https://github.com/cantainer/packages), regenerates and signs the
   metadata, and pushes; GitHub Pages serves it at <https://cantainer.github.io/packages/>.
   It also writes the release's `install.sh` there, so
   `curl -fsSL https://cantainer.github.io/packages/install.sh | sh` installs this release; a
   re-publish of an older release (no `install.sh`) leaves the current script. To roll the
   script back, re-publish the previous release's channels (`channels.yml`). It's tested by
   `packaging/install-test.sh` (a fake release signed by a throwaway key, under dash and busybox
   in `ci.yml`, macOS `sh` in `macos.yml`) and against the latest real release in both.
7. **Homebrew**: `packaging/homebrew.sh` writes `Formula/cantainer.rb` in
   [cantainer/homebrew-tap](https://github.com/cantainer/homebrew-tap): the static Linux
   binaries and, from 0.0.46 (12.11), the darwin tarball for Apple silicon with macOS 14 or
   later (a re-publish of an older release writes its Linux-only formula). CI checks the text
   (`packaging/homebrew-test.sh` in `ci.yml`) and installs it on macOS from a local tap
   (`--install` in `macos.yml`). Homebrew 7 trusts a third-party formula named in full on
   `brew install`; `brew trust --formula cantainer/tap/cantainer` makes a plain `brew upgrade`
   include it.
8. **GitHub Action**: [cantainer/setup-cant](https://github.com/cantainer/setup-cant) gets
   `VERSION` (the release it installs by default), the tag `vX.Y.Z` and the moving major tag
   (`v0`), pushed with `SETUP_CANT_DEPLOY_KEY`. setup-cant's own `release.yml` tests the tag
   and makes it a GitHub release, which Marketplace lists ("Setup Cantainer"). A version
   already tagged, or older than the newest, is left alone.
9. **AUR**: `packaging/aur.sh` updates `cantainer-bin`. Skipped with a notice while
   `AUR_SSH_KEY` is unset.
10. **PyPI**, last: `packaging/pypi-release.sh` builds the `canx` wheels (one per architecture,
   the binary as the `canx` command, plus a fallback wheel that refuses where no binary fits)
   with `packaging/wheels.py`, which checks each binary against the tarball's; `wheels-test.sh`
   installs and uses them with pip, pipx and uv. Then `pypa/gh-action-pypi-publish` uploads
   them through trusted publishing, with attestations; files already there are skipped (see
   "PyPI" below).

Steps 6–9 are skipped for pre-releases. Every step skips or replaces what already exists, so
after a failure fix the cause and click **Re-run failed jobs**.

## A new crate

crates.io allows Trusted Publishing only for a crate that already exists, so the first version
of a new workspace crate is published by hand. The release workflow stops at such a crate with
an error naming it (the crates before it are already published). Then, from the release commit
(`git checkout vX.Y.Z`), with a crates.io API token:

```sh
cargo publish --locked -p cant-pack        # each new crate, in the order of release.yml
cargo publish --locked -p cant-registry
```

Or, without a local token: put a token (scope `publish-new`, limited to the new crates,
short expiry) into the repository secret `CRATES_TOKEN` and run the **publish-new-crates**
workflow (Actions → publish-new-crates → Run workflow, with the tag). Delete the secret
afterwards.

On crates.io, open each new crate → Settings → Trusted Publishing, add GitHub
`cantainer/cantainer`, workflow `release.yml`, environment `release`, and revoke the token if
it was made for this. Then **Re-run failed jobs**: the workflow skips what is published and
continues with the rest.

New crates so far: `cant-pack` and `cant-registry` (first published with 0.0.4), `cant-proxy`
(0.0.18, through publish-new-crates; Trusted Publishing added and `CRATES_TOKEN` deleted
2026-12-03). `cant-build` (Phase 15.2) and `cant-import` (Phase 15.4): 0.0.0 placeholders published by hand
2026-12-28 (an empty library, from outside the workspace), then Trusted Publishing added and the
token revoked, so their first real version (0.0.59) goes through the release workflow like the
others. A placeholder is the simpler way for later new crates too.

## npm

Four packages, published together at the release's version: `@cantainer/canx` (the launcher,
commands `canx` and `cant`), `@cantainer/canx-linux-x64`, `@cantainer/canx-linux-arm64` (the
static binary) and, since 0.0.45, `@cantainer/canx-darwin-arm64` (the macOS binary). The `npm`
CI job builds, installs and dry-runs the Linux ones on every push, `macos.yml` the macOS one
(`NPM_PLATFORMS` limits each to the tarballs it has). A re-publish of a release before 0.0.45
(channels.yml) builds the Linux packages only: those releases have no macOS tarball.

npm's trusted publishing can be configured only for a package that exists, and a new
configuration expires unless it publishes within two days. So, once (decided 2026-12-07):

1. Create the npm organization `cantainer` (npmjs.com → Add organization, free plan) if it
   doesn't exist, and log in: `npm login`.
2. Publish the placeholders (0.0.0: a README and package.json, no binary, no commands):

   ```sh
   packaging/npm.sh 0.0.0 - /tmp/npm-placeholders --placeholder
   for f in /tmp/npm-placeholders/*.tgz; do npm publish "$f" --access public; done
   ```

3. Within two days before tagging the release that should publish: on npmjs.com, for each of
   the three packages → Settings → Trusted publishing → GitHub Actions: organization
   `cantainer`, repository `cantainer`, workflow `release.yml`, environment `release`; and a
   second entry with workflow `channels.yml`. **Each of the three packages needs its own
   entries**: 0.0.26's first publish was refused (`403 … OIDC permission denied for this
   action`) for each package whose entry was missing or named another environment, until it
   matched. (Done 2026-12-07; if a configuration expired unused, add it again.) `@cantainer/canx-darwin-arm64`
   went through steps 2 and 3 for 0.0.45: `packaging/npm.sh 0.0.0 - OUT --placeholder` writes
   its placeholder with the others; publish only that one.
4. Optionally, under each package's Settings, require two-factor authentication and disallow
   tokens, so only the workflows can publish.

If the npm step fails, fix the cause and re-run the job, or run **channels** for the version:
both skip what is already on npm. Trusted publishing accepts the packed `.tgz` files (0.0.26
was published that way, with provenance).

The unscoped name `canx` belongs to an abandoned 2019 package; a transfer request to npm support
is planned (decided 2026-12-06), and `canx` would then be a thin alias.

## PyPI

Four `canx` wheels per version, from the release tarballs (design/ARCHITECTURE.md, "PyPI
wheels"): x86_64 and aarch64 (manylinux and musllinux tags in one file: the binary is static),
macOS 14 or later on Apple silicon (`macosx_14_0_arm64`, since 0.0.45), and one for any other
platform (it says why there is no binary and exits 125). The `pypi` CI job builds, installs and
uses the Linux ones on every push, `macos.yml` the macOS one (`PYPI_PLATFORMS`); a re-publish of
a release before 0.0.45 builds the Linux ones only. The macOS wheel needs no new publisher. Versions use PEP 440 (`0.1.0-rc.1` is `0.1.0rc1`).

PyPI's trusted publishing can create a project on its first upload (a *pending publisher*), but
a pending publisher doesn't reserve the name, and one workflow + environment can be pending
for only one project. Once:

1. On pypi.org → Account settings → Publishing: a pending publisher for project `canx`, owner
   `cantainer`, repository `cantainer`, workflow `release.yml`, environment `release`. Done
   2026-12-07; 0.0.26 created the project.
2. After the first release has created `canx`: add a second publisher with workflow
   `channels.yml`. Added by the maintainer 2026-12-09 (not yet exercised: the next **channels**
   run's PyPI step shows it). The name `cantainer` can then be taken too, if wanted (not published now).

If the PyPI step fails, fix the cause and re-run the job, or run **channels** for the version:
both skip files already on PyPI. PyPI never accepts a file name twice, even after a delete.

## openSUSE Build Service (OBS)

Every stable release goes to
[home:arieradle:cantainer/cantainer](https://build.opensuse.org/package/show/home:arieradle:cantainer/cantainer)
**fire and forget**: the last steps of `release.yml`'s `publish` job, after every other channel,
start OBS's build; a separate run, `obs-watch.yml`, watches it. Nothing about OBS can fail the
release or hold back a channel: the steps continue on error, and a failure is a warning on the
release run naming what to run by hand. OBS needs no approval of its own (it runs in the
already-approved `publish` job).

1. `publish` attaches the input to the GitHub release, signed in `SHA256SUMS`:
   `cantainer-X.Y.Z.tar.xz`, the tag's files (`git archive`) with `vendor/` (`cargo vendor
   --locked`), one tarball for the RPM and Debian packages alike. `packaging/obs/sources.sh`
   makes it, reproducibly from the commit.
2. **Fire** (`packaging/obs.py fire`, step "OBS - obs-release and the source service"):
   - the version is stable (`X.Y.Z`) and the spec at the tag's commit says it (`dev/release.sh`
     sets the spec and `.dsc`, `ci.yml` checks them);
   - the OBS package's `_service` equals `packaging/obs/_service`;
   - `obs-release` gets a commit holding exactly the tag's `packaging/obs/` (the same git tree
     object, so the same bytes; subject the version, body the tag's commit), through GitHub's
     API with `GITHUB_TOKEN`, fast-forward only. Those commits have no `.github/`, which is what
     lets `GITHUB_TOKEN` move the branch at all (GitHub refuses it any ref update that brings in
     workflow changes). A re-run finds the tip already there and adds nothing; going back to an
     older version needs `obs.yml` with `older: true`;
   - the package's source service runs (`POST /trigger/runservice`, `OBS_SERVICE_TOKEN`, a
     runservice token bound to this package): `obs_scm` takes the spec, `.dsc` and `debian.*`
     files from `obs-release` (its version is the commit's subject), `download_files` the
     spec's Source0 from the GitHub release;
   - until OBS's `.obsinfo` names that commit and version and OBS stores the tarball byte for
     byte (md5).

   **Retries:** each request (OBS and GitHub) again on network errors, timeouts, 429 and 5xx,
   15, 30, 60, 120 and 240 s apart; the source service again while a run fails or hasn't
   delivered after 5 minutes, 4 runs, 1, 3 and 7 minutes apart. Usually a few minutes; at most
   40 (the step's timeout), which only delays the `docs` job.
3. **Forget:** `obs-watch.yml` starts by itself when the release's run completes successfully
   (a `workflow_run` trigger, stable tags only; since 0.0.67, so the `publish` job needs no
   `actions: write`). It runs on its own, without secrets or approval. If the release run
   didn't succeed, start it by hand with the version:
   - OBS's sources are the version, the input byte for byte (checked again against the signed
     `SHA256SUMS`);
   - every repository and architecture builds and publishes (16); any target that fails or is
     excluded, or that hasn't finished after 4 hours, fails the run, with the log's tail;
   - on each distribution and architecture, in containers: install from Cantainer's own
     repository, upgrade to OBS's build, a cant, removal; AlmaLinux 10 also in KVM, SELinux
     enforcing.

   A red `obs-watch` run is a report about OBS only. Run it again by hand (version) to watch
   again; OBS rebuilds on its own when a distribution changes.

**When `fire` didn't get through** (the release run's warning says so), or the `publish` job
stopped before it: once the GitHub release has the tarball (`channels.yml` re-publishes what's
missing), run `obs.yml` by hand **from the release's tag** (Use workflow from: `vX.Y.Z`: the
`release` environment allows only `v*`), with the version. It asks for the `release` approval,
does the same `fire`, then calls `obs-watch.yml`. It works for releases from 0.0.52 on, the
first with a spec. `obs-spec.yml` builds the packages in containers before each stable
release (`dev/release.sh` starts it and waits), or by hand; not on pushes, to keep day-to-day
CI short.

**One-time setup:**
- `OBS_SERVICE_TOKEN` in the `release` environment (done by the maintainer);
- `packaging/obs/_service` uploaded to the OBS package. `fire` refuses to start until the live
  copy equals it.

Design and decisions: [OBS.md](OBS.md).

## Nix User Repository (NUR)

[cantainer/nur-packages](https://github.com/cantainer/nur-packages) holds the package NUR offers;
`packaging/nix/nur.sh` writes every file in it ([NIX.md](NIX.md), "NUR"). Like OBS, nothing about
it can fail a release:

1. **Before the tag**, `dev/release.sh` has `nix.yml` build the package on that commit
   (`dev/nix-check.sh`). Its Linux jobs must pass; macOS doesn't decide, because its runners are
   often missing. `RELEASE_SKIP_NIX_CHECK=1` skips it.
2. **At the end of `publish`** (stable releases), `packaging/nix/nur-publish.sh` commits the
   release to `nur-packages` with `NUR_DEPLOY_KEY` and asks NUR to look at it. A failure is a
   warning on the release run: then run **nur** by hand (Actions → nur → Run workflow, with the
   version). It waits for approval, and a version already there adds no commit.
3. **After the release**, `nix-watch.yml` installs it on the three platforms, from the flake at the
   tag and from NUR (it waits up to 2 hours for NUR to offer the version), and runs a cant. A red
   run is a report about Nix only. For a missing macOS runner: `gh run rerun ID --failed`.

**Setup, once (maintainer):** a deploy key that can write to `nur-packages` and nothing else.

```sh
ssh-keygen -t ed25519 -N '' -C 'cantainer release -> nur-packages' -f nur_key
gh repo deploy-key add nur_key.pub -R cantainer/nur-packages --title 'cantainer release' --allow-write
gh secret set NUR_DEPLOY_KEY -R cantainer/cantainer --env release < nur_key
rm nur_key nur_key.pub
```

**`flake.lock`**: on the 1st of each month `flake-lock.yml` proposes a newer Nixpkgs as a pull
request from the `cantainer-bot` App (below). Merge it once `nix` is green.

## One-time setup (done 2026-11-12)

| Where | What |
|---|---|
| GitHub → Settings → Environments → `release` | required reviewer: the maintainer; deployment tags: `v*` |
| crates.io → each crate → Settings → Trusted Publishing (`cant-pack` and `cant-registry`: after their first publish) | GitHub: `cantainer/cantainer`, workflow `release.yml`, environment `release` |
| `release` environment secret `PACKAGE_SIGNING_KEY` | private half of `packaging/signing-key.asc` (armored) |
| `release` environment secret `HOMEBREW_TAP_DEPLOY_KEY` | SSH deploy key with write access to `cantainer/homebrew-tap` |
| `release` environment secret `PACKAGES_DEPLOY_KEY` | SSH deploy key with write access to `cantainer/packages` |
| `release` environment secret `NUR_DEPLOY_KEY` | SSH deploy key with write access to `cantainer/nur-packages` ("Nix User Repository" above) |
| `cantainer/packages` → Settings → Pages | deploy from branch `main`, `/` |
| `ghcr.io/cantainer/cant` → Package settings (after the first release that pushes it) | visibility **public**; linked to `cantainer/cantainer` (the image's source label does this) |
| `release` environment secret `AUR_SSH_KEY` | **not set yet**: AUR registration was closed on 2026-11-12 |

Secrets live on the environment, not the repository, so only approved release runs can read them.

### AUR, once registration reopens

1. Register at <https://aur.archlinux.org/register>.
2. `ssh-keygen -t ed25519 -N '' -C 'cantainer release -> aur' -f aur_key`
3. Paste `aur_key.pub` into the account's **SSH Public Key** field.
4. Add the contents of `aur_key` as the `release` environment secret `AUR_SSH_KEY`, then delete
   both files.
5. Re-run the latest release's `publish` job, or wait for the next release. The first push
   creates the `cantainer-bin` package.

## The package signing key

- Fingerprint `93B1 11A2 5A48 73A3 2AFA  EF6D DEC0 3DB8 3F0D 540B`, RSA 4096 (RHEL 8's `rpm`
  can't verify Ed25519), created 2026-11-12, **expires 2029-11-11**.
- Public half: `packaging/signing-key.asc`, also published at
  <https://cantainer.github.io/packages/signing-key.asc>. The workflow refuses a secret key with
  a different fingerprint (`SIGNING_KEY_FPR` in `release.yml`).
- Private half: the `PACKAGE_SIGNING_KEY` secret and the maintainer's password manager.

**Before it expires** (or if it leaks): extend the expiry with `gpg --quick-set-expire` and
publish the updated public key; users who re-import it keep working. On a leak, generate a new
key, replace `packaging/signing-key.asc`, `SIGNING_KEY_FPR` and the secret, re-sign the
repositories with a release, and announce it in the changelog under **Security**.

## Tools

Packages are built with `dpkg-deb`, `rpmbuild`/`rpmsign`, `apt-ftparchive` and `createrepo_c`
from Ubuntu's archive; no packaging tool is downloaded. To try the packaging locally:

```sh
cargo build --release --target x86_64-unknown-linux-musl
packaging/tarball.sh 0.0.0 x86_64-unknown-linux-musl target/x86_64-unknown-linux-musl/release/cant /tmp/dist
packaging/tarball.sh 0.0.0 aarch64-unknown-linux-musl target/x86_64-unknown-linux-musl/release/cant /tmp/dist  # stand-in
packaging/packages.sh 0.0.0 /tmp/dist
```

## Documentation

Every release publishes its documentation site, `https://cantainer.github.io/cantainer/X.Y.Z/`,
through the `docs` job at the end of `release.yml`, which calls `docs-publish.yml` for the tag
(design/DOCS-SITE.md). The release notes link to it. Pushes to `main` that touch the docs publish
`dev`. `latest` moves only to a stable version at least as high as every published one, so a
prerelease or an older version never takes it; the site's root redirects to `latest`.

The site keeps `dev`, the newest release and the ten before it (`KEEP` in
`scripts/docs/publish.py`; maintainer, 2026-12-29), since GitHub Pages takes 1 GB for a site and
a release adds about 6 MB. Each publish removes what's further back; those addresses, such as
the ones in old release notes, lead to the same page in `latest`. An older version's docs are in
its tag and in `gh-pages`' history.

**Comparison pages, every release:** check Cantainer's column on each page in
`docs/comparisons/` against the release's CHANGELOG (a planned feature that shipped moves to
implemented), and where the other tools are installed (the `cant-ubuntu` VM), run
`COMPARE=1 CANS_DIR=~/cans scripts/docs/check-comparisons.sh CANT` and update the tested
versions (`docs/comparisons/methodology.md`, `design/COMPARISONS.md`). Re-reviewing the other
projects is due every 180 days; `dev/docs.sh check` warns when a page is older.

**Setup, once (maintainer):** Settings → Pages → Source: **GitHub Actions**. Then Settings →
Environments → `github-pages` → Deployment branches and tags: keep `main` and add the tag rule
`v*`, since release docs deploy from the tag's run. Until Pages is on, `docs-publish` still
updates the `gh-pages` branch and its deploy job ends with a warning instead of deploying.

**If the docs job fails,** the release itself is complete; nothing is rolled back. Fix the cause
and re-run the failed `docs` job, or run **docs-publish** by hand:
`gh workflow run docs-publish.yml --ref main -f version=X.Y.Z -f ref=vX.Y.Z`. A run publishes
only that version's directory, so repeating it is safe.

**Correcting an old version** (or updating `latest`'s docs between releases): make a branch
`docs/vX.Y.Z` from the tag `vX.Y.Z`, commit the fix to it (documentation only: `docs/`,
`mkdocs.yml`, `overrides/`, the docs scripts; keep the released CHANGELOG), push it, and run

    gh workflow run docs-publish.yml --ref main -f version=X.Y.Z -f ref=docs/vX.Y.Z

Start the run **from `main`** (`--ref main`, or "Use workflow from: main" in the Actions tab) and
name the branch in the `ref` input: the build job checks out the branch, while the deploy job
runs under `main`. The `github-pages` environment accepts deployments only from `main` and `v*`
tags, so a run started from `docs/vX.Y.Z` itself would build and push `gh-pages`, then fail to
deploy. The workflow refuses a branch that doesn't start from the tag. The branch, the run and
the `gh-pages` commit record the change; ordinary deploys never rewrite old versions. Done
once so far: `docs/v0.0.28` (2026-12-11, the comparison section), run 48765781402.

**Search engines and AI assistants.** Every page has a description, Open Graph tags and a
canonical link to its `latest` copy on `cantainer.pages.dev` (`extra.canonical_root`;
CLOUDFLARE-MIRROR.md, "Search engines"); `dev` and prereleases carry `noindex`; the home page has
Schema.org `SoftwareApplication` data. Each version serves `llms.txt` and `llms-full.txt`
(generated from the pages), and the site's root has `llms.txt` and `sitemap.xml` for `latest`
plus `robots.txt`. A crawler reads `robots.txt` only at a domain's root, so on
`cantainer.github.io/cantainer/` it has no effect until the site has its own domain; the
sitemap reaches search engines through their consoles instead:

1. [Google Search Console](https://search.google.com/search-console): add the URL-prefix
   property `https://cantainer.github.io/cantainer/`, choose the HTML tag method, put its
   `content` value in `mkdocs.yml` as `extra.google_site_verification`, publish (`dev` is
   enough), verify, then submit `https://cantainer.github.io/cantainer/sitemap.xml`.
2. [Bing Webmaster Tools](https://www.bing.com/webmasters): import from Google Search Console,
   or add the site with the meta tag method (`extra.bing_site_verification`) and submit the
   same sitemap.
3. **IndexNow** (Bing, Yandex, Seznam, Naver and the other engines that take part; not
   Google): when a release takes `latest`, `docs-publish.yml`'s deploy job runs
   `scripts/docs/indexnow.py`, which submits the root sitemap's `/latest/` URLs to
   `api.indexnow.org`. The key is `extra.indexnow_key` in `mkdocs.yml` (not a secret: the site
   serves it as `<site_root><key>.txt`, which `publish.py` writes, so it covers every URL under
   `/cantainer/`). A refusal is a warning in the run, never a failure. To submit by hand after
   a correction: `python3 scripts/docs/indexnow.py --sitemap <gh-pages checkout>/sitemap.xml`
   (`--dry-run` prints the request). To change the key, replace `extra.indexnow_key` and
   publish. Submissions show up in Bing Webmaster Tools under IndexNow.

The robots policy (search engines, AI search assistants and AI training crawlers all allowed)
is in `scripts/docs/publish.py` (`ROBOTS`), with how to exclude training crawlers.

**A custom domain** later: set `site_url` and `extra.site_root` in `mkdocs.yml` to it, add a
`CNAME` file at the root of `gh-pages` (or set the domain in Settings → Pages), and publish.

## The Cloudflare mirror

<https://cantainer.pages.dev> copies the documentation and Can Hub (design/CLOUDFLARE-MIRROR.md).
A release needs nothing for it: `mirror-notify.yml` runs after `release` and `docs-publish` and
asks cantainer/cans's `mirror.yml` to update the mirror. If that run fails, the release and
GitHub Pages are unaffected; the mirror keeps serving what it did and tries again.

Without the App's credentials (next section) the mirror follows within the hour instead of at once.

## The cantainer-bot App

`mirror-notify.yml` (the mirror, above) and `flake-lock.yml` (its pull requests) use the GitHub App
cantainer/cans has. Both do without it: the mirror waits for its hourly run, and flake-lock leaves
the new file as an artifact.

**Setup, once (maintainer):** in the App's installation settings (organization → Settings → GitHub
Apps → cantainer-bot → Configure) add `cantainer/cantainer` to its repositories. Then put its id and
key in an environment only `main` may use:

```sh
gh api -X PUT repos/cantainer/cantainer/environments/cantainer-bot --input - <<'JSON'
{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}
JSON
gh api -X POST repos/cantainer/cantainer/environments/cantainer-bot/deployment-branch-policies -f name=main
gh secret set CANTAINER_BOT_APP_ID -R cantainer/cantainer --env cantainer-bot
gh secret set CANTAINER_BOT_PRIVATE_KEY -R cantainer/cantainer --env cantainer-bot < the-app-key.pem
```
