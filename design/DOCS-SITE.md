# Step 6.9: the public documentation site (brief: ~/Downloads/writing-block.md)

## Context

Users learn Cantainer from the README and from design notes written for maintainers. Most of
`docs/` is internal: plans, ADRs and research. The maintainer's brief (2026-12-11) asks for:
- a complete user documentation site on GitHub Pages;
- a versioned snapshot for every release;
- separate docs CI and docs publishing workflows, hooked into `release.yml`;
- reference generated from the code;
- search and AI discoverability (`llms.txt`).

The brief replaces step 6.9's short sketch in PLAN-MCP-CANS.md. It comes before 13.1.

Decided 2026-12-11:
- **Generator: Zensical**, the Material team's successor. It reads `mkdocs.yml` and the same
  Markdown. MkDocs 1.x is frozen, MkDocs 2.0 drops plugins and YAML config, and Material's
  promised fix period has ended.
  - Versions use Zensical's `mike` fork, which they describe as a stopgap until native
    versioning ships.
  - Zensical doesn't run MkDocs plugins, so the CLI reference, `llms.txt` and `robots.txt` come
    from our own scripts.
  - Fallback if the D1 spike fails: MkDocs 1.6 with Material 9.7, pinned. The Markdown and the
    scripts work unchanged with it.
- **Layout: `docs/` becomes the site only.** Internal notes move to `design/` with `git mv`.

Site URL: `https://cantainer.github.io/cantainer/`, with `site_url` in one place so a custom
domain later is a config change. `cantainer.github.io/packages/` (the APT and RPM repos) is a
different repository, so the two don't clash.

## Repository layout after the move

```
mkdocs.yml                      # Zensical reads it
requirements-docs.txt           # hashed pins (uv pip compile --generate-hashes)
docs/                           # the site, nothing else
  index.md  getting-started/  concepts/  guides/  mcp/  agents/  canx/
  reference/ (cli/ generated, not committed)  security/  architecture/  comparisons/
  faq.md  development/  releases/  assets/ (logo.svg, can.jpg, social.jpg)  stylesheets/
overrides/                      # theme template overrides (inside docs/ they'd be published)
design/                         # was docs/: ARCHITECTURE, PLAN-MCP-CANS, AI-CANS, CANS,
                                # NETWORK-ALLOWLIST, MCP-RUNTIMES, RELEASING, VISION, research/
scripts/docs/                   # cli.py, llms.py, check-examples.sh, publish.py (stdlib Python only)
spec/                           # unchanged; the site links to it
.github/workflows/docs-ci.yml, docs-publish.yml
dev/docs.sh                     # serve | build | check, the same commands CI runs
```

Moving the user guides into the new tree:
- `INSTALL.md` → `getting-started/install.md`
- `MANIFEST.md` → `reference/manifest.md`
- `CANFILE.md` → `reference/canfile.md`
- `USING-CANS.md` → `guides/` and `mcp/`
- `AGENTS.md` → `agents/`
- `COMPARISON.md` → `comparisons/`

About 60 files refer to `docs/X.md`: code comments, error messages, packaging READMEs, CLAUDE.md
and workflows. One commit moves the files and rewrites every reference with a script, and a CI
grep fails on any old path. CHANGELOG entries for past releases keep their old text, because
they are history.

**User-visible strings:** error messages and the npm and PyPI READMEs that point at
`docs/INSTALL.md` and similar files will point at the new GitHub paths. Once the site is live,
they switch to site URLs on `latest`.

## Stages (each: commits pushed, CI green, `dev/check.sh` when Rust changes)

### D1: tooling spike and skeleton
1. Pin Zensical and the mike fork in `requirements-docs.txt`. Verify the package names and
   versions on PyPI first.
2. Write `mkdocs.yml` with:
   - the theme in the can's colors, the logo and favicon from `misc/can.png`, light and dark;
   - search, code copy, Mermaid, admonitions, breadcrumbs, previous and next links;
   - `repo_url` and `edit_uri`;
   - the version selector.
3. Write `dev/docs.sh`.
4. Check each item the brief requires against Zensical's actual output, and write down what is
   missing:
   - the sitemap;
   - canonical links;
   - the version banner for `dev` and for old versions;
   - `pymdownx.snippets`, to include CHANGELOG.md and spec pages without copying them.

**Found in D1 (2026-12-11):** `--strict` fails on missing pages and anchors, so internal
links need no separate checker. mike builds the *working tree*, not the commit: an
uncommitted edit lands in the version being deployed, so `publish.py` refuses a dirty tree
and checks each deployed version names the version it was built for. The mike fork can't be
hash-pinned (a git URL), so it is pinned by commit in `requirements-mike.txt` and installed
`--no-deps`; its dependencies are hashed in `requirements-docs.txt`.

**Exit:** a local build of three placeholder pages with all of those working, two versions
published by mike into a local `gh-pages`, and the selector switching between them. If
versioning, search or snippets fail, stop and report, then use the fallback.

### D2: the move
- `git mv` the internal notes to `design/` and the user docs into the new tree.
- Rewrite the references and add the CI grep for old paths.
- Update CLAUDE.md, CONTRIBUTING.md and the path comments in code.
- Run `dev/check.sh`, because error strings change and tests may assert on them.

### D3: generated reference and docs CI
- **CLI reference:** `scripts/docs/cli.py` runs a given `cant` binary:
  - It walks `cant --help` and each subcommand's `--help`, using the "Commands:" sections
    clap prints. It writes one page per command into `docs/reference/cli/`, plus `cli.json`
    (the commands, arguments and flags as clap prints them).
  - It does the same for `canx`. Hidden commands such as `netjoin` and `man` stay out,
    because clap leaves them out of help.
  - The pages are built at build time from the exact binary and never committed, so they can't
    go stale:
    - For a release, the binary is that release's own tarball, checked against the signed
      SHA256SUMS.
    - For `dev` and pull requests, it is `cargo build -p cantainer`.
  - Exit codes, environment variables and file locations (`policy.toml`, `approve/`, the store)
    don't appear in clap's help. They get a hand-written reference page, checked against the
    code.
- **Manifest examples:** every complete manifest in the docs is marked with an attribute. CI
  extracts each one and loads it with the real parser. The command is `cant show ./x.toml`, to
  confirm in D3; if that doesn't work, a small test in `cant-manifest` reads them.
- **No JSON schema yet.** None exists, and adding `schemars` to the manifest crate is a runtime
  dependency. It goes to the follow-ups for a decision.
- **`docs-ci.yml`:**
  - Triggers: pull requests and pushes touching `docs/**`, `mkdocs.yml`, `requirements-docs.txt`,
    `scripts/docs/**`, `crates/cantainer/src/**` (the CLI), `crates/cant-manifest/**`,
    `spec/**`, `README.md`, and its own workflow; plus manual runs.
  - Steps:
    1. pinned dependencies;
    2. `cargo build` with rust-cache;
    3. generate the reference;
    4. `zensical build --strict`;
    5. check internal links and assets (lychee offline over the built site);
    6. check the manifest examples;
    7. grep for old paths;
    8. upload the built site as a preview artifact.
  - A separate weekly job checks external links, so an outage at another site doesn't fail
    pull requests.
  - Permissions: `contents: read` only, no secrets, and actions pinned by SHA as in `ci.yml`.

### D4: the content
This is the largest stage. Each page is written against the code and tests, not the old docs.
- **Home:** what it is, what a cant and a can are, a quickstart that works on the documented
  release, and maturity and limits ("experimental", not audited).
- **Getting started:**
  - requirements: kernel, Landlock ABI 3 minimum, architectures, `cant check`;
  - install by each channel, with the Ubuntu AppArmor note;
  - a tutorial from the first denial to the first powerbox grant, the first can, inspect and
    approve;
  - update, uninstall, troubleshooting (`cant check` messages).
- **Concepts:**
  - executable-level isolation;
  - cants and cans, manifests, the powerbox, attenuation;
  - store and identity, signing and approval;
  - filesystem, network (what is enforced where), environment, the CPU facts.
- **Guides:** only workflows that work today. Each one is checked by hand in the VM, and its
  commands are kept in `scripts/docs/check-examples.sh`, which the CI sandbox job runs.
  Unsupported things are written as limitations.
- **Reference:** CLI (generated), manifest, Canfile, the can format (links to `spec/`),
  environment variables, exit codes, files and paths.
- **MCP:** why, packaging a server, running one, client setup, secrets, updates, limits.
  - Claude Code's setup is verified by hand.
  - Cursor, VS Code and Claude Desktop setups follow their published docs, and the page says
    so, unless the maintainer tests them.
- **Agents:** from AGENTS.md, including what sandboxing doesn't solve: prompt injection and
  model output.
- **canx, npm, PyPI:** how `cant`, `canx`, `npx` and `uvx` differ.
- **Security:** from SECURITY.md, split into:
  - what the kernel enforces;
  - what `cant` enforces;
  - what depends on configuration or the kernel;
  - what is not protected;
  - whether it fails open or closed.

  The root SECURITY.md keeps the reporting policy and links to the site.
- **Architecture:** a user-level overview with Mermaid diagrams (run lifecycle, pack and pull,
  verification, store). It links to `design/ARCHITECTURE.md` for the decisions.
- **Comparisons:** Docker and Podman, bubblewrap, Firejail, Anthropic sandbox-runtime, Nix and
  Guix, npx and uvx, MCP-specific sandboxes. Each draws on upstream docs, cites them, and says
  where the other tool fits better.
- **FAQ** with the brief's questions.
- **Development:** setup, the VM, tests, coverage, contributing cans and docs, local preview.
- **Releases:** the CHANGELOG through snippets, a roadmap from VISION.md kept apart from what
  ships.
- **The README** shrinks to the pitch, install, the demo, links and the jokes it must keep.
- **Defects** found while writing are listed in `design/PLAN-MCP-CANS.md`'s Backlog. Runtime
  code doesn't change in this stage.

### D5: versioned publishing and the release hook
- **`docs-publish.yml`:** a reusable workflow (`workflow_call`) that can also be run by hand
  (`workflow_dispatch`).
  - Inputs:
    - `version` (`dev` or X.Y.Z);
    - `ref` (the tag, `main`, or a `docs/vX.Y.Z` correction branch);
    - `source`: the release tarball, or a build.
  - Concurrency: group `docs-pages`, never cancelled.
  - Steps:
    1. Check that the tag `vX.Y.Z` exists and that `ref` resolves to it. A correction branch
       must start from the tag.
    2. Check out `ref` and install that ref's pinned dependencies.
    3. Generate the reference and build strictly.
    4. `mike deploy` into `gh-pages`, writing only that version's directory.
  - Aliases (`scripts/docs/publish.py`):
    - `latest` moves only if X.Y.Z is the highest stable version in `versions.json`;
    - a prerelease (a version with `-`) gets no alias;
    - `dev` is only ever written from `main`.
  - Deploy: upload `gh-pages`' tree as the Pages artifact and run `actions/deploy-pages`
    (Pages source "GitHub Actions", environment `github-pages`). Then `curl` the version's URL
    and `versions.json` to confirm.
  - A rerun rewrites the same directory with the same content, so it is idempotent.
  - Historical fixes: a `docs/vX.Y.Z` branch from the tag plus a manual run, started from `main`
    with the branch as `ref` (the `github-pages` environment deploys only from `main` and `v*`). It is auditable
    through the run, the branch and the `gh-pages` commit, and the alias rule still applies.
- **Hooking into `release.yml`:**
  - The `verify` job runs a strict docs build before approval.
  - A new `docs` job after `publish` calls `docs-publish.yml` through `uses:` with the tag.
    This is a direct call, because events created with `GITHUB_TOKEN` start no other workflows.
  - A failure shows as its own red job, and re-running it or running `docs-publish` by hand
    retries it. Nothing is rolled back.
  - The release notes get "Documentation for this release: …/X.Y.Z/" from
    `dev/changelog-section.sh`'s caller.
  - RELEASING.md gets the recovery steps.
- **`main`:** pushes to `main` that touch the docs publish `dev`, which carries an "unreleased"
  banner.
- **First versions:**
  - `dev` as soon as Pages is enabled;
  - 0.0.28 is the first release with docs;
  - `latest` is unset until then, and the root redirects to `dev`.
- **Lifecycle tests:**
  - Locally: `publish.py` and mike against a scratch git repository. The cases:
    - two versions (the second keeps the first and moves `latest`);
    - a prerelease;
    - a `dev` update;
    - a backfill of an older version (`latest` stays);
    - a repeat;
    - a failed build (nothing pushed);
    - a concurrent run (simulated with the lock).
  - End to end on Actions in a throwaway repository: this needs the maintainer's OK to create
    one. Otherwise it is checked on the first real `dev` deploy and the 0.0.28 release.

### D6: discoverability
- **Page metadata:** each page has a `description` in its front matter, which becomes the meta
  description: 25-160 characters (Bing's site scan flags others; search engines show about
  160), checked by `dev/docs.sh check` (scripts/docs/check-descriptions.py). The CLI
  reference's come from the help text, cut to its first sentence by scripts/docs/cli.py. The
  site's root is a redirect page of our own (publish.py) with a canonical link to `latest/`;
  Bing reports it as "an alternate version", which is intended. Open Graph tags and `banner.png` go in `overrides/main.html`, with JSON-LD for
  `SoftwareApplication` (Linux, MIT/Apache-2.0, the repository and download URLs) and
  `Organization`.
- **Indexing:**
  - Canonical links point at the `latest` page.
  - The sitemap lists only `latest`.
  - `dev` and old versions carry `noindex` but stay reachable.
- **Root files** written by `publish.py`:
  - `robots.txt`: allow search engines and AI search and retrieval crawlers (OAI-SearchBot,
    Claude-SearchBot, PerplexityBot and others), with the training-crawler policy left for the
    maintainer to choose and documented;
  - `llms.txt`, pointing at `latest`.
- **`llms.txt` and `llms-full.txt`:** `scripts/docs/llms.py` builds them from the `mkdocs.yml`
  navigation and the page sources (including the generated CLI pages) for each version. The
  Markdown sources are also served next to the pages.
- **Question-shaped pages,** inside guides rather than separate landing pages: MCP servers
  without Docker, restricting agent tools, sandboxing Linux executables, OCI distribution,
  alternatives to `npx` and `uvx`.
- **Search consoles:** steps for Google Search Console and Bing Webmaster Tools, with
  verification as an optional `mkdocs.yml` value and no secrets.

### D7: final check and report
- The brief's acceptance list, one item at a time.
- Mobile and desktop checked in Chrome.
- The report covers:
  - what was built;
  - the file list;
  - versioning, CI and release;
  - local commands;
  - test results and limits;
  - the settings the maintainer has to change: Pages source = GitHub Actions, the
    `github-pages` environment rules allowing the `v*` tags and `main`, and the search
    consoles.
- **Process rules:** CLAUDE.md "Quality bar" and CONTRIBUTING.md say a user-visible change isn't
  done until its docs are, and pull request checks include docs CI.

## Critical files
- New:
  - `mkdocs.yml`, `requirements-docs.txt`, `docs/**`, `scripts/docs/*`, `dev/docs.sh`;
  - `.github/workflows/docs-ci.yml`, `.github/workflows/docs-publish.yml`.
- Changed:
  - `.github/workflows/release.yml` (verify step and `docs` job);
  - `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CLAUDE.md`;
  - `design/RELEASING.md`, `design/PLAN-MCP-CANS.md` (6.9 → this plan);
  - path strings in `crates/**` and `packaging/**`.
- Reused:
  - `misc/can.png` and `misc/banner.png`;
  - `dev/changelog-section.sh`;
  - the tarball and SHA256SUMS checks in `release.yml`;
  - the pinned-action style of `ci.yml`.

## Verification
- `dev/docs.sh check` locally and in CI: strict build, links, examples, old-path grep.
- `dev/check.sh` and full CI for D2, which touches Rust strings.
- The example commands run in the VM and in the CI sandbox job.
- The local lifecycle tests in D5. The first real `dev` deploy is checked by `curl` and in a
  browser.
- No release, no package publishing, and no repository settings changed without the
  maintainer's OK. The first versioned docs ship with 0.0.28, when the maintainer asks for that
  release.

## Follow-ups (not in this step)
- A JSON schema for manifests (`schemars` in `cant-manifest`, behind a feature).
- A custom domain.
- Zensical's native versioning when it ships, replacing the mike fork.
- Social cards per page.
- Backfilling 0.0.27 from a `docs/v0.0.27` branch, if wanted.
