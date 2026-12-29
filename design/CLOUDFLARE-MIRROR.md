# The Cloudflare Pages mirror: documentation and Can Hub as one site

Maintainer's brief, 2026-12-29. The Pages project `cantainer` (Direct Upload, production branch
`main`) serves <https://cantainer.pages.dev>:

| Path | What | Where it comes from |
|---|---|---|
| `/` | landing page, `robots.txt`, `llms.txt`, `sitemap.xml`, `mirror.json` | `mirror/` in cantainer/cans |
| `/docs/` | the versioned documentation, `/docs/latest/`, `/docs/X.Y.Z/`, `/docs/dev/` | this repository's `gh-pages` branch |
| `/cans/` | Can Hub | the Pages artifact of `hub.yml`'s last successful deployment |

GitHub Pages stays the primary copy of both, with every URL and workflow as it was.

## How it works

`mirror.yml` in cantainer/cans, with `mirror/mirror.py` and `mirror/deploy.py`:

1. **State.** The commit of `gh-pages`, the artifact (id and digest) of the newest successful
   `github-pages` deployment, and a digest of the mirror's own files. They decide the whole
   site. The live site's `mirror.json` holds the state it was made from: equal means nothing to
   do.
2. **Assemble.** Both sites are copied into one tree. Only HTML changes: links to
   `cantainer.github.io/cantainer/` and `/cans/` become `/docs/` and `/cans/`, including the
   404 pages' own paths. Visible text, scripts (Can Hub's Content-Security-Policy hashes cover
   them), the signed `index.json` and its bundle, `versions.json`, feeds and search indexes are
   untouched. mike's `latest` symbolic link becomes a copy.
3. **Check,** offline: every internal link of the landing page, `latest`, `dev` and Can Hub;
   canonical URLs; sitemaps; Cloudflare's limits; every version in `versions.json` there; the
   catalog's cosign signature.
4. **Deploy** with Wrangler, pinned with its dependencies by a lockfile, three tries.
5. **Verify, live:** the site serves this `mirror.json`; all of Can Hub, `latest` and `dev` and
   each version's home page answer with the bytes deployed; missing pages answer 404; the
   catalog's signature verifies on the bytes served.
6. **Roll back** to the deployment that was live before, if step 5 fails for any reason, and
   check that it's live again. The run fails either way, so it's seen.

**One site can't remove the other.** Cloudflare replaces a site whole, so every deployment is
made from both sources, and one that can't be read stops it. A site that lost a documentation
version, or more than a fifth of the cans, is refused unless `allow_shrink` says it's meant.

**Triggers.** After every `hub` and `build` run on cans's main (`workflow_run`), after
`docs-publish` and `release` here (`mirror-notify.yml` sends `repository_dispatch`), hourly, and
by hand. Deployments run one at a time; of several waiting, GitHub keeps the newest, which reads
what's published when it starts, so none is lost.

## Decisions

- **The workflow lives in cantainer/cans.** Its artifact is there and needs no token from
  another repository; `gh-pages` is public and a plain `git fetch`. The other way round, this
  repository's workflows would need a credential for cans's artifacts. Rejected: a reusable
  workflow called from both, because `concurrency` doesn't reach across repositories, so an
  older documentation could land on a newer one.
- **`gh-pages` and not the documentation's Pages artifact:** the artifact lasts a day, and the
  branch is what it's made from. Can Hub has no such branch, so its artifact is kept 90 days
  (`hub.yml`, `retention-days`); the hub is published at least weekly.
- **The dispatch is a shortcut, not a dependency.** It uses the `cantainer-bot` App, which can
  write to cans, so its key gets an environment only `main` may use. Without the key the hourly
  run does the same within the hour.
- **No separate preview deployment first.** Pull requests run the same live checks against
  Wrangler's local emulator, the offline checks come before the upload, and a rollback takes
  seconds.
- **Direct Upload uses no Pages builds.** The free plan's 500 builds a month are for sites
  Cloudflare builds; its documentation doesn't say outright that uploads never count. Unchanged
  states deploy nothing, which keeps the number low in any case.

## Search engines

`canonical` in `mirror/mirror.toml` says which copy is primary. With `"github"` (now), each page
keeps the canonical link it was built with, to GitHub Pages. Pages aren't `noindex` as well: a
page that says both "index that one" and "don't index me" gives two different signals.

`/sitemap.xml` is an index of three sitemaps: the landing page's, `/docs/sitemap.xml` (`latest`)
and `/cans/sitemap.xml`. All list the mirror's own URLs (maintainer, 2026-12-29), since a search
console takes no other site's. While the canonical links name GitHub Pages, the consoles will
report most of these pages as alternates of a canonical page elsewhere: expected, not an error.
IndexNow hears of the same pages when a deployment adds or changes them, with the mirror's own
key.

### Changing the primary site

1. In one sitting: `canonical = "cloudflare"` in `mirror.toml`, and on the GitHub Pages side
   the same canonical URLs (`extra.site_root` in `mkdocs.yml`; Can Hub's canonical links and
   sitemap, `ci/hub.py` and `ci/hub_check.py`). Old documentation versions keep their old
   canonical links on GitHub Pages until they're republished; the mirror rewrites them all.
2. Extend `mirror.py`'s rewriting to the new form: once the sources name `cantainer.pages.dev`
   themselves, its checks refuse what they don't expect, so this can't pass unnoticed.
3. Add the new site to the search consoles and to IndexNow, whose keys cover one host each.

The catalog's address in `cant` (`https://cantainer.github.io/cans/index.json`) isn't part of
this, and neither are the predicate types under `cantainer.github.io/cantainer/spec/`, which are
names, not links.

## Growth

Cloudflare's free plan takes 20,000 files of at most 25 MiB each. On 2026-12-29 the site has
3,674 files: 34 documentation versions of about 110 files, and 252 files for 35 cans.

- **Cans:** about 7 files each, so 500 cans take about 3,500. Can Hub's largest file is its
  search index, 0.7 MB for 35 cans; at that rate the 25 MiB limit is over 1,000 cans away. The
  check warns at 80%.
- **Documentation:** GitHub Pages keeps the newest release and the ten before it (RELEASING.md,
  "Documentation"), so the documentation stays at about 1,400 files. Before that was decided
  (2026-12-29) it grew by 110 files a release; if it ever passes 19,000 files again, the oldest
  versions here redirect to GitHub Pages instead.
- **Retired versions** leave the mirror with the next deployment. Losing versions is otherwise a
  reason to refuse one: only releases older than all that remain may go, and at least ten must
  remain. Their addresses lead to `latest`, by the documentation's own `404.html`.

## Security

- The Cloudflare token can edit every Pages project of the account and nothing else; Cloudflare
  has no narrower permission. It's in cans's `cloudflare-pages` environment (only `main`), and
  only the steps that upload or roll back see it.
- Pull requests run without credentials and never deploy.
- The mirror adds no trust: `cant` checks the catalog's and each can's signature wherever the
  bytes come from. Whoever holds the token could change the pages, as could Cloudflare; they
  can't sign a catalog.

## Setup

In cantainer/cans's README, "The Cloudflare mirror" (Cloudflare's token), and RELEASING.md, "The
Cloudflare mirror" (the App's key here, optional).
