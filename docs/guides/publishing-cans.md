---
description: >-
  Publish your own cans and a signed catalog of them: Canfiles, a workflow that builds, pushes
  and signs, and cant catalog build and check.
---

# Publishing cans

Anyone can publish cans: a registry for the cans, and a static JSON **catalog** of them that
people add to their `cant` with [`cant source add`](using-cans.md#other-catalogs). No service
and no account with Cantainer: GitHub's container registry and Pages are enough, and both are
free for public repositories.

The quickest start is the template,
[arieradle/cans-template](https://github.com/arieradle/cans-template): *Use this template*,
replace its one recipe with yours, and push. The rest of this page explains what it does.

## What you publish

| What | Where | Signed by |
|---|---|---|
| Each can, for every platform | `ghcr.io/OWNER/NAME:VERSION`, plus `:latest` | your workflow, keyless |
| The catalog | `https://OWNER.github.io/REPO/index.json` | the same workflow, keyless |
| The catalog's signature | the same URL plus `.sigstore.json` | (it is the signature) |

## 1. A recipe for each can

A can is built from a [Canfile](../reference/canfile.md): what it's made from (an npm or PyPI
package, or a release archive or file), how to start it, and what it may do. Its `[about]`
table is what the catalog shows people (a display name with `title`, category, keywords,
homepage, and with `[about.env]` what each variable it receives is for and whether it's
required), never part of the can's label.

```toml
canfile_version = 0
name = "jq"
version = "1.8.2"
description = "Command-line JSON processor: reads only the files it is given, no network"

[about]
category = "developer-tools"
keywords = ["json", "query", "cli"]
homepage = "https://jqlang.org/"

[build]
runtime = "binary"
url = "https://github.com/jqlang/jq/releases/download/jq-{version}/jq-linux-{arch}"
arch = { amd64 = "amd64", arm64 = "arm64" }
checksums = "https://github.com/jqlang/jq/releases/download/jq-{version}/sha256sum.txt"
run = "jq"
spdx = "MIT"
license = "https://raw.githubusercontent.com/jqlang/jq/jq-1.8.2/COPYING"
source_url = "https://github.com/jqlang/jq/releases/download/jq-{version}/jq-{version}.tar.gz"

[args]
operands = "r"

[capabilities]
network = false

[build.darwin]
url = "https://github.com/jqlang/jq/releases/download/jq-{version}/jq-macos-{arch}"
```

Lock it on your machine, `cant build --lock recipes/jq/Canfile`, and commit the Canfile with
its lock: CI builds only from what the lock pins. Try the can with
`cant build recipes/jq/Canfile -o jq.can` and `cant run ./jq.can --version`.

## 2. Build, push and sign, in your own workflow

On each push to `main`, the template's `publish.yml`:

1. builds each recipe on a Linux runner of each architecture (`cant build`), and for macOS
   with `cant build --platform darwin/arm64` where the Canfile has `[build.darwin]`;
2. joins the builds into one can (`cant merge`) and pushes it
   (`cant push … ghcr.io/OWNER/NAME:VERSION --tag latest`, with the workflow's `GITHUB_TOKEN`
   as `CANT_REGISTRY_USER`/`CANT_REGISTRY_TOKEN`);
3. signs it by digest, keyless: `cosign sign --yes ghcr.io/OWNER/NAME@sha256:…`.

**Sign in your own workflow file, not a shared reusable workflow.** A keyless signature names
the workflow file that ran the job (Fulcio's `job_workflow_ref`), so cans signed in someone
else's reusable workflow would all name that workflow, and your users couldn't tell your cans
from anyone else's. Your signer is then
`https://github.com/OWNER/REPO/.github/workflows/publish.yml@refs/heads/main`.

After the first run, make each package public (the package's settings, *Change visibility*),
so anyone can pull it without a token.

## 3. Make the catalog

```sh
cant catalog build --name "Example cans" --namespace ghcr.io/OWNER \
  --url https://OWNER.github.io/REPO/ -o site/index.json recipes/*/Canfile
```

For each Canfile, `cant catalog build` pulls `NAMESPACE/NAME:VERSION` again, its signature
checked against **your** trust policy, so the job needs a rule for its own cans in
`~/.config/cantainer/policy.toml`:

```toml
[[trust]]
match    = "ghcr.io/OWNER/*"
identity = "https://github.com/OWNER/REPO/.github/workflows/publish.yml@refs/heads/main"
issuer   = "https://token.actions.githubusercontent.com"
```

What people search by comes from the Canfile: the description, `[about]`, the upstream
package. What the catalog says a can may do, who signed it, its digests, platforms, sizes,
moving tags and SBOM counts come from the can it pulled and from the registry, never from the
Canfile. The file is checked as a reader would check it before it's written, so a catalog
`cant` makes is one `cant` reads ([the format](../reference/catalog-format.md)).

## 4. Sign the catalog

The catalog is signed as Cantainer's is: a keyless attestation over the file, predicate type
`https://cantainer.github.io/cantainer/spec/catalog/v1`, its bundle beside it.

```sh
jq '{catalog_version, generated}' site/index.json > predicate.json
cosign attest-blob --yes --type https://cantainer.github.io/cantainer/spec/catalog/v1 \
  --predicate predicate.json --bundle site/index.json.sigstore.json site/index.json
```

## 5. Check it

```sh
cant catalog check site/index.json --identity "$IDENTITY" --pull
```

It checks what `cant source add` will: the signature names `--identity`, the file keeps the
format's rules, and its namespace isn't Cantainer's. It lists cans named like one of
Cantainer's (`server-memorry`: users are warned about those). With `--pull`, it pulls each can
and compares its label, digest and signer with what the catalog says. It exits 1 when
anything is wrong, so run it before publishing. It takes a URL too, to check what's live.

## 6. Publish it

Upload `site/` (with `index.json` and `index.json.sigstore.json`) to GitHub Pages
(`actions/upload-pages-artifact` and `actions/deploy-pages`; in the repository's settings,
*Pages → Source: GitHub Actions*). Any HTTPS host works: the catalog is a static file.

## What your users do

Tell them the catalog's URL and your workflow's identity, from your README rather than the
catalog itself:

```sh
cant source add OWNER https://OWNER.github.io/REPO/index.json \
  --identity https://github.com/OWNER/REPO/.github/workflows/publish.yml@refs/heads/main
cant search --source OWNER
```

and the trust rule from step 3, which `cant source add` prints for them but never writes.
Then `canx OWNER/NAME` pulls the can, checks its signature, asks them to approve what it may do,
and runs it.

## Being listed on Can Hub

[Can Hub](https://cantainer.github.io/cans/) lists other publishers' catalogs in its
[Community](https://cantainer.github.io/cans/community/) section, apart from Cantainer's own
cans. Each of your cans gets a page under your source's name (`OWNER/NAME`), with a
"community" badge, your signer, the full reference and the commands and trust rule above;
Can Hub's search finds them after Cantainer's own. Short names stay Cantainer's.

1. Publish and check the catalog (steps 1-6).
2. Open a pull request to [cantainer/cans](https://github.com/cantainer/cans) adding one
   `[[source]]` table to `hub/community.toml`:

   ```toml
   [[source]]
   name = "OWNER"
   catalog = "https://OWNER.github.io/REPO/index.json"
   namespace = "ghcr.io/OWNER"
   identity = "https://github.com/OWNER/REPO/.github/workflows/publish.yml@refs/heads/main"
   ```

3. Its `community` check adds the catalog as `cant source add` would and runs
   `cant catalog check --pull` with that identity and namespace. The job summary shows what
   would be listed; a maintainer merges.

Can Hub never takes the catalog's word for what a can does: each deploy pulls every listed can
against your signer, and its page shows what the pulled can's label says. A catalog or can that
doesn't check out then is left out of that deploy, never shown wrong.
