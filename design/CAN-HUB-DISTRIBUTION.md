# Can Hub: external distribution checklist (Phase 17, 17.8)

Status: written 2026-12-20. **Nothing here has been sent.** Every external PR, issue, listing or
post needs the maintainer's OK, item by item. Plan: [CAN-HUB-GROWTH.md](CAN-HUB-GROWTH.md).

Rules quoted below were read on 2026-12-20. Read them again before acting on an item.

## Ground rules

- A can is **our build of someone else's program**. A listing or a PR must never suggest that the
  upstream project publishes, reviews or endorses it. Say "a sandboxed build of X by Cantainer"
  and link to the upstream project.
- Claims stay factual: the can's label, its signature, the scans it has. Never "safe" or
  "secure". A confined server can still misuse what it's granted, such as a token or a directory.
- No counts in listings or posts. Link to Can Hub, which counts.
- One listing per place. The MCP registry moderation policy calls "the same server being
  submitted multiple times under different names" spam.

## 1. Upstream README sections, one PR per project, each with the maintainer's OK

Each can's page on Can Hub has a fold-out, **Add a badge to your README**, with Markdown and HTML
snippets. An upstream PR adds a short section that the maintainer of that project can accept or
decline.

```markdown
### Run it sandboxed

[![Sandboxed with Cantainer](https://cantainer.github.io/cans/NAME/badge.svg)](https://cantainer.github.io/cans/NAME/)

[Cantainer](https://cantainer.github.io/cantainer/latest/) runs this server with only the files,
network hosts and environment variables its label declares (Linux, and macOS on Apple silicon):

    cant approve NAME
    claude mcp add --transport stdio NAME -- canx NAME

The can is built from this project's release by [cantainer/cans](https://github.com/cantainer/cans)
and signed by that build; it isn't published by this project.
```

PR text:
- what the section adds (one badge and two commands);
- that the build is ours and is reproducible from the recipe;
- what the label grants, copied from the can's page;
- that we'll take the section out if they'd rather not have it.

Candidates, best first. Pick them from Can Hub's catalog rather than this list:
1. servers whose label is narrow and easy to explain: no network, or named hosts only;
2. projects whose README already discusses running the server safely.

Before a PR, check the project's CONTRIBUTING rules and whether it accepts third-party
installation sections. Some projects refuse them.

| Project | Can | Status |
|---|---|---|
| (filled as the maintainer approves each) | | |

## 2. MCP directories

| Directory | How to submit (2026-12-20) | Fit for cans | Status |
|---|---|---|---|
| Official MCP Registry ([repo](https://github.com/modelcontextprotocol/registry)) | Not by PR. Use the `mcp-publisher` CLI with a namespace we own (`io.github.cantainer/…` through GitHub login). `registryType: "oci"` accepts `ghcr.io`. Ownership is shown by the image annotation `io.modelcontextprotocol.server.name`, which must equal the `server.json` name ([package types](https://github.com/modelcontextprotocol/registry/blob/main/docs/modelcontextprotocol-io/package-types.mdx)). | Unclear. A can isn't a Docker image, so the registry's checks may not read our OCI artifacts. A listing would be "io.github.cantainer/NAME", a repackaging that the moderation policy doesn't address. Needs a spike against a real can before any decision. | not started; decision: maintainer |
| [punkpeye/awesome-mcp-servers](https://github.com/punkpeye/awesome-mcp-servers/blob/main/CONTRIBUTING.md) | PR to README.md: name linked to its repository, a short description, its category, alphabetical order. A backlink to the server's Glama listing is required. It is "for servers with a public GitHub repository". | As a tool that runs servers (Cantainer itself), not as server entries: the servers are already listed under their own repositories. | not started |
| [Glama](https://glama.ai/mcp/servers) | "Add Server" on the site; the process isn't described publicly. | Cantainer as a project, if it has a category for runners or tools. | not started; read the flow first |
| [PulseMCP](https://www.pulsemcp.com/submit) | Paused: "not accepting new MCP server or client submissions". It will pick up the Official Registry. | Through the registry only. | blocked |
| [mcp.so](https://mcp.so/submit) | A GitHub repository URL; paid tiers ($69/$99); the page contradicts itself on whether there is review. | Paid listings are a maintainer decision; not recommended. | not started |

## 3. Search engines and metadata

- [x] Search Console and Bing verified for `/cans/`; sitemap submitted (maintainer, 2026-12-20).
- [x] IndexNow after each hub deploy for new and changed pages (cans#61).
- [x] After the Phase 17 topic pages deploy: check that the sitemap lists them, and
      request indexing of the home page and the topic pages in Search Console (maintainer,
      2026-12-23).
- [x] cans repository description, homepage and topics (17.2, cans#63).
- [x] Org profile README and org URL (17.1, 2026-12-20).
- [ ] Check Google's Rich Results Test on a can page and a topic page after deploy.

## 4. Package registries (released in 0.0.50, 2026-12-23)

- [x] npm `@cantainer/canx`: homepage → the docs; keywords `mcp-server` and
      `model-context-protocol`; README links to Can Hub.
- [x] PyPI `canx`: `Project-URL: Can Hub`, the same keywords, the README link.
- [x] crates.io and docs.rs: the crate README is the repository README, which links to Can Hub.

## 5. Announcements (the maintainer decides each)

- [ ] A Show HN: "Cantainer: run MCP servers with only the files and hosts they declare". Link
      to the docs, not to the hub; one post.
- [ ] A post in the MCP community discussions (modelcontextprotocol GitHub discussions) on
      sandboxing stdio servers, if the maintainer wants one.
- [ ] Blog or article: none yet; would live outside the docs.
