//! `cant search` and `cant info` (also `canx search`, `canx info`): finding cans in Can Hub's
//! catalog and the user's other sources (design/CAN-HUB-CLI.md, design/CAN-HUB-SOURCES.md,
//! spec/catalog-format.md).
//!
//! Everything a catalog says is a claim. Cantainer's cans are named by their short names,
//! another source's as `SOURCE/NAME`; one whose name is close to an official can's is flagged
//! as a lookalike. Search ranks the way Can Hub's own search does
//! (cans `hub/src/assets/hub.js`), so the site and the terminal list the same cans in the
//! same order. `info` compares the claims with the can itself when it is in the store, or
//! after `--verify` pulls it.

use std::time::SystemTime;

use cant_policy::{Net, Rights};
use cant_registry::catalog::{Entry, Loaded};
use serde_json::{Value, json};

pub(crate) use crate::Network;

/// What to look for.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Lowercased; every one must match.
    pub words: Vec<String>,
    pub category: Option<String>,
    pub network: Option<Network>,
    pub platform: Option<String>,
    /// Only this source's cans.
    pub source: Option<String>,
}

/// A can as one catalog lists it.
#[derive(Debug, Clone, Copy)]
pub struct Hit<'a> {
    pub loaded: &'a Loaded,
    pub entry: &'a Entry,
    /// The official can whose name this one's is, or is one edit from, when it is another
    /// source's.
    pub lookalike: Option<&'a str>,
}

impl Hit<'_> {
    /// Whether it is in Cantainer's own catalog.
    pub fn official(&self) -> bool {
        self.loaded.source == crate::sources::OFFICIAL
    }

    /// How the command line names it: `foo` for Cantainer's, `SOURCE/foo` for another's.
    pub fn shown(&self) -> String {
        if self.official() {
            self.entry.name.clone()
        } else {
            format!("{}/{}", self.loaded.source, self.entry.name)
        }
    }

    /// Its full reference at its newest version.
    pub fn reference(&self) -> String {
        self.entry
            .reference(&self.loaded.catalog, &self.entry.latest)
    }
}

/// Every can of every catalog in `all`, another source's checked against the official names.
pub fn hits(all: &[Loaded]) -> Vec<Hit<'_>> {
    let official: Vec<&str> = all
        .iter()
        .filter(|l| l.source == crate::sources::OFFICIAL)
        .flat_map(|l| l.catalog.cans.iter().map(|e| e.name.as_str()))
        .collect();
    all.iter()
        .flat_map(|loaded| {
            let mine = loaded.source == crate::sources::OFFICIAL;
            let official = &official;
            loaded.catalog.cans.iter().map(move |entry| Hit {
                loaded,
                entry,
                lookalike: (!mine)
                    .then(|| {
                        cant_registry::catalog::lookalike(&entry.name, official.iter().copied())
                    })
                    .flatten(),
            })
        })
        .collect()
}

/// The can `name` names: `NAME` (Cantainer's), `SOURCE/NAME`, or a full reference in a
/// catalog's namespace (any tag or digest).
pub fn find<'a>(all: &'a [Loaded], name: &str) -> Option<Hit<'a>> {
    let repo = cant_registry::is_reference(name).then(|| repository(name));
    hits(all).into_iter().find(|h| match repo {
        Some(r) => format!("{}/{}", h.loaded.catalog.publisher.namespace, h.entry.name) == r,
        None => h.shown() == name,
    })
}

/// A reference without its tag or digest.
fn repository(r: &str) -> &str {
    let r = r.split_once('@').map_or(r, |(x, _)| x);
    match r.rfind(':') {
        Some(i) if !r[i..].contains('/') => &r[..i],
        _ => r,
    }
}

/// The network a can claims: `none`, `hosts`, `any`, or `unknown` when its rights can't be read.
pub fn network_of(e: &Entry) -> &'static str {
    match e.rights.as_ref().map(|r| &r.network) {
        None => "unknown",
        Some(Net::None) => "none",
        Some(Net::Hosts { .. }) => "hosts",
        Some(Net::Any) => "any",
    }
}

/// What people also call a can, and what it may reach: its npm or PyPI package, its homepage,
/// its hosts (hub.js `facts().also`).
fn also(e: &Entry) -> String {
    let upstream = e
        .upstream
        .as_ref()
        .filter(|u| u.kind != "url")
        .map(|u| u.name.as_str())
        .unwrap_or("");
    let hosts = match e.rights.as_ref().map(|r| &r.network) {
        Some(Net::Hosts { hosts, .. }) => hosts.iter().cloned().collect::<Vec<_>>().join(" "),
        _ => String::new(),
    };
    [upstream, e.homepage.as_deref().unwrap_or(""), &hosts]
        .join(" ")
        .to_lowercase()
}

/// How well `e` matches `words`, as Can Hub scores it: the name counts most, then keywords,
/// then upstream names and hosts, then the description. 0: some word doesn't match.
pub fn score(e: &Entry, words: &[String]) -> u32 {
    let name = e.name.to_lowercase();
    let keywords = e.keywords.join(" ").to_lowercase();
    let also = also(e);
    // A display name is words people search by, like the description's.
    let description =
        format!("{} {}", e.title.as_deref().unwrap_or(""), e.description).to_lowercase();
    let mut total = 0;
    for w in words {
        total += if name == *w {
            100
        } else if name.starts_with(w.as_str()) {
            60
        } else if name.contains(w.as_str()) {
            40
        } else if keywords.contains(w.as_str()) {
            20
        } else if also.contains(w.as_str()) {
            15
        } else if description.contains(w.as_str()) {
            10
        } else {
            return 0;
        };
    }
    total
}

/// The cans that pass `f`, best match first, then Cantainer's before another source's, then
/// by name.
pub fn select<'a>(all: &'a [Loaded], f: &Filter) -> Vec<Hit<'a>> {
    let mut shown: Vec<(u32, Hit)> = hits(all)
        .into_iter()
        .filter_map(|h| {
            let e = h.entry;
            let s = if f.words.is_empty() {
                1
            } else {
                score(e, &f.words)
            };
            let ok = s > 0
                && f.category
                    .as_ref()
                    .is_none_or(|c| e.category.as_ref() == Some(c))
                && f.network.is_none_or(|n| {
                    network_of(e)
                        == match n {
                            Network::None => "none",
                            Network::Hosts => "hosts",
                            Network::Any => "any",
                        }
                })
                && f.platform
                    .as_ref()
                    .is_none_or(|p| e.newest().platforms.iter().any(|x| &x.platform == p))
                && f.source.as_ref().is_none_or(|s| *s == h.loaded.source);
            ok.then_some((s, h))
        })
        .collect();
    shown.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.official().cmp(&a.1.official()))
            .then_with(|| a.1.shown().cmp(&b.1.shown()))
    });
    shown.into_iter().map(|(_, h)| h).collect()
}

/// Catalog text for a terminal: anything that could move the cursor or change colours is
/// replaced, although `parse` already refused control characters (spec §6).
pub fn safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// The platforms of a can's newest version, `linux/amd64, …`.
fn platforms(e: &Entry) -> String {
    e.newest()
        .platforms
        .iter()
        .map(|p| safe(&p.platform))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The search results as a table, cut to `width` columns (the description is shortened). A
/// lookalike's name ends in ` !`.
pub fn table(hits: &[Hit], width: usize) -> String {
    let names: Vec<String> = hits
        .iter()
        .map(|h| {
            let n = safe(&h.shown());
            if h.lookalike.is_some() {
                format!("{n} !")
            } else {
                n
            }
        })
        .collect();
    let name_w = names
        .iter()
        .map(|n| n.chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    let plat: Vec<String> = hits
        .iter()
        .map(|h| short_platforms(&platforms(h.entry)))
        .collect();
    let plat_w = plat
        .iter()
        .map(|p| p.chars().count())
        .max()
        .unwrap_or(9)
        .max(9);
    let mut out = format!(
        "{:<name_w$}  {:<7}  {:<plat_w$}  DESCRIPTION\n",
        "NAME", "NETWORK", "PLATFORMS"
    );
    let used = name_w + 2 + 7 + 2 + plat_w + 2;
    let room = width.saturating_sub(used).max(20);
    for ((h, n), p) in hits.iter().zip(&names).zip(&plat) {
        out.push_str(&format!(
            "{n:<name_w$}  {:<7}  {:<plat_w$}  {}\n",
            network_of(h.entry),
            p,
            cut(&safe(&h.entry.description), room)
        ));
    }
    out
}

/// `linux/amd64, linux/arm64, darwin/arm64` as `linux, macOS` where both Linux
/// architectures are there; otherwise the list.
fn short_platforms(list: &str) -> String {
    let all: Vec<&str> = list.split(", ").filter(|s| !s.is_empty()).collect();
    let linux = all.contains(&"linux/amd64") && all.contains(&"linux/arm64");
    let mut out: Vec<String> = Vec::new();
    if linux {
        out.push("linux".into());
    }
    for p in &all {
        match *p {
            "linux/amd64" | "linux/arm64" if linux => {}
            "darwin/arm64" => out.push("macOS".into()),
            other => out.push(other.into()),
        }
    }
    out.join(", ")
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

/// How old the catalog is, in words: `catalog generated 2026-12-21 13:34 UTC, fetched 5 min ago`.
pub fn age(loaded: &Loaded, now: SystemTime) -> String {
    let generated = loaded
        .catalog
        .generated
        .parse::<jiff::Timestamp>()
        .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| safe(&loaded.catalog.generated));
    let ago = now
        .duration_since(loaded.fetched)
        .unwrap_or_default()
        .as_secs();
    let ago = match ago {
        0..60 => "just now".to_string(),
        60..3600 => format!("{} min ago", ago / 60),
        3600..86_400 => format!("{} h ago", ago / 3600),
        _ => format!("{} days ago", ago / 86_400),
    };
    format!("catalog generated {generated}, fetched {ago}")
}

/// The differences between what the catalog claims and what the can's label says, in words.
/// Empty: they agree. Claims that can't be read count as a difference.
pub fn compare(claimed: Option<&Rights>, actual: &Rights) -> Vec<String> {
    let Some(claimed) = claimed else {
        return vec!["the catalog's claim about its rights can't be read by this cant".into()];
    };
    let mut out = Vec::new();
    for l in actual.added_to(claimed).added_lines() {
        out.push(format!(
            "the can asks to {}; the catalog doesn't say so",
            l.text
        ));
    }
    for l in claimed.added_to(actual).added_lines() {
        out.push(format!(
            "the catalog says it may {}; the can doesn't ask to",
            l.text
        ));
    }
    if claimed.network != actual.network && out.is_empty() {
        out.push("the catalog and the can differ on the network".into());
    }
    out
}

/// What `info` prints about `e`. `facts` are the differences from the can itself, when it was
/// compared (`Some(empty)`: it matches), and where the can came from.
pub fn info(hit: &Hit, facts: Option<(&str, &[String])>, now: SystemTime) -> String {
    let (loaded, e) = (hit.loaded, hit.entry);
    let c = &loaded.catalog;
    let shown = safe(&hit.shown());
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    line(format!("{shown}: {}", safe(&e.description)));
    if let Some(t) = &e.title {
        line(format!("  title:       {}", safe(t)));
    }
    if let Some(o) = hit.lookalike {
        line(format!(
            "! looks like Cantainer's {}, but it is {}, from source {}: another publisher's can",
            safe(o),
            safe(&hit.reference()),
            safe(&loaded.source)
        ));
    }
    if let Some(u) = &e.upstream {
        let version = u
            .version
            .as_deref()
            .map(|v| format!(" {}", safe(v)))
            .unwrap_or_default();
        line(format!(
            "  built from:  {} {}{version}",
            safe(&u.kind),
            safe(&u.name)
        ));
    }
    if let Some(h) = &e.homepage {
        line(format!("  homepage:    {}", safe(h)));
    }
    if hit.official() {
        if let Some(url) = &c.publisher.url {
            line(format!("  page:        {}{}/", safe(url), safe(&e.name)));
        }
    } else {
        let url = c
            .publisher
            .url
            .as_deref()
            .map(|u| format!(" ({})", safe(u)))
            .unwrap_or_default();
        line(format!(
            "  publisher:   {}{url}, source {}",
            safe(&c.publisher.name),
            safe(&loaded.source)
        ));
    }
    if let Some(cat) = &e.category {
        line(format!("  category:    {}", safe(cat)));
    }
    if !e.variables.is_empty() {
        line("  variables:".into());
        for v in &e.variables {
            let need = if v.required { "required" } else { "optional" };
            let what = v
                .description
                .as_deref()
                .map(|d| format!(": {}", safe(d)))
                .unwrap_or_default();
            line(format!("    {} ({need}){what}", safe(&v.name)));
        }
    }
    let newest = e.newest();
    let tags: Vec<String> = e
        .tags
        .iter()
        .filter(|(_, v)| **v == e.latest)
        .map(|(t, _)| safe(t))
        .collect();
    line(format!(
        "  version:     {}{}",
        safe(&e.latest),
        if tags.is_empty() {
            String::new()
        } else {
            format!(" (tags {})", tags.join(", "))
        }
    ));
    for p in &newest.platforms {
        let size = p
            .size
            .map(|s| format!(", {}", crate::progress::size(s)))
            .unwrap_or_default();
        line(format!("  platform:    {}{size}", safe(&p.platform)));
    }
    line(format!("  reference:   {}", safe(&hit.reference())));
    line(String::new());
    line("What the catalog claims it may do (a claim until the can is checked):".into());
    match &e.rights {
        Some(r) => {
            for l in r.lines() {
                line(format!(
                    "  {}{}",
                    if l.notable { "! " } else { "  " },
                    safe(&l.text)
                ));
            }
        }
        None => line("  (rights this cant can't read: a newer catalog; update cant)".into()),
    }
    if let Some(s) = &e.signer {
        let who = s.identity.as_deref().or(s.key.as_deref()).unwrap_or("?");
        line(format!("  signed by (claimed): {}", safe(who)));
    }
    line(String::new());
    match facts {
        None => line(format!(
            "Not checked: pull it to compare the claims with the can itself (cant info --verify {shown})."
        )),
        Some((from, [])) => line(format!(
            "Checked against the can {from}: its label is what the catalog claims."
        )),
        Some((from, diffs)) => {
            line(format!(
                "Checked against the can {from}: THE CATALOG IS WRONG about it:"
            ));
            for d in diffs {
                line(format!("  - {d}"));
            }
        }
    }
    line(String::new());
    line(format!("  approve:     cant approve {shown}"));
    line(format!("  run:         canx {shown}"));
    let from = if hit.official() {
        String::new()
    } else {
        format!("{} ", safe(&loaded.source))
    };
    line(format!(
        "{from}{}; signed by {}",
        age(loaded, now),
        safe(&loaded.signer)
    ));
    out
}

/// What `cant source add` prints when no trust rule covers `namespace`: the rule to add to
/// `policy`, with the signer the catalog's entries claim when they all agree (a claim, said as
/// one), else a placeholder.
pub fn trust_rule(namespace: &str, cans: &[Entry], policy: &std::path::Path) -> String {
    let claimed: std::collections::BTreeSet<(&str, &str)> = cans
        .iter()
        .filter_map(|e| e.signer.as_ref())
        .filter_map(|s| Some((s.identity.as_deref()?, s.issuer.as_deref()?)))
        .collect();
    let (identity, issuer) = match claimed.len() {
        1 => claimed.into_iter().next().unwrap_or_default(),
        _ => ("IDENTITY", crate::sources::GITHUB_ISSUER),
    };
    format!(
        "\nNothing trusts its cans yet, so they won't run. To trust them, add a rule to {} \
         (cant never writes one; check who signs them first, since what follows is the \
         catalog's claim):\n\n[[trust]]\nmatch    = \"{}/*\"\nidentity = \"{}\"\nissuer   = \"{}\"\n",
        policy.display(),
        safe(namespace),
        safe(identity),
        safe(issuer)
    )
}

/// The `--json` document (docs/reference/discovery-json.md): where each catalog came from,
/// and the cans: how they are named, and each entry as its catalog has it.
pub fn json(all: &[Loaded], hits: &[Hit], verified: Option<Value>) -> Value {
    let catalogs: Vec<Value> = all
        .iter()
        .map(|l| {
            let fetched = jiff::Timestamp::try_from(l.fetched)
                .map(|t| t.to_string())
                .unwrap_or_default();
            json!({
                "source": l.source,
                "url": l.url,
                "namespace": l.catalog.publisher.namespace,
                "generated": l.catalog.generated,
                "fetched": fetched,
                "signer": l.signer,
                "warning": l.warning,
            })
        })
        .collect();
    let cans: Vec<Value> = hits
        .iter()
        .map(|h| {
            json!({
                "name": h.shown(),
                "source": h.loaded.source,
                "reference": h.reference(),
                "lookalike": h.lookalike,
                "entry": h.entry.raw,
            })
        })
        .collect();
    let mut doc = json!({"catalogs": catalogs, "cans": cans});
    if let Some(v) = verified {
        doc["verified"] = v;
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_registry::catalog::Catalog;
    use std::time::Duration;

    fn catalog(cans: Value) -> Catalog {
        let doc = json!({
            "catalog_version": 1,
            "publisher": {"name": "Cantainer", "namespace": "ghcr.io/cantainer", "url": "https://cantainer.github.io/cans/"},
            "generated": "2026-12-21T13:34:23Z",
            "cans": cans,
        });
        cant_registry::catalog::parse(doc.to_string().as_bytes(), None).expect("test catalog")
    }

    fn can(
        name: &str,
        description: &str,
        keywords: &[&str],
        rights: Value,
        platforms: &[&str],
    ) -> Value {
        json!({
            "name": name, "description": description, "keywords": keywords,
            "category": if name.starts_with("qwen") { "ai-model" } else { "mcp-server" },
            "upstream": {"type": "npm", "name": format!("@modelcontextprotocol/{name}")},
            "latest": "1.0.0", "tags": {"latest": "1.0.0"},
            "versions": [{"version": "1.0.0", "index": format!("sha256:{}", "a".repeat(64)),
                "platforms": platforms.iter().map(|p| json!({"platform": p, "manifest": format!("sha256:{}", "b".repeat(64)), "size": 2_500_000})).collect::<Vec<_>>()}],
            "rights": rights, "label": [],
        })
    }

    fn sample() -> Catalog {
        let all = ["linux/amd64", "linux/arm64", "darwin/arm64"];
        catalog(json!([
            can(
                "github-mcp-server",
                "GitHub's MCP server",
                &["github"],
                json!({"network": {"hosts": {"hosts": ["api.github.com:443"]}}, "env": ["GITHUB_PERSONAL_ACCESS_TOKEN"]}),
                &all
            ),
            can(
                "mcp-server-fetch",
                "Fetches web pages",
                &["web"],
                json!({"network": "any"}),
                &all[..2]
            ),
            can(
                "qwen3-0.6b",
                "A small local model, with memory of nothing",
                &["llm"],
                json!({}),
                &all
            ),
            can(
                "server-memory",
                "Knowledge-graph memory",
                &["memory"],
                json!({"write": ["~/.local/share/mcp-memory"]}),
                &all
            ),
            can(
                "unreadable",
                "A newer catalog's rights",
                &[],
                json!({"gpu": true}),
                &all
            ),
        ]))
    }

    fn names(c: &Catalog, f: &Filter) -> Vec<String> {
        let all = [loaded(c.clone())];
        select(&all, f).iter().map(|h| h.shown()).collect()
    }

    fn words(q: &str) -> Filter {
        Filter {
            words: q.split_whitespace().map(str::to_lowercase).collect(),
            ..Filter::default()
        }
    }

    #[test]
    fn ranking_is_can_hubs() {
        let c = sample();
        // Name (prefix 60) before description (10); every word must match.
        assert_eq!(names(&c, &words("memory")), ["server-memory", "qwen3-0.6b"]);
        assert_eq!(names(&c, &words("memory graph")), ["server-memory"]);
        // An upstream package name or a host (15).
        assert_eq!(names(&c, &words("api.github.com")), ["github-mcp-server"]);
        assert_eq!(
            names(&c, &words("@modelcontextprotocol/server-memory")),
            ["server-memory"]
        );
        assert_eq!(score(&c.cans[3], &["server-memory".into()]), 100);
        assert_eq!(score(&c.cans[3], &["server".into()]), 60);
        assert_eq!(score(&c.cans[3], &["memory".into()]), 40);
        assert_eq!(
            score(&c.cans[0], &["github".into(), "nothing-like-it".into()]),
            0
        );
        // No words: every can, by name.
        assert_eq!(names(&c, &Filter::default()).len(), 5);
    }

    #[test]
    fn filters_narrow_the_list() {
        let c = sample();
        let f = |network, platform: Option<&str>, category: Option<&str>| Filter {
            network,
            platform: platform.map(str::to_string),
            category: category.map(str::to_string),
            ..Filter::default()
        };
        assert_eq!(
            names(&c, &f(Some(Network::Hosts), None, None)),
            ["github-mcp-server"]
        );
        assert_eq!(
            names(&c, &f(Some(Network::Any), None, None)),
            ["mcp-server-fetch"]
        );
        assert_eq!(
            names(&c, &f(Some(Network::None), None, None)),
            ["qwen3-0.6b", "server-memory"]
        );
        assert_eq!(
            names(&c, &f(None, Some("darwin/arm64"), Some("ai-model"))),
            ["qwen3-0.6b"]
        );
        assert!(
            !names(&c, &f(None, Some("darwin/arm64"), None))
                .contains(&"mcp-server-fetch".to_string())
        );
        // Unknown rights are never "none".
        assert_eq!(network_of(&c.cans[4]), "unknown");
    }

    #[test]
    fn the_table_fits_and_shortens_platforms() {
        let all = [loaded(sample())];
        let t = table(&hits(&all), 80);
        let mut lines = t.lines();
        assert!(lines.next().expect("header").starts_with("NAME"));
        for l in lines {
            assert!(l.chars().count() <= 80, "{l}");
        }
        assert!(t.contains("linux, macOS"));
        assert!(t.contains("mcp-server-fetch   any      linux"));
        assert!(t.contains("…"));
        assert_eq!(
            short_platforms("linux/amd64, darwin/arm64"),
            "linux/amd64, macOS"
        );
        assert_eq!(short_platforms(""), "");
    }

    #[test]
    fn text_from_the_catalog_cant_drive_the_terminal() {
        assert_eq!(safe("a\u{1b}[2Jb\u{9b}c"), "a\u{fffd}[2Jb\u{fffd}c");
        assert_eq!(cut("abcdef", 4), "abc…");
        assert_eq!(cut("abc", 4), "abc");
    }

    fn loaded(c: Catalog) -> Loaded {
        Loaded {
            source: "cantainer".into(),
            catalog: c,
            url: "https://cantainer.github.io/cans/index.json".into(),
            fetched: SystemTime::UNIX_EPOCH + Duration::from_secs(1_798_000_000),
            signer: "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main"
                .into(),
            warning: None,
        }
    }

    #[test]
    fn the_age_is_said_in_words() {
        let l = loaded(sample());
        let at = |s| l.fetched + Duration::from_secs(s);
        assert_eq!(
            age(&l, at(5)),
            "catalog generated 2026-12-21 13:34 UTC, fetched just now"
        );
        assert!(age(&l, at(300)).ends_with("5 min ago"));
        assert!(age(&l, at(7200)).ends_with("2 h ago"));
        assert!(age(&l, at(3 * 86_400)).ends_with("3 days ago"));
    }

    #[test]
    fn claims_are_compared_with_the_can() {
        let claimed: Rights =
            serde_json::from_value(json!({"write": ["~/.local/share/mcp-memory"]}))
                .expect("rights");
        assert!(compare(Some(&claimed), &claimed).is_empty());
        let mut actual = claimed.clone();
        actual.network = Net::Any;
        actual.env.insert("AWS_SECRET_ACCESS_KEY".into());
        let d = compare(Some(&claimed), &actual);
        assert!(
            d.iter()
                .any(|x| x.contains("network: any host") && x.contains("doesn't say so")),
            "{d:?}"
        );
        assert!(
            d.iter().any(|x| x.contains("AWS_SECRET_ACCESS_KEY")),
            "{d:?}"
        );
        let d = compare(Some(&actual), &claimed);
        assert!(
            d.iter().any(|x| x.starts_with("the catalog says it may")),
            "{d:?}"
        );
        assert_eq!(compare(None, &claimed).len(), 1);
    }

    #[test]
    fn info_labels_claims_and_reports_differences() {
        let all = [loaded(sample())];
        let l = &all[0];
        let now = l.fetched + Duration::from_secs(60);
        let h = hits(&all);
        let e = &h[0];
        let text = info(e, None, now);
        assert!(
            text.starts_with("github-mcp-server: GitHub's MCP server\n"),
            "{text}"
        );
        assert!(text.contains("page:        https://cantainer.github.io/cans/github-mcp-server/"));
        assert!(text.contains("a claim until the can is checked"));
        assert!(text.contains("  network: api.github.com:443"));
        assert!(text.contains("! receive the variable GITHUB_PERSONAL_ACCESS_TOKEN"));
        let size = format!(
            "platform:    linux/amd64, {}",
            crate::progress::size(2_500_000)
        );
        assert!(text.contains(&size), "{text}");
        assert!(text.contains("cant info --verify github-mcp-server"));
        assert!(text.contains("fetched 1 min ago; signed by https://github.com/cantainer/cans"));
        let ok = info(e, Some(("in the store", &[])), now);
        assert!(ok.contains("its label is what the catalog claims"));
        let wrong = info(
            e,
            Some((
                "pulled now",
                &["the can asks to network: any host".to_string()],
            )),
            now,
        );
        assert!(wrong.contains("THE CATALOG IS WRONG") && wrong.contains("  - the can asks"));
        let unknown = info(&h[4], None, now);
        assert!(unknown.contains("rights this cant can't read"));
    }

    #[test]
    fn info_says_only_what_the_catalog_has() {
        // Optional members: an upstream version and homepage, a key signer; no publisher page,
        // no tags at the latest version, no sizes.
        let mut c = can("plain", "Plain", &["kw"], json!({}), &["linux/amd64"]);
        c["upstream"]["version"] = json!("3.1");
        c["homepage"] = json!("https://example.com/plain");
        c["signer"] = json!({"key": "sha256:abc"});
        c["tags"] = json!({});
        c["versions"][0]["platforms"][0]
            .as_object_mut()
            .expect("object")
            .remove("size");
        let doc = json!({
            "catalog_version": 1,
            "publisher": {"name": "Someone", "namespace": "ghcr.io/someone"},
            "generated": "2026-12-21T13:34:23Z",
            "cans": [c],
        });
        let cat = cant_registry::catalog::parse(doc.to_string().as_bytes(), None).expect("reads");
        let all = [loaded(cat)];
        let l = &all[0];
        let text = info(&hits(&all)[0], None, l.fetched);
        assert!(
            text.contains("built from:  npm @modelcontextprotocol/plain 3.1"),
            "{text}"
        );
        assert!(text.contains("homepage:    https://example.com/plain"));
        assert!(!text.contains("\n  page:"));
        assert!(text.contains("version:     1.0.0\n"), "{text}");
        assert!(text.contains("platform:    linux/amd64\n"), "{text}");
        assert!(text.contains("signed by (claimed): sha256:abc"));
        // A keyword match scores 20.
        assert_eq!(score(&l.catalog.cans[0], &["kw".into()]), 20);

        // A title and variables: shown, and the title's words found like the description's.
        let mut t = can("titled", "Titled", &["kw"], json!({}), &["linux/amd64"]);
        t["title"] = json!("Fancy Display Name");
        t["variables"] = json!([{"name": "API_TOKEN", "required": true, "description": "Your token"},
                                {"name": "DEBUG", "required": false}]);
        let doc = json!({
            "catalog_version": 1,
            "publisher": {"name": "Someone", "namespace": "ghcr.io/someone"},
            "generated": "2026-12-21T13:34:23Z",
            "cans": [t],
        });
        let cat = cant_registry::catalog::parse(doc.to_string().as_bytes(), None).expect("reads");
        let all = [loaded(cat)];
        let text = info(&hits(&all)[0], None, all[0].fetched);
        assert!(
            text.contains("\n  title:       Fancy Display Name\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "\n  variables:\n    API_TOKEN (required): Your token\n    DEBUG (optional)\n"
            ),
            "{text}"
        );
        assert_eq!(score(&all[0].catalog.cans[0], &["fancy".into()]), 10);

        // No upstream and no category: neither line. A `generated` that isn't a time (only a
        // hand-made Loaded has one) is shown as written.
        let mut bare = can("bare", "Bare", &["kw"], json!({}), &["linux/amd64"]);
        let o = bare.as_object_mut().expect("object");
        o.remove("upstream");
        o.remove("category");
        let doc = json!({
            "catalog_version": 1,
            "publisher": {"name": "Someone", "namespace": "ghcr.io/someone"},
            "generated": "2026-12-21T13:34:23Z",
            "cans": [bare],
        });
        let mut cat =
            cant_registry::catalog::parse(doc.to_string().as_bytes(), None).expect("reads");
        cat.generated = "yesterday".into();
        let all = [loaded(cat)];
        let text = info(&hits(&all)[0], None, all[0].fetched);
        assert!(!text.contains("built from:"), "{text}");
        assert!(!text.contains("category:"), "{text}");
        assert!(text.contains("yesterday"), "{text}");
    }

    #[test]
    fn an_allow_list_of_nothing_is_still_not_no_network() {
        let none = Rights::default();
        let empty = Rights {
            network: Net::Hosts {
                hosts: Default::default(),
                from_env: Default::default(),
            },
            ..Rights::default()
        };
        assert_eq!(
            compare(Some(&none), &empty),
            ["the catalog and the can differ on the network"]
        );
    }

    #[test]
    fn json_has_the_entries_as_published() {
        let all = [loaded(sample())];
        let shown: Vec<Hit> = hits(&all).into_iter().take(2).collect();
        let doc = json(&all, &shown, Some(json!({"differences": []})));
        assert_eq!(doc["cans"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            doc["cans"][0]["entry"]["upstream"]["name"],
            "@modelcontextprotocol/github-mcp-server"
        );
        assert_eq!(doc["cans"][0]["name"], "github-mcp-server");
        assert_eq!(doc["cans"][0]["source"], "cantainer");
        assert_eq!(
            doc["cans"][0]["reference"],
            "ghcr.io/cantainer/github-mcp-server:1.0.0"
        );
        assert!(doc["cans"][0]["lookalike"].is_null());
        let c = &doc["catalogs"][0];
        assert_eq!(c["generated"], "2026-12-21T13:34:23Z");
        assert_eq!(c["namespace"], "ghcr.io/cantainer");
        assert!(
            c["fetched"]
                .as_str()
                .is_some_and(|s| s.starts_with("2026-"))
        );
        assert_eq!(doc["verified"]["differences"], json!([]));
        assert!(c["warning"].is_null());
    }

    /// Cantainer's sample catalog and source acme's, with a lookalike of server-memory.
    fn two() -> [Loaded; 2] {
        let acme = json!({
            "catalog_version": 1,
            "publisher": {"name": "Acme", "namespace": "ghcr.io/acme", "url": "https://acme.example/"},
            "generated": "2026-12-22T10:00:00Z",
            "cans": [
                can("jq", "Memory-free JSON tool", &["json"], json!({}), &["linux/amd64"]),
                can("server-memorry", "Knowledge-graph memory", &["memory"], json!({}), &["linux/amd64"]),
            ],
        });
        let mut l =
            loaded(cant_registry::catalog::parse(acme.to_string().as_bytes(), None).expect("acme"));
        l.source = "acme".into();
        [loaded(sample()), l]
    }

    #[test]
    fn several_catalogs_are_searched_and_named_apart() {
        let all = two();
        let shown =
            |f: &Filter| -> Vec<String> { select(&all, f).iter().map(|h| h.shown()).collect() };
        // On equal scores, Cantainer's first.
        assert_eq!(
            shown(&words("memory")),
            [
                "server-memory",
                "acme/server-memorry",
                "qwen3-0.6b",
                "acme/jq"
            ]
        );
        let only = Filter {
            source: Some("acme".into()),
            ..Filter::default()
        };
        assert_eq!(shown(&only), ["acme/jq", "acme/server-memorry"]);
        let h = hits(&all);
        let fake = h
            .iter()
            .find(|h| h.entry.name == "server-memorry")
            .expect("fake");
        assert_eq!(fake.lookalike, Some("server-memory"));
        assert!(
            h.iter()
                .filter(|h| h.official())
                .all(|h| h.lookalike.is_none())
        );
        let t = table(&select(&all, &words("memory")), 100);
        assert!(t.contains("acme/server-memorry !"), "{t}");
        let text = info(fake, None, all[1].fetched);
        assert!(text.starts_with("acme/server-memorry: "), "{text}");
        assert!(
            text.contains("! looks like Cantainer's server-memory, but it is ghcr.io/acme/server-memorry:1.0.0, from source acme"),
            "{text}"
        );
        assert!(text.contains("publisher:   Acme (https://acme.example/), source acme"));
        assert!(!text.contains("page:"));
        assert!(text.contains("run:         canx acme/server-memorry"));
        assert!(
            text.contains("\nacme catalog generated 2026-12-22 10:00 UTC"),
            "{text}"
        );
        let doc = json(&all, &[*fake], None);
        assert_eq!(doc["cans"][0]["lookalike"], "server-memory");
        assert_eq!(doc["catalogs"][1]["source"], "acme");
    }

    #[test]
    fn a_can_is_found_by_any_of_its_names() {
        let all = two();
        let name = |n: &str| find(&all, n).map(|h| h.shown());
        assert_eq!(name("server-memory").as_deref(), Some("server-memory"));
        assert_eq!(name("acme/jq").as_deref(), Some("acme/jq"));
        assert_eq!(name("ghcr.io/acme/jq").as_deref(), Some("acme/jq"));
        assert_eq!(name("ghcr.io/acme/jq:1.0.0").as_deref(), Some("acme/jq"));
        let digest = format!("ghcr.io/cantainer/server-memory@sha256:{}", "a".repeat(64));
        assert_eq!(name(&digest).as_deref(), Some("server-memory"));
        assert_eq!(name("jq"), None);
        assert_eq!(name("other/jq"), None);
        assert_eq!(repository("localhost:5000/a/b"), "localhost:5000/a/b");
        assert_eq!(repository("localhost:5000/a/b:1"), "localhost:5000/a/b");
    }

    #[test]
    fn the_trust_rule_offered_is_the_catalogs_claim() {
        let all = two();
        let file = std::path::Path::new("/home/u/.config/cantainer/policy.toml");
        // No entry claims a signer: a placeholder.
        let r = trust_rule("ghcr.io/acme", &all[1].catalog.cans, file);
        assert!(
            r.contains("match    = \"ghcr.io/acme/*\"\nidentity = \"IDENTITY\""),
            "{r}"
        );
        assert!(r.contains("/home/u/.config/cantainer/policy.toml"));
        let mut c = can("jq", "j", &[], json!({}), &["linux/amd64"]);
        c["signer"] = json!({"identity": "https://github.com/acme/cans/.github/workflows/publish.yml@refs/heads/main",
            "issuer": "https://token.actions.githubusercontent.com"});
        let doc = json!({"catalog_version": 1, "publisher": {"name": "A", "namespace": "ghcr.io/acme"},
            "generated": "2026-12-21T13:34:23Z", "cans": [c]});
        let cat = cant_registry::catalog::parse(doc.to_string().as_bytes(), None).expect("reads");
        let r = trust_rule("ghcr.io/acme", &cat.cans, file);
        assert!(r.contains("identity = \"https://github.com/acme/cans/.github/workflows/publish.yml@refs/heads/main\""), "{r}");
        assert!(r.contains("the catalog's claim"));
    }
}
