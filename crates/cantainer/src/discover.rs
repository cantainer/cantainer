//! `cant search` and `cant info` (also `canx search`, `canx info`): finding cans in Can Hub's
//! catalog (design/CAN-HUB-CLI.md, spec/catalog-format.md).
//!
//! Everything the catalog says is a claim. Search ranks the way Can Hub's own search does
//! (cans `hub/src/assets/hub.js`), so the site and the terminal list the same cans in the
//! same order. `info` compares the claims with the can itself when it is in the store, or
//! after `--verify` pulls it.

use std::time::SystemTime;

use cant_policy::{Net, Rights};
use cant_registry::catalog::{Catalog, Entry, Loaded};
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
    let description = e.description.to_lowercase();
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

/// The cans that pass `f`, best match first, then by name.
pub fn select<'a>(catalog: &'a Catalog, f: &Filter) -> Vec<&'a Entry> {
    let mut shown: Vec<(u32, &Entry)> = catalog
        .cans
        .iter()
        .filter_map(|e| {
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
                    .is_none_or(|p| e.newest().platforms.iter().any(|x| &x.platform == p));
            ok.then_some((s, e))
        })
        .collect();
    shown.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    shown.into_iter().map(|(_, e)| e).collect()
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

/// The search results as a table, cut to `width` columns (the description is shortened).
pub fn table(entries: &[&Entry], width: usize) -> String {
    let name_w = entries
        .iter()
        .map(|e| e.name.chars().count())
        .max()
        .unwrap_or(4)
        .max(4);
    let plat: Vec<String> = entries
        .iter()
        .map(|e| short_platforms(&platforms(e)))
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
    for (e, p) in entries.iter().zip(&plat) {
        out.push_str(&format!(
            "{:<name_w$}  {:<7}  {:<plat_w$}  {}\n",
            safe(&e.name),
            network_of(e),
            p,
            cut(&safe(&e.description), room)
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
pub fn info(
    loaded: &Loaded,
    e: &Entry,
    facts: Option<(&str, &[String])>,
    now: SystemTime,
) -> String {
    let c = &loaded.catalog;
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    line(format!("{}: {}", safe(&e.name), safe(&e.description)));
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
    if let Some(url) = &c.publisher.url {
        line(format!("  page:        {}{}/", safe(url), safe(&e.name)));
    }
    if let Some(cat) = &e.category {
        line(format!("  category:    {}", safe(cat)));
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
    line(format!(
        "  reference:   {}",
        safe(&e.reference(c, &e.latest))
    ));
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
            "Not checked: pull it to compare the claims with the can itself (cant info --verify {}).",
            safe(&e.name)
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
    line(format!("  approve:     cant approve {}", safe(&e.name)));
    line(format!("  run:         canx {}", safe(&e.name)));
    line(format!(
        "{}; signed by {}",
        age(loaded, now),
        safe(&loaded.signer)
    ));
    out
}

/// The `--json` document (docs/reference/discovery-json.md): where the catalog came from, and
/// the entries as the catalog has them.
pub fn json(loaded: &Loaded, entries: &[&Entry], verified: Option<Value>) -> Value {
    let fetched = jiff::Timestamp::try_from(loaded.fetched)
        .map(|t| t.to_string())
        .unwrap_or_default();
    let mut doc = json!({
        "catalog": {
            "url": loaded.url,
            "generated": loaded.catalog.generated,
            "fetched": fetched,
            "signer": loaded.signer,
            "warning": loaded.warning,
        },
        "cans": entries.iter().map(|e| e.raw.clone()).collect::<Vec<_>>(),
    });
    if let Some(v) = verified {
        doc["verified"] = v;
    }
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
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
        select(c, f).iter().map(|e| e.name.clone()).collect()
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
        let c = sample();
        let all: Vec<&Entry> = c.cans.iter().collect();
        let t = table(&all, 80);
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
        let l = loaded(sample());
        let now = l.fetched + Duration::from_secs(60);
        let e = &l.catalog.cans[0];
        let text = info(&l, e, None, now);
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
        let ok = info(&l, e, Some(("in the store", &[])), now);
        assert!(ok.contains("its label is what the catalog claims"));
        let wrong = info(
            &l,
            e,
            Some((
                "pulled now",
                &["the can asks to network: any host".to_string()],
            )),
            now,
        );
        assert!(wrong.contains("THE CATALOG IS WRONG") && wrong.contains("  - the can asks"));
        let unknown = info(&l, &l.catalog.cans[4], None, now);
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
        let l = loaded(cat);
        let text = info(&l, &l.catalog.cans[0], None, l.fetched);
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
        let l = loaded(sample());
        let shown: Vec<&Entry> = l.catalog.cans.iter().take(2).collect();
        let doc = json(&l, &shown, Some(json!({"differences": []})));
        assert_eq!(doc["cans"].as_array().map(Vec::len), Some(2));
        assert_eq!(
            doc["cans"][0]["upstream"]["name"],
            "@modelcontextprotocol/github-mcp-server"
        );
        assert_eq!(doc["catalog"]["generated"], "2026-12-21T13:34:23Z");
        assert!(
            doc["catalog"]["fetched"]
                .as_str()
                .is_some_and(|s| s.starts_with("2026-"))
        );
        assert_eq!(doc["verified"]["differences"], json!([]));
        assert!(doc["catalog"]["warning"].is_null());
    }
}
