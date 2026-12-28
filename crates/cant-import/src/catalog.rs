//! Discovery for the Can Factory (design/CAN-IMPORT.md §3.3; the second brief §6.6; 15.7):
//! candidates from the official MCP Registry and the 150-server backlog, as
//! [`crate::queue::Discovery`]s that `cant factory reconcile` merges into the queue.
//!
//! Catalog entries are **pointers**, never trusted: only references, names and enumerated
//! fields are kept (no descriptions), every string is checked or capped, and a candidate's
//! package is planned from its own registry. Nothing here reaches a shell.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::queue::{Candidate, Discovery, Priority, cap};
use crate::reference::PackageRef;
use crate::source::{ImportError, MetaRequest, MetadataSource};

/// The official MCP Registry's API.
pub const MCP_REGISTRY: &str = "https://registry.modelcontextprotocol.io/v0.1/servers";

/// Entries per page (the registry's maximum).
pub const PAGE: u32 = 100;

/// The most pages one discovery reads. A full read at the end of 2026 was over 600 pages
/// (more than 62,000 servers, most of them remote-only); incremental reads (`updated_since`)
/// are a few.
pub const MAX_PAGES: usize = 5000;

/// Reads the MCP Registry's latest version of every server, page by page (only those updated
/// since `since`, when given), and keeps each local stdio npm or PyPI package as a candidate.
/// Everything else is counted by kind. `started` (RFC 3339, the caller's clock) becomes the
/// checkpoint for the next incremental discovery: it is recorded only because every page was
/// read, as the registry asks of aggregators.
pub fn mcp_registry(
    source: &dyn MetadataSource,
    since: Option<&str>,
    started: &str,
) -> Result<Discovery, ImportError> {
    let mut candidates = Vec::new();
    let mut skipped: BTreeMap<String, u32> = BTreeMap::new();
    let mut seen_cursors = BTreeSet::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut url = format!("{MCP_REGISTRY}?limit={PAGE}&version=latest");
        if let Some(s) = since {
            url += &format!("&updated_since={}", encode(s));
        }
        if let Some(c) = &cursor {
            url += &format!("&cursor={}", encode(c));
        }
        let doc = source.get(&MetaRequest::document(&url))?;
        let page: Value =
            serde_json::from_slice(&doc.bytes).map_err(|e| ImportError(format!("{url}: {e}")))?;
        let servers = page["servers"]
            .as_array()
            .ok_or_else(|| ImportError(format!("{url}: no servers")))?;
        for entry in servers {
            match registry_entry(entry) {
                Ok(found) => candidates.extend(found),
                Err(kind) => *skipped.entry(kind).or_default() += 1,
            }
        }
        match page["metadata"]["nextCursor"]
            .as_str()
            .filter(|c| !c.is_empty())
        {
            None => {
                candidates.sort();
                candidates.dedup();
                return Ok(Discovery {
                    source: "mcp-registry".into(),
                    candidates,
                    skipped,
                    checkpoint: Some(started.to_string()),
                    incremental: since.is_some(),
                });
            }
            Some(next) => {
                if !seen_cursors.insert(next.to_string()) {
                    return Err(ImportError(format!(
                        "{url}: the cursor `{}` came back: the pages loop",
                        cap(next, 100)
                    )));
                }
                cursor = Some(next.to_string());
            }
        }
    }
    Err(ImportError(format!(
        "{MCP_REGISTRY}: more than {MAX_PAGES} pages"
    )))
}

/// One registry entry's candidates, or the kind of entry it is when it has none.
fn registry_entry(entry: &Value) -> Result<Vec<Candidate>, String> {
    let status = entry["_meta"]["io.modelcontextprotocol.registry/official"]["status"]
        .as_str()
        .unwrap_or("active");
    if status != "active" {
        return Err(kind("status", status));
    }
    let server = &entry["server"];
    let name = server["name"]
        .as_str()
        .filter(|n| {
            (1..=200).contains(&n.len())
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        })
        .ok_or_else(|| "bad_name".to_string())?;
    let version = server["version"].as_str().unwrap_or_default();
    let packages = server["packages"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if packages.is_empty() {
        return Err(
            if server["remotes"].as_array().is_some_and(|r| !r.is_empty()) {
                "remote_only".into()
            } else {
                "no_package".into()
            },
        );
    }
    let verified = verified_namespace(name, server["repository"]["url"].as_str());
    let mut found = Vec::new();
    let mut why = None;
    for p in packages {
        match registry_package(p) {
            Ok(r) => found.push(Candidate {
                id: r.unversioned().to_string(),
                version: r.version().map(str::to_string),
                source_ref: format!("mcp-registry:{name}@{}", cap(version, 64)),
                priority: None,
                rank: None,
                env: env_names(p),
                why_not: None,
                verified,
            }),
            Err(k) => {
                why.get_or_insert(k);
            }
        }
    }
    if found.is_empty() {
        return Err(why.unwrap_or_else(|| "no_package".into()));
    }
    Ok(found)
}

/// Whether a registry name's namespace is its repository's owner: `io.github.OWNER/...` with
/// the repository at `https://github.com/OWNER/...` (the registry checked the GitHub login
/// when it was published; the repository says the code is that owner's too).
fn verified_namespace(name: &str, repository: Option<&str>) -> bool {
    let Some(owner) = name
        .strip_prefix("io.github.")
        .and_then(|n| n.split_once('/'))
        .map(|(o, _)| o)
    else {
        return false;
    };
    repository
        .and_then(|u| u.strip_prefix("https://github.com/"))
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|o| !o.is_empty() && o.eq_ignore_ascii_case(owner))
}

/// A package entry as a reference at its exact version: npm or PyPI, stdio.
fn registry_package(p: &Value) -> Result<PackageRef, String> {
    let rt = p["registryType"].as_str().unwrap_or("none");
    let transport = p["transport"]["type"].as_str().unwrap_or("stdio");
    if transport != "stdio" {
        return Err(kind("transport", transport));
    }
    let scheme = match rt {
        "npm" => "npm://",
        "pypi" => "pypi://",
        other => return Err(kind("registry_type", other)),
    };
    let id = p["identifier"].as_str().unwrap_or_default();
    let version = p["version"].as_str().unwrap_or_default();
    let sep = if rt == "npm" { "@" } else { "==" };
    let r =
        PackageRef::parse(&format!("{scheme}{id}")).map_err(|_| "bad_identifier".to_string())?;
    if r.version().is_some() {
        return Err("bad_identifier".into());
    }
    PackageRef::parse(&format!("{scheme}{id}{sep}{version}")).map_err(|_| "bad_version".to_string())
}

/// The environment variable names a package declares (evidence for proposals, not rights).
fn env_names(p: &Value) -> Vec<String> {
    let mut out: Vec<String> = p["environmentVariables"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[])
        .iter()
        .filter_map(|v| v["name"].as_str())
        .filter(|n| {
            (1..=128).contains(&n.len())
                && !n.starts_with(|c: char| c.is_ascii_digit())
                && n.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A kind of entry left out: `registry_type:oci`, `status:deleted`, with the value made safe.
fn kind(what: &str, value: &str) -> String {
    let v: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    format!("{what}:{}", if v.is_empty() { "none" } else { &v })
}

/// Percent-encoding for a query value: everything but unreserved characters.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// Reads the 150-server backlog (`Can-Hub-MCP-Backlog-150.json`, schema 1): each item's
/// package, when it names one (`npm`, `pypi`), or its repository for a native-binary route;
/// the rest are kept as `discovered`, with why. Rank and priority come along.
pub fn backlog(bytes: &[u8]) -> Result<Discovery, String> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|e| format!("backlog: {e}"))?;
    if doc["schema_version"] != 1 {
        return Err("backlog: schema_version 1 is the only one read".into());
    }
    let items = doc["items"]
        .as_array()
        .ok_or_else(|| "backlog: no items".to_string())?;
    let mut candidates = Vec::new();
    let mut skipped: BTreeMap<String, u32> = BTreeMap::new();
    for item in items {
        let id = item["id"]
            .as_str()
            .filter(|i| {
                (1..=200).contains(&i.len()) && i.bytes().all(|b| b.is_ascii_graphic() && b != b'`')
            })
            .ok_or_else(|| "backlog: an item without a plain id".to_string())?;
        let priority = match item["priority"].as_str() {
            Some("P0") => Priority::P0,
            Some("P1") => Priority::P1,
            Some("P2") => Priority::P2,
            Some("P3") => Priority::P3,
            Some("P4") => Priority::P4,
            _ => {
                *skipped.entry("bad_priority".into()).or_default() += 1;
                continue;
            }
        };
        let rank = item["rank"].as_u64().and_then(|r| u32::try_from(r).ok());
        let source_ref = format!("backlog:{id}");
        let (reference, why_not) = backlog_reference(item);
        candidates.push(Candidate {
            id: reference.unwrap_or_else(|| source_ref.clone()),
            version: None,
            source_ref,
            priority: Some(priority),
            rank,
            env: Vec::new(),
            why_not,
            verified: false,
        });
    }
    candidates.sort();
    Ok(Discovery {
        source: "backlog".into(),
        candidates,
        skipped,
        checkpoint: None,
        incremental: false,
    })
}

/// An item's reference (without a version), or why none can be made.
fn backlog_reference(item: &Value) -> (Option<String>, Option<String>) {
    let pc = &item["package_candidate"];
    let named = match (pc["registry"].as_str(), pc["identifier"].as_str()) {
        (Some("npm"), Some(id)) => Some(format!("npm://{id}")),
        (Some("pypi"), Some(id)) => Some(format!("pypi://{id}")),
        _ => None,
    };
    if let Some(r) = named {
        return match PackageRef::parse(&r) {
            Ok(p) if p.version().is_none() => (Some(p.to_string()), None),
            _ => (
                None,
                Some(format!("the package `{}` isn't a reference", cap(&r, 100))),
            ),
        };
    }
    let route = item["packaging_route"].as_str().unwrap_or_default();
    let native = ["Go binary", "native binary"]
        .iter()
        .any(|r| route.starts_with(r));
    let repo = item["source_repo"].as_str().unwrap_or_default();
    if native
        && item["source_path"].is_null()
        && let Ok(p) = PackageRef::parse(&format!("github://{repo}"))
    {
        return (Some(p.to_string()), None);
    }
    (
        None,
        Some(format!(
            "the backlog names no package, only `{}` ({})",
            cap(repo, 100),
            cap(route, 60)
        )),
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::source::FixtureSource;

    /// A fake registry: `pages` in order, linked by cursors `c1`, `c2`, ...
    fn registry(pages: &[Vec<Value>], since: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("documents")).expect("mkdir");
        let mut index = BTreeMap::new();
        for (i, servers) in pages.iter().enumerate() {
            let mut url = format!("{MCP_REGISTRY}?limit={PAGE}&version=latest");
            if let Some(s) = since {
                url += &format!("&updated_since={}", encode(s));
            }
            if i > 0 {
                url += &format!("&cursor=c{i}%3Ax");
            }
            let next = (i + 1 < pages.len()).then(|| format!("c{}:x", i + 1));
            let body = serde_json::to_vec(&json!({"servers": servers,
                "metadata": {"nextCursor": next, "count": servers.len()}}))
            .expect("json");
            let h = crate::sha256_hex(&body);
            std::fs::write(dir.path().join("documents").join(&h), &body).expect("doc");
            index.insert(url, h);
        }
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::to_vec(&index).expect("json"),
        )
        .expect("index");
        dir
    }

    fn server(name: &str, packages: Value) -> Value {
        json!({"server": {"name": name, "version": "1.0.0", "description": "IGNORED $(rm -rf /)",
            "packages": packages}})
    }

    fn npm(id: &str, version: &str) -> Value {
        json!({"registryType": "npm", "identifier": id, "version": version,
            "transport": {"type": "stdio"},
            "environmentVariables": [{"name": "API_KEY"}, {"name": "bad name"}, {"name": "API_KEY"}]})
    }

    #[test]
    fn local_stdio_packages_are_candidates_and_the_rest_counted() {
        let dir = registry(
            &[
                vec![
                    server("io.github.o/tool", json!([npm("@o/tool", "1.2.0")])),
                    json!({"server": {"name": "com.example/remote", "version": "1",
                        "remotes": [{"type": "streamable-http", "url": "https://x"}]}}),
                    server(
                        "io.github.o/py",
                        json!([{"registryType": "pypi",
                        "identifier": "O_Py", "version": "2.0", "transport": {"type": "stdio"}}]),
                    ),
                    server(
                        "io.github.o/oci",
                        json!([{"registryType": "oci", "identifier": "x"}]),
                    ),
                ],
                vec![
                    server(
                        "io.github.o/http",
                        json!([{"registryType": "npm",
                        "identifier": "h", "version": "1.0.0", "transport": {"type": "streamable-http"}}]),
                    ),
                    server("io.github.o/range", json!([npm("r", "^1.0.0")])),
                    server("io.github.o/bad-id", json!([npm("Not A Name", "1.0.0")])),
                    server("io.github.o/at", json!([npm("x@1.0.0", "1.0.0")])),
                    server("bad name!", json!([npm("x", "1.0.0")])),
                    server("io.github.o/none", json!([])),
                    json!({"server": {"name": "io.github.o/gone", "packages": [npm("g", "1.0.0")]},
                        "_meta": {"io.modelcontextprotocol.registry/official": {"status": "deleted"}}}),
                    server("io.github.o/weird", json!([{"registryType": "$(curl x)"}])),
                    // Another server naming the same package: one candidate per entry.
                    server("io.github.someone/tool", json!([npm("@o/tool", "1.2.0")])),
                ],
            ],
            None,
        );
        let src = FixtureSource::open(dir.path()).expect("fixture");
        let d = mcp_registry(&src, None, "2026-12-28T00:00:00Z").expect("discovery");
        let ids: Vec<(&str, Option<&str>)> = d
            .candidates
            .iter()
            .map(|c| (c.id.as_str(), c.version.as_deref()))
            .collect();
        assert_eq!(
            ids,
            [
                ("npm://@o/tool", Some("1.2.0")),
                ("npm://@o/tool", Some("1.2.0")),
                ("pypi://o-py", Some("2.0"))
            ]
        );
        assert_eq!(d.candidates[0].env, ["API_KEY"]);
        assert_eq!(
            d.candidates[0].source_ref,
            "mcp-registry:io.github.o/tool@1.0.0"
        );
        assert_eq!(d.checkpoint.as_deref(), Some("2026-12-28T00:00:00Z"));
        let skipped: Vec<(&str, u32)> = d.skipped.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        assert_eq!(
            skipped,
            [
                ("bad_identifier", 2),
                ("bad_name", 1),
                ("bad_version", 1),
                ("no_package", 1),
                ("registry_type:curlx", 1),
                ("registry_type:oci", 1),
                ("remote_only", 1),
                ("status:deleted", 1),
                ("transport:streamable-http", 1),
            ]
        );
        // Descriptions are never kept.
        assert!(!serde_json::to_string(&d).expect("json").contains("rm -rf"));
    }

    #[test]
    fn a_namespace_is_verified_by_its_repository() {
        for (name, repo, want) in [
            ("io.github.o/tool", Some("https://github.com/o/tool"), true),
            ("io.github.O/tool", Some("https://github.com/o/other"), true),
            (
                "io.github.o/tool",
                Some("https://github.com/someone/tool"),
                false,
            ),
            ("io.github.o/tool", Some("https://gitlab.com/o/tool"), false),
            ("io.github.o/tool", None, false),
            (
                "com.example/tool",
                Some("https://github.com/example/tool"),
                false,
            ),
            ("io.github.o", Some("https://github.com/o/tool"), false),
            ("io.github.o/tool", Some("https://github.com/"), false),
        ] {
            assert_eq!(verified_namespace(name, repo), want, "{name} {repo:?}");
        }
    }

    #[test]
    fn incremental_discovery_and_broken_pages() {
        let since = "2026-12-27T00:00:00Z";
        let dir = registry(
            &[vec![server("io.github.o/t", json!([npm("t", "1.0.0")]))]],
            Some(since),
        );
        let src = FixtureSource::open(dir.path()).expect("fixture");
        let d = mcp_registry(&src, Some(since), "2026-12-28T00:00:00Z").expect("discovery");
        assert_eq!(d.candidates.len(), 1);
        assert!(d.incremental);

        // A cursor that comes back.
        let dir = registry(&[vec![], vec![]], None);
        let looped = format!("{MCP_REGISTRY}?limit={PAGE}&version=latest&cursor=c1%3Ax");
        let body = serde_json::to_vec(&json!({"servers": [], "metadata": {"nextCursor": "c1:x"}}))
            .expect("json");
        let h = crate::sha256_hex(&body);
        std::fs::write(dir.path().join("documents").join(&h), &body).expect("doc");
        let path = dir.path().join("index.json");
        let mut index: BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(&path).expect("index")).expect("json");
        index.insert(looped, h);
        std::fs::write(&path, serde_json::to_vec(&index).expect("json")).expect("index");
        let src = FixtureSource::open(dir.path()).expect("fixture");
        let e = mcp_registry(&src, None, "x").expect_err("a loop");
        assert!(e.0.contains("the pages loop"), "{}", e.0);

        // Not a page; no servers.
        for body in [&b"not json"[..], br#"{"metadata": {}}"#] {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::create_dir_all(dir.path().join("documents")).expect("mkdir");
            let h = crate::sha256_hex(body);
            std::fs::write(dir.path().join("documents").join(&h), body).expect("doc");
            let index = json!({format!("{MCP_REGISTRY}?limit={PAGE}&version=latest"): h});
            std::fs::write(dir.path().join("index.json"), index.to_string()).expect("index");
            let src = FixtureSource::open(dir.path()).expect("fixture");
            assert!(mcp_registry(&src, None, "x").is_err());
        }
        assert_eq!(encode("a:b/c d"), "a%3Ab%2Fc%20d");
        assert_eq!(kind("x", "!!"), "x:none");
    }

    #[test]
    fn the_backlog_names_packages_repositories_or_why_not() {
        let doc = json!({"schema_version": 1, "items": [
            {"id": "github:o/tool", "rank": 3, "priority": "P0",
             "package_candidate": {"registry": "npm", "identifier": "@o/tool"},
             "packaging_route": "npm", "source_repo": "o/tool", "source_path": null},
            {"id": "github:o/py", "rank": 4, "priority": "P1",
             "package_candidate": {"registry": "pypi", "identifier": "O.Py"},
             "packaging_route": "Python", "source_repo": "o/py", "source_path": null},
            {"id": "github:o/gobin", "rank": 5, "priority": "P2", "package_candidate": null,
             "packaging_route": "Go binary", "source_repo": "o/gobin", "source_path": null},
            {"id": "github:o/mono#src/x", "rank": 6, "priority": "P3", "package_candidate": null,
             "packaging_route": "Go binary", "source_repo": "o/mono", "source_path": "src/x"},
            {"id": "github:o/src", "rank": 7, "priority": "P4", "package_candidate": null,
             "packaging_route": "Python source", "source_repo": "o/src", "source_path": null},
            {"id": "github:o/bad", "rank": 8, "priority": "P0",
             "package_candidate": {"registry": "npm", "identifier": "Not A Name"},
             "packaging_route": "npm", "source_repo": "o/bad", "source_path": null},
            {"id": "github:o/x", "rank": 9, "priority": "P9", "package_candidate": null}
        ]});
        let d = backlog(doc.to_string().as_bytes()).expect("backlog");
        let got: Vec<(&str, Option<&str>)> = d
            .candidates
            .iter()
            .map(|c| (c.id.as_str(), c.why_not.as_deref()))
            .collect();
        assert_eq!(got.len(), 6);
        for (id, why) in [
            ("npm://@o/tool", None),
            ("pypi://o-py", None),
            ("github://o/gobin", None),
        ] {
            assert!(got.contains(&(id, why)), "{id}: {got:?}");
        }
        let why = |id: &str| {
            d.candidates
                .iter()
                .find(|c| c.id == id)
                .and_then(|c| c.why_not.clone())
                .expect(id)
        };
        assert!(why("backlog:github:o/mono#src/x").contains("only `o/mono` (Go binary)"));
        assert!(why("backlog:github:o/src").contains("names no package"));
        assert!(why("backlog:github:o/bad").contains("isn't a reference"));
        assert_eq!(d.skipped["bad_priority"], 1);
        let tool = d
            .candidates
            .iter()
            .find(|c| c.id == "npm://@o/tool")
            .expect("tool");
        assert_eq!((tool.priority, tool.rank), (Some(Priority::P0), Some(3)));
        assert_eq!(tool.source_ref, "backlog:github:o/tool");

        for (bad, want) in [
            (&b"[]"[..], "schema_version 1"),
            (br#"{"schema_version": 1}"#, "no items"),
            (
                br#"{"schema_version": 1, "items": [{"id": "a`b"}]}"#,
                "plain id",
            ),
            (b"nope", "backlog:"),
        ] {
            assert!(backlog(bad).expect_err(want).contains(want), "{want}");
        }
    }

    /// The real backlog reads, and every item is a candidate (with a reference or why not).
    #[test]
    fn the_real_backlog_reads() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../design/research/Can-Hub-MCP-Backlog-150.json");
        let d = backlog(&std::fs::read(path).expect("backlog")).expect("reads");
        assert_eq!(d.candidates.len(), 150);
        assert!(d.skipped.is_empty());
        let referenced = d.candidates.iter().filter(|c| c.why_not.is_none()).count();
        assert!(referenced >= 31, "{referenced}");
    }
}
