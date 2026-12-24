//! `cant catalog build`: a catalog (spec/catalog-format.md) for a publisher's own cans
//! (design/CAN-HUB-SOURCES.md, decision 7).
//!
//! What people find comes from the Canfile: the description is the can's, `[about]` and the
//! upstream package are the recipe's. What the catalog *claims* about a can comes from the can
//! itself, pulled with its signature checked against the publisher's own trust policy: its
//! rights and label, who signed it, its digests, platforms and sizes, its SBOM counts. The
//! output is read back through the catalog reader before it is written, so a catalog `cant`
//! makes is one `cant` reads.

use cant_pack::sbom::Summary;
use cant_policy::Rights;
use cant_registry::Remote;
use serde_json::{Value, json};

use crate::build::canfile::{About, Source};

/// Who publishes the catalog.
#[derive(Debug, Clone)]
pub struct Publisher {
    pub name: String,
    /// `REGISTRY/PATH`: every can is pulled from here.
    pub namespace: String,
    pub url: Option<String>,
}

/// What is known about one can: from its Canfile, and from the can and registry.
#[derive(Debug, Clone)]
pub struct Facts {
    pub name: String,
    pub version: String,
    /// The can's manifest's.
    pub description: String,
    pub about: About,
    pub source: Source,
    pub remote: Remote,
    pub rights: Rights,
    /// `{"identity", "issuer"}` or `{"key"}`, from the signature checked when it was pulled.
    pub signer: Option<Value>,
    pub sbom: Option<Summary>,
}

/// What the can was built from, as a catalog says it (`upstream`), and a homepage when the
/// Canfile names none: npm's or PyPI's page, or a GitHub project's.
pub fn upstream_of(source: &Source) -> (Value, Option<String>) {
    match source {
        Source::Npm { package, version } => (
            json!({"type": "npm", "name": package, "version": version}),
            Some(format!("https://www.npmjs.com/package/{package}")),
        ),
        Source::Pypi { package, version } => (
            json!({"type": "pypi", "name": package, "version": version}),
            Some(format!("https://pypi.org/project/{package}/")),
        ),
        Source::Url { template, .. } => {
            let home = template
                .strip_prefix("https://github.com/")
                .and_then(|rest| {
                    let mut parts = rest.splitn(3, '/');
                    let (owner, repo) = (parts.next()?, parts.next()?);
                    parts.next()?;
                    Some(format!("https://github.com/{owner}/{repo}"))
                });
            (json!({"type": "url", "name": template}), home)
        }
    }
}

/// The catalog's signer member from a pull's signature record: a keyless identity and its
/// issuer, or a key (`key sha256:…`). `None`: accepted unsigned.
pub fn signer_of(record: &cant_registry::signed::Record) -> Option<Value> {
    let signer = record.signer.as_deref()?;
    Some(match signer.strip_prefix("key ") {
        Some(key) => json!({"key": key}),
        None => json!({"identity": signer, "issuer": record.issuer}),
    })
}

/// One catalog entry (§4).
pub fn entry(f: &Facts) -> Value {
    let (upstream, guess) = upstream_of(&f.source);
    let mut e = json!({
        "name": f.name,
        "description": f.description,
        "upstream": upstream,
        "latest": f.version,
        "tags": f.remote.same.iter().map(|t| (t.clone(), json!(f.version))).collect::<serde_json::Map<_, _>>(),
        "versions": [{
            "version": f.version,
            "index": f.remote.index,
            "platforms": f.remote.platforms.iter().map(|(p, m, size)| json!({"platform": p, "manifest": m, "size": size})).collect::<Vec<_>>(),
        }],
        "rights": f.rights,
        "label": f.rights.lines(),
    });
    if let Some(c) = &f.about.category {
        e["category"] = json!(c);
    }
    if !f.about.keywords.is_empty() {
        e["keywords"] = json!(f.about.keywords);
    }
    if let Some(h) = f.about.homepage.clone().or(guess) {
        e["homepage"] = json!(h);
    }
    if let Some(t) = &f.about.title {
        e["title"] = json!(t);
    }
    if !f.about.env.is_empty() {
        // Sorted by name: the BTreeMap's order.
        e["variables"] = f
            .about
            .env
            .iter()
            .map(|(name, v)| {
                let mut x = json!({"name": name, "required": v.required});
                if let Some(d) = &v.description {
                    x["description"] = json!(d);
                }
                x
            })
            .collect();
    }
    if let Some(s) = &f.signer {
        e["signer"] = s.clone();
    }
    if let Some(s) = &f.sbom {
        e["sbom"] = json!({
            "files": s.files, "bytes": s.bytes, "packages": s.packages,
            "licensed": s.licensed, "licenses": s.licenses,
        });
        e["copyleft"] = json!(s.copyleft);
    }
    e
}

/// The catalog: `entries` sorted by name, read back through the catalog reader (a name twice,
/// a field over its limit and the like are refused here, not by the people who read it).
pub fn document(
    p: &Publisher,
    generated: &str,
    mut entries: Vec<Value>,
) -> Result<Vec<u8>, String> {
    entries.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let mut publisher = json!({"name": p.name, "namespace": p.namespace});
    if let Some(u) = &p.url {
        publisher["url"] = json!(u);
    }
    let doc = json!({
        "catalog_version": cant_registry::catalog::VERSION,
        "publisher": publisher,
        "generated": generated,
        "cans": entries,
    });
    let mut bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    cant_registry::catalog::parse(&bytes, Some(&p.namespace))
        .map_err(|e| format!("the catalog made would be refused: {e}"))?;
    Ok(bytes)
}

/// `cant catalog check`: each of `catalog`'s cans named like one of `official`'s.
pub fn lookalikes(catalog: &cant_registry::catalog::Catalog, official: &[&str]) -> Vec<String> {
    catalog
        .cans
        .iter()
        .filter_map(|e| {
            let o = cant_registry::catalog::lookalike(&e.name, official.iter().copied())?;
            Some(format!(
                "{}: named like Cantainer's {} (people may take one for the other)",
                crate::discover::safe(&e.name),
                crate::discover::safe(o)
            ))
        })
        .collect()
}

/// `cant catalog check --pull`: what the entry `e` claims that the pulled can contradicts:
/// its label (`rights`), the index its tag was pulled as (`pinned`), and who signed it
/// (`signer`, as [`signer_of`] says it). Empty: they agree.
pub fn differences(
    e: &cant_registry::catalog::Entry,
    rights: &Rights,
    pinned: Option<&str>,
    signer: Option<Value>,
) -> Vec<String> {
    let mut diffs = crate::discover::compare(e.rights.as_ref(), rights);
    if let Some(pinned) = pinned
        && pinned != e.newest().index
    {
        diffs.push(format!(
            "the catalog says it is {}; the registry has {pinned}",
            crate::discover::safe(&e.newest().index)
        ));
    }
    for v in &e.variables {
        if !cant_policy::env_passes(&rights.env, &v.name) {
            diffs.push(format!(
                "the catalog describes the variable {}, which the can doesn't receive",
                crate::discover::safe(&v.name)
            ));
        }
    }
    let claimed = e.raw.get("signer").cloned();
    if claimed.is_some() && claimed != signer {
        diffs.push(format!(
            "the catalog says it is signed by {}; it is signed by {}",
            claimed.unwrap_or_default(),
            signer.unwrap_or_else(|| "no one".into())
        ));
    }
    diffs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn facts() -> Facts {
        Facts {
            name: "jq".into(),
            version: "1.8.1".into(),
            description: "Command-line JSON processor".into(),
            about: About {
                category: Some("developer-tools".into()),
                keywords: vec!["json".into()],
                homepage: None,
                ..About::default()
            },
            source: Source::Url {
                template:
                    "https://github.com/jqlang/jq/releases/download/jq-{version}/jq-linux-{arch}"
                        .into(),
                arch: BTreeMap::new(),
                checksums: None,
            },
            remote: Remote {
                index: format!("sha256:{}", "a".repeat(64)),
                platforms: vec![(
                    "linux/amd64".into(),
                    format!("sha256:{}", "b".repeat(64)),
                    900,
                )],
                same: vec!["1".into(), "latest".into()],
            },
            rights: serde_json::from_value(json!({"read": ["$CWD/*"]})).expect("rights"),
            signer: Some(
                json!({"identity": "https://github.com/acme/cans/.github/workflows/publish.yml@refs/heads/main",
                "issuer": "https://token.actions.githubusercontent.com"}),
            ),
            sbom: None,
        }
    }

    fn publisher() -> Publisher {
        Publisher {
            name: "Acme".into(),
            namespace: "ghcr.io/acme".into(),
            url: Some("https://acme.github.io/cans/".into()),
        }
    }

    #[test]
    fn an_entry_says_what_the_can_says() {
        let e = entry(&facts());
        assert_eq!(e["homepage"], "https://github.com/jqlang/jq");
        assert_eq!(e["tags"], json!({"1": "1.8.1", "latest": "1.8.1"}));
        assert_eq!(e["versions"][0]["platforms"][0]["size"], 900);
        assert_eq!(e["rights"], json!({"read": ["$CWD/*"]}));
        assert!(e["label"].as_array().is_some_and(|l| !l.is_empty()));
        assert!(e.get("sbom").is_none());
        assert!(
            e.get("title").is_none() && e.get("variables").is_none(),
            "{e}"
        );
        let bytes = document(&publisher(), "2026-12-23T10:00:00Z", vec![e]).expect("document");
        let c = cant_registry::catalog::parse(&bytes, Some("ghcr.io/acme")).expect("reads");
        assert_eq!(c.cans[0].name, "jq");
        assert_eq!(c.cans[0].rights, Some(facts().rights));
        assert_eq!(
            (c.cans[0].title.as_ref(), c.cans[0].variables.len()),
            (None, 0)
        );
    }

    #[test]
    fn a_title_and_variables_go_into_the_entry_and_are_checked_against_the_can() {
        let mut f = facts();
        f.about.title = Some("jq, the JSON processor".into());
        f.about.env.insert(
            "JQ_COLORS".into(),
            crate::build::canfile::AboutVar {
                required: false,
                description: Some("Its colours".into()),
            },
        );
        f.about.env.insert(
            "API_TOKEN".into(),
            crate::build::canfile::AboutVar {
                required: true,
                description: None,
            },
        );
        f.rights =
            serde_json::from_value(json!({"read": ["$CWD/*"], "env": ["JQ_*", "API_TOKEN"]}))
                .expect("rights");
        let e = entry(&f);
        assert_eq!(e["title"], "jq, the JSON processor");
        assert_eq!(
            e["variables"],
            json!([{"name": "API_TOKEN", "required": true},
                   {"name": "JQ_COLORS", "required": false, "description": "Its colours"}])
        );
        let bytes = document(&publisher(), "2026-12-23T10:00:00Z", vec![e]).expect("document");
        let c = cant_registry::catalog::parse(&bytes, Some("ghcr.io/acme")).expect("reads");
        let jq = &c.cans[0];
        assert_eq!(jq.title.as_deref(), Some("jq, the JSON processor"));
        assert_eq!(jq.variables[0].name, "API_TOKEN");
        assert!(jq.variables[0].required && jq.variables[1].description.is_some());
        // The can as pulled receives both; one that doesn't receive API_TOKEN differs.
        assert!(
            differences(jq, &f.rights, None, None)
                .iter()
                .all(|d| !d.contains("variable"))
        );
        let fewer: Rights =
            serde_json::from_value(json!({"read": ["$CWD/*"], "env": ["JQ_*"]})).expect("rights");
        let d = differences(jq, &fewer, None, None);
        assert!(
            d.iter().any(|d| d
                == "the catalog describes the variable API_TOKEN, which the can doesn't receive"),
            "{d:?}"
        );
    }

    #[test]
    fn the_catalog_is_sorted_and_refused_when_the_reader_would_refuse_it() {
        let mut b = facts();
        b.name = "aaa".into();
        let bytes = document(
            &publisher(),
            "2026-12-23T10:00:00Z",
            vec![entry(&facts()), entry(&b)],
        )
        .expect("document");
        let c = cant_registry::catalog::parse(&bytes, None).expect("reads");
        assert_eq!(c.cans[0].name, "aaa");
        // The same can twice; a description over its limit.
        assert!(
            document(
                &publisher(),
                "2026-12-23T10:00:00Z",
                vec![entry(&facts()), entry(&facts())]
            )
            .is_err()
        );
        let mut long = facts();
        long.description = "x".repeat(301);
        let e =
            document(&publisher(), "2026-12-23T10:00:00Z", vec![entry(&long)]).expect_err("long");
        assert!(e.starts_with("the catalog made would be refused"), "{e}");
    }

    #[test]
    fn upstreams_and_signers_as_a_catalog_says_them() {
        let (u, home) = upstream_of(&Source::Npm {
            package: "@acme/server".into(),
            version: "1.0.0".into(),
        });
        assert_eq!(
            u,
            json!({"type": "npm", "name": "@acme/server", "version": "1.0.0"})
        );
        assert_eq!(
            home.as_deref(),
            Some("https://www.npmjs.com/package/@acme/server")
        );
        let (u, home) = upstream_of(&Source::Pypi {
            package: "acme-mcp".into(),
            version: "2".into(),
        });
        assert_eq!(u["type"], "pypi");
        assert_eq!(home.as_deref(), Some("https://pypi.org/project/acme-mcp/"));
        let (_, home) = upstream_of(&Source::Url {
            template: "https://example.com/x.tar.gz".into(),
            arch: BTreeMap::new(),
            checksums: None,
        });
        assert_eq!(home, None);
        let record = |signer: Option<&str>| cant_registry::signed::Record {
            index: String::new(),
            signer: signer.map(str::to_string),
            issuer: Some("https://token.actions.githubusercontent.com".into()),
            logged: None,
            entry: String::new(),
            build: None,
        };
        assert_eq!(signer_of(&record(None)), None);
        assert_eq!(
            signer_of(&record(Some("key sha256:ab"))),
            Some(json!({"key": "sha256:ab"}))
        );
        assert_eq!(
            signer_of(&record(Some("https://github.com/acme/x"))).map(|v| v["issuer"].clone()),
            Some(json!("https://token.actions.githubusercontent.com"))
        );
        let mut f = facts();
        f.about.homepage = Some("https://jqlang.org/".into());
        f.signer = None;
        let e = entry(&f);
        assert_eq!(e["homepage"], "https://jqlang.org/");
        assert!(e.get("signer").is_none());
    }

    #[test]
    fn a_check_lists_lookalikes_and_what_the_can_contradicts() {
        let mut fake = facts();
        fake.name = "server-memorry".into();
        let bytes = document(
            &publisher(),
            "2026-12-23T10:00:00Z",
            vec![entry(&facts()), entry(&fake)],
        )
        .expect("document");
        let cat = cant_registry::catalog::parse(&bytes, None).expect("reads");
        assert_eq!(
            lookalikes(&cat, &["server-memory", "git"]),
            [
                "server-memorry: named like Cantainer's server-memory (people may take one for the other)"
            ]
        );
        let jq = &cat.cans[0];
        let f = facts();
        let index = f.remote.index.clone();
        assert!(differences(jq, &f.rights, Some(&index), f.signer.clone()).is_empty());
        let other = format!("sha256:{}", "c".repeat(64));
        let d = differences(jq, &Rights::default(), Some(&other), None);
        assert_eq!(d.len(), 3, "{d:?}");
        assert!(d[0].contains("the catalog says it may"), "{d:?}");
        assert!(
            d[1].ends_with(&format!("the registry has {other}")),
            "{d:?}"
        );
        assert!(d[2].ends_with("it is signed by \"no one\""), "{d:?}");
        // A catalog that claims no signer isn't contradicted by one.
        let mut unsigned = facts();
        unsigned.signer = None;
        let bytes = document(&publisher(), "2026-12-23T10:00:00Z", vec![entry(&unsigned)])
            .expect("document");
        let cat = cant_registry::catalog::parse(&bytes, None).expect("reads");
        assert!(differences(&cat.cans[0], &f.rights, None, f.signer).is_empty());
    }

    #[test]
    fn a_publisher_without_a_page_has_none_in_the_catalog() {
        let mut p = publisher();
        p.url = None;
        let bytes = document(&p, "2026-12-23T10:00:00Z", vec![entry(&facts())]).expect("document");
        let doc: Value = serde_json::from_slice(&bytes).expect("json");
        assert!(doc["publisher"].get("url").is_none());
    }
}
