//! A CycloneDX 1.6 SBOM for a can (spec §6): one component per package that contributed
//! files, and one `file` component per shipped file with its SHA-256.
//!
//! Package ownership comes from `cant build` (the packages it knows), else from the packing
//! machine's package manager (`dpkg-query`, or `rpm`). Files no package owns are listed
//! without one. A package's license is its SPDX expression, or a license file in the can
//! (Debian's copyright files); packages under a copyleft license are marked
//! (`cantainer:copyleft`), so their source can be pointed to (CANS.md §8).

use std::collections::BTreeMap;
use std::process::Command;

use serde_json::{Value, json};

/// A shipped file: its path in the can, the host file it came from, and its digest.
#[derive(Debug, Clone, Copy)]
pub struct Shipped<'a> {
    pub path: &'a str,
    pub host: &'a std::path::Path,
    pub digest: &'a str,
}

/// A package the can's files come from, as `cant build` knows it: every file at or under
/// `prefix` (a path in the can) belongs to it, unless a longer prefix claims it; its
/// `license_file` belongs to it wherever it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePackage {
    pub purl: String,
    pub name: String,
    pub version: String,
    /// An SPDX expression, as the package declares it.
    pub license: Option<String>,
    /// A file in the can that states the package's licenses, when there is no expression
    /// (Debian's `usr/share/doc/<package>/copyright`).
    pub license_file: Option<String>,
    /// Packages compiled into this one's files (a Go program's modules): listed inside its
    /// component, owning no file of their own.
    pub embedded: Vec<Embedded>,
    /// Where its source is (design/CANS.md §8): written as `source-distribution` references.
    pub sources: Vec<SourceRef>,
    /// The distribution source package it was built from, as (name, version): Debian's
    /// `libc6` comes from `glibc`, and a binNMU's version differs from its source's.
    /// Vulnerability databases such as OSV list Debian advisories by source package.
    pub source_package: Option<(String, String)>,
    pub prefix: String,
}

/// A file of a package's source, by URL and SHA-256 (lowercase hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceRef {
    pub url: String,
    pub sha256: String,
}

/// CycloneDX `externalReferences` for a package's sources.
fn source_references(sources: &[SourceRef]) -> Value {
    sources
        .iter()
        .map(|s| {
            json!({
                "type": "source-distribution",
                "url": s.url,
                "hashes": [{ "alg": "SHA-256", "content": s.sha256 }],
            })
        })
        .collect()
}

/// A package compiled into another (a Go module in a Go program).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Embedded {
    pub purl: String,
    pub name: String,
    pub version: String,
    /// An SPDX expression, if known.
    pub license: Option<String>,
    /// Where its source is.
    pub sources: Vec<SourceRef>,
}

/// SPDX license identifiers (by prefix) whose terms ask for the source to be made available
/// when binaries are distributed: strong and weak copyleft. Errs on the side of listing.
const COPYLEFT_IDS: &[&str] = &[
    "AGPL",
    "GPL",
    "LGPL",
    "MPL",
    "EPL",
    "EUPL",
    "CDDL",
    "OSL",
    "CPL",
    "MS-RL",
    "CC-BY-SA",
    "Sleepycat",
    // MongoDB's Server Side Public License: AGPL-3.0 with a wider service clause; not OSI-approved.
    "SSPL",
];

/// Whether an SPDX expression names a copyleft license anywhere in it (`MIT OR GPL-2.0` too:
/// which choice a distributor takes isn't recorded, so the source is pointed to anyway).
pub fn copyleft_expression(expr: &str) -> bool {
    expr.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '+')))
        .any(|token| {
            COPYLEFT_IDS.iter().any(|id| {
                token.strip_prefix(id).is_some_and(|rest| {
                    rest.is_empty()
                        || rest.starts_with(['-', '+', '.'])
                        || rest.starts_with(char::is_numeric)
                })
            })
        })
}

/// Whether a package's source must be pinned (design/CANS.md §8): its license is copyleft, or
/// `cant` can't tell what it is (no SPDX expression). Failing closed: a license written in
/// words (pygit2's "GPLv2 with linking exception") would otherwise ship without its source.
pub fn needs_source(license: Option<&str>) -> bool {
    license.is_none_or(copyleft_expression)
}

/// Whether a license statement in free text (a Debian copyright file) mentions a copyleft
/// license: a `License:` field naming one, or the license's name in words.
pub fn copyleft_text(text: &str) -> bool {
    const NAMES: &[&str] = &[
        "General Public License",
        "Mozilla Public License",
        "Eclipse Public License",
        "European Union Public Licen",
        "Common Development and Distribution License",
        "Sleepycat",
    ];
    text.lines().any(|l| {
        l.strip_prefix("License:").is_some_and(|v| {
            copyleft_expression(v.replace(" or ", " OR ").replace(" and ", " AND ").trim())
        })
    }) || NAMES.iter().any(|n| text.contains(n))
}

#[derive(Debug, Clone)]
struct Package {
    name: String,
    version: String,
    arch: String,
    kind: &'static str, // "deb" or "rpm"
}

fn os_release() -> (String, String) {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_default()
    };
    (get("ID"), get("VERSION_ID"))
}

/// Owner package of each host path, by asking dpkg (in one call) or rpm.
fn owners(paths: &[&std::path::Path]) -> BTreeMap<std::path::PathBuf, Package> {
    if paths.is_empty() {
        return BTreeMap::new();
    }
    if let Ok(o) = Command::new("dpkg-query").arg("-S").args(paths).output() {
        let mut out = parse_dpkg_search(&String::from_utf8_lossy(&o.stdout));
        let mut names: Vec<String> = out.values().map(|p| p.name.clone()).collect();
        names.sort();
        names.dedup();
        if !names.is_empty()
            && let Ok(v) = Command::new("dpkg-query")
                .args(["-W", "-f", "${Package} ${Version} ${Architecture}\n"])
                .args(&names)
                .output()
        {
            apply_dpkg_versions(&mut out, &String::from_utf8_lossy(&v.stdout));
        }
        if !out.is_empty() {
            return out;
        }
    }
    let mut out = BTreeMap::new();
    for path in paths {
        if let Ok(o) = Command::new("rpm")
            .args([
                "-qf",
                "--queryformat",
                "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n",
            ])
            .arg(path)
            .output()
            && o.status.success()
            && let Some(pkg) = parse_rpm_query(&String::from_utf8_lossy(&o.stdout))
        {
            out.insert(path.to_path_buf(), pkg);
        }
    }
    out
}

/// `dpkg-query -S` output ("libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6"; a path in
/// several packages names them all, the first is taken) as path → package, versions empty.
/// Diversion lines ("diversion by dash from: /bin/sh") name no owner and are skipped.
fn parse_dpkg_search(text: &str) -> BTreeMap<std::path::PathBuf, Package> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with("diversion by ") {
            continue;
        }
        let Some((pkgs, path)) = line.split_once(": ") else {
            continue;
        };
        let pkg = pkgs.split(", ").next().unwrap_or(pkgs);
        let (name, arch) = pkg.split_once(':').unwrap_or((pkg, ""));
        out.insert(
            std::path::PathBuf::from(path),
            Package {
                name: name.into(),
                version: String::new(),
                arch: arch.into(),
                kind: "deb",
            },
        );
    }
    out
}

/// Fills in versions and architectures from `dpkg-query -W` output ("NAME VERSION ARCH" lines).
fn apply_dpkg_versions(out: &mut BTreeMap<std::path::PathBuf, Package>, text: &str) {
    let versions: BTreeMap<&str, (&str, &str)> = text
        .lines()
        .filter_map(|l| {
            let mut p = l.split(' ');
            Some((p.next()?, (p.next()?, p.next()?)))
        })
        .collect();
    for pkg in out.values_mut() {
        if let Some((ver, arch)) = versions.get(pkg.name.as_str()) {
            pkg.version = (*ver).to_string();
            pkg.arch = (*arch).to_string();
        }
    }
}

/// `rpm -qf --queryformat "%{NAME} %{VERSION}-%{RELEASE} %{ARCH}"` output as a package.
fn parse_rpm_query(text: &str) -> Option<Package> {
    let mut p = text.split_whitespace();
    let (n, v, a) = (p.next()?, p.next()?, p.next()?);
    Some(Package {
        name: n.into(),
        version: v.into(),
        arch: a.into(),
        kind: "rpm",
    })
}

/// The SBOM component of a package `cant build` knows: its license (an expression, or the
/// license file in the can), and whether it is copyleft, from either.
fn library(p: &SourcePackage, files: &[Shipped<'_>]) -> Value {
    let mut c = json!({ "type": "library", "bom-ref": p.purl, "name": p.name, "version": p.version, "purl": p.purl });
    let mut properties = Vec::new();
    let mut copyleft = p.license.as_deref().is_some_and(copyleft_expression);
    if let Some(l) = &p.license {
        c["licenses"] = json!([{ "expression": l }]);
    } else if let Some(file) = &p.license_file {
        c["licenses"] = json!([{ "license": { "name": format!("see {file}") } }]);
        properties.push(json!({ "name": "cantainer:license-file", "value": file }));
        let text = files
            .iter()
            .find(|f| f.path == file)
            .and_then(|f| std::fs::read(f.host).ok());
        copyleft |= text.is_some_and(|t| copyleft_text(&String::from_utf8_lossy(&t)));
    }
    if copyleft {
        properties.push(json!({ "name": "cantainer:copyleft", "value": "true" }));
    }
    if let Some((name, version)) = &p.source_package {
        properties.push(json!({ "name": "cantainer:source-package", "value": name }));
        properties.push(json!({ "name": "cantainer:source-version", "value": version }));
    }
    if !properties.is_empty() {
        c["properties"] = Value::Array(properties);
    }
    if !p.sources.is_empty() {
        c["externalReferences"] = source_references(&p.sources);
    }
    if !p.embedded.is_empty() {
        c["components"] = p
            .embedded
            .iter()
            .map(|e| {
                let mut m = json!({ "type": "library", "bom-ref": e.purl, "name": e.name, "version": e.version, "purl": e.purl });
                if let Some(l) = &e.license {
                    m["licenses"] = json!([{ "expression": l }]);
                    if copyleft_expression(l) {
                        m["properties"] = json!([{ "name": "cantainer:copyleft", "value": "true" }]);
                    }
                }
                if !e.sources.is_empty() {
                    m["externalReferences"] = source_references(&e.sources);
                }
                m
            })
            .collect();
    }
    c
}

fn purl(p: &Package, distro: &(String, String)) -> String {
    format!(
        "pkg:{}/{}/{}@{}?arch={}&distro={}-{}",
        p.kind, distro.0, p.name, p.version, p.arch, distro.0, distro.1
    )
}

/// The SBOM document.
pub fn build(name: &str, version: &str, files: &[Shipped<'_>], timestamp: &str) -> Value {
    build_with(name, version, files, timestamp, &[], &BTreeMap::new())
}

/// The SBOM, with packages `cant build` knows (`known`) and the upstream digests of files it
/// changed (`pedigree`, can path → SHA-256).
pub fn build_with(
    name: &str,
    version: &str,
    files: &[Shipped<'_>],
    timestamp: &str,
    known: &[SourcePackage],
    pedigree: &BTreeMap<String, String>,
) -> Value {
    build_for(
        &crate::layout::this_platform(),
        name,
        version,
        files,
        timestamp,
        known,
        pedigree,
    )
}

/// [`build_with`] for a can of `platform`. Its metadata names the platform; a darwin can's
/// files are never looked up in this machine's package database (they aren't this machine's),
/// and macOS itself is the platform the can needs, not a package in it.
pub fn build_for(
    platform: &crate::layout::Platform,
    name: &str,
    version: &str,
    files: &[Shipped<'_>],
    timestamp: &str,
    known: &[SourcePackage],
    pedigree: &BTreeMap<String, String>,
) -> Value {
    let darwin = platform.os == "darwin";
    let distro = os_release();
    let hosts: Vec<&std::path::Path> = files.iter().map(|f| f.host).collect();
    let owners = if darwin {
        BTreeMap::new()
    } else {
        owners(&hosts)
    };
    let mut packages: BTreeMap<String, Value> = BTreeMap::new();
    let mut components: Vec<Value> = Vec::new();
    for f in files {
        let owner = owners.get(f.host).filter(|p| !p.version.is_empty());
        let mut file = json!({
            "type": "file",
            "bom-ref": format!("file:{}", f.path),
            "name": f.path,
            "hashes": [{ "alg": "SHA-256", "content": f.digest.trim_start_matches("sha256:") }],
        });
        if let Some(upstream) = pedigree.get(f.path) {
            file["pedigree"] = json!({
                "ancestors": [{
                    "type": "file",
                    "name": f.path,
                    "hashes": [{ "alg": "SHA-256", "content": upstream }],
                }],
                "notes": "stripped by cant build",
            });
        }
        let under = |p: &&SourcePackage| {
            f.path == p.prefix || f.path.starts_with(&format!("{}/", p.prefix))
        };
        let states = |p: &&SourcePackage| p.license_file.as_deref() == Some(f.path);
        // A license file several packages share (libgcc-s1's is gcc-14-base's) belongs to
        // the package it sits in.
        let source = known
            .iter()
            .find(|p| states(p) && under(p))
            .or_else(|| known.iter().find(states))
            .or_else(|| known.iter().filter(under).max_by_key(|p| p.prefix.len()));
        if let Some(p) = source {
            packages
                .entry(p.purl.clone())
                .or_insert_with(|| library(p, files));
            file["properties"] = json!([{ "name": "cantainer:package", "value": p.purl }]);
        } else if let Some(p) = owner {
            let purl = purl(p, &distro);
            packages.entry(purl.clone()).or_insert_with(|| {
                json!({ "type": "library", "bom-ref": purl, "name": p.name, "version": p.version, "purl": purl })
            });
            file["properties"] = json!([{ "name": "cantainer:package", "value": purl }]);
        } else {
            file["properties"] = json!([{ "name": "cantainer:package", "value": "unknown" }]);
        }
        components.push(file);
    }
    let mut all: Vec<Value> = packages.into_values().collect();
    all.extend(components);
    let mut properties = vec![json!({
        "name": "cantainer:platform",
        "value": format!("{}/{}", platform.os, platform.architecture),
    })];
    if darwin {
        properties.push(json!({ "name": "cantainer:requires", "value": "macOS 14" }));
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{ "type": "application", "name": "cant", "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "application", "bom-ref": "can", "name": name, "version": version },
            "properties": properties,
        },
        "components": all,
    })
}

/// Every `source-distribution` reference in an SBOM (nested components too), once each, in
/// order: where the sources of the can's packages are (design/CANS.md §8). References without
/// an https URL or a SHA-256 are left out.
pub fn source_refs(sbom: &Value) -> Vec<SourceRef> {
    fn walk(list: &Value, out: &mut Vec<SourceRef>) {
        for c in list.as_array().into_iter().flatten() {
            for r in c["externalReferences"].as_array().into_iter().flatten() {
                if r["type"] != "source-distribution" {
                    continue;
                }
                let sha = r["hashes"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|h| h["alg"] == "SHA-256")
                    .and_then(|h| h["content"].as_str());
                if let (Some(url), Some(sha)) = (r["url"].as_str(), sha)
                    && !out.iter().any(|s| s.url == url)
                {
                    out.push(SourceRef {
                        url: url.to_string(),
                        sha256: sha.to_string(),
                    });
                }
            }
            walk(&c["components"], out);
        }
    }
    let mut out = Vec::new();
    walk(&sbom["components"], &mut out);
    out
}

/// The packages an SBOM marks copyleft (`cantainer:copyleft`) without saying where their
/// source is (no `source-distribution` reference), as "name version": a can that mustn't be
/// published as it is (design/CANS.md §8).
pub fn copyleft_without_source(sbom: &Value) -> Vec<String> {
    fn walk(list: &Value, out: &mut Vec<String>) {
        for c in list.as_array().into_iter().flatten() {
            let copyleft = c["properties"].as_array().is_some_and(|p| {
                p.iter()
                    .any(|p| p["name"] == "cantainer:copyleft" && p["value"] == "true")
            });
            let has_source = c["externalReferences"]
                .as_array()
                .is_some_and(|r| r.iter().any(|r| r["type"] == "source-distribution"));
            if copyleft && !has_source {
                out.push(format!(
                    "{} {}",
                    c["name"].as_str().unwrap_or("?"),
                    c["version"].as_str().unwrap_or("?")
                ));
            }
            walk(&c["components"], out);
        }
    }
    let mut out = Vec::new();
    walk(&sbom["components"], &mut out);
    out
}

/// What `cant inspect` says about an installed can's contents, from its `sbom.json` and
/// `tree.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    /// Files in the root.
    pub files: usize,
    /// Their total size.
    pub bytes: u64,
    /// Packages the files come from.
    pub packages: usize,
    /// Of those, how many declare a license.
    pub licensed: usize,
    /// The copyleft ones, as "name version".
    pub copyleft: Vec<String>,
    /// License (an SPDX id, a license name or an expression, as the SBOM writes it) → how
    /// many packages declare it.
    pub licenses: std::collections::BTreeMap<String, usize>,
    /// When it was packed or built (`metadata.timestamp`), as written.
    pub built: Option<String>,
}

impl Summary {
    /// Reads the summary of the can installed in `dir`. A missing or unreadable SBOM leaves
    /// the package counts and the time empty; the tree is required.
    pub fn read(dir: &std::path::Path) -> Result<Summary, crate::Error> {
        let path = dir.join("tree.json");
        let bytes = std::fs::read(&path).map_err(|e| crate::Error::Io {
            path: path.clone(),
            source: e,
        })?;
        let tree: crate::tree::Tree = serde_json::from_slice(&bytes)
            .map_err(|e| crate::Error::Invalid(vec![format!("{}: {e}", path.display())]))?;
        let files: Vec<_> = tree
            .entries
            .iter()
            .filter(|e| e.kind == crate::tree::Kind::File)
            .collect();
        let mut summary = Summary {
            files: files.len(),
            bytes: files.iter().filter_map(|e| e.size).sum(),
            ..Summary::default()
        };
        let sbom: Option<Value> = std::fs::read(dir.join("sbom.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(sbom) = sbom {
            // Packages, including those compiled into another (nested components).
            fn walk<'a>(list: &'a Value, out: &mut Vec<&'a Value>) {
                for c in list.as_array().into_iter().flatten() {
                    if c["type"] == "library" {
                        out.push(c);
                        walk(&c["components"], out);
                    }
                }
            }
            let mut libraries: Vec<&Value> = Vec::new();
            walk(&sbom["components"], &mut libraries);
            summary.packages = libraries.len();
            summary.licensed = libraries
                .iter()
                .filter(|c| c["licenses"].as_array().is_some_and(|l| !l.is_empty()))
                .count();
            for c in &libraries {
                for l in c["licenses"].as_array().into_iter().flatten() {
                    let name = l["license"]["id"]
                        .as_str()
                        .or_else(|| l["license"]["name"].as_str())
                        .or_else(|| l["expression"].as_str());
                    if let Some(name) = name {
                        *summary.licenses.entry(name.to_string()).or_default() += 1;
                    }
                }
            }
            summary.copyleft = libraries
                .iter()
                .filter(|c| {
                    c["properties"].as_array().is_some_and(|p| {
                        p.iter()
                            .any(|p| p["name"] == "cantainer:copyleft" && p["value"] == "true")
                    })
                })
                .map(|c| {
                    format!(
                        "{} {}",
                        c["name"].as_str().unwrap_or("?"),
                        c["version"].as_str().unwrap_or("?")
                    )
                })
                .collect();
            summary.built = sbom["metadata"]["timestamp"].as_str().map(str::to_string);
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_dpkg_versions, parse_dpkg_search, parse_rpm_query};

    #[test]
    fn the_summary_counts_files_packages_licenses_and_copyleft() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("tree.json"),
            r#"{"version":1,"entrypoint":{"path":"bin/x"},"entries":[
                {"path":"bin","type":"dir"},
                {"path":"bin/x","type":"file","size":10,"digest":"sha256:00"},
                {"path":"lib/y","type":"file","size":5,"digest":"sha256:01"},
                {"path":"lib/z","type":"symlink","target":"y"}]}"#,
        )
        .expect("tree");
        // Without an SBOM: the files only.
        let s = super::Summary::read(dir.path()).expect("summary");
        assert_eq!((s.files, s.bytes, s.packages), (2, 15, 0));
        assert!(s.licenses.is_empty() && s.built.is_none());
        std::fs::write(
            dir.path().join("sbom.json"),
            r#"{"metadata":{"timestamp":"2026-12-16T09:12:00Z"},"components":[
                {"type":"library","name":"a","version":"1","licenses":[{"license":{"id":"MIT"}}],
                 "components":[{"type":"library","name":"a-inner","version":"2",
                                "licenses":[{"license":{"id":"MIT"}}]}]},
                {"type":"library","name":"libc6","version":"2.41",
                 "licenses":[{"license":{"id":"LGPL-2.1-or-later"}},{"license":{"name":"Custom"}}],
                 "properties":[{"name":"cantainer:copyleft","value":"true"}]},
                {"type":"library","name":"b","version":"3","licenses":[{"expression":"MIT OR Apache-2.0"}]},
                {"type":"library","name":"c","version":"4"},
                {"type":"library","name":"d","version":"5","licenses":[{"license":{"url":"https://x"}}]},
                {"type":"file","name":"bin/x"}]}"#,
        )
        .expect("sbom");
        let s = super::Summary::read(dir.path()).expect("summary");
        // d declares a license by URL only: licensed, but no name to count.
        assert_eq!((s.packages, s.licensed), (6, 5));
        assert_eq!(s.copyleft, ["libc6 2.41"]);
        assert_eq!(s.built.as_deref(), Some("2026-12-16T09:12:00Z"));
        let licenses: Vec<_> = s.licenses.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        assert_eq!(
            licenses,
            [
                ("Custom", 1),
                ("LGPL-2.1-or-later", 1),
                ("MIT", 2),
                ("MIT OR Apache-2.0", 1)
            ]
        );
        // It serializes as cant inspect --json prints it.
        let v = serde_json::to_value(&s).expect("json");
        assert_eq!(v["licenses"]["MIT"], 2);
        assert_eq!(v["copyleft"][0], "libc6 2.41");
    }

    #[test]
    fn dpkg_output_is_read_into_packages() {
        let mut out = parse_dpkg_search(
            "libc6:amd64: /usr/lib/x86_64-linux-gnu/libc.so.6\n\
             diversion by dash from: /bin/sh\n\
             diversion by dash to: /bin/sh.distrib\n\
             libfoo1:arm64, libfoo-dev:arm64: /usr/lib/libfoo.so.1\n\
             coreutils: /usr/bin/cat\n\
             garbage line\n",
        );
        assert_eq!(out.len(), 3, "{out:?}");
        let libc = &out[std::path::Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6")];
        assert_eq!(
            (libc.name.as_str(), libc.arch.as_str(), libc.kind),
            ("libc6", "amd64", "deb")
        );
        assert_eq!(
            out[std::path::Path::new("/usr/lib/libfoo.so.1")].name,
            "libfoo1"
        );
        assert_eq!(out[std::path::Path::new("/usr/bin/cat")].arch, "");
        apply_dpkg_versions(
            &mut out,
            "libc6 2.41-12 amd64\ncoreutils 9.7-3 arm64\nincomplete 1.0\n",
        );
        let libc = &out[std::path::Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6")];
        assert_eq!(libc.version, "2.41-12");
        let cat = &out[std::path::Path::new("/usr/bin/cat")];
        assert_eq!(
            (cat.version.as_str(), cat.arch.as_str()),
            ("9.7-3", "arm64")
        );
        // A package dpkg didn't list keeps an empty version.
        assert_eq!(
            out[std::path::Path::new("/usr/lib/libfoo.so.1")].version,
            ""
        );
    }

    #[test]
    fn rpm_output_is_read_into_a_package() {
        let p = parse_rpm_query("glibc 2.41-5.fc42 x86_64\n").expect("parsed");
        assert_eq!(
            (p.name.as_str(), p.version.as_str(), p.arch.as_str(), p.kind),
            ("glibc", "2.41-5.fc42", "x86_64", "rpm")
        );
        assert!(parse_rpm_query("").is_none());
        assert!(parse_rpm_query("glibc 2.41\n").is_none());
    }

    #[test]
    fn summaries_count_files_packages_and_licenses() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tree = serde_json::json!({"version": 1, "entrypoint": {"path": "a"}, "entries": [
            {"path": "a", "type": "file", "size": 10, "digest": format!("sha256:{}", "a".repeat(64))},
            {"path": "b", "type": "file", "size": 5, "digest": format!("sha256:{}", "b".repeat(64))},
            {"path": "d", "type": "dir"}
        ]});
        std::fs::write(dir.path().join("tree.json"), tree.to_string()).expect("tree");
        let only_tree = super::Summary::read(dir.path()).expect("summary");
        assert_eq!(
            only_tree,
            super::Summary {
                files: 2,
                bytes: 15,
                ..Default::default()
            }
        );
        let known = [
            super::SourcePackage {
                purl: "pkg:npm/x@1".into(),
                name: "x".into(),
                version: "1".into(),
                license: Some("MIT".into()),
                license_file: None,
                embedded: Vec::new(),
                sources: Vec::new(),
                source_package: None,
                prefix: "a".into(),
            },
            super::SourcePackage {
                purl: "pkg:npm/y@1".into(),
                name: "y".into(),
                version: "1".into(),
                license: None,
                license_file: None,
                embedded: Vec::new(),
                sources: Vec::new(),
                source_package: None,
                prefix: "b".into(),
            },
        ];
        let host = std::path::Path::new("/nonexistent/x");
        let shipped: Vec<super::Shipped> = ["a", "b"]
            .iter()
            .map(|p| super::Shipped {
                path: p,
                host,
                digest: "sha256:00",
            })
            .collect();
        let sbom = super::build_with(
            "can",
            "1",
            &shipped,
            "2026-11-29T00:00:00Z",
            &known,
            &Default::default(),
        );
        std::fs::write(dir.path().join("sbom.json"), sbom.to_string()).expect("sbom");
        let s = super::Summary::read(dir.path()).expect("summary");
        assert_eq!((s.packages, s.licensed), (2, 1));
        assert!(s.copyleft.is_empty());
        assert_eq!(s.built.as_deref(), Some("2026-11-29T00:00:00Z"));
        // The tree is required.
        std::fs::write(dir.path().join("tree.json"), "{").expect("bad");
        assert!(super::Summary::read(dir.path()).is_err());
        std::fs::remove_file(dir.path().join("tree.json")).expect("rm");
        assert!(super::Summary::read(dir.path()).is_err());
    }

    #[test]
    fn copyleft_licenses_are_recognised() {
        use super::{copyleft_expression as e, copyleft_text as t};
        // Sources: copyleft, or a license `cant` can't read.
        assert!(super::needs_source(None));
        assert!(super::needs_source(Some("MIT OR GPL-2.0")));
        assert!(!super::needs_source(Some("MIT")));
        for yes in [
            "GPL-3.0-or-later WITH GCC-exception-3.1",
            "LGPL-2.1+",
            "MIT OR GPL-2.0",
            "(Apache-2.0 AND MPL-2.0)",
            "AGPL-3.0-only",
            "Sleepycat",
            "EPL-2.0",
            "CC-BY-SA-4.0",
            "GPL2",
            "SSPL-1.0",
            "Apache-2.0 AND SSPL-1.0",
        ] {
            assert!(e(yes), "{yes}");
        }
        for no in [
            "MIT",
            "Apache-2.0 AND BSD-3-Clause",
            "ISC",
            "CC-BY-4.0",
            "LicenseRef-GPLish",
            "MPLX",
            "SSPLX",
            "",
        ] {
            assert!(!e(no), "{no}");
        }
        // Debian copyright files: DEP-5 fields, in Debian's lowercase "or"/"and" too, or the
        // license named in words.
        assert!(t("Files: *\nLicense: BSD-2-clause or GPL-2\n"));
        assert!(t("License: LGPL-2.1+\n"));
        assert!(t(
            "under the terms of the GNU Lesser General Public License"
        ));
        assert!(t(
            "This is the Debian GNU/Linux prepackaged version of the GNU compiler.\n\
                   GCC is licensed under the GNU General Public License"
        ));
        assert!(!t("Files: *\nLicense: MIT\n\nLicense: BSD-3-clause\n"));
        assert!(!t("Permission is hereby granted, free of charge"));
    }

    #[test]
    fn build_is_build_with_nothing_known() {
        let other = std::path::Path::new("/nonexistent/x");
        let files = [super::Shipped {
            path: "opt/app/run",
            host: other,
            digest: "sha256:aa",
        }];
        assert_eq!(
            super::build("can", "1", &files, "t"),
            super::build_with("can", "1", &files, "t", &[], &Default::default())
        );
    }

    #[test]
    fn a_shared_license_file_belongs_to_the_package_it_sits_in() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gpl = dir.path().join("gcc");
        std::fs::write(&gpl, "License: GPL-3+ with GCC-exception-3.1\n").expect("write");
        let other = std::path::Path::new("/nonexistent/x");
        let files = [
            super::Shipped {
                path: "usr/lib/libgcc_s.so.1",
                host: other,
                digest: "sha256:aa",
            },
            super::Shipped {
                path: "usr/share/doc/gcc-14-base/copyright",
                host: &gpl,
                digest: "sha256:bb",
            },
        ];
        let copyright = "usr/share/doc/gcc-14-base/copyright";
        let deb = |name: &str, prefix: &str| super::SourcePackage {
            purl: format!("pkg:deb/debian/{name}@14"),
            name: name.into(),
            version: "14".into(),
            license: None,
            license_file: Some(copyright.into()),
            embedded: Vec::new(),
            sources: Vec::new(),
            source_package: Some(("gcc-14".into(), "14.2.0-19".into())),
            prefix: prefix.into(),
        };
        // libgcc-s1 first: its documentation is gcc-14-base's.
        let known = [
            deb("libgcc-s1", "usr/lib/libgcc_s.so.1"),
            deb("gcc-14-base", "usr/share/doc/gcc-14-base"),
        ];
        let sbom = super::build_with("can", "1", &files, "t", &known, &Default::default());
        let components = sbom["components"].as_array().expect("components");
        let owner = |path: &str| {
            components.iter().find(|c| c["name"] == path).expect(path)["properties"][0]["value"]
                .clone()
        };
        assert_eq!(owner(copyright), "pkg:deb/debian/gcc-14-base@14");
        assert_eq!(
            owner("usr/lib/libgcc_s.so.1"),
            "pkg:deb/debian/libgcc-s1@14"
        );
        let libgcc = components
            .iter()
            .find(|c| c["type"] == "library" && c["name"] == "libgcc-s1")
            .expect("libgcc-s1");
        assert_eq!(
            libgcc["licenses"][0]["license"]["name"],
            format!("see {copyright}")
        );
        // Its source package, for scanners that look Debian advisories up by source.
        let property = |name: &str| {
            libgcc["properties"]
                .as_array()
                .expect("properties")
                .iter()
                .find(|p| p["name"] == name)
                .map(|p| p["value"].clone())
        };
        assert_eq!(property("cantainer:source-package"), Some("gcc-14".into()));
        assert_eq!(
            property("cantainer:source-version"),
            Some("14.2.0-19".into())
        );
    }

    #[test]
    fn a_license_file_stands_in_for_an_expression_and_marks_copyleft() {
        let dir = tempfile::tempdir().expect("tempdir");
        let lgpl = dir.path().join("libc6");
        std::fs::write(&lgpl, "Format: …\nFiles: *\nLicense: LGPL-2.1+\n").expect("write");
        let mit = dir.path().join("libfoo");
        std::fs::write(&mit, "License: MIT\n").expect("write");
        let other = std::path::Path::new("/nonexistent/x");
        let files = [
            super::Shipped {
                path: "usr/lib/libc.so.6",
                host: other,
                digest: "sha256:aa",
            },
            super::Shipped {
                path: "usr/share/doc/libc6/copyright",
                host: &lgpl,
                digest: "sha256:bb",
            },
            super::Shipped {
                path: "usr/lib/libfoo.so",
                host: other,
                digest: "sha256:cc",
            },
            super::Shipped {
                path: "usr/share/doc/libfoo/copyright",
                host: &mit,
                digest: "sha256:dd",
            },
            super::Shipped {
                path: "usr/lib/libbar.so",
                host: other,
                digest: "sha256:ee",
            },
        ];
        let deb = |name: &str, lib: &str, file: Option<&str>| super::SourcePackage {
            purl: format!("pkg:deb/debian/{name}@1"),
            name: name.into(),
            version: "1".into(),
            license: None,
            license_file: file.map(Into::into),
            embedded: Vec::new(),
            sources: Vec::new(),
            source_package: None,
            prefix: lib.into(),
        };
        let known = [
            deb(
                "libc6",
                "usr/lib/libc.so.6",
                Some("usr/share/doc/libc6/copyright"),
            ),
            deb(
                "libfoo",
                "usr/lib/libfoo.so",
                Some("usr/share/doc/libfoo/copyright"),
            ),
            // The license file named but not shipped: no text to read, so not marked.
            deb(
                "libbar",
                "usr/lib/libbar.so",
                Some("usr/share/doc/libbar/copyright"),
            ),
        ];
        let sbom = super::build_with("can", "1", &files, "t", &known, &Default::default());
        let lib = |name: &str| {
            sbom["components"]
                .as_array()
                .expect("components")
                .iter()
                .find(|c| c["type"] == "library" && c["name"] == name)
                .expect(name)
                .clone()
        };
        let libc = lib("libc6");
        assert_eq!(
            libc["licenses"][0]["license"]["name"],
            "see usr/share/doc/libc6/copyright"
        );
        assert_eq!(
            libc["properties"],
            serde_json::json!([
                { "name": "cantainer:license-file", "value": "usr/share/doc/libc6/copyright" },
                { "name": "cantainer:copyleft", "value": "true" },
            ])
        );
        assert_eq!(
            lib("libfoo")["properties"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            lib("libbar")["properties"].as_array().map(Vec::len),
            Some(1)
        );

        std::fs::write(
            dir.path().join("tree.json"),
            r#"{"version": 1, "entrypoint": {"path": "a"}, "entries": []}"#,
        )
        .expect("tree");
        std::fs::write(dir.path().join("sbom.json"), sbom.to_string()).expect("sbom");
        let s = super::Summary::read(dir.path()).expect("summary");
        assert_eq!(s.copyleft, ["libc6 1"]);
        assert_eq!((s.packages, s.licensed), (3, 3));
    }

    #[test]
    fn compiled_in_modules_are_nested_and_counted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = std::path::Path::new("/nonexistent/x");
        let files = [super::Shipped {
            path: "opt/can/t/tool",
            host,
            digest: "sha256:aa",
        }];
        let module = |name: &str, license: Option<&str>| super::Embedded {
            purl: format!("pkg:golang/{name}@v1"),
            name: name.into(),
            version: "v1".into(),
            license: license.map(Into::into),
            sources: if license.is_some_and(super::copyleft_expression) {
                vec![super::SourceRef {
                    url: format!("https://proxy.golang.org/{name}/@v/v1.zip"),
                    sha256: "ab".repeat(32),
                }]
            } else {
                Vec::new()
            },
        };
        let known = [super::SourcePackage {
            purl: "pkg:generic/tool@1".into(),
            name: "tool".into(),
            version: "1".into(),
            license: None,
            license_file: None,
            embedded: vec![
                module("github.com/hashicorp/go-version", Some("MPL-2.0")),
                module("golang.org/x/sys", Some("BSD-3-Clause")),
                module("example.com/unknown", None),
            ],
            sources: vec![super::SourceRef {
                url: "https://example.com/tool-1.tar.gz".into(),
                sha256: "cd".repeat(32),
            }],
            source_package: None,
            prefix: "opt/can/t".into(),
        }];
        let sbom = super::build_with("can", "1", &files, "t", &known, &Default::default());
        let tool = &sbom["components"][0];
        assert_eq!(tool["name"], "tool");
        let nested = tool["components"].as_array().expect("nested");
        assert_eq!(nested.len(), 3);
        assert_eq!(
            nested[0]["purl"],
            "pkg:golang/github.com/hashicorp/go-version@v1"
        );
        assert_eq!(nested[0]["licenses"][0]["expression"], "MPL-2.0");
        assert_eq!(nested[0]["properties"][0]["name"], "cantainer:copyleft");
        assert_eq!(
            nested[0]["externalReferences"],
            serde_json::json!([{
                "type": "source-distribution",
                "url": "https://proxy.golang.org/github.com/hashicorp/go-version/@v/v1.zip",
                "hashes": [{ "alg": "SHA-256", "content": "ab".repeat(32) }],
            }])
        );
        assert!(nested[1]["externalReferences"].is_null());
        // All of them, once each: the program's, then the nested module's.
        let refs = super::source_refs(&sbom);
        assert_eq!(
            refs.iter().map(|r| r.url.as_str()).collect::<Vec<_>>(),
            [
                "https://example.com/tool-1.tar.gz",
                "https://proxy.golang.org/github.com/hashicorp/go-version/@v/v1.zip"
            ]
        );
        assert!(super::source_refs(&serde_json::json!({})).is_empty());
        // Every copyleft package here says where its source is.
        assert!(super::copyleft_without_source(&sbom).is_empty());
        let missing = serde_json::json!({"components": [
            {"type": "library", "name": "libc6", "version": "2.41",
             "properties": [{"name": "cantainer:copyleft", "value": "true"}]},
            {"type": "library", "name": "tool", "version": "1", "components": [
                {"type": "library", "name": "m", "version": "v1",
                 "properties": [{"name": "cantainer:copyleft", "value": "true"}],
                 "externalReferences": [{"type": "website", "url": "https://x"}]}
            ]},
            {"type": "library", "name": "mit", "version": "1"}
        ]});
        assert_eq!(
            super::copyleft_without_source(&missing),
            ["libc6 2.41", "m v1"]
        );
        assert!(
            super::source_refs(&serde_json::json!({"components": [{"externalReferences": [
                {"type": "website", "url": "https://x"},
                {"type": "source-distribution", "url": "https://y"}
            ]}]}))
            .is_empty()
        );
        assert_eq!(
            tool["externalReferences"][0]["url"],
            "https://example.com/tool-1.tar.gz"
        );
        assert!(nested[1]["properties"].is_null());
        assert!(nested[2]["licenses"].is_null());
        std::fs::write(
            dir.path().join("tree.json"),
            r#"{"version": 1, "entrypoint": {"path": "a"}, "entries": []}"#,
        )
        .expect("tree");
        std::fs::write(dir.path().join("sbom.json"), sbom.to_string()).expect("sbom");
        let s = super::Summary::read(dir.path()).expect("summary");
        assert_eq!((s.packages, s.licensed), (4, 2));
        assert_eq!(s.copyleft, ["github.com/hashicorp/go-version v1"]);
    }

    #[test]
    fn known_packages_and_pedigree_are_recorded() {
        let host = std::path::Path::new("/nonexistent/x");
        let shipped = |path| super::Shipped {
            path,
            host,
            digest: "sha256:aa",
        };
        let files = [
            shipped("opt/can/m/bin/node"),
            shipped("opt/can/m/app/node_modules/zod/index.js"),
            shipped("opt/can/m/app/node_modules/zod/node_modules/x/y.js"),
            shipped("opt/can/m/LICENSE"),
            shipped("opt/can/m/licenses/res/LICENSE"),
        ];
        let pkg =
            |purl: &str, name: &str, prefix: &str, license: Option<&str>| super::SourcePackage {
                purl: purl.into(),
                name: name.into(),
                version: "1".into(),
                license: license.map(Into::into),
                license_file: None,
                embedded: Vec::new(),
                sources: Vec::new(),
                source_package: None,
                prefix: prefix.into(),
            };
        let mut res = pkg(
            "pkg:generic/res",
            "res",
            "opt/can/m/data/res.bin",
            Some("Apache-2.0"),
        );
        res.license_file = Some("opt/can/m/licenses/res/LICENSE".into());
        let known = [
            res,
            pkg(
                "pkg:generic/node@1",
                "node",
                "opt/can/m/bin/node",
                Some("MIT"),
            ),
            pkg(
                "pkg:npm/zod@1",
                "zod",
                "opt/can/m/app/node_modules/zod",
                Some("MIT"),
            ),
            pkg(
                "pkg:npm/x@1",
                "x",
                "opt/can/m/app/node_modules/zod/node_modules/x",
                None,
            ),
        ];
        let pedigree = [("opt/can/m/bin/node".to_string(), "upstream".to_string())].into();
        let s = super::build_with("m", "1", &files, "t", &known, &pedigree);
        let comps = s["components"].as_array().expect("components");
        let by = |r: &str| comps.iter().find(|c| c["bom-ref"] == r).expect(r).clone();
        assert_eq!(by("pkg:npm/zod@1")["licenses"][0]["expression"], "MIT");
        assert!(by("pkg:npm/x@1").get("licenses").is_none());
        let owner = |f: &str| by(&format!("file:{f}"))["properties"][0]["value"].clone();
        assert_eq!(
            owner("opt/can/m/app/node_modules/zod/index.js"),
            "pkg:npm/zod@1"
        );
        assert_eq!(
            owner("opt/can/m/app/node_modules/zod/node_modules/x/y.js"),
            "pkg:npm/x@1",
            "the longest prefix wins"
        );
        assert_eq!(owner("opt/can/m/LICENSE"), "unknown");
        assert_eq!(
            owner("opt/can/m/licenses/res/LICENSE"),
            "pkg:generic/res",
            "a package's license file is its own, outside its prefix too"
        );
        let node = by("file:opt/can/m/bin/node");
        assert_eq!(
            node["pedigree"]["ancestors"][0]["hashes"][0]["content"],
            "upstream"
        );
        assert!(by("file:opt/can/m/LICENSE").get("pedigree").is_none());
    }
}
