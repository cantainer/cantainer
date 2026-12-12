//! A CycloneDX 1.6 SBOM for a can (spec §6): one component per package that contributed
//! files, and one `file` component per shipped file with its SHA-256.
//!
//! Package ownership comes from the packing machine's package manager (`dpkg-query`, or
//! `rpm`). Files no package owns are listed without one. Licenses are not filled in yet.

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
/// `prefix` (a path in the can) belongs to it, unless a longer prefix claims it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePackage {
    pub purl: String,
    pub name: String,
    pub version: String,
    /// An SPDX expression, as the package declares it.
    pub license: Option<String>,
    pub prefix: String,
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
    let distro = os_release();
    let hosts: Vec<&std::path::Path> = files.iter().map(|f| f.host).collect();
    let owners = owners(&hosts);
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
        let source = known
            .iter()
            .filter(|p| f.path == p.prefix || f.path.starts_with(&format!("{}/", p.prefix)))
            .max_by_key(|p| p.prefix.len());
        if let Some(p) = source {
            packages.entry(p.purl.clone()).or_insert_with(|| {
                let mut c = json!({ "type": "library", "bom-ref": p.purl, "name": p.name, "version": p.version, "purl": p.purl });
                if let Some(l) = &p.license {
                    c["licenses"] = json!([{ "expression": l }]);
                }
                c
            });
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
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [{ "type": "application", "name": "cant", "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "application", "bom-ref": "can", "name": name, "version": version },
        },
        "components": all,
    })
}

/// What `cant inspect` says about an installed can's contents, from its `sbom.json` and
/// `tree.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    /// Files in the root.
    pub files: usize,
    /// Their total size.
    pub bytes: u64,
    /// Packages the files come from.
    pub packages: usize,
    /// Of those, how many declare a license.
    pub licensed: usize,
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
            let libraries: Vec<&Value> = sbom["components"]
                .as_array()
                .map(|c| c.iter().filter(|c| c["type"] == "library").collect())
                .unwrap_or_default();
            summary.packages = libraries.len();
            summary.licensed = libraries
                .iter()
                .filter(|c| c["licenses"].as_array().is_some_and(|l| !l.is_empty()))
                .count();
            summary.built = sbom["metadata"]["timestamp"].as_str().map(str::to_string);
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_dpkg_versions, parse_dpkg_search, parse_rpm_query};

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
                prefix: "a".into(),
            },
            super::SourcePackage {
                purl: "pkg:npm/y@1".into(),
                name: "y".into(),
                version: "1".into(),
                license: None,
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
        assert_eq!(s.built.as_deref(), Some("2026-11-29T00:00:00Z"));
        // The tree is required.
        std::fs::write(dir.path().join("tree.json"), "{").expect("bad");
        assert!(super::Summary::read(dir.path()).is_err());
        std::fs::remove_file(dir.path().join("tree.json")).expect("rm");
        assert!(super::Summary::read(dir.path()).is_err());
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
        ];
        let pkg =
            |purl: &str, name: &str, prefix: &str, license: Option<&str>| super::SourcePackage {
                purl: purl.into(),
                name: name.into(),
                version: "1".into(),
                license: license.map(Into::into),
                prefix: prefix.into(),
            };
        let known = [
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
        let node = by("file:opt/can/m/bin/node");
        assert_eq!(
            node["pedigree"]["ancestors"][0]["hashes"][0]["content"],
            "upstream"
        );
        assert!(by("file:opt/can/m/LICENSE").get("pedigree").is_none());
    }
}
