//! The npm adapter (design/CAN-IMPORT.md §3.1; the second brief §6.2): one version of one
//! package, from its version document (`GET /NAME/VERSION`) and its tarball, to a
//! [`PackageDescriptor`].
//!
//! The tarball is the authority: its hash must be the registry's `dist.integrity` (sha512), it
//! is unpacked with the builder's own limits ([`cant_build::archive`]), and its `package.json`
//! gives the programs, scripts, dependencies, engines and license. Nothing in it runs.

use std::collections::BTreeMap;
use std::path::Path;

use base64::Engine as _;
use cant_build::archive;
use serde_json::Value;
use sha2::{Digest as _, Sha512};

use crate::descriptor::{
    self, Artifact, Classification, Diagnostic, Distribution, DocRef, EntryKind, EntryPoint,
    License, PackageDescriptor, RuntimeConstraints, SCHEMA_VERSION, Upstream,
};
use crate::plan::Code;
use crate::reference::{self, NpmName, PackageRef};
use crate::source::{Document, ImportError, MetaRequest, MetadataSource};

/// The registry every npm reference means.
pub const REGISTRY: &str = "https://registry.npmjs.org";

/// The largest tarball read (prettier's is 2.4 MB; the biggest packages run to a few hundred).
pub const MAX_TARBALL: u64 = 256 << 20;

/// MCP SDK packages whose dependents are MCP servers.
const MCP_SDKS: &[&str] = &["@modelcontextprotocol/sdk", "@modelcontextprotocol/server"];

/// Describes `r` (an `npm://` reference) from `source`, unpacking its tarball under `scratch`.
/// Without a version, the `latest` dist-tag chooses one; only that exact version's documents are
/// inputs.
pub fn describe(
    r: &PackageRef,
    source: &dyn MetadataSource,
    scratch: &Path,
) -> Result<PackageDescriptor, ImportError> {
    let PackageRef::Npm { name, version } = r else {
        return Err(ImportError(format!("{r}: not an npm:// reference")));
    };
    let version = match version {
        Some(v) => v.clone(),
        None => latest(name, source)?,
    };
    let vurl = format!("{REGISTRY}/{name}/{version}");
    let vdoc = source.get(&MetaRequest::document(&vurl))?;
    let meta = json(&vdoc)?;
    let tarball_url = text(&meta, &["dist", "tarball"])
        .ok_or_else(|| ImportError(format!("{vurl}: no dist.tarball")))?;
    let integrity = text(&meta, &["dist", "integrity"])
        .filter(|i| i.starts_with("sha512-"))
        .ok_or_else(|| ImportError(format!("{vurl}: no sha512 dist.integrity")))?;
    let tarball = source.get(&MetaRequest {
        url: tarball_url.to_string(),
        max_bytes: MAX_TARBALL,
    })?;
    let got = format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tarball.bytes))
    );
    if got != integrity {
        return Err(ImportError(format!(
            "{tarball_url}: the tarball's integrity is {got}, not the registry's {integrity}"
        )));
    }

    let pkg_dir = unpack(&tarball, scratch)?;
    let manifest = pkg_dir.join("package.json");
    let pkg: Value = std::fs::read(&manifest)
        .map_err(|_| ImportError(format!("{tarball_url}: no package/package.json")))
        .and_then(|b| {
            serde_json::from_slice(&b)
                .map_err(|e| ImportError(format!("{tarball_url}: package.json: {e}")))
        })?;

    let mut diagnostics = Vec::new();
    let mut diag = |code: Code, detail: String| diagnostics.push(Diagnostic { code, detail });
    let unversioned = r.unversioned().to_string();
    for (what, m) in [
        ("version document", &meta),
        ("tarball's package.json", &pkg),
    ] {
        let (n, v) = (text(m, &["name"]), text(m, &["version"]));
        if n != Some(name.to_string().as_str()) || v != Some(version.as_str()) {
            diag(
                Code::IdentityMismatch,
                format!(
                    "the {what} is of {}@{}",
                    n.unwrap_or("(no name)"),
                    v.unwrap_or("(no version)")
                ),
            );
        }
    }

    let mut entry_points = Vec::new();
    for (bin, path) in bins(&pkg, &name.name, &mut diag) {
        if pkg_dir
            .join(&path)
            .symlink_metadata()
            .is_ok_and(|m| m.is_file())
        {
            entry_points.push(EntryPoint {
                name: bin,
                target: path,
                kind: EntryKind::NpmBin,
            });
        } else {
            diag(
                Code::EntrypointMissing,
                format!("bin `{bin}`: `{path}` is not a file in the package"),
            );
        }
    }
    entry_points.sort();

    let scripts = pkg.get("scripts").and_then(Value::as_object);
    let install_scripts = ["preinstall", "install", "postinstall"]
        .iter()
        .any(|s| scripts.is_some_and(|m| m.contains_key(*s)));
    if pkg_dir.join("binding.gyp").exists() || pkg.get("gypfile") == Some(&Value::Bool(true)) {
        diag(
            Code::NativeAddon,
            "binding.gyp: a native addon node-gyp builds at install time".into(),
        );
    }
    let deps = dependencies(&pkg);
    for (dep, spec) in &deps {
        if !registry_spec(spec) {
            diag(
                Code::DependencyUnsupported,
                format!(
                    "dependency `{dep}`: `{}` is not a registry package",
                    spec.escape_debug()
                ),
            );
        }
    }

    let (classification, evidence) = classify(&pkg, &deps);
    let platforms = platforms(&strings(&pkg, "os"), &strings(&pkg, "cpu"));
    let doc = |d: &Document| DocRef {
        url: d.url.clone(),
        sha256: d.sha256.clone(),
    };
    let provenance: BTreeMap<String, String> = [
        ("identity", &vdoc),
        ("version", &vdoc),
        ("artifacts", &vdoc),
        ("entry_points", &tarball),
        ("license", &tarball),
        ("runtime", &tarball),
    ]
    .into_iter()
    .map(|(k, d)| (k.to_string(), d.sha256.clone()))
    .collect();

    let d = PackageDescriptor {
        schema_version: SCHEMA_VERSION,
        package: unversioned,
        requested_version: r.version().map(str::to_string),
        resolved_version: version,
        distribution: Distribution::NpmTarball,
        artifacts: platforms
            .into_iter()
            .map(|p| Artifact {
                url: tarball.url.clone(),
                sha256: tarball.sha256.clone(),
                platform: p.into(),
            })
            .collect(),
        description: text(&pkg, &["description"])
            .filter(|s| descriptor::one_line(s, descriptor::MAX_DESCRIPTION))
            .map(str::to_string),
        upstream: Upstream {
            repository: repository(&pkg),
            homepage: text(&pkg, &["homepage"])
                .filter(|h| descriptor::https(h))
                .map(str::to_string),
        },
        runtime: RuntimeConstraints {
            node: text(&pkg, &["engines", "node"])
                .filter(|s| descriptor::one_line(s, 256))
                .map(str::to_string),
            python: None,
        },
        entry_points,
        env: Vec::new(),
        license: license(&pkg),
        install_scripts,
        yanked: false,
        deprecated: meta.get("deprecated").is_some_and(Value::is_string),
        mutable: false,
        prerelease: false,
        binary: None,
        classification,
        classification_evidence: Some(evidence),
        diagnostics,
        documents: {
            let mut docs = vec![doc(&vdoc), doc(&tarball)];
            docs.sort();
            docs
        },
        provenance,
    };
    // What upstream wrote was kept only where it passes; anything else is a bug here.
    d.check()
        .map_err(|e| ImportError(format!("{r}: {}", e.join("; "))))?;
    Ok(d)
}

/// The version `latest` names.
fn latest(name: &NpmName, source: &dyn MetadataSource) -> Result<String, ImportError> {
    let url = format!("{REGISTRY}/{name}/latest");
    let v = json(&source.get(&MetaRequest::document(&url))?)?;
    let version =
        text(&v, &["version"]).ok_or_else(|| ImportError(format!("{url}: no version")))?;
    reference::exact_semver(version).map_err(|e| ImportError(format!("{url}: {e}")))?;
    Ok(version.to_string())
}

fn json(d: &Document) -> Result<Value, ImportError> {
    serde_json::from_slice(&d.bytes).map_err(|e| ImportError(format!("{}: {e}", d.url)))
}

/// The string at `path` in `v`.
fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    path.iter().try_fold(v, |v, k| v.get(k))?.as_str()
}

/// `key`'s strings (npm's `os` and `cpu`); anything else is ignored.
fn strings(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Writes the tarball under `scratch` and unpacks its `package/` with the builder's limits.
fn unpack(tarball: &Document, scratch: &Path) -> Result<std::path::PathBuf, ImportError> {
    let io = |e: std::io::Error| ImportError(format!("{}: {e}", scratch.display()));
    std::fs::create_dir_all(scratch).map_err(io)?;
    let file = scratch.join("package.tgz");
    std::fs::write(&file, &tarball.bytes).map_err(io)?;
    let dir = scratch.join("package");
    archive::unpack(
        &file,
        archive::Kind::Tar(archive::Compression::Gzip),
        Some("package"),
        &dir,
        |_| true,
    )
    .map_err(|e| ImportError(format!("{}: {e}", tarball.url)))?;
    Ok(dir)
}

/// The package's programs: `bin` as a string (one, named after the package) or an object
/// (name -> path), each path made relative (`./` dropped). Names and paths that can't be a
/// program are diagnosed and left out.
fn bins(pkg: &Value, short: &str, diag: &mut impl FnMut(Code, String)) -> Vec<(String, String)> {
    let raw: Vec<(String, &Value)> = match pkg.get("bin") {
        None => Vec::new(),
        Some(Value::String(_)) => vec![(short.to_string(), &pkg["bin"])],
        Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Some(_) => {
            diag(
                Code::EntrypointMissing,
                "bin is neither a path nor a map of them".into(),
            );
            Vec::new()
        }
    };
    let mut out = Vec::new();
    for (name, path) in raw {
        let Some(path) = path.as_str() else {
            diag(
                Code::EntrypointMissing,
                format!("bin `{}`: not a path", name.escape_debug()),
            );
            continue;
        };
        let path = path.trim_start_matches("./");
        if !descriptor::command_name(&name) {
            diag(
                Code::EntrypointMissing,
                format!("bin `{}`: not a program name", name.escape_debug()),
            );
        } else if !descriptor::inside(path) {
            diag(
                Code::EntrypointMissing,
                format!(
                    "bin `{name}`: `{}` is not inside the package",
                    path.escape_debug()
                ),
            );
        } else {
            out.push((name, path.to_string()));
        }
    }
    out
}

/// `dependencies` and `optionalDependencies`, by name.
fn dependencies(pkg: &Value) -> BTreeMap<String, String> {
    ["dependencies", "optionalDependencies"]
        .iter()
        .filter_map(|k| pkg.get(*k).and_then(Value::as_object))
        .flatten()
        .map(|(n, s)| {
            (
                n.clone(),
                s.as_str().unwrap_or("(not a string)").to_string(),
            )
        })
        .collect()
}

/// Whether a dependency spec names a registry package: a version, range or tag, or an `npm:`
/// alias. Git, GitHub shorthand, files, links, URLs and workspaces all have a `:` or a `/`.
fn registry_spec(spec: &str) -> bool {
    spec.starts_with("npm:") || !(spec.contains(':') || spec.contains('/'))
}

/// A stdio MCP server if it says so (`mcpName`, the MCP Registry's claim) or depends on an MCP
/// SDK; otherwise a command-line program. With the evidence.
fn classify(pkg: &Value, deps: &BTreeMap<String, String>) -> (Classification, String) {
    if let Some(n) = text(pkg, &["mcpName"]) {
        return (
            Classification::StdioMcp,
            format!("declares mcpName `{}`", n.escape_debug()),
        );
    }
    match MCP_SDKS.iter().find(|s| deps.contains_key(**s)) {
        Some(sdk) => (Classification::StdioMcp, format!("depends on {sdk}")),
        None => (
            Classification::Cli,
            "no mcpName and no MCP SDK dependency".into(),
        ),
    }
}

/// The targets npm's `os` and `cpu` allow (`any` without either). A list with names allows
/// only those; `!name` excludes one.
fn platforms(os: &[String], cpu: &[String]) -> Vec<&'static str> {
    if os.is_empty() && cpu.is_empty() {
        return vec!["any"];
    }
    let allows = |list: &[String], name: &str| {
        let positive: Vec<&String> = list.iter().filter(|s| !s.starts_with('!')).collect();
        (positive.is_empty() || positive.iter().any(|s| *s == name))
            && !list.iter().any(|s| s.strip_prefix('!') == Some(name))
    };
    [
        ("linux/amd64", "linux", "x64"),
        ("linux/arm64", "linux", "arm64"),
        ("darwin/arm64", "darwin", "arm64"),
    ]
    .into_iter()
    .filter(|(_, o, c)| allows(os, o) && allows(cpu, c))
    .map(|(p, _, _)| p)
    .collect()
}

/// An SPDX expression, or what upstream wrote instead (`SEE LICENSE IN LICENSE`, `UNLICENSED`,
/// an old `{ "type": ... }`).
fn license(pkg: &Value) -> License {
    let raw = text(pkg, &["license"]).or_else(|| text(pkg, &["license", "type"]));
    let declared_only = |s: &str| s.starts_with("SEE LICENSE") || s == "UNLICENSED";
    match raw.filter(|s| descriptor::one_line(s, 256)) {
        Some(s) if cant_build::canfile::is_spdx_expression(s) && !declared_only(s) => License {
            spdx: Some(s.into()),
            declared: None,
        },
        Some(s) => License {
            spdx: None,
            declared: Some(s.into()),
        },
        None => License::default(),
    }
}

/// The repository as an https:// URL (`git+https://github.com/o/r.git` is
/// `https://github.com/o/r`); other forms are left out.
fn repository(pkg: &Value) -> Option<String> {
    let raw = text(pkg, &["repository", "url"]).or_else(|| text(pkg, &["repository"]))?;
    let url = raw.strip_prefix("git+").unwrap_or(raw);
    let url = url.strip_suffix(".git").unwrap_or(url);
    descriptor::https(url).then(|| url.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::source::FixtureSource;
    use serde_json::json;

    /// A fixture of one npm package version: its version document and a tarball made of
    /// `files` (path under `package/`, contents; a contents of `-> target` is a symlink).
    pub(crate) struct Fake {
        pub dir: tempfile::TempDir,
    }

    pub(crate) fn fake(name: &str, version: &str, meta: Value, files: &[(&str, &str)]) -> Fake {
        fake_with(name, version, meta, files, |_| {})
    }

    pub(crate) fn fake_with(
        name: &str,
        version: &str,
        meta: Value,
        files: &[(&str, &str)],
        edit: impl FnOnce(&mut Value),
    ) -> Fake {
        let mut tar = tar::Builder::new(Vec::new());
        for (path, contents) in files {
            let mut h = tar::Header::new_gnu();
            if let Some(target) = contents.strip_prefix("-> ") {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_size(0);
                h.set_mode(0o777);
                tar.append_link(&mut h, format!("package/{path}"), target)
                    .expect("link");
            } else {
                h.set_size(contents.len() as u64);
                h.set_mode(0o644);
                tar.append_data(&mut h, format!("package/{path}"), contents.as_bytes())
                    .expect("file");
            }
        }
        let raw = tar.into_inner().expect("tar");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &raw).expect("gzip");
        let tgz = gz.finish().expect("gzip");
        let short = name.rsplit('/').next().expect("name");
        let tarball = format!("{REGISTRY}/{name}/-/{short}-{version}.tgz");
        let integrity = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(Sha512::digest(&tgz))
        );
        let mut doc = json!({"name": name, "version": version,
            "dist": {"tarball": tarball, "integrity": integrity}});
        for (k, v) in meta.as_object().expect("object") {
            doc[k] = v.clone();
        }
        edit(&mut doc);
        let docb = serde_json::to_vec(&doc).expect("json");
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("documents")).expect("mkdir");
        let mut index = BTreeMap::new();
        for (url, bytes) in [
            (format!("{REGISTRY}/{name}/{version}"), &docb),
            (tarball, &tgz),
        ] {
            let h = crate::sha256_hex(bytes);
            std::fs::write(dir.path().join("documents").join(&h), bytes).expect("doc");
            index.insert(url, h);
        }
        let latest = serde_json::to_vec(&json!({"name": name, "version": version})).expect("json");
        let h = crate::sha256_hex(&latest);
        std::fs::write(dir.path().join("documents").join(&h), &latest).expect("doc");
        index.insert(format!("{REGISTRY}/{name}/latest"), h);
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::to_vec(&index).expect("json"),
        )
        .expect("index");
        Fake { dir }
    }

    fn package_json(name: &str, version: &str, extra: Value) -> String {
        let mut v = json!({"name": name, "version": version});
        for (k, x) in extra.as_object().expect("object") {
            v[k] = x.clone();
        }
        v.to_string()
    }

    fn run(f: &Fake, r: &str) -> Result<PackageDescriptor, ImportError> {
        let src = FixtureSource::open(f.dir.path()).expect("fixture");
        let scratch = tempfile::tempdir().expect("scratch");
        describe(&PackageRef::parse(r).expect("ref"), &src, scratch.path())
    }

    fn codes(d: &PackageDescriptor) -> Vec<Code> {
        d.diagnostics.iter().map(|g| g.code).collect()
    }

    #[test]
    fn a_plain_cli_is_described_from_its_tarball() {
        let pj = package_json(
            "tool",
            "1.2.3",
            json!({"bin": "./bin/tool.js", "license": "MIT", "description": "A tool",
                "homepage": "https://tool.test", "engines": {"node": ">=20"},
                "repository": {"type": "git", "url": "git+https://github.com/o/tool.git"}}),
        );
        let f = fake(
            "tool",
            "1.2.3",
            json!({}),
            &[
                ("package.json", &pj),
                ("bin/tool.js", "#!/usr/bin/env node\n"),
            ],
        );
        let d = run(&f, "npm://tool@1.2.3").expect("descriptor");
        assert_eq!(d.package, "npm://tool");
        assert_eq!(d.resolved_version, "1.2.3");
        assert_eq!(d.entry_points.len(), 1);
        assert_eq!(
            (
                d.entry_points[0].name.as_str(),
                d.entry_points[0].target.as_str()
            ),
            ("tool", "bin/tool.js")
        );
        assert_eq!(d.license.spdx.as_deref(), Some("MIT"));
        assert_eq!(d.runtime.node.as_deref(), Some(">=20"));
        assert_eq!(
            d.upstream.repository.as_deref(),
            Some("https://github.com/o/tool")
        );
        assert_eq!(d.classification, Classification::Cli);
        assert_eq!(d.artifacts.len(), 1);
        assert_eq!(d.artifacts[0].platform, "any");
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
        assert!(!d.install_scripts && !d.deprecated);
        assert_eq!(d.documents.len(), 2);

        // Without a version, `latest` chooses it; the request stays unversioned.
        let d = run(&f, "npm://tool").expect("latest");
        assert_eq!(
            (d.resolved_version.as_str(), d.requested_version.as_deref()),
            ("1.2.3", None)
        );
    }

    #[test]
    fn what_the_tarball_says_is_diagnosed() {
        let pj = package_json(
            "other",
            "9.9.9",
            json!({"bin": {"a": "a.js", "b": "../escape.js", "c": "missing.js", "bad name": "a.js", "d": 3},
                "scripts": {"postinstall": "node setup.js"}, "gypfile": true,
                "dependencies": {"ok": "^1", "alias": "npm:other@1", "g": "github:o/r", "f": "file:../x"},
                "optionalDependencies": {"u": "https://x.test/u.tgz"},
                "license": "SEE LICENSE IN LICENSE", "description": "two\nlines",
                "homepage": "http://insecure.test", "os": ["linux"], "cpu": ["!x64"]}),
        );
        let f = fake_with(
            "x",
            "1.0.0",
            json!({"deprecated": "use y"}),
            &[("package.json", &pj), ("a.js", "")],
            |d| {
                d["name"] = json!("x");
            },
        );
        let d = run(&f, "npm://x@1.0.0").expect("descriptor");
        let mut c = codes(&d);
        c.sort();
        assert_eq!(
            c,
            [
                Code::DependencyUnsupported,
                Code::DependencyUnsupported,
                Code::DependencyUnsupported,
                Code::EntrypointMissing,
                Code::EntrypointMissing,
                Code::EntrypointMissing,
                Code::EntrypointMissing,
                Code::IdentityMismatch,
                Code::NativeAddon,
            ],
            "{:#?}",
            d.diagnostics
        );
        assert_eq!(
            d.entry_points
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            ["a"]
        );
        assert!(d.install_scripts && d.deprecated);
        assert_eq!(
            d.license.declared.as_deref(),
            Some("SEE LICENSE IN LICENSE")
        );
        assert_eq!(
            (d.description.as_deref(), d.upstream.homepage.as_deref()),
            (None, None)
        );
        assert_eq!(
            d.artifacts
                .iter()
                .map(|a| a.platform.as_str())
                .collect::<Vec<_>>(),
            ["linux/arm64"]
        );
        assert!(
            d.diagnostics
                .iter()
                .any(|g| g.detail == "the tarball's package.json is of other@9.9.9")
        );
    }

    #[test]
    fn mcp_servers_are_recognised_by_their_claim_or_sdk() {
        let deps = |names: &[&str]| {
            names
                .iter()
                .map(|n| (n.to_string(), "^1".to_string()))
                .collect()
        };
        assert_eq!(
            classify(&json!({"mcpName": "io.github.o/x"}), &BTreeMap::new()),
            (
                Classification::StdioMcp,
                "declares mcpName `io.github.o/x`".into()
            )
        );
        assert_eq!(
            classify(&json!({}), &deps(&["@modelcontextprotocol/sdk"])),
            (
                Classification::StdioMcp,
                "depends on @modelcontextprotocol/sdk".into()
            )
        );
        assert_eq!(classify(&json!({}), &deps(&["zod"])).0, Classification::Cli);
    }

    #[test]
    fn npm_fields_are_read_strictly() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(platforms(&[], &[]), ["any"]);
        assert_eq!(platforms(&s(&["darwin"]), &[]), ["darwin/arm64"]);
        assert_eq!(platforms(&s(&["!win32"]), &s(&["x64"])), ["linux/amd64"]);
        assert!(platforms(&s(&["win32"]), &[]).is_empty());
        for spec in ["^1.2.3", "latest", "1.x", ">=2 <3", "npm:a@1", "*", ""] {
            assert!(registry_spec(spec), "{spec}");
        }
        for spec in [
            "git+https://x/y.git",
            "o/r",
            "file:..",
            "link:x",
            "workspace:*",
            "https://x",
        ] {
            assert!(!registry_spec(spec), "{spec}");
        }
        assert_eq!(
            license(&json!({"license": {"type": "MIT"}}))
                .spdx
                .as_deref(),
            Some("MIT")
        );
        assert_eq!(
            license(&json!({"license": "UNLICENSED"}))
                .declared
                .as_deref(),
            Some("UNLICENSED")
        );
        assert_eq!(license(&json!({})), License::default());
        assert_eq!(
            repository(&json!({"repository": "https://gitlab.test/o/r"})).as_deref(),
            Some("https://gitlab.test/o/r")
        );
        assert_eq!(repository(&json!({"repository": "github:o/r"})), None);
        let mut d = |_: Code, _: String| {};
        assert!(bins(&json!({"bin": ["x"]}), "x", &mut d).is_empty());
        assert!(bins(&json!({}), "x", &mut d).is_empty());
        assert_eq!(strings(&json!({"os": ["linux", 3]}), "os"), ["linux"]);
    }

    #[test]
    fn a_tarball_that_doesnt_check_out_is_an_error() {
        let pj = package_json("t", "1.0.0", json!({"bin": "a.js"}));
        let files = [("package.json", pj.as_str()), ("a.js", "")];
        let bad = fake_with("t", "1.0.0", json!({}), &files, |d| {
            d["dist"]["integrity"] = json!("sha512-AAAA");
        });
        assert!(
            run(&bad, "npm://t@1.0.0")
                .expect_err("integrity")
                .0
                .contains("not the registry's")
        );
        let sha1 = fake_with("t", "1.0.0", json!({}), &files, |d| {
            d["dist"]["integrity"] = json!("sha1-AAAA");
        });
        assert!(
            run(&sha1, "npm://t@1.0.0")
                .expect_err("sha1")
                .0
                .contains("no sha512")
        );
        let none = fake_with("t", "1.0.0", json!({}), &files, |d| {
            d["dist"] = json!({});
        });
        assert!(
            run(&none, "npm://t@1.0.0")
                .expect_err("tarball")
                .0
                .contains("no dist.tarball")
        );
        let out = fake(
            "t",
            "1.0.0",
            json!({}),
            &[("package.json", &pj), ("a.js", "-> ../../etc/passwd")],
        );
        assert!(
            run(&out, "npm://t@1.0.0").is_err(),
            "a link out of the package"
        );
        let empty = fake("t", "1.0.0", json!({}), &[("README", "x")]);
        assert!(
            run(&empty, "npm://t@1.0.0")
                .expect_err("no package.json")
                .0
                .contains("no package/package.json")
        );
        let broken = fake("t", "1.0.0", json!({}), &[("package.json", "{")]);
        assert!(
            run(&broken, "npm://t@1.0.0")
                .expect_err("bad json")
                .0
                .contains("package.json:")
        );
        assert!(
            run(&broken, "npm://t@2.0.0")
                .expect_err("not recorded")
                .0
                .contains("not in the fixture")
        );
        let src = FixtureSource::open(broken.dir.path()).expect("fixture");
        let e = describe(
            &PackageRef::parse("pypi://t").expect("ref"),
            &src,
            broken.dir.path(),
        )
        .expect_err("pypi");
        assert!(e.0.contains("not an npm:// reference"), "{e}");
    }

    #[test]
    fn latest_must_name_an_exact_version() {
        let f = fake("t", "1.0.0", json!({}), &[("package.json", "{}")]);
        let src = FixtureSource::open(f.dir.path()).expect("fixture");
        let PackageRef::Npm { name, .. } = PackageRef::parse("npm://t").expect("ref") else {
            panic!("an npm reference");
        };
        assert_eq!(latest(&name, &src).expect("latest"), "1.0.0");
        let docs = f.dir.path().join("documents");
        let index: BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(f.dir.path().join("index.json")).expect("index"))
                .expect("json");
        for (bytes, why) in [
            (&b"{\"version\": \"next\"}"[..], "not an exact version"),
            (b"{}", "no version"),
            (b"[", ""),
        ] {
            // Rewritten under a new hash and re-indexed, so the fixture still checks out.
            let new = crate::sha256_hex(bytes);
            std::fs::write(docs.join(&new), bytes).expect("doc");
            let mut idx = index.clone();
            idx.insert(format!("{REGISTRY}/t/latest"), new);
            std::fs::write(
                f.dir.path().join("index.json"),
                serde_json::to_vec(&idx).expect("json"),
            )
            .expect("index");
            let src = FixtureSource::open(f.dir.path()).expect("fixture");
            assert!(latest(&name, &src).expect_err(why).0.contains(why));
        }
    }

    /// server-memory 2.2.3 as npm served it on 2026-12-27 (testdata/npm), described offline.
    #[test]
    fn the_recorded_server_memory_is_an_mcp_server_with_one_program() {
        let src = FixtureSource::open(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/npm/server-memory-2.2.3"),
        )
        .expect("fixture");
        let scratch = tempfile::tempdir().expect("scratch");
        let r = PackageRef::parse("npm://@modelcontextprotocol/server-memory@2.2.3").expect("ref");
        let d = describe(&r, &src, scratch.path()).expect("descriptor");
        assert_eq!(d.entry_points.len(), 1);
        assert_eq!(d.entry_points[0].target, "dist/index.js");
        assert_eq!(d.classification, Classification::StdioMcp);
        assert_eq!(
            d.classification_evidence.as_deref(),
            Some("declares mcpName `io.github.modelcontextprotocol/server-memory`")
        );
        assert_eq!(d.runtime.node.as_deref(), Some(">=24"));
        assert_eq!(
            d.license.declared.as_deref(),
            Some("SEE LICENSE IN LICENSE")
        );
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
    }

    /// The pilot (CAN-IMPORT.md §9.3): server-memory 2.2.3 imported with the override its
    /// rights need has the label of the hand-written cantainer/cans recipe (at 3e7be06),
    /// description aside.
    #[test]
    fn the_imported_server_memory_has_the_recipes_label() {
        use crate::plan::{Overrides, Ruleset, RuntimeTable, Status, TargetSet, plan_import};
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata");
        let src = FixtureSource::open(&here.join("npm/server-memory-2.2.3")).expect("fixture");
        let scratch = tempfile::tempdir().expect("scratch");
        let r = PackageRef::parse("npm://@modelcontextprotocol/server-memory@2.2.3").expect("ref");
        let d = describe(&r, &src, scratch.path()).expect("descriptor");
        let overrides = Overrides::parse(
            &std::fs::read_to_string(
                here.join("plans/npm-mcp-server-memory-override/overrides.toml"),
            )
            .expect("overrides"),
        )
        .expect("parse");
        let plan = plan_import(
            &r,
            &d,
            &Ruleset::CURRENT,
            &overrides,
            &TargetSet::parse("linux/amd64 linux/arm64 darwin/arm64").expect("targets"),
            &RuntimeTable::builtin(),
        )
        .expect("plan");
        assert_eq!(plan.status, Status::ReadyForLock, "{:?}", plan.reasons);
        let opts = cant_build::canfile::Options::default();
        let draft = cant_build::canfile::parse(&plan.canfile.expect("draft"), opts).expect("draft");
        let recipe = cant_build::canfile::parse(
            &std::fs::read_to_string(here.join("npm/server-memory-2.2.3.recipe.Canfile"))
                .expect("recipe"),
            opts,
        )
        .expect("recipe");
        let mut label = draft.manifest.clone();
        label.description = recipe.manifest.description.clone();
        assert_eq!(label, recipe.manifest);
        assert_eq!(draft.canfile.build.runtime, recipe.canfile.build.runtime);
        assert_eq!(draft.canfile.build.npm, recipe.canfile.build.npm);
        assert_eq!(draft.canfile.build.base, recipe.canfile.build.base);
        assert_eq!(draft.canfile.build.darwin, recipe.canfile.build.darwin);
    }
}
