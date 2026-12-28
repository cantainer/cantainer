//! The PyPI adapter (design/CAN-IMPORT.md §3.2; 15.5): one version of one project, from its
//! version document (`GET /pypi/NAME/VERSION/json`) and one of its wheels, to a
//! [`PackageDescriptor`].
//!
//! The wheel is the authority: its SHA-256 must be PyPI's, it is opened with the builder's own
//! limits ([`cant_build::archive`]) and only two of its files are read, `METADATA` (name,
//! version, dependencies, license, `Requires-Python`) and `entry_points.txt` (the programs).
//! Nothing in it runs or is imported. Which wheels fit which target is the builder's rule
//! ([`cant_build::wheels`]), applied by the planner.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cant_build::{archive, wheels};
use serde_json::{Value, json};

use crate::descriptor::{
    self, Artifact, Classification, Diagnostic, Distribution, DocRef, EntryKind, EntryPoint,
    License, PackageDescriptor, RuntimeConstraints, SCHEMA_VERSION, Upstream,
};
use crate::plan::Code;
use crate::reference::{self, PackageRef, PypiName};
use crate::source::{Document, ImportError, MetaRequest, MetadataSource};

/// The index every pypi reference means.
pub const INDEX: &str = "https://pypi.org/pypi";

/// The largest wheel read (most are under a few MB; a few native ones run to hundreds).
pub const MAX_WHEEL: u64 = 256 << 20;

/// The largest `METADATA` or `entry_points.txt` read.
pub const MAX_METADATA: u64 = 1 << 20;

/// MCP SDKs whose dependents are MCP servers: the official SDK and FastMCP.
const MCP_SDKS: &[&str] = &["mcp", "fastmcp"];

/// Describes `r` (a `pypi://` reference) from `source`, reading one wheel under `scratch`.
/// Without a version, PyPI's latest release chooses one; only that version's documents are
/// inputs.
pub fn describe(
    r: &PackageRef,
    source: &dyn MetadataSource,
    scratch: &Path,
) -> Result<PackageDescriptor, ImportError> {
    let PackageRef::Pypi { name, version } = r else {
        return Err(ImportError(format!("{r}: not a pypi:// reference")));
    };
    let version = match version {
        Some(v) => v.clone(),
        None => latest(name, source)?,
    };
    let vurl = format!("{INDEX}/{}/{version}/json", name.as_str());
    let vdoc = source.get(&MetaRequest::document(&vurl))?;
    let meta = json(&vdoc)?;
    let info = &meta["info"];

    let mut diagnostics = Vec::new();
    let mut diag = |code: Code, detail: String| diagnostics.push(Diagnostic { code, detail });
    identity(
        "version document",
        name,
        &version,
        text(info, "name"),
        text(info, "version"),
        &mut diag,
    );

    let files = release_files(&meta, &vurl)?;
    let wheel_files: Vec<&File> = files.iter().filter(|f| f.wheel).collect();
    let artifacts: Vec<Artifact> = files
        .iter()
        .filter_map(|f| {
            platform(f).map(|p| Artifact {
                url: f.url.clone(),
                sha256: f.sha256.clone(),
                platform: p.into(),
            })
        })
        .collect();

    // The wheel read: the pure one if there is one, else the first by name.
    let read = wheel_files
        .iter()
        .find(|f| wheels::is_pure(&f.filename))
        .or_else(|| wheel_files.first())
        .copied();
    let (wheel, wheel_doc) = match read {
        Some(f) => {
            let doc = source.get(&MetaRequest {
                url: f.url.clone(),
                max_bytes: MAX_WHEEL,
            })?;
            if doc.sha256 != f.sha256 {
                return Err(ImportError(format!(
                    "{}: the wheel's SHA-256 is {}, not PyPI's {}",
                    f.url, doc.sha256, f.sha256
                )));
            }
            (Some(open_wheel(&doc, scratch)?), Some(doc))
        }
        None => (None, None),
    };

    let mut entry_points = Vec::new();
    let mut requires_python = text(info, "requires_python").map(str::to_string);
    let mut license_meta = json!({
        "license_expression": info["license_expression"],
        "license": info["license"],
        "classifier": info["classifiers"],
    });
    let mut summary = text(info, "summary").map(str::to_string);
    let mut urls = project_urls(info);
    let (mut classification, mut evidence) = (Classification::Cli, None);
    if let Some(w) = &wheel {
        let m = &w.metadata;
        identity(
            "wheel's METADATA",
            name,
            &version,
            m.first("Name"),
            m.first("Version"),
            &mut diag,
        );
        requires_python = m.first("Requires-Python").map(str::to_string);
        license_meta = json!({
            "license_expression": m.first("License-Expression"),
            "license": m.first("License"),
            "classifier": m.all("Classifier"),
        });
        summary = m.first("Summary").map(str::to_string);
        urls = metadata_urls(m);
        let requires = m.all("Requires-Dist");
        for dep in &requires {
            if direct_reference(dep) {
                diag(
                    Code::DependencyUnsupported,
                    format!(
                        "dependency `{}`: a direct reference, not a PyPI package",
                        dep.escape_debug()
                    ),
                );
            }
        }
        (classification, evidence) = classify(m, &requires);
        entry_points = programs(w, &mut diag);
    }

    let license = license(&license_meta);
    let doc = |d: &Document| DocRef {
        url: d.url.clone(),
        sha256: d.sha256.clone(),
    };
    let from_wheel = wheel_doc.as_ref().unwrap_or(&vdoc);
    let provenance: BTreeMap<String, String> = [
        ("identity", &vdoc),
        ("version", &vdoc),
        ("artifacts", &vdoc),
        ("entry_points", from_wheel),
        ("license", from_wheel),
        ("runtime", from_wheel),
    ]
    .into_iter()
    .map(|(k, d)| (k.to_string(), d.sha256.clone()))
    .collect();
    let mut documents: Vec<DocRef> = [Some(&vdoc), wheel_doc.as_ref()]
        .into_iter()
        .flatten()
        .map(doc)
        .collect();
    documents.sort();

    let d = PackageDescriptor {
        schema_version: SCHEMA_VERSION,
        package: r.unversioned().to_string(),
        requested_version: r.version().map(str::to_string),
        resolved_version: version,
        distribution: if wheel_files.is_empty() {
            Distribution::SourceBuild
        } else {
            Distribution::Wheel
        },
        artifacts,
        description: summary.filter(|s| descriptor::one_line(s, descriptor::MAX_DESCRIPTION)),
        upstream: urls,
        runtime: RuntimeConstraints {
            node: None,
            python: requires_python.filter(|s| descriptor::one_line(s, 256)),
        },
        entry_points,
        env: Vec::new(),
        license,
        install_scripts: false,
        yanked: info["yanked"].as_bool().unwrap_or(false),
        deprecated: false,
        mutable: false,
        prerelease: false,
        binary: None,
        classification,
        classification_evidence: evidence,
        diagnostics,
        documents,
        provenance,
    };
    // What upstream wrote was kept only where it passes; anything else is a bug here.
    d.check()
        .map_err(|e| ImportError(format!("{r}: {}", e.join("; "))))?;
    Ok(d)
}

/// The version PyPI calls latest (`info.version` of the project's document).
fn latest(name: &PypiName, source: &dyn MetadataSource) -> Result<String, ImportError> {
    let url = format!("{INDEX}/{}/json", name.as_str());
    let v = json(&source.get(&MetaRequest::document(&url))?)?;
    let version =
        text(&v["info"], "version").ok_or_else(|| ImportError(format!("{url}: no version")))?;
    reference::pep440_normal(version).map_err(|e| ImportError(format!("{url}: {e}")))
}

/// A diagnostic when a document names another project or version than the one asked for.
fn identity(
    what: &str,
    name: &PypiName,
    version: &str,
    n: Option<&str>,
    v: Option<&str>,
    diag: &mut impl FnMut(Code, String),
) {
    let same_name = n.is_some_and(|n| reference::pep503(n) == name.as_str());
    let same_version = v.is_some_and(|v| reference::pep440_normal(v).as_deref() == Ok(version));
    if !(same_name && same_version) {
        diag(
            Code::IdentityMismatch,
            format!(
                "the {what} is of {} {}",
                n.unwrap_or("(no name)").escape_debug(),
                v.unwrap_or("(no version)").escape_debug()
            ),
        );
    }
}

fn json(d: &Document) -> Result<Value, ImportError> {
    serde_json::from_slice(&d.bytes).map_err(|e| ImportError(format!("{}: {e}", d.url)))
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str().filter(|s| !s.is_empty())
}

/// One file of the release.
struct File {
    filename: String,
    url: String,
    sha256: String,
    wheel: bool,
}

/// The release's wheels and sdists (`urls`), each with an https:// URL and a SHA-256; other
/// kinds (eggs, Windows installers) are left out.
fn release_files(meta: &Value, vurl: &str) -> Result<Vec<File>, ImportError> {
    let bad = |what: &str| ImportError(format!("{vurl}: {what}"));
    let mut out = Vec::new();
    for f in meta["urls"].as_array().ok_or_else(|| bad("no urls"))? {
        let kind = text(f, "packagetype").unwrap_or_default();
        let filename = text(f, "filename").ok_or_else(|| bad("a file without a filename"))?;
        let wheel = kind == "bdist_wheel" && filename.ends_with(".whl");
        if !(wheel || kind == "sdist") {
            continue;
        }
        let url = text(f, "url")
            .filter(|u| descriptor::https(u) && u.ends_with(&format!("/{filename}")))
            .ok_or_else(|| bad(&format!("{filename}: no https:// URL of that name")))?;
        let sha256 = text(&f["digests"], "sha256")
            .map(str::to_ascii_lowercase)
            .filter(|h| descriptor::sha256(h))
            .ok_or_else(|| bad(&format!("{filename}: no SHA-256")))?;
        out.push(File {
            filename: filename.to_string(),
            url: url.to_string(),
            sha256,
            wheel,
        });
    }
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(out)
}

/// The platform an artifact is listed under: `any` for an sdist (the builder downloads it as
/// a copyleft wheel's source) or a pure wheel; the target a platform wheel's tag names; none
/// for a wheel of no target's platform (Windows, Intel macOS, musl).
fn platform(f: &File) -> Option<&'static str> {
    if !f.wheel {
        return Some("any");
    }
    let (_, _, plats) = wheels::tags(&f.filename)?;
    plats.iter().find_map(|p| {
        if p == "any" {
            Some("any")
        } else if p.starts_with("manylinux") && p.ends_with("_x86_64") {
            Some("linux/amd64")
        } else if p.starts_with("manylinux") && p.ends_with("_aarch64") {
            Some("linux/arm64")
        } else if p.starts_with("macosx_") && (p.ends_with("_arm64") || p.ends_with("_universal2"))
        {
            Some("darwin/arm64")
        } else {
            None
        }
    })
}

/// A wheel's `.dist-info` files and every member's name.
struct Wheel {
    metadata: Metadata,
    entry_points: Option<String>,
    members: BTreeSet<String>,
}

/// Opens a wheel with the builder's limits, writing only its `METADATA` and
/// `entry_points.txt` under `scratch`.
fn open_wheel(doc: &Document, scratch: &Path) -> Result<Wheel, ImportError> {
    let io = |e: std::io::Error| ImportError(format!("{}: {e}", scratch.display()));
    std::fs::create_dir_all(scratch).map_err(io)?;
    let file = scratch.join("package.whl");
    std::fs::write(&file, &doc.bytes).map_err(io)?;
    let dir = scratch.join("wheel");
    let members = RefCell::new(BTreeSet::new());
    let wanted = |p: &str| {
        members.borrow_mut().insert(p.to_string());
        dist_info_file(p).is_some()
    };
    archive::unpack(&file, archive::Kind::Zip, None, &dir, wanted)
        .map_err(|e| ImportError(format!("{}: {e}", doc.url)))?;
    let members = members.into_inner();
    let infos: BTreeSet<&str> = members
        .iter()
        .filter_map(|m| dist_info_file(m).map(|(d, _)| d))
        .collect();
    let [info] = infos.into_iter().collect::<Vec<_>>()[..] else {
        return Err(ImportError(format!(
            "{}: not one .dist-info directory with a METADATA",
            doc.url
        )));
    };
    let read = |f: &str| -> Result<Option<String>, ImportError> {
        let path = dir.join(info).join(f);
        let Ok(m) = path.metadata() else {
            return Ok(None);
        };
        if m.len() > MAX_METADATA {
            return Err(ImportError(format!(
                "{}: {info}/{f} is over {MAX_METADATA} bytes",
                doc.url
            )));
        }
        let bytes = std::fs::read(&path).map_err(io)?;
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    };
    let metadata = read("METADATA")?
        .ok_or_else(|| ImportError(format!("{}: {info} has no METADATA", doc.url)))?;
    Ok(Wheel {
        metadata: Metadata::parse(&metadata),
        entry_points: read("entry_points.txt")?,
        members,
    })
}

/// `(NAME-VERSION.dist-info, file)` for a top-level `.dist-info`'s `METADATA` or
/// `entry_points.txt`.
fn dist_info_file(p: &str) -> Option<(&str, &str)> {
    let (dir, file) = p.split_once('/')?;
    (dir.ends_with(".dist-info") && matches!(file, "METADATA" | "entry_points.txt"))
        .then_some((dir, file))
}

/// Core metadata (an email-style header block, then the description).
struct Metadata {
    fields: Vec<(String, String)>,
    body: String,
}

impl Metadata {
    fn parse(text: &str) -> Metadata {
        let (head, body) = text
            .replace("\r\n", "\n")
            .split_once("\n\n")
            .map_or((text.to_string(), String::new()), |(h, b)| {
                (h.to_string(), b.to_string())
            });
        let mut fields: Vec<(String, String)> = Vec::new();
        for line in head.lines() {
            if line.starts_with([' ', '\t']) {
                // A continuation (a long License, an old Description).
                if let Some((_, v)) = fields.last_mut() {
                    v.push('\n');
                    v.push_str(line.trim());
                }
            } else if let Some((k, v)) = line.split_once(':') {
                fields.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Metadata { fields, body }
    }

    fn first(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }

    fn all(&self, key: &str) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// A Requires-Dist naming a URL (`name @ https://...`, PEP 508) instead of a PyPI version.
fn direct_reference(dep: &str) -> bool {
    let requirement = dep.split(';').next().unwrap_or(dep);
    requirement.contains('@')
}

/// A Requires-Dist's project name, normalised, and whether it applies only with an extra.
fn requirement(dep: &str) -> (String, bool) {
    let (req, marker) = dep.split_once(';').unwrap_or((dep, ""));
    let end = req
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .unwrap_or(req.len());
    (
        reference::pep503(req[..end].trim()),
        marker.contains("extra"),
    )
}

/// A stdio MCP server if it says so (an `mcp-name:` line in its description, the MCP
/// Registry's ownership marker for PyPI) or depends on an MCP SDK without an extra; otherwise
/// a command-line program. With the evidence.
fn classify(m: &Metadata, requires: &[&str]) -> (Classification, Option<String>) {
    let described = [m.body.as_str(), m.first("Description").unwrap_or_default()];
    let marker = described.iter().find_map(|text| {
        text.split("mcp-name:").nth(1).and_then(|rest| {
            rest.split_whitespace()
                .next()
                .filter(|n| n.len() <= 200 && n.chars().all(|c| c.is_ascii_graphic()))
        })
    });
    if let Some(n) = marker {
        return (
            Classification::StdioMcp,
            Some(format!("declares mcp-name `{n}`")),
        );
    }
    let sdk = requires
        .iter()
        .map(|d| requirement(d))
        .find_map(|(n, extra)| (!extra && MCP_SDKS.contains(&n.as_str())).then_some(n));
    match sdk {
        Some(sdk) => (Classification::StdioMcp, Some(format!("depends on {sdk}"))),
        None => (
            Classification::Cli,
            Some("no mcp-name and no MCP SDK dependency".into()),
        ),
    }
}

/// The wheel's console scripts (`entry_points.txt`, `[console_scripts]`), each `module:function`
/// whose module is in the wheel. Scripts that need an extra, or whose module or name can't be
/// a program's, are diagnosed and left out.
fn programs(w: &Wheel, diag: &mut impl FnMut(Code, String)) -> Vec<EntryPoint> {
    let Some(text) = &w.entry_points else {
        return Vec::new();
    };
    let mut section = "";
    let mut out: BTreeMap<String, EntryPoint> = BTreeMap::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.trim();
            continue;
        }
        if section != "console_scripts" {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        let shown = name.escape_debug();
        let (target, extras) = match value.split_once('[') {
            Some((t, e)) => (t.trim(), Some(e.trim_end_matches(']').trim())),
            None => (value, None),
        };
        if let Some(extras) = extras {
            diag(
                Code::EntrypointMissing,
                format!(
                    "console script `{shown}` needs the extra `{}`, which a draft doesn't install",
                    extras.escape_debug()
                ),
            );
            continue;
        }
        let module = cant_build::canfile::python_run(target)
            .filter(|(_, f)| f.is_some())
            .map(|(m, _)| m);
        let Some(module) = module.filter(|_| descriptor::command_name(name)) else {
            diag(
                Code::EntrypointMissing,
                format!(
                    "console script `{shown}`: `{}` is not a program name and module:function",
                    target.escape_debug()
                ),
            );
            continue;
        };
        if !has_module(&w.members, module) {
            diag(
                Code::EntrypointMissing,
                format!("console script `{shown}`: module `{module}` is not in the wheel"),
            );
            continue;
        }
        out.insert(
            name.to_string(),
            EntryPoint {
                name: name.to_string(),
                target: target.to_string(),
                kind: EntryKind::ConsoleScript,
            },
        );
    }
    out.into_values().collect()
}

/// Whether `a.b` is a module of the wheel: `a/b.py`, `a/b/__init__.py`, or an extension
/// module `a/b.<tag>.so`.
fn has_module(members: &BTreeSet<String>, module: &str) -> bool {
    let path = module.replace('.', "/");
    members.contains(&format!("{path}.py"))
        || members.contains(&format!("{path}/__init__.py"))
        || members
            .iter()
            .any(|m| m.starts_with(&format!("{path}.")) && m.ends_with(".so"))
}

/// The license as an SPDX expression ([`wheels::license`], the builder's rule), or what the
/// metadata wrote instead.
fn license(meta: &Value) -> License {
    match wheels::license(meta).filter(|l| cant_build::canfile::is_spdx_expression(l)) {
        Some(spdx) => License {
            spdx: Some(spdx),
            declared: None,
        },
        None => License {
            spdx: None,
            declared: ["license_expression", "license"]
                .iter()
                .filter_map(|k| meta[*k].as_str())
                .map(|s| s.lines().next().unwrap_or_default().trim().to_string())
                .find(|s| descriptor::one_line(s, 256)),
        },
    }
}

/// The repository and homepage from a version document's `project_urls` and `home_page`.
fn project_urls(info: &Value) -> Upstream {
    let mut labelled: Vec<(String, String)> = info["project_urls"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                .collect()
        })
        .unwrap_or_default();
    if let Some(h) = text(info, "home_page") {
        labelled.push(("Homepage".into(), h.to_string()));
    }
    upstream(&labelled)
}

/// The same from METADATA (`Project-URL: Label, URL` and `Home-page`).
fn metadata_urls(m: &Metadata) -> Upstream {
    let mut labelled: Vec<(String, String)> = m
        .all("Project-URL")
        .iter()
        .filter_map(|v| v.split_once(','))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    if let Some(h) = m.first("Home-page") {
        labelled.push(("Homepage".into(), h.to_string()));
    }
    upstream(&labelled)
}

/// The first https:// URL labelled as the source and as the homepage.
fn upstream(labelled: &[(String, String)]) -> Upstream {
    let find = |labels: &[&str]| {
        labelled
            .iter()
            .find(|(k, v)| {
                let k = k.to_ascii_lowercase().replace(['-', '_', ' '], "");
                labels.contains(&k.as_str()) && descriptor::https(v)
            })
            .map(|(_, v)| v.clone())
    };
    Upstream {
        repository: find(&["source", "sourcecode", "repository", "code"]),
        homepage: find(&["homepage", "home"]),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::source::FixtureSource;

    fn fixture(dir: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/pypi")
            .join(dir)
    }

    fn run_in(dir: &Path, r: &str) -> Result<PackageDescriptor, ImportError> {
        let src = FixtureSource::open(dir).expect("fixture");
        let scratch = tempfile::tempdir().expect("scratch");
        describe(&PackageRef::parse(r).expect("ref"), &src, scratch.path())
    }

    fn codes(d: &PackageDescriptor) -> Vec<Code> {
        d.diagnostics.iter().map(|g| g.code).collect()
    }

    #[test]
    fn the_official_fetch_server_is_described_from_its_wheel() {
        let d = run_in(
            &fixture("mcp-server-fetch-2026.12.25"),
            "pypi://mcp-server-fetch==2026.12.25",
        )
        .expect("descriptor");
        assert_eq!(d.package, "pypi://mcp-server-fetch");
        assert_eq!(d.distribution, Distribution::Wheel);
        assert_eq!(d.entry_points.len(), 1);
        assert_eq!(d.entry_points[0].target, "mcp_server_fetch:main");
        assert_eq!(d.classification, Classification::StdioMcp);
        assert_eq!(
            d.classification_evidence.as_deref(),
            Some("declares mcp-name `io.github.modelcontextprotocol/server-fetch`")
        );
        assert_eq!(d.license.spdx.as_deref(), Some("MIT"));
        assert_eq!(d.runtime.python.as_deref(), Some(">=3.11.5"));
        // The wheel and the sdist (a copyleft package's source), both pinned.
        let platforms: Vec<&str> = d.artifacts.iter().map(|a| a.platform.as_str()).collect();
        assert_eq!(platforms, ["any", "any"]);
        assert_eq!(d.documents.len(), 2);
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
    }

    #[test]
    fn a_plain_cli_is_described_from_its_wheel() {
        let d = run_in(&fixture("yamllint-1.38.0"), "pypi://yamllint==1.38.0").expect("descriptor");
        assert_eq!(d.classification, Classification::Cli);
        assert_eq!(d.license.spdx.as_deref(), Some("GPL-3.0-or-later"));
        assert_eq!(
            (
                d.entry_points[0].name.as_str(),
                d.entry_points[0].target.as_str()
            ),
            ("yamllint", "yamllint.cli:run")
        );
        assert_eq!(
            d.upstream.homepage.as_deref(),
            Some("https://github.com/adrienverge/yamllint")
        );
    }

    /// The pilot: mcp-server-fetch imported with the override its recipe's rights amount to
    /// has the rights of the hand-written cantainer/cans recipe (at 7479b81); the recipe is of
    /// an older version, on CPython 3.12, run as a module.
    #[test]
    fn the_imported_fetch_server_has_the_recipes_rights() {
        use crate::plan::{Overrides, Ruleset, RuntimeTable, Status, TargetSet, plan_import};
        let r = PackageRef::parse("pypi://mcp-server-fetch==2026.12.25").expect("ref");
        let src = FixtureSource::open(&fixture("mcp-server-fetch-2026.12.25")).expect("fixture");
        let scratch = tempfile::tempdir().expect("scratch");
        let d = describe(&r, &src, scratch.path()).expect("descriptor");
        let read = |f: &str| std::fs::read_to_string(fixture(f)).expect(f);
        let overrides =
            Overrides::parse(&read("../pypi/mcp-server-fetch.overrides.toml")).expect("parse");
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
        let recipe =
            cant_build::canfile::parse(&read("../pypi/mcp-server-fetch.recipe.Canfile"), opts)
                .expect("recipe");
        assert_eq!(draft.manifest.capabilities, recipe.manifest.capabilities);
        assert_eq!(draft.manifest.args, recipe.manifest.args);
        assert_eq!(draft.manifest.env, recipe.manifest.env);
        assert_eq!(draft.canfile.build.base, recipe.canfile.build.base);
        assert_eq!(draft.canfile.build.darwin, recipe.canfile.build.darwin);
        assert_eq!(draft.canfile.test.map(|t| t.mcp), Some(true));
    }

    /// A release on a fake index: its version document (`info` merged in) and wheels, each a
    /// file name and its members (a wheel name of `!` stands for a broken zip).
    struct Release {
        info: Value,
        wheels: Vec<(String, Vec<(String, String)>)>,
        sdist: bool,
    }

    fn release(metadata: &str, entry_points: Option<&str>, modules: &[&str]) -> Release {
        let mut files = vec![(
            "tool-1.0.dist-info/METADATA".to_string(),
            metadata.to_string(),
        )];
        if let Some(e) = entry_points {
            files.push(("tool-1.0.dist-info/entry_points.txt".into(), e.into()));
        }
        for m in modules {
            files.push(((*m).to_string(), String::new()));
        }
        Release {
            info: json!({"name": "tool", "version": "1.0"}),
            wheels: vec![("tool-1.0-py3-none-any.whl".into(), files)],
            sdist: true,
        }
    }

    const META: &str = "Metadata-Version: 2.4\nName: tool\nVersion: 1.0\nSummary: A tool\nLicense-Expression: MIT\nRequires-Python: >=3.10\nRequires-Dist: click>=8\nProject-URL: Source, https://github.com/o/tool\n\nA tool.\n";
    const SCRIPTS: &str = "[console_scripts]\ntool = tool.cli:main\n";

    fn wheel(files: &[(String, String)]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, body) in files {
            z.start_file(name, opts).expect("member");
            z.write_all(body.as_bytes()).expect("write");
        }
        z.finish().expect("zip").into_inner()
    }

    fn publish(rel: &Release, edit: impl FnOnce(&mut Value)) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("documents")).expect("mkdir");
        let mut index = BTreeMap::new();
        let mut put = |url: String, bytes: &[u8]| {
            let h = crate::sha256_hex(bytes);
            std::fs::write(dir.path().join("documents").join(&h), bytes).expect("doc");
            index.insert(url, h);
        };
        let base = "https://files.pythonhosted.org/packages/ab/cd";
        let mut urls = Vec::new();
        for (name, files) in &rel.wheels {
            let bytes = if name == "!" {
                b"not a zip".to_vec()
            } else {
                wheel(files)
            };
            let filename = if name == "!" {
                "tool-1.0-py3-none-any.whl"
            } else {
                name
            };
            let url = format!("{base}/{filename}");
            urls.push(
                json!({"filename": filename, "packagetype": "bdist_wheel", "url": url,
                "digests": {"sha256": crate::sha256_hex(&bytes)}}),
            );
            put(url, &bytes);
        }
        if rel.sdist {
            urls.push(
                json!({"filename": "tool-1.0.tar.gz", "packagetype": "sdist",
                "url": format!("{base}/tool-1.0.tar.gz"),
                "digests": {"sha256": "2".repeat(64)}}),
            );
        }
        urls.push(
            json!({"filename": "tool-1.0.egg", "packagetype": "bdist_egg",
            "url": format!("{base}/tool-1.0.egg"), "digests": {"sha256": "3".repeat(64)}}),
        );
        let mut doc = json!({"info": rel.info, "urls": urls});
        edit(&mut doc);
        let version = doc["info"]["version"].as_str().unwrap_or("1.0").to_string();
        put(
            format!("{INDEX}/tool/{version}/json"),
            &serde_json::to_vec(&doc).expect("json"),
        );
        put(
            format!("{INDEX}/tool/json"),
            &serde_json::to_vec(&json!({"info": {"version": version}})).expect("json"),
        );
        std::fs::write(
            dir.path().join("index.json"),
            serde_json::to_vec(&index).expect("json"),
        )
        .expect("index");
        dir
    }

    fn run(rel: &Release) -> Result<PackageDescriptor, ImportError> {
        let dir = publish(rel, |_| {});
        run_in(dir.path(), "pypi://tool==1.0")
    }

    #[test]
    fn a_tool_is_described_and_latest_chooses_its_version() {
        let rel = release(META, Some(SCRIPTS), &["tool/__init__.py", "tool/cli.py"]);
        let dir = publish(&rel, |_| {});
        let d = run_in(dir.path(), "pypi://Tool").expect("descriptor");
        assert_eq!(d.resolved_version, "1.0");
        assert_eq!(d.requested_version, None);
        assert_eq!(d.description.as_deref(), Some("A tool"));
        assert_eq!(
            d.upstream.repository.as_deref(),
            Some("https://github.com/o/tool")
        );
        assert_eq!(d.runtime.python.as_deref(), Some(">=3.10"));
        assert_eq!(d.classification, Classification::Cli);
        assert!(d.diagnostics.is_empty(), "{:?}", d.diagnostics);
        // The egg isn't an artifact; the wheel and the sdist are.
        assert_eq!(d.artifacts.len(), 2);
    }

    #[test]
    fn console_scripts_must_be_programs_of_the_wheel() {
        let scripts = "# a comment\n[gui_scripts]\ntool-gui = tool.gui:main\n\n[console_scripts]\n\
            ; another\ntool = tool.cli:main\ntool-fast = tool._speedups:main\n\
            tool-extra = tool.cli:extra [color]\ntool-gone = tool.gone:main\n\
            tool-pkg = tool.sub:main\nbad name = tool.cli:main\ntool-module = tool.cli\nnot a line\n";
        let rel = release(
            META,
            Some(scripts),
            &[
                "tool/cli.py",
                "tool/_speedups.cpython-313-x86_64-linux-gnu.so",
                "tool/sub/__init__.py",
            ],
        );
        let d = run(&rel).expect("descriptor");
        let names: Vec<&str> = d.entry_points.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["tool", "tool-fast", "tool-pkg"]);
        let details: Vec<&str> = d.diagnostics.iter().map(|g| g.detail.as_str()).collect();
        assert_eq!(codes(&d), [Code::EntrypointMissing; 4], "{details:?}");
        for want in [
            "`tool-extra` needs the extra `color`",
            "module `tool.gone` is not in the wheel",
            "`bad name`: `tool.cli:main` is not a program name",
            "`tool-module`: `tool.cli` is not",
        ] {
            assert!(
                details.iter().any(|d| d.contains(want)),
                "{want}: {details:?}"
            );
        }
        // No entry_points.txt: no programs (the planner says so).
        let d = run(&release(META, None, &[])).expect("descriptor");
        assert!(d.entry_points.is_empty());
    }

    #[test]
    fn dependencies_classify_and_direct_references_are_diagnosed() {
        let with = |deps: &str, body: &str| {
            let meta = format!("Name: tool\nVersion: 1.0\nLicense: MIT\n{deps}\n{body}");
            run(&release(&meta, Some(SCRIPTS), &["tool/cli.py"])).expect("descriptor")
        };
        let d = with("Requires-Dist: mcp>=1.2\n", "");
        assert_eq!(d.classification, Classification::StdioMcp);
        assert_eq!(d.classification_evidence.as_deref(), Some("depends on mcp"));
        let d = with(
            "Requires-Dist: FastMCP[cli]; python_version >= \"3.10\"\n",
            "",
        );
        assert_eq!(
            d.classification_evidence.as_deref(),
            Some("depends on fastmcp")
        );
        // Only with an extra: not a server.
        let d = with("Requires-Dist: mcp; extra == \"server\"\n", "");
        assert_eq!(d.classification, Classification::Cli);
        // The description's marker wins.
        let d = with("", "\n<!-- mcp-name: io.github.o/tool -->\n");
        assert_eq!(
            d.classification_evidence.as_deref(),
            Some("declares mcp-name `io.github.o/tool`")
        );
        let d = with(
            "Requires-Dist: readabilipy @ git+https://github.com/o/readabilipy\n\
             Requires-Dist: requests; python_version < \"4\" and platform_system != \"x@y\"\n",
            "",
        );
        assert_eq!(codes(&d), [Code::DependencyUnsupported]);
        assert!(d.diagnostics[0].detail.contains("readabilipy @ git+"));
        // A continuation line belongs to the field before it; one before any field is dropped.
        let m = Metadata::parse("  stray\nName: tool\nHome-page: https://tool.test\n\nbody");
        assert_eq!(m.first("Name"), Some("tool"));
        assert_eq!(
            metadata_urls(&m).homepage.as_deref(),
            Some("https://tool.test")
        );
        assert_eq!(
            project_urls(&json!({"home_page": "https://home.test"}))
                .homepage
                .as_deref(),
            Some("https://home.test")
        );
        let d = with(
            "Description: An old one\n        mcp-name: io.github.o/old\n",
            "",
        );
        assert_eq!(
            d.classification_evidence.as_deref(),
            Some("declares mcp-name `io.github.o/old`")
        );
    }

    #[test]
    fn licenses_follow_the_builders_rule() {
        let with = |fields: &str| {
            let meta = format!("Name: tool\nVersion: 1.0\n{fields}\n");
            run(&release(&meta, Some(SCRIPTS), &["tool/cli.py"]))
                .expect("descriptor")
                .license
        };
        let l = with("Classifier: License :: OSI Approved :: MIT License\nLicense: MIT License");
        assert_eq!(l.spdx.as_deref(), Some("MIT"));
        let l = with("License: Proprietary, see LICENSE\n  and more");
        assert_eq!(
            (l.spdx, l.declared.as_deref()),
            (None, Some("Proprietary, see LICENSE"))
        );
        let l = with("License-Expression: MIT/X11");
        assert_eq!((l.spdx, l.declared.as_deref()), (None, Some("MIT/X11")));
        assert_eq!(with(""), License::default());
    }

    #[test]
    fn identity_yanks_and_sdists_come_from_the_documents() {
        // METADATA of another project; a yanked release.
        let mut rel = release(
            "Name: other\nVersion: 1.0\nLicense: MIT\n",
            Some(SCRIPTS),
            &["tool/cli.py"],
        );
        rel.info = json!({"name": "tool", "version": "1.0", "yanked": true});
        let d = run(&rel).expect("descriptor");
        assert_eq!(codes(&d), [Code::IdentityMismatch]);
        assert!(d.diagnostics[0].detail.contains("METADATA is of other 1.0"));
        assert!(d.yanked);
        // The version document of another version, normalised spellings aside.
        let rel = release(
            "Name: Tool\nVersion: 1.0.0\nLicense: MIT\n",
            Some(SCRIPTS),
            &["tool/cli.py"],
        );
        let dir = publish(&rel, |doc| doc["info"]["version"] = json!("1.0"));
        let d = run_in(dir.path(), "pypi://tool==1.0").expect("descriptor");
        assert_eq!(codes(&d), [Code::IdentityMismatch]);
        assert!(
            d.diagnostics[0].detail.contains("Tool 1.0.0"),
            "{:?}",
            d.diagnostics
        );

        // Only an sdist: a source build, with the version document's facts.
        let mut rel = release(META, Some(SCRIPTS), &[]);
        rel.wheels.clear();
        rel.info = json!({"name": "tool", "version": "1.0", "license_expression": "Apache-2.0",
            "requires_python": ">=3.9", "summary": "From the JSON",
            "project_urls": {"Homepage": "https://tool.test", "Code": "http://insecure.test"}});
        let d = run(&rel).expect("descriptor");
        assert_eq!(d.distribution, Distribution::SourceBuild);
        assert_eq!(d.license.spdx.as_deref(), Some("Apache-2.0"));
        assert_eq!(d.runtime.python.as_deref(), Some(">=3.9"));
        assert_eq!(d.upstream.homepage.as_deref(), Some("https://tool.test"));
        assert_eq!(d.upstream.repository, None);
        assert_eq!(d.documents.len(), 1);
    }

    #[test]
    fn platform_wheels_are_listed_under_their_target() {
        let f = |name: &str| {
            platform(&File {
                filename: name.into(),
                url: String::new(),
                sha256: String::new(),
                wheel: name.ends_with(".whl"),
            })
        };
        assert_eq!(f("x-1.0.tar.gz"), Some("any"));
        assert_eq!(f("x-1.0-py3-none-any.whl"), Some("any"));
        assert_eq!(
            f("x-1.0-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"),
            Some("linux/amd64")
        );
        assert_eq!(
            f("x-1.0-cp313-cp313-manylinux_2_28_aarch64.whl"),
            Some("linux/arm64")
        );
        assert_eq!(
            f("x-1.0-cp313-cp313-macosx_11_0_arm64.whl"),
            Some("darwin/arm64")
        );
        assert_eq!(
            f("x-1.0-cp313-cp313-macosx_10_9_universal2.whl"),
            Some("darwin/arm64")
        );
        for none in [
            "x-1.0-cp313-cp313-win_amd64.whl",
            "x-1.0-cp313-cp313-macosx_10_9_x86_64.whl",
            "x-1.0-cp313-cp313-musllinux_1_2_x86_64.whl",
            "x-broken.whl",
        ] {
            assert_eq!(f(none), None, "{none}");
        }
        // A platform wheel is read when there is no pure one.
        let mut rel = release(META, Some(SCRIPTS), &["tool/cli.py"]);
        rel.wheels[0].0 = "tool-1.0-cp313-cp313-manylinux_2_17_x86_64.whl".into();
        let d = run(&rel).expect("descriptor");
        assert_eq!(d.artifacts[0].platform, "linux/amd64");
    }

    #[test]
    fn broken_releases_are_errors() {
        let err = |rel: &Release, edit: fn(&mut Value), want: &str| {
            let dir = publish(rel, edit);
            let e = run_in(dir.path(), "pypi://tool==1.0").expect_err(want).0;
            assert!(e.contains(want), "{want}: {e}");
        };
        let ok = release(META, Some(SCRIPTS), &["tool/cli.py"]);
        err(&ok, |d| d["urls"] = json!(null), "no urls");
        err(
            &ok,
            |d| d["urls"][0]["filename"] = json!(null),
            "a file without a filename",
        );
        err(
            &ok,
            |d| d["urls"][0]["url"] = json!("http://files.pythonhosted.org/x.whl"),
            "no https:// URL of that name",
        );
        err(&ok, |d| d["urls"][0]["digests"] = json!({}), "no SHA-256");
        err(
            &ok,
            |d| d["urls"][0]["digests"]["sha256"] = json!("4".repeat(64)),
            "not PyPI's",
        );
        let mut broken = release(META, Some(SCRIPTS), &[]);
        broken.wheels[0].0 = "!".into();
        err(&broken, |_| {}, "tool-1.0-py3-none-any.whl");
        let mut two = release(META, Some(SCRIPTS), &[]);
        two.wheels[0]
            .1
            .push(("other-2.0.dist-info/METADATA".into(), META.into()));
        err(&two, |_| {}, "not one .dist-info directory");
        let mut no_meta = release(META, Some(SCRIPTS), &[]);
        no_meta.wheels[0].1.remove(0);
        err(&no_meta, |_| {}, "has no METADATA");
        let mut no_info = release(META, None, &["tool/cli.py"]);
        no_info.wheels[0].1.remove(0);
        err(&no_info, |_| {}, "not one .dist-info directory");
        let big = format!("{META}{}", "x".repeat(MAX_METADATA as usize));
        err(&release(&big, None, &[]), |_| {}, "is over 1048576 bytes");
        // An `info` that isn't one: of no name or version.
        let dir = publish(&ok, |d| d["info"] = json!("x"));
        let d = run_in(dir.path(), "pypi://tool==1.0").expect("descriptor");
        assert_eq!(codes(&d), [Code::IdentityMismatch]);

        let e = run_in(&fixture("yamllint-1.38.0"), "npm://yamllint").expect_err("npm");
        assert!(e.0.contains("not a pypi:// reference"));
        // The latest document without a version.
        let dir = publish(&ok, |_| {});
        let latest = dir.path().join("index.json");
        let mut index: BTreeMap<String, String> =
            serde_json::from_slice(&std::fs::read(&latest).expect("index")).expect("json");
        let bad = serde_json::to_vec(&json!({"info": {}})).expect("json");
        let h = crate::sha256_hex(&bad);
        std::fs::write(dir.path().join("documents").join(&h), &bad).expect("doc");
        index.insert(format!("{INDEX}/tool/json"), h);
        std::fs::write(&latest, serde_json::to_vec(&index).expect("json")).expect("index");
        let e = run_in(dir.path(), "pypi://tool").expect_err("no version");
        assert!(e.0.contains("no version"), "{}", e.0);
    }
}
