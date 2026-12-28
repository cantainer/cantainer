//! The package descriptor (the second Can Factory brief, §5): what an adapter found out about
//! one version of one package, and the documents each fact came from. The planner reads only
//! this. JSON, strictly versioned: an unknown field or another `schema_version` is refused.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::reference::PackageRef;

/// The descriptor schema this crate writes. It reads 1 too: 2 (15.6) only adds
/// `mutable`, `prerelease` and `binary`.
pub const SCHEMA_VERSION: u32 = 2;

/// Platforms an artifact may be for: any, or one a can is built for.
pub const PLATFORMS: &[&str] = &["any", "linux/amd64", "linux/arm64", "darwin/arm64"];

/// The longest description kept from upstream, in bytes (a manifest's own limit is 512).
pub(crate) const MAX_DESCRIPTION: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDescriptor {
    pub schema_version: u32,
    /// The package, as a reference without a version: `npm://@scope/name`.
    pub package: String,
    /// The version the request or catalog asked for, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_version: Option<String>,
    /// The exact version the adapter resolved.
    pub resolved_version: String,
    pub distribution: Distribution,
    /// What the builder will download, each pinned by its hash.
    #[serde(default)]
    pub artifacts: Vec<Artifact>,
    /// Upstream's one-line description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub upstream: Upstream,
    /// Declared runtime ranges (npm `engines.node`, PyPI `requires_python`), as upstream wrote
    /// them: evidence for the runtime table, never evaluated here.
    #[serde(default)]
    pub runtime: RuntimeConstraints,
    #[serde(default)]
    pub entry_points: Vec<EntryPoint>,
    /// Environment variables upstream or a catalog says the program reads.
    #[serde(default)]
    pub env: Vec<EnvVar>,
    #[serde(default)]
    pub license: License,
    /// The package runs code when installed (npm lifecycle scripts, an implied
    /// `node-gyp rebuild`).
    #[serde(default)]
    pub install_scripts: bool,
    #[serde(default)]
    pub yanked: bool,
    #[serde(default)]
    pub deprecated: bool,
    /// A release whose assets may still change (GitHub: not an immutable release).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mutable: bool,
    /// A release its project marks as a prerelease.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prerelease: bool,
    /// How a native program's release is laid out, for a `binary` draft (schema 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<BinaryLayout>,
    #[serde(default)]
    pub classification: Classification,
    /// What the classification rests on (`depends on @modelcontextprotocol/sdk`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification_evidence: Option<String>,
    /// What the adapter found that the planner must weigh: each a reason code and its detail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<Diagnostic>,
    /// Every document the facts came from.
    pub documents: Vec<DocRef>,
    /// For each group of facts (`identity`, `version`, `artifacts`, `entry_points`, `env`,
    /// `license`, `runtime`), the sha256 of the document it came from.
    pub provenance: BTreeMap<String, String>,
}

/// A native program's release, as the `binary` preset names it: per OS, the asset URL with
/// `{version}` and `{arch}`, upstream's names for the architectures, its checksum file, where
/// the program is in the archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinaryLayout {
    /// The Canfile's version: the tag, its `v` left out (`v2.4.2` is `2.4.2`).
    pub version: String,
    /// The tag's source archive, `{version}` replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// The license text's URL, when the archives ship none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux: Option<OsLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub darwin: Option<OsLayout>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsLayout {
    /// The asset's URL, with `{version}` and `{arch}`.
    pub url: String,
    /// Upstream's names for the architectures (`amd64`, `arm64`).
    pub arch: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksums: Option<String>,
    /// Where the program is in the archive (under its top directory with `strip_top_dir`).
    pub run: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_top_dir: bool,
}

/// A finding of the adapter's, as a reason code and its detail.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub code: crate::plan::Code,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Distribution {
    NpmTarball,
    Wheel,
    NativeBinary,
    /// Only a source build exists (an sdist, a git dependency): never built automatically.
    SourceBuild,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub url: String,
    /// Lowercase hex.
    pub sha256: String,
    /// One of [`PLATFORMS`].
    pub platform: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConstraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryPoint {
    /// The command's name (npm `bin` key, console script name, the executable's file name).
    pub name: String,
    /// npm and native: a relative path in the package; PyPI: `module:function`.
    pub target: String,
    pub kind: EntryKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    NpmBin,
    ConsoleScript,
    Executable,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvVar {
    pub name: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct License {
    /// An SPDX expression, when upstream gives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spdx: Option<String>,
    /// What upstream wrote, when it isn't one (`SEE LICENSE IN LICENSE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Cli,
    StdioMcp,
    RemoteBridge,
    Service,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocRef {
    pub url: String,
    /// Lowercase hex.
    pub sha256: String,
}

/// The fact groups `provenance` may name.
const FACT_GROUPS: &[&str] = &[
    "artifacts",
    "entry_points",
    "env",
    "identity",
    "license",
    "runtime",
    "version",
];

impl PackageDescriptor {
    /// Reads and checks a descriptor. Every problem is reported, one per line.
    pub fn from_json(bytes: &[u8]) -> Result<PackageDescriptor, Vec<String>> {
        let d: PackageDescriptor =
            serde_json::from_slice(bytes).map_err(|e| vec![format!("descriptor: {e}")])?;
        d.check()?;
        Ok(d)
    }

    /// The package it describes.
    pub fn package_ref(&self) -> Result<PackageRef, String> {
        let r = PackageRef::parse(&self.package)?;
        if r.version().is_some() || r.to_string() != self.package {
            return Err(format!(
                "package `{}`: a canonical reference without a version",
                self.package
            ));
        }
        Ok(r)
    }

    /// Every problem with it, one per line (what [`PackageDescriptor::from_json`] checks).
    pub fn check(&self) -> Result<(), Vec<String>> {
        let mut bad = Vec::new();
        if !(1..=SCHEMA_VERSION).contains(&self.schema_version) {
            bad.push(format!(
                "schema_version {} is not supported (this reads 1 to {SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if let Some(b) = &self.binary {
            check_binary(b, self.distribution, &mut bad);
        }
        match self.package_ref() {
            Ok(r) => {
                let fits = matches!(
                    (&r, self.distribution),
                    (
                        PackageRef::Npm { .. },
                        Distribution::NpmTarball | Distribution::SourceBuild
                    ) | (
                        PackageRef::Pypi { .. },
                        Distribution::Wheel | Distribution::SourceBuild
                    ) | (PackageRef::GithubRelease { .. }, Distribution::NativeBinary)
                );
                if !fits {
                    bad.push(format!(
                        "distribution {:?} doesn't fit {}",
                        self.distribution, self.package
                    ));
                }
                for v in self
                    .requested_version
                    .iter()
                    .chain([&self.resolved_version])
                {
                    if let Err(e) = r.check_version(v) {
                        bad.push(format!("version: {e}"));
                    }
                }
            }
            Err(e) => bad.push(e),
        }
        for a in &self.artifacts {
            if !https(&a.url) {
                bad.push(format!(
                    "artifact `{}`: an https:// URL",
                    a.url.escape_debug()
                ));
            }
            if !sha256(&a.sha256) {
                bad.push(format!(
                    "artifact `{}`: sha256 is 64 lowercase hex digits",
                    a.url.escape_debug()
                ));
            }
            if !PLATFORMS.contains(&a.platform.as_str()) {
                bad.push(format!(
                    "artifact `{}`: platform `{}` is not one of {}",
                    a.url.escape_debug(),
                    a.platform.escape_debug(),
                    PLATFORMS.join(", ")
                ));
            }
        }
        if let Some(d) = &self.description
            && !one_line(d, MAX_DESCRIPTION)
        {
            bad.push(format!(
                "description: one line of 1 to {MAX_DESCRIPTION} bytes, no space at either end"
            ));
        }
        for (what, url) in [
            ("upstream.repository", &self.upstream.repository),
            ("upstream.homepage", &self.upstream.homepage),
        ] {
            if let Some(u) = url
                && !https(u)
            {
                bad.push(format!("{what} `{}`: an https:// URL", u.escape_debug()));
            }
        }
        let mut names = BTreeSet::new();
        for e in &self.entry_points {
            if !names.insert(&e.name) {
                bad.push(format!(
                    "entry point `{}` is listed twice",
                    e.name.escape_debug()
                ));
            }
            if !command_name(&e.name) {
                bad.push(format!(
                    "entry point `{}`: 1-64 of [A-Za-z0-9._-], starting with a letter or digit",
                    e.name.escape_debug()
                ));
            }
            let target_ok = match e.kind {
                EntryKind::ConsoleScript => {
                    cant_build::canfile::python_run(&e.target).is_some_and(|(_, f)| f.is_some())
                }
                EntryKind::NpmBin | EntryKind::Executable => inside(&e.target),
            };
            if !target_ok {
                bad.push(format!(
                    "entry point `{}`: target `{}` is not {}",
                    e.name.escape_debug(),
                    e.target.escape_debug(),
                    match e.kind {
                        EntryKind::ConsoleScript => "module:function",
                        _ => "a relative path inside the package",
                    }
                ));
            }
        }
        let mut env = BTreeSet::new();
        for v in &self.env {
            if !env.insert(&v.name) {
                bad.push(format!("env `{}` is listed twice", v.name.escape_debug()));
            }
            if !env_name(&v.name) {
                bad.push(format!(
                    "env `{}`: [A-Z_][A-Z0-9_]*, at most 128",
                    v.name.escape_debug()
                ));
            }
        }
        for (what, text) in [
            ("license.spdx", &self.license.spdx),
            ("license.declared", &self.license.declared),
            ("runtime.node", &self.runtime.node),
            ("runtime.python", &self.runtime.python),
            ("classification_evidence", &self.classification_evidence),
        ] {
            if let Some(t) = text
                && !one_line(t, 256)
            {
                bad.push(format!("{what}: one line of 1 to 256 bytes"));
            }
        }
        for g in &self.diagnostics {
            if !one_line(&g.detail, 512) {
                bad.push(format!(
                    "diagnostic {:?}: one line of 1 to 512 bytes",
                    g.code
                ));
            }
        }
        let docs: BTreeSet<&str> = self.documents.iter().map(|d| d.sha256.as_str()).collect();
        if docs.len() != self.documents.len() {
            bad.push("documents: each is listed once".into());
        }
        for d in &self.documents {
            if !https(&d.url) || !sha256(&d.sha256) {
                bad.push(format!(
                    "document `{}`: an https:// URL and 64 lowercase hex digits",
                    d.url.escape_debug()
                ));
            }
        }
        for (group, hash) in &self.provenance {
            if !FACT_GROUPS.contains(&group.as_str()) {
                bad.push(format!(
                    "provenance `{}`: not one of {}",
                    group.escape_debug(),
                    FACT_GROUPS.join(", ")
                ));
            }
            if !docs.contains(hash.as_str()) {
                bad.push(format!(
                    "provenance `{}`: {} is not one of the documents",
                    group.escape_debug(),
                    hash.escape_debug()
                ));
            }
        }
        if !self.provenance.contains_key("identity") {
            bad.push("provenance: `identity` names the document the package came from".into());
        }
        if bad.is_empty() { Ok(()) } else { Err(bad) }
    }
}

/// A binary layout: for native programs only; https URLs; plain arch names; a relative `run`.
fn check_binary(b: &BinaryLayout, distribution: Distribution, bad: &mut Vec<String>) {
    if distribution != Distribution::NativeBinary {
        bad.push("binary: for native programs only".into());
    }
    if !one_line(&b.version, 128) {
        bad.push("binary.version: one line".into());
    }
    for (field, u) in [
        ("source_url", &b.source_url),
        ("license_url", &b.license_url),
    ] {
        if u.as_deref().is_some_and(|u| !https(u)) {
            bad.push(format!("binary.{field}: an https:// URL"));
        }
    }
    if b.linux.is_none() && b.darwin.is_none() {
        bad.push("binary: a linux or a darwin layout".into());
    }
    for (os, keys, l) in [
        ("linux", &["amd64", "arm64"][..], &b.linux),
        ("darwin", &["arm64"][..], &b.darwin),
    ] {
        let Some(l) = l else { continue };
        if !https(&l.url) || l.checksums.as_deref().is_some_and(|c| !https(c)) {
            bad.push(format!("binary.{os}: https:// URLs"));
        }
        if l.arch.is_empty()
            || l.arch
                .iter()
                .any(|(k, v)| !keys.contains(&k.as_str()) || v.is_empty() || !command_name(v))
        {
            bad.push(format!(
                "binary.{os}.arch: upstream's names for {}",
                keys.join(" and ")
            ));
        }
        if !inside(&l.run) {
            bad.push(format!("binary.{os}.run: a path in the archive"));
        }
    }
}

pub(crate) fn https(u: &str) -> bool {
    u.len() <= 2048
        && u.strip_prefix("https://")
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'))
        && !u.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(crate) fn sha256(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn one_line(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && !s.chars().any(char::is_control) && s.trim() == s
}

pub(crate) fn command_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn env_name(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// A plain relative path: no `..`, `.`, root or empty component.
pub(crate) fn inside(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 1024
        && !p.contains('\0')
        && !p.contains('\\')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const DOC: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// A valid descriptor of a plain npm CLI.
    pub(crate) fn npm_cli() -> PackageDescriptor {
        PackageDescriptor {
            schema_version: 1,
            package: "npm://prettier".into(),
            requested_version: Some("3.10.3".into()),
            resolved_version: "3.10.3".into(),
            distribution: Distribution::NpmTarball,
            artifacts: vec![Artifact {
                url: "https://registry.npmjs.org/prettier/-/prettier-3.10.3.tgz".into(),
                sha256: "2".repeat(64),
                platform: "any".into(),
            }],
            description: Some("Prettier is an opinionated code formatter".into()),
            upstream: Upstream {
                repository: Some("https://github.com/prettier/prettier".into()),
                homepage: Some("https://prettier.io".into()),
            },
            runtime: RuntimeConstraints {
                node: Some(">=14".into()),
                python: None,
            },
            entry_points: vec![EntryPoint {
                name: "prettier".into(),
                target: "bin/prettier.cjs".into(),
                kind: EntryKind::NpmBin,
            }],
            env: vec![],
            license: License {
                spdx: Some("MIT".into()),
                declared: None,
            },
            install_scripts: false,
            yanked: false,
            deprecated: false,
            mutable: false,
            prerelease: false,
            binary: None,
            classification: Classification::Cli,
            classification_evidence: None,
            diagnostics: vec![],
            documents: vec![DocRef {
                url: "https://registry.npmjs.org/prettier".into(),
                sha256: DOC.into(),
            }],
            provenance: [("identity".to_string(), DOC.to_string())].into(),
        }
    }

    fn problems(d: &PackageDescriptor) -> Vec<String> {
        let json = serde_json::to_vec(d).expect("json");
        PackageDescriptor::from_json(&json).expect_err("refused")
    }

    #[test]
    fn a_valid_descriptor_reads_back_the_same() {
        let d = npm_cli();
        let json = serde_json::to_vec(&d).expect("json");
        assert_eq!(PackageDescriptor::from_json(&json), Ok(d));
    }

    #[test]
    fn malformed_descriptors_are_refused() {
        let has = |d: &PackageDescriptor, why: &str| {
            let p = problems(d);
            assert!(p.iter().any(|l| l.contains(why)), "{why}: {p:?}");
        };
        let e = PackageDescriptor::from_json(br#"{"schema_version": 1, "surprise": true}"#)
            .expect_err("unknown field");
        assert!(e[0].contains("unknown field `surprise`"), "{e:?}");

        for v in [0, 3] {
            let mut d = npm_cli();
            d.schema_version = v;
            has(
                &d,
                &format!("schema_version {v} is not supported (this reads 1 to 2)"),
            );
        }
        let mut d = npm_cli();
        d.schema_version = 2;
        assert!(d.check().is_ok(), "schema 2 reads");

        // A binary layout: for native programs, with https URLs, arch names and a run path.
        let layout = |linux: Option<OsLayout>, darwin: Option<OsLayout>| BinaryLayout {
            version: "2.4.2".into(),
            source_url: Some("http://github.com/o/x/archive/v2.4.2.tar.gz".into()),
            license_url: None,
            linux,
            darwin,
        };
        let os = |url: &str, arch: &[(&str, &str)], run: &str| OsLayout {
            url: url.into(),
            arch: arch
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            checksums: Some("ftp://x".into()),
            run: run.into(),
            strip_top_dir: false,
        };
        let mut d = npm_cli();
        d.binary = Some(layout(None, None));
        for why in [
            "binary: for native programs only",
            "binary.source_url: an https:// URL",
            "binary: a linux or a darwin layout",
        ] {
            has(&d, why);
        }
        let mut d = npm_cli();
        d.package = "github://o/x".into();
        d.resolved_version = "v2.4.2".into();
        d.requested_version = None;
        d.distribution = Distribution::NativeBinary;
        d.entry_points.clear();
        d.binary = Some(layout(
            Some(os("https://x/{arch}", &[("riscv64", "rv")], "../x")),
            Some(os("https://x/{arch}", &[], "x")),
        ));
        for why in [
            "binary.linux: https:// URLs",
            "binary.linux.arch: upstream's names for amd64 and arm64",
            "binary.linux.run: a path in the archive",
            "binary.darwin.arch: upstream's names for arm64",
        ] {
            has(&d, why);
        }
        d.binary = Some(BinaryLayout {
            version: "two\nlines".into(),
            ..layout(
                None,
                Some(os("https://x/{arch}", &[("arm64", "arm64")], "x")),
            )
        });
        has(&d, "binary.version: one line");

        let mut d = npm_cli();
        d.package = "npm://prettier@3.10.3".into();
        has(&d, "without a version");
        d.package = "npm://Prettier".into();
        has(&d, "lowercase");
        d.package = "pypi://Mcp_Server".into();
        has(&d, "canonical reference");

        let mut d = npm_cli();
        d.distribution = Distribution::Wheel;
        has(&d, "distribution Wheel doesn't fit npm://prettier");
        d.package = "github://o/r".into();
        d.resolved_version = "v1".into();
        d.requested_version = None;
        has(&d, "distribution Wheel doesn't fit github://o/r");

        let mut d = npm_cli();
        d.resolved_version = "latest".into();
        has(&d, "not an exact version");

        let mut d = npm_cli();
        d.artifacts[0].url = "http://x.test/a.tgz".into();
        d.artifacts[0].sha256 = "ABC".into();
        d.artifacts[0].platform = "windows/amd64".into();
        has(&d, "an https:// URL");
        has(&d, "64 lowercase hex");
        has(&d, "platform `windows/amd64`");

        let mut d = npm_cli();
        d.description = Some("two\nlines".into());
        d.upstream.homepage = Some("javascript:alert(1)".into());
        has(&d, "description: one line");
        has(&d, "upstream.homepage");

        let mut d = npm_cli();
        d.entry_points.push(d.entry_points[0].clone());
        has(&d, "listed twice");
        d.entry_points = vec![
            EntryPoint {
                name: "-x".into(),
                target: "../escape.js".into(),
                kind: EntryKind::NpmBin,
            },
            EntryPoint {
                name: "srv".into(),
                target: "not a callable".into(),
                kind: EntryKind::ConsoleScript,
            },
            EntryPoint {
                name: "mod".into(),
                target: "pkg.mod".into(),
                kind: EntryKind::ConsoleScript,
            },
        ];
        has(&d, "starting with a letter or digit");
        has(&d, "a relative path inside the package");
        has(&d, "is not module:function");

        let mut d = npm_cli();
        let var = EnvVar {
            name: "api_key".into(),
            required: false,
            secret: true,
        };
        d.env = vec![var.clone(), var];
        has(&d, "env `api_key` is listed twice");
        has(&d, "[A-Z_][A-Z0-9_]*");

        let mut d = npm_cli();
        d.license.declared = Some(" padded".into());
        has(&d, "license.declared");

        let mut d = npm_cli();
        d.diagnostics = vec![Diagnostic {
            code: crate::plan::Code::NativeAddon,
            detail: "two\nlines".into(),
        }];
        has(&d, "diagnostic NativeAddon");

        let mut d = npm_cli();
        d.documents.push(d.documents[0].clone());
        d.documents.push(DocRef {
            url: "ftp://x".into(),
            sha256: "3".repeat(64),
        });
        has(&d, "each is listed once");
        has(&d, "document `ftp://x`");

        let mut d = npm_cli();
        d.provenance = [
            ("guess".to_string(), DOC.to_string()),
            ("license".to_string(), "4".repeat(64)),
        ]
        .into();
        has(&d, "provenance `guess`");
        has(&d, "is not one of the documents");
        has(&d, "`identity` names the document");
    }

    #[test]
    fn paths_and_names_follow_their_rules() {
        assert!(inside("dist/index.js") && !inside("") && !inside("/abs"));
        assert!(!inside("a//b") && !inside("./a") && !inside("a\\b") && !inside("a\0"));
        assert!(env_name("GITHUB_TOKEN") && env_name("_X") && !env_name("1X"));
        assert!(command_name("mcp-server-git") && !command_name(".x"));
        assert!(sha256(DOC) && !sha256(&"g".repeat(64)));
    }
}
