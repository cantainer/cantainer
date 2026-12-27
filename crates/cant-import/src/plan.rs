//! The import plan (design/CAN-IMPORT.md §4–§5): a pure function of the request, the
//! descriptor, the ruleset, the overrides, the targets and the runtime table. It reads no file,
//! environment, clock or network, so the same inputs give the same bytes.

use std::collections::BTreeSet;

use cant_build::canfile::{self, About, Build, Canfile, Darwin, Test};
use serde::{Deserialize, Serialize};

use crate::descriptor::{
    Artifact, Classification, Distribution, DocRef, EntryKind, EntryPoint, PackageDescriptor,
};
use crate::reference::PackageRef;

/// The plan's JSON schema.
pub const PLAN_VERSION: u32 = 1;

/// The rules' version. Any change to what a plan says for the same inputs bumps it; the
/// goldens record the version they were made with.
pub const RULESET_VERSION: u32 = 1;

/// The platforms a plan may target.
pub const TARGETS: &[&str] = &["darwin/arm64", "linux/amd64", "linux/arm64"];

/// How far a plan got. Ordered: the worst reason decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The draft can go to `cant build --lock` as it is.
    ReadyForLock,
    /// A person must look first; the draft is written only when asked.
    NeedsReview,
    /// No draft: this ruleset can't import it.
    Unsupported,
}

/// Why a plan isn't simply ready. Codes are a public contract from 15.4: added, never renamed
/// (CAN-IMPORT.md §9.4). Kept in alphabetical order, which is the order reasons sort in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Code {
    /// Upstream marked the version deprecated.
    Deprecated,
    /// This ruleset has no draft for the package's kind of distribution.
    DistributionUnsupported,
    /// No pinned runtime fits the package's.
    EngineUnsupported,
    /// Several programs, none named after the package.
    EntrypointAmbiguous,
    /// No program to run.
    EntrypointMissing,
    /// The descriptor isn't of the package or version asked for.
    IdentityMismatch,
    /// The package runs code when installed.
    InstallScriptsRequired,
    /// A copyleft license without a source to point to.
    LicenseCopyleftNoSource,
    /// No SPDX license.
    LicenseUnknown,
    /// A release whose assets may change.
    MutableRelease,
    /// A native addon built at install time.
    NativeAddon,
    /// No artifact for any of the targets.
    PlatformUnsupported,
    /// Upstream or a catalog claims rights the label doesn't grant.
    RightsNeedReview,
    /// Only a source build exists.
    SdistOnly,
    /// Upstream yanked the version.
    VersionYanked,
}

impl Code {
    /// Every code, in order.
    pub const ALL: &[Code] = &[
        Code::Deprecated,
        Code::DistributionUnsupported,
        Code::EngineUnsupported,
        Code::EntrypointAmbiguous,
        Code::EntrypointMissing,
        Code::IdentityMismatch,
        Code::InstallScriptsRequired,
        Code::LicenseCopyleftNoSource,
        Code::LicenseUnknown,
        Code::MutableRelease,
        Code::NativeAddon,
        Code::PlatformUnsupported,
        Code::RightsNeedReview,
        Code::SdistOnly,
        Code::VersionYanked,
    ];

    /// What the code makes of a plan.
    pub fn status(self) -> Status {
        match self {
            Code::DistributionUnsupported
            | Code::EngineUnsupported
            | Code::EntrypointMissing
            | Code::IdentityMismatch
            | Code::InstallScriptsRequired
            | Code::NativeAddon
            | Code::PlatformUnsupported
            | Code::SdistOnly => Status::Unsupported,
            Code::Deprecated
            | Code::EntrypointAmbiguous
            | Code::LicenseCopyleftNoSource
            | Code::LicenseUnknown
            | Code::MutableRelease
            | Code::RightsNeedReview
            | Code::VersionYanked => Status::NeedsReview,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Reason {
    pub code: Code,
    pub detail: String,
}

/// A right the plan proposes and doesn't grant: only a reviewed override, or a person editing
/// the Canfile, grants one (CAN-IMPORT.md §8).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Proposal {
    /// `env.pass NAME`.
    pub right: String,
    /// The brief's profile it belongs to (§7.2).
    pub profile: String,
    /// The sha256 of the document that claims it.
    pub evidence: String,
}

/// The program chosen, and the rule that chose it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Choice {
    pub name: String,
    pub target: String,
    pub why: String,
}

/// What determinism keys on (CAN-IMPORT.md §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanInputs {
    pub version: String,
    pub documents: Vec<DocRef>,
    pub artifacts: Vec<Artifact>,
    /// `cant-import VERSION`.
    pub generator: String,
    pub ruleset: u32,
    pub overrides_sha256: String,
    pub targets: Vec<String>,
    /// The Debian snapshot the draft names.
    pub base: String,
    pub runtime_table: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportPlan {
    pub plan_version: u32,
    /// The package at its resolved version.
    pub package: String,
    pub status: Status,
    /// Sorted by code, then detail.
    pub reasons: Vec<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<Choice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// The requested targets the artifacts cover.
    pub targets: Vec<String>,
    pub proposals: Vec<Proposal>,
    pub inputs: PlanInputs,
    /// The draft's sha256, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canfile_sha256: Option<String>,
    /// The draft Canfile, canonical text (none when unsupported).
    #[serde(skip)]
    pub canfile: Option<String>,
}

impl ImportPlan {
    /// The plan as JSON: fields in a fixed order, lists sorted, two-space indents, LF, one
    /// final newline.
    pub fn to_json(&self) -> String {
        // Only string-keyed maps and plain values: serde_json can't fail on them.
        let mut s = serde_json::to_string_pretty(self).expect("a plan is always JSON");
        s.push('\n');
        s
    }
}

/// The rules applied (only their version so far).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ruleset {
    pub version: u32,
}

impl Ruleset {
    pub const CURRENT: Ruleset = Ruleset {
        version: RULESET_VERSION,
    };
}

/// The platforms asked for: at least one of [`TARGETS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetSet(BTreeSet<String>);

impl TargetSet {
    /// Platforms separated by white space.
    pub fn parse(text: &str) -> Result<TargetSet, String> {
        let mut set = BTreeSet::new();
        for t in text.split_whitespace() {
            if !TARGETS.contains(&t) {
                return Err(format!(
                    "target `{}` is not one of {}",
                    t.escape_debug(),
                    TARGETS.join(", ")
                ));
            }
            set.insert(t.to_string());
        }
        if set.is_empty() {
            return Err("name at least one target".into());
        }
        Ok(TargetSet(set))
    }
}

/// The runtimes a draft may name, pinned and versioned (the table itself is 15.4's).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeTable {
    /// The table's own version, recorded in the plan.
    pub version: String,
    pub node: Option<String>,
    pub python: Option<String>,
}

impl RuntimeTable {
    pub fn parse(text: &str) -> Result<RuntimeTable, String> {
        let t: RuntimeTable =
            toml::from_str(text).map_err(|e| format!("runtime table: {}", e.message()))?;
        let pinned = |v: &Option<String>, prefix: &str| {
            v.as_ref()
                .is_none_or(|v| v.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty()))
        };
        if t.version.is_empty() || t.version.chars().any(|c| c.is_whitespace()) {
            return Err("runtime table: `version` is one word".into());
        }
        if !pinned(&t.node, "node@") || !pinned(&t.python, "python@") {
            return Err("runtime table: node@VERSION and python@VERSION+BUILD".into());
        }
        Ok(t)
    }
}

/// Reviewed overrides (CAN-IMPORT.md §8): identity, versions, targets, rights, why and where
/// reviewed. 15.3 reads and checks them and records their hash; applying them is 15.4's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Overrides {
    pub entries: Vec<Override>,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverridesFile {
    #[serde(default, rename = "override")]
    overrides: Vec<Override>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    /// A canonical reference without a version.
    pub package: String,
    /// `*`, or one exact version.
    pub versions: String,
    pub targets: Vec<String>,
    #[serde(default)]
    pub capabilities: Option<cant_manifest::Capabilities>,
    #[serde(default)]
    pub env_pass: Vec<String>,
    pub rationale: String,
    /// The pull request that reviewed it: `https://github.com/cantainer/cans/pull/N`.
    pub reviewed_in: String,
}

impl Overrides {
    /// No overrides (the hash of an empty file).
    pub fn none() -> Overrides {
        Overrides {
            entries: Vec::new(),
            sha256: crate::sha256_hex(b""),
        }
    }

    /// Reads an overrides file (`[[override]]` tables). Every problem is reported.
    pub fn parse(text: &str) -> Result<Overrides, Vec<String>> {
        let file: OverridesFile =
            toml::from_str(text).map_err(|e| vec![format!("overrides: {}", e.message())])?;
        let mut bad = Vec::new();
        for (i, o) in file.overrides.iter().enumerate() {
            let at = |why: String| format!("override {}: {why}", i + 1);
            match PackageRef::parse(&o.package) {
                Ok(r) if r.version().is_none() && r.to_string() == o.package => {
                    if o.versions != "*"
                        && let Err(e) = r.check_version(&o.versions)
                    {
                        bad.push(at(format!("versions: `*` or one exact version ({e})")));
                    }
                }
                Ok(_) => bad.push(at("package: a canonical reference without a version".into())),
                Err(e) => bad.push(at(e)),
            }
            if o.targets.is_empty() || o.targets.iter().any(|t| !TARGETS.contains(&t.as_str())) {
                bad.push(at(format!(
                    "targets: one or more of {}",
                    TARGETS.join(", ")
                )));
            }
            if o.rationale.trim().is_empty() {
                bad.push(at("rationale: say why".into()));
            }
            let pr = o
                .reviewed_in
                .strip_prefix("https://github.com/cantainer/cans/pull/")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if !pr {
                bad.push(at(
                    "reviewed_in: https://github.com/cantainer/cans/pull/N".into()
                ));
            }
        }
        if !bad.is_empty() {
            return Err(bad);
        }
        Ok(Overrides {
            entries: file.overrides,
            sha256: crate::sha256_hex(text.as_bytes()),
        })
    }
}

/// Plans an import. Pure: the same arguments give the same plan, byte for byte. An error is a
/// draft `cant build` would refuse (a package whose name can't be a can's), never an I/O one.
pub fn plan_import(
    request: &PackageRef,
    d: &PackageDescriptor,
    rules: &Ruleset,
    overrides: &Overrides,
    targets: &TargetSet,
    runtimes: &RuntimeTable,
) -> Result<ImportPlan, Vec<String>> {
    let pkg = d.package_ref().map_err(|e| vec![e])?;
    let mut reasons = BTreeSet::new();
    let mut reason = |code: Code, detail: String| {
        reasons.insert(Reason { code, detail });
    };

    let asked_other_version = request.version().is_some_and(|v| v != d.resolved_version);
    if request.unversioned() != pkg || asked_other_version {
        reason(
            Code::IdentityMismatch,
            format!(
                "asked for {request}; the descriptor is of {pkg} {}",
                d.resolved_version
            ),
        );
    }

    let wanted = match d.distribution {
        Distribution::NpmTarball => Some(EntryKind::NpmBin),
        Distribution::Wheel => Some(EntryKind::ConsoleScript),
        Distribution::NativeBinary => {
            reason(
                Code::DistributionUnsupported,
                format!("ruleset {} has no draft for native binaries", rules.version),
            );
            None
        }
        Distribution::SourceBuild => {
            reason(
                Code::SdistOnly,
                "only a source build exists; sources are never built automatically".into(),
            );
            None
        }
    };
    if d.install_scripts {
        reason(
            Code::InstallScriptsRequired,
            "the package runs code when installed; installs run no scripts".into(),
        );
    }

    let entry_point = wanted.and_then(|kind| {
        let mut found: Vec<&EntryPoint> =
            d.entry_points.iter().filter(|e| e.kind == kind).collect();
        found.sort();
        match found.as_slice() {
            [] => {
                reason(Code::EntrypointMissing, "no program to run".into());
                None
            }
            [only] => Some(choice(only, "the only one")),
            many => {
                let named: Vec<&&EntryPoint> =
                    many.iter().filter(|e| e.name == pkg.short_name()).collect();
                if let [one] = named.as_slice() {
                    Some(choice(one, "named after the package"))
                } else {
                    let names: Vec<&str> = many.iter().map(|e| e.name.as_str()).collect();
                    reason(
                        Code::EntrypointAmbiguous,
                        format!(
                            "{} programs, none named after the package: {}",
                            names.len(),
                            names.join(", ")
                        ),
                    );
                    None
                }
            }
        }
    });

    let covered: Vec<String> = if d.artifacts.iter().any(|a| a.platform == "any") {
        targets.0.iter().cloned().collect()
    } else {
        let platforms: BTreeSet<&str> = d.artifacts.iter().map(|a| a.platform.as_str()).collect();
        targets
            .0
            .iter()
            .filter(|t| platforms.contains(t.as_str()))
            .cloned()
            .collect()
    };
    if covered.is_empty() {
        reason(
            Code::PlatformUnsupported,
            format!(
                "no artifact for {}",
                targets.0.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }

    if d.license.spdx.is_none() {
        reason(
            Code::LicenseUnknown,
            match &d.license.declared {
                Some(text) => format!("not an SPDX expression: `{text}`"),
                None => "none declared".into(),
            },
        );
    }
    if d.yanked {
        reason(
            Code::VersionYanked,
            format!("{} is yanked", d.resolved_version),
        );
    }
    if d.deprecated {
        reason(
            Code::Deprecated,
            format!("{} is deprecated", d.resolved_version),
        );
    }

    let evidence = d
        .provenance
        .get("env")
        .or_else(|| d.provenance.get("identity"))
        .cloned()
        .unwrap_or_default();
    let proposals: BTreeSet<Proposal> = d
        .env
        .iter()
        .map(|v| Proposal {
            right: format!("env.pass {}", v.name),
            profile: "restricted-api-client".into(),
            evidence: evidence.clone(),
        })
        .collect();
    if !proposals.is_empty() {
        let names: Vec<&str> = d
            .env
            .iter()
            .map(|v| v.name.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        reason(
            Code::RightsNeedReview,
            format!("environment variables declared: {}", names.join(", ")),
        );
    }

    let runtime = match wanted {
        Some(EntryKind::NpmBin) => pick(&runtimes.node, "node", runtimes, &mut reason),
        Some(EntryKind::ConsoleScript) => pick(&runtimes.python, "python", runtimes, &mut reason),
        _ => None,
    };

    let reasons: Vec<Reason> = reasons.into_iter().collect();
    let status = reasons
        .iter()
        .map(|r| r.code.status())
        .max()
        .unwrap_or(Status::ReadyForLock);
    let resolved = with_version(&pkg, &d.resolved_version);

    let canfile = match (&entry_point, &runtime) {
        (Some(entry), Some(runtime)) if status != Status::Unsupported => {
            Some(draft(&pkg, d, entry, runtime, &covered)?)
        }
        _ => None,
    };

    let mut documents = d.documents.clone();
    documents.sort();
    let mut artifacts = d.artifacts.clone();
    artifacts.sort();
    Ok(ImportPlan {
        plan_version: PLAN_VERSION,
        package: resolved.to_string(),
        status,
        reasons,
        entry_point,
        runtime,
        targets: covered,
        proposals: proposals.into_iter().collect(),
        inputs: PlanInputs {
            version: d.resolved_version.clone(),
            documents,
            artifacts,
            generator: concat!("cant-import ", env!("CARGO_PKG_VERSION")).into(),
            ruleset: rules.version,
            overrides_sha256: overrides.sha256.clone(),
            targets: targets.0.iter().cloned().collect(),
            base: canfile::DEFAULT_BASE.into(),
            runtime_table: runtimes.version.clone(),
        },
        canfile_sha256: canfile.as_deref().map(|c| crate::sha256_hex(c.as_bytes())),
        canfile,
    })
}

fn choice(e: &EntryPoint, why: &str) -> Choice {
    Choice {
        name: e.name.clone(),
        target: e.target.clone(),
        why: why.into(),
    }
}

/// The table's runtime for `kind`, or a reason.
fn pick(
    pinned: &Option<String>,
    kind: &str,
    table: &RuntimeTable,
    reason: &mut impl FnMut(Code, String),
) -> Option<String> {
    if pinned.is_none() {
        reason(
            Code::EngineUnsupported,
            format!("the runtime table {} has no {kind} runtime", table.version),
        );
    }
    pinned.clone()
}

fn with_version(r: &PackageRef, v: &str) -> PackageRef {
    match r.clone() {
        PackageRef::Npm { name, .. } => PackageRef::Npm {
            name,
            version: Some(v.into()),
        },
        PackageRef::Pypi { name, .. } => PackageRef::Pypi {
            name,
            version: Some(v.into()),
        },
        PackageRef::GithubRelease { owner, repo, .. } => PackageRef::GithubRelease {
            owner,
            repo,
            tag: Some(v.into()),
        },
    }
}

/// The draft: deny-all capabilities, the package's source and program, the pinned runtime and
/// base, `[build.darwin]` when darwin is a target, and an MCP test for a stdio MCP server.
/// Written through the Canfile model, which refuses what `cant build` would.
fn draft(
    pkg: &PackageRef,
    d: &PackageDescriptor,
    entry: &Choice,
    runtime: &str,
    targets: &[String],
) -> Result<String, Vec<String>> {
    let version = &d.resolved_version;
    let (npm, pypi) = match pkg {
        PackageRef::Npm { name, .. } => (Some(format!("{name}@{version}")), None),
        PackageRef::Pypi { name, .. } => (None, Some(format!("{}=={version}", name.as_str()))),
        // No coordinate for a release yet (15.6): the Canfile model refuses the draft.
        PackageRef::GithubRelease { .. } => (None, None),
    };
    let mcp = d.classification == Classification::StdioMcp;
    let c = Canfile {
        canfile_version: canfile::CANFILE_VERSION,
        name: pkg.short_name().to_string(),
        version: version.clone(),
        description: d
            .description
            .clone()
            .unwrap_or_else(|| format!("{pkg} {version}")),
        build: Build {
            runtime: runtime.to_string(),
            npm,
            pypi,
            run: entry.target.clone(),
            base: Some(canfile::DEFAULT_BASE.into()),
            darwin: targets
                .iter()
                .any(|t| t == "darwin/arm64")
                .then(Darwin::default),
            ..Build::default()
        },
        args: Default::default(),
        capabilities: Default::default(),
        env: Default::default(),
        test: mcp.then(|| Test {
            mcp: true,
            ..Test::default()
        }),
        about: About {
            category: mcp.then(|| "mcp-server".to_string()),
            homepage: d.upstream.homepage.clone(),
            ..About::default()
        },
    };
    canfile::write(&c).map_err(|e| e.into_iter().map(|l| format!("draft: {l}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::tests::{DOC, npm_cli};
    use crate::descriptor::{EnvVar, License};

    fn runtimes() -> RuntimeTable {
        RuntimeTable::parse(
            "version = \"test-1\"\nnode = \"node@24.22.3\"\npython = \"python@3.12.16+20261124\"\n",
        )
        .expect("table")
    }

    fn plan(r: &str, d: &PackageDescriptor) -> ImportPlan {
        plan_import(
            &PackageRef::parse(r).expect("ref"),
            d,
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/amd64 linux/arm64").expect("targets"),
            &runtimes(),
        )
        .expect("plan")
    }

    fn codes(p: &ImportPlan) -> Vec<Code> {
        p.reasons.iter().map(|r| r.code).collect()
    }

    #[test]
    fn a_plain_cli_is_ready_with_a_deny_all_draft() {
        let p = plan("npm://prettier@3.10.3", &npm_cli());
        assert_eq!(p.status, Status::ReadyForLock, "{:?}", p.reasons);
        let text = p.canfile.as_deref().expect("draft");
        assert!(text.contains("npm = \"prettier@3.10.3\""), "{text}");
        assert!(text.contains("network = false"), "{text}");
        assert!(
            !text.contains("[test]") && !text.contains("darwin"),
            "{text}"
        );
        assert_eq!(p.entry_point.as_ref().expect("entry").why, "the only one");
        assert_eq!(p.canfile_sha256, Some(crate::sha256_hex(text.as_bytes())));
        // An unversioned request takes the resolved version.
        assert_eq!(
            plan("npm://prettier", &npm_cli()).status,
            Status::ReadyForLock
        );
    }

    #[test]
    fn the_same_inputs_give_the_same_bytes_on_any_thread() {
        let one = || {
            let p = plan("npm://prettier@3.10.3", &npm_cli());
            (p.to_json(), p.canfile)
        };
        let a = std::thread::spawn(one).join().expect("thread");
        let b = std::thread::spawn(one).join().expect("thread");
        assert_eq!(a, b);
        assert!(a.0.ends_with("}\n"));
    }

    #[test]
    fn each_rule_gives_its_code() {
        let mut d = npm_cli();
        d.install_scripts = true;
        d.yanked = true;
        d.deprecated = true;
        d.license = License {
            spdx: None,
            declared: Some("SEE LICENSE IN LICENSE".into()),
        };
        d.env = vec![
            EnvVar {
                name: "B_TOKEN".into(),
                required: true,
                secret: true,
            },
            EnvVar {
                name: "A_URL".into(),
                required: false,
                secret: false,
            },
        ];
        d.artifacts[0].platform = "darwin/arm64".into();
        let p = plan("npm://other@1.0.0", &d);
        assert_eq!(
            codes(&p),
            [
                Code::Deprecated,
                Code::IdentityMismatch,
                Code::InstallScriptsRequired,
                Code::LicenseUnknown,
                Code::PlatformUnsupported,
                Code::RightsNeedReview,
                Code::VersionYanked,
            ]
        );
        assert_eq!(p.status, Status::Unsupported);
        assert_eq!(p.canfile, None);
        assert_eq!(
            p.proposals
                .iter()
                .map(|p| p.right.as_str())
                .collect::<Vec<_>>(),
            ["env.pass A_URL", "env.pass B_TOKEN"]
        );
        assert!(p.proposals.iter().all(|p| p.evidence == DOC));
        let detail = |c: Code| {
            p.reasons
                .iter()
                .find(|r| r.code == c)
                .map(|r| r.detail.clone())
                .expect("reason")
        };
        assert_eq!(
            detail(Code::RightsNeedReview),
            "environment variables declared: A_URL, B_TOKEN"
        );
        assert!(detail(Code::LicenseUnknown).contains("SEE LICENSE IN LICENSE"));
        assert!(detail(Code::IdentityMismatch).contains("npm://prettier 3.10.3"));

        // Another version of the same package is a mismatch too; no license at all.
        let mut d = npm_cli();
        d.license.spdx = None;
        let p = plan("npm://prettier@3.10.2", &d);
        assert_eq!(codes(&p), [Code::IdentityMismatch, Code::LicenseUnknown]);
        assert!(p.reasons[1].detail.contains("none declared"));
    }

    #[test]
    fn entry_points_are_chosen_by_rule_never_by_order() {
        let bin = |name: &str| EntryPoint {
            name: name.into(),
            target: format!("bin/{name}.js"),
            kind: EntryKind::NpmBin,
        };
        let mut d = npm_cli();
        d.entry_points = vec![bin("zeta"), bin("prettier"), bin("alpha")];
        let p = plan("npm://prettier@3.10.3", &d);
        let e = p.entry_point.expect("chosen");
        assert_eq!(
            (e.name.as_str(), e.why.as_str()),
            ("prettier", "named after the package")
        );

        d.entry_points = vec![bin("zeta"), bin("alpha")];
        let p = plan("npm://prettier@3.10.3", &d);
        assert_eq!(codes(&p), [Code::EntrypointAmbiguous]);
        assert_eq!(
            p.reasons[0].detail,
            "2 programs, none named after the package: alpha, zeta"
        );
        assert_eq!(p.status, Status::NeedsReview);
        assert_eq!(p.canfile, None, "no program, no draft");

        // A console script isn't an npm program.
        d.entry_points = vec![EntryPoint {
            name: "prettier".into(),
            target: "prettier:main".into(),
            kind: EntryKind::ConsoleScript,
        }];
        assert_eq!(
            codes(&plan("npm://prettier@3.10.3", &d)),
            [Code::EntrypointMissing]
        );
    }

    #[test]
    fn distributions_without_a_draft_are_unsupported() {
        let mut d = npm_cli();
        d.distribution = Distribution::SourceBuild;
        assert_eq!(codes(&plan("npm://prettier@3.10.3", &d)), [Code::SdistOnly]);

        let mut d = npm_cli();
        d.package = "github://github/github-mcp-server".into();
        d.resolved_version = "v2.4.2".into();
        d.requested_version = None;
        d.distribution = Distribution::NativeBinary;
        let p = plan("github://github/github-mcp-server@v2.4.2", &d);
        assert_eq!(codes(&p), [Code::DistributionUnsupported]);
        assert_eq!(p.package, "github://github/github-mcp-server@v2.4.2");
        assert_eq!(p.runtime, None);
    }

    #[test]
    fn a_runtime_missing_from_the_table_is_unsupported() {
        let table = RuntimeTable::parse("version = \"t\"\n").expect("table");
        let p = plan_import(
            &PackageRef::parse("npm://prettier").expect("ref"),
            &npm_cli(),
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/arm64").expect("targets"),
            &table,
        )
        .expect("plan");
        assert_eq!(codes(&p), [Code::EngineUnsupported]);
        assert_eq!(
            p.reasons[0].detail,
            "the runtime table t has no node runtime"
        );
    }

    #[test]
    fn a_package_whose_name_cant_be_a_cans_is_an_error() {
        let mut d = npm_cli();
        d.package = format!("npm://{}", "a".repeat(65));
        let e = plan_import(
            &PackageRef::parse(&d.package).expect("ref"),
            &d,
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/arm64").expect("targets"),
            &runtimes(),
        )
        .expect_err("name too long");
        assert!(e.iter().all(|l| l.starts_with("draft: ")), "{e:?}");
        assert!(
            e.iter().any(|l| l.contains("not a valid cant name")),
            "{e:?}"
        );
        let mut d = npm_cli();
        d.package = "npm://Bad".into();
        assert!(
            plan_import(
                &PackageRef::parse("npm://bad").expect("ref"),
                &d,
                &Ruleset::CURRENT,
                &Overrides::none(),
                &TargetSet::parse("linux/arm64").expect("targets"),
                &runtimes(),
            )
            .is_err()
        );
    }

    #[test]
    fn a_release_has_no_draft_yet() {
        let entry = Choice {
            name: "x".into(),
            target: "x".into(),
            why: "the only one".into(),
        };
        let pkg = PackageRef::parse("github://o/x").expect("ref");
        let e = draft(&pkg, &npm_cli(), &entry, "binary", &[]).expect_err("no source");
        assert!(e.iter().all(|l| l.starts_with("draft: ")), "{e:?}");
    }

    #[test]
    fn every_code_has_a_status_and_a_stable_spelling() {
        let names: Vec<String> = Code::ALL
            .iter()
            .map(|c| serde_json::to_string(c).expect("json"))
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "codes stay in alphabetical order");
        assert_eq!(names[0], "\"DEPRECATED\"");
        assert!(names.contains(&"\"ENTRYPOINT_AMBIGUOUS\"".to_string()));
        let mut statuses: Vec<Status> = Code::ALL.iter().map(|c| c.status()).collect();
        statuses.dedup();
        assert!(statuses.contains(&Status::NeedsReview) && statuses.contains(&Status::Unsupported));
    }

    #[test]
    fn targets_tables_and_overrides_are_read_strictly() {
        assert_eq!(
            TargetSet::parse("linux/arm64\nlinux/arm64")
                .expect("ok")
                .0
                .len(),
            1
        );
        assert!(
            TargetSet::parse(" ")
                .expect_err("empty")
                .contains("at least one")
        );
        assert!(
            TargetSet::parse("windows/amd64")
                .expect_err("x")
                .contains("not one of")
        );

        assert!(RuntimeTable::parse("version = \"\"").is_err());
        assert!(RuntimeTable::parse("version = \"a b\"").is_err());
        assert!(RuntimeTable::parse("version = \"t\"\nnode = \"24\"").is_err());
        assert!(RuntimeTable::parse("version = \"t\"\npython = \"python@\"").is_err());
        assert!(RuntimeTable::parse("version = \"t\"\nruby = \"x\"").is_err());

        let good = r#"[[override]]
package = "npm://@modelcontextprotocol/server-memory"
versions = "2.2.4"
targets = ["linux/amd64", "linux/arm64"]
env_pass = ["MEMORY_FILE_PATH"]
capabilities = { fs = { ensure_dirs = ["~/.local/share/mcp-memory"] } }
rationale = "its knowledge graph lives in one file"
reviewed_in = "https://github.com/cantainer/cans/pull/34"
"#;
        let o = Overrides::parse(good).expect("valid");
        assert_eq!(o.entries.len(), 1);
        assert_eq!(o.sha256, crate::sha256_hex(good.as_bytes()));
        assert_ne!(o.sha256, Overrides::none().sha256);
        assert_eq!(
            Overrides::parse("").expect("empty").sha256,
            Overrides::none().sha256
        );

        let bad = r#"[[override]]
package = "npm://x@1.0.0"
versions = "*"
targets = []
rationale = " "
reviewed_in = "https://example.test/pull/1"
[[override]]
package = "npm://y"
versions = "^1"
targets = ["windows/amd64"]
rationale = "r"
reviewed_in = "https://github.com/cantainer/cans/pull/"
[[override]]
package = "nope"
versions = "*"
targets = ["linux/arm64"]
rationale = "r"
reviewed_in = "https://github.com/cantainer/cans/pull/9"
"#;
        let e = Overrides::parse(bad).expect_err("refused");
        for why in [
            "override 1: package: a canonical reference",
            "override 1: targets",
            "override 1: rationale",
            "override 1: reviewed_in",
            "override 2: versions",
            "override 2: targets",
            "override 2: reviewed_in",
            "override 3: `nope`",
        ] {
            assert!(e.iter().any(|l| l.starts_with(why)), "{why}: {e:?}");
        }
        let e = Overrides::parse("[[override]]\nrun = \"rm -rf /\"\n").expect_err("no commands");
        assert!(e[0].contains("unknown field `run`"), "{e:?}");
    }
}
