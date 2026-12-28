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
pub const RULESET_VERSION: u32 = 3;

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Code {
    /// A dependency from git, a file, a URL or a workspace: not a registry package (ruleset 2;
    /// PyPI's direct references, `name @ URL`, from ruleset 3).
    DependencyUnsupported,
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
        Code::DependencyUnsupported,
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
            Code::DependencyUnsupported
            | Code::DistributionUnsupported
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

/// The runtime chosen from the table, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeChoice {
    pub runtime: String,
    pub why: String,
}

/// What kind of program the descriptor says it is, and the evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassificationChoice {
    pub kind: Classification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

/// An override that applied: where it was reviewed, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Applied {
    pub reviewed_in: String,
    pub rationale: String,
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
    pub runtime: Option<RuntimeChoice>,
    pub classification: ClassificationChoice,
    /// The reviewed override whose rights the draft has, if one applied.
    #[serde(rename = "override", skip_serializing_if = "Option::is_none")]
    pub applied_override: Option<Applied>,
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

/// The runtimes a draft may name, pinned, in order of preference: the first that fits the
/// package's declared range is chosen, so imported cans share runtimes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeTable {
    /// The table's own version, recorded in the plan.
    pub version: String,
    /// The Debian snapshot drafts name for their system libraries (`build.base`).
    pub base: String,
    #[serde(default)]
    pub node: Vec<String>,
    #[serde(default)]
    pub python: Vec<String>,
}

/// The table `cant import` uses (`runtimes.toml`): a change gives it a new version.
const BUILTIN_RUNTIMES: &str = include_str!("../runtimes.toml");

impl RuntimeTable {
    pub fn parse(text: &str) -> Result<RuntimeTable, String> {
        let t: RuntimeTable =
            toml::from_str(text).map_err(|e| format!("runtime table: {}", e.message()))?;
        if t.version.is_empty() || t.version.chars().any(|c| c.is_whitespace()) {
            return Err("runtime table: `version` is one word".into());
        }
        canfile::Base::parse(&t.base).map_err(|e| format!("runtime table: base: {e}"))?;
        for n in &t.node {
            let v = n.strip_prefix("node@").unwrap_or_default();
            if nodejs_semver::Version::parse(v).is_err() {
                return Err(format!("runtime table: `{n}` is not node@VERSION"));
            }
        }
        if t.python
            .iter()
            .any(|p| p.strip_prefix("python@").is_none_or(str::is_empty))
        {
            return Err("runtime table: python@VERSION+BUILD".into());
        }
        Ok(t)
    }

    /// The table this version of `cant import` uses.
    pub fn builtin() -> RuntimeTable {
        // Checked by a test; a table that doesn't parse can't be released.
        RuntimeTable::parse(BUILTIN_RUNTIMES).expect("runtimes.toml")
    }
}

/// Reviewed overrides (CAN-IMPORT.md §8): identity, versions, targets, rights, a reviewed
/// license, why and where reviewed. Recorded by hash; the one matching a package and version
/// gives the draft its rights.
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
    /// The draft's `[args]`, `[capabilities]` and `[env]`, replaced as given.
    #[serde(default)]
    pub args: Option<cant_manifest::ArgSpec>,
    #[serde(default)]
    pub capabilities: Option<cant_manifest::Capabilities>,
    #[serde(default)]
    pub env: Option<cant_manifest::EnvSpec>,
    /// The license, as a reviewer read it from the package (an SPDX expression).
    #[serde(default)]
    pub spdx: Option<String>,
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
            if let Some(s) = &o.spdx
                && !canfile::is_spdx_expression(s)
            {
                bad.push(at(format!("spdx: `{s}` isn't an SPDX expression")));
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
    let matching: Vec<&Override> = overrides
        .entries
        .iter()
        .filter(|o| {
            o.package == pkg.to_string() && (o.versions == "*" || o.versions == d.resolved_version)
        })
        .collect();
    if matching.len() > 1 {
        return Err(vec![format!(
            "overrides: {} entries match {pkg} {}; one may",
            matching.len(),
            d.resolved_version
        )]);
    }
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

    for found in &d.diagnostics {
        reason(found.code, found.detail.clone());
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

    // Wheels: the Python and the targets are chosen together (ruleset 3).
    let wheels = (d.distribution == Distribution::Wheel)
        .then(|| pick_wheels(d, targets, runtimes, &mut reason));
    let covered: Vec<String> = if let Some((_, covered)) = &wheels {
        covered.clone()
    } else if d.artifacts.iter().any(|a| a.platform == "any") {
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
    if covered.is_empty() && wheels.is_none() {
        reason(
            Code::PlatformUnsupported,
            format!(
                "no artifact for {}",
                targets.0.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    }

    // An override applies only if it covers every target the plan does: a can has the same
    // rights on each.
    let applied = matching
        .first()
        .copied()
        .filter(|o| covered.iter().all(|t| o.targets.contains(t)));
    if let (Some(o), None) = (matching.first(), applied) {
        reason(
            Code::RightsNeedReview,
            format!(
                "the override reviewed in {} covers {}, not every target ({})",
                o.reviewed_in,
                o.targets.join(", "),
                covered.join(", ")
            ),
        );
    }

    if d.license.spdx.is_none() && applied.and_then(|o| o.spdx.as_ref()).is_none() {
        reason(
            Code::LicenseUnknown,
            match &d.license.declared {
                Some(text) => format!("not an SPDX expression: `{text}`"),
                None => "none declared".into(),
            },
        );
    }
    if let Some((Some(python), covered)) = &wheels {
        let spdx = applied
            .and_then(|o| o.spdx.as_deref())
            .or(d.license.spdx.as_deref());
        no_source(d, spdx, python, covered, &mut reason);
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
    // A variable the override passes or sets is settled; the rest stay proposals.
    let settled = |name: &str| {
        applied
            .and_then(|o| o.env.as_ref())
            .is_some_and(|e| cant_policy::env_passes(&e.pass, name) || e.set.contains_key(name))
    };
    let open: Vec<&str> = d
        .env
        .iter()
        .map(|v| v.name.as_str())
        .filter(|n| !settled(n))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let proposals: BTreeSet<Proposal> = open
        .iter()
        .map(|name| Proposal {
            right: format!("env.pass {name}"),
            profile: "restricted-api-client".into(),
            evidence: evidence.clone(),
        })
        .collect();
    if !open.is_empty() {
        reason(
            Code::RightsNeedReview,
            format!("environment variables declared: {}", open.join(", ")),
        );
    }

    let runtime = match wanted {
        Some(EntryKind::NpmBin) => pick_node(d.runtime.node.as_deref(), runtimes, &mut reason),
        Some(EntryKind::ConsoleScript) => wheels.and_then(|(python, _)| python),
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
        (Some(entry), Some(runtime)) if status != Status::Unsupported => Some(draft(
            &pkg,
            d,
            entry,
            &runtime.runtime,
            &runtimes.base,
            &covered,
            applied,
        )?),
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
        classification: ClassificationChoice {
            kind: d.classification,
            evidence: d.classification_evidence.clone(),
        },
        applied_override: applied.map(|o| Applied {
            reviewed_in: o.reviewed_in.clone(),
            rationale: o.rationale.clone(),
        }),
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
            base: runtimes.base.clone(),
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

/// The table's first Node runtime that `engines.node` allows (any, without one), or a reason.
fn pick_node(
    range: Option<&str>,
    table: &RuntimeTable,
    reason: &mut impl FnMut(Code, String),
) -> Option<RuntimeChoice> {
    let Some(range) = range.filter(|_| !table.node.is_empty()) else {
        return first(
            &table.node,
            "node",
            "no engines.node; the table's first",
            table,
            reason,
        );
    };
    let Ok(parsed) = nodejs_semver::Range::parse(range) else {
        reason(
            Code::EngineUnsupported,
            format!("engines.node `{range}` is not a range npm reads"),
        );
        return None;
    };
    // The table's entries parsed when it was read.
    let fits = |n: &&String| {
        nodejs_semver::Version::parse(n.trim_start_matches("node@"))
            .is_ok_and(|v| v.satisfies(&parsed))
    };
    match table.node.iter().find(fits) {
        Some(n) => Some(RuntimeChoice {
            runtime: n.clone(),
            why: format!("the table's first that engines.node `{range}` allows"),
        }),
        None => {
            reason(
                Code::EngineUnsupported,
                format!(
                    "engines.node `{range}` allows none of the runtime table {} ({})",
                    table.version,
                    table.node.join(", ")
                ),
            );
            None
        }
    }
}

/// A plan target's lock key (`linux/amd64` is `amd64`).
fn lock_key(target: &str) -> &str {
    target.strip_prefix("linux/").unwrap_or(target)
}

/// `3.13.18` of `python@3.13.18+20261124` (the table checked the form when it was read).
fn python_version(runtime: &str) -> &str {
    let v = runtime.strip_prefix("python@").unwrap_or(runtime);
    v.split_once('+').map_or(v, |(v, _)| v)
}

/// The wheels' file names.
fn wheel_files(d: &PackageDescriptor) -> Vec<&str> {
    d.artifacts
        .iter()
        .filter_map(|a| a.url.rsplit('/').next())
        .filter(|f| f.ends_with(".whl"))
        .collect()
}

/// The targets a wheel fits for this CPython, as the builder's pip takes them.
fn wheel_targets(wheels: &[&str], targets: &TargetSet, version: &str) -> Vec<String> {
    targets
        .0
        .iter()
        .filter(|t| {
            wheels
                .iter()
                .any(|w| cant_build::wheels::fits(w, lock_key(t), version))
        })
        .cloned()
        .collect()
}

/// The Python and targets of a wheel: the table's first Python that `requires_python` allows
/// and whose wheels cover the most targets (the table's order on a tie). No runtime, or no
/// targets, is a reason.
fn pick_wheels(
    d: &PackageDescriptor,
    targets: &TargetSet,
    table: &RuntimeTable,
    reason: &mut impl FnMut(Code, String),
) -> (Option<RuntimeChoice>, Vec<String>) {
    let range = d.runtime.python.as_deref();
    let spec = match range.map(str::parse::<pep440_rs::VersionSpecifiers>) {
        Some(Err(_)) => {
            reason(
                Code::EngineUnsupported,
                format!(
                    "requires_python `{}` is not a range pip reads",
                    range.unwrap_or_default()
                ),
            );
            return (None, Vec::new());
        }
        Some(Ok(spec)) => Some(spec),
        None => None,
    };
    let allows = |runtime: &&String| {
        spec.as_ref().is_none_or(|spec| {
            python_version(runtime)
                .parse::<pep440_rs::Version>()
                .is_ok_and(|v| spec.contains(&v))
        })
    };
    let allowed: Vec<&String> = table.python.iter().filter(allows).collect();
    let Some(&first) = allowed.first() else {
        reason(
            Code::EngineUnsupported,
            match range {
                Some(r) => format!(
                    "requires_python `{r}` allows none of the runtime table {} ({})",
                    table.version,
                    table.python.join(", ")
                ),
                None => format!("the runtime table {} has no python runtime", table.version),
            },
        );
        return (None, Vec::new());
    };
    let wheels = wheel_files(d);
    let mut best = (
        first,
        wheel_targets(&wheels, targets, python_version(first)),
    );
    for &p in &allowed[1..] {
        let covered = wheel_targets(&wheels, targets, python_version(p));
        if covered.len() > best.1.len() {
            best = (p, covered);
        }
    }
    let (runtime, covered) = best;
    if covered.is_empty() {
        let pythons: Vec<&str> = allowed.iter().map(|p| p.as_str()).collect();
        reason(
            Code::PlatformUnsupported,
            format!(
                "no wheel for {} with {}",
                targets.0.iter().cloned().collect::<Vec<_>>().join(", "),
                pythons.join(" or ")
            ),
        );
        return (None, covered);
    }
    let why = match (range, runtime == first) {
        (None, true) => "no requires_python; the table's first".to_string(),
        (Some(r), true) => format!("the table's first that requires_python `{r}` allows"),
        (_, false) => format!(
            "the table's first with wheels for {} of the targets ({} has fewer)",
            covered.len(),
            first
        ),
    };
    (
        Some(RuntimeChoice {
            runtime: runtime.clone(),
            why,
        }),
        covered,
    )
}

/// A wheel whose license needs its source pinned (copyleft, or unknown) has one only in an
/// sdist, or in a pure wheel, which is its own source; a platform wheel without an sdist
/// needs `[build.sources]` from a person (the builder refuses it otherwise).
fn no_source(
    d: &PackageDescriptor,
    spdx: Option<&str>,
    python: &RuntimeChoice,
    covered: &[String],
    reason: &mut impl FnMut(Code, String),
) {
    if !cant_pack::sbom::needs_source(spdx) {
        return;
    }
    let sdist = d.artifacts.iter().any(|a| {
        !a.url
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .ends_with(".whl")
    });
    let version = python_version(&python.runtime);
    let platform: Vec<&str> = wheel_files(d)
        .into_iter()
        .filter(|w| !cant_build::wheels::is_pure(w))
        .filter(|w| {
            covered
                .iter()
                .any(|t| cant_build::wheels::fits(w, lock_key(t), version))
        })
        .collect();
    if sdist || platform.is_empty() {
        return;
    }
    let license = match spdx {
        Some(l) => format!("copyleft ({l})"),
        None => "unknown".to_string(),
    };
    reason(
        Code::LicenseCopyleftNoSource,
        format!(
            "its license is {license}, so its source must be pinned, but there is no sdist and \
             its wheels for these targets aren't pure Python; a person can name the project \
             whose sdist is its source in [build.sources]"
        ),
    );
}

fn first(
    list: &[String],
    kind: &str,
    why: &str,
    table: &RuntimeTable,
    reason: &mut impl FnMut(Code, String),
) -> Option<RuntimeChoice> {
    match list.first() {
        Some(r) => Some(RuntimeChoice {
            runtime: r.clone(),
            why: why.into(),
        }),
        None => {
            reason(
                Code::EngineUnsupported,
                format!("the runtime table {} has no {kind} runtime", table.version),
            );
            None
        }
    }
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

/// The draft: the package's source and program, the pinned runtime and base, `[build.darwin]`
/// when darwin is a target, an MCP test for a stdio MCP server, and deny-all rights unless a
/// reviewed override gives them.
/// Written through the Canfile model, which refuses what `cant build` would.
fn draft(
    pkg: &PackageRef,
    d: &PackageDescriptor,
    entry: &Choice,
    runtime: &str,
    base: &str,
    targets: &[String],
    applied: Option<&Override>,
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
            base: Some(base.into()),
            darwin: targets
                .iter()
                .any(|t| t == "darwin/arm64")
                .then(Darwin::default),
            ..Build::default()
        },
        // Deny-all unless a reviewed override says otherwise.
        args: applied.and_then(|o| o.args.clone()).unwrap_or_default(),
        capabilities: applied
            .and_then(|o| o.capabilities.clone())
            .unwrap_or_default(),
        env: applied.and_then(|o| o.env.clone()).unwrap_or_default(),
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
            "version = \"test-1\"\nbase = \"debian:trixie@20261215T000000Z\"\nnode = [\"node@24.22.3\", \"node@22.24.0\"]\npython = [\"python@3.12.16+20261124\"]\n",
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
        let table =
            RuntimeTable::parse("version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\n")
                .expect("table");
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

    fn with_table(d: &PackageDescriptor, table: &str) -> ImportPlan {
        plan_import(
            &PackageRef::parse("npm://prettier").expect("ref"),
            d,
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/arm64").expect("targets"),
            &RuntimeTable::parse(table).expect("table"),
        )
        .expect("plan")
    }

    #[test]
    fn the_first_runtime_engines_allow_is_chosen() {
        let table = "version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\nnode = [\"node@24.22.3\", \"node@26.15.1\", \"node@22.24.0\"]\n";
        let mut d = npm_cli();
        for (range, want) in [
            (">=14", "node@24.22.3"),
            ("<24", "node@22.24.0"),
            (">=26", "node@26.15.1"),
            ("^22 || ^26", "node@26.15.1"),
        ] {
            d.runtime.node = Some(range.into());
            let p = with_table(&d, table);
            let r = p.runtime.expect(range);
            assert_eq!(r.runtime, want, "{range}");
            assert!(r.why.contains(range), "{}", r.why);
        }
        d.runtime.node = None;
        let r = with_table(&d, table).runtime.expect("first");
        assert_eq!(
            (r.runtime.as_str(), r.why.as_str()),
            ("node@24.22.3", "no engines.node; the table's first")
        );
        d.runtime.node = Some(">=30".into());
        let p = with_table(&d, table);
        assert_eq!(codes(&p), [Code::EngineUnsupported]);
        assert!(
            p.reasons[0]
                .detail
                .contains("allows none of the runtime table t"),
            "{:?}",
            p.reasons
        );
        d.runtime.node = Some("not ! a range".into());
        let p = with_table(&d, table);
        assert!(
            p.reasons[0].detail.contains("is not a range npm reads"),
            "{:?}",
            p.reasons
        );
    }

    /// mcp-server-fetch as a wheel with these files, `requires_python` and license, planned
    /// for `targets` against a table of CPython 3.13 then 3.12.
    fn wheel_plan(
        files: &[&str],
        requires: Option<&str>,
        spdx: Option<&str>,
        targets: &str,
        o: &Overrides,
    ) -> ImportPlan {
        let mut d = npm_cli();
        d.package = "pypi://mcp-server-fetch".into();
        d.resolved_version = "2026.11.27".into();
        d.requested_version = None;
        d.distribution = Distribution::Wheel;
        d.runtime.node = None;
        d.runtime.python = requires.map(str::to_string);
        d.license = License {
            spdx: spdx.map(str::to_string),
            declared: None,
        };
        d.artifacts = files
            .iter()
            .map(|f| Artifact {
                url: format!("https://files.pythonhosted.org/packages/ab/cd/{f}"),
                sha256: "0".repeat(64),
                platform: "any".into(),
            })
            .collect();
        d.entry_points = vec![EntryPoint {
            name: "mcp-server-fetch".into(),
            target: "mcp_server_fetch:main".into(),
            kind: EntryKind::ConsoleScript,
        }];
        plan_import(
            &PackageRef::parse("pypi://mcp-server-fetch").expect("ref"),
            &d,
            &Ruleset::CURRENT,
            o,
            &TargetSet::parse(targets).expect("targets"),
            &RuntimeTable::parse(
                "version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\npython = [\"python@3.13.18+20261124\", \"python@3.12.16+20261124\"]",
            )
            .expect("table"),
        )
        .expect("plan")
    }

    const ALL: &str = "linux/amd64 linux/arm64 darwin/arm64";
    const PURE: &str = "mcp_server_fetch-2026.11.27-py3-none-any.whl";

    fn runtime(p: &ImportPlan) -> (&str, &str) {
        let r = p.runtime.as_ref().expect("a runtime");
        (r.runtime.as_str(), r.why.as_str())
    }

    #[test]
    fn a_pure_wheel_takes_the_tables_first_python_that_requires_python_allows() {
        let none = Overrides::none();
        let p = wheel_plan(&[PURE], None, Some("MIT"), ALL, &none);
        assert_eq!(p.status, Status::ReadyForLock, "{:?}", p.reasons);
        assert_eq!(
            runtime(&p),
            (
                "python@3.13.18+20261124",
                "no requires_python; the table's first"
            )
        );
        assert_eq!(p.targets, ["darwin/arm64", "linux/amd64", "linux/arm64"]);
        let draft = p.canfile.expect("draft");
        assert!(
            draft.contains("pypi = \"mcp-server-fetch==2026.11.27\""),
            "{draft}"
        );
        assert!(draft.contains("run = \"mcp_server_fetch:main\""), "{draft}");
        assert!(draft.contains("[build.darwin]"), "{draft}");

        let p = wheel_plan(&[PURE], Some(">=3.10, <3.13"), Some("MIT"), ALL, &none);
        assert_eq!(
            runtime(&p),
            (
                "python@3.12.16+20261124",
                "the table's first that requires_python `>=3.10, <3.13` allows"
            )
        );

        // A range pip can't read, or one no runtime fits: no runtime.
        for (range, why) in [
            ("=>3.10", "not a range pip reads"),
            (">=3.14", "allows none of the runtime table t"),
        ] {
            let p = wheel_plan(&[PURE], Some(range), Some("MIT"), ALL, &none);
            assert_eq!(codes(&p), [Code::EngineUnsupported], "{range}");
            assert!(p.reasons[0].detail.contains(why), "{:?}", p.reasons);
            assert!(p.runtime.is_none() && p.canfile.is_none());
        }
    }

    #[test]
    fn platform_wheels_choose_the_python_and_the_targets() {
        let none = Overrides::none();
        // Built for CPython 3.12 only: 3.12, though the table prefers 3.13.
        let cp312 = [
            "x-1.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            "x-1.0-cp312-cp312-manylinux_2_17_aarch64.whl",
            "x-1.0-cp313-cp313-manylinux_2_17_x86_64.whl",
        ];
        let p = wheel_plan(&cp312, None, Some("MIT"), ALL, &none);
        assert_eq!(
            runtime(&p),
            (
                "python@3.12.16+20261124",
                "the table's first with wheels for 2 of the targets (python@3.13.18+20261124 has fewer)"
            )
        );
        assert_eq!(p.targets, ["linux/amd64", "linux/arm64"]);
        let draft = p.canfile.expect("draft");
        assert!(!draft.contains("[build.darwin]"), "{draft}");

        // abi3 for an older CPython, on arm64 only; macOS only.
        let p = wheel_plan(
            &["x-1.0-cp311-abi3-manylinux_2_34_aarch64.whl"],
            None,
            Some("MIT"),
            ALL,
            &none,
        );
        assert_eq!(runtime(&p).0, "python@3.13.18+20261124");
        assert_eq!(p.targets, ["linux/arm64"]);
        let p = wheel_plan(
            &["x-1.0-cp313-cp313-macosx_11_0_arm64.whl"],
            None,
            Some("MIT"),
            ALL,
            &none,
        );
        assert_eq!(p.targets, ["darwin/arm64"]);

        // Nothing the builder's pip would take.
        let p = wheel_plan(
            &["x-1.0-cp313-cp313-linux_x86_64.whl", "x-1.0.tar.gz"],
            None,
            Some("MIT"),
            ALL,
            &none,
        );
        assert_eq!(codes(&p), [Code::PlatformUnsupported]);
        assert_eq!(
            p.reasons[0].detail,
            "no wheel for darwin/arm64, linux/amd64, linux/arm64 with python@3.13.18+20261124 or python@3.12.16+20261124"
        );
        assert!(p.runtime.is_none() && p.targets.is_empty());

        // An empty python list.
        let mut d = npm_cli();
        d.package = "pypi://mcp-server-fetch".into();
        d.distribution = Distribution::Wheel;
        let p = plan_import(
            &PackageRef::parse("pypi://mcp-server-fetch").expect("ref"),
            &d,
            &Ruleset::CURRENT,
            &none,
            &TargetSet::parse("linux/arm64").expect("targets"),
            &RuntimeTable::parse("version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"")
                .expect("table"),
        )
        .expect("plan");
        assert!(
            p.reasons
                .iter()
                .any(|r| r.code == Code::EngineUnsupported
                    && r.detail.contains("has no python runtime")),
            "{:?}",
            p.reasons
        );
    }

    #[test]
    fn a_copyleft_platform_wheel_without_an_sdist_needs_its_source_named() {
        let none = Overrides::none();
        let platform = "x-1.0-cp313-cp313-manylinux_2_17_x86_64.whl";
        let p = wheel_plan(
            &[platform],
            None,
            Some("GPL-3.0-only"),
            "linux/amd64",
            &none,
        );
        assert_eq!(codes(&p), [Code::LicenseCopyleftNoSource]);
        assert_eq!(p.status, Status::NeedsReview);
        assert!(p.reasons[0].detail.contains("copyleft (GPL-3.0-only)"));
        // An unknown license needs its source too.
        let p = wheel_plan(&[platform], None, None, "linux/amd64", &none);
        assert_eq!(
            codes(&p),
            [Code::LicenseCopyleftNoSource, Code::LicenseUnknown]
        );
        assert!(p.reasons[0].detail.contains("license is unknown"));
        // An sdist, a pure wheel or a permissive license: nothing to name.
        for (files, spdx) in [
            (&[platform, "x-1.0.tar.gz"][..], Some("GPL-3.0-only")),
            (&[PURE][..], Some("GPL-3.0-only")),
            (&[platform][..], Some("MIT")),
        ] {
            let p = wheel_plan(files, None, spdx, "linux/amd64", &none);
            assert!(p.reasons.is_empty(), "{files:?}: {:?}", p.reasons);
        }
        // A reviewed spdx settles both.
        let o = Overrides::parse(
            "[[override]]\npackage = \"pypi://mcp-server-fetch\"\nversions = \"*\"\ntargets = [\"linux/amd64\"]\nspdx = \"MIT\"\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n",
        )
        .expect("overrides");
        let p = wheel_plan(&[platform], None, None, "linux/amd64", &o);
        assert!(p.reasons.is_empty(), "{:?}", p.reasons);
    }

    #[test]
    fn diagnostics_become_reasons() {
        let mut d = npm_cli();
        d.diagnostics = vec![crate::descriptor::Diagnostic {
            code: Code::NativeAddon,
            detail: "binding.gyp: built at install time".into(),
        }];
        let p = plan("npm://prettier", &d);
        assert_eq!(codes(&p), [Code::NativeAddon]);
        assert_eq!(p.status, Status::Unsupported);
    }

    fn overrides(body: &str) -> Overrides {
        Overrides::parse(&format!(
            "[[override]]\npackage = \"npm://prettier\"\n{body}\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n"
        ))
        .expect("overrides")
    }

    fn with_overrides(d: &PackageDescriptor, o: &Overrides) -> Result<ImportPlan, Vec<String>> {
        plan_import(
            &PackageRef::parse("npm://prettier").expect("ref"),
            d,
            &Ruleset::CURRENT,
            o,
            &TargetSet::parse("linux/amd64 linux/arm64").expect("targets"),
            &runtimes(),
        )
    }

    #[test]
    fn a_reviewed_override_gives_the_draft_its_rights() {
        let mut d = npm_cli();
        d.license = License {
            spdx: None,
            declared: Some("SEE LICENSE IN LICENSE".into()),
        };
        d.env = vec![
            EnvVar {
                name: "A_URL".into(),
                required: false,
                secret: false,
            },
            EnvVar {
                name: "B_TOKEN".into(),
                required: false,
                secret: true,
            },
        ];
        let o = overrides(
            "versions = \"3.10.3\"\ntargets = [\"linux/amd64\", \"linux/arm64\"]\nspdx = \"MIT\"\nargs = { operands = \"rw\" }\nenv = { pass = [\"A_URL\"] }\ncapabilities = { network = false }",
        );
        let p = with_overrides(&d, &o).expect("plan");
        assert_eq!(codes(&p), [Code::RightsNeedReview], "B_TOKEN is still open");
        assert_eq!(
            p.reasons[0].detail,
            "environment variables declared: B_TOKEN"
        );
        assert_eq!(p.proposals.len(), 1);
        let applied = p.applied_override.expect("applied");
        assert_eq!(
            applied.reviewed_in,
            "https://github.com/cantainer/cans/pull/7"
        );
        let text = p.canfile.expect("draft");
        assert!(text.contains("operands = \"rw\""), "{text}");
        assert!(text.contains("pass = [\"A_URL\"]"), "{text}");

        // Every variable settled: ready.
        let all = overrides(
            "versions = \"*\"\ntargets = [\"linux/amd64\", \"linux/arm64\"]\nspdx = \"MIT\"\nenv = { pass = [\"A_URL\"], set = { B_TOKEN = \"x\" } }",
        );
        assert_eq!(
            with_overrides(&d, &all).expect("plan").status,
            Status::ReadyForLock
        );

        // Another version: no match, deny-all draft.
        let other = overrides("versions = \"1.0.0\"\ntargets = [\"linux/arm64\"]");
        let p = with_overrides(&npm_cli(), &other).expect("plan");
        assert_eq!(p.applied_override, None);
        assert_eq!(p.status, Status::ReadyForLock);
    }

    #[test]
    fn an_override_must_cover_every_target_and_be_the_only_match() {
        let narrow =
            overrides("versions = \"*\"\ntargets = [\"linux/arm64\"]\nargs = { operands = \"r\" }");
        let p = with_overrides(&npm_cli(), &narrow).expect("plan");
        assert_eq!(codes(&p), [Code::RightsNeedReview]);
        assert!(
            p.reasons[0]
                .detail
                .contains("covers linux/arm64, not every target"),
            "{:?}",
            p.reasons
        );
        assert_eq!(p.applied_override, None);
        assert!(!p.canfile.expect("draft").contains("operands = \"r\""));

        let text = "[[override]]\npackage = \"npm://prettier\"\nversions = \"*\"\ntargets = [\"linux/arm64\"]\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/1\"\n";
        let twice = Overrides::parse(&format!("{text}{}", text.replace("\"*\"", "\"3.10.3\"")))
            .expect("parse");
        let e = with_overrides(&npm_cli(), &twice).expect_err("two match");
        assert!(
            e[0].contains("2 entries match npm://prettier 3.10.3"),
            "{e:?}"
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
        let e = draft(
            &pkg,
            &npm_cli(),
            &entry,
            "binary",
            canfile::DEFAULT_BASE,
            &[],
            None,
        )
        .expect_err("no source");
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
        assert_eq!(names[0], "\"DEPENDENCY_UNSUPPORTED\"");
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

        assert!(
            RuntimeTable::parse("version = \"\"\nbase = \"debian:trixie@20261215T000000Z\"")
                .expect_err("empty")
                .contains("one word")
        );
        let e = RuntimeTable::parse("version = \"t\"\nbase = \"trixie\"").expect_err("base");
        assert!(e.contains("runtime table: base:"), "{e}");
        assert!(
            RuntimeTable::parse("version = \"a b\"\nbase = \"debian:trixie@20261215T000000Z\"")
                .expect_err("two")
                .contains("one word")
        );
        assert!(
            RuntimeTable::parse(
                "version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\nnode = \"node@24.0.0\""
            )
            .is_err()
        );
        let e = RuntimeTable::parse(
            "version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\nnode = [\"node@24\"]",
        )
        .expect_err("x");
        assert!(e.contains("`node@24` is not node@VERSION"), "{e}");
        let e = RuntimeTable::parse(
            "version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\npython = [\"python@\"]",
        )
        .expect_err("x");
        assert!(e.contains("python@VERSION+BUILD"), "{e}");
        let builtin = RuntimeTable::builtin();
        assert_eq!(builtin.node[0], "node@24.22.3");
        assert!(!builtin.python.is_empty() && !builtin.version.is_empty());
        assert!(
            RuntimeTable::parse(
                "version = \"t\"\nbase = \"debian:trixie@20261215T000000Z\"\nruby = \"x\""
            )
            .is_err()
        );

        let good = r#"[[override]]
package = "npm://@modelcontextprotocol/server-memory"
versions = "2.2.4"
targets = ["linux/amd64", "linux/arm64"]
env = { set = { MEMORY_FILE_PATH = "~/.local/share/mcp-memory/memory.jsonl" } }
capabilities = { fs = { ensure_dirs = ["~/.local/share/mcp-memory"] } }
spdx = "MIT"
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
spdx = "SEE LICENSE IN LICENSE; rm"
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
            "override 2: spdx",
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
