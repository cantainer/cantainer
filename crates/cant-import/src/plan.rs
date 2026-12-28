//! The import plan (design/CAN-IMPORT.md §4–§5): a pure function of the request, the
//! descriptor, the ruleset, the overrides, the targets and the runtime table. It reads no file,
//! environment, clock or network, so the same inputs give the same bytes.

use std::collections::{BTreeMap, BTreeSet};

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
pub const RULESET_VERSION: u32 = 5;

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
    /// Several release assets fit a target, or no one URL pattern fits them (ruleset 4).
    AssetAmbiguous,
    /// A locked npm dependency has an install script, which never runs in a can (ruleset 5;
    /// found by `cant import --lock`, not the planner).
    DependencyInstallScript,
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
    /// The release is a prerelease (ruleset 4).
    Prerelease,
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
        Code::AssetAmbiguous,
        Code::DependencyInstallScript,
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
        Code::Prerelease,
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
            Code::AssetAmbiguous
            | Code::DependencyInstallScript
            | Code::Deprecated
            | Code::EntrypointAmbiguous
            | Code::LicenseCopyleftNoSource
            | Code::LicenseUnknown
            | Code::MutableRelease
            | Code::Prerelease
            | Code::RightsNeedReview
            | Code::VersionYanked => Status::NeedsReview,
        }
    }
}

/// What a draft's lock shows that its plan couldn't (ruleset 5): each npm package with an
/// install script, which never runs in a can. `cant import --lock` and `cant factory draft`
/// report them; a person decides whether the can works without.
pub fn lock_reasons(lock: &cant_build::canfile::Lock) -> Vec<Reason> {
    lock.npm
        .iter()
        .filter(|(_, p)| p.has_install_script)
        .map(|(key, p)| Reason {
            code: Code::DependencyInstallScript,
            detail: format!(
                "{}@{} has an install script, which never runs in a can",
                key.rsplit("node_modules/").next().unwrap_or(key),
                p.version
            ),
        })
        .collect()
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
    /// The platforms, sorted.
    pub fn platforms(&self) -> Vec<String> {
        self.0.iter().cloned().collect()
    }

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
    /// Fixed arguments after the program (the draft's `[build] args`): words, never a shell.
    #[serde(default)]
    pub program_args: Option<Vec<String>>,
    /// The reviewer says whether the program is a stdio MCP server (a release can't).
    #[serde(default)]
    pub mcp: Option<bool>,
    /// GitHub releases: where the program is in the archive (a path, never a command).
    #[serde(default)]
    pub program: Option<String>,
    /// GitHub releases: the asset for each target, by file name, when the patterns don't
    /// choose one.
    #[serde(default)]
    pub assets: BTreeMap<String, String>,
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
            let words = o.program_args.iter().flatten();
            if o.program_args.as_ref().is_some_and(|a| a.len() > 32)
                || words.clone().any(|w| !crate::descriptor::one_line(w, 256))
            {
                bad.push(at("program_args: at most 32 words of one line each".into()));
            }
            let github = o.package.starts_with("github://");
            if (o.program.is_some() || !o.assets.is_empty()) && !github {
                bad.push(at("program and assets: for github:// releases".into()));
            }
            if o.program
                .as_deref()
                .is_some_and(|r| !crate::descriptor::inside(r))
            {
                bad.push(at("program: a path in the archive".into()));
            }
            for (t, name) in &o.assets {
                if !TARGETS.contains(&t.as_str())
                    || !crate::descriptor::one_line(name, 256)
                    || name.contains('/')
                {
                    bad.push(at(format!(
                        "assets: a target ({}) and an asset's file name",
                        TARGETS.join(", ")
                    )));
                }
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
        Distribution::NativeBinary if d.binary.is_some() => Some(EntryKind::Executable),
        Distribution::NativeBinary => {
            reason(
                Code::DistributionUnsupported,
                "a native program without the layout of its release's assets".into(),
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
    if wanted == Some(EntryKind::Executable)
        && !covered.is_empty()
        && !covered.iter().any(|t| t.starts_with("linux/"))
    {
        reason(
            Code::PlatformUnsupported,
            "assets only for macOS: a binary can is built for Linux too".into(),
        );
    }
    if d.mutable {
        reason(
            Code::MutableRelease,
            format!(
                "{} isn't an immutable release: its assets may change (they are pinned by \
                 their SHA-256)",
                d.resolved_version
            ),
        );
    }
    if d.prerelease {
        reason(
            Code::Prerelease,
            format!("{} is a prerelease", d.resolved_version),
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
        Some(EntryKind::Executable) => Some(RuntimeChoice {
            runtime: "binary".into(),
            why: "a native program from the release's assets".into(),
        }),
        _ => None,
    };

    let reasons: Vec<Reason> = reasons.into_iter().collect();
    let status = reasons
        .iter()
        .map(|r| r.code.status())
        .max()
        .unwrap_or(Status::ReadyForLock);
    let resolved = with_version(&pkg, &d.resolved_version);

    // What the package says it is, unless a reviewed override says otherwise.
    let classification = match applied.and_then(|o| o.mcp.map(|m| (m, o))) {
        Some((mcp, o)) => ClassificationChoice {
            kind: if mcp {
                Classification::StdioMcp
            } else {
                Classification::Cli
            },
            evidence: Some(format!("the override reviewed in {}", o.reviewed_in)),
        },
        None => ClassificationChoice {
            kind: d.classification,
            evidence: d.classification_evidence.clone(),
        },
    };
    let canfile = match (&entry_point, &runtime) {
        (Some(entry), Some(runtime)) if status != Status::Unsupported => Some(draft(
            &pkg,
            d,
            entry,
            &runtime.runtime,
            &runtimes.base,
            &covered,
            applied,
            classification.kind,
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
        classification,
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

/// A `binary` draft's `[build]`: the Linux layout (only the planned architectures), and
/// `[build.darwin]` with what differs on macOS, when it is a target.
fn binary_build(
    d: &PackageDescriptor,
    b: &crate::descriptor::BinaryLayout,
    entry: &Choice,
    base: &str,
    targets: &[String],
    applied: Option<&Override>,
    program_args: Vec<String>,
) -> Result<Build, Vec<String>> {
    let linux = b
        .linux
        .as_ref()
        .ok_or_else(|| vec!["draft: a binary can needs the release's Linux assets".to_string()])?;
    let arch: BTreeMap<String, String> = linux
        .arch
        .iter()
        .filter(|(k, _)| targets.contains(&format!("linux/{k}")))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let darwin = b
        .darwin
        .as_ref()
        .filter(|_| targets.iter().any(|t| t == "darwin/arm64"))
        .map(|m| Darwin {
            url: Some(m.url.clone()),
            // Left out only when the draft's own build.arch names arm64 the same.
            arch: if m.arch.get("arm64") == arch.get("arm64") {
                BTreeMap::new()
            } else {
                m.arch.clone()
            },
            checksums: m
                .checksums
                .clone()
                .filter(|_| m.checksums != linux.checksums),
            run: (m.run != entry.target).then(|| m.run.clone()),
            strip_top_dir: (m.strip_top_dir != linux.strip_top_dir).then_some(m.strip_top_dir),
            ..Darwin::default()
        });
    Ok(Build {
        runtime: "binary".into(),
        url: Some(linux.url.clone()),
        arch,
        checksums: linux.checksums.clone(),
        run: entry.target.clone(),
        args: program_args,
        license: b.license_url.clone(),
        spdx: applied
            .and_then(|o| o.spdx.clone())
            .or_else(|| d.license.spdx.clone()),
        source_url: b.source_url.clone(),
        strip_top_dir: linux.strip_top_dir,
        base: Some(base.into()),
        darwin,
        ..Build::default()
    })
}

/// The draft: the package's source and program, the pinned runtime and base, `[build.darwin]`
/// when darwin is a target, an MCP test for a stdio MCP server, and deny-all rights unless a
/// reviewed override gives them.
/// Written through the Canfile model, which refuses what `cant build` would.
#[allow(clippy::too_many_arguments)] // each is one input of the draft
fn draft(
    pkg: &PackageRef,
    d: &PackageDescriptor,
    entry: &Choice,
    runtime: &str,
    base: &str,
    targets: &[String],
    applied: Option<&Override>,
    kind: Classification,
) -> Result<String, Vec<String>> {
    let darwin_too = targets.iter().any(|t| t == "darwin/arm64");
    let program_args = applied
        .and_then(|o| o.program_args.clone())
        .unwrap_or_default();
    let (name, version, build) = match (pkg, &d.binary) {
        (PackageRef::GithubRelease { .. }, Some(b)) => {
            let build = binary_build(d, b, entry, base, targets, applied, program_args)?;
            (entry.name.clone(), b.version.clone(), build)
        }
        _ => {
            let version = &d.resolved_version;
            let (npm, pypi) = match pkg {
                PackageRef::Npm { name, .. } => (Some(format!("{name}@{version}")), None),
                PackageRef::Pypi { name, .. } => {
                    (None, Some(format!("{}=={version}", name.as_str())))
                }
                // A release without its layout: the Canfile model refuses the draft.
                PackageRef::GithubRelease { .. } => (None, None),
            };
            let build = Build {
                runtime: runtime.to_string(),
                npm,
                pypi,
                run: entry.target.clone(),
                args: program_args,
                base: Some(base.into()),
                darwin: darwin_too.then(Darwin::default),
                ..Build::default()
            };
            (pkg.short_name().to_string(), version.clone(), build)
        }
    };
    let mcp = kind == Classification::StdioMcp;
    let c = Canfile {
        canfile_version: canfile::CANFILE_VERSION,
        name,
        version: version.clone(),
        description: d
            .description
            .clone()
            .unwrap_or_else(|| format!("{pkg} {version}")),
        build,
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

    #[test]
    fn the_lock_shows_install_scripts() {
        use cant_build::canfile::{Lock, NpmPackage};
        let pkg = |v: &str, script: bool| NpmPackage {
            version: v.into(),
            has_install_script: script,
            ..NpmPackage::default()
        };
        let lock = Lock {
            npm: [
                ("node_modules/a".to_string(), pkg("1.0.0", false)),
                (
                    "node_modules/@s/b/node_modules/esbuild".to_string(),
                    pkg("0.25.0", true),
                ),
            ]
            .into(),
            ..Lock::default()
        };
        let r = lock_reasons(&lock);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].code, Code::DependencyInstallScript);
        assert_eq!(
            r[0].detail,
            "esbuild@0.25.0 has an install script, which never runs in a can"
        );
        assert_eq!(r[0].code.status(), Status::NeedsReview);
        assert!(lock_reasons(&Lock::default()).is_empty());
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

    /// github-mcp-server v2.4.2 as the GitHub adapter describes it: Linux and darwin assets,
    /// MIT, an immutable release.
    fn release() -> PackageDescriptor {
        use crate::descriptor::{BinaryLayout, OsLayout};
        let mut d = npm_cli();
        d.package = "github://github/github-mcp-server".into();
        d.resolved_version = "v2.4.2".into();
        d.requested_version = None;
        d.distribution = Distribution::NativeBinary;
        d.runtime.node = None;
        d.description = None;
        d.upstream = crate::descriptor::Upstream::default();
        let base = "https://github.com/github/github-mcp-server/releases/download/v{version}";
        d.artifacts = [
            ("Linux_x86_64", "linux/amd64"),
            ("Linux_arm64", "linux/arm64"),
            ("Darwin_arm64", "darwin/arm64"),
        ]
        .iter()
        .map(|(n, p)| Artifact {
            url: format!(
                "https://github.com/github/github-mcp-server/releases/download/v2.4.2/github-mcp-server_{n}.tar.gz"
            ),
            sha256: "3".repeat(64),
            platform: (*p).into(),
        })
        .collect();
        d.entry_points = vec![EntryPoint {
            name: "github-mcp-server".into(),
            target: "github-mcp-server".into(),
            kind: EntryKind::Executable,
        }];
        let os = |name: &str, arch: &[(&str, &str)]| OsLayout {
            url: format!("{base}/github-mcp-server_{name}_{{arch}}.tar.gz"),
            arch: arch
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            checksums: Some(format!(
                "{base}/github-mcp-server_{{version}}_checksums.txt"
            )),
            run: "github-mcp-server".into(),
            strip_top_dir: false,
        };
        d.binary = Some(BinaryLayout {
            version: "2.4.2".into(),
            source_url: Some(
                "https://github.com/github/github-mcp-server/archive/refs/tags/v{version}.tar.gz"
                    .into(),
            ),
            license_url: None,
            linux: Some(os("Linux", &[("amd64", "x86_64"), ("arm64", "arm64")])),
            darwin: Some(os("Darwin", &[("arm64", "arm64")])),
        });
        d
    }

    fn release_plan(d: &PackageDescriptor, o: &Overrides) -> ImportPlan {
        plan_import(
            &PackageRef::parse("github://github/github-mcp-server").expect("ref"),
            d,
            &Ruleset::CURRENT,
            o,
            &TargetSet::parse("linux/amd64 linux/arm64 darwin/arm64").expect("targets"),
            &runtimes(),
        )
        .expect("plan")
    }

    #[test]
    fn a_release_is_drafted_as_a_binary_can() {
        let p = release_plan(&release(), &Overrides::none());
        assert_eq!(p.status, Status::ReadyForLock, "{:?}", p.reasons);
        let r = p.runtime.as_ref().expect("runtime");
        assert_eq!(r.runtime, "binary");
        let draft = p.canfile.expect("draft");
        let recipe =
            cant_build::canfile::parse(&draft, canfile::Options::default()).expect("a Canfile");
        let b = &recipe.canfile.build;
        assert_eq!(recipe.canfile.name, "github-mcp-server");
        assert_eq!(recipe.canfile.version, "2.4.2");
        assert_eq!(b.runtime, "binary");
        assert_eq!(
            b.url.as_deref(),
            Some(
                "https://github.com/github/github-mcp-server/releases/download/v{version}/github-mcp-server_Linux_{arch}.tar.gz"
            )
        );
        assert_eq!(b.arch.get("amd64").map(String::as_str), Some("x86_64"));
        assert_eq!(b.spdx.as_deref(), Some("MIT"));
        assert!(b.checksums.is_some() && b.source_url.is_some() && b.args.is_empty());
        let darwin = b.darwin.as_ref().expect("darwin");
        assert!(
            darwin
                .url
                .as_deref()
                .is_some_and(|u| u.contains("_Darwin_"))
        );
        // What is the same on macOS isn't repeated.
        assert!(darwin.arch.is_empty() && darwin.run.is_none() && darwin.checksums.is_none());
        assert!(
            recipe.canfile.test.is_none(),
            "no MCP test without evidence"
        );

        // Linux only: no darwin table, and only the planned architectures.
        let p = plan_import(
            &PackageRef::parse("github://github/github-mcp-server").expect("ref"),
            &release(),
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/arm64").expect("targets"),
            &runtimes(),
        )
        .expect("plan");
        let draft = p.canfile.expect("draft");
        assert!(
            draft.contains("[build.arch]\narm64 = \"arm64\"\n"),
            "{draft}"
        );
        assert!(!draft.contains("amd64"), "{draft}");
        assert!(!draft.contains("[build.darwin]"), "{draft}");
    }

    #[test]
    fn darwin_says_only_what_differs() {
        let mut d = release();
        let b = d.binary.as_mut().expect("layout");
        let mac = b.darwin.as_mut().expect("darwin");
        mac.arch = [("arm64".to_string(), "aarch64".to_string())].into();
        mac.run = "bin/gh".into();
        mac.checksums = None;
        mac.strip_top_dir = true;
        b.license_url = Some("https://raw.githubusercontent.com/o/x/v2.4.2/LICENSE".into());
        let p = release_plan(&d, &Overrides::none());
        let recipe =
            cant_build::canfile::parse(&p.canfile.expect("draft"), canfile::Options::default())
                .expect("a Canfile");
        let darwin = recipe.canfile.build.darwin.expect("darwin");
        assert_eq!(
            darwin.arch.get("arm64").map(String::as_str),
            Some("aarch64")
        );
        assert_eq!(darwin.run.as_deref(), Some("bin/gh"));
        assert_eq!(darwin.strip_top_dir, Some(true));
        assert_eq!(darwin.checksums, None);
        assert_eq!(
            recipe.canfile.build.license.as_deref(),
            Some("https://raw.githubusercontent.com/o/x/v2.4.2/LICENSE")
        );
    }

    #[test]
    fn release_states_and_platforms_need_review_or_are_refused() {
        let mut d = release();
        d.mutable = true;
        d.prerelease = true;
        let p = release_plan(&d, &Overrides::none());
        assert_eq!(codes(&p), [Code::MutableRelease, Code::Prerelease]);
        assert_eq!(p.status, Status::NeedsReview);
        assert!(p.reasons[0].detail.contains("isn't an immutable release"));

        // macOS assets only: a binary can is built for Linux too.
        let mut d = release();
        d.artifacts.retain(|a| a.platform == "darwin/arm64");
        d.binary.as_mut().expect("layout").linux = None;
        let p = release_plan(&d, &Overrides::none());
        assert_eq!(codes(&p), [Code::PlatformUnsupported]);
        assert!(p.reasons[0].detail.contains("assets only for macOS"));
        assert!(p.canfile.is_none());
        // A Linux layout gone missing anyway: refused as a draft, never written wrong.
        let mut d = release();
        d.binary.as_mut().expect("layout").linux = None;
        let e = plan_import(
            &PackageRef::parse("github://github/github-mcp-server").expect("ref"),
            &d,
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse("linux/amd64").expect("targets"),
            &runtimes(),
        )
        .expect_err("no Linux layout");
        assert!(e[0].contains("needs the release's Linux assets"), "{e:?}");

        // No layout: no draft.
        let mut d = release();
        d.binary = None;
        let p = release_plan(&d, &Overrides::none());
        assert_eq!(codes(&p), [Code::DistributionUnsupported]);
    }

    fn release_override(body: &str) -> Overrides {
        Overrides::parse(&format!(
            "[[override]]\npackage = \"github://github/github-mcp-server\"\nversions = \"*\"\ntargets = [\"linux/amd64\", \"linux/arm64\", \"darwin/arm64\"]\n{body}\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n"
        ))
        .expect("overrides")
    }

    #[test]
    fn a_reviewed_override_says_what_a_release_cant() {
        let o = release_override(
            "program_args = [\"stdio\"]\nmcp = true\nspdx = \"MIT OR Apache-2.0\"\ncapabilities = { network = { allow = [\"api.github.com\"] } }",
        );
        let p = release_plan(&release(), &o);
        assert_eq!(p.status, Status::ReadyForLock, "{:?}", p.reasons);
        assert_eq!(p.classification.kind, Classification::StdioMcp);
        assert_eq!(
            p.classification.evidence.as_deref(),
            Some("the override reviewed in https://github.com/cantainer/cans/pull/7")
        );
        let recipe =
            cant_build::canfile::parse(&p.canfile.expect("draft"), canfile::Options::default())
                .expect("a Canfile");
        assert_eq!(recipe.canfile.build.args, ["stdio"]);
        assert_eq!(
            recipe.canfile.build.spdx.as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(recipe.canfile.test.map(|t| t.mcp), Some(true));
        assert_eq!(recipe.canfile.about.category.as_deref(), Some("mcp-server"));
        assert_eq!(recipe.manifest.entrypoint.args, ["stdio"]);

        // An override may say it isn't one, and give program_args to any package.
        let p = release_plan(&release(), &release_override("mcp = false"));
        assert_eq!(p.classification.kind, Classification::Cli);
        let o = Overrides::parse(
            "[[override]]\npackage = \"npm://prettier\"\nversions = \"*\"\ntargets = [\"linux/amd64\", \"linux/arm64\"]\nprogram_args = [\"--no-color\"]\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n",
        )
        .expect("overrides");
        let draft = with_overrides(&npm_cli(), &o)
            .expect("plan")
            .canfile
            .expect("draft");
        assert!(draft.contains("args = [\"--no-color\"]"), "{draft}");
    }

    #[test]
    fn release_overrides_are_checked() {
        let bad = |body: &str, package: &str| {
            Overrides::parse(&format!(
                "[[override]]\npackage = \"{package}\"\nversions = \"*\"\ntargets = [\"linux/amd64\"]\n{body}\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n"
            ))
            .expect_err(body)
        };
        let has = |e: &[String], why: &str| {
            assert!(e.iter().any(|l| l.contains(why)), "{why}: {e:?}");
        };
        has(
            &bad("program = \"bin/x\"", "npm://prettier"),
            "program and assets: for github:// releases",
        );
        has(
            &bad("program = \"../x\"", "github://o/x"),
            "program: a path in the archive",
        );
        has(
            &bad("assets = { \"windows/amd64\" = \"x.zip\" }", "github://o/x"),
            "assets: a target",
        );
        has(
            &bad(
                "assets = { \"linux/amd64\" = \"dir/x.zip\" }",
                "github://o/x",
            ),
            "assets: a target",
        );
        let many = vec!["\"a\""; 33].join(", ");
        has(
            &bad(&format!("program_args = [{many}]"), "github://o/x"),
            "program_args: at most 32 words",
        );
        has(
            &bad("program_args = [\"two\\nlines\"]", "github://o/x"),
            "program_args: at most 32 words",
        );
        let ok = Overrides::parse(
            "[[override]]\npackage = \"github://cli/cli\"\nversions = \"v2.108.0\"\ntargets = [\"linux/amd64\"]\nprogram = \"bin/gh\"\nassets = { \"linux/amd64\" = \"gh_2.108.0_linux_amd64.tar.gz\" }\nrationale = \"r\"\nreviewed_in = \"https://github.com/cantainer/cans/pull/7\"\n",
        )
        .expect("valid");
        assert_eq!(ok.entries[0].program.as_deref(), Some("bin/gh"));
    }

    /// The pilot (15.6): github-mcp-server v2.4.2's import, with the override its cans recipe
    /// amounts to (the golden `github-mcp-override`), has the recipe's label (the copy of
    /// cantainer/cans's at 2.3.0, in cant-build's testdata), version and description aside.
    #[test]
    fn the_imported_github_mcp_server_has_the_recipes_label() {
        let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |p: &std::path::Path| std::fs::read_to_string(p).expect("read");
        let opts = canfile::Options::default();
        let draft = cant_build::canfile::parse(
            &read(&here.join("testdata/plans/github-mcp-override/Canfile")),
            opts,
        )
        .expect("draft");
        let recipe = cant_build::canfile::parse(
            &read(&here.join("../cant-build/src/testdata/recipes/github-mcp-server.Canfile")),
            opts,
        )
        .expect("recipe");
        let mut label = draft.manifest.clone();
        label.version = recipe.manifest.version.clone();
        label.description = recipe.manifest.description.clone();
        assert_eq!(label, recipe.manifest);
        let (b, r) = (&draft.canfile.build, &recipe.canfile.build);
        assert_eq!(
            (
                &b.runtime,
                &b.url,
                &b.arch,
                &b.checksums,
                &b.run,
                &b.args,
                &b.spdx,
                &b.base
            ),
            (
                &r.runtime,
                &r.url,
                &r.arch,
                &r.checksums,
                &r.run,
                &r.args,
                &r.spdx,
                &r.base
            )
        );
        assert_eq!(b.darwin, r.darwin);
        // The recipe's source pointer names the tag the same way.
        assert_eq!(b.source_url, r.source_url);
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
            Classification::Cli,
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
        assert_eq!(names[0], "\"ASSET_AMBIGUOUS\"");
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
