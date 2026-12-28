//! `cant import` (design/CAN-IMPORT.md §7; docs/reference/import.md): a package reference to an
//! import plan and, when asked, a draft Canfile that `cant build` then locks and builds.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cant_import::plan::{ImportPlan, Overrides, Ruleset, RuntimeTable, Status, TargetSet};
use cant_import::source::{FixtureSource, LiveSource, MetadataSource, RecordingSource};
use cant_import::{PackageRef, plan_import};

use crate::Failure;

/// Exit status of a plan that needs review.
const EXIT_NEEDS_REVIEW: u8 = 1;
/// Exit status of a usage error (clap's own).
const EXIT_USAGE: u8 = 2;
/// Exit status of a plan this version can't import.
const EXIT_UNSUPPORTED: u8 = 3;

/// The targets a draft is for unless `--targets` names others.
pub(crate) const DEFAULT_TARGETS: &[&str] = &["linux/amd64", "linux/arm64", "darwin/arm64"];

#[derive(Debug)]
pub(crate) struct ImportArgs {
    pub reference: String,
    pub json: bool,
    pub output: Option<PathBuf>,
    pub force: bool,
    pub lock: bool,
    pub build: bool,
    pub targets: Vec<String>,
    pub overrides: Option<PathBuf>,
    pub replay: Option<PathBuf>,
    pub record: Option<PathBuf>,
}

pub(crate) fn import_command(a: ImportArgs, out: &mut String) -> Result<ExitCode, Failure> {
    let r = PackageRef::parse(&a.reference).map_err(|e| Failure {
        message: e,
        code: EXIT_USAGE,
    })?;
    let targets = TargetSet::parse(&a.targets.join(" ")).map_err(|e| Failure {
        message: e,
        code: EXIT_USAGE,
    })?;
    let overrides = match &a.overrides {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| Failure::new(format!("{}: {e}", path.display())))?;
            Overrides::parse(&text)
                .map_err(|e| Failure::new(format!("{}: {}", path.display(), e.join("; "))))?
        }
        None => Overrides::none(),
    };
    let plan = plan(&r, &a, &overrides, &targets)?;

    if a.json {
        out.push_str(&plan.to_json());
        eprint!("{}", summary(&plan));
    } else {
        out.push_str(&summary(&plan));
    }

    let code = match plan.status {
        Status::ReadyForLock => 0,
        Status::NeedsReview => EXIT_NEEDS_REVIEW,
        Status::Unsupported => EXIT_UNSUPPORTED,
    };
    let write = a.output.is_some() || a.lock || a.build;
    if !write {
        return Ok(ExitCode::from(code));
    }
    let Some(text) = plan.canfile.as_deref() else {
        return Err(Failure {
            message: format!("{r} can't be imported: nothing written"),
            code,
        });
    };
    if plan.status == Status::NeedsReview && !a.force {
        return Err(Failure {
            message: format!(
                "{} needs review: nothing written (--force writes the draft anyway)",
                plan.package
            ),
            code,
        });
    }
    let dir = a
        .output
        .clone()
        .unwrap_or_else(|| PathBuf::from(r.short_name()));
    let canfile = write_canfile(&dir, text, a.force)?;
    outln!(out, "wrote {}", canfile.display());
    let mut code = code;
    if a.lock || a.build {
        let found = lock_and_build(&canfile, &dir, a.build, out)?;
        for r in &found {
            outln!(out, "needs review: {}: {}", code_name(r.code), r.detail);
        }
        if !found.is_empty() && code == 0 {
            code = EXIT_NEEDS_REVIEW;
        }
    }
    Ok(ExitCode::from(code))
}

/// Describes and plans `r` from the registry, a fixture (`--replay`), or the registry recorded
/// into a fixture (`--record`).
fn plan(
    r: &PackageRef,
    a: &ImportArgs,
    overrides: &Overrides,
    targets: &TargetSet,
) -> Result<ImportPlan, Failure> {
    plan_from(
        r,
        a.replay.as_deref(),
        a.record.as_deref(),
        overrides,
        targets,
        &[],
    )
}

/// [`plan`], for `cant factory` too: `declared_env` are environment variables a catalog says
/// the program reads, evidence the plan proposes (never grants).
pub(crate) fn plan_from(
    r: &PackageRef,
    replay: Option<&Path>,
    record: Option<&Path>,
    overrides: &Overrides,
    targets: &TargetSet,
    declared_env: &[String],
) -> Result<ImportPlan, Failure> {
    let failed = |e: String| Failure::new(format!("can't import {r}: {e}"));
    let fixture;
    let recording;
    let live = match r {
        PackageRef::Npm { .. } => LiveSource::NPM,
        PackageRef::Pypi { .. } => LiveSource::PYPI,
        PackageRef::GithubRelease { .. } => LiveSource::GITHUB,
    };
    let source: &dyn MetadataSource = match (replay, record) {
        (Some(dir), _) => {
            fixture = FixtureSource::open(dir).map_err(|e| failed(e.0))?;
            &fixture
        }
        (None, Some(dir)) => {
            recording = RecordingSource::new(live, dir).map_err(|e| failed(e.0))?;
            &recording
        }
        (None, None) => &live,
    };
    let scratch = tempfile::tempdir().map_err(|e| failed(format!("a scratch directory: {e}")))?;
    let mut d = describe(r, source, scratch.path(), overrides).map_err(failed)?;
    for name in declared_env {
        if !d.env.iter().any(|v| &v.name == name) {
            d.env.push(cant_import::descriptor::EnvVar {
                name: name.clone(),
                required: false,
                secret: false,
            });
        }
    }
    plan_import(
        r,
        &d,
        &Ruleset::CURRENT,
        overrides,
        targets,
        &RuntimeTable::builtin(),
    )
    .map_err(|e| failed(e.join("; ")))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn describe(
    r: &PackageRef,
    source: &dyn MetadataSource,
    scratch: &Path,
    overrides: &Overrides,
) -> Result<cant_import::PackageDescriptor, String> {
    match r {
        PackageRef::Npm { .. } => cant_import::npm::describe(r, source, scratch),
        PackageRef::Pypi { .. } => cant_import::pypi::describe(r, source, scratch),
        PackageRef::GithubRelease { .. } => {
            cant_import::github::describe(r, source, scratch, overrides)
        }
    }
    .map_err(|e| e.0)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn describe(
    _r: &PackageRef,
    _source: &dyn MetadataSource,
    _scratch: &Path,
    _overrides: &Overrides,
) -> Result<cant_import::PackageDescriptor, String> {
    Err("cant import works on Linux and macOS".into())
}

/// The plan for a person: status, choices and why, reasons, proposals.
/// A reason code's spelling (`DEPENDENCY_INSTALL_SCRIPT`).
pub(crate) fn code_name(c: cant_import::plan::Code) -> String {
    serde_json::to_value(c)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

pub(crate) fn summary(p: &ImportPlan) -> String {
    let status = match p.status {
        Status::ReadyForLock => "ready for cant build --lock",
        Status::NeedsReview => "needs review",
        Status::Unsupported => "can't be imported",
    };
    let mut s = format!("{}: {status}\n", p.package);
    if let Some(e) = &p.entry_point {
        s += &format!("  program: {} ({}), {}\n", e.name, e.target, e.why);
    }
    if let Some(r) = &p.runtime {
        s += &format!("  runtime: {}, {}\n", r.runtime, r.why);
    }
    let kind = serde_json::to_value(p.classification.kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    match &p.classification.evidence {
        Some(why) => s += &format!("  kind: {kind} ({why})\n"),
        None => s += &format!("  kind: {kind}\n"),
    }
    s += &format!("  targets: {}\n", p.targets.join(", "));
    match &p.applied_override {
        Some(o) => {
            s += &format!(
                "  rights: from the override reviewed in {} ({})\n",
                o.reviewed_in, o.rationale
            )
        }
        None => s += "  rights: none (no override applies; the draft is deny-all)\n",
    }
    for r in &p.reasons {
        let code = code_name(r.code);
        s += &format!("  {code}: {}\n", r.detail);
    }
    for pr in &p.proposals {
        s += &format!("  proposed, not granted: {} ({})\n", pr.right, pr.profile);
    }
    s
}

/// Writes `dir/Canfile`; one already there is replaced only with `force`.
fn write_canfile(dir: &Path, text: &str, force: bool) -> Result<PathBuf, Failure> {
    let canfile = dir.join("Canfile");
    if canfile.exists() && !force {
        return Err(Failure::new(format!(
            "{} already exists (--force replaces it)",
            canfile.display()
        )));
    }
    std::fs::create_dir_all(dir).map_err(|e| Failure::new(format!("{}: {e}", dir.display())))?;
    std::fs::write(&canfile, text)
        .map_err(|e| Failure::new(format!("{}: {e}", canfile.display())))?;
    Ok(canfile)
}

/// `cant build --lock` on the draft, then (with `build`) `cant build` into `dir/NAME.can`.
/// Returns what the lock shows for a person to review ([`cant_import::plan::lock_reasons`]).
pub(crate) fn lock_and_build(
    canfile: &Path,
    dir: &Path,
    build: bool,
    out: &mut String,
) -> Result<Vec<cant_import::plan::Reason>, Failure> {
    let recipe = crate::build::read(canfile).map_err(Failure::new)?;
    // Its status is success whenever it returns Ok; the plan's status is the import's.
    let _ = crate::build_or_lock(canfile, &recipe, true, None, None, out)?;
    let locked = crate::build::read(canfile).map_err(Failure::new)?;
    let found = locked
        .lock
        .as_ref()
        .map(cant_import::plan::lock_reasons)
        .unwrap_or_default();
    if build {
        let recipe = crate::build::read(canfile).map_err(Failure::new)?;
        let can = dir.join(format!("{}.can", recipe.canfile.name));
        let _ = crate::build_or_lock(canfile, &recipe, false, Some(can), None, out)?;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plan of one of cant-import's golden descriptors.
    fn golden(case: &str) -> ImportPlan {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../cant-import/testdata/plans")
            .join(case);
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).expect(f);
        let d = cant_import::PackageDescriptor::from_json(read("descriptor.json").as_bytes())
            .expect("descriptor");
        plan_import(
            &PackageRef::parse(read("ref.txt").trim()).expect("ref"),
            &d,
            &Ruleset::CURRENT,
            &Overrides::none(),
            &TargetSet::parse(&read("targets.txt")).expect("targets"),
            &RuntimeTable::builtin(),
        )
        .expect("plan")
    }

    #[test]
    fn the_summary_shows_proposals_and_leaves_out_what_a_plan_lacks() {
        // Env names declared and no classification evidence: proposals, a bare kind.
        let s = summary(&golden("pypi-yanked"));
        assert!(s.contains("  kind: stdio_mcp\n"), "{s}");
        assert!(
            s.contains(
                "  proposed, not granted: env.pass QDRANT_API_KEY (restricted-api-client)\n"
            ),
            "{s}"
        );
        assert!(s.contains("  VERSION_YANKED: 0.8.0 is yanked\n"), "{s}");
        // A native binary: no program or runtime chosen.
        let s = summary(&golden("github-native-binary"));
        assert!(s.contains(": can't be imported\n"), "{s}");
        assert!(!s.contains("program:") && !s.contains("runtime:"), "{s}");
    }
}
