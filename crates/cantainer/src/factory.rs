//! `cant factory` (hidden; design/CAN-FACTORY-OPS.md; 15.7): the Can Factory's steps, driven by
//! cantainer/cans's `factory.yml`. Discovery from the MCP Registry and the backlog, the queue
//! reconciled with cans's recipes, a small batch planned as a dry run, a report; since 15.8,
//! drafts of new packages as recipe pull requests, checked before they're opened, and those
//! pull requests' checks read back; since 15.9, updates of existing recipes the same way,
//! drafts held by checks made before their pull requests, the published cans' advisories and
//! quarantine, and a metrics row a day. The queue and its rules are `cant_import::queue` and
//! `cant_import::metrics`; this is files and the network.

use std::path::{Path, PathBuf};

use cant_import::metrics::Metrics;
use cant_import::plan::{Overrides, RULESET_VERSION, RuntimeTable, TargetSet};
use cant_import::queue::{
    self, CheckOutcome, Discovery, Drafted, Item, Outcome, Pull, PullState, Queue, Recipe,
    RunInputs,
};
use cant_import::source::{FixtureSource, LiveSource, MetadataSource, RecordingSource};
use cant_import::{PackageRef, catalog};

use crate::Failure;

/// The most candidates one run plans (CAN-IMPORT.md §9.6).
pub(crate) const MAX_BATCH: usize = 5;

#[derive(Debug, clap::Subcommand)]
pub(crate) enum FactoryAction {
    /// Find candidates in a source and write them as a discovery file
    Discover {
        /// `mcp-registry`, or `backlog` (with --backlog)
        #[arg(long)]
        source: String,
        /// The backlog file (`factory/backlog.json`)
        #[arg(long, value_name = "FILE")]
        backlog: Option<PathBuf>,
        /// MCP Registry: only servers updated since this RFC 3339 time
        #[arg(long)]
        since: Option<String>,
        /// MCP Registry: the time this discovery started (the next run's `--since`)
        #[arg(long)]
        started: Option<String>,
        /// Read the MCP Registry from a recorded fixture
        #[arg(long, value_name = "DIR", conflicts_with = "record")]
        replay: Option<PathBuf>,
        /// Record what the MCP Registry sent into a fixture
        #[arg(long, value_name = "DIR")]
        record: Option<PathBuf>,
        /// Where to write the discovery
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Merge discoveries and cans's recipes into the queue (created when missing)
    Reconcile {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        /// Every source's discovery of this run
        #[arg(long = "discovery", value_name = "FILE", required = true)]
        discoveries: Vec<PathBuf>,
        /// cans's recipes directory
        #[arg(long, value_name = "DIR")]
        recipes: Option<PathBuf>,
        /// The most new catalog-only candidates (verified namespaces) let in this run
        #[arg(long, default_value_t = 500)]
        max_new: usize,
        /// The quarantined cans (`factory/quarantine.toml`, needs --recipes)
        #[arg(long, value_name = "FILE", requires = "recipes")]
        quarantine: Option<PathBuf>,
        #[command(flatten)]
        inputs: InputArgs,
    },
    /// Record the published cans' known advisories (`ci/osv.py --json`, run on the recipes'
    /// locks)
    Advise {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        /// osv.py's findings
        #[arg(long, value_name = "FILE")]
        osv: PathBuf,
    },
    /// Stamp the day's states into the queue and add the day's row to the metrics file
    /// (created when missing)
    Metrics {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        #[arg(long)]
        today: String,
        /// `factory/metrics.json`
        #[arg(long, value_name = "FILE")]
        metrics: PathBuf,
    },
    /// Plan the next batch as a dry run, saving the queue after each item
    Run {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        /// How many items (at most 5)
        #[arg(long, default_value_t = MAX_BATCH)]
        limit: usize,
        /// Today, YYYY-MM-DD: when retries are due and the next ones scheduled
        #[arg(long)]
        today: String,
        #[command(flatten)]
        inputs: InputArgs,
        /// Plan from a recorded fixture (the same for every item)
        #[arg(long, value_name = "DIR")]
        replay: Option<PathBuf>,
    },
    /// Draft the next ready items, updates of existing recipes first, then new packages
    /// (DIR/NAME/Canfile, locked, with the pull request's title.txt and pr.md), saving the queue
    /// after each
    Draft {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        /// Where the drafts go, one directory per recipe
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// cans's recipes directory: a name one of them has is taken
        #[arg(long, value_name = "DIR")]
        recipes: PathBuf,
        /// How many (at most 5, and at most 5 pull requests open)
        #[arg(long, default_value_t = MAX_BATCH)]
        limit: usize,
        #[command(flatten)]
        inputs: InputArgs,
        /// Plan from a recorded fixture (the same for every item)
        #[arg(long, value_name = "DIR")]
        replay: Option<PathBuf>,
        /// Don't lock the drafts (tests)
        #[arg(long, hide = true)]
        no_lock: bool,
    },
    /// Check drafts before their pull requests are opened: names, files, sizes, Canfiles
    CheckDraft {
        /// The drafts' directory (`draft --out`)
        dir: PathBuf,
    },
    /// Read the factory's recipe pull requests and their checks into the queue
    Sync {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        /// `gh pr list --state all --json number,headRefName,state,statusCheckRollup`
        #[arg(long, value_name = "FILE")]
        prs: PathBuf,
        /// Each open pull request's Canfile as NAME.Canfile (for its tool calls)
        #[arg(long, value_name = "DIR")]
        canfiles: Option<PathBuf>,
    },
    /// Hold a draft that failed a check made before its pull request (the build, the licenses,
    /// the start-up): review_required, its draft removed, not drafted again until its plan
    /// changes
    Hold {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        /// The drafts' directory (`draft --out`): the draft is removed from it
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// The draft's recipe name
        name: String,
        /// The check that failed (`build`, `licenses`, `start-up`)
        #[arg(long)]
        check: String,
        /// What it said
        #[arg(long)]
        detail: String,
    },
    /// The queue's report, Markdown (or the queue as JSON)
    Report {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        #[arg(long, default_value_t = MAX_BATCH)]
        limit: usize,
        #[arg(long)]
        today: String,
        /// The metrics file, for the trend (`cant factory metrics`)
        #[arg(long, value_name = "FILE")]
        metrics: Option<PathBuf>,
    },
}

/// What every plan of a run depends on.
#[derive(Debug, clap::Args)]
pub(crate) struct InputArgs {
    /// The reviewed overrides (`factory/overrides.toml`)
    #[arg(long, value_name = "FILE")]
    overrides: Option<PathBuf>,
    /// The platforms planned for
    #[arg(long, value_delimiter = ',', default_values_t = crate::import::DEFAULT_TARGETS.iter().map(|t| t.to_string()))]
    targets: Vec<String>,
}

impl InputArgs {
    fn read(&self) -> Result<(Overrides, TargetSet, RunInputs), Failure> {
        let usage = |message: String| Failure { message, code: 2 };
        let targets = TargetSet::parse(&self.targets.join(" ")).map_err(usage)?;
        let overrides = match &self.overrides {
            Some(p) => Overrides::parse(&read_text(p)?)
                .map_err(|e| Failure::new(format!("{}: {}", p.display(), e.join("; "))))?,
            None => Overrides::none(),
        };
        let inputs = RunInputs {
            targets: targets.platforms(),
            generator: concat!("cant-import ", env!("CARGO_PKG_VERSION")).into(),
            ruleset: RULESET_VERSION,
            overrides_sha256: overrides.sha256.clone(),
            runtime_table: RuntimeTable::builtin().version,
        };
        Ok((overrides, targets, inputs))
    }
}

pub(crate) fn factory_command(a: FactoryAction, out: &mut String) -> Result<(), Failure> {
    match a {
        FactoryAction::Discover {
            source,
            backlog,
            since,
            started,
            replay,
            record,
            output,
        } => {
            let d = discover(
                &source,
                backlog.as_deref(),
                since.as_deref(),
                started.as_deref(),
                replay.as_deref(),
                record.as_deref(),
            )?;
            write_atomic(
                &output,
                &(serde_json::to_string_pretty(&d).expect("json") + "\n"),
            )?;
            outln!(
                out,
                "{source}: {} candidates, {} left out",
                d.candidates.len(),
                d.skipped.values().sum::<u32>()
            );
            Ok(())
        }
        FactoryAction::Reconcile {
            queue,
            discoveries,
            recipes,
            max_new,
            quarantine,
            inputs,
        } => {
            let (_, _, inputs) = inputs.read()?;
            let mut q = load(&queue)?;
            let ds: Vec<Discovery> = discoveries
                .iter()
                .map(|p| {
                    serde_json::from_str(&read_text(p)?)
                        .map_err(|e| Failure::new(format!("{}: {e}", p.display())))
                })
                .collect::<Result<_, _>>()?;
            let recipes = match &recipes {
                Some(dir) => read_recipes(dir)?,
                None => Vec::new(),
            };
            let quarantined = match &quarantine {
                Some(p) => {
                    queue::parse_quarantine(&read_text(p)?, &recipes).map_err(|message| {
                        Failure {
                            message: format!("{}: {message}", p.display()),
                            code: 2,
                        }
                    })?
                }
                None => Vec::new(),
            };
            q.reconcile(&ds, &recipes, &quarantined, &inputs, max_new)
                .map_err(Failure::new)?;
            write_atomic(&queue, &q.to_json())?;
            outln!(out, "{}: {} items", queue.display(), q.items.len());
            Ok(())
        }
        FactoryAction::Run {
            queue,
            limit,
            today,
            inputs,
            replay,
        } => {
            if !(1..=MAX_BATCH).contains(&limit) {
                return Err(Failure {
                    message: format!("--limit: 1 to {MAX_BATCH} (CAN-IMPORT.md §9.6)"),
                    code: 2,
                });
            }
            queue::check_date(&today).map_err(|message| Failure { message, code: 2 })?;
            let (overrides, targets, run_inputs) = inputs.read()?;
            let mut q = load(&queue)?;
            let mut planner = |i: &Item| plan_item(i, replay.as_deref(), &overrides, &targets);
            let mut save = |q: &Queue| write_atomic(&queue, &q.to_json()).map_err(|f| f.message);
            let batch = q
                .run(limit, &today, &run_inputs, &mut planner, &mut save)
                .map_err(Failure::new)?;
            for id in &batch {
                let i = q
                    .items
                    .iter()
                    .find(|i| &i.candidate_id == id)
                    .expect("planned");
                outln!(out, "{id}: {}", state_name(i));
            }
            if batch.is_empty() {
                outln!(out, "nothing to plan");
            }
            Ok(())
        }
        FactoryAction::Draft {
            queue,
            out: dir,
            recipes,
            limit,
            inputs,
            replay,
            no_lock,
        } => {
            if !(1..=MAX_BATCH).contains(&limit) {
                return Err(Failure {
                    message: format!("--limit: 1 to {MAX_BATCH} (CAN-IMPORT.md §9.6)"),
                    code: 2,
                });
            }
            let (overrides, targets, _) = inputs.read()?;
            let mut q = load(&queue)?;
            std::fs::create_dir_all(&dir)
                .map_err(|e| Failure::new(format!("{}: {e}", dir.display())))?;
            let batch = q.drafts(limit);
            for id in &batch {
                let item = q
                    .items
                    .iter()
                    .find(|i| &i.candidate_id == id)
                    .expect("in the queue")
                    .clone();
                let result = draft_item(
                    &item,
                    &DraftPlace {
                        dir: &dir,
                        recipes: &recipes,
                        lock: (!no_lock).then_some(&lock_draft as Locker),
                    },
                    replay.as_deref(),
                    &overrides,
                    &targets,
                    out,
                );
                q.drafted(id, result).map_err(Failure::new)?;
                write_atomic(&queue, &q.to_json())?;
                let i = q
                    .items
                    .iter()
                    .find(|i| &i.candidate_id == id)
                    .expect("drafted");
                outln!(out, "{id}: {}", state_name(i));
            }
            if batch.is_empty() {
                outln!(out, "nothing to draft");
            }
            Ok(())
        }
        FactoryAction::CheckDraft { dir } => {
            for name in check_drafts(&dir)? {
                outln!(out, "{name}");
            }
            Ok(())
        }
        FactoryAction::Sync {
            queue,
            prs,
            canfiles,
        } => {
            let pulls = read_pulls(&read_text(&prs)?, canfiles.as_deref())
                .map_err(|e| Failure::new(format!("{}: {e}", prs.display())))?;
            let mut q = load(&queue)?;
            q.sync(&pulls).map_err(Failure::new)?;
            write_atomic(&queue, &q.to_json())?;
            outln!(
                out,
                "{}: {} factory pull requests",
                queue.display(),
                pulls
                    .iter()
                    .filter(|p| p.branch.starts_with(queue::RECIPE_BRANCH)
                        || p.branch.starts_with(queue::UPDATE_BRANCH))
                    .count()
            );
            Ok(())
        }
        FactoryAction::Hold {
            queue,
            out: dir,
            name,
            check,
            detail,
        } => {
            if !recipe_name(&name) {
                return Err(Failure {
                    message: format!("`{}` isn't a recipe name", queue::cap(&name, 80)),
                    code: 2,
                });
            }
            let mut q = load(&queue)?;
            let id = q.held(&name, &check, &detail).map_err(Failure::new)?;
            write_atomic(&queue, &q.to_json())?;
            let draft = dir.join(&name);
            if draft.exists() {
                std::fs::remove_dir_all(&draft)
                    .map_err(|e| Failure::new(format!("{}: {e}", draft.display())))?;
            }
            outln!(out, "{id}: review_required (precheck_failed: {check})");
            Ok(())
        }
        FactoryAction::Advise { queue, osv } => {
            let findings: Vec<queue::Finding> = serde_json::from_str(&read_text(&osv)?)
                .map_err(|e| Failure::new(format!("{}: {e}", osv.display())))?;
            let mut q = load(&queue)?;
            q.advise(&findings);
            write_atomic(&queue, &q.to_json())?;
            let cans = q
                .items
                .iter()
                .filter(|i| i.upkeep.advisories.is_some())
                .count();
            outln!(
                out,
                "{}: {cans} published cans with known advisories",
                queue.display()
            );
            Ok(())
        }
        FactoryAction::Metrics {
            queue,
            today,
            metrics,
        } => {
            queue::check_date(&today).map_err(|message| Failure { message, code: 2 })?;
            let mut q = load(&queue)?;
            let mut m = load_metrics(&metrics, true)?;
            q.stamp(&today);
            m.record(&q, &today).map_err(Failure::new)?;
            write_atomic(&queue, &q.to_json())?;
            write_atomic(&metrics, &m.to_json())?;
            outln!(out, "{}: {} rows", metrics.display(), m.rows.len());
            Ok(())
        }
        FactoryAction::Report {
            queue,
            limit,
            today,
            metrics,
        } => {
            queue::check_date(&today).map_err(|message| Failure { message, code: 2 })?;
            let q = load(&queue)?;
            out.push_str(&q.report(limit, &today));
            if let Some(p) = &metrics {
                out.push_str(&load_metrics(p, false)?.trend());
            }
            Ok(())
        }
    }
}

/// The metrics file; a missing one is empty when `create`.
fn load_metrics(path: &Path, create: bool) -> Result<Metrics, Failure> {
    if create && !path.exists() {
        return Ok(Metrics::new());
    }
    Metrics::from_json(read_text(path)?.as_bytes())
        .map_err(|e| Failure::new(format!("{}: {e}", path.display())))
}

fn state_name(i: &Item) -> String {
    let state = serde_json::to_value(i.state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    match &i.note {
        Some(n) => format!("{state} ({n})"),
        None => state,
    }
}

fn discover(
    source: &str,
    backlog: Option<&Path>,
    since: Option<&str>,
    started: Option<&str>,
    replay: Option<&Path>,
    record: Option<&Path>,
) -> Result<Discovery, Failure> {
    let usage = |message: &str| Failure {
        message: message.into(),
        code: 2,
    };
    match source {
        "backlog" => {
            let path = backlog.ok_or_else(|| usage("--source backlog needs --backlog FILE"))?;
            let bytes = std::fs::read(path)
                .map_err(|e| Failure::new(format!("{}: {e}", path.display())))?;
            catalog::backlog(&bytes).map_err(|e| Failure::new(format!("{}: {e}", path.display())))
        }
        "mcp-registry" => {
            let started =
                started.ok_or_else(|| usage("--source mcp-registry needs --started TIME"))?;
            let failed = |e: cant_import::source::ImportError| Failure::new(e.0);
            let fixture;
            let recording;
            let src: &dyn MetadataSource = match (replay, record) {
                (Some(dir), _) => {
                    fixture = FixtureSource::open(dir).map_err(failed)?;
                    &fixture
                }
                (None, Some(dir)) => {
                    recording =
                        RecordingSource::new(LiveSource::MCP_REGISTRY, dir).map_err(failed)?;
                    &recording
                }
                (None, None) => &LiveSource::MCP_REGISTRY,
            };
            catalog::mcp_registry(src, since, started).map_err(failed)
        }
        other => Err(usage(&format!(
            "--source: `mcp-registry` or `backlog`, not `{}`",
            queue::cap(other, 60)
        ))),
    }
}

/// Plans one item as `cant import` would; any error of the import is transient (the network,
/// a registry's error, a rate limit), retried later.
fn plan_item(
    i: &Item,
    replay: Option<&Path>,
    overrides: &Overrides,
    targets: &TargetSet,
) -> Outcome {
    // An update plans the package index's latest, not a catalog's version (which lags).
    let version = i.version.as_ref().filter(|_| i.recipe.is_none());
    let reference = match (version, i.candidate_id.split_once("://")) {
        (Some(v), Some(("npm", _))) => format!("{}@{v}", i.candidate_id),
        (Some(v), Some(("pypi", _))) => format!("{}=={v}", i.candidate_id),
        (Some(v), Some(("github", _))) => format!("{}@{v}", i.candidate_id),
        _ => i.candidate_id.clone(),
    };
    let r = match PackageRef::parse(&reference) {
        Ok(r) => r,
        Err(e) => return Outcome::Transient(e),
    };
    match crate::import::plan_from(&r, replay, None, overrides, targets, &i.declared_env) {
        Ok(p) => Outcome::Planned {
            status: p.status,
            version: p.inputs.version.clone(),
            reasons: p.reasons.iter().map(|r| r.code).collect(),
        },
        Err(f) => Outcome::Transient(f.message),
    }
}

/// A recipe name: what `cant build` and cans accept, and a branch can hold.
fn recipe_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// The recipe name the factory gives a package: its short name, a scoped npm package's scope
/// first unless the name has it already (`@playwright/mcp` is `playwright-mcp`,
/// `@supabase/mcp-server-supabase` is `mcp-server-supabase`). Not a recipe name: none.
fn factory_name(r: &PackageRef) -> Option<String> {
    let name = match r {
        PackageRef::Npm { name, .. } => match &name.scope {
            Some(scope) if !name.name.contains(scope.as_str()) => {
                format!("{scope}-{}", name.name)
            }
            _ => name.name.clone(),
        },
        other => other.short_name().to_ascii_lowercase(),
    };
    let name = name.replace(['.', '_'], "-");
    recipe_name(&name).then_some(name)
}

/// `text` with its top-level `name = "…"` line (before any table) naming `name`.
fn renamed(text: &str, name: &str) -> Option<String> {
    let top = text.find("\n[").map_or(text, |i| &text[..i]);
    let lines: Vec<&str> = top.lines().filter(|l| l.starts_with("name = ")).collect();
    let [line] = lines[..] else {
        return None;
    };
    Some(text.replacen(line, &format!("name = \"{name}\""), 1))
}

/// The files of one draft, and their size limits (a pull request's body is at most 65,536
/// characters).
const DRAFT_FILES: [(&str, u64); 3] = [("Canfile", 8 << 20), ("pr.md", 60_000), ("title.txt", 200)];

/// A draft's optional file: an update's recipe license exceptions with the stale ones removed
/// (cans's factory/precheck.py; its `propose` job checks it only removes).
const DRAFT_EXCEPTIONS: (&str, u64) = ("license-exceptions.toml", 200_000);

/// Locks a written draft (`Canfile`, its directory): what the lock found for review.
type Locker<'a> = &'a dyn Fn(&Path, &Path) -> Result<Vec<cant_import::plan::Reason>, Failure>;

/// Where drafts go and how they're made.
struct DraftPlace<'a> {
    dir: &'a Path,
    recipes: &'a Path,
    /// `cant build --lock`; none in tests that don't lock.
    lock: Option<Locker<'a>>,
}

/// `cant build --lock` on a draft, its output dropped.
fn lock_draft(canfile: &Path, dir: &Path) -> Result<Vec<cant_import::plan::Reason>, Failure> {
    let mut log = String::new();
    crate::import::lock_and_build(canfile, dir, false, &mut log)
}

/// Drafts one item: plans it again at its planned version, writes `NAME/Canfile` (with the
/// factory's header), locks it, and writes the pull request's `title.txt` and `pr.md`.
fn draft_item(
    i: &Item,
    place: &DraftPlace,
    replay: Option<&Path>,
    overrides: &Overrides,
    targets: &TargetSet,
    out: &mut String,
) -> Drafted {
    if i.recipe.is_some() {
        return draft_update(i, place, out);
    }
    let version = i.planned_version.as_ref().or(i.version.as_ref());
    let reference = match (version, i.candidate_id.split_once("://")) {
        (Some(v), Some(("pypi", _))) => format!("{}=={v}", i.candidate_id),
        (Some(v), _) => format!("{}@{v}", i.candidate_id),
        (None, _) => i.candidate_id.clone(),
    };
    let r = match PackageRef::parse(&reference) {
        Ok(r) => r,
        Err(e) => return Drafted::Transient(e),
    };
    match crate::import::plan_from(&r, replay, None, overrides, targets, &i.declared_env) {
        Ok(plan) => draft_plan(&r, &plan, place, out),
        Err(f) => Drafted::Transient(f.message),
    }
}

/// [`draft_item`] once planned.
fn draft_plan(
    r: &PackageRef,
    plan: &cant_import::ImportPlan,
    place: &DraftPlace,
    out: &mut String,
) -> Drafted {
    let codes: Vec<_> = plan.reasons.iter().map(|r| r.code).collect();
    let Some(text) = plan.canfile.as_deref() else {
        return Drafted::Review {
            name: String::new(),
            codes,
            note: "the plan has no draft any more".into(),
        };
    };
    let Some(name) = factory_name(r) else {
        return Drafted::Review {
            name: String::new(),
            codes,
            note: format!("no recipe name for `{r}`"),
        };
    };
    // The draft under the factory's name: its one top-level `name` line replaced (a recipe
    // name needs no escaping), the rest as `cant import` wrote it.
    let Some(text) = renamed(text, &name) else {
        return Drafted::Review {
            name,
            codes,
            note: "the draft has no one `name` line".into(),
        };
    };
    if place.recipes.join(&name).exists() {
        return Drafted::NameTaken(name);
    }
    if plan.status != cant_import::Status::ReadyForLock {
        return Drafted::Review {
            name,
            codes,
            note: "its plan isn't ready any more".into(),
        };
    }
    let header = format!(
        "# Drafted by the Can Factory: `cant import {r}` (cant-import {}, ruleset {}).\n\
         # Review it before merging (cantainer/cans CONTRIBUTING.md, \"Reviewing a factory PR\").\n",
        env!("CARGO_PKG_VERSION"),
        RULESET_VERSION
    );
    let from_override = plan.applied_override.is_some();
    write_draft(
        place,
        &name,
        &format!("{header}{text}"),
        &format!("{name}: {r} (Can Factory)"),
        &|canfile, found| {
            pull_body(
                plan,
                r,
                found,
                &label_section(canfile, &name, from_override),
            )
        },
        out,
    )
}

/// Writes draft `name` (`DIR/NAME/Canfile`), locks it and writes its pull request's
/// `title.txt` and `pr.md` (`body` given the Canfile and what the lock found). A lock that
/// fails or finds reasons leaves it for review, the draft removed.
fn write_draft(
    place: &DraftPlace,
    name: &str,
    text: &str,
    title: &str,
    body: &dyn Fn(&Path, &[cant_import::plan::Reason]) -> String,
    out: &mut String,
) -> Drafted {
    let name = name.to_string();
    let dir = place.dir.join(&name);
    let canfile = dir.join("Canfile");
    let write = |path: &Path, text: &str| {
        std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(path, text))
            .map_err(|e| format!("{}: {e}", path.display()))
    };
    if let Err(e) = write(&canfile, text) {
        return Drafted::Transient(e);
    }
    let mut found = Vec::new();
    if let Some(lock) = place.lock {
        match lock(&canfile, &dir) {
            Ok(reasons) => found = reasons,
            Err(f) => {
                let _ = std::fs::remove_dir_all(&dir);
                return Drafted::Review {
                    name,
                    codes: Vec::new(),
                    note: format!("the lock failed: {}", f.message),
                };
            }
        }
    }
    let body = body(&canfile, &found);
    if let Err(e) = write(&dir.join("title.txt"), &(queue::cap(title, 190) + "\n"))
        .and_then(|()| write(&dir.join("pr.md"), &body))
    {
        return Drafted::Transient(e);
    }
    outln!(out, "drafted {}", dir.display());
    if found.is_empty() {
        Drafted::Ok(name)
    } else {
        let _ = std::fs::remove_dir_all(&dir);
        Drafted::Review {
            name,
            codes: found.iter().map(|r| r.code).collect(),
            note: found
                .iter()
                .map(|r| r.detail.as_str())
                .collect::<Vec<_>>()
                .join("; "),
        }
    }
}

/// Drafts an update of an existing recipe (15.9): its Canfile with the version and the pin
/// moved to the planned version ([`updated`]), locked again. Everything a reviewer wrote
/// stays (tests, tool calls, rights, `[about]`); the recipe's own checks qualify it.
fn draft_update(i: &Item, place: &DraftPlace, out: &mut String) -> Drafted {
    let review = |name: &str, note: String| Drafted::Review {
        name: name.to_string(),
        codes: Vec::new(),
        note,
    };
    let recipe = i.recipe.as_deref().unwrap_or_default();
    let Some(name) = Path::new(recipe)
        .parent()
        .and_then(Path::file_name)
        .and_then(|n| n.to_str())
        .filter(|n| recipe_name(n))
    else {
        return review(
            "",
            format!("no recipe name in `{}`", queue::cap(recipe, 200)),
        );
    };
    let (Some(old), Some(new)) = (i.published_version.as_deref(), i.planned_version.as_deref())
    else {
        return review(name, "no version to update to".into());
    };
    // The recipe's convention: a GitHub tag's `v` only when its version has one.
    let new = if old.starts_with('v') {
        new
    } else {
        new.strip_prefix('v').unwrap_or(new)
    };
    let path = place.recipes.join(name).join("Canfile");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => return Drafted::Transient(format!("{}: {e}", path.display())),
    };
    let Some(text) = updated(&text, &i.candidate_id, old, new) else {
        return review(
            name,
            format!(
                "update_by_hand: the recipe's `version = \"{old}\"` or its pin isn't where the \
                 factory looks"
            ),
        );
    };
    let homepage = github_homepage(&text);
    let id = i.candidate_id.clone();
    let (old, new) = (old.to_string(), new.to_string());
    write_draft(
        place,
        name,
        &text,
        &format!("{name}: {old} -> {new} (Can Factory)"),
        &|_, found| update_body(name, &id, &old, &new, homepage.as_deref(), found),
        out,
    )
}

/// The recipe's text moved from version `old` to `new`, above its generated lock (which
/// `cant build --lock` writes again): its one top-level `version = "OLD"` line, and every
/// `npm = "PKG@OLD"` or `pypi = "PKG==OLD"` pin of the package (a GitHub recipe's URLs use
/// `{version}`). `None` when either isn't there, or the old version is still written in a
/// URL or pin: a person updates those.
fn updated(text: &str, id: &str, old: &str, new: &str) -> Option<String> {
    let marker = "# --- generated by `cant build --lock`";
    let (head, lock) = match text.find(marker) {
        Some(at) => text.split_at(at),
        None => (text, ""),
    };
    let (scheme, package) = id.split_once("://")?;
    let pin = match scheme {
        "npm" => Some((
            format!("npm = \"{package}@{old}\""),
            format!("npm = \"{package}@{new}\""),
        )),
        "pypi" => Some((
            format!("pypi = \"{package}=={old}\""),
            format!("pypi = \"{package}=={new}\""),
        )),
        "github" => None,
        _ => return None,
    };
    let mut lines: Vec<String> = Vec::new();
    let (mut versions, mut pins, mut in_table) = (0, 0, false);
    for line in head.lines() {
        in_table |= line.starts_with('[');
        let out = if !in_table && line == format!("version = \"{old}\"") {
            versions += 1;
            format!("version = \"{new}\"")
        } else if pin.as_ref().is_some_and(|(o, _)| line == o) {
            pins += 1;
            pin.as_ref().expect("checked").1.clone()
        } else {
            let key = line.split('=').next().unwrap_or("").trim();
            if matches!(key, "url" | "checksums" | "source_url" | "npm" | "pypi")
                && line.contains(old)
            {
                return None;
            }
            line.to_string()
        };
        lines.push(out);
    }
    if versions != 1 || (pin.is_some() && pins == 0) {
        return None;
    }
    let mut s = lines.join("\n");
    s.push('\n');
    Some(s + lock)
}

/// The recipe's `[about]` homepage when it is a GitHub repository (`https://github.com/O/R`),
/// for its release notes' link.
fn github_homepage(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let v = l.strip_prefix("homepage = \"")?.strip_suffix('"')?;
        let rest = v.strip_prefix("https://github.com/")?;
        let (owner, repo) = rest.split_once('/')?;
        let ok = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        (ok(owner) && ok(repo)).then(|| v.to_string())
    })
}

/// An update's pull request body: what changed in the recipe, what qualifies it, and what a
/// reviewer checks.
fn update_body(
    name: &str,
    id: &str,
    old: &str,
    new: &str,
    homepage: Option<&str>,
    lock: &[cant_import::plan::Reason],
) -> String {
    let code = |s: &str| queue::cap(s, 120).replace('`', "'");
    let mut s = format!(
        "An update drafted by the Can Factory: `recipes/{name}` from `{}` to `{}` (`{}`, \
         `cant factory draft`, cant-import {}). Nothing here is published until a person reviews \
         and merges it.\n\n\
         Only the version and its pin changed, and the lock was made again (`cant build --lock`). \
         The recipe's review stays: its tests and tool calls, its rights, its `[about]`. The checks \
         below are the recipe's own: the build on every platform, its test, the rights diff \
         against the published can's label (`ci/rights.py`: a new right fails until \
         `recipes/{name}/accepted-rights.toml` names it), licenses, OSV and the scanners.\n",
        code(old),
        code(new),
        code(id),
        env!("CARGO_PKG_VERSION"),
    );
    if let Some(h) = homepage {
        s += &format!("\nUpstream's releases: {h}/releases\n");
    }
    if !lock.is_empty() {
        s += "\n### The lock\n\n~~~\n";
        for x in lock {
            s += &format!("{}: {}\n", crate::import::code_name(x.code), x.detail)
                .replace("~~~", "~ ~ ~");
        }
        s += "~~~\n";
    }
    s += "\n### Before merging\n\n\
          - [ ] What changed upstream (its release notes): nothing a reviewer would refuse\n\
          - [ ] The rights diff: a new right is needed, and accepted with its reason\n\
          - [ ] New dependencies and their licenses\n\
          - [ ] Every check green\n\n\
          The factory reads this pull request's checks on its next run (`factory/queue.json`).\n";
    s
}

/// A draft's pull request body: the plan, the rights and their evidence, and what a reviewer
/// checks. Everything from the package is in a fenced block or a code span.
fn pull_body(
    plan: &cant_import::ImportPlan,
    r: &PackageRef,
    lock: &[cant_import::plan::Reason],
    label: &str,
) -> String {
    let fence = |s: &str| s.replace("~~~", "~ ~ ~");
    let mut s = format!(
        "Drafted by the Can Factory from `{r}` (`cant factory draft`, cant-import {}, ruleset {}). \
         Nothing here is published until a person reviews and merges it; the checks below are \
         its qualification (cantainer design/CAN-IMPORT.md §9.2).\n\n### The plan\n\n~~~\n{}~~~\n",
        env!("CARGO_PKG_VERSION"),
        RULESET_VERSION,
        fence(&crate::import::summary(plan))
    );
    if !lock.is_empty() {
        s += "\n### The lock\n\n~~~\n";
        for x in lock {
            s += &fence(&format!(
                "{}: {}\n",
                crate::import::code_name(x.code),
                x.detail
            ));
        }
        s += "~~~\n";
    }
    s += "\n### Rights\n\n";
    s += &match &plan.applied_override {
        Some(o) => format!(
            "From the override reviewed in {} (`factory/overrides.toml`).\n",
            queue::cap(&o.reviewed_in, 200).replace('`', "'")
        ),
        None => "No override applies: the draft grants nothing beyond what its preset adds \
                 (the label below).\n"
            .into(),
    };
    if !plan.proposals.is_empty() {
        s += "\nProposed, **not granted** (evidence only):\n\n~~~\n";
        for p in &plan.proposals {
            s += &fence(&format!("{} ({}): {}\n", p.right, p.profile, p.evidence));
        }
        s += "~~~\n";
    }
    s += label;
    s += "\n### Level as drafted\n\n";
    s += if plan
        .canfile
        .as_deref()
        .is_some_and(|c| c.contains("[test]"))
    {
        "`startup_tested` at most: the test starts the server and lists its tools, but calls none. \
         Add a `[[test.call]]` to reach `qualified`.\n"
    } else {
        "`built` at most: the draft has no `[test]`. Add one.\n"
    };
    s += "\n### Before merging\n\n\
          - [ ] A `[[test.call]]` (or a `[test]`) that shows the program does its job, with no real credentials\n\
          - [ ] The license, read from the package\n\
          - [ ] The rights: what it needs, nothing more (an override in `factory/overrides.toml`, or here)\n\
          - [ ] The name, the upstream and the `description`/`[about]`\n\
          - [ ] Every check green\n\n\
          The factory reads this pull request's checks on its next run (`factory/queue.json`).\n";
    s
}

/// The pull request's "The label" section: every right the drafted can's label holds (the
/// Canfile at `canfile` as `cant build` reads it, the preset's additions included), where each
/// comes from, and that each needs a reviewed entry in `accepted-rights.toml`. The factory
/// writes none: a person accepts them (a script never widens rights).
fn label_section(canfile: &Path, name: &str, from_override: bool) -> String {
    let recipe = match cant_build::read(canfile) {
        Ok(r) => r,
        Err(e) => {
            return format!(
                "\n### The label\n\nThe draft's label couldn't be read: `{}`.\n",
                queue::cap(&e, 300).replace('`', "'")
            );
        }
    };
    let preset = match recipe.runtime {
        cant_build::canfile::Runtime::Node { .. } => "node",
        cant_build::canfile::Runtime::Python { .. } => "python",
        cant_build::canfile::Runtime::Binary => "binary",
    };
    let rights = cant_policy::Rights::of(&recipe.manifest);
    let mut s = String::from(
        "\n### The label\n\nWhat the can may do (`cant build --explain` shows the same):\n\n~~~\n",
    );
    for line in rights.lines() {
        let from_preset = recipe.additions.iter().find_map(|a| match a {
            cant_build::canfile::Addition::EnvPass { name, why }
                if line.text == format!("receive the variable {name}") =>
            {
                Some(*why)
            }
            _ => None,
        });
        let from = match from_preset {
            Some(why) => format!("the {preset} preset: {why}"),
            None if line.text == "no network" => "nothing grants any".into(),
            None if from_override => "the override".into(),
            None => "the draft".into(),
        };
        s += &format!("{}  ({from})\n", line.text).replace("~~~", "~ ~ ~");
    }
    s += "~~~\n";
    if !rights.added_lines().is_empty() {
        s += &format!(
            "\nEach of these is a right a new recipe asks for: `ci/rights.py` fails until \
             `recipes/{name}/accepted-rights.toml` names it with its reason, the preset's too. \
             The factory writes none; a person accepts them.\n"
        );
    }
    if rights.lines().iter().any(|l| l.text == "no network") {
        s += "\n**Network: none.** A server that talks to a service needs an override naming its \
              hosts in `factory/overrides.toml` (or the maintainer's choice of any host); its tool \
              calls fail without one.\n";
    }
    s
}

/// Checks every draft in `dir`: recipe names, exactly its files, their sizes, a Canfile that
/// reads, is named after its directory and is locked. The names, sorted.
fn check_drafts(dir: &Path) -> Result<Vec<String>, Failure> {
    let bad = |m: String| Failure::new(format!("{}: {m}", dir.display()));
    let mut names = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| bad(e.to_string()))? {
        let e = e.map_err(|e| bad(e.to_string()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        let t = e.file_type().map_err(|e| bad(e.to_string()))?;
        if !t.is_dir() || !recipe_name(&name) {
            return Err(bad(format!("`{}` is not a draft", queue::cap(&name, 80))));
        }
        let mut files: Vec<String> = std::fs::read_dir(e.path())
            .map_err(|e| bad(e.to_string()))?
            .filter_map(Result::ok)
            .map(|f| f.file_name().to_string_lossy().into_owned())
            .collect();
        files.sort();
        let want: Vec<String> = {
            let mut w: Vec<String> = DRAFT_FILES.iter().map(|(f, _)| f.to_string()).collect();
            w.sort();
            w
        };
        let with_exceptions = {
            let mut w = want.clone();
            w.push(DRAFT_EXCEPTIONS.0.to_string());
            w.sort();
            w
        };
        if files != want && files != with_exceptions {
            return Err(bad(format!("{name}: holds {files:?}, not {want:?}")));
        }
        let exceptions = (files == with_exceptions).then_some(DRAFT_EXCEPTIONS);
        for (f, max) in DRAFT_FILES.into_iter().chain(exceptions) {
            let p = e.path().join(f);
            let m = std::fs::symlink_metadata(&p).map_err(|e| bad(e.to_string()))?;
            if !m.file_type().is_file() || m.len() > max || m.len() == 0 {
                return Err(bad(format!("{name}/{f}: not a file of 1 to {max} bytes")));
            }
        }
        if exceptions.is_some() {
            let t = read_text(&e.path().join(DRAFT_EXCEPTIONS.0))?;
            if let Err(err) = t.parse::<toml::Table>() {
                return Err(bad(format!(
                    "{name}/{}: {}",
                    DRAFT_EXCEPTIONS.0,
                    queue::cap(&err.to_string(), 200)
                )));
            }
        }
        let title = read_text(&e.path().join("title.txt"))?;
        if title.trim_end_matches('\n').contains(['\n', '\r']) {
            return Err(bad(format!("{name}/title.txt: one line")));
        }
        let text = read_text(&e.path().join("Canfile"))?;
        let recipe = cant_build::canfile::parse(&text, cant_build::canfile::Options::default())
            .map_err(|e| bad(format!("{name}/Canfile: {}", e.join("; "))))?;
        if recipe.canfile.name != name {
            return Err(bad(format!(
                "{name}/Canfile: is named `{}`",
                recipe.canfile.name
            )));
        }
        if recipe.lock_state != cant_build::canfile::LockState::UpToDate {
            return Err(bad(format!(
                "{name}/Canfile: not locked, or its lock is stale"
            )));
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// The pull requests in `gh pr list --json number,headRefName,state,statusCheckRollup`'s
/// output, with whether each open one's Canfile (`DIR/NAME.Canfile`) has a tool call.
fn read_pulls(json: &str, canfiles: Option<&Path>) -> Result<Vec<Pull>, String> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Gh {
        number: u32,
        head_ref_name: String,
        state: String,
        #[serde(default)]
        status_check_rollup: Vec<GhCheck>,
    }
    #[derive(serde::Deserialize)]
    struct GhCheck {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        context: Option<String>,
        #[serde(default)]
        status: Option<String>,
        #[serde(default)]
        conclusion: Option<String>,
        #[serde(default)]
        state: Option<String>,
    }
    let list: Vec<Gh> = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for g in list {
        let state = match g.state.as_str() {
            "OPEN" => PullState::Open,
            "MERGED" => PullState::Merged,
            "CLOSED" => PullState::Closed,
            other => return Err(format!("#{}: state `{}`", g.number, queue::cap(other, 20))),
        };
        let checks = g
            .status_check_rollup
            .into_iter()
            .map(|c| {
                let name = c.name.or(c.context).unwrap_or_default();
                // A check run: its conclusion once completed; a status: its state.
                let outcome = match (
                    c.status.as_deref(),
                    c.conclusion.as_deref(),
                    c.state.as_deref(),
                ) {
                    (Some("COMPLETED"), Some("SUCCESS" | "SKIPPED" | "NEUTRAL"), _) => {
                        CheckOutcome::Pass
                    }
                    (Some("COMPLETED"), _, _) => CheckOutcome::Fail,
                    (Some(_), _, _) => CheckOutcome::Pending,
                    (None, _, Some("SUCCESS")) => CheckOutcome::Pass,
                    (None, _, Some("PENDING" | "EXPECTED")) => CheckOutcome::Pending,
                    (None, _, _) => CheckOutcome::Fail,
                };
                (name, outcome)
            })
            .collect();
        let name = g
            .head_ref_name
            .strip_prefix(queue::RECIPE_BRANCH)
            .or_else(|| g.head_ref_name.strip_prefix(queue::UPDATE_BRANCH));
        let test_calls = match (state, name, canfiles) {
            (PullState::Open, Some(n), Some(dir)) if recipe_name(n) => {
                match std::fs::read_to_string(dir.join(format!("{n}.Canfile"))) {
                    Ok(text) => {
                        cant_build::canfile::parse(&text, cant_build::canfile::Options::default())
                            .ok()
                            .and_then(|r| r.canfile.test)
                            .is_some_and(|t| !t.call.is_empty())
                    }
                    Err(_) => false,
                }
            }
            _ => false,
        };
        out.push(Pull {
            number: g.number,
            branch: g.head_ref_name,
            state,
            checks,
            test_calls,
        });
    }
    Ok(out)
}

fn read_text(p: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(p).map_err(|e| Failure::new(format!("{}: {e}", p.display())))
}

/// The queue at `p`, or a new one when there's no file yet.
fn load(p: &Path) -> Result<Queue, Failure> {
    match std::fs::read(p) {
        Ok(bytes) => {
            Queue::from_json(&bytes).map_err(|e| Failure::new(format!("{}: {e}", p.display())))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Queue::new()),
        Err(e) => Err(Failure::new(format!("{}: {e}", p.display()))),
    }
}

/// Writes `text` to `p` through a file beside it, so a stopped run never leaves half a queue.
fn write_atomic(p: &Path, text: &str) -> Result<(), Failure> {
    let io = |e: std::io::Error| Failure::new(format!("{}: {e}", p.display()));
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(io)?;
    std::fs::rename(&tmp, p).map_err(io)
}

/// cans's recipes: each `DIR/NAME/Canfile`'s package and version.
fn read_recipes(dir: &Path) -> Result<Vec<Recipe>, Failure> {
    let io = |e: std::io::Error| Failure::new(format!("{}: {e}", dir.display()));
    let base = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(io)?
        .filter_map(Result::ok)
        .filter(|e| e.path().join("Canfile").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut out = Vec::new();
    for name in names {
        let path = dir.join(&name).join("Canfile");
        let text = read_text(&path)?;
        let recipe = cant_build::canfile::parse(&text, cant_build::canfile::Options::default())
            .map_err(|e| Failure::new(format!("{}: {}", path.display(), e.join("; "))))?;
        if let Some((id, version)) = queue::recipe_package(&recipe.canfile) {
            out.push(Recipe {
                path: format!("{base}/{name}/Canfile"),
                id,
                version,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_import::plan::{Applied, Code, Reason, Ruleset};

    fn golden(case: &str) -> cant_import::ImportPlan {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../cant-import/testdata/plans")
            .join(case);
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).expect(f);
        let d = cant_import::PackageDescriptor::from_json(read("descriptor.json").as_bytes())
            .expect("descriptor");
        cant_import::plan_import(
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
    fn the_factory_names_packages_as_recipes() {
        for (r, want) in [
            ("npm://@playwright/mcp", Some("playwright-mcp")),
            (
                "npm://@supabase/mcp-server-supabase",
                Some("mcp-server-supabase"),
            ),
            ("npm://prettier", Some("prettier")),
            ("pypi://Mcp_Server.Time", Some("mcp-server-time")),
            (
                "github://github/github-mcp-server",
                Some("github-mcp-server"),
            ),
            ("github://o/Tool_X", Some("tool-x")),
        ] {
            let r = PackageRef::parse(r).expect("ref");
            assert_eq!(factory_name(&r).as_deref(), want, "{r}");
        }
        assert!(recipe_name("a-b9") && !recipe_name("-a") && !recipe_name("a-"));
        assert!(!recipe_name("") && !recipe_name(&"a".repeat(65)) && !recipe_name("a/b"));
    }

    fn item(id: &str, version: &str) -> Item {
        serde_json::from_value(
            serde_json::json!({"candidate_id": id, "planned_version": version,
            "source_refs": ["backlog:x"], "priority": "P1", "state": "ready"}),
        )
        .expect("item")
    }

    fn fixture(f: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../cant-import/testdata")
            .join(f)
    }

    #[test]
    fn a_draft_that_cant_be_made_says_why() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (o, t) = (
            Overrides::none(),
            TargetSet::parse("linux/amd64 linux/arm64").expect("targets"),
        );
        let place = DraftPlace {
            dir: &tmp.path().join("d"),
            recipes: &tmp.path().join("r"),
            lock: None,
        };
        let mut out = String::new();
        let mut draft = |i: &Item, f: &str, place: &DraftPlace| {
            draft_item(i, place, Some(&fixture(f)), &o, &t, &mut out)
        };
        // Not a reference.
        let bad = Item {
            candidate_id: "npm://-x".into(),
            ..item("npm://x", "1.0.0")
        };
        assert!(matches!(
            draft(&bad, "pypi/yamllint-1.38.0", &place),
            Drafted::Transient(_)
        ));
        // Its plan isn't ready any more: the fetch server's env names need review.
        let mut fetch = item("pypi://mcp-server-fetch", "2026.12.25");
        fetch.declared_env = vec!["FETCH_USER_AGENT".into()];
        match draft(&fetch, "pypi/mcp-server-fetch-2026.12.25", &place) {
            Drafted::Review { name, note, .. } => {
                assert_eq!(
                    (name.as_str(), note.as_str()),
                    ("mcp-server-fetch", "its plan isn't ready any more")
                );
            }
            other => panic!("{other:?}"),
        }
        // Nowhere to write it.
        std::fs::write(tmp.path().join("file"), "x").expect("file");
        let blocked = DraftPlace {
            dir: &tmp.path().join("file"),
            ..place
        };
        let yamllint = item("pypi://yamllint", "1.38.0");
        assert!(matches!(
            draft(&yamllint, "pypi/yamllint-1.38.0", &blocked),
            Drafted::Transient(_)
        ));
        // Unsupported: no draft.
        let github = item("github://o/tool", "v9.9.9");
        assert!(matches!(
            draft(&github, "pypi/yamllint-1.38.0", &place),
            Drafted::Transient(_)
        ));
    }

    #[test]
    fn a_planned_draft_is_written_locked_or_left_for_review() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ready = golden("npm-cli-ready");
        let r = PackageRef::parse("npm://prettier@3.10.3").expect("ref");
        let mut out = String::new();
        let place = |lock: Option<Locker<'static>>| DraftPlace {
            dir: Box::leak(tmp.path().join("d").into_boxed_path()),
            recipes: Box::leak(tmp.path().join("r").into_boxed_path()),
            lock,
        };
        // Locked, nothing found.
        let clean: Locker = &|_, _| Ok(Vec::new());
        assert_eq!(
            draft_plan(&r, &ready, &place(Some(clean)), &mut out),
            Drafted::Ok("prettier".into())
        );
        assert!(tmp.path().join("d/prettier/pr.md").is_file());
        // The lock found an install script: for review, the draft removed.
        let script: Locker = &|_, _| {
            Ok(vec![Reason {
                code: Code::DependencyInstallScript,
                detail: "esbuild@0.25.0 has an install script".into(),
            }])
        };
        match draft_plan(&r, &ready, &place(Some(script)), &mut out) {
            Drafted::Review { codes, note, .. } => {
                assert_eq!(codes, [Code::DependencyInstallScript]);
                assert_eq!(note, "esbuild@0.25.0 has an install script");
            }
            other => panic!("{other:?}"),
        }
        assert!(!tmp.path().join("d/prettier").exists());
        // The lock failed.
        let fails: Locker = &|_, _| Err(Failure::new("pip: no wheel".to_string()));
        match draft_plan(&r, &ready, &place(Some(fails)), &mut out) {
            Drafted::Review { note, .. } => assert_eq!(note, "the lock failed: pip: no wheel"),
            other => panic!("{other:?}"),
        }
        // Unsupported: no draft at all.
        let none = golden("npm-install-scripts");
        match draft_plan(&r, &none, &place(None), &mut out) {
            Drafted::Review { note, .. } => assert_eq!(note, "the plan has no draft any more"),
            other => panic!("{other:?}"),
        }
        // No recipe name for it, or no name line in its draft.
        let long = PackageRef::parse(&format!("npm://{}@1.0.0", "a".repeat(70))).expect("ref");
        match draft_plan(&long, &ready, &place(None), &mut out) {
            Drafted::Review { note, .. } => assert!(note.starts_with("no recipe name for")),
            other => panic!("{other:?}"),
        }
        let mut nameless = ready.clone();
        nameless.canfile = nameless
            .canfile
            .map(|c| c.replace("name = \"prettier\"", "x = 1"));
        match draft_plan(&r, &nameless, &place(None), &mut out) {
            Drafted::Review { note, .. } => assert_eq!(note, "the draft has no one `name` line"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_draft_is_renamed_by_its_name_line() {
        let t = "canfile_version = 0\nname = \"mcp\"\nversion = \"1\"\n\n[build]\nname = \"x\"\n";
        assert_eq!(
            renamed(t, "playwright-mcp").as_deref(),
            Some(
                "canfile_version = 0\nname = \"playwright-mcp\"\nversion = \"1\"\n\n[build]\nname = \"x\"\n"
            )
        );
        assert_eq!(renamed("version = \"1\"\n", "a"), None);
        assert_eq!(renamed("name = \"a\"\nname = \"b\"\n", "c"), None);
    }

    #[test]
    fn the_pull_request_body_says_what_the_plan_and_lock_found() {
        let mut p = golden("pypi-yanked");
        p.applied_override = Some(Applied {
            reviewed_in: "https://github.com/cantainer/cans/pull/`9`".into(),
            rationale: "r".into(),
        });
        let r = PackageRef::parse("pypi://x==1.0.0").expect("ref");
        let lock = [Reason {
            code: Code::DependencyInstallScript,
            detail: "esbuild@0.25.0 has ~~~ an install script".into(),
        }];
        let b = pull_body(&p, &r, &lock, "\n### The label\n\nL\n");
        for want in [
            "### The lock\n\n~~~\nDEPENDENCY_INSTALL_SCRIPT: esbuild@0.25.0 has ~ ~ ~ an install script\n~~~",
            "From the override reviewed in https://github.com/cantainer/cans/pull/'9'",
            "Proposed, **not granted** (evidence only):",
            "env.pass QDRANT_API_KEY (restricted-api-client)",
            "`startup_tested` at most",
            "~~~\n\n### The label\n\nL\n\n### Level as drafted",
        ] {
            assert!(b.contains(want), "{want}: {b}");
        }
        assert!(b.len() < 60_000);
    }

    #[test]
    fn the_label_section_lists_every_right_and_where_it_comes_from() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let write = |name: &str, text: &str| {
            let p = tmp.path().join(name);
            std::fs::write(&p, text).expect("write");
            p
        };
        let head = "canfile_version = 0\nname = \"x\"\nversion = \"1.0.0\"\ndescription = \"x\"\n";
        // A node draft: the preset's HOME, its reason, the instruction, no network.
        let node = write(
            "node",
            &format!(
                "{head}\n[build]\nruntime = \"node@24.22.3\"\nnpm = \"x@1.0.0\"\nrun = \"index.js\"\n"
            ),
        );
        let s = label_section(&node, "x", false);
        for want in [
            "### The label",
            "receive the variable HOME  (the node preset: os.homedir()",
            "no network  (nothing grants any)",
            "`recipes/x/accepted-rights.toml` names it",
            "**Network: none.**",
        ] {
            assert!(s.contains(want), "{want}: {s}");
        }
        // An override's rights: any host, a variable; no "Network: none".
        let granted = write(
            "granted",
            &format!(
                "{head}\n[build]\nruntime = \"node@24.22.3\"\nnpm = \"x@1.0.0\"\nrun = \"index.js\"\n\n\
                 [capabilities]\nnetwork = true\n\n[env]\npass = [\"API_KEY\"]\n"
            ),
        );
        let s = label_section(&granted, "x", true);
        assert!(s.contains("network: any host  (the override)"), "{s}");
        assert!(
            s.contains("receive the variable API_KEY  (the override)"),
            "{s}"
        );
        assert!(!s.contains("Network: none"), "{s}");
        let s = label_section(&granted, "x", false);
        assert!(s.contains("network: any host  (the draft)"), "{s}");
        // A binary draft asks for nothing: no instruction.
        let binary = write(
            "binary",
            &format!(
                "{head}\n[build]\nruntime = \"binary\"\n\
                 url = \"https://example.com/x-{{version}}-{{arch}}.tar.gz\"\n\
                 arch = {{ amd64 = \"x86_64\", arm64 = \"arm64\" }}\nrun = \"x\"\nspdx = \"MIT\"\n"
            ),
        );
        let s = label_section(&binary, "x", false);
        assert!(s.contains("no network  (nothing grants any)"), "{s}");
        assert!(!s.contains("accepted-rights.toml"), "{s}");
        // Unreadable: said, not guessed.
        let s = label_section(&tmp.path().join("missing"), "x", false);
        assert!(s.contains("The draft's label couldn't be read: `"), "{s}");
    }

    const RECIPE: &str = "canfile_version = 0\nname = \"tool\"\nversion = \"1.2.0\"\n\
        description = \"t\"\n\n[build]\nruntime = \"node@24.22.3\"\nnpm = \"@o/tool@1.2.0\"\n\
        run = \"index.js\"\n\n[test]\nmcp = true\n\n[[test.call]]\ntool = \"t\"\n\n\
        [about]\nhomepage = \"https://github.com/o/tool\"\n\n\
        # --- generated by `cant build --lock`; do not edit below this line ---\n\
        [lock.inputs]\nversion = \"1.2.0\"\n";

    #[test]
    fn an_update_moves_the_version_and_the_pin_and_nothing_else() {
        let u = updated(RECIPE, "npm://@o/tool", "1.2.0", "1.3.0").expect("updated");
        assert!(u.contains("\nversion = \"1.3.0\"\n"), "{u}");
        assert!(u.contains("npm = \"@o/tool@1.3.0\""), "{u}");
        // The reviewer's work stays; the lock is left for `cant build --lock`.
        assert!(u.contains("[[test.call]]\ntool = \"t\""), "{u}");
        assert!(u.ends_with("[lock.inputs]\nversion = \"1.2.0\"\n"), "{u}");
        assert_eq!(u.len(), RECIPE.len());
        // PyPI's pin; a GitHub recipe has none (its URLs use {version}).
        let py = "name = \"x\"\nversion = \"2026.11.27\"\n\n[build]\npypi = \"x==2026.11.27\"\n";
        assert_eq!(
            updated(py, "pypi://x", "2026.11.27", "2026.12.25").as_deref(),
            Some("name = \"x\"\nversion = \"2026.12.25\"\n\n[build]\npypi = \"x==2026.12.25\"\n")
        );
        let gh = "version = \"2.3.0\"\n\n[build]\nurl = \"https://h/v{version}/x.tgz\"\n";
        assert!(
            updated(gh, "github://o/x", "2.3.0", "2.4.0")
                .is_some_and(|u| u.starts_with("version = \"2.4.0\"\n"))
        );
        // Refused: no version line, no pin, a URL with the version written out, an unknown
        // ecosystem, a `version` inside a table only.
        assert_eq!(
            updated("[build]\nnpm = \"t@1\"\n", "npm://t", "1", "2"),
            None
        );
        assert_eq!(
            updated("version = \"1\"\nnpm = \"other@1\"\n", "npm://t", "1", "2"),
            None
        );
        let written = "version = \"2.3.0\"\n[build]\nurl = \"https://h/v2.3.0/x.tgz\"\n";
        assert_eq!(updated(written, "github://o/x", "2.3.0", "2.4.0"), None);
        assert_eq!(updated("version = \"1\"\n", "cargo://t", "1", "2"), None);
        assert_eq!(
            updated("[x]\nversion = \"1\"\n", "github://o/t", "1", "2"),
            None
        );
    }

    #[test]
    fn an_update_is_drafted_from_its_recipe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let recipes = tmp.path().join("recipes");
        std::fs::create_dir_all(recipes.join("tool")).expect("mkdir");
        std::fs::write(recipes.join("tool/Canfile"), RECIPE).expect("recipe");
        let place = DraftPlace {
            dir: &tmp.path().join("d"),
            recipes: &recipes,
            lock: None,
        };
        let mut i = item("npm://@o/tool", "v1.3.0");
        i.recipe = Some("recipes/tool/Canfile".into());
        i.published_version = Some("1.2.0".into());
        let mut out = String::new();
        let none = Overrides::none();
        let targets = TargetSet::parse("linux/amd64").expect("targets");
        assert_eq!(
            draft_item(&i, &place, None, &none, &targets, &mut out),
            Drafted::Ok("tool".into())
        );
        let d = tmp.path().join("d/tool");
        let read = |f: &str| std::fs::read_to_string(d.join(f)).expect(f);
        assert!(read("Canfile").contains("npm = \"@o/tool@1.3.0\""));
        assert_eq!(read("title.txt"), "tool: 1.2.0 -> 1.3.0 (Can Factory)\n");
        let body = read("pr.md");
        for want in [
            "`recipes/tool` from `1.2.0` to `1.3.0` (`npm://@o/tool`",
            "Upstream's releases: https://github.com/o/tool/releases",
            "- [ ] The rights diff:",
        ] {
            assert!(body.contains(want), "{want}: {body}");
        }
        // A recipe whose version keeps a tag's `v` keeps it.
        std::fs::create_dir_all(recipes.join("gh")).expect("mkdir");
        std::fs::write(
            recipes.join("gh/Canfile"),
            "version = \"v2.3.0\"\n\n[build]\nurl = \"https://h/{version}/x.tgz\"\n",
        )
        .expect("gh");
        let mut g = item("github://o/gh", "v2.4.0");
        g.recipe = Some("recipes/gh/Canfile".into());
        g.published_version = Some("v2.3.0".into());
        assert_eq!(
            draft_item(&g, &place, None, &none, &targets, &mut out),
            Drafted::Ok("gh".into())
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("d/gh/title.txt")).expect("title"),
            "gh: v2.3.0 -> v2.4.0 (Can Factory)\n"
        );
        // A recipe the factory can't move: for a person.
        std::fs::write(recipes.join("tool/Canfile"), "version = \"9\"\n").expect("odd");
        match draft_item(&i, &place, None, &none, &targets, &mut out) {
            Drafted::Review { name, note, .. } => {
                assert_eq!(name, "tool");
                assert!(note.starts_with("update_by_hand:"), "{note}");
            }
            other => panic!("{other:?}"),
        }
        // No recipe file, no versions, no recipe name.
        std::fs::remove_dir_all(recipes.join("tool")).expect("rm");
        assert!(matches!(
            draft_item(&i, &place, None, &none, &targets, &mut out),
            Drafted::Transient(_)
        ));
        let mut v = i.clone();
        v.published_version = None;
        assert!(matches!(
            draft_item(&v, &place, None, &none, &targets, &mut out),
            Drafted::Review { note, .. } if note == "no version to update to"
        ));
        let mut n = i.clone();
        n.recipe = Some("Canfile".into());
        assert!(matches!(
            draft_item(&n, &place, None, &none, &targets, &mut out),
            Drafted::Review { note, .. } if note.starts_with("no recipe name")
        ));
    }

    #[test]
    fn an_update_body_says_what_changed_and_what_qualifies_it() {
        let lock = [Reason {
            code: Code::DependencyInstallScript,
            detail: "esbuild@0.25.0 ~~~".into(),
        }];
        let b = update_body("x", "npm://x", "1`0", "1.1", None, &lock);
        assert!(b.contains("from `1'0` to `1.1`"), "{b}");
        assert!(
            b.contains("DEPENDENCY_INSTALL_SCRIPT: esbuild@0.25.0 ~ ~ ~"),
            "{b}"
        );
        assert!(!b.contains("Upstream's releases"), "{b}");
        assert_eq!(
            github_homepage("homepage = \"https://github.com/o/r\"\n").as_deref(),
            Some("https://github.com/o/r")
        );
        assert_eq!(
            github_homepage("homepage = \"https://github.com/o/r/x\"\n"),
            None
        );
        assert_eq!(
            github_homepage("homepage = \"https://example.com/o/r\"\n"),
            None
        );
        assert_eq!(
            github_homepage("homepage = \"https://github.com/o/<r>\"\n"),
            None
        );
    }

    #[test]
    fn an_update_is_planned_at_the_index_version_not_the_catalogs() {
        let mut i = item("pypi://mcp-server-fetch", "2026.12.25");
        i.version = Some("2026.11.27".into());
        let none = Overrides::none();
        let targets = TargetSet::parse("linux/amd64").expect("targets");
        let fx = fixture("pypi/mcp-server-fetch-2026.12.25");
        // A new package: the catalog's version (the fixture has only 2026.12.25).
        assert!(matches!(
            plan_item(&i, Some(&fx), &none, &targets),
            Outcome::Transient(_)
        ));
        // An update: the index's latest (the fixture's copy also answers the project's latest).
        let tmp = tempfile::tempdir().expect("tempdir");
        let copy = tmp.path().join("fx");
        std::fs::create_dir_all(copy.join("documents")).expect("mkdir");
        for e in std::fs::read_dir(fx.join("documents")).expect("documents") {
            let e = e.expect("entry");
            std::fs::copy(e.path(), copy.join("documents").join(e.file_name())).expect("copy");
        }
        let mut index: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&std::fs::read(fx.join("index.json")).expect("index"))
                .expect("json");
        let doc = index["https://pypi.org/pypi/mcp-server-fetch/2026.12.25/json"].clone();
        index.insert("https://pypi.org/pypi/mcp-server-fetch/json".into(), doc);
        std::fs::write(
            copy.join("index.json"),
            serde_json::to_string(&index).expect("json"),
        )
        .expect("index");
        i.recipe = Some("recipes/mcp-server-fetch/Canfile".into());
        match plan_item(&i, Some(&copy), &none, &targets) {
            Outcome::Planned { version, .. } => assert_eq!(version, "2026.12.25"),
            other => panic!("{other:?}"),
        }
    }
}
