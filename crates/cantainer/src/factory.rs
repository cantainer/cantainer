//! `cant factory` (hidden; design/CAN-FACTORY-OPS.md; 15.7): the Can Factory's steps, driven by
//! cantainer/cans's `factory.yml`. Discovery from the MCP Registry and the backlog, the queue
//! reconciled with cans's recipes, a small batch planned as a dry run, a report. The queue and
//! its rules are `cant_import::queue`; this is files and the network.

use std::path::{Path, PathBuf};

use cant_import::plan::{Overrides, RULESET_VERSION, RuntimeTable, TargetSet};
use cant_import::queue::{self, Discovery, Item, Outcome, Queue, Recipe, RunInputs};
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
        #[command(flatten)]
        inputs: InputArgs,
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
    /// The queue's report, Markdown (or the queue as JSON)
    Report {
        #[arg(long, value_name = "FILE")]
        queue: PathBuf,
        #[arg(long, default_value_t = MAX_BATCH)]
        limit: usize,
        #[arg(long)]
        today: String,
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
            q.reconcile(&ds, &recipes, &inputs, max_new)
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
        FactoryAction::Report {
            queue,
            limit,
            today,
        } => {
            queue::check_date(&today).map_err(|message| Failure { message, code: 2 })?;
            let q = load(&queue)?;
            out.push_str(&q.report(limit, &today));
            Ok(())
        }
    }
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
    let reference = match (&i.version, i.candidate_id.split_once("://")) {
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
