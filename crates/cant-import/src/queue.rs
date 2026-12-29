//! The Can Factory's queue (design/CAN-IMPORT.md §8; the second brief §10.3; 15.7): one item
//! per canonical package identity, with its sources, priority, state and the outcome of its
//! last plan. Kept as `factory/queue.json` in cantainer/cans and changed only by pull requests.
//!
//! Everything here is pure: reconciling takes the run's candidates, cans's recipes and an
//! explicit date (never the clock), and writes the same bytes for the same inputs. Planning is
//! the caller's (`cant factory run`), through a closure, so one item's failure is that item's
//! state, never the run's.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::plan::Code;

/// The queue file's schema.
pub const QUEUE_SCHEMA: u32 = 1;

/// Attempts after which a transient failure is `failed` for good.
pub const MAX_ATTEMPTS: u32 = 5;

/// The queue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Queue {
    pub schema_version: u32,
    /// Per source: where its next incremental discovery starts.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checkpoints: BTreeMap<String, Checkpoint>,
    /// Per source: what its last discovery found and left out, by kind.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sources: BTreeMap<String, SourceStats>,
    /// Sorted by `candidate_id`.
    #[serde(default)]
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// RFC 3339: the time the last complete discovery started.
    pub updated_since: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceStats {
    pub candidates: u32,
    /// Candidates not let into the queue: `unverified_namespace`, `over_cap` (see
    /// [`Queue::reconcile`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub held: BTreeMap<String, u32>,
    /// Entries left out, by why (`remote_only`, `registry_type:oci`, `deleted`, ...).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped: BTreeMap<String, u32>,
}

/// One package, by canonical identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    /// The canonical reference without a version (`npm://@scope/name`).
    pub candidate_id: String,
    /// The exact version a source names; none means the registry's latest, chosen when planned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Where it was found (`mcp-registry:NAME@VERSION`, `backlog:ID`), sorted.
    pub source_refs: Vec<String>,
    pub priority: Priority,
    /// Its rank in the backlog, when it is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<u32>,
    pub state: State,
    /// Transient failures in a row.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub attempts: u32,
    /// `YYYY-MM-DD`: when a `retry_scheduled` item is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_attempt: Option<String>,
    /// What the last plan depended on (see [`fingerprint`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// The last plan's reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reason_codes: Vec<Code>,
    /// The version the last plan was of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_version: Option<String>,
    /// Environment variables a catalog says it reads: evidence for proposals, never rights.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_env: Vec<String>,
    /// The last transient failure, or why it can't be planned at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// cans's recipe for it, when there is one (`recipes/NAME/Canfile`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
    /// The version that recipe is at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_version: Option<String>,
    /// The recipe name the factory drafted it as; its pull request's branch is
    /// `factory/recipe/NAME` (15.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<String>,
    /// That pull request, as the last sync saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<PullRecord>,
    /// How far its checks got (ADR §9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<Level>,
    /// Its upkeep (15.9): dates for the metrics, the last re-check, advisories, quarantine.
    #[serde(default, skip_serializing_if = "Upkeep::is_empty")]
    pub upkeep: Upkeep,
}

/// What the factory keeps about an item over time (15.9).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upkeep {
    /// The state it is in, and since when (`YYYY-MM-DD`), as [`Queue::stamp`] last saw it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<Since>,
    /// A published can's update: since when a newer version has been known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_since: Option<String>,
    /// When it was last planned (a published can is planned again weekly: [`RECHECK_DAYS`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<String>,
    /// A published can's known advisories, from its recipe's lock ([`Queue::advise`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisories: Option<Advisories>,
    /// Its published version is quarantined (`factory/quarantine.toml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine: Option<QuarantineRecord>,
}

impl Upkeep {
    fn is_empty(&self) -> bool {
        self == &Upkeep::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Since {
    pub state: State,
    pub date: String,
}

/// A published can's known advisories (OSV, `ci/osv.py --json --locks` in cans), summed up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisories {
    pub total: u32,
    /// With a fixed version known.
    pub fixable: u32,
    /// The worst severity OSV gives (`critical`, `high`, `moderate`, `low`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst: Option<String>,
    /// Critical or high advisories without a fixed version: quarantine candidates. Sorted ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub severe_unfixed: Vec<String>,
}

impl Advisories {
    /// With a fixed version known, or critical or high without one.
    pub fn notable(&self) -> bool {
        self.fixable > 0 || !self.severe_unfixed.is_empty()
    }
}

/// One advisory finding, as `ci/osv.py --json` writes it (other fields ignored).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Finding {
    /// The recipe's name.
    pub can: String,
    pub id: String,
    #[serde(default)]
    pub fixed: Vec<String>,
    #[serde(default)]
    pub severity: String,
}

/// A quarantined can, as the queue records it from `factory/quarantine.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRecord {
    pub reason: String,
    pub since: String,
}

/// One entry of `factory/quarantine.toml`: a person's decision, reviewed by pull request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineEntry {
    /// The recipe's name.
    pub name: String,
    /// The versions quarantined (a newer one publishes normally).
    pub versions: Vec<String>,
    pub reason: String,
    /// `YYYY-MM-DD`.
    pub since: String,
    /// Advisory ids it is for, if any.
    #[serde(default)]
    pub advisories: Vec<String>,
    /// A can to use instead, if any.
    #[serde(default)]
    pub instead: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineFile {
    #[serde(default)]
    can: Vec<QuarantineEntry>,
}

/// Reads `factory/quarantine.toml`: each entry a recipe in `recipes`, once, with versions, a
/// reason and a date.
pub fn parse_quarantine(text: &str, recipes: &[Recipe]) -> Result<Vec<QuarantineEntry>, String> {
    let f: QuarantineFile = toml::from_str(text).map_err(|e| e.message().to_string())?;
    let names: BTreeSet<&str> = recipes.iter().map(|r| recipe_name(&r.path)).collect();
    let mut seen = BTreeSet::new();
    for e in &f.can {
        let n = cap(&e.name, 80);
        if !names.contains(e.name.as_str()) {
            return Err(format!("`{n}` isn't a recipe"));
        }
        if !seen.insert(e.name.as_str()) {
            return Err(format!("`{n}` is listed twice"));
        }
        if e.versions.is_empty() || e.versions.iter().any(|v| v.trim().is_empty()) {
            return Err(format!("`{n}`: versions must name at least one version"));
        }
        if e.reason.trim().is_empty() {
            return Err(format!("`{n}`: a reason is required"));
        }
        check_date(&e.since).map_err(|why| format!("`{n}`: since: {why}"))?;
    }
    Ok(f.can)
}

/// A recipe's name from its path (`recipes/NAME/Canfile`).
pub fn recipe_name(path: &str) -> &str {
    path.strip_suffix("/Canfile")
        .unwrap_or(path)
        .rsplit('/')
        .next()
        .unwrap_or(path)
}

/// Days after which a published can is planned again: an update the catalogs don't list yet,
/// a deprecation, a yank.
pub const RECHECK_DAYS: i64 = 7;

/// Re-checks of published cans in one batch, at most, before new packages.
pub const RECHECKS_FIRST: usize = 2;

/// A factory recipe pull request, as the queue keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullRecord {
    pub number: u32,
    pub state: PullState,
    /// The checks that failed, by name, sorted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    /// Checks not finished.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pending: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullState {
    Open,
    Merged,
    Closed,
}

/// What a recipe pull request's checks showed, lowest first. A handshake isn't functional
/// coverage: without a `[[test.call]]` a server is at most `startup_tested`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Built for every target (the `can (NAME) / …` checks).
    Built,
    /// Every check passed, the test without a tool call.
    StartupTested,
    /// Every check passed (build, test with tool calls, licenses, scanners, rights), so a
    /// person may merge it.
    Qualified,
}

/// A check's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    /// Success, or skipped or neutral.
    Pass,
    Fail,
    Pending,
}

/// A factory recipe pull request, as `cant factory sync` reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pull {
    pub number: u32,
    /// `factory/recipe/NAME`.
    pub branch: String,
    pub state: PullState,
    pub checks: Vec<(String, CheckOutcome)>,
    /// Its Canfile has a `[[test.call]]`.
    pub test_calls: bool,
}

/// The branch of a factory recipe pull request.
pub const RECIPE_BRANCH: &str = "factory/recipe/";

/// The branch of a factory update pull request: an existing recipe at a newer version (15.9).
pub const UPDATE_BRANCH: &str = "factory/update/";

/// Factory recipe pull requests open at once, at most (each takes macOS runners).
pub const MAX_OPEN_PULLS: usize = 5;

/// What drafting an item gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drafted {
    /// Written and locked as recipe `NAME`: its pull request comes next.
    Ok(String),
    /// Another identity's recipe has the name.
    NameTaken(String),
    /// Written as recipe `NAME`, but a person must look first: the plan changed, the lock
    /// failed, or it found reasons (`DEPENDENCY_INSTALL_SCRIPT`). Not drafted again until its
    /// plan changes.
    Review {
        name: String,
        codes: Vec<Code>,
        note: String,
    },
    /// The network or a registry: drafted again on a later run.
    Transient(String),
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// P0-P4 from the backlog; P5 for what only a catalog lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Priority {
    P0,
    P1,
    P2,
    P3,
    P4,
    P5,
}

/// Where an item is. `planning` and `building` exist only during a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Known from a source, without a reference `cant import` can plan.
    Discovered,
    /// Waiting to be planned.
    Queued,
    /// Planned: the draft can go to `cant build --lock`.
    Ready,
    /// Drafted: its recipe pull request's checks are running (15.8).
    Testing,
    /// Its recipe pull request passed every check, tool calls included: a person may merge it.
    Qualified,
    /// Planned: a person must look first.
    ReviewRequired,
    /// Planned: this `cant` can't import it.
    Unsupported,
    /// Failed transiently [`MAX_ATTEMPTS`] times.
    Failed,
    /// Failed transiently; planned again from `next_attempt`.
    RetryScheduled,
    /// cans has a recipe at this version.
    Published,
    /// cans has a recipe at an older version.
    UpdateAvailable,
    /// No source lists it any more (kept for history).
    Stale,
    /// cans has a recipe at this version, and a person quarantined that version
    /// (`factory/quarantine.toml`): off Can Hub's index, kept for history (15.9).
    Quarantined,
}

impl State {
    /// A plan's outcome that only changes when what it depended on changes.
    fn settled(self) -> bool {
        matches!(
            self,
            State::Ready | State::ReviewRequired | State::Unsupported | State::Failed
        )
    }
}

/// Whether an item may move from `from` to `to`. Every move the factory makes is one of these.
pub fn allowed(from: State, to: State) -> bool {
    use State::*;
    if from == to {
        return true;
    }
    match to {
        // Reconciling: a recipe, a source gone, a new version or new rules.
        Published | UpdateAvailable | Stale | Quarantined => true,
        Queued => matches!(
            from,
            Discovered
                | Ready
                | ReviewRequired
                | Unsupported
                | Failed
                | Stale
                | Published
                | UpdateAvailable
                | Quarantined
        ),
        Discovered => matches!(from, Queued | Stale),
        // Planning, and (review) drafting or a pull request's checks.
        // A re-check of a published can may find an update (15.9).
        Ready => matches!(
            from,
            Queued | RetryScheduled | UpdateAvailable | Testing | Published | Quarantined
        ),
        Unsupported => matches!(
            from,
            Queued | RetryScheduled | UpdateAvailable | Published | Quarantined
        ),
        ReviewRequired => matches!(
            from,
            Queued | RetryScheduled | UpdateAvailable | Ready | Testing | Qualified
        ),
        // A recipe pull request: opened, its checks seen again.
        Testing => matches!(from, Ready | ReviewRequired | Qualified),
        Qualified => matches!(from, Testing | ReviewRequired),
        RetryScheduled => matches!(from, Queued | RetryScheduled | UpdateAvailable),
        Failed => matches!(from, RetryScheduled),
    }
}

impl Item {
    fn go(&mut self, to: State) -> Result<(), String> {
        if !allowed(self.state, to) {
            return Err(format!(
                "{}: {:?} can't become {:?}",
                self.candidate_id, self.state, to
            ));
        }
        self.state = to;
        Ok(())
    }

    /// What a can at its recipe's version is: `published`, or `quarantined` when a person
    /// quarantined that version.
    fn at_recipe(&self) -> State {
        if self.upkeep.quarantine.is_some() {
            State::Quarantined
        } else {
            State::Published
        }
    }

    /// A published can, an update aside: at its recipe's version, whatever its state.
    fn current(&self) -> bool {
        matches!(self.state, State::Published | State::Quarantined)
    }

    /// An update that may fix something: of a quarantined can, or one with an advisory that
    /// has a fixed version or is critical or high. Advisories without either (Debian's
    /// unfixed base-package CVEs, the same in most cans) don't count: no update fixes them.
    fn remedial(&self) -> bool {
        self.upkeep.quarantine.is_some()
            || self
                .upkeep
                .advisories
                .as_ref()
                .is_some_and(Advisories::notable)
    }

    /// Due for a re-check on `today`: published and not planned for [`RECHECK_DAYS`].
    fn recheck_due(&self, today: &str) -> bool {
        self.current()
            && self
                .upkeep
                .checked
                .as_deref()
                .is_none_or(|d| add_days(d, RECHECK_DAYS).is_ok_and(|due| due.as_str() <= today))
    }
}

/// One source's discovery: what `cant factory discover` writes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// `mcp-registry` or `backlog`.
    pub source: String,
    pub candidates: Vec<Candidate>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped: BTreeMap<String, u32>,
    /// Where the next incremental discovery starts, when this one read every page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
    /// Only what changed since the last checkpoint: what it doesn't list is unchanged, not gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub incremental: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// The canonical reference without a version; for a [`Candidate::why_not`] one, the
    /// source's own id.
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub source_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<Priority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Why no reference could be made (the backlog names no package `cant import` reads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why_not: Option<String>,
    /// The catalog's namespace is its publisher's own (MCP Registry: `io.github.OWNER/...`
    /// with its repository under github.com/OWNER).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verified: bool,
}

/// A cans recipe's package: its identity and version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipe {
    pub path: String,
    pub id: String,
    pub version: String,
}

/// What a plan depends on besides the item: the same for every item of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunInputs {
    pub targets: Vec<String>,
    pub generator: String,
    pub ruleset: u32,
    pub overrides_sha256: String,
    pub runtime_table: String,
}

/// The fingerprint of an item's next plan: its identity, version and sources and the run's
/// inputs. A settled outcome with the same fingerprint isn't planned again.
pub fn fingerprint(item: &Item, inputs: &RunInputs) -> String {
    let key = serde_json::json!({
        "id": item.candidate_id,
        "version": item.version,
        "sources": item.source_refs,
        "inputs": inputs,
    });
    format!("sha256:{}", crate::sha256_hex(key.to_string().as_bytes()))
}

/// Versions compared as the factory sees them: a GitHub tag's `v` aside (`v2.4.2` is `2.4.2`).
fn same_version(a: &str, b: &str) -> bool {
    let bare = |s: &str| s.strip_prefix('v').unwrap_or(s).to_string();
    bare(a) == bare(b)
}

/// Whether version `a` of the package `id` is newer than `b`, by its ecosystem's rules: npm's
/// semver, PyPI's PEP 440, a GitHub tag as semver with its `v` aside. `None` when either
/// doesn't parse.
pub fn newer(id: &str, a: &str, b: &str) -> Option<bool> {
    let bare = |s: &str| s.strip_prefix('v').unwrap_or(s).to_string();
    match id.split_once("://").map(|(scheme, _)| scheme) {
        Some("pypi") => {
            let (a, b) = (
                a.parse::<pep440_rs::Version>().ok()?,
                b.parse::<pep440_rs::Version>().ok()?,
            );
            Some(a > b)
        }
        Some("npm" | "github") => {
            let (a, b) = (
                nodejs_semver::Version::parse(bare(a)).ok()?,
                nodejs_semver::Version::parse(bare(b)).ok()?,
            );
            Some(a > b)
        }
        _ => None,
    }
}

/// Whether `v` is ahead of the recipe's version `recipe`: newer, or not the same and not
/// comparable (a person then sees it). Never a lower version: catalogs lag the package index.
fn ahead(id: &str, v: &str, recipe: &str) -> bool {
    !same_version(v, recipe) && newer(id, v, recipe) != Some(false)
}

/// Two source refs for one entry of one source, whatever its version
/// (`mcp-registry:NAME@1.0` and `mcp-registry:NAME@1.1`).
fn same_source(a: &str, b: &str) -> bool {
    let entry = |s: &str| s.rsplit_once('@').map_or(s, |(e, _)| e).to_string();
    entry(a) == entry(b)
}

impl Queue {
    /// An empty queue.
    pub fn new() -> Queue {
        Queue {
            schema_version: QUEUE_SCHEMA,
            ..Queue::default()
        }
    }

    /// Reads a queue file. Unknown fields, another schema or unsorted items are refused.
    pub fn from_json(bytes: &[u8]) -> Result<Queue, String> {
        let q: Queue = serde_json::from_slice(bytes).map_err(|e| format!("queue: {e}"))?;
        if q.schema_version != QUEUE_SCHEMA {
            return Err(format!(
                "queue: schema_version {} is not supported (this reads {QUEUE_SCHEMA})",
                q.schema_version
            ));
        }
        let ids: Vec<&str> = q.items.iter().map(|i| i.candidate_id.as_str()).collect();
        if ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err("queue: items must be sorted by candidate_id, each once".into());
        }
        Ok(q)
    }

    /// The file: sorted, two-space indented, a final newline. The same queue, the same bytes.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("a queue serialises");
        s.push('\n');
        s
    }

    fn item_mut(&mut self, id: &str) -> Option<&mut Item> {
        self.items.iter_mut().find(|i| i.candidate_id == id)
    }

    /// Merges this run's discoveries and cans's recipes into the queue:
    /// - a new identity is `queued` (`discovered` when no reference could be made);
    /// - sources, priority, rank and declared env are replaced by this run's;
    /// - a recipe makes it `published` (`update_available` at another version);
    /// - a settled plan whose fingerprint changed (a new version, new rules or overrides) is
    ///   `queued` again;
    /// - an identity no source lists any more is `stale`.
    ///
    /// A new identity that only a catalog lists, with no backlog entry or recipe, is let in only
    /// when its namespace is verified ([`Candidate::verified`]), at most `max_new` of them a
    /// run (by id); the rest are counted as held, and may come in on a later run.
    ///
    /// Every source of the queue must be among `discoveries`, or its items would go stale. An
    /// [`Discovery::incremental`] one lists only what changed: its other items keep their state
    /// and their refs from it, and only a full discovery makes them stale.
    ///
    /// A recipe whose version `quarantine` lists is `quarantined` instead of `published`; taken
    /// off the list, or at another version, it is published (or an update) again.
    pub fn reconcile(
        &mut self,
        discoveries: &[Discovery],
        recipes: &[Recipe],
        quarantine: &[QuarantineEntry],
        inputs: &RunInputs,
        max_new: usize,
    ) -> Result<(), String> {
        let mut found: BTreeMap<String, Vec<&Candidate>> = BTreeMap::new();
        // The ref prefixes of incremental sources (`mcp-registry:`).
        let partial: Vec<String> = discoveries
            .iter()
            .filter(|d| d.incremental)
            .map(|d| format!("{}:", d.source))
            .collect();
        let from_partial = |r: &str| partial.iter().any(|p| r.starts_with(p.as_str()));
        for d in discoveries {
            for c in &d.candidates {
                found.entry(c.id.clone()).or_default().push(c);
            }
            // An incremental read's counts are of what changed; a full read's replace them.
            if !d.incremental || !self.sources.contains_key(&d.source) {
                self.sources.insert(
                    d.source.clone(),
                    SourceStats {
                        candidates: u32::try_from(d.candidates.len()).unwrap_or(u32::MAX),
                        held: BTreeMap::new(),
                        skipped: d.skipped.clone(),
                    },
                );
            }
            if let Some(since) = &d.checkpoint {
                self.checkpoints.insert(
                    d.source.clone(),
                    Checkpoint {
                        updated_since: since.clone(),
                    },
                );
            }
        }
        let recipes: BTreeMap<&str, &Recipe> = recipes.iter().map(|r| (r.id.as_str(), r)).collect();

        // Who may come in: what the backlog lists or cans has, then verified catalog entries.
        let known: BTreeSet<String> = self.items.iter().map(|i| i.candidate_id.clone()).collect();
        let mut admitted_new = 0usize;
        // New catalog-only identities come in only on a full read, so the queue grows by at
        // most `max_new` a full read, not a run (maintainer, 2026-12-28).
        let registry_full = discoveries
            .iter()
            .any(|d| d.source == "mcp-registry" && !d.incremental);
        let mut held: Vec<(String, &str)> = Vec::new();
        found.retain(|id, cs| {
            let matched = known.contains(id)
                || recipes.contains_key(id.as_str())
                || cs
                    .iter()
                    .any(|c| !c.source_ref.starts_with("mcp-registry:"));
            if matched {
                return true;
            }
            let why = if !cs.iter().any(|c| c.verified) {
                "unverified_namespace"
            } else if !registry_full {
                "next_full_read"
            } else if admitted_new >= max_new {
                "over_cap"
            } else {
                admitted_new += 1;
                return true;
            };
            held.push((id.clone(), why));
            false
        });
        if let Some(stats) = self.sources.get_mut("mcp-registry") {
            if registry_full {
                for (_, why) in &held {
                    *stats.held.entry((*why).to_string()).or_default() += 1;
                }
            } else {
                // The full read's counts stay; this run says only how many wait for the next.
                let waiting = held.iter().filter(|(_, w)| *w == "next_full_read").count();
                stats.held.remove("next_full_read");
                if waiting > 0 {
                    stats.held.insert(
                        "next_full_read".into(),
                        u32::try_from(waiting).unwrap_or(u32::MAX),
                    );
                }
            }
        }
        let held_ids: BTreeSet<String> = held.into_iter().map(|(id, _)| id).collect();

        for (id, mut cs) in found {
            cs.sort();
            let why_not = cs.iter().find_map(|c| c.why_not.clone());
            let earlier = self.items.iter().find(|i| i.candidate_id == id);
            // An incremental source's earlier refs stay: it lists only what changed. So do the
            // version and env names they gave, unless this run's sources give a version.
            let kept: Vec<String> = earlier
                .map(|i| {
                    i.source_refs
                        .iter()
                        .filter(|r| {
                            from_partial(r) && !cs.iter().any(|c| same_source(&c.source_ref, r))
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let version = cs.iter().find_map(|c| c.version.clone()).or_else(|| {
                earlier
                    .filter(|_| !kept.is_empty())
                    .and_then(|i| i.version.clone())
            });
            let kept_env: Vec<String> = earlier
                .filter(|_| !kept.is_empty())
                .map(|i| i.declared_env.clone())
                .unwrap_or_default();
            let refs: Vec<String> = cs
                .iter()
                .map(|c| c.source_ref.clone())
                .chain(kept)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let priority = cs
                .iter()
                .filter_map(|c| c.priority)
                .min()
                .unwrap_or(Priority::P5);
            let rank = cs.iter().filter_map(|c| c.rank).min();
            let env: Vec<String> = cs
                .iter()
                .flat_map(|c| c.env.iter().cloned())
                .chain(kept_env)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let fresh = if why_not.is_some() {
                State::Discovered
            } else {
                State::Queued
            };
            if self.item_mut(&id).is_none() {
                self.items.push(Item {
                    candidate_id: id.clone(),
                    version: None,
                    source_refs: Vec::new(),
                    priority,
                    rank,
                    state: fresh,
                    attempts: 0,
                    next_attempt: None,
                    fingerprint: None,
                    reason_codes: Vec::new(),
                    planned_version: None,
                    declared_env: Vec::new(),
                    note: None,
                    recipe: None,
                    published_version: None,
                    draft: None,
                    pr: None,
                    level: None,
                    upkeep: Upkeep::default(),
                });
            }
            let item = self.item_mut(&id).expect("added");
            item.version = version;
            item.source_refs = refs;
            item.priority = priority;
            item.rank = rank;
            item.declared_env = env;
            if let Some(why) = why_not {
                item.note = Some(why);
                item.go(State::Discovered)?;
                continue;
            }
            if item.state == State::Stale || item.state == State::Discovered {
                item.note = None;
                item.go(State::Queued)?;
            }
            match recipes.get(id.as_str()) {
                Some(r) => {
                    item.recipe = Some(r.path.clone());
                    item.published_version = Some(r.version.clone());
                    item.upkeep.quarantine = quarantine
                        .iter()
                        .find(|q| {
                            q.name == recipe_name(&r.path)
                                && q.versions.iter().any(|v| same_version(v, &r.version))
                        })
                        .map(|q| QuarantineRecord {
                            reason: cap(&q.reason, 300),
                            since: q.since.clone(),
                        });
                    // An update is a version ahead of the recipe's: the catalog's, or one the
                    // index gave when planned (a merged update makes the recipe catch up).
                    let current = !item
                        .version
                        .iter()
                        .chain(&item.planned_version)
                        .any(|v| ahead(&id, v, &r.version));
                    if current {
                        item.go(item.at_recipe())?;
                    } else if item.current() || item.state == State::Queued {
                        // An update to plan; one already planned or retrying keeps its state.
                        item.go(State::UpdateAvailable)?;
                    }
                }
                None => {
                    item.recipe = None;
                    item.published_version = None;
                    item.upkeep.quarantine = None;
                    item.upkeep.advisories = None;
                    if item.current() || item.state == State::UpdateAvailable {
                        item.go(State::Queued)?;
                    }
                }
            }
            if item.state.settled()
                && item.fingerprint.as_deref() != Some(&fingerprint(item, inputs))
            {
                item.attempts = 0;
                item.next_attempt = None;
                item.go(State::Queued)?;
            }
        }
        let listed: BTreeSet<String> = discoveries
            .iter()
            .flat_map(|d| d.candidates.iter().map(|c| c.id.clone()))
            .filter(|id| !held_ids.contains(id))
            .collect();
        for item in &mut self.items {
            let unchanged = item.source_refs.iter().any(|r| from_partial(r));
            if !listed.contains(&item.candidate_id) && !unchanged {
                item.go(State::Stale)?;
            }
        }
        self.items
            .sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
        Ok(())
    }

    /// The next batch, at most `limit`:
    /// - updates (those of quarantined cans or cans with advisories first);
    /// - up to [`RECHECKS_FIRST`] published cans not planned for [`RECHECK_DAYS`], the longest
    ///   unchecked first (an update the catalogs don't list yet, a deprecation, a yank);
    /// - queued and due retry-scheduled items by priority (P0-P5 and rank, then id);
    /// - then more re-checks, if there's room.
    pub fn next(&self, limit: usize, today: &str) -> Vec<String> {
        let due = |i: &Item| i.next_attempt.as_deref().is_none_or(|d| d <= today);
        let mut updates: Vec<&Item> = self
            .items
            .iter()
            .filter(|i| i.state == State::UpdateAvailable)
            .collect();
        updates.sort_by_key(|i| {
            (
                !i.remedial(),
                i.priority,
                i.rank.unwrap_or(u32::MAX),
                i.candidate_id.clone(),
            )
        });
        let mut rechecks: Vec<&Item> = self.items.iter().filter(|i| i.recheck_due(today)).collect();
        rechecks.sort_by_key(|i| (i.upkeep.checked.clone(), i.candidate_id.clone()));
        let mut fresh: Vec<&Item> = self
            .items
            .iter()
            .filter(|i| i.state == State::Queued || (i.state == State::RetryScheduled && due(i)))
            .collect();
        fresh.sort_by_key(|i| {
            (
                i.priority,
                i.rank.unwrap_or(u32::MAX),
                i.candidate_id.clone(),
            )
        });
        let first = rechecks.len().min(RECHECKS_FIRST);
        let (early, late) = rechecks.split_at(first);
        updates
            .into_iter()
            .chain(early.iter().copied())
            .chain(fresh)
            .chain(late.iter().copied())
            .take(limit)
            .map(|i| i.candidate_id.clone())
            .collect()
    }

    /// Plans the next batch with `planner`, saving the queue after each item, so a run that
    /// stops resumes where it stopped. An item the planner can't plan for a transient reason
    /// is retried later (backoff `2^attempts` days), up to [`MAX_ATTEMPTS`].
    pub fn run(
        &mut self,
        limit: usize,
        today: &str,
        inputs: &RunInputs,
        planner: &mut dyn FnMut(&Item) -> Outcome,
        save: &mut dyn FnMut(&Queue) -> Result<(), String>,
    ) -> Result<Vec<String>, String> {
        let batch = self.next(limit, today);
        for id in &batch {
            let item = self.item_mut(id).expect("in the queue").clone();
            let outcome = planner(&item);
            let fp = fingerprint(&item, inputs);
            let item = self.item_mut(id).expect("in the queue");
            let recheck = item.current();
            match outcome {
                Outcome::Planned {
                    status,
                    version,
                    reasons,
                } => {
                    let published = item.published_version.clone();
                    item.upkeep.checked = Some(today.to_string());
                    item.go(match (status, published) {
                        // An update: the index's version, never one at or below the recipe's.
                        // The recipe settled what a new package's reasons ask (its license,
                        // its rights); the update's own checks are the recipe's (15.9).
                        (_, Some(p)) if !ahead(id, &version, &p) => item.at_recipe(),
                        (crate::plan::Status::Unsupported, _) => State::Unsupported,
                        (_, Some(_)) => State::Ready,
                        (crate::plan::Status::ReadyForLock, None) => State::Ready,
                        (crate::plan::Status::NeedsReview, None) => State::ReviewRequired,
                    })?;
                    item.planned_version = Some(version);
                    item.reason_codes = reasons;
                    item.fingerprint = Some(fp);
                    item.attempts = 0;
                    item.next_attempt = None;
                    item.note = None;
                }
                // A re-check that failed: the can stays as it is, checked again in a week.
                Outcome::Transient(why) if recheck => {
                    item.upkeep.checked = Some(today.to_string());
                    item.note = Some(cap(&why, 300));
                }
                Outcome::Transient(why) => {
                    item.attempts += 1;
                    item.note = Some(cap(&why, 300));
                    if item.attempts >= MAX_ATTEMPTS {
                        if item.state != State::RetryScheduled {
                            item.go(State::RetryScheduled)?;
                        }
                        item.next_attempt = None;
                        item.fingerprint = Some(fp);
                        item.go(State::Failed)?;
                    } else {
                        item.go(State::RetryScheduled)?;
                        item.next_attempt = Some(add_days(today, 1 << item.attempts)?);
                    }
                }
            }
            save(self)?;
        }
        Ok(batch)
    }

    /// The items to draft as pull requests: `ready` and without a pull request open, updates of
    /// existing recipes first, then new ones, by priority; at most `limit`, and at most
    /// [`MAX_OPEN_PULLS`] open in all.
    pub fn drafts(&self, limit: usize) -> Vec<String> {
        let open = self
            .items
            .iter()
            .filter(|i| i.pr.as_ref().is_some_and(|p| p.state == PullState::Open))
            .count();
        let mut eligible: Vec<&Item> = self
            .items
            .iter()
            .filter(|i| {
                i.state == State::Ready
                    && !i.pr.as_ref().is_some_and(|p| p.state == PullState::Open)
            })
            .collect();
        eligible.sort_by_key(|i| {
            (
                i.recipe.is_none(),
                !i.remedial(),
                i.priority,
                i.rank.unwrap_or(u32::MAX),
                i.candidate_id.clone(),
            )
        });
        eligible
            .into_iter()
            .take(limit.min(MAX_OPEN_PULLS.saturating_sub(open)))
            .map(|i| i.candidate_id.clone())
            .collect()
    }

    /// Records what drafting `id` gave: `testing` once written (its pull request comes next),
    /// `review_required` for a name another recipe has or reasons the lock found; a transient
    /// failure leaves it `ready`, to be drafted again.
    pub fn drafted(&mut self, id: &str, result: Drafted) -> Result<(), String> {
        let item = self
            .item_mut(id)
            .ok_or_else(|| format!("{id} is not in the queue"))?;
        match result {
            Drafted::Ok(name) => {
                item.go(State::Testing)?;
                item.draft = Some(name);
                item.pr = None;
                item.level = None;
                item.note = None;
            }
            Drafted::NameTaken(name) => {
                item.go(State::ReviewRequired)?;
                item.note = Some(format!("name_taken: recipes/{name} is another package's"));
            }
            Drafted::Review { name, codes, note } => {
                item.go(State::ReviewRequired)?;
                item.draft = Some(name);
                for c in codes {
                    if !item.reason_codes.contains(&c) {
                        item.reason_codes.push(c);
                    }
                }
                item.reason_codes.sort();
                item.note = Some(cap(&note, 300));
            }
            Drafted::Transient(why) => {
                item.note = Some(cap(&why, 300));
            }
        }
        Ok(())
    }

    /// Records that a draft failed a check made before its pull request (15.9: the build, the
    /// licenses, the start-up): the item drafted as `name`, without a pull request yet, becomes
    /// `review_required` with the check named, and isn't drafted again until its plan changes.
    pub fn held(&mut self, name: &str, check: &str, detail: &str) -> Result<String, String> {
        let item = self
            .items
            .iter_mut()
            .find(|i| {
                i.draft.as_deref() == Some(name) && i.state == State::Testing && i.pr.is_none()
            })
            .ok_or_else(|| format!("no draft `{name}` waits for its pull request"))?;
        item.go(State::ReviewRequired)?;
        item.level = None;
        item.note = Some(cap(&format!("precheck_failed: {check}: {detail}"), 300));
        Ok(item.candidate_id.clone())
    }

    /// Takes in the factory's recipe pull requests (see [`Pull`]), matched to items by their
    /// draft's branch, the newest per name:
    /// - open with a failed check: `review_required`, the checks named (the level `built` when
    ///   every build passed);
    /// - open with checks running: `testing`;
    /// - open, every check passed: `qualified` with a tool call in its test, otherwise
    ///   `review_required` at `startup_tested` (a person adds one);
    /// - closed unmerged: `review_required` (not drafted again until its plan changes);
    /// - merged: left to [`Queue::reconcile`], whose recipe makes it `published`.
    ///
    /// A `testing` item whose pull request was never opened is `ready` again.
    pub fn sync(&mut self, pulls: &[Pull]) -> Result<(), String> {
        let mut newest: BTreeMap<&str, &Pull> = BTreeMap::new();
        for p in pulls {
            let Some(name) = p
                .branch
                .strip_prefix(RECIPE_BRANCH)
                .or_else(|| p.branch.strip_prefix(UPDATE_BRANCH))
            else {
                continue;
            };
            if newest.get(name).is_none_or(|q| q.number < p.number) {
                newest.insert(name, p);
            }
        }
        for item in &mut self.items {
            let Some(name) = item.draft.as_deref() else {
                continue;
            };
            let Some(p) = newest.get(name) else {
                if item.state == State::Testing {
                    item.go(State::Ready)?;
                    item.note = Some("its pull request wasn't opened: drafted again".into());
                }
                continue;
            };
            let mut failed: Vec<String> = p
                .checks
                .iter()
                .filter(|(_, o)| *o == CheckOutcome::Fail)
                .map(|(n, _)| cap(n, 120))
                .collect();
            failed.sort();
            failed.dedup();
            let pending = p
                .checks
                .iter()
                .filter(|(_, o)| *o == CheckOutcome::Pending)
                .count();
            let builds: Vec<&CheckOutcome> = p
                .checks
                .iter()
                .filter(|(n, _)| n.starts_with(&format!("can ({name}) / ")))
                .map(|(_, o)| o)
                .collect();
            let built = !builds.is_empty() && builds.iter().all(|o| **o == CheckOutcome::Pass);
            item.pr = Some(PullRecord {
                number: p.number,
                state: p.state,
                failed: failed.clone(),
                pending: u32::try_from(pending).unwrap_or(u32::MAX),
            });
            match p.state {
                PullState::Merged => {}
                PullState::Closed => {
                    if !item.current() {
                        item.go(State::ReviewRequired)?;
                        item.note = Some(format!("pr_closed: #{} was closed unmerged", p.number));
                    }
                }
                PullState::Open if !failed.is_empty() => {
                    item.level = built.then_some(Level::Built);
                    item.go(State::ReviewRequired)?;
                    item.note = Some(format!("checks_failed: #{}", p.number));
                }
                PullState::Open if pending > 0 || p.checks.is_empty() => {
                    item.level = built.then_some(Level::Built);
                    item.go(State::Testing)?;
                    item.note = None;
                }
                PullState::Open if p.test_calls => {
                    item.level = Some(Level::Qualified);
                    item.go(State::Qualified)?;
                    item.note = None;
                }
                PullState::Open => {
                    item.level = Some(Level::StartupTested);
                    item.go(State::ReviewRequired)?;
                    item.note = Some(format!(
                        "needs_test_call: #{} passed without a tool call",
                        p.number
                    ));
                }
            }
        }
        Ok(())
    }

    /// The published cans' quarantine, advisories and quarantine candidates, for the report.
    fn upkeep_report(&self, recipes: &[&Item]) -> String {
        let name_of = |i: &Item| recipe_name(i.recipe.as_deref().unwrap_or("")).to_string();
        let mut s = String::new();
        let quarantined: Vec<String> = recipes
            .iter()
            .filter_map(|i| {
                let q = i.upkeep.quarantine.as_ref()?;
                Some(format!(
                    "`{}` {}: {} (since {})",
                    name_of(i),
                    i.published_version.as_deref().unwrap_or("?"),
                    q.reason.replace('|', "/"),
                    q.since
                ))
            })
            .collect();
        if !quarantined.is_empty() {
            s += &format!(
                "\n**Quarantined:** {}: {}\n",
                quarantined.len(),
                quarantined.join("; ")
            );
        }
        let advised: Vec<String> = recipes
            .iter()
            .filter_map(|i| {
                let a = i.upkeep.advisories.as_ref().filter(|a| a.notable())?;
                let fix = if i.current() || i.state == State::Stale {
                    ""
                } else {
                    ", an update in progress"
                };
                Some(format!(
                    "`{}` {} ({} with a fix{}{})",
                    name_of(i),
                    a.total,
                    a.fixable,
                    a.worst
                        .as_ref()
                        .map(|w| format!(", worst {w}"))
                        .unwrap_or_default(),
                    fix
                ))
            })
            .collect();
        if !advised.is_empty() {
            s += &format!(
                "\n**Published cans with known advisories:** {}: {}\n",
                advised.len(),
                advised.join(", ")
            );
        }
        let quiet: Vec<u32> = recipes
            .iter()
            .filter_map(|i| i.upkeep.advisories.as_ref().filter(|a| !a.notable()))
            .map(|a| a.total)
            .collect();
        if !quiet.is_empty() {
            s += &format!(
                "\n**Advisories without a fixed version or a severity:** {} can{}, {} to {} each (base packages' unfixed CVEs, mostly: no update fixes them)\n",
                quiet.len(),
                if quiet.len() == 1 { "" } else { "s" },
                quiet.iter().min().expect("one at least"),
                quiet.iter().max().expect("one at least")
            );
        }
        // Signals a person weighs; nothing is quarantined by the factory.
        let mut candidates = Vec::new();
        for i in recipes.iter().filter(|i| i.upkeep.quarantine.is_none()) {
            let mut why = Vec::new();
            if let Some(a) = i
                .upkeep
                .advisories
                .as_ref()
                .filter(|a| !a.severe_unfixed.is_empty())
            {
                why.push(format!(
                    "critical or high without a fix: {}",
                    a.severe_unfixed.join(", ")
                ));
            }
            let latest = i.planned_version.as_deref().unwrap_or("?");
            if i.reason_codes.contains(&Code::Deprecated) {
                why.push(format!("{latest} is deprecated upstream"));
            }
            if i.reason_codes.contains(&Code::VersionYanked) {
                why.push(format!("{latest} is yanked upstream"));
            }
            if i.state == State::Stale {
                why.push("no source lists it any more".into());
            }
            if !why.is_empty() {
                candidates.push(format!("`{}`: {}", name_of(i), why.join("; ")));
            }
        }
        if !candidates.is_empty() {
            s += &format!(
                "\n**Quarantine candidates** (a person decides, in `factory/quarantine.toml`): {}\n",
                candidates.join("; ")
            );
        }
        s
    }

    /// Takes in the published cans' known advisories (`ci/osv.py --json --locks` on cans's
    /// recipes; findings by recipe name). A can with none has its record cleared.
    pub fn advise(&mut self, findings: &[Finding]) {
        let mut by_can: BTreeMap<&str, BTreeMap<&str, &Finding>> = BTreeMap::new();
        for f in findings {
            // One advisory once per can, whichever package it was found in.
            let e = by_can.entry(f.can.as_str()).or_default();
            let keep = e.get(f.id.as_str()).is_none_or(|g| g.fixed.is_empty());
            if keep {
                e.insert(f.id.as_str(), f);
            }
        }
        let rank = |s: &str| match s {
            "critical" => 4,
            "high" => 3,
            "moderate" | "medium" => 2,
            "low" => 1,
            _ => 0,
        };
        for item in &mut self.items {
            let Some(name) = item.recipe.as_deref().map(recipe_name) else {
                continue;
            };
            item.upkeep.advisories = by_can.get(name).map(|found| {
                let severe = |f: &&&Finding| rank(&f.severity.to_ascii_lowercase()) >= 3;
                Advisories {
                    total: u32::try_from(found.len()).unwrap_or(u32::MAX),
                    fixable: u32::try_from(found.values().filter(|f| !f.fixed.is_empty()).count())
                        .unwrap_or(u32::MAX),
                    worst: found
                        .values()
                        .map(|f| f.severity.to_ascii_lowercase())
                        .filter(|s| rank(s) > 0)
                        .max_by_key(|s| rank(s)),
                    severe_unfixed: found
                        .values()
                        .filter(severe)
                        .filter(|f| f.fixed.is_empty())
                        .map(|f| cap(&f.id, 80))
                        .collect(),
                }
            });
        }
    }

    /// Records, as of `today`, since when each item has been in its state and since when a
    /// published can's update has been known. Run once a day after the day's moves
    /// (`cant factory metrics`).
    pub fn stamp(&mut self, today: &str) {
        for item in &mut self.items {
            if item
                .upkeep
                .since
                .as_ref()
                .is_none_or(|s| s.state != item.state)
            {
                item.upkeep.since = Some(Since {
                    state: item.state,
                    date: today.to_string(),
                });
            }
            let updating = item.recipe.is_some() && !item.current() && item.state != State::Stale;
            if !updating {
                item.upkeep.update_since = None;
            } else if item.upkeep.update_since.is_none() {
                item.upkeep.update_since = Some(today.to_string());
            }
        }
    }

    /// A report for a person: counts by state and by what each source left out, the next
    /// batch, and the items of each reason code. Markdown.
    pub fn report(&self, limit: usize, today: &str) -> String {
        let mut by_state: BTreeMap<State, u32> = BTreeMap::new();
        let mut by_code: BTreeMap<Code, Vec<&str>> = BTreeMap::new();
        for i in &self.items {
            *by_state.entry(i.state).or_default() += 1;
            for c in &i.reason_codes {
                by_code.entry(*c).or_default().push(&i.candidate_id);
            }
        }
        let mut s = format!("## Can Factory queue: {} items\n\n", self.items.len());
        s += "| State | Items |\n|---|---|\n";
        for (state, n) in &by_state {
            s += &format!("| {} | {n} |\n", name(state));
        }
        // Every recipe is a published can, whatever its item's state: an update in progress
        // doesn't unpublish it.
        let recipes: Vec<&Item> = self.items.iter().filter(|i| i.recipe.is_some()).collect();
        let updating: Vec<String> = recipes
            .iter()
            .filter(|i| !i.current() && i.state != State::Stale)
            .map(|i| {
                format!(
                    "`{}` {} -> {}: {}",
                    i.candidate_id,
                    i.published_version.as_deref().unwrap_or("?"),
                    i.planned_version
                        .as_deref()
                        .or(i.version.as_deref())
                        .unwrap_or("?"),
                    name(&i.state)
                )
            })
            .collect();
        s += &format!("\n**Published cans:** {}", recipes.len());
        if !updating.is_empty() {
            s += &format!(
                "; {} with an update in progress: {}",
                updating.len(),
                updating.join(", ")
            );
        }
        s += "\n";
        s += &self.upkeep_report(&recipes);
        for (source, stats) in &self.sources {
            s += &format!("\n**{source}:** {} candidates", stats.candidates);
            if !stats.skipped.is_empty() {
                let left: Vec<String> = stats
                    .skipped
                    .iter()
                    .map(|(k, n)| format!("{k} {n}"))
                    .collect();
                s += &format!("; left out: {}", left.join(", "));
            }
            if !stats.held.is_empty() {
                let held: Vec<String> =
                    stats.held.iter().map(|(k, n)| format!("{k} {n}")).collect();
                s += &format!("; held: {}", held.join(", "));
            }
            s += "\n";
        }
        let next = self.next(limit, today);
        s += &format!("\n**Next {}:** ", next.len());
        s += &if next.is_empty() {
            "nothing to plan".to_string()
        } else {
            next.iter()
                .map(|i| format!("`{i}`"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        s += "\n";
        // The recipe pull requests and what their checks showed: the review burden.
        let pulls: Vec<&Item> = self
            .items
            .iter()
            .filter(|i| i.pr.as_ref().is_some_and(|p| p.state == PullState::Open))
            .collect();
        if !pulls.is_empty() {
            s += &format!("\n**Recipe pull requests open:** {}\n\n", pulls.len());
            s += "| Pull request | Package | State | Level | Failed checks |\n|---|---|---|---|---|\n";
            for i in pulls {
                let p = i.pr.as_ref().expect("filtered");
                s += &format!(
                    "| #{} | `{}` | {} | {} | {} |\n",
                    p.number,
                    i.candidate_id,
                    name(&i.state),
                    i.level.map_or("-".to_string(), |l| name(&l)),
                    if p.failed.is_empty() {
                        "-".to_string()
                    } else {
                        p.failed
                            .iter()
                            .map(|c| format!("`{}`", c.replace('|', "/").replace('`', "'")))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                );
            }
        }
        let drafts = self.drafts(limit);
        if !drafts.is_empty() {
            s += &format!(
                "\n**Next drafts:** {}\n",
                drafts
                    .iter()
                    .map(|i| format!("`{i}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for (code, items) in &by_code {
            s += &format!(
                "\n**{}** ({}): {}\n",
                name(code),
                items.len(),
                items
                    .iter()
                    .map(|i| format!("`{i}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        s
    }
}

/// What planning one item gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Planned {
        status: crate::plan::Status,
        version: String,
        reasons: Vec<Code>,
    },
    /// The network, a registry's error, a rate limit: worth another try later.
    Transient(String),
}

/// A value's JSON spelling (`review_required`, `ENTRYPOINT_AMBIGUOUS`).
fn name(v: &impl Serialize) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// At most `max` bytes of one line (on a character boundary).
pub fn cap(s: &str, max: usize) -> String {
    let line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let mut end = line.len().min(max);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].trim().to_string()
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (the proleptic Gregorian calendar).
fn days(date: &str) -> Result<i64, String> {
    let bad = || format!("`{date}` is not a YYYY-MM-DD date");
    let parts: Vec<&str> = date.split('-').collect();
    let [y, m, d] = parts[..] else {
        return Err(bad());
    };
    let num = |s: &str, len: usize| {
        (s.len() == len && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse::<i64>().ok())
            .flatten()
    };
    let (Some(y), Some(m), Some(d)) = (num(y, 4), num(m, 2), num(d, 2)) else {
        return Err(bad());
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let out = era * 146_097 + doe - 719_468;
    // A date like 2026-02-31 doesn't round-trip.
    (civil(out) == date).then_some(out).ok_or_else(bad)
}

/// The `YYYY-MM-DD` of days since 1970-01-01.
fn civil(z: i64) -> String {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `date` plus `n` days.
pub fn add_days(date: &str, n: i64) -> Result<String, String> {
    Ok(civil(days(date)? + n))
}

/// Days from `from` to `to` (negative when `to` is earlier).
pub fn days_between(from: &str, to: &str) -> Result<i64, String> {
    Ok(days(to)? - days(from)?)
}

/// Checks a `YYYY-MM-DD` date.
pub fn check_date(date: &str) -> Result<(), String> {
    days(date).map(|_| ())
}

/// A cans Canfile's package: `npm://NAME` at `@VERSION`, `pypi://NAME` at `==VERSION`, or
/// `github://OWNER/REPO` for a `binary` recipe whose `url` is a GitHub release download, at
/// the Canfile's version.
pub fn recipe_package(c: &cant_build::canfile::Canfile) -> Option<(String, String)> {
    let b = &c.build;
    if let Some(spec) = &b.npm {
        let at = spec.get(1..)?.find('@')? + 1;
        let r = crate::PackageRef::parse(&format!("npm://{}", &spec[..at])).ok()?;
        return Some((r.unversioned().to_string(), spec[at + 1..].to_string()));
    }
    if let Some(spec) = &b.pypi {
        let (name, version) = spec.split_once("==")?;
        let r = crate::PackageRef::parse(&format!("pypi://{name}")).ok()?;
        return Some((r.unversioned().to_string(), version.to_string()));
    }
    let rest = b.url.as_deref()?.strip_prefix("https://github.com/")?;
    let mut parts = rest.splitn(4, '/');
    let (owner, repo, what) = (parts.next()?, parts.next()?, parts.next()?);
    if what != "releases" {
        return None;
    }
    let r = crate::PackageRef::parse(&format!("github://{owner}/{repo}")).ok()?;
    Some((r.unversioned().to_string(), c.version.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::Status;

    fn inputs() -> RunInputs {
        RunInputs {
            targets: vec!["linux/amd64".into()],
            generator: "cant-import test".into(),
            ruleset: 4,
            overrides_sha256: "0".repeat(64),
            runtime_table: "t".into(),
        }
    }

    fn cand(id: &str, version: Option<&str>, source_ref: &str) -> Candidate {
        Candidate {
            id: id.into(),
            version: version.map(str::to_string),
            source_ref: source_ref.into(),
            priority: None,
            rank: None,
            env: Vec::new(),
            why_not: None,
            verified: true,
        }
    }

    fn registry(cs: Vec<Candidate>) -> Discovery {
        Discovery {
            source: "mcp-registry".into(),
            candidates: cs,
            skipped: [("remote_only".to_string(), 96)].into(),
            checkpoint: Some("2026-12-28T00:00:00Z".into()),
            incremental: false,
        }
    }

    fn backlog(cs: Vec<Candidate>) -> Discovery {
        Discovery {
            source: "backlog".into(),
            candidates: cs,
            skipped: BTreeMap::new(),
            checkpoint: None,
            incremental: false,
        }
    }

    fn ranked(mut c: Candidate, p: Priority, rank: u32) -> Candidate {
        c.priority = Some(p);
        c.rank = Some(rank);
        c
    }

    fn state(q: &Queue, id: &str) -> State {
        q.items
            .iter()
            .find(|i| i.candidate_id == id)
            .expect(id)
            .state
    }

    fn item<'a>(q: &'a Queue, id: &str) -> &'a Item {
        q.items.iter().find(|i| i.candidate_id == id).expect(id)
    }

    fn planned(status: Status) -> impl FnMut(&Item) -> Outcome {
        move |i: &Item| Outcome::Planned {
            status,
            version: i.version.clone().unwrap_or_else(|| "1.0.0".into()),
            reasons: Vec::new(),
        }
    }

    #[test]
    fn two_sources_of_one_package_are_one_item() {
        let mut q = Queue::new();
        let mut env = cand(
            "npm://tool",
            Some("1.2.0"),
            "mcp-registry:io.github.o/tool@1.2.0",
        );
        env.env = vec!["TOOL_TOKEN".into()];
        q.reconcile(
            &[
                registry(vec![env]),
                backlog(vec![ranked(
                    cand("npm://tool", None, "backlog:github:o/tool"),
                    Priority::P1,
                    40,
                )]),
            ],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        assert_eq!(q.items.len(), 1);
        let i = &q.items[0];
        assert_eq!(i.state, State::Queued);
        assert_eq!(i.version.as_deref(), Some("1.2.0"));
        assert_eq!(
            i.source_refs,
            [
                "backlog:github:o/tool",
                "mcp-registry:io.github.o/tool@1.2.0"
            ]
        );
        assert_eq!((i.priority, i.rank), (Priority::P1, Some(40)));
        assert_eq!(i.declared_env, ["TOOL_TOKEN"]);
        assert_eq!(q.sources["mcp-registry"].skipped["remote_only"], 96);
        assert_eq!(
            q.checkpoints["mcp-registry"].updated_since,
            "2026-12-28T00:00:00Z"
        );
    }

    #[test]
    fn catalog_only_candidates_need_a_verified_namespace_and_room() {
        let unverified = |id: &str| Candidate {
            verified: false,
            ..cand(id, Some("1.0.0"), &format!("mcp-registry:{id}"))
        };
        let ds = [
            registry(vec![
                cand("npm://a", Some("1.0.0"), "mcp-registry:a"),
                cand("npm://b", Some("1.0.0"), "mcp-registry:b"),
                cand("npm://c", Some("1.0.0"), "mcp-registry:c"),
                unverified("npm://spam"),
                // Unverified, but the backlog lists it, and cans has the other.
                unverified("npm://listed"),
                unverified("npm://canned"),
            ]),
            backlog(vec![ranked(
                cand("npm://listed", None, "backlog:listed"),
                Priority::P2,
                50,
            )]),
        ];
        let canned = Recipe {
            path: "recipes/canned/Canfile".into(),
            id: "npm://canned".into(),
            version: "1.0.0".into(),
        };
        let mut q = Queue::new();
        q.reconcile(&ds, std::slice::from_ref(&canned), &[], &inputs(), 2)
            .expect("reconcile");
        let ids: Vec<&str> = q.items.iter().map(|i| i.candidate_id.as_str()).collect();
        assert_eq!(ids, ["npm://a", "npm://b", "npm://canned", "npm://listed"]);
        let held = &q.sources["mcp-registry"].held;
        assert_eq!((held["over_cap"], held["unverified_namespace"]), (1, 1));
        // The next run lets the one over the cap in; what is in stays in (not stale).
        q.reconcile(&ds, &[canned], &[], &inputs(), 2)
            .expect("again");
        let ids: Vec<&str> = q.items.iter().map(|i| i.candidate_id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "npm://a",
                "npm://b",
                "npm://c",
                "npm://canned",
                "npm://listed"
            ]
        );
        assert!(q.items.iter().all(|i| i.state != State::Stale));
        assert_eq!(q.sources["mcp-registry"].held.get("over_cap"), None);
    }

    #[test]
    fn new_catalog_only_candidates_come_in_only_on_a_full_read() {
        let mut q = Queue::new();
        q.reconcile(
            &[registry(vec![cand(
                "npm://a",
                Some("1.0.0"),
                "mcp-registry:a@1.0.0",
            )])],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("full");
        let mut unverified = cand("npm://u", Some("1.0.0"), "mcp-registry:u@1.0.0");
        unverified.verified = false;
        let day = |cs: Vec<Candidate>| {
            let mut d = registry(cs);
            d.incremental = true;
            d
        };
        // A day's read: a known item updates, new ones wait, the full read's counts stay.
        for _ in 0..2 {
            q.reconcile(
                &[day(vec![
                    cand("npm://a", Some("1.1.0"), "mcp-registry:a@1.1.0"),
                    cand("npm://b", Some("1.0.0"), "mcp-registry:b@1.0.0"),
                    unverified.clone(),
                ])],
                &[],
                &[],
                &inputs(),
                usize::MAX,
            )
            .expect("incremental");
        }
        assert_eq!(item(&q, "npm://a").version.as_deref(), Some("1.1.0"));
        assert!(q.items.iter().all(|i| i.candidate_id != "npm://b"));
        let held = &q.sources["mcp-registry"].held;
        assert_eq!(held.get("next_full_read"), Some(&1));
        assert_eq!(held.get("unverified_namespace"), None);
        // A day with nothing waiting clears the count.
        q.reconcile(&[day(Vec::new())], &[], &[], &inputs(), usize::MAX)
            .expect("quiet day");
        assert_eq!(q.sources["mcp-registry"].held.get("next_full_read"), None);
        // The next full read lets it in.
        q.reconcile(
            &[registry(vec![
                cand("npm://a", Some("1.1.0"), "mcp-registry:a@1.1.0"),
                cand("npm://b", Some("1.0.0"), "mcp-registry:b@1.0.0"),
            ])],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("full again");
        assert_eq!(state(&q, "npm://b"), State::Queued);
    }

    #[test]
    fn an_incremental_discovery_keeps_what_the_registry_gave_an_unlisted_item() {
        // The backlog gives no version; the registry's full read gave one, and env names.
        let mut full = cand("npm://a", Some("1.1.0"), "mcp-registry:a@1.1.0");
        full.env = vec!["A_TOKEN".into()];
        let listed = |reg: Discovery| {
            vec![
                reg,
                backlog(vec![ranked(
                    cand("npm://a", None, "backlog:a"),
                    Priority::P1,
                    3,
                )]),
            ]
        };
        let canned = [Recipe {
            path: "recipes/a/Canfile".into(),
            id: "npm://a".into(),
            version: "1.0.0".into(),
        }];
        let mut q = Queue::new();
        q.reconcile(
            &listed(registry(vec![full])),
            &canned,
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("full");
        assert_eq!(state(&q, "npm://a"), State::UpdateAvailable);
        q.run(
            5,
            "2026-12-28",
            &inputs(),
            &mut planned(Status::ReadyForLock),
            &mut |_| Ok(()),
        )
        .expect("run");
        assert_eq!(state(&q, "npm://a"), State::Ready);
        // A day on which the registry doesn't list it: version, env and outcome stay.
        let mut since = registry(Vec::new());
        since.incremental = true;
        q.reconcile(&listed(since), &canned, &[], &inputs(), usize::MAX)
            .expect("incremental");
        let a = item(&q, "npm://a");
        assert_eq!(a.version.as_deref(), Some("1.1.0"));
        assert_eq!(a.declared_env, ["A_TOKEN"]);
        assert_eq!(a.source_refs, ["backlog:a", "mcp-registry:a@1.1.0"]);
        assert_eq!(a.state, State::Ready);
        // A full read that no longer lists it: only the backlog's, without a version.
        q.reconcile(
            &listed(registry(Vec::new())),
            &canned,
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("full again");
        let a = item(&q, "npm://a");
        assert_eq!(a.version, None);
        assert_eq!(a.source_refs, ["backlog:a"]);
    }

    #[test]
    fn an_incremental_discovery_changes_only_what_it_lists() {
        let mut q = Queue::new();
        q.reconcile(
            &[registry(vec![
                cand("npm://a", Some("1.0.0"), "mcp-registry:a@1.0.0"),
                cand("npm://b", Some("1.0.0"), "mcp-registry:b@1.0.0"),
            ])],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("full");
        // Since then, only b changed: a isn't stale, b has its new version and source.
        let mut since = registry(vec![cand("npm://b", Some("1.1.0"), "mcp-registry:b@1.1.0")]);
        since.incremental = true;
        since.skipped = [("status:deleted".to_string(), 1)].into();
        q.reconcile(&[since], &[], &[], &inputs(), usize::MAX)
            .expect("incremental");
        assert_eq!(state(&q, "npm://a"), State::Queued);
        let b = item(&q, "npm://b");
        assert_eq!(b.version.as_deref(), Some("1.1.0"));
        // Its old version's ref is gone: one ref per entry of a source.
        assert_eq!(b.source_refs, ["mcp-registry:b@1.1.0"]);
        // The counts are the full read's.
        assert_eq!(q.sources["mcp-registry"].candidates, 2);
        // The next full read makes what it doesn't list stale again.
        q.reconcile(
            &[registry(vec![cand(
                "npm://b",
                Some("1.1.0"),
                "mcp-registry:b@1.1.0",
            )])],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("full");
        assert_eq!(state(&q, "npm://a"), State::Stale);
        assert_eq!(item(&q, "npm://b").source_refs, ["mcp-registry:b@1.1.0"]);
    }

    #[test]
    fn the_same_inputs_write_the_same_bytes() {
        let ds = [
            registry(vec![cand("npm://b", Some("1.0.0"), "mcp-registry:b@1.0.0")]),
            backlog(vec![
                ranked(cand("pypi://a", None, "backlog:a"), Priority::P0, 1),
                Candidate {
                    why_not: Some("packaging_route `docker`".into()),
                    ..cand("backlog:github:o/c", None, "backlog:github:o/c")
                },
            ]),
        ];
        let mut q = Queue::new();
        q.reconcile(&ds, &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        let once = q.to_json();
        q.reconcile(&ds, &[], &[], &inputs(), usize::MAX)
            .expect("again");
        assert_eq!(q.to_json(), once, "idempotent");
        let read = Queue::from_json(once.as_bytes()).expect("reads back");
        assert_eq!(read.to_json(), once);
        assert!(once.ends_with("}\n"));
        assert_eq!(state(&q, "backlog:github:o/c"), State::Discovered);
        assert_eq!(
            item(&q, "backlog:github:o/c").note.as_deref(),
            Some("packaging_route `docker`")
        );

        // Refused: another schema, unsorted or doubled items, unknown fields.
        let mut bad = q.clone();
        bad.schema_version = 2;
        assert!(
            Queue::from_json(bad.to_json().as_bytes())
                .expect_err("refused")
                .contains("schema_version 2")
        );
        let mut bad = q.clone();
        bad.items.reverse();
        assert!(
            Queue::from_json(bad.to_json().as_bytes())
                .expect_err("refused")
                .contains("sorted")
        );
        assert!(
            Queue::from_json(b"{\"schema_version\": 1, \"x\": 1}")
                .expect_err("refused")
                .contains("unknown field")
        );
    }

    #[test]
    fn a_batch_is_planned_by_priority_and_a_stopped_run_resumes() {
        let mut q = Queue::new();
        q.reconcile(
            &[
                registry(vec![cand("npm://z", Some("1.0.0"), "mcp-registry:z@1.0.0")]),
                backlog(vec![
                    ranked(cand("npm://late", None, "backlog:late"), Priority::P2, 70),
                    ranked(cand("npm://first", None, "backlog:first"), Priority::P0, 3),
                    ranked(
                        cand("npm://second", None, "backlog:second"),
                        Priority::P0,
                        9,
                    ),
                ]),
            ],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        assert_eq!(
            q.next(3, "2026-12-28"),
            ["npm://first", "npm://second", "npm://late"]
        );
        assert_eq!(
            q.next(9, "2026-12-28").last().map(String::as_str),
            Some("npm://z")
        );

        // The run stops after its first item: that one is saved, the second is still queued.
        let saved = std::cell::RefCell::new(Vec::new());
        let mut calls = 0;
        let e = q
            .run(
                2,
                "2026-12-28",
                &inputs(),
                &mut planned(Status::ReadyForLock),
                &mut |q| {
                    calls += 1;
                    saved.borrow_mut().push(q.to_json());
                    if calls == 2 {
                        Err("the runner went away".into())
                    } else {
                        Ok(())
                    }
                },
            )
            .expect_err("stopped");
        assert_eq!(e, "the runner went away");
        let mut q = Queue::from_json(saved.borrow()[0].as_bytes()).expect("saved");
        assert_eq!(state(&q, "npm://first"), State::Ready);
        assert_eq!(state(&q, "npm://second"), State::Queued);
        let batch = q
            .run(
                1,
                "2026-12-28",
                &inputs(),
                &mut planned(Status::NeedsReview),
                &mut |_| Ok(()),
            )
            .expect("resumed");
        assert_eq!(batch, ["npm://second"]);
        assert_eq!(state(&q, "npm://second"), State::ReviewRequired);
        let i = item(&q, "npm://first");
        assert_eq!(i.planned_version.as_deref(), Some("1.0.0"));
        assert!(
            i.fingerprint
                .as_deref()
                .is_some_and(|f| f.starts_with("sha256:"))
        );

        // A settled plan isn't planned again until what it depended on changes.
        let ds = [
            registry(vec![cand("npm://z", Some("1.0.0"), "mcp-registry:z@1.0.0")]),
            backlog(vec![
                ranked(cand("npm://late", None, "backlog:late"), Priority::P2, 70),
                ranked(cand("npm://first", None, "backlog:first"), Priority::P0, 3),
                ranked(
                    cand("npm://second", None, "backlog:second"),
                    Priority::P0,
                    9,
                ),
            ]),
        ];
        q.reconcile(&ds, &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        assert_eq!(state(&q, "npm://first"), State::Ready);
        let mut newer = inputs();
        newer.ruleset = 5;
        q.reconcile(&ds, &[], &[], &newer, usize::MAX)
            .expect("new rules");
        assert_eq!(state(&q, "npm://first"), State::Queued);
        assert_eq!(state(&q, "npm://second"), State::Queued);
    }

    #[test]
    fn transient_failures_back_off_and_then_fail() {
        let mut q = Queue::new();
        let ds = [registry(vec![cand(
            "npm://flaky",
            Some("1.0.0"),
            "mcp-registry:flaky@1.0.0",
        )])];
        q.reconcile(&ds, &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        let mut down = |_: &Item| Outcome::Transient("HTTP 503\nService Unavailable".into());
        let mut today = "2026-12-28".to_string();
        for attempt in 1..MAX_ATTEMPTS {
            let batch = q
                .run(5, &today, &inputs(), &mut down, &mut |_| Ok(()))
                .expect("run");
            assert_eq!(batch, ["npm://flaky"], "attempt {attempt}");
            let i = item(&q, "npm://flaky");
            assert_eq!((i.state, i.attempts), (State::RetryScheduled, attempt));
            assert_eq!(i.note.as_deref(), Some("HTTP 503 Service Unavailable"));
            let due = add_days(&today, 1 << attempt).expect("date");
            assert_eq!(i.next_attempt.as_deref(), Some(due.as_str()));
            // Not before it is due.
            assert!(q.next(5, &add_days(&due, -1).expect("date")).is_empty());
            today = due;
        }
        q.run(5, &today, &inputs(), &mut down, &mut |_| Ok(()))
            .expect("run");
        assert_eq!(state(&q, "npm://flaky"), State::Failed);
        assert!(q.next(5, "2030-01-01").is_empty());
        // A failure that keeps failing the first time: straight to failed.
        let mut q = Queue::new();
        q.reconcile(&ds, &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        q.items[0].attempts = MAX_ATTEMPTS - 1;
        q.run(5, "2026-12-28", &inputs(), &mut down, &mut |_| Ok(()))
            .expect("run");
        assert_eq!(state(&q, "npm://flaky"), State::Failed);
        // A new version starts over.
        let ds = [registry(vec![cand(
            "npm://flaky",
            Some("1.0.1"),
            "mcp-registry:flaky@1.0.1",
        )])];
        q.reconcile(&ds, &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        let i = item(&q, "npm://flaky");
        assert_eq!(
            (i.state, i.attempts, i.next_attempt.clone()),
            (State::Queued, 0, None)
        );
    }

    #[test]
    fn recipes_publish_items_and_new_versions_are_updates() {
        let recipe = |v: &str| Recipe {
            path: "recipes/tool/Canfile".into(),
            id: "github://o/tool".into(),
            version: v.into(),
        };
        let ds = |v: &str| {
            [registry(vec![cand(
                "github://o/tool",
                Some(v),
                "mcp-registry:tool",
            )])]
        };
        let mut q = Queue::new();
        q.reconcile(
            &ds("v2.4.2"),
            &[recipe("2.4.2")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        let i = item(&q, "github://o/tool");
        assert_eq!(i.state, State::Published, "a tag's v aside");
        assert_eq!(i.recipe.as_deref(), Some("recipes/tool/Canfile"));
        q.reconcile(
            &ds("v2.5.0"),
            &[recipe("2.4.2")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("newer");
        assert_eq!(state(&q, "github://o/tool"), State::UpdateAvailable);
        // Updates come first.
        let mut both = ds("v2.5.0").to_vec();
        both.push(backlog(vec![ranked(
            cand("npm://p0", None, "backlog:p0"),
            Priority::P0,
            1,
        )]));
        q.reconcile(&both, &[recipe("2.4.2")], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        assert_eq!(q.next(2, "2026-12-28"), ["github://o/tool", "npm://p0"]);
        // Planned, the update keeps its outcome; once the recipe is bumped, it's published.
        q.run(
            1,
            "2026-12-28",
            &inputs(),
            &mut planned(Status::ReadyForLock),
            &mut |_| Ok(()),
        )
        .expect("run");
        assert_eq!(state(&q, "github://o/tool"), State::Ready);
        q.reconcile(&both, &[recipe("2.4.2")], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        assert_eq!(state(&q, "github://o/tool"), State::Ready);
        q.reconcile(&both, &[recipe("2.5.0")], &[], &inputs(), usize::MAX)
            .expect("bumped");
        assert_eq!(state(&q, "github://o/tool"), State::Published);
        // The recipe removed: queued again.
        q.reconcile(&both, &[], &[], &inputs(), usize::MAX)
            .expect("removed");
        let i = item(&q, "github://o/tool");
        assert_eq!((i.state, i.recipe.clone()), (State::Queued, None));
        // Unversioned (the backlog's): any recipe counts as published.
        q.reconcile(
            &both,
            &[Recipe {
                id: "npm://p0".into(),
                path: "recipes/p0/Canfile".into(),
                version: "3.0.0".into(),
            }],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        assert_eq!(state(&q, "npm://p0"), State::Published);
    }

    #[test]
    fn what_no_source_lists_goes_stale_and_may_come_back() {
        let mut q = Queue::new();
        let one = [registry(vec![cand(
            "npm://gone",
            Some("1.0.0"),
            "mcp-registry:gone@1.0.0",
        )])];
        q.reconcile(&one, &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        q.reconcile(&[registry(vec![])], &[], &[], &inputs(), usize::MAX)
            .expect("gone");
        assert_eq!(state(&q, "npm://gone"), State::Stale);
        q.reconcile(&one, &[], &[], &inputs(), usize::MAX)
            .expect("back");
        assert_eq!(state(&q, "npm://gone"), State::Queued);
        // A backlog entry without a package, later given one.
        let mut q = Queue::new();
        let mut c = cand("npm://later", None, "backlog:later");
        c.why_not = Some("no package".into());
        q.reconcile(&[backlog(vec![c])], &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        assert_eq!(state(&q, "npm://later"), State::Discovered);
        q.reconcile(
            &[backlog(vec![cand("npm://later", None, "backlog:later")])],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("given one");
        let i = item(&q, "npm://later");
        assert_eq!((i.state, i.note.clone()), (State::Queued, None));
    }

    fn ready_new(q: &mut Queue, ids: &[&str]) {
        let cs = ids
            .iter()
            .map(|id| cand(id, Some("1.0.0"), &format!("mcp-registry:{id}@1.0.0")))
            .collect();
        q.reconcile(&[registry(cs)], &[], &[], &inputs(), usize::MAX)
            .expect("reconcile");
        q.run(
            ids.len(),
            "2026-12-28",
            &inputs(),
            &mut planned(Status::ReadyForLock),
            &mut |_| Ok(()),
        )
        .expect("run");
    }

    fn pull(
        number: u32,
        name: &str,
        state: PullState,
        checks: &[(&str, CheckOutcome)],
        calls: bool,
    ) -> Pull {
        Pull {
            number,
            branch: format!("{RECIPE_BRANCH}{name}"),
            state,
            checks: checks.iter().map(|(n, o)| ((*n).to_string(), *o)).collect(),
            test_calls: calls,
        }
    }

    #[test]
    fn drafts_are_ready_items_updates_first_within_the_open_cap() {
        let mut q = Queue::new();
        let ids: Vec<String> = (0..7).map(|n| format!("npm://p{n}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        ready_new(&mut q, &refs[..5]);
        ready_new(&mut q, &refs);
        assert!(q.items.iter().all(|i| i.state == State::Ready));
        // A recipe makes it an update, drafted first (15.9).
        q.items[3].recipe = Some("recipes/p3/Canfile".into());
        assert_eq!(q.drafts(2), ["npm://p3", "npm://p0"]);
        q.items[3].recipe = None;
        q.items[0].recipe = Some("recipes/p0/Canfile".into());
        q.items[0].state = State::Published;
        assert_eq!(q.drafts(2), ["npm://p1", "npm://p2"]);
        // Four open: one more at most.
        for (n, id) in ["npm://p1", "npm://p2", "npm://p3", "npm://p4"]
            .iter()
            .enumerate()
        {
            q.drafted(id, Drafted::Ok(format!("p{}", n + 1)))
                .expect("drafted");
            q.item_mut(id).expect("item").pr = Some(PullRecord {
                number: 10 + u32::try_from(n).expect("small"),
                state: PullState::Open,
                failed: Vec::new(),
                pending: 1,
            });
        }
        assert_eq!(q.drafts(5), ["npm://p5"]);
        assert!(
            q.report(5, "2026-12-28")
                .contains("**Recipe pull requests open:** 4")
        );
        assert!(
            q.report(5, "2026-12-28")
                .contains("**Next drafts:** `npm://p5`")
        );
        q.drafted("npm://p5", Drafted::Ok("p5".into()))
            .expect("drafted");
        q.item_mut("npm://p5").expect("item").pr = Some(PullRecord {
            number: 20,
            state: PullState::Open,
            failed: Vec::new(),
            pending: 0,
        });
        assert!(q.drafts(5).is_empty());
        assert!(q.drafted("npm://nope", Drafted::Ok("x".into())).is_err());
    }

    #[test]
    fn versions_are_compared_by_their_ecosystem() {
        assert_eq!(newer("pypi://x", "2026.12.25", "2026.11.27"), Some(true));
        assert_eq!(newer("pypi://x", "1.0rc1", "1.0"), Some(false));
        assert_eq!(newer("npm://x", "0.2.15", "0.2.22"), Some(false));
        assert_eq!(newer("npm://x", "1.10.0", "1.9.9"), Some(true));
        assert_eq!(newer("github://o/r", "v2.4.0", "2.3.0"), Some(true));
        assert_eq!(newer("npm://x", "latest", "1.0.0"), None);
        assert_eq!(newer("pypi://x", "1.0", "not a version"), None);
        assert_eq!(newer("cargo://x", "2.0.0", "1.0.0"), None);
        // Ahead: newer, or different and not comparable; never lower, never the same.
        assert!(ahead("npm://x", "1.1.0", "1.0.0"));
        assert!(ahead("npm://x", "nightly", "1.0.0"));
        assert!(!ahead("npm://x", "0.9.0", "1.0.0"));
        assert!(!ahead("github://o/r", "v1.0.0", "1.0.0"));
    }

    #[test]
    fn an_update_is_only_ever_a_newer_version() {
        let recipe = |v: &str| Recipe {
            path: "recipes/tool/Canfile".into(),
            id: "npm://tool".into(),
            version: v.into(),
        };
        let seen = |v: &str| {
            [registry(vec![cand(
                "npm://tool",
                Some(v),
                &format!("mcp-registry:tool@{v}"),
            )])]
        };
        // The catalog lags the index: a lower version isn't an update.
        let mut q = Queue::new();
        q.reconcile(
            &seen("0.2.15"),
            &[recipe("0.2.22")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        assert_eq!(state(&q, "npm://tool"), State::Published);
        // A newer one is; the index's latest is what's planned.
        q.reconcile(
            &seen("0.2.30"),
            &[recipe("0.2.22")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("newer");
        assert_eq!(state(&q, "npm://tool"), State::UpdateAvailable);
        let index = |v: &'static str, status: Status| {
            move |_: &Item| Outcome::Planned {
                status,
                version: v.into(),
                reasons: vec![Code::RightsNeedReview],
            }
        };
        // A new package's reasons don't hold an update: the recipe settled them.
        q.run(
            1,
            "2026-12-29",
            &inputs(),
            &mut index("0.2.31", Status::NeedsReview),
            &mut |_| Ok(()),
        )
        .expect("run");
        let i = item(&q, "npm://tool");
        assert_eq!(
            (
                i.state,
                i.planned_version.as_deref(),
                i.reason_codes.clone()
            ),
            (State::Ready, Some("0.2.31"), vec![Code::RightsNeedReview])
        );
        assert_eq!(q.drafts(5), ["npm://tool"]);
        // In flight: the catalog's version caught up with the recipe's, the planned one hasn't.
        q.drafted("npm://tool", Drafted::Ok("tool".into()))
            .expect("drafted");
        q.reconcile(
            &seen("0.2.22"),
            &[recipe("0.2.22")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("in flight");
        assert_eq!(state(&q, "npm://tool"), State::Testing);
        // Merged: the recipe is at the planned version, published.
        q.reconcile(
            &seen("0.2.30"),
            &[recipe("0.2.31")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("merged");
        assert_eq!(state(&q, "npm://tool"), State::Published);
        // The index has nothing newer than the recipe: published, not an update.
        q.reconcile(
            &seen("0.3.0"),
            &[recipe("0.2.31")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("catalog ahead");
        q.run(
            1,
            "2026-12-29",
            &inputs(),
            &mut index("0.2.31", Status::ReadyForLock),
            &mut |_| Ok(()),
        )
        .expect("run");
        assert_eq!(state(&q, "npm://tool"), State::Published);
        // An update this cant can't import stays unsupported.
        q.reconcile(
            &seen("0.4.0"),
            &[recipe("0.2.31")],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("again");
        q.run(
            1,
            "2026-12-29",
            &inputs(),
            &mut index("0.4.0", Status::Unsupported),
            &mut |_| Ok(()),
        )
        .expect("run");
        assert_eq!(state(&q, "npm://tool"), State::Unsupported);
    }

    #[test]
    fn a_draft_held_by_a_check_waits_for_its_plan_to_change() {
        let mut q = Queue::new();
        ready_new(&mut q, &["npm://a", "npm://b"]);
        q.drafted("npm://a", Drafted::Ok("a".into()))
            .expect("drafted");
        assert_eq!(
            q.held("a", "start-up", "the server exited (1)").as_deref(),
            Ok("npm://a")
        );
        let a = item(&q, "npm://a");
        assert_eq!(a.state, State::ReviewRequired);
        assert_eq!(
            a.note.as_deref(),
            Some("precheck_failed: start-up: the server exited (1)")
        );
        assert_eq!(q.drafts(5), ["npm://b"]);
        // Only a draft waiting for its pull request.
        assert!(q.held("a", "x", "y").is_err());
        assert!(q.held("b", "x", "y").is_err());
        // Its plan unchanged: still held. New inputs (a new cant): planned again.
        let both = [registry(vec![
            cand("npm://a", Some("1.0.0"), "mcp-registry:npm://a@1.0.0"),
            cand("npm://b", Some("1.0.0"), "mcp-registry:npm://b@1.0.0"),
        ])];
        q.reconcile(&both, &[], &[], &inputs(), usize::MAX)
            .expect("same");
        assert_eq!(state(&q, "npm://a"), State::ReviewRequired);
        let mut newer_cant = inputs();
        newer_cant.generator = "cant-import 9.9.9".into();
        q.reconcile(&both, &[], &[], &newer_cant, usize::MAX)
            .expect("new");
        assert_eq!(state(&q, "npm://a"), State::Queued);
    }

    #[test]
    fn update_pull_requests_are_read_back_like_recipe_ones() {
        let mut q = Queue::new();
        ready_new(&mut q, &["npm://a"]);
        q.drafted("npm://a", Drafted::Ok("a".into()))
            .expect("drafted");
        let mut p = pull(
            31,
            "a",
            PullState::Open,
            &[("can (a) / build (amd64)", CheckOutcome::Pass)],
            true,
        );
        p.branch = format!("{UPDATE_BRANCH}a");
        q.sync(&[p]).expect("sync");
        let a = item(&q, "npm://a");
        assert_eq!(
            (a.state, a.level),
            (State::Qualified, Some(Level::Qualified))
        );
        // Other branches aren't the factory's.
        let mut other = pull(32, "a", PullState::Closed, &[], false);
        other.branch = "feature/a".into();
        q.sync(&[other]).expect("sync");
        assert_eq!(item(&q, "npm://a").pr.as_ref().map(|p| p.number), Some(31));
    }

    #[test]
    fn the_report_counts_a_can_with_an_update_in_progress_as_published() {
        let recipes = [
            Recipe {
                path: "recipes/a/Canfile".into(),
                id: "npm://a".into(),
                version: "1.0.0".into(),
            },
            Recipe {
                path: "recipes/b/Canfile".into(),
                id: "npm://b".into(),
                version: "2.0.0".into(),
            },
        ];
        let mut q = Queue::new();
        q.reconcile(
            &[registry(vec![
                cand("npm://a", Some("1.0.0"), "mcp-registry:a@1.0.0"),
                cand("npm://b", Some("2.1.0"), "mcp-registry:b@2.1.0"),
            ])],
            &recipes,
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        let r = q.report(5, "2026-12-29");
        assert!(
            r.contains("**Published cans:** 2; 1 with an update in progress: `npm://b` 2.0.0 -> 2.1.0: update_available"),
            "{r}"
        );
    }

    #[test]
    fn drafting_records_its_outcome() {
        let mut q = Queue::new();
        ready_new(&mut q, &["npm://a", "npm://b", "npm://c", "npm://d"]);
        q.drafted("npm://a", Drafted::Ok("a".into())).expect("ok");
        let a = item(&q, "npm://a");
        assert_eq!((a.state, a.draft.as_deref()), (State::Testing, Some("a")));
        q.drafted("npm://b", Drafted::NameTaken("b".into()))
            .expect("taken");
        assert_eq!(state(&q, "npm://b"), State::ReviewRequired);
        assert!(
            item(&q, "npm://b")
                .note
                .as_deref()
                .expect("note")
                .starts_with("name_taken")
        );
        q.drafted(
            "npm://c",
            Drafted::Review {
                name: "c".into(),
                codes: vec![Code::DependencyUnsupported, Code::DependencyUnsupported],
                note: "the lock\nneeds review".into(),
            },
        )
        .expect("review");
        let c = item(&q, "npm://c");
        assert_eq!(
            (c.state, c.reason_codes.clone()),
            (State::ReviewRequired, vec![Code::DependencyUnsupported])
        );
        q.drafted("npm://d", Drafted::Transient("registry 503\nagain".into()))
            .expect("transient");
        let d = item(&q, "npm://d");
        assert_eq!(
            (d.state, d.note.as_deref()),
            (State::Ready, Some("registry 503 again"))
        );
    }

    #[test]
    fn a_pull_requests_checks_set_its_state_and_level() {
        use CheckOutcome::{Fail, Pass, Pending};
        let mut q = Queue::new();
        let ids = [
            "npm://a", "npm://b", "npm://c", "npm://d", "npm://e", "npm://f", "npm://g",
        ];
        ready_new(&mut q, &ids);
        for id in ids {
            let name = id.trim_start_matches("npm://").to_string();
            q.drafted(id, Drafted::Ok(name)).expect("drafted");
        }
        let built = [("can (a) / build (amd64)", Pass), ("can (a) / merge", Pass)];
        q.sync(&[
            // Running; an older pull request of the same name is ignored.
            pull(1, "a", PullState::Closed, &[], false),
            pull(
                2,
                "a",
                PullState::Open,
                &[built[0], built[1], ("test (a, amd64)", Pending)],
                false,
            ),
            // A test failed after the builds passed.
            pull(
                3,
                "b",
                PullState::Open,
                &[
                    ("can (b) / build (amd64)", Pass),
                    ("test (b, amd64)", Fail),
                    ("test (b, amd64)", Fail),
                ],
                false,
            ),
            // Every check passed, a tool call in the test.
            pull(
                4,
                "c",
                PullState::Open,
                &[("can (c) / build (amd64)", Pass), ("test (c, arm64)", Pass)],
                true,
            ),
            // Every check passed, no tool call.
            pull(
                5,
                "d",
                PullState::Open,
                &[("can (d) / build (amd64)", Pass)],
                false,
            ),
            pull(6, "e", PullState::Closed, &[], false),
            pull(7, "f", PullState::Merged, &[], false),
            // Not the factory's.
            pull(8, "main", PullState::Open, &[], false),
        ])
        .expect("sync");
        assert_eq!(
            (state(&q, "npm://a"), item(&q, "npm://a").level),
            (State::Testing, Some(Level::Built))
        );
        let b = item(&q, "npm://b");
        assert_eq!(
            (b.state, b.level),
            (State::ReviewRequired, Some(Level::Built))
        );
        assert_eq!(b.pr.as_ref().expect("pr").failed, ["test (b, amd64)"]);
        assert_eq!(
            (state(&q, "npm://c"), item(&q, "npm://c").level),
            (State::Qualified, Some(Level::Qualified))
        );
        let d = item(&q, "npm://d");
        assert_eq!(
            (d.state, d.level),
            (State::ReviewRequired, Some(Level::StartupTested))
        );
        assert!(
            d.note
                .as_deref()
                .expect("note")
                .starts_with("needs_test_call")
        );
        assert!(
            item(&q, "npm://e")
                .note
                .as_deref()
                .expect("note")
                .starts_with("pr_closed")
        );
        assert_eq!(state(&q, "npm://f"), State::Testing);
        // g's pull request was never opened: drafted again.
        assert_eq!(state(&q, "npm://g"), State::Ready);
        let report = q.report(5, "2026-12-28");
        assert!(
            report.contains("| #3 | `npm://b` | review_required | built | `test (b, amd64)` |"),
            "{report}"
        );
        assert!(
            report.contains("| #2 | `npm://a` | testing | built | - |"),
            "{report}"
        );
        // A reviewer's fix: b's checks run again, then pass with a tool call.
        q.sync(&[pull(
            3,
            "b",
            PullState::Open,
            &[("test (b, amd64)", Pending)],
            true,
        )])
        .expect("again");
        assert_eq!(state(&q, "npm://b"), State::Testing);
        q.sync(&[pull(
            3,
            "b",
            PullState::Open,
            &[("test (b, amd64)", Pass)],
            true,
        )])
        .expect("passed");
        assert_eq!(state(&q, "npm://b"), State::Qualified);
        // The merge: its recipe on main publishes it.
        let canned = [Recipe {
            path: "recipes/b/Canfile".into(),
            id: "npm://b".into(),
            version: "1.0.0".into(),
        }];
        let cs = ids
            .iter()
            .map(|id| cand(id, Some("1.0.0"), &format!("mcp-registry:{id}@1.0.0")))
            .collect();
        q.reconcile(&[registry(cs)], &canned, &[], &inputs(), usize::MAX)
            .expect("merged");
        assert_eq!(state(&q, "npm://b"), State::Published);
        q.sync(&[pull(3, "b", PullState::Closed, &[], false)])
            .expect("closed after merge");
        assert_eq!(state(&q, "npm://b"), State::Published);
    }

    #[test]
    fn every_state_has_its_moves() {
        use State::*;
        let all = [
            Discovered,
            Queued,
            Ready,
            ReviewRequired,
            Unsupported,
            Failed,
            RetryScheduled,
            Published,
            UpdateAvailable,
            Stale,
            Testing,
            Qualified,
            Quarantined,
        ];
        for s in all {
            assert!(allowed(s, s), "{s:?} stays");
            for to in [Published, UpdateAvailable, Stale, Quarantined] {
                assert!(allowed(s, to), "{s:?} -> {to:?}");
            }
        }
        for (from, to) in [
            (Discovered, Ready),
            (Ready, Qualified),
            (Queued, Testing),
            (Testing, Unsupported),
            (Qualified, Ready),
            (Published, Testing),
            (Quarantined, RetryScheduled),
            (Failed, RetryScheduled),
            (Queued, Failed),
            (Ready, Discovered),
            (Stale, Ready),
        ] {
            assert!(!allowed(from, to), "{from:?} -> {to:?}");
            let mut i = Item {
                state: from,
                ..q_item()
            };
            assert!(i.go(to).expect_err("refused").contains("can't become"));
        }
        for (from, to) in [
            (Queued, Ready),
            // A re-check of a published can (15.9).
            (Published, Ready),
            (Quarantined, Unsupported),
            (Quarantined, Queued),
            (RetryScheduled, Unsupported),
            (UpdateAvailable, ReviewRequired),
            (UpdateAvailable, RetryScheduled),
            (RetryScheduled, Failed),
            (Stale, Discovered),
            (Ready, Queued),
            (Ready, ReviewRequired),
            (Ready, Testing),
            (Testing, Ready),
            (Testing, Qualified),
            (Qualified, ReviewRequired),
            (ReviewRequired, Testing),
        ] {
            assert!(allowed(from, to), "{from:?} -> {to:?}");
        }
    }

    fn q_item() -> Item {
        Item {
            candidate_id: "npm://x".into(),
            version: None,
            source_refs: Vec::new(),
            priority: Priority::P5,
            rank: None,
            state: State::Queued,
            attempts: 0,
            next_attempt: None,
            fingerprint: None,
            reason_codes: Vec::new(),
            planned_version: None,
            declared_env: Vec::new(),
            note: None,
            recipe: None,
            published_version: None,
            draft: None,
            pr: None,
            level: None,
            upkeep: Upkeep::default(),
        }
    }

    #[test]
    fn the_report_counts_and_names_the_next_batch() {
        let mut q = Queue::new();
        let mut empty = q.report(5, "2026-12-28");
        assert!(
            empty.contains("0 items") && empty.contains("nothing to plan"),
            "{empty}"
        );
        q.reconcile(
            &[registry(vec![
                cand("npm://a", Some("1.0.0"), "mcp-registry:a"),
                cand("npm://b", Some("1.0.0"), "mcp-registry:b"),
                Candidate {
                    verified: false,
                    ..cand("npm://spam", Some("1.0.0"), "mcp-registry:spam")
                },
            ])],
            &[],
            &[],
            &inputs(),
            usize::MAX,
        )
        .expect("reconcile");
        let mut reasons = |i: &Item| Outcome::Planned {
            status: Status::NeedsReview,
            version: "1.0.0".into(),
            reasons: if i.candidate_id == "npm://a" {
                vec![Code::LicenseUnknown]
            } else {
                vec![]
            },
        };
        q.run(1, "2026-12-28", &inputs(), &mut reasons, &mut |_| Ok(()))
            .expect("run");
        empty = q.report(5, "2026-12-28");
        for want in [
            "## Can Factory queue: 2 items",
            "| queued | 1 |",
            "| review_required | 1 |",
            "**mcp-registry:** 3 candidates; left out: remote_only 96; held: unverified_namespace 1",
            "**Next 1:** `npm://b`",
            "**LICENSE_UNKNOWN** (1): `npm://a`",
        ] {
            assert!(empty.contains(want), "{want}: {empty}");
        }
    }

    #[test]
    fn dates_and_strings_are_checked() {
        assert_eq!(add_days("2026-12-28", 4).expect("date"), "2027-01-01");
        assert_eq!(add_days("2028-02-28", 1).expect("leap"), "2028-02-29");
        assert_eq!(add_days("1970-01-01", -1).expect("before"), "1969-12-31");
        for bad in [
            "2026-02-31",
            "2026-13-01",
            "26-12-28",
            "2026-12-28T00:00:00Z",
            "x",
        ] {
            assert!(check_date(bad).is_err(), "{bad}");
        }
        assert!(check_date("2026-12-28").is_ok());
        assert_eq!(cap("a\nb\u{7}c", 100), "a b c");
        assert_eq!(cap("ééé", 3), "é");
    }

    #[test]
    fn recipes_name_their_packages() {
        let parse = |build: &str| {
            let text = format!(
                "canfile_version = 0\nname = \"x\"\nversion = \"2.3.0\"\ndescription = \"x\"\n\n[build]\n{build}\n\n[capabilities]\nnetwork = false\n"
            );
            cant_build::canfile::parse(&text, cant_build::canfile::Options::default())
                .expect("canfile")
                .canfile
        };
        let p = |b: &str| recipe_package(&parse(b));
        assert_eq!(
            p(
                "runtime = \"node@24.22.3\"\nnpm = \"@modelcontextprotocol/server-memory@2.3.0\"\nrun = \"dist/index.js\""
            ),
            Some((
                "npm://@modelcontextprotocol/server-memory".into(),
                "2.3.0".into()
            ))
        );
        assert_eq!(
            p(
                "runtime = \"python@3.12.16+20261124\"\npypi = \"MCP_Server_Fetch==2.3.0\"\nrun = \"m\""
            ),
            Some(("pypi://mcp-server-fetch".into(), "2.3.0".into()))
        );
        assert_eq!(
            p(
                "runtime = \"binary\"\nurl = \"https://github.com/o/tool/releases/download/v{version}/t_{arch}.tgz\"\narch = { amd64 = \"x86_64\" }\nrun = \"t\""
            ),
            Some(("github://o/tool".into(), "2.3.0".into()))
        );
        assert_eq!(
            p(
                "runtime = \"binary\"\nurl = \"https://example.com/t_{arch}.tgz\"\narch = { amd64 = \"x86_64\" }\nrun = \"t\""
            ),
            None
        );
        assert_eq!(
            p(
                "runtime = \"binary\"\nurl = \"https://github.com/o/tool/archive/{version}_{arch}.tgz\"\narch = { amd64 = \"x86_64\" }\nrun = \"t\""
            ),
            None
        );
    }

    fn recipe(name: &str, id: &str, version: &str) -> Recipe {
        Recipe {
            path: format!("recipes/{name}/Canfile"),
            id: id.into(),
            version: version.into(),
        }
    }

    fn quarantine(name: &str, version: &str) -> QuarantineEntry {
        QuarantineEntry {
            name: name.into(),
            versions: vec![version.into()],
            reason: "CVE-1 in its parser, no fix".into(),
            since: "2026-12-29".into(),
            advisories: vec!["CVE-1".into()],
            instead: None,
        }
    }

    #[test]
    fn a_quarantined_version_is_marked_and_a_new_one_publishes_again() {
        let mut q = Queue::new();
        let ds = [backlog(vec![cand("npm://a", None, "backlog:a")])];
        let qs = [quarantine("a", "1.0.0")];
        q.reconcile(&ds, &[recipe("a", "npm://a", "1.0.0")], &qs, &inputs(), 0)
            .expect("ok");
        assert_eq!(state(&q, "npm://a"), State::Quarantined);
        let rec = item(&q, "npm://a").upkeep.quarantine.clone().expect("ok");
        assert_eq!(rec.since, "2026-12-29");
        // Its update is planned first, a remedy.
        q.reconcile(
            &[backlog(vec![cand("npm://a", Some("1.1.0"), "backlog:a")])],
            &[recipe("a", "npm://a", "1.0.0")],
            &qs,
            &inputs(),
            0,
        )
        .expect("ok");
        assert_eq!(state(&q, "npm://a"), State::UpdateAvailable);
        // Merged: 1.1.0 isn't quarantined.
        q.reconcile(
            &[backlog(vec![cand("npm://a", Some("1.1.0"), "backlog:a")])],
            &[recipe("a", "npm://a", "1.1.0")],
            &qs,
            &inputs(),
            0,
        )
        .expect("ok");
        assert_eq!(state(&q, "npm://a"), State::Published);
        assert!(item(&q, "npm://a").upkeep.quarantine.is_none());
        // Its recipe gone: nothing to quarantine, no advisories.
        q.items[0].upkeep.advisories = Some(Advisories {
            total: 1,
            fixable: 0,
            worst: None,
            severe_unfixed: vec![],
        });
        q.reconcile(&ds, &[], &qs, &inputs(), 0).expect("ok");
        assert_eq!(state(&q, "npm://a"), State::Queued);
        assert_eq!(item(&q, "npm://a").upkeep, Upkeep::default());
    }

    #[test]
    fn the_quarantine_file_is_checked() {
        let rs = [recipe("a", "npm://a", "1.0.0")];
        let ok = "[[can]]\nname = \"a\"\nversions = [\"1.0.0\"]\nreason = \"r\"\nsince = \"2026-12-29\"\ninstead = \"b\"\n";
        let e = parse_quarantine(ok, &rs).expect("ok");
        assert_eq!(e[0].instead.as_deref(), Some("b"));
        assert!(parse_quarantine("", &rs).expect("ok").is_empty());
        for (text, why) in [
            (
                "[[can]]\nname = \"zz\"\nversions = [\"1\"]\nreason = \"r\"\nsince = \"2026-12-29\"\n",
                "isn't a recipe",
            ),
            (&format!("{ok}{ok}") as &str, "listed twice"),
            (
                "[[can]]\nname = \"a\"\nversions = []\nreason = \"r\"\nsince = \"2026-12-29\"\n",
                "versions",
            ),
            (
                "[[can]]\nname = \"a\"\nversions = [\"1\"]\nreason = \" \"\nsince = \"2026-12-29\"\n",
                "reason",
            ),
            (
                "[[can]]\nname = \"a\"\nversions = [\"1\"]\nreason = \"r\"\nsince = \"soon\"\n",
                "since",
            ),
            ("[[can]]\nname = \"a\"\nversion = \"1\"\n", "unknown field"),
        ] {
            let err = parse_quarantine(text, &rs).expect_err("refused");
            assert!(err.contains(why), "{text}: {err}");
        }
        assert_eq!(recipe_name("recipes/x-y/Canfile"), "x-y");
        assert_eq!(recipe_name("plain"), "plain");
    }

    fn published(id: &str, name: &str, version: &str) -> Item {
        Item {
            candidate_id: id.into(),
            state: State::Published,
            recipe: Some(format!("recipes/{name}/Canfile")),
            published_version: Some(version.into()),
            source_refs: vec![format!("backlog:{name}")],
            ..q_item()
        }
    }

    #[test]
    fn advisories_are_summed_per_can_and_cleared_when_gone() {
        let mut q = Queue::new();
        q.items = vec![
            published("npm://a", "a", "1.0.0"),
            published("npm://b", "b", "1.0.0"),
            q_item(),
        ];
        let f = |can: &str, id: &str, fixed: &[&str], sev: &str| Finding {
            can: can.into(),
            id: id.into(),
            fixed: fixed.iter().map(|s| s.to_string()).collect(),
            severity: sev.into(),
        };
        q.advise(&[
            f("a", "CVE-1", &[], "HIGH"),
            // The same advisory in another package of the can: once, fixed if either is.
            f("a", "CVE-1", &["2"], "HIGH"),
            f("a", "CVE-2", &[], "critical"),
            f("a", "CVE-3", &["1.1"], "low"),
            // Fixed in one package already: an unfixed sighting doesn't replace it.
            f("a", "CVE-3", &[], "low"),
            f("a", "CVE-4", &[], ""),
            f("gone", "CVE-9", &[], "critical"),
        ]);
        assert_eq!(
            q.items[0].upkeep.advisories,
            Some(Advisories {
                total: 4,
                fixable: 2,
                worst: Some("critical".into()),
                severe_unfixed: vec!["CVE-2".into()],
            })
        );
        assert!(q.items[1].upkeep.advisories.is_none());
        q.advise(&[f("b", "CVE-5", &[], "moderate")]);
        assert!(q.items[0].upkeep.advisories.is_none(), "cleared");
        assert_eq!(
            q.items[1]
                .upkeep
                .advisories
                .as_ref()
                .expect("ok")
                .worst
                .as_deref(),
            Some("moderate")
        );
    }

    #[test]
    fn states_and_updates_are_stamped_with_the_day_they_began() {
        let mut q = Queue::new();
        let mut u = published("npm://u", "u", "1.0.0");
        u.state = State::UpdateAvailable;
        q.items = vec![published("npm://a", "a", "1.0.0"), u];
        q.stamp("2026-12-20");
        q.stamp("2026-12-21");
        let since = |q: &Queue, i: usize| q.items[i].upkeep.since.clone().expect("ok");
        assert_eq!(since(&q, 0).date, "2026-12-20");
        assert_eq!(
            q.items[1].upkeep.update_since.as_deref(),
            Some("2026-12-20")
        );
        assert!(q.items[0].upkeep.update_since.is_none());
        q.items[1].state = State::Ready;
        q.stamp("2026-12-22");
        assert_eq!(since(&q, 1).state, State::Ready);
        assert_eq!(since(&q, 1).date, "2026-12-22");
        assert_eq!(
            q.items[1].upkeep.update_since.as_deref(),
            Some("2026-12-20")
        );
        q.items[1].state = State::Published;
        q.stamp("2026-12-23");
        assert!(q.items[1].upkeep.update_since.is_none());
    }

    #[test]
    fn published_cans_are_rechecked_weekly_after_updates_and_two_before_new_packages() {
        let mut q = Queue::new();
        let mut upd = published("npm://u", "u", "1.0.0");
        upd.state = State::UpdateAvailable;
        let mut fix = published("npm://f", "f", "1.0.0");
        fix.state = State::UpdateAvailable;
        fix.upkeep.advisories = Some(Advisories {
            total: 1,
            fixable: 1,
            worst: None,
            severe_unfixed: vec![],
        });
        let mut fresh = published("npm://c1", "c1", "1.0.0");
        fresh.upkeep.checked = Some("2026-12-25".into());
        let mut old = published("npm://c2", "c2", "1.0.0");
        old.upkeep.checked = Some("2026-12-01".into());
        let never = published("npm://c3", "c3", "1.0.0");
        let mut quar = published("npm://c4", "c4", "1.0.0");
        quar.state = State::Quarantined;
        quar.upkeep.checked = Some("2026-12-10".into());
        let new = Item {
            candidate_id: "npm://new".into(),
            ..q_item()
        };
        q.items = vec![upd, fix, fresh, old, never, quar, new];
        q.items.sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
        assert_eq!(
            q.next(10, "2026-12-29"),
            [
                "npm://f",
                "npm://u",
                "npm://c3",
                "npm://c2",
                "npm://new",
                "npm://c4"
            ]
        );
        assert_eq!(q.next(4, "2026-12-29").len(), 4);
    }

    #[test]
    fn a_recheck_records_what_it_found_and_keeps_the_can_as_it_was() {
        let mut q = Queue::new();
        let mut quar = published("npm://q", "q", "1.0.0");
        quar.state = State::Quarantined;
        quar.upkeep.quarantine = Some(QuarantineRecord {
            reason: "r".into(),
            since: "2026-12-01".into(),
        });
        q.items = vec![
            published("npm://a", "a", "1.0.0"),
            published("npm://b", "b", "1.0.0"),
            published("npm://c", "c", "1.0.0"),
            quar,
        ];
        let mut plan = |i: &Item| match i.candidate_id.as_str() {
            "npm://a" => Outcome::Planned {
                status: Status::NeedsReview,
                version: "1.0.0".into(),
                reasons: vec![Code::Deprecated],
            },
            "npm://b" => Outcome::Planned {
                status: Status::ReadyForLock,
                version: "1.2.0".into(),
                reasons: vec![],
            },
            "npm://q" => Outcome::Planned {
                status: Status::ReadyForLock,
                version: "1.0.0".into(),
                reasons: vec![],
            },
            _ => Outcome::Transient("503".into()),
        };
        q.run(4, "2026-12-29", &inputs(), &mut plan, &mut |_| Ok(()))
            .expect("ok");
        let a = item(&q, "npm://a");
        assert_eq!(a.state, State::Published);
        assert_eq!(a.reason_codes, vec![Code::Deprecated]);
        assert_eq!(a.upkeep.checked.as_deref(), Some("2026-12-29"));
        assert_eq!(
            state(&q, "npm://b"),
            State::Ready,
            "an update the catalogs lag on"
        );
        assert_eq!(state(&q, "npm://q"), State::Quarantined);
        let c = item(&q, "npm://c");
        assert_eq!((c.state, c.attempts), (State::Published, 0));
        assert_eq!(c.note.as_deref(), Some("503"));
        assert_eq!(c.upkeep.checked.as_deref(), Some("2026-12-29"));
        assert!(q.next(5, "2026-12-30").is_empty(), "checked this week");
        // The deprecation is a quarantine candidate in the report.
        let r = q.report(5, "2026-12-30");
        assert!(r.contains("**Quarantine candidates**"), "{r}");
        assert!(r.contains("`a`: 1.0.0 is deprecated upstream"), "{r}");
        assert!(
            r.contains("**Quarantined:** 1: `q` 1.0.0: r (since 2026-12-01)"),
            "{r}"
        );
    }

    #[test]
    fn the_report_lists_advisories_and_their_candidates() {
        let mut q = Queue::new();
        let mut a = published("npm://a", "a", "1.0.0");
        a.upkeep.advisories = Some(Advisories {
            total: 3,
            fixable: 1,
            worst: Some("critical".into()),
            severe_unfixed: vec!["CVE-2".into()],
        });
        let mut b = published("npm://b", "b", "1.0.0");
        b.state = State::Ready;
        b.planned_version = Some("1.1.0".into());
        b.reason_codes = vec![Code::VersionYanked];
        b.upkeep.advisories = Some(Advisories {
            total: 1,
            fixable: 1,
            worst: None,
            severe_unfixed: vec![],
        });
        let mut c = published("npm://c", "c", "1.0.0");
        c.state = State::Stale;
        let mut d = published("npm://d", "d", "1.0.0");
        d.upkeep.advisories = Some(Advisories {
            total: 18,
            fixable: 0,
            worst: None,
            severe_unfixed: vec![],
        });
        assert!(!d.remedial(), "base CVEs no update fixes");
        q.items = vec![a, b, c, d];
        let r = q.report(5, "2026-12-29");
        assert!(
            r.contains("**Published cans with known advisories:** 2: `a` 3 (1 with a fix, worst critical), `b` 1 (1 with a fix, an update in progress)"),
            "{r}"
        );
        assert!(
            r.contains("`a`: critical or high without a fix: CVE-2"),
            "{r}"
        );
        assert!(r.contains("`b`: 1.1.0 is yanked upstream"), "{r}");
        assert!(r.contains("`c`: no source lists it any more"), "{r}");
        assert!(!r.contains("`d` 18"), "{r}");
        assert!(
            r.contains(
                "**Advisories without a fixed version or a severity:** 1 can, 18 to 18 each"
            ),
            "{r}"
        );
        assert!(!r.contains("**Quarantined:**"), "{r}");
    }

    #[test]
    fn remedial_updates_are_drafted_first_and_a_quarantined_can_survives_a_closed_pr() {
        let mut q = Queue::new();
        let ready = |id: &str, name: &str| Item {
            state: State::Ready,
            ..published(id, name, "1.0.0")
        };
        let mut fix = ready("npm://z", "z");
        fix.upkeep.quarantine = Some(QuarantineRecord {
            reason: "r".into(),
            since: "2026-12-01".into(),
        });
        q.items = vec![ready("npm://a", "a"), fix];
        assert_eq!(q.drafts(5), ["npm://z", "npm://a"]);
        let mut quar = published("npm://q", "q", "1.0.0");
        quar.state = State::Quarantined;
        quar.draft = Some("q".into());
        q.items = vec![quar];
        q.sync(&[Pull {
            number: 3,
            branch: format!("{UPDATE_BRANCH}q"),
            state: PullState::Closed,
            checks: vec![],
            test_calls: false,
        }])
        .expect("ok");
        assert_eq!(state(&q, "npm://q"), State::Quarantined);
        assert_eq!(days_between("2026-12-01", "2026-12-29"), Ok(28));
    }
}
