//! The Can Factory's metrics (15.9; the second brief §15): one row a day, computed from the
//! queue alone, kept as `factory/metrics.json` in cantainer/cans. Pure, like the queue: the same
//! queue, date and earlier rows give the same bytes. Nothing here comes from users: no
//! telemetry, only what the factory itself did.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::queue::{self, Item, PullState, Queue, State};

/// The metrics file's schema.
pub const METRICS_SCHEMA: u32 = 1;

/// Rows kept, at most (the oldest go first).
pub const MAX_ROWS: usize = 400;

/// The rows a report compares the newest with: this many runs back.
pub const TREND_ROWS: usize = 7;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub schema_version: u32,
    /// Oldest first, one per date.
    #[serde(default)]
    pub rows: Vec<Row>,
}

/// One day's figures.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub date: String,
    pub items: u32,
    /// Recipes: published cans, whatever their items' state.
    pub published: u32,
    pub states: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub levels: BTreeMap<String, u32>,
    /// Items by ecosystem (`npm`, `pypi`, `github`, `other`).
    pub ecosystems: BTreeMap<String, u32>,
    /// The last plans' reason codes, by ecosystem: the blockers.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reasons: BTreeMap<String, BTreeMap<String, u32>>,
    /// The factory's pull requests as the queue records them (the newest per item).
    pub pulls: Pulls,
    /// How long items have waited on a person, in days, by state (`ready`,
    /// `review_required`, `qualified`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub waiting: BTreeMap<String, Age>,
    /// Published cans with an update known, and since when.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub updates_open: BTreeMap<String, String>,
    /// Updates published since the row before, and how many days each took.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates_done: Vec<Done>,
    pub advisories: AdvisoryCounts,
    pub quarantined: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pulls {
    pub open: u32,
    pub merged: u32,
    pub closed: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Age {
    pub count: u32,
    pub median: i64,
    pub max: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Done {
    pub id: String,
    pub days: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryCounts {
    /// Published cans with any.
    pub cans: u32,
    pub total: u32,
    pub fixable: u32,
    pub severe_unfixed: u32,
}

/// An item's ecosystem, by its reference's scheme.
fn ecosystem(i: &Item) -> String {
    match i.candidate_id.split_once("://").map(|(s, _)| s) {
        Some(s @ ("npm" | "pypi" | "github")) => s.to_string(),
        _ => "other".into(),
    }
}

/// A value's JSON spelling (`review_required`).
fn spelled(v: &impl Serialize) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl Metrics {
    pub fn new() -> Metrics {
        Metrics {
            schema_version: METRICS_SCHEMA,
            rows: Vec::new(),
        }
    }

    /// Reads a metrics file. Unknown fields, another schema, or dates out of order are refused.
    pub fn from_json(bytes: &[u8]) -> Result<Metrics, String> {
        let m: Metrics = serde_json::from_slice(bytes).map_err(|e| format!("metrics: {e}"))?;
        if m.schema_version != METRICS_SCHEMA {
            return Err(format!(
                "metrics: schema_version {} is not supported (this reads {METRICS_SCHEMA})",
                m.schema_version
            ));
        }
        if m.rows.windows(2).any(|w| w[0].date >= w[1].date) {
            return Err("metrics: rows must be in date order, one per date".into());
        }
        Ok(m)
    }

    /// The file: two-space indented, a final newline.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("metrics serialise");
        s.push('\n');
        s
    }

    /// Adds `today`'s row for `q` (replacing a row of the same date: a run again that day), at
    /// most [`MAX_ROWS`]. A date before the newest row's is refused.
    pub fn record(&mut self, q: &Queue, today: &str) -> Result<(), String> {
        queue::check_date(today)?;
        if self.rows.last().is_some_and(|r| r.date.as_str() > today) {
            return Err(format!("metrics: {today} is before the newest row's date"));
        }
        if self.rows.last().is_some_and(|r| r.date == today) {
            self.rows.pop();
        }
        let row = Row::of(q, today, self.rows.last())?;
        self.rows.push(row);
        let extra = self.rows.len().saturating_sub(MAX_ROWS);
        self.rows.drain(..extra);
        Ok(())
    }

    /// The report's section: the newest row against the one [`TREND_ROWS`] runs back (or the
    /// oldest). Markdown; empty without rows.
    pub fn trend(&self) -> String {
        let Some(now) = self.rows.last() else {
            return String::new();
        };
        let then = &self.rows[self.rows.len().saturating_sub(TREND_ROWS + 1)];
        let state = |r: &Row, s: &str| r.states.get(s).copied().unwrap_or(0);
        let mut s = format!(
            "\n### Factory metrics, {} (against {})\n\n",
            now.date, then.date
        );
        s += "| | Now | Then |\n|---|---|---|\n";
        let mut line = |what: &str, a: String, b: String| s += &format!("| {what} | {a} | {b} |\n");
        line("Items", now.items.to_string(), then.items.to_string());
        line(
            "Published cans",
            now.published.to_string(),
            then.published.to_string(),
        );
        for st in [
            "qualified",
            "review_required",
            "ready",
            "unsupported",
            "failed",
        ] {
            line(st, state(now, st).to_string(), state(then, st).to_string());
        }
        line(
            "Pull requests open",
            now.pulls.open.to_string(),
            then.pulls.open.to_string(),
        );
        line(
            "Pull requests merged",
            now.pulls.merged.to_string(),
            then.pulls.merged.to_string(),
        );
        line(
            "Updates in progress",
            now.updates_open.len().to_string(),
            then.updates_open.len().to_string(),
        );
        line(
            "Advisories (cans)",
            format!("{} ({})", now.advisories.total, now.advisories.cans),
            format!("{} ({})", then.advisories.total, then.advisories.cans),
        );
        line(
            "Quarantined",
            now.quarantined.to_string(),
            then.quarantined.to_string(),
        );
        let wait = |r: &Row, st: &str| {
            r.waiting
                .get(st)
                .map_or("-".to_string(), |a| format!("{} (max {})", a.median, a.max))
        };
        line(
            "Days waiting for review, median",
            wait(now, "review_required"),
            wait(then, "review_required"),
        );
        line(
            "Days qualified, waiting to merge, median",
            wait(now, "qualified"),
            wait(then, "qualified"),
        );
        let done: Vec<&Done> = self
            .rows
            .iter()
            .skip(self.rows.len().saturating_sub(TREND_ROWS))
            .flat_map(|r| &r.updates_done)
            .collect();
        if !done.is_empty() {
            let mut days: Vec<i64> = done.iter().map(|d| d.days).collect();
            days.sort_unstable();
            s += &format!(
                "\n**Updates published in these runs:** {}, median {} days from known to published\n",
                done.len(),
                days[days.len() / 2]
            );
        }
        s
    }
}

impl Row {
    /// `q`'s figures on `today`, after `prev` (for what changed since).
    pub fn of(q: &Queue, today: &str, prev: Option<&Row>) -> Result<Row, String> {
        let mut r = Row {
            date: today.to_string(),
            items: count(q.items.len()),
            ..Row::default()
        };
        let mut waits: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for i in &q.items {
            *r.states.entry(spelled(&i.state)).or_default() += 1;
            if let Some(l) = i.level {
                *r.levels.entry(spelled(&l)).or_default() += 1;
            }
            let eco = ecosystem(i);
            *r.ecosystems.entry(eco.clone()).or_default() += 1;
            for c in &i.reason_codes {
                *r.reasons
                    .entry(eco.clone())
                    .or_default()
                    .entry(spelled(c))
                    .or_default() += 1;
            }
            if let Some(p) = &i.pr {
                match p.state {
                    PullState::Open => r.pulls.open += 1,
                    PullState::Merged => r.pulls.merged += 1,
                    PullState::Closed => r.pulls.closed += 1,
                }
            }
            let waiting = matches!(
                i.state,
                State::Ready | State::ReviewRequired | State::Qualified
            );
            if let Some(since) = i
                .upkeep
                .since
                .as_ref()
                .filter(|s| waiting && s.state == i.state)
            {
                waits
                    .entry(spelled(&i.state))
                    .or_default()
                    .push(queue::days_between(&since.date, today)?.max(0));
            }
            if i.recipe.is_some() {
                r.published += 1;
                if let Some(since) = &i.upkeep.update_since {
                    r.updates_open.insert(i.candidate_id.clone(), since.clone());
                }
                if let Some(a) = &i.upkeep.advisories {
                    r.advisories.cans += 1;
                    r.advisories.total += a.total;
                    r.advisories.fixable += a.fixable;
                    r.advisories.severe_unfixed += count(a.severe_unfixed.len());
                }
                if i.upkeep.quarantine.is_some() {
                    r.quarantined += 1;
                }
            }
        }
        for (state, mut days) in waits {
            days.sort_unstable();
            r.waiting.insert(
                state,
                Age {
                    count: count(days.len()),
                    median: days[days.len() / 2],
                    max: *days.last().expect("one at least"),
                },
            );
        }
        // An update known before that is no longer in progress, its can at its recipe's
        // version again: published (a can whose recipe went is no update done).
        if let Some(prev) = prev {
            for (id, since) in &prev.updates_open {
                if r.updates_open.contains_key(id) {
                    continue;
                }
                let published = q.items.iter().any(|i| {
                    &i.candidate_id == id
                        && i.recipe.is_some()
                        && matches!(i.state, State::Published | State::Quarantined)
                });
                if published {
                    r.updates_done.push(Done {
                        id: id.clone(),
                        days: queue::days_between(since, today)?.max(0),
                    });
                }
            }
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{Advisories, PullRecord, QuarantineRecord, Since, Upkeep};

    fn item(id: &str, state: State) -> Item {
        serde_json::from_value(serde_json::json!({
            "candidate_id": id,
            "source_refs": ["backlog:x"],
            "priority": "P1",
            "state": state,
        }))
        .expect("an item")
    }

    fn queue(items: Vec<Item>) -> Queue {
        let mut q = Queue::new();
        q.items = items;
        q.items.sort_by(|a, b| a.candidate_id.cmp(&b.candidate_id));
        q
    }

    #[test]
    fn a_row_counts_states_ecosystems_reasons_pulls_and_waits() {
        let mut a = item("npm://a", State::ReviewRequired);
        a.reason_codes = vec![crate::plan::Code::LicenseUnknown];
        a.upkeep.since = Some(Since {
            state: State::ReviewRequired,
            date: "2026-12-20".into(),
        });
        a.pr = Some(PullRecord {
            number: 7,
            state: PullState::Open,
            failed: vec![],
            pending: 0,
        });
        a.level = Some(crate::queue::Level::Built);
        let mut b = item("pypi://b", State::ReviewRequired);
        b.upkeep.since = Some(Since {
            state: State::ReviewRequired,
            date: "2026-12-28".into(),
        });
        // A stale `since` (another state) isn't counted as waiting.
        let mut c = item("github://o/c", State::Qualified);
        c.upkeep.since = Some(Since {
            state: State::Testing,
            date: "2026-12-01".into(),
        });
        c.pr = Some(PullRecord {
            number: 8,
            state: PullState::Merged,
            failed: vec![],
            pending: 0,
        });
        let mut d = item("npm://d", State::Published);
        d.recipe = Some("recipes/d/Canfile".into());
        d.upkeep.advisories = Some(Advisories {
            total: 3,
            fixable: 2,
            worst: Some("high".into()),
            severe_unfixed: vec!["CVE-1".into()],
        });
        let mut e = item("npm://e", State::Quarantined);
        e.recipe = Some("recipes/e/Canfile".into());
        e.upkeep.quarantine = Some(QuarantineRecord {
            reason: "r".into(),
            since: "2026-12-01".into(),
        });
        e.pr = Some(PullRecord {
            number: 9,
            state: PullState::Closed,
            failed: vec![],
            pending: 0,
        });
        let f = item("cargo://f", State::Discovered);
        let r = Row::of(&queue(vec![a, b, c, d, e, f]), "2026-12-29", None).expect("ok");
        assert_eq!(r.items, 6);
        assert_eq!(r.published, 2);
        assert_eq!(r.states["review_required"], 2);
        assert_eq!(r.levels["built"], 1);
        assert_eq!(r.ecosystems["npm"], 3);
        assert_eq!(r.ecosystems["other"], 1);
        assert_eq!(r.reasons["npm"]["LICENSE_UNKNOWN"], 1);
        assert_eq!(
            r.pulls,
            Pulls {
                open: 1,
                merged: 1,
                closed: 1
            }
        );
        assert_eq!(
            r.waiting["review_required"],
            Age {
                count: 2,
                median: 9,
                max: 9
            }
        );
        assert!(!r.waiting.contains_key("qualified"));
        assert_eq!(
            r.advisories,
            AdvisoryCounts {
                cans: 1,
                total: 3,
                fixable: 2,
                severe_unfixed: 1
            }
        );
        assert_eq!(r.quarantined, 1);
    }

    #[test]
    fn an_update_published_is_counted_with_its_lead_time() {
        let mut u = item("npm://u", State::Ready);
        u.recipe = Some("recipes/u/Canfile".into());
        u.upkeep = Upkeep {
            update_since: Some("2026-12-20".into()),
            ..Upkeep::default()
        };
        let mut gone = item("npm://gone", State::Ready);
        gone.recipe = Some("recipes/gone/Canfile".into());
        gone.upkeep.update_since = Some("2026-12-21".into());
        let mut still = item("npm://still", State::Testing);
        still.recipe = Some("recipes/still/Canfile".into());
        still.upkeep.update_since = Some("2026-12-24".into());
        let mut m = Metrics::new();
        m.record(
            &queue(vec![u.clone(), gone.clone(), still.clone()]),
            "2026-12-25",
        )
        .expect("ok");
        assert_eq!(m.rows[0].updates_open.len(), 3);
        // u is published at its new version; gone's recipe was removed: no update done.
        u.state = State::Published;
        u.upkeep.update_since = None;
        gone.state = State::Queued;
        gone.recipe = None;
        gone.upkeep.update_since = None;
        m.record(&queue(vec![u, gone, still]), "2026-12-29")
            .expect("ok");
        assert!(m.rows[1].updates_open.contains_key("npm://still"));
        assert_eq!(
            m.rows[1].updates_done,
            vec![Done {
                id: "npm://u".into(),
                days: 9
            }]
        );
        let t = m.trend();
        assert!(t.contains("2026-12-29 (against 2026-12-25)"), "{t}");
        assert!(
            t.contains("**Updates published in these runs:** 1, median 9 days"),
            "{t}"
        );
    }

    #[test]
    fn rows_are_one_a_date_in_order_and_capped() {
        let q = queue(vec![item("npm://a", State::Queued)]);
        let mut m = Metrics::new();
        assert_eq!(m.trend(), "");
        m.record(&q, "2026-01-01").expect("ok");
        m.record(&q, "2026-01-01").expect("ok");
        assert_eq!(
            m.rows.len(),
            1,
            "a second run the same day replaces the row"
        );
        assert!(
            m.record(&q, "2025-12-31")
                .expect_err("refused")
                .contains("before")
        );
        assert!(m.record(&q, "2026-13-01").is_err());
        for n in 1..=(MAX_ROWS as i64 + 5) {
            let d = queue::add_days("2026-01-01", n).expect("ok");
            m.record(&q, &d).expect("ok");
        }
        assert_eq!(m.rows.len(), MAX_ROWS);
        assert_eq!(
            m.rows[0].date,
            queue::add_days("2026-01-01", 6).expect("ok")
        );
        let back = Metrics::from_json(m.to_json().as_bytes()).expect("ok");
        assert_eq!(back, m);
        let t = m.trend();
        assert!(t.contains("| Items | 1 | 1 |"), "{t}");
        assert!(
            t.contains("| Days waiting for review, median | - | - |"),
            "{t}"
        );
    }

    #[test]
    fn a_bad_metrics_file_is_refused() {
        assert!(
            Metrics::from_json(b"{")
                .expect_err("refused")
                .starts_with("metrics:")
        );
        assert!(
            Metrics::from_json(br#"{"schema_version": 2}"#)
                .expect_err("refused")
                .contains("not supported")
        );
        let row = |d: &str| {
            serde_json::to_value(Row {
                date: d.into(),
                ..Row::default()
            })
            .expect("ok")
        };
        let two = serde_json::json!({"schema_version": 1, "rows": [row("2026-01-02"), row("2026-01-01")]});
        assert!(
            Metrics::from_json(two.to_string().as_bytes())
                .expect_err("refused")
                .contains("date order")
        );
    }
}
