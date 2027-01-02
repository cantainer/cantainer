//! `cant scan`: run a scanner on a can's exact contents, confined like any cant, and keep its
//! SARIF report next to the can (design/PLAN-MCP-CANS.md 7.1).
//!
//! `cant` knows no scanner. A **scanner definition** (`~/.config/cantainer/scanners/NAME.toml`
//! or `/etc/cantainer/scanners/NAME.toml`) says how to run one: the cant or can to run, its
//! arguments with placeholders for what it may see (`{root}`, `{sbom}`, `{out}`, `{here}`),
//! the exit codes that mean the scan finished, and optionally a converter (another cant) for
//! scanners that don't write SARIF. Each placeholder becomes a `--grant` on the scanner's run,
//! and nothing else is added: its network, caches and environment are its own manifest's.
//!
//! The scanner runs as a child `cant run`, so everything `cant run` does applies unchanged
//! (Landlock, seccomp, allow lists, approval of a can from a registry). Its output is read
//! with a size limit, must be SARIF 2.1.0, and is stored with a record under the can's
//! directory, `<data>/cans/<digest>/reports/`, so it goes when the can does.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

/// The most output a scanner (or its converter) may hand back: it comes from a program we
/// don't trust, and `cant` reads it into memory.
pub const MAX_REPORT: u64 = 64 * 1024 * 1024;

/// The file name `{out}` stands for, in a fresh directory.
const OUT_FILE: &str = "report.sarif";

/// One program to run: a cant name, a manifest path, a can directory or a registry reference,
/// and its arguments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub run: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// A scanner definition, as read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub run: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Exit codes that mean the scan finished (findings or not).
    #[serde(default = "default_ok_exit")]
    pub ok_exit: Vec<i32>,
    /// A cant that turns the scanner's output (on its stdin) into SARIF (on its stdout).
    pub convert: Option<Step>,
}

fn default_ok_exit() -> Vec<i32> {
    vec![0]
}

/// What a placeholder stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placeholder {
    /// The can's installed files.
    Root,
    /// The can's SBOM.
    Sbom,
    /// The file the scanner writes its report to.
    Out,
    /// The definition's directory.
    Here,
}

impl Placeholder {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "root" => Some(Placeholder::Root),
            "sbom" => Some(Placeholder::Sbom),
            "out" => Some(Placeholder::Out),
            "here" => Some(Placeholder::Here),
            _ => None,
        }
    }
}

/// The pieces of `arg`: literal text and placeholders. A placeholder is `{` lowercase letters
/// or `_` `}`; any other brace is literal (`{a: .b}` in a jq filter). An unknown name is an
/// error, so a typo never reaches a scanner as text.
fn pieces(arg: &str) -> Result<Vec<Result<&str, Placeholder>>, String> {
    let mut out = Vec::new();
    let mut rest = arg;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let word_len = after
            .find(|c: char| !(c.is_ascii_lowercase() || c == '_'))
            .unwrap_or(after.len());
        if word_len == 0 || !after[word_len..].starts_with('}') {
            out.push(Ok(&rest[..=open]));
            rest = after;
            continue;
        }
        let word = &after[..word_len];
        let p = Placeholder::from_name(word).ok_or_else(|| {
            format!(
                "unknown placeholder {{{word}}} in `{arg}` (known: {{root}}, {{sbom}}, {{out}}, \
                 {{here}}; text with braces belongs in a file under {{here}})"
            )
        })?;
        if open > 0 {
            out.push(Ok(&rest[..open]));
        }
        out.push(Err(p));
        rest = &after[word_len + 1..];
    }
    if !rest.is_empty() {
        out.push(Ok(rest));
    }
    Ok(out)
}

/// The placeholders `args` use.
fn used(args: &[String]) -> Result<Vec<Placeholder>, String> {
    let mut found = Vec::new();
    for arg in args {
        for piece in pieces(arg)? {
            if let Err(p) = piece
                && !found.contains(&p)
            {
                found.push(p);
            }
        }
    }
    Ok(found)
}

impl Definition {
    /// Parses and checks a definition. `from_file`: it was read from a file, so `{here}` has a
    /// meaning.
    pub fn parse(text: &str, from_file: bool) -> Result<Self, String> {
        let d: Definition = toml::from_str(text).map_err(|e| e.message().to_string())?;
        d.check(from_file)?;
        Ok(d)
    }

    /// The definition `cant scan CAN -- SCANNER ARGS...` stands for.
    pub fn ad_hoc(command: &[String], ok_exit: &[i32]) -> Result<Self, String> {
        let (run, args) = command.split_first().ok_or("no scanner given after --")?;
        let d = Definition {
            run: run.clone(),
            args: args.to_vec(),
            ok_exit: if ok_exit.is_empty() {
                default_ok_exit()
            } else {
                ok_exit.to_vec()
            },
            convert: None,
        };
        d.check(false)?;
        Ok(d)
    }

    fn check(&self, from_file: bool) -> Result<(), String> {
        if self.run.trim().is_empty() {
            return Err("`run` is empty: name the scanner's cant or can".into());
        }
        if self.ok_exit.is_empty() {
            return Err("`ok_exit` is empty: no exit code would count as a finished scan".into());
        }
        let scanner = used(&self.args)?;
        if !from_file && scanner.contains(&Placeholder::Here) {
            return Err("{here} needs a scanner definition file".into());
        }
        if let Some(convert) = &self.convert {
            if convert.run.trim().is_empty() {
                return Err("`convert.run` is empty: name the converter's cant".into());
            }
            if used(&convert.args)?.iter().any(|p| *p != Placeholder::Here) {
                return Err(
                    "a converter's arguments may use only {here}: it reads the scanner's output \
                     on stdin and sees nothing else"
                        .into(),
                );
            }
        }
        Ok(())
    }

    /// Whether the scanner writes its report to `{out}` (otherwise to stdout).
    pub fn uses_out(&self) -> bool {
        used(&self.args).is_ok_and(|u| u.contains(&Placeholder::Out))
    }
}

/// Where the placeholders point for one scan.
#[derive(Debug, Clone)]
pub struct Places {
    pub root: PathBuf,
    pub sbom: PathBuf,
    /// The directory `{out}`'s file is in, if the scanner uses it.
    pub out_dir: Option<PathBuf>,
    /// The definition's directory, if it came from a file.
    pub here: Option<PathBuf>,
}

impl Places {
    fn path(&self, p: Placeholder) -> Option<PathBuf> {
        match p {
            Placeholder::Root => Some(self.root.clone()),
            Placeholder::Sbom => Some(self.sbom.clone()),
            Placeholder::Out => self.out_dir.as_ref().map(|d| d.join(OUT_FILE)),
            Placeholder::Here => self.here.clone(),
        }
    }

    /// The `--grant` a placeholder needs: read for the can's files, its SBOM and the
    /// definition's directory; read-write for `{out}`'s directory only.
    fn grant(&self, p: Placeholder) -> Option<String> {
        let (path, access) = match p {
            Placeholder::Out => (self.out_dir.clone()?, "rw"),
            _ => (self.path(p)?, "r"),
        };
        Some(format!("{}:{access}", path.display()))
    }
}

/// Arguments with their placeholders filled in, and the grants they need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expanded {
    pub args: Vec<String>,
    pub grants: Vec<String>,
}

/// Fills in `args`' placeholders.
pub fn expand(args: &[String], places: &Places) -> Result<Expanded, String> {
    let mut out = Expanded {
        args: Vec::new(),
        grants: Vec::new(),
    };
    for arg in args {
        let mut text = String::new();
        for piece in pieces(arg)? {
            match piece {
                Ok(literal) => text.push_str(literal),
                Err(p) => {
                    let path = places
                        .path(p)
                        .ok_or_else(|| format!("nothing for {:?} to stand for here", p))?;
                    let path = path
                        .to_str()
                        .ok_or_else(|| format!("{} is not UTF-8", path.display()))?;
                    text.push_str(path);
                    let grant = places.grant(p).unwrap_or_default();
                    if !out.grants.contains(&grant) {
                        out.grants.push(grant);
                    }
                }
            }
        }
        out.args.push(text);
    }
    Ok(out)
}

/// What a SARIF report says, counted.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    /// Each run's tool, `name version` (or `name`).
    pub tools: Vec<String>,
    pub results: u64,
    /// Results by SARIF level: error, warning, note, none.
    pub levels: BTreeMap<String, u64>,
    /// Results whose rule or result has a `security-severity` (GitHub's convention), by
    /// critical / high / medium / low.
    pub severities: BTreeMap<String, u64>,
    /// Why the scan didn't cover everything, when a run says so (`invocations[]`
    /// `executionSuccessful: false`, its notifications as reasons). An incomplete report is
    /// never a clean one: it shows as incomplete, and no approval policy accepts it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
}

/// At most this many reasons of an incomplete report are kept, each at most this long.
const INCOMPLETE_REASONS: usize = 5;
const REASON_CHARS: usize = 200;

/// A reason as printable text: control characters dropped, cut to [`REASON_CHARS`].
fn reason_text(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim();
    match clean.char_indices().nth(REASON_CHARS) {
        Some((cut, _)) => format!("{}…", &clean[..cut]),
        None => clean.to_string(),
    }
}

impl Summary {
    /// `no results`, or `3 results: 2 error, 1 warning; security severity: 1 high`; an
    /// incomplete report starts with `incomplete (REASON): `.
    pub fn line(&self) -> String {
        let counts = self.counts();
        match self.incomplete.first() {
            None => counts,
            Some(first) => {
                let more = self.incomplete.len() - 1;
                let more = if more > 0 {
                    format!(" and {more} more")
                } else {
                    String::new()
                };
                format!("incomplete ({first}{more}): {counts}")
            }
        }
    }

    fn counts(&self) -> String {
        if self.results == 0 {
            return "no results".into();
        }
        let join = |m: &BTreeMap<String, u64>, order: &[&str]| {
            order
                .iter()
                .filter_map(|k| m.get(*k).map(|n| format!("{n} {k}")))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut line = format!(
            "{} result{}: {}",
            self.results,
            if self.results == 1 { "" } else { "s" },
            join(&self.levels, &["error", "warning", "note", "none"])
        );
        if !self.severities.is_empty() {
            line.push_str("; security severity: ");
            line.push_str(&join(
                &self.severities,
                &["critical", "high", "medium", "low"],
            ));
        }
        line
    }
}

/// GitHub's bands for a CVSS-like `security-severity` score.
fn severity_band(score: f64) -> Option<&'static str> {
    match score {
        s if s >= 9.0 => Some("critical"),
        s if s >= 7.0 => Some("high"),
        s if s >= 4.0 => Some("medium"),
        s if s > 0.0 => Some("low"),
        _ => None,
    }
}

/// A `security-severity` property: a number, or a string holding one.
fn severity_of(props: Option<&serde_json::Value>) -> Option<f64> {
    let v = props?.get("security-severity")?;
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Checks that `bytes` is a SARIF 2.1.0 log and counts its results. Anything else is refused:
/// a report that can't be read must never count as a clean scan.
pub fn check_sarif(bytes: &[u8]) -> Result<Summary, String> {
    use serde_json::Value;
    let log: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("not SARIF: not JSON ({e})"))?;
    if log.get("version").and_then(Value::as_str) != Some("2.1.0") {
        return Err("not SARIF 2.1.0: `version` must be \"2.1.0\"".into());
    }
    let runs = log
        .get("runs")
        .and_then(Value::as_array)
        .filter(|r| !r.is_empty())
        .ok_or("not SARIF: no `runs`")?;
    let mut summary = Summary::default();
    for run in runs {
        incomplete_of(run, &mut summary.incomplete);
        let driver = run.pointer("/tool/driver");
        let name = driver
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .filter(|n| !n.trim().is_empty())
            .ok_or("not SARIF: a run without `tool.driver.name`")?;
        let version = driver
            .and_then(|d| d.get("semanticVersion").or_else(|| d.get("version")))
            .and_then(Value::as_str);
        summary.tools.push(match version {
            Some(v) => format!("{name} {v}"),
            None => name.to_string(),
        });
        let rules = driver
            .and_then(|d| d.get("rules"))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let results = match run.get("results") {
            None | Some(Value::Null) => continue,
            Some(Value::Array(r)) => r,
            Some(_) => return Err("not SARIF: `results` is not an array".into()),
        };
        for result in results {
            let rule = result
                .get("ruleIndex")
                .and_then(Value::as_u64)
                .and_then(|i| rules.get(usize::try_from(i).ok()?))
                .or_else(|| {
                    let id = result.get("ruleId").and_then(Value::as_str)?;
                    rules
                        .iter()
                        .find(|r| r.get("id").and_then(Value::as_str) == Some(id))
                });
            // SARIF §3.27.10: the result's level, else its rule's default, else "warning";
            // a result whose kind isn't "fail" has level "none".
            let level = result
                .get("level")
                .and_then(Value::as_str)
                .or_else(|| match result.get("kind").and_then(Value::as_str) {
                    Some(kind) if kind != "fail" => Some("none"),
                    _ => None,
                })
                .or_else(|| {
                    rule?
                        .pointer("/defaultConfiguration/level")
                        .and_then(Value::as_str)
                })
                .unwrap_or("warning");
            if !matches!(level, "error" | "warning" | "note" | "none") {
                return Err(format!("not SARIF: unknown level `{level}`"));
            }
            summary.results += 1;
            *summary.levels.entry(level.to_string()).or_default() += 1;
            let score = severity_of(result.get("properties"))
                .or_else(|| severity_of(rule.and_then(|r| r.get("properties"))));
            if let Some(band) = score.and_then(severity_band) {
                *summary.severities.entry(band.to_string()).or_default() += 1;
            }
        }
    }
    Ok(summary)
}

/// A run's reasons for being incomplete, added to `out`: each invocation that says
/// `executionSuccessful: false` gives its notifications' texts, or one general reason.
fn incomplete_of(run: &serde_json::Value, out: &mut Vec<String>) {
    use serde_json::Value;
    let invocations = run
        .get("invocations")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for inv in invocations {
        if inv.get("executionSuccessful").and_then(Value::as_bool) != Some(false) {
            continue;
        }
        let said: Vec<String> = inv
            .get("toolExecutionNotifications")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|n| n.pointer("/message/text").and_then(Value::as_str))
            .map(reason_text)
            .filter(|t| !t.is_empty())
            .collect();
        let said = if said.is_empty() {
            vec!["the scanner says it didn't finish (executionSuccessful: false)".to_string()]
        } else {
            said
        };
        for r in said {
            if out.len() < INCOMPLETE_REASONS && !out.contains(&r) {
                out.push(r);
            }
        }
    }
}

/// Everything `r` yields, refusing more than `cap` bytes.
pub fn read_capped(r: impl Read, cap: u64) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    r.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("can't read the report: {e}"))?;
    if buf.len() as u64 > cap {
        return Err(format!(
            "the report is larger than {} MiB",
            cap / (1024 * 1024)
        ));
    }
    Ok(buf)
}

/// One child `cant run`.
#[derive(Debug, Clone)]
pub struct ChildRun<'a> {
    /// The `cant` executable.
    pub exe: &'a Path,
    /// `cant run` options passed through (`--offline`, `--approve-if-within NAME`).
    pub options: &'a [String],
    pub grants: &'a [String],
    pub run: &'a str,
    pub args: &'a [String],
}

impl ChildRun<'_> {
    /// The command line after the executable.
    pub fn argv(&self) -> Vec<String> {
        let mut argv = vec!["run".to_string()];
        argv.extend(self.options.iter().cloned());
        for g in self.grants {
            argv.push("--grant".into());
            argv.push(g.clone());
        }
        argv.push(self.run.to_string());
        argv.extend(self.args.iter().cloned());
        argv
    }

    /// Runs it: `stdin` fed to it (or nothing), its stdout captured (at most [`MAX_REPORT`])
    /// when `capture`, else sent to our stderr so `cant scan`'s stdout stays its own. Its
    /// stderr is ours. Returns its exit code (`None` if a signal ended it) and what it wrote.
    pub fn run(
        &self,
        stdin: Option<Vec<u8>>,
        capture: bool,
    ) -> Result<(Option<i32>, Vec<u8>), String> {
        let mut cmd = Command::new(self.exe);
        // It ends with `cant scan` (Linux), killed or not; started on this thread, which waits.
        let (name, value) = crate::supervise::parent_env();
        cmd.args(self.argv())
            .env(name, value)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(if capture {
                Stdio::piped()
            } else {
                Stdio::from(std::io::stderr())
            });
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("can't start {}: {e}", self.exe.display()))?;
        let feeder = match (stdin, child.stdin.take()) {
            (Some(bytes), Some(mut pipe)) => Some(std::thread::spawn(move || {
                // A converter that stops reading early just ends the write.
                let _ = pipe.write_all(&bytes);
            })),
            _ => None,
        };
        let output = match child.stdout.take() {
            Some(pipe) => read_capped(pipe, MAX_REPORT),
            None => Ok(Vec::new()),
        };
        if output.is_err() {
            let _ = child.kill();
        }
        let status = child
            .wait()
            .map_err(|e| format!("can't wait for {}: {e}", self.run))?;
        if let Some(f) = feeder {
            let _ = f.join();
        }
        Ok((status.code(), output?))
    }
}

/// A time as (year, month, day, hour, minute, second), UTC.
fn civil(seconds: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = seconds.div_euclid(86_400);
    let secs = seconds.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
}

/// `2026-12-15T10:15:00Z`.
pub fn iso(seconds: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil(seconds);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// `20261215T101500Z`, for file names.
fn compact(seconds: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil(seconds);
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Seconds since the epoch, now.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Writes `bytes` to `path` through a temporary file in the same directory, so a reader never
/// sees half a file.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let result = std::fs::write(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Stores a report in `reports` (created if missing): `<time>-<label>.sarif`, then its record
/// `<time>-<label>.json` (written last: a report without a record is incomplete). Returns the
/// record's path.
pub fn store(
    reports: &Path,
    label: &str,
    at: i64,
    sarif: &[u8],
    record: &serde_json::Value,
) -> Result<PathBuf, String> {
    store_as(reports, &format!("{}-{label}", compact(at)), sarif, record)
}

/// [`store`] under the file name `base` (`TIME-LABEL`), `-2`, `-3`… if taken.
fn store_as(
    reports: &Path,
    base: &str,
    sarif: &[u8],
    record: &serde_json::Value,
) -> Result<PathBuf, String> {
    let base = base.to_string();
    let io = |e: std::io::Error| format!("can't store the report in {}: {e}", reports.display());
    std::fs::create_dir_all(reports).map_err(io)?;
    let stem = (1..)
        .map(|n| {
            if n == 1 {
                base.clone()
            } else {
                format!("{base}-{n}")
            }
        })
        .find(|s| {
            !reports.join(format!("{s}.json")).exists()
                && !reports.join(format!("{s}.sarif")).exists()
        })
        .unwrap_or(base);
    write_atomic(&reports.join(format!("{stem}.sarif")), sarif).map_err(io)?;
    let mut text = serde_json::to_string_pretty(record).map_err(|e| e.to_string())?;
    text.push('\n');
    let path = reports.join(format!("{stem}.json"));
    write_atomic(&path, text.as_bytes()).map_err(io)?;
    Ok(path)
}

/// A fresh directory for `{out}`, readable only by us.
pub fn out_dir() -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt as _;
    let base = std::env::temp_dir();
    for n in 0..100u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        let dir = base.join(format!("cant-scan-{}-{nanos}-{n}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("can't create {}: {e}", dir.display())),
        }
    }
    Err(format!("can't create a directory in {}", base.display()))
}

/// A stored report, read back from its record (`TIME-LABEL.json`).
#[derive(Debug, Clone)]
pub struct Stored {
    pub record: PathBuf,
    /// The SARIF file next to it; `None` when it's gone.
    pub sarif: Option<PathBuf>,
    /// When the scan started, as recorded (`2026-12-15T18:40:44Z`).
    pub started: String,
    /// The definition's name, or `ad hoc: SCANNER` for `cant scan CAN -- SCANNER`.
    pub label: String,
    /// The scanner as its manifest names it (`gitleaks 8.30.1`), and its converter.
    pub tool: String,
    pub summary: Summary,
    /// Who vouched for it, for a report pulled with the can (`from.signer`); `None` for one
    /// scanned on this machine.
    pub signer: Option<String>,
    /// The record as stored.
    pub value: serde_json::Value,
}

impl Stored {
    /// Where it comes from: "signed by SIGNER" or "scanned here".
    pub fn origin(&self) -> String {
        match &self.signer {
            Some(s) => format!("signed by {s}"),
            None => "scanned here".to_string(),
        }
    }
}

impl Summary {
    /// The counts a record carries (`results`, `levels`, `security_severity`).
    pub fn from_record(record: &serde_json::Value) -> Self {
        let counts = |key: &str| -> BTreeMap<String, u64> {
            record[key]
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_u64()?)))
                        .collect()
                })
                .unwrap_or_default()
        };
        Summary {
            tools: record["tools"]
                .as_array()
                .map(|t| {
                    t.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default(),
            results: record["results"].as_u64().unwrap_or(0),
            levels: counts("levels"),
            severities: counts("security_severity"),
            incomplete: record["incomplete"]
                .as_array()
                .map(|t| {
                    t.iter()
                        .filter_map(|x| x.as_str().map(reason_text))
                        .take(INCOMPLETE_REASONS)
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
}

/// `name version` of a program a record names.
fn tool_name(tool: &serde_json::Value) -> String {
    let name = tool["name"].as_str().unwrap_or("?");
    match tool["version"].as_str() {
        Some(v) if !v.is_empty() => format!("{name} {v}"),
        _ => name.to_string(),
    }
}

/// Reads one record: the report it describes, or why it can't be used.
fn read_record(path: &Path, digest: &str) -> Result<Stored, String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("not a record: {e}"))?;
    match value["record_version"].as_u64() {
        Some(1) => {}
        other => {
            return Err(format!(
                "record version {} (written by a newer cant?)",
                other.map_or_else(|| "missing".to_string(), |v| v.to_string())
            ));
        }
    }
    let of = value["can"]["digest"].as_str().unwrap_or_default();
    if of != digest {
        return Err(format!("a record of another can ({of})"));
    }
    let label = match value["definition"]["name"].as_str() {
        Some(name) => name.to_string(),
        None => format!(
            "ad hoc: {}",
            value["definition"]["command"][0].as_str().unwrap_or("?")
        ),
    };
    let mut tool = tool_name(&value["scanner"]["tool"]);
    if !value["converter"].is_null() {
        tool = format!(
            "{tool}, converted by {}",
            tool_name(&value["converter"]["tool"])
        );
    }
    let sarif = path.with_extension("sarif");
    let mut summary = Summary::from_record(&value);
    // A record written before `cant` kept `incomplete` (0.0.67 and older): its SARIF says.
    if value.get("incomplete").is_none()
        && let Some(log) = std::fs::read(&sarif)
            .ok()
            .and_then(|b| check_sarif(&b).ok())
    {
        summary.incomplete = log.incomplete;
    }
    Ok(Stored {
        record: path.to_path_buf(),
        sarif: sarif.is_file().then_some(sarif),
        started: value["started"].as_str().unwrap_or_default().to_string(),
        label,
        tool,
        summary,
        signer: value["from"]["signer"].as_str().map(str::to_owned),
        value,
    })
}

/// The reports stored for the can in `can_dir` (whose digest is `digest`), newest first, and
/// the records that can't be used, with why. No `reports/` directory: none of either.
pub fn stored(can_dir: &Path, digest: &str) -> (Vec<Stored>, Vec<(PathBuf, String)>) {
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    let Ok(entries) = std::fs::read_dir(can_dir.join("reports")) else {
        return (good, bad);
    };
    let mut records: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    records.sort();
    for path in records {
        match read_record(&path, digest) {
            Ok(r) => good.push(r),
            Err(why) => bad.push((path, why)),
        }
    }
    // Newest first. Records carry whole seconds, so one second's reports go by when each
    // record was written, then by name (`fake-2` after `fake`).
    let written = |r: &Stored| std::fs::metadata(&r.record).and_then(|m| m.modified()).ok();
    good.sort_by(|a: &Stored, b: &Stored| {
        b.started
            .cmp(&a.started)
            .then_with(|| written(b).cmp(&written(a)))
            .then_with(|| b.record.file_stem().cmp(&a.record.file_stem()))
    });
    (good, bad)
}

/// What storing the reports pulled with a can did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PulledStored {
    /// Newly stored.
    pub kept: usize,
    /// Stored by an earlier pull already (the same bundle).
    pub already: usize,
    /// About another platform's build of the can: other bytes, not kept.
    pub other_platform: usize,
    /// Left out, and why.
    pub problems: Vec<String>,
}

/// A label from someone else's record, safe as part of a file name: the definition's name if
/// it is one (`gitleaks`), otherwise `report`.
fn safe_label(name: Option<&str>) -> String {
    match name {
        Some(n)
            if !n.is_empty()
                && n.len() <= 64
                && n.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) =>
        {
            n.to_string()
        }
        Some(_) => "report".to_string(),
        None => "adhoc".to_string(),
    }
}

/// `20261215T184044Z` from a record's `2026-12-15T18:40:44Z`, if it is one.
fn compact_of(iso: &str) -> Option<String> {
    let c: String = iso.chars().filter(|c| !matches!(c, '-' | ':')).collect();
    let b = c.as_bytes();
    (b.len() == 16
        && b[8] == b'T'
        && b[15] == b'Z'
        && b[..8].iter().chain(&b[9..15]).all(u8::is_ascii_digit))
    .then_some(c)
}

/// Stores the reports pulled with the can in `can_dir` (platform manifest `digest`): those
/// about this platform's build whose record and SARIF pass the checks a local scan's do, each
/// with `from` (who signed it, when, which bundle), once per bundle.
pub fn store_pulled(
    can_dir: &Path,
    digest: &str,
    pulled: &[cant_registry::signed::PulledReport],
) -> PulledStored {
    let mut out = PulledStored::default();
    let (existing, _) = stored(can_dir, digest);
    // Bundles stored before, and in this call (a registry may list one twice).
    let mut seen: std::collections::BTreeSet<String> = existing
        .iter()
        .filter_map(|s| s.value["from"]["bundle"].as_str().map(str::to_owned))
        .collect();
    for p in pulled {
        let record = &p.predicate["record"];
        if record["can"]["digest"].as_str() != Some(digest) {
            out.other_platform += 1;
            continue;
        }
        if seen.contains(&p.bundle) {
            out.already += 1;
            continue;
        }
        let checked = (|| {
            if record["record_version"].as_u64() != Some(1) {
                return Err("its record isn't version 1".to_string());
            }
            let started = record["started"]
                .as_str()
                .and_then(compact_of)
                .ok_or("its record has no start time".to_string())?;
            let sarif = serde_json::to_vec(&p.predicate["sarif"]).map_err(|e| e.to_string())?;
            check_sarif(&sarif)?;
            Ok((started, sarif))
        })();
        let (started, sarif) = match checked {
            Ok(c) => c,
            Err(e) => {
                out.problems
                    .push(format!("a report signed by {}: {e}", p.signer));
                continue;
            }
        };
        let mut record = record.clone();
        record["from"] = serde_json::json!({
            "signer": p.signer,
            "issuer": p.issuer,
            "logged": p.logged,
            "bundle": p.bundle,
        });
        let base = format!(
            "{started}-{}",
            safe_label(record["definition"]["name"].as_str())
        );
        match store_as(&can_dir.join("reports"), &base, &sarif, &record) {
            Ok(_) => {
                out.kept += 1;
                seen.insert(p.bundle.clone());
            }
            Err(e) => out.problems.push(e),
        }
    }
    out
}

/// The predicates to attest for the reports scanned on this machine (`cant scan --predicate`):
/// `{"record": …, "sarif": …}` each, newest first. Pulled reports aren't included: attesting
/// someone else's report is theirs to do.
pub fn predicates(reports: &[Stored]) -> Result<Vec<serde_json::Value>, String> {
    reports
        .iter()
        .filter(|r| r.signer.is_none())
        .map(|r| {
            let file = r
                .sarif
                .as_ref()
                .ok_or_else(|| format!("{}: its report is missing", r.record.display()))?;
            let text = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
            let sarif: serde_json::Value =
                serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", file.display()))?;
            Ok(serde_json::json!({ "record": r.value, "sarif": sarif }))
        })
        .collect()
}

/// The newest report of each label (`stored`'s order), and how many older ones there are.
pub fn latest_per_label(reports: &[Stored]) -> (Vec<&Stored>, usize) {
    let mut seen = Vec::new();
    let mut latest = Vec::new();
    for r in reports {
        if !seen.contains(&&r.label) {
            seen.push(&r.label);
            latest.push(r);
        }
    }
    let older = reports.len() - latest.len();
    (latest, older)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(out: bool, here: bool) -> Places {
        Places {
            root: "/data/cans/abc/root".into(),
            sbom: "/data/cans/abc/sbom.json".into(),
            out_dir: out.then(|| PathBuf::from("/tmp/cant-scan-1")),
            here: here.then(|| PathBuf::from("/etc/cantainer/scanners")),
        }
    }

    fn strings(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn definitions_parse_strictly() {
        let d = Definition::parse(
            "run = \"ghcr.io/cantainer/gitleaks\"\nargs = [\"dir\", \"{root}\"]\n",
            true,
        )
        .expect("valid");
        assert_eq!(d.ok_exit, vec![0]);
        assert!(!d.uses_out());
        let d = Definition::parse(
            "run = \"x\"\nargs = [\"--out={out}\"]\nok_exit = [0, 1]\n\
             [convert]\nrun = \"jq\"\nargs = [\"-f\", \"{here}/to-sarif.jq\"]\n",
            true,
        )
        .expect("valid");
        assert!(d.uses_out());
        assert_eq!(d.convert.expect("convert").run, "jq");

        for (text, want) in [
            ("run = \"x\"\nnetwork = true\n", "unknown field"),
            ("args = []\n", "missing field"),
            ("run = \" \"\n", "`run` is empty"),
            ("run = \"x\"\nok_exit = []\n", "`ok_exit` is empty"),
            (
                "run = \"x\"\nargs = [\"{rot}\"]\n",
                "unknown placeholder {rot}",
            ),
            (
                "run = \"x\"\n[convert]\nrun = \"\"\n",
                "`convert.run` is empty",
            ),
            (
                "run = \"x\"\n[convert]\nrun = \"jq\"\nargs = [\"{root}\"]\n",
                "may use only {here}",
            ),
            (
                "run = \"x\"\n[convert]\nrun = \"jq\"\nwhat = 1\n",
                "unknown field",
            ),
        ] {
            let e = Definition::parse(text, true).expect_err(text);
            assert!(e.contains(want), "{text}: {e}");
        }
        let e = Definition::parse("run = \"x\"\nargs = [\"{here}\"]\n", false).expect_err("here");
        assert!(e.contains("needs a scanner definition file"), "{e}");
    }

    #[test]
    fn the_ad_hoc_form_is_a_definition_without_a_file() {
        let d = Definition::ad_hoc(&strings(&["scanner", "{root}"]), &[]).expect("valid");
        assert_eq!(
            (d.run.as_str(), d.ok_exit.as_slice()),
            ("scanner", &[0][..])
        );
        let d = Definition::ad_hoc(&strings(&["scanner"]), &[0, 1]).expect("valid");
        assert_eq!(d.ok_exit, vec![0, 1]);
        assert!(Definition::ad_hoc(&[], &[]).is_err());
        assert!(Definition::ad_hoc(&strings(&["s", "{here}"]), &[]).is_err());
    }

    #[test]
    fn placeholders_expand_and_grant_exactly_what_they_name() {
        let e = expand(
            &strings(&[
                "scan",
                "{root}",
                "--sbom={sbom}",
                "-o",
                "{out}",
                "{a: .b}",
                "{}",
                "{x",
            ]),
            &places(true, false),
        )
        .expect("expands");
        assert_eq!(
            e.args,
            strings(&[
                "scan",
                "/data/cans/abc/root",
                "--sbom=/data/cans/abc/sbom.json",
                "-o",
                "/tmp/cant-scan-1/report.sarif",
                "{a: .b}",
                "{}",
                "{x"
            ])
        );
        assert_eq!(
            e.grants,
            strings(&[
                "/data/cans/abc/root:r",
                "/data/cans/abc/sbom.json:r",
                "/tmp/cant-scan-1:rw"
            ])
        );
        // Twice the same placeholder: one grant. Two in one argument.
        let e = expand(
            &strings(&["{here}/a", "{here}/b{root}"]),
            &places(false, true),
        )
        .expect("expands");
        assert_eq!(
            e.args,
            strings(&[
                "/etc/cantainer/scanners/a",
                "/etc/cantainer/scanners/b/data/cans/abc/root"
            ])
        );
        assert_eq!(
            e.grants,
            strings(&["/etc/cantainer/scanners:r", "/data/cans/abc/root:r"])
        );
        // Nothing to stand for: `{out}` without its directory, `{here}` without a file.
        assert!(expand(&strings(&["{out}"]), &places(false, false)).is_err());
        assert!(expand(&strings(&["{here}"]), &places(false, false)).is_err());
        assert!(expand(&strings(&["{nope}"]), &places(true, true)).is_err());
        let mut odd = places(false, false);
        odd.root = PathBuf::from(
            <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(vec![0xff]),
        );
        assert!(expand(&strings(&["{root}"]), &odd).is_err());
    }

    fn sarif(results: &str, rules: &str) -> String {
        format!(
            r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"fake","version":"1.2",
            "rules":[{rules}]}}}},"results":[{results}]}}]}}"#
        )
    }

    #[test]
    fn sarif_is_checked_and_counted() {
        let rules = r#"{"id":"R1","defaultConfiguration":{"level":"error"},
            "properties":{"security-severity":"8.1"}},
            {"id":"R2","properties":{"security-severity":9.5}}"#;
        let results = r#"{"ruleId":"R1"},{"ruleIndex":1,"level":"note"},
            {"ruleId":"R9"},{"kind":"pass"},{"level":"warning",
            "properties":{"security-severity":"5"}},{"level":"error",
            "properties":{"security-severity":"0.5"}},{"level":"none",
            "properties":{"security-severity":"0"}}"#;
        let s = check_sarif(sarif(results, rules).as_bytes()).expect("valid");
        assert_eq!(s.tools, vec!["fake 1.2"]);
        assert_eq!(s.results, 7);
        let levels: Vec<_> = s.levels.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        assert_eq!(
            levels,
            [("error", 2), ("none", 2), ("note", 1), ("warning", 2)]
        );
        let bands: Vec<_> = s.severities.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        assert_eq!(
            bands,
            [("critical", 1), ("high", 1), ("low", 1), ("medium", 1)]
        );
        assert_eq!(
            s.line(),
            "7 results: 2 error, 2 warning, 1 note, 2 none; security severity: 1 critical, \
             1 high, 1 medium, 1 low"
        );

        let empty = check_sarif(
            br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a","semanticVersion":"3"}}},
                {"tool":{"driver":{"name":"b"}},"results":[{"level":"note"}]}]}"#,
        )
        .expect("valid");
        assert_eq!(empty.tools, vec!["a 3", "b"]);
        assert_eq!(empty.line(), "1 result: 1 note");
        assert_eq!(
            check_sarif(sarif("", "").as_bytes()).expect("valid").line(),
            "no results"
        );

        for (bad, want) in [
            ("not json", "not JSON"),
            (r#"{"version":"2.0.0","runs":[]}"#, "2.1.0"),
            (r#"{"version":"2.1.0"}"#, "no `runs`"),
            (r#"{"version":"2.1.0","runs":[]}"#, "no `runs`"),
            (
                r#"{"version":"2.1.0","runs":[{"tool":{}}]}"#,
                "tool.driver.name",
            ),
            (
                r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":" "}}}]}"#,
                "tool.driver.name",
            ),
            (
                r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}},"results":{}}]}"#,
                "not an array",
            ),
            (
                r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"a"}},
                    "results":[{"level":"fatal"}]}]}"#,
                "unknown level",
            ),
        ] {
            let e = check_sarif(bad.as_bytes()).expect_err(bad);
            assert!(e.contains(want), "{bad}: {e}");
        }
    }

    #[test]
    fn reports_are_read_up_to_the_cap() {
        assert_eq!(read_capped(&b"abc"[..], 3).expect("fits"), b"abc");
        let e =
            read_capped(&vec![0u8; 3 * 1024 * 1024 + 1][..], 3 * 1024 * 1024).expect_err("too big");
        assert!(e.contains("larger than 3 MiB"), "{e}");
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("gone"))
            }
        }
        assert!(read_capped(Broken, 10).expect_err("fails").contains("gone"));
    }

    #[test]
    fn times_are_utc() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(1_797_337_845), "2026-12-15T12:30:45Z");
        assert_eq!(compact(1_797_337_845), "20261215T123045Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        assert!(now() > 1_700_000_000);
    }

    #[test]
    fn reports_are_stored_with_their_record_and_never_overwritten() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reports = dir.path().join("reports");
        let record = serde_json::json!({"scanner": "fake"});
        let first = store(&reports, "fake", 1_797_337_845, b"{}", &record).expect("stored");
        assert_eq!(first, reports.join("20261215T123045Z-fake.json"));
        assert_eq!(
            std::fs::read(reports.join("20261215T123045Z-fake.sarif")).expect("sarif"),
            b"{}"
        );
        let text = std::fs::read_to_string(&first).expect("record");
        assert!(
            text.contains("\"scanner\": \"fake\"") && text.ends_with('\n'),
            "{text}"
        );
        let second = store(&reports, "fake", 1_797_337_845, b"{}", &record).expect("stored");
        assert_eq!(second, reports.join("20261215T123045Z-fake-2.json"));
        // A place that can't be a directory.
        let file = dir.path().join("file");
        std::fs::write(&file, "").expect("write");
        assert!(store(&file.join("reports"), "x", 0, b"", &record).is_err());
        // A report that can't be written (a directory that refuses new files; root may write
        // anyway, as in a package build's container).
        if rustix::process::geteuid().is_root() {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("mkdir");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let e = store(&locked, "fake", 0, b"{}", &record).expect_err("read-only");
        assert!(e.contains("can't store the report"), "{e}");
        assert_eq!(std::fs::read_dir(&locked).expect("list").count(), 0);
    }

    /// A record as `cant scan` writes one, for the can `digest`.
    fn record(
        digest: &str,
        started: &str,
        name: Option<&str>,
        converter: bool,
    ) -> serde_json::Value {
        serde_json::json!({
            "record_version": 1,
            "can": {"digest": digest, "name": "x"},
            "definition": match name {
                Some(n) => serde_json::json!({"name": n}),
                None => serde_json::json!({"name": null, "command": ["/s/fake.toml", "{root}"]}),
            },
            "scanner": {"tool": {"name": "fake", "version": "1.0"}},
            "converter": if converter {
                serde_json::json!({"tool": {"name": "jq", "version": ""}})
            } else {
                serde_json::Value::Null
            },
            "started": started,
            "tools": ["fake 1.0"],
            "results": 3,
            "levels": {"error": 2, "warning": 1},
            "security_severity": {"high": 1},
        })
    }

    #[test]
    fn stored_reports_are_read_back_newest_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = "sha256:abc";
        assert_eq!(stored(dir.path(), d).0.len(), 0, "no reports/ at all");
        let reports = dir.path().join("reports");
        let put = |stem: &str, value: &serde_json::Value, sarif: bool| {
            store(&reports, "tmp", 0, b"{}", value).expect("stored");
            std::fs::rename(
                reports.join("19700101T000000Z-tmp.json"),
                reports.join(format!("{stem}.json")),
            )
            .expect("rename");
            let s = reports.join("19700101T000000Z-tmp.sarif");
            if sarif {
                std::fs::rename(&s, reports.join(format!("{stem}.sarif"))).expect("rename");
            } else {
                std::fs::remove_file(&s).expect("rm");
            }
        };
        put(
            "a-gl",
            &record(d, "2026-12-15T10:00:00Z", Some("gl"), false),
            true,
        );
        put(
            "b-gl",
            &record(d, "2026-12-16T10:00:00Z", Some("gl"), false),
            true,
        );
        put(
            "b-gl-2",
            &record(d, "2026-12-16T10:00:00Z", Some("gl"), false),
            false,
        );
        put(
            "c-adhoc",
            &record(d, "2026-12-14T10:00:00Z", None, true),
            true,
        );
        put(
            "d-other",
            &record("sha256:def", "2026-12-14T10:00:00Z", Some("gl"), false),
            true,
        );
        let mut newer = record(d, "2026-12-14T10:00:00Z", Some("gl"), false);
        newer["record_version"] = serde_json::json!(2);
        put("e-newer", &newer, true);
        std::fs::write(reports.join("f-broken.json"), "{").expect("write");
        std::fs::write(reports.join("orphan.sarif"), "{}").expect("write");

        let (good, bad) = stored(dir.path(), d);
        let names: Vec<_> = good
            .iter()
            .map(|r| {
                r.record
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(
            names,
            ["b-gl-2.json", "b-gl.json", "a-gl.json", "c-adhoc.json"]
        );
        assert_eq!(good[0].sarif, None, "its SARIF is gone");
        assert_eq!(good[1].sarif, Some(reports.join("b-gl.sarif")));
        assert_eq!(
            (good[0].label.as_str(), good[0].tool.as_str()),
            ("gl", "fake 1.0")
        );
        assert_eq!(good[3].label, "ad hoc: /s/fake.toml");
        assert_eq!(good[3].tool, "fake 1.0, converted by jq");
        assert_eq!(
            good[0].summary.line(),
            "3 results: 2 error, 1 warning; security severity: 1 high"
        );
        assert_eq!(good[0].summary.tools, ["fake 1.0"]);
        let why: Vec<_> = bad
            .iter()
            .map(|(p, w)| {
                (
                    p.file_name().expect("name").to_string_lossy().into_owned(),
                    w.clone(),
                )
            })
            .collect();
        assert_eq!(why.len(), 3, "{why:?}");
        assert!(why[0].0 == "d-other.json" && why[0].1.contains("another can (sha256:def)"));
        assert!(why[1].0 == "e-newer.json" && why[1].1.contains("record version 2"));
        assert!(why[2].0 == "f-broken.json" && why[2].1.contains("not a record"));

        let (latest, older) = latest_per_label(&good);
        assert_eq!(latest.len(), 2);
        assert_eq!(older, 2);
        assert_eq!(latest[0].record, good[0].record);
        assert_eq!(latest[1].label, "ad hoc: /s/fake.toml");

        // A record that can't be read at all, and one without a version.
        let mut unversioned = record(d, "x", Some("gl"), false);
        unversioned
            .as_object_mut()
            .expect("object")
            .remove("record_version");
        put("g-old", &unversioned, true);
        std::fs::create_dir(reports.join("h-dir.json")).expect("mkdir");
        let (_, bad) = stored(dir.path(), d);
        assert!(
            bad.iter()
                .any(|(_, w)| w.contains("record version missing")),
            "{bad:?}"
        );
        assert_eq!(bad.len(), 5, "{bad:?}");
    }

    #[test]
    fn pulled_reports_are_checked_kept_once_and_marked_with_their_signer() {
        use cant_registry::signed::PulledReport;
        let dir = tempfile::tempdir().expect("tempdir");
        let d = "sha256:abc";
        let sarif = serde_json::from_str::<serde_json::Value>(&sarif(r#"{"level":"error"}"#, ""))
            .expect("json");
        let pulled =
            |record: serde_json::Value, sarif: serde_json::Value, bundle: &str| PulledReport {
                predicate: serde_json::json!({"record": record, "sarif": sarif}),
                signer: "https://ci".into(),
                issuer: Some("https://issuer".into()),
                logged: Some(1),
                bundle: bundle.into(),
            };
        let good = record(d, "2026-12-15T10:00:00Z", Some("gitleaks"), false);
        let mut evil = good.clone();
        evil["definition"]["name"] = serde_json::json!("../../x");
        let mut v2 = good.clone();
        v2["record_version"] = serde_json::json!(2);
        let mut timeless = good.clone();
        timeless["started"] = serde_json::json!("yesterday");
        let reports = [
            pulled(good.clone(), sarif.clone(), "sha256:b1"),
            pulled(good.clone(), sarif.clone(), "sha256:b1"), // listed twice
            pulled(
                record("sha256:arm", "2026-12-15T10:00:00Z", Some("gl"), false),
                sarif.clone(),
                "sha256:b2",
            ),
            pulled(evil, sarif.clone(), "sha256:b3"),
            pulled(v2, sarif.clone(), "sha256:b4"),
            pulled(timeless, sarif.clone(), "sha256:b5"),
            pulled(
                good.clone(),
                serde_json::json!({"version": "1"}),
                "sha256:b6",
            ),
        ];
        let out = store_pulled(dir.path(), d, &reports);
        assert_eq!(
            (out.kept, out.already, out.other_platform),
            (2, 1, 1),
            "{out:?}"
        );
        assert_eq!(out.problems.len(), 3, "{out:?}");
        assert!(out.problems[0].contains("isn't version 1"), "{out:?}");
        assert!(out.problems[1].contains("no start time"), "{out:?}");
        assert!(out.problems[2].contains("not SARIF 2.1.0"), "{out:?}");
        // Again: nothing new.
        let again = store_pulled(dir.path(), d, &reports[..1]);
        assert_eq!((again.kept, again.already), (0, 1));

        let (kept, bad) = stored(dir.path(), d);
        assert!(bad.is_empty(), "{bad:?}");
        let names: Vec<_> = kept
            .iter()
            .map(|r| {
                r.record
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert!(
            names.contains(&"20261215T100000Z-gitleaks.json".to_string()),
            "{names:?}"
        );
        assert!(
            names.contains(&"20261215T100000Z-report.json".to_string()),
            "{names:?}"
        );
        assert!(kept.iter().all(|r| r.origin() == "signed by https://ci"));
        assert_eq!(
            kept[0].value["from"]["bundle"]
                .as_str()
                .map(|b| b.starts_with("sha256:b")),
            Some(true)
        );
        // Not attested again by whoever pulled them.
        assert!(predicates(&kept).expect("predicates").is_empty());
    }

    #[test]
    fn an_incomplete_scan_says_so_and_is_never_clean() {
        let sarif = |inv: &str| {
            format!(
                r#"{{"version":"2.1.0","runs":[{{"tool":{{"driver":{{"name":"omg"}}}},
                "invocations":[{inv}],"results":[]}}]}}"#
            )
        };
        let complete =
            check_sarif(sarif(r#"{"executionSuccessful":true}"#).as_bytes()).expect("ok");
        assert!(complete.incomplete.is_empty());
        assert_eq!(complete.line(), "no results");
        let said = check_sarif(
            sarif(
                r#"{"executionSuccessful":false,"toolExecutionNotifications":[
                {"message":{"text":"OMG didn't answer\u0007"}},{"message":{"text":"OMG didn't answer"}},
                {"message":{"text":"2 packages unknown"}},{"message":{}}]}"#,
            )
            .as_bytes(),
        )
        .expect("ok");
        assert_eq!(said.incomplete, ["OMG didn't answer", "2 packages unknown"]);
        assert_eq!(
            said.line(),
            "incomplete (OMG didn't answer and 1 more): no results"
        );
        let bare = check_sarif(sarif(r#"{"executionSuccessful":false}"#).as_bytes()).expect("ok");
        assert!(bare.incomplete[0].contains("didn't finish"), "{bare:?}");
        assert_eq!(
            bare.line(),
            format!("incomplete ({}): no results", bare.incomplete[0])
        );
        // Kept to a few short reasons.
        let many: Vec<String> = (0..9)
            .map(|i| format!(r#"{{"message":{{"text":"{i}{}"}}}}"#, "x".repeat(300)))
            .collect();
        let capped = check_sarif(
            sarif(&format!(
                r#"{{"executionSuccessful":false,"toolExecutionNotifications":[{}]}}"#,
                many.join(",")
            ))
            .as_bytes(),
        )
        .expect("ok");
        assert_eq!(capped.incomplete.len(), INCOMPLETE_REASONS);
        assert!(capped.incomplete[0].ends_with('…'));
        assert_eq!(capped.incomplete[0].chars().count(), REASON_CHARS + 1);
        // Through a record and back; a complete summary writes no `incomplete` at all.
        let v = serde_json::to_value(&said).expect("json");
        assert_eq!(v["incomplete"][1], "2 packages unknown");
        assert!(
            serde_json::to_value(&complete)
                .expect("json")
                .get("incomplete")
                .is_none()
        );
        let r = serde_json::json!({"results": 0, "incomplete": ["a\u{1}b", 3]});
        assert_eq!(Summary::from_record(&r).incomplete, ["ab"]);
    }

    #[test]
    fn a_record_without_incomplete_is_read_from_its_sarif() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = "sha256:abc";
        // As cant 0.0.67 stored it: the counts only; the SARIF beside it says incomplete.
        let r = record(d, "2026-12-15T10:00:00Z", Some("omg"), false);
        let sarif = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"omg"}},
            "invocations":[{"executionSuccessful":false,"toolExecutionNotifications":[
            {"message":{"text":"partial"}}]}],"results":[]}]}"#;
        store(&dir.path().join("reports"), "omg", 1_797_337_845, sarif, &r).expect("stored");
        let (kept, bad) = stored(dir.path(), d);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(kept[0].summary.incomplete, ["partial"]);
        // A record that says it (cant 0.0.68 on) is believed as written.
        let mut r2 = record(d, "2026-12-16T10:00:00Z", Some("omg2"), false);
        r2["incomplete"] = serde_json::json!(["said in the record"]);
        store(
            &dir.path().join("reports"),
            "omg2",
            1_797_424_245,
            sarif,
            &r2,
        )
        .expect("stored");
        let (kept, _) = stored(dir.path(), d);
        let omg2 = kept.iter().find(|k| k.label == "omg2").expect("omg2");
        assert_eq!(omg2.summary.incomplete, ["said in the record"]);
    }

    #[test]
    fn predicates_carry_the_record_and_the_sarif_of_local_scans() {
        let dir = tempfile::tempdir().expect("tempdir");
        let d = "sha256:abc";
        let r = record(d, "2026-12-15T10:00:00Z", Some("gl"), false);
        store(
            &dir.path().join("reports"),
            "gl",
            1_797_337_845,
            b"{\"version\":\"2.1.0\"}",
            &r,
        )
        .expect("stored");
        let (local, _) = stored(dir.path(), d);
        assert_eq!(local[0].origin(), "scanned here");
        let p = predicates(&local).expect("predicates");
        assert_eq!(p.len(), 1);
        assert_eq!(p[0]["record"]["definition"]["name"], "gl");
        assert_eq!(p[0]["sarif"]["version"], "2.1.0");
        // A missing or unreadable SARIF file stops it: nothing half-attested.
        let sarif = local[0].sarif.clone().expect("sarif");
        std::fs::write(&sarif, "{").expect("write");
        assert!(predicates(&local).is_err());
        std::fs::remove_file(&sarif).expect("rm");
        let (left, _) = stored(dir.path(), d);
        assert!(
            predicates(&left)
                .expect_err("missing")
                .contains("its report is missing")
        );
        let mut gone = left[0].clone();
        gone.sarif = Some(dir.path().join("nowhere.sarif"));
        assert!(predicates(&[gone]).is_err());
    }

    #[test]
    fn labels_and_times_from_others_records_are_checked() {
        assert_eq!(safe_label(Some("gitleaks")), "gitleaks");
        assert_eq!(safe_label(Some("../x")), "report");
        assert_eq!(safe_label(Some("")), "report");
        assert_eq!(safe_label(Some(&"a".repeat(65))), "report");
        assert_eq!(safe_label(None), "adhoc");
        assert_eq!(
            compact_of("2026-12-15T18:40:44Z").as_deref(),
            Some("20261215T184044Z")
        );
        for bad in [
            "2026-12-15",
            "2026-12-15T18:40:44",
            "x026-12-15T18:40:44Z",
            "2026-12-15X18:40:44Z",
        ] {
            assert_eq!(compact_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_records_counts_are_the_scans() {
        let s = check_sarif(sarif(r#"{"level":"error"},{"level":"note"}"#, "").as_bytes())
            .expect("valid");
        let r = serde_json::json!({
            "tools": s.tools, "results": s.results, "levels": s.levels,
            "security_severity": s.severities,
        });
        assert_eq!(Summary::from_record(&r), s);
        assert_eq!(
            Summary::from_record(&serde_json::json!({})).line(),
            "no results"
        );
    }

    #[test]
    fn out_directories_are_fresh_and_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let a = out_dir().expect("created");
        let b = out_dir().expect("created");
        assert_ne!(a, b);
        let mode = std::fs::metadata(&a).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::remove_dir(a).expect("rm");
        std::fs::remove_dir(b).expect("rm");
    }

    #[test]
    fn a_child_run_is_cant_run_with_its_grants() {
        let child = ChildRun {
            exe: Path::new("/bin/sh"),
            options: &strings(&["--offline"]),
            grants: &strings(&["/r:r", "/o:rw"]),
            run: "scanner",
            args: &strings(&["-x", "{root}"]),
        };
        assert_eq!(
            child.argv(),
            strings(&[
                "run",
                "--offline",
                "--grant",
                "/r:r",
                "--grant",
                "/o:rw",
                "scanner",
                "-x",
                "{root}"
            ])
        );
    }

    /// A `ChildRun` of a script standing in for `cant` (it ignores `run x`).
    fn sh(
        script: &str,
        stdin: Option<Vec<u8>>,
        capture: bool,
    ) -> Result<(Option<i32>, Vec<u8>), String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join("fake-cant");
        std::fs::write(&exe, format!("#!/bin/sh\n{script}\n")).expect("write");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        ChildRun {
            exe: &exe,
            options: &[],
            grants: &[],
            run: "x",
            args: &[],
        }
        .run(stdin, capture)
    }

    #[test]
    fn a_child_runs_with_its_input_and_output() {
        assert_eq!(
            sh("echo out", None, true).expect("runs"),
            (Some(0), b"out\n".to_vec())
        );
        assert_eq!(
            sh("tr a-z A-Z; exit 3", Some(b"abc".to_vec()), true).expect("runs"),
            (Some(3), b"ABC".to_vec())
        );
        // Not captured: the output goes to stderr, nothing comes back.
        assert_eq!(
            sh("echo out", None, false).expect("runs"),
            (Some(0), vec![])
        );
        assert_eq!(sh("kill -9 $$", None, true).expect("runs").0, None);
        // A converter that doesn't read its input still finishes.
        assert_eq!(
            sh("exit 0", Some(vec![0u8; 1 << 20]), true).expect("runs"),
            (Some(0), vec![])
        );
        // More than a report may be: refused, and the writer stopped.
        let e = sh("head -c 70000000 /dev/zero", None, true).expect_err("too big");
        assert!(e.contains("larger than 64 MiB"), "{e}");
        let missing = ChildRun {
            exe: Path::new("/nonexistent/cant"),
            options: &[],
            grants: &[],
            run: "x",
            args: &[],
        };
        assert!(
            missing
                .run(None, true)
                .expect_err("no exe")
                .contains("can't start")
        );
    }
}
