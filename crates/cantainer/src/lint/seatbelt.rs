//! `cant lint` on macOS (12.10): no tracer, but Seatbelt's own reports. The linted run's profile
//! has Seatbelt report every refusal and every use of a grant, each carrying a tag of this run
//! (`cant_launch::darwin::profile`, `(with message …)`); `log stream` delivers them. A marker
//! probe before and after the run tells where this run's reports start and end.
//!
//! [`parse`] turns one line of `log stream --style ndjson` into an [`Event`]: pure, and tested
//! on every platform. [`run`] (macOS) does the rest.

#![cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "lint reads Seatbelt's reports on macOS only")
)]

use super::{Event, Family, Kind};
use std::path::PathBuf;

/// Targets every program on a Mac touches through dyld and libSystem, whatever it is:
/// dtrace's helper device, the syslog socket and the Rosetta cryptex. No label is about them,
/// so lint leaves them out (plan decision D, documented on the lint page).
const IGNORED: &[&str] = &[
    "/dev/dtracehelper",
    "/private/var/run/syslog",
    "/System/Volumes/Preboot/Cryptexes/Rosetta",
];

/// The environment variable that makes `cant` lint's marker probe: the marker's path. With
/// [`TAG_ENV`], set only by lint on the probe it starts (a cant never sees `CANT_*`).
#[cfg(target_os = "macos")]
pub const MARK_ENV: &str = "CANT_LINT_MARK";
/// The tag the marker's refusal carries.
#[cfg(target_os = "macos")]
pub const TAG_ENV: &str = "CANT_LINT_TAG";

/// One line of `log stream --style ndjson`: the event a report of the sandbox tagged `tag`
/// says, and how many times (Seatbelt folds repeats into "N duplicate reports for …").
/// `None` for anything else: another sandbox's report, the stream's header, a line that
/// doesn't parse, or one of the [`IGNORED`] targets.
pub fn parse(line: &str, tag: &str) -> Option<(Event, u64)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    report(v.get("eventMessage")?.as_str()?, tag)
}

/// A report's text: `Sandbox: cat(123) deny(1) file-read-data /private/etc/passwd`, then a
/// line with the tag.
fn report(message: &str, tag: &str) -> Option<(Event, u64)> {
    let message = message.strip_suffix(tag)?.strip_suffix('\n')?;
    let (count, message) = match message.split_once(" duplicate report") {
        Some((n, rest)) if n.bytes().all(|b| b.is_ascii_digit()) => {
            let rest = rest.strip_prefix('s').unwrap_or(rest);
            (n.parse().ok()?, rest.strip_prefix(" for ")?)
        }
        _ => (1, message),
    };
    let message = message.strip_prefix("Sandbox: ")?;
    // After the process's name and pid: `allow` or `deny(N)`, the operation, the target.
    let (errno, rest) = match (message.find(") allow "), message.find(") deny(")) {
        (Some(a), d) if d.is_none_or(|d| a < d) => (0, &message[a + ") allow ".len()..]),
        (_, Some(d)) => {
            let rest = &message[d + ") deny(".len()..];
            (libc::EPERM, rest.split_once(") ")?.1)
        }
        _ => return None,
    };
    let (operation, target) = rest.split_once(' ').unwrap_or((rest, ""));
    Some((event(operation, target, errno)?, count))
}

/// What Seatbelt's operation on `target` means for lint.
fn event(operation: &str, target: &str, errno: i32) -> Option<Event> {
    if IGNORED
        .iter()
        .any(|i| target == *i || target.starts_with(&format!("path:{i} ")))
    {
        return None;
    }
    let kind = match operation {
        "mach-lookup" => {
            return Some(Event::Service {
                name: target.to_string(),
                errno,
            });
        }
        "network-outbound" | "network-bind" | "network-inbound" => {
            let family = if target.starts_with('/') {
                Family::Unix
            } else {
                Family::Ip
            };
            return Some(Event::Socket { family, errno });
        }
        "file-read-data" | "file-read-xattr" | "file-read-metadata" => Some(Kind::Read),
        "file-write-create" | "file-write-unlink" | "file-link" | "file-clone" | "file-mknod" => {
            Some(Kind::Change)
        }
        o if o.starts_with("file-write-") => Some(Kind::Write),
        o if o.starts_with("process-exec") => Some(Kind::Exec),
        _ => None,
    };
    match kind {
        Some(kind) if target.starts_with('/') => Some(Event::Path {
            path: PathBuf::from(target),
            kind,
            errno,
        }),
        _ => Some(Event::Other {
            operation: operation.to_string(),
            target: target.to_string(),
            errno,
        }),
    }
}

/// A random tag for one run: 16 hex digits from the system's random source.
#[cfg(target_os = "macos")]
pub fn new_tag() -> Result<String, String> {
    use std::io::Read as _;
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("can't read /dev/urandom: {e}"))?;
    Ok(format!("cantlint{}", hex(&bytes)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The `log` command lint reads the reports with (`CANT_TEST_LOG_COMMAND` in tests, to see
/// lint refuse when it can't).
#[cfg(target_os = "macos")]
fn log_command() -> PathBuf {
    std::env::var_os("CANT_TEST_LOG_COMMAND")
        .map_or_else(|| PathBuf::from("/usr/bin/log"), PathBuf::from)
}

/// How long lint waits for the log: its header, and each marker.
#[cfg(target_os = "macos")]
const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long lint reads on after the end marker, for reports delivered out of order.
#[cfg(target_os = "macos")]
const DRAIN: std::time::Duration = std::time::Duration::from_millis(500);

/// Every report of the tag that arrives on `rx` within `time`, to `seen`.
fn drain(
    rx: &std::sync::mpsc::Receiver<String>,
    tag: &str,
    time: std::time::Duration,
    seen: &mut dyn FnMut(Event, usize),
) {
    let deadline = std::time::Instant::now() + time;
    while let Ok(line) =
        rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
    {
        if let Some((e, n)) = parse(&line, tag) {
            seen(e, usize::try_from(n).unwrap_or(1));
        }
    }
}

/// Runs `child` (`cant run --lint-log … --lint-tag TAG …`, with [`new_tag`]'s `tag`) and
/// returns its status and the events its sandbox reported. `cant_exe` is started as the marker
/// probe; `dir` (lint's private scratch directory) holds the markers.
#[cfg(target_os = "macos")]
pub fn run(
    mut child: std::process::Command,
    cant_exe: &std::path::Path,
    dir: &std::path::Path,
    tag: &str,
) -> Result<super::Traced, String> {
    use std::io::{BufRead as _, BufReader};
    use std::process::Stdio;
    use std::sync::mpsc;

    let dir = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (start, end) = (dir.join("start"), dir.join("end"));
    for m in [&start, &end] {
        std::fs::write(m, b"").map_err(|e| format!("can't create {}: {e}", m.display()))?;
    }
    let log = log_command();
    let mut stream = std::process::Command::new(&log)
        .args(["stream", "--style", "ndjson", "--predicate"])
        .arg(format!(
            "sender == \"Sandbox\" AND eventMessage CONTAINS \"{tag}\""
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "cant lint reads macOS's sandbox reports with {}: {e}",
                log.display()
            )
        })?;
    let stdout = stream.stdout.take().expect("piped");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stop = |stream: &mut std::process::Child| {
        let _ = stream.kill();
        let _ = stream.wait();
    };
    let failed = |stream: &mut std::process::Child, why: &str| {
        stop(stream);
        let mut err = String::new();
        if let Some(mut e) = stream.stderr.take() {
            use std::io::Read as _;
            let _ = e.read_to_string(&mut err);
        }
        let err = err.trim();
        format!(
            "cant lint reads macOS's sandbox reports with `log stream`, which {why}{}; nothing was run",
            if err.is_empty() {
                String::new()
            } else {
                format!(": {err}")
            }
        )
    };
    // The header says the stream is on.
    if rx.recv_timeout(WAIT).is_err() {
        return Err(failed(
            &mut stream,
            "didn't start (it needs an admin account)",
        ));
    }
    let mark = |m: &std::path::Path| {
        std::process::Command::new(cant_exe)
            .env(MARK_ENV, m)
            .env(TAG_ENV, tag)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    // Wait for the start marker: from here on, every report of this tag is the run's.
    let mut remark = |m: &std::path::Path| {
        let _ = mark(m);
    };
    if !await_marker(&rx, tag, &start, WAIT, &mut remark, &mut |_, _| {}) {
        return Err(failed(
            &mut stream,
            "delivered no sandbox reports (it needs an admin account)",
        ));
    }

    let status = child.status().map_err(|e| {
        stop(&mut stream);
        format!("can't run cant: {e}")
    })?;
    let status = {
        use std::os::unix::process::ExitStatusExt as _;
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1)
    };

    let mut events = Vec::new();
    let markers = [start.clone(), end.clone()];
    let mut keep = |e: Event, n: usize| {
        // Markers (repeated while the log caught up) aren't the run's.
        if !matches!(&e, Event::Path { path, .. } if markers.contains(path)) {
            events.extend(std::iter::repeat_n(e, n));
        }
    };
    let ended = await_marker(&rx, tag, &end, WAIT, &mut remark, &mut keep);
    // macOS logs through a buffer per CPU: a report the run made just before it ended can be
    // delivered after the marker, made later on another CPU. Take what comes in a moment more.
    drain(&rx, tag, DRAIN, &mut keep);
    stop(&mut stream);
    if !ended {
        eprintln!(
            "lint: macOS's log didn't deliver all of the sandbox's reports in time; some may be missing"
        );
    }
    Ok(super::Traced { status, events })
}

/// Whether `marker`'s report arrives on `rx` within `wait`. `remark` makes the marker's report
/// (once at once, then again each second without it: `log stream` says it has started before
/// its subscription is live, so an early report can be lost). Every other report of the tag
/// goes to `seen`, with its count. False when the time is up or the stream has ended.
fn await_marker(
    rx: &std::sync::mpsc::Receiver<String>,
    tag: &str,
    marker: &std::path::Path,
    wait: std::time::Duration,
    remark: &mut dyn FnMut(&std::path::Path),
    seen: &mut dyn FnMut(Event, usize),
) -> bool {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + wait;
    remark(marker);
    let mut next = Instant::now() + Duration::from_secs(1);
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        if now >= next {
            remark(marker);
            next = now + Duration::from_secs(1);
        }
        match rx.recv_timeout(deadline.min(next).saturating_duration_since(now)) {
            Ok(line) => match parse(&line, tag) {
                Some((Event::Path { path, errno, .. }, _)) if path == marker && errno != 0 => {
                    return true;
                }
                Some((e, n)) => seen(e, usize::try_from(n).unwrap_or(1)),
                None => {}
            },
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return false,
        }
    }
}

/// `cant`'s marker probe (lint's, see [`MARK_ENV`]): sandboxed, it becomes `/bin/cat MARKER`,
/// refused and reported with the tag. Returns only on failure.
#[cfg(target_os = "macos")]
pub fn mark(marker: &std::ffi::OsStr) -> std::process::ExitCode {
    let tag = std::env::var(TAG_ENV).unwrap_or_default();
    let e = cant_launch::seatbelt_mark(&tag, std::path::Path::new(marker));
    eprintln!("cant: lint's marker: {e}");
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: &str = "cantlint0123456789abcdef";

    /// A line as `log stream --style ndjson` prints it (most fields left out).
    fn line(message: &str) -> String {
        serde_json::json!({
            "processImagePath": "/kernel",
            "senderImagePath": "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox",
            "eventMessage": message,
        })
        .to_string()
    }

    fn one(message: &str) -> Option<(Event, u64)> {
        parse(&line(&format!("{message}\n{TAG}")), TAG)
    }

    fn path(p: &str, kind: Kind, errno: i32) -> Event {
        Event::Path {
            path: PathBuf::from(p),
            kind,
            errno,
        }
    }

    #[test]
    fn refusals_and_uses_of_files() {
        let eperm = libc::EPERM;
        assert_eq!(
            one("Sandbox: cat(34260) deny(1) file-read-data /private/etc/passwd"),
            Some((path("/private/etc/passwd", Kind::Read, eperm), 1))
        );
        assert_eq!(
            one("Sandbox: cat(34606) allow file-read-data /private/etc/hosts"),
            Some((path("/private/etc/hosts", Kind::Read, 0), 1))
        );
        for (op, kind) in [
            ("file-read-xattr", Kind::Read),
            ("file-read-metadata", Kind::Read),
            ("file-write-data", Kind::Write),
            ("file-write-mode", Kind::Write),
            ("file-write-create", Kind::Change),
            ("file-write-unlink", Kind::Change),
            ("file-link", Kind::Change),
            ("process-exec", Kind::Exec),
            ("process-exec-interpreter", Kind::Exec),
        ] {
            assert_eq!(
                one(&format!("Sandbox: sh(1) deny(1) {op} /Users/me/a b.txt")),
                Some((path("/Users/me/a b.txt", kind, eperm), 1)),
                "{op}"
            );
        }
        // A name with spaces and parentheses, as `comm` gives it.
        assert_eq!(
            one("Sandbox: Code (Helper)(77) deny(1) file-read-data /x"),
            Some((path("/x", Kind::Read, eperm), 1))
        );
    }

    #[test]
    fn duplicates_count() {
        assert_eq!(
            one("3 duplicate reports for Sandbox: cat(1) deny(1) file-read-data /x"),
            Some((path("/x", Kind::Read, libc::EPERM), 3))
        );
        assert_eq!(
            one("1 duplicate report for Sandbox: cat(1) allow file-read-data /x"),
            Some((path("/x", Kind::Read, 0), 1))
        );
    }

    #[test]
    fn sockets_services_and_the_rest() {
        assert_eq!(
            one("Sandbox: curl(5) deny(1) network-outbound 93.184.216.34:443"),
            Some((
                Event::Socket {
                    family: Family::Ip,
                    errno: libc::EPERM
                },
                1
            ))
        );
        assert_eq!(
            one("Sandbox: curl(5) allow network-outbound /private/var/run/docker.sock"),
            Some((
                Event::Socket {
                    family: Family::Unix,
                    errno: 0
                },
                1
            ))
        );
        assert_eq!(
            one("Sandbox: node(9) deny(1) mach-lookup com.apple.pasteboard.1"),
            Some((
                Event::Service {
                    name: "com.apple.pasteboard.1".into(),
                    errno: libc::EPERM
                },
                1
            ))
        );
        assert_eq!(
            one("Sandbox: vim(9) deny(1) file-ioctl path:/dev/ttys001 ioctl-command:(_IO \"t\" 1)"),
            Some((
                Event::Other {
                    operation: "file-ioctl".into(),
                    target: "path:/dev/ttys001 ioctl-command:(_IO \"t\" 1)".into(),
                    errno: libc::EPERM
                },
                1
            ))
        );
        assert_eq!(
            one("Sandbox: x(9) deny(1) iokit-open-user-client"),
            Some((
                Event::Other {
                    operation: "iokit-open-user-client".into(),
                    target: String::new(),
                    errno: libc::EPERM
                },
                1
            ))
        );
        // A file operation without a path is shown as Seatbelt says it.
        assert!(matches!(
            one("Sandbox: x(9) deny(1) file-read-data fd:3"),
            Some((Event::Other { .. }, 1))
        ));
    }

    #[test]
    fn dylds_probes_are_left_out() {
        for m in [
            "Sandbox: cat(1) deny(1) file-read-data /dev/dtracehelper",
            "Sandbox: cat(1) deny(1) file-ioctl path:/dev/dtracehelper ioctl-command:(_IOW \"h\" 4 8)",
            "Sandbox: cat(1) deny(1) network-outbound /private/var/run/syslog",
        ] {
            assert_eq!(one(m), None, "{m}");
        }
    }

    #[test]
    fn only_this_runs_reports() {
        // Another tag, no tag, another sender's text, the header, garbage.
        let other = "Sandbox: cat(1) deny(1) file-read-data /x\ncantlintffffffffffffffff";
        assert_eq!(parse(&line(other), TAG), None);
        assert_eq!(
            parse(&line("Sandbox: cat(1) deny(1) file-read-data /x"), TAG),
            None
        );
        assert_eq!(one("cat(1) deny(1) file-read-data /x"), None);
        assert_eq!(one("Sandbox: cat(1) watched file-read-data /x"), None);
        assert_eq!(one("Sandbox: cat(1) deny(1"), None);
        assert_eq!(
            one("x duplicate reports for Sandbox: cat(1) deny(1) file-read-data /x"),
            None
        );
        assert_eq!(
            one("2 duplicate reports Sandbox: cat(1) deny(1) file-read-data /x"),
            None
        );
        assert_eq!(
            parse("Filtering the log data using \"sender == …\"", TAG),
            None
        );
        assert_eq!(parse("{\"eventMessage\": 3}", TAG), None);
        assert_eq!(parse("{}", TAG), None);
    }

    fn marker_line(path: &str, tag: &str) -> String {
        line(&format!(
            "Sandbox: cat(1) deny(1) file-read-data {path}\n{tag}"
        ))
    }

    #[test]
    fn a_marker_is_made_again_until_the_log_delivers_it() {
        use std::path::Path;
        use std::sync::mpsc;
        use std::time::Duration;
        let m = Path::new("/private/tmp/lint/start");
        // The log drops the first marker (not yet subscribed) and delivers the second.
        let (tx, rx) = mpsc::channel();
        let mut made = 0;
        let mut seen = Vec::new();
        let ok = await_marker(
            &rx,
            TAG,
            m,
            Duration::from_secs(5),
            &mut |p| {
                made += 1;
                if made == 2 {
                    tx.send(line(&format!(
                        "Sandbox: x(1) deny(1) file-read-data /a\n{TAG}"
                    )))
                    .expect("send");
                    tx.send(marker_line(&p.display().to_string(), TAG))
                        .expect("send");
                }
            },
            &mut |e, n| seen.push((e, n)),
        );
        assert!(ok);
        assert_eq!(made, 2);
        assert_eq!(seen, [(path("/a", Kind::Read, libc::EPERM), 1)]);

        // Another tag's marker, an allowed read of it, garbage: not the marker. Time runs out.
        let (tx, rx) = mpsc::channel();
        tx.send(marker_line(
            "/private/tmp/lint/start",
            "cantlintffffffffffffffff",
        ))
        .expect("send");
        tx.send(line(&format!(
            "Sandbox: cat(1) allow file-read-data /private/tmp/lint/start\n{TAG}"
        )))
        .expect("send");
        tx.send("garbage".into()).expect("send");
        let ok = await_marker(
            &rx,
            TAG,
            m,
            Duration::from_millis(300),
            &mut |_| {},
            &mut |_, _| {},
        );
        assert!(!ok);
        // A stream that ended.
        drop(tx);
        assert!(!await_marker(
            &rx,
            TAG,
            m,
            Duration::from_secs(5),
            &mut |_| {},
            &mut |_, _| {}
        ));
    }

    #[test]
    fn late_reports_are_drained_for_a_moment() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        let (tx, rx) = mpsc::channel();
        tx.send(line(&format!(
            "Sandbox: x(1) allow file-read-data /late\n{TAG}"
        )))
        .expect("send");
        tx.send("garbage".into()).expect("send");
        let mut seen = Vec::new();
        let t = Instant::now();
        drain(&rx, TAG, Duration::from_millis(200), &mut |e, n| {
            seen.push((e, n))
        });
        assert_eq!(seen, [(path("/late", Kind::Read, 0), 1)]);
        assert!(t.elapsed() >= Duration::from_millis(200));
        // A stream that ended stops it at once.
        drop(tx);
        let t = Instant::now();
        drain(&rx, TAG, Duration::from_secs(5), &mut |_, _| {});
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn hex_digits() {
        assert_eq!(hex(&[0, 0xab, 0x10]), "00ab10");
    }
}
