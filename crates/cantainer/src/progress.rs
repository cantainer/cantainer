//! Progress output for `cant push` and `cant pull`, on stderr, so stdout keeps only the result.
//!
//! On a terminal: one line, redrawn in place at most ten times a second. Elsewhere (CI logs,
//! pipes): a plain line every [`PLAIN_EVERY`] or every tenth of the blobs, never escape codes.
//! `--quiet` shows only retries; the summary and errors are printed by the caller either way.

use std::cell::RefCell;
use std::io::Write as _;
use std::time::{Duration, Instant};

use cant_registry::Event;

/// How often a non-terminal gets a progress line, at most.
const PLAIN_EVERY: Duration = Duration::from_secs(5);
/// How often the terminal line is redrawn, at most.
const REDRAW_EVERY: Duration = Duration::from_millis(100);

#[derive(Debug, Default, Clone, PartialEq)]
pub struct State {
    pub blobs: usize,
    pub bytes: u64,
    pub done: usize,
    pub done_bytes: u64,
    pub reused: usize,
    /// Bytes actually moved (not reused): what the rate is measured on.
    pub moved_bytes: u64,
}

impl State {
    pub fn apply(&mut self, e: &Event) {
        match *e {
            Event::Start { blobs, bytes } => {
                *self = State {
                    blobs,
                    bytes,
                    ..State::default()
                }
            }
            Event::Blob { bytes, reused } => {
                self.done += 1;
                self.done_bytes += bytes;
                if reused {
                    self.reused += 1;
                } else {
                    self.moved_bytes += bytes;
                }
            }
            Event::Retry { .. } => {}
        }
    }
}

/// `1.2 GB`, `230.1 MB`, `512 kB`, `12 B` (powers of 1000, like the summary sizes in `cant`).
pub fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", b / 1e9)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", b / 1e6)
    } else if bytes >= 1_000 {
        format!("{:.0} kB", b / 1e3)
    } else {
        format!("{bytes} B")
    }
}

/// `0.4 s`, `40 s`, `3 min`, `1 h 5 min`.
pub fn duration(d: Duration) -> String {
    let s = d.as_secs();
    if s < 10 {
        format!("{:.1} s", d.as_secs_f64())
    } else if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        format!("{} min", s.div_ceil(60))
    } else {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    }
}

/// `uploading 312/1450 blobs, 45.0 MB/230.1 MB (12 already there), 3.2 MB/s, about 1 min left`
pub fn line(verb: &str, reused_word: &str, s: &State, elapsed: Duration) -> String {
    let mut out = format!(
        "{verb} {}/{} blobs, {}/{}",
        s.done,
        s.blobs,
        size(s.done_bytes),
        size(s.bytes)
    );
    if s.reused > 0 {
        out.push_str(&format!(" ({} {reused_word})", s.reused));
    }
    let secs = elapsed.as_secs_f64();
    if secs >= 1.0 && s.moved_bytes > 0 {
        let rate = s.moved_bytes as f64 / secs;
        out.push_str(&format!(", {}/s", size(rate as u64)));
        let left = s.bytes.saturating_sub(s.done_bytes);
        if secs >= 3.0 && left > 0 {
            out.push_str(&format!(
                ", about {} left",
                duration(Duration::from_secs_f64(left as f64 / rate))
            ));
        }
    }
    out
}

pub struct Meter {
    title: String,
    verb: &'static str,
    reused_word: &'static str,
    tty: bool,
    quiet: bool,
    start: Instant,
    inner: RefCell<Inner>,
}

#[derive(Default)]
struct Inner {
    state: State,
    last: Option<Instant>,
    last_tenth: usize,
    drawn: bool,
}

impl Meter {
    /// `title` starts the first line (`pushing grep.can to ghcr.io/you/grep:1`); `verb` the
    /// progress lines (`uploading`); `reused_word` what reused blobs are (`already there`).
    pub fn new(title: String, verb: &'static str, reused_word: &'static str, quiet: bool) -> Self {
        use std::io::IsTerminal as _;
        Meter {
            title,
            verb,
            reused_word,
            tty: std::io::stderr().is_terminal(),
            quiet,
            start: Instant::now(),
            inner: RefCell::new(Inner::default()),
        }
    }

    pub fn event(&self, e: Event) {
        let mut inner = self.inner.borrow_mut();
        inner.state.apply(&e);
        let mut err = std::io::stderr().lock();
        match &e {
            Event::Retry { what, error, wait } => {
                if inner.drawn {
                    let _ = write!(err, "\r\x1b[K");
                    inner.drawn = false;
                }
                let _ = writeln!(
                    err,
                    "cant: {what}: {error}; retrying in {}",
                    duration(*wait)
                );
                return;
            }
            Event::Start { blobs, bytes } if !self.quiet => {
                let _ = writeln!(err, "{}: {blobs} blobs, {}", self.title, size(*bytes));
            }
            _ => {}
        }
        if self.quiet || inner.state.blobs == 0 {
            return;
        }
        let now = Instant::now();
        let finished = inner.state.done == inner.state.blobs;
        let text = line(self.verb, self.reused_word, &inner.state, now - self.start);
        if self.tty {
            if finished || inner.last.is_none_or(|t| now - t >= REDRAW_EVERY) {
                let _ = write!(err, "\r\x1b[K{text}");
                inner.drawn = true;
                inner.last = Some(now);
            }
        } else {
            let tenth = inner.state.done * 10 / inner.state.blobs;
            let due = inner.last.is_none_or(|t| now - t >= PLAIN_EVERY);
            if (tenth > inner.last_tenth || due) && inner.state.done > 0 {
                let _ = writeln!(err, "{text}");
                inner.last = Some(now);
                inner.last_tenth = tenth;
            }
        }
    }

    /// Clears the progress line; returns the totals and the time taken.
    pub fn finish(&self) -> (State, Duration) {
        let mut inner = self.inner.borrow_mut();
        if inner.drawn {
            let _ = write!(std::io::stderr(), "\r\x1b[K");
            inner.drawn = false;
        }
        (inner.state.clone(), self.start.elapsed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_durations_read_plainly() {
        assert_eq!(size(12), "12 B");
        assert_eq!(size(512_000), "512 kB");
        assert_eq!(size(230_100_000), "230.1 MB");
        assert_eq!(size(1_200_000_000), "1.2 GB");
        assert_eq!(duration(Duration::from_millis(412)), "0.4 s");
        assert_eq!(duration(Duration::from_secs(40)), "40 s");
        assert_eq!(duration(Duration::from_secs(61)), "2 min");
        assert_eq!(duration(Duration::from_secs(3900)), "1 h 5 min");
    }

    #[test]
    fn the_progress_line_shows_counts_rate_and_time_left() {
        let mut s = State::default();
        s.apply(&Event::Start {
            blobs: 4,
            bytes: 4_000_000,
        });
        assert_eq!(
            line("uploading", "already there", &s, Duration::ZERO),
            "uploading 0/4 blobs, 0 B/4.0 MB"
        );
        s.apply(&Event::Blob {
            bytes: 1_000_000,
            reused: true,
        });
        s.apply(&Event::Blob {
            bytes: 1_000_000,
            reused: false,
        });
        s.apply(&Event::Retry {
            what: "blob".into(),
            error: "timeout".into(),
            wait: Duration::from_secs(1),
        });
        assert_eq!(s.done, 2);
        assert_eq!(s.reused, 1);
        assert_eq!(s.moved_bytes, 1_000_000);
        // Under a second: no rate yet. Under three: no estimate yet.
        assert_eq!(
            line("uploading", "already there", &s, Duration::from_millis(500)),
            "uploading 2/4 blobs, 2.0 MB/4.0 MB (1 already there)"
        );
        assert_eq!(
            line("downloading", "already here", &s, Duration::from_secs(2)),
            "downloading 2/4 blobs, 2.0 MB/4.0 MB (1 already here), 500 kB/s"
        );
        assert_eq!(
            line("uploading", "already there", &s, Duration::from_secs(4)),
            "uploading 2/4 blobs, 2.0 MB/4.0 MB (1 already there), 250 kB/s, about 8.0 s left"
        );
    }

    #[test]
    fn a_meter_counts_without_a_terminal() {
        let m = Meter::new("pushing x".into(), "uploading", "already there", true);
        m.event(Event::Start { blobs: 2, bytes: 3 });
        m.event(Event::Blob {
            bytes: 1,
            reused: false,
        });
        m.event(Event::Blob {
            bytes: 2,
            reused: true,
        });
        let (s, _) = m.finish();
        assert_eq!((s.done, s.reused, s.done_bytes), (2, 1, 3));
        let m = Meter::new("pulling x".into(), "downloading", "already here", false);
        m.event(Event::Start { blobs: 1, bytes: 1 });
        m.event(Event::Blob {
            bytes: 1,
            reused: false,
        });
        assert_eq!(m.finish().0.done, 1);
    }

    #[test]
    fn a_meter_on_a_terminal_redraws_and_clears_its_line() {
        // Writes go to the test's stderr; what's checked is the state the meter keeps.
        let mut m = Meter::new("pulling x".into(), "downloading", "already here", false);
        m.tty = true;
        m.event(Event::Start { blobs: 2, bytes: 2 });
        m.event(Event::Blob {
            bytes: 1,
            reused: false,
        });
        assert!(m.inner.borrow().drawn, "the progress line is drawn");
        m.event(Event::Retry {
            what: "blob".into(),
            error: "HTTP 503".into(),
            wait: Duration::from_secs(1),
        });
        assert!(!m.inner.borrow().drawn, "a retry message clears it first");
        m.event(Event::Blob {
            bytes: 1,
            reused: true,
        });
        assert!(m.inner.borrow().drawn, "the last blob always redraws");
        let (s, _) = m.finish();
        assert_eq!((s.done, s.reused), (2, 1));
        assert!(!m.inner.borrow().drawn, "finish clears the line");
    }
}
