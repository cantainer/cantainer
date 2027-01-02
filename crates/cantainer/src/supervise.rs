//! Running a watched cant under a supervisor, so that its changes can be checked once it and
//! everything it started have finished.
//!
//! The supervisor is the `cant` the user started. It stays outside the sandbox, becomes a
//! *child subreaper* (so processes the cant detaches are re-parented to it rather than to
//! init), and starts `cant` again with the same arguments and [`SUPERVISED_ENV`] set. That
//! second `cant` plans, restricts itself and `exec`s the program exactly as an unwatched cant
//! does.
//!
//! - **Exit status** is the program's. If it died from a signal, the supervisor dies from the
//!   same signal.
//! - **Terminal:** the child stays in the supervisor's process group, so `^C`, `^\` and `^Z`
//!   from the terminal reach it directly, and the supervisor neither forwards nor dies from
//!   them. `SIGTERM`, `SIGHUP`, `SIGUSR1` and `SIGUSR2` sent to the supervisor are forwarded.
//!   When stdin isn't a terminal, `SIGINT` and `SIGQUIT` are forwarded too (an agent harness
//!   stopping the command).
//! - **Leftovers:** processes still running [`GRACE`] after the program exited are killed and
//!   reported, so nothing the cant started can change files after the check.
//!
//! [`SUPERVISED_ENV`]: crate::session::SUPERVISED_ENV

/// How long processes the program left behind may keep running after it exits.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub const GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// How the supervised program ended.
#[derive(Debug)]
pub struct Outcome {
    /// Exit status, or the signal that terminated it.
    pub status: Status,
    /// Names of the processes it left running that had to be killed.
    pub killed: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos")),
    expect(dead_code, reason = "cants run on Linux and macOS")
)]
pub enum Status {
    Exited(i32),
    Signaled(i32),
}

#[cfg(target_os = "linux")]
pub use linux::run;
#[cfg(target_os = "macos")]
pub use macos::run;

/// Started once the program's `cant` is running, with its process ID (the network setup).
pub type AfterSpawn = Box<dyn FnOnce(i32) + Send>;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn run(
    _session: Option<&str>,
    _env: Vec<(&'static str, std::ffi::OsString)>,
    _after: Option<AfterSpawn>,
) -> std::io::Result<Outcome> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "cants run on Linux and macOS only",
    ))
}

/// Ends this process the way the program ended.
pub fn exit_like(status: Status) -> std::process::ExitCode {
    match status {
        Status::Exited(code) => std::process::ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Status::Signaled(sig) => {
            // Die from the same signal, so a shell sees what it would have seen.
            cant_launch::flush_coverage(); // a death by signal skips the exit handler
            let _ = signal_hook::low_level::emulate_default_handler(sig);
            std::process::ExitCode::from(u8::try_from(128 + sig).unwrap_or(1))
        }
    }
}

/// Set by a `cant` that starts another `cant` and waits for it (a supervisor, `cant scan`):
/// its own process ID. On Linux the `cant` started asks the kernel to SIGKILL it when that
/// parent dies ([`die_with_parent`]), so a supervisor killed with SIGKILL, which it can't
/// forward, doesn't leave the program running without its checks or its proxy.
pub const PARENT_ENV: &str = "CANT_SUPERVISOR";

/// The `CANT_SUPERVISOR` entry for a child `cant` of this process.
pub fn parent_env() -> (&'static str, std::ffi::OsString) {
    (PARENT_ENV, std::process::id().to_string().into())
}

/// Linux: in a `cant` started with [`PARENT_ENV`], asks for SIGKILL when that parent dies
/// (`PR_SET_PDEATHSIG`, kept across `execve`, so the program has it), then checks that the
/// parent is still the one named: if it died before the request, nothing would come. Called
/// first, on the main thread. Elsewhere (macOS has no parent-death signal) it does nothing.
pub fn die_with_parent() -> Result<(), String> {
    let Some(value) = std::env::var_os(PARENT_ENV) else {
        return Ok(());
    };
    let want = value
        .to_str()
        .and_then(|v| v.parse::<i32>().ok())
        .ok_or_else(|| format!("{PARENT_ENV} isn't a process ID"))?;
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Signal, getppid, set_parent_process_death_signal};
        set_parent_process_death_signal(Some(Signal::KILL))
            .map_err(|e| format!("can't ask to end with the cant that started it: {e}"))?;
        let parent = getppid().map(|p| p.as_raw_nonzero().get());
        if parent != Some(want) {
            return Err("the cant that started it is gone".into());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = want;
    Ok(())
}

/// What a `cant` that waits for a child does with a signal sent to it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Handling {
    /// Meant for the program: passed on to the child.
    Forward,
    /// Caught and dropped: the terminal sent it to the child's process group already, and this
    /// process stays to report how the program ended.
    Absorb,
    /// Left alone: the signal's default action, for this process only.
    Default,
}

/// The signals a waiting `cant` passes to its child, and why the rest aren't
/// (design/ARCHITECTURE.md, "Signals and supervisors"). `tty`: stdin is a terminal, whose `^C`,
/// `^\` and `^Z` go to the whole process group, the child included.
///
/// - Forwarded: TERM, HUP, USR1, USR2 (sent to "this command"), ALRM (this process sets no
///   timers, so one came from outside), CONT (resuming must reach the program; twice under job
///   control is harmless); INT, QUIT and TSTP only without a terminal.
/// - With a terminal, INT and QUIT are absorbed, and TSTP keeps its default, so this process
///   stops with the group and the shell sees the job stopped.
/// - Everything else keeps its default: SIGKILL and SIGSTOP can't be caught (the child dies
///   with its parent instead: [`die_with_parent`]); the terminal sends WINCH, TTIN and TTOU to
///   the group itself; CHLD, PIPE, URG, IO, XCPU, XFSZ, VTALRM and PROF report this process's
///   own state, and faults (SEGV, BUS, FPE, ILL, TRAP, SYS, ABRT) are its own. Real-time
///   signals can't be named without `unsafe`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn handling(raw: i32, tty: bool) -> Handling {
    use signal_hook::consts::{
        SIGALRM, SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGUSR1, SIGUSR2,
    };
    match raw {
        SIGTERM | SIGHUP | SIGUSR1 | SIGUSR2 | SIGALRM | SIGCONT => Handling::Forward,
        SIGINT | SIGQUIT | SIGTSTP if !tty => Handling::Forward,
        SIGINT | SIGQUIT => Handling::Absorb,
        _ => Handling::Default,
    }
}

/// Forwards signals sent to this process to the process whose PID `child_pid` holds (0: none
/// yet, or gone), as [`handling`] says. Handlers, not SIG_IGN, so that a child started later
/// gets default dispositions after exec.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn forward_signals(
    child_pid: std::sync::Arc<std::sync::atomic::AtomicI32>,
) -> std::io::Result<()> {
    use std::io::IsTerminal as _;
    use std::sync::atomic::Ordering;

    use rustix::process::kill_process;

    let tty = std::io::stdin().is_terminal();
    let caught: Vec<i32> = child::CANDIDATES
        .into_iter()
        .filter(|&raw| handling(raw, tty) != Handling::Default)
        .collect();
    let mut signals = signal_hook::iterator::Signals::new(caught)?;
    std::thread::spawn(move || {
        for raw in signals.forever() {
            if let Some((pid, sig)) = forward_to(raw, tty, child_pid.load(Ordering::SeqCst)) {
                let _ = kill_process(pid, sig);
            }
        }
    });
    Ok(())
}

/// Where a caught signal `raw` goes: to `child` (its PID, 0 when there is none yet or it's
/// gone) when [`handling`] forwards it, else nowhere (the terminal sent it to the child's
/// process group already).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn forward_to(
    raw: i32,
    tty: bool,
    child: i32,
) -> Option<(rustix::process::Pid, rustix::process::Signal)> {
    if handling(raw, tty) != Handling::Forward {
        return None;
    }
    Some((
        rustix::process::Pid::from_raw(child)?,
        child::to_signal(raw)?,
    ))
}

/// What both supervisors share: the signals they may catch, and starting `cant` again.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod child {
    use std::io;
    use std::process::{Child, Command};

    use rustix::process::Signal;
    use signal_hook::consts::{
        SIGALRM, SIGCONT, SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP, SIGUSR1, SIGUSR2,
    };

    use crate::session::SUPERVISED_ENV;

    /// Every signal [`super::handling`] may catch.
    pub(super) const CANDIDATES: [i32; 9] = [
        SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGUSR1, SIGUSR2, SIGALRM, SIGCONT, SIGTSTP,
    ];

    pub(super) fn to_signal(raw: i32) -> Option<Signal> {
        Some(match raw {
            SIGHUP => Signal::HUP,
            SIGINT => Signal::INT,
            SIGQUIT => Signal::QUIT,
            SIGTERM => Signal::TERM,
            SIGUSR1 => Signal::USR1,
            SIGUSR2 => Signal::USR2,
            SIGALRM => Signal::ALARM,
            SIGCONT => Signal::CONT,
            SIGTSTP => Signal::TSTP,
            _ => return None,
        })
    }

    /// Starts `cant` again with the same argv[0] and arguments, plus `env` (and the session).
    /// Called on the thread that waits for it: Linux sends the parent-death signal when the
    /// thread that started the child ends, not the process.
    pub(super) fn spawn(
        session: Option<&str>,
        env: Vec<(&'static str, std::ffi::OsString)>,
    ) -> io::Result<(Child, i32)> {
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        // The same argv[0] as this process: under `canx` the arguments are canx's, and the
        // child must read them the same way.
        use std::os::unix::process::CommandExt as _;
        let argv0 = std::env::args_os().next().unwrap_or_else(|| "cant".into());
        cmd.arg0(argv0).args(std::env::args_os().skip(1)).envs(env);
        let (name, value) = super::parent_env();
        cmd.env(name, value);
        if let Some(session) = session {
            cmd.env(SUPERVISED_ENV, session);
        }
        let child = cmd.spawn()?;
        let pid =
            i32::try_from(child.id()).map_err(|_| io::Error::other("child PID out of range"))?;
        Ok((child, pid))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn every_candidate_has_a_signal() {
            for raw in CANDIDATES {
                assert_eq!(to_signal(raw).map(Signal::as_raw), Some(raw));
            }
            assert_eq!(to_signal(signal_hook::consts::SIGWINCH), None);
        }

        #[test]
        fn what_is_forwarded_with_and_without_a_terminal() {
            use super::super::{Handling::*, handling};
            use signal_hook::consts::*;
            for tty in [false, true] {
                for raw in [SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGALRM, SIGCONT] {
                    assert_eq!(handling(raw, tty), Forward, "{raw} (tty: {tty})");
                }
                for raw in [
                    SIGKILL, SIGSTOP, SIGWINCH, SIGTTIN, SIGTTOU, SIGCHLD, SIGPIPE, SIGURG, SIGIO,
                    SIGXCPU, SIGXFSZ, SIGVTALRM, SIGPROF, SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP,
                    SIGSYS, SIGABRT,
                ] {
                    assert_eq!(handling(raw, tty), Default, "{raw} (tty: {tty})");
                }
            }
            for raw in [SIGINT, SIGQUIT, SIGTSTP] {
                assert_eq!(handling(raw, false), Forward, "{raw} without a terminal");
            }
            assert_eq!(handling(SIGINT, true), Absorb);
            assert_eq!(handling(SIGQUIT, true), Absorb);
            // ^Z must stop this process with the group, or the shell never sees the job stop.
            assert_eq!(handling(SIGTSTP, true), Default);
        }

        #[test]
        fn a_forwarded_signal_goes_to_the_child_if_there_is_one() {
            use super::super::forward_to;
            use signal_hook::consts::{SIGINT, SIGTERM, SIGWINCH};
            let to = |raw, tty, child| {
                forward_to(raw, tty, child).map(|(p, s)| (p.as_raw_nonzero().get(), s))
            };
            assert_eq!(to(SIGTERM, true, 42), Some((42, Signal::TERM)));
            assert_eq!(to(SIGINT, false, 42), Some((42, Signal::INT)));
            // With a terminal, the group already has it.
            assert_eq!(to(SIGINT, true, 42), None);
            // Not a signal the supervisor passes on, and no child yet (or any more).
            assert_eq!(to(SIGWINCH, false, 42), None);
            assert_eq!(to(SIGTERM, false, 0), None);
        }
    }
}

/// What a supervisor left with processes it can't find by parentage (macOS) does after the
/// program exits: waits up to `grace` for `members()` to be empty, then kills each member that
/// `still(pid)` confirms right before the kill, and reports their names. `members()` is `None`
/// when the processes can't be listed. Pure apart from the clock, so it's tested everywhere.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "Linux finds leftovers as a child subreaper")
)]
fn settle(
    grace: std::time::Duration,
    members: &mut dyn FnMut() -> Option<Vec<(i32, String)>>,
    still: &dyn Fn(i32) -> bool,
    kill: &mut dyn FnMut(i32) -> bool,
) -> Result<Vec<String>, String> {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + grace;
    // After the kills, a moment for them to be gone; then stop looking.
    let give_up = deadline + Duration::from_secs(2);
    let mut killed: Vec<String> = Vec::new();
    loop {
        let list = members().ok_or("couldn't list this user's processes")?;
        if list.is_empty() {
            return Ok(killed);
        }
        let now = Instant::now();
        if now >= give_up {
            return Err(format!(
                "couldn't stop {}",
                list.iter()
                    .map(|(_, n)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if now >= deadline {
            for (pid, name) in list {
                if still(pid) && kill(pid) && !killed.contains(&name) {
                    killed.push(name);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `ps -o pid=,comm=` output: each process's ID and name (the last part of its program's path).
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "Linux reads /proc")
)]
fn parse_ps(out: &str) -> Vec<(i32, String)> {
    out.lines()
        .filter_map(|l| {
            let (pid, comm) = l.trim_start().split_once(char::is_whitespace)?;
            let comm = comm.trim();
            let name = comm.rsplit('/').next().unwrap_or(comm);
            Some((pid.parse().ok()?, name.to_string()))
        })
        .collect()
}

/// macOS: the supervisor waits for its child, which `exec`s the program, then finds what the
/// program left running by sandbox membership: the child's profile allows reading an empty
/// file made here for this run ([`cant_launch::MEMBER_ENV`]), and a process is this run's when
/// its sandbox allows that file and refuses a second one beside it
/// (`cant_launch::seatbelt_member`; both must exist: `sandbox_check` refuses a missing path
/// whatever the profile says). A process that detached (`setsid`, a double fork,
/// re-parented to launchd) keeps its sandbox, so it's found all the same.
#[cfg(target_os = "macos")]
mod macos {
    use std::io;
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};

    use rustix::process::{Pid, Signal, getuid, kill_process};

    use super::{AfterSpawn, GRACE, Outcome, Status, child, parse_ps, settle};

    /// This run's two empty files, `member` (which the profile lets the cant read: nothing to
    /// read) and `other` (never in any profile), in a fresh private directory, removed on drop.
    struct Members {
        dir: PathBuf,
        member: PathBuf,
        other: PathBuf,
    }

    impl Members {
        fn new() -> io::Result<Members> {
            use std::io::Read as _;
            use std::os::unix::fs::DirBuilderExt as _;
            let mut bytes = [0u8; 8];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let base = std::fs::canonicalize(std::env::temp_dir())?;
            let dir = base.join(format!("cant-members-{hex}"));
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let m = Members {
                member: dir.join("member"),
                other: dir.join("other"),
                dir,
            };
            std::fs::write(&m.member, b"")?;
            std::fs::write(&m.other, b"")?;
            Ok(m)
        }
    }

    impl Drop for Members {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// This user's processes in the run's sandbox, from `/bin/ps`; `None` if it fails.
    fn members(member: &Path, other: &Path) -> Option<Vec<(i32, String)>> {
        let out = std::process::Command::new("/bin/ps")
            .args(["-U", &getuid().as_raw().to_string(), "-o", "pid=,comm="])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        // ps exits 1 when it lists nothing; any output is still the list.
        let me = std::process::id() as i32;
        Some(
            parse_ps(&String::from_utf8_lossy(&out.stdout))
                .into_iter()
                .filter(|(pid, _)| *pid != me && cant_launch::seatbelt_member(*pid, member, other))
                .collect(),
        )
    }

    /// As Linux's [`super::linux::run`], finding leftovers by sandbox membership.
    pub fn run(
        session: Option<&str>,
        mut env: Vec<(&'static str, std::ffi::OsString)>,
        after: Option<AfterSpawn>,
    ) -> io::Result<Outcome> {
        let paths = Members::new()?;
        let (member, other) = (&paths.member, &paths.other);
        env.push((cant_launch::MEMBER_ENV, member.clone().into_os_string()));
        let child_pid = Arc::new(AtomicI32::new(0));
        super::forward_signals(Arc::clone(&child_pid))?;
        let (mut c, pid) = child::spawn(session, env)?;
        child_pid.store(pid, Ordering::SeqCst);
        if let Some(after) = after {
            std::thread::spawn(move || after(pid));
        }
        let st = c.wait()?;
        child_pid.store(0, Ordering::SeqCst);
        let status = match st.signal() {
            Some(sig) => Status::Signaled(sig),
            None => Status::Exited(st.code().unwrap_or(1)),
        };
        let killed = settle(
            GRACE,
            &mut || members(member, other),
            &|pid| cant_launch::seatbelt_member(pid, member, other),
            &mut |pid| Pid::from_raw(pid).is_some_and(|p| kill_process(p, Signal::KILL).is_ok()),
        );
        let killed = match killed {
            Ok(k) => k,
            Err(e) => {
                eprintln!("cant: what the cant left running: {e}");
                Vec::new()
            }
        };
        Ok(Outcome { status, killed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn the_parent_variable_names_this_process() {
        let (name, value) = parent_env();
        assert_eq!(name, "CANT_SUPERVISOR");
        assert_eq!(value, std::process::id().to_string().as_str());
    }

    #[test]
    fn ps_lines_give_ids_and_names() {
        assert_eq!(
            parse_ps(
                "  412 /bin/sleep\n 7 node\n99 /Applications/My App.app/Contents/MacOS/My App\nx y\n\n"
            ),
            [
                (412, "sleep".to_string()),
                (7, "node".to_string()),
                (99, "My App".to_string())
            ]
        );
    }

    #[test]
    fn nothing_left_is_nothing_killed() {
        let t = Instant::now();
        let r = settle(
            Duration::from_secs(2),
            &mut || Some(Vec::new()),
            &|_| true,
            &mut |_| true,
        );
        assert_eq!(r, Ok(Vec::new()));
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "no wait without leftovers"
        );
    }

    #[test]
    fn leftovers_get_the_grace_then_are_killed_once_confirmed() {
        // Two processes: 10 goes away by itself; 11 stays until killed; 12 is listed but no
        // longer a member when checked again (its PID was reused), so it's not killed.
        let alive = std::cell::RefCell::new(vec![
            (10, "make".to_string()),
            (11, "sleep".to_string()),
            (12, "x".to_string()),
        ]);
        let t = Instant::now();
        let mut calls = 0;
        let mut kills = Vec::new();
        let r = settle(
            Duration::from_millis(200),
            &mut || {
                calls += 1;
                if calls == 3 {
                    alive.borrow_mut().retain(|(p, _)| *p != 10);
                }
                Some(alive.borrow().clone())
            },
            &|pid| pid != 12,
            &mut |pid| {
                kills.push(pid);
                alive.borrow_mut().retain(|(p, _)| *p != pid && *p != 12);
                true
            },
        );
        assert_eq!(r, Ok(vec!["sleep".to_string()]));
        assert_eq!(kills, [11]);
        assert!(t.elapsed() >= Duration::from_millis(200));
    }

    #[test]
    fn unlisted_or_unkillable_leftovers_are_errors() {
        let r = settle(Duration::from_secs(1), &mut || None, &|_| true, &mut |_| {
            true
        });
        assert_eq!(r, Err("couldn't list this user's processes".to_string()));
        let r = settle(
            Duration::from_millis(10),
            &mut || Some(vec![(5, "stuck".to_string())]),
            &|_| true,
            &mut |_| false,
        );
        assert_eq!(r, Err("couldn't stop stuck".to_string()));
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::Instant;

    use rustix::io::Errno;
    use rustix::process::{
        Pid, Signal, WaitOptions, getpid, kill_process, set_child_subreaper, wait,
    };

    use super::{AfterSpawn, GRACE, Outcome, Status, child};

    /// Direct children of this process (re-parented orphans included), from /proc.
    fn children() -> Vec<(i32, String)> {
        let me = getpid().as_raw_nonzero().get();
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in rd.filter_map(Result::ok) {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else {
                continue;
            };
            let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
                continue;
            };
            let ppid = stat[close + 1..]
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.parse::<i32>().ok());
            if ppid == Some(me) {
                out.push((pid, stat[open + 1..close].to_string()));
            }
        }
        out
    }

    /// Reaps every child that has exited. Returns false once there are no children left.
    fn reap_ready() -> bool {
        loop {
            match wait(WaitOptions::NOHANG) {
                Ok(Some(_)) => continue,
                Ok(None) => return true,
                Err(Errno::INTR) => continue,
                Err(_) => return false, // ECHILD: none left
            }
        }
    }

    /// `session`: the watched cant's session (sets [`SUPERVISED_ENV`]); `env`: more variables
    /// for the `cant` started again; `after`: started on a thread once it runs.
    pub fn run(
        session: Option<&str>,
        env: Vec<(&'static str, std::ffi::OsString)>,
        after: Option<AfterSpawn>,
    ) -> io::Result<Outcome> {
        set_child_subreaper(Some(getpid()))?;

        let child_pid = Arc::new(AtomicI32::new(0));
        super::forward_signals(Arc::clone(&child_pid))?;
        // Waited for below with `wait`, which also reaps re-parented orphans.
        let (_child, main) = child::spawn(session, env)?;
        child_pid.store(main, Ordering::SeqCst);
        if let Some(after) = after {
            std::thread::spawn(move || after(main));
        }

        // Wait for the program, reaping re-parented orphans along the way.
        let status = loop {
            match wait(WaitOptions::empty()) {
                Ok(Some((pid, st))) if pid.as_raw_nonzero().get() == main => {
                    if let Some(sig) = st.terminating_signal() {
                        break Status::Signaled(sig);
                    }
                    break Status::Exited(st.exit_status().unwrap_or(1));
                }
                Ok(_) | Err(Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
        };
        child_pid.store(0, Ordering::SeqCst);

        // Give what it left behind a moment to finish, then stop it.
        let deadline = Instant::now() + GRACE;
        let mut killed = Vec::new();
        while reap_ready() {
            if Instant::now() >= deadline {
                let left = children();
                if left.is_empty() {
                    // Exited but not yet reapable; wait for it.
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                for (pid, name) in left {
                    if let Some(pid) = Pid::from_raw(pid)
                        && kill_process(pid, Signal::KILL).is_ok()
                        && !killed.contains(&name)
                    {
                        killed.push(name);
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        Ok(Outcome { status, killed })
    }
}
