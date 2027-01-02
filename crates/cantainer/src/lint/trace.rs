//! The tracer behind `cant lint`: runs `cant run …` as a child under ptrace and records what the
//! can's processes ask of the kernel (paths, sockets) with each answer.
//!
//! The child stops itself before it does anything; we attach with `PTRACE_SEIZE` and let it go
//! on. Its own setup (resolving, the sandbox, a supervisor) is traced but not recorded: a process
//! counts once it has executed something other than `cant`, and so do its children. All of it
//! goes through `nix`'s safe wrappers; there is no unsafe code here.

use super::{Event, Family, Kind, Traced};
use nix::sys::ptrace::{self, Options};
use nix::sys::signal::{Signal, kill};
use nix::sys::uio::{RemoteIoVec, process_vm_readv};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use std::collections::HashMap;
use std::ffi::OsString;
use std::io::IoSliceMut;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

/// Why lint can't trace here, from `kernel.yama.ptrace_scope`; `None` when it can (0 or 1:
/// a parent may trace its own child).
pub fn scope_refusal(scope: &str) -> Option<String> {
    match scope.trim() {
        "0" | "1" | "" => None,
        other => Some(format!(
            "lint needs ptrace, and kernel.yama.ptrace_scope is {other} (only 0 and 1 let a \
             process trace its own child)"
        )),
    }
}

/// Whether this system lets lint trace, as [`scope_refusal`] says.
pub fn ptrace_allowed() -> Result<(), String> {
    let scope = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
    scope_refusal(&scope).map_or(Ok(()), Err)
}

/// The syscall number, its six arguments and its return value, from the registers.
struct Regs {
    nr: i64,
    args: [u64; 6],
    ret: i64,
}

#[cfg(target_arch = "x86_64")]
fn regs(pid: Pid) -> nix::Result<Regs> {
    let r = ptrace::getregs(pid)?;
    Ok(Regs {
        nr: r.orig_rax as i64,
        args: [r.rdi, r.rsi, r.rdx, r.r10, r.r8, r.r9],
        ret: r.rax as i64,
    })
}

#[cfg(target_arch = "aarch64")]
fn regs(pid: Pid) -> nix::Result<Regs> {
    let r = ptrace::getregs(pid)?;
    Ok(Regs {
        nr: r.regs[8] as i64,
        args: [
            r.regs[0], r.regs[1], r.regs[2], r.regs[3], r.regs[4], r.regs[5],
        ],
        ret: r.regs[0] as i64,
    })
}

/// Where a path argument is: the directory descriptor's argument (for `*at` calls) and the
/// path's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PathArg {
    dirfd: Option<usize>,
    path: usize,
}

/// What a syscall does, for lint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    /// An open: the kind comes from the flags argument (`flags`), or from `struct open_how`
    /// (`how`, for `openat2`), or it's `creat` (always a write).
    Open {
        at: PathArg,
        flags: Flags,
    },
    /// One or two paths with a fixed kind.
    Paths {
        first: PathArg,
        second: Option<PathArg>,
        kind: Kind,
    },
    Socket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flags {
    Arg(usize),
    How(usize),
    /// `creat`.
    #[cfg(target_arch = "x86_64")]
    Write,
}

const fn at(dirfd: usize, path: usize) -> PathArg {
    PathArg {
        dirfd: Some(dirfd),
        path,
    }
}

const fn plain(path: usize) -> PathArg {
    PathArg { dirfd: None, path }
}

/// The syscalls lint records: what Landlock and the seccomp filter decide on.
fn decode(nr: i64) -> Option<Call> {
    let one = |p: PathArg, kind| Call::Paths {
        first: p,
        second: None,
        kind,
    };
    let two = |a: PathArg, b: PathArg, kind| Call::Paths {
        first: a,
        second: Some(b),
        kind,
    };
    let call = match nr {
        libc::SYS_openat => Call::Open {
            at: at(0, 1),
            flags: Flags::Arg(2),
        },
        libc::SYS_openat2 => Call::Open {
            at: at(0, 1),
            flags: Flags::How(2),
        },
        libc::SYS_execve => one(plain(0), Kind::Exec),
        libc::SYS_execveat => one(at(0, 1), Kind::Exec),
        libc::SYS_mkdirat | libc::SYS_mknodat | libc::SYS_unlinkat => one(at(0, 1), Kind::Change),
        libc::SYS_renameat | libc::SYS_renameat2 => two(at(0, 1), at(2, 3), Kind::Change),
        libc::SYS_linkat => one(at(2, 3), Kind::Change),
        libc::SYS_symlinkat => one(at(1, 2), Kind::Change),
        libc::SYS_truncate => one(plain(0), Kind::Write),
        libc::SYS_socket => Call::Socket,
        _ => return legacy(nr),
    };
    Some(call)
}

/// x86_64's older path syscalls (aarch64 has only the `*at` ones).
#[cfg(target_arch = "x86_64")]
fn legacy(nr: i64) -> Option<Call> {
    let one = |p: PathArg, kind| Call::Paths {
        first: p,
        second: None,
        kind,
    };
    Some(match nr {
        libc::SYS_open => Call::Open {
            at: plain(0),
            flags: Flags::Arg(1),
        },
        libc::SYS_creat => Call::Open {
            at: plain(0),
            flags: Flags::Write,
        },
        libc::SYS_mkdir | libc::SYS_rmdir | libc::SYS_unlink | libc::SYS_mknod => {
            one(plain(0), Kind::Change)
        }
        libc::SYS_rename => Call::Paths {
            first: plain(0),
            second: Some(plain(1)),
            kind: Kind::Change,
        },
        libc::SYS_link | libc::SYS_symlink => one(plain(1), Kind::Change),
        _ => return None,
    })
}

#[cfg(not(target_arch = "x86_64"))]
fn legacy(_nr: i64) -> Option<Call> {
    None
}

/// What an open's flags ask for; `None` for `O_PATH`, which Landlock doesn't check.
fn open_kind(flags: u64) -> Option<Kind> {
    let flags = flags as i32;
    if flags & libc::O_PATH != 0 {
        return None;
    }
    if flags & libc::O_ACCMODE == libc::O_RDONLY && flags & (libc::O_CREAT | libc::O_TRUNC) == 0 {
        Some(Kind::Read)
    } else {
        Some(Kind::Write)
    }
}

/// The error number a return value carries; 0 for success.
fn errno_of(ret: i64) -> i32 {
    if (-4095..0).contains(&ret) {
        (-ret) as i32
    } else {
        0
    }
}

/// The socket family's lint class: Unix, or anything `network` covers.
fn family(arg: u64) -> Family {
    if arg as i32 == libc::AF_UNIX {
        Family::Unix
    } else {
        Family::Ip
    }
}

/// Reads bytes from the tracee, page by page (a read must not cross into an unmapped page).
fn read_bytes(pid: Pid, addr: u64, max: usize, stop_at_nul: bool) -> Option<Vec<u8>> {
    const PAGE: usize = 4096;
    let mut out = Vec::new();
    let mut a = usize::try_from(addr).ok()?;
    if a == 0 {
        return None;
    }
    while out.len() < max {
        let n = (PAGE - a % PAGE).min(max - out.len());
        let mut buf = vec![0u8; n];
        let remote = [RemoteIoVec { base: a, len: n }];
        let got = process_vm_readv(pid, &mut [IoSliceMut::new(&mut buf)], &remote).ok()?;
        if got == 0 {
            return None;
        }
        if stop_at_nul && let Some(z) = buf[..got].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..z]);
            return Some(out);
        }
        out.extend_from_slice(&buf[..got]);
        a += got;
    }
    if stop_at_nul { None } else { Some(out) }
}

/// The directory a relative path starts from: the cwd for `AT_FDCWD`, else the descriptor's.
fn base(pid: Pid, dirfd: Option<u64>) -> Option<PathBuf> {
    let proc = format!("/proc/{pid}");
    let link = match dirfd {
        Some(fd) if fd as i32 != libc::AT_FDCWD => format!("{proc}/fd/{}", fd as i32),
        _ => format!("{proc}/cwd"),
    };
    std::fs::read_link(link).ok()
}

/// The path as the grants name paths: canonical where it exists, else its parent canonical and
/// the name kept (a file about to be created, or just removed).
pub fn canonical(path: &Path) -> PathBuf {
    // `/proc/self` would resolve to the tracer's own entries: kept as the program wrote it.
    if path.starts_with("/proc") {
        return path.to_path_buf();
    }
    if let Ok(p) = std::fs::canonicalize(path) {
        return p;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or_else(|_| path.to_path_buf()),
        _ => path.to_path_buf(),
    }
}

/// Reads a path argument and makes it absolute.
fn path_of(pid: Pid, a: &[u64; 6], p: PathArg) -> Option<PathBuf> {
    let raw = read_bytes(pid, a[p.path], libc::PATH_MAX as usize, true)?;
    let path = PathBuf::from(OsString::from_vec(raw));
    if path.is_absolute() {
        return Some(canonical(&path));
    }
    let base = base(pid, p.dirfd.map(|i| a[i]))?;
    Some(canonical(&base.join(path)))
}

/// A syscall seen at entry, to be completed at exit.
struct Pending {
    paths: Vec<(PathBuf, Kind)>,
    socket: Option<Family>,
}

/// What entry gave for `regs`; `None` for a call lint doesn't record.
fn at_entry(pid: Pid, r: &Regs) -> Option<Pending> {
    match decode(r.nr)? {
        Call::Open { at, flags } => {
            let flags = match flags {
                Flags::Arg(i) => r.args[i],
                Flags::How(i) => {
                    let b = read_bytes(pid, r.args[i], 8, false)?;
                    u64::from_ne_bytes(b.try_into().ok()?)
                }
                #[cfg(target_arch = "x86_64")]
                Flags::Write => libc::O_WRONLY as u64,
            };
            let kind = open_kind(flags)?;
            Some(Pending {
                paths: vec![(path_of(pid, &r.args, at)?, kind)],
                socket: None,
            })
        }
        Call::Paths {
            first,
            second,
            kind,
        } => {
            let mut paths = vec![(path_of(pid, &r.args, first)?, kind)];
            if let Some(s) = second.and_then(|s| path_of(pid, &r.args, s))
                && paths[0].0 != s
            {
                paths.push((s, kind));
            }
            Some(Pending {
                paths,
                socket: None,
            })
        }
        Call::Socket => Some(Pending {
            paths: Vec::new(),
            socket: Some(family(r.args[0])),
        }),
    }
}

/// One traced process (or thread).
#[derive(Default)]
struct Proc {
    /// Part of the can: it executed the can's program, or descends from one that did.
    in_can: bool,
    /// Between syscall entry and exit; `Some(None)` for a call not recorded.
    entry: Option<Option<Pending>>,
}

/// `Tgid` and `PPid` from `/proc/PID/status`.
fn family_of(pid: Pid) -> (Option<i32>, Option<i32>) {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.trim().parse().ok())
    };
    (field("Tgid:"), field("PPid:"))
}

/// Runs `child` (a `cant run …` that stops itself first) under the tracer until it exits.
/// `cant_exe` is the `cant` binary: what executes it isn't the can yet.
pub fn run(mut child: std::process::Command, cant_exe: &Path) -> Result<Traced, String> {
    let cant_exe = std::fs::canonicalize(cant_exe).unwrap_or_else(|_| cant_exe.to_path_buf());
    let mut spawned = child
        .spawn()
        .map_err(|e| format!("can't start cant: {e}"))?;
    let root = Pid::from_raw(spawned.id() as i32);
    // It stops itself before anything else; if it exits first (a usage error), say how.
    match waitpid(root, Some(WaitPidFlag::WUNTRACED)) {
        Ok(WaitStatus::Stopped(_, Signal::SIGSTOP)) => {}
        Ok(WaitStatus::Exited(_, code)) => {
            return Ok(Traced {
                status: code,
                events: Vec::new(),
            });
        }
        Ok(other) => return Err(format!("cant didn't wait to be traced ({other:?})")),
        Err(e) => return Err(format!("can't wait for cant: {e}")),
    }
    let options = Options::PTRACE_O_TRACESYSGOOD
        | Options::PTRACE_O_TRACEEXEC
        | Options::PTRACE_O_TRACEFORK
        | Options::PTRACE_O_TRACEVFORK
        | Options::PTRACE_O_TRACECLONE
        | Options::PTRACE_O_EXITKILL;
    if let Err(e) = ptrace::seize(root, options) {
        let _ = kill(root, Signal::SIGKILL);
        let _ = spawned.wait();
        return Err(format!("can't trace cant: {e}"));
    }
    kill(root, Signal::SIGCONT).map_err(|e| format!("can't continue cant: {e}"))?;
    // Signals for `cant lint` are the program's, as under a supervisor; the tracees die with
    // the tracer anyway (PTRACE_O_EXITKILL), but a TERM lets the program end by itself.
    crate::supervise::forward_signals(std::sync::Arc::new(std::sync::atomic::AtomicI32::new(
        root.as_raw(),
    )))
    .map_err(|e| format!("can't pass signals on to cant: {e}"))?;

    let mut procs: HashMap<Pid, Proc> = HashMap::new();
    procs.insert(root, Proc::default());
    let mut events = Vec::new();
    let mut status = None;
    // Until the child exits (or no process is left to wait for).
    while let Ok(stop) = waitpid(None, Some(WaitPidFlag::__WALL)) {
        let pid = match stop.pid() {
            Some(p) => p,
            None => continue,
        };
        if !procs.contains_key(&pid) {
            // A new process or thread: part of the can if its group or parent is.
            let (tgid, ppid) = family_of(pid);
            let inherited = [tgid, ppid]
                .into_iter()
                .flatten()
                .any(|p| procs.get(&Pid::from_raw(p)).is_some_and(|q| q.in_can));
            procs.insert(
                pid,
                Proc {
                    in_can: inherited,
                    entry: None,
                },
            );
        }
        match stop {
            WaitStatus::PtraceSyscall(p) => {
                let proc = procs.get_mut(&p).expect("known");
                match proc.entry.take() {
                    None => {
                        let pending = if proc.in_can {
                            regs(p).ok().and_then(|r| at_entry(p, &r))
                        } else {
                            None
                        };
                        proc.entry = Some(pending);
                    }
                    Some(Some(pending)) => {
                        if let Ok(r) = regs(p) {
                            let errno = errno_of(r.ret);
                            for (path, kind) in pending.paths {
                                events.push(Event::Path { path, kind, errno });
                            }
                            if let Some(family) = pending.socket {
                                events.push(Event::Socket { family, errno });
                            }
                        }
                    }
                    Some(None) => {}
                }
                let _ = ptrace::syscall(p, None);
            }
            WaitStatus::PtraceEvent(p, _, event) => {
                if event == libc::PTRACE_EVENT_EXEC {
                    let exe = std::fs::read_link(format!("/proc/{p}/exe")).ok();
                    let proc = procs.get_mut(&p).expect("known");
                    if exe.as_deref() != Some(cant_exe.as_path()) {
                        proc.in_can = true;
                    }
                }
                let _ = ptrace::syscall(p, None);
            }
            WaitStatus::Stopped(p, sig) => {
                let _ = ptrace::syscall(p, Some(sig));
            }
            WaitStatus::Exited(p, code) => {
                procs.remove(&p);
                if p == root {
                    status = Some(code);
                    break;
                }
            }
            WaitStatus::Signaled(p, sig, _) => {
                procs.remove(&p);
                if p == root {
                    status = Some(128 + sig as i32);
                    break;
                }
            }
            _ => {}
        }
    }
    // Reaped already through waitpid; this only releases the handle.
    let _ = spawned.try_wait();
    // What the program left running stays stopped, and dies with this process (EXITKILL).
    Ok(Traced {
        status: status.unwrap_or(1),
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptrace_scope() {
        assert_eq!(scope_refusal("0\n"), None);
        assert_eq!(scope_refusal("1\n"), None);
        assert_eq!(scope_refusal(""), None);
        let why = scope_refusal("2\n").expect("refused");
        assert!(why.contains("ptrace_scope is 2"), "{why}");
        assert!(scope_refusal("3").is_some());
    }

    #[test]
    fn syscalls_decoded() {
        assert_eq!(
            decode(libc::SYS_openat),
            Some(Call::Open {
                at: at(0, 1),
                flags: Flags::Arg(2)
            })
        );
        assert_eq!(
            decode(libc::SYS_openat2),
            Some(Call::Open {
                at: at(0, 1),
                flags: Flags::How(2)
            })
        );
        assert!(matches!(
            decode(libc::SYS_execve),
            Some(Call::Paths {
                kind: Kind::Exec,
                ..
            })
        ));
        assert!(matches!(
            decode(libc::SYS_renameat2),
            Some(Call::Paths {
                second: Some(_),
                kind: Kind::Change,
                ..
            })
        ));
        assert_eq!(decode(libc::SYS_socket), Some(Call::Socket));
        for (nr, kind) in [
            (libc::SYS_execveat, Kind::Exec),
            (libc::SYS_mkdirat, Kind::Change),
            (libc::SYS_linkat, Kind::Change),
            (libc::SYS_symlinkat, Kind::Change),
            (libc::SYS_truncate, Kind::Write),
        ] {
            assert!(
                matches!(decode(nr), Some(Call::Paths { kind: k, second: None, .. }) if k == kind),
                "{nr}"
            );
        }
        assert_eq!(decode(libc::SYS_getpid), None);
        #[cfg(target_arch = "x86_64")]
        {
            assert!(matches!(decode(libc::SYS_open), Some(Call::Open { .. })));
            assert!(matches!(
                decode(libc::SYS_creat),
                Some(Call::Open {
                    flags: Flags::Write,
                    ..
                })
            ));
            assert!(matches!(decode(libc::SYS_rename), Some(Call::Paths { .. })));
            assert!(matches!(decode(libc::SYS_unlink), Some(Call::Paths { .. })));
            assert!(matches!(
                decode(libc::SYS_symlink),
                Some(Call::Paths { .. })
            ));
        }
    }

    #[test]
    fn open_flags_and_errors() {
        assert_eq!(open_kind(libc::O_RDONLY as u64), Some(Kind::Read));
        assert_eq!(
            open_kind((libc::O_RDONLY | libc::O_DIRECTORY) as u64),
            Some(Kind::Read)
        );
        assert_eq!(open_kind(libc::O_WRONLY as u64), Some(Kind::Write));
        assert_eq!(open_kind(libc::O_RDWR as u64), Some(Kind::Write));
        assert_eq!(
            open_kind((libc::O_RDONLY | libc::O_CREAT) as u64),
            Some(Kind::Write)
        );
        assert_eq!(open_kind(libc::O_PATH as u64), None);
        assert_eq!(errno_of(-13), libc::EACCES);
        assert_eq!(errno_of(3), 0);
        assert_eq!(errno_of(-5000), 0);
        assert_eq!(family(libc::AF_UNIX as u64), Family::Unix);
        assert_eq!(family(libc::AF_INET6 as u64), Family::Ip);
    }

    #[test]
    fn paths_made_canonical() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = std::fs::canonicalize(dir.path()).expect("canonical");
        std::fs::write(real.join("f"), "x").expect("write");
        std::os::unix::fs::symlink(real.join("f"), real.join("link")).expect("symlink");
        assert_eq!(canonical(&real.join("link")), real.join("f"));
        assert_eq!(canonical(&real.join("new")), real.join("new"));
        assert_eq!(
            canonical(Path::new("/no/such/dir/x")),
            PathBuf::from("/no/such/dir/x")
        );
        assert_eq!(canonical(Path::new("/")), PathBuf::from("/"));
        assert_eq!(canonical(Path::new("")), PathBuf::from(""));
        assert_eq!(
            canonical(Path::new("/proc/self/maps")),
            PathBuf::from("/proc/self/maps")
        );
    }

    #[test]
    fn our_own_proc_entries() {
        let me = Pid::this();
        let (tgid, ppid) = family_of(me);
        assert_eq!(tgid, Some(me.as_raw()));
        assert!(ppid.is_some());
        assert_eq!(base(me, None), Some(std::env::current_dir().expect("cwd")));
        assert_eq!(base(me, Some(libc::AT_FDCWD as i64 as u64)), base(me, None));
        assert_eq!(base(me, Some(987_654)), None);
        // Reading our own memory works the same way as a tracee's.
        let text = b"/etc/hostname\0rest";
        let got = read_bytes(me, text.as_ptr() as u64, 64, true);
        assert_eq!(got.as_deref(), Some(&b"/etc/hostname"[..]));
        let got = read_bytes(me, text.as_ptr() as u64, 4, false);
        assert_eq!(got.as_deref(), Some(&b"/etc"[..]));
        assert_eq!(read_bytes(me, text.as_ptr() as u64, 4, true), None);
        assert_eq!(read_bytes(me, 0, 8, true), None);
    }

    #[test]
    fn a_cant_that_never_stops_to_be_traced_is_reported_plainly() {
        let missing = std::process::Command::new("/nonexistent/cant");
        let e = run(missing, Path::new("/nonexistent/cant")).expect_err("no program");
        assert!(e.starts_with("can't start cant: "), "{e}");
        // One that exits before stopping itself (a usage error): its status, no events.
        let mut quick = std::process::Command::new("/bin/sh");
        quick.args(["-c", "exit 4"]);
        let t = run(quick, Path::new("/bin/sh")).expect("traced");
        assert_eq!(t.status, 4);
        assert!(t.events.is_empty());
    }
}
