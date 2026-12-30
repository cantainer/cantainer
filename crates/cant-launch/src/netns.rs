//! Can this system make a user + network namespace? (Phase 6.2; design/NETWORK-ALLOWLIST.md
//! §10.) Host allowlists need one: the can gets a network with only `lo`, and a filtering
//! proxy outside is its only way out (Phase 6.4). Until then this only *reports*: `cant check`
//! and `--explain` say whether host enforcement will be possible here, and if not, the step
//! that failed and the fix.
//!
//! [`enter`] changes the calling process for good, so it runs in a short-lived child (`cant
//! __probe-netns`). [`facts`] and [`hint`] are plain functions of what `/proc` says.

use std::fmt;

/// A step of entering the namespace, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Unshare,
    Setgroups,
    UidMap,
    GidMap,
    /// Bringing the namespace's loopback interface up.
    LoUp,
    /// Binding the proxy's listener inside the namespace.
    Bind,
    /// Making the mount namespace's mounts private, or a mount there.
    Mount,
}

impl Step {
    /// The short code `cant __probe-netns` prints.
    pub fn code(self) -> &'static str {
        match self {
            Step::Unshare => "unshare",
            Step::Setgroups => "setgroups",
            Step::UidMap => "uid_map",
            Step::GidMap => "gid_map",
            Step::LoUp => "lo_up",
            Step::Bind => "bind",
            Step::Mount => "mount",
        }
    }

    /// The step with this [`Step::code`].
    pub fn from_code(code: &str) -> Option<Step> {
        [
            Step::Unshare,
            Step::Setgroups,
            Step::UidMap,
            Step::GidMap,
            Step::LoUp,
            Step::Bind,
            Step::Mount,
        ]
        .into_iter()
        .find(|s| s.code() == code)
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Step::Unshare => "unshare(CLONE_NEWUSER)",
            Step::Setgroups => "writing /proc/self/setgroups",
            Step::UidMap => "writing /proc/self/uid_map",
            Step::GidMap => "writing /proc/self/gid_map",
            Step::LoUp => "bringing up lo",
            Step::Bind => "binding the proxy's listener",
            Step::Mount => "mounting a directory read-only",
        })
    }
}

/// The step that failed, and its errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub step: Step,
    pub errno: i32,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let e = std::io::Error::from_raw_os_error(self.errno);
        write!(f, "{}: {e}", self.step)
    }
}

/// What explains a failure: the sysctls that turn user namespaces off, Ubuntu's AppArmor
/// restriction, and whether this looks like a container.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `kernel.apparmor_restrict_unprivileged_userns` (Ubuntu 24.04+).
    pub apparmor_restrict: Option<u32>,
    /// `user.max_user_namespaces`.
    pub max_user_namespaces: Option<u64>,
    /// `kernel.unprivileged_userns_clone` (Debian's patch).
    pub unprivileged_userns_clone: Option<u32>,
    /// `/proc/self/attr/apparmor/current`, e.g. `docker-default (enforce)`.
    pub apparmor_label: Option<String>,
    /// `/.dockerenv`, `/run/.containerenv`, `$container`, or a container AppArmor label.
    pub in_container: bool,
    /// This `cant`'s executable, canonical.
    pub exe: Option<std::path::PathBuf>,
    /// Why [`root_owned`] fails for it, if it does: only a root-owned binary can safely get an
    /// AppArmor profile.
    pub exe_writable: Option<String>,
}

/// Whether `path` and every directory above it belong to root and can't be written by group
/// or others: only such a binary can safely get an AppArmor profile (anyone who can replace it
/// would get the profile's rights). The error names the first path that fails.
pub fn root_owned(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for p in path.ancestors() {
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        only_root_writes(p, m.uid(), m.mode())?;
    }
    Ok(())
}

/// Whether only root can write `path`, which has this owner and mode.
fn only_root_writes(path: &std::path::Path, uid: u32, mode: u32) -> Result<(), String> {
    let path = path.display();
    if uid != 0 {
        return Err(format!("{path} belongs to uid {uid}, not root"));
    }
    if mode & 0o022 != 0 {
        return Err(format!("{path} can be written by its group or others"));
    }
    Ok(())
}

/// Reads [`Facts`] from `/proc` and the root directory.
pub fn facts() -> Facts {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    let label = read("/proc/self/attr/apparmor/current");
    let exe = std::env::current_exe().and_then(std::fs::canonicalize).ok();
    let in_container = std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
        || std::env::var_os("container").is_some()
        || label.as_deref().is_some_and(|l| {
            l.starts_with("docker-default") || l.starts_with("containers-default")
        });
    Facts {
        apparmor_restrict: read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .and_then(|s| s.parse().ok()),
        max_user_namespaces: read("/proc/sys/user/max_user_namespaces")
            .and_then(|s| s.parse().ok()),
        unprivileged_userns_clone: read("/proc/sys/kernel/unprivileged_userns_clone")
            .and_then(|s| s.parse().ok()),
        apparmor_label: label,
        in_container,
        exe_writable: exe.as_deref().and_then(|e| root_owned(e).err()),
        exe,
    }
}

/// Why the namespace can't be made here and what would fix it, in a sentence.
pub fn hint(f: &Failure, facts: &Facts) -> String {
    const EPERM: i32 = 1;
    const EACCES: i32 = 13;
    if facts.max_user_namespaces == Some(0) {
        return "user namespaces are turned off (user.max_user_namespaces = 0)".into();
    }
    if facts.unprivileged_userns_clone == Some(0) {
        return "unprivileged user namespaces are turned off \
                (kernel.unprivileged_userns_clone = 0)"
            .into();
    }
    match (f.step, f.errno) {
        (Step::Unshare, EPERM) if facts.in_container => "this container's seccomp profile \
             refuses user namespaces; start it with `--security-opt \
             seccomp=cant-seccomp.json` (in Cantainer's release files), not with \
             `apparmor=unconfined`, `seccomp=unconfined` or `--privileged`"
            .into(),
        (Step::Setgroups, EACCES) if facts.apparmor_restrict == Some(1) => {
            let why = "Ubuntu's AppArmor restricts user namespaces for programs without a \
                       profile (kernel.apparmor_restrict_unprivileged_userns = 1)";
            let fix = match &facts.exe {
                Some(e) if e == std::path::Path::new("/usr/bin/cant") => {
                    "the package's profile isn't loaded: `sudo apparmor_parser -r \
                     /etc/apparmor.d/cant`, or reinstall the package"
                        .to_string()
                }
                Some(e) => match &facts.exe_writable {
                    None => format!("give {0} one with `sudo {0} setup apparmor`", e.display()),
                    Some(why) => format!(
                        "no profile can safely cover {} ({why}): install the .deb, or put cant \
                         in a directory only root can write and run `sudo <that path> setup \
                         apparmor` there",
                        e.display()
                    ),
                },
                None => "install Cantainer's .deb, which has one".to_string(),
            };
            format!("{why}; {fix}")
        }
        _ => "user namespaces aren't available to this user here".into(),
    }
}

/// Whether a user namespace can be made here, from [`Facts`] alone (no child process), with
/// what would fix it. It refuses only where trying would fail half-way, or is known to fail:
/// Ubuntu's AppArmor lets an unconfined process `unshare` and then refuses its `setgroups`,
/// which leaves it in a namespace it can't use or leave. Other refusals (a container's
/// seccomp profile, an exhausted limit) fail at `unshare` itself, cleanly, and the launch falls
/// back then.
pub fn predict_userns(facts: &Facts) -> Result<(), String> {
    const EACCES: i32 = 13;
    if facts.max_user_namespaces == Some(0) || facts.unprivileged_userns_clone == Some(0) {
        let f = Failure {
            step: Step::Unshare,
            errno: 0,
        };
        return Err(hint(&f, facts));
    }
    if facts.apparmor_restrict == Some(1) && facts.apparmor_label.as_deref() == Some("unconfined") {
        let f = Failure {
            step: Step::Setgroups,
            errno: EACCES,
        };
        return Err(hint(&f, facts));
    }
    Ok(())
}

/// [`predict_userns`] for this process, reading only the four values it needs (every
/// dynamic can's start pays for this); the rest of [`facts`] only for the message.
pub fn predict_userns_here() -> Result<(), String> {
    let read = |p: &str| {
        std::fs::read_to_string(p)
            .ok()
            .map(|s| s.trim().to_string())
    };
    let light = Facts {
        apparmor_restrict: read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .and_then(|s| s.parse().ok()),
        max_user_namespaces: read("/proc/sys/user/max_user_namespaces")
            .and_then(|s| s.parse().ok()),
        unprivileged_userns_clone: read("/proc/sys/kernel/unprivileged_userns_clone")
            .and_then(|s| s.parse().ok()),
        apparmor_label: read("/proc/self/attr/apparmor/current"),
        ..Facts::default()
    };
    predict_userns(&light).or_else(|_| predict_userns(&facts()))
}

/// Enters a new user + network namespace and maps this user to itself: the steps that fail
/// where namespaces are restricted. Changes the calling process for good, and must run while
/// it has a single thread (`cant __probe-netns` calls it first thing).
#[cfg(target_os = "linux")]
pub fn enter() -> Result<(), Failure> {
    enter_with(rustix::thread::UnshareFlags::NEWNET)
}

/// Like [`enter`], with a new mount namespace instead of a network one (read-only package
/// trees for a cant that writes the project, without changing its network).
#[cfg(target_os = "linux")]
pub fn enter_for_mounts() -> Result<(), Failure> {
    enter_with(rustix::thread::UnshareFlags::NEWNS)
}

/// A new user namespace plus `also`, with this user mapped to itself.
#[cfg(target_os = "linux")]
fn enter_with(also: rustix::thread::UnshareFlags) -> Result<(), Failure> {
    use rustix::thread::UnshareFlags;
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let fail = |step| {
        move |e: std::io::Error| Failure {
            step,
            errno: e.raw_os_error().unwrap_or(0),
        }
    };
    // rustix deprecates the safe `unshare` in favour of an `unsafe` one, because unsharing in a
    // process with several threads leaves them in different namespaces. This process has one
    // thread, and the crates forbid `unsafe`.
    #[allow(deprecated)]
    rustix::thread::unshare(UnshareFlags::NEWUSER | also)
        .map_err(std::io::Error::from)
        .map_err(fail(Step::Unshare))?;
    std::fs::write("/proc/self/setgroups", "deny").map_err(fail(Step::Setgroups))?;
    std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1")).map_err(fail(Step::UidMap))?;
    std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1")).map_err(fail(Step::GidMap))?;
    Ok(())
}

/// Not Linux: no namespaces.
#[cfg(not(target_os = "linux"))]
pub fn enter() -> Result<(), Failure> {
    Err(Failure {
        step: Step::Unshare,
        errno: 38, // ENOSYS
    })
}

/// `RTM_NEWLINK` for interface index 1 (`lo` in a new namespace) with `IFF_UP`, asking for an
/// acknowledgement: a 16-byte `nlmsghdr` and a 16-byte `ifinfomsg`, in this machine's byte order.
pub fn lo_up_message() -> Vec<u8> {
    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_ACK: u16 = 4;
    const IFF_UP: u32 = 1;
    let mut m = Vec::with_capacity(32);
    m.extend_from_slice(&32u32.to_ne_bytes()); // nlmsg_len
    m.extend_from_slice(&RTM_NEWLINK.to_ne_bytes()); // nlmsg_type
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes()); // nlmsg_flags
    m.extend_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
    m.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid: the kernel fills it in
    m.extend_from_slice(&[0, 0]); // ifi_family AF_UNSPEC, padding
    m.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    m.extend_from_slice(&1i32.to_ne_bytes()); // ifi_index: lo
    m.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_flags
    m.extend_from_slice(&IFF_UP.to_ne_bytes()); // ifi_change
    m
}

/// The errno in the kernel's answer to [`lo_up_message`]: `Ok(())` for an acknowledgement
/// (`NLMSG_ERROR` with error 0), `Err(errno)` otherwise (`EPROTO` for an unexpected answer).
pub fn lo_up_answer(reply: &[u8]) -> Result<(), i32> {
    const NLMSG_ERROR: u16 = 2;
    const EPROTO: i32 = 71;
    if reply.len() < 20 || u16::from_ne_bytes([reply[4], reply[5]]) != NLMSG_ERROR {
        return Err(EPROTO);
    }
    match i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]) {
        0 => Ok(()),
        e => Err(-e),
    }
}

/// Brings the namespace's `lo` up over netlink (no `ioctl`, so no `unsafe`).
#[cfg(target_os = "linux")]
fn lo_up() -> Result<(), i32> {
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketType};
    let errno = |e: rustix::io::Errno| e.raw_os_error();
    let s = rustix::net::socket(AddressFamily::NETLINK, SocketType::RAW, None).map_err(errno)?;
    rustix::net::send(&s, &lo_up_message(), SendFlags::empty()).map_err(errno)?;
    let mut buf = [0u8; 256];
    let (_, n) = rustix::net::recv(&s, &mut buf, RecvFlags::empty()).map_err(errno)?;
    lo_up_answer(&buf[..n.min(buf.len())])
}

/// Not Linux: never reached ([`enter`] fails first).
#[cfg(not(target_os = "linux"))]
fn lo_up() -> Result<(), i32> {
    Err(38) // ENOSYS
}

/// Enters the namespace ([`enter`]), brings `lo` up and binds the proxy's listener on
/// 127.0.0.1 inside it. The same single-thread rule as [`enter`] applies.
pub fn enter_with_listener() -> Result<std::net::TcpListener, Failure> {
    enter()?;
    lo_up().map_err(|errno| Failure {
        step: Step::LoUp,
        errno,
    })?;
    std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| Failure {
        step: Step::Bind,
        errno: e.raw_os_error().unwrap_or(0),
    })
}

/// Sends the listener (and nothing else) over the socketpair to the supervisor.
#[cfg(target_os = "linux")]
pub fn send_listener(
    sock: impl std::os::fd::AsFd,
    listener: &std::net::TcpListener,
) -> std::io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::os::fd::AsFd;
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    let fds = [listener.as_fd()];
    cmsg.push(SendAncillaryMessage::ScmRights(&fds));
    rustix::net::sendmsg(
        sock,
        &[std::io::IoSlice::new(b"L")],
        &mut cmsg,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// Ends the listeners the child sends after the proxy's (the forwarded loopback ports): a
/// message with no descriptor, which [`recv_listener`] reads as `None`.
#[cfg(target_os = "linux")]
pub fn send_end(sock: impl std::os::fd::AsFd) -> std::io::Result<()> {
    rustix::net::send(sock, b"E", rustix::net::SendFlags::empty())?;
    Ok(())
}

/// What the child sent: the listener, or (`None`) no descriptor, in which case it writes a
/// [`report`] line next.
#[cfg(target_os = "linux")]
pub fn recv_listener(
    sock: impl std::os::fd::AsFd,
) -> std::io::Result<Option<std::net::TcpListener>> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    let mut space = [std::mem::MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0u8; 1];
    rustix::net::recvmsg(
        sock,
        &mut [std::io::IoSliceMut::new(&mut byte)],
        &mut cmsg,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    for m in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = m
            && let Some(fd) = fds.next()
        {
            return Ok(Some(std::net::TcpListener::from(fd)));
        }
    }
    Ok(None)
}

/// The line `cant __probe-netns` prints for a result.
pub fn report(result: &Result<(), Failure>) -> String {
    match result {
        Ok(()) => "ok".into(),
        Err(f) => format!("failed {} {}", f.step.code(), f.errno),
    }
}

/// Reads a [`report`] line back; anything else is `None`.
pub fn parse_report(line: &str) -> Option<Result<(), Failure>> {
    let line = line.trim();
    if line == "ok" {
        return Some(Ok(()));
    }
    let mut w = line.strip_prefix("failed ")?.split(' ');
    let step = Step::from_code(w.next()?)?;
    let errno = w.next()?.parse().ok()?;
    w.next().is_none().then_some(Err(Failure { step, errno }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_namespaces_are_predicted_from_proc_alone() {
        // Nothing known against them: try (a clean `unshare` failure falls back later).
        assert_eq!(predict_userns(&Facts::default()), Ok(()));
        let off = Facts {
            max_user_namespaces: Some(0),
            ..Facts::default()
        };
        let e = predict_userns(&off).expect_err("off");
        assert!(e.contains("user.max_user_namespaces = 0"), "{e}");
        let debian = Facts {
            unprivileged_userns_clone: Some(0),
            ..Facts::default()
        };
        let e = predict_userns(&debian).expect_err("debian");
        assert!(e.contains("unprivileged_userns_clone = 0"), "{e}");
        // Ubuntu's AppArmor: refused for a process without a profile, which would get stuck
        // half-way; fine under cant's profile.
        let ubuntu = |label: &str| Facts {
            apparmor_restrict: Some(1),
            apparmor_label: Some(label.into()),
            exe: Some("/usr/bin/cant".into()),
            ..Facts::default()
        };
        let e = predict_userns(&ubuntu("unconfined")).expect_err("no profile");
        assert!(
            e.contains("AppArmor") && e.contains("apparmor_parser"),
            "{e}"
        );
        assert_eq!(predict_userns(&ubuntu("cant (unconfined)")), Ok(()));
        // A container: tried; its seccomp profile refuses `unshare` cleanly if it does.
        let docker = Facts {
            in_container: true,
            apparmor_label: Some("docker-default (enforce)".into()),
            ..Facts::default()
        };
        assert_eq!(predict_userns(&docker), Ok(()));
    }

    #[test]
    fn reports_round_trip() {
        for r in [
            Ok(()),
            Err(Failure {
                step: Step::Unshare,
                errno: 1,
            }),
            Err(Failure {
                step: Step::Setgroups,
                errno: 13,
            }),
            Err(Failure {
                step: Step::UidMap,
                errno: 1,
            }),
            Err(Failure {
                step: Step::GidMap,
                errno: 22,
            }),
            Err(Failure {
                step: Step::Mount,
                errno: 1,
            }),
        ] {
            assert_eq!(parse_report(&report(&r)), Some(r));
        }
        for junk in [
            "",
            "OK",
            "failed",
            "failed unshare",
            "failed nope 1",
            "failed unshare x",
            "failed unshare 1 2",
        ] {
            assert_eq!(parse_report(junk), None, "{junk}");
        }
        assert_eq!(Step::from_code("nope"), None);
    }

    #[test]
    fn hints_name_the_cause_and_the_fix() {
        let f = |step, errno| Failure { step, errno };
        let ubuntu = Facts {
            apparmor_restrict: Some(1),
            max_user_namespaces: Some(64279),
            apparmor_label: Some("unconfined".into()),
            ..Facts::default()
        };
        assert!(hint(&f(Step::Setgroups, 13), &ubuntu).contains("Ubuntu's AppArmor"));
        assert!(hint(&f(Step::Setgroups, 13), &ubuntu).contains("install Cantainer's .deb"));
        let at = |path: &str, root: bool| Facts {
            exe: Some(path.into()),
            exe_writable: (!root).then(|| format!("{path} belongs to uid 1000, not root")),
            ..ubuntu.clone()
        };
        let h = hint(&f(Step::Setgroups, 13), &at("/usr/bin/cant", true));
        assert!(
            h.contains("sudo apparmor_parser -r /etc/apparmor.d/cant"),
            "{h}"
        );
        let h = hint(&f(Step::Setgroups, 13), &at("/usr/local/bin/cant", true));
        assert!(
            h.contains("`sudo /usr/local/bin/cant setup apparmor`"),
            "{h}"
        );
        let h = hint(
            &f(Step::Setgroups, 13),
            &at("/home/u/.cargo/bin/cant", false),
        );
        assert!(h.contains("a directory only root can write"), "{h}");
        assert!(
            h.contains(
                "no profile can safely cover /home/u/.cargo/bin/cant (/home/u/.cargo/bin/cant \
                 belongs to uid 1000, not root)"
            ),
            "{h}"
        );
        let docker = Facts {
            apparmor_label: Some("docker-default (enforce)".into()),
            in_container: true,
            ..Facts::default()
        };
        let h = hint(&f(Step::Unshare, 1), &docker);
        assert!(
            h.contains("seccomp=cant-seccomp.json") && h.contains("not with"),
            "{h}"
        );
        let off = Facts {
            max_user_namespaces: Some(0),
            ..Facts::default()
        };
        assert!(hint(&f(Step::Unshare, 28), &off).contains("max_user_namespaces = 0"));
        let debian = Facts {
            unprivileged_userns_clone: Some(0),
            ..Facts::default()
        };
        assert!(hint(&f(Step::Unshare, 1), &debian).contains("unprivileged_userns_clone = 0"));
        // The same errno without the explaining fact: the plain sentence.
        assert!(hint(&f(Step::Setgroups, 13), &Facts::default()).contains("aren't available"));
        assert!(hint(&f(Step::Unshare, 1), &Facts::default()).contains("aren't available"));
        assert_eq!(
            f(Step::Setgroups, 13).to_string(),
            format!(
                "writing /proc/self/setgroups: {}",
                std::io::Error::from_raw_os_error(13)
            )
        );
        for s in [Step::Unshare, Step::UidMap, Step::GidMap] {
            assert!(!s.to_string().is_empty());
        }
    }

    #[test]
    fn the_lo_up_message_and_its_answers() {
        let m = lo_up_message();
        assert_eq!(m.len(), 32);
        assert_eq!(u32::from_ne_bytes([m[0], m[1], m[2], m[3]]), 32);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 16, "RTM_NEWLINK");
        assert_eq!(
            u16::from_ne_bytes([m[6], m[7]]),
            5,
            "NLM_F_REQUEST | NLM_F_ACK"
        );
        assert_eq!(
            i32::from_ne_bytes([m[20], m[21], m[22], m[23]]),
            1,
            "index of lo"
        );
        assert_eq!(
            u32::from_ne_bytes([m[24], m[25], m[26], m[27]]),
            1,
            "IFF_UP"
        );
        assert_eq!(
            u32::from_ne_bytes([m[28], m[29], m[30], m[31]]),
            1,
            "change IFF_UP"
        );
        let answer = |kind: u16, err: i32| {
            let mut a = vec![0u8; 36];
            a[4..6].copy_from_slice(&kind.to_ne_bytes());
            a[16..20].copy_from_slice(&err.to_ne_bytes());
            a
        };
        assert_eq!(lo_up_answer(&answer(2, 0)), Ok(()));
        assert_eq!(lo_up_answer(&answer(2, -1)), Err(1), "EPERM");
        assert_eq!(lo_up_answer(&answer(16, 0)), Err(71), "not an ack");
        assert_eq!(lo_up_answer(&[0; 8]), Err(71), "too short");
        for s in [Step::LoUp, Step::Bind] {
            assert_eq!(Step::from_code(s.code()), Some(s));
            assert!(!s.to_string().is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_listener_crosses_a_unix_socket() {
        let (a, b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        send_listener(&a, &l).expect("send");
        let got = recv_listener(&b).expect("recv").expect("a listener");
        assert_eq!(
            got.local_addr().expect("addr"),
            l.local_addr().expect("addr")
        );
        // A plain byte carries no descriptor.
        use std::io::Write as _;
        (&a).write_all(b"x").expect("write");
        assert!(recv_listener(&b).expect("recv").is_none());
        // This test process has several threads: unshare refuses, nothing changes.
        let f = enter_with_listener().expect_err("threads");
        assert_eq!(f.step, Step::Unshare);
    }

    #[test]
    fn only_root_may_write_a_profiled_path() {
        let check = |uid, mode| only_root_writes(std::path::Path::new("/x"), uid, mode);
        assert_eq!(check(0, 0o755), Ok(()));
        assert_eq!(
            check(1000, 0o755).expect_err("uid"),
            "/x belongs to uid 1000, not root"
        );
        for mode in [0o775, 0o757, 0o1777] {
            let e = check(0, mode).expect_err("writable");
            assert_eq!(e, "/x can be written by its group or others");
        }
    }

    #[test]
    fn only_root_owned_paths_can_get_a_profile() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("cant");
        std::fs::write(&file, "").expect("write");
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata(&file).expect("meta").uid() == 0 {
            return; // running as root: everything here belongs to root
        }
        let e = root_owned(&file).expect_err("ours");
        assert!(e.contains("not root"), "{e}");
        assert!(
            root_owned(std::path::Path::new("/no/such"))
                .expect_err("missing")
                .contains("/no/such")
        );
        // In a build sandbox's user namespace (Nix) nothing belongs to root.
        if std::fs::metadata("/").expect("/").uid() == 0 {
            // /tmp is writable by everyone (sticky): refused even when owned by root.
            let e = root_owned(std::path::Path::new("/tmp")).expect_err("tmp");
            assert!(
                e.contains("/tmp can be written by its group or others"),
                "{e}"
            );
            root_owned(std::path::Path::new("/usr/bin")).expect("system directories");
        }
    }

    #[test]
    fn facts_read_without_failing() {
        let f = facts();
        // Whatever this machine is, the label (when there is one) has no newline.
        assert!(
            f.apparmor_label
                .as_deref()
                .is_none_or(|l| !l.contains('\n'))
        );
    }
}
