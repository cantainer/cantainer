//! Running an allowlisted cant behind the proxy (Phase 6.4; docs/NETWORK-ALLOWLIST.md §8).
//!
//! The `cant` the user started is the supervisor. It listens on a Unix socket in a private
//! directory and starts `cant` again with [`NETNS_ENV`] naming it. That `cant`, first thing and
//! still single-threaded, connects, enters a user + network namespace with only `lo`, binds a
//! listener on 127.0.0.1 inside and sends it over the socket. The supervisor checks that the
//! connection is its own child's, runs [`cant_proxy`] on that listener in its own (the host's)
//! network, and sends one byte: ready. The program then runs with the proxy as its only way out.
//!
//! A socket path rather than an inherited descriptor: claiming a descriptor by number needs
//! `unsafe`, which the crates forbid. Where the namespace can't be made (the supervisor probes
//! first), [`NETNS_ENV`] is [`UNAVAILABLE`] and the cant runs with its allow list's ports only.

use std::ffi::OsStr;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use cant_manifest::net::HostPort;

/// Names the supervisor's socket, or is [`UNAVAILABLE`].
pub const NETNS_ENV: &str = "CANT_NETNS";

/// [`NETNS_ENV`] when the namespace can't be made here.
pub const UNAVAILABLE: &str = "unavailable";

/// The ready byte the supervisor sends once the proxy runs.
#[cfg(target_os = "linux")]
const READY: u8 = b'R';

/// What a refused connection looks like on stderr, in cant's voice. Other decisions are
/// silent.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
pub fn refusal_line(cant: &str, d: &cant_proxy::Decision) -> Option<String> {
    match d {
        cant_proxy::Decision::Refused { target, reason, .. } if target.is_empty() => {
            Some(format!("{cant}: the proxy refused a request ({reason})"))
        }
        cant_proxy::Decision::Refused { target, reason, .. }
            if reason == "not in the allow list" =>
        {
            let host = target.strip_suffix(":443").unwrap_or(target);
            Some(format!(
                "{cant} may not reach {target} (not in its allow list; to allow it: cant run \
                 --allow-host {host} ...)"
            ))
        }
        cant_proxy::Decision::Refused { target, reason, .. } => {
            Some(format!("{cant} may not reach {target} ({reason})"))
        }
        _ => None,
    }
}

/// The user's own proxy (`HTTPS_PROXY`, then `https_proxy`) to chain through, if it is an
/// `http://` one; anything else is reported and not used.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
pub fn upstream_from(
    https_proxy: Option<&OsStr>,
    lower: Option<&OsStr>,
) -> (Option<cant_proxy::Upstream>, Option<String>) {
    let Some(raw) = https_proxy.or(lower) else {
        return (None, None);
    };
    let raw = raw.to_string_lossy();
    match cant_proxy::Upstream::parse(&raw) {
        Ok(up) => (Some(up), None),
        Err(e) => (
            None,
            Some(format!("not chaining through HTTPS_PROXY={raw}: {e}")),
        ),
    }
}

/// The supervisor's side: a socket in a fresh private directory, and the rules the proxy will
/// enforce. Linux only (`SO_PEERCRED`), like supervision itself.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct Supervisor {
    dir: PathBuf,
    path: PathBuf,
    listener: std::os::unix::net::UnixListener,
    rules: cant_proxy::Rules,
    cant: String,
}

#[cfg(target_os = "linux")]
impl Supervisor {
    /// Makes the directory (mode 0700, under the temporary directory) and the socket.
    pub fn new(
        cant: &str,
        allow: Vec<HostPort>,
        user: Vec<cant_manifest::net::UserHost>,
        loopback: bool,
    ) -> std::io::Result<Supervisor> {
        use std::os::unix::fs::DirBuilderExt;
        let base = std::env::temp_dir();
        let mut n = 0u32;
        let dir = loop {
            let d = base.join(format!("cant-net-{}-{n}", std::process::id()));
            match std::fs::DirBuilder::new().mode(0o700).create(&d) {
                Ok(()) => break d,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
                Err(e) => return Err(e),
            }
        };
        let path = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        let (upstream, note) = upstream_from(
            std::env::var_os("HTTPS_PROXY").as_deref(),
            std::env::var_os("https_proxy").as_deref(),
        );
        if let Some(note) = note {
            eprintln!("cant: {note}");
        }
        Ok(Supervisor {
            dir,
            path,
            listener,
            rules: cant_proxy::Rules {
                allow,
                user,
                loopback,
                upstream,
                ..cant_proxy::Rules::default()
            },
            cant: cant.to_string(),
        })
    }

    /// The socket's path, for [`NETNS_ENV`].
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Waits (at most `wait`) for the child `pid` to connect, receives its listener, starts the
    /// proxy and sends ready. Removes the socket and its directory. The proxy runs on threads
    /// for as long as this process does.
    pub fn serve(self, pid: i32, wait: std::time::Duration) -> std::io::Result<()> {
        let result = self.accept_and_start(pid, wait);
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
        result
    }

    fn accept_and_start(&self, pid: i32, wait: std::time::Duration) -> std::io::Result<()> {
        use std::io::Write as _;
        self.listener.set_nonblocking(true)?;
        let deadline = std::time::Instant::now() + wait;
        let mut stream = loop {
            match self.listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err(std::io::Error::other("the cant never connected"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        };
        stream.set_nonblocking(false)?;
        let peer = rustix::net::sockopt::socket_peercred(&stream)?;
        if peer.pid.as_raw_nonzero().get() != pid {
            return Err(std::io::Error::other(format!(
                "a process other than the cant ({}) connected",
                peer.pid.as_raw_nonzero()
            )));
        }
        let listener = cant_launch::netns::recv_listener(&stream)?
            .ok_or_else(|| std::io::Error::other("the cant sent no listener"))?;
        let cant = self.cant.clone();
        let log: cant_proxy::Log = std::sync::Arc::new(move |d: &cant_proxy::Decision| {
            if let Some(line) = refusal_line(&cant, d) {
                eprintln!("cant: {line}");
            }
        });
        cant_proxy::Proxy::new(self.rules.clone(), log).serve(listener);
        stream.write_all(&[READY])
    }
}

/// The child's side: connects to the supervisor at `path`, enters the namespace, sends the
/// listener and waits for ready. Returns the proxy's port. Must run before this process starts
/// any thread.
#[cfg(target_os = "linux")]
pub fn join(path: &Path) -> std::io::Result<u16> {
    use std::io::Read as _;
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    let listener = cant_launch::netns::enter_with_listener()
        .map_err(|f| std::io::Error::other(format!("entering the network namespace: {f}")))?;
    let port = listener.local_addr()?.port();
    cant_launch::netns::send_listener(&stream, &listener)?;
    drop(listener);
    let mut ready = [0u8; 1];
    stream.read_exact(&mut ready)?;
    if ready[0] != READY {
        return Err(std::io::Error::other(
            "the supervisor didn't start the proxy",
        ));
    }
    Ok(port)
}

/// Not Linux: no namespaces.
#[cfg(not(target_os = "linux"))]
pub fn join(_path: &Path) -> std::io::Result<u16> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "network namespaces need Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_said_in_cants_voice() {
        use cant_proxy::Decision;
        let refused = Decision::Refused {
            status: 403,
            target: "other.com:443".into(),
            reason: "not in the allow list".into(),
            ms: 0,
        };
        assert_eq!(
            refusal_line("gh", &refused).as_deref(),
            Some(
                "gh may not reach other.com:443 (not in its allow list; to allow it: cant run \
                 --allow-host other.com ...)"
            )
        );
        let bad = Decision::Refused {
            status: 405,
            target: String::new(),
            reason: "not CONNECT: GET http://x/".into(),
            ms: 0,
        };
        assert_eq!(
            refusal_line("gh", &bad).as_deref(),
            Some("gh: the proxy refused a request (not CONNECT: GET http://x/)")
        );
        let ok = Decision::Allowed {
            target: "api.github.com:443".into(),
            via: "ip=1.2.3.4".into(),
            ms: 1,
        };
        assert_eq!(refusal_line("gh", &ok), None);
    }

    #[test]
    fn the_users_proxy_is_chained_when_it_is_http() {
        let os = |s: &str| std::ffi::OsString::from(s);
        assert_eq!(upstream_from(None, None), (None, None));
        let (up, note) = upstream_from(Some(&os("http://corp:3128")), Some(&os("http://other:1")));
        assert_eq!(up.expect("chained").host, "corp", "HTTPS_PROXY first");
        assert!(note.is_none());
        let (up, _) = upstream_from(None, Some(&os("http://lower:8080")));
        assert_eq!(up.expect("lowercase").port, 8080);
        let (up, note) = upstream_from(Some(&os("https://corp:443")), None);
        assert!(up.is_none());
        assert!(
            note.expect("note")
                .contains("not chaining through HTTPS_PROXY=https://corp:443")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_supervisor_refuses_a_stranger_and_cleans_up() {
        let s = Supervisor::new("x", Vec::new(), Vec::new(), false).expect("supervisor");
        let path = s.path().to_path_buf();
        let dir = path.parent().expect("dir").to_path_buf();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dir).expect("dir").permissions().mode() & 0o777,
            0o700
        );
        // This process connects, but the supervisor expects another PID.
        let _c = std::os::unix::net::UnixStream::connect(&path).expect("connect");
        let e = s
            .serve(1, std::time::Duration::from_secs(5))
            .expect_err("stranger");
        assert!(
            e.to_string().contains("a process other than the cant"),
            "{e}"
        );
        assert!(!dir.exists(), "socket and directory removed");
        // Nobody connects: it gives up.
        let s = Supervisor::new("x", Vec::new(), Vec::new(), false).expect("supervisor");
        let e = s
            .serve(1, std::time::Duration::from_millis(50))
            .expect_err("timeout");
        assert!(e.to_string().contains("never connected"), "{e}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_cant_that_cant_enter_sends_no_listener() {
        let s = Supervisor::new("x", Vec::new(), Vec::new(), false).expect("supervisor");
        let path = s.path().to_path_buf();
        let me = i32::try_from(std::process::id()).expect("pid");
        let served = std::thread::spawn(move || s.serve(me, std::time::Duration::from_secs(10)));
        // This process has several threads, so entering fails after connecting.
        let e = join(&path).expect_err("threads");
        assert!(
            e.to_string()
                .contains("entering the network namespace: unshare"),
            "{e}"
        );
        let e = served.join().expect("thread").expect_err("no listener");
        assert!(e.to_string().contains("sent no listener"), "{e}");
    }
}
