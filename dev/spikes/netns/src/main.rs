//! Phase 6.1 spike (design/NETWORK-ALLOWLIST.md §8): run a program in a new user + network
//! namespace whose only exit is a filtering HTTP CONNECT proxy outside it. The listener is
//! created *inside* the namespace and handed out over SCM_RIGHTS, so the proxy accepts in the
//! namespace and dials from the host's.
//!
//! Throwaway measurement code, never shipped: the real proxy is Phase 6.3. No fork: the
//! namespace child is this program re-executed (`__child`), single-threaded, as
//! `unshare(CLONE_NEWUSER)` requires.
//!
//!   netns-spike probe [--repeat N]
//!   netns-spike run --allow HOST[:PORT],... [--log FILE] -- CMD [ARGS...]
//!   netns-spike churn N [--parallel P]
//!   netns-spike abstract

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, ExitCode};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let rest = args.get(2..).unwrap_or_default();
    let result = match args.get(1).map(String::as_str) {
        Some("probe") => probe(rest),
        Some("run") => run(rest),
        Some("churn") => churn(rest),
        Some("abstract") => abstract_sockets(),
        Some("__probe") => probe_child(),
        Some("__child") => child(rest),
        Some("__churn") => churn_child(rest),
        Some("__abstract") => abstract_child(rest),
        _ => Err(
            "usage: netns-spike probe [--repeat N] | run --allow HOSTS [--log FILE] -- CMD... \
             | churn N [--parallel P] | abstract"
                .to_string(),
        ),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("netns-spike: {e}");
            ExitCode::from(2)
        }
    }
}

// ---- entering the namespace -------------------------------------------------------------------

/// One timed step of entering the namespace.
struct Step {
    name: &'static str,
    micros: u128,
}

/// Enters a new user + network namespace, maps this user to itself, brings `lo` up and binds a
/// listener on 127.0.0.1:0 inside. Must run in a single-threaded process. On failure, the steps
/// that succeeded, the one that failed and its error.
fn enter_namespace() -> Result<(Vec<Step>, TcpListener), (Vec<Step>, &'static str, io::Error)> {
    let mut steps = Vec::new();
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    macro_rules! step {
        ($name:expr, $e:expr) => {{
            let t = Instant::now();
            match $e {
                Ok(v) => {
                    steps.push(Step {
                        name: $name,
                        micros: t.elapsed().as_micros(),
                    });
                    v
                }
                Err(e) => return Err((steps, $name, e)),
            }
        }};
    }
    use rustix::thread::UnshareFlags;
    // SAFETY: called only in this program's re-executed children (`__probe`, `__child`,
    // `__churn`, `__abstract`), before they start any thread.
    step!(
        "unshare(USER|NET)",
        unsafe { rustix::thread::unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNET) }
            .map_err(io::Error::from)
    );
    step!(
        "setgroups deny",
        std::fs::write("/proc/self/setgroups", "deny")
    );
    step!(
        "uid_map",
        std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))
    );
    step!(
        "gid_map",
        std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))
    );
    step!("lo up", lo_up());
    let listener = step!("bind 127.0.0.1:0", TcpListener::bind("127.0.0.1:0"));
    Ok((steps, listener))
}

/// Sets IFF_UP on `lo` (the one ioctl rustix doesn't wrap).
fn lo_up() -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketType};
    let s = rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    // SAFETY: ifreq is plain old data; zeroed is a valid value. The ioctls get a pointer to a
    // live, correctly sized ifreq and a socket we own.
    unsafe {
        let mut req: libc::ifreq = std::mem::zeroed();
        for (i, b) in b"lo".iter().enumerate() {
            req.ifr_name[i] = *b as libc::c_char;
        }
        if libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        req.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS as _, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn errno(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => format!("{e} (errno {n})"),
        None => e.to_string(),
    }
}

// ---- probe ------------------------------------------------------------------------------------

fn read_trim(path: &str) -> String {
    match std::fs::read_to_string(path) {
        Ok(s) => s.trim().to_string(),
        Err(e) => format!("unreadable: {}", errno(&e)),
    }
}

fn probe(args: &[String]) -> Result<ExitCode, String> {
    let repeat: usize = match args {
        [flag, n] if flag == "--repeat" => n.parse().map_err(|_| "--repeat N")?,
        [] => 1,
        _ => return Err("probe [--repeat N]".into()),
    };
    println!("kernel: {}", read_trim("/proc/sys/kernel/osrelease"));
    println!("os: {}", os_name());
    println!(
        "apparmor label: {}",
        read_trim("/proc/self/attr/apparmor/current")
    );
    for k in [
        "kernel/apparmor_restrict_unprivileged_userns",
        "kernel/apparmor_restrict_unprivileged_unconfined",
        "kernel/unprivileged_userns_clone",
        "user/max_user_namespaces",
    ] {
        println!(
            "sysctl {}: {}",
            k.replace('/', "."),
            read_trim(&format!("/proc/sys/{k}"))
        );
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut per_step: Vec<(String, Vec<u128>)> = Vec::new();
    let mut ok = true;
    for i in 0..repeat {
        let out = Command::new(&exe)
            .arg("__probe")
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("step ") {
                let (name, us) = rest.rsplit_once(' ').unwrap_or((rest, "0"));
                let us: u128 = us.trim_end_matches("us").parse().unwrap_or(0);
                match per_step.iter_mut().find(|(n, _)| n == name) {
                    Some((_, v)) => v.push(us),
                    None => per_step.push((name.to_string(), vec![us])),
                }
            } else if i == 0 || !out.status.success() {
                println!("{line}");
            }
        }
        if !out.status.success() {
            ok = false;
            break;
        }
    }
    for (name, mut v) in per_step {
        v.sort_unstable();
        println!(
            "step {name}: p50 {}us p95 {}us (n={})",
            pct(&v, 50),
            pct(&v, 95),
            v.len()
        );
    }
    println!("namespace: {}", if ok { "usable" } else { "NOT usable" });
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn os_name() -> String {
    read_trim("/etc/os-release")
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_default()
}

fn pct(sorted: &[u128], p: usize) -> u128 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[(sorted.len() - 1) * p / 100]
}

fn probe_child() -> Result<ExitCode, String> {
    match enter_namespace() {
        Ok((steps, _)) => {
            for s in steps {
                println!("step {} {}us", s.name, s.micros);
            }
            Ok(ExitCode::SUCCESS)
        }
        Err((steps, failed, e)) => {
            for s in steps {
                println!("step {} {}us", s.name, s.micros);
            }
            println!("FAILED at {failed}: {}", errno(&e));
            Ok(ExitCode::from(1))
        }
    }
}

// ---- run: the namespace child and the proxy ---------------------------------------------------

/// Spawns this program as `__child FD CMD...` with one end of a socketpair at FD, receives the
/// listener created inside the namespace, and sends the ready byte.
fn spawn_child(extra: &[String]) -> Result<(std::process::Child, TcpListener), String> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let (ours, theirs) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| format!("socketpair: {e}"))?;
    // The child's end must survive exec.
    rustix::io::fcntl_setfd(&theirs, rustix::io::FdFlags::empty())
        .map_err(|e| format!("fcntl: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let child = Command::new(exe)
        .arg("__child")
        .arg(theirs.as_raw_fd().to_string())
        .args(extra)
        .spawn()
        .map_err(|e| format!("spawn: {e}"))?;
    drop(theirs);
    let listener = recv_fd(&ours)?;
    let mut sock = UnixStream::from(ours);
    sock.write_all(b"R").map_err(|e| format!("ready: {e}"))?;
    Ok((child, TcpListener::from(listener)))
}

fn recv_fd(sock: &OwnedFd) -> Result<OwnedFd, String> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
    use std::mem::MaybeUninit;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0u8; 1];
    let r = rustix::net::recvmsg(
        sock,
        &mut [io::IoSliceMut::new(&mut byte)],
        &mut cmsg,
        RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|e| format!("recvmsg: {e}"))?;
    if r.bytes == 0 {
        return Err("the child failed to enter the namespace (see its output)".into());
    }
    for m in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(mut fds) = m
            && let Some(fd) = fds.next()
        {
            return Ok(fd);
        }
    }
    Err("no descriptor received".into())
}

fn send_fd(sock: &OwnedFd, fd: &impl AsFd) -> io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    use std::mem::MaybeUninit;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut cmsg = SendAncillaryBuffer::new(&mut space);
    let fds = [fd.as_fd()];
    cmsg.push(SendAncillaryMessage::ScmRights(&fds));
    rustix::net::sendmsg(
        sock,
        &[io::IoSlice::new(b"L")],
        &mut cmsg,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// `__child FD CMD...`: enter the namespace, hand the listener out, wait for the ready byte, set
/// the proxy environment and exec CMD.
fn child(args: &[String]) -> Result<ExitCode, String> {
    let [fd, cmd @ ..] = args else {
        return Err("__child FD CMD...".into());
    };
    let raw: i32 = fd.parse().map_err(|_| "bad fd")?;
    // SAFETY: the parent passed this descriptor to us and nothing else in this process owns it.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    let (_, listener) = match enter_namespace() {
        Ok(v) => v,
        Err((_, failed, e)) => {
            eprintln!(
                "netns-spike: entering the namespace failed at {failed}: {}",
                errno(&e)
            );
            return Ok(ExitCode::from(125));
        }
    };
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    send_fd(&sock, &listener).map_err(|e| format!("sendmsg: {e}"))?;
    drop(listener);
    let mut ready = [0u8; 1];
    let mut s = UnixStream::from(sock);
    s.read_exact(&mut ready)
        .map_err(|e| format!("ready: {e}"))?;
    drop(s);
    if cmd.is_empty() {
        return Ok(ExitCode::SUCCESS); // churn: entering and handing out is all
    }
    let proxy = format!("http://127.0.0.1:{port}");
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..]);
    for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        c.env(k, &proxy);
    }
    for k in ["NO_PROXY", "no_proxy"] {
        c.env(k, "localhost,127.0.0.1,::1");
    }
    if std::env::var_os("SPIKE_NO_NODE_PROXY").is_none() {
        c.env("NODE_USE_ENV_PROXY", "1");
    }
    use std::os::unix::process::CommandExt;
    let e = c.exec();
    Err(format!("exec {}: {e}", cmd[0]))
}

struct Policy {
    allow: Vec<(String, u16)>,
    log: Mutex<Box<dyn Write + Send>>,
}

impl Policy {
    fn allows(&self, host: &str, port: u16) -> bool {
        self.allow.iter().any(|(pat, p)| {
            *p == port
                && match pat.strip_prefix("*.") {
                    Some(suffix) => host.ends_with(&format!(".{suffix}")),
                    None => host == pat,
                }
        })
    }

    fn log(&self, line: String) {
        if let Ok(mut w) = self.log.lock() {
            let _ = writeln!(w, "{line}");
            let _ = w.flush();
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let mut allow = Vec::new();
    let mut log_path = None;
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--allow", Some(v)) => {
                for h in v.split(',').filter(|h| !h.is_empty()) {
                    let (host, port) = match h.rsplit_once(':') {
                        Some((h, p)) => (h, p.parse().map_err(|_| format!("bad port in {h}"))?),
                        None => (h, 443),
                    };
                    allow.push((host.to_ascii_lowercase(), port));
                }
                i += 2;
            }
            ("--log", Some(v)) => {
                log_path = Some(v.clone());
                i += 2;
            }
            _ => return Err(format!("unknown option {}", args[i])),
        }
    }
    let cmd = args.get(i + 1..).unwrap_or_default();
    if cmd.is_empty() {
        return Err("run --allow HOSTS [--log FILE] -- CMD...".into());
    }
    let log: Box<dyn Write + Send> = match log_path {
        Some(p) => Box::new(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&p)
                .map_err(|e| format!("{p}: {e}"))?,
        ),
        None => Box::new(io::stderr()),
    };
    let policy = Arc::new(Policy {
        allow,
        log: Mutex::new(log),
    });
    let (mut proc, listener) = spawn_child(cmd)?;
    let p = Arc::clone(&policy);
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let p = Arc::clone(&p);
            std::thread::spawn(move || handle(conn, &p));
        }
    });
    let status = proc.wait().map_err(|e| e.to_string())?;
    Ok(ExitCode::from(status.code().unwrap_or(128) as u8))
}

/// One client connection: read the request head, allow or refuse, then tunnel.
fn handle(mut client: TcpStream, policy: &Policy) {
    let start = Instant::now();
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(client.try_clone().expect("clone"));
    let mut head = String::new();
    let mut first = String::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if first.is_empty() {
            first = line.trim_end().to_string();
        }
        head.push_str(&line);
        if line == "\r\n" || line == "\n" || head.len() > 8192 {
            break;
        }
    }
    let mut parts = first.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let refuse = |client: &mut TcpStream, code: &str, why: &str| {
        let _ =
            client.write_all(format!("HTTP/1.1 {code}\r\nContent-Length: 0\r\n\r\n").as_bytes());
        policy.log(format!(
            "deny {method} {target} reason={why} ms={}",
            start.elapsed().as_millis()
        ));
    };
    if method != "CONNECT" {
        return refuse(&mut client, "405 Method Not Allowed", "not-connect");
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        return refuse(&mut client, "400 Bad Request", "no-port");
    };
    let host = host.to_ascii_lowercase();
    let Ok(port) = port.parse::<u16>() else {
        return refuse(&mut client, "400 Bad Request", "bad-port");
    };
    if !policy.allows(&host, port) {
        return refuse(&mut client, "403 Forbidden", "not-allowed");
    }
    let addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(a) => a.collect(),
        Err(_) => return refuse(&mut client, "502 Bad Gateway", "dns"),
    };
    if addrs.is_empty() {
        return refuse(&mut client, "502 Bad Gateway", "dns-empty");
    }
    if let Some(bad) = addrs.iter().find(|a| !is_global(a.ip())) {
        return refuse(
            &mut client,
            "403 Forbidden",
            &format!("non-global:{}", bad.ip()),
        );
    }
    let Ok(upstream) = TcpStream::connect_timeout(&addrs[0], Duration::from_secs(10)) else {
        return refuse(&mut client, "502 Bad Gateway", "connect");
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    policy.log(format!(
        "allow CONNECT {host}:{port} ip={} ms={}",
        addrs[0].ip(),
        start.elapsed().as_millis()
    ));
    let _ = client.set_read_timeout(Some(Duration::from_secs(300)));
    // Bytes the client already sent after the head are in `reader`'s buffer.
    let buffered = reader.buffer().to_vec();
    let mut up = upstream.try_clone().expect("clone");
    let mut down_client = client.try_clone().expect("clone");
    let t = std::thread::spawn(move || {
        let mut n = buffered.len() as u64;
        let _ = up.write_all(&buffered);
        n += io::copy(&mut reader.into_inner(), &mut up).unwrap_or(0);
        let _ = up.shutdown(Shutdown::Write);
        n
    });
    let mut upstream_r = upstream;
    let down = io::copy(&mut upstream_r, &mut down_client).unwrap_or(0);
    let _ = down_client.shutdown(Shutdown::Write);
    let upb = t.join().unwrap_or(0);
    policy.log(format!(
        "close {host}:{port} up={upb} down={down} ms={}",
        start.elapsed().as_millis()
    ));
}

/// Not loopback, private, link-local, shared, unspecified, multicast or (IPv6) unique-local;
/// IPv4-mapped IPv6 is judged as IPv4. A small table: the real one is Phase 6.3.
fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 198 && (o[1] & 0xfe) == 18))
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

// ---- churn ------------------------------------------------------------------------------------

fn churn(args: &[String]) -> Result<ExitCode, String> {
    let n: usize = args
        .first()
        .and_then(|a| a.parse().ok())
        .ok_or("churn N [--parallel P]")?;
    let parallel: usize = match args.get(1..) {
        Some([f, p]) if f == "--parallel" => p.parse().map_err(|_| "--parallel P")?,
        _ => 1,
    };
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let started = Instant::now();
    let threads: Vec<_> = (0..parallel)
        .map(|_| {
            let exe = exe.clone();
            std::thread::spawn(move || {
                let mut times = Vec::new();
                for _ in 0..n / parallel {
                    let t = Instant::now();
                    let st = Command::new(&exe).arg("__churn").status();
                    if !matches!(st, Ok(s) if s.success()) {
                        return Err(format!("iteration failed: {st:?}"));
                    }
                    times.push(t.elapsed().as_micros());
                }
                Ok(times)
            })
        })
        .collect();
    let mut all = Vec::new();
    for t in threads {
        all.extend(t.join().map_err(|_| "thread")??);
    }
    // Baseline: the same spawn without a namespace.
    let mut base = Vec::new();
    for _ in 0..200.min(n) {
        let t = Instant::now();
        let _ = Command::new(&exe).args(["__churn", "--none"]).status();
        base.push(t.elapsed().as_micros());
    }
    let first: Vec<u128> = all.iter().take(all.len() / 10).copied().collect();
    let last: Vec<u128> = all.iter().rev().take(all.len() / 10).copied().collect();
    let mean = |v: &[u128]| v.iter().sum::<u128>() / v.len().max(1) as u128;
    let (fm, lm) = (mean(&first), mean(&last));
    all.sort_unstable();
    base.sort_unstable();
    println!(
        "churn n={} parallel={parallel}: per launch p50 {}us p95 {}us max {}us; without a namespace p50 {}us p95 {}us; first tenth mean {fm}us, last tenth mean {lm}us; total {} ms",
        all.len(),
        pct(&all, 50),
        pct(&all, 95),
        all.last().copied().unwrap_or(0),
        pct(&base, 50),
        pct(&base, 95),
        started.elapsed().as_millis()
    );
    Ok(ExitCode::SUCCESS)
}

/// `__churn`: enter, hand a listener to ourselves (the full handoff), exit. `--none`: baseline.
fn churn_child(args: &[String]) -> Result<ExitCode, String> {
    if args.first().map(String::as_str) == Some("--none") {
        return Ok(ExitCode::SUCCESS);
    }
    let (_, listener) = enter_namespace().map_err(|(_, s, e)| format!("{s}: {}", errno(&e)))?;
    use rustix::net::{AddressFamily, SocketFlags, SocketType};
    let (a, b) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| e.to_string())?;
    send_fd(&a, &listener).map_err(|e| e.to_string())?;
    recv_fd(&b)?;
    Ok(ExitCode::SUCCESS)
}

// ---- abstract Unix sockets --------------------------------------------------------------------

fn abstract_sockets() -> Result<ExitCode, String> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener};
    let name = format!("netns-spike-{}", std::process::id());
    let addr = UnixAddr::from_abstract_name(name.as_bytes()).map_err(|e| e.to_string())?;
    let _listener = UnixListener::bind_addr(&addr).map_err(|e| e.to_string())?;
    let host_side = UnixStream::connect_addr(&addr).is_ok();
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let out = Command::new(exe)
        .args(["__abstract", &name])
        .output()
        .map_err(|e| e.to_string())?;
    println!(
        "abstract socket: host namespace connects: {host_side}; from the new namespace: {}",
        String::from_utf8_lossy(&out.stdout).trim()
    );
    Ok(ExitCode::SUCCESS)
}

fn abstract_child(args: &[String]) -> Result<ExitCode, String> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr as UnixAddr;
    let name = args.first().ok_or("__abstract NAME")?;
    enter_namespace().map_err(|(_, s, e)| format!("{s}: {}", errno(&e)))?;
    let addr = UnixAddr::from_abstract_name(name.as_bytes()).map_err(|e| e.to_string())?;
    match UnixStream::connect_addr(&addr) {
        Ok(_) => println!("connects (abstract sockets are NOT per network namespace)"),
        Err(e) => println!("refused: {} (per network namespace)", errno(&e)),
    }
    Ok(ExitCode::SUCCESS)
}
