//! Running an allowlisted cant behind the proxy (Phase 6.4; design/NETWORK-ALLOWLIST.md §8).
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

use std::path::{Path, PathBuf};

use cant_manifest::net::HostPort;

/// Names the supervisor's socket, or is [`UNAVAILABLE`].
pub const NETNS_ENV: &str = "CANT_NETNS";

/// macOS: the port of the proxy the supervisor runs on this machine's loopback, the only one
/// the cant's Seatbelt profile allows (no namespace, no socket to join).
#[cfg_attr(
    not(target_os = "macos"),
    expect(dead_code, reason = "Linux joins a namespace instead")
)]
pub const PROXY_PORT_ENV: &str = "CANT_PROXY_PORT";

/// [`NETNS_ENV`] when the namespace can't be made here.
pub const UNAVAILABLE: &str = "unavailable";

/// The ready byte the supervisor sends once the proxy runs.
#[cfg(target_os = "linux")]
const READY: u8 = b'R';

/// What a refused connection looks like on stderr, in cant's voice. Other decisions are
/// silent.
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    expect(dead_code, reason = "Linux and macOS supervise")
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

/// The user's own proxy to chain through: `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY` or
/// `all_proxy`, the first one set (`http://`, `socks5://` or `socks5h://`, with or without a
/// login), and their `NO_PROXY` (or `no_proxy`), whose hosts are dialled directly. A value that
/// can't be used is reported (without its password) and not used. `get` reads a variable.
pub fn upstream_from(
    get: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> (
    Option<cant_proxy::Upstream>,
    cant_proxy::NoProxy,
    Option<String>,
) {
    let no_proxy = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|n| get(n))
        .map(|v| cant_proxy::NoProxy::parse(&v.to_string_lossy()))
        .unwrap_or_default();
    let Some((name, raw)) = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .find_map(|n| get(n).filter(|v| !v.is_empty()).map(|v| (*n, v)))
    else {
        return (None, no_proxy, None);
    };
    let raw = raw.to_string_lossy();
    match cant_proxy::Upstream::parse(&raw) {
        Ok(up) => (Some(up), no_proxy, None),
        Err(e) => (
            None,
            no_proxy,
            Some(format!(
                "not chaining through {name}={}: {e}",
                cant_proxy::redact(&raw)
            )),
        ),
    }
}

/// The loopback ports bound inside the namespace: those of the loopback hosts the user added
/// (Go's `net/http` never sends loopback to a proxy). With `--allow-loopback` they forward to
/// this machine's loopback; without it they refuse with a hint.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
fn forward_ports(rules: &cant_proxy::Rules) -> Vec<u16> {
    let mut ports: Vec<u16> = rules
        .user
        .iter()
        .filter(|u| u.names_loopback())
        .map(|u| u.port)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Where a forwarded `port` goes on this machine: the loopback addresses the user named for it
/// (`localhost` means both 127.0.0.1 and ::1).
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
fn forward_targets(rules: &cant_proxy::Rules, port: u16) -> Vec<std::net::SocketAddr> {
    use cant_manifest::net::UserTarget;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let mut out = Vec::new();
    for u in rules
        .user
        .iter()
        .filter(|u| u.port == port && u.names_loopback())
    {
        let ips = match &u.host {
            UserTarget::Ip(ip) => vec![*ip],
            UserTarget::Name(_) => vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
        };
        for ip in ips {
            let a = SocketAddr::new(ip, port);
            if !out.contains(&a) {
                out.push(a);
            }
        }
    }
    out
}

/// How many names may have a TCP endpoint: each takes an address of its own on the cant's
/// loopback (127.0.0.2 upward), and an allow list longer than this is unusual.
pub const MAX_ENDPOINT_NAMES: usize = 64;

/// A TCP endpoint (design/NETWORK-ALLOWLIST.md §12): inside the cant's network namespace, an
/// address on its loopback that its hosts file gives `name`, and a listener there on `port`
/// whose connections the supervisor tunnels to `name:port` under the proxy's rules, for
/// programs that don't use a proxy (database drivers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub addr: std::net::Ipv4Addr,
    pub port: u16,
    pub name: String,
}

/// Every exact name the rules allow, with each of its ports: the allow list's names (not its
/// wildcards) and the names the user added, except loopback ones (forwarded to this machine
/// instead, [`forward_ports`]). Names in order, each its own address from 127.0.0.2; the
/// user's IP addresses get none (the namespace has no route to them).
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
pub fn endpoints(rules: &cant_proxy::Rules) -> Result<Vec<Endpoint>, String> {
    use cant_manifest::net::{HostPattern, UserTarget};
    let mut names: std::collections::BTreeMap<&str, std::collections::BTreeSet<u16>> =
        std::collections::BTreeMap::new();
    for e in &rules.allow {
        if let HostPattern::Exact(n) = &e.host {
            names.entry(n).or_default().insert(e.port);
        }
    }
    for u in rules.user.iter().filter(|u| !u.names_loopback()) {
        if let UserTarget::Name(n) = &u.host {
            names.entry(n).or_default().insert(u.port);
        }
    }
    if names.len() > MAX_ENDPOINT_NAMES {
        return Err(format!(
            "{} host names are allowed; at most {MAX_ENDPOINT_NAMES} can have a TCP endpoint",
            names.len()
        ));
    }
    let mut out = Vec::new();
    for (i, (name, ports)) in names.into_iter().enumerate() {
        let addr = std::net::Ipv4Addr::new(127, 0, 0, 2 + i as u8);
        for port in ports {
            out.push(Endpoint {
                addr,
                port,
                name: name.to_string(),
            });
        }
    }
    Ok(out)
}

/// The line the supervisor sends the child, comma-separated: each loopback port to forward
/// (`PORT`), then each endpoint (`ADDR:PORT=NAME`; names never hold `,`, `=` or `:`).
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
fn ports_line(ports: &[u16], endpoints: &[Endpoint]) -> String {
    let p: Vec<String> = ports
        .iter()
        .map(ToString::to_string)
        .chain(
            endpoints
                .iter()
                .map(|e| format!("{}:{}={}", e.addr, e.port, e.name)),
        )
        .collect();
    format!("{}\n", p.join(","))
}

/// Reads [`ports_line`] back (without its newline): the ports and the endpoints.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
fn parse_ports(line: &str) -> std::io::Result<(Vec<u16>, Vec<Endpoint>)> {
    let bad = |what: &str| std::io::Error::other(format!("bad entry from the supervisor: {what}"));
    let port = |p: &str| p.parse::<u16>().ok().filter(|p| *p > 0);
    let (mut ports, mut endpoints) = (Vec::new(), Vec::new());
    if line.is_empty() {
        return Ok((ports, endpoints));
    }
    for item in line.split(',') {
        match item.split_once('=') {
            None => ports.push(port(item).ok_or_else(|| bad(item))?),
            Some((at, name)) => {
                let (addr, p) = at.split_once(':').ok_or_else(|| bad(item))?;
                let addr: std::net::Ipv4Addr = addr.parse().map_err(|_| bad(item))?;
                let name = cant_manifest::net::canonical_name(name).map_err(|_| bad(item))?;
                endpoints.push(Endpoint {
                    addr,
                    port: port(p).ok_or_else(|| bad(item))?,
                    name: name.to_string(),
                });
            }
        }
    }
    Ok((ports, endpoints))
}

/// The cant's hosts file: `localhost`, then each endpoint's name at its address, then the
/// lines of this machine's file (`original`) that name none of them, so this machine's own
/// name still resolves.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
pub fn hosts_file(endpoints: &[Endpoint], original: &str) -> String {
    let mut out = String::from(
        "# cant: this cant's own hosts file; each allowed name is a TCP endpoint on its loopback\n\
         127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n",
    );
    let mut named: Vec<&str> = Vec::new();
    for e in endpoints {
        if !named.contains(&e.name.as_str()) {
            out.push_str(&format!("{} {}\n", e.addr, e.name));
            named.push(&e.name);
        }
    }
    for line in original.lines() {
        let fields = line.split('#').next().unwrap_or_default();
        let names = fields.split_whitespace().skip(1);
        let mut names = names.peekable();
        if names.peek().is_none() || names.any(|n| named.iter().any(|e| e.eq_ignore_ascii_case(n)))
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Without `--allow-loopback`: closes each connection to a loopback host the user added and
/// says how to allow it.
#[cfg(target_os = "linux")]
fn refuse_loopback(listener: std::net::TcpListener, cant: String, port: u16) {
    std::thread::spawn(move || {
        for c in listener.incoming().flatten() {
            drop(c);
            eprintln!("cant: {}", loopback_refusal(&cant, port));
        }
    });
}

/// The line for a refused loopback connection.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
fn loopback_refusal(cant: &str, port: u16) -> String {
    format!(
        "{cant} may not reach localhost:{port} (this machine's loopback; cant run \
         --allow-loopback allows it)"
    )
}

/// A child that exited without reading the port list resets the socket (Linux reports
/// unread data as `ECONNRESET` or `EPIPE`): that is the same as sending nothing.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux supervises")
)]
fn gone_is_none<T>(r: std::io::Result<Option<T>>) -> std::io::Result<Option<T>> {
    match r {
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(None)
        }
        other => other,
    }
}

/// The rules the proxy enforces: the allow list, the hosts the user added, whether loopback
/// may be reached, and the user's own proxy to chain through (a note if it can't be used).
fn proxy_rules(
    allow: Vec<HostPort>,
    user: Vec<cant_manifest::net::UserHost>,
    loopback: bool,
) -> cant_proxy::Rules {
    let (upstream, no_upstream, note) = upstream_from(|n| std::env::var_os(n));
    if let Some(note) = note {
        eprintln!("cant: {note}");
    }
    cant_proxy::Rules {
        allow,
        user,
        loopback,
        upstream,
        no_upstream,
        ..cant_proxy::Rules::default()
    }
}

/// macOS: starts the proxy for `cant` on this machine's loopback (a port of its own) and
/// returns that port. It runs on threads for as long as this process does; refusals are
/// printed in cant's voice, and with `lint_log` every decision is logged there for `cant lint`.
#[cfg_attr(
    not(any(target_os = "macos", test)),
    expect(dead_code, reason = "Linux runs the proxy inside the namespace")
)]
pub fn start_proxy(
    cant: &str,
    allow: Vec<HostPort>,
    user: Vec<cant_manifest::net::UserHost>,
    loopback: bool,
    lint_log: Option<PathBuf>,
) -> std::io::Result<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let cant = cant.to_string();
    let log: cant_proxy::Log = std::sync::Arc::new(move |d: &cant_proxy::Decision| {
        if let Some(line) = refusal_line(&cant, d) {
            eprintln!("cant: {line}");
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let (Some(path), Some(line)) = (&lint_log, crate::lint::host_line(d)) {
            append_line(path, &line);
        }
    });
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = lint_log;
    cant_proxy::Proxy::new(proxy_rules(allow, user, loopback), log).serve(listener);
    Ok(port)
}

/// Linux, a nested cant (design/NETWORK-ALLOWLIST.md §7): serves `cant`'s narrower allow
/// list on `listener` (a port its enclosing cant reserved), chained through the enclosing
/// cant's proxy at `127.0.0.1:upstream`, which alone resolves names and dials. Runs on threads
/// for as long as this process does; refusals are printed in cant's voice.
#[cfg_attr(
    not(any(target_os = "linux", test)),
    expect(dead_code, reason = "only Linux nests proxies")
)]
pub fn serve_chained(
    cant: &str,
    listener: std::net::TcpListener,
    allow: Vec<HostPort>,
    user: Vec<cant_manifest::net::UserHost>,
    loopback: bool,
    upstream: u16,
) -> std::io::Result<()> {
    let up = cant_proxy::Upstream::parse(&format!("http://127.0.0.1:{upstream}"))
        .map_err(std::io::Error::other)?;
    let rules = cant_proxy::Rules {
        allow,
        user,
        loopback,
        upstream: Some(up),
        // Everything goes through the enclosing proxy: there is no other way out.
        no_upstream: cant_proxy::NoProxy::default(),
        ..cant_proxy::Rules::default()
    };
    let cant = cant.to_string();
    let log: cant_proxy::Log = std::sync::Arc::new(move |d: &cant_proxy::Decision| {
        // What the enclosing proxy refused, it has said itself.
        if let cant_proxy::Decision::Refused { reason, .. } = d
            && reason.starts_with("upstream answered")
        {
            return;
        }
        if let Some(line) = refusal_line(&cant, d) {
            eprintln!("cant: {line}");
        }
    });
    cant_proxy::Proxy::new(rules, log).serve(listener);
    Ok(())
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
    /// `cant lint`'s log of the proxy's decisions (one JSON line each).
    lint_log: Option<PathBuf>,
}

/// Appends `line` to the file at `path` (created if missing); a failure only loses the line.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn append_line(path: &Path, line: &str) {
    use std::io::Write as _;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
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
        Ok(Supervisor {
            dir,
            path,
            listener,
            rules: proxy_rules(allow, user, loopback),
            cant: cant.to_string(),
            lint_log: None,
        })
    }

    /// Also log each decision to `path`, for `cant lint`.
    pub fn log_to(&mut self, path: PathBuf) {
        self.lint_log = Some(path);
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
        // The loopback ports to forward; the child binds them inside the namespace and sends
        // them after the proxy's listener, then an end marker.
        let forwards = forward_ports(&self.rules);
        let endpoints = endpoints(&self.rules).map_err(std::io::Error::other)?;
        // A child that failed to enter has closed the socket: the receive below says so.
        let _ = stream.write_all(ports_line(&forwards, &endpoints).as_bytes());
        let listener = gone_is_none(cant_launch::netns::recv_listener(&stream))?
            .ok_or_else(|| std::io::Error::other("the cant sent no listener"))?;
        let mut forwarders = Vec::new();
        while let Some(l) = gone_is_none(cant_launch::netns::recv_listener(&stream))? {
            forwarders.push(l);
        }
        let cant = self.cant.clone();
        let lint_log = self.lint_log.clone();
        let log: cant_proxy::Log = std::sync::Arc::new(move |d: &cant_proxy::Decision| {
            if let Some(line) = refusal_line(&cant, d) {
                eprintln!("cant: {line}");
            }
            if let (Some(path), Some(line)) = (&lint_log, crate::lint::host_line(d)) {
                append_line(path, &line);
            }
        });
        let proxy = cant_proxy::Proxy::new(self.rules.clone(), log);
        proxy.clone().serve(listener);
        for l in forwarders {
            let at = l.local_addr()?;
            let port = at.port();
            // Forwarded ports are on 127.0.0.1 and ::1; an endpoint has an address of its own.
            let forwarded = at.ip() == std::net::Ipv4Addr::LOCALHOST
                || at.ip() == std::net::Ipv6Addr::LOCALHOST;
            if !forwarded {
                let e = endpoints
                    .iter()
                    .find(|e| std::net::SocketAddr::from((e.addr, e.port)) == at)
                    .ok_or_else(|| {
                        std::io::Error::other(format!(
                            "the cant sent a listener on {at}, which is no endpoint"
                        ))
                    })?;
                let target = cant_manifest::net::UserHost {
                    host: cant_manifest::net::UserTarget::Name(e.name.clone()),
                    port: e.port,
                };
                proxy.clone().serve_endpoint(l, target);
                continue;
            }
            if !forwards.contains(&port) {
                return Err(std::io::Error::other(format!(
                    "the cant sent a listener on port {port}, which isn't forwarded"
                )));
            }
            if self.rules.loopback {
                cant_proxy::forward(l, forward_targets(&self.rules, port), self.rules.limits);
            } else {
                refuse_loopback(l, self.cant.clone(), port);
            }
        }
        stream.write_all(&[READY])
    }
}

/// How many levels of nested cants may each narrow the allow list with a proxy of their own
/// (design/NETWORK-ALLOWLIST.md §7): the loopback ports [`join`] reserves for them.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux nests proxies")
)]
pub const NEST_DEPTH: usize = 8;

/// What [`join`] set up inside the namespace.
#[derive(Debug, Default)]
pub struct Joined {
    /// The filtering proxy's port.
    pub proxy_port: u16,
    /// [`NEST_DEPTH`] free loopback ports, reserved for the proxies of cants nested in this one.
    pub nest_ports: Vec<u16>,
    /// The TCP endpoints listening (their names go in the cant's hosts file).
    pub endpoints: Vec<Endpoint>,
}

/// The child's side: connects to the supervisor at `path`, enters the namespace, sends the
/// listener (then the forwarded ports' and the endpoints' listeners) and waits for ready.
/// Must run before this process starts any thread.
#[cfg(target_os = "linux")]
pub fn join(path: &Path) -> std::io::Result<Joined> {
    use std::io::Read as _;
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    let listener = cant_launch::netns::enter_with_listener()
        .map_err(|f| std::io::Error::other(format!("entering the network namespace: {f}")))?;
    let port = listener.local_addr()?.port();
    cant_launch::netns::send_listener(&stream, &listener)?;
    drop(listener);
    // The loopback ports to forward: bound here, inside the namespace, on 127.0.0.1 and ::1
    // (where the kernel has IPv6), and handed to the supervisor.
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while stream.read(&mut byte)? == 1 && byte[0] != b'\n' {
        line.push(byte[0]);
    }
    let (ports, endpoints) = parse_ports(&String::from_utf8_lossy(&line))?;
    for p in ports {
        let v4 = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p))?;
        cant_launch::netns::send_listener(&stream, &v4)?;
        if let Ok(v6) = std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, p)) {
            cant_launch::netns::send_listener(&stream, &v6)?;
        }
    }
    // Each endpoint on its own address: the namespace's `lo` answers for all of 127/8.
    for e in &endpoints {
        let l = std::net::TcpListener::bind((e.addr, e.port))?;
        cant_launch::netns::send_listener(&stream, &l)?;
    }
    cant_launch::netns::send_end(&stream)?;
    let mut ready = [0u8; 1];
    stream.read_exact(&mut ready)?;
    if ready[0] != READY {
        return Err(std::io::Error::other(
            "the supervisor didn't start the proxy",
        ));
    }
    Ok(Joined {
        proxy_port: port,
        nest_ports: reserve_ports(NEST_DEPTH)?,
        endpoints,
    })
}

/// `n` distinct free loopback ports: bound together (so they differ), then released. In a
/// fresh namespace nothing else runs, so they stay free until a nested cant binds one; one
/// that the program took first makes that nested cant refuse, never run unnarrowed.
#[cfg_attr(
    all(not(target_os = "linux"), not(test)),
    expect(dead_code, reason = "only Linux nests proxies")
)]
fn reserve_ports(n: usize) -> std::io::Result<Vec<u16>> {
    let held = (0..n)
        .map(|_| std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)))
        .collect::<std::io::Result<Vec<_>>>()?;
    held.iter().map(|l| Ok(l.local_addr()?.port())).collect()
}

/// Not Linux: no namespaces.
#[cfg(not(target_os = "linux"))]
pub fn join(_path: &Path) -> std::io::Result<Joined> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "network namespaces need Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nesting_ports_are_distinct_and_free() {
        let ports = reserve_ports(NEST_DEPTH).expect("ports");
        assert_eq!(ports.len(), NEST_DEPTH);
        let mut sorted = ports.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), NEST_DEPTH, "{ports:?}");
        // Released: each can be bound again.
        for p in ports {
            assert!(p != 0);
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, p)).expect("free");
        }
    }

    /// A nested cant's proxy: its own list, and every tunnel through the enclosing proxy.
    #[test]
    fn a_nested_proxy_chains_through_the_enclosing_one() {
        use std::io::{BufRead as _, BufReader, Read as _, Write as _};
        // The enclosing proxy, faked: records what it's asked for, opens every tunnel and
        // echoes through it.
        let upstream = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("up");
        let up_port = upstream.local_addr().expect("addr").port();
        let (tx, asked) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for c in upstream.incoming().flatten() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut r = BufReader::new(c.try_clone().expect("clone"));
                    let mut first = String::new();
                    r.read_line(&mut first).expect("line");
                    loop {
                        let mut l = String::new();
                        if r.read_line(&mut l).expect("head") <= 2 {
                            break;
                        }
                    }
                    let _ = tx.send(first.trim_end().to_string());
                    let mut c = c;
                    c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .expect("200");
                    let mut buf = [0u8; 4];
                    if r.read_exact(&mut buf).is_ok() {
                        let _ = c.write_all(&buf);
                    }
                });
            }
        });
        let own = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("own");
        let own_port = own.local_addr().expect("addr").port();
        let allow = vec![HostPort::parse("a.com").expect("entry")];
        serve_chained("c", own, allow, Vec::new(), false, up_port).expect("serve");
        let ask = |target: &str| {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", own_port)).expect("connect");
            write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").expect("ask");
            let mut r = BufReader::new(s.try_clone().expect("clone"));
            let mut status = String::new();
            r.read_line(&mut status).expect("status");
            (s, r, status)
        };
        let (mut s, mut r, status) = ask("a.com:443");
        assert!(status.contains(" 200 "), "{status}");
        let mut rest = String::new();
        r.read_line(&mut rest).expect("blank");
        s.write_all(b"ping").expect("ping");
        let mut back = [0u8; 4];
        r.read_exact(&mut back).expect("echo");
        assert_eq!(&back, b"ping");
        assert_eq!(asked.recv().expect("asked"), "CONNECT a.com:443 HTTP/1.1");
        // Not in its list: refused here, the enclosing proxy never asked.
        let (_s, _r, status) = ask("b.com:443");
        assert!(status.contains(" 403 "), "{status}");
        assert!(
            asked
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err()
        );
        // And the variable the `cant` started again reads.
        assert_eq!(crate::nest::SERVED_ENV, "CANT_NEST_SERVED");
    }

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
    fn the_users_proxy_is_chained_http_or_socks() {
        let env = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |n: &str| {
                vars.iter()
                    .find(|(k, _)| k == n)
                    .map(|(_, v)| std::ffi::OsString::from(v))
            }
        };
        let (up, no, note) = upstream_from(env(&[]));
        assert!(up.is_none() && no.is_empty() && note.is_none());
        let (up, _, note) = upstream_from(env(&[
            ("HTTPS_PROXY", "http://corp:3128"),
            ("https_proxy", "http://other:1"),
            ("ALL_PROXY", "socks5h://s:1080"),
        ]));
        assert_eq!(up.expect("chained").host, "corp", "HTTPS_PROXY first");
        assert!(note.is_none());
        let (up, _, _) = upstream_from(env(&[("https_proxy", "http://lower:8080")]));
        assert_eq!(up.expect("lowercase").port, 8080);
        // ALL_PROXY when no HTTPS_PROXY is set (an empty one doesn't count).
        let (up, no, _) = upstream_from(env(&[
            ("HTTPS_PROXY", ""),
            ("all_proxy", "socks5h://u:pw@socks.corp"),
            ("no_proxy", "*.corp,10.0.0.0/8"),
        ]));
        let up = up.expect("socks");
        assert_eq!(up.to_string(), "socks5h://socks.corp:1080");
        assert!(!no.is_empty());
        let (up, _, note) = upstream_from(env(&[("HTTPS_PROXY", "https://u:secret@corp:443")]));
        assert!(up.is_none());
        let note = note.expect("note");
        assert!(
            note.contains("not chaining through HTTPS_PROXY=https://u:***@corp:443")
                && !note.contains("secret"),
            "{note}"
        );
    }

    #[test]
    fn loopback_hosts_are_forwarded_or_refused() {
        let u = |h: &str| cant_manifest::net::UserHost::parse(h).expect("host");
        let mut rules = cant_proxy::Rules {
            user: vec![
                u("localhost:3000"),
                u("127.0.0.1:3000"),
                u("[::1]:9090"),
                u("10.0.0.5:6443"),
            ],
            ..cant_proxy::Rules::default()
        };
        assert_eq!(forward_ports(&rules), [3000, 9090]);
        assert_eq!(
            loopback_refusal("grafana", 3000),
            "grafana may not reach localhost:3000 (this machine's loopback; cant run \
             --allow-loopback allows it)"
        );
        rules.loopback = true;
        assert_eq!(forward_ports(&rules), [3000, 9090]);
        let a = |s: &str| s.parse::<std::net::SocketAddr>().expect("addr");
        assert_eq!(
            forward_targets(&rules, 3000),
            [a("127.0.0.1:3000"), a("[::1]:3000")]
        );
        assert_eq!(forward_targets(&rules, 9090), [a("[::1]:9090")]);
        assert!(forward_targets(&rules, 6443).is_empty(), "not loopback");
        assert_eq!(ports_line(&[3000, 9090], &[]), "3000,9090\n");
        assert_eq!(ports_line(&[], &[]), "\n");
        assert_eq!(parse_ports("3000,9090").expect("ports").0, [3000, 9090]);
        let (p, e) = parse_ports("").expect("none");
        assert!(p.is_empty() && e.is_empty());
        for bad in [
            "0",
            "x",
            "3000,",
            "70000",
            "127.0.0.2=db.example.com",
            "127.0.0.2:0=db.example.com",
            "db:5432=db.example.com",
            "127.0.0.2:5432=Not A Name",
        ] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
        use std::io::{Error, ErrorKind};
        for kind in [ErrorKind::ConnectionReset, ErrorKind::BrokenPipe] {
            assert!(matches!(
                gone_is_none::<u8>(Err(Error::from(kind))),
                Ok(None)
            ));
        }
        assert!(gone_is_none::<u8>(Err(Error::other("x"))).is_err());
        assert!(matches!(gone_is_none(Ok(Some(1))), Ok(Some(1))));
    }

    /// Each exact name the rules allow gets an address of its own, with each of its ports;
    /// wildcards, loopback hosts and IP addresses get none.
    #[test]
    fn allowed_names_get_endpoints_and_a_hosts_file() {
        use cant_manifest::net::UserHost;
        let rules = cant_proxy::Rules {
            allow: [
                "api.example.com",
                "*.wild.example.com",
                "db.example.com:5432",
            ]
            .iter()
            .map(|e| HostPort::parse(e).expect("entry"))
            .collect(),
            user: [
                "db.example.com:5433",
                "api.example.com",
                "localhost:3000",
                "10.0.0.5:6443",
                "cache.example.com:6379",
            ]
            .iter()
            .map(|h| UserHost::parse(h).expect("host"))
            .collect(),
            ..cant_proxy::Rules::default()
        };
        let e = endpoints(&rules).expect("endpoints");
        let shown: Vec<String> = e
            .iter()
            .map(|e| format!("{}:{}={}", e.addr, e.port, e.name))
            .collect();
        assert_eq!(
            shown,
            [
                "127.0.0.2:443=api.example.com",
                "127.0.0.3:6379=cache.example.com",
                "127.0.0.4:5432=db.example.com",
                "127.0.0.4:5433=db.example.com",
            ]
        );
        let line = ports_line(&[3000], &e);
        assert_eq!(line, format!("3000,{}\n", shown.join(",")));
        let (ports, back) = parse_ports(line.trim_end()).expect("back");
        assert_eq!((ports, back), (vec![3000], e.clone()));

        // The hosts file: localhost, the endpoints, then this machine's lines naming none.
        let original = "127.0.0.1 localhost\n127.0.1.1 thishost.lan thishost\n\
                        # a comment\n\n10.9.9.9 db.example.com # stale\n203.0.113.5 API.example.com\n";
        let text = hosts_file(&e, original);
        assert_eq!(
            text.lines()
                .filter(|l| !l.starts_with('#'))
                .collect::<Vec<_>>(),
            [
                "127.0.0.1 localhost",
                "::1 localhost ip6-localhost ip6-loopback",
                "127.0.0.2 api.example.com",
                "127.0.0.3 cache.example.com",
                "127.0.0.4 db.example.com",
                "127.0.0.1 localhost",
                "127.0.1.1 thishost.lan thishost",
            ]
        );

        // Past the limit, refused.
        let many = cant_proxy::Rules {
            allow: (0..=MAX_ENDPOINT_NAMES)
                .map(|i| HostPort::parse(&format!("h{i}.example.com")).expect("entry"))
                .collect(),
            ..cant_proxy::Rules::default()
        };
        let err = endpoints(&many).expect_err("too many");
        assert!(err.contains("at most 64 can have a TCP endpoint"), "{err}");
    }

    /// Held by each test that makes a [`Supervisor`]. Their directories are named after this
    /// process, so a name one test has just freed could be another's before the first has
    /// checked that it's gone.
    #[cfg(target_os = "linux")]
    fn supervisors_in_turn() -> std::sync::MutexGuard<'static, ()> {
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        TURN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_supervisor_refuses_a_stranger_and_cleans_up() {
        let _turn = supervisors_in_turn();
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

    /// A child that sends a listener the supervisor didn't ask for (not an endpoint's address,
    /// or a port it doesn't forward) is refused: nothing it chose is served.
    #[cfg(target_os = "linux")]
    #[test]
    fn listeners_the_supervisor_didnt_ask_for_are_refused() {
        let _turn = supervisors_in_turn();
        use cant_manifest::net::UserHost;
        use std::io::Read as _;
        let me = i32::try_from(std::process::id()).expect("pid");
        let user = vec![
            UserHost::parse("db.example.com:5432").expect("host"),
            UserHost::parse("localhost:3000").expect("host"),
        ];
        for (stray, why) in [
            ("127.0.0.9:0", "which is no endpoint"),
            ("127.0.0.1:0", "which isn't forwarded"),
        ] {
            let s = Supervisor::new("x", Vec::new(), user.clone(), true).expect("supervisor");
            let path = s.path().to_path_buf();
            let served =
                std::thread::spawn(move || s.serve(me, std::time::Duration::from_secs(10)));
            // The child's side by hand, in this process: read the line, send the proxy's
            // listener and a stray one.
            let mut c = std::os::unix::net::UnixStream::connect(&path).expect("connect");
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            while c.read(&mut byte).expect("read") == 1 && byte[0] != b'\n' {
                line.push(byte[0]);
            }
            assert_eq!(
                String::from_utf8_lossy(&line),
                "3000,127.0.0.2:5432=db.example.com"
            );
            let proxy = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            cant_launch::netns::send_listener(&c, &proxy).expect("send");
            let l = std::net::TcpListener::bind(stray).expect("bind");
            cant_launch::netns::send_listener(&c, &l).expect("send");
            cant_launch::netns::send_end(&c).expect("end");
            let e = served.join().expect("thread").expect_err(stray);
            assert!(e.to_string().contains(why), "{stray}: {e}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_cant_that_cant_enter_sends_no_listener() {
        let _turn = supervisors_in_turn();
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

    #[test]
    fn a_proxy_on_this_machines_loopback_allows_only_its_list() {
        use std::io::{Read as _, Write as _};
        let allow = vec![HostPort::parse("example.com").expect("entry")];
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("hosts.jsonl");
        let port =
            start_proxy("web", allow, Vec::new(), false, Some(log.clone())).expect("started");
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .expect("timeout");
        s.write_all(b"CONNECT other.invalid:443 HTTP/1.1\r\nHost: other.invalid:443\r\n\r\n")
            .expect("write");
        let mut head = [0u8; 12];
        s.read_exact(&mut head).expect("answer");
        assert_eq!(&head, b"HTTP/1.1 403");
        // `cant lint`'s log has the decision.
        let logged = crate::lint::read_hosts(&std::fs::read_to_string(&log).expect("logged"));
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(
            !logged[0].allowed && logged[0].target == "other.invalid:443",
            "{logged:?}"
        );
    }
}
