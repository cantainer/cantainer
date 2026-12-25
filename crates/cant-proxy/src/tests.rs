//! The proxy against local servers: a fake resolver maps names to them, and the deny check
//! lets loopback through (the real one refuses it, tested last).

use super::*;
use std::io::BufRead;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

type Lines = Arc<Mutex<Vec<String>>>;

fn log() -> (Log, Lines) {
    let lines: Lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    (
        Arc::new(move |d: &Decision| l.lock().expect("log").push(d.to_string())),
        lines,
    )
}

/// A connect limit for tests that use [`closed_port`]: Linux refuses a connection to it at
/// once, macOS lets it wait until the limit.
const QUICK: Duration = Duration::from_millis(500);

/// A loopback port that refuses connections, reserved while the returned socket lives: bound
/// but never listening. (Binding a listener and dropping it frees the port, and a test running
/// in parallel may take it before it is used.)
fn quick() -> Limits {
    Limits {
        connect: QUICK,
        ..Limits::default()
    }
}

fn closed_port() -> (rustix::fd::OwnedFd, SocketAddr) {
    use rustix::net::{AddressFamily, SocketType, bind, getsockname, socket};
    let fd = socket(AddressFamily::INET, SocketType::STREAM, None).expect("socket");
    let any: SocketAddr = "127.0.0.1:0".parse().expect("addr");
    bind(&fd, &any).expect("bind");
    let addr = SocketAddr::try_from(getsockname(&fd).expect("getsockname")).expect("inet");
    (fd, addr)
}

/// An echo server; returns its address.
fn echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut r = c.try_clone().expect("clone");
                let mut w = c;
                let _ = std::io::copy(&mut r, &mut w);
            });
        }
    });
    addr
}

fn rules(allow: &[&str]) -> Rules {
    Rules {
        allow: allow
            .iter()
            .map(|e| HostPort::parse(e).expect("entry"))
            .collect(),
        ..Rules::default()
    }
}

/// Every name resolves to `to`; counts lookups.
fn resolver(to: Vec<SocketAddr>, count: Arc<AtomicUsize>) -> Resolve {
    Arc::new(move |_, port| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(to
            .iter()
            .map(|a| SocketAddr::new(a.ip(), if a.port() == 0 { port } else { a.port() }))
            .collect())
    })
}

fn loopback_ok() -> Deny {
    Arc::new(|ip: IpAddr| {
        if ip.is_loopback() {
            None
        } else {
            deny::denied(ip, &[])
        }
    })
}

fn start(p: Proxy) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    p.serve(l);
    addr
}

/// Sends `request` and returns the connection and the status line.
fn ask(proxy: SocketAddr, request: &[u8]) -> (TcpStream, String) {
    let mut s = TcpStream::connect(proxy).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(request).expect("write");
    // Byte by byte: what follows the response head belongs to the tunnel.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).expect("response") == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let status = head.lines().next().unwrap_or("").to_string();
    (s, status)
}

fn connect_line(target: &str) -> Vec<u8> {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").into_bytes()
}

fn wait_for(lines: &Lines, needle: &str) -> String {
    for _ in 0..200 {
        if let Some(l) = lines
            .lock()
            .expect("log")
            .iter()
            .find(|l| l.contains(needle))
        {
            return l.clone();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "no log line with {needle:?}: {:?}",
        lines.lock().expect("log")
    );
}

#[test]
fn an_allowed_name_is_tunnelled_both_ways() {
    let server = echo();
    let (log, lines) = log();
    let n = Arc::new(AtomicUsize::new(0));
    let p = Proxy::for_test(
        rules(&["api.example.com"]),
        log,
        resolver(vec![server], Arc::clone(&n)),
        loopback_ok(),
    );
    let proxy = start(p);
    // The client's first bytes arrive together with the request head.
    let mut req = connect_line("api.example.com:443");
    req.extend_from_slice(b"early;");
    let (mut s, status) = ask(proxy, &req);
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    s.write_all(b"hello").expect("write");
    let mut buf = [0u8; 11];
    s.read_exact(&mut buf).expect("echo");
    assert_eq!(&buf, b"early;hello");
    s.shutdown(Shutdown::Write).expect("half-close");
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).expect("eof");
    assert!(
        wait_for(&lines, "allow CONNECT")
            .contains(&format!("api.example.com:443 ip={}", server.ip()))
    );
    let close = wait_for(&lines, "close api.example.com:443");
    assert!(close.contains("up=11 down=11"), "{close}");
    assert_eq!(n.load(Ordering::SeqCst), 1, "resolved once");
}

#[test]
fn refusals_come_before_any_lookup() {
    let (log, lines) = log();
    let n = Arc::new(AtomicUsize::new(0));
    let p = Proxy::for_test(
        rules(&["api.example.com", "*.ok.example:8443"]),
        log,
        resolver(vec![echo()], Arc::clone(&n)),
        loopback_ok(),
    );
    let proxy = start(p);
    for (req, want) in [
        (
            connect_line("other.example.com:443"),
            "HTTP/1.1 403 Forbidden",
        ),
        (connect_line("api.example.com:80"), "HTTP/1.1 403 Forbidden"),
        (connect_line("ok.example:8443"), "HTTP/1.1 403 Forbidden"),
        (connect_line("127.0.0.1:443"), "HTTP/1.1 403 Forbidden"),
        (connect_line("127.1:443"), "HTTP/1.1 400 Bad Request"),
        (
            connect_line("api.example.com.:443"),
            "HTTP/1.1 400 Bad Request",
        ),
        (
            b"GET http://api.example.com/ HTTP/1.1\r\n\r\n".to_vec(),
            "HTTP/1.1 405 Method Not Allowed",
        ),
    ] {
        assert_eq!(
            ask(proxy, &req).1,
            want,
            "{}",
            String::from_utf8_lossy(&req)
        );
    }
    assert_eq!(n.load(Ordering::SeqCst), 0, "no name was looked up");
    let deny = wait_for(&lines, "deny 403 other.example.com:443");
    assert!(deny.contains("reason=not in the allow list"), "{deny}");
    wait_for(&lines, "reason=not CONNECT: GET http://api.example.com/");
    // A wildcard allows names below it.
    assert!(
        ask(proxy, &connect_line("a.ok.example:8443"))
            .1
            .contains("200")
    );
}

#[test]
fn a_name_with_any_special_address_is_refused() {
    let (log, lines) = log();
    let n = Arc::new(AtomicUsize::new(0));
    let ok: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let private: SocketAddr = "10.0.0.1:1".parse().expect("addr");
    let p = Proxy::for_test(
        rules(&["a.example.com"]),
        log,
        resolver(vec![ok, private], n),
        loopback_ok(),
    );
    let proxy = start(p);
    assert_eq!(
        ask(proxy, &connect_line("a.example.com:443")).1,
        "HTTP/1.1 403 Forbidden"
    );
    let l = wait_for(&lines, "deny 403 a.example.com:443");
    assert!(l.contains("resolves to 10.0.0.1: private network"), "{l}");
}

#[test]
fn lookups_and_connections_that_fail() {
    let (log, lines) = log();
    let failing: Resolve = Arc::new(|_, _| Err(std::io::Error::other("no such host")));
    let empty: Resolve = Arc::new(|_, _| Ok(Vec::new()));
    let slow: Resolve = Arc::new(|_, _| {
        std::thread::sleep(Duration::from_millis(500));
        Ok(Vec::new())
    });
    // A port nothing listens on.
    let (_reserved, closed) = closed_port();
    let refused = resolver(vec![closed], Arc::new(AtomicUsize::new(0)));
    let mut r = rules(&["a.example.com"]);
    r.limits.dns = Duration::from_millis(100);
    r.limits.connect = QUICK;
    for (resolve, status, why) in [
        (failing, "502", "lookup failed: no such host"),
        (empty, "502", "the name has no address"),
        (slow, "504", "lookup took too long"),
        (refused, "502", "connecting to 127.0.0.1"),
    ] {
        let proxy = start(Proxy::for_test(
            r.clone(),
            Arc::clone(&log),
            resolve,
            loopback_ok(),
        ));
        assert!(
            ask(proxy, &connect_line("a.example.com:443"))
                .1
                .contains(status),
            "{why}"
        );
        wait_for(&lines, why);
    }
}

#[test]
fn heads_that_are_too_big_or_too_slow() {
    let (log, lines) = log();
    let mut r = rules(&["a.example.com"]);
    r.limits.head = Duration::from_millis(100);
    let proxy = start(Proxy::for_test(
        r,
        log,
        resolver(vec![echo()], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    ));
    let big = format!(
        "CONNECT a.example.com:443 HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(9000)
    );
    assert!(ask(proxy, big.as_bytes()).1.contains("431"));
    let (_s, status) = ask(proxy, b"CONNECT a.example.com:443 HTTP/1.1\r\n");
    assert!(status.contains("408"), "{status}");
    wait_for(&lines, "request head took too long");
}

#[test]
fn tunnels_are_limited_and_idle_ones_end() {
    let (log, lines) = log();
    let mut r = rules(&["a.example.com"]);
    r.limits.max_tunnels = 1;
    r.limits.idle = Duration::from_millis(300);
    let proxy = start(Proxy::for_test(
        r,
        log,
        resolver(vec![echo()], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    ));
    let (mut first, status) = ask(proxy, &connect_line("a.example.com:443"));
    assert!(status.contains("200"));
    assert!(
        ask(proxy, &connect_line("a.example.com:443"))
            .1
            .contains("503"),
        "one tunnel at a time"
    );
    wait_for(&lines, "reason=too many tunnels");
    // Left idle, the first tunnel ends, and its slot is free again.
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).expect("closed by the proxy");
    wait_for(&lines, "close a.example.com:443 up=0 down=0");
    assert!(
        ask(proxy, &connect_line("a.example.com:443"))
            .1
            .contains("200")
    );
}

/// A fake upstream proxy: answers `status` to a CONNECT, then echoes; records the request line.
fn upstream(status: &'static str) -> (SocketAddr, Arc<Mutex<Option<String>>>) {
    let seen = Arc::new(Mutex::new(None));
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let s2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let mut r = std::io::BufReader::new(c.try_clone().expect("clone"));
            let mut line = String::new();
            r.read_line(&mut line).expect("line");
            *s2.lock().expect("seen") = Some(line.trim_end().to_string());
            let mut h = String::new();
            while r.read_line(&mut h).expect("header") > 2 {
                h.clear();
            }
            let mut w = c;
            w.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
                .expect("answer");
            if status.starts_with("200") {
                let _ = std::io::copy(&mut r, &mut w);
            }
        }
    });
    (addr, seen)
}

#[test]
fn chaining_through_an_upstream_proxy() {
    let (log, lines) = log();
    let (up, seen) = upstream("200 OK");
    let mut r = rules(&["api.example.com"]);
    r.upstream = Some(Upstream {
        kind: Kind::Http,
        host: up.ip().to_string(),
        port: up.port(),
        auth: None,
    });
    // The upstream resolves: no lookup here.
    let n = Arc::new(AtomicUsize::new(0));
    let proxy = start(Proxy::for_test(
        r.clone(),
        Arc::clone(&log),
        resolver(vec![], Arc::clone(&n)),
        loopback_ok(),
    ));
    let (mut s, status) = ask(proxy, &connect_line("api.example.com:443"));
    assert!(status.contains("200"), "{status}");
    s.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).expect("echo");
    assert_eq!(&buf, b"ping");
    assert_eq!(
        seen.lock().expect("seen").as_deref(),
        Some("CONNECT api.example.com:443 HTTP/1.1")
    );
    assert!(
        wait_for(&lines, "allow CONNECT api.example.com:443").contains(&format!("via http://{up}"))
    );
    assert_eq!(n.load(Ordering::SeqCst), 0);
    // The allow list still applies first, and the upstream's refusal is ours.
    assert!(
        ask(proxy, &connect_line("other.example.com:443"))
            .1
            .contains("403")
    );
    let (up407, _) = upstream("407 Proxy Authentication Required");
    r.upstream = Some(Upstream {
        kind: Kind::Http,
        host: up407.ip().to_string(),
        port: up407.port(),
        auth: None,
    });
    let proxy = start(Proxy::for_test(
        r.clone(),
        Arc::clone(&log),
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    ));
    assert!(
        ask(proxy, &connect_line("api.example.com:443"))
            .1
            .contains("502")
    );
    wait_for(&lines, "upstream answered 407");
    let (_reserved, closed) = closed_port();
    r.limits.connect = QUICK;
    r.upstream = Some(Upstream {
        kind: Kind::Http,
        host: closed.ip().to_string(),
        port: closed.port(),
        auth: None,
    });
    let proxy = start(Proxy::for_test(
        r.clone(),
        Arc::clone(&log),
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    ));
    assert!(
        ask(proxy, &connect_line("api.example.com:443"))
            .1
            .contains("502")
    );
    wait_for(&lines, "upstream unreachable");
    r.upstream = Some(Upstream {
        kind: Kind::Http,
        host: "nonexistent.invalid".into(),
        port: 3128,
        auth: None,
    });
    let proxy = start(Proxy::for_test(
        r,
        log,
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    ));
    assert!(
        ask(proxy, &connect_line("api.example.com:443"))
            .1
            .contains("502")
    );
    wait_for(&lines, "upstream lookup failed");
}

#[test]
fn a_proxy_describes_its_rules() {
    let (log, _) = log();
    let p = Proxy::new(rules(&["a.example.com"]), log);
    let d = format!("{p:?}");
    assert!(
        d.contains("a.example.com") && d.contains("active: 0"),
        "{d}"
    );
}

#[test]
fn an_upstream_that_closes_without_answering() {
    let (log, lines) = log();
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let up = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            drop(c);
        }
    });
    let mut r = rules(&["api.example.com"]);
    r.upstream = Some(Upstream {
        kind: Kind::Http,
        host: up.ip().to_string(),
        port: up.port(),
        auth: None,
    });
    let proxy = start(Proxy::for_test(
        r,
        log,
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    ));
    assert!(
        ask(proxy, &connect_line("api.example.com:443"))
            .1
            .contains("502")
    );
    // Closed or reset, depending on timing: either way no answer, a 502.
    wait_for(&lines, "deny 502 api.example.com:443 reason=upstream: ");
}

#[test]
fn copying_stops_when_the_other_side_fails() {
    struct Full;
    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(copy(&mut &b"data"[..], &mut Full), 0);
    assert_eq!(copy(&mut &b"data"[..], &mut Vec::new()), 4);
    assert!(Full.flush().is_ok());
}

#[test]
fn the_real_proxy_refuses_this_machine() {
    // `localhost` resolves to loopback, which the real deny table refuses: nothing here needs
    // the network.
    let (log, lines) = log();
    let server = echo();
    let proxy = start(Proxy::new(
        rules(&[&format!("localhost:{}", server.port())]),
        log,
    ));
    assert!(
        ask(
            proxy,
            &connect_line(&format!("localhost:{}", server.port()))
        )
        .1
        .contains("403")
    );
    // `::1` or 127.0.0.1: refused as loopback, or as an address of this machine.
    wait_for(
        &lines,
        &format!("deny 403 localhost:{} reason=resolves to", server.port()),
    );
}

/// A deny check that puts every address in one class.
fn all(class: deny::Class) -> Deny {
    Arc::new(move |_| {
        Some(deny::Denial {
            class,
            why: "test class",
        })
    })
}

fn user_rules(user: &[&str], loopback: bool) -> Rules {
    Rules {
        user: user
            .iter()
            .map(|u| UserHost::parse(u).expect("user host"))
            .collect(),
        loopback,
        ..rules(&["listed.example.com"])
    }
}

#[test]
fn hosts_the_user_named_may_be_private_and_loopback_only_when_asked() {
    use deny::Class::{Loopback, Other, Own, Private};
    let server = echo();
    let status = |rules: Rules, deny: Deny, target: &str| {
        let (log, _) = log();
        let n = Arc::new(AtomicUsize::new(0));
        let proxy = start(Proxy::for_test(rules, log, resolver(vec![server], n), deny));
        ask(proxy, &connect_line(target)).1
    };
    let ok = "HTTP/1.1 200 Connection Established";
    let no = "HTTP/1.1 403 Forbidden";
    let user = || user_rules(&["grafana.corp.com"], false);
    // Private: the user's host yes, the manifest's no.
    assert_eq!(status(user(), all(Private), "grafana.corp.com:443"), ok);
    assert_eq!(status(user(), all(Private), "listed.example.com:443"), no);
    // Loopback and this machine's addresses: only with the flag.
    for class in [Loopback, Own] {
        assert_eq!(status(user(), all(class), "grafana.corp.com:443"), no);
        assert_eq!(
            status(
                user_rules(&["grafana.corp.com"], true),
                all(class),
                "grafana.corp.com:443"
            ),
            ok
        );
    }
    // Link-local (cloud metadata) and the rest: never.
    assert_eq!(
        status(
            user_rules(&["grafana.corp.com"], true),
            all(Other),
            "grafana.corp.com:443"
        ),
        no
    );
    // Not named at all: refused as before.
    assert_eq!(status(user(), all(Private), "other.corp.com:443"), no);
}

#[test]
fn an_ip_the_user_named_is_dialled_without_a_lookup() {
    let server = echo();
    let target = format!("127.0.0.1:{}", server.port());
    let (first, lines) = log();
    let n = Arc::new(AtomicUsize::new(0));
    let p = Proxy::for_test(
        user_rules(&[&target], true),
        first,
        resolver(vec![], Arc::clone(&n)),
        all(deny::Class::Loopback),
    );
    let proxy = start(p);
    let (mut s, status) = ask(proxy, &connect_line(&target));
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    s.write_all(b"hi").expect("write");
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).expect("echo");
    assert_eq!(&buf, b"hi");
    assert_eq!(n.load(Ordering::SeqCst), 0, "no lookup for an IP");
    // Another port of that IP, or the IP without the flag, is refused; the reason says why.
    let other = format!("127.0.0.1:{}", server.port().wrapping_add(1).max(1));
    assert_eq!(
        ask(proxy, &connect_line(&other)).1,
        "HTTP/1.1 403 Forbidden"
    );
    let (log2, lines2) = log();
    let p = Proxy::for_test(
        user_rules(&[&target], false),
        log2,
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        all(deny::Class::Loopback),
    );
    let proxy = start(p);
    assert_eq!(
        ask(proxy, &connect_line(&target)).1,
        "HTTP/1.1 403 Forbidden"
    );
    let l = wait_for(&lines2, "deny 403");
    assert!(
        l.contains("reason=127.0.0.1: test class; cant run --allow-loopback allows it"),
        "{l}"
    );
    drop(lines);
}

#[test]
fn loopback_ports_are_forwarded_to_the_first_target_that_accepts() {
    let target = echo();
    // A closed port first: the forwarder moves on to the next target.
    let (_reserved, closed) = closed_port();
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = l.local_addr().expect("addr");
    forward(l, vec![closed, target], quick());
    let mut c = TcpStream::connect(at).expect("connect");
    c.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    c.read_exact(&mut buf).expect("echo");
    assert_eq!(&buf, b"ping");

    // No target accepts: the connection is closed.
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = l.local_addr().expect("addr");
    forward(l, vec![closed], quick());
    let mut c = TcpStream::connect(at).expect("connect");
    assert_eq!(c.read(&mut buf).unwrap_or(0), 0);

    // Over the tunnel limit: closed at once.
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = l.local_addr().expect("addr");
    let limits = Limits {
        max_tunnels: 0,
        ..Limits::default()
    };
    forward(l, vec![target], limits);
    let mut c = TcpStream::connect(at).expect("connect");
    let _ = c.write_all(b"x");
    assert_eq!(c.read(&mut buf).unwrap_or(0), 0);
}

#[test]
fn hosts_in_no_proxy_skip_the_upstream() {
    let (log, lines) = log();
    let target = echo();
    let (up, seen) = upstream("200 OK");
    let mut r = rules(&["direct.example.com", "api.example.com"]);
    r.upstream = Some(Upstream::parse(&format!("http://{up}")).expect("up"));
    r.no_upstream = NoProxy::parse("direct.example.com");
    let n = Arc::new(AtomicUsize::new(0));
    let proxy = start(Proxy::for_test(
        r,
        log,
        resolver(vec![target], Arc::clone(&n)),
        loopback_ok(),
    ));
    // Listed in NO_PROXY: looked up and dialled here, with every check.
    let (_s, status) = ask(proxy, &connect_line("direct.example.com:443"));
    assert!(status.contains("200"), "{status}");
    assert!(wait_for(&lines, "allow CONNECT direct.example.com:443").contains("ip=127.0.0.1"));
    assert_eq!(n.load(Ordering::SeqCst), 1);
    assert!(
        seen.lock().expect("seen").is_none(),
        "the upstream saw nothing"
    );
    // Not listed: through the upstream.
    let (_s, status) = ask(proxy, &connect_line("api.example.com:443"));
    assert!(status.contains("200"), "{status}");
    assert!(wait_for(&lines, "allow CONNECT api.example.com:443").contains("via http://"));
}

/// An endpoint for `target` on a fresh loopback port; returns its address.
fn endpoint(p: Proxy, target: &str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    p.serve_endpoint(l, UserHost::parse(target).expect("target"));
    addr
}

/// Whether the endpoint closed the connection without a byte.
fn closed_at_once(addr: SocketAddr) -> bool {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let mut buf = [0u8; 1];
    matches!(s.read(&mut buf), Ok(0) | Err(_))
}

#[test]
fn an_endpoint_tunnels_a_plain_connection_under_the_same_rules() {
    let server = echo();
    let (log, lines) = log();
    let n = Arc::new(AtomicUsize::new(0));
    let p = Proxy::for_test(
        rules(&["db.example.com:5432"]),
        log,
        resolver(vec![server], Arc::clone(&n)),
        loopback_ok(),
    );
    // No CONNECT: the program speaks its own protocol from the first byte.
    let mut s = TcpStream::connect(endpoint(p.clone(), "db.example.com:5432")).expect("connect");
    s.write_all(b"ping").expect("write");
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).expect("echo");
    assert_eq!(&buf, b"ping");
    s.shutdown(Shutdown::Write).expect("half-close");
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).expect("eof");
    let l = wait_for(&lines, "allow TCP db.example.com:5432");
    assert!(l.contains(&format!("ip={}", server.ip())), "{l}");
    assert!(wait_for(&lines, "close db.example.com:5432").contains("up=4 down=4"));
    assert_eq!(n.load(Ordering::SeqCst), 1, "resolved once");

    // A target the rules don't allow (an endpoint is only made for allowed ones, but the
    // rules decide) is closed, never looked up.
    assert!(closed_at_once(endpoint(
        p.clone(),
        "other.example.com:5432"
    )));
    let l = wait_for(&lines, "deny 403 other.example.com:5432");
    assert!(l.contains("reason=not in the allow list"), "{l}");
    assert!(closed_at_once(endpoint(p, "[::1]:5")));
    wait_for(&lines, "deny 403 [::1]:5 reason=not in the allow list");
    assert_eq!(n.load(Ordering::SeqCst), 1, "no lookup for refused targets");
}

#[test]
fn an_endpoint_refuses_what_a_connect_would() {
    let (log, lines) = log();
    let private: SocketAddr = "10.0.0.1:1".parse().expect("addr");
    let p = Proxy::for_test(
        rules(&["db.example.com:5432"]),
        log.clone(),
        resolver(vec![private], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    );
    assert!(closed_at_once(endpoint(p, "db.example.com:5432")));
    let l = wait_for(&lines, "deny 403 db.example.com:5432");
    assert!(l.contains("resolves to 10.0.0.1: private network"), "{l}");

    // A user's IP host, and the tunnel limit.
    let server = echo();
    let target = format!("{}:{}", server.ip(), server.port());
    let user = Rules {
        user: vec![UserHost::parse(&target).expect("host")],
        loopback: true,
        ..Rules::default()
    };
    let p = Proxy::for_test(
        user.clone(),
        log.clone(),
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    );
    let mut s = TcpStream::connect(endpoint(p, &target)).expect("connect");
    s.write_all(b"x").expect("write");
    let mut buf = [0u8; 1];
    s.read_exact(&mut buf).expect("echo");
    wait_for(&lines, &format!("allow TCP {target} ip=127.0.0.1"));
    let full = Proxy::for_test(
        Rules {
            limits: Limits {
                max_tunnels: 0,
                ..quick()
            },
            ..user
        },
        log,
        resolver(vec![], Arc::new(AtomicUsize::new(0))),
        loopback_ok(),
    );
    assert!(closed_at_once(endpoint(full, &target)));
    wait_for(
        &lines,
        &format!("deny 503 {target} reason=too many tunnels"),
    );
}
