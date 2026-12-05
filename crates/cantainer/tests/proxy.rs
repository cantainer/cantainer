//! `cant proxy`: the allow-list proxy as a plain HTTPS proxy (Phase 6.3). Nothing here needs
//! the network: refusals happen before any connection, and loopback is refused by the real
//! deny table.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const CANT: &str = env!("CARGO_BIN_EXE_cant");

/// Starts `cant proxy ARGS`; returns the child and the address it listens on.
fn start(args: &[&str]) -> (Child, String) {
    let mut c = Command::new(CANT);
    c.arg("proxy")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
        c.env("LLVM_PROFILE_FILE", v);
    }
    let mut child = c.spawn().expect("spawn cant proxy");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("address");
    (child, line.trim().to_string())
}

fn status_of(addr: &str, request: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    s.write_all(request.as_bytes()).expect("write");
    let mut line = String::new();
    BufReader::new(s).read_line(&mut line).expect("status");
    line.trim_end().to_string()
}

/// Stops the proxy with SIGTERM (it exits cleanly) and returns what it logged.
fn stop(mut child: Child) -> String {
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let mut err = String::new();
    child
        .stderr
        .take()
        .expect("stderr")
        .read_to_string(&mut err)
        .expect("stderr");
    let status = child.wait().expect("wait");
    assert!(status.success(), "{status:?}: {err}");
    assert!(err.contains("cant proxy: stopped"), "{err}");
    err
}

#[test]
fn cant_proxy_refuses_and_logs() {
    let (child, addr) = start(&["--allow", "localhost:9,api.example.com"]);
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");
    let st = status_of(&addr, "CONNECT other.example.com:443 HTTP/1.1\r\n\r\n");
    assert_eq!(st, "HTTP/1.1 403 Forbidden");
    // Allowed, but it resolves to loopback: refused by the deny table.
    let st = status_of(&addr, "CONNECT localhost:9 HTTP/1.1\r\n\r\n");
    assert_eq!(st, "HTTP/1.1 403 Forbidden");
    let st = status_of(&addr, "GET http://api.example.com/ HTTP/1.1\r\n\r\n");
    assert_eq!(st, "HTTP/1.1 405 Method Not Allowed");
    let log = stop(child);
    assert!(log.contains("advisory only"), "{log}");
    assert!(
        log.contains("deny 403 other.example.com:443 reason=not in the allow list"),
        "{log}"
    );
    assert!(
        log.contains("deny 403 localhost:9 reason=resolves to"),
        "{log}"
    );
}

#[test]
fn cant_proxy_refuses_bad_arguments() {
    for (args, want) in [
        (
            &["--allow", "a.com", "--listen", "0.0.0.0:0"][..],
            "won't listen on 0.0.0.0:0",
        ),
        (&["--allow", "*.co.uk"][..], "--allow `*.co.uk`"),
        (
            &["--allow", "a.com", "--upstream", "https://p:1"][..],
            "must be an http://, socks5:// or socks5h:// proxy",
        ),
    ] {
        let mut c = Command::new(CANT);
        c.arg("proxy").args(args);
        if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
            c.env("LLVM_PROFILE_FILE", v);
        }
        let o = c.output().expect("run");
        assert!(!o.status.success(), "{args:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains(want), "{args:?}: {err}");
    }
}
