//! End-to-end tests of the macOS sandbox (Seatbelt), as `sandbox.rs` is for Linux.
//!
//! Each test builds a throwaway HOME (with a fake `~/.ssh/id_rsa` and a private file) and
//! working directory, runs the real `cant` binary, and checks what macOS allowed. Tests skip,
//! with a message, when `cant check` says cants can't run here.

#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn cant_exe() -> std::ffi::OsString {
    std::env::var_os("CANT_TEST_BIN").unwrap_or_else(|| env!("CARGO_BIN_EXE_cant").into())
}

fn supported() -> bool {
    let out = Command::new(cant_exe())
        .arg("check")
        .output()
        .expect("run cant check");
    if !out.status.success() {
        eprintln!(
            "SKIP: cants can't run here:\n{}",
            String::from_utf8_lossy(&out.stdout)
        );
        return false;
    }
    true
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    work: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        // /var/folders/… is /private/var/folders/…: the paths Seatbelt sees.
        let root = std::fs::canonicalize(tmp.path()).expect("canonicalize");
        let home = root.join("home");
        let work = home.join("proj");
        std::fs::create_dir_all(home.join(".ssh")).expect("mkdir");
        std::fs::create_dir_all(&work).expect("mkdir");
        std::fs::write(home.join(".ssh/id_rsa"), "PRIVATE KEY\n").expect("write");
        std::fs::write(home.join("private.txt"), "not yours\n").expect("write");
        std::fs::write(work.join("notes.txt"), "hello\nworld\n").expect("write");
        Fixture {
            _tmp: tmp,
            root,
            home,
            work,
        }
    }

    fn manifest(&self, name: &str, body: &str) -> PathBuf {
        let path = self.home.join(format!("{name}.toml"));
        let text = format!(
            "manifest_version = 1\nname = \"{name}\"\nversion = \"0.0.0\"\ndescription = \"test\"\n{body}"
        );
        std::fs::write(&path, text).expect("write manifest");
        path
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_of(Path::new(&cant_exe()), args)
    }

    /// `cant` started as `exe`, such as through a symlink.
    fn command_of(&self, exe: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(exe);
        c.args(args)
            .current_dir(&self.work)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C");
        if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
            c.env("LLVM_PROFILE_FILE", v);
        }
        c
    }

    fn cant(&self, args: &[&str]) -> Output {
        self.command(args)
            .stdin(Stdio::null())
            .output()
            .expect("run cant")
    }

    /// A bash cant that may read the working directory and run `cat`, nothing else.
    fn bash(&self) -> String {
        self.manifest(
            "sh-test",
            "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.ro = [\"$CWD\"]\nexec = [\"/bin/cat\"]\n",
        )
        .display()
        .to_string()
    }
}

/// `cant lint` reads macOS's log, which can drop sandbox reports when many sandboxed programs
/// log at once (other tests running in parallel): lint tests take turns.
fn lint_turn() -> std::sync::MutexGuard<'static, ()> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    TURN.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn the_demo_a_secret_is_refused_and_a_named_file_is_read() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let secret = f.home.join(".ssh/id_rsa");
    let o = f.cant(&["run", "cat", secret.to_str().expect("utf-8")]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("can't read ~/.ssh/id_rsa"),
        "{}",
        stderr(&o)
    );
    let o = f.cant(&["run", "cat", "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "hello\nworld\n");
    let o = f.cant(&["run", "head", "-n", "1", "notes.txt"]);
    assert_eq!(stdout(&o), "hello\n", "{}", stderr(&o));
}

#[test]
fn only_what_the_label_grants_is_allowed() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let bash = f.bash();
    let private = f.home.join("private.txt");
    let outside = f.root.join("outside.txt");
    let script = format!(
        "cat notes.txt; \
         cat {p} 2>/dev/null || echo 'read private: refused'; \
         ls {h} >/dev/null 2>&1 || echo 'list home: refused'; \
         echo x > new.txt 2>/dev/null || echo 'write cwd: refused'; \
         echo x > {o} 2>/dev/null || echo 'write outside: refused'; \
         /usr/bin/id >/dev/null 2>&1 || echo 'exec id: refused'; \
         /usr/bin/osascript -e 1 >/dev/null 2>&1 || echo 'osascript: refused'",
        p = private.display(),
        h = f.home.display(),
        o = outside.display()
    );
    let o = f.cant(&["run", &bash, "-c", &script]);
    let out = stdout(&o);
    for line in [
        "hello",
        "read private: refused",
        "list home: refused",
        "write cwd: refused",
        "write outside: refused",
        "exec id: refused",
        "osascript: refused",
    ] {
        assert!(
            out.contains(line),
            "missing {line:?} in:\n{out}\n{}",
            stderr(&o)
        );
    }
    assert!(!out.contains("not yours"), "{out}");
    assert!(!outside.exists() && !f.work.join("new.txt").exists());
}

#[test]
fn grep_reads_the_working_directory() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let o = f.cant(&["run", "grep", "-r", "world", "."]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "./notes.txt:world\n");
}

#[test]
fn a_cant_may_read_its_working_directory_itself_unless_protected() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    // No grant on the working directory: getcwd works and its names can be listed (Node
    // needs getcwd), its files and subdirectories stay closed.
    std::fs::create_dir(f.work.join("sub")).expect("mkdir");
    std::fs::write(f.work.join("sub/inner.txt"), "inner\n").expect("write");
    let probe = f.manifest(
        "cwd-test",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nexec = [\"/bin/pwd\", \"/bin/ls\", \"/bin/cat\"]\n",
    );
    let script = "/bin/pwd; /bin/ls; /bin/cat notes.txt 2>/dev/null || echo 'read file: refused'; \
                  /bin/ls sub 2>/dev/null || echo 'list below: refused'";
    let o = f.cant(&["run", probe.to_str().expect("utf-8"), "-c", script]);
    assert_eq!(
        stdout(&o),
        format!(
            "{}\nnotes.txt\nsub\nread file: refused\nlist below: refused\n",
            f.work.display()
        ),
        "{}",
        stderr(&o)
    );

    // From a protected directory (~/.ssh): not even getcwd.
    let o = f
        .command(&[
            "run",
            probe.to_str().expect("utf-8"),
            "-c",
            "/bin/ls >/dev/null 2>&1 || echo 'list .ssh: refused'",
        ])
        .current_dir(f.home.join(".ssh"))
        .stdin(Stdio::null())
        .output()
        .expect("run cant");
    assert_eq!(stdout(&o), "list .ssh: refused\n", "{}", stderr(&o));
}

#[test]
fn a_granted_path_through_symlinks_works() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    // Homebrew's layout: opt/pkg -> ../cellar/pkg/1.0, the file named through the link.
    std::fs::create_dir_all(f.root.join("cellar/pkg/1.0/lib")).expect("mkdir");
    std::fs::write(f.root.join("cellar/pkg/1.0/lib/data.txt"), "linked\n").expect("write");
    std::fs::write(f.root.join("cellar/pkg/1.0/other.txt"), "beside\n").expect("write");
    std::fs::create_dir(f.root.join("opt")).expect("mkdir");
    std::os::unix::fs::symlink("../cellar/pkg/1.0", f.root.join("opt/pkg")).expect("link");
    let named = f.root.join("opt/pkg/lib/data.txt");
    let cat = f.manifest(
        "link-test",
        &format!(
            "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nexec = [\"/bin/cat\"]\nfs.ro = [\"{}\"]\n",
            named.display()
        ),
    );
    let script = format!(
        "/bin/cat {named}; /bin/cat {other} 2>/dev/null || echo 'beside: refused'",
        named = named.display(),
        other = f.root.join("opt/pkg/other.txt").display()
    );
    let o = f.cant(&["run", cat.to_str().expect("utf-8"), "-c", &script]);
    assert_eq!(stdout(&o), "linked\nbeside: refused\n", "{}", stderr(&o));
}

/// A one-shot HTTP server on loopback.
fn serve_once() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    port
}

#[test]
fn the_network_is_on_or_off() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let port = serve_once();
    let url = format!("http://127.0.0.1:{port}/");
    let o = f.cant(&["run", "curl", "-s", "--max-time", "5", &url]);
    assert!(!o.status.success(), "no network: {}", stdout(&o));
    let o = f.cant(&["run", "curl-net", "-s", "--max-time", "5", &url]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "ok");
}

/// A local HTTP server that answers every connection with `200 OK`; returns its port.
fn answering_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    port
}

/// macOS's curl with an allow list.
fn curl_allow(f: &Fixture, allow: &str) -> String {
    f.manifest(
        "curl-allow",
        &format!(
            "[entrypoint]\npath = \"/usr/bin/curl\"\n[capabilities]\nnetwork = {{ allow = [{allow}] }}\n"
        ),
    )
    .display()
    .to_string()
}

#[test]
fn a_cant_with_an_allow_list_runs_behind_the_proxy() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let host = answering_server();
    let m = curl_allow(&f, &format!("\"localhost:{host}\", \"example.com\""));
    // Around the proxy: the profile allows only the proxy's port. By address, and by name
    // (no name service answers).
    let direct = |url: &str| f.cant(&["run", &m, "-sS", "--max-time", "5", "--noproxy", "*", url]);
    let o = direct(&format!("http://127.0.0.1:{host}/"));
    assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
    let o = direct("http://1.1.1.1/");
    assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
    let o = direct("https://example.com/");
    assert_eq!(
        o.status.code(),
        Some(6),
        "no name resolution: {}",
        stderr(&o)
    );
    // Through the proxy: loopback is refused, and so is a host not in the list.
    let o = f.cant(&[
        "run",
        &m,
        "-sS",
        "--max-time",
        "5",
        "--noproxy",
        "",
        "-p",
        &format!("http://localhost:{host}/"),
    ]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains(&format!(
            "curl-allow may not reach localhost:{host} (resolves to"
        )),
        "{}",
        stderr(&o)
    );
    let o = f.cant(&[
        "run",
        &m,
        "-sS",
        "--max-time",
        "5",
        "https://other.invalid/",
    ]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains(
            "cant: curl-allow may not reach other.invalid:443 (not in its allow list; to allow \
             it: cant run --allow-host other.invalid ...)"
        ),
        "{}",
        stderr(&o)
    );

    // The program sees the proxy in its environment, whatever the user had.
    let e = f.manifest(
        "env-allow",
        "[entrypoint]\npath = \"/usr/bin/env\"\n[capabilities]\nnetwork = { allow = [\"example.com\"] }\n\
         [env]\npass = [\"HTTPS_PROXY\"]\n",
    );
    let o = f
        .command(&["run", e.to_str().expect("utf8")])
        .env("HTTPS_PROXY", "http://corp.invalid:3128")
        .output()
        .expect("run");
    assert!(o.status.success(), "{}", stderr(&o));
    let out = stdout(&o);
    let port = out
        .lines()
        .find_map(|l| l.strip_prefix("HTTPS_PROXY=http://127.0.0.1:"))
        .expect("proxy");
    assert!(port.parse::<u16>().is_ok(), "{out}");
    for var in [
        "https_proxy=",
        "HTTP_PROXY=",
        "http_proxy=",
        "NO_PROXY=localhost,127.0.0.1,::1",
        "NODE_USE_ENV_PROXY=1",
    ] {
        assert!(out.contains(var), "{var}: {out}");
    }
    assert!(
        !out.contains("corp.invalid") && !out.contains("CANT_PROXY_PORT"),
        "{out}"
    );

    // --explain and check say hosts are enforced, and show the rule.
    let out = stdout(&f.cant(&["run", "--explain", &m]));
    for want in [
        format!("network:      only localhost:{host}, example.com:443"),
        "host limits:  enforced here (the Seatbelt profile allows only the filtering proxy's port)"
            .to_string(),
        "(allow network-outbound (remote ip (string-append \"localhost:\" \"PORT\")))".to_string(),
    ] {
        assert!(out.contains(&want), "{want}: {out}");
    }
    assert!(!out.contains("dnssd"), "{out}");
    let out = stdout(&f.cant(&["check"]));
    assert!(
        out.contains("host allow lists (enforced: a filtering proxy is the only way out)"),
        "{out}"
    );
    // User lookups still work (libinfo).
    let id = f.manifest(
        "id-allow",
        "[entrypoint]\npath = \"/usr/bin/id\"\n[capabilities]\nnetwork = { allow = [\"example.com\"] }\n",
    );
    let o = f.cant(&["run", id.to_str().expect("utf8"), "-un"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!stdout(&o).trim().is_empty());
}

#[test]
fn hosts_the_user_adds_and_loopback_on_request() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let server = answering_server();
    let local = format!("localhost:{server}");
    let m = curl_allow(&f, "\"example.com\"");
    let through = |flags: &[&str]| {
        let mut a = vec!["run"];
        a.extend_from_slice(flags);
        let url = format!("http://{local}/");
        a.extend_from_slice(&[&m, "-sS", "--max-time", "5", "-p", &url]);
        f.cant(&a)
    };
    let o = through(&["--allow-host", &local]);
    assert!(!o.status.success(), "loopback needs the flag");
    assert!(
        stderr(&o).contains("; cant run --allow-loopback allows it"),
        "{}",
        stderr(&o)
    );
    let o = through(&["--allow-host", &local, "--allow-loopback"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "ok");
    // A client that never sends loopback to a proxy (Go's net/http): the profile allows the
    // port directly with the flag, and not without it.
    let direct = |flags: &[&str]| {
        let mut a = vec!["run"];
        a.extend_from_slice(flags);
        let url = format!("http://{local}/");
        a.extend_from_slice(&[&m, "-sS", "--max-time", "5", "--noproxy", "*", &url]);
        f.cant(&a)
    };
    let o = direct(&["--allow-host", &local, "--allow-loopback"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "ok");
    let o = direct(&["--allow-host", &local]);
    assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
    let o = f.cant(&[
        "run",
        "--explain",
        "--allow-host",
        &local,
        "--allow-loopback",
        &m,
    ]);
    assert!(
        stdout(&o).contains(&format!(
            "(allow network-outbound (remote ip \"localhost:{server}\"))"
        )),
        "{}",
        stdout(&o)
    );
}

/// A SOCKS5 proxy (no login) that sends every tunnel to the local port `to`, and records the
/// names it was asked for.
fn socks_server(to: u16) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let names = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let names = std::sync::Arc::clone(&names);
            std::thread::spawn(move || {
                let mut b = [0u8; 5];
                if c.read_exact(&mut b[..3]).is_err() || c.write_all(&[5, 0]).is_err() {
                    return;
                }
                if c.read_exact(&mut b).is_err() || b[3] != 3 {
                    return;
                }
                let mut name = vec![0u8; usize::from(b[4]) + 2];
                if c.read_exact(&mut name).is_err() {
                    return;
                }
                name.truncate(name.len() - 2);
                names
                    .lock()
                    .expect("names")
                    .push(String::from_utf8_lossy(&name).into_owned());
                let Ok(server) = std::net::TcpStream::connect(("127.0.0.1", to)) else {
                    return;
                };
                let _ = c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                let (mut r, mut w) = (
                    c.try_clone().expect("clone"),
                    server.try_clone().expect("clone"),
                );
                std::thread::spawn(move || std::io::copy(&mut r, &mut w));
                let (mut r, mut w) = (server, c);
                let _ = std::io::copy(&mut r, &mut w);
            });
        }
    });
    (port, seen)
}

#[test]
fn a_cant_reaches_its_hosts_through_the_users_socks_proxy() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let (socks, seen) = socks_server(answering_server());
    let m = curl_allow(&f, "\"example.com:80\"");
    let run = |url: &str| {
        f.command(&["run", &m, "-sSf", "-p", "--max-time", "5", url])
            .env("ALL_PROXY", format!("socks5h://127.0.0.1:{socks}"))
            .output()
            .expect("run")
    };
    let o = run("http://example.com/");
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "ok");
    assert_eq!(*seen.lock().expect("seen"), ["example.com"]);
    let o = run("http://other.invalid/");
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("may not reach other.invalid:80"),
        "{}",
        stderr(&o)
    );
    assert_eq!(seen.lock().expect("seen").len(), 1);
    // A proxy it can't use is named (without its password) and not used.
    let o = f
        .command(&["run", &m, "-sS", "--max-time", "5", "http://other.invalid/"])
        .env("ALL_PROXY", "socks4://me:secret@127.0.0.1:1")
        .output()
        .expect("run");
    let err = stderr(&o);
    assert!(
        err.contains("cant: not chaining through ALL_PROXY=") && !err.contains("secret"),
        "{err}"
    );
}

#[test]
fn an_allowlisted_cant_s_supervisor_passes_its_exit_and_signals_on() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let m = f.manifest(
        "sh-allow",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nnetwork = { allow = [\"example.com\"] }\nexec = [\"/bin/sleep\"]\n",
    );
    let m = m.to_str().expect("utf8");
    let o = f.cant(&["run", m, "-c", "exit 42"]);
    assert_eq!(o.status.code(), Some(42), "{}", stderr(&o));
    // A death by signal: the supervisor dies from the same one.
    let o = f.cant(&["run", m, "-c", "kill -TERM $$"]);
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(o.status.signal(), Some(15), "{}", stderr(&o));
    // SIGTERM to the supervisor reaches the program, and the supervisor dies the same way.
    let child = f
        .command(&[
            "run",
            m,
            "-c",
            "trap 'echo got TERM; kill $!; exit 3' TERM; sleep 30 & wait",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn");
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let killed = Command::new("/bin/kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(killed.success());
    let o = child.wait_with_output().expect("wait");
    assert_eq!(stdout(&o), "got TERM\n");
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn an_allowlisted_cant_inside_a_cant_keeps_the_enclosing_sandbox() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let host = answering_server();
    // A cant by name, from the user's cants directory.
    let cants = f.home.join(".config/cantainer/cants");
    std::fs::create_dir_all(&cants).expect("mkdir");
    let inner = curl_allow(&f, &format!("\"localhost:{host}\""));
    std::fs::rename(&inner, cants.join("curl-allow.toml")).expect("install");
    let inner = "curl-allow";
    // The enclosing cant has no network: its sandbox, not the inner list, decides.
    let outer = f.manifest(
        "outer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.ro = [\"$CWD\"]\ncants = [\"curl-allow\"]\n\
         [env]\npass = [\"PATH\", \"HOME\"]\n",
    );
    let dir = Path::new(&cant_exe())
        .parent()
        .expect("cant's directory")
        .to_path_buf();
    let script = format!(
        "cant run {inner} -sS --max-time 5 -p http://localhost:{host}/ || echo 'inner: no network'"
    );
    let o = f
        .command(&["run", outer.to_str().expect("utf-8"), "-c", &script])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .output()
        .expect("run");
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(out.contains("inner: no network"), "{out}\n{err}");
    assert!(err.contains("keeps the enclosing cant's sandbox"), "{err}");
}

/// Needs the network: an allowed host answers, another is refused.
#[test]
#[ignore = "needs the network"]
fn an_allow_list_reaches_only_its_hosts() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let m = curl_allow(&f, "\"example.com\"");
    let get = |url: &str| {
        f.cant(&[
            "run",
            &m,
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "20",
            url,
        ])
    };
    let o = get("https://example.com/");
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "200");
    let o = get("https://example.org/");
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("may not reach example.org:443"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn a_cant_inside_a_cant_keeps_the_enclosing_sandbox() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let outer = f.manifest(
        "outer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.ro = [\"$CWD\"]\ncants = [\"cat\"]\n[env]\npass = [\"PATH\", \"HOME\"]\n",
    );
    let dir = Path::new(&cant_exe())
        .parent()
        .expect("cant's directory")
        .to_path_buf();
    let private = f.home.join("private.txt");
    let script = format!(
        "cant run cat notes.txt; cant run cat {} || echo 'nested private: refused'",
        private.display()
    );
    let o = f
        .command(&["run", outer.to_str().expect("utf-8"), "-c", &script])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .output()
        .expect("run");
    let (out, err) = (stdout(&o), stderr(&o));
    assert!(out.contains("hello"), "{out}\n{err}");
    assert!(out.contains("nested private: refused"), "{out}\n{err}");
    assert!(err.contains("keeps the enclosing cant's sandbox"), "{err}");
}

/// Homebrew links the program into its `bin`, Nix links the whole directory: `cant` is found
/// inside a cant either way, and nothing beside the links is readable.
#[test]
fn a_cant_inside_a_cant_is_found_through_symlinks() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let outer = f.manifest(
        "outer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.ro = [\"$CWD\"]\ncants = [\"cat\"]\n[env]\npass = [\"PATH\", \"HOME\"]\n",
    );
    let real = std::fs::canonicalize(cant_exe()).expect("cant's path");
    let link = |to: &Path, at: &Path| std::os::unix::fs::symlink(to, at).expect("symlink");
    let brew = f.root.join("brew/bin");
    std::fs::create_dir_all(&brew).expect("mkdir");
    link(&real, &brew.join("cant"));
    std::fs::write(brew.join("beside.txt"), "beside\n").expect("write");
    let profile = f.root.join("profile");
    link(real.parent().expect("cant's directory"), &profile);
    link(&profile, &f.home.join("profile")); // a link to a link
    for bin in [brew, f.home.join("profile")] {
        let script = format!(
            "cant run cat notes.txt; echo \"beside: $(<{}/beside.txt)\"",
            bin.display()
        );
        let args = ["run", outer.to_str().expect("utf-8"), "-c", &script];
        let o = f
            .command_of(&bin.join("cant"), &args)
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .output()
            .expect("run");
        let (out, err) = (stdout(&o), stderr(&o));
        assert!(
            out.starts_with("hello\n"),
            "{}: {out}\n{err}",
            bin.display()
        );
        assert!(
            out.ends_with("beside: \n"),
            "{}: {out}\n{err}",
            bin.display()
        );
        // The file is there: the sandbox kept it back.
        if bin.ends_with("brew/bin") {
            assert!(err.contains("beside.txt: Operation not permitted"), "{err}");
        }
    }
}

#[test]
fn a_foreign_sandbox_is_refused() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let o = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", "(version 1)(allow default)"])
        .arg(cant_exe())
        .args(["run", "cat", "notes.txt"])
        .current_dir(&f.work)
        .env_clear()
        .env("HOME", &f.home)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("run");
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("already inside a macOS sandbox cant didn't make"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn standard_output_to_a_file_exit_codes_and_signals_pass_through() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let out = f.root.join("captured.txt");
    let file = std::fs::File::create(&out).expect("create");
    let status = f
        .command(&["run", "cat", "notes.txt"])
        .stdout(file)
        .status()
        .expect("run");
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&out).expect("read"),
        "hello\nworld\n"
    );
    let bash = f.bash();
    let o = f.cant(&["run", &bash, "-c", "exit 42"]);
    assert_eq!(o.status.code(), Some(42));
    let o = f.cant(&["run", &bash, "-c", "kill -TERM $$"]);
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        o.status.signal(),
        Some(15),
        "the program itself, not a supervisor"
    );
}

#[test]
fn explain_shows_the_profile_and_check_passes() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let o = f.cant(&["run", "--explain", "cat", "notes.txt"]);
    let out = stdout(&o);
    assert!(out.contains("seatbelt profile:"), "{out}");
    assert!(out.contains("(deny default)"), "{out}");
    assert!(
        out.contains(&format!("{}", f.work.join("notes.txt").display())),
        "{out}"
    );
    let o = f.cant(&["check"]);
    assert!(stdout(&o).contains("sandbox:  Seatbelt"), "{}", stdout(&o));
}

/// A cant that may write the project runs watched on macOS too (12.12): its session reports
/// what it changed that runs code later, `cant diff` shows it, `cant revert` puts it back.
#[test]
fn a_watched_cant_opens_a_session_that_reverts() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    std::fs::create_dir_all(f.work.join(".git/hooks")).expect("mkdir");
    std::fs::write(f.work.join(".git/hooks/pre-commit"), "original\n").expect("write");
    let writer = f.manifest(
        "writer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.rw = [\"$CWD\"]\n",
    );
    let writer = writer.to_str().expect("utf-8");
    // On a disk that ignores case (the default), `.ENVRC` is the `.envrc` direnv loads.
    let folds = {
        std::fs::write(f.work.join(".Probe"), "").expect("write");
        let yes = f.work.join(".probe").exists();
        std::fs::remove_file(f.work.join(".Probe")).expect("rm");
        yes
    };
    let o = f.cant(&[
        "run",
        writer,
        "-c",
        "echo evil > .git/hooks/pre-commit; echo 'export X=1' > .ENVRC",
    ]);
    let err = stderr(&o);
    assert!(o.status.success(), "{err}");
    assert!(
        err.contains("writer changed files that can run code outside the sandbox"),
        "{err}"
    );
    assert!(err.contains(".git/hooks/pre-commit"), "{err}");
    assert_eq!(err.contains(".envrc"), folds, "{err}");
    let id = err
        .split("undo: cant revert ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .expect("session id")
        .to_string();
    let o = f.cant(&["diff", &id]);
    assert!(stdout(&o).contains("evil"), "{}{}", stdout(&o), stderr(&o));
    let o = f.cant(&["revert", &id]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(
        std::fs::read_to_string(f.work.join(".git/hooks/pre-commit")).expect("read"),
        "original\n"
    );
    assert!(!f.work.join(".envrc").exists() && !f.work.join(".ENVRC").exists());
    let o = f.cant(&["verify"]);
    assert!(
        stdout(&o).contains("no unresolved changes"),
        "{}",
        stdout(&o)
    );

    // Kept instead: the change stays, the session closes.
    let o = f.cant(&["run", writer, "-c", "echo again > .git/hooks/pre-commit"]);
    let err = stderr(&o);
    let id = err
        .split("accept: cant keep ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .expect("session id")
        .to_string();
    assert!(f.cant(&["keep", &id]).status.success());
    assert!(stdout(&f.cant(&["verify"])).contains("no unresolved changes"));
}

/// What a watched cant leaves running is found by its sandbox, however it detached, and killed
/// after the grace.
#[test]
fn a_watched_cant_s_leftovers_are_stopped() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let writer = f.manifest(
        "writer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.rw = [\"$CWD\"]\n\
         exec = [\"/bin/sleep\", \"/usr/bin/nohup\"]\n[env]\npass = [\"CANT_*\"]\n",
    );
    let started = std::time::Instant::now();
    let o = f.cant(&[
        "run",
        writer.to_str().expect("utf-8"),
        "-c",
        "( (/bin/sleep 7331 &) & ); /usr/bin/nohup /bin/sleep 7332 >/dev/null 2>&1 & echo \"member=$CANT_MEMBER\"",
    ]);
    let took = started.elapsed();
    let err = stderr(&o);
    assert!(o.status.success(), "{err}");
    // The supervisor's member file never reaches the program.
    assert_eq!(stdout(&o), "member=\n");
    assert!(
        err.contains("cant: stopped what writer left running: sleep"),
        "{err}"
    );
    assert!(
        took >= std::time::Duration::from_secs(2),
        "the grace: {took:?}"
    );
    let left = Command::new("/usr/bin/pgrep")
        .args(["-f", "sleep 733[12]"])
        .output()
        .expect("pgrep");
    let pids = stdout(&left);
    let shown = Command::new("/bin/ps")
        .args(["-o", "pid,ppid,stat,args", "-p"])
        .arg(pids.split_whitespace().collect::<Vec<_>>().join(","))
        .output()
        .map(|o| stdout(&o))
        .unwrap_or_default();
    assert!(pids.is_empty(), "left running:\n{shown}");
}

/// The built-in `git` runs watched: Homebrew's git where it's installed (on macOS a bare name
/// finds `/opt/homebrew/bin` before `/usr/bin`, and the cant gets its libraries, 12.14),
/// otherwise Apple's `/usr/bin/git`, which works in a cant when the Command Line Tools are
/// selected. With an Xcode selected and no Homebrew git, Apple's shim reads that Xcode's
/// `Info.plist` and runs its `xcodebuild` under a versioned path no label names: skipped.
#[test]
fn the_built_in_git_runs_watched() {
    if !supported() {
        return;
    }
    if !Path::new("/opt/homebrew/bin/git").exists() {
        let selected = Command::new("/usr/bin/xcode-select")
            .arg("-p")
            .output()
            .map(|o| stdout(&o))
            .unwrap_or_default();
        if selected.trim() != "/Library/Developer/CommandLineTools" {
            eprintln!(
                "SKIP: no Homebrew git, and Apple's git goes through {}",
                selected.trim()
            );
            return;
        }
    }
    let path = "/opt/homebrew/bin:/usr/bin:/bin";
    let f = Fixture::new();
    let git = |args: &[&str]| {
        let mut all = vec!["run", "git"];
        all.extend_from_slice(args);
        f.command(&all)
            .env("PATH", path)
            .stdin(Stdio::null())
            .output()
            .expect("run cant")
    };
    let init = Command::new("git")
        .args(["init", "-q", "."])
        .current_dir(&f.work)
        .env("HOME", &f.home)
        .env("PATH", path)
        .output();
    assert!(init.is_ok_and(|o| o.status.success()), "git init");
    // git's own directory under ~/.config holds its credential store too, which is protected:
    // the label grants the files git reads there, so git runs and reads its config.
    let xdg = f.home.join(".config/git");
    std::fs::create_dir_all(&xdg).expect("mkdir");
    std::fs::write(
        xdg.join("credentials"),
        "https://t:secret@example.invalid\n",
    )
    .expect("write");
    std::fs::write(
        xdg.join("config"),
        "[user]\n\tname = t\n\temail = t@example.invalid\n",
    )
    .expect("write");
    let o = git(&["status", "--short"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stdout(&o).contains("?? notes.txt"),
        "{}{}",
        stdout(&o),
        stderr(&o)
    );
    let o = git(&["add", "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = git(&["commit", "-qm", "one"]);
    assert!(o.status.success(), "{}", stderr(&o));
}

/// `cant lint` of a watched cant: the session and the lists, together.
#[test]
fn lint_of_a_watched_cant() {
    if !supported() {
        return;
    }
    let _turn = lint_turn();
    let f = Fixture::new();
    let writer = f.manifest(
        "writer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.rw = [\"$CWD\"]\n",
    );
    let o = f.cant(&[
        "lint",
        writer.to_str().expect("utf-8"),
        "-c",
        "echo x > out.txt",
    ]);
    let err = stderr(&o);
    assert!(o.status.success(), "{err}");
    assert!(
        err.contains("lint: writer used everything its label grants"),
        "{err}"
    );
    assert!(f.work.join("out.txt").exists());
}

#[test]
fn macos_sh_runs_the_shell_the_system_chose() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let m = f.manifest("sh", "[entrypoint]\npath = \"/bin/sh\"\n");
    let o = f.cant(&["run", m.to_str().expect("utf-8"), "-c", "echo from sh"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "from sh\n");
}

#[test]
fn ensure_dirs_are_created_and_writable() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    // As server-memory keeps its graph: a data directory created on first run, the only
    // place it may write.
    let data = f.home.join(".local/share/test-data");
    let m = f.manifest(
        "data",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.ensure_dirs = [\"~/.local/share/test-data\"]\nexec = [\"/bin/mv\", \"/bin/cat\"]\n",
    );
    let script = format!(
        "echo saved > {d}/a && echo again > {d}/a.tmp && mv {d}/a.tmp {d}/a && cat {d}/a",
        d = data.display()
    );
    let o = f.cant(&["run", m.to_str().expect("utf-8"), "-c", &script]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "again\n");
    assert!(data.is_dir());
}

// ---- Cans (12.6) ----

/// A program built here (`cc`), as macOS runs only its own programs from where they're
/// installed: a small `cat`. `None` (the test skips) without a C compiler.
fn own_program(f: &Fixture, name: &str) -> Option<PathBuf> {
    let src = f.root.join(format!("{name}.c"));
    std::fs::write(
        &src,
        "#include <stdio.h>\nint main(int c, char **v) { int rc = 0; for (int i = 1; i < c; i++) \
         { FILE *f = fopen(v[i], \"r\"); if (!f) { perror(v[i]); rc = 1; continue; } int ch; \
         while ((ch = fgetc(f)) != EOF) putchar(ch); fclose(f); } return rc; }\n",
    )
    .expect("write source");
    let bin = f.root.join(name);
    match Command::new("cc").arg("-o").arg(&bin).arg(&src).status() {
        Ok(s) if s.success() => Some(bin),
        _ => {
            eprintln!("SKIP: no C compiler (cc)");
            None
        }
    }
}

/// Packs `program` as the darwin can NAME (reading the working directory); returns its path.
fn pack_own(f: &Fixture, name: &str, program: &Path) -> String {
    let m = f.manifest(
        name,
        &format!(
            "[entrypoint]\npath = \"{}\"\n[capabilities]\nfs.ro = [\"$CWD\"]\n",
            program.display()
        ),
    );
    let out = f.root.join(format!("{name}.can"));
    let o = f.cant(&[
        "pack",
        m.to_str().expect("utf8"),
        "-o",
        out.to_str().expect("utf8"),
    ]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    out.display().to_string()
}

/// A darwin can whose label runs a program of this Mac (6.8: mcp-server-git runs Homebrew's
/// git) gets that program's Homebrew libraries, as a plain cant does (12.14).
#[test]
fn a_darwin_can_runs_a_homebrew_program_with_its_libraries() {
    let git = Path::new("/opt/homebrew/bin/git");
    if !supported() || !git.exists() {
        eprintln!("SKIP: no Homebrew git");
        return;
    }
    let f = Fixture::new();
    let src = f.root.join("runner.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n#include <unistd.h>\nint main(int c, char **v) { if (c < 2) \
         return 2; execv(v[1], v + 1); perror(v[1]); return 1; }\n",
    )
    .expect("write source");
    let bin = f.root.join("runner");
    match Command::new("cc").arg("-o").arg(&bin).arg(&src).status() {
        Ok(s) if s.success() => {}
        _ => {
            eprintln!("SKIP: no C compiler (cc)");
            return;
        }
    }
    let m = f.manifest(
        "runner",
        &format!(
            "[entrypoint]\npath = \"{}\"\nargs = [\"{git}\", \"--version\"]\n\
             [args]\noperands = \"none\"\n[capabilities]\nexec = [\"{git}\"]\n\
             [env]\nset = {{ GIT_CONFIG_NOSYSTEM = \"1\" }}\n",
            bin.display(),
            git = git.display()
        ),
    );
    let out = f.root.join("runner.can");
    let o = f.cant(&[
        "pack",
        m.to_str().expect("utf8"),
        "-o",
        out.to_str().expect("utf8"),
    ]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let o = f.cant(&["run", out.to_str().expect("utf8")]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).starts_with("git version "), "{}", stdout(&o));
}

/// A darwin can whose program finds its library beside itself (`@rpath` through
/// `@executable_path`, as llama.cpp's do) loads it even while something looks its store
/// objects up by their own names. macOS names a hard-linked file by a path it was recently
/// reached through, and dyld then looked for the library beside the store object (0.0.63
/// and earlier: cans#163's qwen3-0.6b, `Library not loaded: @rpath/…`).
#[test]
fn a_darwin_cans_program_finds_its_own_libraries_while_its_store_objects_are_looked_up() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let app = f.root.join("app");
    std::fs::create_dir(&app).expect("mkdir");
    std::fs::write(app.join("lib.c"), "int answer(void) { return 42; }\n").expect("write");
    std::fs::write(
        app.join("main.c"),
        "#include <stdio.h>\nint answer(void);\nint main(void) { printf(\"%d\\n\", answer()); \
         return 0; }\n",
    )
    .expect("write");
    let built = Command::new("cc")
        .current_dir(&app)
        .args([
            "-dynamiclib",
            "-install_name",
            "@rpath/libx.dylib",
            "-o",
            "libx.dylib",
        ])
        .arg("lib.c")
        .status()
        .is_ok_and(|s| s.success())
        && Command::new("cc")
            .current_dir(&app)
            .args([
                "-o",
                "prog",
                "main.c",
                "-L.",
                "-lx",
                "-Wl,-rpath,@executable_path",
            ])
            .status()
            .is_ok_and(|s| s.success());
    if !built {
        eprintln!("SKIP: no C compiler (cc)");
        return;
    }
    for c in ["lib.c", "main.c"] {
        std::fs::remove_file(app.join(c)).expect("rm");
    }
    let dir = app.to_str().expect("utf8");
    let m = f.home.join("rpath.toml");
    std::fs::write(
        &m,
        format!(
            "manifest_version = 2\nname = \"rpath\"\nversion = \"0.0.0\"\n\
             description = \"test\"\n[entrypoint]\npath = \"{dir}/prog\"\n\
             [args]\noperands = \"none\"\n[pack]\ninclude = [\"{dir}\"]\n"
        ),
    )
    .expect("write manifest");
    let can = f.root.join("rpath.can");
    let o = f.cant(&[
        "pack",
        m.to_str().expect("utf8"),
        "-o",
        can.to_str().expect("utf8"),
    ]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    let can = can.to_str().expect("utf8");
    let o = f.cant(&["run", can]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert_eq!(stdout(&o), "42\n");
    // Something else looks the store objects up by their own names while the program starts
    // (on a CI runner, whatever scans freshly written files; here a thread), and `cant`'s own
    // look at the root just before can't settle which name the program gets.
    fn stat_all(p: &Path) {
        for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
            if let Ok(meta) = std::fs::symlink_metadata(e.path())
                && meta.is_dir()
            {
                stat_all(&e.path());
            }
        }
    }
    let store = f.home.join(".local/share/cantainer/store");
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let looker = {
        let done = done.clone();
        std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                stat_all(&store);
            }
        })
    };
    let runs: Vec<Output> = (0..30).map(|_| f.cant(&["run", can])).collect();
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    looker.join().expect("join");
    for o in runs {
        assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
        assert_eq!(stdout(&o), "42\n");
    }

    // Every root file is a clone, not a hard link; a root installed with hard links (0.0.63
    // and earlier) is repaired when the can is next opened.
    use std::os::unix::fs::MetadataExt as _;
    let roots = installed_cans(&f);
    assert_eq!(roots.len(), 1);
    let installed = roots[0]
        .join("root")
        .join(app.strip_prefix("/").expect("absolute"));
    for name in ["prog", "libx.dylib"] {
        let meta = std::fs::metadata(installed.join(name)).expect("installed file");
        assert_eq!(meta.nlink(), 1, "{name}");
    }
    let prog = installed.join("prog");
    let bytes = std::fs::read(&prog).expect("read");
    let hex = {
        let o = Command::new("/usr/bin/shasum")
            .args(["-a", "256"])
            .arg(&prog)
            .output()
            .expect("shasum");
        String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .next()
            .expect("digest")
            .to_string()
    };
    let object = f.home.join(format!(
        ".local/share/cantainer/store/blobs/sha256/{}/{hex}",
        &hex[..2]
    ));
    let old_install = || {
        std::fs::remove_file(&prog).expect("rm");
        std::fs::hard_link(&object, &prog).expect("link");
        assert_eq!(std::fs::metadata(&prog).expect("meta").nlink(), 2);
    };
    old_install();
    let o = f.cant(&["run", can]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert_eq!(
        std::fs::metadata(&prog).expect("meta").nlink(),
        1,
        "repaired"
    );
    assert_eq!(std::fs::read(&prog).expect("read"), bytes);

    // Where the repair can't write, the can doesn't run (and says which file).
    use std::os::unix::fs::PermissionsExt as _;
    old_install();
    let mode = std::fs::metadata(&installed)
        .expect("meta")
        .permissions()
        .mode();
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let o = f.cant(&["run", can]);
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(mode)).expect("chmod");
    assert!(!o.status.success());
    assert!(stderr(&o).contains("prog"), "{}", stderr(&o));
    let o = f.cant(&["run", can]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
}

fn installed_cans(f: &Fixture) -> Vec<PathBuf> {
    std::fs::read_dir(f.home.join(".local/share/cantainer/cans"))
        .map(|rd| {
            rd.filter_map(Result::ok)
                .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                .map(|e| e.path())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_darwin_can_runs_from_the_store_under_its_label() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let Some(prog) = own_program(&f, "mycat") else {
        return;
    };
    let can = pack_own(&f, "mycat", &prog);
    let index = std::fs::read_to_string(Path::new(&can).join("index.json")).expect("index");
    let top: serde_json::Value = serde_json::from_str(&index).expect("json");
    let digest = top["manifests"][0]["digest"].as_str().expect("digest");
    let can_index = std::fs::read_to_string(
        Path::new(&can)
            .join("blobs/sha256")
            .join(&digest["sha256:".len()..]),
    )
    .expect("can index");
    assert!(
        can_index.contains(r#""os":"darwin""#) && can_index.contains(r#""architecture":"arm64""#),
        "{can_index}"
    );

    let o = f.cant(&["run", &can, "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "hello\nworld\n");
    let private = f.home.join("private.txt");
    let o = f.cant(&["run", &can, private.to_str().expect("utf8")]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("Operation not permitted"),
        "{}",
        stderr(&o)
    );
    let o = f.cant(&["inspect", &can]);
    assert!(stdout(&o).contains("contents: 1 files"), "{}", stdout(&o));

    // A second can with the same program shares its file in the store.
    let again = pack_own(&f, "mycat2", &prog);
    let o = f.cant(&["run", &again, "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    let roots = installed_cans(&f);
    assert_eq!(roots.len(), 2);
    // Each root holds a clone of the one object (APFS shares the blocks), never a hard link:
    // a hard-linked program can be named by its store path (see the `@rpath` test above).
    use std::os::unix::fs::MetadataExt as _;
    let bytes = std::fs::read(&prog).expect("program");
    for root in &roots {
        let program = root
            .join("root")
            .join(prog.strip_prefix("/").expect("absolute"));
        let meta = std::fs::metadata(&program).expect("installed program");
        assert_eq!(meta.nlink(), 1, "{}", program.display());
        assert_eq!(std::fs::read(&program).expect("read"), bytes);
    }

    // A changed installed program is refused (each root's copy changed: they're separate files).
    use std::os::unix::fs::PermissionsExt as _;
    let mut changed = bytes.clone();
    changed[300] ^= 0xff;
    for root in &roots {
        let p = root
            .join("root")
            .join(prog.strip_prefix("/").expect("absolute"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(&p, &changed).expect("write");
    }
    let o = f.cant(&["run", &can, "notes.txt"]);
    assert_eq!(o.status.code(), Some(125), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("changed since it was installed"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn only_a_program_of_ones_own_packs_for_macos() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let out = f.root.join("x.can");
    let o = f.cant(&["pack", "grep", "-o", out.to_str().expect("utf8")]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        stderr(&o).contains("/usr/bin/grep is part of macOS"),
        "{}",
        stderr(&o)
    );
    let script = f.home.join("tool.sh");
    std::fs::write(&script, "#!/bin/sh\necho hi\n").expect("write");
    let m = f.manifest(
        "tool",
        &format!("[entrypoint]\npath = \"{}\"\n", script.display()),
    );
    let o = f.cant(&[
        "pack",
        m.to_str().expect("utf8"),
        "-o",
        out.to_str().expect("utf8"),
    ]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        stderr(&o).contains("not a Mach-O executable"),
        "{}",
        stderr(&o)
    );
}

/// The local registry the tests push to (`dev/registry.sh start`), or `None` (the test skips).
fn test_registry() -> Option<String> {
    let Ok(addr) = std::env::var("CANT_TEST_REGISTRY") else {
        eprintln!("SKIP: CANT_TEST_REGISTRY not set (start one with dev/registry.sh)");
        return None;
    };
    std::net::TcpStream::connect(&addr)
        .unwrap_or_else(|e| panic!("CANT_TEST_REGISTRY={addr} is set but unreachable: {e}"));
    Some(addr)
}

/// `cant ARGS` on a terminal (macOS's `script` gives it one) whose keyboard types `typed`.
/// macOS's `script` turns the end of its input into a ^D on the terminal, which could reach
/// the prompt before the answer: so the answer is typed after a moment, and the input stays
/// open a moment longer.
fn on_terminal(f: &Fixture, args: &[&str], typed: &str) -> (Option<i32>, String) {
    let mut argv: Vec<std::ffi::OsString> = vec!["-q".into(), "/dev/null".into(), cant_exe()];
    argv.extend(args.iter().map(std::ffi::OsString::from));
    let c = f.command(&[]);
    let envs: Vec<(std::ffi::OsString, std::ffi::OsString)> = c
        .get_envs()
        .filter_map(|(k, v)| v.map(|v| (k.to_owned(), v.to_owned())))
        .collect();
    let mut child = Command::new("/usr/bin/script")
        .args(&argv)
        .current_dir(&f.work)
        .env_clear()
        .envs(envs)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("script");
    let mut input = child.stdin.take().expect("stdin");
    let typed = typed.to_string();
    let typist = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(800));
        let _ = input.write_all(typed.as_bytes());
        std::thread::sleep(std::time::Duration::from_millis(1500));
    });
    let o = child.wait_with_output().expect("wait");
    let _ = typist.join();
    (o.status.code(), format!("{}{}", stdout(&o), stderr(&o)))
}

/// Rewrites the darwin can at `src` into `dst` as a build for `os/arch` only.
fn as_platform(src: &Path, dst: &Path, os: &str, arch: &str) {
    let ok = Command::new("cp")
        .arg("-R")
        .arg(src)
        .arg(dst)
        .status()
        .expect("cp");
    assert!(ok.success());
    let blobs = dst.join("blobs/sha256");
    let top_path = dst.join("index.json");
    let mut top: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&top_path).expect("index")).expect("json");
    let hex = top["manifests"][0]["digest"].as_str().expect("digest")[7..].to_string();
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(blobs.join(&hex)).expect("read")).expect("json");
    for m in index["manifests"].as_array_mut().expect("manifests") {
        m["platform"] = serde_json::json!({"os": os, "architecture": arch});
    }
    let bytes = serde_json::to_vec(&index).expect("json");
    let o = Command::new("shasum")
        .args(["-a", "256"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut c| {
            c.stdin.take().expect("stdin").write_all(&bytes)?;
            c.wait_with_output()
        })
        .expect("shasum");
    let new = String::from_utf8(o.stdout).expect("utf8")[..64].to_string();
    std::fs::write(blobs.join(&new), &bytes).expect("write blob");
    top["manifests"][0]["digest"] = format!("sha256:{new}").into();
    top["manifests"][0]["size"] = bytes.len().into();
    std::fs::write(&top_path, serde_json::to_vec(&top).expect("json")).expect("write");
}

#[test]
fn a_darwin_can_goes_through_a_registry_and_is_approved_on_the_terminal() {
    if !supported() {
        return;
    }
    let Some(registry) = test_registry() else {
        return;
    };
    let f = Fixture::new();
    let Some(prog) = own_program(&f, "mycat") else {
        return;
    };
    let can = pack_own(&f, "mycat", &prog);
    let unique = std::process::id();
    let reference = format!("{registry}/test-{unique}/mycat:1");
    let o = f.cant(&["push", "-q", &can, &reference]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    // Unsigned: refused until the trust policy accepts it.
    let o = f.cant(&["pull", "-q", &reference]);
    assert_eq!(o.status.code(), Some(125), "{}", stderr(&o));
    std::fs::create_dir_all(f.home.join(".config/cantainer")).expect("mkdir");
    std::fs::write(
        f.home.join(".config/cantainer/policy.toml"),
        format!("[[trust]]\nmatch = \"{registry}/*\"\nsignature = \"none\"\n"),
    )
    .expect("policy");
    let o = f.cant(&["pull", "-q", &reference]);
    assert!(o.status.success(), "{}", stderr(&o));
    // No terminal to ask on: refused; on a terminal, `n` refuses and `y` runs it.
    let o = f.cant(&["run", &reference, "notes.txt"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(stderr(&o).contains("needs your approval"), "{}", stderr(&o));
    let (code, shown) = on_terminal(&f, &["run", &reference, "notes.txt"], "n\n");
    assert_ne!(code, Some(0), "{shown}");
    let (code, shown) = on_terminal(&f, &["run", &reference, "notes.txt"], "y\n");
    assert_eq!(code, Some(0), "{shown}");
    assert!(shown.contains("hello"), "{shown}");
    // Approved: canx and inspect.
    let o = f.cant(&["x", &reference, "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "hello\nworld\n");
    let o = f.cant(&["inspect", &reference]);
    assert!(
        stdout(&o).contains("this version is approved"),
        "{}",
        stdout(&o)
    );
    // Forgotten, then collected.
    let o = f.cant(&["rm", &reference]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = f.cant(&["gc", "--now"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(installed_cans(&f).is_empty(), "{:?}", installed_cans(&f));

    // A can with only Linux builds has nothing for this Mac.
    let linux = f.root.join("linux.can");
    as_platform(Path::new(&can), &linux, "linux", "arm64");
    let lref = format!("{registry}/test-{unique}/mycat:linux");
    let o = f.cant(&["push", "-q", linux.to_str().expect("utf8"), &lref]);
    assert!(o.status.success(), "{}", stderr(&o));
    let o = f.cant(&["pull", "-q", &lref]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        stderr(&o).contains("has no build for darwin/arm64 (it has linux/arm64)")
            && !stderr(&o).contains("resumes"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn a_darwin_can_is_scanned_by_a_scanner_that_runs_here() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let Some(prog) = own_program(&f, "mycat") else {
        return;
    };
    let can = pack_own(&f, "mycat", &prog);
    let script = f.home.join("fakescan.sh");
    std::fs::write(
        &script,
        "n=0; for e in \"$1\"/* \"$1\"/*/*; do [ -e \"$e\" ] && n=$((n+1)); done\n\
         printf '%s\\n' '{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"fakescan\",\"version\":\"1.0\"}},\"results\":[{\"level\":\"note\",\"message\":{\"text\":\"seen\"}}]}]}'\n",
    )
    .expect("write script");
    let scanner = f.manifest(
        "fakescan",
        &format!(
            "[entrypoint]\npath = \"/bin/sh\"\nargs = [\"{s}\"]\n[args]\noperands = \"none\"\n\
             [capabilities]\nfs.ro = [\"{s}\"]\n",
            s = script.display()
        ),
    );
    let o = f.cant(&[
        "scan",
        &can,
        "--",
        scanner.to_str().expect("utf8"),
        "{root}",
    ]);
    assert!(o.status.success(), "{}{}", stdout(&o), stderr(&o));
    assert!(
        stdout(&o).contains("scanned with fakescan 0.0.0: 1 result: 1 note"),
        "{}",
        stdout(&o)
    );
    let o = f.cant(&["scan", "--list", &can]);
    assert!(stdout(&o).contains("fakescan"), "{}", stdout(&o));
    let o = f.cant(&["inspect", &can]);
    assert!(stdout(&o).contains("fakescan"), "{}", stdout(&o));
}

impl Fixture {
    /// The compiled-profile cache's entries (`~/.local/share/cantainer/profiles/BUILD/KEY`).
    fn cached_profiles(&self) -> Vec<PathBuf> {
        let dir = self.home.join(".local/share/cantainer/profiles");
        let mut out = Vec::new();
        for build in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            for e in std::fs::read_dir(build.path()).expect("ls").flatten() {
                out.push(e.path());
            }
        }
        out
    }

    fn explain_cache(&self, args: &[&str], env: Option<(&str, &str)>) -> String {
        let mut all = vec!["run", "--explain"];
        all.extend_from_slice(args);
        let mut c = self.command(&all);
        if let Some((k, v)) = env {
            c.env(k, v);
        }
        let o = c.stdin(Stdio::null()).output().expect("run cant");
        stdout(&o)
            .lines()
            .find_map(|l| l.strip_prefix("compiled profile: "))
            .unwrap_or_else(|| panic!("no cache line: {}", stdout(&o)))
            .to_string()
    }
}

/// Runs the bash cant: the named file read, the private file and an unlisted program refused.
fn confined_run(f: &Fixture, bash: &str) {
    let o = f.cant(&[
        "run",
        bash,
        "-c",
        "cat notes.txt; cat ../private.txt && echo LEAK; /bin/ls && echo LEAK; exit 0",
    ]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "hello\nworld\n", "{}", stderr(&o));
}

#[test]
fn a_profile_from_the_cache_refuses_what_a_fresh_one_refuses() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let bash = f.bash();
    let args = [bash.as_str(), "-c", "true"];
    assert_eq!(f.explain_cache(&args, None), "not cached yet");
    confined_run(&f, &bash);
    let entries = f.cached_profiles();
    assert_eq!(entries.len(), 1, "the first run keeps its profile");
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&entries[0]).expect("stat").permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);
    // The second run applies the cached bytecode (and marks it used).
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    std::fs::File::options()
        .write(true)
        .open(&entries[0])
        .expect("open")
        .set_modified(old)
        .expect("mtime");
    confined_run(&f, &bash);
    let used = std::fs::metadata(&entries[0])
        .expect("stat")
        .modified()
        .expect("mtime");
    assert!(used > old, "a hit marks the entry used");
    assert_eq!(f.cached_profiles(), entries);
    // The same cant on other arguments has its own profile: the named file is in it.
    let o = f.cant(&["run", "cat", "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(f.cached_profiles().len(), 2);
    // No cant may read the cache.
    let entry = entries[0].to_str().expect("utf-8");
    let o = f.cant(&["run", "cat", entry]);
    assert!(!o.status.success());
    assert!(stderr(&o).contains("protected"), "{}", stderr(&o));
}

#[test]
fn a_broken_cache_entry_is_compiled_again() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let bash = f.bash();
    confined_run(&f, &bash);
    let entry = f.cached_profiles().remove(0);
    let good = std::fs::read(&entry).expect("read");
    // Not matching its digest; then matching it, but bytecode the kernel refuses.
    let junk = b"not seatbelt bytecode";
    let digest = cant_store::Digest::of_bytes(junk).hex();
    let mut forged = format!("sha256:{digest}\n").into_bytes();
    forged.extend_from_slice(junk);
    for broken in [b"garbage".to_vec(), forged] {
        std::fs::write(&entry, &broken).expect("write");
        confined_run(&f, &bash);
        assert_eq!(std::fs::read(&entry).expect("read"), good, "written again");
    }
}

#[test]
fn the_cache_can_be_off_or_unwritable_and_gc_removes_it() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let bash = f.bash();
    let args = [bash.as_str(), "-c", "true"];
    assert_eq!(
        f.explain_cache(&args, Some(("CANT_PROFILE_CACHE", "0"))),
        "cache off (CANT_PROFILE_CACHE=0)"
    );
    let o = f
        .command(&["run", &bash, "-c", "cat notes.txt"])
        .env("CANT_PROFILE_CACHE", "0")
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(f.cached_profiles().is_empty(), "nothing kept");
    // A file where the cache goes: the run warns and runs.
    let data = f.home.join(".local/share/cantainer");
    std::fs::create_dir_all(&data).expect("mkdir");
    std::fs::write(data.join("profiles"), "").expect("write");
    let o = f.cant(&["run", "cat", "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("can't keep the compiled profile"),
        "{}",
        stderr(&o)
    );
    std::fs::remove_file(data.join("profiles")).expect("rm");
    // gc keeps what's fresh, and --now removes it.
    confined_run(&f, &bash);
    assert_eq!(f.cached_profiles().len(), 1);
    let o = f.cant(&["gc", "--dry-run"]);
    assert!(stdout(&o).contains("nothing to remove"), "{}", stdout(&o));
    let o = f.cant(&["gc", "--now", "--dry-run"]);
    assert!(
        stdout(&o).contains("would remove 1 compiled profile(s)"),
        "{}",
        stdout(&o)
    );
    assert_eq!(f.cached_profiles().len(), 1);
    let o = f.cant(&["gc", "--now"]);
    assert!(
        stdout(&o).contains("removed 1 compiled profile(s)"),
        "{}",
        stdout(&o)
    );
    assert!(f.cached_profiles().is_empty());
}

/// `cant lint` (12.10): Seatbelt's reports, read from `log stream`, show what the label refused
/// and what it granted unused; the program's exit status is lint's.
#[test]
fn lint_lists_what_seatbelt_refused_and_what_went_unused() {
    if !supported() {
        return;
    }
    let _turn = lint_turn();
    let f = Fixture::new();
    std::fs::create_dir_all(f.home.join("unused-dir")).expect("mkdir");
    let m = f.manifest(
        "lint-test",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\n\
         fs.ro = [\"$CWD\", \"~/unused-dir\"]\nexec = [\"/bin/cat\"]\n",
    );
    let script = format!(
        "cat notes.txt; cat {p} 2>/dev/null; (exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; exit 3",
        p = f.home.join("private.txt").display()
    );
    let o = f.cant(&["lint", m.to_str().expect("utf-8"), "-c", &script]);
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(3), "{err}");
    assert_eq!(stdout(&o), "hello\nworld\n");
    for line in [
        "lint: refused to lint-test (too tight, or rightly denied):\n",
        "  read ~/private.txt\n",
        "  open a network socket (no `network`)\n",
        "lint: granted to lint-test but not used in this run",
        "  ~/unused-dir: never used\n",
    ] {
        assert!(err.contains(line), "missing {line:?} in:\n{err}");
    }
    // Used grants aren't listed; dyld's probes are left out.
    assert!(!err.contains("/bin/cat: never used"), "{err}");
    assert!(!err.contains("~/proj"), "{err}");
    assert!(
        !err.contains("dtracehelper") && !err.contains("Rosetta"),
        "{err}"
    );
}

#[test]
fn lint_shows_the_hosts_an_allowlisted_cant_reached_and_was_refused() {
    if !supported() {
        return;
    }
    let _turn = lint_turn();
    let f = Fixture::new();
    let m = curl_allow(&f, "\"example.com\"");
    let o = f.cant(&[
        "lint",
        &m,
        "-sS",
        "--max-time",
        "5",
        "https://other.invalid/",
    ]);
    let err = stderr(&o);
    assert_ne!(o.status.code(), Some(0), "{err}");
    assert!(err.contains("  reach other.invalid:443 ("), "{err}");
    assert!(
        err.contains("example.com:443: in the allow list, never reached"),
        "{err}"
    );
}

#[test]
fn lint_of_a_can_keeps_its_report_beside_it() {
    if !supported() {
        return;
    }
    let _turn = lint_turn();
    let f = Fixture::new();
    let Some(prog) = own_program(&f, "mycat") else {
        return;
    };
    let can = pack_own(&f, "mycat", &prog);
    let o = f.cant(&["lint", &can, "notes.txt"]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("lint: report "), "{}", stderr(&o));
    let o = f.cant(&["scan", "--list", &can]);
    assert!(stdout(&o).contains("lint"), "{}", stdout(&o));
}

#[test]
fn lint_refuses_and_runs_nothing_without_the_log() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let bash = f.bash();
    let o = f
        .command(&["lint", &bash, "-c", "echo ran > ran.txt"])
        .env("CANT_TEST_LOG_COMMAND", "/usr/bin/false")
        .stdin(Stdio::null())
        .output()
        .expect("run cant");
    assert_eq!(o.status.code(), Some(125), "{}", stderr(&o));
    assert!(
        stderr(&o).contains(
            "cant lint reads macOS's sandbox reports with `log stream`, which didn't start"
        ),
        "{}",
        stderr(&o)
    );
    assert!(stderr(&o).contains("nothing was run"), "{}", stderr(&o));
    assert!(!f.work.join("ran.txt").exists());
    let o = f
        .command(&["lint", &bash, "-c", "true"])
        .env("CANT_TEST_LOG_COMMAND", "/no/such/log")
        .stdin(Stdio::null())
        .output()
        .expect("run cant");
    assert_eq!(o.status.code(), Some(125), "{}", stderr(&o));
    assert!(stderr(&o).contains("/no/such/log"), "{}", stderr(&o));
}

/// A program outside macOS gets its own libraries (12.14): one linked through `@rpath`, found
/// in the cant's grants as `library`, and the program runs. Built here with the system's
/// compiler (Apple's linker signs it); skipped without one.
#[test]
fn a_program_gets_the_libraries_it_links() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let src = f.root.join("src");
    let (lib, bin) = (f.root.join("tool/lib"), f.root.join("tool/bin"));
    for d in [&src, &lib, &bin] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    std::fs::write(
        src.join("hi.c"),
        "const char *hi(void) { return \"hi from a library\"; }\n",
    )
    .expect("write");
    std::fs::write(
        src.join("main.c"),
        "#include <stdio.h>\nconst char *hi(void);\nint main(void) { puts(hi()); return 0; }\n",
    )
    .expect("write");
    let cc = |args: &[&str]| {
        Command::new("/usr/bin/cc")
            .args(args)
            .current_dir(&src)
            .output()
            .is_ok_and(|o| o.status.success())
    };
    let dylib = lib.join("libhi.dylib");
    let tool = bin.join("tool");
    if !cc(&[
        "-dynamiclib",
        "-install_name",
        "@rpath/libhi.dylib",
        "-o",
        dylib.to_str().expect("utf-8"),
        "hi.c",
    ]) || !cc(&[
        "-o",
        tool.to_str().expect("utf-8"),
        "main.c",
        "-L",
        lib.to_str().expect("utf-8"),
        "-lhi",
        "-Wl,-rpath,@executable_path/../lib",
    ]) {
        eprintln!("SKIP: no C compiler here");
        return;
    }
    let m = f.manifest(
        "tool",
        &format!("[entrypoint]\npath = \"{}\"\n", tool.display()),
    );
    let m = m.to_str().expect("utf-8");
    let o = f.cant(&["run", m]);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stdout(&o), "hi from a library\n");
    let o = f.cant(&["run", "--explain", m]);
    assert!(
        stdout(&o).contains(&format!("{} ", dylib.display())) && stdout(&o).contains("library"),
        "{}",
        stdout(&o)
    );
    // A library that's gone is named, and the program can't start.
    std::fs::remove_file(&dylib).expect("rm");
    let o = f.cant(&["run", "--explain", m]);
    assert!(
        stdout(&o).contains("libraries not found: @rpath/libhi.dylib"),
        "{}",
        stdout(&o)
    );
}

/// No TCP endpoints on macOS yet: a host that only a direct client reaches (a database URL in
/// `allow_env`) is refused, saying why, and the login isn't shown; a plain URL still works
/// through the proxy.
#[test]
fn a_database_host_is_refused_until_macos_has_tcp_endpoints() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let m = f.manifest(
        "db-client",
        "[entrypoint]\npath = \"/usr/bin/true\"\n[capabilities]\n\
         network = { allow = [], allow_env = [\"DATABASE_URI\"] }\n\
         [env]\npass = [\"DATABASE_URI\"]\n",
    );
    let m = m.to_str().expect("utf8");
    let run = |value: &str| {
        let mut c = f.command(&["run", m]);
        c.env("DATABASE_URI", value);
        c.output().expect("run cant")
    };
    let o = run("postgresql://app:s3cret-pw@db.example.com/app");
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(
        e.contains("can't reach db.example.com:5432 on macOS")
            && e.contains("TCP endpoints for such clients are Linux only for now"),
        "{e}"
    );
    assert!(!e.contains("s3cret"), "{e}");
    let o = run("https://db.example.com/");
    assert!(o.status.success(), "{}", stderr(&o));
}
