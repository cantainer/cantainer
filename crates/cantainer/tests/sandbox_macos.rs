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
        let mut c = Command::new(cant_exe());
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

#[test]
fn what_doesnt_run_on_macos_yet_says_so() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let writer = f.manifest(
        "writer",
        "[entrypoint]\npath = \"/bin/bash\"\n[capabilities]\nfs.rw = [\"$CWD\"]\n",
    );
    let o = f.cant(&["run", writer.to_str().expect("utf-8"), "-c", "true"]);
    assert_eq!(o.status.code(), Some(125));
    assert!(
        stderr(&o).contains(
            "a cant that may write the project directory (it runs watched) can't run on macOS yet"
        ),
        "{}",
        stderr(&o)
    );
    let o = f.cant(&["x", "server-memory"]);
    assert!(
        stderr(&o).contains("macOS support is coming"),
        "{}",
        stderr(&o)
    );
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
