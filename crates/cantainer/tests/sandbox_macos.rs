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
fn the_network_is_on_or_off_and_allow_lists_wait() {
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
    let listed = f.manifest(
        "listed",
        "[entrypoint]\npath = \"/usr/bin/curl\"\n[capabilities]\nnetwork = { allow = [\"example.com\"] }\n",
    );
    let o = f.cant(&[
        "run",
        listed.to_str().expect("utf-8"),
        "https://example.com",
    ]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).contains("a network allow list can't run on macOS yet"),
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
    assert!(
        stderr(&o).contains("macOS support is coming"),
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
