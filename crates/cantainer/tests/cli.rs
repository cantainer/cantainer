//! Commands and refusals that need no sandbox: completions and man pages, outputs that already
//! exist, a parent policy that can't be read, `--explain` details. Linux only, like `cant run`.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Output};

const CANT: &str = env!("CARGO_BIN_EXE_cant");

/// `cant ARGS` in `dir`, with a home of its own (and the coverage profile path, if any).
fn cant(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(CANT);
    c.args(args)
        .current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C");
    if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
        c.env("LLVM_PROFILE_FILE", v);
    }
    c
}

fn run(c: &mut Command) -> Output {
    c.output().expect("run cant")
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn completions_and_man_pages() {
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run(&mut cant(dir.path(), &["completions", "bash"]));
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(text(&o.stdout).contains("_cant()"), "{}", text(&o.stdout));
    let man = dir.path().join("man");
    std::fs::create_dir(&man).expect("mkdir");
    let o = run(&mut cant(dir.path(), &["man", man.to_str().expect("utf8")]));
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert!(man.join("cant.1").is_file() && man.join("cant-run.1").is_file());
    // A directory that isn't there.
    let o = run(&mut cant(dir.path(), &["man", "/no/such/dir"]));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("/no/such/dir"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn outputs_that_exist_are_never_overwritten() {
    let dir = tempfile::tempdir().expect("tempdir");
    let taken = dir.path().join("taken.can");
    std::fs::create_dir(&taken).expect("mkdir");
    let t = taken.to_str().expect("utf8");
    let o = run(&mut cant(dir.path(), &["pack", "cat", "-o", t]));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("already exists; remove it or choose another with -o"),
        "{}",
        text(&o.stderr)
    );
    let o = run(&mut cant(dir.path(), &["merge", "a.can", "b.can", "-o", t]));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("already exists"),
        "{}",
        text(&o.stderr)
    );
    // Cans that aren't there can't be merged.
    let o = run(&mut cant(
        dir.path(),
        &["merge", "a.can", "b.can", "-o", "new.can"],
    ));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("can't merge"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn a_parent_policy_that_cant_be_read_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run(cant(dir.path(), &["run", "--explain", "cat"]).env("CANT_POLICY", "not = [toml"));
    assert_eq!(o.status.code(), Some(125), "{}", text(&o.stdout));
    assert!(
        text(&o.stderr).contains("CANT_POLICY"),
        "{}",
        text(&o.stderr)
    );
    let o = run(cant(dir.path(), &["run", "--explain", "cat"])
        .env("CANT_POLICY", std::ffi::OsStr::from_bytes(b"\xff")));
    assert_eq!(o.status.code(), Some(125));
    assert!(text(&o.stderr).contains("not UTF-8"), "{}", text(&o.stderr));
    // Any other variable that isn't UTF-8 is simply not passed (it once crashed cant).
    let o = run(cant(dir.path(), &["run", "--explain", "cat"])
        .env("SOMETHING", std::ffi::OsStr::from_bytes(b"\xff")));
    assert!(o.status.success(), "{}", text(&o.stderr));
}

#[test]
fn explain_shows_set_variables_and_paths_not_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    let m = dir.path().join("m.toml");
    std::fs::write(
        &m,
        "manifest_version = 1\nname = \"m\"\nversion = \"0\"\n[entrypoint]\npath = \"cat\"\n\
         [capabilities]\nfs.ro = [\"/no/such/path\"]\n[env]\nset = { GREETING = \"hello\" }\n",
    )
    .expect("write");
    let o = run(&mut cant(
        dir.path(),
        &["run", "--explain", m.to_str().expect("utf8")],
    ));
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("env set:      GREETING=hello"), "{out}");
    assert!(
        out.contains("not found, not granted: /no/such/path"),
        "{out}"
    );
}
