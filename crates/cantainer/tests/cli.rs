//! Commands and refusals that need no sandbox: completions and man pages, outputs that already
//! exist, a parent policy that can't be read, `--explain` details. Linux only, like `cant run`.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Output};

const CANT: &str = env!("CARGO_BIN_EXE_cant");

/// `cant ARGS` in `dir`, with a home of its own (and the coverage profile path, if any).
fn cant(dir: &Path, args: &[&str]) -> Command {
    command(Path::new(CANT), dir, args)
}

/// `canx ARGS`: the same binary under another name (a symlink, as every package installs it).
fn canx(dir: &Path, args: &[&str]) -> Command {
    let link = dir.join("canx");
    if !link.exists() {
        std::os::unix::fs::symlink(CANT, &link).expect("symlink");
    }
    command(&link, dir, args)
}

fn command(program: &Path, dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(program);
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
    assert!(man.join("canx.1").is_file() && man.join("cant-x.1").is_file());
    // canx's own completions, for packaging.
    let o = run(&mut cant(
        dir.path(),
        &["completions", "bash", "--command", "canx"],
    ));
    assert!(text(&o.stdout).contains("_canx()"), "{}", text(&o.stdout));
    assert!(!text(&o.stdout).contains("__probe"), "no cant subcommands");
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

#[test]
fn canx_is_cant_under_another_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let o = run(&mut canx(dir.path(), &["--version"]));
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(
        text(&o.stdout),
        format!("canx {}\n", env!("CARGO_PKG_VERSION"))
    );
    let o = run(&mut canx(dir.path(), &["--help"]));
    let help = text(&o.stdout);
    assert!(
        help.contains("Run a published can") && help.contains("--allow-ports-only"),
        "{help}"
    );
    assert!(
        !help.contains("Commands:"),
        "canx has no subcommands: {help}"
    );
    // `cant` itself is unchanged, and has `x`.
    let o = run(&mut cant(dir.path(), &["--help"]));
    assert!(
        text(&o.stdout).contains("Run a published can: `cant x"),
        "{}",
        text(&o.stdout)
    );
}

#[test]
fn canx_runs_only_published_cans() {
    let dir = tempfile::tempdir().expect("tempdir");
    // Local cans and paths are cant run's.
    for r in ["./x.can", "a/b", "Server"] {
        let o = run(&mut canx(dir.path(), &[r]));
        assert_eq!(o.status.code(), Some(125), "{r}");
        let err = text(&o.stderr);
        assert!(
            err.starts_with(&format!("canx: `{r}` isn't a published can"))
                && err.contains("cant run"),
            "{err}"
        );
    }
    // A name is always a short name in canx, never a local cant: `cat` is the published one.
    // (--offline: these tests don't download.)
    let o = run(&mut canx(
        dir.path(),
        &["--offline", "cat", "/etc/hostname"],
    ));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("ghcr.io/cantainer/cat:latest can't be used offline"),
        "{}",
        text(&o.stderr)
    );
    // A short name names the full reference. The program's arguments after it aren't
    // canx's options.
    let o = run(&mut canx(
        dir.path(),
        &["--offline", "server-memory", "--explain", "-y"],
    ));
    assert_eq!(o.status.code(), Some(125));
    let err = text(&o.stderr);
    assert!(
        err.starts_with(
            "canx: ghcr.io/cantainer/server-memory:latest can't be used offline: isn't in the store"
        ),
        "{err}"
    );
    assert!(
        o.stdout.is_empty(),
        "nothing on stdout: {}",
        text(&o.stdout)
    );
    // `cant x` is the same command.
    let o = run(&mut cant(
        dir.path(),
        &["x", "--offline", "server-memory:2.2.1"],
    ));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr)
            .starts_with("cant: ghcr.io/cantainer/server-memory:2.2.1 can't be used offline"),
        "{}",
        text(&o.stderr)
    );
}

#[test]
fn install_copies_the_real_binary_and_links_canx() {
    use std::os::unix::fs::MetadataExt;
    if std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0) {
        return; // as root, `cant install` wants --system
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let home = std::fs::canonicalize(dir.path()).expect("canonical");
    // The marker `cant install` reads, in the binary itself.
    let bytes = std::fs::read(CANT).expect("read cant");
    let marker = format!("\0cantainer-version={}\0", env!("CARGO_PKG_VERSION"));
    assert!(
        bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
        "no version marker in {CANT}"
    );
    let o = run(&mut cant(&home, &["install"]));
    assert!(o.status.success(), "{}", text(&o.stderr));
    let bin = home.join(".local/bin");
    let said = text(&o.stdout);
    assert!(
        said.contains(&format!(
            "installed cant {} in {}",
            env!("CARGO_PKG_VERSION"),
            bin.display()
        )) && said.contains("isn't on PATH"),
        "{said}"
    );
    assert_eq!(std::fs::read(bin.join("cant")).expect("copy"), bytes);
    // The copy runs, and canx dispatches through the link.
    let o = run(&mut command(&bin.join("canx"), &home, &["--help"]));
    assert!(
        text(&o.stdout).contains("Usage: canx"),
        "{}",
        text(&o.stdout)
    );
    let o = run(&mut command(&bin.join("cant"), &home, &["--version"]));
    assert_eq!(
        text(&o.stdout),
        format!("cant {}\n", env!("CARGO_PKG_VERSION"))
    );
    // Again: already there. The copy installing itself: this one.
    let o = run(&mut cant(&home, &["install"]));
    assert!(
        text(&o.stdout).contains("is already installed"),
        "{}",
        text(&o.stdout)
    );
    let o = run(&mut command(&bin.join("cant"), &home, &["install"]));
    assert!(
        text(&o.stdout).contains("(this one)"),
        "{}",
        text(&o.stdout)
    );
    // --system as a user is refused with 125.
    let o = run(&mut cant(&home, &["install", "--system"]));
    assert_eq!(o.status.code(), Some(125));
    assert!(
        text(&o.stderr).contains("needs root"),
        "{}",
        text(&o.stderr)
    );
}

/// `cant check --hardlinks DIR`: a file with another name outside DIR is reported, exit 1;
/// without one, exit 0.
#[cfg(unix)]
#[test]
fn check_hardlinks_reports_files_with_other_names() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("project");
    std::fs::create_dir_all(project.join("src")).expect("mkdir");
    std::fs::write(dir.path().join("stored"), "x").expect("write");
    std::fs::hard_link(dir.path().join("stored"), project.join("src/linked")).expect("link");
    let p = project.to_str().expect("utf8");
    let o = run(&mut cant(dir.path(), &["check", "--hardlinks", p]));
    assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert!(out.contains("1 file with more than one name"), "{out}");
    assert!(out.contains("/src/linked"), "{out}");
    std::fs::remove_file(project.join("src/linked")).expect("rm");
    let o = run(&mut cant(dir.path(), &["check", "--hardlinks", p]));
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stdout));
    let o = run(&mut cant(dir.path(), &["check", "--hardlinks", "missing"]));
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("missing"), "{}", text(&o.stderr));
}
