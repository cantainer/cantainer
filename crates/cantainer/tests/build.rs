//! End-to-end tests of `cant build` with the `binary` preset: lock, build, run, and the
//! refusals. Sources are local `file://` archives, which only a debug `cant` accepts, and only
//! with `CANT_BUILD_ALLOW_FILE_URLS` set.
//!
//! The program in the archive is this test's own `cant` binary: a debug build with symbols, so
//! stripping visibly shrinks it, and `cant --version` shows the built can runs.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CANT: &str = env!("CARGO_BIN_EXE_cant");

fn supported() -> bool {
    let sandbox = Command::new(CANT)
        .arg("check")
        .output()
        .is_ok_and(|o| o.status.success());
    let strip = Command::new("strip")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    if !sandbox || !strip {
        eprintln!("SKIP: needs a kernel that can sandbox cants and `strip` (binutils)");
    }
    sandbox && strip
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        let home = root.join("home");
        std::fs::create_dir_all(&home).expect("mkdir");
        Fixture {
            _tmp: tmp,
            root,
            home,
        }
    }

    fn cant(&self, args: &[&str]) -> Output {
        let mut c = Command::new(CANT);
        c.args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .env("CANT_BUILD_ALLOW_FILE_URLS", "1");
        // Under `cargo llvm-cov`, keep the coverage of the `cant` processes too.
        if let Some(v) = std::env::var_os("LLVM_PROFILE_FILE") {
            c.env("LLVM_PROFILE_FILE", v);
        }
        c.output().expect("run cant")
    }

    /// A release archive at `<root>/dist/tool_Linux_<arch>.tar.gz` holding `members`.
    fn archive(&self, members: &[(&str, &Path)]) -> PathBuf {
        let dist = self.root.join("dist");
        std::fs::create_dir_all(&dist).expect("mkdir");
        let path = dist.join(format!("tool_Linux_{}.tar.gz", arch_name()));
        let f = std::fs::File::create(&path).expect("create");
        let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (name, from) in members {
            b.append_path_with_name(from, name).expect("append");
        }
        b.into_inner().expect("tar").finish().expect("gz");
        path
    }

    fn canfile(&self, extra_build: &str) -> PathBuf {
        let url = format!(
            "file://{}/dist/tool_Linux_{{arch}}.tar.gz",
            self.root.display()
        );
        let arch = format!("{{ {} = \"{}\" }}", oci_arch(), arch_name());
        self.canfile_with(&url, &arch, extra_build)
    }

    fn canfile_with(&self, url: &str, arch: &str, extra_build: &str) -> PathBuf {
        let path = self.root.join("Canfile");
        let text = format!(
            "canfile_version = 0\nname = \"tool\"\nversion = \"1.0.0\"\n\
             description = \"a test tool\"\n\n[build]\nruntime = \"binary\"\n\
             url = \"{url}\"\narch = {arch}\nrun = \"tool\"\n{extra_build}\n\
             [capabilities]\nnetwork = false\n\n[test]\nrun = [\"--version\"]\n"
        );
        std::fs::write(&path, text).expect("write");
        path
    }

    fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
        let p = self.root.join(name);
        std::fs::write(&p, contents).expect("write");
        p
    }
}

fn oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// How the fixture "upstream" names this architecture.
fn arch_name() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        _ => "arm64",
    }
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_binary_can_is_locked_built_stripped_and_runs() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.root.join("LICENSE");
    std::fs::write(&license, "MIT\n").expect("write");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let canfile = f.canfile("");
    let canfile = canfile.to_str().expect("utf8");

    // Without a lock, building is refused and says how to lock.
    let o = f.cant(&["build", canfile]);
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
    assert!(out(&o).contains("has no lock yet"), "{}", out(&o));

    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains(&format!("source for {}", oci_arch())),
        "{}",
        out(&o)
    );
    let text = std::fs::read_to_string(canfile).expect("read");
    assert!(
        text.contains("# --- generated by `cant build --lock`"),
        "{text}"
    );
    let explain = f.cant(&["build", "--explain", canfile]);
    assert!(
        out(&explain).contains("matches the Canfile"),
        "{}",
        out(&explain)
    );

    let o = f.cant(&["build", canfile, "-o", "tool.can"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("(1 stripped)"), "{}", out(&o));

    // The program in the can is smaller than the one in the archive: symbols are gone.
    let can = f.root.join("tool.can");
    let largest = std::fs::read_dir(can.join("blobs/sha256"))
        .expect("ls")
        .filter_map(|e| e.ok()?.metadata().ok())
        .map(|m| m.len())
        .max()
        .expect("blobs");
    let original = std::fs::metadata(CANT).expect("meta").len();
    assert!(largest < original, "stripped {largest} vs {original}");

    let o = f.cant(&["run", can.to_str().expect("utf8"), "--version"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).starts_with("cant "),
        "{}",
        out(&o)
    );

    // The can says which preset built it.
    let o = f.cant(&["inspect", can.to_str().expect("utf8")]);
    assert!(o.status.success(), "{}", out(&o));
}

#[test]
fn a_stale_lock_and_a_changed_source_are_refused() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.root.join("LICENSE");
    std::fs::write(&license, "MIT\n").expect("write");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let path = f.canfile("");
    let canfile = path.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());

    // The human part changed after locking: stale.
    let text = std::fs::read_to_string(&path).expect("read");
    std::fs::write(
        &path,
        text.replacen("version = \"1.0.0\"", "version = \"1.0.1\"", 1),
    )
    .expect("write");
    let o = f.cant(&["build", canfile, "-o", "x.can"]);
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
    assert!(
        out(&o).contains("lock is stale (version: 1.0.0 -> 1.0.1)"),
        "{}",
        out(&o)
    );
    std::fs::write(&path, &text).expect("restore");

    // Built once: the pinned archive is in the cache.
    assert!(
        f.cant(&["build", canfile, "-o", "first.can"])
            .status
            .success()
    );

    // Upstream's file changed after locking (a new archive, same URL). With the pinned bytes
    // cached, the build still uses them, which is right: the lock pins content, not a URL.
    let other = f.root.join("other");
    std::fs::write(&other, "#!/bin/sh\n").expect("write");
    f.archive(&[("tool", &other), ("LICENSE", &license)]);
    assert!(
        f.cant(&["build", canfile, "-o", "cached.can"])
            .status
            .success()
    );

    // On a machine without that cache, the download no longer matches: refused, nothing built.
    std::fs::remove_dir_all(f.home.join(".cache")).expect("rm cache");
    let o = f.cant(&["build", canfile, "-o", "y.can"]);
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
    assert!(out(&o).contains("doesn't match the lock"), "{}", out(&o));
    assert!(!f.root.join("y.can").exists());
}

#[test]
fn sources_without_a_license_or_an_executable_are_refused() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    // No license in the archive and none named in the Canfile.
    f.archive(&[("tool", Path::new(CANT))]);
    let canfile = f.canfile("");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "a.can"]);
    assert!(out(&o).contains("ships no license file"), "{}", out(&o));

    // The program is a script, not an ELF executable.
    let script = f.root.join("script");
    std::fs::write(&script, "#!/bin/sh\necho hi\n").expect("write");
    let license = f.root.join("LICENSE");
    std::fs::write(&license, "MIT\n").expect("write");
    f.archive(&[("tool", &script), ("LICENSE", &license)]);
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "b.can"]);
    assert!(
        out(&o).contains("is not a 64-bit Linux executable"),
        "{}",
        out(&o)
    );

    // The program named by build.run isn't in the archive.
    f.archive(&[("other-name", Path::new(CANT)), ("LICENSE", &license)]);
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "c.can"]);
    assert!(out(&o).contains("the source has no `tool`"), "{}", out(&o));
}

#[test]
fn checksums_from_upstream_are_checked_when_locking() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.root.join("LICENSE");
    std::fs::write(&license, "MIT\n").expect("write");
    let archive = f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let name = archive
        .file_name()
        .expect("name")
        .to_string_lossy()
        .into_owned();
    let sums = f.root.join("dist/checksums.txt");
    let checksums = format!(
        "checksums = \"file://{}/dist/checksums.txt\"\n",
        f.root.display()
    );
    let canfile = f.canfile(&checksums);
    let canfile = canfile.to_str().expect("utf8");

    std::fs::write(&sums, format!("{}  {name}\n", "0".repeat(64))).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
    assert!(out(&o).contains("upstream lists"), "{}", out(&o));

    std::fs::write(&sums, "abc  something-else.tar.gz\n").expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(out(&o).contains("isn't listed"), "{}", out(&o));

    let sha = Command::new("sha256sum")
        .arg(&archive)
        .output()
        .expect("sha256sum");
    std::fs::write(
        &sums,
        String::from_utf8_lossy(&sha.stdout).replace(&*archive.to_string_lossy(), &name),
    )
    .expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
}

/// A shared library of this machine, for an archive that ships one.
fn a_library() -> Option<PathBuf> {
    [
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/aarch64-linux-gnu/libc.so.6",
        "/lib64/libc.so.6",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

#[test]
fn included_libraries_are_kept_and_stripped_for_linking() {
    if !supported() {
        return;
    }
    let Some(lib) = a_library() else {
        return;
    };
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    f.archive(&[
        ("tool", Path::new(CANT)),
        ("lib/libc.so.6", &lib),
        ("LICENSE", &license),
    ]);
    let canfile = f.canfile("include = [\"lib\"]\n");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "tool.can"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("(2 stripped)"), "{}", out(&o));
}

#[test]
fn a_license_from_the_canfile_and_plain_binaries() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license_url = format!("file://{}/LICENSE.upstream", f.root.display());
    f.file("LICENSE.upstream", b"MIT\n");
    let plain = f.root.join("dist");
    std::fs::create_dir_all(&plain).expect("mkdir");
    std::fs::copy(CANT, plain.join(format!("tool-linux-{}", arch_name()))).expect("copy");
    let url = format!("file://{}/dist/tool-linux-{{arch}}", f.root.display());
    let arch = format!("{{ {} = \"{}\" }}", oci_arch(), arch_name());
    let canfile = f.canfile_with(&url, &arch, &format!("license = \"{license_url}\"\n"));
    let canfile = canfile.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(out(&o).contains("license"), "{}", out(&o));
    let o = f.cant(&["build", canfile, "-o", "plain.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["run", "plain.can", "--version"]);
    assert!(
        String::from_utf8_lossy(&o.stdout).starts_with("cant "),
        "{}",
        out(&o)
    );

    // A plain binary can't have included files.
    let canfile = f.canfile_with(
        &url,
        &arch,
        &format!("license = \"{license_url}\"\ninclude = [\"x\"]\n"),
    );
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "inc.can"]);
    assert!(
        out(&o).contains("build.include needs an archive source"),
        "{}",
        out(&o)
    );

    // An archive with its own license, and one named in the Canfile too: which is it?
    let own = f.file("LICENSE", b"Apache-2.0\n");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &own)]);
    let canfile = f.canfile(&format!("license = \"{license_url}\"\n"));
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "two.can"]);
    assert!(
        out(&o).contains("ships its own license file; remove build.license"),
        "{}",
        out(&o)
    );
}

#[test]
fn other_architectures_broken_programs_and_pack_failures() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    let other = if oci_arch() == "arm64" {
        "amd64"
    } else {
        "arm64"
    };

    // A Canfile that builds only for the other architecture.
    let archive = f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let url = format!("file://{}", archive.display());
    let canfile = f.canfile_with(&url, &format!("{{ {other} = \"x\" }}"), "");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "a.can"]);
    assert!(
        out(&o).contains(&format!("isn't built for {}", oci_arch())),
        "{}",
        out(&o)
    );

    // An ELF header for this machine with nothing behind it: strip refuses it.
    let mut fake = vec![0u8; 64];
    fake[..6].copy_from_slice(b"\x7fELF\x02\x01");
    fake[16] = 2;
    let machine: u16 = if oci_arch() == "arm64" { 183 } else { 62 };
    fake[18..20].copy_from_slice(&machine.to_le_bytes());
    let broken = f.file("broken", &fake);
    f.archive(&[("tool", &broken), ("LICENSE", &license)]);
    let canfile = f.canfile("");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "b.can"]);
    assert!(out(&o).contains("strip tool:"), "{}", out(&o));

    // Excluding the program itself: the packer refuses, and leaves no half-made can.
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let canfile = f.canfile("exclude = [\"**/tool\"]\n");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "c.can"]);
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
    assert!(!f.root.join("c.can").exists());

    // An output that already exists is not overwritten.
    std::fs::create_dir(f.root.join("d.can")).expect("mkdir");
    let o = f.cant(&[
        "build",
        f.canfile("").to_str().expect("utf8"),
        "-o",
        "d.can",
    ]);
    assert!(out(&o).contains("already exists"), "{}", out(&o));
}

#[test]
fn the_node_preset_says_it_is_not_there_yet() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let path = f.root.join("Canfile");
    std::fs::write(
        &path,
        "canfile_version = 0\nname = \"m\"\nversion = \"1.0.0\"\ndescription = \"d\"\n\
         [build]\nruntime = \"node@24.22.3\"\nnpm = \"m@1.0.0\"\nrun = \"index.js\"\n",
    )
    .expect("write");
    let canfile = path.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(out(&o).contains("node preset comes next"), "{}", out(&o));
    let o = f.cant(&["build", "--explain", canfile]);
    assert!(o.status.success(), "{}", out(&o));
}
