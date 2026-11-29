//! Locking and building (Linux): downloads, staging, stripping, packing.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::canfile::{self, LockState, Options, Recipe, Runtime, Source};
use super::{allow_file_urls, archive, binary, node, read};

/// Where downloads are cached and builds are staged.
pub struct Env {
    pub cache: PathBuf,
}

impl Env {
    /// `$XDG_CACHE_HOME/cantainer/build`, or `~/.cache/cantainer/build`.
    pub fn new(home: &Path) -> Self {
        Env::with(home, std::env::var_os("XDG_CACHE_HOME"))
    }

    /// The cache for `home` and a value of `XDG_CACHE_HOME`, which counts only when absolute.
    fn with(home: &Path, xdg_cache_home: Option<std::ffi::OsString>) -> Self {
        let base = xdg_cache_home
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".cache"));
        Env {
            cache: base.join("cantainer/build"),
        }
    }

    pub fn fetch(
        &self,
        url: &str,
        expect: &cant_registry::fetch::Expect,
    ) -> Result<cant_registry::fetch::Fetched, String> {
        let opts = cant_registry::fetch::Options {
            allow_file_urls: allow_file_urls(),
            ..Default::default()
        };
        cant_registry::fetch::fetch(url, expect, &self.cache.join("downloads"), opts)
            .map_err(|e| e.to_string())
    }
}

/// A build's staging root, removed when dropped. `app` is where the can's own files go:
/// `<root>/opt/can/<name>`, which is `/opt/can/<name>` in the can.
pub struct Staged {
    pub root: PathBuf,
    pub app: PathBuf,
    pub notes: RefCell<Vec<String>>,
}

impl Staged {
    pub fn new(env: &Env, name: &str) -> Result<Self, String> {
        let dir = env.cache.join("stage");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = dir.join(format!("{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        // Canonical, so the packer recognizes every path under it.
        let root = std::fs::canonicalize(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        let app = root.join(canfile::stage_dir(name).trim_start_matches('/'));
        std::fs::create_dir_all(&app).map_err(|e| format!("{}: {e}", app.display()))?;
        Ok(Staged {
            root,
            app,
            notes: RefCell::new(Vec::new()),
        })
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The ELF machine numbers of the architectures cans are built for.
fn elf_machine(arch: &str) -> Option<u16> {
    match arch {
        "amd64" => Some(62),
        "arm64" => Some(183),
        _ => None,
    }
}

/// What an ELF file is, from its header: (machine, type, has an interpreter).
fn elf_header(path: &Path) -> Option<(u16, u16)> {
    use std::io::Read;
    let mut h = [0u8; 20];
    std::fs::File::open(path).ok()?.read_exact(&mut h).ok()?;
    // 64-bit little-endian ELF only (amd64 and arm64).
    if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None;
    }
    Some((
        u16::from_le_bytes([h[18], h[19]]),
        u16::from_le_bytes([h[16], h[17]]),
    ))
}

/// Checks that `path` is a 64-bit ELF executable for `arch`.
pub fn check_elf(path: &Path, arch: &str) -> Result<(), String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some((machine, _)) = elf_header(path) else {
        return Err(format!("`{name}` is not a 64-bit Linux executable (ELF)"));
    };
    if Some(machine) != elf_machine(arch) {
        return Err(format!(
            "`{name}` is not built for {arch} (ELF machine {machine})"
        ));
    }
    Ok(())
}

/// Runs a tool through `cant` itself, under a manifest written for it (`body` is everything
/// after the name and version), from `cwd`. The tool gets what the manifest grants, nothing
/// more: this is how `cant build` runs `strip` and npm.
pub fn run_in_cant(
    staged: &Staged,
    name: &str,
    body: &str,
    args: &[impl AsRef<std::ffi::OsStr>],
    cwd: &Path,
) -> Result<std::process::Output, String> {
    let manifest = staged.root.join(format!("{name}.toml"));
    let text = format!("manifest_version = 1\nname = \"{name}\"\nversion = \"1\"\n{body}");
    std::fs::write(&manifest, text).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let cant = std::env::current_exe().map_err(|e| format!("can't find cant itself: {e}"))?;
    std::process::Command::new(&cant)
        .arg("run")
        .arg(&manifest)
        .args(args)
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("running {name}: {e}"))
}

/// Whether an ELF file asks for a program interpreter (`PT_INTERP`): executables do, shared
/// libraries and Node's native addons (`*.node`) don't.
fn has_interpreter(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut h = [0u8; 64];
    if f.read_exact(&mut h).is_err() {
        return false;
    }
    let phoff = u64::from_le_bytes(h[32..40].try_into().unwrap_or_default());
    let phentsize = u64::from(u16::from_le_bytes([h[54], h[55]]));
    let phnum = u16::from_le_bytes([h[56], h[57]]);
    (0..u64::from(phnum)).any(|i| {
        let mut t = [0u8; 4];
        f.seek(SeekFrom::Start(phoff + i * phentsize)).is_ok()
            && f.read_exact(&mut t).is_ok()
            && u32::from_le_bytes(t) == 3 // PT_INTERP
    })
}

/// Strips every ELF file under `staged.app`, running the host's `strip` (binutils) through
/// `cant`: it may write the staging directory and nothing else, and has no network.
/// Executables lose all symbols (`--strip-all`); shared objects, which other code links
/// against, keep what linking needs (`--strip-unneeded`).
fn strip(staged: &Staged) -> Result<std::collections::BTreeMap<String, String>, String> {
    let body = format!(
        "description = \"strip, for cant build\"\n[entrypoint]\npath = \"strip\"\n\
         [capabilities]\nfs.rw = [{}]\n",
        toml_string(&staged.app.to_string_lossy())
    );
    // The upstream digest of every file stripped, by its path in the can, for the SBOM.
    let mut pedigree = std::collections::BTreeMap::new();
    for rel in archive::walk(&staged.app)? {
        let file = staged.app.join(&rel);
        let Some((_, kind)) = elf_header(&file) else {
            continue;
        };
        let upstream =
            cant_store::Digest::of_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        // ET_EXEC = 2 is an executable; ET_DYN = 3 is one too (PIE) only with an interpreter.
        let library = kind == 3 && !has_interpreter(&file);
        let flag = if library {
            "--strip-unneeded"
        } else {
            "--strip-all"
        };
        let args: [&std::ffi::OsStr; 2] = [flag.as_ref(), file.as_os_str()];
        let out = run_in_cant(staged, "strip", &body, &args, &staged.root)?;
        if !out.status.success() {
            return Err(strip_failed(&rel, &String::from_utf8_lossy(&out.stderr)));
        }
        let in_can = file
            .strip_prefix(&staged.root)
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        pedigree.insert(in_can, upstream.hex().to_string());
    }
    Ok(pedigree)
}

/// Checks that `url`'s file is listed in a `sha256sum`-style checksum file with `sha256`.
pub fn check_listed(sums: &str, url: &str, sha256: &str) -> Result<(), String> {
    let file = url.rsplit('/').next().unwrap_or(url);
    let listed = sums.lines().find_map(|l| {
        let mut parts = l.split_whitespace();
        let (hash, name) = (parts.next()?, parts.next()?);
        (name.trim_start_matches('*') == file).then(|| hash.to_ascii_lowercase())
    });
    match listed {
        Some(h) if h == sha256 => Ok(()),
        Some(h) => Err(format!(
            "upstream lists {file} with SHA-256 {h}, but the download is {sha256}"
        )),
        None => Err(format!("{file} isn't listed")),
    }
}

/// What to say when `strip` failed, from what `cant run` printed.
fn strip_failed(rel: &Path, stderr: &str) -> String {
    if stderr.contains("strip") && stderr.contains("not found") {
        "`strip` (binutils) is needed to build cans; install binutils".into()
    } else {
        format!("strip {}: {}", rel.display(), stderr.trim())
    }
}

/// A TOML basic string.
fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

/// `cant build --lock`: resolves and downloads the Canfile's sources, pins them, and rewrites
/// the part of the file below the marker. Returns what was pinned, for the user.
pub fn lock(path: &Path, home: &Path) -> Result<String, String> {
    let r = read(path)?;
    let env = Env::new(home);
    let mut lock = match (&r.runtime, &r.source) {
        (
            Runtime::Binary,
            Source::Url {
                arch, checksums, ..
            },
        ) => binary::lock(&r, arch, checksums.as_deref(), &env)?,
        (Runtime::Node { version }, Source::Npm { package, .. }) => {
            let arch = cant_pack::layout::this_platform().architecture;
            node::lock(&r, package, version, &arch, &env)?
        }
        _ => return Err("this Canfile's runtime and source don't go together".into()),
    };
    lock.inputs = canfile::inputs(&r.canfile, &r.runtime, &r.source);
    if let Some(url) = &r.canfile.build.license {
        let got = env.fetch(url, &cant_registry::fetch::Expect::Anything)?;
        lock.license = Some(canfile::Pinned {
            url: url.clone(),
            sha256: got.sha256,
        });
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let new = canfile::with_lock(&text, &lock).map_err(|e| e.join("; "))?;
    // What gets written must read back as an up-to-date Canfile.
    let check = canfile::parse(
        &new,
        Options {
            allow_file_urls: allow_file_urls(),
        },
    )
    .map_err(|e| format!("the new lock doesn't read back: {}", e.join("; ")))?;
    if check.lock_state != LockState::UpToDate {
        return Err("the new lock doesn't match the Canfile (a bug in cant build)".into());
    }
    let tmp = path.with_extension("lock-tmp");
    std::fs::write(&tmp, &new).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut pinned: Vec<String> = lock
        .source
        .keys()
        .map(|a| format!("source for {a}"))
        .collect();
    pinned.extend(lock.runtime.keys().map(|a| format!("runtime for {a}")));
    if !lock.npm.is_empty() {
        pinned.push(format!("{} npm packages", lock.npm.len()));
    }
    if lock.license.is_some() {
        pinned.push("license".into());
    }
    Ok(pinned.join(", "))
}

/// What [`build`] made.
pub struct Built {
    pub packed: cant_pack::pack::Packed,
    pub arch: String,
    pub stripped: usize,
}

/// `cant build`: builds the can for this machine's architecture into `out`.
pub fn build(path: &Path, home: &Path, out: &Path) -> Result<Built, String> {
    let r = read(path)?;
    let lock = match (&r.lock_state, &r.lock) {
        (LockState::UpToDate, Some(l)) => l.clone(),
        (LockState::Missing, _) | (_, None) => {
            return Err(format!(
                "{} has no lock yet; make it with: cant build --lock {}",
                path.display(),
                path.display()
            ));
        }
        (LockState::Stale(changed), _) => {
            return Err(format!(
                "{}'s lock is stale ({}); remake it with: cant build --lock {}",
                path.display(),
                changed.join("; "),
                path.display()
            ));
        }
    };
    let arch = cant_pack::layout::this_platform().architecture;
    let env = Env::new(home);
    let staged = Staged::new(&env, &r.canfile.name)?;
    let mut exclude = r.canfile.build.exclude.clone();
    let app_in_can = canfile::stage_dir(&r.canfile.name)
        .trim_start_matches('/')
        .to_string();
    let (own, packages) = match (&r.runtime, &r.source) {
        (Runtime::Node { version }, Source::Npm { package, .. }) => {
            node::stage(&r, &lock, package, version, &arch, &env, &staged)?;
            exclude.extend(node::EXCLUDE.iter().map(|s| (*s).to_string()));
            let packages = node::sbom_packages(&lock, version, &arch, &app_in_can);
            (vec![node::package_dir(&staged, package)], packages)
        }
        _ => {
            binary::stage(&r, &lock, &arch, &env, &staged)?;
            let run_dir = staged.app.join(&r.canfile.build.run);
            let own = vec![
                staged.app.clone(),
                run_dir.parent().unwrap_or(&staged.app).to_path_buf(),
            ];
            let source = lock
                .source
                .get(&arch)
                .map(|p| p.url.clone())
                .unwrap_or_default();
            let packages = vec![cant_pack::sbom::SourcePackage {
                purl: format!(
                    "pkg:generic/{}@{}?download_url={source}",
                    r.canfile.name, r.canfile.version
                ),
                name: r.canfile.name.clone(),
                version: r.canfile.version.clone(),
                license: None,
                prefix: app_in_can.clone(),
            }];
            (own, packages)
        }
    };
    add_license(&r, &lock, &env, &staged, &own)?;
    let pedigree = strip(&staged)?;
    let stripped = pedigree.len();

    // The pack manifest: the can's label, with the program at its staged path.
    let mut m = r.manifest.clone();
    let rest = m
        .entrypoint
        .path
        .strip_prefix("$CAN")
        .expect("a Canfile's entrypoint is in the can")
        .trim_start_matches('/');
    m.entrypoint.path = staged.root.join(rest).to_string_lossy().into_owned();
    m.pack = Some(cant_manifest::PackSpec {
        include: vec![staged.app.to_string_lossy().into_owned()],
        exclude,
        elf_roots: Vec::new(),
    });
    let (created, reproducible) = source_date(path);
    if !reproducible {
        staged.notes.borrow_mut().push(
            "not reproducible: the Canfile isn't committed in git and SOURCE_DATE_EPOCH isn't set, \
             so the can's time is now"
                .into(),
        );
    }
    let opts = cant_pack::pack::PackOptions {
        stage_root: Some(staged.root.clone()),
        created,
        annotations: std::collections::BTreeMap::from([(
            "org.cantainer.can.preset".to_string(),
            r.runtime.preset().to_string(),
        )]),
        packages,
        pedigree,
    };
    let mut packed = cant_pack::pack::pack_with(&m, home, out, &opts).map_err(|e| {
        let _ = std::fs::remove_dir_all(out);
        e.to_string()
    })?;
    packed.notes.extend(staged.notes.borrow().iter().cloned());
    Ok(Built {
        packed,
        arch,
        stripped,
    })
}

/// The can's `created` time (docs/CANFILE.md §6): `SOURCE_DATE_EPOCH` if set, else the
/// Canfile's last commit time, else now. Returns whether the time is reproducible.
fn source_date(canfile: &Path) -> (Option<String>, bool) {
    if std::env::var_os("SOURCE_DATE_EPOCH").is_some() {
        return (None, true); // cant pack reads it
    }
    match commit_time(canfile) {
        Some(secs) => (Some(cant_pack::rfc3339(secs)), true),
        None => (None, false),
    }
}

/// The last commit time of `file` in its git repository. git runs with hooks and filesystem
/// monitors switched off, so it can't run the repository's own code.
fn commit_time(file: &Path) -> Option<u64> {
    let dir = file
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let out = std::process::Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .arg("-C")
        .arg(dir)
        .args(["log", "-1", "--format=%ct", "--"])
        .arg(file.file_name()?)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

/// Puts the license file in place: the one fetched from `build.license`, or the program's own,
/// looked for directly in `own` (the archive's top and the program's directory, or the npm
/// package's directory; a dependency's license is not the program's).
fn add_license(
    r: &Recipe,
    lock: &canfile::Lock,
    env: &Env,
    staged: &Staged,
    own: &[PathBuf],
) -> Result<(), String> {
    let has_own = own.iter().any(|d| {
        std::fs::read_dir(d).is_ok_and(|entries| {
            entries
                .filter_map(Result::ok)
                .any(|e| e.path().is_file() && is_license_name(&e.file_name().to_string_lossy()))
        })
    });
    match (&lock.license, has_own) {
        (Some(pinned), false) => {
            let got = env.fetch(
                &pinned.url,
                &cant_registry::fetch::Expect::Sha256(pinned.sha256.clone()),
            )?;
            let to = staged.app.join("LICENSE");
            std::fs::copy(&got.path, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            Ok(())
        }
        (Some(_), true) => Err(format!(
            "{} ships its own license file; remove build.license",
            r.canfile.name
        )),
        (None, true) => Ok(()),
        (None, false) => Err(format!(
            "{} ships no license file (LICENSE, COPYING); name one with build.license",
            r.canfile.name
        )),
    }
}

/// `LICENSE`, `COPYING` or `NOTICE`, with any extension (`LICENSE.md`, `COPYING-GPL`).
pub fn is_license_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_uppercase();
    ["LICENSE", "LICENCE", "COPYING", "NOTICE"]
        .iter()
        .any(|p| name.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 64-bit little-endian ELF header with this machine and type, padded to 64 bytes.
    fn elf(machine: u16, kind: u16, class: u8) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = class;
        h[5] = 1;
        h[16..18].copy_from_slice(&kind.to_le_bytes());
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h
    }

    #[test]
    fn elf_headers_are_checked_for_the_architecture() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("tool");
        std::fs::write(&f, elf(183, 2, 2)).expect("write");
        assert!(check_elf(&f, "arm64").is_ok());
        let e = check_elf(&f, "amd64").expect_err("wrong arch");
        assert!(
            e.contains("`tool` is not built for amd64 (ELF machine 183)"),
            "{e}"
        );
        std::fs::write(&f, elf(62, 2, 2)).expect("write");
        assert!(check_elf(&f, "amd64").is_ok());
        assert!(check_elf(&f, "riscv64").is_err());
        for bad in [elf(62, 2, 1), b"#!/bin/sh\n".to_vec(), Vec::new()] {
            std::fs::write(&f, bad).expect("write");
            let e = check_elf(&f, "amd64").expect_err("not ELF64");
            assert!(e.contains("is not a 64-bit Linux executable"), "{e}");
        }
        assert_eq!(elf_header(&dir.path().join("missing")), None);
    }

    #[test]
    fn checksum_files_are_read_like_sha256sum() {
        let sums = "abc123  tool_Linux_x86_64.tar.gz\nDEF456 *tool_Linux_arm64.tar.gz\n";
        let url = "https://x/v1/tool_Linux_arm64.tar.gz";
        assert!(check_listed(sums, url, "def456").is_ok());
        assert!(
            check_listed(sums, url, "000")
                .expect_err("refused")
                .contains("upstream lists")
        );
        assert!(
            check_listed(sums, "https://x/other.tar.gz", "abc123")
                .expect_err("refused")
                .contains("isn't listed")
        );
    }

    #[test]
    fn commit_times_come_from_git_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("Canfile");
        std::fs::write(&f, "x").expect("write");
        assert_eq!(commit_time(&f), None, "outside git");
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .env("GIT_AUTHOR_DATE", "@1700000000 +0000")
                .env("GIT_COMMITTER_DATE", "@1700000000 +0000")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !git(&["init", "-q"]) {
            return; // no git here
        }
        assert!(git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "add",
            "Canfile"
        ]));
        assert!(git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "x"
        ]));
        assert_eq!(commit_time(&f), Some(1_700_000_000));
    }

    #[test]
    fn strip_failures_are_explained() {
        let e = strip_failed(Path::new("bin/x"), "cant: strip: not found in /usr/bin\n");
        assert!(e.contains("install binutils"), "{e}");
        let e = strip_failed(Path::new("bin/x"), "  file format not recognized\n");
        assert_eq!(e, "strip bin/x: file format not recognized");
    }

    #[test]
    fn the_cache_follows_xdg_cache_home_when_it_is_absolute() {
        // XDG_CACHE_HOME can't be set from a test without `unsafe`, so test the home default
        // and what Env::new would do with each value.
        let home = Path::new("/home/u");
        let env = Env::new(home);
        match std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from) {
            Some(p) if p.is_absolute() => assert_eq!(env.cache, p.join("cantainer/build")),
            _ => assert_eq!(env.cache, home.join(".cache/cantainer/build")),
        }
        // Any path survives the trip into the strip manifest and back.
        for p in ["/tmp/a\"b", "/tmp/it's", "/tmp/a'b\"c", "/tmp/plain"] {
            let v: toml::Table = toml::from_str(&format!("x = {}", toml_string(p))).expect("toml");
            assert_eq!(v["x"].as_str(), Some(p));
        }
        assert!(is_license_name("pkg/COPYING-GPL"));
        assert!(!is_license_name("README"));
    }
}
