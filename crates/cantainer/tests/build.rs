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

/// A small local stand-in for the Debian snapshot (`CANT_BUILD_DEBIAN_MIRROR`), made once per
/// test process: one package per host file that the test program (`cant` itself) or the host's
/// `strip` needs, `binutils-<triplet>` with the host's `strip` as `usr/bin/<triplet>-strip`, and
/// `InRelease`, `Packages.xz` and `Contents` listing them, as the real snapshot does. So builds
/// pin and use "Debian packages" without the network. None where there's no `strip`.
fn debian_mirror() -> Option<String> {
    static MIRROR: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    MIRROR
        .get_or_init(|| {
            let strip = ["/usr/bin/strip", "/bin/strip"]
                .iter()
                .map(Path::new)
                .find(|p| p.is_file())?;
            // Kept for the whole test run.
            let dir = tempfile::tempdir().expect("tempdir").keep();
            let merged = |p: &str| {
                let rel = p.trim_start_matches('/');
                for top in ["lib/", "lib64/", "bin/", "sbin/"] {
                    if rel.starts_with(top) {
                        return format!("usr/{rel}");
                    }
                }
                rel.to_string()
            };
            // Package name -> (path in the package, host file).
            let mut packages: std::collections::BTreeMap<String, (String, PathBuf)> =
                std::collections::BTreeMap::new();
            // A binutils for each architecture: this machine's strip, and for the other one a
            // static stand-in for that machine (only ever locked, never run).
            let other = if oci_arch() == "arm64" {
                "x86_64-linux-gnu"
            } else {
                "aarch64-linux-gnu"
            };
            let mine = if oci_arch() == "arm64" {
                "aarch64-linux-gnu"
            } else {
                "x86_64-linux-gnu"
            };
            let mut fake = vec![0u8; 64];
            fake[..6].copy_from_slice(b"\x7fELF\x02\x01");
            fake[16] = 2;
            let machine: u16 = if other.starts_with("aarch64") {
                183
            } else {
                62
            };
            fake[18..20].copy_from_slice(&machine.to_le_bytes());
            let fake_strip = dir.join("fake-strip");
            std::fs::write(&fake_strip, fake).expect("write");
            for (t, file) in [(mine, strip.to_path_buf()), (other, fake_strip)] {
                packages.insert(
                    format!("binutils-{}", t.replace('_', "-")),
                    (format!("usr/bin/{t}-strip"), file),
                );
            }
            // The test program's own packages (not strip's).
            let mut cant_packages = Vec::new();
            for elf in [Path::new(CANT), strip] {
                let r = cant_launch::resolve_libraries(&std::fs::canonicalize(elf).ok()?).ok()?;
                let mut files: Vec<(String, PathBuf)> = r
                    .found
                    .iter()
                    .map(|(found, canonical)| (merged(&found.to_string_lossy()), canonical.clone()))
                    .collect();
                if let (Some(l), Some(c)) = (&r.interpreter_literal, &r.interpreter) {
                    files.push((merged(&l.to_string_lossy()), c.clone()));
                }
                for (path, host) in files {
                    // Named after the whole path: the loader can be wanted at two paths.
                    let name = format!(
                        "fx-{}",
                        path.replace(|c: char| !c.is_ascii_alphanumeric(), "-")
                            .to_ascii_lowercase()
                    );
                    if elf == Path::new(CANT) {
                        cant_packages.push(name.clone());
                    }
                    packages.entry(name).or_insert((path, host));
                }
            }
            // As in Debian (Policy §12.5): libgcc_s's package keeps its license in another
            // package of the same source, whose documentation directory its own links to
            // (`libgcc-s1 -> gcc-14-base`); libc's links to one of another source, which the
            // lock must not follow.
            // The loader's packages (one per path it's wanted at) link where no package is.
            let find = |part: &str| cant_packages.iter().find(|n| n.contains(part)).cloned();
            let mut loaders: Vec<String> = cant_packages
                .iter()
                .filter(|n| n.contains("ld-linux"))
                .cloned()
                .collect();
            loaders.sort();
            loaders.dedup();
            let doc_link = |name: &str| -> Option<&'static str> {
                if find("libgcc-s-so-1").as_deref() == Some(name) {
                    Some("fx-docs")
                } else if find("libc-so-6").as_deref() == Some(name) {
                    Some("fx-other-docs")
                } else if loaders.first().map(String::as_str) == Some(name) {
                    Some("../fx-up")
                } else if loaders.get(1).map(String::as_str) == Some(name) {
                    Some("fx-missing")
                } else {
                    None
                }
            };
            let pool = dir.join("pool");
            std::fs::create_dir_all(&pool).expect("mkdir");
            let mut index = String::new();
            let mut contents = String::new();
            let mut sources = String::new();
            for (name, (path, host)) in &packages {
                // Its source package: one `.dsc` in the pool.
                let dsc = format!("Source: {name}\nVersion: 1.0-1\n");
                std::fs::write(pool.join(format!("{name}_1.0-1.dsc")), &dsc).expect("write");
                sources.push_str(&format!(
                    "Package: {name}\nVersion: 1.0-1\nDirectory: pool\nChecksums-Sha256:\n \
                     {} {} {name}_1.0-1.dsc\n\n",
                    cant_store::Digest::of_bytes(dsc.as_bytes()).hex(),
                    dsc.len()
                ));
                let doc = match doc_link(name) {
                    Some(to) => (
                        format!("usr/share/doc/{name}"),
                        0o777,
                        format!("->{to}").into_bytes(),
                    ),
                    None => (
                        format!("usr/share/doc/{name}/copyright"),
                        0o644,
                        b"Fixture.\nLicense: LGPL-2.1+\n".to_vec(),
                    ),
                };
                let deb = deb_of(&[
                    (path.as_str(), 0o755, std::fs::read(host).expect("read")),
                    (&doc.0, doc.1, doc.2),
                ]);
                let file = pool.join(format!("{name}.deb"));
                std::fs::write(&file, &deb).expect("write");
                index.push_str(&format!(
                    "Package: {name}\nVersion: 1.0-1\nFilename: pool/{name}.deb\nSHA256: {}\n\n",
                    cant_store::Digest::of_bytes(&deb).hex()
                ));
                contents.push_str(&format!("{path} libs/{name}\n"));
            }
            // The packages those links name: documentation only, so in no Contents line.
            for (docs, source) in [
                ("fx-docs", find("libgcc-s-so-1")),
                ("fx-other-docs", Some("fx-elsewhere".to_string())),
            ] {
                let Some(source) = source else { continue };
                let deb = deb_of(&[(
                    &format!("usr/share/doc/{docs}/copyright"),
                    0o644,
                    format!("Fixture docs of {source}.\nLicense: GPL-3+\n").into_bytes(),
                )]);
                std::fs::write(pool.join(format!("{docs}.deb")), &deb).expect("write");
                index.push_str(&format!(
                    "Package: {docs}\nSource: {source}\nVersion: 1.0-1\nFilename: pool/{docs}.deb\n\
                     SHA256: {}\n\n",
                    cant_store::Digest::of_bytes(&deb).hex()
                ));
            }
            // The same packages for both architectures.
            let dists = dir.join("dists/trixie/main");
            let packages_xz = xz(index.as_bytes());
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            std::io::Write::write_all(&mut gz, contents.as_bytes()).expect("gz");
            let contents_gz = gz.finish().expect("gz");
            let sources_xz = xz(sources.as_bytes());
            std::fs::create_dir_all(dists.join("source")).expect("mkdir");
            std::fs::write(dists.join("source/Sources.xz"), &sources_xz).expect("write");
            let mut release = format!(
                "Origin: Fixture\nSHA256:\n {} {} main/source/Sources.xz\n",
                cant_store::Digest::of_bytes(&sources_xz).hex(),
                sources_xz.len()
            );
            for a in ["amd64", "arm64"] {
                let bin = dists.join(format!("binary-{a}"));
                std::fs::create_dir_all(&bin).expect("mkdir");
                std::fs::write(bin.join("Packages.xz"), &packages_xz).expect("write");
                std::fs::write(dists.join(format!("Contents-{a}.gz")), &contents_gz)
                    .expect("write");
                release.push_str(&format!(
                    " {} {} main/binary-{a}/Packages.xz\n {} {} main/Contents-{a}.gz\n",
                    cant_store::Digest::of_bytes(&packages_xz).hex(),
                    packages_xz.len(),
                    cant_store::Digest::of_bytes(&contents_gz).hex(),
                    contents_gz.len()
                ));
            }
            std::fs::write(dir.join("dists/trixie/InRelease"), release).expect("write");

            // The security archive (`<mirror>/security`, CANT_BUILD_DEBIAN_SECURITY_MIRROR): an
            // update of libc's package, which the lock takes, and an older fx-docs, which it
            // doesn't. Its `Contents` is empty, as Debian's is. Its indexes are served only by
            // hash (`Acquire-By-Hash`).
            let sec = dir.join("security");
            let sec_pool = sec.join("pool/updates");
            std::fs::create_dir_all(&sec_pool).expect("mkdir");
            let mut index = String::new();
            let mut sources = String::new();
            for (name, version) in [
                (find("libc-so-6"), "1.0-1+deb13u1"),
                (
                    find("libgcc-s-so-1").map(|_| "fx-docs".to_string()),
                    "0.9-1",
                ),
            ] {
                let Some(name) = name else { continue };
                let deb = std::fs::read(pool.join(format!("{name}.deb"))).expect("read");
                std::fs::write(sec_pool.join(format!("{name}.deb")), &deb).expect("write");
                index.push_str(&format!(
                    "Package: {name}\nVersion: {version}\nFilename: pool/updates/{name}.deb\n\
                     SHA256: {}\n\n",
                    cant_store::Digest::of_bytes(&deb).hex()
                ));
                let dsc = format!("Source: {name}\nVersion: {version}\n");
                std::fs::write(sec_pool.join(format!("{name}_{version}.dsc")), &dsc)
                    .expect("write");
                sources.push_str(&format!(
                    "Package: {name}\nVersion: {version}\nDirectory: pool/updates\n\
                     Checksums-Sha256:\n {} {} {name}_{version}.dsc\n\n",
                    cant_store::Digest::of_bytes(dsc.as_bytes()).hex(),
                    dsc.len()
                ));
            }
            let dists = sec.join("dists/trixie-security/main");
            let packages_xz = xz(index.as_bytes());
            let sources_xz = xz(sources.as_bytes());
            let by_hash = |dir: PathBuf, data: &[u8]| {
                let d = dir.join("by-hash/SHA256");
                std::fs::create_dir_all(&d).expect("mkdir");
                std::fs::write(d.join(cant_store::Digest::of_bytes(data).hex()), data)
                    .expect("write");
            };
            by_hash(dists.join("source"), &sources_xz);
            let mut release = format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Fixture\n\
                 Acquire-By-Hash: yes\nSHA256:\n {} {} main/source/Sources.xz\n",
                cant_store::Digest::of_bytes(&sources_xz).hex(),
                sources_xz.len()
            );
            for a in ["amd64", "arm64"] {
                by_hash(dists.join(format!("binary-{a}")), &packages_xz);
                release.push_str(&format!(
                    " {} {} main/binary-{a}/Packages.xz\n",
                    cant_store::Digest::of_bytes(&packages_xz).hex(),
                    packages_xz.len()
                ));
            }
            std::fs::write(sec.join("dists/trixie-security/InRelease"), release).expect("write");
            Some(format!("file://{}", dir.display()))
        })
        .clone()
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut w =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).expect("xz");
    std::io::Write::write_all(&mut w, data).expect("xz");
    w.finish().expect("xz")
}

/// A `.deb` holding `members` (path, mode, contents).
fn deb_of(members: &[(&str, u32, Vec<u8>)]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (path, mode, data) in members {
        let mut h = tar::Header::new_gnu();
        h.set_mode(*mode);
        // `->target`: a symlink.
        if let Some(target) = data.strip_prefix(b"->") {
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            let target = std::str::from_utf8(target).expect("utf8");
            b.append_link(&mut h, format!("./{path}"), target)
                .expect("append");
            continue;
        }
        h.set_size(data.len() as u64);
        h.set_cksum();
        b.append_data(&mut h, format!("./{path}"), data.as_slice())
            .expect("append");
    }
    let data = xz(&b.into_inner().expect("tar"));
    let mut out = b"!<arch>\n".to_vec();
    for (name, body) in [("debian-binary", b"2.0\n".to_vec()), ("data.tar.xz", data)] {
        out.extend(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                "100644",
                body.len()
            )
            .as_bytes(),
        );
        out.extend(&body);
        if body.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    /// Use the real Debian snapshot, not the local mirror (the network tests).
    online: bool,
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
            online: false,
        }
    }

    /// A fixture that reads the real Debian snapshot (for the network tests).
    fn online() -> Self {
        Fixture {
            online: true,
            ..Fixture::new()
        }
    }

    fn cant(&self, args: &[&str]) -> Output {
        self.cant_with(args, &[])
    }

    /// [`Fixture::cant`] with extra environment variables.
    fn cant_with(&self, args: &[&str], vars: &[(&str, &str)]) -> Output {
        let mut c = Command::new(CANT);
        c.args(args)
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .env("CANT_BUILD_ALLOW_FILE_URLS", "1")
            // deps.dev, for Go modules' licenses: a directory that answers the tests' modules.
            .env(
                "CANT_BUILD_DEPSDEV",
                format!("file://{}/depsdev", self.root.display()),
            )
            .env(
                "CANT_BUILD_GOPROXY",
                format!("file://{}/goproxy", self.root.display()),
            );
        c.envs(vars.iter().copied());
        if !self.online
            && let Some(mirror) = debian_mirror()
        {
            c.env(
                "CANT_BUILD_DEBIAN_SECURITY_MIRROR",
                format!("{mirror}/security"),
            );
            c.env("CANT_BUILD_DEBIAN_MIRROR", mirror);
        }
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
    let locked = out(&o);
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

    // The can says which preset built it, and what that preset added.
    let o = f.cant(&["inspect", can.to_str().expect("utf8")]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("built by:     cant build, binary preset"),
        "{}",
        out(&o)
    );
    assert!(
        out(&o).contains("added by the binary preset: nothing"),
        "{}",
        out(&o)
    );

    // The SBOM names the release archive as the package, and the stripped program's
    // upstream digest as its pedigree.
    let sbom = std::fs::read_dir(can.join("blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("\"bomFormat\":\"CycloneDX\""))
        .expect("sbom");
    assert!(
        sbom.contains("pkg:generic/tool@1.0.0?download_url=file://"),
        "{sbom}"
    );
    assert!(
        sbom.contains("\"notes\":\"stripped by cant build\""),
        "{sbom}"
    );

    // Every file has a source, and strip is always pinned.
    assert!(
        !sbom.contains("\"value\":\"unknown\""),
        "every file has a source: {sbom}"
    );
    let lock = std::fs::read_to_string(canfile).expect("canfile");
    assert!(lock.contains("[lock.tools."), "{lock}");

    // An upstream program that is already stripped keeps its exact bytes (its digest is
    // upstream's): `strip` would still rewrite a few headers.
    let stripped = f.root.join("tool-stripped");
    let o = Command::new("strip")
        .args(["--strip-all", "-o"])
        .arg(&stripped)
        .arg(CANT)
        .output()
        .expect("strip");
    assert!(o.status.success(), "{}", out(&o));
    let digest = cant_store::Digest::of_file(&stripped).expect("digest");
    f.archive(&[("tool", &stripped), ("LICENSE", &license)]);
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", canfile, "-o", "tool2.can"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("(0 stripped)"), "{}", out(&o));
    let tree = std::fs::read_dir(f.root.join("tool2.can/blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("\"entries\""))
        .expect("tree");
    assert!(
        tree.contains(&format!("sha256:{}", digest.hex())),
        "the program keeps upstream's digest {}: {tree}",
        digest.hex()
    );
    // A dynamic program's loader and libraries are the pinned Debian packages', never this
    // machine's: each is claimed by its package in the SBOM, and each package's copyright file
    // ships with it. A static one (cant built for musl) needs none.
    let dynamic = cant_launch::resolve_libraries(Path::new(CANT))
        .expect("resolve")
        .interpreter
        .is_some();
    assert_eq!(lock.contains("[lock.libs."), dynamic, "{lock}");
    assert_eq!(
        sbom.contains("\"purl\":\"pkg:deb/debian/fx-"),
        dynamic,
        "{sbom}"
    );
    assert_eq!(sbom.contains("usr/share/doc/fx-"), dynamic, "{sbom}");
    // Their licenses: the copyright file, which marks them copyleft (CANS.md §8).
    assert_eq!(
        sbom.contains("\"name\":\"cantainer:license-file\""),
        dynamic,
        "{sbom}"
    );
    assert_eq!(
        sbom.contains("{\"name\":\"cantainer:copyleft\",\"value\":\"true\"}"),
        dynamic,
        "{sbom}"
    );
    // ... and where their sources are: pinned in the lock, referenced from the SBOM.
    assert_eq!(lock.contains("[lock.sources.\"fx-"), dynamic, "{lock}");
    assert_eq!(
        sbom.contains("\"type\":\"source-distribution\""),
        dynamic,
        "{sbom}"
    );
    assert_eq!(sbom.contains("_1.0-1.dsc\""), dynamic, "{sbom}");
    // ... and their source packages by name and version, for vulnerability scanners.
    assert_eq!(
        sbom.contains("{\"name\":\"cantainer:source-version\",\"value\":\"1.0-1\"}"),
        dynamic,
        "{sbom}"
    );
    // libc's package from the security archive, whose version is newer, with its source.
    assert_eq!(
        lock.contains("version = \"1.0-1+deb13u1\""),
        dynamic,
        "{lock}"
    );
    assert_eq!(
        lock.contains("/security/pool/updates/fx-") && lock.contains("_1.0-1+deb13u1\".files]]"),
        dynamic,
        "{lock}"
    );
    assert_eq!(sbom.contains("_1.0-1+deb13u1.dsc\""), dynamic, "{sbom}");
    // A package whose documentation directory is another's of the same source (libgcc-s1's is
    // gcc-14-base's in Debian): that package is pinned for its copyright file, which ships and
    // is the linking package's license file. One of another source isn't followed, and the
    // lock says so.
    let gcc = cant_launch::resolve_libraries(Path::new(CANT))
        .expect("resolve")
        .found
        .iter()
        .any(|(f, _)| f.to_string_lossy().contains("libgcc_s.so.1"));
    if gcc {
        assert!(lock.contains(".fx-docs]"), "{lock}");
        assert!(!lock.contains("fx-other-docs"), "{lock}");
        assert!(locked.contains("license is in usr/share/doc/fx-other-docs, which isn't pinned: fx-other-docs is built from fx-elsewhere_1.0-1"), "{locked}");
        let component = sbom
            .split("{\"type\":\"library\"")
            .find(|c| c.contains("libgcc-s-so-1@"))
            .expect("libgcc_s's package");
        assert!(
            component.contains(
                "{\"name\":\"cantainer:license-file\",\"value\":\"usr/share/doc/fx-docs/copyright\"}"
            ),
            "{component}"
        );
        assert!(sbom.contains("pkg:deb/debian/fx-docs@1.0-1"), "{sbom}");
        // fx-docs is built from libgcc_s's source package, not one of its own name.
        let docs = sbom
            .split("{\"type\":\"library\"")
            .find(|c| c.contains("pkg:deb/debian/fx-docs@"))
            .expect("fx-docs's package");
        let source = docs
            .split("{\"name\":\"cantainer:source-package\",\"value\":\"")
            .nth(1)
            .and_then(|v| v.split('"').next())
            .expect("fx-docs's source package");
        assert!(source.contains("libgcc-s-so-1"), "{docs}");
        // The loader's packages, one per path it is wanted at: one or two by architecture.
        let loaders = lock
            .lines()
            .filter(|l| l.starts_with("[lock.libs.") && l.contains("ld-linux"))
            .count();
        assert_eq!(
            locked.contains("which isn't pinned: `../fx-up` isn't a package's directory"),
            loaders >= 1,
            "{locked}"
        );
        assert_eq!(
            locked.contains("which isn't pinned: Debian trixie has no package fx-missing"),
            loaders >= 2,
            "{locked}"
        );
    }
}

/// The can's tree (path -> digest) and SBOM, as text.
fn tree_and_sbom(can: &Path) -> (String, String) {
    let docs: Vec<String> = std::fs::read_dir(can.join("blobs/sha256"))
        .expect("ls")
        .filter_map(|e| {
            let p = e.ok()?.path();
            // Skip the big raw blobs: only documents are read.
            (std::fs::metadata(&p).ok()?.len() < 16 << 20)
                .then(|| std::fs::read_to_string(p).ok())
                .flatten()
        })
        .collect();
    let find = |needle: &str| {
        docs.iter()
            .find(|t| t.contains(needle))
            .cloned()
            .expect(needle)
    };
    (find("\"entries\""), find("\"bomFormat\":\"CycloneDX\""))
}

/// Bytes xz can't shrink (xorshift).
fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn resources_are_pinned_placed_byte_for_byte_and_listed() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let words = f.file("words.txt", b"alpha\nbeta\n");
    let words_sha = cant_store::Digest::of_file(&words).expect("digest");
    let words_license = f.file("words-license.txt", b"Apache License 2.0\n");
    // An ELF file with a symbol table as a resource: the build strips the program but must
    // keep this one. Without its debug sections, so packing it stays quick.
    let helper = f.root.join("helper");
    let o = Command::new("strip")
        .args(["--strip-debug", "-o"])
        .arg(&helper)
        .arg(CANT)
        .output()
        .expect("strip");
    assert!(o.status.success(), "{}", out(&o));
    let elf_sha = cant_store::Digest::of_file(&helper).expect("digest");
    let big = f.file("big.bin", &noise(70 << 20));
    let big_sha = cant_store::Digest::of_file(&big).expect("digest");
    let resources = |words_hash: &str, extra: &str| {
        format!(
            "{extra}\n[[build.resources]]\nname = \"words\"\nurl = \"file://{}\"\n\
             sha256 = \"{words_hash}\"\npath = \"data/words.txt\"\nspdx = \"Apache-2.0\"\n\
             license = \"file://{}\"\n\
             \n[[build.resources]]\nname = \"helper\"\nurl = \"file://{}\"\n\
             sha256 = \"{}\"\npath = \"bin/helper\"\n\
             \n[[build.resources]]\nname = \"big\"\nurl = \"file://{}\"\n\
             sha256 = \"{}\"\npath = \"data/big.bin\"\n",
            words.display(),
            words_license.display(),
            helper.display(),
            elf_sha.hex(),
            big.display(),
            big_sha.hex(),
        )
    };
    let canfile = f.canfile(&resources(&words_sha.hex(), ""));
    let canfile = canfile.to_str().expect("utf8");

    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("3 resources ("), "{}", out(&o));
    let lock = std::fs::read_to_string(canfile).expect("read");
    assert!(lock.contains("[lock.resources.words]"), "{lock}");
    assert!(lock.contains("[lock.resources.words.license]"), "{lock}");
    assert!(lock.contains(&format!("size = {}", 70u64 << 20)), "{lock}");

    // Built twice at the same source time: the same can (compared below).
    let epoch = [("SOURCE_DATE_EPOCH", "1765584000")];
    for name in ["r1.can", "r2.can"] {
        let o = f.cant_with(&["build", canfile, "-o", name], &epoch);
        assert!(o.status.success(), "{}", out(&o));
        assert!(
            out(&o).contains("(1 stripped)"),
            "only the program: {}",
            out(&o)
        );
    }
    let (tree, sbom) = tree_and_sbom(&f.root.join("r1.can"));
    for (path, digest) in [
        ("opt/can/tool/data/words.txt", words_sha.hex()),
        ("opt/can/tool/bin/helper", elf_sha.hex()),
        ("opt/can/tool/data/big.bin", big_sha.hex()),
    ] {
        assert!(tree.contains(path), "{path}: {tree}");
        assert!(
            tree.contains(&format!("sha256:{digest}")),
            "{path} keeps its bytes: {tree}"
        );
    }
    assert!(
        tree.contains("opt/can/tool/licenses/words/LICENSE"),
        "{tree}"
    );
    // The incompressible resource is its own raw blob, named by its sha256.
    assert!(
        f.root
            .join("r1.can/blobs/sha256")
            .join(big_sha.hex())
            .is_file(),
        "raw blob"
    );
    // The SBOM lists each resource, owning its file, with its license.
    assert!(
        sbom.contains(&format!(
            "pkg:generic/words?checksum=sha256:{}&download_url=file://",
            words_sha.hex()
        )),
        "{sbom}"
    );
    assert!(sbom.contains("\"Apache-2.0\""), "{sbom}");
    let doc: serde_json::Value = serde_json::from_str(&sbom).expect("json");
    let license = doc["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|c| c["name"] == "opt/can/tool/licenses/words/LICENSE")
        .expect("the resource's license file");
    assert!(
        license["properties"][0]["value"]
            .as_str()
            .is_some_and(|p| p.starts_with("pkg:generic/words?")),
        "the license file belongs to the resource: {license}"
    );
    let digest = |name: &str| {
        let o = f.cant(&["inspect", name]);
        out(&o)
            .lines()
            .find(|l| l.starts_with("manifest:"))
            .map(str::to_owned)
            .unwrap_or_default()
            .replace(name, "")
    };
    assert_eq!(digest("./r1.can"), digest("./r2.can"));
    // The can runs, and sees its resources at $CAN/opt/can/tool/....
    let o = f.cant(&[
        "run",
        f.root.join("r1.can").to_str().expect("utf8"),
        "--version",
    ]);
    assert!(o.status.success(), "{}", out(&o));

    // A wrong hash fails the lock, naming the resource.
    let canfile2 = f.canfile(&resources(&"0".repeat(64), ""));
    let o = f.cant(&["build", "--lock", canfile2.to_str().expect("utf8")]);
    assert!(!o.status.success());
    assert!(out(&o).contains("resource words:"), "{}", out(&o));

    // An exclude pattern that would drop a resource fails the build.
    let c = f.canfile(&resources(&words_sha.hex(), "exclude = [\"**/*.txt\"]"));
    let c = c.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", c, "-o", "x.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("resource words: build.exclude"),
        "{}",
        out(&o)
    );

    // A resource can't replace a file from the source.
    let c = f.canfile(&format!(
        "\n[[build.resources]]\nname = \"clash\"\nurl = \"file://{}\"\nsha256 = \"{}\"\npath = \"tool\"\n",
        words.display(),
        words_sha.hex()
    ));
    let c = c.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", c, "-o", "y.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("resource clash: `tool` is already in the can"),
        "{}",
        out(&o)
    );

    // After the lock, a resource or its license that changed fails the build, naming it
    // (with an empty download cache, so the build fetches them again).
    let cache = f.home.join(".cache/cantainer/build/downloads");
    let c = f.canfile(&resources(&words_sha.hex(), ""));
    let c = c.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let build_fails_with = |want: &str| {
        std::fs::remove_dir_all(&cache).expect("clear the cache");
        let o = f.cant(&["build", c, "-o", "z.can"]);
        assert!(!o.status.success());
        assert!(out(&o).contains(want), "{want}: {}", out(&o));
    };
    std::fs::write(&words_license, b"changed\n").expect("write");
    build_fails_with("resource words's license:");
    std::fs::write(&words_license, b"Apache License 2.0\n").expect("write");
    std::fs::write(&words, b"changed\n").expect("write");
    build_fails_with("resource words:");
    std::fs::write(&words, b"alpha\nbeta\n").expect("write");

    // A lock whose resource table was removed by hand.
    let text = std::fs::read_to_string(c).expect("read");
    let mut skip = false;
    let edited: String = text
        .lines()
        .filter(|l| {
            if l.starts_with('[') {
                skip = l.starts_with("[lock.resources.words");
            }
            !skip
        })
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(c, edited).expect("write");
    let o = f.cant(&["build", c, "-o", "z.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("the lock has no resource words"),
        "{}",
        out(&o)
    );

    // A license that can't be fetched fails the lock, naming the resource.
    std::fs::remove_file(&words_license).expect("rm");
    let o = f.cant(&["build", "--lock", c]);
    assert!(!o.status.success());
    assert!(out(&o).contains("resource words's license:"), "{}", out(&o));
}

/// `cant` with a Go module list appended at a 16-byte boundary, as a Go 1.18+ program
/// carries it in `.go.buildinfo` (`go version -m`): still a runnable ELF for this machine.
fn go_program(dir: &Path, info: &str) -> PathBuf {
    let mut b = std::fs::read(CANT).expect("read cant");
    b.resize(b.len().next_multiple_of(16), 0);
    b.extend_from_slice(b"\xff Go buildinf:");
    b.extend_from_slice(&[8, 2]);
    b.extend_from_slice(&[0u8; 16]);
    let framed = format!("{}{info}{}", "0".repeat(16), "1".repeat(16));
    for s in ["go1.25.3", framed.as_str()] {
        let mut n = s.len();
        loop {
            let byte = (n & 0x7f) as u8;
            n >>= 7;
            b.push(if n == 0 { byte } else { byte | 0x80 });
            if n == 0 {
                break;
            }
        }
        b.extend_from_slice(s.as_bytes());
    }
    let p = dir.join("go-tool");
    std::fs::write(&p, b).expect("write");
    std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("chmod");
    p
}

#[test]
fn a_go_programs_modules_are_locked_with_licenses_and_listed_in_the_sbom() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let program = go_program(
        &f.root,
        "path\texample.com/tool/cmd/tool\n\
         mod\texample.com/tool\t(devel)\t\n\
         dep\tgithub.com/hashicorp/go-version\tv1.9.0\th1:ver=\n\
         dep\tgolang.org/x/sys\tv0.30.0\th1:sys=\n\
         dep\texample.com/unknown\tv0.1.0\th1:unk=\n\
         dep\texample.com/tool/internal\t(devel)\t\n",
    );
    // deps.dev knows two of the three modules.
    let answer = |module: &str, version: &str, licenses: &str| {
        let dir = f.root.join(format!(
            "depsdev/v3/systems/go/packages/{}/versions",
            module.replace('/', "%2F")
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join(version), format!("{{\"licenses\":{licenses}}}")).expect("write");
    };
    answer(
        "github.com/hashicorp/go-version",
        "v1.9.0",
        r#"["MPL-2.0"]"#,
    );
    answer("golang.org/x/sys", "v0.30.0", r#"["BSD-3-Clause"]"#);
    // The sources on the module proxy: the MPL module's, and the one whose license deps.dev
    // doesn't know (pinned as if it were copyleft).
    for (module, version) in [
        ("github.com/hashicorp/go-version", "v1.9.0"),
        ("example.com/unknown", "v0.1.0"),
    ] {
        let zip = f.root.join(format!("goproxy/{module}/@v"));
        std::fs::create_dir_all(&zip).expect("mkdir");
        std::fs::write(zip.join(format!("{version}.zip")), b"PK fixture").expect("write");
    }
    let license = f.file("LICENSE", b"MIT\n");
    f.archive(&[("tool", &program), ("LICENSE", &license)]);
    let canfile = f.canfile("");
    let canfile = canfile.to_str().expect("utf8");

    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains(&format!("4 Go modules in the program for {}", oci_arch())),
        "{}",
        out(&o)
    );
    let text = std::fs::read_to_string(canfile).expect("read");
    let arch = oci_arch();
    assert!(
        text.contains(&format!(
            "[lock.gomod.{arch}.\"github.com/hashicorp/go-version\"]\nversion = \"v1.9.0\"\n\
             sum = \"h1:ver=\"\nlicense = \"MPL-2.0\"\n\n\
             [lock.gomod.{arch}.\"github.com/hashicorp/go-version\".source]\n\
             url = \"file://{}/goproxy/github.com/hashicorp/go-version/@v/v1.9.0.zip\"\n",
            f.root.display()
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "[lock.gomod.{arch}.\"example.com/unknown\"]\nversion = \"v0.1.0\"\nsum = \"h1:unk=\"\n\n\
             [lock.gomod.{arch}.\"example.com/unknown\".source]\n\
             url = \"file://{}/goproxy/example.com/unknown/@v/v0.1.0.zip\"\n",
            f.root.display()
        )),
        "{text}"
    );
    // A license deps.dev knows and isn't copyleft: no source.
    assert!(
        !text.contains(&format!("[lock.gomod.{arch}.\"golang.org/x/sys\".source]")),
        "{text}"
    );
    // A module built from the program's own checkout: listed, no source of its own.
    assert!(
        text.contains(&format!(
            "[lock.gomod.{arch}.\"example.com/tool/internal\"]\nversion = \"(devel)\"\n"
        )) && !text.contains("example.com/tool/internal\".source]"),
        "{text}"
    );
    // The main module built from a checkout has no version: not listed.
    assert!(!text.contains("\"example.com/tool\""), "{text}");

    let o = f.cant(&["build", canfile, "-o", "tool.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let sbom = std::fs::read_dir(f.root.join("tool.can/blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("\"bomFormat\":\"CycloneDX\""))
        .expect("sbom");
    assert!(
        sbom.contains("\"purl\":\"pkg:golang/github.com/hashicorp/go-version@v1.9.0\""),
        "{sbom}"
    );
    assert!(sbom.contains("\"expression\":\"MPL-2.0\""), "{sbom}");
    assert!(sbom.contains("\"name\":\"cantainer:copyleft\""), "{sbom}");
    assert!(
        sbom.contains("/goproxy/github.com/hashicorp/go-version/@v/v1.9.0.zip\""),
        "{sbom}"
    );
}

#[test]
fn a_binary_programs_own_license_and_source_are_in_the_sbom() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"Mozilla Public License Version 2.0\n");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let src = f.file("tool-1.0.0.tar.gz", b"the program's source");
    let canfile = f.canfile(&format!(
        "spdx = \"MPL-2.0\"\nsource_url = \"file://{}/tool-{{version}}.tar.gz\"",
        f.root.display()
    ));
    let canfile = canfile.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("the program's source"), "{}", out(&o));
    let text = std::fs::read_to_string(canfile).expect("read");
    assert!(
        text.contains(&format!(
            "[lock.program_source]\nurl = \"file://{}\"\nsha256 = \"{}\"",
            src.display(),
            cant_store::Digest::of_bytes(b"the program's source").hex()
        )),
        "{text}"
    );
    let o = f.cant(&["build", canfile, "-o", "tool.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let sbom = std::fs::read_dir(f.root.join("tool.can/blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("\"bomFormat\":\"CycloneDX\""))
        .expect("sbom");
    let sbom: serde_json::Value = serde_json::from_str(&sbom).expect("json");
    let tool = sbom["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|c| c["name"] == "tool")
        .expect("tool");
    assert_eq!(tool["licenses"][0]["expression"], "MPL-2.0");
    assert_eq!(
        tool["externalReferences"][0]["url"],
        format!("file://{}", src.display())
    );
    assert!(
        tool["properties"]
            .as_array()
            .is_some_and(|p| p.iter().any(|p| p["name"] == "cantainer:copyleft")),
        "{tool}"
    );

    // Pushed (copyleft, with its source: allowed) and pulled with its sources.
    let Ok(registry) = std::env::var("CANT_TEST_REGISTRY") else {
        eprintln!("SKIP: CANT_TEST_REGISTRY not set");
        return;
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let reference = format!("{registry}/sources-{unique}/tool:1");
    let o = f.cant(&["push", "-q", "tool.can", &reference]);
    assert!(o.status.success(), "push: {}", out(&o));
    let cfg = f.home.join(".config/cantainer");
    std::fs::create_dir_all(&cfg).expect("mkdir");
    std::fs::write(
        cfg.join("policy.toml"),
        format!("[[trust]]\nmatch = \"{registry}/*\"\nsignature = \"none\"\n"),
    )
    .expect("write policy");
    let o = f.cant(&["pull", "-q", "--sources", &reference]);
    assert!(o.status.success(), "pull: {}", out(&o));
    assert!(out(&o).contains("\nsources: "), "{}", out(&o));
    // The program's own source is among them, byte for byte.
    fn files(dir: &Path, out: &mut Vec<Vec<u8>>) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                files(&p, out);
            } else if let Ok(b) = std::fs::read(&p) {
                out.push(b);
            }
        }
    }
    let mut got = Vec::new();
    files(&f.root.join("tool-1.0.0-sources"), &mut got);
    assert!(
        got.contains(&b"the program's source".to_vec()),
        "{}",
        out(&o)
    );

    // A catalog of it (cant catalog build, 14.6): pulled again at the Canfile's version, and
    // what it claims read from the can and the registry.
    let namespace = format!("{registry}/sources-{unique}");
    let at_version = format!("{namespace}/tool:1.0.0");
    let o = f.cant(&["push", "-q", "tool.can", &at_version, "--tag", "latest"]);
    assert!(o.status.success(), "push: {}", out(&o));
    let o = f.cant(&[
        "catalog",
        "build",
        "--name",
        "Test",
        "--namespace",
        &namespace,
        "--url",
        "https://example.com/cans/",
        "-o",
        "index.json",
        canfile,
    ]);
    assert!(o.status.success(), "catalog build: {}", out(&o));
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(f.root.join("index.json")).expect("read"))
            .expect("json");
    let e = &doc["cans"][0];
    assert_eq!(e["name"], "tool");
    assert_eq!(e["latest"], "1.0.0");
    // `tool:1`, pushed above, is the same can.
    assert_eq!(
        e["tags"],
        serde_json::json!({"1": "1.0.0", "latest": "1.0.0"})
    );
    assert!(e.get("signer").is_none(), "accepted unsigned: {e}");
    assert!(
        e["copyleft"].as_array().is_some_and(|c| !c.is_empty()),
        "{e}"
    );
    let platforms = e["versions"][0]["platforms"].as_array().expect("platforms");
    assert!(
        platforms
            .iter()
            .all(|p| p["size"].as_u64().is_some_and(|s| s > 0)),
        "{e}"
    );
    assert_eq!(doc["publisher"]["namespace"], namespace.as_str());
    // A catalog without its signature isn't checked further.
    let o = f.cant(&[
        "catalog",
        "check",
        "index.json",
        "--identity",
        "https://example.com/x",
    ]);
    assert_eq!(o.status.code(), Some(125));
    assert!(out(&o).contains("index.json.sigstore.json"), "{}", out(&o));
    // Without -o the catalog goes to stdout; an -o that can't be written is refused.
    let build = |output: Option<&str>| {
        let mut args = vec![
            "catalog",
            "build",
            "--name",
            "Test",
            "--namespace",
            &namespace,
            "--url",
            "https://example.com/cans/",
        ];
        if let Some(o) = output {
            args.extend(["-o", o]);
        }
        args.push(canfile);
        f.cant(&args)
    };
    let o = build(None);
    assert!(o.status.success(), "catalog build: {}", out(&o));
    let printed: serde_json::Value = serde_json::from_slice(&o.stdout).expect("json");
    assert_eq!(printed["cans"][0]["name"], "tool");
    let o = build(Some("missing/index.json"));
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
    assert!(out(&o).contains("missing/index.json"), "{}", out(&o));
    // A Canfile whose version isn't published.
    let text = std::fs::read_to_string(canfile).expect("read");
    std::fs::write(
        canfile,
        text.replacen("version = \"1.0.0\"", "version = \"9.9.9\"", 1),
    )
    .expect("write");
    let o = f.cant(&[
        "catalog",
        "build",
        "--name",
        "T",
        "--namespace",
        &namespace,
        canfile,
    ]);
    assert_eq!(o.status.code(), Some(125), "{}", out(&o));
}

/// A package's small files travel as one bundle, and a pull doesn't download a bundle whose
/// files are already in the store. Needs a registry (CANT_TEST_REGISTRY).
#[test]
fn bundles_are_not_downloaded_twice() {
    if !supported() {
        return;
    }
    let Ok(registry) = std::env::var("CANT_TEST_REGISTRY") else {
        eprintln!("SKIP: CANT_TEST_REGISTRY not set");
        return;
    };
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    let mut members: Vec<(String, PathBuf)> = Vec::new();
    for i in 0..30 {
        members.push((
            format!("data/f{i:02}.txt"),
            f.file(&format!("f{i}"), format!("{i}\n").repeat(40).as_bytes()),
        ));
    }
    let mut list: Vec<(&str, &Path)> = vec![("tool", Path::new(CANT)), ("LICENSE", &license)];
    list.extend(members.iter().map(|(n, p)| (n.as_str(), p.as_path())));
    f.archive(&list);
    let canfile = f.canfile("include = [\"data\"]\n");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "b.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let reference = format!("{registry}/bundles-{unique}/tool:1");
    let o = f.cant(&["push", "-q", "b.can", &reference]);
    assert!(o.status.success(), "push: {}", out(&o));
    // Unsigned: accepted only through the user's trust policy.
    let cfg = f.home.join(".config/cantainer");
    std::fs::create_dir_all(&cfg).expect("mkdir");
    std::fs::write(
        cfg.join("policy.toml"),
        format!("[[trust]]\nmatch = \"{registry}/*\"\nsignature = \"none\"\n"),
    )
    .expect("write policy");
    let o = f.cant(&["pull", "-q", &reference]);
    assert!(o.status.success(), "pull: {}", out(&o));
    // Again: only the config, the tree and the SBOM; the bundle's files are all here.
    let o = f.cant(&["pull", "-q", &reference]);
    assert!(out(&o).contains("3 blobs downloaded"), "{}", out(&o));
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
    // Locking reads the program (for its libraries), so it's refused there already.
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(
        out(&o).contains("is not a 64-bit Linux executable"),
        "{}",
        out(&o)
    );

    // The program named by build.run isn't in the archive.
    f.archive(&[("other-name", Path::new(CANT)), ("LICENSE", &license)]);
    let o = f.cant(&["build", "--lock", canfile]);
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
    // Distributions ship libc already stripped (no symbol table), and those are left as they
    // are; give this one a symbol table (objcopy comes with strip's binutils) so it's stripped.
    let unstripped = f.root.join("libc.so.6");
    let o = Command::new("objcopy")
        .arg("--add-symbol=cant_test_symbol=.text:0")
        .arg(&lib)
        .arg(&unstripped)
        .output()
        .expect("objcopy");
    assert!(o.status.success(), "{}", out(&o));
    f.archive(&[
        ("tool", Path::new(CANT)),
        ("lib/libc.so.6", &unstripped),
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

    // A Canfile that builds only for the other architecture: this machine's program is refused
    // when locking (its libraries would be resolved for the wrong machine)…
    let archive = f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let url = format!("file://{}", archive.display());
    let canfile = f.canfile_with(&url, &format!("{{ {other} = \"x\" }}"), "");
    let canfile = canfile.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(
        out(&o).contains(&format!("is not built for {other}")),
        "{}",
        out(&o)
    );
    // …and with a program for that machine it locks, but doesn't build here.
    let mut foreign = vec![0u8; 64];
    foreign[..6].copy_from_slice(b"\x7fELF\x02\x01");
    foreign[16] = 2;
    let machine: u16 = if other == "arm64" { 183 } else { 62 };
    foreign[18..20].copy_from_slice(&machine.to_le_bytes());
    let foreign = f.file("foreign", &foreign);
    f.archive(&[("tool", &foreign), ("LICENSE", &license)]);
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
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

    // The same file beside the program: stripped, so it fails the build, unless `exclude`
    // drops it, as a wheel's program for another architecture is dropped (markitdown-mcp).
    f.archive(&[
        ("tool", Path::new(CANT)),
        ("helper/extra", &broken),
        ("LICENSE", &license),
    ]);
    let canfile = f.canfile("include = [\"helper\"]\n");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());
    let o = f.cant(&["build", canfile, "-o", "x.can"]);
    assert!(out(&o).contains("strip helper/extra:"), "{}", out(&o));
    let canfile = f.canfile("include = [\"helper\"]\nexclude = [\"**/helper/extra\"]\n");
    let canfile = canfile.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", canfile, "-o", "x.can"]);
    assert!(o.status.success(), "{}", out(&o));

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

    // A lock without the pinned strip, or with only part of it, is refused: never the host's.
    let canfile = f.canfile("");
    assert!(
        f.cant(&["build", "--lock", canfile.to_str().expect("utf8")])
            .status
            .success()
    );
    let locked = std::fs::read_to_string(&canfile).expect("read");
    let marker = "# --- generated by `cant build --lock`; do not edit below this line ---\n";
    let (human, generated) = locked.split_once(marker).expect("a lock");
    let rewrite = |doc: &toml::Table| {
        let text = format!("{human}{marker}{}", toml::to_string(doc).expect("toml"));
        std::fs::write(&canfile, text).expect("write");
    };
    let mut doc: toml::Table = toml::from_str(generated).expect("toml");
    let tools = doc["lock"]["tools"].as_table().expect("tools").clone();
    doc["lock"].as_table_mut().expect("lock").remove("tools");
    rewrite(&doc);
    let o = f.cant(&["build", canfile.to_str().expect("utf8"), "-o", "f.can"]);
    assert!(
        out(&o).contains("the lock has no pinned strip for"),
        "{}",
        out(&o)
    );
    let mut partial = tools.clone();
    for (_, pins) in partial.iter_mut() {
        // strip without the libraries it links.
        pins.as_table_mut()
            .expect("pins")
            .retain(|name, _| name.starts_with("binutils"));
    }
    doc["lock"]
        .as_table_mut()
        .expect("lock")
        .insert("tools".into(), toml::Value::Table(partial));
    rewrite(&doc);
    let o = f.cant(&["build", canfile.to_str().expect("utf8"), "-o", "f.can"]);
    assert!(
        out(&o).contains("the pinned strip is incomplete"),
        "{}",
        out(&o)
    );

    // `run` isn't part of the lock: a program the source doesn't have is refused when building.
    let canfile = f.canfile("");
    assert!(
        f.cant(&["build", "--lock", canfile.to_str().expect("utf8")])
            .status
            .success()
    );
    let text = std::fs::read_to_string(&canfile).expect("read");
    std::fs::write(
        &canfile,
        text.replacen("run = \"tool\"", "run = \"nope\"", 1),
    )
    .expect("write");
    let o = f.cant(&["build", canfile.to_str().expect("utf8"), "-o", "e.can"]);
    assert!(
        out(&o).contains("the source has no `nope` (build.run)"),
        "{}",
        out(&o)
    );
}

fn manifest_digest(o: &Output) -> String {
    let text = out(o);
    let at = text.find("manifest sha256:").expect("digest in output");
    text[at..at + 16 + 64].to_string()
}

#[test]
fn builds_of_a_committed_canfile_are_reproducible() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let canfile = f.canfile("");
    let canfile = canfile.to_str().expect("utf8");
    assert!(f.cant(&["build", "--lock", canfile]).status.success());

    // Outside git: built, but the time is now, and it says so.
    let o = f.cant(&["build", canfile, "-o", "now.can"]);
    assert!(out(&o).contains("not reproducible"), "{}", out(&o));

    let git = |args: &[&str]| {
        Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .arg("-C")
            .arg(&f.root)
            .args(args)
            .env("GIT_AUTHOR_DATE", "@1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "@1700000000 +0000")
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !(git(&["init", "-q"]) && git(&["add", "Canfile"]) && git(&["commit", "-q", "-m", "x"])) {
        return; // no git here
    }
    let one = f.cant(&["build", canfile, "-o", "one.can"]);
    let two = f.cant(&["build", canfile, "-o", "two.can"]);
    assert!(
        one.status.success() && two.status.success(),
        "{}",
        out(&one)
    );
    assert!(!out(&one).contains("not reproducible"), "{}", out(&one));
    assert_eq!(manifest_digest(&one), manifest_digest(&two));
    let index = |n: &str| std::fs::read(f.root.join(n).join("index.json")).expect("index");
    assert_eq!(index("one.can"), index("two.can"));

    // Traceable: the repository (never its credentials) and the Canfile's commit.
    assert!(git(&[
        "remote",
        "add",
        "origin",
        "https://x-access-token:secret@github.com/cantainer/cans.git"
    ]));
    let o = f.cant(&["build", canfile, "-o", "traced.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let annotations = manifest_annotations(&f.root.join("traced.can"));
    assert_eq!(
        annotations["org.opencontainers.image.source"],
        "https://github.com/cantainer/cans"
    );
    let revision = annotations["org.opencontainers.image.revision"]
        .as_str()
        .expect("revision");
    assert_eq!(revision.len(), 40, "{revision}");
    assert!(
        !std::fs::read_to_string(f.root.join("traced.can/index.json"))
            .expect("index")
            .contains("secret")
    );

    // Uncommitted changes: built, but not called reproducible, and no revision.
    let text = std::fs::read_to_string(canfile).expect("read");
    std::fs::write(canfile, format!("{text}\n# changed, not committed\n")).expect("write");
    let o = f.cant(&["build", canfile, "-o", "dirty.can"]);
    assert!(out(&o).contains("uncommitted changes"), "{}", out(&o));
    assert!(
        manifest_annotations(&f.root.join("dirty.can"))
            .get("org.opencontainers.image.revision")
            .is_none()
    );
}

/// The annotations of a single-platform can's manifest.
fn manifest_annotations(can: &Path) -> serde_json::Map<String, serde_json::Value> {
    let blob = |d: &serde_json::Value| -> serde_json::Value {
        let hex = d.as_str().expect("digest").trim_start_matches("sha256:");
        serde_json::from_slice(&std::fs::read(can.join("blobs/sha256").join(hex)).expect("blob"))
            .expect("json")
    };
    let top: serde_json::Value =
        serde_json::from_slice(&std::fs::read(can.join("index.json")).expect("index"))
            .expect("json");
    let index = blob(&top["manifests"][0]["digest"]);
    let manifest = blob(&index["manifests"][0]["digest"]);
    manifest["annotations"]
        .as_object()
        .expect("annotations")
        .clone()
}

#[test]
fn a_node_canfile_explains_without_the_network() {
    let f = Fixture::new();
    let path = f.root.join("Canfile");
    std::fs::write(
        &path,
        "canfile_version = 0\nname = \"m\"\nversion = \"1.0.0\"\ndescription = \"d\"\n\
         [build]\nruntime = \"node@24.22.3\"\nnpm = \"m@1.0.0\"\nrun = \"index.js\"\n",
    )
    .expect("write");
    let o = f.cant(&["build", "--explain", path.to_str().expect("utf8")]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("added by the node preset:"), "{}", out(&o));
}

/// Needs the network (nodejs.org, registry.npmjs.org, GitHub):
/// `cargo test -p cantainer --test build -- --ignored node_overrides`.
#[test]
#[ignore = "needs the network"]
fn node_overrides_raise_a_package_in_the_lock_and_the_can() {
    if !supported() {
        return;
    }
    let f = Fixture::online();
    let path = f.root.join("Canfile");
    let canfile_text = |overrides: &str| {
        format!(
            "canfile_version = 0\nname = \"server-memory\"\nversion = \"2.2.1\"\n\
             description = \"MCP memory server\"\n[build]\nruntime = \"node@24.22.3\"\n\
             npm = \"@modelcontextprotocol/server-memory@2.2.1\"\nrun = \"dist/index.js\"\n\
             license = \"https://raw.githubusercontent.com/modelcontextprotocol/servers/b502fd9fc711de7285977396db3b8a732d1c9f64/LICENSE\"\n\
             [build.overrides]\n{overrides}\n\
             [capabilities]\nfs.rw = [\"~/data\"]\n"
        )
    };
    let canfile = path.to_str().expect("utf8");
    // One that matches nothing in the tree is refused when locking.
    std::fs::write(&path, canfile_text("left-pad = \"1.3.0\"")).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("left-pad@1.3.0 matches nothing"),
        "{}",
        out(&o)
    );

    // server-memory 2.2.1 asks for zod ^4.2.0; npm would take the newest 4.x.
    std::fs::write(&path, canfile_text("zod = \"4.2.1\"")).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    let locked = std::fs::read_to_string(&path).expect("read");
    assert!(
        locked.contains("[lock.npm.\"node_modules/zod\"]\nversion = \"4.2.1\""),
        "{locked}"
    );
    assert!(locked.contains("[lock.inputs.overrides]"), "{locked}");
    // npm ci takes the same overrides: the can carries that version.
    let o = f.cant(&["build", canfile, "-o", "mem.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let sbom = std::fs::read_dir(f.root.join("mem.can/blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("\"bomFormat\":\"CycloneDX\""))
        .expect("sbom");
    assert!(sbom.contains("pkg:npm/zod@4.2.1"), "{sbom}");
}

/// Needs the network (nodejs.org, registry.npmjs.org, GitHub):
/// `cargo test -p cantainer --test build -- --ignored node`.
#[test]
#[ignore = "needs the network"]
fn a_node_mcp_server_is_locked_built_and_answers() {
    if !supported() {
        return;
    }
    let f = Fixture::online();
    let path = f.root.join("Canfile");
    std::fs::write(
        &path,
        "canfile_version = 0\nname = \"server-memory\"\nversion = \"2.2.1\"\n\
         description = \"MCP memory server\"\n[build]\nruntime = \"node@24.22.3\"\n\
         npm = \"@modelcontextprotocol/server-memory@2.2.1\"\nrun = \"dist/index.js\"\n\
         license = \"https://raw.githubusercontent.com/modelcontextprotocol/servers/b502fd9fc711de7285977396db3b8a732d1c9f64/LICENSE\"\n\
         [build.darwin]\n\
         [capabilities]\nfs.rw = [\"~/data\"]\n\
         [env]\nset = { MEMORY_FILE_PATH = \"~/data/memory.jsonl\" }\n",
    )
    .expect("write");
    let canfile = path.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("npm packages"), "{}", out(&o));
    let o = f.cant(&["build", canfile, "-o", "mem.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["inspect", "mem.can"]);
    assert!(
        out(&o).contains("env set OPENSSL_CONF=/dev/null: Node reads"),
        "{}",
        out(&o)
    );
    let sbom = std::fs::read_dir(f.root.join("mem.can/blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("\"bomFormat\":\"CycloneDX\""))
        .expect("sbom");
    assert!(sbom.contains("\"purl\":\"pkg:npm/zod@"), "{sbom}");
    assert!(sbom.contains("\"expression\":\"MIT\""), "{sbom}");
    assert!(sbom.contains("pkg:generic/node@24.22.3"), "{sbom}");

    // The macOS can: darwin's own node, npm told the Mac's platform, from the same lock.
    let o = f.cant(&[
        "build",
        canfile,
        "--platform",
        "darwin/arm64",
        "-o",
        "mem-mac.can",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    assert_eq!(platforms(&f.root.join("mem-mac.can")), ["darwin/arm64"]);

    std::fs::create_dir_all(f.home.join("data")).expect("mkdir");
    let mut child = Command::new(CANT)
        .args(["run", "mem.can"])
        .current_dir(&f.root)
        .env_clear()
        .env("HOME", &f.home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("run");
    let stdout = mcp_tools(&mut child);
    assert!(stdout.contains("create_entities"), "{stdout}");

    // `run` isn't part of the lock: a file the package doesn't have is refused at build time.
    let locked = std::fs::read_to_string(&path).expect("read");
    std::fs::write(
        &path,
        locked.replacen("run = \"dist/index.js\"", "run = \"dist/nope.js\"", 1),
    )
    .expect("write");
    let o = f.cant(&["build", canfile, "-o", "nope.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("@modelcontextprotocol/server-memory has no `dist/nope.js` (build.run)"),
        "{}",
        out(&o)
    );
    // A version npm can't find is refused when locking, with npm's own words.
    std::fs::write(&path, locked.replace("2.2.1", "0.0.0-nope")).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(!o.status.success());
    assert!(out(&o).contains("npm couldn't resolve"), "{}", out(&o));
}

/// Sends MCP `initialize` and `tools/list` to a server and returns what it wrote to stdout up to
/// the `tools/list` answer, waiting for it as long as it takes (at most two minutes: a server
/// starting under coverage instrumentation, beside other builds, can take a while). Then closes
/// stdin and ends the server.
fn mcp_tools(child: &mut std::process::Child) -> String {
    use std::io::{BufRead as _, Write as _};
    let mut stdin = child.stdin.take().expect("stdin");
    stdin
        .write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"t\",\"version\":\"0\"}}}\n\
              {\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n\
              {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        )
        .expect("write");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let mut text = String::new();
    while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
        let Ok(line) = rx.recv_timeout(left) else {
            break; // the server ended, or time is up
        };
        text.push_str(&line);
        text.push('\n');
        if line.contains("\"id\":2") {
            break;
        }
    }
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        text.contains("\"id\":2"),
        "no answer to tools/list:\n{text}"
    );
    text
}

/// A pure wheel in a directory, as `CANT_BUILD_PYPI_FIND_LINKS` reads them: `files` (path in the
/// wheel, contents) plus its metadata (MIT) and license.
fn local_wheel(dir: &Path, name: &str, version: &str, files: &[(&str, &str)]) {
    use std::io::Write as _;
    std::fs::create_dir_all(dir).expect("mkdir");
    let info = format!("{name}-{version}.dist-info");
    let path = dir.join(format!("{name}-{version}-py3-none-any.whl"));
    let mut z = zip::ZipWriter::new(std::fs::File::create(&path).expect("create"));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let metadata = format!(
        "Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n\
         License-Expression: MIT\nLicense-File: LICENSE\n"
    );
    let wheel =
        "Wheel-Version: 1.0\nGenerator: cant tests\nRoot-Is-Purelib: true\nTag: py3-none-any\n";
    let mut all: Vec<(String, String)> = files
        .iter()
        .map(|(p, c)| (p.to_string(), c.to_string()))
        .collect();
    all.push((format!("{info}/METADATA"), metadata));
    all.push((format!("{info}/WHEEL"), wheel.into()));
    all.push((format!("{info}/licenses/LICENSE"), "MIT License\n".into()));
    let record: String = all
        .iter()
        .map(|(p, _)| format!("{p},,\n"))
        .chain([format!("{info}/RECORD,,\n")])
        .collect();
    all.push((format!("{info}/RECORD"), record));
    for (p, c) in &all {
        z.start_file(p.as_str(), opts).expect("start");
        z.write_all(c.as_bytes()).expect("write");
    }
    z.finish().expect("finish");
}

/// Needs the network for CPython (python-build-standalone on GitHub) and snapshot.debian.org; the
/// wheels come from a local index (`CANT_BUILD_PYPI_FIND_LINKS`, debug builds only).
#[test]
#[ignore = "needs the network"]
fn a_wheel_from_a_local_index_and_a_file_that_doesnt_compile() {
    if !supported() {
        return;
    }
    let f = Fixture::online();
    let index = f.root.join("wheels");
    local_wheel(
        &index,
        "cantest",
        "1.0",
        &[
            ("cantest/__init__.py", ""),
            ("cantest/__main__.py", "print('hello from the wheel')\n"),
            // Python 2, as some packages still ship (olefile's olefile2.py): left as source.
            ("cantest/old.py", "print 'python 2'\n"),
        ],
    );
    let path = f.root.join("Canfile");
    std::fs::write(
        &path,
        "canfile_version = 0\nname = \"cantest\"\nversion = \"1.0\"\n\
         description = \"a test wheel\"\n\
         [build]\nruntime = \"python@3.12.16+20261124\"\npypi = \"cantest==1.0\"\n\
         run = \"cantest\"\n[capabilities]\nnetwork = false\n[test]\nrun = []\n",
    )
    .expect("write");
    let canfile = path.to_str().expect("utf8");
    let links = index.to_str().expect("utf8");
    let vars = [("CANT_BUILD_PYPI_FIND_LINKS", links)];
    let o = f.cant_with(&["build", "--lock", canfile], &vars);
    assert!(o.status.success(), "{}", out(&o));
    let locked = std::fs::read_to_string(&path).expect("read");
    assert!(locked.contains("file://"), "{locked}");
    let o = f.cant_with(&["build", canfile, "-o", "t.can"], &vars);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("compileall: some files didn't compile") && out(&o).contains("old.py"),
        "{}",
        out(&o)
    );
    let o = f.cant(&["run", "t.can"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("hello from the wheel"), "{}", out(&o));
}

/// Needs the network (PyPI, python-build-standalone on GitHub, snapshot.debian.org):
/// `cargo test -p cantainer --test build -- --ignored python`.
#[test]
#[ignore = "needs the network"]
fn a_python_mcp_server_is_locked_built_and_answers() {
    if !supported() {
        return;
    }
    let f = Fixture::online();
    let path = f.root.join("Canfile");
    std::fs::write(
        &path,
        "canfile_version = 0\nname = \"mcp-server-fetch\"\nversion = \"2026.11.27\"\n\
         description = \"MCP fetch server\"\n\
         [build]\nruntime = \"python@3.12.16+20261124\"\npypi = \"mcp-server-fetch==2026.11.27\"\n\
         run = \"mcp_server_fetch\"\n\
         [capabilities]\nnetwork = true\n[test]\nmcp = true\n",
    )
    .expect("write");
    let canfile = path.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("wheels for amd64"), "{}", out(&o));
    // Every wheel whose license `cant` can't read has its source pinned, as a copyleft one
    // would (mcp-server-fetch has several: beautifulsoup4 and html5lib name theirs in words).
    let text = std::fs::read_to_string(&path).expect("read");
    let lock: toml::Value = toml::from_str(&text).expect("toml");
    let mut unknown = 0;
    for wheels in lock["lock"]["pypi"].as_table().expect("pypi").values() {
        for (name, w) in wheels.as_table().expect("wheels") {
            if w.get("license").is_none() {
                unknown += 1;
                assert!(
                    w.get("source").is_some(),
                    "{name}: no license and no source"
                );
            }
        }
    }
    assert!(
        unknown > 0,
        "no wheel without a license left to check:\n{text}"
    );
    let o = f.cant(&["build", canfile, "-o", "fetch.can"]);
    assert!(o.status.success(), "{}", out(&o));

    // It answers MCP, from its own CPython and wheels.
    let mut child = Command::new(CANT)
        .args(["run", "fetch.can"])
        .current_dir(&f.root)
        .env_clear()
        .env("HOME", &f.home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("run");
    let text = mcp_tools(&mut child);
    assert!(text.contains("\"name\":\"fetch\""), "{text}");

    // `run` isn't part of the lock: a module the package doesn't have is refused at build time.
    let locked = std::fs::read_to_string(&path).expect("read");
    std::fs::write(
        &path,
        locked.replacen("run = \"mcp_server_fetch\"", "run = \"no_such_module\"", 1),
    )
    .expect("write");
    let o = f.cant(&["build", canfile, "-o", "nope.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("the package has no module `no_such_module` to run with `python -m`"),
        "{}",
        out(&o)
    );
    // Its console script's entry point runs as well, through `python -c`.
    std::fs::write(
        &path,
        locked.replacen(
            "run = \"mcp_server_fetch\"",
            "run = \"mcp_server_fetch:main\"",
            1,
        ),
    )
    .expect("write");
    let o = f.cant(&["build", canfile, "-o", "entry.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let mut child = Command::new(CANT)
        .args(["run", "entry.can"])
        .current_dir(&f.root)
        .env_clear()
        .env("HOME", &f.home)
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("run");
    let text = mcp_tools(&mut child);
    assert!(text.contains("\"name\":\"fetch\""), "{text}");
    // An entry point whose module the package doesn't have is refused too.
    std::fs::write(
        &path,
        locked.replacen(
            "run = \"mcp_server_fetch\"",
            "run = \"no_such_module:main\"",
            1,
        ),
    )
    .expect("write");
    let o = f.cant(&["build", canfile, "-o", "nope2.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("no module `no_such_module` for the entry point `no_such_module:main`"),
        "{}",
        out(&o)
    );
    // A version pip can't find is refused when locking, with pip's own words.
    std::fs::write(&path, locked.replace("2026.11.27", "0.0.0")).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(!o.status.success());
    assert!(out(&o).contains("pip couldn't resolve"), "{}", out(&o));
}

/// Compiles C with this machine's `cc`; false (with a SKIP line) where there's none.
fn cc(args: &[&str], cwd: &Path) -> bool {
    match Command::new("cc").args(args).current_dir(cwd).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => panic!("cc {args:?}: {}", out(&o)),
        Err(_) => {
            eprintln!("SKIP: no cc");
            false
        }
    }
}

/// An archive laid out like llama.cpp's releases: the program finds its own library next to
/// it (`RUNPATH $ORIGIN/../lib`) through a soname link, and a plugin it loads with `dlopen`
/// needs a system library the program doesn't. The lock pins that system library and nothing
/// for the program's own; the can holds the plugin, the link as a copy, and the system library;
/// and the plugin loads in the can.
#[test]
fn an_archive_with_libraries_beside_the_program_and_plugins() {
    let Some(_) = debian_mirror() else {
        eprintln!("SKIP: no strip for the local Debian mirror");
        return;
    };
    // The mirror has this machine's libz through `strip`; the test program doesn't link it.
    let Some(libz) = ["/usr/bin/strip", "/bin/strip"]
        .iter()
        .find_map(|s| cant_launch::resolve_libraries(&std::fs::canonicalize(s).ok()?).ok())
        .and_then(|r| {
            r.found
                .into_iter()
                .find(|(f, _)| f.file_name().is_some_and(|n| n == "libz.so.1"))
        })
        .map(|(f, _)| f)
    else {
        eprintln!("SKIP: this machine's strip doesn't use libz");
        return;
    };
    let f = Fixture::new();
    let src = f.root.join("src");
    for d in ["bin", "lib/plugins"] {
        std::fs::create_dir_all(src.join(d)).expect("mkdir");
    }
    f.file(
        "hello.c",
        b"#include <stdio.h>\nvoid hello(void) { puts(\"hello from libhello\"); }\n",
    );
    f.file(
        "plug.c",
        b"#include <stdio.h>\nvoid hello(void);\nconst char *zlibVersion(void);\n\
          void plug(void) { hello(); printf(\"plugin: zlib %s\\n\", zlibVersion()); }\n",
    );
    // It also looks for the plugin next to /proc/self/exe, as ggml looks for its CPU variants.
    f.file(
        "prog.c",
        b"#include <dlfcn.h>\n#include <libgen.h>\n#include <stdio.h>\n#include <unistd.h>\n\
          void hello(void);\n\
          int main(int argc, char **argv) {\n  hello();\n  if (argc < 2) return 0;\n\
            void *h = dlopen(argv[1], RTLD_NOW);\n\
            if (!h) { fprintf(stderr, \"%s\\n\", dlerror()); return 2; }\n\
            ((void (*)(void))dlsym(h, \"plug\"))();\n\
            char exe[4096], p[4200];\n\
            ssize_t n = readlink(\"/proc/self/exe\", exe, sizeof exe - 1);\n\
            exe[n > 0 ? n : 0] = 0;\n\
            snprintf(p, sizeof p, \"%s/libplug.so\", dirname(exe));\n\
            printf(\"beside exe: %s\\n\", dlopen(p, RTLD_NOW) ? \"found\" : \"missing\");\n\
            return 0;\n}\n",
    );
    let root = f.root.to_str().expect("utf8").to_string();
    let libz = libz.to_str().expect("utf8");
    if !cc(
        &[
            "-shared",
            "-fPIC",
            "-Wl,-soname,libhello.so.1",
            "-o",
            "src/lib/libhello.so.1",
            "hello.c",
        ],
        &f.root,
    ) {
        return;
    }
    std::os::unix::fs::symlink("libhello.so.1", src.join("lib/libhello.so")).expect("symlink");
    assert!(cc(
        &[
            "-shared",
            "-fPIC",
            "-o",
            "src/lib/plugins/libplug.so",
            "plug.c",
            "-Lsrc/lib",
            "-lhello",
            libz,
            "-Wl,--enable-new-dtags,-rpath,$ORIGIN/..",
        ],
        &f.root,
    ));
    assert!(cc(
        &[
            "-o",
            "src/bin/prog",
            "prog.c",
            "-Lsrc/lib",
            "-lhello",
            "-Wl,--enable-new-dtags,-rpath,$ORIGIN/../lib",
        ],
        &f.root,
    ));
    f.file("src/bin/LICENSE", b"MIT\n");
    // Names beside_loader refuses: the loader's own, and a second libplug.so.
    let loader_name = if cfg!(target_arch = "x86_64") {
        "ld-linux-x86-64.so.2"
    } else {
        "ld-linux-aarch64.so.1"
    };
    // A static program, where the C library allows one: no loader to put files beside.
    f.file("static.c", b"int main(void) { return 0; }\n");
    let have_static = Command::new("cc")
        .args(["-static", "-o", "src/bin/static", "static.c"])
        .current_dir(&f.root)
        .output()
        .is_ok_and(|o| o.status.success());
    std::fs::create_dir_all(src.join("lib/extra")).expect("mkdir");
    f.file(&format!("src/lib/extra/{loader_name}"), b"not a loader\n");
    f.file("src/lib/extra/libplug.so", b"not a plugin\n");
    // The archive keeps the link as a link.
    let dist = f.root.join("dist");
    std::fs::create_dir_all(&dist).expect("mkdir");
    let archive = dist.join(format!("tool_Linux_{}.tar.gz", arch_name()));
    let gz = flate2::write::GzEncoder::new(
        std::fs::File::create(&archive).expect("create"),
        flate2::Compression::fast(),
    );
    let mut b = tar::Builder::new(gz);
    b.follow_symlinks(false);
    b.append_dir_all("tool", &src).expect("append");
    b.into_inner().expect("tar").finish().expect("gz");

    let canfile = |include: &str| {
        let path = f.root.join("Canfile");
        std::fs::write(
            &path,
            format!(
                "canfile_version = 0\nname = \"tool\"\nversion = \"1.0.0\"\n\
                 description = \"a test tool\"\n\n[build]\nruntime = \"binary\"\n\
                 url = \"file://{root}/dist/tool_Linux_{{arch}}.tar.gz\"\n\
                 arch = {{ {} = \"{}\" }}\nrun = \"tool/bin/prog\"\n{include}\n\
                 args = [\"$CAN/opt/can/tool/tool/lib/plugins/libplug.so\"]\n\n\
                 [capabilities]\nnetwork = false\n",
                oci_arch(),
                arch_name()
            ),
        )
        .expect("write");
        path.to_str().expect("utf8").to_string()
    };

    // Without `include`, the program's own library isn't there: the lock says which.
    let c = canfile("");
    let o = f.cant(&["build", "--lock", &c]);
    assert!(!o.status.success());
    assert!(out(&o).contains("libhello.so.1"), "{}", out(&o));

    let c = canfile("include = [\"tool/lib\"]");
    let o = f.cant(&["build", "--lock", &c]);
    assert!(o.status.success(), "{}", out(&o));
    let lock = std::fs::read_to_string(&c).expect("read");
    assert!(
        lock.contains("libz-so-1"),
        "the plugin's libz is pinned: {lock}"
    );
    assert!(
        !lock.contains("libhello"),
        "the program's own isn't: {lock}"
    );

    let o = f.cant(&["build", &c, "-o", "tool.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let (tree, _) = tree_and_sbom(&f.root.join("tool.can"));
    for p in [
        "opt/can/tool/tool/lib/libhello.so.1",
        "opt/can/tool/tool/lib/libhello.so",
        "opt/can/tool/tool/lib/plugins/libplug.so",
        "libz.so.1",
    ] {
        assert!(tree.contains(p), "{p}: {tree}");
    }
    let o = f.cant(&["run", f.root.join("tool.can").to_str().expect("utf8")]);
    assert!(o.status.success(), "{}", out(&o));
    let text = out(&o);
    assert!(text.contains("hello from libhello"), "{text}");
    assert!(text.contains("plugin: zlib "), "{text}");

    // beside_loader: the plugin in the loader's directory too, the same blob, claimed by the
    // program's package in the SBOM.
    let loader_dir = if cfg!(target_arch = "x86_64") {
        "lib64"
    } else {
        "lib"
    };
    // Two patterns may match one file (one copy), and a file that wasn't stripped (no
    // pedigree) may be copied too.
    let both = "include = [\"tool/lib\"]\n\
                beside_loader = [\"tool/lib/plugins/*.so\", \"tool/lib/plugins/libplug.so\", \"tool/bin/LICENSE\"]";
    let locked = |build: &str| {
        let c = canfile(build);
        let o = f.cant(&["build", "--lock", &c]);
        assert!(o.status.success(), "{}", out(&o));
        c
    };
    let c = locked(both);
    let o = f.cant(&["build", &c, "-o", "beside.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let can = f.root.join("beside.can");
    let (tree, sbom) = tree_and_sbom(&can);
    let tree: serde_json::Value = serde_json::from_str(&tree).expect("json");
    let digest = |path: &str| {
        tree["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .find(|e| e["path"] == path)
            .map(|e| e["digest"].clone())
            .unwrap_or_else(|| panic!("{path} isn't in the can: {tree}"))
    };
    let copy = format!("{loader_dir}/libplug.so");
    // The copies are packed but not named in the manifest's `[pack]`: their names differ per
    // architecture, and `cant merge` needs one manifest for every platform.
    let config = std::fs::read_dir(can.join("blobs/sha256"))
        .expect("ls")
        .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
        .find(|t| t.contains("manifest_version") && t.contains("[pack]"))
        .expect("the can's manifest");
    assert!(!config.contains(&format!("/{copy}")), "{config}");
    assert_eq!(
        digest(&copy),
        digest("opt/can/tool/tool/lib/plugins/libplug.so")
    );
    let sbom: serde_json::Value = serde_json::from_str(&sbom).expect("json");
    // The program's package claims the copy, which keeps the original's pedigree.
    let component = sbom["components"]
        .as_array()
        .expect("components")
        .iter()
        .find(|c| c["name"] == copy.as_str())
        .unwrap_or_else(|| panic!("{copy} isn't in the SBOM: {sbom}"));
    let claimed = component["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|p| {
            p["name"] == "cantainer:package"
                && p["value"]
                    .as_str()
                    .is_some_and(|v| v.starts_with("pkg:generic/tool@"))
        });
    assert!(component["pedigree"].is_object(), "{component}");
    assert!(claimed, "{copy} isn't tool's in the SBOM: {sbom}");

    // Where the program starts itself, /proc/self/exe is the program; where it runs through
    // the can's loader, it's the loader, and the plugin is there. A cant inside another is
    // forced through the loader: without CANT_POLICY it plans the direct start, and the
    // enclosing seccomp filter refuses `unshare`, as Docker's profile does.
    let can_s = can.to_str().expect("utf8");
    let o = f.cant(&["run", can_s]);
    assert!(o.status.success(), "{}", out(&o));
    let cant_bin = std::fs::canonicalize(CANT).expect("cant");
    let sh = f.root.join("sh.toml");
    std::fs::write(
        &sh,
        format!(
            "manifest_version = 1\nname = \"sh\"\nversion = \"0\"\n\
             [entrypoint]\npath = \"sh\"\n[args.options]\n\"-c\" = \"value\"\n\
             [capabilities]\nnetwork = false\n\
             exec = [\"{}\", \"~/.local/share/cantainer/cans\"]\n\
             fs.ro = [\"~/.local/share/cantainer\", \"{can_s}\"]\n\
             [env]\npass = [\"HOME\", \"LLVM_PROFILE_FILE\"]\n",
            cant_bin.display()
        ),
    )
    .expect("write");
    let inner = format!("unset CANT_POLICY; {} run {can_s}", cant_bin.display());
    let o = f.cant(&["run", sh.to_str().expect("utf8"), "-c", &inner]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("beside exe: found"), "{}", out(&o));

    // Refused: a pattern that matches nothing, a copy named like the loader, a static program.
    let c = locked("include = [\"tool/lib\"]\nbeside_loader = [\"tool/nothing/*\"]");
    let o = f.cant(&["build", &c, "-o", "none.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("build.beside_loader `tool/nothing/*` matches nothing in the"),
        "{}",
        out(&o)
    );
    for (pattern, says) in [
        ("tool/lib/extra/ld-*", "which is the loader"),
        ("**/libplug.so", "'s copy too"),
    ] {
        let c = locked(&format!(
            "include = [\"tool/lib\"]\nbeside_loader = [\"{pattern}\"]"
        ));
        let o = f.cant(&["build", &c, "-o", "clash.can"]);
        assert!(!o.status.success(), "{pattern}");
        assert!(out(&o).contains(says), "{pattern}: {}", out(&o));
    }
    if !have_static {
        eprintln!("SKIP: no static C library, so no static program");
        return;
    }
    let c = canfile("include = [\"tool/lib\"]\nbeside_loader = [\"tool/lib/plugins/*.so\"]");
    let text = std::fs::read_to_string(&c).expect("read");
    std::fs::write(
        &c,
        text.replace("run = \"tool/bin/prog\"", "run = \"tool/bin/static\""),
    )
    .expect("write");
    let o = f.cant(&["build", "--lock", &c]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", &c, "-o", "static.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("build.beside_loader: tool/bin/static is static"),
        "{}",
        out(&o)
    );
}

/// A darwin release archive at `<root>/dist/tool_Darwin_arm64.tar.gz` holding `members`.
fn darwin_archive(f: &Fixture, members: &[(&str, &Path)]) -> PathBuf {
    let dist = f.root.join("dist");
    std::fs::create_dir_all(&dist).expect("mkdir");
    let path = dist.join("tool_Darwin_arm64.tar.gz");
    let file = std::fs::File::create(&path).expect("create");
    let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    for (name, from) in members {
        b.append_path_with_name(from, name).expect("append");
    }
    b.into_inner().expect("tar").finish().expect("gz");
    path
}

/// The Canfile's `[build]` line for a darwin archive whose program is `run`.
fn darwin_table(f: &Fixture, run: &str) -> String {
    format!(
        "darwin = {{ url = \"file://{}/dist/tool_Darwin_{{arch}}.tar.gz\", arch = {{ arm64 = \"arm64\" }}, run = \"{run}\" }}",
        f.root.display()
    )
}

/// The config (manifest) digests of a can's platforms.
fn configs(can: &Path) -> Vec<String> {
    let read = |digest: &str| -> serde_json::Value {
        let hex = digest.trim_start_matches("sha256:");
        serde_json::from_slice(&std::fs::read(can.join("blobs/sha256").join(hex)).expect("blob"))
            .expect("json")
    };
    let top: serde_json::Value =
        serde_json::from_slice(&std::fs::read(can.join("index.json")).expect("index"))
            .expect("json");
    let index = read(top["manifests"][0]["digest"].as_str().expect("digest"));
    index["manifests"]
        .as_array()
        .expect("manifests")
        .iter()
        .map(|m| read(m["digest"].as_str().expect("d"))["config"]["digest"].to_string())
        .collect()
}

/// The platforms a can's index lists.
fn platforms(can: &Path) -> Vec<String> {
    let read = |digest: &str| -> serde_json::Value {
        let hex = digest.trim_start_matches("sha256:");
        serde_json::from_slice(&std::fs::read(can.join("blobs/sha256").join(hex)).expect("blob"))
            .expect("json")
    };
    let top: serde_json::Value =
        serde_json::from_slice(&std::fs::read(can.join("index.json")).expect("index"))
            .expect("json");
    let index = read(top["manifests"][0]["digest"].as_str().expect("digest"));
    index["manifests"]
        .as_array()
        .expect("manifests")
        .iter()
        .map(|m| {
            format!(
                "{}/{}",
                m["platform"]["os"].as_str().expect("os"),
                m["platform"]["architecture"].as_str().expect("arch")
            )
        })
        .collect()
}

#[test]
fn a_darwin_can_is_built_on_linux_from_upstreams_own_files() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    let macho = cant_pack::macho::fixture::arm64_program();
    let program = f.file("darwin-tool", &macho);
    let readme = f.file("README", b"read me\n");
    // Both archives ship `share/`: on Linux its ELF files would get their libraries
    // (`[pack] elf_roots`), a darwin build has none, so the platforms' `[pack]` differ whatever
    // the program is (a static `cant` needs no Debian copyright files).
    f.archive(&[
        ("tool", Path::new(CANT)),
        ("LICENSE", &license),
        ("share/README", &readme),
    ]);
    // Upstream's darwin archive keeps the program elsewhere: it goes to `build.run` in the can.
    darwin_archive(
        &f,
        &[
            ("macos/tool", &program),
            ("LICENSE", &license),
            ("share/README", &readme),
        ],
    );
    let canfile = f.canfile(&format!(
        "include = [\"share\"]\n{}",
        darwin_table(&f, "macos/tool")
    ));
    let canfile = canfile.to_str().expect("utf8");

    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("source for darwin/arm64"), "{}", out(&o));
    let text = std::fs::read_to_string(canfile).expect("read");
    assert!(text.contains("[lock.source.\"darwin/arm64\"]"), "{text}");
    // No system libraries or strip for darwin: macOS has its own, and nothing is stripped.
    assert!(!text.contains("[lock.libs.\"darwin/arm64\""), "{text}");
    assert!(!text.contains("[lock.tools.\"darwin/arm64\""), "{text}");
    let explain = f.cant(&["build", "--explain", canfile]);
    assert!(out(&explain).contains("darwin:"), "{}", out(&explain));

    let o = f.cant(&[
        "build",
        canfile,
        "--platform",
        "darwin/arm64",
        "-o",
        "tool-darwin.can",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("for darwin/arm64") && out(&o).contains("(0 stripped)"),
        "{}",
        out(&o)
    );
    assert!(out(&o).contains("run it on a Mac"), "{}", out(&o));
    let darwin = f.root.join("tool-darwin.can");
    assert_eq!(platforms(&darwin), ["darwin/arm64"]);
    let (tree, sbom) = tree_and_sbom(&darwin);
    // Upstream's bytes, at the label's path; no loader, no Debian files.
    let digest = cant_store::Digest::of_bytes(&macho).to_string();
    assert!(tree.contains("\"opt/can/tool/tool\""), "{tree}");
    assert!(tree.contains(&digest), "{tree}");
    for absent in ["usr/share/doc", "ld-linux", "\"loader\""] {
        assert!(!tree.contains(absent), "{absent}: {tree}");
    }
    assert!(
        sbom.contains("\"cantainer:platform\"") && sbom.contains("\"darwin/arm64\""),
        "{sbom}"
    );
    assert!(
        sbom.contains("macOS 14") && !sbom.contains("pkg:deb"),
        "{sbom}"
    );

    // The Linux build of the same Canfile, then both in one can.
    let o = f.cant(&["build", canfile, "-o", "tool-linux.can"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains(&format!("for linux/{}", oci_arch())),
        "{}",
        out(&o)
    );
    let o = f.cant(&[
        "merge",
        "tool-linux.can",
        "tool-darwin.can",
        "-o",
        "tool.can",
    ]);
    assert!(o.status.success(), "{}", out(&o));
    let merged = f.root.join("tool.can");
    assert_eq!(
        platforms(&merged),
        ["darwin/arm64".to_string(), format!("linux/{}", oci_arch())]
    );
    // Here, the merged can runs its Linux build.
    let o = f.cant(&["run", merged.to_str().expect("utf8"), "--version"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(
        String::from_utf8_lossy(&o.stdout).starts_with("cant "),
        "{}",
        out(&o)
    );

    // Its platforms' manifests differ in `[pack]` only (the Linux build ships Debian's
    // copyright files): a pull fetches both and installs.
    let c = configs(&merged);
    assert!(c.len() == 2 && c[0] != c[1], "{c:?}");
    let Ok(registry) = std::env::var("CANT_TEST_REGISTRY") else {
        eprintln!("SKIP: CANT_TEST_REGISTRY not set");
        return;
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let reference = format!("{registry}/darwin-{unique}/tool:1");
    let o = f.cant(&["push", "-q", "tool.can", &reference]);
    assert!(o.status.success(), "push: {}", out(&o));
    let cfg = f.home.join(".config/cantainer");
    std::fs::create_dir_all(&cfg).expect("mkdir");
    std::fs::write(
        cfg.join("policy.toml"),
        format!("[[trust]]\nmatch = \"{registry}/*\"\nsignature = \"none\"\n"),
    )
    .expect("write policy");
    let o = f.cant(&["pull", "-q", &reference]);
    assert!(o.status.success(), "pull: {}", out(&o));
    let o = f.cant(&["inspect", &reference]);
    assert!(o.status.success(), "inspect: {}", out(&o));
}

#[test]
fn a_darwin_program_published_as_one_gzipped_file_is_built() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    // Upstream's darwin download is the program alone, gzipped (`tool-darwin-arm64.gz`).
    let macho = cant_pack::macho::fixture::arm64_program();
    let dist = f.root.join("dist");
    std::fs::create_dir_all(&dist).expect("mkdir");
    let mut gz = flate2::write::GzEncoder::new(
        std::fs::File::create(dist.join("tool-darwin-arm64.gz")).expect("create"),
        flate2::Compression::fast(),
    );
    std::io::Write::write_all(&mut gz, &macho).expect("write");
    gz.finish().expect("gz");
    // No license file beside it: the Canfile names one by URL, as such recipes do.
    let canfile = f.canfile(&format!(
        "license = \"file://{root}/LICENSE\"\n\
         darwin = {{ url = \"file://{root}/dist/tool-darwin-{{arch}}.gz\", arch = {{ arm64 = \"arm64\" }} }}",
        root = f.root.display()
    ));
    let c = canfile.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", c, "--platform", "darwin/arm64", "-o", "x.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let (tree, _) = tree_and_sbom(&f.root.join("x.can"));
    // The decompressed program, byte for byte, at the label's path.
    assert!(tree.contains("\"opt/can/tool/tool\""), "{tree}");
    let digest = cant_store::Digest::of_bytes(&macho).to_string();
    assert!(tree.contains(&digest), "{tree}");
}

#[test]
fn darwin_builds_refuse_what_a_mac_wouldnt_run() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.file("LICENSE", b"MIT\n");
    f.archive(&[("tool", Path::new(CANT)), ("LICENSE", &license)]);

    // A Canfile without [build.darwin] doesn't build for it; unknown platforms and the other
    // Linux architecture are refused too.
    let canfile = f.canfile("");
    let c = canfile.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let other = if oci_arch() == "arm64" {
        "amd64"
    } else {
        "arm64"
    };
    for (platform, why) in [
        ("darwin/arm64", "add [build.darwin]"),
        (
            "windows/arm64",
            "cant builds linux/amd64, linux/arm64 and darwin/arm64",
        ),
        (
            &format!("linux/{other}") as &str,
            "a Linux can is built on its own architecture",
        ),
    ] {
        let o = f.cant(&["build", c, "--platform", platform, "-o", "x.can"]);
        assert!(!o.status.success(), "{platform}");
        assert!(out(&o).contains(why), "{platform}: {}", out(&o));
        assert!(!f.root.join("x.can").exists());
    }

    let with = f.canfile(&darwin_table(&f, "tool"));
    let c = with.to_str().expect("utf8");
    // An unsigned program would be killed at start on Apple silicon.
    let unsigned = f.file(
        "unsigned",
        &cant_pack::macho::fixture::thin(0x0100_000c, 0x2, false),
    );
    darwin_archive(&f, &[("tool", &unsigned), ("LICENSE", &license)]);
    let o = f.cant(&["build", "--lock", c]);
    assert!(!o.status.success());
    assert!(out(&o).contains("unsigned Mach-O"), "{}", out(&o));
    // A Linux program in the darwin archive.
    darwin_archive(&f, &[("tool", Path::new(CANT)), ("LICENSE", &license)]);
    let o = f.cant(&["build", "--lock", c]);
    assert!(!o.status.success());
    assert!(out(&o).contains("is not a macOS program"), "{}", out(&o));
    // A signed program whose archive also holds a Linux library: locks, but isn't packed.
    let program = f.file("darwin-tool", &cant_pack::macho::fixture::arm64_program());
    let lib = std::path::Path::new(CANT);
    darwin_archive(
        &f,
        &[
            ("tool", &program),
            ("lib/libx.so", lib),
            ("LICENSE", &license),
        ],
    );
    let with = f.canfile(&format!(
        "darwin = {{ url = \"file://{}/dist/tool_Darwin_{{arch}}.tar.gz\", arch = {{ arm64 = \"arm64\" }}, include = [\"lib\"] }}",
        f.root.display()
    ));
    let c = with.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", c, "--platform", "darwin/arm64", "-o", "x.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("is a Linux (ELF) file in a can for macOS"),
        "{}",
        out(&o)
    );
    assert!(!f.root.join("x.can").exists());
    // A program the darwin archive doesn't have.
    let with = f.canfile(&darwin_table(&f, "bin/missing"));
    let o = f.cant(&["build", "--lock", with.to_str().expect("utf8")]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("the source has no `bin/missing` (build.darwin.run)"),
        "{}",
        out(&o)
    );
    // A darwin archive with its program elsewhere and, shipped too, another file at
    // `build.run`.
    darwin_archive(
        &f,
        &[
            ("macos/tool", &program),
            ("tool", &program),
            ("LICENSE", &license),
        ],
    );
    let with = f.canfile(&format!(
        "darwin = {{ url = \"file://{}/dist/tool_Darwin_{{arch}}.tar.gz\", arch = {{ arm64 = \"arm64\" }}, run = \"macos/tool\", include = [\"tool\"] }}",
        f.root.display()
    ));
    let c = with.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", c]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", c, "--platform", "darwin/arm64", "-o", "x.can"]);
    assert!(!o.status.success());
    assert!(
        out(&o).contains("`tool` (build.run) is in the darwin archive too"),
        "{}",
        out(&o)
    );
}

/// `strip_top_dir` (15.6): an archive whose files are all in one top directory, of any name
/// (`tool-1.0.0-linux/bin/tool`), locks and builds with `run` under it; without the field, or
/// with files outside one directory, the program isn't found.
#[test]
fn a_wrapped_archive_is_built_with_its_top_directory_left_out() {
    if !supported() {
        return;
    }
    let f = Fixture::new();
    let license = f.root.join("LICENSE");
    std::fs::write(&license, "MIT\n").expect("write");
    let top = format!("tool-1.0.0-linux-{}", arch_name());
    f.archive(&[
        (&format!("{top}/bin/tool"), Path::new(CANT)),
        (&format!("{top}/LICENSE"), &license),
    ]);
    let wrapped = f.canfile("strip_top_dir = true\n");
    let text = std::fs::read_to_string(&wrapped).expect("read").replacen(
        "run = \"tool\"",
        "run = \"bin/tool\"",
        1,
    );
    std::fs::write(&wrapped, &text).expect("write");
    let canfile = wrapped.to_str().expect("utf8");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["build", canfile, "-o", "tool.can"]);
    assert!(o.status.success(), "{}", out(&o));
    let o = f.cant(&["run", "./tool.can", "--version"]);
    assert!(
        String::from_utf8_lossy(&o.stdout).starts_with("cant "),
        "{}",
        out(&o)
    );

    // Without the field, `bin/tool` isn't at the archive's top.
    std::fs::write(&wrapped, text.replacen("strip_top_dir = true\n", "", 1)).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    let o = if o.status.success() {
        f.cant(&["build", canfile, "-o", "tool.can"])
    } else {
        o
    };
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("has no `bin/tool` (build.run)"),
        "{}",
        out(&o)
    );

    // A file outside the top directory: not one to leave out.
    f.archive(&[
        (&format!("{top}/bin/tool"), Path::new(CANT)),
        ("LICENSE", &license),
    ]);
    std::fs::write(&wrapped, &text).expect("write");
    let o = f.cant(&["build", "--lock", canfile]);
    assert!(!o.status.success(), "{}", out(&o));
    assert!(
        out(&o).contains("build.strip_top_dir, but its files aren't all in one top directory"),
        "{}",
        out(&o)
    );
}
