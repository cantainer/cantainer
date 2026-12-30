//! Cans: redistributable cants (`design/CANS.md`, `spec/can-format.md`).
//!
//! - [`tree`]: the list of a can's files and how its program starts, with the spec's
//!   validation rules;
//! - [`layout`]: a can as an OCI image layout directory (`git.can/`);
//! - [`pack`]: `cant pack`, which builds a can from an installed program (Linux);
//! - [`install`]: verifies a can into the content-addressed store and builds its root (Linux);
//! - [`gc`]: removes what the store no longer needs, and the store lock (Linux).

#![forbid(unsafe_code)]

use std::path::PathBuf;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod gc;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod glob;
pub mod layout;
pub use cant_launch::macho;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod sbom;
pub mod tree;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod install;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod pack;

/// Errors packing, reading or installing a can.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The can (or the request) breaks a rule; every problem is listed.
    #[error("{}", .0.join("; "))]
    Invalid(Vec<String>),
    /// File system error.
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// Store error (a blob that doesn't match its digest, ...).
    #[error(transparent)]
    Store(#[from] cant_store::StoreError),
}

/// Now as RFC 3339 UTC (`2026-11-16T12:00:00Z`), or `SOURCE_DATE_EPOCH` if set.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn timestamp() -> String {
    let secs = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
    rfc3339(secs)
}

/// Seconds since 1970 as RFC 3339 UTC (`2026-11-29T00:00:00Z`).
/// An I/O error at `path`, for `map_err`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn io(path: &std::path::Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |e| Error::Io {
        path: path.to_path_buf(),
        source: e,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn rfc3339(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn rfc3339_known_values() {
        assert_eq!(super::rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(super::rfc3339(1_763_294_400), "2025-11-16T12:00:00Z");
        assert_eq!(super::rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn same_rights_compares_all_but_pack() {
        use crate::layout::same_rights;
        let base = b"name = \"t\"\n[pack]\ninclude = [\"/a\"]\n".to_vec();
        let other_pack = b"name = \"t\"\n[pack]\ninclude = [\"/b\"]\n".to_vec();
        let no_pack = b"name = \"t\"\n".to_vec();
        same_rights(&[base.clone(), other_pack, no_pack]).expect("same rights");
        same_rights(&[]).expect("nothing to compare");
        let extra = b"name = \"t\"\n[capabilities]\nnetwork = true\n".to_vec();
        let e = same_rights(&[base.clone(), extra]).expect_err("differs");
        assert!(e.to_string().contains("capabilities differs"), "{e}");
        let e = same_rights(&[base.clone(), vec![0xff]]).expect_err("not utf-8");
        assert!(e.to_string().contains("UTF-8"), "{e}");
        let e = same_rights(&[base, b"name = ".to_vec()]).expect_err("not toml");
        assert!(e.to_string().contains("manifest"), "{e}");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod roundtrip {
    use std::path::{Path, PathBuf};

    use cant_manifest::Manifest;

    use crate::Error;

    // GNU grep, not cat: on Ubuntu 26.04 cat is a uutils multi-call program that refuses to
    // run when /proc/self/exe isn't itself, as happens through the loader (CANS.md Decision C).
    // By its path where `cant` doesn't find it by name (NixOS, a Nix build).
    static GREP: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        if cant_policy::find_program("grep").is_some() {
            return BARE_GREP.into();
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        let grep = std::env::split_paths(&path)
            .map(|d| d.join("grep"))
            .find(|p| p.is_file())
            .expect("grep");
        BARE_GREP.replace("path = \"grep\"", &format!("path = {grep:?}"))
    });

    const BARE_GREP: &str = "manifest_version = 1\nname = \"grep\"\nversion = \"1.0\"\n\
                       [entrypoint]\npath = \"grep\"\n[args]\noperands = \"r\"\n";

    fn pack_grep(tmp: &Path) -> crate::pack::Packed {
        let m = Manifest::from_toml_str(&GREP).expect("manifest");
        crate::pack::pack(&m, tmp, &tmp.join("grep.can")).expect("pack")
    }

    #[test]
    fn pack_then_install_grep() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        assert!(packed.files >= 3, "grep, libc and the loader: {packed:?}");

        let data = tmp.join("data");
        let can = crate::install::install(&packed.dir, &data).expect("install");
        assert_eq!(
            can.manifest.entrypoint.path,
            format!("$CAN/{}", can.tree.entrypoint.path)
        );
        assert_eq!(can.manifest.manifest_version, 2);
        let program = can.root.join(&can.tree.entrypoint.path);
        assert!(program.is_file());
        let loader = can.tree.entrypoint.loader.as_ref().expect("cat is dynamic");
        assert!(can.root.join(loader).is_file());
        // Installing again finds it.
        let again = crate::install::install(&packed.dir, &data).expect("again");
        assert_eq!(again.dir, can.dir);

        // Format 4: file blobs that compress well are xz, each naming its file's digest; the
        // tree keeps the files' own digests, and what is installed is the files themselves.
        let reader = crate::layout::Reader::open(&packed.dir).expect("open");
        let c = reader.can().expect("can");
        assert_eq!(
            c.manifest.annotations[crate::layout::FORMAT_ANNOTATION],
            crate::layout::FORMAT
        );
        let gz: Vec<_> = c.manifest.layers[2..]
            .iter()
            .filter(|l| l.media_type == crate::layout::FILE_XZ_MEDIA_TYPE)
            .collect();
        assert!(!gz.is_empty(), "libraries compress");
        for l in &gz {
            let file: cant_store::Digest = l.annotations[crate::layout::FILE_DIGEST_ANNOTATION]
                .parse()
                .expect("file digest");
            let entry = can
                .tree
                .entries
                .iter()
                .find(|e| e.digest.as_deref() == Some(file.to_string().as_str()))
                .expect("the tree names the file");
            let installed = can.root.join(&entry.path);
            assert_eq!(cant_store::Digest::of_file(&installed).expect("hash"), file);
            assert!(l.size < entry.size.expect("size"), "smaller than the file");
        }
        assert!(packed.stored < packed.bytes, "{packed:?}");

        // Compression is deterministic: packing again gives the same can.
        let m = Manifest::from_toml_str(&GREP).expect("manifest");
        let twice = crate::pack::pack(&m, &tmp, &tmp.join("grep2.can")).expect("pack");
        let layers = |d: &Path| {
            crate::layout::Reader::open(d)
                .expect("open")
                .can()
                .expect("can")
                .manifest
                .layers
                .iter()
                .skip(2)
                .map(|l| l.digest.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(layers(&packed.dir), layers(&twice.dir));
        // The bundled loader runs the bundled cat with the bundled libc.
        let lib_path: Vec<String> = can
            .tree
            .entrypoint
            .library_path
            .iter()
            .map(|d| can.root.join(d).display().to_string())
            .collect();
        std::fs::write(tmp.join("hello"), "hi\n").expect("write");
        let out = std::process::Command::new(can.root.join(loader))
            .arg("--inhibit-cache")
            .arg("--library-path")
            .arg(lib_path.join(":"))
            .arg(&program)
            .arg("hi")
            .arg(tmp.join("hello"))
            .output()
            .expect("run");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hi\n", "{out:?}");
        let sbom = std::fs::read_to_string(can.dir.join("sbom.json")).expect("sbom");
        assert!(sbom.contains("\"specVersion\":\"1.6\""), "{sbom}");
    }

    #[test]
    fn tampered_layout_and_install_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        let data = tmp.join("data");

        // A blob in the layout changed: refused before anything is installed.
        let reader = crate::layout::Reader::open(&packed.dir).expect("open");
        let can = reader.can().expect("can");
        let file = can.manifest.layers[2].digest.parse().expect("digest");
        let blob = reader.blob_path(&file);
        let mut bytes = std::fs::read(&blob).expect("read");
        bytes[100] ^= 0xff;
        std::fs::write(&blob, &bytes).expect("write");
        // (A raw file blob fails the store's check; a compressed one, its own check first.)
        match crate::install::install(&packed.dir, &data) {
            Err(Error::Store(_)) => {}
            Err(Error::Invalid(e)) if e.join("").contains("doesn't match its digest") => {}
            other => panic!("expected a digest error, got {other:?}"),
        }
        bytes[100] ^= 0xff;
        std::fs::write(&blob, &bytes).expect("restore");

        // An installed program changed: refused when opened.
        let can = crate::install::install(&packed.dir, &data).expect("install");
        let program = can.root.join(&can.tree.entrypoint.path);
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut p = std::fs::read(&program).expect("read");
        p[200] ^= 0xff;
        std::fs::write(&program, &p).expect("tamper");
        assert!(crate::install::open_installed(&can.dir).is_err());
    }

    #[test]
    fn files_are_rehashed_when_their_stamp_changes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        let data = tmp.join("data");
        let can = crate::install::install(&packed.dir, &data).expect("install");
        let stamps = can.dir.join("stamps.json");
        // Opened as if 3 s later: the installed files have settled, so their stamps count.
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3);
        let open = |dir: &std::path::Path| crate::install::open_installed_at(dir, later);
        open(&can.dir).expect("open");
        let recorded = std::fs::read(&stamps).expect("the open records stamps");

        // Opening an unchanged can leaves the record alone.
        open(&can.dir).expect("open");
        assert_eq!(std::fs::read(&stamps).expect("read"), recorded);

        // A library (not the program or the loader) rewritten in place, same size: its ctime
        // changed, so it is hashed, and refused. Before stamps, only its size was checked.
        let lib = can
            .tree
            .entries
            .iter()
            .find(|e| {
                e.kind == crate::tree::Kind::File
                    && e.path != can.tree.entrypoint.path
                    && Some(e.path.as_str()) != can.tree.entrypoint.loader.as_deref()
            })
            .map(|e| can.root.join(&e.path))
            .expect("a library");
        let mode = std::fs::metadata(&lib).expect("meta").permissions().mode();
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let original = std::fs::read(&lib).expect("read");
        let mut bytes = original.clone();
        bytes[300] ^= 0xff;
        std::fs::write(&lib, &bytes).expect("tamper");
        assert!(open(&can.dir).is_err());

        // Restored: the stamp still differs (new ctime), the hash matches, the record is updated.
        std::fs::write(&lib, &original).expect("restore");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(mode)).expect("chmod");
        open(&can.dir).expect("restored");
        assert_ne!(std::fs::read(&stamps).expect("read"), recorded);

        // No record (a can installed before stamps): opens, and writes one.
        std::fs::remove_file(&stamps).expect("rm");
        open(&can.dir).expect("no record");
        assert!(stamps.is_file());

        // A malformed record counts as none.
        std::fs::write(&stamps, b"not json").expect("write");
        open(&can.dir).expect("bad record");
        assert_ne!(std::fs::read(&stamps).expect("read"), b"not json");
    }

    /// A can's files are hard links to the store's objects on Linux (clones on macOS:
    /// `sandbox_macos`'s `@rpath` test).
    #[test]
    fn installed_files_are_hard_links_to_the_store() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        let can = crate::install::install(&packed.dir, &tmp.join("data")).expect("install");
        for e in can
            .tree
            .entries
            .iter()
            .filter(|e| e.kind == crate::tree::Kind::File)
        {
            let at = can.root.join(&e.path);
            assert!(
                std::fs::metadata(&at).expect("meta").nlink() >= 2,
                "{}",
                at.display()
            );
        }
    }

    /// The window 0.0.52's OBS builds hit: a same-size rewrite in the same clock tick as the
    /// install keeps every stamp field. A file is trusted by its stamp only once it has
    /// settled, so a fresh install's files are hashed, whatever the clock's granularity.
    #[test]
    fn fresh_files_are_hashed_until_they_settle() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, SystemTime};
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        let data = tmp.join("data");
        let can = crate::install::install(&packed.dir, &data).expect("install");
        let stamps = can.dir.join("stamps.json");
        let record = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&stamps).expect("stamps")).expect("json")
        };
        // Just installed: nothing has settled, so nothing is recorded.
        let now = SystemTime::now();
        crate::install::open_installed_at(&can.dir, now).expect("open");
        assert_eq!(record()["version"], 2);
        assert_eq!(record()["files"], serde_json::json!({}));

        // A library (not the program or loader) rewritten, same size, at once: hashed, refused,
        // even if every stamp field were the same.
        let lib = can
            .tree
            .entries
            .iter()
            .find(|e| {
                e.kind == crate::tree::Kind::File
                    && e.path != can.tree.entrypoint.path
                    && Some(e.path.as_str()) != can.tree.entrypoint.loader.as_deref()
            })
            .map(|e| can.root.join(&e.path))
            .expect("a library");
        let mode = std::fs::metadata(&lib).expect("meta").permissions().mode();
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let original = std::fs::read(&lib).expect("read");
        let mut bytes = original.clone();
        bytes[300] ^= 0xff;
        std::fs::write(&lib, &bytes).expect("tamper");
        assert!(crate::install::open_installed_at(&can.dir, now).is_err());
        std::fs::write(&lib, &original).expect("restore");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(mode)).expect("chmod");

        // Settled (3 s later): recorded.
        let later = SystemTime::now() + Duration::from_secs(3);
        crate::install::open_installed_at(&can.dir, later).expect("open later");
        let files = record()["files"].as_object().expect("files").len();
        assert!(files > 2, "{files} stamps");

        // A record from 0.0.52 or earlier (no version) vouches for nothing: a library tampered
        // with is hashed and refused, though its stamp in the old record matches.
        let mut old = record();
        old.as_object_mut().expect("object").remove("version");
        std::fs::write(&stamps, serde_json::to_vec(&old).expect("json")).expect("write");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::write(&lib, &bytes).expect("tamper");
        let stamped = later + Duration::from_secs(3);
        // Every file's stamp as it is now (files with the same content share an inode, so the
        // tamper changed each of their paths): a record that matches everything on disk.
        let mut forged = old.clone();
        use std::os::unix::fs::MetadataExt;
        for e in can
            .tree
            .entries
            .iter()
            .filter(|e| e.kind == crate::tree::Kind::File)
        {
            let meta = std::fs::symlink_metadata(can.root.join(&e.path)).expect("meta");
            forged["files"][&e.path] = serde_json::json!({
                "dev": meta.dev(), "ino": meta.ino(), "size": meta.size(),
                "mtime": [meta.mtime(), meta.mtime_nsec()], "ctime": [meta.ctime(), meta.ctime_nsec()],
            });
        }
        std::fs::write(&stamps, serde_json::to_vec(&forged).expect("json")).expect("write");
        assert!(crate::install::open_installed_at(&can.dir, stamped).is_err());
        // The same matching stamp in a current record is trusted: what the version guards.
        forged["version"] = serde_json::json!(2);
        std::fs::write(&stamps, serde_json::to_vec(&forged).expect("json")).expect("write");
        crate::install::open_installed_at(&can.dir, stamped)
            .expect("a matching settled stamp is trusted");
    }

    /// A directory left where the can goes, not a finished install (no `complete`) and not
    /// empty: the new root can't be renamed there, its temporary copy is removed, and the
    /// leftover is refused when opened, never taken for the can.
    #[test]
    fn a_leftover_where_the_can_goes_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        let data = tmp.join("data");
        let can = crate::install::install(&packed.dir, &data).expect("install");
        std::fs::remove_dir_all(&can.dir).expect("rm");
        std::fs::create_dir_all(can.dir.join("root")).expect("mkdir");
        std::fs::write(can.dir.join("root/junk"), b"x").expect("write");
        assert!(crate::install::install(&packed.dir, &data).is_err());
        let cans = can.dir.parent().expect("cans");
        let left: Vec<_> = std::fs::read_dir(cans)
            .expect("ls")
            .map(|e| e.expect("entry").file_name())
            .filter(|n| n.to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// Writes `bytes` as a blob of `layout` and returns (digest, size).
    fn blob(layout: &Path, bytes: &[u8]) -> (String, u64) {
        let d = cant_store::Digest::of_bytes(bytes);
        std::fs::write(layout.join("blobs/sha256").join(d.hex()), bytes).expect("blob");
        (d.to_string(), bytes.len() as u64)
    }

    fn read_blob(layout: &Path, digest: &str) -> serde_json::Value {
        let hex = digest.trim_start_matches("sha256:");
        serde_json::from_slice(&std::fs::read(layout.join("blobs/sha256").join(hex)).expect("read"))
            .expect("json")
    }

    /// A copy of the single-platform can `src` at `dst`, claiming platform `arch`, with an
    /// extra manifest annotation (so its manifest differs, as another build's would), and
    /// optionally another config or another name.
    fn variant(src: &Path, dst: &Path, arch: &str, config: Option<&[u8]>, name: Option<&str>) {
        let os = crate::layout::this_platform().os;
        variant_on(src, dst, &os, arch, config, name);
    }

    /// As [`variant`], for platform `os`/`arch`.
    fn variant_on(
        src: &Path,
        dst: &Path,
        os: &str,
        arch: &str,
        config: Option<&[u8]>,
        name: Option<&str>,
    ) {
        let status = std::process::Command::new("cp")
            .arg("-a")
            .arg(src)
            .arg(dst)
            .status()
            .expect("cp");
        assert!(status.success());
        let mut top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dst.join("index.json")).expect("read"))
                .expect("json");
        let mut index = read_blob(dst, top["manifests"][0]["digest"].as_str().expect("digest"));
        let mut manifest = read_blob(
            dst,
            index["manifests"][0]["digest"].as_str().expect("digest"),
        );
        if let Some(config) = config {
            let (d, n) = blob(dst, config);
            manifest["config"]["digest"] = d.into();
            manifest["config"]["size"] = n.into();
        }
        manifest["annotations"]["org.example.build"] = arch.into();
        let (d, n) = blob(dst, &serde_json::to_vec(&manifest).expect("json"));
        index["manifests"][0]["digest"] = d.into();
        index["manifests"][0]["size"] = n.into();
        index["manifests"][0]["platform"]["architecture"] = arch.into();
        index["manifests"][0]["platform"]["os"] = os.into();
        let (d, n) = blob(dst, &serde_json::to_vec(&index).expect("json"));
        top["manifests"][0]["digest"] = d.into();
        top["manifests"][0]["size"] = n.into();
        if let Some(name) = name {
            top["manifests"][0]["annotations"][crate::layout::REF_ANNOTATION] = name.into();
        }
        std::fs::write(
            dst.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("write");
    }

    fn other_arch() -> &'static str {
        if crate::layout::this_platform().architecture == "arm64" {
            "amd64"
        } else {
            "arm64"
        }
    }

    #[test]
    fn merge_combines_platforms_and_runs_this_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let a = pack_grep(&tmp);
        let b = tmp.join("other.can");
        variant(&a.dir, &b, other_arch(), None, None);

        let out = tmp.join("merged.can");
        let merged = crate::layout::merge(&[b.clone(), a.dir.clone()], &out).expect("merge");
        assert_eq!(merged.name, "grep:1.0");
        let mut archs: Vec<&str> = merged
            .platforms
            .iter()
            .map(|p| p.architecture.as_str())
            .collect();
        assert_eq!(archs.len(), 2);
        let sorted = archs.clone();
        archs.sort_unstable();
        assert_eq!(archs, sorted, "platforms are sorted");

        // This machine's build is the same manifest as before, and it installs and runs.
        let reader = crate::layout::Reader::open(&out).expect("open");
        assert_eq!(
            reader.can().expect("can").manifest_digest.to_string(),
            a.manifest_digest
        );
        let data = tmp.join("data");
        let can = crate::install::install(&out, &data).expect("install");
        assert!(can.root.join(&can.tree.entrypoint.path).is_file());

        // Shared files are stored once: the merged layout has only a few more blobs than
        // one input (the other build's manifest and SBOM, and the new index).
        let count = |p: &Path| {
            std::fs::read_dir(p.join("blobs/sha256"))
                .expect("ls")
                .count()
        };
        assert!(
            count(&out) <= count(&a.dir) + 3,
            "{} vs {}",
            count(&out),
            count(&a.dir)
        );

        // Deterministic, whatever the input order.
        let again = crate::layout::merge(&[a.dir.clone(), b.clone()], &tmp.join("again.can"))
            .expect("merge again");
        assert_eq!(again.index_digest, merged.index_digest);

        // A merged can merges again (with nothing new it's a duplicate, so refused).
        assert!(crate::layout::merge(&[out.clone(), b.clone()], &tmp.join("x.can")).is_err());
        assert!(
            !tmp.join("x.can").exists(),
            "a failed merge leaves nothing behind"
        );
    }

    #[test]
    fn merge_refuses_different_cans() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let a = pack_grep(&tmp);
        let err = |inputs: &[std::path::PathBuf], out: &str| {
            let e = crate::layout::merge(inputs, &tmp.join(out)).expect_err("refused");
            assert!(!tmp.join(out).exists());
            e.to_string()
        };

        // The same build twice: the platform appears twice.
        let msg = err(&[a.dir.clone(), a.dir.clone()], "dup.can");
        assert!(msg.contains("appears twice"), "{msg}");

        // Another manifest (label) on the other platform.
        let changed = edited(&reader_config(&a.dir), |t| {
            t.insert("description".into(), "another label".into());
        });
        let c = tmp.join("other-label.can");
        variant(&a.dir, &c, other_arch(), Some(&changed), None);
        let msg = err(&[a.dir.clone(), c], "label.can");
        assert!(
            msg.contains("manifests differ (description differs)"),
            "{msg}"
        );

        // Another can.
        let d = tmp.join("other-name.can");
        variant(&a.dir, &d, other_arch(), None, Some("sed:1.0"));
        let msg = err(&[a.dir.clone(), d], "name.can");
        assert!(msg.contains("only builds of the same can merge"), "{msg}");
    }

    /// `config` (a manifest) changed by `edit`.
    fn edited(config: &[u8], edit: impl FnOnce(&mut toml::Table)) -> Vec<u8> {
        let mut table: toml::Table = std::str::from_utf8(config)
            .expect("utf-8")
            .parse()
            .expect("toml");
        edit(&mut table);
        toml::to_string(&table).expect("toml").into_bytes()
    }

    #[test]
    fn platforms_whose_manifests_differ_only_in_pack_merge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let a = pack_grep(&tmp);
        let b = tmp.join("other.can");
        variant(&a.dir, &b, other_arch(), None, None);
        // A darwin build: its tree was assembled from other paths.
        let darwin = edited(&reader_config(&a.dir), |t| {
            let mut pack = toml::Table::new();
            pack.insert("include".into(), vec!["/opt/tool/lib/libtool.dylib"].into());
            t.insert("pack".into(), pack.into());
        });
        let c = tmp.join("darwin.can");
        variant_on(&a.dir, &c, "darwin", "arm64", Some(&darwin), None);

        let out = tmp.join("merged.can");
        let merged =
            crate::layout::merge(&[c.clone(), a.dir.clone(), b.clone()], &out).expect("merge");
        let platforms: Vec<String> = merged
            .platforms
            .iter()
            .map(|p| format!("{}/{}", p.os, p.architecture))
            .collect();
        assert_eq!(platforms.len(), 3);
        assert_eq!(
            platforms[0], "darwin/arm64",
            "sorted by OS first: {platforms:?}"
        );
        // Read back, every platform's manifest is compared, and this one's runs.
        let can = crate::layout::Reader::open(&out)
            .expect("open")
            .can()
            .expect("can");
        assert_eq!(can.manifest_digest.to_string(), a.manifest_digest);
    }

    /// The config bytes of a can for this platform.
    fn reader_config(layout: &Path) -> Vec<u8> {
        crate::layout::Reader::open(layout)
            .expect("open")
            .can()
            .expect("can")
            .config
    }

    #[test]
    fn a_can_whose_platforms_differ_is_refused_when_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let a = pack_grep(&tmp);
        let changed = edited(&reader_config(&a.dir), |t| {
            t.insert("description".into(), "another label".into());
        });
        let c = tmp.join("other-label.can");
        variant(&a.dir, &c, other_arch(), Some(&changed), None);

        // Hand-build what merge refuses: one index listing both platforms.
        let top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(a.dir.join("index.json")).expect("read"))
                .expect("json");
        let mut index = read_blob(&a.dir, top["manifests"][0]["digest"].as_str().expect("d"));
        let ctop: serde_json::Value =
            serde_json::from_slice(&std::fs::read(c.join("index.json")).expect("read"))
                .expect("json");
        let cindex = read_blob(&c, ctop["manifests"][0]["digest"].as_str().expect("d"));
        index["manifests"]
            .as_array_mut()
            .expect("array")
            .push(cindex["manifests"][0].clone());
        // Bring the other build's blobs over, then point index.json at the new index.
        for entry in std::fs::read_dir(c.join("blobs/sha256")).expect("ls") {
            let entry = entry.expect("entry");
            let to = a.dir.join("blobs/sha256").join(entry.file_name());
            if !to.exists() {
                std::fs::copy(entry.path(), to).expect("copy");
            }
        }
        let (d, n) = blob(&a.dir, &serde_json::to_vec(&index).expect("json"));
        let mut top = top;
        top["manifests"][0]["digest"] = d.into();
        top["manifests"][0]["size"] = n.into();
        std::fs::write(
            a.dir.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("write");

        let e = crate::layout::Reader::open(&a.dir)
            .expect("open")
            .can()
            .expect_err("refused");
        assert!(e.to_string().contains("different manifests"), "{e}");
    }

    /// Rewrites the can index of the layout at `dir` (and `index.json`) with `edit`.
    fn edit_index(dir: &Path, edit: impl FnOnce(&mut serde_json::Value, &mut serde_json::Value)) {
        let mut top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("index.json")).expect("read"))
                .expect("json");
        let mut index = read_blob(dir, top["manifests"][0]["digest"].as_str().expect("d"));
        edit(&mut top, &mut index);
        let (d, n) = blob(dir, &serde_json::to_vec(&index).expect("json"));
        top["manifests"][0]["digest"] = d.into();
        top["manifests"][0]["size"] = n.into();
        std::fs::write(
            dir.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("write");
    }

    #[test]
    fn merge_refuses_inputs_that_are_not_cans() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let a = pack_grep(&tmp);
        let out = |n: &str| tmp.join(n);
        let msg = |inputs: &[std::path::PathBuf], o: &str| {
            let e = crate::layout::merge(inputs, &out(o))
                .expect_err("refused")
                .to_string();
            assert!(!out(o).exists(), "{o} left behind");
            e
        };
        assert!(msg(&[], "none.can").contains("nothing to merge"));

        let copy = |name: &str, arch: &str| {
            let p = tmp.join(name);
            variant(&a.dir, &p, arch, None, None);
            p
        };
        let b = copy("noname.can", other_arch());
        edit_index(&b, |top, _| {
            top["manifests"][0]["annotations"] = serde_json::json!({});
        });
        assert!(msg(&[b], "1.can").contains("the can has no name"));

        let c = copy("noplatform.can", other_arch());
        edit_index(&c, |_, index| {
            index["manifests"][0]
                .as_object_mut()
                .expect("obj")
                .remove("platform");
        });
        assert!(msg(&[a.dir.clone(), c], "2.can").contains("not a platform manifest"));

        // Not format 1: a manifest annotation says another format.
        let d = copy("format2.can", other_arch());
        edit_index(&d, |_, index| {
            let digest = index["manifests"][0]["digest"]
                .as_str()
                .expect("d")
                .to_string();
            let mut m = read_blob(&tmp.join("format2.can"), &digest);
            m["annotations"][crate::layout::FORMAT_ANNOTATION] = "99".into();
            let (nd, nn) = blob(
                &tmp.join("format2.can"),
                &serde_json::to_vec(&m).expect("json"),
            );
            index["manifests"][0]["digest"] = nd.into();
            index["manifests"][0]["size"] = nn.into();
        });
        assert!(
            msg(&[a.dir.clone(), d], "3.can")
                .contains("not a can manifest of a format this cant reads")
        );

        // A file blob damaged in an input: noticed while copying, nothing left behind.
        let e = copy("damaged.can", other_arch());
        let m: serde_json::Value = {
            let top: serde_json::Value =
                serde_json::from_slice(&std::fs::read(e.join("index.json")).expect("read"))
                    .expect("json");
            let index = read_blob(&e, top["manifests"][0]["digest"].as_str().expect("d"));
            read_blob(&e, index["manifests"][0]["digest"].as_str().expect("d"))
        };
        let layer = m["layers"][2]["digest"]
            .as_str()
            .expect("d")
            .trim_start_matches("sha256:");
        let path = e.join("blobs/sha256").join(layer);
        let mut bytes = std::fs::read(&path).expect("read");
        bytes[10] ^= 0xff;
        std::fs::write(&path, bytes).expect("write");
        assert!(msg(&[a.dir.clone(), e], "4.can").contains("doesn't match its descriptor"));

        // index.json that doesn't point at exactly one can index.
        let f = copy("two.can", other_arch());
        let mut top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(f.join("index.json")).expect("read"))
                .expect("json");
        let entry = top["manifests"][0].clone();
        top["manifests"].as_array_mut().expect("arr").push(entry);
        std::fs::write(
            f.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("w");
        assert!(msg(std::slice::from_ref(&f), "5.can").contains("exactly one can"));
        top["manifests"].as_array_mut().expect("arr").pop();
        top["manifests"][0]["mediaType"] = crate::layout::MANIFEST_MEDIA_TYPE.into();
        std::fs::write(
            f.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("w");
        assert!(msg(std::slice::from_ref(&f), "6.can").contains("expected a can index"));
        let g = copy("notacan.can", other_arch());
        edit_index(&g, |_, index| {
            index["artifactType"] = "application/x-other".into();
        });
        assert!(msg(&[g], "7.can").contains("not a can"));
    }

    /// Stages grep with a Python package of 41 small files (one bundle), a big file and a
    /// license under `<tmp>/stage`; returns the manifest and the options that pack it.
    fn stage_package(tmp: &Path) -> (Manifest, crate::pack::PackOptions) {
        let stage = tmp.join("stage");
        let pkg = stage.join("opt/can/grep/app/pkg");
        std::fs::create_dir_all(pkg.join("sub")).expect("mkdir");
        for i in 0..40 {
            std::fs::write(
                pkg.join(format!("m{i:02}.py")),
                format!("x = {i}\n").repeat(50),
            )
            .expect("write");
        }
        std::fs::write(pkg.join("sub/same.py"), "x = 0\n".repeat(50)).expect("write");
        std::fs::write(pkg.join("big.dat"), vec![b'a'; 70 * 1024]).expect("write");
        std::fs::write(stage.join("opt/can/grep/LICENSE"), "GPL\n").expect("write");
        let mut m = Manifest::from_toml_str(&GREP).expect("manifest");
        m.manifest_version = cant_manifest::CAN_MANIFEST_VERSION;
        m.pack = Some(cant_manifest::PackSpec {
            include: vec![stage.join("opt/can/grep").to_string_lossy().into_owned()],
            ..Default::default()
        });
        let opts = crate::pack::PackOptions {
            stage_root: Some(stage.clone()),
            created: Some("2026-01-01T00:00:00Z".into()),
            packages: vec![crate::sbom::SourcePackage {
                purl: "pkg:pypi/pkg@1.0".into(),
                name: "pkg".into(),
                version: "1.0".into(),
                license: None,
                license_file: None,
                embedded: Vec::new(),
                sources: Vec::new(),
                source_package: None,
                prefix: "opt/can/grep/app/pkg".into(),
            }],
            ..Default::default()
        };
        (m, opts)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn every_builds_sbom_is_read_for_the_source_check() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let (m, mut opts) = stage_package(&tmp);
        // A copyleft package that doesn't say where its source is.
        opts.packages[0].license = Some("GPL-2.0-only".into());
        let packed = crate::pack::pack_with(&m, &tmp, &tmp.join("b.can"), &opts).expect("pack");
        let reader = crate::layout::Reader::open(&packed.dir).expect("open");
        let sboms = reader.sboms().expect("sboms");
        let platform = crate::layout::this_platform();
        assert_eq!(sboms.len(), 1);
        assert_eq!(
            sboms[0].0,
            format!("{}/{}", platform.os, platform.architecture)
        );
        let sbom: serde_json::Value = serde_json::from_slice(&sboms[0].1).expect("json");
        assert_eq!(crate::sbom::copyleft_without_source(&sbom), ["pkg 1.0"]);
        // With its source pointed to, nothing is missing.
        opts.packages[0].sources = vec![crate::sbom::SourceRef {
            url: "https://example.com/pkg-1.0.tar.gz".into(),
            sha256: "ab".repeat(32),
        }];
        let packed = crate::pack::pack_with(&m, &tmp, &tmp.join("c.can"), &opts).expect("pack");
        let sboms = crate::layout::Reader::open(&packed.dir)
            .expect("open")
            .sboms()
            .expect("sboms");
        let sbom: serde_json::Value = serde_json::from_slice(&sboms[0].1).expect("json");
        assert!(crate::sbom::copyleft_without_source(&sbom).is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn sboms_of_unusual_layouts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let (m, opts) = stage_package(&tmp);
        let fresh = |name: &str| {
            crate::pack::pack_with(&m, &tmp, &tmp.join(name), &opts)
                .expect("pack")
                .dir
        };
        let sboms = |d: &Path| crate::layout::Reader::open(d).and_then(|r| r.sboms());
        // index.json pointing straight at the manifest, without a platform.
        let direct = fresh("direct.can");
        let mut top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(direct.join("index.json")).expect("read"))
                .expect("json");
        let index = read_blob(&direct, top["manifests"][0]["digest"].as_str().expect("d"));
        let mut entry = index["manifests"][0].clone();
        entry.as_object_mut().expect("object").remove("platform");
        assert_eq!(entry["mediaType"], crate::layout::MANIFEST_MEDIA_TYPE);
        top["manifests"][0] = entry;
        std::fs::write(
            direct.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("write");
        let s = sboms(&direct).expect("sboms");
        assert_eq!(s[0].0, "this platform");
        // Two cans in index.json.
        let two = fresh("two.can");
        let mut top: serde_json::Value =
            serde_json::from_slice(&std::fs::read(two.join("index.json")).expect("read"))
                .expect("json");
        let entry = top["manifests"][0].clone();
        top["manifests"].as_array_mut().expect("array").push(entry);
        std::fs::write(
            two.join("index.json"),
            serde_json::to_vec(&top).expect("json"),
        )
        .expect("write");
        let e = crate::layout::Reader::open(&two)
            .map(|r| r.sboms().map(|_| ()))
            .and_then(|r| r)
            .expect_err("two");
        assert!(e.to_string().contains("exactly one"), "{e}");
        // A manifest without an SBOM layer.
        let bare = fresh("bare.can");
        edit_manifest(&bare, |manifest| {
            manifest["layers"]
                .as_array_mut()
                .expect("layers")
                .retain(|l| l["mediaType"] != crate::layout::SBOM_MEDIA_TYPE);
        });
        let e = crate::layout::Reader::open(&bare)
            .map(|r| r.sboms().map(|_| ()))
            .and_then(|r| r)
            .expect_err("no sbom");
        assert!(e.to_string().contains("needs an SBOM"), "{e}");
    }

    /// Rewrites the image manifest of the single-platform can `dir` with `edit`, which may add
    /// blobs with [`blob`]; the index and index.json above it follow.
    fn edit_manifest(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        edit_index(dir, |_, index| {
            let mut manifest = read_blob(dir, index["manifests"][0]["digest"].as_str().expect("d"));
            edit(&mut manifest);
            let (d, n) = blob(dir, &serde_json::to_vec(&manifest).expect("json"));
            index["manifests"][0]["digest"] = d.into();
            index["manifests"][0]["size"] = n.into();
        });
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(bytes).expect("gzip");
        e.finish().expect("gzip")
    }

    fn xz(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut e =
            lzma_rust2::XzWriter::new(Vec::new(), crate::layout::xz_options(1)).expect("xz");
        e.write_all(bytes).expect("xz");
        e.finish().expect("xz")
    }

    fn unxz(bytes: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut out = Vec::new();
        lzma_rust2::XzReader::new(bytes, false)
            .read_to_end(&mut out)
            .expect("unxz");
        out
    }

    /// The index in `layers` of the first layer of media type `media_type`.
    fn layer_of(m: &serde_json::Value, media_type: &str) -> usize {
        m["layers"]
            .as_array()
            .expect("layers")
            .iter()
            .position(|l| l["mediaType"] == media_type)
            .unwrap_or_else(|| panic!("no {media_type} layer"))
    }

    #[test]
    fn the_reader_refuses_layouts_that_are_not_cans_it_can_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let packed = pack_grep(&tmp);
        let cases = std::cell::Cell::new(0);
        // A copy of the can, changed by `edit`, then read.
        let read = |edit: &dyn Fn(&Path)| {
            cases.set(cases.get() + 1);
            let case = tmp.join(format!("case{}", cases.get()));
            assert!(
                std::process::Command::new("cp")
                    .arg("-a")
                    .arg(&packed.dir)
                    .arg(&case)
                    .status()
                    .expect("cp")
                    .success()
            );
            edit(&case);
            crate::layout::Reader::open(&case).and_then(|r| r.can())
        };
        let refused = |edit: &dyn Fn(&Path), want: &str| match read(edit) {
            Err(Error::Invalid(e)) => assert!(e.join("; ").contains(want), "{e:?}: {want}"),
            other => panic!("expected {want:?}, got {other:?}"),
        };
        let manifest = |f: fn(&mut serde_json::Value)| move |d: &Path| edit_manifest(d, f);

        refused(
            &|d| {
                std::fs::write(d.join("oci-layout"), r#"{"imageLayoutVersion":"2.0.0"}"#)
                    .expect("write")
            },
            "unsupported OCI layout version",
        );
        refused(
            &|d| {
                std::fs::write(
                    d.join("index.json"),
                    r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#,
                )
                .expect("write")
            },
            "exactly one can",
        );
        refused(
            &|d| {
                edit_index(d, |top, _| {
                    top["manifests"][0]["mediaType"] = "text/plain".into()
                })
            },
            "unexpected media type text/plain",
        );
        refused(
            &|d| edit_index(d, |_, index| index["artifactType"] = "other".into()),
            "not a can (artifactType)",
        );
        refused(
            &|d| {
                edit_index(d, |_, index| {
                    index["manifests"][0]["platform"]["architecture"] = "s390x".into();
                })
            },
            "this can has no build for",
        );
        refused(
            &|d| {
                edit_index(d, |_, index| {
                    index["manifests"][0]["mediaType"] = crate::layout::INDEX_MEDIA_TYPE.into();
                })
            },
            "platform entry is not an image manifest",
        );
        // A document whose descriptor lies about it, is too large to read, or names no digest.
        refused(
            &|d| edit_index(d, |_, index| index["manifests"][0]["size"] = 3.into()),
            "doesn't match its descriptor",
        );
        refused(
            &|d| {
                edit_index(d, |_, index| {
                    index["manifests"][0]["size"] = (17u64 << 20).into()
                })
            },
            "is too large",
        );
        refused(
            &|d| {
                edit_index(d, |_, index| {
                    index["manifests"][0]["digest"] = "md5:x".into()
                })
            },
            "bad digest `md5:x`",
        );
        refused(
            &manifest(|m| m["artifactType"] = "other".into()),
            "not a can manifest",
        );
        refused(
            &manifest(|m| {
                m["annotations"][crate::layout::FORMAT_ANNOTATION] = "9".into();
            }),
            "can format 9 is not supported (this cant reads formats 1 and 2 and 3 and 4); a newer cant may",
        );
        refused(
            &manifest(|m| {
                m["annotations"]
                    .as_object_mut()
                    .expect("annotations")
                    .remove(crate::layout::FORMAT_ANNOTATION);
            }),
            "can format (missing)",
        );
        refused(
            &manifest(|m| m["layers"] = serde_json::json!([m["layers"][0].clone()])),
            "a can needs a tree and an SBOM",
        );
        refused(
            &manifest(|m| {
                let layers = m["layers"].as_array_mut().expect("layers");
                layers.swap(0, 1);
            }),
            "layers 0 and 1 must be the tree and the SBOM",
        );
        // Unchanged, it reads.
        assert!(read(&|_| {}).is_ok());
    }

    #[test]
    fn installing_refuses_a_can_whose_parts_disagree() {
        use crate::layout::{
            BUNDLE_GZIP_MEDIA_TYPE, BUNDLE_XZ_MEDIA_TYPE, FILE_DIGEST_ANNOTATION,
            FILE_GZIP_MEDIA_TYPE, FILE_XZ_MEDIA_TYPE,
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let (m, opts) = stage_package(&tmp);
        let packed = crate::pack::pack_with(&m, &tmp, &tmp.join("b.can"), &opts).expect("pack");
        let config = String::from_utf8(
            crate::layout::Reader::open(&packed.dir)
                .expect("open")
                .can()
                .expect("can")
                .config,
        )
        .expect("utf-8");
        let cases = std::cell::Cell::new(0);
        // A fresh copy of the can, its manifest edited, installed into a fresh data directory.
        let install = |edit: &dyn Fn(&Path, &mut serde_json::Value)| {
            cases.set(cases.get() + 1);
            let case = tmp.join(format!("case{}", cases.get()));
            assert!(
                std::process::Command::new("cp")
                    .arg("-a")
                    .arg(&packed.dir)
                    .arg(&case)
                    .status()
                    .expect("cp")
                    .success()
            );
            edit_manifest(&case, |m| edit(&case, m));
            crate::install::install(&case, &tmp.join(format!("data{}", cases.get())))
        };
        let refused = |edit: &dyn Fn(&Path, &mut serde_json::Value), want: &str| match install(edit)
        {
            Err(Error::Invalid(e)) => assert!(e.join("; ").contains(want), "{e:?}: {want}"),
            other => panic!("expected {want:?}, got {other:?}"),
        };
        let set_config = |d: &Path, m: &mut serde_json::Value, bytes: &[u8]| {
            let (digest, size) = blob(d, bytes);
            m["config"]["digest"] = digest.into();
            m["config"]["size"] = size.into();
        };
        // A blob's path in the layout `d`.
        let blob_path = |d: &Path, digest: &serde_json::Value| {
            let hex = digest
                .as_str()
                .expect("digest")
                .trim_start_matches("sha256:");
            d.join("blobs/sha256").join(hex)
        };

        refused(
            &|d, m| set_config(d, m, b"\xff\xfe"),
            "manifest is not UTF-8",
        );
        refused(
            &|d, m| set_config(d, m, GREP.as_bytes()),
            "manifest_version = 2",
        );
        refused(
            &|d, m| {
                let other = config.replace("path = \"$CAN/", "path = \"$CAN/elsewhere/");
                assert_ne!(other, config, "{config}");
                set_config(d, m, other.as_bytes());
            },
            "the manifest runs $CAN/elsewhere/",
        );
        refused(
            &|_, m| m["layers"][2]["mediaType"] = "application/x-unknown".into(),
            "unexpected layer type application/x-unknown",
        );
        refused(
            &|_, m| {
                let i = layer_of(m, FILE_XZ_MEDIA_TYPE);
                m["layers"][i]["annotations"] = serde_json::json!({});
            },
            "doesn't name its file's digest",
        );
        refused(
            &|_, m| {
                let i = layer_of(m, FILE_XZ_MEDIA_TYPE);
                m["layers"].as_array_mut().expect("layers").remove(i);
            },
            "is not a layer of the manifest",
        );
        refused(
            &|_, m| {
                let i = layer_of(m, BUNDLE_XZ_MEDIA_TYPE);
                m["layers"].as_array_mut().expect("layers").remove(i);
            },
            "is not a layer",
        );
        // The compressed bundle's blob changed on disk.
        refused(
            &|d, m| {
                let i = layer_of(m, BUNDLE_XZ_MEDIA_TYPE);
                std::fs::write(blob_path(d, &m["layers"][i]["digest"]), b"junk").expect("write");
            },
            "doesn't match its digest",
        );
        // A well-formed xz layer that gives something else than the bundle it names.
        refused(
            &|d, m| {
                let i = layer_of(m, BUNDLE_XZ_MEDIA_TYPE);
                let (digest, size) = blob(d, &xz(b"something else"));
                m["layers"][i]["digest"] = digest.into();
                m["layers"][i]["size"] = size.into();
            },
            "doesn't decompress to its digest",
        );
        // A compressed file's blob changed on disk.
        refused(
            &|d, m| {
                let i = layer_of(m, FILE_XZ_MEDIA_TYPE);
                std::fs::write(blob_path(d, &m["layers"][i]["digest"]), b"junk").expect("write");
            },
            "compressed blob doesn't match its digest",
        );

        // An uncompressed bundle (allowed, though `cant pack` compresses them) installs.
        let can = install(&|d, m| {
            let i = layer_of(m, BUNDLE_XZ_MEDIA_TYPE);
            let xz = std::fs::read(blob_path(d, &m["layers"][i]["digest"])).expect("read");
            let raw = unxz(&xz);
            let (digest, size) = blob(d, &raw);
            assert_eq!(
                digest,
                m["layers"][i]["annotations"][FILE_DIGEST_ANNOTATION]
            );
            m["layers"][i] = serde_json::json!({
                "mediaType": crate::layout::BUNDLE_MEDIA_TYPE,
                "digest": digest,
                "size": size,
            });
        })
        .expect("a raw bundle installs");
        let got =
            std::fs::read_to_string(can.root.join("opt/can/grep/app/pkg/m07.py")).expect("read");
        assert_eq!(got, "x = 7\n".repeat(50));

        // A format 3 can (gzip layers, as cant 0.0.16 and older packed) installs the same.
        let old = install(&|d, m| {
            m["annotations"][crate::layout::FORMAT_ANNOTATION] = "3".into();
            for l in m["layers"].as_array_mut().expect("layers") {
                let gz_type = match l["mediaType"].as_str() {
                    Some(FILE_XZ_MEDIA_TYPE) => FILE_GZIP_MEDIA_TYPE,
                    Some(BUNDLE_XZ_MEDIA_TYPE) => BUNDLE_GZIP_MEDIA_TYPE,
                    _ => continue,
                };
                let raw = unxz(&std::fs::read(blob_path(d, &l["digest"])).expect("read"));
                let (digest, size) = blob(d, &gzip(&raw));
                l["mediaType"] = gz_type.into();
                l["digest"] = digest.into();
                l["size"] = size.into();
            }
        })
        .expect("a format 3 can installs");
        let got =
            std::fs::read_to_string(old.root.join("opt/can/grep/app/pkg/m07.py")).expect("read");
        assert_eq!(got, "x = 7\n".repeat(50));
        assert!(old.root.join(&old.tree.entrypoint.path).is_file());

        // Opened again: a file of another size, and a directory that isn't a can's.
        let file = can.root.join("opt/can/grep/app/pkg/m07.py");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::write(&file, "x = 7\n").expect("shrink");
        match crate::install::open_installed(&can.dir) {
            Err(Error::Invalid(e)) => assert!(e[0].contains("changed since it was installed")),
            other => panic!("{other:?}"),
        }
        match crate::install::open_installed(&tmp) {
            Err(Error::Invalid(e)) => assert!(e[0].contains("not an installed can"), "{e:?}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn packing_refuses_what_a_can_cannot_hold_and_notes_what_it_skips() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let stage = tmp.join("stage");
        let s = |p: &str| stage.join(p).to_string_lossy().into_owned();
        let grep = |include: Vec<String>, elf_roots: Vec<String>| {
            let mut m = Manifest::from_toml_str(&GREP).expect("manifest");
            m.pack = Some(cant_manifest::PackSpec {
                include,
                elf_roots,
                ..Default::default()
            });
            m
        };
        let staged = |sysroot: Option<PathBuf>| crate::pack::PackOptions {
            stage_root: Some(stage.clone()),
            sysroot,
            ..Default::default()
        };
        let cases = std::cell::Cell::new(0);
        let pack = |m: &Manifest, opts: &crate::pack::PackOptions| {
            cases.set(cases.get() + 1);
            crate::pack::pack_with(m, &tmp, &tmp.join(format!("{}.can", cases.get())), opts)
        };
        let refused = |m: &Manifest, opts: &crate::pack::PackOptions, want: &str| {
            let e = pack(m, opts).expect_err(want);
            assert!(e.to_string().contains(want), "{e}: {want}");
        };

        // The program is /usr/bin/grep; a staged usr/bin/grep would be the same path in the can.
        let program = cant_policy::resolve_entrypoint(
            &Manifest::from_toml_str(&GREP).expect("manifest"),
            &tmp,
            None,
        )
        .expect("grep")
        .0;
        let staged_program = stage.join(program.strip_prefix("/").expect("absolute"));
        std::fs::create_dir_all(staged_program.parent().expect("parent")).expect("mkdir");
        std::fs::write(&staged_program, "not grep\n").expect("write");
        let parent = staged_program
            .parent()
            .expect("parent")
            .to_string_lossy()
            .into_owned();
        refused(
            &grep(vec![parent], vec![]),
            &staged(None),
            "would come from both",
        );
        std::fs::remove_file(&staged_program).expect("rm");

        // An include that is not absolute (the tests run in the crate's directory).
        refused(
            &grep(vec!["src/glob.rs".into()], vec![]),
            &staged(None),
            "src/glob.rs: not an absolute file path",
        );

        // A sysroot without the loader, then with the loader but without the libraries.
        let sysroot = tmp.join("sysroot");
        std::fs::create_dir_all(&sysroot).expect("mkdir");
        refused(
            &grep(vec![], vec![]),
            &staged(Some(sysroot.clone())),
            "which isn't in",
        );
        let host = cant_launch::resolve_libraries(&program).expect("resolve");
        let (Some(literal), Some(loader)) = (&host.interpreter_literal, &host.interpreter) else {
            panic!("grep is dynamically linked: {host:?}");
        };
        let placed = cant_launch::in_merged_usr(&sysroot, &literal.to_string_lossy());
        std::fs::create_dir_all(placed.parent().expect("parent")).expect("mkdir");
        std::fs::copy(loader, &placed).expect("copy loader");
        refused(
            &grep(vec![], vec![]),
            &staged(Some(sysroot)),
            "needs libraries that weren't found",
        );

        // Notes, not errors: a socket, a helper whose libraries can't be read, and a `$CAN`
        // path that the can doesn't have.
        let app = stage.join("opt/can/grep");
        std::fs::create_dir_all(app.join("helpers")).expect("mkdir");
        std::fs::write(app.join("README"), "hi\n").expect("write");
        let _socket = std::os::unix::net::UnixListener::bind(app.join("sock")).expect("socket");
        let mut broken = b"\x7fELF".to_vec();
        broken.resize(64, 0);
        std::fs::write(app.join("helpers/broken"), &broken).expect("write");
        let mut m = grep(
            vec![s("opt/can/grep/README"), s("opt/can/grep/sock")],
            vec![s("opt/can/grep/helpers")],
        );
        m.capabilities
            .fs
            .ro
            .push("$CAN/opt/can/grep/missing".into());
        let packed = pack(&m, &staged(None)).expect("pack");
        let notes = packed.notes.join("\n");
        for want in [
            "(not a regular file)",
            "unknown ELF class",
            "$CAN/opt/can/grep/missing is not in the can",
        ] {
            assert!(notes.contains(want), "{want}: {notes}");
        }

        // A statically linked program needs no loader.
        let st = app.join("bin/static");
        std::fs::create_dir_all(st.parent().expect("parent")).expect("mkdir");
        let mut elf = b"\x7fELF\x02\x01\x01".to_vec();
        elf.resize(64, 0);
        let machine: u16 = if cfg!(target_arch = "x86_64") {
            62
        } else {
            183
        };
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        std::fs::write(&st, &elf).expect("write");
        std::fs::set_permissions(&st, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut m = grep(vec![], vec![]);
        m.entrypoint.path = st.to_string_lossy().into_owned();
        let packed = pack(&m, &staged(None)).expect("pack static");
        let can = crate::layout::Reader::open(&packed.dir)
            .expect("open")
            .can()
            .expect("can");
        let tree: crate::tree::Tree = serde_json::from_slice(&can.tree).expect("tree");
        assert_eq!(tree.entrypoint.path, "opt/can/grep/bin/static");
        assert!(tree.entrypoint.loader.is_none() && tree.entrypoint.library_path.is_empty());
    }

    #[test]
    fn small_files_of_a_package_go_into_one_bundle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let (m, opts) = stage_package(&tmp);
        let stage = tmp.join("stage");
        let pkg = stage.join("opt/can/grep/app/pkg");
        let packed = crate::pack::pack_with(&m, &tmp, &tmp.join("b.can"), &opts).expect("pack");
        let reader = crate::layout::Reader::open(&packed.dir).expect("open");
        let can = reader.can().expect("can");
        assert_eq!(
            can.manifest.annotations[crate::layout::FORMAT_ANNOTATION],
            "4"
        );
        let tree: crate::tree::Tree = serde_json::from_slice(&can.tree).expect("tree");
        let in_bundle: Vec<_> = tree.entries.iter().filter(|e| e.bundle.is_some()).collect();
        assert_eq!(in_bundle.len(), 41, "the package's small files");
        let bundles: std::collections::BTreeSet<_> = in_bundle
            .iter()
            .map(|e| e.bundle.as_ref().expect("bundle").digest.clone())
            .collect();
        assert_eq!(bundles.len(), 1, "one bundle per package");
        assert!(
            can.manifest
                .layers
                .iter()
                .any(|l| l.media_type == crate::layout::BUNDLE_XZ_MEDIA_TYPE),
            "compressed"
        );
        for name in ["big.dat", "LICENSE"] {
            let e = tree
                .entries
                .iter()
                .find(|e| e.path.ends_with(name))
                .expect(name);
            assert!(e.bundle.is_none(), "{name}: too big, or no package");
        }
        // 41 files in one blob: few layers in all.
        assert!(
            can.manifest.layers.len() < 15,
            "{}",
            can.manifest.layers.len()
        );

        // Installed, every file is itself.
        let data = tmp.join("data");
        let installed = crate::install::install(&packed.dir, &data).expect("install");
        for i in [0, 17, 39] {
            let got = std::fs::read_to_string(
                installed
                    .root
                    .join(format!("opt/can/grep/app/pkg/m{i:02}.py")),
            )
            .expect("read");
            assert_eq!(got, format!("x = {i}\n").repeat(50));
        }
        assert!(
            !data
                .join(format!(".bundles-{}", std::process::id()))
                .exists()
        );

        // The same package gives the same bundle in another can (its own directory is left out
        // of the order).
        let other = stage.join("opt/can/other/app/pkg");
        std::fs::create_dir_all(other.parent().expect("parent")).expect("mkdir");
        assert!(
            std::process::Command::new("cp")
                .args(["-a"])
                .arg(&pkg)
                .arg(&other)
                .status()
                .expect("cp")
                .success()
        );
        let mut m2 =
            Manifest::from_toml_str(&GREP.replacen("name = \"grep\"", "name = \"other\"", 1))
                .expect("manifest");
        m2.manifest_version = cant_manifest::CAN_MANIFEST_VERSION;
        m2.pack = Some(cant_manifest::PackSpec {
            include: vec![stage.join("opt/can/other").to_string_lossy().into_owned()],
            ..Default::default()
        });
        let opts2 = crate::pack::PackOptions {
            packages: vec![crate::sbom::SourcePackage {
                source_package: None,
                prefix: "opt/can/other/app/pkg".into(),
                ..opts.packages[0].clone()
            }],
            ..opts.clone()
        };
        let p2 = crate::pack::pack_with(&m2, &tmp, &tmp.join("o.can"), &opts2).expect("pack");
        let t2: crate::tree::Tree = serde_json::from_slice(
            &crate::layout::Reader::open(&p2.dir)
                .expect("open")
                .can()
                .expect("can")
                .tree,
        )
        .expect("tree");
        let b2: std::collections::BTreeSet<_> = t2
            .entries
            .iter()
            .filter_map(|e| e.bundle.as_ref().map(|b| b.digest.clone()))
            .collect();
        assert_eq!(bundles, b2, "same package, same bundle");
    }

    #[test]
    fn pack_with_maps_a_staging_root_and_adds_annotations() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let stage = tmp.join("stage");
        std::fs::create_dir_all(stage.join("opt/can/grep")).expect("mkdir");
        std::fs::write(stage.join("opt/can/grep/LICENSE"), "GPL\n").expect("write");
        let mut m = Manifest::from_toml_str(&GREP).expect("manifest");
        m.manifest_version = cant_manifest::CAN_MANIFEST_VERSION;
        m.pack = Some(cant_manifest::PackSpec {
            include: vec![stage.join("opt/can/grep").to_string_lossy().into_owned()],
            ..Default::default()
        });
        let opts = crate::pack::PackOptions {
            stage_root: Some(stage.clone()),
            created: Some("2026-01-01T00:00:00Z".into()),
            annotations: [("org.cantainer.can.preset".to_string(), "binary".to_string())].into(),
            ..Default::default()
        };
        let packed =
            crate::pack::pack_with(&m, &tmp, &tmp.join("staged.can"), &opts).expect("pack");
        let can = crate::layout::Reader::open(&packed.dir)
            .expect("open")
            .can()
            .expect("can");
        let tree: crate::tree::Tree = serde_json::from_slice(&can.tree).expect("tree");
        assert!(
            tree.entries
                .iter()
                .any(|e| e.path == "opt/can/grep/LICENSE"),
            "staged path mapped"
        );
        assert!(
            !tree.entries.iter().any(|e| e.path.contains("stage/")),
            "no host staging path"
        );
        assert_eq!(
            can.manifest.annotations["org.cantainer.can.preset"],
            "binary"
        );
        let config = String::from_utf8(can.config.clone()).expect("utf8");
        assert!(config.contains("include = [\"/opt/can/grep\"]"), "{config}");
        assert!(!config.contains(&stage.display().to_string()), "{config}");
        assert_eq!(
            can.manifest.annotations["org.opencontainers.image.created"],
            "2026-01-01T00:00:00Z"
        );

        // An annotation cant pack writes itself can't be replaced.
        let clash = crate::pack::PackOptions {
            annotations: [(
                "org.opencontainers.image.title".to_string(),
                "other".to_string(),
            )]
            .into(),
            ..opts
        };
        let e =
            crate::pack::pack_with(&m, &tmp, &tmp.join("clash.can"), &clash).expect_err("clash");
        assert!(e.to_string().contains("written by cant pack itself"), "{e}");
    }

    #[test]
    fn a_can_manifest_cannot_be_packed_again() {
        let m = Manifest::from_toml_str(
            "manifest_version = 2\nname = \"x\"\nversion = \"1\"\n[entrypoint]\npath = \"$CAN/usr/bin/x\"\n",
        )
        .expect("manifest");
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(crate::pack::pack(&m, dir.path(), &dir.path().join("x.can")).is_err());
    }
}
