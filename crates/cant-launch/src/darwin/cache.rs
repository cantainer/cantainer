//! The compiled-profile cache (step 12.9): Seatbelt bytecode from [`super::sys::compile`], kept
//! so that a cant run again with the same profile skips the compile (about 5 ms of a 13 ms
//! start). design/ARCHITECTURE.md, "Compiled Seatbelt profiles are cached".
//!
//! ```text
//! <data>/cantainer/profiles/<macOS build>/<key>   "sha256:<hex of the bytecode>\n" + bytecode
//! ```
//!
//! - The key is the sha256 of everything the bytecode depends on: the macOS version file
//!   (bytecode is applied only on the build that compiled it), `cant`'s version, the profile's
//!   text and each parameter. Paths are written into the bytecode, so a cant run on other files
//!   or in another directory has another key.
//! - The directory is a protected path: no cant can read or write it. Entries are mode 0600,
//!   directories 0700, written to a temporary file and renamed.
//! - Reading never trusts an entry that isn't a regular file owned by this user, writable by
//!   this user only, at most [`MAX_COMPILED`] bytes and matching its digest: those read as a
//!   miss, and the run compiles. So does bytecode the kernel refuses.
//! - `cant gc` removes the entries of other macOS builds and those unused for
//!   [`MAX_UNUSED`] (a hit sets an entry's modification time).

use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cant_store::Digest;

use super::profile::Profile;
use super::sys::MAX_COMPILED;

/// Where the macOS version and build are recorded.
pub const SYSTEM_VERSION: &str = "/System/Library/CoreServices/SystemVersion.plist";

/// How long an entry may go unused before `cant gc` removes it.
pub const MAX_UNUSED: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Changes when the entry format or what the key covers changes.
const FORMAT: &str = "cant-profile-cache/1";

/// An entry's place: the macOS build's directory and the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub build: String,
    pub hex: String,
}

impl Key {
    /// The key of `profile` on the macOS described by `system_version` (the text of
    /// [`SYSTEM_VERSION`]) for this `cant` `version`. `None` when the file names no build.
    pub fn of(system_version: &str, version: &str, profile: &Profile) -> Option<Key> {
        let build = plist_string(system_version, "ProductBuildVersion")?;
        if build.is_empty() || !build.chars().all(|c| c.is_ascii_alphanumeric()) {
            return None;
        }
        let mut input = Vec::new();
        for part in [FORMAT, system_version, version, profile.text.as_str()] {
            field(&mut input, part);
        }
        for (k, v) in &profile.params {
            field(&mut input, k);
            field(&mut input, v);
        }
        Some(Key {
            build,
            hex: Digest::of_bytes(&input).hex(),
        })
    }

    /// The key on this Mac, for this `cant`.
    pub fn here(profile: &Profile) -> Option<Key> {
        let text = std::fs::read_to_string(SYSTEM_VERSION).ok()?;
        Key::of(&text, env!("CARGO_PKG_VERSION"), profile)
    }

    /// This Mac's build (`ProductBuildVersion`), for `cant gc`.
    pub fn build_here() -> Option<String> {
        plist_string(
            &std::fs::read_to_string(SYSTEM_VERSION).ok()?,
            "ProductBuildVersion",
        )
    }

    fn path(&self, dir: &Path) -> PathBuf {
        dir.join(&self.build).join(&self.hex)
    }
}

/// Appends `s` with its length first, so no two field lists encode alike.
fn field(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// The `<string>` after `<key>NAME</key>` in a property list.
fn plist_string(plist: &str, name: &str) -> Option<String> {
    let after = plist.split(&format!("<key>{name}</key>")).nth(1)?;
    let start = after.find("<string>")? + "<string>".len();
    let end = after[start..].find("</string>")? + start;
    Some(after[start..end].trim().to_string())
}

/// The cached bytecode for `key`, or `None` (no entry, or one not to be trusted).
pub fn read(dir: &Path, key: &Key) -> Option<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(key.path(dir))
        .ok()?;
    let meta = file.metadata().ok()?;
    let header = "sha256:".len() + 64 + 1;
    if !meta.is_file()
        || meta.uid() != rustix::process::getuid().as_raw()
        || meta.mode() & 0o022 != 0
        || meta.len() > (header + MAX_COMPILED) as u64
    {
        return None;
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take((header + MAX_COMPILED) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    let (head, bytecode) = (bytes.get(..header)?, bytes.get(header..)?);
    let expected = format!("sha256:{}\n", Digest::of_bytes(bytecode).hex());
    (head == expected.as_bytes() && !bytecode.is_empty()).then(|| bytecode.to_vec())
}

/// Whether `key` has an entry that [`read`] would use (`--explain`).
pub fn has(dir: &Path, key: &Key) -> bool {
    read(dir, key).is_some()
}

/// Keeps `bytecode` for `key`: written whole to a temporary file, then renamed into place.
pub fn write(dir: &Path, key: &Key, bytecode: &[u8]) -> io::Result<()> {
    let build_dir = dir.join(&key.build);
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&build_dir)?;
    let tmp = build_dir.join(format!(".{}.{}.tmp", key.hex, std::process::id()));
    let written = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(format!("sha256:{}\n", Digest::of_bytes(bytecode).hex()).as_bytes())?;
        f.write_all(bytecode)?;
        f.sync_all()?;
        std::fs::rename(&tmp, key.path(dir))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// Marks `key`'s entry as used now, for `cant gc`.
pub fn touch(dir: &Path, key: &Key) {
    if let Ok(f) = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(key.path(dir))
    {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// What [`collect`] removed (or would remove).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub entries: usize,
    pub bytes: u64,
}

/// `cant gc`: removes the entries of macOS builds other than `build` (all of them when `build`
/// is `None`), entries unused for longer than `max_age` (`Duration::ZERO`: every entry), and
/// leftover temporary files. With `dry_run`, only counts.
pub fn collect(
    dir: &Path,
    build: Option<&str>,
    now: SystemTime,
    max_age: Duration,
    dry_run: bool,
) -> io::Result<Report> {
    let mut report = Report::default();
    let builds = match std::fs::read_dir(dir) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(e),
    };
    for b in builds {
        let b = b?;
        let current = build.is_some_and(|x| b.file_name() == x);
        if !b.file_type()?.is_dir() {
            continue;
        }
        for e in std::fs::read_dir(b.path())? {
            let e = e?;
            let meta = e.metadata()?;
            let age = now
                .duration_since(meta.modified()?)
                .unwrap_or(Duration::ZERO);
            if current && age < max_age && max_age > Duration::ZERO {
                continue;
            }
            report.entries += 1;
            report.bytes += meta.len();
            if !dry_run {
                std::fs::remove_file(e.path())?;
            }
        }
        if !current && !dry_run {
            let _ = std::fs::remove_dir(b.path());
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PLIST: &str = "<dict>\n\t<key>ProductBuildVersion</key>\n\t<string>27C52</string>\n\t\
        <key>ProductVersion</key>\n\t<string>27.2</string>\n</dict>\n";

    fn profile() -> Profile {
        Profile {
            text: "(version 1)\n(deny default)\n".into(),
            params: vec![("P0".into(), "/a".into()), ("P1".into(), "/b".into())],
        }
    }

    #[test]
    fn the_key_covers_the_system_the_version_the_text_and_each_parameter() {
        let k = Key::of(PLIST, "0.0.46", &profile()).expect("key");
        assert_eq!(k.build, "27C52");
        assert_eq!(k.hex.len(), 64);
        assert_eq!(Key::of(PLIST, "0.0.46", &profile()), Some(k.clone()));
        let differ = |p: &Profile, plist: &str, v: &str| {
            assert_ne!(Key::of(plist, v, p).expect("key").hex, k.hex);
        };
        differ(&profile(), PLIST, "0.0.47");
        differ(&profile(), &PLIST.replace("27.2", "27.2.1"), "0.0.46");
        let mut p = profile();
        p.text.push_str("(allow file-read*)\n");
        differ(&p, PLIST, "0.0.46");
        let mut p = profile();
        p.params[1].1 = "/c".into();
        differ(&p, PLIST, "0.0.46");
        let mut p = profile();
        p.params.reverse();
        differ(&p, PLIST, "0.0.46");
        // Lengths come first: moving a byte from one field to the next changes the key.
        let mut p = profile();
        p.params = vec![("P0".into(), "/a/".into()), ("P1".into(), "b".into())];
        differ(&p, PLIST, "0.0.46");
    }

    #[test]
    fn no_key_without_a_plain_build_name() {
        assert_eq!(Key::of("<dict></dict>", "1", &profile()), None);
        let odd = PLIST.replace("27C52", "../x");
        assert_eq!(Key::of(&odd, "1", &profile()), None);
        let empty = PLIST.replace("27C52", "");
        assert_eq!(Key::of(&empty, "1", &profile()), None);
        assert_eq!(plist_string("<key>A</key><string>x", "A"), None);
    }

    #[test]
    fn the_key_here_names_this_macs_build() {
        let k = Key::here(&profile()).expect("this Mac has a build");
        assert!(!k.build.is_empty());
        assert_eq!(Key::build_here(), Some(k.build));
    }

    #[test]
    fn an_entry_reads_back_as_written() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("profiles");
        let k = Key::of(PLIST, "1", &profile()).expect("key");
        assert_eq!(read(&dir, &k), None);
        assert!(!has(&dir, &k));
        write(&dir, &k, b"bytecode").expect("write");
        assert_eq!(read(&dir, &k).as_deref(), Some(&b"bytecode"[..]));
        assert!(has(&dir, &k));
        let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join("27C52")), 0o700);
        assert_eq!(mode(&k.path(&dir)), 0o600);
        // Written again (another run raced this one): replaced whole.
        write(&dir, &k, b"other").expect("write");
        assert_eq!(read(&dir, &k).as_deref(), Some(&b"other"[..]));
        let left: Vec<_> = std::fs::read_dir(dir.join("27C52")).expect("ls").collect();
        assert_eq!(left.len(), 1, "no temporary file is left");
    }

    #[test]
    fn an_entry_not_to_be_trusted_is_a_miss() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();
        let k = Key::of(PLIST, "1", &profile()).expect("key");
        let path = k.path(&dir);
        write(&dir, &k, b"bytecode").expect("write");
        let good = std::fs::read(&path).expect("read");
        // Wrong digest, truncated, header only, no header.
        let mut bad = good.clone();
        *bad.last_mut().expect("byte") ^= 1;
        for content in [
            bad,
            good[..good.len() - 1].to_vec(),
            good[..72].to_vec(),
            b"x".to_vec(),
        ] {
            std::fs::write(&path, &content).expect("write");
            assert_eq!(read(&dir, &k), None, "{content:?}");
        }
        // Writable by others.
        std::fs::write(&path, &good).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).expect("chmod");
        assert_eq!(read(&dir, &k), None);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(read(&dir, &k).is_some());
        // Too large.
        let mut big = format!("sha256:{}\n", "0".repeat(64)).into_bytes();
        big.resize(big.len() + MAX_COMPILED + 1, 0);
        std::fs::write(&path, &big).expect("write");
        assert_eq!(read(&dir, &k), None);
        // A symlink, even to a good entry.
        let elsewhere = dir.join("elsewhere");
        std::fs::write(&elsewhere, &good).expect("write");
        std::fs::remove_file(&path).expect("rm");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("symlink");
        assert_eq!(read(&dir, &k), None);
        // A directory.
        std::fs::remove_file(&path).expect("rm");
        std::fs::create_dir(&path).expect("mkdir");
        assert_eq!(read(&dir, &k), None);
    }

    #[test]
    fn an_unwritable_directory_fails_the_write_and_leaves_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("profiles");
        let k = Key::of(PLIST, "1", &profile()).expect("key");
        std::fs::create_dir_all(dir.join("27C52")).expect("mkdir");
        std::fs::set_permissions(dir.join("27C52"), std::fs::Permissions::from_mode(0o500))
            .expect("chmod");
        assert!(write(&dir, &k, b"bytecode").is_err());
        std::fs::set_permissions(dir.join("27C52"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        // The entry's place taken by a directory: the rename fails, the temporary file goes.
        std::fs::create_dir(k.path(&dir)).expect("mkdir");
        std::fs::write(k.path(&dir).join("x"), "").expect("write");
        assert!(write(&dir, &k, b"bytecode").is_err());
        let left: Vec<_> = std::fs::read_dir(dir.join("27C52")).expect("ls").collect();
        assert_eq!(left.len(), 1);
        // A file where the build's directory goes.
        let file = tmp.path().join("file");
        std::fs::write(&file, "").expect("write");
        assert!(write(&file, &k, b"bytecode").is_err());
    }

    #[test]
    fn a_hit_marks_the_entry_used() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();
        let k = Key::of(PLIST, "1", &profile()).expect("key");
        write(&dir, &k, b"bytecode").expect("write");
        let old = SystemTime::now() - Duration::from_secs(3600);
        std::fs::File::options()
            .write(true)
            .open(k.path(&dir))
            .expect("open")
            .set_modified(old)
            .expect("set mtime");
        touch(&dir, &k);
        let m = std::fs::metadata(k.path(&dir))
            .expect("stat")
            .modified()
            .expect("mtime");
        assert!(m > old + Duration::from_secs(3000));
        // No entry: nothing happens.
        touch(
            tmp.path(),
            &Key {
                build: "x".into(),
                hex: "y".into(),
            },
        );
    }

    #[test]
    fn gc_removes_other_builds_unused_entries_and_on_request_everything() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("profiles");
        let now = SystemTime::now();
        assert_eq!(
            collect(&dir, Some("27C52"), now, MAX_UNUSED, false).expect("gc"),
            Report::default()
        );
        let k = |text: &str, build: &str| {
            let p = Profile {
                text: text.into(),
                params: Vec::new(),
            };
            Key::of(&PLIST.replace("27C52", build), "1", &p).expect("key")
        };
        let (fresh, stale, other) = (k("a", "27C52"), k("b", "27C52"), k("c", "26A1"));
        for key in [&fresh, &stale, &other] {
            write(&dir, key, b"12345").expect("write");
        }
        std::fs::File::options()
            .write(true)
            .open(stale.path(&dir))
            .expect("open")
            .set_modified(now - MAX_UNUSED - Duration::from_secs(1))
            .expect("mtime");
        std::fs::write(dir.join("stray-file"), "").expect("write");
        let dry = collect(&dir, Some("27C52"), now, MAX_UNUSED, true).expect("gc");
        assert_eq!(dry.entries, 2);
        assert!(dry.bytes > 0);
        assert!(other.path(&dir).exists() && stale.path(&dir).exists());
        assert_eq!(
            collect(&dir, Some("27C52"), now, MAX_UNUSED, false).expect("gc"),
            dry
        );
        assert!(fresh.path(&dir).exists());
        assert!(!stale.path(&dir).exists());
        assert!(!dir.join("26A1").exists());
        // --now: everything.
        let all = collect(&dir, Some("27C52"), now, Duration::ZERO, false).expect("gc");
        assert_eq!(all.entries, 1);
        assert!(!fresh.path(&dir).exists());
        // No build known: every build's entries go.
        write(&dir, &fresh, b"1").expect("write");
        assert_eq!(
            collect(&dir, None, now, MAX_UNUSED, false)
                .expect("gc")
                .entries,
            1
        );
        // A directory that can't be read is an error.
        assert!(collect(&dir.join("stray-file"), None, now, MAX_UNUSED, false).is_err());
    }
}
