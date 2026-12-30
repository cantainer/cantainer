//! `cant gc`: removing what the store no longer needs (design/CANS.md §2), and the lock and
//! last-use record that make that safe.
//!
//! Kept: every can a pin (a ref) points to, every can used within the grace period, and every
//! object a kept can's `tree.json` names. Removed: other installed cans, the objects only they
//! used, and leftovers of interrupted work (`.pull-*` staging, `store/tmp/*`, `cans/.tmp-*`,
//! `.bundles-*`, `cans/.gc-*`, per-can lock files).
//!
//! **Locking.** `<data>/locks/store` is held shared by everything that adds to the store or
//! resolves a can to run it (pull, install, the start of `cant run`), and exclusively by gc. So
//! gc never removes an object between a pull's "the store has it" and its hard link, and a run
//! has either recorded its use before gc looks or finds its can gone (and pulls it again). A
//! run drops the lock before it starts the program: a lock held for the program's lifetime
//! would block gc for as long as an MCP server runs. The grace period protects running
//! programs instead.

use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cant_store::Digest;

use crate::tree::{Kind, Tree};
use crate::{Error, io};

/// How long an unpinned can stays after its last use, unless `--now`.
pub const GRACE: Duration = Duration::from_secs(14 * 24 * 3600);
/// How old a leftover of interrupted work must be before it goes, unless `--now`.
pub const LEFTOVER_AGE: Duration = Duration::from_secs(24 * 3600);
/// The file whose mtime records a can's last use, in its directory.
pub const USED: &str = "used";

/// Shared or exclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Shared,
    Exclusive,
}

/// Holds `<data>/locks/store` until dropped. `waiting` is called once if the lock is busy.
/// The file is opened close-on-exec, so a program `cant` starts never inherits it.
pub fn lock_store(data: &Path, mode: Mode, waiting: impl FnOnce()) -> Result<std::fs::File, Error> {
    use rustix::fs::FlockOperation as Op;
    let dir = data.join("locks");
    std::fs::create_dir_all(&dir).map_err(io(&dir))?;
    let path = dir.join("store");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(io(&path))?;
    let (try_op, op) = match mode {
        Mode::Shared => (Op::NonBlockingLockShared, Op::LockShared),
        Mode::Exclusive => (Op::NonBlockingLockExclusive, Op::LockExclusive),
    };
    if rustix::fs::flock(&file, try_op).is_err() {
        waiting();
        rustix::fs::flock(&file, op).map_err(|e| io(&path)(e.into()))?;
    }
    Ok(file)
}

/// The shared store lock where it can be had. Inside a cant the data directory is read-only
/// and gc can't run, so there is nothing to lock against: `None`.
pub fn lock_store_shared(data: &Path) -> Option<std::fs::File> {
    lock_store(data, Mode::Shared, || {}).ok()
}

/// Records that the can installed in `dir` is used now. Errors are ignored: inside a cant the
/// data directory is read-only, and the run that started it recorded the use already.
pub fn touch_used(dir: &Path) {
    let path = dir.join(USED);
    if let Ok(f) = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
    {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// A can gc removed (or would remove).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedCan {
    pub digest: Digest,
    /// `name version` from its manifest, if readable.
    pub name: Option<String>,
}

/// What gc removed (or, with `dry_run`, would remove).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub cans: Vec<RemovedCan>,
    /// Store objects no kept can uses.
    pub objects: usize,
    /// Leftovers of interrupted work.
    pub leftovers: Vec<PathBuf>,
    /// Bytes on disk freed.
    pub bytes: u64,
}

/// What [`collect`] is asked to do.
#[derive(Debug, Clone)]
pub struct Options {
    /// Manifest digests of the pinned cans (refs).
    pub pinned: BTreeSet<Digest>,
    /// How long an unpinned can stays after its last use.
    pub grace: Duration,
    /// How old a leftover must be.
    pub leftover_age: Duration,
    /// Report only.
    pub dry_run: bool,
    /// The time to measure ages from.
    pub now: SystemTime,
}

fn age(meta: &std::fs::Metadata, now: SystemTime) -> Duration {
    meta.modified()
        .ok()
        .and_then(|m| now.duration_since(m).ok())
        .unwrap_or_default()
}

/// Bytes of the files under `path` (not following symlinks). With `store_dev` (the store's
/// device), `path` is a can's directory and only the files of its `root` that free space when
/// removed count: not a hard link to a store object (Linux), nor, on macOS, a clone of one,
/// which shares the object's blocks (any root file on the store's file system; where APFS
/// can't clone, install's copy is not counted either).
fn bytes_under(path: &Path, store_dev: Option<u64>) -> u64 {
    walk_bytes(path, store_dev, false, true)
}

fn walk_bytes(path: &Path, store_dev: Option<u64>, in_root: bool, top: bool) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_dir() {
        std::fs::read_dir(path)
            .map(|rd| {
                rd.flatten()
                    .map(|e| {
                        let root =
                            in_root || (top && store_dev.is_some() && e.file_name() == "root");
                        walk_bytes(&e.path(), store_dev, root, false)
                    })
                    .sum()
            })
            .unwrap_or(0)
    } else if meta.is_file() && (!in_root || frees(&meta, store_dev.unwrap_or_default())) {
        meta.len()
    } else {
        0
    }
}

/// The device of `data`'s store (0 if it has none: then no root file is the store's).
fn store_dev(data: &Path) -> u64 {
    std::fs::metadata(data.join("store"))
        .map(|m| m.dev())
        .unwrap_or(0)
}

/// Whether removing a file of a can's root frees its bytes (see [`bytes_under`]).
fn frees(meta: &std::fs::Metadata, store_dev: u64) -> bool {
    #[cfg(target_os = "macos")]
    return meta.nlink() == 1 && meta.dev() != store_dev;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = store_dev;
        meta.nlink() == 1
    }
}

/// Makes `path` (a directory tree) removable: store objects are 0555, and a can's root may
/// have read-only directories.
fn remove_all(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    fn writable(p: &Path) {
        if let Ok(m) = std::fs::symlink_metadata(p)
            && m.is_dir()
        {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    writable(&e.path());
                }
            }
        }
    }
    writable(path);
    let meta = std::fs::symlink_metadata(path).map_err(io(path))?;
    if meta.is_dir() {
        std::fs::remove_dir_all(path).map_err(io(path))
    } else {
        std::fs::remove_file(path).map_err(io(path))
    }
}

/// The digests of the files a can's `tree.json` names.
fn tree_objects(dir: &Path) -> Result<Vec<Digest>, Error> {
    let path = dir.join("tree.json");
    let bytes = std::fs::read(&path).map_err(io(&path))?;
    let tree: Tree = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Invalid(vec![format!("{}: {e}", path.display())]))?;
    Ok(tree
        .entries
        .iter()
        .filter(|e| e.kind == Kind::File)
        .filter_map(|e| e.file_digest())
        .collect())
}

fn can_name(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("config.toml")).ok()?;
    let value: toml::Table = text.parse().ok()?;
    let name = value.get("name")?.as_str()?;
    let version = value.get("version").and_then(|v| v.as_str()).unwrap_or("");
    Some(format!("{name} {version}").trim_end().to_string())
}

/// Removes what nothing keeps. The caller holds the exclusive store lock. If any kept can's
/// tree can't be read, nothing is removed: guessing which objects it needs could break it.
pub fn collect(data: &Path, opts: &Options) -> Result<Report, Error> {
    let mut report = Report::default();
    let mut leftovers: Vec<PathBuf> = Vec::new();
    let old = |meta: &std::fs::Metadata| age(meta, opts.now) >= opts.leftover_age;

    // Installed cans: kept or not.
    let cans = data.join("cans");
    let mut kept: Vec<PathBuf> = Vec::new();
    let mut removed: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&cans) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if name.starts_with(".gc-") {
                leftovers.push(path);
            } else if name.starts_with(".tmp-") {
                if old(&meta) {
                    leftovers.push(path);
                }
            } else if let Ok(digest) = format!("sha256:{name}").parse::<Digest>() {
                let last = std::fs::metadata(path.join(USED))
                    .or_else(|_| std::fs::metadata(path.join("complete")))
                    .unwrap_or(meta);
                if opts.pinned.contains(&digest) || age(&last, opts.now) < opts.grace {
                    kept.push(path);
                } else {
                    report.cans.push(RemovedCan {
                        digest,
                        name: can_name(&path),
                    });
                    removed.push(path);
                }
            }
        }
    }
    report.cans.sort_by_key(|c| c.digest);

    // Objects the kept cans use.
    let mut live = BTreeSet::new();
    for dir in &kept {
        live.extend(tree_objects(dir)?);
    }

    // Leftovers elsewhere.
    let mut leftover = |dir: &Path, prefix: &str| {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with(prefix)
                    && std::fs::symlink_metadata(e.path()).is_ok_and(|m| old(&m))
                {
                    leftovers.push(e.path());
                }
            }
        }
    };
    leftover(data, ".pull-");
    leftover(data, ".bundles-");
    leftover(&data.join("store/tmp"), "");
    // Per-can pull locks: nobody pulls while gc holds the store lock exclusively.
    if let Ok(rd) = std::fs::read_dir(data.join("locks")) {
        for e in rd.flatten() {
            if e.file_name() != "store" {
                leftovers.push(e.path());
            }
        }
    }
    leftovers.sort();

    // Store objects nothing keeps.
    let blobs = data.join("store/blobs/sha256");
    let mut dead_objects = Vec::new();
    if let Ok(shards) = std::fs::read_dir(&blobs) {
        for shard in shards.flatten() {
            let Ok(rd) = std::fs::read_dir(shard.path()) else {
                continue;
            };
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                let Ok(d) = format!("sha256:{n}").parse::<Digest>() else {
                    continue;
                };
                if !live.contains(&d) {
                    dead_objects.push(e.path());
                }
            }
        }
    }
    dead_objects.sort();

    // What it frees: the objects, copies in removed roots (a hard link or a clone frees
    // nothing), and the leftovers.
    report.objects = dead_objects.len();
    let store_dev = store_dev(data);
    report.bytes = dead_objects
        .iter()
        .map(|p| bytes_under(p, None))
        .chain(removed.iter().map(|p| bytes_under(p, Some(store_dev))))
        .chain(leftovers.iter().map(|p| bytes_under(p, None)))
        .sum();
    report.leftovers = leftovers.clone();
    if opts.dry_run {
        return Ok(report);
    }

    // A can's directory is renamed first, so a crash leaves only `.gc-*`, which the next gc
    // removes, never a half-removed can under its own name.
    for dir in &removed {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let gone = cans.join(format!(".gc-{name}"));
        std::fs::rename(dir, &gone).map_err(io(dir))?;
        remove_all(&gone)?;
    }
    for p in &dead_objects {
        std::fs::remove_file(p).map_err(io(p))?;
    }
    for p in &leftovers {
        remove_all(p)?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_store::FsStore;
    use std::collections::BTreeMap;

    const DAY: Duration = Duration::from_secs(24 * 3600);

    /// A fake installed can in `data` with files of the given contents, laid out as
    /// `install` lays it out (objects in the store; in the root, hard links on Linux and
    /// clones on macOS).
    fn can(data: &Path, name: &str, files: &[&str]) -> Digest {
        let store = FsStore::open(&data.join("store")).expect("store");
        let mut entries = vec![serde_json::json!({"path": "bin", "type": "dir"})];
        let mut digests = BTreeMap::new();
        for (i, content) in files.iter().enumerate() {
            let d = store.put_reader(content.as_bytes(), None).expect("put");
            digests.insert(format!("bin/f{i}"), d);
            entries.push(serde_json::json!({
                "path": format!("bin/f{i}"), "type": "file", "mode": "0755",
                "size": content.len(), "digest": d.to_string()
            }));
        }
        let tree = serde_json::json!({
            "version": 1, "entries": entries, "entrypoint": {"path": "bin/f0"}
        });
        let digest = Digest::of_bytes(format!("{name}{files:?}").as_bytes());
        let dir = data.join("cans").join(digest.hex());
        std::fs::create_dir_all(dir.join("root/bin")).expect("mkdir");
        std::fs::write(dir.join("tree.json"), tree.to_string()).expect("tree");
        std::fs::write(
            dir.join("config.toml"),
            format!("name = \"{name}\"\nversion = \"1.0\"\n"),
        )
        .expect("config");
        std::fs::write(dir.join("complete"), "").expect("complete");
        for (path, d) in &digests {
            crate::install::place_file(&store.path_of(d), &dir.join("root").join(path))
                .expect("place");
        }
        digest
    }

    fn set_age(path: &Path, age: Duration) {
        let f = std::fs::File::options()
            .write(true)
            .open(path)
            .or_else(|_| std::fs::File::open(path))
            .expect("open");
        f.set_modified(SystemTime::now() - age).expect("mtime");
    }

    fn opts(pinned: &[Digest]) -> Options {
        Options {
            pinned: pinned.iter().copied().collect(),
            grace: GRACE,
            leftover_age: LEFTOVER_AGE,
            dry_run: false,
            now: SystemTime::now(),
        }
    }

    fn objects(data: &Path) -> usize {
        std::fs::read_dir(data.join("store/blobs/sha256"))
            .map(|rd| {
                rd.flatten()
                    .map(|s| std::fs::read_dir(s.path()).map(|r| r.count()).unwrap_or(0))
                    .sum()
            })
            .unwrap_or(0)
    }

    #[test]
    fn pinned_and_recent_cans_stay_old_unpinned_ones_go() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        let pinned = can(data, "pinned", &["shared", "p"]);
        let recent = can(data, "recent", &["r"]);
        let old = can(data, "old", &["shared", "o1", "o2"]);
        let old_dir = data.join("cans").join(old.hex());
        // Last use 20 days ago (`used`); the pinned one too, which doesn't matter.
        for d in [&pinned, &old] {
            let dir = data.join("cans").join(d.hex());
            touch_used(&dir);
            set_age(&dir.join(USED), 20 * DAY);
        }
        touch_used(&data.join("cans").join(recent.hex()));
        assert_eq!(objects(data), 5);

        // A dry run reports and changes nothing.
        let dry = collect(
            data,
            &Options {
                dry_run: true,
                ..opts(&[pinned])
            },
        )
        .expect("dry");
        assert_eq!(
            dry.cans,
            vec![RemovedCan {
                digest: old,
                name: Some("old 1.0".into())
            }]
        );
        assert_eq!(
            dry.objects, 2,
            "o1 and o2; `shared` is kept by the pinned can"
        );
        // o1 and o2, and the removed can's own files (its tree, manifest, use record); its
        // root's hard links (clones on macOS) free nothing.
        assert_eq!(dry.bytes, 4 + bytes_under(&old_dir, Some(store_dev(data))));
        assert!(old_dir.is_dir());
        assert_eq!(objects(data), 5);

        let report = collect(data, &opts(&[pinned])).expect("gc");
        assert_eq!(report, dry);
        assert!(!old_dir.exists());
        assert_eq!(objects(data), 3);
        assert!(data.join("cans").join(pinned.hex()).is_dir());
        assert!(data.join("cans").join(recent.hex()).is_dir());

        // --now: the recent unpinned one goes too; the pinned one never.
        let report = collect(
            data,
            &Options {
                grace: Duration::ZERO,
                ..opts(&[pinned])
            },
        )
        .expect("now");
        assert_eq!(report.cans.len(), 1);
        assert_eq!(report.cans[0].digest, recent);
        assert_eq!(objects(data), 2);
    }

    #[test]
    fn a_can_without_a_use_record_counts_from_its_install() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        let fresh = can(data, "fresh", &["a"]);
        let stale = can(data, "stale", &["b"]);
        set_age(
            &data.join("cans").join(stale.hex()).join("complete"),
            30 * DAY,
        );
        let report = collect(data, &opts(&[])).expect("gc");
        assert_eq!(
            report.cans.iter().map(|c| c.digest).collect::<Vec<_>>(),
            vec![stale]
        );
        assert!(data.join("cans").join(fresh.hex()).is_dir());
        // A can whose manifest can't be read is still removed, just without a name.
        let nameless = can(data, "x", &["c"]);
        let dir = data.join("cans").join(nameless.hex());
        std::fs::remove_file(dir.join("config.toml")).expect("rm");
        set_age(&dir.join("complete"), 30 * DAY);
        let report = collect(data, &opts(&[fresh])).expect("gc");
        assert_eq!(
            report.cans,
            vec![RemovedCan {
                digest: nameless,
                name: None
            }]
        );
    }

    #[test]
    fn leftovers_of_interrupted_work_go_when_old() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        let kept = can(data, "kept", &["k"]);
        let mk = |p: &Path, age: Duration| {
            std::fs::create_dir_all(p).expect("mkdir");
            std::fs::write(p.join("part"), "12345").expect("write");
            set_age(p, age);
        };
        mk(&data.join(".pull-aaaa"), 2 * DAY);
        mk(&data.join(".pull-bbbb"), Duration::ZERO); // a pull that may resume
        mk(&data.join(".bundles-77"), 2 * DAY);
        mk(&data.join("cans/.tmp-cc-1"), 2 * DAY);
        mk(&data.join("cans/.gc-dd"), Duration::ZERO); // an interrupted gc: always
        std::fs::write(data.join("store/tmp/1-2-3"), "x").expect("tmp");
        set_age(&data.join("store/tmp/1-2-3"), 2 * DAY);
        std::fs::create_dir_all(data.join("locks")).expect("locks");
        std::fs::write(data.join("locks/abcd"), "").expect("lock");
        let store_lock = lock_store(data, Mode::Exclusive, || {}).expect("lock");
        // Not a can, not a leftover: left alone.
        std::fs::write(data.join("cans/README"), "x").expect("write");
        std::fs::create_dir_all(data.join("store/blobs/sha256/zz")).expect("mkdir");
        std::fs::write(data.join("store/blobs/sha256/zz/not-a-digest"), "x").expect("write");

        let report = collect(data, &opts(&[kept])).expect("gc");
        let names: Vec<String> = report
            .leftovers
            .iter()
            .map(|p| p.strip_prefix(data).expect("in data").display().to_string())
            .collect();
        assert_eq!(
            names,
            [
                ".bundles-77",
                ".pull-aaaa",
                "cans/.gc-dd",
                "cans/.tmp-cc-1",
                "locks/abcd",
                "store/tmp/1-2-3"
            ]
        );
        assert_eq!(report.bytes, 5 * 4 + 1);
        assert!(data.join(".pull-bbbb").is_dir());
        assert!(!data.join(".pull-aaaa").exists());
        assert!(data.join("locks/store").exists());
        assert!(data.join("cans/README").exists());
        drop(store_lock);

        // --now-style: every leftover, whatever its age.
        let report = collect(
            data,
            &Options {
                leftover_age: Duration::ZERO,
                ..opts(&[kept])
            },
        )
        .expect("gc");
        assert_eq!(report.leftovers, vec![data.join(".pull-bbbb")]);
    }

    /// A root's files that share the store's objects (hard links on Linux, clones on macOS)
    /// free nothing; the can's own files do.
    #[test]
    fn a_roots_shared_files_count_as_nothing_freed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        let d = can(data, "c", &["abcdef", "ghi"]);
        let dir = data.join("cans").join(d.hex());
        let root = bytes_under(&dir.join("root"), None);
        assert_eq!(root, 9, "both files, counted alone");
        let own = bytes_under(&dir, None) - root;
        assert_eq!(bytes_under(&dir, Some(store_dev(data))), own);
        assert_eq!(store_dev(&data.join("none")), 0);
    }

    #[test]
    fn copies_in_a_removed_root_count_as_freed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        let old = can(data, "old", &["abc"]);
        let dir = data.join("cans").join(old.hex());
        // Where hard links failed, install copied the object (Linux; on macOS a root file on
        // the store's file system counts as a clone, so the copy isn't counted).
        let f = dir.join("root/bin/f0");
        std::fs::remove_file(&f).expect("rm");
        std::fs::write(&f, "abc").expect("copy");
        // A read-only directory in the root doesn't stop removal.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("root/bin"), std::fs::Permissions::from_mode(0o555))
            .expect("chmod");
        set_age(&dir.join("complete"), 30 * DAY);
        let own = bytes_under(&dir, Some(store_dev(data)));
        assert!(own > 3, "the copy (Linux) and the can's own files");
        let report = collect(data, &opts(&[])).expect("gc");
        assert_eq!(
            report.bytes,
            3 + own,
            "the object, its copy and the can's files"
        );
        assert!(!dir.exists());
        assert!(
            std::fs::read_dir(data.join("cans"))
                .expect("cans")
                .next()
                .is_none()
        );
    }

    #[test]
    fn an_unreadable_tree_stops_gc_before_it_removes_anything() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        let kept = can(data, "kept", &["k"]);
        let old = can(data, "old", &["o"]);
        set_age(
            &data.join("cans").join(old.hex()).join("complete"),
            30 * DAY,
        );
        std::fs::write(data.join("cans").join(kept.hex()).join("tree.json"), "{").expect("w");
        let e = collect(data, &opts(&[kept])).expect_err("refused");
        assert!(e.to_string().contains("tree.json"), "{e}");
        assert!(data.join("cans").join(old.hex()).is_dir());
        assert_eq!(objects(data), 2);
        std::fs::remove_file(data.join("cans").join(kept.hex()).join("tree.json")).expect("rm");
        let e = collect(data, &opts(&[kept])).expect_err("missing");
        assert!(e.to_string().contains("tree.json"), "{e}");
        // An empty data directory: nothing to do.
        let empty = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            collect(empty.path(), &opts(&[])).expect("gc"),
            Report::default()
        );
    }

    #[test]
    fn the_store_lock_waits_for_holders() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path().to_path_buf();
        let shared = lock_store_shared(&data).expect("shared");
        let second = lock_store_shared(&data).expect("shared twice");
        let (tx, rx) = std::sync::mpsc::channel();
        let d = data.clone();
        let gc = std::thread::spawn(move || {
            let mut waited = false;
            let lock = lock_store(&d, Mode::Exclusive, || waited = true).expect("exclusive");
            tx.send(()).expect("send");
            drop(lock);
            waited
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            rx.try_recv().is_err(),
            "gc must wait for the shared holders"
        );
        drop(shared);
        drop(second);
        rx.recv_timeout(Duration::from_secs(10))
            .expect("gc got the lock");
        assert!(gc.join().expect("thread"), "gc said it was waiting");
        // Where the lock can't be made (a read-only data directory, as inside a cant): none.
        assert!(lock_store_shared(Path::new("/proc/no-such-dir")).is_none());
    }

    #[test]
    fn touching_records_the_use_and_ignores_errors() {
        let tmp = tempfile::tempdir().expect("tempdir");
        touch_used(tmp.path());
        let m = std::fs::metadata(tmp.path().join(USED)).expect("used");
        assert!(age(&m, SystemTime::now()) < Duration::from_secs(60));
        touch_used(Path::new("/proc/no-such-dir"));
        assert_eq!(bytes_under(Path::new("/no/such"), None), 0);
    }

    #[test]
    fn a_fresh_install_in_progress_and_strays_in_the_store_are_left_alone() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data = tmp.path();
        can(data, "kept", &["k"]);
        let busy = data.join("cans/.tmp-123");
        std::fs::create_dir_all(&busy).expect("mkdir");
        let stray = data.join("store/blobs/sha256/stray");
        std::fs::write(&stray, b"not a shard").expect("write");
        collect(data, &opts(&[])).expect("gc");
        assert!(busy.exists(), "a pull may still be writing it");
        assert!(stray.exists(), "not an object of ours");
    }
}
