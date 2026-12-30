//! Installing a can: verify every blob into the store, then build the can's root as hard
//! links to the stored objects (`design/CANS.md` §2).
//!
//! ```text
//! <data>/store/                     cant_store::FsStore
//! <data>/cans/<manifest digest>/    manifest.json  config.toml  tree.json  sbom.json  complete
//!                                   stamps.json   what each file looked like when last hashed
//!                                   root/   the can's files, laid out per tree.json
//! ```
//!
//! The root is built in a fresh temporary directory and renamed into place, so a half-built
//! can is never used. Paths come from a validated tree (no `..`, no absolute paths, every
//! parent a directory entry), and nothing is created through a symlink, because the tree has
//! no symlink that is also a parent.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use cant_manifest::{CAN_MANIFEST_VERSION, Manifest};
use cant_store::{Digest, FsStore};

use crate::layout::{
    BUNDLE_GZIP_MEDIA_TYPE, BUNDLE_MEDIA_TYPE, BUNDLE_XZ_MEDIA_TYPE, FILE_DIGEST_ANNOTATION,
    FILE_GZIP_MEDIA_TYPE, FILE_MEDIA_TYPE, FILE_XZ_MEDIA_TYPE, Reader, XZ_MEMORY_LIMIT_KIB,
};
use crate::{Error, io};

/// How a compressed layer is compressed: gzip (formats 2 and 3) or xz (format 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Codec {
    Gzip,
    Xz,
}

/// A reader that decompresses `r`. xz may not ask for more than [`XZ_MEMORY_LIMIT_KIB`].
fn decoder<'a>(codec: Codec, r: impl Read + 'a) -> Box<dyn Read + 'a> {
    let r = std::io::BufReader::new(r);
    match codec {
        Codec::Gzip => Box::new(flate2::read::GzDecoder::new(r)),
        Codec::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
            r,
            false,
            XZ_MEMORY_LIMIT_KIB,
        )),
    }
}
use crate::tree::{Kind, Limits, Tree};

/// An installed can.
#[derive(Debug, Clone)]
pub struct Installed {
    pub digest: Digest,
    pub dir: PathBuf,
    pub root: PathBuf,
    pub manifest: Manifest,
    pub tree: Tree,
}

/// Checks that a can's manifest and tree agree, and parses both.
fn parse(config: &[u8], tree: &[u8]) -> Result<(Manifest, Tree), Error> {
    let text = std::str::from_utf8(config)
        .map_err(|_| Error::Invalid(vec!["manifest is not UTF-8".into()]))?;
    let manifest =
        Manifest::from_toml_str(text).map_err(|e| Error::Invalid(vec![e.to_string()]))?;
    if manifest.manifest_version != CAN_MANIFEST_VERSION {
        return Err(Error::Invalid(vec![
            "a can's manifest must have manifest_version = 2".into(),
        ]));
    }
    let tree: Tree =
        serde_json::from_slice(tree).map_err(|e| Error::Invalid(vec![format!("tree: {e}")]))?;
    tree.validate(&Limits::default()).map_err(Error::Invalid)?;
    let expected = format!("$CAN/{}", tree.entrypoint.path);
    if manifest.entrypoint.path != expected {
        return Err(Error::Invalid(vec![format!(
            "the manifest runs {} but the tree's entrypoint is {expected}",
            manifest.entrypoint.path
        )]));
    }
    Ok((manifest, tree))
}

/// Installs the can in the layout directory `layout` (or finds it already installed).
/// Decompresses the bundle `bd` from its compressed blob `gz` into `staging`: the blob is checked
/// first, at most the bundle's size (the end of its last file in the tree) plus one byte is
/// written, and the result must be the bundle's digest.
fn unpack_bundle(
    reader: &Reader,
    codec: Codec,
    gz: &Digest,
    bd: &Digest,
    tree: &Tree,
    staging: &Path,
) -> Result<PathBuf, Error> {
    let blob = reader.blob_path(gz);
    if Digest::of_file(&blob).map_err(io(&blob))? != *gz {
        return Err(Error::Invalid(vec![format!(
            "compressed bundle {bd} doesn't match its digest"
        )]));
    }
    let size = tree
        .entries
        .iter()
        .filter_map(|e| e.bundle.as_ref())
        .filter(|b| b.digest == bd.to_string())
        .map(|b| b.offset + b.length)
        .max()
        .unwrap_or(0);
    std::fs::create_dir_all(staging).map_err(io(staging))?;
    let out = staging.join(bd.hex());
    let f = std::fs::File::open(&blob).map_err(io(&blob))?;
    let mut dec = decoder(codec, f).take(size + 1);
    let mut w = std::fs::File::create(&out).map_err(io(&out))?;
    std::io::copy(&mut dec, &mut w).map_err(io(&out))?;
    drop(w);
    if Digest::of_file(&out).map_err(io(&out))? != *bd {
        return Err(Error::Invalid(vec![format!(
            "compressed bundle {bd} doesn't decompress to its digest"
        )]));
    }
    Ok(out)
}

/// Makes the can's files under `root` (empty): directories, symlinks, and files from the store
/// ([`place_file`]).
fn build_root(root: &Path, entries: &[crate::tree::Entry], store: &FsStore) -> Result<(), Error> {
    for e in entries {
        let at = root.join(&e.path);
        let made = match e.kind {
            Kind::Dir => std::fs::create_dir(&at),
            Kind::Symlink => {
                std::os::unix::fs::symlink(e.target.as_deref().expect("validated"), &at)
            }
            Kind::File => place_file(&store.path_of(&e.file_digest().expect("validated")), &at),
        };
        made.map_err(|err| folded(&e.path, &at, err))?;
    }
    Ok(())
}

/// Linux: a store object hard-linked into a can's root (copied where the store is on another
/// file system), with the object's mode.
#[cfg(not(target_os = "macos"))]
pub(crate) fn place_file(obj: &Path, at: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(obj, at) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            std::fs::copy(obj, at).map(|_| ())
        }
        other => other,
    }
}

/// macOS: a clone of the store object (APFS shares its blocks; elsewhere a copy), with the
/// object's mode, never a hard link. macOS names a hard-linked file by whichever of its paths
/// was looked up lately, and dyld finds a program's `@executable_path`/`@loader_path`
/// libraries from that name: a lookup of the store object while the program started sent
/// dyld beside the store object (0.0.63 and earlier). The clone is made under a temporary
/// name and linked to its own, so a name this file system folds into another's still fails
/// with "already exists" ([`folded`]); the temporary name is then removed.
#[cfg(target_os = "macos")]
pub(crate) fn place_file(obj: &Path, at: &Path) -> std::io::Result<()> {
    let tmp = clone_beside(obj, at)?;
    let linked = std::fs::hard_link(&tmp, at);
    let removed = std::fs::remove_file(&tmp);
    linked.and(removed)
}

/// A clone of `src` under a new temporary name in `at`'s directory.
#[cfg(target_os = "macos")]
fn clone_beside(src: &Path, at: &Path) -> std::io::Result<PathBuf> {
    let name = at.file_name().unwrap_or_default().to_string_lossy();
    let tmp = at.with_file_name(format!(".{name}.{}.clone", std::process::id()));
    std::fs::copy(src, &tmp)?;
    Ok(tmp)
}

/// macOS: replaces the files of a can's root that are hard links (installed by `cant` 0.0.63
/// or earlier, see [`place_file`]) with clones of themselves, each renamed over its name.
#[cfg(target_os = "macos")]
fn unlink_root(root: &Path, entries: &[crate::tree::Entry]) -> Result<(), Error> {
    for e in entries.iter().filter(|e| e.kind == Kind::File) {
        let at = root.join(&e.path);
        let meta = std::fs::symlink_metadata(&at).map_err(io(&at))?;
        if meta.nlink() > 1 {
            let tmp = clone_beside(&at, &at).map_err(io(&at))?;
            std::fs::rename(&tmp, &at).map_err(|err| {
                let _ = std::fs::remove_file(&tmp);
                Error::Io {
                    path: at.clone(),
                    source: err,
                }
            })?;
        }
    }
    Ok(())
}

/// An error making `path` in a new can root. Every path of a tree is distinct and the root
/// starts empty, so "already exists" means this file system folded two of them into one name
/// (it ignores case or Unicode normalization, as macOS's APFS does by default): the can can't
/// be installed here (spec §4.1).
fn folded(path: &str, at: &Path, err: std::io::Error) -> Error {
    if err.kind() == std::io::ErrorKind::AlreadyExists {
        Error::Invalid(vec![format!(
            "the can has another path that this file system treats as the same name as \
             `{path}` (it ignores case or Unicode normalization), so it can't be installed here"
        )])
    } else {
        Error::Io {
            path: at.to_path_buf(),
            source: err,
        }
    }
}

pub fn install(layout: &Path, data: &Path) -> Result<Installed, Error> {
    let reader = Reader::open(layout)?;
    let can = reader.can()?;
    let (manifest, tree) = parse(&can.config, &can.tree)?;
    let cans = data.join("cans");
    let dir = cans.join(can.manifest_digest.hex());
    if dir.join("complete").is_file() {
        return open_installed(&dir);
    }

    // Every blob the tree needs must be a layer of the manifest (spec §2.2), and is verified
    // on its way into the store.
    let store = FsStore::open(&data.join("store")).map_err(io(data))?;
    let layer_digests: std::collections::BTreeSet<&str> = can
        .manifest
        .layers
        .iter()
        .map(|l| l.digest.as_str())
        .collect();
    // A file's digest -> its compressed layer (formats 2-4): the layer's own digest, and how
    // it is compressed.
    let mut compressed: std::collections::BTreeMap<Digest, (Digest, Codec)> =
        std::collections::BTreeMap::new();
    for l in &can.manifest.layers[2..] {
        let codec = match l.media_type.as_str() {
            FILE_MEDIA_TYPE | BUNDLE_MEDIA_TYPE => None,
            FILE_GZIP_MEDIA_TYPE | BUNDLE_GZIP_MEDIA_TYPE => Some(Codec::Gzip),
            FILE_XZ_MEDIA_TYPE | BUNDLE_XZ_MEDIA_TYPE => Some(Codec::Xz),
            other => {
                return Err(Error::Invalid(vec![format!(
                    "unexpected layer type {other}"
                )]));
            }
        };
        if let Some(codec) = codec {
            let file: Digest = l
                .annotations
                .get(FILE_DIGEST_ANNOTATION)
                .and_then(|d| d.parse().ok())
                .ok_or_else(|| {
                    Error::Invalid(vec![format!(
                        "compressed layer {} doesn't name its file's digest",
                        l.digest
                    )])
                })?;
            compressed.insert(file, (l.parsed_digest()?, codec));
        }
    }
    // Compressed bundles, unpacked into a scratch directory next to the store while installing.
    let staging = data.join(format!(".bundles-{}", std::process::id()));
    let mut unpacked: BTreeMap<Digest, PathBuf> = BTreeMap::new();
    let result = (|| -> Result<(), Error> {
        for e in tree.entries.iter().filter(|e| e.kind == Kind::File) {
            let d = e.file_digest().expect("validated");
            match &e.bundle {
                None => {
                    if store.has(&d) {
                        continue;
                    }
                    if layer_digests.contains(d.to_string().as_str()) {
                        store.put_file(&reader.blob_path(&d), Some(&d))?;
                    } else if let Some((gz, codec)) = compressed.get(&d) {
                        // Decompressed into the store, which checks the file's digest; at most one
                        // byte more than the tree's size is read, so a bomb can't fill the disk.
                        let path = reader.blob_path(gz);
                        // The compressed blob is checked first (spec §5), then what it gives.
                        if Digest::of_file(&path).map_err(io(&path))? != *gz {
                            return Err(Error::Invalid(vec![format!(
                                "{}'s compressed blob doesn't match its digest",
                                e.path
                            )]));
                        }
                        let f = std::fs::File::open(&path).map_err(io(&path))?;
                        let size = e.size.unwrap_or(0);
                        store.put_reader(decoder(*codec, f).take(size + 1), Some(&d))?;
                    } else {
                        return Err(Error::Invalid(vec![format!(
                            "{} is not a layer of the manifest",
                            e.path
                        )]));
                    }
                }
                Some(b) => {
                    let bd: Digest = b.digest.parse().expect("validated");
                    if store.has(&d) {
                        continue;
                    }
                    let path = if layer_digests.contains(b.digest.as_str()) {
                        reader.blob_path(&bd)
                    } else if let Some((gz, codec)) = compressed.get(&bd) {
                        // A compressed bundle is unpacked once, checked, and then read like a plain one.
                        match unpacked.get(&bd) {
                            Some(p) => p.clone(),
                            None => {
                                let p = unpack_bundle(&reader, *codec, gz, &bd, &tree, &staging)?;
                                unpacked.insert(bd, p.clone());
                                p
                            }
                        }
                    } else {
                        return Err(Error::Invalid(vec![format!(
                            "bundle of {} is not a layer",
                            e.path
                        )]));
                    };
                    let mut f = std::fs::File::open(&path).map_err(io(&path))?;
                    f.seek(SeekFrom::Start(b.offset)).map_err(io(&path))?;
                    store.put_reader(f.take(b.length), Some(&d))?;
                }
            }
        }

        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result?;

    // Build the root next to its final place, then rename it there.
    std::fs::create_dir_all(&cans).map_err(io(&cans))?;
    let tmp = cans.join(format!(
        ".tmp-{}-{}",
        can.manifest_digest.hex(),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let root = tmp.join("root");
    std::fs::create_dir_all(&root).map_err(io(&root))?;
    let built = (|| {
        build_root(&root, &tree.entries, &store)?;
        for (name, bytes) in [
            (
                "manifest.json",
                serde_json::to_vec(&can.manifest).unwrap_or_default(),
            ),
            ("config.toml", can.config.clone()),
            ("tree.json", can.tree.clone()),
            ("sbom.json", can.sbom.clone()),
        ] {
            std::fs::write(tmp.join(name), bytes).map_err(io(&tmp))?;
        }
        std::fs::write(tmp.join("complete"), b"").map_err(io(&tmp))
    })();
    if let Err(e) = built {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    if std::fs::rename(&tmp, &dir).is_err() {
        // Installed concurrently by another `cant`.
        let _ = std::fs::remove_dir_all(&tmp);
    }
    let installed = open_installed(&dir)?;
    debug_assert_eq!(installed.manifest, manifest);
    Ok(installed)
}

/// The record of what an installed can's files looked like when they were last hashed.
const STAMPS: &str = "stamps.json";

/// What `stat` says about a file. A write changes `ctime` (which user space can't set), but
/// only to the filesystem clock's current tick: a same-size write in the same tick as the
/// file's last change leaves the stamp as it was. So a stamp vouches for a file only once the
/// file has settled (see [`settled`]), and only settled stamps are recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        Stamp {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

/// How long after its last change a file's stamp starts to vouch for it: longer than any
/// filesystem's timestamp granularity (FAT's is 2 s; ext4's, the kernel's coarse clock tick).
const SETTLE: Duration = Duration::from_secs(2);

/// `stamps.json`'s format: 2 records settled stamps only. A record without it (0.0.52 and
/// earlier) may hold a stamp a same-tick write shares, so it vouches for nothing.
const STAMPS_VERSION: u32 = 2;

/// Whether a file last changed at `ctime` (seconds, nanoseconds) had settled at `t0`: changed
/// more than [`SETTLE`] before it. Any write after `t0` then gets a later `ctime` than the one
/// recorded, whatever the filesystem's granularity. A `ctime` after `t0` (a clock set back)
/// isn't settled: the file is hashed.
fn settled(ctime: (i64, i64), t0: SystemTime) -> bool {
    let (Ok(secs), Ok(nanos)) = (u64::try_from(ctime.0), u32::try_from(ctime.1)) else {
        return false; // before 1970: hashed
    };
    let changed = SystemTime::UNIX_EPOCH + Duration::new(secs, nanos);
    t0.duration_since(changed).is_ok_and(|age| age > SETTLE)
}

#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Stamps {
    #[serde(default)]
    version: u32,
    files: BTreeMap<String, Stamp>,
}

/// Opens an installed can and checks it before use: the manifest and tree parse and agree,
/// every file has its size, and every file that changed (by `stat`) since it was last hashed,
/// or that changed too recently for its stamp to vouch for it ([`settled`]), is hashed again.
/// A can installed before stamps existed hashes its program and loader, as before, and then
/// records stamps; a record from before settled stamps (no version) vouches for nothing.
/// See design/CANS.md §2.
pub fn open_installed(dir: &Path) -> Result<Installed, Error> {
    open_installed_at(dir, SystemTime::now())
}

/// [`open_installed`], with `t0` the time read before the first file is looked at.
pub(crate) fn open_installed_at(dir: &Path, t0: SystemTime) -> Result<Installed, Error> {
    let digest: Digest = format!(
        "sha256:{}",
        dir.file_name().and_then(|n| n.to_str()).unwrap_or_default()
    )
    .parse()
    .map_err(|_| Error::Invalid(vec![format!("{}: not an installed can", dir.display())]))?;
    let read = |name: &str| {
        let p = dir.join(name);
        std::fs::read(&p).map_err(io(&p))
    };
    let (manifest, tree) = parse(&read("config.toml")?, &read("tree.json")?)?;
    let root = dir.join("root");
    // Before the stamps: a repaired file is a new file, hashed again and stamped.
    #[cfg(target_os = "macos")]
    unlink_root(&root, &tree.entries)?;
    let critical: Vec<&str> = std::iter::once(tree.entrypoint.path.as_str())
        .chain(tree.entrypoint.loader.as_deref())
        .collect();
    // An unreadable or malformed record is no record: everything it would vouch for is hashed.
    // An older record is an empty one: every file is hashed, then stamped under the rule.
    let recorded: Option<Stamps> = std::fs::read(dir.join(STAMPS))
        .ok()
        .and_then(|b| serde_json::from_slice::<Stamps>(&b).ok())
        .map(|r| {
            if r.version == STAMPS_VERSION {
                r
            } else {
                Stamps::default()
            }
        });
    let mut seen = Stamps {
        version: STAMPS_VERSION,
        ..Stamps::default()
    };
    let mut changed = false;
    for e in tree.entries.iter().filter(|e| e.kind == Kind::File) {
        let at = root.join(&e.path);
        let meta = std::fs::symlink_metadata(&at).map_err(io(&at))?;
        if !meta.is_file() || Some(meta.len()) != e.size {
            return Err(Error::Invalid(vec![format!(
                "{}: changed since it was installed",
                at.display()
            )]));
        }
        let now = Stamp::of(&meta);
        let settled = settled(now.ctime, t0);
        let unchanged = settled
            && recorded
                .as_ref()
                .is_some_and(|r| r.files.get(&e.path) == Some(&now));
        let hash = match &recorded {
            Some(_) => !unchanged,
            None => critical.contains(&e.path.as_str()),
        };
        if hash {
            let actual = Digest::of_file(&at).map_err(io(&at))?;
            if Some(actual) != e.file_digest() {
                return Err(Error::Invalid(vec![format!(
                    "{}: changed since it was installed",
                    at.display()
                )]));
            }
        }
        changed |= !unchanged;
        if settled {
            seen.files.insert(e.path.clone(), now);
        }
    }
    if changed {
        // Best effort: without a record, the next run hashes again.
        write_stamps(dir, &seen);
    }
    Ok(Installed {
        digest,
        dir: dir.to_path_buf(),
        root,
        manifest,
        tree,
    })
}

/// Replaces the stamps file atomically, so a concurrent `cant` reads the old or the new one.
fn write_stamps(dir: &Path, stamps: &Stamps) {
    // Plain data: serializing can't fail.
    let bytes = serde_json::to_vec(stamps).expect("stamps serialize");
    let tmp = dir.join(format!(".{STAMPS}.{}", std::process::id()));
    if std::fs::write(&tmp, bytes).is_err() || std::fs::rename(&tmp, dir.join(STAMPS)).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Entry;
    use cant_store::Store as _;

    #[test]
    fn a_stamp_vouches_only_for_a_file_changed_over_two_seconds_earlier() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::new(1_000_000, 500_000_000);
        let at = |secs: i64, nanos: i64| settled((secs, nanos), t0);
        assert!(!at(1_000_000, 500_000_000), "the same instant");
        assert!(
            !at(1_000_000, 0),
            "half a second earlier: the same tick on a 1 s filesystem"
        );
        assert!(!at(999_999, 500_000_000), "1 s");
        assert!(!at(999_998, 500_000_000), "exactly 2 s");
        assert!(at(999_998, 499_999_999), "just over 2 s");
        assert!(at(0, 0), "long ago");
        assert!(!at(1_000_001, 0), "after t0: a clock set back");
        assert!(!at(-1, 0), "before 1970");
        assert!(!at(999_000, -1), "nonsense nanoseconds");
    }

    fn file(path: &str, digest: &Digest) -> Entry {
        Entry {
            path: path.into(),
            kind: Kind::File,
            mode: Some("0644".into()),
            size: Some(2),
            digest: Some(digest.to_string()),
            target: None,
            bundle: None,
        }
    }

    #[test]
    fn names_this_file_system_folds_together_refuse_the_can() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FsStore::open(&dir.path().join("store")).expect("store");
        let d = store.put(b"hi").expect("put");
        let root = dir.path().join("root");
        std::fs::create_dir(&root).expect("mkdir");
        build_root(&root, &[file("README", &d)], &store).expect("one name");
        // Two names a case-insensitive volume (macOS's default) holds as one.
        let probe = dir.path().join("Probe");
        std::fs::write(&probe, "").expect("write");
        let folds_case = dir.path().join("probe").exists();
        let root2 = dir.path().join("root2");
        std::fs::create_dir(&root2).expect("mkdir");
        let r = build_root(&root2, &[file("README", &d), file("readme", &d)], &store);
        if folds_case {
            let e = r.expect_err("folded");
            assert!(e.to_string().contains("`readme`"), "{e}");
            assert!(e.to_string().contains("can't be installed here"), "{e}");
        } else {
            r.expect("a case-sensitive file system holds both");
        }
        // What the refusal says, on a file system that tells the two names apart too.
        let exists = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
        let e = folded("readme", &root2, exists).to_string();
        assert!(e.contains("the same name as `readme`"), "{e}");
        assert!(e.contains("can't be installed here"), "{e}");
        // Any other failure keeps its full path.
        let gone = dir.path().join("gone");
        let e = build_root(&gone, &[file("x", &d)], &store).expect_err("no root");
        assert!(
            matches!(&e, Error::Io { path, .. } if path == &gone.join("x")),
            "{e:?}"
        );
    }
}
