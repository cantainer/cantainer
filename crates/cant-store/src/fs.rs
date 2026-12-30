//! A content-addressed store in a directory.
//!
//! ```text
//! <root>/blobs/sha256/ab/abcdef…   one file per digest, mode 0555, never modified
//! <root>/tmp/                       incoming files, renamed into place once verified
//! ```
//!
//! Objects are written to `tmp/` while being hashed and only renamed to their name once the
//! digest is known (and matches the expected one, if given), so a reader never sees a partial or
//! wrong object under a digest's name. Objects are mode 0555: the same object is hard-linked into
//! every can that contains it on Linux (cloned on macOS, with its mode), hard links share one
//! mode, and some of those files are programs.

use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as _, Sha256};

use crate::{Digest, Store, StoreError};

/// Mode of stored objects.
const OBJECT_MODE: u32 = 0o555;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A content-addressed store rooted at a directory.
#[derive(Debug, Clone)]
pub struct FsStore {
    root: PathBuf,
}

impl FsStore {
    /// Opens (creating if needed) the store at `root`.
    pub fn open(root: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(root.join("blobs/sha256"))?;
        std::fs::create_dir_all(root.join("tmp"))?;
        Ok(FsStore {
            root: root.to_path_buf(),
        })
    }

    /// The store's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the object `digest` lives (whether or not it is present).
    pub fn path_of(&self, digest: &Digest) -> PathBuf {
        let hex = digest.hex();
        self.root.join("blobs/sha256").join(&hex[..2]).join(hex)
    }

    /// Whether the object is present (not verified).
    pub fn has(&self, digest: &Digest) -> bool {
        std::fs::symlink_metadata(self.path_of(digest)).is_ok_and(|m| m.file_type().is_file())
    }

    fn temp_path(&self) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        self.root
            .join("tmp")
            .join(format!("{}-{n}-{nanos}", std::process::id()))
    }

    /// Adds everything `reader` yields. If `expected` is given, the object is stored only if it
    /// has that digest; otherwise nothing is stored and [`StoreError::Corrupt`] is returned.
    pub fn put_reader(
        &self,
        mut reader: impl Read,
        expected: Option<&Digest>,
    ) -> Result<Digest, StoreError> {
        let tmp = self.temp_path();
        let result = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(StoreError::Io(e)),
                };
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n])?;
            }
            file.sync_all()?;
            self.place(&tmp, &file, Digest(hasher.finalize().into()), expected)
        })();
        let _ = std::fs::remove_file(&tmp);
        result
    }

    /// Gives a written and synced temporary file its name, if its digest is the expected one.
    fn place(
        &self,
        tmp: &Path,
        file: &std::fs::File,
        digest: Digest,
        expected: Option<&Digest>,
    ) -> Result<Digest, StoreError> {
        if let Some(expected) = expected
            && *expected != digest
        {
            return Err(StoreError::Corrupt {
                expected: *expected,
                actual: digest,
            });
        }
        file.set_permissions(std::fs::Permissions::from_mode(OBJECT_MODE))?;
        let target = self.path_of(&digest);
        if !self.has(&digest) {
            std::fs::create_dir_all(target.parent().expect("object paths have a parent"))?;
            std::fs::rename(tmp, &target)?;
        }
        Ok(digest)
    }

    /// On a filesystem that shares blocks between files (btrfs, XFS), adds a clone of `src`:
    /// no second copy on disk. The clone is read back and hashed before it gets its name, like
    /// any other write, so a source changed meanwhile is caught. `None` where the filesystem
    /// can't clone (ext4, tmpfs, another filesystem), and the caller copies.
    #[cfg(target_os = "linux")]
    fn put_clone(
        &self,
        src: &std::fs::File,
        expected: Option<&Digest>,
    ) -> Result<Option<Digest>, StoreError> {
        let tmp = self.temp_path();
        let result = (|| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp)?;
            if rustix::fs::ioctl_ficlone(&file, src).is_err() {
                return Ok(None);
            }
            let digest = Digest::of_reader(&file)?;
            file.sync_all()?;
            self.place(&tmp, &file, digest, expected).map(Some)
        })();
        let _ = std::fs::remove_file(&tmp);
        result
    }

    /// macOS: `std::fs::copy` clones on APFS (`fclonefileat`, falling back to a copy), so the
    /// object shares its blocks with `src`. Read back and hashed before it gets its name.
    #[cfg(target_os = "macos")]
    fn put_clone(&self, src: &Path, expected: Option<&Digest>) -> Result<Digest, StoreError> {
        let tmp = self.temp_path();
        let result = (|| {
            std::fs::copy(src, &tmp)?;
            let file = std::fs::OpenOptions::new().read(true).open(&tmp)?;
            let digest = Digest::of_reader(&file)?;
            file.sync_all()?;
            self.place(&tmp, &file, digest, expected)
        })();
        let _ = std::fs::remove_file(&tmp);
        result
    }

    /// Adds the contents of a file: a clone where the filesystem can make one, else a copy.
    pub fn put_file(&self, path: &Path, expected: Option<&Digest>) -> Result<Digest, StoreError> {
        #[cfg(target_os = "macos")]
        return self.put_clone(path, expected);
        #[cfg(not(target_os = "macos"))]
        {
            let file = std::fs::File::open(path)?;
            #[cfg(target_os = "linux")]
            if let Some(digest) = self.put_clone(&file, expected)? {
                return Ok(digest);
            }
            self.put_reader(file, expected)
        }
    }

    /// Re-reads an object and checks its digest.
    pub fn verify(&self, digest: &Digest) -> Result<(), StoreError> {
        let file = match std::fs::File::open(self.path_of(digest)) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(StoreError::NotFound(*digest));
            }
            Err(e) => return Err(e.into()),
        };
        let actual = Digest::of_reader(file)?;
        if actual == *digest {
            Ok(())
        } else {
            Err(StoreError::Corrupt {
                expected: *digest,
                actual,
            })
        }
    }
}

impl Store for FsStore {
    fn contains(&self, digest: &Digest) -> Result<bool, StoreError> {
        Ok(self.has(digest))
    }

    fn put(&self, bytes: &[u8]) -> Result<Digest, StoreError> {
        self.put_reader(bytes, None)
    }

    fn get(&self, digest: &Digest) -> Result<Vec<u8>, StoreError> {
        let bytes = match std::fs::read(self.path_of(digest)) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(StoreError::NotFound(*digest));
            }
            Err(e) => return Err(e.into()),
        };
        let actual = Digest::of_bytes(&bytes);
        if actual == *digest {
            Ok(bytes)
        } else {
            Err(StoreError::Corrupt {
                expected: *digest,
                actual,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, FsStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = FsStore::open(dir.path()).expect("open");
        (dir, s)
    }

    #[test]
    fn put_get_and_dedupe() {
        let (_d, s) = store();
        let a = s.put(b"hello").expect("put");
        assert_eq!(a, Digest::of_bytes(b"hello"));
        assert_eq!(s.put(b"hello").expect("again"), a);
        assert_eq!(s.get(&a).expect("get"), b"hello");
        assert!(s.contains(&a).expect("contains"));
        let mode = std::fs::metadata(s.path_of(&a))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, OBJECT_MODE);
        assert_eq!(
            std::fs::read_dir(s.root().join("tmp"))
                .expect("tmp")
                .count(),
            0
        );
    }

    #[test]
    fn wrong_expected_digest_stores_nothing() {
        let (_d, s) = store();
        let wrong = Digest::of_bytes(b"something else");
        match s.put_reader(&b"hello"[..], Some(&wrong)) {
            Err(StoreError::Corrupt { expected, actual }) => {
                assert_eq!(expected, wrong);
                assert_eq!(actual, Digest::of_bytes(b"hello"));
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
        assert!(!s.has(&Digest::of_bytes(b"hello")));
        assert_eq!(
            std::fs::read_dir(s.root().join("tmp"))
                .expect("tmp")
                .count(),
            0
        );
    }

    #[test]
    fn tampering_is_detected() {
        let (_d, s) = store();
        let a = s.put(b"hello").expect("put");
        let p = s.path_of(&a);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::write(&p, b"evil").expect("write");
        assert!(matches!(s.get(&a), Err(StoreError::Corrupt { .. })));
        assert!(matches!(s.verify(&a), Err(StoreError::Corrupt { .. })));
        assert!(matches!(
            s.verify(&Digest::of_bytes(b"absent")),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn missing_and_unreadable_objects_are_errors() {
        let (_d, s) = store();
        let absent = Digest::of_bytes(b"absent");
        assert!(matches!(s.get(&absent), Err(StoreError::NotFound(_))));
        // A shard that is a file, not a directory: opening the object fails with ENOTDIR,
        // which is an I/O error rather than "not found" (also as root).
        let shard = s.path_of(&absent).parent().expect("shard").to_path_buf();
        std::fs::create_dir_all(shard.parent().expect("blobs")).expect("mkdir");
        std::fs::write(&shard, b"").expect("write");
        assert!(matches!(s.get(&absent), Err(StoreError::Io(_))));
        assert!(matches!(s.verify(&absent), Err(StoreError::Io(_))));
    }

    /// A reader that is interrupted once, returns some bytes, then fails.
    struct Flaky(u8);

    impl Read for Flaky {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => Err(io::ErrorKind::Interrupted.into()),
                2 => {
                    buf[..5].copy_from_slice(b"hello");
                    Ok(5)
                }
                _ => Err(io::Error::other("disk gone")),
            }
        }
    }

    #[test]
    fn put_reader_retries_interrupts_and_cleans_up_after_a_read_error() {
        let (_d, s) = store();
        match s.put_reader(Flaky(0), None) {
            Err(StoreError::Io(e)) => assert_eq!(e.to_string(), "disk gone"),
            other => panic!("expected an I/O error, got {other:?}"),
        }
        assert!(!s.has(&Digest::of_bytes(b"hello")));
        assert_eq!(
            std::fs::read_dir(s.root().join("tmp"))
                .expect("tmp")
                .count(),
            0
        );
    }

    /// `put_file` on a store at `root`, with the source next to it: a clone where `root`'s
    /// filesystem can make one. Returns the source, the object and its digest.
    fn put_file_in(root: &Path) -> (PathBuf, PathBuf, Digest) {
        let s = FsStore::open(&root.join("store")).expect("open");
        let src = root.join("source");
        let bytes: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &bytes).expect("write");
        let want = Digest::of_bytes(&bytes);
        // The wrong digest stores nothing and leaves nothing behind.
        let wrong = Digest::of_bytes(b"something else");
        assert!(matches!(
            s.put_file(&src, Some(&wrong)),
            Err(StoreError::Corrupt { .. })
        ));
        assert!(!s.has(&want));
        let d = s.put_file(&src, Some(&want)).expect("put");
        assert_eq!(d, want);
        s.verify(&d).expect("verify");
        assert_eq!(
            std::fs::read_dir(root.join("store/tmp"))
                .expect("tmp")
                .count(),
            0,
            "no temporary files left"
        );
        let object = s.path_of(&d);
        let mode = std::fs::metadata(&object)
            .expect("object")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, OBJECT_MODE);
        (src, object, d)
    }

    #[test]
    fn put_file_copies_where_the_filesystem_cant_clone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (src, object, _) = put_file_in(dir.path());
        // A copy: changing the source leaves the object alone.
        std::fs::write(&src, b"changed").expect("write");
        assert_eq!(std::fs::metadata(&object).expect("object").len(), 1_000_000);
        assert!(
            FsStore::open(dir.path())
                .expect("open")
                .put_file(&dir.path().join("missing"), None)
                .is_err()
        );
    }

    /// Runs where `CANT_TEST_REFLINK_DIR` names a directory on btrfs or XFS (the VM's check
    /// mounts one); skipped elsewhere.
    #[cfg(target_os = "linux")]
    #[test]
    fn put_file_clones_where_the_filesystem_shares_blocks() {
        let Some(base) = std::env::var_os("CANT_TEST_REFLINK_DIR") else {
            eprintln!("skipped: CANT_TEST_REFLINK_DIR is not set");
            return;
        };
        let dir = tempfile::tempdir_in(base).expect("tempdir");
        let (src, object, _) = put_file_in(dir.path());
        // filefrag marks extents that other files share.
        let out = std::process::Command::new("filefrag")
            .arg("-v")
            .arg(&object)
            .output()
            .expect("filefrag");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("shared"), "not a clone:\n{text}");
        // Still a separate file: changing the source leaves the object alone.
        std::fs::write(&src, b"changed").expect("write");
        assert_eq!(std::fs::metadata(&object).expect("object").len(), 1_000_000);
    }
}
