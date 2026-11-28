//! Unpacking release archives for `cant build`, carefully: an archive is untrusted input even
//! when its hash is pinned (the hash says it's the file upstream published, not that upstream
//! is careful). Only regular files are written, only under the destination, only with plain
//! modes; links, devices and paths that leave the destination are refused or skipped.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// How much one archive may unpack.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub files: usize,
}

/// 4 GiB and 100,000 files.
pub const LIMITS: Limits = Limits {
    bytes: 4 << 30,
    files: 100_000,
};

/// How a source file is packaged, judged from its URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    TarGz,
    /// Not an archive: the file is the program itself.
    Plain,
}

pub fn kind(url: &str) -> Kind {
    let name = url.rsplit('/').next().unwrap_or(url);
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Kind::TarGz
    } else {
        Kind::Plain
    }
}

/// What [`unpack`] wrote and what it left out.
#[derive(Debug, Default)]
pub struct Unpacked {
    /// Relative paths of the files written, in archive order.
    pub files: Vec<String>,
    pub notes: Vec<String>,
}

/// Unpacks the members of a `.tar.gz` for which `wanted(path)` is true into `dest`, where
/// `path` is the member's normalized relative path (`./` removed).
pub fn unpack_tar_gz(
    archive: &Path,
    dest: &Path,
    wanted: impl Fn(&str) -> bool,
) -> Result<Unpacked, String> {
    unpack_tar_gz_limited(archive, dest, wanted, LIMITS)
}

fn unpack_tar_gz_limited(
    archive: &Path,
    dest: &Path,
    wanted: impl Fn(&str) -> bool,
    limits: Limits,
) -> Result<Unpacked, String> {
    let f = std::fs::File::open(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(f));
    let mut out = Unpacked::default();
    let mut total = 0u64;
    let entries = tar
        .entries()
        .map_err(|e| format!("{}: {e}", archive.display()))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("{}: {e}", archive.display()))?;
        let raw = entry
            .path()
            .map_err(|e| format!("{}: {e}", archive.display()))?
            .into_owned();
        let Some(path) = normalize(&raw) else {
            return Err(format!(
                "{}: the member `{}` would leave the destination",
                archive.display(),
                raw.display()
            ));
        };
        if path.is_empty() || !wanted(&path) {
            continue;
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue; // directories are made for the files in them
        }
        // A GNU sparse file is a regular file with holes; the reader fills them in.
        if !kind.is_file() && !kind.is_gnu_sparse() {
            if kind.is_symlink() || kind.is_hard_link() {
                return Err(format!(
                    "{}: `{path}` is a link; links in a can's sources aren't supported",
                    archive.display()
                ));
            }
            out.notes
                .push(format!("skipped `{path}` (not a regular file)"));
            continue;
        }
        let size = entry.header().size().unwrap_or(0);
        total += size;
        if total > limits.bytes || out.files.len() >= limits.files {
            return Err(format!("{}: too large to unpack", archive.display()));
        }
        let executable = entry.header().mode().unwrap_or(0) & 0o111 != 0;
        let to = dest.join(&path);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        write_new(&to, &mut entry, executable)?;
        out.files.push(path);
    }
    Ok(out)
}

/// Copies a plain (not archived) source to `to`, executable.
pub fn place_plain(source: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut f = std::fs::File::open(source).map_err(|e| format!("{}: {e}", source.display()))?;
    write_new(to, &mut f, true)
}

/// Writes a new regular file (never through an existing name or link) with a plain mode.
fn write_new(to: &Path, from: &mut impl Read, executable: bool) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(to)
        .map_err(|e| format!("{}: {e}", to.display()))?;
    std::io::copy(from, &mut f).map_err(|e| format!("{}: {e}", to.display()))?;
    Ok(())
}

/// A member path as a relative path with only normal components, or `None` if it would leave
/// the destination (`..`, absolute, a drive prefix).
fn normalize(raw: &Path) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for c in raw.components() {
        match c {
            Component::Normal(p) => parts.push(p.to_str()?),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

/// Every regular file under `dir`, as paths relative to it, sorted.
pub fn walk(dir: &Path) -> Result<Vec<PathBuf>, String> {
    fn go(base: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .collect();
        names.sort_by_key(std::fs::DirEntry::file_name);
        for e in names {
            let p = e.path();
            let t = e.file_type().map_err(|e| format!("{}: {e}", p.display()))?;
            if t.is_dir() {
                go(base, &p, out)?;
            } else if t.is_file() {
                out.push(p.strip_prefix(base).expect("under base").to_path_buf());
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    go(dir, dir, &mut out)?;
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A `.tar.gz` with the given members: (path, mode, contents), or a symlink when the
    /// contents start with `->`.
    pub fn tar_gz(members: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, mode, data) in members {
            let mut h = tar::Header::new_gnu();
            if let Some(target) = data.strip_prefix(b"->") {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_size(0);
                h.set_mode(*mode);
                b.append_link(&mut h, path, std::str::from_utf8(target).expect("utf8"))
                    .expect("link");
            } else {
                h.set_size(data.len() as u64);
                h.set_mode(*mode);
                h.set_cksum();
                // `append_data` refuses `..`; write the name raw to test our own check.
                h.as_gnu_mut().expect("gnu").name[..path.len()].copy_from_slice(path.as_bytes());
                h.set_cksum();
                b.append(&h, *data).expect("append");
            }
        }
        b.into_inner().expect("tar").finish().expect("gz")
    }

    #[test]
    fn wanted_files_unpack_with_plain_modes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(
            &a,
            tar_gz(&[
                ("./tool", 0o4755, b"#!x"),
                ("LICENSE", 0o600, b"MIT"),
                ("docs/README.md", 0o644, b"readme"),
            ]),
        )
        .expect("write");
        let dest = dir.path().join("out");
        let u = unpack_tar_gz(&a, &dest, |p| p != "docs/README.md").expect("unpack");
        assert_eq!(u.files, ["tool", "LICENSE"]);
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| {
            std::fs::metadata(dest.join(p))
                .expect("meta")
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("tool"), 0o755, "no setuid");
        assert_eq!(mode("LICENSE"), 0o644);
        assert!(!dest.join("docs").exists());
    }

    #[test]
    fn members_that_leave_the_destination_or_link_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("out");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(&a, tar_gz(&[("../evil", 0o644, b"x")])).expect("write");
        let e = unpack_tar_gz(&a, &dest, |_| true).expect_err("refused");
        assert!(e.contains("would leave the destination"), "{e}");
        assert!(!dir.path().join("evil").exists());

        std::fs::write(&a, tar_gz(&[("tool", 0o755, b"->/etc/passwd")])).expect("write");
        let e = unpack_tar_gz(&a, &dest, |_| true).expect_err("refused");
        assert!(e.contains("is a link"), "{e}");
    }

    #[test]
    fn limits_stop_large_archives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(&a, tar_gz(&[("a", 0o644, b"12345"), ("b", 0o644, b"6")])).expect("write");
        let small = Limits {
            bytes: 4,
            files: 10,
        };
        let e =
            unpack_tar_gz_limited(&a, &dir.path().join("o1"), |_| true, small).expect_err("bytes");
        assert!(e.contains("too large to unpack"), "{e}");
        let one = Limits {
            bytes: 100,
            files: 1,
        };
        let e =
            unpack_tar_gz_limited(&a, &dir.path().join("o2"), |_| true, one).expect_err("files");
        assert!(e.contains("too large to unpack"), "{e}");
    }

    #[test]
    fn odd_members_and_broken_archives() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A directory entry, a FIFO and a file: the directory is implied, the FIFO skipped.
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        let mut d = tar::Header::new_gnu();
        d.set_entry_type(tar::EntryType::Directory);
        d.set_size(0);
        d.set_mode(0o755);
        b.append_data(&mut d, "lib/", std::io::empty())
            .expect("dir");
        let mut f = tar::Header::new_gnu();
        f.set_entry_type(tar::EntryType::Fifo);
        f.set_size(0);
        f.set_mode(0o644);
        b.append_data(&mut f, "lib/pipe", std::io::empty())
            .expect("fifo");
        let mut r = tar::Header::new_gnu();
        r.set_size(2);
        r.set_mode(0o644);
        b.append_data(&mut r, "lib/x.so", &b"so"[..]).expect("file");
        let bytes = b.into_inner().expect("tar").finish().expect("gz");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(&a, bytes).expect("write");
        let dest = dir.path().join("out");
        let u = unpack_tar_gz(&a, &dest, |_| true).expect("unpack");
        assert_eq!(u.files, ["lib/x.so"]);
        assert_eq!(u.notes, ["skipped `lib/pipe` (not a regular file)"]);
        // Unpacking again over the same files: never through an existing name.
        let e = unpack_tar_gz(&a, &dest, |_| true).expect_err("exists");
        assert!(e.contains("x.so"), "{e}");
        // Not a gzip file at all, or no file.
        std::fs::write(&a, b"not gzip").expect("write");
        assert!(unpack_tar_gz(&a, &dest, |_| true).is_err());
        assert!(unpack_tar_gz(&dir.path().join("missing"), &dest, |_| true).is_err());
    }

    #[test]
    fn plain_sources_and_walking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("tool-linux-arm64");
        std::fs::write(&src, b"\x7fELF").expect("write");
        let to = dir.path().join("app/bin/tool");
        place_plain(&src, &to).expect("place");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&to).expect("meta").permissions().mode() & 0o777,
            0o755
        );
        assert!(place_plain(&dir.path().join("missing"), &dir.path().join("x")).is_err());
        std::fs::write(dir.path().join("app/LICENSE"), b"MIT").expect("write");
        let files = walk(&dir.path().join("app")).expect("walk");
        assert_eq!(files, [PathBuf::from("LICENSE"), PathBuf::from("bin/tool")]);
        assert!(walk(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn kinds_come_from_the_url() {
        assert_eq!(kind("https://x/a_Linux_arm64.tar.gz"), Kind::TarGz);
        assert_eq!(kind("https://x/a.tgz"), Kind::TarGz);
        assert_eq!(kind("https://x/tool-linux-arm64"), Kind::Plain);
        assert_eq!(normalize(Path::new("./a/./b")).as_deref(), Some("a/b"));
        assert_eq!(normalize(Path::new("/etc/passwd")), None);
    }
}
