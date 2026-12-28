//! Unpacking release archives for `cant build`, carefully: an archive is untrusted input even
//! when its hash is pinned (the hash says it's the file upstream published, not that upstream
//! is careful). Only regular files are written, only under the destination, only with plain
//! modes; devices and paths that leave the destination are refused or skipped. A wanted link
//! (a soname link such as `libx.so -> libx.so.1`) is written as a copy of the unpacked file it
//! ends at; a link that leaves the archive, loops, or ends at a directory, a missing member or
//! one that isn't unpacked is refused.

use std::collections::{BTreeMap, BTreeSet};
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

/// A compression, of a tar archive or of a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    None,
    Gzip,
    Xz,
    Bzip2,
    Zstd,
}

/// How a source file is packaged, judged from its URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tar(Compression),
    Zip,
    /// One compressed file: the program itself (`tool-linux-amd64.gz`).
    Compressed(Compression),
    /// Not an archive: the file is the program itself.
    Plain,
}

/// File name endings, longest first where one ends another (`.tar.gz` before `.gz`).
const SUFFIXES: &[(&str, Kind)] = &[
    (".tar.gz", Kind::Tar(Compression::Gzip)),
    (".tgz", Kind::Tar(Compression::Gzip)),
    (".tar.xz", Kind::Tar(Compression::Xz)),
    (".txz", Kind::Tar(Compression::Xz)),
    (".tar.bz2", Kind::Tar(Compression::Bzip2)),
    (".tbz2", Kind::Tar(Compression::Bzip2)),
    (".tbz", Kind::Tar(Compression::Bzip2)),
    (".tar.zst", Kind::Tar(Compression::Zstd)),
    (".tzst", Kind::Tar(Compression::Zstd)),
    (".tar", Kind::Tar(Compression::None)),
    (".zip", Kind::Zip),
    (".gz", Kind::Compressed(Compression::Gzip)),
    (".xz", Kind::Compressed(Compression::Xz)),
    (".bz2", Kind::Compressed(Compression::Bzip2)),
    (".zst", Kind::Compressed(Compression::Zstd)),
];

pub fn kind(url: &str) -> Kind {
    let name = url.rsplit('/').next().unwrap_or(url).to_ascii_lowercase();
    SUFFIXES
        .iter()
        .find(|(s, _)| name.ends_with(s))
        .map_or(Kind::Plain, |(_, k)| *k)
}

/// The memory an xz source may make the decoder use, in KiB: xz's largest preset needs
/// about 65 MiB; 1 GiB leaves room for any real release.
const XZ_MEMORY_LIMIT_KIB: u32 = 1 << 20;

/// A reader that decompresses `r`.
fn decompress<'a>(c: Compression, r: impl Read + 'a) -> Result<Box<dyn Read + 'a>, String> {
    Ok(match c {
        Compression::None => Box::new(r),
        Compression::Gzip => Box::new(flate2::read::GzDecoder::new(r)),
        Compression::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
            r,
            true,
            XZ_MEMORY_LIMIT_KIB,
        )),
        Compression::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(r)),
        Compression::Zstd => {
            Box::new(ruzstd::decoding::StreamingDecoder::new(r).map_err(|e| format!("zstd: {e}"))?)
        }
    })
}

/// Most links followed for one path.
pub(crate) const MAX_HOPS: usize = 40;

/// Where a link written at `link` (a relative path) with `target` points, as a relative path:
/// a relative target from the link's directory, an absolute one from the top. `None` if it
/// climbs above the top.
pub(crate) fn link_target(link: &str, target: &str) -> Option<String> {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        link.rsplit_once('/')
            .map_or(Vec::new(), |(dir, _)| dir.split('/').collect())
    };
    for p in target.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            p => parts.push(p),
        }
    }
    Some(parts.join("/"))
}

/// What [`unpack`] wrote and what it left out.
#[derive(Debug, Default)]
pub struct Unpacked {
    /// Relative paths of the files written, in archive order.
    pub files: Vec<String>,
    pub notes: Vec<String>,
}

/// Unpacks the wanted members of a tar archive (plain or compressed) or a zip archive. With
/// `strip`, only members under that top directory count, and they are written without it
/// (`node-v24/bin/node` is `bin/node`); `wanted` sees the stripped path.
pub fn unpack(
    archive: &Path,
    kind: Kind,
    strip: Option<&str>,
    dest: &Path,
    wanted: impl Fn(&str) -> bool,
) -> Result<Unpacked, String> {
    unpack_with(archive, kind, strip, dest, wanted, LIMITS)
}

/// The one directory every file of an archive is under (`gh_2.108.0_linux_amd64` for
/// `gh_2.108.0_linux_amd64/bin/gh`), read with the same limits and refusals as [`unpack`] and
/// writing nothing; `None` when the files aren't all in one.
pub fn top_dir(archive: &Path, kind: Kind) -> Result<Option<String>, String> {
    let seen = std::cell::RefCell::new(BTreeSet::new());
    let nowhere = archive.with_extension("top-dir-unused");
    unpack_with(
        archive,
        kind,
        None,
        &nowhere,
        |p| {
            seen.borrow_mut()
                .insert(p.split_once('/').map(|(top, _)| top.to_string()));
            false
        },
        LIMITS,
    )?;
    let seen = seen.into_inner();
    Ok(match seen.into_iter().collect::<Vec<_>>().as_slice() {
        [Some(top)] => Some(top.clone()),
        _ => None,
    })
}

/// [`unpack`], with `strip_top_dir`: the archive's one top directory left out, or an error
/// naming `field` when its files aren't in one.
pub fn unpack_stripped(
    archive: &Path,
    kind: Kind,
    strip_top_dir: bool,
    field: &str,
    dest: &Path,
    wanted: impl Fn(&str) -> bool,
) -> Result<Unpacked, String> {
    let top = if strip_top_dir {
        Some(top_dir(archive, kind)?.ok_or_else(|| {
            format!(
                "{}: {field}, but its files aren't all in one top directory",
                archive.display()
            )
        })?)
    } else {
        None
    };
    unpack(archive, kind, top.as_deref(), dest, wanted)
}

fn unpack_with(
    archive: &Path,
    kind: Kind,
    strip: Option<&str>,
    dest: &Path,
    wanted: impl Fn(&str) -> bool,
    limits: Limits,
) -> Result<Unpacked, String> {
    let mut out = Out {
        archive,
        strip,
        dest,
        limits,
        total: 0,
        unpacked: Unpacked::default(),
        members: BTreeMap::new(),
    };
    match kind {
        Kind::Tar(c) => unpack_tar(&mut out, c, &wanted)?,
        Kind::Zip => unpack_zip(&mut out, &wanted)?,
        Kind::Compressed(_) | Kind::Plain => {
            return Err(format!("{} is not an archive", archive.display()));
        }
    }
    out.links(&wanted)?;
    Ok(out.unpacked)
}

/// A member of the archive, by its (stripped) path.
#[derive(Debug, Clone)]
enum Member {
    File {
        written: bool,
        executable: bool,
    },
    Dir,
    /// A symbolic link's target as written.
    Symlink(String),
    /// A hard link's target: an archive path, `None` if it isn't one this unpacking sees.
    HardLink(Option<String>),
}

/// Where an archive's members go, and what has been written so far.
struct Out<'a> {
    archive: &'a Path,
    strip: Option<&'a str>,
    dest: &'a Path,
    limits: Limits,
    total: u64,
    unpacked: Unpacked,
    members: BTreeMap<String, Member>,
}

impl Out<'_> {
    fn err(&self, e: impl std::fmt::Display) -> String {
        format!("{}: {e}", self.archive.display())
    }

    /// The relative path a member named `raw` is written to, or `None` if it's outside the
    /// stripped top directory.
    fn path(&self, raw: &Path) -> Result<Option<String>, String> {
        let Some(path) = normalize(raw) else {
            return Err(self.err(format!(
                "the member `{}` would leave the destination",
                raw.display()
            )));
        };
        let path = match self.strip {
            Some(top) => match path.strip_prefix(top).and_then(|r| r.strip_prefix('/')) {
                Some(rest) => rest.to_string(),
                None => return Ok(None),
            },
            None => path,
        };
        Ok((!path.is_empty()).then_some(path))
    }

    /// Remembers a member (wanted or not): links are resolved through all of them.
    fn record(&mut self, path: String, m: Member) -> Result<(), String> {
        // Members, wanted or not: ten times the files that may be written.
        if self.members.len() >= self.limits.files.saturating_mul(10) {
            return Err(self.err("has too many members"));
        }
        self.members.insert(path, m);
        Ok(())
    }

    /// Writes every wanted link as a copy of the unpacked file it ends at.
    fn links(&mut self, wanted: &impl Fn(&str) -> bool) -> Result<(), String> {
        let links: Vec<String> = self
            .members
            .iter()
            .filter(|(p, m)| {
                matches!(m, Member::Symlink(_) | Member::HardLink(_)) && wanted(p.as_str())
            })
            .map(|(p, _)| p.clone())
            .collect();
        for link in links {
            let (at, executable) = self.end_of(&link)?;
            let from = self.dest.join(&at);
            let (size, mut f) = std::fs::File::open(&from)
                .and_then(|f| Ok((f.metadata()?.len(), f)))
                .map_err(|e| format!("{}: {e}", from.display()))?;
            self.file(link, size, executable, &mut f)?;
        }
        Ok(())
    }

    /// The unpacked file a link ends at, and whether it's executable.
    fn end_of(&self, link: &str) -> Result<(String, bool), String> {
        let mut at = link.to_string();
        for _ in 0..MAX_HOPS {
            at = match self.members.get(&at) {
                Some(Member::Symlink(t)) => (!t.starts_with('/'))
                    .then(|| link_target(&at, t))
                    .flatten()
                    .ok_or_else(|| {
                        self.err(format!("`{link}` links to `{t}`, outside the archive"))
                    })?,
                Some(Member::HardLink(t)) => t.clone().ok_or_else(|| {
                    self.err(format!(
                        "`{link}` is a hard link to a file outside the archive"
                    ))
                })?,
                Some(Member::File {
                    written: true,
                    executable,
                }) => return Ok((at, *executable)),
                Some(Member::File { written: false, .. }) => {
                    return Err(self.err(format!(
                        "`{link}` links to `{at}`, which isn't unpacked (add it to build.include)"
                    )));
                }
                Some(Member::Dir) => return Err(self.dir_link(link, &at)),
                None if self
                    .members
                    .keys()
                    .any(|k| k.starts_with(&format!("{at}/"))) =>
                {
                    return Err(self.dir_link(link, &at));
                }
                None => {
                    return Err(self.err(format!(
                        "`{link}` links to `{at}`, which isn't in the archive"
                    )));
                }
            };
        }
        Err(self.err(format!("`{link}`: too many levels of links")))
    }

    fn dir_link(&self, link: &str, at: &str) -> String {
        self.err(format!(
            "`{link}` links to the directory `{at}`; links to directories aren't supported"
        ))
    }

    fn skip(&mut self, path: &str) {
        self.unpacked
            .notes
            .push(format!("skipped `{path}` (not a regular file)"));
    }

    /// Writes the member `path` of `size` bytes from `data`, which must give exactly that many.
    fn file(
        &mut self,
        path: String,
        size: u64,
        executable: bool,
        data: &mut dyn Read,
    ) -> Result<(), String> {
        self.total = self.total.saturating_add(size);
        if self.total > self.limits.bytes || self.unpacked.files.len() >= self.limits.files {
            return Err(self.err("too large to unpack"));
        }
        let to = self.dest.join(&path);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let written = write_new(&to, &mut data.take(size.saturating_add(1)), executable)?;
        if written != size {
            return Err(self.err(format!(
                "`{path}` is {written} bytes, not the {size} the archive says"
            )));
        }
        self.unpacked.files.push(path);
        Ok(())
    }
}

fn unpack_tar(
    out: &mut Out<'_>,
    c: Compression,
    wanted: &impl Fn(&str) -> bool,
) -> Result<(), String> {
    let f = std::fs::File::open(out.archive).map_err(|e| out.err(e))?;
    let mut tar = tar::Archive::new(decompress(c, f).map_err(|e| out.err(e))?);
    for entry in tar.entries().map_err(|e| out.err(e))? {
        let mut entry = entry.map_err(|e| out.err(e))?;
        let raw = entry.path().map_err(|e| out.err(e))?.into_owned();
        let Some(path) = out.path(&raw)? else {
            continue;
        };
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            // Directories are made for the files in them.
            out.record(path, Member::Dir)?;
            continue;
        }
        if kind.is_symlink() || kind.is_hard_link() {
            let target = entry
                .link_name()
                .map_err(|e| out.err(e))?
                .ok_or_else(|| out.err(format!("`{path}` is a link without a target")))?
                .into_owned();
            let m = if kind.is_symlink() {
                Member::Symlink(target.to_string_lossy().into_owned())
            } else {
                Member::HardLink(out.path(&target).ok().flatten())
            };
            out.record(path, m)?;
            continue;
        }
        // A GNU sparse file is a regular file with holes; the reader fills them in.
        if !kind.is_file() && !kind.is_gnu_sparse() {
            if wanted(&path) {
                out.skip(&path);
            }
            continue;
        }
        let size = entry.size();
        let executable = entry.header().mode().unwrap_or(0) & 0o111 != 0;
        let written = wanted(&path);
        if written {
            out.file(path.clone(), size, executable, &mut entry)?;
        }
        out.record(
            path,
            Member::File {
                written,
                executable,
            },
        )?;
    }
    Ok(())
}

/// The longest link target read from a zip member (Linux's `PATH_MAX`).
const MAX_LINK_TARGET: u64 = 4096;

/// The largest LZMA dictionary a zip member may ask for (the decoder allocates it).
const MAX_LZMA_DICT: u32 = 1 << 30;

fn unpack_zip(out: &mut Out<'_>, wanted: &impl Fn(&str) -> bool) -> Result<(), String> {
    use zip::CompressionMethod as M;
    let f = std::fs::File::open(out.archive).map_err(|e| out.err(e))?;
    let mut zip = zip::ZipArchive::new(f).map_err(|e| out.err(e))?;
    for i in 0..zip.len() {
        // Raw: the members are decompressed here, each checked against its CRC-32.
        let mut member = zip.by_index_raw(i).map_err(|e| out.err(e))?;
        let raw = member.name().map_err(|e| out.err(e))?.into_owned();
        let Some(path) = out.path(Path::new(&raw))? else {
            continue;
        };
        if member.is_dir() {
            out.record(path, Member::Dir)?;
            continue;
        }
        let link = member.is_symlink();
        let mode = member.unix_mode().unwrap_or(0);
        if !link && !matches!(mode & 0o170_000, 0 | 0o100_000) {
            if wanted(&path) {
                out.skip(&path);
            }
            continue;
        }
        let executable = mode & 0o111 != 0;
        if !link && !wanted(&path) {
            out.record(
                path,
                Member::File {
                    written: false,
                    executable,
                },
            )?;
            continue;
        }
        if member.encrypted() {
            return Err(out.err(format!("`{path}` is encrypted")));
        }
        let (size, crc, method) = (member.size(), member.crc32(), member.compression());
        let data: Box<dyn Read + '_> = if method == M::STORE {
            Box::new(&mut member)
        } else if method == M::DEFLATE {
            Box::new(flate2::read::DeflateDecoder::new(&mut member))
        } else if method == M::BZIP2 {
            decompress(Compression::Bzip2, &mut member).map_err(|e| out.err(e))?
        } else if method == M::XZ {
            decompress(Compression::Xz, &mut member).map_err(|e| out.err(e))?
        } else if method == M::ZSTD {
            decompress(Compression::Zstd, &mut member).map_err(|e| out.err(e))?
        } else if method == M::LZMA {
            zip_lzma(&mut member, size).map_err(|e| out.err(format!("`{path}`: {e}")))?
        } else {
            return Err(out.err(format!(
                "`{path}` is compressed with {method:?}, which isn't supported"
            )));
        };
        let mut checked = Crc32Reader {
            inner: data,
            hasher: crc32fast::Hasher::new(),
        };
        let m = if link {
            // A zip symlink's data is its target.
            let mut target = Vec::new();
            (&mut checked)
                .take(MAX_LINK_TARGET)
                .read_to_end(&mut target)
                .map_err(|e| out.err(format!("`{path}`: {e}")))?;
            Member::Symlink(String::from_utf8_lossy(&target).into_owned())
        } else {
            out.file(path.clone(), size, executable, &mut checked)?;
            Member::File {
                written: true,
                executable,
            }
        };
        if checked.hasher.finalize() != crc {
            return Err(out.err(format!("`{path}` doesn't match its CRC-32")));
        }
        out.record(path, m)?;
    }
    Ok(())
}

/// A zip member compressed with LZMA (method 14): a 4-byte header (version, then the size of
/// the properties), 5 bytes of properties, then raw LZMA.
fn zip_lzma<'a>(r: &'a mut dyn Read, size: u64) -> Result<Box<dyn Read + 'a>, String> {
    let mut head = [0u8; 9];
    r.read_exact(&mut head)
        .map_err(|e| format!("LZMA header: {e}"))?;
    if u16::from_le_bytes([head[2], head[3]]) != 5 {
        return Err("LZMA properties aren't 5 bytes".into());
    }
    let dict = u32::from_le_bytes([head[5], head[6], head[7], head[8]]);
    if dict > MAX_LZMA_DICT {
        return Err(format!("LZMA dictionary of {dict} bytes is too large"));
    }
    let reader = lzma_rust2::LzmaReader::new_with_props(r, size, head[4], dict, None)
        .map_err(|e| format!("LZMA: {e}"))?;
    Ok(Box::new(reader))
}

/// Passes reads through, computing their CRC-32.
struct Crc32Reader<R> {
    inner: R,
    hasher: crc32fast::Hasher,
}

impl<R: Read> Read for Crc32Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Copies a plain (not archived) source to `to`, executable.
pub fn place_plain(source: &Path, to: &Path) -> Result<(), String> {
    place(source, Compression::None, to, LIMITS.bytes)
}

/// Decompresses a single compressed file (the program itself) to `to`, executable.
pub fn place_compressed(source: &Path, c: Compression, to: &Path) -> Result<(), String> {
    place(source, c, to, LIMITS.bytes)
}

fn place(source: &Path, c: Compression, to: &Path, max: u64) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let f = std::fs::File::open(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let mut data = decompress(c, f)
        .map_err(|e| format!("{}: {e}", source.display()))?
        .take(max.saturating_add(1));
    if write_new(to, &mut data, true)? > max {
        return Err(format!("{}: too large to unpack", source.display()));
    }
    Ok(())
}

/// Writes a new regular file (never through an existing name or link) with a plain mode, set
/// explicitly so the umask can't change it (a can's bytes are the same on every machine);
/// returns how many bytes it wrote.
fn write_new(to: &Path, from: &mut impl Read, executable: bool) -> Result<u64, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mode = if executable { 0o755 } else { 0o644 };
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(to)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => format!(
                "{}: the archive has this file twice, or two names that differ only in case \
                 (one file on a disk that ignores case, as a Mac's does by default)",
                to.display()
            ),
            _ => format!("{}: {e}", to.display()),
        })?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("{}: {e}", to.display()))?;
    std::io::copy(from, &mut f).map_err(|e| format!("{}: {e}", to.display()))
}

/// Two paths among `paths` that differ only in case, if any: one file on a disk that ignores
/// case, so a darwin can can't hold both (12.6 refuses such a can on a Mac).
pub(crate) fn case_twins(paths: &[PathBuf]) -> Option<(String, String)> {
    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for p in paths {
        let shown = p.to_string_lossy().into_owned();
        if let Some(first) = seen.insert(shown.to_lowercase(), shown.clone()) {
            return Some((first, shown));
        }
    }
    None
}

/// A member path as a relative path with only normal components, or `None` if it would leave
/// the destination (`..`, absolute, a drive prefix).
pub(crate) fn normalize(raw: &Path) -> Option<String> {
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

    #[test]
    fn paths_that_differ_only_in_case_are_found() {
        let p = |v: &[&str]| v.iter().map(PathBuf::from).collect::<Vec<_>>();
        assert_eq!(case_twins(&p(&["a/README", "a/b", "c"])), None);
        assert_eq!(
            case_twins(&p(&["a/README", "a/b", "a/readme"])),
            Some(("a/README".into(), "a/readme".into()))
        );
    }

    /// Modes are set explicitly after creating (so the umask can't change them); changing the
    /// process's umask here would race other tests, so this checks the result only.
    #[test]
    fn written_files_get_their_mode_and_are_never_written_twice() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("f");
        let x = dir.path().join("x");
        assert_eq!(write_new(&f, &mut &b"data"[..], false), Ok(4));
        assert_eq!(write_new(&x, &mut &b"#!"[..], true), Ok(2));
        let mode = |p: &Path| std::fs::metadata(p).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(&f), 0o644);
        assert_eq!(mode(&x), 0o755);
        let e = write_new(&f, &mut &b"again"[..], false).expect_err("twice");
        assert!(e.contains("differ only in case"), "{e}");
    }

    /// A `.tar.gz` with the given members: (path, mode, contents), or a symlink when the
    /// contents start with `->`, a hard link when they start with `=>`, a directory when the
    /// path ends with `/`.
    pub fn tar_gz(members: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        for (path, mode, data) in members {
            let mut h = tar::Header::new_gnu();
            if path.ends_with('/') {
                h.set_entry_type(tar::EntryType::Directory);
                h.set_size(0);
                h.set_mode(*mode);
                b.append_data(&mut h, path, std::io::empty()).expect("dir");
            } else if let Some(target) = data.strip_prefix(b"=>") {
                h.set_entry_type(tar::EntryType::Link);
                h.set_size(0);
                h.set_mode(*mode);
                b.append_link(&mut h, path, std::str::from_utf8(target).expect("utf8"))
                    .expect("hard link");
            } else if let Some(target) = data.strip_prefix(b"->") {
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
        let u = unpack(&a, Kind::Tar(Compression::Gzip), None, &dest, |p| {
            p != "docs/README.md"
        })
        .expect("unpack");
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
    fn an_archives_one_top_directory_is_found_and_left_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let write = |name: &str, members: &[(&str, u32, &[u8])]| {
            let p = dir.path().join(name);
            std::fs::write(&p, tar_gz(members)).expect("write");
            p
        };
        let gz = Kind::Tar(Compression::Gzip);
        let wrapped = write(
            "wrapped.tar.gz",
            &[
                ("gh_2.0_linux_amd64/", 0o755, b""),
                ("gh_2.0_linux_amd64/bin/gh", 0o755, b"gh"),
                ("gh_2.0_linux_amd64/LICENSE", 0o644, b"MIT"),
            ],
        );
        assert_eq!(
            top_dir(&wrapped, gz).expect("read").as_deref(),
            Some("gh_2.0_linux_amd64")
        );
        let dest = dir.path().join("out");
        let u = unpack_stripped(&wrapped, gz, true, "build.strip_top_dir", &dest, |p| {
            p == "bin/gh"
        })
        .expect("unpack");
        assert_eq!(u.files, ["bin/gh"]);
        // Nothing was written next to the archive while looking.
        assert!(!wrapped.with_extension("top-dir-unused").exists());
        // Off: as unpack.
        let plain = dir.path().join("plain");
        unpack_stripped(&wrapped, gz, false, "build.strip_top_dir", &plain, |_| true)
            .expect("unpack");
        assert!(plain.join("gh_2.0_linux_amd64/bin/gh").is_file());

        // Files at the top, or in two directories: none to leave out.
        for (name, members) in [
            ("flat.tar.gz", &[("gh", 0o755, &b"gh"[..])][..]),
            (
                "two.tar.gz",
                &[
                    ("a/gh", 0o755, &b"gh"[..]),
                    ("b/LICENSE", 0o644, &b"MIT"[..]),
                ][..],
            ),
        ] {
            let a = write(name, members);
            assert_eq!(top_dir(&a, gz).expect("read"), None, "{name}");
            let e = unpack_stripped(&a, gz, true, "build.darwin.strip_top_dir", &dest, |_| true)
                .expect_err(name);
            assert!(
                e.contains(
                    "build.darwin.strip_top_dir, but its files aren't all in one top directory"
                ),
                "{e}"
            );
        }
        // A broken archive is an error, as for unpack.
        let broken = dir.path().join("broken.tar.gz");
        std::fs::write(&broken, b"not gzip").expect("write");
        assert!(top_dir(&broken, gz).is_err());
    }

    #[test]
    fn members_that_leave_the_destination_or_link_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("out");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(&a, tar_gz(&[("../evil", 0o644, b"x")])).expect("write");
        let e =
            unpack(&a, Kind::Tar(Compression::Gzip), None, &dest, |_| true).expect_err("refused");
        assert!(e.contains("would leave the destination"), "{e}");
        assert!(!dir.path().join("evil").exists());

        std::fs::write(&a, tar_gz(&[("tool", 0o755, b"->/etc/passwd")])).expect("write");
        let e =
            unpack(&a, Kind::Tar(Compression::Gzip), None, &dest, |_| true).expect_err("refused");
        assert!(e.contains("`tool` links to `/etc/passwd`, outside"), "{e}");
    }

    #[test]
    fn wanted_links_become_copies_of_the_files_they_end_at() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(
            &a,
            tar_gz(&[
                ("top/lib/", 0o755, b""),
                // A link before its target, a chain, a hard link, an absolute-looking
                // directory part that stays inside.
                ("top/lib/libx.so", 0o777, b"->libx.so.1"),
                ("top/lib/libx.so.1", 0o777, b"->libx.so.1.2.3"),
                ("top/lib/libx.so.1.2.3", 0o755, b"\x7fELF x"),
                ("top/bin/tool", 0o755, b"#!tool"),
                ("top/bin/tool-alias", 0o755, b"=>top/bin/tool"),
                ("top/bin/lib-link", 0o777, b"->./../lib/./libx.so"),
                // Not wanted: neither written nor resolved.
                ("top/other/ln", 0o777, b"->/etc/passwd"),
            ]),
        )
        .expect("write");
        let dest = dir.path().join("out");
        let u = unpack(&a, Kind::Tar(Compression::Gzip), Some("top"), &dest, |p| {
            !p.starts_with("other/")
        })
        .expect("unpack");
        assert_eq!(
            u.files,
            [
                "lib/libx.so.1.2.3",
                "bin/tool",
                // The links, in path order.
                "bin/lib-link",
                "bin/tool-alias",
                "lib/libx.so",
                "lib/libx.so.1",
            ]
        );
        use std::os::unix::fs::PermissionsExt;
        for (p, bytes) in [
            ("lib/libx.so", &b"\x7fELF x"[..]),
            ("lib/libx.so.1", b"\x7fELF x"),
            ("bin/lib-link", b"\x7fELF x"),
            ("bin/tool-alias", b"#!tool"),
        ] {
            let at = dest.join(p);
            let meta = std::fs::symlink_metadata(&at).expect("meta");
            assert!(meta.is_file(), "{p} is a regular file, not a link");
            assert_eq!(meta.permissions().mode() & 0o777, 0o755, "{p}");
            assert_eq!(std::fs::read(&at).expect("read"), bytes, "{p}");
        }
        assert!(!dest.join("other").exists());
    }

    #[test]
    fn links_that_leave_loop_or_miss_are_refused_naming_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let refused = |members: &[(&str, u32, &[u8])], strip: Option<&str>, want: &str| {
            let a = dir.path().join("a.tar.gz");
            std::fs::write(&a, tar_gz(members)).expect("write");
            let dest = dir.path().join(format!("out-{}", want.len()));
            let wanted = |p: &str| !p.starts_with("unwanted/");
            let e = unpack(&a, Kind::Tar(Compression::Gzip), strip, &dest, wanted).expect_err(want);
            assert!(e.contains(want), "{e}: {want}");
        };
        refused(
            &[("top/ln", 0o777, b"->../../etc/passwd")],
            Some("top"),
            "`ln` links to `../../etc/passwd`, outside the archive",
        );
        // Out of the stripped top directory is out of the archive too.
        refused(
            &[("top/ln", 0o777, b"->../x"), ("x", 0o644, b"x")],
            Some("top"),
            "`ln` links to `../x`, outside the archive",
        );
        refused(
            &[("top/ln", 0o777, b"=>x"), ("x", 0o644, b"x")],
            Some("top"),
            "`ln` is a hard link to a file outside the archive",
        );
        refused(
            &[("a", 0o777, b"->b"), ("b", 0o777, b"->a")],
            None,
            "`a`: too many levels of links",
        );
        refused(
            &[("ln", 0o777, b"->d"), ("d/", 0o755, b"")],
            None,
            "`ln` links to the directory `d`",
        );
        refused(
            &[("ln", 0o777, b"->e"), ("e/f", 0o644, b"f")],
            None,
            "`ln` links to the directory `e`",
        );
        refused(
            &[("ln", 0o777, b"->gone")],
            None,
            "`ln` links to `gone`, which isn't in the archive",
        );
        refused(
            &[("ln", 0o777, b"->unwanted/f"), ("unwanted/f", 0o644, b"f")],
            None,
            "`ln` links to `unwanted/f`, which isn't unpacked (add it to build.include)",
        );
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
        let e = unpack_with(
            &a,
            Kind::Tar(Compression::Gzip),
            None,
            &dir.path().join("o1"),
            |_| true,
            small,
        )
        .expect_err("bytes");
        assert!(e.contains("too large to unpack"), "{e}");
        let one = Limits {
            bytes: 100,
            files: 1,
        };
        let e = unpack_with(
            &a,
            Kind::Tar(Compression::Gzip),
            None,
            &dir.path().join("o2"),
            |_| true,
            one,
        )
        .expect_err("files");
        assert!(e.contains("too large to unpack"), "{e}");
        // Members that aren't written count too, up to ten times the files.
        let dirs: Vec<String> = (0..11).map(|i| format!("d{i}/")).collect();
        let members: Vec<(&str, u32, &[u8])> =
            dirs.iter().map(|d| (d.as_str(), 0o755, &b""[..])).collect();
        std::fs::write(&a, tar_gz(&members)).expect("write");
        let e = unpack_with(
            &a,
            Kind::Tar(Compression::Gzip),
            None,
            &dir.path().join("o3"),
            |_| true,
            one,
        )
        .expect_err("members");
        assert!(e.contains("has too many members"), "{e}");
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
        let u = unpack(&a, Kind::Tar(Compression::Gzip), None, &dest, |_| true).expect("unpack");
        assert_eq!(u.files, ["lib/x.so"]);
        assert_eq!(u.notes, ["skipped `lib/pipe` (not a regular file)"]);
        // Unpacking again over the same files: never through an existing name.
        let e =
            unpack(&a, Kind::Tar(Compression::Gzip), None, &dest, |_| true).expect_err("exists");
        assert!(e.contains("x.so"), "{e}");
        // Not a gzip file at all, or no file.
        std::fs::write(&a, b"not gzip").expect("write");
        assert!(unpack(&a, Kind::Tar(Compression::Gzip), None, &dest, |_| true).is_err());
        assert!(
            unpack(
                &dir.path().join("missing"),
                Kind::Tar(Compression::Gzip),
                None,
                &dest,
                |_| true
            )
            .is_err()
        );
    }

    #[test]
    fn a_link_without_a_target_is_refused() {
        // The tar crate won't write one, so the header is filled in by hand.
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        h.as_gnu_mut().expect("gnu").name[..5].copy_from_slice(b"bin/x");
        h.set_cksum();
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        b.append(&h, std::io::empty()).expect("append");
        let bytes = b.into_inner().expect("tar").finish().expect("gz");
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.tar.gz");
        std::fs::write(&a, bytes).expect("write");
        let e = unpack(
            &a,
            Kind::Tar(Compression::Gzip),
            None,
            &dir.path().join("out"),
            |_| true,
        )
        .expect_err("no target");
        assert!(e.contains("`bin/x` is a link without a target"), "{e}");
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
    fn tar_xz_with_a_top_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The same members as a .tar, then xz-compressed.
        let gz = tar_gz(&[
            ("node-v1/bin/node", 0o755, b"\x7fELF"),
            ("node-v1/lib/node_modules/npm/index.js", 0o644, b"npm"),
            ("node-v1/README.md", 0o644, b"readme"),
            ("other/file", 0o644, b"x"),
        ]);
        let mut tar = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut tar)
            .expect("gunzip");
        let mut xz =
            lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).expect("xz");
        std::io::Write::write_all(&mut xz, &tar).expect("write");
        let a = dir.path().join("node.tar.xz");
        std::fs::write(&a, xz.finish().expect("finish")).expect("write");
        let dest = dir.path().join("out");
        let u = unpack(
            &a,
            kind("https://x/node.tar.xz"),
            Some("node-v1"),
            &dest,
            |p| p == "bin/node" || p.starts_with("lib/"),
        )
        .expect("unpack");
        assert_eq!(u.files, ["bin/node", "lib/node_modules/npm/index.js"]);
        assert!(dest.join("bin/node").is_file());
        assert!(!dest.join("other").exists(), "outside the top directory");
        let e = unpack(&a, Kind::Plain, None, &dest, |_| true).expect_err("plain");
        assert!(e.contains("not an archive"), "{e}");
    }

    #[test]
    fn kinds_come_from_the_url() {
        assert_eq!(
            kind("https://x/a_Linux_arm64.tar.gz"),
            Kind::Tar(Compression::Gzip)
        );
        assert_eq!(kind("https://x/a.tgz"), Kind::Tar(Compression::Gzip));
        assert_eq!(kind("https://x/tool-linux-arm64"), Kind::Plain);
        assert_eq!(normalize(Path::new("./a/./b")).as_deref(), Some("a/b"));
        assert_eq!(normalize(Path::new("/etc/passwd")), None);
        use Compression::{Bzip2, Gzip, Xz, Zstd};
        for (name, want) in [
            ("a.tar", Kind::Tar(Compression::None)),
            ("a.TAR.GZ", Kind::Tar(Gzip)),
            ("a.txz", Kind::Tar(Xz)),
            ("a.tar.bz2", Kind::Tar(Bzip2)),
            ("a.tbz2", Kind::Tar(Bzip2)),
            ("a.tbz", Kind::Tar(Bzip2)),
            ("a.tar.zst", Kind::Tar(Zstd)),
            ("a.tzst", Kind::Tar(Zstd)),
            ("terraform-mcp-server_1.4.1_linux_amd64.zip", Kind::Zip),
            ("tool-linux-amd64.gz", Kind::Compressed(Gzip)),
            ("tool.xz", Kind::Compressed(Xz)),
            ("tool.bz2", Kind::Compressed(Bzip2)),
            ("tool.zst", Kind::Compressed(Zstd)),
            ("tool.tar.gz.sig", Kind::Plain),
        ] {
            assert_eq!(kind(&format!("https://x/{name}")), want, "{name}");
        }
    }

    /// `bytes` compressed with `c`.
    pub fn compress(c: Compression, bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        match c {
            Compression::None => bytes.to_vec(),
            Compression::Gzip => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                e.write_all(bytes).expect("gzip");
                e.finish().expect("gzip")
            }
            Compression::Xz => {
                let mut e = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default())
                    .expect("xz");
                e.write_all(bytes).expect("xz");
                e.finish().expect("xz")
            }
            Compression::Bzip2 => {
                let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
                e.write_all(bytes).expect("bzip2");
                e.finish().expect("bzip2")
            }
            Compression::Zstd => ruzstd::encoding::compress_to_vec(
                bytes,
                ruzstd::encoding::CompressionLevel::Fastest,
            ),
        }
    }

    const ALL: [Compression; 5] = [
        Compression::None,
        Compression::Gzip,
        Compression::Xz,
        Compression::Bzip2,
        Compression::Zstd,
    ];

    #[test]
    fn tar_archives_in_every_compression_unpack_the_same() {
        let gz = tar_gz(&[
            ("bin/tool", 0o755, b"\x7fELF tool"),
            ("README", 0o644, b"hi"),
        ]);
        let mut tar = Vec::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_end(&mut tar)
            .expect("gunzip");
        for c in ALL {
            let dir = tempfile::tempdir().expect("tempdir");
            let a = dir.path().join("a");
            std::fs::write(&a, compress(c, &tar)).expect("write");
            let dest = dir.path().join("out");
            let u = unpack(&a, Kind::Tar(c), None, &dest, |_| true).expect("unpack");
            assert_eq!(u.files, ["bin/tool", "README"], "{c:?}");
            assert_eq!(
                std::fs::read(dest.join("bin/tool")).expect("read"),
                b"\x7fELF tool"
            );
        }
        // Not what it says it is.
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a");
        std::fs::write(&a, b"not zstd").expect("write");
        let e = unpack(
            &a,
            Kind::Tar(Compression::Zstd),
            None,
            &dir.path().join("o"),
            |_| true,
        )
        .expect_err("bad zstd");
        assert!(e.contains("zstd"), "{e}");
    }

    #[test]
    fn single_compressed_files_are_the_program() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (i, c) in ALL.into_iter().enumerate() {
            let src = dir.path().join(format!("src{i}"));
            std::fs::write(&src, compress(c, b"\x7fELF program")).expect("write");
            let to = dir.path().join(format!("bin{i}/tool"));
            place_compressed(&src, c, &to).expect("place");
            assert_eq!(
                std::fs::read(&to).expect("read"),
                b"\x7fELF program",
                "{c:?}"
            );
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&to).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
        // Larger than the limit when decompressed.
        let src = dir.path().join("big.gz");
        std::fs::write(&src, compress(Compression::Gzip, &[0u8; 1000])).expect("write");
        let e = place(&src, Compression::Gzip, &dir.path().join("big"), 999).expect_err("big");
        assert!(e.contains("too large"), "{e}");
        let e = place_compressed(
            &dir.path().join("missing"),
            Compression::Gzip,
            &dir.path().join("m"),
        )
        .expect_err("missing");
        assert!(e.contains("missing"), "{e}");
    }

    /// One member of a hand-made zip archive: every field the tests may need to get wrong.
    pub struct ZipMember<'a> {
        pub name: &'a str,
        /// The unix mode, file type included (`0o100755`, `0o40755`, `0o120777`).
        pub mode: u32,
        pub method: u16,
        pub data: Vec<u8>,
        pub size: u32,
        pub crc: u32,
        pub flags: u16,
    }

    /// A regular file stored with `method` (0 stored, 8 deflate, 12 bzip2, 14 LZMA, 93 zstd,
    /// 95 xz), with the right size and CRC.
    pub fn zip_file<'a>(name: &'a str, mode: u32, method: u16, content: &[u8]) -> ZipMember<'a> {
        use std::io::Write as _;
        let data = match method {
            0 => content.to_vec(),
            8 => {
                let mut e =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
                e.write_all(content).expect("deflate");
                e.finish().expect("deflate")
            }
            12 => compress(Compression::Bzip2, content),
            93 => compress(Compression::Zstd, content),
            95 => compress(Compression::Xz, content),
            14 => {
                let options = lzma_rust2::LzmaOptions::with_preset(1);
                let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true)
                    .expect("lzma");
                let props = w.props();
                w.write_all(content).expect("lzma");
                let raw = w.finish().expect("lzma");
                let mut d = vec![9, 20, 5, 0, props];
                d.extend_from_slice(&options.dict_size.to_le_bytes());
                d.extend_from_slice(&raw);
                d
            }
            _ => content.to_vec(),
        };
        ZipMember {
            name,
            mode,
            method,
            data,
            size: content.len() as u32,
            crc: crc32fast::hash(content),
            flags: 0,
        }
    }

    /// A zip archive of `members` (no data descriptors, made on unix).
    pub fn zip(members: &[ZipMember<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for m in members {
            let offset = out.len() as u32;
            let head = |sig: u32, central: bool| {
                let mut h = sig.to_le_bytes().to_vec();
                if central {
                    h.extend_from_slice(&(3u16 << 8 | 20).to_le_bytes()); // made by unix
                }
                h.extend_from_slice(&20u16.to_le_bytes());
                h.extend_from_slice(&m.flags.to_le_bytes());
                h.extend_from_slice(&m.method.to_le_bytes());
                h.extend_from_slice(&[0, 0, 0x21, 0]); // time, date (1980-01-01)
                h.extend_from_slice(&m.crc.to_le_bytes());
                h.extend_from_slice(&(m.data.len() as u32).to_le_bytes());
                h.extend_from_slice(&m.size.to_le_bytes());
                h.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
                h.extend_from_slice(&0u16.to_le_bytes()); // extra
                h
            };
            out.extend(head(0x0403_4b50, false));
            out.extend_from_slice(m.name.as_bytes());
            out.extend_from_slice(&m.data);
            central.extend(head(0x0201_4b50, true));
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // comment, disk, internal
            central.extend_from_slice(&(m.mode << 16).to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(m.name.as_bytes());
        }
        let (at, len) = (out.len() as u32, central.len() as u32);
        out.extend(central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&(members.len() as u16).to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out
    }

    fn unzip(members: &[ZipMember<'_>]) -> (tempfile::TempDir, Result<Unpacked, String>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.zip");
        std::fs::write(&a, zip(members)).expect("write");
        let r = unpack(&a, Kind::Zip, None, &dir.path().join("out"), |p| {
            !p.starts_with("skip/")
        });
        (dir, r)
    }

    #[test]
    fn zip_members_in_every_method_unpack_with_plain_modes() {
        let text = b"terraform-mcp-server ".repeat(50);
        let methods = [0u16, 8, 12, 14, 93, 95];
        let names: Vec<String> = methods.iter().map(|m| format!("m{m}")).collect();
        let mut members: Vec<ZipMember<'_>> = methods
            .iter()
            .zip(&names)
            .map(|(m, n)| zip_file(n, 0o100_644, *m, &text))
            .collect();
        members.push(zip_file("bin/tool", 0o100_755, 8, b"\x7fELF"));
        members.push(zip_file("bin/", 0o40_755, 0, b""));
        members.push(zip_file("skip/me", 0o100_644, 0, b"x"));
        members.push(zip_file("skip/fifo", 0o10_644, 0, b""));
        members.push(zip_file("fifo", 0o10_644, 0, b""));
        // A link (deflated, as zip tools store them), a copy of its target.
        members.push(zip_file("bin/alias", 0o120_777, 8, b"tool"));
        let (dir, r) = unzip(&members);
        let u = r.expect("unzip");
        let mut want = names.clone();
        want.extend(["bin/tool".into(), "bin/alias".into()]);
        assert_eq!(u.files, want);
        assert_eq!(
            std::fs::read(dir.path().join("out/bin/alias")).expect("read"),
            b"\x7fELF"
        );
        assert_eq!(u.notes, ["skipped `fifo` (not a regular file)"]);
        let out = dir.path().join("out");
        for n in &names {
            assert_eq!(std::fs::read(out.join(n)).expect("read"), text, "{n}");
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| {
            std::fs::metadata(out.join(p))
                .expect("meta")
                .permissions()
                .mode()
        };
        assert_eq!(mode("bin/tool") & 0o777, 0o755);
        assert_eq!(mode("m0") & 0o777, 0o644);
        assert!(!out.join("skip").exists());
    }

    #[test]
    fn zip_members_that_lie_or_escape_are_refused() {
        let refused = |m: ZipMember<'_>, want: &str| {
            let (_dir, r) = unzip(&[m]);
            let e = r.expect_err(want);
            assert!(e.contains(want), "{e}: {want}");
        };
        let bad_crc = ZipMember {
            crc: 1,
            ..zip_file("a", 0o100_644, 8, b"hello")
        };
        refused(bad_crc, "doesn't match its CRC-32");
        let longer = ZipMember {
            size: 3,
            crc: crc32fast::hash(b"hel"),
            ..zip_file("a", 0o100_644, 0, b"hello")
        };
        refused(longer, "not the 3 the archive says");
        refused(
            zip_file("../a", 0o100_644, 0, b"x"),
            "would leave the destination",
        );
        refused(
            zip_file("ln", 0o120_777, 0, b"/etc/passwd"),
            "`ln` links to `/etc/passwd`, outside the archive",
        );
        let bad_link_crc = ZipMember {
            crc: 1,
            ..zip_file("ln", 0o120_777, 8, b"target")
        };
        refused(bad_link_crc, "doesn't match its CRC-32");
        refused(zip_file("a", 0o100_644, 98, b"x"), "isn't supported");
        refused(
            ZipMember {
                flags: 1,
                ..zip_file("a", 0o100_644, 0, b"x")
            },
            "is encrypted",
        );
        // LZMA with a dictionary it may not allocate, or a malformed header.
        let mut huge = zip_file("a", 0o100_644, 14, b"x");
        huge.data[5..9].copy_from_slice(&(MAX_LZMA_DICT + 1).to_le_bytes());
        refused(huge, "is too large");
        let mut props = zip_file("a", 0o100_644, 14, b"x");
        props.data[2] = 6;
        refused(props, "aren't 5 bytes");
        let short = ZipMember {
            data: vec![9, 20],
            ..zip_file("a", 0o100_644, 14, b"x")
        };
        refused(short, "LZMA header");
        // Not a zip archive at all.
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.zip");
        std::fs::write(&a, b"not a zip").expect("write");
        assert!(unpack(&a, Kind::Zip, None, &dir.path().join("o"), |_| true).is_err());
        // Limits apply as for tar.
        std::fs::write(&a, zip(&[zip_file("a", 0o100_644, 0, b"12345")])).expect("write");
        let small = Limits {
            bytes: 4,
            files: 10,
        };
        let e = unpack_with(&a, Kind::Zip, None, &dir.path().join("o2"), |_| true, small)
            .expect_err("big");
        assert!(e.contains("too large"), "{e}");
        let e = unpack(
            &a,
            Kind::Compressed(Compression::Gzip),
            None,
            &dir.path().join("o3"),
            |_| true,
        )
        .expect_err("not an archive");
        assert!(e.contains("not an archive"), "{e}");
    }
}
