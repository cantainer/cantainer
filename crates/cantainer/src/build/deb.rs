//! Reading Debian packages (`.deb`), for the system libraries a can carries (docs/reference/canfile.md
//! §4.4, PLAN-MCP-CANS.md 5.1).
//!
//! A `.deb` is an `ar` archive whose `data.tar.*` member holds the files. Like release archives
//! it is untrusted input even when its hash is pinned, so the same rules apply: only regular
//! files are written, only under the scratch directory, with plain modes. Symlinks are never
//! created: they are recorded, and [`Deb::place`] follows them (inside the package only) to
//! write the file they name as a regular file.
//!
//! Paths are mapped to Debian's merged `/usr` (`lib/x` is `usr/lib/x`), as on a Debian 12+
//! system, so a program's `/lib/ld-linux-aarch64.so.1` is found at `usr/lib/…`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::archive::{LIMITS, Limits, MAX_HOPS, link_target, normalize};

/// Largest `.deb` read into memory.
const MAX_DEB: u64 = 512 << 20;

/// A package's files, unpacked into a scratch directory.
#[derive(Debug)]
pub struct Deb {
    scratch: PathBuf,
    /// Merged path → mode is executable.
    files: BTreeMap<String, bool>,
    /// Merged path → link target as written in the package.
    links: BTreeMap<String, String>,
}

/// `lib/x` → `usr/lib/x` (and `lib64`, `lib32`, `bin`, `sbin`), for a relative path.
pub fn merged(rel: &str) -> String {
    for top in ["lib", "lib64", "lib32", "bin", "sbin"] {
        if rel == top || rel.starts_with(&format!("{top}/")) {
            return format!("usr/{rel}");
        }
    }
    rel.to_string()
}

/// The `data.tar.*` member of an `ar` archive: its name and bytes.
fn data_member(bytes: &[u8]) -> Result<(&str, &[u8]), String> {
    let mut rest = bytes
        .strip_prefix(b"!<arch>\n")
        .ok_or("not a Debian package (no ar header)")?;
    while !rest.is_empty() {
        if rest.len() < 60 {
            return Err("truncated ar member header".into());
        }
        let (header, body) = rest.split_at(60);
        if &header[58..60] != b"`\n" {
            return Err("bad ar member header".into());
        }
        let name = std::str::from_utf8(&header[..16])
            .map_err(|_| "bad ar member name")?
            .trim_end()
            .trim_end_matches('/');
        let size: usize = std::str::from_utf8(&header[48..58])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or("bad ar member size")?;
        if size > body.len() {
            return Err("truncated ar member".into());
        }
        if name.starts_with("data.tar") {
            return Ok((name, &body[..size]));
        }
        // Members are 2-byte aligned.
        let next = size + (size & 1);
        rest = body.get(next..).unwrap_or(&[]);
    }
    Err("no data.tar member".into())
}

/// Reads `deb` and unpacks its files into `scratch` (which must not exist yet).
pub fn read(deb: &Path, scratch: &Path) -> Result<Deb, String> {
    read_with(deb, scratch, LIMITS)
}

fn read_with(deb: &Path, scratch: &Path, limits: Limits) -> Result<Deb, String> {
    let shown = deb.display();
    let mut bytes = Vec::new();
    std::fs::File::open(deb)
        .and_then(|f| f.take(MAX_DEB + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{shown}: {e}"))?;
    if bytes.len() as u64 > MAX_DEB {
        return Err(format!("{shown}: larger than {} MiB", MAX_DEB >> 20));
    }
    let (name, data) = data_member(&bytes).map_err(|e| format!("{shown}: {e}"))?;
    let reader: Box<dyn Read> = match name {
        "data.tar.xz" => Box::new(lzma_rust2::XzReader::new(data, true)),
        "data.tar.gz" => Box::new(flate2::read::GzDecoder::new(data)),
        "data.tar" => Box::new(data),
        other => {
            return Err(format!(
                "{shown}: `{other}` isn't supported (xz, gz or plain only)"
            ));
        }
    };
    std::fs::create_dir_all(scratch).map_err(|e| format!("{}: {e}", scratch.display()))?;
    let mut out = Deb {
        scratch: scratch.to_path_buf(),
        files: BTreeMap::new(),
        links: BTreeMap::new(),
    };
    let mut tar = tar::Archive::new(reader);
    let mut total = 0u64;
    for entry in tar.entries().map_err(|e| format!("{shown}: {e}"))? {
        let mut entry = entry.map_err(|e| format!("{shown}: {e}"))?;
        let raw = entry
            .path()
            .map_err(|e| format!("{shown}: {e}"))?
            .into_owned();
        let path = normalize(&raw).ok_or_else(|| {
            format!(
                "{shown}: the member `{}` would leave the destination",
                raw.display()
            )
        })?;
        if path.is_empty() {
            continue;
        }
        let path = merged(&path);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if out.files.len() + out.links.len() >= limits.files {
            return Err(format!("{shown}: too many files"));
        }
        if kind.is_symlink() || kind.is_hard_link() {
            let target = entry
                .link_name()
                .map_err(|e| format!("{shown}: {e}"))?
                .ok_or_else(|| format!("{shown}: `{path}` is a link without a target"))?;
            let target = target
                .to_str()
                .ok_or_else(|| format!("{shown}: `{path}`: not UTF-8"))?;
            // A hard link names another member; a symlink is followed when placed.
            let target = if kind.is_hard_link() {
                format!("/{}", target.trim_start_matches("./"))
            } else {
                target.to_string()
            };
            out.links.insert(path, target);
            continue;
        }
        if !kind.is_file() && !kind.is_gnu_sparse() {
            continue; // devices, fifos: never in a library package's payload we use
        }
        total += entry.header().size().unwrap_or(0);
        if total > limits.bytes {
            return Err(format!("{shown}: too large to unpack"));
        }
        let to = scratch.join(&path);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let executable = entry.header().mode().unwrap_or(0) & 0o111 != 0;
        write_new(&to, &mut entry, executable)?;
        out.files.insert(path, executable);
    }
    Ok(out)
}

fn write_new(to: &Path, from: &mut impl Read, executable: bool) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if executable { 0o755 } else { 0o644 })
        .open(to)
        .map_err(|e| format!("{}: {e}", to.display()))?;
    std::io::copy(from, &mut f).map_err(|e| format!("{}: {e}", to.display()))?;
    Ok(())
}

/// Joins a link target to the link's directory and normalizes it lexically, in merged form;
/// None if it climbs above the root.
fn follow(link: &str, target: &str) -> Option<String> {
    link_target(link, target).map(|p| merged(&p))
}

impl Deb {
    /// Every path the package provides (files, and links that end at one of its files).
    pub fn paths(&self) -> Vec<String> {
        let mut out: Vec<String> = self.files.keys().cloned().collect();
        out.extend(
            self.links
                .keys()
                .filter(|l| self.resolve(l).is_some())
                .cloned(),
        );
        out.sort();
        out
    }

    /// The target of the symlink `path` (merged, relative) as the package writes it; None if
    /// `path` isn't a symlink in the package.
    pub fn link(&self, path: &str) -> Option<&str> {
        self.links
            .get(&merged(path.trim_start_matches('/')))
            .map(String::as_str)
    }

    /// The package's regular file that `path` (merged, relative) names, following its symlinks
    /// inside the package; None if it isn't there, leaves the package or loops.
    pub fn resolve(&self, path: &str) -> Option<&str> {
        let mut at = merged(path.trim_start_matches('/'));
        for _ in 0..MAX_HOPS {
            if let Some((p, _)) = self.files.get_key_value(&at) {
                return Some(p);
            }
            let target = self.links.get(&at)?;
            at = follow(&at, target)?;
        }
        None
    }

    /// Writes the file `path` names at `<root>/<path>` as a regular file, with the mode it has
    /// in the package. An existing identical file (another package placed it) is fine.
    pub fn place(&self, path: &str, root: &Path) -> Result<(), String> {
        let rel = merged(path.trim_start_matches('/'));
        let file = self
            .resolve(&rel)
            .ok_or_else(|| format!("`{rel}` isn't in the package (or is a link out of it)"))?;
        let executable = self.files[file];
        let to = root.join(&rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let from = self.scratch.join(file);
        if to.exists() {
            let same = std::fs::read(&to).ok() == std::fs::read(&from).ok();
            return if same {
                Ok(())
            } else {
                Err(format!(
                    "`{rel}` comes from two packages with different contents"
                ))
            };
        }
        let mut f = std::fs::File::open(&from).map_err(|e| format!("{}: {e}", from.display()))?;
        write_new(&to, &mut f, executable)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A `.deb` (ar with debian-binary, control.tar.xz, data.tar.xz) holding `members`:
    /// (path, mode, contents), a symlink when the contents start with `->`.
    pub fn deb(members: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, mode, data) in members {
            let mut h = tar::Header::new_gnu();
            h.set_mode(*mode);
            if let Some(target) = data.strip_prefix(b"->") {
                h.set_entry_type(tar::EntryType::Symlink);
                h.set_size(0);
                b.append_link(&mut h, path, std::str::from_utf8(target).expect("utf8"))
                    .expect("link");
            } else {
                h.set_size(data.len() as u64);
                // `append_data` refuses `..`; write the name raw to test our own check.
                h.as_gnu_mut().expect("gnu").name[..path.len()].copy_from_slice(path.as_bytes());
                h.set_cksum();
                b.append(&h, *data).expect("append");
            }
        }
        let tar = b.into_inner().expect("tar");
        let mut xz =
            lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).expect("xz");
        std::io::Write::write_all(&mut xz, &tar).expect("write");
        let data = xz.finish().expect("finish");
        ar(&[
            ("debian-binary", b"2.0\n"),
            ("control.tar.xz", b"x"),
            ("data.tar.xz", &data),
        ])
    }

    pub fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = b"!<arch>\n".to_vec();
        for (name, data) in members {
            out.extend(
                format!(
                    "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    0,
                    0,
                    0,
                    "100644",
                    data.len()
                )
                .as_bytes(),
            );
            out.extend(*data);
            if data.len() % 2 == 1 {
                out.push(b'\n');
            }
        }
        out
    }

    fn read_bytes(bytes: &[u8]) -> Result<(tempfile::TempDir, Deb), String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("p.deb");
        std::fs::write(&path, bytes).expect("write");
        let d = read(&path, &dir.path().join("x"))?;
        Ok((dir, d))
    }

    #[test]
    fn files_and_links_land_in_merged_usr() {
        let (dir, d) = read_bytes(&deb(&[
            (
                "./usr/lib/aarch64-linux-gnu/libstdc++.so.6.0.33",
                0o644,
                b"lib",
            ),
            (
                "./usr/lib/aarch64-linux-gnu/libstdc++.so.6",
                0o777,
                b"->libstdc++.so.6.0.33",
            ),
            ("./lib/ld-linux-aarch64.so.1", 0o755, b"loader"),
            (
                "./lib64/ld-linux-x86-64.so.2",
                0o777,
                b"->/lib/ld-linux-aarch64.so.1",
            ),
            ("./usr/lib/up", 0o777, b"->../../../../etc/passwd"),
            ("./usr/lib/abs", 0o777, b"->/etc/passwd"),
            ("./usr/lib/loop", 0o777, b"->loop"),
            ("./usr/share/doc/x/copyright", 0o644, b"MIT"),
            ("./usr/share/doc/y", 0o777, b"->x"),
        ]))
        .expect("read");
        // A link's own target, as written: a package's doc directory naming another's.
        assert_eq!(d.link("/usr/share/doc/y"), Some("x"));
        assert_eq!(
            d.link("/lib64/ld-linux-x86-64.so.2"),
            Some("/lib/ld-linux-aarch64.so.1"),
            "found by its merged path"
        );
        assert_eq!(d.link("usr/share/doc/x/copyright"), None, "a file");
        assert_eq!(d.link("usr/share/doc/z"), None, "not there");
        assert_eq!(
            d.resolve("/usr/lib/aarch64-linux-gnu/libstdc++.so.6"),
            Some("usr/lib/aarch64-linux-gnu/libstdc++.so.6.0.33")
        );
        assert_eq!(
            d.resolve("lib/ld-linux-aarch64.so.1"),
            Some("usr/lib/ld-linux-aarch64.so.1")
        );
        assert_eq!(
            d.resolve("/lib64/ld-linux-x86-64.so.2"),
            Some("usr/lib/ld-linux-aarch64.so.1")
        );
        assert_eq!(d.resolve("usr/lib/up"), None, "climbs out");
        assert_eq!(d.resolve("usr/lib/abs"), None, "not in the package");
        assert_eq!(d.resolve("usr/lib/loop"), None, "loops");
        assert!(
            d.paths()
                .contains(&"usr/lib/aarch64-linux-gnu/libstdc++.so.6".to_string())
        );
        assert!(!d.paths().contains(&"usr/lib/up".to_string()));

        let root = dir.path().join("root");
        d.place("/usr/lib/aarch64-linux-gnu/libstdc++.so.6", &root)
            .expect("place");
        let placed = root.join("usr/lib/aarch64-linux-gnu/libstdc++.so.6");
        assert!(placed.is_file() && !placed.is_symlink());
        assert_eq!(std::fs::read(&placed).expect("read"), b"lib");
        d.place("/lib/ld-linux-aarch64.so.1", &root).expect("place");
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(root.join("usr/lib/ld-linux-aarch64.so.1"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        // Again (another package with the same file) is fine; different contents aren't.
        d.place("/usr/lib/aarch64-linux-gnu/libstdc++.so.6", &root)
            .expect("same again");
        std::fs::write(&placed, b"other").expect("write");
        assert!(
            d.place("/usr/lib/aarch64-linux-gnu/libstdc++.so.6", &root)
                .is_err()
        );
        assert!(d.place("/usr/lib/up", &root).is_err());
    }

    #[test]
    fn bad_packages_are_refused() {
        assert!(read_bytes(b"not a deb").is_err());
        assert!(
            read_bytes(&ar(&[("debian-binary", b"2.0\n")])).is_err(),
            "no data"
        );
        assert!(read_bytes(&ar(&[("data.tar.zst", b"x")])).is_err(), "zstd");
        let mut truncated = ar(&[("data.tar.xz", b"0123456789")]);
        truncated.truncate(truncated.len() - 4);
        assert!(read_bytes(&truncated).is_err());
        // Broken ar member headers: short, bad magic, bad name, bad size; an odd-sized member
        // before the data is skipped with its padding byte.
        let header = |name: &[u8], size: &[u8], end: &[u8]| {
            let mut h = b"!<arch>\n".to_vec();
            let mut field = |v: &[u8], width: usize| {
                h.extend_from_slice(v);
                h.extend(std::iter::repeat_n(b' ', width - v.len()));
            };
            field(name, 16);
            field(b"0", 32);
            field(size, 10);
            h.extend_from_slice(end);
            h
        };
        for (bytes, want) in [
            (b"!<arch>\nshort".to_vec(), "truncated ar member header"),
            (header(b"data.tar", b"1", b"xx"), "bad ar member header"),
            (header(b"\xff", b"1", b"`\n"), "bad ar member name"),
            (header(b"data.tar", b"x", b"`\n"), "bad ar member size"),
        ] {
            assert_eq!(data_member(&bytes).map(|_| ()), Err(want.to_string()));
        }
        let mut odd = header(b"debian-binary", b"1", b"`\n");
        odd.extend_from_slice(b"x\n");
        odd.extend(header(b"data.tar", b"2", b"`\n").split_off(8));
        odd.extend_from_slice(b"ok");
        assert_eq!(data_member(&odd), Ok(("data.tar", &b"ok"[..])));
        let e = read_bytes(&deb(&[("../escape", 0o644, b"x")]))
            .map(|_| ())
            .expect_err("escape");
        assert!(e.contains("leave"), "{e}");
        // Limits.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("p.deb");
        std::fs::write(&path, deb(&[("a", 0o644, b"12345"), ("b", 0o644, b"1")])).expect("write");
        let small = Limits {
            bytes: 3,
            files: 10,
        };
        assert!(read_with(&path, &dir.path().join("x"), small).is_err());
        let few = Limits {
            bytes: 100,
            files: 1,
        };
        assert!(read_with(&path, &dir.path().join("y"), few).is_err());
    }

    /// A tar with a directory, a file, a hard link to it and a FIFO.
    fn mixed_tar() -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let mut entry = |kind: tar::EntryType, path: &str, data: &[u8], link: Option<&str>| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            h.set_mode(0o644);
            h.set_size(data.len() as u64);
            if let Some(l) = link {
                h.set_link_name(l).expect("link name");
            }
            h.set_path(path).expect("path");
            h.set_cksum();
            b.append(&h, data).expect("append");
        };
        entry(tar::EntryType::Directory, "./", b"", None);
        entry(tar::EntryType::Directory, "./usr/lib/", b"", None);
        entry(tar::EntryType::Regular, "./usr/lib/libz.so.1", b"z", None);
        entry(
            tar::EntryType::Link,
            "./usr/lib/libz.so",
            b"",
            Some("./usr/lib/libz.so.1"),
        );
        entry(tar::EntryType::Fifo, "./usr/lib/pipe", b"", None);
        b.into_inner().expect("tar")
    }

    #[test]
    fn plain_and_gzip_payloads_with_dirs_hard_links_and_fifos() {
        let tar = mixed_tar();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar).expect("gz");
        let gz = gz.finish().expect("gz");
        for (member, data) in [("data.tar", &tar[..]), ("data.tar.gz", &gz[..])] {
            let (_dir, d) = read_bytes(&ar(&[("debian-binary", b"2.0\n"), (member, data)]))
                .unwrap_or_else(|e| panic!("{member}: {e}"));
            assert_eq!(
                d.resolve("usr/lib/libz.so"),
                Some("usr/lib/libz.so.1"),
                "{member}"
            );
            assert!(d.resolve("usr/lib/pipe").is_none(), "a FIFO is skipped");
        }
    }

    #[test]
    fn unreadable_and_oversized_packages() {
        let dir = tempfile::tempdir().expect("tempdir");
        let e = read(&dir.path().join("missing.deb"), &dir.path().join("x")).expect_err("missing");
        assert!(e.contains("missing.deb"), "{e}");
        let big = dir.path().join("big.deb");
        std::fs::File::create(&big)
            .and_then(|f| f.set_len(MAX_DEB + 1))
            .expect("sparse");
        let e = read(&big, &dir.path().join("y")).expect_err("big");
        assert!(e.contains("larger than 512 MiB"), "{e}");
        // Writing over an existing file is refused (create_new).
        let to = dir.path().join("exists");
        std::fs::write(&to, b"x").expect("write");
        assert!(write_new(&to, &mut &b"y"[..], false).is_err());
    }

    #[test]
    fn links_are_followed_lexically() {
        assert_eq!(follow("usr/lib/a/x", "y").as_deref(), Some("usr/lib/a/y"));
        assert_eq!(
            follow("usr/lib/a/x", "../b/y").as_deref(),
            Some("usr/lib/b/y")
        );
        assert_eq!(
            follow("usr/lib64/x", "/lib/y").as_deref(),
            Some("usr/lib/y")
        );
        assert_eq!(follow("x", "../y"), None);
        assert_eq!(merged("lib"), "usr/lib");
        assert_eq!(merged("library/x"), "library/x");
    }
}
