//! System libraries from a pinned Debian snapshot (docs/reference/canfile.md §4.4, PLAN-MCP-CANS.md 5.1).
//!
//! A dynamically linked program needs its loader and libraries (`libc`, `libstdc++`, …).
//! Copying them from the build machine made the can depend on that machine, so instead:
//!
//! - **`--lock`** reads the snapshot's indexes (`InRelease`, then `Packages` and `Contents`,
//!   each checked against the SHA-256 that `InRelease` lists) and resolves the program's
//!   closure inside a sysroot that grows one package at a time: every library name still
//!   missing is looked up in `Contents`, its package is unpacked, and resolution runs again.
//!   The packages are pinned in the lock (`[lock.libs.<arch>]`), with their SHA-256.
//! - **A build** unpacks exactly the locked packages into a sysroot, and `cant pack` takes the
//!   program's closure from there only (`resolve_libraries_in`), never from the host.
//!
//! The same mechanism pins the `strip` that builds run (`[lock.tools.<arch>]`).
//!
//! Trust: the snapshot is read over HTTPS, and the indexes are checked against `InRelease`,
//! whose PGP signature isn't verified yet (backlog). Builds check every package against the
//! SHA-256 pinned in the lock.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use cant_registry::fetch::Expect;

use super::canfile::{Base, DebPin, SourceFile, SourcePin};
use super::deb;
use super::make::Env;

/// Most rounds of "resolve, add the missing packages" before giving up.
const MAX_ROUNDS: usize = 32;

/// A file of the snapshot. Debug builds can read a local mirror instead
/// (`CANT_BUILD_DEBIAN_MIRROR=file:///…`, with `CANT_BUILD_ALLOW_FILE_URLS`), so tests don't
/// need the network; a released `cant` always reads snapshot.debian.org.
fn archive_url(base: &Base, rel: &str) -> String {
    match std::env::var("CANT_BUILD_DEBIAN_MIRROR") {
        Ok(m) if cfg!(debug_assertions) && !m.is_empty() => {
            format!("{}/{rel}", m.trim_end_matches('/'))
        }
        _ => base.url(rel),
    }
}

/// The Debian multiarch triplet of an OCI architecture.
pub fn triplet(arch: &str) -> Result<&'static str, String> {
    match arch {
        "amd64" => Ok("x86_64-linux-gnu"),
        "arm64" => Ok("aarch64-linux-gnu"),
        other => Err(format!("no Debian triplet for {other}")),
    }
}

/// The package and path of the pinned `strip` for an architecture.
pub fn strip_tool(arch: &str) -> Result<(String, String), String> {
    let t = triplet(arch)?;
    Ok((
        format!("binutils-{}", t.replace('_', "-")),
        format!("usr/bin/{t}-strip"),
    ))
}

#[derive(Debug, Clone)]
struct Pkg {
    version: String,
    filename: String,
    sha256: String,
    /// Its source package as `<name>_<version>`.
    source: String,
}

/// What the snapshot offers for one architecture.
struct Index {
    packages: HashMap<String, Pkg>,
    /// Merged path (`usr/lib/x/libc.so.6`) → package, for library and program directories.
    owners: HashMap<String, String>,
}

/// The SHA-256 that `InRelease` lists for `name` (`main/binary-arm64/Packages.xz`).
fn listed_sha256(release: &str, name: &str) -> Option<String> {
    let mut in_sha256 = false;
    for line in release.lines() {
        if !line.starts_with(' ') {
            in_sha256 = line.trim_end() == "SHA256:";
            continue;
        }
        if in_sha256 {
            let mut f = line.split_whitespace();
            if let (Some(h), Some(_size), Some(n)) = (f.next(), f.next(), f.next())
                && n == name
                && h.len() == 64
            {
                return Some(h.to_string());
            }
        }
    }
    None
}

fn parse_packages(text: &str) -> HashMap<String, Pkg> {
    let mut out = HashMap::new();
    for stanza in text.split("\n\n") {
        let field = |k: &str| {
            stanza
                .lines()
                .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix(": ")))
                .map(str::to_owned)
        };
        if let (Some(name), Some(version), Some(filename), Some(sha256)) = (
            field("Package"),
            field("Version"),
            field("Filename"),
            field("SHA256"),
        ) {
            // `Source: gcc-14 (14.2.0-19)` when the versions differ, `Source: glibc` when they
            // don't, nothing when the source has the package's own name.
            let source = match field("Source") {
                Some(s) => match s.split_once(' ') {
                    Some((n, v)) => format!("{n}_{}", v.trim_matches(|c| c == '(' || c == ')')),
                    None => format!("{s}_{version}"),
                },
                None => format!("{name}_{version}"),
            };
            out.insert(
                name,
                Pkg {
                    version,
                    filename,
                    sha256,
                    source,
                },
            );
        }
    }
    out
}

/// Whether a `Contents` path can hold something a closure or a tool needs.
fn interesting(path: &str) -> bool {
    ["usr/lib/", "usr/lib64/", "usr/bin/"]
        .iter()
        .any(|p| path.starts_with(p))
}

/// `Contents` lines: `PATH  section/package[,section/package…]`; PATH may contain spaces.
fn parse_contents(reader: impl BufRead) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for line in reader.lines() {
        let line = line.map_err(|e| format!("Contents: {e}"))?;
        let Some((path, owners)) = line.trim_end().rsplit_once(char::is_whitespace) else {
            continue;
        };
        let path = deb::merged(path.trim_end().trim_start_matches("./"));
        if !interesting(&path) {
            continue;
        }
        let Some(first) = owners.split(',').next() else {
            continue;
        };
        let pkg = first.rsplit('/').next().unwrap_or(first);
        out.entry(path).or_insert_with(|| pkg.to_string());
    }
    Ok(out)
}

fn index(env: &Env, base: &Base, arch: &str) -> Result<Index, String> {
    let release_url = archive_url(base, &format!("dists/{}/InRelease", base.suite));
    let got = env.fetch(&release_url, &Expect::Anything)?;
    let release = std::fs::read_to_string(&got.path).map_err(|e| format!("{release_url}: {e}"))?;
    let pick = |name: &str| {
        listed_sha256(&release, name).ok_or_else(|| format!("{release_url} doesn't list {name}"))
    };

    let packages_name = format!("main/binary-{arch}/Packages.xz");
    let sha = pick(&packages_name)?;
    let url = archive_url(base, &format!("dists/{}/{packages_name}", base.suite));
    let got = env.fetch(&url, &Expect::Sha256(sha))?;
    let mut text = String::new();
    lzma_rust2::XzReader::new(
        std::fs::File::open(&got.path).map_err(|e| format!("{url}: {e}"))?,
        true,
    )
    .read_to_string(&mut text)
    .map_err(|e| format!("{url}: {e}"))?;
    let packages = parse_packages(&text);

    let contents_name = format!("main/Contents-{arch}.gz");
    let sha = pick(&contents_name)?;
    let url = archive_url(base, &format!("dists/{}/{contents_name}", base.suite));
    let got = env.fetch(&url, &Expect::Sha256(sha))?;
    let gz = flate2::read::GzDecoder::new(
        std::fs::File::open(&got.path).map_err(|e| format!("{url}: {e}"))?,
    );
    let owners = parse_contents(std::io::BufReader::new(gz))?;
    Ok(Index { packages, owners })
}

/// The files of each source package in a `Sources` index, by `<name>_<version>`: the
/// `Checksums-Sha256` entries, at the stanza's `Directory`.
fn parse_sources(text: &str, base: &Base) -> HashMap<String, SourcePin> {
    let mut out = HashMap::new();
    for stanza in text.split("\n\n") {
        let field = |k: &str| {
            stanza
                .lines()
                .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix(": ")))
        };
        let (Some(name), Some(version), Some(dir)) =
            (field("Package"), field("Version"), field("Directory"))
        else {
            continue;
        };
        let mut files = Vec::new();
        let mut in_sums = false;
        for line in stanza.lines() {
            if !line.starts_with(' ') {
                in_sums = line.trim_end() == "Checksums-Sha256:";
                continue;
            }
            if in_sums {
                let mut f = line.split_whitespace();
                if let (Some(h), Some(_size), Some(file)) = (f.next(), f.next(), f.next())
                    && h.len() == 64
                {
                    files.push(SourceFile {
                        url: archive_url(base, &format!("{dir}/{file}")),
                        sha256: h.to_string(),
                    });
                }
            }
        }
        if !files.is_empty() {
            out.insert(format!("{name}_{version}"), SourcePin { files });
        }
    }
    out
}

/// Where the sources of `keys` (`<name>_<version>`) are on the snapshot, from its `Sources`
/// index (checked against `InRelease`, as `Packages` is).
pub fn lock_sources(
    env: &Env,
    base: &Base,
    keys: &std::collections::BTreeSet<String>,
) -> Result<BTreeMap<String, SourcePin>, String> {
    if keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let release_url = archive_url(base, &format!("dists/{}/InRelease", base.suite));
    let got = env.fetch(&release_url, &Expect::Anything)?;
    let release = std::fs::read_to_string(&got.path).map_err(|e| format!("{release_url}: {e}"))?;
    let name = "main/source/Sources.xz";
    let sha = listed_sha256(&release, name)
        .ok_or_else(|| format!("{release_url} doesn't list {name}"))?;
    let url = archive_url(base, &format!("dists/{}/{name}", base.suite));
    let got = env.fetch(&url, &Expect::Sha256(sha))?;
    let mut text = String::new();
    lzma_rust2::XzReader::new(
        std::fs::File::open(&got.path).map_err(|e| format!("{url}: {e}"))?,
        true,
    )
    .read_to_string(&mut text)
    .map_err(|e| format!("{url}: {e}"))?;
    let mut all = parse_sources(&text, base);
    keys.iter()
        .map(|k| {
            all.remove(k)
                .map(|p| (k.clone(), p))
                .ok_or_else(|| format!("the source package {k} isn't in Debian {}", base.suite))
        })
        .collect()
}

/// The package a documentation-directory link names (`gcc-14-base`): a sibling directory of
/// `usr/share/doc`, nothing else.
fn doc_target(link: &str) -> Option<&str> {
    (!link.is_empty() && link != "." && link != ".." && !link.contains('/')).then_some(link)
}

/// The pin of a package of the snapshot.
fn pin_of(base: &Base, p: &Pkg) -> DebPin {
    DebPin {
        version: p.version.clone(),
        url: archive_url(base, &p.filename),
        sha256: p.sha256.clone(),
        source: Some(p.source.clone()),
    }
}

/// Downloads a pinned package (checked against its SHA-256) and unpacks it into `scratch`.
fn unpack(env: &Env, name: &str, pin: &DebPin, scratch: &Path) -> Result<deb::Deb, String> {
    let got = env.fetch(&pin.url, &Expect::Sha256(pin.sha256.clone()))?;
    deb::read(&got.path, &scratch.join(name)).map_err(|e| format!("package {name}: {e}"))
}

/// Places a package's library and program files into `root`.
fn place_all(d: &deb::Deb, root: &Path) -> Result<(), String> {
    for p in d.paths() {
        if interesting(&p) {
            d.place(&p, root)?;
        }
    }
    Ok(())
}

/// What a closure still lacks: library names, and the loader as a merged path. Libraries the
/// programs ship themselves (in `own`, found through their `RUNPATH`) aren't lacking.
fn missing(
    elfs: &[PathBuf],
    root: &Path,
    own: Option<&Path>,
) -> Result<Vec<(String, Option<String>)>, String> {
    let mut out = Vec::new();
    for elf in elfs {
        let r = cant_launch::resolve_libraries_in(elf, root, own).map_err(|e| e.to_string())?;
        if let (Some(literal), None) = (&r.interpreter_literal, &r.interpreter) {
            let path = deb::merged(literal.to_string_lossy().trim_start_matches('/'));
            out.push((literal.to_string_lossy().into_owned(), Some(path)));
        }
        out.extend(r.missing.into_iter().map(|n| (n, None)));
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// What a lock is for.
pub enum Locking<'a> {
    /// The libraries a can ships. A package whose documentation directory is another
    /// package's (`usr/share/doc/libgcc-s1 -> gcc-14-base`, Debian Policy §12.5) gets that
    /// package pinned too, for its copyright file, if it is built from the same source package;
    /// a link that can't be followed that way is noted here instead.
    Can(&'a mut Vec<String>),
    /// A tool the build runs, from a package: (package, path of the program in it).
    Tool(&'a str, &'a str),
}

/// Resolves what `elfs` need (and for [`Locking::Tool`], the tool) to packages of the
/// snapshot, for one architecture. `own` is where the programs' own files are unpacked
/// (libraries they ship need no package). `scratch` is an empty directory to work in.
pub fn lock(
    env: &Env,
    base: &Base,
    arch: &str,
    elfs: &[PathBuf],
    own: Option<&Path>,
    what: Locking,
    scratch: &Path,
) -> Result<BTreeMap<String, DebPin>, String> {
    let (tool, docs) = match what {
        Locking::Can(notes) => (None, Some(notes)),
        Locking::Tool(package, path) => (Some((package, path)), None),
    };
    let triplet = triplet(arch)?;
    let root = scratch.join("root");
    std::fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    if tool.is_none() && missing(elfs, &root, own)?.is_empty() {
        return Ok(BTreeMap::new()); // static: nothing to pin, no index to read
    }
    let idx = index(env, base, arch)?;
    let mut pins: BTreeMap<String, DebPin> = BTreeMap::new();
    // Package → where its documentation directory links to.
    let mut doc_links: BTreeMap<String, String> = BTreeMap::new();
    let mut add = |name: &str, pins: &mut BTreeMap<String, DebPin>| -> Result<(), String> {
        let p = idx
            .packages
            .get(name)
            .ok_or_else(|| format!("{name} isn't in Debian {} for {arch}", base.suite))?;
        let pin = pin_of(base, p);
        let d = unpack(env, name, &pin, &scratch.join("debs"))?;
        place_all(&d, &root)?;
        if let Some(target) = d.link(&format!("usr/share/doc/{name}")) {
            doc_links.insert(name.to_string(), target.to_string());
        }
        pins.insert(name.to_string(), pin);
        Ok(())
    };
    let mut elfs = elfs.to_vec();
    if let Some((package, path)) = tool {
        add(package, &mut pins)?;
        let exe = root.join(path);
        if !exe.is_file() {
            return Err(format!("{package} has no {path}"));
        }
        elfs.push(exe);
    }
    for _ in 0..MAX_ROUNDS {
        let lacking = missing(&elfs, &root, own)?;
        if lacking.is_empty() {
            drop(add);
            let Some(notes) = docs else {
                return Ok(pins);
            };
            // Each target once, after the libraries settled: it owns no library.
            let mut targets = Vec::new();
            for (name, link) in &doc_links {
                let source = pins[name].source.as_deref();
                match doc_target(link)
                    .ok_or_else(|| format!("`{link}` isn't a package's directory"))
                    .and_then(|t| {
                        let p = idx.packages.get(t).ok_or_else(|| {
                            format!("Debian {} has no package {t} for {arch}", base.suite)
                        })?;
                        if Some(p.source.as_str()) == source {
                            Ok((t, p))
                        } else {
                            Err(format!(
                                "{t} is built from {}, not from {name}'s source package",
                                p.source
                            ))
                        }
                    }) {
                    Ok((t, p)) => targets.push((t.to_string(), pin_of(base, p))),
                    Err(why) => notes.push(format!(
                        "{name}'s license is in usr/share/doc/{link}, which isn't pinned: {why}"
                    )),
                }
            }
            for (t, pin) in targets {
                if let std::collections::btree_map::Entry::Vacant(slot) = pins.entry(t) {
                    // Only for its copyright file; downloaded and checked like every pin.
                    unpack(env, slot.key(), &pin, &scratch.join("debs"))?;
                    slot.insert(pin);
                }
            }
            return Ok(pins);
        }
        let mut wanted = Vec::new();
        for (name, path) in &lacking {
            let candidates = match path {
                Some(p) => vec![p.clone()],
                None => vec![
                    format!("usr/lib/{triplet}/{name}"),
                    format!("usr/lib64/{name}"),
                    format!("usr/lib/{name}"),
                ],
            };
            let owner = candidates
                .iter()
                .find_map(|c| idx.owners.get(c))
                .ok_or_else(|| {
                    format!(
                        "no package in Debian {} provides {name} for {arch}",
                        base.suite
                    )
                })?;
            if pins.contains_key(owner) {
                return Err(format!(
                    "{owner} is pinned but doesn't provide {name} where the loader looks"
                ));
            }
            wanted.push(owner.clone());
        }
        wanted.sort();
        wanted.dedup();
        for w in wanted {
            add(&w, &mut pins)?;
        }
    }
    Err(format!("resolving the libraries for {arch} didn't settle"))
}

/// A sysroot made of exactly the pinned packages, and for each package the copyright file it
/// ships (`usr/share/doc/<name>/copyright`, if any), unpacked under `scratch`.
pub struct Sysroot {
    pub root: PathBuf,
    /// Package name → its copyright file in the scratch area.
    pub copyright: BTreeMap<String, PathBuf>,
    /// Package without a copyright file of its own → the pinned package, from the same
    /// source package, whose copyright file covers it (its documentation directory links
    /// there: `libgcc-s1` → `gcc-14-base`).
    pub license_in: BTreeMap<String, String>,
    /// Library and program path (merged, relative) → the package that provides it.
    pub owner: BTreeMap<String, String>,
}

pub fn sysroot(
    env: &Env,
    pins: &BTreeMap<String, DebPin>,
    scratch: &Path,
) -> Result<Sysroot, String> {
    let root = scratch.join("root");
    std::fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let mut copyright = BTreeMap::new();
    let mut owner = BTreeMap::new();
    let mut doc_links = Vec::new();
    for (name, pin) in pins {
        let d = unpack(env, name, pin, &scratch.join("debs"))?;
        place_all(&d, &root)?;
        if let Some(target) = d
            .link(&format!("usr/share/doc/{name}"))
            .and_then(doc_target)
        {
            doc_links.push((name, target.to_string()));
        }
        for p in d.paths() {
            if interesting(&p) {
                owner.entry(p).or_insert_with(|| name.clone());
            }
        }
        let doc = format!("usr/share/doc/{name}/copyright");
        if d.resolve(&doc).is_some() {
            let dir = scratch.join("doc");
            d.place(&doc, &dir)?;
            copyright.insert(name.clone(), dir.join(&doc));
        }
    }
    let license_in = doc_links
        .into_iter()
        .filter(|(name, target)| {
            !copyright.contains_key(*name)
                && copyright.contains_key(target)
                && pins.get(target).map(|t| &t.source) == pins.get(*name).map(|p| &p.source)
        })
        .map(|(name, target)| (name.clone(), target))
        .collect();
    Ok(Sysroot {
        root,
        copyright,
        license_in,
        owner,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_packages_are_read_from_both_indexes() {
        let base = Base::parse("debian:trixie@20261101T000000Z").expect("base");
        let packages = parse_packages(
            "Package: libc6\nSource: glibc\nVersion: 2.41-12\nFilename: pool/l.deb\nSHA256: aa\n\n\
             Package: libstdc++6\nSource: gcc-14 (14.2.0-19)\nVersion: 14.2.0-19+b1\n\
             Filename: pool/s.deb\nSHA256: bb\n\n\
             Package: zlib1g\nVersion: 1:1.3\nFilename: pool/z.deb\nSHA256: cc\n",
        );
        assert_eq!(packages["libc6"].source, "glibc_2.41-12");
        assert_eq!(packages["libstdc++6"].source, "gcc-14_14.2.0-19");
        assert_eq!(packages["zlib1g"].source, "zlib1g_1:1.3");
        let h = "d".repeat(64);
        let sources = parse_sources(
            &format!(
                "Package: glibc\nVersion: 2.41-12\nDirectory: pool/main/g/glibc\n\
                 Files:\n 0123 10 glibc_2.41-12.dsc\nChecksums-Sha256:\n {h} 10 glibc_2.41-12.dsc\n \
                 {h} 99 glibc_2.41.orig.tar.xz\n short 1 bad\nPriority: optional\n\n\
                 Package: nodir\nVersion: 1\nChecksums-Sha256:\n {h} 1 x.dsc\n\n\
                 Package: nofiles\nVersion: 1\nDirectory: pool\n"
            ),
            &base,
        );
        assert_eq!(sources.len(), 1);
        let glibc = &sources["glibc_2.41-12"].files;
        assert_eq!(glibc.len(), 2);
        assert!(
            glibc[1]
                .url
                .ends_with("/pool/main/g/glibc/glibc_2.41.orig.tar.xz"),
            "{}",
            glibc[1].url
        );
        assert_eq!(glibc[0].sha256, h);
    }

    #[test]
    fn triplets_and_tools() {
        assert_eq!(triplet("arm64"), Ok("aarch64-linux-gnu"));
        assert!(triplet("riscv64").is_err());
        assert_eq!(
            strip_tool("amd64").expect("amd64"),
            (
                "binutils-x86-64-linux-gnu".to_string(),
                "usr/bin/x86_64-linux-gnu-strip".to_string()
            )
        );
    }

    #[test]
    fn indexes_parse() {
        let release = "Origin: Debian\nSHA256:\n \
            aaaa 1 main/binary-arm64/Packages\n \
            0000000000000000000000000000000000000000000000000000000000000001 9 main/binary-arm64/Packages.xz\n\
            MD5Sum:\n 0000000000000000000000000000000000000000000000000000000000000002 9 main/Contents-arm64.gz\n";
        assert_eq!(
            listed_sha256(release, "main/binary-arm64/Packages.xz").as_deref(),
            Some("0000000000000000000000000000000000000000000000000000000000000001")
        );
        assert_eq!(
            listed_sha256(release, "main/Contents-arm64.gz"),
            None,
            "MD5 section"
        );
        assert_eq!(
            listed_sha256(release, "main/binary-arm64/Packages"),
            None,
            "bad hash"
        );

        let pkgs = parse_packages(
            "Package: libc6\nVersion: 2.41-12\nFilename: pool/main/g/glibc/libc6.deb\nSHA256: ab\n\n\
             Package: broken\nVersion: 1\n",
        );
        assert_eq!(pkgs["libc6"].version, "2.41-12");
        assert_eq!(pkgs["libc6"].filename, "pool/main/g/glibc/libc6.deb");
        assert!(!pkgs.contains_key("broken"));

        let owners = parse_contents(std::io::Cursor::new(
            "usr/lib/aarch64-linux-gnu/libc.so.6                       libs/libc6\n\
             lib/ld-linux-aarch64.so.1   libs/libc6,libs/other\n\
             usr/share/doc/libc6/copyright   doc/libc6\n\
             usr/lib/with space/x.so   libs/spacey\n",
        ))
        .expect("contents");
        assert_eq!(owners["usr/lib/aarch64-linux-gnu/libc.so.6"], "libc6");
        assert_eq!(
            owners["usr/lib/ld-linux-aarch64.so.1"], "libc6",
            "merged, first owner"
        );
        assert!(!owners.contains_key("usr/share/doc/libc6/copyright"));
        assert_eq!(owners["usr/lib/with space/x.so"], "spacey");
    }
}
