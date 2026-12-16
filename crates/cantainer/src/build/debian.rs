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
//! Security updates: the main archive takes Debian's security fixes only at point releases,
//! about every two months, so `--lock` also reads the suite's security archive
//! (`trixie-security`) at the same snapshot time and takes a package from there when its version
//! is newer. File lookups stay with the main archive's `Contents` (the security archive's is
//! empty): an update replaces a package, it doesn't move its files.
//!
//! Trust: the snapshot is read over HTTPS, and the indexes are checked against `InRelease`,
//! whose PGP signature isn't verified yet (backlog). Builds check every package against the
//! SHA-256 pinned in the lock.

use std::cmp::Ordering;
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

/// The suite's security archive, as (suite, root URL), or None when there's none to read: the
/// suite has none, or (debug builds) a test mirror stands in for the main archive and
/// `CANT_BUILD_DEBIAN_SECURITY_MIRROR` names none.
fn security_archive(base: &Base) -> Option<(String, String)> {
    let suite = base.security_suite()?;
    let root = match std::env::var("CANT_BUILD_DEBIAN_MIRROR") {
        Ok(m) if cfg!(debug_assertions) && !m.is_empty() => {
            std::env::var("CANT_BUILD_DEBIAN_SECURITY_MIRROR")
                .ok()
                .filter(|s| !s.is_empty())?
        }
        _ => base.security_url(""),
    };
    Some((suite, root.trim_end_matches('/').to_string()))
}

/// Debian's version order (`dpkg --compare-versions`, Policy §5.6.12): epoch, then upstream
/// version, then revision; in each, runs of non-digits compare character by character with `~`
/// before everything (even the end) and letters before other characters, and runs of digits
/// compare as numbers.
fn version_cmp(a: &str, b: &str) -> Ordering {
    fn split(v: &str) -> (u64, &str, &str) {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, r)) => (e.parse().unwrap_or(0), r),
            None => (0, v),
        };
        match rest.rsplit_once('-') {
            Some((u, r)) => (epoch, u, r),
            None => (epoch, rest, ""),
        }
    }
    fn order(c: Option<u8>) -> i32 {
        match c {
            Some(b'~') => -1,
            None => 0,
            Some(c) if c.is_ascii_alphabetic() => i32::from(c),
            Some(c) => i32::from(c) + 256,
        }
    }
    fn part(mut a: &[u8], mut b: &[u8]) -> Ordering {
        while !a.is_empty() || !b.is_empty() {
            let (mut i, mut j) = (0, 0);
            while i < a.len() && !a[i].is_ascii_digit() || j < b.len() && !b[j].is_ascii_digit() {
                let x = a.get(i).filter(|c| !c.is_ascii_digit()).copied();
                let y = b.get(j).filter(|c| !c.is_ascii_digit()).copied();
                match order(x).cmp(&order(y)) {
                    Ordering::Equal => {}
                    o => return o,
                }
                i += usize::from(x.is_some());
                j += usize::from(y.is_some());
            }
            (a, b) = (&a[i..], &b[j..]);
            let da = a.iter().take_while(|c| c.is_ascii_digit()).count();
            let db = b.iter().take_while(|c| c.is_ascii_digit()).count();
            let num = |d: &[u8]| {
                let d = &d[d.iter().take_while(|&&c| c == b'0').count()..];
                (d.len(), d.to_vec())
            };
            match num(&a[..da]).cmp(&num(&b[..db])) {
                Ordering::Equal => {}
                o => return o,
            }
            (a, b) = (&a[da..], &b[db..]);
        }
        Ordering::Equal
    }
    let (ea, ua, ra) = split(a);
    let (eb, ub, rb) = split(b);
    ea.cmp(&eb)
        .then_with(|| part(ua.as_bytes(), ub.as_bytes()))
        .then_with(|| part(ra.as_bytes(), rb.as_bytes()))
}

/// `main` with each package that `updates` has a newer version of taken from there.
fn with_updates(
    mut main: HashMap<String, Pkg>,
    updates: HashMap<String, Pkg>,
) -> HashMap<String, Pkg> {
    for (name, p) in updates {
        let newer = main
            .get(&name)
            .is_none_or(|m| version_cmp(&p.version, &m.version) == Ordering::Greater);
        if newer {
            main.insert(name, p);
        }
    }
    main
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
    /// Where the `.deb` is: in the main archive or the security archive.
    url: String,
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

fn parse_packages(text: &str, url_of: &dyn Fn(&str) -> String) -> HashMap<String, Pkg> {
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
                    url: url_of(&filename),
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
        let first = owners.split(',').next().unwrap_or(owners);
        let pkg = first.rsplit('/').next().unwrap_or(first);
        out.entry(path).or_insert_with(|| pkg.to_string());
    }
    Ok(out)
}

/// One index file (`main/binary-arm64/Packages.xz`) of an archive's suite, checked against the
/// SHA-256 that the suite's `InRelease` lists for it. Fetched by that hash where the suite
/// offers it (`Acquire-By-Hash: yes`), as apt does: snapshot.debian.org can serve an index
/// from another moment than the `InRelease` at the same time (seen on the security archive).
fn suite_file(
    env: &Env,
    url_of: &dyn Fn(&str) -> String,
    suite: &str,
    name: &str,
) -> Result<PathBuf, String> {
    let release_url = url_of(&format!("dists/{suite}/InRelease"));
    let got = env.fetch(&release_url, &Expect::Anything)?;
    let release = std::fs::read_to_string(&got.path).map_err(|e| format!("{release_url}: {e}"))?;
    let sha = listed_sha256(&release, name)
        .ok_or_else(|| format!("{release_url} doesn't list {name}"))?;
    let rel = match by_hash(&release, name, &sha) {
        Some(path) => path,
        None => name.to_string(),
    };
    let url = url_of(&format!("dists/{suite}/{rel}"));
    Ok(env.fetch(&url, &Expect::Sha256(sha))?.path)
}

/// Where `name` is by its hash (`main/binary-arm64/by-hash/SHA256/<sha>`), if `InRelease`
/// says the suite serves files that way.
fn by_hash(release: &str, name: &str, sha: &str) -> Option<String> {
    release
        .lines()
        .any(|l| l.trim_end() == "Acquire-By-Hash: yes")
        .then(|| match name.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/by-hash/SHA256/{sha}"),
            None => format!("by-hash/SHA256/{sha}"),
        })
}

fn unxz(path: &Path) -> Result<String, String> {
    let mut text = String::new();
    lzma_rust2::XzReader::new(
        std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?,
        true,
    )
    .read_to_string(&mut text)
    .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text)
}

fn index(env: &Env, base: &Base, arch: &str) -> Result<Index, String> {
    let main = |rel: &str| archive_url(base, rel);
    let packages_name = format!("main/binary-{arch}/Packages.xz");
    let text = unxz(&suite_file(env, &main, &base.suite, &packages_name)?)?;
    let mut packages = parse_packages(&text, &main);
    if let Some((suite, root)) = security_archive(base) {
        let security = |rel: &str| format!("{root}/{rel}");
        let text = unxz(&suite_file(env, &security, &suite, &packages_name)?)?;
        packages = with_updates(packages, parse_packages(&text, &security));
    }

    let contents = suite_file(env, &main, &base.suite, &format!("main/Contents-{arch}.gz"))?;
    let gz = flate2::read::GzDecoder::new(
        std::fs::File::open(&contents).map_err(|e| format!("{}: {e}", contents.display()))?,
    );
    let owners = parse_contents(std::io::BufReader::new(gz))?;
    Ok(Index { packages, owners })
}

/// The files of each source package in a `Sources` index, by `<name>_<version>`: the
/// `Checksums-Sha256` entries, at the stanza's `Directory`.
fn parse_sources(text: &str, url_of: &dyn Fn(&str) -> String) -> HashMap<String, SourcePin> {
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
                        url: url_of(&format!("{dir}/{file}")),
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
/// indexes (checked against `InRelease`, as `Packages` is): the main archive's, and the
/// security archive's for the updates taken from there.
pub fn lock_sources(
    env: &Env,
    base: &Base,
    keys: &std::collections::BTreeSet<String>,
) -> Result<BTreeMap<String, SourcePin>, String> {
    if keys.is_empty() {
        return Ok(BTreeMap::new());
    }
    let name = "main/source/Sources.xz";
    let main = |rel: &str| archive_url(base, rel);
    let mut all = parse_sources(&unxz(&suite_file(env, &main, &base.suite, name)?)?, &main);
    if let Some((suite, root)) = security_archive(base) {
        let security = |rel: &str| format!("{root}/{rel}");
        let text = unxz(&suite_file(env, &security, &suite, name)?)?;
        for (k, pin) in parse_sources(&text, &security) {
            all.entry(k).or_insert(pin);
        }
    }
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
fn pin_of(p: &Pkg) -> DebPin {
    DebPin {
        version: p.version.clone(),
        url: p.url.clone(),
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
        let pin = pin_of(p);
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
                    Ok((t, p)) => targets.push((t.to_string(), pin_of(p))),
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
        let main = |rel: &str| format!("https://main/{rel}");
        let packages = parse_packages(
            "Package: libc6\nSource: glibc\nVersion: 2.41-12\nFilename: pool/l.deb\nSHA256: aa\n\n\
             Package: libstdc++6\nSource: gcc-14 (14.2.0-19)\nVersion: 14.2.0-19+b1\n\
             Filename: pool/s.deb\nSHA256: bb\n\n\
             Package: zlib1g\nVersion: 1:1.3\nFilename: pool/z.deb\nSHA256: cc\n",
            &main,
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
            &main,
        );
        assert_eq!(sources.len(), 1);
        let glibc = &sources["glibc_2.41-12"].files;
        assert_eq!(glibc.len(), 2);
        assert!(
            glibc[1].url == "https://main/pool/main/g/glibc/glibc_2.41.orig.tar.xz",
            "{}",
            glibc[1].url
        );
        assert_eq!(glibc[0].sha256, h);
    }

    #[test]
    fn versions_compare_as_dpkg_does() {
        use Ordering::{Equal, Greater, Less};
        for (a, b, want) in [
            ("2.41-12+deb13u6", "2.41-12+deb13u5", Greater),
            ("2.41-12+deb13u10", "2.41-12+deb13u9", Greater),
            ("2.41-12", "2.41-12+deb13u1", Less),
            ("3.5.10-1~deb13u1", "3.5.9-1~deb13u1", Greater),
            ("1.0~rc1-1", "1.0-1", Less),
            ("1.0-1~bpo1", "1.0-1", Less),
            ("1:1.0-1", "2.0-1", Greater),
            (
                "1:1.3.dfsg+really1.3.1-1+deb13u1",
                "1:1.3.dfsg+really1.3.1-1+b1",
                Greater,
            ),
            ("1.0a", "1.0+", Less),
            ("1.01", "1.1", Equal),
            ("1.0", "1.0", Equal),
            ("10", "9", Greater),
            ("1.0-1-2", "1.0-1-10", Less),
        ] {
            assert_eq!(version_cmp(a, b), want, "{a} vs {b}");
            assert_eq!(version_cmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn security_updates_replace_older_packages() {
        let pkg = |version: &str, url: &str| Pkg {
            version: version.into(),
            url: url.into(),
            sha256: "a".into(),
            source: "s_1".into(),
        };
        let main = HashMap::from([
            ("libc6".to_string(), pkg("2.41-12+deb13u5", "main")),
            ("zlib1g".to_string(), pkg("1:1.3-2", "main")),
            ("libssl3t64".to_string(), pkg("3.5.9-1", "main")),
        ]);
        let updates = HashMap::from([
            ("libc6".to_string(), pkg("2.41-12+deb13u6", "security")),
            // Superseded by a point release: the main archive's is newer.
            ("zlib1g".to_string(), pkg("1:1.3-1+deb13u1", "security")),
            ("libssl3t64".to_string(), pkg("3.5.9-1", "security")),
            ("newpkg".to_string(), pkg("1", "security")),
        ]);
        let got = with_updates(main, updates);
        assert_eq!(got["libc6"].url, "security");
        assert_eq!(got["libc6"].version, "2.41-12+deb13u6");
        assert_eq!(got["zlib1g"].url, "main");
        assert_eq!(
            got["libssl3t64"].url, "main",
            "same version: the main archive's"
        );
        assert_eq!(got["newpkg"].url, "security");
    }

    #[test]
    fn the_security_archive_is_read_where_the_suite_has_one() {
        // Tests run without CANT_BUILD_DEBIAN_MIRROR: the real archive's URL.
        let trixie = Base::parse("debian:trixie@20261215T000000Z").expect("base");
        assert_eq!(
            security_archive(&trixie),
            Some((
                "trixie-security".to_string(),
                "https://snapshot.debian.org/archive/debian-security/20261215T000000Z".to_string()
            ))
        );
        let sid = Base::parse("debian:sid@20261215T000000Z").expect("base");
        assert_eq!(security_archive(&sid), None);
    }

    #[test]
    fn indexes_are_fetched_by_hash_where_offered() {
        let release = "Origin: Debian\nAcquire-By-Hash: yes\nSHA256:\n";
        assert_eq!(
            by_hash(release, "main/Contents-arm64.gz", "ab").as_deref(),
            Some("main/by-hash/SHA256/ab")
        );
        assert_eq!(
            by_hash(release, "Release", "ab").as_deref(),
            Some("by-hash/SHA256/ab")
        );
        assert_eq!(by_hash("Origin: Debian\nSHA256:\n", "main/x", "ab"), None);
        // InRelease is clear-signed: its fields come after the signature's own header.
        let signed = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\n\
                      Acquire-By-Hash: yes\n";
        assert!(by_hash(signed, "main/x", "ab").is_some());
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
            &|rel: &str| format!("https://main/{rel}"),
        );
        assert_eq!(pkgs["libc6"].version, "2.41-12");
        assert_eq!(
            pkgs["libc6"].url,
            "https://main/pool/main/g/glibc/libc6.deb"
        );
        assert!(!pkgs.contains_key("broken"));

        let owners = parse_contents(std::io::Cursor::new(
            "usr/lib/aarch64-linux-gnu/libc.so.6                       libs/libc6\n\
             lib/ld-linux-aarch64.so.1   libs/libc6,libs/other\n\
             usr/share/doc/libc6/copyright   doc/libc6\n\
             usr/lib/with space/x.so   libs/spacey\n\
             FILE-WITHOUT-OWNERS\n",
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
