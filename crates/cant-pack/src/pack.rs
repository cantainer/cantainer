//! `cant pack`: turn an installed program and its manifest into a can.
//!
//! The can's root mirrors the packing machine's paths: the program where it was found, its
//! ELF interpreter at the path written in the program (`lib64/ld-linux-x86-64.so.2`), each
//! shared library where its name was found (so the loader finds it by that name), and the
//! `[pack] include` trees. Symlinks on the host are followed: the can holds regular files.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cant_manifest::{CAN_MANIFEST_VERSION, Manifest, PathSpec};

use crate::layout::{
    self, ARTIFACT_TYPE, CONFIG_MEDIA_TYPE, Descriptor, FORMAT_ANNOTATION, INDEX_MEDIA_TYPE,
    ImageIndex, ImageManifest, MANIFEST_MEDIA_TYPE, REF_ANNOTATION, SBOM_MEDIA_TYPE,
};
use crate::tree::{self, Entry, Entrypoint, Kind, Limits, Tree};
use crate::{Error, glob, macho, sbom, timestamp};

/// Most files walked in one `include` tree, so a typo like `include = ["/"]` stops early.
const MAX_INCLUDED: usize = 50_000;

/// What `cant pack` produced.
#[derive(Debug)]
pub struct Packed {
    pub dir: PathBuf,
    pub files: usize,
    pub bytes: u64,
    /// What the file blobs take in the layout and a registry (compressed, each blob once).
    pub stored: u64,
    pub manifest_digest: String,
    /// Things the publisher should know (skipped special files, ...).
    pub notes: Vec<String>,
}

/// How [`pack_with`] differs from a plain `cant pack`.
#[derive(Debug, Clone, Default)]
pub struct PackOptions {
    /// A directory on this machine that stands for the can's root: a file at
    /// `<stage_root>/opt/x` is `/opt/x` in the can. `cant build` stages there, so it needs no
    /// write access to `/opt`. Paths outside it (system libraries) keep their own path.
    pub stage_root: Option<PathBuf>,
    /// The `created` time (RFC 3339) for the SBOM and the manifest; default: now, or
    /// `SOURCE_DATE_EPOCH`.
    pub created: Option<String>,
    /// More manifest annotations (`org.cantainer.can.preset`, …). They can't replace the ones
    /// `cant pack` writes.
    pub annotations: BTreeMap<String, String>,
    /// Packages the files come from, for the SBOM (`cant build` knows them; `cant pack` asks
    /// the host's package manager instead).
    pub packages: Vec<crate::sbom::SourcePackage>,
    /// For files changed after they were fetched (stripped): can path → the upstream file's
    /// SHA-256, recorded as the file's pedigree in the SBOM.
    pub pedigree: BTreeMap<String, String>,
    /// Where programs' interpreters and libraries come from, instead of this machine: a
    /// directory laid out like Debian's merged `/usr` (`cant build` unpacks pinned packages
    /// there). A file at `<sysroot>/usr/lib/x/libc.so.6` is `/usr/lib/x/libc.so.6` in the can;
    /// a library it lacks is an error, never looked up on the host.
    pub sysroot: Option<PathBuf>,
    /// More files to pack, like `[pack] include`, but not recorded in the can's manifest: their
    /// names may differ per architecture (`cant build`'s `beside_loader` copies), and every
    /// platform of a can must have the same manifest (`cant merge`).
    pub extra: Vec<PathBuf>,
    /// The platform the can is for; default: this machine's. `cant build` makes darwin cans on
    /// Linux: a darwin can's files are upstream's own, with no closure to resolve.
    pub platform: Option<layout::Platform>,
}

/// One file of the can and where it comes from.
#[derive(Debug, Clone)]
struct Source {
    host: PathBuf,
    mode: &'static str,
}

fn rel(path: &Path) -> Result<String, Error> {
    let s = path
        .to_str()
        .ok_or_else(|| Error::Invalid(vec![format!("{}: not UTF-8", path.display())]))?;
    let r = s.trim_start_matches('/');
    if r.is_empty() || !path.is_absolute() {
        return Err(Error::Invalid(vec![format!(
            "{s}: not an absolute file path"
        )]));
    }
    Ok(r.to_string())
}

/// Every path's violations of the tree's path rules (spec §4.1), or `Ok`.
fn check_paths<'a>(paths: impl Iterator<Item = &'a String>) -> Result<(), Error> {
    let bad: Vec<String> = paths
        .filter_map(|p| tree::check_path(p, &Limits::default()).err())
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(Error::Invalid(bad))
    }
}

struct Files {
    map: BTreeMap<String, Source>,
    exclude: Vec<String>,
    notes: Vec<String>,
    stage_root: Option<PathBuf>,
    /// Canonical, if set (see [`PackOptions::sysroot`]).
    sysroot: Option<PathBuf>,
    /// The can is for macOS (Mach-O programs, no closure).
    darwin: bool,
}

impl Files {
    /// The path in the can of a file at `at` on this machine. The sysroot is checked first: it
    /// may sit inside the staging root.
    fn rel(&self, at: &Path) -> Result<String, Error> {
        if let Some(inside) = self
            .sysroot
            .as_deref()
            .and_then(|s| at.strip_prefix(s).ok())
        {
            return rel(&Path::new("/").join(inside));
        }
        match self
            .stage_root
            .as_deref()
            .and_then(|s| at.strip_prefix(s).ok())
        {
            Some(inside) => rel(&Path::new("/").join(inside)),
            None => rel(at),
        }
    }

    fn add(&mut self, at: &Path, host: &Path, mode: &'static str) -> Result<(), Error> {
        let r = self.rel(at)?;
        if self.exclude.iter().any(|p| glob::matches(p, &r)) {
            return Ok(());
        }
        let host = std::fs::canonicalize(host).map_err(crate::io(host))?;
        if let Some(existing) = self.map.get(&r) {
            if existing.host != host {
                return Err(Error::Invalid(vec![format!(
                    "{r} would come from both {} and {}",
                    existing.host.display(),
                    host.display()
                )]));
            }
            return Ok(());
        }
        self.map.insert(r, Source { host, mode });
        Ok(())
    }

    /// Where a library the resolver found goes in the can. A RUNPATH like `$ORIGIN/../lib`
    /// gives a path with `..`, which a can can't hold: its directory is resolved the way the
    /// kernel resolves it (symlinks included, so `bin/../lib` with `bin` a link is not `lib`),
    /// and must stay in the staging root or sysroot it was found in. Paths without `..` stay
    /// as found, so cans packed before pack to the same digest.
    #[cfg(target_os = "linux")]
    fn library_at(&self, found: &Path) -> Result<PathBuf, Error> {
        if !found
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Ok(found.to_path_buf());
        }
        let (Some(dir), Some(name)) = (found.parent(), found.file_name()) else {
            return Err(Error::Invalid(vec![format!(
                "{}: not a library path",
                found.display()
            )]));
        };
        let resolved = std::fs::canonicalize(dir)
            .map_err(crate::io(dir))?
            .join(name);
        for root in [self.sysroot.as_deref(), self.stage_root.as_deref()]
            .into_iter()
            .flatten()
        {
            // The root as given (what `rel` strips) and as the kernel sees it.
            let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            if !(found.starts_with(root) || found.starts_with(&canonical)) {
                continue;
            }
            return match resolved.strip_prefix(&canonical) {
                Ok(inside) => Ok(root.join(inside)),
                Err(_) => Err(Error::Invalid(vec![format!(
                    "{} resolves to {}, outside {}",
                    found.display(),
                    resolved.display(),
                    root.display()
                )])),
            };
        }
        Ok(resolved)
    }

    /// The program's or a library's closure, for the can's platform.
    fn closure(&mut self, program: &Path) -> Result<Option<(String, Vec<String>)>, Error> {
        if self.darwin {
            darwin_closure(program).map(|()| None)
        } else {
            self.linux_closure(program)
        }
    }

    /// A darwin can's program on a machine that isn't Linux: no ELF resolver here.
    #[cfg(not(target_os = "linux"))]
    fn linux_closure(&mut self, program: &Path) -> Result<Option<(String, Vec<String>)>, Error> {
        Err(Error::Invalid(vec![format!(
            "{}: Linux cans are packed on Linux",
            program.display()
        )]))
    }

    /// The program's or a library's ELF closure.
    #[cfg(target_os = "linux")]
    fn linux_closure(&mut self, elf: &Path) -> Result<Option<(String, Vec<String>)>, Error> {
        let r = match &self.sysroot {
            Some(root) => cant_launch::resolve_libraries_in(elf, root, self.stage_root.as_deref()),
            None => cant_launch::resolve_libraries(elf),
        }
        .map_err(|e| Error::Invalid(vec![e.to_string()]))?;
        if let (Some(root), Some(literal), None) =
            (&self.sysroot, &r.interpreter_literal, &r.interpreter)
        {
            return Err(Error::Invalid(vec![format!(
                "{} needs the loader {}, which isn't in {}",
                elf.display(),
                literal.display(),
                root.display()
            )]));
        }
        if !r.missing.is_empty() {
            return Err(Error::Invalid(vec![format!(
                "{} needs libraries that weren't found: {}",
                elf.display(),
                r.missing.join(", ")
            )]));
        }
        let mut dirs: Vec<String> = Vec::new();
        for (found, canonical) in &r.found {
            let found = self.library_at(found)?;
            self.add(&found, canonical, "0644")?;
            if let Some(parent) = found.parent() {
                let d = self.rel(parent)?;
                if !dirs.contains(&d) {
                    dirs.push(d);
                }
            }
        }
        match (&r.interpreter_literal, &r.interpreter) {
            (Some(literal), Some(canonical)) => {
                self.add(literal, canonical, "0755")?;
                Ok(Some((self.rel(literal)?, dirs)))
            }
            _ => Ok(None),
        }
    }

    /// Everything under `path`, following symlinks; the libraries of ELF files under one of
    /// `elf_roots` too.
    fn include(
        &mut self,
        path: &Path,
        elf_roots: &[PathBuf],
        budget: &mut usize,
    ) -> Result<(), Error> {
        let meta = std::fs::metadata(path).map_err(crate::io(path))?;
        if meta.is_dir() {
            let mut names: Vec<_> = std::fs::read_dir(path)
                .map_err(crate::io(path))?
                .filter_map(Result::ok)
                .map(|e| e.file_name())
                .collect();
            names.sort();
            for n in names {
                self.include(&path.join(n), elf_roots, budget)?;
            }
            return Ok(());
        }
        if !meta.is_file() {
            self.notes
                .push(format!("skipped {} (not a regular file)", path.display()));
            return Ok(());
        }
        if *budget == 0 {
            return Err(Error::Invalid(vec![format!(
                "more than {MAX_INCLUDED} files to include; narrow [pack] include"
            )]));
        }
        *budget -= 1;
        let executable = meta.permissions().mode() & 0o111 != 0;
        self.add(path, path, if executable { "0755" } else { "0644" })?;
        if !self.darwin && elf_roots.iter().any(|r| path.starts_with(r)) && is_elf(path) {
            // Best effort: helpers with missing libraries are noted, not fatal.
            if let Err(e) = self.closure(path) {
                self.notes.push(e.to_string());
            }
        }
        Ok(())
    }
}

/// Files below this size may go into a bundle (spec §4.3).
const BUNDLE_MAX_FILE: u64 = 64 * 1024;

/// What [`bundle_files`] wrote.
#[derive(Default)]
struct Bundled {
    /// Can path -> the file's digest, size, and where it is in its bundle.
    files: BTreeMap<String, (cant_store::Digest, u64, crate::tree::BundleRef)>,
    layers: Vec<Descriptor>,
}

/// Bundles the small files of each package (spec §4.3): files under 64 KiB that aren't ELF
/// and that a package claims (the longest prefix wins, as in the SBOM), one bundle per package,
/// in the order of their paths with the can's own directory (`opt/can/<name>/`) left out, so
/// the same package version gives the same bundle in every can. A package with one small file
/// gets no bundle.
fn bundle_files(
    writer: &layout::Writer,
    map: &BTreeMap<String, Source>,
    packages: &[sbom::SourcePackage],
    name: &str,
) -> Result<Bundled, Error> {
    let mut out = Bundled::default();
    if packages.is_empty() {
        return Ok(out);
    }
    let own = format!("opt/can/{name}/");
    let mut groups: BTreeMap<&str, Vec<(String, &String, &Source, u64)>> = BTreeMap::new();
    for (path, src) in map {
        let size = std::fs::metadata(&src.host)
            .map_err(crate::io(&src.host))?
            .len();
        if size >= BUNDLE_MAX_FILE || is_elf(&src.host) {
            continue;
        }
        let Some(p) = packages
            .iter()
            .filter(|p| *path == p.prefix || path.starts_with(&format!("{}/", p.prefix)))
            .max_by_key(|p| p.prefix.len())
        else {
            continue;
        };
        let key = path.strip_prefix(&own).unwrap_or(path).to_string();
        groups
            .entry(p.purl.as_str())
            .or_default()
            .push((key, path, src, size));
    }
    let tmp = writer.dir().join("blobs/.bundle");
    for (_, mut group) in groups {
        if group.len() < 2 {
            continue;
        }
        group.sort_by(|a, b| a.0.cmp(&b.0));
        let mut bundle = std::fs::File::create(&tmp).map_err(crate::io(&tmp))?;
        let mut placed = Vec::with_capacity(group.len());
        let mut offset = 0u64;
        for (_, path, src, _) in &group {
            let bytes = std::fs::read(&src.host).map_err(crate::io(&src.host))?;
            std::io::Write::write_all(&mut bundle, &bytes).map_err(crate::io(&tmp))?;
            let len = bytes.len() as u64;
            placed.push((
                (*path).clone(),
                cant_store::Digest::of_bytes(&bytes),
                len,
                offset,
            ));
            offset += len;
        }
        drop(bundle);
        let (desc, bundle_digest, _) = writer.put_bundle_compressed(&tmp)?;
        let _ = std::fs::remove_file(&tmp);
        for (path, d, len, at) in placed {
            out.files.insert(
                path,
                (
                    d,
                    len,
                    crate::tree::BundleRef {
                        digest: bundle_digest.to_string(),
                        offset: at,
                        length: len,
                    },
                ),
            );
        }
        out.layers.push(desc);
    }
    Ok(out)
}

/// Whether `path` (canonical) is on macOS's sealed system volume, where every program is
/// Apple's own: `/System`, `/bin`, `/sbin` and `/usr` but `/usr/local`.
#[cfg_attr(
    all(not(target_os = "macos"), not(test)),
    expect(dead_code, reason = "macOS only; tested everywhere")
)]
fn part_of_macos(path: &Path) -> bool {
    ["/System", "/bin", "/sbin", "/usr"]
        .iter()
        .any(|d| path.starts_with(d))
        && !path.starts_with("/usr/local")
}

/// A darwin can's program is its own closure: its libraries are macOS's own (the dyld shared
/// cache), as the kernel is on Linux, so there is nothing to bundle and no loader. It must be a
/// Mach-O file that runs on Apple silicon ([`macho::check_file`]).
fn darwin_closure(program: &Path) -> Result<(), Error> {
    #[cfg(target_os = "macos")]
    if part_of_macos(program) {
        return Err(Error::Invalid(vec![format!(
            "{} is part of macOS, which runs its own programs only from where they're \
             installed (launch constraints): a can of it would be killed at start. Pack a \
             program you built or installed yourself",
            program.display()
        )]));
    }
    match executable_kind(program) {
        Some(Executable::MachO) => darwin_file(program).map(|_| ()),
        Some(Executable::Elf) => Err(Error::Invalid(vec![format!(
            "{} is a Linux program, not one for macOS",
            program.display()
        )])),
        None => Err(Error::Invalid(vec![format!(
            "{}: not a Mach-O executable (a darwin can's program must be one)",
            program.display()
        )])),
    }
}

/// One file of a darwin can: an ELF file has no business there, and Mach-O code must run on
/// Apple silicon (arm64, signed).
fn darwin_file(path: &Path) -> Result<macho::Verdict, Error> {
    if is_elf(path) {
        return Err(Error::Invalid(vec![format!(
            "{} is a Linux (ELF) file in a can for macOS",
            path.display()
        )]));
    }
    macho::check_file(path).map_err(|why| Error::Invalid(vec![why]))
}

/// The kind of executable a file is, from its first bytes.
#[derive(Debug, PartialEq, Eq)]
enum Executable {
    Elf,
    /// 64-bit Mach-O, or a universal (fat) binary.
    MachO,
}

fn executable_kind(path: &Path) -> Option<Executable> {
    use std::io::Read;
    let mut magic = [0u8; 4];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .ok()?;
    magic_kind(magic)
}

fn magic_kind(magic: [u8; 4]) -> Option<Executable> {
    match magic {
        [0x7f, b'E', b'L', b'F'] => Some(Executable::Elf),
        // MH_MAGIC_64 as stored (little-endian), and FAT_MAGIC (big-endian).
        [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe] => Some(Executable::MachO),
        _ => None,
    }
}

fn is_elf(path: &Path) -> bool {
    executable_kind(path) == Some(Executable::Elf)
}

/// Packs `manifest` (version 1 or 2, with a host entrypoint) into a new layout directory.
pub fn pack(manifest: &Manifest, home: &Path, out: &Path) -> Result<Packed, Error> {
    pack_with(manifest, home, out, &PackOptions::default())
}

/// [`pack`], with a staging root, a fixed `created` time or extra annotations.
pub fn pack_with(
    manifest: &Manifest,
    home: &Path,
    out: &Path,
    opts: &PackOptions,
) -> Result<Packed, Error> {
    if manifest.entrypoint.path.starts_with("$CAN") {
        return Err(Error::Invalid(vec![format!(
            "{} is already a can's manifest (entrypoint {})",
            manifest.name, manifest.entrypoint.path
        )]));
    }
    let (program, canonical) = cant_policy::resolve_entrypoint(manifest, home, None)
        .map_err(|e| Error::Invalid(vec![e.to_string()]))?;
    let pack = manifest.pack.clone().unwrap_or_default();
    let platform = opts.platform.clone().unwrap_or_else(layout::this_platform);
    let darwin = platform.os == "darwin";
    let mut files = Files {
        map: BTreeMap::new(),
        exclude: pack.exclude.clone(),
        notes: Vec::new(),
        stage_root: opts.stage_root.clone(),
        sysroot: match &opts.sysroot {
            Some(s) => Some(std::fs::canonicalize(s).map_err(crate::io(s))?),
            None => None,
        },
        darwin,
    };
    files.add(&program, &canonical, "0755")?;
    let program_rel = files.rel(&program)?;
    let launch = files.closure(&canonical)?;
    let mut budget = MAX_INCLUDED;
    // An ELF root may be an included path, inside one (a binary's `include` within its app
    // directory), or outside them all.
    let elf_roots: Vec<PathBuf> = pack.elf_roots.iter().map(PathBuf::from).collect();
    for raw in &pack.include {
        files.include(Path::new(raw), &elf_roots, &mut budget)?;
    }
    for extra in &opts.extra {
        files.include(extra, &elf_roots, &mut budget)?;
    }
    for root in &elf_roots {
        if !pack.include.iter().any(|i| root.starts_with(i)) {
            files.include(root, &elf_roots, &mut budget)?;
        }
    }

    // A darwin can holds no Linux files, and all its code runs on Apple silicon.
    if darwin {
        for src in files.map.values() {
            darwin_file(&src.host)?;
        }
    }

    // Every path the tree will hold is checked before anything is compressed, so a bad one
    // fails at once and not after minutes of xz. `tree.validate` below checks the rest.
    check_paths(
        files.map.keys().chain(
            launch
                .iter()
                .flat_map(|(loader, dirs)| dirs.iter().chain([loader])),
        ),
    )?;

    // The tree: directories for every parent, then the files.
    let writer = layout::Writer::create(out)?;
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    let mut layers: BTreeMap<String, Descriptor> = BTreeMap::new();
    let mut shipped: Vec<(String, PathBuf, String)> = Vec::new();
    let mut bytes = 0u64;
    // Small files of one package go into one bundle (spec §4.3): far fewer blobs to push and
    // pull. Only for `cant build`, which knows the packages.
    let bundled = bundle_files(&writer, &files.map, &opts.packages, &manifest.name)?;
    for (path, src) in &files.map {
        let mut parent = path.as_str();
        while let Some((p, _)) = parent.rsplit_once('/') {
            entries.entry(p.to_string()).or_insert_with(|| Entry {
                path: p.to_string(),
                kind: Kind::Dir,
                mode: Some("0755".into()),
                size: None,
                digest: None,
                target: None,
                bundle: None,
            });
            parent = p;
        }
        // The tree and the SBOM name the file itself; the layer may be its gzip (spec §2.2), or
        // a bundle holding it.
        let (file_digest, size, bundle) = match bundled.files.get(path) {
            Some((d, size, b)) => (*d, *size, Some(b.clone())),
            None => {
                let (desc, d, size) = writer.put_file_compressed(&src.host)?;
                layers.entry(desc.digest.clone()).or_insert(desc);
                (d, size, None)
            }
        };
        bytes += size;
        shipped.push((path.clone(), src.host.clone(), file_digest.to_string()));
        entries.insert(
            path.clone(),
            Entry {
                path: path.clone(),
                kind: Kind::File,
                mode: Some(src.mode.into()),
                size: Some(size),
                digest: Some(file_digest.to_string()),
                target: None,
                bundle,
            },
        );
    }
    for desc in bundled.layers {
        layers.entry(desc.digest.clone()).or_insert(desc);
    }
    let stored: u64 = layers.values().map(|l| l.size).sum();
    let (loader, library_path) = match launch {
        Some((loader, dirs)) => (Some(loader), dirs),
        None => (None, Vec::new()),
    };
    let tree = Tree {
        version: 1,
        entries: entries.into_values().collect(),
        entrypoint: Entrypoint {
            path: program_rel.clone(),
            loader,
            library_path,
        },
    };
    tree.validate(&Limits::default()).map_err(Error::Invalid)?;

    // The can's manifest: version 2, entrypoint inside the can.
    let mut can_manifest = manifest.clone();
    can_manifest.manifest_version = CAN_MANIFEST_VERSION;
    can_manifest.entrypoint.path = format!("$CAN/{program_rel}");
    // `[pack]` records how the can was made; a staging directory is this machine's business
    // (and differs on every build), so its paths are recorded as the can's own.
    if let (Some(stage), Some(p)) = (&opts.stage_root, can_manifest.pack.as_mut()) {
        for raw in p.include.iter_mut().chain(p.elf_roots.iter_mut()) {
            if let Ok(inside) = Path::new(raw.as_str()).strip_prefix(stage) {
                *raw = Path::new("/").join(inside).to_string_lossy().into_owned();
            }
        }
    }
    let config_text =
        toml::to_string(&can_manifest).map_err(|e| Error::Invalid(vec![e.to_string()]))?;
    Manifest::from_toml_str(&config_text).map_err(|e| Error::Invalid(vec![e.to_string()]))?;
    // `$CAN` paths in fs.ro/exec/entrypoint.args must exist in the can, or they'd silently
    // grant (or run) nothing.
    let in_tree = |raw: &str| {
        let rest = raw.trim_start_matches("$CAN").trim_start_matches('/');
        rest.is_empty() || tree.entries.iter().any(|e| e.path == rest)
    };
    for raw in can_manifest
        .capabilities
        .fs
        .ro
        .iter()
        .chain(&can_manifest.capabilities.exec)
        .chain(&can_manifest.entrypoint.args)
    {
        if matches!(PathSpec::parse(raw, true), Ok(PathSpec::Can(_))) && !in_tree(raw) {
            files
                .notes
                .push(format!("{raw} is not in the can; add it to [pack] include"));
        }
    }

    let created = opts.created.clone().unwrap_or_else(timestamp);
    let shipped_refs: Vec<sbom::Shipped<'_>> = shipped
        .iter()
        .map(|(p, h, d)| sbom::Shipped {
            path: p,
            host: h,
            digest: d,
        })
        .collect();
    let sbom = sbom::build_for(
        &platform,
        &manifest.name,
        &manifest.version,
        &shipped_refs,
        &created,
        &opts.packages,
        &opts.pedigree,
    );

    let tree_desc = writer.put_json(tree::MEDIA_TYPE, &tree)?;
    let sbom_desc = writer.put_json(SBOM_MEDIA_TYPE, &sbom)?;
    let config_desc = writer.put_bytes(CONFIG_MEDIA_TYPE, config_text.as_bytes())?;
    let mut all_layers = vec![tree_desc, sbom_desc];
    all_layers.extend(layers.into_values());
    let mut annotations = BTreeMap::new();
    annotations.insert(FORMAT_ANNOTATION.to_string(), layout::FORMAT.to_string());
    annotations.insert(
        "org.opencontainers.image.title".into(),
        manifest.name.clone(),
    );
    annotations.insert(
        "org.opencontainers.image.version".into(),
        manifest.version.clone(),
    );
    annotations.insert("org.opencontainers.image.created".into(), created);
    for (k, v) in &opts.annotations {
        if annotations.contains_key(k) {
            return Err(Error::Invalid(vec![format!(
                "annotation {k} is written by cant pack itself"
            )]));
        }
        annotations.insert(k.clone(), v.clone());
    }
    let image = ImageManifest {
        schema_version: 2,
        media_type: MANIFEST_MEDIA_TYPE.into(),
        artifact_type: Some(ARTIFACT_TYPE.into()),
        config: config_desc,
        layers: all_layers,
        annotations,
    };
    let mut manifest_desc = writer.put_json(MANIFEST_MEDIA_TYPE, &image)?;
    manifest_desc.platform = Some(platform);
    manifest_desc.artifact_type = Some(ARTIFACT_TYPE.into());
    let manifest_digest = manifest_desc.digest.clone();
    let index = ImageIndex {
        schema_version: 2,
        media_type: INDEX_MEDIA_TYPE.into(),
        artifact_type: Some(ARTIFACT_TYPE.into()),
        manifests: vec![manifest_desc],
        annotations: BTreeMap::new(),
    };
    let mut index_desc = writer.put_json(INDEX_MEDIA_TYPE, &index)?;
    index_desc.artifact_type = Some(ARTIFACT_TYPE.into());
    index_desc.annotations.insert(
        REF_ANNOTATION.into(),
        format!("{}:{}", manifest.name, manifest.version),
    );
    writer.finish(index_desc)?;

    Ok(Packed {
        dir: out.to_path_buf(),
        files: files.map.len(),
        bytes,
        stored,
        manifest_digest,
        notes: files.notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_are_known_by_their_first_bytes() {
        assert_eq!(magic_kind(*b"\x7fELF"), Some(Executable::Elf));
        assert_eq!(
            magic_kind([0xcf, 0xfa, 0xed, 0xfe]),
            Some(Executable::MachO)
        );
        assert_eq!(
            magic_kind([0xca, 0xfe, 0xba, 0xbe]),
            Some(Executable::MachO)
        );
        assert_eq!(magic_kind(*b"#!/b"), None);
        assert_eq!(executable_kind(Path::new("/nonexistent")), None);
    }

    #[test]
    fn a_darwin_cans_program_must_be_a_mach_o_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let elf = dir.path().join("linux-tool");
        std::fs::write(&elf, b"\x7fELF and the rest").expect("write");
        let script = dir.path().join("script");
        std::fs::write(&script, b"#!/bin/sh\necho hi\n").expect("write");
        for (program, why) in [
            (&elf, "is a Linux program, not one for macOS"),
            (
                &script,
                "not a Mach-O executable (a darwin can's program must be one)",
            ),
        ] {
            match darwin_closure(program) {
                Err(Error::Invalid(v)) => assert!(v[0].contains(why), "{v:?}"),
                other => panic!("expected {why}, got {other:?}"),
            }
        }
    }

    #[test]
    fn programs_on_the_macos_system_volume_are_apples() {
        for p in [
            "/usr/bin/grep",
            "/bin/cat",
            "/sbin/ping",
            "/System/Library/x",
        ] {
            assert!(part_of_macos(Path::new(p)), "{p}");
        }
        for p in [
            "/usr/local/bin/x",
            "/opt/homebrew/bin/rg",
            "/Users/me/bin/tool",
        ] {
            assert!(!part_of_macos(Path::new(p)), "{p}");
        }
    }

    #[cfg(target_os = "linux")]
    fn files(stage_root: Option<PathBuf>, sysroot: Option<PathBuf>) -> Files {
        Files {
            map: BTreeMap::new(),
            exclude: Vec::new(),
            notes: Vec::new(),
            stage_root,
            sysroot,
            darwin: false,
        }
    }

    #[cfg(target_os = "linux")]
    fn mkdir(p: &Path) {
        std::fs::create_dir_all(p).expect("mkdir");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn libraries_found_through_dot_dot_land_where_the_kernel_finds_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tmp = std::fs::canonicalize(dir.path()).expect("canonical");
        let stage = tmp.join("stage");
        mkdir(&stage.join("opt/x/bin"));
        mkdir(&stage.join("opt/x/lib"));
        let f = files(Some(stage.clone()), None);

        // Without `..`, a path stays as found (even one that doesn't exist).
        let plain = Path::new("/lib/nowhere/libc.so.6");
        assert_eq!(f.library_at(plain).expect("plain"), plain);

        // `$ORIGIN/../lib`: the file name (maybe a soname link) is kept.
        assert_eq!(
            f.library_at(&stage.join("opt/x/bin/../lib/libz.so.1"))
                .expect("resolves"),
            stage.join("opt/x/lib/libz.so.1")
        );

        // With `bin` a symlink, `bin/..` is the link target's parent, as for the kernel.
        mkdir(&stage.join("opt/y/real/bin"));
        mkdir(&stage.join("opt/y/real/lib"));
        std::os::unix::fs::symlink("real/bin", stage.join("opt/y/bin")).expect("symlink");
        assert_eq!(
            f.library_at(&stage.join("opt/y/bin/../lib/liby.so"))
                .expect("resolves"),
            stage.join("opt/y/real/lib/liby.so")
        );

        // A `..` that climbs out of the staging root is refused, naming the library.
        mkdir(&tmp.join("outside/lib"));
        let e = f
            .library_at(&stage.join("opt/../../outside/lib/libout.so"))
            .expect_err("outside")
            .to_string();
        assert!(e.contains("libout.so") && e.contains("outside"), "{e}");

        // A directory that doesn't exist, and a path that names no file.
        assert!(matches!(
            f.library_at(&stage.join("opt/x/gone/../lib/l.so")),
            Err(Error::Io { .. })
        ));
        let e = f.library_at(Path::new("/a/..")).expect_err("no file name");
        assert!(e.to_string().contains("not a library path"), "{e}");

        // Without roots (a plain `cant pack`), the host path is resolved.
        assert_eq!(
            files(None, None)
                .library_at(&stage.join("opt/x/bin/../lib/l.so"))
                .expect("host"),
            stage.join("opt/x/lib/l.so")
        );

        // A staging root given through a symlink keeps that spelling, which `rel` strips.
        let link = tmp.join("stage-link");
        std::os::unix::fs::symlink(&stage, &link).expect("symlink");
        assert_eq!(
            files(Some(link.clone()), None)
                .library_at(&link.join("opt/x/bin/../lib/l.so"))
                .expect("via link"),
            link.join("opt/x/lib/l.so")
        );

        // A sysroot is checked the same way, before the staging root.
        let sysroot = tmp.join("sysroot");
        mkdir(&sysroot.join("usr/lib/x"));
        let f = files(Some(stage.clone()), Some(sysroot.clone()));
        assert_eq!(
            f.library_at(&sysroot.join("usr/lib/x/../libs.so"))
                .expect("in sysroot"),
            sysroot.join("usr/lib/libs.so")
        );
        assert!(f.library_at(&sysroot.join("../outside/lib/l.so")).is_err());
        // A staged library, with a sysroot set too: the staging root applies.
        assert_eq!(
            f.library_at(&stage.join("opt/x/bin/../lib/l.so"))
                .expect("staged"),
            stage.join("opt/x/lib/l.so")
        );
    }

    #[test]
    fn bad_paths_are_refused_all_together() {
        let ok = ["usr/bin/x".to_string(), "lib/l.so".to_string()];
        assert!(check_paths(ok.iter()).is_ok());
        let bad = [
            "usr/../etc/passwd".to_string(),
            "ok/file".to_string(),
            "/abs".to_string(),
        ];
        let Err(Error::Invalid(msgs)) = check_paths(bad.iter()) else {
            panic!("refused");
        };
        assert_eq!(msgs.len(), 2, "{msgs:?}");
    }
}
