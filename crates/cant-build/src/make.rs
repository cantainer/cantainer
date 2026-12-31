//! Locking and building (Linux): downloads, staging, stripping, packing.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::canfile::{self, LockState, Options, Recipe, Runtime, Source};
use super::{allow_file_urls, archive, binary, debian, gomod, node, python, read};

pub use super::canfile::is_license_name;

/// What the caller gives the builder: the `cant` that runs npm, pip and `strip` sandboxed
/// (the CLI passes itself), and where download retries are reported (the CLI prints them).
#[derive(Debug, Clone)]
pub struct Context {
    pub cant: PathBuf,
    pub report: fn(cant_registry::Event),
}

/// Where downloads are cached and builds are staged, and the caller's [`Context`].
pub struct Env {
    pub cache: PathBuf,
    pub ctx: Context,
}

impl Env {
    /// `$XDG_CACHE_HOME/cantainer/build`, or `~/.cache/cantainer/build`.
    pub fn new(home: &Path, ctx: &Context) -> Self {
        Env::with(home, std::env::var_os("XDG_CACHE_HOME"), ctx)
    }

    /// The cache for `home` and a value of `XDG_CACHE_HOME`, which counts only when absolute.
    fn with(home: &Path, xdg_cache_home: Option<std::ffi::OsString>, ctx: &Context) -> Self {
        let base = xdg_cache_home
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".cache"));
        Env {
            cache: base.join("cantainer/build"),
            ctx: ctx.clone(),
        }
    }

    pub fn fetch(
        &self,
        url: &str,
        expect: &cant_registry::fetch::Expect,
    ) -> Result<cant_registry::fetch::Fetched, String> {
        self.fetch_with(
            url,
            expect,
            cant_registry::fetch::Options::default().max_bytes,
        )
    }

    /// [`Env::fetch`] for a resource: its hash is known before the download, so files up to
    /// [`MAX_RESOURCE`] are accepted (2 GiB otherwise).
    pub fn fetch_resource(
        &self,
        url: &str,
        sha256: &str,
    ) -> Result<cant_registry::fetch::Fetched, String> {
        let expect = cant_registry::fetch::Expect::Sha256(sha256.to_string());
        self.fetch_with(url, &expect, MAX_RESOURCE)
    }

    fn fetch_with(
        &self,
        url: &str,
        expect: &cant_registry::fetch::Expect,
        max_bytes: u64,
    ) -> Result<cant_registry::fetch::Fetched, String> {
        let opts = cant_registry::fetch::Options {
            allow_file_urls: allow_file_urls(),
            max_bytes,
        };
        cant_registry::fetch::fetch_reporting(
            url,
            expect,
            &self.cache.join("downloads"),
            opts,
            &self.ctx.report,
        )
        .map_err(|e| e.to_string())
    }
}

/// Largest resource file `cant build` downloads (`build.resources`).
pub const MAX_RESOURCE: u64 = 64 << 30;

/// A build's staging root, removed when dropped. `app` is where the can's own files go:
/// `<root>/opt/can/<name>`, which is `/opt/can/<name>` in the can.
pub struct Staged {
    pub root: PathBuf,
    pub app: PathBuf,
    pub notes: RefCell<Vec<String>>,
    /// The `cant` that [`run_in_cant`] runs (the caller's [`Context`]).
    pub cant: PathBuf,
}

impl Staged {
    pub fn new(env: &Env, name: &str) -> Result<Self, String> {
        let dir = env.cache.join("stage");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = dir.join(format!("{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        // Canonical, so the packer recognizes every path under it.
        let root = std::fs::canonicalize(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        let app = root.join(canfile::stage_dir(name).trim_start_matches('/'));
        std::fs::create_dir_all(&app).map_err(|e| format!("{}: {e}", app.display()))?;
        Ok(Staged {
            root,
            app,
            notes: RefCell::new(Vec::new()),
            cant: env.ctx.cant.clone(),
        })
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The ELF machine numbers of the architectures cans are built for.
fn elf_machine(arch: &str) -> Option<u16> {
    match arch {
        "amd64" => Some(62),
        "arm64" => Some(183),
        _ => None,
    }
}

/// What an ELF file is, from its header: (machine, type, has an interpreter).
pub(crate) fn elf_header(path: &Path) -> Option<(u16, u16)> {
    use std::io::Read;
    let mut h = [0u8; 20];
    std::fs::File::open(path).ok()?.read_exact(&mut h).ok()?;
    // 64-bit little-endian ELF only (amd64 and arm64).
    if &h[..4] != b"\x7fELF" || h[4] != 2 || h[5] != 1 {
        return None;
    }
    Some((
        u16::from_le_bytes([h[18], h[19]]),
        u16::from_le_bytes([h[16], h[17]]),
    ))
}

/// Checks that `path` is a 64-bit ELF executable for `arch`.
pub fn check_elf(path: &Path, arch: &str) -> Result<(), String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some((machine, _)) = elf_header(path) else {
        return Err(format!("`{name}` is not a 64-bit Linux executable (ELF)"));
    };
    if Some(machine) != elf_machine(arch) {
        return Err(format!(
            "`{name}` is not built for {arch} (ELF machine {machine})"
        ));
    }
    Ok(())
}

/// Checks that `path` is a program for lock key `key`: a 64-bit ELF executable for a Linux
/// architecture, or for [`canfile::DARWIN`] a Mach-O that runs on Apple silicon (arm64 code,
/// signed: `cant build` never re-signs).
pub fn check_program(path: &Path, key: &str) -> Result<(), String> {
    if !canfile::is_darwin(key) {
        return check_elf(path, key);
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    match cant_pack::macho::check_file(path) {
        Ok(cant_pack::macho::Verdict::Runs) => Ok(()),
        Ok(_) => Err(format!(
            "`{name}` is not a macOS program (an arm64 Mach-O executable)"
        )),
        Err(why) => Err(why),
    }
}

/// Runs a tool through `cant` itself, under a manifest written for it (`body` is everything
/// after the name and version), from `cwd`. The tool gets what the manifest grants, nothing
/// more: this is how `cant build` runs `strip` and npm.
pub fn run_in_cant(
    staged: &Staged,
    name: &str,
    body: &str,
    args: &[impl AsRef<std::ffi::OsStr>],
    cwd: &Path,
) -> Result<std::process::Output, String> {
    let manifest = staged.root.join(format!("{name}.toml"));
    let text = format!("manifest_version = 1\nname = \"{name}\"\nversion = \"1\"\n{body}");
    std::fs::write(&manifest, text).map_err(|e| format!("{}: {e}", manifest.display()))?;
    std::process::Command::new(&staged.cant)
        .arg("run")
        .arg(&manifest)
        .args(args)
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("running {name}: {e}"))
}

/// Whether an ELF file has a symbol table (`SHT_SYMTAB`), i.e. isn't stripped yet. Upstream
/// binaries that are already stripped (Go releases built with `-s -w`, python-build-standalone's
/// `install_only_stripped`) keep their exact bytes: `strip` would still rewrite a few headers.
/// A file whose section headers can't be read counts as unstripped, so it is stripped.
fn has_symtab(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return true;
    };
    let mut h = [0u8; 64];
    if f.read_exact(&mut h).is_err() {
        return true;
    }
    let shoff = u64::from_le_bytes(h[40..48].try_into().unwrap_or_default());
    let shentsize = u64::from(u16::from_le_bytes([h[58], h[59]]));
    let shnum = u16::from_le_bytes([h[60], h[61]]);
    // No section headers at all, or more than fit in e_shnum (extended numbering): unknown.
    if shoff == 0 || shnum == 0 {
        return true;
    }
    (0..u64::from(shnum)).any(|i| {
        let mut t = [0u8; 4];
        f.seek(SeekFrom::Start(shoff + i * shentsize + 4)).is_err()
            || f.read_exact(&mut t).is_err()
            || u32::from_le_bytes(t) == 2 // SHT_SYMTAB
    })
}

/// Whether an ELF file asks for a program interpreter (`PT_INTERP`): executables do, shared
/// libraries and Node's native addons (`*.node`) don't.
fn has_interpreter(path: &Path) -> bool {
    interpreter(path).is_some()
}

/// The program interpreter an ELF file names (`PT_INTERP`): `/lib/ld-linux-aarch64.so.1`, the
/// loader's path in the can too. `None` for anything else, or what can't be read.
fn interpreter(path: &Path) -> Option<PathBuf> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::ffi::OsStrExt as _;
    let mut f = std::fs::File::open(path).ok()?;
    let mut h = [0u8; 64];
    f.read_exact(&mut h).ok()?;
    let u64_at =
        |b: &[u8], i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or_default());
    let phoff = u64_at(&h, 32);
    let phentsize = u64::from(u16::from_le_bytes([h[54], h[55]]));
    let phnum = u16::from_le_bytes([h[56], h[57]]);
    (0..u64::from(phnum)).find_map(|i| {
        let mut p = [0u8; 56];
        f.seek(SeekFrom::Start(phoff + i * phentsize)).ok()?;
        f.read_exact(&mut p).ok()?;
        // PT_INTERP, then its string (p_offset, p_filesz), NUL-terminated, at most a page.
        (u32::from_le_bytes([p[0], p[1], p[2], p[3]]) == 3).then_some(())?;
        let mut s = vec![0u8; usize::try_from(u64_at(&p, 32)).ok()?.min(4096)];
        f.seek(SeekFrom::Start(u64_at(&p, 8))).ok()?;
        f.read_exact(&mut s).ok()?;
        let s = s.split(|b| *b == 0).next().unwrap_or_default();
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(s)))
    })
}

/// Strips every ELF file under `staged.app` that still has its symbols with the pinned `strip` (binutils from the lock's
/// Debian snapshot, unpacked at `tools`), started through the snapshot's own loader so no
/// host library is involved, inside a cant: it may read `tools` and the staged app, write a
/// scratch directory beside the stage (each stripped copy, `-o`, which this process then moves
/// over the original), and nothing else; no network. It never writes the app itself: a
/// `node_modules` there is mounted read-only for a cant that may write around it (native
/// add-ons, cant-launch's readonly.rs). Executables lose all symbols (`--strip-all`); shared objects,
/// which other code links against, keep what linking needs (`--strip-unneeded`). Files whose
/// path in the can matches one of `exclude` (`[build] exclude`) aren't packed, so they're left
/// alone: they may be programs for another architecture, which this `strip` can't read.
fn strip(
    staged: &Staged,
    tools: &Path,
    arch: &str,
    keep: &[String],
    exclude: &[String],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let (_, exe) = debian::strip_tool(arch)?;
    let exe = tools.join(exe);
    let r = cant_launch::resolve_libraries_in(&exe, tools, None).map_err(|e| e.to_string())?;
    let loader = match (&r.interpreter, r.missing.is_empty()) {
        (Some(l), true) => l.clone(),
        _ => {
            return Err(format!(
                "the pinned strip is incomplete (missing {}); remake the lock",
                r.missing.join(", ")
            ));
        }
    };
    let mut lib_dirs: Vec<String> = Vec::new();
    for (found, _) in &r.found {
        if let Some(d) = found.parent().map(|d| d.to_string_lossy().into_owned())
            && !lib_dirs.contains(&d)
        {
            lib_dirs.push(d);
        }
    }
    let scratch = Scratch::new(&staged.root)?;
    let body = format!(
        "description = \"strip, for cant build\"\n[entrypoint]\npath = {}\n\
         [capabilities]\nfs.ro = [{}, {}]\nfs.rw = [{}]\n",
        toml_string(&loader.to_string_lossy()),
        toml_string(&tools.to_string_lossy()),
        toml_string(&staged.app.to_string_lossy()),
        toml_string(&scratch.0.to_string_lossy())
    );
    let stripped = scratch.0.join("stripped");
    let lib_path = lib_dirs.join(":");
    // The upstream digest of every file stripped, by its path in the can, for the SBOM.
    let mut pedigree = std::collections::BTreeMap::new();
    for rel in archive::walk(&staged.app)? {
        // Resources are pinned files, kept byte for byte.
        if keep.iter().any(|k| Path::new(k) == rel.as_path()) {
            continue;
        }
        let file = staged.app.join(&rel);
        let in_can = file
            .strip_prefix(&staged.root)
            .unwrap_or(&file)
            .to_string_lossy()
            .into_owned();
        if excluded(exclude, &in_can) {
            continue;
        }
        let Some((_, kind)) = elf_header(&file) else {
            continue;
        };
        if !has_symtab(&file) {
            continue;
        }
        let upstream =
            cant_store::Digest::of_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        // ET_EXEC = 2 is an executable; ET_DYN = 3 is one too (PIE) only with an interpreter.
        let library = kind == 3 && !has_interpreter(&file);
        let flag = if library {
            "--strip-unneeded"
        } else {
            "--strip-all"
        };
        let args: [&std::ffi::OsStr; 7] = [
            "--library-path".as_ref(),
            lib_path.as_ref(),
            exe.as_os_str(),
            flag.as_ref(),
            "-o".as_ref(),
            stripped.as_os_str(),
            file.as_os_str(),
        ];
        let out = run_in_cant(staged, "strip", &body, &args, &staged.root)?;
        if !out.status.success() {
            return Err(strip_failed(&rel, &String::from_utf8_lossy(&out.stderr)));
        }
        replace_keeping_mode(&stripped, &file)?;
        pedigree.insert(in_can, upstream.hex().to_string());
    }
    Ok(pedigree)
}

/// A scratch directory beside the stage (`<stage>.strip`, on its file system, so a rename moves
/// a file out of it), removed with its contents when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(stage: &Path) -> Result<Self, String> {
        let mut name = stage.as_os_str().to_os_string();
        name.push(".strip");
        let dir = PathBuf::from(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Moves `new` over `file`, which keeps its own permission bits (the stripped copy's are
/// whatever `strip` gave it).
fn replace_keeping_mode(new: &Path, file: &Path) -> Result<(), String> {
    let mode = std::fs::metadata(file)
        .map_err(|e| format!("{}: {e}", file.display()))?
        .permissions();
    std::fs::set_permissions(new, mode)
        .and_then(|()| std::fs::rename(new, file))
        .map_err(|e| format!("{}: {e}", file.display()))
}

/// `[build] beside_loader`: copies of the staged files the patterns match, in the directory
/// of the program's loader in the can (`lib/` for `/lib/ld-linux-aarch64.so.1`). Where the
/// program can't start itself, it runs through that loader, so `/proc/self/exe` is the loader:
/// a program that loads plugins from its own directory (ggml's CPU variants) finds these.
/// Returns each copy's path in the can with its original's. Refused: a static program (no
/// loader), a pattern that matches nothing in this architecture's files, and a name the
/// loader's directory already has: the loader, or another match. (The can's system libraries
/// are under `usr/`, never beside the loader.)
fn place_beside_loader(
    r: &Recipe,
    staged: &Staged,
    program: &Path,
    arch: &str,
) -> Result<Vec<(String, String)>, String> {
    let patterns = &r.canfile.build.beside_loader;
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    let Some(loader) = interpreter(program) else {
        return Err(format!(
            "build.beside_loader: {} is static, so there is no loader to put files beside",
            r.canfile.build.run
        ));
    };
    let dir = loader
        .parent()
        .map(|d| d.to_string_lossy().trim_start_matches('/').to_string())
        .unwrap_or_default();
    let app = staged
        .app
        .strip_prefix(&staged.root)
        .unwrap_or(&staged.app)
        .to_path_buf();
    let files = archive::walk(&staged.app)?;
    let mut copies: Vec<(String, String)> = Vec::new();
    for pattern in patterns {
        let matched: Vec<&PathBuf> = files
            .iter()
            .filter(|f| cant_pack::glob::matches(pattern, &f.to_string_lossy()))
            .collect();
        if matched.is_empty() {
            return Err(format!(
                "build.beside_loader `{pattern}` matches nothing in the {arch} files"
            ));
        }
        for rel in matched {
            let original = app.join(rel).to_string_lossy().into_owned();
            if copies.iter().any(|(_, o)| *o == original) {
                continue; // matched by two patterns
            }
            let name = rel
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            let copy = format!("{dir}/{name}");
            let clash = if loader
                .file_name()
                .is_some_and(|l| l.to_string_lossy() == name)
            {
                Some("the loader".to_string())
            } else {
                copies
                    .iter()
                    .find(|(c, _)| *c == copy)
                    .map(|(_, o)| format!("{o}'s copy too"))
            };
            if let Some(what) = clash {
                return Err(format!(
                    "build.beside_loader: {original} would be /{copy}, which is {what}"
                ));
            }
            let to = staged.root.join(&copy);
            std::fs::create_dir_all(to.parent().expect("parent"))
                .and_then(|()| std::fs::copy(staged.app.join(rel), &to))
                .map_err(|e| format!("{}: {e}", to.display()))?;
            copies.push((copy, original));
        }
    }
    Ok(copies)
}

/// Checks that `url`'s file is listed in a `sha256sum`-style checksum file with `sha256`.
pub fn check_listed(sums: &str, url: &str, sha256: &str) -> Result<(), String> {
    let file = url.rsplit('/').next().unwrap_or(url);
    let listed = sums.lines().find_map(|l| {
        let mut parts = l.split_whitespace();
        let (hash, name) = (parts.next()?, parts.next()?);
        (name.trim_start_matches('*') == file).then(|| hash.to_ascii_lowercase())
    });
    match listed {
        Some(h) if h == sha256 => Ok(()),
        Some(h) => Err(format!(
            "upstream lists {file} with SHA-256 {h}, but the download is {sha256}"
        )),
        None => Err(format!("{file} isn't listed")),
    }
}

/// Whether `[build] exclude` drops the file at `in_can` (its path in the can) from the can.
pub(crate) fn excluded(exclude: &[String], in_can: &str) -> bool {
    exclude.iter().any(|p| cant_pack::glob::matches(p, in_can))
}

/// What to say when `strip` failed, from what `cant run` printed.
fn strip_failed(rel: &Path, stderr: &str) -> String {
    if stderr.contains("strip") && stderr.contains("not found") {
        "`strip` (binutils) is needed to build cans; install binutils".into()
    } else {
        format!("strip {}: {}", rel.display(), stderr.trim())
    }
}

/// A TOML basic string.
fn toml_string(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

/// `cant build --lock`: resolves and downloads the Canfile's sources, pins them, and rewrites
/// the part of the file below the marker. Returns what was pinned, for the user.
pub fn lock(path: &Path, home: &Path, ctx: &Context) -> Result<String, String> {
    let r = read(path)?;
    let env = Env::new(home, ctx);
    let mut lock = match (&r.runtime, &r.source) {
        (Runtime::Binary, Source::Url { .. }) => binary::lock(&r, &env)?,
        (Runtime::Node { version }, Source::Npm { package, .. }) => {
            let arch = tools_key();
            node::lock(&r, package, version, &arch, &env)?
        }
        (Runtime::Python { version: py, build }, Source::Pypi { package, version }) => {
            python::lock(&r, package, version, py, build, &env)?
        }
        _ => return Err("this Canfile's runtime and source don't go together".into()),
    };
    lock.inputs = canfile::inputs(&r.canfile, &r.runtime, &r.source);
    let mut notes = Vec::new();
    lock_system(&r, &mut lock, &env, &mut notes)?;
    if let Some(url) = &r.canfile.build.license {
        let got = env.fetch(url, &cant_registry::fetch::Expect::Anything)?;
        lock.license = Some(canfile::Pinned {
            url: url.clone(),
            sha256: got.sha256,
        });
    }
    if let Some(template) = &r.canfile.build.source_url {
        let url = template.replace("{version}", &r.canfile.version);
        let got = env.fetch(&url, &cant_registry::fetch::Expect::Anything)?;
        lock.program_source = Some(canfile::Pinned {
            url,
            sha256: got.sha256,
        });
    }
    lock.resources = lock_resources(&r.canfile.build.resources, &env)?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let new = canfile::with_lock(&text, &lock).map_err(|e| e.join("; "))?;
    // What gets written must read back as an up-to-date Canfile.
    let check = canfile::parse(
        &new,
        Options {
            allow_file_urls: allow_file_urls(),
        },
    )
    .map_err(|e| format!("the new lock doesn't read back: {}", e.join("; ")))?;
    if check.lock_state != LockState::UpToDate {
        return Err("the new lock doesn't match the Canfile (a bug in cant build)".into());
    }
    let tmp = path.with_extension("lock-tmp");
    std::fs::write(&tmp, &new).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut pinned: Vec<String> = lock
        .source
        .keys()
        .map(|a| format!("source for {a}"))
        .collect();
    pinned.extend(lock.runtime.keys().map(|a| format!("runtime for {a}")));
    if !lock.npm.is_empty() {
        pinned.push(format!("{} npm packages", lock.npm.len()));
    }
    for (a, wheels) in &lock.pypi {
        pinned.push(format!("{} wheels for {a}", wheels.len()));
    }
    if lock.license.is_some() {
        pinned.push("license".into());
    }
    if lock.program_source.is_some() {
        pinned.push("the program's source".into());
    }
    if !lock.resources.is_empty() {
        let bytes: u64 = lock.resources.values().map(|p| p.size).sum();
        pinned.push(format!(
            "{} resource{} ({})",
            lock.resources.len(),
            if lock.resources.len() == 1 { "" } else { "s" },
            super::fmt::size(bytes)
        ));
    }
    for (a, libs) in &lock.libs {
        pinned.push(format!(
            "{} Debian packages of system libraries for {a}",
            libs.len()
        ));
    }
    if !lock.tools.is_empty() {
        pinned.push("strip (binutils) for each".into());
    }
    if !lock.sources.is_empty() {
        pinned.push(format!(
            "where the sources of {} Debian source packages are",
            lock.sources.len()
        ));
    }
    for (a, parts) in &lock.bundled {
        pinned.push(format!(
            "{} sources the runtime was built from for {a}",
            parts.len()
        ));
    }
    for (a, modules) in &lock.gomod {
        pinned.push(format!(
            "{} Go modules in the program for {a}",
            modules.len()
        ));
    }
    let mut said = pinned.join(", ");
    notes.sort();
    notes.dedup();
    for note in notes {
        said.push_str(&format!("\nnote: {note}"));
    }
    Ok(said)
}

/// Pins the system libraries of each architecture's program and the `strip` builds run, as
/// Debian packages of the Canfile's base (docs/reference/canfile.md §4.4).
fn lock_system(
    r: &Recipe,
    lock: &mut canfile::Lock,
    env: &Env,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    let base = canfile::Base::parse(&lock.inputs.base)?;
    let scratch = Staged::new(env, &r.canfile.name)?;
    let archs: Vec<String> = match r.runtime {
        Runtime::Node { .. } | Runtime::Python { .. } => lock.runtime.keys().cloned().collect(),
        Runtime::Binary => lock.source.keys().cloned().collect(),
    };
    let mut go_licenses = BTreeMap::new();
    for a in &archs {
        let dest = scratch
            .root
            .join(format!("program-{}", a.replace('/', "-")));
        if canfile::is_darwin(a) {
            // No system libraries to pin (macOS's own) and nothing to strip: the program is
            // checked, and a Go program's modules recorded.
            if !matches!(r.runtime, Runtime::Python { .. }) {
                let program = program_for_lock(r, lock, a, env, &dest)?;
                check_program(&program, a)?;
                go_modules(r, lock, a, &program, env, &mut go_licenses)?;
            }
            continue;
        }
        let elfs = match &r.runtime {
            // The interpreter and every native extension (CPython's and the wheels').
            Runtime::Python { version, .. } => python::lock_elfs(r, lock, version, a, env, &dest)?,
            _ => {
                let elf = program_for_lock(r, lock, a, env, &dest)?;
                // Its libraries are resolved for `a`, so it must be a program for `a`.
                check_elf(&elf, a)?;
                go_modules(r, lock, a, &elf, env, &mut go_licenses)?;
                let mut elfs = vec![elf];
                elfs.extend(included_elfs(r, &dest, a)?);
                elfs
            }
        };
        let libs = debian::lock(
            env,
            &base,
            a,
            &elfs,
            // A plain or compressed source unpacks nothing there: no own files.
            dest.is_dir().then_some(dest.as_path()),
            debian::Locking::Can(&mut *notes),
            &scratch.root.join(format!("libs-{a}")),
        )?;
        if !libs.is_empty() {
            lock.libs.insert(a.clone(), libs);
        }
        let (package, path) = debian::strip_tool(a)?;
        let tools = debian::lock(
            env,
            &base,
            a,
            &[],
            None,
            debian::Locking::Tool(&package, &path),
            &scratch.root.join(format!("tools-{a}")),
        )?;
        lock.tools.insert(a.clone(), tools);
    }
    // Where the shipped packages' sources are (not the tools': they aren't shipped).
    let keys: std::collections::BTreeSet<String> = lock
        .libs
        .values()
        .flat_map(|pins| pins.values())
        .filter_map(|p| p.source.clone())
        .collect();
    lock.sources = debian::lock_sources(env, &base, &keys)?;
    Ok(())
}

/// A `binary` program's Go modules (from its build information), with their licenses, into
/// `lock.gomod` for lock key `key`. Nothing for a program that isn't Go.
fn go_modules(
    r: &Recipe,
    lock: &mut canfile::Lock,
    key: &str,
    program: &Path,
    env: &Env,
    licenses: &mut gomod::Known,
) -> Result<(), String> {
    if !matches!(r.runtime, Runtime::Binary) {
        return Ok(());
    }
    let bytes = std::fs::read(program).map_err(|e| format!("{}: {e}", program.display()))?;
    if let Some(info) = gomod::read(&bytes) {
        let modules = gomod::lock(env, &info, licenses)?;
        if !modules.is_empty() {
            lock.gomod.insert(key.to_string(), modules);
        }
    }
    Ok(())
}

/// The ELF files under `build.include`, unpacked under `dest` with the program: programs and
/// libraries (loaded with `dlopen` too) whose libraries the can needs. Each must be built for
/// `arch`.
fn included_elfs(r: &Recipe, dest: &Path, arch: &str) -> Result<Vec<PathBuf>, String> {
    use std::io::Read as _;
    let mut out = Vec::new();
    for i in r.include_for(arch) {
        let at = dest.join(i);
        let files = if at.is_dir() {
            archive::walk(&at)?
                .into_iter()
                .map(|f| at.join(f))
                .collect()
        } else {
            vec![at]
        };
        for f in files {
            let mut magic = [0u8; 4];
            let elf = std::fs::File::open(&f)
                .and_then(|mut h| h.read_exact(&mut magic))
                .is_ok()
                && &magic == b"\x7fELF";
            if elf {
                check_elf(&f, arch).map_err(|e| format!("build.include: {e}"))?;
                out.push(f);
            }
        }
    }
    Ok(out)
}

/// The program of one architecture, unpacked from its pinned source under `dest` with
/// `build.include`, to read which libraries they need.
fn program_for_lock(
    r: &Recipe,
    lock: &canfile::Lock,
    arch: &str,
    env: &Env,
    dest: &Path,
) -> Result<PathBuf, String> {
    use cant_registry::fetch::Expect;
    match (&r.runtime, &r.source) {
        (Runtime::Node { version }, _) => {
            let pinned = &lock.runtime[arch];
            let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
            let top = node::top_dir(version, arch);
            archive::unpack(
                &got.path,
                archive::Kind::Tar(archive::Compression::Xz),
                Some(&top),
                dest,
                |p| p == "bin/node",
            )?;
            Ok(dest.join("bin/node"))
        }
        _ => {
            let pinned = &lock.source[arch];
            let got = env.fetch(&pinned.url, &Expect::Sha256(pinned.sha256.clone()))?;
            let run = r.run_in_source(arch);
            match archive::kind(&pinned.url) {
                archive::Kind::Plain => Ok(got.path),
                archive::Kind::Compressed(c) => {
                    let program = dest.join(run);
                    archive::place_compressed(&got.path, c, &program)?;
                    Ok(program)
                }
                kind => {
                    let strip = r.strip_top_dir_for(arch);
                    let field = binary::strip_field(r, arch);
                    archive::unpack_stripped(&got.path, kind, strip, field, dest, |p| {
                        binary::from_source(r, arch, p)
                    })?;
                    let program = dest.join(run);
                    if !program.is_file() {
                        return Err(binary::no_program(r, arch));
                    }
                    Ok(program)
                }
            }
        }
    }
}

/// What [`build`] made.
#[derive(Debug)]
pub struct Built {
    pub packed: cant_pack::pack::Packed,
    /// The platform it was built for, `linux/amd64` or `darwin/arm64`.
    pub platform: String,
    pub stripped: usize,
}

/// The lock key `cant build --platform` names: this machine's Linux architecture by default,
/// or darwin/arm64 for a Canfile with `[build.darwin]`. Linux cans are built on their own
/// architecture (their tools run there).
fn target(r: &Recipe, platform: Option<&str>) -> Result<String, String> {
    target_on(r, platform, cfg!(target_os = "macos"))
}

/// [`target`] on a Mac (`mac`) or on Linux: a Mac builds darwin cans only, by default too.
fn target_on(r: &Recipe, platform: Option<&str>, mac: bool) -> Result<String, String> {
    let host = cant_pack::layout::this_platform().architecture;
    let Some(p) = platform.or(mac.then_some(canfile::DARWIN)) else {
        return Ok(host);
    };
    let key = canfile::key_of(p).ok_or_else(|| {
        format!(
            "--platform {p}: cant builds linux/amd64, linux/arm64 and {}",
            canfile::DARWIN
        )
    })?;
    if canfile::is_darwin(key) {
        if r.canfile.build.darwin.is_none() {
            return Err(format!(
                "{} doesn't build for {p}: add [build.darwin] to its Canfile",
                r.canfile.name
            ));
        }
    } else if mac {
        return Err(format!(
            "--platform {p}: a Linux can is built on Linux; on a Mac, build --platform {}",
            canfile::DARWIN
        ));
    } else if key != host {
        return Err(format!(
            "--platform {p}: a Linux can is built on its own architecture (this machine is \
             linux/{host})"
        ));
    }
    Ok(key.to_string())
}

/// The lock key of the runtime that runs a build's tools (npm, pip, compileall) on this
/// machine: its Linux architecture, or on a Mac the darwin runtime, run in a Seatbelt cant
/// (12.13). The same release on every platform, so what they write is the same.
pub(crate) fn tools_key() -> String {
    tools_key_on(cfg!(target_os = "macos"))
}

fn tools_key_on(mac: bool) -> String {
    if mac {
        canfile::DARWIN.to_string()
    } else {
        cant_pack::layout::this_platform().architecture
    }
}

/// `cant build`: builds the can for `platform` (default: this machine's) into `out`.
pub fn build(
    path: &Path,
    home: &Path,
    out: &Path,
    platform: Option<&str>,
    ctx: &Context,
) -> Result<Built, String> {
    let r = read(path)?;
    let lock = match (&r.lock_state, &r.lock) {
        (LockState::UpToDate, Some(l)) => l.clone(),
        (LockState::Missing, _) | (_, None) => {
            return Err(format!(
                "{} has no lock yet; make it with: cant build --lock {}",
                path.display(),
                path.display()
            ));
        }
        (LockState::Stale(changed), _) => {
            return Err(format!(
                "{}'s lock is stale ({}); remake it with: cant build --lock {}",
                path.display(),
                changed.join("; "),
                path.display()
            ));
        }
    };
    let arch = target(&r, platform)?;
    let darwin = canfile::is_darwin(&arch);
    let env = Env::new(home, ctx);
    let staged = Staged::new(&env, &r.canfile.name)?;
    let exclude = r.canfile.build.exclude.clone();
    let app_in_can = canfile::stage_dir(&r.canfile.name)
        .trim_start_matches('/')
        .to_string();
    let (own, packages) = match (&r.runtime, &r.source) {
        (Runtime::Node { version }, Source::Npm { package, .. }) => {
            node::stage(&r, &lock, package, version, &arch, &env, &staged)?;
            let packages = node::sbom_packages(&lock, version, &arch, &app_in_can);
            (vec![node::package_dir(&staged, package)], packages)
        }
        (Runtime::Python { version: py, build }, Source::Pypi { package, version }) => {
            python::stage(&r, &lock, py, &arch, &env, &staged)?;
            let packages = python::sbom_packages(&lock, &staged, py, build, &arch, &app_in_can);
            (
                python::package_dirs(&staged, py, package, version),
                packages,
            )
        }
        _ => {
            binary::stage(&r, &lock, &arch, &env, &staged)?;
            let run_dir = staged.app.join(&r.canfile.build.run);
            let own = vec![
                staged.app.clone(),
                run_dir.parent().unwrap_or(&staged.app).to_path_buf(),
            ];
            let source = lock
                .source
                .get(&arch)
                .map(|p| p.url.clone())
                .unwrap_or_default();
            let packages = vec![cant_pack::sbom::SourcePackage {
                purl: format!(
                    "pkg:generic/{}@{}?download_url={source}",
                    r.canfile.name, r.canfile.version
                ),
                name: r.canfile.name.clone(),
                version: r.canfile.version.clone(),
                license: r.canfile.build.spdx.clone(),
                license_file: None,
                // A Go program's modules are compiled into it: they are in the SBOM inside
                // the program's component.
                embedded: lock
                    .gomod
                    .get(&arch)
                    .into_iter()
                    .flatten()
                    .map(|(path, m)| cant_pack::sbom::Embedded {
                        purl: format!("pkg:golang/{path}@{}", m.version),
                        name: path.clone(),
                        version: m.version.clone(),
                        license: m.license.clone(),
                        sources: m
                            .source
                            .iter()
                            .map(|f| cant_pack::sbom::SourceRef {
                                url: f.url.clone(),
                                sha256: f.sha256.clone(),
                            })
                            .collect(),
                    })
                    .collect(),
                sources: lock
                    .program_source
                    .iter()
                    .map(|p| cant_pack::sbom::SourceRef {
                        url: p.url.clone(),
                        sha256: p.sha256.clone(),
                    })
                    .collect(),
                source_package: None,
                prefix: app_in_can.clone(),
            }];
            (own, packages)
        }
    };
    let resources = place_resources(&r, &lock, &env, &staged)?;
    let mut packages = packages;
    packages.extend(resource_packages(&r, &lock, &app_in_can));
    add_license(&r, &lock, &env, &staged, &own)?;

    let mut include = vec![staged.app.to_string_lossy().into_owned()];
    let mut pedigree = BTreeMap::new();
    let mut beside = Vec::new();
    let mut sysroot = None;
    // A darwin can is upstream's files as they are: macOS has its own system libraries, and a
    // Mach-O file changed after signing is killed at start, so nothing is stripped.
    if !darwin {
        // System libraries and the strip tool: only the pinned Debian packages, never the host's.
        let base = canfile::Base::parse(&lock.inputs.base)?;
        let no_libs = std::collections::BTreeMap::new();
        let sys = debian::sysroot(
            &env,
            lock.libs.get(&arch).unwrap_or(&no_libs),
            &staged.root.join(".sysroot"),
        )?;
        let tool_pins = lock.tools.get(&arch).ok_or_else(|| {
            format!(
                "the lock has no pinned strip for {arch}; remake it: cant build --lock {}",
                path.display()
            )
        })?;
        let tools = debian::sysroot(&env, tool_pins, &staged.root.join(".tools"))?;
        sysroot = Some(sys.root.clone());
        let doc_dir = staged.root.join("usr/share/doc");
        for (name, file) in &sys.copyright {
            let to = doc_dir.join(name).join("copyright");
            std::fs::create_dir_all(to.parent().expect("parent"))
                .map_err(|e| format!("{}: {e}", to.display()))?;
            std::fs::copy(file, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        }
        if !sys.copyright.is_empty() {
            include.push(doc_dir.to_string_lossy().into_owned());
        }
        let libs = lock.libs.get(&arch).unwrap_or(&no_libs);
        let deb = |name: &str, prefix: String| {
            let pin = &libs[name];
            cant_pack::sbom::SourcePackage {
                purl: format!(
                    "pkg:deb/debian/{name}@{}?arch={arch}&distro=debian-{}",
                    pin.version, base.suite
                ),
                name: name.to_string(),
                version: pin.version.clone(),
                // Debian's copyright files list licenses file by file, often as free text: the
                // file itself is the license statement (CANS.md §8), shipped in the can.
                license: None,
                // Its own copyright file, or the one its documentation directory links to.
                license_file: sys
                    .copyright
                    .contains_key(name)
                    .then_some(name)
                    .or_else(|| sys.license_in.get(name).map(String::as_str))
                    .map(|holder| format!("usr/share/doc/{holder}/copyright")),
                embedded: Vec::new(),
                // Its Debian source package, on the snapshot.
                sources: pin
                    .source
                    .as_ref()
                    .and_then(|k| lock.sources.get(k))
                    .map(|s| {
                        s.files
                            .iter()
                            .map(|f| cant_pack::sbom::SourceRef {
                                url: f.url.clone(),
                                sha256: f.sha256.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                // `<name>_<version>`: Debian package names have no `_`, versions may (none do).
                source_package: pin
                    .source
                    .as_ref()
                    .and_then(|k| k.split_once('_'))
                    .map(|(n, v)| (n.to_string(), v.to_string())),
                prefix,
            }
        };
        for (path, name) in &sys.owner {
            packages.push(deb(name, path.clone()));
            // A program names its loader by its unmerged path (`/lib/ld-linux-aarch64.so.1`), and
            // the can keeps that path: claim it there too.
            if let Some(rest) = path.strip_prefix("usr/")
                && ["lib/", "lib64/", "bin/", "sbin/"]
                    .iter()
                    .any(|t| rest.starts_with(t))
            {
                packages.push(deb(name, rest.to_string()));
            }
        }
        for name in sys.copyright.keys() {
            packages.push(deb(name, format!("usr/share/doc/{name}")));
        }
        pedigree = strip(
            &staged,
            &tools.root,
            &arch,
            &resources,
            &r.canfile.build.exclude,
        )?;

        // `[build] beside_loader`: after stripping, so each copy is its original's bytes (one
        // blob); in the can, by the SBOM, the program's package claims the copy too.
        let program_in_can = r
            .manifest
            .entrypoint
            .path
            .strip_prefix("$CAN")
            .expect("a Canfile's entrypoint is in the can")
            .trim_start_matches('/')
            .to_string();
        // Packed, but not in the manifest's `[pack] include`: their names differ per architecture
        // (`lib/` or `lib64/`, the variants), and a merged can has one manifest.
        for (copy, original) in
            place_beside_loader(&r, &staged, &staged.root.join(&program_in_can), &arch)?
        {
            beside.push(staged.root.join(&copy));
            // A stripped original's upstream digest, for the copy too.
            let upstream = pedigree.get(&original).cloned();
            pedigree.extend(upstream.map(|u| (copy.clone(), u)));
            let owner = packages
                .iter()
                .filter(|p| !p.prefix.is_empty() && Path::new(&original).starts_with(&p.prefix))
                .max_by_key(|p| p.prefix.len())
                .cloned();
            packages.extend(owner.map(|mut o| {
                o.prefix = copy;
                o
            }));
        }
    }
    let stripped = pedigree.len();

    // The pack manifest: the can's label, with the program at its staged path.
    let mut m = r.manifest.clone();
    let rest = m
        .entrypoint
        .path
        .strip_prefix("$CAN")
        .expect("a Canfile's entrypoint is in the can")
        .trim_start_matches('/');
    m.entrypoint.path = staged.root.join(rest).to_string_lossy().into_owned();
    // Native extensions need their libraries in the can too, not only the interpreter's; so
    // do a binary's included programs and libraries (`dlopen`ed plugins among them).
    let elf_roots = match r.runtime {
        _ if darwin => Vec::new(),
        Runtime::Python { .. } => vec![staged.app.to_string_lossy().into_owned()],
        Runtime::Binary => r
            .canfile
            .build
            .include
            .iter()
            .map(|i| staged.app.join(i).to_string_lossy().into_owned())
            .collect(),
        Runtime::Node { .. } => Vec::new(),
    };
    m.pack = Some(cant_manifest::PackSpec {
        include,
        exclude,
        elf_roots,
    });
    let (created, reproducible) = source_date(path);
    let provenance = provenance(path);
    if !reproducible {
        staged.notes.borrow_mut().push(
            "not reproducible: the Canfile isn't committed in git and SOURCE_DATE_EPOCH isn't set, \
             so the can's time is now"
                .into(),
        );
    } else if provenance.dirty {
        staged.notes.borrow_mut().push(
            "not reproducible: the Canfile has uncommitted changes, so its last commit (time and \
             revision) doesn't describe what was built; commit it first"
                .into(),
        );
    }
    let mut annotations = std::collections::BTreeMap::from([(
        "org.cantainer.can.preset".to_string(),
        r.runtime.preset().to_string(),
    )]);
    if let Some(source) = provenance.source {
        annotations.insert("org.opencontainers.image.source".into(), source);
    }
    if let Some(revision) = provenance.revision {
        annotations.insert("org.opencontainers.image.revision".into(), revision);
    }
    if darwin {
        refuse_case_twins(&r.canfile.name, &staged.app)?;
    }
    let opts = cant_pack::pack::PackOptions {
        stage_root: Some(staged.root.clone()),
        created,
        annotations,
        packages,
        pedigree,
        sysroot,
        extra: beside,
        platform: Some(canfile::platform_of(&arch)),
    };
    let mut packed = cant_pack::pack::pack_with(&m, home, out, &opts).map_err(|e| {
        let _ = std::fs::remove_dir_all(out);
        e.to_string()
    })?;
    packed.notes.extend(staged.notes.borrow().iter().cloned());
    Ok(Built {
        packed,
        platform: canfile::platform_name(&arch),
        stripped,
    })
}

/// The can's `created` time (docs/reference/canfile.md §6): `SOURCE_DATE_EPOCH` if set, else the
/// Canfile's last commit time, else now. Returns whether the time is reproducible.
fn source_date(canfile: &Path) -> (Option<String>, bool) {
    if std::env::var_os("SOURCE_DATE_EPOCH").is_some() {
        return (None, true); // cant pack reads it
    }
    match commit_time(canfile) {
        Some(secs) => (Some(cant_pack::rfc3339(secs)), true),
        None => (None, false),
    }
}

/// Runs git in `file`'s directory with `args`, then `-- <file name>` if `with_file`; its
/// trimmed output if it succeeded. git runs with hooks and filesystem monitors switched off,
/// so it can't run the repository's own code.
fn git(file: &Path, args: &[&str], with_file: bool) -> Option<String> {
    let dir = file
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
    ])
    .arg("-C")
    .arg(dir)
    .args(args);
    if with_file {
        cmd.arg("--").arg(file.file_name()?);
    }
    let out = cmd
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8(out.stdout).ok()?.trim().to_string())
}

/// The last commit time of `file` in its git repository.
fn commit_time(file: &Path) -> Option<u64> {
    git(file, &["log", "-1", "--format=%ct"], true)?
        .parse()
        .ok()
}

/// Where a can was built from (docs/reference/canfile.md §3.5), for the OCI `source` and `revision`
/// annotations.
#[derive(Debug, Default, PartialEq)]
struct Provenance {
    /// The repository's `origin`, as a plain https URL.
    source: Option<String>,
    /// The Canfile's last commit, if the Canfile has no uncommitted changes.
    revision: Option<String>,
    /// The Canfile has uncommitted changes.
    dirty: bool,
}

fn provenance(canfile: &Path) -> Provenance {
    let Some(commit) = git(canfile, &["log", "-1", "--format=%H"], true).filter(|c| !c.is_empty())
    else {
        return Provenance::default();
    };
    let dirty = git(canfile, &["status", "--porcelain"], true).is_none_or(|s| !s.is_empty());
    Provenance {
        source: git(canfile, &["remote", "get-url", "origin"], false)
            .as_deref()
            .and_then(https_url),
        revision: (!dirty).then_some(commit),
        dirty,
    }
}

/// A git remote as a plain `https://host/path` URL, without credentials or `.git`:
/// `git@github.com:o/r.git`, `ssh://git@github.com/o/r`, `https://user:token@github.com/o/r.git`
/// all give `https://github.com/o/r`. Anything else (a local path, another scheme) gives None.
fn https_url(remote: &str) -> Option<String> {
    let (host, path) = if let Some(rest) = remote
        .strip_prefix("https://")
        .or_else(|| remote.strip_prefix("ssh://"))
    {
        let (authority, path) = rest.split_once('/')?;
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        // An ssh port (`ssh://git@host:2222/…`) isn't the web one.
        let host = if remote.starts_with("ssh://") {
            host.split_once(':').map_or(host, |(h, _)| h)
        } else {
            host
        };
        (host, path)
    } else if let Some((user_host, path)) = remote.split_once(':') {
        // scp-like `git@host:owner/repo`; not a URL with a scheme, not a local path.
        if user_host.contains('/') || path.starts_with('/') || !user_host.contains('@') {
            return None;
        }
        (
            user_host.rsplit_once('@').map_or(user_host, |(_, h)| h),
            path,
        )
    } else {
        return None;
    };
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._/".contains(c))
    };
    (ok(host) && ok(path) && !path.split('/').any(|p| p.is_empty() || p == ".."))
        .then(|| format!("https://{host}/{path}"))
}

/// Puts the license file in place: the one fetched from `build.license`, or the program's own,
/// looked for directly in `own` (the archive's top and the program's directory, or the npm
/// package's directory; a dependency's license is not the program's).
/// Fetches every `build.resources` entry (and its license) and pins it.
fn lock_resources(
    resources: &[canfile::Resource],
    env: &Env,
) -> Result<BTreeMap<String, canfile::PinnedResource>, String> {
    let mut out = BTreeMap::new();
    for res in resources {
        let got = env
            .fetch_resource(&res.url, &res.sha256)
            .map_err(|e| format!("resource {}: {e}", res.name))?;
        let license = match &res.license {
            Some(url) => {
                let l = env
                    .fetch(url, &cant_registry::fetch::Expect::Anything)
                    .map_err(|e| format!("resource {}'s license: {e}", res.name))?;
                Some(canfile::Pinned {
                    url: url.clone(),
                    sha256: l.sha256,
                })
            }
            None => None,
        };
        out.insert(
            res.name.clone(),
            canfile::PinnedResource {
                url: res.url.clone(),
                sha256: got.sha256,
                size: got.size,
                license,
            },
        );
    }
    Ok(out)
}

/// Places every pinned resource at its path under the app directory (mode 0644) and its
/// license at `licenses/<name>/LICENSE`. Returns the resources' paths, relative to the app
/// directory, which the build keeps byte for byte.
fn place_resources(
    r: &Recipe,
    lock: &canfile::Lock,
    env: &Env,
    staged: &Staged,
) -> Result<Vec<String>, String> {
    let app_in_can = canfile::stage_dir(&r.canfile.name)
        .trim_start_matches('/')
        .to_string();
    let mut kept = Vec::new();
    for res in &r.canfile.build.resources {
        let pin = lock.resources.get(&res.name).ok_or_else(|| {
            format!(
                "the lock has no resource {}; remake it: cant build --lock",
                res.name
            )
        })?;
        let in_can = format!("{app_in_can}/{}", res.path);
        if let Some(p) = r
            .canfile
            .build
            .exclude
            .iter()
            .find(|p| cant_pack::glob::matches(p, &in_can))
        {
            return Err(format!(
                "resource {}: build.exclude `{p}` would drop it; remove the pattern or the resource",
                res.name
            ));
        }
        let to = staged.app.join(&res.path);
        if to.symlink_metadata().is_ok() {
            return Err(format!(
                "resource {}: `{}` is already in the can (from the {} source)",
                res.name,
                res.path,
                r.runtime.preset()
            ));
        }
        let got = env
            .fetch_resource(&pin.url, &pin.sha256)
            .map_err(|e| format!("resource {}: {e}", res.name))?;
        place_file(&got.path, &to)?;
        if let Some(l) = &pin.license {
            let got = env
                .fetch(
                    l.url.as_str(),
                    &cant_registry::fetch::Expect::Sha256(l.sha256.clone()),
                )
                .map_err(|e| format!("resource {}'s license: {e}", res.name))?;
            place_file(
                &got.path,
                &staged.app.join("licenses").join(&res.name).join("LICENSE"),
            )?;
        }
        kept.push(res.path.clone());
    }
    Ok(kept)
}

fn place_file(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    std::fs::copy(from, to)
        .and_then(|_| std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o644)))
        .map_err(|e| format!("{}: {e}", to.display()))
}

/// One SBOM component per resource, owning its file.
fn resource_packages(
    r: &Recipe,
    lock: &canfile::Lock,
    app_in_can: &str,
) -> Vec<cant_pack::sbom::SourcePackage> {
    r.canfile
        .build
        .resources
        .iter()
        .filter_map(|res| {
            let pin = lock.resources.get(&res.name)?;
            Some(cant_pack::sbom::SourcePackage {
                purl: format!(
                    "pkg:generic/{}?checksum=sha256:{}&download_url={}",
                    res.name, pin.sha256, pin.url
                ),
                name: res.name.clone(),
                version: String::new(),
                license: res.spdx.clone(),
                license_file: pin
                    .license
                    .as_ref()
                    .map(|_| format!("{app_in_can}/licenses/{}/LICENSE", res.name)),
                embedded: Vec::new(),
                sources: Vec::new(),
                source_package: None,
                prefix: format!("{app_in_can}/{}", res.path),
            })
        })
        .collect()
}

fn add_license(
    r: &Recipe,
    lock: &canfile::Lock,
    env: &Env,
    staged: &Staged,
    own: &[PathBuf],
) -> Result<(), String> {
    let has_own = own.iter().any(|d| {
        std::fs::read_dir(d).is_ok_and(|entries| {
            entries
                .filter_map(Result::ok)
                .any(|e| e.path().is_file() && is_license_name(&e.file_name().to_string_lossy()))
        })
    });
    match (&lock.license, has_own) {
        (Some(pinned), false) => {
            let got = env.fetch(
                &pinned.url,
                &cant_registry::fetch::Expect::Sha256(pinned.sha256.clone()),
            )?;
            let to = staged.app.join("LICENSE");
            std::fs::copy(&got.path, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            Ok(())
        }
        (Some(_), true) => Err(format!(
            "{} ships its own license file; remove build.license",
            r.canfile.name
        )),
        (None, true) => Ok(()),
        (None, false) => Err(format!(
            "{} ships no license file (LICENSE, COPYING); name one with build.license",
            r.canfile.name
        )),
    }
}

/// A darwin can whose names differ only in case can't be unpacked on a Mac's disk, which
/// holds them as one file: refused at build time, wherever it's built.
fn refuse_case_twins(name: &str, app: &Path) -> Result<(), String> {
    match archive::case_twins(&archive::walk(app)?) {
        Some((a, b)) => Err(format!(
            "{name} can't be a darwin can: {a} and {b} differ only in case, and are one file on \
             a Mac's disk"
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// github-mcp-server's Canfile, with `[build.darwin]` when `darwin`.
    fn recipe(darwin: bool) -> Recipe {
        let mut text = canfile::tests::GITHUB.to_string();
        if darwin {
            text.push_str(
                "\n[build.darwin]\nurl = \"https://example.com/tool-{version}-darwin.tar.gz\"\n",
            );
        }
        canfile::parse(&text, canfile::Options::default()).unwrap_or_else(|e| panic!("{e:?}"))
    }

    #[test]
    fn a_mac_builds_darwin_cans_by_default_and_linux_ones_never() {
        let host = cant_pack::layout::this_platform().architecture;
        let (with, without) = (recipe(true), recipe(false));
        let darwin = canfile::DARWIN.to_string();
        // On a Mac: darwin by default, and only darwin.
        assert_eq!(target_on(&with, None, true), Ok(darwin.clone()));
        assert_eq!(
            target_on(&with, Some("darwin/arm64"), true),
            Ok(darwin.clone())
        );
        let e = target_on(&with, Some("linux/arm64"), true).expect_err("linux on a mac");
        assert!(e.contains("a Linux can is built on Linux"), "{e}");
        let e = target_on(&without, None, true).expect_err("no darwin table");
        assert!(e.contains("add [build.darwin]"), "{e}");
        // On Linux: this machine's architecture by default; darwin with the table.
        assert_eq!(target_on(&with, None, false), Ok(host.clone()));
        assert_eq!(target_on(&with, Some("darwin/arm64"), false), Ok(darwin));
        let e = target_on(&with, Some("windows/arm64"), false).expect_err("unknown");
        assert!(e.contains("cant builds linux/amd64"), "{e}");
        let other = if host == "amd64" {
            "linux/arm64"
        } else {
            "linux/amd64"
        };
        let e = target_on(&with, Some(other), false).expect_err("other arch");
        assert!(e.contains("its own architecture"), "{e}");
    }

    #[test]
    fn the_tools_run_on_this_machines_runtime() {
        assert_eq!(tools_key_on(true), canfile::DARWIN);
        assert_eq!(
            tools_key_on(false),
            cant_pack::layout::this_platform().architecture
        );
        assert_eq!(tools_key(), tools_key_on(cfg!(target_os = "macos")));
    }

    #[test]
    fn darwin_cans_with_names_that_differ_only_in_case_are_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("lib")).expect("mkdir");
        std::fs::write(dir.path().join("lib/README"), "a").expect("write");
        refuse_case_twins("x", dir.path()).expect("one name");
        if std::fs::write(dir.path().join("lib/readme"), "b").is_ok()
            && std::fs::read_dir(dir.path().join("lib"))
                .expect("ls")
                .count()
                == 2
        {
            // A disk that keeps both (Linux): the can is refused.
            let e = refuse_case_twins("x", dir.path()).expect_err("twins");
            assert!(e.contains("x can't be a darwin can"), "{e}");
            assert!(e.contains("differ only in case"), "{e}");
        }
    }

    /// A context for unit tests: no `cant` to run (end-to-end builds are in tests/build.rs),
    /// and retries ignored.
    pub fn test_context() -> Context {
        Context {
            cant: PathBuf::from("/nonexistent/cant"),
            report: |_| {},
        }
    }

    #[test]
    fn the_cant_to_run_is_the_callers() {
        let home = tempfile::tempdir().expect("tempdir");
        let env = Env::with(home.path(), None, &test_context());
        let staged = Staged::new(&env, "ctx-test").expect("staged");
        assert_eq!(staged.cant, PathBuf::from("/nonexistent/cant"));
        let e = run_in_cant(&staged, "strip", "", &["x"], home.path()).expect_err("no cant");
        assert!(e.starts_with("running strip: "), "{e}");
        // Retries go to the caller's report (here: ignored).
        (env.ctx.report)(cant_registry::Event::Blob {
            bytes: 1,
            reused: false,
        });
    }

    /// A 64-bit little-endian ELF header with this machine and type, padded to 64 bytes.
    fn elf(machine: u16, kind: u16, class: u8) -> Vec<u8> {
        let mut h = vec![0u8; 64];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = class;
        h[5] = 1;
        h[16..18].copy_from_slice(&kind.to_le_bytes());
        h[18..20].copy_from_slice(&machine.to_le_bytes());
        h
    }

    /// An ELF header followed by section headers of these types (at offset 64).
    #[cfg(target_os = "linux")]
    fn elf_with_sections(types: &[u32]) -> Vec<u8> {
        let mut e = elf(62, 2, 2);
        e[40..48].copy_from_slice(&64u64.to_le_bytes());
        e[58..60].copy_from_slice(&64u16.to_le_bytes());
        e[60..62].copy_from_slice(&(types.len() as u16).to_le_bytes());
        for t in types {
            let mut sh = vec![0u8; 64];
            sh[4..8].copy_from_slice(&t.to_le_bytes());
            e.extend(sh);
        }
        e
    }

    /// Linux only: strips this test's own ELF binary.
    #[cfg(target_os = "linux")]
    #[test]
    fn only_files_with_a_symbol_table_are_stripped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("tool");
        // NULL, PROGBITS, SYMTAB, STRTAB: not stripped yet.
        std::fs::write(&f, elf_with_sections(&[0, 1, 2, 3])).expect("write");
        assert!(has_symtab(&f));
        // NULL, PROGBITS, DYNSYM, STRTAB: stripped (the dynamic symbols stay).
        std::fs::write(&f, elf_with_sections(&[0, 1, 11, 3])).expect("write");
        assert!(!has_symtab(&f));
        // Unknown counts as unstripped: no section headers, headers past the end, a short
        // file, a missing one.
        std::fs::write(&f, elf(62, 2, 2)).expect("write");
        assert!(has_symtab(&f));
        let mut cut = elf_with_sections(&[0, 1]);
        cut.truncate(64 + 70);
        std::fs::write(&f, cut).expect("write");
        assert!(has_symtab(&f));
        std::fs::write(&f, b"\x7fELF").expect("write");
        assert!(has_symtab(&f));
        assert!(has_symtab(&dir.path().join("missing")));
        // Unknown counts as a library (no interpreter) for has_interpreter.
        assert!(!has_interpreter(&dir.path().join("missing")));
        std::fs::write(&f, b"\x7fELF").expect("write");
        assert!(!has_interpreter(&f));
        // The interpreter's path, as the program names it (this test's own, when dynamic).
        let me = std::env::current_exe().expect("exe");
        let named = interpreter(&me);
        assert_eq!(
            named.is_some(),
            cant_launch::resolve_libraries(&me)
                .expect("resolve")
                .interpreter
                .is_some()
        );
        assert!(named.is_none_or(|p| p.is_absolute() && p.to_string_lossy().contains("ld-")));
    }

    #[test]
    fn elf_headers_are_checked_for_the_architecture() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("tool");
        std::fs::write(&f, elf(183, 2, 2)).expect("write");
        assert!(check_elf(&f, "arm64").is_ok());
        let e = check_elf(&f, "amd64").expect_err("wrong arch");
        assert!(
            e.contains("`tool` is not built for amd64 (ELF machine 183)"),
            "{e}"
        );
        std::fs::write(&f, elf(62, 2, 2)).expect("write");
        assert!(check_elf(&f, "amd64").is_ok());
        assert!(check_elf(&f, "riscv64").is_err());
        for bad in [elf(62, 2, 1), b"#!/bin/sh\n".to_vec(), Vec::new()] {
            std::fs::write(&f, bad).expect("write");
            let e = check_elf(&f, "amd64").expect_err("not ELF64");
            assert!(e.contains("is not a 64-bit Linux executable"), "{e}");
        }
        assert_eq!(elf_header(&dir.path().join("missing")), None);
    }

    #[test]
    fn checksum_files_are_read_like_sha256sum() {
        let sums = "abc123  tool_Linux_x86_64.tar.gz\nDEF456 *tool_Linux_arm64.tar.gz\n";
        let url = "https://x/v1/tool_Linux_arm64.tar.gz";
        assert!(check_listed(sums, url, "def456").is_ok());
        assert!(
            check_listed(sums, url, "000")
                .expect_err("refused")
                .contains("upstream lists")
        );
        assert!(
            check_listed(sums, "https://x/other.tar.gz", "abc123")
                .expect_err("refused")
                .contains("isn't listed")
        );
    }

    #[test]
    fn commit_times_come_from_git_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let f = dir.path().join("Canfile");
        std::fs::write(&f, "x").expect("write");
        assert_eq!(commit_time(&f), None, "outside git");
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .env("GIT_AUTHOR_DATE", "@1700000000 +0000")
                .env("GIT_COMMITTER_DATE", "@1700000000 +0000")
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !git(&["init", "-q"]) {
            return; // no git here
        }
        assert!(git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "add",
            "Canfile"
        ]));
        assert!(git(&[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "x"
        ]));
        assert_eq!(commit_time(&f), Some(1_700_000_000));

        // Provenance: the commit, and the remote as https without credentials.
        let p = provenance(&f);
        assert_eq!(p.revision.as_deref().map(str::len), Some(40), "{p:?}");
        assert!(!p.dirty);
        assert_eq!(p.source, None, "no remote");
        assert!(git(&[
            "remote",
            "add",
            "origin",
            "https://x-access-token:secret@github.com/cantainer/cans.git"
        ]));
        assert_eq!(
            provenance(&f).source.as_deref(),
            Some("https://github.com/cantainer/cans")
        );
        std::fs::write(&f, "changed").expect("write");
        let p = provenance(&f);
        assert!(p.dirty && p.revision.is_none(), "{p:?}");
    }

    #[test]
    fn remotes_become_plain_https_urls() {
        for (remote, url) in [
            ("https://github.com/o/r.git", Some("https://github.com/o/r")),
            ("https://github.com/o/r", Some("https://github.com/o/r")),
            (
                "https://user:token@github.com/o/r.git",
                Some("https://github.com/o/r"),
            ),
            ("git@github.com:o/r.git", Some("https://github.com/o/r")),
            (
                "ssh://git@github.com:22/o/r.git",
                Some("https://github.com/o/r"),
            ),
            (
                "ssh://git@gitlab.example.com/group/sub/r",
                Some("https://gitlab.example.com/group/sub/r"),
            ),
            ("/srv/git/r.git", None),
            ("../r", None),
            ("file:///srv/r", None),
            ("C:/r", None),
            ("https://github.com/o/../r", None),
            ("https://github.com/o/r?x=1", None),
        ] {
            assert_eq!(https_url(remote).as_deref(), url, "{remote}");
        }
    }

    #[test]
    fn strip_failures_are_explained() {
        let e = strip_failed(Path::new("bin/x"), "cant: strip: not found in /usr/bin\n");
        assert!(e.contains("install binutils"), "{e}");
        let e = strip_failed(Path::new("bin/x"), "  file format not recognized\n");
        assert_eq!(e, "strip bin/x: file format not recognized");
    }

    #[test]
    fn strip_writes_into_a_scratch_directory_beside_the_stage_that_goes_away() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let stage = tmp.path().join("tool-1-2");
        std::fs::create_dir(&stage).expect("mkdir");
        // An earlier run's leftover is replaced.
        let leftover = tmp.path().join("tool-1-2.strip");
        std::fs::create_dir(&leftover).expect("mkdir");
        std::fs::write(leftover.join("stripped"), "old").expect("write");
        let s = Scratch::new(&stage).expect("scratch");
        assert_eq!(s.0, leftover);
        assert!(!s.0.join("stripped").exists());
        drop(s);
        assert!(!leftover.exists());
        // A stage whose directory is gone: the error names the scratch directory.
        let e = Scratch::new(&tmp.path().join("gone/stage"))
            .err()
            .expect("refused");
        assert!(e.contains("gone/stage.strip"), "{e}");
    }

    #[test]
    fn a_stripped_copy_replaces_the_file_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let file = tmp.path().join("addon.node");
        let new = tmp.path().join("stripped");
        std::fs::write(&file, "unstripped").expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::write(&new, "stripped").expect("write");
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        replace_keeping_mode(&new, &file).expect("replace");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), "stripped");
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        assert!(!new.exists());
        // The original is gone: the error names it.
        let e = replace_keeping_mode(&new, &tmp.path().join("missing")).expect_err("refused");
        assert!(e.contains("missing"), "{e}");
    }

    #[test]
    fn the_cache_follows_xdg_cache_home_when_it_is_absolute() {
        // XDG_CACHE_HOME can't be set from a test without `unsafe`: Env::with takes its value.
        let home = Path::new("/home/u");
        assert_eq!(
            Env::with(home, Some("/xdg".into()), &test_context()).cache,
            Path::new("/xdg/cantainer/build")
        );
        for relative in [Some("xdg".into()), None] {
            assert_eq!(
                Env::with(home, relative, &test_context()).cache,
                home.join(".cache/cantainer/build")
            );
        }
        let _ = Env::new(home, &test_context());
        // Any path survives the trip into the strip manifest and back.
        for p in ["/tmp/a\"b", "/tmp/it's", "/tmp/a'b\"c", "/tmp/plain"] {
            let v: toml::Table = toml::from_str(&format!("x = {}", toml_string(p))).expect("toml");
            assert_eq!(v["x"].as_str(), Some(p));
        }
        assert!(is_license_name("pkg/COPYING-GPL"));
        assert!(!is_license_name("README"));
    }
}
