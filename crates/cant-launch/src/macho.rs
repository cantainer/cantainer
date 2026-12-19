//! Enough of Mach-O for two things, read by hand as `linux/elf.rs` reads ELF:
//!
//! - whether a file of a darwin can will run on Apple silicon ([`check`]): it must hold arm64
//!   code and carry a code signature, or the kernel kills it at start (exit 137). `cant build`
//!   keeps upstream bytes and signatures (it never strips or re-signs a darwin file), so an
//!   unsigned file is refused when the can is made, not when it runs;
//! - which libraries a program outside macOS loads ([`resolve`], 12.14): Homebrew's `git`
//!   links `/opt/homebrew/opt/pcre2/lib/libpcre2-8.0.dylib`, which a cant may read only if it
//!   is granted, as Linux grants an ELF program's libraries.
//!
//! Compiled on every platform: `cant build` checks darwin programs on Linux, and the tests run
//! everywhere.

use std::collections::{BTreeSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_CODE_SIGNATURE: u32 = 0x1d;
/// Load commands naming a library the image loads: `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`
/// (missing is fine), `LC_REEXPORT_DYLIB`, `LC_LAZY_LOAD_DYLIB`, `LC_LOAD_UPWARD_DYLIB`.
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
/// A directory `@rpath/` names are looked up in.
const LC_RPATH: u32 = 0x8000_001c;
/// Libraries a program may pull in, at most: a bound on what a broken tree makes us walk.
const MAX_LIBS: usize = 1024;
/// File types that hold code the system loads: executables, dylibs, the dynamic linker,
/// bundles (plugins, Python's extension modules). Object files and debug symbols never run.
const LOADED: [u32; 4] = [0x2, 0x6, 0x7, 0x8];
/// More load commands than any real file has; a bound on what a broken file makes us read.
const MAX_COMMANDS_SIZE: u32 = 16 << 20;
/// A universal file lists a handful of architectures.
const MAX_SLICES: u32 = 64;

/// What a file is, for a darwin can.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not a Mach-O file (data, a script, ...).
    NotMachO,
    /// A Mach-O file the system never runs (an object file, debug symbols).
    NotLoaded,
    /// arm64 code with a code signature.
    Runs,
}

/// Reads the file at `path` (see [`check`]).
pub fn check_file(path: &Path) -> Result<Verdict, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    check(&mut f).map_err(|why| format!("{}: {why}", path.display()))
}

/// Whether the Mach-O file `r` will run on Apple silicon: thin arm64, or universal with an
/// arm64 slice, and signed. Refuses anything else that looks like Mach-O, with the reason.
pub fn check(r: &mut (impl Read + Seek)) -> Result<Verdict, String> {
    match arm64_slice(r)? {
        None => Ok(Verdict::NotMachO),
        Some(at) => thin(r, at),
    }
}

/// Where the arm64 code of `r` starts: 0 for a thin 64-bit Mach-O (whatever its CPU, which
/// the caller checks), the slice's offset in a universal file; `None` when it isn't Mach-O.
fn arm64_slice(r: &mut (impl Read + Seek)) -> Result<Option<u64>, String> {
    let Some(head) = read_at(r, 0, 8)? else {
        return Ok(None);
    };
    let le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    if le == MH_MAGIC_64 {
        return Ok(Some(0));
    }
    if be != FAT_MAGIC && be != FAT_MAGIC_64 {
        return Ok(None);
    }
    let wide = be == FAT_MAGIC_64;
    let count = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    // Java class files share FAT_MAGIC; their next field is a version, far above any count.
    if count == 0 || count > MAX_SLICES {
        return Ok(None);
    }
    let entry = if wide { 32 } else { 20 };
    for i in 0..u64::from(count) {
        let a = read_at(r, 8 + i * entry, entry as usize)?.ok_or("truncated universal header")?;
        let be32 = |at: usize| u32::from_be_bytes([a[at], a[at + 1], a[at + 2], a[at + 3]]);
        if be32(0) != CPU_TYPE_ARM64 {
            continue;
        }
        let offset = if wide {
            u64::from_be_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]])
        } else {
            u64::from(be32(8))
        };
        let Some(magic) = read_at(r, offset, 4)? else {
            return Err("truncated arm64 slice".into());
        };
        if u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]) != MH_MAGIC_64 {
            return Err("the arm64 slice is not a 64-bit Mach-O".into());
        }
        return Ok(Some(offset));
    }
    Err("a universal Mach-O without arm64 code: it can't run on Apple silicon".into())
}

fn le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// One load command: its `cmd` and its bytes (header included).
type Command = (u32, Vec<u8>);

/// The load commands of the 64-bit Mach-O at `at`; `None` for a file the system never loads
/// (an object file, debug symbols).
fn commands(r: &mut (impl Read + Seek), at: u64) -> Result<Option<Vec<Command>>, String> {
    let h = read_at(r, at, 32)?.ok_or("truncated Mach-O header")?;
    let (cputype, filetype, ncmds, sizeofcmds) =
        (le32(&h, 4), le32(&h, 12), le32(&h, 16), le32(&h, 20));
    if !LOADED.contains(&filetype) {
        return Ok(None);
    }
    if cputype != CPU_TYPE_ARM64 {
        return Err("a Mach-O without arm64 code: it can't run on Apple silicon".into());
    }
    if sizeofcmds > MAX_COMMANDS_SIZE {
        return Err("Mach-O load commands too large".into());
    }
    let cmds = read_at(r, at + 32, sizeofcmds as usize)?.ok_or("truncated Mach-O load commands")?;
    let mut out = Vec::new();
    let mut off = 0usize;
    for _ in 0..ncmds {
        if off + 8 > cmds.len() {
            return Err("truncated Mach-O load commands".into());
        }
        let (cmd, size) = (le32(&cmds, off), le32(&cmds, off + 4) as usize);
        if size < 8 {
            return Err("a Mach-O load command smaller than its header".into());
        }
        let end = off.checked_add(size).filter(|e| *e <= cmds.len());
        let Some(end) = end else {
            return Err("truncated Mach-O load commands".into());
        };
        out.push((cmd, cmds[off..end].to_vec()));
        off = end;
    }
    Ok(Some(out))
}

/// A 64-bit Mach-O at `at`.
fn thin(r: &mut (impl Read + Seek), at: u64) -> Result<Verdict, String> {
    let Some(cmds) = commands(r, at)? else {
        return Ok(Verdict::NotLoaded);
    };
    if cmds.iter().any(|(cmd, _)| *cmd == LC_CODE_SIGNATURE) {
        return Ok(Verdict::Runs);
    }
    Err(
        "an unsigned Mach-O: Apple silicon kills it at start (sign it upstream, or use a \
         signed release)"
            .into(),
    )
}

/// A library an image loads, by its install name (`/opt/homebrew/opt/pcre2/lib/…`,
/// `@rpath/libfoo.dylib`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dylib {
    pub name: String,
    /// `LC_LOAD_WEAK_DYLIB`: the image starts without it.
    pub weak: bool,
}

/// What an image links, from its arm64 code: the libraries it loads and its run-path list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Links {
    pub dylibs: Vec<Dylib>,
    /// `LC_RPATH` entries, in order (`@loader_path/../lib`, `/opt/homebrew/opt/pcre2/lib`).
    pub rpaths: Vec<String>,
}

/// The NUL-terminated string a load command points to: its offset is the `u32` at byte 8 of
/// the command, counted from the command's start, and the string ends inside the command.
fn command_string(cmd: &[u8]) -> Result<String, String> {
    if cmd.len() < 12 {
        return Err("a Mach-O load command too small for its string".into());
    }
    let at = le32(cmd, 8) as usize;
    let rest = cmd
        .get(at..)
        .ok_or("a Mach-O load command's string is outside it")?;
    let end = rest
        .iter()
        .position(|b| *b == 0)
        .ok_or("a Mach-O load command's string isn't terminated")?;
    String::from_utf8(rest[..end].to_vec())
        .map_err(|_| "a Mach-O load command's string isn't UTF-8".to_string())
}

/// What the image `r` links; `None` when it isn't Mach-O or isn't loaded code.
pub fn links(r: &mut (impl Read + Seek)) -> Result<Option<Links>, String> {
    let Some(at) = arm64_slice(r)? else {
        return Ok(None);
    };
    let Some(cmds) = commands(r, at)? else {
        return Ok(None);
    };
    let mut out = Links::default();
    for (cmd, bytes) in cmds {
        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB => out.dylibs.push(Dylib {
                name: command_string(&bytes)?,
                weak: cmd == LC_LOAD_WEAK_DYLIB,
            }),
            LC_RPATH => out.rpaths.push(command_string(&bytes)?),
            _ => {}
        }
    }
    Ok(Some(out))
}

/// Reads the file at `path` (see [`links`]).
pub fn links_file(path: &Path) -> Result<Option<Links>, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    links(&mut f).map_err(|why| format!("{}: {why}", path.display()))
}

/// A program's libraries outside macOS, found as dyld finds them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// Each library's real path, once, in the order found.
    pub libs: Vec<PathBuf>,
    /// Each library's path as it was found (through `/opt/homebrew/opt/NAME`, a symlink): the
    /// sandbox checks every link on the way, so the caller grants those too.
    pub found: Vec<PathBuf>,
    /// Install names of libraries that weren't found (weak ones aside).
    pub missing: Vec<String>,
}

/// Whether an install name is macOS's own: those live in the dyld shared cache (the files
/// aren't even on disk since macOS 11) and are readable to every cant already.
fn system(name: &str) -> bool {
    name.starts_with("/usr/lib/") || name.starts_with("/System/Library/")
}

/// `@executable_path/` and `@loader_path/` in `path`, for an image in `loader_dir`.
fn expand(path: &str, exe_dir: &Path, loader_dir: &Path) -> Option<PathBuf> {
    if let Some(rest) = path.strip_prefix("@executable_path/") {
        Some(exe_dir.join(rest))
    } else if let Some(rest) = path.strip_prefix("@loader_path/") {
        Some(loader_dir.join(rest))
    } else if path.starts_with('/') {
        Some(PathBuf::from(path))
    } else {
        None // relative to wherever the program was started: not resolved
    }
}

/// The libraries `program` loads that macOS doesn't provide, and theirs in turn, found as dyld
/// does: an absolute install name as it is; `@executable_path/` from the program's directory,
/// `@loader_path/` from the loading image's; `@rpath/` through the loading image's `LC_RPATH`s,
/// then the program's. Names under `/usr/lib` and `/System/Library` are the system's and
/// skipped. A program that isn't Mach-O (a script) has none.
pub fn resolve(program: &Path) -> Result<Resolved, String> {
    let program =
        std::fs::canonicalize(program).map_err(|e| format!("{}: {e}", program.display()))?;
    let root = Path::new("/");
    let exe_dir = program.parent().unwrap_or(root).to_path_buf();
    let Some(main) = links_file(&program)? else {
        return Ok(Resolved::default());
    };
    let main_rpaths: Vec<PathBuf> = main
        .rpaths
        .iter()
        .filter_map(|r| expand(r, &exe_dir, &exe_dir))
        .collect();
    let mut out = Resolved::default();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::from([program.clone()]);
    let mut queue: VecDeque<(PathBuf, Links)> = VecDeque::from([(program, main)]);
    while let Some((image, links)) = queue.pop_front() {
        let dir = image.parent().unwrap_or(root).to_path_buf();
        let own: Vec<PathBuf> = links
            .rpaths
            .iter()
            .filter_map(|r| expand(r, &exe_dir, &dir))
            .collect();
        for lib in &links.dylibs {
            if system(&lib.name) {
                continue;
            }
            let candidates: Vec<PathBuf> = match lib.name.strip_prefix("@rpath/") {
                Some(rest) => own
                    .iter()
                    .chain(&main_rpaths)
                    .map(|d| d.join(rest))
                    .collect(),
                None => expand(&lib.name, &exe_dir, &dir).into_iter().collect(),
            };
            let Some(found) = candidates.into_iter().find(|c| c.is_file()) else {
                if !lib.weak && !out.missing.contains(&lib.name) {
                    out.missing.push(lib.name.clone());
                }
                continue;
            };
            let real =
                std::fs::canonicalize(&found).map_err(|e| format!("{}: {e}", found.display()))?;
            if !out.found.contains(&found) {
                out.found.push(found);
            }
            if !seen.insert(real.clone()) {
                continue;
            }
            if out.libs.len() >= MAX_LIBS {
                return Err(format!("more than {MAX_LIBS} libraries"));
            }
            out.libs.push(real.clone());
            if let Some(next) = links_file(&real)? {
                queue.push_back((real, next));
            }
        }
    }
    Ok(out)
}

/// `len` bytes at `at`, or `None` when the file ends first.
fn read_at(r: &mut (impl Read + Seek), at: u64, len: usize) -> Result<Option<Vec<u8>>, String> {
    r.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(len);
    r.take(len as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok((buf.len() == len).then_some(buf))
}

/// Test fixtures: small Mach-O files, built byte by byte (`cant build`'s tests use them too).
#[doc(hidden)]
pub mod fixture {
    /// A thin 64-bit Mach-O of `filetype` for `cputype`, with a code signature load command
    /// when `signed` (and an `LC_UUID` either way).
    pub fn thin(cputype: u32, filetype: u32, signed: bool) -> Vec<u8> {
        let mut cmds = Vec::new();
        // LC_UUID (0x1b), 24 bytes.
        cmds.extend_from_slice(&0x1bu32.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&[7u8; 16]);
        if signed {
            // LC_CODE_SIGNATURE: dataoff, datasize (pointing nowhere; only its presence counts).
            cmds.extend_from_slice(&super::LC_CODE_SIGNATURE.to_le_bytes());
            cmds.extend_from_slice(&16u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
        }
        let ncmds: u32 = if signed { 2 } else { 1 };
        let mut out = Vec::new();
        for v in [
            super::MH_MAGIC_64,
            cputype,
            0,
            filetype,
            ncmds,
            cmds.len() as u32,
            0,
            0,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&cmds);
        out.extend_from_slice(b"code");
        out
    }

    /// A signed arm64 image of `filetype` (0x2 a program, 0x6 a library) that loads `dylibs`
    /// (`(name, weak)`) and searches `rpaths`.
    pub fn linking(filetype: u32, dylibs: &[(&str, bool)], rpaths: &[&str]) -> Vec<u8> {
        let string_cmd = |cmd: u32, header: usize, s: &str| {
            let mut c = Vec::new();
            let size = (header + s.len() + 1).div_ceil(8) * 8;
            c.extend_from_slice(&cmd.to_le_bytes());
            c.extend_from_slice(&(size as u32).to_le_bytes());
            c.extend_from_slice(&(header as u32).to_le_bytes());
            c.resize(header, 0); // dylib: timestamp and versions
            c.extend_from_slice(s.as_bytes());
            c.resize(size, 0);
            c
        };
        let mut cmds = Vec::new();
        let mut n = 0u32;
        for (name, weak) in dylibs {
            let cmd = if *weak {
                super::LC_LOAD_WEAK_DYLIB
            } else {
                super::LC_LOAD_DYLIB
            };
            cmds.extend(string_cmd(cmd, 24, name));
            n += 1;
        }
        for r in rpaths {
            cmds.extend(string_cmd(super::LC_RPATH, 12, r));
            n += 1;
        }
        cmds.extend_from_slice(&super::LC_CODE_SIGNATURE.to_le_bytes());
        cmds.extend_from_slice(&16u32.to_le_bytes());
        cmds.extend_from_slice(&[0u8; 8]);
        n += 1;
        let mut out = Vec::new();
        for v in [
            super::MH_MAGIC_64,
            super::CPU_TYPE_ARM64,
            0,
            filetype,
            n,
            cmds.len() as u32,
            0,
            0,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&cmds);
        out
    }

    /// A signed arm64 executable.
    pub fn arm64_program() -> Vec<u8> {
        thin(super::CPU_TYPE_ARM64, 0x2, true)
    }

    /// A universal file (32-bit header) with `slices`, each `(cputype, bytes)`.
    pub fn universal(slices: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&super::FAT_MAGIC.to_be_bytes());
        out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut offset = 4096u32;
        let mut bodies = Vec::new();
        for (cpu, bytes) in slices {
            for v in [*cpu, 0, offset, bytes.len() as u32, 12] {
                out.extend_from_slice(&v.to_be_bytes());
            }
            bodies.push((offset, bytes));
            offset += (bytes.len() as u32).div_ceil(4096) * 4096;
        }
        for (at, bytes) in bodies {
            out.resize(at as usize, 0);
            out.extend_from_slice(bytes);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::{arm64_program, thin, universal};
    use super::*;
    use std::io::Cursor;

    const X86_64: u32 = 0x0100_0007;

    fn verdict(bytes: &[u8]) -> Result<Verdict, String> {
        check(&mut Cursor::new(bytes))
    }

    #[test]
    fn signed_arm64_code_runs() {
        assert_eq!(verdict(&arm64_program()), Ok(Verdict::Runs));
        // A dylib and a bundle (a Python extension module) too.
        assert_eq!(verdict(&thin(CPU_TYPE_ARM64, 0x6, true)), Ok(Verdict::Runs));
        assert_eq!(verdict(&thin(CPU_TYPE_ARM64, 0x8, true)), Ok(Verdict::Runs));
        let fat = universal(&[
            (X86_64, thin(X86_64, 0x2, true)),
            (CPU_TYPE_ARM64, arm64_program()),
        ]);
        assert_eq!(verdict(&fat), Ok(Verdict::Runs));
    }

    #[test]
    fn unsigned_or_foreign_code_is_refused() {
        let e = verdict(&thin(CPU_TYPE_ARM64, 0x2, false)).expect_err("unsigned");
        assert!(e.contains("unsigned"), "{e}");
        let e = verdict(&thin(X86_64, 0x2, true)).expect_err("x86_64");
        assert!(e.contains("arm64"), "{e}");
        let fat = universal(&[(X86_64, thin(X86_64, 0x2, true))]);
        let e = verdict(&fat).expect_err("no arm64 slice");
        assert!(e.contains("universal"), "{e}");
        let fat = universal(&[(CPU_TYPE_ARM64, b"not mach-o at all".to_vec())]);
        let e = verdict(&fat).expect_err("bad slice");
        assert!(e.contains("not a 64-bit Mach-O"), "{e}");
    }

    #[test]
    fn files_that_never_run_or_arent_mach_o_pass() {
        assert_eq!(verdict(b"#!/bin/sh\n"), Ok(Verdict::NotMachO));
        assert_eq!(verdict(b"\x7fELF\x02\x01\x01\0"), Ok(Verdict::NotMachO));
        assert_eq!(verdict(b"tiny"), Ok(Verdict::NotMachO));
        // An object file, unsigned and for another CPU: never loaded.
        assert_eq!(verdict(&thin(X86_64, 0x1, false)), Ok(Verdict::NotLoaded));
        // A Java class file starts with FAT_MAGIC, then its version.
        assert_eq!(
            verdict(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65]),
            Ok(Verdict::NotMachO)
        );
    }

    #[test]
    fn broken_files_are_refused() {
        let good = arm64_program();
        let e = verdict(&good[..20]).expect_err("short header");
        assert!(e.contains("truncated Mach-O header"), "{e}");
        let e = verdict(&good[..40]).expect_err("short commands");
        assert!(e.contains("truncated Mach-O load commands"), "{e}");
        // More commands than bytes.
        let mut unsigned = thin(CPU_TYPE_ARM64, 0x2, false);
        unsigned[16..20].copy_from_slice(&3u32.to_le_bytes());
        let e = verdict(&unsigned).expect_err("runs past the commands");
        assert!(e.contains("truncated Mach-O load commands"), "{e}");
        // A zero-sized command would loop forever.
        let mut zero = thin(CPU_TYPE_ARM64, 0x2, false);
        zero[32 + 4..32 + 8].copy_from_slice(&0u32.to_le_bytes());
        zero[16..20].copy_from_slice(&2u32.to_le_bytes());
        let e = verdict(&zero).expect_err("zero size");
        assert!(e.contains("smaller than its header"), "{e}");
        let mut huge = good.clone();
        huge[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        let e = verdict(&huge).expect_err("huge");
        assert!(e.contains("too large"), "{e}");
        // A universal header cut short, and a slice past the end.
        let fat = universal(&[(CPU_TYPE_ARM64, arm64_program())]);
        let e = verdict(&fat[..12]).expect_err("short fat");
        assert!(e.contains("truncated universal header"), "{e}");
        let e = verdict(&fat[..4096]).expect_err("slice past end");
        assert!(e.contains("truncated arm64 slice"), "{e}");
    }

    #[test]
    fn wide_universal_files_are_read() {
        let body = arm64_program();
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
        fat.extend_from_slice(&1u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&64u64.to_be_bytes());
        fat.extend_from_slice(&(body.len() as u64).to_be_bytes());
        fat.extend_from_slice(&[0u8; 8]);
        fat.resize(64, 0);
        fat.extend_from_slice(&body);
        assert_eq!(verdict(&fat), Ok(Verdict::Runs));
    }

    #[test]
    fn every_kind_of_library_command_and_rpaths_are_read() {
        use super::fixture::linking;
        let bytes = linking(
            0x2,
            &[("/opt/a/liba.dylib", false), ("@rpath/libb.dylib", true)],
            &["@loader_path/../lib", "/opt/c"],
        );
        let l = links(&mut Cursor::new(&bytes))
            .expect("read")
            .expect("mach-o");
        assert_eq!(
            l.dylibs,
            [
                Dylib {
                    name: "/opt/a/liba.dylib".into(),
                    weak: false
                },
                Dylib {
                    name: "@rpath/libb.dylib".into(),
                    weak: true
                },
            ]
        );
        assert_eq!(l.rpaths, ["@loader_path/../lib", "/opt/c"]);
        // The other loading commands count as loads too.
        for cmd in [LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB] {
            let mut b = linking(0x6, &[("/x.dylib", false)], &[]);
            b[32..36].copy_from_slice(&cmd.to_le_bytes());
            let l = links(&mut Cursor::new(&b)).expect("read").expect("mach-o");
            assert_eq!(l.dylibs[0].name, "/x.dylib", "{cmd:#x}");
        }
        // A universal file: the arm64 slice's. Not Mach-O, or never loaded: nothing.
        let fat = universal(&[(X86_64, thin(X86_64, 0x2, true)), (CPU_TYPE_ARM64, bytes)]);
        assert_eq!(
            links(&mut Cursor::new(&fat))
                .expect("fat")
                .expect("mach-o")
                .rpaths
                .len(),
            2
        );
        assert_eq!(links(&mut Cursor::new(b"#!/bin/sh\n")), Ok(None));
        assert_eq!(links(&mut Cursor::new(&thin(X86_64, 0x1, false))), Ok(None));
    }

    #[test]
    fn broken_library_commands_are_refused() {
        use super::fixture::linking;
        let good = linking(0x2, &[("/x.dylib", false)], &[]);
        let read = |b: &[u8]| links(&mut Cursor::new(b)).map(|_| ());
        // The string's offset past the command, then no NUL, then not UTF-8.
        let mut past = good.clone();
        past[40..44].copy_from_slice(&999u32.to_le_bytes());
        assert!(read(&past).expect_err("past").contains("outside it"));
        let mut open = good.clone();
        let size = le32(&good, 36) as usize;
        for b in &mut open[32 + 24..32 + size] {
            *b = b'x';
        }
        assert!(read(&open).expect_err("open").contains("isn't terminated"));
        let mut odd = good.clone();
        odd[32 + 24] = 0xff;
        assert!(read(&odd).expect_err("odd").contains("UTF-8"));
        // A command too small to hold the offset, and one running past the end.
        let mut tiny = Vec::new();
        for v in [
            MH_MAGIC_64,
            CPU_TYPE_ARM64,
            0,
            0x2,
            1,
            8,
            0,
            0,
            LC_LOAD_DYLIB,
            8,
        ] {
            tiny.extend_from_slice(&v.to_le_bytes());
        }
        assert!(read(&tiny).expect_err("tiny").contains("too small"));
        let mut long = good.clone();
        long[36..40].copy_from_slice(&4096u32.to_le_bytes());
        assert!(read(&long).expect_err("long").contains("truncated"));
        assert!(links_file(Path::new("/no/such/file")).is_err());
    }

    /// A tree like Homebrew's: a program in a Cellar reached through a link, a library through
    /// an `opt` link, one through `@rpath`, one weak and missing, a system one, a cycle.
    #[test]
    fn libraries_are_found_as_dyld_finds_them() {
        use super::fixture::linking;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        let mk = |rel: &str, bytes: Vec<u8>| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(&p, bytes).expect("write");
            p
        };
        let opt_a = root.join("opt/a");
        let liba = mk(
            "Cellar/a/1/lib/liba.dylib",
            linking(
                0x6,
                &[
                    ("/usr/lib/libSystem.B.dylib", false),
                    ("@loader_path/libc.dylib", false),
                ],
                &[],
            ),
        );
        let libc = mk(
            "Cellar/a/1/lib/libc.dylib",
            // Back to liba: a cycle, walked once.
            linking(0x6, &[(liba.to_str().expect("utf-8"), false)], &[]),
        );
        let libb = mk("Cellar/b/2/lib/libb.dylib", linking(0x6, &[], &[]));
        let text = mk("Cellar/t/1/lib/libtext.dylib", b"not a library".to_vec());
        std::fs::create_dir_all(root.join("opt")).expect("mkdir");
        std::os::unix::fs::symlink(root.join("Cellar/a/1"), &opt_a).expect("link");
        let program = mk(
            "Cellar/tool/3/bin/tool",
            linking(
                0x2,
                &[
                    (opt_a.join("lib/liba.dylib").to_str().expect("utf-8"), false),
                    ("@rpath/libb.dylib", false),
                    // The same library twice, and a "library" that isn't Mach-O at all.
                    ("@rpath/libb.dylib", false),
                    (text.to_str().expect("utf-8"), false),
                    ("@rpath/libgone.dylib", true),
                    ("@executable_path/../lib/libmissing.dylib", false),
                    ("libbare.dylib", false),
                    (
                        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                        false,
                    ),
                ],
                &["@executable_path/../../../b/2/lib"],
            ),
        );
        let r = resolve(&program).expect("resolved");
        assert_eq!(
            r.libs,
            [liba.clone(), libb.clone(), text.clone(), libc.clone()]
        );
        // Every way a library was reached: through the `opt` link, the `@rpath` entry as
        // written, and the cycle's way back to liba by its real path.
        assert_eq!(
            r.found,
            [
                opt_a.join("lib/liba.dylib"),
                root.join("Cellar/tool/3/bin/../../../b/2/lib/libb.dylib"),
                text.clone(),
                libc.clone(),
                liba.clone(),
            ]
        );
        assert_eq!(
            r.missing,
            ["@executable_path/../lib/libmissing.dylib", "libbare.dylib"]
        );
        // A script has none; a program that isn't there is an error.
        let script = mk("bin/script", b"#!/bin/sh\n".to_vec());
        assert_eq!(resolve(&script), Ok(Resolved::default()));
        assert!(resolve(&root.join("nope")).is_err());
    }

    #[test]
    fn files_are_read_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("tool");
        std::fs::write(&p, arm64_program()).expect("write");
        assert_eq!(check_file(&p), Ok(Verdict::Runs));
        let e = check_file(&dir.path().join("missing")).expect_err("missing");
        assert!(e.contains("missing"), "{e}");
    }
}
