//! Enough of Mach-O to tell whether a file of a darwin can will run on Apple silicon: it must
//! hold arm64 code and carry a code signature, or the kernel kills it at start (exit 137).
//! `cant build` keeps upstream bytes and signatures (it never strips or re-signs a darwin
//! file), so an unsigned file is refused when the can is made, not when it runs.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_CODE_SIGNATURE: u32 = 0x1d;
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
    let Some(head) = read_at(r, 0, 8)? else {
        return Ok(Verdict::NotMachO);
    };
    let le = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let be = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    if le == MH_MAGIC_64 {
        return thin(r, 0);
    }
    if be != FAT_MAGIC && be != FAT_MAGIC_64 {
        return Ok(Verdict::NotMachO);
    }
    let wide = be == FAT_MAGIC_64;
    let count = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    // Java class files share FAT_MAGIC; their next field is a version, far above any count.
    if count == 0 || count > MAX_SLICES {
        return Ok(Verdict::NotMachO);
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
        return thin(r, offset);
    }
    Err("a universal Mach-O without arm64 code: it can't run on Apple silicon".into())
}

/// A 64-bit Mach-O at `at`.
fn thin(r: &mut (impl Read + Seek), at: u64) -> Result<Verdict, String> {
    let h = read_at(r, at, 32)?.ok_or("truncated Mach-O header")?;
    let le32 = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let (cputype, filetype, ncmds, sizeofcmds) =
        (le32(&h, 4), le32(&h, 12), le32(&h, 16), le32(&h, 20));
    if !LOADED.contains(&filetype) {
        return Ok(Verdict::NotLoaded);
    }
    if cputype != CPU_TYPE_ARM64 {
        return Err("a Mach-O without arm64 code: it can't run on Apple silicon".into());
    }
    if sizeofcmds > MAX_COMMANDS_SIZE {
        return Err("Mach-O load commands too large".into());
    }
    let cmds = read_at(r, at + 32, sizeofcmds as usize)?.ok_or("truncated Mach-O load commands")?;
    let mut off = 0usize;
    for _ in 0..ncmds {
        if off + 8 > cmds.len() {
            return Err("truncated Mach-O load commands".into());
        }
        let (cmd, size) = (le32(&cmds, off), le32(&cmds, off + 4) as usize);
        if cmd == LC_CODE_SIGNATURE {
            return Ok(Verdict::Runs);
        }
        if size < 8 {
            return Err("a Mach-O load command smaller than its header".into());
        }
        off += size;
    }
    Err(
        "an unsigned Mach-O: Apple silicon kills it at start (sign it upstream, or use a \
         signed release)"
            .into(),
    )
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
    fn files_are_read_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("tool");
        std::fs::write(&p, arm64_program()).expect("write");
        assert_eq!(check_file(&p), Ok(Verdict::Runs));
        let e = check_file(&dir.path().join("missing")).expect_err("missing");
        assert!(e.contains("missing"), "{e}");
    }
}
