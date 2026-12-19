//! The only unsafe code in shipped builds: functions of macOS's libsystem_sandbox and
//! libsandbox (both part of every macOS), behind a safe API. Documented exception to
//! `forbid(unsafe_code)` (CLAUDE.md, "Hard constraints"; design/research/MACOS.md §8).
//!
//! - `sandbox_check(pid, NULL, 0)`: 1 when the process is already sandboxed;
//!   `sandbox_check(pid, "file-read-data", SANDBOX_FILTER_PATH, path)`: 0 when that process's
//!   sandbox allows reading `path`, 1 when it refuses (a supervisor finding a cant's processes,
//!   12.12).
//! - `sandbox_init_with_parameters(profile, 0, params, &error)`: compiles an SBPL profile and
//!   applies it to the calling process, for good; inherited across `fork` and `execve`.
//!   `params` is a flat `{key, value, …, NULL}` array, read by `(param "key")`.
//! - `sandbox_free_error(error)`: frees the message of a failed `sandbox_init_*`.
//!
//! For the compiled-profile cache (step 12.9, `super::cache`):
//! - `sandbox_create_params`, `sandbox_set_param`, `sandbox_free_params`: the parameters of a
//!   compile.
//! - `sandbox_compile_string(profile, params, &error)`: compiles a profile into the bytecode the
//!   kernel enforces, without applying it; `sandbox_free_profile` frees the result.
//! - `sandbox_apply(&profile)`: applies compiled bytecode to the calling process, as
//!   `sandbox_init_with_parameters` does after its own compile. The kernel checks the bytecode
//!   and refuses what it can't read (EINVAL).
//!
//! Apple deprecated these without a replacement and declares none of the compile functions in
//! a public header; Chromium, Firefox and Nix call the first three the same way, WebKit
//! (`SandboxSPI.h`) the compile functions and `sandbox_profile_t`, whose layout is private:
//! [`compile`] checks the shape it gets, and the cache keys entries by the macOS build.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr;

use super::profile::Profile;

unsafe extern "C" {
    fn sandbox_check(pid: c_int, operation: *const c_char, filter_type: c_int, ...) -> c_int;
    fn sandbox_init_with_parameters(
        profile: *const c_char,
        flags: u64,
        parameters: *const *const c_char,
        errorbuf: *mut *mut c_char,
    ) -> c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

/// WebKit's `sandbox_profile_t`: a builtin profile's name, or compiled bytecode.
#[repr(C)]
struct SandboxProfile {
    builtin: *mut c_char,
    data: *const u8,
    size: usize,
}

#[link(name = "sandbox", kind = "dylib")]
unsafe extern "C" {
    fn sandbox_create_params() -> *mut c_void;
    fn sandbox_set_param(params: *mut c_void, key: *const c_char, value: *const c_char) -> c_int;
    fn sandbox_free_params(params: *mut c_void);
    fn sandbox_compile_string(
        profile: *const c_char,
        params: *mut c_void,
        errorbuf: *mut *mut c_char,
    ) -> *mut SandboxProfile;
    fn sandbox_free_profile(profile: *mut SandboxProfile);
    fn sandbox_apply(profile: *const SandboxProfile) -> c_int;
}

/// The largest bytecode [`compile`] accepts (and the cache keeps): far above any profile
/// `cant` writes (a few KB).
pub const MAX_COMPILED: usize = 1 << 20;

/// Whether this process is already in a sandbox (one it can't add another to).
pub fn already_sandboxed() -> bool {
    let pid = std::process::id() as c_int;
    // SAFETY: a NULL operation with filter type 0 (SANDBOX_FILTER_NONE) asks only whether `pid`
    // is sandboxed and reads no variadic arguments; `pid` is this process.
    unsafe { sandbox_check(pid, ptr::null(), 0) == 1 }
}

/// Whether process `pid` is in a cant's sandbox whose profile allows reading `member` (an empty
/// file its supervisor made, a parameter of that run's profile): it is sandboxed, its sandbox
/// allows `member` and refuses `other`, a second such file no profile names. A sandbox that
/// allows everything allows `other` too, so it doesn't count. Both files must exist:
/// `sandbox_check` answers "refused" for a missing path whatever the profile says. False for a
/// process that is gone.
pub fn in_sandbox_of(pid: i32, member: &std::path::Path, other: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    /// libsandbox's `SANDBOX_FILTER_PATH`: the variadic argument is a path.
    const SANDBOX_FILTER_PATH: c_int = 1;
    let (Ok(member), Ok(other)) = (
        CString::new(member.as_os_str().as_bytes()),
        CString::new(other.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    let read = c"file-read-data";
    // SAFETY: a NULL operation with filter type 0 reads no variadic argument; with
    // SANDBOX_FILTER_PATH the one variadic argument is a NUL-terminated path, and `read`,
    // `member` and `other` live until the calls return. Any `pid` is fine: a process that is
    // gone (or was never there) gives -1.
    unsafe {
        sandbox_check(pid, ptr::null(), 0) == 1
            && sandbox_check(pid, read.as_ptr(), SANDBOX_FILTER_PATH, member.as_ptr()) == 0
            && sandbox_check(pid, read.as_ptr(), SANDBOX_FILTER_PATH, other.as_ptr()) == 1
    }
}

/// Applies `profile` to this process. Irreversible: on success every later action of this
/// process and of everything it starts is checked against it.
pub fn apply(profile: &Profile) -> Result<(), String> {
    let (text, owned) = c_strings(profile)?;
    let mut params: Vec<*const c_char> = owned.iter().map(|s| s.as_ptr()).collect();
    params.push(ptr::null());
    let mut error: *mut c_char = ptr::null_mut();
    // SAFETY: `text` and every string `params` points to live in `text` and `owned` until the
    // call returns; `params` ends with NULL as the function requires; `error` is a valid place
    // for the function to store a message it allocates.
    let status =
        unsafe { sandbox_init_with_parameters(text.as_ptr(), 0, params.as_ptr(), &mut error) };
    if status == 0 {
        return Ok(());
    }
    Err(take_error(error)
        .unwrap_or_else(|| format!("sandbox_init_with_parameters returned {status}")))
}

/// The profile's text and its parameters (key, value, key, …) as C strings.
fn c_strings(profile: &Profile) -> Result<(CString, Vec<CString>), String> {
    let text = CString::new(profile.text.as_str()).map_err(|_| "the profile contains NUL")?;
    let mut owned = Vec::with_capacity(profile.params.len() * 2);
    for (k, v) in &profile.params {
        owned.push(CString::new(k.as_str()).map_err(|_| format!("parameter {k} contains NUL"))?);
        owned.push(CString::new(v.as_str()).map_err(|_| format!("{v:?} contains NUL"))?);
    }
    Ok((text, owned))
}

/// Takes and frees a libsandbox error message (`None` when there is none).
fn take_error(error: *mut c_char) -> Option<String> {
    if error.is_null() {
        return None;
    }
    // SAFETY: `error` is a NUL-terminated string allocated by libsandbox, read once here and
    // then freed with the function made for it, never used again.
    let message = unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .trim()
        .to_string();
    // SAFETY: as above.
    unsafe { sandbox_free_error(error) };
    Some(message)
}

/// Compiles `profile`, its parameters written in, into the bytecode [`apply_compiled`] takes.
/// Applies nothing. Refuses a result whose shape isn't the one known (a builtin name, or no or
/// oversized bytecode), so a changed private layout is never cached.
pub fn compile(profile: &Profile) -> Result<Vec<u8>, String> {
    let (text, owned) = c_strings(profile)?;
    // SAFETY: takes no arguments; returns an object owned here, or NULL.
    let params = unsafe { sandbox_create_params() };
    if params.is_null() {
        return Err("sandbox_create_params failed".into());
    }
    for pair in owned.chunks(2) {
        // SAFETY: `params` is the live object created above; both strings live in `owned`
        // until after the compile, which copies what it needs.
        if unsafe { sandbox_set_param(params, pair[0].as_ptr(), pair[1].as_ptr()) } != 0 {
            // SAFETY: `params` came from `sandbox_create_params` and is freed once.
            unsafe { sandbox_free_params(params) };
            return Err(format!("sandbox_set_param failed for {:?}", pair[0]));
        }
    }
    let mut error: *mut c_char = ptr::null_mut();
    // SAFETY: `text` lives until the call returns, `params` is live, and `error` is a valid
    // place for a message libsandbox allocates.
    let compiled = unsafe { sandbox_compile_string(text.as_ptr(), params, &mut error) };
    // SAFETY: `params` came from `sandbox_create_params`; the compile no longer needs it.
    unsafe { sandbox_free_params(params) };
    if compiled.is_null() {
        return Err(take_error(error).unwrap_or_else(|| "sandbox_compile_string failed".into()));
    }
    // SAFETY: a non-NULL result points to a `sandbox_profile_t` libsandbox allocated, alive
    // until `sandbox_free_profile` below; its bytecode is `size` bytes at `data`.
    let result = unsafe {
        let p = &*compiled;
        if !p.builtin.is_null() || p.data.is_null() || p.size == 0 || p.size > MAX_COMPILED {
            Err(format!(
                "sandbox_compile_string returned an unexpected profile ({} bytes)",
                p.size
            ))
        } else {
            Ok(std::slice::from_raw_parts(p.data, p.size).to_vec())
        }
    };
    // SAFETY: `compiled` came from `sandbox_compile_string` and is freed once, after the copy.
    unsafe { sandbox_free_profile(compiled) };
    result
}

/// Applies bytecode from [`compile`] (fresh or cached) to this process. Irreversible, as
/// [`apply`]. Bytecode the kernel can't read is refused and nothing is applied.
pub fn apply_compiled(bytecode: &[u8]) -> Result<(), String> {
    if bytecode.is_empty() || bytecode.len() > MAX_COMPILED {
        return Err(format!("{} bytes of bytecode", bytecode.len()));
    }
    let profile = SandboxProfile {
        builtin: ptr::null_mut(),
        data: bytecode.as_ptr(),
        size: bytecode.len(),
    };
    // SAFETY: `profile` points at `bytecode`, alive for the call; libsandbox only reads it.
    match unsafe { sandbox_apply(&profile) } {
        0 => Ok(()),
        _ => Err(format!(
            "sandbox_apply: {}",
            std::io::Error::last_os_error()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_process_is_not_sandboxed() {
        assert!(!already_sandboxed());
    }

    #[test]
    fn an_unsandboxed_or_missing_process_is_no_cants_member() {
        let (m, o) = (
            std::path::Path::new("/private/var/empty/cant-member-a"),
            std::path::Path::new("/private/var/empty/cant-member-b"),
        );
        assert!(!in_sandbox_of(std::process::id() as i32, m, o));
        assert!(!in_sandbox_of(i32::MAX, m, o));
        assert!(!in_sandbox_of(1, std::path::Path::new("/a\0b"), o));
    }

    #[test]
    fn a_profile_that_does_not_compile_is_refused_with_libsandboxs_message() {
        // Fails while compiling, so nothing is applied to the test process.
        let bad = Profile {
            text: "(version 1)\n(allow no-such-operation)\n".into(),
            params: Vec::new(),
        };
        let e = apply(&bad).expect_err("refused");
        assert!(e.contains("no-such-operation"), "{e}");
        assert!(!already_sandboxed());
        let nul = Profile {
            text: "(version 1)\0".into(),
            params: Vec::new(),
        };
        assert!(apply(&nul).expect_err("refused").contains("NUL"));
        let nul = Profile {
            text: "(version 1)".into(),
            params: vec![("K".into(), "a\0b".into())],
        };
        assert!(apply(&nul).expect_err("refused").contains("NUL"));
        let nul = Profile {
            text: "(version 1)".into(),
            params: vec![("K\0".into(), "v".into())],
        };
        assert!(apply(&nul).expect_err("refused").contains("NUL"));
    }

    #[test]
    fn a_profile_compiles_to_bytecode_without_being_applied() {
        let p = Profile {
            text: "(version 1)\n(allow default)\n(deny file-read* (literal (param \"S\")))\n"
                .into(),
            params: vec![("S".into(), "/private/etc/hosts".into())],
        };
        let a = compile(&p).expect("compiles");
        assert!(!a.is_empty() && a.len() <= MAX_COMPILED);
        assert!(!already_sandboxed());
        // The parameter is part of the bytecode.
        let other = Profile {
            params: vec![("S".into(), "/private/etc/passwd".into())],
            ..p.clone()
        };
        assert_ne!(compile(&other).expect("compiles"), a);
    }

    #[test]
    fn lints_profiles_compile() {
        use crate::darwin::profile::{Extras, marker, profile};
        use cant_policy::{Access, Grant, Origin, Policy};
        let mut policy = Policy::default();
        policy.add(Grant {
            path: "/usr/bin/true".into(),
            access: Access::RX,
            origin: Origin::Manifest,
            create: false,
            dir: false,
        });
        policy.network = true;
        let lint = Extras {
            lint_tag: Some("t0a1".into()),
            ..Extras::default()
        };
        compile(&profile(&policy, &lint)).expect("a linted run's profile compiles");
        let supervised = Extras {
            member: Some("/private/var/empty/cant-member-0a1b".into()),
            ..Extras::default()
        };
        compile(&profile(&policy, &supervised)).expect("a supervised run's profile compiles");
        compile(&marker("t0a1", std::path::Path::new("/private/tmp/m")))
            .expect("the marker compiles");
        assert!(!already_sandboxed());
    }

    #[test]
    fn a_compile_error_is_libsandboxs_message() {
        let bad = Profile {
            text: "(version 1)\n(allow no-such-operation)\n".into(),
            params: Vec::new(),
        };
        assert!(
            compile(&bad)
                .expect_err("refused")
                .contains("no-such-operation")
        );
        let unset = Profile {
            text: "(version 1)\n(allow file-read* (literal (param \"MISSING\")))\n".into(),
            params: Vec::new(),
        };
        assert!(compile(&unset).is_err());
        let nul = Profile {
            text: "(version 1)".into(),
            params: vec![("K".into(), "a\0b".into())],
        };
        assert!(compile(&nul).expect_err("refused").contains("NUL"));
        assert!(!already_sandboxed());
    }

    #[test]
    fn empty_or_oversized_bytecode_is_refused_before_libsandbox() {
        assert!(apply_compiled(&[]).is_err());
        assert!(apply_compiled(&vec![0; MAX_COMPILED + 1]).is_err());
        assert!(!already_sandboxed());
    }
}
