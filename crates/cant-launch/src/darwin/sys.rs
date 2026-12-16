//! The only unsafe code in shipped builds: three functions of macOS's libsystem_sandbox (part
//! of libSystem, linked into every program), behind a safe API. Documented exception to
//! `forbid(unsafe_code)` (CLAUDE.md, "Hard constraints"; design/research/MACOS.md §8).
//!
//! - `sandbox_check(pid, NULL, 0)`: 1 when the process is already sandboxed.
//! - `sandbox_init_with_parameters(profile, 0, params, &error)`: compiles an SBPL profile and
//!   applies it to the calling process, for good; inherited across `fork` and `execve`.
//!   `params` is a flat `{key, value, …, NULL}` array, read by `(param "key")`.
//! - `sandbox_free_error(error)`: frees the message of a failed `sandbox_init_*`.
//!
//! Apple deprecated these without a replacement and doesn't declare
//! `sandbox_init_with_parameters` in a public header; Chromium, Firefox and Nix call them the
//! same way. The signatures are those projects' declarations.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int};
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

/// Whether this process is already in a sandbox (one it can't add another to).
pub fn already_sandboxed() -> bool {
    let pid = std::process::id() as c_int;
    // SAFETY: a NULL operation with filter type 0 (SANDBOX_FILTER_NONE) asks only whether `pid`
    // is sandboxed and reads no variadic arguments; `pid` is this process.
    unsafe { sandbox_check(pid, ptr::null(), 0) == 1 }
}

/// Applies `profile` to this process. Irreversible: on success every later action of this
/// process and of everything it starts is checked against it.
pub fn apply(profile: &Profile) -> Result<(), String> {
    let text = CString::new(profile.text.as_str()).map_err(|_| "the profile contains NUL")?;
    let mut owned = Vec::with_capacity(profile.params.len() * 2);
    for (k, v) in &profile.params {
        owned.push(CString::new(k.as_str()).map_err(|_| format!("parameter {k} contains NUL"))?);
        owned.push(CString::new(v.as_str()).map_err(|_| format!("{v:?} contains NUL"))?);
    }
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
    if error.is_null() {
        return Err(format!("sandbox_init_with_parameters returned {status}"));
    }
    // SAFETY: on failure `error` is a NUL-terminated string allocated by libsandbox, read once
    // here and then freed with the function made for it, never used again.
    let message = unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .trim()
        .to_string();
    // SAFETY: as above; `error` came from `sandbox_init_with_parameters`.
    unsafe { sandbox_free_error(error) };
    Err(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_process_is_not_sandboxed() {
        assert!(!already_sandboxed());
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
}
