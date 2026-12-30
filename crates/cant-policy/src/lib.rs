//! Capability model for Cantainer.
//!
//! - [`Access`]: coarse rights (`r`, `w`, `x`).
//! - [`Policy`]: what a cant may touch, and [`intersect`] for attenuation across exec.
//! - [`file_args`]: the powerbox, which finds the files named on a command line.
//! - [`Protected`]: credentials and persistence points no implicit grant may reach.
//! - [`Xdg`]: the user's configuration, data and state directories.
//! - [`Rights`]: what a can's manifest asks for, as a person approves it.
//! - [`build`]: turns a manifest plus a command line into a [`Policy`].
//!
//! This crate decides *what* is allowed. `cant-launch` makes the kernel enforce it.

#![forbid(unsafe_code)]

mod access;
mod build;
mod dirs;
mod policy;
mod powerbox;
mod protect;
mod rights;

pub use access::Access;
pub use build::{
    Built, Context, NIX_STORE, PolicyError, SYSTEM_BIN_DIRS, Skipped, UserGrant, build,
    display_path, find_program, find_program_or_on, links_on, program_dirs, program_dirs_text,
    resolve_entrypoint,
};
pub use dirs::Xdg;
pub use policy::{Grant, Origin, Policy, UserHostGrant, intersect, not_permitted_by, union_allow};
pub use powerbox::{FileArg, file_args, url_args};
pub use protect::{
    Collision, MACOS_READ_ONLY_HOME_PATHS, MACOS_SECRET_HOME_PATHS, Protected, ProtectedPath,
    READ_ONLY_HOME_PATHS, SECRET_HOME_PATHS,
};
pub use rights::{Line, Net, Rights, env_passes};
