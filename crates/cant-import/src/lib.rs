//! The engine behind `cant import` (design/CAN-IMPORT.md, Phase 15): a package reference, the
//! descriptor an adapter builds from the registry's documents, and a pure planner that turns
//! them into an import plan and a draft Canfile for the ordinary builder (`cant-build`).
//!
//! Since 15.3 the skeleton: references and canonical identity ([`reference`]), the descriptor
//! ([`descriptor`]), metadata sources, live and recorded ([`source`]), and the planner
//! ([`plan`]). Since 15.4 the npm adapter ([`npm`]), since 15.5 the PyPI one ([`pypi`]), since 15.6
//! GitHub releases ([`github`]).

#![forbid(unsafe_code)]

/// Discovery for the Can Factory: the MCP Registry and the backlog (15.7).
pub mod catalog;
pub mod descriptor;
/// The GitHub releases adapter (archives need the builder's code: Linux and macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod github;
/// The Can Factory's metrics, one row a day (15.9).
pub mod metrics;
/// The npm adapter (unpacking needs the builder's archive code: Linux and macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod npm;
pub mod plan;
/// The PyPI adapter (reading wheels needs the builder's archive code: Linux and macOS).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod pypi;
/// The Can Factory's queue (15.7).
pub mod queue;
pub mod reference;
pub mod source;

pub use descriptor::PackageDescriptor;
pub use plan::{ImportPlan, Status, plan_import};
pub use reference::PackageRef;

/// Lowercase hex SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
