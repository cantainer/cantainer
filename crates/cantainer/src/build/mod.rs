//! `cant build`: makes a can from a Canfile (docs/CANFILE.md, docs/PLAN-MCP-CANS.md Phase 3).
//!
//! Step 3b: reading and explaining a Canfile. Downloading, locking and building follow.

pub mod canfile;

use std::path::Path;

use canfile::{Addition, LockState, Options, Recipe, Runtime, Source};

/// Reads and validates a Canfile.
pub fn read(path: &Path) -> Result<Recipe, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    canfile::parse(&text, Options::default()).map_err(|problems| {
        format!(
            "{} is not a valid Canfile:\n  {}",
            path.display(),
            problems.join("\n  ")
        )
    })
}

/// What `cant build --explain` prints: the can, its inputs, the lock's state and the full label,
/// with what the preset added marked as such.
pub fn explain(path: &Path, r: &Recipe) -> String {
    let c = &r.canfile;
    let mut out = String::new();
    let mut line = |k: &str, v: &str| out.push_str(&format!("{k:<12}{v}\n"));
    line(
        "canfile:",
        &format!(
            "{} (canfile_version {}, experimental)",
            path.display(),
            c.canfile_version
        ),
    );
    line(
        "can:",
        &format!("{} {}: {}", c.name, c.version, c.description),
    );
    line(
        "runtime:",
        &match &r.runtime {
            Runtime::Node { version } => format!("node {version} (node preset)"),
            Runtime::Binary => "a native executable (binary preset)".into(),
        },
    );
    match &r.source {
        Source::Npm { package, version } => line("source:", &format!("npm {package}@{version}")),
        Source::Url { arch, .. } => {
            for a in arch.keys() {
                if let Some(u) = r.source.url_for(&c.version, a) {
                    line(&format!("{a}:"), &u);
                }
            }
        }
    }
    if let Some(l) = &c.build.license {
        line("license:", l);
    }
    let pinned = r.lock.as_ref().map(|l| {
        let keys = |m: &std::collections::BTreeMap<String, canfile::Pinned>| {
            m.keys().cloned().collect::<Vec<_>>().join(", ")
        };
        let mut parts = Vec::new();
        if !l.runtime.is_empty() {
            parts.push(format!("runtime for {}", keys(&l.runtime)));
        }
        if !l.source.is_empty() {
            parts.push(format!("source for {}", keys(&l.source)));
        }
        if !l.npm.is_empty() {
            parts.push(format!("{} npm packages", l.npm.len()));
        }
        if l.license.is_some() {
            parts.push("license".into());
        }
        parts.join(", ")
    });
    line(
        "lock:",
        &match &r.lock_state {
            LockState::Missing => format!(
                "none yet; make it with: cant build --lock {}",
                path.display()
            ),
            LockState::UpToDate => format!(
                "matches the Canfile (pins {})",
                pinned.as_deref().unwrap_or("nothing")
            ),
            LockState::Stale(changed) => format!(
                "STALE (made for other inputs: {}); remake it with: cant build --lock {}",
                changed.join("; "),
                path.display()
            ),
        },
    );
    let m = &r.manifest;
    let argv: Vec<&str> = std::iter::once(m.entrypoint.path.as_str())
        .chain(m.entrypoint.args.iter().map(String::as_str))
        .collect();
    line("runs:", &argv.join(" "));
    line(
        "test:",
        &match &c.test {
            Some(t) if t.mcp && t.env.is_empty() => {
                "MCP initialize + tools/list from an empty store".into()
            }
            Some(t) if t.mcp => format!(
                "MCP initialize + tools/list from an empty store, with {} set for the test only",
                t.env.keys().cloned().collect::<Vec<_>>().join(", ")
            ),
            Some(t) => format!("run with {:?}", t.run.as_deref().unwrap_or_default()),
            None => "none (cantainer/cans requires one)".into(),
        },
    );
    out.push_str("\nlabel (the can's manifest, enforced by the kernel):\n");
    let text = toml::to_string(m).unwrap_or_default();
    for l in text.lines() {
        out.push_str(&format!("  {l}\n"));
    }
    if r.additions.is_empty() {
        out.push_str(&format!(
            "\nadded by the {} preset: nothing\n",
            r.runtime.preset()
        ));
    } else {
        out.push_str(&format!("\nadded by the {} preset:\n", r.runtime.preset()));
        for a in &r.additions {
            match a {
                Addition::EnvSet { name, value, why } => {
                    out.push_str(&format!("  env set {name}={value}: {why}\n"));
                }
                Addition::EnvPass { name, why } => {
                    out.push_str(&format!("  env pass {name}: {why}\n"));
                }
            }
        }
    }
    out
}
