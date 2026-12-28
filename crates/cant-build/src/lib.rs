//! The builder behind `cant build` (docs/reference/canfile.md; design/PLAN-MCP-CANS.md Phase 3):
//! reading and explaining a Canfile, `--lock`, and building with the `binary`, `node` and
//! `python` presets. A library since Phase 15.2 (design/CAN-IMPORT.md §2): the caller passes a
//! [`Context`] with the `cant` that runs package managers and `strip` sandboxed.

#![forbid(unsafe_code)]

/// Unpacking untrusted archives with limits (also `cant import`'s npm tarballs).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod archive;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod binary;
pub mod canfile;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod deb;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod debian;
/// Sizes and durations as `cant` prints them.
pub mod fmt;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod gomod;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod make;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod node;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod python;
/// Which wheels a can may use and the license a wheel's metadata names (also `cant import`'s).
pub mod wheels;

use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use make::{Context, build, check_program, lock};

use canfile::{Addition, LockState, Options, Recipe, Runtime, Source};

/// Whether `file://` sources are accepted: only in debug builds, and only when asked, so tests
/// can build from local files and a released `cant` never does.
pub fn allow_file_urls() -> bool {
    cfg!(debug_assertions) && std::env::var_os("CANT_BUILD_ALLOW_FILE_URLS").is_some()
}

/// A service's base URL: `default`, unless a debug build is pointed elsewhere through the
/// environment variable `var` (a local `file:///…` directory, so tests don't need the network).
/// A released `cant` always asks the real service.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn service_base(var: &str, default: &str) -> String {
    pick_base(std::env::var(var).ok(), cfg!(debug_assertions), default)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pick_base(set: Option<String>, debug: bool, default: &str) -> String {
    match set {
        Some(m) if debug && !m.is_empty() => m.trim_end_matches('/').to_string(),
        _ => default.to_string(),
    }
}

/// Reads and validates a Canfile.
pub fn read(path: &Path) -> Result<Recipe, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let opts = Options {
        allow_file_urls: allow_file_urls(),
    };
    canfile::parse(&text, opts).map_err(|problems| {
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
            Runtime::Python { version, build } => {
                format!("CPython {version} from python-build-standalone {build} (python preset)")
            }
        },
    );
    match &r.source {
        Source::Npm { package, version } => line("source:", &format!("npm {package}@{version}")),
        Source::Pypi { package, version } => line("source:", &format!("pypi {package}=={version}")),
        Source::Url { .. } => {
            for a in r.targets() {
                if let Some(u) = r.url_for(&a) {
                    let label = if canfile::is_darwin(&a) { "darwin" } else { &a };
                    line(&format!("{label}:"), &u);
                }
            }
        }
    }
    if let Some(l) = &c.build.license {
        line("license:", l);
    }
    for (name, v) in &c.build.overrides {
        line(
            "override:",
            &format!("{name} at {v}, wherever it is in the tree"),
        );
    }
    for (name, from) in &c.build.sources {
        line(
            "source of:",
            &format!("{name}: {from}'s source distribution, the same version"),
        );
    }
    let pinned = r
        .lock
        .as_ref()
        .map(|l| {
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
        })
        .filter(|p| !p.is_empty());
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
            Some(t) if t.mcp => {
                let mut s = String::from("MCP initialize + tools/list from an empty store");
                if !t.args.is_empty() {
                    s.push_str(&format!(
                        ", started with {:?} in an empty directory",
                        t.args
                    ));
                }
                if !t.env.is_empty() {
                    s.push_str(&format!(
                        ", with {} set for the test only",
                        t.env.keys().cloned().collect::<Vec<_>>().join(", ")
                    ));
                }
                if !t.grant.is_empty() {
                    s.push_str(&format!(", granting {}", t.grant.join(", ")));
                }
                if !t.home.is_empty() {
                    s.push_str(&format!(
                        ", in a throwaway home with {}",
                        t.home.keys().cloned().collect::<Vec<_>>().join(", ")
                    ));
                }
                s
            }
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

#[cfg(test)]
mod tests {
    use super::canfile::tests::{GITHUB, MEMORY};
    use super::canfile::{self, Lock, NpmPackage, Pinned};
    use super::*;

    fn explained(text: &str) -> String {
        let r = canfile::parse(text, Options::default()).expect("valid");
        explain(Path::new("recipes/x/Canfile"), &r)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn only_debug_builds_ask_another_service() {
        let local = || Some("file:///srv/proxy/".to_string());
        assert_eq!(pick_base(local(), true, "https://x"), "file:///srv/proxy");
        assert_eq!(pick_base(local(), false, "https://x"), "https://x");
        assert_eq!(
            pick_base(Some(String::new()), true, "https://x"),
            "https://x"
        );
        assert_eq!(pick_base(None, true, "https://x"), "https://x");
        assert_eq!(
            service_base("CANT_BUILD_NO_SUCH_SERVICE", "https://x"),
            "https://x"
        );
    }

    #[test]
    fn explain_shows_the_can_its_sources_and_the_label() {
        let m = explained(MEMORY);
        for want in [
            "runtime:    node 24.22.3 (node preset)",
            "source:     npm @modelcontextprotocol/server-memory@2.2.1",
            "license:    https://raw.githubusercontent.com/",
            "lock:       none yet; make it with: cant build --lock recipes/x/Canfile",
            "test:       MCP initialize + tools/list from an empty store\n",
            "  OPENSSL_CONF = \"/dev/null\"",
            "added by the node preset:\n  env set OPENSSL_CONF=/dev/null: Node reads",
            "  env pass HOME: os.homedir()",
        ] {
            assert!(m.contains(want), "{want}\n---\n{m}");
        }
        assert!(!m.contains("override:"), "{m}");
        let o = explained(&format!("{MEMORY}\n[build.overrides]\nzod = \"3.25.77\"\n"));
        assert!(
            o.contains("override:   zod at 3.25.77, wherever it is in the tree\n"),
            "{o}"
        );
        let g = explained(GITHUB);
        for want in [
            "runtime:    a native executable (binary preset)",
            "amd64:      https://github.com/github/github-mcp-server/releases/download/v2.3.0/github-mcp-server_Linux_x86_64.tar.gz",
            "with GITHUB_PERSONAL_ACCESS_TOKEN set for the test only",
            "added by the binary preset: nothing",
        ] {
            assert!(g.contains(want), "{want}\n---\n{g}");
        }
        let t = explained(&GITHUB.replacen(
            "mcp = true\nenv = { GITHUB_PERSONAL_ACCESS_TOKEN = \"test\" }",
            "run = [\"--version\"]",
            1,
        ));
        assert!(t.contains("test:       run with [\"--version\"]"), "{t}");
        let a = explained(&MEMORY.replacen("mcp = true\n", "mcp = true\nargs = [\".\"]\n", 1));
        assert!(
            a.contains("started with [\".\"] in an empty directory"),
            "{a}"
        );
        let h = explained(&MEMORY.replacen(
            "mcp = true\n",
            "mcp = true\nhome = { \".kube/config\" = \"x\", \".config/a\" = \"y\" }\n",
            1,
        ));
        assert!(
            h.contains("in a throwaway home with .config/a, .kube/config"),
            "{h}"
        );
        let g = explained(&MEMORY.replacen(
            "mcp = true\n",
            "mcp = true\ngrant = [\"~/.kube/config\", \"~/.aws:rw\"]\n",
            1,
        ));
        assert!(g.contains(", granting ~/.kube/config, ~/.aws:rw"), "{g}");
        let f = explained(canfile::tests::FETCH);
        for want in [
            "runtime:    CPython 3.12.16 from python-build-standalone 20261124 (python preset)",
            "source:     pypi mcp-server-fetch==2026.11.27",
            "env set PYTHONHOME=$CAN/opt/can/mcp-server-fetch/python",
            "env pass HOME",
        ] {
            assert!(f.contains(want), "{want}\n---\n{f}");
        }
        assert!(!f.contains("source of:"), "{f}");
        let s = explained(&format!(
            "{}\n[build.sources]\n\"psycopg-binary\" = \"psycopg-c\"\n",
            canfile::tests::FETCH
        ));
        assert!(
            s.contains(
                "source of:  psycopg-binary: psycopg-c's source distribution, the same version\n"
            ),
            "{s}"
        );
        let none = explained(&MEMORY.replacen("\n[test]\nmcp = true\n", "\n", 1));
        assert!(
            none.contains("none (cantainer/cans requires one)"),
            "{none}"
        );
    }

    #[test]
    fn explain_says_what_the_lock_pins_or_why_it_is_stale() {
        let r = canfile::parse(MEMORY, Options::default()).expect("valid");
        let pin = |u: &str| Pinned {
            url: u.into(),
            sha256: "0".repeat(64),
        };
        let lock = Lock {
            inputs: canfile::inputs(&r.canfile, &r.runtime, &r.source),
            runtime: [
                ("amd64".to_string(), pin("https://a")),
                ("arm64".to_string(), pin("https://b")),
            ]
            .into(),
            source: [("arm64".to_string(), pin("https://c"))].into(),
            license: Some(pin("https://d")),
            npm: [(
                "node_modules/zod".to_string(),
                NpmPackage {
                    version: "4.2.1".into(),
                    resolved: "https://e".into(),
                    integrity: "sha512-x".into(),
                    ..NpmPackage::default()
                },
            )]
            .into(),
            ..Lock::default()
        };
        let text = canfile::with_lock(MEMORY, &lock).expect("lock");
        let up = explained(&text);
        assert!(
            up.contains("matches the Canfile (pins runtime for amd64, arm64, source for arm64, 1 npm packages, license)"),
            "{up}"
        );
        let empty = canfile::with_lock(
            MEMORY,
            &Lock {
                inputs: lock.inputs.clone(),
                ..Lock::default()
            },
        )
        .expect("lock");
        assert!(explained(&empty).contains("matches the Canfile (pins nothing)"));
        let stale = explained(
            &text
                .replacen("version = \"2.2.1\"", "version = \"2.2.2\"", 1)
                .replacen("memory@2.2.1\"", "memory@2.2.2\"", 1),
        );
        assert!(
            stale.contains("STALE (made for other inputs: version: 2.2.1 -> 2.2.2;"),
            "{stale}"
        );
    }

    #[test]
    fn read_reports_every_problem_or_a_missing_file() {
        let dir = std::env::temp_dir().join(format!("cant-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let bad = dir.join("Canfile");
        std::fs::write(
            &bad,
            MEMORY
                .replacen("canfile_version = 0", "canfile_version = 9", 1)
                .replacen("node@24.22.3", "node@24", 1),
        )
        .expect("write");
        let e = read(&bad).map(|_| ()).expect_err("invalid");
        assert!(
            e.contains("is not a valid Canfile:\n  canfile_version 9"),
            "{e}"
        );
        assert!(e.contains("\n  build.runtime `node@24`"), "{e}");
        let e = read(&dir.join("missing")).map(|_| ()).expect_err("missing");
        assert!(e.contains("missing"), "{e}");
        std::fs::remove_dir_all(&dir).expect("rm");
        assert!(!allow_file_urls() || std::env::var_os("CANT_BUILD_ALLOW_FILE_URLS").is_some());
    }
}
