//! `canx`: run a published can. The same binary as `cant`, started under the name `canx` (a
//! symlink) or as `cant x`. It takes a registry reference or a short name, and otherwise runs
//! the can exactly as `cant run` does, except that an allow list it can't enforce is refused.

/// Where short names live: `canx server-memory` is `ghcr.io/cantainer/server-memory:latest`.
/// One namespace, defined here and nowhere else (no variable or file changes it), so a short
/// name can't be pointed at another registry.
pub const DEFAULT_NAMESPACE: &str = "ghcr.io/cantainer";

/// Whether `argv0` (the name `cant` was started under) is `canx`.
pub fn invoked_as_canx(argv0: &std::ffi::OsStr) -> bool {
    std::path::Path::new(argv0)
        .file_name()
        .is_some_and(|n| n == "canx")
}

/// The full registry reference for `r`: a registry reference as it is, a short name (`NAME`,
/// `NAME:TAG`, `NAME@sha256:...`) in [`DEFAULT_NAMESPACE`], or `SOURCE/NAME[:TAG|@DIGEST]` in
/// the namespace the user recorded for that source (`cant source add`); `:latest` when it
/// names neither a tag nor a digest. Anything else (a path, a cant's name with a `/`) is
/// refused: `canx` runs published cans; `cant run` runs local ones.
pub fn resolve(r: &str, sources: &[crate::sources::Source]) -> Result<String, String> {
    if cant_registry::is_reference(r) {
        return Ok(r.to_string());
    }
    let refuse = || {
        format!(
            "`{r}` isn't a published can (canx takes HOST/NAME:TAG, a short name such as \
             server-memory, or SOURCE/NAME for a source in cant source list; for a local can or \
             a cant, use cant run)"
        )
    };
    let (namespace, r) = match r.split_once('/') {
        Some((source, rest)) => match sources.iter().find(|s| s.name == source) {
            Some(s) if !rest.contains('/') => (s.namespace.as_str(), rest),
            _ => return Err(refuse()),
        },
        None => (DEFAULT_NAMESPACE, r),
    };
    let split = r.find([':', '@']).unwrap_or(r.len());
    let (name, rest) = r.split_at(split);
    if !short_name(name) {
        return Err(refuse());
    }
    let full = if rest.is_empty() {
        format!("{namespace}/{name}:latest")
    } else {
        format!("{namespace}/{name}{rest}")
    };
    cant_registry::parse(&full)
        .map(|_| full)
        .map_err(|e| e.to_string())
}

/// A repository name of one component: lowercase letters and digits, separated by single `.`,
/// `_` or runs of `-` (the OCI distribution rule), so never `..`, a leading dot or a slash.
fn short_name(s: &str) -> bool {
    let b = s.as_bytes();
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= 128
        && alnum(b[0])
        && alnum(b[b.len() - 1])
        && b.iter()
            .all(|&c| alnum(c) || matches!(c, b'.' | b'_' | b'-'))
        && !s.contains("..")
        && !s.contains("._")
        && !s.contains("_.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_names_live_in_one_namespace() {
        assert_eq!(
            resolve("server-memory", &[]).as_deref(),
            Ok("ghcr.io/cantainer/server-memory:latest")
        );
        assert_eq!(
            resolve("server-memory:2.2.1", &[]).as_deref(),
            Ok("ghcr.io/cantainer/server-memory:2.2.1")
        );
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            resolve(&format!("mcp-server-time@{digest}"), &[]),
            Ok(format!("ghcr.io/cantainer/mcp-server-time@{digest}"))
        );
        assert_eq!(
            resolve("context7", &[]).as_deref(),
            Ok("ghcr.io/cantainer/context7:latest")
        );
    }

    #[test]
    fn full_references_are_kept() {
        for r in [
            "ghcr.io/acme/tool:1.0",
            "localhost:5000/x/y:2",
            "registry.example.com/a@sha256:0123",
        ] {
            assert_eq!(resolve(r, &[]).as_deref(), Ok(r));
        }
    }

    #[test]
    fn paths_and_odd_names_are_refused() {
        for r in [
            "",
            "./git.can",
            "../x",
            "/abs/x",
            "a/b",
            "Server",
            ".hidden",
            "a..b",
            "-x",
            "x-",
            "a._b",
            "über",
            &"a".repeat(129),
        ] {
            let e = resolve(r, &[]).expect_err(r);
            assert!(e.contains("isn't a published can"), "{r}: {e}");
        }
        // A short name with a tag the registry rules refuse.
        assert!(resolve("x:bad tag", &[]).is_err());
        assert!(resolve("x@nope", &[]).is_err());
    }

    #[test]
    fn a_source_name_resolves_only_through_the_users_sources() {
        let acme = crate::sources::Source {
            name: "acme".into(),
            url: "https://acme.example/index.json".into(),
            namespace: "ghcr.io/acme/cans".into(),
            identity: "id".into(),
            issuer: "iss".into(),
        };
        let s = [acme];
        assert_eq!(
            resolve("acme/jq", &s).as_deref(),
            Ok("ghcr.io/acme/cans/jq:latest")
        );
        assert_eq!(
            resolve("acme/jq:1.8", &s).as_deref(),
            Ok("ghcr.io/acme/cans/jq:1.8")
        );
        for bad in ["acme/a/b", "acme/Jq", "acme/", "other/jq"] {
            let e = resolve(bad, &s).expect_err(bad);
            assert!(e.contains("cant source list"), "{bad}: {e}");
        }
        // Without that source, it's not a can.
        assert!(resolve("acme/jq", &[]).is_err());
    }

    #[test]
    fn only_the_name_canx_dispatches() {
        assert!(invoked_as_canx("canx".as_ref()));
        assert!(invoked_as_canx("/usr/bin/canx".as_ref()));
        assert!(!invoked_as_canx("cant".as_ref()));
        assert!(!invoked_as_canx("/opt/canx/cant".as_ref()));
        assert!(!invoked_as_canx("canx2".as_ref()));
        assert!(!invoked_as_canx("".as_ref()));
    }
}
