//! `cant source`: catalogs besides Cantainer's (design/CAN-HUB-SOURCES.md, spec/catalog-format.md).
//!
//! The user's sources live in `$XDG_CONFIG_HOME/cantainer/sources.toml`, a protected path: no
//! cant can add or change one. Each records the catalog's URL, the namespace its cans live in
//! and who must have signed it, as the user gave them to `cant source add`.
//!
//! A source also names cans: `acme/foo` is `NAMESPACE/foo` with the namespace recorded here,
//! never one a catalog states later, so a catalog can't redirect a name. Adding a source trusts
//! nothing: running its cans still takes a `policy.toml` rule, their signature, pin and
//! approval. Cantainer's own catalog is built in and isn't in this file.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canx::DEFAULT_NAMESPACE;

/// The OIDC issuer of GitHub Actions' keyless signatures, `cant source add`'s default.
pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// The name of the built-in source, Cantainer's catalog.
pub const OFFICIAL: &str = "cantainer";

/// One catalog the user added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// How the source is named: `NAME/can` on the command line, and its cache's directory.
    pub name: String,
    /// The catalog, `https://…/index.json`; its signature is at the same URL plus
    /// `.sigstore.json`.
    pub url: String,
    /// `REGISTRY/PATH`: every can it lists is this, `/`, and its name.
    pub namespace: String,
    /// The keyless signer the catalog's attestation must name, and its issuer.
    pub identity: String,
    pub issuer: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default, rename = "source")]
    sources: Vec<Source>,
}

/// `config` is `$XDG_CONFIG_HOME` (`~/.config`).
pub fn path(config: &Path) -> PathBuf {
    config.join("cantainer").join("sources.toml")
}

/// The user's sources; none when the file doesn't exist. A file that breaks a rule (a hand
/// edit) is refused whole, with its path, rather than half used.
pub fn read(config: &Path) -> Result<Vec<Source>, String> {
    let file = path(config);
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", file.display())),
    };
    let parsed: File = toml::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    for (i, s) in parsed.sources.iter().enumerate() {
        check(s, &parsed.sources[..i]).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    Ok(parsed.sources)
}

/// Writes `sources` (already checked) in place of the file, atomically.
pub fn write(config: &Path, sources: &[Source]) -> Result<(), String> {
    let file = path(config);
    let fail = |e: std::io::Error| format!("{}: {e}", file.display());
    std::fs::create_dir_all(config.join("cantainer")).map_err(fail)?;
    // Each string as a TOML string (quoted and escaped), so the file reads back as written.
    let q = |s: &str| toml::Value::String(s.to_string()).to_string();
    let mut text = String::from(
        "# Catalogs besides Cantainer's, written by `cant source add`. A source only helps find\n\
         # cans: running one still takes a [[trust]] rule in policy.toml.\n",
    );
    for s in sources {
        text.push_str(&format!(
            "\n[[source]]\nname = {}\nurl = {}\nnamespace = {}\nidentity = {}\nissuer = {}\n",
            q(&s.name),
            q(&s.url),
            q(&s.namespace),
            q(&s.identity),
            q(&s.issuer)
        ));
    }
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    std::fs::write(&tmp, text).map_err(fail)?;
    std::fs::rename(&tmp, &file).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

/// A source's name: `[a-z0-9][a-z0-9-]{0,31}`, never a dot (so `NAME/can` can't be read as
/// `HOST/can`), and not `cantainer`, `localhost` or one of canx's reserved words.
pub fn check_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let ok = name.len() <= 32
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !ok {
        return Err(format!(
            "a source's name is 1 to 32 of a-z, 0-9 and -, starting with a letter or digit, \
             not {name:?}"
        ));
    }
    if name == OFFICIAL || name == "localhost" || crate::RESERVED.contains(&name) {
        return Err(format!("{name} can't name a source"));
    }
    Ok(())
}

/// A source's namespace: `REGISTRY/PATH`, outside Cantainer's (which the built-in trust rule
/// covers, every path below it included).
pub fn check_namespace(ns: &str) -> Result<(), String> {
    // A port in the registry host is fine; a tag or digest isn't.
    let path = ns.split_once('/').map_or("", |(_, p)| p);
    let well_formed = !ns.contains('@')
        && !path.is_empty()
        && !path.contains(':')
        && !ns.ends_with('/')
        && cant_registry::parse(&format!("{ns}/x:latest")).is_ok();
    if !well_formed {
        return Err(format!("namespace {ns} isn't REGISTRY/PATH (ghcr.io/acme)"));
    }
    if overlaps(ns, DEFAULT_NAMESPACE) {
        return Err(format!(
            "namespace {ns} is Cantainer's own ({DEFAULT_NAMESPACE}), which only its catalog lists"
        ));
    }
    Ok(())
}

/// Whether one namespace is the other or lies under it.
pub fn overlaps(a: &str, b: &str) -> bool {
    let under = |x: &str, y: &str| x.strip_prefix(y).is_some_and(|r| r.starts_with('/'));
    a == b || under(a, b) || under(b, a)
}

/// Every rule for `new` beside the sources already there.
pub fn check(new: &Source, existing: &[Source]) -> Result<(), String> {
    check_name(&new.name)?;
    check_namespace(&new.namespace)?;
    if !(new.url.starts_with("https://") || new.url.starts_with("file://")) {
        return Err(format!(
            "{}: a catalog is fetched over https:// only",
            new.url
        ));
    }
    if new.identity.is_empty() || new.issuer.is_empty() {
        return Err(format!(
            "{}: the signer's identity and issuer are needed",
            new.name
        ));
    }
    for s in existing {
        if s.name == new.name {
            return Err(format!("there is already a source named {}", new.name));
        }
        if overlaps(&s.namespace, &new.namespace) {
            return Err(format!(
                "namespace {} overlaps source {}'s ({})",
                new.namespace, s.name, s.namespace
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme() -> Source {
        Source {
            name: "acme".into(),
            url: "https://acme.example/cans/index.json".into(),
            namespace: "ghcr.io/acme".into(),
            identity: "https://github.com/acme/cans/.github/workflows/publish.yml@refs/heads/main"
                .into(),
            issuer: GITHUB_ISSUER.into(),
        }
    }

    #[test]
    fn names_never_look_like_hosts_or_commands() {
        for ok in ["acme", "a", "my-cans", "x9", &"a".repeat(32)] {
            assert_eq!(check_name(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "Acme",
            "-acme",
            "ac.me",
            "ac_me",
            "a/b",
            "localhost",
            "cantainer",
            "search",
            "x",
            &"a".repeat(33),
        ] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn namespaces_stay_out_of_cantainers() {
        assert_eq!(check_namespace("ghcr.io/acme"), Ok(()));
        assert_eq!(check_namespace("127.0.0.1:5000/team/cans"), Ok(()));
        for bad in [
            "ghcr.io/cantainer",
            "ghcr.io/cantainer/community",
            "ghcr.io",
            "ghcr.io/acme/",
            "ghcr.io/acme:1",
            "ghcr.io/acme/x:1",
            "ghcr.io/acme@sha256:x",
            "acme/cans",
        ] {
            assert!(check_namespace(bad).is_err(), "{bad}");
        }
        assert!(overlaps("ghcr.io/acme", "ghcr.io/acme/tools"));
        assert!(overlaps("ghcr.io/acme/tools", "ghcr.io/acme"));
        assert!(!overlaps("ghcr.io/acme", "ghcr.io/acme2"));
    }

    #[test]
    fn a_source_is_checked_against_the_others() {
        let a = acme();
        assert_eq!(check(&a, &[]), Ok(()));
        let mut same_name = acme();
        same_name.namespace = "ghcr.io/other".into();
        assert!(check(&same_name, std::slice::from_ref(&a)).is_err());
        let mut inside = acme();
        inside.name = "acme2".into();
        inside.namespace = "ghcr.io/acme/more".into();
        assert!(
            check(&inside, std::slice::from_ref(&a))
                .is_err_and(|e| e.contains("overlaps source acme's"))
        );
        let mut http = acme();
        http.url = "http://acme.example/index.json".into();
        assert!(check(&http, &[]).is_err());
        let mut unsigned = acme();
        unsigned.identity.clear();
        assert!(check(&unsigned, &[]).is_err());
    }

    #[test]
    fn the_file_round_trips_and_refuses_what_breaks_a_rule() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(read(dir.path()), Ok(vec![]));
        let mut b = acme();
        b.name = "bee".into();
        b.namespace = "quay.io/bee".into();
        write(dir.path(), &[acme(), b.clone()]).expect("write");
        assert_eq!(read(dir.path()), Ok(vec![acme(), b]));
        let text = std::fs::read_to_string(path(dir.path())).expect("read");
        assert!(text.starts_with("# Catalogs besides Cantainer's"), "{text}");
        // Unknown keys, and a hand-edited source that breaks a rule.
        std::fs::write(path(dir.path()), "[[source]]\nname = \"a\"\nextra = 1\n").expect("w");
        assert!(read(dir.path()).is_err_and(|e| e.contains("sources.toml")));
        let bad = text.replace("ghcr.io/acme", "ghcr.io/cantainer/acme");
        std::fs::write(path(dir.path()), bad).expect("w");
        assert!(read(dir.path()).is_err_and(|e| e.contains("Cantainer's own")));
    }

    #[test]
    fn what_cant_be_read_or_written_is_said_with_its_path() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        // The file is a directory: unreadable, and not replaced.
        std::fs::create_dir_all(path(dir.path()).join("x")).expect("mkdir");
        assert!(read(dir.path()).is_err_and(|e| e.contains("sources.toml")));
        assert!(write(dir.path(), &[acme()]).is_err_and(|e| e.contains("sources.toml")));
        // The config directory can't be made, or written.
        let file = dir.path().join("plain");
        std::fs::write(&file, "").expect("write");
        assert!(write(&file, &[]).is_err());
        let locked = dir.path().join("locked");
        std::fs::create_dir_all(locked.join("cantainer")).expect("mkdir");
        std::fs::set_permissions(
            locked.join("cantainer"),
            std::fs::Permissions::from_mode(0o555),
        )
        .expect("chmod");
        let denied = write(&locked, &[acme()]);
        std::fs::set_permissions(
            locked.join("cantainer"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod");
        // Strings with quotes and backslashes read back as written.
        let mut odd = acme();
        odd.identity = "a \"quoted\" \\ identity".into();
        let ok = dir.path().join("ok");
        write(&ok, std::slice::from_ref(&odd)).expect("write");
        assert_eq!(read(&ok), Ok(vec![odd]));
        // (root may write anyway)
        if rustix::process::geteuid().is_root() {
            return;
        }
        assert!(denied.is_err());
    }
}
