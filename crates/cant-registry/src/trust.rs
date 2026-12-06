//! Which signatures a can from a registry needs (`docs/CANS.md` §4): the trust policy.
//!
//! The policy is a list of entries, read from `$XDG_CONFIG_HOME/cantainer/policy.toml` (or
//! `~/.config/cantainer/policy.toml`), then `/etc/cantainer/policy.toml`, then one entry built
//! in: [`BUILT_IN`]. The first entry whose `match` covers a can's repository decides; a can no
//! entry covers is refused. There is no flag to weaken it: a caller such as an agent can pass
//! flags, but can't write the policy files (they are protected paths).
//!
//! ```toml
//! [[trust]]
//! match    = "ghcr.io/acme/*"     # this repository and everything under it
//! identity = "https://github.com/acme/cans/.github/workflows/build.yml@refs/heads/main"
//! issuer   = "https://token.actions.githubusercontent.com"
//!
//! [[trust]]
//! match = "registry.internal/tools/grep"   # exactly this repository
//! key   = "/etc/cantainer/keys/internal.pub"
//!
//! [[trust]]
//! match     = "localhost:5000/*"
//! signature = "none"               # unsigned cans from here are fine
//! ```

use std::path::{Path, PathBuf};

use crate::sigstore::Signer;

/// The system-wide policy file.
pub const SYSTEM_FILE: &str = "/etc/cantainer/policy.toml";

/// The issuer of GitHub Actions' OIDC tokens.
pub const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Built in, after the files: the cans in `ghcr.io/cantainer` are those that cantainer/cans's
/// build workflow signed on `main`.
pub const BUILT_IN: (&str, &str) = (
    "ghcr.io/cantainer/*",
    "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main",
);

/// What an entry asks of the cans it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// A signature by this signer.
    Signed(Signer),
    /// Nothing: unsigned cans are accepted (and so is any signature, unchecked).
    Unsigned,
}

/// One entry of the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The `match` pattern: a repository, or a repository prefix ending in `/*`.
    pub pattern: String,
    pub rule: Rule,
    /// Where it was written: a file, or `None` for [`BUILT_IN`].
    pub file: Option<PathBuf>,
}

impl Entry {
    /// "entry ghcr.io/acme/* in /etc/cantainer/policy.toml", for messages.
    pub fn describe(&self) -> String {
        match &self.file {
            Some(f) => format!("entry {} in {}", self.pattern, f.display()),
            None => format!("built-in entry {}", self.pattern),
        }
    }

    /// Whether this entry covers `repository` (`HOST/PATH`, no tag or digest).
    fn covers(&self, repository: &str) -> bool {
        match self.pattern.strip_suffix("/*") {
            Some(prefix) => repository
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1),
            None => repository == self.pattern,
        }
    }
}

/// The whole policy, in the order entries are tried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub entries: Vec<Entry>,
}

impl Policy {
    /// The user's file, the system file, then [`BUILT_IN`]. A missing file is no entries; an
    /// unreadable or invalid one is an error (a policy that says less than its author meant
    /// would be worse than none).
    pub fn load(home: &Path) -> Result<Policy, String> {
        let config = match std::env::var_os("XDG_CONFIG_HOME") {
            Some(c) if Path::new(&c).is_absolute() => PathBuf::from(c),
            _ => home.join(".config"),
        };
        Policy::from_files(&[
            config.join("cantainer").join("policy.toml"),
            PathBuf::from(SYSTEM_FILE),
        ])
    }

    /// The entries of `files` (those that exist), in order, then [`BUILT_IN`].
    pub fn from_files(files: &[PathBuf]) -> Result<Policy, String> {
        let mut entries = Vec::new();
        for file in files {
            match std::fs::read_to_string(file) {
                Ok(text) => entries.extend(parse(&text, file)?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("can't read {}: {e}", file.display())),
            }
        }
        entries.push(Entry {
            pattern: BUILT_IN.0.to_string(),
            rule: Rule::Signed(Signer::Identity {
                identity: BUILT_IN.1.to_string(),
                issuer: GITHUB_ISSUER.to_string(),
            }),
            file: None,
        });
        Ok(Policy { entries })
    }

    /// The entry that decides for `repository` (`HOST/PATH`), or why there is none.
    pub fn find(&self, repository: &str) -> Result<&Entry, String> {
        self.entries
            .iter()
            .find(|e| e.covers(repository))
            .ok_or_else(|| {
                format!(
                    "no trust policy entry covers {repository}, so its cans aren't accepted \
                     (to accept them, add an entry to ~/.config/cantainer/policy.toml: \
                     docs/USING-CANS.md, \"Trust policy\")"
                )
            })
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    trust: Vec<RawEntry>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    #[serde(rename = "match")]
    pattern: String,
    identity: Option<String>,
    issuer: Option<String>,
    key: Option<String>,
    signature: Option<String>,
}

/// The entries of one policy file.
fn parse(text: &str, file: &Path) -> Result<Vec<Entry>, String> {
    let at = |what: String| format!("{}: {what}", file.display());
    let raw: File = toml::from_str(text).map_err(|e| at(e.to_string()))?;
    raw.trust
        .into_iter()
        .map(|r| {
            let pattern = r.pattern.clone();
            entry(r, file).map_err(|e| at(format!("entry {pattern}: {e}")))
        })
        .collect()
}

fn entry(r: RawEntry, file: &Path) -> Result<Entry, String> {
    pattern(&r.pattern)?;
    let rule = match (r.identity, r.issuer, r.key, r.signature.as_deref()) {
        (Some(identity), Some(issuer), None, None) if !identity.is_empty() => {
            if !issuer.starts_with("https://") {
                return Err(format!("issuer {issuer} isn't an https:// URL"));
            }
            Rule::Signed(Signer::Identity { identity, issuer })
        }
        (None, None, Some(key), None) => {
            let path = key_path(&key, file);
            let pem = std::fs::read_to_string(&path)
                .map_err(|e| format!("can't read key {}: {e}", path.display()))?;
            Rule::Signed(Signer::Key { pem })
        }
        (None, None, None, Some("none")) => Rule::Unsigned,
        (None, None, None, Some(other)) => {
            return Err(format!(
                "signature = \"{other}\": the only value is \"none\" (no signature needed)"
            ));
        }
        _ => {
            return Err(
                "needs exactly one of: identity and issuer (keyless), key (a public key \
                 file), or signature = \"none\""
                    .into(),
            );
        }
    };
    Ok(Entry {
        pattern: r.pattern,
        rule,
        file: Some(file.to_path_buf()),
    })
}

/// A pattern is `HOST/PATH` or `HOST/PATH/*` (also `HOST/*`): a registry host, and no other
/// wildcard, so an entry can't cover more than its author can see.
fn pattern(p: &str) -> Result<(), String> {
    let repo = p.strip_suffix("/*").unwrap_or(p);
    let ok = !repo.is_empty()
        && !repo.contains('*')
        && !repo.contains(['@', ' '])
        && !repo.ends_with('/')
        && !repo.contains("//")
        && crate::is_reference(&format!("{repo}/x"));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "match = \"{p}\" should be a repository (ghcr.io/acme/tool) or end in /* \
             (ghcr.io/acme/*), starting with a registry host"
        ))
    }
}

/// A key path: `~/` is the home directory, a relative path is next to the policy file.
fn key_path(key: &str, file: &Path) -> PathBuf {
    if let Some(rest) = key.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return Path::new(&home).join(rest);
    }
    match file.parent() {
        Some(dir) => dir.join(key),
        None => PathBuf::from(key),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(text: &str) -> Result<Policy, String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("policy.toml");
        std::fs::write(&file, text).expect("write");
        std::fs::write(dir.path().join("k.pub"), "PEM").expect("write");
        Policy::from_files(&[file])
    }

    #[test]
    fn the_built_in_entry_trusts_the_cans_workflow() {
        let p = Policy::from_files(&[PathBuf::from("/nonexistent/policy.toml")])
            .expect("no files is fine");
        let e = p.find("ghcr.io/cantainer/server-memory").expect("covered");
        assert_eq!(e.describe(), "built-in entry ghcr.io/cantainer/*");
        assert_eq!(
            e.rule,
            Rule::Signed(Signer::Identity {
                identity: BUILT_IN.1.into(),
                issuer: GITHUB_ISSUER.into(),
            })
        );
        for other in [
            "ghcr.io/cantainer",
            "ghcr.io/cantainerx/a",
            "ghcr.io/other/a",
            "localhost:5000/cantainer/a",
        ] {
            let e = p.find(other).expect_err(other);
            assert!(e.contains("no trust policy entry covers"), "{e}");
        }
    }

    #[test]
    fn the_first_matching_entry_decides() {
        let p = policy(
            r#"
            [[trust]]
            match = "ghcr.io/cantainer/grep"
            signature = "none"

            [[trust]]
            match = "localhost:5000/*"
            key = "k.pub"

            [[trust]]
            match = "ghcr.io/acme/*"
            identity = "https://github.com/acme/cans/.github/workflows/b.yml@refs/heads/main"
            issuer = "https://token.actions.githubusercontent.com"
            "#,
        )
        .expect("valid");
        assert_eq!(p.entries.len(), 4);
        // A user's entry shadows the built-in one.
        assert_eq!(
            p.find("ghcr.io/cantainer/grep").map(|e| &e.rule),
            Ok(&Rule::Unsigned)
        );
        assert!(matches!(
            p.find("ghcr.io/cantainer/git").map(|e| e.file.is_none()),
            Ok(true)
        ));
        let key = p.find("localhost:5000/a/b/c").expect("covered");
        assert_eq!(key.rule, Rule::Signed(Signer::Key { pem: "PEM".into() }));
        assert!(key.describe().starts_with("entry localhost:5000/* in /"));
        assert!(p.find("ghcr.io/acme/x").is_ok());
        assert!(
            p.find("ghcr.io/cantainer/grep2")
                .expect("built in")
                .file
                .is_none()
        );
    }

    #[test]
    fn mistakes_in_the_file_are_errors() {
        for (text, why) in [
            (
                "[[trust]]\nmatch = \"ghcr.io/*\"\nsignature = \"maybe\"",
                "only value",
            ),
            ("[[trust]]\nmatch = \"ghcr.io/*\"", "exactly one of"),
            (
                "[[trust]]\nmatch = \"ghcr.io/*\"\nkey = \"k.pub\"\nsignature = \"none\"",
                "exactly one of",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/*\"\nidentity = \"x\"\nissuer = \"http://i\"",
                "isn't an https",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/*\"\nidentity = \"\"\nissuer = \"https://i\"",
                "exactly one of",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/*\"\nkey = \"missing.pub\"",
                "can't read key",
            ),
            (
                "[[trust]]\nmatch = \"*\"\nsignature = \"none\"",
                "should be a repository",
            ),
            (
                "[[trust]]\nmatch = \"grep\"\nsignature = \"none\"",
                "should be a repository",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/a*/b\"\nsignature = \"none\"",
                "should be",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/a/\"\nsignature = \"none\"",
                "should be",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/a@x\"\nsignature = \"none\"",
                "should be",
            ),
            (
                "[[trust]]\nmatch = \"ghcr.io/*\"\nsignatur = \"none\"",
                "unknown field",
            ),
            ("[signature]\ndefault = \"warn\"", "unknown field"),
            ("trust = 3", "invalid type"),
        ] {
            let e = policy(text).expect_err(text);
            assert!(e.contains(why), "{text}: {e}");
            assert!(e.contains("policy.toml"), "{e}");
        }
    }

    #[test]
    fn files_are_read_in_order_and_must_be_readable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (a, b) = (dir.path().join("a.toml"), dir.path().join("b.toml"));
        std::fs::write(&a, "[[trust]]\nmatch = \"r.io/x/*\"\nsignature = \"none\"").expect("w");
        std::fs::write(&b, "[[trust]]\nmatch = \"r.io/*\"\nsignature = \"none\"").expect("w");
        let p = Policy::from_files(&[a.clone(), b]).expect("valid");
        assert_eq!(p.find("r.io/x/y").expect("covered").file.as_ref(), Some(&a));
        // A directory where the file should be: not "missing", so an error.
        let e = Policy::from_files(&[dir.path().to_path_buf()]).expect_err("a directory");
        assert!(e.starts_with("can't read"), "{e}");
        assert!(
            Policy::from_files(&[])
                .expect("built in only")
                .entries
                .len()
                == 1
        );
    }

    #[test]
    fn the_user_file_comes_from_the_config_directory() {
        let home = tempfile::tempdir().expect("tempdir");
        let cfg = home.path().join(".config/cantainer");
        std::fs::create_dir_all(&cfg).expect("mkdir");
        std::fs::write(
            cfg.join("policy.toml"),
            "[[trust]]\nmatch = \"r.io/*\"\nsignature = \"none\"",
        )
        .expect("write");
        // Only when XDG_CONFIG_HOME isn't set to an absolute path (the test runner leaves it
        // unset or relative).
        if std::env::var_os("XDG_CONFIG_HOME").is_none_or(|c| !Path::new(&c).is_absolute()) {
            let p = Policy::load(home.path()).expect("valid");
            assert!(p.find("r.io/a").is_ok());
        }
    }

    #[test]
    fn key_paths_are_relative_to_the_policy_file() {
        let f = Path::new("/etc/cantainer/policy.toml");
        assert_eq!(key_path("k.pub", f), Path::new("/etc/cantainer/k.pub"));
        assert_eq!(key_path("/abs/k.pub", f), Path::new("/abs/k.pub"));
        assert_eq!(key_path("k.pub", Path::new("")), Path::new("k.pub"));
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(key_path("~/k.pub", f), Path::new(&home).join("k.pub"));
        }
    }
}
