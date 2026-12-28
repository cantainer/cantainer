//! Package references (design/CAN-IMPORT.md §7): `npm://NAME[@VERSION]`,
//! `pypi://NAME[==VERSION]` and `github://OWNER/REPO[@TAG]`. The scheme is required, and a
//! version is exact or left out: ranges, dist-tags and `latest` are refused, so a reference
//! names one package and at most one version of it.

use std::fmt;

/// The longest reference read, in bytes.
const MAX_LEN: usize = 512;

/// A package, by its canonical identity in its own registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PackageRef {
    /// `npm://@scope/name@1.2.3`: a scope is part of the name.
    Npm {
        name: NpmName,
        version: Option<String>,
    },
    /// `pypi://name==1.2.3`, the name normalised as PEP 503 says.
    Pypi {
        name: PypiName,
        version: Option<String>,
    },
    /// `github://owner/repo@tag`: a release of a repository.
    GithubRelease {
        owner: String,
        repo: String,
        tag: Option<String>,
    },
}

/// An npm package name: an optional scope and the name, both lowercase.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NpmName {
    pub scope: Option<String>,
    pub name: String,
}

/// A PyPI project name, normalised (PEP 503: lowercase, each run of `-`, `_` and `.` one
/// `-`). Two spellings of one project are the same name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PypiName(String);

impl PypiName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NpmName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.scope {
            Some(scope) => write!(f, "@{scope}/{}", self.name),
            None => f.write_str(&self.name),
        }
    }
}

impl fmt::Display for PackageRef {
    /// The canonical spelling, which [`PackageRef::parse`] reads back to the same value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PackageRef::Npm { name, version } => {
                write!(f, "npm://{name}")?;
                version.iter().try_for_each(|v| write!(f, "@{v}"))
            }
            PackageRef::Pypi { name, version } => {
                write!(f, "pypi://{}", name.0)?;
                version.iter().try_for_each(|v| write!(f, "=={v}"))
            }
            PackageRef::GithubRelease { owner, repo, tag } => {
                write!(f, "github://{owner}/{repo}")?;
                tag.iter().try_for_each(|t| write!(f, "@{t}"))
            }
        }
    }
}

impl PackageRef {
    /// Reads a reference. Every refusal names the input and why.
    pub fn parse(s: &str) -> Result<PackageRef, String> {
        let shown = s.escape_debug();
        if s.len() > MAX_LEN {
            return Err(format!("a reference is at most {MAX_LEN} bytes"));
        }
        if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("`{shown}`: no spaces or control characters"));
        }
        let bad = |why: String| format!("`{shown}`: {why}");
        if let Some(rest) = s.strip_prefix("npm://") {
            let (name, version) = split_npm(rest);
            let name = npm_name(name).map_err(bad)?;
            let version = version.map(|v| exact_semver(v).map(|()| v.to_string()));
            Ok(PackageRef::Npm {
                name,
                version: version.transpose().map_err(bad)?,
            })
        } else if let Some(rest) = s.strip_prefix("pypi://") {
            let (name, version) = match rest.split_once("==") {
                Some((n, v)) => (n, Some(v)),
                None => (rest, None),
            };
            let name = pypi_name(name).map_err(bad)?;
            let version = version.map(pep440_normal);
            Ok(PackageRef::Pypi {
                name,
                version: version.transpose().map_err(bad)?,
            })
        } else if let Some(rest) = s.strip_prefix("github://") {
            let (path, tag) = match rest.split_once('@') {
                Some((p, t)) => (p, Some(t)),
                None => (rest, None),
            };
            let (owner, repo) = path
                .split_once('/')
                .ok_or_else(|| bad("give github://OWNER/REPO".into()))?;
            github_owner(owner).map_err(bad)?;
            github_repo(repo).map_err(bad)?;
            if let Some(t) = tag {
                git_tag(t).map_err(bad)?;
            }
            Ok(PackageRef::GithubRelease {
                owner: owner.to_string(),
                repo: repo.to_string(),
                tag: tag.map(str::to_string),
            })
        } else {
            Err(bad(
                "give a scheme: npm://NAME[@VERSION], pypi://NAME[==VERSION] or \
                 github://OWNER/REPO[@TAG]"
                    .into(),
            ))
        }
    }

    /// The package without its version: what a descriptor's `package` names.
    pub fn unversioned(&self) -> PackageRef {
        match self.clone() {
            PackageRef::Npm { name, .. } => PackageRef::Npm {
                name,
                version: None,
            },
            PackageRef::Pypi { name, .. } => PackageRef::Pypi {
                name,
                version: None,
            },
            PackageRef::GithubRelease { owner, repo, .. } => PackageRef::GithubRelease {
                owner,
                repo,
                tag: None,
            },
        }
    }

    /// The version asked for, if any.
    pub fn version(&self) -> Option<&str> {
        match self {
            PackageRef::Npm { version, .. } | PackageRef::Pypi { version, .. } => {
                version.as_deref()
            }
            PackageRef::GithubRelease { tag, .. } => tag.as_deref(),
        }
    }

    /// The package's own short name: npm's without its scope, PyPI's normalised, the
    /// repository's.
    pub fn short_name(&self) -> &str {
        match self {
            PackageRef::Npm { name, .. } => &name.name,
            PackageRef::Pypi { name, .. } => &name.0,
            PackageRef::GithubRelease { repo, .. } => repo,
        }
    }

    /// Whether `v` is an exact version in this package's registry.
    pub fn check_version(&self, v: &str) -> Result<(), String> {
        match self {
            PackageRef::Npm { .. } => exact_semver(v),
            PackageRef::Pypi { .. } => pep440_public(v),
            PackageRef::GithubRelease { .. } => git_tag(v),
        }
    }
}

/// `@scope/name@version` or `name@version`: the version's `@` is the one after the name.
fn split_npm(rest: &str) -> (&str, Option<&str>) {
    let skip = usize::from(rest.starts_with('@'));
    match rest[skip..].find('@') {
        Some(i) => (&rest[..skip + i], Some(&rest[skip + i + 1..])),
        None => (rest, None),
    }
}

/// npm's rules for new package names (validate-npm-package-name 7: at most 214 characters,
/// lowercase, URL-safe, not starting with `.` or `_`), narrowed to `[a-z0-9._-]` starting with a
/// letter or digit, which every can name also is.
fn npm_name(s: &str) -> Result<NpmName, String> {
    if s.len() > 214 {
        return Err("an npm name is at most 214 characters".into());
    }
    let part = |p: &str, what: &str| -> Result<String, String> {
        let first = p.chars().next();
        let ok = first.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && p.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
            });
        if !ok {
            return Err(format!(
                "the npm {what} `{p}` must be lowercase [a-z0-9._-], starting with a letter or digit"
            ));
        }
        Ok(p.to_string())
    };
    let (scope, name) = match s.strip_prefix('@') {
        Some(scoped) => {
            let (scope, name) = scoped
                .split_once('/')
                .ok_or("a scoped npm name is @SCOPE/NAME")?;
            (Some(part(scope, "scope")?), part(name, "name")?)
        }
        None => (None, part(s, "name")?),
    };
    if scope.is_none() && matches!(name.as_str(), "node_modules" | "favicon.ico") {
        return Err(format!("`{name}` is not a package name npm allows"));
    }
    Ok(NpmName { scope, name })
}

/// PEP 508's name grammar (ASCII letters and digits, with `.`, `_` and `-` inside), then
/// PEP 503's normalisation.
fn pypi_name(s: &str) -> Result<PypiName, String> {
    let alnum = |c: char| c.is_ascii_alphanumeric();
    let ok = s.len() <= 200
        && s.chars().next().is_some_and(alnum)
        && s.chars().last().is_some_and(alnum)
        && s.chars().all(|c| alnum(c) || matches!(c, '.' | '_' | '-'));
    if !ok {
        return Err(format!(
            "`{s}` is not a PyPI name (letters, digits, and . _ - inside)"
        ));
    }
    Ok(PypiName(pep503(s)))
}

/// A PyPI name as PEP 503 compares them: lowercase, each run of `-`, `_` and `.` one `-`.
pub(crate) fn pep503(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '.' | '_' | '-') {
            if !out.ends_with('-') {
                out.push('-');
            }
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// A number with no leading zero.
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// SemVer 2.0.0 exactly: `MAJOR.MINOR.PATCH[-PRE][+BUILD]`. Ranges, tags and `latest` aren't
/// versions.
pub(crate) fn exact_semver(v: &str) -> Result<(), String> {
    let refuse = || {
        Err(format!(
            "`{v}` is not an exact version (MAJOR.MINOR.PATCH; ranges, tags and `latest` are refused)"
        ))
    };
    let (rest, build) = match v.split_once('+') {
        Some((r, b)) => (r, Some(b)),
        None => (v, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let ident =
        |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let core_ok = {
        let parts: Vec<&str> = core.split('.').collect();
        parts.len() == 3 && parts.iter().all(|p| numeric(p))
    };
    let pre_ok = pre.is_none_or(|p| {
        p.split('.')
            .all(|id| ident(id) && (!id.bytes().all(|b| b.is_ascii_digit()) || numeric(id)))
    });
    let build_ok = build.is_none_or(|b| b.split('.').all(ident));
    if core_ok && pre_ok && build_ok {
        Ok(())
    } else {
        refuse()
    }
}

/// A PEP 440 public version, in its normal form (`1.0-Alpha1` is `1.0a1`, `v1.0` is `1.0`):
/// what PyPI files it under. Ranges, wildcards and local versions (`+local`, never on PyPI)
/// are refused.
pub(crate) fn pep440_normal(v: &str) -> Result<String, String> {
    let refuse = |why: &str| Err(format!("`{v}` is not an exact PEP 440 version{why}"));
    match v.trim().parse::<pep440_rs::Version>() {
        Ok(parsed) if parsed.is_local() => refuse(" (a local version, which PyPI never has)"),
        Ok(parsed) => Ok(parsed.to_string()),
        Err(_) => refuse(""),
    }
}

/// A PEP 440 public version already in its normal form (a descriptor's).
pub(crate) fn pep440_public(v: &str) -> Result<(), String> {
    let normal = pep440_normal(v)?;
    if normal == v {
        Ok(())
    } else {
        Err(format!(
            "`{v}` is not in PEP 440's normal form (`{normal}`)"
        ))
    }
}

/// A GitHub user or organisation: 1-39 of `[A-Za-z0-9-]`, no `-` at either end.
fn github_owner(s: &str) -> Result<(), String> {
    let ok = (1..=39).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!("`{s}` is not a GitHub owner"))
    }
}

/// A GitHub repository name: 1-100 of `[A-Za-z0-9._-]`, not `.` or `..`.
fn github_repo(s: &str) -> Result<(), String> {
    let ok = (1..=100).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && s != "."
        && s != "..";
    if ok {
        Ok(())
    } else {
        Err(format!("`{s}` is not a GitHub repository name"))
    }
}

/// A tag, kept byte for byte, within git's ref rules (`git check-ref-format`): no `..`, `@{`,
/// `~^:?*[\`, no `-` or `/` first, no `/`, `.` or `.lock` last.
pub(crate) fn git_tag(s: &str) -> Result<(), String> {
    let ok = (1..=255).contains(&s.len())
        && !s.contains("..")
        && !s.contains("@{")
        && !s
            .chars()
            .any(|c| "~^:?*[\\".contains(c) || c.is_whitespace() || c.is_control())
        && !s.starts_with(['-', '/'])
        && !s.ends_with(['/', '.'])
        && !s.ends_with(".lock");
    if ok {
        Ok(())
    } else {
        Err(format!("`{}` is not a tag git allows", s.escape_debug()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> PackageRef {
        PackageRef::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn refused(s: &str, why: &str) {
        let e = PackageRef::parse(s).expect_err(s);
        assert!(e.contains(why), "{s}: {e}");
    }

    #[test]
    fn references_read_back_to_themselves() {
        for s in [
            "npm://prettier",
            "npm://prettier@3.10.3",
            "npm://@modelcontextprotocol/server-memory@2.2.4",
            "npm://@a/b@1.0.0-rc.1+build.5",
            "npm://a.b_c-d@0.0.0",
            "pypi://mcp-server-qdrant==0.9.0",
            "pypi://markitdown-mcp==0.0.1a9",
            "pypi://x==1!2.0.post1.dev3",
            "pypi://x",
            "github://github/github-mcp-server@v2.4.2",
            "github://o/r.s_t-u",
        ] {
            assert_eq!(ok(s).to_string(), s);
        }
    }

    #[test]
    fn identities_are_canonical() {
        let p = ok("pypi://Mcp_Server.._Qdrant==0.9.0");
        assert_eq!(p.to_string(), "pypi://mcp-server-qdrant==0.9.0");
        assert_eq!(p.short_name(), "mcp-server-qdrant");
        assert_eq!(p.unversioned(), ok("pypi://mcp-server-qdrant"));
        assert_eq!(p.version(), Some("0.9.0"));
        let n = ok("npm://@modelcontextprotocol/server-memory@2.2.4");
        assert_eq!(n.short_name(), "server-memory");
        assert_eq!(
            n.unversioned().to_string(),
            "npm://@modelcontextprotocol/server-memory"
        );
        let g = ok("github://github/github-mcp-server@v2.4.2");
        assert_eq!(g.short_name(), "github-mcp-server");
        assert_eq!(g.version(), Some("v2.4.2"));
        assert_eq!(g.unversioned().version(), None);
        assert_eq!(ok("npm://a").version(), None);
    }

    #[test]
    fn malformed_references_are_refused() {
        refused("prettier", "give a scheme");
        refused("https://registry.npmjs.org/prettier", "give a scheme");
        refused(&format!("npm://{}", "a".repeat(600)), "at most 512 bytes");
        refused(&format!("npm://{}", "a".repeat(215)), "at most 214");
        refused("npm://pret tier", "no spaces");
        refused("npm://a\u{7}", "no spaces or control");
        refused("npm://Prettier", "lowercase");
        refused("npm://.hidden", "lowercase");
        refused("npm://_x", "lowercase");
        refused("npm://a~b", "lowercase");
        refused("npm://node_modules", "not a package name npm allows");
        refused("npm://@scope", "@SCOPE/NAME");
        refused("npm://@Scope/x", "scope");
        refused("npm://", "name");
        for v in [
            "latest",
            "^3.0.0",
            "~3.0.0",
            "3.x",
            "*",
            "3",
            "3.0",
            "03.0.0",
            "3.0.0-",
            "3.0.0-01",
            "3.0.0+",
            ">=3.0.0",
            "3.0.0-a..b",
        ] {
            refused(&format!("npm://prettier@{v}"), "not an exact version");
        }
        refused("pypi://-x", "not a PyPI name");
        refused("pypi://x-", "not a PyPI name");
        refused("pypi://", "not a PyPI name");
        refused("pypi://x>=1.0", "not a PyPI name");
        for v in ["", "1..0", "1.0b1a2", "x!1.0", "1.*", ">=1.0", "latest"] {
            refused(&format!("pypi://x=={v}"), "not an exact PEP 440 version");
        }
        refused("pypi://x==1.0+local", "a local version");
        // Other spellings are normalised, as PyPI files them.
        for (typed, normal) in [
            ("v1.0", "1.0"),
            ("1.0-alpha1", "1.0a1"),
            ("1.0.0a", "1.0.0a0"),
            ("1.0c1", "1.0rc1"),
            ("1.0.POST", "1.0.post0"),
            ("1.0-dev", "1.0.dev0"),
            ("01.02", "1.2"),
        ] {
            assert_eq!(
                ok(&format!("pypi://x=={typed}")).version(),
                Some(normal),
                "{typed}"
            );
        }
        assert!(ok("pypi://a").check_version("1.0a1").is_ok());
        let e = ok("pypi://a")
            .check_version("1.0-alpha1")
            .expect_err("not normal");
        assert!(e.contains("normal form (`1.0a1`)"), "{e}");
        refused("github://owner", "OWNER/REPO");
        refused("github://-o/r", "not a GitHub owner");
        refused(
            &format!("github://{}/r", "o".repeat(40)),
            "not a GitHub owner",
        );
        refused("github://o/..", "not a GitHub repository name");
        refused("github://o/a/b", "not a GitHub repository name");
        for t in [
            "", "a..b", "-v1", "v1.lock", "v1/", "v1.", "a@{b", "a:b", "/v1",
        ] {
            refused(&format!("github://o/r@{t}"), "not a tag git allows");
        }
    }

    #[test]
    fn versions_are_checked_for_each_registry() {
        assert!(ok("npm://a").check_version("1.2.3").is_ok());
        assert!(ok("npm://a").check_version("1.2").is_err());
        assert!(ok("pypi://a").check_version("2026.11.27").is_ok());
        assert!(ok("pypi://a").check_version("latest").is_err());
        assert!(ok("github://o/r").check_version("v1").is_ok());
        assert!(ok("github://o/r").check_version("a..b").is_err());
    }
}
