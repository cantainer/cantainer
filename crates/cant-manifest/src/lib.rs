//! Manifest types and strict validation for Cantainer.
//!
//! A manifest describes one *cant*: which executable to run, which of its arguments name files
//! (so the launcher can grant exactly those files), and what else the cant may touch.
//! The format is documented in `docs/reference/manifest.md`.
//!
//! Parsing is strict: unknown fields are rejected and every value is validated, because a
//! permissive parser in a security tool turns typos into silent grants.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

pub mod net;

/// The only manifest format version this crate understands.
pub const MANIFEST_VERSION: u32 = 1;

/// Format version of a can's manifest: version 1 plus `$CAN` paths and `[pack]`
/// (see `spec/can-format.md`).
pub const CAN_MANIFEST_VERSION: u32 = 2;

/// A parsed and validated cant manifest.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Format version: [`MANIFEST_VERSION`], or [`CAN_MANIFEST_VERSION`] for cans.
    pub manifest_version: u32,
    /// Short name, e.g. `cat`. Lowercase letters, digits, `.`, `_`, `-`.
    pub name: String,
    /// Version of this manifest/cant, free-form but restricted to `[A-Za-z0-9.+-]`.
    pub version: String,
    /// One-line human description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// What to execute.
    pub entrypoint: Entrypoint,
    /// How to interpret command-line arguments (powerbox grants).
    #[serde(default)]
    pub args: ArgSpec,
    /// What the cant may do beyond the files named on its command line.
    #[serde(default)]
    pub capabilities: Capabilities,
    /// Which environment variables pass through.
    #[serde(default)]
    pub env: EnvSpec,
    /// How `cant pack` builds a can from this manifest (version 2 only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PackSpec>,
}

/// `[pack]`: what `cant pack` puts into a can besides the program and its libraries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackSpec {
    /// Absolute paths (files or directory trees) copied into the can at the same path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// Glob patterns (`*`, `**`) of paths under `include` to leave out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Absolute paths whose ELF files also get their shared libraries packed (helpers the
    /// program runs, plugins it loads).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elf_roots: Vec<String>,
}

/// The executable a cant runs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entrypoint {
    /// Absolute path, `~/...` (for user-installed tools such as `~/.cargo/bin/cargo`), or a
    /// bare program name looked up in a fixed system search path (never the caller's `$PATH`).
    pub path: String,
    /// Arguments always inserted before the user's arguments. In a can, an argument that is
    /// `$CAN` or `$CAN/...` becomes that path inside the can (so an interpreter can be given its
    /// script); nothing else is expanded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// The program needs `/proc/self/exe` to be itself (it finds files next to itself, or
    /// checks its own name). A dynamic can's program gets that from the mount-namespace launch;
    /// where user namespaces aren't available, a can that says so is refused instead of run
    /// with the loader as `/proc/self/exe`. An older `cant` refuses such a manifest (unknown
    /// field), which is the point.
    #[serde(default, skip_serializing_if = "is_false")]
    pub own_exe: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// How command-line arguments map to file grants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArgSpec {
    /// How operands (non-option arguments) are treated.
    #[serde(default)]
    pub operands: OperandKind,
    /// Options that consume a value, keyed by spelling (`-o`, `--output`).
    /// Options not listed here are treated as flags without a value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, OptionKind>,
    /// The first N operands are values (a pattern, a filter, a script), not files:
    /// `grep PATTERN FILE...`, `jq FILTER FILE...`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub value_operands: u8,
    /// If any of these options is given, there are no leading value operands, because the
    /// value came from the option (`grep -e PATTERN FILE...`). Each must be listed in `options`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub value_operands_unless: Vec<String>,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

/// The most leading value operands a manifest may declare.
pub const MAX_VALUE_OPERANDS: u8 = 4;

/// Names, directly inside a project directory, that other tools run code from later and
/// outside any sandbox: git hooks and config (`.git`), direnv (`.envrc`), editor tasks
/// (`.vscode`, `.idea`) and the conventional hooks directory (`.githooks`). `$CWD/*` grants
/// them read-only, and `fs.ensure_dirs` refuses them. Only direct children of the current
/// directory are covered; see SECURITY.md.
pub const PROJECT_TRIGGER_NAMES: &[&str] = &[".git", ".envrc", ".vscode", ".idea", ".githooks"];

/// Directories under `~` where `fs.ensure_dirs` may create a program's own directory
/// (`~/.local/share/NAME`): the XDG data, state and cache directories, which hold data, never
/// code that something runs later. `~/.config` (autostart entries, systemd units) and
/// `~/.local/bin` (on `PATH`) are not among them.
pub const HOME_DATA_DIRS: &[&str] = &[".local/share", ".local/state", ".cache"];

/// Treatment of operands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OperandKind {
    /// Operands are not files; no grants.
    #[default]
    None,
    /// Operands are files or directories to read.
    R,
    /// Operands are files or directories to read and write.
    Rw,
    /// Operands that are `http://` or `https://` URLs add their host to the allow list; other
    /// operands add nothing. Needs `capabilities.network = { allow = [...] }`.
    Url,
}

/// Treatment of the value of an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OptionKind {
    /// The option takes a value that is not a file.
    Value,
    /// The value is a file or directory to read.
    R,
    /// The value is a file or directory to read and write.
    Rw,
    /// The value is a URL whose host joins the allow list (see [`OperandKind::Url`]).
    Url,
}

/// Declared capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// IP (and other non-Unix) sockets: `false`, `true`, or `{ allow = ["host:port", ...] }`.
    #[serde(default)]
    pub network: Network,
    /// May create Unix domain sockets (and so reach local services such as D-Bus).
    #[serde(default)]
    pub unix_sockets: bool,
    /// May change file permissions by path (`chmod`), to modes within `0775` only. Linkers
    /// such as GNU ld need this; Landlock doesn't control permission changes, so it applies to
    /// any path, including files the cant can't open.
    #[serde(default)]
    pub chmod_by_path: bool,
    /// Filesystem paths.
    #[serde(default)]
    pub fs: FsCapabilities,
    /// Programs this cant may execute (absolute paths, directories, or bare names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec: Vec<String>,
    /// Cants this cant may run with `cant run NAME`. Its rights include theirs (minus the
    /// files later named on their command lines), so the nested cants work; `cant` itself
    /// and the manifest directories are granted too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cants: Vec<String>,
}

/// `capabilities.network`: none, any host, or the hosts of an allow list (spec §3, §8). Entries
/// are kept as written and checked by [`Manifest::problems`]; [`Network::allow_list`] parses them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Network {
    #[default]
    Off,
    On,
    /// `{ allow = [...], allow_env = [...] }`: the listed hosts, plus the hosts each named
    /// variable holds ([`EnvHost`]) when it is set.
    Allow {
        hosts: Vec<String>,
        env: Vec<EnvHost>,
    },
}

/// An `allow_env` item: a variable whose value names hosts (an `http(s)://` or database URL, or
/// `host[:port]`; [`net::UserHost::from_env_value`]), or, since 0.0.56, a variable for the host
/// and one for the port: `{ host = "MYSQL_HOST", port = "MYSQL_PORT", default = 3306 }`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnvHost {
    Var(String),
    Split(SplitHost),
}

/// `{ host = "VAR", port = "VAR", default = PORT }`: `default` is the port when the port
/// variable is unset or empty; without it, the host isn't allowed then.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SplitHost {
    pub host: String,
    pub port: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<u16>,
}

impl EnvHost {
    /// The variables it reads.
    pub fn vars(&self) -> Vec<&str> {
        match self {
            EnvHost::Var(v) => vec![v],
            EnvHost::Split(s) => vec![&s.host, &s.port],
        }
    }
}

/// `VAR`, or `HOST_VAR:PORT_VAR` for the split form (as approval and `cant inspect` show it).
impl fmt::Display for EnvHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvHost::Var(v) => f.write_str(v),
            EnvHost::Split(s) => write!(f, "{}:{}", s.host, s.port),
        }
    }
}

impl Serialize for EnvHost {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            EnvHost::Var(v) => s.serialize_str(v),
            EnvHost::Split(h) => h.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for EnvHost {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = EnvHost;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a variable's name, or `{ host = \"VAR\", port = \"VAR\" }`")
            }
            fn visit_str<E>(self, v: &str) -> Result<EnvHost, E> {
                Ok(EnvHost::Var(v.to_string()))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, m: A) -> Result<EnvHost, A::Error> {
                SplitHost::deserialize(serde::de::value::MapAccessDeserializer::new(m))
                    .map(EnvHost::Split)
            }
        }
        d.deserialize_any(V)
    }
}

impl Network {
    /// Whether the cant may open IP sockets at all.
    pub fn any(&self) -> bool {
        !matches!(self, Network::Off)
    }

    /// The parsed allow list, or `None` for `false` and `true`. Entries that don't parse are
    /// left out (a validated manifest has none).
    pub fn allow_list(&self) -> Option<Vec<net::HostPort>> {
        match self {
            Network::Allow { hosts, .. } => Some(
                hosts
                    .iter()
                    .filter_map(|e| net::HostPort::parse(e).ok())
                    .collect(),
            ),
            _ => None,
        }
    }

    /// The variables whose values name allowed hosts (`allow_env`).
    pub fn allow_env(&self) -> &[EnvHost] {
        match self {
            Network::Allow { env, .. } => env,
            _ => &[],
        }
    }
}

impl From<bool> for Network {
    fn from(on: bool) -> Self {
        if on { Network::On } else { Network::Off }
    }
}

impl Serialize for Network {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        match self {
            Network::Off => s.serialize_bool(false),
            Network::On => s.serialize_bool(true),
            Network::Allow { hosts, env } => {
                let mut t = s.serialize_struct("Network", 2)?;
                t.serialize_field("allow", hosts)?;
                if env.is_empty() {
                    t.skip_field("allow_env")?;
                } else {
                    t.serialize_field("allow_env", env)?;
                }
                t.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = Network;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "`false`, `true` or `{ allow = [\"host:port\", ...], allow_env = [\"VAR\", ...] }`",
                )
            }
            fn visit_bool<E>(self, on: bool) -> Result<Network, E> {
                Ok(on.into())
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut m: A,
            ) -> Result<Network, A::Error> {
                let mut allow = None;
                let mut env = None;
                while let Some(key) = m.next_key::<String>()? {
                    match key.as_str() {
                        // TOML refuses a key given twice before this sees it.
                        "allow" => allow = Some(m.next_value::<Vec<String>>()?),
                        "allow_env" => env = Some(m.next_value::<Vec<EnvHost>>()?),
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["allow", "allow_env"],
                            ));
                        }
                    }
                }
                let hosts = allow.ok_or_else(|| serde::de::Error::missing_field("allow"))?;
                Ok(Network::Allow {
                    hosts,
                    env: env.unwrap_or_default(),
                })
            }
        }
        d.deserialize_any(V)
    }
}

/// Filesystem grants. Paths may start with `~` (home) or `$CWD` (directory `cant` runs in).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FsCapabilities {
    /// Read-only paths (files or whole directory trees).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ro: Vec<String>,
    /// Read-write paths (files or whole directory trees).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rw: Vec<String>,
    /// Directories that `cant` creates if missing, before restricting itself, and grants
    /// read-write: one directly inside the current directory (`$CWD/target`, needed alongside
    /// `$CWD/*`, which only covers entries that already exist), or a program's own directory
    /// in [`HOME_DATA_DIRS`] (`~/.local/share/NAME`; missing parents are created, not granted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ensure_dirs: Vec<String>,
    /// Like `ensure_dirs`, for files (`$CWD/Cargo.lock`): created empty if missing, then
    /// granted read-write.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ensure_files: Vec<String>,
}

/// Environment passthrough.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EnvSpec {
    /// Variable names to pass through. A trailing `*` matches a prefix (`LC_*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass: Vec<String>,
    /// Variables set to fixed values, overriding the caller's. A value of `$CWD`, `$CWD/...`,
    /// `~` or `~/...` is expanded like a manifest path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
}

/// A path as written in a manifest, before it is resolved against a home and working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSpec {
    /// `/usr/share/vim`
    Absolute(PathBuf),
    /// `~` or `~/.vimrc` (stores the part after `~/`)
    Home(PathBuf),
    /// `$CWD` or `$CWD/src` (stores the part after `$CWD/`)
    Cwd(PathBuf),
    /// `$CAN` or `$CAN/usr/bin/git`: inside a can's own files (stores the part after `$CAN/`).
    /// Only valid in version 2 manifests.
    Can(PathBuf),
    /// `$CWD/*`: every existing entry directly inside the current directory except
    /// [`PROJECT_TRIGGER_NAMES`], which are granted read-only. Only valid in `fs.rw`.
    CwdChildren,
    /// `git` — a bare program name, only allowed for executables.
    Bare(String),
}

impl PathSpec {
    /// Parses a manifest path. `allow_bare` permits bare program names.
    pub fn parse(raw: &str, allow_bare: bool) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("path is empty".into());
        }
        if raw.contains('\0') {
            return Err("path contains a NUL byte".into());
        }
        if raw == "$CWD/*" {
            return Ok(PathSpec::CwdChildren);
        }
        let (spec, rest) = if raw == "~" {
            (PathSpec::Home(PathBuf::new()), "")
        } else if let Some(rest) = raw.strip_prefix("~/") {
            (PathSpec::Home(PathBuf::from(rest)), rest)
        } else if raw == "$CAN" {
            (PathSpec::Can(PathBuf::new()), "")
        } else if let Some(rest) = raw.strip_prefix("$CAN/") {
            (PathSpec::Can(PathBuf::from(rest)), rest)
        } else if raw == "$CWD" {
            (PathSpec::Cwd(PathBuf::new()), "")
        } else if let Some(rest) = raw.strip_prefix("$CWD/") {
            (PathSpec::Cwd(PathBuf::from(rest)), rest)
        } else if raw.starts_with('/') {
            (PathSpec::Absolute(PathBuf::from(raw)), raw)
        } else if raw.starts_with('~') {
            return Err(format!(
                "`{raw}`: only `~` and `~/...` are supported, not `~user`"
            ));
        } else if raw.starts_with('$') {
            return Err(format!(
                "`{raw}`: only the `$CWD` and `$CAN` variables are supported"
            ));
        } else if !raw.contains('/') && allow_bare {
            if raw == "." || raw == ".." {
                return Err(format!("`{raw}` is not a program name"));
            }
            return Ok(PathSpec::Bare(raw.to_owned()));
        } else {
            return Err(format!(
                "`{raw}` is relative; use an absolute path, `~/...` or `$CWD/...`"
            ));
        };
        for component in Path::new(rest).components() {
            match component {
                Component::CurDir | Component::ParentDir => {
                    return Err(format!("`{raw}` contains `.` or `..` components"));
                }
                Component::RootDir | Component::Normal(_) | Component::Prefix(_) => {}
            }
        }
        Ok(spec)
    }

    /// Resolves to a concrete path. Bare names are returned unchanged (as a relative path);
    /// look them up with a program search first. `$CAN` needs the can's root directory and is
    /// an error outside a can.
    pub fn resolve(&self, home: &Path, cwd: &Path, can: Option<&Path>) -> Result<PathBuf, String> {
        Ok(match self {
            PathSpec::Absolute(p) => p.clone(),
            PathSpec::Home(rest) => join_rest(home, rest),
            PathSpec::Cwd(rest) => join_rest(cwd, rest),
            PathSpec::Can(rest) => match can {
                Some(root) => join_rest(root, rest),
                None => return Err("`$CAN` is only available when running a can".into()),
            },
            PathSpec::CwdChildren => cwd.to_path_buf(),
            PathSpec::Bare(name) => PathBuf::from(name),
        })
    }

    /// Whether the path uses `$CAN`.
    pub fn is_can(&self) -> bool {
        matches!(self, PathSpec::Can(_))
    }
}

fn join_rest(base: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rest)
    }
}

/// An environment variable name pattern: exact (`TERM`) or prefix (`LC_*`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum EnvPattern {
    /// Matches exactly this name.
    Exact(String),
    /// Matches every name starting with this prefix.
    Prefix(String),
}

impl EnvPattern {
    /// Parses and validates a pattern.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let (body, is_prefix) = match raw.strip_suffix('*') {
            Some(body) => (body, true),
            None => (raw, false),
        };
        if body.is_empty() {
            return Err(format!(
                "`{raw}` would pass every variable; list the variables explicitly"
            ));
        }
        let mut chars = body.chars();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
        if !first_ok || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!(
                "`{raw}` is not a valid variable name (letters, digits, `_`, optional trailing `*`)"
            ));
        }
        // Dynamic-linker variables change what code runs inside the sandbox.
        let reaches_ld = if is_prefix {
            "LD_".starts_with(body) || body.starts_with("LD_")
        } else {
            body.starts_with("LD_")
        };
        if reaches_ld {
            return Err(format!(
                "`{raw}` would pass dynamic-linker variables (LD_*), which is not allowed"
            ));
        }
        Ok(if is_prefix {
            EnvPattern::Prefix(body.to_owned())
        } else {
            EnvPattern::Exact(body.to_owned())
        })
    }

    /// Whether `name` matches this pattern.
    pub fn matches(&self, name: &str) -> bool {
        match self {
            EnvPattern::Exact(n) => n == name,
            EnvPattern::Prefix(p) => name.starts_with(p.as_str()),
        }
    }

    /// The patterns' intersection: the names matched by both, if any.
    pub fn intersect(&self, other: &EnvPattern) -> Option<EnvPattern> {
        use EnvPattern::{Exact, Prefix};
        match (self, other) {
            (Exact(a), Exact(b)) => (a == b).then(|| self.clone()),
            (Exact(a), Prefix(_)) => other.matches(a).then(|| self.clone()),
            (Prefix(_), Exact(b)) => self.matches(b).then(|| other.clone()),
            (Prefix(a), Prefix(b)) => {
                if a.starts_with(b.as_str()) {
                    Some(self.clone())
                } else if b.starts_with(a.as_str()) {
                    Some(other.clone())
                } else {
                    None
                }
            }
        }
    }
}

impl fmt::Display for EnvPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvPattern::Exact(n) => f.write_str(n),
            EnvPattern::Prefix(p) => write!(f, "{p}*"),
        }
    }
}

impl TryFrom<String> for EnvPattern {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        EnvPattern::parse(&value)
    }
}

impl From<EnvPattern> for String {
    fn from(value: EnvPattern) -> Self {
        value.to_string()
    }
}

/// One validation problem, with the field it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Dotted field path, e.g. `capabilities.fs.rw[2]`.
    pub field: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

/// Errors from loading a manifest.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// The file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Path of the manifest.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The TOML is malformed or has unknown/mistyped fields.
    #[error("{0}")]
    Parse(#[from] toml::de::Error),
    /// The manifest parsed but failed validation.
    #[error("invalid manifest:\n{}", .0.iter().map(|p| format!("  - {p}")).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<Problem>),
}

impl Manifest {
    /// Parses and validates a manifest from TOML text.
    pub fn from_toml_str(text: &str) -> Result<Self, ManifestError> {
        let manifest: Manifest = toml::from_str(text)?;
        let problems = manifest.problems();
        if problems.is_empty() {
            Ok(manifest)
        } else {
            Err(ManifestError::Invalid(problems))
        }
    }

    /// Reads, parses and validates a manifest file.
    pub fn from_file(path: &Path) -> Result<Self, ManifestError> {
        let text = std::fs::read_to_string(path).map_err(|source| ManifestError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&text)
    }

    /// Returns every validation problem (empty when valid).
    pub fn problems(&self) -> Vec<Problem> {
        let mut out = Vec::new();
        let mut bad = |field: String, message: String| out.push(Problem { field, message });

        let can_format = self.manifest_version == CAN_MANIFEST_VERSION;
        if self.manifest_version != MANIFEST_VERSION && !can_format {
            bad(
                "manifest_version".into(),
                format!(
                    "unsupported version {} (expected {MANIFEST_VERSION}, or \
                     {CAN_MANIFEST_VERSION} for a can)",
                    self.manifest_version
                ),
            );
        }
        let uses_can = |raw: &str| raw == "$CAN" || raw.starts_with("$CAN/");
        if !can_format {
            let mut fields: Vec<(String, &String)> =
                vec![("entrypoint.path".into(), &self.entrypoint.path)];
            for (list, entries) in [
                ("capabilities.fs.ro", &self.capabilities.fs.ro),
                ("capabilities.fs.rw", &self.capabilities.fs.rw),
                ("capabilities.exec", &self.capabilities.exec),
            ] {
                fields.extend(
                    entries
                        .iter()
                        .enumerate()
                        .map(|(i, r)| (format!("{list}[{i}]"), r)),
                );
            }
            fields.extend(
                self.env
                    .set
                    .iter()
                    .map(|(k, v)| (format!("env.set.{k}"), v)),
            );
            fields.extend(
                self.entrypoint
                    .args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| (format!("entrypoint.args[{i}]"), a)),
            );
            for (field, raw) in fields {
                if uses_can(raw) {
                    bad(field, "`$CAN` needs manifest_version = 2".into());
                }
            }
            if self.pack.is_some() {
                bad("pack".into(), "`[pack]` needs manifest_version = 2".into());
            }
        }
        if let Some(pack) = &self.pack {
            for (list, entries) in [
                ("pack.include", &pack.include),
                ("pack.elf_roots", &pack.elf_roots),
            ] {
                for (i, raw) in entries.iter().enumerate() {
                    if !matches!(PathSpec::parse(raw, false), Ok(PathSpec::Absolute(_))) {
                        bad(
                            format!("{list}[{i}]"),
                            format!("`{raw}` must be an absolute path"),
                        );
                    }
                }
            }
            for (i, pat) in pack.exclude.iter().enumerate() {
                if pat.is_empty() || pat.contains('\0') {
                    bad(format!("pack.exclude[{i}]"), "empty pattern".into());
                }
            }
        }
        // `$CAN` inside `fs.rw` would let a can modify itself.
        for (i, raw) in self.capabilities.fs.rw.iter().enumerate() {
            if uses_can(raw) {
                bad(
                    format!("capabilities.fs.rw[{i}]"),
                    "a can's own files are read-only".into(),
                );
            }
        }
        if let Err(e) = validate_name(&self.name) {
            bad("name".into(), e);
        }
        if self.version.is_empty()
            || self.version.len() > 64
            || !self
                .version
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
        {
            bad(
                "version".into(),
                "must be 1-64 characters of [A-Za-z0-9.+-]".into(),
            );
        }
        if let Some(d) = &self.description
            && (d.len() > 512 || d.contains('\n'))
        {
            bad(
                "description".into(),
                "must be one line of at most 512 bytes".into(),
            );
        }
        match PathSpec::parse(&self.entrypoint.path, true) {
            Ok(PathSpec::Absolute(_) | PathSpec::Bare(_)) => {}
            Ok(PathSpec::Home(p)) if !p.as_os_str().is_empty() => {}
            Ok(PathSpec::Can(p)) if !p.as_os_str().is_empty() => {}
            Ok(_) => bad(
                "entrypoint.path".into(),
                "must be an absolute path, `~/...`, `$CAN/...` or a bare program name".into(),
            ),
            Err(e) => bad("entrypoint.path".into(), e),
        }
        for (i, arg) in self.entrypoint.args.iter().enumerate() {
            if arg.contains('\0') {
                bad(
                    format!("entrypoint.args[{i}]"),
                    "contains a NUL byte".into(),
                );
            } else if arg.starts_with("$CAN") {
                // Expanded at run time, so it must be a well-formed path inside the can
                // (anything starting with `$CAN` parses as one, or not at all).
                if let Err(e) = PathSpec::parse(arg, false) {
                    bad(format!("entrypoint.args[{i}]"), e);
                }
            }
        }
        for key in self.args.options.keys() {
            if let Err(e) = validate_option_name(key) {
                bad(format!("args.options.{key:?}"), e);
            }
        }
        if self.args.value_operands > MAX_VALUE_OPERANDS {
            bad(
                "args.value_operands".into(),
                format!("at most {MAX_VALUE_OPERANDS}"),
            );
        }
        if self.args.value_operands == 0 && !self.args.value_operands_unless.is_empty() {
            bad(
                "args.value_operands_unless".into(),
                "needs args.value_operands".into(),
            );
        }
        for (i, key) in self.args.value_operands_unless.iter().enumerate() {
            if !self.args.options.contains_key(key) {
                bad(
                    format!("args.value_operands_unless[{i}]"),
                    format!("`{key}` must also be listed in args.options"),
                );
            }
        }
        for (list, entries, bare) in [
            ("capabilities.fs.ro", &self.capabilities.fs.ro, false),
            ("capabilities.fs.rw", &self.capabilities.fs.rw, false),
            ("capabilities.exec", &self.capabilities.exec, true),
        ] {
            for (i, raw) in entries.iter().enumerate() {
                match PathSpec::parse(raw, bare) {
                    Err(e) => bad(format!("{list}[{i}]"), e),
                    Ok(PathSpec::CwdChildren) if list != "capabilities.fs.rw" => bad(
                        format!("{list}[{i}]"),
                        "`$CWD/*` is only allowed in capabilities.fs.rw".into(),
                    ),
                    Ok(_) => {}
                }
            }
        }
        for (list, entries) in [
            ("ensure_dirs", &self.capabilities.fs.ensure_dirs),
            ("ensure_files", &self.capabilities.fs.ensure_files),
        ] {
            for (i, raw) in entries.iter().enumerate() {
                let field = format!("capabilities.fs.{list}[{i}]");
                match PathSpec::parse(raw, false) {
                    Ok(PathSpec::Cwd(rest)) => {
                        let mut parts = rest.components();
                        let name = match (parts.next(), parts.next()) {
                            (Some(Component::Normal(n)), None) => n.to_str().unwrap_or(""),
                            _ => "",
                        };
                        if name.is_empty() {
                            bad(field, format!("`{raw}`: use `$CWD/NAME` (one directory)"));
                        } else if PROJECT_TRIGGER_NAMES.contains(&name) {
                            bad(
                                field,
                                format!("`{raw}`: `{name}` runs code outside the sandbox"),
                            );
                        }
                    }
                    Ok(PathSpec::Home(rest)) if list == "ensure_dirs" => {
                        let base = rest.parent().unwrap_or(Path::new(""));
                        let name = match rest.components().next_back() {
                            Some(Component::Normal(n)) => n.to_str().unwrap_or(""),
                            _ => "",
                        };
                        if name.is_empty() || !HOME_DATA_DIRS.iter().any(|d| base == Path::new(d)) {
                            bad(
                                field,
                                format!(
                                    "`{raw}`: use `$CWD/NAME`, or `~/.local/share/NAME`, \
                                     `~/.local/state/NAME` or `~/.cache/NAME` (one directory)"
                                ),
                            );
                        }
                    }
                    Ok(_) if list == "ensure_dirs" => bad(
                        field,
                        format!(
                            "`{raw}`: use `$CWD/NAME`, or `~/.local/share/NAME`, \
                             `~/.local/state/NAME` or `~/.cache/NAME`"
                        ),
                    ),
                    Ok(_) => bad(field, format!("`{raw}`: use `$CWD/NAME`")),
                    Err(e) => bad(field, e),
                }
            }
        }
        for (i, name) in self.capabilities.cants.iter().enumerate() {
            if let Err(e) = validate_name(name) {
                bad(format!("capabilities.cants[{i}]"), e);
            }
        }
        let url_args = self.args.operands == OperandKind::Url
            || self.args.options.values().any(|k| *k == OptionKind::Url);
        if url_args && self.capabilities.network.allow_list().is_none() {
            bad(
                "args".into(),
                "URL arguments add hosts to an allow list; they need `capabilities.network = { \
                 allow = [...] }`"
                    .into(),
            );
        }
        if let Network::Allow {
            hosts: entries,
            env,
        } = &self.capabilities.network
        {
            let patterns = self.env_patterns();
            for (i, item) in env.iter().enumerate() {
                let field = format!("capabilities.network.allow_env[{i}]");
                if let EnvHost::Split(SplitHost {
                    default: Some(0), ..
                }) = item
                {
                    bad(field.clone(), "`default` must be a port, 1 to 65535".into());
                }
                for name in item.vars() {
                    if let Err(e) = validate_env_name(name) {
                        bad(field.clone(), e);
                    } else if !self.env.set.contains_key(name)
                        && !patterns.iter().any(|p| p.matches(name))
                    {
                        bad(
                            field.clone(),
                            format!(
                                "`{name}` isn't passed to the program (`[env] pass`) or set by \
                                 `[env] set`: the program must see the host it was allowed"
                            ),
                        );
                    }
                }
            }
            if self.capabilities.unix_sockets {
                bad(
                    "capabilities.network.allow".into(),
                    "can't be combined with `unix_sockets = true`: Unix sockets reach local \
                     services (the host's name service, Docker, D-Bus) that could reach the \
                     network around the allow list"
                        .into(),
                );
            }
            let mut seen = std::collections::BTreeSet::new();
            for (i, raw) in entries.iter().enumerate() {
                match net::HostPort::parse(raw) {
                    Ok(h) if !seen.insert(h.clone()) => bad(
                        format!("capabilities.network.allow[{i}]"),
                        format!("`{raw}` is listed twice (as {h})"),
                    ),
                    Ok(_) => {}
                    Err(e) => bad(
                        format!("capabilities.network.allow[{i}]"),
                        format!("`{raw}` {e}"),
                    ),
                }
            }
        }
        for (i, raw) in self.env.pass.iter().enumerate() {
            if let Err(e) = EnvPattern::parse(raw) {
                bad(format!("env.pass[{i}]"), e);
            }
        }
        for (name, value) in &self.env.set {
            if let Err(e) = validate_env_name(name) {
                bad(format!("env.set.{name}"), e);
            } else if value.contains('\0') {
                bad(
                    format!("env.set.{name}"),
                    "value contains a NUL byte".into(),
                );
            } else if value.starts_with("$CWD")
                || value.starts_with("$CAN")
                || value.starts_with('~')
            {
                match PathSpec::parse(value, false) {
                    Err(e) => bad(format!("env.set.{name}"), e),
                    Ok(PathSpec::CwdChildren) => bad(
                        format!("env.set.{name}"),
                        "`$CWD/*` is not a single path".into(),
                    ),
                    Ok(_) => {}
                }
            }
        }
        out
    }

    /// The env patterns, parsed. Only valid on a validated manifest.
    pub fn env_patterns(&self) -> Vec<EnvPattern> {
        self.env
            .pass
            .iter()
            .filter_map(|p| EnvPattern::parse(p).ok())
            .collect()
    }
}

/// Names a manifest may set in `[env] set`: `[A-Za-z_][A-Za-z0-9_]*`, but not the dynamic
/// loader's `LD_*` or `cant`'s own `CANT_POLICY`.
fn validate_env_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ok {
        return Err(format!("`{name}` is not a valid variable name"));
    }
    if name.starts_with("LD_") || name == "CANT_POLICY" {
        return Err(format!("`{name}` can't be set by a manifest"));
    }
    Ok(())
}

/// Validates a cant name (also used to look manifests up by name).
pub fn validate_name(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !first_ok
        || name.len() > 64
        || !chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "`{name}` is not a valid cant name (1-64 of [a-z0-9._-], starting with a letter or digit)"
        ));
    }
    Ok(())
}

fn validate_option_name(key: &str) -> Result<(), String> {
    let ok_chars = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if let Some(long) = key.strip_prefix("--") {
        if ok_chars(long) && !long.starts_with('-') {
            return Ok(());
        }
    } else if let Some(short) = key.strip_prefix('-')
        && short.chars().count() == 1
        && ok_chars(short)
        && short != "-"
    {
        return Ok(());
    }
    Err(format!(
        "`{key}` must be a short option (`-o`) or a long option (`--output`)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAT: &str = r#"
manifest_version = 1
name = "cat"
version = "0.1.0"
description = "Concatenate files"

[entrypoint]
path = "/usr/bin/cat"

[args]
operands = "r"

[env]
pass = ["LANG", "LC_*"]
"#;

    fn problems_of(text: &str) -> Vec<Problem> {
        match Manifest::from_toml_str(text) {
            Err(ManifestError::Invalid(p)) => p,
            other => panic!("expected validation failure, got {other:?}"),
        }
    }

    #[test]
    fn every_field_is_checked() {
        let base = |top: &str, rest: &str| {
            format!(
                "manifest_version = 1\nname = \"m\"\nversion = \"0\"\n{top}\n[entrypoint]\n{rest}"
            )
        };
        for (text, field, want) in [
            (
                base(
                    &format!("description = \"{}\"", "x".repeat(600)),
                    "path = \"cat\"",
                ),
                "description",
                "one line",
            ),
            (
                base("", "path = \"$CWD\""),
                "entrypoint.path",
                "must be an absolute path",
            ),
            (base("", "path = \"\""), "entrypoint.path", "path is empty"),
            (
                base("", "path = \"cat\"\nargs = [\"a\\u0000b\"]"),
                "entrypoint.args[0]",
                "NUL",
            ),
            (
                base("", "path = \"cat\"\nargs = [\"$CANDY\"]"),
                "entrypoint.args[0]",
                "only the `$CWD` and `$CAN` variables",
            ),
            (
                base("", "path = \"cat\"\n[env]\nset = { A = \"x\\u0000\" }"),
                "env.set.A",
                "NUL",
            ),
            (
                base("", "path = \"cat\"\n[env]\nset = { A = \"$CWD/*\" }"),
                "env.set.A",
                "not a single path",
            ),
            (
                base("", "path = \"cat\"\n[args.options]\n\"x\" = \"value\""),
                "args.options",
                "",
            ),
        ] {
            let p = problems_of(&text);
            let found = p
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                found.contains(field) && found.contains(want),
                "{field}: wanted {want:?} in:\n{found}"
            );
        }
        let e = Manifest::from_file(std::path::Path::new("/no/such/manifest.toml"))
            .expect_err("missing");
        assert!(e.to_string().contains("/no/such/manifest.toml"), "{e}");
    }

    #[test]
    fn cwd_children_only_in_rw_and_ensure_names_are_single_safe_entries() {
        let with = |caps: &str| format!("{CAT}\n[capabilities]\n{caps}\n");
        assert!(Manifest::from_toml_str(&with("fs.rw = [\"$CWD/*\"]")).is_ok());
        assert!(
            Manifest::from_toml_str(&with(
                "fs.rw = [\"$CWD/*\"]\nfs.ensure_dirs = [\"$CWD/target\"]\nfs.ensure_files = [\"$CWD/Cargo.lock\"]"
            ))
            .is_ok()
        );
        // A program's own data, state or cache directory under ~.
        for ok in [
            "fs.ensure_dirs = [\"~/.local/share/mcp-memory\"]",
            "fs.ensure_dirs = [\"~/.local/state/x\"]",
            "fs.ensure_dirs = [\"~/.cache/x\"]",
        ] {
            assert!(Manifest::from_toml_str(&with(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "fs.ro = [\"$CWD/*\"]",
            "exec = [\"$CWD/*\"]",
            "fs.ensure_dirs = [\"$CWD\"]",
            "fs.ensure_dirs = [\"$CWD/a/b\"]",
            "fs.ensure_dirs = [\"~/target\"]",
            "fs.ensure_dirs = [\"~/.local/share\"]",
            "fs.ensure_dirs = [\"~/.local/share/a/b\"]",
            "fs.ensure_dirs = [\"~/.local/bin/x\"]",
            "fs.ensure_dirs = [\"~/.config/autostart\"]",
            "fs.ensure_dirs = [\"~/.ssh/x\"]",
            "fs.ensure_dirs = [\"/var/x\"]",
            "fs.ensure_files = [\"~/.cache/x\"]",
            "fs.ensure_dirs = [\"$CWD/.git\"]",
            "fs.ensure_files = [\"$CWD/.envrc\"]",
            "fs.ensure_files = [\"/etc/x\"]",
            "fs.ensure_dirs = [\"~\"]",
            "fs.ensure_dirs = [\"\"]",
        ] {
            assert!(Manifest::from_toml_str(&with(bad)).is_err(), "{bad}");
        }
        let env = format!("{CAT}\n[env]\nset = {{ X = \"$CWD/*\" }}\n");
        assert!(Manifest::from_toml_str(&env).is_err());
    }

    #[test]
    fn can_paths_and_pack_need_version_2() {
        let v2 = |extra: &str| {
            format!(
                "manifest_version = 2\nname = \"git\"\nversion = \"1\"\n\
                 [entrypoint]\npath = \"$CAN/usr/bin/git\"\n{extra}"
            )
        };
        let ok = v2(
            "args = [\"$CAN/usr/share/git/x\", \"--literal\", \"~/not-expanded\"]\n\
             [capabilities]\nfs.ro = [\"$CAN/usr/share\"]\nexec = [\"$CAN/usr/lib/git-core\"]\n\
             [env]\nset = { GIT_EXEC_PATH = \"$CAN/usr/lib/git-core\" }\n\
             [pack]\ninclude = [\"/usr/lib/git-core\"]\nexclude = [\"**/*.pyc\"]\nelf_roots = [\"/usr/lib/git-core\"]\n",
        );
        let m = Manifest::from_toml_str(&ok).expect("valid v2");
        assert_eq!(m.pack.expect("pack").include, ["/usr/lib/git-core"]);

        for bad in [
            "[capabilities]\nfs.rw = [\"$CAN/x\"]\n",
            "[pack]\ninclude = [\"relative\"]\n",
            "[pack]\nelf_roots = [\"$CAN/x\"]\n",
            "[pack]\nunknown = 1\n",
            "[pack]\nexclude = [\"\"]\n",
            "args = [\"$CAN/../x\"]\n",
            "args = [\"$CANDY\"]\n",
        ] {
            assert!(Manifest::from_toml_str(&v2(bad)).is_err(), "{bad}");
        }
        let v1 = ok.replace("manifest_version = 2", "manifest_version = 1");
        let p = problems_of(&v1);
        for field in [
            "entrypoint.path",
            "capabilities.fs.ro[0]",
            "env.set.GIT_EXEC_PATH",
            "entrypoint.args[0]",
            "pack",
        ] {
            assert!(p.iter().any(|x| x.field == field), "{field}: {p:?}");
        }
    }

    #[test]
    fn can_paths_resolve_only_inside_a_can() {
        let spec = PathSpec::parse("$CAN/usr/bin/git", false).expect("parse");
        assert!(spec.is_can());
        let (h, c) = (Path::new("/home/u"), Path::new("/work"));
        assert_eq!(
            spec.resolve(h, c, Some(Path::new("/cans/x/root"))),
            Ok(PathBuf::from("/cans/x/root/usr/bin/git"))
        );
        assert!(spec.resolve(h, c, None).is_err());
        assert!(PathSpec::parse("$CAN/../x", false).is_err());
        // The other forms resolve the same with or without a can.
        for (raw, bare, want) in [("$CWD/*", false, "/work"), ("git", true, "git")] {
            let spec = PathSpec::parse(raw, bare).expect("parse");
            assert_eq!(spec.resolve(h, c, None), Ok(PathBuf::from(want)), "{raw}");
        }
        assert_eq!(
            PathSpec::parse("/a\0b", false),
            Err("path contains a NUL byte".to_string())
        );
    }

    #[test]
    fn parses_minimal_manifest() {
        let m = Manifest::from_toml_str(CAT).expect("valid");
        assert_eq!(m.name, "cat");
        assert_eq!(m.args.operands, OperandKind::R);
        assert!(!m.capabilities.network.any());
        assert_eq!(
            m.env_patterns(),
            vec![
                EnvPattern::Exact("LANG".into()),
                EnvPattern::Prefix("LC_".into())
            ]
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = CAT.replace("[env]", "[capabilities]\nnetwrk = true\n[env]");
        let err = Manifest::from_toml_str(&text).expect_err("typo must fail");
        assert!(matches!(err, ManifestError::Parse(_)), "{err}");
        assert!(err.to_string().contains("netwrk"), "{err}");
    }

    #[test]
    fn rejects_unknown_top_level_field() {
        let text = format!("{CAT}\nallow_all = true\n");
        assert!(Manifest::from_toml_str(&text).is_err());
    }

    #[test]
    fn rejects_bad_operand_kind() {
        let text = CAT.replace(r#"operands = "r""#, r#"operands = "rwx""#);
        assert!(matches!(
            Manifest::from_toml_str(&text),
            Err(ManifestError::Parse(_))
        ));
    }

    #[test]
    fn rejects_wrong_version() {
        let text = CAT.replace("manifest_version = 1", "manifest_version = 3");
        let p = problems_of(&text);
        assert_eq!(p[0].field, "manifest_version");
    }

    #[test]
    fn rejects_bad_names() {
        for name in ["", "Cat", "-cat", "ca/t", "c at", &"a".repeat(65)] {
            let text = CAT.replace(r#"name = "cat""#, &format!("name = {name:?}"));
            let p = problems_of(&text);
            assert!(p.iter().any(|p| p.field == "name"), "{name}: {p:?}");
        }
    }

    #[test]
    fn home_entrypoints_and_env_set() {
        let ok = r#"
manifest_version = 1
name = "cargo"
version = "1"
[entrypoint]
path = "~/.cargo/bin/cargo"
[env]
set = { CARGO_NET_OFFLINE = "true", TMPDIR = "$CWD/target/tmp", CARGO_HOME = "~/.cargo" }
"#;
        let m = Manifest::from_toml_str(ok).expect("valid");
        assert_eq!(m.env.set["TMPDIR"], "$CWD/target/tmp");

        let bad = ok
            .replace("~/.cargo/bin/cargo", "~")
            .replace("CARGO_NET_OFFLINE", "LD_PRELOAD")
            .replace("\"$CWD/target/tmp\"", "\"$CWD/../x\"")
            .replace("CARGO_HOME", "1X");
        let fields: Vec<String> = problems_of(&bad).into_iter().map(|p| p.field).collect();
        assert_eq!(
            fields,
            vec![
                "entrypoint.path",
                "env.set.1X",
                "env.set.LD_PRELOAD",
                "env.set.TMPDIR"
            ]
        );
    }

    #[test]
    fn cants_must_be_names() {
        let text = CAT.replace(
            "[env]",
            "[capabilities]\ncants = [\"git\", \"../x\"]\n[env]",
        );
        let fields: Vec<String> = problems_of(&text).into_iter().map(|p| p.field).collect();
        assert_eq!(fields, vec!["capabilities.cants[1]"]);
    }

    #[test]
    fn value_operands_are_checked() {
        let ok = r#"
manifest_version = 1
name = "grep"
version = "1"
[entrypoint]
path = "grep"
[args]
operands = "r"
value_operands = 1
value_operands_unless = ["-e"]
[args.options]
"-e" = "value"
"#;
        let m = Manifest::from_toml_str(ok).expect("valid");
        assert_eq!(m.args.value_operands, 1);

        let bad = ok
            .replace("value_operands = 1", "value_operands = 5")
            .replace("[\"-e\"]", "[\"-e\", \"-f\"]");
        let fields: Vec<String> = problems_of(&bad).into_iter().map(|p| p.field).collect();
        assert_eq!(
            fields,
            vec!["args.value_operands", "args.value_operands_unless[1]"]
        );

        let orphan = ok.replace("value_operands = 1\n", "");
        let fields: Vec<String> = problems_of(&orphan).into_iter().map(|p| p.field).collect();
        assert_eq!(fields, vec!["args.value_operands_unless"]);
    }

    #[test]
    fn collects_all_problems() {
        let text = r#"
manifest_version = 1
name = "x"
version = "1 0"
[entrypoint]
path = "bin/x"
[capabilities]
fs.ro = ["relative/path", "~bob/x", "/a/../etc"]
fs.rw = ["$HOME/x"]
exec = ["./x"]
[env]
pass = ["*", "LD_PRELOAD", "L*", "9X"]
"#;
        let fields: Vec<String> = problems_of(text).into_iter().map(|p| p.field).collect();
        assert_eq!(
            fields,
            vec![
                "version",
                "entrypoint.path",
                "capabilities.fs.ro[0]",
                "capabilities.fs.ro[1]",
                "capabilities.fs.ro[2]",
                "capabilities.fs.rw[0]",
                "capabilities.exec[0]",
                "env.pass[0]",
                "env.pass[1]",
                "env.pass[2]",
                "env.pass[3]",
            ]
        );
    }

    #[test]
    fn entrypoint_must_be_absolute_home_or_bare() {
        for bad in ["bin/cat", "$CWD/cat", "~"] {
            let p = problems_of(&CAT.replace("/usr/bin/cat", bad));
            assert_eq!(p[0].field, "entrypoint.path", "{bad}");
        }
        Manifest::from_toml_str(&CAT.replace("/usr/bin/cat", "~/bin/cat")).expect("home ok");
        let m = Manifest::from_toml_str(&CAT.replace("/usr/bin/cat", "cat")).expect("bare ok");
        assert_eq!(m.entrypoint.path, "cat");
    }

    #[test]
    fn option_names() {
        for good in ["-o", "--output", "--dump-header", "-O"] {
            assert!(validate_option_name(good).is_ok(), "{good}");
        }
        for bad in ["o", "-", "--", "-oo", "---x", "--out=x", "--a b"] {
            assert!(validate_option_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn path_specs() {
        let home = Path::new("/home/u");
        let cwd = Path::new("/work");
        let r = |s: &str| {
            PathSpec::parse(s, false)
                .expect("valid")
                .resolve(home, cwd, None)
                .expect("resolves")
        };
        assert_eq!(r("~"), PathBuf::from("/home/u"));
        assert_eq!(r("~/.vimrc"), PathBuf::from("/home/u/.vimrc"));
        assert_eq!(r("$CWD"), PathBuf::from("/work"));
        assert_eq!(r("$CWD/src"), PathBuf::from("/work/src"));
        assert_eq!(r("/usr/share"), PathBuf::from("/usr/share"));
        assert!(PathSpec::parse("git", false).is_err());
        assert_eq!(
            PathSpec::parse("git", true),
            Ok(PathSpec::Bare("git".into()))
        );
        assert!(PathSpec::parse("~/a/../../etc", false).is_err());
        assert!(PathSpec::parse("..", true).is_err());
    }

    #[test]
    fn env_pattern_intersection() {
        let p = |s: &str| EnvPattern::parse(s).expect("valid");
        assert_eq!(p("LC_*").intersect(&p("LC_ALL")), Some(p("LC_ALL")));
        assert_eq!(p("LC_ALL").intersect(&p("LC_*")), Some(p("LC_ALL")));
        assert_eq!(p("LC_*").intersect(&p("LC_A*")), Some(p("LC_A*")));
        assert_eq!(p("LC_A*").intersect(&p("LC_*")), Some(p("LC_A*")));
        assert_eq!(p("LC_*").intersect(&p("XDG_*")), None);
        assert_eq!(p("LANG").intersect(&p("LC_*")), None);
        assert_eq!(p("TERM").intersect(&p("TERM")), Some(p("TERM")));
        assert_eq!(p("TERM").intersect(&p("HOME")), None);
    }
    #[test]
    fn network_is_false_true_or_an_allow_list() {
        let with = |net: &str| {
            CAT.replace(
                "[env]",
                &format!("[capabilities]\nnetwork = {net}\n\n[env]"),
            )
        };
        let off = Manifest::from_toml_str(CAT).expect("default");
        assert_eq!(off.capabilities.network, Network::Off);
        assert!(!off.capabilities.network.any() && off.capabilities.network.allow_list().is_none());
        let on = Manifest::from_toml_str(&with("true")).expect("true");
        assert_eq!(on.capabilities.network, Network::On);
        assert!(on.capabilities.network.any() && on.capabilities.network.allow_list().is_none());
        assert_eq!(
            Manifest::from_toml_str(&with("false"))
                .expect("false")
                .capabilities
                .network,
            Network::Off
        );
        let allow = Manifest::from_toml_str(&with(
            r#"{ allow = ["api.github.com", "*.example.com:8443"] }"#,
        ))
        .expect("allow");
        let net = &allow.capabilities.network;
        assert!(net.any());
        let list = net.allow_list().expect("a list");
        assert_eq!(
            list.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["api.github.com:443", "*.example.com:8443"]
        );
        // Written back the same way, and read again to the same manifest.
        for m in [&off, &on, &allow] {
            let text = toml::to_string(m).expect("serialize");
            assert_eq!(&Manifest::from_toml_str(&text).expect("again"), m, "{text}");
        }
        assert!(toml::to_string(&allow).expect("ser").contains("allow = ["));
        // Not a bool or a table, a table without `allow`, another key, `allow` twice.
        for (net, want) in [
            ("\"yes\"", "expected `false`, `true` or"),
            ("{}", "missing field `allow`"),
            ("{ hosts = [] }", "unknown field `hosts`"),
            ("{ allow = 3 }", "invalid type"),
        ] {
            let e = Manifest::from_toml_str(&with(net))
                .expect_err(net)
                .to_string();
            assert!(e.contains(want), "{net}: {e}");
        }
        let e = toml::from_str::<Network>("allow = []\nallow = []").expect_err("duplicate");
        assert!(e.to_string().contains("duplicate"), "{e}");
        // Each bad entry is a problem of its own; an empty list and duplicates too.
        let p = problems_of(&with(
            r#"{ allow = ["10.0.0.1", "a.com", "a.com:443", "*.com"] }"#,
        ));
        let text = p
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.contains(
                "capabilities.network.allow[0]: `10.0.0.1` `10.0.0.1` reads as an IP address"
            ),
            "{text}"
        );
        assert!(
            text.contains("allow[2]: `a.com:443` is listed twice (as a.com:443)"),
            "{text}"
        );
        assert!(text.contains("allow[3]: `*.com`"), "{text}");
        assert_eq!(p.len(), 3, "{text}");
        // An allow list and Unix sockets don't go together.
        let both = CAT.replace(
            "[env]",
            "[capabilities]\nnetwork = { allow = [\"a.com\"] }\nunix_sockets = true\n\n[env]",
        );
        let p = problems_of(&both);
        assert!(
            p[0].to_string()
                .contains("can't be combined with `unix_sockets = true`"),
            "{}",
            p[0]
        );
        // An empty list: only the hosts the user adds at run time (`--allow-host`), e.g. a
        // Kubernetes API server named in a kubeconfig.
        let m = Manifest::from_toml_str(&with("{ allow = [] }")).expect("empty list");
        assert_eq!(m.capabilities.network.allow_list(), Some(Vec::new()));
        // allow_env: the variables must reach the program; with them, `allow` may be empty.
        let env = |net: &str, env: &str| {
            CAT.replace("operands = \"r\"", "")
                .replace(
                    "[env]",
                    &format!("[capabilities]\nnetwork = {net}\n\n[env]"),
                )
                .replace("pass = [\"LANG\", \"LC_*\"]", env)
        };
        let ok = env(
            r#"{ allow = [], allow_env = ["GRAFANA_URL", "GH_HOST"] }"#,
            "pass = [\"GRAFANA_*\"]\nset = { GH_HOST = \"ghe.corp.com\" }",
        );
        let m = Manifest::from_toml_str(&ok).expect("allow_env");
        assert_eq!(
            m.capabilities.network.allow_env(),
            [
                EnvHost::Var("GRAFANA_URL".into()),
                EnvHost::Var("GH_HOST".into())
            ]
        );
        assert_eq!(m.capabilities.network.allow_list(), Some(Vec::new()));
        let text = toml::to_string(&m).expect("ser");
        assert!(text.contains("allow_env = ["), "{text}");
        assert_eq!(Manifest::from_toml_str(&text).expect("again"), m);
        assert!(Network::On.allow_env().is_empty());
        // The `{ host, port }` form: both variables must reach the program.
        let split = env(
            r#"{ allow = [], allow_env = ["DB_URL", { host = "MYSQL_HOST", port = "MYSQL_PORT", default = 3306 }, { host = "PG_HOST", port = "PG_PORT" }] }"#,
            "pass = [\"MYSQL_*\", \"PG_*\", \"DB_URL\"]",
        );
        let m = Manifest::from_toml_str(&split).expect("split");
        let items = m.capabilities.network.allow_env();
        assert_eq!(
            items.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["DB_URL", "MYSQL_HOST:MYSQL_PORT", "PG_HOST:PG_PORT"]
        );
        assert_eq!(items[1].vars(), ["MYSQL_HOST", "MYSQL_PORT"]);
        assert_eq!(
            items[1],
            EnvHost::Split(SplitHost {
                host: "MYSQL_HOST".into(),
                port: "MYSQL_PORT".into(),
                default: Some(3306)
            })
        );
        let text = toml::to_string(&m).expect("ser");
        assert!(text.contains("default = 3306"), "{text}");
        assert!(!text.contains("default = 0"), "{text}");
        assert_eq!(Manifest::from_toml_str(&text).expect("again"), m);
        let p = problems_of(&env(
            r#"{ allow = [], allow_env = [{ host = "MYSQL_HOST", port = "NOT_PASSED", default = 0 }] }"#,
            "pass = [\"MYSQL_*\"]",
        ))
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
        assert!(p.contains("`NOT_PASSED` isn't passed"), "{p}");
        assert!(p.contains("`default` must be a port"), "{p}");
        assert!(!p.contains("`MYSQL_HOST` isn't passed"), "{p}");
        for (bad, why) in [
            (r#"{ host = "A" }"#, "missing field `port`"),
            (
                r#"{ host = "A", port = "B", extra = 1 }"#,
                "unknown field `extra`",
            ),
            ("3", "a variable's name"),
        ] {
            let e = toml::from_str::<Network>(&format!("allow = []\nallow_env = [{bad}]"))
                .expect_err(bad)
                .to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
        let p = problems_of(&env(
            r#"{ allow = ["a.com"], allow_env = ["NOT_PASSED", "bad-name"] }"#,
            "pass = [\"LANG\"]",
        ));
        let text = p
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.contains("allow_env[0]: `NOT_PASSED` isn't passed to the program"),
            "{text}"
        );
        assert!(text.contains("allow_env[1]:"), "{text}");
        let e = toml::from_str::<Network>("allow = []\nallow_env = []\nallow_env = []")
            .expect_err("duplicate");
        assert!(e.to_string().contains("duplicate"), "{e}");
        // URL arguments: they need an allow list, and let it be empty.
        let url = |net: &str, args: &str| {
            CAT.replace("operands = \"r\"", args).replace(
                "[env]",
                &format!("[capabilities]\nnetwork = {net}\n\n[env]"),
            )
        };
        assert!(Manifest::from_toml_str(&url("{ allow = [] }", "operands = \"url\"")).is_ok());
        assert!(
            Manifest::from_toml_str(&url(
                "{ allow = [] }",
                "[args.options]\n\"--url\" = \"url\""
            ))
            .is_ok()
        );
        let p = problems_of(&url("true", "operands = \"url\""));
        assert!(
            p[0].to_string().contains("URL arguments add hosts"),
            "{}",
            p[0]
        );
        // A list that didn't validate still gives the entries that parse.
        assert_eq!(
            Network::Allow {
                hosts: vec!["a.com".into(), "!".into()],
                env: Vec::new()
            }
            .allow_list()
            .expect("list")
            .len(),
            1
        );
    }
}
