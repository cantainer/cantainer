//! Building a policy from a manifest, a command line and the user's explicit grants.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use std::collections::BTreeMap;

use cant_manifest::net::UserHost;
use cant_manifest::{EnvHost, Manifest, PROJECT_TRIGGER_NAMES, PathSpec};

use crate::protect::{Collision, Protected};
use crate::{Access, Grant, Origin, Policy, UserHostGrant, file_args, url_args};

/// Fixed directories searched for bare program names. The caller's `$PATH` is never used:
/// it is attacker-influenced in exactly the situations a sandbox is for.
#[cfg(not(target_os = "macos"))]
pub const SYSTEM_BIN_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/usr/sbin",
    "/sbin",
];

/// macOS: also Homebrew's directories on Apple silicon, before the system's, in Homebrew's own
/// order, so the built-in `git` is Homebrew's git where it's installed (Apple's shim can't run
/// in a cant with Xcode selected). Like Intel Homebrew's `/usr/local/bin`, already first, they
/// are writable by the user (maintainer left it to Claude, 2026-12-19; 12.14 grants such a
/// program's own libraries).
#[cfg(target_os = "macos")]
pub const SYSTEM_BIN_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/usr/bin",
    "/bin",
    "/usr/local/sbin",
    "/opt/homebrew/sbin",
    "/usr/sbin",
    "/sbin",
];

/// NixOS: the programs of the system configuration, and of each user in it. Only root can change
/// either, like `/usr/bin` elsewhere. A user's own Nix profile (`~/.nix-profile/bin`) isn't
/// searched: any program running as the user can write there (maintainer, 2026-12-30). Nor is
/// `/run/wrappers/bin`: its setuid programs can't gain rights in a cant.
#[cfg(target_os = "linux")]
const NIXOS_SYSTEM_BIN: &str = "/run/current-system/sw/bin";
#[cfg(target_os = "linux")]
const NIXOS_USER_PROFILES: &str = "/etc/profiles/per-user";

/// The directories searched for bare program names: [`SYSTEM_BIN_DIRS`], then on NixOS its own
/// where they exist.
pub fn program_dirs() -> Vec<PathBuf> {
    #[allow(unused_mut)]
    let mut dirs: Vec<PathBuf> = SYSTEM_BIN_DIRS.iter().map(PathBuf::from).collect();
    #[cfg(target_os = "linux")]
    dirs.extend(nixos_bin_dirs(
        Path::new(NIXOS_SYSTEM_BIN),
        Path::new(NIXOS_USER_PROFILES),
        this_user,
    ));
    dirs
}

/// NixOS's program directories that exist: `system`, and `profiles/USER/bin`.
#[cfg(target_os = "linux")]
fn nixos_bin_dirs(
    system: &Path,
    profiles: &Path,
    user: impl FnOnce() -> Option<String>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if system.is_dir() {
        dirs.push(system.to_path_buf());
    }
    if profiles.is_dir()
        && let Some(user) = user()
    {
        let bin = profiles.join(user).join("bin");
        if bin.is_dir() {
            dirs.push(bin);
        }
    }
    dirs
}

/// The name of the user `cant` runs as, from `/etc/passwd`.
#[cfg(target_os = "linux")]
fn this_user() -> Option<String> {
    user_name(Path::new("/etc/passwd"), rustix::process::getuid().as_raw())
}

/// The name of the user `uid` in `passwd`. Never `$USER`, which the caller chooses.
#[cfg(target_os = "linux")]
fn user_name(passwd: &Path, uid: u32) -> Option<String> {
    let text = std::fs::read(passwd).ok()?;
    String::from_utf8_lossy(&text).lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let id: u32 = fields.nth(1)?.parse().ok()?;
        (id == uid && !matches!(name, "" | "." | "..") && !name.contains('/'))
            .then(|| name.to_owned())
    })
}

/// [`program_dirs`] for a message.
pub fn program_dirs_text() -> String {
    let dirs: Vec<String> = program_dirs()
        .iter()
        .map(|d| d.display().to_string())
        .collect();
    dirs.join(", ")
}

/// Where Nix keeps every package, each in a directory of its own.
pub const NIX_STORE: &str = "/nix/store";

/// The package directory in `store` that holds `file` (canonical): `/nix/store/HASH-git-2.56.1`.
fn package_in(store: &Path, file: &Path) -> Option<PathBuf> {
    let mut rest = file.strip_prefix(store).ok()?.components();
    let package = rest.next()?;
    // A program that is itself a store entry has no directory of its own.
    rest.next()?;
    Some(store.join(package))
}

/// Inputs that come from the environment of `cant` itself.
#[derive(Debug, Clone)]
pub struct Context {
    /// The user's home directory.
    pub home: PathBuf,
    /// The directory `cant` runs in (`$CWD` in manifests).
    pub cwd: PathBuf,
    /// Protected paths.
    pub protected: Protected,
    /// The root of the can's files when running a can (`$CAN` in its manifest).
    pub can: Option<PathBuf>,
    /// Hosts the user added with `--allow-host`.
    pub allow_hosts: Vec<UserHost>,
    /// `--allow-loopback`: the user's hosts may be loopback addresses.
    pub allow_loopback: bool,
    /// The environment `allow_env` variables are read from (the process's, by default).
    pub env: BTreeMap<String, String>,
}

impl Context {
    /// Context with the built-in protected paths, at the XDG locations this process's
    /// environment names.
    pub fn new(home: PathBuf, cwd: PathBuf) -> Self {
        let protected = Protected::new(&crate::dirs::Xdg::from_env(&home));
        Context {
            home,
            cwd,
            protected,
            can: None,
            allow_hosts: Vec::new(),
            allow_loopback: false,
            // Not `std::env::vars()`, which panics on a variable that isn't UTF-8.
            env: std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
        }
    }

    /// The same context for running a can whose files are in `root`, by its real path: `$CAN`
    /// in the label and the grant on the can's files name it as the kernel resolves it
    /// (macOS's Seatbelt matches real paths only, and a store under `/var/folders` or `/tmp` is
    /// under `/private`; Node resolves its script there).
    pub fn with_can(mut self, root: PathBuf) -> Self {
        self.can = Some(std::fs::canonicalize(&root).unwrap_or(root));
        self
    }

    /// Shows a path relative to home (`~/...`) when possible.
    pub fn show(&self, path: &Path) -> String {
        display_path(path, &self.home)
    }
}

/// Shows a path relative to home (`~/...`) when possible.
pub fn display_path(path: &Path, home: &Path) -> String {
    if home != Path::new("/")
        && let Ok(rest) = path.strip_prefix(home)
    {
        return if rest.as_os_str().is_empty() {
            "~".into()
        } else {
            format!("~/{}", rest.display())
        };
    }
    path.display().to_string()
}

/// An explicit `--grant PATH[:ACCESS]` from the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserGrant {
    /// The path as typed (relative paths are relative to the working directory).
    pub path: PathBuf,
    /// Requested access.
    pub access: Access,
}

impl std::str::FromStr for UserGrant {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // `PATH:rw`. A path that itself contains `:` can be granted as `PATH:r`.
        if let Some((path, access)) = s.rsplit_once(':')
            && let Ok(access) = access.parse::<Access>()
        {
            if path.is_empty() {
                return Err("empty path".into());
            }
            return Ok(UserGrant {
                path: path.into(),
                access,
            });
        }
        if s.is_empty() {
            return Err("empty path".into());
        }
        Ok(UserGrant {
            path: s.into(),
            access: Access::R,
        })
    }
}

/// A manifest path that was not granted because it does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The path that was looked for.
    pub path: PathBuf,
    /// Where it came from.
    pub origin: Origin,
}

/// The result of [`build`].
#[derive(Debug, Clone)]
pub struct Built {
    /// The policy, without the executable's libraries (the launcher adds those).
    pub policy: Policy,
    /// The executable to run, as found (may be a symlink; used for `argv[0]` and messages).
    pub program: PathBuf,
    /// The executable's canonical path.
    pub program_canonical: PathBuf,
    /// Executables granted by `capabilities.exec` (canonical paths; the launcher resolves
    /// their libraries).
    pub exec_targets: Vec<PathBuf>,
    /// Manifest paths that do not exist and were skipped.
    pub skipped: Vec<Skipped>,
    /// `[env] set`, with `$CWD` and `~` expanded.
    pub env_set: Vec<(String, std::ffi::OsString)>,
    /// `entrypoint.args`, with `$CAN` and `$CAN/...` arguments expanded to paths in the can.
    pub entry_args: Vec<std::ffi::OsString>,
}

/// Why `cant` refused to build a policy. Messages are complete sentences without the
/// `cant:` prefix, which the CLI adds.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// A grant would reach a protected path.
    #[error("{cant} can't {verb} {shown} ({reason}){hint}")]
    Protected {
        /// Cant name.
        cant: String,
        /// "read", "write" or "execute".
        verb: &'static str,
        /// The requested path, for display.
        shown: String,
        /// Explanation.
        reason: String,
        /// Suggestion.
        hint: String,
    },
    /// A host the user named can't be used.
    #[error("{cant}: {message}")]
    Host {
        /// Cant name.
        cant: String,
        /// What is wrong, and what to do.
        message: String,
    },
    /// The entrypoint or an exec target could not be found.
    #[error("{cant}: program `{name}` not found in {}", program_dirs_text())]
    ProgramNotFound {
        /// Cant name.
        cant: String,
        /// Program name.
        name: String,
    },
    /// A path could not be inspected.
    #[error("{cant}: cannot use {shown}: {source}")]
    Io {
        /// Cant name.
        cant: String,
        /// The path, for display.
        shown: String,
        /// Underlying error.
        source: io::Error,
    },
    /// A writable file argument is a symlink that points nowhere.
    #[error(
        "{cant} can't write {shown} (it is a symlink to a file that does not exist; refusing to create it)"
    )]
    DanglingSymlink {
        /// Cant name.
        cant: String,
        /// The path, for display.
        shown: String,
    },
}

/// The symlinks `path` goes through as written, each at its real location (its directory
/// resolved), following chains of links one at a time. A link's own path is never a directory,
/// so a grant on it covers the link alone.
/// Public for macOS's launcher, which grants the links on a library's way (12.14).
pub fn links_on(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = PathBuf::new();
    for component in path.components() {
        cur.push(component);
        // At most 40 links in a row, as the kernel allows (MAXSYMLINKS).
        for _ in 0..40 {
            let is_link = std::fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink());
            let (Some(dir), Some(name)) = (cur.parent(), cur.file_name()) else {
                break;
            };
            let (true, Ok(dir), Ok(target)) = (
                is_link,
                std::fs::canonicalize(dir),
                std::fs::read_link(&cur),
            ) else {
                break;
            };
            out.push(dir.join(name));
            cur = dir.join(target); // `target` replaces `dir` when it's absolute
        }
    }
    out
}

/// Finds a bare program name in [`program_dirs`], the first executable file in their order.
pub fn find_program(name: &str) -> Option<PathBuf> {
    executable_in(program_dirs(), name)
}

/// [`find_program`], or else the first executable `name` in `path` (a `PATH` value): a program
/// of this machine where it isn't in the system's directories (NixOS, a Nix build).
pub fn find_program_or_on(name: &str, path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    find_program(name).or_else(|| executable_in(std::env::split_paths(path?), name))
}

/// The first executable file `name` in `dirs`.
fn executable_in(dirs: impl IntoIterator<Item = PathBuf>, name: &str) -> Option<PathBuf> {
    dirs.into_iter().find_map(|dir| {
        let candidate = dir.join(name);
        let meta = std::fs::metadata(&candidate).ok()?;
        (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(candidate)
    })
}

struct Builder<'a> {
    manifest: &'a Manifest,
    ctx: &'a Context,
    unlocked: Vec<(PathBuf, Access)>,
    policy: Policy,
    skipped: Vec<Skipped>,
    /// The program's own package, if Nix installed it ([`package_in`]).
    package: Option<PathBuf>,
}

impl Builder<'_> {
    /// A manifest path that doesn't parse or resolve (validation refuses these first).
    fn invalid(&self, raw: &str, e: impl std::fmt::Display) -> PolicyError {
        self.io_err(
            Path::new(raw),
            io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
        )
    }

    fn io_err(&self, path: &Path, source: io::Error) -> PolicyError {
        PolicyError::Io {
            cant: self.manifest.name.clone(),
            shown: self.ctx.show(path),
            source,
        }
    }

    /// Refuses grants that reach protected paths, unless the user unlocked them.
    fn check_protected(
        &self,
        path: &Path,
        access: Access,
        origin: &Origin,
    ) -> Result<(), PolicyError> {
        let unlocked = self
            .unlocked
            .iter()
            .any(|(u, ua)| path.starts_with(u) && ua.contains(access));
        if unlocked {
            return Ok(());
        }
        let Some((hit, how)) = self.ctx.protected.check(path, access) else {
            return Ok(());
        };
        let protected = self.ctx.show(&hit.path);
        let shown = self.ctx.show(path);
        let what = if hit.max.is_empty() {
            "protected"
        } else {
            "protected from writes"
        };
        let reason = match how {
            Collision::Is => what.to_string(),
            Collision::Inside => format!("{protected} is {what}"),
            Collision::Contains => format!("it contains {protected}, which is {what}"),
        };
        let reason = match origin {
            Origin::Manifest | Origin::ManifestExec if path == self.ctx.cwd => {
                format!("{reason}; the manifest grants the current directory")
            }
            Origin::Manifest | Origin::ManifestExec => format!("{reason}; granted by the manifest"),
            _ => reason,
        };
        let hint = match (origin, how) {
            (_, Collision::Contains)
                if matches!(origin, Origin::Manifest) && path == self.ctx.cwd =>
            {
                "; run it from a project directory instead".to_string()
            }
            (Origin::Argument { .. }, _) => format!(
                "; to allow it anyway: cant run --grant {shown}:{} {} ...",
                access, self.manifest.name
            ),
            _ => String::new(),
        };
        Err(PolicyError::Protected {
            cant: self.manifest.name.clone(),
            verb: access.verb(),
            shown,
            reason,
            hint,
        })
    }

    fn grant(
        &mut self,
        path: PathBuf,
        access: Access,
        origin: Origin,
        create: bool,
    ) -> Result<(), PolicyError> {
        self.check_protected(&path, access, &origin)?;
        self.policy.add(Grant {
            path,
            access,
            origin,
            create,
            dir: false,
        });
        Ok(())
    }

    /// A Nix package has what other systems put in `/usr` in its own directory: a manifest's
    /// `/usr/share/vim` is also that path in the program's own package, with the same access.
    /// Only that package, and nothing a link in it leads to elsewhere. Whether there was one.
    fn grant_in_package(
        &mut self,
        raw: &str,
        access: Access,
        origin: &Origin,
    ) -> Result<bool, PolicyError> {
        let Some(package) = &self.package else {
            return Ok(false);
        };
        let Some(rest) = raw.strip_prefix("/usr/").filter(|r| !r.is_empty()) else {
            return Ok(false);
        };
        let Ok(path) = std::fs::canonicalize(package.join(rest)) else {
            return Ok(false);
        };
        if path == *package || !path.starts_with(package) {
            return Ok(false);
        }
        self.grant(path, access, origin.clone(), false)?;
        Ok(true)
    }

    /// Grants a manifest path if it exists.
    fn grant_spec(&mut self, raw: &str, access: Access, origin: Origin) -> Result<(), PolicyError> {
        let spec = PathSpec::parse(raw, matches!(origin, Origin::ManifestExec))
            .map_err(|e| self.invalid(raw, e))?;
        if spec == PathSpec::CwdChildren {
            return self.grant_cwd_children(access, origin);
        }
        let in_package = self.grant_in_package(raw, access, &origin)?;
        let path = match &spec {
            PathSpec::Bare(name) => match find_program(name) {
                Some(p) => p,
                None => {
                    self.skipped.push(Skipped {
                        path: PathBuf::from(name),
                        origin,
                    });
                    return Ok(());
                }
            },
            other => other
                .resolve(&self.ctx.home, &self.ctx.cwd, self.ctx.can.as_deref())
                .map_err(|e| {
                    self.io_err(
                        Path::new(raw),
                        io::Error::new(io::ErrorKind::InvalidInput, e),
                    )
                })?,
        };
        match std::fs::canonicalize(&path) {
            Ok(canonical) => {
                // Seatbelt checks every symlink a path goes through (Homebrew's
                // /opt/homebrew/opt/NAME), Landlock none: on macOS the links are readable too.
                #[cfg(target_os = "macos")]
                for link in links_on(&path) {
                    self.policy.add(Grant {
                        path: link,
                        access: Access::R,
                        origin: origin.clone(),
                        create: false,
                        dir: false,
                    });
                }
                self.grant(canonical, access, origin, false)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && in_package => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.skipped.push(Skipped { path, origin });
                Ok(())
            }
            Err(e) => Err(self.io_err(&path, e)),
        }
    }

    /// `$CWD/*`: the current directory is readable; its existing entries are each granted
    /// `access`, except those named in [`PROJECT_TRIGGER_NAMES`] (`.git`, `.envrc`, ...),
    /// which stay read-only because tools run code from them later, outside any sandbox. Symlinks are skipped:
    /// writing through one to somewhere else would be denied anyway. Landlock can't carve a
    /// read-only subdirectory out of a writable one, which is why this lists the entries
    /// instead of granting the directory.
    fn grant_cwd_children(&mut self, access: Access, origin: Origin) -> Result<(), PolicyError> {
        // The directory itself is checked first, so that running from a directory that
        // contains a protected path (such as the home directory) is still refused.
        let cwd = self.ctx.cwd.clone();
        self.check_protected(&cwd, access, &origin)?;
        // The directory stays readable as a whole (listing it, reading `.git`); `access` is
        // granted entry by entry. Creating, renaming and deleting entries directly in the
        // directory is not possible, since those rights belong to the directory itself.
        self.grant(cwd.clone(), Access::R, origin.clone(), false)?;
        let entries = std::fs::read_dir(&cwd).map_err(|e| self.io_err(&cwd, e))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| self.io_err(&cwd, e))?;
            names.push(entry.file_name());
        }
        names.sort();
        for name in names {
            let path = cwd.join(&name);
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                // Removed since the listing.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(self.io_err(&path, e)),
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let trigger = name
                .to_str()
                .is_some_and(|n| PROJECT_TRIGGER_NAMES.contains(&n));
            if !trigger {
                self.grant(path, access, origin.clone(), false)?;
            }
        }
        Ok(())
    }

    /// `fs.ensure_dirs` / `fs.ensure_files`: an entry in the current directory that the
    /// launcher creates (empty) if missing, then grants read-write.
    fn grant_ensure(&mut self, raw: &str, dir: bool) -> Result<(), PolicyError> {
        let spec = PathSpec::parse(raw, false).map_err(|e| self.invalid(raw, e))?;
        let path = spec
            .resolve(&self.ctx.home, &self.ctx.cwd, self.ctx.can.as_deref())
            .map_err(|e| self.invalid(raw, e))?;
        let origin = Origin::Manifest;
        match std::fs::symlink_metadata(&path) {
            Ok(m) if (dir && m.file_type().is_dir()) || (!dir && m.file_type().is_file()) => {
                self.grant(path, Access::RW, origin, false)
            }
            Ok(_) => Err(self.io_err(
                &path,
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "exists and is not a plain file or directory of the right kind \
                     (symlinks are not followed)",
                ),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.check_protected(&path, Access::RW, &origin)?;
                self.policy.add(Grant {
                    path,
                    access: Access::RW,
                    origin,
                    create: true,
                    dir,
                });
                Ok(())
            }
            Err(e) => Err(self.io_err(&path, e)),
        }
    }

    /// Grants a file named on the command line.
    fn grant_arg(
        &mut self,
        index: usize,
        value: &OsString,
        access: Access,
    ) -> Result<(), PolicyError> {
        let path = self.ctx.cwd.join(value);
        let origin = Origin::Argument { index };
        match std::fs::canonicalize(&path) {
            Ok(canonical) => self.grant(canonical, access, origin, false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !access.write {
                    // Nothing to grant; the program reports the missing file itself.
                    // A protected location is still refused, so the answer does not depend
                    // on whether the secret happens to exist.
                    let lexical = nearest_canonical(&path);
                    return self.check_protected(&lexical, access, &origin);
                }
                if std::fs::symlink_metadata(&path).is_ok() {
                    return Err(PolicyError::DanglingSymlink {
                        cant: self.manifest.name.clone(),
                        shown: self.ctx.show(&path),
                    });
                }
                // A writable file that does not exist yet: grant the exact name in the
                // (existing) parent directory; the launcher creates it empty.
                let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                    return Ok(());
                };
                match std::fs::canonicalize(parent) {
                    Ok(parent) => self.grant(parent.join(name), access, origin, true),
                    Err(_) => {
                        let lexical = nearest_canonical(&path);
                        self.check_protected(&lexical, access, &origin)
                    }
                }
            }
            Err(e) => Err(self.io_err(&path, e)),
        }
    }
}

/// Canonicalizes the longest existing ancestor of `path` and appends the rest unchanged.
/// Used to name paths that do not exist (yet) in protection checks.
fn nearest_canonical(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(base) = std::fs::canonicalize(cur) {
            let mut out = base;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                cur = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Builds the policy for running `manifest` with the user's `args`.
pub fn build(
    manifest: &Manifest,
    ctx: &Context,
    args: &[OsString],
    user_grants: &[UserGrant],
) -> Result<Built, PolicyError> {
    let mut b = Builder {
        manifest,
        ctx,
        unlocked: Vec::new(),
        policy: Policy {
            network: manifest.capabilities.network.any(),
            net_allow: manifest.capabilities.network.allow_list(),
            net_user: Vec::new(),
            net_loopback: false,
            unix_sockets: manifest.capabilities.unix_sockets,
            chmod_by_path: manifest.capabilities.chmod_by_path,
            env: manifest.env_patterns(),
            grants: Vec::new(),
        },
        skipped: Vec::new(),
        package: None,
    };

    // 1. The user's explicit grants come first: they unlock protected paths.
    for ug in user_grants {
        let path = ctx.cwd.join(&ug.path);
        let canonical = std::fs::canonicalize(&path).map_err(|e| b.io_err(&path, e))?;
        b.unlocked.push((canonical.clone(), ug.access));
        b.policy.add(Grant {
            path: canonical,
            access: ug.access,
            origin: Origin::User,
            create: false,
            dir: false,
        });
    }

    // 2. The executable.
    // A can's own files: read and execute, nothing else from the store.
    if let Some(root) = &ctx.can {
        b.policy.add(Grant {
            path: root.clone(),
            access: Access::RX,
            origin: Origin::Can,
            create: false,
            dir: false,
        });
    }
    let (program, program_canonical) = resolve_entrypoint(manifest, &ctx.home, ctx.can.as_deref())?;
    b.package = package_in(Path::new(NIX_STORE), &program_canonical);
    b.grant(
        program_canonical.clone(),
        Access::RX,
        Origin::Executable,
        false,
    )?;

    // 3. Manifest paths.
    for raw in &manifest.capabilities.fs.ro {
        b.grant_spec(raw, Access::R, Origin::Manifest)?;
    }
    for raw in &manifest.capabilities.fs.rw {
        b.grant_spec(raw, Access::RW, Origin::Manifest)?;
    }
    for raw in &manifest.capabilities.fs.ensure_dirs {
        b.grant_ensure(raw, true)?;
    }
    for raw in &manifest.capabilities.fs.ensure_files {
        b.grant_ensure(raw, false)?;
    }
    let before = b.policy.grants.len();
    for raw in &manifest.capabilities.exec {
        b.grant_spec(raw, Access::RX, Origin::ManifestExec)?;
    }
    let exec_targets = b.policy.grants[before..]
        .iter()
        .filter(|g| g.path.is_file())
        .map(|g| g.path.clone())
        .collect();

    // 4. Powerbox: files named on the command line.
    for fa in file_args(&manifest.args, args) {
        b.grant_arg(fa.index, &fa.value, fa.access)?;
    }

    // 4b. Hosts the user named: URL arguments, `allow_env` variables, `--allow-host`.
    b.policy.net_user = user_hosts(manifest, ctx, args)?;
    b.policy.net_loopback = ctx.allow_loopback;

    // 5. Fixed environment variables.
    let env_set = manifest
        .env
        .set
        .iter()
        .map(|(name, value)| {
            let value =
                if value.starts_with("$CWD") || value.starts_with("$CAN") || value.starts_with('~')
                {
                    match PathSpec::parse(value, false) {
                        Ok(spec) => match spec.resolve(&ctx.home, &ctx.cwd, ctx.can.as_deref()) {
                            Ok(path) => path.into_os_string(),
                            Err(e) => {
                                return Err(PolicyError::Io {
                                    cant: manifest.name.clone(),
                                    shown: value.clone(),
                                    source: io::Error::new(io::ErrorKind::InvalidInput, e),
                                });
                            }
                        },
                        Err(_) => value.into(), // unreachable for a validated manifest
                    }
                } else {
                    value.into()
                };
            Ok((name.clone(), value))
        })
        .collect::<Result<_, PolicyError>>()?;

    // 6. Fixed arguments: only `$CAN` paths are expanded, so an interpreter in a can can be
    //    given its script. `~` and `$CWD` stay literal, as they always have.
    let entry_args = manifest
        .entrypoint
        .args
        .iter()
        .map(|arg| {
            if !arg.starts_with("$CAN") {
                return Ok(std::ffi::OsString::from(arg));
            }
            let resolved = PathSpec::parse(arg, false)
                .and_then(|spec| spec.resolve(&ctx.home, &ctx.cwd, ctx.can.as_deref()));
            resolved
                .map(PathBuf::into_os_string)
                .map_err(|e| PolicyError::Io {
                    cant: manifest.name.clone(),
                    shown: arg.clone(),
                    source: io::Error::new(io::ErrorKind::InvalidInput, e),
                })
        })
        .collect::<Result<_, PolicyError>>()?;

    Ok(Built {
        policy: b.policy,
        program,
        program_canonical,
        exec_targets,
        skipped: b.skipped,
        env_set,
        entry_args,
    })
}

/// The hosts the user named for this run, each with where it came from (the first mention
/// wins). `--allow-host` and `--allow-loopback` need an allow list to add to.
fn user_hosts(
    manifest: &Manifest,
    ctx: &Context,
    args: &[OsString],
) -> Result<Vec<UserHostGrant>, PolicyError> {
    let cant = &manifest.name;
    let fail = |message: String| PolicyError::Host {
        cant: cant.clone(),
        message,
    };
    let net = &manifest.capabilities.network;
    if !ctx.allow_hosts.is_empty() || ctx.allow_loopback {
        let flag = if ctx.allow_hosts.is_empty() {
            "--allow-loopback"
        } else {
            "--allow-host"
        };
        if !net.any() {
            return Err(fail(format!(
                "{flag} adds to an allow list, and {cant} has no network"
            )));
        }
        if net.allow_list().is_none() {
            return Err(fail(format!(
                "{flag} adds to an allow list, and {cant} may already reach any host"
            )));
        }
    }
    let mut out: Vec<UserHostGrant> = Vec::new();
    let mut add = |host: UserHost, from: String, direct: bool| {
        if !out.iter().any(|g| g.host == host) {
            out.push(UserHostGrant { host, from, direct });
        }
    };
    for (n, url) in url_args(&manifest.args, args).into_iter().enumerate() {
        let host = UserHost::from_url(&url).map_err(|e| fail(format!("can't allow {e}")))?;
        add(host, format!("argument {}", n + 1), false);
    }
    // A variable's value as the program will see it: `[env] set` first, then this run's.
    let value = |name: &str| {
        manifest
            .env
            .set
            .get(name)
            .or_else(|| ctx.env.get(name))
            .filter(|v| !v.is_empty())
    };
    for item in net.allow_env() {
        match item {
            // No message quotes the value: a database URL may hold its login.
            EnvHost::Var(name) => {
                let Some(v) = value(name) else { continue };
                let hosts = UserHost::from_env_value(v)
                    .map_err(|e| fail(format!("can't allow the host in {name}: {e}")))?;
                let direct = UserHost::is_database_url(v);
                for host in hosts {
                    add(host, name.clone(), direct);
                }
            }
            EnvHost::Split(split) => {
                let Some(h) = value(&split.host) else {
                    continue;
                };
                let port = match (value(&split.port), split.default) {
                    (Some(p), _) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| {
                        fail(format!(
                            "can't allow the host in {}: {}={p} isn't a port (1 to 65535)",
                            split.host, split.port
                        ))
                    })?,
                    (None, Some(d)) => d,
                    (None, None) => continue,
                };
                let host = UserHost::from_host_and_port(h, port)
                    .map_err(|e| fail(format!("can't allow the host in {}: {e}", split.host)))?;
                add(host, item.to_string(), true);
            }
        }
    }
    for host in &ctx.allow_hosts {
        add(host.clone(), "--allow-host".into(), false);
    }
    Ok(out)
}

/// Finds the entrypoint: (path as found, canonical path).
pub fn resolve_entrypoint(
    manifest: &Manifest,
    home: &Path,
    can: Option<&Path>,
) -> Result<(PathBuf, PathBuf), PolicyError> {
    let cant = manifest.name.clone();
    let raw = &manifest.entrypoint.path;
    let program = if raw.starts_with('/') {
        PathBuf::from(raw)
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if raw == "$CAN" || raw.starts_with("$CAN/") {
        let root = can.ok_or_else(|| PolicyError::ProgramNotFound {
            cant: cant.clone(),
            name: format!("{raw} (`$CAN` is only available when running a can)"),
        })?;
        root.join(raw.trim_start_matches("$CAN").trim_start_matches('/'))
    } else {
        find_program(raw).ok_or_else(|| PolicyError::ProgramNotFound {
            cant: cant.clone(),
            name: raw.clone(),
        })?
    };
    let canonical = std::fs::canonicalize(&program).map_err(|source| match source.kind() {
        io::ErrorKind::NotFound => PolicyError::ProgramNotFound {
            cant: cant.clone(),
            name: raw.clone(),
        },
        _ => PolicyError::Io {
            cant: cant.clone(),
            shown: program.display().to_string(),
            source,
        },
    })?;
    Ok((program, canonical))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_path_is_named_from_its_nearest_existing_ancestor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = std::fs::canonicalize(dir.path()).expect("canonical");
        std::os::unix::fs::symlink(&real, real.join("link")).expect("link");
        // The existing part is resolved, the rest kept as written.
        assert_eq!(nearest_canonical(&real.join("link/a/b")), real.join("a/b"));
        // A relative path none of whose ancestors exist has nothing to resolve: as given.
        let lone = Path::new("cant-test-no-such-dir-3f9a/child");
        assert_eq!(nearest_canonical(lone), lone);
    }

    #[test]
    fn a_can_root_is_used_by_its_real_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = std::fs::canonicalize(dir.path()).expect("canonical");
        std::fs::create_dir(real.join("root")).expect("root");
        std::os::unix::fs::symlink(&real, real.join("link")).expect("link");
        let ctx = |root: PathBuf| Context::new(real.clone(), real.clone()).with_can(root);
        assert_eq!(ctx(real.join("link/root")).can, Some(real.join("root")));
        // A root that doesn't exist (yet) stays as given.
        assert_eq!(
            ctx(real.join("link/none")).can,
            Some(real.join("link/none"))
        );
    }

    #[test]
    fn links_on_lists_each_link_a_path_goes_through_at_its_real_location() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        std::fs::create_dir_all(root.join("cellar/pkg/1.0/lib")).expect("dirs");
        std::fs::write(root.join("cellar/pkg/1.0/lib/libx.dylib"), b"x").expect("file");
        std::fs::create_dir(root.join("opt")).expect("opt");
        // opt/pkg -> opt/pkg-current -> ../cellar/pkg/1.0 (a chain), and an absolute link.
        std::os::unix::fs::symlink("pkg-current", root.join("opt/pkg")).expect("link");
        std::os::unix::fs::symlink("../cellar/pkg/1.0", root.join("opt/pkg-current"))
            .expect("link");
        std::os::unix::fs::symlink(root.join("opt"), root.join("abs")).expect("link");

        assert_eq!(
            links_on(&root.join("opt/pkg/lib/libx.dylib")),
            [root.join("opt/pkg"), root.join("opt/pkg-current")]
        );
        assert_eq!(
            links_on(&root.join("abs/pkg/lib")),
            [
                root.join("abs"),
                root.join("opt/pkg"),
                root.join("opt/pkg-current")
            ]
        );
        // No links, or a path that doesn't exist past a point: nothing (more).
        assert!(links_on(&root.join("cellar/pkg/1.0/lib/libx.dylib")).is_empty());
        assert_eq!(
            links_on(&root.join("opt/pkg/missing")),
            [root.join("opt/pkg"), root.join("opt/pkg-current")]
        );
        // A loop of links stops after 40 steps.
        std::os::unix::fs::symlink("loop-b", root.join("loop-a")).expect("link");
        std::os::unix::fs::symlink("loop-a", root.join("loop-b")).expect("link");
        assert_eq!(links_on(&root.join("loop-a/x")).len(), 40);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nixos_directories_are_the_systems_and_the_users_own() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (system, profiles) = (dir.path().join("sw/bin"), dir.path().join("per-user"));
        // Another system: neither exists, and nobody asks who the user is.
        assert!(nixos_bin_dirs(&system, &profiles, || panic!("asked")).is_empty());
        // This machine's own user is in its passwd (as on every system the tests run on).
        assert!(this_user().is_some_and(|u| !u.is_empty()));
        std::fs::create_dir_all(&system).expect("system");
        std::fs::create_dir_all(profiles.join("ann/bin")).expect("ann");
        std::fs::create_dir_all(profiles.join("bob/bin")).expect("bob");
        let dirs = |user: Option<&str>| nixos_bin_dirs(&system, &profiles, || user.map(Into::into));
        assert_eq!(
            dirs(Some("ann")),
            [system.clone(), profiles.join("ann/bin")]
        );
        assert_eq!(dirs(Some("eve")), std::slice::from_ref(&system));
        assert_eq!(dirs(None), std::slice::from_ref(&system));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_user_is_named_by_uid_and_only_by_a_plain_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let passwd = dir.path().join("passwd");
        std::fs::write(
            &passwd,
            "root:x:0:0::/root:/bin/sh\nbroken\nann:x:501:100::/home/ann:/bin/sh\n\
             ../eve:x:502:100:::\n..:x:503:100:::\n:x:504:100:::\nbad:x:-1:::\n",
        )
        .expect("write");
        assert_eq!(user_name(&passwd, 501).as_deref(), Some("ann"));
        assert_eq!(user_name(&passwd, 0).as_deref(), Some("root"));
        let unusable = [502, 503, 504, 505].map(|id| user_name(&passwd, id));
        assert_eq!(unusable, [None, None, None, None]);
        assert_eq!(user_name(&dir.path().join("missing"), 0), None);
    }

    #[test]
    fn program_dirs_start_with_the_systems() {
        let dirs = program_dirs();
        for (dir, expected) in dirs.iter().zip(SYSTEM_BIN_DIRS) {
            assert_eq!(dir, Path::new(expected));
        }
        assert!(dirs.len() >= SYSTEM_BIN_DIRS.len());
        assert!(program_dirs_text().starts_with(&SYSTEM_BIN_DIRS.join(", ")));
    }

    #[test]
    fn a_store_file_belongs_to_one_package() {
        let of = |p: &str| package_in(Path::new(NIX_STORE), Path::new(p));
        assert_eq!(
            of("/nix/store/abc-git-2/bin/git"),
            Some("/nix/store/abc-git-2".into())
        );
        for none in [
            "/nix/store",
            "/nix/store/abc-tool",
            "/usr/bin/git",
            "/nix/storeroom/a/b",
        ] {
            assert_eq!(of(none), None, "{none}");
        }
    }

    #[test]
    fn usr_paths_are_also_looked_up_in_the_programs_own_package_and_nowhere_else() {
        let f = fixture();
        let store = f.home.join("store");
        let (own, other) = (store.join("own"), store.join("other"));
        std::fs::create_dir_all(own.join("share/tool-x")).expect("own");
        std::fs::create_dir_all(other.join("share/tool-x")).expect("other");
        std::fs::write(other.join("share/secret"), "s").expect("secret");
        std::os::unix::fs::symlink(other.join("share"), own.join("share/away")).expect("link");
        std::os::unix::fs::symlink(".", own.join("self")).expect("link");
        let manifest = Manifest::from_toml_str(&CAT).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.work.clone());
        let grants = |raw: &str, access: Access, package: Option<&PathBuf>| {
            let mut b = Builder {
                manifest: &manifest,
                ctx: &ctx,
                unlocked: Vec::new(),
                policy: Policy::default(),
                skipped: Vec::new(),
                package: package.cloned(),
            };
            b.grant_spec(raw, access, Origin::Manifest).expect("grant");
            let grants: Vec<(PathBuf, Access)> = b
                .policy
                .grants
                .into_iter()
                .map(|g| (g.path, g.access))
                .collect();
            (grants, b.skipped.len())
        };
        let mine = own.join("share/tool-x");
        // With the access the label gives, and not reported as missing.
        assert_eq!(
            grants("/usr/share/tool-x", Access::R, Some(&own)),
            (vec![(mine.clone(), Access::R)], 0)
        );
        assert_eq!(
            grants("/usr/share/tool-x", Access::RX, Some(&own)),
            (vec![(mine, Access::RX)], 0)
        );
        // Not in the package, a link or `..` out of it, the package itself, another prefix, or
        // a program that isn't Nix's: nothing.
        for raw in [
            "/usr/share/tool-y",
            "/usr/share/away/secret",
            "/usr/share/away",
            "/usr/self",
            "/opt/share/tool-x",
        ] {
            assert_eq!(grants(raw, Access::R, Some(&own)), (vec![], 1), "{raw}");
        }
        assert_eq!(grants("/usr/share/tool-x", Access::R, None), (vec![], 1));
        // Paths on this system are granted as before, beside the package's.
        let (both, _) = grants("/usr", Access::R, Some(&own));
        assert!(both.iter().all(|(p, _)| !p.starts_with(&store)), "{both:?}");
    }

    /// `name` on this machine, by its path ([`find_program_or_on`]).
    fn host_program(name: &str) -> String {
        find_program_or_on(name, std::env::var_os("PATH").as_deref())
            .expect(name)
            .display()
            .to_string()
    }

    #[test]
    fn a_program_not_in_the_systems_directories_is_found_on_path() {
        let f = fixture();
        let dir = f.home.join("bin");
        std::fs::create_dir_all(&dir).expect("bin");
        let name = "cant-only-on-this-path";
        let prog = dir.join(name);
        std::fs::write(&prog, "#!/bin/sh\n").expect("write");
        assert_eq!(
            find_program_or_on(name, Some(dir.as_os_str())),
            None,
            "not executable"
        );
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        assert_eq!(find_program_or_on(name, Some(dir.as_os_str())), Some(prog));
        assert_eq!(find_program_or_on(name, None), None);
        // The system's directories come first.
        assert_eq!(
            find_program_or_on("sh", Some(dir.as_os_str())),
            find_program("sh")
        );
    }

    static CAT: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        BARE_CAT.replace(
            "path = \"cat\"",
            &format!("path = {:?}", host_program("cat")),
        )
    });

    const BARE_CAT: &str = r#"
manifest_version = 1
name = "cat"
version = "0.1.0"
[entrypoint]
path = "cat"
[args]
operands = "r"
"#;

    struct Fixture {
        _dir: tempfile::TempDir,
        home: PathBuf,
        work: PathBuf,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        let home = root.join("home");
        let work = home.join("proj");
        std::fs::create_dir_all(home.join(".ssh")).expect("mkdir");
        std::fs::create_dir_all(&work).expect("mkdir");
        std::fs::write(home.join(".ssh/id_rsa"), "secret").expect("write");
        std::fs::write(work.join("notes.txt"), "hello").expect("write");
        Fixture {
            _dir: dir,
            home,
            work,
        }
    }

    fn run(m: &str, f: &Fixture, args: &[&str], grants: &[&str]) -> Result<Built, PolicyError> {
        let manifest = Manifest::from_toml_str(m).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.work.clone());
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let grants: Vec<UserGrant> = grants.iter().map(|g| g.parse().expect("grant")).collect();
        build(&manifest, &ctx, &args, &grants)
    }

    #[test]
    fn manifests_cant_reach_protected_paths() {
        let f = fixture();
        std::fs::write(f.home.join(".bashrc"), "").expect("write");
        let err = |extra: &str, cwd: &Path| {
            let m = format!("{}\n[capabilities]\n{extra}\n", *CAT);
            let manifest = Manifest::from_toml_str(&m).expect("manifest");
            let ctx = Context::new(f.home.clone(), cwd.to_path_buf());
            build(&manifest, &ctx, &[], &[])
                .expect_err(extra)
                .to_string()
        };
        let e = err("fs.ro = [\"~/.ssh\"]", &f.work);
        assert!(
            e.contains("~/.ssh (protected; granted by the manifest)"),
            "{e}"
        );
        let e = err("fs.rw = [\"~/.bashrc\"]", &f.work);
        assert!(
            e.contains("(protected from writes; granted by the manifest)"),
            "{e}"
        );
        let e = err("fs.ro = [\"~/.ssh/id_rsa\"]", &f.work);
        assert!(
            e.contains("~/.ssh is protected; granted by the manifest"),
            "{e}"
        );
        // Run from the home directory, `$CWD` would take everything in it.
        let e = err("fs.ro = [\"$CWD\"]", &f.home);
        assert!(
            e.contains("cat can't read ~ (it contains ~/.ssh, which is protected; the manifest grants the current directory); run it from a project directory instead"),
            "{e}"
        );
        // A program an exec list names that isn't installed: skipped, not an error.
        let m = format!(
            "{}\n[capabilities]\nexec = [\"no-such-program-here\"]\n",
            *CAT
        );
        let manifest = Manifest::from_toml_str(&m).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.work.clone());
        let built = build(&manifest, &ctx, &[], &[]).expect("built");
        assert!(
            built
                .skipped
                .iter()
                .any(|s| s.path == Path::new("no-such-program-here"))
        );
    }

    #[test]
    fn hosts_the_user_names_join_an_allow_list() {
        let f = fixture();
        let m = r#"
manifest_version = 1
name = "remote"
version = "0"
[entrypoint]
path = "/bin/sh"
[args]
operands = "url"
[capabilities]
network = { allow = ["api.example.com"], allow_env = ["SERVER_URL", "EMPTY", "UNSET", "FIXED"] }
[env]
pass = ["SERVER_URL", "EMPTY", "UNSET"]
set = { FIXED = "fixed.example.com:8443" }
"#;
        let manifest = Manifest::from_toml_str(m).expect("manifest");
        let mut ctx = Context::new(f.home.clone(), f.work.clone());
        ctx.env = [
            (
                "SERVER_URL".to_string(),
                "http://10.0.0.5:3000/".to_string(),
            ),
            ("EMPTY".to_string(), String::new()),
        ]
        .into();
        ctx.allow_hosts = vec![
            UserHost::parse("[fd00::1]:6443").expect("host"),
            UserHost::parse("mcp.example.com").expect("host"),
        ];
        ctx.allow_loopback = true;
        let args: Vec<OsString> = ["https://mcp.example.com/mcp", "3334"]
            .iter()
            .map(OsString::from)
            .collect();
        let p = build(&manifest, &ctx, &args, &[]).expect("built").policy;
        let shown: Vec<String> = p
            .net_user
            .iter()
            .map(|g| format!("{} {}", g.host, g.from))
            .collect();
        assert_eq!(
            shown,
            [
                "mcp.example.com:443 argument 1",
                "10.0.0.5:3000 SERVER_URL",
                "fixed.example.com:8443 FIXED",
                "[fd00::1]:6443 --allow-host",
            ],
            "the --allow-host repeat of the argument's host is dropped"
        );
        assert!(p.net_loopback);
        assert!(p.allows_host("mcp.example.com", 443) && p.allows_host("api.example.com", 443));
        assert!(!p.allows_host("other.com", 443));
        assert_eq!(p.allowed_ports(), Some(vec![443, 3000, 6443, 8443]));

        // Values that don't name a host are refused, saying which.
        let mut bad = ctx.clone();
        bad.env
            .insert("SERVER_URL".into(), "https://u:p@x.com".into());
        let e = build(&manifest, &bad, &[], &[])
            .expect_err("userinfo")
            .to_string();
        assert!(
            e.contains("remote: can't allow the host in SERVER_URL: the `https://` URL has a user name or password"),
            "{e}"
        );
        assert!(!e.contains("u:p@"), "the value isn't quoted: {e}");
        let args = [OsString::from("https://bad%2ehost/")];
        let e = build(&manifest, &ctx, &args, &[])
            .expect_err("url")
            .to_string();
        assert!(
            e.contains("remote: can't allow `https://bad%2ehost/`"),
            "{e}"
        );
    }

    /// Database servers: a URL with its login (never shown), several hosts, and the `{ host,
    /// port }` form with and without a default port.
    #[test]
    fn allow_env_reads_database_urls_and_split_hosts() {
        let f = fixture();
        let m = r#"
manifest_version = 1
name = "db"
version = "0"
[entrypoint]
path = "/bin/sh"
[capabilities]
network = { allow = [], allow_env = ["DATABASE_URI", { host = "MYSQL_HOST", port = "MYSQL_PORT", default = 3306 }, { host = "CH_HOST", port = "CH_PORT" }, { host = "NO_HOST", port = "CH_PORT", default = 1 }] }
[env]
pass = ["DATABASE_URI", "MYSQL_*", "CH_*", "NO_HOST"]
"#;
        let manifest = Manifest::from_toml_str(m).expect("manifest");
        let mut ctx = Context::new(f.home.clone(), f.work.clone());
        let set = |ctx: &mut Context, k: &str, v: &str| {
            ctx.env.insert(k.to_string(), v.to_string());
        };
        set(
            &mut ctx,
            "DATABASE_URI",
            "postgresql://app:s3cret@a.db.example.com,b.db.example.com:5433/app",
        );
        set(&mut ctx, "MYSQL_HOST", "mysql.example.com");
        set(&mut ctx, "MYSQL_PORT", "");
        set(&mut ctx, "CH_HOST", "ch.example.com");
        let shown = |ctx: &Context| -> Vec<String> {
            build(&manifest, ctx, &[], &[])
                .expect("built")
                .policy
                .net_user
                .iter()
                .map(|g| format!("{} {}", g.host, g.from))
                .collect()
        };
        // CH_PORT unset and no default: that host isn't allowed (yet).
        assert_eq!(
            shown(&ctx),
            [
                "a.db.example.com:5432 DATABASE_URI",
                "b.db.example.com:5433 DATABASE_URI",
                "mysql.example.com:3306 MYSQL_HOST:MYSQL_PORT",
            ]
        );
        set(&mut ctx, "CH_PORT", "9440");
        set(&mut ctx, "MYSQL_PORT", "3307");
        assert_eq!(
            shown(&ctx)[2..],
            [
                "mysql.example.com:3307 MYSQL_HOST:MYSQL_PORT",
                "ch.example.com:9440 CH_HOST:CH_PORT",
            ]
        );
        let refused = |k: &str, v: &str| {
            let mut bad = ctx.clone();
            set(&mut bad, k, v);
            build(&manifest, &bad, &[], &[]).expect_err(v).to_string()
        };
        let e = refused(
            "DATABASE_URI",
            "mongodb+srv://u:s3cret@cluster0.example.net/",
        );
        assert!(
            e.contains("can't allow the host in DATABASE_URI: a `mongodb+srv://`"),
            "{e}"
        );
        assert!(!e.contains("s3cret"), "{e}");
        let e = refused("CH_PORT", "native");
        assert!(e.contains("CH_PORT=native isn't a port"), "{e}");
        let e = refused("CH_PORT", "0");
        assert!(e.contains("CH_PORT=0 isn't a port"), "{e}");
        let e = refused("MYSQL_HOST", "mysql.example.com:3308");
        assert!(
            e.contains("can't allow the host in MYSQL_HOST: `mysql.example.com:3308` has a port"),
            "{e}"
        );
    }

    #[test]
    fn allow_host_needs_an_allow_list() {
        let f = fixture();
        let mut ctx = Context::new(f.home.clone(), f.work.clone());
        ctx.allow_loopback = true;
        let e = build(&Manifest::from_toml_str(&CAT).expect("cat"), &ctx, &[], &[])
            .expect_err("no network")
            .to_string();
        assert!(
            e.contains("--allow-loopback adds to an allow list, and cat has no network"),
            "{e}"
        );
        ctx.allow_hosts = vec![UserHost::parse("a.com").expect("host")];
        let on = CAT.replace("[args]", "[capabilities]\nnetwork = true\n\n[args]");
        let e = build(&Manifest::from_toml_str(&on).expect("on"), &ctx, &[], &[])
            .expect_err("any host")
            .to_string();
        assert!(
            e.contains("--allow-host adds to an allow list, and cat may already reach any host"),
            "{e}"
        );
        // An empty list: only what the user adds.
        let empty = CAT.replace(
            "[args]",
            "[capabilities]\nnetwork = { allow = [] }\n\n[args]",
        );
        let empty = Manifest::from_toml_str(&empty).expect("empty list");
        ctx.allow_hosts = Vec::new();
        let p = build(&empty, &ctx, &[], &[]).expect("empty").policy;
        assert!(p.network);
        assert_eq!(p.allowed_ports(), Some(Vec::new()), "no port at all");
        ctx.allow_hosts = vec![UserHost::parse("k8s.corp:6443").expect("host")];
        let p = build(&empty, &ctx, &[], &[]).expect("empty").policy;
        assert_eq!(p.allowed_ports(), Some(vec![6443]));
        assert!(p.allows_host("k8s.corp", 6443));
        assert!(!p.allows_host("k8s.corp", 443));
        assert!(!p.allows_host("api.github.com", 443));
    }

    fn cwd_children_manifest(extra: &str) -> String {
        format!("{}\n[capabilities]\nfs.rw = [\"$CWD/*\"]\n{extra}\n", *CAT)
    }

    #[test]
    fn cwd_children_grants_entries_but_not_trigger_names() {
        let f = fixture();
        for dir in [".git/hooks", ".vscode", "src"] {
            std::fs::create_dir_all(f.work.join(dir)).expect("mkdir");
        }
        std::fs::write(f.work.join(".git/config"), "").expect("write");
        std::fs::write(f.work.join(".envrc"), "").expect("write");
        std::os::unix::fs::symlink("/etc", f.work.join("etc-link")).expect("symlink");
        let built = run(&cwd_children_manifest(""), &f, &[], &[]).expect("ok");
        let p = &built.policy;
        // Existing entries are writable; the project directory is readable as a whole.
        assert!(p.permits(&f.work.join("notes.txt"), Access::RW));
        assert!(p.permits(&f.work.join("src/new.rs"), Access::RW));
        assert!(p.permits(&f.work, Access::R));
        assert!(!p.permits(&f.work, Access::RW));
        // Things other tools run code from later: readable, never writable.
        for name in [
            ".git/config",
            ".git/hooks/pre-commit",
            ".envrc",
            ".vscode/tasks.json",
        ] {
            assert!(p.permits(&f.work.join(name), Access::R), "{name} readable");
            assert!(
                !p.permits(&f.work.join(name), Access::RW),
                "{name} writable"
            );
        }
        // Symlinks aren't followed or granted.
        assert!(!p.permits(&f.work.join("etc-link"), Access::RW));
        // Entries created after launch aren't covered.
        assert!(!p.permits(&f.work.join("later.txt"), Access::RW));
    }

    #[test]
    fn cwd_children_is_refused_in_a_directory_holding_secrets() {
        let f = fixture();
        let manifest = Manifest::from_toml_str(&cwd_children_manifest("")).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.home.clone());
        let err = build(&manifest, &ctx, &[], &[]).expect_err("home holds .ssh");
        assert!(err.to_string().contains("~/.ssh"), "{err}");
    }

    #[test]
    fn ensure_dirs_and_files_are_created_by_the_launcher() {
        let f = fixture();
        let m = cwd_children_manifest(
            "fs.ensure_dirs = [\"$CWD/target\"]\nfs.ensure_files = [\"$CWD/Cargo.lock\"]",
        );
        let built = run(&m, &f, &[], &[]).expect("ok");
        let target = built
            .policy
            .grants
            .iter()
            .find(|g| g.path == f.work.join("target"))
            .expect("target");
        assert!(target.create && target.dir && target.access == Access::RW);
        let lock = built
            .policy
            .grants
            .iter()
            .find(|g| g.path == f.work.join("Cargo.lock"))
            .expect("lock");
        assert!(lock.create && !lock.dir);
        assert!(
            !f.work.join("target").exists(),
            "building must not touch the disk"
        );

        // An existing symlink at that name is refused, not followed.
        std::os::unix::fs::symlink("/etc", f.work.join("target")).expect("symlink");
        assert!(run(&m, &f, &[], &[]).is_err());

        // A program's own data directory under ~, on an account that has no ~/.local yet.
        let m = cwd_children_manifest("fs.ensure_dirs = [\"~/.local/share/mcp-memory\"]");
        let built = run(&m, &f, &[], &[]).expect("ok");
        let data = built
            .policy
            .grants
            .iter()
            .find(|g| g.path == f.home.join(".local/share/mcp-memory"))
            .expect("data dir");
        assert!(data.create && data.dir && data.access == Access::RW);
        assert!(
            !f.home.join(".local").exists(),
            "building must not touch the disk"
        );
        // Existing: granted as it is.
        std::fs::create_dir_all(f.home.join(".local/share/mcp-memory")).expect("mkdir");
        let built = run(&m, &f, &[], &[]).expect("ok");
        assert!(
            built
                .policy
                .grants
                .iter()
                .any(|g| g.path == f.home.join(".local/share/mcp-memory")
                    && !g.create
                    && g.access == Access::RW)
        );
    }

    #[test]
    fn a_can_gets_its_own_files_and_nothing_from_the_host_store() {
        let f = fixture();
        let root = f.home.join("can-root");
        std::fs::create_dir_all(root.join("usr/bin")).expect("mkdir");
        // Any program will do; /bin/cat isn't on every system (NixOS, a Nix build).
        let exe = std::env::current_exe().expect("this program");
        std::fs::copy(exe, root.join("usr/bin/cat")).expect("copy");
        let m = "manifest_version = 2\nname = \"cat\"\nversion = \"1\"\n\
                 [entrypoint]\npath = \"$CAN/usr/bin/cat\"\n\
                 args = [\"$CAN/usr/share/x.js\", \"~/x\", \"-n\"]\n\
                 [args]\noperands = \"r\"\n\
                 [env]\nset = { DATA = \"$CAN/usr/share\" }\n";
        let manifest = Manifest::from_toml_str(m).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.work.clone()).with_can(root.clone());
        let built = build(&manifest, &ctx, &[], &[]).expect("build");
        assert_eq!(built.program_canonical, root.join("usr/bin/cat"));
        assert!(built.policy.permits(&root.join("usr/bin/cat"), Access::RX));
        assert!(!built.policy.permits(&root.join("usr/bin/cat"), Access::RW));
        assert_eq!(built.env_set[0].1, root.join("usr/share").into_os_string());
        assert_eq!(
            built.entry_args,
            [
                root.join("usr/share/x.js").into_os_string(),
                "~/x".into(),
                "-n".into(),
            ]
        );
        // Without a can, `$CAN` is an error, not an empty path.
        let plain = Context::new(f.home.clone(), f.work.clone());
        assert!(build(&manifest, &plain, &[], &[]).is_err());
    }

    #[test]
    fn powerbox_grants_named_file() {
        let f = fixture();
        let built = run(&CAT, &f, &["notes.txt"], &[]).expect("ok");
        let notes = f.work.join("notes.txt");
        assert!(built.policy.permits(&notes, Access::R));
        assert!(!built.policy.permits(&notes, Access::RW));
        assert!(!built.policy.permits(&f.work.join("other.txt"), Access::R));
    }

    #[test]
    fn protected_file_is_refused_with_hint() {
        let f = fixture();
        let err = run(&CAT, &f, &["../.ssh/id_rsa"], &[]).expect_err("refused");
        let msg = err.to_string();
        assert!(
            msg.starts_with("cat can't read ~/.ssh/id_rsa (~/.ssh is protected"),
            "{msg}"
        );
        assert!(msg.contains("--grant ~/.ssh/id_rsa:r"), "{msg}");
    }

    #[test]
    fn missing_protected_file_is_still_refused() {
        let f = fixture();
        let err = run(&CAT, &f, &["../.ssh/nope"], &[]).expect_err("refused");
        assert!(err.to_string().contains("~/.ssh is protected"), "{err}");
        let err = run(&CAT, &f, &["../.aws/credentials"], &[]).expect_err("refused");
        assert!(err.to_string().contains("~/.aws is protected"), "{err}");
        // A missing, unprotected file is simply not granted.
        assert!(run(&CAT, &f, &["missing.txt"], &[]).is_ok());
    }

    #[test]
    fn package_manager_tokens_are_refused_until_granted() {
        let f = fixture();
        let yarnrc = f.home.join(".yarnrc.yml");
        std::fs::write(&yarnrc, "npmAuthToken: x\n").expect("write");
        let err = run(&CAT, &f, &["../.yarnrc.yml"], &[]).expect_err("refused");
        assert!(
            err.to_string().contains("~/.yarnrc.yml (protected)"),
            "{err}"
        );
        let path = yarnrc.to_str().expect("utf8");
        let built = run(&CAT, &f, &[path], &[path]).expect("granted");
        assert!(built.policy.permits(&yarnrc, Access::R));
    }

    #[test]
    fn symlink_to_protected_file_is_refused() {
        let f = fixture();
        std::os::unix::fs::symlink(f.home.join(".ssh/id_rsa"), f.work.join("innocent"))
            .expect("symlink");
        let err = run(&CAT, &f, &["innocent"], &[]).expect_err("refused");
        assert!(err.to_string().contains("~/.ssh/id_rsa"), "{err}");
    }

    #[test]
    fn explicit_grant_unlocks() {
        let f = fixture();
        let key = f.home.join(".ssh/id_rsa");
        let key_s = key.to_str().expect("utf8");
        let built = run(&CAT, &f, &[key_s], &[key_s]).expect("unlocked");
        assert!(built.policy.permits(&key, Access::R));
        // Unlocking read does not unlock write.
        let vim = CAT.replace(r#"operands = "r""#, r#"operands = "rw""#);
        assert!(run(&vim, &f, &[key_s], &[key_s]).is_err());
    }

    #[test]
    fn cwd_grant_containing_secrets_is_refused() {
        let f = fixture();
        let m = format!("{}\n[capabilities]\nfs.rw = [\"$CWD\"]\n", *CAT);
        let manifest = Manifest::from_toml_str(&m).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.home.clone());
        let err = build(&manifest, &ctx, &[], &[]).expect_err("home contains .ssh");
        let msg = err.to_string();
        assert!(msg.contains("it contains ~/.ssh"), "{msg}");
        assert!(msg.contains("run it from a project directory"), "{msg}");
        // From the project directory it is fine.
        assert!(run(&m, &f, &[], &[]).is_ok());
    }

    #[test]
    fn missing_writable_file_is_created_by_name_only() {
        let f = fixture();
        let vim = CAT.replace(r#"operands = "r""#, r#"operands = "rw""#);
        let built = run(&vim, &f, &["new.txt"], &[]).expect("ok");
        let g = built
            .policy
            .grants
            .iter()
            .find(|g| g.origin == Origin::Argument { index: 0 })
            .expect("grant");
        assert_eq!(g.path, f.work.join("new.txt"));
        assert!(g.create);
        assert!(!built.policy.permits(&f.work.join("other.txt"), Access::R));
    }

    #[test]
    fn dangling_symlink_is_refused() {
        let f = fixture();
        std::os::unix::fs::symlink(f.home.join(".ssh/new_key"), f.work.join("dangle"))
            .expect("symlink");
        let vim = CAT.replace(r#"operands = "r""#, r#"operands = "rw""#);
        let err = run(&vim, &f, &["dangle"], &[]).expect_err("refused");
        assert!(matches!(err, PolicyError::DanglingSymlink { .. }), "{err}");
    }

    #[test]
    fn missing_manifest_paths_are_skipped() {
        let f = fixture();
        std::fs::create_dir(f.home.join("share")).expect("mkdir");
        let m = format!(
            "{}\n[capabilities]\nfs.ro = [\"~/.vimrc\", \"~/share\"]\n",
            *CAT
        );
        let built = run(&m, &f, &[], &[]).expect("ok");
        assert_eq!(built.skipped.len(), 1);
        assert_eq!(built.skipped[0].path, f.home.join(".vimrc"));
        assert!(built.policy.permits(&f.home.join("share/x"), Access::R));
    }

    #[test]
    fn errors_name_the_path_that_could_not_be_resolved() {
        let f = fixture();
        let err = |m: &str, args: &[&str]| -> String {
            run(m, &f, args, &[]).expect_err("refused").to_string()
        };
        // `$CAN` needs a version 2 manifest.
        let v2 = CAT.replace("manifest_version = 1", "manifest_version = 2");
        let cat = |extra: &str| format!("{v2}{extra}");
        // `$CAN` outside a can: in a manifest path, an `[env] set` value and a fixed argument.
        let e = err(&cat("[capabilities]\nfs.ro = [\"$CAN/data\"]\n"), &[]);
        assert!(e.contains("$CAN/data"), "{e}");
        let e = err(&cat("[env]\nset = { DATA = \"$CAN/share\" }\n"), &[]);
        assert!(e.contains("$CAN/share"), "{e}");
        let m = v2.replace("[args]", "args = [\"$CAN/x.js\"]\n[args]");
        let e = err(&m, &[]);
        assert!(e.contains("$CAN/x.js"), "{e}");
        // A path through a regular file is an error (not a directory), not "missing".
        let e = err(
            &cat("[capabilities]\nfs.ro = [\"$CWD/notes.txt/x\"]\n"),
            &[],
        );
        assert!(e.contains("notes.txt/x"), "{e}");
        let e = err(&CAT, &["notes.txt/x"]);
        assert!(e.contains("notes.txt/x"), "{e}");
        std::fs::write(f.home.join(".cache"), "").expect("write");
        let e = err(
            &cat("[capabilities]\nfs.ensure_dirs = [\"~/.cache/tool\"]\n"),
            &[],
        );
        assert!(e.contains(".cache/tool"), "{e}");
        let bad = f.work.join("notes.txt/prog");
        let m = BARE_CAT.replace("path = \"cat\"", &format!("path = \"{}\"", bad.display()));
        let e = err(&m, &[]);
        assert!(e.contains("notes.txt/prog"), "{e}");
        assert!("".parse::<UserGrant>().is_err());
    }

    #[test]
    fn user_grant_parsing() {
        let g: UserGrant = "notes.txt:rw".parse().expect("ok");
        assert_eq!(g.access, Access::RW);
        let g: UserGrant = "a:b".parse().expect("ok");
        assert_eq!((g.path.to_str(), g.access), (Some("a:b"), Access::R));
        assert!(":rw".parse::<UserGrant>().is_err());
    }

    #[test]
    fn display_paths() {
        let home = Path::new("/home/u");
        assert_eq!(display_path(Path::new("/home/u/.ssh"), home), "~/.ssh");
        assert_eq!(display_path(Path::new("/home/u"), home), "~");
        assert_eq!(display_path(Path::new("/home/uu"), home), "/home/uu");
    }

    #[test]
    fn paths_validation_would_refuse_are_refused_here_too() {
        let f = fixture();
        let manifest = Manifest::from_toml_str(&CAT).expect("manifest");
        let ctx = Context::new(f.home.clone(), f.work.clone());
        let mut b = Builder {
            manifest: &manifest,
            ctx: &ctx,
            unlocked: Vec::new(),
            policy: Policy::default(),
            skipped: Vec::new(),
            package: None,
        };
        let e = b.grant_ensure("$CAN/data", true).expect_err("not a can");
        assert!(e.to_string().contains("$CAN"), "{e}");
        let e = b.grant_ensure("relative", true).expect_err("relative");
        assert!(e.to_string().contains("relative"), "{e}");
        let e = b
            .grant_spec("relative", Access::R, Origin::Manifest)
            .expect_err("relative");
        assert!(e.to_string().contains("relative"), "{e}");
        assert!(b.policy.grants.is_empty());
    }
}
