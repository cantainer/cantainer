//! `cant install`: copy this `cant` onto PATH, with `canx` (a symlink) next to it. It is how
//! npm, PyPI and tarball users get the native binary on PATH (design/ARCHITECTURE.md,
//! "cant install"): a copy of a binary that is already here, never a download, never an
//! install script. `--system` puts it in a root-owned directory and gives it the AppArmor
//! profile, so it can enforce host allow lists on Ubuntu.
//!
//! The version of a `cant` already there is read from the marker every `cant` carries
//! ([`MARKER`]), not by running it: an installer running as root must not execute whatever it
//! finds in the target directory.

use std::path::{Path, PathBuf};

use crate::apparmor;

/// `\0cantainer-version=VERSION\0`, in every `cant` binary. [`own_version`] reads it through
/// `black_box`, and `cant --version` prints that, so the linker keeps the whole string.
const MARKER: &str = concat!("\0cantainer-version=", env!("CARGO_PKG_VERSION"), "\0");

/// This program's version, from [`MARKER`].
pub fn own_version() -> &'static str {
    let m: &'static str = std::hint::black_box(MARKER);
    let (_, rest) = m.split_once('=').unwrap_or(("", m));
    rest.trim_end_matches('\0')
}

/// What [`find_marker`] looks for: [`MARKER`] up to its `=`, taken from the marker itself so
/// the binary holds no second copy of it.
fn needle() -> &'static [u8] {
    let m = std::hint::black_box(MARKER).as_bytes();
    let eq = m.iter().position(|&b| b == b'=').map_or(m.len(), |i| i + 1);
    &m[..eq]
}

/// The version in the first well-formed marker in `bytes` (a `cant` binary), if any.
pub fn find_marker(bytes: &[u8]) -> Option<Version> {
    let needle = needle();
    let mut from = 0;
    while let Some(i) = bytes[from..]
        .windows(needle.len())
        .position(|w| w == needle)
    {
        let start = from + i + needle.len();
        let end = bytes[start..]
            .iter()
            .take(64)
            .position(|&b| b == 0)
            .map(|n| start + n);
        if let Some(v) = end
            .and_then(|end| std::str::from_utf8(&bytes[start..end]).ok())
            .and_then(Version::parse)
        {
            return Some(v);
        }
        from = start;
    }
    None
}

/// `MAJOR.MINOR.PATCH[-PRERELEASE]`, ordered as semver orders them, except that two
/// prereleases of one version compare as plain strings (ours are `-rc.N`, `-dev`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    numbers: [u64; 3],
    pre: Option<String>,
    text: String,
}

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
            Some(_) => return None,
            None => (s, None),
        };
        let mut numbers = [0u64; 3];
        let mut parts = core.split('.');
        for n in &mut numbers {
            let p = parts.next()?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *n = p.parse().ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        Some(Version {
            numbers,
            pre,
            text: s.to_string(),
        })
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        self.numbers
            .cmp(&other.numbers)
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Where `--system` installs by default.
pub const SYSTEM_DIR: &str = "/usr/local/bin";

/// Where Nix keeps what it builds. A `cant` from there is linked to libraries beside it.
const NIX_STORE: &str = "/nix/store";

/// What `install` reads from the system; [`Host::real`] outside tests.
#[derive(Debug, Clone)]
pub struct Host {
    /// Whether this process runs as root.
    pub root: bool,
    /// `$HOME`, if set to an absolute path.
    pub home: Option<PathBuf>,
    /// `$PATH`.
    pub path: Option<std::ffi::OsString>,
    /// For `--system`: AppArmor, and the root-ownership check.
    pub apparmor: apparmor::Host,
}

impl Host {
    pub fn real() -> Host {
        Host {
            root: rustix::process::geteuid().is_root(),
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute()),
            path: std::env::var_os("PATH"),
            apparmor: apparmor::Host::real(),
        }
    }
}

/// What `cant install` was asked to do.
#[derive(Debug, Clone)]
pub struct Request {
    /// The `cant` to copy: this program (canonical).
    pub source: PathBuf,
    /// `--dir`.
    pub dir: Option<PathBuf>,
    /// `--system`.
    pub system: bool,
    /// `--force`.
    pub force: bool,
}

/// Installs `req.source` as `cant` and `canx` in the target directory. Returns what to print.
pub fn install(host: &Host, req: &Request) -> Result<String, String> {
    let src = req.source.display();
    if req.system && !host.root {
        return Err(format!(
            "installing for every user needs root: run `sudo {src} install --system` (cant \
             never runs sudo itself)"
        ));
    }
    if host.root && !req.system && req.dir.is_none() {
        return Err(
            "as root, use `cant install --system`: it installs to /usr/local/bin, \
                    owned by root, with the AppArmor profile"
                .into(),
        );
    }
    if req.source == Path::new(apparmor::PACKAGE_PATH) && !req.force {
        return Err(format!(
            "{src} comes from your package manager and is installed already; `cant install` \
             would make a second copy that apt or dnf won't update (--force does it anyway)"
        ));
    }
    if req.source.starts_with(NIX_STORE) && !req.force {
        return Err(format!(
            "{src} was installed with Nix, and uses libraries in {NIX_STORE}; a copy would stop \
             working when Nix's garbage collector removes them. Let Nix put it on PATH: \
             `nix profile install github:cantainer/cantainer` (--force copies it anyway)"
        ));
    }
    let bytes = std::fs::read(&req.source).map_err(|e| format!("reading {src}: {e}"))?;
    let version = find_marker(&bytes)
        .ok_or_else(|| format!("{src} isn't a cant binary (it has no version marker)"))?;

    let dir = target_dir(host, req)?;
    if req.system {
        (host.apparmor.root_owned)(&dir).map_err(|e| {
            format!(
                "won't install into {} ({e}): whoever can write there could replace cant and \
                 get its AppArmor profile",
                dir.display()
            )
        })?;
    }
    let target = dir.join("cant");
    let canx_ok = canx_linked(&dir, req.force)?;
    let mut said = String::new();

    let installed = if same_file(&req.source, &target) {
        format!(
            "cant {version} is installed in {} (this one)",
            dir.display()
        )
    } else {
        match std::fs::read(&target) {
            Ok(old) if old == bytes => {
                format!("cant {version} is already installed in {}", dir.display())
            }
            Ok(old) => {
                match find_marker(&old) {
                    None if !req.force => {
                        return Err(format!(
                            "{} isn't a cant (it has no version marker); --force replaces it",
                            target.display()
                        ));
                    }
                    Some(v) if v > version && !req.force => {
                        return Err(format!(
                            "{} is cant {v}, newer than this one ({version}); --force \
                             installs the older one",
                            target.display()
                        ));
                    }
                    _ => {}
                }
                copy_in(&bytes, &target)?;
                let was =
                    find_marker(&old).map_or_else(|| "another program".into(), |v| format!("{v}"));
                format!(
                    "installed cant {version} in {} (replacing {was})",
                    dir.display()
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                copy_in(&bytes, &target)?;
                format!("installed cant {version} in {}", dir.display())
            }
            Err(e) => return Err(format!("reading {}: {e}", target.display())),
        }
    };
    said.push_str(&installed);
    said.push('\n');
    if !canx_ok {
        link_canx(&dir)?;
    }
    said.push_str(&format!("{} -> cant\n", dir.join("canx").display()));

    if req.system {
        let note = match apparmor::needed(&host.apparmor) {
            Err(why) => format!("no AppArmor profile: {why}"),
            Ok(()) => apparmor::setup(&host.apparmor, &target, apparmor::Action::Install)?,
        };
        said.push_str(&note);
        said.push('\n');
    }
    said.push_str(&path_note(host, &req.source, &dir));
    Ok(said)
}

/// `--dir`, else `/usr/local/bin` for `--system`, else `~/.local/bin` (created if missing).
fn target_dir(host: &Host, req: &Request) -> Result<PathBuf, String> {
    let dir = match (&req.dir, req.system) {
        (Some(d), _) => d.clone(),
        (None, true) => PathBuf::from(SYSTEM_DIR),
        (None, false) => {
            let home = host
                .home
                .as_ref()
                .ok_or("HOME isn't set to an absolute path; say where with --dir DIR")?;
            let d = home.join(".local/bin");
            create_private_dirs(&d).map_err(|e| format!("creating {}: {e}", d.display()))?;
            d
        }
    };
    std::fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))
}

fn create_private_dirs(d: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(d)
}

fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// Writes `bytes` to a hidden file next to `target`, mode 0755, checks it reads back the same,
/// then renames it over `target`. Removes the hidden file on any failure.
fn copy_in(bytes: &[u8], target: &Path) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = target.with_file_name(format!(".cant.install-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp); // left by an earlier run that had this PID
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        // The mode given to open is reduced by the umask.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        if std::fs::read(&tmp)? != bytes {
            return Err(std::io::Error::other("the copy doesn't read back the same"));
        }
        std::fs::rename(&tmp, target)
    })();
    result.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("writing {}: {e}", target.display())
    })
}

/// Whether `DIR/canx` is a symlink to `cant` already. Anything else there is refused, unless
/// `force` (checked before anything is copied).
fn canx_linked(dir: &Path, force: bool) -> Result<bool, String> {
    let canx = dir.join("canx");
    match std::fs::symlink_metadata(&canx) {
        Ok(m)
            if m.file_type().is_symlink()
                && std::fs::read_link(&canx).is_ok_and(|t| t == Path::new("cant")) =>
        {
            Ok(true)
        }
        Ok(_) if !force => Err(format!(
            "{} is there already and isn't a link to cant; --force replaces it",
            canx.display()
        )),
        _ => Ok(false),
    }
}

/// Makes `DIR/canx` a symlink to `cant` (relative), replacing what is there.
fn link_canx(dir: &Path) -> Result<(), String> {
    let canx = dir.join("canx");
    let tmp = dir.join(format!(".canx.install-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink("cant", &tmp)
        .and_then(|()| std::fs::rename(&tmp, &canx))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("linking {}: {e}", canx.display())
        })
}

/// Whether PATH finds the installed `cant` first. Skipped: `source` (the copy running now),
/// anything in its directory (uvx's and pipx's temporary environments put their `cant` script
/// next to the binary), and npm's directories (`node_modules`): `npx` and `uvx` add those to
/// PATH for one run only.
fn path_note(host: &Host, source: &Path, dir: &Path) -> String {
    let source_dir = source.parent().and_then(|d| std::fs::canonicalize(d).ok());
    let first = first_on_path(host.path.as_deref(), "cant", |p| {
        !same_file(p, source)
            && p.parent().and_then(|d| std::fs::canonicalize(d).ok()) != source_dir
            && !p.components().any(|c| c.as_os_str() == "node_modules")
    });
    match first {
        Some(p)
            if p.parent()
                .and_then(|d| std::fs::canonicalize(d).ok())
                .as_deref()
                == Some(dir) =>
        {
            format!("{} is on PATH: run cant or canx", dir.display())
        }
        Some(p) => format!(
            "but PATH finds {} first: put {} before it in PATH, or remove that one",
            p.display(),
            dir.display()
        ),
        None => format!(
            "{0} isn't on PATH: add `export PATH=\"{0}:$PATH\"` to your shell's profile",
            dir.display()
        ),
    }
}

/// The first executable `name` in `path` that `keep` accepts. Empty entries are skipped (the
/// shell would read them as the current directory, which an installer shouldn't).
fn first_on_path(
    path: Option<&std::ffi::OsStr>,
    name: &str,
    keep: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::env::split_paths(path?)
        .filter(|d| !d.as_os_str().is_empty())
        .map(|d| d.join(name))
        .filter(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .find(|p| keep(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn cant_bytes(version: &str) -> Vec<u8> {
        let mut b = b"\x7fELF fake cant ".to_vec();
        b.extend_from_slice(b"\0cantainer-version=");
        b.extend_from_slice(version.as_bytes());
        b.extend_from_slice(b"\0 rest of the binary\n");
        b
    }

    struct Fixture {
        dir: tempfile::TempDir,
        host: Host,
    }

    impl Fixture {
        fn new() -> Fixture {
            let dir = tempfile::tempdir().expect("tempdir");
            let home = dir.path().join("home");
            std::fs::create_dir(&home).expect("home");
            let etc = dir.path().join("apparmor.d");
            std::fs::create_dir_all(etc.join("abi")).expect("etc");
            std::fs::write(etc.join("abi/4.0"), "").expect("abi");
            let enabled = dir.path().join("enabled");
            std::fs::write(&enabled, "Y\n").expect("enabled");
            let host = Host {
                root: false,
                home: Some(home),
                path: Some("".into()),
                apparmor: apparmor::Host {
                    etc,
                    enabled,
                    root: false,
                    parser: crate::apparmor::tests::host_program("true"),
                    root_owned: |_| Ok(()),
                },
            };
            Fixture { dir, host }
        }

        /// A source `cant` of `version`.
        fn source(&self, version: &str) -> PathBuf {
            let p = self.dir.path().join(format!("src-{version}"));
            std::fs::write(&p, cant_bytes(version)).expect("source");
            std::fs::canonicalize(p).expect("canonical")
        }

        fn bin(&self) -> PathBuf {
            std::fs::canonicalize(self.host.home.as_ref().expect("home"))
                .expect("home")
                .join(".local/bin")
        }

        fn request(&self, version: &str) -> Request {
            Request {
                source: self.source(version),
                dir: None,
                system: false,
                force: false,
            }
        }
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.'))
            .collect()
    }

    #[test]
    fn the_marker_names_this_version() {
        assert_eq!(own_version(), env!("CARGO_PKG_VERSION"));
        assert_eq!(
            find_marker(MARKER.as_bytes())
                .map(|v| v.to_string())
                .as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            find_marker(&cant_bytes("1.2.3-rc.1")),
            Version::parse("1.2.3-rc.1")
        );
        // Missing, unterminated, malformed, then a good one after a bad one.
        assert_eq!(find_marker(b"no marker at all"), None);
        assert_eq!(find_marker(b"\0cantainer-version=1.2.3"), None);
        assert_eq!(find_marker(b"\0cantainer-version=1.x\0"), None);
        let mut two = b"\0cantainer-version=junk\0".to_vec();
        two.extend(cant_bytes("0.0.9"));
        assert_eq!(find_marker(&two), Version::parse("0.0.9"));
    }

    #[test]
    fn versions_order_as_semver() {
        let v = |s| Version::parse(s).expect(s);
        assert!(v("0.0.10") > v("0.0.9"));
        assert!(v("1.0.0") > v("0.99.99"));
        assert!(v("0.0.26") > v("0.0.26-rc.1"));
        assert!(v("0.0.26-rc.2") > v("0.0.26-rc.1"));
        assert_eq!(v("0.0.26").cmp(&v("0.0.26")), std::cmp::Ordering::Equal);
        assert!(v("0.0.26-rc.1") < v("0.0.26"));
        for bad in [
            "", "1", "1.2", "1.2.3.4", "1.2.x", "1..3", "1.2.3-", "-1.2.3", "a.b.c",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad}");
        }
        assert_eq!(v("1.2.3-dev").to_string(), "1.2.3-dev");
    }

    #[test]
    fn a_fresh_install_copies_cant_and_links_canx() {
        let f = Fixture::new();
        let req = f.request("0.0.26");
        let said = install(&f.host, &req).expect("install");
        let bin = f.bin();
        assert!(
            said.contains(&format!("installed cant 0.0.26 in {}", bin.display())),
            "{said}"
        );
        assert!(said.contains("isn't on PATH: add `export PATH="), "{said}");
        assert_eq!(
            std::fs::read(bin.join("cant")).expect("cant"),
            cant_bytes("0.0.26")
        );
        let mode = std::fs::metadata(bin.join("cant"))
            .expect("meta")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            std::fs::read_link(bin.join("canx")).expect("link"),
            Path::new("cant")
        );
        assert!(leftovers(&bin).is_empty());

        // Again: nothing to do.
        let said = install(&f.host, &req).expect("again");
        assert!(said.contains("cant 0.0.26 is already installed"), "{said}");

        // A newer one replaces it; a broken canx link is repaired.
        std::fs::remove_file(bin.join("canx")).expect("rm");
        std::os::unix::fs::symlink("elsewhere", bin.join("canx")).expect("link");
        let e = install(&f.host, &f.request("0.0.27")).expect_err("foreign canx");
        assert!(e.contains("isn't a link to cant; --force"), "{e}");
        let said = install(
            &f.host,
            &Request {
                force: true,
                ..f.request("0.0.27")
            },
        )
        .expect("newer");
        assert!(
            said.contains("installed cant 0.0.27") && said.contains("(replacing 0.0.26)"),
            "{said}"
        );
        assert_eq!(
            std::fs::read_link(bin.join("canx")).expect("link"),
            Path::new("cant")
        );

        // An older one is refused, unless forced.
        let e = install(&f.host, &f.request("0.0.25")).expect_err("downgrade");
        assert!(
            e.contains("is cant 0.0.27, newer than this one (0.0.25); --force"),
            "{e}"
        );
        let said = install(
            &f.host,
            &Request {
                force: true,
                ..f.request("0.0.25")
            },
        )
        .expect("forced");
        assert!(said.contains("installed cant 0.0.25"), "{said}");
    }

    #[test]
    fn something_else_called_cant_is_refused_unless_forced() {
        let f = Fixture::new();
        let bin = f.bin();
        create_private_dirs(&bin).expect("mkdir");
        std::fs::write(bin.join("cant"), "#!/bin/sh\necho another program\n").expect("write");
        let e = install(&f.host, &f.request("0.0.26")).expect_err("foreign");
        assert!(
            e.contains("isn't a cant (it has no version marker); --force"),
            "{e}"
        );
        let said = install(
            &f.host,
            &Request {
                force: true,
                ..f.request("0.0.26")
            },
        )
        .expect("forced");
        assert!(said.contains("(replacing another program)"), "{said}");
        // A regular file called canx is refused the same way.
        std::fs::remove_file(bin.join("canx")).expect("rm");
        std::fs::write(bin.join("canx"), "x").expect("write");
        let e = install(&f.host, &f.request("0.0.26")).expect_err("canx file");
        assert!(e.contains("isn't a link to cant"), "{e}");
        // A directory where cant should be can't be read.
        std::fs::remove_file(bin.join("canx")).expect("rm");
        std::fs::remove_file(bin.join("cant")).expect("rm");
        std::fs::create_dir(bin.join("cant")).expect("mkdir");
        let e = install(&f.host, &f.request("0.0.26")).expect_err("dir");
        assert!(
            e.starts_with(&format!("reading {}", bin.join("cant").display())),
            "{e}"
        );
    }

    #[test]
    fn install_refuses_what_it_shouldnt_do() {
        let f = Fixture::new();
        // --system without root.
        let e = install(
            &f.host,
            &Request {
                system: true,
                ..f.request("1.0.0")
            },
        )
        .expect_err("user");
        assert!(
            e.contains("run `sudo ") && e.contains(" install --system`"),
            "{e}"
        );
        // Root without --system or --dir.
        let root = Host {
            root: true,
            ..f.host.clone()
        };
        let e = install(&root, &f.request("1.0.0")).expect_err("root");
        assert!(e.contains("as root, use `cant install --system`"), "{e}");
        // The package manager's copy.
        let pkg = Request {
            source: apparmor::PACKAGE_PATH.into(),
            ..f.request("1.0.0")
        };
        let e = install(&f.host, &pkg).expect_err("package");
        assert!(e.contains("comes from your package manager"), "{e}");
        // Nix's: a copy would lose its libraries. --force goes on (to a file that isn't there).
        let mut nix = Request {
            source: "/nix/store/0-cantainer-1.0.0/bin/cant".into(),
            ..f.request("1.0.0")
        };
        let e = install(&f.host, &nix).expect_err("nix");
        assert!(e.contains("`nix profile install "), "{e}");
        nix.force = true;
        let e = install(&f.host, &nix).expect_err("no such file");
        assert!(e.starts_with("reading /nix/store/0-"), "{e}");
        // A source that isn't a cant, or isn't there.
        let not = f.dir.path().join("not-cant");
        std::fs::write(&not, "x").expect("write");
        let e = install(
            &f.host,
            &Request {
                source: not,
                ..f.request("1.0.0")
            },
        )
        .expect_err("not");
        assert!(e.contains("isn't a cant binary"), "{e}");
        let e = install(
            &f.host,
            &Request {
                source: "/no/such".into(),
                ..f.request("1.0.0")
            },
        )
        .expect_err("missing");
        assert!(e.starts_with("reading /no/such"), "{e}");
        // No HOME, a --dir that doesn't exist.
        let homeless = Host {
            home: None,
            ..f.host.clone()
        };
        let e = install(&homeless, &f.request("1.0.0")).expect_err("home");
        assert!(e.contains("--dir DIR"), "{e}");
        let gone = f.dir.path().join("gone");
        let e = install(
            &f.host,
            &Request {
                dir: Some(gone),
                ..f.request("1.0.0")
            },
        )
        .expect_err("dir");
        assert!(e.contains("gone"), "{e}");
        // A --system directory that isn't root-owned (the real check).
        let real = Host {
            root: true,
            apparmor: apparmor::Host {
                root_owned: cant_launch::netns::root_owned,
                ..f.host.apparmor.clone()
            },
            ..f.host.clone()
        };
        let e = install(
            &real,
            &Request {
                system: true,
                dir: Some(f.dir.path().into()),
                ..f.request("1.0.0")
            },
        )
        .expect_err("writable");
        assert!(
            e.contains("won't install into") && e.contains("get its AppArmor profile"),
            "{e}"
        );
    }

    #[test]
    fn installing_over_itself_only_links_canx() {
        let f = Fixture::new();
        let src = f.source("0.0.26");
        let dir = src.parent().expect("dir").to_path_buf();
        std::fs::rename(&src, dir.join("cant")).expect("rename");
        let req = Request {
            source: dir.join("cant"),
            dir: Some(dir.clone()),
            system: false,
            force: false,
        };
        let said = install(&f.host, &req).expect("self");
        assert!(
            said.contains("is installed in") && said.contains("(this one)"),
            "{said}"
        );
        assert!(dir.join("canx").exists());
    }

    #[test]
    fn a_failed_copy_leaves_nothing_behind() {
        let f = Fixture::new();
        let dir = f.dir.path().join("ro");
        std::fs::create_dir(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let req = Request {
            dir: Some(dir.clone()),
            ..f.request("0.0.26")
        };
        let dir = std::fs::canonicalize(&dir).expect("canonical");
        let result = install(&f.host, &req);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        if rustix::process::geteuid().is_root() {
            return; // root writes anyway
        }
        let e = result.expect_err("read-only");
        assert!(
            e.starts_with(&format!("writing {}", dir.join("cant").display())),
            "{e}"
        );
        assert!(leftovers(&dir).is_empty());
        // The canx link fails the same way, with nothing left either.
        std::fs::write(dir.join("cant"), cant_bytes("0.0.26")).expect("write");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
        let result = install(&f.host, &req);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let e = result.expect_err("read-only");
        assert!(e.starts_with("linking "), "{e}");
        assert!(leftovers(&dir).is_empty());
    }

    #[test]
    fn system_installs_load_the_apparmor_profile_where_needed() {
        let f = Fixture::new();
        let dir = f.dir.path().join("usr-local-bin");
        std::fs::create_dir(&dir).expect("mkdir");
        let root = Host {
            root: true,
            apparmor: apparmor::Host {
                root: true,
                ..f.host.apparmor.clone()
            },
            ..f.host.clone()
        };
        let req = Request {
            system: true,
            dir: Some(dir.clone()),
            ..f.request("0.0.26")
        };
        let said = install(&root, &req).expect("system");
        let target = std::fs::canonicalize(&dir).expect("dir").join("cant");
        let t = apparmor::target(&target, &root.apparmor.etc).expect("target");
        assert!(
            said.contains(&format!("loaded AppArmor profile {}", t.name)),
            "{said}"
        );
        assert!(
            std::fs::read_to_string(&t.file)
                .expect("profile")
                .contains(&target.display().to_string())
        );
        // Where AppArmor is off, a note instead.
        std::fs::write(&root.apparmor.enabled, "N\n").expect("off");
        let said = install(&root, &req).expect("off");
        assert!(
            said.contains("no AppArmor profile: AppArmor isn't enabled"),
            "{said}"
        );
        // A failing parser fails the install (the binary stays; the profile doesn't).
        std::fs::write(&root.apparmor.enabled, "Y\n").expect("on");
        let failing = Host {
            apparmor: apparmor::Host {
                parser: crate::apparmor::tests::host_program("false"),
                ..root.apparmor.clone()
            },
            ..root.clone()
        };
        let e = install(&failing, &req).expect_err("parser");
        assert!(e.contains("failed"), "{e}");
        // Without --dir, --system means /usr/local/bin (refused here: not root-owned, or
        // marker check reached when it is: either way it names the directory).
        let real = Host {
            apparmor: apparmor::Host {
                root_owned: |_| Err("checked".into()),
                ..root.apparmor.clone()
            },
            ..root.clone()
        };
        let e = install(
            &real,
            &Request {
                dir: None,
                ..req.clone()
            },
        )
        .expect_err("checked");
        assert!(e.contains(SYSTEM_DIR), "{e}");
    }

    #[test]
    fn path_notes_say_what_the_shell_will_run() {
        let f = Fixture::new();
        let req = f.request("0.0.26");
        let bin = f.bin();
        create_private_dirs(&bin).expect("mkdir");
        // Another cant earlier on PATH; npm's directories and the source itself don't count.
        let other = f.dir.path().join("other");
        let npm = f.dir.path().join("x/node_modules/.bin");
        for d in [&other, &npm] {
            std::fs::create_dir_all(d).expect("mkdir");
            std::fs::write(d.join("cant"), "x").expect("write");
            std::fs::set_permissions(d.join("cant"), std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        // The running copy, as `cant` in a directory first on PATH, is skipped too.
        let src_dir = f.dir.path().join("running");
        std::fs::create_dir(&src_dir).expect("mkdir");
        std::fs::hard_link(&req.source, src_dir.join("cant")).expect("link");
        // A temporary tool environment (uvx): the binary, and a `cant` script beside it.
        let uvx = f.dir.path().join("uvx-env/bin");
        std::fs::create_dir_all(&uvx).expect("mkdir");
        std::fs::copy(&req.source, uvx.join("canx")).expect("binary");
        std::fs::write(uvx.join("cant"), "#!/usr/bin/python3\n").expect("script");
        std::fs::set_permissions(uvx.join("cant"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        let from_uvx = Request {
            source: std::fs::canonicalize(uvx.join("canx")).expect("canonical"),
            ..req.clone()
        };
        std::fs::set_permissions(&req.source, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        let path = |dirs: &[&Path]| Some(std::env::join_paths(dirs).expect("join"));
        let with = |dirs: &[&Path]| Host {
            path: path(dirs),
            ..f.host.clone()
        };
        let said =
            install(&with(&[Path::new(""), &src_dir, &npm, &bin, &other]), &req).expect("first");
        assert!(
            said.ends_with(&format!("{} is on PATH: run cant or canx", bin.display())),
            "{said}"
        );
        let said = install(&with(&[&other, &bin]), &req).expect("shadowed");
        assert!(
            said.contains(&format!(
                "but PATH finds {} first",
                other.join("cant").display()
            )),
            "{said}"
        );
        let said = install(&with(&[&src_dir, &npm]), &req).expect("absent");
        assert!(said.contains("isn't on PATH"), "{said}");
        let said = install(&with(&[&uvx, &bin]), &from_uvx).expect("uvx");
        assert!(said.contains("is on PATH: run cant or canx"), "{said}");
        let said = install(
            &Host {
                path: None,
                ..f.host.clone()
            },
            &req,
        )
        .expect("no PATH");
        assert!(said.contains("isn't on PATH"), "{said}");
    }
}
