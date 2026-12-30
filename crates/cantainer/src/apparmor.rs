//! `cant setup apparmor`: the AppArmor profile Ubuntu (24.04 and later) requires before a
//! program may use user namespaces, which network allow lists need (design/NETWORK-ALLOWLIST.md
//! §3). The `.deb` installs it for `/usr/bin/cant` (packaging/apparmor/cant, the same text as
//! [`profile`]); this command covers other root-owned paths such as `/usr/local/bin/cant`.
//!
//! A profile is never attached to a path its user can write: whoever can replace the binary
//! would get the profile's rights.

use std::path::{Path, PathBuf};

/// Where the packages install `cant`; its profile is called just `cant`.
pub const PACKAGE_PATH: &str = "/usr/bin/cant";

/// The profile for the `cant` binary at `path`, named `name`.
pub fn profile(name: &str, path: &Path) -> String {
    format!(
        "# Cantainer: lets {path} create the user + network namespace that enforces network
# allow lists (Ubuntu restricts user namespaces to programs with a profile). Unconfined
# otherwise: cant confines what it runs itself, with Landlock and seccomp.
abi <abi/4.0>,
include <tunables/global>

profile {name} {path} flags=(unconfined) {{
  userns,

  include if exists <local/{name}>
}}
",
        path = path.display()
    )
}

/// A profile's name and file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub file: PathBuf,
}

/// The profile for `exe`, a file in `etc`: `cant` for [`PACKAGE_PATH`], otherwise named after
/// the path (`/usr/local/bin/cant` → `cant-usr-local-bin-cant` in `cant.usr.local.bin.cant`).
/// Paths with characters AppArmor treats specially (globs, quotes, spaces) are refused.
pub fn target(exe: &Path, etc: &Path) -> Result<Target, String> {
    let s = exe
        .to_str()
        .filter(|s| {
            s.starts_with('/')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        })
        .ok_or_else(|| {
            format!(
                "{} has characters an AppArmor profile can't name safely (only letters, digits, \
                 `/`, `.`, `_` and `-`)",
                exe.display()
            )
        })?;
    if s == PACKAGE_PATH {
        return Ok(Target {
            name: "cant".into(),
            file: etc.join("cant"),
        });
    }
    let rest = s.trim_start_matches('/');
    Ok(Target {
        name: format!("cant-{}", rest.replace('/', "-")),
        file: etc.join(format!("cant.{}", rest.replace('/', "."))),
    })
}

/// What `setup` touches; [`Host::real`] outside tests.
#[derive(Debug, Clone)]
pub struct Host {
    /// `/etc/apparmor.d`.
    pub etc: PathBuf,
    /// `/sys/module/apparmor/parameters/enabled` (`Y` when AppArmor is on).
    pub enabled: PathBuf,
    /// Whether this process runs as root.
    pub root: bool,
    /// `apparmor_parser`.
    pub parser: PathBuf,
    /// Why a path may not get a profile ([`cant_launch::netns::root_owned`]).
    pub root_owned: fn(&Path) -> Result<(), String>,
}

impl Host {
    pub fn real() -> Host {
        Host {
            etc: "/etc/apparmor.d".into(),
            enabled: "/sys/module/apparmor/parameters/enabled".into(),
            root: rustix::process::geteuid().is_root(),
            parser: "apparmor_parser".into(),
            root_owned: cant_launch::netns::root_owned,
        }
    }
}

/// What `cant setup apparmor` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Print the profile and where it would go (no root needed).
    Print,
    /// Write and load it.
    Install,
    /// Unload and delete it.
    Remove,
}

/// Whether this host restricts user namespaces at all: `Err` (saying why no profile is needed)
/// when AppArmor is off or older than 4.0.
pub fn needed(host: &Host) -> Result<(), String> {
    let on = std::fs::read_to_string(&host.enabled).is_ok_and(|s| s.trim() == "Y");
    if !on {
        return Err(
            "AppArmor isn't enabled here, so nothing restricts user namespaces: \
                    cant needs no profile"
                .into(),
        );
    }
    let abi = host.etc.join("abi/4.0");
    if !abi.exists() {
        return Err(format!(
            "this AppArmor is older than 4.0 (no {}); it doesn't restrict user namespaces, \
             so cant needs no profile",
            abi.display()
        ));
    }
    Ok(())
}

/// Runs `action` for the `cant` at `exe` (canonical). Returns what to print.
pub fn setup(host: &Host, exe: &Path, action: Action) -> Result<String, String> {
    let t = target(exe, &host.etc)?;
    let text = profile(&t.name, exe);
    if action == Action::Print {
        return Ok(format!("# {}\n{text}", t.file.display()));
    }
    if action == Action::Install {
        (host.root_owned)(exe).map_err(|e| {
            let instead = if exe.starts_with(cant_policy::NIX_STORE) {
                "For host allow lists here, install the .deb instead"
            } else {
                "Install the .deb, or put cant in a directory only root can write and run this there"
            };
            format!(
                "won't give {} a profile ({e}): anything that can replace it would get the \
                 profile's rights. {instead}",
                exe.display()
            )
        })?;
        needed(host)?;
    }
    if !host.root {
        return Err(format!(
            "changing {} needs root: run `sudo {} setup apparmor{}`",
            t.file.display(),
            exe.display(),
            if action == Action::Remove {
                " --remove"
            } else {
                ""
            }
        ));
    }
    let parser = |flag: &str| {
        std::process::Command::new(&host.parser)
            .arg(flag)
            .arg(&t.file)
            .output()
            .map_err(|e| format!("can't run {}: {e}", host.parser.display()))
            .and_then(|o| {
                if o.status.success() {
                    Ok(())
                } else {
                    Err(format!(
                        "{} {flag} {} failed: {}",
                        host.parser.display(),
                        t.file.display(),
                        String::from_utf8_lossy(&o.stderr).trim()
                    ))
                }
            })
    };
    match action {
        Action::Install => {
            write_atomically(&t.file, &text)
                .map_err(|e| format!("writing {}: {e}", t.file.display()))?;
            if let Err(e) = parser("-r") {
                let _ = std::fs::remove_file(&t.file);
                return Err(format!("{e} (removed {} again)", t.file.display()));
            }
            Ok(format!(
                "loaded AppArmor profile {} from {}: {} can now enforce network allow lists",
                t.name,
                t.file.display(),
                exe.display()
            ))
        }
        _ => {
            if !t.file.exists() {
                return Err(format!("there is no profile at {}", t.file.display()));
            }
            // Unload first; a profile that isn't loaded is still deleted.
            let note = parser("-R")
                .err()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            std::fs::remove_file(&t.file)
                .map_err(|e| format!("removing {}: {e}", t.file.display()))?;
            Ok(format!(
                "removed AppArmor profile {} ({}){note}",
                t.name,
                t.file.display()
            ))
        }
    }
}

/// Writes `text` to a hidden file next to `path` (AppArmor skips dot files), then renames it
/// into place, mode 0644.
fn write_atomically(path: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    std::fs::write(&tmp, text)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_packaged_profile_is_the_generated_one() {
        assert_eq!(
            include_str!("../../../packaging/apparmor/cant"),
            profile("cant", Path::new(PACKAGE_PATH))
        );
    }

    #[test]
    fn profiles_are_named_after_their_path() {
        let etc = Path::new("/etc/apparmor.d");
        assert_eq!(
            target(Path::new("/usr/bin/cant"), etc),
            Ok(Target {
                name: "cant".into(),
                file: etc.join("cant")
            })
        );
        assert_eq!(
            target(Path::new("/usr/local/bin/cant"), etc),
            Ok(Target {
                name: "cant-usr-local-bin-cant".into(),
                file: etc.join("cant.usr.local.bin.cant")
            })
        );
        for bad in [
            "/opt/my cant",
            "/opt/c*nt",
            "/opt/{a,b}/cant",
            "relative/cant",
            "/opt/\"q",
        ] {
            let e = target(Path::new(bad), etc).expect_err(bad);
            assert!(e.contains("can't name safely"), "{e}");
        }
    }

    /// A root-owned program to stand in for `cant`, and a fake AppArmor in a temporary
    /// directory with `parser` as `apparmor_parser`.
    fn fake(parser: &str) -> (tempfile::TempDir, Host, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let etc = dir.path().join("apparmor.d");
        std::fs::create_dir_all(etc.join("abi")).expect("mkdir");
        std::fs::write(etc.join("abi/4.0"), "").expect("abi");
        let enabled = dir.path().join("enabled");
        std::fs::write(&enabled, "Y\n").expect("enabled");
        let host = Host {
            etc,
            enabled,
            root: true,
            parser: parser.into(),
            // The real check, except for the stand-in, which isn't root's alone everywhere
            // (/nix/store is writable by Nix's build users).
            root_owned: |p| {
                if std::fs::canonicalize("/bin/sh").is_ok_and(|sh| sh == p) {
                    return Ok(());
                }
                cant_launch::netns::root_owned(p)
            },
        };
        let exe = std::fs::canonicalize("/bin/sh").expect("sh");
        (dir, host, exe)
    }

    /// A program of this system: where `cant` looks, or on PATH (NixOS, a Nix build).
    pub(crate) fn host_program(name: &str) -> PathBuf {
        let path = std::env::var_os("PATH").unwrap_or_default();
        cant_policy::find_program(name)
            .or_else(|| {
                std::env::split_paths(&path)
                    .map(|d| d.join(name))
                    .find(|p| p.is_file())
            })
            .expect(name)
    }

    fn truth(ok: bool) -> String {
        host_program(if ok { "true" } else { "false" })
            .display()
            .to_string()
    }

    #[test]
    fn install_and_remove_with_a_fake_apparmor() {
        let (_d, host, exe) = fake(&truth(true));
        let t = target(&exe, &host.etc).expect("target");
        let printed = setup(&host, &exe, Action::Print).expect("print");
        assert!(
            printed.starts_with(&format!("# {}\n", t.file.display())),
            "{printed}"
        );
        assert!(printed.contains("userns,"), "{printed}");
        let said = setup(&host, &exe, Action::Install).expect("install");
        assert!(
            said.contains(&format!("loaded AppArmor profile {}", t.name)),
            "{said}"
        );
        assert_eq!(
            std::fs::read_to_string(&t.file).expect("written"),
            profile(&t.name, &exe)
        );
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&t.file)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let said = setup(&host, &exe, Action::Remove).expect("remove");
        assert!(said.starts_with("removed AppArmor profile"), "{said}");
        assert!(!t.file.exists());
        let e = setup(&host, &exe, Action::Remove).expect_err("gone");
        assert!(e.contains("there is no profile"), "{e}");
    }

    #[test]
    fn a_nix_built_cant_gets_no_profile() {
        let exe = Path::new("/nix/store/x-cantainer-1/bin/cant");
        let e = setup(&Host::real(), exe, Action::Install).expect_err("the store");
        assert!(e.contains("install the .deb"), "{e}");
    }

    #[test]
    fn a_failing_parser_leaves_nothing_behind() {
        let (_d, host, exe) = fake(&truth(false));
        let t = target(&exe, &host.etc).expect("target");
        let e = setup(&host, &exe, Action::Install).expect_err("parser fails");
        assert!(e.contains("-r") && e.contains("removed"), "{e}");
        assert!(!t.file.exists());
        // Removing still deletes the file, and says the unload failed.
        std::fs::write(&t.file, "x").expect("write");
        let said = setup(&host, &exe, Action::Remove).expect("remove");
        assert!(said.contains("-R") && said.contains("failed"), "{said}");
        assert!(!t.file.exists());
        let (_d, host, exe) = fake("/no/such/apparmor_parser");
        let e = setup(&host, &exe, Action::Install).expect_err("no parser");
        assert!(e.contains("can't run /no/such/apparmor_parser"), "{e}");
    }

    #[test]
    fn setup_refuses_what_it_shouldnt_do() {
        let (dir, host, exe) = fake(&truth(true));
        // Not root.
        let user = Host {
            root: false,
            ..host.clone()
        };
        let e = setup(&user, &exe, Action::Install).expect_err("user");
        assert!(
            e.contains(&format!("run `sudo {} setup apparmor`", exe.display())),
            "{e}"
        );
        let e = setup(&user, &exe, Action::Remove).expect_err("user");
        assert!(e.contains("setup apparmor --remove`"), "{e}");
        // AppArmor off, or older than 4.
        std::fs::write(&host.enabled, "N\n").expect("off");
        let e = setup(&host, &exe, Action::Install).expect_err("off");
        assert!(e.contains("AppArmor isn't enabled"), "{e}");
        std::fs::write(&host.enabled, "Y\n").expect("on");
        std::fs::remove_file(host.etc.join("abi/4.0")).expect("rm");
        let e = setup(&host, &exe, Action::Install).expect_err("old");
        assert!(e.contains("older than 4.0"), "{e}");
        assert_eq!(needed(&host), Err(e));
        std::fs::write(host.etc.join("abi/4.0"), "").expect("abi");
        assert_eq!(needed(&host), Ok(()));
        std::fs::remove_file(host.etc.join("abi/4.0")).expect("rm");
        // A binary its user can write (skipped as root, where everything belongs to root).
        let mine = dir.path().join("cant");
        std::fs::write(&mine, "").expect("write");
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata(&mine).expect("meta").uid() != 0 {
            let e = setup(&host, &mine, Action::Install).expect_err("writable");
            assert!(e.contains("won't give") && e.contains("not root"), "{e}");
        }
        // A bad path is refused before anything else.
        let e = setup(&host, Path::new("/opt/a b"), Action::Print).expect_err("bad");
        assert!(e.contains("can't name safely"), "{e}");
    }
}
