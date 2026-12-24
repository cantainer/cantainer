//! Protected paths: credentials and persistence points that no grant may reach unless the
//! user names them explicitly with `--grant`.
//!
//! Landlock rules only *add* access; there is no "deny" rule. So a grant on a directory that
//! contains a protected path would expose it. `cant` therefore refuses such grants before
//! launch instead of trying to carve out exceptions.

use std::path::{Path, PathBuf};

use crate::Access;
use crate::dirs::Xdg;

/// Home-relative paths that may not be read or written.
pub const SECRET_HOME_PATHS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".config/git/credentials",
    ".config/gh",
    ".password-store",
    ".local/share/keyrings",
    ".pki",
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".npmrc",
    // Package managers' registry tokens (research PM-SCRIPTS-AS-CANS.md, G7). Bun reads
    // `.npmrc` and `.bunfig.toml` in $XDG_CONFIG_HOME too; pnpm 11 keeps its login in
    // auth.ini (from 11.25; config.yaml before).
    ".config/.npmrc",
    ".config/pnpm/auth.ini",
    ".config/pnpm/config.yaml",
    ".yarnrc.yml",
    ".bunfig.toml",
    ".config/.bunfig.toml",
    ".local/share/uv/credentials",
    ".config/pip/pip.conf",
    ".pip/pip.conf",
    ".config/composer/auth.json",
    ".composer/auth.json",
    ".pypirc",
    ".gem/credentials",
    ".bash_history",
    ".zsh_history",
];

/// Home-relative paths that may be read and executed but not written: they would let a cant
/// change its own (or another cant's) rights, or run code outside any sandbox later.
pub const READ_ONLY_HOME_PATHS: &[&str] = &[
    ".config/cantainer",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".config/fish",
    ".config/autostart",
    ".config/systemd",
    // Read by git, editors, shells and the session on every run: a write here is code
    // execution outside any sandbox later.
    ".gitconfig",
    ".config/git",
    ".local/bin",
    "bin",
    ".vimrc",
    ".config/nvim",
    ".cargo/config.toml",
    // uv's user settings (indexes, build settings) for every later run.
    ".config/uv/uv.toml",
    ".config/environment.d",
    // What watched cants changed: a cant that could write it could hide a change.
    ".local/state/cantainer",
    // The content-addressed store and installed cans: a cant that could write them could
    // change other cans' programs.
    ".local/share/cantainer",
];

/// Also secret on macOS: the login keychains, browsers' and Mail's data, Messages, the
/// privacy database that records which apps may use the camera, microphone or files, and
/// `cant`'s compiled-profile cache.
pub const MACOS_SECRET_HOME_PATHS: &[&str] = &[
    "Library/Keychains",
    "Library/Cookies",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari",
    "Library/Application Support/com.apple.TCC",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    // pnpm's and pip's user files on macOS (registry tokens, index URLs with passwords).
    "Library/Preferences/pnpm/auth.ini",
    "Library/Preferences/pnpm/config.yaml",
    "Library/Application Support/pip/pip.conf",
    // Compiled Seatbelt profiles (step 12.9): the paths other cants were run on.
    ".local/share/cantainer/profiles",
];

/// Also read-only on macOS: launch agents, which macOS runs at login (persistence outside any
/// sandbox).
pub const MACOS_READ_ONLY_HOME_PATHS: &[&str] = &["Library/LaunchAgents"];

/// The protected lists for this system: the common ones, plus macOS's on macOS.
fn lists() -> Vec<(&'static [&'static str], Access)> {
    #[cfg_attr(
        not(target_os = "macos"),
        expect(unused_mut, reason = "macOS adds lists")
    )]
    let mut lists = vec![
        (SECRET_HOME_PATHS, Access::NONE),
        (READ_ONLY_HOME_PATHS, Access::RX),
    ];
    #[cfg(target_os = "macos")]
    {
        lists.push((MACOS_SECRET_HOME_PATHS, Access::NONE));
        lists.push((MACOS_READ_ONLY_HOME_PATHS, Access::RX));
    }
    lists
}

/// One protected path and the most access any implicit grant may have there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedPath {
    /// Canonical path if it exists, otherwise the literal path.
    pub path: PathBuf,
    /// The most access allowed without an explicit `--grant`.
    pub max: Access,
}

/// The set of protected paths for one user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Protected {
    /// All protected paths.
    pub paths: Vec<ProtectedPath>,
}

/// How a grant collides with a protected path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collision {
    /// The grant is the protected path.
    Is,
    /// The grant is inside the protected path.
    Inside,
    /// The grant is a directory containing the protected path.
    Contains,
}

impl Protected {
    /// The built-in list for a home directory, at the default XDG locations.
    pub fn defaults(home: &Path) -> Self {
        Protected::new(&Xdg::defaults(home))
    }

    /// The built-in list for a user. A path under `~/.config`, `~/.local/share` or
    /// `~/.local/state` is protected there and also where `XDG_CONFIG_HOME`, `XDG_DATA_HOME`
    /// or `XDG_STATE_HOME` moves it (`$XDG_CONFIG_HOME/cantainer` holds the trust policy):
    /// tools differ in whether they honor the variables, so both places count.
    pub fn new(xdg: &Xdg) -> Self {
        let mut paths = Vec::new();
        for (list, max) in lists() {
            for rel in list {
                let places = std::iter::once(xdg.home.join(rel)).chain(xdg.relocated(rel));
                for literal in places {
                    // Protect both the literal location and, if it is a symlink, its target.
                    if let Ok(canonical) = std::fs::canonicalize(&literal)
                        && canonical != literal
                    {
                        paths.push(ProtectedPath {
                            path: canonical,
                            max,
                        });
                    }
                    paths.push(ProtectedPath { path: literal, max });
                }
            }
        }
        Protected { paths }
    }

    /// The first protected path that `access` on `path` would violate.
    pub fn check(&self, path: &Path, access: Access) -> Option<(&ProtectedPath, Collision)> {
        self.paths.iter().find_map(|p| {
            if p.max.contains(access) {
                return None;
            }
            let collision = if path == p.path {
                Collision::Is
            } else if path.starts_with(&p.path) {
                Collision::Inside
            } else if p.path.starts_with(path) {
                Collision::Contains
            } else {
                return None;
            };
            Some((p, collision))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn protected() -> Protected {
        Protected::defaults(Path::new("/nonexistent-home"))
    }

    #[test]
    fn secrets_are_unreadable() {
        let p = protected();
        let (hit, how) = p
            .check(Path::new("/nonexistent-home/.ssh/id_rsa"), Access::R)
            .expect("protected");
        assert_eq!(hit.path, Path::new("/nonexistent-home/.ssh"));
        assert_eq!(how, Collision::Inside);
        assert_eq!(
            p.check(Path::new("/nonexistent-home/.ssh"), Access::R)
                .map(|x| x.1),
            Some(Collision::Is)
        );
    }

    #[test]
    fn package_manager_tokens_are_secret_wherever_xdg_puts_them() {
        let p = protected();
        for rel in [
            ".config/pnpm/auth.ini",
            ".config/pnpm/config.yaml",
            ".yarnrc.yml",
            ".bunfig.toml",
            ".config/.bunfig.toml",
            ".config/.npmrc",
            ".local/share/uv/credentials/credentials.toml",
            ".config/pip/pip.conf",
            ".pip/pip.conf",
            ".config/composer/auth.json",
            ".composer/auth.json",
        ] {
            let path = Path::new("/nonexistent-home").join(rel);
            assert!(p.check(&path, Access::R).is_some(), "{rel}");
        }
        // A directory holding one can't be granted, even read-only.
        assert_eq!(
            p.check(Path::new("/nonexistent-home/.config"), Access::R)
                .map(|x| x.1),
            Some(Collision::Contains)
        );
        // uv's settings: readable, never writable.
        let uv = Path::new("/nonexistent-home/.config/uv/uv.toml");
        assert!(p.check(uv, Access::R).is_none());
        assert!(p.check(uv, Access::RW).is_some());
        // Moved by XDG_CONFIG_HOME and XDG_DATA_HOME: protected there too.
        let moved = Protected::new(&Xdg::with(
            Path::new("/h"),
            Some("/c".into()),
            Some("/d".into()),
            None,
        ));
        for path in [
            "/c/pnpm/auth.ini",
            "/c/.bunfig.toml",
            "/c/pip/pip.conf",
            "/c/composer/auth.json",
            "/d/uv/credentials/credentials.toml",
        ] {
            assert!(moved.check(Path::new(path), Access::R).is_some(), "{path}");
        }
        assert!(
            moved
                .check(Path::new("/c/uv/uv.toml"), Access::RW)
                .is_some()
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_adds_its_own_secrets_and_launch_agents() {
        let p = protected();
        let keychain = Path::new("/nonexistent-home/Library/Keychains/login.keychain-db");
        let agents = Path::new("/nonexistent-home/Library/LaunchAgents/x.plist");
        assert!(p.check(keychain, Access::R).is_some());
        let pnpm = Path::new("/nonexistent-home/Library/Preferences/pnpm/auth.ini");
        let pip = Path::new("/nonexistent-home/Library/Application Support/pip/pip.conf");
        assert!(p.check(pnpm, Access::R).is_some());
        assert!(p.check(pip, Access::R).is_some());
        assert!(p.check(agents, Access::R).is_none(), "readable");
        assert!(p.check(agents, Access::RW).is_some(), "not writable");
        let store = Path::new("/nonexistent-home/.local/share/cantainer/store/x");
        let profile = Path::new("/nonexistent-home/.local/share/cantainer/profiles/27C52/ab");
        assert!(p.check(store, Access::R).is_none(), "the store is readable");
        assert!(
            p.check(profile, Access::R).is_some(),
            "compiled profiles aren't"
        );
        let moved = Protected::new(&Xdg::with(
            Path::new("/nonexistent-home"),
            None,
            Some("/elsewhere".into()),
            None,
        ));
        let profile = Path::new("/elsewhere/cantainer/profiles/27C52/ab");
        assert!(
            moved.check(profile, Access::R).is_some(),
            "where XDG_DATA_HOME puts them"
        );
    }

    #[test]
    fn ancestors_of_secrets_are_refused() {
        let p = protected();
        let (_, how) = p
            .check(Path::new("/nonexistent-home"), Access::R)
            .expect("home contains .ssh");
        assert_eq!(how, Collision::Contains);
        assert!(p.check(Path::new("/"), Access::R).is_some());
    }

    #[test]
    fn config_is_read_only() {
        let p = protected();
        let cfg = Path::new("/nonexistent-home/.config/cantainer/cants/x.toml");
        assert!(p.check(cfg, Access::R).is_none());
        assert!(p.check(cfg, Access::RW).is_some());
        assert!(
            p.check(Path::new("/nonexistent-home/.bashrc"), Access::RW)
                .is_some()
        );
    }

    #[test]
    fn persistence_points_are_read_only() {
        let p = protected();
        for rel in [
            ".gitconfig",
            ".config/git/config",
            ".local/bin/tool",
            "bin/tool",
            ".vimrc",
            ".config/nvim/init.lua",
            ".cargo/config.toml",
            ".config/environment.d/10-x.conf",
        ] {
            let path = Path::new("/nonexistent-home").join(rel);
            assert!(p.check(&path, Access::R).is_none(), "{rel} readable");
            assert!(p.check(&path, Access::RW).is_some(), "{rel} not writable");
        }
    }

    #[test]
    fn git_credentials_stay_secret_under_read_only_git_config() {
        let p = protected();
        let path = Path::new("/nonexistent-home/.config/git/credentials");
        assert!(p.check(path, Access::R).is_some());
    }

    #[test]
    fn a_protected_path_that_is_a_symlink_is_protected_where_it_points_too() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path()).expect("canonical");
        let home = root.join("home");
        let keys = root.join("keys");
        std::fs::create_dir_all(&home).expect("mkdir");
        std::fs::create_dir_all(&keys).expect("mkdir");
        std::os::unix::fs::symlink(&keys, home.join(".ssh")).expect("symlink");
        let p = Protected::defaults(&home);
        for place in [home.join(".ssh/id_rsa"), keys.join("id_rsa")] {
            let (hit, _) = p.check(&place, Access::R).expect("protected");
            assert!(
                place.starts_with(&hit.path),
                "{place:?} under {:?}",
                hit.path
            );
        }
    }

    #[test]
    fn xdg_directories_are_protected_where_they_point() {
        let xdg = Xdg::with(
            Path::new("/nonexistent-home"),
            Some("/elsewhere/cfg".into()),
            Some("/elsewhere/data".into()),
            Some("/elsewhere/state".into()),
        );
        let p = Protected::new(&xdg);
        for (path, readable) in [
            ("/elsewhere/cfg/cantainer/policy.toml", true),
            ("/elsewhere/cfg/git/config", true),
            ("/elsewhere/cfg/gh/hosts.yml", false),
            ("/elsewhere/data/cantainer/refs/x", true),
            ("/elsewhere/data/keyrings/login.keyring", false),
            ("/elsewhere/state/cantainer/sessions/1", true),
        ] {
            let path = Path::new(path);
            assert!(p.check(path, Access::RW).is_some(), "{path:?} writable");
            assert_eq!(p.check(path, Access::R).is_none(), readable, "{path:?}");
        }
        // A grant on the directory holding them is refused too.
        assert_eq!(
            p.check(Path::new("/elsewhere"), Access::RW).map(|x| x.1),
            Some(Collision::Contains)
        );
        // The home locations stay protected.
        assert!(
            p.check(
                Path::new("/nonexistent-home/.config/cantainer/policy.toml"),
                Access::RW
            )
            .is_some()
        );
        assert!(p.check(Path::new("/elsewhere-not"), Access::RW).is_none());
    }

    #[test]
    fn relative_xdg_values_change_nothing() {
        let home = Path::new("/nonexistent-home");
        let xdg = Xdg::with(home, Some("cfg".into()), None, None);
        assert_eq!(Protected::new(&xdg), Protected::defaults(home));
    }

    #[test]
    fn unrelated_paths_are_fine() {
        let p = protected();
        for path in [
            "/nonexistent-home/proj/notes.txt",
            "/nonexistent-home/.sshx",
            "/usr/share",
            "/tmp/x",
        ] {
            assert!(p.check(Path::new(path), Access::RW).is_none(), "{path}");
        }
    }
}
