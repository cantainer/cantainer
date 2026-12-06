//! Where a user's configuration, data and state live: the XDG base directories, resolved one
//! way for everything. `cant` reads its trust policy, catalog and approvals from `config`,
//! keeps its store in `data` and sessions in `state`; [`crate::Protected`] protects the same
//! directories, so what `cant` uses and what it protects can't drift apart.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The base directories for one user (each the parent of a `cantainer` directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Xdg {
    /// The home directory.
    pub home: PathBuf,
    /// `$XDG_CONFIG_HOME`, or `~/.config`.
    pub config: PathBuf,
    /// `$XDG_DATA_HOME`, or `~/.local/share`.
    pub data: PathBuf,
    /// `$XDG_STATE_HOME`, or `~/.local/state`.
    pub state: PathBuf,
}

impl Xdg {
    /// The directories from this process's environment.
    pub fn from_env(home: &Path) -> Self {
        Xdg::with(
            home,
            std::env::var_os("XDG_CONFIG_HOME"),
            std::env::var_os("XDG_DATA_HOME"),
            std::env::var_os("XDG_STATE_HOME"),
        )
    }

    /// The directories for these variable values. A value counts only when it is an absolute
    /// path (as the XDG specification says); otherwise the default under `home` applies.
    pub fn with(
        home: &Path,
        config: Option<OsString>,
        data: Option<OsString>,
        state: Option<OsString>,
    ) -> Self {
        let pick = |value: Option<OsString>, default: &str| match value {
            Some(v) if Path::new(&v).is_absolute() => PathBuf::from(v),
            _ => home.join(default),
        };
        Xdg {
            home: home.to_path_buf(),
            config: pick(config, ".config"),
            data: pick(data, ".local/share"),
            state: pick(state, ".local/state"),
        }
    }

    /// The defaults under `home`, whatever the environment says.
    pub fn defaults(home: &Path) -> Self {
        Xdg::with(home, None, None, None)
    }

    /// Where a home-relative path (`.config/gh`, `.local/share/keyrings`) lives under these
    /// variables, when they move it somewhere else: `$XDG_CONFIG_HOME/gh`. `None` when the
    /// path isn't under one of the three defaults, or the variable doesn't move it.
    pub fn relocated(&self, rel: &str) -> Option<PathBuf> {
        [
            (".config/", &self.config),
            (".local/share/", &self.data),
            (".local/state/", &self.state),
        ]
        .into_iter()
        .find_map(|(prefix, base)| {
            let rest = rel.strip_prefix(prefix)?;
            let moved = base.join(rest);
            (moved != self.home.join(rel)).then_some(moved)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_values_win_and_others_fall_back() {
        let home = Path::new("/h");
        let x = Xdg::with(
            home,
            Some("/c".into()),
            Some("relative/d".into()),
            Some("".into()),
        );
        assert_eq!(x.config, Path::new("/c"));
        assert_eq!(x.data, Path::new("/h/.local/share"));
        assert_eq!(x.state, Path::new("/h/.local/state"));
        assert_eq!(Xdg::defaults(home).config, Path::new("/h/.config"));
    }

    #[test]
    fn relocated_paths_follow_their_variable() {
        let x = Xdg::with(
            Path::new("/h"),
            Some("/c".into()),
            Some("/d".into()),
            Some("/s".into()),
        );
        assert_eq!(x.relocated(".config/gh"), Some(PathBuf::from("/c/gh")));
        assert_eq!(
            x.relocated(".local/share/cantainer"),
            Some(PathBuf::from("/d/cantainer"))
        );
        assert_eq!(
            x.relocated(".local/state/cantainer"),
            Some(PathBuf::from("/s/cantainer"))
        );
        assert_eq!(x.relocated(".ssh"), None);
        assert_eq!(x.relocated(".local/bin"), None);
        // Not moved: the same place as the default.
        assert_eq!(Xdg::defaults(Path::new("/h")).relocated(".config/gh"), None);
    }

    #[test]
    fn the_environment_is_read() {
        let x = Xdg::from_env(Path::new("/h"));
        match std::env::var_os("XDG_CONFIG_HOME") {
            Some(c) if Path::new(&c).is_absolute() => assert_eq!(x.config, PathBuf::from(c)),
            _ => assert_eq!(x.config, Path::new("/h/.config")),
        }
    }
}
