//! The rights a can asks for, in a canonical form a person approves (CANS.md §5).
//!
//! [`Rights::of`] reads them from the manifest and from nothing else: the files named on a
//! command line and `--grant` are the user's choice for one run, and `$CAN` paths are the can's
//! own files. Paths stay as written (`$CWD/src`, `~/.cache/x`), so an approval doesn't depend
//! on the directory a can runs in. [`Rights::added_to`] is what an update asks for beyond an
//! approval; [`Rights::lines`] says it in plain words.

use std::collections::BTreeSet;
use std::path::Path;

use cant_manifest::net::HostPort;
use cant_manifest::{Manifest, Network, PathSpec};
use serde::{Deserialize, Serialize};

/// Everything a can's manifest asks for. Sets are sorted, so equal rights serialize equally.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rights {
    /// Paths it may read (`fs.ro`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub read: BTreeSet<String>,
    /// Paths it may read and write (`fs.rw`, `fs.ensure_dirs`, `fs.ensure_files`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub write: BTreeSet<String>,
    /// Network access.
    #[serde(default, skip_serializing_if = "Net::is_none")]
    pub network: Net,
    /// May open Unix domain sockets.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unix_sockets: bool,
    /// May change file permissions by path.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub chmod_by_path: bool,
    /// Programs outside the can it may run (`capabilities.exec`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub exec: BTreeSet<String>,
    /// Cants it may run (`capabilities.cants`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub cants: BTreeSet<String>,
    /// Environment variables passed through (`[env] pass`; `LC_*` is a prefix).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub env: BTreeSet<String>,
}

/// Network access: none, the hosts of an allow list, or any host.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Net {
    /// No IP sockets.
    #[default]
    None,
    /// An allow list: `host:port` entries (canonical) and variables naming a host.
    Hosts {
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        hosts: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        from_env: BTreeSet<String>,
    },
    /// Any host.
    Any,
}

impl Net {
    fn is_none(&self) -> bool {
        *self == Net::None
    }
}

/// One line of a label: a right in plain words, and whether it deserves attention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    pub text: String,
    /// Any network, writes outside the current directory, shells, Unix sockets, permission
    /// changes, environment variables passed through.
    pub notable: bool,
}

impl std::fmt::Display for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mark = if self.notable { "!" } else { " " };
        write!(f, "{mark} {}", self.text)
    }
}

/// Programs that run whatever they're given: running one is running anything.
const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "busybox", "env",
];

impl Rights {
    /// The rights `m` asks for.
    pub fn of(m: &Manifest) -> Rights {
        let caps = &m.capabilities;
        let paths =
            |list: &[String]| -> BTreeSet<String> { list.iter().filter_map(|p| path(p)).collect() };
        let mut write = paths(&caps.fs.rw);
        write.extend(paths(&caps.fs.ensure_dirs));
        write.extend(paths(&caps.fs.ensure_files));
        let network = match &caps.network {
            Network::Off => Net::None,
            Network::On => Net::Any,
            Network::Allow { hosts, env } => Net::Hosts {
                hosts: hosts.iter().map(|h| host(h)).collect(),
                from_env: env.iter().map(ToString::to_string).collect(),
            },
        };
        Rights {
            read: paths(&caps.fs.ro),
            write,
            network,
            unix_sockets: caps.unix_sockets,
            chmod_by_path: caps.chmod_by_path,
            exec: paths(&caps.exec),
            cants: caps.cants.iter().cloned().collect(),
            env: m.env.pass.iter().cloned().collect(),
        }
    }

    /// What `self` asks for beyond `approved`: empty when `approved` covers it all. A path is
    /// covered by itself or a directory above it (with write access for a write), an allow list
    /// by a list holding its entries or by any host, a variable by itself or a prefix pattern.
    pub fn added_to(&self, approved: &Rights) -> Rights {
        let readable: Vec<&String> = approved.read.iter().chain(&approved.write).collect();
        let network = match (&self.network, &approved.network) {
            (_, Net::Any) | (Net::None, _) => Net::None,
            (Net::Any, _) => Net::Any,
            (Net::Hosts { hosts, from_env }, Net::None) => Net::Hosts {
                hosts: hosts.clone(),
                from_env: from_env.clone(),
            },
            (
                Net::Hosts { hosts, from_env },
                Net::Hosts {
                    hosts: ok_hosts,
                    from_env: ok_env,
                },
            ) => {
                let hosts: BTreeSet<String> = hosts
                    .iter()
                    .filter(|h| !ok_hosts.iter().any(|a| host_covers(a, h)))
                    .cloned()
                    .collect();
                let from_env: BTreeSet<String> = from_env.difference(ok_env).cloned().collect();
                if hosts.is_empty() && from_env.is_empty() {
                    Net::None
                } else {
                    Net::Hosts { hosts, from_env }
                }
            }
        };
        Rights {
            read: self
                .read
                .iter()
                .filter(|p| !readable.iter().any(|a| path_covers(a, p)))
                .cloned()
                .collect(),
            write: uncovered(&self.write, &approved.write, path_covers),
            network,
            unix_sockets: self.unix_sockets && !approved.unix_sockets,
            chmod_by_path: self.chmod_by_path && !approved.chmod_by_path,
            exec: uncovered(&self.exec, &approved.exec, path_covers),
            cants: self.cants.difference(&approved.cants).cloned().collect(),
            env: uncovered(&self.env, &approved.env, env_covers),
        }
    }

    /// Whether it asks for nothing at all.
    pub fn is_empty(&self) -> bool {
        *self == Rights::default()
    }

    /// The label: one line per right, in a fixed vocabulary. `no network` is said when there
    /// is none, so a full label always shows where the can stands on the network.
    pub fn lines(&self) -> Vec<Line> {
        let line = |text: String, notable: bool| Line { text, notable };
        let mut out = Vec::new();
        for p in &self.write {
            out.push(line(format!("read and write {p}"), !p.starts_with("$CWD")));
        }
        for p in &self.read {
            out.push(line(format!("read {p}"), false));
        }
        match &self.network {
            Net::None => out.push(line("no network".into(), false)),
            Net::Any => out.push(line("network: any host".into(), true)),
            Net::Hosts { hosts, from_env } => {
                for h in hosts {
                    out.push(line(format!("network: {h}"), false));
                }
                for v in from_env {
                    out.push(line(format!("network: the host in ${v}"), false));
                }
            }
        }
        if self.unix_sockets {
            out.push(line(
                "Unix sockets (local services such as D-Bus or Docker)".into(),
                true,
            ));
        }
        if self.chmod_by_path {
            out.push(line("change file permissions by path".into(), true));
        }
        for p in &self.exec {
            let name = Path::new(p).file_name().and_then(|n| n.to_str());
            let shell = name.is_some_and(|n| SHELLS.contains(&n));
            out.push(line(format!("run {p}"), shell));
        }
        for c in &self.cants {
            out.push(line(format!("run the cant {c}"), false));
        }
        for v in &self.env {
            out.push(line(format!("receive the variable {v}"), true));
        }
        out
    }

    /// The lines of [`Rights::added_to`]'s result: only what it asks for, without `no network`.
    pub fn added_lines(&self) -> Vec<Line> {
        self.lines()
            .into_iter()
            .filter(|l| l.text != "no network")
            .collect()
    }
}

/// A manifest path as written, normalized (no trailing `/`); `None` for the can's own files.
fn path(raw: &str) -> Option<String> {
    match PathSpec::parse(raw, true) {
        Ok(PathSpec::Can(_)) => None,
        _ => {
            let trimmed = raw.trim_end_matches('/');
            Some(if trimmed.is_empty() { raw } else { trimmed }.to_string())
        }
    }
}

/// An allow-list entry in canonical form (`api.github.com:443`), or as written if it doesn't
/// parse (a validated manifest has none).
fn host(raw: &str) -> String {
    HostPort::parse(raw).map_or_else(|_| raw.to_string(), |h| h.to_string())
}

fn uncovered(
    new: &BTreeSet<String>,
    approved: &BTreeSet<String>,
    covers: fn(&str, &str) -> bool,
) -> BTreeSet<String> {
    new.iter()
        .filter(|n| !approved.iter().any(|a| covers(a, n)))
        .cloned()
        .collect()
}

/// `approved` is `new` or a directory above it (`~/a` covers `~/a/b`, `$CWD` covers `$CWD/*`).
/// Bare program names only cover themselves.
fn path_covers(approved: &str, new: &str) -> bool {
    approved == new
        || ((approved.contains('/') || approved == "~" || approved == "$CWD")
            && Path::new(new).starts_with(approved))
}

/// `approved` is `new`, or a pattern (`*.github.com:443`) matching its host and port.
fn host_covers(approved: &str, new: &str) -> bool {
    if approved == new {
        return true;
    }
    match (HostPort::parse(approved), HostPort::parse(new)) {
        (Ok(a), Ok(n)) => {
            let name = n.host.to_string();
            !name.starts_with('*') && a.matches(&name, n.port)
        }
        _ => false,
    }
}

/// Whether a cant that passes `patterns` (its `[env] pass`: names, or prefixes as `LC_*`)
/// receives the variable `name`.
pub fn env_passes<'a>(patterns: impl IntoIterator<Item = &'a String>, name: &str) -> bool {
    patterns.into_iter().any(|p| env_covers(p, name))
}

/// `approved` is `new`, or a prefix pattern (`LC_*`) whose prefix starts `new`'s.
fn env_covers(approved: &str, new: &str) -> bool {
    match approved.strip_suffix('*') {
        Some(prefix) => new.starts_with(prefix),
        None => approved == new,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(caps: &str) -> Manifest {
        let text = format!(
            "manifest_version = 2\nname = \"t\"\nversion = \"1\"\n\
             [entrypoint]\npath = \"$CAN/bin/t\"\n{caps}"
        );
        toml::from_str(&text).expect("manifest")
    }

    #[test]
    fn rights_come_from_the_manifest() {
        let m = manifest(
            "[capabilities]\nnetwork = { allow = [\"api.github.com\"], allow_env = [\"URL\"] }\n\
             unix_sockets = true\nchmod_by_path = true\nexec = [\"/usr/bin/\", \"git\", \"$CAN/bin/x\"]\n\
             cants = [\"cat\"]\n\
             [capabilities.fs]\nro = [\"/etc/ssl/certs\", \"$CAN/share\"]\nrw = [\"$CWD\"]\n\
             ensure_dirs = [\"~/.local/share/t\"]\nensure_files = [\"$CWD/Cargo.lock\"]\n\
             [env]\npass = [\"TOKEN\", \"LC_*\"]\nset = { A = \"b\" }\n",
        );
        let r = Rights::of(&m);
        assert_eq!(r.read, BTreeSet::from(["/etc/ssl/certs".to_string()]));
        assert_eq!(
            r.write,
            BTreeSet::from([
                "$CWD".to_string(),
                "$CWD/Cargo.lock".into(),
                "~/.local/share/t".into()
            ])
        );
        assert_eq!(
            r.network,
            Net::Hosts {
                hosts: BTreeSet::from(["api.github.com:443".to_string()]),
                from_env: BTreeSet::from(["URL".to_string()]),
            }
        );
        assert!(r.unix_sockets && r.chmod_by_path);
        assert_eq!(
            r.exec,
            BTreeSet::from(["/usr/bin".to_string(), "git".into()])
        );
        assert_eq!(r.cants, BTreeSet::from(["cat".to_string()]));
        assert_eq!(r.env, BTreeSet::from(["LC_*".to_string(), "TOKEN".into()]));
        // The canonical form round-trips.
        let text = toml::to_string(&r).expect("toml");
        assert_eq!(toml::from_str::<Rights>(&text).expect("back"), r);
        let any = Rights::of(&manifest("[capabilities]\nnetwork = true\n"));
        assert_eq!(any.network, Net::Any);
        let text = toml::to_string(&any).expect("toml");
        assert_eq!(toml::from_str::<Rights>(&text).expect("back"), any);
        let none = Rights::of(&manifest(""));
        assert!(none.is_empty());
        assert_eq!(toml::to_string(&none).expect("toml"), "");
    }

    #[test]
    fn covered_rights_add_nothing() {
        let approved = Rights {
            read: BTreeSet::from(["/etc".to_string()]),
            write: BTreeSet::from(["$CWD".to_string(), "~".into()]),
            network: Net::Hosts {
                hosts: BTreeSet::from(["*.github.com:443".to_string(), "x.io:80".into()]),
                from_env: BTreeSet::from(["URL".to_string()]),
            },
            unix_sockets: true,
            chmod_by_path: true,
            exec: BTreeSet::from(["/usr/bin".to_string(), "git".into()]),
            cants: BTreeSet::from(["cat".to_string()]),
            env: BTreeSet::from(["LC_*".to_string(), "TOKEN".into()]),
        };
        let fewer = Rights {
            read: BTreeSet::from(["/etc/ssl".to_string(), "$CWD/src".into()]),
            write: BTreeSet::from(["$CWD/*".to_string(), "~/.cache/t".into()]),
            network: Net::Hosts {
                hosts: BTreeSet::from(["api.github.com:443".to_string(), "x.io:80".into()]),
                from_env: BTreeSet::new(),
            },
            unix_sockets: true,
            chmod_by_path: false,
            exec: BTreeSet::from(["/usr/bin/git".to_string(), "git".into()]),
            cants: BTreeSet::from(["cat".to_string()]),
            env: BTreeSet::from(["LC_ALL".to_string(), "TOKEN".into()]),
        };
        assert!(fewer.added_to(&approved).is_empty());
        assert!(approved.added_to(&approved).is_empty());
        let mut any = approved.clone();
        any.network = Net::Any;
        assert!(approved.added_to(&any).is_empty());
        assert!(Rights::default().added_to(&Rights::default()).is_empty());
    }

    #[test]
    fn more_rights_are_the_difference() {
        let approved = Rights {
            read: BTreeSet::from(["/etc/ssl".to_string()]),
            write: BTreeSet::from(["$CWD".to_string()]),
            network: Net::Hosts {
                hosts: BTreeSet::from(["a.io:443".to_string()]),
                from_env: BTreeSet::from(["URL".to_string()]),
            },
            exec: BTreeSet::from(["git".to_string()]),
            env: BTreeSet::from(["TOKEN".to_string()]),
            ..Rights::default()
        };
        let more = Rights {
            read: BTreeSet::from(["/etc".to_string(), "$CWD/x".into()]),
            write: BTreeSet::from(["$CWD".to_string(), "/etc/ssl".into(), "$CWDX".into()]),
            network: Net::Hosts {
                hosts: BTreeSet::from(["a.io:443".to_string(), "b.io:443".into()]),
                from_env: BTreeSet::from(["URL".to_string(), "OTHER".into()]),
            },
            unix_sockets: true,
            chmod_by_path: true,
            exec: BTreeSet::from(["git".to_string(), "gitk".into(), "/bin/sh".into()]),
            cants: BTreeSet::from(["cat".to_string()]),
            env: BTreeSet::from(["TOKEN".to_string(), "TOKEN2".into(), "LC_*".into()]),
        };
        let added = more.added_to(&approved);
        assert_eq!(
            added,
            Rights {
                read: BTreeSet::from(["/etc".to_string()]),
                write: BTreeSet::from(["/etc/ssl".to_string(), "$CWDX".into()]),
                network: Net::Hosts {
                    hosts: BTreeSet::from(["b.io:443".to_string()]),
                    from_env: BTreeSet::from(["OTHER".to_string()]),
                },
                unix_sockets: true,
                chmod_by_path: true,
                exec: BTreeSet::from(["gitk".to_string(), "/bin/sh".into()]),
                cants: BTreeSet::from(["cat".to_string()]),
                env: BTreeSet::from(["TOKEN2".to_string(), "LC_*".into()]),
            }
        );
        // Any host where a list was approved, a list where nothing was.
        let any = Rights {
            network: Net::Any,
            ..Rights::default()
        };
        assert_eq!(any.added_to(&approved).network, Net::Any);
        assert_eq!(more.added_to(&Rights::default()).network, more.network);
    }

    #[test]
    fn hosts_are_covered_by_patterns_only_for_names() {
        assert!(host_covers("*.github.com:443", "api.github.com:443"));
        assert!(!host_covers("*.github.com:443", "api.github.com:80"));
        assert!(!host_covers("*.github.com:443", "github.com:443"));
        assert!(!host_covers("*.github.com:443", "*.api.github.com:443"));
        assert!(!host_covers("not a host", "a.io:443"));
        assert!(host_covers("not a host", "not a host"));
        assert_eq!(host("not a host"), "not a host");
    }

    #[test]
    fn paths_cover_what_is_below_them() {
        assert!(path_covers("~", "~/.cache"));
        assert!(path_covers("$CWD", "$CWD/*"));
        assert!(!path_covers("$CWD/*", "$CWD"));
        assert!(!path_covers("$CWD", "$CWDX"));
        assert!(path_covers("/usr/bin", "/usr/bin/git"));
        assert!(!path_covers("git", "git/x"));
        assert!(path_covers("git", "git"));
        assert_eq!(path("/usr/"), Some("/usr".into()));
        assert_eq!(path("/"), Some("/".into()));
        assert_eq!(path("$CAN"), None);
    }

    #[test]
    fn labels_say_it_plainly_and_mark_what_matters() {
        let r = Rights {
            read: BTreeSet::from(["/etc/ssl/certs".to_string()]),
            write: BTreeSet::from(["$CWD".to_string(), "~/.cache/t".into()]),
            network: Net::Hosts {
                hosts: BTreeSet::from(["api.github.com:443".to_string()]),
                from_env: BTreeSet::from(["URL".to_string()]),
            },
            unix_sockets: true,
            chmod_by_path: true,
            exec: BTreeSet::from(["/bin/sh".to_string(), "git".into()]),
            cants: BTreeSet::from(["cat".to_string()]),
            env: BTreeSet::from(["TOKEN".to_string()]),
        };
        let text: Vec<String> = r.lines().iter().map(ToString::to_string).collect();
        assert_eq!(
            text,
            [
                "  read and write $CWD",
                "! read and write ~/.cache/t",
                "  read /etc/ssl/certs",
                "  network: api.github.com:443",
                "  network: the host in $URL",
                "! Unix sockets (local services such as D-Bus or Docker)",
                "! change file permissions by path",
                "! run /bin/sh",
                "  run git",
                "  run the cant cat",
                "! receive the variable TOKEN",
            ]
        );
        let none: Vec<String> = Rights::default()
            .lines()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(none, ["  no network"]);
        assert!(Rights::default().added_lines().is_empty());
        let any = Rights {
            network: Net::Any,
            ..Rights::default()
        };
        assert_eq!(any.added_lines()[0].to_string(), "! network: any host");
    }
}
