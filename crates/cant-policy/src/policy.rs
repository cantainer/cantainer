//! The effective policy of a cant and attenuation (intersection) of policies.

use std::fmt;
use std::path::{Path, PathBuf};

use cant_manifest::EnvPattern;
use cant_manifest::net::{HostPort, UserHost};
use serde::{Deserialize, Serialize};

use crate::Access;

/// Why a grant exists. Shown by `--explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Declared in the manifest's `capabilities.fs`.
    Manifest,
    /// Declared in the manifest's `capabilities.exec`.
    ManifestExec,
    /// Powerbox: named by command-line argument number `index` (0-based, user args only).
    Argument {
        /// Position among the user's arguments.
        index: usize,
    },
    /// `--grant` on the `cant` command line.
    User,
    /// The cant's own executable.
    Executable,
    /// The ELF interpreter or a shared library of an executable.
    Library,
    /// Baseline runtime files every dynamically linked program needs.
    Runtime,
    /// The files of the can being run.
    Can,
    /// Needed by a cant this one may run (`capabilities.cants`), or by `cant` itself.
    Cant {
        /// The cant's name (`cant` for the launcher itself).
        name: String,
    },
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::Manifest => f.write_str("manifest"),
            Origin::ManifestExec => f.write_str("manifest exec"),
            Origin::Argument { index } => write!(f, "argument {}", index + 1),
            Origin::User => f.write_str("--grant"),
            Origin::Executable => f.write_str("executable"),
            Origin::Library => f.write_str("library"),
            Origin::Runtime => f.write_str("runtime"),
            Origin::Can => f.write_str("the can's files"),
            Origin::Cant { name } => write!(f, "cant {name}"),
        }
    }
}

/// Access to one file or directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// Canonical absolute path.
    pub path: PathBuf,
    /// Rights on `path` and, for directories, everything beneath it.
    pub access: Access,
    /// Why the grant exists.
    pub origin: Origin,
    /// The file does not exist yet; the launcher creates it (empty) before applying rules.
    /// Only set for writable command-line files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub create: bool,
    /// With `create`: the path is a directory (`fs.ensure_dirs`), created empty if missing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dir: bool,
}

/// A host the user named for an allow list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserHostGrant {
    pub host: UserHost,
    /// Where it came from, for `--explain`: `--allow-host`, `GRAFANA_URL`, `argument 1`.
    pub from: String,
    /// Named by a database URL or an `allow_env` `{ host, port }` item: its client connects
    /// directly, not through a proxy, so it needs a TCP endpoint (Linux only for now).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct: bool,
}

/// Everything a cant may do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Filesystem grants. Rights accumulate down the tree, as in Landlock.
    #[serde(default)]
    pub grants: Vec<Grant>,
    /// May open IP (non-Unix) sockets.
    #[serde(default)]
    pub network: bool,
    /// With `network`: the hosts it may reach, or `None` for any host (`network = true`).
    /// Until hosts are enforced (Phase 6.4), the launcher limits TCP connects to their ports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_allow: Option<Vec<HostPort>>,
    /// With `net_allow`: hosts the user named (`--allow-host`, a URL argument, an `allow_env`
    /// variable). Unlike the manifest's entries they may be IP addresses and private hosts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_user: Vec<UserHostGrant>,
    /// The user's hosts may also be loopback addresses (`--allow-loopback`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub net_loopback: bool,
    /// May open Unix domain sockets.
    #[serde(default)]
    pub unix_sockets: bool,
    /// May change permissions by path, to modes within `0775` (see `capabilities.chmod_by_path`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub chmod_by_path: bool,
    /// Environment variables that pass through.
    #[serde(default)]
    pub env: Vec<EnvPattern>,
}

impl Policy {
    /// The rights at `path`: the union of all grants on `path` or an ancestor.
    pub fn access_at(&self, path: &Path) -> Access {
        self.grants
            .iter()
            .filter(|g| path.starts_with(&g.path))
            .fold(Access::NONE, |acc, g| acc | g.access)
    }

    /// Whether `access` is allowed at `path`.
    pub fn permits(&self, path: &Path, access: Access) -> bool {
        self.access_at(path).contains(access)
    }

    /// Whether a connection to `name:port` is allowed (name canonical; see
    /// [`cant_manifest::net::canonical_name`]).
    pub fn allows_host(&self, name: &str, port: u16) -> bool {
        self.network
            && self.net_allow.as_ref().is_none_or(|list| {
                list.iter().any(|e| e.matches(name, port))
                    || self
                        .net_user
                        .iter()
                        .any(|u| u.host.matches_name(name, port))
            })
    }

    /// The TCP ports an allow list limits connects to (sorted, distinct), or `None` when any
    /// host and port is allowed.
    pub fn allowed_ports(&self) -> Option<Vec<u16>> {
        let mut ports: Vec<u16> = self.net_allow.as_ref()?.iter().map(|e| e.port).collect();
        ports.extend(self.net_user.iter().map(|u| u.host.port));
        ports.sort_unstable();
        ports.dedup();
        Some(ports)
    }

    /// Whether the user added a host that names loopback (`localhost`, `127.0.0.1`, `::1`):
    /// then loopback must reach the proxy, not stay direct (`NO_PROXY`).
    pub fn user_names_loopback(&self) -> bool {
        self.net_user.iter().any(|u| u.host.names_loopback())
    }

    /// The ports of the loopback hosts the user added (sorted, distinct). Inside the network
    /// namespace these are forwarded to this machine's loopback with `--allow-loopback`, and
    /// refused with a hint without it, for programs that never send loopback to a proxy (Go's
    /// `net/http`).
    pub fn loopback_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self
            .net_user
            .iter()
            .filter(|u| u.host.names_loopback())
            .map(|u| u.host.port)
            .collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    /// Whether an environment variable passes through.
    pub fn passes_env(&self, name: &str) -> bool {
        self.env.iter().any(|p| p.matches(name))
    }

    /// Adds a grant, merging with an existing grant on the same path.
    pub fn add(&mut self, grant: Grant) {
        if grant.access.is_empty() {
            return;
        }
        if let Some(existing) = self.grants.iter_mut().find(|g| g.path == grant.path) {
            existing.access = existing.access | grant.access;
            existing.create |= grant.create;
            existing.dir |= grant.dir;
        } else {
            self.grants.push(grant);
        }
    }

    /// Serializes for passing to a nested `cant` (see [`intersect`]).
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        // Paths that are not UTF-8 cannot be represented in TOML; dropping them only
        // makes the description narrower than reality, never wider.
        let mut clean = self.clone();
        clean.grants.retain(|g| g.path.to_str().is_some());
        toml::to_string(&clean)
    }

    /// Parses the output of [`Policy::to_toml`].
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

/// Attenuation: the policy a child gets when a cant holding `parent` launches a cant
/// declaring `child`. Rights only shrink: for every path and right,
/// `intersect(p, c).permits(x, a) == p.permits(x, a) && c.permits(x, a)`.
///
/// Enforcement does not depend on this function: Landlock domains and seccomp filters stack
/// across `exec`, so the kernel already applies the intersection. `cant` uses this to explain
/// the effective policy and to refuse early with a clear message.
pub fn intersect(parent: &Policy, child: &Policy) -> Policy {
    let net_allow = intersect_allow(parent.net_allow.as_deref(), child.net_allow.as_deref());
    // A nested cant stays in its parent's network namespace, behind the parent's proxy: the
    // hosts the user named for the parent still apply while the child has an allow list.
    let user = net_allow.is_some() && parent.net_allow.is_some();
    let mut out = Policy {
        grants: Vec::new(),
        network: parent.network && child.network,
        net_user: if user {
            parent.net_user.clone()
        } else {
            Vec::new()
        },
        net_loopback: user && parent.net_loopback,
        net_allow,
        unix_sockets: parent.unix_sockets && child.unix_sockets,
        chmod_by_path: parent.chmod_by_path && child.chmod_by_path,
        env: Vec::new(),
    };
    for c in &child.grants {
        for p in &parent.grants {
            let access = c.access & p.access;
            if access.is_empty() {
                continue;
            }
            // Of two comparable paths, the deeper one bounds the intersection.
            let path = if c.path.starts_with(&p.path) {
                &c.path
            } else if p.path.starts_with(&c.path) {
                &p.path
            } else {
                continue;
            };
            out.add(Grant {
                path: path.clone(),
                access,
                origin: c.origin.clone(),
                create: c.create && path == &c.path,
                dir: c.dir && path == &c.path,
            });
        }
    }
    for c in &child.env {
        for p in &parent.env {
            if let Some(both) = c.intersect(p)
                && !out.env.contains(&both)
            {
                out.env.push(both);
            }
        }
    }
    out
}

/// The entries both lists allow; `None` (any host) on one side gives the other.
fn intersect_allow(p: Option<&[HostPort]>, c: Option<&[HostPort]>) -> Option<Vec<HostPort>> {
    match (p, c) {
        (None, None) => None,
        (Some(x), None) | (None, Some(x)) => Some(x.to_vec()),
        (Some(p), Some(c)) => {
            let mut out: Vec<HostPort> = p
                .iter()
                .flat_map(|a| c.iter().filter_map(move |b| a.meet(b)))
                .collect();
            out.sort();
            out.dedup();
            Some(out)
        }
    }
}

/// The union for a cant that runs other cants (`cants = [...]`): any host if either side
/// may reach any host, else both lists. A side without network contributes nothing.
pub fn union_allow(a: &Policy, b: &Policy) -> Option<Vec<HostPort>> {
    match (a.network, b.network) {
        (false, _) => b.net_allow.clone(),
        (_, false) => a.net_allow.clone(),
        (true, true) => {
            let mut out = a.net_allow.clone()?;
            out.extend(b.net_allow.clone()?);
            out.sort();
            out.dedup();
            Some(out)
        }
    }
}

/// Child grants the parent does not fully allow (they will be denied by the kernel).
pub fn not_permitted_by<'a>(parent: &Policy, child: &'a Policy) -> Vec<&'a Grant> {
    child
        .grants
        .iter()
        .filter(|g| !parent.permits(&g.path, g.access))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn user_hosts_survive_nesting_and_serialization() {
        let list = |e: &[&str]| {
            Some(
                e.iter()
                    .map(|x| HostPort::parse(x).expect("entry"))
                    .collect(),
            )
        };
        let parent = Policy {
            network: true,
            net_allow: list(&["a.com"]),
            net_user: vec![UserHostGrant {
                host: UserHost::parse("10.0.0.5:6443").expect("host"),
                from: "DATABASE_URI".into(),
                direct: true,
            }],
            net_loopback: true,
            ..Policy::default()
        };
        let text = parent.to_toml().expect("toml");
        assert_eq!(Policy::from_toml(&text).expect("back"), parent, "{text}");
        let child = Policy {
            network: true,
            net_allow: list(&["a.com"]),
            ..Policy::default()
        };
        let both = intersect(&parent, &child);
        assert_eq!(both.net_user, parent.net_user);
        assert!(both.net_loopback);
        assert!(both.loopback_ports().is_empty(), "10.0.0.5 isn't loopback");
        let mut lo = both.clone();
        lo.net_user.push(UserHostGrant {
            host: UserHost::parse("localhost:3000").expect("host"),
            from: "GRAFANA_URL".into(),
            direct: false,
        });
        lo.net_user.push(UserHostGrant {
            host: UserHost::parse("127.0.0.1:3000").expect("host"),
            from: "--allow-host".into(),
            direct: false,
        });
        assert_eq!(lo.loopback_ports(), [3000]);
        assert!(lo.user_names_loopback());
        // A child that may reach any host is still behind the parent's proxy: the parent's
        // list and hosts apply. A parent without a list has no user hosts to hand down.
        let any = Policy {
            network: true,
            ..Policy::default()
        };
        let both = intersect(&parent, &any);
        assert_eq!(both.net_user, parent.net_user);
        assert!(intersect(&any, &child).net_user.is_empty());
        assert!(!intersect(&any, &child).net_loopback);
    }

    fn g(path: &str, access: Access) -> Grant {
        Grant {
            path: PathBuf::from(path),
            access,
            origin: Origin::Manifest,
            create: false,
            dir: false,
        }
    }

    fn pat(s: &str) -> EnvPattern {
        EnvPattern::parse(s).expect("valid pattern")
    }

    fn hp(s: &str) -> HostPort {
        HostPort::parse(s).expect("valid entry")
    }

    #[test]
    fn allow_lists_limit_hosts_and_ports() {
        let any = Policy {
            network: true,
            net_allow: None,
            ..Policy::default()
        };
        assert!(any.allows_host("anything.example", 1));
        assert_eq!(any.allowed_ports(), None);
        let list = Policy {
            network: true,
            net_allow: Some(vec![
                hp("api.github.com"),
                hp("*.example.com:8443"),
                hp("a.com:443"),
            ]),
            ..Policy::default()
        };
        assert!(list.allows_host("api.github.com", 443));
        assert!(!list.allows_host("api.github.com", 80));
        assert!(list.allows_host("x.example.com", 8443));
        assert!(!list.allows_host("example.com", 8443));
        assert_eq!(list.allowed_ports(), Some(vec![443, 8443]));
        let off = Policy {
            net_allow: list.net_allow.clone(),
            ..Policy::default()
        };
        assert!(!off.allows_host("api.github.com", 443), "no network at all");
        // Through TOML (CANT_POLICY) and back; an older parent's policy has no list.
        let again = Policy::from_toml(&list.to_toml().expect("toml")).expect("parse");
        assert_eq!(again, list);
        assert_eq!(
            Policy::from_toml("network = true").expect("old").net_allow,
            None
        );
    }

    #[test]
    fn rights_accumulate_down_the_tree() {
        let p = Policy {
            grants: vec![g("/a", Access::R), g("/a/b", Access::RW)],
            ..Policy::default()
        };
        assert!(p.permits(Path::new("/a/x"), Access::R));
        assert!(!p.permits(Path::new("/a/x"), Access::RW));
        assert!(p.permits(Path::new("/a/b/c"), Access::RW));
        assert!(
            !p.permits(Path::new("/ab"), Access::R),
            "component-wise prefix"
        );
        assert!(!p.permits(Path::new("/"), Access::R));
    }

    #[test]
    fn intersect_narrows_paths_and_rights() {
        let parent = Policy {
            net_user: Vec::new(),
            net_loopback: false,
            grants: vec![g("/home/u/proj", Access::RW), g("/usr", Access::RX)],
            network: true,
            net_allow: None,
            unix_sockets: false,
            chmod_by_path: true,
            env: vec![pat("LC_*"), pat("TERM")],
        };
        let child = Policy {
            net_user: Vec::new(),
            net_loopback: false,
            grants: vec![
                g("/home/u/proj/notes.txt", Access::RW),
                g("/home/u", Access::R),
                g("/usr/bin/vim", Access::RX),
                g("/etc", Access::R),
            ],
            network: false,
            net_allow: None,
            unix_sockets: true,
            chmod_by_path: true,
            env: vec![pat("LC_ALL"), pat("HOME"), pat("TERM")],
        };
        let eff = intersect(&parent, &child);
        let mut got: Vec<(String, String)> = eff
            .grants
            .iter()
            .map(|g| (g.path.display().to_string(), g.access.to_string()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("/home/u/proj".into(), "r".into()),
                ("/home/u/proj/notes.txt".into(), "rw".into()),
                ("/usr/bin/vim".into(), "rx".into()),
            ]
        );
        assert!(!eff.network);
        assert!(!eff.unix_sockets);
        assert_eq!(eff.env, vec![pat("LC_ALL"), pat("TERM")]);
        let denied: Vec<_> = not_permitted_by(&parent, &child)
            .iter()
            .map(|g| g.path.display().to_string())
            .collect();
        assert_eq!(denied, vec!["/home/u", "/etc"]);
    }

    #[test]
    fn intersect_with_empty_parent_is_empty() {
        let child = Policy {
            net_user: Vec::new(),
            net_loopback: false,
            grants: vec![g("/", Access::RW)],
            network: true,
            net_allow: None,
            unix_sockets: true,
            chmod_by_path: true,
            env: vec![pat("TERM")],
        };
        let eff = intersect(&Policy::default(), &child);
        assert_eq!(eff, Policy::default());
    }

    #[test]
    fn toml_roundtrip() {
        let p = Policy {
            net_user: Vec::new(),
            net_loopback: false,
            grants: vec![
                g("/a", Access::RX),
                Grant {
                    create: true,
                    origin: Origin::Argument { index: 2 },
                    ..g("/b", Access::RW)
                },
            ],
            network: true,
            net_allow: None,
            unix_sockets: false,
            chmod_by_path: true,
            env: vec![pat("LC_*")],
        };
        let text = p.to_toml().expect("serialize");
        assert_eq!(Policy::from_toml(&text).expect("parse"), p);
    }

    // Paths drawn from a tiny tree so that ancestors and siblings collide often.
    fn arb_path() -> impl Strategy<Value = PathBuf> {
        proptest::collection::vec(prop_oneof!["a", "b", "c"], 0..4).prop_map(|parts| {
            let mut p = PathBuf::from("/");
            for part in parts {
                p.push(part);
            }
            p
        })
    }

    fn arb_access() -> impl Strategy<Value = Access> {
        (any::<bool>(), any::<bool>(), any::<bool>()).prop_map(|(read, write, exec)| Access {
            read,
            write,
            exec,
        })
    }

    /// Allow-list entries over a small set of names, so that lists overlap.
    fn arb_entry() -> impl Strategy<Value = HostPort> {
        (
            prop::sample::select(vec![
                "a.com",
                "x.a.com",
                "y.x.a.com",
                "b.com",
                "*.a.com",
                "*.x.a.com",
                "*.b.com",
            ]),
            prop::sample::select(vec![443u16, 8443]),
        )
            .prop_map(|(h, p)| HostPort::parse(&format!("{h}:{p}")).expect("valid"))
    }

    fn arb_name() -> impl Strategy<Value = &'static str> {
        prop::sample::select(vec![
            "a.com",
            "x.a.com",
            "y.x.a.com",
            "z.y.x.a.com",
            "b.com",
            "c.b.com",
            "q.com",
        ])
    }

    fn arb_policy() -> impl Strategy<Value = Policy> {
        (
            proptest::collection::vec((arb_path(), arb_access()), 0..6),
            any::<bool>(),
            any::<bool>(),
            proptest::option::of(proptest::collection::vec(arb_entry(), 0..4)),
        )
            .prop_map(|(grants, network, unix_sockets, net_allow)| {
                let mut p = Policy {
                    network,
                    net_allow,
                    unix_sockets,
                    ..Policy::default()
                };
                for (path, access) in grants {
                    p.add(Grant {
                        path,
                        access,
                        origin: Origin::Manifest,
                        create: false,
                        dir: false,
                    });
                }
                p
            })
    }

    proptest! {
        #[test]
        fn intersection_is_exact(parent in arb_policy(), child in arb_policy(),
                                 x in arb_path(), a in arb_access()) {
            let eff = intersect(&parent, &child);
            prop_assert_eq!(
                eff.permits(&x, a),
                parent.permits(&x, a) && child.permits(&x, a)
            );
            prop_assert_eq!(eff.network, parent.network && child.network);
        }

        #[test]
        fn host_intersection_is_exact(parent in arb_policy(), child in arb_policy(),
                                      name in arb_name(), port in prop::sample::select(vec![443u16, 8443, 80])) {
            let eff = intersect(&parent, &child);
            prop_assert_eq!(
                eff.allows_host(name, port),
                parent.allows_host(name, port) && child.allows_host(name, port)
            );
        }

        #[test]
        fn host_union_is_exact(a in arb_policy(), b in arb_policy(),
                               name in arb_name(), port in prop::sample::select(vec![443u16, 8443, 80])) {
            let u = Policy {
                network: a.network || b.network,
                net_allow: union_allow(&a, &b),
                ..Policy::default()
            };
            prop_assert_eq!(u.allows_host(name, port), a.allows_host(name, port) || b.allows_host(name, port));
        }

        #[test]
        fn intersection_is_commutative_in_effect(p in arb_policy(), c in arb_policy(),
                                                 x in arb_path(), a in arb_access()) {
            prop_assert_eq!(intersect(&p, &c).permits(&x, a), intersect(&c, &p).permits(&x, a));
        }
    }
}
