//! `cant lint`: run a cant under a tracer and compare what it did with what its label grants
//! (PLAN-MCP-CANS.md 7.4). Too tight shows as refusals, too loose as grants the run never used.
//!
//! The tracer ([`trace`], Linux on x86_64 and aarch64) records [`Event`]s, and so do Seatbelt's
//! own reports on macOS ([`seatbelt`], 12.10); everything else here is a pure function of those
//! events, the effective policy and the proxy's decisions, so it is tested without running
//! anything.

#![cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    expect(dead_code, reason = "the tracer runs on x86_64 and aarch64 only")
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod trace;

pub mod seatbelt;

/// What a traced syscall tried to do with a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Read,
    Write,
    /// Create, remove or rename an entry (Landlock's directory rights).
    Change,
    Exec,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Read => "read",
            Kind::Write => "write",
            Kind::Change => "create or remove",
            Kind::Exec => "run",
        }
    }
}

/// A socket family the run asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4 or IPv6 (and other non-Unix families `network` covers).
    Ip,
    Unix,
}

/// One traced syscall of the can (never of `cant`'s own setup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A path syscall: the path (absolute; canonical where it exists), what it tried, and the
    /// error number it failed with (0: it worked).
    Path {
        path: PathBuf,
        kind: Kind,
        errno: i32,
    },
    /// `socket(family, …)` (on macOS: a connection or bind), with its error number.
    Socket { family: Family, errno: i32 },
    /// macOS: a service looked up by name (`mach-lookup`), which no label can grant.
    #[cfg_attr(
        not(any(target_os = "macos", test)),
        expect(dead_code, reason = "Seatbelt reports these, on macOS only")
    )]
    Service { name: String, errno: i32 },
    /// macOS: any other operation Seatbelt checked, in its own words (`iokit-open`,
    /// `file-ioctl path:/dev/x …`).
    #[cfg_attr(
        not(any(target_os = "macos", test)),
        expect(dead_code, reason = "Seatbelt reports these, on macOS only")
    )]
    Other {
        operation: String,
        target: String,
        errno: i32,
    },
}

/// What a linted run gave: traced on Linux, reported by Seatbelt on macOS.
#[derive(Debug)]
pub struct Traced {
    /// The child's exit status, as a shell gives it (128 + signal when killed).
    pub status: i32,
    pub events: Vec<Event>,
}

/// A decision of the network proxy, as `cant` logs it for lint (one JSON line each).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostDecision {
    /// `host:port`.
    pub target: String,
    pub allowed: bool,
    /// Why it was refused.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Where a label grant comes from, for the unused list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum From {
    /// `capabilities.fs`.
    Fs,
    /// `capabilities.exec`.
    Exec,
    /// Needed by a cant it may run (`capabilities.cants`).
    Cant(String),
}

/// A file grant of the label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub path: PathBuf,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub from: From,
}

/// What the label grants, as far as lint judges it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Label {
    pub grants: Vec<Grant>,
    /// `network` is on.
    pub network: bool,
    /// The label's allow list (`host:port` patterns), if it has one.
    pub hosts: Option<Vec<cant_manifest::net::HostPort>>,
    pub unix_sockets: bool,
}

impl Label {
    /// The label's part of an effective policy: grants from the manifest (`fs`, `exec`) and
    /// from the cants it may run. The can's own files, libraries, runtime files and the user's
    /// own grants are not the label's. Neither is a symlink's own grant (macOS grants `/etc`
    /// beside `/private/etc/hosts`, so programs may read the link): uses are judged by the
    /// real path, whose grant is there too.
    pub fn of(policy: &cant_policy::Policy) -> Label {
        use cant_policy::Origin;
        let grants = policy
            .grants
            .iter()
            .filter(|g| !g.path.is_symlink())
            .filter_map(|g| {
                let from = match &g.origin {
                    Origin::Manifest => From::Fs,
                    Origin::ManifestExec => From::Exec,
                    Origin::Cant { name } if name != "cant" => From::Cant(name.clone()),
                    _ => return None,
                };
                Some(Grant {
                    path: g.path.clone(),
                    read: g.access.read,
                    write: g.access.write,
                    exec: g.access.exec,
                    from,
                })
            })
            .collect();
        Label {
            grants,
            network: policy.network,
            hosts: policy.net_allow.clone(),
            unix_sockets: policy.unix_sockets,
        }
    }
}

/// What lint found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Findings {
    /// Path, what was tried, how many times; refused by the sandbox, not by file permissions.
    pub refused: Vec<(PathBuf, Kind, u64)>,
    /// Socket families refused (the label has no `network` or `unix_sockets`).
    pub refused_sockets: Vec<(Family, u64)>,
    /// Hosts the proxy refused, with its reason.
    pub refused_hosts: Vec<(String, String)>,
    /// macOS services refused, how many times.
    pub refused_services: Vec<(String, u64)>,
    /// Other operations refused (operation, target), how many times.
    pub refused_other: Vec<(String, String, u64)>,
    /// Grants the run never used, each with what to say about it.
    pub unused: Vec<Unused>,
}

/// One grant the run didn't use (or used less than granted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unused {
    /// What it is: a path, `network`, `unix_sockets`, or `host:port`.
    pub what: String,
    /// `never used`, `granted rw, only read`.
    pub how: String,
}

/// Whether `errno` is a refusal by the sandbox: Landlock answers `EACCES`, seccomp `EPERM`.
fn refusal(errno: i32) -> bool {
    errno == libc::EACCES || errno == libc::EPERM
}

/// Compares the events with the label. `user_may(path, kind)` says whether the user could do it
/// outside the sandbox: a refusal the user would get too is the file's permissions, not cant.
pub fn findings(
    events: &[Event],
    label: &Label,
    hosts: &[HostDecision],
    user_may: &dyn Fn(&Path, Kind) -> bool,
) -> Findings {
    let mut refused: BTreeMap<(PathBuf, Kind), u64> = BTreeMap::new();
    let mut refused_sockets: BTreeMap<Family, u64> = BTreeMap::new();
    let mut refused_services: BTreeMap<String, u64> = BTreeMap::new();
    let mut refused_other: BTreeMap<(String, String), u64> = BTreeMap::new();
    // Per grant index: what it was used for.
    let mut used: BTreeMap<usize, BTreeSet<Kind>> = BTreeMap::new();
    let mut sockets: BTreeSet<Family> = BTreeSet::new();
    for e in events {
        match e {
            Event::Path { path, kind, errno } if refusal(*errno) => {
                if user_may(path, *kind) {
                    *refused.entry((path.clone(), *kind)).or_default() += 1;
                }
            }
            Event::Path {
                path,
                kind,
                errno: 0,
            } => {
                if let Some(i) = covering(&label.grants, path, *kind) {
                    used.entry(i).or_default().insert(*kind);
                }
            }
            Event::Path { .. } => {}
            Event::Socket { family, errno } if refusal(*errno) => {
                *refused_sockets.entry(*family).or_default() += 1;
            }
            Event::Socket { family, errno: 0 } => {
                sockets.insert(*family);
            }
            Event::Socket { .. } => {}
            Event::Service { name, errno } if refusal(*errno) => {
                *refused_services.entry(name.clone()).or_default() += 1;
            }
            Event::Other {
                operation,
                target,
                errno,
            } if refusal(*errno) => {
                *refused_other
                    .entry((operation.clone(), target.clone()))
                    .or_default() += 1;
            }
            Event::Service { .. } | Event::Other { .. } => {}
        }
    }

    let mut unused = Vec::new();
    // The cants it may run: one line each, for the cant as a whole (their paths are their own
    // labels' business). A cant ran if something it may run was run.
    let mut cants: BTreeMap<&str, bool> = BTreeMap::new();
    for (i, g) in label.grants.iter().enumerate() {
        if let From::Cant(name) = &g.from {
            *cants.entry(name).or_default() |=
                used.get(&i).is_some_and(|k| k.contains(&Kind::Exec));
            continue;
        }
        let what = g.path.display().to_string();
        match used.get(&i) {
            None => unused.push(Unused {
                what,
                how: "never used".into(),
            }),
            Some(kinds)
                if g.write && !kinds.contains(&Kind::Write) && !kinds.contains(&Kind::Change) =>
            {
                unused.push(Unused {
                    what,
                    how: "granted for writing, only read".into(),
                });
            }
            Some(_) => {}
        }
    }
    for (name, ran) in cants {
        if !ran {
            unused.push(Unused {
                what: format!("the cant {name}"),
                how: "may be run, never ran".into(),
            });
        }
    }
    if label.network {
        match &label.hosts {
            Some(list) => {
                for hp in list {
                    let reached = hosts.iter().any(|d| {
                        d.allowed
                            && split_target(&d.target)
                                .is_some_and(|(h, p)| hp.matches(&h.to_ascii_lowercase(), p))
                    });
                    if !reached {
                        unused.push(Unused {
                            what: hp.to_string(),
                            how: "in the allow list, never reached".into(),
                        });
                    }
                }
            }
            None if !sockets.contains(&Family::Ip) => unused.push(Unused {
                what: "network".into(),
                how: "granted, no network socket opened".into(),
            }),
            None => {}
        }
    }
    if label.unix_sockets && !sockets.contains(&Family::Unix) {
        unused.push(Unused {
            what: "unix_sockets".into(),
            how: "granted, no Unix socket opened".into(),
        });
    }

    let mut refused_hosts: Vec<(String, String)> = hosts
        .iter()
        .filter(|d| !d.allowed)
        .map(|d| (d.target.clone(), d.reason.clone()))
        .collect();
    refused_hosts.sort();
    refused_hosts.dedup();
    Findings {
        refused: refused.into_iter().map(|((p, k), n)| (p, k, n)).collect(),
        refused_sockets: refused_sockets.into_iter().collect(),
        refused_hosts,
        refused_services: refused_services.into_iter().collect(),
        refused_other: refused_other
            .into_iter()
            .map(|((o, t), n)| (o, t, n))
            .collect(),
        unused,
    }
}

/// The grant that allowed `kind` on `path`: the most specific one covering it that grants that
/// right (a file grant is its path; a directory's covers everything beneath it).
/// The label's own grants (`fs`, `exec`) come first: a cant it may run needing the same path
/// doesn't make the label's grant unused.
fn covering(grants: &[Grant], path: &Path, kind: Kind) -> Option<usize> {
    let best = |own: bool| {
        grants
            .iter()
            .enumerate()
            .filter(|(_, g)| matches!(g.from, From::Cant(_)) != own)
            .filter(|(_, g)| path.starts_with(&g.path))
            .filter(|(_, g)| match kind {
                Kind::Read => g.read,
                Kind::Write | Kind::Change => g.write,
                Kind::Exec => g.exec,
            })
            .max_by_key(|(_, g)| g.path.components().count())
            .map(|(i, _)| i)
    };
    best(true).or_else(|| best(false))
}

/// `host:port` (or `[v6]:port`) split; `None` without a port.
fn split_target(target: &str) -> Option<(String, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Some((host.to_string(), port.parse().ok()?))
}

impl Findings {
    /// The text `cant lint` prints, paths shown with `show`.
    pub fn text(&self, cant: &str, show: &dyn Fn(&Path) -> String) -> String {
        let mut out = String::new();
        let n = |c: u64| {
            if c == 1 {
                String::new()
            } else {
                format!(" ({c} times)")
            }
        };
        if self.refused.is_empty()
            && self.refused_sockets.is_empty()
            && self.refused_hosts.is_empty()
            && self.refused_services.is_empty()
            && self.refused_other.is_empty()
        {
            out.push_str(&format!("lint: {cant} was refused nothing\n"));
        } else {
            out.push_str(&format!(
                "lint: refused to {cant} (too tight, or rightly denied):\n"
            ));
            for (path, kind, count) in &self.refused {
                out.push_str(&format!("  {} {}{}\n", kind.word(), show(path), n(*count)));
            }
            for (family, count) in &self.refused_sockets {
                let what = match family {
                    Family::Ip => "a network socket (no `network`)",
                    Family::Unix => "a Unix socket (no `unix_sockets`)",
                };
                out.push_str(&format!("  open {what}{}\n", n(*count)));
            }
            for (target, reason) in &self.refused_hosts {
                out.push_str(&format!("  reach {target} ({reason})\n"));
            }
            for (other, target, count) in &self.refused_other {
                let target = if target.is_empty() {
                    String::new()
                } else {
                    format!(" {target}")
                };
                out.push_str(&format!("  {other}{target}{}\n", n(*count)));
            }
            if !self.refused_services.is_empty() {
                out.push_str(&format!(
                    "lint: macOS services {cant} asked for (labels can't grant these; `network = true` adds name resolution and certificate trust):\n"
                ));
                for (name, count) in &self.refused_services {
                    out.push_str(&format!("  {name}{}\n", n(*count)));
                }
            }
        }
        if self.unused.is_empty() {
            out.push_str(&format!("lint: {cant} used everything its label grants\n"));
        } else {
            out.push_str(&format!(
                "lint: granted to {cant} but not used in this run (one run is one path through the program; unused is not unneeded):\n"
            ));
            for u in &self.unused {
                let what = if u.what.starts_with('/') {
                    show(Path::new(&u.what))
                } else {
                    u.what.clone()
                };
                out.push_str(&format!("  {what}: {}\n", u.how));
            }
        }
        out
    }

    /// The findings as a SARIF 2.1.0 log: rules `refused-path`, `refused-socket`,
    /// `refused-host`, `refused-service`, `refused-other` (warnings) and `unused-grant` (notes).
    pub fn sarif(&self, version: &str) -> serde_json::Value {
        use serde_json::json;
        let result = |rule: &str, level: &str, text: String| json!({ "ruleId": rule, "level": level, "message": { "text": text } });
        let mut results = Vec::new();
        for (path, kind, count) in &self.refused {
            results.push(result(
                "refused-path",
                "warning",
                format!(
                    "refused to {} {} ({count} times)",
                    kind.word(),
                    path.display()
                ),
            ));
        }
        for (family, count) in &self.refused_sockets {
            let what = match family {
                Family::Ip => "a network socket",
                Family::Unix => "a Unix socket",
            };
            results.push(result(
                "refused-socket",
                "warning",
                format!("refused to open {what} ({count} times)"),
            ));
        }
        for (target, reason) in &self.refused_hosts {
            results.push(result(
                "refused-host",
                "warning",
                format!("refused to reach {target}: {reason}"),
            ));
        }
        for (name, count) in &self.refused_services {
            results.push(result(
                "refused-service",
                "warning",
                format!("refused to look up the macOS service {name} ({count} times)"),
            ));
        }
        for (other, target, count) in &self.refused_other {
            results.push(result(
                "refused-other",
                "warning",
                format!(
                    "refused {} ({count} times)",
                    [other.as_str(), target.as_str()].join(" ").trim()
                ),
            ));
        }
        for u in &self.unused {
            results.push(result(
                "unused-grant",
                "note",
                format!("{}: {}", u.what, u.how),
            ));
        }
        let rule = |id: &str, text: &str| json!({ "id": id, "shortDescription": { "text": text } });
        json!({
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{
                "tool": { "driver": {
                    "name": "cant lint",
                    "version": version,
                    "informationUri": "https://cantainer.github.io/cantainer/guides/lint-a-label/",
                    "rules": [
                        rule("refused-path", "The sandbox refused a file the program asked for"),
                        rule("refused-socket", "The sandbox refused a socket the program asked for"),
                        rule("refused-host", "The proxy refused a host outside the allow list"),
                        rule("refused-service", "macOS's sandbox refused a service the program looked up"),
                        rule("refused-other", "macOS's sandbox refused another operation"),
                        rule("unused-grant", "The label grants something this run never used"),
                    ],
                }},
                "results": results,
            }],
        })
    }
}

/// Whether the user could do `kind` on `path` outside the sandbox (access(2) with the user's own
/// rights; for creating or removing, write access to the directory).
pub fn user_may(path: &Path, kind: Kind) -> bool {
    use rustix::fs::{Access, access};
    let (target, mode) = match kind {
        Kind::Read => (path, Access::READ_OK),
        Kind::Write => (path, Access::WRITE_OK),
        Kind::Exec => (path, Access::EXEC_OK),
        Kind::Change => (path.parent().unwrap_or(path), Access::WRITE_OK),
    };
    match access(target, mode) {
        Ok(()) => true,
        // A file that isn't there yet: creating it is up to its directory.
        Err(rustix::io::Errno::NOENT) if kind == Kind::Write => {
            access(path.parent().unwrap_or(path), Access::WRITE_OK).is_ok()
        }
        Err(_) => false,
    }
}

/// Reads the proxy's decisions as `cant` logs them for lint; lines that don't parse are skipped.
pub fn read_hosts(text: &str) -> Vec<HostDecision> {
    text.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// The line logged for a proxy decision, or `None` for one lint doesn't need (a tunnel closing).
pub fn host_line(d: &cant_proxy::Decision) -> Option<String> {
    let decision = match d {
        cant_proxy::Decision::Allowed { target, .. }
        | cant_proxy::Decision::Endpoint { target, .. } => HostDecision {
            target: target.clone(),
            allowed: true,
            reason: String::new(),
        },
        cant_proxy::Decision::Refused { target, reason, .. } => HostDecision {
            target: if target.is_empty() {
                "(no target)".into()
            } else {
                target.clone()
            },
            allowed: false,
            reason: reason.clone(),
        },
        cant_proxy::Decision::Closed { .. } => return None,
    };
    serde_json::to_string(&decision).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(path: &str, read: bool, write: bool, exec: bool, from: From) -> Grant {
        Grant {
            path: path.into(),
            read,
            write,
            exec,
            from,
        }
    }

    fn path(p: &str, kind: Kind, errno: i32) -> Event {
        Event::Path {
            path: p.into(),
            kind,
            errno,
        }
    }

    fn anyone(_: &Path, _: Kind) -> bool {
        true
    }

    fn hp(s: &str) -> cant_manifest::net::HostPort {
        cant_manifest::net::HostPort::parse(s).expect("host:port")
    }

    #[test]
    fn macos_services_and_other_operations_refused_are_counted() {
        let svc = |name: &str, errno| Event::Service {
            name: name.into(),
            errno,
        };
        let other = |op: &str, target: &str, errno| Event::Other {
            operation: op.into(),
            target: target.into(),
            errno,
        };
        let eperm = libc::EPERM;
        let events = [
            svc("com.apple.pasteboard.1", eperm),
            svc("com.apple.pasteboard.1", eperm),
            svc("com.apple.trustd", 0),
            other("system-info", "net.link.addr", eperm),
            other("iokit-open", "", eperm),
            other("file-ioctl", "path:/dev/ttys001", 0),
        ];
        let f = findings(&events, &Label::default(), &[], &anyone);
        assert_eq!(
            f.refused_services,
            [("com.apple.pasteboard.1".to_string(), 2)]
        );
        assert_eq!(
            f.refused_other,
            [
                ("iokit-open".to_string(), String::new(), 1),
                ("system-info".to_string(), "net.link.addr".to_string(), 1),
            ]
        );
        assert!(f.refused.is_empty() && f.unused.is_empty());
    }

    #[test]
    fn refusals_are_grouped_and_permissions_are_not_refusals() {
        let events = [
            path("/etc/ssl/openssl.cnf", Kind::Read, libc::EACCES),
            path("/etc/ssl/openssl.cnf", Kind::Read, libc::EACCES),
            path("/etc/shadow", Kind::Read, libc::EACCES),
            path("/etc/missing", Kind::Read, libc::ENOENT),
            path("/usr/bin/x", Kind::Exec, libc::EPERM),
        ];
        let user = |p: &Path, _: Kind| p != Path::new("/etc/shadow");
        let f = findings(&events, &Label::default(), &[], &user);
        assert_eq!(
            f.refused,
            vec![
                ("/etc/ssl/openssl.cnf".into(), Kind::Read, 2),
                ("/usr/bin/x".into(), Kind::Exec, 1)
            ]
        );
        assert!(f.unused.is_empty());
    }

    #[test]
    fn grants_used_unused_and_only_read() {
        let label = Label {
            grants: vec![
                grant("/data", true, true, false, From::Fs),
                grant("/data/cache", true, true, false, From::Fs),
                grant("/conf", true, false, false, From::Fs),
                grant("/usr/bin/git", true, false, true, From::Exec),
                grant("/opt/tool", true, false, false, From::Cant("tool".into())),
                grant(
                    "/opt/tool/more",
                    true,
                    false,
                    false,
                    From::Cant("tool".into()),
                ),
                grant("/logs", true, true, false, From::Fs),
                // The cant `other` needs a deeper path of /logs, and ran.
                grant("/logs/other", true, true, false, From::Cant("other".into())),
                grant(
                    "/usr/bin/other",
                    true,
                    false,
                    true,
                    From::Cant("other".into()),
                ),
            ],
            ..Label::default()
        };
        let events = [
            // Read in /data, written in /data/cache: the deeper grant is the one used.
            path("/data/a", Kind::Read, 0),
            path("/data/cache/b", Kind::Write, 0),
            path("/usr/bin/git", Kind::Exec, 0),
            path("/logs/other/new", Kind::Change, 0),
            path("/usr/bin/other", Kind::Exec, 0),
            // Failing for another reason uses nothing.
            path("/conf/x", Kind::Read, libc::ENOENT),
        ];
        let f = findings(&events, &label, &[], &anyone);
        let unused: Vec<(String, String)> = f.unused.into_iter().map(|u| (u.what, u.how)).collect();
        assert_eq!(
            unused,
            vec![
                ("/data".into(), "granted for writing, only read".into()),
                ("/conf".into(), "never used".into()),
                ("the cant tool".into(), "may be run, never ran".into()),
            ]
        );
    }

    #[test]
    fn network_sockets_and_hosts() {
        let any = Label {
            network: true,
            unix_sockets: true,
            ..Label::default()
        };
        let f = findings(&[], &any, &[], &anyone);
        let what: Vec<&str> = f.unused.iter().map(|u| u.what.as_str()).collect();
        assert_eq!(what, ["network", "unix_sockets"]);
        let opened = [
            Event::Socket {
                family: Family::Ip,
                errno: 0,
            },
            Event::Socket {
                family: Family::Unix,
                errno: 0,
            },
        ];
        assert!(findings(&opened, &any, &[], &anyone).unused.is_empty());

        let refused = [
            Event::Socket {
                family: Family::Ip,
                errno: libc::EPERM,
            },
            // Failing for another reason is neither a refusal nor a use.
            Event::Socket {
                family: Family::Unix,
                errno: libc::EAFNOSUPPORT,
            },
        ];
        let f = findings(&refused, &Label::default(), &[], &anyone);
        assert_eq!(f.refused_sockets, vec![(Family::Ip, 1)]);

        let listed = Label {
            network: true,
            hosts: Some(vec![
                hp("example.com:443"),
                hp("*.github.com:443"),
                hp("unused.org:80"),
            ]),
            ..Label::default()
        };
        let hosts = read_hosts(
            &[
                host_line(&cant_proxy::Decision::Allowed {
                    target: "Example.com:443".into(),
                    via: "ip=1.2.3.4".into(),
                    ms: 1,
                }),
                host_line(&cant_proxy::Decision::Allowed {
                    target: "api.github.com:443".into(),
                    via: "ip=1.2.3.5".into(),
                    ms: 1,
                }),
                host_line(&cant_proxy::Decision::Refused {
                    status: 403,
                    target: "www.iana.org:443".into(),
                    reason: "not in the allow list".into(),
                    ms: 1,
                }),
                host_line(&cant_proxy::Decision::Refused {
                    status: 400,
                    target: String::new(),
                    reason: "bad request".into(),
                    ms: 1,
                }),
            ]
            .into_iter()
            .flatten()
            .chain(["not json".to_string()])
            .collect::<Vec<_>>()
            .join("\n"),
        );
        assert_eq!(
            host_line(&cant_proxy::Decision::Closed {
                target: "x:1".into(),
                up: 0,
                down: 0,
                ms: 0
            }),
            None
        );
        let f = findings(&[], &listed, &hosts, &anyone);
        assert_eq!(
            f.refused_hosts,
            vec![
                ("(no target)".into(), "bad request".into()),
                ("www.iana.org:443".into(), "not in the allow list".into())
            ]
        );
        let what: Vec<&str> = f.unused.iter().map(|u| u.what.as_str()).collect();
        assert_eq!(what, ["unused.org:80"]);
        assert_eq!(split_target("[::1]:8080"), Some(("::1".into(), 8080)));
        assert_eq!(split_target("nohost"), None);
    }

    #[test]
    fn label_of_a_policy_keeps_the_labels_grants() {
        use cant_policy::{Access, Origin, Policy};
        // A symlink's own grant (macOS's `/etc`) isn't judged: its real path's grant is.
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("etc");
        std::os::unix::fs::symlink("/", &link).expect("symlink");
        let g = |p: &str, origin: Origin| cant_policy::Grant {
            path: p.into(),
            access: Access::R,
            origin,
            create: false,
            dir: false,
        };
        let policy = Policy {
            grants: vec![
                g("/m", Origin::Manifest),
                g("/e", Origin::ManifestExec),
                g(
                    "/c",
                    Origin::Cant {
                        name: "tool".into(),
                    },
                ),
                g(
                    "/cant",
                    Origin::Cant {
                        name: "cant".into(),
                    },
                ),
                g("/lib", Origin::Library),
                g("/u", Origin::User),
                g(&link.to_string_lossy(), Origin::Manifest),
            ],
            network: true,
            unix_sockets: true,
            ..Policy::default()
        };
        let label = Label::of(&policy);
        let paths: Vec<&Path> = label.grants.iter().map(|g| g.path.as_path()).collect();
        assert_eq!(paths, [Path::new("/m"), Path::new("/e"), Path::new("/c")]);
        assert_eq!(label.grants[2].from, From::Cant("tool".into()));
        assert!(label.network && label.unix_sockets && label.hosts.is_none());
    }

    #[test]
    fn text_and_sarif() {
        let f = Findings {
            refused: vec![("/home/u/.ssh/id".into(), Kind::Read, 2)],
            refused_sockets: vec![(Family::Ip, 1), (Family::Unix, 3)],
            refused_hosts: vec![("x.org:443".into(), "not in the allow list".into())],
            refused_services: vec![("com.apple.pasteboard.1".into(), 2)],
            refused_other: vec![
                ("iokit-open".into(), String::new(), 1),
                ("system-info".into(), "net.link.addr".into(), 4),
            ],
            unused: vec![
                Unused {
                    what: "/home/u/data".into(),
                    how: "never used".into(),
                },
                Unused {
                    what: "network".into(),
                    how: "granted, no network socket opened".into(),
                },
            ],
        };
        let show = |p: &Path| p.display().to_string().replace("/home/u", "~");
        let text = f.text("demo", &show);
        assert!(text.contains("refused to demo"), "{text}");
        assert!(text.contains("  read ~/.ssh/id (2 times)\n"), "{text}");
        assert!(
            text.contains("  open a network socket (no `network`)\n"),
            "{text}"
        );
        assert!(
            text.contains("  open a Unix socket (no `unix_sockets`) (3 times)\n"),
            "{text}"
        );
        assert!(
            text.contains("  reach x.org:443 (not in the allow list)\n"),
            "{text}"
        );
        assert!(text.contains("  ~/data: never used\n"), "{text}");
        assert!(
            text.contains("  iokit-open\n  system-info net.link.addr (4 times)\n"),
            "{text}"
        );
        assert!(
            text.contains("lint: macOS services demo asked for (labels can't grant these; `network = true` adds name resolution and certificate trust):\n  com.apple.pasteboard.1 (2 times)\n"),
            "{text}"
        );
        assert!(
            text.contains("  network: granted, no network socket opened\n"),
            "{text}"
        );

        let sarif = serde_json::to_vec(&f.sarif("0.0.43")).expect("json");
        let summary = crate::scan::check_sarif(&sarif).expect("SARIF");
        assert_eq!(summary.results, 9);
        assert_eq!(summary.levels.get("warning"), Some(&7));
        let texts = serde_json::to_string(&f.sarif("0.0.43")).expect("json");
        assert!(texts.contains("refused iokit-open (1 times)"), "{texts}");
        assert!(
            texts.contains("refused system-info net.link.addr (4 times)"),
            "{texts}"
        );
        assert!(
            texts.contains("the macOS service com.apple.pasteboard.1 (2 times)"),
            "{texts}"
        );
        assert_eq!(summary.levels.get("note"), Some(&2));
        assert_eq!(summary.tools, ["cant lint 0.0.43"]);

        // Services alone still count as refusals.
        let only = Findings {
            refused_services: vec![("com.apple.x".into(), 1)],
            ..Findings::default()
        };
        assert!(!only.text("demo", &show).contains("refused nothing"));
        let clean = Findings::default().text("demo", &show);
        assert_eq!(
            clean,
            "lint: demo was refused nothing\nlint: demo used everything its label grants\n"
        );
    }

    #[test]
    fn what_the_user_may_do() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("f");
        std::fs::write(&file, "x").expect("write");
        assert!(user_may(&file, Kind::Read));
        assert!(user_may(&file, Kind::Write));
        assert!(!user_may(&file, Kind::Exec));
        assert!(user_may(&dir.path().join("new"), Kind::Change));
        assert!(user_may(&dir.path().join("new"), Kind::Write));
        assert!(!user_may(Path::new("/no/such/dir/x"), Kind::Write));
        assert!(!user_may(Path::new("/no/such/file"), Kind::Read));
    }

    #[test]
    fn kind_words() {
        let words: Vec<&str> = [Kind::Read, Kind::Write, Kind::Change, Kind::Exec]
            .into_iter()
            .map(Kind::word)
            .collect();
        assert_eq!(words, ["read", "write", "create or remove", "run"]);
    }
}
