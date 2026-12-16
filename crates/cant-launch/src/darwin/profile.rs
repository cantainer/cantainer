//! The Seatbelt profile (SBPL) for a policy: what macOS's sandbox enforces for a cant, the
//! counterpart of the Landlock ruleset and seccomp filter on Linux.
//!
//! Deny by default, then allow each grant of the policy (the same object Landlock gets), the
//! metadata of the directories above them (a program resolving a path stats each one), a
//! fixed base every program needs, and the network as the policy says. Every path is passed
//! as a parameter (`(param "P0")`), never written into the text: libsandbox rejects long
//! string literals, and parameters keep the profile the same for every run of a cant, which
//! the compiled-profile cache (12.9) keys on.
//!
//! Paths must be canonical: Seatbelt matches the path after symlinks are resolved
//! (`/etc/hosts` is `/private/etc/hosts`). [`cant_policy::Grant`] paths already are.
//!
//! Pure: compiled and tested on every platform. Applying it is `darwin::sys` (macOS only).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use cant_policy::{Access, Policy};

/// Mach services every program may look up: the unified log, so `os_log` doesn't fail. Every
/// other service (LaunchServices, AppleEvents, the pasteboard, user lookups) is refused.
pub const BASE_SERVICES: &[&str] = &["com.apple.logd", "com.apple.diagnosticd"];

/// Mach services a cant with `network = true` may look up: certificate trust (macOS TLS asks
/// `trustd`), network configuration, and name resolution (`getaddrinfo` asks opendirectoryd's
/// libinfo service, which also answers user and group lookups, and listens for DNS changes).
pub const NETWORK_SERVICES: &[&str] = &[
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.notification_center",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.TrustEvaluationAgent",
    "com.apple.SystemConfiguration.configd",
    "com.apple.SystemConfiguration.DNSConfiguration",
    "com.apple.dnssd.service",
];

/// A file the program inherits as standard input, output or error, which Seatbelt checks by
/// path even though it's already open (`fstat` on stdout to a file is refused otherwise).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inherited {
    /// Its path (from `F_GETPATH`), canonical.
    pub path: PathBuf,
    /// Read, write, or both, as the descriptor was opened.
    pub access: Access,
    /// A terminal: also `ioctl` (window size, modes).
    pub tty: bool,
}

/// What the profile needs beyond the policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    /// The standard descriptors that are files or terminals (pipes and sockets need nothing).
    pub inherited: Vec<Inherited>,
}

/// A profile ready for `sandbox_init_with_parameters`: the text, and the value of each
/// `(param …)` it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub text: String,
    pub params: Vec<(String, String)>,
}

impl Profile {
    /// The text with each parameter written in, for `--explain`.
    pub fn expanded(&self) -> String {
        let mut text = self.text.clone();
        // Longest names first, so `P1` doesn't replace the start of `P10`.
        let mut params: Vec<&(String, String)> = self.params.iter().collect();
        params.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
        for (k, v) in params {
            text = text.replace(&format!("(param \"{k}\")"), &format!("{v:?}"));
        }
        text
    }
}

/// Collects paths as parameters, each path once.
struct Params {
    names: Vec<(String, String)>,
}

impl Params {
    fn of(&mut self, path: &Path) -> String {
        let value = path.to_string_lossy().into_owned();
        let name = match self.names.iter().find(|(_, v)| *v == value) {
            Some((name, _)) => name.clone(),
            None => {
                let name = format!("P{}", self.names.len());
                self.names.push((name.clone(), value));
                name
            }
        };
        format!("(param \"{name}\")")
    }
}

/// One `(allow OPERATION FILTER…)` per kind, its filters each on a line.
fn rule(out: &mut String, operation: &str, filters: &[String]) {
    if filters.is_empty() {
        return;
    }
    let _ = writeln!(out, "(allow {operation}");
    for f in filters {
        let _ = writeln!(out, "  {f}");
    }
    out.push_str(")\n");
}

/// The profile enforcing `policy`.
pub fn profile(policy: &Policy, extras: &Extras) -> Profile {
    let mut p = Params { names: Vec::new() };
    let mut out = String::from(
        "(version 1)\n\
         (deny default)\n\
         ; Processes and signals within this sandbox, as on Linux.\n\
         (allow process-fork)\n\
         (allow signal (target same-sandbox))\n\
         (allow sysctl-read)\n\
         ; Programs open / itself to resolve paths, and stat the top-level links into\n\
         ; /private (/etc, /var, /tmp): their targets are granted or not like any path.\n\
         (allow file-read-data (literal \"/\"))\n\
         (allow file-read-metadata (literal \"/\") (literal \"/etc\") (literal \"/var\") (literal \"/tmp\"))\n",
    );
    let services: Vec<String> = BASE_SERVICES
        .iter()
        .chain(if policy.network {
            NETWORK_SERVICES
        } else {
            &[]
        })
        .map(|s| format!("(global-name \"{s}\")"))
        .collect();
    rule(&mut out, "mach-lookup", &services);

    // Grants, by kind. `subpath` covers a file or a whole directory tree.
    let (mut read, mut write, mut exec) = (Vec::new(), Vec::new(), Vec::new());
    let mut above: BTreeSet<PathBuf> = BTreeSet::new();
    let mut ioctl = Vec::new();
    let mut stat: Vec<PathBuf> = Vec::new();
    let mut add = |path: &Path, access: Access, p: &mut Params| {
        let f = format!("(subpath {})", p.of(path));
        if access.read {
            read.push(f.clone());
        }
        if access.write {
            write.push(f.clone());
        }
        if access.exec {
            exec.push(f);
        }
        above.extend(path.ancestors().skip(1).map(Path::to_path_buf));
    };
    for g in &policy.grants {
        add(&g.path, g.access, &mut p);
    }
    for i in &extras.inherited {
        add(&i.path, i.access, &mut p);
        // `fstat` on the descriptor is checked by path, even for one opened write-only.
        stat.push(i.path.clone());
        if i.tty {
            ioctl.push(format!("(literal {})", p.of(&i.path)));
        }
    }
    // The controlling terminal and dtrace's helper device, if granted.
    for g in &policy.grants {
        if (g.path == Path::new("/dev/tty") || g.path == Path::new("/dev/dtracehelper"))
            && g.access.write
        {
            ioctl.push(format!("(literal {})", p.of(&g.path)));
        }
    }
    above.extend(stat);
    above.remove(Path::new("/"));
    let above: Vec<String> = above
        .iter()
        .map(|d| format!("(literal {})", p.of(d)))
        .collect();

    out.push_str("; The policy's grants.\n");
    rule(&mut out, "file-read*", &read);
    rule(&mut out, "file-write*", &write);
    rule(&mut out, "process-exec", &exec);
    rule(&mut out, "file-ioctl", &ioctl);
    out.push_str("; The directories above them: stat only, never list or read.\n");
    rule(&mut out, "file-read-metadata", &above);

    if policy.network {
        // Any host (an allow list is refused before this, until it's enforced on macOS).
        out.push_str("; network = true\n(allow network*)\n(allow system-socket)\n");
    } else if policy.unix_sockets {
        out.push_str(
            "; unix_sockets = true\n\
             (allow network-outbound (remote unix-socket))\n\
             (allow network-bind (local unix-socket))\n\
             (allow system-socket)\n",
        );
    }
    Profile {
        text: out,
        params: p.names,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_policy::{Grant, Origin};

    fn grant(path: &str, access: Access) -> Grant {
        Grant {
            path: PathBuf::from(path),
            access,
            origin: Origin::Manifest,
            create: false,
            dir: false,
        }
    }

    fn policy(grants: Vec<Grant>) -> Policy {
        Policy {
            grants,
            ..Policy::default()
        }
    }

    #[test]
    fn a_profile_denies_by_default_and_names_paths_only_as_parameters() {
        let pol = policy(vec![
            grant("/usr/bin/cat", Access::RX),
            grant("/Users/me/notes.txt", Access::R),
            grant("/Users/me/out", Access::RW),
        ]);
        let prof = profile(&pol, &Extras::default());
        assert!(prof.text.starts_with("(version 1)\n(deny default)\n"));
        assert!(!prof.text.contains("/Users"), "{}", prof.text);
        assert!(!prof.text.contains("/usr/bin"), "{}", prof.text);
        let value = |name: &str| {
            prof.params
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(value("P0"), Some("/usr/bin/cat"));
        assert_eq!(value("P1"), Some("/Users/me/notes.txt"));
        assert_eq!(value("P2"), Some("/Users/me/out"));
        let x = prof.expanded();
        assert!(x.contains("(allow file-read*\n  (subpath \"/usr/bin/cat\")\n  (subpath \"/Users/me/notes.txt\")\n  (subpath \"/Users/me/out\")\n)"), "{x}");
        assert!(
            x.contains("(allow file-write*\n  (subpath \"/Users/me/out\")\n)"),
            "{x}"
        );
        assert!(
            x.contains("(allow process-exec\n  (subpath \"/usr/bin/cat\")\n)"),
            "{x}"
        );
        // Ancestors: stat only, each once, never `/` (which is a literal of its own).
        assert!(x.contains("(allow file-read-metadata\n  (literal \"/Users\")\n  (literal \"/Users/me\")\n  (literal \"/usr\")\n  (literal \"/usr/bin\")\n)"), "{x}");
        assert!(!x.contains("network"), "{x}");
        assert!(x.contains("(global-name \"com.apple.logd\")"));
        assert!(!x.contains("trustd"));
    }

    #[test]
    fn each_path_is_one_parameter() {
        let pol = policy(vec![grant("/a", Access::R), grant("/a", Access::RW)]);
        let prof = profile(&pol, &Extras::default());
        assert_eq!(prof.params, [("P0".to_string(), "/a".to_string())]);
        // P1 and P10 expand to their own values.
        let many: Vec<Grant> = (0..12)
            .map(|i| grant(&format!("/d{i}"), Access::R))
            .collect();
        let x = profile(&policy(many), &Extras::default()).expanded();
        assert!(
            x.contains("\"/d1\")") && x.contains("\"/d10\")") && !x.contains("param"),
            "{x}"
        );
    }

    #[test]
    fn network_and_unix_sockets() {
        let mut pol = policy(vec![grant("/usr/bin/curl", Access::RX)]);
        assert!(!profile(&pol, &Extras::default()).text.contains("network"));
        pol.unix_sockets = true;
        let t = profile(&pol, &Extras::default()).text;
        assert!(
            t.contains("(allow network-outbound (remote unix-socket))"),
            "{t}"
        );
        assert!(!t.contains("(allow network*)"));
        pol.network = true;
        let t = profile(&pol, &Extras::default()).text;
        assert!(t.contains("(allow network*)\n(allow system-socket)"), "{t}");
        assert!(t.contains("(global-name \"com.apple.trustd\")"), "{t}");
    }

    #[test]
    fn inherited_files_and_terminals() {
        let pol = policy(vec![
            grant("/bin/cat", Access::RX),
            grant("/dev/tty", Access::RW),
            grant("/dev/null", Access::RW),
        ]);
        let extras = Extras {
            inherited: vec![
                Inherited {
                    path: PathBuf::from("/private/tmp/out.txt"),
                    access: Access {
                        read: false,
                        write: true,
                        exec: false,
                    },
                    tty: false,
                },
                Inherited {
                    path: PathBuf::from("/dev/ttys003"),
                    access: Access::RW,
                    tty: true,
                },
            ],
        };
        let x = profile(&pol, &extras).expanded();
        assert!(x.contains("(subpath \"/private/tmp/out.txt\")"), "{x}");
        assert!(
            x.contains("(literal \"/private/tmp\")"),
            "the file's directory, stat only: {x}"
        );
        assert!(
            x.contains("(literal \"/private/tmp/out.txt\")"),
            "fstat of a write-only file: {x}"
        );
        assert!(
            x.contains(
                "(allow file-ioctl\n  (literal \"/dev/ttys003\")\n  (literal \"/dev/tty\")\n)"
            ),
            "{x}"
        );
        // The output file may be written, not read.
        let read = x.split("(allow file-write*").next().expect("read part");
        assert!(!read.contains("out.txt"), "{x}");
    }
}
