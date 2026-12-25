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

use cant_policy::{Access, Policy, Protected};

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

/// Mach services a cant with an allow list may look up: [`NETWORK_SERVICES`] without the DNS
/// ones (mDNSResponder and the DNS configuration), since names resolve at the proxy. libinfo
/// stays for user and group lookups (`getpwuid`), which programs such as git and ssh make;
/// it can resolve names too, a side channel the documentation names (maintainer, 2026-12-17).
pub const ALLOW_LIST_SERVICES: &[&str] = &[
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.notification_center",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.TrustEvaluationAgent",
    "com.apple.SystemConfiguration.configd",
];

/// The parameter naming the proxy's port, in an allow list's profile.
pub const PROXY_PORT_PARAM: &str = "PROXY_PORT";

/// The parameter naming a supervised run's member file (12.12): an empty file its supervisor
/// made, which only this run's sandbox allows reading, so the supervisor can tell its processes
/// (`sandbox_check`) from everyone else's, however they detached.
pub const MEMBER_PARAM: &str = "CANT_MEMBER";

/// The parameter holding `cant lint`'s tag, in a linted run's profile: every report of the
/// sandbox carries it, so lint reads this run's reports only (12.10).
pub const LINT_TAG_PARAM: &str = "CANT_LINT_TAG";

/// What `cant lint` adds to the refusal and to each grant: Seatbelt reports each use, tagged.
const LINT_DENY: &str = " (with message (param \"CANT_LINT_TAG\"))";
const LINT_ALLOW: &str = " (with report) (with message (param \"CANT_LINT_TAG\"))";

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
    /// The loopback port of the filtering proxy, for a cant with an allow list: its only way
    /// out. `None` shows the rule with `PORT` in its place (`--explain`); the launcher never
    /// applies an allow list's profile without a port.
    pub proxy_port: Option<u16>,
    /// The working directory (its real path) the cant may read itself, for `getcwd` (Plan's
    /// `cwd`): listing its names, never a file or a directory below.
    pub cwd: Option<PathBuf>,
    /// `cant lint`'s tag: refusals and the grants' uses are reported, carrying it (Plan's
    /// `lint_tag`). `None` for every other run, whose profile doesn't change.
    pub lint_tag: Option<String>,
    /// A supervised run's member path (Plan's `member`); `None` adds nothing.
    pub member: Option<PathBuf>,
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

/// One `(allow OPERATION FILTER…)` per kind, its filters each on a line; `report` is
/// [`LINT_ALLOW`] in a linted run, else empty.
fn rule(out: &mut String, operation: &str, report: &str, filters: &[String]) {
    if filters.is_empty() {
        return;
    }
    let _ = writeln!(out, "(allow {operation}{report}");
    for f in filters {
        let _ = writeln!(out, "  {f}");
    }
    out.push_str(")\n");
}

/// The working directory a cant may read itself on macOS (for `getcwd`): `cwd`, unless it is a
/// protected path a cant may not read, or inside one (`~/.ssh`, the keychains). A directory
/// that only contains one (the home directory) is readable: its names, not what's below.
pub fn readable_cwd(cwd: Option<PathBuf>, protected: &Protected) -> Option<PathBuf> {
    let cwd = cwd?;
    let secret = protected
        .paths
        .iter()
        .any(|p| !p.max.contains(Access::R) && cwd.starts_with(&p.path));
    (!secret).then_some(cwd)
}

/// The profile enforcing `policy`.
pub fn profile(policy: &Policy, extras: &Extras) -> Profile {
    let mut p = Params { names: Vec::new() };
    let (deny, report) = match extras.lint_tag {
        Some(_) => (LINT_DENY, LINT_ALLOW),
        None => ("", ""),
    };
    let mut out = format!("(version 1)\n(deny default{deny})\n");
    out.push_str(
        "\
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
        .chain(match (policy.network, policy.net_allow.is_some()) {
            (true, false) => NETWORK_SERVICES,
            (true, true) => ALLOW_LIST_SERVICES,
            (false, _) => &[],
        })
        .map(|s| format!("(global-name \"{s}\")"))
        .collect();
    rule(&mut out, "mach-lookup", "", &services);
    if extras.member.is_some() {
        let _ = writeln!(
            out,
            "; This run's processes, for its supervisor: an empty file of its own.\n\
             (allow file-read-data (literal (param \"{MEMBER_PARAM}\")))"
        );
    }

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
    if let Some(cwd) = &extras.cwd {
        // `literal`, not `subpath`: the directory itself, nothing in it.
        read.push(format!("(literal {})", p.of(cwd)));
        above.extend(cwd.ancestors().skip(1).map(Path::to_path_buf));
    }
    above.remove(Path::new("/"));
    let above: Vec<String> = above
        .iter()
        .map(|d| format!("(literal {})", p.of(d)))
        .collect();

    out.push_str("; The policy's grants.\n");
    rule(&mut out, "file-read*", report, &read);
    rule(&mut out, "file-write*", report, &write);
    rule(&mut out, "process-exec", report, &exec);
    rule(&mut out, "file-ioctl", "", &ioctl);
    out.push_str("; The directories above them: stat only, never list or read.\n");
    rule(&mut out, "file-read-metadata", "", &above);

    let mut params = p.names;
    if policy.network && policy.net_allow.is_some() {
        // Only the proxy, which allows the list's hosts; and with `--allow-loopback`, the
        // loopback ports of the hosts the user added (programs such as Go's never send
        // loopback to a proxy). The port is a parameter, so the text is the same every run.
        out.push_str(&format!(
            "; network: an allow list, through the filtering proxy only\n\
             (allow network-outbound{report} (remote ip (string-append \"localhost:\" (param \"{PROXY_PORT_PARAM}\"))))\n"
        ));
        if policy.net_loopback {
            for port in policy.loopback_ports() {
                out.push_str(&format!(
                    "(allow network-outbound{report} (remote ip \"localhost:{port}\"))\n"
                ));
            }
        }
        let _ = writeln!(out, "(allow system-socket{report})");
        params.push((
            PROXY_PORT_PARAM.to_string(),
            extras
                .proxy_port
                .map_or_else(|| "PORT".to_string(), |p| p.to_string()),
        ));
    } else if policy.network {
        let _ = writeln!(
            out,
            "; network = true\n(allow network*{report})\n(allow system-socket{report})"
        );
    } else if policy.unix_sockets {
        let _ = writeln!(
            out,
            "; unix_sockets = true\n\
             (allow network-outbound{report} (remote unix-socket))\n\
             (allow network-bind{report} (local unix-socket))\n\
             (allow system-socket{report})"
        );
    }
    if let Some(tag) = &extras.lint_tag {
        params.push((LINT_TAG_PARAM.to_string(), tag.clone()));
    }
    if let Some(member) = &extras.member {
        params.push((
            MEMBER_PARAM.to_string(),
            member.to_string_lossy().into_owned(),
        ));
    }
    Profile { text: out, params }
}

/// The profile of `cant lint`'s marker probe: everything allowed but reading `marker`, whose
/// refusal Seatbelt reports with `tag` (see `seatbelt_mark`).
pub fn marker(tag: &str, marker: &Path) -> Profile {
    Profile {
        text: format!(
            "(version 1)\n(allow default)\n(deny file-read-data (literal (param \"M\")){LINT_DENY})\n"
        ),
        params: vec![
            ("M".to_string(), marker.to_string_lossy().into_owned()),
            (LINT_TAG_PARAM.to_string(), tag.to_string()),
        ],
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
    fn an_allow_list_reaches_only_its_proxy() {
        use cant_manifest::net::{HostPort, UserHost};
        use cant_policy::UserHostGrant;
        let mut pol = policy(vec![grant("/usr/bin/curl", Access::RX)]);
        pol.network = true;
        pol.net_allow = Some(vec![HostPort::parse("api.example.com").expect("entry")]);
        let extras = Extras {
            proxy_port: Some(41001),
            ..Extras::default()
        };
        let prof = profile(&pol, &extras);
        // The port is a parameter: the text is the same for every run.
        assert_eq!(profile(&pol, &Extras::default()).text, prof.text);
        assert!(!prof.text.contains("41001"), "{}", prof.text);
        assert!(
            prof.params
                .contains(&(PROXY_PORT_PARAM.to_string(), "41001".to_string()))
        );
        let x = prof.expanded();
        assert!(
            x.contains(
                "(allow network-outbound (remote ip (string-append \"localhost:\" \"41001\")))\n(allow system-socket)\n"
            ),
            "{x}"
        );
        assert!(!x.contains("(allow network*)"), "{x}");
        // Certificate trust and user lookups, no DNS services: names resolve at the proxy.
        assert!(x.contains("(global-name \"com.apple.trustd\")"), "{x}");
        assert!(
            x.contains("(global-name \"com.apple.system.opendirectoryd.libinfo\")"),
            "{x}"
        );
        assert!(
            !x.contains("dnssd") && !x.contains("DNSConfiguration"),
            "{x}"
        );
        // Without a port (`--explain` before it runs): the rule, with PORT in its place.
        let shown = profile(&pol, &Extras::default()).expanded();
        assert!(shown.contains("\"localhost:\" \"PORT\""), "{shown}");

        // Loopback ports the user added are direct only with `--allow-loopback`.
        pol.net_user = vec![UserHostGrant {
            host: UserHost::parse("localhost:8080").expect("host"),
            from: "--allow-host".into(),
            direct: false,
        }];
        let without = profile(&pol, &extras).text;
        assert!(!without.contains("localhost:8080"), "{without}");
        pol.net_loopback = true;
        let with = profile(&pol, &extras).text;
        assert!(
            with.contains("(allow network-outbound (remote ip \"localhost:8080\"))\n"),
            "{with}"
        );
    }

    #[test]
    fn a_linted_run_reports_refusals_and_uses_with_its_tag() {
        let mut pol = policy(vec![
            grant("/usr/bin/curl", Access::RX),
            grant("/srv/out", Access::RW),
        ]);
        let lint = Extras {
            lint_tag: Some("t0a1".into()),
            ..Extras::default()
        };
        let plain = profile(&pol, &Extras::default());
        assert!(!plain.text.contains("with report") && !plain.text.contains("with message"));
        assert!(plain.params.iter().all(|(k, _)| k != LINT_TAG_PARAM));
        let prof = profile(&pol, &lint);
        // The tag is a parameter: the text is the same for every linted run (and cached).
        assert!(!prof.text.contains("t0a1"), "{}", prof.text);
        assert!(
            prof.params
                .contains(&(LINT_TAG_PARAM.to_string(), "t0a1".to_string()))
        );
        let t = &prof.text;
        assert!(
            t.starts_with("(version 1)\n(deny default (with message (param \"CANT_LINT_TAG\")))\n"),
            "{t}"
        );
        for op in ["file-read*", "file-write*", "process-exec"] {
            assert!(
                t.contains(&format!(
                    "(allow {op} (with report) (with message (param \"CANT_LINT_TAG\"))\n"
                )),
                "{op}: {t}"
            );
        }
        // Only the grants are reported; the fixed base and the directories above are not.
        assert!(t.contains("(allow file-read-metadata\n"), "{t}");
        assert!(t.contains("(allow mach-lookup\n"), "{t}");
        // Without the tag the rules are as ever.
        assert_eq!(
            prof.text.replace(LINT_ALLOW, "").replace(LINT_DENY, ""),
            plain.text
        );

        // The network's allow rules are reported too, in each mode.
        pol.unix_sockets = true;
        let t = profile(&pol, &lint).text;
        assert!(
            t.contains(&format!(
                "(allow network-outbound{LINT_ALLOW} (remote unix-socket))"
            )),
            "{t}"
        );
        assert!(
            t.contains(&format!("(allow system-socket{LINT_ALLOW})")),
            "{t}"
        );
        pol.network = true;
        let t = profile(&pol, &lint).text;
        assert!(t.contains(&format!("(allow network*{LINT_ALLOW})")), "{t}");
        pol.net_allow = Some(vec![
            cant_manifest::net::HostPort::parse("a.example").expect("entry"),
        ]);
        let t = profile(&pol, &lint).text;
        assert!(
            t.contains(&format!("(allow network-outbound{LINT_ALLOW} (remote ip")),
            "{t}"
        );
        assert_eq!(
            t.replace(LINT_ALLOW, "").replace(LINT_DENY, ""),
            profile(&pol, &Extras::default()).text
        );
    }

    #[test]
    fn a_supervised_run_allows_reading_its_member_path_only() {
        let pol = policy(vec![grant("/usr/bin/true", Access::RX)]);
        let plain = profile(&pol, &Extras::default());
        assert!(!plain.text.contains(MEMBER_PARAM));
        let with = profile(
            &pol,
            &Extras {
                member: Some(PathBuf::from("/private/var/empty/cant-member-0a1b")),
                ..Extras::default()
            },
        );
        assert!(
            with.expanded().contains(
                "(allow file-read-data (literal \"/private/var/empty/cant-member-0a1b\"))"
            ),
            "{}",
            with.expanded()
        );
        // The path is a parameter: the same text for every supervised run.
        assert!(!with.text.contains("0a1b"));
        let other = profile(
            &pol,
            &Extras {
                member: Some(PathBuf::from("/private/var/empty/cant-member-ffff")),
                ..Extras::default()
            },
        );
        assert_eq!(with.text, other.text);
    }

    #[test]
    fn the_marker_refuses_reading_one_file_with_the_tag() {
        let m = marker("t0a1", Path::new("/private/tmp/lint/start"));
        assert_eq!(
            m.expanded(),
            "(version 1)\n(allow default)\n(deny file-read-data (literal \"/private/tmp/lint/start\") (with message \"t0a1\"))\n"
        );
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
            proxy_port: None,
            cwd: None,
            lint_tag: None,
            member: None,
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

    #[test]
    fn the_working_directory_itself_is_readable() {
        let pol = policy(vec![grant("/opt/node/bin/node", Access::RX)]);
        let extras = Extras {
            cwd: Some(PathBuf::from("/Users/me/project")),
            ..Extras::default()
        };
        let x = profile(&pol, &extras).expanded();
        // The directory itself, read (getcwd, its names): a literal, never a subpath.
        let read = x
            .split("(allow file-read*\n")
            .nth(1)
            .and_then(|r| r.split("\n)\n").next())
            .expect("the read rule");
        assert!(read.contains("(literal \"/Users/me/project\")"), "{x}");
        assert!(!x.contains("(subpath \"/Users/me/project\")"), "{x}");
        assert!(!x.contains("(subpath \"/Users"), "{x}");
        // The directories above it: stat only.
        let meta = x
            .split("(allow file-read-metadata\n")
            .nth(1)
            .expect("the metadata rule");
        for dir in ["/Users", "/Users/me"] {
            assert!(meta.contains(&format!("(literal \"{dir}\")")), "{dir}: {x}");
        }
        // Without a working directory, none of it.
        let none = profile(&pol, &Extras::default()).expanded();
        assert!(!none.contains("/Users/me"), "{none}");
    }

    #[test]
    fn a_protected_working_directory_stays_unreadable() {
        let home = Path::new("/nonexistent-home");
        let protected = Protected::defaults(home);
        let at = |p: &str| readable_cwd(Some(home.join(p)), &protected);
        // Home contains protected paths: its names are readable, not what's below.
        assert_eq!(at(""), Some(home.to_path_buf()));
        assert_eq!(at("project"), Some(home.join("project")));
        // A secret, or inside one: no.
        assert_eq!(at(".ssh"), None);
        assert_eq!(at(".ssh/keys"), None);
        // Read-only protected paths may be read: listed too.
        assert_eq!(
            at(".config/cantainer"),
            Some(home.join(".config/cantainer"))
        );
        assert_eq!(readable_cwd(None, &protected), None);
    }
}
