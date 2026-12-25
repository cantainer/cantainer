//! What `--explain`, `cant inspect` and `cant check` say about the network (Phase 6.2): what is
//! enforced, never more (spec §8, honest labels).

use cant_launch::netns::{self, Failure};
use cant_policy::Policy;

/// Runs `cant __probe-netns` (the namespace steps change the process that runs them, so they
/// run in a child). `None` when the probe itself couldn't run.
pub fn probe() -> Option<Result<(), Failure>> {
    run_probe("__probe-netns")
}

/// Runs `cant __probe-readonly`: can package trees be mounted read-only here (a user + mount
/// namespace)? `None` when the probe itself couldn't run.
pub fn probe_readonly() -> Option<Result<(), Failure>> {
    run_probe("__probe-readonly")
}

fn run_probe(command: &str) -> Option<Result<(), Failure>> {
    let exe = std::env::current_exe().ok()?;
    use std::os::unix::process::CommandExt as _;
    // argv[0] `cant`, whatever this binary's file is called (the PyPI wheel installs it as
    // `canx`): the internal commands are `cant`'s.
    let out = std::process::Command::new(exe)
        .arg0("cant")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    netns::parse_report(&String::from_utf8_lossy(&out.stdout))
}

/// One line about host limits on this system, from a probe result.
pub fn host_limits(probe: Option<&Result<(), Failure>>, facts: &netns::Facts) -> String {
    match probe {
        Some(Ok(())) => {
            "enforced here (a private network whose only way out is a filtering proxy)".into()
        }
        Some(Err(f)) => format!("not possible here: {f}; {}", netns::hint(f, facts)),
        None => "unknown (the namespace probe couldn't run)".into(),
    }
}

/// `cant check`'s line about read-only package trees, from a probe result.
pub fn readonly_line(probe: Option<&Result<(), Failure>>) -> String {
    match probe {
        Some(Ok(())) => {
            "node_modules and .venv are mounted read-only for cants that write the project".into()
        }
        Some(Err(f)) => format!(
            "not possible here ({f}): node_modules and .venv stay writable for cants that write \
             the project"
        ),
        None => "unknown (the probe couldn't run)".into(),
    }
}

/// The warning when an allowlisted cant runs where the namespace can't be made (maintainer's
/// choice, 2026-12-03: run with the list's ports only, and say so once).
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(dead_code, reason = "hosts are enforced on every Mac")
)]
pub fn not_enforced(
    cant: &str,
    policy: &Policy,
    probe: Option<&Result<(), Failure>>,
    facts: &netns::Facts,
) -> String {
    let why = match probe {
        Some(Err(f)) => format!("{f}; {}", netns::hint(f, facts)),
        _ => "the namespace probe couldn't run".to_string(),
    };
    let ports: Vec<String> = policy
        .allowed_ports()
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect();
    format!(
        "hosts aren't enforced here ({why}); {cant} may reach any host on TCP port {}",
        if ports.is_empty() {
            "none".to_string()
        } else {
            ports.join(", ")
        }
    )
}

/// `canx`'s refusal where [`not_enforced`] would only warn: it doesn't quietly trade the
/// host limits for port limits.
#[cfg_attr(
    all(target_os = "macos", not(test)),
    expect(dead_code, reason = "hosts are enforced on every Mac")
)]
pub fn refused_ports_only(why: &str) -> String {
    format!(
        "{why}; canx won't run it like that (to run it limited to those ports anyway: canx \
         --allow-ports-only ...)"
    )
}

/// The `network:` value for a policy. `abi` is the kernel's Landlock ABI: an allow list's
/// ports are enforced from ABI 4. `hosts`: whether this system enforces the list's hosts (the
/// namespace can be made).
pub fn describe(policy: &Policy, abi: Option<i32>, hosts: bool) -> String {
    if !policy.network {
        return "denied".into();
    }
    let Some(list) = &policy.net_allow else {
        return "allowed, any host".into();
    };
    let mut entries: Vec<String> = list.iter().map(ToString::to_string).collect();
    entries.extend(
        policy
            .net_user
            .iter()
            .map(|g| format!("{} ({})", g.host, g.from)),
    );
    let none = entries.is_empty();
    let mut entries = if none {
        "no host yet (add one with --allow-host)".to_string()
    } else {
        entries.join(", ")
    };
    if policy.net_loopback {
        entries.push_str("; loopback allowed for the hosts you added");
    }
    if policy.user_names_loopback() {
        entries.push_str(
            " (localhost goes through the proxy, so the cant's own loopback services aren't \
             reachable by that name)",
        );
    }
    if hosts {
        return if none {
            entries
        } else {
            format!("only {entries}")
        };
    }
    let ports = policy.allowed_ports().unwrap_or_default();
    if abi.is_some_and(|a| a >= 4) {
        let ports = if ports.is_empty() {
            "no TCP port".to_string()
        } else {
            let p: Vec<String> = ports.iter().map(ToString::to_string).collect();
            format!("TCP ports {} only", p.join(", "))
        };
        format!("{ports}, to any host (allow list: {entries}; hosts aren't enforced here)")
    } else {
        format!(
            "allowed, any host and port (allow list: {entries}; Landlock ABI {} can't limit \
             ports, and hosts aren't enforced here)",
            abi.map_or("unknown".to_string(), |a| format!("{a} < 4"))
        )
    }
}

/// The `--explain` line about TCP endpoints, where hosts are enforced (Linux) and the allow
/// list has a name one is made for; `None` otherwise.
pub fn endpoints_line(policy: &Policy) -> Option<String> {
    (cfg!(target_os = "linux") && has_names(policy)).then(|| {
        "each allowed name (not a wildcard or an IP address) also has an address of its own on \
         the cant's loopback, for programs that don't use the proxy (database drivers)"
            .to_string()
    })
}

/// Whether the allow list has a name a TCP endpoint is made for (not a wildcard, not
/// loopback, not an IP address; netjoin::endpoints).
fn has_names(policy: &Policy) -> bool {
    use cant_manifest::net::{HostPattern, UserTarget};
    let listed = policy
        .net_allow
        .iter()
        .flatten()
        .any(|e| matches!(e.host, HostPattern::Exact(_)));
    listed
        || policy
            .net_user
            .iter()
            .any(|g| matches!(g.host.host, UserTarget::Name(_)) && !g.host.names_loopback())
}

/// The `--explain` line about the user's own proxy, which the cant's proxy chains through;
/// `None` when there is none. Never shows a password.
pub fn upstream_line(
    up: Option<&cant_proxy::Upstream>,
    no_proxy: &cant_proxy::NoProxy,
    note: Option<&str>,
) -> Option<String> {
    match (up, note) {
        (Some(u), _) => Some(format!(
            "through your proxy {u}{}",
            if no_proxy.is_empty() {
                ""
            } else {
                " (hosts in NO_PROXY go direct)"
            }
        )),
        (None, Some(n)) => Some(format!("none ({n})")),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_manifest::net::HostPort;

    fn policy(network: bool, allow: Option<&[&str]>) -> Policy {
        Policy {
            network,
            net_allow: allow.map(|a| {
                a.iter()
                    .map(|e| HostPort::parse(e).expect("entry"))
                    .collect()
            }),
            ..Policy::default()
        }
    }

    #[test]
    fn check_says_whether_package_trees_are_protected() {
        assert!(readonly_line(Some(&Ok(()))).contains("mounted read-only"));
        let f = Failure {
            step: netns::Step::Mount,
            errno: 1,
        };
        assert!(
            readonly_line(Some(&Err(f)))
                .starts_with("not possible here (mounting a directory read-only: Operation not"),
            "{}",
            readonly_line(Some(&Err(f)))
        );
        assert!(readonly_line(None).starts_with("unknown"));
    }

    #[test]
    fn the_users_proxy_is_named_without_its_password() {
        let up = cant_proxy::Upstream::parse("socks5h://u:secret@s.corp").expect("up");
        let none = cant_proxy::NoProxy::default();
        assert_eq!(
            upstream_line(Some(&up), &none, None).as_deref(),
            Some("through your proxy socks5h://s.corp:1080")
        );
        let some = cant_proxy::NoProxy::parse(".corp");
        assert_eq!(
            upstream_line(Some(&up), &some, None).as_deref(),
            Some("through your proxy socks5h://s.corp:1080 (hosts in NO_PROXY go direct)")
        );
        assert_eq!(
            upstream_line(None, &none, Some("not chaining")).as_deref(),
            Some("none (not chaining)")
        );
        assert_eq!(upstream_line(None, &none, None), None);
    }

    #[test]
    fn hosts_the_user_added_are_listed_with_their_source() {
        let mut p = policy(true, Some(&["a.com"]));
        p.net_user = vec![cant_policy::UserHostGrant {
            host: cant_manifest::net::UserHost::parse("10.0.0.5:6443").expect("host"),
            from: "--allow-host".into(),
            direct: false,
        }];
        p.net_loopback = true;
        assert_eq!(
            describe(&p, Some(9), true),
            "only a.com:443, 10.0.0.5:6443 (--allow-host); loopback allowed for the hosts you added"
        );
        assert!(describe(&p, Some(9), false).starts_with("TCP ports 443, 6443 only"));
        assert_eq!(
            describe(&policy(true, Some(&[])), Some(9), true),
            "no host yet (add one with --allow-host)"
        );
        p.net_user = vec![cant_policy::UserHostGrant {
            host: cant_manifest::net::UserHost::parse("localhost:3000").expect("host"),
            from: "--allow-host".into(),
            direct: false,
        }];
        assert!(
            describe(&p, Some(9), true).ends_with(
                "(localhost goes through the proxy, so the cant's own loopback services aren't \
                 reachable by that name)"
            ),
            "{}",
            describe(&p, Some(9), true)
        );
    }

    #[test]
    fn the_network_line_says_what_is_enforced() {
        assert_eq!(describe(&policy(false, None), Some(9), true), "denied");
        assert_eq!(
            describe(&policy(true, None), Some(9), true),
            "allowed, any host"
        );
        let list = policy(
            true,
            Some(&["api.github.com", "*.example.com:8443", "a.com:443"]),
        );
        assert_eq!(
            describe(&list, Some(9), false),
            "TCP ports 443, 8443 only, to any host (allow list: api.github.com:443, \
             *.example.com:8443, a.com:443; hosts aren't enforced here)"
        );
        assert_eq!(
            describe(&list, Some(9), true),
            "only api.github.com:443, *.example.com:8443, a.com:443"
        );
        let d = describe(&list, Some(3), false);
        assert!(
            d.starts_with("allowed, any host and port") && d.contains("ABI 3 < 4"),
            "{d}"
        );
        assert!(describe(&list, None, false).contains("ABI unknown"));
        // TCP endpoints: for exact names (Linux), not wildcards, loopback or IP addresses.
        let shown = endpoints_line(&list).is_some();
        assert_eq!(shown, cfg!(target_os = "linux"));
        let mut odd = policy(true, Some(&["*.example.com"]));
        assert!(endpoints_line(&odd).is_none(), "a wildcard only");
        for h in ["localhost:3000", "10.0.0.5:5432", "db.example.com:5432"] {
            odd.net_user = vec![cant_policy::UserHostGrant {
                host: cant_manifest::net::UserHost::parse(h).expect("host"),
                from: "--allow-host".into(),
                direct: false,
            }];
            let want = cfg!(target_os = "linux") && h.starts_with("db.");
            assert_eq!(endpoints_line(&odd).is_some(), want, "{h}");
        }
        let none = policy(true, Some(&[]));
        assert_eq!(
            describe(&none, Some(9), false),
            "no TCP port, to any host (allow list: no host yet (add one with --allow-host); \
             hosts aren't enforced here)"
        );
    }

    #[test]
    fn the_warning_where_hosts_arent_enforced() {
        use netns::{Facts, Failure, Step};
        let list = policy(true, Some(&["a.com", "b.com:8443"]));
        let docker = Facts {
            in_container: true,
            ..Facts::default()
        };
        let f = Failure {
            step: Step::Unshare,
            errno: 1,
        };
        let w = not_enforced("gh", &list, Some(&Err(f)), &docker);
        assert!(
            w.starts_with("hosts aren't enforced here (unshare(CLONE_NEWUSER)"),
            "{w}"
        );
        assert!(w.contains("seccomp=cant-seccomp.json"), "{w}");
        assert!(
            w.ends_with("gh may reach any host on TCP port 443, 8443"),
            "{w}"
        );
        let w = not_enforced("gh", &policy(true, Some(&[])), None, &Facts::default());
        assert!(
            w.contains("probe couldn't run") && w.ends_with("TCP port none"),
            "{w}"
        );
    }

    #[test]
    fn canx_refuses_instead_of_warning() {
        assert_eq!(
            refused_ports_only(
                "hosts aren't enforced here (x); gh may reach any host on TCP port 443"
            ),
            "hosts aren't enforced here (x); gh may reach any host on TCP port 443; canx won't \
             run it like that (to run it limited to those ports anyway: canx --allow-ports-only \
             ...)"
        );
    }

    #[test]
    fn host_limits_name_the_failure() {
        use netns::{Facts, Failure, Step};
        assert!(host_limits(Some(&Ok(())), &Facts::default()).starts_with("enforced here"));
        let ubuntu = Facts {
            apparmor_restrict: Some(1),
            ..Facts::default()
        };
        let f = Failure {
            step: Step::Setgroups,
            errno: 13,
        };
        let t = host_limits(Some(&Err(f)), &ubuntu);
        assert!(
            t.starts_with("not possible here: writing /proc/self/setgroups")
                && t.contains("Ubuntu"),
            "{t}"
        );
        assert!(host_limits(None, &Facts::default()).starts_with("unknown"));
    }
}
