//! What `--explain`, `cant inspect` and `cant check` say about the network (Phase 6.2): what is
//! enforced, never more (spec §8, honest labels).

use cant_launch::netns::{self, Failure};
use cant_policy::Policy;

/// Runs `cant __probe-netns` (the namespace steps change the process that runs them, so they
/// run in a child). `None` when the probe itself couldn't run.
pub fn probe() -> Option<Result<(), Failure>> {
    let exe = std::env::current_exe().ok()?;
    let out = std::process::Command::new(exe)
        .arg("__probe-netns")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    netns::parse_report(&String::from_utf8_lossy(&out.stdout))
}

/// One line about host limits on this system, from a probe result.
pub fn host_limits(probe: Option<&Result<(), Failure>>, facts: &netns::Facts) -> String {
    match probe {
        Some(Ok(())) => "possible here (user + network namespaces work); cant doesn't enforce \
                         hosts yet"
            .into(),
        Some(Err(f)) => format!("not possible here: {f}; {}", netns::hint(f, facts)),
        None => "unknown (the namespace probe couldn't run)".into(),
    }
}

/// The `network:` value for a policy. `abi` is the kernel's Landlock ABI: an allow list's
/// ports are enforced from ABI 4.
pub fn describe(policy: &Policy, abi: Option<i32>) -> String {
    if !policy.network {
        return "denied".into();
    }
    let Some(list) = &policy.net_allow else {
        return "allowed, any host".into();
    };
    let entries: Vec<String> = list.iter().map(ToString::to_string).collect();
    let entries = if entries.is_empty() {
        "nothing in common with the enclosing cant's".to_string()
    } else {
        entries.join(", ")
    };
    let ports = policy.allowed_ports().unwrap_or_default();
    if abi.is_some_and(|a| a >= 4) {
        let ports = if ports.is_empty() {
            "no TCP port".to_string()
        } else {
            let p: Vec<String> = ports.iter().map(ToString::to_string).collect();
            format!("TCP ports {} only", p.join(", "))
        };
        format!("{ports}, to any host (allow list: {entries}; hosts aren't enforced yet)")
    } else {
        format!(
            "allowed, any host and port (allow list: {entries}; Landlock ABI {} can't limit \
             ports, and hosts aren't enforced yet)",
            abi.map_or("unknown".to_string(), |a| format!("{a} < 4"))
        )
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
    fn the_network_line_says_what_is_enforced() {
        assert_eq!(describe(&policy(false, None), Some(9)), "denied");
        assert_eq!(describe(&policy(true, None), Some(9)), "allowed, any host");
        let list = policy(
            true,
            Some(&["api.github.com", "*.example.com:8443", "a.com:443"]),
        );
        assert_eq!(
            describe(&list, Some(9)),
            "TCP ports 443, 8443 only, to any host (allow list: api.github.com:443, \
             *.example.com:8443, a.com:443; hosts aren't enforced yet)"
        );
        let d = describe(&list, Some(3));
        assert!(
            d.starts_with("allowed, any host and port") && d.contains("ABI 3 < 4"),
            "{d}"
        );
        assert!(describe(&list, None).contains("ABI unknown"));
        let none = policy(true, Some(&[]));
        assert_eq!(
            describe(&none, Some(9)),
            "no TCP port, to any host (allow list: nothing in common with the enclosing cant's; \
             hosts aren't enforced yet)"
        );
    }

    #[test]
    fn host_limits_name_the_failure() {
        use netns::{Facts, Failure, Step};
        assert!(host_limits(Some(&Ok(())), &Facts::default()).starts_with("possible here"));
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
