//! A cant with an allow list nested inside another (Phase 6.7, design/NETWORK-ALLOWLIST.md §7).
//!
//! The nested cant stays in its enclosing cant's network namespace, whose only way out is the
//! enclosing proxy, and the seccomp baseline keeps it from making a namespace of its own. To
//! narrow the list anyway, it runs a proxy of its own on a loopback port the enclosing cant
//! reserved ([`cant_launch::NEST_PORTS_ENV`]), chained through the enclosing proxy, and starts
//! `cant` again behind it. Landlock (ABI 4) then lets the program connect only to that port
//! (and the ports reserved deeper): the kernel stacks it on the enclosing cant's rules, so the
//! enclosing proxy's port is out of reach and the program gets at most both lists.
//!
//! Where that can't be done, [`decide`] says what applies instead, and the label says so.

use cant_policy::Policy;

/// Names the ports a nested cant's supervisor hands the `cant` it starts again: its own
/// proxy's, then those reserved deeper (the [`cant_launch::NEST_PORTS_ENV`] format).
pub const SERVED_ENV: &str = "CANT_NEST_SERVED";

/// What a nested cant's allow list gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nested {
    /// Not a nested cant with an allow list.
    No,
    /// Its list is the enclosing cant's (or wider): the enclosing proxy enforces it as it is.
    Same { upstream: u16, deeper: Vec<u16> },
    /// Narrowed: a proxy of its own on `own`, chained through `upstream`.
    Narrow {
        upstream: u16,
        own: u16,
        deeper: Vec<u16>,
    },
    /// Only the enclosing cant's list applies, for the reason given: it runs behind the
    /// enclosing proxy.
    Enclosing {
        upstream: u16,
        deeper: Vec<u16>,
        why: String,
    },
    /// No enclosing proxy to chain through (the enclosing cant's hosts aren't enforced, or it
    /// has no allow list): its list's ports only, as where hosts can't be enforced.
    PortsOnly { why: String },
}

/// What `effective` (a nested cant's policy, after attenuation by `parent`) gets, given the
/// enclosing cant's [`cant_launch::NEST_PORTS_ENV`] (`chain`) and whether the kernel has
/// Landlock's TCP rules (`tcp`, ABI 4).
pub fn decide(
    effective: &Policy,
    parent: Option<&Policy>,
    chain: Option<(u16, Vec<u16>)>,
    tcp: bool,
) -> Nested {
    let Some(parent) = parent else {
        return Nested::No;
    };
    if !effective.network || effective.net_allow.is_none() {
        return Nested::No;
    }
    let Some((upstream, deeper)) = chain else {
        return Nested::PortsOnly {
            why: "the enclosing cant has no filtering proxy to chain through".into(),
        };
    };
    if same_list(effective, parent) {
        return Nested::Same { upstream, deeper };
    }
    if !tcp {
        return Nested::Enclosing {
            upstream,
            deeper,
            why: "this kernel's Landlock has no TCP rules (ABI < 4) to keep it from the \
                  enclosing cant's proxy"
                .into(),
        };
    }
    match deeper.split_first() {
        Some((&own, rest)) => Nested::Narrow {
            upstream,
            own,
            deeper: rest.to_vec(),
        },
        None => Nested::Enclosing {
            upstream,
            deeper,
            why: format!(
                "cants nested more than {} deep keep the enclosing cant's list",
                crate::netjoin::NEST_DEPTH
            ),
        },
    }
}

/// Whether the nested cant's hosts are exactly the enclosing cant's (attenuation never widens
/// them, so this means its own list allows everything the enclosing one does).
fn same_list(effective: &Policy, parent: &Policy) -> bool {
    let sorted = |p: &Policy| {
        let mut l = p.net_allow.clone().unwrap_or_default();
        l.sort();
        l.dedup();
        l
    };
    parent.network
        && parent.net_allow.is_some()
        && sorted(effective) == sorted(parent)
        && effective.net_loopback == parent.net_loopback
        && effective.net_user.len() == parent.net_user.len()
}

/// The `--explain` lines for a nested cant with an allow list: `network:` and `host limits:`.
/// `None` for [`Nested::No`].
pub fn explain(
    nested: &Nested,
    effective: &Policy,
    parent: Option<&Policy>,
    abi: Option<i32>,
) -> Option<(String, String)> {
    let describe = crate::netinfo::describe;
    Some(match nested {
        Nested::No => return None,
        Nested::Same { .. } => (
            describe(effective, abi, true),
            "enforced by the enclosing cant's filtering proxy (the same list)".into(),
        ),
        Nested::Narrow { .. } => (
            describe(effective, abi, true),
            "enforced here (a filtering proxy of its own, chained through the enclosing cant's)"
                .into(),
        ),
        Nested::Enclosing { why, .. } => (
            format!(
                "{} (the enclosing cant's list)",
                describe(parent.unwrap_or(effective), abi, true)
            ),
            format!("its own list can't be enforced here ({why}); the enclosing cant's applies"),
        ),
        Nested::PortsOnly { why } => (
            describe(effective, abi, false),
            format!("not possible here ({why})"),
        ),
    })
}

/// The warning when a nested cant runs with less than its own list (`None` when it gets its
/// list), and `canx`'s refusal is built from it.
pub fn warning(cant: &str, nested: &Nested, effective: &Policy) -> Option<String> {
    match nested {
        Nested::No | Nested::Same { .. } | Nested::Narrow { .. } => None,
        Nested::Enclosing { why, .. } => Some(format!(
            "{cant}'s allow list can't be enforced here ({why}); it runs with the enclosing \
             cant's"
        )),
        Nested::PortsOnly { why } => {
            let ports: Vec<String> = effective
                .allowed_ports()
                .unwrap_or_default()
                .iter()
                .map(ToString::to_string)
                .collect();
            Some(format!(
                "hosts aren't enforced here ({why}); {cant} may reach any host on TCP port {}",
                if ports.is_empty() {
                    "none".to_string()
                } else {
                    ports.join(", ")
                }
            ))
        }
    }
}

/// `canx`'s refusal where [`warning`] would only warn: it doesn't quietly run a cant with
/// less than its own list.
pub fn refusal(warning: &str) -> String {
    format!(
        "{warning}; canx won't run it like that (to run it anyway: canx --allow-ports-only ...)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cant_manifest::net::HostPort;

    fn list(entries: &[&str]) -> Policy {
        Policy {
            network: true,
            net_allow: Some(
                entries
                    .iter()
                    .map(|e| HostPort::parse(e).expect("entry"))
                    .collect(),
            ),
            ..Policy::default()
        }
    }

    #[test]
    fn a_nested_list_is_narrowed_where_it_can_be() {
        let parent = list(&["a.com", "b.com"]);
        let child = list(&["a.com"]);
        let chain = || Some((4100, vec![4101, 4102]));
        assert_eq!(
            decide(&child, Some(&parent), chain(), true),
            Nested::Narrow {
                upstream: 4100,
                own: 4101,
                deeper: vec![4102]
            }
        );
        // The same list, in another order: the enclosing proxy is enough.
        assert_eq!(
            decide(&list(&["b.com", "a.com"]), Some(&parent), chain(), true),
            Nested::Same {
                upstream: 4100,
                deeper: vec![4101, 4102]
            }
        );
        // Landlock can't keep the program from the enclosing proxy's port.
        let Nested::Enclosing { why, upstream, .. } = decide(&child, Some(&parent), chain(), false)
        else {
            panic!("no TCP rules")
        };
        assert_eq!(upstream, 4100);
        assert!(why.contains("no TCP rules (ABI < 4)"), "{why}");
        // Every reserved port used by the levels above.
        let Nested::Enclosing { why, .. } =
            decide(&child, Some(&parent), Some((4100, Vec::new())), true)
        else {
            panic!("too deep")
        };
        assert!(why.contains("more than 8 deep"), "{why}");
        // No proxy to chain through.
        assert!(matches!(
            decide(&child, Some(&parent), None, true),
            Nested::PortsOnly { .. }
        ));
        // Not nested, or no list.
        assert_eq!(decide(&child, None, chain(), true), Nested::No);
        let any = Policy {
            network: true,
            ..Policy::default()
        };
        assert_eq!(decide(&any, Some(&parent), chain(), true), Nested::No);
        assert_eq!(
            decide(&Policy::default(), Some(&parent), chain(), true),
            Nested::No
        );
        // An unrestricted enclosing cant has no list to compare with: narrowed.
        assert!(matches!(
            decide(&child, Some(&any), chain(), true),
            Nested::Narrow { .. }
        ));
    }

    #[test]
    fn the_label_says_what_applies() {
        let parent = list(&["a.com", "b.com"]);
        let child = list(&["a.com"]);
        let (net, limits) = explain(
            &Nested::Narrow {
                upstream: 1,
                own: 2,
                deeper: Vec::new(),
            },
            &child,
            Some(&parent),
            Some(6),
        )
        .expect("lines");
        assert_eq!(net, "only a.com:443");
        assert!(
            limits.contains("chained through the enclosing cant's"),
            "{limits}"
        );
        let (net, limits) = explain(
            &Nested::Same {
                upstream: 1,
                deeper: Vec::new(),
            },
            &parent,
            Some(&parent),
            Some(6),
        )
        .expect("lines");
        assert_eq!(net, "only a.com:443, b.com:443");
        assert!(limits.contains("the same list"), "{limits}");
        let enclosing = Nested::Enclosing {
            upstream: 1,
            deeper: Vec::new(),
            why: "W".into(),
        };
        let (net, limits) = explain(&enclosing, &child, Some(&parent), Some(3)).expect("lines");
        assert_eq!(net, "only a.com:443, b.com:443 (the enclosing cant's list)");
        assert_eq!(
            limits,
            "its own list can't be enforced here (W); the enclosing cant's applies"
        );
        let ports = Nested::PortsOnly { why: "P".into() };
        let (net, limits) = explain(&ports, &child, Some(&parent), Some(6)).expect("lines");
        assert!(net.starts_with("TCP ports 443 only, to any host"), "{net}");
        assert_eq!(limits, "not possible here (P)");
        assert_eq!(explain(&Nested::No, &child, None, Some(6)), None);

        assert_eq!(
            warning("c", &enclosing, &child).as_deref(),
            Some("c's allow list can't be enforced here (W); it runs with the enclosing cant's")
        );
        assert_eq!(
            warning("c", &ports, &child).as_deref(),
            Some("hosts aren't enforced here (P); c may reach any host on TCP port 443")
        );
        assert_eq!(
            warning("c", &ports, &list(&[])).as_deref(),
            Some("hosts aren't enforced here (P); c may reach any host on TCP port none")
        );
        assert_eq!(warning("c", &Nested::No, &child), None);
        assert!(refusal("W").starts_with("W; canx won't run it like that"));
    }
}
