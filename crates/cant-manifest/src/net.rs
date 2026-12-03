//! Network allow lists: `capabilities.network = { allow = ["api.github.com:443"] }`.
//!
//! One canonicaliser for manifests and, later, for the proxy's `CONNECT` requests
//! (docs/NETWORK-ALLOWLIST.md §6): name parsing is where egress proxies have had their bugs
//! (smokescreen's trailing-dot, case and bracket CVEs), so anything unusual is refused rather
//! than normalised.
//!
//! An entry is `host` or `host:port` (a bare host means port 443). The host is a DNS name in
//! lowercase ASCII (`a-z`, `0-9`, `-`, `.`; Punycode for international names), or `*.name` for
//! any subdomain of `name` (not `name` itself). IP addresses are refused: an allow list names
//! hosts.

use std::fmt;

/// The port a bare host means.
pub const DEFAULT_PORT: u16 = 443;

/// A host in an allow list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostPattern {
    /// Exactly this name.
    Exact(String),
    /// Any name below this one (`*.example.com` is `Suffix("example.com")`); not the name itself.
    Suffix(String),
}

/// One allow-list entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostPort {
    pub host: HostPattern,
    pub port: u16,
}

impl HostPattern {
    /// Whether `name` (already canonical, see [`canonical_name`]) matches.
    pub fn matches(&self, name: &str) -> bool {
        match self {
            HostPattern::Exact(h) => h == name,
            HostPattern::Suffix(s) => name
                .strip_suffix(s.as_str())
                .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.')),
        }
    }
}

impl HostPort {
    /// Parses an allow-list entry, refusing anything that isn't plainly a host and port.
    pub fn parse(entry: &str) -> Result<Self, String> {
        if entry.is_empty() {
            return Err("is empty".into());
        }
        if !entry.is_ascii() {
            return Err("must be ASCII (write international names in Punycode, xn--...)".into());
        }
        if entry.contains(['[', ']']) || entry.matches(':').count() > 1 {
            return Err("names an IP address; allow lists name hosts".into());
        }
        let (host, port) = match entry.split_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (entry, DEFAULT_PORT),
        };
        let host = match host.strip_prefix("*.") {
            Some(suffix) => {
                canonical_name(suffix)?;
                if !suffix.contains('.') {
                    return Err(format!(
                        "`*.{suffix}` would allow every name under a top-level domain; name a \
                         domain (`*.example.com`)"
                    ));
                }
                if is_public_suffix(suffix) {
                    return Err(format!(
                        "`*.{suffix}` would allow every name under the public suffix `{suffix}` \
                         (anyone can register one); name a domain under it"
                    ));
                }
                HostPattern::Suffix(suffix.to_string())
            }
            None => {
                if host.contains('*') {
                    return Err("a wildcard may only be a leading `*.` (`*.example.com`)".into());
                }
                HostPattern::Exact(canonical_name(host)?.to_string())
            }
        };
        Ok(HostPort { host, port })
    }

    /// Whether a connection to `name:port` (name canonical) is allowed by this entry.
    pub fn matches(&self, name: &str, port: u16) -> bool {
        self.port == port && self.host.matches(name)
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostPattern::Exact(h) => f.write_str(h),
            HostPattern::Suffix(s) => write!(f, "*.{s}"),
        }
    }
}

impl fmt::Display for HostPort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// In a serialized policy, an entry is its canonical text (`api.github.com:443`).
impl serde::Serialize for HostPort {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for HostPort {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        HostPort::parse(&text).map_err(|e| serde::de::Error::custom(format!("`{text}` {e}")))
    }
}

impl HostPort {
    /// The entries both allow: `Some` unless the two can't both match any `name:port`.
    pub fn meet(&self, other: &HostPort) -> Option<HostPort> {
        if self.port != other.port {
            return None;
        }
        use HostPattern::{Exact, Suffix};
        let host = match (&self.host, &other.host) {
            (Exact(a), Exact(b)) => (a == b).then(|| Exact(a.clone()))?,
            (Exact(a), s @ Suffix(_)) | (s @ Suffix(_), Exact(a)) => {
                s.matches(a).then(|| Exact(a.clone()))?
            }
            // `*.a.b` within `*.b`: the deeper one. Otherwise nothing is under both.
            (Suffix(a), Suffix(b)) => {
                if a == b || Suffix(b.clone()).matches(a) {
                    Suffix(a.clone())
                } else if Suffix(a.clone()).matches(b) {
                    Suffix(b.clone())
                } else {
                    return None;
                }
            }
        };
        Some(HostPort {
            host,
            port: self.port,
        })
    }
}

/// Whether `name` is itself on the Public Suffix List (`co.uk`, `github.io`,
/// `s3.amazonaws.com`): names under it belong to unrelated owners.
fn is_public_suffix(name: &str) -> bool {
    psl::suffix(name.as_bytes()).is_some_and(|s| s.is_known() && s.as_bytes() == name.as_bytes())
}

fn parse_port(p: &str) -> Result<u16, String> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 5 {
        return Err(format!("port `{p}` must be a number from 1 to 65535"));
    }
    match p.parse::<u32>() {
        Ok(n @ 1..=65535) => Ok(n as u16),
        _ => Err(format!("port `{p}` must be a number from 1 to 65535")),
    }
}

/// Checks that `name` is a canonical DNS name and returns it: lowercase `a-z0-9-` labels of 1
/// to 63 characters separated by single dots, at most 253 characters, no leading or trailing
/// dot or hyphen, and not something a resolver would read as a number (`127.1`, `0x7f.1`,
/// `2130706433`).
pub fn canonical_name(name: &str) -> Result<&str, String> {
    if name.is_empty() {
        return Err("has no host name".into());
    }
    if name.len() > 253 {
        return Err("host name is longer than 253 characters".into());
    }
    if name.ends_with('.') {
        return Err(format!("`{name}` ends with a dot; write it without"));
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("`{name}` must be lowercase"));
    }
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.')))
    {
        return Err(format!(
            "`{name}` contains `{c}`; host names are a-z, 0-9, `-` and `.`"
        ));
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!(
                "`{name}` has an empty label or one longer than 63 characters"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("`{name}` has a label that starts or ends with `-`"));
        }
    }
    let numeric = |l: &str| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
        || labels.iter().all(|l| numeric(l))
    {
        return Err(format!(
            "`{name}` reads as an IP address; allow lists name hosts"
        ));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> HostPort {
        HostPort::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn refused(s: &str, want: &str) {
        match HostPort::parse(s) {
            Ok(h) => panic!("{s} accepted as {h:?}"),
            Err(e) => assert!(e.contains(want), "{s}: {e} (wanted {want:?})"),
        }
    }

    #[test]
    fn hosts_ports_and_wildcards() {
        assert_eq!(
            ok("api.github.com"),
            HostPort {
                host: HostPattern::Exact("api.github.com".into()),
                port: 443
            }
        );
        assert_eq!(ok("api.github.com:8443").port, 8443);
        assert_eq!(ok("localhost:1").to_string(), "localhost:1");
        assert_eq!(ok("xn--bcher-kva.example:65535").port, 65535);
        let w = ok("*.example.com");
        assert_eq!(w.host, HostPattern::Suffix("example.com".into()));
        assert_eq!(w.to_string(), "*.example.com:443");
        assert!(w.matches("a.example.com", 443));
        assert!(w.matches("a.b.example.com", 443));
        assert!(!w.matches("example.com", 443), "not the name itself");
        assert!(!w.matches("aexample.com", 443), "a label boundary");
        assert!(!w.matches("a.example.com", 80), "another port");
        assert!(ok("a.b").matches("a.b", 443));
        // A domain under a public suffix is fine, and so is a name that is one, exactly.
        assert!(ok("*.example.co.uk").matches("www.example.co.uk", 443));
        assert!(ok("*.cantainer.github.io").matches("x.cantainer.github.io", 443));
        assert_eq!(ok("github.io").host, HostPattern::Exact("github.io".into()));
        assert!(!ok("a.b").matches("x.a.b", 443));
    }

    #[test]
    fn everything_unusual_is_refused() {
        refused("", "is empty");
        refused("bücher.example", "ASCII");
        refused("[::1]:443", "IP address");
        refused("::1", "IP address");
        refused("2001:db8::1", "IP address");
        refused("127.0.0.1", "reads as an IP address");
        refused("127.1", "reads as an IP address");
        refused("2130706433", "reads as an IP address");
        refused("0x7f.1", "reads as an IP address");
        refused("0x7f", "reads as an IP address");
        refused("example.123", "reads as an IP address");
        refused("Example.com", "lowercase");
        refused("example.com.", "ends with a dot");
        refused("a..b", "empty label");
        refused(".a.b", "empty label");
        refused(&format!("{}.com", "a".repeat(64)), "longer than 63");
        refused(&format!("{}.com", "a.".repeat(130)), "longer than 253");
        refused("-a.com", "starts or ends with `-`");
        refused("a-.com", "starts or ends with `-`");
        refused("a_b.com", "contains `_`");
        refused("a@b.com", "contains `@`");
        refused("a%2e.com", "contains `%`");
        refused("a/b.com", "contains `/`");
        refused("a.com:", "port");
        refused("a.com:0", "port");
        refused("a.com:65536", "port");
        refused("a.com:443x", "port");
        refused("a.com:000443", "port");
        refused(":443", "no host name");
        refused("*", "a wildcard may only");
        refused("*.com", "top-level domain");
        refused("*.co.uk", "public suffix `co.uk`");
        refused("*.github.io", "public suffix `github.io`");
        refused("*.s3.amazonaws.com", "public suffix `s3.amazonaws.com`");
        refused("*.*.com", "contains `*`");
        refused("a.*.com", "a wildcard may only");
        refused("*example.com", "a wildcard may only");
    }

    #[test]
    fn meeting_two_entries() {
        let m = |a: &str, b: &str| ok(a).meet(&ok(b)).map(|h| h.to_string());
        assert_eq!(m("a.com", "a.com").as_deref(), Some("a.com:443"));
        assert_eq!(m("a.com", "b.com"), None);
        assert_eq!(m("a.com:80", "a.com:443"), None);
        assert_eq!(m("x.a.com", "*.a.com").as_deref(), Some("x.a.com:443"));
        assert_eq!(m("*.a.com", "x.a.com").as_deref(), Some("x.a.com:443"));
        assert_eq!(m("a.com", "*.a.com"), None, "*.a.com doesn't match a.com");
        assert_eq!(m("*.a.com", "*.a.com").as_deref(), Some("*.a.com:443"));
        assert_eq!(m("*.x.a.com", "*.a.com").as_deref(), Some("*.x.a.com:443"));
        assert_eq!(m("*.a.com", "*.x.a.com").as_deref(), Some("*.x.a.com:443"));
        assert_eq!(m("*.a.com", "*.b.com"), None);
    }

    #[test]
    fn entries_serialize_as_their_text() {
        #[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
        struct T {
            e: Vec<HostPort>,
        }
        let t = T {
            e: vec![ok("*.a.com:8443"), ok("b.com")],
        };
        let text = toml::to_string(&t).expect("ser");
        assert_eq!(text, "e = [\"*.a.com:8443\", \"b.com:443\"]\n");
        assert_eq!(toml::from_str::<T>(&text).expect("de"), t);
        let e = toml::from_str::<T>("e = [\"10.0.0.1\"]").expect_err("ip");
        assert!(
            e.to_string()
                .contains("`10.0.0.1` `10.0.0.1` reads as an IP address"),
            "{e}"
        );
    }

    proptest::proptest! {
        #[test]
        fn parsing_never_panics_and_round_trips(s in "\\PC{0,40}") {
            if let Ok(h) = HostPort::parse(&s) {
                let again = HostPort::parse(&h.to_string()).expect("its own display parses");
                proptest::prop_assert_eq!(again, h);
            }
        }

        #[test]
        fn canonical_names_round_trip(labels in proptest::collection::vec("[a-z]([a-z0-9-]{0,8}[a-z0-9])?", 1..5), port in 1u16..) {
            let name = labels.join(".");
            let h = HostPort::parse(&format!("{name}:{port}")).expect("canonical");
            proptest::prop_assert!(h.matches(&name, port));
            proptest::prop_assert_eq!(HostPort::parse(&h.to_string()).expect("again"), h);
        }
    }
}
