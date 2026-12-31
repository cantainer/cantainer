//! Network allow lists: `capabilities.network = { allow = ["api.github.com:443"] }`.
//!
//! One canonicaliser for manifests and, later, for the proxy's `CONNECT` requests
//! (design/NETWORK-ALLOWLIST.md §6): name parsing is where egress proxies have had their bugs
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

/// The database URLs an `allow_env` value may be, with each scheme's default port. A login in
/// them is accepted (it's the database's), unlike in `http(s)://` URLs.
pub const DATABASE_SCHEMES: &[(&str, u16)] = &[
    ("postgres", 5432),
    ("postgresql", 5432),
    ("mysql", 3306),
    ("mongodb", 27017),
    ("redis", 6379),
    ("rediss", 6379),
    ("clickhouse", 9000),
];

/// What a host the user names (`--allow-host`, a URL argument, an `allow_env` variable) points
/// at: a canonical name (`localhost` included) or an IP address. Unlike a manifest's entries,
/// no wildcards, and IP addresses are allowed: users name their own private hosts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UserTarget {
    Name(String),
    Ip(std::net::IpAddr),
}

/// A host and port the user named.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserHost {
    pub host: UserTarget,
    pub port: u16,
}

impl UserHost {
    /// Parses `host`, `host:port`, `1.2.3.4[:port]` or `[v6][:port]`; a bare host means port
    /// 443. Names follow [`canonical_name`]; IPv4 must be a plain dotted quad and IPv6 has no
    /// zone (`%eth0`).
    pub fn parse(entry: &str) -> Result<Self, String> {
        Self::parse_with_port(entry, DEFAULT_PORT)
    }

    fn parse_with_port(entry: &str, default: u16) -> Result<Self, String> {
        if entry.is_empty() {
            return Err("is empty".into());
        }
        if !entry.is_ascii() {
            return Err("must be ASCII (write international names in Punycode, xn--...)".into());
        }
        if let Some(rest) = entry.strip_prefix('[') {
            let (ip, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("`{entry}` has no closing `]`"))?;
            let ip: std::net::Ipv6Addr = ip
                .parse()
                .map_err(|_| format!("`[{ip}]` is not an IPv6 address"))?;
            let port = match after {
                "" => default,
                _ => match after.strip_prefix(':') {
                    Some(p) => parse_port(p)?,
                    None => return Err(format!("`{entry}` has text after `]`")),
                },
            };
            return Ok(UserHost {
                host: UserTarget::Ip(ip.into()),
                port,
            });
        }
        if entry.matches(':').count() > 1 {
            return Err("an IPv6 address goes in brackets: `[fd00::1]:443`".into());
        }
        let (host, port) = match entry.split_once(':') {
            Some((h, p)) => (h, parse_port(p)?),
            None => (entry, default),
        };
        let host = match host.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => UserTarget::Ip(ip.into()),
            Err(_) => UserTarget::Name(canonical_name(host)?.to_string()),
        };
        Ok(UserHost { host, port })
    }

    /// The host and port of an `http://` or `https://` URL (default port 80 or 443). Strict:
    /// no user name or password, the host as [`UserHost::parse`] reads it (case folded).
    pub fn from_url(url: &str) -> Result<Self, String> {
        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| format!("`{url}` is not a URL (http:// or https://)"))?;
        let default = match scheme.to_ascii_lowercase().as_str() {
            "https" => 443,
            "http" => 80,
            _ => {
                return Err(format!(
                    "`{url}`: only http:// and https:// URLs name a host"
                ));
            }
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err(format!("`{url}` has a user name or password; leave it out"));
        }
        Self::parse_with_port(&authority.to_ascii_lowercase(), default)
            .map_err(|e| format!("`{url}`: {e}"))
    }

    /// The hosts in a value of an `allow_env` variable: an `http(s)://` URL, a database URL
    /// ([`DATABASE_SCHEMES`]), or a host as for [`UserHost::parse`].
    ///
    /// A database URL may carry the database's login (`postgresql://user:password@host/db`):
    /// it's accepted and never appears in an error, so no message quotes the value. A host list
    /// (`mongodb://a:27017,b:27017/`, libpq's `postgresql://a,b/db`) gives several hosts.
    pub fn from_env_value(value: &str) -> Result<Vec<Self>, String> {
        let Some((scheme, rest)) = value.split_once("://") else {
            // `user:password@host` without a scheme would be quoted by parse's errors.
            if value.contains('@') {
                return Err("has a user name or password, or isn't a URL; give a host, \
                            `host:port` or a URL"
                    .into());
            }
            return Self::parse(value).map(|h| vec![h]);
        };
        let scheme = scheme.to_ascii_lowercase();
        if scheme == "mongodb+srv" {
            return Err(
                "a `mongodb+srv://` string finds its hosts by a DNS lookup that can't be \
                        checked ahead; give the standard `mongodb://` connection string, with \
                        its hosts"
                    .into(),
            );
        }
        let Some(&(_, default)) = DATABASE_SCHEMES.iter().find(|(s, _)| *s == scheme) else {
            return Self::from_env_url(&scheme, rest).map(|h| vec![h]);
        };
        // The authority ends at the path, query or fragment (a login can't hold those
        // characters unescaped); the login, up to its last `@`, is left out.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let hosts = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        if hosts.is_empty() {
            return Err(format!(
                "the `{scheme}://` URL names no host (a local socket can't be reached from a \
                 cant with an allow list)"
            ));
        }
        hosts
            .split(',')
            .map(|h| {
                Self::parse_with_port(&h.to_ascii_lowercase(), default)
                    .map_err(|e| format!("a host of the `{scheme}://` URL {e}"))
            })
            .collect()
    }

    /// [`UserHost::from_url`] for an `allow_env` value (`scheme://rest`), whose errors never
    /// quote it: an `http(s)://` URL may hold a login or a token in its query, and an unknown
    /// scheme may be a database's whose URL holds one (`sqlserver://user:password@host`).
    fn from_env_url(scheme: &str, rest: &str) -> Result<Self, String> {
        let default = match scheme {
            "https" => 443,
            "http" => 80,
            _ => {
                let known: Vec<String> = DATABASE_SCHEMES
                    .iter()
                    .map(|(s, _)| format!("{s}://"))
                    .collect();
                return Err(format!(
                    "a `{scheme}://` URL names no host `cant` can read (it reads http://, \
                     https:// and {})",
                    known.join(", ")
                ));
            }
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err(format!(
                "the `{scheme}://` URL has a user name or password; leave it out"
            ));
        }
        Self::parse_with_port(&authority.to_ascii_lowercase(), default)
            .map_err(|e| format!("the `{scheme}://` URL's host: {e}"))
    }

    /// Whether an `allow_env` value is a database URL ([`DATABASE_SCHEMES`], or
    /// `mongodb+srv://`): its client connects without a proxy.
    pub fn is_database_url(value: &str) -> bool {
        value.split_once("://").is_some_and(|(scheme, _)| {
            let scheme = scheme.to_ascii_lowercase();
            scheme == "mongodb+srv" || DATABASE_SCHEMES.iter().any(|(s, _)| *s == scheme)
        })
    }

    /// A host from a variable of its own and a port (`allow_env`'s `{ host, port }` form): the
    /// host as for [`UserHost::parse`], without a port of its own.
    pub fn from_host_and_port(host: &str, port: u16) -> Result<Self, String> {
        let has_port = match host.strip_prefix('[') {
            Some(rest) => rest.contains("]:"),
            None => host.matches(':').count() == 1,
        };
        if has_port {
            return Err(format!(
                "`{host}` has a port; the port has its own variable"
            ));
        }
        Self::parse_with_port(&host.to_ascii_lowercase(), port)
    }

    /// Whether this is the name `name` (canonical) and `port`.
    pub fn matches_name(&self, name: &str, port: u16) -> bool {
        self.port == port && matches!(&self.host, UserTarget::Name(n) if n == name)
    }

    /// Whether this is the address `ip` and `port`.
    pub fn matches_ip(&self, ip: std::net::IpAddr, port: u16) -> bool {
        self.port == port && self.host == UserTarget::Ip(ip)
    }

    /// Whether it names loopback literally: `localhost` (or a name under it) or a loopback
    /// address. These are the targets `NO_PROXY` would keep away from the proxy.
    pub fn names_loopback(&self) -> bool {
        match &self.host {
            UserTarget::Name(n) => n == "localhost" || n.ends_with(".localhost"),
            UserTarget::Ip(ip) => ip.is_loopback(),
        }
    }
}

impl fmt::Display for UserHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            UserTarget::Name(n) => write!(f, "{n}:{}", self.port),
            UserTarget::Ip(std::net::IpAddr::V4(ip)) => write!(f, "{ip}:{}", self.port),
            UserTarget::Ip(std::net::IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

impl serde::Serialize for UserHost {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for UserHost {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        UserHost::parse(&text).map_err(|e| serde::de::Error::custom(format!("`{text}` {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_the_user_names() {
        let u = |s: &str| UserHost::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        let ip = |s: &str| UserTarget::Ip(s.parse().expect("ip"));
        assert_eq!(u("grafana.corp.com").to_string(), "grafana.corp.com:443");
        assert_eq!(u("localhost:3000").to_string(), "localhost:3000");
        assert_eq!(u("10.0.0.5:6443").host, ip("10.0.0.5"));
        assert_eq!(u("10.0.0.5").port, 443);
        assert_eq!(u("[fd00::1]:8443").to_string(), "[fd00::1]:8443");
        assert_eq!(u("[fd00::1]").port, 443);
        for (bad, why) in [
            ("", "is empty"),
            ("bücher.de", "ASCII"),
            ("[fd00::1", "no closing"),
            ("[nope]", "not an IPv6"),
            ("[fd00::1]x", "text after"),
            ("fd00::1", "in brackets"),
            ("[fe80::1%eth0]", "not an IPv6"),
            ("127.1", "reads as an IP address"),
            ("01.2.3.4", "reads as an IP address"),
            ("*.corp.com", "contains `*`"),
            ("Corp.com", "lowercase"),
            ("a.com:0", "port"),
        ] {
            let e = UserHost::parse(bad).expect_err(bad);
            assert!(e.contains(why), "{bad}: {e}");
        }
        let h = u("a.com:8443");
        assert!(h.matches_name("a.com", 8443) && !h.matches_name("a.com", 443));
        assert!(!h.matches_ip("10.0.0.5".parse().expect("ip"), 8443));
        let h = u("10.0.0.5:6443");
        assert!(h.matches_ip("10.0.0.5".parse().expect("ip"), 6443));
        assert!(!h.matches_name("10.0.0.5", 6443));
        #[derive(serde::Serialize, serde::Deserialize)]
        struct W {
            h: UserHost,
        }
        let text = toml::to_string(&W {
            h: u("[fd00::1]:1"),
        })
        .expect("ser");
        assert_eq!(text.trim(), "h = \"[fd00::1]:1\"");
        assert_eq!(toml::from_str::<W>(&text).expect("de").h, u("[fd00::1]:1"));
        assert!(toml::from_str::<W>("h = \"*.a.com\"").is_err());
        // What NO_PROXY would keep direct: localhost, names under it, loopback addresses.
        for (h, lo) in [
            ("localhost:3000", true),
            ("app.localhost", true),
            ("127.0.0.1:9", true),
            ("127.1.2.3", true),
            ("[::1]:80", true),
            ("notlocalhost", false),
            ("10.0.0.5", false),
            ("grafana.local", false),
        ] {
            assert_eq!(u(h).names_loopback(), lo, "{h}");
        }
    }

    #[test]
    fn hosts_of_urls() {
        let url = |s: &str| UserHost::from_url(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(
            url("https://mcp.example.com/mcp").to_string(),
            "mcp.example.com:443"
        );
        assert_eq!(
            url("http://Grafana.Corp.com:3000/").to_string(),
            "grafana.corp.com:3000"
        );
        assert_eq!(url("HTTP://localhost").to_string(), "localhost:80");
        assert_eq!(
            url("https://10.0.0.5:6443?x#y").to_string(),
            "10.0.0.5:6443"
        );
        assert_eq!(url("https://[fd00::1]/a").to_string(), "[fd00::1]:443");
        for (bad, why) in [
            ("mcp.example.com", "not a URL"),
            ("ftp://a.com", "only http"),
            ("https://user:pw@a.com/", "user name or password"),
            ("https://a%2ecom/", "contains `%`"),
            ("https://", "is empty"),
            ("https://a.com:99999/", "port"),
        ] {
            let e = UserHost::from_url(bad).expect_err(bad);
            assert!(e.contains(why), "{bad}: {e}");
        }
        let env = |s: &str| -> Vec<String> {
            UserHost::from_env_value(s)
                .unwrap_or_else(|e| panic!("{s}: {e}"))
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(env("https://ghe.corp.com"), ["ghe.corp.com:443"]);
        assert_eq!(env("ghe.corp.com"), ["ghe.corp.com:443"]);
        // Database URLs: each scheme's default port, the login accepted and left out, host
        // lists, IPv6, a port of their own.
        assert_eq!(
            env("postgres://db.example.com/app"),
            ["db.example.com:5432"]
        );
        assert_eq!(
            env("postgresql://app:s3cret@DB.example.com:6543/app?sslmode=verify-full"),
            ["db.example.com:6543"]
        );
        assert_eq!(env("mysql://root:p%40ss@10.0.0.7/x"), ["10.0.0.7:3306"]);
        assert_eq!(
            env("mongodb://u:p@a.example.com:27018,b.example.com/?replicaSet=rs0"),
            ["a.example.com:27018", "b.example.com:27017"]
        );
        assert_eq!(
            env("redis://:pw@cache.example.com"),
            ["cache.example.com:6379"]
        );
        assert_eq!(env("rediss://[fd00::7]"), ["[fd00::7]:6379"]);
        assert_eq!(env("clickhouse://ch.example.com"), ["ch.example.com:9000"]);
        assert_eq!(
            env("postgresql://a.example.com,b.example.com:5433/x"),
            ["a.example.com:5432", "b.example.com:5433"]
        );
        // A login with an unescaped `@`: everything up to the last one is the login.
        assert_eq!(
            env("postgres://u:p@ss@db.example.com/x"),
            ["db.example.com:5432"]
        );
        for (bad, why) in [
            ("mongodb+srv://u:secret@cluster0.example.net/", "DNS lookup"),
            ("postgresql://u:secret@/app", "names no host"),
            ("postgres:///app?host=/run/postgresql", "names no host"),
            ("mysql://u:secret@db.example.com:99999/", "port"),
            (
                "redis://u:secret@*.example.com",
                "a host of the `redis://` URL",
            ),
            ("https://u:secret@a.com", "user name or password"),
            // Schemes `cant` doesn't read (DBHub's, 2026-12-31) and URLs whose host is wrong:
            // their logins and tokens aren't quoted either.
            (
                "sqlserver://u:secret@db.example.com:1433/x",
                "a `sqlserver://` URL names no host",
            ),
            (
                "mariadb://u:secret@db.example.com/x",
                "it reads http://, https:// and postgres://",
            ),
            (
                "https://a%2ecom/?token=secret",
                "the `https://` URL's host: ",
            ),
            ("http://a.com:99999/?secret", "port"),
            ("u:secret@db.example.com", "has a user name or password"),
        ] {
            let e = UserHost::from_env_value(bad).expect_err(bad);
            assert!(e.contains(why), "{bad}: {e}");
            // No message quotes the value: a login or a token never appears.
            assert!(!e.contains("secret"), "{bad}: {e}");
        }
        // The `{ host, port }` form: a host without a port of its own.
        let split = |h: &str, p| UserHost::from_host_and_port(h, p).map(|h| h.to_string());
        assert_eq!(
            split("DB.example.com", 3306).as_deref(),
            Ok("db.example.com:3306")
        );
        assert_eq!(split("10.0.0.7", 3306).as_deref(), Ok("10.0.0.7:3306"));
        assert_eq!(split("[fd00::7]", 3306).as_deref(), Ok("[fd00::7]:3306"));
        for (bad, why) in [
            ("db.example.com:3307", "has a port"),
            ("[fd00::7]:3307", "has a port"),
            ("fd00::7", "brackets"),
            ("", "is empty"),
        ] {
            let e = split(bad, 3306).expect_err(bad);
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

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
