//! Package metadata for `cant import` (design/CAN-IMPORT.md §4): one GET of a JSON document from
//! a fixed set of hosts, capped in size, with the bytes' SHA-256 for the import plan.
//!
//! A [`Pin`] names the only hosts an adapter may read: the URL's host, and every redirect's,
//! must be one of them exactly (no port, no login, https only). Artifacts are not fetched here:
//! they go through [`crate::fetch`], pinned by their hash.

use sha2::{Digest as _, Sha256};

use crate::Error;
use crate::fetch::Failed;

/// The default cap on a metadata document. The largest seen in 15.1, the server-memory
/// packument, is 88 KiB; popular packages' full packuments run to a few MiB.
pub const MAX_BYTES: u64 = 8 << 20;

/// The most redirects one GET follows.
const MAX_REDIRECTS: usize = 5;

/// The hosts an adapter may read, and how much.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// Host names, lowercase, matched exactly.
    pub hosts: &'static [&'static str],
    pub max_bytes: u64,
}

/// A fetched document: where it was asked for, where it came from, its bytes and their hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub url: String,
    /// The URL after redirects (the same as `url` without any).
    pub final_url: String,
    pub bytes: Vec<u8>,
    /// Lowercase hex.
    pub sha256: String,
}

/// Whether `url` may be read under `pin`: https, a host of the pin, the default port, no
/// login. A query string is fine.
pub fn allowed(url: &reqwest::Url, pin: &Pin) -> Result<(), String> {
    if url.scheme() != "https" {
        return Err(format!("{url}: only https:// is fetched"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{url}: a login in the URL is refused"));
    }
    if url.port().is_some() {
        return Err(format!("{url}: only the default port is read"));
    }
    match url.domain() {
        Some(host) if pin.hosts.contains(&host) => Ok(()),
        _ => Err(format!(
            "{url}: not one of the hosts this source reads ({})",
            pin.hosts.join(", ")
        )),
    }
}

/// Whether to follow a redirect to `url`, after `previous` URLs (the first request's
/// included): at most [`MAX_REDIRECTS`], each to a URL [`allowed`] under `pin`.
fn redirect(previous: usize, url: &reqwest::Url, pin: &Pin) -> Result<(), String> {
    if previous > MAX_REDIRECTS {
        return Err(format!("more than {MAX_REDIRECTS} redirects"));
    }
    allowed(url, pin).map_err(|e| format!("redirected to {e}"))
}

/// GETs `url` under `pin`. Transient failures are retried as downloads are, each retry
/// reported; a refused host, a redirect off the pin, a non-success status or a document over
/// the cap is not.
pub fn get(url: &str, pin: &Pin, report: crate::Report<'_>) -> Result<Document, Error> {
    let parsed = reqwest::Url::parse(url).map_err(|e| msg(format!("{url}: {e}")))?;
    allowed(&parsed, pin).map_err(msg)?;
    let mut got = None;
    crate::fetch::retrying(url, report, std::thread::sleep, || {
        got = Some(get_once(&parsed, pin)?);
        Ok(())
    })?;
    // `retrying` returns Ok only after an attempt that set it.
    got.ok_or_else(|| msg(format!("{url}: nothing fetched")))
}

/// One GET.
fn get_once(url: &reqwest::Url, pin: &Pin) -> Result<Document, Failed> {
    // Errors only if a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let policy_pin = *pin;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::custom(
            move |attempt| match redirect(attempt.previous().len(), attempt.url(), &policy_pin) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(e),
            },
        ))
        .connect_timeout(crate::CONNECT_TIMEOUT)
        .read_timeout(crate::READ_TIMEOUT)
        .timeout(std::time::Duration::from_secs(120))
        .user_agent(concat!("cant/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Failed::Fatal(msg(format!("HTTPS client: {e}"))))?;
    crate::runtime().map_err(Failed::Fatal)?.block_on(async {
        let mut resp = client.get(url.clone()).send().await.map_err(|e| {
            if e.is_redirect() {
                Failed::Fatal(msg(format!("{url}: {}", source_text(&e))))
            } else {
                Failed::Transient(e.to_string())
            }
        })?;
        let status = resp.status();
        if !status.is_success() {
            return Err(if crate::fetch::transient_status(status.as_u16()) {
                Failed::Transient(format!("HTTP {status}"))
            } else {
                Failed::Fatal(msg(format!("{url}: HTTP {status}")))
            });
        }
        let final_url = resp.url().to_string();
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| Failed::Transient(e.to_string()))?
        {
            if (bytes.len() + chunk.len()) as u64 > pin.max_bytes {
                return Err(Failed::Fatal(msg(format!(
                    "{url} is larger than {} bytes",
                    pin.max_bytes
                ))));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Document {
            url: url.to_string(),
            final_url,
            sha256: hex(&Sha256::digest(&bytes)),
            bytes,
        })
    })
}

/// The innermost cause of an error: for a refused redirect, the policy's own words.
fn source_text(e: &(dyn std::error::Error + 'static)) -> String {
    let mut inner = e;
    while let Some(next) = inner.source() {
        inner = next;
    }
    inner.to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NPM: Pin = Pin {
        hosts: &["registry.npmjs.org"],
        max_bytes: MAX_BYTES,
    };

    fn check(url: &str, pin: &Pin) -> Result<(), String> {
        allowed(&reqwest::Url::parse(url).expect("url"), pin)
    }

    #[test]
    fn only_the_pins_hosts_are_read() {
        assert_eq!(check("https://registry.npmjs.org/prettier", &NPM), Ok(()));
        assert_eq!(check("https://REGISTRY.npmjs.org/@a/b?x=1", &NPM), Ok(()));
        // The default port written out is the default port.
        assert_eq!(check("https://registry.npmjs.org:443/x", &NPM), Ok(()));
        for (url, why) in [
            ("http://registry.npmjs.org/x", "only https://"),
            ("https://registry.npmjs.org:8443/x", "default port"),
            ("https://u:p@registry.npmjs.org/x", "a login"),
            ("https://u@registry.npmjs.org/x", "a login"),
            (
                "https://registry.npmjs.org.evil.test/x",
                "not one of the hosts",
            ),
            (
                "https://evil.test/registry.npmjs.org",
                "not one of the hosts",
            ),
            ("https://registry.npmjs.org./x", "not one of the hosts"),
            ("https://104.16.0.35/x", "not one of the hosts"),
            ("https://[2606:4700::6810:23]/x", "not one of the hosts"),
            ("file:///etc/passwd", "only https://"),
        ] {
            let e = check(url, &NPM).expect_err(url);
            assert!(e.contains(why), "{url}: {e}");
        }
    }

    #[test]
    fn a_url_off_the_pin_is_refused_before_any_request() {
        let e = get("https://evil.test/x", &NPM, &|_| panic!("no retry"))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("not one of the hosts"), "{e}");
        let e = get("not a url", &NPM, &|_| {})
            .expect_err("refused")
            .to_string();
        assert!(e.contains("not a url"), "{e}");
    }

    #[test]
    fn redirects_stay_on_the_pin_and_are_few() {
        let on = reqwest::Url::parse("https://registry.npmjs.org/b").expect("url");
        let off = reqwest::Url::parse("https://evil.test/b").expect("url");
        assert_eq!(redirect(1, &on, &NPM), Ok(()));
        assert_eq!(redirect(MAX_REDIRECTS, &on, &NPM), Ok(()));
        let e = redirect(MAX_REDIRECTS + 1, &on, &NPM).expect_err("too many");
        assert!(e.contains("more than 5 redirects"), "{e}");
        let e = redirect(1, &off, &NPM).expect_err("off the pin");
        assert!(
            e.starts_with("redirected to ") && e.contains("not one of the hosts"),
            "{e}"
        );
    }

    #[test]
    fn the_innermost_cause_is_reported() {
        let e = std::io::Error::other(std::io::Error::other("the policy's words"));
        assert_eq!(source_text(&e), "the policy's words");
    }

    /// Needs the network: `cargo test -p cant-registry -- --ignored meta`.
    #[test]
    #[ignore = "needs the network"]
    fn meta_reads_a_pinned_document_and_refuses_a_redirect_off_the_pin() {
        let d = get("https://registry.npmjs.org/prettier", &NPM, &|_| {}).expect("packument");
        assert_eq!(d.final_url, d.url);
        assert_eq!(d.sha256, hex(&Sha256::digest(&d.bytes)));
        let v: serde_json::Value = serde_json::from_slice(&d.bytes).expect("json");
        assert_eq!(v["name"], "prettier");

        // Over the cap.
        let small = Pin {
            max_bytes: 1024,
            ..NPM
        };
        let e = get("https://registry.npmjs.org/prettier", &small, &|_| {})
            .expect_err("too large")
            .to_string();
        assert!(e.contains("larger than 1024 bytes"), "{e}");

        // A 404 is final, not retried.
        let e = get(
            "https://registry.npmjs.org/@cantainer/no-such-package-15-3",
            &NPM,
            &|_| panic!("no retry"),
        )
        .expect_err("missing")
        .to_string();
        assert!(e.contains("404"), "{e}");

        // GitHub's release downloads redirect to another host: refused when only github.com is
        // pinned, and not retried.
        let github = Pin {
            hosts: &["github.com"],
            max_bytes: MAX_BYTES,
        };
        let url = "https://github.com/github/github-mcp-server/releases/download/v2.3.0/github-mcp-server_2.3.0_checksums.txt";
        let e = get(url, &github, &|_| panic!("no retry"))
            .expect_err("redirect off the pin")
            .to_string();
        // With the assets' host pinned too, the redirect is followed.
        let both = Pin {
            hosts: &["github.com", "release-assets.githubusercontent.com"],
            max_bytes: MAX_BYTES,
        };
        let d = get(url, &both, &|_| {}).expect("followed");
        assert!(
            d.final_url
                .starts_with("https://release-assets.githubusercontent.com/"),
            "{}",
            d.final_url
        );
        assert!(String::from_utf8_lossy(&d.bytes).contains("github-mcp-server_Linux_arm64.tar.gz"));
        assert!(
            e.contains("redirected to") && e.contains("not one of the hosts"),
            "{e}"
        );
    }
}
