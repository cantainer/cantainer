//! Verified downloads for `cant build` (docs/reference/canfile.md §6): every file is checked against the
//! hash a Canfile's lock pins before anything uses it, and kept in a content-addressed cache.
//!
//! ```text
//! <cache>/sha256/<hex>   the file
//! <cache>/sha512/<hex>   the same file (a hard link), for npm's `integrity` (SHA-512)
//! ```
//!
//! The cache is the user's to write, so a cached file is hashed again every time it is used.
//! Only `https://` is fetched, redirects included; `file://` only when the caller allows it
//! (tests).

use std::io::{Read, Seek as _, Write};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest as _, Sha256, Sha512};

use crate::Error;

/// Largest file `fetch` downloads (a Node build is ~30 MB; this leaves room).
const MAX_DOWNLOAD: u64 = 1 << 31;

/// What a download must hash to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// SHA-256, lowercase hex.
    Sha256(String),
    /// npm's Subresource Integrity string, `sha512-<base64>`.
    Integrity(String),
    /// Nothing known yet (`cant build --lock`): the caller records what it got.
    Anything,
}

/// A downloaded (or cached) file and its digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    pub path: PathBuf,
    /// Lowercase hex.
    pub sha256: String,
    /// `sha512-<base64>`, as npm writes it.
    pub integrity: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub allow_file_urls: bool,
    /// Largest file accepted (default 2 GiB).
    pub max_bytes: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            allow_file_urls: false,
            max_bytes: MAX_DOWNLOAD,
        }
    }
}

/// Fetches `url` into `cache` and checks it against `expect`. A cached copy that still hashes
/// correctly is used without downloading. Transient failures are retried silently; see
/// [`fetch_reporting`].
pub fn fetch(url: &str, expect: &Expect, cache: &Path, opts: Options) -> Result<Fetched, Error> {
    fetch_reporting(url, expect, cache, opts, &|_| {})
}

/// [`fetch`], reporting each retry of a transient failure ([`crate::Event::Retry`]) before it
/// waits.
pub fn fetch_reporting(
    url: &str,
    expect: &Expect,
    cache: &Path,
    opts: Options,
    report: crate::Report<'_>,
) -> Result<Fetched, Error> {
    let wanted = Wanted::from(expect)?;
    if let Some(hit) = cached(cache, &wanted)? {
        return Ok(hit);
    }
    let tmp_dir = cache.join("tmp");
    std::fs::create_dir_all(&tmp_dir).map_err(|e| io(&tmp_dir, e))?;
    let tmp = tmp_dir.join(format!("{}-{}", std::process::id(), unique()));
    let result = (|| {
        let mut out = std::fs::File::create(&tmp).map_err(|e| io(&tmp, e))?;
        let mut hashes = Hashes::default();
        if let Some(path) = url.strip_prefix("file://") {
            if !opts.allow_file_urls {
                return Err(msg(format!("{url}: only https:// is fetched")));
            }
            let mut f = std::fs::File::open(path).map_err(|e| io(Path::new(path), e))?;
            copy_hashing(&mut f, &mut out, &mut hashes, opts.max_bytes, url)?;
        } else if url.starts_with("https://") {
            // Every attempt starts from an empty file and fresh hashes.
            retrying(url, report, std::thread::sleep, || {
                out.set_len(0).map_err(|e| Failed::Fatal(io(&tmp, e)))?;
                out.rewind().map_err(|e| Failed::Fatal(io(&tmp, e)))?;
                hashes = Hashes::default();
                download(url, &mut out, &mut hashes, opts.max_bytes, &tmp)
            })?;
        } else {
            return Err(msg(format!("{url}: only https:// is fetched")));
        }
        out.sync_all().map_err(|e| io(&tmp, e))?;
        let got = hashes.finish();
        wanted.check(url, &got)?;
        store(cache, &tmp, got)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[derive(Debug)]
enum Wanted {
    Sha256(String),
    Sha512(String),
    Anything,
}

impl Wanted {
    fn from(expect: &Expect) -> Result<Self, Error> {
        Ok(match expect {
            Expect::Sha256(h) => {
                if h.len() != 64
                    || !h
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err(msg(format!("`{h}` is not a lowercase SHA-256 in hex")));
                }
                Wanted::Sha256(h.clone())
            }
            Expect::Integrity(sri) => {
                let b64 = sri
                    .strip_prefix("sha512-")
                    .ok_or_else(|| msg(format!("integrity `{sri}`: only sha512 is accepted")))?;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .ok()
                    .filter(|r| r.len() == 64)
                    .ok_or_else(|| msg(format!("integrity `{sri}` is not a SHA-512")))?;
                Wanted::Sha512(hex(&raw))
            }
            Expect::Anything => Wanted::Anything,
        })
    }

    fn check(&self, url: &str, got: &Got) -> Result<(), Error> {
        let (kind, want, have) = match self {
            Wanted::Sha256(w) => ("SHA-256", w, &got.sha256),
            Wanted::Sha512(w) => ("SHA-512", w, &got.sha512_hex),
            Wanted::Anything => return Ok(()),
        };
        if want != have {
            return Err(msg(format!(
                "{url} doesn't match the lock: {kind} is {have}, the lock says {want}"
            )));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Hashes {
    sha256: Sha256,
    sha512: Sha512,
    size: u64,
}

struct Got {
    sha256: String,
    sha512_hex: String,
    integrity: String,
    size: u64,
}

impl Hashes {
    /// Adds a chunk, refusing to go past `max` bytes in all.
    fn add(&mut self, chunk: &[u8], max: u64, what: &str) -> Result<(), Error> {
        if self.size + chunk.len() as u64 > max {
            return Err(msg(format!("{what} is larger than {max} bytes")));
        }
        self.update(chunk);
        Ok(())
    }

    fn update(&mut self, chunk: &[u8]) {
        self.sha256.update(chunk);
        self.sha512.update(chunk);
        self.size += chunk.len() as u64;
    }

    fn finish(self) -> Got {
        let sha512 = self.sha512.finalize();
        Got {
            sha256: hex(&self.sha256.finalize()),
            sha512_hex: hex(&sha512),
            integrity: format!(
                "sha512-{}",
                base64::engine::general_purpose::STANDARD.encode(sha512)
            ),
            size: self.size,
        }
    }
}

fn copy_hashing(
    from: &mut impl Read,
    to: &mut impl Write,
    hashes: &mut Hashes,
    max: u64,
    what: &str,
) -> Result<(), Error> {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = from
            .read(&mut buf)
            .map_err(|e| msg(format!("{what}: {e}")))?;
        if n == 0 {
            return Ok(());
        }
        hashes.add(&buf[..n], max, what)?;
        to.write_all(&buf[..n])
            .map_err(|e| msg(format!("{what}: {e}")))?;
    }
}

/// How many times a download is tried again after a transient failure, waiting 1, 2, 4 and 8 s.
const RETRIES: u32 = 4;

/// A failed download attempt.
#[derive(Debug)]
pub(crate) enum Failed {
    /// Trying again may help (a connection error, 408, 429, 5xx or a non-standard status
    /// such as GitHub's 618). The text has no URL; [`retrying`] adds it.
    Transient(String),
    /// Trying again won't help (a 404, a file over the limit, a full disk).
    Fatal(Error),
}

/// Whether an HTTP status is worth retrying: a timeout, a rate limit, a server error, or a
/// status above 599, which no standard defines (GitHub's download servers answer 618).
pub(crate) fn transient_status(code: u16) -> bool {
    code == 408 || code == 429 || code >= 500
}

/// Runs `attempt` until it succeeds, retrying transient failures [`RETRIES`] times with a
/// doubling wait (1, 2, 4, 8 s). Each retry is reported first.
pub(crate) fn retrying(
    url: &str,
    report: crate::Report<'_>,
    mut sleep: impl FnMut(std::time::Duration),
    mut attempt: impl FnMut() -> Result<(), Failed>,
) -> Result<(), Error> {
    let mut tried = 0;
    loop {
        match attempt() {
            Ok(()) => return Ok(()),
            Err(Failed::Transient(error)) if tried < RETRIES => {
                let wait = std::time::Duration::from_secs(1 << tried);
                report(crate::Event::Retry {
                    what: url.to_string(),
                    error,
                    wait,
                });
                sleep(wait);
                tried += 1;
            }
            Err(Failed::Transient(error)) => return Err(msg(format!("{url}: {error}"))),
            Err(Failed::Fatal(e)) => return Err(e),
        }
    }
}

fn download(
    url: &str,
    out: &mut std::fs::File,
    hashes: &mut Hashes,
    max: u64,
    tmp: &Path,
) -> Result<(), Failed> {
    // Errors only if a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .https_only(true) // redirects too
        .connect_timeout(crate::CONNECT_TIMEOUT)
        .read_timeout(crate::READ_TIMEOUT)
        .user_agent(concat!("cant/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Failed::Fatal(msg(format!("HTTPS client: {e}"))))?;
    crate::runtime().map_err(Failed::Fatal)?.block_on(async {
        let mut resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| Failed::Transient(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(if transient_status(status.as_u16()) {
                Failed::Transient(format!("HTTP {status}"))
            } else {
                Failed::Fatal(msg(format!("{url}: HTTP {status}")))
            });
        }
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| Failed::Transient(e.to_string()))?
        {
            hashes.add(&chunk, max, url).map_err(Failed::Fatal)?;
            out.write_all(&chunk)
                .map_err(|e| Failed::Fatal(io(tmp, e)))?;
        }
        Ok(())
    })
}

/// A cached copy for `wanted`, hashed again; a copy that no longer matches is removed.
fn cached(cache: &Path, wanted: &Wanted) -> Result<Option<Fetched>, Error> {
    let path = match wanted {
        Wanted::Sha256(h) => cache.join("sha256").join(h),
        Wanted::Sha512(h) => cache.join("sha512").join(h),
        Wanted::Anything => return Ok(None),
    };
    if !path.is_file() {
        return Ok(None);
    }
    let mut f = std::fs::File::open(&path).map_err(|e| io(&path, e))?;
    let mut hashes = Hashes::default();
    let what = path.display().to_string();
    copy_hashing(&mut f, &mut std::io::sink(), &mut hashes, u64::MAX, &what)?;
    let got = hashes.finish();
    if wanted.check("cached file", &got).is_err() {
        let _ = std::fs::remove_file(&path);
        return Ok(None);
    }
    // Report the SHA-256 name, and make sure it exists (a SHA-512 entry may have lost it).
    let by256 = cache.join("sha256").join(&got.sha256);
    if !by256.exists() {
        let _ = std::fs::create_dir_all(cache.join("sha256"));
        std::fs::hard_link(&path, &by256).map_err(|e| io(&by256, e))?;
    }
    Ok(Some(Fetched {
        path: by256,
        sha256: got.sha256,
        integrity: got.integrity,
        size: got.size,
    }))
}

/// Moves a verified download into the cache under both names.
fn store(cache: &Path, tmp: &Path, got: Got) -> Result<Fetched, Error> {
    let by256 = cache.join("sha256");
    let by512 = cache.join("sha512");
    for d in [&by256, &by512] {
        std::fs::create_dir_all(d).map_err(|e| io(d, e))?;
    }
    let path = by256.join(&got.sha256);
    std::fs::rename(tmp, &path).map_err(|e| io(&path, e))?;
    let alias = by512.join(&got.sha512_hex);
    let _ = std::fs::remove_file(&alias);
    std::fs::hard_link(&path, &alias).map_err(|e| io(&alias, e))?;
    Ok(Fetched {
        path,
        sha256: got.sha256,
        integrity: got.integrity,
        size: got.size,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unique() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn io(path: &Path, e: std::io::Error) -> Error {
    msg(format!("{}: {e}", path.display()))
}

fn msg(s: impl Into<String>) -> Error {
    crate::msg(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"hello, can\n";

    fn digests_of(bytes: &[u8]) -> (String, String) {
        let mut h = Hashes::default();
        h.update(bytes);
        let g = h.finish();
        (g.sha256, g.integrity)
    }

    fn setup() -> (tempfile::TempDir, PathBuf, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src.txt");
        std::fs::write(&src, TEXT).expect("write");
        let url = format!("file://{}", src.display());
        (dir, src, url)
    }

    const FILES: Options = Options {
        allow_file_urls: true,
        max_bytes: MAX_DOWNLOAD,
    };

    #[test]
    fn a_matching_file_is_fetched_and_cached_under_both_digests() {
        let (dir, _src, url) = setup();
        let cache = dir.path().join("cache");
        let (sha256, integrity) = digests_of(TEXT);
        let got = fetch(&url, &Expect::Sha256(sha256.clone()), &cache, FILES).expect("fetch");
        assert_eq!(got.sha256, sha256);
        assert_eq!(got.integrity, integrity);
        assert_eq!(std::fs::read(&got.path).expect("read"), TEXT);
        // By npm's integrity too, from the cache (the source is gone).
        std::fs::remove_file(dir.path().join("src.txt")).expect("rm");
        let again = fetch(&url, &Expect::Integrity(integrity), &cache, FILES).expect("cached");
        assert_eq!(again.path, got.path);
    }

    #[test]
    fn a_mismatch_is_refused_and_leaves_nothing() {
        let (dir, _src, url) = setup();
        let cache = dir.path().join("cache");
        let wrong = "0".repeat(64);
        let e = fetch(&url, &Expect::Sha256(wrong), &cache, FILES).expect_err("refused");
        assert!(e.to_string().contains("doesn't match the lock"), "{e}");
        assert!(!cache.join("sha256").exists(), "nothing stored");
        assert_eq!(std::fs::read_dir(cache.join("tmp")).expect("ls").count(), 0);
    }

    #[test]
    fn integrity_mismatches_and_half_cached_files() {
        let (dir, src, url) = setup();
        let cache = dir.path().join("cache");
        let (sha256, integrity) = digests_of(TEXT);
        let (_, other) = digests_of(b"something else");
        let e = fetch(&url, &Expect::Integrity(other), &cache, FILES).expect_err("refused");
        assert!(e.to_string().contains("SHA-512 is"), "{e}");
        // Cached under both names; lose the SHA-256 one: a SHA-512 lookup brings it back.
        let got = fetch(&url, &Expect::Integrity(integrity.clone()), &cache, FILES).expect("fetch");
        std::fs::remove_file(&got.path).expect("rm");
        std::fs::remove_file(&src).expect("rm source");
        let again = fetch(&url, &Expect::Integrity(integrity), &cache, FILES).expect("cached");
        assert_eq!(again.sha256, sha256);
        assert!(again.path.is_file());
        // Larger than the limit: refused while copying.
        let tiny = Options {
            max_bytes: 4,
            ..FILES
        };
        std::fs::write(&src, TEXT).expect("write");
        let e = fetch(&url, &Expect::Anything, &dir.path().join("c2"), tiny).expect_err("big");
        assert!(e.to_string().contains("is larger than 4 bytes"), "{e}");
        // A file:// source that isn't there.
        let gone = format!("file://{}/nope", dir.path().display());
        let e = fetch(&gone, &Expect::Anything, &cache, FILES).expect_err("missing");
        assert!(e.to_string().contains("nope"), "{e}");
    }

    #[test]
    fn a_tampered_cache_entry_is_dropped_and_fetched_again() {
        let (dir, _src, url) = setup();
        let cache = dir.path().join("cache");
        let (sha256, _) = digests_of(TEXT);
        let got = fetch(&url, &Expect::Sha256(sha256.clone()), &cache, FILES).expect("fetch");
        // Break the hard-link sharing first so the source stays intact, then tamper.
        std::fs::remove_file(&got.path).expect("rm");
        std::fs::write(&got.path, b"evil\n").expect("tamper");
        let again = fetch(&url, &Expect::Sha256(sha256), &cache, FILES).expect("refetch");
        assert_eq!(std::fs::read(&again.path).expect("read"), TEXT);
    }

    #[test]
    fn only_https_unless_files_are_allowed() {
        let (dir, _src, url) = setup();
        let cache = dir.path().join("cache");
        for u in [url.as_str(), "http://example.com/x", "ftp://example.com/x"] {
            let e = fetch(u, &Expect::Anything, &cache, Options::default()).expect_err(u);
            assert!(e.to_string().contains("only https://"), "{e}");
        }
        assert!(fetch(&url, &Expect::Anything, &cache, FILES).is_ok());
    }

    /// Needs the network: `cargo test -p cant-registry -- --ignored https`.
    #[test]
    #[ignore = "needs the network"]
    fn https_downloads_follow_redirects_and_verify() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = dir.path().join("cache");
        // GitHub release assets redirect to another host, over HTTPS.
        let url = "https://github.com/github/github-mcp-server/releases/download/v2.3.0/github-mcp-server_2.3.0_checksums.txt";
        let got = fetch(url, &Expect::Anything, &cache, Options::default()).expect("download");
        let text = std::fs::read_to_string(&got.path).expect("read");
        assert!(
            text.contains("github-mcp-server_Linux_arm64.tar.gz"),
            "{text}"
        );
        // Pinned now: the same digest comes from the cache; another is refused.
        let again = fetch(
            url,
            &Expect::Sha256(got.sha256.clone()),
            &cache,
            Options::default(),
        );
        assert_eq!(again.expect("cached").path, got.path);
        let wrong = fetch(
            url,
            &Expect::Sha256("0".repeat(64)),
            &cache,
            Options::default(),
        );
        assert!(wrong.is_err());
        // A missing release: the HTTP status is the error.
        let e = fetch(
            "https://github.com/github/github-mcp-server/releases/download/v0.0.0-none/x",
            &Expect::Anything,
            &cache,
            Options::default(),
        )
        .expect_err("404");
        assert!(e.to_string().contains("HTTP 404"), "{e}");
        // No such host, and a download larger than the limit.
        let e = fetch(
            "https://nonexistent.invalid/x",
            &Expect::Anything,
            &cache,
            Options::default(),
        )
        .expect_err("no host");
        assert!(e.to_string().contains("nonexistent.invalid"), "{e}");
        let tiny = Options {
            max_bytes: 16,
            ..Options::default()
        };
        let e = fetch(url, &Expect::Anything, &dir.path().join("c3"), tiny).expect_err("big");
        assert!(e.to_string().contains("is larger than 16 bytes"), "{e}");
    }

    #[test]
    fn timeouts_rate_limits_and_server_errors_are_transient() {
        for code in [408, 429, 500, 502, 503, 504, 618] {
            assert!(transient_status(code), "{code}");
        }
        for code in [400, 401, 403, 404, 410, 451, 499] {
            assert!(!transient_status(code), "{code}");
        }
    }

    /// Runs [`retrying`] over `results` (one per attempt), recording the waits and reports.
    fn run_retrying(
        results: Vec<Result<(), Failed>>,
    ) -> (Result<(), Error>, usize, Vec<u64>, Vec<String>) {
        let results = std::cell::RefCell::new(results.into_iter());
        let attempts = std::cell::Cell::new(0);
        let mut waits = Vec::new();
        let reports = std::cell::RefCell::new(Vec::new());
        let report = |e: crate::Event| {
            if let crate::Event::Retry { what, error, wait } = e {
                reports
                    .borrow_mut()
                    .push(format!("{what}: {error}; {}s", wait.as_secs()));
            }
        };
        let result = retrying(
            "https://example.com/x",
            &report,
            |w| waits.push(w.as_secs()),
            || {
                attempts.set(attempts.get() + 1);
                results.borrow_mut().next().expect("an attempt too many")
            },
        );
        (result, attempts.get(), waits, reports.into_inner())
    }

    fn flaky() -> Result<(), Failed> {
        Err(Failed::Transient("HTTP 618 <unknown status code>".into()))
    }

    #[test]
    fn transient_failures_are_retried_with_doubling_waits() {
        let (result, attempts, waits, reports) = run_retrying(vec![flaky(), flaky(), Ok(())]);
        assert!(result.is_ok());
        assert_eq!(attempts, 3);
        assert_eq!(waits, [1, 2]);
        assert_eq!(
            reports,
            [
                "https://example.com/x: HTTP 618 <unknown status code>; 1s",
                "https://example.com/x: HTTP 618 <unknown status code>; 2s",
            ]
        );
    }

    #[test]
    fn retries_give_up_after_four_and_name_the_url() {
        let (result, attempts, waits, reports) =
            run_retrying((0..=RETRIES).map(|_| flaky()).collect());
        let e = result.expect_err("gave up");
        assert_eq!(
            e.to_string(),
            "https://example.com/x: HTTP 618 <unknown status code>"
        );
        assert_eq!(attempts, 5);
        assert_eq!(waits, [1, 2, 4, 8]);
        assert_eq!(reports.len(), 4);
    }

    #[test]
    fn fatal_failures_are_not_retried() {
        let (result, attempts, waits, reports) = run_retrying(vec![Err(Failed::Fatal(msg(
            "https://example.com/x: HTTP 404 Not Found",
        )))]);
        assert!(result.expect_err("fatal").to_string().contains("HTTP 404"));
        assert_eq!(attempts, 1);
        assert!(waits.is_empty() && reports.is_empty());
    }

    #[test]
    fn bad_expectations_are_refused() {
        for e in [
            Expect::Sha256("ABC".into()),
            Expect::Sha256("A".repeat(64)),
            Expect::Integrity("sha1-abc".into()),
            Expect::Integrity("sha512-not base64!".into()),
        ] {
            assert!(Wanted::from(&e).is_err(), "{e:?}");
        }
    }
}
