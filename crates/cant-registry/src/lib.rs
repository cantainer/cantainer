//! Pushing cans to OCI registries and pulling them (`design/CANS.md` §6, `spec/can-format.md`).
//!
//! - [`push`] uploads a can's layout directory: blobs the registry doesn't have yet, then each
//!   platform manifest by digest, then the can's index under the tag. Manifests are sent as the
//!   exact bytes `cant pack` wrote, so their digests in the registry are the digests in the
//!   layout.
//! - [`pull`] fetches the index, this machine's manifest, the manifest's config, tree and SBOM,
//!   and only the file blobs missing from the local store, then installs the can through
//!   `cant_pack::install`, which checks every blob against its digest.
//! - A reference such as `ghcr.io/cantainer/grep:3.11` is only recognised when its first part
//!   is a registry host (`ghcr.io`, `localhost:5000`): it can never be mistaken for a cant name
//!   or a file, and `oci-client`'s Docker Hub defaults (`grep` → `docker.io/library/grep`) never
//!   apply.
//!
//! Pulling (which installs into the store) is Linux-only, like running cans.
//!
//! Blobs move [`CONCURRENT`] at a time, and both directions report [`Event`]s to a callback so
//! the CLI can show progress. Transient failures (timeouts, connection errors, 5xx, 429) are
//! retried with backoff and reported; authorisation failures are not. An interrupted pull
//! resumes: its staging directory is named after the can's index and keeps verified blobs.
//!
//! The registry client is async; this crate runs it on a single-threaded runtime of its own, so
//! the rest of `cant` stays synchronous. TLS is rustls with the `ring` provider.

#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod catalog;
pub mod fetch;
pub mod meta;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod signed;
pub mod sigstore;
pub mod trust;

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use futures_util::{StreamExt as _, TryStreamExt as _};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use cant_pack::layout::this_platform;
use cant_pack::layout::{
    ARTIFACT_TYPE, Descriptor, INDEX_MEDIA_TYPE, ImageIndex, ImageManifest, MANIFEST_MEDIA_TYPE,
};
use cant_store::Digest;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use cant_store::FsStore;
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, RegistryOperation};

pub use oci_client::Reference;

/// How many blobs are uploaded or downloaded at once.
pub const CONCURRENT: usize = 16;

/// How many times a transient failure is retried (waiting about 1, 2, 4, 8 s, with jitter).
const RETRIES: u32 = 4;

/// How many times a registry's "too many requests" (429) is retried, waiting about 2, 4, … 60 s:
/// a registry that rate-limits a large push should slow it down, not fail it.
const RATE_LIMIT_RETRIES: u32 = 8;

/// While a registry rate-limits us, every transfer of this process waits until this moment
/// before its next request, so 16 transfers don't keep knocking on its door.
static PAUSE: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// What a push or pull is doing, for progress output.
#[derive(Debug, Clone)]
pub enum Event {
    /// About to move `blobs` blobs (`bytes` in all), some of which may already be there.
    Start { blobs: usize, bytes: u64 },
    /// One blob is done: moved (`reused: false`), or already in the registry or the store.
    Blob { bytes: u64, reused: bool },
    /// A transient failure; trying again after `wait`.
    Retry {
        what: String,
        error: String,
        wait: Duration,
    },
}

/// Receives [`Event`]s. Called on the thread that called [`push`] or [`pull`].
pub type Report<'a> = &'a dyn Fn(Event);

/// Largest manifest or index accepted from a registry.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const MAX_MANIFEST: usize = 4 << 20;

/// Errors talking to a registry or handling what it sent.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Pack(#[from] cant_pack::Error),
    #[error(transparent)]
    Store(#[from] cant_store::StoreError),
    #[error("registry: {}", explain(.0))]
    Registry(#[from] oci_client::errors::OciDistributionError),
}

/// A registry error in plain words.
fn explain(e: &oci_client::errors::OciDistributionError) -> String {
    use oci_client::errors::OciDistributionError as E;
    match e {
        E::UnauthorizedError { url } => {
            format!("not authorised (check CANT_REGISTRY_USER and CANT_REGISTRY_TOKEN): {url}")
        }
        E::AuthenticationFailure { status, reason } => format!(
            "authentication failed (HTTP {status}; check CANT_REGISTRY_USER and CANT_REGISTRY_TOKEN): {reason}"
        ),
        E::RequestError(r) if r.is_timeout() => {
            let url = r.url().map_or(String::new(), |u| format!(": {u}"));
            format!("the registry stopped answering (timed out){url}")
        }
        E::ServerError { code: 429, .. } => "rate limited by the registry (429)".into(),
        E::ServerError { code, message, .. } => format!("the registry answered {code}: {message}"),
        other => other.to_string(),
    }
}

/// Whether trying again may help: timeouts, connection errors, 5xx and 429. Never auth errors.
fn transient(e: &Error) -> bool {
    use oci_client::errors::OciDistributionError as E;
    match e {
        Error::Registry(E::RequestError(r)) => !r.is_builder() && !r.is_redirect(),
        Error::Registry(E::ServerError { code, .. }) => *code == 429 || *code >= 500,
        // oci-client 0.20 keeps the HTTP status of an error envelope too.
        Error::Registry(E::RegistryError { code, .. }) if *code == 429 || *code >= 500 => true,
        Error::Registry(E::RegistryError { envelope, .. }) => envelope
            .errors
            .iter()
            .any(|x| x.code == oci_client::errors::OciErrorCode::Toomanyrequests),
        _ => false,
    }
}

/// Runs `op` until it succeeds, retrying transient failures with backoff ([`RETRIES`]).
async fn retry<T, F, Fut>(what: &str, report: Report<'_>, op: F) -> Result<T, Error>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, Error>>,
{
    use backon::Retryable as _;
    // Exponential from 1 s (doubled for a rate limit), capped at 60 s, with jitter so parallel
    // transfers don't all retry at the same instant.
    let backoff = backon::ExponentialBuilder::new()
        .with_min_delay(Duration::from_secs(1))
        .with_max_delay(Duration::from_secs(60))
        .with_factor(2.0)
        .with_max_times(RATE_LIMIT_RETRIES as usize)
        .with_jitter();
    let tried = std::cell::Cell::new(0u32);
    (|| async {
        pause().await;
        op().await
    })
    .retry(backoff)
    .sleep(tokio::time::sleep)
    .when(|e| transient(e) && tried.get() < retries(e))
    .adjust(|e, wait| wait.map(|w| adjusted(e, w)))
    .notify(|e, wait| {
        tried.set(tried.get() + 1);
        report(Event::Retry {
            what: what.to_string(),
            error: e.to_string(),
            wait,
        });
    })
    .await
}

/// The wait before a retry: a rate limit waits twice as long (at most 60 s), and makes every
/// transfer of this process wait as long ([`PAUSE`]).
fn adjusted(e: &Error, wait: Duration) -> Duration {
    if !rate_limited(e) {
        return wait;
    }
    let wait = rate_limit_wait(wait);
    let until = std::time::Instant::now() + wait;
    if let Ok(mut p) = PAUSE.lock()
        && p.is_none_or(|t| t < until)
    {
        *p = Some(until);
    }
    wait
}

/// A rate limit waits twice the usual backoff, at most 60 s.
fn rate_limit_wait(wait: Duration) -> Duration {
    (wait * 2).min(Duration::from_secs(60))
}

/// Waits out a pause another transfer started (see [`PAUSE`]).
async fn pause() {
    let until = PAUSE.lock().ok().and_then(|p| *p);
    if let Some(t) = until {
        let now = std::time::Instant::now();
        if t > now {
            tokio::time::sleep(t - now).await;
        }
    }
}

/// Whether the registry said "too many requests".
fn rate_limited(e: &Error) -> bool {
    use oci_client::errors::OciDistributionError as E;
    match e {
        Error::Registry(E::ServerError { code: 429, .. } | E::RegistryError { code: 429, .. }) => {
            true
        }
        Error::Registry(E::RegistryError { envelope, .. }) => envelope
            .errors
            .iter()
            .any(|x| x.code == oci_client::errors::OciErrorCode::Toomanyrequests),
        _ => false,
    }
}

fn retries(e: &Error) -> u32 {
    if rate_limited(e) {
        RATE_LIMIT_RETRIES
    } else {
        RETRIES
    }
}

fn msg(s: impl Into<String>) -> Error {
    Error::Msg(s.into())
}

/// Whether `s` is meant as a registry reference: `HOST/REPOSITORY[:TAG][@DIGEST]`, where HOST
/// has a dot or a port, or is `localhost`.
pub fn is_reference(s: &str) -> bool {
    let Some((host, rest)) = s.split_once('/') else {
        return false;
    };
    !rest.is_empty()
        && (host.contains('.') || host.contains(':') || host == "localhost")
        && !host.starts_with('.')
        && !s.starts_with('/')
}

/// Parses a registry reference (see [`is_reference`]).
pub fn parse(s: &str) -> Result<Reference, Error> {
    if !is_reference(s) {
        return Err(msg(format!(
            "`{s}` is not a registry reference (expected HOST/NAME:TAG, e.g. ghcr.io/cantainer/grep:3.11)"
        )));
    }
    s.parse::<Reference>()
        .map_err(|e| msg(format!("`{s}` is not a valid reference: {e}")))
}

/// Credentials from `CANT_REGISTRY_USER` and `CANT_REGISTRY_TOKEN`, or anonymous.
pub fn credentials() -> RegistryAuth {
    auth(
        std::env::var("CANT_REGISTRY_USER").ok(),
        std::env::var("CANT_REGISTRY_TOKEN").ok(),
    )
}

/// Basic authentication when both a user and a token are given, else anonymous.
fn auth(user: Option<String>, token: Option<String>) -> RegistryAuth {
    match (user, token) {
        (Some(user), Some(token)) if !user.is_empty() && !token.is_empty() => {
            RegistryAuth::Basic(user, token)
        }
        _ => RegistryAuth::Anonymous,
    }
}

/// Registries on this machine are spoken to over plain HTTP; everything else needs HTTPS.
fn is_local(registry: &str) -> bool {
    let host = registry.rsplit_once(':').map_or(registry, |(h, _)| h);
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// How long a connection may take to open.
pub(crate) const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a registry or download server may send nothing while `cant` waits to read. Without
/// it, a connection that stops answering waits forever (a push stalled for 73 minutes on
/// 2026-12-25); with it, the request fails as a timeout and is tried again ([`retry`]). It's
/// reset by every read, so a slow transfer that keeps going is never cut.
pub(crate) const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

fn client(reference: &Reference) -> Client {
    client_with(reference, true)
}

/// `monolithic`: one POST and one PUT per blob, not POST, PATCH(es), PUT (a can has a blob per
/// file). oci-client refuses an empty blob that way, so those go through a chunked client.
fn client_with(reference: &Reference, monolithic: bool) -> Client {
    client_timed(reference, monolithic, READ_TIMEOUT)
}

fn client_timed(reference: &Reference, monolithic: bool, read: std::time::Duration) -> Client {
    // Errors only if a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let registry = reference.resolve_registry().to_string();
    let protocol = if is_local(&registry) {
        ClientProtocol::HttpsExcept(vec![registry])
    } else {
        ClientProtocol::Https
    };
    Client::new(ClientConfig {
        protocol,
        use_monolithic_push: monolithic,
        connect_timeout: Some(CONNECT_TIMEOUT),
        read_timeout: Some(read),
        ..ClientConfig::default()
    })
}

fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| msg(format!("can't start the registry client: {e}")))
}

fn read_blob(layout: &Path, desc: &Descriptor) -> Result<Vec<u8>, Error> {
    let d: Digest = desc
        .digest
        .parse()
        .map_err(|_| msg(format!("bad digest {}", desc.digest)))?;
    let path = layout.join("blobs/sha256").join(d.hex());
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(desc.size + 1).read_to_end(&mut bytes))
        .map_err(|e| msg(format!("{}: {e}", path.display())))?;
    if bytes.len() as u64 != desc.size || Digest::of_bytes(&bytes) != d {
        return Err(msg(format!(
            "{}: doesn't match its descriptor",
            path.display()
        )));
    }
    Ok(bytes)
}

fn json<T: serde::de::DeserializeOwned>(bytes: &[u8], what: &str) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|e| msg(format!("{what}: {e}")))
}

/// What [`push`] did.
#[derive(Debug)]
pub struct Pushed {
    /// Digest of the can's index, which the tag points at.
    pub digest: String,
    /// Blobs uploaded, and blobs the registry already had.
    pub uploaded: usize,
    pub skipped: usize,
}

/// Whether `tag` is a valid OCI tag (distribution spec: `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`).
pub fn is_tag(tag: &str) -> bool {
    let mut chars = tag.chars();
    tag.len() <= 128
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Pushes the can in the layout directory `layout` to `reference` (which needs a tag), then
/// points each of `tags` in the same repository at it too: one manifest request per tag, no
/// blob checks (`2.4.1` plus `2.4`, `2` and `latest`).
pub fn push(
    layout: &Path,
    reference: &Reference,
    tags: &[String],
    auth: &RegistryAuth,
    report: Report<'_>,
) -> Result<Pushed, Error> {
    if reference.tag().is_none() || reference.digest().is_some() {
        return Err(msg(
            "push needs a tag, e.g. ghcr.io/you/grep:3.11, and no digest",
        ));
    }
    if let Some(bad) = tags.iter().find(|t| !is_tag(t)) {
        return Err(msg(format!(
            "`{bad}` isn't a tag (letters, digits, `_`, `.` and `-`, not starting with `.` or `-`, at most 128)"
        )));
    }
    let top: ImageIndex = json(
        &std::fs::read(layout.join("index.json"))
            .map_err(|e| msg(format!("{}: {e}", layout.display())))?,
        "index.json",
    )?;
    let [entry] = top.manifests.as_slice() else {
        return Err(msg("index.json must point at exactly one can"));
    };
    if entry.media_type != INDEX_MEDIA_TYPE {
        return Err(msg("expected a can index in index.json"));
    }
    let index_bytes = read_blob(layout, entry)?;
    let index: ImageIndex = json(&index_bytes, "can index")?;
    if index.artifact_type.as_deref() != Some(ARTIFACT_TYPE) {
        return Err(msg("not a can"));
    }
    let client = client(reference);
    let chunked = client_with(reference, false);
    let rt = runtime()?;
    rt.block_on(async {
        for c in [&client, &chunked] {
            retry("signing in", report, || async {
                Ok(c.auth(reference, auth, RegistryOperation::Push).await?)
            })
            .await?;
        }
        let mut manifests = Vec::with_capacity(index.manifests.len());
        // Every blob once, though platforms share most of them.
        let mut blobs: Vec<Descriptor> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for m in &index.manifests {
            let manifest_bytes = read_blob(layout, m)?;
            let manifest: ImageManifest = json(&manifest_bytes, "manifest")?;
            for blob in std::iter::once(&manifest.config).chain(&manifest.layers) {
                if seen.insert(blob.digest.clone()) {
                    blobs.push(blob.clone());
                }
            }
            manifests.push((m, manifest_bytes));
        }
        report(Event::Start {
            blobs: blobs.len(),
            bytes: blobs.iter().map(|b| b.size).sum(),
        });
        let (client, chunked, layout) = (&client, &chunked, layout);
        let moved: Vec<bool> = futures_util::stream::iter(blobs.iter().map(|blob| async move {
            let what = format!("blob {}", blob.digest);
            let there = retry(&what, report, || async {
                Ok(client.blob_exists(reference, &blob.digest).await?)
            })
            .await?;
            if !there {
                let bytes = bytes::Bytes::from(read_blob(layout, blob)?);
                let c = if bytes.is_empty() { chunked } else { client };
                retry(&what, report, || async {
                    Ok(c.push_blob(reference, bytes.clone(), &blob.digest).await?)
                })
                .await
                .map_err(|e| msg(format!("uploading {what}: {e}")))?;
            }
            report(Event::Blob {
                bytes: blob.size,
                reused: there,
            });
            Ok::<_, Error>(!there)
        }))
        .buffer_unordered(CONCURRENT)
        .try_collect()
        .await?;
        let uploaded = moved.iter().filter(|m| **m).count();
        let skipped = moved.len() - uploaded;
        for (m, manifest_bytes) in manifests {
            retry("the platform manifest", report, || async {
                Ok(client
                    .push_manifest_raw(
                        &reference.clone_with_digest(m.digest.clone()),
                        manifest_bytes.clone(),
                        http::HeaderValue::from_static(MANIFEST_MEDIA_TYPE),
                    )
                    .await?)
            })
            .await?;
        }
        retry("the can's index", report, || async {
            Ok(client
                .push_manifest_raw(
                    reference,
                    index_bytes.clone(),
                    http::HeaderValue::from_static(INDEX_MEDIA_TYPE),
                )
                .await?)
        })
        .await?;
        for tag in tags {
            let tagged = Reference::with_tag(
                reference.registry().to_string(),
                reference.repository().to_string(),
                tag.clone(),
            );
            retry(&format!("the tag {tag}"), report, || async {
                Ok(client
                    .push_manifest_raw(
                        &tagged,
                        index_bytes.clone(),
                        http::HeaderValue::from_static(INDEX_MEDIA_TYPE),
                    )
                    .await?)
            })
            .await?;
        }
        Ok(Pushed {
            digest: entry.digest.clone(),
            uploaded,
            skipped,
        })
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// What a registry holds for a can, read without pulling it: for catalogs (`cant catalog
/// build`). Nothing here is checked against a signature; [`pull`] checks the can itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// The digest the reference resolves to: the can's index.
    pub index: String,
    /// Each platform: `os/arch`, its image manifest's digest, and the bytes a pull of it
    /// downloads (its config and layers).
    pub platforms: Vec<(String, String, u64)>,
    /// The repository's other tags that resolve to the same index (`latest`, `2`), sorted.
    pub same: Vec<String>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Most tags [`remote`] compares with the reference.
pub const MAX_TAGS: usize = 200;

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// The can at `reference`: its index, platforms and the tags that name it too.
pub fn remote(
    reference: &Reference,
    auth: &RegistryAuth,
    report: Report<'_>,
) -> Result<Remote, Error> {
    let client = client(reference);
    runtime()?.block_on(async {
        let (top_bytes, index) = manifest_at(
            &client,
            reference,
            auth,
            reference.digest(),
            &[INDEX_MEDIA_TYPE],
            report,
        )
        .await?;
        let top: ImageIndex = json(&top_bytes, "can index")?;
        if top.artifact_type.as_deref() != Some(ARTIFACT_TYPE) {
            return Err(msg(format!("{reference} is not a can")));
        }
        let mut platforms = Vec::with_capacity(top.manifests.len());
        for m in &top.manifests {
            let Some(p) = &m.platform else { continue };
            let (bytes, _) = manifest_at(
                &client,
                &reference.clone_with_digest(m.digest.clone()),
                auth,
                Some(&m.digest),
                &[MANIFEST_MEDIA_TYPE],
                report,
            )
            .await?;
            let doc: ImageManifest = json(&bytes, "manifest")?;
            let size = std::iter::once(&doc.config)
                .chain(&doc.layers)
                .map(|d| d.size)
                .sum();
            platforms.push((
                format!("{}/{}", p.os, p.architecture),
                m.digest.clone(),
                size,
            ));
        }
        let tags = retry(&format!("the tags of {reference}"), report, || async {
            Ok(client.list_tags(reference, auth, None, None).await?)
        })
        .await?
        .tags;
        let mut same = Vec::new();
        for tag in tags
            .iter()
            .filter(|t| Some(t.as_str()) != reference.tag())
            .take(MAX_TAGS)
        {
            let r = Reference::with_tag(
                reference.registry().to_string(),
                reference.repository().to_string(),
                tag.clone(),
            );
            let digest = retry(&format!("{r}"), report, || async {
                Ok(client.fetch_manifest_digest(&r, auth).await?)
            })
            .await?;
            if digest == index {
                same.push(tag.clone());
            }
        }
        same.sort();
        Ok(Remote {
            index,
            platforms,
            same,
        })
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// What [`pull`] did.
#[derive(Debug)]
pub struct Pulled {
    pub can: cant_pack::install::Installed,
    /// Digest of what the reference points at (the can's index).
    pub digest: String,
    pub downloaded: usize,
    pub reused: usize,
    /// How its signature was checked.
    pub signature: signed::Record,
    /// The scan reports attached to it, signed by its signer (for every platform: the caller
    /// keeps those about this one), and why others were left out.
    pub reports: Vec<signed::PulledReport>,
    pub skipped_reports: Vec<String>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn manifest_at(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
    expected: Option<&str>,
    accept: &[&str],
    report: Report<'_>,
) -> Result<(Vec<u8>, String), Error> {
    let (bytes, _) = retry(&format!("the manifest of {reference}"), report, || async {
        Ok(client.pull_manifest_raw(reference, auth, accept).await?)
    })
    .await?;
    if bytes.len() > MAX_MANIFEST {
        return Err(msg("manifest too large"));
    }
    let digest = Digest::of_bytes(&bytes).to_string();
    if let Some(expected) = expected
        && digest != expected
    {
        return Err(msg(format!("registry sent {digest} for {expected}")));
    }
    Ok((bytes.to_vec(), digest))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Pulls `reference` and installs it under the data directory `data` (`store/`, `cans/`).
///
/// First, before any blob, the can's signature is checked as the trust `policy`'s entry for
/// its repository asks (Sigstore's trust root is cached in `data/sigstore`); a can the policy
/// doesn't accept isn't downloaded.
///
/// Blobs are downloaded into `data/.pull-<index digest>/`. If the pull fails or is
/// interrupted, that directory stays, and pulling the same can again keeps the blobs in it that
/// still match their digests. It is removed once the can is installed.
pub fn pull(
    reference: &Reference,
    data: &Path,
    auth: &RegistryAuth,
    policy: &trust::Policy,
    report: Report<'_>,
) -> Result<Pulled, Error> {
    let store =
        FsStore::open(&data.join("store")).map_err(|e| msg(format!("{}: {e}", data.display())))?;
    // Shared with other pulls and runs; `cant gc` waits for it (cant_pack::gc).
    let _store_lock = cant_pack::gc::lock_store(data, cant_pack::gc::Mode::Shared, || {})
        .map_err(|e| msg(e.to_string()))?;
    let (staging, digest, downloaded, reused, (signature, reports, skipped_reports), _lock) =
        pull_into(reference, &store, data, auth, policy, report)?;
    let can = cant_pack::install::install(&staging, data)?;
    let _ = std::fs::remove_dir_all(&staging);
    let pulled = Pulled {
        can,
        digest,
        downloaded,
        reused,
        signature,
        reports,
        skipped_reports,
    };
    record_ref(data, reference, &pulled)?;
    Ok(pulled)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Writes a file whole: readers (another `cant` running the can) see the old content or the
/// new, never part of it.
pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let fail = |e: std::io::Error| msg(format!("{}: {e}", path.display()));
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(fail)?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Waits for, then holds, the lock on pulling one can (`data/locks/<index hex>`): two `cant`s
/// pulling the same can at once (two first runs) take turns instead of writing the same
/// staging files. Released when the returned file is dropped.
fn lock(data: &Path, index_hex: &str) -> Result<std::fs::File, Error> {
    let dir = data.join("locks");
    std::fs::create_dir_all(&dir).map_err(|e| msg(format!("{}: {e}", dir.display())))?;
    let path = dir.join(index_hex);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| msg(format!("{}: {e}", path.display())))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|e| msg(format!("locking {}: {e}", path.display())))?;
    Ok(file)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Downloads into a layout directory `data/.pull-<index digest>`: the documents, and only the
/// file blobs the store doesn't have. Returns the directory, the index digest, the counts and
/// the signature check.
#[allow(clippy::type_complexity)]
fn pull_into(
    reference: &Reference,
    store: &FsStore,
    data: &Path,
    auth: &RegistryAuth,
    policy: &trust::Policy,
    report: Report<'_>,
) -> Result<
    (
        std::path::PathBuf,
        String,
        usize,
        usize,
        (signed::Record, Vec<signed::PulledReport>, Vec<String>),
        std::fs::File,
    ),
    Error,
> {
    let client = client(reference);
    let rt = runtime()?;
    rt.block_on(async {
        let (top_bytes, top_digest) = manifest_at(
            &client,
            reference,
            auth,
            reference.digest(),
            &[INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE],
            report,
        )
        .await?;
        let top: ImageIndex = json(&top_bytes, "can index")?;
        if top.artifact_type.as_deref() != Some(ARTIFACT_TYPE) {
            return Err(msg(format!("{reference} is not a can")));
        }
        let signature =
            signed::check(&client, reference, auth, &top_digest, policy, data, report).await?;
        let (reports, skipped_reports) =
            signed::reports(&client, reference, auth, &top_digest, policy, data, report).await;
        let platform = this_platform();
        let mdesc = top
            .manifests
            .iter()
            .find(|m| m.platform.as_ref() == Some(&platform))
            .ok_or_else(|| {
                let has: Vec<String> = top
                    .manifests
                    .iter()
                    .filter_map(|m| m.platform.as_ref())
                    .map(|p| format!("{}/{}", p.os, p.architecture))
                    .collect();
                msg(format!(
                    "{reference} has no build for {}/{} (it has {})",
                    platform.os,
                    platform.architecture,
                    if has.is_empty() {
                        "none".to_string()
                    } else {
                        has.join(", ")
                    }
                ))
            })?;
        // Every platform must carry the same manifest (spec §2.1), so fetch each platform's
        // (small) image manifest and compare their configs; blobs come only for this one.
        let mut manifest_bytes = None;
        let mut configs = Vec::with_capacity(top.manifests.len());
        // Installing reads every platform's manifest (to check they're the same), so all are
        // kept, not only this machine's.
        let mut platform_manifests = Vec::with_capacity(top.manifests.len());
        for m in &top.manifests {
            let (bytes, _) = manifest_at(
                &client,
                &reference.clone_with_digest(m.digest.clone()),
                auth,
                Some(&m.digest),
                &[MANIFEST_MEDIA_TYPE],
                report,
            )
            .await?;
            let doc: ImageManifest = json(&bytes, "manifest")?;
            configs.push(doc.config.digest);
            if m.digest == mdesc.digest {
                manifest_bytes = Some(bytes.clone());
            }
            platform_manifests.push((m.digest.clone(), bytes));
        }
        // Equal configs settle it; configs that differ (a darwin build's `[pack]`) are fetched,
        // kept for the install to compare again, and must declare the same rights.
        let mut config_blobs = Vec::new();
        if configs.iter().any(|c| *c != configs[0]) {
            for digest in &configs {
                let d: Digest = digest
                    .parse()
                    .map_err(|_| msg(format!("bad digest {digest}")))?;
                let bytes = retry("a platform's manifest", report, || async {
                    let mut bytes = Vec::new();
                    client
                        .pull_blob(reference, digest.as_str(), &mut bytes)
                        .await?;
                    Ok(bytes)
                })
                .await?;
                if Digest::of_bytes(&bytes) != d {
                    return Err(msg(format!(
                        "{reference}: a manifest doesn't match its digest"
                    )));
                }
                config_blobs.push((d, bytes));
            }
            let bytes: Vec<Vec<u8>> = config_blobs.iter().map(|(_, b)| b.clone()).collect();
            cant_pack::layout::same_rights(&bytes).map_err(|e| msg(format!("{reference}: {e}")))?;
        }
        let manifest_bytes = manifest_bytes.expect("this platform's manifest is in the index");
        let manifest: ImageManifest = json(&manifest_bytes, "manifest")?;
        let hex = |d: &str| d.trim_start_matches("sha256:").to_string();
        let staging = data.join(format!(".pull-{}", hex(&top_digest)));
        // Held until the can is installed and its reference recorded (by `pull`).
        let lock = lock(data, &hex(&top_digest))?;
        let blobs = staging.join("blobs/sha256");
        std::fs::create_dir_all(&blobs).map_err(|e| msg(format!("{}: {e}", blobs.display())))?;
        write(
            &staging.join("oci-layout"),
            b"{\"imageLayoutVersion\":\"1.0.0\"}\n",
        )?;
        write(&blobs.join(hex(&top_digest)), &top_bytes)?;
        for (digest, bytes) in &platform_manifests {
            write(&blobs.join(hex(digest)), bytes)?;
        }
        for (digest, bytes) in &config_blobs {
            write(&blobs.join(digest.hex()), bytes)?;
        }

        // The tree first: it says which files each bundle holds, so a bundle whose files are all
        // in the store already (another can has the same package version) isn't downloaded.
        let tree_desc = manifest
            .layers
            .first()
            .ok_or_else(|| msg(format!("{reference}: the can has no tree")))?;
        let tree_digest: Digest = tree_desc
            .digest
            .parse()
            .map_err(|_| msg(format!("bad digest {}", tree_desc.digest)))?;
        let tree_path = blobs.join(tree_digest.hex());
        retry("the tree", report, || async {
            let file = tokio::fs::File::create(&tree_path)
                .await
                .map_err(|e| msg(format!("{}: {e}", tree_path.display())))?;
            Ok(client
                .pull_blob(reference, tree_desc.digest.as_str(), file)
                .await?)
        })
        .await?;
        if Digest::of_file(&tree_path).ok() != Some(tree_digest) {
            return Err(msg("the tree doesn't match its digest"));
        }
        let tree: cant_pack::tree::Tree = json(
            &std::fs::read(&tree_path).map_err(|e| msg(format!("tree: {e}")))?,
            "tree",
        )?;
        let have_bundle = |bundle: &Digest| {
            let mut files = tree
                .entries
                .iter()
                .filter(|e| {
                    e.bundle
                        .as_ref()
                        .is_some_and(|b| b.digest == bundle.to_string())
                })
                .peekable();
            files.peek().is_some()
                && files.all(|e| {
                    e.digest
                        .as_deref()
                        .and_then(|d| d.parse::<Digest>().ok())
                        .is_some_and(|d| store.has(&d))
                })
        };

        // The config and SBOM are always fetched (the tree is here); file and bundle blobs only
        // if the store lacks what they hold.
        let mut wanted = Vec::new();
        for (i, blob) in std::iter::once(&manifest.config)
            .chain(&manifest.layers)
            .enumerate()
        {
            let d: Digest = blob
                .digest
                .parse()
                .map_err(|_| msg(format!("bad digest {}", blob.digest)))?;
            // The store holds files by their own digest; a compressed layer names it.
            let file: Digest = blob
                .annotations
                .get(cant_pack::layout::FILE_DIGEST_ANNOTATION)
                .and_then(|f| f.parse().ok())
                .unwrap_or(d);
            let have = i > 2
                && if blob
                    .media_type
                    .starts_with(cant_pack::layout::BUNDLE_MEDIA_TYPE)
                {
                    have_bundle(&file)
                } else {
                    store.has(&file)
                };
            // i == 1 is the tree, fetched above.
            if i != 1 && !have && !wanted.iter().any(|(w, _): &(Digest, u64)| *w == d) {
                wanted.push((d, blob.size));
            }
        }
        let all = manifest.layers.len() + 1;
        report(Event::Start {
            blobs: all,
            bytes: std::iter::once(&manifest.config)
                .chain(&manifest.layers)
                .map(|b| b.size)
                .sum(),
        });
        // The tree came first; blobs the store already has are done at once.
        report(Event::Blob {
            bytes: tree_desc.size,
            reused: false,
        });
        for (i, blob) in manifest.layers.iter().enumerate().skip(1) {
            if !wanted.iter().any(|(w, _)| w.to_string() == blob.digest) {
                debug_assert!(i > 1, "the SBOM is always wanted");
                report(Event::Blob {
                    bytes: blob.size,
                    reused: true,
                });
            }
        }
        let (client, blobs) = (&client, &blobs);
        let fetched: Vec<bool> =
            futures_util::stream::iter(wanted.iter().map(|(d, size)| async move {
                let path = blobs.join(d.hex());
                // Left by an interrupted pull of this can, and still right.
                if Digest::of_file(&path).ok().as_ref() == Some(d) {
                    report(Event::Blob {
                        bytes: *size,
                        reused: true,
                    });
                    return Ok(false);
                }
                let part = blobs.join(format!("{}.part", d.hex()));
                let what = format!("blob {d}");
                retry(&what, report, || async {
                    let file = tokio::fs::File::create(&part)
                        .await
                        .map_err(|e| msg(format!("{}: {e}", part.display())))?;
                    Ok(client
                        .pull_blob(reference, d.to_string().as_str(), file)
                        .await?)
                })
                .await
                .map_err(|e| msg(format!("downloading {what}: {e}")))?;
                if Digest::of_file(&part).ok().as_ref() != Some(d) {
                    let _ = std::fs::remove_file(&part);
                    return Err(msg(format!("{what} doesn't match its digest")));
                }
                std::fs::rename(&part, &path)
                    .map_err(|e| msg(format!("{}: {e}", path.display())))?;
                report(Event::Blob {
                    bytes: *size,
                    reused: false,
                });
                Ok::<_, Error>(true)
            }))
            .buffer_unordered(CONCURRENT)
            .try_collect()
            .await?;
        // And the tree, fetched before the rest.
        let downloaded = fetched.iter().filter(|f| **f).count() + 1;
        let reused = all - downloaded;
        let mut entry = Descriptor::new(
            INDEX_MEDIA_TYPE,
            top_digest.parse().map_err(|_| msg("digest"))?,
            top_bytes.len() as u64,
        );
        entry.artifact_type = Some(ARTIFACT_TYPE.into());
        let layout_index = ImageIndex {
            schema_version: 2,
            media_type: INDEX_MEDIA_TYPE.into(),
            artifact_type: None,
            manifests: vec![entry],
            annotations: Default::default(),
        };
        write(
            &staging.join("index.json"),
            &serde_json::to_vec(&layout_index).map_err(|e| msg(e.to_string()))?,
        )?;
        Ok((
            staging,
            top_digest,
            downloaded,
            reused,
            (signature, reports, skipped_reports),
            lock,
        ))
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Where the installed can for `reference` is recorded:
/// `refs/<registry>/<repository>/<tag or digest>`.
fn ref_path(data: &Path, reference: &Reference) -> std::path::PathBuf {
    let name = match (reference.digest(), reference.tag()) {
        (Some(d), _) => d.replace(':', "-"),
        (None, Some(t)) => format!("tag-{t}"),
        (None, None) => "tag-latest".into(),
    };
    data.join("refs")
        .join(reference.resolve_registry())
        .join(reference.repository())
        .join(name)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn record_ref(data: &Path, reference: &Reference, pulled: &Pulled) -> Result<(), Error> {
    let path = ref_path(data, reference);
    std::fs::create_dir_all(path.parent().expect("has parent"))
        .map_err(|e| msg(format!("{}: {e}", path.display())))?;
    pulled.signature.write(&path)?;
    write(
        &path,
        format!("{}\n{}\n", pulled.digest, pulled.can.digest).as_bytes(),
    )
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// How the can a reference was pulled as was signed, if it was pulled (and recorded).
pub fn signature(data: &Path, reference: &Reference) -> Result<Option<signed::Record>, Error> {
    signed::Record::read(&ref_path(data, reference))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// The installed can a reference was pulled as, if it was pulled, and if the trust `policy`
/// as it is now accepts how its signature was checked then. A can pulled by a `cant` that
/// didn't check signatures (0.0.23 and earlier) has no record, and is refused until pulled
/// again.
pub fn installed(
    data: &Path,
    reference: &Reference,
    policy: &trust::Policy,
) -> Result<Option<cant_pack::install::Installed>, Error> {
    let path = ref_path(data, reference);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Ok(None);
    };
    let mut lines = text.lines();
    let (Some(index), Some(manifest)) = (lines.next(), lines.next()) else {
        return Err(msg(format!("{}: corrupt", path.display())));
    };
    let again = format!("cant pull {reference}");
    let record = signed::Record::read(&path)?.ok_or_else(|| {
        msg(format!(
            "it was pulled before cant checked signatures; pull it again: {again}"
        ))
    })?;
    if record.index != index {
        return Err(msg(format!(
            "its signature record doesn't match it; pull it again: {again}"
        )));
    }
    let repository = format!("{}/{}", reference.registry(), reference.repository());
    record.allowed(&repository, policy).map_err(msg)?;
    let d: Digest = manifest
        .parse()
        .map_err(|_| msg(format!("{}: corrupt", path.display())))?;
    let dir = data.join("cans").join(d.hex());
    if !dir.is_dir() {
        return Ok(None);
    }
    Ok(Some(cant_pack::install::open_installed(&dir)?))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// A pin: a reference that was pulled, and the can it stands for until `--refresh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// `registry/repository:tag` or `registry/repository@sha256:…`.
    pub reference: String,
    /// The index digest it was pulled as.
    pub index: String,
    /// This machine's manifest digest: the installed can (`cans/<hex>`).
    pub manifest: Digest,
    /// When the pin was written (the ref file's mtime).
    pub since: Option<std::time::SystemTime>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Every pin under `data/refs`. A ref file that can't be read or parsed is skipped: it pins
/// nothing `cant run` could use either.
pub fn pins(data: &Path) -> Vec<Pin> {
    fn walk(dir: &Path, parts: &mut Vec<String>, out: &mut Vec<Pin>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if path.is_dir() {
                parts.push(name);
                walk(&path, parts, out);
                parts.pop();
                continue;
            }
            if name.ends_with(".signature.json") || name.ends_with(".tmp") || parts.len() < 2 {
                continue;
            }
            let at = if let Some(tag) = name.strip_prefix("tag-") {
                format!(":{tag}")
            } else if let Some(hex) = name.strip_prefix("sha256-") {
                format!("@sha256:{hex}")
            } else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let mut lines = text.lines();
            let (Some(index), Some(Ok(manifest))) =
                (lines.next(), lines.next().map(str::parse::<Digest>))
            else {
                continue;
            };
            out.push(Pin {
                reference: format!("{}{at}", parts.join("/")),
                index: index.to_string(),
                manifest,
                since: e.metadata().ok().and_then(|m| m.modified().ok()),
            });
        }
    }
    let mut out = Vec::new();
    walk(&data.join("refs"), &mut Vec::new(), &mut out);
    out
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// The pin for `reference`, if it was pulled.
pub fn pin(data: &Path, reference: &Reference) -> Option<Pin> {
    let path = ref_path(data, reference);
    let text = std::fs::read_to_string(&path).ok()?;
    let mut lines = text.lines();
    let index = lines.next()?.to_string();
    let manifest = lines.next()?.parse().ok()?;
    Some(Pin {
        reference: reference.to_string(),
        index,
        manifest,
        since: std::fs::metadata(&path).and_then(|m| m.modified()).ok(),
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
/// Removes the pin for `reference` and its signature record, so `cant gc` may remove the can.
/// Returns whether there was one.
pub fn forget(data: &Path, reference: &Reference) -> Result<bool, Error> {
    let path = ref_path(data, reference);
    let signature = signed::Record::path(&path);
    let existed = path.exists();
    for p in [&path, &signature] {
        match std::fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(msg(format!("{}: {e}", p.display()))),
        }
    }
    Ok(existed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn pins_are_listed_found_and_forgotten() {
        let data = tempfile::tempdir().expect("tempdir");
        let d = |c: char| format!("sha256:{}", c.to_string().repeat(64));
        let write = |r: &str, body: String| {
            let path = ref_path(data.path(), &parse(r).expect("ref"));
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(&path, body).expect("write");
            path
        };
        let tagged = write("localhost:9/org/x:1", format!("{}\n{}\n", d('1'), d('a')));
        std::fs::write(signed::Record::path(&tagged), "{}").expect("signature");
        write(
            &format!("localhost:9/y@{}", d('2')),
            format!("{}\n{}\n", d('2'), d('b')),
        );
        // Not pins: a half-written file, a corrupt one, a stray name.
        let dir = tagged.parent().expect("dir").to_path_buf();
        std::fs::write(dir.join("tag-2.123.tmp"), "x").expect("tmp");
        std::fs::write(dir.join("tag-3"), "only one line\n").expect("corrupt");
        std::fs::write(dir.join("README"), "x").expect("stray");
        std::fs::write(data.path().join("refs/loose"), "x").expect("too shallow");
        let listed = pins(data.path());
        let names: Vec<&str> = listed.iter().map(|p| p.reference.as_str()).collect();
        assert_eq!(
            names,
            [
                "localhost:9/org/x:1".to_string(),
                format!("localhost:9/y@{}", d('2'))
            ]
        );
        assert_eq!(listed[0].index, d('1'));
        assert_eq!(listed[0].manifest.to_string(), d('a'));
        assert!(listed[0].since.is_some());
        let x = parse("localhost:9/org/x:1").expect("ref");
        assert_eq!(
            pin(data.path(), &x).map(|p| p.manifest),
            Some(listed[0].manifest)
        );
        assert!(pin(data.path(), &parse("localhost:9/org/x:3").expect("ref")).is_none());
        assert!(pin(data.path(), &parse("localhost:9/org/x:9").expect("ref")).is_none());
        // Forgetting removes the pin and its signature record, once.
        assert!(forget(data.path(), &x).expect("forget"));
        assert!(!tagged.exists() && !signed::Record::path(&tagged).exists());
        assert!(!forget(data.path(), &x).expect("again"));
        assert_eq!(pins(data.path()).len(), 1);
        // A pin that can't be removed is an error.
        let blocked = write("localhost:9/z:1", format!("{}\n{}\n", d('3'), d('c')));
        std::fs::remove_file(&blocked).expect("rm");
        std::fs::create_dir(&blocked).expect("a directory where the pin was");
        std::fs::write(blocked.join("f"), "x").expect("w");
        assert!(forget(data.path(), &parse("localhost:9/z:1").expect("ref")).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn installed_cans_are_found_by_reference() {
        let data = tempfile::tempdir().expect("tempdir");
        let zero = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let tagged = parse("localhost:9/x:1").expect("ref");
        let pinned = parse(&format!("localhost:9/x@{zero}")).expect("ref");
        let latest = parse("localhost:9/x").expect("ref");
        assert!(ref_path(data.path(), &tagged).ends_with("localhost:9/x/tag-1"));
        assert!(
            ref_path(data.path(), &pinned)
                .ends_with(format!("localhost:9/x/{}", zero.replace(':', "-")))
        );
        assert!(ref_path(data.path(), &latest).ends_with("localhost:9/x/tag-latest"));
        let builtin = trust::Policy::from_files(&[]).expect("built in");
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("policy.toml");
        std::fs::write(
            &file,
            "[[trust]]\nmatch = \"localhost:9/*\"\nsignature = \"none\"",
        )
        .expect("write");
        let none = trust::Policy::from_files(&[file]).expect("valid");
        let check = |p: &trust::Policy| installed(data.path(), &tagged, p);
        // Not pulled: none.
        assert!(check(&builtin).expect("none").is_none());
        // A record that's cut short, or names no digest: corrupt.
        let path = ref_path(data.path(), &tagged);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, "only one line\n").expect("write");
        assert!(
            check(&none)
                .expect_err("short")
                .to_string()
                .contains("corrupt")
        );
        // Pulled by a cant that didn't check signatures: pull again.
        std::fs::write(&path, format!("{zero}\n{zero}\n")).expect("write");
        let e = check(&none).expect_err("no record").to_string();
        assert!(e.contains("pulled before cant checked signatures"), "{e}");
        assert!(e.contains("cant pull localhost:9/x:1"), "{e}");
        let record = |index: &str| signed::Record {
            index: index.into(),
            signer: None,
            issuer: None,
            logged: None,
            entry: "entry localhost:9/* in policy.toml".into(),
            build: None,
        };
        record("sha256:1").write(&path).expect("write");
        let e = check(&none).expect_err("other index").to_string();
        assert!(e.contains("doesn't match"), "{e}");
        record(zero).write(&path).expect("write");
        assert_eq!(
            signature(data.path(), &tagged).expect("read"),
            Some(record(zero))
        );
        // Unsigned, and the policy no longer takes that.
        let e = check(&builtin).expect_err("no entry").to_string();
        assert!(
            e.contains("no trust policy entry covers localhost:9/x"),
            "{e}"
        );
        std::fs::write(&path, "a\nnot-a-digest\n").expect("write");
        record("a").write(&path).expect("write");
        assert!(
            check(&none)
                .expect_err("digest")
                .to_string()
                .contains("corrupt")
        );
        // A record whose can has been removed since: none.
        std::fs::write(&path, format!("{zero}\n{zero}\n")).expect("write");
        record(zero).write(&path).expect("write");
        assert!(check(&none).expect("gone").is_none());
    }

    #[test]
    fn a_push_is_checked_before_anything_is_sent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let quiet = |_: Event| {};
        let attempt = |r: &str, tags: &[&str], layout: &Path| {
            let tags: Vec<String> = tags.iter().map(ToString::to_string).collect();
            push(
                layout,
                &parse(r).expect("reference"),
                &tags,
                &RegistryAuth::Anonymous,
                &quiet,
            )
            .expect_err(r)
            .to_string()
        };
        let zero = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        let e = attempt(&format!("localhost:9/x@{zero}"), &[], dir.path());
        assert!(e.contains("push needs a tag"), "{e}");
        let e = attempt("localhost:9/x:1", &[".bad"], dir.path());
        assert!(e.contains("`.bad` isn't a tag"), "{e}");
        let e = attempt("localhost:9/x:1", &[], dir.path());
        assert!(
            e.contains(&dir.path().display().to_string()),
            "no index.json: {e}"
        );
        std::fs::write(
            dir.path().join("index.json"),
            r#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#,
        )
        .expect("write");
        let e = attempt("localhost:9/x:1", &[], dir.path());
        assert!(e.contains("exactly one can"), "{e}");
        std::fs::write(
            dir.path().join("index.json"),
            format!(
                r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{zero}","size":1}}]}}"#
            ),
        )
        .expect("write");
        let e = attempt("localhost:9/x:1", &[], dir.path());
        assert!(e.contains("expected a can index"), "{e}");
        assert!(parse("not a reference").is_err());
    }

    #[test]
    fn tags_follow_the_distribution_spec() {
        let longest = "x".repeat(128);
        for good in ["latest", "2.4.1", "_x", "v1-rc.2", "A_b", longest.as_str()] {
            assert!(is_tag(good), "{good}");
        }
        let long = "x".repeat(129);
        for bad in ["", ".x", "-x", "a/b", "a:b", "a b", "é", long.as_str()] {
            assert!(!is_tag(bad), "{bad}");
        }
    }

    #[test]
    fn references_need_a_registry_host() {
        for yes in [
            "ghcr.io/cantainer/grep:3.11",
            "localhost:5000/grep:1",
            "localhost/grep",
            "registry.example.com/a/b@sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ] {
            assert!(is_reference(yes), "{yes}");
            assert!(parse(yes).is_ok(), "{yes}");
        }
        for no in [
            "grep",
            "./grep.can",
            "grep.can",
            "cants/x.toml",
            "/abs/x.can",
            "library/grep:1",
            "../x/y",
        ] {
            assert!(!is_reference(no), "{no}");
        }
        assert!(parse("ghcr.io/Bad/Name").is_err());
        let r = parse("localhost:5000/grep:1").expect("parse");
        assert!(is_local(r.resolve_registry()));
        assert!(!is_local("ghcr.io"));
    }

    /// A registry that takes the connection and the request, then never answers: the read
    /// timeout ends the request, as a failure worth trying again, instead of waiting forever.
    #[test]
    fn a_registry_that_stops_answering_times_out_and_is_retried() {
        // oci-client builds a default HTTPS client inside every client (`..Default::default()`
        // in its `TryFrom<ClientConfig>`), which needs the system's CA certificates: some
        // package build machines (OBS's Debian, Ubuntu and openSUSE) have none.
        let _ = rustls::crypto::ring::default_provider().install_default();
        if reqwest::Client::builder().build().is_err() {
            eprintln!("skipped: no CA certificates on this machine");
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let silent = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut conn, &mut buf);
            std::thread::sleep(std::time::Duration::from_secs(3));
            drop(conn);
        });
        let reference = parse(&format!("localhost:{port}/org/x:1")).expect("ref");
        let read = std::time::Duration::from_millis(300);
        let client = client_timed(&reference, true, read);
        let started = std::time::Instant::now();
        let got = runtime().expect("runtime").block_on(async {
            client
                .blob_exists(&reference, &format!("sha256:{}", "a".repeat(64)))
                .await
        });
        let e = Error::Registry(got.expect_err("a registry that never answers"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(transient(&e), "{e}");
        assert!(e.to_string().contains("timed out"), "{e}");
        silent.join().expect("server");
        assert_eq!(READ_TIMEOUT, std::time::Duration::from_secs(60));
    }

    #[test]
    fn registry_errors_read_plainly_and_only_transient_ones_are_retried() {
        use oci_client::errors::OciDistributionError as E;
        let server = |code| {
            Error::Registry(E::ServerError {
                code,
                url: "u".into(),
                message: "m".into(),
            })
        };
        assert!(transient(&server(503)));
        assert!(transient(&server(429)));
        assert!(!transient(&server(404)));
        let denied = Error::Registry(E::UnauthorizedError { url: "u".into() });
        assert!(!transient(&denied));
        assert!(!transient(&msg("bad digest")));
        assert!(
            denied.to_string().contains("CANT_REGISTRY_TOKEN"),
            "{denied}"
        );
        assert!(server(429).to_string().contains("rate limited"));
        assert!(server(500).to_string().contains("answered 500: m"));
        let auth = Error::Registry(E::AuthenticationFailure {
            status: 401,
            reason: "no".into(),
        });
        assert!(
            auth.to_string().contains("authentication failed (HTTP 401"),
            "{auth}"
        );
        assert!(!transient(&auth));
    }

    #[test]
    fn rate_limits_get_longer_waits_and_more_tries() {
        use oci_client::errors::OciDistributionError as E;
        let limited = Error::Registry(E::ServerError {
            code: 429,
            url: "u".into(),
            message: "m".into(),
        });
        let busy = Error::Registry(E::ServerError {
            code: 503,
            url: "u".into(),
            message: "m".into(),
        });
        assert!(rate_limited(&limited) && !rate_limited(&busy));
        assert_eq!(retries(&limited), RATE_LIMIT_RETRIES);
        assert_eq!(retries(&busy), RETRIES);
        assert_eq!(
            adjusted(&busy, Duration::from_secs(3)),
            Duration::from_secs(3)
        );
        // Twice the backoff, at most 60 s (pure, so no long pause leaks into other tests).
        assert_eq!(
            rate_limit_wait(Duration::from_secs(40)),
            Duration::from_secs(60)
        );
        assert_eq!(
            rate_limit_wait(Duration::from_secs(4)),
            Duration::from_secs(8)
        );
        assert_eq!(
            adjusted(&limited, Duration::from_millis(150)),
            Duration::from_millis(300)
        );

        // That last one paused every transfer: the next one waits it out.
        let rt = runtime().expect("runtime");
        let t = std::time::Instant::now();
        rt.block_on(pause());
        assert!(
            t.elapsed() >= Duration::from_millis(250),
            "{:?}",
            t.elapsed()
        );
        *PAUSE.lock().expect("lock") = None;
    }

    #[test]
    fn retry_retries_transient_failures_and_reports_them() {
        let rt = runtime().expect("runtime");
        let events = std::cell::RefCell::new(Vec::new());
        let report = |e: Event| events.borrow_mut().push(e);
        let tries = std::cell::Cell::new(0);
        let got = rt.block_on(retry("blob x", &report, || async {
            tries.set(tries.get() + 1);
            if tries.get() == 1 {
                Err(Error::Registry(
                    oci_client::errors::OciDistributionError::ServerError {
                        code: 502,
                        url: "u".into(),
                        message: "bad gateway".into(),
                    },
                ))
            } else {
                Ok(7)
            }
        }));
        assert_eq!(got.expect("second try"), 7);
        assert_eq!(tries.get(), 2);
        let events = events.into_inner();
        assert!(
            // About 1 s: the first backoff, plus jitter.
            matches!(&events[..], [Event::Retry { what, wait, .. }]
                if what == "blob x" && *wait >= Duration::from_secs(1) && *wait < Duration::from_secs(2)),
            "{events:?}"
        );
        // Not transient: no retry.
        let tries = std::cell::Cell::new(0);
        let got: Result<(), _> = rt.block_on(retry("blob y", &|_| {}, || async {
            tries.set(tries.get() + 1);
            Err(msg("bad digest"))
        }));
        assert!(got.is_err());
        assert_eq!(tries.get(), 1);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn refs_stay_inside_the_data_directory() {
        let data = Path::new("/data");
        let p = ref_path(data, &parse("ghcr.io/cantainer/grep:3.11").expect("parse"));
        assert_eq!(p, Path::new("/data/refs/ghcr.io/cantainer/grep/tag-3.11"));
        let p = ref_path(
            data,
            &parse("ghcr.io/a/b@sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").expect("parse"),
        );
        assert!(p.starts_with("/data/refs/ghcr.io/a/b/"));
    }

    #[test]
    fn too_many_requests_in_an_error_envelope_is_a_rate_limit() {
        use oci_client::errors::OciDistributionError as E;
        let envelope = |code: &str| {
            Error::Registry(E::RegistryError {
                code: 400,
                envelope: serde_json::from_str(&format!(r#"{{"errors":[{{"code":"{code}"}}]}}"#))
                    .expect("envelope"),
                url: "u".into(),
            })
        };
        let limited = envelope("TOOMANYREQUESTS");
        assert!(rate_limited(&limited) && transient(&limited));
        let unknown = envelope("MANIFEST_UNKNOWN");
        assert!(!rate_limited(&unknown) && !transient(&unknown));
        // HTTP 429 is a rate limit whatever the envelope names (oci-client 0.20 keeps the code).
        let answered_429 = Error::Registry(E::RegistryError {
            code: 429,
            envelope: serde_json::from_str(r#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#)
                .expect("envelope"),
            url: "u".into(),
        });
        assert!(rate_limited(&answered_429) && transient(&answered_429));
        let answered_503 = Error::Registry(E::RegistryError {
            code: 503,
            envelope: serde_json::from_str(r#"{"errors":[]}"#).expect("envelope"),
            url: "u".into(),
        });
        assert!(!rate_limited(&answered_503) && transient(&answered_503));
    }

    #[test]
    fn credentials_need_both_a_user_and_a_token() {
        let basic = auth(Some("u".into()), Some("t".into()));
        assert!(matches!(basic, RegistryAuth::Basic(u, t) if u == "u" && t == "t"));
        for (user, token) in [
            (None, Some("t")),
            (Some("u"), None),
            (Some(""), Some("t")),
            (Some("u"), Some("")),
        ] {
            assert!(matches!(
                auth(user.map(Into::into), token.map(Into::into)),
                RegistryAuth::Anonymous
            ));
        }
    }

    #[test]
    fn a_blob_is_read_only_when_it_matches_its_descriptor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blobs = dir.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs).expect("mkdir");
        let d = Digest::of_bytes(b"blob");
        std::fs::write(blobs.join(d.hex()), b"blob").expect("write");
        let desc = Descriptor::new("m", d, 4);
        assert_eq!(read_blob(dir.path(), &desc).expect("read"), b"blob");
        let short = Descriptor::new("m", d, 3);
        let e = read_blob(dir.path(), &short).expect_err("size");
        assert!(
            e.to_string().contains("doesn't match its descriptor"),
            "{e}"
        );
        let mut bad = desc.clone();
        bad.digest = "nope".into();
        assert!(
            read_blob(dir.path(), &bad)
                .expect_err("digest")
                .to_string()
                .contains("bad digest")
        );
        let missing = Descriptor::new("m", Digest::of_bytes(b"other"), 5);
        assert!(read_blob(dir.path(), &missing).is_err());
    }
}
