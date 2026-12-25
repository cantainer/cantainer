//! Catalogs (spec/catalog-format.md): reading one safely, and keeping a checked copy.
//!
//! A catalog is **untrusted metadata**. It never grants a right, never makes a publisher
//! trusted and never changes what a name resolves to. What it says about a can's rights,
//! digests or signer is a *claim*; the can's own signature, pin and approval are the facts.
//!
//! [`parse`] enforces the format's limits (§2-§4) and refuses a catalog that breaks one.
//! [`load`] keeps a copy whose signature checked out (§5) in a cache, refreshes it when it is
//! older than the caller allows, and falls back to that copy when a refresh fails.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Error, msg};

/// Largest catalog read: a bigger one is refused, and reading stops there (§2).
pub const MAX_BYTES: usize = 5 << 20;
/// Most cans a catalog may list (§2).
pub const MAX_CANS: usize = 1000;
/// The predicate type of a catalog's attestation (§5).
pub const PREDICATE: &str = "https://cantainer.github.io/cantainer/spec/catalog/v1";
/// The catalog format's major version this reader knows (§2).
pub const VERSION: u64 = 1;

/// Words `canx` reads as its own commands, so no can in the official namespace may be named
/// one of them (§3; `canx -- NAME` runs a can whatever its name).
pub const RESERVED: &[&str] = &[
    "help", "info", "list", "run", "search", "source", "update", "x",
];

/// A catalog, checked against the format's rules.
#[derive(Debug, Clone, PartialEq)]
pub struct Catalog {
    pub publisher: Publisher,
    /// RFC 3339, UTC.
    pub generated: String,
    pub cans: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Publisher {
    pub name: String,
    /// `REGISTRY/PATH`: every can's reference is this, `/`, and its name.
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// One can, as the catalog describes it (§4). `raw` is the entry as published, members this
/// reader doesn't know included, for `--json`.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub name: String,
    pub description: String,
    /// A display name ("GitHub MCP Server"), at most 60 characters.
    pub title: Option<String>,
    /// What the variables it receives are for, sorted by name.
    pub variables: Vec<Variable>,
    pub category: Option<String>,
    pub keywords: Vec<String>,
    pub homepage: Option<String>,
    pub upstream: Option<Upstream>,
    pub latest: String,
    pub tags: BTreeMap<String, String>,
    pub versions: Vec<Version>,
    /// The claimed label of `latest`, or `None` when it has members this `cant` can't read
    /// (a newer catalog): never shown as "no rights".
    pub rights: Option<cant_policy::Rights>,
    pub signer: Option<ClaimedSigner>,
    pub raw: Value,
}

/// A variable the can receives, as the catalog describes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Variable {
    pub name: String,
    /// The program needs it (`false`: optional).
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Upstream {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClaimedSigner {
    #[serde(default)]
    pub identity: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Version {
    pub version: String,
    pub index: String,
    #[serde(default)]
    pub released: Option<String>,
    pub platforms: Vec<Platform>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Platform {
    pub platform: String,
    pub manifest: String,
    #[serde(default)]
    pub size: Option<u64>,
}

/// The members of an entry this reader uses; everything else stays in [`Entry::raw`].
#[derive(Deserialize)]
struct RawEntry {
    name: String,
    description: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    variables: Vec<Variable>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    upstream: Option<Upstream>,
    latest: String,
    #[serde(default)]
    tags: BTreeMap<String, String>,
    versions: Vec<Version>,
    rights: Value,
    #[serde(default)]
    signer: Option<ClaimedSigner>,
}

#[derive(Deserialize)]
struct RawCatalog {
    catalog_version: Value,
    publisher: Publisher,
    generated: String,
    cans: Vec<Value>,
}

impl Entry {
    /// The can's full reference in `catalog`'s namespace, at `tag`.
    pub fn reference(&self, catalog: &Catalog, tag: &str) -> String {
        format!("{}/{}:{tag}", catalog.publisher.namespace, self.name)
    }

    /// The `latest` version's entry (`parse` checked it exists).
    pub fn newest(&self) -> &Version {
        self.versions
            .iter()
            .find(|v| v.version == self.latest)
            .unwrap_or(&self.versions[0])
    }
}

/// Reads `bytes` as a catalog and checks every rule of spec/catalog-format.md §2-§4. When
/// `namespace` is given (the official catalog), the catalog must use exactly that one.
pub fn parse(bytes: &[u8], namespace: Option<&str>) -> Result<Catalog, String> {
    if bytes.len() > MAX_BYTES {
        return Err(format!("the catalog is over {} MiB", MAX_BYTES >> 20));
    }
    let doc: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("the catalog isn't JSON: {e}"))?;
    // The version first: a newer major version may change anything else.
    match doc.get("catalog_version").and_then(Value::as_u64) {
        Some(VERSION) => {}
        Some(v) => {
            return Err(format!(
                "the catalog is format version {v}; this cant reads version {VERSION} (update cant)"
            ));
        }
        None => return Err("the catalog has no catalog_version".into()),
    }
    strings(&doc, "", &mut |path, s| check_string(path, s))?;
    let raw: RawCatalog = serde_json::from_value(doc).map_err(|e| format!("the catalog: {e}"))?;
    let _ = raw.catalog_version;
    let ns = &raw.publisher.namespace;
    if let Some(want) = namespace
        && ns != want
    {
        return Err(format!("the catalog's namespace is {ns}, not {want}"));
    }
    let path = ns.split_once('/').map_or("", |(_, p)| p);
    if crate::parse(&format!("{ns}/x:latest")).is_err()
        || ns.contains('@')
        || path.is_empty()
        || path.contains(':')
    {
        return Err(format!("the catalog's namespace {ns} isn't REGISTRY/PATH"));
    }
    timestamp("generated", &raw.generated)?;
    if raw.cans.len() > MAX_CANS {
        return Err(format!("the catalog lists over {MAX_CANS} cans"));
    }
    let mut cans = Vec::with_capacity(raw.cans.len());
    for value in raw.cans {
        let label = value
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("a can")
            .to_string();
        let e: RawEntry =
            serde_json::from_value(value.clone()).map_err(|e| format!("{label}: {e}"))?;
        cans.push(entry(e, value).map_err(|e| format!("{label}: {e}"))?);
    }
    for pair in cans.windows(2) {
        if pair[0].name >= pair[1].name {
            return Err(format!(
                "the cans aren't sorted by name, or a name repeats: {} then {}",
                pair[0].name, pair[1].name
            ));
        }
    }
    Ok(Catalog {
        publisher: raw.publisher,
        generated: raw.generated,
        cans,
    })
}

fn entry(e: RawEntry, raw: Value) -> Result<Entry, String> {
    if !name(&e.name, 64) {
        return Err("its name breaks the name rule ([a-z0-9][a-z0-9._-]*, at most 64)".into());
    }
    limit("description", &e.description, 300)?;
    if let Some(t) = &e.title {
        limit("title", t, 60)?;
    }
    if e.variables.len() > 32 {
        return Err("more than 32 variables".into());
    }
    for (i, v) in e.variables.iter().enumerate() {
        let ok = (1..=64).contains(&v.name.len())
            && v.name
                .starts_with(|c: char| c.is_ascii_uppercase() || c == '_')
            && v.name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if !ok {
            return Err(format!(
                "variable {:?} isn't [A-Z_][A-Z0-9_]*, at most 64",
                v.name
            ));
        }
        if i > 0 && e.variables[i - 1].name >= v.name {
            return Err("variables aren't sorted by name, or one repeats".into());
        }
        if let Some(d) = &v.description {
            limit("a variable's description", d, 200)?;
        }
    }
    if let Some(c) = &e.category
        && !word(c)
    {
        return Err(format!("category {c:?} isn't [a-z0-9-]+, at most 32"));
    }
    if e.keywords.len() > 10 {
        return Err("more than 10 keywords".into());
    }
    if let Some(k) = e.keywords.iter().find(|k| !word(k)) {
        return Err(format!("keyword {k:?} isn't [a-z0-9-]+, at most 32"));
    }
    if e.versions.is_empty() {
        return Err("no versions".into());
    }
    if !e.versions.iter().any(|v| v.version == e.latest) {
        return Err(format!("latest {} isn't among its versions", e.latest));
    }
    let known: BTreeSet<&str> = e.versions.iter().map(|v| v.version.as_str()).collect();
    for (tag, v) in &e.tags {
        if !crate::is_tag(tag) || !known.contains(v.as_str()) {
            return Err(format!(
                "tag {tag} points to {v}, which isn't one of its versions"
            ));
        }
    }
    for v in &e.versions {
        if !crate::is_tag(&v.version) {
            return Err(format!("version {:?} isn't a tag", v.version));
        }
        digest(&v.index)?;
        if let Some(r) = &v.released {
            timestamp("released", r)?;
        }
        for p in &v.platforms {
            digest(&p.manifest)?;
            if p.platform.split('/').count() != 2 {
                return Err(format!("platform {:?} isn't OS/ARCH", p.platform));
            }
        }
    }
    let rights = serde_json::from_value::<cant_policy::Rights>(e.rights).ok();
    Ok(Entry {
        name: e.name,
        description: e.description,
        title: e.title,
        variables: e.variables,
        category: e.category,
        keywords: e.keywords,
        homepage: e.homepage,
        upstream: e.upstream,
        latest: e.latest,
        tags: e.tags,
        versions: e.versions,
        rights,
        signer: e.signer,
        raw,
    })
}

/// Calls `f` with every string in `v` (object keys included) and the path to it.
fn strings(
    v: &Value,
    path: &str,
    f: &mut dyn FnMut(&str, &str) -> Result<(), String>,
) -> Result<(), String> {
    match v {
        Value::String(s) => f(path, s),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| strings(x, &format!("{path}[{i}]"), f)),
        Value::Object(o) => o.iter().try_for_each(|(k, x)| {
            let at = format!("{path}.{k}");
            // A key is a name, never a URL: checked as a plain string.
            f(&format!("{at}#key"), k)?;
            strings(x, &at, f)
        }),
        _ => Ok(()),
    }
}

/// §2: no control characters anywhere; URLs `https:` and at most 2,048; other strings at most
/// 1,024 (the stricter limits are checked per field).
fn check_string(path: &str, s: &str) -> Result<(), String> {
    let is_key = path.ends_with("#key");
    let path = path.strip_suffix("#key").unwrap_or(path);
    if s.chars().any(|c| c.is_control()) {
        return Err(format!("{} contains a control character", trimmed(path)));
    }
    let url = !is_key && (path.ends_with(".url") || path.ends_with(".homepage"));
    if url {
        if !s.starts_with("https://") {
            return Err(format!("{} isn't an https: URL", trimmed(path)));
        }
        limit(trimmed(path), s, 2048)
    } else {
        limit(trimmed(path), s, 1024)
    }
}

fn trimmed(path: &str) -> &str {
    path.strip_prefix('.').unwrap_or(path)
}

fn limit(what: &str, s: &str, max: usize) -> Result<(), String> {
    if s.chars().count() > max {
        return Err(format!("{what} is over {max} characters"));
    }
    Ok(())
}

/// The can format's name rule: `[a-z0-9][a-z0-9._-]*`, at most `max`.
fn name(s: &str, max: usize) -> bool {
    let mut chars = s.chars();
    s.len() <= max
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
}

/// `[a-z0-9-]+`, at most 32: categories and keywords.
fn word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn digest(s: &str) -> Result<(), String> {
    let ok = s
        .strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    if ok {
        Ok(())
    } else {
        Err(format!("{s:?} isn't a sha256: digest"))
    }
}

fn timestamp(what: &str, s: &str) -> Result<(), String> {
    s.parse::<jiff::Timestamp>()
        .map(|_| ())
        .map_err(|_| format!("{what} {s:?} isn't an RFC 3339 time"))
}

/// The official name `name` could be taken for: the same name, or one edit away (a letter
/// added, dropped or changed). For flagging another publisher's cans (typosquatting).
pub fn lookalike<'a>(name: &str, official: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    official.into_iter().find(|o| within_one_edit(name, o))
}

fn within_one_edit(a: &str, b: &str) -> bool {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let (short, long) = if a.len() <= b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    if long.len() - short.len() > 1 {
        return false;
    }
    let prefix = short
        .iter()
        .zip(long.iter())
        .take_while(|(x, y)| x == y)
        .count();
    if short.len() == long.len() {
        short[prefix..]
            .iter()
            .skip(1)
            .eq(long[prefix..].iter().skip(1))
    } else {
        short[prefix..] == long[prefix + 1..]
    }
}

/// Where a catalog comes from, and who must have signed it.
#[derive(Debug, Clone)]
pub struct Source {
    /// The cache's directory name, and how the catalog is named in messages.
    pub name: String,
    pub url: String,
    pub namespace: String,
    pub signer: crate::sigstore::Signer,
}

/// The official catalog: Can Hub's `index.json`, signed by the cans hub workflow on main,
/// listing the cans short names resolve to.
pub fn official() -> Source {
    Source {
        name: "cantainer".into(),
        url: "https://cantainer.github.io/cans/index.json".into(),
        // canx's short names (cantainer's canx::DEFAULT_NAMESPACE, which a test compares).
        namespace: "ghcr.io/cantainer".into(),
        signer: crate::sigstore::Signer::Identity {
            identity: "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main"
                .into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
        },
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Use only the cached copy.
    pub offline: bool,
    /// Fetch even when the cached copy is fresh.
    pub refresh: bool,
    /// How old a cached copy may be before it is fetched again.
    pub max_age: Duration,
    /// Accept `file://` URLs (tests and development builds only).
    pub allow_file_urls: bool,
}

/// How long a copy is used before it is fetched again.
pub const MAX_AGE: Duration = Duration::from_secs(3600);

impl Default for Options {
    fn default() -> Self {
        Options {
            offline: false,
            refresh: false,
            max_age: MAX_AGE,
            allow_file_urls: false,
        }
    }
}

/// A catalog whose signature checked out, and where this copy came from.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// The source's name ([`Source::name`]).
    pub source: String,
    pub catalog: Catalog,
    pub url: String,
    /// When this copy was fetched, or last confirmed unchanged.
    pub fetched: SystemTime,
    /// Who signed it (checked when it was fetched).
    pub signer: String,
    /// Why a cached copy is used although a fresh one was wanted.
    pub warning: Option<String>,
}

/// What the cache keeps beside a copy.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    etag: Option<String>,
    /// Seconds since the epoch.
    fetched: u64,
    /// The copy's SHA-256, lowercase hex.
    sha256: String,
    signer: String,
}

/// An answer to a fetch.
enum Got {
    /// The server says the cached copy is current (304).
    Unchanged,
    New {
        bytes: Vec<u8>,
        etag: Option<String>,
    },
}

impl Got {
    /// The bytes of an answer to a request sent without an ETag, which a server can't answer
    /// with 304; a server that does anyway is refused.
    fn bytes(self, url: &str) -> Result<Vec<u8>, String> {
        match self {
            Got::New { bytes, .. } => Ok(bytes),
            Got::Unchanged => Err(format!("{url}: an unexpected 304")),
        }
    }
}

/// The catalog from `source`, through the cache in `cache/<name>/`: the cached copy while it
/// is fresh (or with `offline`), otherwise fetched again (with the cached copy's ETag) and its
/// signature checked against Sigstore's trust root (TUF, cached under `data`). When fetching or
/// checking fails, a cached copy is used with a warning; without one, it is an error.
pub fn load(source: &Source, cache: &Path, data: &Path, opts: Options) -> Result<Loaded, Error> {
    let check = |bundle: &str, digest: &str| -> Result<String, String> {
        let root = crate::runtime()
            .map_err(|e| e.to_string())?
            .block_on(crate::signed::trust_root(data))
            .map_err(|e| e.to_string())?;
        verify(bundle, digest, &source.signer, &root)
    };
    load_with(
        source,
        &cache.join(&source.name),
        opts,
        SystemTime::now(),
        &|url, etag| get(url, etag, opts.allow_file_urls),
        &check,
    )
}

/// The namespace the catalog at `url` states, read without checking its signature: for
/// `cant source add`, which then loads it with that namespace and checks the signature before
/// recording anything.
pub fn namespace_of(url: &str, allow_file_urls: bool) -> Result<String, String> {
    let bytes = get(url, None, allow_file_urls)?.bytes(url)?;
    Ok(parse(&bytes, None)?.publisher.namespace)
}

/// The catalog at `url` and its signature (the same URL plus `.sigstore.json`), fetched
/// without a cache: for `cant catalog check`.
pub fn fetch_signed(url: &str, allow_file_urls: bool) -> Result<(Vec<u8>, String), String> {
    let bytes = get(url, None, allow_file_urls)?.bytes(url)?;
    let bundle_url = format!("{url}.sigstore.json");
    let bundle = get(&bundle_url, None, allow_file_urls)?.bytes(&bundle_url)?;
    let bundle = String::from_utf8(bundle).map_err(|_| format!("{bundle_url} isn't text"))?;
    Ok((bytes, bundle))
}

/// `bytes` read as a catalog (in `namespace`, when given) whose attestation `bundle` names
/// `signer`, checked against Sigstore's trust root (cached under `data`): the catalog and who
/// signed it.
pub fn checked(
    bytes: &[u8],
    bundle: &str,
    namespace: Option<&str>,
    signer: &crate::sigstore::Signer,
    data: &Path,
) -> Result<(Catalog, String), String> {
    let catalog = parse(bytes, namespace)?;
    // Fetching the trust root may be this process's first HTTPS request (a catalog read from a
    // file). Errors only if a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let root = crate::runtime()
        .map_err(|e| e.to_string())?
        .block_on(crate::signed::trust_root(data))
        .map_err(|e| e.to_string())?;
    let digest = format!("sha256:{}", cant_store::Digest::of_bytes(bytes).hex());
    let who = verify(bundle, &digest, signer, &root)?;
    Ok((catalog, who))
}

/// Checks `bundle` as the catalog attestation (§5) of the file with SHA-256 `digest`
/// (`sha256:…`), by `signer`; the signer it names.
pub fn verify(
    bundle: &str,
    digest: &str,
    signer: &crate::sigstore::Signer,
    root: &sigstore_verify::trust_root::TrustedRoot,
) -> Result<String, String> {
    crate::sigstore::verify_attestation(bundle, digest, signer, root, PREDICATE)
        .map(|(v, _)| v.signer)
        .map_err(|e| format!("its signature doesn't check out: {e}"))
}

type Getter<'a> = &'a dyn Fn(&str, Option<&str>) -> Result<Got, String>;
/// Checks a bundle against a copy's digest; the signer.
type Check<'a> = &'a dyn Fn(&str, &str) -> Result<String, String>;

fn load_with(
    source: &Source,
    dir: &Path,
    opts: Options,
    now: SystemTime,
    get: Getter<'_>,
    check: Check<'_>,
) -> Result<Loaded, Error> {
    let cached = read_cache(dir, source);
    let loaded = |c: &(Catalog, State), warning| Loaded {
        source: source.name.clone(),
        catalog: c.0.clone(),
        url: source.url.clone(),
        fetched: SystemTime::UNIX_EPOCH + Duration::from_secs(c.1.fetched),
        signer: c.1.signer.clone(),
        warning,
    };
    if opts.offline {
        return cached.as_ref().map(|c| loaded(c, None)).ok_or_else(|| {
            msg(format!(
                "no copy of the {} catalog is cached yet; run it once without --offline",
                source.name
            ))
        });
    }
    if let Some(c) = &cached {
        let age = now
            .duration_since(SystemTime::UNIX_EPOCH + Duration::from_secs(c.1.fetched))
            .unwrap_or_default();
        if !opts.refresh && age < opts.max_age {
            return Ok(loaded(c, None));
        }
    }
    let etag = cached.as_ref().and_then(|c| c.1.etag.clone());
    match refresh(source, dir, now, etag.as_deref(), get, check) {
        Ok(Some(fresh)) => Ok(loaded(&fresh, None)),
        Ok(None) => {
            // Unchanged: the cached copy, confirmed now.
            let mut c =
                cached.ok_or_else(|| msg("the server said unchanged, but nothing is cached"))?;
            c.1.fetched = secs(now);
            write_state(dir, &c.1)?;
            Ok(loaded(&c, None))
        }
        Err(e) => match &cached {
            Some(c) => Ok(loaded(
                c,
                Some(format!(
                    "couldn't refresh the {} catalog ({e}); using the copy fetched earlier",
                    source.name
                )),
            )),
            None => Err(msg(format!("the {} catalog: {e}", source.name))),
        },
    }
}

/// Fetches, parses and checks a new copy, and keeps it. `None`: the cached copy is current.
fn refresh(
    source: &Source,
    dir: &Path,
    now: SystemTime,
    etag: Option<&str>,
    get: Getter<'_>,
    check: Check<'_>,
) -> Result<Option<(Catalog, State)>, String> {
    let (bytes, etag) = match get(&source.url, etag)? {
        Got::Unchanged => return Ok(None),
        Got::New { bytes, etag } => (bytes, etag),
    };
    let catalog = parse(&bytes, Some(&source.namespace))?;
    let bundle_url = format!("{}.sigstore.json", source.url);
    let bundle = match get(&bundle_url, None)? {
        Got::New { bytes, .. } => {
            String::from_utf8(bytes).map_err(|_| "its signature isn't text".to_string())?
        }
        Got::Unchanged => return Err("its signature: an unexpected 304".into()),
    };
    let sha256 = cant_store::Digest::of_bytes(&bytes).hex();
    let signer = check(&bundle, &format!("sha256:{sha256}"))?;
    let state = State {
        etag,
        fetched: secs(now),
        sha256,
        signer,
    };
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    crate::write(&dir.join("index.json"), &bytes).map_err(|e| e.to_string())?;
    crate::write(&dir.join("index.json.sigstore.json"), bundle.as_bytes())
        .map_err(|e| e.to_string())?;
    write_state(dir, &state).map_err(|e| e.to_string())?;
    Ok(Some((catalog, state)))
}

/// The cached copy, if it is whole: its bytes hash to what was recorded when its signature
/// was checked, and it still parses. Anything else counts as no copy.
fn read_cache(dir: &Path, source: &Source) -> Option<(Catalog, State)> {
    let state: State = serde_json::from_slice(&std::fs::read(dir.join("state.json")).ok()?).ok()?;
    let bytes = std::fs::read(dir.join("index.json")).ok()?;
    if cant_store::Digest::of_bytes(&bytes).hex() != state.sha256 {
        return None;
    }
    let catalog = parse(&bytes, Some(&source.namespace)).ok()?;
    Some((catalog, state))
}

fn write_state(dir: &Path, state: &State) -> Result<(), Error> {
    let json = serde_json::to_vec_pretty(state).map_err(|e| msg(e.to_string()))?;
    crate::write(&dir.join("state.json"), &json)
}

fn secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// GETs `url` over HTTPS (`file://` when allowed), at most [`MAX_BYTES`], with `If-None-Match`
/// when `etag` is given; transient failures retried as downloads are.
fn get(url: &str, etag: Option<&str>, allow_file_urls: bool) -> Result<Got, String> {
    if let Some(path) = url.strip_prefix("file://") {
        if !allow_file_urls {
            return Err(format!("{url}: only https:// is fetched"));
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        if bytes.len() > MAX_BYTES {
            return Err(format!("{url} is over {} MiB", MAX_BYTES >> 20));
        }
        return Ok(Got::New { bytes, etag: None });
    }
    if !url.starts_with("https://") {
        return Err(format!("{url}: only https:// is fetched"));
    }
    let mut got = None;
    crate::fetch::retrying(url, &|_| {}, std::thread::sleep, || {
        got = Some(get_once(url, etag)?);
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    got.ok_or_else(|| format!("{url}: nothing fetched"))
}

/// One GET. A connection error or a 408/429/5xx is transient; any other failure isn't.
fn get_once(url: &str, etag: Option<&str>) -> Result<Got, crate::fetch::Failed> {
    use crate::fetch::Failed;
    // Errors only if a provider is already installed, which is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .https_only(true) // redirects too
        .connect_timeout(crate::CONNECT_TIMEOUT)
        .read_timeout(crate::READ_TIMEOUT)
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("cant/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Failed::Fatal(msg(format!("HTTPS client: {e}"))))?;
    crate::runtime().map_err(Failed::Fatal)?.block_on(async {
        let mut req = client.get(url);
        if let Some(etag) = etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| Failed::Transient(e.to_string()))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_MODIFIED && etag.is_some() {
            return Ok(Got::Unchanged);
        }
        if !status.is_success() {
            return Err(if crate::fetch::transient_status(status.as_u16()) {
                Failed::Transient(format!("HTTP {status}"))
            } else {
                Failed::Fatal(msg(format!("{url}: HTTP {status}")))
            });
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| Failed::Transient(e.to_string()))?
        {
            if bytes.len() + chunk.len() > MAX_BYTES {
                return Err(Failed::Fatal(msg(format!(
                    "{url} is over {} MiB",
                    MAX_BYTES >> 20
                ))));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Got::New { bytes, etag })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn can(name: &str) -> Value {
        json!({
            "name": name,
            "description": format!("{name}, an MCP server"),
            "category": "mcp-server",
            "keywords": ["memory"],
            "homepage": "https://example.com/x",
            "upstream": {"type": "npm", "name": format!("@x/{name}"), "version": "1.0.0"},
            "latest": "1.0.0",
            "tags": {"latest": "1.0.0", "1": "1.0.0"},
            "versions": [{
                "version": "1.0.0",
                "index": format!("sha256:{}", "a".repeat(64)),
                "released": "2026-12-20T10:00:00Z",
                "platforms": [{"platform": "linux/amd64", "manifest": format!("sha256:{}", "b".repeat(64)), "size": 1000}],
            }],
            "rights": {"write": ["~/.local/share/x"]},
            "label": [{"text": "write ~/.local/share/x", "notable": true}],
            "signer": {"identity": "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main",
                       "issuer": "https://token.actions.githubusercontent.com"},
            "future": {"anything": [1, 2]},
        })
    }

    pub(crate) fn catalog(cans: Vec<Value>) -> Value {
        json!({
            "catalog_version": 1,
            "publisher": {"name": "Cantainer", "namespace": "ghcr.io/cantainer", "url": "https://cantainer.github.io/cans/"},
            "generated": "2026-12-21T13:34:23Z",
            "cans": cans,
        })
    }

    fn read(v: &Value) -> Result<Catalog, String> {
        parse(v.to_string().as_bytes(), Some("ghcr.io/cantainer"))
    }

    #[test]
    fn fetching_reads_https_or_allowed_files_only_and_a_bundle_must_be_text() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("index.json");
        std::fs::write(&file, catalog(vec![can("a")]).to_string()).expect("write");
        let url = format!("file://{}", file.display());
        // A file:// URL only where allowed (tests and debug builds); never plain http.
        let e = namespace_of(&url, false).expect_err("file:// not allowed");
        assert!(e.contains("only https:// is fetched"), "{e}");
        let e = namespace_of("http://example.com/index.json", true).expect_err("http");
        assert!(e.contains("only https:// is fetched"), "{e}");
        assert_eq!(
            namespace_of(&url, true).expect("namespace"),
            "ghcr.io/cantainer"
        );
        let e = namespace_of(&format!("file://{}/none.json", dir.path().display()), true)
            .expect_err("missing");
        assert!(e.contains("none.json"), "{e}");
        // fetch_signed: the bundle beside it, which must be text.
        let e = fetch_signed(&url, true).expect_err("no bundle");
        assert!(e.contains("index.json.sigstore.json"), "{e}");
        std::fs::write(dir.path().join("index.json.sigstore.json"), [0xff, 0xfe]).expect("write");
        let e = fetch_signed(&url, true).expect_err("not text");
        assert!(e.contains("isn't text"), "{e}");
        std::fs::write(dir.path().join("index.json.sigstore.json"), "{}").expect("write");
        let (bytes, bundle) = fetch_signed(&url, true).expect("fetched");
        assert_eq!((bytes.len() > 10, bundle.as_str()), (true, "{}"));
        // Over the size limit, refused before it's read as a catalog.
        let big = dir.path().join("big.json");
        std::fs::write(&big, vec![b' '; MAX_BYTES + 1]).expect("write");
        let e = namespace_of(&format!("file://{}", big.display()), true).expect_err("too big");
        assert!(e.contains("is over 5 MiB"), "{e}");
    }

    fn refused(v: &Value) -> String {
        read(v).expect_err("refused")
    }

    #[test]
    fn a_good_catalog_reads_and_keeps_what_it_doesnt_know() {
        let c = read(&catalog(vec![can("a"), can("b")])).expect("reads");
        assert_eq!(c.cans.len(), 2);
        let a = &c.cans[0];
        assert_eq!(a.reference(&c, "latest"), "ghcr.io/cantainer/a:latest");
        assert_eq!(a.newest().version, "1.0.0");
        assert_eq!(a.upstream.as_ref().map(|u| u.name.as_str()), Some("@x/a"));
        assert!(a.rights.as_ref().is_some_and(|r| r.write.len() == 1));
        assert_eq!(a.raw["future"]["anything"][1], 2);
        // An unknown top-level member too.
        let mut v = catalog(vec![can("a")]);
        v["extra"] = json!({"x": 1});
        assert!(read(&v).is_ok());
    }

    #[test]
    fn rights_this_cant_cant_read_are_unknown_not_none() {
        let mut c = can("a");
        c["rights"] = json!({"write": ["~/x"], "gpu": true});
        let got = read(&catalog(vec![c])).expect("reads");
        assert_eq!(got.cans[0].rights, None);
    }

    #[test]
    fn versions_and_namespaces_it_doesnt_know_are_refused() {
        let mut v = catalog(vec![can("a")]);
        v["catalog_version"] = json!(2);
        assert!(refused(&v).contains("format version 2"));
        v["catalog_version"] = json!("1");
        assert!(refused(&v).contains("no catalog_version"));
        let mut v = catalog(vec![can("a")]);
        v["publisher"]["namespace"] = json!("ghcr.io/someone");
        assert!(refused(&v).contains("not ghcr.io/cantainer"));
        // Any namespace, for a catalog that isn't the official one, but a real one.
        assert!(parse(v.to_string().as_bytes(), None).is_ok());
        v["publisher"]["namespace"] = json!("ghcr.io/x:tag");
        assert!(parse(v.to_string().as_bytes(), None).is_err());
        assert!(parse(b"[1]", None).is_err());
        assert!(
            parse(b"not json", None)
                .expect_err("refused")
                .contains("isn't JSON")
        );
    }

    #[test]
    fn limits_are_enforced() {
        assert!(
            parse(&vec![b' '; MAX_BYTES + 1], None)
                .expect_err("refused")
                .contains("over 5 MiB")
        );
        let many: Vec<Value> = (0..=MAX_CANS).map(|i| can(&format!("c{i:04}"))).collect();
        assert!(refused(&catalog(many)).contains("over 1000 cans"));
        for (field, value, why) in [
            ("description", json!("x".repeat(301)), "over 300"),
            ("name", json!("A"), "name rule"),
            ("name", json!("x".repeat(65)), "name rule"),
            ("category", json!("Big"), "category"),
            ("title", json!("x".repeat(61)), "title is over 60"),
            (
                "variables",
                json!([{"name": "lower"}]),
                "variable \"lower\" isn't",
            ),
            (
                "variables",
                json!([{"name": "B"}, {"name": "A"}]),
                "aren't sorted",
            ),
            (
                "variables",
                json!([{"name": "A"}, {"name": "A"}]),
                "aren't sorted",
            ),
            (
                "variables",
                json!(
                    (0..33)
                        .map(|i| json!({"name": format!("V{i:02}")}))
                        .collect::<Vec<_>>()
                ),
                "more than 32 variables",
            ),
            (
                "variables",
                json!([{"name": "A", "description": "d".repeat(201)}]),
                "a variable's description is over 200",
            ),
            ("keywords", json!(vec!["k"; 11]), "more than 10"),
            ("keywords", json!(["sp ace"]), "keyword"),
            ("homepage", json!("http://example.com"), "isn't an https"),
            (
                "homepage",
                json!(format!("https://{}", "x".repeat(2050))),
                "over 2048",
            ),
            ("latest", json!("9.9.9"), "isn't among"),
            (
                "tags",
                json!({"latest": "9.9.9"}),
                "isn't one of its versions",
            ),
            ("versions", json!([]), "no versions"),
            ("signer", json!({"identity": "x".repeat(1025)}), "over 1024"),
        ] {
            let mut c = can("a");
            c[field] = value;
            let e = refused(&catalog(vec![c]));
            assert!(e.contains(why), "{field}: {e}");
        }
    }

    #[test]
    fn digests_times_and_platforms_are_checked() {
        for (path, value, why) in [
            ("index", json!("sha256:short"), "digest"),
            ("released", json!("yesterday"), "RFC 3339"),
            ("version", json!("1.0.0 "), "isn't a tag"),
        ] {
            let mut c = can("a");
            c["versions"][0][path] = value.clone();
            if path == "version" {
                c["latest"] = value;
                c["tags"] = json!({});
            }
            let e = refused(&catalog(vec![c]));
            assert!(e.contains(why), "{path}: {e}");
        }
        let mut c = can("a");
        c["versions"][0]["platforms"][0]["manifest"] = json!(format!("sha256:{}", "A".repeat(64)));
        assert!(refused(&catalog(vec![c])).contains("digest"));
        let mut c = can("a");
        c["versions"][0]["platforms"][0]["platform"] = json!("linux");
        assert!(refused(&catalog(vec![c])).contains("OS/ARCH"));
        let mut v = catalog(vec![can("a")]);
        v["generated"] = json!("now");
        assert!(refused(&v).contains("generated"));
    }

    #[test]
    fn control_characters_anywhere_are_refused() {
        for text in ["red \u{1b}[31m", "bell\u{7}", "c1 \u{9b}31m", "line\nbreak"] {
            let mut c = can("a");
            c["description"] = json!(text);
            assert!(
                refused(&catalog(vec![c])).contains("control character"),
                "{text:?}"
            );
        }
        // In a member this reader doesn't know, and in a key.
        let mut c = can("a");
        c["future"] = json!({"x\u{1b}": "y"});
        assert!(refused(&catalog(vec![c])).contains("control character"));
    }

    #[test]
    fn cans_must_be_sorted_and_unique() {
        assert!(refused(&catalog(vec![can("b"), can("a")])).contains("sorted"));
        assert!(refused(&catalog(vec![can("a"), can("a")])).contains("repeats"));
    }

    /// A fetcher that answers from a list, recording the ETags it was sent.
    struct Server {
        answers: std::cell::RefCell<Vec<Result<Got, String>>>,
        asked: std::cell::RefCell<Vec<(String, Option<String>)>>,
    }

    impl Server {
        fn new(answers: Vec<Result<Got, String>>) -> Self {
            Server {
                answers: std::cell::RefCell::new(answers),
                asked: std::cell::RefCell::new(Vec::new()),
            }
        }
        fn get(&self, url: &str, etag: Option<&str>) -> Result<Got, String> {
            self.asked
                .borrow_mut()
                .push((url.to_string(), etag.map(str::to_string)));
            let mut a = self.answers.borrow_mut();
            assert!(!a.is_empty(), "unexpected fetch of {url}");
            a.remove(0)
        }
    }

    fn new(v: &Value, etag: &str) -> Result<Got, String> {
        Ok(Got::New {
            bytes: v.to_string().into_bytes(),
            etag: Some(etag.into()),
        })
    }

    fn bundle() -> Result<Got, String> {
        Ok(Got::New {
            bytes: b"{}".to_vec(),
            etag: None,
        })
    }

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn signed(_: &str, _: &str) -> Result<String, String> {
        Ok("hub.yml".into())
    }

    fn unsigned(_: &str, _: &str) -> Result<String, String> {
        Err("its signature doesn't check out: forged".into())
    }

    fn run(
        dir: &Path,
        opts: Options,
        now: u64,
        server: &Server,
        check: Check<'_>,
    ) -> Result<Loaded, Error> {
        load_with(
            &official(),
            dir,
            opts,
            at(now),
            &|u, e| server.get(u, e),
            check,
        )
    }

    #[test]
    fn a_copy_is_fetched_checked_kept_and_used_while_fresh() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("cantainer");
        let one = catalog(vec![can("a")]);
        let server = Server::new(vec![new(&one, "\"e1\""), bundle()]);
        let got = run(&dir, Options::default(), 1000, &server, &signed).expect("loads");
        assert_eq!(
            (got.catalog.cans.len(), got.signer.as_str()),
            (1, "hub.yml")
        );
        assert_eq!(got.fetched, at(1000));
        assert!(got.warning.is_none());
        assert_eq!(
            server.asked.borrow()[1].0,
            "https://cantainer.github.io/cans/index.json.sigstore.json"
        );
        assert!(dir.join("index.json.sigstore.json").is_file());
        // Fresh: no fetch at all (the server has no answers left).
        let again = run(&dir, Options::default(), 1000 + 3599, &server, &signed).expect("cached");
        assert_eq!(again.fetched, at(1000));
        // Offline, however old.
        let offline = Options {
            offline: true,
            ..Options::default()
        };
        assert!(run(&dir, offline, 1_000_000, &server, &signed).is_ok());
    }

    #[test]
    fn a_stale_copy_is_asked_about_with_its_etag() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("cantainer");
        let one = catalog(vec![can("a")]);
        let two = catalog(vec![can("a"), can("b")]);
        let server = Server::new(vec![
            new(&one, "\"e1\""),
            bundle(),
            Ok(Got::Unchanged),
            new(&two, "\"e2\""),
            bundle(),
        ]);
        run(&dir, Options::default(), 1000, &server, &signed).expect("first");
        // Stale: unchanged, so the copy is confirmed now.
        let same = run(&dir, Options::default(), 5000, &server, &signed).expect("unchanged");
        assert_eq!((same.catalog.cans.len(), same.fetched), (1, at(5000)));
        assert_eq!(server.asked.borrow()[2].1.as_deref(), Some("\"e1\""));
        // --refresh while fresh: fetched, and the new copy replaces it.
        let refresh = Options {
            refresh: true,
            ..Options::default()
        };
        let newer = run(&dir, refresh, 5001, &server, &signed).expect("new");
        assert_eq!(newer.catalog.cans.len(), 2);
    }

    #[test]
    fn a_failed_refresh_falls_back_to_the_checked_copy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("cantainer");
        let one = catalog(vec![can("a")]);
        let forged = catalog(vec![can("a"), can("evil")]);
        let server = Server::new(vec![
            new(&one, "\"e1\""),
            bundle(),
            Err("connection refused".into()),
            new(&forged, "\"e9\""),
            bundle(),
            new(&json!({"catalog_version": 3}), "\"e3\""),
        ]);
        run(&dir, Options::default(), 1000, &server, &signed).expect("first");
        let e = run(&dir, Options::default(), 9000, &server, &signed).expect("fallback");
        assert!(
            e.warning
                .as_deref()
                .is_some_and(|w| w.contains("connection refused")),
            "{e:?}"
        );
        // A copy whose signature fails is never kept.
        let f = run(&dir, Options::default(), 9000, &server, &unsigned).expect("fallback");
        assert!(f.warning.as_deref().is_some_and(|w| w.contains("forged")));
        assert_eq!(f.catalog.cans.len(), 1);
        let kept = std::fs::read_to_string(dir.join("index.json")).expect("read");
        assert!(!kept.contains("evil"));
        // A newer format: refused, the copy used.
        let v = run(&dir, Options::default(), 9000, &server, &signed).expect("fallback");
        assert!(
            v.warning
                .as_deref()
                .is_some_and(|w| w.contains("format version 3"))
        );
    }

    #[test]
    fn without_a_copy_failures_are_errors() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("cantainer");
        let offline = Options {
            offline: true,
            ..Options::default()
        };
        let none = Server::new(vec![]);
        let e = run(&dir, offline, 0, &none, &signed).expect_err("offline");
        assert!(e.to_string().contains("without --offline"), "{e}");
        let down = Server::new(vec![Err("HTTP 503".into())]);
        let e = run(&dir, Options::default(), 0, &down, &signed).expect_err("down");
        assert_eq!(e.to_string(), "the cantainer catalog: HTTP 503");
        let one = catalog(vec![can("a")]);
        let odd = Server::new(vec![new(&one, "\"e\""), Ok(Got::Unchanged)]);
        let e = run(&dir, Options::default(), 0, &odd, &signed).expect_err("odd");
        assert!(e.to_string().contains("unexpected 304"), "{e}");
        let bad = Server::new(vec![
            new(&one, "\"e\""),
            Ok(Got::New {
                bytes: vec![0xff],
                etag: None,
            }),
        ]);
        assert!(run(&dir, Options::default(), 0, &bad, &signed).is_err());
    }

    #[test]
    fn a_damaged_copy_counts_as_none() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("cantainer");
        let one = catalog(vec![can("a")]);
        let server = Server::new(vec![new(&one, "\"e1\""), bundle()]);
        run(&dir, Options::default(), 1000, &server, &signed).expect("first");
        let path = dir.join("index.json");
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(&path, text.replace("an MCP server", "trust me")).expect("write");
        let offline = Options {
            offline: true,
            ..Options::default()
        };
        assert!(run(&dir, offline, 1000, &server, &signed).is_err());
    }

    #[test]
    fn only_https_is_fetched_and_files_only_when_allowed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("index.json");
        std::fs::write(&path, b"{}").expect("write");
        let url = format!("file://{}", path.display());
        assert!(
            get(&url, None, false)
                .err()
                .is_some_and(|e| e.contains("only https://"))
        );
        assert!(matches!(get(&url, None, true), Ok(Got::New { bytes, .. }) if bytes == b"{}"));
        assert!(
            get("http://example.com/x", None, true)
                .err()
                .is_some_and(|e| e.contains("only https://"))
        );
        std::fs::write(&path, vec![b' '; MAX_BYTES + 1]).expect("write");
        assert!(
            get(&url, None, true)
                .err()
                .is_some_and(|e| e.contains("over 5 MiB"))
        );
        assert!(get("file:///nonexistent/x", None, true).is_err());
    }

    /// Can Hub's index.json as published on 2026-12-23, and its attestation by the cans hub
    /// workflow (cosign attest-blob, cantainer/cans#75).
    const LIVE: &[u8] = include_bytes!("../testdata/catalog.json");
    const LIVE_BUNDLE: &str = include_str!("../testdata/catalog.sigstore.json");

    #[test]
    fn the_published_catalog_reads_and_its_signature_checks_out() {
        use sigstore_verify::trust_root::{SIGSTORE_PRODUCTION_TRUSTED_ROOT, TrustedRoot};
        let c = parse(LIVE, Some("ghcr.io/cantainer")).expect("the live catalog reads");
        assert!(c.cans.len() >= 19, "{}", c.cans.len());
        // Every right it claims is one this cant can read.
        for e in &c.cans {
            assert!(e.rights.is_some(), "{}", e.name);
            assert!(!RESERVED.contains(&e.name.as_str()), "{}", e.name);
        }
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).expect("root");
        let digest = format!("sha256:{}", cant_store::Digest::of_bytes(LIVE).hex());
        let source = official();
        let signer = verify(LIVE_BUNDLE, &digest, &source.signer, &root).expect("verifies");
        assert_eq!(
            signer,
            "https://github.com/cantainer/cans/.github/workflows/hub.yml@refs/heads/main"
        );
        // Another file, or another signer, is refused.
        let other = format!("sha256:{}", "0".repeat(64));
        assert!(verify(LIVE_BUNDLE, &other, &source.signer, &root).is_err());
        let someone = crate::sigstore::Signer::Identity {
            identity:
                "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main"
                    .into(),
            issuer: "https://token.actions.githubusercontent.com".into(),
        };
        let e = verify(LIVE_BUNDLE, &digest, &someone, &root).expect_err("another signer");
        assert!(e.starts_with("its signature doesn't check out"), "{e}");
    }

    /// The real thing, over HTTPS: fetched, its signature checked against Sigstore's trust
    /// root (TUF), cached; asked again with its ETag, which GitHub Pages answers with 304.
    #[test]
    #[ignore = "fetches https://cantainer.github.io/cans/index.json"]
    fn the_live_catalog_loads_over_https() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (cache, data) = (tmp.path().join("cache"), tmp.path().join("data"));
        let got = load(&official(), &cache, &data, Options::default()).expect("loads");
        assert!(got.catalog.cans.len() >= 19);
        assert!(got.warning.is_none());
        let state: State = serde_json::from_slice(
            &std::fs::read(cache.join("cantainer/state.json")).expect("state"),
        )
        .expect("state");
        assert!(state.etag.is_some(), "GitHub Pages sends an ETag");
        let refresh = Options {
            refresh: true,
            ..Options::default()
        };
        let again = load(&official(), &cache, &data, refresh).expect("again");
        assert!(again.warning.is_none());
        assert_eq!(again.catalog.cans.len(), got.catalog.cans.len());
        // A URL that doesn't exist: an error, the copy used.
        let mut gone = official();
        gone.url = "https://cantainer.github.io/cans/no-such-index.json".into();
        let fallback = load(&gone, &cache, &data, refresh).expect("fallback");
        assert!(
            fallback
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("404")),
            "{:?}",
            fallback.warning
        );
    }

    #[test]
    fn reserved_names_include_canx_commands() {
        for w in ["search", "list", "info", "source", "x"] {
            assert!(RESERVED.contains(&w));
        }
    }

    #[test]
    fn lookalikes_are_one_edit_from_an_official_name() {
        let official = ["server-memory", "git", "mcp-server-fetch"];
        let near = |n| lookalike(n, official);
        assert_eq!(near("server-memory"), Some("server-memory"));
        assert_eq!(near("server-memorry"), Some("server-memory"));
        assert_eq!(near("server-memry"), Some("server-memory"));
        assert_eq!(near("server-nemory"), Some("server-memory"));
        assert_eq!(near("gitt"), Some("git"));
        assert_eq!(near("it"), Some("git"));
        assert_eq!(near("server-mem"), None);
        assert_eq!(near("jq"), None);
        assert_eq!(near("mcp-server-fetch2"), Some("mcp-server-fetch"));
        assert_eq!(near("server-meomry"), None);
    }

    #[test]
    fn a_namespace_may_have_a_port_but_not_a_tag() {
        let doc = |ns: &str| {
            json!({"catalog_version": 1, "publisher": {"name": "T", "namespace": ns},
                "generated": "2026-12-21T13:34:23Z", "cans": []})
            .to_string()
        };
        assert!(parse(doc("127.0.0.1:5000/team").as_bytes(), None).is_ok());
        for bad in ["ghcr.io/acme:1", "ghcr.io", "ghcr.io/a@sha256:x"] {
            assert!(parse(doc(bad).as_bytes(), None).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_catalog_and_its_signature_are_fetched_together() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("index.json");
        let doc = json!({"catalog_version": 1, "publisher": {"name": "T", "namespace": "ghcr.io/t"},
            "generated": "2026-12-21T13:34:23Z", "cans": []});
        std::fs::write(&file, doc.to_string()).expect("write");
        let url = format!("file://{}", file.display());
        assert_eq!(namespace_of(&url, true).as_deref(), Ok("ghcr.io/t"));
        assert!(fetch_signed(&url, true).is_err_and(|e| e.contains("index.json.sigstore.json")));
        std::fs::write(dir.path().join("index.json.sigstore.json"), [0xff, 0xfe]).expect("write");
        assert!(fetch_signed(&url, true).is_err_and(|e| e.ends_with("isn't text")));
        std::fs::write(dir.path().join("index.json.sigstore.json"), "{}").expect("write");
        let (bytes, bundle) = fetch_signed(&url, true).expect("fetched");
        assert_eq!(bytes, doc.to_string().into_bytes());
        assert_eq!(bundle, "{}");
        assert!(fetch_signed(&url, false).is_err());
        assert!(
            Got::Unchanged
                .bytes("u")
                .is_err_and(|e| e == "u: an unexpected 304")
        );
    }
}
