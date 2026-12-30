//! A pulled can's signature: checked against the trust policy before anything else is
//! downloaded ([`check`]), and recorded beside the can's reference so that running it later
//! needs no network and no cryptography, only the record and the policy ([`Record::allowed`]).

use std::path::{Path, PathBuf};

use cant_pack::layout::{ImageManifest, MANIFEST_MEDIA_TYPE};
use cant_store::Digest;
use oci_client::Client;
use oci_client::secrets::RegistryAuth;
use sigstore_verify::trust_root::TrustedRoot;

use crate::sigstore::{self, BUNDLE_MEDIA_TYPE, Signer};
use crate::trust::{Entry, Policy, Rule};
use crate::{Error, Reference, Report, msg, retry};

/// What a referrer bundle is, by the predicate type cosign writes in its manifest's
/// annotations (`dev.sigstore.bundle.predicateType`), and how many of how large are looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `cosign sign`: at most 16, each about 10 KB (1 MiB at most). A bundle without the
    /// annotation counts as one (older cosign), and its predicate is checked when verified.
    Signature,
    /// A scan report (`cosign attest --type` [`sigstore::REPORT_PREDICATE`]): at most 32, each
    /// up to 16 MiB (the SARIF log is inside).
    Report,
}

impl Kind {
    fn wants(self, predicate_type: Option<&str>) -> bool {
        match self {
            Kind::Signature => predicate_type.is_none_or(|t| t == sigstore::COSIGN_PREDICATE),
            Kind::Report => predicate_type == Some(sigstore::REPORT_PREDICATE),
        }
    }
    fn max_count(self) -> usize {
        match self {
            Kind::Signature => 16,
            Kind::Report => 32,
        }
    }
    fn max_size(self) -> u64 {
        match self {
            Kind::Signature => 1 << 20,
            Kind::Report => 16 << 20,
        }
    }
}

/// The manifest annotation in which cosign names a bundle's predicate type.
const PREDICATE_ANNOTATION: &str = "dev.sigstore.bundle.predicateType";

/// A time (seconds since the epoch) as `2026-12-06 11:50 UTC`.
pub fn utc(seconds: i64) -> String {
    jiff::Timestamp::from_second(seconds).map_or_else(
        |_| format!("{seconds} s after 1970"),
        |t| t.strftime("%Y-%m-%d %H:%M UTC").to_string(),
    )
}

/// How a pulled can's signature was checked, kept beside its reference
/// (`refs/.../<tag>.signature.json`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Record {
    /// The index digest the signature covers.
    pub index: String,
    /// Who signed it (a certificate identity, or `key sha256:…`); `None`: unsigned, accepted by
    /// a `signature = "none"` entry.
    pub signer: Option<String>,
    /// The OIDC issuer of a keyless signer.
    pub issuer: Option<String>,
    /// When the transparency log recorded the signature (seconds since the epoch).
    pub logged: Option<i64>,
    /// The policy entry that accepted it, as [`Entry::describe`] says.
    pub entry: String,
    /// What a keyless signature's certificate says about the build (since 0.0.54; absent in
    /// older records and for key signatures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<sigstore::Build>,
}

impl Record {
    /// Whether `policy`, as it is now, still accepts the can this record describes (the policy
    /// may have changed since the pull). `Err` says why not.
    pub fn allowed(&self, repository: &str, policy: &Policy) -> Result<(), String> {
        let entry = policy.find(repository)?;
        let ok = match (&entry.rule, &self.signer) {
            (Rule::Unsigned, _) => true,
            (Rule::Signed(_), None) => false,
            (Rule::Signed(Signer::Identity { identity, issuer }), Some(signer)) => {
                signer == identity && self.issuer.as_ref() == Some(issuer)
            }
            (Rule::Signed(Signer::Key { pem, .. }), Some(signer)) => {
                sigstore::key_fingerprint(pem).is_ok_and(|k| &k == signer)
            }
        };
        if ok {
            return Ok(());
        }
        Err(format!(
            "it was pulled as {}, but the trust policy now requires {} ({}); pull it again to \
             check it under the policy as it is",
            self.describe(),
            requirement(entry),
            entry.describe()
        ))
    }

    /// "signed by IDENTITY (ISSUER)", "signed by key sha256:…" or "unsigned".
    pub fn describe(&self) -> String {
        match (&self.signer, &self.issuer) {
            (Some(s), Some(i)) => format!("signed by {s} ({i})"),
            (Some(s), None) => format!("signed by {s}"),
            (None, _) => "unsigned".into(),
        }
    }

    /// [`Record::describe`], when it was logged, and which entry accepted it: "signed by X
    /// (I), logged 2026-12-06 11:50 UTC; accepted by built-in entry ghcr.io/cantainer/*".
    pub fn summary(&self) -> String {
        let logged = self
            .logged
            .map(|s| format!(", logged {}", utc(s)))
            .unwrap_or_default();
        format!("{}{logged}; accepted by {}", self.describe(), self.entry)
    }

    pub(crate) fn path(reference_file: &Path) -> PathBuf {
        let mut name = reference_file.as_os_str().to_owned();
        name.push(".signature.json");
        PathBuf::from(name)
    }

    pub(crate) fn read(reference_file: &Path) -> Result<Option<Record>, Error> {
        let path = Record::path(reference_file);
        let Ok(bytes) = std::fs::read(&path) else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| msg(format!("{}: corrupt ({e})", path.display())))
    }

    pub(crate) fn write(&self, reference_file: &Path) -> Result<(), Error> {
        let path = Record::path(reference_file);
        let json = serde_json::to_vec_pretty(self).map_err(|e| msg(e.to_string()))?;
        crate::write(&path, &json)
    }
}

/// What an entry asks for, in words.
fn requirement(entry: &Entry) -> String {
    match &entry.rule {
        Rule::Unsigned => "nothing".into(),
        Rule::Signed(Signer::Identity { identity, issuer }) => {
            format!("a signature by {identity} ({issuer})")
        }
        Rule::Signed(Signer::Key { pem, .. }) => match sigstore::key_fingerprint(pem) {
            Ok(k) => format!("a signature by {k}"),
            Err(e) => format!("a signature by a key that can't be read: {e}"),
        },
    }
}

/// Checks the signature of the can whose index is `digest`, as the policy entry for its
/// repository asks; `data` holds Sigstore's trust root cache (`data/sigstore`). Refusals say
/// what was found and which entry asked for what.
pub(crate) async fn check(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
    digest: &str,
    policy: &Policy,
    data: &Path,
    report: Report<'_>,
) -> Result<Record, Error> {
    let repository = format!("{}/{}", reference.registry(), reference.repository());
    let entry = policy.find(&repository).map_err(msg)?;
    let record = |v: Option<sigstore::Verified>| Record {
        index: digest.to_string(),
        signer: v.as_ref().map(|v| v.signer.clone()),
        issuer: v.as_ref().and_then(|v| v.issuer.clone()),
        logged: v.as_ref().and_then(|v| v.logged),
        entry: entry.describe(),
        build: v.and_then(|v| v.build),
    };
    let signer = match &entry.rule {
        Rule::Unsigned => return Ok(record(None)),
        Rule::Signed(signer) => signer,
    };
    let bundles: Vec<String> = bundles(
        client,
        &reference.clone_with_digest(digest.into()),
        auth,
        report,
        Kind::Signature,
    )
    .await?
    .into_iter()
    .map(|(text, _)| text)
    .collect();
    if bundles.is_empty() {
        return Err(msg(format!(
            "{reference} isn't signed, and the {} requires {}",
            entry.describe(),
            requirement(entry)
        )));
    }
    let root = trust_root(data).await?;
    let mut why = Vec::new();
    for bundle in &bundles {
        match sigstore::verify(bundle, digest, signer, &root) {
            Ok(v) => return Ok(record(Some(v))),
            Err(e) => why.push(match sigstore::claimed_signer(bundle) {
                Some(claimed) => format!("signed by {claimed}: {e}"),
                None => e,
            }),
        }
    }
    Err(msg(format!(
        "{reference} has no signature the trust policy accepts: the {} requires {}; found: {}",
        entry.describe(),
        requirement(entry),
        why.join("; ")
    )))
}

/// Sigstore's trust root (Fulcio, Rekor, timestamp authority keys), through TUF, cached in
/// `data/sigstore`, refreshed when its metadata expires. Key signatures need it too: their
/// transparency log entry is checked against Rekor's keys.
pub(crate) async fn trust_root(data: &Path) -> Result<TrustedRoot, Error> {
    use sigstore_verify::trust_root::TufConfig;
    sigstore::install();
    let http = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(crate::CONNECT_TIMEOUT)
        .read_timeout(crate::READ_TIMEOUT)
        .user_agent(concat!("cant/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| msg(format!("HTTPS client: {e}")))?;
    let config = TufConfig::production()
        .with_cache_dir(data.join("sigstore"))
        .with_http_client(http);
    TrustedRoot::from_tuf(config).await.map_err(|e| {
        msg(format!(
            "can't get Sigstore's trust root (tuf-repo-cdn.sigstore.dev), needed to check \
             signatures: {e}"
        ))
    })
}

/// A scan report attached to a can, verified: what its attestation says (the predicate:
/// `record` and `sarif`, unchecked here), who signed it, and its bundle's manifest digest.
#[derive(Debug, Clone, PartialEq)]
pub struct PulledReport {
    pub predicate: serde_json::Value,
    pub signer: String,
    pub issuer: Option<String>,
    pub logged: Option<i64>,
    pub bundle: String,
}

/// The scan reports attached to the can whose index is `digest`, signed by the signer its
/// policy entry requires for the can itself; and, in words, the ones left out and why. A
/// `signature = "none"` entry trusts no one to vouch for reports: none are kept. Reports are
/// extra: failing to fetch them leaves a note, never fails the pull.
pub(crate) async fn reports(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
    digest: &str,
    policy: &Policy,
    data: &Path,
    report: Report<'_>,
) -> (Vec<PulledReport>, Vec<String>) {
    let repository = format!("{}/{}", reference.registry(), reference.repository());
    let Ok(entry) = policy.find(&repository) else {
        return (Vec::new(), Vec::new());
    };
    let Rule::Signed(signer) = &entry.rule else {
        return (Vec::new(), Vec::new());
    };
    let subject = reference.clone_with_digest(digest.into());
    let found = match bundles(client, &subject, auth, report, Kind::Report).await {
        Ok(found) => found,
        Err(e) => {
            return (
                Vec::new(),
                vec![format!("its reports couldn't be fetched: {e}")],
            );
        }
    };
    if found.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let root = match trust_root(data).await {
        Ok(root) => root,
        Err(e) => {
            return (
                Vec::new(),
                vec![format!("its reports couldn't be checked: {e}")],
            );
        }
    };
    let (mut kept, mut skipped) = (Vec::new(), Vec::new());
    for (text, bundle) in found {
        match sigstore::verify_attestation(&text, digest, signer, &root, sigstore::REPORT_PREDICATE)
        {
            Ok((v, predicate)) => kept.push(PulledReport {
                predicate,
                signer: v.signer,
                issuer: v.issuer,
                logged: v.logged,
                bundle,
            }),
            Err(e) => skipped.push(match sigstore::claimed_signer(&text) {
                Some(claimed) => format!("a report signed by {claimed}: {e}"),
                None => format!("a report: {e}"),
            }),
        }
    }
    (kept, skipped)
}

/// The Sigstore bundles of `kind` that refer to `subject` (a reference by digest), through
/// the referrers API or its tag fallback (GHCR has only the fallback), each with its
/// manifest's digest.
async fn bundles(
    client: &Client,
    subject: &Reference,
    auth: &RegistryAuth,
    report: Report<'_>,
    kind: Kind,
) -> Result<Vec<(String, String)>, Error> {
    let index = retry("the can's signatures", report, || async {
        Ok(client
            .pull_referrers(subject, Some(BUNDLE_MEDIA_TYPE))
            .await?)
    })
    .await?;
    let mut found = Vec::new();
    let wanted = index.manifests.iter().filter(|m| {
        let predicate = m
            .annotations
            .as_ref()
            .and_then(|a| a.get(PREDICATE_ANNOTATION))
            .map(String::as_str);
        kind.wants(predicate)
    });
    for m in wanted.take(kind.max_count()) {
        let at = subject.clone_with_digest(m.digest.clone());
        let (bytes, _) = retry("a signature's manifest", report, || async {
            Ok(client
                .pull_manifest_raw(&at, auth, &[MANIFEST_MEDIA_TYPE])
                .await?)
        })
        .await?;
        if Digest::of_bytes(&bytes).to_string() != m.digest || bytes.len() > crate::MAX_MANIFEST {
            continue;
        }
        let Ok(manifest) = serde_json::from_slice::<ImageManifest>(&bytes) else {
            continue;
        };
        let Some(layer) = manifest
            .layers
            .iter()
            .find(|l| l.media_type == BUNDLE_MEDIA_TYPE && l.size <= kind.max_size())
        else {
            continue;
        };
        let blob = retry("a signature", report, || async {
            let mut blob = Vec::new();
            client
                .pull_blob(&at, layer.digest.as_str(), &mut blob)
                .await?;
            Ok(blob)
        })
        .await?;
        if Digest::of_bytes(&blob).to_string() != layer.digest {
            continue;
        }
        if let Ok(text) = String::from_utf8(blob) {
            found.push((text, m.digest.clone()));
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(text: &str) -> Policy {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("policy.toml");
        std::fs::write(&file, text).expect("write");
        Policy::from_files(&[file]).expect("valid")
    }

    fn signed_by(signer: &str, issuer: Option<&str>) -> Record {
        Record {
            index: "sha256:00".into(),
            signer: Some(signer.into()),
            issuer: issuer.map(Into::into),
            logged: Some(1),
            entry: "built-in entry ghcr.io/cantainer/*".into(),
            build: None,
        }
    }

    /// Without a signer the policy trusts there's no one to vouch for a report, so none is even
    /// asked for (nothing listens at this address: a request would leave a note).
    #[test]
    fn reports_need_a_signer_the_policy_trusts() {
        // The client is an HTTPS one, which needs the system's CA certificates: some build
        // machines (OBS, Nix's sandbox) have none.
        let _ = rustls::crypto::ring::default_provider().install_default();
        if reqwest::Client::builder().build().is_err() {
            eprintln!("skipped: no CA certificates on this machine");
            return;
        }
        let digest = format!("sha256:{}", "0".repeat(64));
        let reference = crate::parse("127.0.0.1:1/team/tool:1").expect("reference");
        let dir = tempfile::tempdir().expect("tempdir");
        for text in [
            "[[trust]]\nmatch = \"127.0.0.1:1/team/*\"\nsignature = \"none\"\n",
            "", // no entry for this registry
        ] {
            let got = crate::runtime().expect("runtime").block_on(reports(
                &crate::client(&reference),
                &reference,
                &RegistryAuth::Anonymous,
                &digest,
                &policy(text),
                dir.path(),
                &|_| {},
            ));
            assert_eq!(got, (Vec::new(), Vec::new()), "{text}");
        }
    }

    #[test]
    fn a_record_is_checked_against_the_policy_as_it_is_now() {
        let (cans, gh) = crate::trust::BUILT_IN;
        let issuer = crate::trust::GITHUB_ISSUER;
        let p = Policy::from_files(&[]).expect("built in");
        let repo = "ghcr.io/cantainer/grep";
        assert_eq!(signed_by(gh, Some(issuer)).allowed(repo, &p), Ok(()));
        let e = signed_by("https://evil", Some(issuer))
            .allowed(repo, &p)
            .expect_err("another signer");
        assert!(e.contains("pulled as signed by https://evil"), "{e}");
        assert!(e.contains(&format!("requires a signature by {gh}")), "{e}");
        assert!(e.contains("pull it again"), "{e}");
        assert!(signed_by(gh, None).allowed(repo, &p).is_err());
        let unsigned = Record {
            signer: None,
            issuer: None,
            ..signed_by(gh, None)
        };
        assert!(unsigned.allowed(repo, &p).is_err());
        assert!(
            unsigned
                .allowed("r.io/x", &p)
                .expect_err("no entry")
                .contains("no trust")
        );
        let _ = cans;

        // A `signature = "none"` entry takes anything.
        let none = policy("[[trust]]\nmatch = \"r.io/*\"\nsignature = \"none\"");
        assert_eq!(unsigned.allowed("r.io/x", &none), Ok(()));
        assert_eq!(signed_by("x", None).allowed("r.io/x", &none), Ok(()));
    }

    #[test]
    fn key_records_match_by_fingerprint() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pem = &crate::sigstore::tests::new_key_pem();
        std::fs::write(dir.path().join("k.pub"), pem).expect("write");
        let file = dir.path().join("policy.toml");
        std::fs::write(&file, "[[trust]]\nmatch = \"r.io/*\"\nkey = \"k.pub\"").expect("write");
        let p = Policy::from_files(&[file]).expect("valid");
        let fingerprint = sigstore::key_fingerprint(pem).expect("valid key");
        assert_eq!(signed_by(&fingerprint, None).allowed("r.io/x", &p), Ok(()));
        let e = signed_by("key sha256:00", None)
            .allowed("r.io/x", &p)
            .expect_err("another key");
        assert!(
            e.contains(&format!("requires a signature by {fingerprint}")),
            "{e}"
        );
        // A key file that isn't a key: never matches, and says why.
        std::fs::write(dir.path().join("k.pub"), "junk").expect("write");
        let file = dir.path().join("policy.toml");
        let p = Policy::from_files(&[file]).expect("read, not yet parsed as a key");
        let e = signed_by(&fingerprint, None)
            .allowed("r.io/x", &p)
            .expect_err("bad key");
        assert!(e.contains("can't be read"), "{e}");
    }

    #[test]
    fn records_describe_their_signer_and_round_trip() {
        let r = signed_by("https://x", Some("https://i"));
        assert_eq!(r.describe(), "signed by https://x (https://i)");
        assert_eq!(
            signed_by("key sha256:1", None).describe(),
            "signed by key sha256:1"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let at = dir.path().join("tag-1");
        assert_eq!(Record::read(&at).expect("absent is fine"), None);
        r.write(&at).expect("write");
        assert_eq!(Record::read(&at).expect("valid"), Some(r.clone()));
        assert!(Record::path(&at).ends_with("tag-1.signature.json"));
        std::fs::write(Record::path(&at), "{").expect("write");
        assert!(Record::read(&at).is_err());
        assert!(
            signed_by("x", None)
                .write(&dir.path().join("no/such/dir"))
                .is_err()
        );
        let unsigned = Record {
            signer: None,
            logged: None,
            ..signed_by("x", None)
        };
        assert_eq!(unsigned.describe(), "unsigned");
        assert_eq!(
            unsigned.summary(),
            "unsigned; accepted by built-in entry ghcr.io/cantainer/*"
        );
        let logged = Record {
            logged: Some(1_796_557_814),
            ..r.clone()
        };
        assert_eq!(
            logged.summary(),
            "signed by https://x (https://i), logged 2026-12-06 11:50 UTC; accepted by \
             built-in entry ghcr.io/cantainer/*"
        );
        let none = policy("[[trust]]\nmatch = \"r.io/*\"\nsignature = \"none\"");
        assert_eq!(requirement(&none.entries[0]), "nothing");
    }

    #[test]
    fn times_past_what_a_calendar_holds_are_still_shown() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(i64::MAX), format!("{} s after 1970", i64::MAX));
    }
}
