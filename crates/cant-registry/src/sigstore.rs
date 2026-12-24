//! Checking a can's Sigstore signature (`design/CANS.md` §4, `spec/can-format.md` §7).
//!
//! cosign 3 signs a can's index as a DSSE envelope: an in-toto statement whose subject is the
//! index digest, predicate type [`COSIGN_PREDICATE`], with a Fulcio certificate (keyless) or a
//! public-key hint, a Rekor entry and an RFC 3161 timestamp. [`verify`] checks such a bundle
//! with `sigstore-verify` against the index digest, and checks the signer: a keyless signature
//! must come from the identity and issuer the trust policy names, a key-based one from its key.
//!
//! `sigstore-verify`'s own cryptography defaults to `aws-lc-rs`, a C library that our static
//! musl builds would have to compile for every target. It lets a program plug in its own
//! backend instead; [`RingProvider`] is that backend, verification only, on `ring`, the same
//! library rustls uses here for TLS.

use ring::digest;
use ring::signature::{self as sig, UnparsedPublicKey, VerificationAlgorithm};
use sigstore_verify::crypto::{CryptoProvider, Error as CryptoError, HashContext, SigningScheme};
use sigstore_verify::trust_root::TrustedRoot;
use sigstore_verify::types::{Artifact, Bundle, DerPublicKey, HashAlgorithm, Sha256Hash};
use sigstore_verify::{PublicKeyVerificationPolicy, VerificationPolicy, Verifier};

/// The in-toto predicate type of `cosign sign` (cosign 3, new bundle format).
pub const COSIGN_PREDICATE: &str = "https://sigstore.dev/cosign/sign/v1";

/// The media type of a Sigstore bundle, also the artifact type of its referrer manifest.
pub const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// Who a signature must come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    /// A keyless signature: the certificate's subject (a workflow URI, an email) and the OIDC
    /// issuer that vouched for it, both matched exactly.
    Identity { identity: String, issuer: String },
    /// A signature made with this public key (PEM, as `cosign generate-key-pair` writes it),
    /// recorded in the transparency log like a keyless one: `sigstore-verify` accepts no
    /// signature without a log entry or a timestamp authority's timestamp.
    Key { pem: String },
}

/// What a verified signature says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The signer: the certificate identity, or `key sha256:…` (the key's fingerprint).
    pub signer: String,
    /// The OIDC issuer (keyless only).
    pub issuer: Option<String>,
    /// When the transparency log recorded the signature (seconds since the epoch), if it did.
    pub logged: Option<i64>,
    /// What a keyless signature's certificate says about the build that signed (keyless only).
    pub build: Option<Build>,
}

/// What a verified keyless certificate says about the build that made the signature: Fulcio's
/// CI claims (its extensions under 1.3.6.1.4.1.57264.1). Trustworthy only as far as the
/// certificate is: read after it, its chain and its log entry were checked. A claim that is
/// missing, over [`Build::MAX`] characters or has control characters is left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Build {
    /// The repository built (`source_repository_uri`, .1.12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    /// The commit built (`source_repository_digest`, .1.13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The ref built, `refs/heads/main` (`source_repository_ref`, .1.14).
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    /// The workflow that ran (`build_config_uri`, .1.18).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow: Option<String>,
    /// What started it, `push` (`build_trigger`, .1.20).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<String>,
    /// The run, a URL with its logs (`run_invocation_uri`, .1.21).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// `github-hosted` or `self-hosted` (`runner_environment`, .1.11).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// `public` or `private` when it signed (.1.22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

impl Build {
    /// The longest claim kept.
    pub const MAX: usize = 512;

    /// The claims of `bundle`'s signing certificate, or `None` when it has none.
    fn of(bundle: &Bundle) -> Option<Build> {
        let cert = bundle.signing_certificate()?;
        let c = sigstore_verify::crypto::parse_certificate_info(cert)
            .ok()?
            .ci_claims;
        let keep = |v: &Option<String>| {
            v.as_ref()
                .filter(|s| s.len() <= Self::MAX && !s.chars().any(char::is_control))
                .cloned()
        };
        let b = Build {
            repository: keep(&c.source_repository_uri),
            commit: keep(&c.source_repository_digest),
            git_ref: keep(&c.source_repository_ref),
            workflow: keep(&c.build_config_uri),
            trigger: keep(&c.build_trigger),
            run: keep(&c.run_invocation_uri),
            runner: keep(&c.runner_environment),
            visibility: keep(&c.source_repository_visibility_at_signing),
        };
        (b != Build::default()).then_some(b)
    }

    /// "REPOSITORY@COMMIT (REF), run RUN", what is known of it.
    pub fn describe(&self) -> String {
        let mut s = self.repository.clone().unwrap_or_else(|| "?".into());
        if let Some(c) = &self.commit {
            s.push('@');
            s.push_str(c.get(..12).unwrap_or(c));
        }
        if let Some(r) = &self.git_ref {
            s.push_str(&format!(" ({r})"));
        }
        if let Some(r) = &self.run {
            s.push_str(&format!(", run {r}"));
        }
        s
    }
}

/// Checks `bundle` (a Sigstore bundle's JSON) as a signature of the index `digest`
/// (`sha256:…`) by `signer`, against `root` (Sigstore's trust root: Fulcio, Rekor and timestamp
/// authority keys). The error says what's wrong, in words for the user.
pub fn verify(
    bundle: &str,
    digest: &str,
    signer: &Signer,
    root: &TrustedRoot,
) -> Result<Verified, String> {
    verify_statement(bundle, digest, signer, root, COSIGN_PREDICATE).map(|(v, _)| v)
}

/// Checks `bundle` as an attestation of the index `digest` with predicate type
/// `predicate_type` (`cosign attest --type`) by `signer`, as [`verify`] checks a signature:
/// what it says, and the predicate.
pub fn verify_attestation(
    bundle: &str,
    digest: &str,
    signer: &Signer,
    root: &TrustedRoot,
    predicate_type: &str,
) -> Result<(Verified, serde_json::Value), String> {
    verify_statement(bundle, digest, signer, root, predicate_type)
}

/// The predicate type of a scan report attached to a can (`cosign attest --type`;
/// spec/can-format.md, "Scan reports").
pub const REPORT_PREDICATE: &str = "https://cantainer.github.io/cantainer/spec/report/v1";

fn verify_statement(
    bundle: &str,
    digest: &str,
    signer: &Signer,
    root: &TrustedRoot,
    predicate_type: &str,
) -> Result<(Verified, serde_json::Value), String> {
    install();
    let what = if predicate_type == COSIGN_PREDICATE {
        "signature"
    } else {
        "attestation"
    };
    let bundle = Bundle::from_json(bundle).map_err(|e| format!("unreadable {what}: {e}"))?;
    let predicate = predicate(&bundle, predicate_type)?;
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("can't check a signature of {digest} (not sha256)"))?;
    let hash = Sha256Hash::from_hex(hex).map_err(|e| format!("bad digest {digest}: {e}"))?;
    let verifier = Verifier::new(root).map_err(|e| format!("Sigstore trust root: {e}"))?;
    let artifact = Artifact::from(hash);
    match signer {
        Signer::Identity { identity, issuer } => {
            let policy = VerificationPolicy::new(identity.as_str(), issuer.as_str());
            let result = verifier
                .verify(artifact, &bundle, &policy)
                .map_err(|e| e.to_string())?;
            Ok((
                Verified {
                    signer: identity.clone(),
                    issuer: Some(issuer.clone()),
                    logged: result.integrated_time().map(|t| t.as_second()),
                    build: Build::of(&bundle),
                },
                predicate,
            ))
        }
        Signer::Key { pem } => {
            let fingerprint = key_fingerprint(pem)?;
            let key = DerPublicKey::from_pem(pem).map_err(|e| format!("bad public key: {e}"))?;
            let policy = PublicKeyVerificationPolicy::new(key);
            let result = verifier
                .verify(artifact, &bundle, &policy)
                .map_err(|e| e.to_string())?;
            Ok((
                Verified {
                    signer: fingerprint,
                    issuer: None,
                    logged: result.integrated_time().map(|t| t.as_second()),
                    build: None,
                },
                predicate,
            ))
        }
    }
}

/// How a key signer is named: `key sha256:…`, the digest of its DER SubjectPublicKeyInfo.
pub fn key_fingerprint(pem: &str) -> Result<String, String> {
    let key = DerPublicKey::from_pem(pem).map_err(|e| format!("bad public key: {e}"))?;
    Ok(format!(
        "key {}",
        cant_store::Digest::of_bytes(key.as_bytes())
    ))
}

/// The signer named in a keyless bundle's certificate, unchecked: only for saying who signed
/// a can that the policy refused ("signed by X, but the policy trusts Y").
pub fn claimed_signer(bundle: &str) -> Option<String> {
    let bundle = Bundle::from_json(bundle).ok()?;
    let cert = bundle.signing_certificate()?;
    let info = sigstore_verify::crypto::parse_certificate_info(cert).ok()?;
    info.identity.map(|i| i.as_str().to_string())
}

/// The predicate of the in-toto statement in `bundle`, which must have type `wanted`: cosign's
/// signing statement for a signature (an attestation of the same digest by the same workflow,
/// an SBOM or a scan report, says something else), a report's type for a report.
fn predicate(bundle: &Bundle, wanted: &str) -> Result<serde_json::Value, String> {
    use sigstore_verify::types::bundle::SignatureContent;
    let what = if wanted == COSIGN_PREDICATE {
        "a cosign signature"
    } else {
        "the attestation wanted"
    };
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return Err(format!("not {what} (no DSSE envelope)"));
    };
    #[derive(serde::Deserialize)]
    struct Statement {
        #[serde(rename = "predicateType")]
        predicate_type: String,
        #[serde(default)]
        predicate: serde_json::Value,
    }
    let statement: Statement = serde_json::from_slice(envelope.payload.as_bytes())
        .map_err(|e| format!("not {what} ({e})"))?;
    if statement.predicate_type != wanted {
        return Err(format!(
            "not {what} (predicate {})",
            statement.predicate_type
        ));
    }
    Ok(statement.predicate)
}

/// Makes [`RingProvider`] `sigstore-verify`'s backend, once per process. Anything that uses
/// the sigstore crates (verifying, and the TUF client checking its metadata) calls it first:
/// without a backend they panic.
pub(crate) fn install() {
    static RING: RingProvider = RingProvider;
    // Fails only if a provider is already installed: ours, by an earlier call.
    let _ = sigstore_verify::crypto::install_default_provider(&RING);
}

/// `sigstore-verify`'s cryptography on `ring`: digests and signature checks, nothing else
/// (no key generation, no signing).
#[derive(Debug)]
pub struct RingProvider;

struct RingHash(digest::Context);

impl HashContext for RingHash {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize(self: Box<Self>) -> Vec<u8> {
        self.0.finish().as_ref().to_vec()
    }
}

/// `ring`'s algorithm for a scheme. Keys arrive as `ring` wants them: the bit string inside a
/// SubjectPublicKeyInfo (an uncompressed point, a PKCS#1 RSA key, 32 Ed25519 bytes). P-521,
/// ML-DSA and Ed25519ph aren't in `ring`; Sigstore's public instance and cosign use none of
/// them.
fn algorithm(scheme: SigningScheme) -> Option<&'static dyn VerificationAlgorithm> {
    Some(match scheme {
        SigningScheme::EcdsaP256Sha256 => &sig::ECDSA_P256_SHA256_ASN1,
        SigningScheme::EcdsaP256Sha384 => &sig::ECDSA_P256_SHA384_ASN1,
        SigningScheme::EcdsaP384Sha256 => &sig::ECDSA_P384_SHA256_ASN1,
        SigningScheme::EcdsaP384Sha384 => &sig::ECDSA_P384_SHA384_ASN1,
        SigningScheme::Ed25519 => &sig::ED25519,
        SigningScheme::RsaPssSha256 => &sig::RSA_PSS_2048_8192_SHA256,
        SigningScheme::RsaPssSha384 => &sig::RSA_PSS_2048_8192_SHA384,
        SigningScheme::RsaPssSha512 => &sig::RSA_PSS_2048_8192_SHA512,
        SigningScheme::RsaPkcs1Sha256 => &sig::RSA_PKCS1_2048_8192_SHA256,
        SigningScheme::RsaPkcs1Sha384 => &sig::RSA_PKCS1_2048_8192_SHA384,
        SigningScheme::RsaPkcs1Sha512 => &sig::RSA_PKCS1_2048_8192_SHA512,
        _ => return None,
    })
}

impl CryptoProvider for RingProvider {
    fn hash(&self, algorithm: HashAlgorithm) -> Result<Box<dyn HashContext>, CryptoError> {
        let alg = match algorithm {
            HashAlgorithm::Sha2256 => &digest::SHA256,
            HashAlgorithm::Sha2384 => &digest::SHA384,
            HashAlgorithm::Sha2512 => &digest::SHA512,
            other => {
                return Err(CryptoError::UnsupportedAlgorithm(format!(
                    "cannot compute {other} digests"
                )));
            }
        };
        Ok(Box::new(RingHash(digest::Context::new(alg))))
    }

    fn verify_raw(
        &self,
        scheme: SigningScheme,
        key: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let alg = algorithm(scheme).ok_or_else(|| {
            CryptoError::UnsupportedAlgorithm(format!("{scheme:?} signatures aren't supported"))
        })?;
        UnparsedPublicKey::new(alg, key)
            .verify(data, signature)
            .map_err(|_| CryptoError::SignatureInvalid { scheme })
    }

    /// `ring` verifies only over the signed bytes, never over a digest someone else computed.
    /// cosign's DSSE signatures are over bytes, so this path is never taken for them.
    fn verify_prehashed(
        &self,
        scheme: SigningScheme,
        _key: &[u8],
        _digest: &[u8],
        _signature: &[u8],
    ) -> Result<(), CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm(format!(
            "{scheme:?} signatures over a precomputed digest aren't supported"
        )))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sigstore_verify::trust_root::SIGSTORE_PRODUCTION_TRUSTED_ROOT;

    /// cosign 3.1.4's keyless signature of `ghcr.io/cantainer/cant:0.0.23` (the index), made by
    /// cantainer's release workflow and fetched from GHCR's referrers tag.
    const BUNDLE: &str = include_str!("../testdata/cant-0.0.23.sigstore.json");
    const DIGEST: &str = "sha256:197bf18d0fea014cb4eb0c2b3d9c1818a9c0b218f3fa54c396fb5ab5afc17081";
    const IDENTITY: &str =
        "https://github.com/cantainer/cantainer/.github/workflows/release.yml@refs/tags/v0.0.23";
    const ISSUER: &str = "https://token.actions.githubusercontent.com";

    fn root() -> TrustedRoot {
        TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).expect("test setup")
    }

    fn release() -> Signer {
        Signer::Identity {
            identity: IDENTITY.into(),
            issuer: ISSUER.into(),
        }
    }

    #[test]
    fn a_cosign_3_keyless_signature_verifies() {
        let v = verify(BUNDLE, DIGEST, &release(), &root()).expect("test setup");
        assert_eq!(v.signer, IDENTITY);
        assert_eq!(v.issuer.as_deref(), Some(ISSUER));
        // 2026-12-06, when the release workflow signed it.
        assert_eq!(v.logged, Some(1_796_557_814));
        // What its certificate says about the build: cantainer's release workflow at the tag.
        let b = v.build.expect("a keyless certificate's claims");
        assert_eq!(
            b.repository.as_deref(),
            Some("https://github.com/cantainer/cantainer")
        );
        assert_eq!(b.git_ref.as_deref(), Some("refs/tags/v0.0.23"));
        assert!(
            b.workflow
                .as_deref()
                .is_some_and(|w| w.contains("/.github/workflows/release.yml@refs/tags/v0.0.23")),
            "{b:?}"
        );
        assert!(
            b.commit
                .as_deref()
                .is_some_and(|c| c.len() == 40 && c.bytes().all(|x| x.is_ascii_hexdigit())),
            "{b:?}"
        );
        assert!(
            b.run.as_deref().is_some_and(
                |r| r.starts_with("https://github.com/cantainer/cantainer/actions/runs/")
            ),
            "{b:?}"
        );
        assert!(
            b.describe()
                .starts_with("https://github.com/cantainer/cantainer@"),
            "{}",
            b.describe()
        );
        assert!(
            b.describe().contains(" (refs/tags/v0.0.23), run https://"),
            "{}",
            b.describe()
        );
        assert_eq!(claimed_signer(BUNDLE).as_deref(), Some(IDENTITY));
    }

    #[test]
    fn another_signer_is_refused() {
        for (identity, issuer) in [
            (
                "https://github.com/cantainer/cans/.github/workflows/build.yml@refs/heads/main",
                ISSUER,
            ),
            (IDENTITY, "https://accounts.google.com"),
        ] {
            let signer = Signer::Identity {
                identity: identity.into(),
                issuer: issuer.into(),
            };
            let e = verify(BUNDLE, DIGEST, &signer, &root()).expect_err("refused");
            assert!(e.contains("mismatch"), "{identity} {issuer}: {e}");
        }
    }

    /// cosign 3.1.4's attestation of a scan report (`cosign attest --key --type
    /// REPORT_PREDICATE`) on a test can's index in a local registry, logged in Rekor.
    const REPORT: &str = include_str!("../testdata/report-key.sigstore.json");
    const REPORT_KEY: &str = include_str!("../testdata/report-key.pub");
    const REPORT_DIGEST: &str = include_str!("../testdata/report-key.digest");

    #[test]
    fn a_report_attestation_verifies_and_isnt_a_signature() {
        let key = Signer::Key {
            pem: REPORT_KEY.into(),
        };
        let digest = REPORT_DIGEST.trim();
        let (v, predicate) =
            verify_attestation(REPORT, digest, &key, &root(), REPORT_PREDICATE).expect("verifies");
        assert!(
            v.signer.starts_with("key sha256:") && v.logged.is_some() && v.build.is_none(),
            "{v:?}"
        );
        assert_eq!(predicate["record"]["record_version"], 1);
        assert_eq!(predicate["sarif"]["version"], "2.1.0");
        // Not a signature of the can, and a signature isn't a report.
        let e = verify(REPORT, digest, &key, &root()).expect_err("not a signature");
        assert!(
            e.contains(&format!(
                "not a cosign signature (predicate {REPORT_PREDICATE})"
            )),
            "{e}"
        );
        let e = verify_attestation(BUNDLE, DIGEST, &release(), &root(), REPORT_PREDICATE)
            .expect_err("not a report");
        assert!(
            e.contains(
                "not the attestation wanted (predicate https://sigstore.dev/cosign/sign/v1)"
            ),
            "{e}"
        );
        // Another key, another digest.
        let other = Signer::Key {
            pem: "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n".into(),
        };
        assert!(verify_attestation(REPORT, digest, &other, &root(), REPORT_PREDICATE).is_err());
        let zeros = format!("sha256:{}", "0".repeat(64));
        assert!(verify_attestation(REPORT, &zeros, &key, &root(), REPORT_PREDICATE).is_err());
        assert!(
            verify_attestation("{", digest, &key, &root(), REPORT_PREDICATE)
                .expect_err("unreadable")
                .starts_with("unreadable attestation")
        );
    }

    #[test]
    fn another_digest_is_refused() {
        let other = format!("sha256:{}", "0".repeat(64));
        assert!(verify(BUNDLE, &other, &release(), &root()).is_err());
        assert!(verify(BUNDLE, "sha512:00", &release(), &root()).is_err());
        assert!(verify(BUNDLE, "sha256:zz", &release(), &root()).is_err());
    }

    /// The bundle with one JSON string field changed.
    fn edited(path: &[&str], f: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut v: serde_json::Value = serde_json::from_str(BUNDLE).expect("test setup");
        let mut at = &mut v;
        for p in path {
            at = match p.parse::<usize>() {
                Ok(i) => &mut at[i],
                Err(_) => &mut at[*p],
            };
        }
        f(at);
        v.to_string()
    }

    /// Flips one bit in a base64 field.
    fn flip(v: &mut serde_json::Value) {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut bytes = b64
            .decode(v.as_str().expect("test setup"))
            .expect("test setup");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        *v = b64.encode(bytes).into();
    }

    #[test]
    fn tampering_is_refused() {
        for (path, why) in [
            (&["dsseEnvelope", "payload"][..], "signature invalid"),
            (&["dsseEnvelope", "signatures", "0", "sig"], "timestamp"),
            (
                &["verificationMaterial", "certificate", "rawBytes"],
                "certificate chain",
            ),
            (
                &[
                    "verificationMaterial",
                    "tlogEntries",
                    "0",
                    "inclusionProof",
                    "rootHash",
                ],
                "root hash",
            ),
        ] {
            let e = verify(&edited(path, flip), DIGEST, &release(), &root()).expect_err("refused");
            assert!(e.contains(why), "{path:?}: {e}");
        }
        let no_log = edited(&["verificationMaterial", "tlogEntries"], |v| {
            *v = serde_json::json!([])
        });
        assert!(verify(&no_log, DIGEST, &release(), &root()).is_err());
    }

    #[test]
    fn only_cosign_signatures_count() {
        assert!(verify("{", DIGEST, &release(), &root()).is_err());
        assert!(claimed_signer("{").is_none());
        // The same envelope with another predicate (an attestation) isn't a signature.
        let attestation = edited(&["dsseEnvelope", "payload"], |v| {
            use base64::Engine as _;
            let b64 = base64::engine::general_purpose::STANDARD;
            let mut s: serde_json::Value = serde_json::from_slice(
                &b64.decode(v.as_str().expect("test setup"))
                    .expect("test setup"),
            )
            .expect("test setup");
            s["predicateType"] = "https://cyclonedx.org/bom".into();
            *v = b64.encode(s.to_string()).into();
        });
        let e = verify(&attestation, DIGEST, &release(), &root()).expect_err("refused");
        assert!(e.contains("predicate https://cyclonedx.org/bom"), "{e}");
        let garbage = edited(&["dsseEnvelope", "payload"], |v| *v = "e30K".into());
        assert!(verify(&garbage, DIGEST, &release(), &root()).is_err());
    }

    #[test]
    fn a_key_that_did_not_sign_is_refused() {
        // A P-256 key from ring's test vectors: valid, but not the signer.
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = sig::EcdsaKeyPair::generate_pkcs8(&sig::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("test setup");
        let pair = sig::EcdsaKeyPair::from_pkcs8(
            &sig::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .expect("test setup");
        let pem = spki_pem_p256(sig::KeyPair::public_key(&pair).as_ref());
        let key = Signer::Key { pem: pem.clone() };
        let e = verify(BUNDLE, DIGEST, &key, &root()).expect_err("refused");
        assert!(e.contains("contains a certificate"), "{e}");
        assert!(
            key_fingerprint(&pem)
                .expect("valid")
                .starts_with("key sha256:")
        );
        let bad = Signer::Key { pem: "nope".into() };
        assert!(
            verify(BUNDLE, DIGEST, &bad, &root())
                .expect_err("refused")
                .contains("bad public key")
        );
    }

    /// A new P-256 public key (cosign's default kind), PEM.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos")),
        expect(dead_code, reason = "used by the pull tests")
    )]
    pub(crate) fn new_key_pem() -> String {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = sig::EcdsaKeyPair::generate_pkcs8(&sig::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("test setup");
        let pair = sig::EcdsaKeyPair::from_pkcs8(
            &sig::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .expect("test setup");
        spki_pem_p256(sig::KeyPair::public_key(&pair).as_ref())
    }

    /// A P-256 public point as a PEM SubjectPublicKeyInfo.
    fn spki_pem_p256(point: &[u8]) -> String {
        use base64::Engine as _;
        // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING point }
        let mut der = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        der.extend_from_slice(point);
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
    }

    #[test]
    fn the_ring_provider_checks_what_it_supports() {
        let p = RingProvider;
        // Known answers: SHA-256/384/512 of "abc".
        for (alg, hex_prefix) in [
            (HashAlgorithm::Sha2256, "ba7816bf"),
            (HashAlgorithm::Sha2384, "cb00753f"),
            (HashAlgorithm::Sha2512, "ddaf35a1"),
        ] {
            let mut h = p.hash(alg).expect("test setup");
            h.update(b"a");
            h.update(b"bc");
            let out = h.finalize();
            assert!(cant_store_hex(&out).starts_with(hex_prefix), "{alg}");
        }

        // ECDSA P-256 and Ed25519 round trips, and a wrong signature.
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = sig::EcdsaKeyPair::generate_pkcs8(&sig::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .expect("test setup");
        let ec = sig::EcdsaKeyPair::from_pkcs8(
            &sig::ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .expect("test setup");
        let s = ec.sign(&rng, b"data").expect("test setup");
        let ec_key = sig::KeyPair::public_key(&ec).as_ref();
        p.verify_raw(SigningScheme::EcdsaP256Sha256, ec_key, b"data", s.as_ref())
            .expect("test setup");
        assert!(
            p.verify_raw(SigningScheme::EcdsaP256Sha256, ec_key, b"other", s.as_ref())
                .is_err()
        );
        let pkcs8 = sig::Ed25519KeyPair::generate_pkcs8(&rng).expect("test setup");
        let ed = sig::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("test setup");
        let s = ed.sign(b"data");
        let ed_key = sig::KeyPair::public_key(&ed).as_ref();
        p.verify_raw(SigningScheme::Ed25519, ed_key, b"data", s.as_ref())
            .expect("test setup");

        // What ring doesn't have is refused, never accepted.
        for scheme in [
            SigningScheme::EcdsaP521Sha512,
            SigningScheme::Ed25519Ph,
            SigningScheme::MlDsa65,
        ] {
            assert!(p.verify_raw(scheme, ed_key, b"data", s.as_ref()).is_err());
        }
        assert!(
            p.verify_prehashed(SigningScheme::EcdsaP256Sha256, ec_key, &[0; 32], &[0; 64])
                .is_err()
        );
        for scheme in [
            SigningScheme::EcdsaP256Sha384,
            SigningScheme::EcdsaP384Sha256,
            SigningScheme::EcdsaP384Sha384,
            SigningScheme::RsaPssSha256,
            SigningScheme::RsaPssSha384,
            SigningScheme::RsaPssSha512,
            SigningScheme::RsaPkcs1Sha256,
            SigningScheme::RsaPkcs1Sha384,
            SigningScheme::RsaPkcs1Sha512,
        ] {
            assert!(algorithm(scheme).is_some(), "{scheme:?}");
        }
    }

    fn cant_store_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
