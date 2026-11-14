//! Detached Ed25519 signatures over a catalog file.
//!
//! # Why this exists
//!
//! Every catalog entry carries a SHA-256, and that digest is what stops a hostile
//! mirror serving a tampered *image*: the download is hashed and discarded if it does
//! not match. What a per-entry digest cannot stop is a tampered *catalog* — one that
//! points at the attacker's image and records the attacker's digest for it. Both
//! halves then agree, and nothing notices. Only a signature over the catalog closes
//! that, which is why it was the largest open gap in the project.
//!
//! # Why detached, and why the signature is checked before the file is parsed
//!
//! A signature embedded in the document it signs cannot cover itself, so the signed
//! bytes become "the file, except this part", and now the exact rule for which bytes
//! those are is load-bearing security-relevant whitespace handling. A detached
//! signature has no such rule: the signed bytes are the file, every byte of it.
//!
//! The order matters as much as the mechanism. [`verify`] takes the raw bytes and is
//! called *before* the TOML is parsed, so a catalog from an untrusted source never
//! reaches the parser at all. A parser is a much larger attack surface than a
//! signature check, and running it on unverified input first would waste the
//! signature.
//!
//! # Trust
//!
//! A signature only means something against a key you already trust, so the
//! verifying side holds a fixed list of public keys and a signature from anything
//! else is a failure, not a prompt. Keys are identified in the signature file by the
//! first eight bytes of the SHA-256 of the public key, so a verifier can say *which*
//! key it does not trust rather than only that verification failed.
//!
//! # File format
//!
//! Three lines, ASCII, no length-prefixed binary and nothing to parse ambiguously:
//!
//! ```text
//! oubliette-catalog-sig v1
//! keyid 3f8a1c04bb27de91
//! sig   9f86d081884c7d65...  (128 hex characters)
//! ```
//!
//! The public key is deliberately *not* in the file. Including it would invite a
//! verifier to read the key from the thing being verified, which is no check at all:
//! an attacker who can replace the catalog can replace the key beside it.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Magic first line of a signature file, including the format version.
pub const SIG_MAGIC: &str = "oubliette-catalog-sig v1";

/// Length of a key id in bytes.
pub const KEY_ID_LEN: usize = 8;

/// A public key that the verifier is willing to trust, with its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedKey {
    /// Raw 32-byte Ed25519 public key.
    pub public: [u8; 32],
}

impl TrustedKey {
    /// Build from a 64-character hex public key.
    pub fn from_hex(hex_key: &str) -> Result<Self, SigError> {
        let bytes = hex::decode(hex_key.trim()).map_err(|_| SigError::MalformedKey)?;
        let public: [u8; 32] = bytes.try_into().map_err(|_| SigError::MalformedKey)?;
        // Reject a key that is not a valid curve point here rather than at use, so a
        // bad trust anchor is a startup error and not a verification failure that
        // looks like a tampered catalog.
        VerifyingKey::from_bytes(&public).map_err(|_| SigError::MalformedKey)?;
        Ok(Self { public })
    }

    /// This key's id: the first eight bytes of the SHA-256 of the public key.
    pub fn id(&self) -> [u8; KEY_ID_LEN] {
        key_id(&self.public)
    }

    /// This key's id as lowercase hex.
    pub fn id_hex(&self) -> String {
        hex::encode(self.id())
    }

    /// The public key as lowercase hex.
    pub fn to_hex(&self) -> String {
        hex::encode(self.public)
    }
}

/// Derive a key id from a raw public key.
pub fn key_id(public: &[u8; 32]) -> [u8; KEY_ID_LEN] {
    let digest = Sha256::digest(public);
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&digest[..KEY_ID_LEN]);
    id
}

/// A parsed signature file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedSignature {
    /// Which key made it.
    pub key_id: [u8; KEY_ID_LEN],
    /// The 64-byte Ed25519 signature.
    pub signature: [u8; 64],
}

impl DetachedSignature {
    /// Parse a signature file.
    pub fn parse(text: &str) -> Result<Self, SigError> {
        let mut key_id = None;
        let mut signature = None;
        let mut saw_magic = false;

        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if n == 0 || !saw_magic {
                if line == SIG_MAGIC {
                    saw_magic = true;
                    continue;
                }
                // A different version is a clearer failure than a parse error on a
                // field that moved.
                if line.starts_with("oubliette-catalog-sig ") {
                    return Err(SigError::UnsupportedVersion(line.to_string()));
                }
                return Err(SigError::NotASignature);
            }
            let Some((key, value)) = line.split_once(char::is_whitespace) else {
                return Err(SigError::MalformedField(line.to_string()));
            };
            let value = value.trim();
            match key {
                "keyid" => {
                    let bytes = hex::decode(value).map_err(|_| SigError::MalformedKeyId)?;
                    let id: [u8; KEY_ID_LEN] =
                        bytes.try_into().map_err(|_| SigError::MalformedKeyId)?;
                    key_id = Some(id);
                }
                "sig" => {
                    let bytes = hex::decode(value).map_err(|_| SigError::MalformedSignature)?;
                    let sig: [u8; 64] =
                        bytes.try_into().map_err(|_| SigError::MalformedSignature)?;
                    signature = Some(sig);
                }
                // An unknown field is refused rather than ignored: a verifier that
                // skips what it does not understand cannot be extended safely later.
                other => return Err(SigError::UnknownField(other.to_string())),
            }
        }

        if !saw_magic {
            return Err(SigError::NotASignature);
        }
        Ok(Self {
            key_id: key_id.ok_or(SigError::MissingField("keyid"))?,
            signature: signature.ok_or(SigError::MissingField("sig"))?,
        })
    }

    /// Render a signature file.
    pub fn render(&self) -> String {
        format!(
            "{SIG_MAGIC}\nkeyid {}\nsig {}\n",
            hex::encode(self.key_id),
            hex::encode(self.signature),
        )
    }
}

/// Why a signature was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    /// The file does not start with the expected magic line.
    #[error("this is not an oubliette catalog signature file")]
    NotASignature,
    /// A signature file from a newer format version.
    #[error("signature format {0:?} is not understood by this build")]
    UnsupportedVersion(String),
    /// A line that is not `key value`.
    #[error("malformed line in the signature file: {0:?}")]
    MalformedField(String),
    /// A field this build does not know.
    #[error("unknown field {0:?} in the signature file")]
    UnknownField(String),
    /// A required field was absent.
    #[error("the signature file has no {0} field")]
    MissingField(&'static str),
    /// The key id was not 8 bytes of hex.
    #[error("the key id is not 16 hex characters")]
    MalformedKeyId,
    /// The signature was not 64 bytes of hex.
    #[error("the signature is not 128 hex characters")]
    MalformedSignature,
    /// A public key was not 32 valid bytes.
    #[error("the public key is not 64 hex characters of a valid Ed25519 key")]
    MalformedKey,
    /// A secret key was not 32 valid bytes.
    #[error("the secret key is not 64 hex characters")]
    MalformedSecretKey,
    /// Signed by a key that is not trusted here.
    #[error(
        "this catalog is signed by key {key_id}, which this build does not trust. \
         Trusted keys: {trusted}"
    )]
    UntrustedKey {
        /// The id that signed it.
        key_id: String,
        /// What was on offer, for the message.
        trusted: String,
    },
    /// Nothing is trusted, so nothing can be verified.
    #[error(
        "no catalog signing keys are compiled into this build, so a supplied catalog \
         cannot be verified"
    )]
    NoTrustedKeys,
    /// The signature did not check out.
    #[error("the signature does not match this catalog: it has been altered, or it was signed over different bytes")]
    BadSignature,
}

/// Verify a detached signature over `catalog_bytes` against a list of trusted keys.
///
/// Call this on the raw bytes **before** parsing them. Returns the key that verified
/// it, so the caller can report which one was used.
pub fn verify(
    catalog_bytes: &[u8],
    signature_file: &str,
    trusted: &[TrustedKey],
) -> Result<TrustedKey, SigError> {
    if trusted.is_empty() {
        return Err(SigError::NoTrustedKeys);
    }
    let detached = DetachedSignature::parse(signature_file)?;

    let key = trusted
        .iter()
        .find(|k| k.id() == detached.key_id)
        .ok_or_else(|| SigError::UntrustedKey {
            key_id: hex::encode(detached.key_id),
            trusted: trusted
                .iter()
                .map(TrustedKey::id_hex)
                .collect::<Vec<_>>()
                .join(", "),
        })?;

    let verifying = VerifyingKey::from_bytes(&key.public).map_err(|_| SigError::MalformedKey)?;
    let sig = Signature::from_bytes(&detached.signature);
    verifying
        .verify(catalog_bytes, &sig)
        .map_err(|_| SigError::BadSignature)?;
    Ok(*key)
}

/// A signing key, for the side that publishes a catalog.
///
/// Held in a [`Zeroizing`] so the secret does not outlive its use in this process's
/// memory any longer than it has to. That is a best effort and not a guarantee: it
/// does nothing about a copy the allocator or the kernel made.
pub struct CatalogSigner {
    inner: SigningKey,
}

impl CatalogSigner {
    /// Generate a new key from the system CSPRNG.
    pub fn generate() -> Self {
        Self {
            inner: SigningKey::generate(&mut rand_core::OsRng),
        }
    }

    /// Load from a 64-character hex secret key.
    pub fn from_hex(hex_secret: &str) -> Result<Self, SigError> {
        // Decoded straight into a zeroizing buffer. The `Vec` from `hex::decode` used
        // to be consumed by `try_into`, which frees its heap block without clearing it,
        // so the secret key stayed readable in freed memory until something happened
        // to reuse that block -- the same bytes `secret_hex()` takes care to wipe.
        let bytes = Zeroizing::new(
            hex::decode(hex_secret.trim()).map_err(|_| SigError::MalformedSecretKey)?,
        );
        let secret: Zeroizing<[u8; 32]> = Zeroizing::new(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| SigError::MalformedSecretKey)?,
        );
        Ok(Self {
            inner: SigningKey::from_bytes(&secret),
        })
    }

    /// The secret key as hex. Handle accordingly.
    pub fn secret_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.inner.to_bytes()))
    }

    /// The matching public key.
    pub fn public(&self) -> TrustedKey {
        TrustedKey {
            public: self.inner.verifying_key().to_bytes(),
        }
    }

    /// Sign `catalog_bytes`, producing a signature file.
    pub fn sign(&self, catalog_bytes: &[u8]) -> DetachedSignature {
        let sig = self.inner.sign(catalog_bytes);
        DetachedSignature {
            key_id: self.public().id(),
            signature: sig.to_bytes(),
        }
    }
}

impl std::fmt::Debug for CatalogSigner {
    /// Deliberately says nothing. A signing key printed into a log by an accidental
    /// `{:?}` is the whole problem.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CatalogSigner(<secret>)")
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a test that cannot assert is not a test"
)]
mod tests {
    use super::*;

    const CATALOG: &[u8] = b"format_version = 1\nupdated = \"2026-10-04\"\n";

    #[test]
    fn a_signature_this_build_trusts_verifies() {
        let signer = CatalogSigner::generate();
        let trusted = [signer.public()];
        let sig = signer.sign(CATALOG).render();
        assert_eq!(verify(CATALOG, &sig, &trusted).unwrap(), signer.public());
    }

    #[test]
    fn one_altered_byte_fails() {
        // The property the whole module exists for.
        let signer = CatalogSigner::generate();
        let trusted = [signer.public()];
        let sig = signer.sign(CATALOG).render();

        let mut tampered = CATALOG.to_vec();
        let last = tampered.len() - 2;
        tampered[last] ^= 0x01;
        assert_eq!(
            verify(&tampered, &sig, &trusted),
            Err(SigError::BadSignature)
        );
    }

    #[test]
    fn appending_to_the_catalog_fails() {
        // The realistic attack: keep the real entries and add one of your own.
        let signer = CatalogSigner::generate();
        let trusted = [signer.public()];
        let sig = signer.sign(CATALOG).render();

        let mut extended = CATALOG.to_vec();
        extended.extend_from_slice(b"\n[[os]]\nid = \"evil\"\n");
        assert_eq!(
            verify(&extended, &sig, &trusted),
            Err(SigError::BadSignature)
        );
    }

    #[test]
    fn a_valid_signature_from_an_untrusted_key_is_refused() {
        // Signing is free, so a signature is worth nothing unless the key is one the
        // verifier already holds. The message names the key id so the failure is
        // diagnosable rather than mysterious.
        let attacker = CatalogSigner::generate();
        let ours = CatalogSigner::generate();
        let sig = attacker.sign(CATALOG).render();

        let err = verify(CATALOG, &sig, &[ours.public()]).unwrap_err();
        match err {
            SigError::UntrustedKey { key_id, trusted } => {
                assert_eq!(key_id, attacker.public().id_hex());
                assert_eq!(trusted, ours.public().id_hex());
            }
            other => panic!("expected UntrustedKey, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_trust_list_cannot_verify_anything() {
        // Fails closed. An empty list must never mean "accept anything".
        let signer = CatalogSigner::generate();
        let sig = signer.sign(CATALOG).render();
        assert_eq!(verify(CATALOG, &sig, &[]), Err(SigError::NoTrustedKeys));
    }

    #[test]
    fn a_signature_file_round_trips() {
        let signer = CatalogSigner::generate();
        let sig = signer.sign(CATALOG);
        assert_eq!(DetachedSignature::parse(&sig.render()).unwrap(), sig);
    }

    #[test]
    fn the_rendered_file_is_three_lines_of_ascii() {
        let signer = CatalogSigner::generate();
        let text = signer.sign(CATALOG).render();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], SIG_MAGIC);
        assert!(lines[1].starts_with("keyid "));
        assert!(lines[2].starts_with("sig "));
        assert!(text.is_ascii());
    }

    #[test]
    fn garbage_is_not_mistaken_for_a_signature() {
        for text in [
            "",
            "hello",
            "format_version = 1",
            "-----BEGIN PGP SIGNATURE-----",
        ] {
            assert_eq!(
                DetachedSignature::parse(text),
                Err(SigError::NotASignature),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_newer_format_version_says_so_rather_than_failing_obscurely() {
        let err = DetachedSignature::parse("oubliette-catalog-sig v2\nkeyid 00\n").unwrap_err();
        assert!(matches!(err, SigError::UnsupportedVersion(_)), "{err:?}");
    }

    #[test]
    fn a_missing_field_names_the_field() {
        assert_eq!(
            DetachedSignature::parse(&format!("{SIG_MAGIC}\nsig {}\n", "00".repeat(64))),
            Err(SigError::MissingField("keyid"))
        );
        assert_eq!(
            DetachedSignature::parse(&format!("{SIG_MAGIC}\nkeyid {}\n", "00".repeat(8))),
            Err(SigError::MissingField("sig"))
        );
    }

    #[test]
    fn an_unknown_field_is_refused_rather_than_ignored() {
        // A verifier that skips what it does not understand cannot be extended
        // safely: a later version could add a field that changes what is covered.
        let text = format!(
            "{SIG_MAGIC}\nkeyid {}\nsig {}\ncovers nothing\n",
            "00".repeat(8),
            "00".repeat(64)
        );
        assert_eq!(
            DetachedSignature::parse(&text),
            Err(SigError::UnknownField("covers".into()))
        );
    }

    #[test]
    fn truncated_hex_is_refused() {
        let short_id = format!("{SIG_MAGIC}\nkeyid 00\nsig {}\n", "00".repeat(64));
        assert_eq!(
            DetachedSignature::parse(&short_id),
            Err(SigError::MalformedKeyId)
        );
        let short_sig = format!("{SIG_MAGIC}\nkeyid {}\nsig 00\n", "00".repeat(8));
        assert_eq!(
            DetachedSignature::parse(&short_sig),
            Err(SigError::MalformedSignature)
        );
    }

    #[test]
    fn a_secret_key_round_trips_through_hex_and_keeps_its_public_key() {
        let signer = CatalogSigner::generate();
        let hexed = signer.secret_hex();
        let again = CatalogSigner::from_hex(&hexed).unwrap();
        assert_eq!(again.public(), signer.public());
        // And it still produces signatures the original's key verifies.
        let sig = again.sign(CATALOG).render();
        assert!(verify(CATALOG, &sig, &[signer.public()]).is_ok());
    }

    #[test]
    fn a_key_id_is_the_first_eight_bytes_of_the_public_key_digest() {
        let signer = CatalogSigner::generate();
        let key = signer.public();
        let expected = &Sha256::digest(key.public)[..KEY_ID_LEN];
        assert_eq!(key.id(), expected);
        assert_eq!(key.id_hex().len(), KEY_ID_LEN * 2);
    }

    #[test]
    fn a_public_key_round_trips_through_hex() {
        let signer = CatalogSigner::generate();
        let key = signer.public();
        assert_eq!(TrustedKey::from_hex(&key.to_hex()).unwrap(), key);
    }

    #[test]
    fn a_malformed_trust_anchor_is_an_error_at_load_not_at_verify() {
        // So that a typo in a pinned key reads as a configuration problem rather than
        // as a tampered catalog.
        for bad in ["", "zz", &"00".repeat(31), &"00".repeat(33), "not hex"] {
            assert_eq!(
                TrustedKey::from_hex(bad),
                Err(SigError::MalformedKey),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_signer_does_not_print_its_secret() {
        let signer = CatalogSigner::generate();
        let shown = format!("{signer:?}");
        assert_eq!(shown, "CatalogSigner(<secret>)");
        assert!(!shown.contains(&*signer.secret_hex()));
    }
}
