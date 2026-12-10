//! Organization bundle (`org.pub`): org keys, customer certificates and CRL.

use serde::{Deserialize, Serialize};

use crate::crypto::sign::CTX_BUNDLE;
use crate::encoding::{Kind, Signed, decode_framed, encode_framed, to_pem, unarmor};
use crate::error::{Error, Result};
use crate::identity::{KeyId, PublicKey, SecretKey};
use crate::pki::{Certificate, RevokedEntry, is_revoked};

/// To-be-signed content of the organization bundle.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BundleTbs {
    /// Organization name.
    pub org_name: String,
    /// Strictly increasing sequence number (rollback protection).
    pub sequence: u64,
    /// Issue time (Unix seconds).
    pub issued_at: u64,
    /// Current organization public keys.
    pub org_key: PublicKey,
    /// Key IDs of rotated (archived) organization keys still trusted for old files.
    pub archived_ids: Vec<KeyId>,
    /// Active customer certificates.
    pub certificates: Vec<Signed>,
    /// Revocation list.
    pub revoked: Vec<RevokedEntry>,
}

#[derive(Serialize, Deserialize)]
struct BundleWire {
    signed: Signed,
    prev_signature: Option<Vec<u8>>,
}

/// A verified organization bundle.
pub struct Bundle {
    wire: BundleWire,
    tbs: BundleTbs,
    certificates: Vec<Certificate>,
}

impl Bundle {
    /// Sign a bundle with the current org key and, after rotation, the previous one.
    pub fn create(org: &SecretKey, previous: Option<&SecretKey>, tbs: BundleTbs) -> Result<Self> {
        let signed = Signed::create(&tbs, &org.signing_key(), CTX_BUNDLE)?;
        let prev_signature = previous
            .map(|p| p.signing_key().sign(&signed.tbs, CTX_BUNDLE))
            .transpose()?;
        let framed = encode_framed(
            Kind::Bundle,
            &BundleWire {
                signed,
                prev_signature,
            },
        )?;
        Self::from_bytes(&framed)
    }

    /// Parse PEM or binary input and verify the bundle and every certificate in it.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let wire: BundleWire = decode_framed(Kind::Bundle, &unarmor(input)?)?;
        let tbs: BundleTbs = wire.signed.decode_tbs()?;
        tbs.org_key.validate()?;
        wire.signed
            .verify(tbs.org_key.ml_dsa.as_ref(), CTX_BUNDLE)?;

        let certificates = tbs
            .certificates
            .iter()
            .map(|s| {
                let cert = Certificate::from_signed(s.clone())?;
                cert.verify(&tbs.org_key)?;
                Ok(cert)
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            wire,
            tbs,
            certificates,
        })
    }

    /// Verify that the previous organization key endorsed this bundle (key rotation).
    pub fn verify_rotation(&self, previous: &PublicKey) -> Result<()> {
        let sig = self
            .wire
            .prev_signature
            .as_deref()
            .ok_or(Error::BadSignature(
                "bundle is not endorsed by the previous key",
            ))?;
        crate::crypto::sign::verify(
            previous.ml_dsa.as_ref(),
            &self.wire.signed.tbs,
            CTX_BUNDLE,
            sig,
        )
    }

    /// Bundle content.
    pub const fn tbs(&self) -> &BundleTbs {
        &self.tbs
    }

    /// Current organization key ID.
    pub fn org_key_id(&self) -> KeyId {
        self.tbs.org_key.key_id()
    }

    /// Verified customer certificates.
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Find a certificate by customer name.
    pub fn find_by_name(&self, name: &str) -> Option<&Certificate> {
        self.certificates.iter().find(|c| c.subject() == name)
    }

    /// Find a certificate by subject key ID.
    pub fn find_by_key_id(&self, id: &KeyId) -> Option<&Certificate> {
        self.certificates.iter().find(|c| &c.subject_key_id() == id)
    }

    /// Whether a certificate serial is revoked.
    pub fn is_revoked(&self, cert: &Certificate) -> bool {
        is_revoked(&self.tbs.revoked, &cert.tbs().serial)
    }

    /// Framed binary form.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_framed(Kind::Bundle, &self.wire)
    }

    /// PEM text form.
    pub fn to_pem(&self) -> Result<String> {
        to_pem(Kind::Bundle, &self.to_bytes()?)
    }
}
