//! Customer certificates (`.cert`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::crypto::random_array;
use crate::crypto::sign::CTX_CERT;
use crate::encoding::{FixedBytes, Kind, Signed, decode_framed, encode_framed, to_pem, unarmor};
use crate::error::{Error, Result};
use crate::identity::{KeyId, PublicKey, SecretKey};
use crate::pki::{DAY, RequestTbs, RevokedEntry, is_revoked, validate_name};

/// To-be-signed content of a certificate.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertificateTbs {
    /// Random serial number.
    pub serial: FixedBytes<16>,
    /// Customer identifier.
    pub subject: String,
    /// Optional contact email.
    pub email: Option<String>,
    /// Certified public keys.
    pub public_key: PublicKey,
    /// Key ID of the issuing organization key.
    pub issuer_id: KeyId,
    /// Start of validity (Unix seconds).
    pub not_before: u64,
    /// End of validity (Unix seconds).
    pub not_after: u64,
}

/// Validity state of a certificate at a point in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertStatus {
    /// Valid and not revoked.
    Active,
    /// Validity period has not started yet.
    NotYetValid,
    /// Validity period has ended.
    Expired,
    /// Listed in the revocation list.
    Revoked,
}

impl fmt::Display for CertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Active => "active",
            Self::NotYetValid => "not-yet-valid",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        })
    }
}

/// A certificate issued by the organization.
///
/// Parsing does not verify the issuer signature; call [`Certificate::verify`].
#[derive(Clone, Debug)]
pub struct Certificate {
    signed: Signed,
    tbs: CertificateTbs,
}

impl Certificate {
    /// Issue a certificate for a verified request.
    pub fn issue(issuer: &SecretKey, request: &RequestTbs, now: u64, days: u64) -> Result<Self> {
        if days == 0 {
            return Err(Error::InvalidFormat(
                "validity must be at least one day".into(),
            ));
        }
        let tbs = CertificateTbs {
            serial: FixedBytes(random_array()),
            subject: request.name.clone(),
            email: request.email.clone(),
            public_key: request.public_key.clone(),
            issuer_id: issuer.public_key().key_id(),
            not_before: now,
            not_after: now.saturating_add(days.saturating_mul(DAY)),
        };
        Self::sign(issuer, tbs)
    }

    /// Re-issue under a new organization key with a fresh serial and the same validity.
    pub fn reissue(&self, issuer: &SecretKey) -> Result<Self> {
        let mut tbs = self.tbs.clone();
        tbs.serial = FixedBytes(random_array());
        tbs.issuer_id = issuer.public_key().key_id();
        Self::sign(issuer, tbs)
    }

    fn sign(issuer: &SecretKey, tbs: CertificateTbs) -> Result<Self> {
        let signed = Signed::create(&tbs, &issuer.signing_key(), CTX_CERT)?;
        Ok(Self { signed, tbs })
    }

    /// Wrap a signed container (unverified).
    pub fn from_signed(signed: Signed) -> Result<Self> {
        let tbs: CertificateTbs = signed.decode_tbs()?;
        validate_name(&tbs.subject)?;
        tbs.public_key.validate()?;
        Ok(Self { signed, tbs })
    }

    /// Parse PEM or binary input (unverified).
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        Self::from_signed(decode_framed(Kind::Certificate, &unarmor(input)?)?)
    }

    /// Verify the issuer signature against `issuer`.
    pub fn verify(&self, issuer: &PublicKey) -> Result<()> {
        if self.tbs.issuer_id != issuer.key_id() {
            return Err(Error::BadSignature(
                "certificate was issued by a different key",
            ));
        }
        self.signed.verify(issuer.ml_dsa.as_ref(), CTX_CERT)
    }

    /// Validity state at `now` given a revocation list.
    pub fn status(&self, now: u64, revoked: &[RevokedEntry]) -> CertStatus {
        if is_revoked(revoked, &self.tbs.serial) {
            CertStatus::Revoked
        } else if now < self.tbs.not_before {
            CertStatus::NotYetValid
        } else if now > self.tbs.not_after {
            CertStatus::Expired
        } else {
            CertStatus::Active
        }
    }

    /// Fail unless the certificate is active.
    pub fn ensure_active(&self, now: u64, revoked: &[RevokedEntry]) -> Result<()> {
        let name = self.tbs.subject.clone();
        match self.status(now, revoked) {
            CertStatus::Active => Ok(()),
            CertStatus::Revoked => Err(Error::CertificateRevoked(name)),
            CertStatus::Expired | CertStatus::NotYetValid => Err(Error::CertificateExpired(name)),
        }
    }

    /// Certificate content.
    pub const fn tbs(&self) -> &CertificateTbs {
        &self.tbs
    }

    /// Customer identifier.
    pub fn subject(&self) -> &str {
        &self.tbs.subject
    }

    /// Key ID of the certified public key.
    pub fn subject_key_id(&self) -> KeyId {
        self.tbs.public_key.key_id()
    }

    /// Signed container.
    pub const fn signed(&self) -> &Signed {
        &self.signed
    }

    /// PEM text form.
    pub fn to_pem(&self) -> Result<String> {
        to_pem(
            Kind::Certificate,
            &encode_framed(Kind::Certificate, &self.signed)?,
        )
    }
}
