//! Registration requests (`.req`).

use serde::{Deserialize, Serialize};

use crate::crypto::sign::CTX_REQUEST;
use crate::encoding::{Kind, Signed, decode_framed, encode_framed, to_pem, unarmor};
use crate::error::Result;
use crate::identity::{PublicKey, SecretKey};
use crate::pki::validate_name;

/// To-be-signed content of a registration request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestTbs {
    /// Requested customer identifier.
    pub name: String,
    /// Optional contact email.
    pub email: Option<String>,
    /// Requester's public keys.
    pub public_key: PublicKey,
    /// Creation time (Unix seconds).
    pub created_at: u64,
}

/// A self-signed registration request. Instances are always verified.
#[derive(Clone, Debug)]
pub struct Request {
    signed: Signed,
    tbs: RequestTbs,
}

impl Request {
    /// Create and self-sign a request.
    pub fn create(secret: &SecretKey, name: &str, email: Option<String>, now: u64) -> Result<Self> {
        validate_name(name)?;
        let tbs = RequestTbs {
            name: name.to_owned(),
            email,
            public_key: secret.public_key(),
            created_at: now,
        };
        let signed = Signed::create(&tbs, &secret.signing_key(), CTX_REQUEST)?;
        Ok(Self { signed, tbs })
    }

    /// Parse PEM or binary input and verify the self-signature.
    pub fn from_bytes(input: &[u8]) -> Result<Self> {
        let signed: Signed = decode_framed(Kind::Request, &unarmor(input)?)?;
        let tbs: RequestTbs = signed.decode_tbs()?;
        validate_name(&tbs.name)?;
        tbs.public_key.validate()?;
        signed.verify(tbs.public_key.ml_dsa.as_ref(), CTX_REQUEST)?;
        Ok(Self { signed, tbs })
    }

    /// Request content.
    pub const fn tbs(&self) -> &RequestTbs {
        &self.tbs
    }

    /// PEM text form.
    pub fn to_pem(&self) -> Result<String> {
        to_pem(Kind::Request, &encode_framed(Kind::Request, &self.signed)?)
    }
}
