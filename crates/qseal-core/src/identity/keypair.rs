//! Hybrid key pairs: X25519 + ML-KEM-768 for encryption, ML-DSA-65 for signing.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::kem::{KemSecretKey, ML_KEM_EK_LEN, ML_KEM_SEED_LEN, X25519_LEN};
use crate::crypto::random_array;
use crate::crypto::sign::{ML_DSA_PK_LEN, ML_DSA_SEED_LEN, SigningKey};
use crate::encoding::{FixedBytes, Kind, decode_framed, encode_framed};
use crate::error::Result;
use crate::identity::KeyId;

/// Secret key material stored as seeds (`secret.key`).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    x25519_seed: FixedBytes<X25519_LEN>,
    ml_kem_seed: FixedBytes<ML_KEM_SEED_LEN>,
    ml_dsa_seed: FixedBytes<ML_DSA_SEED_LEN>,
    created_at: u64,
}

impl SecretKey {
    /// Generate fresh seeds.
    pub fn generate(now: u64) -> Self {
        Self {
            x25519_seed: FixedBytes(random_array()),
            ml_kem_seed: FixedBytes(random_array()),
            ml_dsa_seed: FixedBytes(random_array()),
            created_at: now,
        }
    }

    /// Creation time (Unix seconds).
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Expand the hybrid KEM secret key.
    pub fn kem_secret(&self) -> KemSecretKey {
        KemSecretKey::from_seeds(self.x25519_seed.as_array(), self.ml_kem_seed.as_array())
    }

    /// Expand the ML-DSA-65 signing key.
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_seed(self.ml_dsa_seed.as_array())
    }

    /// Derive the matching public key.
    pub fn public_key(&self) -> PublicKey {
        let kem = self.kem_secret();
        PublicKey {
            x25519: FixedBytes(kem.x25519_public()),
            ml_kem: FixedBytes(kem.ml_kem_public()),
            ml_dsa: FixedBytes(self.signing_key().verifying_key()),
        }
    }

    /// Encode as a framed `secret.key`.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(encode_framed(Kind::SecretKey, self)?))
    }

    /// Decode a framed `secret.key`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        decode_framed(Kind::SecretKey, bytes)
    }
}

/// Public key bundle (`public.key`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKey {
    /// X25519 public key.
    pub x25519: FixedBytes<X25519_LEN>,
    /// ML-KEM-768 encapsulation key.
    pub ml_kem: FixedBytes<ML_KEM_EK_LEN>,
    /// ML-DSA-65 verifying key.
    pub ml_dsa: FixedBytes<ML_DSA_PK_LEN>,
}

impl PublicKey {
    /// Encode as a framed `public.key`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_framed(Kind::PublicKey, self)
    }

    /// Decode and validate a framed `public.key`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let pk: Self = decode_framed(Kind::PublicKey, bytes)?;
        pk.validate()?;
        Ok(pk)
    }

    /// Check that the embedded keys are well-formed.
    pub fn validate(&self) -> Result<()> {
        crate::crypto::kem::validate_ml_kem_public(self.ml_kem.as_array())
    }

    /// Key ID: `SHA-256(public key frame bytes)[..16]`.
    pub fn key_id(&self) -> KeyId {
        // Encoding a fixed-size structure cannot fail.
        let frame = self.to_bytes().unwrap_or_default();
        KeyId::from_public_frame(&frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_round_trip() {
        let sk = SecretKey::generate(1);
        let bytes = sk.to_bytes().unwrap();
        assert_eq!(bytes.len(), 8 + 32 + 64 + 32 + 1);
        let back = SecretKey::from_bytes(&bytes).unwrap();
        assert_eq!(back.public_key(), sk.public_key());
    }

    #[test]
    fn public_key_round_trip_and_id() {
        let pk = SecretKey::generate(1).public_key();
        let bytes = pk.to_bytes().unwrap();
        assert_eq!(bytes.len(), 8 + 32 + 1184 + 1952);
        let back = PublicKey::from_bytes(&bytes).unwrap();
        assert_eq!(back.key_id(), pk.key_id());
    }
}
