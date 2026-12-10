//! ML-DSA-65 signatures (FIPS 204).

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};

use crate::error::{Error, Result};

/// ML-DSA-65 verifying key length.
pub const ML_DSA_PK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
pub const ML_DSA_SIG_LEN: usize = 3309;
/// ML-DSA-65 seed length (xi).
pub const ML_DSA_SEED_LEN: usize = 32;

/// Signature context for registration requests.
pub const CTX_REQUEST: &[u8] = b"qseal-request-v1";
/// Signature context for certificates.
pub const CTX_CERT: &[u8] = b"qseal-cert-v1";
/// Signature context for organization bundles.
pub const CTX_BUNDLE: &[u8] = b"qseal-bundle-v1";
/// Signature context for encrypted envelopes.
pub const CTX_ENVELOPE: &[u8] = b"qseal-envelope-v1";

/// ML-DSA-65 signing key (zeroized on drop by the underlying crate).
pub struct SigningKey(ml_dsa::SigningKey<MlDsa65>);

impl SigningKey {
    /// Expand the signing key from its 32-byte seed.
    pub fn from_seed(seed: &[u8; ML_DSA_SEED_LEN]) -> Self {
        Self(ml_dsa::SigningKey::from_seed(&(*seed).into()))
    }

    /// Encoded verifying key.
    pub fn verifying_key(&self) -> [u8; ML_DSA_PK_LEN] {
        let mut out = [0u8; ML_DSA_PK_LEN];
        out.copy_from_slice(&self.0.expanded_key().verifying_key().encode());
        out
    }

    /// Produce a hedged (randomized) signature over `msg` under `context`.
    pub fn sign(&self, msg: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        let sig = self
            .0
            .expanded_key()
            .sign_randomized(msg, context, &mut rand::rng())
            .map_err(|_| Error::Crypto("ML-DSA signing"))?;
        Ok(sig.encode().to_vec())
    }
}

/// Verify an ML-DSA-65 signature.
pub fn verify(verifying_key: &[u8], msg: &[u8], context: &[u8], signature: &[u8]) -> Result<()> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(verifying_key)
        .map_err(|_| Error::InvalidKey("ML-DSA-65 verifying key length".into()))?;
    let vk = VerifyingKey::<MlDsa65>::decode(&enc);
    let sig = Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| Error::BadSignature("malformed signature"))?;
    if vk.verify_with_context(msg, context, &sig) {
        Ok(())
    } else {
        Err(Error::BadSignature("signature does not match"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_array;

    #[test]
    fn sign_and_verify() {
        let sk = SigningKey::from_seed(&random_array());
        let vk = sk.verifying_key();
        let sig = sk.sign(b"hello", CTX_CERT).unwrap();
        assert_eq!(sig.len(), ML_DSA_SIG_LEN);
        verify(&vk, b"hello", CTX_CERT, &sig).unwrap();
    }

    #[test]
    fn context_separates_domains() {
        let sk = SigningKey::from_seed(&random_array());
        let sig = sk.sign(b"hello", CTX_REQUEST).unwrap();
        assert!(verify(&sk.verifying_key(), b"hello", CTX_CERT, &sig).is_err());
    }

    #[test]
    fn tampered_message_fails() {
        let sk = SigningKey::from_seed(&random_array());
        let sig = sk.sign(b"hello", CTX_CERT).unwrap();
        assert!(verify(&sk.verifying_key(), b"hellO", CTX_CERT, &sig).is_err());
    }
}
