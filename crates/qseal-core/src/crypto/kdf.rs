//! HKDF-SHA256 key derivation.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Domain separation label for key-encryption keys.
pub const KEK_LABEL: &[u8] = b"qseal-kek-v1";

/// Derive a 256-bit key-encryption key from the hybrid shared secrets.
///
/// `ikm = ss_ec || ss_pq`, `info = label || eph_pk || ct || recipient_id`.
pub fn derive_kek(
    ss_ec: &[u8; 32],
    ss_pq: &[u8; 32],
    eph_pk: &[u8; 32],
    ml_kem_ct: &[u8],
    recipient_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_ec);
    ikm[32..].copy_from_slice(ss_pq);

    let hk = Hkdf::<Sha256>::new(None, ikm.as_ref());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(&[KEK_LABEL, eph_pk, ml_kem_ct, recipient_id], okm.as_mut())
        .map_err(|_| Error::Crypto("HKDF output length"))?;
    Ok(okm)
}
