//! Envelope header.

use serde::{Deserialize, Serialize};

use crate::crypto::aead::{NONCE_PREFIX_LEN, WRAPPED_KEY_LEN};
use crate::crypto::kem::{ML_KEM_CT_LEN, X25519_LEN};
use crate::encoding::FixedBytes;
use crate::identity::KeyId;

/// Maximum number of recipients accepted in one envelope.
pub const MAX_RECIPIENTS: usize = 1024;

/// Cleartext header of a `.qseal` file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    /// Key ID of the signing sender.
    pub sender_id: KeyId,
    /// Ephemeral X25519 public key shared by all recipients.
    pub eph_x25519: FixedBytes<X25519_LEN>,
    /// One entry per recipient.
    pub recipients: Vec<Recipient>,
    /// Per-file STREAM nonce prefix.
    pub nonce_prefix: FixedBytes<NONCE_PREFIX_LEN>,
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
}

/// Per-recipient key material.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Recipient {
    /// Key ID of the recipient public key.
    pub recipient_id: KeyId,
    /// ML-KEM-768 ciphertext.
    pub ml_kem_ct: FixedBytes<ML_KEM_CT_LEN>,
    /// File key wrapped under this recipient's KEK.
    pub wrapped_key: FixedBytes<WRAPPED_KEY_LEN>,
}
