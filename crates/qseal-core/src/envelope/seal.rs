//! Encrypt and sign.

use zeroize::Zeroizing;

use crate::crypto::aead::{DEFAULT_CHUNK_SIZE, seal_stream, wrap_key};
use crate::crypto::kem::EphemeralKey;
use crate::crypto::sign::CTX_ENVELOPE;
use crate::crypto::{random_array, sha256};
use crate::encoding::{FixedBytes, Kind, frame_header};
use crate::envelope::header::{Header, MAX_RECIPIENTS, Recipient};
use crate::error::{Error, Result};
use crate::identity::{PublicKey, SecretKey};

/// Encrypt `plaintext` for `recipients` and sign it with `sender`.
///
/// Duplicate recipients are collapsed.
pub fn seal(plaintext: &[u8], sender: &SecretKey, recipients: &[&PublicKey]) -> Result<Vec<u8>> {
    seal_with_chunk_size(plaintext, sender, recipients, DEFAULT_CHUNK_SIZE)
}

/// [`seal`] with an explicit chunk size (used by tests).
pub fn seal_with_chunk_size(
    plaintext: &[u8],
    sender: &SecretKey,
    recipients: &[&PublicKey],
    chunk_size: u32,
) -> Result<Vec<u8>> {
    let mut unique: Vec<&PublicKey> = Vec::with_capacity(recipients.len());
    for r in recipients {
        if !unique.iter().any(|u| u.key_id() == r.key_id()) {
            unique.push(r);
        }
    }
    if unique.is_empty() {
        return Err(Error::InvalidFormat(
            "at least one recipient is required".into(),
        ));
    }
    if unique.len() > MAX_RECIPIENTS {
        return Err(Error::InvalidFormat(format!(
            "at most {MAX_RECIPIENTS} recipients are supported"
        )));
    }

    let file_key = Zeroizing::new(random_array::<32>());
    let eph = EphemeralKey::generate();

    let entries = unique
        .iter()
        .map(|pk| {
            pk.validate()?;
            let id = pk.key_id();
            let (ct, kek) =
                eph.encapsulate(pk.x25519.as_array(), pk.ml_kem.as_array(), id.as_bytes())?;
            Ok(Recipient {
                recipient_id: id,
                ml_kem_ct: FixedBytes(ct),
                wrapped_key: FixedBytes(wrap_key(&kek, &file_key)?),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let header = Header {
        sender_id: sender.public_key().key_id(),
        eph_x25519: FixedBytes(*eph.public()),
        recipients: entries,
        nonce_prefix: FixedBytes(random_array()),
        chunk_size,
    };
    let header_bytes = postcard::to_allocvec(&header)?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| Error::InvalidFormat("header too large".into()))?;

    let mut out = frame_header(Kind::Envelope).to_vec();
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_bytes);

    let payload = seal_stream(
        &file_key,
        header.nonce_prefix.as_array(),
        chunk_size,
        &out,
        plaintext,
    )?;
    out.extend_from_slice(&payload);

    let digest = sha256(&out);
    let signature = sender.signing_key().sign(&digest, CTX_ENVELOPE)?;
    out.extend_from_slice(&signature);
    Ok(out)
}
