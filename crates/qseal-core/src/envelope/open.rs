//! Parse, verify and decrypt.

use zeroize::Zeroizing;

use crate::crypto::aead::{MAX_CHUNK_SIZE, TAG_LEN, open_stream, unwrap_key};
use crate::crypto::sha256;
use crate::crypto::sign::{CTX_ENVELOPE, ML_DSA_SIG_LEN, verify};
use crate::encoding::{FRAME_LEN, Kind, decode_exact, split_frame};
use crate::envelope::header::{Header, MAX_RECIPIENTS};
use crate::error::{Error, Result};
use crate::identity::{KeyId, PublicKey, SecretKey};

/// A parsed but not yet verified envelope.
pub struct Envelope<'a> {
    header: Header,
    signed: &'a [u8],
    aad: &'a [u8],
    payload: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Parse the envelope structure without any cryptographic checks.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        let (kind, _) = split_frame(bytes)?;
        if kind != Kind::Envelope {
            return Err(Error::WrongKind {
                expected: Kind::Envelope.name(),
                found: kind.name(),
            });
        }
        let truncated = || Error::InvalidFormat("encrypted file is truncated".into());

        let len_end = FRAME_LEN + 4;
        let len_bytes: [u8; 4] = bytes
            .get(FRAME_LEN..len_end)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(truncated)?;
        let header_len = u32::from_be_bytes(len_bytes) as usize;
        let header_end = len_end.checked_add(header_len).ok_or_else(truncated)?;
        let min_len = header_end
            .checked_add(TAG_LEN + ML_DSA_SIG_LEN)
            .ok_or_else(truncated)?;
        if bytes.len() < min_len {
            return Err(truncated());
        }

        let header: Header = decode_exact(&bytes[len_end..header_end])?;
        if header.recipients.is_empty() || header.recipients.len() > MAX_RECIPIENTS {
            return Err(Error::InvalidFormat("invalid recipient count".into()));
        }
        if header.chunk_size == 0 || header.chunk_size > MAX_CHUNK_SIZE {
            return Err(Error::InvalidFormat("invalid chunk size".into()));
        }

        let sig_start = bytes.len() - ML_DSA_SIG_LEN;
        Ok(Self {
            header,
            signed: &bytes[..sig_start],
            aad: &bytes[..header_end],
            payload: &bytes[header_end..sig_start],
            signature: &bytes[sig_start..],
        })
    }

    /// Parsed header.
    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Key ID of the claimed sender.
    pub const fn sender_id(&self) -> &KeyId {
        &self.header.sender_id
    }

    /// Verify the sender signature. Decryption is only possible afterwards.
    pub fn verify(self, sender: &PublicKey) -> Result<VerifiedEnvelope<'a>> {
        if sender.key_id() != self.header.sender_id {
            return Err(Error::BadSignature(
                "sender key does not match the envelope",
            ));
        }
        verify(
            sender.ml_dsa.as_ref(),
            &sha256(self.signed),
            CTX_ENVELOPE,
            self.signature,
        )?;
        Ok(VerifiedEnvelope { inner: self })
    }
}

/// An envelope whose sender signature has been verified.
pub struct VerifiedEnvelope<'a> {
    inner: Envelope<'a>,
}

impl VerifiedEnvelope<'_> {
    /// Parsed header.
    pub const fn header(&self) -> &Header {
        &self.inner.header
    }

    /// Whether `id` is among the recipients.
    pub fn is_recipient(&self, id: &KeyId) -> bool {
        self.inner
            .header
            .recipients
            .iter()
            .any(|r| &r.recipient_id == id)
    }

    /// Decrypt with the recipient's secret key.
    pub fn decrypt(&self, me: &SecretKey) -> Result<Zeroizing<Vec<u8>>> {
        let my_id = me.public_key().key_id();
        let h = &self.inner.header;
        let entry = h
            .recipients
            .iter()
            .find(|r| r.recipient_id == my_id)
            .ok_or(Error::NotARecipient)?;

        let kek = me.kem_secret().decapsulate(
            h.eph_x25519.as_array(),
            entry.ml_kem_ct.as_array(),
            my_id.as_bytes(),
        )?;
        let file_key = unwrap_key(&kek, entry.wrapped_key.as_array())?;
        open_stream(
            &file_key,
            h.nonce_prefix.as_array(),
            h.chunk_size,
            self.inner.aad,
            self.inner.payload,
        )
    }
}
