//! Common frame, fixed-size byte fields, PEM armor and signed containers.
//!
//! See `docs/file-format.md` for the normative description.

use std::fmt;

use serde::de::{self, DeserializeOwned, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

use crate::error::{Error, Result};

/// Magic bytes at the start of every qseal file.
pub const MAGIC: [u8; 6] = *b"QSEAL\0";

/// Current format version written by this build.
pub const FORMAT_VERSION: u8 = 1;

/// Length of the common frame header (magic + kind + version).
pub const FRAME_LEN: usize = MAGIC.len() + 2;

/// Object kind stored in the common frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// `secret.key`
    SecretKey = 0x01,
    /// `public.key`
    PublicKey = 0x02,
    /// `.req`
    Request = 0x03,
    /// `.cert`
    Certificate = 0x04,
    /// `org.pub`
    Bundle = 0x05,
    /// `.qseal`
    Envelope = 0x06,
}

impl Kind {
    /// Human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SecretKey => "secret key",
            Self::PublicKey => "public key",
            Self::Request => "registration request",
            Self::Certificate => "certificate",
            Self::Bundle => "organization bundle",
            Self::Envelope => "encrypted file",
        }
    }

    /// PEM label for kinds distributed as text.
    pub const fn pem_label(self) -> Option<&'static str> {
        match self {
            Self::Request => Some("QSEAL REQUEST"),
            Self::Certificate => Some("QSEAL CERTIFICATE"),
            Self::Bundle => Some("QSEAL ORG BUNDLE"),
            _ => None,
        }
    }

    fn from_byte(b: u8) -> Result<Self> {
        Ok(match b {
            0x01 => Self::SecretKey,
            0x02 => Self::PublicKey,
            0x03 => Self::Request,
            0x04 => Self::Certificate,
            0x05 => Self::Bundle,
            0x06 => Self::Envelope,
            other => {
                return Err(Error::InvalidFormat(format!(
                    "unknown object kind 0x{other:02x}"
                )));
            }
        })
    }
}

/// Write the common frame header for `kind`.
pub fn frame_header(kind: Kind) -> [u8; FRAME_LEN] {
    let mut out = [0u8; FRAME_LEN];
    out[..MAGIC.len()].copy_from_slice(&MAGIC);
    out[MAGIC.len()] = kind as u8;
    out[MAGIC.len() + 1] = FORMAT_VERSION;
    out
}

/// Inspect the frame header and return the kind and the remaining body.
pub fn split_frame(bytes: &[u8]) -> Result<(Kind, &[u8])> {
    if bytes.len() < FRAME_LEN || bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::InvalidFormat("not a qseal file".into()));
    }
    let kind = Kind::from_byte(bytes[MAGIC.len()])?;
    let version = bytes[MAGIC.len() + 1];
    if version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    Ok((kind, &bytes[FRAME_LEN..]))
}

/// Return the object kind of framed bytes.
pub fn peek_kind(bytes: &[u8]) -> Result<Kind> {
    split_frame(bytes).map(|(kind, _)| kind)
}

/// Serialize `value` with postcard and wrap it in a frame of `kind`.
pub fn encode_framed<T: Serialize>(kind: Kind, value: &T) -> Result<Vec<u8>> {
    let mut out = frame_header(kind).to_vec();
    out.extend_from_slice(&postcard::to_allocvec(value)?);
    Ok(out)
}

/// Check the frame for `kind` and deserialize the body, rejecting trailing bytes.
pub fn decode_framed<T: DeserializeOwned>(kind: Kind, bytes: &[u8]) -> Result<T> {
    let (found, body) = split_frame(bytes)?;
    if found != kind {
        return Err(Error::WrongKind {
            expected: kind.name(),
            found: found.name(),
        });
    }
    decode_exact(body)
}

/// Deserialize a postcard value that must consume the whole input.
pub fn decode_exact<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(Error::InvalidFormat("unexpected trailing data".into()));
    }
    Ok(value)
}

/// Armor framed bytes as PEM text using the label for `kind`.
pub fn to_pem(kind: Kind, framed: &[u8]) -> Result<String> {
    let label = kind
        .pem_label()
        .ok_or_else(|| Error::Pem(format!("{} has no text form", kind.name())))?;
    pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, framed)
        .map_err(|e| Error::Pem(e.to_string()))
}

/// Accept either PEM text or raw framed bytes and return the framed bytes.
pub fn unarmor(input: &[u8]) -> Result<Vec<u8>> {
    if input.starts_with(&MAGIC) {
        return Ok(input.to_vec());
    }
    let trimmed = input.trim_ascii_start();
    if !trimmed.starts_with(b"-----BEGIN ") {
        return Err(Error::InvalidFormat("not a qseal file".into()));
    }
    let (label, framed) =
        pem_rfc7468::decode_vec(trimmed).map_err(|e| Error::Pem(e.to_string()))?;
    let kind = peek_kind(&framed)?;
    if kind.pem_label() != Some(label) {
        return Err(Error::Pem(format!(
            "label '{label}' does not match content ({})",
            kind.name()
        )));
    }
    Ok(framed)
}

/// Fixed-size byte array serialized as a tuple (no length prefix).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FixedBytes<const N: usize>(pub [u8; N]);

impl<const N: usize> FixedBytes<N> {
    /// Borrow the inner array.
    pub const fn as_array(&self) -> &[u8; N] {
        &self.0
    }

    /// Copy from a slice of exactly `N` bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self> {
        let arr: [u8; N] = bytes.try_into().map_err(|_| {
            Error::InvalidFormat(format!("expected {N} bytes, got {}", bytes.len()))
        })?;
        Ok(Self(arr))
    }
}

impl<const N: usize> AsRef<[u8]> for FixedBytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for FixedBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FixedBytes<{N}>(..)")
    }
}

impl<const N: usize> Zeroize for FixedBytes<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> Serialize for FixedBytes<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let mut tup = serializer.serialize_tuple(N)?;
        for b in &self.0 {
            tup.serialize_element(b)?;
        }
        tup.end()
    }
}

impl<'de, const N: usize> Deserialize<'de> for FixedBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct V<const N: usize>;

        impl<'de, const N: usize> Visitor<'de> for V<N> {
            type Value = FixedBytes<N>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{N} bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = [0u8; N];
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(FixedBytes(out))
            }
        }

        deserializer.deserialize_tuple(N, V::<N>)
    }
}

/// A signed object: the to-be-signed bytes are stored verbatim and never re-encoded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Signed {
    /// Postcard-encoded to-be-signed structure.
    pub tbs: Vec<u8>,
    /// ML-DSA-65 signature over `tbs`.
    pub signature: Vec<u8>,
}

impl Signed {
    /// Encode `value` and sign it with `key` under `context`.
    pub fn create<T: Serialize>(
        value: &T,
        key: &crate::crypto::sign::SigningKey,
        context: &[u8],
    ) -> Result<Self> {
        let tbs = postcard::to_allocvec(value)?;
        let signature = key.sign(&tbs, context)?;
        Ok(Self { tbs, signature })
    }

    /// Verify the signature with an encoded ML-DSA-65 verifying key.
    pub fn verify(&self, verifying_key: &[u8], context: &[u8]) -> Result<()> {
        crate::crypto::sign::verify(verifying_key, &self.tbs, context, &self.signature)
    }

    /// Decode the to-be-signed structure (without verifying).
    pub fn decode_tbs<T: DeserializeOwned>(&self) -> Result<T> {
        decode_exact(&self.tbs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_bytes_have_no_length_prefix() {
        let v = FixedBytes([7u8; 40]);
        let enc = postcard::to_allocvec(&v).unwrap();
        assert_eq!(enc.len(), 40);
        let back: FixedBytes<40> = decode_exact(&enc).unwrap();
        assert_eq!(back, v);
    }

    #[test]
    fn frame_rejects_wrong_kind_and_version() {
        let framed = encode_framed(Kind::Request, &1u8).unwrap();
        assert!(matches!(
            decode_framed::<u8>(Kind::Certificate, &framed),
            Err(Error::WrongKind { .. })
        ));
        let mut bad = framed.clone();
        bad[MAGIC.len() + 1] = 9;
        assert!(matches!(
            split_frame(&bad),
            Err(Error::UnsupportedVersion(9))
        ));
    }

    #[test]
    fn pem_round_trip() {
        let framed = encode_framed(Kind::Certificate, &42u32).unwrap();
        let pem = to_pem(Kind::Certificate, &framed).unwrap();
        assert!(pem.starts_with("-----BEGIN QSEAL CERTIFICATE-----"));
        assert_eq!(unarmor(pem.as_bytes()).unwrap(), framed);
    }
}
