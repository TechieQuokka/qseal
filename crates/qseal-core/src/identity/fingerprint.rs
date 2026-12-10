//! Key identifiers and human-readable fingerprints.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::FixedBytes;
use crate::error::{Error, Result};

/// Key ID length in bytes.
pub const KEY_ID_LEN: usize = 16;

/// Identifier of a public key: `SHA-256(public key frame bytes)[..16]`.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(pub FixedBytes<KEY_ID_LEN>);

impl KeyId {
    /// Derive a Key ID from framed public key bytes.
    pub fn from_public_frame(frame: &[u8]) -> Self {
        let digest = crate::crypto::sha256(frame);
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(&digest[..KEY_ID_LEN]);
        Self(FixedBytes(id))
    }

    /// Raw bytes.
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_LEN] {
        self.0.as_array()
    }

    /// Lowercase hex (used for file names).
    pub fn to_hex(&self) -> String {
        to_hex(self.as_bytes())
    }

    /// Parse lowercase or uppercase hex.
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = from_hex(s)?;
        Ok(Self(FixedBytes::from_slice(&bytes)?))
    }

    /// Display form: `qs1:7f3a-91c2-...`.
    pub fn fingerprint(&self) -> String {
        let hex = self.to_hex();
        let groups: Vec<&str> = hex
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap_or_default())
            .collect();
        format!("qs1:{}", groups.join("-"))
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.fingerprint())
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.to_hex())
    }
}

/// Encode bytes as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Decode hex into bytes.
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::InvalidFormat("odd-length hex".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|p| u8::from_str_radix(p, 16).ok())
                .ok_or_else(|| Error::InvalidFormat("invalid hex".into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format() {
        let id = KeyId(FixedBytes([0xab; 16]));
        assert_eq!(
            id.fingerprint(),
            "qs1:abab-abab-abab-abab-abab-abab-abab-abab"
        );
        assert_eq!(KeyId::from_hex(&id.to_hex()).unwrap(), id);
    }
}
