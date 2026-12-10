//! ChaCha20-Poly1305 key wrapping and STREAM payload encryption.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Length of a wrapped 256-bit file key.
pub const WRAPPED_KEY_LEN: usize = 32 + TAG_LEN;
/// Length of the per-file STREAM nonce prefix.
pub const NONCE_PREFIX_LEN: usize = 7;
/// Default plaintext chunk size.
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
/// Upper bound accepted for chunk sizes when parsing.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key))
}

/// Wrap a file key under a single-use key-encryption key (zero nonce).
pub fn wrap_key(kek: &[u8; 32], file_key: &[u8; 32]) -> Result<[u8; WRAPPED_KEY_LEN]> {
    let ct = cipher(kek)
        .encrypt(&Nonce::from([0u8; 12]), file_key.as_slice())
        .map_err(|_| Error::Crypto("key wrapping"))?;
    let mut out = [0u8; WRAPPED_KEY_LEN];
    out.copy_from_slice(&ct);
    Ok(out)
}

/// Unwrap a file key.
pub fn unwrap_key(kek: &[u8; 32], wrapped: &[u8; WRAPPED_KEY_LEN]) -> Result<Zeroizing<[u8; 32]>> {
    let pt = Zeroizing::new(
        cipher(kek)
            .decrypt(&Nonce::from([0u8; 12]), wrapped.as_slice())
            .map_err(|_| Error::DecryptionFailed)?,
    );
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&pt);
    Ok(out)
}

fn stream_nonce(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    n[NONCE_PREFIX_LEN..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(last);
    Nonce::from(n)
}

fn check_chunk_size(chunk_size: u32) -> Result<usize> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(Error::InvalidFormat(format!(
            "invalid chunk size {chunk_size}"
        )));
    }
    Ok(chunk_size as usize)
}

/// Encrypt `plaintext` as a sequence of STREAM chunks.
pub fn seal_stream(
    file_key: &[u8; 32],
    prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_size: u32,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let size = check_chunk_size(chunk_size)?;
    let aead = cipher(file_key);
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(size).collect()
    };
    let last_index = chunks.len() - 1;
    let mut out = Vec::with_capacity(plaintext.len() + chunks.len() * TAG_LEN);
    for (i, chunk) in chunks.into_iter().enumerate() {
        let counter = u32::try_from(i).map_err(|_| Error::Crypto("too many chunks"))?;
        let nonce = stream_nonce(prefix, counter, i == last_index);
        let ct = aead
            .encrypt(&nonce, Payload { msg: chunk, aad })
            .map_err(|_| Error::Crypto("payload encryption"))?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// Decrypt STREAM chunks, detecting truncation and reordering.
pub fn open_stream(
    file_key: &[u8; 32],
    prefix: &[u8; NONCE_PREFIX_LEN],
    chunk_size: u32,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let size = check_chunk_size(chunk_size)? + TAG_LEN;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::DecryptionFailed);
    }
    let aead = cipher(file_key);
    let chunks: Vec<&[u8]> = ciphertext.chunks(size).collect();
    let last_index = chunks.len() - 1;
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for (i, chunk) in chunks.into_iter().enumerate() {
        let counter = u32::try_from(i).map_err(|_| Error::DecryptionFailed)?;
        let nonce = stream_nonce(prefix, counter, i == last_index);
        let pt = Zeroizing::new(
            aead.decrypt(&nonce, Payload { msg: chunk, aad })
                .map_err(|_| Error::DecryptionFailed)?,
        );
        out.extend_from_slice(&pt);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_array;

    #[test]
    fn wrap_round_trip() {
        let (kek, fk) = (random_array(), random_array());
        let w = wrap_key(&kek, &fk).unwrap();
        assert_eq!(*unwrap_key(&kek, &w).unwrap(), fk);
        assert!(unwrap_key(&random_array(), &w).is_err());
    }

    #[test]
    fn stream_round_trip_various_sizes() {
        let key = random_array();
        let prefix = random_array();
        for len in [0usize, 1, 15, 16, 17, 32, 33, 100] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let ct = seal_stream(&key, &prefix, 16, b"aad", &pt).unwrap();
            let back = open_stream(&key, &prefix, 16, b"aad", &ct).unwrap();
            assert_eq!(*back, pt, "len {len}");
        }
    }

    #[test]
    fn stream_detects_truncation() {
        let key = random_array();
        let prefix = random_array();
        let pt = vec![0xAB; 64];
        let ct = seal_stream(&key, &prefix, 16, b"", &pt).unwrap();
        // drop the final chunk: the new last chunk was not sealed as last
        let truncated = &ct[..ct.len() - (16 + TAG_LEN)];
        assert!(open_stream(&key, &prefix, 16, b"", truncated).is_err());
    }

    #[test]
    fn stream_detects_reordering_and_aad() {
        let key = random_array();
        let prefix = random_array();
        let pt = vec![1u8; 48];
        let ct = seal_stream(&key, &prefix, 16, b"a", &pt).unwrap();
        let c = 16 + TAG_LEN;
        let mut swapped = ct.clone();
        swapped[..c].copy_from_slice(&ct[c..2 * c]);
        swapped[c..2 * c].copy_from_slice(&ct[..c]);
        assert!(open_stream(&key, &prefix, 16, b"a", &swapped).is_err());
        assert!(open_stream(&key, &prefix, 16, b"b", &ct).is_err());
    }
}
