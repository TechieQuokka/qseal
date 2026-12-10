//! Cryptographic primitives.
//!
//! This is the only module that names concrete algorithms. Everything else in
//! the crate goes through these wrappers.

pub mod aead;
pub mod kdf;
pub mod kem;
pub mod sign;

use sha2::{Digest, Sha256};

/// Fill a fixed-size array from the operating system backed CSPRNG.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    rand::fill(&mut out[..]);
    out
}

/// SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
