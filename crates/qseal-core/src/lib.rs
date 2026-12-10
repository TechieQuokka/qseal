//! Core library for qseal: post-quantum hybrid encryption, a minimal offline
//! PKI and the `.qseal` envelope format.
//!
//! | Layer            | Algorithm                    |
//! |------------------|------------------------------|
//! | Key encapsulation| X25519 + ML-KEM-768 (hybrid) |
//! | Signatures       | ML-DSA-65                    |
//! | Key derivation   | HKDF-SHA256                  |
//! | Data encryption  | ChaCha20-Poly1305 (STREAM)   |

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crypto;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod keystore;
pub mod pki;

pub use error::{Error, Result};

/// Current time in Unix seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
