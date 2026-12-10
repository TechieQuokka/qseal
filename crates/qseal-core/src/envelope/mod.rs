//! The `.qseal` encrypted file format.
//!
//! Opening is a two-step type-state: [`Envelope::parse`] then
//! [`Envelope::verify`], which yields a [`VerifiedEnvelope`] that can decrypt.
//! Decryption is therefore impossible before the signature is checked.

mod header;
mod open;
mod seal;

pub use header::{Header, MAX_RECIPIENTS, Recipient};
pub use open::{Envelope, VerifiedEnvelope};
pub use seal::{seal, seal_with_chunk_size};
