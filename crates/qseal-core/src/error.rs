//! Error types for `qseal-core`.

use std::path::PathBuf;

/// Result alias used throughout `qseal-core`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// All errors produced by `qseal-core`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Underlying I/O failure.
    #[error("I/O error on '{path}': {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Original I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Binary (postcard) encoding or decoding failed.
    #[error("malformed data: {0}")]
    Encoding(#[from] postcard::Error),

    /// PEM text encoding or decoding failed.
    #[error("malformed PEM: {0}")]
    Pem(String),

    /// TOML configuration could not be parsed or written.
    #[error("invalid configuration: {0}")]
    Config(String),

    /// The data is not a recognizable qseal object.
    #[error("invalid format: {0}")]
    InvalidFormat(String),

    /// The frame declares a format version this build does not support.
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),

    /// The frame contains a different object kind than expected.
    #[error("expected {expected}, found {found}")]
    WrongKind {
        /// Expected object kind.
        expected: &'static str,
        /// Object kind actually present.
        found: &'static str,
    },

    /// A key could not be parsed or failed validation.
    #[error("invalid key: {0}")]
    InvalidKey(String),

    /// A signature did not verify.
    #[error("signature verification failed: {0}")]
    BadSignature(&'static str),

    /// Authenticated decryption failed (wrong key or tampered data).
    #[error("decryption failed: data is corrupted or has been tampered with")]
    DecryptionFailed,

    /// The local identity is not among the envelope recipients.
    #[error("this file is not addressed to your key")]
    NotARecipient,

    /// The sender of an envelope is not trusted.
    #[error("untrusted sender: {0}")]
    UntrustedSender(String),

    /// A certificate is outside its validity period.
    #[error("certificate for '{0}' has expired")]
    CertificateExpired(String),

    /// A certificate has been revoked.
    #[error("certificate for '{0}' has been revoked")]
    CertificateRevoked(String),

    /// A trust bundle older than the stored one was presented.
    #[error("bundle sequence {found} is older than the stored sequence {stored}")]
    Rollback {
        /// Sequence number of the stored bundle.
        stored: u64,
        /// Sequence number of the presented bundle.
        found: u64,
    },

    /// An invalid identifier was supplied.
    #[error("invalid name '{0}': use 1-64 characters of a-z, 0-9, '.', '_' or '-'")]
    InvalidName(String),

    /// A requested object does not exist.
    #[error("{0}")]
    NotFound(String),

    /// An object already exists and would be overwritten.
    #[error("{0}")]
    AlreadyExists(String),

    /// A cryptographic operation failed unexpectedly.
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
}

impl Error {
    /// Build an [`Error::Io`] for `path`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
