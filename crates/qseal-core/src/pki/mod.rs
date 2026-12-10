//! Minimal offline PKI: requests, certificates, revocation and the org bundle.

mod bundle;
mod certificate;
mod request;
mod revocation;

pub use bundle::{Bundle, BundleTbs};
pub use certificate::{CertStatus, Certificate, CertificateTbs};
pub use request::{Request, RequestTbs};
pub use revocation::{RevocationReason, RevokedEntry, is_revoked};

use crate::error::{Error, Result};

/// Reserved recipient name addressing the organization.
pub const ORG_RECIPIENT: &str = "org";

/// Seconds per day.
pub const DAY: u64 = 86_400;

/// Validate a customer identifier: 1-64 chars of `a-z 0-9 . _ -`,
/// starting with a letter or digit, and not the reserved name `org`.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name != ORG_RECIPIENT;
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName(name.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::validate_name;

    #[test]
    fn names() {
        for good in ["alice", "bob-2", "a.b_c", "0x"] {
            assert!(validate_name(good).is_ok(), "{good}");
        }
        for bad in ["", "Alice", "-x", "org", "a/b", "../x", &"a".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }
}
