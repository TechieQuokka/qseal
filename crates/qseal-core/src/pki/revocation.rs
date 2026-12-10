//! Certificate revocation entries.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::encoding::FixedBytes;
use crate::error::Error;

/// Why a certificate was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum RevocationReason {
    /// Unspecified.
    Other = 0,
    /// Private key compromised.
    Compromised = 1,
    /// Customer no longer active.
    Retired = 2,
}

impl From<RevocationReason> for u8 {
    fn from(r: RevocationReason) -> Self {
        r as Self
    }
}

impl TryFrom<u8> for RevocationReason {
    type Error = String;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::Other),
            1 => Ok(Self::Compromised),
            2 => Ok(Self::Retired),
            _ => Err(format!("unknown revocation reason {v}")),
        }
    }
}

impl fmt::Display for RevocationReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Other => "other",
            Self::Compromised => "compromised",
            Self::Retired => "retired",
        })
    }
}

impl FromStr for RevocationReason {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "other" => Ok(Self::Other),
            "compromised" => Ok(Self::Compromised),
            "retired" => Ok(Self::Retired),
            _ => Err(Error::InvalidFormat(format!(
                "unknown revocation reason '{s}'"
            ))),
        }
    }
}

/// One entry of the revocation list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedEntry {
    /// Serial of the revoked certificate.
    pub serial: FixedBytes<16>,
    /// Revocation time (Unix seconds).
    pub revoked_at: u64,
    /// Revocation reason.
    pub reason: RevocationReason,
}

/// Whether `serial` appears in `list`.
pub fn is_revoked(list: &[RevokedEntry], serial: &FixedBytes<16>) -> bool {
    list.iter().any(|e| &e.serial == serial)
}
