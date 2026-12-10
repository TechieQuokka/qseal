//! Command implementations.

pub mod decrypt;
pub mod encrypt;
pub mod export;
pub mod init;
pub mod list;
pub mod register;
pub mod revoke;
pub mod rotate;

use anyhow::{Result, bail};
use qseal_cli_common::output::Output;
use qseal_core::identity::KeyId;
use qseal_core::keystore::AdminKeystore;
use qseal_core::pki::{CertStatus, Certificate};

/// Shared command context.
pub struct Ctx {
    /// Printer.
    pub out: Output,
    /// Admin keystore.
    pub ks: AdminKeystore,
}

impl Ctx {
    /// Find the stored certificate whose subject key matches `id`.
    pub fn customer_by_key_id(&self, id: &KeyId) -> Result<Option<Certificate>> {
        Ok(self
            .ks
            .customers()?
            .into_iter()
            .find(|c| &c.subject_key_id() == id))
    }

    /// Load an active customer certificate issued by the current organization key.
    pub fn active_customer(&self, name: &str, now: u64) -> Result<Certificate> {
        let Some(cert) = self.ks.load_customer(name)? else {
            bail!("unknown customer '{name}'");
        };
        let revoked = self.ks.revoked_entries()?;
        cert.ensure_active(now, &revoked)?;
        cert.verify(&self.ks.load_current()?.public_key())?;
        Ok(cert)
    }
}

/// Status label used in listings.
pub fn status_label(status: CertStatus) -> &'static str {
    match status {
        CertStatus::Active => "active",
        CertStatus::NotYetValid => "pending",
        CertStatus::Expired => "expired",
        CertStatus::Revoked => "revoked",
    }
}
