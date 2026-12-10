//! `qseal-admin revoke`

use anyhow::{Result, bail};
use qseal_cli_common::prompt::confirm;
use qseal_core::keystore::RevokedRecord;
use qseal_core::now;
use qseal_core::pki::{RevocationReason, is_revoked};

use super::Ctx;

/// Add a customer certificate to the revocation list.
pub fn run(ctx: &Ctx, name: &str, reason: RevocationReason, yes: bool) -> Result<()> {
    let Some(cert) = ctx.ks.load_customer(name)? else {
        bail!("unknown customer '{name}'");
    };
    let mut records = ctx.ks.load_revoked()?;
    let entries = ctx.ks.revoked_entries()?;
    if is_revoked(&entries, &cert.tbs().serial) {
        bail!("customer '{name}' is already revoked");
    }
    if !confirm(&format!("Revoke the certificate of '{name}'?"), yes)? {
        ctx.out.info("Aborted.");
        return Ok(());
    }

    records.push(RevokedRecord::new(&cert, now(), reason));
    ctx.ks.save_revoked(&records)?;
    ctx.ks.bump_sequence()?;

    ctx.out
        .info(format!("Revoked customer '{name}' (reason: {reason})"));
    ctx.out
        .info("Run 'qseal-admin export' to distribute the updated revocation list.");
    Ok(())
}
