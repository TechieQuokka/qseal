//! `qseal-admin init`

use anyhow::{Result, bail};
use qseal_core::identity::SecretKey;
use qseal_core::now;

use super::Ctx;

/// Create organization root keys.
pub fn run(ctx: &Ctx, org: &str, force: bool) -> Result<()> {
    let org = org.trim();
    if org.is_empty() || org.len() > 128 {
        bail!("organization name must be 1-128 characters");
    }
    let secret = SecretKey::generate(now());
    ctx.ks.initialize(org, &secret, force)?;

    ctx.out.info(format!("Initialized organization '{org}'"));
    ctx.out
        .info(format!("  Key ID:   {}", secret.public_key().key_id()));
    ctx.out
        .info(format!("  Keystore: {}", ctx.ks.root().display()));
    ctx.out
        .info("Back up the keystore securely, then run 'qseal-admin export'.");
    Ok(())
}
