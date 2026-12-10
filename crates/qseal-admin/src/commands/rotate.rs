//! `qseal-admin rotate`

use anyhow::Result;
use qseal_cli_common::prompt::confirm;
use qseal_core::identity::SecretKey;
use qseal_core::now;
use qseal_core::pki::is_revoked;

use super::Ctx;

/// Replace the organization keys, archiving the old ones and re-issuing certificates.
pub fn run(ctx: &Ctx, yes: bool) -> Result<()> {
    let mut cfg = ctx.ks.load_config()?;
    if !confirm(
        "Rotate organization keys? All customers must re-import org.pub afterwards.",
        yes,
    )? {
        ctx.out.info("Aborted.");
        return Ok(());
    }

    let next = SecretKey::generate(now());
    let revoked = ctx.ks.revoked_entries()?;
    let old_id = ctx.ks.rotate(&next)?;

    let mut reissued = 0usize;
    for cert in ctx.ks.customers()? {
        if is_revoked(&revoked, &cert.tbs().serial) {
            continue;
        }
        ctx.ks.save_customer(&cert.reissue(&next)?)?;
        reissued += 1;
        ctx.out
            .detail(format!("re-issued certificate for '{}'", cert.subject()));
    }

    cfg.previous_key_id = Some(old_id.to_hex());
    cfg.sequence += 1;
    ctx.ks.save_config(&cfg)?;

    ctx.out.info("Rotated organization keys");
    ctx.out.info(format!("  Archived: {old_id}"));
    ctx.out
        .info(format!("  Current:  {}", next.public_key().key_id()));
    ctx.out
        .info(format!("  Re-issued {reissued} customer certificate(s)"));
    ctx.out
        .info("Run 'qseal-admin export' and redistribute org.pub to all customers.");
    Ok(())
}
