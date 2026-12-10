//! `qseal-admin export`

use std::path::Path;

use anyhow::{Result, bail};
use qseal_cli_common::files;
use qseal_core::identity::KeyId;
use qseal_core::now;
use qseal_core::pki::{Bundle, BundleTbs, CertStatus};

use super::Ctx;

/// Build and write the organization bundle.
pub fn run(ctx: &Ctx, out: &Path) -> Result<()> {
    let bundle = build(ctx)?;
    files::write(out, bundle.to_pem()?.as_bytes(), true)?;

    let tbs = bundle.tbs();
    ctx.out
        .info(format!("Exported organization bundle to {}", out.display()));
    ctx.out.info(format!("  Organization: {}", tbs.org_name));
    ctx.out
        .info(format!("  Key ID:       {}", bundle.org_key_id()));
    ctx.out.info(format!("  Sequence:     {}", tbs.sequence));
    ctx.out.info(format!(
        "  Customers:    {} active, {} revoked",
        tbs.certificates.len(),
        tbs.revoked.len()
    ));
    Ok(())
}

/// Assemble and sign the current bundle.
pub fn build(ctx: &Ctx) -> Result<Bundle> {
    let t = now();
    let cfg = ctx.ks.load_config()?;
    let org = ctx.ks.load_current()?;
    let org_pk = org.public_key();
    let revoked = ctx.ks.revoked_entries()?;

    let certificates = ctx
        .ks
        .customers()?
        .into_iter()
        .filter(|c| c.status(t, &revoked) == CertStatus::Active && c.verify(&org_pk).is_ok())
        .map(|c| c.signed().clone())
        .collect();

    let previous = match &cfg.previous_key_id {
        Some(hex) => {
            let id = KeyId::from_hex(hex)?;
            match ctx.ks.load_archived(&id)? {
                Some(sk) => Some(sk),
                None => bail!("archived key {id} referenced in config.toml is missing"),
            }
        }
        None => None,
    };

    let tbs = BundleTbs {
        org_name: cfg.org_name,
        sequence: cfg.sequence,
        issued_at: t,
        org_key: org_pk,
        archived_ids: ctx.ks.archived_ids()?,
        certificates,
        revoked,
    };
    Ok(Bundle::create(&org, previous.as_ref(), tbs)?)
}
