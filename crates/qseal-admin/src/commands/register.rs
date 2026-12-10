//! `qseal-admin register`

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use qseal_cli_common::files;
use qseal_cli_common::output::format_date;
use qseal_core::now;
use qseal_core::pki::{CertStatus, Certificate, Request};

use super::Ctx;

/// Verify a registration request and issue a certificate.
pub fn run(ctx: &Ctx, request: &Path, out: Option<PathBuf>, days: u64) -> Result<()> {
    let t = now();
    let req = Request::from_bytes(&files::read(request)?)?;
    let tbs = req.tbs();
    let key_id = tbs.public_key.key_id();
    let org = ctx.ks.load_current()?;
    let revoked = ctx.ks.revoked_entries()?;

    for existing in ctx.ks.customers()? {
        if existing.status(t, &revoked) != CertStatus::Active {
            continue;
        }
        if existing.subject() == tbs.name {
            bail!(
                "customer '{}' is already registered; revoke it first",
                tbs.name
            );
        }
        if existing.subject_key_id() == key_id {
            bail!("this key is already registered as '{}'", existing.subject());
        }
    }

    let cert = Certificate::issue(&org, tbs, t, days)?;
    ctx.ks.save_customer(&cert)?;
    ctx.ks.bump_sequence()?;

    let out = out.unwrap_or_else(|| PathBuf::from(format!("{}.cert", tbs.name)));
    files::write(&out, cert.to_pem()?.as_bytes(), true)?;

    ctx.out.info(format!("Registered customer '{}'", tbs.name));
    ctx.out.info(format!("  Key ID:      {key_id}"));
    if let Some(email) = &tbs.email {
        ctx.out.info(format!("  Email:       {email}"));
    }
    ctx.out.info(format!(
        "  Valid until: {}",
        format_date(cert.tbs().not_after)
    ));
    ctx.out
        .info(format!("Certificate written to {}", out.display()));
    ctx.out
        .info("Send it to the customer and run 'qseal-admin export'.");
    Ok(())
}
