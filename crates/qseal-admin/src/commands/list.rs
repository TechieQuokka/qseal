//! `qseal-admin list`

use anyhow::Result;
use qseal_cli_common::output::format_date;
use qseal_core::identity::to_hex;
use qseal_core::now;
use qseal_core::pki::CertStatus;
use serde::Serialize;

use super::{Ctx, status_label};

#[derive(Serialize)]
struct Entry {
    name: String,
    email: Option<String>,
    status: &'static str,
    not_before: u64,
    not_after: u64,
    fingerprint: String,
    serial: String,
}

/// Print registered customers.
pub fn run(ctx: &Ctx, all: bool, json: bool) -> Result<()> {
    let t = now();
    let revoked = ctx.ks.revoked_entries()?;
    let entries: Vec<Entry> = ctx
        .ks
        .customers()?
        .into_iter()
        .filter_map(|c| {
            let status = c.status(t, &revoked);
            (all || status == CertStatus::Active).then(|| Entry {
                name: c.subject().to_owned(),
                email: c.tbs().email.clone(),
                status: status_label(status),
                not_before: c.tbs().not_before,
                not_after: c.tbs().not_after,
                fingerprint: c.subject_key_id().fingerprint(),
                serial: to_hex(c.tbs().serial.as_ref()),
            })
        })
        .collect();

    if json {
        return ctx.out.json(&entries);
    }
    if entries.is_empty() {
        ctx.out.info(if all {
            "No customers registered."
        } else {
            "No active customers. Use --all to include revoked and expired ones."
        });
        return Ok(());
    }

    let width = entries
        .iter()
        .map(|e| e.name.len())
        .max()
        .unwrap_or(4)
        .max(4);
    ctx.out.result(format!(
        "{:<width$}  {:<8}  {:<10}  FINGERPRINT",
        "NAME", "STATUS", "EXPIRES"
    ));
    for e in &entries {
        ctx.out.result(format!(
            "{:<width$}  {:<8}  {:<10}  {}",
            e.name,
            e.status,
            format_date(e.not_after),
            e.fingerprint
        ));
    }
    Ok(())
}
