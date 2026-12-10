//! `qseal whoami`

use anyhow::Result;
use qseal_cli_common::output::format_date;
use qseal_core::now;
use serde::Serialize;

use super::Ctx;

#[derive(Serialize)]
struct Status {
    name: Option<String>,
    key_id: String,
    key_created: u64,
    certificate: Option<CertInfo>,
    organization: Option<OrgInfo>,
}

#[derive(Serialize)]
struct CertInfo {
    subject: String,
    status: String,
    not_before: u64,
    not_after: u64,
}

#[derive(Serialize)]
struct OrgInfo {
    name: String,
    key_id: String,
    sequence: u64,
    issued_at: u64,
}

/// Show identity, certificate and trust status.
pub fn run(ctx: &Ctx, json: bool) -> Result<()> {
    let secret = ctx.ks.load_secret()?;
    let cfg = ctx.ks.load_config()?;
    let bundle = ctx.ks.load_bundle()?;
    let cert = ctx.ks.load_certificate()?;

    let certificate = cert.map(|c| {
        let status = match &bundle {
            None => "unverified (no organization key)".to_owned(),
            Some(b) if c.verify(&b.tbs().org_key).is_err() => {
                "unverified (issued by a different organization key)".to_owned()
            }
            Some(b) => c.status(now(), &b.tbs().revoked).to_string(),
        };
        CertInfo {
            subject: c.subject().to_owned(),
            status,
            not_before: c.tbs().not_before,
            not_after: c.tbs().not_after,
        }
    });
    let organization = bundle.as_ref().map(|b| OrgInfo {
        name: b.tbs().org_name.clone(),
        key_id: b.org_key_id().fingerprint(),
        sequence: b.tbs().sequence,
        issued_at: b.tbs().issued_at,
    });
    let status = Status {
        name: certificate.as_ref().map(|c| c.subject.clone()).or(cfg.name),
        key_id: secret.public_key().key_id().fingerprint(),
        key_created: secret.created_at(),
        certificate,
        organization,
    };

    if json {
        return ctx.out.json(&status);
    }
    let out = &ctx.out;
    out.result(format!(
        "Name:         {}",
        status.name.as_deref().unwrap_or("(not set)")
    ));
    out.result(format!("Key ID:       {}", status.key_id));
    out.result(format!("Key created:  {}", format_date(status.key_created)));
    match &status.certificate {
        Some(c) => out.result(format!(
            "Certificate:  {} (expires {})",
            c.status,
            format_date(c.not_after)
        )),
        None => out.result("Certificate:  none (run 'qseal request' and import the issued .cert)"),
    }
    match &status.organization {
        Some(o) => {
            out.result(format!("Organization: {} ({})", o.name, o.key_id));
            out.result(format!(
                "Bundle:       sequence {}, issued {}",
                o.sequence,
                format_date(o.issued_at)
            ));
        }
        None => out.result("Organization: none (run 'qseal import org.pub')"),
    }
    Ok(())
}
