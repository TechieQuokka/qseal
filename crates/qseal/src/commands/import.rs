//! `qseal import`

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use qseal_cli_common::files;
use qseal_core::encoding::{Kind, peek_kind, unarmor};
use qseal_core::pki::{Bundle, CertStatus, Certificate};
use qseal_core::{Error, now};

use super::Ctx;

/// Import organization bundles and certificates (bundles first).
pub fn run(ctx: &Ctx, paths: &[PathBuf], force: bool) -> Result<()> {
    let mut bundles = Vec::new();
    let mut certs = Vec::new();
    for path in paths {
        let framed =
            unarmor(&files::read(path)?).with_context(|| format!("'{}'", path.display()))?;
        match peek_kind(&framed)? {
            Kind::Bundle => bundles.push((path, framed)),
            Kind::Certificate => certs.push((path, framed)),
            other => bail!(
                "'{}' is a {}; only org.pub and certificates can be imported",
                path.display(),
                other.name()
            ),
        }
    }
    for (path, bytes) in bundles {
        let bundle = Bundle::from_bytes(&bytes).with_context(|| format!("'{}'", path.display()))?;
        import_bundle(ctx, &bundle, force)?;
    }
    for (path, bytes) in certs {
        import_certificate(ctx, path, &bytes)?;
    }
    Ok(())
}

fn import_bundle(ctx: &Ctx, bundle: &Bundle, force: bool) -> Result<()> {
    let new_id = bundle.org_key_id();
    let tbs = bundle.tbs();

    match ctx.ks.load_bundle()? {
        None => {
            ctx.out
                .info(format!("Trusted organization '{}'", tbs.org_name));
            ctx.out.info(format!("  Key ID: {new_id}"));
            ctx.out
                .info("Verify this Key ID with your administrator out-of-band.");
        }
        Some(old) => {
            let (old_seq, new_seq) = (old.tbs().sequence, tbs.sequence);
            if old.org_key_id() == new_id {
                if new_seq < old_seq {
                    return Err(Error::Rollback {
                        stored: old_seq,
                        found: new_seq,
                    }
                    .into());
                }
                if new_seq == old_seq {
                    ctx.out.info(format!(
                        "Organization bundle is already up to date (sequence {old_seq})"
                    ));
                    return Ok(());
                }
                ctx.out.info(format!(
                    "Updated organization bundle (sequence {old_seq} -> {new_seq})"
                ));
            } else if bundle.verify_rotation(&old.tbs().org_key).is_ok() {
                if new_seq <= old_seq {
                    return Err(Error::Rollback {
                        stored: old_seq,
                        found: new_seq,
                    }
                    .into());
                }
                ctx.ks.archive_org_key(&old.tbs().org_key)?;
                ctx.out
                    .info("Organization keys were rotated (endorsed by the previous key)");
                ctx.out.info(format!("  Previous: {}", old.org_key_id()));
                ctx.out.info(format!("  Current:  {new_id}"));
            } else if force {
                ctx.out.warn(format!(
                    "replacing trusted organization key {} with {new_id}",
                    old.org_key_id()
                ));
            } else {
                bail!(
                    "the organization key changed and the new bundle is not endorsed by \
                     the trusted key; verify with your administrator and use --force"
                );
            }
        }
    }
    ctx.ks.save_bundle(bundle)?;
    ctx.out.detail(format!(
        "{} certificate(s), {} revocation(s)",
        tbs.certificates.len(),
        tbs.revoked.len()
    ));

    // Pick up a (re-)issued certificate for our own key.
    if ctx.ks.has_identity() {
        let my_id = ctx.ks.load_secret()?.public_key().key_id();
        if let Some(cert) = bundle.find_by_key_id(&my_id) {
            ctx.ks.save_certificate(cert)?;
            ctx.out
                .detail(format!("updated your certificate for '{}'", cert.subject()));
        }
    }
    Ok(())
}

fn import_certificate(ctx: &Ctx, path: &Path, bytes: &[u8]) -> Result<()> {
    let bundle = ctx.ks.require_bundle()?;
    let cert = Certificate::from_bytes(bytes)?;
    cert.verify(&bundle.tbs().org_key).with_context(|| {
        format!(
            "'{}' was not issued by the trusted organization",
            path.display()
        )
    })?;

    let secret = ctx.ks.load_secret()?;
    if cert.subject_key_id() != secret.public_key().key_id() {
        bail!("'{}' does not belong to your key", path.display());
    }
    match cert.status(now(), &bundle.tbs().revoked) {
        CertStatus::Active => {}
        other => bail!("certificate in '{}' is {other}", path.display()),
    }

    ctx.ks.save_certificate(&cert)?;
    let mut cfg = ctx.ks.load_config()?;
    cfg.name = Some(cert.subject().to_owned());
    ctx.ks.save_config(&cfg)?;

    ctx.out
        .info(format!("Imported certificate for '{}'", cert.subject()));
    Ok(())
}
