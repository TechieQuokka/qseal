//! `qseal encrypt`

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use qseal_cli_common::files;
use qseal_core::envelope::seal;
use qseal_core::identity::PublicKey;
use qseal_core::now;
use qseal_core::pki::ORG_RECIPIENT;

use super::Ctx;

/// Encrypt and sign a file for the organization and/or registered customers.
pub fn run(ctx: &Ctx, file: &Path, to: &[String], out: Option<PathBuf>, force: bool) -> Result<()> {
    let t = now();
    let secret = ctx.ks.load_secret()?;
    let bundle = ctx.ks.require_bundle()?;
    let revoked = &bundle.tbs().revoked;

    // Recipients will verify us against the organization: make sure that works.
    let Some(own) = ctx.ks.load_certificate()? else {
        bail!("you have no certificate; register with your administrator first");
    };
    own.verify(&bundle.tbs().org_key)
        .context("your certificate is not valid for the trusted organization key")?;
    own.ensure_active(t, revoked)?;

    let mut keys: Vec<&PublicKey> = Vec::with_capacity(to.len());
    for name in to {
        if name == ORG_RECIPIENT {
            keys.push(&bundle.tbs().org_key);
            continue;
        }
        let Some(cert) = bundle.find_by_name(name) else {
            bail!("unknown recipient '{name}'; import the latest org.pub from your administrator");
        };
        cert.ensure_active(t, revoked)?;
        keys.push(&cert.tbs().public_key);
    }

    let plaintext = files::read(file)?;
    let sealed = seal(&plaintext, &secret, &keys)?;
    let out = out.unwrap_or_else(|| files::encrypted_name(file));
    files::write(&out, &sealed, force)?;

    ctx.out
        .info(format!("Encrypted {} -> {}", file.display(), out.display()));
    ctx.out.info(format!("  Recipients: {}", to.join(", ")));
    ctx.out.info(format!("  Signed by:  {}", own.subject()));
    ctx.out.detail(format!(
        "{} bytes in, {} bytes out",
        plaintext.len(),
        sealed.len()
    ));
    Ok(())
}
