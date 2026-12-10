//! `qseal-admin encrypt`

use std::path::{Path, PathBuf};

use anyhow::Result;
use qseal_cli_common::files;
use qseal_core::envelope::seal;
use qseal_core::now;
use qseal_core::pki::Certificate;

use super::Ctx;

/// Encrypt a file for registered customers, signed by the organization.
pub fn run(ctx: &Ctx, file: &Path, to: &[String], out: Option<PathBuf>, force: bool) -> Result<()> {
    let t = now();
    let org = ctx.ks.load_current()?;
    let certs = to
        .iter()
        .map(|name| ctx.active_customer(name, t))
        .collect::<Result<Vec<_>>>()?;
    let keys: Vec<_> = certs.iter().map(|c| &c.tbs().public_key).collect();

    let plaintext = files::read(file)?;
    let sealed = seal(&plaintext, &org, &keys)?;
    let out = out.unwrap_or_else(|| files::encrypted_name(file));
    files::write(&out, &sealed, force)?;

    let names: Vec<&str> = certs.iter().map(Certificate::subject).collect();
    ctx.out
        .info(format!("Encrypted {} -> {}", file.display(), out.display()));
    ctx.out.info(format!("  Recipients: {}", names.join(", ")));
    ctx.out.detail(format!(
        "{} bytes in, {} bytes out",
        plaintext.len(),
        sealed.len()
    ));
    Ok(())
}
