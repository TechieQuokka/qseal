//! `qseal request`

use std::path::PathBuf;

use anyhow::Result;
use qseal_cli_common::files;
use qseal_core::now;
use qseal_core::pki::Request;

use super::Ctx;

/// Create a signed registration request.
pub fn run(ctx: &Ctx, name: &str, email: Option<String>, out: Option<PathBuf>) -> Result<()> {
    let secret = ctx.ks.load_secret()?;
    let req = Request::create(&secret, name, email, now())?;

    let mut cfg = ctx.ks.load_config()?;
    cfg.name = Some(name.to_owned());
    ctx.ks.save_config(&cfg)?;

    let out = out.unwrap_or_else(|| PathBuf::from(format!("{name}.req")));
    files::write(&out, req.to_pem()?.as_bytes(), true)?;

    ctx.out
        .info(format!("Created registration request for '{name}'"));
    ctx.out
        .info(format!("  Key ID: {}", secret.public_key().key_id()));
    ctx.out
        .info(format!("Send {} to your administrator.", out.display()));
    Ok(())
}
