//! `qseal decrypt`

use std::path::{Path, PathBuf};

use anyhow::Result;
use qseal_cli_common::files;
use qseal_core::envelope::Envelope;
use qseal_core::identity::PublicKey;
use qseal_core::{Error, now};

use super::Ctx;

/// Verify the sender against the trusted bundle, then decrypt.
pub fn run(ctx: &Ctx, file: &Path, out: Option<PathBuf>, force: bool) -> Result<()> {
    let t = now();
    let secret = ctx.ks.load_secret()?;
    let bundle = ctx.ks.require_bundle()?;
    let tbs = bundle.tbs();

    let data = files::read(file)?;
    let envelope = Envelope::parse(&data)?;
    let sender_id = envelope.sender_id().clone();

    let (sender_name, sender_key): (String, PublicKey) = if sender_id == bundle.org_key_id() {
        (
            format!("{} (organization)", tbs.org_name),
            tbs.org_key.clone(),
        )
    } else if let Some(cert) = bundle.find_by_key_id(&sender_id) {
        cert.ensure_active(t, &tbs.revoked)?;
        (cert.subject().to_owned(), cert.tbs().public_key.clone())
    } else if tbs.archived_ids.contains(&sender_id)
        && let Some(key) = ctx.ks.load_archived_org_key(&sender_id)?
    {
        (
            format!("{} (organization, archived key)", tbs.org_name),
            key,
        )
    } else if sender_id == secret.public_key().key_id() {
        ("you".to_owned(), secret.public_key())
    } else {
        return Err(Error::UntrustedSender(format!(
            "{sender_id} is not in your org.pub; import the latest one"
        ))
        .into());
    };

    let plaintext = envelope.verify(&sender_key)?.decrypt(&secret)?;
    let out = out.unwrap_or_else(|| files::decrypted_name(file));
    files::write(&out, &plaintext, force)?;

    ctx.out
        .info(format!("Decrypted {} -> {}", file.display(), out.display()));
    ctx.out
        .info(format!("  Signed by: {sender_name} ({sender_id})"));
    Ok(())
}
