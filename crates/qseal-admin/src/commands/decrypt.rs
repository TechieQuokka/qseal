//! `qseal-admin decrypt`

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use qseal_cli_common::files;
use qseal_core::envelope::Envelope;
use qseal_core::identity::{PublicKey, SecretKey};
use qseal_core::{Error, now};

use super::Ctx;

/// Verify the sender and decrypt a file addressed to the organization.
pub fn run(ctx: &Ctx, file: &Path, out: Option<PathBuf>, force: bool) -> Result<()> {
    let t = now();
    let data = files::read(file)?;
    let envelope = Envelope::parse(&data)?;
    let sender_id = envelope.sender_id().clone();

    // Resolve the sender: a registered customer, or the organization itself.
    let current = ctx.ks.load_current()?;
    let (sender_name, sender_key): (String, PublicKey) =
        if let Some(cert) = ctx.customer_by_key_id(&sender_id)? {
            cert.ensure_active(t, &ctx.ks.revoked_entries()?)?;
            (cert.subject().to_owned(), cert.tbs().public_key.clone())
        } else if current.public_key().key_id() == sender_id {
            ("organization".into(), current.public_key())
        } else if let Some(sk) = ctx.ks.load_archived(&sender_id)? {
            ("organization (archived key)".into(), sk.public_key())
        } else {
            return Err(Error::UntrustedSender(format!("unknown key {sender_id}")).into());
        };

    let verified = envelope.verify(&sender_key)?;

    // Pick the organization key (current or archived) the file was addressed to.
    let mut candidates: Vec<SecretKey> = vec![current];
    for id in ctx.ks.archived_ids()? {
        if let Some(sk) = ctx.ks.load_archived(&id)? {
            candidates.push(sk);
        }
    }
    let Some(me) = candidates
        .iter()
        .find(|sk| verified.is_recipient(&sk.public_key().key_id()))
    else {
        bail!(Error::NotARecipient);
    };

    let plaintext = verified.decrypt(me)?;
    let out = out.unwrap_or_else(|| files::decrypted_name(file));
    files::write(&out, &plaintext, force)?;

    ctx.out
        .info(format!("Decrypted {} -> {}", file.display(), out.display()));
    ctx.out
        .info(format!("  Signed by: {sender_name} ({sender_id})"));
    Ok(())
}
