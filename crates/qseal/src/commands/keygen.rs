//! `qseal keygen`

use anyhow::Result;
use qseal_core::identity::SecretKey;
use qseal_core::now;

use super::Ctx;

/// Generate and store a new key pair.
pub fn run(ctx: &Ctx, force: bool) -> Result<()> {
    let replacing = ctx.ks.has_identity();
    let secret = SecretKey::generate(now());
    ctx.ks.save_identity(&secret, force)?;

    ctx.out
        .info("Generated key pair (X25519 + ML-KEM-768, ML-DSA-65)");
    ctx.out
        .info(format!("  Key ID:   {}", secret.public_key().key_id()));
    ctx.out
        .info(format!("  Keystore: {}", ctx.ks.root().display()));
    if replacing {
        ctx.out
            .warn("your previous key and certificate were replaced; register again");
    }
    ctx.out.info("Next: run 'qseal request --name <NAME>'.");
    Ok(())
}
