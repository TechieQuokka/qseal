//! Command implementations.

pub mod decrypt;
pub mod encrypt;
pub mod import;
pub mod keygen;
pub mod request;
pub mod whoami;

use qseal_cli_common::output::Output;
use qseal_core::keystore::CustomerKeystore;

/// Shared command context.
pub struct Ctx {
    /// Printer.
    pub out: Output,
    /// Customer keystore.
    pub ks: CustomerKeystore,
}
