//! Shared CLI utilities for `qseal` and `qseal-admin`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod files;
pub mod guide;
pub mod help;
pub mod output;
pub mod prompt;

use std::process::ExitCode;

/// Run a CLI entry point and map errors to a message and exit code 1.
pub fn run(main: impl FnOnce() -> anyhow::Result<()>) -> ExitCode {
    match main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
