//! Confirmation prompts for destructive operations.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Result, bail};

/// Ask a yes/no question. Returns `true` immediately when `assume_yes` is set.
///
/// Fails when stdin is not a terminal, so scripts must pass `--yes`.
pub fn confirm(question: &str, assume_yes: bool) -> Result<bool> {
    if assume_yes {
        return Ok(true);
    }
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        bail!("confirmation required; re-run with --yes");
    }
    eprint!("{question} [y/N]: ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    stdin.lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
}
