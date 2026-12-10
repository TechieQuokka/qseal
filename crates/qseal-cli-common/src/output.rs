//! Output modes: quiet, normal, verbose and JSON.

use serde::Serialize;

/// How much to print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verbosity {
    /// Errors only.
    Quiet,
    /// Regular messages.
    Normal,
    /// Regular and diagnostic messages.
    Verbose,
}

impl Verbosity {
    /// Resolve from `--quiet` / `--verbose` flags.
    pub const fn from_flags(quiet: bool, verbose: bool) -> Self {
        if quiet {
            Self::Quiet
        } else if verbose {
            Self::Verbose
        } else {
            Self::Normal
        }
    }
}

/// Printer honoring the selected verbosity.
#[derive(Clone, Copy, Debug)]
pub struct Output {
    verbosity: Verbosity,
}

impl Output {
    /// Create a printer.
    pub const fn new(verbosity: Verbosity) -> Self {
        Self { verbosity }
    }

    /// Regular message (stdout), suppressed by `--quiet`.
    pub fn info(&self, msg: impl AsRef<str>) {
        if self.verbosity != Verbosity::Quiet {
            println!("{}", msg.as_ref());
        }
    }

    /// Diagnostic message (stderr), shown only with `--verbose`.
    pub fn detail(&self, msg: impl AsRef<str>) {
        if self.verbosity == Verbosity::Verbose {
            eprintln!("  {}", msg.as_ref());
        }
    }

    /// Warning (stderr), suppressed by `--quiet`.
    pub fn warn(&self, msg: impl AsRef<str>) {
        if self.verbosity != Verbosity::Quiet {
            eprintln!("warning: {}", msg.as_ref());
        }
    }

    /// Primary result output (stdout); always printed.
    pub fn result(&self, msg: impl AsRef<str>) {
        println!("{}", msg.as_ref());
    }

    /// Pretty JSON (stdout); always printed.
    pub fn json<T: Serialize>(&self, value: &T) -> anyhow::Result<()> {
        println!("{}", serde_json::to_string_pretty(value)?);
        Ok(())
    }
}

/// Format Unix seconds as `YYYY-MM-DD` (UTC).
pub fn format_date(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::format_date;

    #[test]
    fn dates() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(951_782_400), "2000-02-29");
        assert_eq!(format_date(1_796_947_200), "2026-12-11");
    }
}
