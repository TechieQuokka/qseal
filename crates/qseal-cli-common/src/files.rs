//! Input/output file helpers.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Read a whole input file.
pub fn read(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("cannot read '{}'", path.display()))
}

/// Write an output file, refusing to overwrite unless `force` is set.
pub fn write(path: &Path, data: &[u8], force: bool) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "'{}' already exists; use --force to overwrite",
                path.display()
            )
        }
        Err(e) => return Err(e).with_context(|| format!("cannot write '{}'", path.display())),
    };
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("cannot write '{}'", path.display()))
}

/// Default output for encryption: `<FILE>.qseal`.
pub fn encrypted_name(input: &Path) -> PathBuf {
    let mut s = input.as_os_str().to_owned();
    s.push(".qseal");
    PathBuf::from(s)
}

/// Default output for decryption: strip `.qseal`, or append `.decrypted`.
pub fn decrypted_name(input: &Path) -> PathBuf {
    match input.extension() {
        Some(ext) if ext == "qseal" => input.with_extension(""),
        _ => {
            let mut s = input.as_os_str().to_owned();
            s.push(".decrypted");
            PathBuf::from(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            encrypted_name(Path::new("a/report.pdf")),
            Path::new("a/report.pdf.qseal")
        );
        assert_eq!(
            decrypted_name(Path::new("report.pdf.qseal")),
            Path::new("report.pdf")
        );
        assert_eq!(
            decrypted_name(Path::new("blob")),
            Path::new("blob.decrypted")
        );
    }
}
