//! CLI surface tests for `qseal`.

use std::path::{Path, PathBuf};
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_qseal"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(args: &[&str]) -> String {
    let o = run(args);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn parent_help_groups_commands() {
    let help = stdout(&["--help"]);
    for heading in ["Key Management:", "Data Protection:", "Options:"] {
        assert!(help.contains(heading), "missing {heading}");
    }
    for cmd in [
        "keygen", "request", "import", "whoami", "encrypt", "decrypt",
    ] {
        assert!(help.contains(&format!("  {cmd} ")), "missing {cmd}");
    }
    assert!(
        !help.contains("Example"),
        "parent help must not contain examples"
    );
}

#[test]
fn subcommand_help_has_examples() {
    let help = stdout(&["encrypt", "--help"]);
    assert!(help.contains("Usage: qseal encrypt [OPTIONS] --to <RECIPIENT> <FILE>"));
    assert!(help.contains("Can be repeated for multiple recipients"));
    assert!(help.contains("Examples:"));
}

#[test]
fn guide_is_printed() {
    let guide = stdout(&["--guide"]);
    assert!(guide.starts_with("qseal - Getting Started Guide"));
    assert!(guide.contains("STEP 6."));
}

#[test]
fn version_is_1_0_0() {
    assert_eq!(stdout(&["--version"]).trim(), "qseal 1.0.0");
}

#[test]
fn verbose_and_quiet_conflict() {
    let o = run(&["-v", "-q", "whoami"]);
    assert!(!o.status.success());
}

#[test]
fn keygen_creates_private_files_and_refuses_overwrite() {
    let dir = tmp("keygen");
    let ks = dir.to_str().unwrap();
    stdout(&["-k", ks, "keygen"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| std::fs::metadata(dir.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("identity/secret.key"), 0o600);
        assert_eq!(mode("identity"), 0o700);
    }

    let again = run(&["-k", ks, "keygen"]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("--force"));
    stdout(&["-k", ks, "keygen", "--force"]);
}

#[test]
fn commands_without_keys_explain_next_step() {
    let dir = tmp("nokeys");
    let o = run(&["-k", dir.to_str().unwrap(), "whoami"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("qseal keygen"));
}

#[test]
fn reserved_and_invalid_names_are_rejected() {
    let dir = tmp("names");
    let ks = dir.to_str().unwrap();
    stdout(&["-k", ks, "keygen"]);
    for bad in ["org", "Alice", "../x"] {
        let o = run(&[
            "-k",
            ks,
            "request",
            "--name",
            bad,
            "-o",
            dir.join("x.req").to_str().unwrap(),
        ]);
        assert!(!o.status.success(), "{bad} accepted");
    }
}
