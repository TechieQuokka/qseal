//! CLI surface tests for `qseal-admin`.

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_qseal-admin"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(args: &[&str]) -> String {
    let o = run(args);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

#[test]
fn parent_help_groups_commands() {
    let help = stdout(&["--help"]);
    for heading in [
        "Organization:",
        "Customer Management:",
        "Data Protection:",
        "Options:",
    ] {
        assert!(help.contains(heading), "missing {heading}");
    }
    for cmd in [
        "init", "export", "rotate", "register", "revoke", "list", "encrypt", "decrypt",
    ] {
        assert!(help.contains(&format!("  {cmd} ")), "missing {cmd}");
    }
    assert!(help.contains("--guide"));
    assert!(
        !help.contains("Example"),
        "parent help must not contain examples"
    );
}

#[test]
fn subcommand_help_has_examples() {
    let help = stdout(&["revoke", "--help"]);
    assert!(help.contains("Usage: qseal-admin revoke"));
    assert!(help.contains("compromised, retired, other"));
    assert!(help.contains("Example:"));
}

#[test]
fn guide_is_printed() {
    let guide = stdout(&["--guide"]);
    assert!(guide.starts_with("qseal-admin - Administrator Guide"));
    assert!(guide.contains("STEP 6."));
}

#[test]
fn version_is_1_0_0() {
    assert_eq!(stdout(&["--version"]).trim(), "qseal-admin 1.0.0");
}

#[test]
fn missing_command_exits_with_usage() {
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn uninitialized_keystore_reports_next_step() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("admin-uninit");
    let _ = std::fs::remove_dir_all(&dir);
    let o = run(&["-k", dir.to_str().unwrap(), "list"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("qseal-admin init"));
}
