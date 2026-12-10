//! End-to-end tests driving both binaries.
//!
//! Requires the `qseal` binary next to `qseal-admin`; `cargo test --workspace`
//! builds both.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct World {
    dir: PathBuf,
    admin_bin: PathBuf,
    qseal_bin: PathBuf,
}

impl World {
    fn new(name: &str) -> Self {
        let admin_bin = PathBuf::from(env!("CARGO_BIN_EXE_qseal-admin"));
        let qseal_bin = admin_bin.with_file_name(format!("qseal{}", std::env::consts::EXE_SUFFIX));
        assert!(
            qseal_bin.exists(),
            "qseal binary not found at {}; run `cargo test --workspace`",
            qseal_bin.display()
        );
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("e2e-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self {
            dir,
            admin_bin,
            qseal_bin,
        }
    }

    fn run(&self, bin: &Path, keystore: &str, args: &[&str]) -> Output {
        Command::new(bin)
            .current_dir(&self.dir)
            .arg("-k")
            .arg(self.dir.join(keystore))
            .args(args)
            .output()
            .unwrap()
    }

    fn admin(&self, args: &[&str]) -> Output {
        self.run(&self.admin_bin, "admin", args)
    }

    fn customer(&self, who: &str, args: &[&str]) -> Output {
        self.run(&self.qseal_bin, who, args)
    }

    fn write(&self, name: &str, data: &[u8]) {
        fs::write(self.dir.join(name), data).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.dir.join(name)).unwrap()
    }

    /// init org, register the given customers, export and import everywhere.
    fn setup(name: &str, customers: &[&str]) -> Self {
        let w = Self::new(name);
        ok(&w.admin(&["init", "--org", "Acme Corp"]));
        for c in customers {
            ok(&w.customer(c, &["keygen"]));
            ok(&w.customer(c, &["request", "--name", c]));
            ok(&w.admin(&["register", &format!("{c}.req")]));
        }
        ok(&w.admin(&["export"]));
        for c in customers {
            ok(&w.customer(c, &["import", "org.pub", &format!("{c}.cert")]));
        }
        w
    }
}

#[track_caller]
fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[track_caller]
fn fails(o: &Output, needle: &str) {
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "command unexpectedly succeeded");
    assert!(
        stderr.contains(needle),
        "expected '{needle}' in stderr, got: {stderr}"
    );
}

#[test]
fn customer_to_org_and_back() {
    let w = World::setup("to-org", &["alice"]);
    w.write("report.txt", b"quarterly numbers");

    ok(&w.customer("alice", &["encrypt", "--to", "org", "report.txt"]));
    let out = ok(&w.admin(&["decrypt", "report.txt.qseal", "-o", "admin.txt"]));
    assert!(out.contains("Signed by: alice"));
    assert_eq!(w.read("admin.txt"), b"quarterly numbers");

    w.write("reply.txt", b"thanks");
    ok(&w.admin(&["encrypt", "--to", "alice", "reply.txt"]));
    ok(&w.customer("alice", &["decrypt", "reply.txt.qseal", "-o", "alice.txt"]));
    assert_eq!(w.read("alice.txt"), b"thanks");
}

#[test]
fn customer_to_customer_and_admin_cannot_read() {
    let w = World::setup("c2c", &["alice", "bob"]);
    w.write("note.txt", b"between us");

    ok(&w.customer("alice", &["encrypt", "--to", "bob", "note.txt"]));
    ok(&w.customer("bob", &["decrypt", "note.txt.qseal", "-o", "bob.txt"]));
    assert_eq!(w.read("bob.txt"), b"between us");

    fails(
        &w.admin(&["decrypt", "note.txt.qseal", "-o", "x.txt"]),
        "not addressed to your key",
    );
}

#[test]
fn multiple_recipients() {
    let w = World::setup("multi", &["alice", "bob"]);
    w.write("m.txt", b"all hands");
    ok(&w.customer("alice", &["encrypt", "--to", "org", "--to", "bob", "m.txt"]));
    ok(&w.customer("bob", &["decrypt", "m.txt.qseal", "-o", "b.txt"]));
    ok(&w.admin(&["decrypt", "m.txt.qseal", "-o", "a.txt"]));
    assert_eq!(w.read("b.txt"), b"all hands");
    assert_eq!(w.read("a.txt"), b"all hands");
}

#[test]
fn tampered_file_is_rejected() {
    let w = World::setup("tamper", &["alice"]);
    w.write("r.txt", b"payload");
    ok(&w.customer("alice", &["encrypt", "--to", "org", "r.txt"]));
    let mut data = w.read("r.txt.qseal");
    let mid = data.len() / 2;
    data[mid] ^= 1;
    w.write("r.txt.qseal", &data);
    fails(
        &w.admin(&["decrypt", "r.txt.qseal", "-o", "x"]),
        "signature verification failed",
    );
    assert!(!w.dir.join("x").exists());
}

#[test]
fn revoked_customer_is_rejected_everywhere() {
    let w = World::setup("revoke", &["alice", "bob"]);
    w.write("a.txt", b"before revocation");
    ok(&w.customer("alice", &["encrypt", "--to", "bob", "a.txt"]));

    ok(&w.admin(&["revoke", "alice", "--reason", "compromised", "--yes"]));
    fails(&w.admin(&["encrypt", "--to", "alice", "a.txt"]), "revoked");
    ok(&w.admin(&["export"]));
    ok(&w.customer("bob", &["import", "org.pub"]));

    // bob no longer trusts alice: she is gone from the bundle
    fails(
        &w.customer("bob", &["decrypt", "a.txt.qseal", "-o", "x"]),
        "untrusted sender",
    );
    fails(
        &w.customer("bob", &["encrypt", "--to", "alice", "a.txt", "-f"]),
        "unknown recipient",
    );

    let list = ok(&w.admin(&["list", "--all"]));
    assert!(list.contains("revoked"));
    let active = ok(&w.admin(&["list"]));
    assert!(!active.contains("alice"));
}

#[test]
fn rotation_keeps_old_files_readable() {
    let w = World::setup("rotate", &["alice"]);
    w.write("old.txt", b"before rotation");
    ok(&w.customer("alice", &["encrypt", "--to", "org", "old.txt"]));
    w.write("org-old.txt", b"from org before rotation");
    ok(&w.admin(&["encrypt", "--to", "alice", "org-old.txt"]));

    ok(&w.admin(&["rotate", "--yes"]));
    ok(&w.admin(&["export"]));
    let imported = ok(&w.customer("alice", &["import", "org.pub"]));
    assert!(imported.contains("rotated"));

    // archived org key still decrypts files sent before the rotation
    ok(&w.admin(&["decrypt", "old.txt.qseal", "-o", "old.out"]));
    assert_eq!(w.read("old.out"), b"before rotation");
    // customer still verifies files signed with the archived org key
    ok(&w.customer(
        "alice",
        &["decrypt", "org-old.txt.qseal", "-o", "org-old.out"],
    ));

    // new exchange works with the re-issued certificate
    w.write("new.txt", b"after rotation");
    ok(&w.customer("alice", &["encrypt", "--to", "org", "new.txt"]));
    ok(&w.admin(&["decrypt", "new.txt.qseal", "-o", "new.out"]));
    assert_eq!(w.read("new.out"), b"after rotation");
}

#[test]
fn rollback_and_foreign_bundles_are_rejected() {
    let w = World::setup("rollback", &["alice"]);
    fs::copy(w.dir.join("org.pub"), w.dir.join("org-v1.pub")).unwrap();

    ok(&w.admin(&["revoke", "alice", "--yes"]));
    ok(&w.admin(&["export"]));
    ok(&w.customer("alice", &["import", "org.pub"]));
    fails(
        &w.customer("alice", &["import", "org-v1.pub"]),
        "older than the stored",
    );

    // a different organization cannot silently replace the trusted one
    let other = World::new("rollback-other");
    ok(&other.admin(&["init", "--org", "Evil Corp"]));
    ok(&other.admin(&["export", "-o", "evil.pub"]));
    fs::copy(other.dir.join("evil.pub"), w.dir.join("evil.pub")).unwrap();
    fails(
        &w.customer("alice", &["import", "evil.pub"]),
        "not endorsed",
    );
}

#[test]
fn registration_rules() {
    let w = World::setup("register", &["alice"]);
    fails(&w.admin(&["register", "alice.req"]), "already registered");

    // a certificate for someone else's key cannot be imported
    ok(&w.customer("mallory", &["keygen"]));
    ok(&w.customer("mallory", &["import", "org.pub"]));
    fails(
        &w.customer("mallory", &["import", "alice.cert"]),
        "does not belong to your key",
    );

    // unregistered customers cannot send
    w.write("x.txt", b"x");
    fails(
        &w.customer("mallory", &["encrypt", "--to", "org", "x.txt"]),
        "no certificate",
    );
}

#[test]
fn output_is_not_overwritten_without_force() {
    let w = World::setup("force", &["alice"]);
    w.write("f.txt", b"one");
    ok(&w.customer("alice", &["encrypt", "--to", "org", "f.txt"]));
    fails(
        &w.customer("alice", &["encrypt", "--to", "org", "f.txt"]),
        "already exists",
    );
    ok(&w.customer("alice", &["encrypt", "--to", "org", "f.txt", "--force"]));
}

#[test]
fn json_outputs_parse() {
    let w = World::setup("json", &["alice"]);
    let list: serde_json::Value = serde_json::from_str(&ok(&w.admin(&["list", "--json"]))).unwrap();
    assert_eq!(list[0]["name"], "alice");
    assert_eq!(list[0]["status"], "active");
    let me: serde_json::Value =
        serde_json::from_str(&ok(&w.customer("alice", &["whoami", "--json"]))).unwrap();
    assert_eq!(me["certificate"]["status"], "active");
    assert_eq!(me["organization"]["name"], "Acme Corp");
}
