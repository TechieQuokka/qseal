//! Certificate issuance, verification, revocation and bundle handling.

use qseal_core::identity::SecretKey;
use qseal_core::pki::{
    Bundle, BundleTbs, CertStatus, Certificate, DAY, Request, RevocationReason, RevokedEntry,
};
use qseal_core::{Error, now};

fn bundle(
    org: &SecretKey,
    prev: Option<&SecretKey>,
    seq: u64,
    certs: &[&Certificate],
    revoked: Vec<RevokedEntry>,
) -> Bundle {
    Bundle::create(
        org,
        prev,
        BundleTbs {
            org_name: "Acme".into(),
            sequence: seq,
            issued_at: now(),
            org_key: org.public_key(),
            archived_ids: prev
                .map(|p| vec![p.public_key().key_id()])
                .unwrap_or_default(),
            certificates: certs.iter().map(|c| c.signed().clone()).collect(),
            revoked,
        },
    )
    .unwrap()
}

#[test]
fn request_round_trip_and_tamper() {
    let alice = SecretKey::generate(now());
    let req = Request::create(&alice, "alice", Some("a@example.com".into()), now()).unwrap();
    let pem = req.to_pem().unwrap();
    assert!(pem.starts_with("-----BEGIN QSEAL REQUEST-----"));
    let parsed = Request::from_bytes(pem.as_bytes()).unwrap();
    assert_eq!(parsed.tbs().name, "alice");

    // A request cannot claim a reserved or invalid name.
    assert!(matches!(
        Request::create(&alice, "org", None, now()),
        Err(Error::InvalidName(_))
    ));
}

#[test]
fn issue_verify_and_status() {
    let org = SecretKey::generate(now());
    let alice = SecretKey::generate(now());
    let req = Request::create(&alice, "alice", None, now()).unwrap();
    let t = now();
    let cert = Certificate::issue(&org, req.tbs(), t, 30).unwrap();

    let parsed = Certificate::from_bytes(cert.to_pem().unwrap().as_bytes()).unwrap();
    parsed.verify(&org.public_key()).unwrap();
    assert_eq!(parsed.subject_key_id(), alice.public_key().key_id());

    assert_eq!(cert.status(t, &[]), CertStatus::Active);
    assert_eq!(cert.status(t + 31 * DAY, &[]), CertStatus::Expired);
    let crl = vec![RevokedEntry {
        serial: cert.tbs().serial.clone(),
        revoked_at: t,
        reason: RevocationReason::Compromised,
    }];
    assert_eq!(cert.status(t, &crl), CertStatus::Revoked);

    // A different issuer cannot vouch for the certificate.
    assert!(
        cert.verify(&SecretKey::generate(now()).public_key())
            .is_err()
    );
}

#[test]
fn bundle_round_trip_and_lookup() {
    let org = SecretKey::generate(now());
    let alice = SecretKey::generate(now());
    let req = Request::create(&alice, "alice", None, now()).unwrap();
    let cert = Certificate::issue(&org, req.tbs(), now(), 30).unwrap();

    let b = bundle(&org, None, 1, &[&cert], vec![]);
    let parsed = Bundle::from_bytes(b.to_pem().unwrap().as_bytes()).unwrap();
    assert_eq!(parsed.tbs().sequence, 1);
    assert!(parsed.find_by_name("alice").is_some());
    assert!(
        parsed
            .find_by_key_id(&alice.public_key().key_id())
            .is_some()
    );
    assert!(parsed.verify_rotation(&org.public_key()).is_err());
}

#[test]
fn bundle_with_foreign_certificate_is_rejected() {
    let org = SecretKey::generate(now());
    let rogue = SecretKey::generate(now());
    let alice = SecretKey::generate(now());
    let req = Request::create(&alice, "alice", None, now()).unwrap();
    let foreign = Certificate::issue(&rogue, req.tbs(), now(), 30).unwrap();

    let tbs = BundleTbs {
        org_name: "Acme".into(),
        sequence: 1,
        issued_at: now(),
        org_key: org.public_key(),
        archived_ids: vec![],
        certificates: vec![foreign.signed().clone()],
        revoked: vec![],
    };
    assert!(Bundle::create(&org, None, tbs).is_err());
}

#[test]
fn rotation_is_endorsed_by_previous_key() {
    let old = SecretKey::generate(now());
    let new = SecretKey::generate(now());
    let b = bundle(&new, Some(&old), 2, &[], vec![]);
    b.verify_rotation(&old.public_key()).unwrap();
    assert!(
        b.verify_rotation(&SecretKey::generate(now()).public_key())
            .is_err()
    );
}

#[test]
fn tampered_bundle_is_rejected() {
    let org = SecretKey::generate(now());
    let b = bundle(&org, None, 1, &[], vec![]);
    let mut bytes = b.to_bytes().unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    assert!(Bundle::from_bytes(&bytes).is_err());
}

#[test]
fn reissue_keeps_subject_and_validity() {
    let old = SecretKey::generate(now());
    let new = SecretKey::generate(now());
    let alice = SecretKey::generate(now());
    let req = Request::create(&alice, "alice", None, now()).unwrap();
    let cert = Certificate::issue(&old, req.tbs(), now(), 10).unwrap();
    let re = cert.reissue(&new).unwrap();
    re.verify(&new.public_key()).unwrap();
    assert_eq!(re.subject(), "alice");
    assert_eq!(re.tbs().not_after, cert.tbs().not_after);
    assert_ne!(re.tbs().serial, cert.tbs().serial);
}
