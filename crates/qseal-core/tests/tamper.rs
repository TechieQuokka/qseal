//! Tampering, truncation and impersonation detection.

use qseal_core::crypto::sign::ML_DSA_SIG_LEN;
use qseal_core::envelope::{Envelope, seal_with_chunk_size};
use qseal_core::identity::SecretKey;
use qseal_core::now;

struct Fixture {
    sender: SecretKey,
    recipient: SecretKey,
    sealed: Vec<u8>,
}

fn fixture() -> Fixture {
    let sender = SecretKey::generate(now());
    let recipient = SecretKey::generate(now());
    let msg = vec![7u8; 1000];
    let sealed = seal_with_chunk_size(&msg, &sender, &[&recipient.public_key()], 128).unwrap();
    Fixture {
        sender,
        recipient,
        sealed,
    }
}

fn opens(f: &Fixture, bytes: &[u8]) -> bool {
    Envelope::parse(bytes)
        .and_then(|e| e.verify(&f.sender.public_key()))
        .and_then(|v| v.decrypt(&f.recipient))
        .is_ok()
}

#[test]
fn untouched_file_opens() {
    let f = fixture();
    assert!(opens(&f, &f.sealed));
}

#[test]
fn every_region_is_protected() {
    let f = fixture();
    let len = f.sealed.len();
    // frame, header, payload start/middle/end, signature
    for pos in [
        0,
        7,
        12,
        40,
        2000,
        len / 2,
        len - ML_DSA_SIG_LEN - 1,
        len - 1,
    ] {
        let mut bad = f.sealed.clone();
        bad[pos] ^= 0x01;
        assert!(!opens(&f, &bad), "flip at {pos} was not detected");
    }
}

#[test]
fn truncation_is_detected() {
    let f = fixture();
    for cut in [1, 100, ML_DSA_SIG_LEN, ML_DSA_SIG_LEN + 144] {
        assert!(!opens(&f, &f.sealed[..f.sealed.len() - cut]), "cut {cut}");
    }
    assert!(!opens(&f, &f.sealed[..10]));
}

#[test]
fn wrong_sender_key_is_rejected() {
    let f = fixture();
    let mallory = SecretKey::generate(now());
    assert!(
        Envelope::parse(&f.sealed)
            .unwrap()
            .verify(&mallory.public_key())
            .is_err()
    );
}

#[test]
fn resigning_by_another_sender_is_rejected() {
    // Mallory replaces the signature with her own: sender_id still names the real sender.
    let f = fixture();
    let mallory = SecretKey::generate(now());
    let body = &f.sealed[..f.sealed.len() - ML_DSA_SIG_LEN];
    let digest = qseal_core::crypto::sha256(body);
    let sig = mallory
        .signing_key()
        .sign(&digest, qseal_core::crypto::sign::CTX_ENVELOPE)
        .unwrap();
    let mut forged = body.to_vec();
    forged.extend_from_slice(&sig);
    assert!(
        Envelope::parse(&forged)
            .unwrap()
            .verify(&mallory.public_key())
            .is_err()
    );
    assert!(!opens(&f, &forged));
}
