//! Envelope encrypt/decrypt round trips.

use qseal_core::envelope::{Envelope, seal, seal_with_chunk_size};
use qseal_core::identity::SecretKey;
use qseal_core::{Error, now};

#[test]
fn single_recipient_round_trip() {
    let alice = SecretKey::generate(now());
    let bob = SecretKey::generate(now());
    let msg = b"post-quantum hello";

    let sealed = seal(msg, &alice, &[&bob.public_key()]).unwrap();
    let opened = Envelope::parse(&sealed)
        .unwrap()
        .verify(&alice.public_key())
        .unwrap()
        .decrypt(&bob)
        .unwrap();
    assert_eq!(opened.as_slice(), msg);
}

#[test]
fn multiple_recipients_each_decrypt() {
    let sender = SecretKey::generate(now());
    let r1 = SecretKey::generate(now());
    let r2 = SecretKey::generate(now());
    let msg = vec![42u8; 200_000];

    let sealed = seal(&msg, &sender, &[&r1.public_key(), &r2.public_key()]).unwrap();
    for r in [&r1, &r2] {
        let out = Envelope::parse(&sealed)
            .unwrap()
            .verify(&sender.public_key())
            .unwrap()
            .decrypt(r)
            .unwrap();
        assert_eq!(*out, msg);
    }
}

#[test]
fn duplicate_recipients_are_collapsed() {
    let sender = SecretKey::generate(now());
    let r = SecretKey::generate(now()).public_key();
    let sealed = seal(b"x", &sender, &[&r, &r]).unwrap();
    let env = Envelope::parse(&sealed).unwrap();
    assert_eq!(env.header().recipients.len(), 1);
}

#[test]
fn empty_and_chunk_boundary_payloads() {
    let sender = SecretKey::generate(now());
    let r = SecretKey::generate(now());
    for len in [0usize, 1, 63, 64, 65, 128, 1000] {
        let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let sealed = seal_with_chunk_size(&msg, &sender, &[&r.public_key()], 64).unwrap();
        let out = Envelope::parse(&sealed)
            .unwrap()
            .verify(&sender.public_key())
            .unwrap()
            .decrypt(&r)
            .unwrap();
        assert_eq!(*out, msg, "len {len}");
    }
}

#[test]
fn non_recipient_cannot_decrypt() {
    let sender = SecretKey::generate(now());
    let r = SecretKey::generate(now());
    let eve = SecretKey::generate(now());
    let sealed = seal(b"secret", &sender, &[&r.public_key()]).unwrap();
    let res = Envelope::parse(&sealed)
        .unwrap()
        .verify(&sender.public_key())
        .unwrap()
        .decrypt(&eve);
    assert!(matches!(res, Err(Error::NotARecipient)));
}

#[test]
fn requires_at_least_one_recipient() {
    let sender = SecretKey::generate(now());
    assert!(seal(b"x", &sender, &[]).is_err());
}
