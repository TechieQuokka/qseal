# Security

> qseal is a learning project. It has not been audited. Do not rely on it for
> protecting real sensitive data without an independent review.

## 1. Threat Model

### Assets

- Confidentiality and integrity of exchanged files
- Customer and organization private keys
- Integrity of the trust chain (`org.pub`, certificates)

### Adversaries

| Adversary                        | Capability                                                 |
|----------------------------------|------------------------------------------------------------|
| Passive network observer         | Records all `.qseal` files, now and in the future          |
| Future quantum adversary         | Runs Shor's and Grover's algorithms on recorded traffic    |
| Active attacker                  | Modifies, truncates, replays or substitutes files and keys |
| Malicious registered customer    | Holds a valid certificate                                  |
| Compromised administrator        | Holds organization private keys                            |

## 2. Security Goals

| Goal                                  | Mechanism                                            |
|---------------------------------------|------------------------------------------------------|
| Post-quantum confidentiality          | ML-KEM-768 + ChaCha20-Poly1305 (256-bit key)         |
| Hedge against ML-KEM weaknesses       | Hybrid with X25519                                   |
| Post-quantum authenticity             | ML-DSA-65 signatures on all objects                  |
| Tamper and truncation detection       | AEAD per chunk, STREAM last-chunk flag, signature    |
| Key substitution resistance           | Recipient keys verified against org signature        |
| Rollback resistance for trust data    | Monotonic `sequence` in `org.pub`                    |
| Cross-protocol signature reuse        | Distinct ML-DSA context strings per object type      |
| Secret hygiene in memory              | `zeroize` on all secret material                     |

## 3. What the Administrator Can and Cannot Do

| Can                                                   | Cannot                                       |
|-------------------------------------------------------|----------------------------------------------|
| Issue certificates (including for keys it generated)  | Read files between customers                 |
| Revoke customers                                      | Recover customer private keys                |
| Decrypt files addressed to the organization           | Decrypt files not addressed to `org`         |

A compromised administrator could certify a fake customer identity. Customers should
verify fingerprints out-of-band for high-value exchanges.

## 4. Known Limitations (v1)

| Limitation                       | Impact                                                                 | Mitigation / Plan                          |
|----------------------------------|------------------------------------------------------------------------|--------------------------------------------|
| Offline revocation               | Revocation takes effect only after customers re-import `org.pub`       | Distribute `org.pub` promptly; future HTTP fetch |
| Offline directory                | New customers are reachable only after `org.pub` is redistributed      | Same as above                              |
| Metadata exposure                | Sender and recipient Key IDs are visible in the envelope header        | Accepted for v1                            |
| Unencrypted secret keys          | Disk theft exposes private keys                                        | File mode 0600; Argon2id in format v2      |
| Signature over whole file        | Streaming decryption requires two passes                               | Acceptable while files fit in memory       |
| No forward secrecy for recipients| Compromise of a recipient's long-term key exposes past files to it     | Rotate keys; inherent to offline encryption|
| Unaudited implementation         | Bugs may undermine guarantees                                          | Tests, reliance on RustCrypto; fuzzing and `cargo audit` planned |
| Pre-1.0 PQC crates               | `ml-kem` 0.3 / `ml-dsa` 0.1 are young and unaudited                    | Hybrid X25519 hedge; track upstream releases |

## 5. Operational Guidance

- Keep `~/.qseal-admin` on offline or encrypted storage and back it up.
- Verify customer identity out-of-band before `register`.
- Rotate organization keys periodically and immediately on suspected compromise.
- Re-export and redistribute `org.pub` after every `register`, `revoke` and `rotate`.

## 6. Implementation Rules

- Never implement primitives; use vetted crates only.
- Compare secrets in constant time.
- Verify signatures before decrypting or trusting any data.
- Reject unknown format versions and kinds.
- Zeroize all secret buffers; avoid logging secrets, even with `--verbose`.
- Write keystore files atomically with restrictive permissions.
