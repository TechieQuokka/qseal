# qseal Blueprint

## 1. Vision

Exchange files securely between an organization and its customers in a way
that remains confidential even against a future large-scale quantum computer
("harvest now, decrypt later").

## 2. Goals

| ID  | Goal                                                                 |
|-----|----------------------------------------------------------------------|
| G1  | Every cryptographic layer is post-quantum secure                     |
| G2  | Hybrid key exchange: secure if *either* X25519 or ML-KEM holds       |
| G3  | Private keys never leave their owner's machine                       |
| G4  | Administrator certifies trust but cannot read customer traffic       |
| G5  | Sender authenticity and tamper detection on every file               |
| G6  | Fully offline: no server required                                    |
| G7  | Clear, discoverable CLI (`--help` for reference, `--guide` for flow) |

## 3. Non-Goals (v1)

- Streaming encryption of files larger than memory (format supports it; implementation deferred)
- Password protection of private keys (planned via Argon2id in a later format version)
- Hiding sender/recipient metadata
- Online key directory or automatic revocation distribution
- Third-party security audit / production certification

## 4. System Overview

```
            ┌─────────────────────────────────────────┐
            │              qseal-admin                │
            │  init · export · rotate · register      │
            │  revoke · list · encrypt · decrypt      │
            └───────────────┬─────────────────────────┘
                            │  org.pub (keys + certs + CRL)
                            │  *.cert  (issued certificates)
                            ▼
   ┌──────────────────────────────┐        ┌──────────────────────────────┐
   │        qseal (alice)         │ .qseal │         qseal (bob)          │
   │ keygen · request · import    │◀──────▶│ keygen · request · import    │
   │ whoami · encrypt · decrypt   │        │ whoami · encrypt · decrypt   │
   └──────────────────────────────┘        └──────────────────────────────┘
                 │ *.req                               │ *.req
                 └──────────────▶ qseal-admin ◀────────┘
```

## 5. Cryptographic Stack

| Layer            | Algorithm                         | Quantum-safe |
|------------------|-----------------------------------|--------------|
| Key encapsulation| ML-KEM-768 (FIPS 203)             | Yes          |
| Classical hedge  | X25519                            | No (hedge)   |
| Signatures       | ML-DSA-65 (FIPS 204)              | Yes          |
| Key derivation   | HKDF-SHA256                       | Yes          |
| Data encryption  | ChaCha20-Poly1305 (STREAM)        | Yes          |
| Identifiers      | SHA-256                           | Yes          |

## 6. Workspace

```
encrypt/
├── Cargo.toml              workspace root
├── docs/                   this documentation
└── crates/
    ├── qseal-core/         crypto, pki, envelope, keystore (no CLI deps)
    ├── qseal-cli-common/   shared help/guide/output utilities
    ├── qseal/              customer CLI
    └── qseal-admin/        admin CLI
```

See [architecture.md](architecture.md) for the full tree.

## 7. Roadmap

Each phase is approved before it starts and ends with a passing build and tests.

| Phase | Name                    | Deliverables                                                       | Done when                                  |
|-------|-------------------------|--------------------------------------------------------------------|--------------------------------------------|
| 0     | Design                  | `docs/`                                                            | Documents approved                         |
| 1     | Scaffold                | Workspace, 4 crates, dependencies, CI-ready `cargo build`          | Empty workspace builds                     |
| 2     | Crypto primitives       | `crypto/kem.rs`, `sign.rs`, `kdf.rs`, `aead.rs`                    | Unit tests: KEM/sign/AEAD round trips      |
| 3     | Identity & encoding     | `identity/`, common frame, PEM, postcard encoding                  | Keys save/load, Key ID stable              |
| 4     | PKI                     | `pki/request.rs`, `certificate.rs`, `revocation.rs`, `bundle.rs`   | Issue/verify/revoke tests pass             |
| 5     | Envelope                | `envelope/header.rs`, `seal.rs`, `open.rs`                         | Multi-recipient round trip, tamper tests   |
| 6     | Keystore                | `keystore/customer.rs`, `admin.rs`                                 | Layout created with correct permissions    |
| 7     | CLI common              | Categorized help template, `--guide`, output modes, prompts        | Help output matches spec                   |
| 8     | `qseal-admin`           | All 8 commands                                                     | Integration tests pass                     |
| 9     | `qseal`                 | All 6 commands                                                     | Integration tests pass                     |
| 10    | End-to-end              | `init → request → register → import → encrypt → decrypt`, rotate, revoke | e2e test suite green                 |
| 11    | Hardening               | Clippy pedantic, `cargo audit`, fuzz targets for parsers           | No warnings, no advisories                 |

## 8. Milestones

| Milestone | Phases | Outcome                                             |
|-----------|--------|-----------------------------------------------------|
| M1 Core   | 1–6    | `qseal-core` library usable from Rust code          |
| M2 Tools  | 7–9    | Both CLIs functional                                |
| M3 v1.0.0 | 10–11  | First tagged release                                |

## 9. Implementation Status (v1.0.0)

| Phase | Status | Notes                                                                 |
|-------|--------|-----------------------------------------------------------------------|
| 0–10  | Done   | 61 tests: unit, integration (`qseal-core`), CLI surface, end-to-end   |
| 11    | Partial| `cargo clippy` clean (default lints); fuzz targets and `cargo audit` not yet done |

## 10. Future Work

- Private key encryption with Argon2id (format version bump)
- Streaming encryption/decryption for large files
- `--armor` output for `.qseal`
- Optional HTTP fetch of `org.pub`
- ML-KEM-1024 / ML-DSA-87 profile for higher security levels
- Korean KpqC algorithm profile
- Fuzz targets for all parsers (`cargo fuzz`) and `cargo audit` in CI
