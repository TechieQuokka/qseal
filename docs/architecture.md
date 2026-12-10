# Architecture

## 1. Trust Model

qseal uses a minimal, offline PKI:

- **Customers** generate their own key pairs. Private keys never leave the customer's machine.
- **The administrator** owns the organization root keys and *certifies* customer public keys
  by signing them (ML-DSA-65). The administrator never sees customer private keys.
- **`org.pub`** is the single trust artifact distributed to customers. It contains the
  organization public keys, all active customer certificates and the revocation list,
  signed by the organization.

```
① admin    qseal-admin init                  → organization root keys
② admin    qseal-admin export                → org.pub
③ customer qseal keygen                      → own key pair
④ customer qseal request                     → alice.req   ───┐
⑤ admin    qseal-admin register alice.req    → alice.cert  ◀──┘
⑥ customer qseal import org.pub alice.cert
⑦ customer qseal encrypt --to org report.pdf → report.pdf.qseal
⑧ admin    qseal-admin decrypt report.pdf.qseal
```

### Consequences

| Property                         | Result                                                              |
|----------------------------------|---------------------------------------------------------------------|
| Key substitution (MITM)          | Prevented: recipient keys are verified against the org signature    |
| Admin compromise                 | Past traffic stays confidential: admin holds no customer secrets    |
| Customer-to-customer exchange    | Enabled: `org.pub` carries all active customer certificates         |
| Revocation latency               | Effective only after customers re-import a newer `org.pub`          |

## 2. Hybrid Key Encapsulation

Each recipient public key contains an X25519 key and an ML-KEM-768 key.
Both shared secrets are combined so the result is secure if either primitive holds.

```
ss_ec   = X25519(eph_sk, recipient.x25519)
(ct, ss_pq) = ML-KEM-768.Encaps(recipient.ml_kem)

kek = HKDF-SHA256(
        ikm  = ss_ec || ss_pq,
        salt = empty,
        info = "qseal-kek-v1" || eph_pk || ct || recipient_id )

wrapped_key = ChaCha20-Poly1305.Seal(kek, nonce = 0^12, file_key)
```

- The ephemeral X25519 key is generated once per file and shared by all recipients.
- Binding `eph_pk`, `ct` and `recipient_id` into `info` follows the X-Wing style combiner
  guidance and prevents mix-and-match attacks.
- A zero nonce is safe because each `kek` is used exactly once.

## 3. Data Encryption

- A random 256-bit `file_key` is generated per file.
- The payload is split into chunks (default 64 KiB) and encrypted with ChaCha20-Poly1305
  using the STREAM construction (counter + last-chunk flag in the nonce).
- The serialized header is used as associated data for every chunk.
- Details: [file-format.md](file-format.md#6-envelope-qseal).

## 4. Signatures

- Every signed object stores its to-be-signed bytes verbatim and is never re-encoded.
- ML-DSA-65 context strings separate signature domains:

| Object       | Context string        |
|--------------|-----------------------|
| Request      | `qseal-request-v1`    |
| Certificate  | `qseal-cert-v1`       |
| Bundle       | `qseal-bundle-v1`     |
| Envelope     | `qseal-envelope-v1`   |

## 5. Key Rotation

- `qseal-admin rotate` creates new organization keys and moves the old ones to `root/archive/<key-id>/`.
- Archived keys remain usable for **decryption only**.
- The next `org.pub` is signed by the new key and additionally carries `prev_signature`
  from the previous key, so customers can accept the rotation automatically.
- Existing customer certificates are re-issued under the new key during rotation.
- When a customer imports an endorsed bundle, the previous org public key is kept in
  `trust/archive/` and accepted as a sender only while its ID is listed in `archived_ids`.
- Importing a bundle refreshes the customer's own `cert/self.cert` if the bundle holds a
  certificate for the customer's key (e.g. the re-issued one).

## 6. Sender Resolution

| Who decrypts | Sender looked up in                                                        |
|--------------|----------------------------------------------------------------------------|
| Customer     | Current org key → bundle certificates → archived org keys → own key        |
| Admin        | Stored customer certificates → current org key → archived org keys         |

The sender's certificate must be active (not expired, not revoked). Before encrypting,
`qseal` checks that the customer's own certificate is valid for the trusted org key.

## 7. Workspace Layout

```
encrypt/
├── Cargo.toml                    # workspace root (resolver 3, edition 2024)
├── docs/
└── crates/
    ├── qseal-core/               # pure library, no CLI dependencies
    │   ├── src/
    │   │   ├── lib.rs
    │   │   ├── error.rs
    │   │   ├── encoding.rs       # common frame, PEM, FixedBytes, Signed
    │   │   ├── crypto/           # primitives
    │   │   │   ├── kem.rs        # hybrid X25519 + ML-KEM-768
    │   │   │   ├── sign.rs       # ML-DSA-65
    │   │   │   ├── kdf.rs        # HKDF-SHA256
    │   │   │   └── aead.rs       # ChaCha20-Poly1305 + STREAM
    │   │   ├── identity/
    │   │   │   ├── keypair.rs
    │   │   │   └── fingerprint.rs
    │   │   ├── pki/
    │   │   │   ├── request.rs
    │   │   │   ├── certificate.rs
    │   │   │   ├── revocation.rs
    │   │   │   └── bundle.rs
    │   │   ├── envelope/
    │   │   │   ├── header.rs
    │   │   │   ├── seal.rs
    │   │   │   └── open.rs
    │   │   └── keystore/
    │   │       ├── customer.rs
    │   │       └── admin.rs
    │   └── tests/                # roundtrip.rs, tamper.rs, pki.rs
    ├── qseal-cli-common/         # help.rs, guide.rs, output.rs, prompt.rs
    ├── qseal/                    # customer CLI
    │   ├── src/{main.rs, cli.rs, commands/*.rs}
    │   ├── assets/guide.txt
    │   └── tests/cli.rs
    └── qseal-admin/              # admin CLI
        ├── src/{main.rs, cli.rs, commands/*.rs}
        ├── assets/guide.txt
        └── tests/{cli.rs, e2e.rs}
```

### Crate Dependencies

```
qseal ──────┐
            ├──▶ qseal-cli-common ──▶ clap
qseal-admin ┘            │
     │                   │
     └───────────────────┴──▶ qseal-core ──▶ ml-kem, ml-dsa, x25519-dalek, ...
```

### Module Responsibilities

| Module        | Responsibility                                               |
|---------------|--------------------------------------------------------------|
| `encoding`    | Common frame, PEM armor, fixed-size fields, signed containers |
| `crypto`      | Thin, tested wrappers over primitives; the only place algorithms are named |
| `identity`    | Key pair generation, seed handling, Key ID and fingerprint  |
| `pki`         | Requests, certificates, revocation list, organization bundle |
| `envelope`    | `.qseal` header, sealing and opening                         |
| `keystore`    | On-disk layout, file permissions, atomic writes              |
| `cli-common`  | Categorized help, `--guide`, verbosity/JSON output, confirmations |

## 8. Keystore Layout

### Customer: `~/.qseal/`

```
~/.qseal/
├── config.toml              # customer id, settings
├── identity/
│   ├── secret.key           # 0600
│   └── public.key
├── cert/
│   └── self.cert            # issued by the administrator
└── trust/
    ├── org.pub              # org keys + customer certs + CRL
    └── archive/<key-id>.pub # previous org public keys (after rotation)
```

### Administrator: `~/.qseal-admin/`

```
~/.qseal-admin/
├── config.toml              # organization name, bundle sequence
├── root/
│   ├── current/
│   │   ├── secret.key       # 0600
│   │   └── public.key
│   └── archive/<key-id>/    # rotated keys, decrypt-only
├── customers/
│   └── <name>.cert
└── revoked.list             # revocation list source (TOML)
```

- Directories are created with mode `0700`, secret files with `0600`.
- All writes are atomic (write to temp file, then rename).
