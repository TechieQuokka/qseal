# File Formats

All formats are versioned. This document describes **format version 1**.

## 1. Conventions

- **Serialization**: [postcard](https://docs.rs/postcard) 1.x (deterministic, compact, serde-based).
- **Integers**: as encoded by postcard (varint for lengths and integers).
- **Timestamps**: `u64` seconds since the Unix epoch, UTC.
- **Byte order** for fixed-size fields outside postcard (frame, STREAM nonce): big-endian.

### Encoding by File

| File                       | Encoding                       | Reason                                   |
|----------------------------|--------------------------------|------------------------------------------|
| `.req`, `.cert`, `org.pub` | PEM text (RFC 7468)            | Easy to paste into email or chat         |
| `secret.key`, `public.key` | Binary                         | Local only                               |
| `.qseal`                   | Binary                         | Size efficiency                          |

PEM labels:

| File      | Label                  |
|-----------|------------------------|
| `.req`    | `QSEAL REQUEST`        |
| `.cert`   | `QSEAL CERTIFICATE`    |
| `org.pub` | `QSEAL ORG BUNDLE`     |

## 2. Common Frame

Every file (after PEM decoding, where applicable) starts with:

```
+---------+------+---------+---------------------+
| magic   | kind | version | body (postcard)     |
| 6 bytes | u8   | u8      | variable            |
+---------+------+---------+---------------------+
magic = "QSEAL\0" (51 53 45 41 4C 00)
```

| kind | Object      |
|------|-------------|
| 0x01 | Secret key  |
| 0x02 | Public key  |
| 0x03 | Request     |
| 0x04 | Certificate |
| 0x05 | Org bundle  |
| 0x06 | Envelope    |

Parsers must reject unknown `kind` values and unsupported `version` values.

## 3. Common Types

```rust
type KeyId = [u8; 16];          // SHA-256(public key frame bytes)[..16]

struct Signed {
    tbs:       Vec<u8>,         // to-be-signed bytes, stored verbatim
    signature: Vec<u8>,         // ML-DSA-65, 3309 bytes
}
```

- Signatures are computed over `tbs` exactly as stored; it is never re-encoded.
- Each object type uses a distinct ML-DSA context string (see [architecture.md](architecture.md#4-signatures)).
- **Fingerprint** display: `qs1:` followed by the Key ID in hex, grouped by 4 characters,
  e.g. `qs1:7f3a-91c2-0b44-e8d1-...`.

### Primitive Sizes

| Item                          | Size     |
|-------------------------------|----------|
| X25519 public / secret        | 32 / 32  |
| ML-KEM-768 encapsulation key  | 1184     |
| ML-KEM-768 ciphertext         | 1088     |
| ML-KEM-768 seed (d ‖ z)       | 64       |
| ML-DSA-65 public key          | 1952     |
| ML-DSA-65 signature           | 3309     |
| ML-DSA-65 seed (ξ)            | 32       |

## 4. Keys

### `secret.key` (kind 0x01, mode 0600)

```rust
struct SecretKey {
    x25519_seed: [u8; 32],
    ml_kem_seed: [u8; 64],      // d || z  (FIPS 203)
    ml_dsa_seed: [u8; 32],      // xi      (FIPS 204)
    created_at:  u64,
}
```

- Version 1 stores seeds **unencrypted**; protection relies on file permissions.
- Expanded keys are derived on load and zeroized after use.

### `public.key` (kind 0x02)

```rust
struct PublicKey {
    x25519: [u8; 32],
    ml_kem: [u8; 1184],
    ml_dsa: [u8; 1952],
}
```

## 5. PKI Objects

### Request `.req` (kind 0x03)

```rust
struct RequestTbs {
    name:       String,
    email:      Option<String>,
    public_key: PublicKey,
    created_at: u64,
}
// body = Signed { tbs = postcard(RequestTbs), signature by the requester }
// context = "qseal-request-v1"
```

The self-signature proves possession of the private key.

### Certificate `.cert` (kind 0x04)

```rust
struct CertificateTbs {
    serial:     [u8; 16],       // random
    subject:    String,         // customer identifier
    email:      Option<String>,
    public_key: PublicKey,
    issuer_id:  KeyId,          // organization signing key
    not_before: u64,
    not_after:  u64,
}
// body = Signed { tbs = postcard(CertificateTbs), signature by the org }
// context = "qseal-cert-v1"
```

### Organization Bundle `org.pub` (kind 0x05)

```rust
struct BundleTbs {
    org_name:     String,
    sequence:     u64,                  // strictly increasing
    issued_at:    u64,
    org_key:      PublicKey,
    archived_ids: Vec<KeyId>,           // rotated org keys
    certificates: Vec<Signed>,          // active customer certificates
    revoked:      Vec<RevokedEntry>,
}

struct RevokedEntry {
    serial:     [u8; 16],
    revoked_at: u64,
    reason:     u8,                     // 0 other, 1 compromised, 2 retired
}

struct Bundle {
    signed:         Signed,             // by current org key, "qseal-bundle-v1"
    prev_signature: Option<Vec<u8>>,    // by previous org key, after rotation
}
```

Import rules:

1. Verify `signed` with `org_key`.
2. If a bundle is already stored:
   - Reject if `sequence` is not greater than the stored sequence (rollback protection).
   - If `org_key` changed, require a valid `prev_signature` from the stored org key.
3. Verify every certificate against `org_key`.

## 6. Envelope `.qseal` (kind 0x06)

```
+----------------------------------------------------------+
| frame: magic | kind = 0x06 | version = 1                 |
+----------------------------------------------------------+
| header_len: u32 (big-endian)                             |
| header:     postcard(Header)                             |
+----------------------------------------------------------+
| payload:    STREAM chunks                                |
+----------------------------------------------------------+
| signature:  ML-DSA-65, 3309 bytes                        |
+----------------------------------------------------------+
```

### Header

```rust
struct Header {
    sender_id:    KeyId,
    eph_x25519:   [u8; 32],
    recipients:   Vec<Recipient>,
    nonce_prefix: [u8; 7],          // random per file
    chunk_size:   u32,              // default 65536
}

struct Recipient {
    recipient_id: KeyId,
    ml_kem_ct:    [u8; 1088],
    wrapped_key:  [u8; 48],         // file_key (32) + tag (16)
}
```

### Payload (STREAM)

- Plaintext is split into chunks of `chunk_size` bytes; the last chunk may be shorter
  (and may be empty for an empty file).
- Each chunk is sealed with ChaCha20-Poly1305 under `file_key`:

```
nonce_i = nonce_prefix (7) || counter_i (u32 BE, 4) || last_flag (1)
last_flag = 0x01 for the final chunk, 0x00 otherwise
aad      = frame || header_len || header
```

- Each encrypted chunk is `chunk_size + 16` bytes, except the last one.
- Decryption fails if the final chunk is missing (truncation) or chunks are reordered.

### Signature

```
signature = ML-DSA-65.Sign(sender_sk,
                           SHA-256(frame || header_len || header || payload),
                           context = "qseal-envelope-v1")
```

### Opening Procedure

1. Parse frame and header.
2. Resolve `sender_id` via `org.pub`; reject if unknown, expired or revoked.
3. Verify the signature. Abort on failure **before** any decryption.
4. Find the entry matching the local `recipient_id`; unwrap `file_key`.
5. Decrypt chunks in order.

## 7. Local Files

These files never leave their keystore and are plain TOML.

| File                          | Content                                                     |
|-------------------------------|-------------------------------------------------------------|
| `~/.qseal/config.toml`        | `name`                                                      |
| `~/.qseal-admin/config.toml`  | `org_name`, `sequence` (next bundle), `previous_key_id`     |
| `~/.qseal-admin/revoked.list` | `[[revoked]]` entries: `name`, `serial` (hex), `revoked_at`, `reason` |

`trust/archive/<key-id>.pub` uses the binary `public.key` format (kind 0x02).

## 8. Versioning Policy

- Any change to a structure or algorithm increments the frame `version`.
- Readers support all previous versions; writers emit the latest version only.
- Planned version 2 changes: encrypted `secret.key` (Argon2id).
