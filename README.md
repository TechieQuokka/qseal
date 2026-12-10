# qseal

Post-quantum secure file exchange between an organization and its customers.

- **Hybrid key exchange**: X25519 + ML-KEM-768 (FIPS 203)
- **Signatures**: ML-DSA-65 (FIPS 204)
- **Encryption**: ChaCha20-Poly1305 (STREAM), HKDF-SHA256
- **Offline PKI**: the administrator certifies customer keys; private keys never leave their owner

| Tool          | For            |
|---------------|----------------|
| `qseal`       | Customers      |
| `qseal-admin` | Administrators |

## Build and Test

```sh
cargo build --release --workspace
cargo test --workspace
```

Binaries: `target/release/qseal`, `target/release/qseal-admin`.

## Quick Start

```sh
qseal-admin init --org "Acme Corp"
qseal-admin export                       # -> org.pub
qseal keygen
qseal request --name alice               # -> alice.req
qseal-admin register alice.req           # -> alice.cert
qseal import org.pub alice.cert
qseal encrypt --to org report.pdf        # -> report.pdf.qseal
qseal-admin decrypt report.pdf.qseal
```

Run `qseal --guide` or `qseal-admin --guide` for a step-by-step walkthrough.

## Workflow: Who Does What

qseal is used by **two parties taking turns**. Private keys are generated on
their owner's machine and never leave it, so files are exchanged between steps.
Each `--guide` shows only one side; this is the combined order.

| Step | Who      | Command                                    | Result / Hand-off                         |
|------|----------|--------------------------------------------|-------------------------------------------|
| 1    | Admin    | `qseal-admin init --org "Acme Corp"`       | Organization root keys                    |
| 2    | Admin    | `qseal-admin export`                       | `org.pub` → **send to customer**          |
| 3    | Customer | `qseal keygen`                             | Customer key pair                         |
| 4    | Customer | `qseal request --name alice`               | `alice.req` → **send to admin**           |
| 5    | Admin    | `qseal-admin register alice.req`           | `alice.cert` issued                       |
| 6    | Admin    | `qseal-admin export`                       | Updated `org.pub` (now includes alice)    |
| 7    | Admin    | —                                          | `alice.cert` + `org.pub` → **send to customer** |
| 8    | Customer | `qseal import org.pub alice.cert`          | Trust established                         |
| 9    | Customer | `qseal encrypt --to org report.pdf`        | `report.pdf.qseal` → **send to admin**    |
| 10   | Admin    | `qseal-admin decrypt report.pdf.qseal`     | Verified and decrypted                    |

Notes:

- **Re-export after every change.** Run `qseal-admin export` again after `register`,
  `revoke` or `rotate`, and redistribute `org.pub`. Customers only see new customers,
  revocations and rotated keys after importing the new bundle.
- **`org.pub` is public.** It holds only public keys, certificates and the revocation
  list, so it is safe to send over any channel. Verify its Key ID out-of-band once.
- **`--to org`** is a reserved word meaning "the organization", regardless of its name.

### Testing on One Machine

The admin and customer keystores are separate (`~/.qseal-admin/`, `~/.qseal/`), so both
roles can run on one machine from the same folder without moving files. Use `-k` to
simulate several customers:

```sh
qseal -k ~/test/alice keygen
qseal -k ~/test/bob keygen
```

## Documentation

See [docs/](docs/README.md). qseal has not been audited; read
[docs/security.md](docs/security.md) before relying on it.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): free for any **noncommercial** purpose
(personal use, research, education, hobby projects, charitable and public organizations).
**Commercial use is not permitted.** For commercial licensing, contact the author.
