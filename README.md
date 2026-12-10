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

## Documentation

See [docs/](docs/README.md). qseal has not been audited; read
[docs/security.md](docs/security.md) before relying on it.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): free for any **noncommercial** purpose
(personal use, research, education, hobby projects, charitable and public organizations).
**Commercial use is not permitted.** For commercial licensing, contact the author.
