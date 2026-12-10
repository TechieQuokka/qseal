# Dependencies

## Policy

- Use the **latest stable** version of each crate.
- Pre-release versions (`-rc`, `-alpha`, `-beta`) are not used for anything that
  defines an on-disk format, because format stability matters more than novelty.
- Versions are declared once in `[workspace.dependencies]` of the root `Cargo.toml`.
- Compatibility between RustCrypto crates (shared `rand_core` / `digest` versions)
  is verified in Phase 1 (Scaffold); versions may be adjusted to a compatible set.

## Toolchain

| Item    | Version |
|---------|---------|
| rustc   | 1.99.1  |
| cargo   | 1.99.1  |
| edition | 2024    |

## Crates (checked 2026-12-11)

### Cryptography (`qseal-core`)

| Crate              | Version | Purpose                              |
|--------------------|---------|--------------------------------------|
| `ml-kem`           | 0.3.7   | ML-KEM-768 (FIPS 203)                |
| `ml-dsa`           | 0.1.3   | ML-DSA-65 (FIPS 204)                 |
| `x25519-dalek`     | 3.0.0   | X25519 (hybrid hedge)                |
| `hkdf`             | 0.13.0  | HKDF                                 |
| `sha2`             | 0.11.3  | SHA-256                              |
| `chacha20poly1305` | 0.11.0  | AEAD                                 |
| `rand`             | 0.10.5  | Randomness                           |
| `zeroize`          | 1.9.2   | Clearing secrets from memory         |

### Encoding (`qseal-core`)

| Crate         | Version            | Purpose                      | Note                                   |
|---------------|--------------------|------------------------------|----------------------------------------|
| `serde`       | 1.0.230            | Serialization framework      |                                        |
| `postcard`    | **1.2.0**          | Binary encoding              | Latest is `2.0.0-rc.2` (pre-release); stable 1.x chosen for format stability |
| `pem-rfc7468` | 1.0.0              | PEM text encoding            |                                        |
| `toml`        | 1.2.3              | `config.toml`                |                                        |
| `thiserror`   | 2.0.21             | Library error types          |                                        |
| `serde_json`  | 1.0.157            | `--json` output              | CLI crates only                        |

### CLI (`qseal-cli-common`, `qseal`, `qseal-admin`)

| Crate    | Version  | Purpose               |
|----------|----------|-----------------------|
| `clap`   | 4.6.10   | Argument parsing      |
| `anyhow` | 1.0.105  | Application errors    |

### Enabled Features

| Crate              | Features          | Reason                                  |
|--------------------|-------------------|-----------------------------------------|
| `ml-kem`           | `zeroize`         | Clear decapsulation keys on drop        |
| `ml-dsa`           | `zeroize`         | Clear signing keys on drop              |
| `x25519-dalek`     | `static_secrets`  | Ephemeral key reused across recipients  |
| `zeroize`          | `derive`          | `SecretKey` derives `Zeroize`           |
| `postcard`         | `use-std`         | `to_allocvec`                           |
| `pem-rfc7468`      | `std`             | `encode_string`, `decode_vec`           |
| `clap`             | `derive`          | Declarative CLI definitions             |

Phase 1 confirmed that all crates above build together (shared `rand_core` 0.10).

### Not Used

| Crate     | Reason                                              |
|-----------|-----------------------------------------------------|
| `aes-gcm` | ChaCha20-Poly1305 chosen (constant-time without AES-NI) |
| `sha3`    | SHA-256 sufficient                                  |
| `ciborium`| postcard chosen for deterministic encoding          |
