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

## Try It in 5 Minutes

Copy and paste each block in order. Everything happens in a throwaway folder;
your real keystores (`~/.qseal`, `~/.qseal-admin`) are not touched.

### 0. Prepare a sandbox

```sh
mkdir -p ~/qseal-demo && cd ~/qseal-demo
alias admin='qseal-admin -k ./admin'
alias alice='qseal -k ./alice'
alias bob='qseal -k ./bob'
echo "quarterly numbers" > report.txt
```

### 1. [Admin] Create the organization

```sh
admin init --org "Acme Corp"
```

Expected: `Initialized organization 'Acme Corp'`

### 2. [Alice] Create keys and a registration request

```sh
alice keygen
alice request --name alice          # creates alice.req
```

Expected: `Created registration request for 'alice'`

### 3. [Admin] Register Alice and publish the bundle

```sh
admin register alice.req            # creates alice.cert
admin export                        # creates org.pub
```

Expected: `Registered customer 'alice'` and `Customers:    1 active, 0 revoked`

### 4. [Alice] Import the bundle and certificate

```sh
alice import org.pub alice.cert
alice whoami
```

Expected: `Certificate:  active (expires ...)`

### 5. [Alice → Admin] Send an encrypted file

```sh
alice encrypt --to org report.txt   # creates report.txt.qseal
admin decrypt report.txt.qseal -o from-alice.txt
cat from-alice.txt
```

Expected: `quarterly numbers`

### 6. (Optional) Add Bob and exchange between customers

```sh
bob keygen && bob request --name bob
admin register bob.req && admin export      # re-export after every change
alice import org.pub && bob import org.pub bob.cert
alice encrypt --to bob report.txt -o for-bob.qseal
bob decrypt for-bob.qseal -o from-alice-to-bob.txt
cat from-alice-to-bob.txt
```

Expected: `quarterly numbers`

### 7. Clean up

```sh
cd ~ && rm -rf ~/qseal-demo
unalias admin alice bob
```

> In real use the admin and each customer run on **different machines** and
> exchange `*.req`, `*.cert`, `org.pub` and `*.qseal` files (email, chat, USB).
> Here they share one folder, so no copying is needed.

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
