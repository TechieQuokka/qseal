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

## Theory in Pictures

qseal combines two families of public-key cryptography: **elliptic curves**
(classical, X25519) and **lattices** (post-quantum, ML-KEM and ML-DSA).
Both play the role RSA used to play, but rest on completely different mathematics.

| Generation | Family          | Hard problem                       | Quantum computer        | In qseal          |
|------------|-----------------|------------------------------------|-------------------------|-------------------|
| 1st (1977) | RSA             | Integer factorization              | Broken (Shor)           | Not used          |
| 2nd (1985) | Elliptic curves | Elliptic-curve discrete logarithm  | Broken (Shor)           | X25519 (hedge)    |
| 3rd (2024) | Lattices        | Learning With Errors (LWE)         | No known efficient attack | ML-KEM, ML-DSA  |

### 1. Elliptic Curves (X25519)

**Point addition.** Points on a curve `y² = x³ + ax + b` can be "added": draw a line
through `P` and `Q`, find where it meets the curve a third time, and reflect.

![Elliptic curve point addition](docs/images/ecc-point-addition.svg)

**Over a finite field** the same rules apply, but coordinates wrap around a prime.
The smooth curve turns into scattered points, and repeated addition
(`G, 2G, 3G, ...`) jumps around with no visible pattern.

![Elliptic curve over a finite field](docs/images/ecc-finite-field.svg)

That asymmetry is the whole trick:

- **Easy**: given a secret number `k`, compute the public point `k·G` (fast doubling-and-adding).
- **Hard**: given `G` and `k·G`, recover `k` (the *discrete logarithm problem*).

**Diffie-Hellman key exchange** uses it to agree on a secret over a public channel:

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    Note over A: secret a, public A = a·G
    Note over B: secret b, public B = b·G
    A->>B: A
    B->>A: B
    Note over A: a·B = a·b·G
    Note over B: b·A = a·b·G
    Note over A,B: Same shared secret. An eavesdropper sees only A and B.
```

X25519 is this exchange on Curve25519 (prime `2²⁵⁵ − 19`). In qseal the sender
uses a fresh ephemeral key per file (`eph_x25519` in the header).
**Shor's algorithm solves the discrete logarithm efficiently**, so a large quantum
computer breaks X25519, just as it breaks RSA. qseal keeps it only as a hedge.

### 2. Lattices and Learning With Errors (ML-KEM, ML-DSA)

**A lattice** is a regular grid of points generated by a set of basis vectors.
The same lattice can be described by a *good* basis (short, nearly orthogonal) or
a *bad* basis (long, skewed).

![Lattice with good and bad basis](docs/images/lattice-basis.svg)

Given a point slightly off the grid (★), finding the nearest lattice point is easy
with the good basis and hard with the bad one. In 2D you can just look; in hundreds
of dimensions no known classical **or quantum** algorithm does it efficiently.

**Learning With Errors** expresses the same idea as equations. Pick a secret
`s = (3, 5)` and work modulo `q = 17`:

| Public `a`  | `a · s mod 17` | Small noise `e` | Published `b = a·s + e` |
|-------------|----------------|-----------------|-------------------------|
| `(2, 7)`    | 7              | +1              | **8**                   |
| `(5, 1)`    | 3              | −1              | **2**                   |
| `(4, 9)`    | 6              | 0               | **6**                   |

- **Without noise**, `s` falls out of ordinary Gaussian elimination.
- **With noise**, every equation is slightly wrong and elimination amplifies the errors.
  Recovering `s` becomes a nearest-lattice-point problem.

**ML-KEM** (simplified) turns LWE into key encapsulation:

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Recipient
    Note over R: secret s (small), noise e (small)<br/>public key: A, t = A·s + e
    R->>S: public key (A, t)
    Note over S: pick small r, e1, e2 and random message m<br/>u = Aᵀ·r + e1<br/>v = tᵀ·r + e2 + encode(m)
    S->>R: ciphertext (u, v)
    Note over R: v − sᵀ·u = encode(m) + small noise<br/>round → m
    Note over S,R: Both derive the shared key K = H(m, ...)
```

The noise terms stay small, so the recipient can round them away; anyone without
`s` sees only uniformly random-looking numbers. The real scheme adds a
Fujisaki-Okamoto transform so that tampered ciphertexts are rejected safely.

**ML-DSA** signs with the same structure ("Fiat-Shamir with aborts"):

1. Pick a random short `y`, compute the commitment `w = A·y`.
2. Hash `w` and the message into a challenge `c`.
3. Respond `z = y + c·s₁`. If `z` would leak information about `s₁`, discard and retry.
4. The verifier checks that `A·z − c·t` matches `w` (on its high bits).

**Where "768" comes from.** Real schemes use *module lattices*: vectors of
polynomials instead of numbers.

| Scheme       | Module rank | Polynomial degree | Modulus `q` | Effective dimension |
|--------------|-------------|-------------------|-------------|---------------------|
| ML-KEM-768   | 3           | 256               | 3,329       | 3 × 256 = **768**   |
| ML-DSA-65    | 6 × 5 matrix | 256              | 8,380,417   | 1,536 × 1,280       |

### 3. How qseal Combines Them

```mermaid
flowchart LR
    EC["X25519<br/>ss_ec"] --> KDF
    PQ["ML-KEM-768<br/>ss_pq"] --> KDF
    KDF["HKDF-SHA256<br/>(ss_ec ‖ ss_pq)"] --> KEK["Key-encryption key"]
    KEK --> WRAP["Wrap random file key"]
    WRAP --> AEAD["ChaCha20-Poly1305<br/>encrypt file in chunks"]
    AEAD --> SIG["ML-DSA-65<br/>sign everything"]
    SIG --> OUT[".qseal file"]
```

The key is safe as long as **either** X25519 **or** ML-KEM remains unbroken:
a quantum computer defeats X25519 but not ML-KEM, and an unexpected flaw in the
young ML-KEM would still leave X25519 standing. Symmetric parts (HKDF, ChaCha20)
only lose half their bit strength to Grover's algorithm, which 256-bit keys absorb.

Source: [`crates/qseal-core/src/crypto/`](crates/qseal-core/src/crypto/).
Normative details: [docs/architecture.md](docs/architecture.md).

## Documentation

See [docs/](docs/README.md). qseal has not been audited; read
[docs/security.md](docs/security.md) before relying on it.

## License

[PolyForm Noncommercial 1.0.0](LICENSE.md): free for any **noncommercial** purpose
(personal use, research, education, hobby projects, charitable and public organizations).
**Commercial use is not permitted.** For commercial licensing, contact the author.
