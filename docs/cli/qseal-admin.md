# `qseal-admin` — Administrator CLI

## Command Tree

```
qseal-admin
├── init
├── export
├── rotate
├── register
├── revoke
├── list
├── encrypt
└── decrypt
```

## Help Conventions

- **Parent `--help`**: core features grouped by category, no examples.
- **Subcommand `--help`**: summary → usage → arguments/options → behavior → short examples.
- **`--guide`**: step-by-step workflow with examples.

---

## `qseal-admin --help`

```
qseal-admin - Post-quantum trust and key administration for qseal

Usage: qseal-admin [OPTIONS] <COMMAND>

Organization:
  init       Initialize organization root keys (ML-KEM-768 + ML-DSA-65)
  export     Export the organization public key bundle
  rotate     Rotate organization keys

Customer Management:
  register   Issue a certificate from a registration request
  revoke     Revoke a customer certificate
  list       List registered customers

Data Protection:
  encrypt    Encrypt and sign a file for a registered customer
  decrypt    Verify and decrypt a file sent to the organization

Options:
  -k, --keystore <DIR>   Admin keystore directory [default: ~/.qseal-admin]
  -v, --verbose          Enable verbose output
  -q, --quiet            Suppress non-error output
  -g, --guide            Print step-by-step usage guide
  -h, --help             Print help
  -V, --version          Print version

Run 'qseal-admin <COMMAND> --help' for more information on a command.
```

## `qseal-admin --guide`

```
qseal-admin - Administrator Guide

qseal-admin manages organization keys and customer trust. Customers
generate their own keys; you only certify their public keys.

STEP 1. Initialize your organization
  $ qseal-admin init --org "Acme Corp"
  Creates root keys in ~/.qseal-admin. Back them up securely.

STEP 2. Distribute the organization public key
  $ qseal-admin export --out org.pub
  Share 'org.pub' with all customers.

STEP 3. Register a customer
  $ qseal-admin register alice.req --out alice.cert
  Verifies the request and issues a signed certificate.
  Send 'alice.cert' back to the customer.

STEP 4. Manage customers
  $ qseal-admin list
  $ qseal-admin revoke alice

STEP 5. Exchange files
  $ qseal-admin decrypt report.pdf.qseal
  $ qseal-admin encrypt --to alice reply.pdf

STEP 6. Rotate keys (periodically or on compromise)
  $ qseal-admin rotate
  Re-export 'org.pub' and redistribute it to customers.

Security Notes:
  - Keep ~/.qseal-admin offline or on encrypted storage.
  - Verify a customer's identity out-of-band before registering.
  - You cannot decrypt files exchanged between customers.

Run 'qseal-admin --help' for a list of commands.
```

---

## Subcommands

### `qseal-admin init --help`

```
Initialize organization root keys (ML-KEM-768 + ML-DSA-65)

Usage: qseal-admin init [OPTIONS] --org <NAME>

Options:
      --org <NAME>   Organization name
  -f, --force        Overwrite existing organization keys (DANGEROUS)
  -h, --help         Print help

Back up the keystore securely. Losing the root keys invalidates
all issued certificates.

Example:
  qseal-admin init --org "Acme Corp"
```

### `qseal-admin export --help`

```
Export the organization public key bundle

Usage: qseal-admin export [OPTIONS]

Options:
  -o, --out <FILE>   Output file [default: org.pub]
  -h, --help         Print help

The bundle contains the organization public keys, all active
customer certificates and the current revocation list. It contains
no secret material.
```

### `qseal-admin rotate --help`

```
Rotate organization keys

Usage: qseal-admin rotate [OPTIONS]

Options:
  -y, --yes     Skip confirmation prompt
  -h, --help    Print help

Previous keys are archived and remain usable for decrypting older
files. All customers must re-import the new 'org.pub'.
```

### `qseal-admin register --help`

```
Issue a certificate from a registration request

Usage: qseal-admin register [OPTIONS] <REQUEST>

Arguments:
  <REQUEST>    Registration request file (.req)

Options:
  -o, --out <FILE>        Output file [default: <NAME>.cert]
  -d, --days <DAYS>       Certificate validity in days [default: 365]
  -h, --help              Print help

The request signature is verified before issuing. Confirm the
customer's identity out-of-band before registering.

Example:
  qseal-admin register alice.req --days 180
```

### `qseal-admin revoke --help`

```
Revoke a customer certificate

Usage: qseal-admin revoke [OPTIONS] <CUSTOMER>

Arguments:
  <CUSTOMER>    Customer identifier

Options:
  -r, --reason <REASON>   Revocation reason
                          [possible values: compromised, retired, other]
  -y, --yes               Skip confirmation prompt
  -h, --help              Print help

Run 'qseal-admin export' afterwards to distribute the updated
revocation list.

Example:
  qseal-admin revoke alice --reason compromised
```

### `qseal-admin list --help`

```
List registered customers

Usage: qseal-admin list [OPTIONS]

Options:
  -a, --all     Include revoked and expired customers
      --json    Output in JSON format
  -h, --help    Print help
```

### `qseal-admin encrypt --help`

```
Encrypt and sign a file for a registered customer

Usage: qseal-admin encrypt [OPTIONS] --to <CUSTOMER> <FILE>

Arguments:
  <FILE>    File to encrypt

Options:
  -t, --to <CUSTOMER>   Recipient customer identifier
                        Can be repeated for multiple recipients
  -o, --out <FILE>      Output file [default: <FILE>.qseal]
  -f, --force           Overwrite the output file if it exists
  -h, --help            Print help

Example:
  qseal-admin encrypt --to alice reply.pdf
```

### `qseal-admin decrypt --help`

```
Verify and decrypt a file sent to the organization

Usage: qseal-admin decrypt [OPTIONS] <FILE>

Arguments:
  <FILE>    Encrypted file (.qseal)

Options:
  -o, --out <FILE>   Output file [default: <FILE> without .qseal]
  -f, --force        Overwrite the output file if it exists
  -h, --help         Print help

Files encrypted with archived (rotated) keys are also supported.
```

## Implementation Notes

- Every command except `init` requires an initialized keystore.
- Running without a command prints the help and exits with code 2.
- `register` increments the bundle `sequence` stored in `config.toml`; so do `revoke` and `rotate`.
- `rotate` re-issues all active customer certificates under the new key.
- Destructive commands (`init --force`, `rotate`, `revoke`) prompt for confirmation unless `--yes`/`--force` is given.
