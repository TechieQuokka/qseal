# `qseal` — Customer CLI

## Command Tree

```
qseal
├── keygen
├── request
├── import
├── whoami
├── encrypt
└── decrypt
```

## Help Conventions

- **Parent `--help`**: core features grouped by category, no examples.
- **Subcommand `--help`**: summary → usage → arguments/options → behavior → short examples.
- **`--guide`**: step-by-step workflow with examples.

---

## `qseal --help`

```
qseal - Post-quantum secure file encryption for customers

Usage: qseal [OPTIONS] <COMMAND>

Key Management:
  keygen     Generate your key pair (ML-KEM-768 + ML-DSA-65)
  request    Create a registration request for the administrator
  import     Import an organization key or issued certificate
  whoami     Show your key and certificate status

Data Protection:
  encrypt    Encrypt and sign a file for a registered recipient
  decrypt    Verify and decrypt a file sent to you

Options:
  -k, --keystore <DIR>   Keystore directory [default: ~/.qseal]
  -v, --verbose          Enable verbose output
  -q, --quiet            Suppress non-error output
  -g, --guide            Print step-by-step usage guide
  -h, --help             Print help
  -V, --version          Print version

Run 'qseal <COMMAND> --help' for more information on a command.
```

## `qseal --guide`

```
qseal - Getting Started Guide

qseal lets you exchange files securely with your organization and other
registered customers. All operations are post-quantum secure.

STEP 1. Generate your key pair
  $ qseal keygen
  Your private key never leaves this machine.

STEP 2. Request registration
  $ qseal request --name alice --out alice.req
  Send 'alice.req' to your administrator.

STEP 3. Import your certificate and the organization key
  $ qseal import org.pub
  $ qseal import alice.cert
  Both files are provided by your administrator.

STEP 4. Check your status
  $ qseal whoami

STEP 5. Encrypt a file
  $ qseal encrypt --to org report.pdf
  Creates 'report.pdf.qseal', signed with your key.

STEP 6. Decrypt a file
  $ qseal decrypt reply.pdf.qseal
  The sender's signature is verified before decryption.

Security Notes:
  - Never share files in your keystore (~/.qseal/identity).
  - Encryption fails if the recipient's certificate is invalid or revoked.
  - Decryption fails if the file was tampered with.

Run 'qseal --help' for a list of commands.
```

---

## Subcommands

### `qseal keygen --help`

```
Generate your key pair (ML-KEM-768 + ML-DSA-65)

Usage: qseal keygen [OPTIONS]

Options:
  -f, --force    Overwrite an existing key pair
  -h, --help     Print help

Keys are stored in the keystore directory. The private key never
leaves this machine.

Example:
  qseal keygen
```

### `qseal request --help`

```
Create a registration request for the administrator

Usage: qseal request [OPTIONS] --name <NAME>

Options:
  -n, --name <NAME>     Your customer identifier
  -e, --email <EMAIL>   Contact email included in the request
  -o, --out <FILE>      Output file [default: <NAME>.req]
  -h, --help            Print help

The request contains your public keys and is signed with your
private key. It contains no secret material.

Example:
  qseal request --name alice
```

### `qseal import --help`

```
Import an organization key or issued certificate

Usage: qseal import [OPTIONS] <FILE>...

Arguments:
  <FILE>...    Files to import (org.pub, *.cert)

Options:
  -f, --force    Replace an existing organization key
  -h, --help     Print help

The file type is detected automatically. Certificates are verified
against the organization key before import.

Example:
  qseal import org.pub alice.cert
```

### `qseal whoami --help`

```
Show your key and certificate status

Usage: qseal whoami [OPTIONS]

Options:
      --json    Output in JSON format
  -h, --help    Print help

Displays your identifier, key fingerprints, certificate expiry,
and the trusted organization.
```

### `qseal encrypt --help`

```
Encrypt and sign a file for a registered recipient

Usage: qseal encrypt [OPTIONS] --to <RECIPIENT> <FILE>

Arguments:
  <FILE>    File to encrypt

Options:
  -t, --to <RECIPIENT>   Recipient ('org' or a customer identifier)
                         Can be repeated for multiple recipients
  -o, --out <FILE>       Output file [default: <FILE>.qseal]
  -f, --force            Overwrite the output file if it exists
  -h, --help             Print help

The recipient's certificate is verified before encryption.

Examples:
  qseal encrypt --to org report.pdf
  qseal encrypt --to org --to bob report.pdf
```

### `qseal decrypt --help`

```
Verify and decrypt a file sent to you

Usage: qseal decrypt [OPTIONS] <FILE>

Arguments:
  <FILE>    Encrypted file (.qseal)

Options:
  -o, --out <FILE>   Output file [default: <FILE> without .qseal]
  -f, --force        Overwrite the output file if it exists
  -h, --help         Print help

Decryption fails if the signature is invalid, the sender is not
certified, or the file has been tampered with.

Example:
  qseal decrypt reply.pdf.qseal
```

## Implementation Notes

- Categorized command listing requires a custom clap help template (`help_heading`).
- `--guide` is a custom flag that runs without a subcommand; text lives in `assets/guide.txt`.
- `--verbose` and `--quiet` are mutually exclusive.
- Running without a command prints the help and exits with code 2.
- `import` processes bundles before certificates, rejects rollbacks, accepts a changed
  org key only when endorsed by the trusted key (or with `--force`), and refreshes
  `cert/self.cert` from the bundle.
- `encrypt` requires your own certificate to be active for the trusted org key.
