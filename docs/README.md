# qseal Documentation

qseal is a post-quantum secure file exchange toolkit written in Rust.
It consists of two command-line tools that share a common core library:

| Tool          | Audience       | Purpose                                         |
|---------------|----------------|-------------------------------------------------|
| `qseal`       | Customers      | Generate keys, register, encrypt and decrypt    |
| `qseal-admin` | Administrators | Manage organization keys and customer trust     |

## Documents

| Document                                   | Description                                          |
|--------------------------------------------|------------------------------------------------------|
| [blueprint.md](blueprint.md)               | Project blueprint: goals, scope, roadmap, milestones |
| [architecture.md](architecture.md)         | Cryptographic design, trust model, workspace layout  |
| [file-format.md](file-format.md)           | Binary and text formats for all qseal files          |
| [cli/qseal.md](cli/qseal.md)               | Customer CLI specification (`--help`, `--guide`)     |
| [cli/qseal-admin.md](cli/qseal-admin.md)   | Admin CLI specification (`--help`, `--guide`)        |
| [security.md](security.md)                 | Threat model, guarantees and known limitations       |
| [dependencies.md](dependencies.md)         | Crate selection and version policy                   |

## Reading Order

1. **blueprint.md** for the big picture
2. **architecture.md** for how the pieces fit together
3. **file-format.md** before touching any serialization code
4. **cli/** when implementing commands
5. **security.md** before any release
