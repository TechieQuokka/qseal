//! Command-line definition for `qseal-admin`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use qseal_cli_common::help::{Category, parent_template};
use qseal_core::pki::RevocationReason;

const CATEGORIES: &[Category] = &[
    Category {
        heading: "Organization",
        commands: &[
            (
                "init",
                "Initialize organization root keys (ML-KEM-768 + ML-DSA-65)",
            ),
            ("export", "Export the organization public key bundle"),
            ("rotate", "Rotate organization keys"),
        ],
    },
    Category {
        heading: "Customer Management",
        commands: &[
            (
                "register",
                "Issue a certificate from a registration request",
            ),
            ("revoke", "Revoke a customer certificate"),
            ("list", "List registered customers"),
        ],
    },
    Category {
        heading: "Data Protection",
        commands: &[
            (
                "encrypt",
                "Encrypt and sign a file for a registered customer",
            ),
            (
                "decrypt",
                "Verify and decrypt a file sent to the organization",
            ),
        ],
    },
];

fn help_template() -> String {
    parent_template(
        CATEGORIES,
        "Run 'qseal-admin <COMMAND> --help' for more information on a command.",
    )
}

/// Post-quantum trust and key administration for qseal
#[derive(Debug, Parser)]
#[command(
    name = "qseal-admin",
    version,
    help_template = help_template(),
    override_usage = "qseal-admin [OPTIONS] <COMMAND>",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Admin keystore directory [default: ~/.qseal-admin]
    #[arg(short = 'k', long, value_name = "DIR")]
    pub keystore: Option<PathBuf>,

    /// Enable verbose output
    #[arg(short, long, conflicts_with = "quiet")]
    pub verbose: bool,

    /// Suppress non-error output
    #[arg(short, long)]
    pub quiet: bool,

    /// Print step-by-step usage guide
    #[arg(short, long)]
    pub guide: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

/// `qseal-admin` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize organization root keys (ML-KEM-768 + ML-DSA-65)
    #[command(
        hide = true,
        after_help = "Back up the keystore securely. Losing the root keys invalidates\n\
                      all issued certificates.\n\n\
                      Example:\n  qseal-admin init --org \"Acme Corp\""
    )]
    Init {
        /// Organization name
        #[arg(long, value_name = "NAME")]
        org: String,

        /// Overwrite existing organization keys (DANGEROUS)
        #[arg(short, long)]
        force: bool,
    },

    /// Export the organization public key bundle
    #[command(
        hide = true,
        after_help = "The bundle contains the organization public keys, all active\n\
                      customer certificates and the current revocation list. It contains\n\
                      no secret material."
    )]
    Export {
        /// Output file
        #[arg(short, long, value_name = "FILE", default_value = "org.pub")]
        out: PathBuf,
    },

    /// Rotate organization keys
    #[command(
        hide = true,
        after_help = "Previous keys are archived and remain usable for decrypting older\n\
                      files. All customers must re-import the new 'org.pub'."
    )]
    Rotate {
        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// Issue a certificate from a registration request
    #[command(
        hide = true,
        after_help = "The request signature is verified before issuing. Confirm the\n\
                      customer's identity out-of-band before registering.\n\n\
                      Example:\n  qseal-admin register alice.req --days 180"
    )]
    Register {
        /// Registration request file (.req)
        #[arg(value_name = "REQUEST")]
        request: PathBuf,

        /// Output file [default: <NAME>.cert]
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,

        /// Certificate validity in days
        #[arg(
            short,
            long,
            value_name = "DAYS",
            default_value_t = 365,
            value_parser = clap::value_parser!(u64).range(1..=36_500)
        )]
        days: u64,
    },

    /// Revoke a customer certificate
    #[command(
        hide = true,
        after_help = "Run 'qseal-admin export' afterwards to distribute the updated\n\
                      revocation list.\n\n\
                      Example:\n  qseal-admin revoke alice --reason compromised"
    )]
    Revoke {
        /// Customer identifier
        #[arg(value_name = "CUSTOMER")]
        customer: String,

        /// Revocation reason
        #[arg(
            short,
            long,
            value_name = "REASON",
            default_value = "other",
            value_parser = ["compromised", "retired", "other"]
        )]
        reason: String,

        /// Skip confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },

    /// List registered customers
    #[command(hide = true)]
    List {
        /// Include revoked and expired customers
        #[arg(short, long)]
        all: bool,

        /// Output in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Encrypt and sign a file for a registered customer
    #[command(
        hide = true,
        after_help = "Example:\n  qseal-admin encrypt --to alice reply.pdf"
    )]
    Encrypt {
        /// File to encrypt
        #[arg(value_name = "FILE")]
        file: PathBuf,

        /// Recipient customer identifier
        /// Can be repeated for multiple recipients
        #[arg(
            short,
            long = "to",
            value_name = "CUSTOMER",
            required = true,
            verbatim_doc_comment
        )]
        to: Vec<String>,

        /// Output file [default: <FILE>.qseal]
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,

        /// Overwrite the output file if it exists
        #[arg(short, long)]
        force: bool,
    },

    /// Verify and decrypt a file sent to the organization
    #[command(
        hide = true,
        after_help = "Files encrypted with archived (rotated) keys are also supported."
    )]
    Decrypt {
        /// Encrypted file (.qseal)
        #[arg(value_name = "FILE")]
        file: PathBuf,

        /// Output file [default: <FILE> without .qseal]
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,

        /// Overwrite the output file if it exists
        #[arg(short, long)]
        force: bool,
    },
}

/// Parse a validated reason string.
pub fn parse_reason(s: &str) -> RevocationReason {
    s.parse().unwrap_or(RevocationReason::Other)
}
