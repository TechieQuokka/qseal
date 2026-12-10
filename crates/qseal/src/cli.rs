//! Command-line definition for `qseal`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use qseal_cli_common::help::{Category, parent_template};

const CATEGORIES: &[Category] = &[
    Category {
        heading: "Key Management",
        commands: &[
            ("keygen", "Generate your key pair (ML-KEM-768 + ML-DSA-65)"),
            (
                "request",
                "Create a registration request for the administrator",
            ),
            ("import", "Import an organization key or issued certificate"),
            ("whoami", "Show your key and certificate status"),
        ],
    },
    Category {
        heading: "Data Protection",
        commands: &[
            (
                "encrypt",
                "Encrypt and sign a file for a registered recipient",
            ),
            ("decrypt", "Verify and decrypt a file sent to you"),
        ],
    },
];

fn help_template() -> String {
    parent_template(
        CATEGORIES,
        "Run 'qseal <COMMAND> --help' for more information on a command.",
    )
}

/// Post-quantum secure file encryption for customers
#[derive(Debug, Parser)]
#[command(
    name = "qseal",
    version,
    help_template = help_template(),
    override_usage = "qseal [OPTIONS] <COMMAND>",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Keystore directory [default: ~/.qseal]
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

/// `qseal` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Generate your key pair (ML-KEM-768 + ML-DSA-65)
    #[command(
        hide = true,
        after_help = "Keys are stored in the keystore directory. The private key never\n\
                      leaves this machine.\n\n\
                      Example:\n  qseal keygen"
    )]
    Keygen {
        /// Overwrite an existing key pair
        #[arg(short, long)]
        force: bool,
    },

    /// Create a registration request for the administrator
    #[command(
        hide = true,
        after_help = "The request contains your public keys and is signed with your\n\
                      private key. It contains no secret material.\n\n\
                      Example:\n  qseal request --name alice"
    )]
    Request {
        /// Your customer identifier
        #[arg(short, long, value_name = "NAME")]
        name: String,

        /// Contact email included in the request
        #[arg(short, long, value_name = "EMAIL")]
        email: Option<String>,

        /// Output file [default: <NAME>.req]
        #[arg(short, long, value_name = "FILE")]
        out: Option<PathBuf>,
    },

    /// Import an organization key or issued certificate
    #[command(
        hide = true,
        after_help = "The file type is detected automatically. Certificates are verified\n\
                      against the organization key before import.\n\n\
                      Example:\n  qseal import org.pub alice.cert"
    )]
    Import {
        /// Files to import (org.pub, *.cert)
        #[arg(value_name = "FILE", required = true)]
        files: Vec<PathBuf>,

        /// Replace an existing organization key
        #[arg(short, long)]
        force: bool,
    },

    /// Show your key and certificate status
    #[command(
        hide = true,
        after_help = "Displays your identifier, key fingerprints, certificate expiry,\n\
                      and the trusted organization."
    )]
    Whoami {
        /// Output in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Encrypt and sign a file for a registered recipient
    #[command(
        hide = true,
        after_help = "The recipient's certificate is verified before encryption.\n\n\
                      Examples:\n  qseal encrypt --to org report.pdf\n  \
                      qseal encrypt --to org --to bob report.pdf"
    )]
    Encrypt {
        /// File to encrypt
        #[arg(value_name = "FILE")]
        file: PathBuf,

        /// Recipient ('org' or a customer identifier)
        /// Can be repeated for multiple recipients
        #[arg(
            short,
            long = "to",
            value_name = "RECIPIENT",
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

    /// Verify and decrypt a file sent to you
    #[command(
        hide = true,
        after_help = "Decryption fails if the signature is invalid, the sender is not\n\
                      certified, or the file has been tampered with.\n\n\
                      Example:\n  qseal decrypt reply.pdf.qseal"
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
