//! `qseal`: post-quantum secure file encryption for customers.

#![forbid(unsafe_code)]

mod cli;
mod commands;

use std::process::ExitCode;

use clap::{CommandFactory, Parser};
use qseal_cli_common::output::{Output, Verbosity};
use qseal_core::keystore::{CustomerKeystore, default_dir};

use crate::cli::{Cli, Command};
use crate::commands::Ctx;

const GUIDE: &str = include_str!("../assets/guide.txt");

fn main() -> ExitCode {
    let cli = Cli::parse();

    if cli.guide {
        qseal_cli_common::guide::print(GUIDE);
        return ExitCode::SUCCESS;
    }
    let Some(command) = cli.command else {
        let _ = Cli::command().print_help();
        return ExitCode::from(2);
    };

    qseal_cli_common::run(|| {
        let root = match cli.keystore {
            Some(dir) => dir,
            None => default_dir(".qseal")?,
        };
        let ctx = Ctx {
            out: Output::new(Verbosity::from_flags(cli.quiet, cli.verbose)),
            ks: CustomerKeystore::open(root),
        };
        ctx.out
            .detail(format!("keystore: {}", ctx.ks.root().display()));

        match command {
            Command::Keygen { force } => commands::keygen::run(&ctx, force),
            Command::Request { name, email, out } => {
                commands::request::run(&ctx, &name, email, out)
            }
            Command::Import { files, force } => commands::import::run(&ctx, &files, force),
            Command::Whoami { json } => commands::whoami::run(&ctx, json),
            Command::Encrypt {
                file,
                to,
                out,
                force,
            } => commands::encrypt::run(&ctx, &file, &to, out, force),
            Command::Decrypt { file, out, force } => {
                commands::decrypt::run(&ctx, &file, out, force)
            }
        }
    })
}
