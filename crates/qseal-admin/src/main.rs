//! `qseal-admin`: post-quantum trust and key administration for qseal.

#![forbid(unsafe_code)]

mod cli;
mod commands;

use std::process::ExitCode;

use clap::{CommandFactory, Parser};
use qseal_cli_common::output::{Output, Verbosity};
use qseal_core::keystore::{AdminKeystore, default_dir};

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
            None => default_dir(".qseal-admin")?,
        };
        let ctx = Ctx {
            out: Output::new(Verbosity::from_flags(cli.quiet, cli.verbose)),
            ks: AdminKeystore::open(root),
        };
        ctx.out
            .detail(format!("keystore: {}", ctx.ks.root().display()));
        if !matches!(command, Command::Init { .. }) {
            ctx.ks.ensure_initialized()?;
        }

        match command {
            Command::Init { org, force } => commands::init::run(&ctx, &org, force),
            Command::Export { out } => commands::export::run(&ctx, &out),
            Command::Rotate { yes } => commands::rotate::run(&ctx, yes),
            Command::Register { request, out, days } => {
                commands::register::run(&ctx, &request, out, days)
            }
            Command::Revoke {
                customer,
                reason,
                yes,
            } => commands::revoke::run(&ctx, &customer, cli::parse_reason(&reason), yes),
            Command::List { all, json } => commands::list::run(&ctx, all, json),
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
