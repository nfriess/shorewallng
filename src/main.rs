// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.

use shorewallng::compiler;
use shorewallng::context::Ctx;
use shorewallng::diag::{Diag, ErrorKind};
use shorewallng::options::{parse_args, Parsed, USAGE};
use shorewallng::system::RealSystem;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let argv0 = args.next().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
    let opts = match parse_args(&argv0, args) {
        Ok(Parsed::Help) => {
            print!("{}", USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("shorewallng {}", shorewallng::VERSION);
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Run(o)) => o,
        Err(e) => {
            eprintln!("shorewallng: {}", e);
            if e.kind() == Some(ErrorKind::Usage) {
                eprint!("{}", USAGE);
                return ExitCode::from(2);
            }
            return ExitCode::from(1);
        }
    };
    let diag = Diag::new(opts.verbosity);
    let mut ctx = Ctx::new(opts, Box::new(RealSystem), diag);
    match compiler::compile(&mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("   ERROR: {}", e);
            ExitCode::from(1)
        }
    }
}
