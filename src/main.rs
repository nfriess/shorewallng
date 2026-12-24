// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The `shorewallng` (and `shorewallng6`) program: installs the panic hook
//! and hands the command line to [`shorewallng::cli::main`].

use std::process::ExitCode;

fn main() -> ExitCode {
    // a panic cleans up, reports an internal error and exits 70
    shorewallng::cli::panic_hook::install();
    let mut args = std::env::args_os();
    let argv0 = args.next().map(|a| a.to_string_lossy().into_owned()).unwrap_or_default();
    shorewallng::cli::main(&argv0, args.collect())
}
