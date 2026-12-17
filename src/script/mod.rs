// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The script stage: the compiled firewall script, written from the
//! [`crate::ruleset::RuleSet`] (Perl: Compiler.pm `generate_script_1/2/3`,
//! Misc.pm `compile_stop_firewall`, Proc.pm, Providers.pm `compile_updown`,
//! Chains.pm `create_netfilter_load`).
//!
//! * `gen.rs` writes each part of the script, in Perl's order;
//! * `writer.rs` is the output buffer with Perl's indentation helpers, and
//!   copies the runtime library and the user exits into the script;
//! * `ipsets.rs` writes the ipset save, zap and load functions;
//! * `quote.rs` quotes text from the configuration for the shell.

pub mod gen;
pub mod ipsets;
pub mod quote;
pub mod writer;

pub use gen::generate_script;
