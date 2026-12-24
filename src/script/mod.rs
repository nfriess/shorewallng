// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The script stage: the compiled firewall script, written from the
//! [`crate::ruleset::RuleSet`]: the script's parts, the stopped ruleset,
//! the interface up/down handling and the ruleset load.
//!
//! * `gen.rs` writes each part of the script, in the script's order;
//! * `writer.rs` is the output buffer with its indentation helpers, and
//!   copies the runtime library and the user exits into the script;
//! * `ipsets.rs` writes the ipset save, zap and load functions;
//! * `quote.rs` quotes text from the configuration for the shell.

pub mod gen;
pub mod ipsets;
pub mod quote;
pub mod writer;

pub use gen::generate_script;
