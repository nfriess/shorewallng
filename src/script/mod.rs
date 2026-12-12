// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Phase 6: generation of the compiled firewall script (Perl: Compiler.pm
//! `generate_script_1/2/3`, Misc.pm `compile_stop_firewall`, Proc.pm, Providers.pm
//! `compile_updown`, Chains.pm `create_netfilter_load`).
//!
//! Only what the sample configurations need is ported; anything else returns an
//! explicit `Unsupported` error.

pub mod gen;
pub mod ipsets;
pub mod writer;

pub use gen::generate_script;
pub use writer::Writer;
