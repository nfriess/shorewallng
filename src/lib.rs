// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! shorewallng: a Rust port of the Shorewall 5.2.9 compiler.

pub mod chains;
pub mod cli;
pub mod compiler;
pub mod config;
pub mod context;
pub mod diag;
pub mod domatch;
pub mod family;
pub mod ipaddrs;
pub mod matches;
pub mod options;
pub mod providers;
pub mod rtvars;
pub mod rules;
pub mod script;
pub mod system;
pub mod tc;
pub mod zones;

/// Version string used in messages.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
