// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! shorewallng: a firewall compiler for netfilter (nftables or iptables)
//! and its command-line interface.

// The test-case reader (tests/support/cases.rs) is shared by the unit tests
// and the integration tests and names the crate as `shorewallng` in both.
#[cfg(test)]
extern crate self as shorewallng;

/// A regular expression with a fixed pattern, compiled the first time it is
/// used and kept for the life of the process. Gives a `&'static Regex`.
/// The pattern is a literal; an invalid one panics on first use.
macro_rules! static_re {
    ($pat:expr) => {{
        static RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
        $crate::static_re_init(&RE, $pat)
    }};
}

/// The body of [`static_re!`], one copy for every pattern: each use adds
/// only its cell and a call (binary size).
#[inline(never)]
pub(crate) fn static_re_init(cell: &'static std::sync::OnceLock<regex_lite::Regex>, pat: &'static str) -> &'static regex_lite::Regex {
    // invariant: `pat` is a string literal at the call site; every pattern is
    // compiled by the tests that reach it, and an invalid one fails there
    cell.get_or_init(|| regex_lite::Regex::new(pat).expect("valid regex"))
}

pub mod backend;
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
pub mod proto;
pub mod providers;
pub mod rtvars;
pub mod rules;
pub mod ruleset;
pub mod script;
pub mod system;
pub mod tc;
pub mod zones;

/// Version string used in messages.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
