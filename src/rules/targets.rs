// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Target type flags and the initial target tables (Perl: Chains.pm `%targets`,
//! `%builtin_target`).

use crate::family::Family;
use indexmap::IndexMap;

pub const STANDARD: u32 = 0x1;
pub const NATRULE: u32 = 0x2;
pub const BUILTIN: u32 = 0x4;
pub const NONAT: u32 = 0x8;
pub const NATONLY: u32 = 0x10;
pub const REDIRECT: u32 = 0x20;
pub const ACTION: u32 = 0x40;
pub const MACRO: u32 = 0x80;
pub const LOGRULE: u32 = 0x100;
pub const NFQ: u32 = 0x200;
pub const CHAIN: u32 = 0x400;
pub const SET: u32 = 0x800;
pub const AUDIT: u32 = 0x1000;
pub const HELPER: u32 = 0x2000;
pub const NFLOG: u32 = 0x4000;
pub const INLINE: u32 = 0x8000;
pub const STATEMATCH: u32 = 0x10000;
pub const USERBUILTIN: u32 = 0x20000;
pub const INLINERULE: u32 = 0x40000;
pub const OPTIONS: u32 = 0x80000;
pub const IPTABLES: u32 = 0x100000;
pub const TARPIT: u32 = 0x200000;
pub const FILTER_TABLE: u32 = 0x1000000;
pub const MANGLE_TABLE: u32 = 0x2000000;
pub const RAW_TABLE: u32 = 0x4000000;
pub const NAT_TABLE: u32 = 0x8000000;

/// The initial `%targets` table for the address family.
// Perl: Chains.pm::initialize_chain_table
pub fn initial_targets(family: Family) -> IndexMap<String, u32> {
    let mut v: Vec<(&str, u32)> = vec![
        ("ACCEPT", STANDARD),
        ("ACCEPT+", STANDARD + NONAT),
        ("ACCEPT!", STANDARD),
        ("ADD", STANDARD + SET),
        ("AUDIT", STANDARD + AUDIT + OPTIONS),
        ("A_ACCEPT", STANDARD + AUDIT),
        ("A_ACCEPT+", STANDARD + NONAT + AUDIT),
        ("A_ACCEPT!", STANDARD + AUDIT),
        ("A_DROP", STANDARD + AUDIT),
        ("A_DROP!", STANDARD + AUDIT),
        ("NONAT", STANDARD + NONAT + NATONLY),
        ("CONTINUE", STANDARD),
        ("CONTINUE!", STANDARD),
        ("COUNT", STANDARD),
        ("DEL", STANDARD + SET),
        ("DNAT", NATRULE + OPTIONS),
        ("DNAT-", NATRULE + NATONLY),
        ("DROP", STANDARD),
        ("DROP!", STANDARD),
        ("HELPER", STANDARD + HELPER + NATONLY),
        ("INLINE", INLINERULE),
        ("LOG", STANDARD + LOGRULE + OPTIONS),
        ("NFLOG", STANDARD + LOGRULE + NFLOG + OPTIONS),
        ("NFQUEUE", STANDARD + NFQ + OPTIONS),
        ("NFQUEUE!", STANDARD + NFQ),
        ("QUEUE", STANDARD + OPTIONS),
        ("QUEUE!", STANDARD),
        ("REJECT", STANDARD + OPTIONS),
        ("REJECT!", STANDARD + OPTIONS),
        ("REDIRECT", NATRULE + REDIRECT + OPTIONS),
        ("REDIRECT-", NATRULE + REDIRECT + NATONLY),
        ("TARPIT", STANDARD + TARPIT + OPTIONS),
        ("WHITELIST", STANDARD),
    ];
    match family {
        Family::Ipv4 => {
            v.extend([("CONNMARK", STANDARD + OPTIONS), ("IPTABLES", IPTABLES), ("MARK", STANDARD + OPTIONS), ("ULOG", STANDARD + LOGRULE + NFLOG + OPTIONS)]);
        }
        Family::Ipv6 => {
            v.extend([("ULOG", STANDARD + LOGRULE + NFLOG), ("IP6TABLES", IPTABLES)]);
        }
    }
    v.into_iter().map(|(k, f)| (k.to_string(), f)).collect()
}

/// `%builtin_target`.
pub fn builtin_targets() -> IndexMap<String, u32> {
    const F: u32 = FILTER_TABLE;
    const N: u32 = NAT_TABLE;
    const M: u32 = MANGLE_TABLE;
    const R: u32 = RAW_TABLE;
    let v: &[(&str, u32)] = &[
        ("ACCEPT", F + N + M + R),
        ("ACCOUNT", M),
        ("AUDIT", F + N + M + R),
        ("CHAOS", F),
        ("CHECKSUM", M),
        ("CLASSIFY", M),
        ("CLUSTERIP", M + R),
        ("CONNMARK", M),
        ("CONNSECMARK", M),
        ("COUNT", F),
        ("CT", R),
        ("DELUDE", F),
        ("DHCPMAC", M),
        ("DNAT", N),
        ("DNETMAP", N),
        ("DROP", F + N + M + R),
        ("DSCP", M),
        ("ECHO", F),
        ("ECN", M),
        ("HL", M),
        ("IDLETIMER", 0),
        ("IPMARK", M),
        ("LOG", F + N + M + R),
        ("LOGMARK", M),
        ("MARK", F + M),
        ("MASQUERADE", N),
        ("MIRROR", F),
        ("NETMAP", N),
        ("NFLOG", M + R),
        ("NFQUEUE", F + N + M + R),
        ("NOTRACK", R),
        ("QUEUE", F),
        ("RATEEST", M),
        ("RAWDNAT", R),
        ("RAWSNAT", R),
        ("REDIRECT", N),
        ("REJECT", F + OPTIONS),
        ("RETURN", M + R),
        ("SAME", 0),
        ("SECMARK", M),
        ("SET", M + R),
        ("SNAT", N),
        ("STEAL", F + N + M + R),
        ("SYSRQ", F + N + M + R),
        ("TARPIT", F + N + M + R),
        ("TCPMSS", F + N + M + R),
        ("TCPOPTSTRIP", M),
        ("TEE", F + N + M + R),
        ("TOS", M),
        ("TPROXY", M),
        ("TRACE", R),
        ("TTL", M),
        ("ULOG", F + N + M + R),
    ];
    v.iter().map(|(k, f)| (k.to_string(), STANDARD + f)).collect()
}
