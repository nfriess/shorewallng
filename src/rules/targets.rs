// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Target types and the initial target tables (Perl: Chains.pm `%targets`,
//! `%builtin_target`).

use crate::family::Family;
use indexmap::IndexMap;

bitflags::bitflags! {
    /// What a target or action is, and the tables a builtin target or a
    /// user builtin may be used in (Perl: Chains.pm `%targets` values).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TargetType: u32 {
        const STANDARD = 0x1;
        const NATRULE = 0x2;
        const BUILTIN = 0x4;
        const NONAT = 0x8;
        const NATONLY = 0x10;
        const REDIRECT = 0x20;
        const ACTION = 0x40;
        const MACRO = 0x80;
        const LOGRULE = 0x100;
        const NFQ = 0x200;
        const CHAIN = 0x400;
        const SET = 0x800;
        const AUDIT = 0x1000;
        const HELPER = 0x2000;
        const NFLOG = 0x4000;
        const INLINE = 0x8000;
        const STATEMATCH = 0x10000;
        const USERBUILTIN = 0x20000;
        const INLINERULE = 0x40000;
        const OPTIONS = 0x80000;
        const IPTABLES = 0x100000;
        const TARPIT = 0x200000;
        const FILTER_TABLE = 0x1000000;
        const MANGLE_TABLE = 0x2000000;
        const RAW_TABLE = 0x4000000;
        const NAT_TABLE = 0x8000000;
    }
}

/// The initial `%targets` table for the address family.
// Perl: Chains.pm::initialize_chain_table
pub fn initial_targets(family: Family) -> IndexMap<String, TargetType> {
    use TargetType as T;
    let mut v: Vec<(&str, T)> = vec![
        ("ACCEPT", T::STANDARD),
        ("ACCEPT+", T::STANDARD | T::NONAT),
        ("ACCEPT!", T::STANDARD),
        ("ADD", T::STANDARD | T::SET),
        ("AUDIT", T::STANDARD | T::AUDIT | T::OPTIONS),
        ("A_ACCEPT", T::STANDARD | T::AUDIT),
        ("A_ACCEPT+", T::STANDARD | T::NONAT | T::AUDIT),
        ("A_ACCEPT!", T::STANDARD | T::AUDIT),
        ("A_DROP", T::STANDARD | T::AUDIT),
        ("A_DROP!", T::STANDARD | T::AUDIT),
        ("NONAT", T::STANDARD | T::NONAT | T::NATONLY),
        ("CONTINUE", T::STANDARD),
        ("CONTINUE!", T::STANDARD),
        ("COUNT", T::STANDARD),
        ("DEL", T::STANDARD | T::SET),
        ("DNAT", T::NATRULE | T::OPTIONS),
        ("DNAT-", T::NATRULE | T::NATONLY),
        ("DROP", T::STANDARD),
        ("DROP!", T::STANDARD),
        ("HELPER", T::STANDARD | T::HELPER | T::NATONLY),
        ("INLINE", T::INLINERULE),
        ("LOG", T::STANDARD | T::LOGRULE | T::OPTIONS),
        ("NFLOG", T::STANDARD | T::LOGRULE | T::NFLOG | T::OPTIONS),
        ("NFQUEUE", T::STANDARD | T::NFQ | T::OPTIONS),
        ("NFQUEUE!", T::STANDARD | T::NFQ),
        ("NFT", T::IPTABLES),
        ("QUEUE", T::STANDARD | T::OPTIONS),
        ("QUEUE!", T::STANDARD),
        ("REJECT", T::STANDARD | T::OPTIONS),
        ("REJECT!", T::STANDARD | T::OPTIONS),
        ("REDIRECT", T::NATRULE | T::REDIRECT | T::OPTIONS),
        ("REDIRECT-", T::NATRULE | T::REDIRECT | T::NATONLY),
        ("TARPIT", T::STANDARD | T::TARPIT | T::OPTIONS),
        ("WHITELIST", T::STANDARD),
    ];
    match family {
        Family::Ipv4 => {
            v.extend([("CONNMARK", T::STANDARD | T::OPTIONS), ("IPTABLES", T::IPTABLES), ("MARK", T::STANDARD | T::OPTIONS), ("ULOG", T::STANDARD | T::LOGRULE | T::NFLOG | T::OPTIONS)]);
        }
        Family::Ipv6 => {
            v.extend([("ULOG", T::STANDARD | T::LOGRULE | T::NFLOG), ("IP6TABLES", T::IPTABLES)]);
        }
    }
    v.into_iter().map(|(k, f)| (k.to_string(), f)).collect()
}

/// `%builtin_target`.
pub fn builtin_targets() -> IndexMap<String, TargetType> {
    use TargetType as T;
    const F: T = T::FILTER_TABLE;
    const N: T = T::NAT_TABLE;
    const M: T = T::MANGLE_TABLE;
    const R: T = T::RAW_TABLE;
    const NONE: T = T::empty();
    let v: &[(&str, T)] = &[
        ("ACCEPT", F | N | M | R),
        ("ACCOUNT", M),
        ("AUDIT", F | N | M | R),
        ("CHAOS", F),
        ("CHECKSUM", M),
        ("CLASSIFY", M),
        ("CLUSTERIP", M | R),
        ("CONNMARK", M),
        ("CONNSECMARK", M),
        ("COUNT", F),
        ("CT", R),
        ("DELUDE", F),
        ("DHCPMAC", M),
        ("DNAT", N),
        ("DNETMAP", N),
        ("DROP", F | N | M | R),
        ("DSCP", M),
        ("ECHO", F),
        ("ECN", M),
        ("HL", M),
        ("IDLETIMER", NONE),
        ("IPMARK", M),
        ("LOG", F | N | M | R),
        ("LOGMARK", M),
        ("MARK", F | M),
        ("MASQUERADE", N),
        ("MIRROR", F),
        ("NETMAP", N),
        ("NFLOG", M | R),
        ("NFQUEUE", F | N | M | R),
        ("NOTRACK", R),
        ("QUEUE", F),
        ("RATEEST", M),
        ("RAWDNAT", R),
        ("RAWSNAT", R),
        ("REDIRECT", N),
        ("REJECT", F | T::OPTIONS),
        ("RETURN", M | R),
        ("SAME", NONE),
        ("SECMARK", M),
        ("SET", M | R),
        ("SNAT", N),
        ("STEAL", F | N | M | R),
        ("SYSRQ", F | N | M | R),
        ("TARPIT", F | N | M | R),
        ("TCPMSS", F | N | M | R),
        ("TCPOPTSTRIP", M),
        ("TEE", F | N | M | R),
        ("TOS", M),
        ("TPROXY", M),
        ("TRACE", R),
        ("TTL", M),
        ("ULOG", F | N | M | R),
    ];
    v.iter().map(|(k, f)| (k.to_string(), T::STANDARD | *f)).collect()
}
