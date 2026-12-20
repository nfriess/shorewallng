// SPDX-License-Identifier: GPL-2.0-or-later
//! The matches of a rule as nftables expressions.
//!
//! Values from the configuration are written as they are (they may be shell
//! variables that the script expands), with iptables' spellings changed to
//! nftables' where they differ: port ranges `a:b` become `a-b`, lists
//! become anonymous sets (`{ 22, 80-90 }`), ICMP type names become numbers,
//! and so on.
//!
//! nftables tests a set of flags (`ct state new,related`) as "any of
//! them", but `!=` with such a list as "not exactly this value", which
//! every packet passes; so an inverted test of several flags is written as
//! a masked test (`ct state & (new|related) == 0`). The connection status,
//! which may have several flags at once, is always inverted that way.
//!
//! `-m hashlimit` and `-m connlimit` keep state per address; their rules
//! update an element of a set that the writer adds to the table
//! ([`super::sets`]). So does `-m recent`: its list is a set whose elements
//! time out after the `--seconds` of the rules that test it. `-m nfacct`
//! counts in a named counter of the table, a statement written where the
//! match is, so that it counts the packets that reach it.
//!
//! `-m set` (`+name` in an address column) looks the packet's fields up
//! in a set of the configuration (`ip saddr . th dport @name`, see
//! [`set_key`]).
//!
//! The reverse path test of `-m rpfilter` is a route lookup (`fib saddr .
//! iif oif missing`), which treats loopback, local and zero-address packets
//! as the iptables match does.

use super::names::set_name;
use super::rawtext;
use super::rules::Missing;
use super::sets::{self, Sets};
use crate::chains::matchtypes::*;
use crate::chains::{Header, Match};
use crate::family::Family;
use crate::rules::sets::{Field, SetDecl};

/// What a match needs to know about its rule and the ruleset.
pub struct Cx<'a> {
    pub family: Family,
    /// The protocol of the rule's `-p` (not inverted), as written.
    pub proto: Option<&'a str>,
    /// The rule's `-p` is left out: another match of the rule tests a
    /// header of that protocol, which tests the protocol too.
    pub proto_implied: bool,
    pub sets: &'a mut Sets,
}

/// The description of a match for the error message.
pub fn match_name(m: &Match) -> String {
    match m {
        Match::Header { opt, .. } => {
            let k = opt.key();
            format!("the match {}{}", if k.len() == 1 { "-" } else { "--" }, k)
        }
        _ => format!("the match -m {}", m.key()),
    }
}

fn not_yet(what: impl Into<String>) -> Missing {
    Missing::NotYet(what.into())
}

/// What the nftables back end does not have at all (see [`Missing::Unsupported`]).
fn refused(what: impl Into<String>) -> Missing {
    Missing::Unsupported(what.into())
}

/// nftables's `ipsec` expressions test only the reqid, the SPI and the
/// tunnel addresses of a policy.
const IPSEC_FIELDS: &str = "nftables's ipsec expressions test only the reqid, the SPI and the tunnel addresses";

/// `!= ` for an inverted test.
fn ne(invert: bool) -> &'static str {
    if invert {
        "!= "
    } else {
        ""
    }
}

/// The address family's keyword for the IP header (`ip`, `ip6`).
fn ip(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "ip",
        Family::Ipv6 => "ip6",
    }
}

/// A value or a comma list of values: a list is an anonymous set.
fn list(v: &str, each: impl Fn(&str) -> String) -> String {
    if v.contains(',') {
        format!("{{ {} }}", v.split(',').map(|x| each(x.trim())).collect::<Vec<_>>().join(", "))
    } else {
        each(v)
    }
}

/// An IPv6 address as eight hexadecimal groups, the longest run of zero
/// groups (two or more) written `::`.
fn ipv6_hex(a: std::net::Ipv6Addr) -> String {
    let g = a.segments();
    let (mut best, mut run) = ((0, 0), (0, 0));
    for (i, &x) in g.iter().enumerate() {
        if x == 0 {
            run = if run.1 == 0 { (i, 1) } else { (run.0, run.1 + 1) };
            if run.1 > best.1 {
                best = run;
            }
        } else {
            run = (0, 0);
        }
    }
    let hex = |v: &[u16]| v.iter().map(|x| format!("{:x}", x)).collect::<Vec<_>>().join(":");
    if best.1 < 2 {
        hex(&g)
    } else {
        format!("{}::{}", hex(&g[..best.0]), hex(&g[best.0 + best.1..]))
    }
}

/// An address, network or range of the configuration as nft reads it: nft
/// does not read an IPv6 address with an embedded IPv4 address
/// (`64:ff9b::192.0.2.1`), so such an address is written in hexadecimal.
fn address(v: &str) -> String {
    if !v.contains(':') || !v.contains('.') {
        return v.to_string();
    }
    if let Some((lo, hi)) = v.split_once('-') {
        return format!("{}-{}", address(lo), address(hi));
    }
    let (a, len) = match v.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (v, None),
    };
    match a.parse::<std::net::Ipv6Addr>() {
        Ok(a) => match len {
            Some(l) => format!("{}/{}", ipv6_hex(a), l),
            None => ipv6_hex(a),
        },
        Err(_) => v.to_string(),
    }
}

/// A port, or an iptables port range (`a:b`, `a:`, `:b`) as nft writes it.
fn port_range(p: &str) -> String {
    match p.split_once(':') {
        Some(("", hi)) => format!("0-{}", hi),
        Some((lo, "")) => format!("{}-65535", lo),
        Some((lo, hi)) => format!("{}-{}", lo, hi),
        None => p.to_string(),
    }
}

/// A 16-bit number (a length, an MSS), or a range `a:b` as nft writes it
/// (`a-b`); a range open at one end goes to 0 or 65535 (`1400:` is
/// `1400-65535`).
fn range(v: &str) -> String {
    match v.split_once(':') {
        Some(("", b)) => format!("0-{}", b),
        Some((a, "")) => format!("{}-65535", a),
        Some((a, b)) => format!("{}-{}", a, b),
        None => v.to_string(),
    }
}

/// The protocol numbers of the names that iptables knows without
/// /etc/protocols; any other name is written as it is.
fn protocol_number(p: &str) -> Option<&str> {
    Some(match p {
        "tcp" => "6",
        "udp" => "17",
        "udplite" => "136",
        "icmp" => "1",
        "icmpv6" | "ipv6-icmp" => "58",
        "esp" => "50",
        "ah" => "51",
        "sctp" => "132",
        "dccp" => "33",
        "mh" | "ipv6-mh" => "135",
        "gre" => "47",
        "igmp" => "2",
        "all" | "0" => return None,
        other => other,
    })
}

/// The nftables protocol with ports of an iptables protocol (`tcp` for `6`
/// and for `tcp`).
pub fn port_protocol(p: &str) -> Option<&'static str> {
    match protocol_number(p)? {
        "6" => Some("tcp"),
        "17" => Some("udp"),
        "132" => Some("sctp"),
        "33" => Some("dccp"),
        "136" => Some("udplite"),
        _ => None,
    }
}

/// The protocol with ports of the rule, for a port match.
fn ports_of(cx: &Cx, what: &str) -> Result<&'static str, Missing> {
    match cx.proto {
        Some(p) => port_protocol(p).ok_or_else(|| not_yet(format!("{} with the protocol {}", what, p))),
        None => Err(not_yet(format!("{} without a protocol", what))),
    }
}

/// The ICMP type and code of an iptables ICMP type: a number, `type/code`,
/// or a name. `any` is every type (None).
fn icmp_type(family: Family, v: &str) -> Result<Option<(String, Option<String>)>, Missing> {
    if v == "any" {
        return Ok(None);
    }
    if let Some((t, c)) = v.split_once('/') {
        return Ok(Some((t.to_string(), Some(c.to_string()))));
    }
    if v.bytes().all(|b| b.is_ascii_digit()) || v.starts_with('$') {
        return Ok(Some((v.to_string(), None)));
    }
    const V4: &[(&str, u8, Option<u8>)] = &[
        ("echo-reply", 0, None),
        ("pong", 0, None),
        ("destination-unreachable", 3, None),
        ("network-unreachable", 3, Some(0)),
        ("host-unreachable", 3, Some(1)),
        ("protocol-unreachable", 3, Some(2)),
        ("port-unreachable", 3, Some(3)),
        ("fragmentation-needed", 3, Some(4)),
        ("source-route-failed", 3, Some(5)),
        ("network-unknown", 3, Some(6)),
        ("host-unknown", 3, Some(7)),
        ("network-prohibited", 3, Some(9)),
        ("host-prohibited", 3, Some(10)),
        ("TOS-network-unreachable", 3, Some(11)),
        ("TOS-host-unreachable", 3, Some(12)),
        ("communication-prohibited", 3, Some(13)),
        ("host-precedence-violation", 3, Some(14)),
        ("precedence-cutoff", 3, Some(15)),
        ("source-quench", 4, None),
        ("redirect", 5, None),
        ("network-redirect", 5, Some(0)),
        ("host-redirect", 5, Some(1)),
        ("TOS-network-redirect", 5, Some(2)),
        ("TOS-host-redirect", 5, Some(3)),
        ("echo-request", 8, None),
        ("ping", 8, None),
        ("router-advertisement", 9, None),
        ("router-solicitation", 10, None),
        ("time-exceeded", 11, None),
        ("ttl-exceeded", 11, None),
        ("ttl-zero-during-transit", 11, Some(0)),
        ("ttl-zero-during-reassembly", 11, Some(1)),
        ("parameter-problem", 12, None),
        ("ip-header-bad", 12, Some(0)),
        ("required-option-missing", 12, Some(1)),
        ("timestamp-request", 13, None),
        ("timestamp-reply", 14, None),
        ("address-mask-request", 17, None),
        ("address-mask-reply", 18, None),
    ];
    const V6: &[(&str, u8, Option<u8>)] = &[
        ("destination-unreachable", 1, None),
        ("no-route", 1, Some(0)),
        ("communication-prohibited", 1, Some(1)),
        ("beyond-scope", 1, Some(2)),
        ("address-unreachable", 1, Some(3)),
        ("port-unreachable", 1, Some(4)),
        ("failed-policy", 1, Some(5)),
        ("reject-route", 1, Some(6)),
        ("packet-too-big", 2, None),
        ("time-exceeded", 3, None),
        ("ttl-exceeded", 3, None),
        ("ttl-zero-during-transit", 3, Some(0)),
        ("ttl-zero-during-reassembly", 3, Some(1)),
        ("parameter-problem", 4, None),
        ("bad-header", 4, Some(0)),
        ("unknown-header-type", 4, Some(1)),
        ("unknown-option", 4, Some(2)),
        ("echo-request", 128, None),
        ("ping", 128, None),
        ("echo-reply", 129, None),
        ("pong", 129, None),
        ("mld-listener-query", 130, None),
        ("mld-listener-report", 131, None),
        ("mld-listener-done", 132, None),
        ("mld-listener-reduction", 132, None),
        ("router-solicitation", 133, None),
        ("router-advertisement", 134, None),
        ("neighbour-solicitation", 135, None),
        ("neighbor-solicitation", 135, None),
        ("neighbour-advertisement", 136, None),
        ("neighbor-advertisement", 136, None),
        ("redirect", 137, None),
    ];
    let table = if family == Family::Ipv4 { V4 } else { V6 };
    match table.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(v)) {
        Some((_, t, c)) => Ok(Some((t.to_string(), c.map(|c| c.to_string())))),
        None => Err(not_yet(format!("the ICMP type {}", v))),
    }
}

/// An ICMP or ICMPv6 type test (`icmp type 8`, `icmpv6 type 1 icmpv6 code 3`).
fn icmp(family: Family, opt: Header, invert: bool, value: &str) -> Result<Option<String>, Missing> {
    let kw = match (opt, family) {
        (Header::IcmpType, Family::Ipv4) => "icmp",
        (Header::Icmpv6Type, Family::Ipv6) => "icmpv6",
        _ => return Err(not_yet(format!("the match --{} in an IPv{} rule", opt.key(), if family == Family::Ipv4 { 4 } else { 6 }))),
    };
    match icmp_type(family, value)? {
        None if invert => Err(not_yet(format!("! --{} any", opt.key()))),
        None => Ok(Some(format!("meta l4proto {}", if family == Family::Ipv4 { "1" } else { "58" }))),
        Some((t, None)) => Ok(Some(format!("{kw} type {}{}", ne(invert), t))),
        Some((t, Some(c))) if !invert => Ok(Some(format!("{kw} type {t} {kw} code {c}"))),
        Some(_) => Err(not_yet(format!("an inverted --{} with a code", opt.key()))),
    }
}

/// The nftables name of a TCP flag.
fn tcp_flag(f: TcpFlag) -> &'static str {
    match f {
        TcpFlag::Fin => "fin",
        TcpFlag::Syn => "syn",
        TcpFlag::Rst => "rst",
        TcpFlag::Psh => "psh",
        TcpFlag::Ack => "ack",
        TcpFlag::Urg => "urg",
        TcpFlag::All | TcpFlag::None => "",
    }
}

/// A list of TCP flags as `fin|syn` (iptables' ALL is the six flags,
/// NONE none: `0x0`).
fn tcp_flags(v: &[TcpFlag]) -> String {
    let mut out: Vec<&str> = Vec::new();
    for &f in v {
        match f {
            TcpFlag::All => out.extend(["fin", "syn", "rst", "psh", "ack", "urg"]),
            TcpFlag::None => {}
            f => out.push(tcp_flag(f)),
        }
    }
    out.dedup();
    if out.is_empty() {
        "0x0".to_string()
    } else {
        out.join("|")
    }
}

/// One test of the TCP header, or of the ports of the rule's protocol (a
/// port test after `-p udp` belongs to the protocol's header too).
fn tcp_opt(cx: &Cx, o: &TcpOpt) -> Result<String, Missing> {
    let eq = |invert: bool| if invert { "!=" } else { "==" };
    Ok(match o {
        TcpOpt::Syn { invert } => format!("tcp flags & (fin|syn|rst|ack) {} syn", eq(*invert)),
        TcpOpt::Flags { invert, mask, set } => {
            if mask.iter().all(|f| *f == TcpFlag::None) {
                return Err(not_yet("--tcp-flags NONE"));
            }
            format!("tcp flags & ({}) {} {}", tcp_flags(mask), eq(*invert), tcp_flags(set))
        }
        TcpOpt::Option { .. } => return Err(not_yet("the match --tcp-option")),
        TcpOpt::Port { invert, dir, ports } => {
            let side = if *dir == PortDir::Src { "sport" } else { "dport" };
            format!("{} {} {}{}", ports_of(cx, &format!("the match --{}", side))?, side, ne(*invert), list(ports, port_range))
        }
    })
}

/// The nftables names of connection states, without repeats.
fn ct_states(states: &str) -> Result<Vec<&'static str>, Missing> {
    let mut out = Vec::new();
    for s in states.split(',') {
        let n = match s.trim() {
            "NEW" => "new",
            "ESTABLISHED" => "established",
            "RELATED" => "related",
            "INVALID" => "invalid",
            "UNTRACKED" => "untracked",
            "SNAT" => "snat",
            "DNAT" => "dnat",
            other => return Err(not_yet(format!("the connection state {}", other))),
        };
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

/// A test of flags of `what` (`ct state`, `ct status`): "any of `flags`",
/// or inverted "none of them". `exact_one` says that the field always has
/// exactly one flag, so that one inverted flag can be a plain `!=`.
fn flag_test(what: &str, invert: bool, flags: &[&str], exact_one: bool) -> String {
    match (invert, flags.len()) {
        (false, _) => format!("{} {}", what, flags.join(",")),
        (true, 1) if exact_one => format!("{} != {}", what, flags[0]),
        (true, _) => format!("{} & ({}) == 0", what, flags.join("|")),
    }
}

/// A test of the connection state. iptables' SNAT and DNAT states are the
/// connection's NAT status.
fn ct_state(invert: bool, states: &str) -> Result<String, Missing> {
    let v = ct_states(states)?;
    let nat = v.iter().filter(|s| **s == "snat" || **s == "dnat").count();
    if nat == 0 {
        Ok(flag_test("ct state", invert, &v, true))
    } else if nat == v.len() {
        Ok(flag_test("ct status", invert, &v, false))
    } else {
        Err(not_yet(format!("the connection states {} (states and NAT together)", states)))
    }
}

/// A test of the connection status (`--ctstatus`).
fn ct_status(invert: bool, value: &str) -> Result<String, Missing> {
    let mut v = Vec::new();
    for s in value.split(',') {
        v.push(match s.trim() {
            "EXPECTED" => "expected",
            "SEEN_REPLY" => "seen-reply",
            "ASSURED" => "assured",
            "CONFIRMED" => "confirmed",
            other => return Err(not_yet(format!("the connection status {}", other))),
        });
    }
    Ok(flag_test("ct status", invert, &v, false))
}

/// One test of the connection tracking entry.
fn ct_test(family: Family, field: &CtField, invert: bool, value: &str) -> Result<String, Missing> {
    let n = ne(invert);
    let ip = ip(family);
    let addr = |dir: &str, side: &str| format!("ct {} {} {} {}{}", dir, ip, side, n, list(value, address));
    let port = |dir: &str, side: &str| format!("ct {} proto-{} {}{}", dir, side, n, list(value, port_range));
    Ok(match field {
        CtField::State => ct_state(invert, value)?,
        CtField::Status => ct_status(invert, value)?,
        CtField::Proto => match protocol_number(value) {
            Some(p) => format!("ct original protocol {}{}", n, p),
            None => return Err(not_yet(format!("the match --ctproto {}", value))),
        },
        CtField::OrigSrc => addr("original", "saddr"),
        CtField::OrigDst => addr("original", "daddr"),
        CtField::ReplSrc => addr("reply", "saddr"),
        CtField::ReplDst => addr("reply", "daddr"),
        CtField::OrigSrcPort => port("original", "src"),
        CtField::OrigDstPort => port("original", "dst"),
        CtField::ReplSrcPort => port("reply", "src"),
        CtField::ReplDstPort => port("reply", "dst"),
        CtField::Dir => format!("ct direction {}{}", n, value.to_ascii_lowercase()),
        CtField::Expire => return Err(not_yet("the match -m conntrack --ctexpire")),
        CtField::Other(o) => return Err(not_yet(format!("the match -m conntrack {}", o))),
    })
}

/// A number as iptables reads it (`0x` hexadecimal, `0` octal, decimal).
pub fn number(v: &str) -> Option<u32> {
    let v = v.trim();
    if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else if v.len() > 1 && v.starts_with('0') {
        u32::from_str_radix(&v[1..], 8).ok()
    } else {
        v.parse().ok()
    }
}

/// A mark test of `what` (`meta mark`, `ct mark`).
fn mark_test(what: &str, t: &MarkTest) -> String {
    match &t.mask {
        Some(mask) => format!("{} & {} {} {}", what, mask, if t.invert { "!=" } else { "==" }, t.value),
        None => format!("{} {}{}", what, ne(t.invert), t.value),
    }
}

/// The nftables name of an address type.
fn addr_kind(k: AddrKind) -> &'static str {
    match k {
        AddrKind::Unspec => "unspec",
        AddrKind::Unicast => "unicast",
        AddrKind::Local => "local",
        AddrKind::Broadcast => "broadcast",
        AddrKind::Anycast => "anycast",
        AddrKind::Multicast => "multicast",
        AddrKind::Blackhole => "blackhole",
        AddrKind::Unreachable => "unreachable",
        AddrKind::Prohibit => "prohibit",
        AddrKind::Throw => "throw",
        AddrKind::Nat => "nat",
        AddrKind::Xresolve => "xresolve",
    }
}

/// Address type tests (`fib daddr type broadcast`).
fn addrtype(opts: &[AddrTypeOpt]) -> Result<Vec<String>, Missing> {
    let iface = if opts.contains(&AddrTypeOpt::LimitIfaceIn) {
        " . iif"
    } else if opts.contains(&AddrTypeOpt::LimitIfaceOut) {
        " . oif"
    } else {
        ""
    };
    let mut out = Vec::new();
    for o in opts {
        if let AddrTypeOpt::Type { invert, side, kinds } = o {
            let names: Vec<&str> = kinds.iter().map(|k| addr_kind(*k)).collect();
            let v = if names.len() == 1 { names[0].to_string() } else { format!("{{ {} }}", names.join(", ")) };
            out.push(format!("fib {}{} type {}{}", if *side == AddrSide::Src { "saddr" } else { "daddr" }, iface, ne(*invert), v));
        }
    }
    Ok(out)
}

/// IPsec policy tests: with no policy, `meta secpath missing` (decoded,
/// `--dir in`) or `rt ipsec missing` (to be encoded, `--dir out`); with a
/// policy, `... exists` and the tests of its element (`ipsec in reqid 1`).
fn policy(family: Family, opts: &[PolicyOpt]) -> Result<Vec<String>, Missing> {
    let dir = opts.iter().find_map(|o| if let PolicyOpt::Dir(d) = o { Some(*d) } else { None }).ok_or_else(|| not_yet("-m policy without --dir"))?;
    let pol = opts.iter().find_map(|o| if let PolicyOpt::Pol(p) = o { Some(*p) } else { None }).ok_or_else(|| not_yet("-m policy without --pol"))?;
    let (presence, d) = match dir {
        PolicyDir::In => ("meta secpath", "in"),
        PolicyDir::Out => ("rt ipsec", "out"),
    };
    let mut out = vec![format!("{} {}", presence, if pol == PolicyKind::None { "missing" } else { "exists" })];
    for o in opts {
        match o {
            PolicyOpt::Dir(_) | PolicyOpt::Pol(_) => {}
            PolicyOpt::Strict | PolicyOpt::Next => return Err(refused(format!("the IPsec policy match --strict ({})", IPSEC_FIELDS))),
            PolicyOpt::Elem { invert, field, value } => {
                let what = match field {
                    IpsecField::Reqid => "reqid".to_string(),
                    IpsecField::Spi => "spi".to_string(),
                    IpsecField::TunnelSrc => format!("{} saddr", ip(family)),
                    IpsecField::TunnelDst => format!("{} daddr", ip(family)),
                    IpsecField::Proto => return Err(refused(format!("the IPsec policy match on the protocol, --proto (proto= in an IPSEC column or ipsec option; {})", IPSEC_FIELDS))),
                    IpsecField::Mode => return Err(refused(format!("the IPsec policy match on the mode, --mode (mode= in an IPSEC column or ipsec option; {})", IPSEC_FIELDS))),
                };
                if pol == PolicyKind::None {
                    return Err(not_yet("the match -m policy --pol none with an element"));
                }
                out.push(format!("ipsec {} {} {}{}", d, what, ne(*invert), address(value)));
            }
        }
    }
    Ok(out)
}

/// A rate as nft writes it (`1/second`), or None for a rate in bytes.
fn rate(r: &Rate) -> Option<String> {
    if !r.count.bytes().all(|b| b.is_ascii_digit()) || r.count.is_empty() {
        return None;
    }
    let unit = match r.unit() {
        RateUnit::Second => "second",
        RateUnit::Minute => "minute",
        RateUnit::Hour => "hour",
        RateUnit::Day => "day",
    };
    Some(format!("{}/{}", r.count, unit))
}

/// `-m limit`: `limit rate 3/minute burst 5 packets` (5 is the burst of
/// iptables when none is given).
fn limit(opts: &[LimitOpt]) -> Result<String, Missing> {
    let mut r = None;
    let mut burst = "5";
    for o in opts {
        match o {
            LimitOpt::Rate(x) => r = Some(rate(x).ok_or_else(|| not_yet("the match -m limit with a rate in bytes"))?),
            LimitOpt::Burst(b) => burst = b,
        }
    }
    let r = r.ok_or_else(|| not_yet("the match -m limit without --limit"))?;
    Ok(format!("limit rate {} burst {} packets", r, burst))
}

/// The random share of `-m statistic --mode random --probability P`, as
/// iptables draws it: a random 31-bit number below P * 2^31
/// (`numgen random mod 2147483648 < 536870912` for 0.25); every n-th packet
/// of `--mode nth --every N --packet P`, counted per rule from 0: the
/// packets whose count is P (`numgen inc mod 4 == 1`).
fn statistic(opts: &[StatisticOpt]) -> Result<String, Missing> {
    let mut mode = None;
    let (mut probability, mut every, mut packet) = (None, None, None);
    for o in opts {
        match o {
            StatisticOpt::Mode(m) => mode = Some(m),
            StatisticOpt::Probability(t) => probability = Some(t),
            StatisticOpt::Every(t) => every = Some(t),
            StatisticOpt::Packet(p) => packet = Some(p.as_str()),
        }
    }
    match (mode, probability, every) {
        (Some(StatisticMode::Random), Some(t), None) => {
            let p: f64 = t.value.parse().ok().filter(|p| (0.0..=1.0).contains(p)).ok_or_else(|| not_yet(format!("the probability {}", t.value)))?;
            let threshold = (p * 2_147_483_648.0).round() as u64;
            Ok(format!("numgen random mod 2147483648 {} {}", if t.invert { ">=" } else { "<" }, threshold))
        }
        (Some(StatisticMode::Nth), None, Some(t)) => {
            let n: u64 = t.value.parse().ok().filter(|n| *n > 0).ok_or_else(|| not_yet(format!("the match -m statistic --every {}", t.value)))?;
            let p: u64 = packet.unwrap_or("0").parse().ok().filter(|p| *p < n).ok_or_else(|| not_yet("the match -m statistic --packet"))?;
            Ok(format!("numgen inc mod {} {}{}", n, ne(t.invert), p))
        }
        _ => Err(not_yet("the match -m statistic")),
    }
}

/// The netmask of a prefix length, as an address of the family.
fn netmask(family: Family, len: &str) -> Result<String, Missing> {
    let n: u32 = len.parse().map_err(|_| not_yet(format!("the mask {}", len)))?;
    match family {
        Family::Ipv4 if n <= 32 => {
            let m: u32 = if n == 0 { 0 } else { u32::MAX << (32 - n) };
            Ok(std::net::Ipv4Addr::from(m).to_string())
        }
        Family::Ipv6 if n <= 128 => {
            let m: u128 = if n == 0 { 0 } else { u128::MAX << (128 - n) };
            Ok(std::net::Ipv6Addr::from(m).to_string())
        }
        _ => Err(not_yet(format!("the mask {}", len))),
    }
}

/// The key of an address (`ip saddr`, masked when a prefix length shorter
/// than the address is given) and its type.
fn addr_key(family: Family, side: &str, mask: Option<&str>) -> Result<(String, &'static str), Missing> {
    let full = if family == Family::Ipv4 { "32" } else { "128" };
    let ty = if family == Family::Ipv4 { "ipv4_addr" } else { "ipv6_addr" };
    let expr = match mask {
        Some(m) if m != full => format!("{} {} & {}", ip(family), side, netmask(family, m)?),
        _ => format!("{} {}", ip(family), side),
    };
    Ok((expr, ty))
}

/// `-m hashlimit`: the rate limit of the packet's bucket, an element of a
/// set named after the hashlimit table (`update @hashlimit.lograte { ip
/// saddr limit rate 1/second burst 5 packets }`).
fn hashlimit(cx: &mut Cx, opts: &[HashLimitOpt]) -> Result<String, Missing> {
    let (mut r, mut over, mut burst, mut name, mut modes) = (None, false, "5", None, None);
    let (mut srcmask, mut dstmask, mut expire, mut size) = (None, None, None, sets::DEFAULT_SIZE);
    for o in opts {
        match o {
            HashLimitOpt::Upto(x) => r = Some(x),
            HashLimitOpt::Above(x) => {
                r = Some(x);
                over = true;
            }
            HashLimitOpt::Burst(b) => burst = b,
            HashLimitOpt::Name(n) => name = Some(n.as_str()),
            HashLimitOpt::Mode(m) => modes = Some(m),
            HashLimitOpt::SrcMask(m) => srcmask = Some(m.as_str()),
            HashLimitOpt::DstMask(m) => dstmask = Some(m.as_str()),
            HashLimitOpt::HtableExpire(ms) => expire = Some(ms.parse::<u64>().map_err(|_| not_yet(format!("--hashlimit-htable-expire {}", ms)))?),
            HashLimitOpt::HtableMax(m) => size = m,
            HashLimitOpt::HtableSize(_) => {}
            HashLimitOpt::HtableGcInterval(_) => {}
        }
    }
    let r = r.ok_or_else(|| not_yet("the match -m hashlimit without a rate"))?;
    let r = rate(r).ok_or_else(|| not_yet("the match -m hashlimit with a rate in bytes"))?;
    let name = name.ok_or_else(|| not_yet("the match -m hashlimit without --hashlimit-name"))?;
    let modes = modes.filter(|m| !m.is_empty()).ok_or_else(|| not_yet("the match -m hashlimit without --hashlimit-mode"))?;
    let (mut keys, mut types) = (Vec::new(), Vec::new());
    for m in modes {
        let (k, t) = match m {
            HashMode::SrcIp => addr_key(cx.family, "saddr", srcmask)?,
            HashMode::DstIp => addr_key(cx.family, "daddr", dstmask)?,
            HashMode::SrcPort => ("th sport".to_string(), "inet_service"),
            HashMode::DstPort => ("th dport".to_string(), "inet_service"),
        };
        keys.push(k);
        types.push(t);
    }
    let timeout = sets::nft_time(expire.unwrap_or(sets::DEFAULT_EXPIRE_MS));
    let set = cx.sets.hashlimit(name, &types.join(" . "), timeout, size);
    Ok(format!("update @{} {{ {} limit rate {}{} burst {} packets }}", set, keys.join(" . "), if over { "over " } else { "" }, r, burst))
}

/// `-m connlimit`: the number of connections of the packet's address, an
/// element of a set of the rule's own (`add @connlimit.0 { ip saddr ct
/// count over 10 }`).
fn connlimit(cx: &mut Cx, opts: &[ConnLimitOpt]) -> Result<String, Missing> {
    let (mut test, mut mask, mut side) = (None, None, "saddr");
    for o in opts {
        match o {
            // at most n: matches unless the count is over n
            ConnLimitOpt::Upto(t) => test = Some((t.invert, &t.value)),
            ConnLimitOpt::Above(t) => test = Some((!t.invert, &t.value)),
            ConnLimitOpt::Mask(m) => mask = Some(m.as_str()),
            ConnLimitOpt::SAddr => side = "saddr",
            ConnLimitOpt::DAddr => side = "daddr",
        }
    }
    let (over, n) = test.ok_or_else(|| not_yet("the match -m connlimit without a limit"))?;
    let (key, ty) = addr_key(cx.family, side, mask)?;
    let set = cx.sets.connlimit(ty);
    Ok(format!("add @{} {{ {} ct count {}{} }}", set, key, if over { "over " } else { "" }, n))
}

/// `-m recent`: the test of the packet's address in the set of the list,
/// and the update of the set (`ip saddr @recent.x update @recent.x { ip
/// saddr }`). `--set` adds the address (or refreshes it) and always
/// matches; `--rcheck` tests it; `--update` tests and refreshes it;
/// `--remove` tests and deletes it. `--reap` needs nothing: the elements
/// expire by themselves.
fn recent(cx: &mut Cx, opts: &[RecentOpt]) -> Result<String, Missing> {
    let (mut list, mut cmd, mut seconds, mut side) = ("DEFAULT", None, None, "saddr");
    for o in opts {
        match o {
            RecentOpt::Name(n) => list = n.as_str(),
            RecentOpt::Cmd { invert, cmd: c } => cmd = Some((*invert, *c)),
            RecentOpt::Seconds(s) => seconds = Some(s.as_str()),
            RecentOpt::Reap => {}
            RecentOpt::Rsource => side = "saddr",
            RecentOpt::Rdest => side = "daddr",
            RecentOpt::Hitcount(_) => return Err(refused("the hit count of the recent match (-m recent --hitcount)")),
            RecentOpt::Rttl => return Err(refused("the match -m recent --rttl (a set does not keep the TTL)")),
            RecentOpt::Mask(_) => return Err(refused("the match -m recent --mask")),
        }
    }
    let (invert, cmd) = cmd.ok_or_else(|| not_yet("the match -m recent without --set, --rcheck, --update or --remove"))?;
    if seconds.is_some_and(|s| !s.bytes().all(|b| b.is_ascii_digit()) || s.is_empty()) {
        return Err(not_yet(format!("the match -m recent --seconds {}", seconds.unwrap_or_default())));
    }
    if invert && cmd != RecentCmd::Check {
        return Err(not_yet("the match -m recent with an inverted --set, --update or --remove"));
    }
    let (key, ty) = addr_key(cx.family, side, None)?;
    let test = match cmd {
        RecentCmd::Set => None,
        RecentCmd::Check | RecentCmd::Update => Some(seconds),
        // a removal does not depend on the time
        RecentCmd::Remove => None,
    };
    let (set, all) = cx.sets.recent(list, ty, test).map_err(|_| not_yet(format!("the match -m recent with different --seconds for the list {}", list)))?;
    if cmd == RecentCmd::Remove && all.len() > 1 {
        return Err(not_yet(format!("the match -m recent --remove of the list {}, which rules test with different --seconds", list)));
    }
    let updates = all.iter().map(|s| format!("update @{} {{ {} }}", s, key)).collect::<Vec<_>>().join(" ");
    Ok(match cmd {
        RecentCmd::Set => updates,
        RecentCmd::Check => format!("{} {}@{}", key, ne(invert), set),
        RecentCmd::Update => format!("{} @{} {}", key, set, updates),
        RecentCmd::Remove => format!("{} @{} delete @{} {{ {} }}", key, set, set, key),
    })
}

/// The recent list that `m` tests (`--rcheck`, `--update`) and the
/// `--seconds` it tests with, if it is such a match: what
/// [`Sets::plan_recent_test`] is told before the rules are written.
pub fn recent_test(m: &Match) -> Option<(String, Option<String>)> {
    let typed;
    let opts = match m {
        Match::Recent(opts) => opts,
        Match::Module { module, args } if module == "recent" => {
            typed = Match::of(module, args);
            match &typed {
                Match::Recent(opts) => opts,
                _ => return None,
            }
        }
        _ => return None,
    };
    let (mut list, mut seconds, mut test) = ("DEFAULT", None, false);
    for o in opts {
        match o {
            RecentOpt::Name(n) => list = n.as_str(),
            RecentOpt::Seconds(s) => seconds = Some(s.clone()),
            RecentOpt::Cmd { cmd: RecentCmd::Check | RecentCmd::Update, .. } => test = true,
            _ => {}
        }
    }
    test.then(|| (list.to_string(), seconds))
}

/// `-m nfacct`: each object's named counter (see [`Sets::counter`]).
fn nfacct(cx: &mut Cx, objects: &[String]) -> Vec<String> {
    objects.iter().map(|o| format!("counter name \"{}\"", cx.sets.counter(o))).collect()
}

/// `-m socket`: a local socket for the packet, as the iptables match finds
/// it (one bound to the wildcard address only with `--nowildcard`).
fn socket(opts: &[SocketOpt]) -> Result<Vec<String>, Missing> {
    let has = |o: SocketOpt| opts.contains(&o);
    if has(SocketOpt::RestoreSkmark) {
        return Err(not_yet("the match -m socket --restore-skmark"));
    }
    match (has(SocketOpt::Transparent), has(SocketOpt::NoWildcard)) {
        (false, false) => Ok(vec!["socket wildcard 0".to_string()]),
        (true, false) => Ok(vec!["socket transparent 1".to_string(), "socket wildcard 0".to_string()]),
        (true, true) => Ok(vec!["socket transparent 1".to_string()]),
        (false, true) => Err(not_yet("the match -m socket --nowildcard")),
    }
}

/// `-m rpfilter`: the route back to the source address goes out through
/// the interface the packet came in on (`--loose`: through any interface),
/// looked up with the packet's mark with `--validmark`.
fn rpfilter(opts: &[RpFilterOpt]) -> Result<String, Missing> {
    let has = |o: RpFilterOpt| opts.contains(&o);
    if has(RpFilterOpt::AcceptLocal) {
        return Err(not_yet("the match -m rpfilter --accept-local"));
    }
    let mut key = String::from("saddr");
    if has(RpFilterOpt::ValidMark) {
        key.push_str(" . mark");
    }
    if !has(RpFilterOpt::Loose) {
        key.push_str(" . iif");
    }
    Ok(format!("fib {} oif {}", key, if has(RpFilterOpt::Invert) { "missing" } else { "exists" }))
}

/// `-m iface` as the compiler writes it: whether the incoming or outgoing
/// interface is the loopback interface.
fn iface(opts: &[IfaceOpt]) -> Result<String, Missing> {
    match opts {
        [dir @ (IfaceOpt::DevIn | IfaceOpt::DevOut), IfaceOpt::Flag { invert, flag: IfaceFlag::Loopback }] => {
            Ok(format!("meta {}iftype {}loopback", if *dir == IfaceOpt::DevIn { "i" } else { "o" }, ne(*invert)))
        }
        _ => Err(refused("the iface match (-m iface)")),
    }
}

/// The seconds since midnight of a time of day `hh:mm[:ss]`.
fn day_seconds(t: &str) -> Option<u32> {
    let parts: Vec<u32> = t.split(':').map(|p| p.parse().ok().filter(|_| p.len() == 2)).collect::<Option<_>>()?;
    let (h, m, s) = match parts.as_slice() {
        [h, m] => (*h, *m, 0),
        [h, m, s] => (*h, *m, *s),
        _ => return None,
    };
    (h < 24 && m < 60 && s < 60).then_some(h * 3600 + m * 60 + s)
}

/// A time of day as nft reads it (`"08:00:00"`).
fn hour(secs: u32) -> String {
    format!("\"{:02}:{:02}:{:02}\"", secs / 3600, secs / 60 % 60, secs % 60)
}

/// A date of `--datestart`/`--datestop` (`YYYY[-MM[-DD[Thh[:mm[:ss]]]]]`, the
/// parts not given at their start) as nft reads it
/// (`"2020-01-01 00:00:00"`).
fn date(d: &str) -> Option<String> {
    let (day, time) = d.split_once('T').unwrap_or((d, ""));
    let mut ymd = day.split('-');
    let y: u32 = ymd.next().filter(|y| y.len() == 4)?.parse().ok()?;
    let mut part = |max: u32| -> Option<u32> {
        match ymd.next() {
            None => Some(1),
            Some(v) => v.parse().ok().filter(|n| (1..=max).contains(n)),
        }
    };
    let (mo, da) = (part(12)?, part(31)?);
    if ymd.next().is_some() {
        return None;
    }
    let mut hms = time.split(':').filter(|p| !p.is_empty());
    let mut t = [0u32; 3];
    for (i, max) in [24, 60, 60].iter().enumerate() {
        if let Some(v) = hms.next() {
            t[i] = v.parse().ok().filter(|n| n < max)?;
        }
    }
    if hms.next().is_some() {
        return None;
    }
    Some(format!("\"{:04}-{:02}-{:02} {:02}:{:02}:{:02}\"", y, mo, da, t[0], t[1], t[2]))
}

/// The nft day number (0 is Sunday) of a weekday of `--weekdays` (a name
/// or 1 to 7, 1 is Monday).
fn weekday(d: &str) -> Option<u32> {
    let n = match d {
        "Mon" | "Monday" | "1" => 1,
        "Tue" | "Tuesday" | "2" => 2,
        "Wed" | "Wednesday" | "3" => 3,
        "Thu" | "Thursday" | "4" => 4,
        "Fri" | "Friday" | "5" => 5,
        "Sat" | "Saturday" | "6" => 6,
        "Sun" | "Sunday" | "7" => 0,
        _ => return None,
    };
    Some(n)
}

/// `-m time`: `meta time` for the dates, `meta hour` for the times of
/// day, `meta day` for the weekdays. The times are UTC, as iptables
/// takes them by default: the script runs nft with the time zone UTC when
/// it loads the ruleset (nft reads times of day and dates in its own time
/// zone). A time range that passes midnight (`--timestart 22:00
/// --timestop 06:00`) tests the times outside the hours between. The days
/// of the month, the kernel's time zone and `--contiguous` with such a
/// range have no nftables form.
fn time(opts: &[TimeOpt]) -> Result<Vec<String>, Missing> {
    let mut out = Vec::new();
    let (mut start, mut stop, mut days, mut contiguous) = (None, None, None, false);
    for o in opts {
        match o {
            TimeOpt::DateStart(d) => out.push(format!("meta time >= {}", date(d).ok_or_else(|| not_yet(format!("the match -m time --datestart {}", d)))?)),
            TimeOpt::DateStop(d) => out.push(format!("meta time <= {}", date(d).ok_or_else(|| not_yet(format!("the match -m time --datestop {}", d)))?)),
            TimeOpt::TimeStart(t) => start = Some(day_seconds(t).ok_or_else(|| not_yet(format!("the match -m time --timestart {}", t)))?),
            TimeOpt::TimeStop(t) => stop = Some(day_seconds(t).ok_or_else(|| not_yet(format!("the match -m time --timestop {}", t)))?),
            TimeOpt::WeekDays(t) => days = Some(t),
            TimeOpt::MonthDays(_) => return Err(refused("the days of the month of the time match (-m time --monthdays: nftables tests only the weekday)")),
            TimeOpt::KernelTz | TimeOpt::LocalTz => return Err(refused("the time match in the kernel's time zone (-m time --kerneltz or --localtz: localtz or kerneltz in a TIME column; nftables's times are UTC here)")),
            TimeOpt::Contiguous => contiguous = true,
            TimeOpt::Utc => {}
        }
    }
    let (start, stop) = (start.unwrap_or(0), stop.unwrap_or(86399));
    if start <= stop {
        match (start, stop) {
            (0, 86399) => {}
            (0, e) => out.push(format!("meta hour <= {}", hour(e))),
            (s, 86399) => out.push(format!("meta hour >= {}", hour(s))),
            (s, e) => out.push(format!("meta hour {}-{}", hour(s), hour(e))),
        }
    } else {
        if contiguous && days.is_some() {
            return Err(refused("the time match --contiguous with weekdays and a time range that passes midnight"));
        }
        // the times from start to midnight and from midnight to stop
        if stop + 1 < start {
            out.push(format!("meta hour != {}-{}", hour(stop + 1), hour(start - 1)));
        }
    }
    if let Some(t) = days {
        let n: Vec<u32> = t.value.split(',').map(weekday).collect::<Option<_>>().ok_or_else(|| not_yet(format!("the match -m time --weekdays {}", t.value)))?;
        let v = if n.len() == 1 { n[0].to_string() } else { format!("{{ {} }}", n.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")) };
        out.push(format!("meta day {}{}", ne(t.invert), v));
    }
    Ok(out)
}

/// `-m tos --tos V/M` (the type of service byte of IPv4, the traffic
/// class of IPv6, ANDed with M, is V; M is 0xff when not given), as a raw
/// payload test: nftables has no field for the whole byte.
fn tos(family: Family, t: &MarkTest) -> Result<String, Missing> {
    let bad = || not_yet(format!("the match -m tos --tos {}{}", t.value, t.mask.as_deref().map(|m| format!("/{}", m)).unwrap_or_default()));
    let v = number(&t.value).filter(|v| *v <= 0xff).ok_or_else(bad)?;
    let m = t.mask.as_deref().map_or(Some(0xff), number).filter(|m| *m <= 0xff).ok_or_else(bad)?;
    let field = if family == Family::Ipv4 { "@nh,8,8" } else { "@nh,4,8" };
    Ok(if m == 0xff { format!("{} {}{:#x}", field, ne(t.invert), v) } else { format!("{} & {:#x} {} {:#x}", field, m, if t.invert { "!=" } else { "==" }, v) })
}

/// The nft extension header of a header name of `-m ipv6header`.
fn exthdr(h: &str) -> Option<&'static str> {
    Some(match h {
        "hop" | "hop-by-hop" | "0" => "hbh",
        "dst" | "ipv6-opts" | "60" => "dst",
        "route" | "ipv6-route" | "43" => "rt",
        "frag" | "ipv6-frag" | "44" => "frag",
        _ => return None,
    })
}

/// `-m ipv6header --soft`: the packet has each of the extension headers
/// (`exthdr frag exists`), or, inverted, none of them. Without `--soft`
/// the match tests that the packet has exactly those headers, among them
/// AH, ESP, no next header and the upper-layer protocol, which nftables
/// cannot test.
fn ipv6header(opts: &[Ipv6HeaderOpt]) -> Result<Vec<String>, Missing> {
    if !opts.contains(&Ipv6HeaderOpt::Soft) {
        return Err(refused("the HEADERS column without any: (-m ipv6header without --soft: nftables cannot test that a packet has exactly these extension headers)"));
    }
    let mut out = Vec::new();
    for o in opts {
        if let Ipv6HeaderOpt::Header(t) = o {
            for h in t.value.split(',') {
                let x = exthdr(h).ok_or_else(|| refused(format!("the extension header {} in the HEADERS column (nftables tests only hop, dst, route and frag)", h)))?;
                out.push(format!("exthdr {} {}", x, if t.invert { "missing" } else { "exists" }));
            }
        }
    }
    Ok(out)
}

/// The nftables name of a DiffServ class.
fn dscp_class(c: &str) -> String {
    match c.to_ascii_lowercase().as_str() {
        "be" => "cs0".to_string(),
        other => other.to_string(),
    }
}

/// `-m connbytes`: `ct original bytes 0-500`.
fn connbytes(opts: &[ConnBytesOpt]) -> Result<String, Missing> {
    let (mut r, mut dir, mut mode) = (None, None, None);
    for o in opts {
        match o {
            ConnBytesOpt::Range(t) => r = Some(t),
            ConnBytesOpt::Dir(d) => dir = Some(*d),
            ConnBytesOpt::Mode(m) => mode = Some(*m),
        }
    }
    let (Some(r), Some(dir), Some(mode)) = (r, dir, mode) else { return Err(not_yet("the match -m connbytes without a range, direction or mode")) };
    let dir = match dir {
        ConnBytesDir::Original => "original ",
        ConnBytesDir::Reply => "reply ",
        ConnBytesDir::Both => "",
    };
    let mode = match mode {
        ConnBytesMode::Packets => "packets",
        ConnBytesMode::Bytes => "bytes",
        ConnBytesMode::AvgPkt => "avgpkt",
    };
    let test = match r.value.split_once(':') {
        Some((lo, "")) => format!("{} {}", if r.invert { "<" } else { ">=" }, lo),
        Some((lo, hi)) => format!("{}{}-{}", ne(r.invert), lo, hi),
        None => format!("{} {}", if r.invert { "<" } else { ">=" }, r.value),
    };
    Ok(format!("ct {}{} {}", dir, mode, test))
}

/// A TTL or hop limit test.
fn ttl(what: &str, tests: &[TtlTest]) -> Vec<String> {
    tests
        .iter()
        .map(|t| {
            let op = match (t.cmp, t.invert) {
                (Cmp::Eq, false) => "",
                (Cmp::Eq, true) => "!= ",
                (Cmp::Lt, _) => "< ",
                (Cmp::Gt, _) => "> ",
            };
            format!("{} {}{}", what, op, t.value)
        })
        .collect()
}

/// The test that the packet has a protocol with ports, which a port field
/// of a set's elements needs when the rule does not test one.
pub const PORT_PROTOCOLS: &str = "meta l4proto { tcp, udp, udplite, sctp, dccp }";

/// The packet's fields that the elements of the set `decl` are compared
/// with, each field taken from the source or destination as `dirs` says
/// (as an ipset's flags do: further directions are left out): `ip saddr .
/// th dport`. An address is the family's, an interface the input or output
/// interface. With a port field, also the test that the packet has a
/// protocol with ports, unless the rule's protocol `proto` is one.
pub fn set_key(family: Family, proto: Option<&str>, decl: &SetDecl, dirs: &[SetDir]) -> Result<(String, Option<&'static str>), Missing> {
    if dirs.len() < decl.fields.len() {
        return Err(not_yet(format!("the set {} with {} of its {} fields", decl.name, dirs.len(), decl.fields.len())));
    }
    let mut key = Vec::new();
    let mut ports = false;
    for (f, d) in decl.fields.iter().zip(dirs) {
        let src = *d == SetDir::Src;
        key.push(match f {
            Field::Ipv4Addr | Field::Ipv6Addr => {
                if (*f == Field::Ipv4Addr) != (family == Family::Ipv4) {
                    return Err(not_yet(format!("the set {} of the other family's addresses", decl.name)));
                }
                format!("{} {}", ip(family), if src { "saddr" } else { "daddr" })
            }
            Field::EtherAddr => format!("ether {}", if src { "saddr" } else { "daddr" }),
            Field::InetProto => "meta l4proto".to_string(),
            Field::InetService => {
                ports = true;
                format!("th {}", if src { "sport" } else { "dport" })
            }
            Field::Mark => "meta mark".to_string(),
            Field::Ifname => if src { "iifname" } else { "oifname" }.to_string(),
        });
    }
    let dependency = (ports && proto.is_none_or(|p| port_protocol(p).is_none())).then_some(PORT_PROTOCOLS);
    Ok((key.join(" . "), dependency))
}

/// The expressions of `-m set`: the packet's fields looked up in a set of
/// the configuration (`ip saddr @blocked`, `ip saddr != @trusted`).
fn set_match(cx: &mut Cx, opts: &[SetOpt]) -> Result<Vec<String>, Missing> {
    let mut out = Vec::new();
    for o in opts {
        match o {
            SetOpt::Member { invert, name, dirs } => {
                let decl = cx.sets.declared(name).ok_or_else(|| not_yet(format!("the set {} (not declared in the sets file)", name)))?;
                let (key, dependency) = set_key(cx.family, cx.proto, decl, dirs)?;
                if let Some(d) = dependency {
                    // a packet without ports is not in the set, so it passes
                    // the inverted test
                    if *invert {
                        return Err(not_yet(format!("the match ! -m set of the set {} (a port field) in a rule without a protocol with ports", name)));
                    }
                    out.push(d.to_string());
                }
                out.push(format!("{} {}@{}", key, ne(*invert), set_name(name)));
            }
            SetOpt::Counter { .. } => return Err(Missing::Unsupported("ipset counter matches (packets= and bytes=)".to_string())),
            // nftables sets have no such options (the counters of a set
            // reference are not kept)
            SetOpt::ReturnNomatch => return Err(refused("the nomatch option of a set reference (-m set --return-nomatch)")),
            SetOpt::NoUpdateCounters => return Err(refused("the no-update-counters option of a set reference (-m set ! --update-counters)")),
            SetOpt::NoUpdateSubcounters => return Err(refused("the no-update-subcounters option of a set reference (-m set ! --update-subcounters)")),
        }
    }
    Ok(out)
}

/// The expressions of one match, written to `out`. A comment match gives
/// none: the rule writes it as its comment.
pub fn write_match(cx: &mut Cx, m: &Match, out: &mut Vec<String>) -> Result<(), Missing> {
    let family = cx.family;
    let ip = ip(family);
    match m {
        Match::Header { opt, invert, value, tcp } => {
            let n = ne(*invert);
            match opt {
                Header::In | Header::Out => {
                    let name = match value.strip_suffix('+') {
                        Some(stem) => format!("\"{}*\"", stem),
                        None => format!("\"{}\"", value),
                    };
                    out.push(format!("{} {}{}", if *opt == Header::In { "iifname" } else { "oifname" }, n, name));
                }
                Header::Source => out.push(format!("{} saddr {}{}", ip, n, list(value, address))),
                Header::Dest => out.push(format!("{} daddr {}{}", ip, n, list(value, address))),
                Header::Proto => {
                    // `-p 58 --icmpv6-type 1`: the type is part of the value
                    let (proto, icmp_type) = match value.split_once(' ') {
                        Some((p, rest)) => match rest.split_once(' ') {
                            Some(("--icmp-type", t)) if !*invert => (p, Some((Header::IcmpType, t))),
                            Some(("--icmpv6-type", t)) if !*invert => (p, Some((Header::Icmpv6Type, t))),
                            _ => return Err(not_yet(format!("the match -p {}", value))),
                        },
                        None => (value.as_str(), None),
                    };
                    match protocol_number(proto) {
                        _ if cx.proto_implied && !*invert => {}
                        Some(p) => out.push(format!("meta l4proto {}{}", n, p)),
                        None if !*invert => {}
                        None => return Err(not_yet(format!("! -p {}", value))),
                    }
                    if let Some((opt, t)) = icmp_type {
                        out.extend(icmp(family, opt, false, t)?);
                    }
                }
                Header::Dport | Header::Sport => {
                    let p = ports_of(cx, &match_name(m))?;
                    out.push(format!("{} {} {}{}", p, if *opt == Header::Dport { "dport" } else { "sport" }, n, list(value, port_range)));
                }
                Header::IcmpType | Header::Icmpv6Type => out.extend(icmp(family, *opt, *invert, value)?),
            }
            for o in tcp {
                out.push(tcp_opt(cx, o)?);
            }
        }
        Match::Tcp(opts) => {
            for o in opts {
                out.push(tcp_opt(cx, o)?);
            }
        }
        Match::Multiport(opts) => {
            for o in opts {
                match o {
                    // either port in the list: the pair of ports in a set
                    // of pairs, each with one port of the list and any port
                    // (`th sport . th dport { 53 . 0-65535, 0-65535 . 53 }`)
                    MultiportOpt::Ports(PortList { invert, dir: PortDir::Either, ports }) => {
                        let p = ports_of(cx, "the match -m multiport")?;
                        let each: Vec<String> = ports.split(',').map(|x| port_range(x.trim())).collect();
                        let pairs: Vec<String> = each.iter().map(|x| format!("{} . 0-65535", x)).chain(each.iter().map(|x| format!("0-65535 . {}", x))).collect();
                        out.push(format!("{p} sport . {p} dport {}{{ {} }}", ne(*invert), pairs.join(", ")));
                    }
                    MultiportOpt::Ports(PortList { invert, dir, ports }) => {
                        let side = if *dir == PortDir::Src { "sport" } else { "dport" };
                        let p = ports_of(cx, "the match -m multiport")?;
                        out.push(format!("{} {} {}{}", p, side, ne(*invert), list(ports, port_range)));
                    }
                    MultiportOpt::Tcp(t) => out.push(tcp_opt(cx, t)?),
                }
            }
        }
        Match::Conntrack { field, invert, value } => out.push(ct_test(family, field, *invert, value)?),
        Match::CtTests(tests) => {
            for t in tests {
                out.push(ct_test(family, &t.field, t.invert, &t.value)?);
            }
        }
        Match::State { invert, states } => out.push(ct_state(*invert, states)?),
        Match::Mark { of, tests } => {
            let what = if *of == MarkOf::Packet { "meta mark" } else { "ct mark" };
            out.extend(tests.iter().map(|t| mark_test(what, t)));
        }
        Match::AddrType(opts) => out.extend(addrtype(opts)?),
        Match::Policy(opts) => out.extend(policy(family, opts)?),
        Match::Limit(opts) => out.push(limit(opts)?),
        Match::Statistic(opts) => out.push(statistic(opts)?),
        Match::HashLimit(opts) => out.push(hashlimit(cx, opts)?),
        Match::ConnLimit(opts) => out.push(connlimit(cx, opts)?),
        Match::Comment(_) => {}
        Match::Iface(opts) => out.push(iface(opts)?),
        Match::Mac(tests) => out.extend(tests.iter().map(|t| format!("ether saddr {}{}", ne(t.invert), t.value))),
        Match::Owner(opts) => {
            for o in opts {
                out.push(match o {
                    OwnerOpt::Uid(t) => format!("meta skuid {}{}", ne(t.invert), t.value),
                    OwnerOpt::Gid(t) => format!("meta skgid {}{}", ne(t.invert), t.value),
                    OwnerOpt::SocketExists { .. } => return Err(not_yet("the match -m owner --socket-exists")),
                    OwnerOpt::SupplGroups => return Err(not_yet("the match -m owner --suppl-groups")),
                });
            }
        }
        Match::Helper(tests) => out.extend(tests.iter().map(|t| format!("ct helper {}\"{}\"", ne(t.invert), t.value))),
        Match::Length(tests) => out.extend(tests.iter().map(|t| format!("meta length {}{}", ne(t.invert), range(&t.value)))),
        Match::TcpMss(tests) => out.extend(tests.iter().map(|t| format!("tcp option maxseg size {}{}", ne(t.invert), range(&t.value)))),
        Match::IpRange(opts) => {
            for o in opts {
                let (side, t) = match o {
                    IpRangeOpt::Src(t) => ("saddr", t),
                    IpRangeOpt::Dst(t) => ("daddr", t),
                };
                out.push(format!("{} {} {}{}", ip, side, ne(t.invert), address(&t.value)));
            }
        }
        Match::Ttl(tests) if family == Family::Ipv4 => out.extend(ttl("ip ttl", tests)),
        Match::HopLimit(tests) if family == Family::Ipv6 => out.extend(ttl("ip6 hoplimit", tests)),
        Match::Dscp(opts) => {
            for o in opts {
                out.push(match o {
                    DscpOpt::Value(t) => format!("{} dscp {}{}", ip, ne(t.invert), t.value),
                    DscpOpt::Class(t) => format!("{} dscp {}{}", ip, ne(t.invert), dscp_class(&t.value)),
                });
            }
        }
        Match::ConnBytes(opts) => out.push(connbytes(opts)?),
        Match::Recent(opts) => out.push(recent(cx, opts)?),
        Match::Socket(opts) => out.extend(socket(opts)?),
        Match::RpFilter(opts) => out.push(rpfilter(opts)?),
        Match::Realm(tests) => out.extend(tests.iter().map(|t| mark_test("rt classid", t))),
        Match::Nfacct(objects) => out.extend(nfacct(cx, objects)),
        Match::Set(opts) => out.extend(set_match(cx, opts)?),
        Match::Time(opts) => out.extend(time(opts)?),
        Match::Tos(tests) => out.extend(tests.iter().map(|t| tos(family, t)).collect::<Result<Vec<_>, _>>()?),
        Match::Ipv6Header(opts) => out.extend(ipv6header(opts)?),
        Match::Physdev(_) => return Err(refused("bridge ports (-m physdev: bport zones, the physdev interface options)")),
        Match::Condition(_) => return Err(refused("the condition match (-m condition: the SWITCH column)")),
        Match::GeoIp(_) => return Err(refused("the geoip match (-m geoip: country codes as addresses)")),
        Match::Ipp2p(_) => return Err(refused("the ipp2p match (-m ipp2p)")),
        // nftables text from the configuration, as it is
        Match::Module { .. } if rawtext::nft_text(m).is_some() => out.extend(rawtext::nft_text(m)),
        // a known module whose arguments are spaced otherwise than its
        // typed form writes them (`--dir in --pol none `)
        Match::Module { module, args } => match Match::of(module, args) {
            typed @ Match::Module { .. } => return Err(not_yet(match_name(&typed))),
            typed => write_match(cx, &typed, out)?,
        },
        other => return Err(not_yet(match_name(other))),
    }
    Ok(())
}

/// Does the rule's `-p proto` go without saying: is it a protocol with
/// ports, TCP or ICMP, and does another of the rule's matches test a header
/// of that protocol (ports, TCP flags, ICMP types)?
pub fn proto_implied(proto: &str, matches: &[&Match]) -> bool {
    let headers = port_protocol(proto).is_some() || matches!(protocol_number(proto), Some("1" | "58"));
    headers && matches.iter().any(|m| match m {
        Match::Header { opt: Header::Dport | Header::Sport | Header::IcmpType | Header::Icmpv6Type, .. } => true,
        Match::Header { tcp, .. } => !tcp.is_empty(),
        Match::Multiport(_) | Match::Tcp(_) => true,
        _ => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(family: Family, proto: Option<&str>, m: Match) -> Result<String, Missing> {
        let mut sets = Sets::default();
        let mut cx = Cx { family, proto, proto_implied: false, sets: &mut sets };
        let mut out = Vec::new();
        write_match(&mut cx, &m, &mut out)?;
        Ok(out.join(" "))
    }

    fn v4(m: Match) -> String {
        write(Family::Ipv4, Some("6"), m).unwrap()
    }

    fn v6(m: Match) -> String {
        write(Family::Ipv6, Some("tcp"), m).unwrap()
    }

    #[test]
    fn statistic_shares() {
        assert_eq!(v4(Match::module("statistic", "--mode random --probability 0.25")), "numgen random mod 2147483648 < 536870912");
        assert_eq!(v6(Match::module("statistic", "--mode random --probability .5")), "numgen random mod 2147483648 < 1073741824");
        assert_eq!(v4(Match::module("statistic", "--mode random ! --probability 0.5")), "numgen random mod 2147483648 >= 1073741824");
        assert_eq!(v4(Match::module("statistic", "--mode nth --every 4 --packet 0")), "numgen inc mod 4 0");
        assert_eq!(v4(Match::module("statistic", "--mode nth --every 4 --packet 3")), "numgen inc mod 4 3");
        assert_eq!(v4(Match::module("statistic", "--mode nth --every 2")), "numgen inc mod 2 0");
        assert_eq!(v4(Match::module("statistic", "--mode nth ! --every 3 --packet 1")), "numgen inc mod 3 != 1");
        assert!(write(Family::Ipv4, None, Match::module("statistic", "--mode nth --every 2 --packet 2")).is_err());
        assert!(write(Family::Ipv4, None, Match::module("statistic", "--mode random --probability 2")).is_err());
    }

    #[test]
    fn recent_lists() {
        let mut sets = Sets::default();
        let w = |family, m: Match, sets: &mut Sets| {
            let mut cx = Cx { family, proto: None, proto_implied: false, sets };
            let mut out = Vec::new();
            write_match(&mut cx, &m, &mut out).map(|_| out.join(" "))
        };
        let r = |args: &str| Match::module("recent", args);
        assert_eq!(w(Family::Ipv4, r("--name sticky001 --set"), &mut sets).unwrap(), "update @recent.sticky001 { ip saddr }");
        assert_eq!(w(Family::Ipv4, r("--name sticky001 --update --seconds 300 --reap"), &mut sets).unwrap(), "ip saddr @recent.sticky001 update @recent.sticky001 { ip saddr }");
        assert_eq!(w(Family::Ipv4, r("--name sticky001 --remove"), &mut sets).unwrap(), "ip saddr @recent.sticky001 delete @recent.sticky001 { ip saddr }");
        assert_eq!(w(Family::Ipv4, r("--name sticky002 --rdest --set"), &mut sets).unwrap(), "update @recent.sticky002 { ip daddr }");
        assert_eq!(w(Family::Ipv4, r("--name r1 --rcheck"), &mut sets).unwrap(), "ip saddr @recent.r1");
        assert_eq!(w(Family::Ipv4, r("--name r1 ! --rcheck"), &mut sets).unwrap(), "ip saddr != @recent.r1");
        assert_eq!(w(Family::Ipv4, r("--set"), &mut sets).unwrap(), "update @recent.DEFAULT { ip saddr }");
        assert_eq!(sets.defs.iter().map(|d| (d.name.as_str(), d.timeout.as_deref())).collect::<Vec<_>>(), [("recent.sticky001", Some("300s")), ("recent.sticky002", None), ("recent.r1", None), ("recent.DEFAULT", None)]);
        // a list tested with different times; the options nftables has no
        // form of
        assert!(w(Family::Ipv4, r("--name sticky001 --rcheck --seconds 10"), &mut sets).is_err());
        assert!(w(Family::Ipv4, r("--name x --rcheck --seconds 10 --hitcount 2"), &mut sets).is_err());
        assert!(w(Family::Ipv4, r("--name x --update --rttl"), &mut sets).is_err());
        assert!(w(Family::Ipv4, r("--name x ! --update"), &mut sets).is_err());
        let mut sets = Sets::default();
        assert_eq!(w(Family::Ipv6, r("--name SSH --set --rsource"), &mut sets).unwrap(), "update @recent.SSH { ip6 saddr }");
        assert_eq!(sets.defs[0].key, "ipv6_addr");
    }

    /// MACLIST_TTL tests a list with `--seconds` and without: a set for
    /// each, and the rules that add or refresh an address write both.
    #[test]
    fn recent_lists_tested_with_different_seconds() {
        let r = |args: &str| Match::module("recent", args);
        let rules = [r("--rcheck --seconds 10 --name eth1_mac"), r("--update --name eth1_mac"), r("--set --name eth1_mac"), r("--name eth1_mac --remove")];
        assert_eq!(rules.iter().map(recent_test).collect::<Vec<_>>(), [Some(("eth1_mac".into(), Some("10".into()))), Some(("eth1_mac".into(), None)), None, None]);
        assert_eq!(recent_test(&Match::Recent(vec![RecentOpt::Cmd { invert: true, cmd: RecentCmd::Check }])), Some(("DEFAULT".into(), None)));
        assert_eq!(recent_test(&Match::i("eth0")), None);
        let mut sets = Sets::default();
        for m in &rules {
            if let Some((list, seconds)) = recent_test(m) {
                sets.plan_recent_test(&list, seconds.as_deref());
            }
        }
        let mut cx = Cx { family: Family::Ipv4, proto: None, proto_implied: false, sets: &mut sets };
        let mut w = |m: &Match| {
            let mut out = Vec::new();
            write_match(&mut cx, m, &mut out).map(|_| out.join(" "))
        };
        assert_eq!(w(&rules[0]).unwrap(), "ip saddr @recent.eth1_mac.10s");
        assert_eq!(w(&rules[1]).unwrap(), "ip saddr @recent.eth1_mac update @recent.eth1_mac.10s { ip saddr } update @recent.eth1_mac { ip saddr }");
        assert_eq!(w(&rules[2]).unwrap(), "update @recent.eth1_mac.10s { ip saddr } update @recent.eth1_mac { ip saddr }");
        assert_eq!(w(&rules[3]), Err(not_yet("the match -m recent --remove of the list eth1_mac, which rules test with different --seconds")));
        assert_eq!(w(&r("--rcheck --seconds 20 --name eth1_mac")), Err(not_yet("the match -m recent with different --seconds for the list eth1_mac")));
        assert_eq!(sets.defs.iter().map(|d| (d.name.as_str(), d.timeout.as_deref())).collect::<Vec<_>>(), [("recent.eth1_mac.10s", Some("10s")), ("recent.eth1_mac", None)]);
    }

    /// `-m nfacct` counts in a named counter where the match is.
    #[test]
    fn nfacct_objects() {
        let mut sets = Sets::default();
        let mut cx = Cx { family: Family::Ipv4, proto: Some("17"), proto_implied: false, sets: &mut sets };
        let mut out = Vec::new();
        write_match(&mut cx, &Match::module("nfacct", "--nfacct-name cnt2"), &mut out).unwrap();
        write_match(&mut cx, &Match::p("17"), &mut out).unwrap();
        write_match(&mut cx, &Match::Nfacct(vec!["cnt1".into()]), &mut out).unwrap();
        write_match(&mut cx, &Match::module("nfacct", "--nfacct-name cnt2"), &mut out).unwrap();
        assert_eq!(out.join(" "), "counter name \"nfacct.cnt2\" meta l4proto 17 counter name \"nfacct.cnt1\" counter name \"nfacct.cnt2\"");
        assert_eq!(sets.counters, ["nfacct.cnt2", "nfacct.cnt1"]);
    }

    #[test]
    fn sockets_routes_and_realms() {
        assert_eq!(v4(Match::module("socket", "")), "socket wildcard 0");
        assert_eq!(v4(Match::module("socket", "--transparent")), "socket transparent 1 socket wildcard 0");
        assert_eq!(v6(Match::module("socket", "--transparent --nowildcard")), "socket transparent 1");
        assert!(write(Family::Ipv4, None, Match::module("socket", "--restore-skmark")).is_err());
        assert_eq!(v4(Match::module("rpfilter", "--validmark --invert")), "fib saddr . mark . iif oif missing");
        assert_eq!(v6(Match::module("rpfilter", "")), "fib saddr . iif oif exists");
        assert_eq!(v4(Match::module("rpfilter", "--loose --invert")), "fib saddr oif missing");
        assert!(write(Family::Ipv4, None, Match::module("rpfilter", "--accept-local")).is_err());
        assert_eq!(v6(Match::module("realm", "--realm 2")), "rt classid 2");
        assert_eq!(v4(Match::module("realm", "! --realm 0x10/0xff")), "rt classid & 0xff != 0x10");
    }

    #[test]
    fn addresses_alone_inverted_and_lists() {
        assert_eq!(v4(Match::s("10.0.0.0/8")), "ip saddr 10.0.0.0/8");
        assert_eq!(v4(Match::d("! $address")), "ip daddr != $address");
        assert_eq!(v4(Match::s("1.2.3.4,5.6.7.0/24")), "ip saddr { 1.2.3.4, 5.6.7.0/24 }");
        assert_eq!(v6(Match::s("fe80::/10")), "ip6 saddr fe80::/10");
        assert_eq!(v6(Match::d("! ff00::/8")), "ip6 daddr != ff00::/8");
        // nft does not read an embedded IPv4 address
        assert_eq!(v6(Match::s("64:ff9b::192.0.2.1")), "ip6 saddr 64:ff9b::c000:201");
        assert_eq!(v6(Match::s("::ffff:10.0.0.0/104")), "ip6 saddr ::ffff:a00:0/104");
        assert_eq!(v6(Match::s("1:0:0:2::1.2.3.4,2001:db8:0:0:1:0:0:1")), "ip6 saddr { 1::2:0:0:102:304, 2001:db8:0:0:1:0:0:1 }");
        assert_eq!(address("$A.$B"), "$A.$B");
        assert_eq!(v4(Match::module("iprange", "--src-range 1.2.3.4-1.2.3.9")), "ip saddr 1.2.3.4-1.2.3.9");
        assert_eq!(v6(Match::module("iprange", "! --dst-range 2001:db8::1-2001:db8::9")), "ip6 daddr != 2001:db8::1-2001:db8::9");
    }

    #[test]
    fn protocols_and_ports() {
        assert_eq!(v4(Match::p("6")), "meta l4proto 6");
        assert_eq!(v4(Match::p("tcp")), "meta l4proto 6");
        assert_eq!(v6(Match::p("ipv6-icmp")), "meta l4proto 58");
        assert_eq!(v4(Match::p("! udp")), "meta l4proto != 17");
        assert_eq!(v4(Match::p("gre")), "meta l4proto 47");
        assert_eq!(v4(Match::p("all")), "");
        assert_eq!(write(Family::Ipv4, None, Match::p("! all")), Err(not_yet("! -p all")));
        assert_eq!(v4(Match::dport("22")), "tcp dport 22");
        assert_eq!(write(Family::Ipv4, Some("17"), Match::dport("67:68")).unwrap(), "udp dport 67-68");
        assert_eq!(v6(Match::sport("! 1024:")), "tcp sport != 1024-65535");
        assert_eq!(v4(Match::sport(":1023")), "tcp sport 0-1023");
        assert_eq!(write(Family::Ipv4, Some("47"), Match::dport("1")), Err(not_yet("the match --dport with the protocol 47")));
        assert_eq!(write(Family::Ipv4, None, Match::dport("1")), Err(not_yet("the match --dport without a protocol")));
        assert_eq!(v4(Match::module("multiport", "--dports 21,22,80:90")), "tcp dport { 21, 22, 80-90 }");
        assert_eq!(v6(Match::module("multiport", "! --sports 1,2")), "tcp sport != { 1, 2 }");
        assert_eq!(write(Family::Ipv4, Some("6"), Match::module("multiport", "--ports 1,2")).unwrap(), "tcp sport . tcp dport { 1 . 0-65535, 2 . 0-65535, 0-65535 . 1, 0-65535 . 2 }");
        assert_eq!(write(Family::Ipv4, Some("17"), Match::module("multiport", "! --ports 53,1000:2000")).unwrap(), "udp sport . udp dport != { 53 . 0-65535, 1000-2000 . 0-65535, 0-65535 . 53, 0-65535 . 1000-2000 }");
        let (p, d) = (Match::p("6"), Match::dport("22"));
        assert!(proto_implied("6", &[&p, &d]));
        assert!(!proto_implied("6", &[&p]));
        assert!(!proto_implied("47", &[&p, &d]));
    }

    #[test]
    fn tcp_flags_alone_and_inverted() {
        assert_eq!(v4(Match::p("tcp --syn")), "meta l4proto 6 tcp flags & (fin|syn|rst|ack) == syn");
        assert_eq!(v4(Match::p("tcp ! --syn")), "meta l4proto 6 tcp flags & (fin|syn|rst|ack) != syn");
        assert_eq!(v4(Match::p("tcp --tcp-flags ALL FIN,URG,PSH")), "meta l4proto 6 tcp flags & (fin|syn|rst|psh|ack|urg) == fin|urg|psh");
        assert_eq!(v6(Match::p("tcp --tcp-flags ALL NONE")), "meta l4proto 6 tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0");
        assert_eq!(v4(Match::p("tcp ! --tcp-flags SYN,RST SYN")), "meta l4proto 6 tcp flags & (syn|rst) != syn");
        assert_eq!(v4(Match::p("tcp --syn --sport 0")), "meta l4proto 6 tcp flags & (fin|syn|rst|ack) == syn tcp sport 0");
        // the ports after -p belong to the rule's protocol
        assert_eq!(write(Family::Ipv4, Some("udp"), Match::p("udp --dport 67:68")).unwrap(), "meta l4proto 17 udp dport 67-68");
        // an ICMP type after -p (the stopped ruleset's AllowICMPs)
        assert_eq!(v6(Match::p("58 --icmpv6-type 135")), "meta l4proto 58 icmpv6 type 135");
        assert_eq!(v4(Match::p("icmp --icmp-type 8")), "meta l4proto 1 icmp type 8");
        assert_eq!(write(Family::Ipv4, None, Match::p("icmp --foo 8")), Err(not_yet("the match -p icmp --foo 8")));
    }

    #[test]
    fn icmp_types() {
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "8")).unwrap(), "icmp type 8");
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "! 8")).unwrap(), "icmp type != 8");
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "3/4")).unwrap(), "icmp type 3 icmp code 4");
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "echo-request")).unwrap(), "icmp type 8");
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "host-unreachable")).unwrap(), "icmp type 3 icmp code 1");
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "any")).unwrap(), "meta l4proto 1");
        assert_eq!(write(Family::Ipv6, Some("58"), Match::header(Header::Icmpv6Type, "1/3")).unwrap(), "icmpv6 type 1 icmpv6 code 3");
        assert_eq!(write(Family::Ipv6, Some("58"), Match::header(Header::Icmpv6Type, "neighbour-solicitation")).unwrap(), "icmpv6 type 135");
        assert_eq!(write(Family::Ipv6, Some("58"), Match::header(Header::Icmpv6Type, "! 135")).unwrap(), "icmpv6 type != 135");
        assert_eq!(write(Family::Ipv6, Some("58"), Match::header(Header::Icmpv6Type, "nosuch")), Err(not_yet("the ICMP type nosuch")));
        assert_eq!(write(Family::Ipv4, Some("1"), Match::header(Header::IcmpType, "! 3/4")), Err(not_yet("an inverted --icmp-type with a code")));
    }

    #[test]
    fn connection_tracking() {
        let ct = |o: &str, i: bool, v: &str| v4(Match::conntrack(o, i, v));
        assert_eq!(ct("--ctstate", false, "ESTABLISHED,RELATED"), "ct state established,related");
        assert_eq!(ct("--ctstate", false, "NEW,NEW"), "ct state new");
        assert_eq!(ct("--ctstate", true, "INVALID"), "ct state != invalid");
        assert_eq!(ct("--ctstate", true, "NEW,UNTRACKED"), "ct state & (new|untracked) == 0");
        assert_eq!(ct("--ctstate", false, "DNAT"), "ct status dnat");
        assert_eq!(ct("--ctstate", true, "DNAT"), "ct status & (dnat) == 0");
        assert_eq!(write(Family::Ipv4, None, Match::state("NEW,DNAT")), Err(not_yet("the connection states NEW,DNAT (states and NAT together)")));
        assert_eq!(ct("--ctstatus", false, "EXPECTED,SEEN_REPLY"), "ct status expected,seen-reply");
        assert_eq!(ct("--ctstatus", true, "ASSURED"), "ct status & (assured) == 0");
        assert_eq!(ct("--ctorigdst", false, "1.2.3.4"), "ct original ip daddr 1.2.3.4");
        assert_eq!(ct("--ctorigdst", true, "$SW_ETH0_ADDRESS"), "ct original ip daddr != $SW_ETH0_ADDRESS");
        assert_eq!(v6(Match::conntrack("--ctreplsrc", false, "2001:db8::1"))[..], *"ct reply ip6 saddr 2001:db8::1");
        assert_eq!(ct("--ctorigdstport", false, "80:90"), "ct original proto-dst 80-90");
        assert_eq!(ct("--ctproto", false, "tcp"), "ct original protocol 6");
        assert_eq!(ct("--ctdir", false, "REPLY"), "ct direction reply");
        assert_eq!(v4(Match::module("state", "! --state ESTABLISHED,RELATED")), "ct state & (established|related) == 0");
        assert_eq!(v4(Match::module("conntrack", "--ctstate NEW --ctorigdst 1.2.3.4")), "ct state new ct original ip daddr 1.2.3.4");
    }

    #[test]
    fn marks() {
        assert_eq!(v4(Match::module("mark", "--mark 0x1/0xff")), "meta mark & 0xff == 0x1");
        assert_eq!(v4(Match::module("mark", "! --mark 0x1/0xff")), "meta mark & 0xff != 0x1");
        assert_eq!(v6(Match::module("mark", "--mark 5")), "meta mark 5");
        assert_eq!(v4(Match::module("connmark", "! --mark 2")), "ct mark != 2");
        assert_eq!(number("0x10"), Some(16));
        assert_eq!(number("010"), Some(8));
        assert_eq!(number("10"), Some(10));
        assert_eq!(number("$M"), None);
    }

    #[test]
    fn address_types_and_interfaces() {
        assert_eq!(v4(Match::module("addrtype", "--dst-type BROADCAST")), "fib daddr type broadcast");
        assert_eq!(v4(Match::module("addrtype", "! --src-type LOCAL,MULTICAST")), "fib saddr type != { local, multicast }");
        assert_eq!(v6(Match::module("addrtype", "--dst-type LOCAL --limit-iface-in")), "fib daddr . iif type local");
        assert_eq!(v4(Match::module("iface", "--dev-in --loopback")), "meta iiftype loopback");
        assert_eq!(v4(Match::module("iface", "--dev-out ! --loopback")), "meta oiftype != loopback");
        assert_eq!(write(Family::Ipv4, None, Match::module("iface", "--iface eth0 --up")), Err(refused("the iface match (-m iface)")));
        assert_eq!(v4(Match::module("mac", "--mac-source 00:11:22:33:44:55")), "ether saddr 00:11:22:33:44:55");
        assert_eq!(v4(Match::module("mac", "! --mac-source 00:11:22:33:44:55")), "ether saddr != 00:11:22:33:44:55");
    }

    #[test]
    fn ipsec_policy() {
        assert_eq!(v4(Match::module("policy", "--dir in --pol none")), "meta secpath missing");
        assert_eq!(v4(Match::module("policy", "--pol none --dir out")), "rt ipsec missing");
        assert_eq!(v4(Match::module("policy", "--dir in --pol ipsec")), "meta secpath exists");
        assert_eq!(v4(Match::module("policy", "--pol ipsec --dir out --reqid 1")), "rt ipsec exists ipsec out reqid 1");
        assert_eq!(v4(Match::module("policy", "--pol ipsec --dir in --tunnel-src 1.2.3.4")), "meta secpath exists ipsec in ip saddr 1.2.3.4");
        assert_eq!(v6(Match::module("policy", "--pol ipsec --dir out --tunnel-dst 2001:db8::1")), "rt ipsec exists ipsec out ip6 daddr 2001:db8::1");
        for (opts, what) in [("--mode tunnel", "the mode"), ("--proto esp", "the protocol"), ("--strict --mode tunnel", "--strict")] {
            let m = Match::module("policy", format!("--dir out --pol ipsec {}", opts));
            assert!(matches!(write(Family::Ipv4, None, m), Err(Missing::Unsupported(w)) if w.contains(what) && w.contains("reqid")), "{}", opts);
        }
    }

    #[test]
    fn rate_limits() {
        assert_eq!(v4(Match::module("limit", "--limit 3/min --limit-burst 7")), "limit rate 3/minute burst 7 packets");
        assert_eq!(v4(Match::module("limit", "--limit 1/sec")), "limit rate 1/second burst 5 packets");
        let mut sets = Sets::default();
        let mut cx = Cx { family: Family::Ipv4, proto: None, proto_implied: false, sets: &mut sets };
        let mut out = Vec::new();
        let m = Match::module("hashlimit", "--hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip");
        write_match(&mut cx, &m, &mut out).unwrap();
        let m = Match::module("hashlimit", "--hashlimit-above 3/min --hashlimit-name x --hashlimit-srcmask 24 --hashlimit-mode srcip,dstport --hashlimit-htable-expire 60000");
        write_match(&mut cx, &m, &mut out).unwrap();
        assert_eq!(out[0], "update @hashlimit.lograte { ip saddr limit rate 1/second burst 10 packets }");
        assert_eq!(out[1], "update @hashlimit.x { ip saddr & 255.255.255.0 . th dport limit rate over 3/minute burst 5 packets }");
        let m = Match::module("hashlimit", "--hashlimit-upto 1/sec --hashlimit-name y");
        assert_eq!(write_match(&mut cx, &m, &mut out), Err(not_yet("the match -m hashlimit without --hashlimit-mode")));
        assert_eq!(sets.defs.len(), 2);
        assert_eq!(sets.defs[1].key, "ipv4_addr . inet_service");
        assert_eq!(sets.defs[1].timeout.as_deref(), Some("60s"));
        let mut cx = Cx { family: Family::Ipv6, proto: None, proto_implied: false, sets: &mut sets };
        let m = Match::module("hashlimit", "--hashlimit-upto 2/hour --hashlimit-name z --hashlimit-dstmask 64 --hashlimit-mode dstip");
        out.clear();
        write_match(&mut cx, &m, &mut out).unwrap();
        assert_eq!(out[0], "update @hashlimit.z { ip6 daddr & ffff:ffff:ffff:ffff:: limit rate 2/hour burst 5 packets }");
        assert_eq!(sets.defs[2].key, "ipv6_addr");
    }

    #[test]
    fn connection_limits() {
        let mut sets = Sets::default();
        let mut cx = Cx { family: Family::Ipv4, proto: None, proto_implied: false, sets: &mut sets };
        let mut out = Vec::new();
        write_match(&mut cx, &Match::module("connlimit", "--connlimit-above 10"), &mut out).unwrap();
        write_match(&mut cx, &Match::module("connlimit", "! --connlimit-above 4 --connlimit-mask 24"), &mut out).unwrap();
        write_match(&mut cx, &Match::module("connlimit", "--connlimit-above 2 --connlimit-daddr"), &mut out).unwrap();
        assert_eq!(out, ["add @connlimit.0 { ip saddr ct count over 10 }", "add @connlimit.1 { ip saddr & 255.255.255.0 ct count 4 }", "add @connlimit.2 { ip daddr ct count over 2 }"]);
        assert_eq!(sets.defs.len(), 3);
    }

    #[test]
    fn other_matches() {
        assert_eq!(v4(Match::module("owner", "--uid-owner 0")), "meta skuid 0");
        assert_eq!(v4(Match::module("owner", "! --gid-owner 10-20")), "meta skgid != 10-20");
        assert_eq!(v4(Match::module("helper", "--helper ftp")), "ct helper \"ftp\"");
        assert_eq!(v4(Match::module("length", "--length 0:100")), "meta length 0-100");
        assert_eq!(v4(Match::module("tcpmss", "! --mss 1400:1500")), "tcp option maxseg size != 1400-1500");
        assert_eq!(v4(Match::module("tcpmss", "--mss 1400:")), "tcp option maxseg size 1400-65535");
        assert_eq!(v6(Match::module("length", "--length :100")), "meta length 0-100");
        assert_eq!(v4(Match::module("ttl", "--ttl-lt 5")), "ip ttl < 5");
        assert_eq!(v6(Match::module("hl", "! --hl-eq 64")), "ip6 hoplimit != 64");
        assert_eq!(v4(Match::module("dscp", "--dscp-class EF")), "ip dscp ef");
        assert_eq!(v6(Match::module("dscp", "! --dscp 0x2e")), "ip6 dscp != 0x2e");
        assert_eq!(v4(Match::module("connbytes", "--connbytes 0:500 --connbytes-dir original --connbytes-mode bytes")), "ct original bytes 0-500");
        assert_eq!(v4(Match::module("connbytes", "--connbytes 500: --connbytes-dir both --connbytes-mode packets")), "ct packets >= 500");
        assert_eq!(v4(Match::Comment("x".into())), "");
        assert_eq!(write(Family::Ipv4, None, Match::module("recent", "--name x --rcheck --hitcount 2")), Err(refused("the hit count of the recent match (-m recent --hitcount)")));
        assert_eq!(write(Family::Ipv4, None, Match::module("u32", "0>>22&0x3C@ 12>>26&0x3F=0x10")), Err(not_yet("the match -m u32")));
        // arguments spaced otherwise than the typed form writes them
        let m = Match::Module { module: "policy".into(), args: "--dir in  --pol none ".into() };
        assert_eq!(v4(m), "meta secpath missing");
    }

    /// `-m time`: dates, times of day (a range that passes midnight as the
    /// hours outside the range between), weekdays; the days of the month
    /// and the kernel's time zone are refused.
    #[test]
    fn times() {
        let w = |args: &str| write(Family::Ipv4, None, Match::module("time", args));
        assert_eq!(w("--timestart 08:00 --timestop 17:00 --weekday Mon,Tue").unwrap(), "meta hour \"08:00:00\"-\"17:00:00\" meta day { 1, 2 }");
        assert_eq!(w("--utc --timestart 08:00 --timestop 17:00").unwrap(), "meta hour \"08:00:00\"-\"17:00:00\"");
        assert_eq!(w("--timestart 08:00").unwrap(), "meta hour >= \"08:00:00\"");
        assert_eq!(w("--timestop 17:30:15").unwrap(), "meta hour <= \"17:30:15\"");
        assert_eq!(w("--timestart 22:00 --timestop 06:00").unwrap(), "meta hour != \"06:00:01\"-\"21:59:59\"");
        assert_eq!(w("--weekday Sun").unwrap(), "meta day 0");
        assert_eq!(w("! --weekday 6,7").unwrap(), "meta day != { 6, 0 }");
        assert_eq!(w("--datestart 2020-01-01 --datestop 2030-12-31T23:59").unwrap(), "meta time >= \"2020-01-01 00:00:00\" meta time <= \"2030-12-31 23:59:00\"");
        assert_eq!(w("--datestart 2020").unwrap(), "meta time >= \"2020-01-01 00:00:00\"");
        assert!(matches!(w("--datestart 2020-13"), Err(Missing::NotYet(_))));
        assert!(matches!(w("--timestart 8"), Err(Missing::NotYet(_))));
        assert!(matches!(w("--monthday 1,15"), Err(Missing::Unsupported(_))));
        assert!(matches!(w("--timestart 08:00 --kerneltz"), Err(Missing::Unsupported(_))));
        assert!(matches!(w("--timestart 22:00 --timestop 06:00 --weekday Mon --contiguous"), Err(Missing::Unsupported(_))));
        assert_eq!(w("--timestart 22:00 --timestop 06:00 --contiguous").unwrap(), "meta hour != \"06:00:01\"-\"21:59:59\"");
    }

    /// `-m tos` as a raw payload test of the IPv4 type of service byte or
    /// the IPv6 traffic class; `-m ipv6header --soft` as extension header
    /// tests.
    #[test]
    fn type_of_service_and_extension_headers() {
        assert_eq!(write(Family::Ipv4, None, Match::module("tos", "--tos 0x10/0xff")).unwrap(), "@nh,8,8 0x10");
        assert_eq!(write(Family::Ipv4, None, Match::module("tos", "! --tos 0x08")).unwrap(), "@nh,8,8 != 0x8");
        assert_eq!(write(Family::Ipv4, None, Match::module("tos", "--tos 0x10/0x1e")).unwrap(), "@nh,8,8 & 0x1e == 0x10");
        assert_eq!(write(Family::Ipv6, None, Match::module("tos", "! --tos 0x04/0xfc")).unwrap(), "@nh,4,8 & 0xfc != 0x4");
        let h = |args: &str| write(Family::Ipv6, None, Match::module("ipv6header", args));
        assert_eq!(h("--header route,frag --soft").unwrap(), "exthdr rt exists exthdr frag exists");
        assert_eq!(h("! --header hop,ipv6-opts --soft").unwrap(), "exthdr hbh missing exthdr dst missing");
        assert!(matches!(h("--header route,frag"), Err(Missing::Unsupported(_))));
        assert!(matches!(h("--header auth --soft"), Err(Missing::Unsupported(_))));
        // refused matches
        for (m, a) in [("physdev", "--physdev-in eth1"), ("condition", "--condition sw1"), ("geoip", "--src-cc US"), ("ipp2p", "--edk")] {
            assert!(matches!(write(Family::Ipv4, None, Match::module(m, a)), Err(Missing::Unsupported(_))), "{}", m);
        }
    }

    #[test]
    fn set_matches() {
        use crate::rules::sets::SetDecl;
        let decls = [SetDecl::for_test("trusted", "addr", "interval"), SetDecl::for_test("svc", "addr.inet_proto.inet_service", ""), SetDecl::for_test("ifs", "ifname", "interval"), SetDecl::for_test("macs", "ether_addr", ""), SetDecl::for_test("marks", "mark", ""), SetDecl::for_test("limit", "addr", "")];
        let write = |proto: Option<&str>, opts: Vec<SetOpt>| {
            let mut sets = Sets::with_declared(&decls);
            let mut cx = Cx { family: Family::Ipv4, proto, proto_implied: false, sets: &mut sets };
            set_match(&mut cx, &opts).map(|v| v.join(" "))
        };
        let member = |invert: bool, name: &str, dirs: &[SetDir]| SetOpt::Member { invert, name: name.into(), dirs: dirs.to_vec() };
        use SetDir::*;
        assert_eq!(write(None, vec![member(false, "trusted", &[Src])]).unwrap(), "ip saddr @.ktrusted");
        assert_eq!(write(None, vec![member(true, "trusted", &[Dst])]).unwrap(), "ip daddr != @.ktrusted");
        // more directions than fields: the first ones
        assert_eq!(write(None, vec![member(false, "trusted", &[Dst, Src])]).unwrap(), "ip daddr @.ktrusted");
        assert_eq!(write(Some("6"), vec![member(false, "svc", &[Src, Src, Dst])]).unwrap(), "ip saddr . meta l4proto . th dport @.ksvc");
        assert_eq!(write(None, vec![member(false, "svc", &[Src, Src, Dst])]).unwrap(), "meta l4proto { tcp, udp, udplite, sctp, dccp } ip saddr . meta l4proto . th dport @.ksvc");
        assert!(matches!(write(None, vec![member(true, "svc", &[Src, Src, Dst])]), Err(Missing::NotYet(_))));
        assert!(matches!(write(None, vec![member(false, "svc", &[Src])]), Err(Missing::NotYet(_))));
        assert_eq!(write(None, vec![member(false, "ifs", &[Src])]).unwrap(), "iifname @.kifs");
        assert_eq!(write(None, vec![member(false, "ifs", &[Dst])]).unwrap(), "oifname @.kifs");
        assert_eq!(write(None, vec![member(false, "macs", &[Src])]).unwrap(), "ether saddr @.kmacs");
        assert_eq!(write(None, vec![member(false, "marks", &[Src])]).unwrap(), "meta mark @.kmarks");
        // a name that nft reserves
        assert_eq!(write(None, vec![member(false, "limit", &[Src])]).unwrap(), "ip saddr @.klimit");
        // two sets: both
        assert_eq!(write(None, vec![member(false, "trusted", &[Src]), member(true, "ifs", &[Src])]).unwrap(), "ip saddr @.ktrusted iifname != @.kifs");
        assert!(matches!(write(None, vec![member(false, "nosuchset", &[Src])]), Err(Missing::NotYet(_))));
        assert!(matches!(write(None, vec![member(false, "trusted", &[Src]), SetOpt::NoUpdateCounters]), Err(Missing::Unsupported(_))));
        assert!(matches!(write(None, vec![member(false, "trusted", &[Src]), SetOpt::ReturnNomatch]), Err(Missing::Unsupported(_))));
        assert!(matches!(
            write(None, vec![member(false, "trusted", &[Src]), SetOpt::Counter { invert: false, counter: SetCounter::Packets, cmp: Cmp::Eq, value: "1".into() }]),
            Err(Missing::Unsupported(_))
        ));
    }
}
