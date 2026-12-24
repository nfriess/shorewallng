// SPDX-License-Identifier: GPL-2.0-or-later
//! The target of a rule as nftables statements and a verdict.
//!
//! A target that stops the packet or jumps becomes a verdict (`accept`,
//! `drop`, `return`, `reject with ...`, `queue ...`, `jump c`, `goto c`);
//! one that lets the packet go on becomes a statement (`log ...`,
//! `meta mark set ...`, `tcp option maxseg size set rt mtu`). Every rule
//! counts the packets that reach its target: `counter` comes after the
//! matches, before the target's statements and verdict, as iptables
//! counts the packets of every rule. A rule without a target has only the
//! counter.
//!
//! Mark changes are written with constants: a mask of iptables'
//! `--set-mark value/mask` is turned into the AND of the statement
//! (`meta mark set meta mark & 0xffffff00 | 0x1`), so the value and the mask
//! must be numbers.
//!
//! Copying part of a mark between the packet and its connection (CONNMARK
//! `--save-mark`/`--restore-mark` with `--mask`) combines two values known
//! only at run time, which needs a kernel that computes with two registers
//! (the NFT_REG_BITWISE capability). With it, the copy is one statement
//! (`meta mark set meta mark & 0xffffff00 | ct mark & 0xff`). Without it,
//! the rule jumps to a chain of the writer's own for the mask
//! (`mark/restore-ff`, `mark/save-ff`) with one rule for each value that
//! the rules of the configuration can give the bits of the mask
//! ([`super::marks`]), with constants only:
//! `ct mark & 0xff == 0x2 meta mark set meta mark & 0xffffff00 | 0x2`.
//! A value that another program gives a mark is not copied. When a rule
//! gives those bits a value that is known only when the packet passes
//! (IPMARK's bits from the address, a shell variable, nftables text), the
//! copy needs NFT_REG_BITWISE, and the compile stops naming that rule.
//!
//! IPMARK takes the mark from the address with a shift and masks; an IPv6
//! address gives its last 32 bits, as with iptables. CLASSIFY sets the
//! packet's priority to the class (`meta priority set 0x10010` for `1:10`).
//! TPROXY jumps to a chain of the writer's own for the target, which gives
//! the packet to the local socket, sets the mark and accepts it, or drops it
//! when no socket takes it, as iptables' TPROXY does.
//!
//! The NAT targets become `snat`, `dnat`, `masquerade` and `redirect`
//! statements with the same addresses, ports and flags. NETMAP becomes
//! `dnat prefix to` in a chain that the PREROUTING or OUTPUT chain reaches
//! and `snat prefix to` in one that INPUT or POSTROUTING reaches
//! ([`Place::nat`]).
//!
//! The CT target is written in two places ([`Place::conntrack`]). In the
//! chains of the raw table, which run before connection tracking,
//! `--notrack` becomes `notrack` and `--zone` `ct zone set`. A helper and
//! the connection events can only be given to a connection once it is
//! tracked, so they are set in a copy of the raw table's chains that runs
//! just after connection tracking (`ct helper set` with the helper object of
//! the table, `ct event set`). In the raw chains, such a CT target becomes
//! `ct zone set 0`, which leaves the connection in the default zone but, as
//! iptables' CT target does, makes the later CT targets that the packet
//! meets do nothing: the first one wins.

use super::marks::{Unlisted, MAX_VALUES};
use super::matches::{number, port_protocol, set_key};
use super::names::{chain_name, conntrack_chain_name, set_name};
use super::rules::{Body, Missing, Place, Side, Text};
use super::sets::Sets;
use super::strings::{self, Kind};
use crate::chains::targettypes::*;
use crate::chains::matchtypes::SetDir;
use crate::chains::{Chains, Header, Jump, Match, Rule, Table, Target};
use crate::family::Family;

fn not_yet(what: impl Into<String>) -> Missing {
    Missing::NotYet(what.into())
}

/// What the nftables back end does not have at all (see [`Missing::Unsupported`]).
fn refused(what: impl Into<String>) -> Missing {
    Missing::Unsupported(what.into())
}

/// The TOS target `--set-tos V/M` (the bits of M cleared, then V XORed in;
/// M is 0xff when not given): nftables has no field for the whole type of
/// service byte, so it is written as the DSCP and ECN fields that M covers
/// whole, when V has no bits outside M (`ip dscp set 0x4 ip ecn set
/// not-ect`). Other masks would need arithmetic on the field.
fn tos(family: Family, v: &str) -> Result<String, Missing> {
    let (value, mask) = v.split_once('/').unwrap_or((v, "0xff"));
    let (Some(value), Some(mask)) = (number(value).filter(|n| *n <= 0xff), number(mask).filter(|n| *n <= 0xff)) else { return Err(not_yet(format!("the target TOS --set-tos {}", v))) };
    let ip = if family == Family::Ipv4 { "ip" } else { "ip6" };
    let ecn = |e: u32| ["not-ect", "ect1", "ect0", "ce"][e as usize & 3];
    match mask {
        _ if value & !mask != 0 => Err(refused(format!("TOS({}) (the value has bits outside the mask; nftables cannot change part of a header field)", v))),
        0xff => Ok(format!("{} dscp set {:#x} {} ecn set {}", ip, value >> 2, ip, ecn(value))),
        0xfc => Ok(format!("{} dscp set {:#x}", ip, value >> 2)),
        0x03 => Ok(format!("{} ecn set {}", ip, ecn(value))),
        0 => Ok(String::new()),
        _ => Err(refused(format!("TOS({}) with a mask that covers neither the whole DSCP field (0xfc) nor the whole ECN field (0x03) (nftables cannot change part of a header field)", v))),
    }
}

/// The SECMARK target: the security context of the packet, set from a
/// secmark object of the table that holds the context
/// (`meta secmark set "secmark.0"`). Secmark objects need SELinux in the
/// kernel (NFT_SECMARK).
fn secmark(context: &str, text: Text, sets: &mut Sets) -> Result<String, Missing> {
    if !text.secmark {
        return Err(refused("SECMARK on this kernel: it needs secmark objects (NFT_SECMARK, nftables Secmark Objects), which the kernel or nft does not have"));
    }
    if context.is_empty() || context.contains(['"', '\\', '$', '`']) || !context.is_ascii() {
        return Err(not_yet(format!("the target SECMARK --selctx {}", context)));
    }
    Ok(format!("meta secmark set \"{}\"", sets.secmark(context)))
}

/// The nftables name of an iptables log level, as a configuration gives it (a
/// number or a syslog name).
fn log_level(level: &str) -> Option<&'static str> {
    Some(match level {
        "0" | "emerg" | "panic" => "emerg",
        "1" | "alert" => "alert",
        "2" | "crit" => "crit",
        "3" | "err" | "error" => "err",
        "4" | "warning" | "warn" => "warn",
        "5" | "notice" => "notice",
        "6" | "info" => "info",
        "7" | "debug" => "debug",
        _ => return None,
    })
}

/// The log prefix, as ` prefix "..."`; it is also kept in `body.literals`
/// when it is text from the configuration.
fn prefix(p: &Option<String>, kind: Kind, text: Text, body: &mut Body) -> Result<String, Missing> {
    let Some(prefix) = p else { return Ok(String::new()) };
    let inner = strings::nft_string(prefix, kind, text.log_prefix_max).map_err(|c| Missing::Refused(kind, c))?;
    if kind != Kind::ExpandedLogPrefix {
        body.literals.push(inner.to_string());
    }
    Ok(format!(" prefix {}", strings::quoted(inner, kind, text.script)))
}

/// The log statement of a LOG target.
fn log(l: &LogTarget, kind: Kind, text: Text, body: &mut Body) -> Result<String, Missing> {
    let mut part = String::from("log");
    part.push_str(&prefix(&l.prefix, kind, text, body)?);
    if let Some(level) = &l.level {
        let n = log_level(level).ok_or_else(|| not_yet(format!("the log level {}", level)))?;
        part.push_str(&format!(" level {}", n));
    }
    let has = |f: LogFlag| l.flags.contains(&f);
    let tcp: Vec<&str> = [(LogFlag::TcpSequence, "sequence"), (LogFlag::TcpOptions, "options")].iter().filter(|(f, _)| has(*f)).map(|(_, n)| *n).collect();
    if !tcp.is_empty() {
        part.push_str(&format!(" flags tcp {}", tcp.join(",")));
    }
    for (f, n) in [(LogFlag::IpOptions, "ip options"), (LogFlag::Uid, "skuid"), (LogFlag::MacDecode, "ether")] {
        if has(f) {
            part.push_str(&format!(" flags {}", n));
        }
    }
    Ok(part)
}

/// The log statement of an NFLOG target: the packet goes to the netlink
/// log group (`log group 1 prefix "..." snaplen 64`). `--nflog-range`,
/// which the kernel ignores, is left out.
fn nflog(n: &NflogTarget, kind: Kind, text: Text, body: &mut Body) -> Result<String, Missing> {
    let mut part = format!("log group {}", n.group.as_deref().unwrap_or("0"));
    part.push_str(&prefix(&n.prefix, kind, text, body)?);
    if let Some(NflogLen::Size(s)) = &n.len {
        part.push_str(&format!(" snaplen {}", s));
    }
    if let Some(t) = &n.threshold {
        part.push_str(&format!(" queue-threshold {}", t));
    }
    Ok(part)
}

/// The reply of a REJECT target (`with icmp host-prohibited`); none for
/// the default reply (port unreachable).
fn reject(family: Family, with: Option<&str>) -> Result<String, Missing> {
    let Some(with) = with else { return Ok("reject".to_string()) };
    if with == "tcp-reset" {
        return Ok("reject with tcp reset".to_string());
    }
    let reply = match family {
        Family::Ipv4 => match with {
            "icmp-net-unreachable" | "net-unreach" => "net-unreachable",
            "icmp-host-unreachable" | "host-unreach" => "host-unreachable",
            "icmp-port-unreachable" | "port-unreach" => "port-unreachable",
            "icmp-proto-unreachable" | "proto-unreach" => "prot-unreachable",
            "icmp-net-prohibited" | "net-prohib" => "net-prohibited",
            "icmp-host-prohibited" | "host-prohib" => "host-prohibited",
            "icmp-admin-prohibited" | "admin-prohib" => "admin-prohibited",
            _ => return Err(not_yet(format!("REJECT --reject-with {}", with))),
        },
        Family::Ipv6 => match with {
            "icmp6-no-route" | "no-route" => "no-route",
            "icmp6-adm-prohibited" | "adm-prohibited" => "admin-prohibited",
            "icmp6-addr-unreachable" | "addr-unreach" => "addr-unreachable",
            "icmp6-port-unreachable" | "port-unreach" => "port-unreachable",
            "icmp6-policy-fail" | "policy-fail" => "policy-fail",
            "icmp6-reject-route" | "reject-route" => "reject-route",
            _ => return Err(not_yet(format!("REJECT --reject-with {}", with))),
        },
    };
    Ok(format!("reject with {} {}", if family == Family::Ipv4 { "icmp" } else { "icmpv6" }, reply))
}

/// The verdict of an NFQUEUE target (`queue num 1-3 bypass,fanout`).
fn nfqueue(opts: &[NfqueueOpt]) -> String {
    let mut num = "0".to_string();
    let mut flags = Vec::new();
    for o in opts {
        match o {
            NfqueueOpt::Num(n) => num = n.clone(),
            NfqueueOpt::Balance(b) => num = b.replacen(':', "-", 1),
            NfqueueOpt::Bypass => flags.push("bypass"),
            NfqueueOpt::CpuFanout => flags.push("fanout"),
        }
    }
    if flags.is_empty() {
        format!("queue num {}", num)
    } else {
        format!("queue num {} {}", num, flags.join(","))
    }
}

/// A mark change of `what` (`meta mark`, `ct mark`) that sets the bits of
/// `mask` to `value`, as the statement nftables needs: with a constant
/// mask, the mark is ANDed with the inverse of the mask and ORed with the
/// value.
fn set_mark(what: &str, v: &str) -> Result<String, Missing> {
    let Some((value, mask)) = v.split_once('/') else { return Ok(format!("{} set {}", what, v)) };
    let (Some(value), Some(mask)) = (number(value), number(mask)) else { return Err(not_yet(format!("the mark {} (not a number)", v))) };
    Ok(match (value, !mask) {
        (v, 0) => format!("{} set {:#x}", what, v),
        (0, keep) => format!("{} set {} & {:#x}", what, what, keep),
        (v, keep) => format!("{} set {} & {:#x} | {:#x}", what, what, keep, v),
    })
}

/// Which way a mark is copied with a mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkCopy {
    /// From the packet to its connection (`--save-mark`).
    Save,
    /// From the connection to the packet (`--restore-mark`).
    Restore,
}

/// CONNMARK `--save-mark`/`--restore-mark` with the mask `mask` (see the
/// module documentation): one statement when the kernel computes with two
/// registers (`bitwise`), else a jump to the chain of the mask, with one
/// rule per value of the masked bits.
fn copy_mark(copy: MarkCopy, mask: &str, bitwise: bool, sets: &mut Sets) -> Result<String, Missing> {
    let (from, to, op, option) = match copy {
        MarkCopy::Save => ("meta mark", "ct mark", "save", "--save-mark"),
        MarkCopy::Restore => ("ct mark", "meta mark", "restore", "--restore-mark"),
    };
    let m = number(mask).ok_or_else(|| not_yet(format!("the target CONNMARK --mask {} (not a number)", mask)))?;
    if m == u32::MAX {
        return Ok(format!("{} set {}", to, from));
    }
    if m == 0 {
        return Ok(String::new());
    }
    if bitwise {
        return Ok(format!("{} set {} & {:#x} | {} & {:#x}", to, to, !m, from, m));
    }
    let values = match sets.marks.as_mut().map(|v| v.values(m)) {
        Some(Ok(values)) => values,
        None => return Err(not_yet(format!("the target CONNMARK {} --mask {:#x} (the values of the marks were not looked for)", option, m))),
        Some(Err(why)) => {
            let reason = match why {
                Unlisted::Unknown(by) => format!("a rule gives those bits a value that is known only when the packet passes ({})", by),
                Unlisted::TooMany => format!("those bits can hold more than {} values", MAX_VALUES),
            };
            return Err(Missing::Unsupported(format!(
                "the target CONNMARK {} --mask {:#x} on this kernel: {}; copying them needs a kernel and nft with two-register bitwise operations (NFT_REG_BITWISE)",
                option, m, reason
            )));
        }
    };
    let name = sets.chain(&format!("mark/{}-{:x}", op, m), || {
        values
            .iter()
            .map(|v| match v {
                0 => format!("{} & {:#x} == 0x0 counter {} set {} & {:#x}", from, m, to, to, !m),
                v => format!("{} & {:#x} == {:#x} counter {} set {} & {:#x} | {:#x}", from, m, v, to, to, !m, v),
            })
            .collect()
    });
    Ok(format!("jump {}", name))
}

/// The IPMARK target: the mark from the source or destination address
/// (the last 32 bits of an IPv6 address), shifted right and masked:
/// `meta mark set @nh,96,32 >> 8 & 0xff | 0x100`.
fn ipmark(family: Family, opts: &[IpmarkOpt]) -> Result<String, Missing> {
    let (mut dir, mut and, mut or, mut shift) = (None, u32::MAX, 0, 0);
    let num = |v: &str| number(v).ok_or_else(|| not_yet(format!("the target IPMARK with {} (not a number)", v)));
    for o in opts {
        match o {
            IpmarkOpt::Addr(d) => dir = Some(*d),
            IpmarkOpt::AndMask(v) => and = num(v)?,
            IpmarkOpt::OrMask(v) => or = num(v)?,
            IpmarkOpt::Shift(v) => shift = num(v)?,
        }
    }
    let dir = dir.ok_or_else(|| not_yet("the target IPMARK without --addr"))?;
    if shift > 31 {
        return Err(not_yet(format!("the target IPMARK --shift {}", shift)));
    }
    // the bit offset of the address's last 32 bits in the network header
    let offset = match (family, dir) {
        (Family::Ipv4, SetDir::Src) => 96,
        (Family::Ipv4, SetDir::Dst) => 128,
        (Family::Ipv6, SetDir::Src) => 160,
        (Family::Ipv6, SetDir::Dst) => 288,
    };
    let mut expr = format!("@nh,{},32", offset);
    if shift > 0 {
        expr.push_str(&format!(" >> {}", shift));
    }
    if and != u32::MAX {
        expr.push_str(&format!(" & {:#x}", and));
    }
    if or != 0 {
        expr.push_str(&format!(" | {:#x}", or));
    }
    Ok(format!("meta mark set {}", expr))
}

/// The CLASSIFY target: the class `major:minor` (hexadecimal, as tc
/// writes it) as the packet's priority, a number (nft does not read
/// `1:10` there).
fn classify(class: &str) -> Result<String, Missing> {
    let n = class
        .split_once(':')
        .and_then(|(major, minor)| Some((u32::from_str_radix(major, 16).ok()?, u32::from_str_radix(minor, 16).ok()?)))
        .filter(|(major, minor)| *major <= 0xffff && *minor <= 0xffff)
        .ok_or_else(|| not_yet(format!("the target CLASSIFY --set-class {}", class)))?;
    Ok(format!("meta priority set {:#x}", n.0 << 16 | n.1))
}

/// The TPROXY target of a rule with the matches `matches`: a jump to the
/// writer's chain for it (see the module documentation). nft needs the
/// protocol in the rule with the `tproxy` statement, so the rule must
/// test one protocol with ports.
fn tproxy(family: Family, t: &TproxyTarget, matches: &[Match], sets: &mut Sets) -> Result<String, Missing> {
    let proto = rule_protocol(matches)
        .and_then(port_protocol)
        .filter(|p| *p == "tcp" || *p == "udp")
        .ok_or_else(|| not_yet("the target TPROXY without -p tcp or -p udp"))?;
    let port = number(&t.port).filter(|p| *p <= 0xffff).ok_or_else(|| not_yet(format!("the target TPROXY --on-port {}", t.port)))?;
    let to = match (&t.ip, family) {
        (None, _) => format!(":{}", port),
        (Some(ip), Family::Ipv4) => format!("{}:{}", ip, port),
        (Some(ip), Family::Ipv6) => format!("[{}]:{}", ip, port),
    };
    if t.ip.as_ref().is_some_and(|ip| !ip.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_ipv4() == (family == Family::Ipv4))) {
        return Err(not_yet(format!("the target TPROXY --on-ip {}", t.ip.as_deref().unwrap_or_default())));
    }
    let mut take = format!("meta l4proto {} counter tproxy to {}", proto, to);
    if let Some(m) = &t.mark {
        take.push(' ');
        take.push_str(&set_mark("meta mark", m)?);
    }
    take.push_str(" accept");
    let n = sets.chains.iter().filter(|(n, _)| n.starts_with("tproxy/")).count();
    let existing = sets.chains.iter().find(|(n, rules)| n.starts_with("tproxy/") && rules[0] == take).map(|(n, _)| n.clone());
    let name = match existing {
        Some(n) => n,
        None => sets.chain(&format!("tproxy/{}", n), || vec![take, "counter drop".to_string()]),
    };
    Ok(format!("jump {}", name))
}

/// The protocol of a rule's matches (`-p`, not inverted), as written.
fn rule_protocol(matches: &[Match]) -> Option<&str> {
    matches.iter().find_map(|m| match m {
        Match::Header { opt: Header::Proto, invert: false, value, .. } => Some(value.as_str()),
        _ => None,
    })
}

/// The SET target (ADD, DEL, the dynamic blacklist) of a rule with the
/// matches `matches`: the packet's fields added to a set of the
/// configuration (`add @s { ip saddr }`), with a timeout
/// (`update @s { ip saddr timeout 3600s }`: `--exist`, which also renews
/// the timeout of an element that is there), or deleted from it
/// (`delete @s { ip saddr }`).
fn set_update(family: Family, matches: &[Match], u: &SetUpdate, sets: &Sets) -> Result<String, Missing> {
    let decl = sets.declared(&u.name).ok_or_else(|| not_yet(format!("the set {} (not declared in the sets file)", u.name)))?;
    let (key, dependency) = set_key(family, rule_protocol(matches), decl, &u.dirs)?;
    let mut timeout = String::new();
    let mut exist = false;
    for o in &u.opts {
        match o {
            SetUpdateOpt::Exist => exist = true,
            SetUpdateOpt::Timeout(t) => timeout = format!(" timeout {}s", t),
        }
    }
    let verb = match (u.add, exist) {
        (false, _) => "delete",
        (true, true) => "update",
        (true, false) => "add",
    };
    let update = format!("{} @{} {{ {}{} }}", verb, set_name(&u.name), key, timeout);
    Ok(match dependency {
        Some(d) => format!("{} {}", d, update),
        None => update,
    })
}

/// The DSCP target: `ip dscp set 0x2e`, `ip6 dscp set ef`.
fn dscp(family: Family, d: &DscpSet) -> String {
    let ip = if family == Family::Ipv4 { "ip" } else { "ip6" };
    match d {
        DscpSet::Value(v) => format!("{} dscp set {}", ip, v),
        DscpSet::Class(c) => format!("{} dscp set {}", ip, c.to_ascii_lowercase()),
    }
}

/// The flags of a NAT target, joined as nft writes them after the
/// addresses (`persistent,random`).
fn nat_flags(opts: &[NatOpt]) -> String {
    let flags: Vec<&str> = opts
        .iter()
        .filter_map(|o| match o {
            NatOpt::Random => Some("random"),
            NatOpt::RandomFully => Some("fully-random"),
            NatOpt::Persistent => Some("persistent"),
            _ => None,
        })
        .collect();
    if flags.is_empty() {
        String::new()
    } else {
        format!(" {}", flags.join(","))
    }
}

/// The address and ports of a `--to-source`/`--to-destination` as nft
/// writes them after `to`: as iptables writes them, except that an IPv6
/// address without ports loses its brackets (`[2001:db8::1]` gives
/// `2001:db8::1`, `[2001:db8::1]:80` stays).
fn nat_address(to: &str) -> String {
    match to.strip_prefix('[').and_then(|a| a.strip_suffix(']')) {
        Some(addr) => addr.to_string(),
        None => to.to_string(),
    }
}

/// An SNAT or DNAT target: `snat to 1.2.3.4:1024-2048 persistent`.
fn nat(kind: &str, opts: &[NatOpt]) -> Result<String, Missing> {
    let to: Vec<&String> = opts.iter().filter_map(|o| if let NatOpt::To(t) = o { Some(t) } else { None }).collect();
    let [to] = to.as_slice() else { return Err(not_yet(format!("the target {} with {} addresses", kind.to_ascii_uppercase(), to.len()))) };
    if opts.iter().any(|o| matches!(o, NatOpt::Ports(_))) {
        return Err(not_yet(format!("the target {} --to-ports", kind.to_ascii_uppercase())));
    }
    Ok(format!("{} to {}{}", kind, nat_address(to), nat_flags(opts)))
}

/// A MASQUERADE or REDIRECT target: `masquerade to :1024-2048 random`.
fn to_ports(kind: &str, opts: &[NatOpt]) -> Result<String, Missing> {
    let mut part = kind.to_string();
    for o in opts {
        match o {
            NatOpt::Ports(p) => part.push_str(&format!(" to :{}", p)),
            NatOpt::To(_) => return Err(not_yet(format!("the target {} --to", kind.to_ascii_uppercase()))),
            _ => {}
        }
    }
    part.push_str(&nat_flags(opts));
    Ok(part)
}

/// A CT target, in the place `place` (see the module documentation).
fn ct(opts: &[CtOpt], place: Place, sets: &mut Sets) -> Result<String, Missing> {
    for o in opts {
        match o {
            CtOpt::ExpEvents(_) => return Err(refused("the target CT --expevents (CT:expevents in the conntrack file; nftables cannot set the events of an expectation)")),
            CtOpt::Timeout(_) => {
                return Err(refused(
                    "the target CT --timeout (CT:timeout in the conntrack file: a timeout policy made with nfct is not an object of shorewallng's table; set the timeouts with sysctl, net.netfilter.nf_conntrack_*_timeout)",
                ))
            }
            _ => {}
        }
    }
    let notrack = opts.iter().any(|o| matches!(o, CtOpt::Notrack));
    let zone = opts.iter().find_map(|o| if let CtOpt::Zone(z) = o { Some(z) } else { None });
    if let Some(z) = zone {
        if !z.bytes().all(|b| b.is_ascii_digit()) || z.is_empty() {
            return Err(not_yet(format!("the target CT --zone {}", z)));
        }
    }
    if !place.conntrack {
        return Ok(if notrack {
            "notrack".to_string()
        } else {
            format!("ct zone set {}", zone.map(String::as_str).unwrap_or("0"))
        });
    }
    // after connection tracking: only a helper and the events
    if notrack {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for o in opts {
        match o {
            CtOpt::Helper(h) => {
                let proto = crate::rules::raw::helper_protocol(h).ok_or_else(|| not_yet(format!("the target CT --helper {}", h)))?;
                parts.push(format!("ct helper set \"{}\"", sets.ct_helper(h, proto)));
            }
            CtOpt::CtEvents(e) => parts.push(format!("ct event set {}", e)),
            _ => {}
        }
    }
    Ok(parts.join(" "))
}

/// Does the CT target `opts` set something that only a tracked connection
/// takes (a helper, the events), so that it has a part after connection
/// tracking?
pub fn ct_after_conntrack(t: &Target) -> bool {
    match t {
        Target::Ct(opts) => !opts.iter().any(|o| matches!(o, CtOpt::Notrack)) && opts.iter().any(|o| matches!(o, CtOpt::Helper(_) | CtOpt::CtEvents(_))),
        _ => false,
    }
}

/// The counter, statements and verdict of the target of `r`, a rule of
/// `table` written at `place`. The helper objects it needs are added to
/// `sets`.
pub fn write_target(chains: &Chains, table: Table, r: &Rule, text: Text, place: Place, sets: &mut Sets, body: &mut Body) -> Result<(), Missing> {
    let family = chains.family;
    let jump = r.jump.unwrap_or(Jump::None);
    let kind = if r.logprefix { Kind::LogPrefix } else { Kind::ExpandedLogPrefix };
    let part = match (&r.target, jump) {
        (Target::None, _) | (_, Jump::None) => String::new(),
        (Target::Chain(name), j) if chains.find(table, name).is_some() => {
            let to = if place.conntrack { conntrack_chain_name(name) } else { chain_name(table, name) };
            format!("{} {}", if j == Jump::G { "goto" } else { "jump" }, to)
        }
        (t, Jump::G) => return Err(not_yet(format!("goto the target {}", t.name()))),
        (Target::Accept, _) => "accept".to_string(),
        (Target::Drop, _) => "drop".to_string(),
        (Target::Return, _) => "return".to_string(),
        (Target::Reject(with), _) => reject(family, with.as_deref())?,
        (Target::Log(l), _) => log(l, kind, text, body)?,
        (Target::Nflog(n), _) => nflog(n, kind, text, body)?,
        (Target::Queue, _) => "queue num 0".to_string(),
        (Target::Nfqueue(opts), _) => nfqueue(opts),
        (Target::Audit(_), _) => "log level audit".to_string(),
        (Target::Mark(m), _) => match m {
            MarkSet::Set(v) => set_mark("meta mark", v)?,
            MarkSet::And(v) => format!("meta mark set meta mark & {}", v),
            MarkSet::Or(v) => format!("meta mark set meta mark | {}", v),
            MarkSet::Xor(v) => format!("meta mark set meta mark ^ {}", v),
        },
        (Target::Connmark(c), _) => match c {
            ConnmarkSet::Set(v) => set_mark("ct mark", v)?,
            ConnmarkSet::Save(None) => "ct mark set meta mark".to_string(),
            ConnmarkSet::Restore(None) => "meta mark set ct mark".to_string(),
            ConnmarkSet::Save(Some(m)) => copy_mark(MarkCopy::Save, m, text.bitwise, sets)?,
            ConnmarkSet::Restore(Some(m)) => copy_mark(MarkCopy::Restore, m, text.bitwise, sets)?,
        },
        (Target::Ipmark(opts), _) => ipmark(family, opts)?,
        (Target::Classify(class), _) => classify(class)?,
        (Target::Tproxy(t), _) => tproxy(family, t, &r.matches, sets)?,
        (Target::Dscp(d), _) => dscp(family, d),
        (Target::Ttl(HeaderSet { op: HeaderOp::Set, value }), _) if family == Family::Ipv4 => format!("ip ttl set {}", value),
        (Target::HopLimit(HeaderSet { op: HeaderOp::Set, value }), _) if family == Family::Ipv6 => format!("ip6 hoplimit set {}", value),
        (Target::Ttl(HeaderSet { op, .. }), _) if *op != HeaderOp::Set => return Err(refused("TTL(+n) and TTL(-n) (nftables cannot add to or subtract from a header field)")),
        (Target::HopLimit(HeaderSet { op, .. }), _) if *op != HeaderOp::Set => return Err(refused("HL(+n) and HL(-n) (nftables cannot add to or subtract from a header field)")),
        (Target::Tos(v), _) => tos(family, v)?,
        (Target::Secmark(context), _) => secmark(context, text, sets)?,
        (Target::Connsecmark(_), _) if !text.secmark => return Err(refused("CONNSECMARK on this kernel: it needs secmark support (NFT_SECMARK, nftables Secmark Objects), which the kernel or nft does not have")),
        (Target::Connsecmark(SecmarkCopy::Save), _) => "ct secmark set meta secmark".to_string(),
        (Target::Connsecmark(SecmarkCopy::Restore), _) => "meta secmark set ct secmark".to_string(),
        (Target::Account { .. }, _) => return Err(refused("the target ACCOUNT (the ACCOUNT column, ACCOUNT() in the accounting file)")),
        (Target::Tarpit(_), _) => return Err(refused("the target TARPIT")),
        (Target::Logmark(_), _) => return Err(refused("the target LOGMARK")),
        (Target::Imq(_), _) => return Err(refused("the target IMQ")),
        (Target::EcnTcpRemove, _) => return Err(refused("the target ECN (ECN in the mangle file)")),
        (Target::ChecksumFill, _) => return Err(refused("the target CHECKSUM (CHECKSUM in the mangle file)")),
        (Target::Ulog(_), _) => return Err(refused("the target ULOG (LOG_BACKEND=ULOG, ULOG log levels)")),
        (Target::Tcpmss(m), _) => match m {
            MssSet::ClampToPmtu => "tcp option maxseg size set rt mtu".to_string(),
            MssSet::Set(v) => format!("tcp option maxseg size set {}", v),
        },
        (Target::Masquerade(opts), _) => to_ports("masquerade", opts)?,
        (Target::Redirect(opts), _) => to_ports("redirect", opts)?,
        (Target::Snat(opts), _) => nat("snat", opts)?,
        (Target::Dnat(opts), _) => nat("dnat", opts)?,
        (Target::Netmap(to), _) => match place.nat {
            Some(Side::Destination) => format!("dnat prefix to {}", to),
            Some(Side::Source) => format!("snat prefix to {}", to),
            None => return Err(not_yet("the target NETMAP in a chain reached from both PREROUTING or OUTPUT and INPUT or POSTROUTING")),
        },
        (Target::Notrack, _) if !place.conntrack => "notrack".to_string(),
        (Target::Notrack, _) => String::new(),
        (Target::Ct(opts), _) => ct(opts, place, sets)?,
        (Target::Set(u), _) => set_update(family, &r.matches, u, sets)?,
        (Target::Trace, _) => "meta nftrace set 1".to_string(),
        // nftables text from the configuration (`NFT(...)`), as it is
        (t @ Target::Text { .. }, _) if super::rawtext::nft_target_text(t).is_some() => super::rawtext::nft_target_text(t).unwrap_or_default(),
        (t, _) => return Err(not_yet(format!("the target {}", t.name()))),
    };
    body.push("counter");
    body.push(&part);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::marks::MarkValues;
    use super::*;

    const PREVIEW: Text = Text { script: false, log_prefix_max: strings::LOG_PREFIX_MAX, bitwise: false, secmark: false };

    /// The body of a written target without the counter that starts it.
    fn uncounted(body: Body) -> String {
        assert!(body.text == "counter" || body.text.starts_with("counter "), "{}", body.text);
        body.text.strip_prefix("counter").unwrap_or_default().trim_start().to_string()
    }

    fn target_at(family: Family, name: &str, opts: &str, place: Place, sets: &mut Sets) -> Result<String, Missing> {
        let mut c = Chains::new(family, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.new_standard_chain("net-fw").unwrap();
        let r = Rule { jump: Some(Jump::J), target: Target::read(name, opts), ..Default::default() };
        let mut body = Body::default();
        write_target(&c, Table::Filter, &r, PREVIEW, place, sets, &mut body)?;
        Ok(uncounted(body))
    }

    fn target(family: Family, name: &str, opts: &str) -> Result<String, Missing> {
        target_at(family, name, opts, Place::default(), &mut Sets::default())
    }

    fn v4(name: &str, opts: &str) -> String {
        target(Family::Ipv4, name, opts).unwrap()
    }

    fn v6(name: &str, opts: &str) -> String {
        target(Family::Ipv6, name, opts).unwrap()
    }

    #[test]
    fn rejects() {
        assert_eq!(v4("REJECT", ""), "reject");
        assert_eq!(v4("REJECT", "--reject-with tcp-reset"), "reject with tcp reset");
        assert_eq!(v4("REJECT", "--reject-with icmp-host-unreachable"), "reject with icmp host-unreachable");
        assert_eq!(v4("REJECT", "--reject-with icmp-host-prohibited"), "reject with icmp host-prohibited");
        assert_eq!(v4("REJECT", "--reject-with icmp-proto-unreachable"), "reject with icmp prot-unreachable");
        assert_eq!(v6("REJECT", "--reject-with icmp6-adm-prohibited"), "reject with icmpv6 admin-prohibited");
        assert_eq!(v6("REJECT", "--reject-with icmp6-addr-unreachable"), "reject with icmpv6 addr-unreachable");
        assert_eq!(v6("REJECT", "--reject-with tcp-reset"), "reject with tcp reset");
        assert_eq!(target(Family::Ipv6, "REJECT", "--reject-with icmp-host-prohibited"), Err(not_yet("REJECT --reject-with icmp-host-prohibited")));
    }

    #[test]
    fn logging_and_queues() {
        assert_eq!(v4("NFLOG", "--nflog-group 1 --nflog-size 64 --nflog-threshold 2 --nflog-prefix \"x\""), "log group 1 prefix \"x\" snaplen 64 queue-threshold 2");
        assert_eq!(v4("NFLOG", "--nflog-group 2 --nflog-range 64"), "log group 2");
        assert_eq!(v6("NFLOG", ""), "log group 0");
        assert_eq!(v4("QUEUE", ""), "queue num 0");
        assert_eq!(v4("NFQUEUE", "--queue-num 3"), "queue num 3");
        assert_eq!(v4("NFQUEUE", "--queue-balance 1:3 --queue-bypass --queue-cpu-fanout"), "queue num 1-3 bypass,fanout");
        assert_eq!(v4("AUDIT", "--type drop"), "log level audit");
        assert_eq!(v4("LOG", "--log-level 4 --log-prefix \"a b\""), "log prefix \"a b\" level warn");
    }

    #[test]
    fn marks() {
        assert_eq!(v4("MARK", "--set-mark 0/0xff"), "meta mark set meta mark & 0xffffff00");
        assert_eq!(v4("MARK", "--set-mark 0x1/0xff"), "meta mark set meta mark & 0xffffff00 | 0x1");
        assert_eq!(v4("MARK", "--set-mark 5/0xffffffff"), "meta mark set 0x5");
        assert_eq!(v6("MARK", "--set-mark 0x100"), "meta mark set 0x100");
        assert_eq!(v4("MARK", "--and-mark 0xff"), "meta mark set meta mark & 0xff");
        assert_eq!(v4("MARK", "--or-mark 0x10"), "meta mark set meta mark | 0x10");
        assert_eq!(target(Family::Ipv4, "MARK", "--set-mark $M/0xff"), Err(not_yet("the mark $M/0xff (not a number)")));
        assert_eq!(v4("CONNMARK", "--set-mark 0x2/0xff00"), "ct mark set ct mark & 0xffff00ff | 0x2");
        assert_eq!(v4("CONNMARK", "--save-mark"), "ct mark set meta mark");
        assert_eq!(v4("CONNMARK", "--restore-mark"), "meta mark set ct mark");
        assert_eq!(v4("CONNMARK", "--save-mark --mask 0xffffffff"), "ct mark set meta mark");
    }

    /// A rule with the target `name opts` and the matches `matches`,
    /// written with `text`.
    fn written(family: Family, matches: Vec<Match>, name: &str, opts: &str, text: Text, sets: &mut Sets) -> Result<String, Missing> {
        let mut c = Chains::new(family, true);
        c.initialize_chain_table(true, true, true).unwrap();
        let r = Rule { matches, jump: Some(Jump::J), target: Target::read(name, opts), ..Default::default() };
        let mut body = Body::default();
        write_target(&c, Table::Mangle, &r, text, Place::default(), sets, &mut body)?;
        Ok(uncounted(body))
    }

    /// Part of a mark copied between the packet and the connection: a jump
    /// to the chain of the mask (one rule per value that the rules give
    /// the masked bits), or one statement when the kernel computes with two
    /// registers.
    #[test]
    fn marks_copied_with_a_mask() {
        let planned = |rules: &[(&str, &str)]| {
            let mut v = MarkValues::default();
            for (name, opts) in rules {
                v.add_rule(&Rule { jump: Some(Jump::J), target: Target::read(name, opts), origin: "/etc/x/mangle:4".into(), ..Default::default() }, "mangle chain tcpre");
            }
            let mut sets = Sets::default();
            sets.marks = Some(v);
            sets
        };
        let mut sets = planned(&[("MARK", "--set-mark 0x100/0xff00"), ("MARK", "--set-mark 0x200/0xff00"), ("MARK", "--set-mark 0x1/0x3")]);
        let t = |opts: &str, sets: &mut Sets| written(Family::Ipv4, vec![], "CONNMARK", opts, PREVIEW, sets);
        assert_eq!(t("--restore-mark --mask 0xff00", &mut sets).unwrap(), "jump mark/restore-ff00");
        assert_eq!(t("--save-mark --mask 0x3", &mut sets).unwrap(), "jump mark/save-3");
        assert_eq!(t("--restore-mark --mask 0xff00", &mut sets).unwrap(), "jump mark/restore-ff00");
        assert_eq!(t("--save-mark --mask 0", &mut sets).unwrap(), "");
        assert_eq!(sets.chains.len(), 2);
        assert_eq!(
            sets.chains[0],
            (
                "mark/restore-ff00".to_string(),
                vec![
                    "ct mark & 0xff00 == 0x0 counter meta mark set meta mark & 0xffff00ff".to_string(),
                    "ct mark & 0xff00 == 0x100 counter meta mark set meta mark & 0xffff00ff | 0x100".to_string(),
                    "ct mark & 0xff00 == 0x200 counter meta mark set meta mark & 0xffff00ff | 0x200".to_string(),
                ]
            )
        );
        assert_eq!(sets.chains[1].1, ["meta mark & 0x3 == 0x0 counter ct mark set ct mark & 0xfffffffc", "meta mark & 0x3 == 0x1 counter ct mark set ct mark & 0xfffffffc | 0x1"]);
        // NFT_REG_BITWISE: one statement, no chain
        let bitwise = Text { bitwise: true, ..PREVIEW };
        let mut sets = planned(&[("IPMARK", "--addr src --and-mask 0xff")]);
        assert_eq!(written(Family::Ipv6, vec![], "CONNMARK", "--restore-mark --mask 0xff", bitwise, &mut sets).unwrap(), "meta mark set meta mark & 0xffffff00 | ct mark & 0xff");
        assert_eq!(written(Family::Ipv4, vec![], "CONNMARK", "--save-mark --mask 0xff00", bitwise, &mut sets).unwrap(), "ct mark set ct mark & 0xffff00ff | meta mark & 0xff00");
        assert!(sets.chains.is_empty());
        // without it: values known only when the packet passes are refused
        assert_eq!(
            written(Family::Ipv4, vec![], "CONNMARK", "--save-mark --mask 0xff", PREVIEW, &mut sets),
            Err(Missing::Unsupported(
                "the target CONNMARK --save-mark --mask 0xff on this kernel: a rule gives those bits a value that is known only when the packet passes (IPMARK at /etc/x/mangle:4); copying them needs a kernel and nft with two-register bitwise operations (NFT_REG_BITWISE)".into()
            ))
        );
        assert_eq!(written(Family::Ipv4, vec![], "CONNMARK", "--save-mark --mask 0xff00", PREVIEW, &mut sets).unwrap(), "jump mark/save-ff00");
        assert!(written(Family::Ipv4, vec![], "CONNMARK", "--save-mark --mask $M", PREVIEW, &mut sets).is_err());
        // the values not looked for
        assert!(matches!(written(Family::Ipv4, vec![], "CONNMARK", "--save-mark --mask 0xff", PREVIEW, &mut Sets::default()), Err(Missing::NotYet(_))));
    }

    /// TOS: the DSCP and ECN fields that the mask covers whole; SECMARK
    /// with secmark objects, CONNSECMARK, when the kernel has them.
    #[test]
    fn type_of_service_and_security_marks() {
        assert_eq!(v4("TOS", "--set-tos 0x10/0xff"), "ip dscp set 0x4 ip ecn set not-ect");
        assert_eq!(v4("TOS", "--set-tos 0x13"), "ip dscp set 0x4 ip ecn set ce");
        assert_eq!(v6("TOS", "--set-tos 0x08/0xfc"), "ip6 dscp set 0x2");
        assert_eq!(v4("TOS", "--set-tos 0x02/0x03"), "ip ecn set ect0");
        assert!(matches!(target(Family::Ipv4, "TOS", "--set-tos 0x10/0x1e"), Err(Missing::Unsupported(_))));
        assert!(matches!(target(Family::Ipv4, "TOS", "--set-tos 0x11/0xfc"), Err(Missing::Unsupported(_))));
        let with = Text { secmark: true, ..PREVIEW };
        let mut sets = Sets::default();
        let mut t = |name: &str, opts: &str, text: Text| written(Family::Ipv4, vec![], name, opts, text, &mut sets);
        assert_eq!(t("SECMARK", "--selctx system_u:object_r:ssh_packet_t:s0", with).unwrap(), "meta secmark set \"secmark.0\"");
        assert_eq!(t("SECMARK", "--selctx system_u:object_r:http_packet_t:s0", with).unwrap(), "meta secmark set \"secmark.1\"");
        assert_eq!(t("SECMARK", "--selctx system_u:object_r:ssh_packet_t:s0", with).unwrap(), "meta secmark set \"secmark.0\"");
        assert_eq!(t("CONNSECMARK", "--save", with).unwrap(), "ct secmark set meta secmark");
        assert_eq!(t("CONNSECMARK", "--restore", with).unwrap(), "meta secmark set ct secmark");
        assert!(matches!(t("SECMARK", "--selctx a", PREVIEW), Err(Missing::Unsupported(_))));
        assert!(matches!(t("CONNSECMARK", "--save", PREVIEW), Err(Missing::Unsupported(_))));
        assert_eq!(sets.secmarks, ["system_u:object_r:ssh_packet_t:s0", "system_u:object_r:http_packet_t:s0"]);
    }

    #[test]
    fn mangle_targets() {
        assert_eq!(v4("IPMARK", "--addr src --and-mask 0xff --or-mask 0x100 --shift 0"), "meta mark set @nh,96,32 & 0xff | 0x100");
        assert_eq!(v4("IPMARK", "--addr dst --and-mask 0xff --or-mask 0x100 --shift 8"), "meta mark set @nh,128,32 >> 8 & 0xff | 0x100");
        assert_eq!(v4("IPMARK", "--addr src --and-mask 255 --or-mask 0 --shift 1"), "meta mark set @nh,96,32 >> 1 & 0xff");
        assert_eq!(v6("IPMARK", "--addr src"), "meta mark set @nh,160,32");
        assert_eq!(v6("IPMARK", "--addr dst --and-mask 0xffff"), "meta mark set @nh,288,32 & 0xffff");
        assert_eq!(v4("CLASSIFY", "--set-class 1:10"), "meta priority set 0x10010");
        assert_eq!(v6("CLASSIFY", "--set-class 2:ff"), "meta priority set 0x200ff");
        assert!(target(Family::Ipv4, "CLASSIFY", "--set-class $C").is_err());
        assert_eq!(v4("DSCP", "--set-dscp 0x2e"), "ip dscp set 0x2e");
        assert_eq!(v6("DSCP", "--set-dscp-class AF11"), "ip6 dscp set af11");
        assert_eq!(v4("TTL", "--ttl-set 64"), "ip ttl set 64");
        assert_eq!(v6("HL", "--hl-set 64"), "ip6 hoplimit set 64");
        assert!(matches!(target(Family::Ipv4, "TTL", "--ttl-inc 1"), Err(Missing::Unsupported(w)) if w.starts_with("TTL(+n) and TTL(-n)")));
        assert!(matches!(target(Family::Ipv6, "HL", "--hl-dec 1"), Err(Missing::Unsupported(w)) if w.starts_with("HL(+n) and HL(-n)")));
    }

    /// TPROXY: a jump to a chain that takes the packet to the socket or
    /// drops it; one chain for each different target.
    #[test]
    fn tproxy() {
        let mut sets = Sets::default();
        let tcp = || vec![Match::p("6"), Match::dport("80")];
        let t = |family, m, opts: &str, sets: &mut Sets| written(family, m, "TPROXY", opts, PREVIEW, sets);
        assert_eq!(t(Family::Ipv4, tcp(), "--on-port 3128 --tproxy-mark 0x200/0x200", &mut sets).unwrap(), "jump tproxy/0");
        assert_eq!(t(Family::Ipv4, tcp(), "--on-port 3128 --tproxy-mark 0x200/0x200", &mut sets).unwrap(), "jump tproxy/0");
        assert_eq!(t(Family::Ipv4, vec![Match::p("udp")], "--on-port 53 --on-ip 127.0.0.1", &mut sets).unwrap(), "jump tproxy/1");
        assert_eq!(sets.chains[0].1, ["meta l4proto tcp counter tproxy to :3128 meta mark set meta mark & 0xfffffdff | 0x200 accept", "counter drop"]);
        assert_eq!(sets.chains[1].1, ["meta l4proto udp counter tproxy to 127.0.0.1:53 accept", "counter drop"]);
        let mut sets = Sets::default();
        assert_eq!(t(Family::Ipv6, tcp(), "--on-port 3128 --on-ip ::1 --tproxy-mark 0x200/0x200", &mut sets).unwrap(), "jump tproxy/0");
        assert_eq!(sets.chains[0].1[0], "meta l4proto tcp counter tproxy to [::1]:3128 meta mark set meta mark & 0xfffffdff | 0x200 accept");
        assert!(t(Family::Ipv4, vec![], "--on-port 3128", &mut sets).is_err());
        assert!(t(Family::Ipv4, vec![Match::p("icmp")], "--on-port 3128", &mut sets).is_err());
        assert!(t(Family::Ipv4, tcp(), "--on-port 3128 --on-ip ::1", &mut sets).is_err());
    }

    #[test]
    fn other_targets() {
        assert_eq!(v4("TCPMSS", "--clamp-mss-to-pmtu"), "tcp option maxseg size set rt mtu");
        assert_eq!(v6("TCPMSS", "--set-mss 1400"), "tcp option maxseg size set 1400");
        assert_eq!(v4("MASQUERADE", ""), "masquerade");
        assert_eq!(v4("MASQUERADE", "--to-ports 1024-2048 --random"), "masquerade to :1024-2048 random");
        assert_eq!(v4("MASQUERADE", "--random-fully --persistent"), "masquerade fully-random,persistent");
        assert_eq!(v4("net-fw", ""), "jump net-fw");
        for (name, opts) in [("TARPIT", ""), ("ACCOUNT", "--addr 10.0.0.0/8 --tname t"), ("LOGMARK", ""), ("IMQ", "--todev 0"), ("ECN", "--ecn-tcp-remove"), ("CHECKSUM", "--checksum-fill"), ("ULOG", "")] {
            assert!(matches!(target(Family::Ipv4, name, opts), Err(Missing::Unsupported(w)) if w.contains(name)), "{}", name);
        }
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        let mut body = Body::default();
        write_target(&c, Table::Filter, &Rule::default(), PREVIEW, Place::default(), &mut Sets::default(), &mut body).unwrap();
        assert_eq!(body.text, "counter");
    }

    #[test]
    fn nat() {
        assert_eq!(v4("SNAT", "--to-source 1.2.3.4"), "snat to 1.2.3.4");
        assert_eq!(v4("SNAT", "--to-source 1.2.3.4-1.2.3.6"), "snat to 1.2.3.4-1.2.3.6");
        assert_eq!(v4("SNAT", "--to-source 1.2.3.4:1024-2048"), "snat to 1.2.3.4:1024-2048");
        assert_eq!(v4("SNAT", "--to-source :1024-2048"), "snat to :1024-2048");
        assert_eq!(v4("SNAT", "--to-source $SW_ETH0_ADDRESS"), "snat to $SW_ETH0_ADDRESS");
        assert_eq!(v4("SNAT", "--to-source 1.2.3.4 --persistent --random"), "snat to 1.2.3.4 persistent,random");
        assert_eq!(v6("SNAT", "--to-source 2001:db8::1-2001:db8::3"), "snat to 2001:db8::1-2001:db8::3");
        assert_eq!(v6("SNAT", "--to-source [2001:db8::1]:1024-2048 --random-fully"), "snat to [2001:db8::1]:1024-2048 fully-random");
        assert_eq!(v4("DNAT", "--to-destination 192.168.1.3"), "dnat to 192.168.1.3");
        assert_eq!(v4("DNAT", "--to-destination 192.168.1.3:80"), "dnat to 192.168.1.3:80");
        assert_eq!(v4("DNAT", "--to-destination :22"), "dnat to :22");
        assert_eq!(v6("DNAT", "--to-destination [2001:db8:1::3]"), "dnat to 2001:db8:1::3");
        assert_eq!(v6("DNAT", "--to-destination [2001:db8:1::3]:80"), "dnat to [2001:db8:1::3]:80");
        assert_eq!(target(Family::Ipv4, "DNAT", "--to-destination 1.2.3.4 --to-destination 1.2.3.5"), Err(not_yet("the target DNAT with 2 addresses")));
        assert_eq!(v4("REDIRECT", ""), "redirect");
        assert_eq!(v4("REDIRECT", "--to-port 3128"), "redirect to :3128");
        assert_eq!(v6("REDIRECT", "--to-port 3128-3130 --random"), "redirect to :3128-3130 random");
        let at = |side| Place { nat: side, conntrack: false };
        assert_eq!(target_at(Family::Ipv4, "NETMAP", "--to 10.0.0.0/24", at(Some(Side::Destination)), &mut Sets::default()).unwrap(), "dnat prefix to 10.0.0.0/24");
        assert_eq!(target_at(Family::Ipv6, "NETMAP", "--to 2001:db8:2::/64", at(Some(Side::Source)), &mut Sets::default()).unwrap(), "snat prefix to 2001:db8:2::/64");
        assert!(target_at(Family::Ipv4, "NETMAP", "--to 10.0.0.0/24", at(None), &mut Sets::default()).is_err());
    }

    /// CT and NOTRACK before connection tracking (the raw chains) and after
    /// it (their copies).
    #[test]
    fn conntrack() {
        let raw = Place::default();
        let after = Place { nat: None, conntrack: true };
        let mut sets = Sets::default();
        let mut t = |name: &str, opts: &str, place: Place| target_at(Family::Ipv4, name, opts, place, &mut sets);
        assert_eq!(t("NOTRACK", "", raw).unwrap(), "notrack");
        assert_eq!(t("CT", "--notrack", raw).unwrap(), "notrack");
        assert_eq!(t("CT", "--zone 3", raw).unwrap(), "ct zone set 3");
        assert_eq!(t("CT", "--helper ftp-0", raw).unwrap(), "ct zone set 0");
        assert_eq!(t("CT", "--ctevents new,related", raw).unwrap(), "ct zone set 0");
        assert_eq!(t("CT", "--helper ftp-0", after).unwrap(), "ct helper set \"ftp-0\"");
        assert_eq!(t("CT", "--helper snmp --ctevents new", after).unwrap(), "ct helper set \".ksnmp\" ct event set new");
        assert_eq!(t("CT", "--helper ftp-0 --zone 2", raw).unwrap(), "ct zone set 2");
        assert_eq!(t("CT", "--helper ftp-0 --zone 2", after).unwrap(), "ct helper set \"ftp-0\"");
        assert!(matches!(t("CT", "--helper ftp-0 --expevents new", raw), Err(Missing::Unsupported(w)) if w.starts_with("the target CT --expevents")));
        assert!(matches!(t("CT", "--timeout tcp1", raw), Err(Missing::Unsupported(w)) if w.starts_with("the target CT --timeout") && w.contains("sysctl")));
        assert_eq!(t("CT", "--zone orig-1", raw), Err(not_yet("the target CT --zone orig-1")));
        assert_eq!(t("CT", "--helper nosuch", after), Err(not_yet("the target CT --helper nosuch")));
        assert_eq!(sets.helpers.iter().map(|h| h.name.as_str()).collect::<Vec<_>>(), ["ftp-0", ".ksnmp"]);
        // the copies jump to the copies
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.new_chain(Table::Raw, "~log0").unwrap();
        let r = Rule { jump: Some(Jump::G), target: Target::Chain("~log0".into()), ..Default::default() };
        let mut body = Body::default();
        write_target(&c, Table::Raw, &r, PREVIEW, after, &mut sets, &mut body).unwrap();
        assert_eq!(body.text, "counter goto ct/.tlog0");
        assert!(ct_after_conntrack(&Target::read("CT", "--helper ftp-0")));
        assert!(ct_after_conntrack(&Target::read("CT", "--ctevents new")));
        assert!(!ct_after_conntrack(&Target::read("CT", "--notrack")));
        assert!(!ct_after_conntrack(&Target::read("CT", "--zone 1")));
        assert!(!ct_after_conntrack(&Target::read("NOTRACK", "")));
    }

    #[test]
    fn set_updates() {
        use crate::rules::sets::SetDecl;
        let sets = Sets::with_declared(&[SetDecl::for_test("blocked", "addr", "timeout"), SetDecl::for_test("svc", "addr.inet_service", ""), SetDecl::for_test("seen6", "ipv6_addr", "")]);
        let set = |t: &str| match Target::read("SET", t) {
            Target::Set(u) => u,
            other => panic!("{:?}", other),
        };
        let tcp = [Match::Header { opt: Header::Proto, invert: false, value: "6".into(), tcp: Vec::new() }];
        let w = |m: &[Match], t: &str| set_update(Family::Ipv4, m, &set(t), &sets);
        assert_eq!(w(&[], "--add-set blocked src").unwrap(), "add @.kblocked { ip saddr }");
        assert_eq!(w(&[], "--add-set blocked dst --exist --timeout 60").unwrap(), "update @.kblocked { ip daddr timeout 60s }");
        assert_eq!(w(&[], "--del-set blocked src").unwrap(), "delete @.kblocked { ip saddr }");
        assert_eq!(w(&tcp, "--add-set svc src,dst").unwrap(), "add @.ksvc { ip saddr . th dport }");
        // a port field without a protocol with ports: only the protocols
        // with ports
        assert_eq!(w(&[], "--add-set svc src,src").unwrap(), "meta l4proto { tcp, udp, udplite, sctp, dccp } add @.ksvc { ip saddr . th sport }");
        assert!(matches!(w(&[], "--add-set svc src"), Err(Missing::NotYet(_))));
        assert!(matches!(w(&[], "--add-set seen6 src"), Err(Missing::NotYet(_))));
        assert!(matches!(w(&[], "--add-set nosuchset src"), Err(Missing::NotYet(_))));
        // the whole rule: the counter, then the update
        let mut sets = sets;
        assert_eq!(target_at(Family::Ipv4, "SET", "--add-set blocked src", Place::default(), &mut sets).unwrap(), "add @.kblocked { ip saddr }");
    }
}
