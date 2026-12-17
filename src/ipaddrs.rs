// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Address, network, range, protocol and ICMP-type validation (Perl: IPAddrs.pm).
//!
//! Addresses are parsed with `std::net`'s rules: an IPv4 octet may not have
//! a leading zero (`010` is rejected, where Shorewall 5.2.9 passed it on as
//! written), and an IPv6 address must be one that `std::net` accepts. An
//! input Shorewall 5.2.9 accepted and `std::net` does not is rejected with
//! the reason ([`AddrError::Strict`]). Valid IPv6 texts that Shorewall 5.2.9
//! rejected (`::` standing for a single group at the start, as in
//! `::2:3:4:5:6:7:8`, and `::` directly before an embedded IPv4 address
//! after other groups, as in the NAT64 form `64:ff9b::192.0.2.1`) are
//! accepted. The corpus in `tests/fixtures/addresses/corpus.txt` records
//! every case.
//!
//! The validators return typed values ([`Address`], [`Network`], [`Range`],
//! [`Host`]) that keep the address text as written: the generated script
//! echoes it, so `2001:DB8::1` stays in upper case.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::HashMap;
use std::sync::OnceLock;

use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::system::System;
use crate::proto::IcmpType;

pub const IPV4_MULTICAST: &str = "224.0.0.0/4";
pub const IPV6_MULTICAST: &str = "ff00::/8";
pub const IPV6_LINKLOCAL: &str = "fe80::/10";

pub const ICMP: u32 = 1;
pub const TCP: u32 = 6;
pub const UDP: u32 = 17;
pub const IPV6_ICMP: u32 = 58;
pub const DCCP: u32 = 33;
pub const SCTP: u32 = 132;
pub const UDPLITE: u32 = 136;

fn bad(msg: impl Into<String>) -> Error {
    Error::config(ErrorKind::InvalidValue, msg, None)
}

// ---------------------------------------------------------------------------
// Address and network types
// ---------------------------------------------------------------------------

/// An IPv4 network: an address and a prefix length (Shorewall's VLSM).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Net {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Net {
    /// `None` when the prefix is longer than 32.
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Option<Ipv4Net> {
        (prefix <= 32).then_some(Ipv4Net { addr, prefix })
    }
    pub fn addr(self) -> Ipv4Addr {
        self.addr
    }
    pub fn prefix(self) -> u8 {
        self.prefix
    }
    /// The netmask as a number (`0xffffff00` for a /24, 0 for a /0).
    pub fn mask(self) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0)
    }
}

/// An IPv6 network: an address and a prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv6Net {
    addr: Ipv6Addr,
    prefix: u8,
}

impl Ipv6Net {
    /// `None` when the prefix is longer than 128.
    pub fn new(addr: Ipv6Addr, prefix: u8) -> Option<Ipv6Net> {
        (prefix <= 128).then_some(Ipv6Net { addr, prefix })
    }
    pub fn addr(self) -> Ipv6Addr {
        self.addr
    }
    pub fn prefix(self) -> u8 {
        self.prefix
    }
}

/// A network of either family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Net {
    V4(Ipv4Net),
    V6(Ipv6Net),
}

impl Net {
    /// `None` when the prefix is longer than the address.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Net> {
        match addr {
            IpAddr::V4(a) => Ipv4Net::new(a, prefix).map(Net::V4),
            IpAddr::V6(a) => Ipv6Net::new(a, prefix).map(Net::V6),
        }
    }
    /// The network of one address (a /32 or a /128).
    pub fn host(addr: IpAddr) -> Net {
        match addr {
            IpAddr::V4(a) => Net::V4(Ipv4Net { addr: a, prefix: 32 }),
            IpAddr::V6(a) => Net::V6(Ipv6Net { addr: a, prefix: 128 }),
        }
    }
    pub fn family(self) -> Family {
        match self {
            Net::V4(_) => Family::Ipv4,
            Net::V6(_) => Family::Ipv6,
        }
    }
    pub fn addr(self) -> IpAddr {
        match self {
            Net::V4(n) => IpAddr::V4(n.addr),
            Net::V6(n) => IpAddr::V6(n.addr),
        }
    }
    pub fn prefix(self) -> u8 {
        match self {
            Net::V4(n) => n.prefix,
            Net::V6(n) => n.prefix,
        }
    }
    /// True for a single address (the prefix is the whole address).
    pub fn is_host(self) -> bool {
        u32::from(self.prefix()) == self.family().addr_bits()
    }
}

/// An inclusive range of addresses of one family, as `low-high`. The
/// validators check the order (see [`IpCtx::validate_range`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpRange {
    low: IpAddr,
    high: IpAddr,
}

impl IpRange {
    /// `None` when the bounds are of different families.
    pub fn new(low: IpAddr, high: IpAddr) -> Option<IpRange> {
        (low.is_ipv4() == high.is_ipv4()).then_some(IpRange { low, high })
    }
    pub fn low(self) -> IpAddr {
        self.low
    }
    pub fn high(self) -> IpAddr {
        self.high
    }
}

/// An address and its text as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    pub text: String,
}

impl Address {
    fn resolved(ip: IpAddr) -> Address {
        Address { ip, text: ip.to_string() }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A network and the text of its address as written (without brackets).
/// Shown as the address, followed by `/prefix` unless it is a single host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub net: Net,
    pub addr_text: String,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.net.is_host() {
            f.write_str(&self.addr_text)
        } else {
            write!(f, "{}/{}", self.addr_text, self.net.prefix())
        }
    }
}

/// A range and the text of its bounds as written (without brackets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub range: IpRange,
    pub low_text: String,
    pub high_text: String,
}

impl fmt::Display for Range {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.low_text, self.high_text)
    }
}

/// A validated network, range or (with DEFER_DNS_RESOLUTION) host name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    Net(Network),
    Range(Range),
    /// A DNS name left for iptables to resolve when the ruleset is loaded.
    Name(String),
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Net(n) => n.fmt(f),
            Host::Range(r) => r.fmt(f),
            Host::Name(n) => f.write_str(n),
        }
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Why a text is not an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrError {
    /// Not an address of the family.
    Invalid,
    /// A form Shorewall 5.2.9 accepted but `std::net` does not; the reason.
    Strict(&'static str),
}

impl AddrError {
    /// The reason for a [`AddrError::Strict`] rejection.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            AddrError::Invalid => None,
            AddrError::Strict(why) => Some(why),
        }
    }

    /// `message`, followed by the reason for a [`AddrError::Strict`] rejection.
    fn message(self, message: String) -> Error {
        match self {
            AddrError::Invalid => bad(message),
            AddrError::Strict(why) => bad(format!("{}: {}", message, why)),
        }
    }
}

/// An IPv4 address in dotted-quad form (`std::net`'s rules).
pub fn parse_ipv4(a: &str) -> std::result::Result<Ipv4Addr, AddrError> {
    match a.parse::<Ipv4Addr>() {
        Ok(ip) => Ok(ip),
        Err(_) if shorewall::valid_4address(a) => Err(AddrError::Strict("leading zeros are not allowed in an IPv4 address")),
        Err(_) => Err(AddrError::Invalid),
    }
}

/// An IPv6 address (`std::net`'s rules).
pub fn parse_ipv6(a: &str) -> std::result::Result<Ipv6Addr, AddrError> {
    match a.parse::<Ipv6Addr>() {
        Ok(ip) => Ok(ip),
        Err(_) if shorewall::valid_6address(a) => Err(AddrError::Strict(v6_reason(a))),
        Err(_) => Err(AddrError::Invalid),
    }
}

/// An address of `family`.
pub fn parse_addr(family: Family, a: &str) -> std::result::Result<IpAddr, AddrError> {
    match family {
        Family::Ipv4 => parse_ipv4(a).map(IpAddr::V4),
        Family::Ipv6 => parse_ipv6(a).map(IpAddr::V6),
    }
}

/// The value of an IPsec `tunnel-src` or `tunnel-dst` option (zones, snat
/// and accounting files): an address of `family`, or a network written as
/// `address/prefix`, with no brackets and no names. The text is passed on
/// as written. Shorewall 5.2.9 checked it only with a regular expression
/// (Perl: Zones.pm::NETWORK), which let `999.999.999.999` through.
pub fn parse_tunnel_net(family: Family, v: &str) -> std::result::Result<Net, AddrError> {
    let (a, prefix) = match v.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (v, None),
    };
    let ip = parse_addr(family, a)?;
    match prefix {
        None => Ok(Net::host(ip)),
        Some(p) if !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) => p.parse::<u8>().ok().and_then(|n| Net::new(ip, n)).ok_or(AddrError::Invalid),
        Some(_) => Err(AddrError::Invalid),
    }
}

/// Why `std::net` rejects an IPv6 text that Shorewall 5.2.9's check accepted.
fn v6_reason(a: &str) -> &'static str {
    let embedded = a.split(':').find(|p| p.contains('.'));
    if embedded.is_some_and(|v4| v4.split('.').any(|o| o.len() > 1 && o.starts_with('0'))) {
        "leading zeros are not allowed in an embedded IPv4 address"
    } else if a.contains(":::") {
        "':::' is not allowed"
    } else if embedded.is_some_and(|v4| !a.ends_with(v4)) {
        "an embedded IPv4 address must end the address"
    } else {
        "'::' must stand for at least one group of zeros"
    }
}

/// Shorewall 5.2.9's own checks (Perl: IPAddrs.pm). They decide which
/// rejected inputs get a reason: the ones Shorewall accepted.
mod shorewall {
    /// Perl: IPAddrs.pm::valid_4address
    pub(super) fn valid_4address(a: &str) -> bool {
        let p: Vec<&str> = a.split('.').collect();
        p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit()) && x.parse::<u32>().is_ok_and(|n| n < 256))
    }

    /// Perl: IPAddrs.pm::valid_6address
    pub(super) fn valid_6address(address: &str) -> bool {
        let mut parts: Vec<&str> = address.split(':').collect();
        // Perl's split drops trailing empty fields
        while parts.last().is_some_and(|p| p.is_empty()) {
            parts.pop();
        }
        let mut addr = address.to_string();
        let max;
        if parts.last().is_some_and(|l| !l.is_empty() && l.bytes().all(|c| c.is_ascii_digit() || c == b'.') && l.contains('.')) {
            let l = parts.pop().unwrap_or("");
            if !valid_4address(l) {
                return false;
            }
            max = 6;
            addr = parts.join(":");
            if addr == ":" {
                return true;
            }
        } else {
            max = 8;
        }
        if parts.len() > max {
            return false;
        }
        if addr.is_empty() || !addr.bytes().all(|c| c.is_ascii_hexdigit() || c == b':') {
            return false;
        }
        if !(parts.len() == max || addr.contains("::")) {
            return false;
        }
        if addr.contains(":::") {
            return false;
        }
        if let Some(i) = addr.find("::") {
            if addr[i + 2..].contains("::") {
                return false;
            }
        }
        if !addr.starts_with("::") && addr.starts_with(':') {
            return false;
        }
        if !addr.ends_with("::") && addr.ends_with(':') {
            return false;
        }
        parts.iter().all(|a| a.is_empty() || (a.len() < 5 && a.bytes().all(|c| c.is_ascii_hexdigit())))
    }

}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

/// What the validators need to know about the environment.
#[derive(Clone, Copy)]
pub struct IpCtx<'a> {
    pub family: Family,
    pub defer_dns: bool,
    pub sys: &'a dyn System,
}

impl<'a> IpCtx<'a> {
    pub fn new(family: Family, defer_dns: bool, sys: &'a dyn System) -> IpCtx<'a> {
        IpCtx { family, defer_dns, sys }
    }

    /// Perl: IPAddrs.pm::VLSM
    pub fn vlsm_width(&self) -> u32 {
        self.family.addr_bits()
    }

    /// "Invalid IP Address (a)" or "Invalid IPv6 Address (a)".
    fn invalid_address(&self, a: &str) -> String {
        match self.family {
            Family::Ipv4 => format!("Invalid IP Address ({})", a),
            Family::Ipv6 => format!("Invalid IPv6 Address ({})", a),
        }
    }

    /// Perl: IPAddrs.pm::validate_address. Returns every resolved address.
    /// A form rejected only by the stricter parsing is an error, never a
    /// name to resolve.
    pub fn validate_address(&self, addr: &str, allow_name: bool) -> Result<Vec<Address>> {
        let e = match parse_addr(self.family, addr) {
            Ok(ip) => return Ok(vec![Address { ip, text: addr.to_string() }]),
            Err(e) => e,
        };
        if !allow_name || e != AddrError::Invalid {
            return Err(e.message(self.invalid_address(addr)));
        }
        let v = self.sys.resolve(addr, self.family);
        if v.is_empty() {
            return Err(Error::config(ErrorKind::Undefined, format!("Unknown Host ({})", addr), None));
        }
        Ok(v.into_iter().map(Address::resolved).collect())
    }

    /// Perl: IPAddrs.pm::validate_net (list context): the network, with no names.
    pub fn validate_net_pair(&self, net: &str) -> Result<Network> {
        match self.validate_net_impl(net, false)? {
            Host::Net(n) => Ok(n),
            other => Err(bad(format!("Invalid Network address ({})", other))),
        }
    }

    /// Perl: IPAddrs.pm::validate_net (scalar context): a [`Host::Net`], or
    /// with `allow_name` and DEFER_DNS_RESOLUTION a [`Host::Name`].
    pub fn validate_net(&self, net: &str, allow_name: bool) -> Result<Host> {
        self.validate_net_impl(net, allow_name)
    }

    fn check_ipset_like(&self, net: &str) -> Result<()> {
        if net.contains('+') {
            if net.contains("+[") {
                return Err(bad(format!("An ipset list ({}) is not allowed in this context", net)));
            }
            let ok = net.strip_prefix('+').is_some_and(|r| r.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && r.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
            return Err(bad(if ok { format!("An ipset name ({}) is not allowed in this context", net) } else { format!("Invalid ipset name ({})", net) }));
        }
        Ok(())
    }

    fn validate_net_impl(&self, input: &str, allow_name: bool) -> Result<Host> {
        let width = self.vlsm_width();
        let mut s = input.to_string();
        if self.family.is_v6() {
            if s.starts_with('[') && s.ends_with(']') && s.len() > 2 {
                s = s[1..s.len() - 1].to_string();
            } else if let Some(p) = s.rfind("]/") {
                if s.starts_with('[') {
                    s = format!("{}/{}", &s[1..p], &s[p + 2..]);
                }
            }
            if s.contains('[') {
                return Err(bad(format!("Invalid Network Address({})", s)));
            }
        }
        let mut parts = s.splitn(3, '/');
        let net = parts.next().unwrap_or("").to_string();
        let vlsm = parts.next();
        let rest = parts.next();
        if net.is_empty() {
            return Err(bad(match self.family {
                Family::Ipv4 => "Missing address".to_string(),
                Family::Ipv6 => format!("Invalid Network address ({})", input),
            }));
        }
        self.check_ipset_like(&net)?;
        match vlsm {
            Some(v) => {
                let n: u32 = if !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit()) { v.parse().unwrap_or(u32::MAX) } else { u32::MAX };
                if n > width {
                    return Err(bad(format!("Invalid VLSM ({})", v)));
                }
                if rest.is_some() {
                    return Err(bad(format!("Invalid Network address ({})", input)));
                }
                let ip = parse_addr(self.family, &net).map_err(|e| {
                    e.message(match self.family {
                        Family::Ipv4 => format!("Invalid IP address ({})", net),
                        Family::Ipv6 => format!("Invalid IPv6 address ({})", net),
                    })
                })?;
                // n <= width, so the prefix fits
                let net_value = Net::new(ip, n as u8).ok_or_else(|| bad(format!("Invalid VLSM ({})", v)))?;
                Ok(Host::Net(Network { net: net_value, addr_text: net }))
            }
            None => {
                if input.contains('/') {
                    return Err(bad(format!("Invalid Network address ({})", input)));
                }
                if let Ok(ip) = parse_addr(self.family, &net) {
                    return Ok(Host::Net(Network { net: Net::host(ip), addr_text: net }));
                }
                // an error, or the addresses of a name
                let mut addrs = self.validate_address(&net, allow_name)?;
                if self.defer_dns {
                    Ok(Host::Name(net))
                } else {
                    let first = addrs.swap_remove(0);
                    Ok(Host::Net(Network { net: Net::host(first.ip), addr_text: first.text }))
                }
            }
        }
    }

    /// Perl: IPAddrs.pm::validate_range. IPv4 bounds may be equal; IPv6
    /// bounds must be in increasing order. The order is that of the
    /// addresses' values, also for an IPv6 bound written with an embedded
    /// IPv4 part (Shorewall 5.2.9 read that part as one group of value 0).
    pub fn validate_range(&self, low: &str, high: &str) -> Result<Range> {
        let (low, high) = match self.family {
            Family::Ipv4 => (low, high),
            Family::Ipv6 => (unbracket(low), unbracket(high)),
        };
        let l = self.validate_address(low, false)?.swap_remove(0);
        let h = self.validate_address(high, false)?.swap_remove(0);
        let ordered = match self.family {
            Family::Ipv4 => l.ip <= h.ip,
            Family::Ipv6 => l.ip < h.ip,
        };
        if !ordered {
            return Err(bad(match self.family {
                Family::Ipv4 => format!("Invalid IP Range ({}-{})", low, high),
                Family::Ipv6 => format!("Invalid IPv6 Range ({}-{})", low, high),
            }));
        }
        // both bounds are of the context's family
        Ok(Range { range: IpRange { low: l.ip, high: h.ip }, low_text: l.text, high_text: h.text })
    }

    /// Perl: IPAddrs.pm::validate_host
    pub fn validate_host(&self, host: &str, allow_name: bool) -> Result<Host> {
        match self.family {
            Family::Ipv4 => {
                if let Some((a, b)) = split_4range(host) {
                    return self.validate_range(a, b).map(Host::Range);
                }
            }
            Family::Ipv6 => {
                if let Some((a, b)) = host.split_once('-') {
                    if a.contains(':') && b.contains(':') {
                        return self.validate_range(a, b).map(Host::Range);
                    }
                }
            }
        }
        self.validate_net(host, allow_name)
    }
}

/// `[addr]` without its brackets.
fn unbracket(s: &str) -> &str {
    s.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(s)
}

fn split_4range(h: &str) -> Option<(&str, &str)> {
    let (a, b) = h.split_once('-')?;
    let ok = |s: &str| s.split('.').count() == 4 && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
    (ok(a) && ok(b)).then_some((a, b))
}

/// Perl: IPAddrs.pm::normalize_6addr: the eight groups of a valid address
/// without leading zeros, in the case written (`2001:DB8::1` gives
/// `2001:DB8:0:0:0:0:0:1`). An embedded IPv4 part becomes the two groups
/// of its value (`::ffff:192.0.2.1` gives `0:0:0:0:0:ffff:c000:201`), where
/// Shorewall 5.2.9 kept it as one field and padded the address to eight
/// fields with it.
pub fn normalize_6addr(addr: &str) -> String {
    if addr == "::" {
        return "0:0:0:0:0:0:0:0".into();
    }
    let (head, tail) = match addr.find("::") {
        Some(i) => (&addr[..i], Some(&addr[i + 2..])),
        None => (addr, None),
    };
    let norm = |s: &str| -> Vec<String> {
        s.split(':')
            .filter(|p| !p.is_empty())
            .flat_map(|p| match p.parse::<Ipv4Addr>() {
                Ok(v4) => {
                    let [a, b, c, d] = v4.octets();
                    vec![format!("{:x}", u16::from_be_bytes([a, b])), format!("{:x}", u16::from_be_bytes([c, d]))]
                }
                Err(_) => {
                    let t = p.trim_start_matches('0');
                    vec![if t.is_empty() { "0".to_string() } else { t.to_string() }]
                }
            })
            .collect()
    };
    let mut h = norm(head);
    if let Some(t) = tail {
        let t = norm(t);
        while h.len() + t.len() < 8 {
            h.push("0".into());
        }
        h.extend(t);
    }
    h.join(":")
}

/// Perl: IPAddrs.pm::ip_range_explicit (IPv4): every address of `low[-high]`,
/// at most 257, the first as written.
pub fn ip_range_explicit(range: &str) -> Result<Vec<String>> {
    let (low, high) = match range.split_once('-') {
        Some((l, h)) => (l, Some(h)),
        None => (range, None),
    };
    let parse = |a: &str| parse_ipv4(a).map_err(|e| e.message(format!("Invalid IP Address ({})", a)));
    let first = parse(low)?;
    let mut out = vec![low.to_string()];
    if let Some(h) = high {
        let last = parse(h)?;
        let (first, last) = (u32::from(first), u32::from(last));
        if last < first || last - first > 256 {
            return Err(bad(format!("Invalid IP Range ({})", range)));
        }
        out.extend((first + 1..=last).map(|n| Ipv4Addr::from(n).to_string()));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Protocols and services
// ---------------------------------------------------------------------------

const PROTOCOLS: &[(&str, u32)] = &[
    ("ip", 0),
    ("icmp", 1),
    ("igmp", 2),
    ("ipencap", 4),
    ("ipip", 4),
    ("tcp", 6),
    ("egp", 8),
    ("udp", 17),
    ("rdp", 27),
    ("ipv6", 41),
    ("ipv6-route", 43),
    ("ipv6-frag", 44),
    ("gre", 47),
    ("esp", 50),
    ("ah", 51),
    ("ipv6-icmp", 58),
    ("ipv6-nonxt", 59),
    ("ipv6-opts", 60),
    ("eigrp", 88),
    ("ospf", 89),
    ("pim", 103),
    ("vrrp", 112),
    ("l2tp", 115),
    ("isis", 124),
    ("sctp", 132),
    ("udplite", 136),
    ("mpls-in-ip", 137),
    ("dccp", 33),
];

/// `/etc/protocols`, read once per process (Perl: the getprotoby* calls).
/// For a name or a number the first entry in the file wins.
#[derive(Default)]
struct ProtocolsFile {
    by_name: HashMap<String, u32>,
    by_number: HashMap<u32, String>,
}

fn protocols_file() -> &'static ProtocolsFile {
    static FILE: OnceLock<ProtocolsFile> = OnceLock::new();
    FILE.get_or_init(|| std::fs::read_to_string("/etc/protocols").map(|t| parse_protocols(&t)).unwrap_or_default())
}

fn parse_protocols(text: &str) -> ProtocolsFile {
    let mut f = ProtocolsFile::default();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("");
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() >= 2 {
            if let Ok(n) = w[1].parse::<u32>() {
                f.by_number.entry(n).or_insert_with(|| w[0].to_string());
                for name in std::iter::once(&w[0]).chain(&w[2..]) {
                    f.by_name.entry(name.to_string()).or_insert(n);
                }
            }
        }
    }
    f
}

/// Perl: getprotobyname. The built-in table first, then `/etc/protocols`.
pub fn protocol_by_name(name: &str) -> Option<u32> {
    if let Some((_, n)) = PROTOCOLS.iter().find(|(k, _)| *k == name) {
        return Some(*n);
    }
    protocols_file().by_name.get(name).copied()
}

/// Perl: getprotobynumber. The built-in table first, then `/etc/protocols`.
pub fn protocol_by_number(n: u32) -> Option<String> {
    if let Some((k, _)) = PROTOCOLS.iter().find(|(_, v)| *v == n) {
        return Some((*k).to_string());
    }
    protocols_file().by_number.get(&n).cloned()
}

const SERVICES: &[(&str, &str, u16)] = &[
    ("ftp-data", "tcp", 20),
    ("ftp", "tcp", 21),
    ("ssh", "tcp", 22),
    ("telnet", "tcp", 23),
    ("smtp", "tcp", 25),
    ("domain", "tcp", 53),
    ("domain", "udp", 53),
    ("bootps", "udp", 67),
    ("bootpc", "udp", 68),
    ("tftp", "udp", 69),
    ("http", "tcp", 80),
    ("www", "tcp", 80),
    ("pop3", "tcp", 110),
    ("ntp", "udp", 123),
    ("imap", "tcp", 143),
    ("snmp", "udp", 161),
    ("ldap", "tcp", 389),
    ("https", "tcp", 443),
    ("submission", "tcp", 587),
    ("imaps", "tcp", 993),
    ("pop3s", "tcp", 995),
];

/// `/etc/services`, read once per process: name (or alias) -> protocol ->
/// port. The first entry for a name and protocol wins; its port is `None`
/// when it is not a number from 0 to 65535.
type ServicesFile = HashMap<String, HashMap<String, Option<u16>>>;

fn services_file() -> &'static ServicesFile {
    static FILE: OnceLock<ServicesFile> = OnceLock::new();
    FILE.get_or_init(|| std::fs::read_to_string("/etc/services").map(|t| parse_services(&t)).unwrap_or_default())
}

fn parse_services(text: &str) -> ServicesFile {
    let mut f = ServicesFile::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("");
        let w: Vec<&str> = l.split_whitespace().collect();
        if w.len() < 2 {
            continue;
        }
        let Some((port, proto)) = w[1].split_once('/') else { continue };
        for name in std::iter::once(&w[0]).chain(&w[2..]) {
            f.entry(name.to_string()).or_default().entry(proto.to_string()).or_insert_with(|| port.parse().ok());
        }
    }
    f
}

/// Perl: getservbyname. The first entry for the name in `/etc/services`
/// decides, then the built-in table; an entry whose port is not a number
/// from 0 to 65535 counts as unknown.
pub fn service_by_name(name: &str, proto: &str) -> Option<u16> {
    if let Some(port) = services_file().get(name).and_then(|m| m.get(proto)) {
        return *port;
    }
    SERVICES.iter().find(|(n, p, _)| *n == name && *p == proto).map(|(_, _, v)| *v)
}

/// Perl: IPAddrs.pm::resolve_proto. `None` when the protocol is unknown.
pub fn resolve_proto(family: Family, proto: &str) -> Result<Option<u32>> {
    let proto = proto.split(':').next().unwrap_or("");
    if !proto.is_empty() && (proto.bytes().all(|c| c.is_ascii_digit()) || proto.starts_with("0x")) {
        let n = if let Some(h) = proto.strip_prefix("0x") { u64::from_str_radix(h, 16).ok() } else { proto.parse::<u64>().ok() };
        return Ok(n.filter(|n| *n <= 255).map(|n| n as u32));
    }
    if proto.contains(',') {
        return Err(bad(format!("A protocol list  ({}) is not allowed in this context", proto)));
    }
    let proto = if proto == "icmp" && family.is_v6() { "ipv6-icmp" } else { proto };
    let upper_ok = match proto {
        "all" | "ALL" => Some(0),
        "ICMP" => Some(1),
        "TCP" => Some(6),
        "UDP" => Some(17),
        _ => None,
    };
    Ok(upper_ok.or_else(|| protocol_by_name(proto)))
}

/// Perl: IPAddrs.pm::proto_name
pub fn proto_name(proto: &str) -> String {
    if !proto.is_empty() && proto.bytes().all(|c| c.is_ascii_digit()) {
        let n: u32 = proto.parse().unwrap_or(0);
        if n == 0 {
            return "all".into();
        }
        return protocol_by_number(n).unwrap_or_else(|| proto.to_string());
    }
    proto.to_string()
}

const ICMP_TYPES: &[(&str, &str)] = &[
    ("any", "any"),
    ("echo-reply", "0"),
    ("destination-unreachable", "3"),
    ("network-unreachable", "3/0"),
    ("host-unreachable", "3/1"),
    ("protocol-unreachable", "3/2"),
    ("port-unreachable", "3/3"),
    ("fragmentation-needed", "3/4"),
    ("source-route-failed", "3/5"),
    ("network-unknown", "3/6"),
    ("host-unknown", "3/7"),
    ("network-prohibited", "3/9"),
    ("host-prohibited", "3/10"),
    ("TOS-network-unreachable", "3/11"),
    ("TOS-host-unreachable", "3/12"),
    ("communication-prohibited", "3/13"),
    ("host-precedence-violation", "3/14"),
    ("precedence-cutoff", "3/15"),
    ("source-quench", "4"),
    ("redirect", "5"),
    ("network-redirect", "5/0"),
    ("host-redirect", "5/1"),
    ("TOS-network-redirect", "5/2"),
    ("TOS-host-redirect", "5/3"),
    ("echo-request", "8"),
    ("router-advertisement", "9"),
    ("router-solicitation", "10"),
    ("time-exceeded", "11"),
    ("ttl-zero-during-transit", "11/0"),
    ("ttl-zero-during-reassembly", "11/1"),
    ("parameter-problem", "12"),
    ("ip-header-bad", "12/0"),
    ("required-option-missing", "12/1"),
    ("timestamp-request", "13"),
    ("timestamp-reply", "14"),
    ("address-mask-request", "17"),
    ("address-mask-reply", "18"),
];

const ICMP6_TYPES: &[(&str, &str)] = &[
    ("any", "any"),
    ("destination-unreachable", "1"),
    ("no-route", "1/0"),
    ("communication-prohibited", "1/1"),
    ("address-unreachable", "1/3"),
    ("port-unreachable", "1/4"),
    ("packet-too-big", "2"),
    ("time-exceeded", "3"),
    ("ttl-exceeded", "3"),
    ("ttl-zero-during-transit", "3/0"),
    ("ttl-zero-during-reassembly", "3/1"),
    ("parameter-problem", "4"),
    ("bad-header", "4/0"),
    ("unknown-header-type", "4/1"),
    ("unknown-option", "4/2"),
    ("echo-request", "128"),
    ("echo-reply", "129"),
    ("router-solicitation", "133"),
    ("router-advertisement", "134"),
    ("neighbour-solicitation", "135"),
    ("neighbour-advertisement", "136"),
    ("redirect", "137"),
];

/// Perl: IPAddrs.pm::validate_icmp
pub fn validate_icmp(t: &str) -> Result<IcmpType> {
    let v = ICMP_TYPES.iter().find(|(k, _)| *k == t).map_or(t, |(_, v)| *v);
    IcmpType::parse(v).ok_or_else(|| bad(format!("Invalid ICMP Type ({})", t)))
}

/// Perl: IPAddrs.pm::validate_icmp6
pub fn validate_icmp6(t: &str) -> Result<IcmpType> {
    let v = ICMP6_TYPES.iter().find(|(k, _)| *k == t).map_or(t, |(_, v)| *v);
    IcmpType::parse(v).ok_or_else(|| bad(format!("Invalid IPv6 ICMP Type ({})", t)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    fn v4(sys: &FakeSystem) -> IpCtx<'_> {
        IpCtx::new(Family::Ipv4, false, sys)
    }
    fn v6(sys: &FakeSystem) -> IpCtx<'_> {
        IpCtx::new(Family::Ipv6, false, sys)
    }
    fn text<T: ToString>(r: Result<T>) -> String {
        r.unwrap().to_string()
    }

    #[test]
    fn v4_addresses() {
        assert_eq!(parse_ipv4("10.1.2.3"), Ok(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(parse_ipv4("10.1.2"), Err(AddrError::Invalid));
        assert_eq!(parse_ipv4("256.1.1.1"), Err(AddrError::Invalid));
        assert_eq!(parse_ipv4("1.1.1.x"), Err(AddrError::Invalid));
        assert_eq!(parse_ipv4("010.1.2.3"), Err(AddrError::Strict("leading zeros are not allowed in an IPv4 address")));
        let n = Ipv4Net::new(Ipv4Addr::new(1, 2, 3, 0), 24).unwrap();
        assert_eq!((n.mask(), u32::from(n.addr())), (0xffff_ff00, 0x0102_0300));
        assert_eq!(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).unwrap().mask(), 0);
        assert_eq!(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap().mask(), u32::MAX);
        assert!(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 33).is_none());
    }

    #[test]
    fn v4_nets() {
        let s = FakeSystem::new();
        let c = v4(&s);
        assert_eq!(text(c.validate_net("10.0.0.0/8", false)), "10.0.0.0/8");
        assert_eq!(text(c.validate_net("10.0.0.1/32", false)), "10.0.0.1");
        assert_eq!(text(c.validate_net("1.2.3.4", false)), "1.2.3.4");
        let p = c.validate_net_pair("1.2.3.0/24").unwrap();
        assert_eq!((p.addr_text.as_str(), p.net), ("1.2.3.0", Net::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 0)), 24).unwrap()));
        assert!(c.validate_net("1.2.3.4/33", false).is_err());
        assert!(c.validate_net("1.2.3.4/8/9", false).is_err());
        assert!(c.validate_net("", false).is_err());
        assert!(c.validate_net("+set", false).is_err());
        assert!(c.validate_net("foo", false).is_err());
    }

    #[test]
    fn dns_names() {
        let mut s = FakeSystem::new();
        s.dns.insert("example.org".into(), vec!["192.0.2.1".parse().unwrap()]);
        // getaddrinfo reads 010 as octal; the stricter check comes first
        s.dns.insert("010.1.1.1".into(), vec!["8.1.1.1".parse().unwrap()]);
        let c = v4(&s);
        assert_eq!(text(c.validate_net("example.org", true)), "192.0.2.1");
        assert!(c.validate_net("nosuch.example", true).is_err());
        assert!(c.validate_net("010.1.1.1", true).is_err());
        let d = IpCtx::new(Family::Ipv4, true, &s);
        assert_eq!(d.validate_net("example.org", true).unwrap(), Host::Name("example.org".into()));
        assert!(d.validate_net("nosuch.example", true).is_err());
    }

    #[test]
    fn ranges() {
        let s = FakeSystem::new();
        assert_eq!(text(v4(&s).validate_range("1.1.1.1", "1.1.1.9")), "1.1.1.1-1.1.1.9");
        assert!(v4(&s).validate_range("1.1.1.9", "1.1.1.1").is_err());
        assert_eq!(text(v4(&s).validate_host("1.1.1.1-1.1.1.9", false)), "1.1.1.1-1.1.1.9");
        assert_eq!(ip_range_explicit("1.1.1.1-1.1.1.3").unwrap(), vec!["1.1.1.1", "1.1.1.2", "1.1.1.3"]);
        assert!(ip_range_explicit("1.1.1.1-1.1.9.9").is_err());
        let r = v6(&s).validate_range("2001:DB8::1", "[2001:db8::9]").unwrap();
        assert_eq!((r.to_string(), r.range.high()), ("2001:DB8::1-2001:db8::9".to_string(), "2001:db8::9".parse::<IpAddr>().unwrap()));
        assert!(v6(&s).validate_range("2001:db8::9", "2001:db8::1").is_err());
        assert!(v6(&s).validate_range("2001:db8::1", "2001:db8::1").is_err());
        // bounds with an embedded IPv4 part are compared by value
        assert_eq!(text(v6(&s).validate_range("::ffff:1.2.3.4", "::ffff:1.2.4.0")), "::ffff:1.2.3.4-::ffff:1.2.4.0");
        assert_eq!(text(v6(&s).validate_range("64:ff9b::192.0.2.1", "64:ff9b::c000:2ff")), "64:ff9b::192.0.2.1-64:ff9b::c000:2ff");
        assert!(v6(&s).validate_range("::0.0.0.5", "::3").is_err());
        assert!(v6(&s).validate_range("::ffff:1.2.4.0", "::ffff:1.2.3.255").is_err());
    }

    #[test]
    fn v6_addresses() {
        for a in ["::", "::1", "fe80::1", "2001:db8:0:0:0:0:0:1", "::ffff:1.2.3.4", "ff00::", "2001:DB8::1"] {
            assert!(parse_ipv6(a).is_ok(), "{}", a);
        }
        for a in ["", ":", ":::", "1::2::3", "12345::", "1:2:3:4:5:6:7:8:9", "g::1", ":1:2:3:4:5:6:7"] {
            assert_eq!(parse_ipv6(a), Err(AddrError::Invalid), "{}", a);
        }
        // valid forms that Shorewall 5.2.9 rejected
        for (a, ip) in [
            ("::2:3:4:5:6:7:8", Ipv6Addr::new(0, 2, 3, 4, 5, 6, 7, 8)),
            ("::a:b:c:d:e:1.2.3.4", Ipv6Addr::new(0, 0xa, 0xb, 0xc, 0xd, 0xe, 0x102, 0x304)),
            ("64:ff9b::192.0.2.1", Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0xc000, 0x201)),
            ("1::1.2.3.4", Ipv6Addr::new(1, 0, 0, 0, 0, 0, 0x102, 0x304)),
        ] {
            assert_eq!(parse_ipv6(a), Ok(ip), "{}", a);
        }
        for (a, why) in [
            ("::ffff:01.2.3.4", "leading zeros are not allowed in an embedded IPv4 address"),
            (":::1.2.3.4", "':::' is not allowed"),
            ("::1.2.3.4::", "an embedded IPv4 address must end the address"),
            ("1:2:3:4:5:6:7:8::", "'::' must stand for at least one group of zeros"),
        ] {
            assert_eq!(parse_ipv6(a), Err(AddrError::Strict(why)), "{}", a);
        }
        assert_eq!(normalize_6addr("::"), "0:0:0:0:0:0:0:0");
        assert_eq!(normalize_6addr("2001:0db8::1"), "2001:db8:0:0:0:0:0:1");
        assert_eq!(normalize_6addr("::1"), "0:0:0:0:0:0:0:1");
        assert_eq!(normalize_6addr("fe80::"), "fe80:0:0:0:0:0:0:0");
        // an embedded IPv4 part is two groups
        assert_eq!(normalize_6addr("::FFFF:192.0.2.1"), "0:0:0:0:0:FFFF:c000:201");
        assert_eq!(normalize_6addr("::0.0.0.5"), "0:0:0:0:0:0:0:5");
        assert_eq!(normalize_6addr("1:2:3:4:5:6:10.0.0.1"), "1:2:3:4:5:6:a00:1");
        assert_eq!(normalize_6addr("64:ff9b::192.0.2.1"), "64:ff9b:0:0:0:0:c000:201");
    }

    #[test]
    fn tunnel_nets() {
        let ok = |f, v: &str| parse_tunnel_net(f, v).map(|n| (n.addr().to_string(), n.prefix()));
        assert_eq!(ok(Family::Ipv4, "192.0.2.1"), Ok(("192.0.2.1".into(), 32)));
        assert_eq!(ok(Family::Ipv4, "192.0.2.0/24"), Ok(("192.0.2.0".into(), 24)));
        assert_eq!(ok(Family::Ipv6, "2001:db8::1"), Ok(("2001:db8::1".into(), 128)));
        assert_eq!(ok(Family::Ipv6, "2001:DB8::/32"), Ok(("2001:db8::".into(), 32)));
        assert_eq!(ok(Family::Ipv6, "64:ff9b::192.0.2.1"), Ok(("64:ff9b::c000:201".into(), 128)));
        for (f, v) in [
            (Family::Ipv4, "999.999.999.999"),
            (Family::Ipv4, "1.2.3"),
            (Family::Ipv4, "1.2.3.4/33"),
            (Family::Ipv4, "1.2.3.4/"),
            (Family::Ipv4, "1.2.3.4/x"),
            (Family::Ipv4, "1.2.3.4/8/9"),
            (Family::Ipv4, "2001:db8::1"),
            (Family::Ipv4, "1x2x3x4"),
            (Family::Ipv6, "192.0.2.1"),
            (Family::Ipv6, "2001:db8::1/129"),
            (Family::Ipv6, "[2001:db8::1]"),
            (Family::Ipv6, "host.example"),
        ] {
            assert_eq!(parse_tunnel_net(f, v), Err(AddrError::Invalid), "{}", v);
        }
        assert_eq!(parse_tunnel_net(Family::Ipv4, "010.1.1.1"), Err(AddrError::Strict("leading zeros are not allowed in an IPv4 address")));
    }

    #[test]
    fn v6_nets() {
        let s = FakeSystem::new();
        let c = v6(&s);
        assert_eq!(text(c.validate_net("fe80::/10", false)), "fe80::/10");
        assert_eq!(text(c.validate_net("[fe80::]/10", false)), "fe80::/10");
        assert_eq!(text(c.validate_net("[::1]", false)), "::1");
        assert!(c.validate_net("::1/129", false).is_err());
        assert_eq!(text(c.validate_net("::/0", false)), "::/0");
        let p = c.validate_net_pair("2001:DB8::/32").unwrap();
        assert_eq!((p.addr_text.as_str(), p.net.family(), p.net.prefix(), p.net.is_host()), ("2001:DB8::", Family::Ipv6, 32, false));
    }

    /// A newly rejected address fails the compilation at its line, with the
    /// address and the reason, wherever it is written.
    #[test]
    fn rejected_in_configuration() {
        use crate::compiler::tests_support::case_error;
        let v4 = "Invalid IP Address (010.1.1.1): leading zeros are not allowed in an IPv4 address";
        for (file, text, expect) in [
            ("rules", "ACCEPT\tnet:010.1.1.1\t$FW\ttcp\t22\n", v4),
            ("rules", "DNAT\tnet\tloc:010.1.1.1\ttcp\t80\n", v4),
            ("rules", "ACCEPT\tnet:010.1.1.1-10.1.1.9\t$FW\ttcp\t22\n", v4),
            ("snat", "SNAT(010.1.1.1)\t192.168.0.0/16\tNET_IF\n", v4),
            ("snat", "MASQUERADE\t192.168.01.0/24\tNET_IF\n", "Invalid IP address (192.168.01.0): leading zeros are not allowed in an IPv4 address"),
        ] {
            let e = case_error("v4-two-interfaces", &[(file, text)]);
            assert!(e.contains(expect) && e.contains(&format!("/{}:1", file)), "{}: {}", text, e);
        }
        let e = case_error("v6-two-interfaces", &[("rules", "ACCEPT\tnet:[::ffff:01.2.3.4]\t$FW\ttcp\t22\n")]);
        assert!(e.contains("Invalid IPv6 Address (::ffff:01.2.3.4): leading zeros are not allowed in an embedded IPv4 address"), "{}", e);
    }

    /// An IPsec tunnel-src/tunnel-dst value that is not an address or a
    /// network of the family fails the compilation at its line.
    #[test]
    fn tunnel_values_in_configuration() {
        use crate::compiler::tests_support::case_error;
        let zones4 = "fw\tfirewall\nnet\tipv4\nloc\tipv4\nvpn\tipsec\t";
        let zones6 = "fw\tfirewall\nnet\tipv6\nloc\tipv6\nvpn\tipsec\t";
        for (case, file, text, line, expect) in [
            ("v4-nat", "zones", format!("{}mode=tunnel,tunnel-src=999.999.999.999\n", zones4), 4, "Invalid value (999.999.999.999) for option \"tunnel-src\""),
            ("v4-nat", "zones", format!("{}-\ttunnel-src=1x2x3x4\n", zones4), 4, "Invalid value (1x2x3x4) for option \"tunnel-src\""),
            ("v4-nat", "zones", format!("{}-\t-\ttunnel-dst=010.1.1.0/24\n", zones4), 4, "Invalid value (010.1.1.0/24) for option \"tunnel-dst\": leading zeros are not allowed in an IPv4 address"),
            ("v4-nat", "snat", "MASQUERADE\t192.168.0.0/16\tNET_IF\t-\t-\ttunnel-dst=1.2.3.4/33\n".to_string(), 1, "Invalid value (1.2.3.4/33) for option \"tunnel-dst\""),
            ("v4-nat", "snat", "MASQUERADE\t192.168.0.0/16\tNET_IF\t-\t-\ttunnel-src!=2001:db8::1\n".to_string(), 1, "Invalid value (2001:db8::1) for option \"tunnel-src\""),
            ("v6-snat", "zones", format!("{}tunnel-dst=2001:db8::/129\n", zones6), 4, "Invalid value (2001:db8::/129) for option \"tunnel-dst\""),
            ("v6-snat", "zones", format!("{}tunnel-src=192.0.2.1\n", zones6), 4, "Invalid value (192.0.2.1) for option \"tunnel-src\""),
            ("v6-snat", "zones", format!("{}tunnel-src=[2001:db8::1]\n", zones6), 4, "Invalid value ([2001:db8::1]) for option \"tunnel-src\""),
        ] {
            let e = case_error(case, &[(file, &text)]);
            assert!(e.contains(expect) && e.contains(&format!("/{}:{}", file, line)), "{}: {}", text, e);
        }
    }

    /// The address corpus, `tests/fixtures/addresses/corpus.txt`: about 200
    /// inputs to the validators, recorded from the hand-written checks of
    /// Shorewall 5.2.9 before addresses were parsed with `std::net`.
    ///
    /// Each entry is `$ <family> <kind> <input>` followed by either
    /// - `= <result>`: the result, unchanged; or
    /// - `- <old result>`, `+ <new result>` and `> now rejected`: an input
    ///   that was accepted and is rejected by the stricter parsing; or `>
    ///   rejected earlier`: a range that was rejected for its order and now
    ///   for a bound, with the reason; or `> now accepted`: a valid IPv6
    ///   input Shorewall rejected; or `> now out of order`: an IPv6 range
    ///   Shorewall accepted whose bounds are not in increasing order.
    ///
    /// A result is `ok <text>` or `error <message>`. The kinds are the
    /// validators: `address` (`validate_address`), `net` and `name`
    /// (`validate_net` without and with names), `host`, `range` (two words),
    /// `pair` (`validate_net_pair`: the address text and the prefix) and
    /// `explicit` (`ip_range_explicit`). Names resolve through a fixed table
    /// (see `corpus_system`).
    #[test]
    fn corpus() {
        const CORPUS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/addresses/corpus.txt"));
        let sys = corpus_system();
        // SW_CORPUS_WRITE=<file> writes what the validators give now, in the `=` form
        if let Ok(out) = std::env::var("SW_CORPUS_WRITE") {
            let text: String = CORPUS.lines().filter_map(|l| l.strip_prefix("$ ")).map(|e| format!("$ {}\n= {}\n", e, render(&sys, e))).collect();
            std::fs::write(out, text).unwrap();
        }
        let mut errors = Vec::new();
        let (mut entries, mut changed) = (0, 0);
        let mut lines = CORPUS.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).peekable();
        while let Some(l) = lines.next() {
            let e = l.strip_prefix("$ ").unwrap_or_else(|| panic!("bad corpus line: {}", l));
            entries += 1;
            let mut next = || lines.next().unwrap_or_else(|| panic!("{}: incomplete entry", e));
            let first = next();
            let expected = if let Some(r) = first.strip_prefix("= ") {
                r.to_string()
            } else {
                let old = first.strip_prefix("- ").unwrap_or_else(|| panic!("{}: bad line {}", e, first));
                let new = next().strip_prefix("+ ").unwrap_or_else(|| panic!("{}: no new result", e)).to_string();
                let named = || assert!(new.starts_with("error ") && new.contains("): "), "{}: the error must name the address and the reason", e);
                match next() {
                    "> now rejected" => {
                        assert!(old.starts_with("ok"), "{}: was not accepted", e);
                        named();
                    }
                    "> rejected earlier" => {
                        assert!(old.starts_with("error "), "{}: was not rejected", e);
                        named();
                    }
                    "> now accepted" => assert!(old.starts_with("error ") && new.starts_with("ok"), "{}: was not rejected, or is not accepted", e),
                    "> now out of order" => assert!(old.starts_with("ok") && new.starts_with("error Invalid IPv6 Range ("), "{}: was not accepted, or is not a range error", e),
                    r => panic!("{}: unknown reason {}", e, r),
                }
                changed += 1;
                new
            };
            let got = render(&sys, e);
            if got != expected {
                errors.push(format!("$ {}\n  expected: {}\n  got:      {}", e, expected, got));
            }
        }
        assert!(errors.is_empty(), "{} of {} entries differ:\n{}", errors.len(), entries, errors.join("\n"));
        assert!(entries > 180 && changed > 30, "{} entries, {} changed", entries, changed);
    }

    fn corpus_system() -> FakeSystem {
        let mut sys = FakeSystem::new();
        for (name, addr) in [
            ("example.org", "192.0.2.1"),
            // what getaddrinfo makes of these (inet_aton: octal, short forms)
            ("010.1.1.1", "8.1.1.1"),
            ("1.2.3", "1.2.0.3"),
            ("host6", "2001:db8::5"),
            ("::01.2.3.4", "::102:304"),
        ] {
            sys.dns.insert(name.into(), vec![addr.parse().unwrap()]);
        }
        sys
    }

    fn render(sys: &FakeSystem, entry: &str) -> String {
        fn msg<T>(r: Result<T>, f: impl Fn(T) -> String) -> String {
            match r {
                Ok(v) => format!("ok {}", f(v)).trim_end().to_string(),
                Err(e) => format!("error {}", e),
            }
        }
        let mut w = entry.splitn(3, ' ');
        let (fam, kind, input) = (w.next().unwrap(), w.next().unwrap(), w.next().unwrap_or(""));
        let c = IpCtx::new(if fam == "4" { Family::Ipv4 } else { Family::Ipv6 }, false, sys);
        let join = |v: Vec<Address>| v.iter().map(|a| a.text.as_str()).collect::<Vec<_>>().join(" ");
        match kind {
            "address" => msg(c.validate_address(input, false), join),
            "name" => msg(c.validate_net(input, true), |v| v.to_string()),
            "net" => msg(c.validate_net(input, false), |v| v.to_string()),
            "host" => msg(c.validate_host(input, false), |v| v.to_string()),
            "range" => {
                let (l, h) = input.split_once(' ').unwrap();
                msg(c.validate_range(l, h), |v| v.to_string())
            }
            "explicit" => msg(ip_range_explicit(input), |v| v.join(" ")),
            "pair" => msg(c.validate_net_pair(input), |n| format!("{} {}", n.addr_text, n.net.prefix())),
            _ => panic!("unknown kind {}", kind),
        }
    }

    #[test]
    fn protocols() {
        assert_eq!(resolve_proto(Family::Ipv4, "tcp").unwrap(), Some(6));
        assert_eq!(resolve_proto(Family::Ipv4, "UDP").unwrap(), Some(17));
        assert_eq!(resolve_proto(Family::Ipv4, "icmp").unwrap(), Some(1));
        assert_eq!(resolve_proto(Family::Ipv6, "icmp").unwrap(), Some(58));
        assert_eq!(resolve_proto(Family::Ipv4, "ipv6-icmp").unwrap(), Some(58));
        assert_eq!(resolve_proto(Family::Ipv4, "0x11").unwrap(), Some(17));
        assert_eq!(resolve_proto(Family::Ipv4, "300").unwrap(), None);
        assert_eq!(resolve_proto(Family::Ipv4, "6:syn").unwrap(), Some(6));
        assert!(resolve_proto(Family::Ipv4, "tcp,udp").is_err());
        assert_eq!(resolve_proto(Family::Ipv4, "nosuchproto").unwrap(), None);
        assert_eq!(proto_name("6"), "tcp");
        assert_eq!(proto_name("17"), "udp");
        assert_eq!(proto_name("0"), "all");
        assert_eq!(proto_name("udp"), "udp");
    }

    #[test]
    fn icmp_types() {
        assert_eq!(validate_icmp("echo-request").unwrap().to_string(), "8");
        assert_eq!(validate_icmp("fragmentation-needed").unwrap().to_string(), "3/4");
        assert_eq!(validate_icmp("3/4").unwrap().to_string(), "3/4");
        assert!(validate_icmp("300").is_err());
        assert!(validate_icmp("bogus").is_err());
        assert_eq!(validate_icmp6("packet-too-big").unwrap().to_string(), "2");
        assert_eq!(validate_icmp6("141").unwrap().to_string(), "141");
        assert!(validate_icmp6("echo-request-x").is_err());
    }

    #[test]
    fn port_services() {
        assert_eq!(service_by_name("ssh", "tcp"), Some(22));
        assert_eq!(service_by_name("domain", "udp"), Some(53));
        assert_eq!(service_by_name("nosuchsvc-zzz", "tcp"), None);
    }

    /// The maps give what a scan of the file from the top gives: the first
    /// entry for a name (or alias) and protocol, or for a protocol number.
    #[test]
    fn services_and_protocols_files() {
        let services = "# comment\n\
            ssh 22/tcp # SSH\n\
            ssh 2222/tcp\n\
            ssh 22/udp\n\
            web 8080/tcp www alt-http\n\
            www 80/tcp\n\
            broken 70000/tcp\n\
            broken 7/tcp\n\
            noslash 99\n\
            noslash 98/tcp\n\
            short\n\
            \x20 indented 5/sctp\n";
        let scan = |name: &str, proto: &str| -> Option<Option<u16>> {
            for l in services.lines() {
                let l = l.split('#').next().unwrap_or("");
                let w: Vec<&str> = l.split_whitespace().collect();
                if w.len() >= 2 && (w[0] == name || w[2..].contains(&name)) {
                    if let Some((p, pr)) = w[1].split_once('/') {
                        if pr == proto {
                            return Some(p.parse().ok());
                        }
                    }
                }
            }
            None
        };
        let f = parse_services(services);
        for name in ["ssh", "web", "www", "alt-http", "broken", "noslash", "short", "indented", "absent", "#", "SSH"] {
            for proto in ["tcp", "udp", "sctp", ""] {
                assert_eq!(f.get(name).and_then(|m| m.get(proto)).copied(), scan(name, proto), "{} {}", name, proto);
            }
        }
        assert_eq!(f["www"]["tcp"], Some(8080));
        assert_eq!(f["broken"]["tcp"], None);

        let protocols = "ip 0 IP\n\
            tcp 6 TCP # comment\n\
            tcp2 6 TCPX\n\
            TCP 66\n\
            bad x BAD\n\
            # 7 hash\n\
            udp 17 UDP\n";
        let p = parse_protocols(protocols);
        assert_eq!(p.by_name.get("tcp"), Some(&6));
        assert_eq!(p.by_name.get("TCP"), Some(&6));
        assert_eq!(p.by_name.get("TCPX"), Some(&6));
        assert_eq!(p.by_name.get("bad"), None);
        assert_eq!(p.by_name.get("BAD"), None);
        assert_eq!(p.by_name.get("hash"), None);
        assert_eq!(p.by_number.get(&6).map(String::as_str), Some("tcp"));
        assert_eq!(p.by_number.get(&66).map(String::as_str), Some("TCP"));
        assert_eq!(p.by_number.get(&17).map(String::as_str), Some("udp"));
        assert_eq!(p.by_number.get(&7), None);
    }
}
