// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Address, network, range, protocol and ICMP-type validation (Perl: IPAddrs.pm).

use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::system::System;

pub const IPV4_MULTICAST: &str = "224.0.0.0/4";
pub const IPV6_MULTICAST: &str = "ff00::/8";
pub const IPV6_LINKLOCAL: &str = "fe80::/10";
pub const NILIPV4: &str = "0.0.0.0";
pub const NILIPV6: &str = "::";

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

    /// Perl: IPAddrs.pm::ALLIP
    pub fn allip(&self) -> &'static str {
        self.family.allip()
    }

    /// Perl: IPAddrs.pm::NILIP
    pub fn nilip(&self) -> &'static str {
        match self.family {
            Family::Ipv4 => NILIPV4,
            Family::Ipv6 => NILIPV6,
        }
    }

    /// Perl: IPAddrs.pm::VLSM
    pub fn vlsm_width(&self) -> u32 {
        self.family.addr_bits()
    }

    /// Perl: IPAddrs.pm::valid_address
    pub fn valid_address(&self, a: &str) -> bool {
        match self.family {
            Family::Ipv4 => valid_4address(a),
            Family::Ipv6 => valid_6address(a),
        }
    }

    /// Perl: IPAddrs.pm::validate_address. Returns every resolved address.
    pub fn validate_address(&self, addr: &str, allow_name: bool) -> Result<Vec<String>> {
        if self.valid_address(addr) {
            return Ok(vec![addr.to_string()]);
        }
        if !allow_name {
            return Err(bad(match self.family {
                Family::Ipv4 => format!("Invalid IP Address ({})", addr),
                Family::Ipv6 => format!("Invalid IPv6 Address ({})", addr),
            }));
        }
        let v = self.sys.resolve(addr, self.family);
        if v.is_empty() {
            return Err(Error::config(ErrorKind::Undefined, format!("Unknown Host ({})", addr), None));
        }
        Ok(v)
    }

    /// Perl: IPAddrs.pm::resolve_dnsname
    pub fn resolve_dnsname(&self, name: &str) -> Result<Vec<String>> {
        let v = self.sys.resolve(name, self.family);
        if v.is_empty() {
            return Err(Error::config(ErrorKind::Undefined, format!("Unknown Host ({})", name), None));
        }
        Ok(v)
    }

    /// Perl: IPAddrs.pm::validate_net (list context): returns the address and VLSM.
    pub fn validate_net_pair(&self, net: &str) -> Result<(String, u32)> {
        let (a, v) = self.validate_net_impl(net, false)?;
        Ok((a, v))
    }

    /// Perl: IPAddrs.pm::validate_net (scalar context).
    pub fn validate_net(&self, net: &str, allow_name: bool) -> Result<String> {
        let (a, vlsm) = self.validate_net_impl(net, allow_name)?;
        if self.valid_address(&a) {
            Ok(if vlsm == self.vlsm_width() { a } else { format!("{}/{}", a, vlsm) })
        } else {
            Ok(a)
        }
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

    fn validate_net_impl(&self, input: &str, allow_name: bool) -> Result<(String, u32)> {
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
                if !self.valid_address(&net) {
                    return Err(bad(match self.family {
                        Family::Ipv4 => format!("Invalid IP address ({})", net),
                        Family::Ipv6 => format!("Invalid IPv6 address ({})", net),
                    }));
                }
                Ok((net, n))
            }
            None => {
                if input.contains('/') {
                    return Err(bad(format!("Invalid Network address ({})", input)));
                }
                let addrs = self.validate_address(&net, allow_name)?;
                let first = if self.defer_dns { net } else { addrs.into_iter().next().unwrap_or(net) };
                Ok((first, width))
            }
        }
    }

    /// Perl: IPAddrs.pm::validate_range
    pub fn validate_range(&self, low: &str, high: &str) -> Result<String> {
        match self.family {
            Family::Ipv4 => {
                self.validate_address(low, false)?;
                self.validate_address(high, false)?;
                if decode_4addr(low) > decode_4addr(high) {
                    return Err(bad(format!("Invalid IP Range ({}-{})", low, high)));
                }
                Ok(format!("{}-{}", low, high))
            }
            Family::Ipv6 => {
                let strip = |s: &str| -> String { s.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(s).to_string() };
                let (low, high) = (strip(low), strip(high));
                self.validate_address(&low, false)?;
                self.validate_address(&high, false)?;
                let l = normalize_6addr(&low);
                let h = normalize_6addr(&high);
                for (a, b) in l.split(':').zip(h.split(':')) {
                    let (x, y) = (u32::from_str_radix(a, 16).unwrap_or(0), u32::from_str_radix(b, 16).unwrap_or(0));
                    if x == y {
                        continue;
                    }
                    if x < y {
                        return Ok(format!("{}-{}", low, high));
                    }
                    break;
                }
                Err(bad(format!("Invalid IPv6 Range ({}-{})", low, high)))
            }
        }
    }

    /// Perl: IPAddrs.pm::validate_host
    pub fn validate_host(&self, host: &str, allow_name: bool) -> Result<String> {
        match self.family {
            Family::Ipv4 => {
                if let Some((a, b)) = split_4range(host) {
                    self.validate_range(a, b)
                } else {
                    self.validate_net(host, allow_name)
                }
            }
            Family::Ipv6 => {
                if let Some((a, b)) = host.split_once('-') {
                    if a.contains(':') && b.contains(':') {
                        return self.validate_range(a, b);
                    }
                }
                self.validate_net(host, allow_name)
            }
        }
    }

    /// Perl: IPAddrs.pm::validate_icmp / validate_icmp6
    pub fn validate_icmp_type(&self, t: &str) -> Result<String> {
        match self.family {
            Family::Ipv4 => validate_icmp(t),
            Family::Ipv6 => validate_icmp6(t),
        }
    }

    /// Perl: IPAddrs.pm::resolve_proto
    pub fn resolve_proto(&self, proto: &str) -> Result<Option<u32>> {
        resolve_proto(self.family, proto)
    }
}

fn split_4range(h: &str) -> Option<(&str, &str)> {
    let (a, b) = h.split_once('-')?;
    let ok = |s: &str| s.split('.').count() == 4 && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
    (ok(a) && ok(b)).then_some((a, b))
}

/// Perl: IPAddrs.pm::valid_4address
pub fn valid_4address(a: &str) -> bool {
    let p: Vec<&str> = a.split('.').collect();
    p.len() == 4 && p.iter().all(|x| !x.is_empty() && x.bytes().all(|c| c.is_ascii_digit()) && x.parse::<u32>().is_ok_and(|n| n < 256))
}

/// Perl: IPAddrs.pm::decodeaddr
pub fn decode_4addr(a: &str) -> u32 {
    a.split('.').fold(0u32, |acc, p| (acc << 8) | p.parse::<u32>().unwrap_or(0))
}

/// Perl: IPAddrs.pm::encodeaddr
pub fn encode_4addr(n: u32) -> String {
    format!("{}.{}.{}.{}", (n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255)
}

/// Perl: IPAddrs.pm::valid_6address
pub fn valid_6address(address: &str) -> bool {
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

/// Perl: IPAddrs.pm::normalize_6addr (input must be a valid address)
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
            .map(|p| {
                let t = p.trim_start_matches('0');
                if t.is_empty() { "0".to_string() } else { t.to_string() }
            })
            .collect()
    };
    let mut h = norm(head);
    match tail {
        Some(t) => {
            let t = norm(t);
            while h.len() + t.len() < 8 {
                h.push("0".into());
            }
            h.extend(t);
        }
        None => {}
    }
    h.join(":")
}

/// Perl: IPAddrs.pm::ip_range_explicit (IPv4)
pub fn ip_range_explicit(range: &str) -> Result<Vec<String>> {
    let (low, high) = match range.split_once('-') {
        Some((l, h)) => (l, Some(h)),
        None => (range, None),
    };
    if !valid_4address(low) {
        return Err(bad(format!("Invalid IP Address ({})", low)));
    }
    let mut out = vec![low.to_string()];
    if let Some(h) = high {
        if !valid_4address(h) {
            return Err(bad(format!("Invalid IP Address ({})", h)));
        }
        let (first, last) = (decode_4addr(low), decode_4addr(h));
        if last < first || last - first > 256 {
            return Err(bad(format!("Invalid IP Range ({})", range)));
        }
        for n in first + 1..=last {
            out.push(encode_4addr(n));
        }
    }
    Ok(out)
}

/// Mask of the first `vlsm` bits as 8 hex digits (Perl: vlsm_to_mask / in_hex8).
pub fn vlsm_to_mask(vlsm: u32) -> String {
    let m: u32 = if vlsm == 0 { 0 } else { u32::MAX << (32 - vlsm.min(32)) };
    format!("0x{:08x}", m)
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

fn protocols_file() -> Vec<(String, u32)> {
    let mut v = Vec::new();
    if let Ok(t) = std::fs::read_to_string("/etc/protocols") {
        for l in t.lines() {
            let l = l.split('#').next().unwrap_or("");
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() >= 2 {
                if let Ok(n) = w[1].parse::<u32>() {
                    v.push((w[0].to_string(), n));
                    for a in &w[2..] {
                        v.push((a.to_string(), n));
                    }
                }
            }
        }
    }
    v
}

/// Perl: getprotobyname
pub fn protocol_by_name(name: &str) -> Option<u32> {
    if let Some((_, n)) = PROTOCOLS.iter().find(|(k, _)| *k == name) {
        return Some(*n);
    }
    protocols_file().into_iter().find(|(k, _)| k == name).map(|(_, n)| n)
}

/// Perl: getprotobynumber
pub fn protocol_by_number(n: u32) -> Option<String> {
    if let Some((k, _)) = PROTOCOLS.iter().find(|(_, v)| *v == n) {
        return Some((*k).to_string());
    }
    protocols_file().into_iter().find(|(_, v)| *v == n).map(|(k, _)| k)
}

const SERVICES: &[(&str, &str, u32)] = &[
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

/// Perl: getservbyname
pub fn service_by_name(name: &str, proto: &str) -> Option<u32> {
    if let Ok(t) = std::fs::read_to_string("/etc/services") {
        for l in t.lines() {
            let l = l.split('#').next().unwrap_or("");
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.len() >= 2 && (w[0] == name || w[2..].contains(&name)) {
                if let Some((p, pr)) = w[1].split_once('/') {
                    if pr == proto {
                        return p.parse().ok();
                    }
                }
            }
        }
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

fn numeric_icmp(t: &str) -> bool {
    let (a, b) = match t.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (t, None),
    };
    let num = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) && s.parse::<u32>().is_ok_and(|n| n < 256);
    num(a) && b.is_none_or(num)
}

/// Perl: IPAddrs.pm::validate_icmp
pub fn validate_icmp(t: &str) -> Result<String> {
    if let Some((_, v)) = ICMP_TYPES.iter().find(|(k, _)| *k == t) {
        return Ok((*v).to_string());
    }
    if numeric_icmp(t) {
        return Ok(t.to_string());
    }
    Err(bad(format!("Invalid ICMP Type ({})", t)))
}

/// Perl: IPAddrs.pm::validate_icmp6
pub fn validate_icmp6(t: &str) -> Result<String> {
    if let Some((_, v)) = ICMP6_TYPES.iter().find(|(k, _)| *k == t) {
        return Ok((*v).to_string());
    }
    if numeric_icmp(t) {
        return Ok(t.to_string());
    }
    Err(bad(format!("Invalid IPv6 ICMP Type ({})", t)))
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

    #[test]
    fn v4_addresses() {
        assert!(valid_4address("10.1.2.3"));
        assert!(!valid_4address("10.1.2"));
        assert!(!valid_4address("256.1.1.1"));
        assert!(!valid_4address("1.1.1.x"));
        assert_eq!(decode_4addr("1.2.3.4"), 0x01020304);
        assert_eq!(encode_4addr(0x01020304), "1.2.3.4");
        assert_eq!(vlsm_to_mask(8), "0xff000000");
        assert_eq!(vlsm_to_mask(0), "0x00000000");
    }

    #[test]
    fn v4_nets() {
        let s = FakeSystem::new();
        let c = v4(&s);
        assert_eq!(c.validate_net("10.0.0.0/8", false).unwrap(), "10.0.0.0/8");
        assert_eq!(c.validate_net("10.0.0.1/32", false).unwrap(), "10.0.0.1");
        assert_eq!(c.validate_net("1.2.3.4", false).unwrap(), "1.2.3.4");
        assert_eq!(c.validate_net_pair("1.2.3.0/24").unwrap(), ("1.2.3.0".to_string(), 24));
        assert!(c.validate_net("1.2.3.4/33", false).is_err());
        assert!(c.validate_net("1.2.3.4/8/9", false).is_err());
        assert!(c.validate_net("", false).is_err());
        assert!(c.validate_net("+set", false).is_err());
        assert!(c.validate_net("foo", false).is_err());
    }

    #[test]
    fn dns_names() {
        let mut s = FakeSystem::new();
        s.dns.insert("example.org".into(), vec!["192.0.2.1".into()]);
        let c = v4(&s);
        assert_eq!(c.validate_net("example.org", true).unwrap(), "192.0.2.1");
        assert!(c.validate_net("nosuch.example", true).is_err());
    }

    #[test]
    fn ranges() {
        let s = FakeSystem::new();
        assert_eq!(v4(&s).validate_range("1.1.1.1", "1.1.1.9").unwrap(), "1.1.1.1-1.1.1.9");
        assert!(v4(&s).validate_range("1.1.1.9", "1.1.1.1").is_err());
        assert_eq!(v4(&s).validate_host("1.1.1.1-1.1.1.9", false).unwrap(), "1.1.1.1-1.1.1.9");
        assert_eq!(ip_range_explicit("1.1.1.1-1.1.1.3").unwrap(), vec!["1.1.1.1", "1.1.1.2", "1.1.1.3"]);
        assert!(ip_range_explicit("1.1.1.1-1.1.9.9").is_err());
        assert_eq!(v6(&s).validate_range("2001:db8::1", "2001:db8::9").unwrap(), "2001:db8::1-2001:db8::9");
        assert!(v6(&s).validate_range("2001:db8::9", "2001:db8::1").is_err());
    }

    #[test]
    fn v6_addresses() {
        for a in ["::", "::1", "fe80::1", "2001:db8:0:0:0:0:0:1", "::ffff:1.2.3.4", "ff00::"] {
            assert!(valid_6address(a), "{}", a);
        }
        for a in ["", ":", ":::", "1::2::3", "12345::", "1:2:3:4:5:6:7:8:9", "g::1", ":1:2:3:4:5:6:7"] {
            assert!(!valid_6address(a), "{}", a);
        }
        assert_eq!(normalize_6addr("::"), "0:0:0:0:0:0:0:0");
        assert_eq!(normalize_6addr("2001:0db8::1"), "2001:db8:0:0:0:0:0:1");
        assert_eq!(normalize_6addr("::1"), "0:0:0:0:0:0:0:1");
        assert_eq!(normalize_6addr("fe80::"), "fe80:0:0:0:0:0:0:0");
    }

    #[test]
    fn v6_nets() {
        let s = FakeSystem::new();
        let c = v6(&s);
        assert_eq!(c.validate_net("fe80::/10", false).unwrap(), "fe80::/10");
        assert_eq!(c.validate_net("[fe80::]/10", false).unwrap(), "fe80::/10");
        assert_eq!(c.validate_net("[::1]", false).unwrap(), "::1");
        assert!(c.validate_net("::1/129", false).is_err());
        assert_eq!(c.validate_net("::/0", false).unwrap(), "::/0");
        assert_eq!(c.allip(), "::/0");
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
        assert_eq!(validate_icmp("echo-request").unwrap(), "8");
        assert_eq!(validate_icmp("fragmentation-needed").unwrap(), "3/4");
        assert_eq!(validate_icmp("3/4").unwrap(), "3/4");
        assert!(validate_icmp("300").is_err());
        assert!(validate_icmp("bogus").is_err());
        assert_eq!(validate_icmp6("packet-too-big").unwrap(), "2");
        assert_eq!(validate_icmp6("141").unwrap(), "141");
        assert!(validate_icmp6("echo-request-x").is_err());
    }

    #[test]
    fn port_services() {
        assert_eq!(service_by_name("ssh", "tcp"), Some(22));
        assert_eq!(service_by_name("domain", "udp"), Some(53));
        assert_eq!(service_by_name("nosuchsvc-zzz", "tcp"), None);
    }
}
