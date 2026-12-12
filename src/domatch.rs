// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Text match builders used by the rule columns (Perl: Chains.pm `do_proto`,
//! `do_ratelimit`, `do_user`, `do_test`, `do_connlimit`, `do_time`, `do_tos`,
//! `do_connbytes`, `do_helper`, `do_length`, `do_headers`, `do_probability`,
//! `do_condition`, `do_dscp`, `do_nfacct`, `get_set_flags`, `match_source_net`,
//! `match_dest_net`, `match_source_dev`, `match_dest_dev`, `do_ipsec_options`).
//!
//! As in Perl, each builder returns iptables text (with a trailing space); the
//! text is turned into typed matches with [`Ctx::parse_matches`], which merges
//! repeated options the way Perl's `transform_rule` does.

use crate::chains::{self, Match, OUTPUT_RESTRICT};
use crate::config::columns::{split_list, split_list3};
use crate::config::conf::parse_numeric;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::ipaddrs::{self, IpCtx, DCCP, ICMP, IPV6_ICMP, SCTP, TCP, UDP, UDPLITE};
use indexmap::{IndexMap, IndexSet};
use regex_lite::Regex;
use std::cell::{Cell, RefCell};

/// State kept by the match builders (Perl: Chains.pm package variables).
#[derive(Debug, Default)]
pub struct MatchState {
    pub hashlimitset: Cell<u32>,
    pub ipset_rules: Cell<u32>,
    /// Switch name -> (initial setting, where).
    pub switches: RefCell<IndexMap<String, (u8, String)>>,
    pub isocodes: RefCell<IndexSet<String>>,
    pub nfobjects: RefCell<IndexSet<String>>,
    /// `%address_variables`: name -> `&` or `%`.
    pub address_variables: RefCell<IndexMap<String, char>>,
    pub port_variables: RefCell<IndexSet<String>>,
    /// Ipsets named in the configuration (for ipset checks; Perl: %ipset_exists).
    pub ipsets: RefCell<IndexSet<String>>,
}

pub fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid regex")
}

pub fn in_hex(v: u64) -> String {
    format!("0x{:x}", v)
}

/// Perl: Config.pm::numeric_value
pub fn numeric_value(s: &str) -> Option<u64> {
    parse_numeric(s)
}

const DSCPMAP: &[(&str, u64)] = &[
    ("CS0", 0x00),
    ("CS1", 0x08),
    ("CS2", 0x10),
    ("CS3", 0x18),
    ("CS4", 0x20),
    ("CS5", 0x28),
    ("CS6", 0x30),
    ("CS7", 0x38),
    ("BE", 0x00),
    ("AF11", 0x0a),
    ("AF12", 0x0c),
    ("AF13", 0x0e),
    ("AF21", 0x12),
    ("AF22", 0x14),
    ("AF23", 0x16),
    ("AF31", 0x1a),
    ("AF32", 0x1c),
    ("AF33", 0x1e),
    ("AF41", 0x22),
    ("AF42", 0x24),
    ("AF43", 0x26),
    ("EF", 0x2e),
];

pub fn dscp_value(s: &str) -> Option<u64> {
    DSCPMAP.iter().find(|(n, _)| *n == s).map(|(_, v)| *v)
}

const TOSMAP: &[(&str, u64)] = &[("Minimize-Delay", 0x10), ("Maximize-Throughput", 0x08), ("Maximize-Reliability", 0x04), ("Minimize-Cost", 0x02), ("Normal-Service", 0x00)];

pub fn tos_value(s: &str) -> Option<u64> {
    TOSMAP.iter().find(|(n, _)| *n == s).map(|(_, v)| *v)
}

const IPV6_HEADERS: &[&str] = &[
    "hop", "dst", "route", "frag", "auth", "esp", "none", "hop-by-hop", "ipv6-opts", "ipv6-route", "ipv6-frag", "ah", "ipv6-nonxt", "protocol", "0", "43", "44", "50", "51", "59", "60", "255",
];

/// Look a name up in a colon-separated database file (`/etc/passwd`, `/etc/group`).
fn lookup_id(file: &str, name: &str) -> Option<u32> {
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() > 2 && f[0] == name {
            f[2].parse().ok()
        } else {
            None
        }
    })
}

impl Ctx {
    fn inv(&self, msg: impl Into<String>) -> Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    /// Perl: Config.pm::require_capability
    pub fn require_capability(&self, cap: &str, desc: &str, singular: bool) -> Result<()> {
        self.caps.require(cap, desc, singular, self.location.clone())
    }

    /// Turn iptables match text into typed matches.
    pub fn parse_matches(&self, text: &str) -> Result<Vec<Match>> {
        let p = chains::transform(text, self.chains.kludgefree).map_err(|e| e.locate(self.location.as_ref()))?;
        if p.jump.is_some() {
            return Err(self.inv(format!("A target is not allowed here ({})", text.trim())));
        }
        Ok(p.matches)
    }

    // Perl: Chains.pm::record_runtime_port
    pub(crate) fn record_runtime_port(&self, variable: &str) -> Result<String> {
        let r = re(r"^\{([a-zA-Z_]\w*)\}$");
        match r.captures(variable) {
            Some(c) => {
                let name = c[1].to_string();
                if self.ms.address_variables.borrow().contains_key(&name) {
                    return Err(self.inv("Variable %variable is already used as an address variable"));
                }
                self.ms.port_variables.borrow_mut().insert(name);
            }
            None => return Err(self.inv(format!("Invalid port variable (%{})", variable))),
        }
        Ok(format!("${}", variable))
    }

    /// Perl: Chains.pm::validate_port
    pub fn validate_port_s(&self, proto: &str, port: &str) -> Result<String> {
        if port.bytes().all(|c| c.is_ascii_digit()) && !port.is_empty() || port.starts_with("0x") {
            if let Some(v) = numeric_value(port) {
                if v != 0 && v <= 65535 {
                    return Ok(v.to_string());
                }
            }
        } else if let Some(v) = port.strip_prefix('%') {
            return self.record_runtime_port(v);
        } else {
            let p = if proto.bytes().all(|c| c.is_ascii_digit()) { ipaddrs::proto_name(proto) } else { proto.to_string() };
            let p = if p == "ipv6-icmp" { "icmp".to_string() } else { p };
            if let Some(n) = ipaddrs::service_by_name(port, &p) {
                return Ok(n.to_string());
            }
        }
        if re(r"^\d+-\d+$").is_match(port) {
            return Err(self.inv(format!("The separator for a port range is ':', not '-' ({})", port)));
        }
        Err(self.inv(format!("Invalid/Unknown {} port/service ({})", proto, port)))
    }

    /// Perl: Chains.pm::validate_portpair
    pub fn validate_portpair_s(&self, proto: &str, portpair: &str) -> Result<String> {
        let mut pair = portpair.to_string();
        if re(r"^[-0-9]+$").is_match(&pair) {
            pair = pair.replace('-', ":");
        }
        if pair.matches(':').count() > 1 {
            return Err(self.inv(format!("Invalid port range ({})", portpair)));
        }
        if pair.starts_with(':') {
            pair = format!("0{}", pair);
        }
        if pair.ends_with(':') {
            pair = format!("{}65535", pair);
        }
        let protonum = ipaddrs::resolve_proto(self.family, proto).ok().flatten().unwrap_or(0);
        let mut ports: Vec<String> = pair.splitn(2, ':').map(str::to_string).collect();
        for p in ports.iter_mut() {
            if !p.is_empty() && p != "0" {
                *p = self.validate_port_s(&protonum.to_string(), p)?;
            }
        }
        let what = if ports.len() == 2 {
            if !ports[0].starts_with('$') && !ports[1].starts_with('$') && ports[0].parse::<u64>().unwrap_or(0) >= ports[1].parse::<u64>().unwrap_or(0) {
                return Err(self.inv(format!("Invalid port range ({})", portpair)));
            }
            "port range"
        } else {
            "port"
        };
        if !matches!(protonum, TCP | UDP | UDPLITE | SCTP | DCCP) {
            return Err(self.inv(format!("Using a {} ( {} ) requires PROTO TCP, UDP, UDPLITE, SCTP or DCCP", what, portpair)));
        }
        Ok(ports.join(":"))
    }

    /// Perl: Chains.pm::validate_port_list
    pub fn validate_port_list_s(&self, proto: &str, list: &str) -> Result<String> {
        let l = split_list(list, "port").map_err(|e| e.locate(self.location.as_ref()))?;
        if l.len() > 1 && list.contains([':', '-']) {
            self.require_capability("XMULTIPORT", "Port ranges in a port list", false)?;
        }
        let mut out = Vec::new();
        for p in l {
            out.push(self.validate_portpair_s(proto, &p)?);
        }
        Ok(out.join(","))
    }

    fn port_count(s: &str) -> usize {
        s.matches([',', ':']).count() + 1
    }

    /// Protocol and port matches as text.
    // Perl: Chains.pm::do_proto
    pub fn do_proto(&self, proto: &str, ports: &str, sports: &str, restricted: bool) -> Result<String> {
        let mut proto = if proto == "-" { String::new() } else { proto.to_string() };
        let mut ports = if ports == "-" { String::new() } else { ports.to_string() };
        let mut sports = if sports == "-" { String::new() } else { sports.to_string() };
        let mut output = String::new();
        if proto.is_empty() {
            if !ports.is_empty() || !sports.is_empty() {
                return Err(self.inv("SOURCE/DEST PORT(S) not allowed without PROTO"));
            }
            return Ok(output);
        }
        let synre = re(r"(?i):(!)?syn$");
        let (synonly, notsyn) = match synre.captures(&proto) {
            Some(c) => (true, c.get(1).is_some()),
            None => (false, false),
        };
        if synonly {
            proto = synre.replace(&proto, "").into_owned();
        }
        let allre = re(r"(?i):all$");
        let all = allre.is_match(&proto);
        if all {
            proto = allre.replace(&proto, "").into_owned();
        }
        let mut invert = if let Some(p) = proto.strip_prefix('!') {
            proto = p.to_string();
            "! "
        } else {
            ""
        };
        let protonum = ipaddrs::resolve_proto(self.family, &proto).map_err(|e| e.locate(self.location.as_ref()))?;
        let Some(protonum) = protonum else {
            if synonly {
                return Err(self.inv("\":syn\" is only allowed with tcp"));
            }
            let p = if all { format!("{}:all", proto) } else { proto.clone() };
            let c = re(r"(?i)^(ipp2p(:(tcp|udp|all))?)$").captures(&p).map(|c| c.get(3).map(|m| m.as_str().to_ascii_lowercase()));
            if let Some(sub) = c {
                let pr = sub.unwrap_or_else(|| "tcp".into());
                self.require_capability("IPP2P_MATCH", &format!("PROTO = {}", p), true)?;
                let mut options = String::new();
                if ports != "ipp2p" {
                    for o in ports.split(',').filter(|o| !o.is_empty()) {
                        options.push_str(&format!(" --{}", o));
                    }
                }
                if options.is_empty() {
                    options = " --edk --kazaa --gnu --dc".into();
                }
                let pn = ipaddrs::resolve_proto(self.family, &pr).ok().flatten().map(|n| ipaddrs::proto_name(&n.to_string())).unwrap_or(pr);
                output.push_str(&format!("-p {} -m ipp2p{} ", pn, options));
                return Ok(output);
            }
            return Err(self.inv(format!("Invalid/Unknown protocol ({})", p)));
        };
        if !invert.is_empty() && protonum == 0 {
            return Err(self.inv("'!0' not allowed in the PROTO column"));
        }
        let pname = ipaddrs::proto_name(&protonum.to_string());
        if !synonly {
            if all && protonum != TCP {
                return Err(self.inv("\":all\" is only allowed with tcp"));
            }
            output = format!("{}-p {} ", invert, protonum);
        } else {
            if protonum != TCP || !invert.is_empty() {
                return Err(self.inv("\":syn\" is only allowed with tcp"));
            }
            output = if notsyn { format!("-p {} ! --syn ", protonum) } else { format!("-p {} --syn ", protonum) };
        }
        if !invert.is_empty() && (!ports.is_empty() || !sports.is_empty()) {
            return Err(self.inv(format!("SOURCE/DEST PORT(S) not allowed with PROTO !{}", pname)));
        }
        if matches!(protonum, TCP | UDP | SCTP | DCCP | UDPLITE) {
            let mut multiport = protonum == UDPLITE;
            if !ports.is_empty() {
                invert = if let Some(p) = ports.strip_prefix('!') {
                    ports = p.to_string();
                    "! "
                } else {
                    ""
                };
                if ports.starts_with('+') {
                    output.push_str(invert);
                    output.push_str("-m set ");
                    output.push_str(&self.get_set_flags(&ports, "dst")?);
                } else {
                    let srcndst = sports == "=";
                    if srcndst {
                        sports.clear();
                        self.require_capability("MULTIPORT", "'=' in the SOURCE PORT(S) column", true)?;
                    }
                    if multiport || ports.contains(',') || sports.contains(',') {
                        if !self.caps.have("MULTIPORT")? {
                            return Err(self.err(ErrorKind::Capability, "Port lists require Multiport support in your kernel/iptables"));
                        }
                        if Self::port_count(&ports) > 15 {
                            if restricted {
                                return Err(self.inv("A port list in this file may only have up to 15 ports"));
                            } else if !invert.is_empty() {
                                return Err(self.inv("An inverted port list may only have up to 15 ports"));
                            }
                        }
                        let p = self.validate_port_list_s(&pname, &ports)?;
                        output.push_str(&if srcndst { format!("-m multiport {}--ports {} ", invert, p) } else { format!("-m multiport {}--dports {} ", invert, p) });
                        multiport = true;
                    } else {
                        let p = if ports.starts_with('$') { ports.clone() } else { self.validate_portpair_s(&pname, &ports)? };
                        output.push_str(&if srcndst { format!("-m multiport {}--ports {} ", invert, p) } else { format!("{}--dport {} ", invert, p) });
                    }
                }
            } else {
                multiport = multiport || sports.contains(',');
            }
            if multiport && protonum != TCP && protonum != UDP {
                self.require_capability("EMULTIPORT", &format!("Protocol {}", pname), true)?;
            }
            if !sports.is_empty() {
                if sports == "=" {
                    return Err(self.inv("'=' in the SOURCE PORT(S) column requires one or more ports in the DEST PORT(S) column"));
                }
                invert = if let Some(p) = sports.strip_prefix('!') {
                    sports = p.to_string();
                    "! "
                } else {
                    ""
                };
                if sports.starts_with('+') {
                    output.push_str(invert);
                    output.push_str("-m set ");
                    output.push_str(&self.get_set_flags(&sports, "src")?);
                } else if multiport {
                    if Self::port_count(&sports) > 15 {
                        if restricted {
                            return Err(self.inv("A port list in this file may only have up to 15 ports"));
                        } else if !invert.is_empty() {
                            return Err(self.inv("An inverted port list may only have up to 15 ports"));
                        }
                    }
                    let p = self.validate_port_list_s(&pname, &sports)?;
                    output.push_str(&format!("-m multiport {}--sports {} ", invert, p));
                } else {
                    let p = self.validate_portpair_s(&pname, &sports)?;
                    output.push_str(&format!("{}--sport {} ", invert, p));
                }
            }
        } else if protonum == ICMP || protonum == IPV6_ICMP {
            if protonum == ICMP && self.family == Family::Ipv6 {
                return Err(self.inv("ICMP not permitted in an IPv6 configuration"));
            }
            if protonum == IPV6_ICMP && self.family == Family::Ipv4 {
                return Err(self.inv("IPv6_ICMP not permitted in an IPv4 configuration"));
            }
            if !ports.is_empty() {
                invert = if let Some(p) = ports.strip_prefix('!') {
                    ports = p.to_string();
                    "! "
                } else {
                    ""
                };
                let val = |t: &str| -> Result<String> {
                    if protonum == ICMP {
                        ipaddrs::validate_icmp(t)
                    } else {
                        ipaddrs::validate_icmp6(t)
                    }
                    .map_err(|e| e.locate(self.location.as_ref()))
                };
                let types = if ports.contains(',') {
                    if !invert.is_empty() {
                        return Err(self.inv("An inverted ICMP list may only contain a single type"));
                    }
                    if restricted {
                        return Err(self.inv("An ICMP type list is not allowed in this context"));
                    }
                    let mut types = String::new();
                    for t in split_list(&ports, "ICMP type list").map_err(|e| e.locate(self.location.as_ref()))? {
                        if types.is_empty() {
                            // Perl keeps the first type as written
                            val(&t)?;
                            types = t;
                        } else {
                            types = format!("{},{}", types, val(&t)?);
                        }
                    }
                    types
                } else {
                    val(&ports)?
                };
                output.push_str(&format!("{}--{} {} ", invert, if protonum == ICMP { "icmp-type" } else { "icmpv6-type" }, types));
            }
            if !sports.is_empty() {
                return Err(self.inv(format!("SOURCE PORT(S) not permitted with {}", if protonum == ICMP { "ICMP" } else { "IPv6-ICMP" })));
            }
        } else if !ports.is_empty() || !sports.is_empty() {
            return Err(self.inv(format!("SOURCE/DEST PORT(S) not allowed with PROTO {}", pname)));
        }
        Ok(output)
    }

    /// Perl: Chains.pm::do_mac
    pub fn do_mac(&self, mac: &str) -> Result<String> {
        let (invert, m) = if let Some(r) = mac.strip_prefix("!~") {
            ("! ", r)
        } else {
            ("", mac.strip_prefix('~').unwrap_or(mac))
        };
        let m = m.replace('-', ":");
        if !re(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$").is_match(&m) {
            return Err(self.inv(format!("Invalid MAC address ({})", m)));
        }
        Ok(format!("-m mac {}--mac-source {} ", invert, m))
    }

    /// Perl: Chains.pm::verify_mark
    pub fn verify_mark(&self, mark: &str) -> Result<()> {
        let g = &self.conf.globals;
        let tc_expert = self.conf.flag("TC_EXPERT");
        let limit = if tc_expert { g.tproxy_mark + 1 } else { g.exclusion_mask };
        let mask = if tc_expert { g.tproxy_mark } else { g.tc_mask };
        let value = numeric_value(mark);
        let Some(value) = value.filter(|v| *v < limit) else {
            return Err(self.inv(format!("Invalid Mark or Mask value ({})", mark)));
        };
        if value > mask && !((value & g.provider_mask) == value || (value & g.user_mask) == value || (value & g.zone_mask) == value) {
            return Err(self.inv(format!("Invalid Mark or Mask value ({})", mark)));
        }
        Ok(())
    }

    /// Perl: Chains.pm::validate_mark
    pub fn validate_mark(&self, mark: &str) -> Result<u64> {
        if mark.is_empty() || mark == "-" {
            return Err(self.err(ErrorKind::Missing, "Missing MARK"));
        }
        if mark.contains('/') {
            let marks: Vec<&str> = mark.split('/').collect();
            if marks.len() != 2 {
                return Err(self.inv(format!("Invalid MARK ({})", mark)));
            }
            for m in &marks {
                self.verify_mark(m)?;
            }
            Ok(numeric_value(marks[0]).unwrap_or(0))
        } else {
            self.verify_mark(mark)?;
            Ok(numeric_value(mark).unwrap_or(0))
        }
    }

    /// Perl: Chains.pm::verify_small_mark
    pub fn verify_small_mark(&self, mark: &str) -> Result<u64> {
        let v = self.validate_mark(mark)?;
        if numeric_value(mark).unwrap_or(0) > self.conf.globals.small_max {
            return Err(self.inv(format!("Mark value ({}) too large", mark)));
        }
        Ok(v)
    }

    /// `-m mark` / `-m connmark` match for a MARK column.
    // Perl: Chains.pm::do_test
    pub fn do_test(&self, testval: &str, mask: u64) -> Result<String> {
        if testval.is_empty() || testval == "-" {
            return Ok(String::new());
        }
        let original = testval;
        let (invert, mut t) = match testval.strip_prefix('!') {
            Some(r) => ("! ", r.to_string()),
            None => ("", testval.to_string()),
        };
        if self.conf.num("ZONE_BITS") != 0 && !t.starts_with(|c: char| c.is_ascii_digit()) && !t.contains(':') {
            let zm = self.zone_mark(&t)?;
            t = format!("{}/{}", in_hex(zm), in_hex(self.conf.globals.zone_mask));
        }
        let m = if let Some(r) = t.strip_suffix(":C") {
            t = r.to_string();
            format!("-m connmark {}--mark", invert)
        } else {
            format!("-m mark {}--mark", invert)
        };
        if t == "/" {
            return Err(self.inv(format!("Invalid MARK value ({})", original)));
        }
        self.validate_mark(&t)?;
        if !t.contains('/') {
            t = format!("{}/{}", t, in_hex(mask));
        }
        Ok(format!("{} {} ", m, t))
    }

    /// Zone mark of a zone (ZONE_BITS).
    pub fn zone_mark(&self, zone: &str) -> Result<u64> {
        match self.zones.find_zone(zone) {
            Some(z) if z.mark.is_some() => Ok(z.mark.unwrap_or(0)),
            Some(_) => Err(self.inv(format!("Zone {} has no zone mark", zone))),
            None => Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone))),
        }
    }

    /// `-m limit` / `-m hashlimit` matches for a RATE column.
    // Perl: Chains.pm::do_ratelimit
    pub fn do_ratelimit(&self, rates: &str, action: &str) -> Result<String> {
        if rates.is_empty() || rates == "-" {
            return Ok(String::new());
        }
        if action == "DROP" || action == "REJECT" {
            return Err(self.inv(format!("Rate Limiting not available with {}", action)));
        }
        let mut rates = split_list3(rates, "rate").map_err(|e| e.locate(self.location.as_ref()))?;
        if rates.len() == 2 {
            if !re(r"^s(?:/\d+)?:").is_match(&rates[0]) {
                rates[0] = format!("s:{}", rates[0]);
            }
            if !re(r"^d(?:/\d+)?:").is_match(&rates[1]) {
                rates[1] = format!("d:{}", rates[1]);
            }
        } else if rates.len() > 2 {
            return Err(self.inv("Only two rates may be specified"));
        }
        let mut limit = String::new();
        let r = re(r"^(?:([sd])(?:/(\d+))?:)?(?:(([A-Za-z]\w*)?(?:\((\d+),(\d+)\))?:)|:)?((\d+)(/(sec|min|hour|day))?)(?::(\d+))?$");
        for rate in &rates {
            let Some(c) = r.captures(rate) else {
                return Err(self.inv(format!("Invalid rate ({})", rate)));
            };
            let g = |i: usize| c.get(i).map(|m| m.as_str()).unwrap_or("");
            if numeric_value(g(8)).unwrap_or(0) == 0 {
                return Err(self.inv(format!("Invalid Rate ({})", g(8))));
            }
            let mut mode = "";
            if !g(1).is_empty() {
                self.require_capability("HASHLIMIT_MATCH", "Per-ip rate limiting", true)?;
                mode = if g(1) == "s" { "srcip" } else { "dstip" };
            }
            let m;
            if !mode.is_empty() || !g(2).is_empty() || !g(4).is_empty() || !g(5).is_empty() {
                limit.push_str("-m hashlimit ");
                m = "hashlimit-upto";
            } else {
                limit.push_str("-m limit ");
                m = "limit";
            }
            limit.push_str(&format!("--{} {} ", m, g(7)));
            if c.get(11).is_some() {
                if numeric_value(g(11)).unwrap_or(0) == 0 {
                    return Err(self.inv(format!("Invalid Burst ({})", g(11))));
                }
                limit.push_str(&if m == "limit" { format!("--limit-burst {} ", g(11)) } else { format!("--hashlimit-burst {} ", g(11)) });
            }
            if !mode.is_empty() || !g(4).is_empty() {
                self.require_capability("HASHLIMIT_MATCH", "Specifying a table name", true)?;
                limit.push_str("--hashlimit-name ");
                if !g(4).is_empty() {
                    limit.push_str(g(4));
                } else {
                    let n = self.ms.hashlimitset.get();
                    self.ms.hashlimitset.set(n + 1);
                    limit.push_str(&format!("shorewall{}", n));
                }
            }
            if !g(2).is_empty() {
                let vlsm = numeric_value(g(2)).unwrap_or(0);
                let max = if self.family == Family::Ipv4 { 32 } else { 128 };
                if vlsm == 0 || vlsm > max {
                    return Err(self.inv(format!("Invalid VLSM ({})", g(2))));
                }
                limit.push_str(&if mode == "srcip" { format!(" --hashlimit-srcmask {}", vlsm) } else { format!(" --hashlimit-dstmask {}", vlsm) });
            }
            if !g(5).is_empty() {
                self.require_capability("HASHLIMIT_MATCH", "Specifying hash table size", true)?;
                let (ht, max) = (numeric_value(g(5)).unwrap_or(0), numeric_value(g(6)).unwrap_or(0));
                if ht == 0 {
                    return Err(self.inv(format!("Invalid hash table buckets ({})", g(5))));
                }
                if max == 0 {
                    return Err(self.inv(format!("Invalid hash max entries({})", g(6))));
                }
                if max <= ht {
                    return Err(self.inv("Hash max entries must be > hash table buckets"));
                }
                limit.push_str(&format!(" --hashlimit-htable-size {} --hashlimit-htable-max {}", ht, max));
            }
            let mut units = "";
            if !mode.is_empty() {
                limit.push_str(&format!(" --hashlimit-mode {}", mode));
                units = g(10);
            }
            if !units.is_empty() && units != "sec" {
                let mut expire: u64 = 60000;
                if units != "min" {
                    expire *= 60;
                    if units == "day" {
                        expire *= 24;
                    }
                }
                limit.push_str(&format!(" --hashlimit-htable-expire {} ", expire));
            } else {
                limit.push(' ');
            }
        }
        Ok(limit)
    }

    /// Perl: Chains.pm::do_connlimit
    pub fn do_connlimit(&self, limit: &str) -> Result<String> {
        if limit == "-" || limit.is_empty() {
            return Ok(String::new());
        }
        self.require_capability("CONNLIMIT_MATCH", "A non-empty CONNLIMIT", true)?;
        let (destination, l) = match limit.strip_prefix("d:") {
            Some(r) => ("--connlimit-daddr ", r),
            None => ("", limit),
        };
        let (invert, l) = match l.strip_prefix('!') {
            Some(r) => ("", r),
            None => ("! ", l),
        };
        if let Some(c) = re(r"^(\d+):(\d+)$").captures(l) {
            Ok(format!("-m connlimit {}--connlimit-above {} --connlimit-mask {} {}", invert, &c[1], &c[2], destination))
        } else if re(r"^\d+$").is_match(l) {
            Ok(format!("-m connlimit {}--connlimit-above {} {}", invert, l, destination))
        } else {
            Err(self.inv(format!("Invalid connlimit ({})", l)))
        }
    }

    /// Perl: Chains.pm::do_time
    pub fn do_time(&self, time: &str) -> Result<String> {
        if time == "-" || time.is_empty() {
            return Ok(String::new());
        }
        self.require_capability("TIME_MATCH", "A non-empty TIME", true)?;
        let mut result = "-m time ".to_string();
        let ts = re(r"^(timestart|timestop)=(\d{1,2}:\d{1,2}(:\d{1,2})?)$");
        let ds = re(r"^(datestart|datestop)=(\d{4}(-\d{2}(-\d{2}(T\d{1,2}(:\d{1,2}){0,2})?)?)?)$");
        let day = re(r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$");
        for element in time.split('&') {
            if element.is_empty() {
                return Err(self.inv(format!("Invalid time element list ({})", time)));
            }
            if let Some(c) = ts.captures(element) {
                result.push_str(&format!("--{} {} ", &c[1], &c[2]));
            } else if let Some(days) = element.strip_prefix("weekdays=") {
                for d in days.split(',') {
                    let ok = day.is_match(d) || (d.len() == 1 && d.as_bytes()[0].is_ascii_digit() && d != "0" && d.parse::<u32>().unwrap_or(9) <= 7);
                    if !ok {
                        return Err(self.inv(format!("Invalid weekday ({})", d)));
                    }
                }
                result.push_str(&format!("--weekday {} ", days));
            } else if let Some(days) = element.strip_prefix("monthdays=") {
                for d in days.split(',') {
                    let n = d.parse::<u32>().unwrap_or(0);
                    if !re(r"^\d{1,2}$").is_match(d) || n == 0 || n > 31 {
                        return Err(self.inv(format!("Invalid day of the month ({})", d)));
                    }
                }
                result.push_str(&format!("--monthday {} ", days));
            } else if let Some(c) = ds.captures(element) {
                result.push_str(&format!("--{} {} ", &c[1], &c[2]));
            } else if matches!(element, "utc" | "localtz" | "kerneltz" | "contiguous") {
                result.push_str(&format!("--{} ", element));
            } else {
                return Err(self.inv(format!("Invalid time element ({})", element)));
            }
        }
        Ok(result)
    }

    // Perl: Chains.pm::resolve_id
    fn resolve_id(&self, id: &str, kind: &str) -> Result<String> {
        if self.opts.export {
            self.require_capability("OWNER_NAME_MATCH", &format!("Specifying a {} name", kind), true)?;
            return Ok(id.to_string());
        }
        let file = if kind == "user" { "/etc/passwd" } else { "/etc/group" };
        match lookup_id(file, id) {
            Some(n) => Ok(n.to_string()),
            None => Err(self.err(ErrorKind::Undefined, format!("Unknown {} ({})", kind, id))),
        }
    }

    /// `-m owner` match for a USER column.
    // Perl: Chains.pm::do_user
    pub fn do_user(&self, user: &str) -> Result<String> {
        if user.is_empty() || user == "-" {
            return Ok(String::new());
        }
        self.require_capability("OWNER_MATCH", "A non-empty USER column", true)?;
        let c = re(r"^(!)?(.*?)(:(.+))?$").captures(user).unwrap();
        let invert = if c.get(1).is_some() { "! " } else { "" };
        let group = c.get(4).map(|m| m.as_str()).unwrap_or("");
        let mut rule = "-m owner ".to_string();
        let range = re(r"^(\d+)(-(\d+))?$");
        if let Some(u) = c.get(2).map(|m| m.as_str()).filter(|s| !s.is_empty()) {
            let u = u.strip_suffix(':').unwrap_or(u);
            let u = if let Some(rc) = range.captures(u) {
                if let Some(hi) = rc.get(3) {
                    if hi.as_str().parse::<u64>().unwrap_or(0) < rc[1].parse::<u64>().unwrap_or(0) {
                        return Err(self.inv(format!("Invalid User Range ({})", u)));
                    }
                }
                u.to_string()
            } else {
                self.resolve_id(u, "user")?
            };
            rule.push_str(&format!("{}--uid-owner {} ", invert, u));
        }
        if !group.is_empty() {
            let g = if let Some(rc) = range.captures(group) {
                if let Some(hi) = rc.get(3) {
                    if hi.as_str().parse::<u64>().unwrap_or(0) < rc[1].parse::<u64>().unwrap_or(0) {
                        return Err(self.inv(format!("Invalid Group Range ({})", group)));
                    }
                }
                group.to_string()
            } else {
                self.resolve_id(group, "group")?
            };
            rule.push_str(&format!("{}--gid-owner {} ", invert, g));
        }
        Ok(rule)
    }

    /// Perl: Chains.pm::decode_tos
    pub fn decode_tos(&self, tos: &str, set: u32) -> Result<String> {
        if tos == "-" {
            if set != 0 {
                return Err(self.inv(if set == 1 { "A value must be supplied in the TOS column" } else { "Invalid TOS() parameter (-)" }));
            }
            return Ok(String::new());
        }
        let new_tos = self.caps.have("NEW_TOS_MATCH")?;
        let mut mask: Option<u64> = if new_tos { Some(0xff) } else { None };
        let value;
        if let Some((a, b)) = tos.split_once('/').filter(|(a, b)| !a.is_empty() && !b.is_empty()) {
            self.require_capability("NEW_TOS_MATCH", "A mask", true)?;
            value = numeric_value(a);
            mask = Some(numeric_value(b).unwrap_or(u64::MAX));
        } else {
            match numeric_value(tos) {
                Some(v) => value = Some(v),
                None => {
                    value = tos_value(tos);
                    mask = None;
                }
            }
        }
        let msg = ["Invalid TOS column value", "Invalid TOS column value", "Invalid TOS() parameter"][set as usize];
        let Some(value) = value.filter(|v| *v <= 0xff && mask.is_none_or_le()) else {
            return Err(self.inv(format!("{} ({})", msg, tos)));
        };
        if let Some(m) = mask {
            if m > 0xff {
                return Err(self.inv(format!("{} ({})", msg, tos)));
            }
        }
        let mut tos_s = match mask {
            Some(m) if m != 0 => format!("{}/{} ", in_hex(value), in_hex(m)),
            _ => format!("{} ", in_hex(value)),
        };
        if let Some(m) = mask {
            if set == 0 && value & m == 0 {
                self.diag_warn(&format!("Unmatchable TOS ({})", tos));
            }
        }
        if set != 0 {
            tos_s = format!(" --set-tos {}", tos_s);
            Ok(tos_s)
        } else {
            Ok(format!("-m tos --tos {} ", tos_s))
        }
    }

    /// A warning from a `&self` context.
    pub fn diag_warn(&self, msg: &str) {
        self.pending_warnings.borrow_mut().push((self.location.clone(), msg.to_string()));
    }

    /// Perl: Chains.pm::do_tos
    pub fn do_tos(&self, tos: &str) -> Result<String> {
        self.decode_tos(tos, 0)
    }

    /// Perl: Chains.pm::do_connbytes
    pub fn do_connbytes(&self, connbytes: &str) -> Result<String> {
        if connbytes == "-" || connbytes.is_empty() {
            return Ok(String::new());
        }
        let Some(c) = re(r"^(!)?(\d+):(\d+)?((:[ORB])(:[PBA])?)?$").captures(connbytes) else {
            return Err(self.inv(format!("Invalid CONNBYTES ({})", connbytes)));
        };
        let invert = if c.get(1).is_some() { "! " } else { "" };
        let min = &c[2];
        let max = c.get(3).map(|m| m.as_str()).unwrap_or("");
        if !max.is_empty() && min.parse::<u64>().unwrap_or(0) > max.parse::<u64>().unwrap_or(0) {
            return Err(self.inv(format!("Invalid byte range ({}:{})", min, max)));
        }
        let dir = c.get(5).map(|m| &m.as_str()[1..]).unwrap_or("B");
        let mode = c.get(6).map(|m| &m.as_str()[1..]).unwrap_or("B");
        let dir = match dir {
            "O" => "original",
            "R" => "reply",
            _ => "both",
        };
        let mode = match mode {
            "P" => "packets",
            "A" => "avgpkt",
            _ => "bytes",
        };
        Ok(format!("-m connbytes {}--connbytes {}:{} --connbytes-dir {} --connbytes-mode {} ", invert, min, max, dir, mode))
    }

    /// Perl: Chains.pm::do_helper
    pub fn do_helper(&self, helper: &str) -> Result<String> {
        if helper == "-" || helper.is_empty() {
            return Ok(String::new());
        }
        self.validate_helper(helper, None)?;
        let h = self.caps.helper_aliases.get(helper).cloned().unwrap_or_else(|| helper.to_string());
        Ok(format!("-m helper --helper {} ", h))
    }

    /// Perl: Chains.pm::do_length
    pub fn do_length(&self, length: &str) -> Result<String> {
        if length == "-" || length.is_empty() {
            return Ok(String::new());
        }
        self.require_capability("LENGTH_MATCH", "A Non-empty LENGTH", true)?;
        if length.bytes().all(|c| c.is_ascii_digit()) {
            if length.parse::<u64>().unwrap_or(u64::MAX) >= 65536 {
                return Err(self.inv(format!("Invalid LENGTH ({})", length)));
            }
        } else {
            let (min, max) = if let Some(c) = re(r"^:(\d+)$").captures(length) {
                (0, c[1].parse::<u64>().unwrap_or(0))
            } else if let Some(c) = re(r"^(\d+):$").captures(length) {
                (c[1].parse::<u64>().unwrap_or(0), 65535)
            } else if let Some(c) = re(r"^(\d+):(\d+)$").captures(length) {
                (c[1].parse::<u64>().unwrap_or(0), c[2].parse::<u64>().unwrap_or(0))
            } else {
                return Err(self.inv(format!("Invalid LENGTH ({})", length)));
            };
            if min >= max {
                return Err(self.inv("First length must be < second length"));
            }
        }
        Ok(format!("-m length --length {} ", length))
    }

    /// Perl: Chains.pm::do_headers
    pub fn do_headers(&self, headers: &str) -> Result<String> {
        if headers == "-" || headers.is_empty() {
            return Ok(String::new());
        }
        self.require_capability("HEADER_MATCH", "A non-empty HEADER column", true)?;
        let (invert, h) = match headers.strip_prefix('!') {
            Some(r) => ("! ", r),
            None => ("", headers),
        };
        let (soft, h) = match h.strip_prefix("exactly:") {
            Some(r) => ("", r),
            None => ("--soft ", h.strip_prefix("any:").unwrap_or(h)),
        };
        for x in split_list(h, "Header").map_err(|e| e.locate(self.location.as_ref()))? {
            if x != "proto" && !IPV6_HEADERS.contains(&x.as_str()) {
                return Err(self.inv(format!("Unknown IPv6 Header ({})", x)));
            }
        }
        Ok(format!("-m ipv6header {}--header {} {} ", invert, h, soft))
    }

    /// Perl: Chains.pm::do_probability
    pub fn do_probability(&self, p: &str) -> Result<String> {
        if p == "-" || p.is_empty() {
            return Ok(String::new());
        }
        self.require_capability("STATISTIC_MATCH", "A non-empty PROBABILITY column", true)?;
        let p = p.strip_prefix('!').unwrap_or(p);
        if !re(r"^0?\.\d{1,8}$").is_match(p) {
            return Err(self.inv(format!("Invalid PROBABILITY ({})", p)));
        }
        Ok(format!("-m statistic --mode random --probability {} ", p))
    }

    /// `-m condition` match for a SWITCH column.
    // Perl: Chains.pm::do_condition
    pub fn do_condition(&self, condition: &str, chain: &str) -> Result<String> {
        if condition == "-" || condition.is_empty() {
            return Ok(String::new());
        }
        let (invert, mut c) = match condition.strip_prefix('!') {
            Some(r) => ("! ", r.to_string()),
            None => ("", condition.to_string()),
        };
        let mut initialize = None;
        if let Some(cap) = re(r"=([01])$").captures(&c) {
            initialize = Some(cap[1].parse::<u8>().unwrap_or(0));
            c.truncate(c.len() - 2);
        }
        self.require_capability("CONDITION_MATCH", "A non-empty SWITCH column", true)?;
        let chain: String = chain.chars().filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-').collect();
        let r = re(r"^(.*?)@(?:\{(?:0|chain)\}|(?:0|chain))(.*)$");
        while let Some(cap) = r.captures(&c) {
            c = format!("{}{}{}", &cap[1], chain, &cap[2]);
        }
        if !re(r"^[a-zA-Z][-\w]*$").is_match(&c) || c.len() > 30 {
            return Err(self.inv(format!("Invalid switch name ({})", c)));
        }
        if let Some(init) = initialize {
            let mut sw = self.ms.switches.borrow_mut();
            if let Some((setting, where_)) = sw.get(&c) {
                if *setting != init {
                    return Err(self.inv(format!("Switch {} was previously initialized to {} at {}", c, setting, where_)));
                }
            } else {
                let w = self.location.as_ref().map(|l| l.to_string()).unwrap_or_default();
                sw.insert(c.clone(), (init, w));
            }
        }
        Ok(format!("-m condition {}--condition {} ", invert, c))
    }

    /// Perl: Chains.pm::do_dscp
    pub fn do_dscp(&self, dscp: &str) -> Result<String> {
        if dscp == "-" || dscp.is_empty() {
            return Ok(String::new());
        }
        self.require_capability("DSCP_MATCH", "A non-empty DSCP column", true)?;
        let (invert, d) = match dscp.strip_prefix('!') {
            Some(r) => ("! ", r),
            None => ("", dscp),
        };
        let value = numeric_value(d).or_else(|| dscp_value(d));
        match value {
            Some(v) if v < 0x3f && v & 1 == 0 => Ok(format!("-m dscp {}--dscp {} ", invert, v)),
            _ => Err(self.inv(format!("Invalid DSCP ({})", d))),
        }
    }

    /// Perl: Chains.pm::validate_nfobject
    pub fn validate_nfobject(&self, name: &str, allowbang: bool) -> Result<()> {
        let c = re(r"^[-\w%&@~]+(!)?$").captures(name);
        match c {
            Some(c) if allowbang || c.get(1).is_none() => {
                // Perl records the name as given (with any `!`) here, and the bare name
                // again when the nfacct match is added to a rule (set_rule_option).
                self.ms.nfobjects.borrow_mut().insert(name.to_string());
                self.ms.nfobjects.borrow_mut().insert(name.trim_end_matches('!').to_string());
                Ok(())
            }
            _ => Err(self.inv(format!("Invalid nfacct object name ({})", name))),
        }
    }

    /// Perl: Chains.pm::do_nfacct
    pub fn do_nfacct(&self, name: &str) -> String {
        format!("-m nfacct --nfacct-name {} ", name)
    }

    /// Text match for a source interface (bridge ports use physdev).
    // Perl: Chains.pm::match_source_dev
    pub fn match_source_dev(&self, interface: &str, nodev: bool) -> Result<String> {
        let (invert, name) = match interface.strip_prefix('!') {
            Some(n) => ("! ", n),
            None => ("", interface),
        };
        let iref = self.zones.known_interface(name);
        let physical = iref.as_ref().map(|i| i.physical.clone()).unwrap_or_else(|| name.to_string());
        if physical == "+" {
            if !invert.is_empty() {
                return Err(self.inv("Invalid interface (!+)"));
            }
            return Ok(String::new());
        }
        if let Some(i) = iref.as_ref().filter(|i| i.opt("port") != 0) {
            if nodev {
                return Ok(format!("{}-m physdev --physdev-in {} ", invert, physical));
            }
            let b = self.zones.find_interface(&i.bridge).map_err(|e| e.locate(self.location.as_ref()))?;
            return Ok(format!("-i {} {}-m physdev --physdev-in {} ", b.physical, invert, physical));
        }
        Ok(format!("{}-i {} ", invert, physical))
    }

    /// Text match for a destination interface (bridge ports use physdev).
    // Perl: Chains.pm::match_dest_dev
    pub fn match_dest_dev(&self, interface: &str, nodev: bool) -> Result<String> {
        let (invert, name) = match interface.strip_prefix('!') {
            Some(n) => ("! ", n),
            None => ("", interface),
        };
        let iref = self.zones.known_interface(name);
        let physical = iref.as_ref().map(|i| i.physical.clone()).unwrap_or_else(|| name.to_string());
        if physical == "+" {
            if !invert.is_empty() {
                return Err(self.inv("Invalid interface (!+)"));
            }
            return Ok(String::new());
        }
        if let Some(i) = iref.as_ref().filter(|i| i.opt("port") != 0) {
            let bridged = if self.caps.have("PHYSDEV_BRIDGE")? { "--physdev-is-bridged " } else { "" };
            if nodev {
                return Ok(format!("{}-m physdev {}--physdev-out {} ", invert, bridged, physical));
            }
            let b = self.zones.find_interface(&i.bridge).map_err(|e| e.locate(self.location.as_ref()))?;
            return Ok(format!("-o {} {}-m physdev {}--physdev-out {} ", b.physical, invert, bridged, physical));
        }
        Ok(format!("{}-o {} ", invert, physical))
    }

    /// Perl: Chains.pm::iprange_match
    fn iprange_match(&self) -> Result<String> {
        self.require_capability("IPRANGE_MATCH", "Address Ranges", false)?;
        Ok("-m iprange ".into())
    }

    /// `--match-set name flags` for an ipset reference.
    // Perl: Chains.pm::get_set_flags
    pub fn get_set_flags(&self, setname: &str, option: &str) -> Result<String> {
        self.require_capability("IPSET_MATCH", "ipset names in Shorewall configuration files", false)?;
        self.ms.ipset_rules.set(self.ms.ipset_rules.get() + 1);
        let mut setname = setname.strip_prefix('!').unwrap_or(setname).to_string();
        let mut options = option.to_string();
        let mut rest = String::new();
        let mut extensions = String::new();
        if let Some(c) = re(r"^(.*)\[([1-6])(?:,(.+))?\]$").captures(&setname.clone()) {
            setname = c[1].to_string();
            let count: u32 = c[2].parse().unwrap_or(1);
            rest = c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default();
            for _ in 1..count {
                options.push(',');
                options.push_str(option);
            }
        } else if let Some(c) = re(r"^(.*)\[((?:src|dst)(?:,(?:src|dst))*)*(,?.+)?\]$").captures(&setname.clone()) {
            setname = c[1].to_string();
            rest = c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default();
            if let Some(o) = c.get(2).filter(|m| !m.as_str().is_empty()) {
                options = o.as_str().to_string();
                if !rest.is_empty() {
                    match rest.strip_prefix(',') {
                        Some(r) => rest = r.to_string(),
                        None => return Err(self.inv(format!("Invalid Option List ({}{})", options, rest))),
                    }
                }
            }
            if self.conf.flag("IPSET_WARNINGS") {
                let first = options.split(',').next().unwrap_or("");
                if first != option {
                    self.diag_warn(&format!("The '{}' ipset flag is used in a {} column", first, option));
                }
            }
        }
        if !rest.is_empty() {
            for ext in split_list(&rest, "ipset option").map_err(|e| e.locate(self.location.as_ref()))? {
                let rc = re(r"^(.*?)(<>|=|<|>)(.*)$").captures(&ext);
                let (name, relop, value) = match &rc {
                    Some(c) => (c[1].to_string(), c[2].to_string(), c[3].to_string()),
                    None => (ext.clone(), String::new(), String::new()),
                };
                let m = match name.as_str() {
                    "nomatch" => Some("--return-nomatch "),
                    "no-update-counters" => Some("! --update-counters "),
                    "no-update-subcounters" => Some("! --update-subcounters "),
                    "packets" | "bytes" => Some(""),
                    _ => None,
                };
                let Some(m) = m else {
                    return Err(self.inv(format!("Unknown ipset option ({})", name)));
                };
                self.require_capability(if name == "nomatch" { "IPSET_MATCH_NOMATCH" } else { "IPSET_MATCH_COUNTERS" }, &format!("The '{}' option", name), true)?;
                if !m.is_empty() {
                    if !relop.is_empty() || !value.is_empty() {
                        return Err(self.inv(format!("The {} option does not require a value", name)));
                    }
                    extensions.push_str(m);
                } else {
                    if value.is_empty() {
                        return Err(self.inv(format!("The {} option requires a value", name)));
                    }
                    if numeric_value(&value).is_none() {
                        return Err(self.inv(format!("Invalid number ({})", value)));
                    }
                    let mut e = format!("--{}", name);
                    match relop.as_str() {
                        "<" => e.push_str("-lt"),
                        ">" => e.push_str("-gt"),
                        "=" => e.push_str("-eq"),
                        _ => e = format!("! {}-eq", e),
                    }
                    extensions.push_str(&format!("{} {} ", e, value));
                }
            }
        }
        let setname = setname.strip_prefix('+').unwrap_or(&setname).to_string();
        if !re(r"^(6_)?[a-zA-Z][-\w]*").is_match(&setname) {
            return Err(self.inv(format!("Invalid ipset name ({})", setname)));
        }
        self.ms.ipsets.borrow_mut().insert(setname.clone());
        Ok(format!("--match-set {} {} {}", setname, options, extensions))
    }

    // Perl: Chains.pm::load_isocodes
    fn load_isocodes(&self) -> Result<()> {
        if !self.ms.isocodes.borrow().is_empty() {
            return Ok(());
        }
        let dir = if self.conf.str("GEOIPDIR").is_empty() { "/usr/share/xt_geoip/LE".to_string() } else { self.conf.str("GEOIPDIR").to_string() };
        let rd = std::fs::read_dir(&dir).map_err(|_| self.err(ErrorKind::File, format!("GEOIPDIR ({}) does not exist", dir)))?;
        let suffix = if self.family == Family::Ipv4 { "4" } else { "6" };
        let mut codes = self.ms.isocodes.borrow_mut();
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with(suffix) && n.len() >= 2 {
                codes.insert(n[..2].to_string());
            }
        }
        if codes.is_empty() {
            return Err(self.err(ErrorKind::File, format!("{} contains no IPv{} entries", dir, suffix)));
        }
        Ok(())
    }

    fn set_match(&self, inv: bool, name: &str, nfacct: Option<&str>, dir: &str) -> Result<String> {
        let mut result = format!("-m set {}{}", if inv { "! " } else { "" }, self.get_set_flags(name, dir)?);
        if let Some(list) = nfacct.filter(|s| !s.is_empty()) {
            self.require_capability("NFACCT_MATCH", &format!("An nfacct object list ({})", list), true)?;
            for o in split_list(list, "nfacct").map_err(|e| e.locate(self.location.as_ref()))? {
                self.validate_nfobject(&o, false)?;
                result.push_str(&self.do_nfacct(&o));
            }
        }
        Ok(result)
    }

    /// Source or destination address match as text.
    // Perl: Chains.pm::match_source_net, match_dest_net
    pub fn match_net(&self, net: &str, restriction: u32, source: bool, mac: Option<&mut bool>) -> Result<String> {
        let ip = IpCtx::new(self.family, self.conf.flag("DEFER_DNS_RESOLUTION"), &*self.sys);
        let (sd, dir, cc) = if source { ("-s", "src", "--src-cc") } else { ("-d", "dst", "--dst-cc") };
        let range = if self.family == Family::Ipv4 { re(r"^(!?)(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$") } else { re(r"^(!?)(.*:.*)-(.*:.*)$") };
        if let Some(c) = range.captures(net) {
            let invert = if c[1].is_empty() { "" } else { "! " };
            ip.validate_range(&c[2], &c[3]).map_err(|e| e.locate(self.location.as_ref()))?;
            let n = net.trim_start_matches('!');
            return Ok(format!("{}{}--{}-range {} ", self.iprange_match()?, invert, dir, n));
        }
        if source && (net.starts_with('~') || net.starts_with("!~")) {
            if restriction >= OUTPUT_RESTRICT {
                return Err(self.inv(format!("A MAC address({}) cannot be used in this context", net)));
            }
            if let Some(m) = mac {
                *m = true;
            }
            return self.do_mac(net);
        }
        let setre = re(r"^(!?)(?:\+?)((?:6_)?[a-zA-Z][-\w]*(?:\[.*\])?)(?:\((.+)\))?$");
        if let Some(c) = setre.captures(net) {
            return self.set_match(!c[1].is_empty(), &c[2], c.get(3).map(|m| m.as_str()), dir);
        }
        if let Some(c) = re(r"^\+\[(.+)\]$").captures(net) {
            let mut result = String::new();
            if !self.chains.kludgefree {
                return Err(self.err(ErrorKind::Capability, "Multiple ipset matches require the Repeat Match capability in your kernel and iptables"));
            }
            for n in split_list(&c[1], "ipset").map_err(|e| e.locate(self.location.as_ref()))? {
                let Some(c2) = setre.captures(&n) else {
                    return Err(self.inv(format!("Expected ipset name ({})", n)));
                };
                result.push_str(&self.set_match(!c2[1].is_empty(), &c2[2], c2.get(3).map(|m| m.as_str()), dir)?);
            }
            return Ok(result);
        }
        if let Some(c) = re(r"^(!?)\^([A-Z\d]{2})$").captures(net).or_else(|| re(r"^(!?)\^\[([A-Z,\d]+)\]$").captures(net)) {
            self.require_capability("GEOIP_MATCH", "A country-code", false)?;
            self.load_isocodes()?;
            let countries = split_list(&c[2], "country-code").map_err(|e| e.locate(self.location.as_ref()))?;
            if countries.len() > 15 {
                return Err(self.inv(format!("Too many Country Codes ({})", &c[2])));
            }
            for cc in &countries {
                if !self.ms.isocodes.borrow().contains(cc) {
                    return Err(self.inv(format!("Unknown or invalid Country Code ({})", cc)));
                }
            }
            return Ok(format!("-m geoip {}{} {} ", if c[1].is_empty() { "" } else { "! " }, cc, &c[2]));
        }
        if let Some(n) = net.strip_prefix('!') {
            if let Some(t) = n.chars().next().filter(|c| *c == '&' || *c == '%') {
                return Ok(format!("! {} {} ", sd, self.record_runtime_address(t, &n[1..])?));
            }
            let v = ip.validate_net(n, true).map_err(|e| e.locate(self.location.as_ref()))?;
            return Ok(format!("! {} {} ", sd, v));
        }
        if let Some(t) = net.chars().next().filter(|c| *c == '&' || *c == '%') {
            return Ok(format!("{} {} ", sd, self.record_runtime_address(t, &net[1..])?));
        }
        let v = if !source && net.starts_with('$') { net.to_string() } else { ip.validate_net(net, true).map_err(|e| e.locate(self.location.as_ref()))? };
        if v == self.family.allip() {
            Ok(String::new())
        } else {
            Ok(format!("{} {} ", sd, v))
        }
    }

    /// Perl: Chains.pm::do_ipsec_options
    pub fn do_ipsec_options(&self, dir: &str, policy: &str, list: &str) -> Result<String> {
        let mut options = format!("-m policy --pol {} --dir {} ", policy, dir);
        let netre = r"\d+\.\d+\.\d+\.\d+|[0-9a-fA-F:]+(?:/\d+)?";
        for e0 in split_list(list, "IPSEC option").map_err(|e| e.locate(self.location.as_ref()))? {
            let (mut e, mut val, mut invert) = (e0.clone(), None::<String>, "");
            if let Some(c) = re(r"([\w-]+)!=(.+)").captures(&e0) {
                e = c[1].to_string();
                val = Some(c[2].to_string());
                invert = "! ";
            } else if let Some(c) = re(r"([\w-]+)=(.+)").captures(&e0) {
                e = c[1].to_string();
                val = Some(c[2].to_string());
            }
            let fmt: Option<&str> = match e.as_str() {
                "strict" | "next" => Some(""),
                "reqid" | "spi" => Some(r"0x[\da-fA-F]+|0[0-7]*|[1-9]\d*"),
                "proto" => Some(r"ah|esp|ipcomp"),
                "mode" => Some(r"tunnel|transport"),
                "tunnel-src" | "tunnel-dst" => Some(netre),
                _ => None,
            };
            let Some(fmt) = fmt else {
                return Err(self.inv(format!("Invalid IPSEC Option ({})", e)));
            };
            if fmt.is_empty() {
                if val.is_some() {
                    return Err(self.inv(format!("Option \"{}\" does not take a value", e)));
                }
            } else {
                let Some(v) = &val else {
                    return Err(self.inv(format!("Missing value for option \"{}\"", e)));
                };
                if !re(&format!("^({})$", fmt)).is_match(v) {
                    return Err(self.inv(format!("Invalid value ({}) for option \"{}\"", v, e)));
                }
            }
            options.push_str(invert);
            options.push_str(&format!("--{} ", e));
            if let Some(v) = val {
                options.push_str(&format!("{} ", v));
            }
        }
        Ok(options)
    }

    /// Perl: Chains.pm::do_ipsec
    pub fn do_ipsec(&self, dir: &str, ipsec: &str) -> Result<String> {
        if ipsec == "-" || ipsec.is_empty() {
            return Ok(String::new());
        }
        if !self.caps.have("POLICY_MATCH")? {
            return Err(self.err(ErrorKind::Capability, "Non-empty IPSEC column requires policy match support in your kernel and iptables"));
        }
        let options = split_list(ipsec, "IPSEC options").map_err(|e| e.locate(self.location.as_ref()))?;
        if options.len() == 1 {
            let o = options[0].to_ascii_lowercase();
            if o == "yes" || o == "ipsec" {
                return self.do_ipsec_options(dir, "ipsec", "");
            }
            if o == "no" || o == "none" {
                return self.do_ipsec_options(dir, "none", "");
            }
        }
        self.do_ipsec_options(dir, "ipsec", &options.join(","))
    }
}

trait OptLe {
    fn is_none_or_le(&self) -> bool;
}

impl OptLe for Option<u64> {
    fn is_none_or_le(&self) -> bool {
        self.is_none_or(|m| m <= 0xff)
    }
}
