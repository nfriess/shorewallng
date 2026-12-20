// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Match builders used by the rule columns (Perl: Chains.pm
//! `do_ratelimit`, `do_user`, `do_test`, `do_connlimit`, `do_time`, `do_tos`,
//! `do_connbytes`, `do_helper`, `do_length`, `do_headers`, `do_probability`,
//! `do_condition`, `do_dscp`, `do_nfacct`, `get_set_flags`, `match_source_net`,
//! `match_dest_net`, `match_source_dev`, `match_dest_dev`, `do_ipsec_options`).
//!
//! Each builder returns the typed matches of its column, in the order Perl
//! writes them; the matches of a rule are merged with
//! [`RuleBuilder::merge_matches`], which merges repeated options the way
//! Perl's `transform_rule` does.
//!
//! The PROTO and port columns (`do_proto`) are in `proto.rs`.

use crate::config::capabilities::Cap;
use crate::chains::{Header, Match, MatchSeq, Restriction};
use crate::config::columns::{split_list, split_list3};
use crate::config::values::parse_numeric;
use crate::ruleset::RuleBuilder;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::ipaddrs::IpCtx;
use indexmap::{IndexMap, IndexSet};
use regex_lite::Regex;

/// State kept by the match builders (Perl: Chains.pm package variables).
#[derive(Debug, Default, Clone)]
pub struct MatchState {
    pub hashlimitset: u32,
    pub ipset_rules: u32,
    /// Switch name -> (initial setting, where).
    pub switches: IndexMap<String, (u8, String)>,
    pub isocodes: IndexSet<String>,
    pub nfobjects: IndexSet<String>,
    /// `%address_variables`: name -> `&` or `%`.
    pub address_variables: IndexMap<String, char>,
    pub port_variables: IndexSet<String>,
    /// Ipsets named in the configuration (for ipset checks; Perl: %ipset_exists).
    pub ipsets: IndexSet<String>,
    /// The sets of shorewallng's nftables table (BACKEND=nftables): the
    /// sets file's and the compile's own.
    pub sets: Vec<crate::rules::sets::SetDecl>,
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

impl RuleBuilder<'_> {
    fn inv(&self, msg: impl Into<String>) -> Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    /// The back end's feature of `cap` is required (the capability itself
    /// with the iptables back end; see `Capabilities::feature`).
    // Perl: Config.pm::require_capability
    pub fn require_capability(&self, cap: Cap, desc: &str, singular: bool) -> Result<()> {
        self.cx.cfg.caps.require_feature(cap, desc, singular, self.cx.location.clone())
    }

    /// Merge the matches built for a rule (typed matches and iptables text
    /// from the configuration) the way Perl's `transform_rule` merges them.
    pub fn merge_matches(&self, seq: &MatchSeq) -> Result<Vec<Match>> {
        let p = seq.merge(self.chains.kludgefree)?;
        if p.jump.is_some() {
            return Err(self.inv(format!("A target is not allowed here ({})", seq.to_text().trim())));
        }
        Ok(p.matches)
    }

    /// Turn iptables match text from the configuration into typed matches.
    pub fn parse_matches(&self, text: &str) -> Result<Vec<Match>> {
        self.merge_matches(&MatchSeq::text(text))
    }

    /// Perl: Chains.pm::do_mac
    pub fn do_mac(&self, mac: &str) -> Result<Vec<Match>> {
        let (invert, m) = if let Some(r) = mac.strip_prefix("!~") {
            ("! ", r)
        } else {
            ("", mac.strip_prefix('~').unwrap_or(mac))
        };
        let m = m.replace('-', ":");
        if !static_re!(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$").is_match(&m) {
            return Err(self.inv(format!("Invalid MAC address ({})", m)));
        }
        Ok(vec![Match::of("mac", &format!("{}--mac-source {}", invert, m))])
    }

    /// Perl: Chains.pm::verify_mark
    pub fn verify_mark(&self, mark: &str) -> Result<()> {
        let g = &self.cx.cfg.conf.globals;
        let tc_expert = self.cx.cfg.conf.tc_expert;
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
        if numeric_value(mark).unwrap_or(0) > self.cx.cfg.conf.globals.small_max {
            return Err(self.inv(format!("Mark value ({}) too large", mark)));
        }
        Ok(v)
    }

    /// `-m mark` / `-m connmark` match for a MARK column.
    // Perl: Chains.pm::do_test
    pub fn do_test(&self, testval: Option<&str>, mask: u64) -> Result<Vec<Match>> {
        let Some(testval) = testval.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        let original = testval;
        let (invert, mut t) = match testval.strip_prefix('!') {
            Some(r) => ("! ", r.to_string()),
            None => ("", testval.to_string()),
        };
        if u64::from(self.cx.cfg.conf.zone_bits) != 0 && !t.starts_with(|c: char| c.is_ascii_digit()) && !t.contains(':') {
            let zm = self.zone_mark(&t)?;
            t = format!("{}/{}", in_hex(zm), in_hex(self.cx.cfg.conf.globals.zone_mask));
        }
        let module = if let Some(r) = t.strip_suffix(":C") {
            t = r.to_string();
            "connmark"
        } else {
            "mark"
        };
        if t == "/" {
            return Err(self.inv(format!("Invalid MARK value ({})", original)));
        }
        self.validate_mark(&t)?;
        if !t.contains('/') {
            t = format!("{}/{}", t, in_hex(mask));
        }
        Ok(vec![Match::of(module, &format!("{}--mark {}", invert, t))])
    }

    /// Zone mark of a zone (ZONE_BITS).
    pub fn zone_mark(&self, zone: &str) -> Result<u64> {
        match self.cx.zones.find_zone(zone) {
            Some(z) if z.mark.is_some() => Ok(z.mark.unwrap_or(0)),
            Some(_) => Err(self.inv(format!("Zone {} has no zone mark", zone))),
            None => Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone))),
        }
    }

    /// `-m limit` / `-m hashlimit` matches for a RATE column.
    // Perl: Chains.pm::do_ratelimit
    pub fn do_ratelimit(&mut self, rates: Option<&str>, action: &str) -> Result<Vec<Match>> {
        let Some(rates) = rates.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        if action == "DROP" || action == "REJECT" {
            return Err(self.inv(format!("Rate Limiting not available with {}", action)));
        }
        let mut rates = split_list3(rates, "rate")?;
        if rates.len() == 2 {
            if !static_re!(r"^s(?:/\d+)?:").is_match(&rates[0]) {
                rates[0] = format!("s:{}", rates[0]);
            }
            if !static_re!(r"^d(?:/\d+)?:").is_match(&rates[1]) {
                rates[1] = format!("d:{}", rates[1]);
            }
        } else if rates.len() > 2 {
            return Err(self.inv("Only two rates may be specified"));
        }
        let mut matches = Vec::new();
        let r = static_re!(r"^(?:([sd])(?:/(\d+))?:)?(?:(([A-Za-z]\w*)?(?:\((\d+),(\d+)\))?:)|:)?((\d+)(/(sec|min|hour|day))?)(?::(\d+))?$");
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
                self.require_capability(Cap::HashlimitMatch, "Per-ip rate limiting", true)?;
                mode = if g(1) == "s" { "srcip" } else { "dstip" };
            }
            let mut limit = String::new();
            let (module, m) = if !mode.is_empty() || !g(2).is_empty() || !g(4).is_empty() || !g(5).is_empty() { ("hashlimit", "hashlimit-upto") } else { ("limit", "limit") };
            limit.push_str(&format!("--{} {} ", m, g(7)));
            if c.get(11).is_some() {
                if numeric_value(g(11)).unwrap_or(0) == 0 {
                    return Err(self.inv(format!("Invalid Burst ({})", g(11))));
                }
                limit.push_str(&if m == "limit" { format!("--limit-burst {} ", g(11)) } else { format!("--hashlimit-burst {} ", g(11)) });
            }
            if !mode.is_empty() || !g(4).is_empty() {
                self.require_capability(Cap::HashlimitMatch, "Specifying a table name", true)?;
                limit.push_str("--hashlimit-name ");
                if !g(4).is_empty() {
                    limit.push_str(g(4));
                } else {
                    let n = self.ms.hashlimitset;
                    self.ms.hashlimitset += 1;
                    limit.push_str(&format!("shorewall{}", n));
                }
            }
            if !g(2).is_empty() {
                let vlsm = numeric_value(g(2)).unwrap_or(0);
                let max = if self.cx.family == Family::Ipv4 { 32 } else { 128 };
                if vlsm == 0 || vlsm > max {
                    return Err(self.inv(format!("Invalid VLSM ({})", g(2))));
                }
                limit.push_str(&if mode == "srcip" { format!(" --hashlimit-srcmask {}", vlsm) } else { format!(" --hashlimit-dstmask {}", vlsm) });
            }
            if !g(5).is_empty() {
                self.require_capability(Cap::HashlimitMatch, "Specifying hash table size", true)?;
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
            }
            matches.push(Match::of(module, &limit));
        }
        Ok(matches)
    }

    /// Perl: Chains.pm::do_connlimit
    pub fn do_connlimit(&self, limit: Option<&str>) -> Result<Vec<Match>> {
        let Some(limit) = limit.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::ConnlimitMatch, "A non-empty CONNLIMIT", true)?;
        let (destination, l) = match limit.strip_prefix("d:") {
            Some(r) => ("--connlimit-daddr ", r),
            None => ("", limit),
        };
        let (invert, l) = match l.strip_prefix('!') {
            Some(r) => ("", r),
            None => ("! ", l),
        };
        if let Some(c) = static_re!(r"^(\d+):(\d+)$").captures(l) {
            Ok(vec![Match::of("connlimit", &format!("{}--connlimit-above {} --connlimit-mask {} {}", invert, &c[1], &c[2], destination))])
        } else if static_re!(r"^\d+$").is_match(l) {
            Ok(vec![Match::of("connlimit", &format!("{}--connlimit-above {} {}", invert, l, destination))])
        } else {
            Err(self.inv(format!("Invalid connlimit ({})", l)))
        }
    }

    /// Perl: Chains.pm::do_time
    pub fn do_time(&self, time: Option<&str>) -> Result<Vec<Match>> {
        let Some(time) = time.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::TimeMatch, "A non-empty TIME", true)?;
        let mut result = String::new();
        let ts = static_re!(r"^(timestart|timestop)=(\d{1,2}:\d{1,2}(:\d{1,2})?)$");
        let ds = static_re!(r"^(datestart|datestop)=(\d{4}(-\d{2}(-\d{2}(T\d{1,2}(:\d{1,2}){0,2})?)?)?)$");
        let day = static_re!(r"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun)$");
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
                    if !static_re!(r"^\d{1,2}$").is_match(d) || n == 0 || n > 31 {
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
        Ok(vec![Match::of("time", &result)])
    }

    // Perl: Chains.pm::resolve_id
    fn resolve_id(&self, id: &str, kind: &str) -> Result<String> {
        let file = if kind == "user" { "/etc/passwd" } else { "/etc/group" };
        match lookup_id(file, id) {
            Some(n) => Ok(n.to_string()),
            None => Err(self.err(ErrorKind::Undefined, format!("Unknown {} ({})", kind, id))),
        }
    }

    /// `-m owner` match for a USER column.
    // Perl: Chains.pm::do_user
    pub fn do_user(&self, user: Option<&str>) -> Result<Vec<Match>> {
        let Some(user) = user.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::OwnerMatch, "A non-empty USER column", true)?;
        // matches every value without a newline, which a column never has
        let Some(c) = static_re!(r"^(!)?(.*?)(:(.+))?$").captures(user) else {
            return Err(self.inv(format!("Invalid USER/GROUP ({})", user)));
        };
        let invert = if c.get(1).is_some() { "! " } else { "" };
        let group = c.get(4).map(|m| m.as_str()).unwrap_or("");
        let mut rule = String::new();
        let range = static_re!(r"^(\d+)(-(\d+))?$");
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
        Ok(vec![Match::of("owner", &rule)])
    }

    /// Perl: Chains.pm::decode_tos
    /// `tos` is `None` when not given (`-`); an empty value is invalid.
    pub fn decode_tos(&mut self, tos: Option<&str>, set: u32) -> Result<String> {
        let Some(tos) = tos else {
            if set != 0 {
                return Err(self.inv(if set == 1 { "A value must be supplied in the TOS column" } else { "Invalid TOS() parameter (-)" }));
            }
            return Ok(String::new());
        };
        let new_tos = self.cx.cfg.caps.feature(Cap::NewTosMatch);
        let mut mask: Option<u64> = if new_tos { Some(0xff) } else { None };
        let value;
        if let Some((a, b)) = tos.split_once('/').filter(|(a, b)| !a.is_empty() && !b.is_empty()) {
            self.require_capability(Cap::NewTosMatch, "A mask", true)?;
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
                self.warn(&format!("Unmatchable TOS ({})", tos));
            }
        }
        if set != 0 {
            tos_s = format!(" --set-tos {}", tos_s);
            Ok(tos_s)
        } else {
            Ok(tos_s)
        }
    }

    /// Perl: Chains.pm::do_tos
    pub fn do_tos(&mut self, tos: Option<&str>) -> Result<Vec<Match>> {
        if tos.is_none() {
            return Ok(Vec::new());
        }
        let v = self.decode_tos(tos, 0)?;
        Ok(vec![Match::of("tos", &format!("--tos {}", v))])
    }

    /// Perl: Chains.pm::do_connbytes
    pub fn do_connbytes(&self, connbytes: Option<&str>) -> Result<Vec<Match>> {
        let Some(connbytes) = connbytes.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        let Some(c) = static_re!(r"^(!)?(\d+):(\d+)?((:[ORB])(:[PBA])?)?$").captures(connbytes) else {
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
        Ok(vec![Match::of("connbytes", &format!("{}--connbytes {}:{} --connbytes-dir {} --connbytes-mode {}", invert, min, max, dir, mode))])
    }

    /// Perl: Chains.pm::do_helper
    pub fn do_helper(&self, helper: Option<&str>) -> Result<Vec<Match>> {
        let Some(helper) = helper.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.validate_helper(helper)?;
        let h = self.cx.cfg.caps.helper_alias(helper).unwrap_or_else(|| helper.to_string());
        Ok(vec![Match::of("helper", &format!("--helper {}", h))])
    }

    /// Perl: Chains.pm::do_length
    pub fn do_length(&self, length: Option<&str>) -> Result<Vec<Match>> {
        let Some(length) = length.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::LengthMatch, "A Non-empty LENGTH", true)?;
        if length.bytes().all(|c| c.is_ascii_digit()) {
            if length.parse::<u64>().unwrap_or(u64::MAX) >= 65536 {
                return Err(self.inv(format!("Invalid LENGTH ({})", length)));
            }
        } else {
            let (min, max) = if let Some(c) = static_re!(r"^:(\d+)$").captures(length) {
                (0, c[1].parse::<u64>().unwrap_or(0))
            } else if let Some(c) = static_re!(r"^(\d+):$").captures(length) {
                (c[1].parse::<u64>().unwrap_or(0), 65535)
            } else if let Some(c) = static_re!(r"^(\d+):(\d+)$").captures(length) {
                (c[1].parse::<u64>().unwrap_or(0), c[2].parse::<u64>().unwrap_or(0))
            } else {
                return Err(self.inv(format!("Invalid LENGTH ({})", length)));
            };
            if min >= max {
                return Err(self.inv("First length must be < second length"));
            }
        }
        Ok(vec![Match::of("length", &format!("--length {}", length))])
    }

    /// Perl: Chains.pm::do_headers
    pub fn do_headers(&self, headers: Option<&str>) -> Result<Vec<Match>> {
        let Some(headers) = headers.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::HeaderMatch, "A non-empty HEADER column", true)?;
        let (invert, h) = match headers.strip_prefix('!') {
            Some(r) => ("! ", r),
            None => ("", headers),
        };
        let (soft, h) = match h.strip_prefix("exactly:") {
            Some(r) => ("", r),
            None => ("--soft ", h.strip_prefix("any:").unwrap_or(h)),
        };
        for x in split_list(h, "Header")? {
            if x != "proto" && !IPV6_HEADERS.contains(&x.as_str()) {
                return Err(self.inv(format!("Unknown IPv6 Header ({})", x)));
            }
        }
        Ok(vec![Match::of("ipv6header", &format!("{}--header {} {}", invert, h, soft))])
    }

    /// Perl: Chains.pm::do_probability
    pub fn do_probability(&self, p: Option<&str>) -> Result<Vec<Match>> {
        let Some(p) = p.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::StatisticMatch, "A non-empty PROBABILITY column", true)?;
        let p = p.strip_prefix('!').unwrap_or(p);
        if !static_re!(r"^0?\.\d{1,8}$").is_match(p) {
            return Err(self.inv(format!("Invalid PROBABILITY ({})", p)));
        }
        Ok(vec![Match::of("statistic", &format!("--mode random --probability {}", p))])
    }

    /// `-m condition` match for a SWITCH column.
    // Perl: Chains.pm::do_condition
    pub fn do_condition(&mut self, condition: Option<&str>, chain: &str) -> Result<Vec<Match>> {
        let Some(condition) = condition.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        let (invert, mut c) = match condition.strip_prefix('!') {
            Some(r) => ("! ", r.to_string()),
            None => ("", condition.to_string()),
        };
        let mut initialize = None;
        if let Some(cap) = static_re!(r"=([01])$").captures(&c) {
            initialize = Some(cap[1].parse::<u8>().unwrap_or(0));
            c.truncate(c.len() - 2);
        }
        self.require_capability(Cap::ConditionMatch, "A non-empty SWITCH column", true)?;
        let chain: String = chain.chars().filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-').collect();
        let r = static_re!(r"^(.*?)@(?:\{(?:0|chain)\}|(?:0|chain))(.*)$");
        while let Some(cap) = r.captures(&c) {
            c = format!("{}{}{}", &cap[1], chain, &cap[2]);
        }
        if !static_re!(r"^[a-zA-Z][-\w]*$").is_match(&c) || c.len() > 30 {
            return Err(self.inv(format!("Invalid switch name ({})", c)));
        }
        if let Some(init) = initialize {
            if let Some((setting, where_)) = self.ms.switches.get(&c) {
                if *setting != init {
                    return Err(self.inv(format!("Switch {} was previously initialized to {} at {}", c, setting, where_)));
                }
            } else {
                let w = self.cx.location.as_ref().map(|l| l.to_string()).unwrap_or_default();
                self.ms.switches.insert(c.clone(), (init, w));
            }
        }
        Ok(vec![Match::of("condition", &format!("{}--condition {}", invert, c))])
    }

    /// Perl: Chains.pm::do_dscp
    pub fn do_dscp(&self, dscp: Option<&str>) -> Result<Vec<Match>> {
        let Some(dscp) = dscp.filter(|v| !v.is_empty()) else {
            return Ok(Vec::new());
        };
        self.require_capability(Cap::DscpMatch, "A non-empty DSCP column", true)?;
        let (invert, d) = match dscp.strip_prefix('!') {
            Some(r) => ("! ", r),
            None => ("", dscp),
        };
        let value = numeric_value(d).or_else(|| dscp_value(d));
        match value {
            Some(v) if v < 0x3f && v & 1 == 0 => Ok(vec![Match::of("dscp", &format!("{}--dscp {}", invert, v))]),
            _ => Err(self.inv(format!("Invalid DSCP ({})", d))),
        }
    }

    /// Perl: Chains.pm::validate_nfobject
    pub fn validate_nfobject(&mut self, name: &str, allowbang: bool) -> Result<()> {
        let c = static_re!(r"^[-\w%&@~]+(!)?$").captures(name);
        match c {
            Some(c) if allowbang || c.get(1).is_none() => {
                // Perl records the name as given (with any `!`) here, and the bare name
                // again when the nfacct match is added to a rule (set_rule_option).
                self.ms.nfobjects.insert(name.to_string());
                self.ms.nfobjects.insert(name.trim_end_matches('!').to_string());
                Ok(())
            }
            _ => Err(self.inv(format!("Invalid nfacct object name ({})", name))),
        }
    }

    /// Perl: Chains.pm::do_nfacct
    pub fn do_nfacct(&self, name: &str) -> Match {
        Match::of("nfacct", &format!("--nfacct-name {}", name))
    }

    /// The matches of a source interface (bridge ports use physdev).
    // Perl: Chains.pm::match_source_dev
    pub fn match_source_dev(&self, interface: &str, nodev: bool) -> Result<Vec<Match>> {
        let (invert, name) = match interface.strip_prefix('!') {
            Some(n) => ("! ", n),
            None => ("", interface),
        };
        self.check_interface_name(name)?;
        let iref = self.cx.zones.known_interface(name);
        let physical = iref.as_ref().map(|i| i.physical.clone()).unwrap_or_else(|| name.to_string());
        if physical == "+" {
            if !invert.is_empty() {
                return Err(self.inv("Invalid interface (!+)"));
            }
            return Ok(Vec::new());
        }
        if let Some(i) = iref.as_ref().filter(|i| i.opt("port") != 0) {
            let physdev = Match::of("physdev", &format!("{}--physdev-in {}", invert, physical));
            if nodev {
                return Ok(vec![physdev]);
            }
            let b = self.cx.zones.find_interface(&i.bridge)?;
            return Ok(vec![Match::i(b.physical.clone()), physdev]);
        }
        Ok(vec![Match::i(format!("{}{}", invert, physical))])
    }

    /// The matches of a destination interface (bridge ports use physdev).
    // Perl: Chains.pm::match_dest_dev
    pub fn match_dest_dev(&self, interface: &str, nodev: bool) -> Result<Vec<Match>> {
        let (invert, name) = match interface.strip_prefix('!') {
            Some(n) => ("! ", n),
            None => ("", interface),
        };
        self.check_interface_name(name)?;
        let iref = self.cx.zones.known_interface(name);
        let physical = iref.as_ref().map(|i| i.physical.clone()).unwrap_or_else(|| name.to_string());
        if physical == "+" {
            if !invert.is_empty() {
                return Err(self.inv("Invalid interface (!+)"));
            }
            return Ok(Vec::new());
        }
        if let Some(i) = iref.as_ref().filter(|i| i.opt("port") != 0) {
            let bridged = if self.cx.cfg.caps.have(Cap::PhysdevBridge) { "--physdev-is-bridged " } else { "" };
            let physdev = Match::of("physdev", &format!("{}{}--physdev-out {}", invert, bridged, physical));
            if nodev {
                return Ok(vec![physdev]);
            }
            let b = self.cx.zones.find_interface(&i.bridge)?;
            return Ok(vec![Match::o(b.physical.clone()), physdev]);
        }
        Ok(vec![Match::o(format!("{}{}", invert, physical))])
    }

    /// Perl: Chains.pm::iprange_match
    fn iprange_match(&self, args: &str) -> Result<Match> {
        self.require_capability(Cap::IprangeMatch, "Address Ranges", false)?;
        Ok(Match::of("iprange", args))
    }

    /// `--match-set name flags`, the arguments of the set match of an ipset
    /// reference.
    // Perl: Chains.pm::get_set_flags
    pub fn get_set_flags(&mut self, setname: &str, option: &str) -> Result<String> {
        self.require_capability(Cap::IpsetMatch, "ipset names in Shorewall configuration files", false)?;
        self.ms.ipset_rules += 1;
        let mut setname = setname.strip_prefix('!').unwrap_or(setname).to_string();
        let mut options = option.to_string();
        let mut rest = String::new();
        let mut extensions = String::new();
        if let Some(c) = static_re!(r"^(.*)\[([1-6])(?:,(.+))?\]$").captures(&setname.clone()) {
            setname = c[1].to_string();
            let count: u32 = c[2].parse().unwrap_or(1);
            rest = c.get(3).map(|m| m.as_str().to_string()).unwrap_or_default();
            for _ in 1..count {
                options.push(',');
                options.push_str(option);
            }
        } else if let Some(c) = static_re!(r"^(.*)\[((?:src|dst)(?:,(?:src|dst))*)*(,?.+)?\]$").captures(&setname.clone()) {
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
            if self.cx.cfg.conf.ipset_warnings {
                let first = options.split(',').next().unwrap_or("");
                if first != option {
                    self.warn(&format!("The '{}' ipset flag is used in a {} column", first, option));
                }
            }
        }
        if !rest.is_empty() {
            for ext in split_list(&rest, "ipset option")? {
                let rc = static_re!(r"^(.*?)(<>|=|<|>)(.*)$").captures(&ext);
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
                self.require_capability(if name == "nomatch" { Cap::IpsetMatchNomatch } else { Cap::IpsetMatchCounters }, &format!("The '{}' option", name), true)?;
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
        if !static_re!(r"^(6_)?[a-zA-Z][-\w]*").is_match(&setname) {
            return Err(self.inv(format!("Invalid ipset name ({})", setname)));
        }
        self.check_set_reference(&setname, options.split(',').count(), None)?;
        self.ms.ipsets.insert(setname.clone());
        Ok(format!("--match-set {} {} {}", setname, options, extensions))
    }

    // Perl: Chains.pm::load_isocodes
    fn load_isocodes(&mut self) -> Result<()> {
        if !self.ms.isocodes.is_empty() {
            return Ok(());
        }
        let dir = if self.cx.cfg.conf.geoipdir.is_empty() { "/usr/share/xt_geoip/LE".to_string() } else { self.cx.cfg.conf.geoipdir.clone() };
        let rd = std::fs::read_dir(&dir).map_err(|_| self.err(ErrorKind::File, format!("GEOIPDIR ({}) does not exist", dir)))?;
        let suffix = if self.cx.family == Family::Ipv4 { "4" } else { "6" };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.ends_with(suffix) && n.len() >= 2 {
                self.ms.isocodes.insert(n[..2].to_string());
            }
        }
        if self.ms.isocodes.is_empty() {
            return Err(self.err(ErrorKind::File, format!("{} contains no IPv{} entries", dir, suffix)));
        }
        Ok(())
    }

    fn set_match(&mut self, inv: bool, name: &str, nfacct: Option<&str>, dir: &str) -> Result<Vec<Match>> {
        let mut result = vec![Match::of("set", &format!("{}{}", if inv { "! " } else { "" }, self.get_set_flags(name, dir)?))];
        if let Some(list) = nfacct.filter(|s| !s.is_empty()) {
            self.require_capability(Cap::NfacctMatch, &format!("An nfacct object list ({})", list), true)?;
            for o in split_list(list, "nfacct")? {
                self.validate_nfobject(&o, false)?;
                result.push(self.do_nfacct(&o));
            }
        }
        Ok(result)
    }

    /// The matches of a source or destination address.
    // Perl: Chains.pm::match_source_net, match_dest_net
    pub fn match_net(&mut self, net: &str, restriction: Restriction, source: bool, mac: Option<&mut bool>) -> Result<Vec<Match>> {
        let ip = IpCtx::new(self.cx.family, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
        let (sd, dir, cc) = if source { (Header::Source, "src", "--src-cc") } else { (Header::Dest, "dst", "--dst-cc") };
        let range = if self.cx.family == Family::Ipv4 { static_re!(r"^(!?)(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+)$") } else { static_re!(r"^(!?)(.*:.*)-(.*:.*)$") };
        if let Some(c) = range.captures(net) {
            let invert = if c[1].is_empty() { "" } else { "! " };
            ip.validate_range(&c[2], &c[3])?;
            let n = net.trim_start_matches('!');
            return Ok(vec![self.iprange_match(&format!("{}--{}-range {}", invert, dir, n))?]);
        }
        if source && (net.starts_with('~') || net.starts_with("!~")) {
            // Perl: `$restriction >= OUTPUT_RESTRICT`, true exactly when one of these is set
            if restriction.intersects(Restriction::OUTPUT | Restriction::POSTROUTE | Restriction::DESTIFACE_DISALLOW) {
                return Err(self.inv(format!("A MAC address({}) cannot be used in this context", net)));
            }
            if let Some(m) = mac {
                *m = true;
            }
            return self.do_mac(net);
        }
        let setre = static_re!(r"^(!?)(?:\+?)((?:6_)?[a-zA-Z][-\w]*(?:\[.*\])?)(?:\((.+)\))?$");
        if let Some(c) = setre.captures(net) {
            return self.set_match(!c[1].is_empty(), &c[2], c.get(3).map(|m| m.as_str()), dir);
        }
        if let Some(c) = static_re!(r"^\+\[(.+)\]$").captures(net) {
            let mut result = Vec::new();
            if !self.chains.kludgefree {
                return Err(self.err(ErrorKind::Capability, "Multiple ipset matches require the Repeat Match capability in your kernel and iptables"));
            }
            for n in split_list(&c[1], "ipset")? {
                let Some(c2) = setre.captures(&n) else {
                    return Err(self.inv(format!("Expected ipset name ({})", n)));
                };
                result.extend(self.set_match(!c2[1].is_empty(), &c2[2], c2.get(3).map(|m| m.as_str()), dir)?);
            }
            return Ok(result);
        }
        if let Some(c) = static_re!(r"^(!?)\^([A-Z\d]{2})$").captures(net).or_else(|| static_re!(r"^(!?)\^\[([A-Z,\d]+)\]$").captures(net)) {
            self.require_capability(Cap::GeoipMatch, "A country-code", false)?;
            self.load_isocodes()?;
            let countries = split_list(&c[2], "country-code")?;
            if countries.len() > 15 {
                return Err(self.inv(format!("Too many Country Codes ({})", &c[2])));
            }
            for cc in &countries {
                if !self.ms.isocodes.contains(cc) {
                    return Err(self.inv(format!("Unknown or invalid Country Code ({})", cc)));
                }
            }
            return Ok(vec![Match::of("geoip", &format!("{}{} {}", if c[1].is_empty() { "" } else { "! " }, cc, &c[2]))]);
        }
        if let Some(n) = net.strip_prefix('!') {
            if let Some(t) = n.chars().next().filter(|c| *c == '&' || *c == '%') {
                return Ok(vec![Match::Header { opt: sd, invert: true, value: self.record_runtime_address(t, &n[1..])?, tcp: Vec::new() }]);
            }
            let v = ip.validate_net(n, true)?;
            return Ok(vec![Match::Header { opt: sd, invert: true, value: v.to_string(), tcp: Vec::new() }]);
        }
        if let Some(t) = net.chars().next().filter(|c| *c == '&' || *c == '%') {
            return Ok(vec![Match::header(sd, self.record_runtime_address(t, &net[1..])?)]);
        }
        let v = if !source && net.starts_with('$') { net.to_string() } else { ip.validate_net(net, true)?.to_string() };
        if v == self.cx.family.allip() {
            Ok(Vec::new())
        } else {
            Ok(vec![Match::header(sd, v)])
        }
    }

    /// Perl: Chains.pm::do_ipsec_options
    pub fn do_ipsec_options(&self, dir: &str, policy: &str, list: &str) -> Result<Vec<Match>> {
        let mut options = format!("--pol {} --dir {} ", policy, dir);
        // An empty list has no options (Perl's split gives an empty list;
        // split_list gives one empty item).
        let list = if list.is_empty() { Vec::new() } else { split_list(list, "IPSEC option")? };
        for e0 in list {
            let (mut e, mut val, mut invert) = (e0.clone(), None::<String>, "");
            if let Some(c) = static_re!(r"([\w-]+)!=(.+)").captures(&e0) {
                e = c[1].to_string();
                val = Some(c[2].to_string());
                invert = "! ";
            } else if let Some(c) = static_re!(r"([\w-]+)=(.+)").captures(&e0) {
                e = c[1].to_string();
                val = Some(c[2].to_string());
            }
            let fmt = match e.as_str() {
                "strict" | "next" => OptionValue::Nothing,
                "reqid" | "spi" => OptionValue::Matching(static_re!(r"^(0x[\da-fA-F]+|0[0-7]*|[1-9]\d*)$")),
                "proto" => OptionValue::Matching(static_re!(r"^(ah|esp|ipcomp)$")),
                "mode" => OptionValue::Matching(static_re!(r"^(tunnel|transport)$")),
                "tunnel-src" | "tunnel-dst" => OptionValue::Network,
                _ => return Err(self.inv(format!("Invalid IPSEC Option ({})", e))),
            };
            match (fmt, &val) {
                (OptionValue::Nothing, None) => {}
                (OptionValue::Nothing, Some(_)) => return Err(self.inv(format!("Option \"{}\" does not take a value", e))),
                (_, None) => return Err(self.inv(format!("Missing value for option \"{}\"", e))),
                (_, Some(v)) => {
                    if let Some(msg) = fmt.value_error(self.cx.family, &e, v) {
                        return Err(self.inv(msg));
                    }
                }
            }
            options.push_str(invert);
            options.push_str(&format!("--{} ", e));
            if let Some(v) = val {
                options.push_str(&format!("{} ", v));
            }
        }
        Ok(vec![Match::of("policy", &options)])
    }

    /// Perl: Chains.pm::do_ipsec
    /// `ipsec` is `None` when not given (`-`); an empty value is invalid.
    pub fn do_ipsec(&self, dir: &str, ipsec: Option<&str>) -> Result<Vec<Match>> {
        let Some(ipsec) = ipsec else {
            return Ok(Vec::new());
        };
        if !self.cx.cfg.caps.feature(Cap::PolicyMatch) {
            return Err(self.err(ErrorKind::Capability, "Non-empty IPSEC column requires policy match support in your kernel and iptables"));
        }
        let options = split_list(ipsec, "IPSEC options")?;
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

/// The value an IPsec option takes (Perl: the `%validoptions` formats of
/// Chains.pm::do_ipsec_options and Zones.pm's `%validzoneoptions`).
#[derive(Clone, Copy)]
pub(crate) enum OptionValue {
    /// No value.
    Nothing,
    /// A value that matches the whole expression.
    Matching(&'static Regex),
    /// An address or a network of the family (`tunnel-src`, `tunnel-dst`),
    /// see [`crate::ipaddrs::parse_tunnel_net`].
    Network,
}

impl OptionValue {
    /// The error message for value `v` of option `option`, or `None` when
    /// the value is valid.
    pub(crate) fn value_error(self, family: Family, option: &str, v: &str) -> Option<String> {
        let invalid = || format!("Invalid value ({}) for option \"{}\"", v, option);
        match self {
            OptionValue::Nothing => None,
            OptionValue::Matching(re) => (!re.is_match(v)).then(invalid),
            OptionValue::Network => match crate::ipaddrs::parse_tunnel_net(family, v) {
                Ok(_) => None,
                Err(e) => Some(match e.reason() {
                    Some(why) => format!("{}: {}", invalid(), why),
                    None => invalid(),
                }),
            },
        }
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
