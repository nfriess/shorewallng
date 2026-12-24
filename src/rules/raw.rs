// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The conntrack file and helper validation.
//!
//! All of FORMAT 1-3 is supported.

use crate::config::capabilities::Cap;
use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, ChainId, Match, Restriction, Table};
use crate::config::columns::{split_line, split_list, split_paren_list, SplitOpts};
use crate::ruleset::RuleBuilder;
use crate::config::columns::split_column_list;
use super::rule::ZoneRef;
use crate::ipaddrs::{TCP, UDP};

/// Helper name -> (protocols, capability).
const HELPERS: &[(&str, &[u32], Cap)] = &[
    ("amanda", &[UDP], Cap::AmandaHelper),
    ("ftp", &[TCP], Cap::FtpHelper),
    ("ftp-0", &[TCP], Cap::Ftp0Helper),
    ("irc", &[TCP], Cap::IrcHelper),
    ("irc-0", &[TCP], Cap::Irc0Helper),
    ("netbios-ns", &[UDP], Cap::NetbiosNsHelper),
    ("pptp", &[TCP], Cap::PptpHelper),
    ("Q.931", &[TCP], Cap::H323Helper),
    ("RAS", &[UDP], Cap::H323Helper),
    ("sane", &[TCP], Cap::SaneHelper),
    ("sane-0", &[TCP], Cap::Sane0Helper),
    ("sip", &[UDP], Cap::SipHelper),
    ("sip-0", &[UDP], Cap::Sip0Helper),
    ("snmp", &[UDP], Cap::SnmpHelper),
    ("tftp", &[UDP], Cap::TftpHelper),
    ("tftp-0", &[UDP], Cap::Tftp0Helper),
];

const VALID_CTEVENTS: &[&str] = &["new", "related", "destroy", "reply", "assured", "protoinfo", "helper", "mark", "natseqinfo", "secmark"];

/// A line of the conntrack file. A column is `None` when omitted or `-`.
struct ConntrackLine {
    /// The ACTION as written: NOTRACK in FORMAT 1, which has no ACTION
    /// column; a missing ACTION is `-`, which is an invalid action.
    action: String,
    source: Option<String>,
    dest: Option<String>,
    proto: Option<String>,
    ports: Option<String>,
    sports: Option<String>,
    user: Option<String>,
    switch: Option<String>,
}

impl ConntrackLine {
    /// The line and the text after `;;` (FORMAT 2 and 3).
    fn parse(text: &str, format: u32, nft: bool) -> Result<(ConntrackLine, String)> {
        if format == 1 {
            let [source, dest, proto, ports, sports, user, switch] = split_line(text, "Conntrack File", &["source", "dest", "proto", "dport", "sport", "user", "switch"], &SplitOpts::default())?.take();
            Ok((ConntrackLine { action: "NOTRACK".into(), source, dest, proto, ports, sports, user, switch }, String::new()))
        } else {
            let mut sp = split_line(text, "Conntrack File", &["action", "source", "dest", "proto", "dport", "sport", "user", "switch"], &SplitOpts { inline: true, nft, ..Default::default() })?;
            let action = sp.columns[0].clone();
            let [_, source, dest, proto, ports, sports, user, switch] = sp.take();
            Ok((ConntrackLine { action, source, dest, proto, ports, sports, user, switch }, sp.inline_matches))
        }
    }
}

/// The columns of a conntrack rule after the ACTION, for one protocol. A
/// column is
/// `None` when not given.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConntrackCols<'a> {
    pub source: Option<&'a str>,
    pub dest: Option<&'a str>,
    pub proto: Option<&'a str>,
    pub ports: Option<&'a str>,
    pub sports: Option<&'a str>,
    pub user: Option<&'a str>,
    pub switch: Option<&'a str>,
}

/// The raw-table chains of a `?FORMAT 3` conntrack rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RawChains {
    prerouting: bool,
    output: bool,
}

impl Default for RawChains {
    /// PREROUTING, the chain of an ACTION without a suffix.
    fn default() -> Self {
        RawChains { prerouting: true, output: false }
    }
}

/// A `?FORMAT 3` conntrack ACTION without its chain suffix, and the
/// chains the suffix names: `:P` (or none) PREROUTING, `:O` OUTPUT,
/// `:OP` or `:PO` both.
fn split_chain_suffix(action: &str) -> (String, RawChains) {
    if let Some(a) = action.strip_suffix(":O") {
        (a.to_string(), RawChains { prerouting: false, output: true })
    } else if let Some(a) = action.strip_suffix(":OP").map(str::to_string).or_else(|| action.contains(":PO").then(|| action.replacen(":PO", "", 1))) {
        (a, RawChains { prerouting: true, output: true })
    } else {
        (action.strip_suffix(":P").unwrap_or(action).to_string(), RawChains::default())
    }
}

/// The target of a conntrack rule, decoded from its ACTION.
struct CtTarget {
    action: String,
    disposition: String,
    level: String,
    exception_rule: Vec<Match>,
}

/// The protocol of the kernel's conntrack helper `helper` (`ftp-0`,
/// `snmp`): `tcp` or `udp`; None for a helper this file does not know.
pub fn helper_protocol(helper: &str) -> Option<&'static str> {
    let (_, protos, _) = HELPERS.iter().find(|h| h.0 == helper).or_else(|| HELPERS.iter().find(|h| h.0 == helper_base(helper)))?;
    match protos.first() {
        Some(&TCP) => Some("tcp"),
        Some(&UDP) => Some("udp"),
        _ => None,
    }
}

/// Base name of a helper (`ftp-0` -> `ftp`).
fn helper_base(helper: &str) -> &str {
    match helper.rfind('-') {
        Some(p) if p + 1 < helper.len() && helper[p + 1..].bytes().all(|c| c.is_ascii_digit()) => &helper[..p],
        _ => helper,
    }
}

impl RuleBuilder<'_> {
    /// Check a helper name against the known and enabled helpers.
    pub fn validate_helper(&self, helper: &str) -> Result<()> {
        self.check_helper(helper, None)
    }

    /// Check a helper name and the protocol it is used with (`None`: no
    /// PROTO given) against the known and enabled helpers.
    pub fn validate_helper_proto(&self, helper: &str, proto: Option<&str>) -> Result<()> {
        self.check_helper(helper, Some(proto))
    }

    fn check_helper(&self, helper: &str, proto: Option<Option<&str>>) -> Result<()> {
        let base = helper_base(helper);
        let Some((_, protos, _)) = HELPERS.iter().find(|h| h.0 == base) else {
            return Err(self.err(ErrorKind::InvalidValue, format!("Unrecognized helper ({})", base)));
        };
        let key = if proto.is_some() { helper } else { base };
        let cap = HELPERS.iter().find(|h| h.0 == key).map(|h| h.2);
        let enabled = match cap {
            Some(cap) => self.cx.cfg.caps.have(cap),
            None => false,
        };
        if !enabled {
            let external = match cap {
                Some(cap) => {
                    let mut external = cap.name().to_ascii_lowercase().replace("_helper", "");
                    if let Some(p) = external.find('_') {
                        external.replace_range(p..p + 1, "-");
                    }
                    external
                }
                None => helper.to_string(),
            };
            return Err(self.err(ErrorKind::Capability, format!("The {} helper is not enabled", external)));
        }
        if let Some(proto) = proto {
            let protonum = match proto {
                None => None,
                Some(proto) => match crate::ipaddrs::resolve_proto(self.cx.family, proto)? {
                    Some(n) => Some(n),
                    None => return Err(self.err(ErrorKind::InvalidValue, format!("Unknown PROTO ({})", proto))),
                },
            };
            if !protonum.is_some_and(|n| protos.contains(&n)) {
                let names: Vec<String> = protos.iter().map(|p| crate::ipaddrs::proto_name(&p.to_string())).collect();
                if protos.len() > 1 {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} helper requires PROTO to be one of '{}'", base, names.join(","))));
                }
                return Err(self.err(ErrorKind::InvalidValue, format!("The {} helper requires PROTO={}", base, names[0])));
            }
        }
        Ok(())
    }

    /// Process the conntrack file.
    pub fn setup_conntrack(&mut self) -> Result<()> {
        if !self.open_file("conntrack", 3, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(l) = self.read_line()? {
            if first {
                first = false;
                let f = self.cx.location.as_ref().map(|l| l.file.clone()).unwrap_or_default();
                self.cx.diag.progress2(&format!("Compiling {}...", f));
            }
            let fmt = self.cx.reader.file_format;
            let (c, inline_matches) = ConntrackLine::parse(&l.text, fmt, self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables)?;
            self.rules.inline_matches = inline_matches;
            // ?FORMAT 3: the chains come from the ACTION's suffix, the same for every protocol
            let (action, chains) = if fmt < 3 { (c.action.clone(), RawChains::default()) } else { split_chain_suffix(&c.action) };
            for proto in &split_column_list(c.proto.as_deref(), "Protocol")? {
                let cols = ConntrackCols { source: c.source.as_deref(), dest: c.dest.as_deref(), proto: proto.as_deref(), ports: c.ports.as_deref(), sports: c.sports.as_deref(), user: c.user.as_deref(), switch: c.switch.as_deref() };
                if fmt < 3 {
                    if let Some(cap) = c.source.as_deref().and_then(|s| static_re!(r"^all(-)?(:(.+))?$").captures(s)) {
                        if c.user.is_some() {
                            return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP is not allowed unless the SOURCE zone is $FW or a Vserver zone"));
                        }
                        let qual = cap.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                        let zones = if cap.get(1).is_some() { self.cx.zones.off_firewall_zones() } else { self.cx.zones.all_zones() };
                        for z in zones {
                            let s = format!("{}{}", z, qual);
                            self.process_conntrack_rule(None, None, &action, &ConntrackCols { source: Some(&s), ..cols })?;
                        }
                    } else {
                        self.process_conntrack_rule(None, None, &action, &cols)?;
                    }
                } else {
                    let raw_pre = self.chains.find(Table::Raw, "PREROUTING");
                    let raw_out = self.chains.find(Table::Raw, "OUTPUT");
                    let (pre, out) = match (raw_pre, raw_out) {
                        (Some(p), Some(o)) => (p, o),
                        _ => return Err(self.err(ErrorKind::Capability, "conntrack rules require the Raw table")),
                    };
                    if chains.prerouting {
                        self.process_conntrack_rule(Some(pre), None, &action, &cols)?;
                    }
                    if chains.output {
                        self.process_conntrack_rule(Some(out), None, &action, &cols)?;
                    }
                }
            }
        }
        self.cx.location = None;
        Ok(())
    }

    pub(crate) fn process_conntrack_rule(&mut self, chainref: Option<ChainId>, zoneref: Option<ZoneRef>, action: &str, c: &ConntrackCols) -> Result<()> {
        self.require_capability(Cap::RawTable, "conntrack rules", false)?;
        // `any` is a PROTO that is given but empty (a CT helper rule then
        // reports an unknown PROTO); `any` and `all` are no ports
        let mut proto = c.proto.map(|p| if p == "any" { String::new() } else { p.to_string() });
        let ports = c.ports.filter(|p| !(*p == "any" || *p == "all"));
        let sports = c.sports.filter(|p| !(*p == "any" || *p == "all"));
        // no SOURCE: empty for expand_rule
        let mut source = c.source.unwrap_or_default().to_string();
        // all inline matches come before the rule's other matches
        let prerule = self.get_inline_matches(false)?;
        let (chain, restriction) = match chainref {
            Some(c) => (c, if self.chains.get(c).name == "OUTPUT" { Restriction::OUTPUT } else { Restriction::PREROUTE }),
            None => {
                let zr = match zoneref {
                    Some(z) => z,
                    None => {
                        let Some(src) = c.source else {
                            return Err(self.err(ErrorKind::Undefined, "Unknown zone (-)"));
                        };
                        let (zone, s) = match src.split_once(':') {
                            Some((z, s)) => (z.to_string(), s.to_string()),
                            None => (src.to_string(), String::new()),
                        };
                        source = s;
                        self.zone_ref(&zone).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)))?
                    }
                };
                let r = if zr.ztype.is_firewall_or_vserver() { Restriction::OUTPUT } else { Restriction::PREROUTE };
                let ch = self.ensure_raw_chain(&names::notrack_chain(&zr.name))?;
                if c.user.is_some() && r != Restriction::OUTPUT {
                    return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP is not allowed unless the SOURCE zone is $FW or a Vserver zone"));
                }
                (ch, r)
            }
        };
        let t = self.conntrack_target(action, &mut proto)?;
        let cname = self.chains.get(chain).name.clone();
        let mut rule_s = self.do_proto(proto.as_deref(), ports, sports, true)?;
        rule_s.extend(self.do_user(c.user)?);
        rule_s.extend(self.do_condition(c.switch, &cname)?);
        let rule = self.merge_matches(&rule_s.into())?;
        let prerule = self.parse_matches(&prerule)?;
        self.expand_rule(ExpandArgs {
            chain,
            restriction,
            prerule,
            rule,
            source: Some(source),
            dest: c.dest.map(str::to_string),
            origdest: None,
            target: t.action,
            loglevel: t.level,
            disposition: t.disposition,
            exceptionrule: t.exception_rule,
            usergenerated: false,
            logname: String::new(),
            device: String::new(),
            classid: String::new(),
        })?;
        Ok(())
    }

    /// The target of a conntrack rule, from its ACTION. A CT helper rule
    /// with PROTO tcp matches only SYN packets (`proto` changes).
    fn conntrack_target(&mut self, action: &str, proto: &mut Option<String>) -> Result<CtTarget> {
        let mut t = CtTarget { action: action.to_string(), disposition: action.to_string(), level: String::new(), exception_rule: Vec::new() };
        if t.action.starts_with("NFLOG") || t.action.starts_with("ULOG") {
            t.action = format!("LOG:{}", t.action);
        }
        let ipt = static_re!(r"^IP(6)?TABLES\((.+)\)(:(.*))?$").captures(&t.action).map(|c| (c.get(1).is_some(), c[2].to_string(), c.get(4).map(|m| m.as_str().to_string())));
        let nft = static_re!(r"^NFT\((.+)\)(:(.*))?$").captures(&t.action).map(|c| (c[1].to_string(), c.get(3).map(|m| m.as_str().to_string())));
        if let Some((body, lvl)) = nft {
            t.action = super::nft_action(self.cx, &body)?;
            t.disposition = "NFT".into();
            if let Some(l) = lvl.filter(|l| !l.is_empty()) {
                self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &l, None)?;
                t.level = l;
            }
        } else if t.action == "NOTRACK" {
            if self.cx.cfg.caps.feature(Cap::CtTarget) {
                t.action = "CT --notrack".into();
                t.disposition = "notrack".into();
            }
        } else if t.action == "DROP" || t.action == "LOG" || t.action.starts_with("DROP:") || t.action.starts_with("LOG:") {
            if let Some((a, l)) = t.action.clone().split_once(':') {
                if !l.is_empty() {
                    self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, l, None)?;
                    t.level = l.to_string();
                    t.action = a.to_string();
                    t.disposition = a.to_string();
                }
            }
        } else if let Some((six, body, lvl)) = ipt {
            if (self.cx.family == Family::Ipv4) == six {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid conntrack ACTION ({})", if six { "IP6TABLES" } else { "IPTABLES" })));
            }
            crate::config::columns::check_raw_iptables(&body).map_err(|e| e.locate(self.cx.location.as_ref()))?;
            let tgt = body.split(' ').next().unwrap_or("").to_string();
            let tt = self.rules.builtin_target.get(&tgt).copied().unwrap_or_default();
            if tt.is_empty() {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown target ({})", tgt)));
            }
            if !tt.contains(TargetType::RAW_TABLE) {
                return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET is not allowed in the raw table", tgt)));
            }
            t.disposition = tgt;
            t.action = body;
            if let Some(l) = lvl.filter(|l| !l.is_empty()) {
                self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &l, None)?;
                t.level = l;
            }
        } else {
            self.ct_target(&mut t, proto)?;
        }
        Ok(t)
    }

    /// `CT:option:args[:level]`.
    fn ct_target(&mut self, t: &mut CtTarget, proto: &mut Option<String>) -> Result<()> {
        let action = t.action.clone();
        let parts: Vec<&str> = action.splitn(4, ':').collect();
        t.disposition = parts[0].to_string();
        let option = parts.get(1).copied().unwrap_or("");
        let args = parts.get(2).copied().unwrap_or("").to_string();
        let lvl = parts.get(3).copied().unwrap_or("");
        if t.disposition != "CT" {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid conntrack ACTION ( {} )", action)));
        }
        if !lvl.is_empty() {
            self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, lvl, None)?;
            t.level = lvl.to_string();
        }
        self.cx.cfg.caps.require_feature(Cap::CtTarget, "CT entries in the conntrack file", false, self.cx.location.clone())?;
        if let Some(proto) = proto {
            if let Some(p) = proto.strip_suffix(":all") {
                if crate::ipaddrs::resolve_proto(self.cx.family, p)? != Some(TCP) {
                    return Err(self.err(ErrorKind::InvalidValue, "\":all\" may only be used with TCP"));
                }
                *proto = p.to_string();
            } else if !proto.contains(":syn") && crate::ipaddrs::resolve_proto(self.cx.family, proto)? == Some(TCP) {
                *proto = format!("{}:syn", TCP);
            }
        }
        if option == "notrack" {
            if !args.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid conntrack ACTION ( {} )", action)));
            }
            t.action = "CT --notrack".into();
            t.disposition = "notrack".into();
            return Ok(());
        }
        if option.is_empty() || args.is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, "Invalid or missing CT option and arguments"));
        }
        match option {
            "helper" => self.ct_helper(t, args, proto.as_deref())?,
            "ctevents" => {
                t.disposition = "helper".into();
                for e in split_list(&args, "ctevents")? {
                    if !VALID_CTEVENTS.contains(&e.as_str()) {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Invalid 'ctevents' event ({})", e)));
                    }
                }
                t.action = format!("CT --ctevents {}", args);
            }
            "expevents" => {
                if args != "new" {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid expevent argument ({})", args)));
                }
                t.action = "CT --expevents new".into();
            }
            _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid CT option ({})", option))),
        }
        Ok(())
    }

    /// `CT:helper:name[(modifiers)]`.
    fn ct_helper(&mut self, t: &mut CtTarget, mut args: String, proto: Option<&str>) -> Result<()> {
        t.disposition = "helper".into();
        let mut modifiers = String::new();
        if let Some(open) = args.find('(') {
            if args.ends_with(')') && open > 0 && args[..open].chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
                modifiers = args[open + 1..args.len() - 1].to_string();
                args.truncate(open);
            }
        }
        if args.contains(',') {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid helper' ({})", args)));
        }
        self.validate_helper_proto(&args, proto)?;
        // the helper's alias (ftp -> ftp-0 when only the ftp-0 helper exists)
        let helper = self.cx.cfg.caps.helper_alias(&args).unwrap_or_else(|| args.clone());
        t.action = format!("CT --helper {}", helper);
        let r = self.do_proto(proto, None, None, true)?;
        t.exception_rule = self.merge_matches(&r.into())?;
        let mods = if modifiers.is_empty() { Vec::new() } else { split_paren_list(&modifiers, "ctevents", false)? };
        for m in mods {
            let Some((k, v)) = m.split_once('=').filter(|(k, v)| !k.is_empty() && !v.is_empty()) else {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid helper option ({})", m)));
            };
            match k {
                "ctevents" => {
                    for e in split_list(v, "ctevents")? {
                        if !VALID_CTEVENTS.contains(&e.as_str()) {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid 'ctevents' event ({})", e)));
                        }
                    }
                    t.action.push_str(&format!(" --ctevents {}", v));
                }
                "expevents" => {
                    if v != "new" {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Invalid expevent argument ({})", v)));
                    }
                    t.action.push_str(" --expevents new");
                }
                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid helper option ({})", k))),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_bases() {
        assert_eq!(helper_base("ftp-0"), "ftp");
        assert_eq!(helper_protocol("ftp-0"), Some("tcp"));
        assert_eq!(helper_protocol("snmp"), Some("udp"));
        assert_eq!(helper_protocol("RAS"), Some("udp"));
        assert_eq!(helper_protocol("Q.931"), Some("tcp"));
        assert_eq!(helper_protocol("irc-1"), Some("tcp"));
        assert_eq!(helper_protocol("nosuch"), None);
        assert_eq!(helper_base("netbios-ns"), "netbios-ns");
        assert_eq!(helper_base("Q.931"), "Q.931");
        assert!(HELPERS.iter().any(|h| h.0 == "RAS" && h.2 == Cap::H323Helper));
    }

    #[test]
    fn helper_validation_follows_the_capabilities() {
        let mut cx = crate::compiler::tests_support::case_ctx("v4-two-interfaces");
        crate::compiler::tests_support::load(&mut cx).unwrap();
        // the fixture has no helper capabilities
        let c = crate::ruleset::RuleBuilder::new(&mut cx);
        assert!(c.validate_helper_proto("ftp", Some("tcp")).is_err());
        assert!(c.validate_helper("nosuch").unwrap_err().to_string().contains("Unrecognized helper"));
        cx.cfg_mut().caps.set_flag(Cap::FtpHelper, true);
        let c = crate::ruleset::RuleBuilder::new(&mut cx);
        c.validate_helper_proto("ftp", Some("tcp")).unwrap();
        c.validate_helper_proto("ftp", Some("6:syn")).unwrap();
        assert!(c.validate_helper_proto("ftp", Some("udp")).unwrap_err().to_string().contains("requires PROTO=tcp"));
    }

    #[test]
    fn chain_suffixes() {
        let both = RawChains { prerouting: true, output: true };
        let out = RawChains { prerouting: false, output: true };
        assert_eq!(split_chain_suffix("NOTRACK"), ("NOTRACK".to_string(), RawChains::default()));
        assert_eq!(split_chain_suffix("NOTRACK:P"), ("NOTRACK".to_string(), RawChains::default()));
        assert_eq!(split_chain_suffix("NOTRACK:O"), ("NOTRACK".to_string(), out));
        assert_eq!(split_chain_suffix("NOTRACK:OP"), ("NOTRACK".to_string(), both));
        assert_eq!(split_chain_suffix("CT:helper:ftp:PO"), ("CT:helper:ftp".to_string(), both));
    }

    /// The chain suffix of a conntrack ACTION applies to every protocol of
    /// a protocol list, with both back ends.
    #[test]
    fn chain_suffix_applies_to_every_protocol() {
        use crate::compiler::tests_support::{case_ctx_with, case_preview_nftables};
        let cases: [(&str, &[&str], &[&str]); 3] = [
            ("NOTRACK:O", &["OUTPUT -p 6", "OUTPUT -p 17"], &["OUTPUT tcp", "OUTPUT udp"]),
            ("NOTRACK:OP", &["OUTPUT -p 6", "OUTPUT -p 17", "PREROUTING -p 6", "PREROUTING -p 17"], &["OUTPUT tcp", "OUTPUT udp", "PREROUTING tcp", "PREROUTING udp"]),
            ("NOTRACK:P", &["PREROUTING -p 6", "PREROUTING -p 17"], &["PREROUTING tcp", "PREROUTING udp"]),
        ];
        for (action, iptables, nftables) in cases {
            let conntrack = format!("?FORMAT 3\n{action}\t-\t-\ttcp,udp\t53\n");
            let files = [("conntrack", conntrack.as_str())];
            let (mut c, _d) = case_ctx_with("v4-two-interfaces", &files);
            let text = crate::compiler::compile_to_preview(&mut c).unwrap();
            let mut rules: Vec<&str> = text.lines().filter(|l| l.contains("--dport 53 -j CT --notrack")).collect();
            rules.sort();
            let mut want: Vec<String> = iptables.iter().map(|r| format!("-A {r} --dport 53 -j CT --notrack")).collect();
            want.sort();
            assert_eq!(rules, want, "{action}");
            let text = case_preview_nftables("v4-two-interfaces", &files);
            let mut rules: Vec<&str> = text.lines().filter(|l| l.contains("dport 53") && l.contains("notrack")).collect();
            rules.sort();
            let mut want: Vec<String> = nftables.iter().map(|r| format!("add rule ip shorewallng raw/{r} dport 53 counter notrack")).collect();
            want.sort();
            assert_eq!(rules, want, "{action}");
        }
    }

    #[test]
    fn conntrack_helper_entries_use_the_helper_aliases() {
        let d = tempfile::tempdir().unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        crate::compiler::tests_support::copy_config(&root.join("tests/cases/v4-two-interfaces/config"), d.path());
        std::fs::write(d.path().join("conntrack"), "?FORMAT 3\nCT:helper:ftp:PO\t-\t-\ttcp\t21\nCT:helper:snmp(ctevents=new):P\t-\t-\tudp\t161\n").unwrap();
        let caps = std::fs::read_to_string(root.join("tests/fixtures/capabilities/ipv4.capabilities")).unwrap();
        let caps = caps.replace("\nFTP_HELPER=\n", "\nFTP_HELPER=Yes\n").replace("\nFTP0_HELPER=\n", "\nFTP0_HELPER=Yes\n").replace("\nSNMP_HELPER=\n", "\nSNMP_HELPER=Yes\n");
        let capf = d.path().join("caps");
        std::fs::write(&capf, caps).unwrap();
        let mut ctx = crate::compiler::tests_support::case_ctx("v4-two-interfaces");
        ctx.cfg_mut().opts.directory = Some(d.path().to_path_buf());
        ctx.cfg_mut().opts.capabilities = Some(capf);
        let p = crate::compiler::compile_to_preview(&mut ctx).unwrap();
        assert!(p.contains("-A PREROUTING -p 6 --syn --dport 21 -j CT --helper ftp-0\n"), "{}", p);
        assert!(p.contains("-A OUTPUT -p 6 --syn --dport 21 -j CT --helper ftp-0\n"), "{}", p);
        assert!(p.contains("-p 17 --dport 161 -j CT --helper snmp --ctevents new\n"), "{}", p);
    }
}
