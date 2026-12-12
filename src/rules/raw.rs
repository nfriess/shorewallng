// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The conntrack file (Perl: Raw.pm::setup_conntrack, process_conntrack_rule) and
//! helper validation (Perl: Chains.pm::validate_helper).
//!
//! All of FORMAT 1-3 is supported.

use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, ChainId, Table, OUTPUT_RESTRICT, PREROUTE_RESTRICT};
use crate::config::columns::{split_line, split_list, split_list1, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use super::rule::ZoneRef;
use crate::ipaddrs::{TCP, UDP};
use crate::zones::{FIREWALL, VSERVER};

/// Helper name -> (protocols, capability).
// Perl: Config.pm %helpers and %helpers_map
const HELPERS: &[(&str, &[u32], &str)] = &[
    ("amanda", &[UDP], "AMANDA_HELPER"),
    ("ftp", &[TCP], "FTP_HELPER"),
    ("ftp-0", &[TCP], "FTP0_HELPER"),
    ("irc", &[TCP], "IRC_HELPER"),
    ("irc-0", &[TCP], "IRC0_HELPER"),
    ("netbios-ns", &[UDP], "NETBIOS_NS_HELPER"),
    ("pptp", &[TCP], "PPTP_HELPER"),
    ("Q.931", &[TCP], "H323_HELPER"),
    ("RAS", &[UDP], "H323_HELPER"),
    ("sane", &[TCP], "SANE_HELPER"),
    ("sane-0", &[TCP], "SANE0_HELPER"),
    ("sip", &[UDP], "SIP_HELPER"),
    ("sip-0", &[UDP], "SIP0_HELPER"),
    ("snmp", &[UDP], "SNMP_HELPER"),
    ("tftp", &[UDP], "TFTP_HELPER"),
    ("tftp-0", &[UDP], "TFTP0_HELPER"),
];

const VALID_CTEVENTS: &[&str] = &["new", "related", "destroy", "reply", "assured", "protoinfo", "helper", "mark", "natseqinfo", "secmark"];

/// Base name of a helper (`ftp-0` -> `ftp`).
fn helper_base(helper: &str) -> &str {
    match helper.rfind('-') {
        Some(p) if p + 1 < helper.len() && helper[p + 1..].bytes().all(|c| c.is_ascii_digit()) => &helper[..p],
        _ => helper,
    }
}

impl Ctx {
    /// Check a helper name (and protocol) against the known and enabled helpers.
    // Perl: Chains.pm::validate_helper
    pub fn validate_helper(&self, helper: &str, proto: Option<&str>) -> Result<()> {
        let base = helper_base(helper);
        let Some((_, protos, _)) = HELPERS.iter().find(|h| h.0 == base) else {
            return Err(self.err(ErrorKind::InvalidValue, format!("Unrecognized helper ({})", base)));
        };
        let key = if proto.is_some() { helper } else { base };
        let cap = HELPERS.iter().find(|h| h.0 == key).map(|h| h.2).unwrap_or("");
        if cap.is_empty() || !self.caps.have(cap)? {
            let mut external = cap.to_ascii_lowercase().replace("_helper", "");
            if let Some(p) = external.find('_') {
                external.replace_range(p..p + 1, "-");
            }
            return Err(self.err(ErrorKind::Capability, format!("The {} helper is not enabled", if external.is_empty() { helper.to_string() } else { external })));
        }
        if let Some(proto) = proto {
            let protonum = if proto == "-" {
                None
            } else {
                match crate::ipaddrs::resolve_proto(self.family, proto).map_err(|e| e.locate(self.location.as_ref()))? {
                    Some(n) => Some(n),
                    None => return Err(self.err(ErrorKind::InvalidValue, format!("Unknown PROTO ({})", proto))),
                }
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
    // Perl: Raw.pm::setup_conntrack
    pub fn setup_conntrack(&mut self) -> Result<()> {
        if !self.open_file("conntrack", 3, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            if first {
                first = false;
                let f = self.location.as_ref().map(|l| l.file.clone()).unwrap_or_default();
                self.diag.progress2(&format!("Compiling {}...", f));
            }
            let fmt = self.reader.file_format;
            let (mut action, c) = if fmt == 1 {
                let sp = split_line(&l.text, "Conntrack File", &["source", "dest", "proto", "dport", "sport", "user", "switch"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
                self.rules.inline_matches.clear();
                ("NOTRACK".to_string(), sp.columns)
            } else {
                let sp = split_line(&l.text, "Conntrack File", &["action", "source", "dest", "proto", "dport", "sport", "user", "switch"], &SplitOpts { inline: true, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
                self.rules.inline_matches = sp.inline_matches.clone();
                let mut c = sp.columns;
                let a = c.remove(0);
                (a, c)
            };
            let (source, dest, protos, ports, sports, user, switch) = (c[0].clone(), c[1].clone(), c[2].clone(), c[3].clone(), c[4].clone(), c[5].clone(), c[6].clone());
            for proto in split_list(&protos, "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
                if fmt < 3 {
                    if let Some(cap) = crate::domatch::re(r"^all(-)?(:(.+))?$").captures(&source) {
                        if user != "-" {
                            return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP is not allowed unless the SOURCE zone is $FW or a Vserver zone"));
                        }
                        let qual = cap.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
                        let zones = if cap.get(1).is_some() { self.zones.off_firewall_zones() } else { self.zones.all_zones() };
                        for z in zones {
                            self.process_conntrack_rule(None, None, &action, &format!("{}{}", z, qual), &dest, &proto, &ports, &sports, &user, &switch)?;
                        }
                    } else {
                        self.process_conntrack_rule(None, None, &action, &source, &dest, &proto, &ports, &sports, &user, &switch)?;
                    }
                } else {
                    let raw_pre = self.chains.find(Table::Raw, "PREROUTING");
                    let raw_out = self.chains.find(Table::Raw, "OUTPUT");
                    let (pre, out) = match (raw_pre, raw_out) {
                        (Some(p), Some(o)) => (p, o),
                        _ => return Err(self.err(ErrorKind::Capability, "conntrack rules require the Raw table")),
                    };
                    // Perl modifies $action in place, so the suffix only applies to the first protocol
                    if let Some(a) = action.strip_suffix(":O") {
                        action = a.to_string();
                        self.process_conntrack_rule(Some(out), None, &action, &source, &dest, &proto, &ports, &sports, &user, &switch)?;
                    } else if let Some(a) = action.strip_suffix(":OP").map(str::to_string).or_else(|| action.contains(":PO").then(|| action.replacen(":PO", "", 1))) {
                        action = a;
                        self.process_conntrack_rule(Some(pre), None, &action, &source, &dest, &proto, &ports, &sports, &user, &switch)?;
                        self.process_conntrack_rule(Some(out), None, &action, &source, &dest, &proto, &ports, &sports, &user, &switch)?;
                    } else {
                        if let Some(a) = action.strip_suffix(":P") {
                            action = a.to_string();
                        }
                        self.process_conntrack_rule(Some(pre), None, &action, &source, &dest, &proto, &ports, &sports, &user, &switch)?;
                    }
                }
            }
        }
        self.location = None;
        Ok(())
    }

    // Perl: Raw.pm::process_conntrack_rule
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_conntrack_rule(&mut self, chainref: Option<ChainId>, zoneref: Option<ZoneRef>, action: &str, source: &str, dest: &str, proto: &str, ports: &str, sports: &str, user: &str, switch: &str) -> Result<()> {
        self.require_capability("RAW_TABLE", "conntrack rules", false)?;
        let mut proto = if proto == "any" { String::new() } else { proto.to_string() };
        let ports = if ports == "any" || ports == "all" { "" } else { ports };
        let sports = if sports == "any" || sports == "all" { "" } else { sports };
        let mut source = source.to_string();
        // Perl: `/^s*+/` always matches, so all inline matches go to the front
        let prerule = self.get_inline_matches(false)?;
        let (chain, restriction) = match chainref {
            Some(c) => (c, if self.chains.get(c).name == "OUTPUT" { OUTPUT_RESTRICT } else { PREROUTE_RESTRICT }),
            None => {
                let zr = match zoneref {
                    Some(z) => z,
                    None => {
                        let (zone, s) = match source.split_once(':') {
                            Some((z, s)) => (z.to_string(), s.to_string()),
                            None => (source.clone(), String::new()),
                        };
                        source = s;
                        self.zone_ref(&zone).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)))?
                    }
                };
                let r = if zr.ztype & (FIREWALL | VSERVER) != 0 { OUTPUT_RESTRICT } else { PREROUTE_RESTRICT };
                let c = self.ensure_raw_chain(&names::notrack_chain(&zr.name))?;
                if user != "-" && r != OUTPUT_RESTRICT {
                    return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP is not allowed unless the SOURCE zone is $FW or a Vserver zone"));
                }
                (c, r)
            }
        };
        let mut action = action.to_string();
        let mut disposition = action.clone();
        let mut exception_rule = Vec::new();
        let mut level = String::new();
        if action.starts_with("NFLOG") || action.starts_with("ULOG") {
            action = format!("LOG:{}", action);
        }
        let ipt = crate::domatch::re(r"^IP(6)?TABLES\((.+)\)(:(.*))?$").captures(&action).map(|c| (c.get(1).is_some(), c[2].to_string(), c.get(4).map(|m| m.as_str().to_string())));
        if action == "NOTRACK" {
            if self.caps.have("CT_TARGET")? {
                action = "CT --notrack".into();
                disposition = "notrack".into();
            }
        } else if action == "DROP" || action == "LOG" || action.starts_with("DROP:") || action.starts_with("LOG:") {
            if let Some((a, l)) = action.clone().split_once(':') {
                if !l.is_empty() {
                    self.conf.validate_level(&self.caps, l, None).map_err(|e| e.locate(self.location.as_ref()))?;
                    level = l.to_string();
                    action = a.to_string();
                    disposition = a.to_string();
                }
            }
        } else if let Some((six, body, lvl)) = ipt {
            if (self.family == Family::Ipv4) == six {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid conntrack ACTION ({})", if six { "IP6TABLES" } else { "IPTABLES" })));
            }
            let tgt = body.split(' ').next().unwrap_or("").to_string();
            let tt = self.rules.builtin_target.get(&tgt).copied().unwrap_or(0);
            if tt == 0 {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown target ({})", tgt)));
            }
            if tt & super::targets::RAW_TABLE == 0 {
                return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET is not allowed in the raw table", tgt)));
            }
            disposition = tgt;
            action = body;
            if let Some(l) = lvl.filter(|l| !l.is_empty()) {
                self.conf.validate_level(&self.caps, &l, None).map_err(|e| e.locate(self.location.as_ref()))?;
                level = l;
            }
        } else {
            let parts: Vec<&str> = action.splitn(4, ':').collect();
            disposition = parts[0].to_string();
            let option = parts.get(1).copied().unwrap_or("");
            let mut args = parts.get(2).copied().unwrap_or("").to_string();
            let lvl = parts.get(3).copied().unwrap_or("");
            if disposition != "CT" {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid conntrack ACTION ( {} )", action)));
            }
            if !lvl.is_empty() {
                self.conf.validate_level(&self.caps, lvl, None).map_err(|e| e.locate(self.location.as_ref()))?;
                level = lvl.to_string();
            }
            self.caps.require("CT_TARGET", "CT entries in the conntrack file", false, self.location.clone()).map_err(|e| e.locate(self.location.as_ref()))?;
            if proto != "-" {
                if let Some(p) = proto.strip_suffix(":all") {
                    if crate::ipaddrs::resolve_proto(self.family, p).map_err(|e| e.locate(self.location.as_ref()))? != Some(TCP) {
                        return Err(self.err(ErrorKind::InvalidValue, "\":all\" may only be used with TCP"));
                    }
                    proto = p.to_string();
                } else if !proto.contains(":syn") && crate::ipaddrs::resolve_proto(self.family, &proto).map_err(|e| e.locate(self.location.as_ref()))? == Some(TCP) {
                    proto = format!("{}:syn", TCP);
                }
            }
            if option == "notrack" {
                if !args.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid conntrack ACTION ( {} )", action)));
                }
                action = "CT --notrack".into();
                disposition = "notrack".into();
            } else {
                if option.is_empty() || args.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, "Invalid or missing CT option and arguments"));
                }
                match option {
                    "helper" => {
                        disposition = "helper".into();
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
                        self.validate_helper(&args, Some(&proto))?;
                        // Perl: $helpers_aliases{$args} (ftp -> ftp-0 when only the ftp-0 helper exists)
                        let helper = self.caps.helper_aliases.get(&args).cloned().unwrap_or_else(|| args.clone());
                        action = format!("CT --helper {}", helper);
                        exception_rule = self.parse_matches(&self.do_proto(&proto, "-", "-", true)?)?;
                        let mods = if modifiers.is_empty() { Vec::new() } else { split_list1(&modifiers, "ctevents", false).map_err(|e| e.locate(self.location.as_ref()))? };
                        for m in mods {
                            let Some((k, v)) = m.split_once('=').filter(|(k, v)| !k.is_empty() && !v.is_empty()) else {
                                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid helper option ({})", m)));
                            };
                            match k {
                                "ctevents" => {
                                    for e in split_list(v, "ctevents").map_err(|e| e.locate(self.location.as_ref()))? {
                                        if !VALID_CTEVENTS.contains(&e.as_str()) {
                                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid 'ctevents' event ({})", e)));
                                        }
                                    }
                                    action.push_str(&format!(" --ctevents {}", v));
                                }
                                "expevents" => {
                                    if v != "new" {
                                        return Err(self.err(ErrorKind::InvalidValue, format!("Invalid expevent argument ({})", v)));
                                    }
                                    action.push_str(" --expevents new");
                                }
                                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid helper option ({})", k))),
                            }
                        }
                    }
                    "ctevents" => {
                        disposition = "helper".into();
                        for e in split_list(&args, "ctevents").map_err(|e| e.locate(self.location.as_ref()))? {
                            if !VALID_CTEVENTS.contains(&e.as_str()) {
                                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid 'ctevents' event ({})", e)));
                            }
                        }
                        action = format!("CT --ctevents {}", args);
                    }
                    "expevents" => {
                        if args != "new" {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid expevent argument ({})", args)));
                        }
                        action = "CT --expevents new".into();
                    }
                    _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid CT option ({})", option))),
                }
            }
        }
        let cname = self.chains.get(chain).name.clone();
        let rule_s = format!("{}{}{}", self.do_proto(&proto, ports, sports, true)?, self.do_user(user)?, self.do_condition(switch, &cname)?);
        let rule = self.parse_matches(&rule_s)?;
        let prerule = self.parse_matches(&prerule)?;
        self.expand_rule(ExpandArgs {
            chain,
            restriction,
            prerule,
            rule,
            source,
            dest: dest.to_string(),
            origdest: String::new(),
            target: action,
            loglevel: level,
            disposition,
            exceptionrule: exception_rule,
            usergenerated: false,
            logname: String::new(),
            device: String::new(),
            classid: String::new(),
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_bases() {
        assert_eq!(helper_base("ftp-0"), "ftp");
        assert_eq!(helper_base("netbios-ns"), "netbios-ns");
        assert_eq!(helper_base("Q.931"), "Q.931");
        assert!(HELPERS.iter().any(|h| h.0 == "RAS" && h.2 == "H323_HELPER"));
    }

    #[test]
    fn helper_validation_follows_the_capabilities() {
        let mut c = crate::compiler::tests_support::case_ctx("v4-two-interfaces");
        crate::compiler::load_configuration(&mut c).unwrap();
        // the fixture has no helper capabilities
        assert!(c.validate_helper("ftp", Some("tcp")).is_err());
        assert!(c.validate_helper("nosuch", None).unwrap_err().to_string().contains("Unrecognized helper"));
        c.caps.set("FTP_HELPER", "Yes");
        c.validate_helper("ftp", Some("tcp")).unwrap();
        c.validate_helper("ftp", Some("6:syn")).unwrap();
        assert!(c.validate_helper("ftp", Some("udp")).unwrap_err().to_string().contains("requires PROTO=tcp"));
    }

    #[test]
    fn conntrack_helper_entries_use_the_helper_aliases() {
        let d = tempfile::tempdir().unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for e in std::fs::read_dir(root.join("tests/cases/v4-two-interfaces/config")).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), d.path().join(e.file_name())).unwrap();
        }
        std::fs::write(d.path().join("conntrack"), "?FORMAT 3\nCT:helper:ftp:PO\t-\t-\ttcp\t21\nCT:helper:snmp(ctevents=new):P\t-\t-\tudp\t161\n").unwrap();
        let caps = std::fs::read_to_string(root.join("tests/fixtures/capabilities/ipv4.capabilities")).unwrap();
        let caps = caps.replace("\nFTP_HELPER=\n", "\nFTP_HELPER=Yes\n").replace("\nFTP0_HELPER=\n", "\nFTP0_HELPER=Yes\n").replace("\nSNMP_HELPER=\n", "\nSNMP_HELPER=Yes\n");
        let capf = d.path().join("caps");
        std::fs::write(&capf, caps).unwrap();
        let mut ctx = crate::compiler::tests_support::case_ctx("v4-two-interfaces");
        ctx.opts.directory = Some(d.path().to_path_buf());
        ctx.opts.capabilities = Some(capf);
        let p = crate::compiler::compile_to_preview(&mut ctx).unwrap();
        assert!(p.contains("-A PREROUTING -p 6 --syn --dport 21 -j CT --helper ftp-0\n"), "{}", p);
        assert!(p.contains("-A OUTPUT -p 6 --syn --dport 21 -j CT --helper ftp-0\n"), "{}", p);
        assert!(p.contains("-p 17 --dport 161 -j CT --helper snmp --ctevents new\n"), "{}", p);
    }
}
