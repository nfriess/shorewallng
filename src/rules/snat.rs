// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The snat file and nat-table actions (Perl: Rules.pm::setup_snat,
//! process_snat, process_snat1, process_snat_inline).
//!
//! Shared-interface provider qualifiers (`iface(provider)`) add a realm match
//! (Perl: provider_realm).

use super::targets as tg;
use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, ChainId, Table, INPUT_RESTRICT, POSTROUTE_RESTRICT};
use crate::config::columns::{split_line, split_list, split_list2, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::ErrorKind;
use crate::domatch::re;

/// The columns of one snat rule after ACTION.
#[derive(Debug, Clone)]
pub struct SnatCols {
    pub source: String,
    pub dest: String,
    pub proto: String,
    pub ports: String,
    pub sports: String,
    pub ipsec: String,
    pub mark: String,
    pub user: String,
    pub condition: String,
    pub origdest: String,
    pub probability: String,
}

const SNAT_COLUMNS_1: [&str; 11] = ["action", "source", "dest", "proto", "dport|port", "ipsec", "mark", "user", "switch", "origdest", "probability"];
const SNAT_COLUMNS_2: [&str; 12] = ["action", "source", "dest", "proto", "dport|port", "sport", "ipsec", "mark", "user", "switch", "origdest", "probability"];

impl Ctx {
    /// Split an snat line (file format 1 or 2) into ACTION and the other columns.
    fn split_snat_line(&mut self, text: &str) -> Result<(String, SnatCols)> {
        let fmt1 = self.reader.file_format == 1;
        let cols: &[&str] = if fmt1 { &SNAT_COLUMNS_1 } else { &SNAT_COLUMNS_2 };
        let sp = split_line(text, "snat file", cols, &SplitOpts { inline: true, comments_allowed: true, have_comments: self.caps.have("COMMENTS")?, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
        for w in &sp.warnings {
            self.warn(w);
        }
        if let Some(c) = &sp.comment {
            self.chains.comment = c.clone();
        }
        self.rules.inline_matches = sp.inline_matches.clone();
        let mut c = sp.columns;
        if fmt1 {
            c.insert(5, "-".into());
        }
        let g = |i: usize| c[i].clone();
        Ok((g(0), SnatCols { source: g(1), dest: g(2), proto: g(3), ports: g(4), sports: g(5), ipsec: g(6), mark: g(7), user: g(8), condition: g(9), origdest: g(10), probability: g(11) }))
    }

    /// Perl: Rules.pm::setup_snat
    pub fn setup_snat(&mut self) -> Result<()> {
        if !self.open_file("snat", 2, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            if first {
                first = false;
                self.diag.progress2("Processing snat...");
                self.require_capability("NAT_ENABLED", "a non-empty snat file", true)?;
            }
            let (action, c) = self.split_snat_line(&l.text)?;
            if action == "-" {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            }
            if c.dest == "-" {
                return Err(self.err(ErrorKind::Missing, "DEST must be specified"));
            }
            for proto in split_list(&c.proto, "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
                let mut c1 = c.clone();
                c1.proto = proto;
                self.process_snat1(None, &action, c1)?;
            }
        }
        self.location = None;
        Ok(())
    }

    /// One line of a nat-table action body.
    // Perl: Rules.pm::process_action (the snat branch)
    pub fn process_snat_action_line(&mut self, action: &str, chain: ChainId, text: &str, nolog: bool) -> Result<()> {
        let (a, c) = self.split_snat_line(text)?;
        if a == "-" {
            return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
        }
        if a == "DEFAULTS" {
            let d = split_list(&c.source, "defaults").map_err(|e| e.locate(self.location.as_ref()))?;
            return self.default_action_params(action, &d);
        }
        let save = format!("{} ", self.rules.inline_matches);
        for proto in split_list(&c.proto, "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
            let t = if nolog {
                a.clone()
            } else {
                let sup = format!("{}:{}:{}", self.act.chain(), self.act.get("loglevel").unwrap_or(""), self.act.get("logtag").unwrap_or(""));
                merge_levels(&sup, &a).map_err(|e| e.locate(self.location.as_ref()))?
            };
            let mut c1 = c.clone();
            c1.proto = proto;
            self.process_snat1(Some(chain), &t, c1)?;
            self.rules.inline_matches = save.clone();
        }
        Ok(())
    }

    // Perl: Rules.pm::merge_inline_source_dest
    fn merge_inline_source_dest(&self, body: &str, invocation: &str) -> Result<String> {
        if !invocation.is_empty() {
            if !body.is_empty() && body != "-" {
                if invocation == "-" {
                    return Ok(body.to_string());
                }
                let msg = "Interface names cannot appear in the DEST column within an action body";
                if self.family == Family::Ipv4 {
                    if body.contains(':') {
                        return Err(self.err(ErrorKind::InvalidValue, msg));
                    }
                    if let Some(p) = invocation.find(':') {
                        return Ok(format!("{}:{}", &invocation[..p], body));
                    }
                } else {
                    if body.contains(":[") || body.contains(":+") {
                        return Err(self.err(ErrorKind::InvalidValue, msg));
                    }
                    if invocation.contains(":[") || invocation.contains(":+") {
                        let p = invocation.find(':').unwrap();
                        return Ok(format!("{}:{}", &invocation[..p], body));
                    }
                }
                return Ok(format!("{}:{}", invocation, body));
            }
            return Ok(invocation.to_string());
        }
        Ok(body.to_string())
    }

    /// Expand an inline action in the snat file.
    // Perl: Rules.pm::process_snat_inline
    fn process_snat_inline(&mut self, inline: &str, chainref: ChainId, params: &str, loglevel: &str, c: SnatCols) -> Result<()> {
        let (level, tag) = match loglevel.split_once(':') {
            Some((l, t)) => (l.to_string(), t.to_string()),
            None => (loglevel.to_string(), String::new()),
        };
        let caller = self.chains.get(chainref).name.clone();
        let saved = self.push_action_params(inline, chainref, params, if level.is_empty() { "none" } else { &level }, &tag, &caller)?;
        let def = self.rules.actions.get(inline).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown inline action ({})", inline)))?;
        let nolog = def.options & NOLOG_OPT != 0;
        let matches = format!("{} ", self.rules.inline_matches);
        self.diag.progress(&format!("..Expanding inline action {}...", def.file));
        self.reader.push_open(&self.config_path, &def.file, 2, true, false, 2)?;
        self.location = self.reader.location();
        let save_comment = std::mem::take(&mut self.chains.comment);
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            let (mut maction, mc) = self.split_snat_line(&l.text)?;
            if maction == "-" {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            }
            if maction == "DEFAULTS" {
                let d = split_list(&mc.source, "defaults").map_err(|e| e.locate(self.location.as_ref()))?;
                self.default_action_params(inline, &d)?;
                continue;
            }
            if !nolog {
                let sup = format!("{}:{}:{}", self.act.chain(), self.act.get("loglevel").unwrap_or(""), self.act.get("logtag").unwrap_or(""));
                maction = merge_levels(&sup, &maction).map_err(|e| e.locate(self.location.as_ref()))?;
            }
            let msource = if mc.source == "-" { c.source.clone() } else { mc.source.clone() };
            let mdest = if mc.dest == "-" { c.dest.clone() } else { self.merge_inline_source_dest(&mc.dest, &c.dest)? };
            let mprotos = if mc.proto == "-" { c.proto.clone() } else { mc.proto.clone() };
            for proto in split_list(&mprotos, "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
                let cols = SnatCols {
                    source: msource.clone(),
                    dest: mdest.clone(),
                    proto,
                    ports: merge_macro_column(&mc.ports, &c.ports),
                    sports: merge_macro_column(&mc.sports, &c.sports),
                    ipsec: merge_macro_column(&mc.ipsec, &c.ipsec),
                    mark: merge_macro_column(&mc.mark, &c.mark),
                    user: merge_macro_column(&mc.user, &c.user),
                    condition: merge_macro_column(&mc.condition, &c.condition),
                    origdest: merge_macro_column(&mc.origdest, &c.origdest),
                    probability: merge_macro_column(&mc.probability, &c.probability),
                };
                self.process_snat1(Some(chainref), &maction, cols)?;
            }
            self.rules.inline_matches = matches.clone();
        }
        self.chains.comment = save_comment;
        self.reader.pop_open()?;
        self.sync_comment();
        self.pop_action_params(saved);
        Ok(())
    }

    // Perl: Chains.pm::validate_portpair1 (only validates)
    fn validate_portpair1(&self, proto: &str, portpair: &str) -> Result<()> {
        if portpair.matches('-').count() > 1 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid port range ({})", portpair)));
        }
        let protonum = crate::ipaddrs::resolve_proto(self.family, proto).ok().flatten().unwrap_or(0);
        let mut ports: Vec<String> = portpair.splitn(2, '-').map(str::to_string).collect();
        for p in ports.iter_mut() {
            if !p.is_empty() && p != "0" {
                *p = self.validate_port_s(&protonum.to_string(), p)?;
            }
        }
        let what = if ports.len() == 2 {
            if !ports[0].starts_with('$') && !ports[1].starts_with('$') {
                let a = ports[0].parse::<u64>().unwrap_or(0);
                if a == 0 || a >= ports[1].parse::<u64>().unwrap_or(0) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid port range ({})", portpair)));
                }
            }
            "port range"
        } else {
            if portpair.is_empty() || portpair == "0" {
                return Err(self.err(ErrorKind::InvalidValue, "Invalid port number (0)"));
            }
            "port"
        };
        if !matches!(protonum, 6 | 17 | 132 | 33) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Using a {} ( {} ) requires PROTO TCP, UDP, SCTP or DCCP", what, portpair)));
        }
        Ok(())
    }

    /// Process one snat rule (one protocol).
    // Perl: Rules.pm::process_snat1
    pub fn process_snat1(&mut self, chainref_in: Option<ChainId>, origaction: &str, c: SnatCols) -> Result<()> {
        let SnatCols { mut source, mut dest, mut proto, mut ports, sports, ipsec, mark, user, condition, origdest, probability } = c.clone();
        let mut chainref = chainref_in;
        let mut add_snat_aliases = self.family == Family::Ipv4 && self.conf.flag("ADD_SNAT_ALIASES");
        let mut destnets = String::new();
        let mut inlinematches = self.get_inline_matches(false)?;
        let mut prerule = String::new();
        let mut options = String::new();
        let mut addresses = String::new();
        let mut target;
        let mut params = String::new();
        let actiontype;
        let mut logaction;
        let (mut action, mut loglevel) = split_action(origaction).map_err(|e| e.locate(self.location.as_ref()))?;
        let pre_nat;
        // early matches (Perl's pattern `^s*\+` is a typo for `^\s*\+`)
        if let Some(m) = re(r"^s*\+").find(&inlinematches) {
            prerule = inlinematches[m.end()..].to_string();
            inlinematches.clear();
        }
        let bt = |s: &Ctx, t: &str| s.rules.builtin_target.get(t).copied().unwrap_or(0);
        if let Some(cp) = re(r"^MASQUERADE(\+)?(?:\((.+)\))?$").captures(&action.clone()) {
            target = "MASQUERADE".to_string();
            action = target.clone();
            actiontype = bt(self, &target);
            pre_nat = cp.get(1).is_some();
            addresses = cp.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
            if let Some(m) = re(r":?random$").find(&addresses.clone()) {
                addresses.truncate(m.start());
                options = "random".into();
            }
            add_snat_aliases = false;
            logaction = "MASQ".to_string();
        } else if let Some(cp) = re(r"^SNAT(\+)?\((.+)\)$").captures(&action.clone()) {
            pre_nat = cp.get(1).is_some();
            addresses = cp[2].to_string();
            target = "SNAT".to_string();
            action = target.clone();
            actiontype = bt(self, &target);
            if let Some(p) = addresses.find(":persistent") {
                addresses.replace_range(p..p + ":persistent".len(), "");
                options.push_str(":persistent");
            }
            if let Some(p) = addresses.find(":random") {
                addresses.replace_range(p..p + ":random".len(), "");
                options.push_str(":random");
            }
            if let Some(o) = options.strip_prefix(':') {
                options = o.to_string();
            }
            logaction = "SNAT".to_string();
        } else if let Some(cp) = re(r"^CONTINUE(\+)?$").captures(&action.clone()) {
            add_snat_aliases = false;
            target = "RETURN".to_string();
            actiontype = bt(self, &target);
            pre_nat = cp.get(1).is_some();
            logaction = "RETURN".to_string();
        } else {
            // Perl: get_target_param1
            let (t, p) = match re(r"^(.*?)[(](.*)[)]$").captures(&action) {
                Some(cp) => (cp[1].to_string(), cp[2].to_string()),
                None => (action.clone(), String::new()),
            };
            target = t;
            params = p;
            pre_nat = target.ends_with('+');
            if pre_nat {
                target.pop();
            }
            actiontype = self.rules.targets.get(&target).copied().unwrap_or(0);
            if actiontype & tg::LOGRULE != 0 {
                logaction = "LOG".to_string();
                if target == "LOG" {
                    if loglevel.is_empty() {
                        return Err(self.err(ErrorKind::Missing, "LOG requires a log level"));
                    }
                } else {
                    target = format!("{}({})", target, params);
                    self.conf.validate_level(&self.caps, &action, None).map_err(|e| e.locate(self.location.as_ref()))?;
                    loglevel = if !loglevel.is_empty() { format!("{}:{}", target, loglevel) } else { target.clone() };
                    target = "LOG".to_string();
                }
            } else {
                if actiontype & (tg::ACTION | tg::INLINE) == 0 {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid ACTION ({})", action)));
                }
                logaction = String::new();
            }
        }
        let mut inaction = String::new();
        let mut param = String::new();
        let inchain = chainref.is_some();
        if let Some(cr) = chainref {
            if let Some(a) = self.chains.get(cr).action.clone() {
                let f: Vec<&str> = a.split(':').collect();
                inaction = f.first().copied().unwrap_or("").to_string();
                param = f.get(4).copied().unwrap_or("").to_string();
            }
            if pre_nat {
                return Err(self.err(ErrorKind::InvalidValue, "'+' is not allowed within an action body"));
            }
        }
        let _ = inchain;
        // the DEST column
        let interfaces;
        if !inaction.is_empty() {
            destnets = dest.clone();
            interfaces = param.split_once('|').map(|(a, _)| a.to_string()).unwrap_or_default();
        } else if self.family == Family::Ipv4 {
            if let Some(cp) = re(r"^([^:]+)::([^:]*)$").captures(&dest) {
                add_snat_aliases = false;
                destnets = cp[2].to_string();
                interfaces = cp[1].to_string();
            } else if let Some(cp) = re(r"^([^:]+:[^:]+):([^:]+)$").captures(&dest) {
                destnets = cp[2].to_string();
                interfaces = cp[1].to_string();
            } else if let Some(cp) = re(r"^([^:]+):$").captures(&dest) {
                add_snat_aliases = false;
                interfaces = cp[1].to_string();
            } else if let Some(cp) = re(r"^([^:]+):([^:]*)$").captures(&dest) {
                if cp[2].contains('.') || re(r"^[+%!]").is_match(&cp[2]) {
                    interfaces = cp[1].to_string();
                    destnets = cp[2].to_string();
                } else {
                    interfaces = dest.clone();
                }
            } else {
                interfaces = dest.clone();
            }
        } else if let Some(cp) = re(r"^(.+?):(.+)$").captures(&dest) {
            interfaces = cp[1].to_string();
            destnets = cp[2].to_string();
        } else {
            interfaces = dest.clone();
        }
        // protocol, ports, mark, user, probability
        let mut baserule = self.do_proto(&proto, &ports, &sports, true)?;
        if mark != "-" {
            baserule.push_str(&self.do_test(&mark, self.conf.globals.tc_mask)?);
        }
        if user != "-" {
            baserule.push_str(&self.do_user(&user)?);
        }
        if probability != "-" {
            baserule.push_str(&self.do_probability(&probability)?);
        }
        let iflist = split_list(&interfaces, "interface").map_err(|e| e.locate(self.location.as_ref()))?;
        let fw = self.zones.firewall_zone().to_string();
        for fullinterface in &iflist {
            let mut rule = String::new();
            let saveaddresses = addresses.clone();
            let savetarget = target.clone();
            let savebaserule = baserule.clone();
            let mut interface = fullinterface.clone();
            if !inaction.is_empty() {
                if self.family == Family::Ipv4 {
                    if let Some(p) = interface.find(':') {
                        interface.truncate(p);
                    }
                }
            } else {
                if interface == fw {
                    if iflist.len() == 1 {
                        if pre_nat {
                            return Err(self.err(ErrorKind::InvalidValue, "'+' not valid when the DEST is $FW"));
                        }
                        if action == "MASQUERADE" {
                            return Err(self.err(ErrorKind::InvalidValue, "'MASQUERADE' not allowed when DEST is $FW"));
                        }
                        self.require_capability("NAT_INPUT_CHAIN", "$FW in the DEST column", false)?;
                        interface.clear();
                    } else {
                        return Err(self.err(ErrorKind::InvalidValue, "$FW may not appear in a list of interfaces"));
                    }
                } else {
                    if self.family == Family::Ipv4 {
                        if let Some(p) = interface.find(':') {
                            interface.truncate(p);
                        }
                    }
                    if let Some(cp) = re(r"^(.*)[(](\w*)[)]$").captures(&interface.clone()) {
                        interface = cp[1].to_string();
                        let provider = cp[2].to_string();
                        if provider.is_empty() {
                            return Err(self.err(ErrorKind::Missing, format!("Missing Provider ({})", dest)));
                        }
                        dest = re(r"[(]\w*[)]").replacen(&dest, 1, "").to_string();
                        let realm = self.provider_realm(&provider)?;
                        if realm == 0 {
                            return Err(self.err(ErrorKind::InvalidValue, format!("{} is not a shared-interface provider", provider)));
                        }
                        rule.push_str(&format!("-m realm --realm {} ", realm));
                    }
                    let Some(iref) = self.zones.known_interface(&interface) else {
                        return Err(self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)));
                    };
                    if !iref.root.is_empty() {
                        if interface == iref.physical {
                            interface = iref.name.clone();
                        }
                    } else {
                        rule.push_str(&self.match_dest_dev(&interface, false)?);
                        interface = iref.name.clone();
                    }
                }
                chainref = Some(if !interface.is_empty() {
                    let base = self.ibase(&interface);
                    let name = if pre_nat { format!("{}_snat", base) } else { names::masq_chain(&base) };
                    self.chains.ensure_chain(Table::Nat, &name)?
                } else {
                    self.chains.id(Table::Nat, "INPUT")?
                });
            }
            let cr = chainref.unwrap();
            if self.chains.get(cr).complete {
                if !interface.is_empty() {
                    self.warn(&format!("Interface {} entry generated no rule", interface));
                } else {
                    self.warn("Entry generated no rule");
                }
                continue;
            }
            let cname = self.chains.get(cr).name.clone();
            baserule.push_str(&self.do_condition(&condition, &cname)?);
            // IPSEC
            if ipsec != "-" {
                if !self.caps.have("POLICY_MATCH")? {
                    return Err(self.err(ErrorKind::Capability, "Non-empty IPSEC column requires policy match support in your kernel and iptables"));
                }
                let dir = if !interface.is_empty() { "out" } else { "in" };
                if ipsec.eq_ignore_ascii_case("yes") {
                    baserule.push_str(&self.do_ipsec_options(dir, "ipsec", "")?);
                } else if ipsec.eq_ignore_ascii_case("no") {
                    baserule.push_str(&self.do_ipsec_options(dir, "none", "")?);
                } else {
                    baserule.push_str(&self.do_ipsec_options(dir, "ipsec", &ipsec)?);
                }
            } else if self.zones.have_ipsec {
                baserule.push_str(if !interface.is_empty() { "-m policy --pol none --dir out " } else { "-m policy --pol none --dir in " });
            }
            let mut detectaddress = false;
            let mut exceptionrule = String::new();
            let mut conditional = false;
            if action == "SNAT" {
                if addresses == "detect" {
                    if interface.is_empty() {
                        return Err(self.err(ErrorKind::InvalidValue, "'detect' not allowed when the destination is $FW"));
                    }
                    let variable = self.get_interface_address(&interface);
                    target.push_str(&format!(" --to-source {}", variable));
                    if self.zones.known_interface(&interface).is_some_and(|i| i.opt("optional") != 0) {
                        self.chains.add_commands(cr, &["", &format!("if [ \"{}\" != 0.0.0.0 ]; then", variable)]);
                        self.chains.incr_cmd_level(cr);
                        detectaddress = true;
                    }
                } else {
                    if addresses.is_empty() {
                        return Err(self.err(ErrorKind::Missing, "SNAT rules must spacify a new source address and/or new source ports"));
                    }
                    let mut addrlist = String::new();
                    let addrs = split_list(&addresses, "address").map_err(|e| e.locate(self.location.as_ref()))?;
                    if addrs.len() > 1 {
                        return Err(self.err(ErrorKind::InvalidValue, "Only one SNAT address may be specified"));
                    }
                    macro_rules! ip {
                        () => {
                            crate::ipaddrs::IpCtx::new(self.family, self.conf.flag("DEFER_DNS_RESOLUTION"), &*self.sys)
                        };
                    }
                    for mut addr in addrs {
                        if let Some(cp) = re(r"^([&%])(.+)$").captures(&addr.clone()) {
                            let t = cp[1].chars().next().unwrap();
                            let mut iface = cp[2].to_string();
                            let mut aports = String::new();
                            if let Some(p) = iface.find(':') {
                                if p + 1 < iface.len() {
                                    let pp = iface[p + 1..].to_string();
                                    self.validate_portpair1(&proto, &pp)?;
                                    aports = format!(":{}", pp);
                                    iface.truncate(p);
                                }
                            }
                            if let Some(name) = crate::rtvars::address_variable_name(&iface) {
                                conditional = self.conditional_rule(cr, &addr)?;
                                addrlist.push_str(&format!(" --to-source ${}{} ", name, aports));
                            } else {
                                conditional = self.conditional_rule(cr, &addr)?;
                                if conditional {
                                    addr = self.get_interface_address(&iface);
                                } else {
                                    addr = format!("{} ", self.record_runtime_address(t, &iface)?);
                                }
                                if !aports.is_empty() {
                                    let a = addr.trim_end().to_string();
                                    addr = if self.family == Family::Ipv4 { format!("{}{} ", a, aports) } else { format!("[{}]{} ", a, aports) };
                                }
                                addrlist.push_str(&format!(" --to-source {}", addr));
                            }
                        } else if self.family == Family::Ipv4 {
                            if re(r"^.*\..*\..*\.").is_match(&addr) {
                                let (ipaddr, rest) = match addr.split_once(':') {
                                    Some((a, r)) => (a.to_string(), Some(r.to_string())),
                                    None => (addr.clone(), None),
                                };
                                if let Some(cp) = re(r"^(.+)-(.+)$").captures(&ipaddr) {
                                    ip!().validate_range(&cp[1], &cp[2]).map_err(|e| e.locate(self.location.as_ref()))?;
                                } else {
                                    ip!().validate_address(&ipaddr, false).map_err(|e| e.locate(self.location.as_ref()))?;
                                }
                                match rest.filter(|r| !r.is_empty()) {
                                    Some(r) => {
                                        self.validate_portpair1(&proto, &r)?;
                                        addrlist.push_str(&format!(" --to-source {}", addr));
                                    }
                                    None => addrlist.push_str(&format!(" --to-source {}", ipaddr)),
                                }
                                if addr.contains(':') {
                                    exceptionrule = self.do_proto(&proto, "", "", true)?;
                                }
                            } else {
                                let p = addr.strip_prefix(':').unwrap_or(&addr).to_string();
                                if p.is_empty() || p == "-" {
                                    return Err(self.err(ErrorKind::Missing, format!("Missing Address or Port[-range] ({})", addr)));
                                }
                                self.validate_portpair1(&proto, &p)?;
                                addrlist.push_str(&format!(" --to-source :{}", p));
                                exceptionrule = self.do_proto(&proto, "", "", true)?;
                            }
                        } else if addr.starts_with('[') {
                            let mut aports = None;
                            if let Some(cp) = re(r":([^\]:]+)$").captures(&addr.clone()) {
                                aports = Some(cp[1].to_string());
                                addr.truncate(addr.len() - cp[0].len());
                            }
                            let a2 = addr.clone();
                            let Some(cp) = re(r"^\[(.+)\]$").captures(&a2) else {
                                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid IPv6 Address ({})", addr)));
                            };
                            addr = cp[1].replacen("]-[", "-", 1);
                            if let Some(cp) = re(r"^(.+)-(.+)$").captures(&addr) {
                                ip!().validate_range(&cp[1], &cp[2]).map_err(|e| e.locate(self.location.as_ref()))?;
                            } else {
                                ip!().validate_address(&addr, false).map_err(|e| e.locate(self.location.as_ref()))?;
                            }
                            if let Some(p) = aports.filter(|p| !p.is_empty()) {
                                self.validate_portpair1(&proto, &p)?;
                                exceptionrule = self.do_proto(&proto, "", "", true)?;
                                addr = format!("[{}]:{}", addr, p);
                            }
                            addrlist.push_str(&format!(" --to-source {}", addr));
                        } else {
                            if let Some(cp) = re(r"^(.+)-(.+)$").captures(&addr) {
                                ip!().validate_range(&cp[1], &cp[2]).map_err(|e| e.locate(self.location.as_ref()))?;
                            } else {
                                ip!().validate_address(&addr, false).map_err(|e| e.locate(self.location.as_ref()))?;
                            }
                            addrlist.push_str(&format!(" --to-source {}", addr));
                        }
                    }
                    target.push_str(&addrlist);
                }
            } else if action == "MASQUERADE" {
                if interface.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, "'MASQUERADE' not allowed when the destination is $FW'"));
                }
                if !addresses.is_empty() {
                    self.validate_portpair1(&proto, &addresses)?;
                    target.push_str(&format!(" --to-ports {}", addresses));
                    exceptionrule = self.do_proto(&proto, "", "", true)?;
                }
            }
            // generate the rule(s)
            if actiontype & tg::INLINE != 0 {
                if actiontype & tg::NAT_TABLE == 0 {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the snat file", target)));
                }
                let idest = if !destnets.is_empty() && destnets != "-" {
                    if !inaction.is_empty() || !interface.is_empty() {
                        format!("{}:{}", interface, destnets)
                    } else {
                        destnets.clone()
                    }
                } else if !inaction.is_empty() {
                    "-".to_string()
                } else {
                    interface.clone()
                };
                let cols = SnatCols { source: source.clone(), dest: idest, proto: proto.clone(), ports: ports.clone(), sports: sports.clone(), ipsec: ipsec.clone(), mark: mark.clone(), user: user.clone(), condition: condition.clone(), origdest: origdest.clone(), probability: probability.clone() };
                self.process_snat_inline(&target.clone(), cr, &params, &loglevel, cols)?;
            } else {
                if actiontype & tg::ACTION != 0 {
                    if actiontype & tg::NAT_TABLE == 0 {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the snat file", target)));
                    }
                    proto = self.determine_action_protocol(&target, &proto)?;
                    if proto != "-" {
                        ports = self.determine_action_dport(&target, &ports)?;
                    }
                    let normalized = self.normalize_action(&target, &loglevel, &format!("{}|{}", interface, params));
                    if self.rules.active.get(&target).copied().unwrap_or(0) > 0 {
                        let mut stack = self.rules.actionstack.clone();
                        stack.push(normalized.clone());
                        return Err(self.err(ErrorKind::InvalidValue, format!("Action {} invoked Recursively ({})", target, stack.join("->"))));
                    }
                    let r = match self.use_action(Table::Nat, &normalized)? {
                        Some(mut r) => {
                            let mut whole = normalized.clone();
                            self.process_action(&mut whole, &mut r, &cname)?;
                            r
                        }
                        None => self.rules.usedactions[&normalized],
                    };
                    let tname = target.clone();
                    target = self.chains.get(r).name.clone();
                    if self.rules.actions.get(&tname).is_some_and(|a| a.options & LOGJUMP_OPT != 0) {
                        logaction = target.clone();
                    } else {
                        loglevel.clear();
                    }
                } else {
                    let opts = if options.is_empty() { Vec::new() } else { split_list2(&options, "option").map_err(|e| e.locate(self.location.as_ref()))? };
                    for option in opts {
                        if option == "random" {
                            target.push_str(" --random");
                            if self.family == Family::Ipv6 {
                                self.require_capability("MASQUERADE_TGT", &format!("{} rules", action), false)?;
                            }
                        } else if option == "persistent" {
                            if action == "MASQUERADE" {
                                return Err(self.err(ErrorKind::InvalidValue, "':persistent' is not allowed in a MASQUERADE rule"));
                            }
                            self.require_capability("PERSISTENT_SNAT", ":persistent", true)?;
                            target.push_str(" --persistent");
                        } else {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid {} option ({})", action, option)));
                        }
                    }
                }
                if source == "-" {
                    source = self.family.allip().to_string();
                }
                let rdest = if !destnets.is_empty() && destnets != "-" { destnets.clone() } else { self.family.allip().to_string() };
                if !self.unreachable_warning(false, cr) {
                    let rule_m = self.parse_matches(&format!("{}{}{}", baserule, inlinematches, rule))?;
                    let pre_m = self.parse_matches(&prerule)?;
                    let exc_m = self.parse_matches(&exceptionrule)?;
                    self.expand_rule(ExpandArgs {
                        chain: cr,
                        restriction: if !interface.is_empty() { POSTROUTE_RESTRICT } else { INPUT_RESTRICT },
                        prerule: pre_m,
                        rule: rule_m,
                        source: source.clone(),
                        dest: rdest,
                        origdest: if origdest == "-" { String::new() } else { origdest.clone() },
                        target: target.clone(),
                        loglevel: loglevel.clone(),
                        disposition: logaction.clone(),
                        exceptionrule: exc_m,
                        usergenerated: false,
                        logname: String::new(),
                        device: String::new(),
                        classid: String::new(),
                    })?;
                }
                if detectaddress || conditional {
                    self.conditional_rule_end(cr);
                }
                if !interface.is_empty() && add_snat_aliases && !addresses.is_empty() {
                    let parts: Vec<&str> = fullinterface.splitn(3, ':').collect();
                    if parts.len() > 2 {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Invalid alias ({}:{})", parts[1], parts[2])));
                    }
                    let ifname = parts[0].to_string();
                    let mut alias: Option<String> = parts.get(1).map(|s| s.to_string());
                    for address in split_list(&addresses, "address").map_err(|e| e.locate(self.location.as_ref()))? {
                        let addrs = address.split(':').next().unwrap_or("").to_string();
                        if addrs.is_empty() || addrs == "detect" {
                            continue;
                        }
                        for a in crate::ipaddrs::ip_range_explicit(&addrs).map_err(|e| e.locate(self.location.as_ref()))? {
                            if !self.rules.addresses_to_add.iter().any(|(e, _)| *e == a) {
                                match &mut alias {
                                    Some(al) => {
                                        self.rules.addresses_to_add.push((a.clone(), format!("{}:{}", ifname, al)));
                                        *al = perl_incr(al);
                                    }
                                    None => self.rules.addresses_to_add.push((a.clone(), ifname.clone())),
                                }
                            }
                        }
                    }
                }
            }
            addresses = saveaddresses;
            target = savetarget;
            baserule = savebaserule;
        }
        Ok(())
    }
}

/// Perl's magic string increment (`$alias++`) for numeric and alphanumeric aliases.
fn perl_incr(s: &str) -> String {
    if let Ok(n) = s.parse::<i64>() {
        return (n + 1).to_string();
    }
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        return "1".into();
    }
    let mut b: Vec<u8> = s.bytes().collect();
    let mut i = b.len();
    loop {
        if i == 0 {
            let first = s.as_bytes()[0];
            let ins = if first.is_ascii_digit() { b'1' } else if first.is_ascii_uppercase() { b'A' } else { b'a' };
            b.insert(0, ins);
            break;
        }
        i -= 1;
        match b[i] {
            b'9' => b[i] = b'0',
            b'z' => b[i] = b'a',
            b'Z' => b[i] = b'A',
            c => {
                b[i] = c + 1;
                break;
            }
        }
    }
    String::from_utf8(b).unwrap()
}

#[cfg(test)]
mod tests {
    use super::perl_incr;

    #[test]
    fn perl_string_increment() {
        assert_eq!(perl_incr("0"), "1");
        assert_eq!(perl_incr("9"), "10");
        assert_eq!(perl_incr("a9"), "b0");
        assert_eq!(perl_incr("Az"), "Ba");
        assert_eq!(perl_incr("zz"), "aaa");
    }
}
