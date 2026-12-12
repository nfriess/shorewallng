// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The rules file (Perl: Rules.pm::process_rules, process_rule and helpers).

use super::*;
use crate::chains::{ChainId, Jump, Match, Table, To};
use crate::config::columns::{split_line, split_list, split_list1, split_list3, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::ErrorKind;
use super::actions::RULE_COLUMNS;

impl Ctx {
    fn unsup(&self, what: impl Into<String>) -> Error {
        Error::unsupported(what).locate(self.location.as_ref())
    }

    // Perl: Rules.pm::determine_action_protocol
    pub(crate) fn determine_action_protocol(&self, action: &str, proto: &str) -> Result<String> {
        let ap = self.rules.actions.get(action).map(|a| a.proto.clone()).unwrap_or_default();
        if ap.is_empty() {
            return Ok(proto.to_string());
        }
        if proto == "-" {
            return Ok(ap);
        }
        match crate::ipaddrs::resolve_proto(self.family, proto).map_err(|e| e.locate(self.location.as_ref()))? {
            Some(n) => {
                if n.to_string() != ap {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} action is only usable with protocol {}", action, ap)));
                }
                Ok(n.to_string())
            }
            None => Err(self.err(ErrorKind::InvalidValue, format!("Unknown protocol ({})", proto))),
        }
    }

    // Perl: Rules.pm::determine_action_dport
    pub(crate) fn determine_action_dport(&self, action: &str, dport: &str) -> Result<String> {
        let ad = self.rules.actions.get(action).map(|a| a.dport.clone()).unwrap_or_default();
        if ad.is_empty() {
            return Ok(dport.to_string());
        }
        if dport == "-" {
            return Ok(ad);
        }
        if dport.contains(',') || dport != ad {
            return Err(self.err(ErrorKind::InvalidValue, format!("The {} action is only usable with destination port {}", action, ad)));
        }
        Ok(dport.to_string())
    }

    // Perl: Rules.pm::process_section
    fn process_section(&mut self, sect: &str) -> Result<()> {
        let Some(v) = self.rules.sections.get(sect).copied() else {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid SECTION ({})", sect)));
        };
        if v {
            return Err(self.err(ErrorKind::InvalidValue, format!("Duplicate or out of order SECTION {}", sect)));
        }
        let mark = |s: &mut RulesState, names: &[&str]| {
            for n in names {
                s.sections.insert((*n).to_string(), true);
            }
        };
        match sect {
            "BLACKLIST" => return Err(self.err(ErrorKind::InvalidValue, "The BLACKLIST section has been eliminated. Please move your BLACKLIST rules to the 'blrules' file")),
            "ESTABLISHED" => mark(&mut self.rules, &["ALL"]),
            "RELATED" => mark(&mut self.rules, &["ALL", "ESTABLISHED"]),
            "INVALID" => mark(&mut self.rules, &["ALL", "ESTABLISHED", "RELATED"]),
            "UNTRACKED" => mark(&mut self.rules, &["ALL", "ESTABLISHED", "RELATED", "INVALID"]),
            "NEW" => mark(&mut self.rules, &["ALL", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", "NEW"]),
            _ => {}
        }
        self.rules.next_section = section_from_name(sect).unwrap_or(NULL_SECTION);
        Ok(())
    }

    // Perl: Rules.pm::next_section
    fn next_section(&mut self) -> Result<()> {
        match self.rules.next_section {
            RELATED_SECTION => self.finish_section("ESTABLISHED")?,
            INVALID_SECTION => self.finish_section("ESTABLISHED,RELATED")?,
            UNTRACKED_SECTION => self.finish_section("ESTABLISHED,RELATED,INVALID")?,
            NEW_SECTION => self.finish_section("ESTABLISHED,RELATED,INVALID,UNTRACKED")?,
            _ => {}
        }
        self.rules.section = self.rules.next_section;
        Ok(())
    }

    // Perl: Rules.pm::build_zone_list
    fn build_zone_list(&mut self, fw: &str, input: &str, which: &str, intrazone: &mut bool, wild: &mut bool) -> Result<Vec<String>> {
        let original = input.to_string();
        let any = input.starts_with("any");
        let input = if any { format!("all{}", &input[3..]) } else { input.to_string() };
        let (head, rest) = match input.find(':') {
            Some(p) => (input[..p].to_string(), Some(input[p..].to_string())),
            None => (input.clone(), None),
        };
        let mut result: Vec<String>;
        if head.starts_with("all") && head[3..].chars().take_while(|c| matches!(c, '-' | '+')).count() == head[3..].find('!').unwrap_or(head.len() - 3).min(head.len() - 3) {
            // all[-+]*(!excl)?
            *wild = true;
            let (base, excl) = match head.find('!') {
                Some(p) => (head[..p].to_string(), Some(head[p + 1..].to_string())),
                None => (head.clone(), None),
            };
            let mut exclude: Vec<String> = Vec::new();
            if let Some(e) = excl {
                if e.starts_with(',') || e.contains('!') || e.contains(",,") || e.ends_with(',') {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid exclusion list (!{})", e)));
                }
                for z in e.split(',') {
                    if self.zones.find_zone(z).is_none() {
                        return Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", z)));
                    }
                    exclude.push(z.to_string());
                }
            }
            if base != "all" {
                match base.as_str() {
                    "all+" => *intrazone = true,
                    "all+-" | "all-+" => {
                        *intrazone = true;
                        exclude.push(fw.to_string());
                    }
                    "all-" => exclude.push(fw.to_string()),
                    _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid {} ({})", which, base))),
                }
            }
            let _ = &original;
            let pool = if any { self.zones.all_parent_zones() } else { self.zones.non_firewall_zones() };
            result = pool.into_iter().filter(|z| !exclude.contains(z)).collect();
            if !exclude.iter().any(|e| e == fw) {
                result.insert(0, fw.to_string());
            }
        } else if head.contains(',') {
            *wild = true;
            let mut h = head.clone();
            *intrazone = h.ends_with('+');
            if *intrazone {
                h.pop();
            }
            result = split_list(&h, "zone").map_err(|e| e.locate(self.location.as_ref()))?;
        } else {
            result = vec![head];
        }
        if let Some(r) = rest {
            for z in result.iter_mut() {
                z.push_str(&r);
            }
        }
        Ok(result)
    }

    // Perl: Rules.pm::process_raw_rule
    fn process_raw_rule(&mut self, text: &str) -> Result<()> {
        let sp = split_line(text, "rules file", &RULE_COLUMNS, &SplitOpts { inline: true, comments_allowed: true, have_comments: self.caps.have("COMMENTS")?, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
        self.rules.inline_matches = sp.inline_matches.clone();
        let mut c = sp.columns;
        if c[0] == "-" {
            return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
        }
        if self.rules.section != self.rules.next_section {
            self.next_section()?;
        }
        let paren = crate::domatch::re(r":\(.+\)");
        let unparen = crate::domatch::re(r"^(.+?):\((.+)\)$");
        let sources = if paren.is_match(&c[1]) { split_list3(&c[1], "SOURCE").map_err(|e| e.locate(self.location.as_ref()))? } else { vec![c[1].clone()] };
        let dests = if paren.is_match(&c[2]) { split_list3(&c[2], "DEST").map_err(|e| e.locate(self.location.as_ref()))? } else { vec![c[2].clone()] };
        for s in &sources {
            let s = match unparen.captures(s) {
                Some(m) => format!("{}:{}", &m[1], &m[2]),
                None => s.clone(),
            };
            for d in &dests {
                let d = match unparen.captures(d) {
                    Some(m) => format!("{}:{}", &m[1], &m[2]),
                    None => d.clone(),
                };
                c[1] = s.clone();
                c[2] = d;
                self.process_raw_rule1(&c, text)?;
            }
        }
        Ok(())
    }

    /// Set up the blacklist logging chains when the blrules file has entries.
    // Perl: Rules.pm::process_rules (first_entry of blrules)
    fn blrules_first_entry(&mut self) -> Result<()> {
        let level = self.conf.str("BLACKLIST_LOG_LEVEL").to_string();
        let disposition = self.conf.str("BLACKLIST_DISPOSITION").to_string();
        let tag = self.conf.globals.blacklist_log_tag.clone();
        let audit = disposition.starts_with("A_");
        let target = if disposition == "REJECT" { "reject".to_string() } else { disposition.clone() };
        let f = self.location.as_ref().map(|l| l.file.clone()).unwrap_or_default();
        self.diag.progress2(&format!("Processing {}...", f));
        if !level.is_empty() {
            self.ensure_blacklog_chain(&target, &disposition, &level, &tag, audit)?;
            if self.caps.have("AUDIT_TARGET")? {
                self.ensure_audit_blacklog_chain(&target, &disposition, &level)?;
            }
        } else if audit {
            self.require_capability("AUDIT_TARGET", &format!("BLACKLIST_DISPOSITION={}", disposition), true)?;
            self.verify_audit(&disposition, None, None)?;
        } else if self.caps.have("AUDIT_TARGET")? {
            self.verify_audit(&format!("A_{}", disposition), None, None)?;
        }
        Ok(())
    }

    // Perl: Rules.pm::ensure_blacklog_chain
    pub fn ensure_blacklog_chain(&mut self, target: &str, disposition: &str, level: &str, tag: &str, audit: bool) -> Result<String> {
        if self.chains.find(Table::Filter, "blacklog").is_none() {
            let c = self.new_manual_chain("blacklog")?;
            let mut target = target.replacen("A_", "", 1);
            if target == "REJECT" {
                target = "reject".into();
            }
            self.chains.log_irule_limit(level, c, "blacklst", disposition, &[], tag, false, Vec::new())?;
            if audit {
                let t = format!("AUDIT --type {}", target.to_lowercase());
                self.chains.add_ijump(c, Jump::J, To::Name(&t), Vec::new())?;
            }
            self.chains.add_ijump(c, Jump::G, To::Name(&target), Vec::new())?;
        }
        Ok("blacklog".into())
    }

    // Perl: Rules.pm::ensure_audit_blacklog_chain
    pub fn ensure_audit_blacklog_chain(&mut self, target: &str, disposition: &str, level: &str) -> Result<String> {
        if self.chains.find(Table::Filter, "A_blacklog").is_none() {
            let c = self.new_manual_chain("A_blacklog")?;
            self.chains.log_irule_limit(level, c, "blacklst", disposition, &[], "", false, Vec::new())?;
            let t = format!("AUDIT --type {}", target.to_lowercase());
            self.chains.add_ijump(c, Jump::J, To::Name(&t), Vec::new())?;
            let target = target.strip_prefix("A_").unwrap_or(target).to_string();
            self.chains.add_ijump(c, Jump::G, To::Name(&target), Vec::new())?;
        }
        Ok("A_blacklog".into())
    }

    /// Perl: Chains.pm::new_manual_chain
    pub fn new_manual_chain(&mut self, chain: &str) -> Result<ChainId> {
        if chain.len() > 29 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Chain name ({}) too long", chain)));
        }
        if !crate::domatch::re(r"^[-\w]+$").is_match(chain) || self.rules.builtin_target.contains_key(chain) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Chain name ({})", chain)));
        }
        if self.rules.targets.contains_key(chain) || self.chains.find(Table::Filter, chain).is_some() {
            return Err(self.err(ErrorKind::Duplicate, format!("Duplicate Chain Name ({})", chain)));
        }
        self.rules.targets.insert(chain.to_string(), super::targets::CHAIN);
        let c = self.chains.ensure_chain(Table::Filter, chain)?;
        self.chains.get_mut(c).manual = true;
        Ok(c)
    }

    // Perl: Rules.pm::process_raw_rule1
    fn process_raw_rule1(&mut self, c: &[String], thisline: &str) -> Result<()> {
        let target = c[0].clone();
        let (source, dest) = (c[1].clone(), c[2].clone());
        if source.to_ascii_lowercase().starts_with("none") && (source.len() == 4 || source.as_bytes()[4] == b':') || dest.to_ascii_lowercase().starts_with("none") && (dest.len() == 4 || dest.as_bytes()[4] == b':') {
            self.diag.progress(&format!("Rule \"{}\" ignored.", thisline));
            return Ok(());
        }
        let mut intrazone = false;
        let mut wild = false;
        let fw = self.zones.firewall_zone().to_string();
        let action = isolate_basic_target(&target).map_err(|e| e.locate(self.location.as_ref()))?;
        let sources = self.build_zone_list(&fw, &source, "SOURCE", &mut intrazone, &mut wild)?;
        let dests = self.build_zone_list(&fw, &dest, "DEST", &mut intrazone, &mut wild)?;
        let protos = split_list1(&c[3], "Protocol", false).map_err(|e| e.locate(self.location.as_ref()))?;
        let users = split_list1(&c[8], "USER/GROUP", false).map_err(|e| e.locate(self.location.as_ref()))?;
        let mut generated = false;
        self.rules.statematch.clear();
        if protos.len() > 1 && c[3].contains('!') {
            return Err(self.err(ErrorKind::InvalidValue, "Inversion not allowed in a PROTO list"));
        }
        for s in &sources {
            for d in &dests {
                let sz = s.split(':').next().unwrap_or("").to_string();
                let mut dz = d.split(':').next().unwrap_or("").to_string();
                if self.zones.find_zone(&dz).is_none() {
                    dz = if action.starts_with("REDIRECT") { fw.clone() } else { String::new() };
                }
                if !wild || intrazone || sz != dz {
                    for proto in &protos {
                        for user in &users {
                            let cols = Cols { source: s.clone(), dest: d.clone(), proto: proto.clone(), ports: c[4].clone(), sports: c[5].clone(), origdest: c[6].clone(), rate: c[7].clone(), user: user.clone(), mark: c[9].clone(), connlimit: c[10].clone(), time: c[11].clone(), headers: c[12].clone(), condition: c[13].clone(), helper: c[14].clone(), wildcard: wild };
                            if self.process_rule(None, Vec::new(), Vec::new(), &target, "", cols)? {
                                generated = true;
                            }
                        }
                    }
                }
            }
        }
        if !generated {
            let t = if self.family == Family::Ipv4 { "iptables" } else { "ip6tables" };
            self.warn(&format!("Entry generated no {} rules", t));
        }
        Ok(())
    }

    /// Perl: Rules.pm::process_rules
    pub fn process_rules(&mut self) -> Result<()> {
        let mut st = IndexMap::new();
        let g = &self.conf.globals;
        let conf = &self.conf;
        st.insert("ESTABLISHED".to_string(), StateEntry { char: '^', level: String::new(), tag: String::new(), target: "ACCEPT".into(), origin: String::new(), level_origin: String::new() });
        st.insert("RELATED".to_string(), StateEntry { char: '+', level: conf.str("RELATED_LOG_LEVEL").into(), tag: g.related_log_tag.clone(), target: g.related_target.clone(), origin: String::new(), level_origin: String::new() });
        st.insert("INVALID".to_string(), StateEntry { char: '_', level: conf.str("INVALID_LOG_LEVEL").into(), tag: g.invalid_log_tag.clone(), target: g.invalid_target.clone(), origin: String::new(), level_origin: String::new() });
        st.insert("UNTRACKED".to_string(), StateEntry { char: '&', level: conf.str("UNTRACKED_LOG_LEVEL").into(), tag: g.untracked_log_tag.clone(), target: g.untracked_target.clone(), origin: String::new(), level_origin: String::new() });
        self.rules.statetable = st;
        for z in self.zones.off_firewall_zones() {
            let zoneref = self.zones.find_zone(&z).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
            let n = self.zones.off_firewall_zones().len();
            if !(zoneref.ztype == crate::zones::LOCAL || (n <= 2 && !zoneref.complex)) {
                self.chains.new_standard_chain(&names::zone_forward_chain(&z))?;
            }
        }
        let bs = self.conf.globals.blacklist_states.clone();
        self.rules.section_states = [(BLACKLIST_SECTION, bs), (ESTABLISHED_SECTION, "ESTABLISHED".to_string()), (RELATED_SECTION, "RELATED".into()), (INVALID_SECTION, "INVALID".into()), (UNTRACKED_SECTION, "UNTRACKED".into())].into_iter().collect();
        self.rules.section = BLACKLIST_SECTION;
        self.rules.next_section = BLACKLIST_SECTION;
        let mut blrules = false;
        if self.open_file("blrules", 1, true, false, 1)? {
            let mut first = true;
            while let Some(item) = self.read_line()? {
                let Item::Line(l) = item else { continue };
                if first {
                    first = false;
                    self.blrules_first_entry()?;
                    blrules = true;
                }
                self.process_raw_rule(&l.text)?;
            }
        }
        self.rules.blrules = blrules;
        self.rules.section = NULL_SECTION;
        self.rules.next_section = NEW_SECTION;
        let bl = self.rules.blrules;
        self.add_interface_options(bl)?;
        // MSS settings in the zones file
        self.setup_zone_mss()?;
        if self.open_file("rules", 1, true, false, 1)? {
            self.diag.progress2("Processing rules...");
            self.reader.section_allowed = true;
            while let Some(item) = self.read_line()? {
                match item {
                    Item::Section(s) => self.process_section(&s)?,
                    Item::Builtin(_) => return Err(self.unsup("?BUILTIN in the rules file")),
                    Item::Line(l) => self.process_raw_rule(&l.text)?,
                }
            }
            self.reader.section_allowed = false;
            // sections that were never entered still have to be completed
            if self.rules.section != self.rules.next_section {
                self.next_section()?;
            }
        }
        self.location = None;
        self.rules.section = POLICYACTION_SECTION;
        self.rules.next_section = POLICYACTION_SECTION;
        Ok(())
    }
}


use crate::chains::names;

impl Ctx {
    /// Insert a TCPMSS rule at the top of a rules chain unless its policy is NONE.
    // Perl: Chains.pm::set_mss1
    fn set_mss1(&mut self, chain: &str, mss: &str) -> crate::diag::Result<()> {
        let c = self.chains.ensure_chain(Table::Filter, chain)?;
        if self.chains.get(c).policy != "NONE" {
            let mut m = vec![Match::p("tcp --tcp-flags SYN,RST SYN")];
            if self.caps.have("TCPMSS_MATCH")? {
                m.push(Match::new("tcpmss", format!("--mss {}:", mss)));
            }
            self.chains.insert_ijump(c, Jump::J, format!("TCPMSS --set-mss {}", mss).as_str(), 0, m)?;
        }
        Ok(())
    }

    // Perl: Chains.pm::set_mss
    fn set_mss(&mut self, zone: &str, mss: &str, direction: &str) -> crate::diag::Result<()> {
        for z in self.zones.all_zones() {
            let into = self.chains.rules_chain(&z, zone);
            let from = self.chains.rules_chain(zone, &z);
            match direction {
                "_in" => self.set_mss1(&from, mss)?,
                "_out" => self.set_mss1(&into, mss)?,
                _ => {
                    self.set_mss1(&into, mss)?;
                    self.set_mss1(&from, mss)?;
                }
            }
        }
        Ok(())
    }

    /// TCPMSS rules for the `mss=` zone options and host options.
    // Perl: Chains.pm::setup_zone_mss
    pub fn setup_zone_mss(&mut self) -> crate::diag::Result<()> {
        let have_ipsec = self.zones.have_ipsec;
        for zone in self.zones.all_zones() {
            let opts = self.zones.zones[&zone].options.clone();
            for (map, dir) in [(&opts.in_out, ""), (&opts.in_, "_in"), (&opts.out, "_out")] {
                if let Some(mss) = map.get("mss").filter(|v| !v.is_empty() && v.as_str() != "0") {
                    self.set_mss(&zone, mss, dir)?;
                }
            }
            let mut hosts = self.zones.find_zone_hosts_by_option(&zone, "mss", self.opts.test);
            if self.opts.test {
                hosts.sort_by(|a, b| a.0.cmp(&b.0));
            }
            for (iface, ipsec, net, exclusions, mss, _origin) in hosts {
                let mssmatch = if self.caps.have("TCPMSS_MATCH")? { vec![Match::new("tcpmss", format!("--mss {}:", mss))] } else { Vec::new() };
                let sourcedev = self.imatch_source_dev(&iface)?;
                let destdev = self.imatch_dest_dev(&iface)?;
                let source = self.imatch_source_net(&net)?;
                let dest = self.imatch_dest_net(&net)?;
                let ipsecin = if have_ipsec { vec![Match::new("policy", format!("--pol {} --dir in", ipsec))] } else { Vec::new() };
                let ipsecout = if have_ipsec { vec![Match::new("policy", format!("--pol {} --dir out", ipsec))] } else { Vec::new() };
                let seq = self.chains.next_seq("filter") - 1;
                let c = self.chains.new_chain(Table::Filter, &format!("~mss{}", seq))?;
                let target = self.source_exclusion_name(&exclusions, c)?;
                self.chains.add_ijump(c, Jump::J, format!("TCPMSS --set-mss {}", mss).as_str(), vec![Match::p("tcp --tcp-flags SYN,RST SYN")])?;
                for zone1 in self.zones.all_zones() {
                    let a = self.chains.rules_chain(&zone, &zone1);
                    let ca = self.chains.ensure_chain(Table::Filter, &a)?;
                    let mut m = sourcedev.clone();
                    m.extend(source.clone());
                    m.push(Match::p("tcp --tcp-flags SYN,RST SYN"));
                    m.extend(mssmatch.clone());
                    m.extend(ipsecin.clone());
                    self.chains.add_ijump(ca, Jump::J, target, m)?;
                    let b = self.chains.rules_chain(&zone1, &zone);
                    let cb = self.chains.ensure_chain(Table::Filter, &b)?;
                    let mut m = destdev.clone();
                    m.extend(dest.clone());
                    m.push(Match::p("tcp --tcp-flags SYN,RST SYN"));
                    m.extend(mssmatch.clone());
                    m.extend(ipsecout.clone());
                    self.chains.add_ijump(cb, Jump::J, target, m)?;
                }
            }
        }
        Ok(())
    }
}
