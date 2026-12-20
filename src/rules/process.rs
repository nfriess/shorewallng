// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The rules file (Perl: Rules.pm::process_rules, process_rule and helpers).

use crate::config::capabilities::Cap;
use super::*;
use crate::chains::logging::LogRule;
use crate::chains::{ChainId, ChainKind, Jump, Match, Table, To};
use crate::config::columns::{given_owned, split_line, split_list, split_list1, split_list3, SplitOpts};
use crate::config::reader::{Item, BUILTIN_ONLY_IN_ACTIONS};
use crate::ruleset::RuleBuilder;
use crate::diag::ErrorKind;
use super::actions::RULE_COLUMNS;

impl RuleBuilder<'_> {
    // Perl: Rules.pm::determine_action_protocol
    /// The PROTO of a rule that invokes `action` (`None`: not given): the
    /// action's own protocol, if it has one, unless PROTO names it.
    pub(crate) fn determine_action_protocol(&self, action: &str, proto: Option<&str>) -> Result<Option<String>> {
        let Some(ap) = self.rules.actions.get(action).and_then(|a| a.proto) else {
            return Ok(proto.map(str::to_string));
        };
        let Some(proto) = proto else {
            return Ok(Some(ap.to_string()));
        };
        match crate::ipaddrs::resolve_proto(self.cx.family, proto)? {
            Some(n) => {
                if n != ap {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} action is only usable with protocol {}", action, ap)));
                }
                Ok(Some(n.to_string()))
            }
            None => Err(self.err(ErrorKind::InvalidValue, format!("Unknown protocol ({})", proto))),
        }
    }

    // Perl: Rules.pm::determine_action_dport
    /// The DEST PORT(S) of a rule that invokes `action` (`None`: not
    /// given): the action's own port, if it has one.
    pub(crate) fn determine_action_dport(&self, action: &str, dport: Option<&str>) -> Result<Option<String>> {
        let Some(ad) = self.rules.actions.get(action).and_then(|a| a.dport.clone()) else {
            return Ok(dport.map(str::to_string));
        };
        let Some(dport) = dport else {
            return Ok(Some(ad));
        };
        if dport.contains(',') || dport != ad {
            return Err(self.err(ErrorKind::InvalidValue, format!("The {} action is only usable with destination port {}", action, ad)));
        }
        Ok(Some(dport.to_string()))
    }

    // Perl: Rules.pm::process_section
    fn process_section(&mut self, sect: &str) -> Result<()> {
        let Some(section) = Section::from_name(sect) else {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid SECTION ({})", sect)));
        };
        if self.rules.sections.contains(&section) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Duplicate or out of order SECTION {}", sect)));
        }
        use Section::*;
        let done: &[Section] = match section {
            Established => &[All],
            Related => &[All, Established],
            Invalid => &[All, Established, Related],
            Untracked => &[All, Established, Related, Invalid],
            New => &[All, Established, Related, Invalid, Untracked, New],
            _ => &[],
        };
        self.rules.sections.extend(done.iter().copied());
        self.rules.next_section = Some(section);
        Ok(())
    }

    // Perl: Rules.pm::next_section
    fn next_section(&mut self) -> Result<()> {
        match self.rules.next_section {
            Some(Section::Related) => self.finish_section("ESTABLISHED")?,
            Some(Section::Invalid) => self.finish_section("ESTABLISHED,RELATED")?,
            Some(Section::Untracked) => self.finish_section("ESTABLISHED,RELATED,INVALID")?,
            Some(Section::New) => self.finish_section("ESTABLISHED,RELATED,INVALID,UNTRACKED")?,
            _ => {}
        }
        self.rules.section = self.rules.next_section;
        Ok(())
    }

    // Perl: Rules.pm::build_zone_list
    /// The zones of a SOURCE or DEST column (`None`: not given, which is
    /// one element that is not given).
    fn build_zone_list(&mut self, fw: &str, input: Option<&str>, which: &str, intrazone: &mut bool, wild: &mut bool) -> Result<Vec<Option<String>>> {
        let Some(input) = input else {
            return Ok(vec![None]);
        };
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
                    if self.cx.zones.find_zone(z).is_none() {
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
            let pool = if any { self.cx.zones.all_parent_zones() } else { self.cx.zones.non_firewall_zones() };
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
            result = split_list(&h, "zone")?;
        } else {
            result = vec![head];
        }
        if let Some(r) = rest {
            for z in result.iter_mut() {
                z.push_str(&r);
            }
        }
        // a list element `-` is not given
        Ok(result.into_iter().map(given_owned).collect())
    }

    // Perl: Rules.pm::process_raw_rule
    fn process_raw_rule(&mut self, text: &str) -> Result<()> {
        let mut sp = split_line(text, "rules file", &RULE_COLUMNS, &SplitOpts { inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, comments_allowed: true, have_comments: self.cx.cfg.caps.feature(Cap::Comments), ..Default::default() })?;
        self.rules.inline_matches = sp.inline_matches.clone();
        let (target, c) = Cols::take(&mut sp);
        let Some(target) = target else {
            return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
        };
        if self.rules.section != self.rules.next_section {
            self.next_section()?;
        }
        // `zone:(list)`: one rule per element; an empty element is `-`
        // (split_list3), which is none
        let paren = static_re!(r":\(.+\)");
        let unparen = |v: String| match static_re!(r"^(.+?):\((.+)\)$").captures(&v) {
            Some(m) => format!("{}:{}", &m[1], &m[2]),
            None => v,
        };
        let list = |v: &Option<String>, kind: &str| -> Result<Vec<Option<String>>> {
            match v.as_deref() {
                Some(t) if paren.is_match(t) => Ok(split_list3(t, kind)?.into_iter().map(|e| given_owned(unparen(e))).collect()),
                _ => Ok(vec![v.clone().map(unparen)]),
            }
        };
        let sources = list(&c.source, "SOURCE")?;
        let dests = list(&c.dest, "DEST")?;
        for s in &sources {
            for d in &dests {
                let cols = Cols { source: s.clone(), dest: d.clone(), ..c.clone() };
                self.process_raw_rule1(&target, cols, text)?;
            }
        }
        Ok(())
    }

    /// Set up the blacklist logging chains when the blrules file has entries.
    // Perl: Rules.pm::process_rules (first_entry of blrules)
    fn blrules_first_entry(&mut self) -> Result<()> {
        let level = self.cx.cfg.conf.blacklist_log_level.clone();
        let disposition = self.cx.cfg.conf.blacklist_disposition.clone();
        let tag = self.cx.cfg.conf.globals.blacklist_log_tag.clone();
        let audit = disposition.starts_with("A_");
        let target = if disposition == "REJECT" { "reject".to_string() } else { disposition.clone() };
        let f = self.cx.location.as_ref().map(|l| l.file.clone()).unwrap_or_default();
        self.cx.diag.progress2(&format!("Processing {}...", f));
        if !level.is_empty() {
            self.ensure_blacklog_chain(&target, &disposition, &level, &tag, audit)?;
            if self.cx.cfg.caps.feature(Cap::AuditTarget) {
                self.ensure_audit_blacklog_chain(&target, &disposition, &level)?;
            }
        } else if audit {
            self.require_capability(Cap::AuditTarget, &format!("BLACKLIST_DISPOSITION={}", disposition), true)?;
            self.verify_audit(&disposition, None, None)?;
        } else if self.cx.cfg.caps.feature(Cap::AuditTarget) {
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
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(level, "blacklst", disposition, tag), Vec::new())?;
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
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(level, "blacklst", disposition, ""), Vec::new())?;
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
        if !static_re!(r"^[-\w]+$").is_match(chain) || self.rules.builtin_target.contains_key(chain) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Chain name ({})", chain)));
        }
        if self.rules.targets.contains_key(chain) || self.chains.find(Table::Filter, chain).is_some() {
            return Err(self.err(ErrorKind::Duplicate, format!("Duplicate Chain Name ({})", chain)));
        }
        self.rules.targets.insert(chain.to_string(), TargetType::CHAIN);
        // (the chain does not exist: checked above)
        self.chains.new_chain_of_kind(Table::Filter, chain, ChainKind::Manual)
    }

    // Perl: Rules.pm::process_raw_rule1
    fn process_raw_rule1(&mut self, target: &str, c: Cols, thisline: &str) -> Result<()> {
        let is_none = |v: &Option<String>| v.as_deref().is_some_and(|v| v.to_ascii_lowercase().starts_with("none") && (v.len() == 4 || v.as_bytes()[4] == b':'));
        if is_none(&c.source) || is_none(&c.dest) {
            self.cx.diag.progress(&format!("Rule \"{}\" ignored.", thisline));
            return Ok(());
        }
        let mut intrazone = false;
        let mut wild = false;
        let fw = self.cx.zones.firewall_zone().to_string();
        let action = isolate_basic_target(target)?;
        let sources = self.build_zone_list(&fw, c.source.as_deref(), "SOURCE", &mut intrazone, &mut wild)?;
        let dests = self.build_zone_list(&fw, c.dest.as_deref(), "DEST", &mut intrazone, &mut wild)?;
        // the PROTO and USER lists; a `-` element is not given
        let list1 = |v: &Option<String>, kind: &str| -> Result<Vec<Option<String>>> {
            match v.as_deref() {
                Some(t) => Ok(split_list1(t, kind, false)?.into_iter().map(given_owned).collect()),
                None => Ok(vec![None]),
            }
        };
        let protos = list1(&c.proto, "Protocol")?;
        let users = list1(&c.user, "USER/GROUP")?;
        let mut generated = false;
        self.rules.statematch.clear();
        if protos.len() > 1 && c.proto.as_deref().is_some_and(|p| p.contains('!')) {
            return Err(self.err(ErrorKind::InvalidValue, "Inversion not allowed in a PROTO list"));
        }
        for s in &sources {
            for d in &dests {
                // the zone parts; a DEST that names no zone is none (or the
                // firewall in a REDIRECT rule)
                let sz = s.as_deref().map(|s| s.split(':').next().unwrap_or(""));
                let dz = d.as_deref().map(|d| d.split(':').next().unwrap_or("")).filter(|z| self.cx.zones.find_zone(z).is_some());
                let dz = match dz {
                    Some(z) => z.to_string(),
                    None if action.starts_with("REDIRECT") => fw.clone(),
                    None => String::new(),
                };
                if !wild || intrazone || sz != Some(dz.as_str()) {
                    for proto in &protos {
                        for user in &users {
                            let cols = Cols { source: s.clone(), dest: d.clone(), proto: proto.clone(), user: user.clone(), wildcard: wild, ..c.clone() };
                            if self.process_rule(None, Vec::new(), Vec::new(), target, "", cols)? {
                                generated = true;
                            }
                        }
                    }
                }
            }
        }
        if !generated {
            let t = if self.cx.family == Family::Ipv4 { "iptables" } else { "ip6tables" };
            self.warn(&format!("Entry generated no {} rules", t));
        }
        Ok(())
    }

    /// Perl: Rules.pm::process_rules
    pub fn process_rules(&mut self) -> Result<()> {
        let mut st = IndexMap::new();
        let g = &self.cx.cfg.conf.globals;
        let conf = &self.cx.cfg.conf;
        st.insert("ESTABLISHED".to_string(), StateEntry { char: '^', level: String::new(), tag: String::new(), target: "ACCEPT".into(), origin: String::new(), level_origin: String::new() });
        st.insert("RELATED".to_string(), StateEntry { char: '+', level: conf.related_log_level.clone(), tag: g.related_log_tag.clone(), target: g.related_target.clone(), origin: String::new(), level_origin: String::new() });
        st.insert("INVALID".to_string(), StateEntry { char: '_', level: conf.invalid_log_level.clone(), tag: g.invalid_log_tag.clone(), target: g.invalid_target.clone(), origin: String::new(), level_origin: String::new() });
        st.insert("UNTRACKED".to_string(), StateEntry { char: '&', level: conf.untracked_log_level.clone(), tag: g.untracked_log_tag.clone(), target: g.untracked_target.clone(), origin: String::new(), level_origin: String::new() });
        self.rules.statetable = st;
        for z in self.cx.zones.off_firewall_zones() {
            let zoneref = self.cx.zones.find_zone(&z).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
            let n = self.cx.zones.off_firewall_zones().len();
            if !(zoneref.ztype == crate::zones::ZoneType::Local || (n <= 2 && !zoneref.complex)) {
                self.chains.new_standard_chain(&names::zone_forward_chain(&z))?;
            }
        }
        let bs = self.cx.cfg.conf.globals.blacklist_states.clone();
        self.rules.section_states = [(Section::Blacklist, bs), (Section::Established, "ESTABLISHED".to_string()), (Section::Related, "RELATED".into()), (Section::Invalid, "INVALID".into()), (Section::Untracked, "UNTRACKED".into())].into_iter().collect();
        self.rules.section = Some(Section::Blacklist);
        self.rules.next_section = Some(Section::Blacklist);
        let mut blrules = false;
        if self.open_file("blrules", 1, true, false, 1)? {
            let mut first = true;
            while let Some(l) = self.read_line()? {
                if first {
                    first = false;
                    self.blrules_first_entry()?;
                    blrules = true;
                }
                self.process_raw_rule(&l.text)?;
            }
        }
        self.rules.blrules = blrules;
        self.rules.section = None;
        self.rules.next_section = Some(Section::New);
        let bl = self.rules.blrules;
        self.add_interface_options(bl)?;
        // MSS settings in the zones file
        self.setup_zone_mss()?;
        if self.open_file("rules", 1, true, false, 1)? {
            self.cx.diag.progress2("Processing rules...");
            self.cx.reader.section_allowed = true;
            while let Some(item) = self.read_rule_item()? {
                match item {
                    Item::Section(s) => self.process_section(&s)?,
                    Item::Builtin(_) => return Err(self.err(ErrorKind::Rejected, BUILTIN_ONLY_IN_ACTIONS)),
                    Item::Line(l) => self.process_raw_rule(&l.text)?,
                }
            }
            self.cx.reader.section_allowed = false;
            // sections that were never entered still have to be completed
            if self.rules.section != self.rules.next_section {
                self.next_section()?;
            }
        }
        self.cx.location = None;
        self.rules.section = Some(Section::PolicyAction);
        self.rules.next_section = Some(Section::PolicyAction);
        Ok(())
    }
}


use crate::chains::names;

impl RuleBuilder<'_> {
    /// Insert a TCPMSS rule at the top of a rules chain unless its policy is NONE.
    // Perl: Chains.pm::set_mss1
    fn set_mss1(&mut self, chain: &str, mss: &str) -> crate::diag::Result<()> {
        let c = self.chains.ensure_chain(Table::Filter, chain)?;
        if self.chains.get(c).policy() != Some("NONE") {
            let mut m = vec![Match::p("tcp --tcp-flags SYN,RST SYN")];
            if self.cx.cfg.caps.have(Cap::TcpmssMatch) {
                m.push(Match::module("tcpmss", format!("--mss {}:", mss)));
            }
            self.chains.insert_ijump(c, Jump::J, format!("TCPMSS --set-mss {}", mss).as_str(), 0, m)?;
        }
        Ok(())
    }

    // Perl: Chains.pm::set_mss
    fn set_mss(&mut self, zone: &str, mss: &str, direction: &str) -> crate::diag::Result<()> {
        for z in self.cx.zones.all_zones() {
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
        let have_ipsec = self.cx.zones.have_ipsec;
        for zone in self.cx.zones.all_zones() {
            let opts = self.cx.zones.zones[&zone].options.clone();
            for (set, dir) in [(&opts.in_out, ""), (&opts.in_, "_in"), (&opts.out, "_out")] {
                if let Some(mss) = set.mss.as_ref().filter(|v| !v.is_empty() && v.as_str() != "0") {
                    self.set_mss(&zone, mss, dir)?;
                }
            }
            let mut hosts = self.cx.zones.find_zone_hosts_by_option(&zone, "mss", self.cx.cfg.opts.test);
            if self.cx.cfg.opts.test {
                hosts.sort_by(|a, b| a.0.cmp(&b.0));
            }
            for (iface, ipsec, net, exclusions, mss, _origin) in hosts {
                let mssmatch = if self.cx.cfg.caps.have(Cap::TcpmssMatch) { vec![Match::module("tcpmss", format!("--mss {}:", mss))] } else { Vec::new() };
                let sourcedev = self.imatch_source_dev(&iface)?;
                let destdev = self.imatch_dest_dev(&iface)?;
                let source = self.imatch_source_net(&net)?;
                let dest = self.imatch_dest_net(&net)?;
                let ipsecin = if have_ipsec { vec![Match::module("policy", format!("--pol {} --dir in", ipsec.policy()))] } else { Vec::new() };
                let ipsecout = if have_ipsec { vec![Match::module("policy", format!("--pol {} --dir out", ipsec.policy()))] } else { Vec::new() };
                let seq = self.chains.next_seq("filter") - 1;
                let c = self.chains.new_chain(Table::Filter, &format!("~mss{}", seq))?;
                let target = self.source_exclusion_name(&exclusions, c)?;
                self.chains.add_ijump(c, Jump::J, format!("TCPMSS --set-mss {}", mss).as_str(), vec![Match::p("tcp --tcp-flags SYN,RST SYN")])?;
                for zone1 in self.cx.zones.all_zones() {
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
