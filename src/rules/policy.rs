// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The policy file (Perl: Rules.pm::process_policies and friends).

use super::*;
use crate::chains::{ChainId, Jump, Match, Table};
use crate::config::columns::{split_line, split_list, split_list3, SplitOpts};
use crate::context::Ctx;
use crate::diag::ErrorKind;
use crate::zones::{BPORT, LOCAL, LOOPBACK, VSERVER};

const POLICIES: [&str; 8] = ["ACCEPT", "REJECT", "DROP", "CONTINUE", "BLACKLIST", "QUEUE", "NFQUEUE", "NONE"];

impl Ctx {
    // Perl: Rules.pm::new_rules_chain
    pub fn new_rules_chain(&mut self, source: &str, dest: &str) -> Result<ChainId> {
        let name = self.chains.rules_chain(source, dest);
        let log = self.chains.rules_log(source, dest);
        let c = self.chains.new_chain(Table::Filter, &name)?;
        self.chains.get_mut(c).logname = log;
        let mut sections = IndexMap::new();
        if self.conf.flag("FASTACCEPT") {
            sections.insert("ESTABLISHED".to_string(), true);
            if self.conf.globals.related_target == "ACCEPT" && self.conf.str("RELATED_LOG_LEVEL").is_empty() {
                sections.insert("RELATED".to_string(), true);
            }
        }
        self.chains.get_mut(c).sections = sections;
        Ok(c)
    }

    // Perl: Rules.pm::convert_to_policy_chain
    fn convert_to_policy_chain(&mut self, c: ChainId, source: &str, dest: &str, policy: &str, provisional: bool, audit: bool) {
        let ch = self.chains.get_mut(c);
        ch.audit = audit;
        ch.is_policy = true;
        ch.wild = source == "all" || dest == "all";
        ch.policy = policy.to_string();
        ch.provisional = provisional;
        ch.policychain = ch.name.clone();
        ch.pactions = Vec::new();
    }

    // Perl: Rules.pm::new_policy_chain
    fn new_policy_chain(&mut self, source: &str, dest: &str, policy: &str, provisional: bool, audit: bool) -> Result<ChainId> {
        let c = self.new_rules_chain(source, dest)?;
        self.convert_to_policy_chain(c, source, dest, policy, provisional, audit);
        Ok(c)
    }

    // Perl: Rules.pm::set_policy_chain
    fn set_policy_chain(&mut self, source: &str, dest: &str, pol: ChainId, policy: &str, intrazone: bool) -> Result<()> {
        let chain = self.chains.rules_chain(source, dest);
        let c = match self.chains.find(Table::Filter, &chain) {
            Some(c) => {
                if intrazone && source == dest && self.chains.get(c).provisional {
                    self.chains.get_mut(c).policychain = String::new();
                    self.chains.get_mut(c).provisional = false;
                }
                c
            }
            None => self.new_rules_chain(source, dest)?,
        };
        if self.chains.get(c).policychain.is_empty() {
            let (loglevel, synparams, pactions, polname, origin, audit, synchain, synlog) = {
                let p = self.chains.get(pol);
                (p.loglevel.clone(), p.synparams.clone(), p.pactions.clone(), p.name.clone(), p.origin.clone(), p.audit, p.synchain.clone(), p.synlog.clone())
            };
            if self.conf.flag("EXPAND_POLICIES") {
                let ch = self.chains.get_mut(c);
                ch.policychain = chain;
                ch.loglevel = loglevel;
                ch.audit = audit;
                if !synparams.is_empty() {
                    ch.synparams = synparams;
                    ch.synchain = synchain;
                    ch.synlog = synlog;
                }
                ch.pactions = pactions;
                ch.is_policy = true;
                self.rules.policy_chains.push(c);
            } else {
                self.chains.get_mut(c).policychain = polname;
            }
            let ch = self.chains.get_mut(c);
            ch.policy = policy.to_string();
            ch.origin = origin;
        }
        Ok(())
    }

    // Perl: Rules.pm::add_or_modify_policy_chain
    fn add_or_modify_policy_chain(&mut self, zone: &str, zone1: &str) -> Result<()> {
        let chain = self.chains.rules_chain(zone, zone1);
        match self.chains.find(Table::Filter, &chain) {
            Some(c) => {
                if !self.chains.get(c).is_policy {
                    self.convert_to_policy_chain(c, zone, zone1, "CONTINUE", true, false);
                    self.rules.policy_chains.push(c);
                }
            }
            None => {
                let c = self.new_policy_chain(zone, zone1, "CONTINUE", true, false)?;
                self.rules.policy_chains.push(c);
            }
        }
        Ok(())
    }

    // Perl: Rules.pm::process_policy_action
    fn process_policy_action(&mut self, policy: &str, paction: &str, level: Option<&str>) -> Result<String> {
        let (act, param) = get_target_param(paction);
        let level = match level {
            Some(l) if !l.is_empty() => {
                self.conf.validate_level(&self.caps, l, None).map_err(|e| e.locate(self.location.as_ref()))?;
                l.to_string()
            }
            _ => "none".to_string(),
        };
        match self.rules.actions.get(&act).map(|a| a.kind) {
            Some(ActionKind::Action) => Ok(match param {
                Some(p) if !p.is_empty() => self.normalize_action(&act, &level, &p),
                _ if level == "none" => self.normalize_action(&act, "", ""),
                _ => self.normalize_action(&act, &level, ""),
            }),
            Some(ActionKind::Inline) => {
                let mut s = act.clone();
                if let Some(p) = param.filter(|p| !p.is_empty()) {
                    s = format!("{}({})", act, p);
                }
                if level != "none" {
                    s = format!("{}:{}", s, level);
                }
                Ok(s)
            }
            None if policy.ends_with("_DEFAULT") => Err(self.err(ErrorKind::Undefined, format!("Unknown Action ({}) in {} setting", paction, policy))),
            None => Err(self.err(ErrorKind::Undefined, format!("Unknown Policy Action ({})", paction))),
        }
    }

    // Perl: Rules.pm::process_policy_actions
    fn process_policy_actions(&mut self, policy: &str, pactions: Option<&str>) -> Result<Vec<String>> {
        let Some(pa) = pactions.filter(|p| !p.is_empty()) else {
            return Ok(self.rules.policy_actions.get(policy).cloned().unwrap_or_default());
        };
        let mut out = Vec::new();
        if !pa.eq_ignore_ascii_case("none") {
            let mut pa = pa.to_string();
            if let Some(r) = pa.strip_prefix('+') {
                out = self.rules.policy_actions.get(policy).cloned().unwrap_or_default();
                pa = r.to_string();
            }
            for one in split_list3(&pa, "Policy Action").map_err(|e| e.locate(self.location.as_ref()))? {
                let parts: Vec<&str> = one.splitn(3, ':').collect();
                if parts.len() > 2 {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid policy action ({})", one)));
                }
                let a = self.process_policy_action(policy, parts[0], parts.get(1).copied())?;
                out.push(a);
            }
        }
        Ok(out)
    }

    /// Perl: Rules.pm::process_policies
    pub fn process_policies(&mut self) -> Result<()> {
        let map = [("DROP_DEFAULT", "DROP"), ("REJECT_DEFAULT", "REJECT"), ("BLACKLIST_DEFAULT", "BLACKLIST"), ("ACCEPT_DEFAULT", "ACCEPT"), ("QUEUE_DEFAULT", "QUEUE"), ("NFQUEUE_DEFAULT", "NFQUEUE")];
        let expand = self.conf.flag("EXPAND_POLICIES");
        let mut zonelist = self.zones.all_zones();
        if !expand {
            zonelist.push("all".to_string());
        }
        self.rules.zonelist = zonelist;
        for (opt, pol) in map {
            let a = self.conf.str(opt).to_string();
            let v = if a == "none" { Vec::new() } else { self.process_policy_actions(opt, Some(&a))? };
            self.rules.policy_actions.insert(pol.to_string(), v);
        }
        for zone in self.zones.all_zones() {
            let c = self.new_policy_chain(&zone, &zone, "ACCEPT", true, false)?;
            self.rules.policy_chains.push(c);
            if self.zones.zone_type(&zone) & BPORT != 0 {
                let fw = self.zones.firewall_zone().to_string();
                let c = self.new_policy_chain(&fw, &zone, "NONE", true, false)?;
                self.rules.policy_chains.push(c);
            }
            let (parents_nonempty, ztype) = {
                let z = self.zones.find_zone(&zone).ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
                (!z.parents.is_empty(), z.ztype)
            };
            if ztype == LOCAL || ztype == LOOPBACK {
                for z1 in self.zones.off_firewall_zones() {
                    if z1 == zone || (ztype == LOOPBACK && self.zones.zone_type(&z1) == LOOPBACK) {
                        continue;
                    }
                    let a = self.ensure_rules_chain(&zone, &z1)?;
                    self.set_policy_chain(&zone, &z1, a, "NONE", false)?;
                    let b = self.ensure_rules_chain(&z1, &zone)?;
                    self.set_policy_chain(&z1, &zone, b, "NONE", false)?;
                }
            }
            if self.conf.flag("IMPLICIT_CONTINUE") && (parents_nonempty || ztype & VSERVER != 0) {
                for z1 in self.zones.all_zones() {
                    if zone != z1 {
                        self.add_or_modify_policy_chain(&zone, &z1)?;
                        self.add_or_modify_policy_chain(&z1, &zone)?;
                    }
                }
            }
        }
        if self.open_file("policy", 1, false, false, 1)? {
            self.diag.progress2("Processing policy...");
            while let Some(item) = self.read_line()? {
                let crate::config::reader::Item::Line(l) = item else { continue };
                let sp = split_line(&l.text, "policy file", &["source", "dest", "policy", "loglevel", "limit", "connlimit"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
                self.process_a_policy(sp.columns)?;
            }
        } else {
            return Err(self.err(ErrorKind::File, "The 'policy' file does not exist or has zero size"));
        }
        self.location = None;
        for z in self.zones.all_zones() {
            for z1 in self.zones.all_zones() {
                let n = self.chains.rules_chain(&z, &z1);
                if self.chains.find(Table::Filter, &n).map(|c| self.chains.get(c).policy.is_empty()).unwrap_or(true) {
                    return Err(self.err(ErrorKind::Missing, format!("No policy defined from zone {} to zone {}", z, z1)));
                }
            }
        }
        Ok(())
    }

    // Perl: Rules.pm::process_a_policy
    fn process_a_policy(&mut self, c: Vec<String>) -> Result<()> {
        let (mut clients, mut servers, policy) = (c[0].clone(), c[1].clone(), c[2].clone());
        let dash = |s: &str| if s == "-" { String::new() } else { s.to_string() };
        let (loglevel, synparams, connlimit) = (dash(&c[3]), dash(&c[4]), dash(&c[5]));
        if clients == "-" {
            return Err(self.err(ErrorKind::Missing, "SOURCE must be specified"));
        }
        if servers == "-" {
            return Err(self.err(ErrorKind::Missing, "DEST must be specified"));
        }
        if policy == "-" {
            return Err(self.err(ErrorKind::Missing, "POLICY must be specified"));
        }
        let mut intrazone = false;
        let clientlist = clients.contains(',');
        let serverlist = servers.contains(',');
        if clients.starts_with("all+!") {
            intrazone = true;
        } else if clientlist {
            intrazone = clients.ends_with('+');
            if intrazone {
                clients.pop();
            }
        }
        if servers.starts_with("all+!") {
            intrazone = true;
        } else if serverlist {
            let t = servers.ends_with('+');
            if t {
                servers.pop();
            }
            intrazone = intrazone || t;
        }
        if clientlist || serverlist {
            for client in split_list(&clients, "zone").map_err(|e| e.locate(self.location.as_ref()))? {
                for server in split_list(&servers, "zone").map_err(|e| e.locate(self.location.as_ref()))? {
                    if intrazone || client != server {
                        self.process_a_policy1(&client, &server, &policy, &loglevel, &synparams, &connlimit, intrazone)?;
                    }
                }
            }
            Ok(())
        } else {
            self.process_a_policy1(&clients, &servers, &policy, &loglevel, &synparams, &connlimit, intrazone)
        }
    }

    /// Parse `all[+][!excl,...]`; returns (is_wild, intrazone, excluded zones).
    fn policy_wild(&self, z: &str) -> Result<(bool, bool, Vec<String>)> {
        let l = z.to_ascii_lowercase();
        if let Some(rest) = l.strip_prefix("all") {
            let (intra, rest) = match rest.strip_prefix('+') {
                Some(r) => (true, r),
                None => (false, rest),
            };
            if rest.is_empty() {
                return Ok((true, intra, Vec::new()));
            }
            if let Some(ex) = rest.strip_prefix('!') {
                let orig_ex = &z[z.len() - ex.len()..];
                let mut v = Vec::new();
                for e in split_list(orig_ex, "zone").map_err(|e| e.locate(self.location.as_ref()))? {
                    if self.zones.find_zone(&e).is_none() {
                        return Err(self.err(ErrorKind::Undefined, format!("Undefined zone ({})", e)));
                    }
                    v.push(e);
                }
                return Ok((true, intra, v));
            }
        }
        Ok((false, false, Vec::new()))
    }

    // Perl: Rules.pm::process_a_policy1
    #[allow(clippy::too_many_arguments)]
    fn process_a_policy1(&mut self, client: &str, server: &str, originalpolicy: &str, loglevel: &str, synparams: &str, connlimit: &str, intrazone: bool) -> Result<()> {
        let (clientwild, ci, cex) = self.policy_wild(client)?;
        let (serverwild, si, sex) = self.policy_wild(server)?;
        let intrazone = intrazone || ci || si;
        let client = if clientwild { "all".to_string() } else { client.to_string() };
        let server = if serverwild { "all".to_string() } else { server.to_string() };
        if !clientwild && self.zones.find_zone(&client).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Undefined zone ({})", client)));
        }
        if !serverwild && self.zones.find_zone(&server).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Undefined zone ({})", server)));
        }
        let (originalpolicy, audit) = match originalpolicy.strip_suffix(":audit") {
            Some(p) => (p, true),
            None => (originalpolicy, false),
        };
        if audit {
            self.require_capability("AUDIT_TARGET", ":audit", true)?;
        }
        let nfq = regex_lite::Regex::new(r"^NFQUEUE\((.*?)\)(?::?(.*))").expect("regex");
        let (policy_full, pactions) = if let Some(c) = nfq.captures(originalpolicy) {
            (format!("NFQUEUE({})", &c[1]), Some(c.get(2).map(|m: regex_lite::Match| m.as_str().to_string()).unwrap_or_default()))
        } else {
            match originalpolicy.split_once(':') {
                Some((a, b)) => (a.to_string(), Some(b.to_string())),
                None => (originalpolicy.to_string(), None),
            }
        };
        if policy_full.is_empty() {
            return Err(self.err(ErrorKind::Missing, format!("Invalid or missing POLICY ({})", originalpolicy)));
        }
        let (policy, queue) = get_target_param(&policy_full);
        if !POLICIES.contains(&policy.as_str()) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid policy ({})", policy)));
        }
        if audit && !matches!(policy.as_str(), "ACCEPT" | "DROP" | "REJECT") {
            return Err(self.err(ErrorKind::InvalidValue, format!("A {} policy may not be audited", policy)));
        }
        if policy == "BLACKLIST" && self.conf.globals.dbl & crate::config::conf::dbl::IPSET == 0 {
            return Err(self.err(ErrorKind::InvalidValue, "BLACKLIST policies require ipset-based dynamic blacklisting"));
        }
        let pactionref = self.process_policy_actions(&policy, pactions.as_deref().filter(|p| !p.is_empty()))?;
        let policy = match &queue {
            Some(q) => self.handle_nfqueue(q)?,
            None => policy,
        };
        if policy == "NONE" {
            if clientwild || serverwild {
                return Err(self.err(ErrorKind::InvalidValue, "NONE policy not allowed with \"all\""));
            }
            if self.zones.zone_type(&client) == crate::zones::FIREWALL || self.zones.zone_type(&server) == crate::zones::FIREWALL {
                return Err(self.err(ErrorKind::InvalidValue, "NONE policy not allowed to/from firewall zone"));
            }
        }
        if !clientwild && !serverwild && self.zones.zone_type(&server) & BPORT != 0 {
            let sb = self.zones.find_zone(&server).map(|z| z.bridge.clone()).unwrap_or_default();
            let cb = self.zones.find_zone(&client).map(|z| z.bridge.clone()).unwrap_or_default();
            let single = self.zones.zone_interfaces(&client);
            let single = if single.len() == 1 { single[0].clone() } else { String::new() };
            if cb != sb && single != sb {
                return Err(self.err(ErrorKind::InvalidValue, "Invalid policy - DEST zone is a Bridge Port zone but the SOURCE zone is not associated with the same bridge"));
            }
        }
        let chain = self.chains.rules_chain(&client, &server);
        let expand = self.conf.flag("EXPAND_POLICIES");
        let chainref = match self.chains.find(Table::Filter, &chain) {
            Some(c) => {
                if self.chains.get(c).is_policy {
                    if self.chains.get(c).provisional {
                        self.chains.get_mut(c).provisional = false;
                        self.chains.get_mut(c).policy = policy.clone();
                    } else {
                        return Err(self.err(ErrorKind::Duplicate, format!("Policy \"{} {} {}\" duplicates earlier policy \"{} {} {}\"", client, server, originalpolicy, client, server, self.chains.get(c).policy)));
                    }
                } else if !self.chains.get(c).policy.is_empty() {
                    return Err(self.err(ErrorKind::Duplicate, format!("Policy \"{} {} {}\" duplicates earlier policy", client, server, originalpolicy)));
                } else {
                    self.convert_to_policy_chain(c, &client, &server, &policy, false, audit);
                    if !(expand && (clientwild || serverwild)) {
                        self.rules.policy_chains.push(c);
                    }
                }
                c
            }
            None => {
                let c = self.new_policy_chain(&client, &server, &policy, false, audit)?;
                if !(expand && (clientwild || serverwild)) {
                    self.rules.policy_chains.push(c);
                }
                c
            }
        };
        if !loglevel.is_empty() {
            let lv = self.conf.validate_level(&self.caps, loglevel, None).map_err(|e| e.locate(self.location.as_ref()))?;
            self.chains.get_mut(chainref).loglevel = lv;
        }
        if !synparams.is_empty() || !connlimit.is_empty() {
            if connlimit.starts_with('!') {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid CONNLIMIT ({})", connlimit)));
            }
            let mut value = String::new();
            if !synparams.is_empty() {
                value = self.do_ratelimit(synparams, "ACCEPT")?;
            }
            if !connlimit.is_empty() {
                value.push_str(&self.do_connlimit(connlimit)?);
            }
            let ch = self.chains.get_mut(chainref);
            ch.synparams = value;
            ch.synchain = chain.clone();
            ch.synlog = format!("@{}", ch.logname);
        }
        self.chains.get_mut(chainref).pactions = pactionref;
        self.chains.get_mut(chainref).origin = self.location.as_ref().map(|l| format!("{}:{}", l.file, l.line)).unwrap_or_default();
        let zonelist = self.rules.zonelist.clone();
        let all = self.zones.all_zones();
        if clientwild {
            if serverwild {
                for z in zonelist.iter().filter(|z| !cex.contains(z)) {
                    for z1 in zonelist.iter().filter(|z| !sex.contains(z)) {
                        self.set_policy_chain(z, z1, chainref, &policy, intrazone)?;
                    }
                }
            } else {
                for z in all.iter().filter(|z| !cex.contains(z)) {
                    self.set_policy_chain(z, &server, chainref, &policy, intrazone)?;
                }
            }
        } else if serverwild {
            for z in zonelist.iter().filter(|z| !sex.contains(z)) {
                self.set_policy_chain(&client, z, chainref, &policy, intrazone)?;
            }
        }
        Ok(())
    }

    // Perl: Rules.pm::ensure_rules_chain
    pub fn ensure_rules_chain(&mut self, source: &str, dest: &str) -> Result<ChainId> {
        let name = self.chains.rules_chain(source, dest);
        let c = match self.chains.find(Table::Filter, &name) {
            Some(c) => c,
            None => self.new_rules_chain(source, dest)?,
        };
        if !self.chains.get(c).referenced {
            self.finish_chain_sections(c)?;
        }
        Ok(c)
    }

    // Perl: Rules.pm::finish_chain_sections
    pub fn finish_chain_sections(&mut self, c: ChainId) -> Result<()> {
        let s = self.rules.section;
        if s & (NEW_SECTION | POLICYACTION_SECTION) != 0 {
            self.finish_chain_section(c, c, "ESTABLISHED,RELATED,INVALID,UNTRACKED")?;
        } else if s == UNTRACKED_SECTION {
            self.finish_chain_section(c, c, "ESTABLISHED,RELATED,INVALID")?;
        } else if s == INVALID_SECTION {
            self.finish_chain_section(c, c, "ESTABLISHED,RELATED")?;
        } else if s == RELATED_SECTION {
            self.finish_chain_section(c, c, "ESTABLISHED")?;
        }
        self.chains.get_mut(c).referenced = true;
        Ok(())
    }

    // Perl: Rules.pm::finish_chain_section
    pub fn finish_chain_section(&mut self, chainref: ChainId, chain1ref: ChainId, state: &str) -> Result<()> {
        let save_comment = std::mem::take(&mut self.chains.comment);
        let wild = self.chains.get(chainref).wild && !self.conf.flag("EXPAND_RULES");
        let mut st: IndexMap<String, bool> = IndexMap::new();
        for s in state.split(',') {
            st.insert(s.to_string(), true);
        }
        for s in ["ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"] {
            if self.chains.get(chain1ref).sections.get(s).copied().unwrap_or(false) {
                st.shift_remove(s);
            }
        }
        for k in st.keys() {
            self.chains.get_mut(chain1ref).sections.insert(k.clone(), true);
        }
        if !wild {
            for s in ["ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"] {
                if !st.contains_key(s) {
                    continue;
                }
                let e = self.rules.statetable.get(s).cloned().ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: statetable"))?;
                let twochains = self.chains.get(chainref).name.starts_with(e.char);
                if twochains || !e.level.is_empty() || e.target != "ACCEPT" {
                    let mut target = e.target.clone();
                    if !e.level.is_empty() {
                        let chain2ref = if twochains {
                            chainref
                        } else {
                            let (n, ln) = { let c = self.chains.get(chainref); (format!("{}{}", e.char, c.name), format!("{}{}", e.char, c.logname)) };
                            let c2 = self.chains.new_chain(Table::Filter, &n)?;
                            self.chains.get_mut(c2).logname = ln;
                            c2
                        };
                        let logname = self.chains.get(chain2ref).logname.clone();
                        self.chains.log_irule_limit(&e.level, chain2ref, &logname, &target.to_uppercase(), &[], &e.tag, false, vec![])?;
                        if self.actiontype(&target) & super::targets::AUDIT != 0 {
                            target = self.ensure_audit_chain(&target, None, None, Table::Filter)?;
                        }
                        if !target.is_empty() {
                            self.chains.add_ijump(chain2ref, Jump::G, target.as_str(), vec![])?;
                        }
                        if !twochains {
                            target = self.chains.get(chain2ref).name.clone();
                        }
                    }
                    if twochains {
                        if !target.is_empty() {
                            self.chains.add_ijump(chainref, Jump::G, target.as_str(), vec![])?;
                        }
                        st.shift_remove(s);
                        break;
                    }
                    if !target.is_empty() {
                        if self.actiontype(&target) & super::targets::AUDIT != 0 {
                            target = self.ensure_audit_chain(&target, None, None, Table::Filter)?;
                        }
                        if st.contains_key("ESTABLISHED") && s != "ESTABLISHED" {
                            let m = self.state_imatch("ESTABLISHED");
                            self.chains.add_ijump(chain1ref, Jump::J, "ACCEPT", m)?;
                            st.shift_remove("ESTABLISHED");
                        }
                        let m = self.state_imatch(s);
                        self.chains.add_ijump(chainref, Jump::J, target.as_str(), m)?;
                    }
                    st.shift_remove(s);
                }
            }
            if !st.is_empty() {
                let mut state: Vec<&str> = Vec::new();
                if !self.conf.flag("FASTACCEPT") {
                    for s in ["ESTABLISHED", "RELATED"] {
                        if st.contains_key(s) {
                            state.push(s);
                        }
                    }
                }
                if st.contains_key("UNTRACKED") && self.conf.globals.untracked_target == "ACCEPT" {
                    state.push("UNTRACKED");
                }
                if !state.is_empty() {
                    let m = self.state_imatch(&state.join(","));
                    self.chains.add_ijump(chain1ref, Jump::J, "ACCEPT", m)?;
                }
            }
        }
        if self.rules.sections.get("NEW").copied().unwrap_or(false) {
            let c1 = self.chains.get(chain1ref).clone();
            if c1.is_policy {
                if !c1.synparams.is_empty() {
                    let syn = self.chains.ensure_chain(Table::Filter, &format!("@{}", c1.synchain))?;
                    let ok = self.rules.section != POLICYACTION_SECTION || ["ACCEPT", "CONTINUE", "QUEUE", "NFQUEUE"].iter().any(|p| c1.policy.starts_with(p));
                    if ok {
                        self.chains.add_ijump(chain1ref, Jump::J, syn, vec![Match::p("tcp --syn")])?;
                    }
                }
            } else if let Some(pc) = self.chains.find(Table::Filter, &c1.policychain) {
                if !self.chains.get(pc).synparams.is_empty() {
                    let sc = self.chains.get(pc).synchain.clone();
                    let syn = self.chains.ensure_chain(Table::Filter, &format!("@{}", sc))?;
                    self.chains.add_ijump(chain1ref, Jump::J, syn, vec![Match::p("tcp --syn")])?;
                }
            }
            let n = self.chains.get(chain1ref).rules.len();
            self.chains.get_mut(chain1ref).newpos = n;
        }
        self.chains.comment = save_comment;
        Ok(())
    }

    /// Perl: Rules.pm::finish_section
    pub fn finish_section(&mut self, sections: &str) -> Result<()> {
        for s in sections.split(',') {
            self.rules.sections.insert(s.to_string(), true);
        }
        let all = self.zones.all_zones();
        for z in &all {
            for z1 in &all {
                let n1 = self.chains.rules_chain(z, z1);
                let Some(chain1ref) = self.chains.find(Table::Filter, &n1) else { continue };
                if !self.chains.get(chain1ref).referenced {
                    continue;
                }
                let chainref = match self.section_chain_name(z, z1) {
                    Some(n) => self.chains.find(Table::Filter, &n).unwrap_or(chain1ref),
                    None => chain1ref,
                };
                self.finish_chain_section(chainref, chain1ref, sections)?;
            }
        }
        Ok(())
    }

    /// `$section_functions{$section}->( $zone, $zone1 )`
    pub fn section_chain_name(&self, z: &str, z1: &str) -> Option<String> {
        match self.rules.section {
            ESTABLISHED_SECTION => Some(self.chains.established_chain(z, z1)),
            RELATED_SECTION => Some(self.chains.related_chain(z, z1)),
            INVALID_SECTION => Some(self.chains.invalid_chain(z, z1)),
            UNTRACKED_SECTION => Some(self.chains.untracked_chain(z, z1)),
            _ => None,
        }
    }

    // Perl: Rules.pm::add_policy_rules
    pub fn add_policy_rules(&mut self, chainref: ChainId, target: &str, loglevel: &str, pactions: &[String], dropmulticast: bool) -> Result<()> {
        if target == "NONE" {
            return Ok(());
        }
        let mut target = target.to_string();
        if dropmulticast && target != "CONTINUE" && target != "ACCEPT" {
            let d = if self.family == Family::Ipv4 { "224.0.0.0/4" } else { "ff00::/8" };
            self.chains.add_ijump(chainref, Jump::J, "RETURN", vec![Match::d(d)])?;
        }
        for paction in pactions {
            let action = paction.split(':').next().unwrap_or("").to_string();
            if self.rules.actions.get(&action).map(|a| a.kind) == Some(ActionKind::Action) {
                let def = self.rules.actions[&action].clone();
                let cname = self.chains.get(chainref).name.clone();
                let ch = self.use_policy_action(paction, &cname)?;
                let mut m = Vec::new();
                if !def.proto.is_empty() {
                    m.push(Match::p(def.proto.clone()));
                    if !def.dport.is_empty() {
                        m.push(Match::new("dport", def.dport.clone()));
                    }
                }
                self.chains.add_ijump(chainref, Jump::J, ch, m)?;
            } else {
                let (act, param) = get_target_param(&action);
                let level = paction.split_once(':').map(|x| x.1.to_string()).unwrap_or_default();
                self.process_inline(&act, chainref, Vec::new(), Vec::new(), &level, &param.unwrap_or_default(), Cols::dashes())?;
            }
        }
        if !loglevel.is_empty() {
            self.chains.log_irule(loglevel, chainref, &target, Vec::new())?;
        }
        if target == "BLACKLIST" {
            let g = &self.conf.globals;
            let t = if g.dbl_timeout != 0 { format!("SET --add-set {} src --exist --timeout {}", g.dbl_ipset_name, g.dbl_timeout) } else { format!("SET --add-set {} src --exist", g.dbl_ipset_name) };
            self.chains.add_ijump(chainref, Jump::J, t.as_str(), Vec::new())?;
            target = "DROP".into();
        } else if self.chains.get(chainref).audit {
            self.chains.add_ijump(chainref, Jump::J, format!("AUDIT --type {}", target.to_lowercase()).as_str(), Vec::new())?;
        }
        if target != "CONTINUE" {
            if target == "REJECT" {
                target = "reject".into();
            }
            self.chains.add_ijump(chainref, Jump::G, target.as_str(), Vec::new())?;
        }
        Ok(())
    }

    // Perl: Rules.pm::complete_policy_chain
    fn complete_policy_chain(&mut self, chainref: ChainId) -> Result<()> {
        let pname = self.chains.get(chainref).policychain.clone();
        let policyref = self.chains.find(Table::Filter, &pname).ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: policy chain"))?;
        let (synparams, defaults, policy, loglevel) = {
            let p = self.chains.get(policyref);
            (p.synparams.clone(), p.pactions.clone(), p.policy.clone(), p.loglevel.clone())
        };
        let multicast = self.conf.flag("MULTICAST");
        if chainref == policyref {
            self.add_policy_rules(chainref, &policy, &loglevel, &defaults, multicast)?;
        } else if policy == "ACCEPT" || policy == "QUEUE" || policy.starts_with("NFQUEUE") {
            if !synparams.is_empty() {
                self.add_policy_rules(chainref, &policy, &loglevel, &defaults, multicast)?;
            } else {
                self.chains.add_ijump(chainref, Jump::G, policyref, vec![])?;
            }
        } else if policy == "CONTINUE" {
            self.add_policy_rules(chainref, &policy, &loglevel, &defaults, multicast)?;
        } else {
            self.chains.add_ijump(chainref, Jump::G, policyref, vec![])?;
        }
        Ok(())
    }

    // Perl: Rules.pm::complete_policy_chains
    pub fn complete_policy_chains(&mut self) -> Result<()> {
        self.diag.progress2("Applying Policies...");
        let optimize = self.conf.num("OPTIMIZE");
        for c in self.rules.policy_chains.clone() {
            let (policy, loglevel, provisional, defaults, wild, referenced, synparams) = {
                let ch = self.chains.get(c);
                (ch.policy.clone(), ch.loglevel.clone(), ch.provisional, ch.pactions.clone(), ch.wild, ch.referenced, ch.synparams.clone())
            };
            if policy == "NONE" {
                continue;
            }
            if !(referenced || provisional || policy == "CONTINUE") {
                if optimize & 2 != 0 {
                    if !defaults.is_empty() || !loglevel.is_empty() || !synparams.is_empty() || self.conf.flag("MULTICAST") || !(policy == "ACCEPT" || self.conf.flag("FASTACCEPT")) {
                        self.finish_chain_sections(c)?;
                    }
                } else {
                    self.finish_chain_sections(c)?;
                }
            }
            if wild {
                let m = self.conf.flag("MULTICAST");
                self.add_policy_rules(c, &policy, &loglevel, &defaults, m)?;
            }
        }
        let all = self.zones.all_zones();
        for z in &all {
            for z1 in &all {
                let n = self.chains.rules_chain(z, z1);
                if let Some(c) = self.chains.find(Table::Filter, &n) {
                    if self.chains.get(c).referenced {
                        self.complete_policy_chain(c)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Delete redundant ACCEPT rules from policy chains with an ACCEPT policy.
    // Perl: Rules.pm::optimize_policy_chains
    pub fn optimize_policy_chains(&mut self) {
        for c in self.rules.policy_chains.clone() {
            if self.chains.get(c).policy == "ACCEPT" {
                self.chains.optimize_chain(c);
            }
        }
        // Often, fw->all has an ACCEPT policy. This code allows optimization in that case.
        if let Some(out) = self.chains.find(Table::Filter, "OUTPUT") {
            if self.chains.get(out).rules.last().map(|r| r.target == "ACCEPT").unwrap_or(false) {
                self.chains.optimize_chain(out);
            }
        }
    }

    // Perl: Rules.pm::complete_standard_chain
    pub fn complete_standard_chain(&mut self, std: ChainId, zone: &str, zone2: &str, default: &str) -> Result<()> {
        let n = self.chains.rules_chain(zone, zone2);
        let rc = self.chains.find(Table::Filter, &n).or_else(|| {
            let a = self.chains.rules_chain("all", "all");
            self.chains.find(Table::Filter, &a)
        });
        let mut policy = default.to_string();
        let mut loglevel = "6".to_string();
        let mut pa: Vec<String> = self.rules.policy_actions.get(&policy).cloned().unwrap_or_default();
        if let Some(rc) = rc {
            let pn = self.chains.get(rc).policychain.clone();
            if let Some(pc) = self.chains.find(Table::Filter, &pn) {
                let p = self.chains.get(pc);
                policy = p.policy.clone();
                loglevel = p.loglevel.clone();
                pa = p.pactions.clone();
                let o = p.origin.clone();
                self.chains.get_mut(std).origin = o;
            }
        }
        self.add_policy_rules(std, &policy, &loglevel, &pa, false)
    }
}
