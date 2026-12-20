// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The policy file (Perl: Rules.pm::process_policies and friends).

use crate::config::conf::Opt;
use crate::config::capabilities::Cap;
use crate::config::values::Optimize;
use super::*;
use super::actions::Invocation;
use crate::chains::logging::LogRule;
use crate::chains::{ChainId, ChainKind, Jump, Match, PolicyChain, RulesChain, Synflood, Table};
use crate::config::columns::{split_line, split_list, split_list3, SplitOpts};
use crate::ruleset::RuleBuilder;
use crate::diag::ErrorKind;
use crate::zones::ZoneType;
use indexmap::IndexSet;

const POLICIES: [&str; 8] = ["ACCEPT", "REJECT", "DROP", "CONTINUE", "BLACKLIST", "QUEUE", "NFQUEUE", "NONE"];

/// A line of the policy file. A column is `None` when omitted or `-`.
struct PolicyLine {
    source: Option<String>,
    dest: Option<String>,
    policy: Option<String>,
    loglevel: Option<String>,
    limit: Option<String>,
    connlimit: Option<String>,
}

impl PolicyLine {
    const COLUMNS: [&'static str; 6] = ["source", "dest", "policy", "loglevel", "limit", "connlimit"];

    fn parse(text: &str) -> Result<PolicyLine> {
        let [source, dest, policy, loglevel, limit, connlimit] = split_line(text, "policy file", &Self::COLUMNS, &SplitOpts::default())?.take();
        Ok(PolicyLine { source, dest, policy, loglevel, limit, connlimit })
    }
}

/// The columns of a policy after SOURCE and DEST (Perl: the arguments of
/// Rules.pm::process_a_policy1). LOGLEVEL, RATE and CONNLIMIT are `None`
/// when not given or empty.
#[derive(Clone, Copy)]
struct PolicyCols<'a> {
    policy: &'a str,
    loglevel: Option<&'a str>,
    synparams: Option<&'a str>,
    connlimit: Option<&'a str>,
}

impl RuleBuilder<'_> {
    // Perl: Rules.pm::new_rules_chain
    pub fn new_rules_chain(&mut self, source: &str, dest: &str) -> Result<ChainId> {
        let name = self.chains.rules_chain(source, dest);
        let log = self.chains.rules_log(source, dest);
        let mut sections = IndexSet::new();
        if self.cx.cfg.conf.fastaccept {
            sections.insert("ESTABLISHED".to_string());
            if self.cx.cfg.conf.globals.related_target == "ACCEPT" && self.cx.cfg.conf.related_log_level.is_empty() {
                sections.insert("RELATED".to_string());
            }
        }
        let c = self.chains.new_chain_of_kind(Table::Filter, &name, ChainKind::Rules(Box::new(RulesChain { sections, ..RulesChain::default() })))?;
        self.chains.get_mut(c).logname = log;
        Ok(c)
    }

    // Perl: Rules.pm::convert_to_policy_chain
    // (only called for a chain that is not yet a policy chain, so the
    // policy data starts empty, as Perl's unset keys)
    fn convert_to_policy_chain(&mut self, c: ChainId, source: &str, dest: &str, policy: &str, provisional: bool, audit: bool) -> Result<()> {
        let r = self.chains.rules_mut(c)?;
        r.policy = policy.to_string();
        r.policychain = Some(c);
        r.policy_chain = Some(PolicyChain { provisional, wild: source == "all" || dest == "all", audit, ..PolicyChain::default() });
        Ok(())
    }

    /// The policy data of a policy chain.
    fn policy_mut(&mut self, c: ChainId) -> Result<&mut PolicyChain> {
        if self.chains.get(c).as_policy().is_none() {
            return Err(self.err(ErrorKind::Syntax, format!("internal error: chain {} is not a policy chain", self.chains.get(c).name)));
        }
        // invariant: checked above (a policy chain is a rules chain)
        Ok(self.chains.rules_mut(c)?.policy_chain.as_mut().expect("policy chain"))
    }

    // Perl: Rules.pm::new_policy_chain
    fn new_policy_chain(&mut self, source: &str, dest: &str, policy: &str, provisional: bool, audit: bool) -> Result<ChainId> {
        let c = self.new_rules_chain(source, dest)?;
        self.convert_to_policy_chain(c, source, dest, policy, provisional, audit)?;
        Ok(c)
    }

    // Perl: Rules.pm::set_policy_chain
    fn set_policy_chain(&mut self, source: &str, dest: &str, pol: ChainId, policy: &str, intrazone: bool) -> Result<()> {
        let chain = self.chains.rules_chain(source, dest);
        let c = match self.chains.find(Table::Filter, &chain) {
            Some(c) => c,
            None => self.new_rules_chain(source, dest)?,
        };
        let r = self.chains.rules_mut(c)?;
        if intrazone && source == dest {
            if let Some(p) = r.policy_chain.as_mut().filter(|p| p.provisional) {
                p.provisional = false;
                r.policychain = None;
            }
        }
        if r.policychain.is_none() {
            // `pol` may be a rules chain that is not a policy chain (the
            // NONE policies of local zones): its policy data is then empty
            let p = self.chains.get(pol);
            let origin = p.origin.clone();
            let def = p.as_policy().cloned().unwrap_or_default();
            let expand = self.cx.cfg.conf.expand_policies;
            let r = self.chains.rules_mut(c)?;
            if expand {
                r.policychain = Some(c);
                let pc = r.policy_chain.get_or_insert_with(PolicyChain::default);
                pc.loglevel = def.loglevel;
                pc.audit = def.audit;
                if def.synflood.is_some() {
                    pc.synflood = def.synflood;
                }
                pc.pactions = def.pactions;
            } else {
                r.policychain = Some(pol);
            }
            r.policy = policy.to_string();
            if expand {
                self.rules.policy_chains.push(c);
            }
            self.chains.get_mut(c).origin = origin;
        }
        Ok(())
    }

    // Perl: Rules.pm::add_or_modify_policy_chain
    fn add_or_modify_policy_chain(&mut self, zone: &str, zone1: &str) -> Result<()> {
        let chain = self.chains.rules_chain(zone, zone1);
        match self.chains.find(Table::Filter, &chain) {
            Some(c) => {
                if self.chains.get(c).as_policy().is_none() {
                    self.convert_to_policy_chain(c, zone, zone1, "CONTINUE", true, false)?;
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
                self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, l, None)?;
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
            for one in split_list3(&pa, "Policy Action")? {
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
        let c = &self.cx.cfg.conf;
        let map = [
            (Opt::DropDefault, c.drop_default.clone(), "DROP"),
            (Opt::RejectDefault, c.reject_default.clone(), "REJECT"),
            (Opt::BlacklistDefault, c.blacklist_default.clone(), "BLACKLIST"),
            (Opt::AcceptDefault, c.accept_default.clone(), "ACCEPT"),
            (Opt::QueueDefault, c.queue_default.clone(), "QUEUE"),
            (Opt::NfqueueDefault, c.nfqueue_default.clone(), "NFQUEUE"),
        ];
        let expand = self.cx.cfg.conf.expand_policies;
        let mut zonelist = self.cx.zones.all_zones();
        if !expand {
            zonelist.push("all".to_string());
        }
        self.rules.zonelist = zonelist;
        for (opt, a, pol) in map {
            let v = if a == "none" { Vec::new() } else { self.process_policy_actions(opt.name(), Some(&a))? };
            self.rules.policy_actions.insert(pol.to_string(), v);
        }
        for zone in self.cx.zones.all_zones() {
            let c = self.new_policy_chain(&zone, &zone, "ACCEPT", true, false)?;
            self.rules.policy_chains.push(c);
            if self.cx.zones.zone_type(&zone) == Some(ZoneType::Bport) {
                let fw = self.cx.zones.firewall_zone().to_string();
                let c = self.new_policy_chain(&fw, &zone, "NONE", true, false)?;
                self.rules.policy_chains.push(c);
            }
            let (parents_nonempty, ztype) = {
                let z = self.cx.zones.find_zone(&zone).ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
                (!z.parents.is_empty(), z.ztype)
            };
            if matches!(ztype, ZoneType::Local | ZoneType::Loopback) {
                for z1 in self.cx.zones.off_firewall_zones() {
                    if z1 == zone || (ztype == ZoneType::Loopback && self.cx.zones.zone_type(&z1) == Some(ZoneType::Loopback)) {
                        continue;
                    }
                    let a = self.ensure_rules_chain(&zone, &z1)?;
                    self.set_policy_chain(&zone, &z1, a, "NONE", false)?;
                    let b = self.ensure_rules_chain(&z1, &zone)?;
                    self.set_policy_chain(&z1, &zone, b, "NONE", false)?;
                }
            }
            if self.cx.cfg.conf.implicit_continue && (parents_nonempty || ztype == ZoneType::Vserver) {
                for z1 in self.cx.zones.all_zones() {
                    if zone != z1 {
                        self.add_or_modify_policy_chain(&zone, &z1)?;
                        self.add_or_modify_policy_chain(&z1, &zone)?;
                    }
                }
            }
        }
        if self.open_file("policy", 1, false, false, 1)? {
            self.cx.diag.progress2("Processing policy...");
            while let Some(l) = self.read_line()? {
                let line = PolicyLine::parse(&l.text)?;
                self.process_a_policy(line)?;
            }
        } else {
            return Err(self.err(ErrorKind::File, "The 'policy' file does not exist or has zero size"));
        }
        self.cx.location = None;
        for z in self.cx.zones.all_zones() {
            for z1 in self.cx.zones.all_zones() {
                let n = self.chains.rules_chain(&z, &z1);
                if self.chains.find(Table::Filter, &n).is_none_or(|c| self.chains.get(c).policy().is_none_or(str::is_empty)) {
                    return Err(self.err(ErrorKind::Missing, format!("No policy defined from zone {} to zone {}", z, z1)));
                }
            }
        }
        Ok(())
    }

    // Perl: Rules.pm::process_a_policy
    fn process_a_policy(&mut self, line: PolicyLine) -> Result<()> {
        let Some(mut clients) = line.source else {
            return Err(self.err(ErrorKind::Missing, "SOURCE must be specified"));
        };
        let Some(mut servers) = line.dest else {
            return Err(self.err(ErrorKind::Missing, "DEST must be specified"));
        };
        let Some(policy) = line.policy else {
            return Err(self.err(ErrorKind::Missing, "POLICY must be specified"));
        };
        let nonempty = |s: &Option<String>| s.as_deref().filter(|s| !s.is_empty()).map(str::to_string);
        let (loglevel, synparams, connlimit) = (nonempty(&line.loglevel), nonempty(&line.limit), nonempty(&line.connlimit));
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
        let cols = PolicyCols { policy: &policy, loglevel: loglevel.as_deref(), synparams: synparams.as_deref(), connlimit: connlimit.as_deref() };
        if clientlist || serverlist {
            for client in split_list(&clients, "zone")? {
                for server in split_list(&servers, "zone")? {
                    if intrazone || client != server {
                        self.process_a_policy1(&client, &server, &cols, intrazone)?;
                    }
                }
            }
            Ok(())
        } else {
            self.process_a_policy1(&clients, &servers, &cols, intrazone)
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
                for e in split_list(orig_ex, "zone")? {
                    if self.cx.zones.find_zone(&e).is_none() {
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
    fn process_a_policy1(&mut self, client: &str, server: &str, p: &PolicyCols, intrazone: bool) -> Result<()> {
        let PolicyCols { policy: originalpolicy, loglevel, synparams, connlimit } = *p;
        let (clientwild, ci, cex) = self.policy_wild(client)?;
        let (serverwild, si, sex) = self.policy_wild(server)?;
        let intrazone = intrazone || ci || si;
        let client = if clientwild { "all".to_string() } else { client.to_string() };
        let server = if serverwild { "all".to_string() } else { server.to_string() };
        if !clientwild && self.cx.zones.find_zone(&client).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Undefined zone ({})", client)));
        }
        if !serverwild && self.cx.zones.find_zone(&server).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Undefined zone ({})", server)));
        }
        let (originalpolicy, audit) = match originalpolicy.strip_suffix(":audit") {
            Some(p) => (p, true),
            None => (originalpolicy, false),
        };
        if audit {
            self.require_capability(Cap::AuditTarget, ":audit", true)?;
        }
        let nfq = static_re!(r"^NFQUEUE\((.*?)\)(?::?(.*))");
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
        if policy == "BLACKLIST" && !self.cx.cfg.conf.globals.dbl.contains(crate::config::conf::DblFlags::IPSET) {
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
            if self.cx.zones.zone_type(&client) == Some(ZoneType::Firewall) || self.cx.zones.zone_type(&server) == Some(ZoneType::Firewall) {
                return Err(self.err(ErrorKind::InvalidValue, "NONE policy not allowed to/from firewall zone"));
            }
        }
        if !clientwild && !serverwild && self.cx.zones.zone_type(&server) == Some(ZoneType::Bport) {
            let sb = self.cx.zones.find_zone(&server).map(|z| z.bridge.clone()).unwrap_or_default();
            let cb = self.cx.zones.find_zone(&client).map(|z| z.bridge.clone()).unwrap_or_default();
            let single = self.cx.zones.zone_interfaces(&client);
            let single = if single.len() == 1 { single[0].clone() } else { String::new() };
            if cb != sb && single != sb {
                return Err(self.err(ErrorKind::InvalidValue, "Invalid policy - DEST zone is a Bridge Port zone but the SOURCE zone is not associated with the same bridge"));
            }
        }
        let chain = self.chains.rules_chain(&client, &server);
        let wild = clientwild || serverwild;
        let chainref = self.policy_chain_for(&client, &server, originalpolicy, &policy, wild, audit)?;
        if let Some(loglevel) = loglevel {
            let lv = self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, loglevel, None)?;
            self.policy_mut(chainref)?.loglevel = lv;
        }
        if synparams.is_some() || connlimit.is_some() {
            if let Some(c) = connlimit.filter(|c| c.starts_with('!')) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid CONNLIMIT ({})", c)));
            }
            let mut value = Vec::new();
            if let Some(synparams) = synparams {
                value = self.do_ratelimit(Some(synparams), "ACCEPT")?;
            }
            if let Some(connlimit) = connlimit {
                value.extend(self.do_connlimit(Some(connlimit))?);
            }
            let log = format!("@{}", self.chains.get(chainref).logname);
            // an empty value is no protection, as Perl's empty {synparams}
            self.policy_mut(chainref)?.synflood = (!value.is_empty()).then(|| Synflood { params: value, chain: chain.clone(), log });
        }
        self.policy_mut(chainref)?.pactions = pactionref;
        self.chains.get_mut(chainref).origin = self.cx.location.as_ref().map(|l| format!("{}:{}", l.file, l.line)).unwrap_or_default();
        let zonelist = self.rules.zonelist.clone();
        let all = self.cx.zones.all_zones();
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

    /// The policy chain of `client` to `server`: a provisional policy chain
    /// takes the policy, a rules chain becomes a policy chain, or a new
    /// chain is made. An earlier policy for the pair is an error.
    fn policy_chain_for(&mut self, client: &str, server: &str, originalpolicy: &str, policy: &str, wild: bool, audit: bool) -> Result<ChainId> {
        let chain = self.chains.rules_chain(client, server);
        let expand = self.cx.cfg.conf.expand_policies;
        let chainref = match self.chains.find(Table::Filter, &chain) {
            Some(c) => {
                if let Some(provisional) = self.chains.get(c).as_policy().map(|p| p.provisional) {
                    if provisional {
                        let r = self.chains.rules_mut(c)?;
                        r.policy = policy.to_string();
                        if let Some(p) = r.policy_chain.as_mut() {
                            p.provisional = false;
                        }
                    } else {
                        return Err(self.err(ErrorKind::Duplicate, format!("Policy \"{} {} {}\" duplicates earlier policy \"{} {} {}\"", client, server, originalpolicy, client, server, self.chains.get(c).policy().unwrap_or(""))));
                    }
                } else if !self.chains.get(c).policy().is_none_or(str::is_empty) {
                    return Err(self.err(ErrorKind::Duplicate, format!("Policy \"{} {} {}\" duplicates earlier policy", client, server, originalpolicy)));
                } else {
                    self.convert_to_policy_chain(c, client, server, policy, false, audit)?;
                    if !(expand && wild) {
                        self.rules.policy_chains.push(c);
                    }
                }
                c
            }
            None => {
                let c = self.new_policy_chain(client, server, policy, false, audit)?;
                if !(expand && wild) {
                    self.rules.policy_chains.push(c);
                }
                c
            }
        };
        Ok(chainref)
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
        match self.rules.section {
            Some(Section::New | Section::PolicyAction) => self.finish_chain_section(c, c, "ESTABLISHED,RELATED,INVALID,UNTRACKED")?,
            Some(Section::Untracked) => self.finish_chain_section(c, c, "ESTABLISHED,RELATED,INVALID")?,
            Some(Section::Invalid) => self.finish_chain_section(c, c, "ESTABLISHED,RELATED")?,
            Some(Section::Related) => self.finish_chain_section(c, c, "ESTABLISHED")?,
            _ => {}
        }
        self.chains.get_mut(c).referenced = true;
        Ok(())
    }

    // Perl: Rules.pm::finish_chain_section
    pub fn finish_chain_section(&mut self, chainref: ChainId, chain1ref: ChainId, state: &str) -> Result<()> {
        let save_comment = std::mem::take(&mut self.chains.comment);
        // Shorewall 5.2.9 also tests $config{EXPAND_RULES}, which is not an
        // option and so is never set
        let wild = self.chains.get(chainref).as_policy().is_some_and(|p| p.wild);
        let mut st: IndexSet<String> = IndexSet::new();
        for s in state.split(',') {
            st.insert(s.to_string());
        }
        let sections = &mut self.chains.rules_mut(chain1ref)?.sections;
        for s in ["ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"] {
            if sections.contains(s) {
                st.shift_remove(s);
            }
        }
        for k in &st {
            sections.insert(k.clone());
        }
        if !wild {
            for s in ["ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"] {
                if !st.contains(s) {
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
                        self.chains.log_irule_limit(&mut self.cx.here(), chain2ref, &LogRule::new(&e.level, &logname, &target.to_uppercase(), &e.tag), vec![])?;
                        if self.actiontype(&target).contains(TargetType::AUDIT) {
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
                        if self.actiontype(&target).contains(TargetType::AUDIT) {
                            target = self.ensure_audit_chain(&target, None, None, Table::Filter)?;
                        }
                        if st.contains("ESTABLISHED") && s != "ESTABLISHED" {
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
                if !self.cx.cfg.conf.fastaccept {
                    for s in ["ESTABLISHED", "RELATED"] {
                        if st.contains(s) {
                            state.push(s);
                        }
                    }
                }
                if st.contains("UNTRACKED") && self.cx.cfg.conf.globals.untracked_target == "ACCEPT" {
                    state.push("UNTRACKED");
                }
                if !state.is_empty() {
                    let m = self.state_imatch(&state.join(","));
                    self.chains.add_ijump(chain1ref, Jump::J, "ACCEPT", m)?;
                }
            }
        }
        if self.rules.sections.contains(&Section::New) {
            let c1 = self.chains.get(chain1ref);
            if c1.as_policy().is_some() {
                if let Some(sc) = c1.synflood().map(|s| s.chain.clone()) {
                    let ok = self.rules.section != Some(Section::PolicyAction) || ["ACCEPT", "CONTINUE", "QUEUE", "NFQUEUE"].iter().any(|p| c1.policy().unwrap_or("").starts_with(p));
                    let syn = self.chains.ensure_chain(Table::Filter, &format!("@{}", sc))?;
                    if ok {
                        self.chains.add_ijump(chain1ref, Jump::J, syn, vec![Match::p("tcp --syn")])?;
                    }
                }
            } else if let Some(pc) = c1.policychain() {
                if let Some(sc) = self.chains.get(pc).synflood().map(|s| s.chain.clone()) {
                    let syn = self.chains.ensure_chain(Table::Filter, &format!("@{}", sc))?;
                    self.chains.add_ijump(chain1ref, Jump::J, syn, vec![Match::p("tcp --syn")])?;
                }
            }
            let n = self.chains.get(chain1ref).rules.len();
            self.chains.rules_mut(chain1ref)?.newpos = n;
        }
        self.chains.comment = save_comment;
        Ok(())
    }

    /// Perl: Rules.pm::finish_section
    pub fn finish_section(&mut self, sections: &str) -> Result<()> {
        self.rules.sections.extend(sections.split(',').filter_map(Section::from_name));
        let all = self.cx.zones.all_zones();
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
            Some(Section::Established) => Some(self.chains.established_chain(z, z1)),
            Some(Section::Related) => Some(self.chains.related_chain(z, z1)),
            Some(Section::Invalid) => Some(self.chains.invalid_chain(z, z1)),
            Some(Section::Untracked) => Some(self.chains.untracked_chain(z, z1)),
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
            let d = if self.cx.family == Family::Ipv4 { "224.0.0.0/4" } else { "ff00::/8" };
            self.chains.add_ijump(chainref, Jump::J, "RETURN", vec![Match::d(d)])?;
        }
        for paction in pactions {
            let action = paction.split(':').next().unwrap_or("").to_string();
            if self.rules.actions.get(&action).map(|a| a.kind) == Some(ActionKind::Action) {
                let def = self.rules.actions[&action].clone();
                let cname = self.chains.get(chainref).name.clone();
                let ch = self.use_policy_action(paction, &cname)?;
                let mut m = Vec::new();
                if let Some(proto) = def.proto {
                    m.push(Match::p(proto.to_string()));
                    if let Some(dport) = &def.dport {
                        m.push(Match::dport(dport.clone()));
                    }
                }
                self.chains.add_ijump(chainref, Jump::J, ch, m)?;
            } else {
                let (act, param) = get_target_param(&action);
                let level = paction.split_once(':').map(|x| x.1.to_string()).unwrap_or_default();
                self.process_inline(&act, chainref, &level, Invocation { matches: Vec::new(), matches1: Vec::new(), param: &param.unwrap_or_default(), c: Cols::default() })?;
            }
        }
        if !loglevel.is_empty() {
            self.chains.log_irule(&mut self.cx.here(), loglevel, chainref, &target, Vec::new())?;
        }
        if target == "BLACKLIST" {
            let g = &self.cx.cfg.conf.globals;
            let t = if g.dbl_timeout != 0 { format!("SET --add-set {} src --exist --timeout {}", g.dbl_ipset_name, g.dbl_timeout) } else { format!("SET --add-set {} src --exist", g.dbl_ipset_name) };
            self.chains.add_ijump(chainref, Jump::J, t.as_str(), Vec::new())?;
            target = "DROP".into();
        } else if self.chains.get(chainref).as_policy().is_some_and(|p| p.audit) {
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
        let policyref = self.chains.get(chainref).policychain().ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: policy chain"))?;
        // `policyref` is a rules chain; when it is not a policy chain (the
        // NONE policies of local zones) its policy data is empty
        let (synflood, defaults, policy, loglevel) = {
            let p = self.chains.get(policyref);
            let def = p.as_policy().cloned().unwrap_or_default();
            (def.synflood.is_some(), def.pactions, p.policy().unwrap_or("").to_string(), def.loglevel)
        };
        let multicast = self.cx.cfg.conf.multicast;
        if chainref == policyref {
            self.add_policy_rules(chainref, &policy, &loglevel, &defaults, multicast)?;
        } else if policy == "ACCEPT" || policy == "QUEUE" || policy.starts_with("NFQUEUE") {
            if synflood {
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
        self.cx.diag.progress2("Applying Policies...");
        let optimize = self.cx.cfg.conf.optimize;
        for c in self.rules.policy_chains.clone() {
            // (the chains in `policy_chains` are policy chains)
            let (policy, loglevel, provisional, defaults, wild, referenced, synflood) = {
                let ch = self.chains.get(c);
                let def = ch.as_policy().cloned().unwrap_or_default();
                (ch.policy().unwrap_or("").to_string(), def.loglevel, def.provisional, def.pactions, def.wild, ch.referenced, def.synflood.is_some())
            };
            if policy == "NONE" {
                continue;
            }
            if !(referenced || provisional || policy == "CONTINUE") {
                if optimize.contains(Optimize::POLICY) {
                    if !defaults.is_empty() || !loglevel.is_empty() || synflood || self.cx.cfg.conf.multicast || !(policy == "ACCEPT" || self.cx.cfg.conf.fastaccept) {
                        self.finish_chain_sections(c)?;
                    }
                } else {
                    self.finish_chain_sections(c)?;
                }
            }
            if wild {
                let m = self.cx.cfg.conf.multicast;
                self.add_policy_rules(c, &policy, &loglevel, &defaults, m)?;
            }
        }
        let all = self.cx.zones.all_zones();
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
            if self.chains.get(c).policy() == Some("ACCEPT") {
                self.chains.optimize_chain(c);
            }
        }
        // Often, fw->all has an ACCEPT policy. This code allows optimization in that case.
        if let Some(out) = self.chains.find(Table::Filter, "OUTPUT") {
            if self.chains.get(out).rules.last().map(|r| r.target.name() == "ACCEPT").unwrap_or(false) {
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
            if let Some(pc) = self.chains.get(rc).policychain() {
                let p = self.chains.get(pc);
                policy = p.policy().unwrap_or("").to_string();
                loglevel = p.as_policy().map(|d| d.loglevel.clone()).unwrap_or_default();
                pa = p.as_policy().map(|d| d.pactions.clone()).unwrap_or_default();
                let o = p.origin.clone();
                self.chains.get_mut(std).origin = o;
            }
        }
        self.add_policy_rules(std, &policy, &loglevel, &pa, false)
    }
}
