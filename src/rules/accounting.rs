// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The accounting file (Perl: Accounting.pm).

use crate::config::values::TableOption;
use crate::config::capabilities::Cap;
use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{AccountingChain, ChainId, ChainKind, Jump, MangleChains, MatchSeq, OptFlags, Restriction, Table};
use crate::config::columns::{split_line, SplitOpts};
use crate::config::reader::{Item, BUILTIN_ONLY_IN_ACTIONS};
use crate::ruleset::RuleBuilder;
use crate::config::columns::{given, split_column_list};
use crate::diag::ErrorKind;
use indexmap::{IndexMap, IndexSet};

/// A section of the accounting file (Perl: Accounting.pm's `LEGACY` ...
/// `POSTROUTING`), in the order the sections must appear. `Legacy` is a
/// file whose rules come without a SECTION.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AcctSection {
    Legacy,
    Prerouting,
    Input,
    Output,
    Forward,
    Postrouting,
}

/// Accounting state (Perl: Accounting.pm globals).
struct Acct {
    /// The current section; `None` before the first section or rule.
    asection: Option<AcctSection>,
    defaultchain: String,
    ipsecdir: String,
    defaultrestriction: Restriction,
    sectionname: String,
    tables: IndexMap<String, String>,
    jumps: IndexMap<String, IndexSet<String>>,
}

/// A line of the accounting file. A column is `None` when omitted or `-`.
struct AcctLine {
    action: Option<String>,
    chain: Option<String>,
    source: Option<String>,
    dest: Option<String>,
    proto: Option<String>,
    ports: Option<String>,
    sports: Option<String>,
    user: Option<String>,
    mark: Option<String>,
    ipsec: Option<String>,
    headers: Option<String>,
}

impl AcctLine {
    const COLUMNS: [&'static str; 11] = ["action", "chain", "source", "dest", "proto", "dport", "sport", "user", "mark", "ipsec", "headers"];

    /// The line and the text after `;;`.
    fn parse(text: &str, nft: bool) -> Result<(AcctLine, String)> {
        let mut sp = split_line(text, "Accounting File", &Self::COLUMNS, &SplitOpts { inline: true, nft, ..Default::default() })?;
        let [action, chain, source, dest, proto, ports, sports, user, mark, ipsec, headers] = sp.take();
        Ok((AcctLine { action, chain, source, dest, proto, ports, sports, user, mark, ipsec, headers }, sp.inline_matches))
    }
}

/// The columns of one accounting rule, for one protocol (Perl: the
/// arguments of Accounting.pm::process_accounting_rule1). A column is
/// `None` when not given.
struct AcctRule<'a> {
    action: &'a str,
    chain: Option<&'a str>,
    source: Option<&'a str>,
    dest: Option<&'a str>,
    proto: Option<&'a str>,
    ports: Option<&'a str>,
    sports: Option<&'a str>,
    user: Option<&'a str>,
    mark: Option<&'a str>,
    ipsec: Option<&'a str>,
    headers: Option<&'a str>,
}

/// What the ACTION of an accounting rule decodes to.
#[derive(Default)]
struct AcctTarget {
    target: String,
    disposition: String,
    /// The accounting chain the rule jumps to.
    jumpchain: Option<ChainId>,
    /// `chain:COUNT`: the rule is also added to the chain jumped to.
    rule2: bool,
    /// `chain:JUMP`.
    jump: bool,
}

/// Perl: Config.pm `%config_files`
const CONFIG_FILES: &[&str] = &[
    "actions", "blacklist", "clear", "conntrack", "ecn", "findgw", "hosts", "init", "initdone", "interfaces", "isusable", "maclist", "mangle", "masq", "nat", "netmap", "params", "policy", "providers", "proxyarp", "restored", "rawnat", "route_rules", "routes",
    "routestopped", "rtrules", "rules", "scfilter", "secmarks", "snat", "start", "started", "stop", "stopped", "stoppedrules", "tcclasses", "tcclear", "tcdevices", "tcfilters", "tcinterfaces", "tcpri", "tcrules", "tos", "tunnels", "zones",
];

fn reserved_chain_name(c: &str) -> bool {
    matches!(c, "accountfwd" | "accountin" | "accounting" | "accountout" | "accountpre" | "accountpost" | "accipsecin" | "accipsecout")
}

fn ipsec_chain_name(c: &str) -> String {
    match c {
        "accipsecin" => "in".into(),
        "accipsecout" => "out".into(),
        _ => String::new(),
    }
}

impl RuleBuilder<'_> {
    fn acct_table(&self) -> Table {
        if self.cx.cfg.conf.accounting_table == TableOption::Mangle {
            Table::Mangle
        } else {
            Table::Filter
        }
    }

    /// The data of a chain that `ensure_accounting_chain` returned or that
    /// was checked to be an accounting chain.
    fn acct(&self, c: ChainId) -> &AccountingChain {
        let ch = self.chains.get(c);
        match &ch.kind {
            ChainKind::Accounting(a) => a,
            // invariant: callers pass a chain made or checked by
            // ensure_accounting_chain or the "is not an accounting chain" check
            _ => unreachable!("chain {} is not an accounting chain", ch.name),
        }
    }

    fn acct_mut(&mut self, c: ChainId) -> &mut AccountingChain {
        let ch = self.chains.get_mut(c);
        match &mut ch.kind {
            ChainKind::Accounting(a) => a,
            // invariant: as in acct
            _ => unreachable!("chain {} is not an accounting chain", ch.name),
        }
    }

    // Perl: Chains.pm::ensure_accounting_chain
    fn ensure_accounting_chain(&mut self, chain: &str, ipsec: &str, restriction: Restriction) -> Result<ChainId> {
        let table = self.acct_table();
        if let Some(c) = self.chains.find(table, chain) {
            if self.chains.get(c).as_accounting().is_none() {
                return Err(self.err(ErrorKind::InvalidValue, format!("Non-accounting chain ({}) used in an accounting rule", chain)));
            }
            self.chains.get_mut(c).restriction |= restriction;
            return Ok(c);
        }
        if chain.len() > 29 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Chain name ({}) too long", chain)));
        }
        if !chain.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') || chain.is_empty() || self.rules.builtin_target.contains_key(chain) || CONFIG_FILES.contains(&chain) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Chain name ({})", chain)));
        }
        let c = self.chains.new_chain_of_kind(table, chain, ChainKind::Accounting(AccountingChain { ipsec: ipsec.to_string(), chainnumber: MangleChains::empty() }))?;
        let opt = !self.cx.cfg.conf.optimize_accounting;
        let ch = self.chains.get_mut(c);
        ch.referenced = true;
        ch.restriction = restriction;
        if opt {
            ch.optflags |= OptFlags::DONT_OPTIMIZE | OptFlags::DONT_MOVE | OptFlags::DONT_DELETE;
        }
        Ok(c)
    }

    // Perl: Accounting.pm::process_section
    fn acct_section(&self, a: &mut Acct, name: &str) -> Result<()> {
        let newsect = match name {
            "PREROUTING" => AcctSection::Prerouting,
            "INPUT" => AcctSection::Input,
            "FORWARD" => AcctSection::Forward,
            "OUTPUT" => AcctSection::Output,
            "POSTROUTING" => AcctSection::Postrouting,
            _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid SECTION ({})", name))),
        };
        if a.asection == Some(AcctSection::Legacy) {
            return Err(self.err(ErrorKind::InvalidValue, "SECTION not allowed after un-sectioned rules"));
        }
        if Some(newsect) <= a.asection {
            return Err(self.err(ErrorKind::InvalidValue, format!("Duplicate or out-of-order SECTION ({})", name)));
        }
        a.sectionname = name.to_string();
        let (c, d, r) = match name {
            "INPUT" => ("accountin", "in", Restriction::INPUT),
            "OUTPUT" => ("accountout", "out", Restriction::OUTPUT),
            "FORWARD" => ("accountfwd", "", Restriction::empty()),
            _ => {
                if self.acct_table() != Table::Mangle {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} SECTION is not allowed when ACCOUNTING_TABLE=filter", name)));
                }
                if name == "PREROUTING" {
                    ("accountpre", "in", Restriction::PREROUTE)
                } else {
                    ("accountpost", "out", Restriction::POSTROUTE)
                }
            }
        };
        a.defaultchain = c.into();
        a.ipsecdir = d.into();
        a.defaultrestriction = r;
        a.asection = Some(newsect);
        Ok(())
    }

    // Perl: Accounting.pm::process_accounting_rule1
    fn process_accounting_rule1(&mut self, a: &mut Acct, r: &AcctRule) -> Result<()> {
        if a.asection.is_none() {
            a.asection = Some(AcctSection::Legacy);
        }
        // `any` (and `all` for the ports) is the same as none
        fn any(v: Option<&str>, all: bool) -> Option<&str> {
            v.filter(|v| !(*v == "any" || (all && *v == "all")))
        }
        let (proto, ports, sports) = (any(r.proto, false), any(r.ports, true), any(r.sports, true));
        if r.user.is_some() && a.asection != Some(AcctSection::Output) {
            return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP may only be specified in the OUTPUT section"));
        }
        let mut rule = MatchSeq::new();
        rule.extend(self.do_proto(proto, ports, sports, true)?);
        rule.extend(self.do_user(r.user)?);
        rule.extend(self.do_test(r.mark, self.cx.cfg.conf.globals.tc_mask)?);
        rule.extend(self.do_headers(r.headers)?);
        let mut prerule = MatchSeq::new();
        // Perl: `$raw_matches =~ s/^\s*+//` -- a possessive `\s*`, which always
        // matches: all inline matches go to the front of the rule (reproduced).
        let raw = self.get_inline_matches(true)?;
        prerule.push_text(raw.trim_start());
        let t = self.acct_target(a, r.action, &mut rule, &mut prerule)?;
        let mut restriction = a.defaultrestriction;
        let source = match r.source {
            Some("any" | "all") => Some(self.cx.family.allip().to_string()),
            s => {
                if s.is_some_and(|s| s.contains('~')) && matches!(a.asection, Some(AcctSection::Output | AcctSection::Legacy)) {
                    return Err(self.err(ErrorKind::InvalidValue, "MAC addresses only allowed in the INPUT and FORWARD sections"));
                }
                s.map(str::to_string)
            }
        };
        let chain = r.chain.filter(|c| !c.is_empty()).map_or_else(|| a.defaultchain.clone(), str::to_string);
        let dest = match r.dest {
            Some("any" | "all") => Some(self.cx.family.allip().to_string()),
            d => d.map(str::to_string),
        };
        let mut dir = a.ipsecdir.clone();
        if let Some(ipsec) = r.ipsec.filter(|_| a.asection != Some(AcctSection::Legacy)) {
            let mut ipsec = ipsec.to_string();
            if !a.ipsecdir.is_empty() {
                if ipsec.starts_with("in") || ipsec.starts_with("out") {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid IPSEC ({})", ipsec)));
                }
            } else if let Some(rest) = ipsec.strip_prefix("in") {
                dir = "in".into();
                ipsec = rest.to_string();
            } else if let Some(rest) = ipsec.strip_prefix("out") {
                dir = "out".into();
                ipsec = rest.to_string();
            } else {
                return Err(self.err(ErrorKind::InvalidValue, "IPSEC rules in the $asection section require that the value begin with 'in' or 'out'"));
            }
            // `in-` and `out-` are no IPSEC match, like `-`
            rule.extend(self.do_ipsec(&dir, given(&ipsec))?);
        }
        let chainref = self.acct_rule_chain(a, &chain, r.ipsec, restriction, &mut dir, &mut rule)?;
        if t.target == "RETURN" {
            self.chains.set_optflags(chainref, OptFlags::DONT_OPTIMIZE);
        }
        if let Some(jc) = t.jumpchain {
            if a.asection != Some(AcctSection::Legacy) {
                // Perl keeps `restricted` separately; here it is merged into `restriction`.
                let jr = self.chains.get(jc).restriction;
                restriction |= jr;
            }
            let jn = self.chains.get(jc).name.clone();
            a.jumps.entry(jn).or_default().insert(chain.clone());
        }
        if self.chains.get(chainref).as_accounting().is_none() {
            return Err(self.err(ErrorKind::InvalidValue, format!("{} is not an accounting chain", chain)));
        }
        if !dir.is_empty() {
            restriction = if dir == "in" { Restriction::INPUT } else { Restriction::OUTPUT };
        }
        let pre = self.merge_matches(&prerule)?;
        let rm = self.merge_matches(&rule)?;
        self.expand_rule(ExpandArgs {
            chain: chainref,
            restriction,
            prerule: pre.clone(),
            rule: rm.clone(),
            source: source.clone(),
            dest: dest.clone(),
            origdest: None,
            target: t.target.clone(),
            loglevel: String::new(),
            disposition: t.disposition.clone(),
            exceptionrule: Vec::new(),
            usergenerated: false,
            logname: String::new(),
            device: String::new(),
            classid: String::new(),
        })?;
        // COUNT and JUMP are set only together with jumpchain
        if let Some(jc) = t.jumpchain.filter(|_| t.rule2 || t.jump) {
            self.acct_jump_ipsec(chainref, jc, &chain)?;
        }
        if let Some(jc) = t.jumpchain.filter(|_| t.rule2) {
            self.expand_rule(ExpandArgs {
                chain: jc,
                restriction,
                prerule: pre,
                rule: rm,
                source,
                dest,
                origdest: None,
                target: String::new(),
                loglevel: String::new(),
                disposition: String::new(),
                exceptionrule: Vec::new(),
                usergenerated: false,
                logname: String::new(),
                device: String::new(),
                classid: String::new(),
            })?;
        }
        Ok(())
    }

    /// The target of an accounting rule, from its ACTION. NFACCT adds its
    /// matches to `rule` and `prerule`.
    fn acct_target(&mut self, a: &mut Acct, action: &str, rule: &mut MatchSeq, prerule: &mut MatchSeq) -> Result<AcctTarget> {
        let mut t = AcctTarget::default();
        if action == "COUNT" {
            return Ok(t);
        }
        if action == "DONE" {
            t.target = "RETURN".into();
        } else if action.starts_with("ACCOUNT(") {
            t.target = self.account_target(a, action)?;
        } else if action.starts_with("NFLOG") {
            t.target = self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, action, None)?;
        } else if let Some(list) = action.strip_prefix("NFACCT(").and_then(|r| r.strip_suffix(')')).filter(|r| !r.is_empty()) {
            self.require_capability(Cap::NfacctMatch, "The NFACCT action", true)?;
            if list.starts_with(',') || list.ends_with(',') {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid nfacct list ({})", list)));
            }
            for o in list.split(',') {
                self.validate_nfobject(o, true)?;
                if let Some(n) = o.strip_suffix('!') {
                    prerule.push(self.do_nfacct(n));
                } else {
                    rule.push(self.do_nfacct(o));
                }
            }
        } else if action != "INLINE" {
            let (act, cmd) = match action.split_once(':') {
                Some((x, y)) => (x, y.split(':').next().unwrap_or("")),
                None => (action, ""),
            };
            match cmd {
                "" => {}
                "COUNT" => t.rule2 = true,
                "JUMP" => t.jump = true,
                _ => return Err(self.err(ErrorKind::InvalidValue, "Invalid Accounting rule")),
            }
            if reserved_chain_name(act) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Jumps to the {} chain are not allowed", act)));
            }
            let jc = self.ensure_accounting_chain(act, "", a.defaultrestriction)?;
            if !self.chains.get(jc).policy().is_none_or(str::is_empty) {
                return Err(self.err(ErrorKind::InvalidValue, format!("A non-accounting chain ({}) may not appear in the accounting file", act)));
            }
            t.jumpchain = Some(jc);
            t.disposition = act.to_string();
            t.target = act.to_string();
        }
        Ok(t)
    }

    /// `ACCOUNT(table,network)`.
    fn account_target(&mut self, a: &mut Acct, action: &str) -> Result<String> {
        let inner = action.strip_prefix("ACCOUNT(").and_then(|r| r.strip_suffix(')')).filter(|r| !r.is_empty()).ok_or_else(|| self.err(ErrorKind::InvalidValue, "Invalid ACCOUNT Action"))?;
        self.require_capability(Cap::AccountTarget, "ACCOUNT Rules", false)?;
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() > 2 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Network Address ({},{})", parts[1], parts[2])));
        }
        let table = parts[0];
        if table.is_empty() || table == "-" {
            return Err(self.err(ErrorKind::Missing, "Missing Table Name"));
        }
        if !table.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Table Name ({})", table)));
        }
        let net = parts.get(1).copied().ok_or_else(|| self.err(ErrorKind::Missing, "Missing Network Address"))?;
        let vlsm: u32 = net.rsplit_once('/').and_then(|(_, v)| v.parse().ok()).ok_or_else(|| self.err(ErrorKind::InvalidValue, format!("Invalid Network Address ({})", net)))?;
        if vlsm < 8 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Netmask ({}) out of range", vlsm)));
        }
        let ip = crate::ipaddrs::IpCtx::new(self.cx.family, false, &*self.cx.sys);
        ip.validate_net(net, false)?;
        if let Some(prev) = a.tables.get(table) {
            if prev != net {
                return Err(self.err(ErrorKind::InvalidValue, format!("Previous net associated with {} ({}) does not match this one ({})", table, prev, net)));
            }
        } else {
            a.tables.insert(table.to_string(), net.to_string());
        }
        Ok(format!("ACCOUNT --addr {} --tname {}", net, table))
    }

    /// The accounting chain a rule goes in, made when it is new; a rule
    /// without sections takes the IPSEC direction of its chain (`dir`) and
    /// its IPSEC match (`rule`).
    fn acct_rule_chain(&mut self, a: &Acct, chain: &str, ipsec: Option<&str>, restriction: Restriction, dir: &mut String, rule: &mut MatchSeq) -> Result<ChainId> {
        let table = self.acct_table();
        match self.chains.find(table, chain) {
            None => {
                let c = if reserved_chain_name(chain) {
                    if a.asection != Some(AcctSection::Legacy) && chain != a.defaultchain {
                        return Err(self.err(ErrorKind::InvalidValue, format!("May not use chain {} in the {} section", chain, a.sectionname)));
                    }
                    self.ensure_accounting_chain(chain, "", restriction)?
                } else if a.asection != Some(AcctSection::Legacy) {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown accounting chain ({})", chain)));
                } else {
                    self.ensure_accounting_chain(chain, "", restriction)?
                };
                if a.asection == Some(AcctSection::Legacy) {
                    *dir = ipsec_chain_name(chain);
                    if ipsec.is_some() {
                        if !dir.is_empty() {
                            rule.extend(self.do_ipsec(dir, ipsec)?);
                            self.acct_mut(c).ipsec = dir.clone();
                        } else {
                            return Err(self.err(ErrorKind::InvalidValue, "Adding an IPSEC rule to an unreferenced accounting chain is not allowed"));
                        }
                    } else {
                        if !reserved_chain_name(chain) {
                            self.warn(&format!("Adding rule to unreferenced accounting chain {}", chain));
                        }
                        self.acct_mut(c).ipsec = dir.clone();
                    }
                }
                Ok(c)
            }
            Some(c) => {
                let Some(acct) = self.chains.get(c).as_accounting() else {
                    return Err(self.err(ErrorKind::InvalidValue, format!("{} is not an accounting chain", chain)));
                };
                if a.asection == Some(AcctSection::Legacy) && ipsec.is_some() {
                    *dir = acct.ipsec.clone();
                    if dir.is_empty() {
                        return Err(self.err(ErrorKind::InvalidValue, "Adding an IPSEC rule into a non-IPSEC chain is not allowed"));
                    }
                    rule.extend(self.do_ipsec(dir, ipsec)?);
                }
                Ok(c)
            }
        }
    }

    /// A COUNT or JUMP from chain `c` to `jc`: the IPSEC directions of the
    /// two chains must agree, and `jc` takes that of `c`.
    fn acct_jump_ipsec(&mut self, c: ChainId, jc: ChainId, chain: &str) -> Result<()> {
        let ci = self.acct(c).ipsec.clone();
        let ji = self.acct(jc).ipsec.clone();
        let jn = self.chains.get(jc).name.clone();
        if !ci.is_empty() {
            if !ji.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, format!("IPSEC in/out mismatch on chains {} and {}", chain, jn)));
            }
            if self.chains.get(jc).references.len() > 1 {
                return Err(self.err(ErrorKind::InvalidValue, format!("{} is not an IPSEC chain", jn)));
            }
            self.acct_mut(jc).ipsec = ci;
        } else if !ji.is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, "Jump from a non-IPSEC chain to an IPSEC chain not allowed"));
        } else {
            self.acct_mut(jc).ipsec = ci;
        }
        Ok(())
    }

    /// Perl: Accounting.pm::setup_accounting
    pub fn setup_accounting(&mut self) -> Result<()> {
        if !self.open_file("accounting", 1, true, false, 1)? {
            return Ok(());
        }
        let mut a = Acct { asection: None, defaultchain: "accounting".into(), ipsecdir: String::new(), defaultrestriction: Restriction::empty(), sectionname: String::new(), tables: IndexMap::new(), jumps: IndexMap::new() };
        let mut nonempty = false;
        let mut first = true;
        self.cx.reader.section_allowed = true;
        while let Some(item) = self.read_rule_item()? {
            if first {
                first = false;
                self.cx.diag.progress2("Compiling accounting...");
            }
            let l = match item {
                Item::Section(s) => {
                    self.acct_section(&mut a, &s)?;
                    continue;
                }
                Item::Line(l) => l,
                Item::Builtin(_) => return Err(self.err(ErrorKind::Rejected, BUILTIN_ONLY_IN_ACTIONS)),
            };
            let (c, inline_matches) = AcctLine::parse(&l.text, self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables)?;
            self.rules.inline_matches = inline_matches;
            let Some(action) = &c.action else {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            };
            for proto in &split_column_list(c.proto.as_deref(), "Protocol")? {
                let r = AcctRule {
                    action,
                    chain: c.chain.as_deref(),
                    source: c.source.as_deref(),
                    dest: c.dest.as_deref(),
                    proto: proto.as_deref(),
                    ports: c.ports.as_deref(),
                    sports: c.sports.as_deref(),
                    user: c.user.as_deref(),
                    mark: c.mark.as_deref(),
                    ipsec: c.ipsec.as_deref(),
                    headers: c.headers.as_deref(),
                };
                self.process_accounting_rule1(&mut a, &r)?;
                nonempty = true;
            }
        }
        self.cx.reader.section_allowed = false;
        self.cx.location = None;
        if !nonempty {
            return Ok(());
        }
        let table = self.acct_table();
        let ins = |ctx: &mut RuleBuilder, builtin: &str, target: &str| -> Result<()> {
            if let (Some(b), Some(t)) = (ctx.chains.find(table, builtin), ctx.chains.find(table, target)) {
                ctx.chains.insert_ijump(b, Jump::J, t, 0, vec![])?;
            }
            Ok(())
        };
        if a.asection != Some(AcctSection::Legacy) {
            if self.chains.find(table, "accountin").is_some() {
                ins(self, "INPUT", "accountin")?;
            }
            if let Some(c) = self.chains.find(table, "accounting") {
                self.chains.set_optflags(c, OptFlags::DONT_OPTIMIZE);
                for b in ["INPUT", "FORWARD"] {
                    ins(self, b, "accounting")?;
                }
            }
            for (b, t) in [("FORWARD", "accountfwd"), ("OUTPUT", "accountout"), ("PREROUTING", "accountpre"), ("POSTROUTING", "accountpost")] {
                if self.chains.find(table, t).is_some() {
                    ins(self, b, t)?;
                }
            }
        } else if let Some(c) = self.chains.find(table, "accounting") {
            self.chains.set_optflags(c, OptFlags::DONT_OPTIMIZE);
            for b in ["INPUT", "FORWARD", "OUTPUT"] {
                ins(self, b, "accounting")?;
            }
        }
        if self.chains.find(table, "accipsecin").is_some() {
            for b in ["INPUT", "FORWARD"] {
                ins(self, b, "accipsecin")?;
            }
        }
        if self.chains.find(table, "accipsecout").is_some() {
            for b in ["FORWARD", "OUTPUT"] {
                ins(self, b, "accipsecout")?;
            }
        }
        if a.asection == Some(AcctSection::Legacy) {
            // Perl: accounting_chainrefs (filter table only)
            let mut names: Vec<String> = self.chains.table(Table::Filter).values().copied().filter(|c| self.chains.get(*c).as_accounting().is_some() && self.chains.get(*c).references.is_empty()).map(|c| self.chains.get(c).name.clone()).collect();
            names.sort();
            for n in names {
                self.warn(&format!("Accounting chain {} has no references", n));
            }
        }
        // jump loop detection
        let mut jumps = a.jumps;
        let mut count = jumps.len();
        let mut progress = true;
        while count > 0 && progress {
            progress = false;
            let keys: Vec<String> = jumps.keys().cloned().collect();
            for c1 in keys {
                let Some(set) = jumps.get(&c1).cloned() else { continue };
                if !set.is_empty() {
                    for c2 in set {
                        if !jumps.contains_key(&c2) {
                            if let Some(s) = jumps.get_mut(&c1) {
                                s.shift_remove(&c2);
                            }
                            progress = true;
                        }
                    }
                } else {
                    jumps.shift_remove(&c1);
                    count -= 1;
                    progress = true;
                }
            }
        }
        if count > 0 {
            let names: Vec<String> = jumps.keys().cloned().collect();
            return Err(self.err(ErrorKind::InvalidValue, format!("Jump loop involving the following chains: {}", names.join(" "))));
        }
        Ok(())
    }
}
