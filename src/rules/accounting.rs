// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The accounting file (Perl: Accounting.pm).

use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{ChainId, Jump, Table, DONT_DELETE, DONT_MOVE, DONT_OPTIMIZE, INPUT_RESTRICT, NO_RESTRICT, OUTPUT_RESTRICT, POSTROUTE_RESTRICT, PREROUTE_RESTRICT};
use crate::config::columns::{split_line, split_list, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::ErrorKind;
use indexmap::{IndexMap, IndexSet};

const LEGACY: i32 = 0;
const PREROUTING: i32 = 1;
const INPUT: i32 = 2;
const OUTPUT: i32 = 3;
const FORWARD: i32 = 4;
const POSTROUTING: i32 = 5;

/// Accounting state (Perl: Accounting.pm globals).
struct Acct {
    asection: i32,
    defaultchain: String,
    ipsecdir: String,
    defaultrestriction: u32,
    sectionname: String,
    tables: IndexMap<String, String>,
    jumps: IndexMap<String, IndexSet<String>>,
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

impl Ctx {
    fn acct_table(&self) -> Table {
        if self.conf.str("ACCOUNTING_TABLE") == "mangle" {
            Table::Mangle
        } else {
            Table::Filter
        }
    }

    // Perl: Chains.pm::ensure_accounting_chain
    fn ensure_accounting_chain(&mut self, chain: &str, ipsec: &str, restriction: u32) -> Result<ChainId> {
        let table = self.acct_table();
        if let Some(c) = self.chains.find(table, chain) {
            if !self.chains.get(c).accounting {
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
        let c = self.chains.new_chain(table, chain)?;
        let opt = !self.conf.flag("OPTIMIZE_ACCOUNTING");
        let ch = self.chains.get_mut(c);
        ch.accounting = true;
        ch.referenced = true;
        ch.restriction = restriction;
        ch.acct_ipsec = ipsec.to_string();
        if opt {
            ch.optflags |= DONT_OPTIMIZE | DONT_MOVE | DONT_DELETE;
        }
        Ok(c)
    }

    // Perl: Accounting.pm::process_section
    fn acct_section(&self, a: &mut Acct, name: &str) -> Result<()> {
        let newsect = match name {
            "PREROUTING" => PREROUTING,
            "INPUT" => INPUT,
            "FORWARD" => FORWARD,
            "OUTPUT" => OUTPUT,
            "POSTROUTING" => POSTROUTING,
            _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid SECTION ({})", name))),
        };
        if a.asection == 0 {
            return Err(self.err(ErrorKind::InvalidValue, "SECTION not allowed after un-sectioned rules"));
        }
        if newsect <= a.asection {
            return Err(self.err(ErrorKind::InvalidValue, format!("Duplicate or out-of-order SECTION ({})", name)));
        }
        a.sectionname = name.to_string();
        let (c, d, r) = match name {
            "INPUT" => ("accountin", "in", INPUT_RESTRICT),
            "OUTPUT" => ("accountout", "out", OUTPUT_RESTRICT),
            "FORWARD" => ("accountfwd", "", NO_RESTRICT),
            _ => {
                if self.acct_table() != Table::Mangle {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} SECTION is not allowed when ACCOUNTING_TABLE=filter", name)));
                }
                if name == "PREROUTING" {
                    ("accountpre", "in", PREROUTE_RESTRICT)
                } else {
                    ("accountpost", "out", POSTROUTE_RESTRICT)
                }
            }
        };
        a.defaultchain = c.into();
        a.ipsecdir = d.into();
        a.defaultrestriction = r;
        a.asection = newsect;
        Ok(())
    }

    // Perl: Accounting.pm::process_accounting_rule1
    #[allow(clippy::too_many_arguments)]
    fn process_accounting_rule1(&mut self, a: &mut Acct, action: &str, chain: &str, source: &str, dest: &str, proto: &str, ports: &str, sports: &str, user: &str, mark: &str, ipsec: &str, headers: &str) -> Result<()> {
        let mut jumpchain: Option<ChainId> = None;
        if a.asection < 0 {
            a.asection = LEGACY;
        }
        let mut disposition = String::new();
        let proto = if proto == "any" { "" } else { proto };
        let ports = if ports == "any" || ports == "all" { "" } else { ports };
        let sports = if sports == "any" || sports == "all" { "" } else { sports };
        if user != "-" && a.asection != OUTPUT {
            return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP may only be specified in the OUTPUT section"));
        }
        let mut rule = format!("{}{}{}{}", self.do_proto(proto, ports, sports, true)?, self.do_user(user)?, self.do_test(mark, self.conf.globals.tc_mask)?, self.do_headers(headers)?);
        let mut prerule = String::new();
        let mut rule2 = false;
        let mut jump = false;
        // Perl: `$raw_matches =~ s/^\s*+//` -- a possessive `\s*`, which always
        // matches: all inline matches go to the front of the rule (reproduced).
        let raw = self.get_inline_matches(true)?;
        prerule.push_str(raw.trim_start());
        let mut target = String::new();
        if action != "COUNT" {
            if action == "DONE" {
                target = "RETURN".into();
            } else if action.starts_with("ACCOUNT(") {
                let inner = action.strip_prefix("ACCOUNT(").and_then(|r| r.strip_suffix(')')).filter(|r| !r.is_empty()).ok_or_else(|| self.err(ErrorKind::InvalidValue, "Invalid ACCOUNT Action"))?;
                self.require_capability("ACCOUNT_TARGET", "ACCOUNT Rules", false)?;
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
                let ip = crate::ipaddrs::IpCtx::new(self.family, false, &*self.sys);
                ip.validate_net(net, false).map_err(|e| e.locate(self.location.as_ref()))?;
                if let Some(prev) = a.tables.get(table) {
                    if prev != net {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Previous net associated with {} ({}) does not match this one ({})", table, prev, net)));
                    }
                } else {
                    a.tables.insert(table.to_string(), net.to_string());
                }
                target = format!("ACCOUNT --addr {} --tname {}", net, table);
            } else if action.starts_with("NFLOG") {
                target = self.conf.validate_level(&self.caps, action, None).map_err(|e| e.locate(self.location.as_ref()))?;
            } else if let Some(list) = action.strip_prefix("NFACCT(").and_then(|r| r.strip_suffix(')')).filter(|r| !r.is_empty()) {
                self.require_capability("NFACCT_MATCH", "The NFACCT action", true)?;
                if list.starts_with(',') || list.ends_with(',') {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid nfacct list ({})", list)));
                }
                for o in list.split(',') {
                    self.validate_nfobject(o, true)?;
                    if let Some(n) = o.strip_suffix('!') {
                        prerule.push_str(&self.do_nfacct(n));
                    } else {
                        rule.push_str(&self.do_nfacct(o));
                    }
                }
            } else if action != "INLINE" {
                let (act, cmd) = match action.split_once(':') {
                    Some((x, y)) => (x, y.split(':').next().unwrap_or("")),
                    None => (action, ""),
                };
                match cmd {
                    "" => {}
                    "COUNT" => rule2 = true,
                    "JUMP" => jump = true,
                    _ => return Err(self.err(ErrorKind::InvalidValue, "Invalid Accounting rule")),
                }
                if reserved_chain_name(act) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Jumps to the {} chain are not allowed", act)));
                }
                let jc = self.ensure_accounting_chain(act, "", a.defaultrestriction)?;
                if !self.chains.get(jc).policy.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, format!("A non-accounting chain ({}) may not appear in the accounting file", act)));
                }
                jumpchain = Some(jc);
                disposition = act.to_string();
                target = act.to_string();
            }
        }
        let mut restriction = a.defaultrestriction;
        let source = if source == "any" || source == "all" {
            self.family.allip().to_string()
        } else {
            if source.contains('~') && (a.asection == OUTPUT || a.asection == 0) {
                return Err(self.err(ErrorKind::InvalidValue, "MAC addresses only allowed in the INPUT and FORWARD sections"));
            }
            source.to_string()
        };
        let chain = if !chain.is_empty() && chain != "-" { chain.to_string() } else { a.defaultchain.clone() };
        let dest = if dest == "any" || dest == "all" { self.family.allip().to_string() } else { dest.to_string() };
        let table = self.acct_table();
        let mut chainref = self.chains.find(table, &chain);
        let mut dir = a.ipsecdir.clone();
        if a.asection != 0 && ipsec != "-" {
            let mut ipsec = ipsec.to_string();
            if !a.ipsecdir.is_empty() {
                if ipsec.starts_with("in") || ipsec.starts_with("out") {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid IPSEC ({})", ipsec)));
                }
            } else if let Some(r) = ipsec.strip_prefix("in") {
                dir = "in".into();
                ipsec = r.to_string();
            } else if let Some(r) = ipsec.strip_prefix("out") {
                dir = "out".into();
                ipsec = r.to_string();
            } else {
                return Err(self.err(ErrorKind::InvalidValue, "IPSEC rules in the $asection section require that the value begin with 'in' or 'out'"));
            }
            rule.push_str(&self.do_ipsec(&dir, &ipsec)?);
        }
        match chainref {
            None => {
                let c = if reserved_chain_name(&chain) {
                    if a.asection != 0 && chain != a.defaultchain {
                        return Err(self.err(ErrorKind::InvalidValue, format!("May not use chain {} in the {} section", chain, a.sectionname)));
                    }
                    self.ensure_accounting_chain(&chain, "", restriction)?
                } else if a.asection != 0 {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown accounting chain ({})", chain)));
                } else {
                    self.ensure_accounting_chain(&chain, "", restriction)?
                };
                chainref = Some(c);
                if a.asection == 0 {
                    dir = ipsec_chain_name(&chain);
                    if ipsec != "-" {
                        if !dir.is_empty() {
                            rule.push_str(&self.do_ipsec(&dir, ipsec)?);
                            self.chains.get_mut(c).acct_ipsec = dir.clone();
                        } else {
                            return Err(self.err(ErrorKind::InvalidValue, "Adding an IPSEC rule to an unreferenced accounting chain is not allowed"));
                        }
                    } else {
                        if !reserved_chain_name(&chain) {
                            self.warn(&format!("Adding rule to unreferenced accounting chain {}", chain));
                        }
                        self.chains.get_mut(c).acct_ipsec = dir.clone();
                    }
                }
            }
            Some(c) => {
                if !self.chains.get(c).accounting {
                    return Err(self.err(ErrorKind::InvalidValue, format!("{} is not an accounting chain", chain)));
                }
                if a.asection == 0 && ipsec != "-" {
                    dir = self.chains.get(c).acct_ipsec.clone();
                    if dir.is_empty() {
                        return Err(self.err(ErrorKind::InvalidValue, "Adding an IPSEC rule into a non-IPSEC chain is not allowed"));
                    }
                    rule.push_str(&self.do_ipsec(&dir, ipsec)?);
                }
            }
        }
        let chainref = chainref.unwrap();
        if target == "RETURN" {
            self.chains.set_optflags(chainref, DONT_OPTIMIZE);
        }
        if let Some(jc) = jumpchain {
            if a.asection != 0 {
                // Perl keeps `restricted` separately; here it is merged into `restriction`.
                let jr = self.chains.get(jc).restriction;
                restriction |= jr;
            }
            let jn = self.chains.get(jc).name.clone();
            a.jumps.entry(jn).or_default().insert(chain.clone());
        }
        if !self.chains.get(chainref).accounting {
            return Err(self.err(ErrorKind::InvalidValue, format!("{} is not an accounting chain", chain)));
        }
        if !dir.is_empty() {
            restriction = if dir == "in" { INPUT_RESTRICT } else { OUTPUT_RESTRICT };
        }
        let pre = self.parse_matches(&prerule)?;
        let rm = self.parse_matches(&rule)?;
        self.expand_rule(ExpandArgs {
            chain: chainref,
            restriction,
            prerule: pre.clone(),
            rule: rm.clone(),
            source: source.clone(),
            dest: dest.clone(),
            origdest: String::new(),
            target: target.clone(),
            loglevel: String::new(),
            disposition: disposition.clone(),
            exceptionrule: Vec::new(),
            usergenerated: false,
            logname: String::new(),
            device: String::new(),
            classid: String::new(),
        })?;
        if rule2 || jump {
            let jc = jumpchain.unwrap();
            let ci = self.chains.get(chainref).acct_ipsec.clone();
            let ji = self.chains.get(jc).acct_ipsec.clone();
            let jn = self.chains.get(jc).name.clone();
            if !ci.is_empty() {
                if !ji.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, format!("IPSEC in/out mismatch on chains {} and {}", chain, jn)));
                }
                if self.chains.get(jc).references.len() > 1 {
                    return Err(self.err(ErrorKind::InvalidValue, format!("{} is not an IPSEC chain", jn)));
                }
                self.chains.get_mut(jc).acct_ipsec = ci;
            } else if !ji.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, "Jump from a non-IPSEC chain to an IPSEC chain not allowed"));
            } else {
                self.chains.get_mut(jc).acct_ipsec = ci;
            }
        }
        if rule2 {
            self.expand_rule(ExpandArgs {
                chain: jumpchain.unwrap(),
                restriction,
                prerule: pre,
                rule: rm,
                source,
                dest,
                origdest: String::new(),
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

    /// Perl: Accounting.pm::setup_accounting
    pub fn setup_accounting(&mut self) -> Result<()> {
        if !self.open_file("accounting", 1, true, false, 1)? {
            return Ok(());
        }
        let mut a = Acct { asection: -1, defaultchain: "accounting".into(), ipsecdir: String::new(), defaultrestriction: NO_RESTRICT, sectionname: String::new(), tables: IndexMap::new(), jumps: IndexMap::new() };
        let mut nonempty = false;
        let mut first = true;
        self.reader.section_allowed = true;
        while let Some(item) = self.read_line()? {
            if first {
                first = false;
                self.diag.progress2("Compiling accounting...");
            }
            let l = match item {
                Item::Section(s) => {
                    self.acct_section(&mut a, &s)?;
                    continue;
                }
                Item::Line(l) => l,
                Item::Builtin(_) => return Err(self.err(ErrorKind::InvalidValue, "?BUILTIN is not allowed in the accounting file")),
            };
            let sp = split_line(&l.text, "Accounting File", &["action", "chain", "source", "dest", "proto", "dport", "sport", "user", "mark", "ipsec", "headers"], &SplitOpts { inline: true, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
            self.rules.inline_matches = sp.inline_matches.clone();
            let c = sp.columns;
            if c[0] == "-" {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            }
            for proto in split_list(&c[4], "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
                self.process_accounting_rule1(&mut a, &c[0], &c[1], &c[2], &c[3], &proto, &c[5], &c[6], &c[7], &c[8], &c[9], &c[10])?;
                nonempty = true;
            }
        }
        self.reader.section_allowed = false;
        self.location = None;
        if !nonempty {
            return Ok(());
        }
        let table = self.acct_table();
        let ins = |ctx: &mut Ctx, builtin: &str, target: &str| -> Result<()> {
            if let (Some(b), Some(t)) = (ctx.chains.find(table, builtin), ctx.chains.find(table, target)) {
                ctx.chains.insert_ijump(b, Jump::J, t, 0, vec![])?;
            }
            Ok(())
        };
        if a.asection != 0 {
            if self.chains.find(table, "accountin").is_some() {
                ins(self, "INPUT", "accountin")?;
            }
            if let Some(c) = self.chains.find(table, "accounting") {
                self.chains.set_optflags(c, DONT_OPTIMIZE);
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
            self.chains.set_optflags(c, DONT_OPTIMIZE);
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
        if a.asection == 0 {
            // Perl: accounting_chainrefs (filter table only)
            let mut names: Vec<String> = self.chains.table(Table::Filter).values().copied().filter(|c| self.chains.get(*c).accounting && self.chains.get(*c).references.is_empty()).map(|c| self.chains.get(c).name.clone()).collect();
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
                            jumps.get_mut(&c1).unwrap().shift_remove(&c2);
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
