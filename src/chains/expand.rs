// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `expand_rule`: the uniform way to generate rules from SOURCE, DEST and ORIGINAL DEST
//! (Perl: Chains.pm::expand_rule, expand_rule1, handle_exclusion and helpers).
//!
//! Supported: interface and network lists in SOURCE/DEST (with exclusion, trivial and
//! non-trivial), logging, jumps to chains. Run-time address variables, ORIGINAL DEST
//! lists, MAC addresses, ipsets and similar are reported as `Unsupported` by the
//! match builders (`matches.rs`) or here.

use super::{ChainId, Chains, Jump, Match, To, ALL_RESTRICT, DESTIFACE_DISALLOW, DONT_MOVE, INPUT_RESTRICT, OUTPUT_RESTRICT, POSTROUTE_RESTRICT, PREROUTE_RESTRICT, Table};
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;

/// Arguments of `expand_rule` (Perl passes a long positional list).
#[derive(Debug, Clone, Default)]
pub struct ExpandArgs {
    pub chain: ChainId,
    /// Determines what to do with interface names in SOURCE or DEST.
    pub restriction: u32,
    /// Matches that go at the front of the rule.
    pub prerule: Vec<Match>,
    /// Caller's matches that don't depend on SOURCE, DEST and ORIGINAL DEST.
    pub rule: Vec<Match>,
    pub source: String,
    pub dest: String,
    pub origdest: String,
    /// Target (the `-j` part; may carry options and may be empty).
    pub target: String,
    /// Log level (and tag), `level[:tag]`.
    pub loglevel: String,
    /// Primitive part of the target (RETURN, ACCEPT, ...).
    pub disposition: String,
    /// Caller's matches used in the exclusion case.
    pub exceptionrule: Vec<Match>,
    /// Rule came from the IP[6]TABLES target.
    pub usergenerated: bool,
    /// Name of the chain to name in log messages.
    pub logname: String,
    /// TC device of a CLASSIFY rule (Internal/Shared TC).
    pub device: String,
    /// TC class id of a CLASSIFY rule.
    pub classid: String,
}

/// Split `a,b!c` into nets and exclusions.
// Perl: Chains.pm::handle_network_list
pub(crate) fn handle_network_list(list: &str, srcdst: &str) -> Result<(String, String)> {
    let bad = || Error::config(ErrorKind::InvalidValue, format!("Invalid {} network list ({})", srcdst, list), None);
    let mut nets = String::new();
    let mut excl = String::new();
    for n in list.split(',') {
        if n.contains('!') {
            if let Some(rest) = n.strip_prefix('!') {
                if !nets.is_empty() || !excl.is_empty() {
                    return Err(bad());
                }
                excl = rest.to_string();
            } else {
                let parts: Vec<&str> = n.split('!').collect();
                if parts.len() > 2 {
                    return Err(bad());
                }
                if nets.is_empty() {
                    nets = parts[0].to_string();
                } else {
                    nets = format!("{},{}", nets, parts[0]);
                }
                if let Some(t2) = parts.get(1) {
                    if !t2.is_empty() {
                        if !excl.is_empty() {
                            return Err(bad());
                        }
                        excl = (*t2).to_string();
                    }
                }
            }
        } else if !excl.is_empty() {
            excl = format!("{},{}", excl, n);
        } else if nets.is_empty() {
            nets = n.to_string();
        } else {
            nets = format!("{},{}", nets, n);
        }
    }
    Ok((nets, excl))
}

/// Split an interface:address pair of a SOURCE column.
// Perl: Chains.pm::isolate_source_interface
pub fn isolate_interface(family: Family, spec: &str) -> (String, String) {
    isolate(family, spec, true)
}

/// Split an interface:address pair of a DEST column.
// Perl: Chains.pm::isolate_dest_interface (the non-detect part)
pub fn isolate_dest(family: Family, spec: &str) -> (String, String) {
    isolate(family, spec, false)
}

fn isolate(family: Family, spec: &str, source: bool) -> (String, String) {
    use crate::domatch::re;
    if family == Family::Ipv4 {
        if let Some(c) = re(r"^(.+?):(.+)$").captures(spec) {
            return (c[1].to_string(), c[2].to_string());
        }
        if re(r"^!?(?:\+|&|~|%|\^|\d+\.|.+\..+\.)").is_match(spec) {
            return (String::new(), spec.to_string());
        }
        return (spec.to_string(), String::new());
    }
    let spec = spec.replace('<', "[").replace('>', "]");
    if let Some(c) = re(r"^(.+?):(\[(?:.+),\[(?:.+)\])$").captures(&spec) {
        let n = if source { c[2].to_string() } else { c[2].replacen("]-[", "-", 1) };
        return (c[1].to_string(), n);
    }
    let pats: [&str; 4] = [r"^(.+?):\[(.+)\]\s*$", r"^(.+?):(!?\+.+)$", if source { r"^(.+?):(!?[&%~].+)$" } else { r"^(.+?):(!?[&%].+)$" }, r"^(.+?):(\[.+\]/(?:\d+))\s*$"];
    for p in pats {
        if let Some(c) = re(p).captures(&spec) {
            let n = if source { c[2].replacen("]-[", "-", 1) } else { c[2].to_string() };
            return (c[1].to_string(), n);
        }
    }
    if spec.contains(':') {
        if re(r"^\[(?:.+),\[(?:.+)\]$").is_match(&spec) {
            return (String::new(), spec);
        }
        if let Some(c) = re(r"^\[(.+)\]$").captures(&spec) {
            return (String::new(), c[1].replacen("]-[", "-", 1));
        }
        return (String::new(), spec);
    }
    let netre = if source { r"(?:\+|&|%|~|\..*\.)" } else { r"(?:\+|&|\..*\.)" };
    if re(netre).is_match(&spec) || re(r"^!?\^").is_match(&spec) {
        return (String::new(), spec);
    }
    (spec, String::new())
}

/// Split a host list, keeping `[...]` and `(...)` groups together.
// Perl: Chains.pm::split_host_list
pub fn split_host_list(input: &str, loose: bool) -> Result<Vec<String>> {
    let bad = |m: String| Error::config(ErrorKind::InvalidValue, m, None);
    let list = crate::config::columns::split_list(input, "host")?;
    let mut result = list.clone();
    let mut exclude = false;
    for (open, close) in [('[', ']'), ('(', ')')] {
        if !input.contains(open) {
            continue;
        }
        let mut items: std::collections::VecDeque<String> = result.drain(..).collect();
        while let Some(mut e) = items.pop_front() {
            if e.contains(open) {
                while e.matches(open).count() > e.matches(close).count() {
                    match items.pop_front() {
                        Some(n) => {
                            e.push(',');
                            e.push_str(&n);
                        }
                        None => return Err(bad(format!("Missing '{}' ({})", close, e))),
                    }
                }
                if !loose {
                    if exclude && e.contains('!') {
                        return Err(bad(format!("Invalid host list ({})", input)));
                    }
                    exclude = exclude || e.starts_with('!') || e.contains(&format!("{}!", close));
                }
                if e.matches(open).count() != e.matches(close).count() {
                    return Err(bad(format!("Mismatched {}...{} ({})", open, close, e)));
                }
            } else if !loose {
                exclude = exclude || e.contains('!');
            }
            result.push(e);
        }
    }
    Ok(result)
}

impl Ctx {
    fn chain_name_of(&self, c: ChainId) -> String {
        self.chains.get(c).name.clone()
    }

    fn net_list(&self, list: &str) -> Vec<String> {
        // DNS names were resolved by validate_net already; keep groups together
        split_host_list(list, false).unwrap_or_else(|_| list.split(',').map(str::to_string).collect())
    }

    /// Source network match (Perl: match_source_net), recording MAC usage.
    fn src_match(&self, net: &str, restriction: u32, mac: &mut bool) -> Result<Vec<Match>> {
        let t = self.match_net(net, restriction, true, Some(mac))?;
        self.parse_matches(&t)
    }

    /// Destination network match (Perl: match_dest_net).
    fn dst_match(&self, net: &str, restriction: u32) -> Result<Vec<Match>> {
        let t = self.match_net(net, restriction, false, None)?;
        self.parse_matches(&t)
    }

    /// Add a rule with a builtin target, splitting long port lists and ICMP type lists.
    // Perl: Chains.pm::add_rule (with $expandports)
    pub fn add_rule_expandports(&mut self, chain: ChainId, target: &str, matches: Vec<Match>) -> Result<()> {
        let mut text = String::new();
        for m in &matches {
            super::emit::format_match(m, &mut text);
        }
        if !target.is_empty() {
            text.push_str(" -j ");
            text.push_str(target);
        }
        let mut pieces = Vec::new();
        let dports = crate::domatch::re(r"^(.* --dports\s+)([^ ]+)(.*)$");
        let sports = crate::domatch::re(r"^(.* --sports\s+)([^ ]+)(.*)$");
        let ports = crate::domatch::re(r"^(.* --ports\s+)([^ ]+)(.*)$");
        let icmp = crate::domatch::re(r"^(.* --icmp(?:v6)?-type\s*)([^ ]+)(.*)$");
        if let Some(c) = dports.captures(&text) {
            handle_port_list(&text, true, &c[1], &c[2], &c[3], &mut pieces);
        } else if let Some(c) = sports.captures(&text) {
            handle_port_list(&text, false, &c[1], &c[2], &c[3], &mut pieces);
        } else if let Some(c) = ports.captures(&text) {
            handle_port_list(&text, false, &c[1], &c[2], &c[3], &mut pieces);
        } else if let Some(c) = icmp.captures(&text).filter(|c| c[2].contains(',')) {
            for t in c[2].split(',') {
                pieces.push(format!("{}{}{}", &c[1], t, &c[3]));
            }
        } else {
            pieces.push(text);
        }
        for p in pieces {
            let parsed = super::transform(&p, self.chains.kludgefree).map_err(|e| e.locate(self.location.as_ref()))?;
            match parsed.jump {
                Some((j, t, o)) => {
                    let tgt = if o.is_empty() { t } else { format!("{} {}", t, o) };
                    self.chains.add_ijump(chain, j, To::Name(&tgt), parsed.matches)?;
                }
                None => {
                    self.chains.add_ijump(chain, Jump::None, To::Name(""), parsed.matches)?;
                }
            }
        }
        Ok(())
    }

    /// Perl: Chains.pm::expand_rule
    pub fn expand_rule(&mut self, a: ExpandArgs) -> Result<Option<String>> {
        if self.chains.get(a.chain).complete {
            return Ok(None);
        }
        let paren = crate::domatch::re(r"\(.+\)");
        let sources = if paren.is_match(&a.source) { crate::config::columns::split_list3(&a.source, "SOURCE").map_err(|e| e.locate(self.location.as_ref()))? } else { vec![a.source.clone()] };
        let dests = if paren.is_match(&a.dest) { crate::config::columns::split_list3(&a.dest, "DEST").map_err(|e| e.locate(self.location.as_ref()))? } else { vec![a.dest.clone()] };
        let unparen = |s: &str| -> String {
            if let Some(c) = crate::domatch::re(r"^(.+?):\((.+)\)$").captures(s) {
                format!("{}:{}", &c[1], &c[2])
            } else if let Some(c) = crate::domatch::re(r"^\((.+)\)$").captures(s) {
                c[1].to_string()
            } else {
                s.to_string()
            }
        };
        let mut result = None;
        for s in &sources {
            for d in &dests {
                let mut b = a.clone();
                b.source = unparen(s);
                b.dest = unparen(d);
                if let Some(r) = self.expand_rule1(b)? {
                    let tc = self.conf.str("TC_ENABLED");
                    if !a.device.is_empty() && a.device != r && (tc == "Internal" || tc == "Shared") {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Class Id {} is not associated with device {}", a.classid, r)));
                    }
                    result = Some(r);
                }
            }
        }
        Ok(result)
    }

    // Perl: Chains.pm::expand_rule1
    fn expand_rule1(&mut self, a: ExpandArgs) -> Result<Option<String>> {
        let chain = a.chain;
        let table = self.chains.get(chain).table;
        let family = self.family;
        let restriction = a.restriction;
        let mut rule = a.rule.clone();
        let mut loglevel = a.loglevel.clone();
        let mut logtag = String::new();
        let mut disposition = a.disposition.split_whitespace().next().unwrap_or("").to_string();

        // target
        let (basictarget, targetref) = if a.target.is_empty() {
            (String::new(), None)
        } else {
            let bt = a.target.split(' ').next().unwrap_or("").to_string();
            let tr = self.chains.find(table, &bt);
            (bt, tr)
        };

        // log level
        if !loglevel.is_empty() {
            let parts: Vec<String> = loglevel.splitn(3, ':').map(str::to_string).collect();
            let lvl = parts[0].clone();
            let tag = parts.get(1).cloned();
            if parts.len() > 2 {
                return Err(self.err(ErrorKind::InvalidValue, "Invalid log tag"));
            }
            if lvl.eq_ignore_ascii_case("none") || lvl.eq_ignore_ascii_case("none!") {
                if disposition == "LOG" {
                    return Ok(None);
                }
                loglevel.clear();
            } else {
                loglevel = self.conf.validate_level(&self.caps, &lvl, None).map_err(|e| e.locate(self.location.as_ref()))?;
                logtag = tag.unwrap_or_default();
            }
        } else if disposition == "LOG" && !a.usergenerated {
            return Err(self.err(ErrorKind::Missing, "LOG requires a level"));
        }
        let _ = &mut disposition;

        // source interface
        let (mut iiface, mut inets) = (String::new(), String::new());
        if !a.source.is_empty() && a.source != "-" {
            (iiface, inets) = isolate_interface(family, &a.source);
        }
        // loops and conditionals opened by push_command (Perl: our @ends)
        let mut ends: Vec<String> = Vec::new();
        if !iiface.is_empty() {
            let m = self.verify_source_interface(&iiface, restriction, chain, &mut ends)?;
            rule.extend(m);
        }
        // destination interface
        let (mut diface, mut dnets) = (String::new(), String::new());
        if !a.dest.is_empty() && a.dest != "-" {
            if restriction & PREROUTE_RESTRICT != 0 && a.dest.starts_with("detect:") {
                let m = self.detect_addresses(chain, &a.dest["detect:".len()..], &mut ends, "-d")?;
                rule.extend(m);
            } else if a.dest.starts_with('$') {
                dnets = a.dest.clone();
            } else {
                (diface, dnets) = isolate_dest(family, &a.dest);
            }
        }
        if !diface.is_empty() {
            let m = self.verify_dest_interface(&diface, restriction, chain, &iiface, &mut ends)?;
            rule.extend(m);
        }

        // original destination
        let (mut onets, oexcl) = if a.origdest.is_empty() { (String::new(), String::new()) } else { self.handle_original_dest(&a.origdest, chain, &mut rule, &mut ends)? };

        // exclusions
        let mut mac = false;
        let allip = family.allip().to_string();
        let (mut iexcl, mut dexcl) = (String::new(), String::new());
        let (mut sprerule, mut dprerule): (Vec<Match>, Vec<Match>) = (Vec::new(), Vec::new());
        let mut trivial_i = false;
        let mut trivial_d = false;
        if !inets.is_empty() {
            let (n, e) = handle_network_list(&inets, "SOURCE")?;
            inets = n;
            iexcl = e;
            if inets.is_empty() && !iexcl.starts_with("+[") && !(!iiface.is_empty() && restriction & POSTROUTE_RESTRICT != 0) {
                let l = split_host_list(&iexcl, true).map_err(|e| e.locate(self.location.as_ref()))?;
                if l.len() == 1 {
                    sprerule = self.src_match(&format!("!{}", iexcl), restriction, &mut mac)?;
                    iexcl.clear();
                    trivial_i = true;
                }
            }
        }
        if !dnets.is_empty() {
            let (n, e) = handle_network_list(&dnets, "DEST")?;
            dnets = n;
            dexcl = e;
            if dnets.is_empty() && !dexcl.starts_with("+[") {
                let l = split_host_list(&dexcl, true).map_err(|e| e.locate(self.location.as_ref()))?;
                if l.len() == 1 {
                    dprerule = self.dst_match(&format!("!{}", dexcl), restriction)?;
                    dexcl.clear();
                    trivial_d = true;
                }
            }
        }
        if inets.is_empty() {
            inets = allip.clone();
        }
        if dnets.is_empty() {
            dnets = allip.clone();
        }
        if onets.is_empty() {
            onets = allip.clone();
        }
        if restriction == POSTROUTE_RESTRICT && !iiface.is_empty() && (inets != allip || !iexcl.is_empty() || trivial_i) {
            return Err(self.err(ErrorKind::InvalidValue, "SOURCE interface may not be specified with a source IP address in the POSTROUTING chain"));
        }
        if restriction == PREROUTE_RESTRICT && !diface.is_empty() && (dnets != allip || !dexcl.is_empty() || trivial_d) {
            return Err(self.err(ErrorKind::InvalidValue, "DEST interface may not be specified with a destination IP address in the PREROUTING chain"));
        }

        let prerule = a.prerule.clone();
        let jump_target = a.target.clone();
        let disposition_log = if disposition == "reject" { "REJECT".to_string() } else { disposition.clone() };

        if (!iexcl.is_empty() || !dexcl.is_empty() || !oexcl.is_empty()) && (disposition == "RETURN" || disposition == "CONTINUE") {
            // Perl: handle_exclusion -- mark the excluded packets and condition the rules on the mark
            if table != Table::Mangle {
                self.require_capability("MARK_ANYWHERE", "Exclusion in ACCEPT+/CONTINUE/NONAT rules", true)?;
            }
            if rule.iter().any(|m| m.name == "mark") && !self.chains.kludgefree {
                return Err(self.err(ErrorKind::Capability, "Exclusion in ACCEPT+/CONTINUE/NONAT rules requires the Multiple Match capability in your kernel and iptables"));
            }
            let em = self.conf.globals.exclusion_mask;
            self.chains.add_ijump(chain, Jump::J, To::Name(&format!("MARK --and-mark {}", crate::domatch::in_hex(em ^ 0xffffffff))), Vec::new())?;
            let exclude = format!("MARK --or-mark {}", crate::domatch::in_hex(em));
            for e in self.net_list(&iexcl).into_iter().filter(|e| !e.is_empty()) {
                let cond = self.conditional_rule(chain, &e)?;
                let m = self.src_match(&e, restriction, &mut mac)?;
                self.add_rule_expandports(chain, &exclude, m)?;
                if cond {
                    self.conditional_rule_end(chain);
                }
            }
            for e in self.net_list(&dexcl).into_iter().filter(|e| !e.is_empty()) {
                let cond = self.conditional_rule(chain, &e)?;
                let m = self.dst_match(&e, restriction)?;
                self.add_rule_expandports(chain, &exclude, m)?;
                if cond {
                    self.conditional_rule_end(chain);
                }
            }
            for e in self.net_list(&oexcl).into_iter().filter(|e| !e.is_empty()) {
                let cond = self.conditional_rule(chain, &e)?;
                let m = self.match_orig_dest(&e)?;
                self.add_rule_expandports(chain, &exclude, m)?;
                if cond {
                    self.conditional_rule_end(chain);
                }
            }
            rule.push(Match::new("mark", format!("--mark 0/{}", crate::domatch::in_hex(em))));
            iexcl.clear();
            dexcl.clear();
        }
        let oexcl = if disposition == "RETURN" || disposition == "CONTINUE" { String::new() } else { oexcl };
        if !iexcl.is_empty() || !dexcl.is_empty() || !oexcl.is_empty() {
            // non-trivial exclusion
            let echain_name = self.chains.new_exclusion_name(table);
            let echain = self.chains.new_chain(table, &echain_name)?;
            self.chains.set_optflags(echain, DONT_MOVE);
            for onet in self.net_list(&onets) {
                let cond1 = self.conditional_rule(chain, &onet)?;
                let onet_match = self.match_orig_dest(&onet)?;
                for inet in self.net_list(&inets) {
                    let cond2 = self.conditional_rule(chain, &inet)?;
                    let source_match = self.src_match(&inet, restriction, &mut mac)?;
                    for dnet in self.net_list(&dnets) {
                        let mut m: Vec<Match> = prerule.clone();
                        m.extend(source_match.clone());
                        m.extend(sprerule.clone());
                        m.extend(self.dst_match(&dnet, restriction)?);
                        m.extend(dprerule.clone());
                        m.extend(onet_match.clone());
                        m.extend(rule.clone());
                        self.chains.add_ijump(chain, Jump::J, To::Chain(echain), m)?;
                    }
                    if cond2 {
                        self.conditional_rule_end(chain);
                    }
                }
                if cond1 {
                    self.conditional_rule_end(chain);
                }
            }
            for e in self.net_list(&iexcl).into_iter().filter(|e| !e.is_empty()) {
                let cond = self.conditional_rule(echain, &e)?;
                let m = self.src_match(&e, restriction, &mut mac)?;
                self.add_rule_expandports(echain, "RETURN", m)?;
                if cond {
                    self.conditional_rule_end(echain);
                }
            }
            for e in self.net_list(&dexcl).into_iter().filter(|e| !e.is_empty()) {
                let cond = self.conditional_rule(echain, &e)?;
                let m = self.dst_match(&e, restriction)?;
                self.add_rule_expandports(echain, "RETURN", m)?;
                if cond {
                    self.conditional_rule_end(echain);
                }
            }
            for e in self.net_list(&oexcl).into_iter().filter(|e| !e.is_empty()) {
                let cond = self.conditional_rule(echain, &e)?;
                let m = self.match_orig_dest(&e)?;
                self.add_rule_expandports(echain, "RETURN", m)?;
                if cond {
                    self.conditional_rule_end(echain);
                }
            }
            // log rule and final rule in the exclusion chain
            if !loglevel.is_empty() {
                let cname = self.chain_name_of(chain);
                self.chains.log_irule_limit(&loglevel, echain, &cname, &disposition_log, &[], &logtag, false, Vec::new())?;
            }
            match targetref {
                Some(t) => {
                    self.chains.add_ijump(echain, Jump::J, To::Chain(t), a.exceptionrule.clone())?;
                }
                None => {
                    if disposition != "LOG" {
                        self.add_rule_expandports(echain, &jump_target, a.exceptionrule.clone())?;
                    }
                }
            }
            self.pop_commands(chain, &mut ends);
            return Ok(if diface.is_empty() { None } else { Some(diface) });
        }

        for onet in self.net_list(&onets) {
          let cond1 = self.conditional_rule(chain, &onet)?;
          let onet_match = self.match_orig_dest(&onet)?;
          for inet in self.net_list(&inets) {
            let cond2 = self.conditional_rule(chain, &inet)?;
            let source_match = self.src_match(&inet, restriction, &mut mac)?;
            for dnet in self.net_list(&dnets) {
                let dest_match = self.dst_match(&dnet, restriction)?;
                let mut matches: Vec<Match> = Vec::new();
                matches.extend(source_match.clone());
                matches.extend(sprerule.clone());
                matches.extend(dest_match);
                matches.extend(dprerule.clone());
                matches.extend(onet_match.clone());
                matches.extend(rule.clone());
                let cond3 = self.conditional_rule(chain, &dnet)?;
                let mut pm = prerule.clone();
                pm.extend(matches.clone());

                if loglevel.is_empty() || a.usergenerated {
                    self.add_target_jump(chain, targetref, &jump_target, pm)?;
                } else if disposition == "LOG" || disposition == "COUNT" {
                    let cname = self.chain_name_of(chain);
                    self.chains.log_irule_limit(&loglevel, chain, &cname, &disposition_log, &[], &logtag, false, pm)?;
                } else if !a.logname.is_empty() || basictarget == "RETURN" {
                    let ln = if a.logname.is_empty() { self.chain_name_of(chain) } else { a.logname.clone() };
                    self.chains.log_irule_limit(&loglevel, chain, &ln, &disposition, &[], &logtag, false, pm)?;
                    self.add_target_jump(chain, targetref, &jump_target, matches)?;
                } else {
                    let lc = self.chains.logchain(chain, &loglevel, &logtag, &a.exceptionrule, &disposition, &jump_target)?;
                    // Perl: add_expanded_jump( ..., $terminating{$basictarget} || $targetref->{complete}, ... )
                    let goto = self.chains.goto_ok && (self.chains.terminating.contains(&basictarget) || targetref.is_some_and(|t| self.chains.get(t).complete));
                    self.chains.add_ijump(chain, if goto { Jump::G } else { Jump::J }, To::Chain(lc), pm)?;
                }
                if cond3 {
                    self.conditional_rule_end(chain);
                }
            }
            if cond2 {
                self.conditional_rule_end(chain);
            }
          }
          if cond1 {
              self.conditional_rule_end(chain);
          }
        }
        if mac {
            self.chains.get_mut(chain).restriction |= INPUT_RESTRICT;
        }
        self.pop_commands(chain, &mut ends);
        Ok(if diface.is_empty() { None } else { Some(diface) })
    }

    /// Open a run-time loop or conditional in a chain; `end` closes it.
    // Perl: Chains.pm::push_command
    fn push_command(&mut self, chain: ChainId, command: &str, end: &str, ends: &mut Vec<String>) {
        self.chains.add_commands(chain, &[command]);
        self.chains.incr_cmd_level(chain);
        ends.push(end.to_string());
    }

    // Perl: Chains.pm::pop_commands
    fn pop_commands(&mut self, chain: ChainId, ends: &mut Vec<String>) {
        while let Some(e) = ends.pop() {
            self.chains.decr_cmd_level(chain);
            self.chains.add_commands(chain, &[&e]);
        }
    }

    /// `detect:<interfaces>`: match the first address of each interface at run time.
    /// `flag` is `-d` (PREROUTING destination) or `--ctorigdst` (ORIGINAL DEST).
    // Perl: Chains.pm::isolate_dest_interface / handle_original_dest (detect branches)
    fn detect_addresses(&mut self, chain: ChainId, list: &str, ends: &mut Vec<String>, flag: &str) -> Result<Vec<Match>> {
        let nil = crate::rtvars::nilip(self.family);
        let interfaces: Vec<&str> = list.split_whitespace().collect();
        let mk = |v: String| if flag == "-d" { Match::d(v) } else { Match::new("conntrack --ctorigdst", v) };
        if interfaces.len() > 1 {
            let mut l = String::new();
            let mut optional = false;
            for i in &interfaces {
                optional |= self.zones.known_interface(i).is_some_and(|x| x.opt("optional") != 0);
                l.push(' ');
                l.push_str(&self.get_interface_address(i));
            }
            self.push_command(chain, &format!("for address in {}; do", l), "done", ends);
            if optional {
                self.push_command(chain, &format!("if [ $address != {} ]; then", nil), "fi", ends);
            }
            Ok(vec![mk("$address".into())])
        } else {
            let i = interfaces.first().copied().unwrap_or("");
            let variable = self.get_interface_address(i);
            if self.zones.known_interface(i).is_some_and(|x| x.opt("optional") != 0) {
                self.push_command(chain, &format!("if [ {} != {} ]; then", variable, nil), "fi", ends);
            }
            Ok(vec![mk(variable)])
        }
    }

    /// Returns (networks, exclusions) of the ORIGINAL DEST column; may add matches to `rule`.
    // Perl: Chains.pm::handle_original_dest
    fn handle_original_dest(&mut self, origdest: &str, chain: ChainId, rule: &mut Vec<Match>, ends: &mut Vec<String>) -> Result<(String, String)> {
        if origdest == "-" || !self.caps.have("CONNTRACK_MATCH")? {
            return Ok((String::new(), String::new()));
        }
        if let Some(list) = origdest.strip_prefix("detect:") {
            let m = self.detect_addresses(chain, list, ends, "--ctorigdst")?;
            rule.extend(m);
            return Ok((String::new(), String::new()));
        }
        let bangs = origdest.matches('!').count();
        if bangs > 1 || origdest.contains(",!") {
            return Err(self.err(ErrorKind::InvalidValue, "Invalid ORIGINAL DEST"));
        }
        let (onets, mut oexcl) = match origdest.split_once('!') {
            Some((n, e)) => (n.to_string(), e.to_string()),
            None => (origdest.to_string(), String::new()),
        };
        if onets.is_empty() {
            let l = self.net_list(&oexcl);
            if l.len() == 1 {
                let m = self.match_orig_dest(&format!("!{}", oexcl))?;
                rule.extend(m);
                oexcl.clear();
            }
        }
        Ok((onets, oexcl))
    }

    /// `-m conntrack --ctorigdst` for one network.
    // Perl: Chains.pm::match_orig_dest
    pub fn match_orig_dest(&self, net: &str) -> Result<Vec<Match>> {
        if net == self.family.allip() || !self.caps.have("CONNTRACK_MATCH")? {
            return Ok(Vec::new());
        }
        let (invert, n) = match net.strip_prefix('!') {
            Some(n) => (true, n),
            None => (false, net),
        };
        let v = if let Some(i) = n.strip_prefix('&') {
            self.record_runtime_address('&', i)?
        } else {
            let ip = crate::ipaddrs::IpCtx::new(self.family, self.conf.flag("DEFER_DNS_RESOLUTION"), &*self.sys);
            ip.validate_net(n, true).map_err(|e| e.locate(self.location.as_ref()))?
        };
        if invert {
            Ok(vec![Match::new("conntrack", format!("! --ctorigdst {}", v))])
        } else if v == self.family.allip() {
            Ok(Vec::new())
        } else {
            Ok(vec![Match::new("conntrack --ctorigdst", v)])
        }
    }

    /// Add the target rule: a goto/jump to a chain or a builtin target.
    // Perl: Chains.pm::add_expanded_jump / add_rule
    fn add_target_jump(&mut self, chain: ChainId, targetref: Option<ChainId>, target: &str, matches: Vec<Match>) -> Result<()> {
        match targetref {
            Some(t) => {
                let goto = self.chains.terminating_chain(t);
                self.chains.add_ijump(chain, if goto { Jump::G } else { Jump::J }, To::Chain(t), matches)?;
            }
            None => {
                self.add_rule_expandports(chain, target, matches)?;
            }
        }
        Ok(())
    }

    // Perl: Chains.pm::verify_source_interface
    fn verify_source_interface(&mut self, iiface: &str, restriction: u32, chain: ChainId, ends: &mut Vec<String>) -> Result<Vec<Match>> {
        let name = iiface.strip_prefix('!').unwrap_or(iiface);
        if self.zones.known_interface(name).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", name)));
        }
        if restriction & POSTROUTE_RESTRICT != 0 {
            // an interface in the SOURCE column of the snat file
            if self.zones.known_interface(name).is_some_and(|i| i.opt("port") != 0) {
                return Err(self.err(ErrorKind::InvalidValue, "Bridge ports may not appear in the SOURCE column of this file"));
            }
            if name.ends_with('+') {
                return Err(self.err(ErrorKind::InvalidValue, format!("A wildcard interface ( {}) is not allowed in this context", name)));
            }
            if self.chains.get(chain).table == Table::Nat {
                if !self.rules.idiotcount {
                    self.rules.idiotcount = true;
                    self.warn("Using an interface as the masq SOURCE requires the interface to be up and configured when Shorewallng starts/restarts/reloads");
                }
            } else if !self.rules.idiotcount1 {
                self.rules.idiotcount1 = true;
                self.warn("Using an interface as the SOURCE in a T: rule requires the interface to be up and configured when Shorewallng starts/restarts/reloads");
            }
            let nets = self.get_interface_nets(name);
            self.push_command(chain, &format!("for source in {}; do", nets), "done", ends);
            return Ok(vec![Match::s("$source")]);
        }
        if restriction & OUTPUT_RESTRICT != 0 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Source Interface ({}) not allowed when the SOURCE is the firewall", name)));
        }
        self.chains.get_mut(chain).restriction |= restriction;
        self.imatch_source_dev(iiface)
    }

    // Perl: Chains.pm::verify_dest_interface
    fn verify_dest_interface(&mut self, diface: &str, restriction: u32, chain: ChainId, iiface: &str, ends: &mut Vec<String>) -> Result<Vec<Match>> {
        let name = diface.strip_prefix('!').unwrap_or(diface);
        if self.zones.known_interface(name).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", name)));
        }
        if restriction & PREROUTE_RESTRICT != 0 {
            // dest interface: must use the routing table
            if restriction & DESTIFACE_DISALLOW != 0 {
                return Err(self.err(ErrorKind::InvalidValue, "A DEST interface is not permitted in the PREROUTING chain"));
            }
            if self.zones.known_interface(name).is_some_and(|i| i.opt("port") != 0) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Bridge port ({}) not allowed", name)));
            }
            if name.ends_with('+') {
                return Err(self.err(ErrorKind::InvalidValue, format!("A wildcard interface ({}) is not allowed in this context", name)));
            }
            let nets = self.get_interface_nets(name);
            self.push_command(chain, &format!("for dest in {}; do", nets), "done", ends);
            return Ok(vec![Match::d("$dest")]);
        }
        if restriction & (POSTROUTE_RESTRICT | OUTPUT_RESTRICT) != 0 && !self.zones.port_to_bridge(name).is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, format!("Bridge Port ({}) not allowed in OUTPUT or POSTROUTING rules", name)));
        }
        if restriction & INPUT_RESTRICT != 0 && restriction & ALL_RESTRICT != ALL_RESTRICT {
            return Err(self.err(ErrorKind::InvalidValue, format!("Destination Interface ({}) not allowed when the destination zone is the firewall", name)));
        }
        if restriction & DESTIFACE_DISALLOW != 0 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Destination Interface ({}) not allowed in the {} OUTPUT chain", name, self.chains.get(chain).table.name())));
        }
        if !iiface.is_empty() {
            let bridge = self.zones.port_to_bridge(name);
            if !bridge.is_empty() && bridge != self.zones.source_port_to_bridge(iiface) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Source interface ({}) is not a port on the same bridge as the destination interface ( {} )", iiface, name)));
            }
        }
        self.chains.get_mut(chain).restriction |= restriction;
        self.imatch_dest_dev(diface)
    }
}

impl Chains {
    /// Next exclusion chain name for a table.
    // Perl: Chains.pm::newexclusionchain
    pub fn new_exclusion_name(&mut self, t: Table) -> String {
        let v = self.next_seq(t.name()) - 1;
        format!("~excl{}", v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolate() {
        assert_eq!(isolate_interface(Family::Ipv4, "eth0"), ("eth0".into(), "".into()));
        assert_eq!(isolate_interface(Family::Ipv4, "eth0:1.2.3.4"), ("eth0".into(), "1.2.3.4".into()));
        assert_eq!(isolate_interface(Family::Ipv4, "10.0.0.0/8"), ("".into(), "10.0.0.0/8".into()));
        assert_eq!(isolate_interface(Family::Ipv4, "0.0.0.0/0"), ("".into(), "0.0.0.0/0".into()));
        assert_eq!(isolate_interface(Family::Ipv6, "::/0"), ("".into(), "::/0".into()));
        assert_eq!(isolate_interface(Family::Ipv6, "eth0:[fe80::1]"), ("eth0".into(), "fe80::1".into()));
        assert_eq!(isolate_interface(Family::Ipv6, "eth0"), ("eth0".into(), "".into()));
    }

    #[test]
    fn network_lists() {
        assert_eq!(handle_network_list("a,b!c,d", "SOURCE").unwrap(), ("a,b".to_string(), "c,d".to_string()));
        assert_eq!(handle_network_list("!c", "SOURCE").unwrap(), ("".to_string(), "c".to_string()));
        assert!(handle_network_list("a!b!c", "DEST").is_err());
    }
}

/// Split a rule whose port list has more than 15 ports.
// Perl: Chains.pm::handle_port_list
fn handle_port_list(rule: &str, dport: bool, first: &str, ports: &str, rest: &str, out: &mut Vec<String>) {
    let sports = crate::domatch::re(r"^(.* --sports\s+)([^ ]+)(.*)$");
    if ports.matches([',', ':']).count() + 1 > 15 {
        // split '([,:])'
        let mut toks: std::collections::VecDeque<(String, String)> = std::collections::VecDeque::new();
        let mut cur = String::new();
        for ch in ports.chars() {
            if ch == ',' || ch == ':' {
                toks.push_back((std::mem::take(&mut cur), ch.to_string()));
            } else {
                cur.push(ch);
            }
        }
        toks.push_back((cur, String::new()));
        while !toks.is_empty() {
            let mut count = 0;
            let mut newports = String::new();
            while let Some((port, sep)) = toks.pop_front() {
                count += 1;
                if count == 15 {
                    if sep == ":" {
                        toks.push_front((port, sep));
                        newports.pop();
                    } else {
                        newports.push_str(&port);
                    }
                    break;
                }
                newports.push_str(&port);
                newports.push_str(&sep);
            }
            let newrule = format!("{}{}{}", first, newports, rest);
            match sports.captures(&newrule).filter(|_| dport) {
                Some(c) => handle_port_list(&newrule, false, &c[1], &c[2], &c[3], out),
                None => out.push(newrule),
            }
        }
    } else if let Some(c) = sports.captures(rule).filter(|_| dport) {
        handle_port_list(rule, false, &c[1], &c[2], &c[3], out);
    } else {
        out.push(rule.to_string());
    }
}
