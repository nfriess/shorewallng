// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `expand_rule`: the uniform way to generate rules from SOURCE, DEST and ORIGINAL DEST
//! (Perl: Chains.pm::expand_rule, expand_rule1, handle_exclusion and helpers).
//!
//! A rule's SOURCE and DEST give an interface and a list of networks each,
//! possibly with exclusions (`!`), and ORIGINAL DEST a list of addresses.
//! [`RuleBuilder::expand_rule`] turns them into one rule per combination,
//! with an exclusion chain where the exclusions need one, the log rule, and
//! the shell commands (`for address in ...`) around rules that need
//! run-time addresses (the `detect` interface addresses and run-time
//! variables). Port lists longer than multiport allows are split
//! ([`RuleBuilder::add_rule_expandports`]).

use crate::config::values::TcEnabled;
use crate::config::capabilities::Cap;
use crate::config::columns::given_owned;
use super::logging::{LogJump, LogRule};
use super::{ChainId, Chains, Jump, Match, MatchSeq, OptFlags, Parsed, Restriction, Table, To};
use crate::ruleset::RuleBuilder;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use regex_lite::Regex;

/// Arguments of `expand_rule` (Perl passes a long positional list).
#[derive(Debug, Clone)]
pub struct ExpandArgs {
    pub chain: ChainId,
    /// Determines what to do with interface names in SOURCE or DEST.
    pub restriction: Restriction,
    /// Matches that go at the front of the rule.
    pub prerule: Vec<Match>,
    /// Caller's matches that don't depend on SOURCE, DEST and ORIGINAL DEST.
    pub rule: Vec<Match>,
    /// SOURCE, DEST and ORIGINAL DEST; `None` when not given. An empty
    /// value is none too, and so is a `-` left inside a value: after the
    /// zone of `$FW:-` or `zone:-` (stoppedrules, mangle, conntrack) or as
    /// an element of a parenthesised list ([`expand_rule`]).
    ///
    /// [`expand_rule`]: crate::ruleset::RuleBuilder::expand_rule
    pub source: Option<String>,
    pub dest: Option<String>,
    pub origdest: Option<String>,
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

impl ExpandArgs {
    /// Arguments for a rule in `chain`, everything else empty.
    pub fn new(chain: ChainId) -> ExpandArgs {
        ExpandArgs {
            chain,
            restriction: Restriction::empty(),
            prerule: Vec::new(),
            rule: Vec::new(),
            source: None,
            dest: None,
            origdest: None,
            target: String::new(),
            loglevel: String::new(),
            disposition: String::new(),
            exceptionrule: Vec::new(),
            usergenerated: false,
            logname: String::new(),
            device: String::new(),
            classid: String::new(),
        }
    }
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
    if family == Family::Ipv4 {
        if let Some(c) = static_re!(r"^(.+?):(.+)$").captures(spec) {
            return (c[1].to_string(), c[2].to_string());
        }
        if static_re!(r"^!?(?:\+|&|~|%|\^|\d+\.|.+\..+\.)").is_match(spec) {
            return (String::new(), spec.to_string());
        }
        return (spec.to_string(), String::new());
    }
    let spec = spec.replace('<', "[").replace('>', "]");
    if let Some(c) = static_re!(r"^(.+?):(\[(?:.+),\[(?:.+)\])$").captures(&spec) {
        let n = if source { c[2].to_string() } else { c[2].replacen("]-[", "-", 1) };
        return (c[1].to_string(), n);
    }
    let pats: [&Regex; 4] = [
        static_re!(r"^(.+?):\[(.+)\]\s*$"),
        static_re!(r"^(.+?):(!?\+.+)$"),
        if source { static_re!(r"^(.+?):(!?[&%~].+)$") } else { static_re!(r"^(.+?):(!?[&%].+)$") },
        static_re!(r"^(.+?):(\[.+\]/(?:\d+))\s*$"),
    ];
    for p in pats {
        if let Some(c) = p.captures(&spec) {
            let n = if source { c[2].replacen("]-[", "-", 1) } else { c[2].to_string() };
            return (c[1].to_string(), n);
        }
    }
    if spec.contains(':') {
        if static_re!(r"^\[(?:.+),\[(?:.+)\]$").is_match(&spec) {
            return (String::new(), spec);
        }
        if let Some(c) = static_re!(r"^\[(.+)\]$").captures(&spec) {
            return (String::new(), c[1].replacen("]-[", "-", 1));
        }
        return (String::new(), spec);
    }
    let netre = if source { static_re!(r"(?:\+|&|%|~|\..*\.)") } else { static_re!(r"(?:\+|&|\..*\.)") };
    if netre.is_match(&spec) || static_re!(r"^!?\^").is_match(&spec) {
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

/// One expansion of a rule (one SOURCE and one DEST) while `expand_rule1`
/// builds it (Perl: the locals of Chains.pm::expand_rule1).
struct Expansion {
    chain: ChainId,
    table: Table,
    restriction: Restriction,
    /// The caller's matches, then those of the interfaces, the original
    /// destination and the exclusion mark.
    rule: Vec<Match>,
    loglevel: String,
    logtag: String,
    /// The primitive part of the target.
    disposition: String,
    /// The disposition named in log prefixes (`reject` is `REJECT`).
    disposition_log: String,
    basictarget: String,
    /// The chain the rule jumps to, when the target is a chain.
    targetref: Option<ChainId>,
    iiface: String,
    inets: String,
    iexcl: String,
    diface: String,
    dnets: String,
    dexcl: String,
    onets: String,
    oexcl: String,
    /// The match of a trivial source exclusion.
    sprerule: Vec<Match>,
    /// The match of a trivial destination exclusion.
    dprerule: Vec<Match>,
    /// A source network is a MAC address.
    mac: bool,
    /// The run-time loops and conditionals opened for the rule.
    ends: Vec<String>,
}

impl RuleBuilder<'_> {
    fn chain_name_of(&self, c: ChainId) -> String {
        self.chains.get(c).name.clone()
    }

    fn net_list(&self, list: &str) -> Vec<String> {
        // DNS names were resolved by validate_net already; keep groups together
        split_host_list(list, false).unwrap_or_else(|_| list.split(',').map(str::to_string).collect())
    }

    /// Source network match (Perl: match_source_net), recording MAC usage.
    fn src_match(&mut self, net: &str, restriction: Restriction, mac: &mut bool) -> Result<Vec<Match>> {
        let t = self.match_net(net, restriction, true, Some(mac))?;
        self.merge_matches(&t.into())
    }

    /// Destination network match (Perl: match_dest_net).
    fn dst_match(&mut self, net: &str, restriction: Restriction) -> Result<Vec<Match>> {
        let t = self.match_net(net, restriction, false, None)?;
        self.merge_matches(&t.into())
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
        let dports = static_re!(r"^(.* --dports\s+)([^ ]+)(.*)$");
        let sports = static_re!(r"^(.* --sports\s+)([^ ]+)(.*)$");
        let ports = static_re!(r"^(.* --ports\s+)([^ ]+)(.*)$");
        let icmp = static_re!(r"^(.* --icmp(?:v6)?-type\s*)([^ ]+)(.*)$");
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
        if pieces.len() == 1 {
            // nothing to split: the matches, then the target (which may be
            // iptables text of the configuration, as with IPTABLES())
            let mut seq = MatchSeq::from(matches);
            if !target.is_empty() {
                seq.push_text(&format!("-j {}", target));
            }
            let parsed = seq.merge(self.chains.kludgefree)?;
            return self.add_parsed(chain, parsed);
        }
        // a long port list or an ICMP type list: each piece has the matches
        // with the values that the split changed
        for p in pieces {
            let seq = split_piece(&matches, &p).unwrap_or_else(|| MatchSeq::text(&p));
            let parsed = seq.merge(self.chains.kludgefree)?;
            self.add_parsed(chain, parsed)?;
        }
        Ok(())
    }

    /// Add a rule with its matches and its jump, if any.
    fn add_parsed(&mut self, chain: ChainId, parsed: Parsed) -> Result<()> {
        match parsed.jump {
            Some((j, t, o)) => {
                let tgt = if o.is_empty() { t } else { format!("{} {}", t, o) };
                self.chains.add_ijump(chain, j, To::Name(&tgt), parsed.matches)?;
            }
            None => {
                self.chains.add_ijump(chain, Jump::None, To::Name(""), parsed.matches)?;
            }
        }
        Ok(())
    }

    /// Perl: Chains.pm::expand_rule
    pub fn expand_rule(&mut self, a: ExpandArgs) -> Result<Option<String>> {
        if self.chains.get(a.chain).complete {
            return Ok(None);
        }
        let paren = static_re!(r"\(.+\)");
        let unparen = |s: &str| -> String {
            if let Some(c) = static_re!(r"^(.+?):\((.+)\)$").captures(s) {
                format!("{}:{}", &c[1], &c[2])
            } else if let Some(c) = static_re!(r"^\((.+)\)$").captures(s) {
                c[1].to_string()
            } else {
                s.to_string()
            }
        };
        // a parenthesised list: one expansion per element (an empty element
        // is `-`, split_list3); an empty or `-` value is none
        let list = |v: &Option<String>, kind: &str| -> Result<Vec<Option<String>>> {
            let one = |v: &str| Some(unparen(v)).filter(|v| !v.is_empty()).and_then(given_owned);
            match v.as_deref() {
                Some(t) if paren.is_match(t) => Ok(crate::config::columns::split_list3(t, kind)?.iter().map(|e| one(e)).collect()),
                Some(t) => Ok(vec![one(t)]),
                None => Ok(vec![None]),
            }
        };
        let sources = list(&a.source, "SOURCE")?;
        let dests = list(&a.dest, "DEST")?;
        let origdest = a.origdest.clone().filter(|o| !o.is_empty()).and_then(given_owned);
        let mut result = None;
        for s in &sources {
            for d in &dests {
                let mut b = a.clone();
                b.source = s.clone();
                b.dest = d.clone();
                b.origdest = origdest.clone();
                if let Some(r) = self.expand_rule1(b)? {
                    let tc = self.cx.cfg.conf.tc_enabled.value;
                    if !a.device.is_empty() && a.device != r && matches!(tc, TcEnabled::Internal | TcEnabled::Shared) {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Class Id {} is not associated with device {}", a.classid, r)));
                    }
                    result = Some(r);
                }
            }
        }
        Ok(result)
    }

    /// One SOURCE and one DEST: the target and log level, the interfaces,
    /// the networks and exclusions, then the rules (in an exclusion chain
    /// when the exclusion is not trivial). Returns the destination
    /// interface, if any.
    // Perl: Chains.pm::expand_rule1
    fn expand_rule1(&mut self, a: ExpandArgs) -> Result<Option<String>> {
        let Some(mut x) = self.expansion(&a)? else {
            return Ok(None);
        };
        self.expansion_interfaces(&a, &mut x)?;
        self.expansion_networks(&mut x)?;
        let returns = x.disposition == "RETURN" || x.disposition == "CONTINUE";
        if (!x.iexcl.is_empty() || !x.dexcl.is_empty() || !x.oexcl.is_empty()) && returns {
            self.mark_exclusions(&mut x)?;
        }
        if returns {
            x.oexcl.clear();
        }
        if !x.iexcl.is_empty() || !x.dexcl.is_empty() || !x.oexcl.is_empty() {
            self.exclusion_chain(&a, &mut x)?;
        } else {
            self.expand_networks(&a, &mut x)?;
            if x.mac {
                self.chains.get_mut(x.chain).restriction |= Restriction::INPUT;
            }
        }
        self.pop_commands(x.chain, &mut x.ends);
        Ok(if x.diface.is_empty() { None } else { Some(x.diface) })
    }

    /// The target and the log level of one expansion; None when the rule
    /// only logs and its level is `none`.
    fn expansion(&self, a: &ExpandArgs) -> Result<Option<Expansion>> {
        let chain = a.chain;
        let table = self.chains.get(chain).table;
        let mut loglevel = a.loglevel.clone();
        let mut logtag = String::new();
        let disposition = a.disposition.split_whitespace().next().unwrap_or("").to_string();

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
                loglevel = self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &lvl, None)?;
                logtag = tag.unwrap_or_default();
            }
        } else if disposition == "LOG" && !a.usergenerated {
            return Err(self.err(ErrorKind::Missing, "LOG requires a level"));
        }
        Ok(Some(Expansion {
            chain,
            table,
            restriction: a.restriction,
            rule: a.rule.clone(),
            loglevel,
            logtag,
            disposition_log: if disposition == "reject" { "REJECT".to_string() } else { disposition.clone() },
            disposition,
            basictarget,
            targetref,
            iiface: String::new(),
            inets: String::new(),
            iexcl: String::new(),
            diface: String::new(),
            dnets: String::new(),
            dexcl: String::new(),
            onets: String::new(),
            oexcl: String::new(),
            sprerule: Vec::new(),
            dprerule: Vec::new(),
            mac: false,
            ends: Vec::new(),
        }))
    }

    /// The source and destination interfaces and the original destination:
    /// their matches, and the networks left to expand.
    fn expansion_interfaces(&mut self, a: &ExpandArgs, x: &mut Expansion) -> Result<()> {
        let family = self.cx.family;
        // source interface
        if let Some(source) = &a.source {
            (x.iiface, x.inets) = isolate_interface(family, source);
        }
        if !x.iiface.is_empty() {
            let m = self.verify_source_interface(&x.iiface, x.restriction, x.chain, &mut x.ends)?;
            x.rule.extend(m);
        }
        // destination interface
        if let Some(dest) = &a.dest {
            if x.restriction.contains(Restriction::PREROUTE) && dest.starts_with("detect:") {
                let m = self.detect_addresses(x.chain, &dest["detect:".len()..], &mut x.ends, "-d")?;
                x.rule.extend(m);
            } else if dest.starts_with('$') {
                x.dnets = dest.clone();
            } else {
                (x.diface, x.dnets) = isolate_dest(family, dest);
            }
        }
        if !x.diface.is_empty() {
            let m = self.verify_dest_interface(&x.diface, x.restriction, x.chain, &x.iiface, &mut x.ends)?;
            x.rule.extend(m);
        }
        // original destination
        if let Some(origdest) = &a.origdest {
            (x.onets, x.oexcl) = self.handle_original_dest(origdest, x.chain, &mut x.rule, &mut x.ends)?;
        }
        Ok(())
    }

    /// Split the networks from their exclusions; a single excluded source
    /// or destination network is a negated match (a trivial exclusion).
    fn expansion_networks(&mut self, x: &mut Expansion) -> Result<()> {
        let allip = self.cx.family.allip().to_string();
        let mut trivial_i = false;
        let mut trivial_d = false;
        if !x.inets.is_empty() {
            let (n, e) = handle_network_list(&x.inets, "SOURCE")?;
            x.inets = n;
            x.iexcl = e;
            if x.inets.is_empty() && !x.iexcl.starts_with("+[") && (x.iiface.is_empty() || !x.restriction.contains(Restriction::POSTROUTE)) {
                let l = split_host_list(&x.iexcl, true)?;
                if l.len() == 1 {
                    x.sprerule = self.src_match(&format!("!{}", x.iexcl), x.restriction, &mut x.mac)?;
                    x.iexcl.clear();
                    trivial_i = true;
                }
            }
        }
        if !x.dnets.is_empty() {
            let (n, e) = handle_network_list(&x.dnets, "DEST")?;
            x.dnets = n;
            x.dexcl = e;
            if x.dnets.is_empty() && !x.dexcl.starts_with("+[") {
                let l = split_host_list(&x.dexcl, true)?;
                if l.len() == 1 {
                    x.dprerule = self.dst_match(&format!("!{}", x.dexcl), x.restriction)?;
                    x.dexcl.clear();
                    trivial_d = true;
                }
            }
        }
        if x.inets.is_empty() {
            x.inets = allip.clone();
        }
        if x.dnets.is_empty() {
            x.dnets = allip.clone();
        }
        if x.onets.is_empty() {
            x.onets = allip.clone();
        }
        if x.restriction == Restriction::POSTROUTE && !x.iiface.is_empty() && (x.inets != allip || !x.iexcl.is_empty() || trivial_i) {
            return Err(self.err(ErrorKind::InvalidValue, "SOURCE interface may not be specified with a source IP address in the POSTROUTING chain"));
        }
        if x.restriction == Restriction::PREROUTE && !x.diface.is_empty() && (x.dnets != allip || !x.dexcl.is_empty() || trivial_d) {
            return Err(self.err(ErrorKind::InvalidValue, "DEST interface may not be specified with a destination IP address in the PREROUTING chain"));
        }
        Ok(())
    }

    /// Exclusion in a RETURN or CONTINUE rule: mark the excluded packets and
    /// make the rule match only unmarked ones.
    // Perl: Chains.pm::handle_exclusion
    fn mark_exclusions(&mut self, x: &mut Expansion) -> Result<()> {
        let chain = x.chain;
        if x.table != Table::Mangle {
            self.require_capability(Cap::MarkAnywhere, "Exclusion in ACCEPT+/CONTINUE/NONAT rules", true)?;
        }
        if x.rule.iter().any(|m| m.module_name() == Some("mark")) && !self.chains.kludgefree {
            return Err(self.err(ErrorKind::Capability, "Exclusion in ACCEPT+/CONTINUE/NONAT rules requires the Multiple Match capability in your kernel and iptables"));
        }
        let em = self.cx.cfg.conf.globals.exclusion_mask;
        self.chains.add_ijump(chain, Jump::J, To::Name(&format!("MARK --and-mark {}", crate::domatch::in_hex(em ^ 0xffffffff))), Vec::new())?;
        let exclude = format!("MARK --or-mark {}", crate::domatch::in_hex(em));
        for e in self.net_list(&x.iexcl).into_iter().filter(|e| !e.is_empty()) {
            let cond = self.conditional_rule(chain, &e)?;
            let m = self.src_match(&e, x.restriction, &mut x.mac)?;
            self.add_rule_expandports(chain, &exclude, m)?;
            if cond {
                self.conditional_rule_end(chain);
            }
        }
        for e in self.net_list(&x.dexcl).into_iter().filter(|e| !e.is_empty()) {
            let cond = self.conditional_rule(chain, &e)?;
            let m = self.dst_match(&e, x.restriction)?;
            self.add_rule_expandports(chain, &exclude, m)?;
            if cond {
                self.conditional_rule_end(chain);
            }
        }
        for e in self.net_list(&x.oexcl).into_iter().filter(|e| !e.is_empty()) {
            let cond = self.conditional_rule(chain, &e)?;
            let m = self.match_orig_dest(&e)?;
            self.add_rule_expandports(chain, &exclude, m)?;
            if cond {
                self.conditional_rule_end(chain);
            }
        }
        x.rule.push(Match::module("mark", format!("--mark 0/{}", crate::domatch::in_hex(em))));
        x.iexcl.clear();
        x.dexcl.clear();
        Ok(())
    }

    /// A non-trivial exclusion: jump to a new chain for every network, return
    /// from it for the excluded ones, and log and jump to the target there.
    fn exclusion_chain(&mut self, a: &ExpandArgs, x: &mut Expansion) -> Result<()> {
        let chain = x.chain;
        let restriction = x.restriction;
        let echain_name = self.chains.new_exclusion_name(x.table);
        let echain = self.chains.new_chain(x.table, &echain_name)?;
        self.chains.set_optflags(echain, OptFlags::DONT_MOVE);
        for onet in self.net_list(&x.onets) {
            let cond1 = self.conditional_rule(chain, &onet)?;
            let onet_match = self.match_orig_dest(&onet)?;
            for inet in self.net_list(&x.inets) {
                let cond2 = self.conditional_rule(chain, &inet)?;
                let source_match = self.src_match(&inet, restriction, &mut x.mac)?;
                for dnet in self.net_list(&x.dnets) {
                    let mut m: Vec<Match> = a.prerule.clone();
                    m.extend(source_match.clone());
                    m.extend(x.sprerule.clone());
                    m.extend(self.dst_match(&dnet, restriction)?);
                    m.extend(x.dprerule.clone());
                    m.extend(onet_match.clone());
                    m.extend(x.rule.clone());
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
        for e in self.net_list(&x.iexcl).into_iter().filter(|e| !e.is_empty()) {
            let cond = self.conditional_rule(echain, &e)?;
            let m = self.src_match(&e, restriction, &mut x.mac)?;
            self.add_rule_expandports(echain, "RETURN", m)?;
            if cond {
                self.conditional_rule_end(echain);
            }
        }
        for e in self.net_list(&x.dexcl).into_iter().filter(|e| !e.is_empty()) {
            let cond = self.conditional_rule(echain, &e)?;
            let m = self.dst_match(&e, restriction)?;
            self.add_rule_expandports(echain, "RETURN", m)?;
            if cond {
                self.conditional_rule_end(echain);
            }
        }
        for e in self.net_list(&x.oexcl).into_iter().filter(|e| !e.is_empty()) {
            let cond = self.conditional_rule(echain, &e)?;
            let m = self.match_orig_dest(&e)?;
            self.add_rule_expandports(echain, "RETURN", m)?;
            if cond {
                self.conditional_rule_end(echain);
            }
        }
        // log rule and final rule in the exclusion chain
        if !x.loglevel.is_empty() {
            let cname = self.chain_name_of(chain);
            self.chains.log_irule_limit(&mut self.cx.here(), echain, &LogRule::new(&x.loglevel, &cname, &x.disposition_log, &x.logtag), Vec::new())?;
        }
        match x.targetref {
            Some(t) => {
                self.chains.add_ijump(echain, Jump::J, To::Chain(t), a.exceptionrule.clone())?;
            }
            None => {
                if x.disposition != "LOG" {
                    self.add_rule_expandports(echain, &a.target, a.exceptionrule.clone())?;
                }
            }
        }
        Ok(())
    }

    /// One rule (and its log rule) for each original destination, source
    /// and destination network.
    fn expand_networks(&mut self, a: &ExpandArgs, x: &mut Expansion) -> Result<()> {
        let chain = x.chain;
        let restriction = x.restriction;
        let targetref = x.targetref;
        for onet in self.net_list(&x.onets) {
            let cond1 = self.conditional_rule(chain, &onet)?;
            let onet_match = self.match_orig_dest(&onet)?;
            for inet in self.net_list(&x.inets) {
                let cond2 = self.conditional_rule(chain, &inet)?;
                let source_match = self.src_match(&inet, restriction, &mut x.mac)?;
                for dnet in self.net_list(&x.dnets) {
                    let dest_match = self.dst_match(&dnet, restriction)?;
                    let mut matches: Vec<Match> = Vec::new();
                    matches.extend(source_match.clone());
                    matches.extend(x.sprerule.clone());
                    matches.extend(dest_match);
                    matches.extend(x.dprerule.clone());
                    matches.extend(onet_match.clone());
                    matches.extend(x.rule.clone());
                    let cond3 = self.conditional_rule(chain, &dnet)?;
                    let mut pm = a.prerule.clone();
                    pm.extend(matches.clone());

                    if x.loglevel.is_empty() || a.usergenerated {
                        self.add_target_jump(chain, targetref, &a.target, pm)?;
                    } else if x.disposition == "LOG" || x.disposition == "COUNT" {
                        let cname = self.chain_name_of(chain);
                        self.chains.log_irule_limit(&mut self.cx.here(), chain, &LogRule::new(&x.loglevel, &cname, &x.disposition_log, &x.logtag), pm)?;
                    } else if !a.logname.is_empty() || x.basictarget == "RETURN" {
                        let ln = if a.logname.is_empty() { self.chain_name_of(chain) } else { a.logname.clone() };
                        self.chains.log_irule_limit(&mut self.cx.here(), chain, &LogRule::new(&x.loglevel, &ln, &x.disposition, &x.logtag), pm)?;
                        self.add_target_jump(chain, targetref, &a.target, matches)?;
                    } else {
                        let lc = self.chains.logchain(&mut self.cx.here(), chain, &LogJump { level: &x.loglevel, tag: &x.logtag, exceptionrule: &a.exceptionrule, disposition: &x.disposition, target: &a.target })?;
                        // Perl: add_expanded_jump( ..., $terminating{$basictarget} || $targetref->{complete}, ... )
                        let goto = self.chains.goto_ok && (self.chains.terminating.contains(&x.basictarget) || targetref.is_some_and(|t| self.chains.get(t).complete));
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
        Ok(())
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
        let nil = crate::rtvars::nilip(self.cx.family);
        let interfaces: Vec<&str> = list.split_whitespace().collect();
        let mk = |v: String| if flag == "-d" { Match::d(v) } else { Match::conntrack("--ctorigdst", false, v) };
        if interfaces.len() > 1 {
            let mut l = String::new();
            let mut optional = false;
            for i in &interfaces {
                optional |= self.cx.zones.known_interface(i).is_some_and(|x| self.iface_optional(&x));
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
            if self.cx.zones.known_interface(i).is_some_and(|x| self.iface_optional(&x)) {
                self.push_command(chain, &format!("if [ {} != {} ]; then", variable, nil), "fi", ends);
            }
            Ok(vec![mk(variable)])
        }
    }

    /// Returns (networks, exclusions) of the ORIGINAL DEST column; may add matches to `rule`.
    // Perl: Chains.pm::handle_original_dest
    fn handle_original_dest(&mut self, origdest: &str, chain: ChainId, rule: &mut Vec<Match>, ends: &mut Vec<String>) -> Result<(String, String)> {
        if !self.cx.cfg.caps.feature(Cap::ConntrackMatch) {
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
    pub fn match_orig_dest(&mut self, net: &str) -> Result<Vec<Match>> {
        if net == self.cx.family.allip() || !self.cx.cfg.caps.feature(Cap::ConntrackMatch) {
            return Ok(Vec::new());
        }
        let (invert, n) = match net.strip_prefix('!') {
            Some(n) => (true, n),
            None => (false, net),
        };
        let v = if let Some(i) = n.strip_prefix('&') {
            self.record_runtime_address('&', i)?
        } else {
            let ip = crate::ipaddrs::IpCtx::new(self.cx.family, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
            ip.validate_net(n, true)?.to_string()
        };
        if invert {
            Ok(vec![Match::conntrack("--ctorigdst", true, v)])
        } else if v == self.cx.family.allip() {
            Ok(Vec::new())
        } else {
            Ok(vec![Match::conntrack("--ctorigdst", false, v)])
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
    fn verify_source_interface(&mut self, iiface: &str, restriction: Restriction, chain: ChainId, ends: &mut Vec<String>) -> Result<Vec<Match>> {
        let name = iiface.strip_prefix('!').unwrap_or(iiface);
        self.check_interface_name(name)?;
        if self.cx.zones.known_interface(name).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", name)));
        }
        if restriction.contains(Restriction::POSTROUTE) {
            // an interface in the SOURCE column of the snat file
            if self.cx.zones.known_interface(name).is_some_and(|i| i.opt("port") != 0) {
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
        if restriction.contains(Restriction::OUTPUT) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Source Interface ({}) not allowed when the SOURCE is the firewall", name)));
        }
        self.chains.get_mut(chain).restriction |= restriction;
        self.imatch_source_dev(iiface)
    }

    // Perl: Chains.pm::verify_dest_interface
    fn verify_dest_interface(&mut self, diface: &str, restriction: Restriction, chain: ChainId, iiface: &str, ends: &mut Vec<String>) -> Result<Vec<Match>> {
        let name = diface.strip_prefix('!').unwrap_or(diface);
        self.check_interface_name(name)?;
        if self.cx.zones.known_interface(name).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", name)));
        }
        if restriction.contains(Restriction::PREROUTE) {
            // dest interface: must use the routing table
            if restriction.contains(Restriction::DESTIFACE_DISALLOW) {
                return Err(self.err(ErrorKind::InvalidValue, "A DEST interface is not permitted in the PREROUTING chain"));
            }
            if self.cx.zones.known_interface(name).is_some_and(|i| i.opt("port") != 0) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Bridge port ({}) not allowed", name)));
            }
            if name.ends_with('+') {
                return Err(self.err(ErrorKind::InvalidValue, format!("A wildcard interface ({}) is not allowed in this context", name)));
            }
            let nets = self.get_interface_nets(name);
            self.push_command(chain, &format!("for dest in {}; do", nets), "done", ends);
            return Ok(vec![Match::d("$dest")]);
        }
        if restriction.intersects(Restriction::POSTROUTE | Restriction::OUTPUT) && !self.cx.zones.port_to_bridge(name).is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, format!("Bridge Port ({}) not allowed in OUTPUT or POSTROUTING rules", name)));
        }
        if restriction.contains(Restriction::INPUT) && !restriction.contains(Restriction::ALL) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Destination Interface ({}) not allowed when the destination zone is the firewall", name)));
        }
        if restriction.contains(Restriction::DESTIFACE_DISALLOW) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Destination Interface ({}) not allowed in the {} OUTPUT chain", name, self.chains.get(chain).table.name())));
        }
        if !iiface.is_empty() {
            let bridge = self.cx.zones.port_to_bridge(name);
            if !bridge.is_empty() && bridge != self.cx.zones.source_port_to_bridge(iiface) {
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

/// Split a rule whose port list has more than 15 ports.
/// The matches of one piece of a split rule: `piece` is the text of
/// `matches` (then `-j target`) with some values changed, word for word.
/// `None` when a change is not inside a value (the piece is then read as
/// text).
fn split_piece(matches: &[Match], piece: &str) -> Option<MatchSeq> {
    let words: Vec<&str> = piece.split_whitespace().collect();
    let mut at = 0;
    let mut seq = MatchSeq::new();
    for m in matches {
        let mut t = String::new();
        super::emit::format_match(m, &mut t);
        let n = t.split_whitespace().count();
        let new = words.get(at..at + n)?;
        at += n;
        if t.split_whitespace().eq(new.iter().copied()) {
            seq.push(m.clone());
            continue;
        }
        // the option's own words, then its value
        let (head, rebuilt): (usize, Box<dyn Fn(String) -> Match>) = match m {
            Match::Header { opt, invert, .. } => (1 + usize::from(*invert), Box::new(move |v| Match::header(*opt, format!("{}{}", if *invert { "! " } else { "" }, v)))),
            Match::Conntrack { field, invert, .. } => (3 + usize::from(*invert), Box::new(move |v| Match::Conntrack { field: field.clone(), invert: *invert, value: v })),
            _ => match m.module_name() {
                Some(module) if !module.is_empty() => (2, Box::new(move |v| Match::module(module, v))),
                _ => return None,
            },
        };
        if !t.split_whitespace().take(head).eq(new[..head.min(n)].iter().copied()) || head > n {
            return None;
        }
        seq.push(rebuilt(new[head..].join(" ")));
    }
    // the target
    seq.push_text(&words[at..].join(" "));
    Some(seq)
}

// Perl: Chains.pm::handle_port_list
fn handle_port_list(rule: &str, dport: bool, first: &str, ports: &str, rest: &str, out: &mut Vec<String>) {
    let sports = static_re!(r"^(.* --sports\s+)([^ ]+)(.*)$");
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
