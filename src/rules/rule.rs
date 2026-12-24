// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! One rule of the rules/blrules files, or of a macro or action body
//! (`process_rule` and its helpers).
//!
//! The matches of the columns are built as typed matches and collected with
//! the iptables text of the configuration (after `;;`) in a [`MatchSeq`],
//! which is merged when the rule is expanded: repeated options are merged
//! as `crate::chains::matches` describes.

use crate::config::capabilities::Cap;
use super::targets::TargetType;
use super::raw::ConntrackCols;
use crate::config::values::Optimize;
use super::*;
use super::actions::Invocation;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, ChainId, Jump, Match, MatchSeq, Restriction, Table, To};
use crate::ruleset::RuleBuilder;
use crate::config::columns::given;
use crate::domatch::numeric_value;
use crate::zones::ZoneType;

/// A zone's name and type.
#[derive(Debug, Clone)]
pub struct ZoneRef {
    pub name: String,
    pub ztype: ZoneType,
    pub bridge: String,
    pub destonly: bool,
}

/// One rule while [`RuleBuilder::process_rule`] builds it: the columns, the
/// decoded ACTION and what each step adds.
struct RuleWork {
    /// The columns. SOURCE, DEST, PROTO, DPORT, ORIGDEST and HELPER change
    /// as the rule is built.
    c: Cols,
    /// The ACTION column as written.
    target: String,
    /// What the rule jumps to; changes as the ACTION is decoded.
    action: String,
    loglevel: String,
    basictarget: String,
    param: String,
    /// The parameter a macro hands to its body.
    current_param: String,
    actiontype: TargetType,
    /// The rule came from IPTABLES or IP6TABLES.
    usergenerated: bool,
    /// The disposition named in log messages.
    log_action: String,
    optimize: Optimize,
    section: Option<Section>,
    blacklist: bool,
    /// The rule is in an action or inline body.
    inchain: bool,
    /// The action whose body holds the rule, or "".
    inaction: String,
    chainref: Option<ChainId>,
    chain: String,
    /// The matches built so far.
    rule_s: MatchSeq,
    /// The caller's matches.
    matches_s: MatchSeq,
    matches1: Vec<Match>,
    /// The inline matches (iptables text), without the early ones.
    raw_matches: String,
    /// The early matches (inline matches that start with `+`).
    prerule: String,
    exceptionrule: Vec<Match>,
    /// The zones of a rule outside an action (`None`: none given).
    sourcezone: Option<String>,
    destzone: Option<String>,
    sourceref: Option<ZoneRef>,
    destref: Option<ZoneRef>,
    restriction: Restriction,
    /// The chain of the action the rule jumps to.
    actionchain: String,
    /// The original destination port of a NAT rule.
    origdstports: Option<crate::proto::PortSpec>,
    allip: String,
}

/// The columns of a rule that sets a conntrack helper; `None` when not
/// given.
struct HelperRule<'a> {
    helper: Option<&'a str>,
    source: Option<&'a str>,
    dest: Option<&'a str>,
    proto: Option<&'a str>,
    ports: Option<&'a str>,
    sports: Option<&'a str>,
    sourceref: Option<&'a ZoneRef>,
    /// The chain of the action the rule invokes, or "".
    action_target: &'a str,
    /// The action chain the rule is in, or "".
    actionchain: &'a str,
    user: Option<&'a str>,
    /// The rule's matches.
    rule: &'a MatchSeq,
}

/// The columns of a NONAT or ACCEPT+ rule.
struct NonatRule<'a> {
    action: &'a str,
    source: Option<&'a str>,
    dest: Option<&'a str>,
    origdest: Option<&'a str>,
    sourceref: &'a ZoneRef,
    /// The action whose body holds the rule, or "".
    inaction: &'a str,
    chain: &'a str,
    loglevel: &'a str,
    log_action: &'a str,
    rule: Vec<Match>,
    wildcard: bool,
}

impl RuleBuilder<'_> {
    pub fn zone_ref(&self, name: &str) -> Option<ZoneRef> {
        self.cx.zones.find_zone(name).map(|z| ZoneRef { name: z.name.clone(), ztype: z.ztype, bridge: z.bridge.clone(), destonly: z.destonly })
    }

    /// The type of a target: `$targets{$t} || find_macro($t)`.
    pub fn actiontype(&mut self, basictarget: &str) -> TargetType {
        if let Some(t) = self.rules.targets.get(basictarget).copied().filter(|t| !t.is_empty()) {
            return t;
        }
        if self.find_macro(basictarget).is_some() {
            self.rules.targets.insert(basictarget.to_string(), TargetType::MACRO);
            return TargetType::MACRO;
        }
        TargetType::empty()
    }

    fn handle_mark(&self, target: &str, param: &str, marktype: MarkType) -> Result<String> {
        let (and_or, param) = match param.chars().next() {
            Some(c @ ('|' | '&')) => (c.to_string(), &param[1..]),
            _ => (String::new(), param),
        };
        self.require_capability(Cap::MarkAnywhere, &format!("The {} action", target), true)?;
        if param.contains('-') {
            return Err(self.err(ErrorKind::InvalidValue, "Mark Ranges are not supported in the rules file"));
        }
        let mut mark = param.to_string();
        if !mark.is_empty() {
            if marktype == MarkType::Small {
                self.verify_small_mark(&mark)?;
            } else {
                self.validate_mark(&mark)?;
            }
        } else {
            mark = self.cx.cfg.conf.globals.tc_mask.to_string();
        }
        let op = match and_or.as_str() {
            "|" => "--or-mark",
            "" => "--set-mark",
            _ => "--and-mark",
        };
        let (m, mask) = match mark.split_once('/') {
            Some((m, k)) => (m.to_string(), Some(k.to_string())),
            None => (mark.clone(), None),
        };
        Ok(match mask.filter(|k| !k.is_empty()) {
            Some(k) => format!("{} {} {}/{}", target, op, m, k),
            None => format!("{} {} {}", target, op, m),
        })
    }

    pub fn handle_nfqueue(&self, params: &str) -> Result<String> {
        self.require_capability(Cap::NfqueueTarget, "NFQUEUE Rules and Policies", false)?;
        let inv = |m: String| self.err(ErrorKind::InvalidValue, m);
        let (mut queuenum1, mut queuenum2) = (0u64, None::<u64>);
        let mut fanout = "";
        let mut bypass = String::new();
        if !params.is_empty() {
            let parts: Vec<&str> = params.splitn(3, ',').collect();
            if parts.len() > 2 {
                return Err(inv(format!("Invalid NFQUEUE parameter list ({})", params)));
            }
            let queue = parts[0];
            bypass = parts.get(1).map(|s| s.to_string()).unwrap_or_default();
            if !queue.is_empty() {
                if queue == "bypass" {
                    if !bypass.is_empty() {
                        return Err(inv(format!("Invalid NFQUEUE options (bypass,{})", bypass)));
                    }
                    return Ok("NFQUEUE --queue-bypass".into());
                }
                let (q1, q2) = match queue.split_once(':') {
                    Some((a, b)) => (a, Some(b)),
                    None => (queue, None),
                };
                if q1.is_empty() {
                    return Err(inv(format!("Invalid NFQUEUE parameter list ({})", params)));
                }
                queuenum1 = numeric_value(q1).filter(|n| *n <= 65535).ok_or_else(|| inv(format!("Invalid NFQUEUE queue number ({})", q1)))?;
                if let Some(q2) = q2.filter(|s| !s.is_empty()) {
                    let q2s = match q2.strip_suffix('c') {
                        Some(r) => {
                            fanout = " --queue-cpu-fanout";
                            r
                        }
                        None => q2,
                    };
                    let n2 = numeric_value(q2s).filter(|n| *n <= 65535 && queuenum1 < *n).ok_or_else(|| inv(format!("Invalid NFQUEUE queue number ({})", q2s)))?;
                    queuenum2 = Some(n2);
                }
            }
        }
        let bypass = if !bypass.is_empty() {
            if bypass != "bypass" {
                return Err(inv(format!("Invalid NFQUEUE option ({})", bypass)));
            }
            " --queue-bypass"
        } else {
            ""
        };
        if let Some(n2) = queuenum2 {
            if !fanout.is_empty() {
                self.require_capability(Cap::CpuFanout, "\"c\"", true)?;
            }
            Ok(format!("NFQUEUE --queue-balance {}:{}{}{}", queuenum1, n2, bypass, fanout))
        } else {
            Ok(format!("NFQUEUE --queue-num {}{}", queuenum1, bypass))
        }
    }

    /// Create and populate an AUDIT chain if it doesn't exist; return its name.
    pub fn ensure_audit_chain(&mut self, target: &str, action: Option<&str>, tgt: Option<&str>, table: Table) -> Result<String> {
        if self.chains.find(table, target).is_none() {
            let save = std::mem::take(&mut self.chains.comment);
            let r = self.chains.new_chain(table, target)?;
            let action = action.map(str::to_string).unwrap_or_else(|| target.strip_prefix("A_").unwrap_or(target).to_string());
            let tgt = tgt.filter(|t| !t.is_empty()).map(str::to_string).unwrap_or_else(|| action.clone());
            let t = format!("AUDIT --type {}", action.to_lowercase());
            self.chains.add_ijump(r, Jump::J, To::Name(&t), Vec::new())?;
            if tgt == "REJECT" {
                self.chains.add_ijump(r, Jump::G, To::Name("reject"), Vec::new())?;
            } else {
                self.chains.add_ijump(r, Jump::J, To::Name(&tgt), Vec::new())?;
            }
            self.chains.comment = save;
        }
        Ok(target.to_string())
    }

    pub fn verify_audit(&mut self, target: &str, audit: Option<&str>, tgt: Option<&str>) -> Result<String> {
        self.require_capability(Cap::AuditTarget, &format!("{} rules", target), false)?;
        self.ensure_audit_chain(target, audit, tgt, Table::Filter)
    }

    pub fn require_audit(&mut self, action: &str, audit: &str, tgt: Option<&str>) -> Result<String> {
        if audit.is_empty() || audit == "-" {
            return Ok(action.to_string());
        }
        if audit != "audit" {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid parameter ({})", audit)));
        }
        self.require_capability(Cap::AuditTarget, "audit", true)?;
        self.ensure_audit_chain(&format!("A_{}", action), Some(action), tgt, Table::Filter)
    }

    /// Fetch the inline matches of the current rule, optionally refusing `-j`.
    pub fn get_inline_matches(&self, allow_j: bool) -> Result<String> {
        let m = format!("{} ", self.rules.inline_matches);
        if !allow_j && static_re!(r"\s-j\s").is_match(&m) {
            return Err(self.err(ErrorKind::InvalidValue, "-j is only allowed when the ACTION is INLINE with no parameter"));
        }
        Ok(m)
    }

    /// INLINE rules: the target may be in the free-form part.
    /// Returns (action, basictarget, param, loglevel, raw_matches).
    pub fn handle_inline(&self, table: TargetType, tablename: &str, _action: &str, basictarget: &str, param: &str, loglevel: &str) -> Result<(String, String, String, String, String)> {
        let inline_matches = self.get_inline_matches(true)?;
        let mut raw = String::new();
        let (mut basictarget, mut param, mut loglevel) = (basictarget.to_string(), param.to_string(), loglevel.to_string());
        let action;
        if let Some(c) = static_re!(r"^(.*\s+)?-j\s+(.+) $").captures(&inline_matches) {
            if let Some(m) = c.get(1) {
                raw.push_str(m.as_str());
            }
            action = c[2].to_string();
            let target = action.split_whitespace().next().unwrap_or("").to_string();
            let tt = self.rules.builtin_target.get(&target).copied().unwrap_or_default();
            if tt.is_empty() {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown jump target ({})", action)));
            }
            if !tt.intersects(table) {
                return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET is not allowed in the {} table", target, tablename)));
            }
            if !param.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, "INLINE may not have a parameter when '-j' is specified in the free-form area"));
            }
        } else {
            raw.push_str(&inline_matches);
            if param.is_empty() {
                action = if loglevel.is_empty() { String::new() } else { "LOG".into() };
            } else {
                let (a, l) = split_action(&param)?;
                action = a;
                loglevel = l;
                let (b, p) = get_target_param(&action);
                basictarget = b;
                param = p.unwrap_or_default();
            }
        }
        Ok((action, basictarget, param, loglevel, raw))
    }

    /// Process one rule.
    pub fn process_rule(&mut self, chainref: Option<ChainId>, rule: Vec<Match>, matches1: Vec<Match>, target: &str, current_param: &str, c: Cols) -> Result<bool> {
        let save_nat = self.rules.nat_columns.clone();
        let r = self.generate_rule(chainref, rule, matches1, target, current_param, c);
        self.rules.nat_columns = save_nat;
        r
    }

    /// The steps of one rule: decode the ACTION column, expand a macro;
    /// check the target; find the zones and the chain; expand an action or
    /// inline body; build the matches; the helper and NAT parts; the filter
    /// rule. Returns false when the rule generates nothing.
    fn generate_rule(&mut self, chainref: Option<ChainId>, rule: Vec<Match>, matches1: Vec<Match>, target: &str, current_param: &str, c: Cols) -> Result<bool> {
        let mut w = self.decode_rule_action(chainref, &rule, matches1, target, current_param, c)?;
        if w.actiontype == TargetType::MACRO {
            return self.expand_rule_macro(w);
        }
        self.check_rule_action(&mut w)?;
        self.rule_target(&mut w)?;
        self.rule_zones(&mut w)?;
        if !self.rule_chain(&mut w)? {
            return Ok(false);
        }
        if w.actiontype.contains(TargetType::ACTION) {
            self.expand_rule_action(&mut w)?;
        } else if w.actiontype.contains(TargetType::INLINE) {
            return self.expand_rule_inline(w);
        }
        self.build_rule_matches(&mut w)?;
        self.rule_helper(&w)?;
        self.rule_nat(&mut w)?;
        if !w.actiontype.contains(TargetType::NATONLY) {
            self.emit_filter_rule(w)?;
        }
        Ok(true)
    }

    /// Split the ACTION column, take the inline matches (and the target of
    /// an INLINE rule) and look the target up.
    fn decode_rule_action(&mut self, chainref: Option<ChainId>, rule: &[Match], matches1: Vec<Match>, target: &str, current_param: &str, c: Cols) -> Result<RuleWork> {
        let (mut action, mut loglevel) = split_action(target)?;
        let (mut basictarget, param) = get_target_param(&action);
        let mut param = param.unwrap_or_default();
        let optimize = if c.wildcard {
            if basictarget.ends_with('!') {
                Optimize::empty()
            } else {
                self.cx.cfg.conf.optimize & (Optimize::MATRIX | Optimize::SHORT_CHAINS)
            }
        } else {
            Optimize::empty()
        };
        let section = self.rules.section;
        let rule_s = MatchSeq::from(rule.to_vec());
        let mut prerule = String::new();

        let mut inaction = String::new();
        if let Some(cr) = chainref {
            if let Some(a) = self.chains.get(cr).as_action() {
                inaction = a.action.split(':').next().unwrap_or("").to_string();
            }
        }

        let mut raw_matches;
        if basictarget == "INLINE" {
            let (a, b, p, l, r) = self.handle_inline(TargetType::FILTER_TABLE, "filter", &action, &basictarget, &param, &loglevel)?;
            action = a;
            basictarget = b;
            param = p;
            loglevel = l;
            raw_matches = r;
        } else {
            raw_matches = self.get_inline_matches(false)?;
        }
        // early matches: a `+` (after any blanks) at the start of the inline matches
        if let Some(m) = static_re!(r"^\s*\+").find(&raw_matches) {
            prerule = raw_matches[m.end()..].to_string();
            raw_matches.clear();
        }

        let actiontype = self.actiontype(&basictarget);
        if actiontype.is_empty() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown ACTION ({})", action)));
        }
        Ok(RuleWork {
            c,
            target: target.to_string(),
            action,
            loglevel,
            basictarget,
            param,
            current_param: current_param.to_string(),
            actiontype,
            usergenerated: actiontype.contains(TargetType::IPTABLES),
            log_action: String::new(),
            optimize,
            section,
            blacklist: section == Some(Section::Blacklist),
            inchain: chainref.is_some(),
            inaction,
            chainref,
            chain: String::new(),
            matches_s: rule_s.clone(),
            rule_s,
            matches1,
            raw_matches,
            prerule,
            exceptionrule: Vec::new(),
            sourcezone: None,
            destzone: None,
            sourceref: None,
            destref: None,
            restriction: Restriction::empty(),
            actionchain: String::new(),
            origdstports: None,
            allip: self.cx.family.allip().to_string(),
        })
    }

    /// A macro: process its body with the rule's columns.
    fn expand_rule_macro(&mut self, mut w: RuleWork) -> Result<bool> {
        self.rules.macro_nest += 1;
        if self.rules.macro_nest > MAX_MACRO_NEST_LEVEL {
            return Err(self.err(ErrorKind::InvalidValue, "Macro/Inline invocations nested too deeply"));
        }
        if !(w.param.is_empty() || w.param == "PARAM") {
            w.current_param = w.param.clone();
        }
        let m = self.merge_matches(&w.rule_s.then(&MatchSeq::text(&w.raw_matches)))?;
        let g = self.process_macro(&w.basictarget, w.chainref, &w.target, Invocation { matches: m, matches1: w.matches1, param: &w.current_param, c: w.c });
        self.rules.macro_nest -= 1;
        g
    }

    /// The checks that depend on the type of the target: parameters, the
    /// postfix character, and the sections NAT and HELPER rules may be in.
    fn check_rule_action(&mut self, w: &mut RuleWork) -> Result<()> {
        if w.actiontype.contains(TargetType::NFQ) {
            w.action = self.handle_nfqueue(&w.param)?;
        } else if w.actiontype.contains(TargetType::SET) {
            self.require_capability(Cap::IpsetMatch, "SET and UNSET rules", false)?;
            if w.param.is_empty() {
                return Err(self.err(ErrorKind::Missing, format!("{} rules require a set name parameter", w.action)));
            }
        } else if w.actiontype.contains(TargetType::AUDIT) && w.basictarget == "AUDIT" {
            self.require_capability(Cap::AuditTarget, "The AUDIT action", true)?;
            if w.param.is_empty() {
                w.param = "drop".into();
            }
            if !matches!(w.param.as_str(), "accept" | "drop" | "reject") {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid AUDIT type ({}) -- must be 'accept', 'drop' or 'reject'", w.param)));
            }
            w.actiontype = TargetType::STANDARD;
        } else if !w.usergenerated {
            if w.actiontype.contains(TargetType::NFLOG) {
                self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &w.action, None)?;
                w.loglevel = if w.loglevel.is_empty() { w.action.clone() } else { format!("{}:{}", w.action, w.loglevel) };
                w.action = "LOG".into();
            } else if !w.actiontype.intersects(TargetType::ACTION | TargetType::INLINE | TargetType::IPTABLES | TargetType::TARPIT) {
                if w.actiontype == TargetType::USERBUILTIN {
                    return Err(self.err(ErrorKind::InvalidValue, "'builtin' actions may only be used in INLINE or IP[6]TABLES rules"));
                }
                if !(w.param.is_empty() || w.actiontype.contains(TargetType::OPTIONS)) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET does not accept a parameter", w.basictarget)));
                }
            }
        }
        // the postfix character
        if w.action.ends_with(['-', '+', '!']) {
            w.action.pop();
            if w.blacklist {
                return Err(self.err(ErrorKind::InvalidValue, "The +, - and ! modifiers are not allowed in the blrules file"));
            }
        }
        if !w.actiontype.intersects(TargetType::ACTION | TargetType::INLINE | TargetType::IPTABLES | TargetType::TARPIT) && w.action.ends_with("()") {
            return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET does not accept parameters", w.basictarget)));
        }
        if w.actiontype.intersects(TargetType::NATRULE | TargetType::NONAT | TargetType::NATONLY) {
            if !w.inaction.is_empty() {
                *self.rules.targets.entry(w.inaction.clone()).or_default() |= TargetType::NATRULE;
            }
            if w.section != Some(Section::New) {
                return Err(self.err(ErrorKind::InvalidValue, "NAT rules are only allowed in the NEW section"));
            }
        }
        if w.actiontype.contains(TargetType::HELPER) && w.section != Some(Section::New) {
            return Err(self.err(ErrorKind::InvalidValue, "HELPER rules are only allowed in the NEW section"));
        }
        Ok(())
    }

    /// The targets with an irregular syntax: what each jumps to.
    fn rule_target(&mut self, w: &mut RuleWork) -> Result<()> {
        w.log_action = w.action.clone();
        if w.actiontype.intersects(TargetType::ACTION | TargetType::MACRO | TargetType::NFLOG | TargetType::NFQ | TargetType::CHAIN | TargetType::INLINE) {
            return Ok(());
        }
        let bt = w.basictarget.trim_end_matches(['-', '+', '!']).to_string();
        match bt.as_str() {
            "ACCEPT" => {
                if w.blacklist {
                    w.action = "RETURN".into();
                } else if w.c.helper.is_some() && w.section == Some(Section::New) {
                    w.actiontype |= TargetType::HELPER;
                }
            }
            "AUDIT" => w.action = format!("AUDIT --type {}", w.param),
            "CONNMARK" => w.action = self.handle_mark("CONNMARK", &w.param, MarkType::High)?,
            "REDIRECT" => self.redirect_dest(w),
            "REJECT" => self.reject_target(w)?,
            "CONTINUE" => w.action = "RETURN".into(),
            "WHITELIST" => {
                if !w.blacklist {
                    return Err(self.err(ErrorKind::InvalidValue, "'WHITELIST' may only be used in the blrules file"));
                }
                w.action = "RETURN".into();
            }
            "COUNT" => w.action = String::new(),
            "LOG" => {
                if w.loglevel.is_empty() {
                    return Err(self.err(ErrorKind::Missing, "LOG requires a log level"));
                }
            }
            "HELPER" => {
                if w.c.helper.is_none() {
                    return Err(self.err(ErrorKind::Missing, "HELPER requires that a helper be specified in the HELPER column"));
                }
                if w.section != Some(Section::New) {
                    return Err(self.err(ErrorKind::InvalidValue, "HELPER rules may only appear in the NEW section"));
                }
                w.action = String::new();
            }
            "IPTABLES" | "IP6TABLES" => self.iptables_target(w, &bt)?,
            "NFT" => self.nft_target(w)?,
            "MARK" => w.action = self.handle_mark("MARK", &w.param, MarkType::High)?,
            "TARPIT" => self.tarpit_target(w)?,
            _ => {
                if w.actiontype.contains(TargetType::NATRULE) && w.c.helper.is_some() {
                    w.actiontype |= TargetType::HELPER;
                } else if w.actiontype.contains(TargetType::SET) {
                    self.set_target(w)?;
                }
            }
        }
        Ok(())
    }

    /// REDIRECT: the DEST column names the local port.
    fn redirect_dest(&self, w: &mut RuleWork) {
        let family = self.cx.family;
        let z = if w.actiontype.contains(TargetType::NATONLY) { String::new() } else { self.cx.zones.firewall_zone().to_string() };
        let sep = if family == Family::Ipv4 { "::" } else { ":[]:" };
        let dest = match w.c.dest.as_deref() {
            None if w.inchain => String::new(),
            None => {
                // the DEST PORT(S) as the port; one that is not given is
                // written into the value as `-`
                let ports = w.c.ports.as_deref().unwrap_or("-");
                format!("{}{}{}", z, sep, if ports.contains([':', ',']) { "" } else { ports })
            }
            Some(d) if w.inchain => {
                if family == Family::Ipv4 {
                    format!(":{}", d)
                } else {
                    format!("[]:{}", d)
                }
            }
            Some(d) if !static_re!(r"^[^\d].*:").is_match(d) => format!("{}{}{}", z, sep, d),
            Some(d) => d.to_string(),
        };
        w.c.dest = Some(dest);
    }

    /// REJECT, with an optional `--reject-with` type.
    fn reject_target(&self, w: &mut RuleWork) -> Result<()> {
        if w.param.is_empty() {
            w.action = "reject".into();
            return Ok(());
        }
        let option = self.rules.reject_options.get(&w.param).copied().unwrap_or_default();
        if option == 0 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid REJECT option ({})", w.param)));
        }
        if option == 2 {
            if self.rule_protocol(&w.c) != crate::ipaddrs::TCP {
                return Err(self.err(ErrorKind::InvalidValue, "tcp-reset may only be used with PROTO tcp"));
            }
            w.exceptionrule = vec![Match::p("6")];
            w.param = "tcp-reset".into();
        }
        w.action = format!("REJECT --reject-with {}", w.param);
        Ok(())
    }

    /// IPTABLES/IP6TABLES: the parameter is the builtin target to jump to.
    fn iptables_target(&self, w: &mut RuleWork, bt: &str) -> Result<()> {
        if w.param.is_empty() {
            w.action = String::new();
            return Ok(());
        }
        if (bt == "IPTABLES") != (self.cx.family == Family::Ipv4) {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown ACTION ({})", bt)));
        }
        crate::config::columns::check_raw_iptables(&w.param).map_err(|e| e.locate(self.cx.location.as_ref()))?;
        let tgt = w.param.split(' ').next().unwrap_or("").to_string();
        let tt = self.rules.builtin_target.get(&tgt).copied().unwrap_or_default();
        if tt.is_empty() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown target ({})", tgt)));
        }
        if !tt.contains(TargetType::FILTER_TABLE) {
            return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET is not allowed in the filter table", tgt)));
        }
        w.action = w.param.clone();
        Ok(())
    }

    /// NFT: the parameter is nftables text, the statements and verdict of
    /// the rule (BACKEND=nftables only).
    fn nft_target(&self, w: &mut RuleWork) -> Result<()> {
        w.action = nft_action(self.cx, &w.param)?;
        // the log prefix names the action without its text
        w.log_action = "NFT".into();
        Ok(())
    }

    /// The protocol number of the PROTO column; 0 when it is not given or
    /// unknown.
    fn rule_protocol(&self, c: &Cols) -> u32 {
        c.proto.as_deref().and_then(|p| crate::ipaddrs::resolve_proto(self.cx.family, p).ok().flatten()).unwrap_or(0)
    }

    /// TARPIT, with an optional mode; TCP only.
    fn tarpit_target(&self, w: &mut RuleWork) -> Result<()> {
        self.require_capability(Cap::TarpitTarget, "TARPIT", true)?;
        if self.rule_protocol(&w.c) != crate::ipaddrs::TCP {
            return Err(self.err(ErrorKind::InvalidValue, "TARPIT is only valid with PROTO tcp (6)"));
        }
        if !w.param.is_empty() {
            if !matches!(w.param.as_str(), "tarpit" | "honeypot" | "reset") {
                return Err(self.err(ErrorKind::InvalidValue, "TARPIT Parameter must be 'tarpit', 'honeypot' or 'reset'"));
            }
            w.action = format!("TARPIT --{}", w.param);
        } else {
            w.action = "TARPIT".into();
        }
        w.log_action = "TARPIT".into();
        w.exceptionrule = vec![Match::p("6")];
        Ok(())
    }

    /// ADD/DEL: `set:flags[:timeout]`.
    fn set_target(&self, w: &mut RuleWork) -> Result<()> {
        let parts: Vec<&str> = w.param.splitn(4, ':').collect();
        if parts.len() > 3 && !parts[3].is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid ADD/DEL parameter ({})", w.param)));
        }
        let setname = parts[0].strip_prefix('+').unwrap_or(parts[0]).to_string();
        if !static_re!(r"^(6_)?[a-zA-Z][-\w]*$").is_match(&setname) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Expected ipset name ({})", setname)));
        }
        let flags = parts.get(1).copied();
        let Some(flags) = flags.filter(|f| static_re!(r"^(dst|src)(,(dst|src)){0,5}$").is_match(f)) else {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid flags ({})", flags.unwrap_or(""))));
        };
        let timeout = parts.get(2).is_some_and(|t| !t.is_empty());
        self.check_set_reference(&setname, flags.split(',').count(), Some(timeout))?;
        let x = if w.basictarget == "ADD" { "add-set" } else { "del-set" };
        let mut action = format!("SET --{} {} {}", x, setname, flags);
        w.log_action = format!("{}({})", w.basictarget, setname);
        if let Some(timeout) = parts.get(2).filter(|t| !t.is_empty()) {
            if w.basictarget != "ADD" {
                return Err(self.err(ErrorKind::InvalidValue, "A timeout may only be supplied in an ADD rule"));
            }
            if !static_re!(r"^\d+$").is_match(timeout) || *timeout == "0" {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Timeout ({})", timeout)));
            }
            action.push_str(&format!(" --timeout {} --exist", timeout));
        }
        w.action = action;
        Ok(())
    }

    /// The source and destination zones of a rule outside an action, and
    /// the restriction they put on the rule.
    fn rule_zones(&mut self, w: &mut RuleWork) -> Result<()> {
        let fwname = self.cx.zones.firewall_zone().to_string();
        if !w.inchain {
            // `zone:address`; a `-` on either side is not given
            let source = w.c.source.take();
            match source.as_deref().and_then(|s| static_re!(r"^(.+?):(.*)").captures(s)) {
                Some(cap) => {
                    if cap[2].is_empty() {
                        return Err(self.err(ErrorKind::Missing, format!("Missing SOURCE Qualifier ({})", &cap[0])));
                    }
                    w.sourcezone = given(&cap[1]).map(str::to_string);
                    w.c.source = given(&cap[2]).map(str::to_string);
                }
                None => {
                    w.sourcezone = source;
                    w.c.source = if w.actiontype == TargetType::INLINE { None } else { Some(w.allip.clone()) };
                }
            }
            let dest = w.c.dest.take();
            match dest.as_deref().and_then(|d| static_re!(r"^(.*?):(.*)").captures(d)) {
                Some(cap) => {
                    if cap[2].is_empty() {
                        return Err(self.err(ErrorKind::Missing, format!("Missing DEST Qualifier ({})", &cap[0])));
                    }
                    w.destzone = given(&cap[1]).map(str::to_string);
                    w.c.dest = given(&cap[2]).map(str::to_string);
                }
                // an address without a zone
                None if dest.as_deref().is_some_and(|d| static_re!(r".*\..*\.").is_match(d)) => {
                    w.destzone = None;
                    w.c.dest = dest;
                }
                None => {
                    w.destzone = dest;
                    w.c.dest = if w.actiontype == TargetType::INLINE { None } else { Some(w.allip.clone()) };
                }
            }
            let Some(sourcezone) = w.sourcezone.clone().filter(|z| !z.starts_with(':')) else {
                return Err(self.err(ErrorKind::Missing, "Missing source zone"));
            };
            w.sourceref = Some(self.zone_ref(&sourcezone).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown source zone ({})", sourcezone)))?);
            if w.c.user.is_some() && sourcezone != fwname {
                return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP may only be specified when the SOURCE zone is $FW"));
            }
        }
        let destzone = w.destzone.clone().filter(|z| !z.is_empty());
        if w.actiontype.contains(TargetType::NATONLY) {
            if let Some(dz) = destzone {
                w.destref = self.zone_ref(&dz);
                if w.destref.is_some() {
                    self.warn(&format!("The destination zone ({}) is ignored in {} rules", dz, w.log_action));
                } else {
                    // not a zone: part of the DEST, where an address that is
                    // not given is written as `-`
                    w.c.dest = Some(format!("{}:{}", dz, w.c.dest.as_deref().unwrap_or("-")));
                    w.destzone = Some(String::new());
                }
            }
        } else if !w.inchain {
            let Some(dz) = destzone else {
                return Err(self.err(ErrorKind::Missing, "Missing destination zone"));
            };
            w.destref = Some(self.zone_ref(&dz).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown destination zone ({})", dz)))?);
        }
        if !w.inchain {
            let fwv = |z: &Option<ZoneRef>| z.as_ref().is_some_and(|z| z.ztype.is_firewall_or_vserver());
            if fwv(&w.sourceref) {
                w.restriction = if fwv(&w.destref) { Restriction::ALL } else { Restriction::OUTPUT };
            } else if fwv(&w.destref) {
                w.restriction = Restriction::INPUT;
            }
        }
        if w.c.origdest.as_deref() == Some("all") {
            w.c.origdest = Some(w.allip.clone());
        }
        Ok(())
    }

    /// The chain the rule goes in: the action's chain, or the rules chain
    /// of the two zones (or its chain for the current section). Returns
    /// false when a wildcard rule is skipped for this pair of zones.
    fn rule_chain(&mut self, w: &mut RuleWork) -> Result<bool> {
        if let Some(cr) = w.chainref {
            w.chain = self.chains.get(cr).name.clone();
            let (sz, dz) = self.chains.get(cr).as_rules().map(|r| (r.sourcezone.clone(), r.destzone.clone())).unwrap_or_default();
            if !sz.is_empty() {
                w.sourceref = self.zone_ref(&sz);
            }
            if !dz.is_empty() {
                w.destref = self.zone_ref(&dz);
            }
        } else if !w.actiontype.contains(TargetType::NATONLY) {
            // not in a chain (chainref is None), so both zones were looked up
            // by rule_zones or the rule was rejected; NATONLY is excluded
            let (Some(sr), Some(dr)) = (w.sourceref.clone(), w.destref.clone()) else {
                return Err(self.err(ErrorKind::Undefined, "internal error: rule zones not looked up"));
            };
            let (sourcezone, destzone) = (w.sourcezone.clone().unwrap_or_default(), w.destzone.clone().unwrap_or_default());
            if dr.ztype == ZoneType::Bport && !(sr.bridge == dr.bridge || self.single_interface(&sourcezone) == dr.bridge) {
                if w.c.wildcard {
                    return Ok(false);
                }
                return Err(self.err(ErrorKind::InvalidValue, "Rules with a DESTINATION Bridge Port zone must have a SOURCE zone on the same bridge"));
            }
            w.chain = self.chains.rules_chain(&sourcezone, &destzone);
            let c0 = self.chains.ensure_chain(Table::Filter, &w.chain)?;
            let r = self.chains.rules_mut(c0)?;
            r.sourcezone = sourcezone.clone();
            r.destzone = destzone.clone();
            let policy = r.policy.clone();
            if policy == "NONE" {
                if w.c.wildcard {
                    return Ok(false);
                }
                return Err(self.err(ErrorKind::InvalidValue, "Rules may not override a NONE policy"));
            }
            if w.optimize == Optimize::MATRIX && w.section == Some(Section::New) {
                let ll = self.chains.get(c0).policychain().and_then(|p| self.chains.get(p).as_policy()).map(|p| p.loglevel.clone()).unwrap_or_default();
                if !ll.is_empty() {
                    if w.target == format!("{}:{}", policy, ll) {
                        return Ok(false);
                    }
                } else if w.basictarget == policy {
                    return Ok(false);
                }
            }
            let mut cr = self.ensure_rules_chain(&sourcezone, &destzone)?;
            if let Some(aux @ (Section::Blacklist | Section::Established | Section::Related | Section::Invalid | Section::Untracked)) = w.section {
                let (auxchain, auxref) = self.section_chain(w, (&sourcezone, &destzone), aux, cr)?;
                w.chain = auxchain;
                cr = auxref;
            }
            w.chainref = Some(cr);
        }
        // local/loopback warnings
        if !w.c.wildcard {
            if let Some(sr) = &w.sourceref {
                if sr.destonly {
                    self.warn("The SOURCE zone in this rule is 'destonly'");
                }
                // $FW to $FW traffic is the loopback zone's then (the
                // loopback chains skip the firewall's own rules chain)
                if !self.cx.zones.loopback_zones.is_empty() && sr.ztype == ZoneType::Firewall && w.destref.as_ref().is_some_and(|d| d.ztype == ZoneType::Firewall) {
                    self.warn("$FW to $FW rules are ignored when there is a defined 'loopback' zone");
                }
            }
        }
        Ok(true)
    }

    /// The chain of the rules chain `cr` for the blacklist or a state
    /// section, made (and jumped to from `cr`) the first time.
    fn section_chain(&mut self, w: &RuleWork, (sz, dz): (&str, &str), aux: Section, cr: ChainId) -> Result<(String, ChainId)> {
        let (auxchain, auxlog) = match aux {
            Section::Blacklist => (format!("{}~", w.chain), format!("{}~", self.chains.rules_log(sz, dz))),
            Section::Established => (self.chains.established_chain(sz, dz), self.chains.established_log(sz, dz)),
            Section::Related => (self.chains.related_chain(sz, dz), self.chains.related_log(sz, dz)),
            Section::Invalid => (self.chains.invalid_chain(sz, dz), self.chains.invalid_log(sz, dz)),
            _ => (self.chains.untracked_chain(sz, dz), self.chains.untracked_log(sz, dz)),
        };
        let auxref = match self.chains.find(Table::Filter, &auxchain) {
            Some(a) => a,
            None => {
                let save = std::mem::take(&mut self.chains.comment);
                let a = self.chains.new_chain(Table::Filter, &auxchain)?;
                self.chains.get_mut(a).logname = auxlog;
                if w.blacklist {
                    self.chains.get_mut(a).blacklistsection = true;
                }
                let st = self.rules.section_states.get(&aux).cloned().unwrap_or_default();
                let m = self.state_imatch(&st);
                self.chains.add_ijump(cr, Jump::J, To::Chain(a), m)?;
                self.chains.comment = save;
                a
            }
        };
        Ok((auxchain, auxref))
    }

    /// An action: process its body (once per set of parameters) and jump
    /// to its chain.
    fn expand_rule_action(&mut self, w: &mut RuleWork) -> Result<()> {
        w.c.proto = self.determine_action_protocol(&w.basictarget, w.c.proto.as_deref())?;
        if w.c.proto.is_some() {
            w.c.ports = self.determine_action_dport(&w.basictarget, w.c.ports.as_deref())?;
        }
        let (dest, proto, ports) = (w.c.dest.clone(), w.c.proto.clone(), w.c.ports.clone());
        // PROTO and DEST PORT(S) that are not given come from the invoking
        // action's %nat_columns
        let nc = self.rules.nat_columns.clone();
        self.rules.nat_columns = NatColumns { dest: dest.clone(), proto: proto.clone().or(nc.proto), ports: ports.clone().or(nc.ports) };
        let savecolumns = self.rules.columns.clone();
        self.rules.columns = Cols { dest, proto, ports, ..Cols::default() };
        let aopts = self.rules.actions.get(&w.basictarget).map(|a| a.options).unwrap_or_default();
        if aopts.contains(ActionOpts::SECTION) {
            let sn = section_rmap(w.section);
            w.param = if w.param.is_empty() { sn.to_string() } else { format!("{},{}", sn, w.param) };
        }
        let normalized = self.normalize_action(&w.basictarget, &w.loglevel, &w.param);
        if self.rules.active.get(&w.basictarget).copied().unwrap_or_default() > 0 {
            let mut stack = self.rules.actionstack.clone();
            stack.push(normalized.clone());
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} invoked Recursively ({})", w.basictarget, stack.join("->"))));
        }
        if let Some(mut r) = self.use_action(Table::Filter, &normalized)? {
            let mut whole = normalized.clone();
            let savestate = std::mem::take(&mut self.rules.statematch);
            self.process_action(&mut whole, &mut r, &w.chain)?;
            w.actionchain = self.chains.get(r).name.clone();
            w.actiontype = self.rules.targets.get(&w.basictarget).copied().unwrap_or_default();
            if w.actiontype.contains(TargetType::NATRULE) {
                self.chains.ensure_chain(Table::Nat, &w.actionchain)?;
            }
            if w.actiontype.contains(TargetType::HELPER) {
                self.chains.ensure_chain(Table::Raw, &w.actionchain)?;
            }
            self.rules.statematch = savestate;
        } else {
            let id = self.rules.usedactions[&normalized];
            w.actionchain = self.chains.get(id).name.clone();
        }
        w.action = w.basictarget.clone();
        self.rules.columns = savecolumns;
        Ok(())
    }

    /// An inline action: process its body in the rule's chain.
    fn expand_rule_inline(&mut self, w: RuleWork) -> Result<bool> {
        self.rules.macro_nest += 1;
        if self.rules.macro_nest > MAX_MACRO_NEST_LEVEL {
            return Err(self.err(ErrorKind::InvalidValue, "Macro/Inline invocations nested too deeply"));
        }
        let saved_cols = self.rules.columns.clone();
        let saved_result = self.rules.actionresult;
        self.rules.columns = w.c.clone();
        self.rules.actionresult = false;
        let m = self.merge_matches(&MatchSeq::text(&w.prerule).then(&w.rule_s))?;
        let m1 = self.merge_matches(&MatchSeq::from(w.matches1.clone()).then(&MatchSeq::text(&w.raw_matches)))?;
        let cr = w.chainref.ok_or_else(|| self.err(ErrorKind::InvalidValue, format!("{} may not be used here", w.basictarget)))?;
        let g = self.process_inline(&w.basictarget, cr, &w.loglevel, Invocation { matches: m, matches1: m1, param: &w.param, c: w.c });
        let res = self.rules.actionresult;
        self.rules.columns = saved_cols;
        self.rules.actionresult = saved_result;
        self.rules.macro_nest -= 1;
        Ok(g? || res)
    }

    /// The matches of the columns after SOURCE and DEST, and the checks of
    /// the state sections.
    fn build_rule_matches(&mut self, w: &mut RuleWork) -> Result<()> {
        let tc_mask = self.cx.cfg.conf.globals.tc_mask;
        let c = &w.c;
        let mut rule_s = std::mem::take(&mut w.rule_s);
        if w.actiontype.intersects(TargetType::NATRULE | TargetType::NONAT) && !w.actiontype.contains(TargetType::NATONLY) {
            rule_s.extend(self.do_proto(c.proto.as_deref(), c.ports.as_deref(), c.sports.as_deref(), true)?);
            rule_s.extend(self.do_ratelimit(c.rate.as_deref(), "ACCEPT")?);
            rule_s.extend(self.do_user(c.user.as_deref())?);
            rule_s.extend(self.do_test(c.mark.as_deref(), tc_mask)?);
            rule_s.extend(self.do_connlimit(c.connlimit.as_deref())?);
            rule_s.extend(self.do_ratelimit(c.rate.as_deref(), "ACCEPT")?);
            rule_s.extend(self.do_time(c.time.as_deref())?);
            rule_s.extend(self.do_headers(c.headers.as_deref())?);
            rule_s.extend(self.do_condition(c.condition.as_deref(), &w.chain)?);
            rule_s.push_text(&w.raw_matches);
        } else {
            rule_s.extend(self.do_proto(c.proto.as_deref(), c.ports.as_deref(), c.sports.as_deref(), true)?);
            rule_s.extend(self.do_ratelimit(c.rate.as_deref(), &w.basictarget)?);
            rule_s.extend(self.do_user(c.user.as_deref())?);
            rule_s.extend(self.do_test(c.mark.as_deref(), tc_mask)?);
            rule_s.extend(self.do_connlimit(c.connlimit.as_deref())?);
            rule_s.extend(self.do_time(c.time.as_deref())?);
            rule_s.extend(self.do_headers(c.headers.as_deref())?);
            rule_s.extend(self.do_condition(c.condition.as_deref(), &w.chain)?);
            if matches!(w.section, Some(Section::Established | Section::Invalid | Section::Related | Section::Untracked)) {
                rule_s.extend(self.do_helper(c.helper.as_deref())?);
            }
            rule_s.extend(w.matches1.iter().cloned());
            rule_s.push_text(&w.raw_matches);
        }
        w.rule_s = rule_s;

        let section = w.section;
        if !(matches!(section, Some(Section::New | Section::PolicyAction)) || !w.inaction.is_empty() || w.blacklist || w.basictarget == "dropInvalid") {
            if self.cx.cfg.conf.fastaccept {
                let ok = matches!(section, Some(Section::Untracked | Section::Invalid | Section::All)) || (section == Some(Section::Related) && (self.cx.cfg.conf.related_disposition.as_str() != "ACCEPT" || !self.cx.cfg.conf.related_log_level.is_empty()));
                if !ok {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Entries in the {} SECTION of the rules file not permitted with FASTACCEPT=Yes", section_rmap(section))));
                }
            }
            if w.actiontype.intersects(TargetType::NATRULE | TargetType::NONAT) {
                return Err(self.err(ErrorKind::InvalidValue, format!("{} rules are not allowed in the {} SECTION", w.basictarget, section_rmap(section))));
            }
            if section == Some(Section::Established) {
                w.rule_s.extend(self.state_match("ESTABLISHED"));
            }
        }
        Ok(())
    }

    /// The conntrack (raw table) part of a rule with a helper.
    fn rule_helper(&mut self, w: &RuleWork) -> Result<()> {
        if !w.actiontype.contains(TargetType::HELPER) {
            return Ok(());
        }
        let c = &w.c;
        self.handle_helper_rule(&HelperRule {
            helper: c.helper.as_deref(),
            source: c.source.as_deref(),
            // an ORIGINAL DEST of `-` (not given) is taken too: only an empty one
            // gives the DEST
            dest: if c.origdest.as_deref() == Some("") { c.dest.as_deref() } else { c.origdest.as_deref() },
            proto: c.proto.as_deref(),
            ports: c.ports.as_deref(),
            sports: c.sports.as_deref(),
            sourceref: w.sourceref.as_ref(),
            action_target: if w.actiontype.contains(TargetType::ACTION) { &w.actionchain } else { "" },
            actionchain: if w.inchain { &w.chain } else { "" },
            user: c.user.as_deref(),
            rule: &w.rule_s,
        })?;
        if !w.inaction.is_empty() {
            *self.rules.targets.entry(w.inaction.clone()).or_default() |= TargetType::HELPER;
        }
        Ok(())
    }

    /// The nat-table part of a NAT rule (and the matches of the filter rule
    /// that accepts its traffic), or of a NONAT rule.
    fn rule_nat(&mut self, w: &mut RuleWork) -> Result<()> {
        if w.actiontype.contains(TargetType::NATRULE) {
            self.require_capability(Cap::NatEnabled, &format!("{} rules", w.basictarget), false)?;
            let natrule = self.merge_matches(&w.rule_s)?;
            let r = self.handle_nat_rule(nat::NatArgs {
                dest: w.c.dest.as_deref(),
                proto: w.c.proto.as_deref(),
                ports: w.c.ports.as_deref(),
                origdest: w.c.origdest.as_deref(),
                action_target: if w.actiontype.contains(TargetType::ACTION) { &w.actionchain } else { "" },
                action: &w.action,
                sourceref: w.sourceref.as_ref(),
                action_chain: if !w.inaction.is_empty() { &w.chain } else { "" },
                rule: natrule,
                source: w.c.source.as_deref(),
                loglevel: if w.actiontype.contains(TargetType::ACTION) { "" } else { &w.loglevel },
                log_action: &w.log_action,
                wildcard: w.c.wildcard,
            })?;
            w.c.ports = r.ports;
            w.origdstports = r.origdstports;
            w.c.dest = r.server;
            if !w.actiontype.contains(TargetType::NATONLY) {
                let tc_mask = self.cx.cfg.conf.globals.tc_mask;
                let c = &w.c;
                let mut rule_s = w.matches_s.clone();
                rule_s.extend(self.do_proto(c.proto.as_deref(), c.ports.as_deref(), c.sports.as_deref(), true)?);
                rule_s.extend(self.do_user(c.user.as_deref())?);
                rule_s.extend(self.do_test(c.mark.as_deref(), tc_mask)?);
                rule_s.extend(self.do_condition(c.condition.as_deref(), &w.chain)?);
                rule_s.push_text(&w.raw_matches);
                w.rule_s = rule_s;
                w.loglevel = String::new();
                w.action = "ACCEPT".into();
                if w.c.origdest.as_deref().is_some_and(|o| o.contains('+')) {
                    w.c.origdest = Some(w.allip.clone());
                }
                w.c.helper = None;
            }
        } else if w.actiontype.contains(TargetType::NONAT) {
            let rule = self.merge_matches(&w.rule_s)?;
            let sr = w.sourceref.clone().ok_or_else(|| self.err(ErrorKind::InvalidValue, format!("{} rules are not allowed here", w.action)))?;
            self.handle_nonat_rule(NonatRule {
                action: &w.action,
                source: w.c.source.as_deref(),
                dest: w.c.dest.as_deref(),
                origdest: w.c.origdest.as_deref(),
                sourceref: &sr,
                inaction: &w.inaction,
                chain: &w.chain,
                loglevel: &w.loglevel,
                log_action: &w.log_action,
                rule,
                wildcard: w.c.wildcard,
            })?;
        }
        Ok(())
    }

    /// The filter-table rule.
    fn emit_filter_rule(&mut self, mut w: RuleWork) -> Result<()> {
        if w.actiontype.contains(TargetType::ACTION) {
            w.action = w.actionchain.clone();
            let logjump = self.rules.actions.get(&w.basictarget).map(|a| a.options.contains(ActionOpts::LOGJUMP)).unwrap_or(false);
            if logjump {
                w.log_action = w.basictarget.clone();
            } else {
                w.loglevel = String::new();
            }
        }
        if w.c.origdest.as_deref().is_some_and(|o| !o.is_empty()) && !w.actiontype.contains(TargetType::NATRULE) {
            self.require_capability(Cap::ConntrackMatch, "ORIGINAL DEST in a non-NAT rule", true)?;
        }
        if self.cx.cfg.caps.have(Cap::NewConntrackMatch) {
            if let Some(p) = &w.origdstports {
                w.rule_s.push(Match::conntrack("--ctorigdstport", false, p.to_string()));
            }
        }
        if w.actiontype.contains(TargetType::AUDIT) {
            self.verify_audit(&w.action, None, None)?;
        }
        let cr = w.chainref.ok_or_else(|| self.err(ErrorKind::InvalidValue, "internal error: no chain"))?;
        if !self.unreachable_warning(w.c.wildcard || w.section == Some(Section::PolicyAction), cr) {
            let rule = self.merge_matches(&w.rule_s)?;
            let prerule = self.parse_matches(&w.prerule)?;
            let exceptionrule = self.merge_matches(&w.exceptionrule.clone().into())?;
            let ug = w.usergenerated && w.loglevel.is_empty();
            self.expand_rule(ExpandArgs {
                chain: cr,
                restriction: w.restriction,
                prerule,
                rule,
                source: w.c.source,
                dest: w.c.dest,
                origdest: w.c.origdest,
                target: w.action,
                loglevel: w.loglevel,
                disposition: w.log_action,
                exceptionrule,
                usergenerated: ug,
                logname: String::new(),
                device: String::new(),
                classid: String::new(),
            })?;
        }
        Ok(())
    }

    /// The single interface of a zone, or "".
    pub fn single_interface(&self, zone: &str) -> String {
        let ifs = self.cx.zones.zone_interfaces(zone);
        if ifs.len() == 1 {
            ifs[0].clone()
        } else {
            String::new()
        }
    }

    /// `-m conntrack --ctstate` or `-m state` for a state list.
    pub fn state_match(&self, state: &str) -> Vec<Match> {
        if state == "ALL" || state == "-" {
            return Vec::new();
        }
        if self.cx.cfg.caps.feature(Cap::ConntrackMatch) {
            vec![Match::state(state)]
        } else {
            vec![Match::of("state", &format!("--state {}", state))]
        }
    }

    /// The raw-table part of an ACCEPT/NAT rule with a HELPER, or of an action
    /// that sets a helper.
    fn handle_helper_rule(&mut self, h: &HelperRule) -> Result<()> {
        if let Some(helper) = h.helper {
            if !h.action_target.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, "A HELPER is not allowed with this ACTION"));
            }
            let cr = if h.actionchain.is_empty() { None } else { Some(self.ensure_raw_chain(h.actionchain)?) };
            let cols = ConntrackCols { source: h.source, dest: h.dest, proto: h.proto, ports: h.ports, sports: h.sports, user: h.user, switch: None };
            self.process_conntrack_rule(cr, h.sourceref.cloned(), &format!("CT:helper:{}", helper), &cols)?;
        } else {
            let rule = self.merge_matches(h.rule)?;
            let (chain, restriction) = if !h.actionchain.is_empty() {
                (self.ensure_raw_chain(h.actionchain)?, Restriction::PREROUTE)
            } else {
                let sr = h.sourceref.ok_or_else(|| self.err(ErrorKind::InvalidValue, "internal error: no source zone"))?;
                let c = self.ensure_raw_chain(&names::notrack_chain(&sr.name))?;
                (c, if sr.ztype.is_firewall_or_vserver() { Restriction::OUTPUT } else { Restriction::PREROUTE })
            };
            self.expand_rule(ExpandArgs {
                chain,
                restriction,
                prerule: Vec::new(),
                rule,
                source: h.source.map(str::to_string),
                dest: h.dest.map(str::to_string),
                origdest: None,
                target: h.action_target.to_string(),
                loglevel: String::new(),
                disposition: "CT".into(),
                exceptionrule: Vec::new(),
                usergenerated: false,
                logname: String::new(),
                device: String::new(),
                classid: String::new(),
            })?;
        }
        Ok(())
    }

    pub fn ensure_raw_chain(&mut self, name: &str) -> Result<ChainId> {
        let c = self.chains.ensure_chain(Table::Raw, name)?;
        self.chains.get_mut(c).referenced = true;
        Ok(c)
    }

    /// The nat-table part of NONAT and ACCEPT+.
    fn handle_nonat_rule(&mut self, n: NonatRule) -> Result<()> {
        let sourcezone = n.sourceref.name.clone();
        if let Some(d) = n.dest.filter(|d| d.contains(':')) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid DEST ({}) in {} rule", d, n.action)));
        }
        let origdest = match n.origdest {
            Some("detect") => Some(format!("detect:{}", self.cx.zones.zone_interfaces(&sourcezone).join(" "))),
            o => o.map(str::to_string),
        };
        let mut tgt = "RETURN".to_string();
        let mut loglevel = n.loglevel.to_string();
        let nonat_chain;
        if !n.inaction.is_empty() {
            nonat_chain = self.chains.ensure_chain(Table::Nat, n.chain)?;
        } else if n.sourceref.ztype == ZoneType::Firewall {
            nonat_chain = self.chains.id(Table::Nat, "OUTPUT")?;
        } else {
            nonat_chain = self.chains.ensure_chain(Table::Nat, &names::dnat_chain(&sourcezone))?;
            let interfaces = self.cx.zones.zone_interfaces(&sourcezone);
            let mut chn: Option<ChainId> = None;
            for i in &interfaces {
                let ichain = names::input_chain(&self.ibase(i));
                if let Some(ic) = self.chains.find(Table::Nat, &ichain) {
                    let c = match chn {
                        Some(c) => c,
                        None => {
                            let n = format!("nonat{}", self.chains.next_seq("nat") - 1);
                            let c = self.chains.new_chain(Table::Nat, &n)?;
                            chn = Some(c);
                            c
                        }
                    };
                    let m = if interfaces.len() > 1 { self.imatch_source_dev(i)? } else { Vec::new() };
                    self.chains.add_ijump(c, Jump::J, To::Chain(ic), m)?;
                }
            }
            if let Some(c) = chn {
                if !self.unreachable_warning(n.wildcard, c) {
                    self.expand_rule(ExpandArgs {
                        chain: c,
                        restriction: Restriction::PREROUTE,
                        prerule: Vec::new(),
                        rule: Vec::new(),
                        source: None,
                        dest: None,
                        origdest: None,
                        target: "ACCEPT".into(),
                        loglevel: loglevel.clone(),
                        disposition: n.log_action.to_string(),
                        exceptionrule: Vec::new(),
                        usergenerated: false,
                        logname: names::dnat_chain(&sourcezone),
                        device: String::new(),
                        classid: String::new(),
                    })?;
                }
                loglevel.clear();
                tgt = self.chains.get(c).name.clone();
            } else {
                tgt = "ACCEPT".into();
            }
        }
        if !self.unreachable_warning(n.wildcard, nonat_chain) {
            self.expand_rule(ExpandArgs {
                chain: nonat_chain,
                restriction: Restriction::PREROUTE,
                prerule: Vec::new(),
                rule: n.rule,
                source: n.source.map(str::to_string),
                dest: n.dest.map(str::to_string),
                origdest,
                target: tgt,
                loglevel,
                disposition: n.log_action.to_string(),
                exceptionrule: Vec::new(),
                usergenerated: false,
                logname: String::new(),
                device: String::new(),
                classid: String::new(),
            })?;
        }
        Ok(())
    }
}

/// The name of the current section, empty before the first section.
pub fn section_rmap(s: Option<Section>) -> &'static str {
    s.map_or("", Section::name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_text_round_trip() {
        let v = vec![Match::p("6"), Match::module("tcp", "--dport 22")];
        assert_eq!(crate::chains::emit::matches_text(&v), "-p 6 -m tcp --dport 22 ");
        assert_eq!(crate::chains::emit::matches_text(&[]), "");
    }

    /// Inline matches that start with a `+`, after any blanks, come before
    /// the rule's other matches in the rules, snat and mangle files, with
    /// both back ends; without the `+` they come after them.
    #[test]
    fn early_inline_matches() {
        use crate::compiler::tests_support::{case_ctx_with, case_preview_nftables};
        let files = [
            ("rules", "ACCEPT\tnet\t$FW\ttcp\t9101\t;;+-m length --length 100\nACCEPT\tnet\t$FW\ttcp\t9102\t;; \t+ -m length --length 200\nACCEPT\tnet\t$FW\ttcp\t9103\t;; -m length --length 300\n"),
            ("snat", "MASQUERADE\t10.9.0.0/16\tNET_IF\ttcp\t9104\t;;+-m length --length 400\nMASQUERADE\t10.9.0.0/16\tNET_IF\ttcp\t9105\t;; +-m length --length 500\n"),
            ("mangle", "MARK(1)\t-\t-\ttcp\t9106\t;;+-m length --length 600\nMARK(1)\t-\t-\ttcp\t9107\t;; +-m length --length 700\n"),
        ];
        let (mut c, _d) = case_ctx_with("v4-two-interfaces", &files);
        let text = crate::compiler::compile_to_preview(&mut c).unwrap();
        let rules: Vec<&str> = text.lines().filter(|l| l.contains("--length")).collect();
        assert_eq!(
            rules,
            [
                "-A NET_IF_masq -m length --length 400 -s 10.9.0.0/16 -p 6 --dport 9104 -j MASQUERADE",
                "-A NET_IF_masq -m length --length 500 -s 10.9.0.0/16 -p 6 --dport 9105 -j MASQUERADE",
                "-A PREROUTING -m length --length 600 -p 6 --dport 9106 -j MARK --set-mark 1",
                "-A PREROUTING -m length --length 700 -p 6 --dport 9107 -j MARK --set-mark 1",
                "-A net-fw -m length --length 100 -p 6 --dport 9101 -j ACCEPT",
                "-A net-fw -m length --length 200 -p 6 --dport 9102 -j ACCEPT",
                "-A net-fw -p 6 --dport 9103 -m length --length 300 -j ACCEPT",
            ]
        );
        let text = case_preview_nftables("v4-two-interfaces", &files);
        let rules: Vec<&str> = text.lines().filter(|l| l.contains("meta length")).collect();
        assert_eq!(
            rules,
            [
                "add rule ip shorewallng nat/NET_IF_masq meta length 400 ip saddr 10.9.0.0/16 tcp dport 9104 counter masquerade",
                "add rule ip shorewallng nat/NET_IF_masq meta length 500 ip saddr 10.9.0.0/16 tcp dport 9105 counter masquerade",
                "add rule ip shorewallng mangle/PREROUTING meta length 600 tcp dport 9106 counter meta mark set 1",
                "add rule ip shorewallng mangle/PREROUTING meta length 700 tcp dport 9107 counter meta mark set 1",
                "add rule ip shorewallng net-fw meta length 100 tcp dport 9101 counter accept",
                "add rule ip shorewallng net-fw meta length 200 tcp dport 9102 counter accept",
                "add rule ip shorewallng net-fw tcp dport 9103 meta length 300 counter accept",
            ]
        );
    }
}
