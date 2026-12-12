// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! One rule of the rules/blrules files, or of a macro or action body
//! (Perl: Rules.pm::process_rule and its helpers).
//!
//! Matches are built as iptables text, like Perl, and turned into typed matches
//! only when the rule is expanded. This keeps Perl's option merging semantics.

use super::targets::*;
use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, ChainId, Jump, Match, Table, To};
use crate::context::Ctx;
use crate::domatch::{numeric_value, re};
use crate::zones::{BPORT, FIREWALL, VSERVER};

/// Matches rendered back to iptables text (with a trailing space, like Perl's
/// match strings).
pub fn matches_text(v: &[Match]) -> String {
    let mut s = String::new();
    for m in v {
        crate::chains::emit::format_match(m, &mut s);
    }
    if s.is_empty() {
        s
    } else {
        format!("{} ", s.trim_start())
    }
}

/// A zone's name and type (Perl: the zone table reference).
#[derive(Debug, Clone)]
pub struct ZoneRef {
    pub name: String,
    pub ztype: u32,
    pub bridge: String,
    pub destonly: bool,
}

/// Mark target type for `handle_mark`.
const SMALLMARK: u32 = 1;
const HIGHMARK: u32 = 2;

impl Ctx {
    pub fn zone_ref(&self, name: &str) -> Option<ZoneRef> {
        self.zones.find_zone(name).map(|z| ZoneRef { name: z.name.clone(), ztype: z.ztype, bridge: z.bridge.clone(), destonly: z.destonly })
    }

    /// The type flags of a target: `$targets{$t} || find_macro($t)`.
    pub fn actiontype(&mut self, basictarget: &str) -> u32 {
        if let Some(t) = self.rules.targets.get(basictarget).copied().filter(|t| *t != 0) {
            return t;
        }
        if self.find_macro(basictarget).is_some() {
            self.rules.targets.insert(basictarget.to_string(), MACRO);
            return MACRO;
        }
        0
    }

    // Perl: Rules.pm::process_rule::handle_mark
    fn handle_mark(&self, target: &str, param: &str, marktype: u32) -> Result<String> {
        let (and_or, param) = match param.chars().next() {
            Some(c @ ('|' | '&')) => (c.to_string(), &param[1..]),
            _ => (String::new(), param),
        };
        self.require_capability("MARK_ANYWHERE", &format!("The {} action", target), true)?;
        if param.contains('-') {
            return Err(self.err(ErrorKind::InvalidValue, "Mark Ranges are not supported in the rules file"));
        }
        let mut mark = param.to_string();
        if !mark.is_empty() {
            if marktype == SMALLMARK {
                self.verify_small_mark(&mark)?;
            } else {
                self.validate_mark(&mark)?;
            }
        } else {
            mark = self.conf.globals.tc_mask.to_string();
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

    // Perl: Rules.pm::handle_nfqueue
    pub fn handle_nfqueue(&self, params: &str) -> Result<String> {
        self.require_capability("NFQUEUE_TARGET", "NFQUEUE Rules and Policies", false)?;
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
                self.require_capability("CPU_FANOUT", "\"c\"", true)?;
            }
            Ok(format!("NFQUEUE --queue-balance {}:{}{}{}", queuenum1, n2, bypass, fanout))
        } else {
            Ok(format!("NFQUEUE --queue-num {}{}", queuenum1, bypass))
        }
    }

    /// Create and populate an AUDIT chain if it doesn't exist; return its name.
    // Perl: Chains.pm::ensure_audit_chain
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

    // Perl: Rules.pm::verify_audit
    pub fn verify_audit(&mut self, target: &str, audit: Option<&str>, tgt: Option<&str>) -> Result<String> {
        self.require_capability("AUDIT_TARGET", &format!("{} rules", target), false)?;
        self.ensure_audit_chain(target, audit, tgt, Table::Filter)
    }

    // Perl: Chains.pm::require_audit
    pub fn require_audit(&mut self, action: &str, audit: &str, tgt: Option<&str>) -> Result<String> {
        if audit.is_empty() || audit == "-" {
            return Ok(action.to_string());
        }
        if audit != "audit" {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid parameter ({})", audit)));
        }
        self.require_capability("AUDIT_TARGET", "audit", true)?;
        self.ensure_audit_chain(&format!("A_{}", action), Some(action), tgt, Table::Filter)
    }

    /// Fetch the inline matches of the current rule, optionally refusing `-j`.
    // Perl: Chains.pm::get_inline_matches
    pub fn get_inline_matches(&self, allow_j: bool) -> Result<String> {
        let m = format!("{} ", self.rules.inline_matches);
        if !allow_j && re(r"\s-j\s").is_match(&m) {
            return Err(self.err(ErrorKind::InvalidValue, "-j is only allowed when the ACTION is INLINE with no parameter"));
        }
        Ok(m)
    }

    /// INLINE rules: the target may be in the free-form part.
    /// Returns (action, basictarget, param, loglevel, raw_matches).
    // Perl: Chains.pm::handle_inline
    pub fn handle_inline(&self, table: u32, tablename: &str, action: &str, basictarget: &str, param: &str, loglevel: &str) -> Result<(String, String, String, String, String)> {
        let inline_matches = self.get_inline_matches(true)?;
        let mut raw = String::new();
        let (mut basictarget, mut param, mut loglevel) = (basictarget.to_string(), param.to_string(), loglevel.to_string());
        let action;
        if let Some(c) = re(r"^(.*\s+)?-j\s+(.+) $").captures(&inline_matches) {
            if let Some(m) = c.get(1) {
                raw.push_str(m.as_str());
            }
            action = c[2].to_string();
            let target = action.split_whitespace().next().unwrap_or("").to_string();
            let tt = self.rules.builtin_target.get(&target).copied().unwrap_or(0);
            if tt == 0 {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown jump target ({})", action)));
            }
            if tt & table == 0 {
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
                let (a, l) = split_action(&param).map_err(|e| e.locate(self.location.as_ref()))?;
                action = a;
                loglevel = l;
                let (b, p) = get_target_param(&action);
                basictarget = b;
                param = p.unwrap_or_default();
            }
        }
        Ok((action, basictarget, param, loglevel, raw))
    }

    /// Process one rule (Perl: Rules.pm::process_rule).
    pub fn process_rule(&mut self, chainref: Option<ChainId>, rule: Vec<Match>, matches1: Vec<Match>, target: &str, current_param: &str, c: Cols) -> Result<bool> {
        let save_nat = self.rules.nat_columns.clone();
        let r = self.process_rule0(chainref, rule, matches1, target, current_param, c);
        self.rules.nat_columns = save_nat;
        r
    }

    #[allow(clippy::cognitive_complexity)]
    fn process_rule0(&mut self, mut chainref: Option<ChainId>, rule: Vec<Match>, matches1: Vec<Match>, target: &str, current_param: &str, c: Cols) -> Result<bool> {
        let Cols { mut source, mut dest, mut proto, mut ports, sports, mut origdest, rate: ratelimit, user, mark, connlimit, time, headers, condition, mut helper, wildcard } = c.clone();
        let loc = self.location.clone();
        let lerr = |e: Error| e.locate(loc.as_ref());
        let (mut action, mut loglevel) = split_action(target).map_err(lerr)?;
        let (mut basictarget, param) = get_target_param(&action);
        let mut param = param.unwrap_or_default();
        let optimize = if wildcard {
            if basictarget.ends_with('!') {
                0
            } else {
                self.conf.num("OPTIMIZE") & 5
            }
        } else {
            0
        };
        let section = self.rules.section;
        let blacklist = section == BLACKLIST_SECTION;
        let mut rule_s = matches_text(&rule);
        let matches_s = rule_s.clone();
        let matches1_s = matches_text(&matches1);
        let mut exceptionrule = String::new();
        let mut prerule = String::new();
        let mut current_param = current_param.to_string();

        let inchain = chainref.is_some();
        let mut inaction = String::new();
        if let Some(cr) = chainref {
            if let Some(a) = self.chains.get(cr).action.clone() {
                inaction = a.split(':').next().unwrap_or("").to_string();
            }
        }

        let mut raw_matches;
        if basictarget == "INLINE" {
            let (a, b, p, l, r) = self.handle_inline(FILTER_TABLE, "filter", &action, &basictarget, &param, &loglevel)?;
            action = a;
            basictarget = b;
            param = p;
            loglevel = l;
            raw_matches = r;
        } else {
            raw_matches = self.get_inline_matches(false)?;
        }
        // early matches (Perl: `s/^s*\+//`)
        if let Some(m) = re(r"^s*\+").find(&raw_matches) {
            prerule = raw_matches[m.end()..].to_string();
            raw_matches.clear();
        }

        let mut actiontype = self.actiontype(&basictarget);
        if actiontype == 0 {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown ACTION ({})", action)));
        }
        let usergenerated = actiontype & IPTABLES != 0;

        if actiontype == MACRO {
            self.rules.macro_nest += 1;
            if self.rules.macro_nest > MAX_MACRO_NEST_LEVEL {
                return Err(self.err(ErrorKind::InvalidValue, "Macro/Inline invocations nested too deeply"));
            }
            if !(param.is_empty() || param == "PARAM") {
                current_param = param.clone();
            }
            let m = self.parse_matches(&format!("{}{}", rule_s, raw_matches))?;
            let g = self.process_macro(&basictarget, chainref, m, matches1, target, &current_param, c);
            self.rules.macro_nest -= 1;
            return g;
        } else if actiontype & NFQ != 0 {
            action = self.handle_nfqueue(&param)?;
        } else if actiontype & SET != 0 {
            self.require_capability("IPSET_MATCH", "SET and UNSET rules", false)?;
            if param.is_empty() {
                return Err(self.err(ErrorKind::Missing, format!("{} rules require a set name parameter", action)));
            }
        } else if actiontype & AUDIT != 0 && basictarget == "AUDIT" {
            self.require_capability("AUDIT_TARGET", "The AUDIT action", true)?;
            if param.is_empty() {
                param = "drop".into();
            }
            if !matches!(param.as_str(), "accept" | "drop" | "reject") {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid AUDIT type ({}) -- must be 'accept', 'drop' or 'reject'", param)));
            }
            actiontype = STANDARD;
        } else if !usergenerated {
            if actiontype & NFLOG != 0 {
                self.conf.validate_level(&self.caps, &action, None).map_err(lerr)?;
                loglevel = if loglevel.is_empty() { action.clone() } else { format!("{}:{}", action, loglevel) };
                action = "LOG".into();
            } else if actiontype & (ACTION | INLINE | IPTABLES | TARPIT) == 0 {
                if actiontype == USERBUILTIN {
                    return Err(self.err(ErrorKind::InvalidValue, "'builtin' actions may only be used in INLINE or IP[6]TABLES rules"));
                }
                if !(param.is_empty() || actiontype & OPTIONS != 0) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET does not accept a parameter", basictarget)));
                }
            }
        }
        // the postfix character
        if action.ends_with(['-', '+', '!']) {
            action.pop();
            if blacklist {
                return Err(self.err(ErrorKind::InvalidValue, "The +, - and ! modifiers are not allowed in the blrules file"));
            }
        }
        if actiontype & (ACTION | INLINE | IPTABLES | TARPIT) == 0 {
            if let Some(a) = action.strip_suffix("()") {
                let _ = a;
                return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET does not accept parameters", basictarget)));
            }
        }
        if actiontype & (NATRULE | NONAT | NATONLY) != 0 {
            if !inaction.is_empty() {
                *self.rules.targets.entry(inaction.clone()).or_insert(0) |= NATRULE;
            }
            if section != NEW_SECTION {
                return Err(self.err(ErrorKind::InvalidValue, "NAT rules are only allowed in the NEW section"));
            }
        }
        if actiontype & HELPER != 0 && section != NEW_SECTION {
            return Err(self.err(ErrorKind::InvalidValue, "HELPER rules are only allowed in the NEW section"));
        }

        // irregular syntax and targets
        let mut log_action = action.clone();
        if actiontype & (ACTION | MACRO | NFLOG | NFQ | CHAIN | INLINE) == 0 {
            let bt = basictarget.trim_end_matches(['-', '+', '!']).to_string();
            let family = self.family;
            match bt.as_str() {
                "ACCEPT" => {
                    if blacklist {
                        action = "RETURN".into();
                    } else if helper != "-" && section == NEW_SECTION {
                        actiontype |= HELPER;
                    }
                }
                "AUDIT" => action = format!("AUDIT --type {}", param),
                "CONNMARK" => action = self.handle_mark("CONNMARK", &param, HIGHMARK)?,
                "REDIRECT" => {
                    let z = if actiontype & NATONLY != 0 { String::new() } else { self.zones.firewall_zone().to_string() };
                    let sep = if family == Family::Ipv4 { "::" } else { ":[]:" };
                    if dest == "-" {
                        dest = if inchain { String::new() } else { format!("{}{}{}", z, sep, if ports.contains([':', ',']) { "" } else { ports.as_str() }) };
                    } else if inchain {
                        dest = if family == Family::Ipv4 { format!(":{}", dest) } else { format!("[]:{}", dest) };
                    } else if !re(r"^[^\d].*:").is_match(&dest) {
                        dest = format!("{}{}{}", z, sep, dest);
                    }
                }
                "REJECT" => {
                    if !param.is_empty() {
                        let option = self.rules.reject_options.get(&param).copied().unwrap_or(0);
                        if option == 0 {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid REJECT option ({})", param)));
                        }
                        if option == 2 {
                            if crate::ipaddrs::resolve_proto(family, &proto).ok().flatten().unwrap_or(0) != crate::ipaddrs::TCP {
                                return Err(self.err(ErrorKind::InvalidValue, "tcp-reset may only be used with PROTO tcp"));
                            }
                            exceptionrule = "-p 6 ".into();
                            param = "tcp-reset".into();
                        }
                        action = format!("REJECT --reject-with {}", param);
                    } else {
                        action = "reject".into();
                    }
                }
                "CONTINUE" => action = "RETURN".into(),
                "WHITELIST" => {
                    if !blacklist {
                        return Err(self.err(ErrorKind::InvalidValue, "'WHITELIST' may only be used in the blrules file"));
                    }
                    action = "RETURN".into();
                }
                "COUNT" => action = String::new(),
                "LOG" => {
                    if loglevel.is_empty() {
                        return Err(self.err(ErrorKind::Missing, "LOG requires a log level"));
                    }
                }
                "HELPER" => {
                    if helper == "-" {
                        return Err(self.err(ErrorKind::Missing, "HELPER requires that a helper be specified in the HELPER column"));
                    }
                    if section != NEW_SECTION {
                        return Err(self.err(ErrorKind::InvalidValue, "HELPER rules may only appear in the NEW section"));
                    }
                    action = String::new();
                }
                "IPTABLES" | "IP6TABLES" => {
                    if !param.is_empty() {
                        if (bt == "IPTABLES") != (family == Family::Ipv4) {
                            return Err(self.err(ErrorKind::Undefined, format!("Unknown ACTION ({})", bt)));
                        }
                        let tgt = param.split(' ').next().unwrap_or("").to_string();
                        let tt = self.rules.builtin_target.get(&tgt).copied().unwrap_or(0);
                        if tt == 0 {
                            return Err(self.err(ErrorKind::Undefined, format!("Unknown target ({})", tgt)));
                        }
                        if tt & FILTER_TABLE == 0 {
                            return Err(self.err(ErrorKind::InvalidValue, format!("The {} TARGET is not allowed in the filter table", tgt)));
                        }
                        action = param.clone();
                    } else {
                        action = String::new();
                    }
                }
                "MARK" => action = self.handle_mark("MARK", &param, HIGHMARK)?,
                "TARPIT" => {
                    self.require_capability("TARPIT_TARGET", "TARPIT", true)?;
                    if crate::ipaddrs::resolve_proto(family, &proto).ok().flatten().unwrap_or(0) != crate::ipaddrs::TCP {
                        return Err(self.err(ErrorKind::InvalidValue, "TARPIT is only valid with PROTO tcp (6)"));
                    }
                    if !param.is_empty() {
                        if !matches!(param.as_str(), "tarpit" | "honeypot" | "reset") {
                            return Err(self.err(ErrorKind::InvalidValue, "TARPIT Parameter must be 'tarpit', 'honeypot' or 'reset'"));
                        }
                        action = format!("TARPIT --{}", param);
                        log_action = "TARPIT".into();
                    } else {
                        action = "TARPIT".into();
                        log_action = "TARPIT".into();
                    }
                    exceptionrule = "-p 6 ".into();
                }
                _ => {
                    if actiontype & NATRULE != 0 && helper != "-" {
                        actiontype |= HELPER;
                    } else if actiontype & SET != 0 {
                        let parts: Vec<&str> = param.splitn(4, ':').collect();
                        if parts.len() > 3 && !parts[3].is_empty() {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid ADD/DEL parameter ({})", param)));
                        }
                        let setname = parts[0].strip_prefix('+').unwrap_or(parts[0]).to_string();
                        if !re(r"^(6_)?[a-zA-Z][-\w]*$").is_match(&setname) {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Expected ipset name ({})", setname)));
                        }
                        let flags = parts.get(1).copied();
                        let Some(flags) = flags.filter(|f| re(r"^(dst|src)(,(dst|src)){0,5}$").is_match(f)) else {
                            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid flags ({})", flags.unwrap_or(""))));
                        };
                        let x = if basictarget == "ADD" { "add-set" } else { "del-set" };
                        action = format!("SET --{} {} {}", x, setname, flags);
                        log_action = format!("{}({})", basictarget, setname);
                        if let Some(timeout) = parts.get(2).filter(|t| !t.is_empty()) {
                            if basictarget != "ADD" {
                                return Err(self.err(ErrorKind::InvalidValue, "A timeout may only be supplied in an ADD rule"));
                            }
                            if !re(r"^\d+$").is_match(timeout) || *timeout == "0" {
                                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Timeout ({})", timeout)));
                            }
                            action.push_str(&format!(" --timeout {} --exist", timeout));
                        }
                    }
                }
            }
        }

        // source and destination zones
        let mut sourcezone = "-".to_string();
        let mut destzone = "-".to_string();
        let mut sourceref: Option<ZoneRef> = None;
        let mut destref: Option<ZoneRef> = None;
        let allip = self.family.allip().to_string();
        let fwname = self.zones.firewall_zone().to_string();
        if !inchain {
            if let Some(cap) = re(r"^(.+?):(.*)").captures(&source) {
                if cap[2].is_empty() {
                    return Err(self.err(ErrorKind::Missing, format!("Missing SOURCE Qualifier ({})", source)));
                }
                sourcezone = cap[1].to_string();
                source = cap[2].to_string();
            } else {
                sourcezone = source.clone();
                source = if actiontype == INLINE { "-".into() } else { allip.clone() };
            }
            if let Some(cap) = re(r"^(.*?):(.*)").captures(&dest) {
                if cap[2].is_empty() {
                    return Err(self.err(ErrorKind::Missing, format!("Missing DEST Qualifier ({})", dest)));
                }
                destzone = cap[1].to_string();
                dest = cap[2].to_string();
            } else if re(r".*\..*\.").is_match(&dest) {
                destzone = "-".into();
            } else {
                destzone = dest.clone();
                dest = if actiontype == INLINE { "-".into() } else { allip.clone() };
            }
            if sourcezone == "-" || sourcezone.starts_with(':') {
                return Err(self.err(ErrorKind::Missing, "Missing source zone"));
            }
            sourceref = Some(self.zone_ref(&sourcezone).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown source zone ({})", sourcezone)))?);
            if user != "-" && sourcezone != fwname {
                return Err(self.err(ErrorKind::InvalidValue, "USER/GROUP may only be specified when the SOURCE zone is $FW"));
            }
        }
        if actiontype & NATONLY != 0 {
            if !(destzone == "-" || destzone.is_empty()) {
                destref = self.zone_ref(&destzone);
                if destref.is_some() {
                    self.warn(&format!("The destination zone ({}) is ignored in {} rules", destzone, log_action));
                } else {
                    dest = format!("{}:{}", destzone, dest);
                    destzone = String::new();
                }
            }
        } else if !inchain {
            if destzone == "-" || destzone.is_empty() {
                return Err(self.err(ErrorKind::Missing, "Missing destination zone"));
            }
            destref = Some(self.zone_ref(&destzone).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown destination zone ({})", destzone)))?);
        }
        let mut restriction = crate::chains::NO_RESTRICT;
        if !inchain {
            let fwv = |z: &Option<ZoneRef>| z.as_ref().map(|z| z.ztype & (FIREWALL | VSERVER) != 0).unwrap_or(false);
            if fwv(&sourceref) {
                restriction = if fwv(&destref) { crate::chains::ALL_RESTRICT } else { crate::chains::OUTPUT_RESTRICT };
            } else if fwv(&destref) {
                restriction = crate::chains::INPUT_RESTRICT;
            }
        }
        if origdest == "all" {
            origdest = allip.clone();
        }

        // the chain
        let mut chain = String::new();
        if let Some(cr) = chainref {
            chain = self.chains.get(cr).name.clone();
            let sz = self.chains.get(cr).sourcezone.clone();
            let dz = self.chains.get(cr).destzone.clone();
            if !sz.is_empty() {
                sourceref = self.zone_ref(&sz);
            }
            if !dz.is_empty() {
                destref = self.zone_ref(&dz);
            }
            let _ = &destref;
        } else if actiontype & NATONLY == 0 {
            let (sr, dr) = (sourceref.clone().unwrap(), destref.clone().unwrap());
            if dr.ztype & BPORT != 0 && !(sr.bridge == dr.bridge || self.single_interface(&sourcezone) == dr.bridge) {
                if wildcard {
                    return Ok(false);
                }
                return Err(self.err(ErrorKind::InvalidValue, "Rules with a DESTINATION Bridge Port zone must have a SOURCE zone on the same bridge"));
            }
            chain = self.chains.rules_chain(&sourcezone, &destzone);
            let c0 = self.chains.ensure_chain(Table::Filter, &chain)?;
            self.chains.get_mut(c0).sourcezone = sourcezone.clone();
            self.chains.get_mut(c0).destzone = destzone.clone();
            let policy = self.chains.get(c0).policy.clone();
            if policy == "NONE" {
                if wildcard {
                    return Ok(false);
                }
                return Err(self.err(ErrorKind::InvalidValue, "Rules may not override a NONE policy"));
            }
            if optimize == 1 && section == NEW_SECTION {
                let pc = self.chains.get(c0).policychain.clone();
                let ll = self.chains.find(Table::Filter, &pc).map(|p| self.chains.get(p).loglevel.clone()).unwrap_or_default();
                if !ll.is_empty() {
                    if target == format!("{}:{}", policy, ll) {
                        return Ok(false);
                    }
                } else if basictarget == policy {
                    return Ok(false);
                }
            }
            let mut cr = self.ensure_rules_chain(&sourcezone, &destzone)?;
            if section & (BLACKLIST_SECTION | ESTABLISHED_SECTION | RELATED_SECTION | INVALID_SECTION | UNTRACKED_SECTION) != 0 {
                let (auxchain, auxlog) = match section {
                    BLACKLIST_SECTION => (format!("{}~", chain), format!("{}~", self.chains.rules_log(&sourcezone, &destzone))),
                    ESTABLISHED_SECTION => (self.chains.established_chain(&sourcezone, &destzone), self.chains.established_log(&sourcezone, &destzone)),
                    RELATED_SECTION => (self.chains.related_chain(&sourcezone, &destzone), self.chains.related_log(&sourcezone, &destzone)),
                    INVALID_SECTION => (self.chains.invalid_chain(&sourcezone, &destzone), self.chains.invalid_log(&sourcezone, &destzone)),
                    _ => (self.chains.untracked_chain(&sourcezone, &destzone), self.chains.untracked_log(&sourcezone, &destzone)),
                };
                let auxref = match self.chains.find(Table::Filter, &auxchain) {
                    Some(a) => a,
                    None => {
                        let save = std::mem::take(&mut self.chains.comment);
                        let a = self.chains.new_chain(Table::Filter, &auxchain)?;
                        self.chains.get_mut(a).logname = auxlog;
                        if blacklist {
                            self.chains.get_mut(a).blacklistsection = true;
                        }
                        let st = self.rules.section_states.get(&section).cloned().unwrap_or_default();
                        let m = self.state_imatch(&st);
                        self.chains.add_ijump(cr, Jump::J, To::Chain(a), m)?;
                        self.chains.comment = save;
                        a
                    }
                };
                chain = auxchain;
                cr = auxref;
            }
            chainref = Some(cr);
        }
        // local/loopback warnings
        if !wildcard {
            if let Some(sr) = &sourceref {
                if sr.destonly {
                    self.warn("The SOURCE zone in this rule is 'destonly'");
                }
            }
        }

        // actions
        let mut actionchain = String::new();
        if actiontype & ACTION != 0 {
            proto = self.determine_action_protocol(&basictarget, &proto)?;
            if proto != "-" {
                ports = self.determine_action_dport(&basictarget, &ports)?;
            }
            let nc = self.rules.nat_columns.clone();
            self.rules.nat_columns = NatColumns { dest: dest.clone(), proto: if proto == "-" { nc.proto } else { proto.clone() }, ports: if ports == "-" { nc.ports } else { ports.clone() } };
            let savecolumns = self.rules.columns.clone();
            self.rules.columns = Cols { dest: dest.clone(), proto: proto.clone(), ports: ports.clone(), ..Cols::dashes() };
            let aopts = self.rules.actions.get(&basictarget).map(|a| a.options).unwrap_or(0);
            if aopts & SECTION_OPT != 0 {
                let sn = section_rmap(section);
                param = if param.is_empty() { sn.to_string() } else { format!("{},{}", sn, param) };
            }
            let normalized = self.normalize_action(&basictarget, &loglevel, &param);
            if self.rules.active.get(&basictarget).copied().unwrap_or(0) > 0 {
                let mut stack = self.rules.actionstack.clone();
                stack.push(normalized.clone());
                return Err(self.err(ErrorKind::InvalidValue, format!("Action {} invoked Recursively ({})", basictarget, stack.join("->"))));
            }
            if let Some(mut r) = self.use_action(Table::Filter, &normalized)? {
                let mut whole = normalized.clone();
                let savestate = std::mem::take(&mut self.rules.statematch);
                self.process_action(&mut whole, &mut r, &chain)?;
                actionchain = self.chains.get(r).name.clone();
                actiontype = self.rules.targets.get(&basictarget).copied().unwrap_or(0);
                if actiontype & NATRULE != 0 {
                    self.chains.ensure_chain(Table::Nat, &actionchain)?;
                }
                if actiontype & HELPER != 0 {
                    self.chains.ensure_chain(Table::Raw, &actionchain)?;
                }
                self.rules.statematch = savestate;
            } else {
                let id = self.rules.usedactions[&normalized];
                actionchain = self.chains.get(id).name.clone();
            }
            action = basictarget.clone();
            self.rules.columns = savecolumns;
        } else if actiontype & INLINE != 0 {
            self.rules.macro_nest += 1;
            if self.rules.macro_nest > MAX_MACRO_NEST_LEVEL {
                return Err(self.err(ErrorKind::InvalidValue, "Macro/Inline invocations nested too deeply"));
            }
            let saved_cols = self.rules.columns.clone();
            let saved_result = self.rules.actionresult;
            let cols = Cols { source: source.clone(), dest: dest.clone(), proto: proto.clone(), ports: ports.clone(), sports: sports.clone(), origdest: origdest.clone(), ..c.clone() };
            self.rules.columns = cols.clone();
            self.rules.actionresult = false;
            let m = self.parse_matches(&format!("{}{}", prerule, rule_s))?;
            let m1 = self.parse_matches(&format!("{}{}", matches1_s, raw_matches))?;
            let cr = chainref.ok_or_else(|| self.err(ErrorKind::InvalidValue, format!("{} may not be used here", basictarget)))?;
            let g = self.process_inline(&basictarget, cr, m, m1, &loglevel, &param, cols);
            let res = self.rules.actionresult;
            self.rules.columns = saved_cols;
            self.rules.actionresult = saved_result;
            self.rules.macro_nest -= 1;
            return Ok(g? || res);
        }

        // the fixed part of the rule
        let tc_mask = self.conf.globals.tc_mask;
        if actiontype & (NATRULE | NONAT) != 0 && actiontype & NATONLY == 0 {
            rule_s.push_str(&self.do_proto(&proto, &ports, &sports, true)?);
            rule_s.push_str(&self.do_ratelimit(&ratelimit, "ACCEPT")?);
            rule_s.push_str(&self.do_user(&user)?);
            rule_s.push_str(&self.do_test(&mark, tc_mask)?);
            rule_s.push_str(&self.do_connlimit(&connlimit)?);
            rule_s.push_str(&self.do_ratelimit(&ratelimit, "ACCEPT")?);
            rule_s.push_str(&self.do_time(&time)?);
            rule_s.push_str(&self.do_headers(&headers)?);
            rule_s.push_str(&self.do_condition(&condition, &chain)?);
            rule_s.push_str(&raw_matches);
        } else {
            rule_s.push_str(&self.do_proto(&proto, &ports, &sports, true)?);
            rule_s.push_str(&self.do_ratelimit(&ratelimit, &basictarget)?);
            rule_s.push_str(&self.do_user(&user)?);
            rule_s.push_str(&self.do_test(&mark, tc_mask)?);
            rule_s.push_str(&self.do_connlimit(&connlimit)?);
            rule_s.push_str(&self.do_time(&time)?);
            rule_s.push_str(&self.do_headers(&headers)?);
            rule_s.push_str(&self.do_condition(&condition, &chain)?);
            if section & (ESTABLISHED_SECTION | INVALID_SECTION | RELATED_SECTION | UNTRACKED_SECTION) != 0 {
                rule_s.push_str(&self.do_helper(&helper)?);
            }
            rule_s.push_str(&matches1_s);
            rule_s.push_str(&raw_matches);
        }

        if !(section & (NEW_SECTION | POLICYACTION_SECTION) != 0 || !inaction.is_empty() || blacklist || basictarget == "dropInvalid") {
            if self.conf.flag("FASTACCEPT") {
                let ok = section & (UNTRACKED_SECTION | INVALID_SECTION | ALL_SECTION) != 0 || (section & RELATED_SECTION != 0 && (self.conf.str("RELATED_DISPOSITION") != "ACCEPT" || !self.conf.str("RELATED_LOG_LEVEL").is_empty()));
                if !ok {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Entries in the {} SECTION of the rules file not permitted with FASTACCEPT=Yes", section_rmap(section))));
                }
            }
            if actiontype & (NATRULE | NONAT) != 0 {
                return Err(self.err(ErrorKind::InvalidValue, format!("{} rules are not allowed in the {} SECTION", basictarget, section_rmap(section))));
            }
            if section == ESTABLISHED_SECTION {
                rule_s.push_str(&self.state_match("ESTABLISHED"));
            }
        }

        // CT rule(s)
        if actiontype & HELPER != 0 {
            let d = if origdest.is_empty() { dest.clone() } else { origdest.clone() };
            let at = if actiontype & ACTION != 0 { actionchain.clone() } else { String::new() };
            let ic = if inchain { chain.clone() } else { String::new() };
            self.handle_helper_rule(&helper, &source, &d, &proto, &ports, &sports, sourceref.as_ref(), &at, &ic, &user, &rule_s)?;
            if !inaction.is_empty() {
                *self.rules.targets.entry(inaction.clone()).or_insert(0) |= HELPER;
            }
        }

        let mut origdstports = String::new();
        let mut loglevel = loglevel;
        // NAT rule(s)
        if actiontype & NATRULE != 0 {
            self.require_capability("NAT_ENABLED", &format!("{} rules", basictarget), false)?;
            let natrule = self.parse_matches(&rule_s)?;
            let r = self.handle_nat_rule(nat::NatArgs {
                dest: &dest,
                proto: &proto,
                ports: &ports,
                origdest: &origdest,
                action_target: if actiontype & ACTION != 0 { &actionchain } else { "" },
                action: &action,
                sourceref: sourceref.as_ref(),
                action_chain: if !inaction.is_empty() { &chain } else { "" },
                rule: natrule,
                source: &source,
                loglevel: if actiontype & ACTION != 0 { "" } else { &loglevel },
                log_action: &log_action,
                wildcard,
            })?;
            ports = r.ports;
            origdstports = r.origdstports;
            dest = r.server;
            if actiontype & NATONLY == 0 {
                rule_s = matches_s.clone();
                rule_s.push_str(&self.do_proto(&proto, &ports, &sports, true)?);
                rule_s.push_str(&self.do_user(&user)?);
                rule_s.push_str(&self.do_test(&mark, tc_mask)?);
                rule_s.push_str(&self.do_condition(&condition, &chain)?);
                rule_s.push_str(&raw_matches);
                loglevel = String::new();
                action = "ACCEPT".into();
                if origdest.contains('+') {
                    origdest = allip.clone();
                }
                helper = "-".into();
            }
        } else if actiontype & NONAT != 0 {
            let r = self.parse_matches(&rule_s)?;
            let sr = sourceref.clone().ok_or_else(|| self.err(ErrorKind::InvalidValue, format!("{} rules are not allowed here", action)))?;
            self.handle_nonat_rule(&action, &source, &dest, &origdest, &sr, &inaction, &chain, &loglevel, &log_action, r, wildcard)?;
        }
        let _ = &helper;

        // the filter table rule
        if actiontype & NATONLY == 0 {
            if actiontype & ACTION != 0 {
                action = actionchain.clone();
                let logjump = self.rules.actions.get(&basictarget).map(|a| a.options & LOGJUMP_OPT != 0).unwrap_or(false);
                if logjump {
                    log_action = basictarget.clone();
                } else {
                    loglevel = String::new();
                }
            }
            if !origdest.is_empty() {
                if origdest != "-" {
                    if actiontype & NATRULE == 0 {
                        self.require_capability("CONNTRACK_MATCH", "ORIGINAL DEST in a non-NAT rule", true)?;
                    }
                } else {
                    origdest = String::new();
                }
            }
            if self.caps.have("NEW_CONNTRACK_MATCH")? && !origdstports.is_empty() {
                rule_s.push_str(&format!("-m conntrack --ctorigdstport {} ", origdstports));
            }
            if actiontype & AUDIT != 0 {
                self.verify_audit(&action, None, None)?;
            }
            let cr = chainref.ok_or_else(|| self.err(ErrorKind::InvalidValue, "internal error: no chain"))?;
            if !self.unreachable_warning(wildcard || section == POLICYACTION_SECTION, cr) {
                let rule = self.parse_matches(&rule_s)?;
                let prerule = self.parse_matches(&prerule)?;
                let exceptionrule = self.parse_matches(&exceptionrule)?;
                let ug = usergenerated && loglevel.is_empty();
                self.expand_rule(ExpandArgs {
                    chain: cr,
                    restriction,
                    prerule,
                    rule,
                    source,
                    dest,
                    origdest,
                    target: action,
                    loglevel,
                    disposition: log_action,
                    exceptionrule,
                    usergenerated: ug,
                    logname: String::new(),
                    device: String::new(),
                    classid: String::new(),
                })?;
            }
        }
        Ok(true)
    }

    /// The single interface of a zone, or "".
    // Perl: Zones.pm::single_interface
    pub fn single_interface(&self, zone: &str) -> String {
        let ifs = self.zones.zone_interfaces(zone);
        if ifs.len() == 1 {
            ifs[0].clone()
        } else {
            String::new()
        }
    }

    /// `-m state`/`-m conntrack --ctstate` text.
    // Perl: Chains.pm::state_match
    pub fn state_match(&self, state: &str) -> String {
        if state == "ALL" || state == "-" {
            return String::new();
        }
        if self.caps.have("CONNTRACK_MATCH").unwrap_or(false) {
            format!("-m conntrack --ctstate {} ", state)
        } else {
            format!("-m state --state {} ", state)
        }
    }

    /// The raw-table part of an ACCEPT/NAT rule with a HELPER, or of an action
    /// that sets a helper.
    // Perl: Raw.pm::handle_helper_rule
    #[allow(clippy::too_many_arguments)]
    fn handle_helper_rule(&mut self, helper: &str, source: &str, dest: &str, proto: &str, ports: &str, sports: &str, sourceref: Option<&ZoneRef>, action_target: &str, actionchain: &str, user: &str, rule: &str) -> Result<()> {
        if helper != "-" {
            if !action_target.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, "A HELPER is not allowed with this ACTION"));
            }
            let cr = if actionchain.is_empty() { None } else { Some(self.ensure_raw_chain(actionchain)?) };
            self.process_conntrack_rule(cr, sourceref.cloned(), &format!("CT:helper:{}", helper), source, dest, proto, ports, sports, user, "-")?;
        } else {
            let rule = self.parse_matches(rule)?;
            let (chain, restriction) = if !actionchain.is_empty() {
                (self.ensure_raw_chain(actionchain)?, crate::chains::PREROUTE_RESTRICT)
            } else {
                let sr = sourceref.ok_or_else(|| self.err(ErrorKind::InvalidValue, "internal error: no source zone"))?;
                let c = self.ensure_raw_chain(&names::notrack_chain(&sr.name))?;
                (c, if sr.ztype == FIREWALL || sr.ztype == VSERVER { crate::chains::OUTPUT_RESTRICT } else { crate::chains::PREROUTE_RESTRICT })
            };
            self.expand_rule(ExpandArgs {
                chain,
                restriction,
                prerule: Vec::new(),
                rule,
                source: source.to_string(),
                dest: dest.to_string(),
                origdest: String::new(),
                target: action_target.to_string(),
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

    // Perl: Chains.pm::ensure_raw_chain
    pub fn ensure_raw_chain(&mut self, name: &str) -> Result<ChainId> {
        let c = self.chains.ensure_chain(Table::Raw, name)?;
        self.chains.get_mut(c).referenced = true;
        Ok(c)
    }

    /// The nat-table part of NONAT and ACCEPT+.
    // Perl: Nat.pm::handle_nonat_rule
    #[allow(clippy::too_many_arguments)]
    fn handle_nonat_rule(&mut self, action: &str, source: &str, dest: &str, origdest: &str, sourceref: &ZoneRef, inaction: &str, chain: &str, loglevel: &str, log_action: &str, rule: Vec<Match>, wildcard: bool) -> Result<()> {
        let sourcezone = sourceref.name.clone();
        if dest.contains(':') {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid DEST ({}) in {} rule", dest, action)));
        }
        let mut origdest = if origdest.is_empty() || origdest == "-" { String::new() } else { origdest.to_string() };
        if origdest == "detect" {
            let ifs = self.zones.zone_interfaces(&sourcezone);
            origdest = format!("detect:{}", ifs.join(" "));
        }
        let mut tgt = "RETURN".to_string();
        let mut loglevel = loglevel.to_string();
        let nonat_chain;
        if !inaction.is_empty() {
            nonat_chain = self.chains.ensure_chain(Table::Nat, chain)?;
        } else if sourceref.ztype == FIREWALL {
            nonat_chain = self.chains.id(Table::Nat, "OUTPUT")?;
        } else {
            nonat_chain = self.chains.ensure_chain(Table::Nat, &names::dnat_chain(&sourcezone))?;
            let interfaces = self.zones.zone_interfaces(&sourcezone);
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
                if !self.unreachable_warning(wildcard, c) {
                    self.expand_rule(ExpandArgs {
                        chain: c,
                        restriction: crate::chains::PREROUTE_RESTRICT,
                        prerule: Vec::new(),
                        rule: Vec::new(),
                        source: String::new(),
                        dest: String::new(),
                        origdest: String::new(),
                        target: "ACCEPT".into(),
                        loglevel: loglevel.clone(),
                        disposition: log_action.to_string(),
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
        if !self.unreachable_warning(wildcard, nonat_chain) {
            self.expand_rule(ExpandArgs {
                chain: nonat_chain,
                restriction: crate::chains::PREROUTE_RESTRICT,
                prerule: Vec::new(),
                rule,
                source: source.to_string(),
                dest: dest.to_string(),
                origdest,
                target: tgt,
                loglevel,
                disposition: log_action.to_string(),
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

/// `%section_rmap`.
pub fn section_rmap(s: u32) -> &'static str {
    match s {
        BLACKLIST_SECTION => "BLACKLIST",
        POLICYACTION_SECTION => "POLICYACTION",
        _ => section_name(s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_text_round_trip() {
        let v = vec![Match::p("6"), Match::new("tcp", "--dport 22")];
        assert_eq!(matches_text(&v), "-p 6 -m tcp --dport 22 ");
        assert_eq!(matches_text(&[]), "");
    }
}
