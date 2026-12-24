// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The snat file and nat-table actions.
//!
//! Shared-interface provider qualifiers (`iface(provider)`) add a realm match
//! (`provider_realm`).

use crate::config::capabilities::Cap;
use super::targets::TargetType;
use super::*;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, ChainId, Match, MatchSeq, Restriction, Table};
use crate::config::columns::{split_column_list, split_line, split_list, split_colon_list, SplitOpts};
use crate::config::reader::Item;
use crate::ruleset::RuleBuilder;
use crate::diag::{ErrorKind, FrameKind};
use crate::ipaddrs::{DCCP, SCTP, TCP, UDP};
use crate::proto::{Port, PortRange, PortSpec};

/// The columns of one snat rule after ACTION. A column is `None` when
/// omitted or `-` (SPORT is `None` in FORMAT 1, which has no such column).
#[derive(Debug, Clone)]
pub struct SnatCols {
    pub source: Option<String>,
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub ports: Option<String>,
    pub sports: Option<String>,
    pub ipsec: Option<String>,
    pub mark: Option<String>,
    pub user: Option<String>,
    pub condition: Option<String>,
    pub origdest: Option<String>,
    pub probability: Option<String>,
}

/// One snat rule (one protocol) while `process_snat_for_proto` works on it: the
/// columns, the decoded ACTION and what the steps add. Each interface of the
/// DEST column starts from the same rule: what one interface changes (the
/// target, the matches, the log level of an action, the columns) does not
/// carry over to the next.
#[derive(Clone)]
struct SnatRule {
    c: SnatCols,
    /// The ACTION without its log level (`MASQUERADE` or `SNAT` once
    /// decoded).
    action: String,
    /// The target: RETURN, LOG, MASQUERADE or SNAT (with `--to-source`
    /// and the options once built), or an action (its chain once used).
    target: String,
    /// The parameters of a LOG-type target or an action.
    params: String,
    loglevel: String,
    /// The disposition in log prefixes.
    logaction: String,
    actiontype: TargetType,
    /// `+`: the rule goes to the interface's `_snat` chain.
    pre_nat: bool,
    /// The parameters of SNAT and MASQUERADE (addresses or ports).
    addresses: String,
    /// `random` and `persistent`.
    options: String,
    add_snat_aliases: bool,
    /// Early (`+`) inline matches.
    prerule: String,
    inlinematches: String,
    /// The action whose body holds the rule (empty in the snat file).
    inaction: String,
    interfaces: String,
    destnets: String,
    /// The matches of the protocol, mark, user, probability, switch and
    /// IPSEC columns.
    baserule: Vec<Match>,
    chainref: Option<ChainId>,
}

/// One interface of a snat rule.
struct SnatIface {
    /// As written in DEST (it may carry an alias).
    full: String,
    /// The interface's name; empty for `$FW`.
    interface: String,
    chain: ChainId,
    cname: String,
    /// The matches the interface adds (a realm, the output device).
    rule: Vec<Match>,
    /// The protocol match of a rule with ports in its new source.
    exceptionrule: Vec<Match>,
    /// The rule is inside `if` commands that `conditional_rule_end` closes.
    detectaddress: bool,
    conditional: bool,
}

const SNAT_COLUMNS_1: [&str; 11] = ["action", "source", "dest", "proto", "dport|port", "ipsec", "mark", "user", "switch", "origdest", "probability"];
const SNAT_COLUMNS_2: [&str; 12] = ["action", "source", "dest", "proto", "dport|port", "sport", "ipsec", "mark", "user", "switch", "origdest", "probability"];

impl RuleBuilder<'_> {
    /// Split an snat line (file format 1 or 2) into ACTION (`None`: not
    /// given) and the other columns.
    fn split_snat_line(&mut self, text: &str) -> Result<(Option<String>, SnatCols)> {
        let fmt1 = self.cx.reader.file_format == 1;
        let cols: &[&str] = if fmt1 { &SNAT_COLUMNS_1 } else { &SNAT_COLUMNS_2 };
        let mut sp = split_line(text, "snat file", cols, &SplitOpts { inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, comments_allowed: true, have_comments: self.cx.cfg.caps.feature(Cap::Comments), ..Default::default() })?;
        for w in &sp.warnings {
            self.warn(w);
        }
        if let Some(c) = &sp.comment {
            self.chains.comment = c.clone();
        }
        self.rules.inline_matches = sp.inline_matches.clone();
        Ok(if fmt1 {
            let [action, source, dest, proto, ports, ipsec, mark, user, condition, origdest, probability] = sp.take();
            (action, SnatCols { source, dest, proto, ports, sports: None, ipsec, mark, user, condition, origdest, probability })
        } else {
            let [action, source, dest, proto, ports, sports, ipsec, mark, user, condition, origdest, probability] = sp.take();
            (action, SnatCols { source, dest, proto, ports, sports, ipsec, mark, user, condition, origdest, probability })
        })
    }

    /// A DEFAULTS line: its SOURCE column is the parameter list.
    fn snat_defaults(&mut self, action: &str, c: &SnatCols) -> Result<()> {
        let d = super::defaults_list(c.source.as_deref())?;
        self.default_action_params(action, &d)
    }

    /// The snat file.
    pub fn setup_snat(&mut self) -> Result<()> {
        if !self.open_file("snat", 2, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(l) = self.read_line()? {
            if first {
                first = false;
                self.cx.diag.progress2("Processing snat...");
                self.require_capability(Cap::NatEnabled, "a non-empty snat file", true)?;
            }
            let (action, c) = self.split_snat_line(&l.text)?;
            let Some(action) = action else {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            };
            if c.dest.is_none() {
                return Err(self.err(ErrorKind::Missing, "DEST must be specified"));
            }
            for proto in split_column_list(c.proto.as_deref(), "Protocol")? {
                let mut c1 = c.clone();
                c1.proto = proto;
                self.process_snat_for_proto(None, &action, c1)?;
            }
        }
        self.cx.location = None;
        Ok(())
    }

    /// One line of a nat-table action body.
    pub fn process_snat_action_line(&mut self, action: &str, chain: ChainId, text: &str, nolog: bool) -> Result<()> {
        let (a, c) = self.split_snat_line(text)?;
        let Some(a) = a else {
            return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
        };
        if a == "DEFAULTS" {
            return self.snat_defaults(action, &c);
        }
        let save = format!("{} ", self.rules.inline_matches);
        for proto in split_column_list(c.proto.as_deref(), "Protocol")? {
            let t = if nolog {
                a.clone()
            } else {
                let sup = format!("{}:{}:{}", self.cx.act.chain(), self.cx.act.get("loglevel").unwrap_or(""), self.cx.act.get("logtag").unwrap_or(""));
                merge_levels(&sup, &a)?
            };
            let mut c1 = c.clone();
            c1.proto = proto;
            self.process_snat_for_proto(Some(chain), &t, c1)?;
            self.rules.inline_matches = save.clone();
        }
        Ok(())
    }

    /// The DEST of a rule in an inline action body (given, `body`) merged
    /// with the invocation's (`None`: not given).
    fn merge_inline_source_dest(&self, body: &str, invocation: Option<&str>) -> Result<Option<String>> {
        let Some(invocation) = invocation else {
            // an empty body leaves the invocation's `-`
            return Ok(Some(body.to_string()).filter(|b| !b.is_empty()));
        };
        if !invocation.is_empty() {
            if !body.is_empty() {
                let msg = "Interface names cannot appear in the DEST column within an action body";
                if self.cx.family == Family::Ipv4 {
                    if body.contains(':') {
                        return Err(self.err(ErrorKind::InvalidValue, msg));
                    }
                    if let Some(p) = invocation.find(':') {
                        return Ok(Some(format!("{}:{}", &invocation[..p], body)));
                    }
                } else {
                    if body.contains(":[") || body.contains(":+") {
                        return Err(self.err(ErrorKind::InvalidValue, msg));
                    }
                    if invocation.contains(":[") || invocation.contains(":+") {
                        if let Some(p) = invocation.find(':') {
                            return Ok(Some(format!("{}:{}", &invocation[..p], body)));
                        }
                    }
                }
                return Ok(Some(format!("{}:{}", invocation, body)));
            }
            return Ok(Some(invocation.to_string()));
        }
        Ok(Some(body.to_string()))
    }

    /// Expand an inline action in the snat file.
    fn process_snat_inline(&mut self, inline: &str, chainref: ChainId, params: &str, loglevel: &str, c: SnatCols) -> Result<()> {
        let (level, tag) = match loglevel.split_once(':') {
            Some((l, t)) => (l.to_string(), t.to_string()),
            None => (loglevel.to_string(), String::new()),
        };
        let caller = self.chains.get(chainref).name.clone();
        let saved = self.push_action_params(inline, chainref, params, if level.is_empty() { "none" } else { &level }, &tag, &caller)?;
        let def = self.rules.actions.get(inline).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown inline action ({})", inline)))?;
        let nolog = def.options.contains(ActionOpts::NOLOG);
        let matches = format!("{} ", self.rules.inline_matches);
        self.cx.diag.progress(&format!("..Expanding inline action {}...", def.file));
        let caller_at = self.cx.push_open(FrameKind::Inline(inline.to_string()), &def.file, false)?;
        let save_comment = std::mem::take(&mut self.chains.comment);
        while let Some(item) = self.read_rule_item()? {
            let l = match item {
                Item::Line(l) => l,
                Item::Builtin(_) => return Err(self.builtin_in_inline_action("snat")),
                // invariant: as in an action file (process_action)
                Item::Section(s) => unreachable!("?SECTION {} in an inline action file", s),
            };
            let (maction, mc) = self.split_snat_line(&l.text)?;
            let Some(mut maction) = maction else {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            };
            if maction == "DEFAULTS" {
                self.snat_defaults(inline, &mc)?;
                continue;
            }
            if !nolog {
                let sup = format!("{}:{}:{}", self.cx.act.chain(), self.cx.act.get("loglevel").unwrap_or(""), self.cx.act.get("logtag").unwrap_or(""));
                maction = merge_levels(&sup, &maction)?;
            }
            let msource = mc.source.clone().or_else(|| c.source.clone());
            let mdest = match &mc.dest {
                None => c.dest.clone(),
                Some(d) => self.merge_inline_source_dest(d, c.dest.as_deref())?,
            };
            let mprotos = mc.proto.clone().or_else(|| c.proto.clone());
            for proto in split_column_list(mprotos.as_deref(), "Protocol")? {
                let cols = SnatCols {
                    source: msource.clone(),
                    dest: mdest.clone(),
                    proto,
                    ports: merge_column(&mc.ports, &c.ports),
                    sports: merge_column(&mc.sports, &c.sports),
                    ipsec: merge_column(&mc.ipsec, &c.ipsec),
                    mark: merge_column(&mc.mark, &c.mark),
                    user: merge_column(&mc.user, &c.user),
                    condition: merge_column(&mc.condition, &c.condition),
                    origdest: merge_column(&mc.origdest, &c.origdest),
                    probability: merge_column(&mc.probability, &c.probability),
                };
                self.process_snat_for_proto(Some(chainref), &maction, cols)?;
            }
            self.rules.inline_matches = matches.clone();
        }
        self.chains.comment = save_comment;
        self.pop_open(caller_at)?;
        self.sync_comment();
        self.pop_action_params(saved);
        Ok(())
    }

    /// A SNAT/MASQUERADE port or range `lo-hi`. Only validates: the script
    /// gets the ports as written.
    fn validate_snat_ports(&mut self, proto: Option<&str>, portpair: &str) -> Result<PortSpec> {
        if portpair.matches('-').count() > 1 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid port range ({})", portpair)));
        }
        let protonum = proto.and_then(|p| crate::ipaddrs::resolve_proto(self.cx.family, p).ok().flatten()).unwrap_or(0);
        // each end that is neither empty nor `0` is validated; both count as 0
        let mut end = |p: &str| -> Result<PortSpec> {
            if p.is_empty() || p == "0" {
                Ok(PortSpec::Single(Port(0)))
            } else {
                self.validate_port(&protonum.to_string(), p)
            }
        };
        let (spec, what) = match portpair.split_once('-') {
            Some((lo, hi)) => {
                let spec = match (end(lo)?, end(hi)?) {
                    (PortSpec::Single(lo), PortSpec::Single(hi)) if lo.0 != 0 && lo < hi => PortSpec::Range(PortRange { lo, hi }),
                    (lo @ PortSpec::RuntimeVar(_), hi) | (lo, hi @ PortSpec::RuntimeVar(_)) => PortSpec::RuntimeVar(format!("{}:{}", lo, hi)),
                    _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid port range ({})", portpair))),
                };
                (spec, "port range")
            }
            None => {
                if portpair.is_empty() || portpair == "0" {
                    return Err(self.err(ErrorKind::InvalidValue, "Invalid port number (0)"));
                }
                (end(portpair)?, "port")
            }
        };
        if !matches!(protonum, TCP | UDP | SCTP | DCCP) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Using a {} ( {} ) requires PROTO TCP, UDP, SCTP or DCCP", what, portpair)));
        }
        Ok(spec)
    }

    /// Process one snat rule (one protocol): decode the ACTION, read the
    /// DEST column, build the matches, then for each interface find the
    /// chain and emit the rule.
    pub fn process_snat_for_proto(&mut self, chainref_in: Option<ChainId>, origaction: &str, c: SnatCols) -> Result<()> {
        let mut r = self.snat_rule(chainref_in, origaction, c)?;
        self.snat_dest(&mut r)?;
        // protocol, ports, mark, user, probability
        r.baserule = self.do_proto(r.c.proto.as_deref(), r.c.ports.as_deref(), r.c.sports.as_deref(), true)?;
        r.baserule.extend(self.do_test(r.c.mark.as_deref(), self.cx.cfg.conf.globals.tc_mask)?);
        r.baserule.extend(self.do_user(r.c.user.as_deref())?);
        r.baserule.extend(self.do_probability(r.c.probability.as_deref())?);
        let iflist = split_list(&r.interfaces, "interface")?;
        for fullinterface in &iflist {
            self.snat_interface(&mut r.clone(), fullinterface, iflist.len())?;
        }
        Ok(())
    }

    /// Start a [`SnatRule`]: the inline matches (early ones apart) and the
    /// ACTION decoded.
    fn snat_rule(&mut self, chainref: Option<ChainId>, origaction: &str, c: SnatCols) -> Result<SnatRule> {
        let add_snat_aliases = self.cx.family == Family::Ipv4 && self.cx.cfg.conf.add_snat_aliases;
        let mut inlinematches = self.get_inline_matches(false)?;
        let mut prerule = String::new();
        let (action, loglevel) = split_action(origaction)?;
        // early matches: a `+` (after any blanks) at the start of the inline matches
        if let Some(m) = static_re!(r"^\s*\+").find(&inlinematches) {
            prerule = inlinematches[m.end()..].to_string();
            inlinematches.clear();
        }
        let mut r = SnatRule {
            c,
            action,
            target: String::new(),
            params: String::new(),
            loglevel,
            logaction: String::new(),
            actiontype: TargetType::default(),
            pre_nat: false,
            addresses: String::new(),
            options: String::new(),
            add_snat_aliases,
            prerule,
            inlinematches,
            inaction: String::new(),
            interfaces: String::new(),
            destnets: String::new(),
            baserule: Vec::new(),
            chainref,
        };
        self.decode_snat_action(&mut r)?;
        Ok(r)
    }

    /// The ACTION: MASQUERADE, SNAT, CONTINUE, a LOG-type target or an
    /// action, each with an optional `+`.
    fn decode_snat_action(&mut self, r: &mut SnatRule) -> Result<()> {
        let bt = |s: &RuleBuilder, t: &str| s.rules.builtin_target.get(t).copied().unwrap_or_default();
        if let Some(cp) = static_re!(r"^MASQUERADE(\+)?(?:\((.+)\))?$").captures(&r.action.clone()) {
            r.target = "MASQUERADE".to_string();
            r.action = r.target.clone();
            r.actiontype = bt(self, &r.target);
            r.pre_nat = cp.get(1).is_some();
            r.addresses = cp.get(2).map(|m| m.as_str().to_string()).unwrap_or_default();
            if let Some(m) = static_re!(r":?random$").find(&r.addresses.clone()) {
                r.addresses.truncate(m.start());
                r.options = "random".into();
            }
            r.add_snat_aliases = false;
            r.logaction = "MASQ".to_string();
        } else if let Some(cp) = static_re!(r"^SNAT(\+)?\((.+)\)$").captures(&r.action.clone()) {
            r.pre_nat = cp.get(1).is_some();
            r.addresses = cp[2].to_string();
            r.target = "SNAT".to_string();
            r.action = r.target.clone();
            r.actiontype = bt(self, &r.target);
            if let Some(p) = r.addresses.find(":persistent") {
                r.addresses.replace_range(p..p + ":persistent".len(), "");
                r.options.push_str(":persistent");
            }
            if let Some(p) = r.addresses.find(":random") {
                r.addresses.replace_range(p..p + ":random".len(), "");
                r.options.push_str(":random");
            }
            if let Some(o) = r.options.strip_prefix(':') {
                r.options = o.to_string();
            }
            r.logaction = "SNAT".to_string();
        } else if let Some(cp) = static_re!(r"^CONTINUE(\+)?$").captures(&r.action.clone()) {
            r.add_snat_aliases = false;
            r.target = "RETURN".to_string();
            r.actiontype = bt(self, &r.target);
            r.pre_nat = cp.get(1).is_some();
            r.logaction = "RETURN".to_string();
        } else {
            // the action's parameters: `ACTION(params)`
            let (t, p) = match static_re!(r"^(.*?)[(](.*)[)]$").captures(&r.action) {
                Some(cp) => (cp[1].to_string(), cp[2].to_string()),
                None => (r.action.clone(), String::new()),
            };
            r.target = t;
            r.params = p;
            r.pre_nat = r.target.ends_with('+');
            if r.pre_nat {
                r.target.pop();
            }
            r.actiontype = self.rules.targets.get(&r.target).copied().unwrap_or_default();
            if r.actiontype.contains(TargetType::LOGRULE) {
                r.logaction = "LOG".to_string();
                if r.target == "LOG" {
                    if r.loglevel.is_empty() {
                        return Err(self.err(ErrorKind::Missing, "LOG requires a log level"));
                    }
                } else {
                    r.target = format!("{}({})", r.target, r.params);
                    self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &r.action, None)?;
                    r.loglevel = if !r.loglevel.is_empty() { format!("{}:{}", r.target, r.loglevel) } else { r.target.clone() };
                    r.target = "LOG".to_string();
                }
            } else {
                if !r.actiontype.intersects(TargetType::ACTION | TargetType::INLINE) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid ACTION ({})", r.action)));
                }
                r.logaction = String::new();
            }
        }
        Ok(())
    }

    /// The DEST column: the interfaces and the destination networks. In an
    /// action body, the interface comes from the action's invocation.
    fn snat_dest(&mut self, r: &mut SnatRule) -> Result<()> {
        let mut param = String::new();
        if let Some(cr) = r.chainref {
            if let Some(a) = self.chains.get(cr).as_action() {
                let f: Vec<&str> = a.action.split(':').collect();
                r.inaction = f.first().copied().unwrap_or("").to_string();
                param = f.get(4).copied().unwrap_or("").to_string();
            }
            if r.pre_nat {
                return Err(self.err(ErrorKind::InvalidValue, "'+' is not allowed within an action body"));
            }
        }
        if !r.inaction.is_empty() {
            r.destnets = r.c.dest.clone().unwrap_or_default();
            r.interfaces = param.split_once('|').map(|(a, _)| a.to_string()).unwrap_or_default();
            return Ok(());
        }
        // DEST is given outside an action body; were it not, it would be the
        // interface `-`
        let dest = &r.c.dest.clone().unwrap_or_else(|| "-".into());
        if self.cx.family == Family::Ipv4 {
            if let Some(cp) = static_re!(r"^([^:]+)::([^:]*)$").captures(dest) {
                r.add_snat_aliases = false;
                r.destnets = cp[2].to_string();
                r.interfaces = cp[1].to_string();
            } else if let Some(cp) = static_re!(r"^([^:]+:[^:]+):([^:]+)$").captures(dest) {
                r.destnets = cp[2].to_string();
                r.interfaces = cp[1].to_string();
            } else if let Some(cp) = static_re!(r"^([^:]+):$").captures(dest) {
                r.add_snat_aliases = false;
                r.interfaces = cp[1].to_string();
            } else if let Some(cp) = static_re!(r"^([^:]+):([^:]*)$").captures(dest) {
                if cp[2].contains('.') || static_re!(r"^[+%!]").is_match(&cp[2]) {
                    r.interfaces = cp[1].to_string();
                    r.destnets = cp[2].to_string();
                } else {
                    r.interfaces = dest.clone();
                }
            } else {
                r.interfaces = dest.clone();
            }
        } else if let Some(cp) = static_re!(r"^(.+?):(.+)$").captures(dest) {
            r.interfaces = cp[1].to_string();
            r.destnets = cp[2].to_string();
        } else {
            r.interfaces = dest.clone();
        }
        Ok(())
    }

    /// The rule for one interface of the DEST column (`fullinterface` may
    /// carry an alias).
    fn snat_interface(&mut self, r: &mut SnatRule, fullinterface: &str, nifaces: usize) -> Result<()> {
        let (interface, rule) = if !r.inaction.is_empty() {
            let mut interface = fullinterface.to_string();
            if self.cx.family == Family::Ipv4 {
                if let Some(p) = interface.find(':') {
                    interface.truncate(p);
                }
            }
            (interface, Vec::new())
        } else {
            self.snat_chain(r, fullinterface, nifaces)?
        };
        // invariant: inaction is set only when called for an action chain
        // (chainref given); otherwise snat_chain sets chainref
        let cr = r.chainref.expect("snat chain");
        if self.chains.get(cr).complete {
            if !interface.is_empty() {
                self.warn(&format!("Interface {} entry generated no rule", interface));
            } else {
                self.warn("Entry generated no rule");
            }
            return Ok(());
        }
        let cname = self.chains.get(cr).name.clone();
        r.baserule.extend(self.do_condition(r.c.condition.as_deref(), &cname)?);
        self.snat_ipsec(r, &interface)?;
        let mut it = SnatIface { full: fullinterface.to_string(), interface, chain: cr, cname, rule, exceptionrule: Vec::new(), detectaddress: false, conditional: false };
        self.snat_to(r, &mut it)?;
        if r.actiontype.contains(TargetType::INLINE) {
            self.snat_inline(r, &it)
        } else {
            self.emit_snat_rule(r, &it)
        }
    }

    /// An interface in the snat file: `$FW` (the nat INPUT chain), or a
    /// known interface, with an optional `(provider)` of a shared interface
    /// (a realm match). Sets the chain (`_snat` with `+`, else the masquerade
    /// chain); returns the interface and the matches it adds.
    fn snat_chain(&mut self, r: &mut SnatRule, fullinterface: &str, nifaces: usize) -> Result<(String, Vec<Match>)> {
        let mut rule = Vec::new();
        let mut interface = fullinterface.to_string();
        let fw = self.cx.zones.firewall_zone().to_string();
        if interface == fw {
            if nifaces == 1 {
                if r.pre_nat {
                    return Err(self.err(ErrorKind::InvalidValue, "'+' not valid when the DEST is $FW"));
                }
                if r.action == "MASQUERADE" {
                    return Err(self.err(ErrorKind::InvalidValue, "'MASQUERADE' not allowed when DEST is $FW"));
                }
                self.require_capability(Cap::NatInputChain, "$FW in the DEST column", false)?;
                interface.clear();
            } else {
                return Err(self.err(ErrorKind::InvalidValue, "$FW may not appear in a list of interfaces"));
            }
        } else {
            if self.cx.family == Family::Ipv4 {
                if let Some(p) = interface.find(':') {
                    interface.truncate(p);
                }
            }
            if let Some(cp) = static_re!(r"^(.*)[(](\w*)[)]$").captures(&interface.clone()) {
                interface = cp[1].to_string();
                let provider = cp[2].to_string();
                if provider.is_empty() {
                    return Err(self.err(ErrorKind::Missing, format!("Missing Provider ({})", r.c.dest.as_deref().unwrap_or("-"))));
                }
                if let Some(d) = &mut r.c.dest {
                    *d = static_re!(r"[(]\w*[)]").replacen(d, 1, "").to_string();
                }
                let realm = self.provider_realm(&provider)?;
                if realm == 0 {
                    return Err(self.err(ErrorKind::InvalidValue, format!("{} is not a shared-interface provider", provider)));
                }
                rule.push(Match::of("realm", &format!("--realm {}", realm)));
            }
            self.check_interface_name(&interface)?;
            let Some(iref) = self.cx.zones.known_interface(&interface) else {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)));
            };
            if !iref.root.is_empty() {
                if interface == iref.physical {
                    interface = iref.name.clone();
                }
            } else {
                rule.extend(self.match_dest_dev(&interface, false)?);
                interface = iref.name.clone();
            }
        }
        r.chainref = Some(if !interface.is_empty() {
            let base = self.ibase(&interface);
            let name = if r.pre_nat { format!("{}_snat", base) } else { names::masq_chain(&base) };
            self.chains.ensure_chain(Table::Nat, &name)?
        } else {
            self.chains.id(Table::Nat, "INPUT")?
        });
        Ok((interface, rule))
    }

    /// The IPSEC column, or the policy match that keeps an IPSEC zone's
    /// traffic out.
    fn snat_ipsec(&mut self, r: &mut SnatRule, interface: &str) -> Result<()> {
        if let Some(ipsec) = &r.c.ipsec {
            if !self.cx.cfg.caps.feature(Cap::PolicyMatch) {
                return Err(self.err(ErrorKind::Capability, "Non-empty IPSEC column requires policy match support in your kernel and iptables"));
            }
            let dir = if !interface.is_empty() { "out" } else { "in" };
            if ipsec.eq_ignore_ascii_case("yes") {
                r.baserule.extend(self.do_ipsec_options(dir, "ipsec", "")?);
            } else if ipsec.eq_ignore_ascii_case("no") {
                r.baserule.extend(self.do_ipsec_options(dir, "none", "")?);
            } else {
                r.baserule.extend(self.do_ipsec_options(dir, "ipsec", ipsec)?);
            }
        } else if self.cx.zones.have_ipsec {
            r.baserule.push(Match::of("policy", if !interface.is_empty() { "--pol none --dir out" } else { "--pol none --dir in" }));
        }
        Ok(())
    }

    /// The new source of SNAT (`--to-source`, `detect`) and the ports of
    /// MASQUERADE (`--to-ports`).
    fn snat_to(&mut self, r: &mut SnatRule, it: &mut SnatIface) -> Result<()> {
        let cr = it.chain;
        if r.action == "SNAT" {
            if r.addresses == "detect" {
                if it.interface.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, "'detect' not allowed when the destination is $FW"));
                }
                let variable = self.get_interface_address(&it.interface);
                r.target.push_str(&format!(" --to-source {}", variable));
                if self.cx.zones.known_interface(&it.interface).is_some_and(|i| self.iface_optional(&i)) {
                    self.chains.add_commands(cr, &["", &format!("if [ \"{}\" != 0.0.0.0 ]; then", variable)]);
                    self.chains.incr_cmd_level(cr);
                    it.detectaddress = true;
                }
            } else {
                if r.addresses.is_empty() {
                    return Err(self.err(ErrorKind::Missing, "SNAT rules must spacify a new source address and/or new source ports"));
                }
                let mut addrlist = String::new();
                let addrs = split_list(&r.addresses, "address")?;
                if addrs.len() > 1 {
                    return Err(self.err(ErrorKind::InvalidValue, "Only one SNAT address may be specified"));
                }
                for addr in addrs {
                    addrlist.push_str(&self.snat_address(r.c.proto.clone().as_deref(), addr, it)?);
                }
                r.target.push_str(&addrlist);
            }
        } else if r.action == "MASQUERADE" {
            if it.interface.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, "'MASQUERADE' not allowed when the destination is $FW'"));
            }
            if !r.addresses.is_empty() {
                self.validate_snat_ports(r.c.proto.clone().as_deref(), &r.addresses)?;
                r.target.push_str(&format!(" --to-ports {}", r.addresses));
                it.exceptionrule = self.do_proto(r.c.proto.as_deref(), None, None, true)?;
            }
        }
        Ok(())
    }

    /// One SNAT address: a run-time address (`&iface`, `%iface`, with
    /// ports), an IPv4 address, range or `:ports`, or an IPv6 address or
    /// range (bracketed when it has ports). Returns its `--to-source`.
    fn snat_address(&mut self, proto: Option<&str>, mut addr: String, it: &mut SnatIface) -> Result<String> {
        let cr = it.chain;
        let mut addrlist = String::new();
        if let Some(cp) = static_re!(r"^([&%])(.+)$").captures(&addr.clone()) {
            // invariant: group 1 matched one of `&` and `%`
            let t = cp[1].chars().next().expect("& or %");
            let mut iface = cp[2].to_string();
            let mut aports = String::new();
            if let Some(p) = iface.find(':') {
                if p + 1 < iface.len() {
                    let pp = iface[p + 1..].to_string();
                    self.validate_snat_ports(proto, &pp)?;
                    aports = format!(":{}", pp);
                    iface.truncate(p);
                }
            }
            if let Some(name) = crate::rtvars::address_variable_name(&iface) {
                it.conditional = self.conditional_rule(cr, &addr)?;
                addrlist.push_str(&format!(" --to-source ${}{} ", name, aports));
            } else {
                it.conditional = self.conditional_rule(cr, &addr)?;
                if it.conditional {
                    addr = self.get_interface_address(&iface);
                } else {
                    addr = format!("{} ", self.record_runtime_address(t, &iface)?);
                }
                if !aports.is_empty() {
                    let a = addr.trim_end().to_string();
                    addr = if self.cx.family == Family::Ipv4 { format!("{}{} ", a, aports) } else { format!("[{}]{} ", a, aports) };
                }
                addrlist.push_str(&format!(" --to-source {}", addr));
            }
        } else if self.cx.family == Family::Ipv4 {
            if static_re!(r"^.*\..*\..*\.").is_match(&addr) {
                let (ipaddr, rest) = match addr.split_once(':') {
                    Some((a, r)) => (a.to_string(), Some(r.to_string())),
                    None => (addr.clone(), None),
                };
                if let Some(cp) = static_re!(r"^(.+)-(.+)$").captures(&ipaddr) {
                    self.ipctx().validate_range(&cp[1], &cp[2])?;
                } else {
                    self.ipctx().validate_address(&ipaddr, false)?;
                }
                match rest.filter(|r| !r.is_empty()) {
                    Some(r) => {
                        self.validate_snat_ports(proto, &r)?;
                        addrlist.push_str(&format!(" --to-source {}", addr));
                    }
                    None => addrlist.push_str(&format!(" --to-source {}", ipaddr)),
                }
                if addr.contains(':') {
                    it.exceptionrule = self.do_proto(proto, None, None, true)?;
                }
            } else {
                let p = addr.strip_prefix(':').unwrap_or(&addr).to_string();
                if p.is_empty() || p == "-" {
                    return Err(self.err(ErrorKind::Missing, format!("Missing Address or Port[-range] ({})", addr)));
                }
                self.validate_snat_ports(proto, &p)?;
                addrlist.push_str(&format!(" --to-source :{}", p));
                it.exceptionrule = self.do_proto(proto, None, None, true)?;
            }
        } else if addr.starts_with('[') {
            let mut aports = None;
            if let Some(cp) = static_re!(r":([^\]:]+)$").captures(&addr.clone()) {
                aports = Some(cp[1].to_string());
                addr.truncate(addr.len() - cp[0].len());
            }
            let a2 = addr.clone();
            let Some(cp) = static_re!(r"^\[(.+)\]$").captures(&a2) else {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid IPv6 Address ({})", addr)));
            };
            addr = cp[1].replacen("]-[", "-", 1);
            if let Some(cp) = static_re!(r"^(.+)-(.+)$").captures(&addr) {
                self.ipctx().validate_range(&cp[1], &cp[2])?;
            } else {
                self.ipctx().validate_address(&addr, false)?;
            }
            if let Some(p) = aports.filter(|p| !p.is_empty()) {
                self.validate_snat_ports(proto, &p)?;
                it.exceptionrule = self.do_proto(proto, None, None, true)?;
                addr = format!("[{}]:{}", addr, p);
            }
            addrlist.push_str(&format!(" --to-source {}", addr));
        } else {
            if let Some(cp) = static_re!(r"^(.+)-(.+)$").captures(&addr) {
                self.ipctx().validate_range(&cp[1], &cp[2])?;
            } else {
                self.ipctx().validate_address(&addr, false)?;
            }
            addrlist.push_str(&format!(" --to-source {}", addr));
        }
        Ok(addrlist)
    }

    /// An inline action in the snat file: its body with this rule's
    /// columns.
    fn snat_inline(&mut self, r: &SnatRule, it: &SnatIface) -> Result<()> {
        if !r.actiontype.contains(TargetType::NAT_TABLE) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the snat file", r.target)));
        }
        // an IPv6 DEST `interface:-` leaves the destination networks `-`: none
        let idest = if !r.destnets.is_empty() && r.destnets != "-" {
            if !r.inaction.is_empty() || !it.interface.is_empty() {
                Some(format!("{}:{}", it.interface, r.destnets))
            } else {
                Some(r.destnets.clone())
            }
        } else if !r.inaction.is_empty() {
            None
        } else {
            Some(it.interface.clone())
        };
        let cols = SnatCols { dest: idest, ..r.c.clone() };
        self.process_snat_inline(&r.target.clone(), it.chain, &r.params, &r.loglevel, cols)
    }

    /// The rule itself: the target (an action's chain, or SNAT/MASQUERADE
    /// with their options), the expanded rule, and the aliases to add.
    fn emit_snat_rule(&mut self, r: &mut SnatRule, it: &SnatIface) -> Result<()> {
        let cr = it.chain;
        if r.actiontype.contains(TargetType::ACTION) {
            self.snat_action_target(r, it)?;
        } else {
            let opts = if r.options.is_empty() { Vec::new() } else { split_colon_list(&r.options, "option")? };
            for option in opts {
                if option == "random" {
                    r.target.push_str(" --random");
                    if self.cx.family == Family::Ipv6 {
                        self.require_capability(Cap::MasqueradeTgt, &format!("{} rules", r.action), false)?;
                    }
                } else if option == "persistent" {
                    if r.action == "MASQUERADE" {
                        return Err(self.err(ErrorKind::InvalidValue, "':persistent' is not allowed in a MASQUERADE rule"));
                    }
                    self.require_capability(Cap::PersistentSnat, ":persistent", true)?;
                    r.target.push_str(" --persistent");
                } else {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid {} option ({})", r.action, option)));
                }
            }
        }
        let source = r.c.source.get_or_insert_with(|| self.cx.family.allip().to_string()).clone();
        let rdest = if !r.destnets.is_empty() && r.destnets != "-" { r.destnets.clone() } else { self.cx.family.allip().to_string() };
        if !self.unreachable_warning(false, cr) {
            let mut rule = MatchSeq::from(r.baserule.clone());
            rule.push_text(&r.inlinematches);
            rule.extend(it.rule.iter().cloned());
            let rule_m = self.merge_matches(&rule)?;
            let pre_m = self.parse_matches(&r.prerule)?;
            let exc_m = self.merge_matches(&it.exceptionrule.clone().into())?;
            self.expand_rule(ExpandArgs {
                chain: cr,
                restriction: if !it.interface.is_empty() { Restriction::POSTROUTE } else { Restriction::INPUT },
                prerule: pre_m,
                rule: rule_m,
                source: Some(source),
                dest: Some(rdest),
                origdest: r.c.origdest.clone(),
                target: r.target.clone(),
                loglevel: r.loglevel.clone(),
                disposition: r.logaction.clone(),
                exceptionrule: exc_m,
                usergenerated: false,
                logname: String::new(),
                device: String::new(),
                classid: String::new(),
            })?;
        }
        if it.detectaddress || it.conditional {
            self.conditional_rule_end(cr);
        }
        if !it.interface.is_empty() && r.add_snat_aliases && !r.addresses.is_empty() {
            self.add_snat_aliases(&r.addresses, &it.full)?;
        }
        Ok(())
    }

    /// An action in the snat file: its chain becomes the target.
    fn snat_action_target(&mut self, r: &mut SnatRule, it: &SnatIface) -> Result<()> {
        if !r.actiontype.contains(TargetType::NAT_TABLE) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the snat file", r.target)));
        }
        r.c.proto = self.determine_action_protocol(&r.target, r.c.proto.as_deref())?;
        if r.c.proto.is_some() {
            r.c.ports = self.determine_action_dport(&r.target, r.c.ports.as_deref())?;
        }
        let normalized = self.normalize_action(&r.target, &r.loglevel, &format!("{}|{}", it.interface, r.params));
        if self.rules.active.get(&r.target).copied().unwrap_or_default() > 0 {
            let mut stack = self.rules.actionstack.clone();
            stack.push(normalized.clone());
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} invoked Recursively ({})", r.target, stack.join("->"))));
        }
        let ar = match self.use_action(Table::Nat, &normalized)? {
            Some(mut ar) => {
                let mut whole = normalized.clone();
                self.process_action(&mut whole, &mut ar, &it.cname)?;
                ar
            }
            None => self.rules.usedactions[&normalized],
        };
        let tname = r.target.clone();
        r.target = self.chains.get(ar).name.clone();
        if self.rules.actions.get(&tname).is_some_and(|a| a.options.contains(ActionOpts::LOGJUMP)) {
            r.logaction = r.target.clone();
        } else {
            r.loglevel.clear();
        }
        Ok(())
    }

    /// ADD_SNAT_ALIASES: the SNAT addresses to add to the interface (or to
    /// its aliases, numbered from the one given).
    fn add_snat_aliases(&mut self, addresses: &str, fullinterface: &str) -> Result<()> {
        let parts: Vec<&str> = fullinterface.splitn(3, ':').collect();
        if parts.len() > 2 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid alias ({}:{})", parts[1], parts[2])));
        }
        let ifname = parts[0].to_string();
        let mut alias: Option<String> = parts.get(1).map(|s| s.to_string());
        for address in split_list(addresses, "address")? {
            let addrs = address.split(':').next().unwrap_or("").to_string();
            if addrs.is_empty() || addrs == "detect" {
                continue;
            }
            for a in crate::ipaddrs::ip_range_explicit(&addrs)? {
                if !self.rules.addresses_to_add.iter().any(|(e, _)| *e == a) {
                    match &mut alias {
                        Some(al) => {
                            self.rules.addresses_to_add.push((a.clone(), format!("{}:{}", ifname, al)));
                            *al = increment_alias(al);
                        }
                        None => self.rules.addresses_to_add.push((a.clone(), ifname.clone())),
                    }
                }
            }
        }
        Ok(())
    }
}

/// The string increment of an alias, for numeric and alphanumeric aliases:
/// digits and letters carry ("a9" -> "b0", "zz" -> "aaa").
fn increment_alias(s: &str) -> String {
    if let Ok(n) = s.parse::<i64>() {
        return (n + 1).to_string();
    }
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        return "1".into();
    }
    let mut b: Vec<u8> = s.bytes().collect();
    let mut i = b.len();
    loop {
        if i == 0 {
            let first = s.as_bytes()[0];
            let ins = if first.is_ascii_digit() { b'1' } else if first.is_ascii_uppercase() { b'A' } else { b'a' };
            b.insert(0, ins);
            break;
        }
        i -= 1;
        match b[i] {
            b'9' => b[i] = b'0',
            b'z' => b[i] = b'a',
            b'Z' => b[i] = b'A',
            c => {
                b[i] = c + 1;
                break;
            }
        }
    }
    // all ASCII: only ASCII alphanumerics were changed or inserted
    b.into_iter().map(char::from).collect()
}

#[cfg(test)]
mod tests {
    use super::increment_alias;

    /// An action with a log level and several interfaces logs on each: every
    /// interface invokes the action with the level, as two lines would.
    #[test]
    fn action_log_level_applies_to_every_interface() {
        let snat = "?FORMAT 2\nmysnat:info\t192.168.9.0/24\teth0,ppp0\n";
        let (mut c, _d) = crate::compiler::tests_support::case_ctx_with("v4-snat", &[("snat", snat)]);
        let text = crate::compiler::compile_to_preview(&mut c).unwrap();
        // The two instances are the same (both log), so the optimizer
        // merges them into one chain; without the level on ppp0 they differ.
        let target = |iface: &str| {
            let head = format!("-A POSTROUTING -o {} -s 192.168.9.0/24 -j ", iface);
            text.lines().find_map(|l| l.strip_prefix(head.as_str())).unwrap_or_else(|| panic!("{}", text)).to_string()
        };
        assert_eq!(target("eth0"), target("ppp0"), "{}", text);
        let chain = format!("-A {} ", target("ppp0"));
        assert!(text.lines().any(|l| l.starts_with(&chain) && l.contains("--log-prefix \"mysnat RETURN \"")), "{}", text);

        let nft = crate::compiler::tests_support::case_preview_nftables("v4-snat", &[("snat", snat)]);
        let jumps: Vec<&str> = nft.lines().filter(|l| l.contains("192.168.9.0/24")).collect();
        assert_eq!(jumps, ["add rule ip shorewallng nat/POSTROUTING oifname { \"eth0\", \"ppp0\" } ip saddr 192.168.9.0/24 counter jump nat/.tcomb0"], "{}", nft);
        assert!(nft.contains("add rule ip shorewallng nat/.tcomb0 ip saddr 192.168.7.0/24 update @hashlimit.lograte"), "{}", nft);
    }

    /// The SNAT/MASQUERADE port checks: `ok`, or the error.
    #[test]
    fn snat_port_pairs() {
        let mut cx = crate::compiler::tests_support::case_ctx("v4-snat");
        crate::compiler::tests_support::load(&mut cx).unwrap();
        let mut c = crate::ruleset::RuleBuilder::new(&mut cx);
        let got: Vec<String> = [
            ("tcp", "22"), ("tcp", "0"), ("tcp", "1000-2000"), ("tcp", "2000-1000"), ("tcp", "0-5"), ("tcp", "5-0"), ("tcp", "-5"), ("tcp", "1-2-3"),
            ("tcp", "ssh-http"), ("tcp", "0x10-0x20"), ("tcp", "%{A}-%{B}"), ("tcp", "%{A}"), ("tcp", "70000"), ("tcp", "1000:2000"),
            ("udp", "53"), ("icmp", "22"), ("icmp", "1-2"), ("udplite", "22"), ("tcp", ""),
        ]
        .iter()
        .map(|(p, pp)| format!("{} {} {}", p, pp, c.validate_snat_ports(Some(p), pp).map(|_| "ok".to_string()).unwrap_or_else(|e| e.to_string())))
        .collect();
        let expected = [
            "tcp 22 ok",
            "tcp 0 Invalid port number (0)",
            "tcp 1000-2000 ok",
            "tcp 2000-1000 Invalid port range (2000-1000)",
            "tcp 0-5 Invalid port range (0-5)",
            "tcp 5-0 Invalid port range (5-0)",
            "tcp -5 Invalid port range (-5)",
            "tcp 1-2-3 Invalid port range (1-2-3)",
            "tcp ssh-http ok",
            "tcp 0x10-0x20 ok",
            "tcp %{A}-%{B} ok",
            "tcp %{A} ok",
            "tcp 70000 Invalid/Unknown tcp port/service (70000)",
            "tcp 1000:2000 Invalid/Unknown tcp port/service (1000:2000)",
            "udp 53 ok",
            "icmp 22 Using a port ( 22 ) requires PROTO TCP, UDP, SCTP or DCCP",
            "icmp 1-2 Using a port range ( 1-2 ) requires PROTO TCP, UDP, SCTP or DCCP",
            "udplite 22 Using a port ( 22 ) requires PROTO TCP, UDP, SCTP or DCCP",
            "tcp  Invalid port number (0)",
        ];
        assert_eq!(got, expected, "\n{}\n", got.join("\n"));
    }

    #[test]
    fn alias_string_increment() {
        assert_eq!(increment_alias("0"), "1");
        assert_eq!(increment_alias("9"), "10");
        assert_eq!(increment_alias("a9"), "b0");
        assert_eq!(increment_alias("Az"), "Ba");
        assert_eq!(increment_alias("zz"), "aaa");
    }
}
