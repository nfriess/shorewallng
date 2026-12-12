// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The mangle file, mangle-table actions and the secmarks file
//! (Perl: Rules.pm `process_mangle_rule`, `process_mangle_rule1`,
//! `process_mangle_inline`; Tc.pm `process_secmark_rule`).
//!
//! Commands that need the traffic-shaping or provider tables (CLASSIFY with
//! TC_ENABLED=Internal/Shared, SAME) are phase 8 and fail as Perl does without
//! those tables.

use super::targets as tg;
use super::{merge_macro_column, split_action};
use crate::chains::expand::ExpandArgs;
use crate::chains::{ChainId, Jump, Match, Table};
use crate::config::columns::{split_line, split_list, split_list1, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::domatch::{dscp_value, in_hex, numeric_value, re};
use crate::family::Family;

// Mangle table allowed chains enumeration (Perl: Chains.pm)
pub const PREROUTING: u32 = 1;
pub const INPUT: u32 = 2;
pub const FORWARD: u32 = 4;
pub const OUTPUT: u32 = 8;
pub const POSTROUTING: u32 = 16;
pub const STICKY: u32 = 32;
pub const STICKO: u32 = 64;
pub const REALPREROUTING: u32 = 128;
pub const REALINPUT: u32 = 256;
pub const REALOUTPUT: u32 = 512;
pub const REALPOSTROUTING: u32 = 1024;
pub const ALLCHAINS: u32 = 2047;
pub const ACTIONCHAIN: u32 = 2048;

const SMALLMARK: u32 = 1;
const HIGHMARK: u32 = 2;

/// Columns of a mangle rule after the ACTION.
#[derive(Debug, Clone, Default)]
pub struct MangleCols {
    pub source: String,
    pub dest: String,
    pub proto: String,
    pub ports: String,
    pub sports: String,
    pub user: String,
    pub testval: String,
    pub length: String,
    pub tos: String,
    pub connbytes: String,
    pub helper: String,
    pub headers: String,
    pub probability: String,
    pub dscp: String,
    pub state: String,
    pub time: String,
    pub condition: String,
}

/// Column names of the mangle file. Perl spells the IPv4 DSCP column `scp`.
const MANGLE_COLUMNS_V4: [&str; 17] = ["mark|action", "source", "dest", "proto", "dport", "sport", "user", "test", "length", "tos", "connbytes", "helper", "probability", "scp", "state", "time", "switch"];
const MANGLE_COLUMNS_V6: [&str; 18] = ["mark|action", "source", "dest", "proto", "dport", "sport", "user", "test", "length", "tos", "connbytes", "helper", "headers", "probability", "dscp", "state", "time", "switch"];

fn chain_name(n: u32) -> &'static str {
    match n {
        1 => "tcpre",
        2 => "tcin",
        4 => "tcfor",
        8 => "tcout",
        16 => "tcpost",
        32 => "sticky",
        64 => "sticko",
        128 => "PREROUTING",
        256 => "INPUT",
        512 => "OUTPUT",
        1024 => "POSTROUTING",
        _ => "",
    }
}

fn chain_label(n: u32) -> &'static str {
    match n {
        1 => "PREROUTING",
        2 => "INPUT",
        4 => "FORWARD",
        8 => "OUTPUT",
        16 => "POSTROUTING",
        _ => "",
    }
}

/// (defaultchain, allowedchains, minparams, maxparams) of the builtin commands.
fn command(cmd: &str) -> Option<(u32, u32, usize, usize)> {
    Some(match cmd {
        "ADD" | "DEL" => (PREROUTING, ALLCHAINS, 1, 1),
        "CHECKSUM" => (POSTROUTING, POSTROUTING | FORWARD | OUTPUT, 0, 0),
        "CLASSIFY" => (POSTROUTING, POSTROUTING | FORWARD | OUTPUT, 1, 1),
        "CONNMARK" | "MARK" => (0, ALLCHAINS, 1, 1),
        "CONTINUE" => (0, ALLCHAINS, 0, 0),
        "DIVERT" | "DIVERTHA" => (REALPREROUTING, PREROUTING | REALPREROUTING, 0, 0),
        "DROP" => (0, PREROUTING | FORWARD | OUTPUT | POSTROUTING, 0, 0),
        "DSCP" => (POSTROUTING, PREROUTING | FORWARD | OUTPUT | POSTROUTING, 1, 1),
        "ECN" => (POSTROUTING, ALLCHAINS, 0, 0),
        "HL" | "TTL" => (FORWARD, PREROUTING | FORWARD, 1, 1),
        "INLINE" => (0, ALLCHAINS, 0, 0),
        "IMQ" => (PREROUTING, PREROUTING, 1, 1),
        "IPTABLES" | "IP6TABLES" => (0, ALLCHAINS, 0, 1),
        "IPMARK" => (0, ALLCHAINS, 0, 4),
        "NFLOG" => (0, ALLCHAINS, 0, 3),
        "RESTORE" | "SAVE" => (0, PREROUTING | INPUT | FORWARD | OUTPUT | POSTROUTING | REALPREROUTING | REALINPUT | REALOUTPUT | REALPOSTROUTING, 0, 1),
        "SAME" => (PREROUTING, PREROUTING | OUTPUT | STICKY | STICKO, 0, 1),
        "TCPMSS" => (FORWARD, FORWARD | POSTROUTING, 0, 2),
        "TOS" => (0, PREROUTING | FORWARD | OUTPUT | POSTROUTING, 1, 1),
        "TPROXY" => (REALPREROUTING, PREROUTING | REALPREROUTING, 0, 2),
        _ => return None,
    })
}

/// Variables of one `process_mangle_rule1` invocation.
struct M {
    chain: u32,
    designator: u32,
    default_chain: u32,
    target: String,
    matches: String,
    params: String,
    done: bool,
    restriction: u32,
    exceptionrule: String,
    ttl: u64,
    usergenerated: bool,
    table: Table,
    tabletype: u32,
    cmd: String,
    /// TC device of a CLASSIFY rule (Internal/Shared TC).
    device: String,
}

impl Ctx {
    fn mangle_err(&self, msg: impl Into<String>) -> Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    /// Split a mangle line into its action and columns.
    fn split_mangle_line(&mut self, text: &str, what: &str) -> Result<(String, MangleCols)> {
        let v4 = self.family == Family::Ipv4;
        let cols: &[&str] = if v4 { &MANGLE_COLUMNS_V4 } else { &MANGLE_COLUMNS_V6 };
        let sp = split_line(text, what, cols, &SplitOpts { inline: true, comments_allowed: true, have_comments: self.caps.have("COMMENTS")?, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
        for w in &sp.warnings {
            self.warn(w);
        }
        if let Some(c) = &sp.comment {
            self.chains.comment = c.clone();
        }
        self.rules.inline_matches = sp.inline_matches.clone();
        let c = sp.columns;
        let g = |i: usize| c[i].clone();
        let m = if v4 {
            MangleCols { source: g(1), dest: g(2), proto: g(3), ports: g(4), sports: g(5), user: g(6), testval: g(7), length: g(8), tos: g(9), connbytes: g(10), helper: g(11), headers: "-".into(), probability: g(12), dscp: g(13), state: g(14), time: g(15), condition: g(16) }
        } else {
            MangleCols { source: g(1), dest: g(2), proto: g(3), ports: g(4), sports: g(5), user: g(6), testval: g(7), length: g(8), tos: g(9), connbytes: g(10), helper: g(11), headers: g(12), probability: g(13), dscp: g(14), state: g(15), time: g(16), condition: g(17) }
        };
        Ok((g(0), m))
    }

    /// One line of the mangle file (or of a mangle action when `chain` is given).
    // Perl: Rules.pm::process_mangle_rule
    pub fn process_mangle_rule(&mut self, chain: Option<ChainId>, text: &str) -> Result<()> {
        let (action, c) = self.split_mangle_line(text, "mangle file")?;
        let protos = split_list(&c.proto, "Protocol").map_err(|e| e.locate(self.location.as_ref()))?;
        let save = format!("{} ", self.rules.inline_matches);
        for p in protos {
            let mut c1 = c.clone();
            c1.proto = p;
            self.process_mangle_rule1(chain, &action, c1)?;
            self.rules.inline_matches = save.clone();
        }
        Ok(())
    }

    /// The `mark` part of MARK, CONNMARK, SAVE and RESTORE.
    fn handle_mark_param(&mut self, m: &mut M, option: &str, marktype: u32, c: &MangleCols, raw_matches: &str, prerule: &[Match]) -> Result<()> {
        let mut and_or = "";
        if let Some(r) = m.params.strip_prefix('|') {
            and_or = "|";
            m.params = r.to_string();
        } else if let Some(r) = m.params.strip_prefix('&') {
            and_or = "&";
            m.params = r.to_string();
        }
        let tc_mask = self.conf.globals.tc_mask;
        if m.params.contains('-') {
            // a mark range
            if !and_or.is_empty() {
                return Err(self.mangle_err("'|' and '&' may not be used with a mark range"));
            }
            if !matches!(m.cmd.as_str(), "MARK" | "CONNMARK") {
                return Err(self.mangle_err(format!("A mark range is is not allowed with ACTION {}", m.cmd)));
            }
            let (mark, mark2) = m.params.split_once('-').map(|(a, b)| (a.to_string(), b.to_string())).unwrap();
            let mut markval = self.validate_mark(&mark)?;
            if mark.contains('/') {
                return Err(self.mangle_err(format!("Invalid mark range ({}-{})", mark, mark2)));
            }
            let mark2val = self.validate_mark(&mark2)?;
            if markval >= mark2val {
                return Err(self.mangle_err(format!("Invalid mark range ({}-{})", mark, mark2)));
            }
            self.require_capability("STATISTIC_MATCH", "A mark range", true)?;
            let mask = match mark2.split_once('/') {
                Some((_, mk)) if !mk.is_empty() => numeric_value(mk).unwrap_or(0),
                _ => tc_mask,
            };
            let mut increment: u64 = 1;
            let mut shift = 0;
            while increment & mask == 0 && shift < 64 {
                increment <<= 1;
                shift += 1;
            }
            let mask_s = in_hex(mask);
            let marks = ((mark2val - markval) >> shift) + 1;
            if m.chain == 0 {
                m.chain = m.designator;
            }
            if m.chain == 0 {
                m.chain = m.default_chain;
            }
            let option = if !option.is_empty() {
                option.to_string()
            } else {
                "--set-mark".to_string()
            };
            let name = chain_name(m.chain).to_string();
            let chainref = self.chains.ensure_chain(m.table, &name)?;
            m.restriction |= self.chains.get(chainref).restriction;
            for packet in 0..marks {
                let rule = format!(
                    "{}-m statistic --mode nth --every {} --packet {} {}{}{}{}{}{}{}{}{}{}{}{}{}",
                    self.do_proto(&c.proto, &c.ports, &c.sports, true)?,
                    marks,
                    packet,
                    self.do_user(&c.user)?,
                    self.do_test(&c.testval, mask)?,
                    self.do_length(&c.length)?,
                    self.do_tos(&c.tos)?,
                    self.do_connbytes(&c.connbytes)?,
                    self.do_helper(&c.helper)?,
                    self.do_headers(&c.headers)?,
                    self.do_probability(&c.probability)?,
                    self.do_dscp(&c.dscp)?,
                    self.do_time(&c.time)?,
                    self.do_condition(&c.condition, &name)?,
                    self.state_match(&c.state),
                    raw_matches
                );
                let target = format!("{} {} {}/{}", m.target, option, in_hex(markval), mask_s);
                let rule = self.parse_matches(&rule)?;
                self.expand_rule(ExpandArgs {
                    chain: chainref,
                    restriction: m.restriction,
                    prerule: prerule.to_vec(),
                    rule,
                    source: c.source.clone(),
                    dest: c.dest.clone(),
                    target: target.clone(),
                    disposition: m.target.clone(),
                    exceptionrule: self.parse_matches(&m.exceptionrule)?,
                    ..Default::default()
                })?;
                markval += increment;
            }
            m.done = true;
        } else {
            // a single mark
            let mut mark = m.params.clone();
            let val = if !mark.is_empty() && mark != "-" {
                if marktype == SMALLMARK {
                    self.verify_small_mark(&mark)?
                } else {
                    self.validate_mark(&mark)?
                }
            } else {
                mark = tc_mask.to_string();
                tc_mask
            };
            if self.conf.num("PROVIDER_OFFSET") != 0 && !self.caps.have("FWMARK_RT_MASK")? {
                // Perl tests `$chain && ( PREROUTING | OUTPUT )`, which is true for any chain
                if val != 0 && m.chain != 0 && val <= tc_mask {
                    return Err(self.mangle_err(format!("Marks <= {} may not be set in the PREROUTING or OUTPUT chains when HIGH_ROUTE_MARKS=Yes", tc_mask)));
                }
            }
            if !option.is_empty() {
                m.target = format!("{} {}", m.target, option);
            } else {
                m.target = format!("{} {}", m.target, if and_or == "|" { "--or-mark" } else if !and_or.is_empty() { "--and-mark" } else { "--set-mark" });
            }
            match mark.split_once('/') {
                Some((mk, mask)) if !mask.is_empty() => m.target = format!("{} {}/{}", m.target, mk, mask),
                Some((mk, _)) => m.target = format!("{} {}", m.target, mk),
                None => m.target = format!("{} {}", m.target, mark),
            }
        }
        Ok(())
    }

    /// Process one mangle rule (one protocol).
    // Perl: Rules.pm::process_mangle_rule1
    pub fn process_mangle_rule1(&mut self, chainref_in: Option<ChainId>, action: &str, mut c: MangleCols) -> Result<()> {
        let fw = self.zones.firewall_zone().to_string();
        let inchain = chainref_in.is_some();
        let mut chainref = chainref_in;
        let mut inaction = String::new();
        let mut m = M {
            chain: 0,
            designator: 0,
            default_chain: 0,
            target: String::new(),
            matches: String::new(),
            params: String::new(),
            done: false,
            restriction: crate::chains::NO_RESTRICT,
            exceptionrule: String::new(),
            ttl: 0,
            usergenerated: false,
            table: Table::Mangle,
            tabletype: tg::MANGLE_TABLE,
            cmd: String::new(),
            device: String::new(),
        };
        if let Some(cr) = chainref {
            if let Some(a) = &self.chains.get(cr).action {
                inaction = a.split(':').next().unwrap_or("").to_string();
            }
            let n = self.chains.get(cr).chainnumber;
            m.chain = if n != 0 { n } else { ACTIONCHAIN };
        }
        let (cmd0, designator) = split_action(action).map_err(|e| e.locate(self.location.as_ref()))?;
        if !designator.is_empty() {
            if !inaction.is_empty() {
                return Err(self.mangle_err("A chain designator may not be specified in an action body"));
            }
            let temp = match designator.as_str() {
                "P" => PREROUTING,
                "I" => INPUT,
                "F" => FORWARD,
                "O" => OUTPUT,
                "T" => POSTROUTING,
                "R" | "NP" => REALPREROUTING,
                "NI" => REALINPUT,
                "NO" => REALOUTPUT,
                "NT" => REALPOSTROUTING,
                _ => return Err(self.mangle_err(format!("Invalid chain designator ( {} )", designator))),
            };
            if designator.starts_with('N') {
                if !re(r"^(?:(?:(?:CONN)MARK)|SAVE|RESTORE)[(]?").is_match(&cmd0) {
                    return Err(self.mangle_err("Only MARK, CONNMARK, SAVE and RESTORE may be used in the nat table"));
                }
                self.require_capability("MARK_ANYWHERE", &format!("The {} designator", designator), true)?;
                m.table = Table::Nat;
                m.tabletype = tg::NAT_TABLE;
            }
            m.designator = temp;
        }
        // Perl: get_target_param1
        let (cmd, params) = match re(r"^(.*?)[(](.*)[)]$").captures(&cmd0) {
            Some(cp) => (cp[1].to_string(), cp[2].to_string()),
            None => (cmd0.clone(), String::new()),
        };
        m.cmd = cmd.clone();
        m.params = params;
        let actiontype = self.rules.builtin_target.get(&cmd).copied().filter(|t| *t != 0).or_else(|| self.rules.targets.get(&cmd).copied()).unwrap_or(0);
        enum Kind {
            Builtin,
            Action,
            Inline,
        }
        let (kind, mut cmdspec) = match command(&cmd) {
            Some(s) => (Kind::Builtin, s),
            None if actiontype & tg::ACTION != 0 => (Kind::Action, (0, ALLCHAINS, 0, 16)),
            None if actiontype & tg::INLINE != 0 => (Kind::Inline, (0, ALLCHAINS, 0, 16)),
            None => return Err(self.mangle_err(format!("Invalid ACTION ({})", cmd))),
        };
        let mut raw_matches;
        if cmd == "INLINE" {
            let (target, c2, p2, _junk, raw) = self.handle_inline(tg::MANGLE_TABLE, "mangle", action, &cmd, &m.params, "")?;
            m.target = target;
            m.cmd = c2;
            m.params = p2;
            raw_matches = raw;
        } else {
            raw_matches = self.get_inline_matches(false)?;
        }
        // early matches; Perl's pattern is `^s*\+` (a typo for `^\s*\+`)
        let mut prerule = Vec::new();
        if let Some(cp) = re(r"^s*\+").find(&raw_matches) {
            let rest = raw_matches[cp.end()..].to_string();
            prerule = self.parse_matches(&rest)?;
            raw_matches.clear();
        }
        if c.source != "-" {
            if c.source == fw {
                if m.designator != 0 {
                    if m.designator & (OUTPUT | REALOUTPUT) == 0 {
                        return Err(self.mangle_err("Rules with SOURCE $FW must use the OUTPUT chain"));
                    }
                    m.chain = m.designator;
                } else {
                    m.chain = OUTPUT;
                }
                c.source = "-".into();
            } else if let Some(rest) = c.source.strip_prefix(&format!("{}:", fw)) {
                if m.designator != 0 {
                    if m.designator & (OUTPUT | REALOUTPUT) == 0 {
                        return Err(self.mangle_err("Rules with SOURCE $FW must use the OUTPUT chain"));
                    }
                    m.chain = m.designator;
                } else {
                    m.chain = OUTPUT;
                }
                c.source = rest.to_string();
            }
        }
        if c.dest != "-" {
            if c.dest == fw {
                if m.designator != 0 && m.designator != INPUT {
                    return Err(self.mangle_err("Rules with DEST $FW must use the INPUT chain"));
                }
                m.chain = INPUT;
                c.dest = "-".into();
            } else if let Some(rest) = c.dest.strip_prefix(&format!("{}:", fw)) {
                if m.designator != 0 && m.designator != INPUT {
                    return Err(self.mangle_err("Rules with DEST $FW must use the INPUT chain"));
                }
                m.chain = INPUT;
                c.dest = rest.to_string();
            }
        }
        if m.default_chain == 0 {
            m.default_chain = if self.conf.flag("MARK_IN_FORWARD_CHAIN") { FORWARD } else { PREROUTING };
        }
        let params_list = if m.params.is_empty() { Vec::new() } else { split_list1(&m.params, "parameter", false).map_err(|e| e.locate(self.location.as_ref()))? };
        let (_, _, minp, maxp) = cmdspec;
        if params_list.len() > maxp {
            return Err(self.mangle_err(if maxp == 1 { format!("The {} ACTION only accepts one parmeter", cmd) } else { format!("The {} ACTION only accepts {} parmeters", cmd, maxp) }));
        }
        if params_list.len() < minp {
            return Err(self.mangle_err(if maxp == 1 { format!("The {} requires a parameter", cmd) } else { format!("The {} ACTION requires at least {} parmeters", cmd, maxp) }));
        }
        if c.state != "-" {
            let mut seen: Vec<String> = Vec::new();
            for s in split_list(&c.state, "state").map_err(|e| e.locate(self.location.as_ref()))? {
                if !matches!(s.as_str(), "NEW" | "RELATED" | "ESTABLISHED" | "UNTRACKED" | "INVALID") {
                    return Err(self.mangle_err(format!("Invalid STATE ({})", s)));
                }
                if seen.contains(&s) {
                    return Err(self.mangle_err(format!("Duplicate STATE ({})", s)));
                }
                seen.push(s);
            }
        }
        // the command's processing function
        let params = m.params.clone();
        match kind {
            Kind::Action => {
                if actiontype & tg::MANGLE_TABLE == 0 {
                    return Err(self.mangle_err(format!("Action {} may not be used in the mangle file", cmd)));
                }
                let p = self.determine_action_protocol(&cmd, &c.proto)?;
                c.proto = p;
                if c.proto != "-" {
                    c.ports = self.determine_action_dport(&cmd, &c.ports)?;
                }
                let normalized = self.normalize_action(&cmd, "", &params);
                if self.rules.active.get(&cmd).copied().unwrap_or(0) > 0 {
                    let mut stack = self.rules.actionstack.clone();
                    stack.push(normalized.clone());
                    return Err(self.mangle_err(format!("Action {} invoked Recursively ({})", cmd, stack.join("->"))));
                }
                let r = match self.use_action(Table::Mangle, &normalized)? {
                    Some(mut r) => {
                        let mut whole = normalized.clone();
                        let caller = chain_name(m.chain).to_string();
                        self.process_action(&mut whole, &mut r, &caller)?;
                        r
                    }
                    None => self.rules.usedactions[&normalized],
                };
                m.target = self.chains.get(r).name.clone();
                cmdspec.1 = self.chains.get(r).allowedchains;
            }
            Kind::Inline => {
                if actiontype & tg::MANGLE_TABLE == 0 {
                    return Err(self.mangle_err(format!("Action {} may not be used in the mangle file", cmd)));
                }
                if !inchain {
                    chainref = Some(self.resolve_mangle_chain(&mut m, cmdspec.0)?);
                }
                self.process_mangle_inline(&cmd, chainref.unwrap(), &params, c.clone())?;
                m.done = true;
            }
            Kind::Builtin => self.mangle_command(&mut m, &cmd, &mut c, &raw_matches, &prerule)?,
        }
        if !m.done {
            let cr;
            if inchain {
                cr = chainref.unwrap();
                if m.chain == ACTIONCHAIN {
                    let allowed = self.chains.get(cr).allowedchains;
                    if cmdspec.1 & allowed == 0 {
                        return Err(self.mangle_err(format!("{} rules are not allowed in the {} chain", cmd, chain_label(m.chain))));
                    }
                    let mut a = allowed & cmdspec.1;
                    if c.user != "-" {
                        a &= OUTPUT | POSTROUTING;
                    }
                    self.chains.get_mut(cr).allowedchains = a;
                } else {
                    if cmdspec.1 & m.chain == 0 {
                        return Err(self.mangle_err(format!("{} rules are not allowed in the {} chain", cmd, chain_label(m.chain))));
                    }
                    if m.chain != OUTPUT && m.chain != POSTROUTING && c.user != "-" {
                        return Err(self.mangle_err("A USER/GROUP may only be specified when the SOURCE is $FW"));
                    }
                }
            } else {
                self.resolve_mangle_chain(&mut m, cmdspec.0)?;
                if cmdspec.1 & m.chain == 0 {
                    return Err(self.mangle_err(format!("{} rules are not allowed in the {} chain", cmd, chain_label(m.chain))));
                }
                if m.chain & (OUTPUT | POSTROUTING | REALOUTPUT | REALPOSTROUTING) == 0 && c.user != "-" {
                    return Err(self.mangle_err("A USER/GROUP may only be specified when the SOURCE is $FW"));
                }
                cr = self.chains.ensure_chain(m.table, chain_name(m.chain))?;
            }
            m.restriction |= self.chains.get(cr).restriction;
            let cname = self.chains.get(cr).name.clone();
            let rule = format!(
                "{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}{}",
                self.do_proto(&c.proto, &c.ports, &c.sports, true)?,
                m.matches,
                self.do_user(&c.user)?,
                self.do_test(&c.testval, self.conf.globals.tc_mask)?,
                self.do_length(&c.length)?,
                self.do_tos(&c.tos)?,
                self.do_connbytes(&c.connbytes)?,
                self.do_helper(&c.helper)?,
                self.do_headers(&c.headers)?,
                self.do_probability(&c.probability)?,
                self.do_dscp(&c.dscp)?,
                self.state_match(&c.state),
                self.do_time(&c.time)?,
                self.do_condition(&c.condition, &cname)?,
                if m.ttl != 0 { format!("-t {} ", m.ttl) } else { String::new() },
                raw_matches
            );
            let rule = self.parse_matches(&rule)?;
            let exc = self.parse_matches(&m.exceptionrule)?;
            self.expand_rule(ExpandArgs {
                chain: cr,
                restriction: m.restriction,
                prerule,
                rule,
                source: c.source.clone(),
                dest: c.dest.clone(),
                target: m.target.clone(),
                disposition: m.target.clone(),
                exceptionrule: exc,
                usergenerated: m.usergenerated,
                device: m.device.clone(),
                classid: m.params.clone(),
                ..Default::default()
            })?;
        }
        Ok(())
    }

    // Perl: process_mangle_rule1's $resolve_chain
    fn resolve_mangle_chain(&mut self, m: &mut M, defaultchain: u32) -> Result<ChainId> {
        if m.chain == 0 {
            m.chain = m.designator;
            if m.chain == 0 {
                m.chain = defaultchain;
            }
            if m.chain == 0 {
                m.chain = m.default_chain;
            }
        }
        self.chains.ensure_chain(Table::Mangle, chain_name(m.chain))
    }

    /// The processing functions of the builtin mangle commands (Perl: `%commands`).
    fn mangle_command(&mut self, m: &mut M, cmd: &str, c: &mut MangleCols, raw_matches: &str, prerule: &[Match]) -> Result<()> {
        let family = self.family;
        let params = m.params.clone();
        match cmd {
            "ADD" | "DEL" => {
                self.require_capability("IPSET_MATCH", &format!("{} rules", cmd), false)?;
                if params.is_empty() {
                    return Err(self.mangle_err(format!("{} rules require a set name parameter", cmd)));
                }
                let mut it = params.splitn(3, ':');
                let setname = it.next().unwrap_or("").to_string();
                let flags = it.next();
                if it.next().is_some_and(|r| !r.is_empty()) {
                    return Err(self.mangle_err(format!("Invalid ADD/DEL parameter ({})", params)));
                }
                let setname = setname.strip_prefix('+').unwrap_or(&setname).to_string();
                if !re(r"^(6_)?[a-zA-Z][-\w]*$").is_match(&setname) {
                    return Err(self.mangle_err(format!("Expected ipset name ({})", setname)));
                }
                let flags = flags.unwrap_or("");
                if !re(r"^(dst|src)(,(dst|src)){0,5}$").is_match(flags) {
                    return Err(self.mangle_err(format!("Invalid flags ({})", flags)));
                }
                m.target = format!("SET --{} {} {}", if cmd == "ADD" { "add-set" } else { "del-set" }, setname, flags);
            }
            "CHECKSUM" => m.target = "CHECKSUM --checksum-fill".into(),
            "CLASSIFY" => {
                let cp = re(r"^([0-9a-fA-F]+):([0-9a-fA-F]+)$").captures(&params).ok_or_else(|| self.mangle_err(format!("Valid class ID expected ({})", params)))?;
                let nh = crate::tc::normalize_hex;
                let classid = format!("{}:{}", nh(&cp[1]), nh(&cp[2]));
                m.target = format!("CLASSIFY --set-class {}", classid);
                let tc = self.conf.str("TC_ENABLED");
                if tc == "Internal" || tc == "Shared" {
                    let (device, leaf) = self.tc_class_device(&classid, &cp[2], &params)?;
                    if !leaf {
                        self.warn(&format!("Non-leaf Class ({}) - tcrule ignored", params));
                        m.done = true;
                    }
                    if c.dest == "-" {
                        c.dest = device.clone();
                    } else if !c.dest.starts_with(|ch: char| ch.is_ascii_alphabetic()) {
                        c.dest = format!("{}:{}", device, c.dest);
                    }
                    m.device = device;
                }
            }
            "CONNMARK" => {
                m.target = "CONNMARK".into();
                self.handle_mark_param(m, "", HIGHMARK, c, raw_matches, prerule)?;
            }
            "MARK" => {
                m.target = "MARK".into();
                self.handle_mark_param(m, "", HIGHMARK, c, raw_matches, prerule)?;
            }
            "CONTINUE" => m.target = "RETURN".into(),
            "DIVERT" | "DIVERTHA" => {
                if cmd == "DIVERT" {
                    if m.designator != 0 && m.designator != PREROUTING && m.designator != REALPREROUTING {
                        return Err(self.mangle_err("DIVERT is only allowed in the PREROUTING chain"));
                    }
                } else if m.designator != 0 && m.designator != PREROUTING {
                    return Err(self.mangle_err("DIVERTHA is only allowed in the PREROUTING chain"));
                }
                let tm = self.conf.globals.tproxy_mark;
                let mark = format!("{}/{}", in_hex(tm), in_hex(tm));
                if self.chains.find(Table::Mangle, "divert").is_none() {
                    let d = self.chains.new_chain(Table::Mangle, "divert")?;
                    self.chains.add_ijump(d, Jump::J, format!("MARK --set-mark {}", mark).as_str(), vec![])?;
                    self.chains.add_ijump(d, Jump::J, "ACCEPT", vec![])?;
                }
                m.target = "divert".into();
                m.matches = if cmd == "DIVERT" { "! --tcp-flags FIN,SYN,RST,ACK SYN  -m socket --transparent ".into() } else { "-m socket ".into() };
            }
            "DROP" => m.target = "DROP".into(),
            "DSCP" => {
                self.require_capability("DSCP_TARGET", "The DSCP action", true)?;
                let d = numeric_value(&params).or_else(|| dscp_value(&params));
                match d {
                    Some(d) if d <= 0x38 && d & 1 == 0 => m.target = format!("DSCP --set-dscp {}", in_hex(d)),
                    _ => return Err(self.mangle_err(format!("Invalid DSCP ({})", params))),
                }
            }
            "ECN" => {
                if family == Family::Ipv6 {
                    return Err(self.mangle_err("The ECN target is only available with IPv4"));
                }
                if c.proto == "-" {
                    c.proto = "6".into();
                } else {
                    let p = crate::ipaddrs::resolve_proto(family, &c.proto).map_err(|e| e.locate(self.location.as_ref()))?.unwrap_or(0);
                    if p != 6 {
                        return Err(self.mangle_err("Only PROTO tcp (6) is allowed with the ECN action"));
                    }
                    c.proto = p.to_string();
                }
                m.target = "ECN --ecn-tcp-remove".into();
            }
            "HL" | "TTL" => {
                let (bad_family, name, opt) = if cmd == "HL" { (Family::Ipv4, "HL", "hl") } else { (Family::Ipv6, "TTL", "ttl") };
                if family == bad_family {
                    return Err(self.mangle_err(if cmd == "HL" { "HL is not supported in IPv4 - use TTL instead" } else { "TTL is not supported in IPv6 - use HL instead" }));
                }
                let cp = re(r"^([-+]?(\d+))$").captures(&params);
                let ok = cp.as_ref().is_some_and(|cp| (cp[1] == cp[2] || cp[2].parse::<u64>().unwrap_or(0) != 0) && cp[2].parse::<u64>().unwrap_or(256) < 256);
                if !ok {
                    return Err(self.mangle_err(format!("Invalid {} specification( {}({}) )", name, name, params)));
                }
                let cp = cp.unwrap();
                let n = cp[2].parse::<u64>().unwrap_or(0);
                let how = if cp[1].starts_with('+') { "inc" } else if cp[1].contains('-') { "dec" } else { "set" };
                m.target = format!("{} --{}-{} {}", name, opt, how, n);
            }
            "INLINE" => {}
            "IMQ" => {
                self.require_capability("IMQ_TARGET", "IMQ", true)?;
                let imq = numeric_value(&params).ok_or_else(|| self.mangle_err(format!("Invalid IMQ number ({})", params)))?;
                m.target = format!("IMQ --todev {}", imq);
            }
            "IPTABLES" | "IP6TABLES" => {
                if (cmd == "IPTABLES") != (family == Family::Ipv4) {
                    return Err(self.mangle_err(format!("Invalid ACTION ({})", cmd)));
                }
                let tgt = params.split_whitespace().next().unwrap_or("").to_string();
                let tt = self.rules.builtin_target.get(&tgt).copied().unwrap_or(0);
                if tt == 0 {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown target ({})", tgt)));
                }
                if tt & m.tabletype == 0 {
                    return Err(self.mangle_err(format!("The {} TARGET is not allowed in the mangle table", tgt)));
                }
                m.target = params.clone();
                m.usergenerated = true;
            }
            "IPMARK" => {
                self.require_capability("IPMARK_TARGET", "IPMARK", true)?;
                let (mut srcdst, mut mask1, mut mask2, mut shift) = ("src".to_string(), "255".to_string(), "0".to_string(), "0".to_string());
                if !params.is_empty() && params != "-" {
                    let p: Vec<&str> = params.split(',').collect();
                    if p.len() > 4 && !p[4].is_empty() {
                        return Err(self.mangle_err(format!("Invalid IPMARK parameters ({})", params)));
                    }
                    let sd = p[0];
                    if sd != "src" && sd != "dst" {
                        return Err(self.mangle_err(format!("Invalid IPMARK parameter ({})", sd)));
                    }
                    srcdst = sd.to_string();
                    if let Some(m1) = p.get(1).filter(|v| !v.is_empty() && **v != "-") {
                        match numeric_value(m1) {
                            Some(v) if v != 0 && v <= 0xffffffff => mask1 = in_hex(v),
                            _ => return Err(self.mangle_err(format!("Invalid Mask ({})", m1))),
                        }
                    }
                    if let Some(m2) = p.get(2).filter(|v| !v.is_empty() && **v != "-") {
                        match numeric_value(m2) {
                            Some(v) if v <= 0xffffffff => mask2 = in_hex(v),
                            _ => return Err(self.mangle_err(format!("Invalid Mask ({})", m2))),
                        }
                    }
                    if let Some(s) = p.get(3) {
                        match numeric_value(s) {
                            Some(v) if v < 128 => shift = s.to_string(),
                            _ => return Err(self.mangle_err(format!("Invalid Shift Bits ({})", s))),
                        }
                    }
                }
                m.target = format!("IPMARK --addr {} --and-mask {} --or-mask {} --shift {}", srcdst, mask1, mask2, shift);
            }
            "NFLOG" => {
                m.target = self.conf.validate_level(&self.caps, &format!("NFLOG({})", params), None).map_err(|e| e.locate(self.location.as_ref()))?;
            }
            "RESTORE" | "SAVE" => {
                let what = if cmd == "RESTORE" { "--restore-mark" } else { "--save-mark" };
                m.target = "CONNMARK ".into();
                if !params.is_empty() {
                    let mt = if self.conf.flag("TC_EXPERT") { HIGHMARK } else { SMALLMARK };
                    self.handle_mark_param(m, &format!("{} --mask ", what), mt, c, raw_matches, prerule)?;
                } else {
                    m.target = format!("CONNMARK {} --mask {}", what, in_hex(self.conf.globals.tc_mask));
                }
            }
            "SAME" => {
                m.target = if m.chain == OUTPUT { "sticko".into() } else { "sticky".into() };
                m.restriction = crate::chains::DESTIFACE_DISALLOW;
                self.chains.ensure_mangle_chain(&m.target.clone())?;
                if !params.is_empty() {
                    m.ttl = numeric_value(&params).unwrap_or(0);
                    if m.ttl == 0 {
                        return Err(self.mangle_err("The SAME timeout must be positive"));
                    }
                } else {
                    m.ttl = 300;
                }
                self.rules.sticky += 1;
            }
            "TCPMSS" => {
                if c.proto == "-" {
                    c.proto = "6".into();
                } else if c.proto != "6" && c.proto != "tcp" {
                    return Err(self.mangle_err("TCPMSS only valid with TCP"));
                }
                m.target = "TCPMSS ".into();
                m.matches.push_str("--tcp-flags SYN,RST SYN ");
                if !params.is_empty() {
                    let mut it = params.split(',');
                    let mss = it.next().unwrap_or("");
                    let ipsec = it.next().unwrap_or("");
                    if !mss.is_empty() {
                        if mss == "pmtu" {
                            m.target.push_str("--clamp-mss-to-pmtu");
                        } else {
                            match numeric_value(mss) {
                                Some(n) if (500..65534).contains(&n) => m.target.push_str(&format!("--set-mss {}", n)),
                                _ => return Err(self.mangle_err(format!("Invalid MSS ({})", mss))),
                            }
                        }
                    } else {
                        m.target.push_str("--clamp-mss-to-pmtu");
                    }
                    if !ipsec.is_empty() && ipsec != "all" {
                        match ipsec {
                            "-" | "none" => m.matches.push_str("-m policy --pol none --dir out "),
                            "ipsec" => m.matches.push_str("-m policy --pol ipsec --dir out "),
                            _ => return Err(self.mangle_err(format!("Invalid ipsec parameter ({})", ipsec))),
                        }
                        self.require_capability("POLICY_MATCH", &format!("The {} ipsec option", ipsec), true)?;
                    }
                } else {
                    m.target.push_str("--clamp-mss-to-pmtu");
                }
            }
            "TOS" => m.target = format!("TOS {}", self.decode_tos(&params, 2)?),
            "TPROXY" => {
                self.require_capability("TPROXY_TARGET", "Use of TPROXY", true)?;
                let (port, ip) = match params.split_once(',') {
                    Some((p, i)) => (p.to_string(), Some(i.to_string())),
                    None => (params.clone(), None),
                };
                let tm = self.conf.globals.tproxy_mark;
                let mark = format!("{}/{}", in_hex(tm), in_hex(tm));
                let port = if !port.is_empty() && port != "0" { self.validate_port_s("tcp", &port)? } else { "0".into() };
                m.target = format!("TPROXY --on-port {}", port);
                if let Some(mut ip) = ip.filter(|i| !i.is_empty() && i != "-") {
                    if family == Family::Ipv6 {
                        if let Some(cp) = re(r"^\[(.+)\]$").captures(&ip).or_else(|| re(r"^<(.+)>$").captures(&ip)) {
                            ip = cp[1].to_string();
                        } else if let Some(cp) = re(r"^\[(.+)\]/(\d+)$").captures(&ip) {
                            ip = format!("{}/{}", &cp[1], &cp[2]);
                        }
                    }
                    let ipc = crate::ipaddrs::IpCtx::new(family, self.conf.flag("DEFER_DNS_RESOLUTION"), &*self.sys);
                    ipc.validate_address(&ip, true).map_err(|e| e.locate(self.location.as_ref()))?;
                    m.target.push_str(&format!(" --on-ip {}", ip));
                }
                m.target.push_str(&format!(" --tproxy-mark {}", mark));
                m.exceptionrule = "-p tcp ".into();
            }
            _ => return Err(self.mangle_err(format!("Invalid ACTION ({})", cmd))),
        }
        Ok(())
    }

    /// Expand an inline action in the mangle file.
    // Perl: Rules.pm::process_mangle_inline
    fn process_mangle_inline(&mut self, inline: &str, chainref: ChainId, params: &str, c: MangleCols) -> Result<()> {
        let caller = self.chains.get(chainref).name.clone();
        let saved = self.push_action_params(inline, chainref, params, "none", "", &caller)?;
        let def = self.rules.actions.get(inline).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown inline action ({})", inline)))?;
        let matches = format!("{} ", self.rules.inline_matches);
        self.diag.progress(&format!("..Expanding inline action {}...", def.file));
        self.reader.push_open(&self.config_path, &def.file, 2, true, false, 2)?;
        self.location = self.reader.location();
        let save_comment = std::mem::take(&mut self.chains.comment);
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            let (maction, mc) = self.split_mangle_line(&l.text, "mangle file")?;
            if maction == "-" {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            }
            if maction == "DEFAULTS" {
                let d = split_list(&mc.source, "defaults").map_err(|e| e.locate(self.location.as_ref()))?;
                self.default_action_params(inline, &d)?;
                continue;
            }
            let msource = if mc.source == "-" { c.source.clone() } else { mc.source.clone() };
            let mdest = if mc.dest == "-" { c.dest.clone() } else { mc.dest.clone() };
            let mprotos = if mc.proto == "-" { c.proto.clone() } else { mc.proto.clone() };
            for p in split_list(&mprotos, "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
                let cols = MangleCols {
                    source: msource.clone(),
                    dest: mdest.clone(),
                    proto: p,
                    ports: merge_macro_column(&mc.ports, &c.ports),
                    sports: merge_macro_column(&mc.sports, &c.sports),
                    // Perl merges the body's USER with itself, ignoring the invocation's
                    user: merge_macro_column(&mc.user, &mc.user),
                    testval: merge_macro_column(&mc.testval, &c.testval),
                    length: merge_macro_column(&mc.length, &c.length),
                    tos: merge_macro_column(&mc.tos, &c.tos),
                    connbytes: merge_macro_column(&mc.connbytes, &c.connbytes),
                    helper: merge_macro_column(&mc.helper, &c.helper),
                    headers: merge_macro_column(&mc.headers, &c.headers),
                    probability: merge_macro_column(&mc.probability, &c.probability),
                    dscp: merge_macro_column(&mc.dscp, &c.dscp),
                    state: merge_macro_column(&mc.state, &c.state),
                    time: merge_macro_column(&mc.time, &c.time),
                    condition: merge_macro_column(&mc.condition, &c.condition),
                };
                self.process_mangle_rule1(Some(chainref), &maction, cols)?;
            }
            self.rules.inline_matches = matches.clone();
        }
        self.chains.comment = save_comment;
        self.reader.pop_open()?;
        self.sync_comment();
        self.pop_action_params(saved);
        Ok(())
    }

    /// The body line of a mangle-table action.
    // Perl: Rules.pm::process_action (MANGLE_TABLE branch)
    pub fn process_mangle_action_line(&mut self, action: &str, chain: ChainId, text: &str) -> Result<()> {
        let (orig, c) = self.split_mangle_line(text, if self.family == Family::Ipv4 { "mangle file" } else { "action file" })?;
        if orig == "-" {
            return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
        }
        if orig == "DEFAULTS" {
            let d = split_list(&c.source, "defaults").map_err(|e| e.locate(self.location.as_ref()))?;
            return self.default_action_params(action, &d);
        }
        let save = format!("{} ", self.rules.inline_matches);
        for p in split_list(&c.proto, "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
            let mut c1 = c.clone();
            c1.proto = p;
            self.process_mangle_rule1(Some(chain), &orig, c1)?;
            self.rules.inline_matches = save.clone();
        }
        Ok(())
    }

    /// The mangle and secmarks files.
    // Perl: Tc.pm::setup_tc (the parts after traffic shaping)
    pub fn process_mangle_files(&mut self) -> Result<()> {
        if self.open_file("mangle", 1, true, false, 1)? {
            self.diag.progress2("Processing mangle...");
            while let Some(item) = self.read_line()? {
                let Item::Line(l) = item else { continue };
                self.process_mangle_rule(None, &l.text)?;
            }
        }
        if self.open_file("secmarks", 1, true, false, 1)? {
            self.diag.progress2("Processing secmarks...");
            while let Some(item) = self.read_line()? {
                let Item::Line(l) = item else { continue };
                self.process_secmark_rule(&l.text)?;
            }
        }
        self.location = None;
        self.handle_stickiness(self.rules.sticky > 0)
    }

    /// One line of the secmarks file.
    // Perl: Tc.pm::process_secmark_rule, process_secmark_rule1
    fn process_secmark_rule(&mut self, text: &str) -> Result<()> {
        let sp = split_line(text, "Secmarks file", &["secmark", "chain", "source", "dest", "proto", "dport", "sport", "user", "mark"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
        for w in &sp.warnings {
            self.warn(w);
        }
        let c = sp.columns;
        if c[0] == "-" {
            return Err(self.err(ErrorKind::Missing, "SECMARK must be specified"));
        }
        for proto in split_list(&c[4], "Protocol").map_err(|e| e.locate(self.location.as_ref()))? {
            let secmark = &c[0];
            let chainin = &c[1];
            let parts: Vec<&str> = chainin.splitn(3, ':').collect();
            let chain = parts[0];
            if parts.len() > 2 || chain.is_empty() {
                return Err(self.mangle_err(format!("Invalid CHAIN:STATE ({})", chainin)));
            }
            let (chain1, restriction) = match chain {
                "T" => ("tcpost", crate::chains::POSTROUTE_RESTRICT),
                "P" => ("tcpre", crate::chains::PREROUTE_RESTRICT),
                "F" => ("tcfor", crate::chains::NO_RESTRICT),
                "I" => ("tcin", crate::chains::INPUT_RESTRICT),
                "O" => ("tcout", crate::chains::OUTPUT_RESTRICT),
                _ => return Err(self.mangle_err(format!("Invalid or missing CHAIN ( {} )", chain))),
            };
            if c[7] != "-" && chain1 != "tcout" {
                return Err(self.mangle_err("USER/GROUP may only be used in the OUTPUT chain"));
            }
            let mut state = String::new();
            if let Some(s) = parts.get(1).filter(|s| !s.is_empty()) {
                let s1 = match *s {
                    "N" => "NEW",
                    "I" => "INVALID",
                    "U" => "UNTRACKED",
                    "IU" => "INVALID,UNTRACKED",
                    "NI" => "NEW,INVALID",
                    "NU" => "NEW,UNTRACKED",
                    "NIU" => "NEW,INVALID,UNTRACKED",
                    "E" => "ESTABLISHED",
                    "ER" => "ESTABLISHED,RELATED",
                    _ => return Err(self.mangle_err(format!("Invalid STATE ( {} )", s))),
                };
                state = self.state_match(s1);
            }
            let target = match secmark.as_str() {
                "SAVE" => "CONNSECMARK --save".to_string(),
                "RESTORE" => "CONNSECMARK --restore".to_string(),
                _ => format!("SECMARK --selctx {}", secmark),
            };
            let disposition = target.split(' ').next().unwrap_or("").to_string();
            let rule = format!("{}{}{}{}", state, self.do_proto(&proto, &c[5], &c[6], true)?, self.do_user(&c[7])?, self.do_test(&c[8], self.conf.globals.tc_mask)?);
            let rule = self.parse_matches(&rule)?;
            let cr = self.chains.ensure_mangle_chain(chain1)?;
            self.expand_rule(ExpandArgs { chain: cr, restriction, rule, source: c[2].clone(), dest: c[3].clone(), target, disposition, ..Default::default() })?;
        }
        Ok(())
    }
}

impl Ctx {
    /// The ecn file.
    // Perl: Misc.pm::setup_ecn
    pub fn setup_ecn(&mut self) -> Result<()> {
        if !(self.family == Family::Ipv4 && self.caps.have("MANGLE_ENABLED")? && self.conf.flag("MANGLE_ENABLED")) {
            return Ok(());
        }
        if !self.open_file("ecn", 1, false, false, 1)? {
            return Ok(());
        }
        let mut interfaces: Vec<String> = Vec::new();
        let mut hosts: Vec<(String, String)> = Vec::new();
        let mut first = true;
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            if first {
                first = false;
                self.diag.progress2("Processing ecn...");
                self.require_capability("MANGLE_ENABLED", "Entries in the ecn file", false)?;
                if !self.caps.have("MANGLE_FORWARD")? {
                    self.warn("ECN will not be applied to forwarded packets");
                }
            }
            let sp = split_line(&l.text, "ecn file entry", &["interface", "host|hosts"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
            for w in &sp.warnings {
                self.warn(w);
            }
            let mut interface = sp.columns[0].clone();
            let mut h = sp.columns[1].clone();
            if interface == "-" {
                return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
            }
            let Some(iref) = self.zones.known_interface(&interface) else {
                return Err(self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)));
            };
            if !iref.root.is_empty() {
                if interface == iref.physical {
                    interface = iref.name.clone();
                }
            } else {
                interface = iref.name.clone();
            }
            if !interfaces.contains(&interface) {
                interfaces.push(interface.clone());
            }
            if h == "-" {
                h = self.family.allip().to_string();
            }
            let ip = crate::ipaddrs::IpCtx::new(self.family, self.conf.flag("DEFER_DNS_RESOLUTION"), &*self.sys);
            for host in split_list(&h, "address").map_err(|e| e.locate(self.location.as_ref()))? {
                ip.validate_host(&host, true).map_err(|e| e.locate(self.location.as_ref()))?;
                hosts.push((interface.clone(), host));
            }
        }
        self.location = None;
        if !hosts.is_empty() {
            if self.opts.test {
                interfaces.sort();
            }
            let post = self.chains.id(Table::Mangle, "POSTROUTING")?;
            let out = self.chains.id(Table::Mangle, "OUTPUT")?;
            for i in &interfaces {
                let name = format!("{}_ecn", self.ibase(i));
                let c = self.chains.ensure_chain(Table::Mangle, &name)?;
                if self.caps.have("MANGLE_FORWARD")? {
                    let mut m = vec![Match::p("tcp")];
                    m.extend(self.imatch_dest_dev(i)?);
                    self.chains.add_ijump(post, Jump::J, c, m)?;
                }
                let mut m = vec![Match::p("tcp")];
                m.extend(self.imatch_dest_dev(i)?);
                self.chains.add_ijump(out, Jump::J, c, m)?;
            }
            for (i, host) in &hosts {
                let name = format!("{}_ecn", self.ibase(i));
                let c = self.chains.id(Table::Mangle, &name)?;
                let mut m = vec![Match::p("tcp")];
                m.extend(self.imatch_dest_net(host)?);
                self.chains.add_ijump(c, Jump::J, "ECN --ecn-tcp-remove", m)?;
            }
        }
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests_support::case_ctx;

    #[test]
    fn command_table_matches_perl() {
        assert_eq!(command("TTL"), Some((FORWARD, PREROUTING | FORWARD, 1, 1)));
        assert_eq!(command("DIVERT").map(|c| c.0), Some(REALPREROUTING));
        assert!(command("FOO").is_none());
        assert_eq!(chain_name(REALPOSTROUTING), "POSTROUTING");
        assert_eq!(chain_label(FORWARD), "FORWARD");
    }

    #[test]
    fn mangle_case_compiles_marks_ranges_and_actions() {
        let mut c = case_ctx("v4-mangle");
        let text = crate::compiler::compile_to_preview(&mut c).unwrap();
        assert!(text.contains("-m statistic --mode nth --every 4 --packet 0 -i eth1 -j MARK --set-mark 0x5/0xff\n"), "{}", text);
        assert!(text.contains(":mymark - [0:0]\n"));
        assert!(text.contains("-j SECMARK --selctx system_u:object_r:ssh_packet_t:s0"));
        assert!(text.contains("-j ECN --ecn-tcp-remove"));
    }

    #[test]
    fn same_without_providers_fails_like_perl() {
        let mut c = case_ctx("v4-mangle");
        crate::compiler::load_configuration(&mut c).unwrap();
        c.rules.sticky = 1;
        // process_mangle_files ends with the handle_stickiness check
        c.chains = crate::chains::Chains::new(c.family, true);
        let e = c.process_mangle_files();
        assert!(e.is_err());
    }
}
