// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The mangle file, mangle-table actions and the secmarks file.
//!
//! Commands that refer to other files use what those files left in the rule
//! builder: CLASSIFY with TC_ENABLED=Internal or Shared looks up the class's
//! device in the traffic-shaping data (`crate::tc`), and SAME jumps to the
//! `sticky`/`sticko` chains, which the providers' stickiness rules fill
//! (`handle_stickiness`).

use crate::config::values::TcEnabled;
use crate::config::capabilities::Cap;
use super::targets::TargetType;
use super::{defaults_list, merge_column, split_action, MarkType};
use crate::chains::expand::ExpandArgs;
use crate::chains::{ChainId, ChainKind, Jump, MangleChains as MC, Match, MatchSeq, Restriction, Table};
use crate::config::columns::{given, split_column_list, split_line, split_list, split_paren_list, SplitOpts};
use crate::config::reader::Item;
use crate::ruleset::RuleBuilder;
use crate::diag::{Error, ErrorKind, FrameKind, Result};
use crate::domatch::{dscp_value, in_hex, numeric_value};
use crate::family::Family;
use crate::proto::{Port, PortSpec};

/// Columns of a mangle rule after the ACTION (`None`: omitted or `-`).
/// HEADERS is always `None` in IPv4, which has no such column.
#[derive(Debug, Clone, Default)]
pub struct MangleCols {
    pub source: Option<String>,
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub ports: Option<String>,
    pub sports: Option<String>,
    pub user: Option<String>,
    pub testval: Option<String>,
    pub length: Option<String>,
    pub tos: Option<String>,
    pub connbytes: Option<String>,
    pub helper: Option<String>,
    pub headers: Option<String>,
    pub probability: Option<String>,
    pub dscp: Option<String>,
    pub state: Option<String>,
    pub time: Option<String>,
    pub condition: Option<String>,
}

/// Column names of the mangle file (IPv6 adds HEADERS).
const MANGLE_COLUMNS_V4: [&str; 17] = ["mark|action", "source", "dest", "proto", "dport", "sport", "user", "test", "length", "tos", "connbytes", "helper", "probability", "dscp", "state", "time", "switch"];
const MANGLE_COLUMNS_V6: [&str; 18] = ["mark|action", "source", "dest", "proto", "dport", "sport", "user", "test", "length", "tos", "connbytes", "helper", "headers", "probability", "dscp", "state", "time", "switch"];

fn chain_name(n: MC) -> &'static str {
    const NAMES: [(MC, &str); 11] = [
        (MC::PREROUTING, "tcpre"),
        (MC::INPUT, "tcin"),
        (MC::FORWARD, "tcfor"),
        (MC::OUTPUT, "tcout"),
        (MC::POSTROUTING, "tcpost"),
        (MC::STICKY, "sticky"),
        (MC::STICKO, "sticko"),
        (MC::REALPREROUTING, "PREROUTING"),
        (MC::REALINPUT, "INPUT"),
        (MC::REALOUTPUT, "OUTPUT"),
        (MC::REALPOSTROUTING, "POSTROUTING"),
    ];
    NAMES.iter().find(|(c, _)| *c == n).map_or("", |(_, name)| name)
}

fn chain_label(n: MC) -> &'static str {
    const LABELS: [(MC, &str); 5] = [(MC::PREROUTING, "PREROUTING"), (MC::INPUT, "INPUT"), (MC::FORWARD, "FORWARD"), (MC::OUTPUT, "OUTPUT"), (MC::POSTROUTING, "POSTROUTING")];
    LABELS.iter().find(|(c, _)| *c == n).map_or("", |(_, label)| label)
}

/// A command's default chain, allowed chains, and minimum and maximum
/// number of parameters.
type CmdSpec = (MC, MC, usize, usize);

/// The kind of a mangle command.
enum MangleKind {
    Builtin,
    Action,
    Inline,
}

/// A mangle command as decoded (`decode_mangle_command`).
struct MangleCmd {
    cmd: String,
    kind: MangleKind,
    spec: CmdSpec,
    actiontype: TargetType,
}

/// The [`CmdSpec`] of the builtin commands.
fn command(cmd: &str) -> Option<CmdSpec> {
    Some(match cmd {
        "ADD" | "DEL" => (MC::PREROUTING, MC::ALLCHAINS, 1, 1),
        "CHECKSUM" => (MC::POSTROUTING, MC::POSTROUTING | MC::FORWARD | MC::OUTPUT, 0, 0),
        "CLASSIFY" => (MC::POSTROUTING, MC::POSTROUTING | MC::FORWARD | MC::OUTPUT, 1, 1),
        "CONNMARK" | "MARK" => (MC::empty(), MC::ALLCHAINS, 1, 1),
        "CONTINUE" => (MC::empty(), MC::ALLCHAINS, 0, 0),
        "DIVERT" | "DIVERTHA" => (MC::REALPREROUTING, MC::PREROUTING | MC::REALPREROUTING, 0, 0),
        "DROP" => (MC::empty(), MC::PREROUTING | MC::FORWARD | MC::OUTPUT | MC::POSTROUTING, 0, 0),
        "DSCP" => (MC::POSTROUTING, MC::PREROUTING | MC::FORWARD | MC::OUTPUT | MC::POSTROUTING, 1, 1),
        "ECN" => (MC::POSTROUTING, MC::ALLCHAINS, 0, 0),
        "HL" | "TTL" => (MC::FORWARD, MC::PREROUTING | MC::FORWARD, 1, 1),
        "INLINE" => (MC::empty(), MC::ALLCHAINS, 0, 0),
        "IMQ" => (MC::PREROUTING, MC::PREROUTING, 1, 1),
        "IPTABLES" | "IP6TABLES" | "NFT" => (MC::empty(), MC::ALLCHAINS, 0, 1),
        "IPMARK" => (MC::empty(), MC::ALLCHAINS, 0, 4),
        "NFLOG" => (MC::empty(), MC::ALLCHAINS, 0, 3),
        "RESTORE" | "SAVE" => (MC::empty(), MC::PREROUTING | MC::INPUT | MC::FORWARD | MC::OUTPUT | MC::POSTROUTING | MC::REALPREROUTING | MC::REALINPUT | MC::REALOUTPUT | MC::REALPOSTROUTING, 0, 1),
        "SAME" => (MC::PREROUTING, MC::PREROUTING | MC::OUTPUT | MC::STICKY | MC::STICKO, 0, 1),
        "TCPMSS" => (MC::FORWARD, MC::FORWARD | MC::POSTROUTING, 0, 2),
        "TOS" => (MC::empty(), MC::PREROUTING | MC::FORWARD | MC::OUTPUT | MC::POSTROUTING, 1, 1),
        "TPROXY" => (MC::REALPREROUTING, MC::PREROUTING | MC::REALPREROUTING, 0, 2),
        _ => return None,
    })
}

/// Variables of one `process_mangle_rule_for_proto` invocation.
struct M {
    chain: MC,
    designator: MC,
    default_chain: MC,
    target: String,
    /// Matches of the command (after the protocol's).
    matches: MatchSeq,
    params: String,
    done: bool,
    restriction: Restriction,
    exceptionrule: Vec<Match>,
    ttl: u64,
    usergenerated: bool,
    table: Table,
    tabletype: TargetType,
    cmd: String,
    /// TC device of a CLASSIFY rule (Internal/Shared TC).
    device: String,
}

impl RuleBuilder<'_> {
    fn mangle_err(&self, msg: impl Into<String>) -> Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    /// The match of a STATE column (none when omitted).
    fn mangle_state_match(&self, state: &Option<String>) -> Vec<Match> {
        state.as_deref().map_or_else(Vec::new, |s| self.state_match(s))
    }

    /// Split a mangle line into its action and columns.
    fn split_mangle_line(&mut self, text: &str, what: &str) -> Result<(Option<String>, MangleCols)> {
        let v4 = self.cx.family == Family::Ipv4;
        let cols: &[&str] = if v4 { &MANGLE_COLUMNS_V4 } else { &MANGLE_COLUMNS_V6 };
        let sp = split_line(text, what, cols, &SplitOpts { inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, comments_allowed: true, have_comments: self.cx.cfg.caps.feature(Cap::Comments), renamed: crate::config::migration::MANGLE_RENAMED_COLUMNS, ..Default::default() })?;
        for w in &sp.warnings {
            self.warn(w);
        }
        if let Some(c) = &sp.comment {
            self.chains.comment = c.clone();
        }
        self.rules.inline_matches = sp.inline_matches.clone();
        let mut sp = sp;
        Ok(if v4 {
            let [action, source, dest, proto, ports, sports, user, testval, length, tos, connbytes, helper, probability, dscp, state, time, condition] = sp.take();
            (action, MangleCols { source, dest, proto, ports, sports, user, testval, length, tos, connbytes, helper, headers: None, probability, dscp, state, time, condition })
        } else {
            let [action, source, dest, proto, ports, sports, user, testval, length, tos, connbytes, helper, headers, probability, dscp, state, time, condition] = sp.take();
            (action, MangleCols { source, dest, proto, ports, sports, user, testval, length, tos, connbytes, helper, headers, probability, dscp, state, time, condition })
        })
    }

    /// One line of the mangle file (or of a mangle action when `chain` is given).
    pub fn process_mangle_rule(&mut self, chain: Option<ChainId>, text: &str) -> Result<()> {
        let (action, c) = self.split_mangle_line(text, "mangle file")?;
        // (the mangle file's ACTION is checked as written: `-` is an invalid command)
        let action = action.unwrap_or_else(|| "-".into());
        let protos = split_column_list(c.proto.as_deref(), "Protocol")?;
        let save = format!("{} ", self.rules.inline_matches);
        for p in protos {
            let mut c1 = c.clone();
            c1.proto = p;
            self.process_mangle_rule_for_proto(chain, &action, c1)?;
            self.rules.inline_matches = save.clone();
        }
        Ok(())
    }

    /// The `mark` part of MARK, CONNMARK, SAVE and RESTORE.
    fn handle_mark_param(&mut self, m: &mut M, option: &str, marktype: MarkType, c: &MangleCols, raw_matches: &str, prerule: &[Match]) -> Result<()> {
        let mut and_or = "";
        if let Some(r) = m.params.strip_prefix('|') {
            and_or = "|";
            m.params = r.to_string();
        } else if let Some(r) = m.params.strip_prefix('&') {
            and_or = "&";
            m.params = r.to_string();
        }
        let tc_mask = self.cx.cfg.conf.globals.tc_mask;
        if let Some((mark, mark2)) = m.params.split_once('-').map(|(a, b)| (a.to_string(), b.to_string())) {
            // a mark range
            if !and_or.is_empty() {
                return Err(self.mangle_err("'|' and '&' may not be used with a mark range"));
            }
            if !matches!(m.cmd.as_str(), "MARK" | "CONNMARK") {
                return Err(self.mangle_err(format!("A mark range is is not allowed with ACTION {}", m.cmd)));
            }
            let mut markval = self.validate_mark(&mark)?;
            if mark.contains('/') {
                return Err(self.mangle_err(format!("Invalid mark range ({}-{})", mark, mark2)));
            }
            let mark2val = self.validate_mark(&mark2)?;
            if markval >= mark2val {
                return Err(self.mangle_err(format!("Invalid mark range ({}-{})", mark, mark2)));
            }
            self.require_capability(Cap::StatisticMatch, "A mark range", true)?;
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
            if m.chain.is_empty() {
                m.chain = m.designator;
            }
            if m.chain.is_empty() {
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
                let mut rule = MatchSeq::new();
                rule.extend(self.do_proto(c.proto.as_deref(), c.ports.as_deref(), c.sports.as_deref(), true)?);
                rule.push(Match::of("statistic", &format!("--mode nth --every {} --packet {}", marks, packet)));
                rule.extend(self.do_user(c.user.as_deref())?);
                rule.extend(self.do_test(c.testval.as_deref(), mask)?);
                rule.extend(self.do_length(c.length.as_deref())?);
                rule.extend(self.do_tos(c.tos.as_deref())?);
                rule.extend(self.do_connbytes(c.connbytes.as_deref())?);
                rule.extend(self.do_helper(c.helper.as_deref())?);
                rule.extend(self.do_headers(c.headers.as_deref())?);
                rule.extend(self.do_probability(c.probability.as_deref())?);
                rule.extend(self.do_dscp(c.dscp.as_deref())?);
                rule.extend(self.do_time(c.time.as_deref())?);
                rule.extend(self.do_condition(c.condition.as_deref(), &name)?);
                rule.extend(self.mangle_state_match(&c.state));
                rule.push_text(raw_matches);
                let target = format!("{} {} {}/{}", m.target, option, in_hex(markval), mask_s);
                let rule = self.merge_matches(&rule)?;
                self.expand_rule(ExpandArgs {
                    restriction: m.restriction,
                    prerule: prerule.to_vec(),
                    rule,
                    source: c.source.clone(),
                    dest: c.dest.clone(),
                    target: target.clone(),
                    disposition: m.target.clone(),
                    exceptionrule: self.merge_matches(&m.exceptionrule.clone().into())?,
                    ..ExpandArgs::new(chainref)
                })?;
                markval += increment;
            }
            m.done = true;
        } else {
            // a single mark
            let mut mark = m.params.clone();
            let val = if !mark.is_empty() && mark != "-" {
                if marktype == MarkType::Small {
                    self.verify_small_mark(&mark)?
                } else {
                    self.validate_mark(&mark)?
                }
            } else {
                mark = tc_mask.to_string();
                tc_mask
            };
            if u64::from(self.cx.cfg.conf.provider_offset) != 0 && !self.cx.cfg.caps.have(Cap::FwmarkRtMask) {
                // the test is true for any chain, not only PREROUTING and OUTPUT
                if val != 0 && !m.chain.is_empty() && val <= tc_mask {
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

    /// Process one mangle rule (one protocol): the chain designator, the
    /// command, `$FW` in SOURCE and DEST, the parameters and STATE, then
    /// the command's own processing and the rule.
    pub fn process_mangle_rule_for_proto(&mut self, chainref_in: Option<ChainId>, action: &str, mut c: MangleCols) -> Result<()> {
        let chainref = chainref_in;
        let mut m = M {
            chain: MC::empty(),
            designator: MC::empty(),
            default_chain: MC::empty(),
            target: String::new(),
            matches: MatchSeq::new(),
            params: String::new(),
            done: false,
            restriction: Restriction::empty(),
            exceptionrule: Vec::new(),
            ttl: 0,
            usergenerated: false,
            table: Table::Mangle,
            tabletype: TargetType::MANGLE_TABLE,
            cmd: String::new(),
            device: String::new(),
        };
        let mut inaction = String::new();
        if let Some(cr) = chainref {
            if let Some(a) = self.chains.get(cr).as_action() {
                inaction = a.action.split(':').next().unwrap_or("").to_string();
            }
            m.chain = self.chains.get(cr).chainnumber().filter(|n| !n.is_empty()).unwrap_or(MC::ACTIONCHAIN);
        }
        let cmd0 = self.mangle_designator(&mut m, action, &inaction)?;
        let (MangleCmd { cmd, kind, spec: mut cmdspec, actiontype }, mut raw_matches) = self.decode_mangle_command(&mut m, action, &cmd0)?;
        // early matches: a `+` (after any blanks) at the start of the inline matches
        let mut prerule = Vec::new();
        if let Some(cp) = static_re!(r"^\s*\+").find(&raw_matches) {
            let rest = raw_matches[cp.end()..].to_string();
            prerule = self.parse_matches(&rest)?;
            raw_matches.clear();
        }
        self.mangle_fw_columns(&mut m, &mut c)?;
        if m.default_chain.is_empty() {
            m.default_chain = if self.cx.cfg.conf.mark_in_forward_chain { MC::FORWARD } else { MC::PREROUTING };
        }
        self.check_mangle_columns(&m, &cmd, cmdspec, &c)?;
        // the command's processing function
        match kind {
            MangleKind::Action => cmdspec.1 = self.mangle_action(&mut m, &cmd, actiontype, &mut c)?,
            MangleKind::Inline => {
                if !actiontype.contains(TargetType::MANGLE_TABLE) {
                    return Err(self.mangle_err(format!("Action {} may not be used in the mangle file", cmd)));
                }
                let cr = match chainref {
                    Some(cr) => cr,
                    None => self.resolve_mangle_chain(&mut m, cmdspec.0)?,
                };
                let params = m.params.clone();
                self.process_mangle_inline(&cmd, cr, &params, c.clone())?;
                m.done = true;
            }
            MangleKind::Builtin => self.mangle_command(&mut m, &cmd, &mut c, &raw_matches, &prerule)?,
        }
        if !m.done {
            let cr = self.mangle_rule_chain(&mut m, chainref, &cmd, cmdspec, &c)?;
            self.emit_mangle_rule(&mut m, cr, &c, &raw_matches, prerule)?;
        }
        Ok(())
    }

    /// The ACTION's chain designator (`:P`, `:NP`, ...); the `N` forms use
    /// the nat table. Returns the ACTION without it.
    fn mangle_designator(&mut self, m: &mut M, action: &str, inaction: &str) -> Result<String> {
        let (cmd0, designator) = split_action(action)?;
        if !designator.is_empty() {
            if !inaction.is_empty() {
                return Err(self.mangle_err("A chain designator may not be specified in an action body"));
            }
            let temp = match designator.as_str() {
                "P" => MC::PREROUTING,
                "I" => MC::INPUT,
                "F" => MC::FORWARD,
                "O" => MC::OUTPUT,
                "T" => MC::POSTROUTING,
                "R" | "NP" => MC::REALPREROUTING,
                "NI" => MC::REALINPUT,
                "NO" => MC::REALOUTPUT,
                "NT" => MC::REALPOSTROUTING,
                _ => return Err(self.mangle_err(format!("Invalid chain designator ( {} )", designator))),
            };
            if designator.starts_with('N') {
                if !static_re!(r"^(?:(?:(?:CONN)MARK)|SAVE|RESTORE)[(]?").is_match(&cmd0) {
                    return Err(self.mangle_err("Only MARK, CONNMARK, SAVE and RESTORE may be used in the nat table"));
                }
                self.require_capability(Cap::MarkAnywhere, &format!("The {} designator", designator), true)?;
                m.table = Table::Nat;
                m.tabletype = TargetType::NAT_TABLE;
            }
            m.designator = temp;
        }
        Ok(cmd0)
    }

    /// The command and its parameters (in `m`), and the inline matches.
    /// For INLINE, `m` gets the command and parameters of the inline
    /// rule, while the returned command stays `INLINE`.
    fn decode_mangle_command(&mut self, m: &mut M, action: &str, cmd0: &str) -> Result<(MangleCmd, String)> {
        // the command's parameters: `CMD(params)`
        let (cmd, params) = match static_re!(r"^(.*?)[(](.*)[)]$").captures(cmd0) {
            Some(cp) => (cp[1].to_string(), cp[2].to_string()),
            None => (cmd0.to_string(), String::new()),
        };
        m.cmd = cmd.clone();
        m.params = params;
        let actiontype = self.rules.builtin_target.get(&cmd).copied().filter(|t| !t.is_empty()).or_else(|| self.rules.targets.get(&cmd).copied()).unwrap_or_default();
        let (kind, cmdspec) = match command(&cmd) {
            Some(s) => (MangleKind::Builtin, s),
            None if actiontype.contains(TargetType::ACTION) => (MangleKind::Action, (MC::empty(), MC::ALLCHAINS, 0, 16)),
            None if actiontype.contains(TargetType::INLINE) => (MangleKind::Inline, (MC::empty(), MC::ALLCHAINS, 0, 16)),
            None => return Err(self.mangle_err(format!("Invalid ACTION ({})", cmd))),
        };
        let raw_matches;
        if cmd == "INLINE" {
            let (target, c2, p2, _junk, raw) = self.handle_inline(TargetType::MANGLE_TABLE, "mangle", action, &cmd, &m.params, "")?;
            m.target = target;
            m.cmd = c2;
            m.params = p2;
            raw_matches = raw;
        } else {
            raw_matches = self.get_inline_matches(false)?;
        }
        Ok((MangleCmd { cmd, kind, spec: cmdspec, actiontype }, raw_matches))
    }

    /// `$FW` (or `$FW:address`) in SOURCE selects the OUTPUT chain, in DEST
    /// the INPUT chain.
    fn mangle_fw_columns(&mut self, m: &mut M, c: &mut MangleCols) -> Result<()> {
        let fw = self.cx.zones.firewall_zone().to_string();
        if let Some(source) = &c.source {
            if *source == fw {
                if !m.designator.is_empty() {
                    if !m.designator.intersects(MC::OUTPUT | MC::REALOUTPUT) {
                        return Err(self.mangle_err("Rules with SOURCE $FW must use the OUTPUT chain"));
                    }
                    m.chain = m.designator;
                } else {
                    m.chain = MC::OUTPUT;
                }
                c.source = None;
            } else if let Some(rest) = source.strip_prefix(&format!("{}:", fw)) {
                if !m.designator.is_empty() {
                    if !m.designator.intersects(MC::OUTPUT | MC::REALOUTPUT) {
                        return Err(self.mangle_err("Rules with SOURCE $FW must use the OUTPUT chain"));
                    }
                    m.chain = m.designator;
                } else {
                    m.chain = MC::OUTPUT;
                }
                c.source = Some(rest.to_string());
            }
        }
        if let Some(dest) = &c.dest {
            if *dest == fw {
                if !m.designator.is_empty() && m.designator != MC::INPUT {
                    return Err(self.mangle_err("Rules with DEST $FW must use the INPUT chain"));
                }
                m.chain = MC::INPUT;
                c.dest = None;
            } else if let Some(rest) = dest.strip_prefix(&format!("{}:", fw)) {
                if !m.designator.is_empty() && m.designator != MC::INPUT {
                    return Err(self.mangle_err("Rules with DEST $FW must use the INPUT chain"));
                }
                m.chain = MC::INPUT;
                c.dest = Some(rest.to_string());
            }
        }
        Ok(())
    }

    /// The number of parameters, and the STATE column.
    fn check_mangle_columns(&self, m: &M, cmd: &str, cmdspec: CmdSpec, c: &MangleCols) -> Result<()> {
        let params_list = if m.params.is_empty() { Vec::new() } else { split_paren_list(&m.params, "parameter", false)? };
        let (_, _, minp, maxp) = cmdspec;
        if params_list.len() > maxp {
            return Err(self.mangle_err(if maxp == 1 { format!("The {} ACTION only accepts one parmeter", cmd) } else { format!("The {} ACTION only accepts {} parmeters", cmd, maxp) }));
        }
        if params_list.len() < minp {
            return Err(self.mangle_err(if maxp == 1 { format!("The {} requires a parameter", cmd) } else { format!("The {} ACTION requires at least {} parmeters", cmd, maxp) }));
        }
        if let Some(state) = &c.state {
            let mut seen: Vec<String> = Vec::new();
            for s in split_list(state, "state")? {
                if !matches!(s.as_str(), "NEW" | "RELATED" | "ESTABLISHED" | "UNTRACKED" | "INVALID") {
                    return Err(self.mangle_err(format!("Invalid STATE ({})", s)));
                }
                if seen.contains(&s) {
                    return Err(self.mangle_err(format!("Duplicate STATE ({})", s)));
                }
                seen.push(s);
            }
        }
        Ok(())
    }

    /// An action in the mangle file: its chain becomes the target. Returns
    /// the chains the action's rules allow.
    fn mangle_action(&mut self, m: &mut M, cmd: &str, actiontype: TargetType, c: &mut MangleCols) -> Result<MC> {
        if !actiontype.contains(TargetType::MANGLE_TABLE) {
            return Err(self.mangle_err(format!("Action {} may not be used in the mangle file", cmd)));
        }
        c.proto = self.determine_action_protocol(cmd, c.proto.as_deref())?;
        if c.proto.is_some() {
            c.ports = self.determine_action_dport(cmd, c.ports.as_deref())?;
        }
        let params = m.params.clone();
        let normalized = self.normalize_action(cmd, "", &params);
        if self.rules.active.get(cmd).copied().unwrap_or(0) > 0 {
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
        let c = self.chains.get(r);
        Ok(match c.as_action() {
            Some(a) => a.allowedchains,
            // invariant: use_action and usedactions give action chains
            None => unreachable!("chain {} is not an action chain", c.name),
        })
    }

    /// The chain of the rule: in an action body, the action's chain (whose
    /// allowed chains the command narrows); else the chain selected so far,
    /// checked against the command's allowed chains and USER.
    fn mangle_rule_chain(&mut self, m: &mut M, chainref: Option<ChainId>, cmd: &str, cmdspec: CmdSpec, c: &MangleCols) -> Result<ChainId> {
        let cr;
        if let Some(chain_in) = chainref {
            cr = chain_in;
            if m.chain == MC::ACTIONCHAIN {
                // (only an action chain has allowed chains)
                let allowed = self.chains.get(cr).as_action().map_or(MC::empty(), |a| a.allowedchains);
                if !cmdspec.1.intersects(allowed) {
                    return Err(self.mangle_err(format!("{} rules are not allowed in the {} chain", cmd, chain_label(m.chain))));
                }
                let mut a = allowed & cmdspec.1;
                if c.user.is_some() {
                    a &= MC::OUTPUT | MC::POSTROUTING;
                }
                let ch = self.chains.get_mut(cr);
                match &mut ch.kind {
                    ChainKind::Action(act) => act.allowedchains = a,
                    // invariant: `allowed` intersects the command's chains, so it
                    // is not empty and the chain is an action chain
                    _ => unreachable!("chain {} is not an action chain", ch.name),
                }
            } else {
                if !cmdspec.1.intersects(m.chain) {
                    return Err(self.mangle_err(format!("{} rules are not allowed in the {} chain", cmd, chain_label(m.chain))));
                }
                if m.chain != MC::OUTPUT && m.chain != MC::POSTROUTING && c.user.is_some() {
                    return Err(self.mangle_err("A USER/GROUP may only be specified when the SOURCE is $FW"));
                }
            }
        } else {
            self.resolve_mangle_chain(m, cmdspec.0)?;
            if !cmdspec.1.intersects(m.chain) {
                return Err(self.mangle_err(format!("{} rules are not allowed in the {} chain", cmd, chain_label(m.chain))));
            }
            if !m.chain.intersects(MC::OUTPUT | MC::POSTROUTING | MC::REALOUTPUT | MC::REALPOSTROUTING) && c.user.is_some() {
                return Err(self.mangle_err("A USER/GROUP may only be specified when the SOURCE is $FW"));
            }
            cr = self.chains.ensure_chain(m.table, chain_name(m.chain))?;
        }
        Ok(cr)
    }

    /// The rule in its chain, with the matches of the columns.
    fn emit_mangle_rule(&mut self, m: &mut M, cr: ChainId, c: &MangleCols, raw_matches: &str, prerule: Vec<Match>) -> Result<()> {
        m.restriction |= self.chains.get(cr).restriction;
        let cname = self.chains.get(cr).name.clone();
        let mut rule = MatchSeq::new();
        rule.extend(self.do_proto(c.proto.as_deref(), c.ports.as_deref(), c.sports.as_deref(), true)?);
        rule.append(&m.matches);
        rule.extend(self.do_user(c.user.as_deref())?);
        rule.extend(self.do_test(c.testval.as_deref(), self.cx.cfg.conf.globals.tc_mask)?);
        rule.extend(self.do_length(c.length.as_deref())?);
        rule.extend(self.do_tos(c.tos.as_deref())?);
        rule.extend(self.do_connbytes(c.connbytes.as_deref())?);
        rule.extend(self.do_helper(c.helper.as_deref())?);
        rule.extend(self.do_headers(c.headers.as_deref())?);
        rule.extend(self.do_probability(c.probability.as_deref())?);
        rule.extend(self.do_dscp(c.dscp.as_deref())?);
        rule.extend(self.mangle_state_match(&c.state));
        rule.extend(self.do_time(c.time.as_deref())?);
        rule.extend(self.do_condition(c.condition.as_deref(), &cname)?);
        if m.ttl != 0 {
            // the SAME timeout, read by the provider code and never written
            rule.push(Match::module("t", m.ttl.to_string()));
        }
        rule.push_text(raw_matches);
        let rule = self.merge_matches(&rule)?;
        let exc = self.merge_matches(&m.exceptionrule.clone().into())?;
        self.expand_rule(ExpandArgs {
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
            ..ExpandArgs::new(cr)
        })?;
        Ok(())
    }

    // The chain of the rule: its own, the designator's, then the defaults.
    fn resolve_mangle_chain(&mut self, m: &mut M, defaultchain: MC) -> Result<ChainId> {
        if m.chain.is_empty() {
            m.chain = m.designator;
            if m.chain.is_empty() {
                m.chain = defaultchain;
            }
            if m.chain.is_empty() {
                m.chain = m.default_chain;
            }
        }
        self.chains.ensure_chain(Table::Mangle, chain_name(m.chain))
    }

    /// The processing functions of the builtin mangle commands.
    fn mangle_command(&mut self, m: &mut M, cmd: &str, c: &mut MangleCols, raw_matches: &str, prerule: &[Match]) -> Result<()> {
        let params = m.params.clone();
        match cmd {
            "ADD" | "DEL" => self.mangle_set(m, cmd, &params)?,
            "CHECKSUM" => m.target = "CHECKSUM --checksum-fill".into(),
            "CLASSIFY" => self.mangle_classify(m, c, &params)?,
            "CONNMARK" => {
                m.target = "CONNMARK".into();
                self.handle_mark_param(m, "", MarkType::High, c, raw_matches, prerule)?;
            }
            "MARK" => {
                m.target = "MARK".into();
                self.handle_mark_param(m, "", MarkType::High, c, raw_matches, prerule)?;
            }
            "CONTINUE" => m.target = "RETURN".into(),
            "DIVERT" | "DIVERTHA" => self.mangle_divert(m, cmd)?,
            "DROP" => m.target = "DROP".into(),
            "DSCP" => {
                self.require_capability(Cap::DscpTarget, "The DSCP action", true)?;
                let d = numeric_value(&params).or_else(|| dscp_value(&params));
                match d {
                    Some(d) if d <= 0x38 && d & 1 == 0 => m.target = format!("DSCP --set-dscp {}", in_hex(d)),
                    _ => return Err(self.mangle_err(format!("Invalid DSCP ({})", params))),
                }
            }
            "ECN" => self.mangle_ecn(m, c)?,
            "HL" | "TTL" => self.mangle_hl_ttl(m, cmd, &params)?,
            "INLINE" => {}
            "IMQ" => {
                self.require_capability(Cap::ImqTarget, "IMQ", true)?;
                let imq = numeric_value(&params).ok_or_else(|| self.mangle_err(format!("Invalid IMQ number ({})", params)))?;
                m.target = format!("IMQ --todev {}", imq);
            }
            "IPTABLES" | "IP6TABLES" => self.mangle_iptables(m, cmd, &params)?,
            "NFT" => {
                m.target = super::nft_action(self.cx, &params)?;
                m.usergenerated = true;
            }
            "IPMARK" => self.mangle_ipmark(m, &params)?,
            "NFLOG" => {
                m.target = self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &format!("NFLOG({})", params), None)?;
            }
            "RESTORE" | "SAVE" => {
                let what = if cmd == "RESTORE" { "--restore-mark" } else { "--save-mark" };
                m.target = "CONNMARK ".into();
                if !params.is_empty() {
                    let mt = if self.cx.cfg.conf.tc_expert { MarkType::High } else { MarkType::Small };
                    self.handle_mark_param(m, &format!("{} --mask ", what), mt, c, raw_matches, prerule)?;
                } else {
                    m.target = format!("CONNMARK {} --mask {}", what, in_hex(self.cx.cfg.conf.globals.tc_mask));
                }
            }
            "SAME" => self.mangle_same(m, &params)?,
            "TCPMSS" => self.mangle_tcpmss(m, c, &params)?,
            "TOS" => m.target = format!("TOS {}", self.decode_tos(given(&params), 2)?),
            "TPROXY" => self.mangle_tproxy(m, &params)?,
            _ => return Err(self.mangle_err(format!("Invalid ACTION ({})", cmd))),
        }
        Ok(())
    }

    /// ADD(set:flags) and DEL(set:flags).
    fn mangle_set(&mut self, m: &mut M, cmd: &str, params: &str) -> Result<()> {
        self.require_capability(Cap::IpsetMatch, &format!("{} rules", cmd), false)?;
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
        if !static_re!(r"^(6_)?[a-zA-Z][-\w]*$").is_match(&setname) {
            return Err(self.mangle_err(format!("Expected ipset name ({})", setname)));
        }
        let flags = flags.unwrap_or("");
        if !static_re!(r"^(dst|src)(,(dst|src)){0,5}$").is_match(flags) {
            return Err(self.mangle_err(format!("Invalid flags ({})", flags)));
        }
        self.check_set_reference(&setname, flags.split(',').count(), Some(false))?;
        m.target = format!("SET --{} {} {}", if cmd == "ADD" { "add-set" } else { "del-set" }, setname, flags);
        Ok(())
    }

    /// CLASSIFY(major:minor); with internal traffic shaping, the class's
    /// device goes into DEST.
    fn mangle_classify(&mut self, m: &mut M, c: &mut MangleCols, params: &str) -> Result<()> {
        let cp = static_re!(r"^([0-9a-fA-F]+):([0-9a-fA-F]+)$").captures(params).ok_or_else(|| self.mangle_err(format!("Valid class ID expected ({})", params)))?;
        let nh = crate::tc::normalize_hex;
        let classid = format!("{}:{}", nh(&cp[1]), nh(&cp[2]));
        m.target = format!("CLASSIFY --set-class {}", classid);
        if matches!(self.cx.cfg.conf.tc_enabled.value, TcEnabled::Internal | TcEnabled::Shared) {
            let (device, leaf) = self.tc_class_device(&classid, &cp[2], params)?;
            if !leaf {
                self.warn(&format!("Non-leaf Class ({}) - tcrule ignored", params));
                m.done = true;
            }
            match &c.dest {
                None => c.dest = Some(device.clone()),
                Some(dest) if !dest.starts_with(|ch: char| ch.is_ascii_alphabetic()) => c.dest = Some(format!("{}:{}", device, dest)),
                Some(_) => {}
            }
            m.device = device;
        }
        Ok(())
    }

    /// DIVERT and DIVERTHA: the `divert` chain marks with the TPROXY mark.
    fn mangle_divert(&mut self, m: &mut M, cmd: &str) -> Result<()> {
        if cmd == "DIVERT" {
            if !m.designator.is_empty() && m.designator != MC::PREROUTING && m.designator != MC::REALPREROUTING {
                return Err(self.mangle_err("DIVERT is only allowed in the PREROUTING chain"));
            }
        } else if !m.designator.is_empty() && m.designator != MC::PREROUTING {
            return Err(self.mangle_err("DIVERTHA is only allowed in the PREROUTING chain"));
        }
        let tm = self.cx.cfg.conf.globals.tproxy_mark;
        let mark = format!("{}/{}", in_hex(tm), in_hex(tm));
        if self.chains.find(Table::Mangle, "divert").is_none() {
            let d = self.chains.new_chain(Table::Mangle, "divert")?;
            self.chains.add_ijump(d, Jump::J, format!("MARK --set-mark {}", mark).as_str(), vec![])?;
            self.chains.add_ijump(d, Jump::J, "ACCEPT", vec![])?;
        }
        m.target = "divert".into();
        m.matches = MatchSeq::new();
        if cmd == "DIVERT" {
            m.matches.push_params("! --tcp-flags FIN,SYN,RST,ACK SYN");
            m.matches.push(Match::of("socket", "--transparent"));
        } else {
            m.matches.push(Match::of("socket", ""));
        }
        Ok(())
    }

    /// ECN (IPv4, TCP only).
    fn mangle_ecn(&mut self, m: &mut M, c: &mut MangleCols) -> Result<()> {
        let family = self.cx.family;
        if family == Family::Ipv6 {
            return Err(self.mangle_err("The ECN target is only available with IPv4"));
        }
        let p = match &c.proto {
            None => 6,
            Some(proto) => crate::ipaddrs::resolve_proto(family, proto)?.unwrap_or(0),
        };
        if p != 6 {
            return Err(self.mangle_err("Only PROTO tcp (6) is allowed with the ECN action"));
        }
        c.proto = Some(p.to_string());
        m.target = "ECN --ecn-tcp-remove".into();
        Ok(())
    }

    /// HL (IPv6) and TTL (IPv4): `n`, `+n` or `-n`.
    fn mangle_hl_ttl(&mut self, m: &mut M, cmd: &str, params: &str) -> Result<()> {
        let (bad_family, name, opt) = if cmd == "HL" { (Family::Ipv4, "HL", "hl") } else { (Family::Ipv6, "TTL", "ttl") };
        if self.cx.family == bad_family {
            return Err(self.mangle_err(if cmd == "HL" { "HL is not supported in IPv4 - use TTL instead" } else { "TTL is not supported in IPv6 - use HL instead" }));
        }
        let cp = static_re!(r"^([-+]?(\d+))$").captures(params).filter(|cp| (cp[1] == cp[2] || cp[2].parse::<u64>().unwrap_or(0) != 0) && cp[2].parse::<u64>().unwrap_or(256) < 256);
        let Some(cp) = cp else {
            return Err(self.mangle_err(format!("Invalid {} specification( {}({}) )", name, name, params)));
        };
        let n = cp[2].parse::<u64>().unwrap_or(0);
        let how = if cp[1].starts_with('+') { "inc" } else if cp[1].contains('-') { "dec" } else { "set" };
        m.target = format!("{} --{}-{} {}", name, opt, how, n);
        Ok(())
    }

    /// IPTABLES(target ...) and IP6TABLES(target ...).
    fn mangle_iptables(&mut self, m: &mut M, cmd: &str, params: &str) -> Result<()> {
        if (cmd == "IPTABLES") != (self.cx.family == Family::Ipv4) {
            return Err(self.mangle_err(format!("Invalid ACTION ({})", cmd)));
        }
        crate::config::columns::check_raw_iptables(params).map_err(|e| e.locate(self.cx.location.as_ref()))?;
        let tgt = params.split_whitespace().next().unwrap_or("").to_string();
        let tt = self.rules.builtin_target.get(&tgt).copied().unwrap_or_default();
        if tt.is_empty() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown target ({})", tgt)));
        }
        if !tt.intersects(m.tabletype) {
            return Err(self.mangle_err(format!("The {} TARGET is not allowed in the mangle table", tgt)));
        }
        m.target = params.to_string();
        m.usergenerated = true;
        Ok(())
    }

    /// IPMARK(src|dst,mask1,mask2,shift).
    fn mangle_ipmark(&mut self, m: &mut M, params: &str) -> Result<()> {
        self.require_capability(Cap::IpmarkTarget, "IPMARK", true)?;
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
        Ok(())
    }

    /// SAME[(timeout)]: the `sticky` or `sticko` chain.
    fn mangle_same(&mut self, m: &mut M, params: &str) -> Result<()> {
        m.target = if m.chain == MC::OUTPUT { "sticko".into() } else { "sticky".into() };
        m.restriction = Restriction::DESTIFACE_DISALLOW;
        self.chains.ensure_mangle_chain(&m.target.clone())?;
        if !params.is_empty() {
            m.ttl = numeric_value(params).unwrap_or(0);
            if m.ttl == 0 {
                return Err(self.mangle_err("The SAME timeout must be positive"));
            }
        } else {
            m.ttl = 300;
        }
        self.rules.sticky += 1;
        Ok(())
    }

    /// TCPMSS[(mss|pmtu[,ipsec])] (TCP only).
    fn mangle_tcpmss(&mut self, m: &mut M, c: &mut MangleCols, params: &str) -> Result<()> {
        match c.proto.as_deref() {
            None => c.proto = Some("6".into()),
            Some("6" | "tcp") => {}
            Some(_) => return Err(self.mangle_err("TCPMSS only valid with TCP")),
        }
        m.target = "TCPMSS ".into();
        m.matches.push_params("--tcp-flags SYN,RST SYN");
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
                    "-" | "none" => m.matches.push(Match::of("policy", "--pol none --dir out")),
                    "ipsec" => m.matches.push(Match::of("policy", "--pol ipsec --dir out")),
                    _ => return Err(self.mangle_err(format!("Invalid ipsec parameter ({})", ipsec))),
                }
                self.require_capability(Cap::PolicyMatch, &format!("The {} ipsec option", ipsec), true)?;
            }
        } else {
            m.target.push_str("--clamp-mss-to-pmtu");
        }
        Ok(())
    }

    /// TPROXY(port[,address]).
    fn mangle_tproxy(&mut self, m: &mut M, params: &str) -> Result<()> {
        let family = self.cx.family;
        self.require_capability(Cap::TproxyTarget, "Use of TPROXY", true)?;
        let (port, ip) = match params.split_once(',') {
            Some((p, i)) => (p.to_string(), Some(i.to_string())),
            None => (params.to_string(), None),
        };
        let tm = self.cx.cfg.conf.globals.tproxy_mark;
        let mark = format!("{}/{}", in_hex(tm), in_hex(tm));
        let port = if !port.is_empty() && port != "0" { self.validate_port("tcp", &port)? } else { PortSpec::Single(Port(0)) };
        m.target = format!("TPROXY --on-port {}", port);
        if let Some(mut ip) = ip.filter(|i| !i.is_empty() && i != "-") {
            if family == Family::Ipv6 {
                if let Some(cp) = static_re!(r"^\[(.+)\]$").captures(&ip).or_else(|| static_re!(r"^<(.+)>$").captures(&ip)) {
                    ip = cp[1].to_string();
                } else if let Some(cp) = static_re!(r"^\[(.+)\]/(\d+)$").captures(&ip) {
                    ip = format!("{}/{}", &cp[1], &cp[2]);
                }
            }
            let ipc = crate::ipaddrs::IpCtx::new(family, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
            ipc.validate_address(&ip, true)?;
            m.target.push_str(&format!(" --on-ip {}", ip));
        }
        m.target.push_str(&format!(" --tproxy-mark {}", mark));
        m.exceptionrule = vec![Match::p("tcp")];
        Ok(())
    }

    /// Expand an inline action in the mangle file.
    fn process_mangle_inline(&mut self, inline: &str, chainref: ChainId, params: &str, c: MangleCols) -> Result<()> {
        let caller = self.chains.get(chainref).name.clone();
        let saved = self.push_action_params(inline, chainref, params, "none", "", &caller)?;
        let def = self.rules.actions.get(inline).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown inline action ({})", inline)))?;
        let matches = format!("{} ", self.rules.inline_matches);
        self.cx.diag.progress(&format!("..Expanding inline action {}...", def.file));
        let caller_at = self.cx.push_open(FrameKind::Inline(inline.to_string()), &def.file, false)?;
        let save_comment = std::mem::take(&mut self.chains.comment);
        while let Some(item) = self.read_rule_item()? {
            let l = match item {
                Item::Line(l) => l,
                Item::Builtin(_) => return Err(self.builtin_in_inline_action("mangle")),
                // invariant: as in an action file (process_action)
                Item::Section(s) => unreachable!("?SECTION {} in an inline action file", s),
            };
            let (maction, mc) = self.split_mangle_line(&l.text, "mangle file")?;
            let Some(maction) = maction else {
                return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
            };
            if maction == "DEFAULTS" {
                let d = defaults_list(mc.source.as_deref())?;
                self.default_action_params(inline, &d)?;
                continue;
            }
            let msource = mc.source.clone().or_else(|| c.source.clone());
            let mdest = mc.dest.clone().or_else(|| c.dest.clone());
            let mprotos = mc.proto.clone().or_else(|| c.proto.clone());
            for p in split_column_list(mprotos.as_deref(), "Protocol")? {
                let cols = MangleCols {
                    source: msource.clone(),
                    dest: mdest.clone(),
                    proto: p,
                    ports: merge_column(&mc.ports, &c.ports),
                    sports: merge_column(&mc.sports, &c.sports),
                    user: merge_column(&mc.user, &c.user),
                    testval: merge_column(&mc.testval, &c.testval),
                    length: merge_column(&mc.length, &c.length),
                    tos: merge_column(&mc.tos, &c.tos),
                    connbytes: merge_column(&mc.connbytes, &c.connbytes),
                    helper: merge_column(&mc.helper, &c.helper),
                    headers: merge_column(&mc.headers, &c.headers),
                    probability: merge_column(&mc.probability, &c.probability),
                    dscp: merge_column(&mc.dscp, &c.dscp),
                    state: merge_column(&mc.state, &c.state),
                    time: merge_column(&mc.time, &c.time),
                    condition: merge_column(&mc.condition, &c.condition),
                };
                self.process_mangle_rule_for_proto(Some(chainref), &maction, cols)?;
            }
            self.rules.inline_matches = matches.clone();
        }
        self.chains.comment = save_comment;
        self.pop_open(caller_at)?;
        self.sync_comment();
        self.pop_action_params(saved);
        Ok(())
    }

    /// The body line of a mangle-table action.
    pub fn process_mangle_action_line(&mut self, action: &str, chain: ChainId, text: &str) -> Result<()> {
        let (orig, c) = self.split_mangle_line(text, if self.cx.family == Family::Ipv4 { "mangle file" } else { "action file" })?;
        let Some(orig) = orig else {
            return Err(self.err(ErrorKind::Missing, "ACTION must be specified"));
        };
        if orig == "DEFAULTS" {
            let d = defaults_list(c.source.as_deref())?;
            return self.default_action_params(action, &d);
        }
        let save = format!("{} ", self.rules.inline_matches);
        for p in split_column_list(c.proto.as_deref(), "Protocol")? {
            let mut c1 = c.clone();
            c1.proto = p;
            self.process_mangle_rule_for_proto(Some(chain), &orig, c1)?;
            self.rules.inline_matches = save.clone();
        }
        Ok(())
    }

    /// The mangle and secmarks files.
    pub fn process_mangle_files(&mut self) -> Result<()> {
        if self.open_file("mangle", 1, true, false, 1)? {
            self.cx.diag.progress2("Processing mangle...");
            while let Some(l) = self.read_line()? {
                self.process_mangle_rule(None, &l.text)?;
            }
        }
        if self.open_file("secmarks", 1, true, false, 1)? {
            self.cx.diag.progress2("Processing secmarks...");
            while let Some(l) = self.read_line()? {
                self.process_secmark_rule(&l.text)?;
            }
        }
        self.cx.location = None;
        self.handle_stickiness(self.rules.sticky > 0)
    }

    /// One line of the secmarks file.
    fn process_secmark_rule(&mut self, text: &str) -> Result<()> {
        let sp = split_line(text, "Secmarks file", &["secmark", "chain", "source", "dest", "proto", "dport", "sport", "user", "mark"], &SplitOpts::default())?;
        for w in &sp.warnings {
            self.warn(w);
        }
        let mut sp = sp;
        let [secmark, chainin, source, dest, protos, ports, sports, user, mark] = sp.take();
        let Some(secmark) = secmark else {
            return Err(self.err(ErrorKind::Missing, "SECMARK must be specified"));
        };
        // (CHAIN is checked as written: `-` is an invalid chain)
        let chainin = chainin.unwrap_or_else(|| "-".into());
        for proto in split_column_list(protos.as_deref(), "Protocol")? {
            let parts: Vec<&str> = chainin.splitn(3, ':').collect();
            let chain = parts[0];
            if parts.len() > 2 || chain.is_empty() {
                return Err(self.mangle_err(format!("Invalid CHAIN:STATE ({})", chainin)));
            }
            let (chain1, restriction) = match chain {
                "T" => ("tcpost", Restriction::POSTROUTE),
                "P" => ("tcpre", Restriction::PREROUTE),
                "F" => ("tcfor", Restriction::empty()),
                "I" => ("tcin", Restriction::INPUT),
                "O" => ("tcout", Restriction::OUTPUT),
                _ => return Err(self.mangle_err(format!("Invalid or missing CHAIN ( {} )", chain))),
            };
            if user.is_some() && chain1 != "tcout" {
                return Err(self.mangle_err("USER/GROUP may only be used in the OUTPUT chain"));
            }
            let mut state = Vec::new();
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
            let mut rule = MatchSeq::from(state.clone());
            rule.extend(self.do_proto(proto.as_deref(), ports.as_deref(), sports.as_deref(), true)?);
            rule.extend(self.do_user(user.as_deref())?);
            rule.extend(self.do_test(mark.as_deref(), self.cx.cfg.conf.globals.tc_mask)?);
            let rule = self.merge_matches(&rule)?;
            let cr = self.chains.ensure_mangle_chain(chain1)?;
            self.expand_rule(ExpandArgs { restriction, rule, source: source.clone(), dest: dest.clone(), target, disposition, ..ExpandArgs::new(cr) })?;
        }
        Ok(())
    }
}

impl RuleBuilder<'_> {
    /// The ecn file.
    pub fn setup_ecn(&mut self) -> Result<()> {
        if !(self.cx.family == Family::Ipv4 && self.cx.cfg.caps.feature(Cap::MangleEnabled) && self.cx.cfg.conf.mangle_enabled) {
            return Ok(());
        }
        if !self.open_file("ecn", 1, false, false, 1)? {
            return Ok(());
        }
        let mut interfaces: Vec<String> = Vec::new();
        let mut hosts: Vec<(String, String)> = Vec::new();
        let mut first = true;
        while let Some(l) = self.read_line()? {
            if first {
                first = false;
                self.cx.diag.progress2("Processing ecn...");
                self.require_capability(Cap::MangleEnabled, "Entries in the ecn file", false)?;
                if !self.cx.cfg.caps.feature(Cap::MangleForward) {
                    self.warn("ECN will not be applied to forwarded packets");
                }
            }
            let mut sp = split_line(&l.text, "ecn file entry", &["interface", "host|hosts"], &SplitOpts::default())?;
            for w in &sp.warnings {
                self.warn(w);
            }
            let [interface, h] = sp.take();
            let Some(mut interface) = interface else {
                return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
            };
            self.check_interface_name(&interface)?;
            let Some(iref) = self.cx.zones.known_interface(&interface) else {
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
            let h = h.unwrap_or_else(|| self.cx.family.allip().to_string());
            let ip = crate::ipaddrs::IpCtx::new(self.cx.family, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
            for host in split_list(&h, "address")? {
                ip.validate_host(&host, true)?;
                hosts.push((interface.clone(), host));
            }
        }
        self.cx.location = None;
        if !hosts.is_empty() {
            if self.cx.cfg.opts.test {
                interfaces.sort();
            }
            let post = self.chains.id(Table::Mangle, "POSTROUTING")?;
            let out = self.chains.id(Table::Mangle, "OUTPUT")?;
            for i in &interfaces {
                let name = format!("{}_ecn", self.ibase(i));
                let c = self.chains.ensure_chain(Table::Mangle, &name)?;
                if self.cx.cfg.caps.feature(Cap::MangleForward) {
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
    fn command_table() {
        assert_eq!(command("TTL"), Some((MC::FORWARD, MC::PREROUTING | MC::FORWARD, 1, 1)));
        assert_eq!(command("DIVERT").map(|c| c.0), Some(MC::REALPREROUTING));
        assert!(command("FOO").is_none());
        assert_eq!(chain_name(MC::REALPOSTROUTING), "POSTROUTING");
        assert_eq!(chain_label(MC::FORWARD), "FORWARD");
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

    /// The DSCP column's name in the column=value form is `dscp` in both
    /// families; the pair gives the rule of the positional column, with
    /// both back ends.
    #[test]
    fn dscp_column_pair() {
        let ip = [("v4-mangle", 9, "ip"), ("v6-mangle", 10, "ip6")];
        for (case, dashes, ip) in ip {
            let pair = "MARK(18):P\teth1\t-\ttcp\t; dscp=CS1\n".to_string();
            let positional = format!("MARK(18):P\teth1\t-\ttcp\t{}\tCS1\n", vec!["-"; dashes].join("\t"));
            let iptables = |mangle: &str| {
                let (mut c, _d) = crate::compiler::tests_support::case_ctx_with(case, &[("mangle", mangle)]);
                let text = crate::compiler::compile_to_preview(&mut c).unwrap();
                text.lines().filter(|l| l.contains("--set-mark 18")).map(str::to_string).collect::<Vec<_>>()
            };
            assert_eq!(iptables(&pair), ["-A PREROUTING -p 6 -m dscp --dscp 8 -i eth1 -j MARK --set-mark 18"], "{case}");
            assert_eq!(iptables(&pair), iptables(&positional), "{case}");
            let nftables = |mangle: &str| {
                let text = crate::compiler::tests_support::case_preview_nftables(case, &[("mangle", mangle), ("secmarks", ""), ("ecn", "")]);
                text.lines().filter(|l| l.contains(" dscp ")).map(str::to_string).collect::<Vec<_>>()
            };
            assert_eq!(nftables(&pair), [format!("add rule {ip} shorewallng mangle/PREROUTING meta l4proto 6 {ip} dscp 8 iifname \"eth1\" counter meta mark set 18")], "{case}");
            assert_eq!(nftables(&pair), nftables(&positional), "{case}");
        }
    }

    /// The USER column of an inline action's invocation is merged with the
    /// body's, as the other columns are: the invocation's value wins, and
    /// the body's applies when the invocation leaves it empty; with both
    /// back ends and in both families.
    #[test]
    fn inline_action_user_column() {
        use crate::compiler::tests_support::{case_ctx_with, case_preview_nftables};
        let actions = ("actions", "myinline\tmangle,inline\n");
        let cases = [
            ("MARK(7)\n", "myinline:O\t-\t-\ttcp\t22\t-\troot\n"),
            ("MARK(7)\t-\t-\t-\t-\t-\troot\n", "myinline:O\t-\t-\ttcp\t22\n"),
            ("MARK(7)\t-\t-\t-\t-\t-\tnobody\n", "myinline:O\t-\t-\ttcp\t22\t-\troot\n"),
        ];
        for (case, ip) in [("v4-mangle", "ip"), ("v6-mangle", "ip6")] {
            for (body, mangle) in cases {
                let files = [actions, ("action.myinline", body), ("mangle", mangle)];
                let (mut c, _d) = case_ctx_with(case, &files);
                let text = crate::compiler::compile_to_preview(&mut c).unwrap();
                let rules: Vec<&str> = text.lines().filter(|l| l.contains("--set-mark 7")).collect();
                assert_eq!(rules, ["-A OUTPUT -p 6 --dport 22 -m owner --uid-owner 0 -j MARK --set-mark 7"], "{case}: {body:?} {mangle:?}");
                let files = [actions, ("action.myinline", body), ("mangle", mangle), ("secmarks", ""), ("ecn", "")];
                let text = case_preview_nftables(case, &files);
                let rules: Vec<&str> = text.lines().filter(|l| l.contains("meta mark set 7")).collect();
                assert_eq!(rules, [format!("add rule {ip} shorewallng mangle/OUTPUT tcp dport 22 meta skuid 0 counter meta mark set 7")], "{case}: {body:?} {mangle:?}");
            }
        }
    }

    /// `scp=` is an error that names `dscp=`, in both families and with
    /// both back ends.
    #[test]
    fn scp_column_pair_names_dscp() {
        use crate::compiler::tests_support::{case_error, case_error_nftables};
        let mangle = [("mangle", "MARK(1):P\t-\t-\t; scp=CS1\n")];
        for case in ["v4-mangle", "v6-mangle"] {
            for e in [case_error(case, &mangle), case_error_nftables(case, &mangle)] {
                assert!(e.ends_with("/mangle:1: unknown column (scp); the column is named dscp: write dscp=CS1 (see MIGRATION.md, section 7)"), "{case}: {e}");
            }
        }
    }

    #[test]
    fn same_without_providers_fails() {
        let mut cx = case_ctx("v4-mangle");
        crate::compiler::tests_support::load(&mut cx).unwrap();
        let mut c = crate::ruleset::RuleBuilder::new(&mut cx);
        c.rules.sticky = 1;
        // process_mangle_files ends with the handle_stickiness check
        let e = c.process_mangle_files();
        assert!(e.is_err());
    }
}
