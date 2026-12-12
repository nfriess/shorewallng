// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Rules, policies, actions and macros (Perl: Rules.pm), the common rules and the
//! zone matrix (Perl: Misc.pm).
//!
//! Only what the sample configurations exercise is ported. Everything else
//! (NAT targets, rate limits, user/mark/time columns, ipsets, ...) is reported
//! as `Unsupported` with the location of the offending line.

pub mod actions;
pub mod common;
pub mod matrix;
pub mod nat;
pub mod policy;
pub mod process;
pub mod raw;
pub mod accounting;
pub mod arp;
pub mod maclist;
pub mod mangle;
pub mod natfile;
pub mod tunnels;
pub mod rule;
pub mod snat;
pub mod targets;

use crate::chains::ChainId;
use crate::config::columns::{split_list2, split_list3};
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use indexmap::IndexMap;

/// Rules file sections (Perl: Rules.pm constants).
pub const NULL_SECTION: u32 = 0;
pub const BLACKLIST_SECTION: u32 = 1;
pub const ALL_SECTION: u32 = 2;
pub const ESTABLISHED_SECTION: u32 = 4;
pub const RELATED_SECTION: u32 = 8;
pub const INVALID_SECTION: u32 = 16;
pub const UNTRACKED_SECTION: u32 = 32;
pub const NEW_SECTION: u32 = 64;
pub const POLICYACTION_SECTION: u32 = 128;

/// Action/Inline options.
pub const INLINE_OPT: u32 = 1;
pub const NOINLINE_OPT: u32 = 2;
pub const NOLOG_OPT: u32 = 4;
pub const BUILTIN_OPT: u32 = 8;
pub const RAW_OPT: u32 = 16;
pub const MANGLE_OPT: u32 = 32;
pub const FILTER_OPT: u32 = 64;
pub const NAT_OPT: u32 = 128;
pub const TERMINATING_OPT: u32 = 256;
pub const AUDIT_OPT: u32 = 512;
pub const LOGJUMP_OPT: u32 = 1024;
pub const SECTION_OPT: u32 = 2048;

pub const MAX_MACRO_NEST_LEVEL: u32 = 10;

pub fn section_name(s: u32) -> &'static str {
    match s {
        ALL_SECTION => "ALL",
        BLACKLIST_SECTION => "BLACKLIST",
        ESTABLISHED_SECTION => "ESTABLISHED",
        RELATED_SECTION => "RELATED",
        INVALID_SECTION => "INVALID",
        UNTRACKED_SECTION => "UNTRACKED",
        NEW_SECTION => "NEW",
        _ => "",
    }
}

pub fn section_from_name(n: &str) -> Option<u32> {
    Some(match n {
        "ALL" => ALL_SECTION,
        "ESTABLISHED" => ESTABLISHED_SECTION,
        "RELATED" => RELATED_SECTION,
        "INVALID" => INVALID_SECTION,
        "UNTRACKED" => UNTRACKED_SECTION,
        "NEW" => NEW_SECTION,
        _ => return None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Action,
    Inline,
}

/// An entry of the action table.
#[derive(Debug, Clone)]
pub struct ActionDef {
    pub file: String,
    pub options: u32,
    pub kind: ActionKind,
    pub state: String,
    /// Protocol number as text, or empty.
    pub proto: String,
    pub dport: String,
    pub actchain: u32,
}

/// What a rule's target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// ACCEPT, DROP, REJECT, CONTINUE, LOG, ...
    Standard,
    Macro,
    Action,
    Inline,
    /// DNAT, DNAT-, REDIRECT, REDIRECT- (Perl: NATRULE, NATONLY).
    Nat,
}

/// The columns of a rule that follow the ACTION (Perl: `@columns`).
#[derive(Debug, Clone, Default)]
pub struct Cols {
    pub source: String,
    pub dest: String,
    pub proto: String,
    pub ports: String,
    pub sports: String,
    pub origdest: String,
    pub rate: String,
    pub user: String,
    pub mark: String,
    pub connlimit: String,
    pub time: String,
    pub headers: String,
    pub condition: String,
    pub helper: String,
    pub wildcard: bool,
}

impl Cols {
    pub fn dashes() -> Cols {
        Cols {
            source: "-".into(),
            dest: "-".into(),
            proto: "-".into(),
            ports: "-".into(),
            sports: "-".into(),
            origdest: "-".into(),
            rate: "-".into(),
            user: "-".into(),
            mark: "-".into(),
            connlimit: "-".into(),
            time: "-".into(),
            headers: "-".into(),
            condition: "-".into(),
            helper: "-".into(),
            wildcard: false,
        }
    }
}

/// `%nat_columns`: NAT-oriented columns of the invoking rule of an action.
#[derive(Debug, Clone)]
pub struct NatColumns {
    pub dest: String,
    pub proto: String,
    pub ports: String,
}

impl Default for NatColumns {
    fn default() -> Self {
        NatColumns { dest: "-".into(), proto: "-".into(), ports: "-".into() }
    }
}

/// `%statetable` entry.
#[derive(Debug, Clone)]
pub struct StateEntry {
    pub char: char,
    pub level: String,
    pub tag: String,
    pub target: String,
    pub origin: String,
    pub level_origin: String,
}

/// State of the rules processing.
#[derive(Debug)]
pub struct RulesState {
    pub family: Family,
    pub policy_chains: Vec<ChainId>,
    pub policy_actions: IndexMap<String, Vec<String>>,
    /// Sections seen so far (`%sections`).
    pub sections: IndexMap<String, bool>,
    pub section: u32,
    pub next_section: u32,
    pub actions: IndexMap<String, ActionDef>,
    /// Normalized action tuple -> chain.
    pub usedactions: IndexMap<String, ChainId>,
    pub actionstack: Vec<String>,
    pub active: IndexMap<String, u32>,
    /// `$actparams{0}`: the chain of the action being compiled.
    pub act_chain: Option<ChainId>,
    pub macro_nest: u32,
    pub statematch: String,
    /// `@columns` of the invoking inline action.
    pub columns: Cols,
    pub actionresult: bool,
    pub statetable: IndexMap<String, StateEntry>,
    pub section_states: IndexMap<u32, String>,
    /// Policy "defaults" processed already (`process_policies` ran).
    pub excludefw: u32,
    pub reject_options: IndexMap<String, u32>,
    /// Names of macros found (name -> file).
    pub macros: IndexMap<String, String>,
    pub zonelist: Vec<String>,
    /// Interface-as-SOURCE warnings already given (nat / mangle).
    pub idiotcount: bool,
    pub idiotcount1: bool,
    /// `%targets`: target name -> type flags.
    pub targets: IndexMap<String, u32>,
    /// `%builtin_target`.
    pub builtin_target: IndexMap<String, u32>,
    /// Text after `;;` of the current line (`$inline_matches`).
    pub inline_matches: String,
    pub nat_columns: NatColumns,
    /// The blrules file has entries.
    pub blrules: bool,
    /// Number of SAME rules in the mangle file (Perl: `$sticky`).
    pub sticky: u32,
    /// The arprules file (Perl: `$have_arptables` and ARP.pm's tables).
    pub arp: Option<arp::ArpTables>,
    /// nat-file addresses to add (ADD_IP_ALIASES): (address, interface).
    pub addresses_to_add: Vec<(String, String)>,
    /// proxyarp/proxyndp entries for ${VARDIR}/proxyarp.
    pub proxyarp: Vec<String>,
    /// perl_action_helper was given INLINE matches.
    pub helper_inline: bool,
}

impl RulesState {
    pub fn new(family: Family) -> RulesState {
        let mut policy_actions = IndexMap::new();
        for p in ["DROP", "REJECT", "BLACKLIST", "ACCEPT", "QUEUE", "NFQUEUE", "CONTINUE", "NONE"] {
            policy_actions.insert(p.to_string(), Vec::new());
        }
        let mut sections = IndexMap::new();
        for s in ["ALL", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED", "NEW"] {
            sections.insert(s.to_string(), false);
        }
        let mut reject_options = IndexMap::new();
        if family == Family::Ipv4 {
            for (k, v) in [
                ("icmp-net-unreachable", 1),
                ("icmp-host-unreachable", 1),
                ("icmp-port-unreachable", 1),
                ("icmp-proto-unreachable", 1),
                ("icmp-net-prohibited", 1),
                ("icmp-host-prohibited", 1),
                ("icmp-admin-prohibited", 1),
                ("icmp-tcp-reset", 2),
                ("tcp-reset", 2),
            ] {
                reject_options.insert(k.to_string(), v);
            }
        } else {
            for (k, v) in [("icmp6-no-route", 1), ("no-route", 1), ("icmp6-adm-prohibited", 1), ("adm-prohibited", 1), ("icmp6-addr-unreachable", 1), ("addr-unreach", 1), ("icmp6-port-unreachable", 1), ("tcp-reset", 2)] {
                reject_options.insert(k.to_string(), v);
            }
        }
        RulesState {
            family,
            policy_chains: Vec::new(),
            policy_actions,
            sections,
            section: NULL_SECTION,
            next_section: NULL_SECTION,
            actions: IndexMap::new(),
            usedactions: IndexMap::new(),
            actionstack: Vec::new(),
            active: IndexMap::new(),
            act_chain: None,
            macro_nest: 0,
            statematch: String::new(),
            columns: Cols::dashes(),
            actionresult: false,
            statetable: IndexMap::new(),
            section_states: IndexMap::new(),
            excludefw: 0,
            reject_options,
            macros: IndexMap::new(),
            zonelist: Vec::new(),
            idiotcount: false,
            idiotcount1: false,
            targets: targets::initial_targets(family),
            builtin_target: targets::builtin_targets(),
            inline_matches: String::new(),
            nat_columns: NatColumns::default(),
            blrules: false,
            sticky: 0,
            arp: None,
            addresses_to_add: Vec::new(),
            proxyarp: Vec::new(),
            helper_inline: false,
        }
    }
}

fn cfg_err(kind: ErrorKind, msg: impl Into<String>) -> Error {
    Error::config(kind, msg, None)
}

/// Perl's `split /:/, $s`: trailing empty fields are dropped.
pub fn perl_split_colon(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s.split(':').map(str::to_string).collect();
    while v.last().is_some_and(|x| x.is_empty()) {
        v.pop();
    }
    v
}

/// Split an ACTION column into the action and the log level/tag.
// Perl: Chains.pm::split_action
pub fn split_action(action: &str) -> Result<(String, String)> {
    let mut list = split_list2(action, "ACTION")?;
    if list.len() > 3 {
        return Err(cfg_err(ErrorKind::InvalidValue, format!("Invalid ACTION ({})", action)));
    }
    if list.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let first = list.remove(0);
    Ok((first, list.join(":")))
}

/// Split `NAME(param)` or `NAME/param` into name and parameter.
// Perl: Chains.pm::get_target_param
pub fn get_target_param(t: &str) -> (String, Option<String>) {
    if let Some((a, b)) = t.split_once('/') {
        return (a.to_string(), Some(b.to_string()));
    }
    if let Some(open) = t.find('(') {
        if t.ends_with(')') && open > 0 {
            return (t[..open].to_string(), Some(t[open + 1..t.len() - 1].to_string()));
        }
    }
    (t.to_string(), None)
}

/// Strips away trailing `/*`, `:*` and `(*)` from the first column.
// Perl: Rules.pm::isolate_basic_target
pub fn isolate_basic_target(target: &str) -> Result<String> {
    let t = if target.contains('/') {
        target.split('/').next().unwrap_or("").to_string()
    } else {
        split_list2(target, "parameter")?.into_iter().next().unwrap_or_default()
    };
    if let Some(open) = t.find('(') {
        if t.ends_with(')') && t[..open].chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && open > 0 {
            return Ok(t[..open].to_string());
        }
    }
    Ok(t)
}

/// Determines the logging and params for a subordinate action or a rule within a superior action.
// Perl: Rules.pm::merge_levels
pub fn merge_levels(superior: &str, subordinate: &str) -> Result<String> {
    if matches!(subordinate, "FORMAT" | "COMMENT" | "DEFAULT" | "DEFAULTS") {
        return Ok(subordinate.to_string());
    }
    let supparts = split_colon_perl_parens(superior)?;
    let mut subparts = split_colon_perl_parens(subordinate)?;
    let nsub = subparts.len();
    let target = subparts.first().cloned().unwrap_or_default();
    if target.is_empty() {
        return Err(cfg_err(ErrorKind::Missing, "Missing ACTION"));
    }
    while subparts.len() < 3 {
        subparts.push(String::new());
    }
    let level = supparts.get(1).cloned().unwrap_or_default();
    let tag = supparts.get(2).cloned().unwrap_or_default();
    let is_log_target = |t: &str| {
        let w: String = t.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        w == "NFLOG" || w == "ULOG"
    };
    if supparts.len() == 3 {
        if is_log_target(&target) {
            return Ok(format!("{}:{}", subordinate, tag));
        }
        if level == "none!" {
            return Ok(format!("{}:none!:{}", target, tag));
        }
        if level.ends_with('!') {
            return Ok(format!("{}:{}:{}", target, level, tag));
        }
        if nsub >= 2 {
            return Ok(subordinate.to_string());
        }
        return Ok(format!("{}:{}:{}", target, level, tag));
    }
    if supparts.len() == 2 {
        if is_log_target(&target) {
            return Ok(subordinate.to_string());
        }
        if level == "none!" {
            return Ok(format!("{}:none!", target));
        }
        if level.ends_with('!') || nsub < 2 {
            return Ok(format!("{}:{}", target, level));
        }
    }
    Ok(subordinate.to_string())
}

/// `split_list2` with Perl's `split` semantics (trailing empty fields dropped).
fn split_colon_perl_parens(s: &str) -> Result<Vec<String>> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut t = s.to_string();
    // Perl's split drops trailing empty fields before split_list2 sees them
    while t.ends_with(':') && !t.ends_with("\\:") {
        t.pop();
    }
    split_list2(&t, "Action")
}

/// Substitute the parameter for the first part of `PARAM:level:tag`.
// Perl: Rules.pm::substitute_param
pub fn substitute_param(param: &str, action: &str) -> Result<String> {
    if action.contains(':') {
        let (_, logpart) = split_action(action)?;
        let logpart = logpart.strip_suffix('/').unwrap_or(&logpart).to_string();
        return Ok(format!("{}:{}", param, logpart));
    }
    Ok(param.to_string())
}

/// Combine fields from a macro body with one from the macro invocation.
// Perl: Rules.pm::merge_macro_source_dest
pub fn merge_macro_source_dest(body: &str, invocation: &str) -> String {
    if !invocation.is_empty() {
        if !body.is_empty() {
            if invocation == "-" {
                return body.to_string();
            }
            let inv_net = invocation.contains('.') || invocation.starts_with('+') || invocation.starts_with('!') || invocation.starts_with('~') || invocation.contains("~<") || invocation.contains("~[");
            if inv_net {
                return format!("{}:{}", body, invocation);
            }
            return format!("{}:{}", invocation, body);
        }
        return invocation.to_string();
    }
    body.to_string()
}

pub fn merge_macro_column(body: &str, invocation: &str) -> String {
    if !invocation.is_empty() && invocation != "-" {
        invocation.to_string()
    } else {
        body.to_string()
    }
}

pub fn split_params(parms: &str) -> Result<Vec<String>> {
    if parms.is_empty() {
        return Ok(Vec::new());
    }
    split_list3(parms, "parameter")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_param() {
        assert_eq!(get_target_param("Ping(DROP)"), ("Ping".into(), Some("DROP".into())));
        assert_eq!(get_target_param("Ping/DROP"), ("Ping".into(), Some("DROP".into())));
        assert_eq!(get_target_param("ACCEPT"), ("ACCEPT".into(), None));
        assert_eq!(isolate_basic_target("Ping(DROP)").unwrap(), "Ping");
        assert_eq!(isolate_basic_target("Ping(DROP):info").unwrap(), "Ping(DROP)".split('(').next().unwrap());
    }

    #[test]
    fn levels() {
        assert_eq!(merge_levels("net-fw:none:", "DROP").unwrap(), "DROP:none");
        assert_eq!(merge_levels("Ping(DROP)", "PARAM").unwrap(), "PARAM");
        assert_eq!(merge_levels("a:info:tag", "ACCEPT").unwrap(), "ACCEPT:info:tag");
        assert_eq!(merge_levels("a:info:tag", "ACCEPT:6").unwrap(), "ACCEPT:6");
        assert_eq!(merge_levels("a:info!", "ACCEPT:6").unwrap(), "ACCEPT:info!");
        assert_eq!(merge_levels("a", "DEFAULTS").unwrap(), "DEFAULTS");
    }

    #[test]
    fn split_and_merge() {
        assert_eq!(split_action("DROP:info:tag").unwrap(), ("DROP".into(), "info:tag".into()));
        assert_eq!(substitute_param("DROP", "PARAM:info").unwrap(), "DROP:info");
        assert_eq!(merge_macro_source_dest("", "net"), "net");
        assert_eq!(merge_macro_source_dest("1.2.3.4", "net"), "net:1.2.3.4");
        assert_eq!(merge_macro_source_dest("net", "1.2.3.4"), "net:1.2.3.4");
        assert_eq!(merge_macro_source_dest("loc", "1.2.3.4"), "loc:1.2.3.4");
        assert_eq!(perl_split_colon("a:b::"), vec!["a", "b"]);
    }
}
