// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The rule files of the RuleSet stage, processed by
//! [`crate::ruleset::RuleBuilder`]: rules, blrules, policies, actions and
//! macros (Perl: Rules.pm), the common rules and the zone matrix (Perl:
//! Misc.pm), and the accounting, arprules, conntrack, maclist, mangle,
//! secmarks, nat, netmap, sets, snat and tunnels files. One submodule per file
//! or Perl module.
//!
//! This module holds what they share: the rules sections, the action table,
//! the rule columns, the rules state ([`RulesState`]) and the helpers that
//! split the ACTION column and merge macro and action parameters.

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
pub mod sets;
pub mod snat;
pub mod targets;

use crate::chains::ChainId;
use targets::TargetType;
use crate::config::columns::{given, split_list, split_list2, split_list3, Split};
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use indexmap::IndexMap;

/// A section of the rules (Perl: Rules.pm's `*_SECTION` constants).
/// `Blacklist` is the blrules file and `PolicyAction` the policy actions;
/// the others are the `?SECTION` names of the rules file. Before the first
/// section the current section is `None` (Perl: `NULL_SECTION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    Blacklist,
    All,
    Established,
    Related,
    Invalid,
    Untracked,
    New,
    PolicyAction,
}

impl Section {
    /// The section's name in messages and in an action's SECTION parameter
    /// (Perl: `%section_rmap`, which lacks POLICYACTION).
    pub fn name(self) -> &'static str {
        match self {
            Section::Blacklist => "BLACKLIST",
            Section::All => "ALL",
            Section::Established => "ESTABLISHED",
            Section::Related => "RELATED",
            Section::Invalid => "INVALID",
            Section::Untracked => "UNTRACKED",
            Section::New => "NEW",
            Section::PolicyAction => "POLICYACTION",
        }
    }

    /// A section that may be named in a `?SECTION` line (Perl: `%section_map`).
    pub fn from_name(n: &str) -> Option<Section> {
        Some(match n {
            "ALL" => Section::All,
            "ESTABLISHED" => Section::Established,
            "RELATED" => Section::Related,
            "INVALID" => Section::Invalid,
            "UNTRACKED" => Section::Untracked,
            "NEW" => Section::New,
            _ => return None,
        })
    }
}

bitflags::bitflags! {
    /// The options of an action or inline action in an actions file
    /// (Perl: Rules.pm `INLINE_OPT` ... `SECTION_OPT`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ActionOpts: u32 {
        const INLINE = 1;
        const NOINLINE = 2;
        const NOLOG = 4;
        const BUILTIN = 8;
        const RAW = 16;
        const MANGLE = 32;
        const FILTER = 64;
        const NAT = 128;
        const TERMINATING = 256;
        const AUDIT = 512;
        const LOGJUMP = 1024;
        const SECTION = 2048;
    }
}

pub const MAX_MACRO_NEST_LEVEL: u32 = 10;

/// The marks a MARK or CONNMARK target may set (Perl: `SMALLMARK`,
/// `HIGHMARK`): a small mark is at most the small-mark maximum
/// (`verify_small_mark`), a high mark any valid mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MarkType {
    Small,
    High,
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
    pub options: ActionOpts,
    pub kind: ActionKind,
    /// The `state=`, `proto=` and `dport=` options (`None`: not given).
    pub state: Option<String>,
    pub proto: Option<u32>,
    pub dport: Option<String>,
    pub actchain: u32,
}

/// The columns of a rule that follow the ACTION (Perl: `@columns`): of the
/// rules and blrules files, and of the bodies of macros, actions and inline
/// actions. A column is `None` when it is omitted or `-` ([`given`]); an
/// empty value (`column=""`) is `Some("")`.
#[derive(Debug, Clone, Default)]
pub struct Cols {
    pub source: Option<String>,
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub ports: Option<String>,
    pub sports: Option<String>,
    pub origdest: Option<String>,
    pub rate: Option<String>,
    pub user: Option<String>,
    pub mark: Option<String>,
    pub connlimit: Option<String>,
    pub time: Option<String>,
    pub headers: Option<String>,
    pub condition: Option<String>,
    pub helper: Option<String>,
    pub wildcard: bool,
}

impl Cols {
    /// The ACTION and the other columns of a line split with
    /// [`actions::RULE_COLUMNS`].
    pub fn take(sp: &mut Split) -> (Option<String>, Cols) {
        let [action, source, dest, proto, ports, sports, origdest, rate, user, mark, connlimit, time, headers, condition, helper] = sp.take();
        (action, Cols { source, dest, proto, ports, sports, origdest, rate, user, mark, connlimit, time, headers, condition, helper, wildcard: false })
    }
}

/// `%nat_columns`: NAT-oriented columns of the invoking rule of an action
/// (`None`: not given).
#[derive(Debug, Clone, Default)]
pub struct NatColumns {
    pub dest: Option<String>,
    pub proto: Option<String>,
    pub ports: Option<String>,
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
#[derive(Debug, Clone)]
pub struct RulesState {
    pub family: Family,
    pub policy_chains: Vec<ChainId>,
    pub policy_actions: IndexMap<String, Vec<String>>,
    /// The sections of the rules file that are done (Perl: the true
    /// values of `%sections`): entered, passed or finished.
    pub sections: indexmap::IndexSet<Section>,
    /// The current section (Perl: `$section`); `None` before the first.
    pub section: Option<Section>,
    pub next_section: Option<Section>,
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
    pub section_states: IndexMap<Section, String>,
    /// Policy "defaults" processed already (`process_policies` ran).
    pub excludefw: u32,
    pub reject_options: IndexMap<String, u32>,
    /// Names of macros found (name -> file).
    pub macros: IndexMap<String, String>,
    pub zonelist: Vec<String>,
    /// Interface-as-SOURCE warnings already given (nat / mangle).
    pub idiotcount: bool,
    pub idiotcount1: bool,
    /// `%targets`: target name -> type.
    pub targets: IndexMap<String, TargetType>,
    /// `%builtin_target`.
    pub builtin_target: IndexMap<String, TargetType>,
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
    /// perl_action_helper was given INLINE matches.
    pub helper_inline: bool,
    /// The interface chains that received the rules of an interface's
    /// option chain (`add_interface_options`), by interfaces-table name
    /// (Perl: the `use_input_chain`, `use_forward_chain` and
    /// `use_output_chain` interface options).
    pub iface_chains: indexmap::IndexSet<(String, IfaceChain)>,
}

/// One of the interface chains that may receive the rules of an
/// interface's option chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IfaceChain {
    Input,
    Forward,
    Output,
}

impl RulesState {
    pub fn new(family: Family) -> RulesState {
        let mut policy_actions = IndexMap::new();
        for p in ["DROP", "REJECT", "BLACKLIST", "ACCEPT", "QUEUE", "NFQUEUE", "CONTINUE", "NONE"] {
            policy_actions.insert(p.to_string(), Vec::new());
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
            sections: indexmap::IndexSet::new(),
            section: None,
            next_section: None,
            actions: IndexMap::new(),
            usedactions: IndexMap::new(),
            actionstack: Vec::new(),
            active: IndexMap::new(),
            act_chain: None,
            macro_nest: 0,
            statematch: String::new(),
            columns: Cols::default(),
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
            helper_inline: false,
            iface_chains: Default::default(),
        }
    }
}

fn cfg_err(kind: ErrorKind, msg: impl Into<String>) -> Error {
    Error::config(kind, msg, None)
}

/// The target of an `NFT(text)` action: the nftables text (statements and
/// verdict, written after the rule's matches) in its iptables-text form
/// ([`crate::config::columns::nft_text_target`]). Only BACKEND=nftables
/// takes nftables text.
pub fn nft_action(cx: &crate::context::Ctx, text: &str) -> Result<String> {
    let loc = cx.location.as_ref();
    if cx.cfg.conf.backend != crate::config::values::Backend::Nftables {
        return Err(cfg_err(ErrorKind::InvalidValue, format!("nftables text (NFT({})) needs BACKEND=nftables", text)).locate(loc));
    }
    crate::config::columns::check_nft_text(text).map_err(|e| e.locate(loc))?;
    Ok(crate::config::columns::nft_text_target(text))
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

/// Combine a SOURCE or DEST of a macro or inline action body (what is left
/// after a `SOURCE`/`DEST` prefix, so possibly empty or `-`) with the
/// invocation's (`None`: not given). A `-` body left that way stays inside
/// the combined value (`net:-`), where the zone is split off later.
// Perl: Rules.pm::merge_macro_source_dest
pub fn merge_macro_source_dest(body: &str, invocation: Option<&str>) -> Option<String> {
    match invocation {
        // no invocation value: the body's, if it has one
        None => given(body).filter(|b| !b.is_empty()).map(str::to_string),
        Some("") => given(body).map(str::to_string),
        Some(inv) if body.is_empty() => Some(inv.to_string()),
        Some(inv) => {
            let inv_net = inv.contains('.') || inv.starts_with('+') || inv.starts_with('!') || inv.starts_with('~') || inv.contains("~<") || inv.contains("~[");
            Some(if inv_net { format!("{}:{}", body, inv) } else { format!("{}:{}", inv, body) })
        }
    }
}

/// A column of a rule in a macro or inline action body (`None`: not
/// given): the invocation's value when given and not empty, else the
/// body's.
pub fn merge_column(body: &Option<String>, invocation: &Option<String>) -> Option<String> {
    invocation.clone().filter(|v| !v.is_empty()).or_else(|| body.clone())
}

/// The parameter list of a DEFAULTS line in an action body: its second
/// column as written. An omitted column gives the one parameter `-` (an
/// empty default), as a written `-` does.
pub fn defaults_list(column: Option<&str>) -> Result<Vec<String>> {
    split_list(column.unwrap_or("-"), "defaults")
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
    fn section_names() {
        // the ?SECTION names, in the order of the rules file
        let named = [Section::All, Section::Established, Section::Related, Section::Invalid, Section::Untracked, Section::New];
        for s in named {
            assert_eq!(Section::from_name(s.name()), Some(s));
        }
        // blrules and the policy actions have names, but no ?SECTION line
        assert_eq!(Section::Blacklist.name(), "BLACKLIST");
        assert_eq!(Section::PolicyAction.name(), "POLICYACTION");
        for n in ["BLACKLIST", "POLICYACTION", "", "new"] {
            assert_eq!(Section::from_name(n), None);
        }
    }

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
        let m = |b, i| merge_macro_source_dest(b, i);
        assert_eq!(m("", Some("net")).as_deref(), Some("net"));
        assert_eq!(m("1.2.3.4", Some("net")).as_deref(), Some("net:1.2.3.4"));
        assert_eq!(m("net", Some("1.2.3.4")).as_deref(), Some("net:1.2.3.4"));
        assert_eq!(m("loc", Some("1.2.3.4")).as_deref(), Some("loc:1.2.3.4"));
        assert_eq!(m("-", Some("net")).as_deref(), Some("net:-"));
        // no invocation value: the body's, an empty or `-` body none
        assert_eq!(m("1.2.3.4", None).as_deref(), Some("1.2.3.4"));
        assert_eq!(m("", None), None);
        assert_eq!(m("-", None), None);
        // an empty invocation value (`source=""`): the body's as it is
        assert_eq!(m("", Some("")).as_deref(), Some(""));
        assert_eq!(m("-", Some("")), None);
        assert_eq!(m("1.2.3.4", Some("")).as_deref(), Some("1.2.3.4"));
        // the other columns: the invocation's unless it is not given or empty
        let s = |v: &str| Some(v.to_string());
        assert_eq!(merge_column(&s("tcp"), &s("udp")), s("udp"));
        assert_eq!(merge_column(&s("tcp"), &None), s("tcp"));
        assert_eq!(merge_column(&s("tcp"), &s("")), s("tcp"));
        assert_eq!(merge_column(&None, &s("")), None);
    }
}
