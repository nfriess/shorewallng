// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The chain table: an arena of chains holding typed rules (Perl: Chains.pm).
//!
//! Chains live in `Chains::arena` and are addressed by [`ChainId`]; each table has an
//! `IndexMap` from chain name to id. Rules are typed (`Rule`/`Match`) and rendered to
//! iptables-restore syntax only by the emitter.

pub mod emit;
pub mod expand;
pub mod logging;
pub mod names;
pub mod optimize;

use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use indexmap::{IndexMap, IndexSet};

pub type ChainId = usize;

/// Netfilter tables, in the order Shorewall processes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Table {
    Raw,
    Nat,
    Mangle,
    Filter,
}

impl Table {
    pub const ALL: [Table; 4] = [Table::Raw, Table::Mangle, Table::Nat, Table::Filter];

    pub fn name(self) -> &'static str {
        match self {
            Table::Raw => "raw",
            Table::Nat => "nat",
            Table::Mangle => "mangle",
            Table::Filter => "filter",
        }
    }

    fn index(self) -> usize {
        match self {
            Table::Raw => 0,
            Table::Nat => 1,
            Table::Mangle => 2,
            Table::Filter => 3,
        }
    }
}

/// Chain optimization flags.
pub const DONT_OPTIMIZE: u32 = 1;
pub const DONT_DELETE: u32 = 2;
pub const DONT_MOVE: u32 = 4;
pub const RETURNS: u32 = 8;
pub const RETURNS_DONT_MOVE: u32 = 12;

/// `expand_rule()` restrictions.
pub const NO_RESTRICT: u32 = 0;
pub const PREROUTE_RESTRICT: u32 = 1;
pub const INPUT_RESTRICT: u32 = 4;
pub const OUTPUT_RESTRICT: u32 = 8;
pub const POSTROUTE_RESTRICT: u32 = 16;
pub const ALL_RESTRICT: u32 = 12;
pub const DESTIFACE_DISALLOW: u32 = 32;

/// Builtin chains in the order iptables-restore wants them.
pub const BUILTINS: [&str; 5] = ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"];

/// Header options that may appear only once in a rule.
pub const UNIQUE_OPTIONS: [&str; 9] = ["p", "dport", "sport", "icmp-type", "icmpv6-type", "s", "d", "i", "o"];

/// One match of a rule. Header options (`i`, `o`, `s`, `d`, `p`, `dport`, `sport`,
/// `icmp-type`, `icmpv6-type`) are rendered as ` -x value` / ` --name value`; everything
/// else is a module match rendered as ` -m name value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    pub name: String,
    pub value: String,
}

impl Match {
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Match {
        Match { name: name.into(), value: value.into() }
    }

    pub fn is_unique(&self) -> bool {
        UNIQUE_OPTIONS.contains(&self.name.as_str())
    }

    /// `-i eth0` style header match.
    pub fn i(v: impl Into<String>) -> Match {
        Match::new("i", v)
    }
    pub fn o(v: impl Into<String>) -> Match {
        Match::new("o", v)
    }
    pub fn s(v: impl Into<String>) -> Match {
        Match::new("s", v)
    }
    pub fn d(v: impl Into<String>) -> Match {
        Match::new("d", v)
    }
    pub fn p(v: impl Into<String>) -> Match {
        Match::new("p", v)
    }
    /// `-m conntrack --ctstate X`
    pub fn state(v: impl Into<String>) -> Match {
        Match::new("conntrack --ctstate", v)
    }
}

/// How a rule jumps to its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Jump {
    /// No target (matches only).
    None,
    J,
    G,
}

/// A rule or (when `cmd` is set) a shell command embedded in the chain.
#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub matches: Vec<Match>,
    pub jump: Option<Jump>,
    pub target: String,
    pub targetopts: String,
    pub comment: String,
    pub origin: String,
    pub cmdlevel: u32,
    /// Shell command (the rule is then not an iptables rule).
    pub cmd: Option<String>,
    /// Set on the DHCP ACCEPT rules that `move_rules` must not duplicate at the head of a chain.
    pub dhcp: bool,
}

impl Rule {
    /// No matches and no target options.
    pub fn simple(&self) -> bool {
        self.matches.is_empty()
    }

    pub fn has_match(&self, name: &str) -> bool {
        self.matches.iter().any(|m| m.name == name)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.matches.iter().find(|m| m.name == name).map(|m| m.value.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct Chain {
    pub name: String,
    pub logname: String,
    pub table: Table,
    pub rules: Vec<Rule>,
    pub referenced: bool,
    pub complete: bool,
    pub builtin: bool,
    pub policy: String,
    pub optflags: u32,
    /// Referring chain name -> number of references.
    pub references: IndexMap<String, u32>,
    pub loglevel: String,
    /// Rule counter used by `LOG_RULE_NUMBERS`.
    pub log: u32,
    pub cmdlevel: u32,
    pub origin: String,
    pub restriction: u32,
    /// Position at which `insert_ijump` inserts the next raw/nat rule.
    pub insert: usize,
    pub synparams: String,
    pub policychain: String,
    pub is_policy: bool,
    pub provisional: bool,
    pub wild: bool,
    pub pactions: Vec<String>,
    /// Name of the action when this chain is an action chain.
    pub action: Option<String>,
    pub sourcezone: String,
    pub destzone: String,
    pub sections: IndexMap<String, bool>,
    pub blacklistsection: bool,
    /// Created by new_manual_chain.
    pub manual: bool,
    /// Mangle chains an action chain may be used from (Perl: `allowedchains`).
    pub allowedchains: u32,
    pub chainnumber: u32,
    /// Number of interface-filter rules at the head of the chain.
    pub filtered: usize,
    /// Perl's `{new}`: where add_tunnel_rule inserts its next rule.
    pub newpos: usize,
    /// Accounting chain (Perl `{accounting}`) and its IPSEC direction (`{ipsec}`).
    pub accounting: bool,
    /// Audited policy (`:audit`).
    pub audit: bool,
    /// SYN-flood chain base name and its log name (Perl `{synchain}`, `{synlog}`).
    pub synchain: String,
    pub synlog: String,
    pub acct_ipsec: String,
    /// Logging chains created for this chain, by parameter key.
    pub logchains: IndexMap<String, ChainId>,
    /// The "unreachable rules" warning was given for this chain.
    pub unreachable_warned: bool,
}

impl Chain {
    fn new(table: Table, name: &str, origin: String) -> Chain {
        Chain {
            name: name.to_string(),
            logname: name.to_string(),
            table,
            rules: Vec::new(),
            referenced: false,
            complete: false,
            builtin: false,
            policy: String::new(),
            optflags: 0,
            references: IndexMap::new(),
            loglevel: String::new(),
            log: 1,
            cmdlevel: 0,
            origin,
            restriction: NO_RESTRICT,
            insert: 0,
            synparams: String::new(),
            policychain: String::new(),
            is_policy: false,
            provisional: false,
            wild: false,
            pactions: Vec::new(),
            action: None,
            sourcezone: String::new(),
            destzone: String::new(),
            sections: IndexMap::new(),
            blacklistsection: false,
            manual: false,
            chainnumber: 0,
            allowedchains: 0,
            filtered: 0,
            newpos: 0,
            accounting: false,
            audit: false,
            synchain: String::new(),
            synlog: String::new(),
            acct_ipsec: String::new(),
            logchains: IndexMap::new(),
            unreachable_warned: false,
        }
    }
}

/// Target of a jump: an existing chain or a builtin target (possibly with options).
#[derive(Debug, Clone, Copy)]
pub enum To<'a> {
    Chain(ChainId),
    Name(&'a str),
}

impl From<ChainId> for To<'_> {
    fn from(c: ChainId) -> Self {
        To::Chain(c)
    }
}

impl<'a> From<&'a str> for To<'a> {
    fn from(s: &'a str) -> Self {
        To::Name(s)
    }
}

impl<'a> From<&'a String> for To<'a> {
    fn from(s: &'a String) -> Self {
        To::Name(s.as_str())
    }
}

/// Targets that terminate a chain when used unconditionally.
fn initial_terminating() -> IndexSet<String> {
    ["ACCEPT", "DROP", "RETURN", "QUEUE", "CLASSIFY", "DNAT", "MASQUERADE", "NETMAP", "NOTRACK", "RAWDNAT", "REDIRECT", "RAWSNAT", "REJECT", "SAME", "SNAT", "TPROXY"]
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Names that are builtin targets (valid as jump targets in every table that has them).
const BUILTIN_TARGETS: &[&str] = &[
    "ACCEPT", "ACCOUNT", "AUDIT", "CHAOS", "CHECKSUM", "CLASSIFY", "CLUSTERIP", "CONNMARK", "CONNSECMARK", "COUNT", "CT", "DELUDE", "DHCPMAC", "DNAT", "DNETMAP", "DROP", "DSCP", "ECHO",
    "ECN", "HL", "IDLETIMER", "IPMARK", "LOG", "LOGMARK", "MARK", "MASQUERADE", "MIRROR", "NETMAP", "NFLOG", "NFQUEUE", "NOTRACK", "QUEUE", "RATEEST", "RAWDNAT", "RAWSNAT", "REDIRECT",
    "REJECT", "RETURN", "SAME", "SECMARK", "SET", "SNAT", "STEAL", "SYSRQ", "TARPIT", "TCPMSS", "TCPOPTSTRIP", "TEE", "TOS", "TPROXY", "TRACE", "TTL", "ULOG",
];

pub fn is_builtin_target(t: &str) -> bool {
    BUILTIN_TARGETS.contains(&t)
}


/// Option types (Perl: Chains.pm `%opttype`).
pub const OPT_UNIQUE: u32 = 2;
pub const OPT_EXCLUSIVE: u32 = 4;
pub const OPT_MATCH: u32 = 8;
pub const OPT_NFACCT: u32 = 64;
pub const OPT_EXPENSIVE: u32 = 128;
pub const OPT_RECENT: u32 = 256;

/// Perl: Chains.pm::get_opttype
pub fn opttype(name: &str) -> u32 {
    match name {
        "i" | "s" | "o" | "d" | "p" | "dport" | "sport" | "icmp-type" | "icmpv6-type" => OPT_UNIQUE,
        "state" | "conntrack --ctstate" => OPT_EXCLUSIVE,
        "nfacct" => OPT_NFACCT,
        "recent" => OPT_RECENT,
        "set" | "geoip" => OPT_EXPENSIVE,
        _ => OPT_MATCH,
    }
}

/// Add one option to a rule's match list, merging repeated options the way Perl does.
// Perl: Chains.pm::set_rule_option
pub fn add_match(v: &mut Vec<Match>, m: Match, kludgefree: bool) -> Result<()> {
    let Match { mut name, mut value } = m;
    let mut t = opttype(&name);
    if name == "conntrack" {
        // COMPLEX: each conntrack sub-option is a separate option
        let toks: Vec<&str> = value.split_whitespace().collect();
        if toks.len() == 3 && toks[0] == "!" {
            name = format!("conntrack ! {}", toks[1]);
            value = toks[2].to_string();
            t = OPT_EXCLUSIVE;
        } else if toks.len() == 2 {
            name = format!("conntrack {}", toks[0]);
            value = toks[1].to_string();
            t = OPT_EXCLUSIVE;
        }
    } else if name.starts_with("conntrack ") {
        t = OPT_EXCLUSIVE;
    }
    if let Some(pos) = v.iter().position(|x| x.name == name) {
        if t & (OPT_MATCH | OPT_NFACCT | OPT_RECENT | OPT_EXPENSIVE) != 0 {
            if kludgefree {
                if v.iter().filter(|x| x.name == name).count() == 1 && v[pos].value == value {
                    return Ok(());
                }
            } else {
                if v[pos].value != value {
                    v[pos].value = format!("{} {}", v[pos].value, value);
                }
                return Ok(());
            }
        } else if t == OPT_EXCLUSIVE {
            v[pos].value = format!("{},{}", v[pos].value, value);
            return Ok(());
        } else if t == OPT_UNIQUE {
            if name == "p" && v[pos].value.split_whitespace().next() == Some(value.as_str()) {
                return Ok(());
            }
            return Err(Error::config(ErrorKind::InvalidValue, format!("Multiple {} settings in one rule is prohibited", name), None));
        }
    }
    v.push(Match { name, value });
    Ok(())
}

/// A rule parsed from iptables syntax.
#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub matches: Vec<Match>,
    /// (`j`/`g`, target, target options)
    pub jump: Option<(Jump, String, String)>,
}

fn option_alias(o: &str) -> Option<&'static str> {
    Some(match o {
        "protocol" => "p",
        "source" => "s",
        "destination" => "d",
        "jump" => "j",
        "goto" => "g",
        "in-interface" => "i",
        "out-interface" => "o",
        "dport" => "dport",
        "sport" => "sport",
        "icmp-type" => "icmp-type",
        "icmpv6-type" => "icmpv6-type",
        _ => return None,
    })
}

/// Parse iptables rule text (matches and optionally `-j target opts`).
// Perl: Chains.pm::transform_rule
pub fn transform(input: &str, kludgefree: bool) -> Result<Parsed> {
    let bad = |m: String| Error::config(ErrorKind::Syntax, m, None);
    let toks: Vec<&str> = input.split_whitespace().collect();
    let mut i = 0;
    let mut out = Parsed::default();
    let is_short = |t: &str| t.len() == 2 && t.starts_with('-') && "psdjgiomt".contains(&t[1..]);
    let is_alias = |t: &str| t.strip_prefix("--").and_then(option_alias).is_some();
    while i < toks.len() {
        let mut invert = false;
        if toks[i] == "!" && i + 1 < toks.len() && (is_short(toks[i + 1]) || toks[i + 1].starts_with("--")) {
            invert = true;
            i += 1;
        }
        let tok = toks[i];
        let mut option: String = if is_short(tok) {
            tok[1..].to_string()
        } else if let Some(o) = tok.strip_prefix("--") {
            match option_alias(o) {
                Some(a) => a.to_string(),
                None => return Err(bad(format!("Unrecognized iptables option ({})", o))),
            }
        } else {
            return Err(bad(format!("Unrecognized iptables option string ({})", toks[i..].join(" "))));
        };
        i += 1;
        let mut jump = None;
        if option == "j" || option == "g" {
            let target = toks.get(i).copied().unwrap_or("").to_string();
            i += 1;
            jump = Some((if option == "g" { Jump::G } else { Jump::J }, target));
            option = "targetopts".into();
        } else if option == "m" {
            option = toks.get(i).copied().unwrap_or("").to_string();
            i += 1;
        }
        let mut params: Vec<&str> = if invert { vec!["!"] } else { Vec::new() };
        loop {
            while i < toks.len() && toks[i] != "!" && !is_short(toks[i]) {
                if is_alias(toks[i]) {
                    break;
                }
                params.push(toks[i]);
                i += 1;
            }
            if i + 1 < toks.len() && toks[i] == "!" && !toks[i + 1].starts_with('-') {
                params.push("!");
                i += 1;
                continue;
            }
            if i + 1 < toks.len() && toks[i] == "!" && toks[i + 1].starts_with("--") && !is_alias(toks[i + 1]) {
                params.push("!");
                i += 1;
                continue;
            }
            break;
        }
        let value = params.join(" ");
        if let Some((j, target)) = jump {
            out.jump = Some((j, target, value));
        } else {
            add_match(&mut out.matches, Match::new(option, value), kludgefree)?;
        }
    }
    Ok(out)
}

/// The chain table.
#[derive(Debug)]
pub struct Chains {
    pub family: Family,
    pub arena: Vec<Chain>,
    tables: [IndexMap<String, ChainId>; 4],
    pub terminating: IndexSet<String>,
    /// User-defined builtin targets (actions with the `builtin` option).
    pub user_builtins: IndexSet<String>,
    /// GOTO_TARGET capability.
    pub goto_ok: bool,
    /// The nat chain that takes the POSTROUTING jumps (`SHOREWALL` with DOCKER=Yes;
    /// Perl: `$globals{POSTROUTING}`).
    pub postrouting: String,
    /// KLUDGEFREE capability (repeated matches in one rule); governs optimizer merging.
    pub kludgefree: bool,
    /// Current `?COMMENT` text, attached to new rules.
    pub comment: String,
    /// `TRACK_RULES=Yes|File` origin comments are not supported; origins are kept for diagnostics.
    pub origin: String,
    /// Sequence numbers for generated chain names (`~excl%d`, ...).
    pub chainseq: IndexMap<String, u32>,
    /// Chains renamed through the `ZONE2ZONE` check.
    pub renamed: IndexMap<String, String>,
    /// ZONE2ZONE separator.
    pub zone2zone: String,
    /// LOG_ZONE: `both`, `src` or `dst`.
    pub log_zone: String,
    pub log: logging::LogCfg,
    /// Overrides for log prefixes inside actions (`get_action_chain_name`, `get_action_disposition`).
    pub action_chain: String,
    pub action_disposition: String,
    /// Warnings raised by chain operations, drained by the caller.
    pub warnings: Vec<String>,
}

impl Chains {
    pub fn new(family: Family, goto_ok: bool) -> Chains {
        Chains {
            family,
            arena: Vec::new(),
            tables: Default::default(),
            terminating: initial_terminating(),
            user_builtins: IndexSet::new(),
            goto_ok,
            postrouting: "POSTROUTING".into(),
            kludgefree: false,
            comment: String::new(),
            origin: String::new(),
            chainseq: IndexMap::new(),
            renamed: IndexMap::new(),
            zone2zone: "-".into(),
            log_zone: "both".into(),
            log: logging::LogCfg::default(),
            action_chain: String::new(),
            action_disposition: String::new(),
            warnings: Vec::new(),
        }
    }

    pub fn get(&self, id: ChainId) -> &Chain {
        &self.arena[id]
    }

    pub fn get_mut(&mut self, id: ChainId) -> &mut Chain {
        &mut self.arena[id]
    }

    pub fn table(&self, t: Table) -> &IndexMap<String, ChainId> {
        &self.tables[t.index()]
    }

    /// Perl: Chains.pm::find_chain
    pub fn find(&self, t: Table, name: &str) -> Option<ChainId> {
        self.tables[t.index()].get(name).copied()
    }

    /// Like [`find`](Self::find) but panics-free: the chain must exist.
    pub fn id(&self, t: Table, name: &str) -> Result<ChainId> {
        self.find(t, name).ok_or_else(|| Error::config(ErrorKind::Undefined, format!("internal error: chain {}:{} does not exist", t.name(), name), None))
    }

    /// Perl: Chains.pm::new_chain
    pub fn new_chain(&mut self, t: Table, name: &str) -> Result<ChainId> {
        if self.find(t, name).is_some() || is_builtin_target(name) {
            return Err(Error::config(ErrorKind::Duplicate, format!("internal error: chain {} already exists", name), None));
        }
        let id = self.arena.len();
        self.arena.push(Chain::new(t, name, self.origin.clone()));
        self.tables[t.index()].insert(name.to_string(), id);
        Ok(id)
    }

    /// Perl: Chains.pm::ensure_chain
    pub fn ensure_chain(&mut self, t: Table, name: &str) -> Result<ChainId> {
        match self.find(t, name) {
            Some(id) => Ok(id),
            None => self.new_chain(t, name),
        }
    }

    /// Perl: Chains.pm::new_builtin_chain
    pub fn new_builtin_chain(&mut self, t: Table, name: &str, policy: &str) -> Result<ChainId> {
        let id = self.new_chain(t, name)?;
        let c = &mut self.arena[id];
        c.referenced = true;
        c.policy = policy.to_string();
        c.builtin = true;
        c.optflags = DONT_DELETE;
        Ok(id)
    }

    /// Perl: Chains.pm::new_standard_chain
    pub fn new_standard_chain(&mut self, name: &str) -> Result<ChainId> {
        let id = self.new_chain(Table::Filter, name)?;
        self.arena[id].referenced = true;
        Ok(id)
    }

    /// Perl: Chains.pm::new_nat_chain
    pub fn new_nat_chain(&mut self, name: &str) -> Result<ChainId> {
        let id = self.new_chain(Table::Nat, name)?;
        self.arena[id].referenced = true;
        Ok(id)
    }

    /// Perl: Chains.pm::ensure_mangle_chain
    pub fn ensure_mangle_chain(&mut self, name: &str) -> Result<ChainId> {
        let id = self.ensure_chain(Table::Mangle, name)?;
        self.arena[id].referenced = true;
        Ok(id)
    }

    /// Perl: Chains.pm::ensure_mangle_chain with a chain number and a restriction
    pub fn ensure_mangle_chain_n(&mut self, name: &str, number: u32, restriction: u32) -> Result<ChainId> {
        let id = self.ensure_mangle_chain(name)?;
        if number != 0 {
            self.arena[id].chainnumber = number;
        }
        if restriction != 0 {
            self.arena[id].restriction = restriction;
        }
        Ok(id)
    }

    /// The DOCKER part of Chains.pm::initialize_chain_table (after the builtin chains).
    pub fn init_docker_chains(&mut self, full: bool) -> Result<()> {
        let flags = DONT_OPTIMIZE | DONT_DELETE | DONT_MOVE;
        if full {
            let c = self.new_nat_chain("SHOREWALL")?;
            self.set_optflags(c, flags);
            self.postrouting = "SHOREWALL".into();
        }
        let out = self.id(Table::Nat, "OUTPUT")?;
        self.add_commands(out, &["[ -f ${VARDIR}/.nat_OUTPUT ] && cat ${VARDIR}/.nat_OUTPUT >&3"]);
        let post = self.id(Table::Nat, "POSTROUTING")?;
        self.add_commands(post, &["[ -f ${VARDIR}/.nat_POSTROUTING ] && cat ${VARDIR}/.nat_POSTROUTING >&3"]);
        for (t, name) in [(Table::Filter, "DOCKER"), (Table::Nat, "DOCKER"), (Table::Filter, "DOCKER-INGRESS"), (Table::Filter, "DOCKER-USER"), (Table::Filter, "DOCKER-ISOLATION"), (Table::Filter, "DOCKER-ISOLATION-STAGE-1"), (Table::Filter, "DOCKER-ISOLATION-STAGE-2")] {
            let c = if t == Table::Nat { self.new_nat_chain(name)? } else { self.new_standard_chain(name)? };
            self.set_optflags(c, flags);
            let tn = if t == Table::Nat { "nat" } else { "filter" };
            self.add_commands(c, &[&format!("[ -f ${{VARDIR}}/.{}_{} ] && cat ${{VARDIR}}/.{}_{} >&3", tn, name, tn, name)]);
        }
        Ok(())
    }

    /// Perl: Misc.pm::create_docker_rules (`established` is the ESTABLISHED,RELATED state match)
    pub fn create_docker_rules(&mut self, bridge: &str, bridge_known: bool, bridge_routeback: bool, established: Vec<Match>) -> Result<()> {
        let pre = self.id(Table::Nat, "PREROUTING")?;
        self.add_commands(pre, &["[ -n \"$g_docker\" ] && echo \"-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\" >&3"]);
        let fwd = self.id(Table::Filter, "FORWARD")?;
        self.add_commands(fwd, &["[ -n \"$g_dockeringress\" ]  && echo \"-A FORWARD -j DOCKER-INGRESS\" >&3"]);
        self.add_commands(fwd, &["[ -n \"$g_dockeruser\" ]     && echo \"-A FORWARD -j DOCKER-USER\" >&3"]);
        self.add_commands(fwd, &["[ -n \"$g_dockeriso\" ]      && echo \"-A FORWARD -j DOCKER-ISOLATION\" >&3"]);
        self.add_commands(fwd, &["[ -n \"$g_dockerisostage\" ] && echo \"-A FORWARD -j DOCKER-ISOLATION-STAGE-1\" >&3"]);
        if bridge_known {
            let docker = self.id(Table::Filter, "DOCKER")?;
            self.add_commands(fwd, &["if [ -n \"$g_docker\" ]; then"]);
            self.incr_cmd_level(fwd);
            self.add_ijump(fwd, Jump::J, docker, vec![Match::o(bridge)])?;
            let mut m = vec![Match::o(bridge)];
            m.extend(established);
            self.add_ijump(fwd, Jump::J, "ACCEPT", m)?;
            self.add_ijump(fwd, Jump::J, "ACCEPT", vec![Match::i(bridge), Match::o(&format!("! {}", bridge))])?;
            if bridge_routeback {
                self.add_ijump(fwd, Jump::J, "ACCEPT", vec![Match::i(bridge), Match::o(bridge)])?;
            }
            self.decr_cmd_level(fwd);
            self.add_commands(fwd, &["fi"]);
            let out = self.id(Table::Filter, "OUTPUT")?;
            self.add_commands(out, &["if [ -n \"$g_docker\" ]; then"]);
            self.incr_cmd_level(out);
            self.add_ijump(out, Jump::J, docker, vec![])?;
            self.decr_cmd_level(out);
            self.add_commands(out, &["fi"]);
        }
        self.add_commands(fwd, &["[ -f ${VARDIR}/.filter_FORWARD ] && cat $VARDIR/.filter_FORWARD >&3"]);
        Ok(())
    }

    /// Perl: Chains.pm::initialize_chain_table (builtin chains and the early `reject` chain)
    pub fn initialize_chain_table(&mut self, full: bool, nat_input: bool, mangle_forward: bool) -> Result<()> {
        self.new_builtin_chain(Table::Raw, "OUTPUT", "ACCEPT")?;
        let id = self.new_builtin_chain(Table::Raw, "PREROUTING", "ACCEPT")?;
        self.arena[id].insert = 0;
        let raw_out = self.id(Table::Raw, "OUTPUT")?;
        self.arena[raw_out].insert = 0;
        // Perl creates OUTPUT then PREROUTING but the emitter orders builtins itself.
        for c in ["INPUT", "OUTPUT", "FORWARD"] {
            self.new_builtin_chain(Table::Filter, c, "DROP")?;
        }
        for c in ["PREROUTING", "POSTROUTING", "OUTPUT"] {
            self.new_builtin_chain(Table::Nat, c, "ACCEPT")?;
        }
        if nat_input {
            self.new_builtin_chain(Table::Nat, "INPUT", "ACCEPT")?;
        }
        let mangle: &[&str] = if self.family == Family::Ipv4 {
            if mangle_forward { &["PREROUTING", "INPUT", "OUTPUT", "FORWARD", "POSTROUTING"] } else { &["PREROUTING", "INPUT", "OUTPUT"] }
        } else {
            &["PREROUTING", "INPUT", "OUTPUT", "FORWARD", "POSTROUTING"]
        };
        for c in mangle {
            self.new_builtin_chain(Table::Mangle, c, "ACCEPT")?;
        }
        if full {
            self.new_standard_chain("reject")?;
            for (c, n) in [("PREROUTING", 1), ("INPUT", 2), ("OUTPUT", 8), ("FORWARD", 4), ("POSTROUTING", 16)] {
                if let Some(id) = self.find(Table::Mangle, c) {
                    self.arena[id].chainnumber = n;
                }
            }
        }
        Ok(())
    }

    // ---- reference counting ---------------------------------------------

    // Perl: Chains.pm::add_reference
    pub fn add_reference(&mut self, from: ChainId, to: ChainId) {
        let name = self.arena[from].name.clone();
        let bl = self.arena[from].blacklistsection;
        let t = &mut self.arena[to];
        t.blacklistsection = t.blacklistsection || bl;
        *t.references.entry(name).or_insert(0) += 1;
    }

    // Perl: Chains.pm::delete_reference
    pub fn delete_reference(&mut self, from: ChainId, to: ChainId) {
        let name = self.arena[from].name.clone();
        let t = &mut self.arena[to];
        if let Some(n) = t.references.get_mut(&name) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                t.references.shift_remove(&name);
            }
        }
    }

    fn is_terminating(&self, t: Table, target: &str) -> bool {
        match self.find(t, target) {
            Some(id) => self.terminating_chain(id),
            None => self.terminating.contains(target),
        }
    }

    // Perl: Chains.pm::terminating
    pub fn terminating_chain(&self, id: ChainId) -> bool {
        let c = &self.arena[id];
        c.complete && c.optflags & RETURNS == 0
    }

    // ---- adding rules ------------------------------------------------------

    fn new_rule(&mut self, from: ChainId, jump: Jump, target: &str, matches0: Vec<Match>) -> Result<Rule> {
        let (t, targetopts) = match target.split_once(' ') {
            Some((t, o)) => (t.to_string(), o.trim_start().to_string()),
            None => (target.to_string(), String::new()),
        };
        let table = self.arena[from].table;
        let cmdlevel = self.arena[from].cmdlevel;
        let mut matches = Vec::with_capacity(matches0.len());
        for m in matches0 {
            add_match(&mut matches, m, self.kludgefree)?;
        }
        let mut r = Rule { matches, jump: None, target: String::new(), targetopts: String::new(), comment: self.comment.clone(), origin: self.arena[from].origin.clone(), cmdlevel, cmd: None, dhcp: false };
        if jump != Jump::None {
            r.jump = Some(jump);
            if t == "RETURN" {
                self.arena[from].optflags |= RETURNS_DONT_MOVE;
            }
            if r.matches.is_empty() && (jump == Jump::G || self.is_terminating(table, &t)) {
                self.arena[from].complete = true;
            }
            r.target = t;
            r.targetopts = targetopts;
        }
        self.arena[from].referenced = true;
        // Perl: Chains.pm::push_matches -- negated header matches make the chain unoptimizable
        if r.matches.iter().any(|m| matches!(m.name.as_str(), "p" | "i" | "o" | "s" | "d") && m.value.starts_with('!')) {
            self.arena[from].optflags |= DONT_OPTIMIZE;
        }
        Ok(r)
    }

    /// Add a jump (or goto) to the end of a chain. Returns the index of the new rule, or
    /// `None` when the chain is already complete (the rule is silently dropped).
    // Perl: Chains.pm::add_ijump_internal
    pub fn add_ijump<'a>(&mut self, from: ChainId, jump: Jump, to: impl Into<To<'a>>, matches: Vec<Match>) -> Result<Option<usize>> {
        if self.arena[from].complete {
            return Ok(None);
        }
        let mut jump = jump;
        let table = self.arena[from].table;
        let (name, toref): (String, Option<ChainId>) = match to.into() {
            To::Chain(id) => (self.arena[id].name.clone(), Some(id)),
            To::Name(n) => {
                let target = n.split(' ').next().unwrap_or("");
                let toref = self.find(table, target);
                if toref.is_none() && !target.is_empty() && !is_builtin_target(target) && !self.user_builtins.contains(target) {
                    return Err(Error::config(ErrorKind::Undefined, format!("Unknown rule target ({})", n), None));
                }
                (n.to_string(), toref)
            }
        };
        let simple = matches.is_empty();
        if let Some(t) = toref {
            self.arena[t].referenced = true;
            self.add_reference(from, t);
            if !self.goto_ok {
                jump = Jump::J;
            }
        } else {
            jump = if jump == Jump::None { Jump::None } else { Jump::J };
        }
        let r = self.new_rule(from, jump, &name, matches)?;
        if simple {
            let terminates = jump == Jump::G || match toref {
                Some(t) => self.terminating_chain(t),
                None => self.terminating.contains(&name),
            };
            if terminates {
                self.arena[from].complete = true;
            }
        }
        self.arena[from].rules.push(r);
        Ok(Some(self.arena[from].rules.len() - 1))
    }

    /// Insert a jump at a zero-relative index.
    // Perl: Chains.pm::insert_ijump
    pub fn insert_ijump<'a>(&mut self, from: ChainId, jump: Jump, to: impl Into<To<'a>>, index: usize, matches: Vec<Match>) -> Result<usize> {
        let table = self.arena[from].table;
        let mut jump = jump;
        let (name, toref) = match to.into() {
            To::Chain(id) => (self.arena[id].name.clone(), Some(id)),
            To::Name(n) => {
                let target = n.split(' ').next().unwrap_or("");
                if is_builtin_target(target) || n.contains(" --") {
                    (n.to_string(), None)
                } else {
                    (n.to_string(), Some(self.ensure_chain(table, n)?))
                }
            }
        };
        if let Some(t) = toref {
            self.arena[t].referenced = true;
            self.add_reference(from, t);
            if !self.goto_ok {
                jump = Jump::J;
            }
        } else if jump != Jump::None {
            jump = Jump::J;
        }
        let mut r = self.new_rule(from, jump, &name, matches)?;
        // insert_irule does not complete chains
        let _ = &mut r;
        let rules = &mut self.arena[from].rules;
        let idx = index.min(rules.len());
        rules.insert(idx, r);
        Ok(idx)
    }

    /// Append shell commands to a chain.
    // Perl: Chains.pm::add_commands
    pub fn add_commands(&mut self, chain: ChainId, cmds: &[&str]) {
        let c = &mut self.arena[chain];
        for cmd in cmds {
            c.rules.push(Rule { cmd: Some((*cmd).to_string()), cmdlevel: c.cmdlevel, ..Default::default() });
        }
        c.referenced = true;
        c.optflags |= DONT_OPTIMIZE | DONT_MOVE;
    }

    // Perl: Chains.pm::incr_cmd_level
    pub fn incr_cmd_level(&mut self, chain: ChainId) {
        let c = &mut self.arena[chain];
        c.cmdlevel += 1;
        c.optflags |= DONT_OPTIMIZE | DONT_MOVE;
    }

    // Perl: Chains.pm::decr_cmd_level
    pub fn decr_cmd_level(&mut self, chain: ChainId) {
        let c = &mut self.arena[chain];
        c.cmdlevel = c.cmdlevel.saturating_sub(1);
    }

    pub fn set_optflags(&mut self, chain: ChainId, flags: u32) {
        self.arena[chain].optflags |= flags;
    }

    // ---- deletion and moving -------------------------------------------------

    /// Clear a chain but leave it in the table.
    // Perl: Chains.pm::delete_chain
    pub fn delete_chain(&mut self, id: ChainId) {
        let c = &mut self.arena[id];
        c.referenced = false;
        c.rules.clear();
        c.references.clear();
    }

    /// Delete a chain after removing every rule that refers to it.
    // Perl: Chains.pm::delete_chain_and_references
    pub fn delete_chain_and_references(&mut self, id: ChainId) {
        let table = self.arena[id].table;
        let name = self.arena[id].name.clone();
        let referrers: Vec<String> = self.arena[id].references.keys().cloned().collect();
        for r in referrers {
            if let Some(rid) = self.find(table, &r) {
                self.arena[rid].rules.retain(|x| x.target != name || x.cmd.is_some());
            }
        }
        let targets: Vec<String> = self.arena[id].rules.iter().filter(|r| r.cmd.is_none() && !r.target.is_empty()).map(|r| r.target.clone()).collect();
        for t in targets {
            if let Some(tid) = self.find(table, &t) {
                self.decrement_reference_count(tid, &name);
            }
        }
        self.delete_chain(id);
    }

    // Perl: Chains.pm::decrement_reference_count
    pub fn decrement_reference_count(&mut self, to: ChainId, chain: &str) {
        if !self.arena[to].referenced {
            return;
        }
        let gone = {
            let t = &mut self.arena[to];
            if let Some(n) = t.references.get_mut(chain) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    t.references.shift_remove(chain);
                }
            }
            t.references.is_empty()
        };
        if gone {
            self.delete_chain_and_references(to);
        }
    }

    fn adjust_reference_counts(&mut self, to: Option<ChainId>, name1: &str, name2: &str) {
        if let Some(t) = to {
            let c = &mut self.arena[t];
            if let Some(n) = c.references.get_mut(name1) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    c.references.shift_remove(name1);
                }
            }
            *c.references.entry(name2.to_string()).or_insert(0) += 1;
        }
    }

    /// Move the rules of `chain1` to the head of `chain2` and delete `chain1`.
    // Perl: Chains.pm::move_rules
    pub fn move_rules(&mut self, chain1: ChainId, chain2: ChainId) -> usize {
        if !self.arena[chain1].referenced {
            return 0;
        }
        let name1 = self.arena[chain1].name.clone();
        let name2 = self.arena[chain2].name.clone();
        let table = self.arena[chain1].table;
        let mut moved: Vec<Rule> = std::mem::take(&mut self.arena[chain1].rules);
        let count = moved.len();
        for r in &moved {
            if r.cmd.is_none() && !r.target.is_empty() {
                let t = self.find(table, &r.target);
                self.adjust_reference_counts(t, &name1, &name2);
            }
        }
        // The filter rules stay at the head of the destination chain.
        let filtered1 = self.arena[chain1].filtered.min(moved.len());
        let filtered1_rules: Vec<Rule> = moved.drain(..filtered1).collect();
        self.arena[chain1].filtered = 0;
        let filtered2 = self.arena[chain2].filtered.min(self.arena[chain2].rules.len());
        let filtered2_rules: Vec<Rule> = self.arena[chain2].rules.drain(..filtered2).collect();
        let rules = &mut self.arena[chain2].rules;
        let mut v = moved;
        v.append(rules);
        *rules = v;
        self.arena[chain2].referenced = true;
        // In a firewall->x policy chain multiple DHCP ACCEPT rules can be moved to the head of the
        // chain; drop all but the last of a leading run.
        let rules = &mut self.arena[chain2].rules;
        while rules.len() > 1 && rules[0].dhcp && rules[1].dhcp {
            rules.remove(0);
        }
        // Perl: chain2's own filter rules, then chain1's, then the moved rules
        let mut all: Vec<Rule> = filtered2_rules;
        all.extend(filtered1_rules);
        all.append(rules);
        *rules = all;
        self.arena[chain2].filtered = filtered1 + filtered2;
        self.delete_chain(chain1);
        count
    }

    /// Next generated chain name `base%d` for exclusion/log chains.
    // Perl: Chains.pm::newexclusionchain / newlogchain
    pub fn next_seq(&mut self, key: &str) -> u32 {
        let n = self.chainseq.entry(key.to_string()).or_insert(0);
        *n += 1;
        *n
    }

    /// Chains that are in the table and referenced, sorted by name.
    pub fn referenced_sorted(&self, t: Table) -> Vec<ChainId> {
        let mut v: Vec<(&String, ChainId)> = self.tables[t.index()].iter().map(|(k, v)| (k, *v)).filter(|(_, id)| self.arena[*id].referenced).collect();
        v.sort_by(|a, b| a.0.cmp(b.0));
        v.into_iter().map(|(_, id)| id).collect()
    }

    /// Remove chains nobody refers to.
    // Perl: Chains.pm::optimize_level0
    pub fn optimize_level0(&mut self) {
        for t in [Table::Raw, Table::Mangle, Table::Nat, Table::Filter] {
            loop {
                let ids: Vec<ChainId> = self.tables[t.index()].values().copied().filter(|id| self.arena[*id].referenced).collect();
                let mut progress = false;
                for id in ids {
                    let c = &self.arena[id];
                    if c.optflags & DONT_DELETE == 0 && c.references.is_empty() && c.referenced {
                        self.delete_chain_and_references(id);
                        progress = true;
                    }
                }
                if !progress {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chains() -> Chains {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c
    }

    #[test]
    fn builtin_chains_and_reject() {
        let c = chains();
        assert_eq!(c.table(Table::Filter).keys().collect::<Vec<_>>(), vec!["INPUT", "OUTPUT", "FORWARD", "reject"]);
        assert!(c.get(c.find(Table::Mangle, "FORWARD").unwrap()).builtin);
        assert_eq!(c.get(c.find(Table::Filter, "INPUT").unwrap()).policy, "DROP");
        let mut c2 = Chains::new(Family::Ipv4, true);
        c2.initialize_chain_table(false, false, false).unwrap();
        assert!(c2.find(Table::Nat, "INPUT").is_none());
        assert!(c2.find(Table::Mangle, "FORWARD").is_none());
        assert!(c2.find(Table::Filter, "reject").is_none());
    }

    #[test]
    fn jumps_references_and_completion() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        let b = c.new_standard_chain("b").unwrap();
        c.add_ijump(a, Jump::J, b, vec![Match::p("tcp")]).unwrap();
        assert_eq!(c.get(b).references["a"], 1);
        assert!(!c.get(a).complete);
        c.add_ijump(a, Jump::J, "ACCEPT", vec![]).unwrap();
        assert!(c.get(a).complete);
        // rules added to a complete chain are dropped
        assert!(c.add_ijump(a, Jump::J, "DROP", vec![]).unwrap().is_none());
        assert_eq!(c.get(a).rules.len(), 2);
        assert!(c.add_ijump(b, Jump::J, "nosuchchain", vec![]).is_err());
        // goto makes a chain complete
        let d = c.new_standard_chain("d").unwrap();
        c.add_ijump(d, Jump::G, b, vec![]).unwrap();
        assert!(c.get(d).complete);
        assert_eq!(c.get(d).rules[0].jump, Some(Jump::G));
    }

    #[test]
    fn goto_falls_back_to_jump_without_capability() {
        let mut c = Chains::new(Family::Ipv4, false);
        c.initialize_chain_table(false, false, false).unwrap();
        let a = c.new_standard_chain("a").unwrap();
        let b = c.new_standard_chain("b").unwrap();
        c.add_ijump(a, Jump::G, b, vec![]).unwrap();
        assert_eq!(c.get(a).rules[0].jump, Some(Jump::J));
    }

    #[test]
    fn move_rules_adjusts_references_and_deletes_source() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        let b = c.new_standard_chain("b").unwrap();
        let t = c.new_standard_chain("t").unwrap();
        c.add_ijump(a, Jump::J, t, vec![Match::p("tcp")]).unwrap();
        c.add_ijump(b, Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
        assert_eq!(c.move_rules(a, b), 1);
        assert!(!c.get(a).referenced);
        assert_eq!(c.get(b).rules.len(), 2);
        assert_eq!(c.get(b).rules[0].target, "t");
        assert_eq!(c.get(t).references.keys().collect::<Vec<_>>(), vec!["b"]);
    }

    #[test]
    fn optimize_level0_deletes_unreferenced_chains_transitively() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        let b = c.new_standard_chain("b").unwrap();
        c.add_ijump(a, Jump::J, b, vec![Match::p("tcp")]).unwrap();
        c.add_ijump(b, Jump::J, "ACCEPT", vec![]).unwrap();
        c.optimize_level0();
        assert!(!c.get(a).referenced);
        assert!(!c.get(b).referenced);
        assert!(c.get(c.find(Table::Filter, "reject").unwrap()).referenced == false);
        assert!(c.get(c.find(Table::Filter, "INPUT").unwrap()).referenced);
    }

    #[test]
    fn commands_and_levels() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        c.add_commands(a, &["for x in $L; do"]);
        c.incr_cmd_level(a);
        c.add_ijump(a, Jump::J, "DROP", vec![Match::d("$x")]).unwrap();
        c.decr_cmd_level(a);
        c.add_commands(a, &["done"]);
        assert_eq!(c.get(a).rules[1].cmdlevel, 1);
        assert_eq!(c.get(a).rules[2].cmdlevel, 0);
        assert!(c.get(a).optflags & DONT_OPTIMIZE != 0);
    }
}
