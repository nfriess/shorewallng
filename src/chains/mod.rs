// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The chain table: an arena of chains holding typed rules (Perl: Chains.pm).
//!
//! Chains live in `Chains::arena` and are addressed by [`ChainId`]; each table has an
//! `IndexMap` from chain name to id. Rules are typed (`Rule`/`Match`) and rendered to
//! iptables-restore syntax only by the emitter.

pub mod census;
pub mod emit;
pub mod expand;
pub mod heredoc;
pub mod logging;
pub mod matches;
pub mod matchtypes;
pub mod modargs;
pub mod names;
pub mod optimize;
pub mod targetargs;
pub mod targettypes;

use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use indexmap::{IndexMap, IndexSet};

pub use targettypes::Target;
pub use matches::{add_match, merge_matches, transform, Header, Match, MatchSeq, OptType, Parsed};

/// A handle on a chain in the chain table. Only [`Chains`] makes one (when
/// it creates the chain), so every `ChainId` names a chain that exists:
/// chains are cleared but never removed from the arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainId(u32);

/// The chains, addressed by [`ChainId`].
#[derive(Debug, Default)]
struct Arena(Vec<Chain>);

impl Arena {
    /// Add a chain and return its handle.
    fn push(&mut self, c: Chain) -> ChainId {
        // invariant: a configuration cannot make 2^32 chains (each one is a
        // line of the generated ruleset)
        let id = ChainId(u32::try_from(self.0.len()).expect("chain table overflow"));
        self.0.push(c);
        id
    }
}

impl std::ops::Index<ChainId> for Arena {
    type Output = Chain;
    fn index(&self, id: ChainId) -> &Chain {
        &self.0[id.0 as usize]
    }
}

impl std::ops::IndexMut<ChainId> for Arena {
    fn index_mut(&mut self, id: ChainId) -> &mut Chain {
        &mut self.0[id.0 as usize]
    }
}

/// Netfilter tables, in the order Shorewall processes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Table {
    Raw,
    Nat,
    Mangle,
    Filter,
}

impl Table {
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

bitflags::bitflags! {
    /// Chain optimization flags (Perl: Chains.pm `optflags`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct OptFlags: u32 {
        const DONT_OPTIMIZE = 1;
        const DONT_DELETE = 2;
        const DONT_MOVE = 4;
        const RETURNS = 8;
        const RETURNS_DONT_MOVE = Self::RETURNS.bits() | Self::DONT_MOVE.bits();
    }
}

bitflags::bitflags! {
    /// `expand_rule()` restrictions: the builtin chains a rule may reach,
    /// and whether it may name an output interface (Perl: Chains.pm
    /// `*_RESTRICT`, `DESTIFACE_DISALLOW`). No restriction is `empty()`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Restriction: u32 {
        const PREROUTE = 1;
        const INPUT = 4;
        const OUTPUT = 8;
        const POSTROUTE = 16;
        const ALL = Self::INPUT.bits() | Self::OUTPUT.bits();
        const DESTIFACE_DISALLOW = 32;
    }
}

bitflags::bitflags! {
    /// The mangle chains (Perl: Chains.pm `PREROUTING` ... `ACTIONCHAIN`).
    /// A mangle chain's number is one of them; the chains a mangle command
    /// or an action may be used in (`allowedchains`) are a set of them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct MangleChains: u32 {
        const PREROUTING = 1;
        const INPUT = 2;
        const FORWARD = 4;
        const OUTPUT = 8;
        const POSTROUTING = 16;
        const STICKY = 32;
        const STICKO = 64;
        const REALPREROUTING = 128;
        const REALINPUT = 256;
        const REALOUTPUT = 512;
        const REALPOSTROUTING = 1024;
        const ALLCHAINS = 2047;
        const ACTIONCHAIN = 2048;
    }
}

/// Builtin chains in the order iptables-restore wants them.
pub const BUILTINS: [&str; 5] = ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"];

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
    pub target: Target,
    /// The log prefix of the target is text built from the configuration (a
    /// log tag and LOGFORMAT), which the script writes literally
    /// (`emit::log_prefix`, `heredoc::literal`); the log prefix of a target
    /// given as iptables text keeps its shell expansions. Not part of the
    /// target, so that a rule compares by its target alone.
    pub logprefix: bool,
    pub comment: String,
    /// Where the rule comes from: the position of the configuration line
    /// that added it ([`Chains::origin`]), else its chain's origin; the
    /// optimizer joins the origins of the rules it combines. Empty for a
    /// rule that no line of the configuration gave.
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

    /// The value of the first header option `h` (with its `! `).
    pub fn header(&self, h: Header) -> Option<String> {
        self.matches.iter().find(|m| m.header_opt() == Some(h)).map(|m| m.value_text())
    }

    /// The arguments of the first match of `module`, as text.
    pub fn module(&self, module: &str) -> Option<String> {
        self.matches.iter().find(|m| m.module_name() == Some(module)).map(|m| m.value_text())
    }

    /// The states of the first `-m conntrack --ctstate` match.
    pub fn ctstate(&self) -> Option<String> {
        self.matches.iter().find_map(|m| match m {
            Match::Conntrack { field: matchtypes::CtField::State, invert: false, value } => Some(value.clone()),
            _ => None,
        })
    }
}

/// A chain: what every chain has, and the data of its [`ChainKind`].
#[derive(Debug, Clone)]
pub struct Chain {
    pub name: String,
    /// The name used in log prefixes (Perl: `{logname}`).
    pub logname: String,
    pub table: Table,
    pub rules: Vec<Rule>,
    pub referenced: bool,
    pub complete: bool,
    pub optflags: OptFlags,
    /// Referring chain -> number of jumps from it to this chain, in the
    /// order the referring chains first jumped here (Perl: `{references}`,
    /// keyed by chain name there).
    pub references: IndexMap<ChainId, u32>,
    /// Rule counter used by `LOG_RULE_NUMBERS`.
    pub log: u32,
    pub cmdlevel: u32,
    /// The origin of the rules that no configuration line adds (a policy
    /// chain's policy line).
    pub origin: String,
    pub restriction: Restriction,
    /// Number of interface-filter rules at the head of the chain.
    pub filtered: usize,
    /// The chain is (or is reached from) a blacklist-section chain.
    pub blacklistsection: bool,
    /// Logging chains created for this chain, by parameter key.
    pub logchains: IndexMap<String, ChainId>,
    /// The "unreachable rules" warning was given for this chain.
    pub unreachable_warned: bool,
    /// What kind of chain this is, with the data only that kind has.
    pub kind: ChainKind,
}

/// The kind of a chain and the data that only chains of that kind carry.
/// Perl keeps all of it as optional keys of one hash; here a chain cannot
/// carry the data of a kind it is not. The accessors on [`Chain`] return
/// `None` for a chain of another kind.
#[derive(Debug, Clone)]
pub enum ChainKind {
    /// No data of its own: interface, exclusion, logging, SYN-flood,
    /// section and other chains created by name.
    Plain,
    /// A netfilter builtin chain (Perl: `new_builtin_chain`).
    Builtin(BuiltinChain),
    /// A zone-to-zone rules chain, possibly also a policy chain (Perl:
    /// `new_rules_chain`, `convert_to_policy_chain`).
    Rules(Box<RulesChain>),
    /// An action chain (Perl: `new_action_chain`).
    Action(ActionChain),
    /// An accounting chain (Perl: `ensure_accounting_chain`, `{accounting}`).
    Accounting(AccountingChain),
    /// A mangle chain with a number (`tcpre`, `tcout`, ...; Perl:
    /// `ensure_mangle_chain` with a number).
    Mangle(MangleChains),
    /// Created by `new_manual_chain` (Perl: `{manual}`).
    Manual,
}

/// Data of a builtin chain.
#[derive(Debug, Clone)]
pub struct BuiltinChain {
    /// The netfilter policy (`ACCEPT`, `DROP`).
    pub policy: String,
    /// Position at which the next raw-table rule is inserted (Perl:
    /// `{insert}`).
    pub insert: usize,
    /// The mangle chain this is, or empty (Perl: `{chainnumber}`).
    pub chainnumber: MangleChains,
}

/// Data of a zone-to-zone rules chain.
#[derive(Debug, Clone, Default)]
pub struct RulesChain {
    /// The zones of the rules that were added to the chain (Perl:
    /// `{sourcezone}`, `{destzone}`).
    pub sourcezone: String,
    pub destzone: String,
    /// The sections already finished in the chain.
    pub sections: IndexSet<String>,
    /// Perl's `{new}`: where add_tunnel_rule inserts its next rule.
    pub newpos: usize,
    /// The policy that applies to the zone pair (copied from the policy
    /// chain), or empty when none has been set.
    pub policy: String,
    /// The policy chain whose policy applies to this chain (Perl:
    /// `{policychain}`, a chain name there); `None` when no policy has
    /// been set. Always a filter-table chain.
    pub policychain: Option<ChainId>,
    /// Set when the chain is a policy chain (Perl: `{is_policy}`).
    pub policy_chain: Option<PolicyChain>,
}

/// Data of a policy chain (a rules chain with a policy of its own).
#[derive(Debug, Clone, Default)]
pub struct PolicyChain {
    /// Made for IMPLICIT_CONTINUE; a policy in the file replaces it.
    pub provisional: bool,
    /// The policy names `all` as SOURCE or DEST.
    pub wild: bool,
    /// Audited policy (`:audit`).
    pub audit: bool,
    pub loglevel: String,
    /// The default actions of the policy (Perl: `{pactions}`).
    pub pactions: Vec<String>,
    /// The policy's LIMIT and CONNLIMIT, when given.
    pub synflood: Option<Synflood>,
}

/// SYN-flood protection of a policy chain (Perl: `{synparams}`,
/// `{synchain}`, `{synlog}`). The `@` chain itself is a plain chain.
#[derive(Debug, Clone)]
pub struct Synflood {
    /// The rate and connection limit matches (not empty, not yet merged).
    pub params: Vec<Match>,
    /// Base name of the `@...` SYN-flood chain.
    pub chain: String,
    /// Log name of the SYN-flood chain.
    pub log: String,
}

/// Data of an action chain.
#[derive(Debug, Clone)]
pub struct ActionChain {
    /// The normalized action invocation.
    pub action: String,
    /// Mangle chains the action may be used from (Perl: `allowedchains`).
    pub allowedchains: MangleChains,
}

/// Data of an accounting chain.
#[derive(Debug, Clone)]
pub struct AccountingChain {
    /// IPSEC direction (`in`, `out`) or empty (Perl: `{ipsec}`).
    pub ipsec: String,
    /// The mangle chain number, or empty. Set only when ACCOUNTING_TABLE is
    /// mangle and the chain has the name of a numbered mangle chain
    /// (`tcpre`, ...): Perl's `ensure_mangle_chain` numbers whatever chain
    /// has the name.
    pub chainnumber: MangleChains,
}

impl Chain {
    fn new(table: Table, name: &str, origin: String, kind: ChainKind) -> Chain {
        Chain {
            name: name.to_string(),
            logname: name.to_string(),
            table,
            rules: Vec::new(),
            referenced: false,
            complete: false,
            optflags: OptFlags::empty(),
            references: IndexMap::new(),
            log: 1,
            cmdlevel: 0,
            origin,
            restriction: Restriction::empty(),
            filtered: 0,
            blacklistsection: false,
            logchains: IndexMap::new(),
            unreachable_warned: false,
            kind,
        }
    }

    pub fn is_builtin(&self) -> bool {
        matches!(self.kind, ChainKind::Builtin(_))
    }

    /// The policy of a builtin chain or of a rules chain (empty when none
    /// has been set); `None` for other chains.
    pub fn policy(&self) -> Option<&str> {
        match &self.kind {
            ChainKind::Builtin(b) => Some(&b.policy),
            ChainKind::Rules(r) => Some(&r.policy),
            _ => None,
        }
    }

    pub fn as_rules(&self) -> Option<&RulesChain> {
        match &self.kind {
            ChainKind::Rules(r) => Some(r),
            _ => None,
        }
    }

    /// The policy chain of a rules chain.
    pub fn policychain(&self) -> Option<ChainId> {
        self.as_rules().and_then(|r| r.policychain)
    }

    /// The policy data when this is a policy chain.
    pub fn as_policy(&self) -> Option<&PolicyChain> {
        self.as_rules().and_then(|r| r.policy_chain.as_ref())
    }

    /// The SYN-flood protection when this is a policy chain that has one.
    pub fn synflood(&self) -> Option<&Synflood> {
        self.as_policy().and_then(|p| p.synflood.as_ref())
    }

    pub fn as_action(&self) -> Option<&ActionChain> {
        match &self.kind {
            ChainKind::Action(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_accounting(&self) -> Option<&AccountingChain> {
        match &self.kind {
            ChainKind::Accounting(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_accounting_mut(&mut self) -> Option<&mut AccountingChain> {
        match &mut self.kind {
            ChainKind::Accounting(a) => Some(a),
            _ => None,
        }
    }

    /// The mangle chain number of a builtin or numbered mangle chain (or
    /// of an accounting chain with such a name).
    pub fn chainnumber(&self) -> Option<MangleChains> {
        match &self.kind {
            ChainKind::Builtin(b) => Some(b.chainnumber),
            ChainKind::Mangle(n) => Some(*n),
            ChainKind::Accounting(a) => Some(a.chainnumber),
            _ => None,
        }
    }

    /// The rules-chain data, making a plain chain a rules chain. Perl sets
    /// these keys on whatever chain has the zone pair's name; that is
    /// always a rules chain or a chain just created by name. `None` for a
    /// chain of another kind.
    pub fn rules_mut(&mut self) -> Option<&mut RulesChain> {
        if matches!(self.kind, ChainKind::Plain) {
            self.kind = ChainKind::Rules(Box::default());
        }
        match &mut self.kind {
            ChainKind::Rules(r) => Some(r),
            _ => None,
        }
    }

    /// Set the policy and policy chain of a non-builtin chain (optimizer
    /// level 8, which makes a combining chain take the policy of the
    /// chains it absorbs). A chain of another kind becomes a rules chain:
    /// `rules_chain()` of the absorbed zone pair now finds it, and the data
    /// of its own kind is used only while the rules are processed, before
    /// the optimizer runs.
    fn take_policy(&mut self, policychain: Option<ChainId>, policy: String) {
        match &mut self.kind {
            ChainKind::Rules(r) => {
                r.policychain = policychain;
                r.policy = policy;
            }
            // invariant: level 8 takes only non-builtin chains
            ChainKind::Builtin(_) => unreachable!("policy moved to builtin chain {}", self.name),
            _ => self.kind = ChainKind::Rules(Box::new(RulesChain { policy, policychain, ..RulesChain::default() })),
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

/// Is `name` one of Docker's own chains (`DOCKER`, `DOCKER-USER`, ...),
/// which DOCKER=Yes keeps?
pub fn is_docker_chain(name: &str) -> bool {
    name == "DOCKER" || name.starts_with("DOCKER-")
}

/// Is `cmd` one of the commands of DOCKER=Yes that write Docker's own
/// rules into the iptables-restore input: the replay of a saved Docker chain
/// (`${VARDIR}/.nat_DOCKER`, `.filter_FORWARD`, ...) or a jump to one of
/// Docker's chains?
pub fn is_docker_command(cmd: &str) -> bool {
    cmd.ends_with(">&3") && (cmd.contains("${VARDIR}/.nat_") || cmd.contains("${VARDIR}/.filter_") || cmd.contains(" -j DOCKER"))
}

/// Is `t` a target of iptables or nftables text from the configuration
/// (`NFT(...)`, see [`crate::config::columns::NFT_TEXT`])?
pub fn is_builtin_target(t: &str) -> bool {
    BUILTIN_TARGETS.contains(&t) || t == crate::config::columns::NFT_TEXT
}



/// The chain table.
#[derive(Debug)]
pub struct Chains {
    pub family: Family,
    arena: Arena,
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
    /// The position of the configuration line being processed (as errors
    /// give it), which the rules it adds record as their origin; empty when
    /// no line is (the rule builder sets it as it reads). `TRACK_RULES`
    /// comments are not supported: the origins are kept for diagnostics.
    pub origin: String,
    /// Sequence numbers for generated chain names (`~excl%d`, ...).
    pub chainseq: IndexMap<String, u32>,
    /// The record of optimizer level 8, for each table: the old name of
    /// every chain it combined or renamed, mapped to the name of the chain
    /// that now holds its rules. `rules_chain` follows the filter table's.
    renamed: [IndexMap<String, String>; 4],
    /// ZONE2ZONE separator.
    pub zone2zone: String,
    /// LOG_ZONE: `both`, `src` or `dst`.
    pub log_zone: String,
    pub log: logging::LogCfg,
    /// Overrides for log prefixes inside actions (`get_action_chain_name`, `get_action_disposition`).
    pub action_chain: String,
    pub action_disposition: String,
}

impl Chains {
    pub fn new(family: Family, goto_ok: bool) -> Chains {
        Chains {
            family,
            arena: Arena::default(),
            tables: Default::default(),
            terminating: initial_terminating(),
            user_builtins: IndexSet::new(),
            goto_ok,
            postrouting: "POSTROUTING".into(),
            kludgefree: false,
            comment: String::new(),
            origin: String::new(),
            chainseq: IndexMap::new(),
            renamed: Default::default(),
            zone2zone: "-".into(),
            log_zone: "both".into(),
            log: logging::LogCfg::default(),
            action_chain: String::new(),
            action_disposition: String::new(),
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
        self.new_chain_of_kind(t, name, ChainKind::Plain)
    }

    /// A new chain of the given kind.
    pub fn new_chain_of_kind(&mut self, t: Table, name: &str, kind: ChainKind) -> Result<ChainId> {
        if self.find(t, name).is_some() || is_builtin_target(name) {
            return Err(Error::config(ErrorKind::Duplicate, format!("internal error: chain {} already exists", name), None));
        }
        let id = self.arena.push(Chain::new(t, name, String::new(), kind));
        self.tables[t.index()].insert(name.to_string(), id);
        Ok(id)
    }

    /// The rules-chain data of a chain (a plain chain becomes a rules
    /// chain; see [`Chain::rules_mut`]). An internal error for a chain of
    /// another kind.
    pub fn rules_mut(&mut self, id: ChainId) -> Result<&mut RulesChain> {
        let c = &mut self.arena[id];
        let name = c.name.clone();
        c.rules_mut().ok_or_else(|| Error::config(ErrorKind::Syntax, format!("internal error: chain {} is not a rules chain", name), None))
    }

    /// The next raw-table insert position of a builtin chain, advanced by
    /// one (Perl: `$chainref->{insert}++`).
    pub fn next_insert(&mut self, id: ChainId) -> usize {
        match &mut self.arena[id].kind {
            ChainKind::Builtin(b) => {
                b.insert += 1;
                b.insert - 1
            }
            // invariant: callers pass the raw PREROUTING and OUTPUT chains
            _ => unreachable!("insert position of non-builtin chain {}", self.arena[id].name),
        }
    }

    /// Set the netfilter policy of a builtin chain.
    pub fn set_builtin_policy(&mut self, id: ChainId, policy: &str) {
        match &mut self.arena[id].kind {
            ChainKind::Builtin(b) => b.policy = policy.to_string(),
            // invariant: callers pass a builtin chain
            _ => unreachable!("policy of non-builtin chain {}", self.arena[id].name),
        }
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
        let id = self.new_chain_of_kind(t, name, ChainKind::Builtin(BuiltinChain { policy: policy.to_string(), insert: 0, chainnumber: MangleChains::empty() }))?;
        let c = &mut self.arena[id];
        c.referenced = true;
        c.optflags = OptFlags::DONT_DELETE;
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
    pub fn ensure_mangle_chain_n(&mut self, name: &str, number: MangleChains, restriction: Restriction) -> Result<ChainId> {
        let id = self.ensure_mangle_chain(name)?;
        if !number.is_empty() {
            self.set_chainnumber(id, number)?;
        }
        if !restriction.is_empty() {
            self.arena[id].restriction = restriction;
        }
        Ok(id)
    }

    /// Set the mangle chain number; a plain chain becomes a numbered mangle
    /// chain. An internal error for a chain that cannot have a number (an
    /// action, rules or manual chain: none of them is in the mangle table
    /// when the numbered chains are made).
    fn set_chainnumber(&mut self, id: ChainId, number: MangleChains) -> Result<()> {
        let c = &mut self.arena[id];
        match &mut c.kind {
            ChainKind::Plain | ChainKind::Mangle(_) => c.kind = ChainKind::Mangle(number),
            ChainKind::Builtin(b) => b.chainnumber = number,
            ChainKind::Accounting(a) => a.chainnumber = number,
            _ => return Err(Error::config(ErrorKind::Syntax, format!("internal error: chain {} is not a mangle chain", c.name), None)),
        }
        Ok(())
    }

    /// The DOCKER part of Chains.pm::initialize_chain_table (after the builtin chains).
    /// Its commands are the ones [`is_docker_command`] knows.
    pub fn init_docker_chains(&mut self, full: bool) -> Result<()> {
        let flags = OptFlags::DONT_OPTIMIZE | OptFlags::DONT_DELETE | OptFlags::DONT_MOVE;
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

    /// Perl: Misc.pm::create_docker_rules (`established` is the ESTABLISHED,RELATED state match).
    /// Its commands that write rules are the ones [`is_docker_command`] knows.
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
            self.add_ijump(fwd, Jump::J, "ACCEPT", vec![Match::i(bridge), Match::o(format!("! {}", bridge))])?;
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
        // Perl also sets the raw chains' insert positions to 0, which new
        // builtin chains have.
        self.new_builtin_chain(Table::Raw, "OUTPUT", "ACCEPT")?;
        self.new_builtin_chain(Table::Raw, "PREROUTING", "ACCEPT")?;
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
            for (c, n) in [("PREROUTING", MangleChains::PREROUTING), ("INPUT", MangleChains::INPUT), ("OUTPUT", MangleChains::OUTPUT), ("FORWARD", MangleChains::FORWARD), ("POSTROUTING", MangleChains::POSTROUTING)] {
                if let Some(id) = self.find(Table::Mangle, c) {
                    self.set_chainnumber(id, n)?;
                }
            }
        }
        Ok(())
    }

    // ---- reference counting ---------------------------------------------

    // Perl: Chains.pm::add_reference
    pub fn add_reference(&mut self, from: ChainId, to: ChainId) {
        // invariant: a jump never leaves its table (iptables cannot express one)
        debug_assert_eq!(self.arena[from].table, self.arena[to].table, "jump between tables");
        let bl = self.arena[from].blacklistsection;
        let t = &mut self.arena[to];
        t.blacklistsection = t.blacklistsection || bl;
        *t.references.entry(from).or_insert(0) += 1;
    }

    // Perl: Chains.pm::delete_reference
    pub fn delete_reference(&mut self, from: ChainId, to: ChainId) {
        let t = &mut self.arena[to];
        if let Some(n) = t.references.get_mut(&from) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                t.references.shift_remove(&from);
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
        c.complete && !c.optflags.contains(OptFlags::RETURNS)
    }

    // ---- adding rules ------------------------------------------------------

    fn new_rule(&mut self, from: ChainId, jump: Jump, target: &str, matches0: Vec<Match>) -> Result<Rule> {
        let (t, targetopts) = match target.split_once(' ') {
            Some((t, o)) => (t, o.trim_start()),
            None => (target, ""),
        };
        let table = self.arena[from].table;
        let cmdlevel = self.arena[from].cmdlevel;
        let mut matches = Vec::with_capacity(matches0.len());
        for m in matches0 {
            add_match(&mut matches, m, self.kludgefree)?;
        }
        let origin = if self.origin.is_empty() { self.arena[from].origin.clone() } else { self.origin.clone() };
        let mut r = Rule { matches, jump: None, target: Target::None, logprefix: false, comment: self.comment.clone(), origin, cmdlevel, cmd: None, dhcp: false };
        if jump != Jump::None {
            r.jump = Some(jump);
            if t == "RETURN" {
                self.arena[from].optflags |= OptFlags::RETURNS_DONT_MOVE;
            }
            if r.matches.is_empty() && (jump == Jump::G || self.is_terminating(table, t)) {
                self.arena[from].complete = true;
            }
            r.target = Target::read(t, targetopts);
        }
        self.arena[from].referenced = true;
        // Perl: Chains.pm::push_matches -- negated header matches make the chain unoptimizable
        if r.matches.iter().any(|m| matches!(m, Match::Header { opt: Header::Proto | Header::In | Header::Out | Header::Source | Header::Dest, .. }) && m.value_text().starts_with('!')) {
            self.arena[from].optflags |= OptFlags::DONT_OPTIMIZE;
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
        c.optflags |= OptFlags::DONT_OPTIMIZE | OptFlags::DONT_MOVE;
    }

    // Perl: Chains.pm::incr_cmd_level
    pub fn incr_cmd_level(&mut self, chain: ChainId) {
        let c = &mut self.arena[chain];
        c.cmdlevel += 1;
        c.optflags |= OptFlags::DONT_OPTIMIZE | OptFlags::DONT_MOVE;
    }

    // Perl: Chains.pm::decr_cmd_level
    pub fn decr_cmd_level(&mut self, chain: ChainId) {
        let c = &mut self.arena[chain];
        c.cmdlevel = c.cmdlevel.saturating_sub(1);
    }

    pub fn set_optflags(&mut self, chain: ChainId, flags: OptFlags) {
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
        let referrers: Vec<ChainId> = self.arena[id].references.keys().copied().collect();
        for rid in referrers {
            self.arena[rid].rules.retain(|x| x.target.name() != name || x.cmd.is_some());
        }
        let targets: Vec<String> = self.arena[id].rules.iter().filter(|r| r.cmd.is_none() && !r.target.is_empty()).map(|r| r.target.name().to_string()).collect();
        for t in targets {
            if let Some(tid) = self.find(table, &t) {
                self.decrement_reference_count(tid, id);
            }
        }
        self.delete_chain(id);
    }

    // Perl: Chains.pm::decrement_reference_count
    pub fn decrement_reference_count(&mut self, to: ChainId, from: ChainId) {
        if !self.arena[to].referenced {
            return;
        }
        let gone = {
            let t = &mut self.arena[to];
            if let Some(n) = t.references.get_mut(&from) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    t.references.shift_remove(&from);
                }
            }
            t.references.is_empty()
        };
        if gone {
            self.delete_chain_and_references(to);
        }
    }

    /// Move one reference to `to` from `chain1` to `chain2`.
    fn adjust_reference_counts(&mut self, to: Option<ChainId>, chain1: ChainId, chain2: ChainId) {
        if let Some(t) = to {
            self.drop_reference(to, chain1);
            *self.arena[t].references.entry(chain2).or_insert(0) += 1;
        }
    }

    /// One jump from `from` to `to` is gone: lower `to`'s count for `from`.
    pub(crate) fn drop_reference(&mut self, to: Option<ChainId>, from: ChainId) {
        if let Some(t) = to {
            let c = &mut self.arena[t];
            if let Some(n) = c.references.get_mut(&from) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    c.references.shift_remove(&from);
                }
            }
        }
    }

    /// Move the rules of `chain1` to the head of `chain2` and delete
    /// `chain1`; returns the number of rules `chain1` had.
    ///
    /// When `chain2` already starts (after its filter rules) with the same
    /// rules in the same order, they are not moved again: a packet would only
    /// pass them twice in a row. This happens when several interfaces of a
    /// zone have the same option rules (tcpflags, ...) and their zone pairs
    /// share one chain; Shorewall 5.2.9 repeated them once per interface.
    // Perl: Chains.pm::move_rules
    pub fn move_rules(&mut self, chain1: ChainId, chain2: ChainId) -> usize {
        if !self.arena[chain1].referenced {
            return 0;
        }
        let table = self.arena[chain1].table;
        let mut moved: Vec<Rule> = std::mem::take(&mut self.arena[chain1].rules);
        let count = moved.len();
        let repeated = {
            let filtered2 = self.arena[chain2].filtered.min(self.arena[chain2].rules.len());
            let head = &self.arena[chain2].rules[filtered2..];
            self.arena[chain1].filtered == 0
                && !moved.is_empty()
                && moved.len() <= head.len()
                && moved.iter().zip(head).all(|(a, b)| a.cmd.is_none() && b.cmd.is_none() && optimize::rule_digest(a, true) == optimize::rule_digest(b, true))
        };
        for r in &moved {
            if r.cmd.is_none() && !r.target.is_empty() {
                let t = self.find(table, r.target.name());
                if repeated {
                    // the rule goes away with chain1: its jump no longer counts
                    self.drop_reference(t, chain1);
                } else {
                    self.adjust_reference_counts(t, chain1, chain2);
                }
            }
        }
        if repeated {
            moved.clear();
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

    /// Test only: the name that optimizer level 8 recorded for the chain of
    /// table `t` that was called `name` (the chain that now holds its
    /// rules), if level 8 combined or renamed it. Reads that table's record
    /// in `renamed`; written for the tests of level 8.
    #[cfg(test)]
    pub(crate) fn renamed_in(&self, t: Table, name: &str) -> Option<&str> {
        self.renamed[t.index()].get(name).map(String::as_str)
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
                    if !c.optflags.contains(OptFlags::DONT_DELETE) && c.references.is_empty() && c.referenced {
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

    /// Every command of DOCKER=Yes that writes rules is one that
    /// `is_docker_command` knows, and no other command is.
    #[test]
    fn docker_commands() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.init_docker_chains(true).unwrap();
        c.create_docker_rules("docker0", true, true, vec![Match::state("ESTABLISHED,RELATED")]).unwrap();
        let mut writers = 0;
        for t in [Table::Filter, Table::Nat] {
            for id in c.table(t).values() {
                for r in &c.get(*id).rules {
                    if let Some(cmd) = &r.cmd {
                        assert_eq!(is_docker_command(cmd), cmd.contains(">&3"), "{}", cmd);
                        writers += usize::from(cmd.contains(">&3"));
                    } else if let Target::Chain(n) = &r.target {
                        assert!(is_docker_chain(n) || !n.starts_with("DOCKER"), "{}", n);
                    }
                }
            }
        }
        assert_eq!(writers, 15);
        assert!(!is_docker_command(crate::rules::common::DYNAMIC_RULES));
        assert!(is_docker_chain("DOCKER-ISOLATION-STAGE-2") && is_docker_chain("DOCKER") && !is_docker_chain("DOCKERS") && !is_docker_chain("SHOREWALL"));
    }

    #[test]
    fn builtin_chains_and_reject() {
        let c = chains();
        assert_eq!(c.table(Table::Filter).keys().collect::<Vec<_>>(), vec!["INPUT", "OUTPUT", "FORWARD", "reject"]);
        assert!(c.get(c.find(Table::Mangle, "FORWARD").unwrap()).is_builtin());
        assert_eq!(c.get(c.find(Table::Filter, "INPUT").unwrap()).policy(), Some("DROP"));
        let mut c2 = Chains::new(Family::Ipv4, true);
        c2.initialize_chain_table(false, false, false).unwrap();
        assert!(c2.find(Table::Nat, "INPUT").is_none());
        assert!(c2.find(Table::Mangle, "FORWARD").is_none());
        assert!(c2.find(Table::Filter, "reject").is_none());
    }

    #[test]
    fn chain_kinds_carry_only_their_own_data() {
        let mut c = chains();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        assert_eq!(c.get(input).policychain(), None);
        assert_eq!(c.get(c.find(Table::Mangle, "PREROUTING").unwrap()).chainnumber(), Some(MangleChains::PREROUTING));
        let raw = c.find(Table::Raw, "PREROUTING").unwrap();
        assert_eq!((c.next_insert(raw), c.next_insert(raw)), (0, 1));
        // a plain chain has no policy; used as a rules chain, it becomes one
        let p = c.new_chain(Table::Filter, "net-fw").unwrap();
        assert!(c.get(p).policy().is_none() && c.get(p).as_rules().is_none());
        c.rules_mut(p).unwrap().policy = "DROP".into();
        assert_eq!(c.get(p).policy(), Some("DROP"));
        assert!(c.get(p).as_policy().is_none() && c.get(p).synflood().is_none());
        // other kinds cannot take rules-chain data
        let a = c.new_chain_of_kind(Table::Filter, "Act", ChainKind::Action(ActionChain { action: "Act:none:::".into(), allowedchains: MangleChains::ACTIONCHAIN })).unwrap();
        assert!(c.rules_mut(a).is_err());
        assert!(c.get(a).policy().is_none() && c.get(a).as_accounting().is_none());
        assert_eq!(c.get(a).as_action().map(|x| x.action.as_str()), Some("Act:none:::"));
        // a numbered mangle chain
        let tcpre = c.ensure_mangle_chain_n("tcpre", MangleChains::PREROUTING, Restriction::PREROUTE).unwrap();
        assert_eq!(c.get(tcpre).chainnumber(), Some(MangleChains::PREROUTING));
        assert!(c.get(tcpre).policy().is_none());
        // an accounting chain in the mangle table with a numbered chain's name
        let acct = c.new_chain_of_kind(Table::Mangle, "tcout", ChainKind::Accounting(AccountingChain { ipsec: String::new(), chainnumber: MangleChains::empty() })).unwrap();
        assert_eq!(c.ensure_mangle_chain_n("tcout", MangleChains::OUTPUT, Restriction::OUTPUT).unwrap(), acct);
        assert_eq!(c.get(acct).chainnumber(), Some(MangleChains::OUTPUT));
        assert!(c.get(acct).as_accounting().is_some());
        // an action chain cannot be numbered
        let ma = c.new_chain_of_kind(Table::Mangle, "tcin", ChainKind::Action(ActionChain { action: "tcin:none:::".into(), allowedchains: MangleChains::ACTIONCHAIN })).unwrap();
        assert!(c.ensure_mangle_chain_n("tcin", MangleChains::INPUT, Restriction::INPUT).is_err());
        assert_eq!(c.get(ma).chainnumber(), None);
    }

    #[test]
    fn jumps_references_and_completion() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        let b = c.new_standard_chain("b").unwrap();
        c.add_ijump(a, Jump::J, b, vec![Match::p("tcp")]).unwrap();
        assert_eq!(c.get(b).references[&a], 1);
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
        assert_eq!(c.get(b).rules[0].target.name(), "t");
        assert_eq!(c.get(t).references.keys().copied().collect::<Vec<_>>(), vec![b]);
    }

    /// Rules that the destination chain already starts with, in the same
    /// order (the option rules of another interface of the zone), are not
    /// moved again; their jumps no longer count.
    #[test]
    fn move_rules_does_not_repeat_the_head_of_the_destination() {
        let mut c = chains();
        let t = c.new_standard_chain("t").unwrap();
        let all = c.new_standard_chain("all-all").unwrap();
        c.add_ijump(all, Jump::J, "DROP", vec![]).unwrap();
        let mut ifs = Vec::new();
        for name in ["eth0_in", "eth1_in", "eth2_in"] {
            let i = c.new_standard_chain(name).unwrap();
            c.add_ijump(i, Jump::J, t, vec![Match::p("tcp")]).unwrap();
            ifs.push(i);
        }
        // eth2 has one more rule: not the same rules, so it is moved
        c.add_ijump(ifs[2], Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
        for &i in &ifs[..2] {
            assert_eq!(c.move_rules(i, all), 1);
        }
        assert_eq!(c.get(all).rules.len(), 2);
        assert_eq!(c.get(t).references.get(&all), Some(&1));
        assert!(!c.get(t).references.contains_key(&ifs[1]));
        assert_eq!(c.move_rules(ifs[2], all), 2);
        assert_eq!(c.get(all).rules.len(), 4);
        assert_eq!(c.get(t).references.get(&all), Some(&2));
        assert!(!c.get(ifs[1]).referenced && !c.get(ifs[2]).referenced);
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
        assert!(!c.get(c.find(Table::Filter, "reject").unwrap()).referenced);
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
        assert!(c.get(a).optflags.contains(OptFlags::DONT_OPTIMIZE));
    }
}
