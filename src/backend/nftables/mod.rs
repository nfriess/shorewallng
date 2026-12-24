// SPDX-License-Identifier: GPL-2.0-or-later
//! The nftables writer (BACKEND=nftables): the rule set as
//! `nft` commands, in command form (`add rule ip shorewallng net-fw ...`).
//!
//! Each address family's compile owns one table, `ip shorewallng` or
//! `ip6 shorewallng`. The builtin chains of the iptables tables become base
//! chains at the hooks and priorities that iptables uses ([`base_chain`]);
//! every chain gets a name that nftables takes ([`names`]). The commands are
//! written with the same here-document state machine as the iptables input
//! (`chains/heredoc.rs`), so that the rules that need run-time values (the
//! shell loops and conditions between the rules) stay where they are.
//!
//! The writer writes the matches and targets that [`rules::rule_body`]
//! lists. A rule set that needs anything else, or text that nftables cannot
//! take ([`strings`]), stops the compile with an error that names it, once
//! the whole rule set has been built (so a configuration error is still
//! reported first).
//!
//! The script is the script of the iptables back end with the parts of
//! [`mod@script`]: `setup_netfilter` loads the ruleset with `nft -f`, in one
//! transaction that replaces every table of the address family (but
//! Docker's, with DOCKER=Yes); `stop` loads the stopped ruleset the same
//! way and `clear` deletes those tables; an empty chain in the table says
//! that the firewall is started. Tables of the other address family and
//! `inet`, `bridge` and `netdev` tables are left alone.
//!
//! [`LIB_NFTABLES`] is the run-time shell library of scripts compiled for
//! this back end (`share/runtime/lib.nftables`, built into the binary like
//! the other runtime files). It holds only code that the nftables back end
//! needs; the run-time code of the iptables back end stays in `lib.runtime`
//! and `lib.common`.
//!
//! The CLI reads the running ruleset from nft's JSON output with [`json`]
//! and [`listing`].

pub mod arp;
pub mod command;
pub mod json;
pub mod listing;
pub mod marks;
pub mod matches;
pub mod merge;
pub mod names;
pub mod rawtext;
pub mod rules;
pub mod script;
pub mod sets;
pub mod strings;
pub mod targets;

use crate::chains::heredoc::{Load, Sink};
use crate::chains::{is_docker_chain, is_docker_command, Chain, ChainId, Chains, Match, Table, Target, BUILTINS};
use crate::config::capabilities::Cap;
use crate::config::values::Optimize;
use crate::config::Config;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::rules::sets::SetDecl;
use crate::ruleset::RuleSet;
use crate::script::gen::Script;
use crate::script::writer::Writer;
use crate::providers::ProvState;
use crate::rules::arp::ArpTables;
use marks::MarkValues;
use names::{chain_name, parse_chain_name};
use rules::{Missing, Place, Side};
use std::collections::HashMap;
use sets::Sets;

/// The run-time library of the scripts compiled for nftables.
pub const LIB_NFTABLES: &str = include_str!("../../../share/runtime/lib.nftables");

/// The name of shorewallng's table in each family.
pub const TABLE: &str = "shorewallng";

/// The nftables family of an address family.
pub fn family_name(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "ip",
        Family::Ipv6 => "ip6",
    }
}

/// The base chain of the builtin chain `builtin` of the iptables table
/// `table`: its type, hook and priority, as iptables registers them.
pub fn base_chain(table: Table, builtin: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let hook = match builtin {
        "PREROUTING" => "prerouting",
        "INPUT" => "input",
        "FORWARD" => "forward",
        "OUTPUT" => "output",
        "POSTROUTING" => "postrouting",
        _ => return None,
    };
    let (kind, priority) = match (table, builtin) {
        (Table::Raw, "PREROUTING" | "OUTPUT") => ("filter", "raw"),
        (Table::Mangle, "OUTPUT") => ("route", "mangle"),
        (Table::Mangle, _) => ("filter", "mangle"),
        (Table::Nat, "PREROUTING" | "OUTPUT") => ("nat", "dstnat"),
        (Table::Nat, "INPUT" | "POSTROUTING") => ("nat", "srcnat"),
        (Table::Filter, "INPUT" | "FORWARD" | "OUTPUT") => ("filter", "filter"),
        _ => return None,
    };
    Some((kind, hook, priority))
}

/// The error for what the writer cannot write, in the chain `chain` of
/// `table`; `origin` is the position of the configuration line of the
/// rule, when there is one.
fn missing_at(m: Missing, table: Table, chain: &str, origin: &str) -> Error {
    match m {
        m @ (Missing::Untranslated(_) | Missing::Unsupported(_)) if !origin.is_empty() => Error::config(ErrorKind::Unsupported, format!("{}: {}", origin, missing_text(m, table, chain)), None),
        m => missing(m, table, chain),
    }
}

/// The message for iptables text from the configuration with no nftables
/// form.
fn untranslated(text: &str, table: Table, chain: &str) -> String {
    format!(
        "The nftables back end (BACKEND=nftables) has no translation of the iptables text ({}) ({} chain {}); write it as nftables text (NFT(...) or after ;;nft) or set BACKEND=iptables",
        text,
        table.name(),
        chain
    )
}

/// The error for what the writer cannot write, in the chain `chain` of
/// `table`.
fn missing(m: Missing, table: Table, chain: &str) -> Error {
    Error::config(ErrorKind::Unsupported, missing_text(m, table, chain), None)
}

/// The message of [`missing`].
fn missing_text(m: Missing, table: Table, chain: &str) -> String {
    match m {
        Missing::Untranslated(text) => untranslated(&text, table, chain),
        Missing::NotYet(what) => format!(
            "Not yet supported by the nftables back end (BACKEND=nftables): {} ({} chain {}); set BACKEND=iptables to compile this configuration",
            what,
            table.name(),
            chain
        ),
        Missing::Refused(kind, c) => format!("The nftables back end (BACKEND=nftables) cannot write the character {} in {} ({} chain {})", c, kind.name(), table.name(), chain),
        Missing::Unsupported(what) => format!("The nftables back end (BACKEND=nftables) does not support {} ({} chain {}); set BACKEND=iptables to compile this configuration", what, table.name(), chain),
    }
}

/// One rule of a chain, written: a command of the script, or an `add rule`
/// command, at the rule's shell level, with the rule's origin.
enum Line {
    Command(u32, String),
    Rule(u32, rules::Body, String),
}

/// The comment line before the rules that come from the configuration line
/// `origin` (`#@` alone before those that come from none), in the input
/// that the script writes: when nft refuses a line, the script finds the
/// last of them before it (`nft_origins` in lib.nftables). Characters that
/// the shell would expand, or that are not plain text, are written as `?`.
fn origin_line(origin: &str) -> String {
    if origin.is_empty() {
        return "#@".to_string();
    }
    let text: String = origin.chars().map(|c| if c.is_ascii_alphanumeric() || " /._:,()+=@%~-".contains(c) { c } else { '?' }).collect();
    format!("#@ {}", text)
}

/// The chains of one iptables table, in the order they are declared:
/// each with its `add chain` command and its rules.
struct TableLines {
    table: Table,
    /// The copy of the raw table's chains after connection tracking.
    conntrack: bool,
    chains: Vec<(String, Vec<Line>)>,
}

/// The priority of the copies of the raw table's base chains that run just
/// after connection tracking (which runs at -200).
pub const CONNTRACK_PRIORITY: &str = "-199";

/// The side of the NAT of each chain of the nat table that the base chains
/// of one side only reach (see [`Side`]).
fn nat_sides(chains: &Chains) -> HashMap<ChainId, Side> {
    let mut reached: HashMap<ChainId, [bool; 2]> = HashMap::new();
    for (builtin, side) in [("PREROUTING", 0), ("OUTPUT", 0), ("INPUT", 1), ("POSTROUTING", 1)] {
        let Some(start) = chains.find(Table::Nat, builtin) else { continue };
        let mut todo = vec![start];
        while let Some(id) = todo.pop() {
            let seen = reached.entry(id).or_default();
            if seen[side] {
                continue;
            }
            seen[side] = true;
            for r in &chains.get(id).rules {
                if let Target::Chain(name) = &r.target {
                    if let Some(next) = chains.find(Table::Nat, name) {
                        todo.push(next);
                    }
                }
            }
        }
    }
    reached
        .into_iter()
        .filter_map(|(id, s)| match s {
            [true, false] => Some((id, Side::Destination)),
            [false, true] => Some((id, Side::Source)),
            _ => None,
        })
        .collect()
}

/// Does a rule with these matches change state when it is evaluated (a
/// rate limit, a counter of connections or packets, a random share), so
/// that evaluating it twice would not give the same answer?
fn stateful(m: &Match) -> bool {
    matches!(m, Match::Limit(_) | Match::HashLimit(_) | Match::ConnLimit(_) | Match::Recent(_) | Match::Statistic(_) | Match::Nfacct(_))
}

/// What a command of a chain is to this writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// A shell command that writes no rules: kept.
    Shell,
    /// The rules miniupnpd added, saved by `reload` as nft commands: put
    /// back as they are.
    Replay,
    /// The saved rules of the dynamic blacklist chain: put back from the
    /// file of nft commands that this back end saves them to
    /// ([`script::dynamic_rules`]).
    Dynamic,
    /// Left out: Docker's rules (which stay in Docker's own tables).
    Skip,
    /// A command that writes iptables text.
    Iptables,
}

fn command(cmd: &str) -> Command {
    use crate::rules::common::{DYNAMIC_RULES, FORWARD_UPNP_RULES, MINIUPNPD_RULES, UPNP_RULES};
    if !cmd.contains(">&3") {
        Command::Shell
    } else if [UPNP_RULES, MINIUPNPD_RULES, FORWARD_UPNP_RULES].contains(&cmd) {
        Command::Replay
    } else if cmd == DYNAMIC_RULES {
        Command::Dynamic
    } else if is_docker_command(cmd) {
        Command::Skip
    } else {
        Command::Iptables
    }
}

/// Remove each `if ...; then` command that is followed by its `fi` and
/// nothing else, as happens when the rules between them were left out (the
/// shell takes no empty `if`).
fn drop_empty_conditions(lines: &mut Vec<Line>) {
    let mut i = 0;
    while i + 1 < lines.len() {
        match (&lines[i], &lines[i + 1]) {
            (Line::Command(a, open), Line::Command(b, close)) if a == b && open.starts_with("if ") && open.ends_with("then") && close == "fi" => {
                lines.drain(i..i + 2);
                i = i.saturating_sub(1);
            }
            _ => i += 1,
        }
    }
}

/// Are the rules of the chain `c` of `table` merged (with OPTIMIZE category
/// 16)? Not those of the dynamic blacklist chain, which the dynamic
/// commands find and change, nor those of accounting chains, which are
/// there to count, unless OPTIMIZE_ACCOUNTING lets the optimizer change
/// them.
fn merges_rules_of(table: Table, c: &Chain, optimize_accounting: bool) -> bool {
    !(table == Table::Filter && c.name == "dynamic") && (c.as_accounting().is_none() || optimize_accounting)
}

/// `lines` with what [`merge`] merges of each run of rules that follow
/// each other at one shell level merged.
fn merge_lines(lines: Vec<Line>, script: bool) -> Vec<Line> {
    let mut out = Vec::with_capacity(lines.len());
    let mut run: Vec<(rules::Body, String)> = Vec::new();
    let mut level = 0;
    let flush = |run: &mut Vec<(rules::Body, String)>, level: u32, out: &mut Vec<Line>| {
        out.extend(merge::merge(std::mem::take(run), script).into_iter().map(|(body, from)| Line::Rule(level, body, from)));
    };
    for line in lines {
        match line {
            Line::Rule(l, body, from) => {
                if l != level {
                    flush(&mut run, level, &mut out);
                    level = l;
                }
                run.push((body, from));
            }
            command => {
                flush(&mut run, level, &mut out);
                out.push(command);
            }
        }
    }
    flush(&mut run, level, &mut out);
    out
}

/// A chain table to write, with what goes with it.
#[derive(Clone, Copy)]
struct Input<'a> {
    chains: &'a Chains,
    /// Its iptables tables.
    tables: &'a [Table],
    /// The sets of the configuration.
    sets: &'a [SetDecl],
    /// The entries of the arprules file.
    arp: Option<&'a ArpTables>,
    /// The providers.
    providers: &'a ProvState,
}

impl<'a> Input<'a> {
    fn of(rs: &'a RuleSet) -> Input<'a> {
        Input { chains: &rs.chains, tables: &rs.tables, sets: &rs.ms.sets, arp: rs.rules.arp.as_ref(), providers: &rs.prov }
    }
}

/// The commands of the ruleset of `input`, through `l`: the table, the sets
/// and helper objects its rules need, then for each iptables table its
/// chains and their rules. `script` says how the text from the configuration
/// is written (see [`strings`]); in the script, the commands also delete
/// the tables that are there first, so that loading them replaces them as
/// one transaction: the other tables of the family that
/// `delete_family_tables` (lib.nftables) lists when the script runs, and
/// shorewallng's own (`add table` first, so that its delete cannot fail).
///
/// The sets come first: those of the configuration (`input.sets`, see
/// `crate::rules::sets`) with the elements it gives them, and, when
/// `carry` names a file, an `include` of that file, which holds the
/// elements carried over from the table being replaced (written by
/// `save_nft_sets` in lib.nftables, see [`mod@script`]). Then the writer's
/// own sets, helper objects and named counters; the recent lists that
/// rules test with different `--seconds` are found before any rule is
/// written (see [`sets`]). The chains that the writer adds of its
/// own ([`Sets::chain`]) come after them, before the chains of the iptables
/// tables that jump to them.
///
/// In the script, a comment line ([`origin_line`]) comes before the rules
/// of each line of the configuration, so that the script can say which
/// line a rule that nft refuses comes from.
///
/// When a CT target of the raw table gives a helper or connection events,
/// the raw table's chains are written a second time, as chains that run
/// just after connection tracking ([`names::conntrack_chain_name`],
/// [`CONNTRACK_PRIORITY`]). The copies keep only what decides which CT
/// targets a packet reaches (jumps, gotos and the verdicts that end the
/// chain) and the helpers and events of those CT targets (see
/// [`targets`]).
fn load<S: Sink>(l: &mut Load<S>, cfg: &Config, input: Input, carry: Option<&str>, script: bool) -> Result<()> {
    let Input { chains, tables, sets: decls, arp, providers } = input;
    let family = family_name(chains.family);
    let log_prefix_max = cfg.caps.value(Cap::NftLogPrefixMax).and_then(|v| v.parse().ok()).unwrap_or(strings::LOG_PREFIX_MAX);
    let text = rules::Text { script, log_prefix_max, bitwise: cfg.caps.have(Cap::NftRegBitwise), secmark: cfg.caps.have(Cap::NftSecmark) };
    let mut sets = Sets::with_declared(decls);
    let sides = nat_sides(chains);
    let merging = cfg.conf.optimize.contains(Optimize::MULTIPORT);
    // the chains of each table, base chains first
    let mut lists = Vec::new();
    for &t in tables {
        let mut list = Vec::new();
        for b in BUILTINS {
            let Some(id) = chains.find(t, b) else { continue };
            let c = chains.get(id);
            let policy = c.policy().unwrap_or("ACCEPT");
            // a base chain that would accept every packet is left out
            if c.rules.is_empty() && policy == "ACCEPT" {
                continue;
            }
            let Some((kind, hook, priority)) = base_chain(t, b) else {
                return Err(missing(Missing::NotYet(format!("the builtin chain {}", b)), t, b));
            };
            let policy = match policy {
                "ACCEPT" => "accept",
                "DROP" => "drop",
                other => return Err(missing(Missing::NotYet(format!("the policy {}", other)), t, b)),
            };
            list.push((id, Some((kind, hook, priority, policy))));
        }
        for id in chains.referenced_sorted(t) {
            let c = chains.get(id);
            // Docker's chains stay in Docker's own tables
            if c.is_builtin() || is_docker_chain(&c.name) {
                continue;
            }
            list.push((id, None));
        }
        lists.push((t, list));
    }
    // the --seconds that each recent list is tested with, before any rule
    // writes the list; the values that the rules give the marks, before
    // any rule copies part of one
    let mut marks = MarkValues::default();
    for (t, list) in &lists {
        for (id, _) in list {
            let c = chains.get(*id);
            let place = format!("{} chain {}", t.name(), c.name);
            for r in c.rules.iter().filter(|r| r.cmd.is_none()) {
                marks.add_rule(r, &place);
                // as the rule is written (errors come when it is)
                let translated = rawtext::rule(r).ok().flatten();
                let r = translated.as_ref().unwrap_or(r);
                for (name, seconds) in r.matches.iter().filter_map(matches::recent_test) {
                    sets.plan_recent_test(&name, seconds.as_deref());
                }
            }
        }
    }
    for p in providers.load_providers.iter().filter_map(|name| providers.table.get(name)) {
        marks.add_load_provider(p.mark as u32, cfg.conf.globals.provider_mask as u32);
    }
    sets.marks = Some(marks);
    // the rules first: the sets they need are declared before them
    let mut out_tables = Vec::new();
    for (t, list) in lists {
        let copies: &[bool] = if t == Table::Raw && list.iter().any(|(id, _)| chains.get(*id).rules.iter().any(|r| r.cmd.is_none() && targets::ct_after_conntrack(&r.target))) {
            &[false, true]
        } else {
            &[false]
        };
        for &conntrack in copies {
            let mut out = TableLines { table: t, conntrack, chains: Vec::new() };
            for (id, base) in &list {
                let c = chains.get(*id);
                let name = if conntrack { names::conntrack_chain_name(&c.name) } else { chain_name(t, &c.name) };
                let decl = match base {
                    Some((kind, hook, priority, policy)) => {
                        let priority = if conntrack { CONNTRACK_PRIORITY } else { priority };
                        format!("{} {{ type {} hook {} priority {}; policy {}; }}", name, kind, hook, priority, policy)
                    }
                    None => name,
                };
                let place = Place { nat: if t == Table::Nat { sides.get(id).copied() } else { None }, conntrack };
                let mut lines = Vec::new();
                for r in &c.rules {
                    if let Some(cmd) = &r.cmd {
                        match command(cmd) {
                            Command::Shell => lines.push(Line::Command(r.cmdlevel, cmd.clone())),
                            Command::Replay if !conntrack => lines.push(Line::Command(r.cmdlevel, cmd.clone())),
                            Command::Dynamic if !conntrack => lines.push(Line::Command(r.cmdlevel, script::dynamic_rules())),
                            Command::Replay | Command::Dynamic | Command::Skip => {}
                            Command::Iptables => return Err(missing(Missing::NotYet(format!("the rules added at run time by `{}`", cmd)), t, &c.name)),
                        }
                        continue;
                    }
                    // the jumps to Docker's chains go
                    if matches!(&r.target, Target::Chain(n) if is_docker_chain(n) && chains.find(t, n).is_some()) {
                        continue;
                    }
                    if conntrack {
                        let keep = match &r.target {
                            Target::Chain(_) | Target::Accept | Target::Drop | Target::Return | Target::Reject(_) => r.jump.is_some(),
                            other => targets::ct_after_conntrack(other),
                        };
                        if !keep {
                            continue;
                        }
                        if let Some(m) = r.matches.iter().find(|m| stateful(m)) {
                            return Err(missing(Missing::NotYet(format!("the match -m {} in a raw chain with a CT target that gives a helper or events", m.module_name().unwrap_or_default())), t, &c.name));
                        }
                    }
                    let body = rules::rule_body(chains, t, r, text, place, &mut sets).map_err(|m| missing_at(m, t, &c.name, &r.origin))?;
                    lines.push(Line::Rule(r.cmdlevel, body, r.origin.clone()));
                }
                drop_empty_conditions(&mut lines);
                if merging && merges_rules_of(t, c, cfg.conf.optimize_accounting) {
                    lines = merge_lines(lines, script);
                }
                out.chains.push((decl, lines));
            }
            out_tables.push(out);
        }
    }
    // the arp table: its base chains with the entries of the arprules file
    let arp_chains = match arp {
        Some(t) => arp::chains(t).map_err(|(m, origin)| {
            let msg = match m {
                Missing::Unsupported(what) => format!("The nftables back end (BACKEND=nftables) does not support {}; set BACKEND=iptables to compile this configuration", what),
                Missing::NotYet(what) => format!("Not yet supported by the nftables back end (BACKEND=nftables): {} (the arprules file); set BACKEND=iptables to compile this configuration", what),
                m => missing_text(m, Table::Filter, "arp"),
            };
            Error::config(ErrorKind::Unsupported, if origin.is_empty() { msg } else { format!("{}: {}", origin, msg) }, None)
        })?,
        None => Vec::new(),
    };
    if script {
        // the other tables of the family, as they are when the script runs
        l.ensure_cmd();
        l.command(0, "delete_family_tables >&3");
    }
    l.ensure_cat();
    l.text(&format!("add table {} {}", family, TABLE));
    if script {
        l.text(&format!("delete table {} {}", family, TABLE));
        l.text(&format!("add table {} {}", family, TABLE));
    }
    for d in &sets.declared {
        let name = names::set_name(&d.name);
        l.text(&format!("add set {} {} {} {}", family, TABLE, name, sets::declaration(d)));
        if let Some(e) = sets::elements(d) {
            l.text(&format!("add element {} {} {} {}", family, TABLE, name, e));
        }
    }
    if let Some(file) = carry.filter(|_| sets.declared.iter().any(|d| d.carried)) {
        l.text(&format!("include \"{}\"", file));
    }
    for d in &sets.defs {
        l.text(&format!("add set {} {} {} {}", family, TABLE, d.name, d.body()));
    }
    for h in &sets.helpers {
        l.text(&format!("add ct helper {} {} {} {}", family, TABLE, h.name, h.body()));
    }
    for c in &sets.counters {
        l.text(&format!("add counter {} {} {}", family, TABLE, c));
    }
    for (n, context) in sets.secmarks.iter().enumerate() {
        l.text(&format!("add secmark {} {} secmark.{} {{ \"{}\" }}", family, TABLE, n, context));
    }
    for (name, _) in &sets.chains {
        l.text(&format!("add chain {} {} {}", family, TABLE, name));
    }
    for (name, rules) in &sets.chains {
        for body in rules {
            l.text(&format!("add rule {} {} {} {}", family, TABLE, name, body));
        }
    }
    // the origin of the rules since the last origin line, and whether one
    // was written
    let mut origin: Option<String> = None;
    let mut written = false;
    for tl in out_tables {
        for (decl, _) in &tl.chains {
            l.ensure_cat();
            l.text(&format!("add chain {} {} {}", family, TABLE, decl));
        }
        for (decl, lines) in tl.chains {
            let name = decl.split(' ').next().unwrap_or_default().to_string();
            debug_assert!(tl.conntrack || parse_chain_name(&name).map(|(t, _)| t) == Some(tl.table));
            for line in lines {
                match line {
                    Line::Command(level, cmd) => {
                        l.command(level, &cmd);
                        // the next rule may run where the last origin line did not
                        origin = None;
                    }
                    Line::Rule(level, body, from) => {
                        if script && origin.as_deref() != Some(from.as_str()) && (written || !from.is_empty()) {
                            let comment = origin_line(&from);
                            if level == 0 {
                                l.ensure_cat();
                                l.text(&comment);
                            } else {
                                l.command(level, &format!("echo \"{}\" >&3", comment));
                            }
                            written = true;
                            origin = Some(from);
                        }
                        let rule = format!("add rule {} {} {} {}", family, TABLE, name, body.text);
                        if level == 0 {
                            l.ensure_cat();
                            l.text(&rule);
                        } else if script && body.literals.iter().any(|s| strings::needs_printf(s)) {
                            l.literal_command(level, &format!("printf '%s\\n' \"{}\" >&3", rule.replace('"', "\\\"")));
                        } else {
                            l.command(level, &format!("echo \"{}\" >&3", rule.replace('"', "\\\"")));
                        }
                    }
                }
            }
        }
    }
    if !arp_chains.is_empty() {
        // the arp table of the family's tables that the script deleted
        // first (delete_family_tables lists it)
        l.ensure_cat();
        l.text(&format!("add table arp {}", TABLE));
        for (name, _) in &arp_chains {
            l.text(&format!("add chain arp {} {}", TABLE, arp::base_chain(name)));
        }
        for (name, rules) in &arp_chains {
            for (body, from) in rules {
                if script && origin.as_deref() != Some(from.as_str()) {
                    l.text(&origin_line(from));
                    origin = Some(from.clone());
                }
                l.text(&format!("add rule arp {} {} {}", TABLE, name, body));
            }
        }
    }
    l.ensure_cmd();
    Ok(())
}

/// The `--preview` text, in the shape of the iptables preview.
struct Preview {
    out: String,
}

impl Preview {
    fn line(&mut self, indent: usize, s: &str) {
        for _ in 0..indent / 8 {
            self.out.push('\t');
        }
        for _ in 0..indent % 8 {
            self.out.push(' ');
        }
        self.out.push_str(s);
        self.out.push('\n');
    }
}

impl Sink for Preview {
    const PREVIEW: bool = true;

    fn open(&mut self) {
        self.out.push('\n');
        self.line(4, "cat << __EOF__ >&3");
    }

    fn close(&mut self) {
        self.out.push_str("__EOF__\n\n");
    }

    fn text(&mut self, line: &str) {
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn command(&mut self, level: u32, line: &str) {
        self.line(4 + 4 * level as usize, line);
    }
}

/// The comment lines at the start of the commands.
fn generated_by<S: Sink>(l: &mut Load<S>, test: bool, compiletime: &str) {
    l.text("#");
    if !test {
        l.text(&format!("# Generated by shorewallng {} - {}", crate::VERSION, compiletime));
    }
    l.text("#");
}

/// The `--preview` text: the commands that load the ruleset.
pub fn preview(cfg: &Config, rs: &RuleSet, compiletime: &str) -> Result<String> {
    let mut l = Load::new(Preview { out: String::new() });
    l.enter_cat();
    generated_by(&mut l, cfg.opts.test, compiletime);
    load(&mut l, cfg, Input::of(rs), None, false)?;
    let mut out = l.into_sink().out;
    out.push('\n');
    Ok(out)
}

/// The firewall script: the script of the iptables back end, with the
/// parts that load, find and remove the ruleset written by [`script`].
/// The ruleset is written once first, so that what this writer cannot
/// write is an error of its own, as in the preview.
pub fn script(ctx: &mut Ctx, rs: &RuleSet) -> Result<Script> {
    let mut scratch = Writer::new();
    let mut l = Load::new(&mut scratch);
    load(&mut l, &ctx.cfg, Input::of(rs), None, true)?;
    script::check(rs)?;
    crate::script::gen::generate(ctx, rs)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The library is valid shell for every shell the scripts run under.
    #[test]
    fn library_is_valid_shell() {
        assert!(LIB_NFTABLES.starts_with("#\n# shorewallng -- lib.nftables\n"), "{}", LIB_NFTABLES);
        for shell in ["sh", "bash", "busybox"] {
            let args: &[&str] = if shell == "busybox" { &["ash", "-n", "-c", LIB_NFTABLES] } else { &["-n", "-c", LIB_NFTABLES] };
            match std::process::Command::new(shell).args(args).output() {
                Ok(o) => assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr)),
                Err(e) => eprintln!("{} not run: {}", shell, e),
            }
        }
    }

    /// `delete_family_tables` lists every table of the families but
    /// shorewallng's own; with DOCKER=Yes not the iptables-nft tables or
    /// those named docker*.
    #[test]
    fn library_lists_the_tables_to_delete() {
        let lib: String = LIB_NFTABLES.lines().filter(|l| !l.starts_with('?')).map(|l| format!("{}\n", l)).collect();
        let nft = "nft() {\n    case \"$1 $2 $3\" in\n\
                   \"list tables ip\") printf 'table ip shorewallng\\ntable ip filter\\ntable ip mine\\ntable ip docker-x\\ntable ip nat\\n' ;;\n\
                   \"list tables arp\") printf 'table arp shorewallng\\ntable arp filter\\n' ;;\n\
                   \"list tables ip6\") printf 'table ip6 shorewallng\\ntable ip6 raw\\ntable ip6 b\\n' ;;\n\
                   *) return 1 ;;\n    esac\n}\nNFT=nft\n";
        for (family, docker, want) in [
            ("ip arp", "", "delete table ip filter\ndelete table ip mine\ndelete table ip docker-x\ndelete table ip nat\ndelete table arp shorewallng\ndelete table arp filter\n"),
            ("ip arp", "Yes", "delete table ip mine\ndelete table arp shorewallng\ndelete table arp filter\n"),
            ("ip6", "", "delete table ip6 raw\ndelete table ip6 b\n"),
            ("ip6", "Yes", "delete table ip6 b\n"),
        ] {
            let table = if family == "ip6" { "ip6 shorewallng" } else { "ip shorewallng" };
            let body = format!("{lib}\n{nft}g_nftable='{table}'\ng_nftfamilies='{family}'\ng_nftdocker={docker}\ndelete_family_tables\n");
            for shell in ["sh", "busybox"] {
                let args: &[&str] = if shell == "busybox" { &["ash", "-c", &body] } else { &["-c", &body] };
                let o = match std::process::Command::new(shell).args(args).output() {
                    Ok(o) => o,
                    Err(e) => {
                        eprintln!("{} not run: {}", shell, e);
                        continue;
                    }
                };
                assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr));
                assert_eq!(String::from_utf8_lossy(&o.stdout), want, "{} {} {}", shell, family, docker);
            }
        }
    }

    /// `reset_command` resets the rules in one nft batch with a listing of
    /// the table's sets (so that nft 1.0.9 loads the elements of anonymous
    /// sets), the named counters first for the whole table; with chains,
    /// every chain named, also after one that fails, which is reported;
    /// a missing chain is a warning.
    #[test]
    fn library_resets_counters() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display().to_string();
        let lib: String = LIB_NFTABLES.lines().filter(|l| !l.starts_with('?')).map(|l| format!("{}\n", l)).collect();
        // every chain is there but `missing`; the batch of chain `bad` fails
        // as nft 1.0.9 does when it crashes
        let body = format!(
            "{lib}\nVARDIR={d}\ng_nftable='ip shorewallng'\ng_product=shorewallng\nqt() {{ \"$@\" >/dev/null 2>&1; }}\n\
             progress_message3() {{ echo \"$@\"; }}\nerror_message() {{ echo \"$@\"; }}\n\
             nft() {{ case \"$*\" in \"list chain ip shorewallng missing\") return 1;; \"list chain \"*) return 0;; \
             \"-f -\") in=$(cat); printf '%s\\n' \"$in\" >> {d}/calls; case \"$in\" in *\" bad\") echo crash >&2; return 139;; esac;; \
             *) echo \"$*\" >> {d}/calls;; esac; }}\nNFT=nft\n\
             reset_command INPUT bad missing nat/POSTROUTING; echo \"status $status\"\n\
             reset_command; echo \"status $status\"; [ -f {d}/restarted ] && echo restarted\n"
        );
        for shell in ["sh", "busybox"] {
            let _ = std::fs::remove_file(dir.path().join("calls"));
            let _ = std::fs::remove_file(dir.path().join("restarted"));
            let args: &[&str] = if shell == "busybox" { &["ash", "-c", &body] } else { &["-c", &body] };
            let o = match std::process::Command::new(shell).args(args).output() {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{} not run: {}", shell, e);
                    continue;
                }
            };
            assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr));
            assert_eq!(
                String::from_utf8_lossy(&o.stdout),
                "Completed counter reset of chain INPUT\nERROR: Reset of chain bad failed\nWARNING: chain missing does not exist\n\
                 Completed counter reset of chain nat/POSTROUTING\nstatus 2\nshorewallng Counters Reset\nstatus 0\nrestarted\n",
                "{}",
                shell
            );
            assert_eq!(String::from_utf8_lossy(&o.stderr), "crash\n", "{}", shell);
            assert_eq!(
                std::fs::read_to_string(dir.path().join("calls")).unwrap(),
                "list sets table ip shorewallng\nreset rules chain ip shorewallng INPUT\n\
                 list sets table ip shorewallng\nreset rules chain ip shorewallng bad\n\
                 list sets table ip shorewallng\nreset rules chain ip shorewallng nat/POSTROUTING\n\
                 reset counters table ip shorewallng\n\
                 list sets table ip shorewallng\nreset rules table ip shorewallng\n",
                "{}",
                shell
            );
        }
    }

    /// `save_nft_sets` writes the elements of the sets as nft lists them
    /// as `add element` commands: what is left of a timeout as the
    /// element's timeout, without the counters; a set without elements or
    /// not in the table gives nothing.
    #[test]
    fn library_saves_set_elements() {
        let dir = tempfile::tempdir().unwrap();
        let listing = "table ip shorewallng {\n\tset .kblocked {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags dynamic,timeout\n\t\tcounter\n\t\telements = { 10.0.0.1 counter packets 3 bytes 180 timeout 1h expires 59m58s120ms,\n\t\t\t     10.0.0.2 counter packets 0 bytes 0 expires 9m,\n\t\t\t     10.0.0.3 }\n\t}\n}\n";
        std::fs::write(dir.path().join("blocked"), listing).unwrap();
        std::fs::write(dir.path().join("svc"), "table ip shorewallng {\n\tset .ksvc {\n\t\ttype ipv4_addr . inet_service\n\t\telements = { 10.0.0.1 . 80, 10.0.0.2 . 25 }\n\t}\n}\n").unwrap();
        std::fs::write(dir.path().join("empty"), "table ip shorewallng {\n\tset empty {\n\t\ttype ipv4_addr\n\t}\n}\n").unwrap();
        let lib: String = LIB_NFTABLES.lines().filter(|l| !l.starts_with('?')).map(|l| format!("{}\n", l)).collect();
        let body = format!(
            "{}\ng_nftable='ip shorewallng'\nnft() {{ case $5 in .kblocked) cat {d}/blocked;; .ksvc) cat {d}/svc;; empty) cat {d}/empty;; *) return 1;; esac; }}\nNFT=nft\nsave_nft_sets {d}/out .kblocked .ksvc empty missing\n",
            lib,
            d = dir.path().display()
        );
        for shell in ["sh", "busybox"] {
            let _ = std::fs::remove_file(dir.path().join("out"));
            let args: &[&str] = if shell == "busybox" { &["ash", "-c", &body] } else { &["-c", &body] };
            let o = match std::process::Command::new(shell).args(args).output() {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{} not run: {}", shell, e);
                    continue;
                }
            };
            assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr));
            assert_eq!(
                std::fs::read_to_string(dir.path().join("out")).unwrap(),
                "add element ip shorewallng .kblocked { 10.0.0.1 timeout 59m58s120ms, 10.0.0.2 timeout 9m, 10.0.0.3 }\n\
                 add element ip shorewallng .ksvc { 10.0.0.1 . 80, 10.0.0.2 . 25 }\n",
                "{}",
                shell
            );
        }
    }

    /// `nft_load`: nft's messages are shown, and for each line of the
    /// input that they name, the configuration line of its rule (the last
    /// origin line before it). `nft_script` tells a script of this back end
    /// by its header. `restore_nft_table` loads a saved listing after
    /// deleting the tables, with the counters at zero unless -c.
    #[test]
    fn library_loads_and_restores() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display().to_string();
        let input = format!("{}\n#@ /etc/x/rules:3\nadd rule ip shorewallng INPUT accept\nadd rule ip shorewallng INPUT drop\n{}\nadd rule ip shorewallng INPUT reject\n#@ /etc/x/policy:9\nadd rule ip shorewallng INPUT drop\n", origin_line(""), origin_line("/usr/share/x/macro.SSH:9 (macro SSH used at /etc/x/rules:7)"));
        std::fs::write(dir.path().join("in"), input).unwrap();
        std::fs::write(dir.path().join("saved"), "table ip shorewallng {\n\tchain INPUT {\n\t\tcounter packets 5 bytes 300 accept\n\t}\n}\n").unwrap();
        std::fs::write(dir.path().join("nftscript"), format!("#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng\n{}\n#\n", crate::backend::NFTABLES_HEADER)).unwrap();
        std::fs::write(dir.path().join("iptscript"), "#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng\n#\n").unwrap();
        let lib: String = LIB_NFTABLES.lines().filter(|l| !l.starts_with('?')).map(|l| format!("{}\n", l)).collect();
        // nft refuses lines 3 and 6 of the input (twice for line 6), and
        // takes anything else
        let body = format!(
            "{lib}\nVARDIR={d}\ng_nftable='ip shorewallng'\ng_nftfamilies=ip\nVERBOSITY=0\nprogress_message2() {{ :; }}\nerror_message() {{ echo \"   $@\" >&2; }}\n\
             nft() {{ case \"$*\" in \"list tables ip\") echo 'table ip other';; \"-f {d}/in\") echo \"{d}/in:3:1-5: Error: one\" >&2; echo \"{d}/in:6:1-5: Error: two\" >&2; echo \"{d}/in:6:7-9: Error: three\" >&2; return 1;; \"-f \"*) cp $2 {d}/loaded;; esac; }}\nNFT=nft\n\
             nft_load {d}/in 2> {d}/err && echo loaded; [ -f {d}/.nft-errors ] && echo left\n\
             nft_script {d}/nftscript && echo nft-script; nft_script {d}/iptscript || echo ipt-script; nft_script {d}/missing || echo no-script\n\
             restore_nft_table {d}/saved && cp {d}/loaded {d}/zeroed; g_counters=Yes; restore_nft_table {d}/saved && cp {d}/loaded {d}/counted\n"
        );
        for shell in ["sh", "busybox"] {
            let args: &[&str] = if shell == "busybox" { &["ash", "-c", &body] } else { &["-c", &body] };
            let o = match std::process::Command::new(shell).args(args).output() {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{} not run: {}", shell, e);
                    continue;
                }
            };
            assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr));
            assert_eq!(String::from_utf8_lossy(&o.stdout), "nft-script\nipt-script\nno-script\n", "{}", shell);
            assert_eq!(
                std::fs::read_to_string(dir.path().join("err")).unwrap(),
                format!(
                    "{d}/in:3:1-5: Error: one\n{d}/in:6:1-5: Error: two\n{d}/in:6:7-9: Error: three\n   \
                     The rule at line 3 of {d}/in comes from /etc/x/rules:3\n   \
                     The rule at line 6 of {d}/in comes from /usr/share/x/macro.SSH:9 (macro SSH used at /etc/x/rules:7)\n"
                ),
                "{}",
                shell
            );
            let restored = |counters: &str| format!("add table ip shorewallng\ndelete table ip other\ndelete table ip shorewallng\ntable ip shorewallng {{\n\tchain INPUT {{\n\t\tcounter {} accept\n\t}}\n}}\n", counters);
            assert_eq!(std::fs::read_to_string(dir.path().join("zeroed")).unwrap(), restored("packets 0 bytes 0"), "{}", shell);
            assert_eq!(std::fs::read_to_string(dir.path().join("counted")).unwrap(), restored("packets 5 bytes 300"), "{}", shell);
        }
    }

    /// The origin lines: the position of the configuration line, with what
    /// the shell would expand written as `?`; `#@` alone for none.
    #[test]
    fn origin_lines() {
        assert_eq!(origin_line(""), "#@");
        assert_eq!(origin_line("/etc/shorewallng/rules:12"), "#@ /etc/shorewallng/rules:12");
        assert_eq!(origin_line("/a/macro.SSH:9 (macro SSH used at /etc/x/rules:7)"), "#@ /a/macro.SSH:9 (macro SSH used at /etc/x/rules:7)");
        assert_eq!(origin_line("/etc/$x/`y`/\"z\"\\/r:1"), "#@ /etc/?x/?y?/?z??/r:1");
    }

    /// `distribute_load` rewrites the chain of each provider with the load
    /// option: its share of the connections (`numgen random`) gets its mark,
    /// a disabled provider's chain is left empty.
    #[test]
    fn library_distributes_the_load() {
        let has = |p: &str| std::process::Command::new("sh").args(["-c", &format!("command -v {} >/dev/null", p)]).status().is_ok_and(|s| s.success());
        if !has("bc") {
            eprintln!("bc not found: not run");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for (p, i, load, mark) in [("ISP1", "eth0", "0.60000000", "0x100/0xff00"), ("ISP2", "eth1", "0.30000000", "0x200/0xff00"), ("ISP3", "eth2", "0.10000000", "3")] {
            std::fs::write(dir.path().join(format!("{}_interface", p)), format!("{}\n", i)).unwrap();
            std::fs::write(dir.path().join(format!("{}_load", p)), format!("{}\n", load)).unwrap();
            std::fs::write(dir.path().join(format!("{}_mark", p)), format!("{}\n", mark)).unwrap();
        }
        // the library without its ?if lines (both families' functions)
        let lib: String = LIB_NFTABLES.lines().filter(|l| !l.starts_with('?')).map(|l| format!("{}\n", l)).collect();
        let body = format!(
            "{}\nVARDIR={d}\ng_nftable='ip shorewallng'\nqt() {{ \"$@\" >/dev/null 2>&1; }}\nnft() {{ echo \"nft $*\" >> {d}/out; }}\nNFT=nft\ninterface_enabled() {{ [ $1 != eth1 ]; }}\ndistribute_load 0.9 ISP1 ISP2 ISP3\n",
            lib,
            d = dir.path().display()
        );
        for shell in ["sh", "busybox"] {
            let _ = std::fs::remove_file(dir.path().join("out"));
            let args: &[&str] = if shell == "busybox" { &["ash", "-c", &body] } else { &["-c", &body] };
            let o = match std::process::Command::new(shell).args(args).output() {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{} not run: {}", shell, e);
                    continue;
                }
            };
            assert!(o.status.success(), "{}: {}", shell, String::from_utf8_lossy(&o.stderr));
            let out = std::fs::read_to_string(dir.path().join("out")).unwrap();
            assert_eq!(
                out,
                "nft flush chain ip shorewallng mangle/.tISP1\n\
                 nft add rule ip shorewallng mangle/.tISP1 numgen random mod 2147483648 < 1656630218 counter meta mark set meta mark & 0xffff00ff | 0x100\n\
                 nft flush chain ip shorewallng mangle/.tISP2\n\
                 nft flush chain ip shorewallng mangle/.tISP3\n\
                 nft add rule ip shorewallng mangle/.tISP3 numgen random mod 2147483648 < 1932735283 counter meta mark set 3\n",
                "{}",
                shell
            );
        }
    }

    /// Every builtin chain of every table has its base chain, at the
    /// priority iptables registers it with.
    #[test]
    fn empty_conditions_go() {
        let cmd = |l: u32, s: &str| Line::Command(l, s.to_string());
        let mut lines = vec![cmd(0, "if [ -n \"$a\" ]; then"), cmd(1, "if [ -n \"$b\" ]; then"), cmd(1, "fi"), cmd(0, "fi"), cmd(0, "if x; then"), Line::Rule(1, rules::Body::default(), String::new()), cmd(0, "fi")];
        drop_empty_conditions(&mut lines);
        assert_eq!(lines.len(), 3);
        assert!(matches!(&lines[0], Line::Command(0, c) if c == "if x; then"));
    }

    /// Rules are merged in runs of rules at one shell level, with no
    /// command between them.
    #[test]
    fn merged_runs() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        let text = rules::Text { script: false, log_prefix_max: strings::LOG_PREFIX_MAX, bitwise: false, secmark: false };
        let mut sets = Sets::default();
        let rule = |level: u32, a: &str, sets: &mut Sets| {
            let r = crate::chains::Rule { matches: vec![Match::module("addrtype", format!("--dst-type {}", a))], jump: Some(crate::chains::Jump::J), target: Target::Drop, ..Default::default() };
            Line::Rule(level, rules::rule_body(&c, Table::Filter, &r, text, Place::default(), sets).unwrap(), String::new())
        };
        let cmd = |l: u32, s: &str| Line::Command(l, s.to_string());
        let lines = vec![
            rule(0, "BROADCAST", &mut sets),
            rule(0, "ANYCAST", &mut sets),
            cmd(0, "if [ -n \"$a\" ]; then"),
            rule(1, "MULTICAST", &mut sets),
            rule(1, "UNICAST", &mut sets),
            cmd(0, "fi"),
            rule(0, "BLACKHOLE", &mut sets),
            cmd(0, "echo x"),
            rule(0, "PROHIBIT", &mut sets),
        ];
        let got: Vec<String> = merge_lines(lines, false)
            .iter()
            .map(|l| match l {
                Line::Rule(level, b, _) => format!("{} {}", level, b.text),
                Line::Command(level, c) => format!("{} {}", level, c),
            })
            .collect();
        assert_eq!(
            got,
            [
                "0 fib daddr type { broadcast, anycast } counter drop",
                "0 if [ -n \"$a\" ]; then",
                "1 fib daddr type { multicast, unicast } counter drop",
                "0 fi",
                "0 fib daddr type blackhole counter drop",
                "0 echo x",
                "0 fib daddr type prohibit counter drop",
            ]
        );
    }

    /// The dynamic blacklist chain and accounting chains keep their rules.
    #[test]
    fn chains_whose_rules_are_merged() {
        use crate::chains::{AccountingChain, ChainKind, MangleChains};
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        let dynamic = c.new_standard_chain("dynamic").unwrap();
        let other = c.new_standard_chain("net-fw").unwrap();
        let acct = c.new_chain_of_kind(Table::Filter, "acctin", ChainKind::Accounting(AccountingChain { ipsec: String::new(), chainnumber: MangleChains::empty() })).unwrap();
        assert!(!merges_rules_of(Table::Filter, c.get(dynamic), false));
        assert!(!merges_rules_of(Table::Filter, c.get(dynamic), true));
        assert!(merges_rules_of(Table::Filter, c.get(other), false));
        assert!(!merges_rules_of(Table::Filter, c.get(acct), false));
        assert!(merges_rules_of(Table::Filter, c.get(acct), true));
        assert!(merges_rules_of(Table::Filter, c.get(c.find(Table::Filter, "INPUT").unwrap()), false));
    }

    #[test]
    fn base_chains() {
        assert_eq!(base_chain(Table::Raw, "PREROUTING"), Some(("filter", "prerouting", "raw")));
        assert_eq!(base_chain(Table::Raw, "OUTPUT"), Some(("filter", "output", "raw")));
        assert_eq!(base_chain(Table::Nat, "PREROUTING"), Some(("nat", "prerouting", "dstnat")));
        assert_eq!(base_chain(Table::Nat, "INPUT"), Some(("nat", "input", "srcnat")));
        assert_eq!(base_chain(Table::Nat, "OUTPUT"), Some(("nat", "output", "dstnat")));
        assert_eq!(base_chain(Table::Nat, "POSTROUTING"), Some(("nat", "postrouting", "srcnat")));
        for (b, hook) in [("PREROUTING", "prerouting"), ("INPUT", "input"), ("FORWARD", "forward"), ("POSTROUTING", "postrouting")] {
            assert_eq!(base_chain(Table::Mangle, b), Some(("filter", hook, "mangle")), "{}", b);
        }
        assert_eq!(base_chain(Table::Mangle, "OUTPUT"), Some(("route", "output", "mangle")));
        for (b, hook) in [("INPUT", "input"), ("FORWARD", "forward"), ("OUTPUT", "output")] {
            assert_eq!(base_chain(Table::Filter, b), Some(("filter", hook, "filter")), "{}", b);
        }
        assert_eq!(base_chain(Table::Filter, "PREROUTING"), None);
        assert_eq!(base_chain(Table::Raw, "INPUT"), None);
        assert_eq!(family_name(Family::Ipv4), "ip");
        assert_eq!(family_name(Family::Ipv6), "ip6");
    }
}
