// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The ruleset optimizer (Perl: Chains.pm `optimize_*`).
//!
//! Levels follow the `OPTIMIZE` bit mask: 4 removes short and empty chains, 8 combines
//! identical chains, 16 deletes duplicate rules and merges adjacent port and state rules.
//! The Perl code walks hashes in a random order in a few places; here chains are always
//! visited in name order (what Perl does under `--test`), so the output is deterministic.

use super::matches::OptKey;
use super::matchtypes::CtField;
use super::*;
use crate::config::values::Optimize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Chains that the optimizer leaves as they are, because something refers
/// to them by name after the compile:
///
/// * `logdrop`, `logreject` and `reject`: the dynamic blacklist commands
///   add rules to `dynamic` that jump to them;
/// * `dynamic`: the dynamic commands add rules to it, and the script saves
///   and restores its rules by name;
/// * `UPnP`, `forwardUPnP` and `MINIUPNPD-POSTROUTING`: miniupnpd adds its
///   rules to them, and `reload` saves those by chain name;
/// * `SHOREWALL` and the chains whose names start with `DOCKER` (see
///   [`KEPT_CHAIN_PREFIXES`]): Docker's chains, saved and restored by name.
///
/// From the first optimizer level on, such a chain is never renamed, never
/// combined with another chain (level 8 neither lets it absorb a chain with
/// the same rules nor lets another chain absorb it), never has its rules
/// moved into the chains that jump to it, and is never deleted (see
/// [`Chains::keep_special_chains`]). The optimizer may still change the
/// rules inside it (level 16), and the removal of the chains that nothing
/// jumps to, which runs before the optimizer, removes it as it removes any
/// other.
pub const KEPT_CHAINS: &[&str] = &["logdrop", "logreject", "reject", "dynamic", "UPnP", "forwardUPnP", "MINIUPNPD-POSTROUTING", "SHOREWALL"];

/// The name prefixes of the chains that the optimizer leaves as they are,
/// as [`KEPT_CHAINS`] lists names: Docker's chains (`DOCKER`,
/// `DOCKER-USER`, `DOCKER-INGRESS`, `DOCKER-ISOLATION*`).
pub const KEPT_CHAIN_PREFIXES: &[&str] = &["DOCKER"];

/// Is `name` the name of a chain that the optimizer leaves as it is
/// ([`KEPT_CHAINS`], [`KEPT_CHAIN_PREFIXES`])?
pub fn is_kept_chain(name: &str) -> bool {
    KEPT_CHAINS.contains(&name) || KEPT_CHAIN_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// What the optimizer needs to know about the configuration.
#[derive(Debug, Clone, Copy)]
pub struct OptConfig {
    /// The `OPTIMIZE` categories.
    pub optimize: Optimize,
    /// The `CONNTRACK_MATCH` capability.
    pub conntrack_match: bool,
    /// The `RENAME_COMBINED` option.
    pub rename_combined: bool,
}

/// Options that Perl's `%opttype` knows; every other match is a plain module match.
fn is_known_opt(m: &Match) -> bool {
    match m {
        Match::Header { .. } => true,
        Match::Conntrack { field, invert, .. } => *field == CtField::State && !invert,
        _ => matches!(m.module_name(), Some("policy" | "state" | "nfacct" | "recent" | "set" | "geoip" | "conntrack")),
    }
}

/// The state match: `-m conntrack --ctstate` or `-m state`.
fn is_state(m: &Match) -> bool {
    matches!(m, Match::Conntrack { field: CtField::State, invert: false, .. }) || m.module_name() == Some("state")
}

fn values_of(r: &Rule, name: &str) -> Vec<String> {
    r.matches.iter().filter(|m| m.key() == name).map(|m| m.value_text()).collect()
}

/// Perl: Chains.pm::port_count
fn port_count(p: &str) -> usize {
    p.chars().filter(|c| *c == ',' || *c == ':').count() + 1
}

/// The key of the `-m multiport` options.
fn multiport_key() -> OptKey {
    OptKey::Module("multiport".into())
}

/// A rule as Perl's rule hash: the options by key, with the rest of the
/// rule (Perl's other keys of the hash).
#[derive(Debug, PartialEq)]
struct KeyView<'a> {
    /// The options of each key, in order.
    opts: BTreeMap<OptKey, Vec<&'a Match>>,
    /// The key of each match, in order (Perl's `matches`), skipped keys
    /// included.
    order: Vec<OptKey>,
    target: &'a Target,
    jump: Option<Jump>,
    /// Perl's `mode`: CAT_MODE (false) or CMD_MODE (true).
    cmd_mode: bool,
    cmdlevel: u32,
    /// No matches.
    simple: bool,
    /// A key with more than one option.
    complex: bool,
    dhcp: bool,
    cmd: Option<&'a str>,
}

impl KeyView<'_> {
    /// The same rule but for the options of `except`, which `same` decides.
    fn same_but(&self, other: &KeyView, except: &OptKey, same: impl Fn() -> bool) -> bool {
        let rest = self.order == other.order
            && self.target == other.target
            && self.jump == other.jump
            && self.cmd_mode == other.cmd_mode
            && self.cmdlevel == other.cmdlevel
            && self.simple == other.simple
            && self.complex == other.complex
            && self.dhcp == other.dhcp
            && self.cmd == other.cmd;
        rest && self.opts.keys().eq(other.opts.keys()) && self.opts.iter().all(|(k, v)| *v == other.opts[k] || (k == except && same()))
    }
}

/// The rule as Perl's hash keys and values, without the options of `skip`.
fn key_view<'a>(r: &'a Rule, skip: &[OptKey]) -> KeyView<'a> {
    let mut opts: BTreeMap<OptKey, Vec<&Match>> = BTreeMap::new();
    let mut complex = false;
    for mt in &r.matches {
        let e = opts.entry(mt.opt_key()).or_default();
        complex |= !e.is_empty();
        e.push(mt);
    }
    for k in skip {
        opts.remove(k);
    }
    KeyView {
        opts,
        order: r.matches.iter().map(|x| x.opt_key()).collect(),
        target: &r.target,
        jump: r.jump,
        cmd_mode: r.cmd.is_some() || r.cmdlevel > 0,
        cmdlevel: r.cmdlevel,
        simple: r.matches.is_empty(),
        complex,
        dhcp: r.dhcp,
        cmd: r.cmd.as_deref(),
    }
}

fn is_cat_mode(r: &Rule) -> bool {
    r.cmd.is_none() && r.cmdlevel == 0
}

/// What the optimizer compares to find duplicate rules and identical
/// chains (Perl: the text of irule_to_string): a command as it is, or each
/// match with every option of its key, the jump and the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RuleDigest {
    Cmd(String),
    Rule {
        matches: Vec<(OptKey, Vec<Match>)>,
        /// The jump and the target, when there is a target.
        target: Option<(Jump, Target)>,
        comment: String,
    },
}

/// Perl: irule_to_string (`with_comment`: irule_to_string1).
pub(super) fn rule_digest(r: &Rule, with_comment: bool) -> RuleDigest {
    if let Some(c) = &r.cmd {
        return RuleDigest::Cmd(c.clone());
    }
    let matches = r
        .matches
        .iter()
        .filter(|m| !m.is_control())
        .map(|m| {
            let key = m.opt_key();
            let all = r.matches.iter().filter(|x| x.opt_key() == key).cloned().collect();
            (key, all)
        })
        .collect();
    let target = (!r.target.is_empty()).then(|| (if r.jump == Some(Jump::G) { Jump::G } else { Jump::J }, r.target.clone()));
    let comment = if with_comment { r.comment.clone() } else { String::new() };
    RuleDigest::Rule { matches, target, comment }
}

/// The first option of the module `module`, unless it is text without
/// arguments.
fn module_opt<'a>(r: &'a Rule, module: &str) -> Option<&'a Match> {
    r.matches.iter().find(|m| m.module_name() == Some(module)).filter(|m| !matches!(m, Match::Module { args, .. } if args.is_empty()))
}

/// The header option `a` is `b` or `b` with more after it (Perl: the words
/// of `a`'s value are the first words of `b`'s).
fn header_prefix(a: &Match, b: &Match) -> bool {
    let (Match::Header { invert: i1, value: v1, tcp: t1, .. }, Match::Header { invert: i2, value: v2, tcp: t2, .. }) = (a, b) else {
        return false;
    };
    let w1: Vec<&str> = v1.split_whitespace().collect();
    let w2: Vec<&str> = v2.split_whitespace().collect();
    if w1.is_empty() && t1.is_empty() && !i1 {
        return true;
    }
    if i1 != i2 {
        return false;
    }
    if t1.is_empty() {
        w1.len() <= w2.len() && w1[..] == w2[..w1.len()]
    } else {
        // TCP tests follow a value of one word
        w1 == w2 && t2.starts_with(t1)
    }
}

/// Perl: Chains.pm::compatible
fn compatible(r1: &Rule, r2: &Rule) -> bool {
    for o in Header::ALL {
        let find = |r: &'_ Rule| r.matches.iter().find(|m| m.header_opt() == Some(o)).cloned();
        if let (Some(h1), Some(h2)) = (find(r1), find(r2)) {
            if h1 != h2 && !header_prefix(&h1, &h2) {
                return false;
            }
        }
    }
    if let (Some(p1), Some(p2)) = (module_opt(r1, "policy"), module_opt(r2, "policy")) {
        if p1 != p2 {
            return false;
        }
    }
    let ports = |r: &Rule| r.matches.iter().any(|m| matches!(m.header_opt(), Some(Header::Dport | Header::Sport)));
    let multiport = |r: &Rule| r.matches.iter().any(|m| m.opt_key() == multiport_key());
    let ports2 = ports(r2) || multiport(r2);
    let ports1 = ports(r1);
    !((multiport(r1) && ports2) || (multiport(r2) && ports1))
}

/// Perl: Chains.pm::set_rule_option (the KLUDGEFREE form)
fn set_rule_option(r: &mut Rule, m: &Match, kludgefree: bool) {
    if is_state(m) {
        if let Some(x) = r.matches.iter_mut().find(|x| x.same_option(m)) {
            x.append(',', m);
            return;
        }
    } else if r.matches.iter().any(|x| x.same_option(m)) {
        if kludgefree {
            if r.matches.iter().any(|x| x == m) {
                return;
            }
        } else {
            // Without KLUDGEFREE an option can appear once only: values are joined.
            if let Some(x) = r.matches.iter_mut().find(|x| x.same_option(m)) {
                if x != m {
                    x.append(' ', m);
                }
            }
            return;
        }
    }
    r.matches.push(m.clone());
}

/// Merge `from` into `to`. Returns the target of the merged rule.
// Perl: Chains.pm::merge_rules
fn merge_rules(to: &mut Rule, from: &Rule, kludgefree: bool) {
    for o in Header::ALL {
        if let Some(fm) = from.matches.iter().find(|m| m.header_opt() == Some(o)) {
            match to.matches.iter_mut().find(|m| m.header_opt() == Some(o)) {
                Some(m) => *m = fm.clone(),
                None => to.matches.push(fm.clone()),
            }
        }
    }
    let generic: Vec<Match> = from.matches.iter().filter(|m| !is_known_opt(m) || matches!(m.module_name(), Some("nfacct" | "recent"))).cloned().collect();
    for m in &generic {
        set_rule_option(to, m, kludgefree);
    }
    for state in [Match::module("state", ""), Match::state("")] {
        if !to.matches.iter().any(|m| m.same_option(&state)) {
            if let Some(fm) = from.matches.iter().find(|m| m.same_option(&state)) {
                set_rule_option(to, &fm.clone(), kludgefree);
            }
        }
    }
    for m in from.matches.iter().filter(|m| m.module_name() == Some("policy")) {
        set_rule_option(to, m, kludgefree);
    }
    for m in from.matches.iter().filter(|m| m.is_expensive()) {
        set_rule_option(to, m, kludgefree);
    }
    if to.comment.is_empty() {
        to.comment = from.comment.clone();
    }
    if !from.origin.is_empty() {
        to.origin = from.origin.clone();
    }
    to.target = from.target.clone();
    to.logprefix = from.logprefix;
    if to.jump.is_none() {
        to.jump = Some(Jump::J);
    }
}

// ---------------------------------------------------------------------------
// Level 16 helpers
// ---------------------------------------------------------------------------

/// Rules with these matches are not deleted as duplicates unless adjacent.
fn bad_match(m: &Match) -> bool {
    is_state(m) && m.module_name().is_none() || matches!(m.module_name(), Some("dscp" | "ecn" | "mark" | "set" | "tos" | "u32"))
}

/// Delete duplicate rules from a chain.
// Perl: Chains.pm::delete_duplicates
fn delete_duplicates(rules: Vec<Rule>) -> Vec<Rule> {
    let digests: Vec<RuleDigest> = rules.iter().map(|r| rule_digest(r, false)).collect();
    let mut keep = vec![true; rules.len()];
    for base in (0..rules.len()).rev() {
        let b = &rules[base];
        if !is_cat_mode(b) || b.target.is_empty() {
            continue;
        }
        let bad_key = b.matches.iter().any(bad_match);
        let mut adjacent: i64 = 1;
        let mut duplicate = false;
        let mut n = base;
        while n > 0 {
            n -= 1;
            let r = &rules[n];
            if !is_cat_mode(r) {
                break;
            }
            if digests[n] == digests[base] {
                if adjacent <= 0 && bad_key {
                    break;
                }
                duplicate = true;
                adjacent += 1;
            }
            adjacent -= 1;
        }
        if duplicate {
            keep[base] = false;
        }
    }
    rules.into_iter().zip(keep).filter(|(_, k)| *k).map(|(r, _)| r).collect()
}

/// The destination ports of a rule, from `--dport` or multiport
/// `--dports`, as a comma-separated list; empty when the rule has none, or
/// when the port match has other options after the ports (`--dport 81 !
/// --tcp-flags FIN,SYN,RST,ACK SYN`): those cannot go into a port list, so
/// such a rule is never merged.
fn get_dports(r: &Rule) -> String {
    let ports = dport_text(r);
    if ports.contains(char::is_whitespace) {
        return String::new();
    }
    ports
}

fn dport_text(r: &Rule) -> String {
    if let Some(p) = r.header(Header::Dport) {
        if !p.is_empty() {
            return p;
        }
    }
    let mut ports = String::new();
    for v in values_of(r, "multiport") {
        if let Some(rest) = v.strip_prefix("--dports ") {
            if !ports.is_empty() {
                ports.push(',');
            }
            ports.push_str(rest);
        }
    }
    ports
}

fn get_multi_sports(r: &Rule) -> String {
    let mut ports = String::new();
    for v in values_of(r, "multiport") {
        if let Some(rest) = v.strip_prefix("--sports ") {
            if !ports.is_empty() {
                ports.push(',');
            }
            ports.push_str(rest);
        }
    }
    ports
}

/// Merge the comments of two adjacent rules. Returns false if the rule can't be combined.
fn merge_comment(comment: &mut String, last: &mut String, comment2: &str) -> bool {
    let mut c2 = comment2.to_string();
    if !c2.is_empty() {
        if !comment.is_empty() {
            if c2 != *last {
                comment.push_str(", ");
                comment.push_str(&c2);
            }
        } else {
            *comment = "Others and ".into();
            if comment.len() + c2.len() > 255 {
                return false;
            }
            comment.push_str(&c2);
        }
        *last = c2;
    } else {
        if !comment.is_empty() {
            c2 = " and others".into();
            if c2 != *last {
                if comment.len() + c2.len() > 255 {
                    return false;
                }
                comment.push_str(&c2);
            }
        }
        *last = c2;
    }
    true
}

/// Combine adjacent rules that differ only in their destination ports.
// Perl: Chains.pm::combine_dports
fn combine_dports(rules: Vec<Rule>) -> Vec<Rule> {
    let mut out: Vec<Rule> = Vec::new();
    let mut it = rules.into_iter();
    let mut next_base = it.next();
    while let Some(mut base) = next_base.take() {
        let mut carry: Option<Rule> = None;
        let ports1 = get_dports(&base);
        if !ports1.is_empty() {
            let proto = base.header(Header::Proto).unwrap_or_default();
            let skip = [OptKey::Header(Header::Dport), OptKey::Module("comment".into())];
            let keys1 = key_view(&base, &skip);
            let mut ports: Vec<String> = ports1.split(',').map(str::to_string).collect();
            let mut count = port_count(&ports1);
            let origports = ports.len();
            let mut comment = base.comment.clone();
            let mut lastcomment = comment.clone();
            let multi_sports = get_multi_sports(&base);
            let mut origin = base.origin.clone();
            let mut lastorigin = origin.clone();
            for rule in it.by_ref() {
                if count >= 15 {
                    carry = Some(rule);
                    break;
                }
                let ports2 = get_dports(&rule);
                if ports2.is_empty() || rule.header(Header::Proto).unwrap_or_default() != proto {
                    carry = Some(rule);
                    break;
                }
                let comment2 = rule.comment.clone();
                let origin2 = rule.origin.clone();
                if comment2 != lastcomment && comment.len() + comment2.len() > 253 {
                    carry = Some(rule);
                    break;
                }
                let keys2 = key_view(&rule, &skip);
                if !keys1.same_but(&keys2, &multiport_key(), || multi_sports == get_multi_sports(&rule)) {
                    carry = Some(rule);
                    break;
                }
                if ports1 == ports2 {
                    continue;
                }
                count += port_count(&ports2);
                if count > 15 {
                    carry = Some(rule);
                    break;
                }
                if !merge_comment(&mut comment, &mut lastcomment, &comment2) {
                    carry = Some(rule);
                    break;
                }
                if !origin2.is_empty() {
                    if !origin.is_empty() {
                        if origin2 != lastorigin {
                            origin.push_str(", ");
                            origin.push_str(&origin2);
                        }
                    } else {
                        origin = format!("Others and {}", origin2);
                    }
                    lastorigin = origin2;
                } else {
                    if !origin.is_empty() {
                        let o2 = " and others".to_string();
                        if o2 != lastorigin {
                            origin.push_str(&o2);
                        }
                    }
                    lastorigin = " and others".into();
                }
                ports.extend(ports2.split(',').map(str::to_string));
            }
            if ports.len() > origports {
                let is_ports = |m: &Match| m.header_opt() == Some(Header::Dport) || m.module_name() == Some("multiport");
                let pos = base.matches.iter().position(is_ports).unwrap_or(base.matches.len());
                let mut newm: Vec<Match> = Vec::new();
                if !multi_sports.is_empty() {
                    newm.push(Match::module("multiport", format!("--sports {}", multi_sports)));
                }
                newm.push(Match::module("multiport", format!("--dports {}", ports.join(","))));
                let mut matches: Vec<Match> = Vec::new();
                for (i, m) in base.matches.iter().enumerate() {
                    if i == pos {
                        matches.extend(newm.iter().cloned());
                    }
                    if !is_ports(m) {
                        matches.push(m.clone());
                    }
                }
                if pos >= base.matches.len() {
                    matches.extend(newm);
                }
                base.matches = matches;
                if !comment.is_empty() {
                    base.comment = comment;
                }
                if !origin.is_empty() {
                    base.origin = origin;
                }
            }
        }
        out.push(base);
        next_base = match carry {
            Some(r) => Some(r),
            None => it.next(),
        };
    }
    out
}

fn get_conntrack(r: &Rule) -> String {
    r.ctstate().unwrap_or_default()
}

/// Combine adjacent rules that differ only in their connection states.
// Perl: Chains.pm::combine_states
fn combine_states(rules: Vec<Rule>) -> Vec<Rule> {
    let mut out: Vec<Rule> = Vec::new();
    let mut it = rules.into_iter();
    let mut next_base = it.next();
    while let Some(mut base) = next_base.take() {
        let mut carry: Option<Rule> = None;
        let ct1 = get_conntrack(&base);
        if !ct1.is_empty() {
            let skip = [OptKey::Module("comment".into()), OptKey::Conntrack(CtField::State, false)];
            let keys1 = key_view(&base, &skip);
            let mut states: Vec<String> = ct1.split(',').map(str::to_string).collect();
            let origstates = states.len();
            let mut comment = base.comment.clone();
            let mut lastcomment = comment.clone();
            for rule in it.by_ref() {
                let ct2 = get_conntrack(&rule);
                if ct2.is_empty() {
                    carry = Some(rule);
                    break;
                }
                let comment2 = rule.comment.clone();
                if comment2 != lastcomment && comment.len() + comment2.len() > 253 {
                    carry = Some(rule);
                    break;
                }
                let keys2 = key_view(&rule, &skip);
                if keys1 != keys2 {
                    carry = Some(rule);
                    break;
                }
                if !merge_comment(&mut comment, &mut lastcomment, &comment2) {
                    carry = Some(rule);
                    break;
                }
                for s in ct2.split(',') {
                    if !states.iter().any(|x| x == s) {
                        states.push(s.to_string());
                    }
                }
            }
            if states.len() > origstates {
                if let Some(Match::Conntrack { value, .. }) = base.matches.iter_mut().find(|m| is_state(m) && m.module_name().is_none()) {
                    *value = states.join(",");
                }
                if !comment.is_empty() {
                    base.comment = comment;
                }
            }
        }
        out.push(base);
        next_base = match carry {
            Some(r) => Some(r),
            None => it.next(),
        };
    }
    out
}

impl Chains {
    /// The chains that jump to `id`, in the order of its reference table.
    fn referrers(&self, id: ChainId) -> Vec<ChainId> {
        self.arena[id].references.keys().copied().collect()
    }

    fn chain_digest(&self, id: ChainId) -> Vec<RuleDigest> {
        self.arena[id].rules.iter().map(|r| rule_digest(r, true)).collect()
    }

    /// Delete the jumps in `from` that refer to `to`.
    // Perl: Chains.pm::delete_jumps
    pub fn delete_jumps(&mut self, from: ChainId, to: ChainId) {
        let toname = self.arena[to].name.clone();
        let mut refs = self.arena[to].references.get(&from).copied().unwrap_or(0);
        if self.arena[from].referenced {
            let rules = &mut self.arena[from].rules;
            let mut i = 0;
            while i < rules.len() {
                if rules[i].target.name() == toname {
                    rules.remove(i);
                    refs = refs.saturating_sub(1);
                    if refs == 0 {
                        break;
                    }
                    continue;
                }
                i += 1;
            }
        }
        self.arena[to].references.shift_remove(&from);
        if self.arena[to].rules.is_empty() {
            self.arena[to].referenced = false;
        }
    }

    /// Delete the references to an empty chain.
    // Perl: Chains.pm::delete_references
    fn delete_references(&mut self, to: ChainId) {
        for from in self.referrers(to) {
            self.delete_jumps(from, to);
        }
    }

    /// Append the rules of `chain1` to `chain2`, replacing the jump to `chain1` at the end of `chain2`.
    // Perl: Chains.pm::copy_rules
    pub fn copy_rules(&mut self, chain1: ChainId, chain2: ChainId, nojump: bool) {
        let table = self.arena[chain1].table;
        let rules1 = self.arena[chain1].rules.clone();
        if !nojump {
            self.arena[chain2].rules.pop();
        }
        for r in &rules1 {
            if !r.target.is_empty() {
                if let Some(t) = self.find(table, r.target.name()) {
                    *self.arena[t].references.entry(chain2).or_insert(0) += 1;
                }
            }
        }
        self.arena[chain2].rules.extend(rules1);
        if !nojump {
            let mut zero = false;
            if let Some(n) = self.arena[chain1].references.get_mut(&chain2) {
                *n = n.saturating_sub(1);
                zero = *n == 0;
            }
            if zero {
                self.arena[chain1].references.shift_remove(&chain2);
                if self.arena[chain1].references.is_empty() {
                    self.delete_chain_and_references(chain1);
                }
            }
        }
    }

    // Perl: Chains.pm::conditionally_copy_rules
    fn conditionally_copy_rules(&mut self, chain: ChainId, basictarget: &str) -> bool {
        let table = self.arena[chain].table;
        match self.find(table, basictarget) {
            Some(t) if !self.arena[t].optflags.contains(OptFlags::DONT_MOVE) => {
                self.arena[chain].rules.clear();
                self.copy_rules(t, chain, false);
                true
            }
            _ => false,
        }
    }

    /// Replace jumps to `chain` with jumps to `with`'s target (and target
    /// options, comment and origin, where `with` has them).
    // Perl: Chains.pm::replace_references
    fn replace_references(&mut self, chain: ChainId, with: &Rule, digests: Option<&mut HashMap<ChainId, Vec<RuleDigest>>>) {
        let (comment, origin) = (with.comment.as_str(), with.origin.as_str());
        let with_options = with.target.has_options();
        let table = self.arena[chain].table;
        let name = self.arena[chain].name.clone();
        let targetref = self.find(table, with.target.name());
        let mut digests = digests;
        for from in self.referrers(chain) {
            if self.arena[from].referenced {
                let mut adds = 0;
                for r in self.arena[from].rules.iter_mut() {
                    if r.target.name() == name {
                        // the target of `with`, and its options when it has
                        // any (the rule keeps its own otherwise)
                        if with_options {
                            r.target = with.target.clone();
                            r.logprefix = with.logprefix;
                        } else {
                            r.target = r.target.renamed(with.target.name());
                        }
                        if r.comment.is_empty() {
                            r.comment = comment.to_string();
                        }
                        if !origin.is_empty() {
                            r.origin = origin.to_string();
                        }
                        if targetref.is_some() {
                            adds += 1;
                        } else {
                            r.jump = Some(Jump::J);
                        }
                    }
                }
                if let Some(t) = targetref {
                    for _ in 0..adds {
                        self.add_reference(from, t);
                    }
                }
                if let Some(d) = digests.as_deref_mut() {
                    let s = self.chain_digest(from);
                    d.insert(from, s);
                }
                self.arena[chain].references.shift_remove(&from);
            }
        }
        if let Some(t) = targetref {
            self.arena[t].references.shift_remove(&chain);
        }
        self.delete_chain(chain);
    }

    /// Replace jumps to `chain` with the single rule it contains, merging matches.
    // Perl: Chains.pm::replace_references1
    fn replace_references1(&mut self, chain: ChainId, rule: &Rule) -> usize {
        let table = self.arena[chain].table;
        let name = self.arena[chain].name.clone();
        let target = rule.target.name().to_string();
        let mut delete = true;
        let mut count = 0;
        for from in self.referrers(chain) {
            let mut skipped = 0;
            if self.arena[from].referenced {
                for i in 0..self.arena[from].rules.len() {
                    if self.arena[from].rules[i].target.name() != name {
                        continue;
                    }
                    if compatible(&self.arena[from].rules[i], rule) {
                        let mut to = self.arena[from].rules[i].clone();
                        merge_rules(&mut to, rule, self.kludgefree);
                        let tref = self.find(table, to.target.name());
                        if tref.is_none() {
                            to.jump = Some(Jump::J);
                        }
                        self.arena[from].rules[i] = to;
                        if let Some(t) = tref {
                            self.add_reference(from, t);
                            self.delete_reference(from, chain);
                        }
                        count += 1;
                    } else {
                        skipped += 1;
                    }
                }
            }
            if skipped > 0 {
                delete = false;
            } else if let Some(t) = self.find(table, &target) {
                self.arena[t].references.shift_remove(&chain);
            }
        }
        if delete {
            self.delete_chain(chain);
        }
        count
    }

    /// Delete redundant ACCEPT rules from the end of a policy chain whose policy is ACCEPT.
    // Perl: Chains.pm::optimize_chain
    pub fn optimize_chain(&mut self, id: ChainId) {
        if !self.arena[id].referenced {
            return;
        }
        let mut count = 0;
        let lastrule = self.arena[id].rules.pop();
        while self.arena[id].rules.last().map(|r| r.target.name() == "ACCEPT").unwrap_or(false) {
            self.arena[id].rules.pop();
            count += 1;
        }
        if !self.arena[id].rules.is_empty() {
            if let Some(l) = lastrule {
                self.arena[id].rules.push(l);
            }
        } else if self.arena[id].is_builtin() {
            self.set_builtin_policy(id, "ACCEPT");
        } else {
            // The chain is now empty -- change all references to ACCEPT
            let name = self.arena[id].name.clone();
            let _ = count;
            for from in self.referrers(id) {
                for r in self.arena[from].rules.iter_mut() {
                    if r.target.name() == name {
                        r.target = r.target.renamed("ACCEPT");
                        r.jump = Some(Jump::J);
                    }
                }
            }
            self.delete_chain(id);
        }
    }

    // Perl: Chains.pm::optimize_level4
    fn optimize_level4(&mut self, table: Table, terminating: &mut HashSet<String>) -> u32 {
        let mut passes = 0;
        let mut progress = true;
        while progress {
            progress = false;
            passes += 1;
            for c in self.referenced_sorted(table) {
                let optflags = self.arena[c].optflags;
                if !optflags.contains(OptFlags::DONT_DELETE) && self.arena[c].references.is_empty() {
                    if self.arena[c].referenced {
                        self.delete_chain_and_references(c);
                    }
                    continue;
                }
                if !self.arena[c].referenced || optflags.contains(OptFlags::DONT_OPTIMIZE) {
                    continue;
                }
                let numrules = self.arena[c].rules.len();
                if numrules == 0 {
                    if self.arena[c].is_builtin() || self.arena[c].references.is_empty() {
                        self.arena[c].optflags |= OptFlags::DONT_OPTIMIZE;
                    } else {
                        self.delete_references(c);
                        progress = true;
                    }
                    continue;
                }
                let name = self.arena[c].name.clone();
                let lastref = self.arena[c].rules[numrules - 1].clone();
                if !optflags.contains(OptFlags::RETURNS) && !terminating.contains(&name) && (terminating.contains(lastref.target.name()) || lastref.jump == Some(Jump::G)) {
                    terminating.insert(name.clone());
                    progress = true;
                }
                if numrules == 1 {
                    let first = lastref;
                    if first.simple() && first.cmd.is_none() && !first.target.is_empty() {
                        if self.arena[c].is_builtin() {
                            if self.conditionally_copy_rules(c, first.target.name()) {
                                progress = true;
                            } else {
                                self.arena[c].optflags |= OptFlags::DONT_OPTIMIZE;
                            }
                        } else if first.target.name() == "RETURN" {
                            self.delete_chain_and_references(c);
                            progress = true;
                        } else {
                            self.replace_references(c, &first, None);
                            progress = true;
                        }
                    } else if !first.target.is_empty() && first.cmd.is_none() {
                        if first.target.name() == "RETURN" {
                            self.delete_chain_and_references(c);
                            progress = true;
                        } else if self.arena[c].is_builtin() || !self.kludgefree {
                            // This case requires a new rule merging algorithm; ignore the chain from now on.
                            self.arena[c].optflags |= OptFlags::DONT_OPTIMIZE;
                        } else if !self.arena[c].optflags.contains(OptFlags::DONT_MOVE) && self.replace_references1(c, &first) > 0 {
                            progress = true;
                        }
                    }
                } else {
                    // Chain has more than one rule. If the last rule is a simple jump, delete
                    // all immediately preceding rules that have the same target.
                    let mut lastref = lastref;
                    if lastref.target.name() == "RETURN" {
                        self.arena[c].rules.pop();
                        lastref = self.arena[c].rules.last().cloned().unwrap_or_default();
                        progress = true;
                    }
                    if lastref.simple() && lastref.cmd.is_none() && !lastref.target.is_empty() && !lastref.target.has_options() {
                        let target = lastref.target.name().to_string();
                        let mut count = 0;
                        let rules = &mut self.arena[c].rules;
                        rules.pop();
                        while let Some(r1) = rules.last() {
                            if r1.target.name() != target || r1.target.has_options() || r1.module("nfacct").is_some() || r1.module("recent").is_some() {
                                break;
                            }
                            rules.pop();
                            progress = true;
                            count += 1;
                        }
                        let builtin = self.arena[c].is_builtin();
                        if !self.arena[c].rules.is_empty() || !builtin || !matches!(target.as_str(), "ACCEPT" | "DROP" | "REJECT") {
                            self.arena[c].rules.push(lastref);
                        } else {
                            self.set_builtin_policy(c, &target);
                            count += 1;
                        }
                        let _ = count;
                    }
                }
            }
        }

        // Chains that end in an unconditional jump take over the target's rules when the
        // target is short or has a single reference.
        progress = true;
        while progress {
            progress = false;
            passes += 1;
            let chains: Vec<ChainId> = self.table(table).values().copied().filter(|id| self.arena[*id].referenced).collect();
            for c in chains {
                let last = match self.arena[c].rules.last() {
                    Some(r) if r.simple() && r.cmd.is_none() => r.target.name().to_string(),
                    _ => continue,
                };
                if let Some(t) = self.find(table, &last) {
                    if t != c && !self.arena[t].optflags.contains(OptFlags::DONT_MOVE) && (self.arena[t].references.len() < 2 || self.arena[t].rules.len() < 4) {
                        self.copy_rules(t, c, false);
                        progress = true;
                    }
                }
            }
        }

        // Short chains with a single reference are folded into the referring chain.
        let chains: Vec<ChainId> = self
            .referenced_sorted(table)
            .into_iter()
            .filter(|id| {
                let c = &self.arena[*id];
                c.optflags.is_empty() && c.rules.len() < 4 && c.references.len() == 1
            })
            .collect();
        if !chains.is_empty() {
            passes += 1;
            for c in chains {
                let name = self.arena[c].name.clone();
                let mut sources: Vec<ChainId> = self.arena[c].references.keys().copied().collect();
                sources.sort_by(|a, b| self.arena[*a].name.cmp(&self.arena[*b].name));
                for source in sources {
                    if self.arena[c].references.get(&source).copied() != Some(1) {
                        continue;
                    }
                    let pos = self.arena[source].rules.iter().position(|r| r.simple() && r.target.name() == name);
                    if let Some(pos) = pos {
                        let moved: Vec<Rule> = std::mem::take(&mut self.arena[c].rules);
                        let targets: Vec<String> = moved.iter().map(|r| r.target.name().to_string()).collect();
                        self.arena[source].rules.splice(pos..pos + 1, moved);
                        for t in targets {
                            if t.is_empty() {
                                continue;
                            }
                            if let Some(tid) = self.find(table, &t) {
                                self.add_reference(source, tid);
                                self.delete_reference(c, tid);
                            }
                        }
                        self.arena[c].references.shift_remove(&source);
                        self.delete_chain(c);
                        break;
                    }
                }
            }
        }
        passes
    }

    // Perl: Chains.pm::optimize_level8
    //
    // Unlike Perl, a chain absorbed in a round is gone: it absorbs nothing
    // and is not absorbed again, so every jump, policy chain and record
    // entry ends on the one chain that holds the rules, and only chains
    // that absorbed others are renamed. The jumps of an absorbed chain no
    // longer count in the references of their targets. The chains that
    // `is_kept_chain` names take no part (5.2.9 combined and renamed them
    // too).
    fn optimize_level8(&mut self, table: Table, mut passes: u32, rename_combined: bool) -> u32 {
        let ti = table.index();
        let mut progress = true;
        let mut chainseq = 0;
        let mut digests: HashMap<ChainId, Vec<RuleDigest>> = HashMap::new();
        // Perl's %renamed, kept for every table after the optimization
        // (rules_chain() follows the filter table's)
        self.renamed[ti].clear();
        while progress {
            let mut chains: Vec<ChainId> = self.table(table).values().copied().filter(|id| self.arena[*id].referenced && !self.arena[*id].rules.is_empty() && !self.arena[*id].is_builtin() && !is_kept_chain(&self.arena[*id].name)).collect();
            chains.sort_by(|a, b| {
                let n1 = &self.arena[*a].name;
                let n2 = &self.arena[*b].name;
                if n1.chars().next() == n2.chars().next() {
                    n1.cmp(n2)
                } else {
                    n2.cmp(n1)
                }
            });
            let mut rename: BTreeMap<String, &'static str> = BTreeMap::new();
            // absorbed chain -> the chain that absorbed it (by name and by id)
            let mut combined: BTreeMap<String, String> = BTreeMap::new();
            let mut absorbed: HashMap<ChainId, ChainId> = HashMap::new();
            progress = false;
            passes += 1;
            for &c in &chains {
                if let std::collections::hash_map::Entry::Vacant(e) = digests.entry(c) {
                    e.insert(self.chain_digest(c));
                }
            }
            for (i, &c) in chains.iter().enumerate() {
                if absorbed.contains_key(&c) {
                    continue;
                }
                let cands: Vec<ChainId> = chains[i + 1..].iter().copied().filter(|id| !absorbed.contains_key(id) && !self.arena[*id].optflags.contains(OptFlags::DONT_DELETE)).collect();
                for c1 in cands {
                    if digests.get(&c) != digests.get(&c1) {
                        continue;
                    }
                    progress = true;
                    let cname = self.arena[c].name.clone();
                    // c1's rules go away, and with them its jumps
                    let outgoing: Vec<ChainId> = self.arena[c1].rules.iter().filter_map(|r| self.find(table, r.target.name())).collect();
                    for t in outgoing {
                        self.arena[t].references.shift_remove(&c1);
                    }
                    self.replace_references(c1, &Rule { target: Target::read(&cname, ""), ..Default::default() }, Some(&mut digests));
                    if rename_combined && !cname.starts_with('~') && !cname.starts_with('%') {
                        rename.insert(cname.clone(), if self.arena[c].blacklistsection { "~blacklist" } else { "~comb" });
                    }
                    combined.insert(self.arena[c1].name.clone(), cname);
                    absorbed.insert(c1, c);
                    // Preserve the policy attributes in the combined chain
                    // (a chain with a policy chain is a rules chain)
                    let policy_of = |ch: &Chain| ch.as_rules().filter(|r| r.policychain.is_some()).map(|r| (r.policychain, r.policy.clone()));
                    if let Some((pc, p)) = policy_of(&self.arena[c]) {
                        if self.arena[c1].policychain().is_none() {
                            self.arena[c1].take_policy(pc, p);
                        }
                    } else if let Some((pc, p)) = policy_of(&self.arena[c1]) {
                        self.arena[c].take_policy(pc, p);
                    }
                }
            }
            if progress {
                // This round's renames: old name -> the name of the chain
                // that now holds the rules. A chain that absorbed others is
                // never absorbed in the same round, so one step is enough.
                let mut round: BTreeMap<String, String> = BTreeMap::new();
                for (oldname, prefix) in &rename {
                    let newname = format!("{}{}", prefix, chainseq);
                    chainseq += 1;
                    if let Some(id) = self.find(table, oldname) {
                        self.arena[id].name = newname.clone();
                        self.tables[ti].shift_remove(oldname);
                        self.tables[ti].insert(newname.clone(), id);
                    }
                    round.insert(oldname.clone(), newname);
                }
                for (old, comb) in &combined {
                    let target = round.get(comb).cloned().unwrap_or_else(|| comb.clone());
                    round.insert(old.clone(), target);
                }
                // Earlier rounds' entries follow this round's renames, so
                // every entry names a chain that holds rules.
                let record = &mut self.renamed[ti];
                for v in record.values_mut() {
                    if let Some(n) = round.get(v.as_str()) {
                        v.clone_from(n);
                    }
                }
                for (old, new) in &round {
                    record.insert(old.clone(), new.clone());
                }
                // Policy chains follow their chain to the one that absorbed
                // it (a rename keeps the chain and its id); rules follow the
                // new names.
                let ids: Vec<ChainId> = self.table(table).values().copied().collect();
                for id in ids {
                    if let ChainKind::Rules(r) = &mut self.arena[id].kind {
                        if let Some(to) = r.policychain.and_then(|pc| absorbed.get(&pc).copied()) {
                            r.policychain = Some(to);
                        }
                    }
                    // invariant: an absorbed chain jumps nowhere and is
                    // jumped to from nowhere
                    debug_assert!(!self.arena[id].references.keys().any(|k| absorbed.contains_key(k)), "chain {} referenced from an absorbed chain", self.arena[id].name);
                    let mut changed = false;
                    for r in self.arena[id].rules.iter_mut() {
                        if let Some(n) = round.get(r.target.name()) {
                            r.target = r.target.renamed(n);
                            changed = true;
                        }
                    }
                    if changed {
                        digests.remove(&id);
                    }
                }
            }
        }
        passes
    }

    // Perl: Chains.pm::optimize_level16
    //
    // The rules that a step deletes or merges into another no longer count
    // in the references of the chains they jumped to.
    fn optimize_level16(&mut self, table: Table, conntrack_match: bool) -> u32 {
        let chains = self.referenced_sorted(table);
        for &c in &chains {
            self.rewrite_rules(table, c, delete_duplicates);
        }
        for &c in &chains {
            self.rewrite_rules(table, c, combine_dports);
        }
        if conntrack_match {
            for &c in &chains {
                self.rewrite_rules(table, c, combine_states);
            }
        }
        0
    }

    /// Replace the rules of chain `c` with `f` of them, and lower the
    /// references of the chains that the rules `f` dropped jumped to.
    fn rewrite_rules(&mut self, table: Table, c: ChainId, f: fn(Vec<Rule>) -> Vec<Rule>) {
        let rules = std::mem::take(&mut self.arena[c].rules);
        let before = self.jump_counts(table, &rules);
        self.arena[c].rules = f(rules);
        let after = self.jump_counts(table, &self.arena[c].rules);
        for (t, n) in before {
            for _ in after.get(&t).copied().unwrap_or(0)..n {
                self.drop_reference(Some(t), c);
            }
        }
    }

    /// The number of rules of `rules` that jump to each chain of `table`.
    fn jump_counts(&self, table: Table, rules: &[Rule]) -> HashMap<ChainId, u32> {
        let mut m = HashMap::new();
        for r in rules.iter().filter(|r| r.cmd.is_none() && !r.target.is_empty()) {
            if let Some(t) = self.find(table, r.target.name()) {
                *m.entry(t).or_insert(0) += 1;
            }
        }
        m
    }

    /// Mark the chains of `table` that [`is_kept_chain`] names so that
    /// levels 4 and 8 leave them as they are: DONT_DELETE (never deleted,
    /// never absorbed by another chain), DONT_MOVE (their rules are never
    /// copied into the chains that jump to them) and DONT_OPTIMIZE (never
    /// replaced by their only rule). Level 8 also leaves them out of its
    /// list, so that they absorb nothing either.
    pub fn keep_special_chains(&mut self, table: Table) {
        let ids: Vec<ChainId> = self.table(table).values().copied().filter(|id| is_kept_chain(&self.arena[*id].name)).collect();
        for id in ids {
            self.arena[id].optflags |= OptFlags::DONT_DELETE | OptFlags::DONT_MOVE | OptFlags::DONT_OPTIMIZE;
        }
    }

    /// Optimize every table listed in `tables`.
    // Perl: Chains.pm::optimize_ruleset
    pub fn optimize_ruleset(&mut self, tables: &[Table], cfg: OptConfig) {
        let mut terminating: HashSet<String> = self.terminating.iter().cloned().collect();
        for &t in tables {
            self.keep_special_chains(t);
            let mut passes = 0;
            if cfg.optimize.contains(Optimize::SHORT_CHAINS) {
                passes = self.optimize_level4(t, &mut terminating);
            }
            if cfg.optimize.contains(Optimize::MULTIPORT) {
                passes = self.optimize_level16(t, cfg.conntrack_match);
            }
            let savepasses = passes;
            if cfg.optimize.contains(Optimize::MERGE_CHAINS) {
                passes = self.optimize_level8(t, passes, cfg.rename_combined);
            }
            if cfg.optimize.contains(Optimize::MULTIPORT) && passes > savepasses + 1 {
                self.optimize_level16(t, cfg.conntrack_match);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::Family;

    fn chains() -> Chains {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c
    }

    fn cfg(optimize: Optimize) -> OptConfig {
        OptConfig { optimize, conntrack_match: true, rename_combined: true }
    }

    fn texts(c: &Chains, name: &str) -> Vec<String> {
        let id = c.find(Table::Filter, name).unwrap();
        c.get(id).rules.iter().map(|r| crate::chains::emit::format_rule(c.get(id), r, crate::chains::heredoc::Quote::Raw)).collect()
    }

    /// The typed test of a header option's value against another is the
    /// word by word test of their text.
    #[test]
    fn header_prefix_is_the_word_prefix_of_the_text() {
        let values = ["", "6", "! 6", "tcp", "6 --syn", "6 ! --syn", "6 --syn --sport 0", "6 --tcp-flags SYN,RST SYN", "6 --tcp-flags SYN,RST SYN --syn", "81", "81 ! --tcp-flags FIN,SYN,RST,ACK SYN", "1.2.3.4 5.6.7.8", "1.2.3.4"];
        for a in values {
            for b in values {
                let (ma, mb) = (Match::p(a), Match::p(b));
                let (ta, tb) = (ma.value_text(), mb.value_text());
                let (wa, wb): (Vec<&str>, Vec<&str>) = (ta.split_whitespace().collect(), tb.split_whitespace().collect());
                let text = wa.len() <= wb.len() && wa[..] == wb[..wa.len()];
                assert_eq!(header_prefix(&ma, &mb), text, "{:?} {:?}", a, b);
            }
        }
    }

    #[test]
    fn empty_chain_references_are_deleted() {
        let mut c = chains();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        let e = c.new_standard_chain("empty").unwrap();
        c.add_ijump(input, Jump::J, e, vec![Match::i("eth0")]).unwrap();
        c.add_ijump(input, Jump::J, "ACCEPT", vec![Match::i("lo")]).unwrap();
        c.optimize_level0();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
        assert_eq!(texts(&c, "INPUT"), vec!["-A INPUT -i lo -j ACCEPT"]);
        assert!(!c.get(e).referenced);
    }

    #[test]
    fn single_simple_jump_chain_is_replaced_by_its_target() {
        let mut c = chains();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        let a = c.new_standard_chain("a").unwrap();
        c.add_ijump(a, Jump::J, "DROP", vec![]).unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
        c.add_ijump(input, Jump::J, "ACCEPT", vec![Match::i("lo")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
        assert_eq!(texts(&c, "INPUT"), vec!["-A INPUT -i eth0 -j DROP", "-A INPUT -i lo -j ACCEPT"]);
    }

    #[test]
    fn trailing_rules_with_the_last_rules_target_are_deleted() {
        let mut c = chains();
        let fw = c.new_standard_chain("fw-net").unwrap();
        c.add_ijump(fw, Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
        c.add_ijump(fw, Jump::J, "DROP", vec![Match::p("tcp")]).unwrap();
        c.add_ijump(fw, Jump::J, "ACCEPT", vec![Match::p("icmp")]).unwrap();
        c.add_ijump(fw, Jump::J, "ACCEPT", vec![]).unwrap();
        let out = c.find(Table::Filter, "OUTPUT").unwrap();
        c.add_ijump(out, Jump::J, fw, vec![Match::o("eth0")]).unwrap();
        c.add_ijump(out, Jump::J, "ACCEPT", vec![]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
        // fw-net keeps its DROP rule and the final ACCEPT
        assert_eq!(texts(&c, "fw-net"), vec!["-A fw-net -p udp -j ACCEPT", "-A fw-net -p tcp -j DROP", "-A fw-net -j ACCEPT"]);
    }

    #[test]
    fn builtin_chain_with_only_a_policy_target_changes_policy() {
        let mut c = chains();
        let out = c.find(Table::Filter, "OUTPUT").unwrap();
        c.add_ijump(out, Jump::J, "ACCEPT", vec![Match::o("lo")]).unwrap();
        c.add_ijump(out, Jump::J, "ACCEPT", vec![]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
        assert!(c.get(out).rules.is_empty());
        assert_eq!(c.get(out).policy(), Some("ACCEPT"));
    }

    #[test]
    fn optimize_chain_deletes_redundant_accepts() {
        let mut c = chains();
        let a = c.new_standard_chain("loc-net").unwrap();
        c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::state("ESTABLISHED,RELATED")]).unwrap();
        c.add_ijump(a, Jump::J, "ACCEPT", vec![]).unwrap();
        let fwd = c.find(Table::Filter, "FORWARD").unwrap();
        c.add_ijump(fwd, Jump::J, a, vec![Match::o("eth0")]).unwrap();
        c.optimize_chain(a);
        assert!(!c.get(a).referenced);
        assert_eq!(texts(&c, "FORWARD"), vec!["-A FORWARD -o eth0 -j ACCEPT"]);
    }

    #[test]
    fn identical_chains_are_combined_and_renamed() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        let b = c.new_standard_chain("b").unwrap();
        for ch in [a, b] {
            c.add_ijump(ch, Jump::J, "DROP", vec![Match::p("tcp")]).unwrap();
            c.add_ijump(ch, Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
        }
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
        c.add_ijump(input, Jump::J, b, vec![Match::i("eth1")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::MERGE_CHAINS));
        let t = texts(&c, "INPUT");
        assert_eq!(t, vec!["-A INPUT -i eth0 -j ~comb0", "-A INPUT -i eth1 -j ~comb0"]);
        assert!(c.find(Table::Filter, "~comb0").is_some());
        assert!(!c.get(a).referenced);
        assert!(c.find(Table::Filter, "b").is_none());
    }

    #[test]
    fn duplicate_rules_are_deleted() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::p("tcp"), Match::dport("22")]).unwrap();
        c.add_ijump(a, Jump::J, "DROP", vec![Match::p("udp")]).unwrap();
        c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::p("tcp"), Match::dport("22")]).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth1")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::MULTIPORT));
        assert_eq!(texts(&c, "a"), vec!["-A a -p tcp --dport 22 -j ACCEPT", "-A a -p udp -j DROP"]);
    }

    #[test]
    fn adjacent_port_rules_are_combined() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        for p in ["22", "80", "443"] {
            c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::p("tcp"), Match::dport(p)]).unwrap();
        }
        c.add_ijump(a, Jump::J, "DROP", vec![Match::p("udp")]).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth1")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::MULTIPORT));
        assert_eq!(texts(&c, "a"), vec!["-A a -p tcp -m multiport --dports 22,80,443 -j ACCEPT", "-A a -p udp -j DROP"]);
    }

    /// A port match followed by other options (the TPROXY rules' `--dport
    /// 81 ! --tcp-flags ...`) is not merged: the options would end up
    /// inside the port list.
    #[test]
    fn port_rules_with_more_options_are_not_combined() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        for p in ["81", "82"] {
            c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::p("6"), Match::dport(format!("{} ! --tcp-flags FIN,SYN,RST,ACK SYN", p))]).unwrap();
        }
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::MULTIPORT));
        assert_eq!(
            texts(&c, "a"),
            vec!["-A a -p 6 --dport 81 ! --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT", "-A a -p 6 --dport 82 ! --tcp-flags FIN,SYN,RST,ACK SYN -j ACCEPT"]
        );
    }

    /// The rules that level 16 deletes or merges no longer count in the
    /// references of the chains they jumped to.
    #[test]
    fn level16_lowers_the_references_of_the_rules_it_drops() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        let t = c.new_standard_chain("t").unwrap();
        c.add_ijump(t, Jump::J, "ACCEPT", vec![]).unwrap();
        let u = c.new_standard_chain("u").unwrap();
        c.add_ijump(u, Jump::J, "DROP", vec![]).unwrap();
        // two duplicates of a jump to t, then three port rules to u and two
        // state rules to u
        c.add_ijump(a, Jump::J, t, vec![Match::p("udp")]).unwrap();
        c.add_ijump(a, Jump::J, t, vec![Match::p("udp")]).unwrap();
        for p in ["22", "80", "443"] {
            c.add_ijump(a, Jump::J, u, vec![Match::p("tcp"), Match::dport(p)]).unwrap();
        }
        c.add_ijump(a, Jump::J, u, vec![Match::state("INVALID")]).unwrap();
        c.add_ijump(a, Jump::J, u, vec![Match::state("UNTRACKED")]).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
        assert_eq!(c.get(t).references.get(&a), Some(&2));
        assert_eq!(c.get(u).references.get(&a), Some(&5));
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::MULTIPORT));
        assert_eq!(texts(&c, "a").len(), 3, "{:?}", texts(&c, "a"));
        assert_eq!(c.get(t).references.get(&a), Some(&1));
        assert_eq!(c.get(u).references.get(&a), Some(&2));
    }

    #[test]
    fn adjacent_state_rules_are_combined() {
        let mut c = chains();
        let b = c.new_standard_chain("b").unwrap();
        c.add_ijump(b, Jump::J, "DROP", vec![Match::state("INVALID")]).unwrap();
        c.add_ijump(b, Jump::J, "DROP", vec![Match::state("UNTRACKED")]).unwrap();
        c.add_ijump(b, Jump::J, "ACCEPT", vec![Match::p("tcp")]).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, b, vec![Match::i("eth0")]).unwrap();
        c.add_ijump(input, Jump::J, b, vec![Match::i("eth1")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::MULTIPORT));
        assert_eq!(texts(&c, "b"), vec!["-A b -m conntrack --ctstate INVALID,UNTRACKED -j DROP", "-A b -p tcp -j ACCEPT"]);
    }

    /// Level 4 leaves the chains that `is_kept_chain` names as they are,
    /// where it would otherwise (1) copy the rules of a chain that one
    /// chain ends by jumping to into that chain and delete it, (2) fold a
    /// short chain with one reference into the chain that jumps to it, and
    /// (3) replace the jumps to a chain of one simple rule by that rule.
    #[test]
    fn level4_leaves_kept_chains_alone() {
        for name in ["logdrop", "logreject", "reject", "dynamic", "UPnP", "forwardUPnP", "MINIUPNPD-POSTROUTING", "SHOREWALL", "DOCKER-USER"] {
            // (1) and (2): `a` ends with a simple jump to the kept chain,
            // which has two rules and only that reference
            let mut c = chains();
            let k = c.ensure_chain(Table::Filter, name).unwrap();
            c.get_mut(k).referenced = true;
            c.add_ijump(k, Jump::J, "DROP", vec![Match::p("tcp")]).unwrap();
            c.add_ijump(k, Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
            let a = c.new_standard_chain("a").unwrap();
            c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::p("icmp")]).unwrap();
            c.add_ijump(a, Jump::J, k, vec![]).unwrap();
            let input = c.find(Table::Filter, "INPUT").unwrap();
            c.add_ijump(input, Jump::J, a, vec![Match::i("eth0")]).unwrap();
            c.add_ijump(input, Jump::J, a, vec![Match::i("eth1")]).unwrap();
            c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
            assert!(c.get(k).referenced, "{}", name);
            assert_eq!(c.find(Table::Filter, name), Some(k));
            assert_eq!(texts(&c, name), vec![format!("-A {} -p tcp -j DROP", name), format!("-A {} -p udp -j ACCEPT", name)]);
            assert_eq!(texts(&c, "a"), vec!["-A a -p icmp -j ACCEPT".to_string(), format!("-A a -j {}", name)]);
            // (3): the kept chain has one simple rule
            let mut c = chains();
            let k = c.ensure_chain(Table::Filter, name).unwrap();
            c.get_mut(k).referenced = true;
            c.add_ijump(k, Jump::J, "DROP", vec![]).unwrap();
            let input = c.find(Table::Filter, "INPUT").unwrap();
            c.add_ijump(input, Jump::J, k, vec![Match::i("eth0")]).unwrap();
            c.add_ijump(input, Jump::J, k, vec![Match::i("eth1")]).unwrap();
            c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
            assert!(c.get(k).referenced, "{}", name);
            assert_eq!(texts(&c, name), vec![format!("-A {} -j DROP", name)]);
            assert_eq!(texts(&c, "INPUT"), vec![format!("-A INPUT -i eth0 -j {}", name), format!("-A INPUT -i eth1 -j {}", name)]);
        }
    }

    #[test]
    fn short_single_reference_chains_are_inlined() {
        let mut c = chains();
        let a = c.new_standard_chain("a").unwrap();
        c.add_ijump(a, Jump::J, "DROP", vec![Match::p("tcp")]).unwrap();
        c.add_ijump(a, Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        c.add_ijump(input, Jump::J, a, vec![]).unwrap();
        c.add_ijump(input, Jump::J, "REJECT", vec![Match::p("icmp")]).unwrap();
        c.optimize_ruleset(&[Table::Filter], cfg(Optimize::SHORT_CHAINS));
        assert!(texts(&c, "INPUT").len() >= 2);
        assert!(!c.get(a).referenced);
    }
}

#[cfg(test)]
#[path = "optimize_level8_tests.rs"]
mod level8_tests;
