// SPDX-License-Identifier: GPL-2.0-or-later
//! Tests of optimizer level 8 (combining identical chains): which chain
//! survives, where the jumps and the policy chains of the combined chains
//! go, the reference counts afterwards and the record of renamed chains.
//!
//! The expected values are worked out by hand from what level 8 is meant to
//! do, not taken from a run:
//!
//! * The chains of a table that are referenced, have rules and are not
//!   builtin are taken in level-8 order: by first character, highest first,
//!   and by name within one first character.
//! * A chain absorbs every later chain with the same rules, unless that
//!   chain is marked DONT_DELETE. The chains that `is_kept_chain` names
//!   take no part: they absorb nothing and nothing absorbs them. A chain that has been absorbed is gone: it
//!   absorbs nothing and is absorbed by nothing after that.
//! * Every jump to an absorbed chain, and every policy chain that names one,
//!   then refers to the chain that absorbed it.
//! * With RENAME_COMBINED, each chain that absorbed others (and whose name
//!   does not start with `~` or `%`) is renamed `~comb<n>`, in the order of
//!   the old names, `<n>` counting from 0 in each table.
//! * Rounds repeat while a round combined something (renames can make more
//!   chains identical).
//! * `references` of a chain counts, for each chain that is still in use,
//!   the rules there that jump to it. An absorbed chain's own rules are gone,
//!   so its jumps no longer count anywhere.
//! * The record of renames maps the old name of every combined or renamed
//!   chain, in each table, to the name of the chain that now holds its rules.

use super::*;
use crate::family::Family;

fn chains() -> Chains {
    let mut c = Chains::new(Family::Ipv4, true);
    c.initialize_chain_table(true, true, true).unwrap();
    c
}

fn level8(rename_combined: bool) -> OptConfig {
    OptConfig { optimize: Optimize::MERGE_CHAINS, conntrack_match: true, rename_combined }
}

/// The reference counts of a chain: (referring chain's name, count), sorted.
fn refs(c: &Chains, id: ChainId) -> Vec<(String, u32)> {
    let mut v: Vec<(String, u32)> = c.get(id).references.iter().filter(|(_, n)| **n > 0).map(|(k, n)| (c.get(*k).name.clone(), *n)).collect();
    v.sort();
    v
}

fn targets(c: &Chains, id: ChainId) -> Vec<String> {
    c.get(id).rules.iter().map(|r| r.target.name().to_string()).collect()
}

fn pairs(v: &[(&str, u32)]) -> Vec<(String, u32)> {
    v.iter().map(|(n, c)| (n.to_string(), *c)).collect()
}

/// The definition of `references`: for every chain of table `t` in use, the
/// counts are exactly the rules of the chains in use that jump to it (no
/// entry for an absorbed or otherwise unused chain, no count too high).
fn assert_references_match_jumps(c: &Chains, t: Table) {
    let live: Vec<ChainId> = c.table(t).values().copied().filter(|id| c.get(*id).referenced).collect();
    let mut errors = Vec::new();
    for &to in &live {
        let name = &c.get(to).name;
        let mut actual: Vec<(String, u32)> = live
            .iter()
            .map(|&from| (c.get(from).name.clone(), c.get(from).rules.iter().filter(|r| r.cmd.is_none() && r.target.name() == *name).count() as u32))
            .filter(|(_, n)| *n > 0)
            .collect();
        actual.sort();
        let recorded = refs(c, to);
        let stale: Vec<String> = c.get(to).references.keys().filter(|k| !c.get(**k).referenced).map(|k| c.get(*k).name.clone()).collect();
        if recorded != actual || !stale.is_empty() {
            errors.push(format!("{}: recorded {:?}, jumps {:?}, from chains not in use {:?}", name, recorded, actual, stale));
        }
    }
    assert!(errors.is_empty(), "reference counts in {}:\n{}", t.name(), errors.join("\n"));
}

/// z1, y1 and x1 (each `-p tcp -j t` then `-j DROP`), jumped to from INPUT
/// with -s 10.0.0.1, .2 and .3.
fn three_identical(c: &mut Chains) -> (ChainId, ChainId, ChainId, ChainId) {
    let t = c.new_standard_chain("t").unwrap();
    c.add_ijump(t, Jump::J, "ACCEPT", vec![Match::p("tcp --dport 22")]).unwrap();
    let (z1, y1, x1) = (c.new_standard_chain("z1").unwrap(), c.new_standard_chain("y1").unwrap(), c.new_standard_chain("x1").unwrap());
    let input = c.find(Table::Filter, "INPUT").unwrap();
    for (ch, src) in [(z1, "10.0.0.1"), (y1, "10.0.0.2"), (x1, "10.0.0.3")] {
        c.add_ijump(ch, Jump::J, t, vec![Match::p("tcp")]).unwrap();
        c.add_ijump(ch, Jump::J, "DROP", vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(src)]).unwrap();
    }
    (t, z1, y1, x1)
}

#[test]
fn three_identical_chains_have_one_survivor() {
    // Order: z1, y1, x1 (first characters z > y > x). z1 absorbs y1 and
    // x1; y1 is then gone and does not absorb x1 a second time. So every
    // jump, every renamed name and every count ends on z1:
    // - INPUT jumps three times to z1, so z1.references = {INPUT: 3};
    // - only z1's one rule jumps to t, so t.references = {z1: 1};
    // - y1 and x1 are not in use, and no reference names them;
    // - the record maps z1, y1 and x1 to z1's (new) name.
    let mut c = chains();
    let (t, z1, y1, x1) = three_identical(&mut c);
    let input = c.find(Table::Filter, "INPUT").unwrap();
    assert_references_match_jumps(&c, Table::Filter);
    c.optimize_ruleset(&[Table::Filter], level8(true));
    let survivor = c.get(z1).name.clone();
    assert!(survivor.starts_with("~comb"), "z1 is renamed, not {}", survivor);
    assert_eq!(c.find(Table::Filter, &survivor), Some(z1));
    assert_eq!(targets(&c, input)[..3], [survivor.clone(), survivor.clone(), survivor.clone()]);
    assert!(c.get(z1).referenced);
    assert!(!c.get(y1).referenced && !c.get(x1).referenced);
    assert_eq!(refs(&c, z1), pairs(&[("INPUT", 3)]));
    assert_eq!(c.get(t).references.keys().copied().collect::<Vec<_>>(), vec![z1]);
    assert_eq!(refs(&c, t), vec![(survivor.clone(), 1)]);
    for old in ["z1", "y1", "x1"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some(survivor.as_str()), "{} is recorded as renamed to the survivor", old);
    }
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn combined_chains_are_numbered_from_zero_without_gaps() {
    // z1 is the only chain that absorbed others (y1 and x1 were absorbed,
    // so they combined nothing), so it is the only renamed chain: ~comb0.
    // No other chain of the table has a ~comb name.
    let mut c = chains();
    let (_, z1, _, _) = three_identical(&mut c);
    c.optimize_ruleset(&[Table::Filter], level8(true));
    assert_eq!(c.get(z1).name, "~comb0");
    let combs: Vec<&String> = c.table(Table::Filter).keys().filter(|n| n.starts_with("~comb")).collect();
    assert_eq!(combs, vec!["~comb0"]);
    let input = c.find(Table::Filter, "INPUT").unwrap();
    assert_eq!(targets(&c, input)[..3], ["~comb0", "~comb0", "~comb0"]);
}

#[test]
fn combined_chains_carry_references_and_policy_chains_over() {
    // z1, y1 and x1 as above; y1 and x1 are their own policy chains (policy
    // DROP); q (no rules, not in use) has policy chain y1 and p has x1.
    // z1 absorbs y1: z1 has no policy chain, so it takes y1's (y1, DROP).
    // z1 absorbs x1: z1 has one now, x1 keeps its own. y1 absorbs nothing.
    // Afterwards every policy chain that named y1 or x1 names z1, which
    // holds their rules: z1, y1, x1, p and q all have policy chain z1, and
    // z1's policy is DROP. Counts: INPUT -> z1 three times, z1 -> t once.
    let mut c = chains();
    let (t, z1, y1, x1) = three_identical(&mut c);
    let input = c.find(Table::Filter, "INPUT").unwrap();
    for ch in [y1, x1] {
        let r = c.rules_mut(ch).unwrap();
        r.policychain = Some(ch);
        r.policy = "DROP".into();
    }
    let (p, q) = (c.new_standard_chain("p").unwrap(), c.new_standard_chain("q").unwrap());
    for (ch, pc) in [(p, x1), (q, y1)] {
        c.get_mut(ch).referenced = false;
        c.rules_mut(ch).unwrap().policychain = Some(pc);
    }
    c.optimize_ruleset(&[Table::Filter], level8(true));
    for ch in [z1, y1, x1, p, q] {
        assert_eq!(c.get(ch).policychain(), Some(z1), "policy chain of {}", c.get(ch).name);
    }
    assert_eq!(c.get(z1).policy(), Some("DROP"));
    assert_eq!(refs(&c, z1), pairs(&[("INPUT", 3)]));
    assert_eq!(c.get(t).references.keys().copied().collect::<Vec<_>>(), vec![z1]);
    assert_eq!(c.get(t).references[&z1], 1);
    assert_eq!(c.get(input).references.len(), 0);
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn without_renaming_absorbed_names_map_to_the_survivor() {
    // RENAME_COMBINED=No: z1 absorbs y1 and x1 and keeps its name. INPUT
    // jumps to z1 three times; the record maps y1 and x1 to z1 (not x1 to
    // y1, which is gone); z1 itself was not renamed.
    let mut c = chains();
    let (t, z1, _, _) = three_identical(&mut c);
    let input = c.find(Table::Filter, "INPUT").unwrap();
    c.optimize_ruleset(&[Table::Filter], level8(false));
    assert_eq!(c.get(z1).name, "z1");
    assert_eq!(targets(&c, input)[..3], ["z1", "z1", "z1"]);
    assert_eq!(c.renamed_in(Table::Filter, "y1"), Some("z1"));
    assert_eq!(c.renamed_in(Table::Filter, "x1"), Some("z1"));
    assert_eq!(c.renamed_in(Table::Filter, "z1"), None);
    assert_eq!(refs(&c, t), pairs(&[("z1", 1)]));
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn a_chain_absorbed_in_the_round_absorbs_nothing() {
    // n1, l1, l2 and d1 are identical (`-p tcp -j t`, `-j DROP`); l2 is
    // DONT_DELETE (like logdrop). Order: n1, l1, l2, d1 (n > l > d; l1 < l2).
    // n1 absorbs l1 and d1 (not l2: DONT_DELETE). l1 is gone. l2 comes
    // next: the only later identical chain, d1, is already gone, so l2
    // combines nothing and keeps its name. Renamed: n1 only, as ~comb0.
    // INPUT: n1, l1 and d1's jumps go to ~comb0, l2's stays on l2.
    // Counts: n1 = {INPUT: 3}, l2 = {INPUT: 1}, t = {n1: 1, l2: 1}.
    let mut c = chains();
    let t = c.new_standard_chain("t").unwrap();
    c.add_ijump(t, Jump::J, "ACCEPT", vec![Match::p("tcp --dport 22")]).unwrap();
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let mut ids = Vec::new();
    for (i, name) in ["n1", "l1", "l2", "d1"].into_iter().enumerate() {
        let ch = c.new_standard_chain(name).unwrap();
        c.add_ijump(ch, Jump::J, t, vec![Match::p("tcp")]).unwrap();
        c.add_ijump(ch, Jump::J, "DROP", vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(format!("10.0.0.{}", i + 1))]).unwrap();
        ids.push(ch);
    }
    let (n1, l1, l2, d1) = (ids[0], ids[1], ids[2], ids[3]);
    c.set_optflags(l2, OptFlags::DONT_DELETE);
    c.optimize_ruleset(&[Table::Filter], level8(true));
    // by chain first, then by name
    for (ch, in_use) in [(n1, true), (l1, false), (l2, true), (d1, false)] {
        assert_eq!(c.get(ch).referenced, in_use, "{} in use", c.get(ch).name);
    }
    let n1_name = c.get(n1).name.clone();
    let l2_name = c.get(l2).name.clone();
    assert_eq!(targets(&c, input)[..4], [n1_name.clone(), n1_name.clone(), l2_name.clone(), n1_name.clone()]);
    assert_eq!(refs(&c, n1), pairs(&[("INPUT", 3)]));
    assert_eq!(refs(&c, l2), pairs(&[("INPUT", 1)]));
    assert_eq!(c.get(t).references.keys().copied().collect::<Vec<_>>(), vec![n1, l2]);
    assert_eq!(c.get(t).references.values().copied().collect::<Vec<_>>(), vec![1, 1]);
    assert_eq!(l2_name, "l2", "l2 combined nothing, so it is not renamed");
    assert_eq!(n1_name, "~comb0");
    assert_eq!(c.renamed_in(Table::Filter, "d1"), Some("~comb0"));
    assert_eq!(c.renamed_in(Table::Filter, "l1"), Some("~comb0"));
    assert_eq!(c.renamed_in(Table::Filter, "l2"), None);
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn absorbed_chains_outgoing_references_are_dropped() {
    // Two identical chains a and b (`-p tcp -j t`, `-j DROP`), INPUT jumps
    // to each. Order: b, a (b > a). b absorbs a; a's rules are gone, so its
    // jump to t no longer counts: t = {~comb0: 1}, ~comb0 = {INPUT: 2}.
    let mut c = chains();
    let t = c.new_standard_chain("t").unwrap();
    c.add_ijump(t, Jump::J, "ACCEPT", vec![Match::p("tcp --dport 22")]).unwrap();
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let (a, b) = (c.new_standard_chain("a").unwrap(), c.new_standard_chain("b").unwrap());
    for (ch, src) in [(a, "10.0.0.1"), (b, "10.0.0.2")] {
        c.add_ijump(ch, Jump::J, t, vec![Match::p("tcp")]).unwrap();
        c.add_ijump(ch, Jump::J, "DROP", vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(src)]).unwrap();
    }
    c.optimize_ruleset(&[Table::Filter], level8(true));
    assert_eq!(c.get(b).name, "~comb0");
    assert!(!c.get(a).referenced);
    assert_eq!(refs(&c, t), pairs(&[("~comb0", 1)]));
    assert_eq!(refs(&c, b), pairs(&[("INPUT", 2)]));
    assert_references_match_jumps(&c, Table::Filter);
}

/// The policy and zone-pair chains of three zones net, loc and dmz whose
/// policy is DROP to all others, and which accept tcp 22 to the firewall
/// (the shape of the golden case level8-chains, without the common chains).
struct ZoneChains {
    all: [ChainId; 3],
    fw: [ChainId; 3],
    unused: [ChainId; 2],
}

fn zone_chains(c: &mut Chains) -> ZoneChains {
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let mut all = Vec::new();
    let mut fw = Vec::new();
    for (i, z) in ["net", "loc", "dmz"].into_iter().enumerate() {
        let pol = c.new_standard_chain(&format!("{}-all", z)).unwrap();
        c.add_ijump(pol, Jump::J, "DROP", vec![]).unwrap();
        let r = c.rules_mut(pol).unwrap();
        r.policychain = Some(pol);
        r.policy = "DROP".into();
        let ch = c.new_standard_chain(&format!("{}-fw", z)).unwrap();
        c.add_ijump(ch, Jump::J, "ACCEPT", vec![Match::state("ESTABLISHED,RELATED")]).unwrap();
        c.add_ijump(ch, Jump::J, "ACCEPT", vec![Match::p("6"), Match::dport("22")]).unwrap();
        c.add_ijump(ch, Jump::G, pol, vec![]).unwrap();
        let r = c.rules_mut(ch).unwrap();
        r.policychain = Some(pol);
        r.policy = "DROP".into();
        c.add_ijump(input, Jump::J, ch, vec![Match::i(format!("eth{}", i))]).unwrap();
        all.push(pol);
        fw.push(ch);
    }
    // zone pairs without rules: not in use, policy chain of their source zone
    let mut unused = Vec::new();
    for (name, pol) in [("loc-net", all[1]), ("dmz-net", all[2])] {
        let ch = c.new_standard_chain(name).unwrap();
        c.get_mut(ch).referenced = false;
        let r = c.rules_mut(ch).unwrap();
        r.policychain = Some(pol);
        r.policy = "DROP".into();
        unused.push(ch);
    }
    ZoneChains { all: [all[0], all[1], all[2]], fw: [fw[0], fw[1], fw[2]], unused: [unused[0], unused[1]] }
}

#[test]
fn policy_chains_of_unused_zone_pairs_follow_the_survivor() {
    // Order: net-all, net-fw, loc-all, loc-fw, dmz-all, dmz-fw.
    // net-all absorbs loc-all and dmz-all ("-j DROP"); that turns the jumps
    // of loc-fw and dmz-fw into "-g net-all", so net-fw, next in order,
    // absorbs both. loc-all and loc-fw are gone and absorb nothing.
    // Renamed, by old name: net-all ~comb0, net-fw ~comb1.
    // - INPUT jumps three times to ~comb1; ~comb1 = {INPUT: 3};
    //   ~comb0 = {~comb1: 1} (only net-fw's goto is left).
    // - Every policy chain that named loc-all or dmz-all names net-all:
    //   loc-net, dmz-net, and the policy chains themselves.
    // - The record: the -all names map to ~comb0, the -fw names to ~comb1;
    //   loc-net and dmz-net are not renamed.
    let mut c = chains();
    let z = zone_chains(&mut c);
    let input = c.find(Table::Filter, "INPUT").unwrap();
    assert_references_match_jumps(&c, Table::Filter);
    c.optimize_ruleset(&[Table::Filter], level8(true));
    let [net_all, loc_all, dmz_all] = z.all;
    let [net_fw, loc_fw, dmz_fw] = z.fw;
    // by chain first, then by name
    for ch in [loc_all, dmz_all, loc_fw, dmz_fw] {
        assert!(!c.get(ch).referenced, "{} is absorbed", c.get(ch).name);
    }
    for ch in [net_all, loc_all, dmz_all, net_fw, z.unused[0], z.unused[1]] {
        assert_eq!(c.get(ch).policychain(), Some(net_all), "policy chain of {}", c.get(ch).name);
    }
    assert_eq!(refs(&c, net_fw), pairs(&[("INPUT", 3)]));
    assert_eq!(c.get(net_all).references.keys().copied().collect::<Vec<_>>(), vec![net_fw]);
    assert_eq!(c.get(net_all).references[&net_fw], 1);
    assert_eq!((c.get(net_all).name.as_str(), c.get(net_fw).name.as_str()), ("~comb0", "~comb1"));
    assert_eq!(targets(&c, input)[..3], ["~comb1", "~comb1", "~comb1"]);
    assert_eq!(targets(&c, net_fw), ["ACCEPT", "ACCEPT", "~comb0"]);
    for (old, new) in [("net-all", "~comb0"), ("loc-all", "~comb0"), ("dmz-all", "~comb0"), ("net-fw", "~comb1"), ("loc-fw", "~comb1"), ("dmz-fw", "~comb1")] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some(new), "record of {}", old);
    }
    assert_eq!(c.renamed_in(Table::Filter, "dmz-net"), None);
    // rules_chain() follows the record: the chain of the zone pair dmz -> fw
    // is now ~comb1, whose policy chain is ~comb0.
    assert_eq!(c.rules_chain("dmz", "fw"), "~comb1");
    assert_eq!(c.rules_chain("dmz", "net"), "dmz-net");
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn renames_follow_a_survivor_absorbed_in_a_later_round() {
    // y1 and y2 are `-j b2`, x1 and x2 are `-j b1`, b1 and b2 are `-j DROP`.
    // Order: y1, y2, x1, x2, b1, b2.
    // Round 1: y1 absorbs y2; x1 absorbs x2; b1 absorbs b2, which turns
    // y1's jump into `-j b1` (too late: y1 and x1 were already compared).
    // Renamed by old name: b1 ~comb0, x1 ~comb1, y1 ~comb2, and the jumps
    // to b1 become `-j ~comb0`.
    // Round 2: ~comb1 (x1) and ~comb2 (y1) are now both `-j ~comb0`; in
    // order (~comb0, ~comb1, ~comb2) ~comb1 absorbs ~comb2. A `~` name is
    // not renamed again.
    // Round 3: nothing. So all four INPUT jumps go to ~comb1 (x1):
    // ~comb1 = {INPUT: 4}, ~comb0 = {~comb1: 1}; y1, y2, x2 and ~comb2 are
    // recorded as ~comb1 (y1 was renamed and then absorbed), b2 as ~comb0.
    let mut c = chains();
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let b1 = c.new_standard_chain("b1").unwrap();
    let b2 = c.new_standard_chain("b2").unwrap();
    for b in [b1, b2] {
        c.add_ijump(b, Jump::J, "DROP", vec![]).unwrap();
    }
    let mut ids = Vec::new();
    for (i, (name, to)) in [("y1", b2), ("y2", b2), ("x1", b1), ("x2", b1)].into_iter().enumerate() {
        let ch = c.new_standard_chain(name).unwrap();
        c.add_ijump(ch, Jump::J, to, vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(format!("10.0.0.{}", i + 1))]).unwrap();
        ids.push(ch);
    }
    let (y1, y2, x1, x2) = (ids[0], ids[1], ids[2], ids[3]);
    assert_references_match_jumps(&c, Table::Filter);
    c.optimize_ruleset(&[Table::Filter], level8(true));
    assert_eq!((c.get(b1).name.as_str(), c.get(x1).name.as_str()), ("~comb0", "~comb1"));
    assert_eq!(targets(&c, input)[..4], ["~comb1", "~comb1", "~comb1", "~comb1"]);
    for ch in [y1, y2, x2, b2] {
        assert!(!c.get(ch).referenced);
    }
    assert_eq!(refs(&c, x1), pairs(&[("INPUT", 4)]));
    assert_eq!(refs(&c, b1), pairs(&[("~comb1", 1)]));
    for old in ["y1", "y2", "x1", "x2", "~comb2"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some("~comb1"), "record of {}", old);
    }
    for old in ["b1", "b2"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some("~comb0"), "record of {}", old);
    }
    assert_references_match_jumps(&c, Table::Filter);
}

/// In the nat table: vpn-net, loc-net and dmz-net (identical, `-p tcp -j
/// DNAT --to-destination 10.0.2.5`), jumped to from PREROUTING. In the
/// filter table: a, b (identical, `-j DROP`) jumped to from INPUT, and a
/// chain loc-net of its own (not identical to anything).
fn nat_and_filter(c: &mut Chains) -> ([ChainId; 3], [ChainId; 3]) {
    let pre = c.find(Table::Nat, "PREROUTING").unwrap();
    let mut nat = Vec::new();
    for (i, name) in ["vpn-net", "loc-net", "dmz-net"].into_iter().enumerate() {
        let ch = c.new_nat_chain(name).unwrap();
        c.add_ijump(ch, Jump::J, "DNAT --to-destination 10.0.2.5", vec![Match::p("tcp")]).unwrap();
        c.add_ijump(pre, Jump::J, ch, vec![Match::i(format!("eth{}", i))]).unwrap();
        nat.push(ch);
    }
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let mut filter = Vec::new();
    for (i, name) in ["a", "b", "loc-net"].into_iter().enumerate() {
        let ch = c.new_standard_chain(name).unwrap();
        if name == "loc-net" {
            c.add_ijump(ch, Jump::J, "ACCEPT", vec![Match::p("udp")]).unwrap();
        } else {
            c.add_ijump(ch, Jump::J, "DROP", vec![]).unwrap();
        }
        c.add_ijump(input, Jump::J, ch, vec![Match::i(format!("eth{}", i))]).unwrap();
        filter.push(ch);
    }
    ([nat[0], nat[1], nat[2]], [filter[0], filter[1], filter[2]])
}

#[test]
fn renames_are_kept_for_every_table() {
    // Tables in the compiler's order: nat, then filter.
    // nat: order vpn-net, loc-net, dmz-net (v > l > d); vpn-net absorbs the
    // other two and is renamed ~comb0 (the nat table's first). PREROUTING
    // jumps three times to it: ~comb0 = {PREROUTING: 3}.
    // filter: order b, a; b absorbs a and is renamed ~comb0 (the filter
    // table counts from 0 too); loc-net is untouched.
    // The record keeps both tables' renames after the filter pass, each
    // under its own table: nat loc-net -> ~comb0, filter loc-net none.
    let mut c = chains();
    let ([vpn, loc, dmz], [a, b, loc_f]) = nat_and_filter(&mut c);
    c.optimize_ruleset(&[Table::Nat, Table::Filter], level8(true));
    assert_eq!(c.get(vpn).name, "~comb0");
    assert_eq!(c.find(Table::Nat, "~comb0"), Some(vpn));
    assert!(!c.get(loc).referenced && !c.get(dmz).referenced);
    let pre = c.find(Table::Nat, "PREROUTING").unwrap();
    assert_eq!(targets(&c, pre), ["~comb0", "~comb0", "~comb0"]);
    assert_eq!(refs(&c, vpn), pairs(&[("PREROUTING", 3)]));
    assert_eq!(c.get(b).name, "~comb0");
    assert_eq!(c.find(Table::Filter, "~comb0"), Some(b));
    assert!(!c.get(a).referenced);
    assert_eq!(c.get(loc_f).name, "loc-net");
    for old in ["vpn-net", "loc-net", "dmz-net"] {
        assert_eq!(c.renamed_in(Table::Nat, old), Some("~comb0"), "nat record of {}", old);
    }
    for old in ["a", "b"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some("~comb0"), "filter record of {}", old);
    }
    assert_eq!(c.renamed_in(Table::Filter, "loc-net"), None);
    assert_eq!(c.renamed_in(Table::Nat, "a"), None);
    assert_references_match_jumps(&c, Table::Nat);
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn renames_in_nat_do_not_change_filter_zone_pairs() {
    // rules_chain() names filter chains only. The nat chain loc-net is
    // combined and renamed; the filter chain loc-net is not, so the zone
    // pair loc -> net is still the filter chain loc-net.
    let mut c = chains();
    let (_, [_, _, loc_f]) = nat_and_filter(&mut c);
    c.optimize_ruleset(&[Table::Nat, Table::Filter], level8(true));
    assert_eq!(c.rules_chain("loc", "net"), "loc-net");
    assert_eq!(c.find(Table::Filter, &c.rules_chain("loc", "net")), Some(loc_f));
}

/// The chain table of a golden case under `tests/golden/extra` (compiled
/// as the golden test does, from a copy with BACKEND=iptables, `check -r`).
fn golden_ruleset(name: &str) -> crate::ruleset::RuleSet {
    use crate::compiler::cases::{root, share_parent, Case};
    let case = Case::load(&root().join("tests/golden/extra"), name);
    let copy = case.config_copy();
    let mut o = crate::options::Options::new(crate::options::Command::Check, Family::Ipv4);
    o.preview = true;
    o.test = true;
    o.directory = Some(copy.path().to_path_buf());
    o.capabilities = Some(case.capabilities_file());
    o.share_parent = Some(share_parent());
    let mut ctx = crate::context::Ctx::new(o, Box::new(crate::system::FakeSystem::new()), crate::diag::Diag::buffered(1));
    crate::compiler::build_ruleset(&mut ctx).unwrap()
}

#[test]
fn golden_nat_case_records_renames_per_table() {
    // level8-nat (OPTIMIZE=8): the same DNAT rule from net, loc and vpn.
    // nat: net_dnat, loc_dnat, vpn_dnat are identical; order vpn_dnat,
    // net_dnat, loc_dnat; vpn_dnat absorbs both and is the nat ~comb0.
    // filter: net-dmz, loc-dmz, vpn-dmz are identical (ESTABLISHED, the
    // DNAT-ed tcp 80, goto all-all); order vpn-dmz, net-dmz, loc-dmz;
    // vpn-dmz absorbs both and is the filter ~comb0. No other chains of
    // either table are identical.
    let rs = golden_ruleset("level8-nat");
    let c = &rs.chains;
    for old in ["vpn_dnat", "net_dnat", "loc_dnat"] {
        assert_eq!(c.renamed_in(Table::Nat, old), Some("~comb0"), "nat record of {}", old);
    }
    for old in ["vpn-dmz", "net-dmz", "loc-dmz"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some("~comb0"), "filter record of {}", old);
    }
    assert_eq!(c.rules_chain("net", "dmz"), "~comb0");
    let pre = c.find(Table::Nat, "PREROUTING").unwrap();
    let comb = c.find(Table::Nat, "~comb0").unwrap();
    assert_eq!(refs(c, comb), pairs(&[("PREROUTING", 3)]));
    assert!(c.get(pre).rules.iter().filter(|r| r.target.name().starts_with("~comb")).all(|r| r.target.name() == "~comb0"));
    for &t in &rs.tables {
        assert_references_match_jumps(c, t);
    }
}

#[test]
fn golden_chains_case_policy_chains_and_counts() {
    // level8-chains (OPTIMIZE=8): zones net, loc, dmz with policy DROP to
    // all and ACCEPT tcp 22 to the firewall. As in
    // policy_chains_of_unused_zone_pairs_follow_the_survivor: net-all
    // absorbs loc-all and dmz-all (~comb0), net-fw absorbs loc-fw and
    // dmz-fw (~comb1). Every zone pair of net, loc and dmz, used or not,
    // now has the policy chain ~comb0, which is in use; ~comb1 is jumped
    // to three times from INPUT and ~comb0 from ~comb1 once and from each
    // of net_frwd, loc_frwd and dmz_frwd twice (the -o jumps to the other
    // two zones).
    let rs = golden_ruleset("level8-chains");
    let c = &rs.chains;
    // the chains that net-all and net-fw are now (through the record)
    let pol = c.find(Table::Filter, &c.rules_chain("net", "all")).expect("net-all");
    let fw = c.find(Table::Filter, &c.rules_chain("net", "fw")).expect("net-fw");
    for z1 in ["net", "loc", "dmz"] {
        for z2 in ["fw", "net", "loc", "dmz"] {
            if z1 == z2 {
                continue;
            }
            let name = c.rules_chain(z1, z2);
            let ch = c.find(Table::Filter, &name).unwrap_or_else(|| panic!("chain {} of {} -> {}", name, z1, z2));
            assert_eq!(c.get(ch).policychain(), Some(pol), "policy chain of {} -> {} ({})", z1, z2, name);
        }
    }
    assert!(c.get(pol).referenced);
    assert_eq!(refs(c, fw), pairs(&[("INPUT", 3)]));
    let fw_name = c.get(fw).name.clone();
    let mut expected = pairs(&[("dmz_frwd", 2), ("loc_frwd", 2), ("net_frwd", 2)]);
    expected.push((fw_name, 1));
    expected.sort();
    assert_eq!(refs(c, pol), expected);
    assert_eq!((c.get(pol).name.as_str(), c.get(fw).name.as_str()), ("~comb0", "~comb1"));
    for &t in &rs.tables {
        assert_references_match_jumps(c, t);
    }
}

/// b1 and b2 (`-j DROP`); y1, y2 (`-j b2`) and x1, x2 (`-j b1`), jumped to
/// from INPUT in that order (the chains of
/// renames_follow_a_survivor_absorbed_in_a_later_round).
fn two_rounds(c: &mut Chains) -> ([ChainId; 2], [ChainId; 4]) {
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let b1 = c.new_standard_chain("b1").unwrap();
    let b2 = c.new_standard_chain("b2").unwrap();
    for b in [b1, b2] {
        c.add_ijump(b, Jump::J, "DROP", vec![]).unwrap();
    }
    let mut ids = Vec::new();
    for (i, (name, to)) in [("y1", b2), ("y2", b2), ("x1", b1), ("x2", b1)].into_iter().enumerate() {
        let ch = c.new_standard_chain(name).unwrap();
        c.add_ijump(ch, Jump::J, to, vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(format!("10.0.0.{}", i + 1))]).unwrap();
        ids.push(ch);
    }
    ([b1, b2], [ids[0], ids[1], ids[2], ids[3]])
}

#[test]
fn policy_chains_follow_a_survivor_absorbed_in_a_later_round() {
    // The chains of two_rounds; y2 and x2 are their own policy chains
    // (DROP); q and r (no rules, not in use) have policy chains y2 and x2.
    // Round 1: y1 absorbs y2 and, having none, takes y2's policy chain;
    // x1 absorbs x2 likewise; b1 absorbs b2. Policy chains naming y2 now
    // name y1, those naming x2 name x1: y1, y2, q -> y1; x1, x2, r -> x1.
    // Round 2: ~comb1 (x1) absorbs ~comb2 (y1); x1 has a policy chain, so
    // y1 keeps its own, and then every policy chain naming y1 names x1.
    // Result: x1, x2, y1, y2, q and r all have policy chain x1, policy DROP.
    let mut c = chains();
    let (_, [y1, y2, x1, x2]) = two_rounds(&mut c);
    for ch in [y2, x2] {
        let r = c.rules_mut(ch).unwrap();
        r.policychain = Some(ch);
        r.policy = "DROP".into();
    }
    let (q, r) = (c.new_standard_chain("q").unwrap(), c.new_standard_chain("r").unwrap());
    for (ch, pc) in [(q, y2), (r, x2)] {
        c.get_mut(ch).referenced = false;
        c.rules_mut(ch).unwrap().policychain = Some(pc);
    }
    c.optimize_ruleset(&[Table::Filter], level8(true));
    for ch in [x1, x2, y1, y2, q, r] {
        assert_eq!(c.get(ch).policychain(), Some(x1), "policy chain of {}", c.get(ch).name);
    }
    assert_eq!(c.get(x1).policy(), Some("DROP"));
    assert!(c.get(x1).referenced && !c.get(y1).referenced);
    assert_eq!(c.get(x1).name, "~comb1");
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn without_renaming_later_rounds_follow_the_survivor() {
    // The chains of two_rounds, RENAME_COMBINED=No.
    // Round 1 (order y1, y2, x1, x2, b1, b2): y1 absorbs y2, x1 absorbs
    // x2, b1 absorbs b2 (which turns y1's jump into `-j b1` after y1 and
    // x1 were compared). Nothing is renamed; the record: y2 -> y1,
    // x2 -> x1, b2 -> b1.
    // Round 2 (order y1, x1, b1): y1 and x1 are both `-j b1`; y1 absorbs
    // x1, and the record's x2 follows to y1. Round 3: nothing.
    // Result: INPUT jumps four times to y1; y1 = {INPUT: 4}, b1 = {y1: 1};
    // record y2, x1, x2 -> y1 and b2 -> b1; y1 and b1 keep their names and
    // are not in the record.
    let mut c = chains();
    let ([b1, b2], [y1, y2, x1, x2]) = two_rounds(&mut c);
    let input = c.find(Table::Filter, "INPUT").unwrap();
    c.optimize_ruleset(&[Table::Filter], level8(false));
    for ch in [y2, x1, x2, b2] {
        assert!(!c.get(ch).referenced, "{} is absorbed", c.get(ch).name);
    }
    assert_eq!(targets(&c, input)[..4], ["y1", "y1", "y1", "y1"]);
    assert_eq!(refs(&c, y1), pairs(&[("INPUT", 4)]));
    assert_eq!(refs(&c, b1), pairs(&[("y1", 1)]));
    for old in ["y2", "x1", "x2"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some("y1"), "record of {}", old);
    }
    assert_eq!(c.renamed_in(Table::Filter, "b2"), Some("b1"));
    assert_eq!(c.renamed_in(Table::Filter, "y1"), None);
    assert_eq!(c.renamed_in(Table::Filter, "b1"), None);
    assert_references_match_jumps(&c, Table::Filter);
}

#[test]
fn a_dont_delete_chain_may_absorb_later_chains() {
    // z9 (DONT_DELETE), y1 and x1 are identical (`-p tcp -j t`, `-j DROP`).
    // Order z9, y1, x1. DONT_DELETE only keeps z9 from being absorbed; it
    // comes first, so it absorbs y1 and x1 and, as an absorbing chain, is
    // renamed ~comb0 (as in Shorewall 5.2.9). It stays DONT_DELETE.
    // INPUT jumps three times to ~comb0; z9 = {INPUT: 3}, t = {z9: 1};
    // record z9, y1, x1 -> ~comb0.
    let mut c = chains();
    let t = c.new_standard_chain("t").unwrap();
    c.add_ijump(t, Jump::J, "ACCEPT", vec![Match::p("tcp --dport 22")]).unwrap();
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let mut ids = Vec::new();
    for (i, name) in ["z9", "y1", "x1"].into_iter().enumerate() {
        let ch = c.new_standard_chain(name).unwrap();
        c.add_ijump(ch, Jump::J, t, vec![Match::p("tcp")]).unwrap();
        c.add_ijump(ch, Jump::J, "DROP", vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(format!("10.0.0.{}", i + 1))]).unwrap();
        ids.push(ch);
    }
    let (z9, y1, x1) = (ids[0], ids[1], ids[2]);
    c.set_optflags(z9, OptFlags::DONT_DELETE);
    c.optimize_ruleset(&[Table::Filter], level8(true));
    assert!(c.get(z9).referenced && !c.get(y1).referenced && !c.get(x1).referenced);
    assert!(c.get(z9).optflags.contains(OptFlags::DONT_DELETE));
    assert_eq!(c.get(z9).name, "~comb0");
    assert_eq!(targets(&c, input)[..3], ["~comb0", "~comb0", "~comb0"]);
    assert_eq!(refs(&c, z9), pairs(&[("INPUT", 3)]));
    assert_eq!(refs(&c, t), pairs(&[("~comb0", 1)]));
    for old in ["z9", "y1", "x1"] {
        assert_eq!(c.renamed_in(Table::Filter, old), Some("~comb0"), "record of {}", old);
    }
    assert_references_match_jumps(&c, Table::Filter);
}

/// One name of each kind that `is_kept_chain` keeps: every name of
/// `KEPT_CHAINS`, and Docker's chains by their prefix.
const KEPT_NAMES: &[&str] = &["logdrop", "logreject", "reject", "dynamic", "UPnP", "forwardUPnP", "MINIUPNPD-POSTROUTING", "SHOREWALL", "DOCKER", "DOCKER-USER", "DOCKER-INGRESS", "DOCKER-ISOLATION-STAGE-1"];

#[test]
fn kept_chain_names() {
    for name in KEPT_NAMES {
        assert!(is_kept_chain(name), "{}", name);
    }
    for name in ["logdrop2", "Reject", "dynamic-x", "upnp", "shorewall", "~comb0", "net-all", "%forwardUPnP1", "DOCKE"] {
        assert!(!is_kept_chain(name), "{}", name);
    }
}

#[test]
fn kept_chains_are_never_combined_or_renamed() {
    // For each kept name N (without any flag: the name alone protects it):
    // N, AA and (in the second run) zz have the same rules. Order: zz, N,
    // AA ('z' > every first letter of the names > 'A'). Without zz, N does
    // not absorb AA, and nothing is combined. With zz, zz absorbs AA and is
    // renamed ~comb0, and N is not absorbed: it keeps its name, its rules
    // and the jump from INPUT.
    for &name in KEPT_NAMES {
        for with_zz in [false, true] {
            let mut c = chains();
            let input = c.find(Table::Filter, "INPUT").unwrap();
            let names: &[&str] = if with_zz { &["zz", name, "AA"] } else { &[name, "AA"] };
            let mut ids = Vec::new();
            for (i, n) in names.iter().enumerate() {
                let ch = c.ensure_chain(Table::Filter, n).unwrap();
                c.get_mut(ch).referenced = true;
                c.add_ijump(ch, Jump::J, "ACCEPT", vec![Match::p("tcp")]).unwrap();
                c.add_ijump(ch, Jump::J, "DROP", vec![]).unwrap();
                c.add_ijump(input, Jump::J, ch, vec![Match::s(format!("10.0.0.{}", i + 1))]).unwrap();
                ids.push(ch);
            }
            c.optimize_ruleset(&[Table::Filter], level8(true));
            let kept = ids[names.len() - 2];
            let aa = ids[names.len() - 1];
            assert_eq!(c.get(kept).name, name);
            assert!(c.get(kept).referenced, "{}", name);
            assert_eq!(targets(&c, kept), ["ACCEPT", "DROP"], "{}", name);
            assert_eq!(refs(&c, kept), pairs(&[("INPUT", 1)]), "{}", name);
            assert_eq!(c.renamed_in(Table::Filter, name), None, "{}", name);
            if with_zz {
                assert_eq!(c.get(ids[0]).name, "~comb0", "{}", name);
                assert!(!c.get(aa).referenced, "{}", name);
                assert_eq!(targets(&c, input)[..3], ["~comb0", name, "~comb0"]);
                assert_eq!(c.renamed_in(Table::Filter, "AA"), Some("~comb0"));
            } else {
                assert_eq!(c.get(aa).name, "AA", "{}", name);
                assert_eq!(targets(&c, input)[..2], [name, "AA"]);
            }
            assert_references_match_jumps(&c, Table::Filter);
        }
    }
}

#[test]
fn logdrop_and_logreject_keep_their_names() {
    // logdrop and logreject (DONT_DELETE, as the classic dynamic blacklist
    // makes them) each have the same rules as a later chain: d1 (`-j DROP`)
    // and c1 (`-j reject`). Order: logdrop, logreject, kx, d1, c1 (l > k >
    // d > c). logdrop and logreject take no part (kept chains): d1 and c1
    // stay as they are; kx (DONT_DELETE too, but not kept) absorbs b1 and
    // is renamed ~comb0. INPUT's jumps follow; the record maps kx and b1
    // -> ~comb0 only.
    let mut c = chains();
    let reject = c.find(Table::Filter, "reject").unwrap();
    let input = c.find(Table::Filter, "INPUT").unwrap();
    let mut ids = Vec::new();
    for (i, (name, target)) in [("logdrop", "DROP"), ("logreject", "reject"), ("kx", "ACCEPT"), ("d1", "DROP"), ("c1", "reject"), ("b1", "ACCEPT")].into_iter().enumerate() {
        let ch = c.new_standard_chain(name).unwrap();
        c.add_ijump(ch, Jump::J, target, vec![]).unwrap();
        c.add_ijump(input, Jump::J, ch, vec![Match::s(format!("10.0.0.{}", i + 1))]).unwrap();
        ids.push(ch);
    }
    for &id in &ids[..3] {
        c.set_optflags(id, OptFlags::DONT_DELETE);
    }
    c.optimize_ruleset(&[Table::Filter], level8(true));
    let (logdrop, logreject, kx, d1, c1, b1) = (ids[0], ids[1], ids[2], ids[3], ids[4], ids[5]);
    assert_eq!(c.get(logdrop).name, "logdrop");
    assert_eq!(c.get(logreject).name, "logreject");
    assert_eq!(c.get(kx).name, "~comb0");
    assert!(c.get(d1).referenced && c.get(c1).referenced && !c.get(b1).referenced);
    assert_eq!(targets(&c, input)[..6], ["logdrop", "logreject", "~comb0", "d1", "c1", "~comb0"]);
    assert_eq!(refs(&c, logdrop), pairs(&[("INPUT", 1)]));
    assert_eq!(refs(&c, logreject), pairs(&[("INPUT", 1)]));
    assert_eq!(refs(&c, reject), pairs(&[("c1", 1), ("logreject", 1)]));
    for n in ["d1", "c1", "logdrop", "logreject"] {
        assert_eq!(c.renamed_in(Table::Filter, n), None, "{}", n);
    }
    assert_eq!(c.renamed_in(Table::Filter, "kx"), Some("~comb0"));
    assert_eq!(c.renamed_in(Table::Filter, "b1"), Some("~comb0"));
    assert_references_match_jumps(&c, Table::Filter);
}
