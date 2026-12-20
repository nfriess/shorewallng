// SPDX-License-Identifier: GPL-2.0-or-later
//! Adjacent rules of a chain merged into one rule with an anonymous set
//! (OPTIMIZE category 16 with the nftables back end).
//!
//! Rules that are the same but for one value of one match become one rule
//! that tests the values as an anonymous set:
//!
//! ```text
//! fib daddr type broadcast counter drop
//! fib daddr type anycast counter drop       ->  fib daddr type { broadcast, anycast, multicast } counter drop
//! fib daddr type multicast counter drop
//! ```
//!
//! The merged rule has one counter, which counts what the rules it replaces
//! counted together. Its comment and its origin (the `#@` line of the
//! script) join theirs as the optimizer's port combining joins them.
//!
//! A packet must meet the merged rule exactly as it met the rules: so the
//! rules are merged only when
//!
//! * they follow each other in one chain, at one shell level, with no
//!   shell command between them ([`merge`] is given such a run);
//! * their matches, in the order written, are the same but for one value,
//!   and their statements, verdict and log prefix are the same;
//! * that value is one of the kinds [`value_kind`] lists, not inverted and
//!   not a run-time value: an interface name (no wildcard), an address or
//!   network, an ICMP type (no code), a TCP flag value, an address type, a
//!   port or port range (numbers);
//! * no two of the values can match the same packet (distinct names and
//!   types, networks and port ranges that do not overlap), so that a packet
//!   matches at most one of the rules, whatever they do (a `jump` returns
//!   and goes on; a rule that only logs or marks does not end the chain);
//! * no match of theirs has state (a rate limit, a connection limit, a
//!   recent list, a random share, a named counter) or is nftables text from
//!   the configuration, which could have;
//! * they have a target: a rule without one is there to count;
//! * the merged comment fits nftables' limit ([`COMMENT_MAX`]) when it is
//!   longer than the first rule's.
//!
//! The caller leaves out the chains whose rules must stay as they are: the
//! dynamic blacklist chain, whose rules the dynamic commands find and
//! change at run time, and accounting chains (unless OPTIMIZE_ACCOUNTING).

use super::rules::{push_comment, Body, Shape};
use super::strings::COMMENT_MAX;
use crate::chains::matchtypes::{AddrTypeOpt, MultiportOpt, PortDir, PortList, TcpOpt};
use crate::chains::{Header, Jump, Match, Target};

/// What a merged value is, for telling whether two values can match one
/// packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Values {
    /// Names or numbers of which a packet has one (an interface, an ICMP
    /// type, a TCP flag value, an address type): different values never
    /// match the same packet.
    Distinct,
    /// Addresses and networks: those that overlap can.
    Addresses,
    /// Ports and port ranges: those that overlap can.
    Ports,
}

/// A value that the shell or nft would expand, or that names more than
/// one thing.
fn plain(v: &str) -> bool {
    !v.is_empty() && !v.contains(['$', ',', '!', ' ', '+', '*', '"', '\\', '`'])
}

/// The ICMP type (no code, not `any`).
fn plain_icmp(v: &str) -> bool {
    plain(v) && !v.contains('/') && v != "any"
}

/// The port side of a port match (`--dport`, `--sport`, `-m multiport
/// --dports`/`--sports`), not inverted.
fn port_side(m: &Match) -> Option<(PortDir, &[TcpOpt])> {
    match m {
        Match::Header { opt: Header::Dport, invert: false, value, tcp } if plain(value) => Some((PortDir::Dst, tcp)),
        Match::Header { opt: Header::Sport, invert: false, value, tcp } if plain(value) => Some((PortDir::Src, tcp)),
        Match::Multiport(opts) => match opts.as_slice() {
            [MultiportOpt::Ports(PortList { invert: false, dir: dir @ (PortDir::Src | PortDir::Dst), ports })] if !ports.contains(['$', '!']) => Some((*dir, &[])),
            _ => None,
        },
        _ => None,
    }
}

/// The one TCP flags test in which `a` and `b` differ, both not inverted and
/// with the same mask; every other test the same.
fn flags_differ(a: &[TcpOpt], b: &[TcpOpt]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut differ = a.iter().zip(b).filter(|(x, y)| x != y);
    match (differ.next(), differ.next()) {
        (Some((TcpOpt::Flags { invert: false, mask: ma, .. }, TcpOpt::Flags { invert: false, mask: mb, .. })), None) => ma == mb,
        _ => false,
    }
}

/// The ICMP type of `-p <proto> --icmp-type <type>` (the type written as
/// part of the protocol), with the protocol.
fn proto_icmp(v: &str) -> Option<(&str, &str)> {
    let (p, rest) = v.split_once(' ')?;
    let t = rest.strip_prefix("--icmp-type ").or_else(|| rest.strip_prefix("--icmpv6-type "))?;
    plain_icmp(t).then_some((p, t))
}

/// The kind of the values in which the matches `a` and `b` (which differ)
/// differ, when that is a value [`merge`] merges; None for any other
/// difference.
fn value_kind(a: &Match, b: &Match) -> Option<Values> {
    use Header::*;
    if let (Some((da, ta)), Some((db, tb))) = (port_side(a), port_side(b)) {
        return (da == db && ta == tb).then_some(Values::Ports);
    }
    match (a, b) {
        (Match::Header { opt: oa, invert: false, value: va, tcp: ta }, Match::Header { opt: ob, invert: false, value: vb, tcp: tb }) if oa == ob => match oa {
            In | Out if ta == tb && plain(va) && plain(vb) => Some(Values::Distinct),
            Source | Dest if ta == tb && network(va).is_some() && network(vb).is_some() => Some(Values::Addresses),
            IcmpType | Icmpv6Type if ta == tb && plain_icmp(va) && plain_icmp(vb) => Some(Values::Distinct),
            Proto if va == vb && flags_differ(ta, tb) => Some(Values::Distinct),
            Proto if ta == tb => match (proto_icmp(va), proto_icmp(vb)) {
                (Some((pa, _)), Some((pb, _))) if pa == pb => Some(Values::Distinct),
                _ => None,
            },
            _ => None,
        },
        (Match::Tcp(ta), Match::Tcp(tb)) if flags_differ(ta, tb) => Some(Values::Distinct),
        (Match::AddrType(oa), Match::AddrType(ob)) if oa.len() == ob.len() => {
            let mut differ = oa.iter().zip(ob).filter(|(x, y)| x != y);
            match (differ.next(), differ.next()) {
                (Some((AddrTypeOpt::Type { invert: false, side: sa, .. }, AddrTypeOpt::Type { invert: false, side: sb, .. })), None) if sa == sb => Some(Values::Distinct),
                _ => None,
            }
        }
        _ => None,
    }
}

/// An address or network (`10.0.0.0/8`, `2001:db8::1`) as the first address
/// and the prefix length, in 128 bits (an IPv4 address in the low 32).
fn network(v: &str) -> Option<(u128, u32)> {
    let (a, len) = match v.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u32>().ok()?)),
        None => (v, None),
    };
    let (bits, width) = match a.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(a) => (u32::from(a) as u128, 32),
        std::net::IpAddr::V6(a) => (u128::from(a), 128),
    };
    let len = len.unwrap_or(width);
    if len > width {
        return None;
    }
    // as 128 bits, the host part cleared
    let host = width - len;
    let first = if host == 0 { bits } else { bits >> host << host };
    Some((first, len + (128 - width)))
}

/// Do the networks `a` and `b` (as [`network`] gives them) overlap?
fn networks_overlap(a: (u128, u32), b: (u128, u32)) -> bool {
    let len = a.1.min(b.1);
    let mask = |x: u128| if len == 0 { 0 } else { x >> (128 - len) };
    mask(a.0) == mask(b.0)
}

/// A port or range as written (`80`, `1024-65535`), as its first and last
/// port.
fn port_range(v: &str) -> Option<(u32, u32)> {
    let (lo, hi) = v.split_once('-').unwrap_or((v, v));
    let (lo, hi) = (lo.parse::<u32>().ok()?, hi.parse::<u32>().ok()?);
    (lo <= hi && hi <= 65535).then_some((lo, hi))
}

/// Can the written values `a` and `b`, of kind `kind`, match one packet?
/// Values that cannot be read count as overlapping.
fn overlap(kind: Values, a: &str, b: &str) -> bool {
    match kind {
        // TCP flags in any order (`syn|fin` is `fin|syn`)
        Values::Distinct => {
            fn flags(v: &str) -> Vec<&str> {
                let mut f: Vec<&str> = v.split('|').collect();
                f.sort_unstable();
                f
            }
            flags(a) == flags(b)
        }
        Values::Addresses => match (network(a), network(b)) {
            (Some(x), Some(y)) => networks_overlap(x, y),
            _ => true,
        },
        Values::Ports => match (port_range(a), port_range(b)) {
            (Some(x), Some(y)) => x.0 <= y.1 && y.0 <= x.1,
            _ => true,
        },
    }
}

/// A written test as its key and its values: `ip saddr 10.0.0.1` is `ip
/// saddr` and `10.0.0.1`, `tcp dport { 80, 443 }` is `tcp dport` and `80`,
/// `443`. None for an inverted test.
fn key_values(part: &str) -> Option<(&str, Vec<&str>)> {
    let (key, values) = match part.strip_suffix(" }").and_then(|p| p.rsplit_once(" { ")) {
        Some((key, set)) => (key, set.split(", ").collect()),
        None => {
            let (key, v) = part.rsplit_once(' ')?;
            (key, vec![v])
        }
    };
    if key.is_empty() || key.ends_with("!=") || values.iter().any(|v| v.is_empty() || v.contains([' ', '{', '}', '$'])) {
        return None;
    }
    Some((key, values))
}

/// Can a rule with this shape be merged with others at all?
fn mergeable(s: &Shape) -> bool {
    let stateful = |m: &Match| matches!(m, Match::Limit(_) | Match::HashLimit(_) | Match::ConnLimit(_) | Match::Recent(_) | Match::Statistic(_) | Match::Nfacct(_) | Match::Module { .. });
    !s.reordered && s.jump.is_some_and(|j| j != Jump::None) && s.target != Target::None && !s.matches.iter().any(|(m, _)| stateful(m))
}

/// The text of a rule's body from its shape, with the written test
/// `replace` (match, part, text) in the place of the one there, and the
/// comment `comment`.
fn body_of(s: &Shape, replace: Option<(usize, usize, &str)>, comment: &str, script: bool) -> Option<Body> {
    let mut body = Body::default();
    for (i, (_, parts)) in s.matches.iter().enumerate() {
        for (j, p) in parts.iter().enumerate() {
            match replace {
                Some((mi, pj, text)) if (mi, pj) == (i, j) => body.push(text),
                _ => body.push(p),
            }
        }
    }
    body.push(&s.action);
    body.literals = s.action_literals.clone();
    push_comment(&mut body, comment, script).ok()?;
    Some(body)
}

/// Join `next` to the joined texts `joined` (comments or origins) as the
/// optimizer joins the comments of the rules it combines (`A, B`, `Others
/// and B`, `A and others`); `last` is the last text joined.
fn join(joined: &mut String, last: &mut String, next: &str) {
    if !next.is_empty() {
        if joined.is_empty() {
            *joined = format!("Others and {}", next);
        } else if next != last {
            joined.push_str(", ");
            joined.push_str(next);
        }
        *last = next.to_string();
    } else {
        const OTHERS: &str = " and others";
        if !joined.is_empty() && last != OTHERS {
            joined.push_str(OTHERS);
        }
        *last = OTHERS.to_string();
    }
}

/// A run of rules being merged.
struct Run<'a> {
    first: &'a Shape,
    script: bool,
    /// The match and the part of it that differ; their kind; the key of
    /// the written test.
    at: Option<(usize, usize, Values, &'a str)>,
    values: Vec<&'a str>,
    /// The joined comments and origins, each with the last one joined.
    comment: (String, String),
    origin: (String, String),
}

/// Does the shape of `b` give its text? (It always should; a rule whose
/// text was written otherwise is left as it is.)
fn consistent(b: &Body, script: bool) -> bool {
    body_of(&b.shape, None, &b.shape.comment, script).is_some_and(|x| x.text == b.text && x.literals == b.literals)
}

impl<'a> Run<'a> {
    /// A run that starts with the rule `first`, if it can be merged.
    fn new(first: &'a Body, origin: &str, script: bool) -> Option<Run<'a>> {
        let s = &first.shape;
        (mergeable(s) && consistent(first, script)).then(|| Run { first: s, script, at: None, values: Vec::new(), comment: (s.comment.clone(), s.comment.clone()), origin: (origin.to_string(), origin.to_string()) })
    }

    /// Add the rule `next` (with its origin) to the run, if it can merge
    /// with the rules of the run.
    fn add(&mut self, next: &'a Body, origin: &str) -> bool {
        let (a, b) = (self.first, &next.shape);
        if !mergeable(b) || a.action != b.action || a.action_literals != b.action_literals || a.jump != b.jump || a.target != b.target || a.matches.len() != b.matches.len() {
            return false;
        }
        let mut differ = a.matches.iter().zip(&b.matches).enumerate().filter(|(_, (x, y))| x != y);
        let (Some((mi, ((ma, pa), (mb, pb)))), None) = (differ.next(), differ.next()) else { return false };
        let Some(kind) = value_kind(ma, mb) else { return false };
        if pa.len() != pb.len() {
            return false;
        }
        let mut parts = pa.iter().zip(pb).enumerate().filter(|(_, (x, y))| x != y);
        let (Some((pj, (ta, tb))), None) = (parts.next(), parts.next()) else { return false };
        let (Some((ka, va)), Some((kb, vb))) = (key_values(ta), key_values(tb)) else { return false };
        if ka != kb || self.at.is_some_and(|at| at != (mi, pj, kind, ka)) || !consistent(next, self.script) {
            return false;
        }
        let values: &[&str] = if self.at.is_none() { &va } else { &self.values };
        let apart = |v: &&str, others: &[&str]| !others.iter().any(|w| overlap(kind, v, w));
        if !vb.iter().enumerate().all(|(i, v)| apart(v, values) && apart(v, &vb[..i])) {
            return false;
        }
        let (mut comment, mut last) = self.comment.clone();
        join(&mut comment, &mut last, &b.comment);
        if comment != self.comment.0 && comment.len() > COMMENT_MAX {
            return false;
        }
        if self.at.is_none() {
            self.values = va;
        }
        self.values.extend(vb);
        self.at = Some((mi, pj, kind, ka));
        self.comment = (comment, last);
        join(&mut self.origin.0, &mut self.origin.1, origin);
        true
    }

    /// The merged rule and its origin.
    fn finish(self) -> Option<(Body, String)> {
        let (mi, pj, _, key) = self.at?;
        let test = format!("{} {{ {} }}", key, self.values.join(", "));
        let body = body_of(self.first, Some((mi, pj, &test)), &self.comment.0, self.script)?;
        Some((body, self.origin.0))
    }
}

/// Merge what can be merged of `rules`, adjacent rules of one chain at one
/// shell level (with their origins), in order. `script` says how the
/// comments are quoted (see [`super::strings::quoted`]).
pub fn merge(rules: Vec<(Body, String)>, script: bool) -> Vec<(Body, String)> {
    // the runs, by their first rule, as the number of rules and the merged
    // rule
    let mut merged: Vec<(usize, usize, (Body, String))> = Vec::new();
    let mut i = 0;
    while i < rules.len() {
        let (first, origin) = &rules[i];
        let mut j = i + 1;
        if let Some(mut run) = Run::new(first, origin, script) {
            while j < rules.len() && run.add(&rules[j].0, &rules[j].1) {
                j += 1;
            }
            match run.finish() {
                Some(m) if j > i + 1 => merged.push((i, j - i, m)),
                _ => j = i + 1,
            }
        }
        i = j;
    }
    if merged.is_empty() {
        return rules;
    }
    let mut out = Vec::with_capacity(rules.len());
    let mut runs = merged.into_iter().peekable();
    let mut skip = 0;
    for (i, r) in rules.into_iter().enumerate() {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        match runs.next_if(|(start, _, _)| *start == i) {
            Some((_, len, m)) => {
                out.push(m);
                skip = len - 1;
            }
            None => out.push(r),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::nftables::rules::{rule_body, Place, Text};
    use crate::backend::nftables::sets::Sets;
    use crate::backend::nftables::strings;
    use crate::chains::targettypes::{LogTarget, MarkSet};
    use crate::chains::{Chains, Rule, Table};
    use crate::family::Family;

    const PREVIEW: Text = Text { script: false, log_prefix_max: strings::LOG_PREFIX_MAX, bitwise: false, secmark: false };

    fn chains(family: Family) -> Chains {
        let mut c = Chains::new(family, true);
        c.initialize_chain_table(false, false, false).unwrap();
        for n in ["net-fw", "loc-fw", "reject"] {
            c.new_standard_chain(n).unwrap();
        }
        c
    }

    fn rule(matches: Vec<Match>, target: Target) -> Rule {
        Rule { matches, jump: Some(Jump::J), target, ..Default::default() }
    }

    /// The rules (each with its origin) merged, as the bodies' texts and
    /// the origins.
    fn merged_of(family: Family, rules: Vec<(Rule, &str)>) -> Vec<(String, String)> {
        let c = chains(family);
        let mut sets = Sets::default();
        let bodies = rules.into_iter().map(|(r, o)| (rule_body(&c, Table::Filter, &r, PREVIEW, Place::default(), &mut sets).unwrap(), o.to_string())).collect();
        merge(bodies, false).into_iter().map(|(b, o)| (b.text, o)).collect()
    }

    fn merged(rules: Vec<Rule>) -> Vec<String> {
        merged_of(Family::Ipv4, rules.into_iter().map(|r| (r, "")).collect()).into_iter().map(|(t, _)| t).collect()
    }

    fn addrtype(kind: &str) -> Match {
        Match::module("addrtype", format!("--dst-type {}", kind))
    }

    #[test]
    fn address_types() {
        let r = |k: &str| rule(vec![addrtype(k)], Target::Drop);
        assert_eq!(merged(vec![r("BROADCAST"), r("ANYCAST"), r("MULTICAST")]), ["fib daddr type { broadcast, anycast, multicast } counter drop"]);
        // the same type twice would act twice with a jump: left alone
        assert_eq!(merged(vec![r("BROADCAST"), r("BROADCAST")]).len(), 2);
    }

    #[test]
    fn icmp_types_with_their_comment() {
        let r = |t: &str| {
            let mut r = rule(vec![Match::p("58"), Match::header(Header::Icmpv6Type, t)], Target::Accept);
            r.comment = "Needed ICMP types (RFC4890)".into();
            r
        };
        let got = merged_of(Family::Ipv6, vec![(r("1"), "a:16"), (r("2"), "a:17"), (r("133"), "a:22")]);
        assert_eq!(got, [("icmpv6 type { 1, 2, 133 } counter accept comment \"Needed ICMP types (RFC4890)\"".to_string(), "a:16, a:17, a:22".to_string())]);
        // the type in the protocol (`-p 58 --icmpv6-type 1`)
        let r = |t: &str| rule(vec![Match::p(format!("58 --icmpv6-type {}", t))], Target::Accept);
        assert_eq!(merged_of(Family::Ipv6, vec![(r("1"), ""), (r("2"), "")]).len(), 1);
        // a type with a code merges with the same type's other codes only
        let r = |t: &str| rule(vec![Match::p("1"), Match::header(Header::IcmpType, t)], Target::Accept);
        assert_eq!(merged(vec![r("port-unreachable"), r("host-unreachable")]), ["icmp type 3 icmp code { 3, 1 } counter accept"]);
        assert_eq!(merged(vec![r("port-unreachable"), r("echo-request")]).len(), 2);
        // `any` is not a type
        assert_eq!(merged(vec![r("any"), r("echo-request")]).len(), 2);
    }

    /// Addresses and networks merge when they cannot overlap, whatever the
    /// verdict: nested networks, which a jump would meet twice, never.
    #[test]
    fn addresses() {
        let r = |s: &str, t: Target| rule(vec![Match::s(s)], t);
        let net = |t: Target| merged(vec![r("10.0.0.0/8", t.clone()), r("169.254.0.0/16", t.clone()), r("192.168.0.0/16", t)]);
        assert_eq!(net(Target::Accept), ["ip saddr { 10.0.0.0/8, 169.254.0.0/16, 192.168.0.0/16 } counter accept"]);
        assert_eq!(net(Target::Chain("net-fw".into())), ["ip saddr { 10.0.0.0/8, 169.254.0.0/16, 192.168.0.0/16 } counter jump net-fw"]);
        for t in [Target::Accept, Target::Chain("net-fw".into())] {
            assert_eq!(merged(vec![r("10.0.0.0/8", t.clone()), r("10.1.0.0/16", t.clone())]).len(), 2);
            assert_eq!(merged(vec![r("10.0.0.1", t.clone()), r("10.0.0.0/30", t.clone())]).len(), 2);
            assert_eq!(merged(vec![r("10.0.0.1", t.clone()), r("10.0.0.1/32", t.clone())]).len(), 2);
        }
        // the run ends at the first value that overlaps one before it
        assert_eq!(merged(vec![r("10.0.0.1", Target::Accept), r("10.0.0.2", Target::Accept), r("10.0.0.0/24", Target::Accept), r("10.0.0.3", Target::Accept)]), ["ip saddr { 10.0.0.1, 10.0.0.2 } counter accept", "ip saddr 10.0.0.0/24 counter accept", "ip saddr 10.0.0.3 counter accept"]);
        let r6 = |s: &str| (rule(vec![Match::d(s)], Target::Accept), "");
        assert_eq!(merged_of(Family::Ipv6, vec![r6("::"), r6("fe80::/10")])[0].0, "ip6 daddr { ::, fe80::/10 } counter accept");
        assert_eq!(merged_of(Family::Ipv6, vec![r6("fe80::1"), r6("fe80::/10")]).len(), 2);
        // a range, a list, a name: left alone
        assert_eq!(merged(vec![r("10.0.0.1-10.0.0.5", Target::Accept), r("10.0.1.1", Target::Accept)]).len(), 2);
        assert_eq!(merged(vec![r("10.0.0.1,10.0.0.2", Target::Accept), r("10.0.1.1", Target::Accept)]).len(), 2);
        assert_eq!(merged(vec![r("host.example", Target::Accept), r("10.0.1.1", Target::Accept)]).len(), 2);
    }

    /// Interface names merge; a wildcard (`ppp+`) can match the same packet
    /// as another name and is left alone.
    #[test]
    fn interfaces() {
        let o = |i: &str| rule(vec![Match::o(i)], Target::Chain("net-fw".into()));
        assert_eq!(merged(vec![o("eth0"), o("eth1")]), ["oifname { \"eth0\", \"eth1\" } counter jump net-fw"]);
        assert_eq!(merged(vec![o("ppp+"), o("ppp0")]).len(), 2);
        assert_eq!(merged(vec![o("eth0"), o("ppp+")]).len(), 2);
        // the interface dispatch (another target each) is not a set
        let i = |i: &str, c: &str| rule(vec![Match::i(i)], Target::Chain(c.into()));
        assert_eq!(merged(vec![i("eth0", "net-fw"), i("eth1", "loc-fw")]).len(), 2);
    }

    #[test]
    fn inverted_matches_stay() {
        let r = |s: &str| rule(vec![Match::s(s)], Target::Drop);
        assert_eq!(merged(vec![r("! 10.0.0.1"), r("! 10.0.0.2")]), ["ip saddr != 10.0.0.1 counter drop", "ip saddr != 10.0.0.2 counter drop"]);
        let r = |k: &str| rule(vec![Match::module("addrtype", format!("! --dst-type {}", k))], Target::Drop);
        assert_eq!(merged(vec![r("BROADCAST"), r("MULTICAST")]).len(), 2);
        let r = |i: &str| rule(vec![Match::i(i)], Target::Drop);
        assert_eq!(merged(vec![r("! eth0"), r("! eth1")]).len(), 2);
    }

    /// A rate limit, a recent list, a random share or a named counter has
    /// state of its own in each rule.
    #[test]
    fn stateful_matches_stay() {
        for m in [
            Match::module("limit", "--limit 1/sec"),
            Match::module("recent", "--name x --set"),
            Match::module("statistic", "--mode random --probability 0.5"),
            Match::module("nfacct", "--nfacct-name a"),
            Match::module("connlimit", "--connlimit-above 2"),
        ] {
            let r = |s: &str| rule(vec![Match::p("6"), Match::s(s), m.clone()], Target::Accept);
            assert_eq!(merged(vec![r("10.0.0.1"), r("10.0.0.2")]).len(), 2, "{:?}", m);
        }
        let r = |s: &str| rule(vec![Match::p("6"), Match::s(s), Match::dport("22")], Target::Accept);
        assert_eq!(merged(vec![r("10.0.0.1"), r("10.0.0.2")]), ["ip saddr { 10.0.0.1, 10.0.0.2 } tcp dport 22 counter accept"]);
    }

    /// A value that the script gives at run time may be empty or a list.
    #[test]
    fn run_time_values_stay() {
        let r = |s: &str| rule(vec![Match::s(s)], Target::Accept);
        assert_eq!(merged(vec![r("$ADDR"), r("10.0.0.2")]).len(), 2);
        assert_eq!(merged(vec![r("10.0.0.2"), r("$ADDR")]).len(), 2);
        let r = |i: &str| rule(vec![Match::i(i)], Target::Accept);
        assert_eq!(merged(vec![r("$IF"), r("eth1")]).len(), 2);
        // a run-time value that the rules share is kept as it is
        let r = |s: &str| rule(vec![Match::i("$IF"), Match::s(s)], Target::Accept);
        assert_eq!(merged(vec![r("10.0.0.1"), r("10.0.0.2")]), ["iifname \"$IF\" ip saddr { 10.0.0.1, 10.0.0.2 } counter accept"]);
    }

    /// Everything but the one value must be the same: the other matches,
    /// the statements, the verdict, the log prefix.
    #[test]
    fn only_one_value_differs() {
        let r = |i: &str, s: &str| rule(vec![Match::i(i), Match::s(s)], Target::Accept);
        assert_eq!(merged(vec![r("eth0", "10.0.0.1"), r("eth1", "10.0.0.2")]).len(), 2);
        // the second rule fixes which value the run merges
        assert_eq!(merged(vec![r("eth0", "10.0.0.1"), r("eth0", "10.0.0.2"), r("eth1", "10.0.0.2")]), ["iifname \"eth0\" ip saddr { 10.0.0.1, 10.0.0.2 } counter accept", "iifname \"eth1\" ip saddr 10.0.0.2 counter accept"]);
        let s = |s: &str, t: Target| rule(vec![Match::s(s)], t);
        assert_eq!(merged(vec![s("10.0.0.1", Target::Accept), s("10.0.0.2", Target::Drop)]).len(), 2);
        let log = |p: &str| Target::Log(LogTarget { flags: vec![], level: Some("6".into()), prefix: Some(p.into()) });
        assert_eq!(merged(vec![s("10.0.0.1", log("a ")), s("10.0.0.2", log("b "))]).len(), 2);
        assert_eq!(merged(vec![s("10.0.0.1", log("a ")), s("10.0.0.2", log("a "))]), ["ip saddr { 10.0.0.1, 10.0.0.2 } counter log prefix \"a \" level info"]);
        let mark = |v: &str| Target::Mark(MarkSet::Set(v.into()));
        assert_eq!(merged(vec![s("10.0.0.1", mark("0x1/0xff")), s("10.0.0.2", mark("0x2/0xff"))]).len(), 2);
        // goto and jump differ
        let mut g = s("10.0.0.2", Target::Chain("net-fw".into()));
        g.jump = Some(Jump::G);
        assert_eq!(merged(vec![s("10.0.0.1", Target::Chain("net-fw".into())), g]).len(), 2);
        // one more match
        assert_eq!(merged(vec![s("10.0.0.1", Target::Accept), rule(vec![Match::s("10.0.0.2"), Match::p("6")], Target::Accept)]).len(), 2);
    }

    /// A rule without a target counts: it is left as it is.
    #[test]
    fn counting_rules_stay() {
        let r = |s: &str| Rule { matches: vec![Match::s(s)], jump: Some(Jump::None), target: Target::None, ..Default::default() };
        assert_eq!(merged(vec![r("10.0.0.1"), r("10.0.0.2")]).len(), 2);
    }

    /// Ports and port ranges merge when they do not overlap, with the
    /// lists of `-m multiport` and without OPTIMIZE's limit of 15.
    #[test]
    fn ports() {
        let d = |p: &str| rule(vec![Match::p("6"), Match::dport(p)], Target::Accept);
        assert_eq!(merged(vec![d("22"), d("80")]), ["tcp dport { 22, 80 } counter accept"]);
        assert_eq!(merged(vec![d("1024:2048"), d("2000")]).len(), 2);
        let m = |p: &str| rule(vec![Match::p("6"), Match::module("multiport", format!("--dports {}", p))], Target::Accept);
        let list: Vec<String> = (1..=15).map(|p| p.to_string()).collect();
        assert_eq!(merged(vec![m(&list.join(",")), d("16"), d("17")]), [format!("tcp dport {{ {}, 16, 17 }} counter accept", list.join(", "))]);
        assert_eq!(merged(vec![m("22,80"), m("80,443")]).len(), 2);
        // source and destination ports do not mix, nor protocols
        let s = |p: &str| rule(vec![Match::p("6"), Match::sport(p)], Target::Accept);
        assert_eq!(merged(vec![d("22"), s("80")]).len(), 2);
        let u = |p: &str| rule(vec![Match::p("17"), Match::dport(p)], Target::Accept);
        assert_eq!(merged(vec![d("22"), u("80")]).len(), 2);
        // either port (`--ports`) is a pair of sets: left alone
        let e = |p: &str| rule(vec![Match::p("6"), Match::module("multiport", format!("--ports {}", p))], Target::Accept);
        assert_eq!(merged(vec![e("22"), e("80")]).len(), 2);
    }

    #[test]
    fn tcp_flags() {
        let f = |set: &str| rule(vec![Match::p(format!("tcp --tcp-flags ALL {}", set))], Target::Chain("net-fw".into()));
        assert_eq!(merged(vec![f("FIN,URG,PSH"), f("NONE")]), ["tcp flags & (fin|syn|rst|psh|ack|urg) == { fin|urg|psh, 0x0 } counter jump net-fw"]);
        // the same flags in another order are the same value
        assert_eq!(merged(vec![f("FIN,URG"), f("URG,FIN")]).len(), 2);
        let g = |mask: &str| rule(vec![Match::p(format!("tcp --tcp-flags {} SYN", mask))], Target::Drop);
        assert_eq!(merged(vec![g("SYN,RST"), g("SYN,FIN")]).len(), 2);
        let i = |set: &str| rule(vec![Match::p(format!("tcp ! --tcp-flags ALL {}", set))], Target::Drop);
        assert_eq!(merged(vec![i("SYN"), i("FIN")]).len(), 2);
    }

    /// Comments and origins are joined as the optimizer joins comments;
    /// a joined comment longer than nftables takes ends the run.
    #[test]
    fn comments_and_origins_joined() {
        let r = |s: &str, c: &str| {
            let mut r = rule(vec![Match::s(s)], Target::Accept);
            r.comment = c.into();
            r
        };
        let got = merged_of(Family::Ipv4, vec![(r("10.0.0.1", "A"), "f:1"), (r("10.0.0.2", "A"), "f:2"), (r("10.0.0.3", "B"), "f:2"), (r("10.0.0.4", ""), "")]);
        assert_eq!(got, [("ip saddr { 10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4 } counter accept comment \"A, B and others\"".to_string(), "f:1, f:2 and others".to_string())]);
        let got = merged_of(Family::Ipv4, vec![(r("10.0.0.1", ""), ""), (r("10.0.0.2", "B"), "g:3")]);
        assert_eq!(got, [("ip saddr { 10.0.0.1, 10.0.0.2 } counter accept comment \"Others and B\"".to_string(), "Others and g:3".to_string())]);
        let long = "c".repeat(70);
        let got = merged_of(Family::Ipv4, vec![(r("10.0.0.1", &long), ""), (r("10.0.0.2", "d"), ""), (r("10.0.0.3", &"e".repeat(70)), "")]);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, format!("ip saddr {{ 10.0.0.1, 10.0.0.2 }} counter accept comment \"{}, d\"", long));
        // the same long comment does not grow
        let long = "c".repeat(200);
        let got = merged_of(Family::Ipv4, vec![(r("10.0.0.1", &long), ""), (r("10.0.0.2", &long), "")]);
        assert_eq!(got, [(format!("ip saddr {{ 10.0.0.1, 10.0.0.2 }} counter accept comment \"{}\"", "c".repeat(128)), String::new())]);
    }

    /// The script's escapes of a joined comment.
    #[test]
    fn script_comments() {
        let c = chains(Family::Ipv4);
        let text = Text { script: true, ..PREVIEW };
        let r = |s: &str, c: &str| {
            let mut r = rule(vec![Match::s(s)], Target::Accept);
            r.comment = c.into();
            r
        };
        let mut sets = Sets::default();
        let bodies = [r("10.0.0.1", "a $x"), r("10.0.0.2", "b \\ c")].iter().map(|r| (rule_body(&c, Table::Filter, r, text, Place::default(), &mut sets).unwrap(), String::new())).collect();
        let got = merge(bodies, true);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0.text, "ip saddr { 10.0.0.1, 10.0.0.2 } counter accept comment \"a \\$x, b \\\\ c\"");
        assert_eq!(got[0].0.literals, ["a $x, b \\ c"]);
    }

    #[test]
    fn values() {
        assert_eq!(network("10.1.2.3/8"), Some((10 << 24, 104)));
        assert_eq!(network("::"), Some((0, 128)));
        assert_eq!(network("10.0.0.1/33"), None);
        assert!(networks_overlap(network("0.0.0.0/0").unwrap(), network("10.0.0.1").unwrap()));
        assert!(!networks_overlap(network("10.0.0.0/9").unwrap(), network("10.128.0.0/9").unwrap()));
        // IPv4 and IPv6 never meet in one family; as numbers they do not overlap
        assert!(!networks_overlap(network("0.0.0.1").unwrap(), network("::2").unwrap()));
        assert_eq!(port_range("1024-65535"), Some((1024, 65535)));
        assert_eq!(port_range("ssh"), None);
        assert!(overlap(Values::Ports, "ssh", "22"));
        assert_eq!(key_values("tcp dport { 80, 443 }"), Some(("tcp dport", vec!["80", "443"])));
        assert_eq!(key_values("iifname \"eth0\""), Some(("iifname", vec!["\"eth0\""])));
        assert_eq!(key_values("ip saddr != 10.0.0.1"), None);
    }
}
