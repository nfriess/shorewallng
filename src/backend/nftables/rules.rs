// SPDX-License-Identifier: GPL-2.0-or-later
//! One rule of the chain table as the body of an nft `add rule` command:
//! its matches ([`super::matches`]), its target as statements and a verdict
//! ([`super::targets`]), and its comment.
//!
//! iptables text from the configuration is read again first
//! ([`super::rawtext`]). For a match or target that the writer does not
//! write, it gives a [`Missing`], which names it, and the compile stops with
//! an error that says the nftables back end does not support it yet.

use super::matches::{self, Cx};
use super::rawtext;
use super::sets::Sets;
use super::strings::{self, Kind};
use super::targets;
use crate::chains::{Chains, Header, Jump, Match, Rule, Table, Target};

/// What the writer cannot write yet, or cannot write at all, in a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Missing {
    /// A match, target or command that the writer does not write yet,
    /// described for the error message (`the match -m recent`).
    NotYet(String),
    /// Text that nftables cannot take: the kind of text and the character.
    Refused(Kind, char),
    /// A feature that the nftables back end does not have at all, described
    /// for the error message (`ipset counter matches`).
    Unsupported(String),
    /// iptables text from the configuration that has no nftables form
    /// ([`super::rawtext`]): the text.
    Untranslated(String),
}

/// How the rule's text from the configuration is written, and what the
/// kernel can do.
#[derive(Debug, Clone, Copy)]
pub struct Text {
    /// For the script (here-document escapes), or for the preview.
    pub script: bool,
    /// The longest log prefix, in bytes.
    pub log_prefix_max: usize,
    /// The kernel combines two run-time values in one statement
    /// (NFT_REG_BITWISE): a mark is copied with a mask in one rule.
    pub bitwise: bool,
    /// The kernel and nft have secmark objects (NFT_SECMARK).
    pub secmark: bool,
}

/// The side of a NAT that a nat chain is on: reached from PREROUTING or
/// OUTPUT (the destination), or from INPUT or POSTROUTING (the source).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Destination,
    Source,
}

/// Where a rule is written, which some targets depend on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Place {
    /// In a nat chain: the side of the NAT, when the chain is on one side
    /// only.
    pub nat: Option<Side>,
    /// In the copy of a raw chain that runs after connection tracking
    /// (see [`super::targets`]).
    pub conntrack: bool,
}

/// The body of an `add rule` command: matches, statements and verdict,
/// then the comment.
#[derive(Debug, Default)]
pub struct Body {
    pub text: String,
    /// The comment and log prefix as nft reads them, before the script's
    /// escapes.
    pub literals: Vec<String>,
    /// The parts the text is made of, which [`super::merge`] reads.
    pub shape: Box<Shape>,
}

/// The parts of a rule's body: each match as the rule has it (after
/// [`rawtext`]), with the text written for it, in the order written; the
/// text of the statements and verdict, and their literals (the log
/// prefix); the comment, before it is cut and quoted; and what the rule
/// does when it matches.
#[derive(Debug, Default, Clone)]
pub struct Shape {
    pub matches: Vec<(Match, Vec<String>)>,
    pub action: String,
    pub action_literals: Vec<String>,
    pub comment: String,
    pub jump: Option<Jump>,
    pub target: Target,
    /// The matches were moved ahead of a statement (see [`rule_body`]).
    pub reordered: bool,
}

impl Body {
    pub(super) fn push(&mut self, part: &str) {
        if part.is_empty() {
            return;
        }
        if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(part);
    }
}

/// The body of the `add rule` command of `r`, a rule (not a command) of a
/// chain of `table`, written at `place`. The sets and helper objects that
/// it needs are added to `sets`.
pub fn rule_body(chains: &Chains, table: Table, r: &Rule, text: Text, place: Place, sets: &mut Sets) -> Result<Body, Missing> {
    let translated = rawtext::rule(r)?;
    let r = translated.as_ref().unwrap_or(r);
    let mut body = Body::default();
    let mut rule_matches: Vec<&Match> = r.matches.iter().filter(|m| !m.is_control()).collect();
    // iptables tests a rule's interfaces, addresses and protocol (its IP
    // part) before its other matches, nftables in the order written; the
    // order shows when a match that is a statement in nftables (a counter,
    // a rate limit, a set update) comes before one of them, so then they
    // are written first, the protocol too
    let ip_part = |m: &&Match| matches!(m, Match::Header { opt: Header::In | Header::Out | Header::Source | Header::Dest | Header::Proto, .. });
    let first_statement = rule_matches.iter().position(|m| statement(m));
    let reordered = first_statement.is_some_and(|i| rule_matches[i + 1..].iter().any(ip_part));
    if reordered {
        let (mut first, rest): (Vec<&Match>, Vec<&Match>) = rule_matches.into_iter().partition(ip_part);
        first.extend(rest);
        rule_matches = first;
    }
    let proto = rule_matches.iter().find_map(|m| match m {
        Match::Header { opt: Header::Proto, invert: false, value, .. } => Some(value.as_str()),
        _ => None,
    });
    let proto_implied = !reordered && proto.is_some_and(|p| matches::proto_implied(p, &rule_matches));
    let mut cx = Cx { family: chains.family, proto, proto_implied, sets };
    for m in &rule_matches {
        let mut parts = Vec::new();
        matches::write_match(&mut cx, m, &mut parts)?;
        for p in &parts {
            body.push(p);
        }
        if !matches!(m, Match::Comment(_)) {
            body.shape.matches.push(((*m).clone(), parts));
        }
    }
    let written = body.text.len();
    targets::write_target(chains, table, r, text, place, sets, &mut body)?;
    body.shape.action = body.text[written..].trim_start().to_string();
    body.shape.action_literals = body.literals.clone();
    body.shape.jump = r.jump;
    body.shape.target = r.target.clone();
    body.shape.reordered = reordered;
    let mut comment = r.comment.clone();
    for m in &rule_matches {
        if let Match::Comment(c) = m {
            if !comment.is_empty() {
                comment.push(' ');
            }
            comment.push_str(c);
        }
    }
    push_comment(&mut body, &comment, text.script).map_err(|c| Missing::Refused(Kind::Comment, c))?;
    body.shape.comment = comment;
    Ok(body)
}

/// Add the comment `comment` (if any) to the end of `body`, cut to
/// nftables' limit, quoted for the script (`script`) or the preview. The
/// character that nft cannot take in a comment, if it has one.
pub(super) fn push_comment(body: &mut Body, comment: &str, script: bool) -> Result<(), char> {
    if !comment.is_empty() {
        let inner = strings::nft_string(comment, Kind::Comment, strings::COMMENT_MAX)?;
        body.push(&format!("comment {}", strings::quoted(inner, Kind::Comment, script)));
        body.literals.push(inner.to_string());
    }
    Ok(())
}

/// Is `m` written as a statement that changes state when the packet
/// reaches it (a counter, a rate limit, a set update, a random number)?
fn statement(m: &Match) -> bool {
    matches!(m.module_name(), Some("limit" | "hashlimit" | "connlimit" | "recent" | "statistic" | "nfacct"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::matchtypes::CtField;
    use crate::chains::targettypes::{LogFlag, LogTarget};
    use crate::chains::{Jump, Target};
    use crate::family::Family;

    const PREVIEW: Text = Text { script: false, log_prefix_max: strings::LOG_PREFIX_MAX, bitwise: false, secmark: false };
    const SCRIPT: Text = Text { script: true, log_prefix_max: strings::LOG_PREFIX_MAX, bitwise: false, secmark: false };

    fn chains() -> Chains {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        c.new_standard_chain("net-fw").unwrap();
        c.new_standard_chain("reject").unwrap();
        c
    }

    fn rule(matches: Vec<Match>, jump: Jump, target: Target) -> Rule {
        Rule { matches, jump: Some(jump), target, ..Default::default() }
    }

    fn body(r: &Rule, text: Text) -> Result<String, Missing> {
        rule_body(&chains(), Table::Filter, r, text, Place::default(), &mut Sets::default()).map(|b| b.text)
    }

    #[test]
    fn verdicts() {
        assert_eq!(body(&rule(vec![], Jump::J, Target::Accept), PREVIEW).unwrap(), "counter accept");
        assert_eq!(body(&rule(vec![], Jump::J, Target::Drop), PREVIEW).unwrap(), "counter drop");
        assert_eq!(body(&rule(vec![], Jump::J, Target::Return), PREVIEW).unwrap(), "counter return");
        assert_eq!(body(&rule(vec![], Jump::J, Target::Chain("net-fw".into())), PREVIEW).unwrap(), "counter jump net-fw");
        assert_eq!(body(&rule(vec![], Jump::G, Target::Chain("reject".into())), PREVIEW).unwrap(), "counter goto .kreject");
        assert_eq!(body(&rule(vec![], Jump::J, Target::Chain("nosuch".into())), PREVIEW), Err(Missing::NotYet("the target nosuch".into())));
        assert_eq!(body(&rule(vec![], Jump::J, Target::Reject(None)), PREVIEW).unwrap(), "counter reject");
        // every rule counts its packets; a rule without a target only that
        assert_eq!(body(&rule(vec![Match::i("eth0")], Jump::None, Target::None), PREVIEW).unwrap(), "iifname \"eth0\" counter");
    }

    #[test]
    fn interfaces_alone_and_inverted() {
        assert_eq!(body(&rule(vec![Match::i("eth0")], Jump::J, Target::Accept), PREVIEW).unwrap(), "iifname \"eth0\" counter accept");
        assert_eq!(body(&rule(vec![Match::o("ppp+")], Jump::J, Target::Accept), PREVIEW).unwrap(), "oifname \"ppp*\" counter accept");
        assert_eq!(body(&rule(vec![Match::i("! lo")], Jump::J, Target::Drop), PREVIEW).unwrap(), "iifname != \"lo\" counter drop");
        assert_eq!(body(&rule(vec![Match::i("eth0"), Match::o("! eth1")], Jump::J, Target::Accept), PREVIEW).unwrap(), "iifname \"eth0\" oifname != \"eth1\" counter accept");
    }

    #[test]
    fn connection_states() {
        let r = |m: Match| body(&rule(vec![m], Jump::J, Target::Accept), PREVIEW);
        assert_eq!(r(Match::state("ESTABLISHED,RELATED")).unwrap(), "ct state established,related counter accept");
        assert_eq!(r(Match::Conntrack { field: CtField::State, invert: true, value: "INVALID".into() }).unwrap(), "ct state != invalid counter accept");
        assert_eq!(r(Match::Conntrack { field: CtField::State, invert: true, value: "NEW,UNTRACKED".into() }).unwrap(), "ct state & (new|untracked) == 0 counter accept");
        assert_eq!(r(Match::State { invert: false, states: "NEW".into() }).unwrap(), "ct state new counter accept");
        assert_eq!(r(Match::State { invert: true, states: "ESTABLISHED,RELATED".into() }).unwrap(), "ct state & (established|related) == 0 counter accept");
        assert_eq!(r(Match::state("FOO")), Err(Missing::NotYet("the connection state FOO".into())));
        assert_eq!(r(Match::Conntrack { field: CtField::Expire, invert: false, value: "10".into() }), Err(Missing::NotYet("the match -m conntrack --ctexpire".into())));
        assert_eq!(r(Match::module("recent", "--name x --rcheck --hitcount 2")), Err(Missing::Unsupported("the hit count of the recent match (-m recent --hitcount)".into())));
    }

    /// The protocol is left out when a match of its header tests it too.
    #[test]
    fn protocols_that_go_without_saying() {
        let r = |m: Vec<Match>| body(&rule(m, Jump::J, Target::Accept), PREVIEW).unwrap();
        assert_eq!(r(vec![Match::p("6"), Match::dport("22")]), "tcp dport 22 counter accept");
        assert_eq!(r(vec![Match::p("udp"), Match::module("multiport", "--dports 53,67:68")]), "udp dport { 53, 67-68 } counter accept");
        assert_eq!(r(vec![Match::p("tcp --tcp-flags SYN,RST SYN")]), "tcp flags & (syn|rst) == syn counter accept");
        assert_eq!(r(vec![Match::p("1"), Match::header(Header::IcmpType, "8")]), "icmp type 8 counter accept");
        assert_eq!(r(vec![Match::p("6")]), "meta l4proto 6 counter accept");
        assert_eq!(r(vec![Match::p("! 6")]), "meta l4proto != 6 counter accept");
        assert_eq!(r(vec![Match::p("2")]), "meta l4proto 2 counter accept");
        assert_eq!(r(vec![Match::state("INVALID"), Match::p("6")]), "ct state invalid meta l4proto 6 counter accept");
    }

    #[test]
    fn rule_sets() {
        let mut sets = Sets::default();
        let mut r = rule(vec![Match::module("hashlimit", "--hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip")], Jump::J, Target::Log(LogTarget { flags: vec![], level: Some("6".into()), prefix: Some("net-fw DROP ".into()) }));
        r.logprefix = true;
        let b = rule_body(&chains(), Table::Filter, &r, PREVIEW, Place::default(), &mut sets).unwrap();
        assert_eq!(b.text, "update @hashlimit.lograte { ip saddr limit rate 1/second burst 10 packets } counter log prefix \"net-fw DROP \" level info");
        let b = rule_body(&chains(), Table::Filter, &r, PREVIEW, Place::default(), &mut sets).unwrap();
        assert!(b.text.starts_with("update @hashlimit.lograte "));
        assert_eq!(sets.defs.len(), 1);
    }

    /// A statement before the rule's interfaces, addresses or protocol:
    /// those are tested first, as iptables tests them.
    #[test]
    fn statements_after_the_ip_part() {
        let r = |m: Vec<Match>| body(&rule(m, Jump::None, Target::None), PREVIEW).unwrap();
        let nfacct = |n: &str| Match::module("nfacct", format!("--nfacct-name {}", n));
        assert_eq!(r(vec![nfacct("a"), Match::p("17"), nfacct("b")]), "meta l4proto 17 counter name \"nfacct.a\" counter name \"nfacct.b\" counter");
        assert_eq!(
            r(vec![nfacct("a"), Match::p("6"), Match::dport("80"), nfacct("b"), Match::i("eth0")]),
            "meta l4proto 6 iifname \"eth0\" counter name \"nfacct.a\" tcp dport 80 counter name \"nfacct.b\" counter"
        );
        assert_eq!(r(vec![Match::p("6"), Match::dport("80"), nfacct("b"), Match::i("eth0")]), "meta l4proto 6 iifname \"eth0\" tcp dport 80 counter name \"nfacct.b\" counter");
        // in order, nothing moves
        assert_eq!(r(vec![Match::p("6"), Match::dport("80"), Match::i("eth0"), nfacct("b")]), "tcp dport 80 iifname \"eth0\" counter name \"nfacct.b\" counter");
        assert_eq!(r(vec![Match::module("limit", "--limit 1/sec"), Match::s("10.0.0.1")]), "ip saddr 10.0.0.1 limit rate 1/second burst 5 packets counter");
    }

    #[test]
    fn comments_of_matches() {
        let mut r = rule(vec![Match::Comment("from text".into())], Jump::J, Target::Accept);
        assert_eq!(body(&r, PREVIEW).unwrap(), "counter accept comment \"from text\"");
        r.comment = "SSH".into();
        assert_eq!(body(&r, PREVIEW).unwrap(), "counter accept comment \"SSH from text\"");
    }

    #[test]
    fn log_and_comment() {
        let log = |level: &str, flags: Vec<LogFlag>, prefix: &str| Target::Log(LogTarget { flags, level: Some(level.into()), prefix: Some(prefix.into()) });
        let mut r = rule(vec![], Jump::J, log("6", vec![], "net-fw DROP "));
        r.logprefix = true;
        assert_eq!(body(&r, PREVIEW).unwrap(), "counter log prefix \"net-fw DROP \" level info");
        r.target = log("warning", vec![LogFlag::TcpOptions, LogFlag::IpOptions, LogFlag::TcpSequence, LogFlag::Uid, LogFlag::MacDecode], "x");
        assert_eq!(body(&r, PREVIEW).unwrap(), "counter log prefix \"x\" level warn flags tcp sequence,options flags ip options flags skuid flags ether");
        r.target = log("8", vec![], "x");
        assert_eq!(body(&r, PREVIEW), Err(Missing::NotYet("the log level 8".into())));
        r.target = log("info", vec![], "a $x");
        assert_eq!(body(&r, PREVIEW), Err(Missing::Refused(Kind::LogPrefix, '$')));
        r.target = log("info", vec![], &"p".repeat(130));
        assert_eq!(body(&r, PREVIEW).unwrap(), format!("counter log prefix \"{}\" level info", "p".repeat(126)));
        // a prefix given as iptables text keeps its shell expansions
        r.logprefix = false;
        r.target = log("info", vec![], "$P");
        assert_eq!(body(&r, SCRIPT).unwrap(), "counter log prefix \"$P\" level info");
        // the comment comes last; the script escapes it for the here-document
        let mut r = rule(vec![Match::i("eth0")], Jump::J, Target::Drop);
        r.comment = "Ping \\ $(id)".into();
        assert_eq!(body(&r, PREVIEW).unwrap(), "iifname \"eth0\" counter drop comment \"Ping \\ $(id)\"");
        let b = rule_body(&chains(), Table::Filter, &r, SCRIPT, Place::default(), &mut Sets::default()).unwrap();
        assert_eq!(b.text, "iifname \"eth0\" counter drop comment \"Ping \\\\ \\$(id)\"");
        assert_eq!(b.literals, ["Ping \\ $(id)"]);
        r.comment = "say \"hi\"".into();
        assert_eq!(body(&r, PREVIEW), Err(Missing::Refused(Kind::Comment, '"')));
        r.comment = "c".repeat(200);
        assert_eq!(body(&r, PREVIEW).unwrap(), format!("iifname \"eth0\" counter drop comment \"{}\"", "c".repeat(128)));
    }

    #[test]
    fn chains_of_other_tables() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.new_nat_chain("net_dnat").unwrap();
        let r = rule(vec![Match::i("eth0")], Jump::J, Target::Chain("net_dnat".into()));
        assert_eq!(rule_body(&c, Table::Nat, &r, PREVIEW, Place::default(), &mut Sets::default()).unwrap().text, "iifname \"eth0\" counter jump nat/net_dnat");
        // a chain of another table is not a target
        assert_eq!(rule_body(&c, Table::Filter, &r, PREVIEW, Place::default(), &mut Sets::default()).map(|b| b.text), Err(Missing::NotYet("the target net_dnat".into())));
    }
}
