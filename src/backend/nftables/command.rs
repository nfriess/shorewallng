// SPDX-License-Identifier: GPL-2.0-or-later
//! The rules that the CLI adds to shorewallng's table while the firewall
//! runs (the dynamic commands: `drop`, `reject`, `open`, `iptrace`, ...).
//!
//! The CLI describes such a rule as iptables rule text (`-s 10.0.0.1 -j
//! reject`, `-p tcp --dport 22 -j ACCEPT`, or the user's own match text
//! for `iptrace`). [`rule_body`] reads it as the compiler reads iptables
//! text from the configuration (`crate::chains::transform`) and writes it
//! as the writer writes the rules of a configuration
//! ([`super::rules::rule_body`]), so that a rule the CLI adds is written as
//! the same rule in the configuration would be. A rule that would need
//! something only a configuration declares (a set or a counter of the
//! writer's own, a conntrack helper object) is refused.

use super::rules::{self, Missing, Place, Text};
use super::sets::Sets;
use super::strings;
use crate::chains::{transform, Chains, Jump, Rule, Table, Target};
use crate::family::Family;

/// The body of the rule that the iptables rule text `text` describes, for
/// a chain of the iptables table `table` of shorewallng's table.
/// `targets` are the filter chains the rule may jump to (by their
/// iptables names). An error is a message for the user.
pub fn rule_body(family: Family, table: Table, text: &str, targets: &[&str]) -> Result<String, String> {
    let parsed = transform(text, true).map_err(|e| e.to_string())?;
    let (jump, target) = match parsed.jump {
        Some((j, name, opts)) => (j, Target::read(&name, &opts)),
        None => (Jump::None, Target::None),
    };
    let rule = Rule { matches: parsed.matches, jump: Some(jump), target, ..Default::default() };
    let mut chains = Chains::new(family, true);
    chains.initialize_chain_table(false, false, false).map_err(|e| e.to_string())?;
    for t in targets {
        if chains.find(Table::Filter, t).is_none() {
            chains.new_standard_chain(t).map_err(|e| e.to_string())?;
        }
    }
    let text_kind = Text { script: false, log_prefix_max: strings::LOG_PREFIX_MAX, bitwise: false, secmark: false };
    let mut sets = Sets::default();
    let body = rules::rule_body(&chains, table, &rule, text_kind, Place::default(), &mut sets).map_err(|m| match m {
        Missing::NotYet(what) | Missing::Unsupported(what) => format!("The nftables back end (BACKEND=nftables) cannot add {} at run time", what),
        Missing::Refused(kind, c) => format!("The nftables back end (BACKEND=nftables) cannot write the character {} in {}", c, kind.name()),
        Missing::Untranslated(text) => format!("The nftables back end (BACKEND=nftables) has no translation of the iptables text ({})", text),
    })?;
    if !sets.defs.is_empty() || !sets.helpers.is_empty() || !sets.counters.is_empty() || !sets.chains.is_empty() {
        return Err(format!("The rule ({}) needs a set, counter or chain that only the configuration can declare", text));
    }
    Ok(body.text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGETS: &[&str] = &["reject", "logdrop", "logreject"];

    fn v4(text: &str) -> Result<String, String> {
        rule_body(Family::Ipv4, Table::Filter, text, TARGETS)
    }

    #[test]
    fn blacklist_rules() {
        assert_eq!(v4("-s 10.0.0.1 -j DROP").unwrap(), "ip saddr 10.0.0.1 counter drop");
        assert_eq!(v4("-d 10.0.0.0/8 -j reject").unwrap(), "ip daddr 10.0.0.0/8 counter jump .kreject");
        assert_eq!(v4("-m iprange --src-range 10.0.0.1-10.0.0.9 -j logdrop").unwrap(), "ip saddr 10.0.0.1-10.0.0.9 counter jump .klogdrop");
        assert_eq!(v4("-s 10.0.0.1 -j logreject").unwrap(), "ip saddr 10.0.0.1 counter jump .klogreject");
        // matches only: the rule counts
        assert_eq!(v4("-s 10.0.0.1").unwrap(), "ip saddr 10.0.0.1 counter");
        assert_eq!(rule_body(Family::Ipv6, Table::Filter, "-s 2001:db8::1 -j DROP", TARGETS).unwrap(), "ip6 saddr 2001:db8::1 counter drop");
    }

    #[test]
    fn open_rules() {
        assert_eq!(v4("-s 10.0.0.1 -d 10.0.0.2 -p tcp --dport 22 -j ACCEPT").unwrap(), "ip saddr 10.0.0.1 ip daddr 10.0.0.2 tcp dport 22 counter accept");
        assert_eq!(v4("-p udp -m multiport --dports 53,67:68 -j ACCEPT").unwrap(), "udp dport { 53, 67-68 } counter accept");
        assert_eq!(v4("-p icmp --icmp-type 8 -j ACCEPT").unwrap(), "icmp type 8 counter accept");
        assert_eq!(rule_body(Family::Ipv6, Table::Filter, "-p 58 --icmpv6-type 128 -j ACCEPT", TARGETS).unwrap(), "icmpv6 type 128 counter accept");
        assert_eq!(v4("-p 47 -j ACCEPT").unwrap(), "meta l4proto 47 counter accept");
    }

    #[test]
    fn trace_rules() {
        assert_eq!(rule_body(Family::Ipv4, Table::Raw, "-s 10.0.0.1 -p tcp --dport 80 -j TRACE", &[]).unwrap(), "ip saddr 10.0.0.1 tcp dport 80 counter meta nftrace set 1");
        assert_eq!(rule_body(Family::Ipv4, Table::Raw, "-j TRACE", &[]).unwrap(), "counter meta nftrace set 1");
    }

    #[test]
    fn refused_rules() {
        // a chain that is not one of the targets
        assert!(v4("-s 10.0.0.1 -j nosuch").unwrap_err().contains("cannot add the target nosuch"));
        // the writer would declare a set for it
        assert!(v4("-m connlimit --connlimit-above 2 -j DROP").unwrap_err().contains("only the configuration can declare"));
        assert!(v4("-s 10.0.0.1 -m bogusmodule --x 1 -j DROP").is_err());
    }
}
