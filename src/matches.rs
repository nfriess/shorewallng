// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Typed match builders for interfaces, networks and state (Perl: Chains.pm
//! `imatch_*`, `state_imatch`), used wherever the compiler builds a rule
//! itself: the common rules, the zone matrix, policies, providers,
//! `stoppedrules` and the other generated rules. The protocol and ports
//! (`do_iproto`) are in `proto.rs`.
//!
//! The interface and network builders use the builders of `domatch.rs`
//! (`match_source_dev`, `match_net`), so a rule from a file and a generated
//! rule get the same matches. Run-time addresses (`&eth0`, `%eth0`) are
//! recorded as run-time variables and protected, as Perl does.

use crate::config::capabilities::Cap;
use crate::chains::{Header, Match, Restriction};
use crate::ruleset::RuleBuilder;
use crate::diag::Result;

impl RuleBuilder<'_> {
    /// Perl: Chains.pm::state_imatch
    pub fn state_imatch(&self, state: &str) -> Vec<Match> {
        if state == "ALL" {
            return Vec::new();
        }
        if self.cx.cfg.caps.feature(Cap::ConntrackMatch) {
            vec![Match::state(state)]
        } else {
            vec![Match::module("state", format!("--state {}", state))]
        }
    }

    /// Perl: Chains.pm::imatch_source_dev
    pub fn imatch_source_dev(&self, interface: &str) -> Result<Vec<Match>> {
        self.imatch_dev(interface, true)
    }

    /// Perl: Chains.pm::imatch_dest_dev
    pub fn imatch_dest_dev(&self, interface: &str) -> Result<Vec<Match>> {
        self.imatch_dev(interface, false)
    }

    fn imatch_dev(&self, interface: &str, source: bool) -> Result<Vec<Match>> {
        if source {
            self.match_source_dev(interface, false)
        } else {
            self.match_dest_dev(interface, false)
        }
    }

    fn net_match(&mut self, net: &str, source: bool) -> Result<Vec<Match>> {
        // run-time addresses are protected here (Perl passes $protect = 1)
        let (inv, n) = match net.strip_prefix('!') {
            Some(n) => ("! ", n),
            None => ("", net),
        };
        if let Some(t) = n.chars().next().filter(|c| *c == '&' || *c == '%') {
            if n.len() > 1 {
                let a = self.record_runtime_address_p(t, &n[1..], true)?;
                let opt = if source { Header::Source } else { Header::Dest };
                return Ok(vec![Match::header(opt, format!("{}{}", inv, a))]);
            }
        }
        self.match_net(net, Restriction::empty(), source, None)
    }

    /// Perl: Chains.pm::imatch_source_net
    pub fn imatch_source_net(&mut self, net: &str) -> Result<Vec<Match>> {
        self.net_match(net, true)
    }

    /// Perl: Chains.pm::imatch_dest_net
    pub fn imatch_dest_net(&mut self, net: &str) -> Result<Vec<Match>> {
        self.net_match(net, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests_support::case_ctx;

    fn ctx(name: &str) -> crate::compiler::tests_support::CaseCtx {
        let mut c = case_ctx(name);
        crate::compiler::tests_support::load(&mut c).unwrap();
        crate::compiler::tests_support::zone_model(&mut c).unwrap();
        c
    }

    fn show(m: Vec<Match>) -> Vec<String> {
        m.into_iter().map(|m| format!("{}={}", m.key(), m.value_text())).collect()
    }

    #[test]
    fn nets_and_devs() {
        let mut cx = ctx("v4-three-interfaces");
        let mut c = RuleBuilder::new(&mut cx);
        assert_eq!(show(c.imatch_source_net("0.0.0.0/0").unwrap()), Vec::<String>::new());
        assert_eq!(show(c.imatch_source_net("10.0.0.0/8").unwrap()), vec!["s=10.0.0.0/8"]);
        assert_eq!(show(c.imatch_dest_net("!10.0.0.1").unwrap()), vec!["d=! 10.0.0.1"]);
        assert!(c.imatch_dest_net("+set").is_err());
        assert!(c.imatch_dest_net("1.1.1.1-1.1.1.9").is_err());
        assert_eq!(show(c.imatch_source_dev("NET_IF").unwrap()), vec!["i=eth0"]);
        assert_eq!(show(c.imatch_dest_dev("!LOC_IF").unwrap()), vec!["o=! eth1"]);
        let mut ux = ctx("v4-Universal");
        let u = RuleBuilder::new(&mut ux);
        assert_eq!(show(u.imatch_source_dev("all").unwrap()), Vec::<String>::new());
        assert_eq!(show(c.state_imatch("NEW,INVALID")), vec!["conntrack --ctstate=NEW,INVALID"]);
        assert_eq!(show(c.state_imatch("ALL")), Vec::<String>::new());
    }
}
