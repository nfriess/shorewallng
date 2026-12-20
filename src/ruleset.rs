// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The RuleSet stage: the rule builder and the rule set it returns.
//!
//! [`RuleBuilder`] owns everything the rule files build: the chain table,
//! the rules state (Rules.pm and Misc.pm), the match builders' state, the
//! run-time variables and the provider and traffic-shaping data. It reads
//! its files through the reading context ([`Ctx`]), which it borrows.
//! [`RuleBuilder::finish`] hands the result over as an immutable
//! [`RuleSet`], which the previews and the script stage read.

use crate::chains::{Chains, Table};
use crate::config::reader::{Item, Line, ReadOpts};
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::domatch::MatchState;
use crate::providers::ProvState;
use crate::rtvars::RuntimeVars;
use crate::rules::RulesState;
use crate::tc::TcState;

/// The rule builder: the state of the RuleSet stage, and the reading
/// context it reads its files through.
pub struct RuleBuilder<'c> {
    /// The reading context: the Config and ZoneModel stages, the reader,
    /// the current position and the diagnostics.
    pub cx: &'c mut Ctx,
    /// The chain table (Chains.pm package globals).
    pub chains: Chains,
    /// Rules.pm / Misc.pm state.
    pub rules: RulesState,
    /// Run-time interface variables needed by the ruleset.
    pub rt: RuntimeVars,
    /// State of the match builders (Perl: Chains.pm package variables).
    pub ms: MatchState,
    /// Providers.pm state.
    pub prov: ProvState,
    /// Tc.pm state.
    pub tc: TcState,
}

/// The result of the RuleSet stage. Read-only: the previews and the script
/// stage read it.
#[derive(Debug)]
pub struct RuleSet {
    /// The optimized chain table.
    pub chains: Chains,
    /// The tables in use, `filter` last.
    pub tables: Vec<Table>,
    /// What the rule files recorded for the script: the arptables rules,
    /// the addresses to add, the policies and the mark layout.
    pub rules: RulesState,
    /// The run-time interface variables the ruleset uses.
    pub rt: RuntimeVars,
    /// The address and port variables, nfacct objects and ipsets the
    /// ruleset uses, and the rest of the match builders' state.
    pub ms: MatchState,
    /// The providers, rtrules and routes.
    pub prov: ProvState,
    /// The traffic-shaping devices, classes and filters.
    pub tc: TcState,
}

impl<'c> RuleBuilder<'c> {
    /// A builder with an empty chain table and no state, reading through `cx`.
    pub fn new(cx: &'c mut Ctx) -> RuleBuilder<'c> {
        let family = cx.family;
        RuleBuilder {
            cx,
            chains: Chains::new(family, true),
            rules: RulesState::new(family),
            rt: RuntimeVars::default(),
            ms: MatchState::default(),
            prov: ProvState::new(),
            tc: TcState::default(),
        }
    }

    /// A builder that continues from a finished rule set's state with
    /// another chain table (the one used when the firewall is stopped). The
    /// rule set itself does not change.
    pub fn resume(cx: &'c mut Ctx, rs: &RuleSet, chains: Chains) -> RuleBuilder<'c> {
        RuleBuilder { cx, chains, rules: rs.rules.clone(), rt: rs.rt.clone(), ms: rs.ms.clone(), prov: rs.prov.clone(), tc: rs.tc.clone() }
    }

    /// The rule set, with the tables in use.
    pub fn finish(self, tables: Vec<Table>) -> RuleSet {
        RuleSet { chains: self.chains, tables, rules: self.rules, rt: self.rt, ms: self.ms, prov: self.prov, tc: self.tc }
    }

    /// Open a configuration file through the CONFIG_PATH ([`Ctx::open_file`]).
    pub fn open_file(&mut self, name: &str, max_format: u32, comments_allowed: bool, nocomment: bool, default_format: u32) -> Result<bool> {
        self.cx.open_file(name, max_format, comments_allowed, nocomment, default_format)
    }

    /// Read the next line of a file that is not an action file and has no
    /// sections ([`Ctx::read_line`]).
    pub fn read(&mut self, options: ReadOpts) -> Result<Option<Line>> {
        let r = self.cx.read_line(options);
        self.sync_origin();
        r
    }

    /// Read the next item of a file that handles `?BUILTIN` or `?SECTION`
    /// itself: an action file, or the rules or accounting file ([`Ctx::read`]).
    pub fn read_item(&mut self, options: ReadOpts) -> Result<Option<Item>> {
        let r = self.cx.read(options);
        self.sync_origin();
        r
    }

    /// Go back to the file that a macro or action interrupted
    /// ([`Ctx::pop_open`]); the rules that follow come from the line that
    /// used it again.
    pub fn pop_open(&mut self, saved: Option<crate::diag::Location>) -> Result<()> {
        let r = self.cx.pop_open(saved);
        self.sync_origin();
        r
    }

    /// The position of the line being processed becomes the origin of the
    /// rules that are added ([`Chains::origin`]).
    fn sync_origin(&mut self) {
        self.chains.origin = self.cx.location.as_ref().map(|l| l.to_string()).unwrap_or_default();
    }

    /// An error at the current position ([`Ctx::err`]).
    pub fn err(&self, kind: ErrorKind, msg: impl Into<String>) -> Error {
        self.cx.err(kind, msg)
    }

    /// An error at the current position when an interface name does not
    /// give a valid physical name ([`Ctx::check_interface_name`]).
    pub fn check_interface_name(&self, name: &str) -> Result<()> {
        self.cx.check_interface_name(name)
    }

    /// A warning at the current position ([`Ctx::warn`]).
    pub fn warn(&mut self, msg: &str) {
        self.cx.warn(msg)
    }
}
