// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The iptables writer: the rule set as iptables-restore and
//! arptables-restore input. The rule text comes from `chains/emit.rs` (the
//! only place matches and targets become iptables text) through the
//! here-document state machine of `chains/heredoc.rs`; the script stage
//! (`crate::script`) writes the script around it.

use crate::config::Config;
use crate::context::Ctx;
use crate::diag::Result;
use crate::ruleset::RuleSet;
use crate::script::gen::Script;

/// The `--preview` text: the iptables-restore input, then the arptables
/// part.
pub fn preview(cfg: &Config, rs: &RuleSet, compiletime: &str) -> String {
    let mut out = crate::chains::emit::preview_netfilter_load(&rs.chains, &rs.tables, cfg.opts.test);
    if let Some(a) = &rs.rules.arp {
        out.push_str(&a.preview(cfg.opts.test, compiletime));
    }
    out
}

/// The firewall script.
pub fn script(ctx: &mut Ctx, rs: &RuleSet) -> Result<Script> {
    crate::script::gen::generate(ctx, rs)
}
