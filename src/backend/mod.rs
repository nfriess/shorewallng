// SPDX-License-Identifier: GPL-2.0-or-later
//! The back ends. A compile builds one rule set ([`RuleSet`]: the chain
//! table with typed matches and targets, and the state the rule files
//! leave); `BACKEND=` in shorewallng.conf ([`Backend`]) chooses the writer
//! that turns it into the `--preview` text and the firewall script. Each
//! back end has its own writer module:
//!
//! * [`iptables`]: iptables-restore input, written by `chains/emit.rs`,
//!   `chains/heredoc.rs` and the script stage (`crate::script`).
//! * [`nftables`]: the rule set as `nft` commands, loaded into
//!   shorewallng's own table. The default (BACKEND empty or not set). A feature that has no nftables form stops
//!   the compile with an error once the rule set is built, so `check`
//!   reads and checks the whole configuration first. Its script is the
//!   iptables script with its own load, stop and clear parts
//!   (`nftables::script`).
//!
//! The commands read BACKEND too. With `nftables`, the settings of the
//! iptables programs (IPTABLES, IP6TABLES, ARPTABLES, IPSET) are not used,
//! and every command that reads shorewallng.conf warns about each one that
//! is set ([`ignored_options`]). A script says in its header which back end
//! it was compiled for ([`script_backend`]), so that the commands do not
//! run a script of the other back end in its place.

pub mod iptables;
pub mod nftables;

pub use crate::config::values::Backend;

use crate::config::conf::{origin_location, Opt, RawConf};
use crate::config::values;
use crate::config::Config;
use crate::context::Ctx;
use crate::diag::{Result, Warning};
use crate::ruleset::RuleSet;
use crate::script::gen::Script;

/// The `--preview` text of a rule set, from the writer of the configured
/// back end.
pub fn preview(cfg: &Config, rs: &RuleSet, compiletime: &str) -> Result<String> {
    match cfg.conf.backend {
        Backend::Iptables => Ok(iptables::preview(cfg, rs, compiletime)),
        Backend::Nftables => nftables::preview(cfg, rs, compiletime),
    }
}

/// The firewall script of a rule set, from the writer of the configured
/// back end.
pub fn script(ctx: &mut Ctx, rs: &RuleSet) -> Result<Script> {
    match ctx.cfg.conf.backend {
        Backend::Iptables => iptables::script(ctx, rs),
        Backend::Nftables => nftables::script(ctx, rs),
    }
}

/// The empty chain whose presence says that the firewall is started: the
/// chain `shorewallng` of the iptables filter table, which the nftables back
/// end names the same way in its own table
/// ([`nftables::script::started_chain`]).
pub const STARTED_CHAIN: &str = "shorewallng";

/// The header line of a firewall script compiled for the nftables back
/// end (after the "Compiled firewall script" line and the record of the
/// environment); a script without it was compiled for iptables.
pub const NFTABLES_HEADER: &str = "# BACKEND=nftables";

/// The back end that the compiled script `text` was compiled for, by its
/// header ([`NFTABLES_HEADER`] in its first ten lines).
pub fn script_backend(text: &str) -> Backend {
    if text.lines().take(10).any(|l| l == NFTABLES_HEADER) {
        Backend::Nftables
    } else {
        Backend::Iptables
    }
}

/// The settings of shorewallng.conf that only the iptables back end uses:
/// the iptables, ip6tables, arptables and ipset programs.
pub const IPTABLES_PROGRAMS: [Opt; 4] = [Opt::Iptables, Opt::Ip6tables, Opt::Arptables, Opt::Ipset];

/// The end of the warning for a setting that BACKEND=nftables ignores.
pub const NFTABLES_IGNORES: &str = "is not used with BACKEND=nftables; the setting is ignored";

/// The warning for a setting that BACKEND=nftables ignores.
pub fn ignored_message(opt: Opt) -> String {
    format!("{} {}", opt, NFTABLES_IGNORES)
}

/// The warnings for the settings of shorewallng.conf as read that the
/// configured back end ignores, each at its setting: with BACKEND=nftables,
/// each of [`IPTABLES_PROGRAMS`] that is set (not empty). None with
/// BACKEND=iptables.
pub fn ignored_options(raw: &RawConf) -> Vec<Warning> {
    if values::backend(raw.text(Opt::Backend)) != Some(Backend::Nftables) {
        return Vec::new();
    }
    IPTABLES_PROGRAMS.iter().filter(|&&o| !raw.text(o).is_empty()).map(|&o| Warning { location: origin_location(&raw.origin, o), message: ignored_message(o) }).collect()
}

/// The setting of `opt` as the configured back end uses it: as written,
/// or empty (the default) when the back end ignores it
/// ([`ignored_options`]).
pub fn used_setting(raw: &RawConf, opt: Opt) -> &str {
    if IPTABLES_PROGRAMS.contains(&opt) && values::backend(raw.text(Opt::Backend)) == Some(Backend::Nftables) {
        ""
    } else {
        raw.text(opt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::Family;

    /// BACKEND=nftables ignores the settings of the iptables programs, with
    /// a warning at each one that is set; BACKEND=iptables uses them.
    #[test]
    fn nftables_ignores_the_iptables_programs() {
        let mut raw = RawConf::new(Family::Ipv4);
        raw.set(Opt::Iptables, "/opt/iptables");
        raw.set(Opt::Ipset, "/opt/ipset");
        raw.set(Opt::Tc, "/opt/tc");
        raw.origin.insert(Opt::Ipset, "/etc/shorewallng/shorewallng.conf:12".into());
        raw.set(Opt::Backend, "iptables");
        assert!(ignored_options(&raw).is_empty());
        assert_eq!(used_setting(&raw, Opt::Iptables), "/opt/iptables");
        assert_eq!(used_setting(&raw, Opt::Ipset), "/opt/ipset");
        // nftables, also when BACKEND is empty (the default)
        for b in ["nftables", ""] {
            raw.set(Opt::Backend, b);
            let w: Vec<String> = ignored_options(&raw).iter().map(Warning::to_string).collect();
            assert_eq!(w, ["   WARNING: IPTABLES is not used with BACKEND=nftables; the setting is ignored", "   WARNING: /etc/shorewallng/shorewallng.conf:12: IPSET is not used with BACKEND=nftables; the setting is ignored"], "{}", b);
            assert_eq!(used_setting(&raw, Opt::Iptables), "");
            assert_eq!(used_setting(&raw, Opt::Ipset), "");
            assert_eq!(used_setting(&raw, Opt::Arptables), "");
            assert_eq!(used_setting(&raw, Opt::Tc), "/opt/tc");
        }
    }

    /// The header line says which back end a script is for; a script
    /// without it is for iptables.
    #[test]
    fn scripts_say_their_back_end() {
        let nft = format!("#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng\n{}\n#\n", NFTABLES_HEADER);
        assert_eq!(script_backend(&nft), Backend::Nftables);
        let with_environment = format!("#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng\n# Environment read by this compile: A=1\n{}\n#\n", NFTABLES_HEADER);
        assert_eq!(script_backend(&with_environment), Backend::Nftables);
        assert_eq!(script_backend("#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng\n#\n"), Backend::Iptables);
        assert_eq!(script_backend(""), Backend::Iptables);
        // only in the header
        let late = format!("{}{}\n", "#\n".repeat(10), NFTABLES_HEADER);
        assert_eq!(script_backend(&late), Backend::Iptables);
    }
}
