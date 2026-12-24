// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Migration hints: what a configuration or a command line written for
//! Shorewall may still contain and shorewallng no longer accepts. The
//! removed `shorewallng.conf` options, embedded Perl (`?BEGIN PERL`,
//! `?PERL` and the `compile` and `initdone` user exits), the legacy files
//! that must be converted first (`masq`, `tcrules`, ...) and the removed
//! commands and options (`export`, `-e`, `update`, the remote commands)
//! are recognised here, so that the message can say what to do instead
//! and where MIGRATION.md explains it.
//!
//! This is the one source file that names Shorewall and Perl outside the
//! licence notices; the check in `tests/doc_refs.rs` exempts it.

use super::Config;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;

/// The migration guide, as the messages name it (installed with the
/// documentation, `docs/MIGRATION.md` in the source tree).
const GUIDE: &str = "MIGRATION.md";

/// "see MIGRATION.md, section `n`".
fn see(section: u32) -> String {
    format!("see {}, section {}", GUIDE, section)
}

/// An option that `shorewallng.conf` may no longer set: Shorewall 5 removed
/// or renamed it, or shorewallng does not use it. A setting, even an empty
/// one, is an error for the commands that compile and a warning for the
/// others ([`crate::config::read_conf_file`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedOption {
    pub name: &'static str,
    /// What to do instead. `{product}` stands for `shorewallng` or
    /// `shorewallng6`.
    pub instead: &'static str,
}

const DELETE: &str = "delete the line";

/// Every removed option.
pub const REMOVED_OPTIONS: &[RemovedOption] = &[
    // removed by Shorewall 5
    RemovedOption { name: "LOGRATE", instead: "use LOGLIMIT" },
    RemovedOption { name: "LOGBURST", instead: "use LOGLIMIT" },
    RemovedOption { name: "EXPORTPARAMS", instead: DELETE },
    RemovedOption { name: "LEGACY_FASTSTART", instead: DELETE },
    RemovedOption { name: "IPSECFILE", instead: "IPsec zones are defined in the zones file; delete the line" },
    RemovedOption { name: "WIDE_TC_MARKS", instead: "use TC_BITS, MASK_BITS, PROVIDER_BITS and PROVIDER_OFFSET" },
    RemovedOption { name: "HIGH_ROUTE_MARKS", instead: "use TC_BITS, MASK_BITS, PROVIDER_BITS and PROVIDER_OFFSET" },
    RemovedOption { name: "BLACKLISTNEWONLY", instead: "use BLACKLIST" },
    RemovedOption { name: "CHAIN_SCRIPTS", instead: "embedded Perl is not supported; delete the line" },
    RemovedOption { name: "MODULE_SUFFIX", instead: DELETE },
    RemovedOption { name: "MAPOLDACTIONS", instead: DELETE },
    RemovedOption { name: "INLINE_MATCHES", instead: "use ;; to add matches to a rule, and delete the line" },
    RemovedOption { name: "LOAD_HELPERS_ONLY", instead: "only the modules in the helpers file are loaded; delete the line" },
    RemovedOption { name: "LEGACY_RESTART", instead: "use RESTART=restart or RESTART=reload" },
    // renamed by Shorewall
    RemovedOption { name: "AUTO_COMMENT", instead: "use AUTOCOMMENT" },
    RemovedOption { name: "BLACKLIST_LOGLEVEL", instead: "use BLACKLIST_LOG_LEVEL" },
    // removed by shorewallng
    RemovedOption { name: "STARTUP_ENABLED", instead: "the init system decides whether the firewall starts at boot (for example systemctl enable {product}); delete the line" },
    RemovedOption { name: "PAGER", instead: "set PAGER in the environment; delete the line" },
    RemovedOption { name: "PERL", instead: "shorewallng does not use Perl; delete the line" },
    RemovedOption { name: "PERL_HASH_SEED", instead: "shorewallng does not use Perl; delete the line" },
    RemovedOption { name: "SHOREWALL_COMPILER", instead: "shorewallng has one compiler; delete the line" },
    RemovedOption { name: "RSH_COMMAND", instead: "the remote commands are not supported; delete the line" },
    RemovedOption { name: "RCP_COMMAND", instead: "the remote commands are not supported; delete the line" },
    RemovedOption { name: "FIREWALL", instead: "the remote commands are not supported; delete the line" },
    RemovedOption { name: "PKTTYPE", instead: "it has no effect; delete the line" },
    RemovedOption { name: "FAST_STOP", instead: "it has no effect; delete the line" },
    RemovedOption { name: "LOGFILE", instead: "the log commands find the packet log themselves (--log-file=PATH names another file); delete the line" },
    RemovedOption { name: "STARTUP_LOG", instead: "the init system keeps the start-up output; delete the line" },
    RemovedOption { name: "LOG_VERBOSITY", instead: "there is no start-up log; delete the line" },
    RemovedOption { name: "DISABLE_IPV6", instead: "to disable IPv6, set the sysctl net.ipv6.conf.all.disable_ipv6=1; delete the line" },
    RemovedOption { name: "DYNAMIC_ZONES", instead: "use the dynamic_shared zone option and the add and delete commands, and delete the line" },
    RemovedOption { name: "RFC1918_STRICT", instead: "RFC 1918 filtering is not supported; delete the line" },
    RemovedOption { name: "DELAYBLACKLISTLOAD", instead: DELETE },
    RemovedOption { name: "USE_ACTIONS", instead: "actions are always used; delete the line" },
    // renamed by shorewallng
    RemovedOption { name: "SHOREWALL_SHELL", instead: "use SHOREWALLNG_SHELL" },
];

impl RemovedOption {
    /// The removed option of this name.
    pub fn find(name: &str) -> Option<&'static RemovedOption> {
        REMOVED_OPTIONS.iter().find(|r| r.name == name)
    }

    /// The message: the option is gone, what to do instead, and where the
    /// guide lists it.
    pub fn message(&self, family: Family) -> String {
        format!("the {} option has been removed: {} ({})", self.name, self.instead.replace("{product}", family.product()), see(5))
    }
}

/// A column name of the column=value form that Shorewall accepted and
/// shorewallng names differently: the old name and the new one
/// ([`crate::config::columns::SplitOpts::renamed`]).
pub type RenamedColumn = (&'static str, &'static str);

/// The renamed columns of the mangle file (and of mangle actions):
/// Shorewall 5.2.9 named the IPv4 DSCP column `scp`.
pub const MANGLE_RENAMED_COLUMNS: &[RenamedColumn] = &[("scp", "dscp")];

/// The error for a column=value pair that uses a renamed column's old
/// name: it names the pair to write instead.
pub fn renamed_column(old: &str, new: &str, value: &str) -> String {
    format!("unknown column ({}); the column is named {}: write {}={} ({})", old, new, new, value, see(7))
}

/// An embedded Perl directive: `?BEGIN PERL` or `BEGIN PERL` (the start of
/// a block, `Some(true)`), or `?PERL` or `PERL` (one line, `Some(false)`),
/// in any case, followed by white space, `;` or the end of the line.
pub fn removed_directive(l: &str) -> Option<bool> {
    let r = static_re!(r"(?i)^\s*\??(BEGIN\s+)?PERL(\s|;|$)");
    r.captures(l).map(|c| c.get(1).is_some())
}

/// The error for an embedded Perl directive ([`removed_directive`]).
pub fn removed_directive_error() -> String {
    format!("embedded Perl (?BEGIN PERL / ?PERL) is no longer supported; use ?BEGIN SHELL or rewrite the entry ({})", see(1))
}

/// Added to the error for an expression (`?IF`, `?SET`, ...) that cannot
/// be evaluated: such expressions were Perl once.
pub fn expression_hint() -> String {
    format!("embedded Perl evaluation is no longer supported; {}", see(1))
}

/// The head of a script that Shorewall compiled, for the compiler's tests:
/// compile does not overwrite it (`compiler::SCRIPT_HEADER`).
#[cfg(test)]
pub(crate) const COMPILED_BY_SHOREWALL: &str = "#!/bin/sh\n#\n# Compiled firewall script generated by Shorewall 5.2.9 - Mon Dec 14 2026\n";

/// Files with embedded Perl, for the reader's tests: each is refused.
#[cfg(test)]
pub(crate) const REMOVED_DIRECTIVE_SAMPLES: &[&str] = &["?BEGIN PERL\n1;\n?END PERL\n", "BEGIN PERL\nx\n", "?PERL print 1\n", "PERL foo\n"];

/// A line that only starts like an embedded Perl directive, for the
/// reader's tests.
#[cfg(test)]
pub(crate) const NOT_A_REMOVED_DIRECTIVE: &str = "PERLZONE x\n";

/// The legacy files, whose entries must be converted to the file named
/// second.
const LEGACY_FILES: &[(&str, &str)] = &[("masq", "snat"), ("tcrules", "mangle"), ("blacklist", "blrules"), ("routestopped", "stoppedrules"), ("notrack", "conntrack"), ("tos", "mangle")];

/// The user exits that held Perl code run by the compiler itself.
const COMPILER_EXITS: &[&str] = &["compile", "initdone"];

/// A legacy file or a compiler user exit with entries is an error.
pub fn check_legacy_files(cfg: &Config) -> Result<()> {
    for (f, new) in LEGACY_FILES {
        if file_has_entries(cfg, f) {
            let p = cfg.config_path.find_file(f);
            return Err(Error::config(
                ErrorKind::Dropped,
                format!("the {} file ({}) is no longer supported; convert it to a {} file with Shorewall 5.2 ('shorewall update') ({})", f, p.display(), new, see(1)),
                None,
            ));
        }
    }
    for f in COMPILER_EXITS {
        if file_has_entries(cfg, f) {
            let p = cfg.config_path.find_file(f);
            return Err(Error::config(
                ErrorKind::Dropped,
                format!("the {} user exit ({}) is Perl code run by the compiler; embedded Perl is no longer supported ({})", f, p.display(), see(1)),
                None,
            ));
        }
    }
    Ok(())
}

/// True if the file exists and contains something other than comments and blank lines.
fn file_has_entries(cfg: &Config, name: &str) -> bool {
    let p = cfg.config_path.find_file(name);
    match std::fs::read_to_string(&p) {
        Ok(t) => t.lines().any(|l| {
            let l = l.trim();
            !l.is_empty() && !l.starts_with('#') && !l.starts_with("?FORMAT")
        }),
        Err(_) => false,
    }
}

/// The error for a remote command (`remote-start`, ...).
pub fn remote_command(command: &str) -> String {
    format!("{} is not supported in shorewallng; run shorewallng on the target system ({})", command, see(11))
}

/// The error for the `export` command.
pub fn export_command() -> String {
    format!("export (compiling for Shorewall-lite) is not supported in shorewallng; run shorewallng on the target system ({})", see(11))
}

/// The error for the global `-e`/`--export` option.
pub fn export_option() -> String {
    format!("-e/--export (compiling for Shorewall-lite) is not supported in shorewallng; compile on the target system instead ({})", see(11))
}

/// The error for the `update` command (`given` is None) or the option
/// `given` (`-u`, `--update`).
pub fn update(given: Option<&str>) -> String {
    let what = match given {
        Some(option) => option.to_string(),
        None => "the update command".to_string(),
    };
    format!("{} is no longer supported; convert the configuration with Shorewall 5.2's 'shorewall update' first ({})", what, see(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::conf::{Opt, RawConf};

    #[test]
    fn embedded_perl_directives() {
        for (l, v) in [("?BEGIN PERL", Some(true)), ("begin perl;", Some(true)), ("  ?PERL print 1", Some(false)), ("PERL", Some(false)), ("PERLZONE x", None), ("?BEGIN SHELL", None)] {
            assert_eq!(removed_directive(l), v, "{}", l);
        }
    }

    #[test]
    fn messages_point_to_the_guide() {
        let all = [removed_directive_error(), expression_hint(), remote_command("remote-start"), export_command(), export_option(), update(None), update(Some("--update")), REMOVED_OPTIONS[0].message(Family::Ipv4)];
        for m in all {
            assert!(m.contains("see MIGRATION.md, section "), "{}", m);
        }
    }

    #[test]
    fn removed_options_report_their_name_and_replacement() {
        for family in [Family::Ipv4, Family::Ipv6] {
            let c = RawConf::new(family);
            for r in REMOVED_OPTIONS {
                let e = c.check_option_name(r.name).unwrap_err();
                assert_eq!(e.kind(), Some(ErrorKind::Dropped));
                let msg = e.to_string();
                assert!(msg.contains(&format!("the {} option has been removed: ", r.name)), "{}", msg);
                assert!(!msg.contains("{product}"), "{}", msg);
                // no removed option is still in the option table
                assert_eq!(Opt::from_name(r.name), None, "{}", r.name);
            }
        }
        let c = RawConf::new(Family::Ipv4);
        let e = c.check_option_name("AUTO_COMMENT").unwrap_err();
        assert!(e.to_string().contains("use AUTOCOMMENT"));
        let e = c.check_option_name("BLACKLIST_LOGLEVEL").unwrap_err();
        assert!(e.to_string().contains("use BLACKLIST_LOG_LEVEL"));
        let e = c.check_option_name("LOGRATE").unwrap_err();
        assert!(e.to_string().contains("use LOGLIMIT"));
        let e = c.check_option_name("STARTUP_ENABLED").unwrap_err();
        assert!(e.to_string().contains("systemctl enable shorewallng)"), "{}", e);
        let e = RawConf::new(Family::Ipv6).check_option_name("STARTUP_ENABLED").unwrap_err();
        assert!(e.to_string().contains("systemctl enable shorewallng6)"), "{}", e);
        let e = c.check_option_name("PAGER").unwrap_err();
        assert!(e.to_string().contains("set PAGER in the environment"), "{}", e);
        for name in ["PERL", "PERL_HASH_SEED", "RSH_COMMAND", "RCP_COMMAND", "SHOREWALL_COMPILER", "PKTTYPE", "FAST_STOP", "FIREWALL"] {
            let e = c.check_option_name(name).unwrap_err();
            assert!(e.to_string().ends_with("delete the line (see MIGRATION.md, section 5)"), "{}", e);
        }
        assert_eq!(c.check_option_name("LOG_LEVEL").unwrap(), Opt::LogLevel);
    }
}
