// SPDX-License-Identifier: GPL-2.0-or-later
//! The check that the running firewall belongs to the configured back end
//! (BACKEND in shorewallng.conf). `start`, `restart`, `reload`, `restore`,
//! `try` and `safe-*` run it before they change anything: the rules of the
//! other back end would stay loaded beside the new ones, so the command
//! stops with an error that says how to remove them.
//!
//! * BACKEND=nftables, and rules of iptables are there: rules in the legacy
//!   iptables tables (when the kernel has them, `/proc/net/ip_tables_names`
//!   or `ip6_tables_names`, listed by `iptables-legacy-save` or
//!   `ip6tables-legacy-save` from PATH), or shorewallng's chain `shorewallng`
//!   in the `filter` table that iptables-nft keeps in nftables.
//! * BACKEND=iptables, and shorewallng's nftables table is there.
//!
//! A program that is not installed cannot have loaded anything, so its
//! test is left out.

use super::CliError;
use crate::backend::nftables::{family_name, TABLE};
use crate::backend::Backend;
use crate::family::Family;
use crate::system::System;
use std::path::Path;

/// What the check needs: the configured back end, the address family of
/// the command, NFT as written (empty: `nft`), the PATH the programs are
/// looked up in, and the command (`shorewallng` or `shorewallng6`).
pub struct Setting<'a> {
    pub backend: Backend,
    pub family: Family,
    pub nft: &'a str,
    pub path: &'a str,
    pub product: &'a str,
}

/// The nft program for the tests: NFT as written, else `nft` from PATH.
fn nft(s: &Setting, sys: &dyn System) -> Option<String> {
    if s.nft.contains('/') {
        return Some(s.nft.to_string());
    }
    let name = if s.nft.is_empty() { "nft" } else { s.nft };
    sys.which_in_path(name, s.path).map(|p| p.display().to_string())
}

/// Does `program args` succeed?
fn succeeds(sys: &dyn System, program: &str, args: &[&str]) -> bool {
    matches!(sys.run(program, args), Ok(o) if o.status == 0)
}

/// Are rules of the iptables back end loaded in the family?
fn iptables_rules(s: &Setting, sys: &dyn System) -> bool {
    let (names, save) = match s.family {
        Family::Ipv4 => ("/proc/net/ip_tables_names", "iptables-legacy-save"),
        Family::Ipv6 => ("/proc/net/ip6_tables_names", "ip6tables-legacy-save"),
    };
    if sys.exists(Path::new(names)) {
        if let Some(save) = sys.which_in_path(save, s.path) {
            if let Ok(o) = sys.run(&save.display().to_string(), &[]) {
                if o.stdout.lines().any(|l| l.starts_with("-A ")) {
                    return true;
                }
            }
        }
    }
    nft(s, sys).is_some_and(|nft| succeeds(sys, &nft, &["list", "chain", family_name(s.family), "filter", crate::backend::STARTED_CHAIN]))
}

/// Is shorewallng's nftables table loaded in the family?
fn nftables_table(s: &Setting, sys: &dyn System) -> bool {
    nft(s, sys).is_some_and(|nft| succeeds(sys, &nft, &["list", "table", family_name(s.family), TABLE]))
}

/// The error when the running firewall belongs to the other back end:
/// what to run to remove it.
pub fn check(s: &Setting, sys: &dyn System) -> Result<(), CliError> {
    let (configured, other) = match s.backend {
        Backend::Nftables if iptables_rules(s, sys) => ("nftables", "iptables"),
        Backend::Iptables if nftables_table(s, sys) => ("iptables", "nftables"),
        _ => return Ok(()),
    };
    Err(CliError::fatal(message(configured, other, s.product)))
}

/// The message of [`check`].
fn message(configured: &str, other: &str, product: &str) -> String {
    format!(
        "BACKEND={configured}, but the running firewall uses {other}.\n       Clear the old rules first: set BACKEND={other} again and run\n       \"{product} clear\", then set BACKEND={configured} and start."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{CmdOutput, FakeSystem};

    fn run(backend: Backend, family: Family, nft: &str, sys: &FakeSystem) -> Result<(), CliError> {
        let product = if family == Family::Ipv4 { "shorewallng" } else { "shorewallng6" };
        check(&Setting { backend, family, nft, path: "/sbin", product }, sys)
    }

    fn ok(stdout: &str) -> CmdOutput {
        CmdOutput { status: 0, stdout: stdout.into(), stderr: String::new() }
    }

    /// Each direction of a switch is found, in each family; nothing is
    /// found when the programs are missing or nothing is loaded.
    #[test]
    fn the_other_back_end_is_found() {
        // nothing installed: nothing to find
        let sys = FakeSystem::new();
        for b in [Backend::Iptables, Backend::Nftables] {
            assert!(run(b, Family::Ipv4, "", &sys).is_ok());
        }

        // iptables-nft's filter table with the chain shorewallng
        let mut sys = FakeSystem::new();
        sys.programs.push("nft".into());
        sys.commands.insert("/usr/sbin/nft list chain ip6 filter shorewallng".into(), ok(""));
        let e = run(Backend::Nftables, Family::Ipv6, "", &sys).unwrap_err();
        assert_eq!(
            e.msg,
            "BACKEND=nftables, but the running firewall uses iptables.\n       Clear the old rules first: set BACKEND=iptables again and run\n       \"shorewallng6 clear\", then set BACKEND=nftables and start."
        );
        assert!(run(Backend::Nftables, Family::Ipv4, "", &sys).is_ok());
        assert!(run(Backend::Iptables, Family::Ipv6, "", &sys).is_ok());

        // shorewallng's table
        let mut sys = FakeSystem::new();
        sys.programs.push("nft".into());
        sys.commands.insert("/usr/sbin/nft list table ip shorewallng".into(), ok("table ip shorewallng {\n}\n"));
        let e = run(Backend::Iptables, Family::Ipv4, "", &sys).unwrap_err();
        assert!(e.msg.starts_with("BACKEND=iptables, but the running firewall uses nftables.\n"), "{}", e.msg);
        assert!(e.msg.contains("set BACKEND=nftables again and run\n       \"shorewallng clear\", then set BACKEND=iptables and start."), "{}", e.msg);
        assert!(run(Backend::Nftables, Family::Ipv4, "", &sys).is_ok());

        // NFT names the program
        let mut sys = FakeSystem::new();
        sys.commands.insert("/opt/nft list table ip shorewallng".into(), ok(""));
        assert!(run(Backend::Iptables, Family::Ipv4, "/opt/nft", &sys).is_err());

        // legacy tables: only rules count
        let mut sys = FakeSystem::new();
        sys.programs.push("iptables-legacy-save".into());
        sys.files.push("/proc/net/ip_tables_names".into());
        sys.commands.insert("/usr/sbin/iptables-legacy-save".into(), ok("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"));
        assert!(run(Backend::Nftables, Family::Ipv4, "", &sys).is_ok());
        sys.commands.insert("/usr/sbin/iptables-legacy-save".into(), ok("*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n"));
        assert!(run(Backend::Nftables, Family::Ipv4, "", &sys).is_err());
        // without the kernel's legacy tables, the save is not run
        sys.files.clear();
        assert!(run(Backend::Nftables, Family::Ipv4, "", &sys).is_ok());
    }

    /// Programs that exist but do not work (busybox links without the
    /// applet, as OpenWrt leaves them when the iptables packages are
    /// removed) have loaded nothing: no refusal.
    #[test]
    fn programs_that_do_not_work_find_nothing() {
        let broken = CmdOutput { status: 127, stdout: String::new(), stderr: "applet not found\n".into() };
        let mut sys = FakeSystem::new();
        for p in ["iptables-legacy-save", "ip6tables-legacy-save", "nft"] {
            sys.programs.push(p.into());
            sys.program_output.insert(format!("/usr/sbin/{p}"), broken.clone());
        }
        sys.files.push("/proc/net/ip_tables_names".into());
        sys.files.push("/proc/net/ip6_tables_names".into());
        for family in [Family::Ipv4, Family::Ipv6] {
            for b in [Backend::Iptables, Backend::Nftables] {
                assert!(run(b, family, "", &sys).is_ok(), "{:?} {:?}", b, family);
            }
        }
        assert!(sys.log.borrow().iter().any(|l| l == "/usr/sbin/iptables-legacy-save"), "{:?}", sys.log.borrow());
    }
}
