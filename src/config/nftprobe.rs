// SPDX-License-Identifier: GPL-2.0-or-later
//! The nftables capability probe: the `NFT_` capabilities, and the
//! conntrack helpers when nft can be used.
//!
//! Every check is one `nft --check` command, its nftables commands given as
//! one argument (never through a shell or standard input). nft sends the
//! commands to the kernel, which checks them, loading the modules they need,
//! and then discards them: nothing is created, so a probe that stops half way
//! (an error, a signal, a panic) leaves nothing behind and needs no cleanup.
//! The commands name a table `shorewallng_probe` of the probe's address
//! family (`ip` or `ip6`; the bridge and arp checks use those families).
//!
//! nft is usable when the program exists and the kernel accepts a table
//! (`NFT_AVAILABLE`); otherwise, for example for another user than root,
//! every `NFT_` capability is empty, and the helpers are left to the
//! iptables probe ([`super::probe`]).

use super::capabilities::{Cap, CapGroup, Capabilities};
use crate::family::Family;
use crate::system::System;

/// The table the checks name.
pub(crate) const TABLE: &str = "shorewallng_probe";

/// The conntrack helper capabilities: the kernel's name of the helper and
/// its protocol. A `-0` helper is the old name of the one before it.
pub(crate) const HELPERS: [(Cap, &str, &str); 15] = [
    (Cap::AmandaHelper, "amanda", "udp"),
    (Cap::FtpHelper, "ftp", "tcp"),
    (Cap::Ftp0Helper, "ftp-0", "tcp"),
    (Cap::H323Helper, "RAS", "udp"),
    (Cap::IrcHelper, "irc", "tcp"),
    (Cap::Irc0Helper, "irc-0", "tcp"),
    (Cap::NetbiosNsHelper, "netbios-ns", "udp"),
    (Cap::PptpHelper, "pptp", "tcp"),
    (Cap::SaneHelper, "sane", "tcp"),
    (Cap::Sane0Helper, "sane-0", "tcp"),
    (Cap::SipHelper, "sip", "udp"),
    (Cap::Sip0Helper, "sip-0", "udp"),
    (Cap::SnmpHelper, "snmp", "udp"),
    (Cap::TftpHelper, "tftp", "udp"),
    (Cap::Tftp0Helper, "tftp-0", "udp"),
];

/// What a check asks nft to accept.
enum Check {
    /// A rule in a regular chain of the probe table.
    Rule(&'static str),
    /// Commands of their own; `{f}` is the family and `{t}` the table.
    Commands(&'static str),
}

/// The on/off `NFT_` capabilities and their checks.
const CHECKS: [(Cap, Check); 12] = [
    (Cap::NftNat, Check::Commands("add table {f} {t}; add chain {f} {t} c { type nat hook postrouting priority srcnat; }; add rule {f} {t} c masquerade")),
    (Cap::NftFib, Check::Rule("fib saddr type local accept")),
    (Cap::NftRegBitwise, Check::Rule("ct mark set ct mark and 0xffff00ff or meta mark and 0xff00")),
    (Cap::NftConnlimit, Check::Rule("ct count over 3 accept")),
    (Cap::NftXfrm, Check::Rule("ipsec in reqid 1 accept")),
    (Cap::NftNflog, Check::Rule("log group 1")),
    (Cap::NftQueue, Check::Rule("queue num 1")),
    (Cap::NftTproxy, Check::Commands("add table {f} {t}; add chain {f} {t} c { type filter hook prerouting priority mangle; }; add rule {f} {t} c meta l4proto tcp tproxy to :1")),
    (Cap::NftSocket, Check::Rule("socket transparent 1 accept")),
    (Cap::NftBridge, Check::Commands("add table bridge {t}; add chain bridge {t} c { type filter hook forward priority 0; }")),
    (Cap::NftArp, Check::Commands("add table arp {t}; add chain arp {t} c { type filter hook input priority 0; }")),
    (Cap::NftSecmark, Check::Commands("add table {f} {t}; add secmark {f} {t} s { \"system_u:object_r:ssh_server_packet_t:s0\" }")),
];

/// The log prefix lengths tried for `NFT_LOG_PREFIX_MAX`, longest first.
const PREFIX_LENGTHS: [usize; 2] = [127, 126];

struct NftProbe<'a> {
    family: &'static str,
    nft: &'a str,
    sys: &'a dyn System,
}

impl NftProbe<'_> {
    /// Does `nft --check <commands>` succeed? The first line of its error
    /// output otherwise.
    fn check(&self, commands: &str) -> Result<(), String> {
        self.run(&["--check", commands])
    }

    fn run(&self, args: &[&str]) -> Result<(), String> {
        match self.sys.run(self.nft, args) {
            Ok(o) if o.status == 0 => Ok(()),
            Ok(o) => Err(o.stderr.lines().chain(o.stdout.lines()).map(str::trim).find(|l| !l.is_empty()).unwrap_or("failed").to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn expand(&self, text: &str) -> String {
        text.replace("{f}", self.family).replace("{t}", TABLE)
    }

    fn rule(&self, statement: &str) -> String {
        self.expand(&format!("add table {{f}} {{t}}; add chain {{f}} {{t}} c; add rule {{f}} {{t}} c {}", statement))
    }

    fn passes(&self, check: &Check) -> bool {
        let commands = match check {
            Check::Rule(s) => self.rule(s),
            Check::Commands(c) => self.expand(c),
        };
        self.check(&commands).is_ok()
    }

    /// The version from `nft --version` (`nftables v1.0.9 (Old Doc Yak #3)`).
    fn version(&self) -> String {
        let Ok(o) = self.sys.run(self.nft, &["--version"]) else { return String::new() };
        o.stdout
            .split_whitespace()
            .find_map(|w| w.strip_prefix('v').filter(|v| v.starts_with(|c: char| c.is_ascii_digit())))
            .unwrap_or("")
            .to_string()
    }

    fn json(&self) -> bool {
        let table = format!("{{\"nftables\":[{{\"add\":{{\"table\":{{\"family\":\"{}\",\"name\":\"{}\"}}}}}}]}}", self.family, TABLE);
        self.run(&["--json", "--check", &table]).is_ok()
    }

    fn helper(&self, name: &str, proto: &str) -> bool {
        self.check(&self.expand(&format!("add table {{f}} {{t}}; add ct helper {{f}} {{t}} h {{ type \"{}\" protocol {}; }}", name, proto))).is_ok()
    }
}

/// Probe the nftables capabilities into `caps` with the nft program `nft`
/// (empty: not found). Sets every `NFT_` capability; when nft is usable,
/// also the conntrack helpers (and their `-0` names), which are then not
/// probed with iptables. When it is not, records why.
pub(crate) fn probe(family: Family, nft: &str, sys: &dyn System, caps: &mut Capabilities) {
    caps.set_nftables_listed();
    for &cap in Cap::ALL.iter().filter(|c| c.group() == CapGroup::Nftables) {
        caps.set(cap, "");
    }
    if nft.is_empty() {
        caps.nft_unusable = Some("Can't find nft executable".into());
        return;
    }
    let p = NftProbe { family: if family == Family::Ipv4 { "ip" } else { "ip6" }, nft, sys };
    if let Err(e) = p.check(&p.expand("add table {f} {t}")) {
        caps.nft_unusable = Some(format!("{} cannot use nf_tables: {}", nft, e));
        return;
    }
    caps.set_flag(Cap::NftAvailable, true);
    caps.set(Cap::NftVersion, &p.version());
    caps.set_flag(Cap::NftJson, p.json());
    for (cap, check) in &CHECKS {
        caps.set_flag(*cap, p.passes(check));
    }
    let prefix = "x".repeat(PREFIX_LENGTHS[0]);
    if let Some(n) = PREFIX_LENGTHS.iter().find(|&&n| p.check(&p.rule(&format!("log prefix \"{}\"", &prefix[..n]))).is_ok()) {
        caps.set(Cap::NftLogPrefixMax, &n.to_string());
    }
    // a helper is available under its name or its old `-0` name
    let mut found = [false; HELPERS.len()];
    for (i, &(_, name, proto)) in HELPERS.iter().enumerate() {
        found[i] = p.helper(name, proto);
    }
    for (i, &(cap, name, _)) in HELPERS.iter().enumerate() {
        let zero = HELPERS.get(i + 1).is_some_and(|&(_, z, _)| z == format!("{}-0", name)) && found[i + 1];
        caps.set_flag(cap, found[i] || zero);
        if let Some(base) = name.strip_suffix("-0").filter(|_| found[i]) {
            caps.alias_helper(base, name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{CmdOutput, FakeSystem};

    fn ok(stdout: &str) -> CmdOutput {
        CmdOutput { status: 0, stdout: stdout.into(), stderr: String::new() }
    }

    fn check(commands: &str) -> String {
        format!("/sbin/nft --check {}", commands)
    }

    /// An nft that accepts the table, the version and a few checks.
    fn system() -> FakeSystem {
        let mut sys = FakeSystem::new();
        sys.commands.insert(check("add table ip shorewallng_probe"), ok(""));
        sys.commands.insert("/sbin/nft --version".into(), ok("nftables v1.0.9 (Old Doc Yak #3)\n"));
        sys.commands.insert("/sbin/nft --json --check {\"nftables\":[{\"add\":{\"table\":{\"family\":\"ip\",\"name\":\"shorewallng_probe\"}}}]}".into(), ok(""));
        sys.commands.insert(check("add table ip shorewallng_probe; add chain ip shorewallng_probe c; add rule ip shorewallng_probe c ct count over 3 accept"), ok(""));
        sys.commands.insert(check("add table bridge shorewallng_probe; add chain bridge shorewallng_probe c { type filter hook forward priority 0; }"), ok(""));
        sys.commands.insert(check(&format!("add table ip shorewallng_probe; add chain ip shorewallng_probe c; add rule ip shorewallng_probe c log prefix \"{}\"", "x".repeat(126))), ok(""));
        for h in ["ftp\" protocol tcp", "sip-0\" protocol udp"] {
            sys.commands.insert(check(&format!("add table ip shorewallng_probe; add ct helper ip shorewallng_probe h {{ type \"{}; }}", h)), ok(""));
        }
        sys
    }

    #[test]
    fn checks_set_the_nftables_capabilities_and_helpers() {
        let sys = system();
        let mut c = Capabilities::new();
        probe(Family::Ipv4, "/sbin/nft", &sys, &mut c);
        assert!(c.lists_nftables());
        assert!(c.have(Cap::NftAvailable) && c.have(Cap::NftJson) && c.have(Cap::NftConnlimit) && c.have(Cap::NftBridge));
        assert!(!c.have(Cap::NftRegBitwise) && !c.have(Cap::NftQueue) && !c.have(Cap::NftArp));
        assert_eq!(c.value(Cap::NftVersion), Some("1.0.9"));
        assert_eq!(c.value(Cap::NftLogPrefixMax), Some("126"));
        // the helpers: SIP only under its old name
        assert!(c.have(Cap::FtpHelper) && !c.have(Cap::Ftp0Helper));
        assert!(c.have(Cap::SipHelper) && c.have(Cap::Sip0Helper));
        assert!(!c.have(Cap::TftpHelper) && !c.have(Cap::AmandaHelper));
        assert_eq!(c.helper_alias("sip").as_deref(), Some("sip-0"));
        assert_eq!(c.helper_alias("ftp").as_deref(), Some("ftp"));
        // every command is an nft --check (or --version), never a shell
        let log = sys.log.borrow();
        assert!(log.iter().all(|l| l.starts_with("/sbin/nft --check ") || l == "/sbin/nft --version" || l.starts_with("/sbin/nft --json --check ")), "{:?}", log);
        assert_eq!(log.len(), 1 + 1 + 1 + CHECKS.len() + PREFIX_LENGTHS.len() + HELPERS.len());
        assert!(c.nft_unusable.is_none());
    }

    #[test]
    fn ipv6_checks_use_the_ip6_family() {
        let mut sys = FakeSystem::new();
        sys.commands.insert(check("add table ip6 shorewallng_probe"), ok(""));
        sys.commands.insert(check("add table ip6 shorewallng_probe; add chain ip6 shorewallng_probe c; add rule ip6 shorewallng_probe c fib saddr type local accept"), ok(""));
        let mut c = Capabilities::new();
        probe(Family::Ipv6, "/sbin/nft", &sys, &mut c);
        assert!(c.have(Cap::NftAvailable) && c.have(Cap::NftFib));
        assert_eq!(c.value(Cap::NftVersion), Some(""));
        assert_eq!(c.value(Cap::NftLogPrefixMax), Some(""));
        assert!(!sys.log.borrow().iter().any(|l| l.contains(" ip shorewallng_probe")));
    }

    #[test]
    fn nft_not_usable_leaves_the_helpers_to_iptables() {
        // no program: nothing runs
        let sys = FakeSystem::new();
        let mut c = Capabilities::new();
        probe(Family::Ipv4, "", &sys, &mut c);
        assert!(sys.log.borrow().is_empty());
        assert!(c.lists_nftables() && !c.have(Cap::NftAvailable));
        assert!(Cap::ALL.iter().filter(|c| c.group() == CapGroup::Nftables).all(|&cap| c.value(cap) == Some("")));
        assert_eq!(c.value(Cap::FtpHelper), None);
        assert_eq!(c.nft_unusable.as_deref(), Some("Can't find nft executable"));
        // the kernel refuses the table (not root): only that check runs
        let mut sys = FakeSystem::new();
        sys.commands.insert(
            check("add table ip shorewallng_probe"),
            CmdOutput { status: 1, stdout: String::new(), stderr: "Error: Could not process rule: Operation not permitted\nadd table ip shorewallng_probe\n^^^\n".into() },
        );
        let mut c = Capabilities::new();
        probe(Family::Ipv4, "/sbin/nft", &sys, &mut c);
        assert_eq!(sys.log.borrow().len(), 1);
        assert!(!c.have(Cap::NftAvailable));
        assert_eq!(c.value(Cap::FtpHelper), None);
        assert_eq!(c.nft_unusable.as_deref(), Some("/sbin/nft cannot use nf_tables: Error: Could not process rule: Operation not permitted"));
    }

    #[test]
    fn every_nftables_capability_is_set_by_the_probe() {
        let checked: Vec<Cap> = CHECKS.iter().map(|(c, _)| *c).chain([Cap::NftAvailable, Cap::NftVersion, Cap::NftJson, Cap::NftLogPrefixMax]).collect();
        for &cap in Cap::ALL.iter().filter(|c| c.group() == CapGroup::Nftables) {
            assert_eq!(checked.iter().filter(|&&c| c == cap).count(), 1, "{}", cap.name());
        }
        let helpers: Vec<Cap> = HELPERS.iter().map(|h| h.0).collect();
        let kernel: Vec<Cap> = Cap::ALL.iter().copied().filter(|c| c.group() == CapGroup::Kernel).collect();
        assert_eq!(helpers.len(), kernel.len());
        assert!(kernel.iter().all(|c| helpers.contains(c)));
    }
}
