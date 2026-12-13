// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Capability probing when no capabilities file is given (Perl:
//! Config.pm::determine_capabilities and the `%detect_capability` functions).
//!
//! The probes are the same iptables commands that Perl runs, against two
//! scratch chains (`fooX<pid>`, `foo1X<pid>`) that are removed afterwards.
//! Perl detects lazily; here every capability is detected up front, which gives
//! the same results. Kernel modules are not loaded (Perl's LOAD_HELPERS_ONLY /
//! MODULESDIR handling is not ported): the probes rely on module autoloading.

use super::capabilities::Capabilities;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::system::System;

/// Capability version written by this compiler (Perl: `$globals{CAPVERSION}`).
pub const CAPVERSION: &str = "50207";

/// Inputs of the probes taken from the configuration.
pub struct ProbeEnv<'a> {
    pub family: Family,
    /// iptables/ip6tables program.
    pub iptables: String,
    pub ipset: String,
    pub tc: String,
    pub ip: String,
    pub arptables: String,
    pub sys: &'a dyn System,
}

struct Prober<'a> {
    e: &'a ProbeEnv<'a>,
    ipt: String,
    silly: String,
    silly1: String,
    caps: Capabilities,
}

impl Prober<'_> {
    /// Perl: qt1 (retry while iptables reports a lock, exit status 4).
    /// Perl retries forever; iptables-nft also returns 4 for unsupported
    /// extensions, so the retries are capped here.
    fn qt1(&self, cmd: &str) -> bool {
        let mut tries = 0;
        loop {
            match self.e.sys.run_sh(&format!("{} > /dev/null 2>&1 < /dev/null", cmd), &[]) {
                Ok(o) if o.status == 4 && tries < 3 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
                Ok(o) => return o.status == 0,
                Err(_) => return false,
            }
        }
    }

    /// Perl: `system( "..." ) == 0`, for the probes that pipe a tool's
    /// help text into grep (wrapping these in qt's `< /dev/null` would give
    /// grep the empty input instead of the pipe).
    fn system(&self, cmd: &str) -> bool {
        matches!(self.e.sys.run_sh(cmd, &[]), Ok(o) if o.status == 0)
    }

    /// Perl: qt
    fn qt(&self, cmd: &str) -> bool {
        matches!(self.e.sys.run_sh(&format!("{} > /dev/null 2>&1 < /dev/null", cmd), &[]), Ok(o) if o.status == 0)
    }

    fn a(&self, rule: &str) -> bool {
        self.qt1(&format!("{} -A {} {}", self.ipt, self.silly, rule))
    }

    fn m(&self, rule: &str) -> bool {
        self.qt1(&format!("{} -t mangle -A {} {}", self.ipt, self.silly, rule))
    }

    fn have(&mut self, cap: &str) -> bool {
        if let Some(v) = self.caps.value(cap) {
            return !v.is_empty();
        }
        let r = self.detect(cap);
        self.caps.set(cap, if r { "Yes" } else { "" });
        r
    }

    fn nat_probe(&mut self, rule: &str) -> bool {
        if !self.have("NAT_ENABLED") {
            return false;
        }
        let mut result = false;
        if self.qt1(&format!("{} -t nat -N {}", self.ipt, self.silly)) {
            result = self.qt1(&format!("{} -t nat -A {} {}", self.ipt, self.silly, rule));
            self.qt1(&format!("{} -t nat -F {}", self.ipt, self.silly));
            self.qt1(&format!("{} -t nat -X {}", self.ipt, self.silly));
        }
        result
    }

    fn which(&self, prog: &str) -> Option<String> {
        if prog.contains('/') {
            return std::path::Path::new(prog).is_file().then(|| prog.to_string());
        }
        self.e.sys.which(prog).map(|p| p.display().to_string())
    }

    fn have_helper(&mut self, helper: &str, proto: &str, port: u32) -> bool {
        if self.have("CT_TARGET") {
            self.qt1(&format!("{} -t raw -A {} -p {} --dport {} -j CT --helper {}", self.ipt, self.silly, proto, port, helper))
        } else {
            self.have("HELPER_MATCH")
        }
    }

    fn ipset_match(&mut self) -> bool {
        self.caps.set("IPSET_MATCH_NOMATCH", "");
        self.caps.set("IPSET_MATCH_COUNTERS", "");
        let ipset = if self.e.ipset.is_empty() { "ipset".to_string() } else { self.e.ipset.clone() };
        let Some(ipset) = self.which(&ipset) else { return false };
        let fam = if self.e.family == Family::Ipv4 { "inet" } else { "inet6" };
        let mut result = false;
        self.qt(&format!("{} -X {}", ipset, self.silly));
        if self.qt(&format!("{} -N {} hash:ip family {}", ipset, self.silly, fam)) || self.qt(&format!("{} -N {} iphash", ipset, self.silly)) {
            if self.a(&format!("-m set --match-set {} src -j ACCEPT", self.silly)) {
                let nm = self.a(&format!("-m set --match-set {} src --return-nomatch -j ACCEPT", self.silly));
                let ct = self.a(&format!("-m set --match-set {} src --packets-lt 100 -j ACCEPT", self.silly));
                self.caps.set("IPSET_MATCH_NOMATCH", if nm { "Yes" } else { "" });
                self.caps.set("IPSET_MATCH_COUNTERS", if ct { "Yes" } else { "" });
                self.qt1(&format!("{} -F {}", self.ipt, self.silly));
                result = true;
            }
            self.qt(&format!("{} -X {}", ipset, self.silly));
        }
        result
    }

    #[allow(clippy::cognitive_complexity)]
    fn detect(&mut self, cap: &str) -> bool {
        let v4 = self.e.family == Family::Ipv4;
        let ipt = self.ipt.clone();
        let silly = self.silly.clone();
        let tc = self.e.tc.clone();
        let ip = self.e.ip.clone();
        match cap {
            "NAT_ENABLED" => self.qt1(&format!("{} -t nat -L -n", ipt)),
            "NAT_INPUT_CHAIN" => self.have("NAT_ENABLED") && self.qt1(&format!("{} -t nat -L INPUT -n", ipt)),
            "PERSISTENT_SNAT" => self.nat_probe(&format!("-j SNAT --to-source {} --persistent", if v4 { "1.2.3.4" } else { "2001::1" })),
            "MASQUERADE_TGT" => self.nat_probe("-j MASQUERADE"),
            "NETMAP_TARGET" => self.nat_probe(&format!("-j NETMAP --to {}", if v4 { "1.2.3.0/24" } else { "2001::/64" })),
            "UDPLITEREDIRECT" => self.nat_probe("-p udplite -m multiport --dports 33 -j REDIRECT --to-port 22"),
            "MANGLE_ENABLED" => {
                if self.qt1(&format!("{} -t mangle -L -n", ipt)) {
                    self.qt1(&format!("{} -t mangle -N {}", ipt, silly))
                } else {
                    false
                }
            }
            "CONNTRACK_MATCH" => self.a(&format!("-m conntrack --ctorigdst {} -j ACCEPT", if v4 { "192.168.1.1" } else { "::1" })),
            "NEW_CONNTRACK_MATCH" => self.have("CONNTRACK_MATCH") && self.a("-m conntrack -p tcp --ctorigdstport 22 -j ACCEPT"),
            "OLD_CONNTRACK_MATCH" => false,
            "MULTIPORT" => self.a("-p tcp -m multiport --dports 21,22 -j ACCEPT"),
            "KLUDGEFREE" => {
                (self.have("MULTIPORT") && self.a("-p tcp -m multiport --sports 60 -m multiport --dports 99 -j ACCEPT"))
                    || (self.have("PHYSDEV_MATCH") && self.a("-m physdev --physdev-in eth0 -m physdev --physdev-out eth0 -j ACCEPT"))
                    || if v4 {
                        self.a("-m iprange --src-range 192.168.1.5-192.168.1.124 -m iprange --dst-range 192.168.1.5-192.168.1.124 -j ACCEPT")
                    } else {
                        self.a("-m iprange --src-range ::1-::2 -m iprange --dst-range 192.168.1.5-192.168.1.124 -j ACCEPT")
                    }
            }
            "XMULTIPORT" => self.a("-p tcp -m multiport --dports 21:22 -j ACCEPT"),
            "EMULTIPORT" => self.a("-p sctp -m multiport --dports 21,22 -j ACCEPT"),
            "POLICY_MATCH" => self.a("-m policy --pol ipsec --mode tunnel --dir in -j ACCEPT"),
            "PHYSDEV_MATCH" => self.a("-m physdev --physdev-in eth0 -j ACCEPT"),
            "PHYSDEV_BRIDGE" => self.a("-m physdev --physdev-is-bridged --physdev-in eth0 --physdev-out eth1 -j ACCEPT"),
            "IPRANGE_MATCH" => self.a(if v4 { "-m iprange --src-range 192.168.1.5-192.168.1.124 -j ACCEPT" } else { "-m iprange --src-range ::1-::2 -j ACCEPT" }),
            "RECENT_MATCH" => self.a("-m recent --update -j ACCEPT"),
            "REAP_OPTION" => self.have("RECENT_MATCH") && self.a("-m recent --rcheck --seconds 10 --reap"),
            "OWNER_MATCH" => self.a("-m owner --uid-owner 0 -j ACCEPT"),
            "OWNER_NAME_MATCH" => match self.e.sys.user_name(self.e.sys.euid()) {
                Some(n) => self.a(&format!("-m owner --uid-owner {} -j ACCEPT", n)),
                None => false,
            },
            "CONNMARK_MATCH" => self.a("-m connmark --mark 2  -j ACCEPT"),
            "XCONNMARK_MATCH" => self.have("CONNMARK_MATCH") && self.a("-m connmark --mark 2/0xFF -j ACCEPT"),
            "IPP2P_MATCH" => self.a("-p tcp -m ipp2p --edk -j ACCEPT"),
            "OLD_IPP2P_MATCH" => false,
            "LENGTH_MATCH" => self.a("-m length --length 10:20 -j ACCEPT"),
            "ENHANCED_REJECT" => self.a(if v4 { "-j REJECT --reject-with icmp-host-prohibited" } else { "-j REJECT --reject-with icmp6-adm-prohibited" }),
            "COMMENTS" => self.a("-j ACCEPT -m comment --comment \"This is a comment\""),
            "HASHLIMIT_MATCH" => self.a(&format!("-m hashlimit --hashlimit-upto 3/min --hashlimit-burst 3 --hashlimit-name {} --hashlimit-mode srcip -j ACCEPT", silly)),
            "OLD_HL_MATCH" => false,
            "MARK" => self.have("MANGLE_ENABLED") && self.m("-j MARK --set-mark 1"),
            "XMARK" => self.have("MARK") && self.m("-j MARK --and-mark 0xFF"),
            "EXMARK" => self.have("MARK") && self.m("-j MARK --set-mark 1/0xFF"),
            "CONNMARK" => self.have("MANGLE_ENABLED") && self.m("-j CONNMARK --save-mark"),
            "XCONNMARK" => self.have("XCONNMARK_MATCH") && self.have("XMARK") && self.m("-j CONNMARK --save-mark --mask 0xFF"),
            "NEW_TOS_MATCH" => self.m("-m tos --tos 0x10/0xff"),
            "CLASSIFY_TARGET" => self.have("MANGLE_ENABLED") && self.m("-j CLASSIFY --set-class 1:1"),
            "IPMARK_TARGET" => self.have("MANGLE_ENABLED") && self.m("-j IPMARK --addr src"),
            "TPROXY_TARGET" => self.have("MANGLE_ENABLED") && self.m("-p tcp -j TPROXY --on-port 0 --tproxy-mark 1"),
            "MANGLE_FORWARD" => self.have("MANGLE_ENABLED") && self.qt1(&format!("{} -t mangle -L FORWARD -n", ipt)),
            "RAW_TABLE" => self.qt1(&format!("{} -t raw -L -n", ipt)),
            "OLD_IPSET_MATCH" => false,
            "IPSET_MATCH" => self.ipset_match(),
            "IPSET_MATCH_NOMATCH" | "IPSET_MATCH_COUNTERS" => {
                let base = self.have("IPSET_MATCH");
                base && self.caps.value(cap).is_some_and(|v| !v.is_empty())
            }
            "IPSET_V5" => {
                let ipset = if self.e.ipset.is_empty() { "ipset".to_string() } else { self.e.ipset.clone() };
                match self.which(&ipset) {
                    Some(ipset) => {
                        self.qt(&format!("{} -X {}", ipset, silly));
                        let r = self.qt(&format!("{} -N {} hash:ip family inet", ipset, silly));
                        if r {
                            self.qt(&format!("{} -X {}", ipset, silly));
                        }
                        r
                    }
                    None => false,
                }
            }
            "ADDRTYPE" => self.a("-m addrtype --src-type BROADCAST -j ACCEPT"),
            "TARPIT_TARGET" => self.a("-p tcp -j TARPIT"),
            "TCPMSS_MATCH" => self.a("-p tcp --tcp-flags SYN,RST SYN -m tcpmss --mss 1000:1500 -j ACCEPT"),
            "NFQUEUE_TARGET" => self.a("-j NFQUEUE --queue-num 4"),
            "REALM_MATCH" => self.a("-m realm --realm 1"),
            "HELPER_MATCH" => self.a("-p tcp --dport 21 -m helper --helper ftp"),
            "AMANDA_HELPER" => self.have_helper("amanda", "udp", 10080),
            "FTP0_HELPER" => {
                let r = self.have_helper("ftp-0", "tcp", 21);
                if r {
                    self.caps.helper_aliases.insert("ftp".into(), "ftp-0".into());
                }
                r
            }
            "FTP_HELPER" => self.have_helper("ftp", "tcp", 21) || self.have("FTP0_HELPER"),
            "H323_HELPER" => self.have_helper("RAS", "udp", 1719),
            "IRC0_HELPER" => {
                let r = self.have_helper("irc-0", "tcp", 6667);
                if r {
                    self.caps.helper_aliases.insert("irc".into(), "irc-0".into());
                }
                r
            }
            "IRC_HELPER" => self.have_helper("irc", "tcp", 6667) || self.have("IRC0_HELPER"),
            "NETBIOS_NS_HELPER" => self.have_helper("netbios-ns", "udp", 137),
            "PPTP_HELPER" => self.have_helper("pptp", "tcp", 1729),
            "SANE0_HELPER" => {
                let r = self.have_helper("sane-0", "tcp", 6566);
                if r {
                    self.caps.helper_aliases.insert("sane".into(), "sane-0".into());
                }
                r
            }
            "SANE_HELPER" => self.have_helper("sane", "tcp", 6566) || self.have("SANE0_HELPER"),
            "SIP0_HELPER" => {
                let r = self.have_helper("sip-0", "udp", 5060);
                if r {
                    self.caps.helper_aliases.insert("sip".into(), "sip-0".into());
                }
                r
            }
            "SIP_HELPER" => self.have_helper("sip", "udp", 5060) || self.have("SIP0_HELPER"),
            "SNMP_HELPER" => self.have_helper("snmp", "udp", 161),
            "TFTP0_HELPER" => {
                let r = self.have_helper("tftp-0", "udp", 69);
                if r {
                    self.caps.helper_aliases.insert("tftp".into(), "tftp-0".into());
                }
                r
            }
            "TFTP_HELPER" => self.have_helper("tftp", "udp", 69) || self.have("TFTP0_HELPER"),
            "CONNLIMIT_MATCH" => self.a("-m connlimit --connlimit-above 8"),
            "TIME_MATCH" => self.a("-m time --timestart 11:00"),
            "GOTO_TARGET" => self.a(&format!("-g {}", self.silly1)),
            "LOG_TARGET" => self.a("-j LOG"),
            "ULOG_TARGET" => false,
            "NFLOG_TARGET" => self.a("-j NFLOG"),
            "NFLOG_SIZE" => self.have("NFLOG_TARGET") && self.a("-j NFLOG --nflog-size 64"),
            "LOGMARK_TARGET" => self.a("-j LOGMARK"),
            "FLOW_FILTER" => !tc.is_empty() && self.system(&format!("{} filter add flow help 2>&1 | grep -q ^Usage", tc)),
            "BASIC_FILTER" => !tc.is_empty() && self.system(&format!("{} filter add basic help 2>&1 | grep -q ^Usage", tc)),
            "CONNMARK_ACTION" => !tc.is_empty() && self.system(&format!("{} action add connmark help 2>&1 | grep -q ^Usage", tc)),
            "BASIC_EMATCH" => !tc.is_empty() && self.have("BASIC_FILTER") && self.system(&format!("{} filter add basic help 2>&1 | grep -E -q match", tc)),
            "FWMARK_RT_MASK" => !ip.is_empty() && self.system(&format!("{} rule add help 2>&1 | grep -q /MASK", ip)),
            "MARK_ANYWHERE" => self.a("-j MARK --set-mark 5"),
            "HEADER_MATCH" => self.a("-m ipv6header --header 255 -j ACCEPT"),
            "ACCOUNT_TARGET" => self.a(&format!("-j ACCOUNT --addr {} --tname {}", if v4 { "192.168.1.0/29" } else { "1::/122" }, silly)),
            "CONDITION_MATCH" => self.a("-m condition --condition foo"),
            "AUDIT_TARGET" => self.a("-j AUDIT --type drop"),
            "IPTABLES_S" => self.qt1(&format!("{} -S INPUT", ipt)),
            "CT_TARGET" => {
                if self.have("RAW_TABLE") {
                    self.qt1(&format!("{} -t raw -N {}", ipt, silly));
                    self.qt1(&format!("{} -t raw -A {} -j CT --notrack", ipt, silly))
                } else {
                    false
                }
            }
            "STATISTIC_MATCH" => self.a("-m statistic --mode nth --every 2 --packet 1"),
            "IMQ_TARGET" => self.have("MANGLE_ENABLED") && self.m("-j IMQ --todev 0"),
            "DSCP_MATCH" => self.have("MANGLE_ENABLED") && self.m("-m dscp --dscp 0"),
            "DSCP_TARGET" => self.have("MANGLE_ENABLED") && self.m("-j DSCP --set-dscp 0"),
            "RPFILTER_MATCH" => self.have("MANGLE_ENABLED") && self.m("-m rpfilter"),
            "NFACCT_MATCH" => {
                if self.qt1(&format!("nfacct add {}", silly)) {
                    let r = self.a(&format!("-m nfacct --nfacct-name {}", silly));
                    self.qt(&format!("{} -D {} -m nfacct --nfacct-name {}", ipt, silly, silly));
                    self.qt(&format!("nfacct del {}", silly));
                    r
                } else {
                    false
                }
            }
            "GEOIP_MATCH" => self.a("-m geoip --src-cc US"),
            "CHECKSUM_TARGET" => self.have("MANGLE_ENABLED") && self.m("-j CHECKSUM --checksum-fill"),
            "ARPTABLESJF" => {
                let a = if self.e.arptables.is_empty() { self.which("arptables") } else { self.which(&self.e.arptables) };
                match a {
                    Some(a) => self.qt(&format!("{} -L OUT", a)),
                    None => false,
                }
            }
            "IFACE_MATCH" => self.a("-m iface --iface lo --loopback"),
            "TCPMSS_TARGET" => self.a("-p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"),
            "CPU_FANOUT" => self.have("NFQUEUE_TARGET") && self.a("-j NFQUEUE --queue-balance 0:3 --queue-cpu-fanout"),
            "RESTORE_WAIT_OPTION" => matches!(self.e.sys.run_sh(&format!("{}-restore --wait < /dev/null 2>&1", ipt), &[]), Ok(o) if o.stdout.is_empty() && o.stderr.is_empty()),
            _ => false,
        }
    }

    /// Perl: Config.pm::cleanup_iptables
    fn cleanup(&self) {
        let ipt = &self.ipt;
        for c in [&self.silly, &self.silly1] {
            self.qt1(&format!("{} -F {}", ipt, c));
            self.qt1(&format!("{} -X {}", ipt, c));
        }
        if self.caps.value("MANGLE_ENABLED").is_some_and(|v| !v.is_empty()) {
            self.qt1(&format!("{} -t mangle -F {}", ipt, self.silly));
            self.qt1(&format!("{} -t mangle -X {}", ipt, self.silly));
        }
        if self.caps.value("CT_TARGET").is_some_and(|v| !v.is_empty()) {
            self.qt1(&format!("{} -t raw -F {}", ipt, self.silly));
            self.qt1(&format!("{} -t raw -X {}", ipt, self.silly));
        }
    }
}

/// Kernel version as Perl computes it from `uname -r`.
// Perl: Config.pm::determine_kernelversion
pub fn kernel_version(release: &str) -> Result<String> {
    let nums: Vec<u32> = release.split(|c: char| !c.is_ascii_digit()).take(3).map(|s| s.parse().unwrap_or(0)).collect();
    let parts: Vec<&str> = release.splitn(4, |c: char| !c.is_ascii_digit()).collect();
    if parts.len() >= 3 && !parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty() {
        Ok(format!("{}{:02}{:02}", nums[0], nums[1], nums[2]))
    } else if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() {
        Ok(format!("{}{:02}00", nums[0], nums[1]))
    } else {
        Err(Error::config(ErrorKind::InvalidValue, format!("Unrecognized Kernel Version Format ({})", release.trim()), None))
    }
}

/// Probe all capabilities.
// Perl: Config.pm::determine_capabilities (+ lazy detect_capability)
pub fn determine_capabilities(e: &ProbeEnv) -> Result<Capabilities> {
    let pid = std::process::id();
    let mut p = Prober { e, ipt: e.iptables.clone(), silly: format!("fooX{}", pid), silly1: format!("foo1X{}", pid), caps: Capabilities::new() };
    p.caps.set("CAPVERSION", CAPVERSION);
    p.caps.set("KERNELVERSION", &kernel_version(&e.sys.uname_release())?);
    p.caps.set("WAIT_OPTION", "");
    p.qt1(&format!("{} -N {}", p.ipt, p.silly));
    p.qt1(&format!("{} -N {}", p.ipt, p.silly1));
    let state = p.a("-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT") || p.a("-m state --state ESTABLISHED,RELATED -j ACCEPT");
    if !state {
        p.cleanup();
        return Err(Error::config(
            ErrorKind::Capability,
            format!("Your kernel/iptables ({}) do not include state match support (are you root? otherwise use a capabilities file)", p.ipt),
            None,
        ));
    }
    let names: Vec<String> = super::capdesc::CAPDESC.iter().map(|(n, _)| n.to_string()).filter(|n| !matches!(n.as_str(), "CAPVERSION" | "KERNELVERSION" | "LOG_OPTIONS" | "WAIT_OPTION")).collect();
    for n in names {
        p.have(&n);
    }
    p.cleanup();
    p.caps.loaded = true;
    Ok(p.caps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{CmdOutput, FakeSystem};

    #[test]
    fn kernel_versions() {
        assert_eq!(kernel_version("6.12.112-amd64").unwrap(), "612112");
        assert_eq!(kernel_version("5.4").unwrap(), "50400");
        assert!(kernel_version("x").is_err());
    }

    #[test]
    fn probing_without_state_match_is_an_error() {
        let sys = FakeSystem::new();
        let e = ProbeEnv { family: Family::Ipv4, iptables: "iptables".into(), ipset: String::new(), tc: String::new(), ip: String::new(), arptables: String::new(), sys: &sys };
        assert!(determine_capabilities(&e).is_err());
    }

    #[test]
    fn probes_use_the_scratch_chain() {
        let mut sys = FakeSystem::new();
        let pid = std::process::id();
        let ok = CmdOutput { status: 0, stdout: String::new(), stderr: String::new() };
        for cmd in [
            format!("iptables -N fooX{}", pid),
            format!("iptables -A fooX{} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", pid),
            format!("iptables -A fooX{} -p tcp -m multiport --dports 21,22 -j ACCEPT", pid),
            "iptables -t nat -L -n".to_string(),
        ] {
            sys.shell.insert(format!("{} > /dev/null 2>&1 < /dev/null", cmd), ok.clone());
        }
        let e = ProbeEnv { family: Family::Ipv4, iptables: "iptables".into(), ipset: String::new(), tc: String::new(), ip: String::new(), arptables: String::new(), sys: &sys };
        let c = determine_capabilities(&e).unwrap();
        assert!(c.have("MULTIPORT").unwrap());
        assert!(c.have("NAT_ENABLED").unwrap());
        assert!(!c.have("XMULTIPORT").unwrap());
        assert_eq!(c.value("KERNELVERSION"), Some("612112"));
    }

    #[test]
    fn tool_help_probes_pipe_into_grep() {
        // Perl runs these with system(), not qt: a `< /dev/null` after the
        // pipeline would be grep's input and the probe would always fail
        let mut sys = FakeSystem::new();
        let pid = std::process::id();
        let ok = CmdOutput { status: 0, stdout: String::new(), stderr: String::new() };
        for cmd in [format!("iptables -N fooX{}", pid), format!("iptables -A fooX{} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", pid)] {
            sys.shell.insert(format!("{} > /dev/null 2>&1 < /dev/null", cmd), ok.clone());
        }
        for cmd in ["/sbin/tc filter add flow help 2>&1 | grep -q ^Usage", "/sbin/tc filter add basic help 2>&1 | grep -q ^Usage", "/sbin/ip rule add help 2>&1 | grep -q /MASK"] {
            sys.shell.insert(cmd.to_string(), ok.clone());
        }
        let e = ProbeEnv { family: Family::Ipv4, iptables: "iptables".into(), ipset: String::new(), tc: "/sbin/tc".into(), ip: "/sbin/ip".into(), arptables: String::new(), sys: &sys };
        let c = determine_capabilities(&e).unwrap();
        assert!(c.have("FLOW_FILTER").unwrap());
        assert!(c.have("BASIC_FILTER").unwrap());
        assert!(c.have("FWMARK_RT_MASK").unwrap());
        assert!(!c.have("CONNMARK_ACTION").unwrap());
    }
}
