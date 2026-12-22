// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The capabilities of the target system: parsed from a `capabilities`
//! file or probed ([`super::probe`], [`super::nftprobe`]). They cover both
//! back ends: the iptables capabilities with `IPTABLES_AVAILABLE`, and the
//! nftables capabilities (`NFT_...`) with `NFT_AVAILABLE`; either group is
//! `None` when its program is missing. A capabilities file without the
//! `NFT_AVAILABLE` line (written before the nftables capabilities existed)
//! is read as before: iptables available, nftables not known.

pub use super::capdesc::{Cap, CapGroup};
use super::probe::LazyProbe;
use crate::diag::{Error, ErrorKind, Location, Result};
use indexmap::IndexMap;
use std::cell::{Cell, OnceCell, RefCell};

/// Capability table.
#[derive(Debug)]
pub struct Capabilities {
    /// One entry per [`Cap`]: unset = not known (only while
    /// `shorewallng.conf` is read, or until a lazy probe runs); empty =
    /// absent. A lazy probe fills an entry in through `&self`.
    values: Vec<OnceCell<String>>,
    /// True once a capabilities file was loaded or probing completed.
    pub loaded: bool,
    /// helper name aliases such as ftp -> ftp-0
    helper_aliases: RefCell<IndexMap<String, String>>,
    /// The probed capabilities that a capabilities file did not list
    /// ([`Self::parse`] records them as absent).
    lacking: Vec<Cap>,
    /// Probes the capabilities the file did not list, when first needed
    /// ([`Self::probe_lacking`]).
    lazy: Option<LazyProbe>,
    /// A lazy probe failed: none is tried again.
    probe_failed: Cell<bool>,
    /// That failure, until the compile reports it ([`Self::take_probe_failure`]).
    probe_failure: RefCell<Option<(ErrorKind, String)>>,
    /// A capabilities file listed `NFT_AVAILABLE` (a probe always sets it).
    nftables_listed: bool,
    /// Why the probe found a back end's program not usable (`None`
    /// availability), for the error of a back end that needs it.
    pub(crate) iptables_unusable: Option<String>,
    pub(crate) nft_unusable: Option<String>,
    /// The compile writes for the nftables back end ([`Self::feature`]).
    nftables_writer: bool,
}

/// The iptables capabilities of features that the nftables writer writes,
/// with the nftables capability that gives each feature with that back
/// end: [`Cap::NftAvailable`] for what nftables always has (the tables and
/// hooks, goto, port lists, rate limits per address, logging, ...), or the
/// capability of the kernel module it needs.
const NFTABLES_FEATURES: [(Cap, Cap); 54] = [
    (Cap::NatEnabled, Cap::NftNat),
    (Cap::NatInputChain, Cap::NftNat),
    (Cap::MangleEnabled, Cap::NftAvailable),
    (Cap::MangleForward, Cap::NftAvailable),
    (Cap::GotoTarget, Cap::NftAvailable),
    (Cap::Multiport, Cap::NftAvailable),
    (Cap::Xmultiport, Cap::NftAvailable),
    (Cap::Emultiport, Cap::NftAvailable),
    (Cap::HashlimitMatch, Cap::NftAvailable),
    (Cap::RawTable, Cap::NftAvailable),
    (Cap::LogTarget, Cap::NftAvailable),
    (Cap::AuditTarget, Cap::NftAvailable),
    (Cap::ConntrackMatch, Cap::NftAvailable),
    (Cap::OwnerMatch, Cap::NftAvailable),
    (Cap::LengthMatch, Cap::NftAvailable),
    (Cap::IprangeMatch, Cap::NftAvailable),
    (Cap::TcpmssTarget, Cap::NftAvailable),
    (Cap::Addrtype, Cap::NftFib),
    (Cap::MasqueradeTgt, Cap::NftNat),
    (Cap::NetmapTarget, Cap::NftNat),
    (Cap::PersistentSnat, Cap::NftNat),
    (Cap::CtTarget, Cap::NftAvailable),
    (Cap::StatisticMatch, Cap::NftAvailable),
    (Cap::NflogTarget, Cap::NftNflog),
    (Cap::NfqueueTarget, Cap::NftQueue),
    (Cap::ConnlimitMatch, Cap::NftConnlimit),
    (Cap::PolicyMatch, Cap::NftXfrm),
    (Cap::Mark, Cap::NftAvailable),
    (Cap::Xmark, Cap::NftAvailable),
    (Cap::Exmark, Cap::NftAvailable),
    (Cap::MarkAnywhere, Cap::NftAvailable),
    (Cap::Connmark, Cap::NftAvailable),
    (Cap::Xconnmark, Cap::NftAvailable),
    (Cap::ConnmarkMatch, Cap::NftAvailable),
    (Cap::XconnmarkMatch, Cap::NftAvailable),
    (Cap::RecentMatch, Cap::NftAvailable),
    (Cap::RealmMatch, Cap::NftAvailable),
    (Cap::RpfilterMatch, Cap::NftFib),
    (Cap::ClassifyTarget, Cap::NftAvailable),
    (Cap::IpmarkTarget, Cap::NftAvailable),
    (Cap::DscpTarget, Cap::NftAvailable),
    (Cap::TproxyTarget, Cap::NftTproxy),
    (Cap::NfacctMatch, Cap::NftAvailable),
    (Cap::IpsetMatch, Cap::NftAvailable),
    (Cap::IpsetV5, Cap::NftAvailable),
    (Cap::TimeMatch, Cap::NftAvailable),
    (Cap::HeaderMatch, Cap::NftAvailable),
    (Cap::NewTosMatch, Cap::NftAvailable),
    (Cap::Comments, Cap::NftAvailable),
    (Cap::EnhancedReject, Cap::NftAvailable),
    (Cap::IfaceMatch, Cap::NftAvailable),
    (Cap::IptablesS, Cap::NftAvailable),
    (Cap::Kludgefree, Cap::NftAvailable),
    (Cap::PhysdevMatch, Cap::NftAvailable),
];

impl Default for Capabilities {
    fn default() -> Self {
        Capabilities::new()
    }
}

impl Capabilities {
    // Perl: Config.pm::initialize (%capabilities)
    pub fn new() -> Capabilities {
        let mut values = vec![OnceCell::new(); Cap::COUNT];
        values[Cap::LogOptions.index()] = OnceCell::from("1".to_string());
        let mut helper_aliases = IndexMap::new();
        for h in ["amanda", "ftp", "irc", "netbios-ns", "pptp", "Q.931", "RAS", "sane", "sip", "snmp", "tftp"] {
            helper_aliases.insert(h.to_string(), h.to_string());
        }
        Capabilities {
            values,
            loaded: false,
            helper_aliases: RefCell::new(helper_aliases),
            lacking: Vec::new(),
            lazy: None,
            probe_failed: Cell::new(false),
            probe_failure: RefCell::new(None),
            nftables_listed: false,
            iptables_unusable: None,
            nft_unusable: None,
            nftables_writer: false,
        }
    }

    /// Parse the text of a capabilities file. A probed capability that the
    /// file does not list is absent, unless [`Self::probe_lacking`] is
    /// used.
    // Perl: Config.pm::read_capabilities
    pub fn parse(text: &str, file: &str, warnings: &mut Vec<String>) -> Result<Capabilities> {
        let mut c = Capabilities::new();
        for (i, raw) in text.lines().enumerate() {
            let loc = || Some(Location::new(file, (i + 1) as u32));
            let line = match raw.find('#') {
                Some(p) => raw[..p].trim_end(),
                None => raw.trim_end(),
            };
            if line.trim().is_empty() {
                continue;
            }
            if line.chars().any(|ch| !(ch.is_whitespace() || (' '..='~').contains(&ch))) {
                return Err(Error::config(ErrorKind::Syntax, "non-ASCII characters in file", loc()));
            }
            let Some((var, val)) = line.split_once('=') else {
                return Err(Error::config(ErrorKind::Syntax, "unrecognized capabilities entry", loc()));
            };
            if !var.chars().next().is_some_and(|ch| ch.is_ascii_alphabetic()) || !var.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
                return Err(Error::config(ErrorKind::Syntax, "unrecognized capabilities entry", loc()));
            }
            let Some(cap) = Cap::from_name(var) else {
                warnings.push(format!("{}:{}: unknown capability ({}) ignored", file, i + 1, var));
                continue;
            };
            let val = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') && !val[1..val.len() - 1].contains('"') {
                &val[1..val.len() - 1]
            } else {
                val
            };
            if cap.is_value() {
                c.set(cap, val);
            } else if cap.is_availability() {
                c.set_flag(cap, !val.is_empty() && val != "None");
                c.nftables_listed |= cap == Cap::NftAvailable;
            } else {
                // as in Perl: any value but the empty one is available
                c.set_flag(cap, !val.is_empty());
            }
        }
        if !c.value(Cap::Kernelversion).is_some_and(|v| !v.is_empty() && v != "0") {
            warnings.push("your capabilities file does not contain a Kernel Version -- using 2.6.30".into());
            c.set(Cap::Kernelversion, "20630");
        }
        if c.number(Cap::Capversion) < 40609 {
            c.set_flag(Cap::TcpmssTarget, true);
        }
        for (zero, cap, helper) in [
            (Cap::Ftp0Helper, Cap::FtpHelper, "ftp"),
            (Cap::Irc0Helper, Cap::IrcHelper, "irc"),
            (Cap::Sane0Helper, Cap::SaneHelper, "sane"),
            (Cap::Sip0Helper, Cap::SipHelper, "sip"),
            (Cap::Tftp0Helper, Cap::TftpHelper, "tftp"),
        ] {
            if c.flag(zero) {
                c.alias_helper(helper, &format!("{}-0", helper));
                c.set_flag(cap, true);
            }
        }
        // a file without IPTABLES_AVAILABLE was written for iptables
        if c.value(Cap::IptablesAvailable).is_none() {
            c.set_flag(Cap::IptablesAvailable, true);
        }
        if c.flag(Cap::IptablesAvailable) {
            c.lacking = Cap::ALL.iter().copied().filter(|&cap| c.value(cap).is_none() && super::probe::is_probed(cap)).collect();
        }
        for v in &mut c.values {
            if v.get().is_none() {
                *v = OnceCell::from(String::new());
            }
        }
        c.loaded = true;
        Ok(c)
    }

    /// Probe each capability that the capabilities file did not list when
    /// it is first needed, with `lazy`, instead of taking it as absent.
    pub fn probe_lacking(&mut self, lazy: LazyProbe) {
        if self.lacking.is_empty() {
            return;
        }
        for &cap in &self.lacking {
            self.values[cap.index()] = OnceCell::new();
        }
        self.lazy = Some(lazy);
    }

    /// Did the capabilities come with the nftables group (probed, or a
    /// capabilities file with the `NFT_AVAILABLE` line)?
    pub fn lists_nftables(&self) -> bool {
        self.nftables_listed
    }

    /// Record that the nftables group is known (the probe sets it).
    pub(crate) fn set_nftables_listed(&mut self) {
        self.nftables_listed = true;
    }

    /// Raw value if known.
    pub fn value(&self, cap: Cap) -> Option<&str> {
        self.values[cap.index()].get().map(String::as_str)
    }

    fn flag(&self, cap: Cap) -> bool {
        self.value(cap).is_some_and(|v| !v.is_empty() && v != "0")
    }

    /// Set a capability (used by helper selection and the probe).
    pub fn set(&mut self, cap: Cap, value: &str) {
        self.values[cap.index()] = OnceCell::from(value.to_string());
    }

    /// Set an on/off capability to its one stored form: `1` when available,
    /// empty when not. A capabilities file and the probe both store it this
    /// way, so `$NAT_ENABLED` and `__NAT_ENABLED` in a `?IF` expand to the
    /// same value either way.
    pub fn set_flag(&mut self, cap: Cap, on: bool) {
        self.set(cap, if on { "1" } else { "" });
    }

    /// Is the capability available? One that a capabilities file did not
    /// list is probed now (with [`Self::probe_lacking`]); if that probe
    /// fails, or the value is not known at all, it is not available.
    // Perl: Config.pm::have_capability
    pub fn have(&self, cap: Cap) -> bool {
        if self.value(cap).is_none() {
            self.probe_lazily(cap);
        }
        self.flag(cap)
    }

    /// [`Self::have`] for the preprocessor, which also runs while
    /// `shorewallng.conf` is read, before the capabilities are known: a
    /// capability used there is an error rather than absent. The
    /// capabilities are read or probed after that file because they depend
    /// on its settings: BACKEND, CONFIG_PATH and the paths of the programs
    /// that the probe runs.
    pub fn have_known(&self, cap: Cap) -> Result<bool> {
        if self.value(cap).is_none() && self.lazy.is_none() {
            return Err(Error::config(
                ErrorKind::Rejected,
                format!(
                    "the capability {} cannot be tested in shorewallng.conf: the capabilities are read after that file, as they depend on its settings (BACKEND, CONFIG_PATH, the program paths); test it in another configuration file",
                    cap.name()
                ),
                None,
            ));
        }
        Ok(self.have(cap))
    }

    /// Run the lazy probe for `cap`, once per capability; after a failure
    /// none is run again.
    fn probe_lazily(&self, cap: Cap) {
        let Some(lazy) = &self.lazy else { return };
        if self.probe_failed.get() {
            return;
        }
        match lazy.probe(cap, self.snapshot()) {
            Ok(found) => {
                for (i, v) in found.values.into_iter().enumerate() {
                    if let Some(v) = v.into_inner() {
                        // only the entries that were unknown take the probe's value
                        let _ = self.values[i].set(v);
                    }
                }
                *self.helper_aliases.borrow_mut() = found.helper_aliases.into_inner();
            }
            Err(e) => {
                self.probe_failed.set(true);
                *self.probe_failure.borrow_mut() = Some((e.kind().unwrap_or(ErrorKind::Capability), e.to_string()));
            }
        }
    }

    /// The known values and helper aliases (no lazy probe).
    fn snapshot(&self) -> Capabilities {
        let mut c = Capabilities::new();
        c.values = self.values.clone();
        c.helper_aliases = self.helper_aliases.clone();
        c
    }

    /// The failure of a lazy probe, once: the compile reports it instead of
    /// the results it would otherwise produce with the capability absent.
    pub fn take_probe_failure(&self) -> Option<Error> {
        self.probe_failure.borrow_mut().take().map(|(kind, msg)| Error::config(kind, msg, None))
    }

    /// The kernel's name for a conntrack helper (`ftp-0` for `ftp` on some
    /// kernels), if it is a known helper.
    pub fn helper_alias(&self, helper: &str) -> Option<String> {
        self.helper_aliases.borrow().get(helper).cloned()
    }

    /// Use `kernel_name` for the conntrack helper `helper`.
    pub(crate) fn alias_helper(&mut self, helper: &str, kernel_name: &str) {
        self.helper_aliases.get_mut().insert(helper.to_string(), kernel_name.to_string());
    }

    /// Numeric value of a version-like capability (`KERNELVERSION`, `CAPVERSION`).
    pub fn number(&self, cap: Cap) -> u64 {
        self.value(cap).and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    /// The compile writes for the nftables back end (BACKEND=nftables):
    /// [`Self::feature`] answers for it.
    pub fn set_nftables_writer(&mut self, on: bool) {
        self.nftables_writer = on;
    }

    /// The nftables capability that gives the feature of the iptables
    /// capability `cap` when the compile writes for the nftables back end.
    fn nftables_feature(&self, cap: Cap) -> Option<Cap> {
        if !self.nftables_writer {
            return None;
        }
        NFTABLES_FEATURES.iter().find(|(c, _)| *c == cap).map(|(_, n)| *n)
    }

    /// Does the back end the compile writes for have the feature of `cap`?
    /// With the iptables back end, the capability itself. With the nftables
    /// back end, a feature that its writer writes goes by nftables: one that
    /// nftables always has is there whatever the iptables capabilities say
    /// (nft itself is required for that back end on its own, as
    /// NFT_AVAILABLE), one that needs a kernel module goes by the nftables
    /// capability of that module (NFT_CONNLIMIT, ...). The capabilities
    /// themselves ([`Self::have`], `show capabilities`) do not depend on the
    /// back end; the preprocessor's tests answer the feature
    /// ([`Self::preprocessor_value`]).
    pub fn feature(&self, cap: Cap) -> bool {
        match self.nftables_feature(cap) {
            Some(Cap::NftAvailable) => true,
            Some(n) => self.have(n),
            None => self.have(cap),
        }
    }

    /// The answer of a capability test in the preprocessor (`?IF __CAP`,
    /// `$CAP`, `?REQUIRE`): `None` when not available, otherwise the value
    /// it expands to. With the iptables back end, the capability
    /// ([`Self::have_known`], [`Self::value`]). With the nftables back end, a
    /// capability whose feature the nftables writer writes answers that
    /// feature ([`Self::feature`]), as `1`, so a configuration reads the
    /// same whether iptables is installed or not; any other capability
    /// answers itself.
    pub fn preprocessor_value(&self, cap: Cap) -> Result<Option<String>> {
        if self.nftables_feature(cap).is_some() {
            return Ok(self.feature(cap).then(|| "1".to_string()));
        }
        Ok(if self.have_known(cap)? { Some(self.value(cap).unwrap_or("1").to_string()) } else { None })
    }

    /// [`Self::require`] for the feature of `cap` ([`Self::feature`]).
    pub fn require_feature(&self, cap: Cap, description: &str, singular: bool, loc: Option<Location>) -> Result<()> {
        match self.nftables_feature(cap) {
            Some(Cap::NftAvailable) => Ok(()),
            Some(n) => self.require(n, description, singular, loc),
            None => self.require(cap, description, singular, loc),
        }
    }

    /// Require a capability. If a lazy probe failed, that failure is the
    /// error.
    // Perl: Config.pm::require_capability
    pub fn require(&self, cap: Cap, description: &str, singular: bool, loc: Option<Location>) -> Result<()> {
        if self.have(cap) {
            return Ok(());
        }
        if let Some((kind, msg)) = self.probe_failure.borrow().clone() {
            return Err(Error::config(kind, msg, None));
        }
        Err(Error::config(ErrorKind::Capability, self.missing_message(cap, description, singular, cfg!(feature = "openwrt")), loc))
    }

    /// The error for a missing capability: what needs it, and the program
    /// of its group (nft for a conntrack helper when the compile writes for
    /// the nftables back end, which answers it). On OpenWrt (`openwrt`), when the compile writes for
    /// the nftables back end, also the package that gives it
    /// ([`Cap::openwrt_package`]): the shorewallng package depends only on
    /// the core of nftables.
    fn missing_message(&self, cap: Cap, description: &str, singular: bool, openwrt: bool) -> String {
        let tool = if cap.group() == CapGroup::Nftables || (cap.group() == CapGroup::Kernel && self.nftables_writer) { "nft" } else { "iptables" };
        let mut m = format!("{} require{} {} in your kernel and {}", description, if singular { "s" } else { "" }, cap.description(), tool);
        if let Some(p) = cap.openwrt_package().filter(|_| openwrt && (cap.group() == CapGroup::Nftables || self.nftables_writer)) {
            m.push_str(&format!(" (install the package {})", p));
        }
        m
    }

    /// Disable the helper capabilities (CT target in use, HELPERS empty).
    pub fn clear_helpers(&mut self) {
        for &cap in Cap::ALL.iter().filter(|c| c.is_helper()) {
            self.set(cap, "");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = include_str!("../../tests/fixtures/capabilities/ipv4.capabilities");
    const V6: &str = include_str!("../../tests/fixtures/capabilities/ipv6.capabilities");

    #[test]
    fn fixture_files_parse() {
        for (text, name) in [(V4, "ipv4"), (V6, "ipv6")] {
            let mut w = Vec::new();
            let c = Capabilities::parse(text, name, &mut w).unwrap();
            assert!(w.is_empty(), "{:?}", w);
            assert!(c.have(Cap::Comments));
            assert!(c.have(Cap::CtTarget));
            assert!(!c.have(Cap::Addrtype));
            assert!(!c.have(Cap::IpsetMatch));
            assert_eq!(c.number(Cap::Capversion), 50207);
            assert_eq!(c.number(Cap::Kernelversion), 612112);
            assert!(c.have(Cap::LogOptions));
        }
    }

    #[test]
    fn unknown_capability_warns_and_garbage_fails() {
        let mut w = Vec::new();
        let c = Capabilities::parse("FOO_BAR=Yes\nCOMMENTS=Yes\nKERNELVERSION=50000\n", "f", &mut w).unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("FOO_BAR"));
        assert!(c.have(Cap::Comments));
        assert!(Capabilities::parse("this is not valid\n", "f", &mut Vec::new()).is_err());
    }

    #[test]
    fn missing_kernel_version_defaults() {
        let mut w = Vec::new();
        let c = Capabilities::parse("COMMENTS=Yes\n", "f", &mut w).unwrap();
        assert_eq!(c.number(Cap::Kernelversion), 20630);
        assert_eq!(w.len(), 1);
        // old capability files get TCPMSS_TARGET
        assert!(c.have(Cap::TcpmssTarget));
    }

    #[test]
    fn helper_aliases() {
        let mut w = Vec::new();
        let c = Capabilities::parse("FTP0_HELPER=Yes\nCAPVERSION=50207\nKERNELVERSION=60000\n", "f", &mut w).unwrap();
        assert_eq!(c.helper_alias("ftp").as_deref(), Some("ftp-0"));
        assert!(c.have(Cap::FtpHelper));
    }

    #[test]
    fn unknown_value_and_require_reports() {
        // before the capabilities are known (shorewallng.conf)
        let c = Capabilities::new();
        assert!(!c.have(Cap::Comments));
        let e = c.have_known(Cap::Comments).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Rejected));
        assert_eq!(
            e.to_string(),
            "the capability COMMENTS cannot be tested in shorewallng.conf: the capabilities are read after that file, as they depend on its settings (BACKEND, CONFIG_PATH, the program paths); test it in another configuration file"
        );
        assert!(c.have_known(Cap::LogOptions).unwrap());
        let mut w = Vec::new();
        let c = Capabilities::parse(V4, "x", &mut w).unwrap();
        let e = c.require(Cap::Addrtype, "DOCKER=Yes", true, None).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
        assert!(e.to_string().contains("Address Type Match"));
        assert!(c.require(Cap::Comments, "x", false, None).is_ok());
        assert!(c.take_probe_failure().is_none());
    }

    #[test]
    fn an_old_file_has_iptables_and_no_nftables_capabilities() {
        // written before the nftables capabilities: no IPTABLES_AVAILABLE,
        // no NFT_ lines
        assert!(!V4.contains("_AVAILABLE") && !V4.contains("NFT_"));
        let c = Capabilities::parse(V4, "x", &mut Vec::new()).unwrap();
        assert!(c.have(Cap::IptablesAvailable));
        assert!(!c.lists_nftables());
        for &cap in Cap::ALL.iter().filter(|c| c.group() == CapGroup::Nftables) {
            assert_eq!(c.value(cap), Some(""), "{}", cap.name());
        }
        // and none of them is probed when needed
        assert!(c.lacking.iter().all(|c| c.group() != CapGroup::Nftables && !c.is_availability()));
    }

    #[test]
    fn both_groups_and_none() {
        let text = format!("{}NFT_AVAILABLE=Yes\nNFT_VERSION=1.1.6\nNFT_LOG_PREFIX_MAX=127\nNFT_JSON=Yes\nNFT_XFRM=\n", V4);
        let c = Capabilities::parse(&text, "x", &mut Vec::new()).unwrap();
        assert!(c.lists_nftables() && c.have(Cap::NftAvailable) && c.have(Cap::NftJson) && !c.have(Cap::NftXfrm));
        assert_eq!(c.value(Cap::NftVersion), Some("1.1.6"));
        assert_eq!(c.value(Cap::NftLogPrefixMax), Some("127"));
        // a group recorded as None (or empty) is not available
        for v in ["None", ""] {
            let text = format!("IPTABLES_AVAILABLE={v}\nNFT_AVAILABLE={v}\nKERNELVERSION=61200\n");
            let c = Capabilities::parse(&text, "x", &mut Vec::new()).unwrap();
            assert!(!c.have(Cap::IptablesAvailable) && !c.have(Cap::NftAvailable) && c.lists_nftables(), "{v:?}");
            // without iptables nothing is probed with it
            assert!(c.lacking.is_empty(), "{v:?}");
        }
        let c = Capabilities::parse("IPTABLES_AVAILABLE=Yes\nKERNELVERSION=61200\n", "x", &mut Vec::new()).unwrap();
        assert!(c.have(Cap::IptablesAvailable) && !c.lists_nftables() && !c.lacking.is_empty());
    }

    #[test]
    fn a_missing_capability_names_the_program_of_its_group() {
        let c = Capabilities::parse(V4, "x", &mut Vec::new()).unwrap();
        let e = c.require(Cap::NftConnlimit, "CONNLIMIT", true, None).unwrap_err();
        assert_eq!(e.to_string(), "CONNLIMIT requires nftables Connection Count in your kernel and nft");
        let e = c.require(Cap::Addrtype, "DOCKER=Yes", true, None).unwrap_err();
        assert!(e.to_string().ends_with("in your kernel and iptables"), "{}", e);
    }

    /// On OpenWrt, the error names the package that gives a missing
    /// capability of the nftables back end; a conntrack helper only when
    /// the compile writes for nftables, an iptables capability never.
    #[test]
    fn a_missing_capability_names_the_openwrt_package() {
        let mut c = Capabilities::parse(V4, "x", &mut Vec::new()).unwrap();
        assert_eq!(c.missing_message(Cap::NftConnlimit, "CONNLIMIT", true, true), "CONNLIMIT requires nftables Connection Count in your kernel and nft (install the package kmod-nft-connlimit)");
        assert_eq!(c.missing_message(Cap::NftConnlimit, "CONNLIMIT", true, false), "CONNLIMIT requires nftables Connection Count in your kernel and nft");
        assert_eq!(c.missing_message(Cap::SipHelper, "The sip helper", true, true), "The sip helper requires SIP Helper in your kernel and iptables");
        assert_eq!(c.missing_message(Cap::Addrtype, "DOCKER=Yes", true, true), "DOCKER=Yes requires Address Type Match in your kernel and iptables");
        c.set_nftables_writer(true);
        assert_eq!(c.missing_message(Cap::SipHelper, "The sip helper", true, true), "The sip helper requires SIP Helper in your kernel and nft (install the package kmod-nf-nathelper-extra)");
    }

    #[test]
    fn a_file_that_lacks_a_capability_records_it() {
        let text = V4.replace("\nMULTIPORT=Yes\n", "\n").replace("\nOLD_HL_MATCH=\n", "\n");
        let c = Capabilities::parse(&text, "x", &mut Vec::new()).unwrap();
        // absent unless probed; a capability that is never probed is not recorded
        assert!(!c.have(Cap::Multiport));
        assert_eq!(c.lacking, [Cap::Multiport]);
        assert!(Capabilities::parse(V4, "x", &mut Vec::new()).unwrap().lacking.is_empty());
    }

    /// The nftables back end always has port lists, rate limits per address,
    /// the raw table, logging, ...; connlimit and the like go by the
    /// nftables capability of their module; the iptables back end, and
    /// every other capability, go by the capabilities.
    #[test]
    fn features_of_the_back_ends() {
        let mut c = Capabilities::parse("IPTABLES_AVAILABLE=None\nNFT_AVAILABLE=Yes\nKERNELVERSION=61200\nCAPVERSION=50207\n", "f", &mut Vec::new()).unwrap();
        for (cap, _) in NFTABLES_FEATURES {
            assert!(!c.feature(cap), "{:?}", cap);
            assert!(c.require_feature(cap, "x", true, None).is_err(), "{:?}", cap);
        }
        c.set_nftables_writer(true);
        for (cap, nft) in NFTABLES_FEATURES {
            assert_eq!(c.feature(cap), nft == Cap::NftAvailable, "{:?}", cap);
            assert_eq!(c.require_feature(cap, "x", true, None).is_ok(), nft == Cap::NftAvailable, "{:?}", cap);
            // the capability itself does not change
            assert!(!c.have(cap), "{:?}", cap);
        }
        let e = c.require_feature(Cap::ConnlimitMatch, "CONNLIMIT", true, None).unwrap_err().to_string();
        assert!(e.contains("nftables Connection Count") && e.contains("and nft"), "{}", e);
        // a capability of a feature that the nftables writer does not write
        assert!(!c.feature(Cap::ConditionMatch));
        let mut c = Capabilities::parse(&format!("{}NFT_AVAILABLE=Yes\nNFT_CONNLIMIT=Yes\n", V4), "v4", &mut Vec::new()).unwrap();
        assert!(!c.feature(Cap::ConnlimitMatch) && !c.feature(Cap::Addrtype));
        c.set_nftables_writer(true);
        assert!(c.feature(Cap::Multiport) && c.feature(Cap::ConnlimitMatch) && !c.feature(Cap::Addrtype));
    }
}
