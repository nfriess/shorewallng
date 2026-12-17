// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The capabilities of the target iptables/netfilter: parsed from a
//! `capabilities` file or probed ([`super::probe`]).

pub use super::capdesc::Cap;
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
}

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
            if cap.is_version() {
                c.set(cap, val);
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
        c.lacking = Cap::ALL.iter().copied().filter(|&cap| c.value(cap).is_none() && super::probe::is_probed(cap)).collect();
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
    /// capability used there is an error rather than absent.
    pub fn have_known(&self, cap: Cap) -> Result<bool> {
        if self.value(cap).is_none() && self.lazy.is_none() {
            return Err(Error::Unsupported {
                feature: format!("the capability {} in shorewallng.conf, where the capabilities are not known yet,", cap.name()),
                hint: "test it in the other configuration files".into(),
                location: None,
            });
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
        Err(Error::config(
            ErrorKind::Capability,
            format!("{} require{} {} in your kernel and iptables", description, if singular { "s" } else { "" }, cap.description()),
            loc,
        ))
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
        assert_eq!(e.kind(), Some(ErrorKind::Unsupported));
        assert_eq!(
            e.to_string(),
            "the capability COMMENTS in shorewallng.conf, where the capabilities are not known yet, is not supported yet (test it in the other configuration files)"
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
    fn a_file_that_lacks_a_capability_records_it() {
        let text = V4.replace("\nMULTIPORT=Yes\n", "\n").replace("\nOLD_HL_MATCH=\n", "\n");
        let c = Capabilities::parse(&text, "x", &mut Vec::new()).unwrap();
        // absent unless probed; a capability that is never probed is not recorded
        assert!(!c.have(Cap::Multiport));
        assert_eq!(c.lacking, [Cap::Multiport]);
        assert!(Capabilities::parse(V4, "x", &mut Vec::new()).unwrap().lacking.is_empty());
    }
}
