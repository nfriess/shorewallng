// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The capabilities of the target iptables/netfilter: parsed from a
//! `capabilities` file now, probed in phase 9.

use super::capdesc::CAPDESC;
use crate::diag::{Error, ErrorKind, Location, Result};
use indexmap::IndexMap;
use std::cell::RefCell;

/// How a capability was used (for the usage report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    Used = 1,
    Required = 2,
}

/// Capability table.
#[derive(Debug, Default)]
pub struct Capabilities {
    /// `None` = not known (would need probing); `Some("")` = absent.
    values: IndexMap<String, Option<String>>,
    used: RefCell<IndexMap<String, Use>>,
    /// True once a capabilities file was loaded or probing completed.
    pub loaded: bool,
    /// helper name aliases such as ftp -> ftp-0
    pub helper_aliases: IndexMap<String, String>,
}

impl Capabilities {
    // Perl: Config.pm::initialize (%capabilities)
    pub fn new() -> Capabilities {
        let mut values = IndexMap::new();
        for (name, _) in CAPDESC {
            values.insert((*name).to_string(), None);
        }
        values.insert("LOG_OPTIONS".into(), Some("1".into()));
        let mut helper_aliases = IndexMap::new();
        for h in ["amanda", "ftp", "irc", "netbios-ns", "pptp", "Q.931", "RAS", "sane", "sip", "snmp", "tftp"] {
            helper_aliases.insert(h.to_string(), h.to_string());
        }
        Capabilities { values, used: RefCell::new(IndexMap::new()), loaded: false, helper_aliases }
    }

    pub fn is_known(name: &str) -> bool {
        CAPDESC.iter().any(|(n, _)| *n == name)
    }

    /// Description of a capability, as used in error messages.
    pub fn description(name: &str) -> Option<&'static str> {
        CAPDESC.iter().find(|(n, _)| *n == name).map(|(_, d)| *d)
    }

    /// Parse the text of a capabilities file.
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
            if !c.values.contains_key(var) {
                warnings.push(format!("{}:{}: unknown capability ({}) ignored", file, i + 1, var));
                continue;
            }
            let val = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') && !val[1..val.len() - 1].contains('"') {
                &val[1..val.len() - 1]
            } else {
                val
            };
            let stored = if var.ends_with("VERSION") {
                val.to_string()
            } else if val.is_empty() {
                String::new()
            } else {
                "1".to_string()
            };
            c.values.insert(var.to_string(), Some(stored));
        }
        if !c.value("KERNELVERSION").is_some_and(|v| !v.is_empty() && v != "0") {
            warnings.push("your capabilities file does not contain a Kernel Version -- using 2.6.30".into());
            c.values.insert("KERNELVERSION".into(), Some("20630".into()));
        }
        let capversion: u64 = c.value("CAPVERSION").and_then(|v| v.parse().ok()).unwrap_or(0);
        if capversion < 40609 {
            c.values.insert("TCPMSS_TARGET".into(), Some("1".into()));
        }
        for (cap, helper) in [("FTP0_HELPER", "ftp"), ("IRC0_HELPER", "irc"), ("SANE0_HELPER", "sane"), ("SIP0_HELPER", "sip"), ("TFTP0_HELPER", "tftp")] {
            if c.flag(cap) {
                c.helper_aliases.insert(helper.to_string(), format!("{}-0", helper));
                c.values.insert(cap.replace('0', ""), Some("1".into()));
            }
        }
        for v in c.values.values_mut() {
            if v.is_none() {
                *v = Some(String::new());
            }
        }
        c.loaded = true;
        Ok(c)
    }

    /// Raw value if known.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(|v| v.as_deref())
    }

    fn flag(&self, name: &str) -> bool {
        self.value(name).is_some_and(|v| !v.is_empty() && v != "0")
    }

    /// Set a capability (used by helper selection and the probe).
    pub fn set(&mut self, name: &str, value: &str) {
        self.values.insert(name.to_string(), Some(value.to_string()));
    }

    /// Is the capability available? Errors if it is not known (needs probing).
    // Perl: Config.pm::have_capability
    pub fn have(&self, name: &str) -> Result<bool> {
        self.have_as(name, false)
    }

    fn have_as(&self, name: &str, required: bool) -> Result<bool> {
        match self.values.get(name) {
            None => Err(Error::config(ErrorKind::Syntax, format!("unknown capability ({})", name), None)),
            Some(None) => Err(Error::Unsupported {
                feature: format!("probing for capability {}", name),
                hint: "supply a capabilities file".into(),
            }),
            Some(Some(v)) => {
                let on = !v.is_empty() && v != "0";
                if on {
                    self.used.borrow_mut().insert(name.to_string(), if required { Use::Required } else { Use::Used });
                }
                Ok(on)
            }
        }
    }

    /// Numeric value of a version-like capability (`KERNELVERSION`, `CAPVERSION`).
    pub fn number(&self, name: &str) -> u64 {
        self.value(name).and_then(|v| v.parse().ok()).unwrap_or(0)
    }

    /// Require a capability.
    // Perl: Config.pm::require_capability
    pub fn require(&self, name: &str, description: &str, singular: bool, loc: Option<Location>) -> Result<()> {
        if self.have_as(name, true)? {
            Ok(())
        } else {
            Err(Error::config(
                ErrorKind::Capability,
                format!(
                    "{} require{} {} in your kernel and iptables",
                    description,
                    if singular { "s" } else { "" },
                    Self::description(name).unwrap_or(name)
                ),
                loc,
            ))
        }
    }

    pub fn used(&self) -> IndexMap<String, Use> {
        self.used.borrow().clone()
    }

    /// Disable the helper capabilities (CT target in use, HELPERS empty).
    pub fn clear_helpers(&mut self) {
        let names: Vec<String> = self.values.keys().filter(|k| k.contains("_HELPER")).cloned().collect();
        for n in names {
            self.values.insert(n, Some(String::new()));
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
            assert!(c.have("COMMENTS").unwrap());
            assert!(c.have("CT_TARGET").unwrap());
            assert!(!c.have("ADDRTYPE").unwrap());
            assert!(!c.have("IPSET_MATCH").unwrap());
            assert_eq!(c.number("CAPVERSION"), 50207);
            assert_eq!(c.number("KERNELVERSION"), 612112);
            assert!(c.have("LOG_OPTIONS").unwrap());
        }
    }

    #[test]
    fn unknown_capability_warns_and_garbage_fails() {
        let mut w = Vec::new();
        let c = Capabilities::parse("FOO_BAR=Yes\nCOMMENTS=Yes\nKERNELVERSION=50000\n", "f", &mut w).unwrap();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("FOO_BAR"));
        assert!(c.have("COMMENTS").unwrap());
        assert!(Capabilities::parse("this is not valid\n", "f", &mut Vec::new()).is_err());
    }

    #[test]
    fn missing_kernel_version_defaults() {
        let mut w = Vec::new();
        let c = Capabilities::parse("COMMENTS=Yes\n", "f", &mut w).unwrap();
        assert_eq!(c.number("KERNELVERSION"), 20630);
        assert_eq!(w.len(), 1);
        // old capability files get TCPMSS_TARGET
        assert!(c.have("TCPMSS_TARGET").unwrap());
    }

    #[test]
    fn helper_aliases() {
        let mut w = Vec::new();
        let c = Capabilities::parse("FTP0_HELPER=Yes\nCAPVERSION=50207\nKERNELVERSION=60000\n", "f", &mut w).unwrap();
        assert_eq!(c.helper_aliases["ftp"], "ftp-0");
        assert!(c.have("FTP_HELPER").unwrap());
    }

    #[test]
    fn unknown_value_needs_probe_and_require_reports() {
        let c = Capabilities::new();
        assert!(matches!(c.have("COMMENTS"), Err(Error::Unsupported { .. })));
        let mut w = Vec::new();
        let c = Capabilities::parse(V4, "x", &mut w).unwrap();
        let e = c.require("ADDRTYPE", "DOCKER=Yes", true, None).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
        assert!(e.to_string().contains("Address Type Match"));
        assert!(c.require("COMMENTS", "x", false, None).is_ok());
        assert_eq!(c.used()["COMMENTS"], Use::Required);
    }
}
