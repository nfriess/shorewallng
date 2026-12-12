// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! IPv4 / IPv6 facts. Code asks the family instead of comparing integers (plan 7.7).

use std::fmt;

/// Address family being compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Ipv4,
    Ipv6,
}

impl Family {
    /// Family from the numeric `--family` value.
    pub fn from_number(n: u32) -> Option<Family> {
        match n {
            4 => Some(Family::Ipv4),
            6 => Some(Family::Ipv6),
            _ => None,
        }
    }

    /// Family implied by the program name (`shorewallng6` selects IPv6).
    pub fn from_program_name(argv0: &str) -> Family {
        let base = argv0.rsplit('/').next().unwrap_or(argv0);
        if base.ends_with('6') {
            Family::Ipv6
        } else {
            Family::Ipv4
        }
    }

    pub fn number(self) -> u32 {
        match self {
            Family::Ipv4 => 4,
            Family::Ipv6 => 6,
        }
    }

    pub fn is_v4(self) -> bool {
        self == Family::Ipv4
    }

    pub fn is_v6(self) -> bool {
        self == Family::Ipv6
    }

    /// Product name: `shorewallng` or `shorewallng6`.
    pub fn product(self) -> &'static str {
        match self {
            Family::Ipv4 => "shorewallng",
            Family::Ipv6 => "shorewallng6",
        }
    }

    /// Name of the main configuration file.
    pub fn conf_name(self) -> &'static str {
        match self {
            Family::Ipv4 => "shorewallng.conf",
            Family::Ipv6 => "shorewallng6.conf",
        }
    }

    /// Default tool name used when `IPTABLES` / `IP6TABLES` is not set.
    pub fn tool_name(self) -> &'static str {
        match self {
            Family::Ipv4 => "iptables",
            Family::Ipv6 => "ip6tables",
        }
    }

    /// Name of the `iproute2` address-family option.
    pub fn ip_option(self) -> &'static str {
        match self {
            Family::Ipv4 => "-4",
            Family::Ipv6 => "-6",
        }
    }

    /// The "match everything" network (`ALLIP` in the Perl code).
    pub fn allip(self) -> &'static str {
        match self {
            Family::Ipv4 => "0.0.0.0/0",
            Family::Ipv6 => "::/0",
        }
    }

    /// Name of the ICMP protocol for this family.
    pub fn icmp_proto(self) -> &'static str {
        match self {
            Family::Ipv4 => "icmp",
            Family::Ipv6 => "ipv6-icmp",
        }
    }

    /// Protocol number of ICMP for this family.
    pub fn icmp_proto_number(self) -> u8 {
        match self {
            Family::Ipv4 => 1,
            Family::Ipv6 => 58,
        }
    }

    /// Bit length of an address.
    pub fn addr_bits(self) -> u32 {
        match self {
            Family::Ipv4 => 32,
            Family::Ipv6 => 128,
        }
    }

    /// Name of the proxy ARP / NDP file.
    pub fn proxy_file(self) -> &'static str {
        match self {
            Family::Ipv4 => "proxyarp",
            Family::Ipv6 => "proxyndp",
        }
    }

    /// Whether the family has an `arprules` file (IPv4 only).
    pub fn has_arprules(self) -> bool {
        self.is_v4()
    }

    /// Default state directory name under the lib dir.
    pub fn state_dir_name(self) -> &'static str {
        self.product()
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IPv{}", self.number())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_number() {
        assert_eq!(Family::from_number(4), Some(Family::Ipv4));
        assert_eq!(Family::from_number(6), Some(Family::Ipv6));
        assert_eq!(Family::from_number(5), None);
    }

    #[test]
    fn program_name_selects_family() {
        assert_eq!(Family::from_program_name("shorewallng"), Family::Ipv4);
        assert_eq!(Family::from_program_name("/usr/sbin/shorewallng6"), Family::Ipv6);
        assert_eq!(Family::from_program_name("./target/debug/shorewallng"), Family::Ipv4);
    }

    #[test]
    fn per_family_constants() {
        assert_eq!(Family::Ipv4.allip(), "0.0.0.0/0");
        assert_eq!(Family::Ipv6.allip(), "::/0");
        assert_eq!(Family::Ipv6.conf_name(), "shorewallng6.conf");
        assert_eq!(Family::Ipv6.tool_name(), "ip6tables");
        assert_eq!(Family::Ipv4.icmp_proto_number(), 1);
        assert_eq!(Family::Ipv6.proxy_file(), "proxyndp");
    }
}
