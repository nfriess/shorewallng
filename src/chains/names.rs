// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Generated chain names.

use super::{Chains, Table};

impl Chains {
    pub fn rules_chain(&self, a: &str, b: &str) -> String {
        let name = format!("{}{}{}", a, self.zone2zone, b);
        self.renamed[Table::Filter.index()].get(&name).cloned().unwrap_or(name)
    }

    pub fn established_chain(&self, a: &str, b: &str) -> String {
        format!("^{}", self.rules_chain(a, b))
    }

    pub fn related_chain(&self, a: &str, b: &str) -> String {
        format!("+{}", self.rules_chain(a, b))
    }

    pub fn invalid_chain(&self, a: &str, b: &str) -> String {
        format!("_{}", self.rules_chain(a, b))
    }

    pub fn untracked_chain(&self, a: &str, b: &str) -> String {
        format!("={}", self.rules_chain(a, b))
    }

    pub fn rules_log(&self, a: &str, b: &str) -> String {
        match self.log_zone.as_str() {
            "both" => format!("{}{}{}", a, self.zone2zone, b),
            "src" => a.to_string(),
            _ => b.to_string(),
        }
    }

    pub fn established_log(&self, a: &str, b: &str) -> String {
        format!("^{}", self.rules_log(a, b))
    }

    pub fn related_log(&self, a: &str, b: &str) -> String {
        format!("+{}", self.rules_log(a, b))
    }

    pub fn invalid_log(&self, a: &str, b: &str) -> String {
        format!("_{}", self.rules_log(a, b))
    }

    pub fn untracked_log(&self, a: &str, b: &str) -> String {
        format!("={}", self.rules_log(a, b))
    }
}

/// The forward chain of an interface (`base`: the interface name already resolved to logical/physical).
pub fn forward_chain(base: &str) -> String {
    format!("{}_fwd", base)
}

/// The input chain of an interface.
pub fn input_chain(base: &str) -> String {
    format!("{}_in", base)
}

/// The output chain of an interface.
pub fn output_chain(base: &str) -> String {
    format!("{}_out", base)
}

/// The masquerade chain of an interface.
pub fn masq_chain(base: &str) -> String {
    format!("{}_masq", base)
}

/// The forward chain of a zone.
pub fn zone_forward_chain(zone: &str) -> String {
    format!("{}_frwd", zone)
}

/// The DNAT chain of a zone.
pub fn dnat_chain(zone: &str) -> String {
    format!("{}_dnat", zone)
}

/// The conntrack (notrack) chain of a zone.
pub fn notrack_chain(zone: &str) -> String {
    format!("{}_notrack", zone)
}

/// The input option chain of an interface.
pub fn input_option_chain(base: &str) -> String {
    format!("{}_iop", base)
}

/// The output option chain of an interface.
pub fn output_option_chain(base: &str) -> String {
    format!("{}_oop", base)
}

/// The forward option chain of an interface.
pub fn forward_option_chain(base: &str) -> String {
    format!("{}_fop", base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::Family;

    #[test]
    fn chain_names() {
        let mut c = Chains::new(Family::Ipv4, true);
        assert_eq!(c.rules_chain("net", "fw"), "net-fw");
        assert_eq!(c.established_chain("net", "fw"), "^net-fw");
        assert_eq!(c.invalid_chain("net", "all"), "_net-all");
        c.log_zone = "src".into();
        assert_eq!(c.rules_log("net", "fw"), "net");
        c.renamed[Table::Filter.index()].insert("a-b".into(), "ab".into());
        assert_eq!(c.rules_chain("a", "b"), "ab");
        assert_eq!(input_chain("eth0"), "eth0_in");
        assert_eq!(zone_forward_chain("net"), "net_frwd");
    }
}
