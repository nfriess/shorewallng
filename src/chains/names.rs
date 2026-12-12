// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Generated chain names (Perl: Chains.pm `*_chain` functions).

use super::Chains;

impl Chains {
    // Perl: Chains.pm::rules_chain
    pub fn rules_chain(&self, a: &str, b: &str) -> String {
        let name = format!("{}{}{}", a, self.zone2zone, b);
        self.renamed.get(&name).cloned().unwrap_or(name)
    }

    // Perl: Chains.pm::established_chain
    pub fn established_chain(&self, a: &str, b: &str) -> String {
        format!("^{}", self.rules_chain(a, b))
    }

    // Perl: Chains.pm::related_chain
    pub fn related_chain(&self, a: &str, b: &str) -> String {
        format!("+{}", self.rules_chain(a, b))
    }

    // Perl: Chains.pm::invalid_chain
    pub fn invalid_chain(&self, a: &str, b: &str) -> String {
        format!("_{}", self.rules_chain(a, b))
    }

    // Perl: Chains.pm::untracked_chain
    pub fn untracked_chain(&self, a: &str, b: &str) -> String {
        format!("={}", self.rules_chain(a, b))
    }

    // Perl: Chains.pm::rules_log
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

/// Perl: Chains.pm::forward_chain (interface name already resolved to logical/physical)
pub fn forward_chain(base: &str) -> String {
    format!("{}_fwd", base)
}

/// Perl: Chains.pm::input_chain
pub fn input_chain(base: &str) -> String {
    format!("{}_in", base)
}

/// Perl: Chains.pm::output_chain
pub fn output_chain(base: &str) -> String {
    format!("{}_out", base)
}

/// Perl: Chains.pm::masq_chain
pub fn masq_chain(base: &str) -> String {
    format!("{}_masq", base)
}

/// Perl: Chains.pm::zone_forward_chain
pub fn zone_forward_chain(zone: &str) -> String {
    format!("{}_frwd", zone)
}

/// Perl: Chains.pm::zone_input_chain
pub fn zone_input_chain(zone: &str) -> String {
    format!("{}_input", zone)
}

/// Perl: Chains.pm::zone_output_chain
pub fn zone_output_chain(zone: &str) -> String {
    format!("{}_output", zone)
}

/// Perl: Chains.pm::dnat_chain
pub fn dnat_chain(zone: &str) -> String {
    format!("{}_dnat", zone)
}

/// Perl: Chains.pm::notrack_chain
pub fn notrack_chain(zone: &str) -> String {
    format!("{}_notrack", zone)
}

/// Perl: Chains.pm::input_option_chain
pub fn input_option_chain(base: &str) -> String {
    format!("{}_iop", base)
}

/// Perl: Chains.pm::output_option_chain
pub fn output_option_chain(base: &str) -> String {
    format!("{}_oop", base)
}

/// Perl: Chains.pm::forward_option_chain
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
        c.renamed.insert("a-b".into(), "ab".into());
        assert_eq!(c.rules_chain("a", "b"), "ab");
        assert_eq!(input_chain("eth0"), "eth0_in");
        assert_eq!(zone_forward_chain("net"), "net_frwd");
    }
}
