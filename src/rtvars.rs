// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Run-time interface variables (Perl: Chains.pm `interface_address`,
//! `get_interface_address`, `get_interface_nets`, ..., `record_runtime_address`,
//! `conditional_rule`, `set_global_variables`).
//!
//! The ruleset sometimes needs facts that are only known when the script runs
//! (the first address of an interface, the networks routed out of it). The rule
//! then refers to a shell variable such as `$SW_ETH0_ADDRESS`, and the code that
//! sets the variable is recorded here, keyed by physical interface name, for
//! `detect_configuration()`.
//!
//! The state lives in a `RefCell` so that the `&self` match builders can record
//! variables, as Perl does from its match functions.

use crate::chains::ChainId;
use crate::context::Ctx;
use crate::diag::{ErrorKind, Result};
use crate::family::Family;
use std::collections::{BTreeMap, BTreeSet};

/// `$global_variables` bits.
pub const ALL_COMMANDS: u32 = 1;
pub const NOT_RESTORE: u32 = 2;

/// Recorded run-time variables. Maps are keyed by physical interface name and
/// iterate in sorted order (Perl sorts them under `--test`).
#[derive(Debug, Default, Clone)]
pub struct RuntimeVars {
    pub addr: BTreeMap<String, String>,
    pub nets: BTreeMap<String, String>,
    pub bcasts: BTreeMap<String, String>,
    pub acasts: BTreeMap<String, String>,
    pub gateways: BTreeMap<String, String>,
    pub macs: BTreeMap<String, String>,
    pub global: u32,
    /// Logical interfaces whose address variable is used (`used_address_variable`).
    pub used_address: BTreeSet<String>,
    /// Interfaces whose gateway variable is used (`used_gateway_variable`).
    pub used_gateway: BTreeSet<String>,
}

/// `NILIP`: the nil address of a family.
pub fn nilip(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "0.0.0.0",
        Family::Ipv6 => "::",
    }
}

impl Ctx {
    /// Base name used in variable names for a physical interface (Perl: var_base).
    pub(crate) fn rt_base(&self, physical: &str) -> String {
        if let Some(i) = self.zones.lookup(physical) {
            if i.physical == physical {
                return i.base.clone();
            }
        }
        let mut v = physical.to_string();
        if v.ends_with('+') {
            v.pop();
            v.push_str("_plus");
        }
        v.replace(['.', '-'], "_")
    }

    fn rt_var(&self, physical: &str, what: &str) -> String {
        format!("sw_{}_{}", self.rt_base(physical), what).to_ascii_uppercase()
    }

    fn physical_name(&self, logical: &str) -> String {
        self.zones.known_interface(logical).map(|i| i.physical).unwrap_or_else(|| logical.to_string())
    }

    fn interface_is_optional(&self, logical: &str) -> bool {
        self.zones.known_interface(logical).is_some_and(|i| i.opt("optional") != 0)
    }

    /// Name of the variable holding the first address of an interface.
    // Perl: Chains.pm::interface_address
    pub fn interface_address(&self, physical: &str) -> String {
        self.rt_var(physical, "address")
    }

    /// Record that the ruleset needs the first address of an interface; returns `$VAR`.
    // Perl: Chains.pm::get_interface_address
    pub fn get_interface_address(&self, logical: &str) -> String {
        self.get_interface_address_p(logical, false)
    }

    /// `get_interface_address` with Perl's `$provider` argument: providers do not
    /// set the interface's `used_address_variable` option.
    pub fn get_interface_address_p(&self, logical: &str, provider: bool) -> String {
        let interface = self.physical_name(logical);
        let variable = self.interface_address(&interface);
        let mut rt = self.rt.borrow_mut();
        rt.global |= ALL_COMMANDS;
        if interface == "lo" {
            let lo = if self.family == Family::Ipv4 { "127.0.0.1" } else { "::1" };
            rt.addr.insert(interface.clone(), format!("{}={}", variable, lo));
        } else {
            let f = if self.interface_is_optional(logical) { "find_first_interface_address_if_any" } else { "find_first_interface_address" };
            rt.addr.insert(interface.clone(), format!("{}=$({} {})\n", variable, f, interface));
        }
        if !provider {
            let name = self.zones.known_interface(logical).map(|i| i.name).unwrap_or_else(|| logical.to_string());
            rt.used_address.insert(name);
        }
        format!("${}", variable)
    }

    /// Record that the ruleset needs the networks routed out of an interface; returns `$VAR`.
    // Perl: Chains.pm::get_interface_nets
    pub fn get_interface_nets(&self, logical: &str) -> String {
        let interface = self.physical_name(logical);
        let variable = self.rt_var(&interface, "networks");
        let mut rt = self.rt.borrow_mut();
        rt.global |= ALL_COMMANDS;
        let code = if self.interface_is_optional(logical) {
            format!("{}=$(get_routed_networks {})\n", variable, interface)
        } else {
            format!("{v}=$(get_routed_networks {i})\n[ -n \"${v}\" ] || startup_error \"Unable to determine the routes through interface \\\"{i}\\\"\"\n", v = variable, i = interface)
        };
        rt.nets.insert(interface, code);
        format!("${}", variable)
    }

    /// Record that the ruleset needs the default gateway through an interface;
    /// returns `$VAR` (or `${VAR:-0.0.0.0}` when `protect`), or the gateway
    /// given in the providers file.
    // Perl: Chains.pm::get_interface_gateway
    pub fn get_interface_gateway(&self, logical: &str, protect: bool) -> Result<String> {
        self.get_interface_gateway_p(logical, protect, "")
    }

    /// `get_interface_gateway` with Perl's `$provider` argument (the provider number).
    pub fn get_interface_gateway_p(&self, logical: &str, protect: bool, provider: &str) -> Result<String> {
        let interface = self.physical_name(logical);
        let variable = self.rt_var(&interface, "gateway");
        self.rt.borrow_mut().global |= ALL_COMMANDS;
        if let Some(gateway) = self.interface_gateway_option(&interface).filter(|g| !g.is_empty()) {
            if gateway == "none" {
                return Err(self.err(ErrorKind::InvalidValue, "A gateway variable cannot be used for a provider interface with GATEWAY set to 'none' in the providers file"));
            }
            if gateway == "omitted" {
                return Err(self.err(ErrorKind::InvalidValue, "A gateway variable cannot be used for a provider interface with an empty GATEWAY column in the providers file"));
            }
            if gateway != "detect" {
                return Ok(gateway);
            }
        }
        let mut rt = self.rt.borrow_mut();
        let code = if self.interface_is_optional(logical) {
            format!("[ -n \"${v}\" ] || {v}=$(detect_gateway {i} {p})", v = variable, i = interface, p = provider)
        } else {
            format!("[ -n \"${v}\" ] || {v}=$(detect_gateway {i} {p})\n[ -n \"${v}\" ] || startup_error \"Unable to detect the gateway through interface {i}\"", v = variable, i = interface, p = provider)
        };
        rt.gateways.insert(interface.clone(), code);
        if provider.is_empty() {
            rt.used_gateway.insert(interface);
        }
        Ok(if protect { format!("${{{}:-{}}}", variable, nilip(self.family)) } else { format!("${}", variable) })
    }

    /// Record that the ruleset needs the MAC address of a provider's gateway; returns `$VAR`.
    // Perl: Chains.pm::get_interface_mac
    pub fn get_interface_mac(&self, ipaddr: &str, logical: &str, table: &str, mac: &str) -> String {
        let interface = self.physical_name(logical);
        let variable = format!("sw_{}_{}_mac", self.rt_base(&interface), self.rt_base(table)).to_ascii_uppercase();
        let mut rt = self.rt.borrow_mut();
        rt.global |= NOT_RESTORE;
        let code = if !mac.is_empty() {
            format!("{}={}", variable, mac)
        } else if self.interface_is_optional(logical) {
            format!("{}=$(find_mac {} {})\n", variable, ipaddr, interface)
        } else {
            format!("{v}=$(find_mac {a} {i})\n[ -n \"${v}\" ] || startup_error \"Unable to determine the MAC address of {a} through interface \\\"{i}\\\"\"\n", v = variable, a = ipaddr, i = interface)
        };
        rt.macs.insert(table.to_string(), code);
        format!("${}", variable)
    }

    /// `&interface` / `&{name}` in an rtrules SOURCE (Perl: record_runtime_address with `$provider`).
    pub fn record_runtime_address_provider(&self, interface: &str) -> Result<String> {
        if let Some(name) = address_variable_name(interface) {
            self.record_address_variable('&', name)?;
            return Ok(format!("${}", name));
        }
        if self.zones.known_interface(interface).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown interface address variable (&{})", interface)));
        }
        if interface.ends_with('+') {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid interface address variable (&{})", interface)));
        }
        Ok(self.get_interface_address_p(interface, true))
    }

    /// Note a `{name}` address variable of type `&` or `%`.
    fn record_address_variable(&self, addrtype: char, name: &str) -> Result<()> {
        let mut av = self.ms.address_variables.borrow_mut();
        if av.get(name).copied().unwrap_or(addrtype) != addrtype {
            return Err(self.err(ErrorKind::InvalidValue, format!("Mixed required/optional usage of address variable {}", name)));
        }
        if self.ms.port_variables.borrow().contains(name) {
            return Err(self.err(ErrorKind::InvalidValue, "Variable %variable is already used as a port variable"));
        }
        av.insert(name.to_string(), addrtype);
        Ok(())
    }

    /// `&interface`, `%interface`, `&{name}` or `%{name}` in an address column; returns `$VAR`.
    // Perl: Chains.pm::record_runtime_address
    pub fn record_runtime_address(&self, addrtype: char, interface: &str) -> Result<String> {
        self.record_runtime_address_p(addrtype, interface, false)
    }

    // Perl: Chains.pm::record_runtime_address with $protect
    pub fn record_runtime_address_p(&self, addrtype: char, interface: &str, protect: bool) -> Result<String> {
        if let Some(name) = address_variable_name(interface) {
            self.record_address_variable(addrtype, name)?;
            return Ok(format!("${}", name));
        }
        if self.zones.known_interface(interface).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown interface address variable (&{})", interface)));
        }
        if interface.ends_with('+') {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid interface address variable (&{})", interface)));
        }
        if addrtype == '&' {
            Ok(self.get_interface_address(interface))
        } else {
            self.get_interface_gateway(interface, protect)
        }
    }

    /// If `address` is a run-time address of an optional interface (or a `%{name}`
    /// variable), open a shell conditional in the chain. Returns true when one was opened.
    // Perl: Chains.pm::conditional_rule
    pub fn conditional_rule(&mut self, chain: ChainId, address: &str) -> Result<bool> {
        let a = address.strip_prefix('!').unwrap_or(address);
        let Some(t) = a.chars().next().filter(|c| *c == '&' || *c == '%') else { return Ok(false) };
        let iface = &a[1..];
        if iface.is_empty() {
            return Ok(false);
        }
        if let Some(i) = self.zones.known_interface(iface) {
            if i.opt("optional") != 0 {
                if t == '&' {
                    let variable = self.get_interface_address(iface);
                    self.chains.add_commands(chain, &[&format!("if [ {} != {} ]; then", variable, nilip(self.family))]);
                } else {
                    let variable = self.get_interface_gateway(iface, false)?;
                    self.chains.add_commands(chain, &[&format!("if [ -n \"{}\" ]; then", variable)]);
                }
                self.chains.incr_cmd_level(chain);
                return Ok(true);
            }
        } else if t == '%' {
            if let Some(name) = address_variable_name(iface) {
                self.record_address_variable('%', name)?;
                self.chains.add_commands(chain, &[&format!("if [ ${} != {} ]; then", name, nilip(self.family))]);
                self.chains.incr_cmd_level(chain);
                return Ok(true);
            }
        }
        Ok(false)
    }

    // Perl: Chains.pm::conditional_rule_end
    pub fn conditional_rule_end(&mut self, chain: ChainId) {
        self.chains.decr_cmd_level(chain);
        self.chains.add_commands(chain, &["fi\n"]);
    }

    /// `$global_variables`, with NOT_RESTORE added when ADDRTYPE is missing.
    // Perl: Chains.pm::have_global_variables
    pub fn have_global_variables(&self) -> u32 {
        let g = self.rt.borrow().global;
        if self.caps.have("ADDRTYPE").unwrap_or(false) {
            g
        } else {
            g | NOT_RESTORE
        }
    }

    // Perl: Chains.pm::have_address_variables
    pub fn have_address_variables(&self) -> bool {
        let rt = self.rt.borrow();
        !rt.addr.is_empty() || !rt.macs.is_empty() || !rt.gateways.is_empty()
    }
}

/// `{name}` -> `name` for an address variable reference.
pub(crate) fn address_variable_name(s: &str) -> Option<&str> {
    let n = s.strip_prefix('{')?.strip_suffix('}')?;
    let mut c = n.chars();
    let first = c.next()?;
    ((first.is_ascii_alphabetic() || first == '_') && c.all(|c| c.is_ascii_alphanumeric() || c == '_')).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests_support::case_ctx;

    fn ctx(name: &str) -> Ctx {
        let mut c = case_ctx(name);
        crate::compiler::load_configuration(&mut c).unwrap();
        crate::compiler::determine_zone_model(&mut c).unwrap();
        c
    }

    #[test]
    fn address_and_network_variables_are_recorded() {
        let c = ctx("v4-two-interfaces");
        assert_eq!(c.get_interface_address("NET_IF"), "$SW_ETH0_ADDRESS");
        assert_eq!(c.get_interface_nets("LOC_IF"), "$SW_ETH1_NETWORKS");
        let rt = c.rt.borrow();
        assert_eq!(rt.addr["eth0"], "SW_ETH0_ADDRESS=$(find_first_interface_address eth0)\n");
        assert!(rt.nets["eth1"].starts_with("SW_ETH1_NETWORKS=$(get_routed_networks eth1)\n[ -n \"$SW_ETH1_NETWORKS\" ] || startup_error"));
        assert!(rt.used_address.contains("NET_IF"));
        assert_eq!(rt.global, ALL_COMMANDS);
        drop(rt);
        assert_eq!(c.have_global_variables(), ALL_COMMANDS | NOT_RESTORE);
        assert!(c.have_address_variables());
    }

    #[test]
    fn runtime_address_errors() {
        let c = ctx("v4-two-interfaces");
        assert!(c.record_runtime_address('&', "nosuch").is_err());
        assert_eq!(c.record_runtime_address('&', "NET_IF").unwrap(), "$SW_ETH0_ADDRESS");
        assert_eq!(nilip(Family::Ipv6), "::");
        assert_eq!(c.record_runtime_address('&', "{FOO}").unwrap(), "$FOO");
        assert!(c.record_runtime_address('%', "{FOO}").is_err());
        assert_eq!(c.record_runtime_address_p('%', "NET_IF", true).unwrap(), "${SW_ETH0_GATEWAY:-0.0.0.0}");
        assert!(c.rt.borrow().gateways["eth0"].contains("$(detect_gateway eth0 )"));
        assert!(c.rt.borrow().gateways["eth0"].contains("startup_error \"Unable to detect the gateway through interface eth0\""));
        assert_eq!(address_variable_name("{a_1}"), Some("a_1"));
        assert_eq!(address_variable_name("{1a}"), None);
    }
}
