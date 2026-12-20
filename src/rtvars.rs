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
//! The match builders record the variables as they build a rule, as Perl
//! does from its match functions.

use crate::config::capabilities::Cap;
use crate::chains::ChainId;
use crate::ruleset::RuleBuilder;
use crate::diag::{ErrorKind, Result};
use crate::family::Family;
use crate::providers::ProvState;
use crate::zones::ZoneModel;
use crate::config::capabilities::Capabilities;
use std::collections::{BTreeMap, BTreeSet};

bitflags::bitflags! {
    /// When the script must set the run-time variables (Perl: Chains.pm
    /// `$global_variables`, `ALL_COMMANDS`, `NOT_RESTORE`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct GlobalVars: u32 {
        /// Needed by every command.
        const ALL_COMMANDS = 1;
        /// Needed by every command but `restore`.
        const NOT_RESTORE = 2;
    }
}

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
    pub global: GlobalVars,
    /// Logical interfaces whose address variable is used (`used_address_variable`).
    pub used_address: BTreeSet<String>,
    /// Interfaces whose gateway variable is used (`used_gateway_variable`).
    pub used_gateway: BTreeSet<String>,
}

impl RuntimeVars {
    /// `$global_variables`, with NOT_RESTORE added when ADDRTYPE is missing.
    // Perl: Chains.pm::have_global_variables
    pub fn have_global_variables(&self, caps: &Capabilities) -> GlobalVars {
        if caps.feature(Cap::Addrtype) {
            self.global
        } else {
            self.global | GlobalVars::NOT_RESTORE
        }
    }

    // Perl: Chains.pm::have_address_variables
    pub fn have_address_variables(&self) -> bool {
        !self.addr.is_empty() || !self.macs.is_empty() || !self.gateways.is_empty()
    }

    /// Whether the address variable of an interface has been used
    /// (Perl: get_interface_option($interface, 'used_address_variable')).
    pub fn used_address_variable(&self, zm: &ZoneModel, interface: &str) -> bool {
        let name = zm.lookup(interface).map(|i| i.name.clone()).unwrap_or_else(|| interface.to_string());
        self.used_address.contains(&name)
    }

    /// Whether the gateway variable of an interface has been used
    /// (Perl: get_interface_option($interface, 'used_gateway_variable')).
    pub fn used_gateway_variable(&self, zm: &ZoneModel, interface: &str) -> bool {
        self.used_gateway.contains(&physical_name(zm, interface))
    }
}

/// Base name used in variable names for a physical interface (Perl: var_base).
pub fn rt_base(zm: &ZoneModel, physical: &str) -> String {
    if let Some(i) = zm.lookup(physical) {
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

/// `SW_<BASE>_<WHAT>`: the name of a run-time variable of an interface.
fn rt_var(zm: &ZoneModel, physical: &str, what: &str) -> String {
    format!("sw_{}_{}", rt_base(zm, physical), what).to_ascii_uppercase()
}

/// The physical name of an interface given by any name.
fn physical_name(zm: &ZoneModel, logical: &str) -> String {
    zm.known_interface(logical).map(|i| i.physical).unwrap_or_else(|| logical.to_string())
}

/// Name of the variable holding the first address of an interface.
// Perl: Chains.pm::interface_address
pub fn interface_address(zm: &ZoneModel, physical: &str) -> String {
    rt_var(zm, physical, "address")
}

/// What `get_interface_address` gives for an interface, without recording
/// anything: `$VAR`.
pub fn interface_address_ref(zm: &ZoneModel, logical: &str) -> String {
    format!("${}", interface_address(zm, &physical_name(zm, logical)))
}

/// The gateway that the providers file gives an interface, if it gives
/// one (not `detect`); `None` when the run-time variable is used. The error
/// is the message for a provider interface whose GATEWAY is `none` or empty.
fn provider_gateway(zm: &ZoneModel, prov: &ProvState, physical: &str) -> std::result::Result<Option<String>, &'static str> {
    match prov.interface_gateway_option(zm, physical).filter(|g| !g.is_empty()) {
        Some(g) if g == "none" => Err("A gateway variable cannot be used for a provider interface with GATEWAY set to 'none' in the providers file"),
        Some(g) if g == "omitted" => Err("A gateway variable cannot be used for a provider interface with an empty GATEWAY column in the providers file"),
        Some(g) if g != "detect" => Ok(Some(g)),
        _ => Ok(None),
    }
}

/// `$VAR`, or `${VAR:-<nil>}` when `protect`.
fn variable_ref(family: Family, variable: &str, protect: bool) -> String {
    if protect {
        format!("${{{}:-{}}}", variable, nilip(family))
    } else {
        format!("${}", variable)
    }
}

/// What `get_interface_gateway` gives for an interface, without recording
/// anything: the gateway set in the providers file, or else the run-time
/// variable.
pub fn interface_gateway(zm: &ZoneModel, prov: &ProvState, family: Family, logical: &str, protect: bool) -> std::result::Result<String, &'static str> {
    let interface = physical_name(zm, logical);
    Ok(match provider_gateway(zm, prov, &interface)? {
        Some(gateway) => gateway,
        None => variable_ref(family, &rt_var(zm, &interface, "gateway"), protect),
    })
}

/// `NILIP`: the nil address of a family.
pub fn nilip(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "0.0.0.0",
        Family::Ipv6 => "::",
    }
}

impl RuleBuilder<'_> {
    /// Base name used in variable names for a physical interface (Perl: var_base).
    pub(crate) fn rt_base(&self, physical: &str) -> String {
        rt_base(&self.cx.zones, physical)
    }

    fn rt_var(&self, physical: &str, what: &str) -> String {
        rt_var(&self.cx.zones, physical, what)
    }

    fn physical_name(&self, logical: &str) -> String {
        physical_name(&self.cx.zones, logical)
    }

    fn interface_is_optional(&self, logical: &str) -> bool {
        self.cx.zones.known_interface(logical).is_some_and(|i| self.iface_optional(&i))
    }

    /// Name of the variable holding the first address of an interface.
    // Perl: Chains.pm::interface_address
    pub fn interface_address(&self, physical: &str) -> String {
        interface_address(&self.cx.zones, physical)
    }

    /// Record that the ruleset needs the first address of an interface; returns `$VAR`.
    // Perl: Chains.pm::get_interface_address
    pub fn get_interface_address(&mut self, logical: &str) -> String {
        self.get_interface_address_p(logical, false)
    }

    /// `get_interface_address` with Perl's `$provider` argument: providers do not
    /// set the interface's `used_address_variable` option.
    pub fn get_interface_address_p(&mut self, logical: &str, provider: bool) -> String {
        let interface = self.physical_name(logical);
        let variable = self.interface_address(&interface);
        self.rt.global |= GlobalVars::ALL_COMMANDS;
        if interface == "lo" {
            let lo = if self.cx.family == Family::Ipv4 { "127.0.0.1" } else { "::1" };
            self.rt.addr.insert(interface.clone(), format!("{}={}", variable, lo));
        } else {
            let f = if self.interface_is_optional(logical) { "find_first_interface_address_if_any" } else { "find_first_interface_address" };
            self.rt.addr.insert(interface.clone(), format!("{}=$({} {})\n", variable, f, interface));
        }
        if !provider {
            let name = self.cx.zones.known_interface(logical).map(|i| i.name).unwrap_or_else(|| logical.to_string());
            self.rt.used_address.insert(name);
        }
        format!("${}", variable)
    }

    /// Record that the ruleset needs the networks routed out of an interface; returns `$VAR`.
    // Perl: Chains.pm::get_interface_nets
    pub fn get_interface_nets(&mut self, logical: &str) -> String {
        let interface = self.physical_name(logical);
        let variable = self.rt_var(&interface, "networks");
        self.rt.global |= GlobalVars::ALL_COMMANDS;
        let code = if self.interface_is_optional(logical) {
            format!("{}=$(get_routed_networks {})\n", variable, interface)
        } else {
            format!("{v}=$(get_routed_networks {i})\n[ -n \"${v}\" ] || startup_error \"Unable to determine the routes through interface \\\"{i}\\\"\"\n", v = variable, i = interface)
        };
        self.rt.nets.insert(interface, code);
        format!("${}", variable)
    }

    /// Record that the ruleset needs the default gateway through an interface;
    /// returns `$VAR` (or `${VAR:-0.0.0.0}` when `protect`), or the gateway
    /// given in the providers file.
    // Perl: Chains.pm::get_interface_gateway
    pub fn get_interface_gateway(&mut self, logical: &str, protect: bool) -> Result<String> {
        self.get_interface_gateway_p(logical, protect, "")
    }

    /// `get_interface_gateway` with Perl's `$provider` argument (the provider number).
    pub fn get_interface_gateway_p(&mut self, logical: &str, protect: bool, provider: &str) -> Result<String> {
        let interface = self.physical_name(logical);
        let variable = self.rt_var(&interface, "gateway");
        self.rt.global |= GlobalVars::ALL_COMMANDS;
        if let Some(gateway) = provider_gateway(&self.cx.zones, &self.prov, &interface).map_err(|m| self.err(ErrorKind::InvalidValue, m))? {
            return Ok(gateway);
        }
        let code = if self.interface_is_optional(logical) {
            format!("[ -n \"${v}\" ] || {v}=$(detect_gateway {i} {p})", v = variable, i = interface, p = provider)
        } else {
            format!("[ -n \"${v}\" ] || {v}=$(detect_gateway {i} {p})\n[ -n \"${v}\" ] || startup_error \"Unable to detect the gateway through interface {i}\"", v = variable, i = interface, p = provider)
        };
        self.rt.gateways.insert(interface.clone(), code);
        if provider.is_empty() {
            self.rt.used_gateway.insert(interface);
        }
        Ok(variable_ref(self.cx.family, &variable, protect))
    }

    /// Record that the ruleset needs the MAC address of a provider's gateway; returns `$VAR`.
    // Perl: Chains.pm::get_interface_mac
    pub fn get_interface_mac(&mut self, ipaddr: &str, logical: &str, table: &str, mac: &str) -> String {
        let interface = self.physical_name(logical);
        let variable = format!("sw_{}_{}_mac", self.rt_base(&interface), self.rt_base(table)).to_ascii_uppercase();
        self.rt.global |= GlobalVars::NOT_RESTORE;
        let code = if !mac.is_empty() {
            format!("{}={}", variable, mac)
        } else if self.interface_is_optional(logical) {
            format!("{}=$(find_mac {} {})\n", variable, ipaddr, interface)
        } else {
            format!("{v}=$(find_mac {a} {i})\n[ -n \"${v}\" ] || startup_error \"Unable to determine the MAC address of {a} through interface \\\"{i}\\\"\"\n", v = variable, a = ipaddr, i = interface)
        };
        self.rt.macs.insert(table.to_string(), code);
        format!("${}", variable)
    }

    /// `&interface` / `&{name}` in an rtrules SOURCE (Perl: record_runtime_address with `$provider`).
    pub fn record_runtime_address_provider(&mut self, interface: &str) -> Result<String> {
        if let Some(name) = address_variable_name(interface) {
            self.record_address_variable('&', name)?;
            return Ok(format!("${}", name));
        }
        self.check_interface_name(interface)?;
        if self.cx.zones.known_interface(interface).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown interface address variable (&{})", interface)));
        }
        if interface.ends_with('+') {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid interface address variable (&{})", interface)));
        }
        Ok(self.get_interface_address_p(interface, true))
    }

    /// Note a `{name}` address variable of type `&` or `%`.
    fn record_address_variable(&mut self, addrtype: char, name: &str) -> Result<()> {
        if self.ms.address_variables.get(name).copied().unwrap_or(addrtype) != addrtype {
            return Err(self.err(ErrorKind::InvalidValue, format!("Mixed required/optional usage of address variable {}", name)));
        }
        if self.ms.port_variables.contains(name) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Variable {} is already used as a port variable", name)));
        }
        self.ms.address_variables.insert(name.to_string(), addrtype);
        Ok(())
    }

    /// `&interface`, `%interface`, `&{name}` or `%{name}` in an address column; returns `$VAR`.
    // Perl: Chains.pm::record_runtime_address
    pub fn record_runtime_address(&mut self, addrtype: char, interface: &str) -> Result<String> {
        self.record_runtime_address_p(addrtype, interface, false)
    }

    // Perl: Chains.pm::record_runtime_address with $protect
    pub fn record_runtime_address_p(&mut self, addrtype: char, interface: &str, protect: bool) -> Result<String> {
        if let Some(name) = address_variable_name(interface) {
            self.record_address_variable(addrtype, name)?;
            return Ok(format!("${}", name));
        }
        self.check_interface_name(interface)?;
        if self.cx.zones.known_interface(interface).is_none() {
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
        if let Some(i) = self.cx.zones.known_interface(iface) {
            if self.iface_optional(&i) {
                if t == '&' {
                    let variable = self.get_interface_address(iface);
                    self.chains.add_commands(chain, &[&format!("if [ {} != {} ]; then", variable, nilip(self.cx.family))]);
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
                self.chains.add_commands(chain, &[&format!("if [ ${} != {} ]; then", name, nilip(self.cx.family))]);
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

    fn ctx(name: &str) -> crate::compiler::tests_support::CaseCtx {
        let mut c = case_ctx(name);
        crate::compiler::tests_support::load(&mut c).unwrap();
        crate::compiler::tests_support::zone_model(&mut c).unwrap();
        c
    }

    #[test]
    fn address_and_network_variables_are_recorded() {
        let mut cx = ctx("v4-two-interfaces");
        let mut c = RuleBuilder::new(&mut cx);
        assert_eq!(c.get_interface_address("NET_IF"), "$SW_ETH0_ADDRESS");
        assert_eq!(c.get_interface_nets("LOC_IF"), "$SW_ETH1_NETWORKS");
        let rt = &c.rt;
        assert_eq!(rt.addr["eth0"], "SW_ETH0_ADDRESS=$(find_first_interface_address eth0)\n");
        assert!(rt.nets["eth1"].starts_with("SW_ETH1_NETWORKS=$(get_routed_networks eth1)\n[ -n \"$SW_ETH1_NETWORKS\" ] || startup_error"));
        assert!(rt.used_address.contains("NET_IF"));
        assert_eq!(rt.global, GlobalVars::ALL_COMMANDS);
        assert_eq!(c.rt.have_global_variables(&c.cx.cfg.caps), GlobalVars::all());
        assert!(c.rt.have_address_variables());
    }

    #[test]
    fn runtime_address_errors() {
        let mut cx = ctx("v4-two-interfaces");
        let mut c = RuleBuilder::new(&mut cx);
        assert!(c.record_runtime_address('&', "nosuch").is_err());
        assert_eq!(c.record_runtime_address('&', "NET_IF").unwrap(), "$SW_ETH0_ADDRESS");
        assert_eq!(nilip(Family::Ipv6), "::");
        assert_eq!(c.record_runtime_address('&', "{FOO}").unwrap(), "$FOO");
        assert!(c.record_runtime_address('%', "{FOO}").is_err());
        assert_eq!(c.record_runtime_address_p('%', "NET_IF", true).unwrap(), "${SW_ETH0_GATEWAY:-0.0.0.0}");
        assert!(c.rt.gateways["eth0"].contains("$(detect_gateway eth0 )"));
        assert!(c.rt.gateways["eth0"].contains("startup_error \"Unable to detect the gateway through interface eth0\""));
        assert_eq!(address_variable_name("{a_1}"), Some("a_1"));
        assert_eq!(address_variable_name("{1a}"), None);
    }
}
