// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Zones, interfaces and hosts (Perl: Zones.pm).
//!
//! Supported: firewall and `ip` zones, interfaces (including wildcards and the
//! `physical=` option), host groups with exclusions. Bridge ports, `bport`,
//! `ipsec`, `vserver`, `loopback` and `local` zones, ipsets and dynamic zones
//! are reported as `Unsupported` rather than being mishandled.

use crate::config::columns::{split_line, SplitOpts};
use crate::config::conf::parse_numeric;
use crate::config::reader::{opt, Item};
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::ipaddrs::{IpCtx, IPV4_MULTICAST, IPV6_MULTICAST};
use indexmap::IndexMap;
use std::path::Path;

pub const FIREWALL: u32 = 1;
pub const IP: u32 = 2;
pub const BPORT: u32 = 4;
pub const IPSEC: u32 = 8;
pub const VSERVER: u32 = 16;
pub const LOOPBACK: u32 = 32;
pub const LOCAL: u32 = 64;

pub const NO_UPDOWN: u32 = 1;
pub const NO_SFILTER: u32 = 2;

/// Option sets of a zone (`in_out`, `in`, `out`). Values are `1` or the numeric value.
#[derive(Debug, Clone, Default)]
pub struct ZoneOptions {
    pub in_out: IndexMap<String, String>,
    pub in_: IndexMap<String, String>,
    pub out: IndexMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct HostGroup {
    pub options: IndexMap<String, u32>,
    pub hosts: Vec<String>,
    /// Policy match type: "ipsec" or "none".
    pub ipsec: String,
    pub exclusions: Vec<String>,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct Zone {
    pub name: String,
    pub ztype: u32,
    pub parents: Vec<String>,
    pub children: Vec<String>,
    pub bridge: String,
    pub options: ZoneOptions,
    pub complex: bool,
    pub mark: Option<u64>,
    /// Interface names (logical).
    pub interfaces: IndexMap<String, ()>,
    /// type ("ip"/"ipsec") -> interface -> host groups
    pub hosts: IndexMap<String, IndexMap<String, Vec<HostGroup>>>,
    pub destonly: bool,
    /// Set on non-ipsec parents of ipsec zones (Perl `super`).
    pub super_: bool,
}

impl ZoneOptions {
    /// The `-m policy` options of a column (Perl `{ipsec}`), "" when none.
    pub fn ipsec(&self, which: &str) -> &str {
        let m = match which {
            "in" => &self.in_,
            "out" => &self.out,
            _ => &self.in_out,
        };
        m.get("ipsec").map(String::as_str).unwrap_or("")
    }
}

#[derive(Debug, Clone, Default)]
pub struct Interface {
    pub name: String,
    pub bridge: String,
    pub filter: Vec<String>,
    pub nets: u32,
    pub number: u32,
    pub root: String,
    pub broadcasts: Option<Vec<String>>,
    pub options: IndexMap<String, u32>,
    /// The zone that owns all addresses on this interface (if any).
    pub zone: String,
    pub physical: String,
    pub base: String,
    pub zones: IndexMap<String, ()>,
    pub origin: String,
    pub wildcard: bool,
    pub physwild: bool,
    pub ports: u32,
    pub ipsec: bool,
    /// Host groups with the 'nodbl' option (Perl `nodbl`).
    pub nodbl: Vec<HostGroup>,
}

impl Interface {
    /// Value of an option (0 if unset).
    pub fn opt(&self, name: &str) -> u32 {
        self.options.get(name).copied().unwrap_or(0)
    }
}

/// All zone, interface and host state.
#[derive(Debug, Default)]
pub struct Zones {
    /// Zone names in the order established by `determine_zones` (sub-zones first).
    pub order: Vec<String>,
    pub zones: IndexMap<String, Zone>,
    pub firewall: String,
    pub interfaces: IndexMap<String, Interface>,
    /// Physical name -> logical name, when they differ.
    pub aliases: IndexMap<String, String>,
    /// Logical names in the order of the interfaces file (lo appended).
    pub order_if: Vec<String>,
    roots: IndexMap<String, String>,
    minroot: Option<usize>,
    pub loopback_interface: String,
    basemap: IndexMap<String, String>,
    mapbase: IndexMap<String, String>,
    baseseq: u32,
    zonemark: u64,
    zonemarkincr: u64,
    zonemarklimit: u64,
    pub have_ipsec: bool,
    ip_seen: bool,
    pub bport_zones: Vec<String>,
    pub loopback_zones: Vec<String>,
    pub local_zones: Vec<String>,
    /// Ipsets created for dynamic zones (Perl: Config.pm `add_ipset`).
    pub ipsets: std::collections::BTreeSet<String>,
    basemap1: IndexMap<String, String>,
    mapbase1: IndexMap<String, String>,
}


const RESERVED: &[&str] = &["all", "any", "none", "SOURCE", "DEST"];

pub(crate) fn zone_type_name(t: u32, family: Family) -> &'static str {
    match t {
        FIREWALL => "firewall",
        IP => if family == Family::Ipv4 { "ipv4" } else { "ipv6" },
        BPORT => if family == Family::Ipv4 { "bport4" } else { "bport6" },
        IPSEC => "ipsec4",
        VSERVER => "vserver",
        LOOPBACK => "loopback",
        LOCAL => "local",
        _ => "?",
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IfType {
    Simple,
    Binary,
    Enum,
    Numeric,
    IpList,
    Str,
    Obsolete,
}

#[derive(Clone, Copy)]
struct IfOpt {
    t: IfType,
    host: bool,
    zoneonly: bool,
    wildok: bool,
    vserver: bool,
}

const fn o(t: IfType, host: bool, zoneonly: bool, wildok: bool, vserver: bool) -> IfOpt {
    IfOpt { t, host, zoneonly, wildok, vserver }
}

fn interface_option(family: Family, name: &str) -> Option<IfOpt> {
    use IfType::*;
    let s = |t| o(t, false, false, false, false);
    let h = |t| o(t, true, false, false, false);
    let w = |t| o(t, false, false, true, false);
    Some(match (family, name) {
        (Family::Ipv4, "arp_filter") => s(Binary),
        (Family::Ipv4, "arp_ignore") => s(Enum),
        (Family::Ipv4, "detectnets") => s(Obsolete),
        (Family::Ipv4, "logmartians") => s(Binary),
        (Family::Ipv4, "norfc1918") => s(Obsolete),
        (Family::Ipv4, "proxyarp") => s(Binary),
        (Family::Ipv4, "routefilter") => s(Numeric),
        (Family::Ipv4, "upnp") | (Family::Ipv4, "upnpclient") => s(Simple),
        (Family::Ipv6, "accept_ra") => s(Numeric),
        (Family::Ipv6, "omitanycast") => w(Simple),
        (Family::Ipv6, "proxyndp") => s(Binary),
        (Family::Ipv6, "forward") => s(Binary),
        (Family::Ipv6, "upnp") | (Family::Ipv6, "upnpclient") => s(Simple),
        (_, "blacklist") => h(Simple),
        (_, "bridge") => s(Simple),
        (_, "dbl") => w(Enum),
        (_, "destonly") => h(Simple),
        (_, "dhcp") => s(Simple),
        (_, "ignore") => w(Numeric),
        (_, "maclist") => h(Simple),
        (_, "loopback") => s(Binary),
        (_, "nets") => o(IpList, false, true, false, true),
        (_, "nodbl") => s(Simple),
        (_, "nosmurfs") => h(Simple),
        (_, "optional") => s(Simple),
        (_, "required") => s(Simple),
        (Family::Ipv4, "routeback") => o(Binary, true, true, false, true),
        (Family::Ipv6, "routeback") => o(Binary, true, true, true, true),
        (_, "rpfilter") => s(Simple),
        (_, "sfilter") => s(IpList),
        (_, "sourceroute") => s(Binary),
        (_, "tcpflags") => h(Binary),
        (_, "mss") => w(Numeric),
        (_, "physical") => o(Str, true, false, true, false),
        (_, "unmanaged") => s(Simple),
        (_, "wait") => s(Numeric),
        _ => return None,
    })
}

fn is_proc_option(o: &str) -> bool {
    matches!(o, "accept_ra" | "arp_filter" | "arp_ignore" | "forward" | "logmartians" | "proxyarp" | "proxyndp" | "routefilter" | "sourceroute")
}

fn prohibit_unmanaged(o: &str) -> bool {
    matches!(
        o,
        "blacklist" | "bridge" | "destonly" | "detectnets" | "dhcp" | "maclist" | "nets" | "norfc1918" | "nosmurfs" | "optional" | "routeback" | "rpfilter" | "sfilter" | "tcpflags" | "upnp" | "upnpclient"
    )
}

fn default_if_option(o: &str) -> Option<u32> {
    match o {
        "routefilter" => Some(1),
        "wait" => Some(60),
        "accept_ra" => Some(1),
        "ignore" => Some(3),
        "routeback" => Some(1),
        _ => None,
    }
}

fn max_if_option(o: &str) -> u64 {
    match o {
        "routefilter" => 2,
        "mss" => 100000,
        "wait" => 300,
        "ignore" => 3,
        "accept_ra" => 2,
        _ => u64::MAX,
    }
}

/// Split a Shorewall list on commas, rejecting empty elements.
// Perl: Config.pm::split_list
pub fn split_list(list: &str, kind: &str) -> Result<Vec<String>> {
    if list.starts_with(',') || list.ends_with(',') || list.contains(",,") {
        return Err(Error::config(ErrorKind::Syntax, format!("Invalid {} list ({})", kind, list), None));
    }
    Ok(list.split(',').map(str::to_string).collect())
}

impl Zones {
    // ---- accessors -------------------------------------------------------

    // Perl: Zones.pm::find_zone
    pub fn find_zone(&self, z: &str) -> Option<&Zone> {
        self.zones.get(z)
    }

    // Perl: Zones.pm::all_zones
    pub fn all_zones(&self) -> Vec<String> {
        self.order.clone()
    }

    // Perl: Zones.pm::off_firewall_zones
    pub fn off_firewall_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].ztype & (FIREWALL | VSERVER) == 0).cloned().collect()
    }

    // Perl: Zones.pm::on_firewall_zones
    pub fn on_firewall_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].ztype & (FIREWALL | VSERVER) != 0).cloned().collect()
    }

    // Perl: Zones.pm::non_firewall_zones
    pub fn non_firewall_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].ztype & FIREWALL == 0).cloned().collect()
    }

    // Perl: Zones.pm::firewall_zone
    pub fn firewall_zone(&self) -> &str {
        &self.firewall
    }

    // Perl: Zones.pm::zone_type
    pub fn zone_type(&self, z: &str) -> u32 {
        self.zones.get(z).map(|z| z.ztype).unwrap_or(0)
    }

    // Perl: Zones.pm::vserver_zones
    pub fn vserver_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].ztype & VSERVER != 0).cloned().collect()
    }

    // Perl: Zones.pm::all_parent_zones
    pub fn all_parent_zones(&self) -> Vec<String> {
        self.off_firewall_zones().into_iter().filter(|z| self.zones[z].parents.is_empty()).collect()
    }

    // Perl: Zones.pm::complex_zones
    pub fn complex_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].complex).cloned().collect()
    }

    /// An interface defined in the interfaces file (by logical or physical name).
    pub fn lookup(&self, name: &str) -> Option<&Interface> {
        self.interfaces.get(name).or_else(|| self.aliases.get(name).and_then(|n| self.interfaces.get(n)))
    }

    // Perl: Zones.pm::known_interface
    pub fn known_interface(&self, interface: &str) -> Option<Interface> {
        if let Some(i) = self.lookup(interface) {
            return Some(i.clone());
        }
        let minroot = self.minroot?;
        let mut iface = interface;
        while iface.len() >= minroot {
            if let Some(i) = self.roots.get(iface) {
                let r = self.interfaces.get(i)?;
                let physical = map_physical(interface, r);
                let mut c = r.clone();
                c.physical = physical;
                return Some(c);
            }
            iface = &iface[..iface.len() - 1];
        }
        None
    }

    // Perl: Zones.pm::find_interface
    pub fn find_interface(&self, interface: &str) -> Result<Interface> {
        self.known_interface(interface).ok_or_else(|| Error::config(ErrorKind::Undefined, format!("Unknown interface ({})", interface), None))
    }

    // Perl: Zones.pm::get_physical
    pub fn get_physical(&self, interface: &str) -> Result<String> {
        Ok(self.find_interface(interface)?.physical)
    }

    // Perl: Zones.pm::get_interface_option
    pub fn get_interface_option(&self, interface: &str, option: &str) -> Result<Option<u32>> {
        Ok(self.find_interface(interface)?.options.get(option).copied())
    }

    // Perl: Zones.pm::get_interface_origin
    pub fn get_interface_origin(&self, interface: &str) -> Result<String> {
        Ok(self.find_interface(interface)?.origin)
    }

    // Perl: Zones.pm::find_interfaces_by_option
    pub fn find_interfaces_by_option(&self, option: &str, nonzero: bool) -> Vec<String> {
        let mut v = Vec::new();
        for n in &self.order_if {
            let i = &self.interfaces[n];
            if i.root.is_empty() {
                continue;
            }
            if is_proc_option(option) && i.physwild {
                continue;
            }
            match i.options.get(option) {
                Some(val) if !nonzero || *val != 0 => v.push(n.clone()),
                _ => {}
            }
        }
        v
    }

    // Perl: Zones.pm::all_interfaces
    pub fn all_interfaces(&self) -> Vec<String> {
        self.order_if.clone()
    }

    // Perl: Zones.pm::all_real_interfaces
    pub fn all_real_interfaces(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| !self.interfaces[*n].root.is_empty() && self.interfaces[*n].opt("ignore") == 0 || false).cloned().collect()
    }

    // Perl: Zones.pm::managed_interfaces
    pub fn managed_interfaces(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| self.interfaces[*n].opt("unmanaged") == 0).cloned().collect()
    }

    // Perl: Zones.pm::unmanaged_interfaces
    pub fn unmanaged_interfaces(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| self.interfaces[*n].opt("unmanaged") != 0 && self.interfaces[*n].opt("loopback") == 0).cloned().collect()
    }

    // Perl: Zones.pm::interface_zones
    pub fn interface_zones(&self, interface: &str) -> Vec<String> {
        self.lookup(interface).map(|i| i.zones.keys().cloned().collect()).unwrap_or_default()
    }

    // Perl: Zones.pm::interface_zone
    pub fn interface_zone(&self, interface: &str) -> String {
        self.lookup(interface).map(|i| i.zone.clone()).unwrap_or_default()
    }

    // Perl: Zones.pm::zone_interfaces
    pub fn zone_interfaces(&self, zone: &str) -> Vec<String> {
        self.zones.get(zone).map(|z| z.interfaces.keys().cloned().collect()).unwrap_or_default()
    }

    // Perl: Zones.pm::var_base
    pub fn var_base(&mut self, var: &str) -> String {
        if let Some(n) = self.basemap.get(var) {
            return n.clone();
        }
        let key = var.to_string();
        let mut v = var.to_string();
        if v.ends_with('+') {
            v.pop();
            v.push_str("_plus");
        }
        v = v.replace('.', "_");
        let name;
        if v.is_empty() || v.as_bytes()[0].is_ascii_digit() || v.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_')) {
            v.retain(|c| c.is_ascii_alphanumeric() || c == '_');
            if v.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
                v = format!("if_{}", v);
            }
            loop {
                self.baseseq += 1;
                let n = format!("{}_{}", v, self.baseseq);
                if !self.mapbase.contains_key(&n) {
                    name = n;
                    break;
                }
            }
        } else {
            let mut n = v.clone();
            while self.mapbase.contains_key(&n) {
                self.baseseq += 1;
                n = format!("{}_{}", key, self.baseseq);
            }
            name = n;
        }
        self.mapbase.insert(name.clone(), key.clone());
        self.basemap.insert(key, name.clone());
        name
    }
}

impl Zones {
    // Perl: Zones.pm::var_base1
    pub fn var_base1(&mut self, var: &str) -> String {
        if let Some(n) = self.basemap1.get(var) {
            return n.clone();
        }
        let key = var.to_string();
        let mut v = var.strip_suffix('+').unwrap_or(var).replace('.', "_");
        let name;
        if v.is_empty() || v.as_bytes()[0].is_ascii_digit() || v.chars().any(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
            v.retain(|c| c.is_ascii_alphanumeric() || c == '_');
            if v.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
                v = format!("if_{}", v);
            }
            loop {
                self.baseseq += 1;
                let n = format!("{}_{}", v, self.baseseq);
                if !self.mapbase1.contains_key(&n) {
                    name = n;
                    break;
                }
            }
        } else {
            let mut n = v.clone();
            while self.mapbase1.contains_key(&n) {
                self.baseseq += 1;
                n = format!("{}_{}", key, self.baseseq);
            }
            name = n;
        }
        self.mapbase1.insert(name.clone(), key.clone());
        self.basemap1.insert(key, name.clone());
        name
    }

    // Perl: Config.pm::add_ipset
    pub fn add_ipset(&mut self, name: &str) {
        self.ipsets.insert(name.to_string());
    }

    // Perl: Zones.pm::have_bridges
    pub fn have_bridges(&self) -> bool {
        !self.bport_zones.is_empty()
    }

    // Perl: Zones.pm::port_to_bridge
    pub fn port_to_bridge(&self, name: &str) -> String {
        match self.lookup(name) {
            Some(i) if i.opt("port") != 0 => i.bridge.clone(),
            _ => String::new(),
        }
    }

    // Perl: Zones.pm::source_port_to_bridge
    pub fn source_port_to_bridge(&self, name: &str) -> String {
        self.lookup(name).map(|i| i.bridge.clone()).unwrap_or_default()
    }

    // Perl: Zones.pm::all_bridges
    pub fn all_bridges(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| self.interfaces[*n].opt("bridge") != 0).cloned().collect()
    }

    // Perl: Zones.pm::find_zone_hosts_by_option
    pub fn find_zone_hosts_by_option(&self, zone: &str, option: &str, test: bool) -> Vec<(String, String, String, Vec<String>, u32, String)> {
        let mut v = Vec::new();
        let Some(z) = self.zones.get(zone) else { return v };
        if z.ztype & FIREWALL != 0 {
            return v;
        }
        let mut types: Vec<&String> = z.hosts.keys().collect();
        if test {
            types.sort();
        }
        for t in types {
            let ifs = &z.hosts[t];
            let mut names: Vec<&String> = ifs.keys().collect();
            if test {
                names.sort();
            }
            for i in names {
                for h in &ifs[i] {
                    let val = h.options.get(option).copied().unwrap_or(0);
                    if val != 0 {
                        for net in &h.hosts {
                            v.push((i.clone(), h.ipsec.clone(), net.clone(), h.exclusions.clone(), val, h.origin.clone()));
                        }
                    }
                }
            }
        }
        v
    }

    // Perl: Zones.pm::find_zones_by_option
    pub fn find_zones_by_option(&self, option: &str, in_out: &str) -> Vec<String> {
        self.order
            .iter()
            .filter(|z| {
                let o = &self.zones[*z].options;
                let m = match in_out {
                    "in" => &o.in_,
                    "out" => &o.out,
                    _ => &o.in_out,
                };
                m.get(option).is_some_and(|v| !v.is_empty() && v != "0")
            })
            .cloned()
            .collect()
    }
}

/// Perl: Zones.pm::map_physical
fn map_physical(name: &str, i: &Interface) -> String {
    if name == i.name {
        return i.physical.clone();
    }
    let phys = i.physical.strip_suffix('+').unwrap_or(&i.physical);
    format!("{}{}", phys, name.get(i.root.len()..).unwrap_or(""))
}

fn is_a_bridge(ctx: &Ctx, physical: &str) -> bool {
    ctx.sys.exists(Path::new(&format!("/sys/class/net/{}/bridge", physical))) && !physical.contains('+')
}

fn origin(ctx: &Ctx) -> String {
    ctx.location.as_ref().map(|l| l.to_string()).unwrap_or_default()
}

fn ipctx(ctx: &Ctx) -> IpCtx<'_> {
    IpCtx::new(ctx.family, ctx.conf.flag("DEFER_DNS_RESOLUTION"), &*ctx.sys)
}

// ---------------------------------------------------------------------------
// Zones file
// ---------------------------------------------------------------------------

/// Valid zone options and the format of their values (Perl `%validzoneoptions`).
fn zone_option_format(family: Family, name: &str) -> Option<&'static str> {
    const NUMERIC: &str = "0x[0-9a-fA-F]+|[0-9]+";
    Some(match name {
        "mss" | "reqid" | "spi" => NUMERIC,
        "nomark" | "blacklist" | "dynamic_shared" | "strict" | "next" => "",
        "proto" => "ah|esp|ipcomp",
        "mode" => "tunnel|transport",
        // Perl: Zones.pm::NETWORK (the '.' and the IPv6 '\/d+' are reproduced as written)
        "tunnel-src" | "tunnel-dst" => {
            if family == Family::Ipv4 {
                "[0-9]+.[0-9]+.[0-9]+.[0-9]+(/[0-9]+)?"
            } else {
                "(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?:/d+)?"
            }
        }
        _ => return None,
    })
}

// Perl: Zones.pm::parse_zone_option_list
fn parse_zone_option_list(ctx: &Ctx, list: &str, ztype: u32, complex: &mut bool, column: &str, in_out: bool) -> Result<IndexMap<String, String>> {
    let mut h = IndexMap::new();
    let mut options = String::new();
    if list != "-" {
        if ztype == LOOPBACK {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("The 'loopback' zone may not have {} OPTIONS", column)));
        }
        let neg = crate::domatch::re(r"([\w-]+)!=(.+)");
        let pos = crate::domatch::re(r"([\w-]+)=(.+)");
        for e0 in split_list(list, "option").map_err(|e| e.locate(ctx.location.as_ref()))? {
            let (e, val, invert) = if let Some(c) = neg.captures(&e0) {
                (c[1].to_string(), Some(c[2].to_string()), "! ")
            } else if let Some(c) = pos.captures(&e0) {
                (c[1].to_string(), Some(c[2].to_string()), "")
            } else {
                (e0.clone(), None, "")
            };
            let Some(fmt) = zone_option_format(ctx.family, &e) else {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid Option ({})", e)));
            };
            if fmt.is_empty() {
                if val.is_some() {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("Option \"{}\" does not take a value", e)));
                }
            } else {
                let v = val.as_deref().ok_or_else(|| ctx.err(ErrorKind::Missing, format!("Missing value for option \"{}\"", e)))?;
                if !crate::domatch::re(&format!("^({})$", fmt)).is_match(v) {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for option \"{}\"", v, e)));
                }
                if e == "mss" {
                    ctx.caps.require("TCPMSS_TARGET", &format!("mss={}", v), true, ctx.location.clone())?;
                }
            }
            // Perl: %zonekey
            let key: Option<(bool, bool, bool)> = match e.as_str() {
                // (NOFW, COMPLEX, IN_OUT_ONLY)
                "mss" => Some((false, true, false)),
                "blacklist" => Some((true, false, false)),
                "nomark" => Some((true, false, true)),
                "dynamic_shared" => Some((false, false, true)),
                _ => None,
            };
            match key {
                Some((nofw, cplx, in_out_only)) => {
                    if nofw && ztype & (FIREWALL | VSERVER) != 0 {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Option '{}' not permitted with this zone type ", e)));
                    }
                    if in_out_only && !in_out {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Option '{}' is only permitted in the OPTIONS columns", e)));
                    }
                    if cplx {
                        *complex = true;
                    }
                    let v = match &val {
                        Some(v) if !v.is_empty() && v != "0" => v.clone(),
                        _ => "1".to_string(),
                    };
                    h.insert(e, v);
                }
                None => {
                    if ztype & IPSEC == 0 {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option may only be specified for ipsec zones", e)));
                    }
                    options.push_str(invert);
                    options.push_str(&format!("--{} ", e));
                    if let Some(v) = &val {
                        options.push_str(&format!("{} ", v));
                    }
                    *complex = true;
                }
            }
        }
    }
    h.insert("ipsec".into(), if options.is_empty() { String::new() } else { format!("{} ", options) });
    Ok(h)
}

// Perl: Zones.pm::set_super
fn set_super(zones: &mut Zones, zone: &str) {
    let parents = match zones.zones.get_mut(zone) {
        Some(z) if !z.super_ => {
            z.super_ = true;
            z.parents.clone()
        }
        _ => return,
    };
    for p in parents {
        set_super(zones, &p);
    }
}

// Perl: Zones.pm::process_zone
fn process_zone(ctx: &mut Ctx, cols: Vec<String>) -> Result<String> {
    let (mut zone, ztype, options, in_options, out_options) = (cols[0].clone(), cols[1].clone(), cols[2].clone(), cols[3].clone(), cols[4].clone());
    let mut parents: Vec<String> = Vec::new();
    if zone == "-" {
        return Err(ctx.err(ErrorKind::Missing, "ZONE must be specified"));
    }
    if let Some(c) = crate::domatch::re(r"(\w+):([\w,]+)").captures(&zone.clone()) {
        zone = c[1].to_string();
        parents = split_list(&c[2], "zone").map_err(|e| e.locate(ctx.location.as_ref()))?;
    }
    let name_ok = zone.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && zone.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !name_ok {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone name ({})", zone)));
    }
    if zone.len() > ctx.conf.globals.max_zone_name_length as usize {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Zone name ({}) too long", zone)));
    }
    if RESERVED.contains(&zone.as_str()) || zone.starts_with("all2") || zone.ends_with("2all") {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone name ({})", zone)));
    }
    if ctx.zones.zones.contains_key(&zone) {
        return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate zone name ({})", zone)));
    }

    let family = ctx.family;
    let fam_digit = if family == Family::Ipv4 { "4" } else { "6" };
    let lt = ztype.to_ascii_lowercase();
    // the optional family digit after ip/ipsec/bport
    let digit_ok = |rest: &str| rest.is_empty() || rest == fam_digit;
    let digit_valid = |rest: &str| rest.is_empty() || rest == "4" || rest == "6";
    let t: u32 = if lt == "ip" || ((lt == "ipv4" || lt == "ipv6") && true) {
        if lt != "ip" && !digit_ok(&lt[3..]) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
        }
        ctx.zones.ip_seen = true;
        IP
    } else if lt.starts_with("ipsec") && digit_valid(&lt[5..]) {
        if !digit_ok(&lt[5..]) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
        }
        ctx.caps.require("POLICY_MATCH", "IPSEC zones", false, ctx.location.clone())?;
        IPSEC
    } else if lt.starts_with("bport") && digit_valid(&lt[5..]) {
        if !digit_ok(&lt[5..]) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
        }
        if parents.is_empty() && ctx.conf.num("ZONE_BITS") == 0 {
            ctx.warn("Bridge Port zones should have a parent zone");
        }
        ctx.zones.bport_zones.push(zone.clone());
        BPORT
    } else if ztype == "firewall" {
        if !parents.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Firewall zone may not be nested"));
        }
        if !ctx.zones.firewall.is_empty() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Only one firewall zone may be defined ({})", zone)));
        }
        ctx.zones.firewall = zone.clone();
        ctx.vars.set("FW", zone.clone());
        FIREWALL
    } else if ztype == "vserver" {
        if !parents.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be nested"));
        }
        VSERVER
    } else if ztype == "-" {
        ctx.zones.ip_seen = true;
        IP
    } else if ztype == "local" {
        ctx.zones.local_zones.push(zone.clone());
        ctx.zones.ip_seen = true;
        LOCAL
    } else if ztype == "loopback" {
        ctx.zones.loopback_zones.push(zone.clone());
        LOOPBACK
    } else {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
    };

    for p in &parents {
        if p.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Invalid Parent List"));
        }
        let Some(pz) = ctx.zones.zones.get(p) else {
            return Err(ctx.err(ErrorKind::Undefined, format!("Unknown parent zone ({})", p)));
        };
        let ptype = pz.ztype;
        if ptype & VSERVER != 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "Subzones of a Vserver zone not allowed"));
        }
        if ptype & FIREWALL != 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "Subzones of firewall zone not allowed"));
        }
        if (t | ptype) & LOOPBACK != 0 && t != ptype && !ctx.opts.test {
            return Err(ctx.err(ErrorKind::InvalidValue, "Loopback zones may only be subzones of other loopback zones"));
        }
        if (t | ptype) & LOCAL != 0 && t != ptype {
            return Err(ctx.err(ErrorKind::InvalidValue, "Local zones may only be subzones of other local zones"));
        }
        if t & IPSEC != 0 && ptype & IPSEC == 0 {
            set_super(&mut ctx.zones, p);
        }
        if let Some(pz) = ctx.zones.zones.get_mut(p) {
            pz.children.push(zone.clone());
        }
    }

    let mut complex = false;
    let in_out = parse_zone_option_list(ctx, &options, t, &mut complex, "", true)?;
    let in_ = parse_zone_option_list(ctx, &in_options, t, &mut complex, "IN_OPTIONS", false)?;
    let out = parse_zone_option_list(ctx, &out_options, t, &mut complex, "OUT_OPTIONS", false)?;

    let mut z = Zone {
        name: zone.clone(),
        ztype: t,
        parents,
        children: Vec::new(),
        bridge: String::new(),
        options: ZoneOptions { in_out, in_, out },
        complex: t & IPSEC != 0 || complex,
        mark: None,
        interfaces: IndexMap::new(),
        hosts: IndexMap::new(),
        destonly: false,
        super_: false,
    };

    if ctx.conf.num("ZONE_BITS") != 0 {
        let mark;
        if t == FIREWALL {
            mark = Some(0);
        } else if !z.options.in_out.contains_key("nomark") {
            if ctx.zones.zonemark >= ctx.zones.zonemarklimit {
                return Err(ctx.err(ErrorKind::InvalidValue, "Zone mark overflow - please increase the setting of ZONE_BITS"));
            }
            mark = Some(ctx.zones.zonemark);
            ctx.zones.zonemark += ctx.zones.zonemarkincr;
            z.complex = true;
        } else {
            mark = None;
        }
        match mark {
            Some(m) => {
                z.mark = Some(m);
                ctx.diag.progress(&format!("   Zone {}:\tmark value 0x{:x}", zone, m));
            }
            None => ctx.diag.progress(&format!("   Zone {}:\tmark value not assigned", zone)),
        }
    }

    if z.options.in_out.contains_key("blacklist") {
        ctx.warn("The 'blacklist' option is no longer supported");
        for which in ["in", "out"] {
            let m = if which == "in" { &mut z.options.in_ } else { &mut z.options.out };
            if m.contains_key("blacklist") {
                let msg = format!("Redundant 'blacklist' in {}_OPTIONS", which.to_uppercase());
                ctx.warn(&msg);
            } else {
                m.insert("blacklist".into(), "1".into());
            }
        }
    } else if z.options.in_.contains_key("blacklist") || z.options.out.contains_key("blacklist") {
        ctx.warn("The 'blacklist' option is no longer supported");
    }

    ctx.zones.zones.insert(zone.clone(), z);
    Ok(zone)
}

/// Read the zones file and order the zones.
// Perl: Zones.pm::determine_zones
pub fn determine_zones(ctx: &mut Ctx) -> Result<()> {
    let zone_offset = ctx.conf.globals.zone_offset;
    ctx.zones.zonemark = 1u64.checked_shl(zone_offset).ok_or_else(|| ctx.err(ErrorKind::InvalidValue, "ZONE_OFFSET too large"))?;
    ctx.zones.zonemarkincr = ctx.zones.zonemark;
    ctx.zones.zonemarklimit = ctx
        .zones
        .zonemark
        .checked_shl(ctx.conf.num("ZONE_BITS") as u32)
        .ok_or_else(|| ctx.err(ErrorKind::InvalidValue, "ZONE_BITS too large"))?;

    let mut z: Vec<String> = Vec::new();
    if ctx.open_file("zones", 1, false, false, 1)? {
        ctx.reader.first_entry("Determining Zones...");
        while let Some(item) = ctx.read(opt::NORMAL_READ)? {
            let Item::Line(l) = item else { continue };
            let sp = split_line(&l.text, "zones file", &["zone", "type", "options", "in_options", "out_options"], &SplitOpts::default()).map_err(|e| e.locate(ctx.location.as_ref()))?;
            for w in &sp.warnings {
                ctx.warn(w);
            }
            z.push(process_zone(ctx, sp.columns)?);
        }
    } else {
        return Err(ctx.err(ErrorKind::File, "The 'zones' file does not exist or has zero size"));
    }
    ctx.location = None;

    if ctx.zones.firewall.is_empty() {
        return Err(ctx.err(ErrorKind::Missing, "No firewall zone defined"));
    }
    if !ctx.zones.ip_seen {
        return Err(ctx.err(ErrorKind::Missing, "No IP zones defined"));
    }
    // Perl checks "Loopback zones and vserver zones are mutually exclusive" here, but
    // vserver_zones() reads @zones before it is filled, so the check never fires.

    // Topological sort placing sub-zones before all of their parents
    let mut ordered: Vec<String> = Vec::new();
    'pushed: loop {
        for zone in &z {
            if ordered.contains(zone) {
                continue;
            }
            if ctx.zones.zones[zone].children.iter().any(|c| !ordered.contains(c)) {
                continue;
            }
            ordered.push(zone.clone());
            continue 'pushed;
        }
        break;
    }
    if ordered.len() != z.len() {
        return Err(Error::config(ErrorKind::InvalidValue, "internal error: zone ordering failed", None));
    }
    ctx.zones.order = ordered;
    Ok(())
}

// ---------------------------------------------------------------------------
// Interfaces file
// ---------------------------------------------------------------------------

// Perl: Zones.pm::add_group_to_zone
fn add_group_to_zone(ctx: &mut Ctx, zone: &str, gtype: u32, interface: &str, networks: &[String], mut options: IndexMap<String, u32>, inherit: bool) -> Result<HostGroup> {
    let origin_s = origin(ctx);
    let family = ctx.family;
    let zonetype = ctx.zones.zones[zone].ztype;
    let (iface_destonly, inherit_opts): (bool, Vec<(String, u32)>) = {
        let i = &ctx.zones.interfaces[interface];
        (i.opt("destonly") != 0, ["maclist", "nosmurfs", "tcpflags"].iter().filter_map(|k| i.options.get(*k).filter(|v| **v != 0).map(|v| ((*k).to_string(), *v))).collect())
    };
    {
        let z = ctx.zones.zones.get_mut(zone).expect("zone");
        z.interfaces.insert(interface.to_string(), ());
        z.destonly = z.destonly || iface_destonly;
    }
    if iface_destonly && options.get("destonly").copied().unwrap_or(0) == 0 {
        options.insert("destonly".into(), 1);
    }
    if inherit && gtype == zonetype && gtype != IPSEC {
        for (k, v) in inherit_opts {
            options.entry(k).or_insert(v);
        }
    }
    ctx.zones.interfaces.get_mut(interface).expect("iface").zones.insert(zone.to_string(), ());

    let mut newnetworks: Vec<String> = Vec::new();
    let mut exclusions: Vec<String> = Vec::new();
    let mut switched = false;
    let mut allip = false;
    let allip_s = family.allip();

    for host in networks {
        ctx.zones.interfaces.get_mut(interface).expect("iface").nets += 1;
        if host.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Invalid Host List"));
        }
        let mut host = host.clone();
        if let Some(h) = host.strip_prefix('!') {
            if switched {
                return Err(ctx.err(ErrorKind::InvalidValue, "Only one exclusion allowed in a host list"));
            }
            switched = true;
            host = h.to_string();
        }
        if host.starts_with('+') {
            if !crate::domatch::re(r"^\+(6_)?[a-zA-Z][-\w]*$").is_match(&host) {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid ipset name ({})", host)));
            }
            ctx.caps.require("IPSET_MATCH", "Ipset names in host lists", false, ctx.location.clone())?;
        } else {
            host = ipctx(ctx).validate_host(&host, false).map_err(|e| e.locate(ctx.location.as_ref()))?;
        }

        if !switched && gtype == zonetype {
            if ctx.zones.interfaces[interface].zone == zone {
                return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Host Group ({}:{}) in zone {}", interface, host, zone)));
            }
            if host == allip_s {
                if !newnetworks.is_empty() {
                    return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Host Group ({}:{}) in zone {}", interface, host, zone)));
                }
                ctx.zones.interfaces.get_mut(interface).expect("iface").zone = zone.to_string();
                allip = true;
            }
        }
        if switched {
            exclusions.push(host);
        } else {
            newnetworks.push(host);
        }
    }

    let routeback = options.get("routeback").copied().unwrap_or(0) != 0;
    if routeback {
        ctx.zones.zones.get_mut(zone).expect("zone").options.in_out.insert("routeback".into(), "1".into());
    }
    let gt = if gtype & IPSEC != 0 { "ipsec" } else { "ip" };
    let hostref = HostGroup { options, hosts: newnetworks.clone(), ipsec: if gtype & IPSEC != 0 { "ipsec" } else { "none" }.to_string(), exclusions: exclusions.clone(), origin: origin_s };
    {
        let z = ctx.zones.zones.get_mut(zone).expect("zone");
        let arr = z.hosts.entry(gt.into()).or_default().entry(interface.to_string()).or_default();
        if allip && !arr.is_empty() {
            return Err(Error::config(ErrorKind::Duplicate, format!("Duplicate Host Group ({}:{}) in zone {}", interface, allip_s, zone), ctx.location.clone()));
        }
        if !arr.is_empty() || newnetworks.len() > 1 || !exclusions.is_empty() || routeback {
            z.complex = true;
        }
        arr.push(hostref.clone());
    }

    if gtype != IPSEC {
        let hopt = hostref.options.get("routeback").copied().unwrap_or(0);
        let i = ctx.zones.interfaces.get_mut(interface).expect("iface");
        if i.opt("routeback") == 0 && hopt != 0 {
            i.options.insert("routeback".into(), hopt);
        }
        if allip && i.opt("allip") == 0 {
            i.options.insert("allip".into(), 1);
        }
    }
    Ok(hostref)
}

// Perl: Zones.pm::process_interface
fn process_interface(ctx: &mut Ctx, cols: Vec<String>, format: u32, nextinum: u32, export: bool) -> Result<String> {
    let family = ctx.family;
    let (zone, original, bcasts, options) = if format == 1 {
        (cols[0].clone(), cols[1].clone(), cols[2].clone(), cols[3].clone())
    } else {
        (cols[0].clone(), cols[1].clone(), "-".to_string(), cols[2].clone())
    };
    let zone = if zone == "-" { String::new() } else { zone };
    let mut zone_type = 0;
    if !zone.is_empty() {
        let Some(zr) = ctx.zones.zones.get(&zone) else {
            return Err(ctx.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)));
        };
        zone_type = zr.ztype;
        if zone_type == FIREWALL {
            return Err(ctx.err(ErrorKind::InvalidValue, "Firewall zone not allowed in ZONE column of interface record"));
        }
    }
    if original == "-" {
        return Err(ctx.err(ErrorKind::Missing, "INTERFACE must be specified"));
    }
    let parts: Vec<&str> = original.splitn(3, ':').collect();
    let mut interface = parts[0].to_string();
    let port = parts.get(1).map(|s| s.to_string()).unwrap_or_default();
    if interface.chars().any(|c| "()[]*?%".contains(c)) {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid interface name ({})", interface)));
    }
    if interface.is_empty() || interface == "0" || parts.len() > 2 {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid INTERFACE ({})", original)));
    }
    let bridge;
    if !port.is_empty() {
        if port.bytes().all(|c| c.is_ascii_digit()) {
            return Err(ctx.err(ErrorKind::InvalidValue, "\"Virtual\" interfaces are not supported -- see https://shorewall.org/Shorewall_and_Aliased_Interfaces.html"));
        }
        ctx.caps.require("PHYSDEV_MATCH", "Bridge Ports", false, ctx.location.clone())?;
        if !ctx.caps.have("KLUDGEFREE")? {
            return Err(ctx.err(ErrorKind::Capability, "Your iptables is not recent enough to support bridge ports"));
        }
        if !crate::domatch::re(r"^[\w.@%-]+\+?$").is_match(&port) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid Interface Name ({}:{})", interface, port)));
        }
        if ctx.zones.lookup(&port).is_some() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Interface ({})", port)));
        }
        if !ctx.zones.lookup(&interface).is_some_and(|i| i.opt("bridge") != 0) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("{} is not a defined bridge", interface)));
        }
        let bname = ctx.zones.lookup(&interface).map(|i| i.name.clone()).unwrap_or_default();
        ctx.zones.interfaces.get_mut(&bname).expect("bridge").ports += 1;
        if !zone.is_empty() && zone_type & BPORT == 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "Bridge Ports may only be associated with 'bport' zones"));
        }
        if !zone.is_empty() {
            let zb = ctx.zones.zones[&zone].bridge.clone();
            if !zb.is_empty() {
                if zb != interface {
                    return Err(ctx.err(ErrorKind::InvalidValue, "Bridge Port zones may only be associated with a single bridge"));
                }
            } else {
                ctx.zones.zones.get_mut(&zone).expect("zone").bridge = interface.clone();
            }
            if zone_type & VSERVER != 0 {
                return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be associated with bridge ports"));
            }
        }
        bridge = interface.clone();
        interface = port.clone();
    } else {
        if ctx.zones.lookup(&interface).is_some() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Interface ({})", interface)));
        }
        if !zone.is_empty() && zone_type & BPORT != 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "Zones of type 'bport' may only be associated with bridge ports"));
        }
        if !zone.is_empty() && zone_type & VSERVER != 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be associated with interfaces"));
        }
        bridge = interface.clone();
    }

    let mut wildcard = false;
    let mut physwild = false;
    let root;
    if let Some(r) = interface.strip_suffix('+') {
        wildcard = true;
        physwild = true;
        root = r.to_string();
        ctx.zones.roots.insert(root.clone(), interface.clone());
        let len = root.len();
        ctx.zones.minroot = Some(ctx.zones.minroot.map_or(len, |m| m.min(len)));
    } else {
        root = interface.clone();
    }
    if interface.contains('*') {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid interface name ({})", interface)));
    }

    let mut physical = interface.clone();
    let mut broadcasts: Option<Vec<String>> = None;
    if bcasts != "-" && bcasts != "detect" {
        let list = split_list(&bcasts, "address").map_err(|e| e.locate(ctx.location.as_ref()))?;
        for a in &list {
            if !crate::domatch::re(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$").is_match(a) {
                return Err(ctx.err(ErrorKind::InvalidValue, "Invalid BROADCAST address"));
            }
        }
        if ctx.caps.have("ADDRTYPE")? {
            ctx.warn("Shorewall no longer uses broadcast addresses in rule generation when Address Type Match is available");
        } else {
            broadcasts = Some(list);
        }
    }

    let mut ioptions: IndexMap<String, u32> = IndexMap::new();
    if !port.is_empty() {
        ioptions.insert("port".into(), 1);
    }
    ioptions.insert("dbl".into(), ctx.conf.globals.dbl);
    let mut hostoptions: IndexMap<String, u32> = IndexMap::new();
    let mut filter: Vec<String> = Vec::new();
    let mut nets: Option<Vec<String>> = None;
    let mut nets_dynamic = false;
    let mut options = options;

    if options == "ignore" {
        if !zone.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Ignored interfaces may not be associated with a zone"));
        }
        ioptions.insert("ignore".into(), NO_UPDOWN | NO_SFILTER);
        options = "-".into();
    }

    if options != "-" {
        hostoptions.insert("dynamic".into(), 0);
        for optstr in crate::config::columns::split_list1(&options, "option", false).map_err(|e| e.locate(ctx.location.as_ref()))? {
            // Perl: split /=/ (a second '=' and anything after it are dropped)
            let mut it = optstr.split('=');
            let option = it.next().unwrap_or("").to_string();
            let value = it.next().map(str::to_string);
            let Some(spec) = interface_option(family, &option) else {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid Interface option ({})", option)));
            };
            let hostopt = spec.host;
            if !(spec.t == IfType::Binary && value.as_deref() == Some("0")) {
                if !zone.is_empty() {
                    if zone_type & VSERVER != 0 && !spec.vserver {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option may not be specified for a Vserver zone\"", option)));
                    }
                } else if spec.zoneonly {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option may not be specified on a multi-zone interface", option)));
                }
            }
            if !port.is_empty() && !hostopt {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option is not allowed on a bridge port", option)));
            }
            match spec.t {
                IfType::Simple => {
                    if value.is_some() {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Option {} does not take a value", option)));
                    }
                    if option == "blacklist" {
                        ctx.warn("The 'blacklist' interface option is no longer supported");
                        if !zone.is_empty() {
                            ctx.zones.zones.get_mut(&zone).expect("zone").options.in_.insert("blacklist".into(), "1".into());
                        } else {
                            ctx.warn("The 'blacklist' option is ignored on multi-zone interfaces");
                        }
                    } else if option == "nodbl" {
                        ioptions.insert("dbl".into(), 0);
                    } else {
                        ioptions.insert(option.clone(), 1);
                        if hostopt {
                            hostoptions.insert(option.clone(), 1);
                        }
                    }
                }
                IfType::Binary => {
                    let v = value.unwrap_or_else(|| "1".into());
                    if v != "0" && v != "1" {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Option value for '{}' must be 0 or 1", option)));
                    }
                    let n: u32 = v.parse().unwrap_or(0);
                    ioptions.insert(option.clone(), n);
                    if hostopt {
                        hostoptions.insert(option.clone(), n);
                    }
                }
                IfType::Enum => {
                    if option == "arp_ignore" {
                        if physwild {
                            return Err(ctx.err(ErrorKind::InvalidValue, "The 'arp_ignore' option may not be used with a wild-card interface name"));
                        }
                        let v = match value {
                            Some(v) => {
                                if v.len() == 1 && "123,8".contains(&v) {
                                    v.parse().unwrap_or(1)
                                } else {
                                    return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for arp_ignore", v)));
                                }
                            }
                            None => 1,
                        };
                        ioptions.insert("arp_ignore".into(), v);
                    } else {
                        let v = value.ok_or_else(|| ctx.err(ErrorKind::Missing, "The 'dbl' option requires a value"))?;
                        if v == "none" {
                            ioptions.insert("dbl".into(), 0);
                        } else {
                            let s = match v.as_str() {
                                "src" => 1,
                                "dst" => 2,
                                "src-dst" => 3,
                                _ => return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid setting ({}) for 'dbl'", v))),
                            };
                            *ioptions.entry("dbl".into()).or_insert(0) |= s;
                        }
                    }
                }
                IfType::Numeric => {
                    let v = match value {
                        Some(v) => v,
                        None => default_if_option(&option).map(|n| n.to_string()).ok_or_else(|| ctx.err(ErrorKind::Missing, format!("The '{}' option requires a value", option)))?,
                    };
                    let n = parse_numeric(&v).filter(|n| *n <= max_if_option(&option)).ok_or_else(|| ctx.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for option {}", v, option)))?;
                    if option == "mss" {
                        ctx.caps.require("TCPMSS_TARGET", &format!("mss={}", v), true, ctx.location.clone())?;
                    }
                    if option == "routefilter" && n != 0 && !ctx.conf.flag("LOG_MARTIANS") {
                        ioptions.insert("logmartians".into(), 1);
                    }
                    ioptions.insert(option.clone(), n as u32);
                    if hostopt {
                        hostoptions.insert(option.clone(), n as u32);
                    }
                }
                IfType::IpList => {
                    let v = value.ok_or_else(|| ctx.err(ErrorKind::Missing, format!("The '{}' option requires a value", option)))?;
                    let v = if v.starts_with('!') { format!("{},{}", family.allip(), v) } else { v };
                    if option == "nets" {
                        if zone.is_empty() {
                            return Err(ctx.err(ErrorKind::InvalidValue, "\"nets=\" may not be specified for a multi-zone interface"));
                        }
                        if nets.is_some() || nets_dynamic {
                            return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate {} option", option)));
                        }
                        if v == "dynamic" {
                            ctx.caps.require("IPSET_V5", "Dynamic nets", false, ctx.location.clone())?;
                            hostoptions.insert("dynamic".into(), 1);
                            nets_dynamic = true;
                        } else {
                            hostoptions.insert("multicast".into(), 1);
                            nets = Some(split_list(&v, "address").map_err(|e| e.locate(ctx.location.as_ref()))?);
                        }
                        hostoptions.insert("broadcast".into(), 1);
                    } else {
                        filter = split_list(&v, "address").map_err(|e| e.locate(ctx.location.as_ref()))?;
                        for a in &filter {
                            ipctx(ctx).validate_net(a, false).map_err(|e| e.locate(ctx.location.as_ref()))?;
                        }
                    }
                }
                IfType::Str => {
                    let v = value.filter(|s| !s.is_empty()).ok_or_else(|| ctx.err(ErrorKind::Missing, format!("The '{}' option requires a value", option)))?;
                    if interface.chars().any(|c| "()[]*?%".contains(c)) {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid interface name ({})", interface)));
                    }
                    if v.rsplit_once(':').is_some_and(|(_, d)| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())) {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Virtual interfaces ({}) are not supported", v)));
                    }
                    if ctx.zones.lookup(&v).is_some() && port.is_empty() {
                        return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate physical interface name ({})", v)));
                    }
                    physwild = v.ends_with('+');
                    if wildcard && !physwild {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("The type of 'physical' name ({}) doesn't match the type of interface name ({})", v, interface)));
                    }
                    physical = v;
                }
                IfType::Obsolete => {
                    ctx.warn(&format!("Support for the {} interface option has been removed from Shorewall", option));
                }
            }
        }

        let snap = ioptions.clone();
        let has = |k: &str| snap.get(k).copied().unwrap_or(0) != 0;
        if (has("required") && has("optional")) || (has("required") && has("ignore")) || (has("optional") && has("ignore")) {
            return Err(ctx.err(ErrorKind::InvalidValue, "The 'required', 'optional' and 'ignore' options are mutually exclusive"));
        }
        if has("rpfilter") {
            ctx.caps.require("RPFILTER_MATCH", "The 'rpfilter' option", true, ctx.location.clone())?;
            if has("routefilter") || !filter.is_empty() {
                return Err(ctx.err(ErrorKind::InvalidValue, "The 'routefilter', 'sfilter' and 'rpfilter' options are mutually exclusive"));
            }
        } else if has("routefilter") && !filter.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "The 'routefilter', 'sfilter' and 'rpfilter' options are mutually exclusive"));
        }
        match ioptions.get("ignore") {
            Some(0) => return Err(ctx.err(ErrorKind::InvalidValue, "Invalid value ignore=0")),
            Some(_) => {}
            None => {
                ioptions.insert("ignore".into(), 0);
            }
        }
        // Perl iterates `keys %options` (hash order); the warnings are sorted here
        let mut keys: Vec<String> = ioptions.keys().cloned().collect();
        keys.sort();
        for k in keys {
            if !root.is_empty() {
                if physwild && is_proc_option(&k) {
                    ctx.warn(&format!("The '{}' option is ignored when used with a wildcard physical name", k));
                }
            } else if !interface_option(family, &k).is_some_and(|s| s.wildok) {
                ctx.warn(&format!("The '{}' option is ignored when used with interface name '+'", k));
            }
        }
        if nets_dynamic {
            let mut ipset = if family == Family::Ipv4 { zone.clone() } else { format!("6_{}", zone) };
            if !ctx.zones.zones[&zone].options.in_out.contains_key("dynamic_shared") {
                let b = ctx.zones.var_base1(&physical);
                ipset = format!("{}_{}", ipset, b);
            }
            nets = Some(vec![format!("+{}", ipset)]);
            ctx.zones.add_ipset(&ipset);
        }
        if has("bridge") {
            ctx.caps.require("PHYSDEV_MATCH", "The \"bridge\" option", true, ctx.location.clone())?;
            if physwild {
                return Err(ctx.err(ErrorKind::InvalidValue, "Bridges may not have wildcard names"));
            }
            if !ioptions.contains_key("routeback") {
                ioptions.insert("routeback".into(), 1);
                hostoptions.insert("routeback".into(), 1);
            }
        }
        if !export && !ioptions.contains_key("routeback") && !has("unmanaged") {
            let b = is_a_bridge(ctx, &physical) as u32;
            ioptions.insert("routeback".into(), b);
            hostoptions.insert("routeback".into(), b);
        }
    } else {
        if !export {
            let b = is_a_bridge(ctx, &physical) as u32;
            hostoptions.insert("routeback".into(), b);
            ioptions.insert("routeback".into(), b);
        }
        ioptions.entry("ignore".into()).or_insert(0);
    }

    if ioptions.get("loopback").copied().unwrap_or(0) == 0 {
        ioptions.insert("loopback".into(), (physical == "lo") as u32);
    }
    if ioptions["loopback"] != 0 {
        if !ctx.zones.loopback_interface.is_empty() {
            return Err(ctx.err(ErrorKind::Duplicate, "Only one 'loopback' interface is allowed"));
        }
        ctx.zones.loopback_interface = physical.clone();
    }

    let unmanaged = ioptions.get("unmanaged").copied().unwrap_or(0) != 0;
    if unmanaged {
        if ioptions["loopback"] != 0 && !ctx.zones.vserver_zones().is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("The loopback interface ({}) may not be unmanaged when there are vserver zones", ctx.zones.loopback_interface)));
        }
        let mut keys: Vec<&String> = ioptions.keys().collect();
        keys.sort();
        for k in keys {
            if prohibit_unmanaged(k) {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("The {} option may not be specified with 'unmanaged'", k)));
            }
        }
    } else if !ioptions.contains_key("tcpflags") {
        ioptions.insert("tcpflags".into(), 1);
        hostoptions.insert("tcpflags".into(), 1);
    }

    let base = ctx.zones.var_base(&physical);
    let orig = origin(ctx);
    let iface = Interface {
        name: interface.clone(),
        bridge: bridge.clone(),
        filter,
        nets: 0,
        number: nextinum,
        root,
        broadcasts,
        options: ioptions.clone(),
        zone: String::new(),
        physical: physical.clone(),
        base,
        zones: IndexMap::new(),
        origin: orig,
        wildcard,
        physwild,
        ports: 0,
        ipsec: false,
        nodbl: Vec::new(),
    };
    ctx.zones.interfaces.insert(interface.clone(), iface);
    if physical != interface {
        ctx.zones.aliases.insert(physical.clone(), interface.clone());
    }

    if !zone.is_empty() {
        if unmanaged {
            return Err(ctx.err(ErrorKind::InvalidValue, "Unmanaged interfaces may not be associated with a zone"));
        }
        if ioptions["loopback"] != 0 {
            if !ctx.opts.test && zone_type != LOOPBACK {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Only a loopback zone may be assigned to '{}'", physical)));
            }
            if bridge != interface {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid definition of '{}'", physical)));
            }
            for o in [
                "arp_filter", "arp_ignore", "bridge", "detectnets", "dhcp", "maclist", "logmartians", "norfc1918", "nosmurts", "proxyarp", "routeback", "routefilter", "rpfilter", "sfilter", "sourceroute", "upnp", "upnpclient", "mss",
            ] {
                if ioptions.contains_key(o) {
                    // Perl interpolates the undefined $config{LOOPBACK}
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("The '' interface may not specify the '{}' option", o)));
                }
            }
        } else if zone_type == LOOPBACK {
            return Err(ctx.err(ErrorKind::InvalidValue, "A loopback zone may only be assigned to the loopback interface"));
        }
        let netsv = nets.clone().unwrap_or_else(|| vec![family.allip().to_string()]);
        let multicast = hostoptions.get("multicast").copied().unwrap_or(0) != 0;
        add_group_to_zone(ctx, &zone, zone_type, &interface, &netsv, hostoptions, true)?;
        if multicast && ctx.zones.interfaces[&interface].zone != zone {
            let mc = if family == Family::Ipv4 { IPV4_MULTICAST } else { IPV6_MULTICAST };
            let mut o = IndexMap::new();
            o.insert("destonly".to_string(), 1);
            add_group_to_zone(ctx, &zone, zone_type, &interface, &[mc.to_string()], o, false)?;
        }
    }
    ctx.diag.progress(&format!("  Interface \"{}\" Validated", ctx.location.as_ref().map(|_| "").unwrap_or("")));
    Ok(interface)
}

/// Read the interfaces file.
// Perl: Zones.pm::validate_interfaces_file
pub fn validate_interfaces_file(ctx: &mut Ctx, export: bool) -> Result<()> {
    let mut nextinum = 1;
    let mut ifaces: Vec<String> = Vec::new();
    if ctx.open_file("interfaces", 2, false, false, 1)? {
        ctx.reader.first_entry("Validating interfaces file...");
        while let Some(item) = ctx.read(opt::NORMAL_READ)? {
            let Item::Line(l) = item else { continue };
            let fmt = ctx.reader.file_format;
            let colnames: &[&str] = if fmt == 1 { &["zone", "interface", "broadcast", "options"] } else { &["zone", "interface", "options"] };
            let sp = split_line(&l.text, "interfaces file", colnames, &SplitOpts::default()).map_err(|e| e.locate(ctx.location.as_ref()))?;
            for w in &sp.warnings {
                ctx.warn(w);
            }
            ifaces.push(process_interface(ctx, sp.columns, fmt, nextinum, export)?);
            nextinum += 1;
        }
    } else {
        return Err(ctx.err(ErrorKind::File, "The 'interfaces' file does not exist or has zero size"));
    }
    ctx.location = None;
    // bridge ports immediately precede their bridge
    for interface in &ifaces {
        if ctx.zones.interfaces[interface].opt("bridge") != 0 {
            let ports: Vec<String> = ifaces.iter().filter(|p| ctx.zones.interfaces[*p].opt("port") != 0 && &ctx.zones.interfaces[*p].bridge == interface).cloned().collect();
            if ports.is_empty() {
                ctx.zones.interfaces.get_mut(interface).expect("iface").options.insert("routeback".into(), 1);
            } else {
                ctx.zones.order_if.extend(ports);
            }
        }
        if ctx.zones.interfaces[interface].opt("port") == 0 {
            ctx.zones.order_if.push(interface.clone());
        }
    }
    if ctx.zones.order_if.is_empty() {
        return Err(ctx.err(ErrorKind::Missing, "No network interfaces defined"));
    }
    if ctx.zones.loopback_interface.is_empty() {
        let mut options = IndexMap::new();
        options.insert("loopback".to_string(), 1);
        options.insert("ignore".to_string(), 1);
        ctx.zones.interfaces.insert(
            "lo".into(),
            Interface { name: "lo".into(), bridge: "lo".into(), number: nextinum, root: "lo".into(), options, physical: "lo".into(), ..Default::default() },
        );
        nextinum += 1;
        ctx.zones.order_if.push("lo".into());
        ctx.zones.loopback_interface = "lo".into();
    }
    if !ctx.zones.vserver_zones().is_empty() {
        let n = "%vserver%".to_string();
        let lo = ctx.zones.loopback_interface.clone();
        ctx.zones.interfaces.insert(n.clone(), Interface { name: n.clone(), bridge: n.clone(), number: nextinum, root: n.clone(), physical: lo, ..Default::default() });
        ctx.zones.order_if.push(n);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hosts file
// ---------------------------------------------------------------------------

// Perl: Zones.pm::process_host
fn process_host(ctx: &mut Ctx, cols: Vec<String>) -> Result<bool> {
    let (zone, hosts_col, options) = (cols[0].clone(), cols[1].clone(), cols[2].clone());
    let mut ipsec = false;
    if zone == "-" {
        return Err(ctx.err(ErrorKind::Missing, "ZONE must be specified"));
    }
    if hosts_col == "-" {
        return Err(ctx.err(ErrorKind::Missing, "HOSTS must be specified"));
    }
    let Some(zr) = ctx.zones.zones.get(&zone) else {
        return Err(ctx.err(ErrorKind::Undefined, format!("Unknown ZONE ({})", zone)));
    };
    let mut ztype = zr.ztype;
    if ztype == FIREWALL {
        return Err(ctx.err(ErrorKind::InvalidValue, "Firewall zone not allowed in ZONE column of hosts record"));
    }
    let family = ctx.family;
    let pats: &[&str] = if family == Family::Ipv4 {
        &[r"^([\w.@%-]+\+?):(.*)$"]
    } else {
        &[r"^([\w.@%-]+\+?):<(.*)>$", r"^([\w.@%-]+\+?):\[(.*)\]$", r"^([\w.@%-]+\+?):(!?\[.+\](?:/\d+)?)$", r"^([\w.@%-]+\+?):(!?\+.*)$", r"^([\w.@%-]+\+?):(dynamic)$"]
    };
    let Some((interface, mut hosts)) = pats.iter().find_map(|p| crate::domatch::re(p).captures(&hosts_col).map(|c| (c[1].to_string(), c[2].to_string()))) else {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid HOST(S) column contents: {}", hosts_col)));
    };
    let name = match ctx.zones.lookup(&interface) {
        Some(i) if !i.root.is_empty() => i.name.clone(),
        _ => return Err(ctx.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface))),
    };
    let mut interface = name.clone();
    // Perl tests $interfaceref->{unmanaged}, which is never set (the option is in {options})
    let lo = ctx.zones.loopback_interface.clone();
    if ctx.zones.interfaces[&name].physical == lo {
        if !ctx.opts.test && ztype != LOOPBACK {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Only a loopback zone may be associated with the loopback interface ({})", lo)));
        }
    } else if ztype == LOOPBACK && !ctx.opts.test {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Loopback zones may only be associated with the loopback interface ({})", lo)));
    }
    if hosts.starts_with('+') || hosts.starts_with("!+") {
        ctx.zones.zones.get_mut(&zone).expect("zone").complex = true;
        if hosts.contains('[') || hosts.contains(']') {
            return Err(ctx.err(ErrorKind::InvalidValue, "ipset name qualification is disallowed in this file"));
        }
        if !crate::domatch::re(r"^!?\+[a-zA-Z][-\w]*$").is_match(&hosts) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid ipset name ({})", hosts)));
        }
    }
    if ztype & BPORT != 0 {
        let zb = ctx.zones.zones[&zone].bridge.clone();
        let ib = ctx.zones.interfaces[&name].bridge.clone();
        if zb.is_empty() {
            if ctx.zones.interfaces[&name].opt("port") == 0 {
                return Err(ctx.err(ErrorKind::InvalidValue, "Bridge Port Zones may only be associated with bridge ports"));
            }
            ctx.zones.zones.get_mut(&zone).expect("zone").bridge = ib;
        } else if zb != ib {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Interface {} is not a port on bridge {}", interface, zb)));
        }
    }
    let mut hostopts: IndexMap<String, u32> = IndexMap::new();
    hostopts.insert("dynamic".into(), 0);
    if options != "-" {
        let valid: &[&str] = if family == Family::Ipv4 {
            &["blacklist", "maclist", "nosmurfs", "routeback", "tcpflags", "broadcast", "destonly", "sourceonly", "mss", "nodbl"]
        } else {
            &["blacklist", "maclist", "routeback", "tcpflags", "mss", "nodbl"]
        };
        for option in split_list(&options, "option").map_err(|e| e.locate(ctx.location.as_ref()))? {
            if option == "ipsec" {
                ctx.caps.require("POLICY_MATCH", "The 'ipsec' option", true, ctx.location.clone())?;
                ztype = IPSEC;
                ctx.zones.zones.get_mut(&zone).expect("zone").complex = true;
                ctx.zones.interfaces.get_mut(&name).expect("iface").ipsec = true;
                ipsec = true;
            } else if option == "norfc1918" {
                ctx.warn("The 'norfc1918' host option is no longer supported");
            } else if option == "blacklist" {
                ctx.warn("The 'blacklist' option is no longer supported");
                ctx.zones.zones.get_mut(&zone).expect("zone").options.in_.insert("blacklist".into(), "1".into());
            } else if let Some(c) = crate::domatch::re(r"^mss=(\d+)$").captures(&option) {
                let n: u64 = c[1].parse().unwrap_or(0);
                if n < 500 {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid mss ({})", &c[1])));
                }
                ctx.caps.require("TCPMSS_TARGET", &option, true, ctx.location.clone())?;
                hostopts.insert("mss".into(), n.min(u32::MAX as u64) as u32);
                // Perl sets $zoneref->{options}{complex}, which nothing reads
            } else if option == "nodbl" {
                if ztype & IP == 0 {
                    return Err(ctx.err(ErrorKind::InvalidValue, "The 'nodbl' option is only allowed in 'ip' zones"));
                }
                hostopts.insert("nodbl".into(), 1);
            } else if valid.contains(&option.as_str()) {
                // Perl's IF_OPTION_VSERVER test against %validhostoptions (all 1) always rejects
                if ztype & VSERVER != 0 {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option is not allowed with Vserver zones", option)));
                }
                hostopts.insert(option, 1);
            } else {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid option ({})", option)));
            }
        }
        if ipsec && ctx.zones.zones[&zone].ztype & VSERVER != 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "A host entry for a Vserver zone may not specify the 'ipsec' option"));
        }
    }
    if hosts.contains(",!") {
        return Err(ctx.err(ErrorKind::InvalidValue, "Invalid hosts list"));
    }
    hosts = hosts.replace('!', ",!");
    if hosts.starts_with(",!") {
        hosts = format!("{}{}", family.allip(), hosts);
    }
    if hosts == "dynamic" {
        if ztype & VSERVER != 0 {
            return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be dynamic"));
        }
        ctx.caps.require("IPSET_MATCH", "Dynamic nets", false, ctx.location.clone())?;
        let mut set = if family == Family::Ipv4 { zone.clone() } else { format!("6_{}", zone) };
        if !ctx.zones.zones[&zone].options.in_out.contains_key("dynamic_shared") {
            let phys = ctx.zones.known_interface(&interface).map(|i| i.physical).unwrap_or_else(|| interface.clone());
            let b = ctx.zones.var_base1(&phys);
            set = format!("{}_{}", set, b);
        }
        hosts = format!("+{}", set);
        hostopts.insert("dynamic".into(), 1);
        ctx.zones.add_ipset(&set);
    }
    if ztype & VSERVER != 0 {
        interface = "%vserver%".into();
    }
    let nodbl = hostopts.get("nodbl").copied().unwrap_or(0) != 0;
    let list = split_list(&hosts, "host").map_err(|e| e.locate(ctx.location.as_ref()))?;
    let hostref = add_group_to_zone(ctx, &zone, ztype, &interface, &list, hostopts, false)?;
    if nodbl {
        ctx.zones.interfaces.get_mut(&name).expect("iface").nodbl.push(hostref);
    }
    Ok(ipsec)
}

/// Read the hosts file.
// Perl: Zones.pm::validate_hosts_file
pub fn validate_hosts_file(ctx: &mut Ctx) -> Result<()> {
    let mut ipsec = false;
    if ctx.open_file("hosts", 1, false, false, 1)? {
        ctx.reader.first_entry("Validating hosts file...");
        while let Some(item) = ctx.read(opt::NORMAL_READ)? {
            let Item::Line(l) = item else { continue };
            let sp = split_line(&l.text, "hosts file", &["zone", "hosts", "options"], &SplitOpts::default()).map_err(|e| e.locate(ctx.location.as_ref()))?;
            for w in &sp.warnings {
                ctx.warn(w);
            }
            ipsec |= process_host(ctx, sp.columns)?;
        }
    }
    ctx.location = None;
    ctx.zones.have_ipsec = ipsec || ctx.zones.zones.values().any(|z| z.ztype & IPSEC != 0);
    for z in ctx.zones.zones.values_mut() {
        z.complex = z.complex || z.interfaces.len() > 1;
    }
    Ok(())
}

/// Lines of the zone report (also emitted as progress messages).
// Perl: Zones.pm::zone_report
pub fn zone_report(ctx: &mut Ctx) -> Result<Vec<String>> {
    let mut out = Vec::new();
    ctx.diag.progress2("Determining Hosts in Zones...");
    for zone in ctx.zones.order.clone() {
        let z = ctx.zones.zones[&zone].clone();
        out.push(format!("   {} ({})", zone, zone_type_name(z.ztype, ctx.family)));
        let mut printed = false;
        for ifs in z.hosts.values() {
            for (iface, groups) in ifs {
                let phys = ctx.zones.interfaces[iface].physical.clone();
                for g in groups {
                    if g.hosts.is_empty() {
                        continue;
                    }
                    let mut list = g.hosts.join(",");
                    if !g.exclusions.is_empty() {
                        list = format!("{}!{}", list, g.exclusions.join(","));
                    }
                    out.push(if ctx.family == Family::Ipv4 { format!("      {}:{}", phys, list) } else { format!("      {}:[{}]", phys, list) });
                    printed = true;
                }
            }
        }
        for p in &z.parents {
            let common = ctx.zones.zones[p].interfaces.keys().any(|pi| z.interfaces.keys().any(|ci| interface_match(&ctx.zones, pi, ci)));
            if !common {
                ctx.warn(&format!("Zone {} is defined as a sub-zone of {}, yet the two zones have no interface in common", zone, p));
            }
        }
        if !printed && z.ztype & BPORT != 0 && z.bridge.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("No bridge has been associated with zone {}", zone)));
        }
        if !printed && z.ztype != FIREWALL {
            ctx.warn(&format!("*** {} is an EMPTY ZONE ***", zone));
        }
    }
    for l in &out {
        ctx.diag.progress(l);
    }
    Ok(out)
}

// Perl: Zones.pm::interface_match
fn interface_match(z: &Zones, piface: &str, ciface: &str) -> bool {
    if piface == ciface {
        return true;
    }
    let (pb, cb) = (z.interfaces.get(piface).map(|i| i.bridge.as_str()).unwrap_or(""), z.interfaces.get(ciface).map(|i| i.bridge.as_str()).unwrap_or(""));
    if piface == cb || ciface == pb {
        return true;
    }
    if z.minroot.is_some() {
        if piface.ends_with('+') {
            let root = z.interfaces.get(piface).map(|i| i.root.as_str()).unwrap_or("");
            let mut c = ciface;
            while c.len() >= root.len() {
                if c == root {
                    return true;
                }
                c = &c[..c.len() - 1];
            }
        } else if ciface.ends_with('+') {
            let root = z.interfaces.get(ciface).map(|i| i.root.as_str()).unwrap_or("");
            let mut p = piface;
            while p.len() >= root.len() {
                if p == root {
                    return true;
                }
                if p.is_empty() {
                    break;
                }
                p = &p[..p.len() - 1];
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::Diag;
    use crate::options::{Command, Options};
    use crate::system::FakeSystem;

    fn ctx_with(family: Family, files: &[(&str, &str)]) -> (Ctx, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        for (n, t) in files {
            std::fs::write(d.path().join(n), t).unwrap();
        }
        let mut c = Ctx::new(Options::new(Command::Check, family), Box::new(FakeSystem::new()), Diag::buffered(2));
        c.config_path = crate::config::reader::ConfigPath { dirs: vec![d.path().to_path_buf()] };
        c.conf.globals.max_zone_name_length = 10;
        (c, d)
    }

    #[test]
    fn simple_zones_and_report() {
        let (mut c, _d) = ctx_with(
            Family::Ipv4,
            &[("zones", "fw firewall\nnet ipv4\nloc ip\n"), ("interfaces", "?FORMAT 2\nnet eth0 dhcp\nloc eth1 tcpflags=0\n")],
        );
        determine_zones(&mut c).unwrap();
        validate_interfaces_file(&mut c, false).unwrap();
        validate_hosts_file(&mut c).unwrap();
        let r = zone_report(&mut c).unwrap();
        assert_eq!(r, vec!["   fw (firewall)", "   net (ipv4)", "      eth0:0.0.0.0/0", "   loc (ipv4)", "      eth1:0.0.0.0/0"]);
        assert_eq!(c.zones.off_firewall_zones(), vec!["net", "loc"]);
        assert_eq!(c.zones.lookup("eth1").unwrap().opt("tcpflags"), 0);
        assert_eq!(c.zones.lookup("eth0").unwrap().opt("tcpflags"), 1);
        assert_eq!(c.zones.loopback_interface, "lo");
        assert_eq!(c.vars.get("FW"), Some("fw"));
    }

    #[test]
    fn hosts_file_and_exclusions() {
        let (mut c, _d) = ctx_with(
            Family::Ipv4,
            &[
                ("zones", "fw firewall\nnet ip\nloc ip\n"),
                ("interfaces", "?FORMAT 2\nnet eth0\n- eth1\n"),
                ("hosts", "loc eth1:10.0.0.0/8!10.1.0.0/16 routeback\n"),
            ],
        );
        determine_zones(&mut c).unwrap();
        validate_interfaces_file(&mut c, false).unwrap();
        validate_hosts_file(&mut c).unwrap();
        let r = zone_report(&mut c).unwrap();
        assert!(r.contains(&"      eth1:10.0.0.0/8!10.1.0.0/16".to_string()), "{:?}", r);
        assert!(c.zones.zones["loc"].complex);
    }

    #[test]
    fn wildcard_interfaces() {
        let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nnet ip\n"), ("interfaces", "?FORMAT 2\n- lo ignore\nnet all dhcp,physical=+,routeback\n")]);
        determine_zones(&mut c).unwrap();
        validate_interfaces_file(&mut c, false).unwrap();
        assert_eq!(c.zones.lookup("all").unwrap().physical, "+");
        assert_eq!(c.zones.loopback_interface, "lo");
        assert_eq!(c.zones.get_physical("all").unwrap(), "+");
    }

    #[test]
    fn errors() {
        for (zones, ifs, msg) in [
            ("net ip\n", "net eth0\n", "No firewall zone"),
            ("fw firewall\nfw2 firewall\nnet ip\n", "", "Only one firewall"),
            ("fw firewall\nall ip\n", "", "Invalid zone name"),
            ("fw firewall\nnet ip\nnet ip\n", "", "Duplicate zone"),
            ("fw firewall\nnet ip\nv:net vserver\n", "", "Vserver zones may not be nested"),
            ("fw firewall\nnet ip\n", "net eth0 bogus\n", "Invalid Interface option"),
            ("fw firewall\nnet ip\n", "fw eth0\n", "Firewall zone not allowed"),
            ("fw firewall\nnet ip\n", "net eth0\nnet eth0\n", "Duplicate Interface"),
            ("fw firewall\nnet ip\n", "nosuch eth0\n", "Unknown zone"),
            ("fw firewall\nnet ip\n", "net eth0 required,optional\n", "mutually exclusive"),
        ] {
            let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", zones), ("interfaces", &format!("?FORMAT 2\n{}", ifs))]);
            let r = determine_zones(&mut c).and_then(|_| validate_interfaces_file(&mut c, false));
            let e = r.expect_err(msg).to_string();
            assert!(e.contains(msg), "{} not in {}", msg, e);
        }
    }

    #[test]
    fn subzones_are_ordered_first() {
        let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nparent ip\nchild:parent ip\n")]);
        determine_zones(&mut c).unwrap();
        assert_eq!(c.zones.all_zones(), vec!["fw", "child", "parent"]);
    }

    #[test]
    fn var_base_is_unique() {
        let mut z = Zones::default();
        assert_eq!(z.var_base("eth0"), "eth0");
        assert_eq!(z.var_base("eth0"), "eth0");
        assert_eq!(z.var_base("eth+"), "eth_plus");
        assert_eq!(z.var_base("br0.5"), "br0_5");
        assert!(z.var_base("1x").starts_with("if_1x_"));
    }
}
