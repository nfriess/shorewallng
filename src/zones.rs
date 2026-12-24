// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Zones, interfaces and hosts: the ZoneModel stage.
//!
//! `determine_zones`, `validate_interfaces_file`, `validate_hosts_file` and
//! `zone_report` fill a [`ZoneModel`] (see `compiler::determine_zone_model`).
//! Once the stage is done the model is shared read-only.

use crate::config::values::TriValue;
use crate::config::capabilities::Cap;
use crate::config::columns::{split_line, SplitOpts};
use crate::config::values::parse_numeric;
use crate::config::conf::DblFlags;
use crate::config::reader::ReadOpts;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::domatch::OptionValue;
use crate::family::Family;
use crate::ipaddrs::{IpCtx, IPV4_MULTICAST, IPV6_MULTICAST};
use indexmap::{IndexMap, IndexSet};
use regex_lite::Regex;
use std::path::Path;

/// The type of a zone. A zone has
/// exactly one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneType {
    Firewall,
    Ip,
    Bport,
    Ipsec,
    Vserver,
    Loopback,
    Local,
}

impl ZoneType {
    /// The firewall zone or a vserver zone: the firewall itself is the
    /// endpoint.
    pub fn is_firewall_or_vserver(self) -> bool {
        matches!(self, ZoneType::Firewall | ZoneType::Vserver)
    }

    /// The name in the zone report and in the script's zone list.
    pub fn name(self, family: Family) -> &'static str {
        match self {
            ZoneType::Firewall => "firewall",
            ZoneType::Ip => if family == Family::Ipv4 { "ipv4" } else { "ipv6" },
            ZoneType::Bport => if family == Family::Ipv4 { "bport4" } else { "bport6" },
            ZoneType::Ipsec => "ipsec4",
            ZoneType::Vserver => "vserver",
            ZoneType::Loopback => "loopback",
            ZoneType::Local => "local",
        }
    }
}

bitflags::bitflags! {
    /// The value of an interface's `ignore` option. Plain `ignore` is both.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct IfaceIgnore: u32 {
        /// The interface is not handled by `up`/`down` (enable/disable).
        const NO_UPDOWN = 1;
        /// The interface gets no source filtering.
        const NO_SFILTER = 2;
    }
}

/// Option sets of a zone: the OPTIONS (`in_out`), IN_OPTIONS (`in_`) and
/// OUT_OPTIONS (`out`) columns.
#[derive(Debug, Clone, Default)]
pub struct ZoneOptions {
    pub in_out: ZoneOptionSet,
    pub in_: ZoneOptionSet,
    pub out: ZoneOptionSet,
}

/// The options of one column of a zones entry.
#[derive(Debug, Clone, Default)]
pub struct ZoneOptionSet {
    /// `mss=`: the value as written (`1` for `0`).
    pub mss: Option<String>,
    pub blacklist: bool,
    pub nomark: bool,
    pub dynamic_shared: bool,
    /// Set by a host group with the `routeback` option (OPTIONS only).
    pub routeback: bool,
    /// The `-m policy` options of the IPsec options, each
    /// followed by a space; empty when none.
    pub ipsec: String,
}

/// The type of a host group: plain, or IPsec (in an `ipsec` zone or with
/// the `ipsec` host option). Plain groups sort first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HostType {
    Ip,
    Ipsec,
}

impl HostType {
    /// The `--pol` value of a policy match for the group.
    pub fn policy(self) -> &'static str {
        match self {
            HostType::Ip => "none",
            HostType::Ipsec => "ipsec",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HostGroup {
    pub options: IndexMap<String, u32>,
    pub hosts: Vec<String>,
    /// Plain or IPsec; [`HostType::policy`] is its policy match.
    pub htype: HostType,
    pub exclusions: Vec<String>,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct Zone {
    pub name: String,
    pub ztype: ZoneType,
    pub parents: Vec<String>,
    pub children: Vec<String>,
    pub bridge: String,
    pub options: ZoneOptions,
    pub complex: bool,
    pub mark: Option<u64>,
    /// Interface names (logical).
    pub interfaces: IndexSet<String>,
    /// type -> interface -> host groups
    pub hosts: IndexMap<HostType, IndexMap<String, Vec<HostGroup>>>,
    pub destonly: bool,
    /// Set on non-ipsec parents of ipsec zones.
    pub super_: bool,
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
    pub zones: IndexSet<String>,
    pub origin: String,
    pub wildcard: bool,
    pub physwild: bool,
    pub ports: u32,
    pub ipsec: bool,
    /// Host groups with the 'nodbl' option.
    pub nodbl: Vec<HostGroup>,
}

impl Interface {
    /// Value of an option (0 if unset).
    pub fn opt(&self, name: &str) -> u32 {
        self.options.get(name).copied().unwrap_or(0)
    }

    /// The `ignore` option.
    pub fn ignore(&self) -> IfaceIgnore {
        IfaceIgnore::from_bits_retain(self.opt("ignore"))
    }

    /// The `dbl` option: which directions are blacklisted.
    pub fn dbl(&self) -> DblFlags {
        DblFlags::from_bits_retain(self.opt("dbl"))
    }
}

/// A handle on a zone: its position in [`ZoneModel::zones`]. Only
/// [`ZoneModel::zone_id`] makes one, from a successful lookup by name, and zones
/// are never removed, so a handle always names an existing zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneId(usize);

/// A handle on an interface: its position in [`ZoneModel::interfaces`]. Only a
/// successful lookup ([`ZoneModel::iface_id`], [`ZoneModel::lookup_id`]) or adding
/// the interface makes one, and interfaces are never removed, so a handle
/// always names an existing interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfaceId(usize);

/// The ZoneModel stage: zones, interfaces and hosts as read from the
/// zones, interfaces and hosts files, and the zone report.
///
/// [`compiler::determine_zone_model`](crate::compiler::determine_zone_model)
/// builds it; later stages only read it (`Ctx::zones` is an `Rc`). What a
/// later stage derives about an interface is that stage's own output: the
/// variable names it gives ([`VarBases`], continued in `Ctx::var_bases`),
/// the ipsets of the tc filters (`TcState::ipsets`), the interfaces made
/// optional by the providers file (`ProvState::iface_optional`) and the
/// interface chains used by the zone matrix (`RulesState::iface_chains`).
#[derive(Debug, Default)]
pub struct ZoneModel {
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
    pub have_ipsec: bool,
    pub bport_zones: Vec<String>,
    pub loopback_zones: Vec<String>,
    pub local_zones: Vec<String>,
    /// Ipsets created for dynamic zones.
    pub ipsets: std::collections::BTreeSet<String>,
    /// The lines of the zone report (also shown as progress messages).
    pub report: Vec<String>,
    /// The variable names given to interfaces while the interfaces and
    /// hosts files were read. Later stages continue from a copy
    /// (`Ctx::var_bases`), so that names stay unique.
    pub var_bases: VarBases,
}

/// Shell variable names for interface names, unique within a compile.
#[derive(Debug, Default, Clone)]
pub struct VarBases {
    basemap: IndexMap<String, String>,
    mapbase: IndexMap<String, String>,
    baseseq: u32,
    basemap_keep_dash: IndexMap<String, String>,
    mapbase_keep_dash: IndexMap<String, String>,
}

/// State used only while the zones file is read.
struct ZonesFile {
    zonemark: u64,
    zonemarkincr: u64,
    zonemarklimit: u64,
    ip_seen: bool,
}


const RESERVED: &[&str] = &["all", "any", "none", "SOURCE", "DEST"];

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
        "ignore" => Some(IfaceIgnore::all().bits()),
        "routeback" => Some(1),
        _ => None,
    }
}

fn max_if_option(o: &str) -> u64 {
    match o {
        "routefilter" => 2,
        "mss" => 100000,
        "wait" => 300,
        "ignore" => u64::from(IfaceIgnore::all().bits()),
        "accept_ra" => 2,
        _ => u64::MAX,
    }
}

/// Split a comma-separated list, rejecting empty elements.
pub fn split_list(list: &str, kind: &str) -> Result<Vec<String>> {
    if list.starts_with(',') || list.ends_with(',') || list.contains(",,") {
        return Err(Error::config(ErrorKind::Syntax, format!("Invalid {} list ({})", kind, list), None));
    }
    Ok(list.split(',').map(str::to_string).collect())
}

impl ZoneModel {
    // ---- accessors -------------------------------------------------------

    pub fn find_zone(&self, z: &str) -> Option<&Zone> {
        self.zones.get(z)
    }

    /// The handle of a zone, by name.
    pub fn zone_id(&self, name: &str) -> Option<ZoneId> {
        self.zones.get_index_of(name).map(ZoneId)
    }

    pub fn zone(&self, id: ZoneId) -> &Zone {
        &self.zones[id.0]
    }

    pub fn zone_mut(&mut self, id: ZoneId) -> &mut Zone {
        &mut self.zones[id.0]
    }

    /// The handle of an interface, by logical name.
    pub fn iface_id(&self, name: &str) -> Option<IfaceId> {
        self.interfaces.get_index_of(name).map(IfaceId)
    }

    /// The handle of an interface, by logical or physical name (as [`lookup`](Self::lookup)).
    pub fn lookup_id(&self, name: &str) -> Option<IfaceId> {
        self.iface_id(name).or_else(|| self.aliases.get(name).and_then(|n| self.iface_id(n)))
    }

    pub fn iface(&self, id: IfaceId) -> &Interface {
        &self.interfaces[id.0]
    }

    pub fn iface_mut(&mut self, id: IfaceId) -> &mut Interface {
        &mut self.interfaces[id.0]
    }

    /// Add an interface under its logical name and return its handle.
    fn add_interface(&mut self, i: Interface) -> IfaceId {
        IfaceId(self.interfaces.insert_full(i.name.clone(), i).0)
    }

    pub fn all_zones(&self) -> Vec<String> {
        self.order.clone()
    }

    pub fn off_firewall_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| !self.zones[*z].ztype.is_firewall_or_vserver()).cloned().collect()
    }

    pub fn non_firewall_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].ztype != ZoneType::Firewall).cloned().collect()
    }

    pub fn firewall_zone(&self) -> &str {
        &self.firewall
    }

    pub fn zone_type(&self, z: &str) -> Option<ZoneType> {
        self.zones.get(z).map(|z| z.ztype)
    }

    pub fn vserver_zones(&self) -> Vec<String> {
        self.order.iter().filter(|z| self.zones[*z].ztype == ZoneType::Vserver).cloned().collect()
    }

    pub fn all_parent_zones(&self) -> Vec<String> {
        self.off_firewall_zones().into_iter().filter(|z| self.zones[z].parents.is_empty()).collect()
    }

    /// An interface defined in the interfaces file (by logical or physical name).
    pub fn lookup(&self, name: &str) -> Option<&Interface> {
        self.interfaces.get(name).or_else(|| self.aliases.get(name).and_then(|n| self.interfaces.get(n)))
    }

    pub fn known_interface(&self, interface: &str) -> Option<Interface> {
        if let Some(i) = self.lookup(interface) {
            return Some(i.clone());
        }
        // a name matched by a wildcard entry is known only when it gives a
        // valid physical name
        self.wildcard_match(interface).filter(|i| physical_name_error(&i.physical).is_none())
    }

    /// The entry whose wildcard matches `interface`, with the physical name it
    /// gives `interface` (not checked).
    fn wildcard_match(&self, interface: &str) -> Option<Interface> {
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

    /// Why an interface name from a column of another file (providers,
    /// routes, tcdevices, ...) does not give a valid physical name, or
    /// `None` when it does. An interface defined by that name in the
    /// interfaces file was checked there (its logical name keeps its own
    /// rules); a name matched by a wildcard entry is checked by the physical
    /// name it maps to, and any other name as it is written.
    pub fn interface_name_error(&self, name: &str) -> Option<String> {
        if self.lookup(name).is_some() {
            return None;
        }
        let physical = self.wildcard_match(name).map(|i| i.physical).unwrap_or_else(|| name.to_string());
        physical_name_error(&physical)
    }

    pub fn find_interface(&self, interface: &str) -> Result<Interface> {
        self.known_interface(interface).ok_or_else(|| Error::config(ErrorKind::Undefined, format!("Unknown interface ({})", interface), None))
    }

    pub fn get_physical(&self, interface: &str) -> Result<String> {
        Ok(self.find_interface(interface)?.physical)
    }

    pub fn get_interface_option(&self, interface: &str, option: &str) -> Result<Option<u32>> {
        Ok(self.find_interface(interface)?.options.get(option).copied())
    }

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

    pub fn all_interfaces(&self) -> Vec<String> {
        self.order_if.clone()
    }

    pub fn all_real_interfaces(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| n.as_str() != "%vserver%" && self.interfaces[*n].opt("unmanaged") == 0).cloned().collect()
    }

    pub fn managed_interfaces(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| self.interfaces[*n].opt("unmanaged") == 0).cloned().collect()
    }

    pub fn unmanaged_interfaces(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| self.interfaces[*n].opt("unmanaged") != 0 && self.interfaces[*n].opt("loopback") == 0).cloned().collect()
    }

    pub fn interface_zones(&self, interface: &str) -> Vec<String> {
        self.lookup(interface).map(|i| i.zones.iter().cloned().collect()).unwrap_or_default()
    }

    pub fn interface_zone(&self, interface: &str) -> String {
        self.lookup(interface).map(|i| i.zone.clone()).unwrap_or_default()
    }

    pub fn zone_interfaces(&self, zone: &str) -> Vec<String> {
        self.zones.get(zone).map(|z| z.interfaces.iter().cloned().collect()).unwrap_or_default()
    }
}

impl VarBases {
    /// A shell variable name for an interface name, unique within the compile.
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

    /// Like `var_base`, but `-` is kept and a trailing `+` is dropped; these
    /// names are unique among themselves.
    pub fn var_base_keep_dash(&mut self, var: &str) -> String {
        if let Some(n) = self.basemap_keep_dash.get(var) {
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
                if !self.mapbase_keep_dash.contains_key(&n) {
                    name = n;
                    break;
                }
            }
        } else {
            let mut n = v.clone();
            while self.mapbase_keep_dash.contains_key(&n) {
                self.baseseq += 1;
                n = format!("{}_{}", key, self.baseseq);
            }
            name = n;
        }
        self.mapbase_keep_dash.insert(name.clone(), key.clone());
        self.basemap_keep_dash.insert(key, name.clone());
        name
    }
}

impl ZoneModel {
    fn add_ipset(&mut self, name: &str) {
        self.ipsets.insert(name.to_string());
    }

    pub fn have_bridges(&self) -> bool {
        !self.bport_zones.is_empty()
    }

    pub fn port_to_bridge(&self, name: &str) -> String {
        match self.lookup(name) {
            Some(i) if i.opt("port") != 0 => i.bridge.clone(),
            _ => String::new(),
        }
    }

    pub fn source_port_to_bridge(&self, name: &str) -> String {
        self.lookup(name).map(|i| i.bridge.clone()).unwrap_or_default()
    }

    pub fn all_bridges(&self) -> Vec<String> {
        self.order_if.iter().filter(|n| self.interfaces[*n].opt("bridge") != 0).cloned().collect()
    }

    pub fn find_zone_hosts_by_option(&self, zone: &str, option: &str, test: bool) -> Vec<(String, HostType, String, Vec<String>, u32, String)> {
        let mut v = Vec::new();
        let Some(z) = self.zones.get(zone) else { return v };
        if z.ztype == ZoneType::Firewall {
            return v;
        }
        let mut types: Vec<&HostType> = z.hosts.keys().collect();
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
                            v.push((i.clone(), h.htype, net.clone(), h.exclusions.clone(), val, h.origin.clone()));
                        }
                    }
                }
            }
        }
        v
    }
}

/// The longest interface name the kernel accepts (IFNAMSIZ - 1).
const MAX_IFNAME: usize = 15;

/// A physical interface name (the `physical=` option, or the INTERFACE
/// column when there is none) must be letters, digits, `.`, `_` and `-`,
/// with `+` only as the trailing wildcard, not `.` or `..`, and at most
/// 15 bytes. The name
/// reaches iptables rules, `ip` and `tc` commands and `/proc` paths in the
/// script.
fn check_physical_name(ctx: &Ctx, name: &str) -> Result<()> {
    match physical_name_error(name) {
        Some(msg) => Err(ctx.err(ErrorKind::InvalidValue, msg)),
        None => Ok(()),
    }
}

/// The message for a physical interface name that breaks the rule of
/// [`check_physical_name`], or `None` when it is valid.
pub fn physical_name_error(name: &str) -> Option<String> {
    let root = name.strip_suffix('+').unwrap_or(name);
    // the kernel also refuses the names `.` and `..`
    if !root.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) || matches!(name, "." | "..") {
        return Some(format!("Invalid physical interface name ({}): only letters, digits, '.', '_' and '-' are allowed, and '+' only as the last character", name));
    }
    if name.len() > MAX_IFNAME {
        return Some(format!("Invalid physical interface name ({}): longer than {} bytes", name, MAX_IFNAME));
    }
    None
}

/// The physical name for `name`, an interface of `i` (with a wildcard,
/// `name`'s suffix after the root is kept).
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
    IpCtx::new(ctx.family, ctx.cfg.conf.defer_dns_resolution, &*ctx.sys)
}

// ---------------------------------------------------------------------------
// Zones file
// ---------------------------------------------------------------------------

/// Valid zone options and the format of their values; `None` for an
/// unknown option.
fn zone_option_format(name: &str) -> Option<OptionValue> {
    Some(match name {
        "mss" | "reqid" | "spi" => OptionValue::Matching(static_re!("^(0x[0-9a-fA-F]+|[0-9]+)$")),
        "nomark" | "blacklist" | "dynamic_shared" | "strict" | "next" => OptionValue::Nothing,
        "proto" => OptionValue::Matching(static_re!("^(ah|esp|ipcomp)$")),
        "mode" => OptionValue::Matching(static_re!("^(tunnel|transport)$")),
        "tunnel-src" | "tunnel-dst" => OptionValue::Network,
        _ => return None,
    })
}

fn parse_zone_option_list(ctx: &Ctx, list: Option<&str>, ztype: ZoneType, complex: &mut bool, column: &str, in_out: bool) -> Result<ZoneOptionSet> {
    let mut h = ZoneOptionSet::default();
    let mut options = String::new();
    if let Some(list) = list {
        if ztype == ZoneType::Loopback {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("The 'loopback' zone may not have {} OPTIONS", column)));
        }
        let neg = static_re!(r"([\w-]+)!=(.+)");
        let pos = static_re!(r"([\w-]+)=(.+)");
        for e0 in split_list(list, "option")? {
            let (e, val, invert) = if let Some(c) = neg.captures(&e0) {
                (c[1].to_string(), Some(c[2].to_string()), "! ")
            } else if let Some(c) = pos.captures(&e0) {
                (c[1].to_string(), Some(c[2].to_string()), "")
            } else {
                (e0.clone(), None, "")
            };
            let Some(fmt) = zone_option_format(&e) else {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid Option ({})", e)));
            };
            if let OptionValue::Nothing = fmt {
                if val.is_some() {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("Option \"{}\" does not take a value", e)));
                }
            } else {
                let v = val.as_deref().ok_or_else(|| ctx.err(ErrorKind::Missing, format!("Missing value for option \"{}\"", e)))?;
                if let Some(msg) = fmt.value_error(ctx.family, &e, v) {
                    return Err(ctx.err(ErrorKind::InvalidValue, msg));
                }
                if e == "mss" {
                    ctx.cfg.caps.require_feature(Cap::TcpmssTarget, &format!("mss={}", v), true, ctx.location.clone())?;
                }
            }
            // the kind of each option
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
                    if nofw && ztype.is_firewall_or_vserver() {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Option '{}' not permitted with this zone type ", e)));
                    }
                    if in_out_only && !in_out {
                        return Err(ctx.err(ErrorKind::InvalidValue, format!("Option '{}' is only permitted in the OPTIONS columns", e)));
                    }
                    if cplx {
                        *complex = true;
                    }
                    match e.as_str() {
                        "mss" => {
                            h.mss = Some(match &val {
                                Some(v) if !v.is_empty() && v != "0" => v.clone(),
                                _ => "1".to_string(),
                            })
                        }
                        "blacklist" => h.blacklist = true,
                        "nomark" => h.nomark = true,
                        _ => h.dynamic_shared = true,
                    }
                }
                None => {
                    if ztype != ZoneType::Ipsec {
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
    h.ipsec = if options.is_empty() { String::new() } else { format!("{} ", options) };
    Ok(h)
}

// Mark a zone and, recursively, its parents as super zones.
fn set_super(zones: &mut ZoneModel, zone: &str) {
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

/// A line of the zones file. A column is `None` when omitted or `-`.
struct ZoneLine {
    zone: Option<String>,
    ztype: Option<String>,
    options: Option<String>,
    in_options: Option<String>,
    out_options: Option<String>,
}

impl ZoneLine {
    fn parse(ctx: &mut Ctx, text: &str) -> Result<ZoneLine> {
        let mut sp = split_line(text, "zones file", &["zone", "type", "options", "in_options", "out_options"], &SplitOpts::default())?;
        for w in &sp.warnings {
            ctx.warn(w);
        }
        let [zone, ztype, options, in_options, out_options] = sp.take();
        Ok(ZoneLine { zone, ztype, options, in_options, out_options })
    }
}

fn process_zone(ctx: &mut Ctx, zm: &mut ZoneModel, zf: &mut ZonesFile, line: ZoneLine) -> Result<String> {
    let (zone, parents) = zone_name(ctx, zm, line.zone)?;
    let t = zone_type(ctx, zm, zf, &zone, line.ztype.as_deref(), &parents)?;
    zone_parents(ctx, zm, &zone, t, &parents)?;

    let mut complex = false;
    let in_out = parse_zone_option_list(ctx, line.options.as_deref(), t, &mut complex, "", true)?;
    let in_ = parse_zone_option_list(ctx, line.in_options.as_deref(), t, &mut complex, "IN_OPTIONS", false)?;
    let out = parse_zone_option_list(ctx, line.out_options.as_deref(), t, &mut complex, "OUT_OPTIONS", false)?;

    let mut z = Zone {
        name: zone.clone(),
        ztype: t,
        parents,
        children: Vec::new(),
        bridge: String::new(),
        options: ZoneOptions { in_out, in_, out },
        complex: t == ZoneType::Ipsec || complex,
        mark: None,
        interfaces: IndexSet::new(),
        hosts: IndexMap::new(),
        destonly: false,
        super_: false,
    };
    zone_mark(ctx, zf, &mut z)?;
    zone_blacklist(ctx, &mut z);

    zm.zones.insert(zone.clone(), z);
    Ok(zone)
}

/// The ZONE column (`zone[:parent,...]`): the zone's name and its parents.
fn zone_name(ctx: &Ctx, zm: &ZoneModel, zone: Option<String>) -> Result<(String, Vec<String>)> {
    let Some(mut zone) = zone else {
        return Err(ctx.err(ErrorKind::Missing, "ZONE must be specified"));
    };
    let mut parents: Vec<String> = Vec::new();
    if let Some(c) = static_re!(r"(\w+):([\w,]+)").captures(&zone.clone()) {
        zone = c[1].to_string();
        parents = split_list(&c[2], "zone")?;
    }
    let name_ok = zone.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && zone.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !name_ok {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone name ({})", zone)));
    }
    if zone.len() > ctx.cfg.conf.globals.max_zone_name_length as usize {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Zone name ({}) too long", zone)));
    }
    if RESERVED.contains(&zone.as_str()) || zone.starts_with("all2") || zone.ends_with("2all") {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone name ({})", zone)));
    }
    if zm.zones.contains_key(&zone) {
        return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate zone name ({})", zone)));
    }
    Ok((zone, parents))
}

/// The TYPE column of a zones entry; `None` is an `ip` zone.
fn zone_type(ctx: &mut Ctx, zm: &mut ZoneModel, zf: &mut ZonesFile, zone: &str, ztype: Option<&str>, parents: &[String]) -> Result<ZoneType> {
    let Some(ztype) = ztype else {
        zf.ip_seen = true;
        return Ok(ZoneType::Ip);
    };
    let family = ctx.family;
    let fam_digit = if family == Family::Ipv4 { "4" } else { "6" };
    let lt = ztype.to_ascii_lowercase();
    // the optional family digit after ip/ipsec/bport
    let digit_ok = |rest: &str| rest.is_empty() || rest == fam_digit;
    let digit_valid = |rest: &str| rest.is_empty() || rest == "4" || rest == "6";
    let t = if lt == "ip" || lt == "ipv4" || lt == "ipv6" {
        if lt != "ip" && !digit_ok(&lt[3..]) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
        }
        zf.ip_seen = true;
        ZoneType::Ip
    } else if lt.starts_with("ipsec") && digit_valid(&lt[5..]) {
        if !digit_ok(&lt[5..]) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
        }
        ctx.cfg.caps.require_feature(Cap::PolicyMatch, "IPSEC zones", false, ctx.location.clone())?;
        ZoneType::Ipsec
    } else if lt.starts_with("bport") && digit_valid(&lt[5..]) {
        if !digit_ok(&lt[5..]) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
        }
        if parents.is_empty() && u64::from(ctx.cfg.conf.zone_bits) == 0 {
            ctx.warn("Bridge Port zones should have a parent zone");
        }
        zm.bport_zones.push(zone.to_string());
        ZoneType::Bport
    } else if ztype == "firewall" {
        if !parents.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Firewall zone may not be nested"));
        }
        if !zm.firewall.is_empty() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Only one firewall zone may be defined ({})", zone)));
        }
        zm.firewall = zone.to_string();
        ctx.vars.set("FW", zone.to_string());
        ZoneType::Firewall
    } else if ztype == "vserver" {
        if !parents.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be nested"));
        }
        ZoneType::Vserver
    } else if ztype == "local" {
        zm.local_zones.push(zone.to_string());
        zf.ip_seen = true;
        ZoneType::Local
    } else if ztype == "loopback" {
        zm.loopback_zones.push(zone.to_string());
        ZoneType::Loopback
    } else {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid zone type ({})", ztype)));
    };
    Ok(t)
}

/// Check the parent zones and record the zone as their child.
fn zone_parents(ctx: &Ctx, zm: &mut ZoneModel, zone: &str, t: ZoneType, parents: &[String]) -> Result<()> {
    for p in parents {
        if p.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Invalid Parent List"));
        }
        let Some(pz) = zm.zones.get(p) else {
            return Err(ctx.err(ErrorKind::Undefined, format!("Unknown parent zone ({})", p)));
        };
        let ptype = pz.ztype;
        if ptype == ZoneType::Vserver {
            return Err(ctx.err(ErrorKind::InvalidValue, "Subzones of a Vserver zone not allowed"));
        }
        if ptype == ZoneType::Firewall {
            return Err(ctx.err(ErrorKind::InvalidValue, "Subzones of firewall zone not allowed"));
        }
        if (t == ZoneType::Loopback || ptype == ZoneType::Loopback) && t != ptype && !ctx.cfg.opts.test {
            return Err(ctx.err(ErrorKind::InvalidValue, "Loopback zones may only be subzones of other loopback zones"));
        }
        if (t == ZoneType::Local || ptype == ZoneType::Local) && t != ptype {
            return Err(ctx.err(ErrorKind::InvalidValue, "Local zones may only be subzones of other local zones"));
        }
        if t == ZoneType::Ipsec && ptype != ZoneType::Ipsec {
            set_super(zm, p);
        }
        if let Some(pz) = zm.zones.get_mut(p) {
            pz.children.push(zone.to_string());
        }
    }
    Ok(())
}

/// The zone's mark (with ZONE_BITS).
fn zone_mark(ctx: &mut Ctx, zf: &mut ZonesFile, z: &mut Zone) -> Result<()> {
    if u64::from(ctx.cfg.conf.zone_bits) != 0 {
        let mark;
        if z.ztype == ZoneType::Firewall {
            mark = Some(0);
        } else if !z.options.in_out.nomark {
            if zf.zonemark >= zf.zonemarklimit {
                return Err(ctx.err(ErrorKind::InvalidValue, "Zone mark overflow - please increase the setting of ZONE_BITS"));
            }
            mark = Some(zf.zonemark);
            zf.zonemark += zf.zonemarkincr;
            z.complex = true;
        } else {
            mark = None;
        }
        match mark {
            Some(m) => {
                z.mark = Some(m);
                ctx.diag.progress(&format!("   Zone {}:\tmark value 0x{:x}", z.name, m));
            }
            None => ctx.diag.progress(&format!("   Zone {}:\tmark value not assigned", z.name)),
        }
    }
    Ok(())
}

/// The obsolete `blacklist` zone option.
fn zone_blacklist(ctx: &mut Ctx, z: &mut Zone) {
    if z.options.in_out.blacklist {
        ctx.warn("The 'blacklist' option is no longer supported");
        for which in ["in", "out"] {
            let m = if which == "in" { &mut z.options.in_ } else { &mut z.options.out };
            if m.blacklist {
                let msg = format!("Redundant 'blacklist' in {}_OPTIONS", which.to_uppercase());
                ctx.warn(&msg);
            } else {
                m.blacklist = true;
            }
        }
    } else if z.options.in_.blacklist || z.options.out.blacklist {
        ctx.warn("The 'blacklist' option is no longer supported");
    }
}

/// Read the zones file and order the zones.
pub fn determine_zones(ctx: &mut Ctx, zm: &mut ZoneModel) -> Result<()> {
    let zone_offset = ctx.cfg.conf.globals.zone_offset;
    let zonemark = 1u64.checked_shl(zone_offset).ok_or_else(|| ctx.err(ErrorKind::InvalidValue, "ZONE_OFFSET too large"))?;
    let zonemarklimit = zonemark.checked_shl(u64::from(ctx.cfg.conf.zone_bits) as u32).ok_or_else(|| ctx.err(ErrorKind::InvalidValue, "ZONE_BITS too large"))?;
    let mut zf = ZonesFile { zonemark, zonemarkincr: zonemark, zonemarklimit, ip_seen: false };

    let mut z: Vec<String> = Vec::new();
    if ctx.open_file("zones", 1, false, false, 1)? {
        ctx.reader.first_entry("Determining Zones...");
        while let Some(l) = ctx.read_line(ReadOpts::NORMAL_READ)? {
            let line = ZoneLine::parse(ctx, &l.text)?;
            z.push(process_zone(ctx, zm, &mut zf, line)?);
        }
    } else {
        return Err(ctx.err(ErrorKind::File, "The 'zones' file does not exist or has zero size"));
    }
    ctx.location = None;

    if zm.firewall.is_empty() {
        return Err(ctx.err(ErrorKind::Missing, "No firewall zone defined"));
    }
    if !zf.ip_seen {
        return Err(ctx.err(ErrorKind::Missing, "No IP zones defined"));
    }
    // Loopback zones and vserver zones are not refused together.

    // Topological sort placing sub-zones before all of their parents
    let mut ordered: Vec<String> = Vec::new();
    'pushed: loop {
        for zone in &z {
            if ordered.contains(zone) {
                continue;
            }
            if zm.zones[zone].children.iter().any(|c| !ordered.contains(c)) {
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
    zm.order = ordered;
    Ok(())
}

// ---------------------------------------------------------------------------
// Interfaces file
// ---------------------------------------------------------------------------

/// Where `add_group_to_zone` puts a host group: the zone, the group's type
/// (`Ip` or `Ipsec`), the interface and the networks; `inherit` gives the
/// group the interface's maclist, nosmurfs and tcpflags options.
struct NewGroup<'a> {
    zid: ZoneId,
    gtype: ZoneType,
    iid: IfaceId,
    networks: &'a [String],
    inherit: bool,
}

fn add_group_to_zone(ctx: &mut Ctx, zm: &mut ZoneModel, g: &NewGroup, mut options: IndexMap<String, u32>) -> Result<HostGroup> {
    let NewGroup { zid, gtype, iid, networks, inherit } = *g;
    let origin_s = origin(ctx);
    let family = ctx.family;
    let zone = zm.zone(zid).name.clone();
    let zone = zone.as_str();
    let interface = zm.iface(iid).name.clone();
    let interface = interface.as_str();
    let zonetype = zm.zone(zid).ztype;
    let (iface_destonly, inherit_opts): (bool, Vec<(String, u32)>) = {
        let i = zm.iface(iid);
        (i.opt("destonly") != 0, ["maclist", "nosmurfs", "tcpflags"].iter().filter_map(|k| i.options.get(*k).filter(|v| **v != 0).map(|v| ((*k).to_string(), *v))).collect())
    };
    {
        let z = zm.zone_mut(zid);
        z.interfaces.insert(interface.to_string());
        z.destonly = z.destonly || iface_destonly;
    }
    if iface_destonly && options.get("destonly").copied().unwrap_or(0) == 0 {
        options.insert("destonly".into(), 1);
    }
    if inherit && gtype == zonetype && gtype != ZoneType::Ipsec {
        for (k, v) in inherit_opts {
            options.entry(k).or_insert(v);
        }
    }
    zm.iface_mut(iid).zones.insert(zone.to_string());

    let mut newnetworks: Vec<String> = Vec::new();
    let mut exclusions: Vec<String> = Vec::new();
    let mut switched = false;
    let mut allip = false;
    let allip_s = family.allip();

    for host in networks {
        zm.iface_mut(iid).nets += 1;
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
            if !static_re!(r"^\+(6_)?[a-zA-Z][-\w]*$").is_match(&host) {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid ipset name ({})", host)));
            }
            ctx.cfg.caps.require_feature(Cap::IpsetMatch, "Ipset names in host lists", false, ctx.location.clone())?;
        } else {
            host = ipctx(ctx).validate_host(&host, false)?.to_string();
        }

        if !switched && gtype == zonetype {
            if zm.iface(iid).zone == zone {
                return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Host Group ({}:{}) in zone {}", interface, host, zone)));
            }
            if host == allip_s {
                if !newnetworks.is_empty() {
                    return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Host Group ({}:{}) in zone {}", interface, host, zone)));
                }
                zm.iface_mut(iid).zone = zone.to_string();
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
        zm.zone_mut(zid).options.in_out.routeback = true;
    }
    let htype = if gtype == ZoneType::Ipsec { HostType::Ipsec } else { HostType::Ip };
    let hostref = HostGroup { options, hosts: newnetworks.clone(), htype, exclusions: exclusions.clone(), origin: origin_s };
    {
        let z = zm.zone_mut(zid);
        let arr = z.hosts.entry(htype).or_default().entry(interface.to_string()).or_default();
        if allip && !arr.is_empty() {
            return Err(Error::config(ErrorKind::Duplicate, format!("Duplicate Host Group ({}:{}) in zone {}", interface, allip_s, zone), ctx.location.clone()));
        }
        if !arr.is_empty() || newnetworks.len() > 1 || !exclusions.is_empty() || routeback {
            z.complex = true;
        }
        arr.push(hostref.clone());
    }

    if gtype != ZoneType::Ipsec {
        let hopt = hostref.options.get("routeback").copied().unwrap_or(0);
        let i = zm.iface_mut(iid);
        if i.opt("routeback") == 0 && hopt != 0 {
            i.options.insert("routeback".into(), hopt);
        }
        if allip && i.opt("allip") == 0 {
            i.options.insert("allip".into(), 1);
        }
    }
    Ok(hostref)
}

/// One interfaces entry while `process_interface` works through it: the
/// ZONE and INTERFACE columns, then what the options make of them.
struct IfaceEntry {
    /// The ZONE column; empty for `-` (a multi-zone interface).
    zone: String,
    zone_id: Option<ZoneId>,
    zone_type: Option<ZoneType>,
    /// The logical name (the port's, for a bridge port).
    interface: String,
    /// The bridge port, empty if the entry is not one.
    port: String,
    bridge: String,
    wildcard: bool,
    physwild: bool,
    root: String,
    physical: String,
    broadcasts: Option<Vec<String>>,
    ioptions: IndexMap<String, u32>,
    /// The options that also apply to the zone's host group.
    hostoptions: IndexMap<String, u32>,
    /// The `sfilter` networks.
    filter: Vec<String>,
    nets: Option<Vec<String>>,
    /// `nets=dynamic` was given (it needs a zone).
    nets_dynamic: Option<ZoneId>,
    /// `routeback` was set by default (from `bridge` or a bridge check),
    /// not given in OPTIONS.
    implicit_routeback: bool,
}

/// A line of the interfaces file. A column is `None` when omitted or `-`.
/// BROADCAST is only in FORMAT 1; in FORMAT 2 it is `None`.
struct InterfaceLine {
    zone: Option<String>,
    interface: Option<String>,
    broadcast: Option<String>,
    options: Option<String>,
}

impl InterfaceLine {
    fn parse(ctx: &mut Ctx, text: &str, format: u32) -> Result<InterfaceLine> {
        let colnames: &[&str] = if format == 1 { &["zone", "interface", "broadcast", "options"] } else { &["zone", "interface", "options"] };
        let mut sp = split_line(text, "interfaces file", colnames, &SplitOpts::default())?;
        for w in &sp.warnings {
            ctx.warn(w);
        }
        Ok(if format == 1 {
            let [zone, interface, broadcast, options] = sp.take();
            InterfaceLine { zone, interface, broadcast, options }
        } else {
            let [zone, interface, options] = sp.take();
            InterfaceLine { zone, interface, broadcast: None, options }
        })
    }
}

fn process_interface(ctx: &mut Ctx, zm: &mut ZoneModel, line: InterfaceLine, nextinum: u32) -> Result<IfaceId> {
    // an empty ZONE (only possible as `zone=""`) is the same as none
    let zone = line.zone.unwrap_or_default();
    let (zone_id, zone_type) = interface_zone(ctx, zm, &zone)?;
    let (interface, port, bridge) = interface_names(ctx, zm, &zone, zone_id, zone_type, line.interface.as_deref())?;
    let mut w = IfaceEntry {
        zone,
        zone_id,
        zone_type,
        physical: String::new(),
        interface,
        port,
        bridge,
        wildcard: false,
        physwild: false,
        root: String::new(),
        broadcasts: None,
        ioptions: IndexMap::new(),
        hostoptions: IndexMap::new(),
        filter: Vec::new(),
        nets: None,
        nets_dynamic: None,
        implicit_routeback: false,
    };
    interface_root(ctx, zm, &mut w)?;
    w.physical = w.interface.clone();
    w.broadcasts = interface_broadcasts(ctx, line.broadcast.as_deref())?;
    interface_options(ctx, zm, &mut w, line.options)?;
    let unmanaged = interface_loopback_unmanaged(ctx, zm, &mut w)?;
    let iid = add_interface_entry(ctx, zm, &mut w, nextinum);
    interface_zone_groups(ctx, zm, w, iid, unmanaged)?;
    ctx.diag.progress(&format!("  Interface \"{}\" Validated", ctx.location.as_ref().map(|_| "").unwrap_or("")));
    Ok(iid)
}

/// The ZONE column of an interfaces entry: the zone and its type, `None`
/// when the column is empty.
fn interface_zone(ctx: &Ctx, zm: &ZoneModel, zone: &str) -> Result<(Option<ZoneId>, Option<ZoneType>)> {
    let mut zone_id = None;
    let mut zone_type = None;
    if !zone.is_empty() {
        let Some(zid) = zm.zone_id(zone) else {
            return Err(ctx.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)));
        };
        zone_id = Some(zid);
        zone_type = Some(zm.zone(zid).ztype);
        if zone_type == Some(ZoneType::Firewall) {
            return Err(ctx.err(ErrorKind::InvalidValue, "Firewall zone not allowed in ZONE column of interface record"));
        }
    }
    Ok((zone_id, zone_type))
}

/// The INTERFACE column: (interface, bridge port, bridge). For a bridge
/// port (`bridge:port`) the interface is the port; otherwise the port is
/// empty and the bridge is the interface itself.
fn interface_names(ctx: &Ctx, zm: &mut ZoneModel, zone: &str, zone_id: Option<ZoneId>, zone_type: Option<ZoneType>, original: Option<&str>) -> Result<(String, String, String)> {
    let Some(original) = original else {
        return Err(ctx.err(ErrorKind::Missing, "INTERFACE must be specified"));
    };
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
        ctx.cfg.caps.require_feature(Cap::PhysdevMatch, "Bridge Ports", false, ctx.location.clone())?;
        if !ctx.cfg.caps.feature(Cap::Kludgefree) {
            return Err(ctx.err(ErrorKind::Capability, "Your iptables is not recent enough to support bridge ports"));
        }
        if !static_re!(r"^[\w.@%-]+\+?$").is_match(&port) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid Interface Name ({}:{})", interface, port)));
        }
        if zm.lookup(&port).is_some() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Interface ({})", port)));
        }
        let bridge_id = match zm.lookup_id(&interface) {
            Some(b) if zm.iface(b).opt("bridge") != 0 => b,
            _ => return Err(ctx.err(ErrorKind::InvalidValue, format!("{} is not a defined bridge", interface))),
        };
        zm.iface_mut(bridge_id).ports += 1;
        if !zone.is_empty() && zone_type != Some(ZoneType::Bport) {
            return Err(ctx.err(ErrorKind::InvalidValue, "Bridge Ports may only be associated with 'bport' zones"));
        }
        if let Some(zid) = zone_id {
            let zb = zm.zone(zid).bridge.clone();
            if !zb.is_empty() {
                if zb != interface {
                    return Err(ctx.err(ErrorKind::InvalidValue, "Bridge Port zones may only be associated with a single bridge"));
                }
            } else {
                zm.zone_mut(zid).bridge = interface.clone();
            }
            if zone_type == Some(ZoneType::Vserver) {
                return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be associated with bridge ports"));
            }
        }
        bridge = interface.clone();
        interface = port.clone();
    } else {
        if zm.lookup(&interface).is_some() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate Interface ({})", interface)));
        }
        if !zone.is_empty() && zone_type == Some(ZoneType::Bport) {
            return Err(ctx.err(ErrorKind::InvalidValue, "Zones of type 'bport' may only be associated with bridge ports"));
        }
        if !zone.is_empty() && zone_type == Some(ZoneType::Vserver) {
            return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be associated with interfaces"));
        }
        bridge = interface.clone();
    }
    Ok((interface, port, bridge))
}

/// A wildcard interface name (`name+`): its root, recorded in the zone
/// model.
fn interface_root(ctx: &Ctx, zm: &mut ZoneModel, w: &mut IfaceEntry) -> Result<()> {
    if let Some(r) = w.interface.strip_suffix('+') {
        w.wildcard = true;
        w.physwild = true;
        w.root = r.to_string();
        zm.roots.insert(w.root.clone(), w.interface.clone());
        let len = w.root.len();
        zm.minroot = Some(zm.minroot.map_or(len, |m| m.min(len)));
    } else {
        w.root = w.interface.clone();
    }
    if w.interface.contains('*') {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid interface name ({})", w.interface)));
    }
    Ok(())
}

/// The BROADCAST column (FORMAT 1); kept only without Address Type Match.
fn interface_broadcasts(ctx: &mut Ctx, bcasts: Option<&str>) -> Result<Option<Vec<String>>> {
    let mut broadcasts: Option<Vec<String>> = None;
    if let Some(bcasts) = bcasts.filter(|b| *b != "detect") {
        let list = split_list(bcasts, "address")?;
        for a in &list {
            if !static_re!(r"^(\d+)\.(\d+)\.(\d+)\.(\d+)$").is_match(a) {
                return Err(ctx.err(ErrorKind::InvalidValue, "Invalid BROADCAST address"));
            }
        }
        if ctx.cfg.caps.feature(Cap::Addrtype) {
            ctx.warn("The BROADCAST column is ignored when Address Type Match is available");
        } else {
            broadcasts = Some(list);
        }
    }
    Ok(broadcasts)
}

/// The OPTIONS column of an interfaces entry.
fn interface_options(ctx: &mut Ctx, zm: &mut ZoneModel, w: &mut IfaceEntry, options: Option<String>) -> Result<()> {
    if !w.port.is_empty() {
        w.ioptions.insert("port".into(), 1);
    }
    w.ioptions.insert("dbl".into(), ctx.cfg.conf.globals.dbl.bits());
    let mut options = options;

    if options.as_deref() == Some("ignore") {
        if !w.zone.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "Ignored interfaces may not be associated with a zone"));
        }
        w.ioptions.insert("ignore".into(), IfaceIgnore::all().bits());
        options = None;
    }

    if let Some(options) = options {
        w.hostoptions.insert("dynamic".into(), 0);
        for optstr in crate::config::columns::split_paren_list(&options, "option", false)? {
            apply_interface_option(ctx, zm, w, &optstr)?;
        }
        check_interface_options(ctx, zm, w)?;
    } else {
        check_physical_name(ctx, &w.physical)?;
        let b = is_a_bridge(ctx, &w.physical) as u32;
        w.hostoptions.insert("routeback".into(), b);
        w.ioptions.insert("routeback".into(), b);
        w.implicit_routeback = true;
        w.ioptions.entry("ignore".into()).or_insert(0);
    }
    Ok(())
}

/// One `option[=value]` of an interfaces entry.
fn apply_interface_option(ctx: &mut Ctx, zm: &mut ZoneModel, w: &mut IfaceEntry, optstr: &str) -> Result<()> {
    let family = ctx.family;
    let (option, value) = match optstr.split_once('=') {
        Some((o, v)) => (o.to_string(), Some(v.to_string())),
        None => (optstr.to_string(), None),
    };
    let Some(spec) = interface_option(family, &option) else {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid Interface option ({})", option)));
    };
    if value.as_deref().is_some_and(|v| v.contains('=')) {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("The value of option {} may not contain '=' ({})", option, optstr)));
    }
    let hostopt = spec.host;
    if !(spec.t == IfType::Binary && value.as_deref() == Some("0")) {
        if !w.zone.is_empty() {
            if w.zone_type == Some(ZoneType::Vserver) && !spec.vserver {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option may not be specified for a Vserver zone\"", option)));
            }
        } else if spec.zoneonly {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option may not be specified on a multi-zone interface", option)));
        }
    }
    if !w.port.is_empty() && !hostopt {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option is not allowed on a bridge port", option)));
    }
    match spec.t {
        IfType::Simple => {
            if value.is_some() {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Option {} does not take a value", option)));
            }
            if option == "blacklist" {
                ctx.warn("The 'blacklist' interface option is no longer supported");
                if let Some(zid) = w.zone_id {
                    zm.zone_mut(zid).options.in_.blacklist = true;
                } else {
                    ctx.warn("The 'blacklist' option is ignored on multi-zone interfaces");
                }
            } else if option == "nodbl" {
                w.ioptions.insert("dbl".into(), 0);
            } else {
                w.ioptions.insert(option.clone(), 1);
                if hostopt {
                    w.hostoptions.insert(option.clone(), 1);
                }
            }
        }
        IfType::Binary => {
            let v = value.unwrap_or_else(|| "1".into());
            if v != "0" && v != "1" {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Option value for '{}' must be 0 or 1", option)));
            }
            let n: u32 = v.parse().unwrap_or(0);
            w.ioptions.insert(option.clone(), n);
            if hostopt {
                w.hostoptions.insert(option.clone(), n);
            }
        }
        IfType::Enum => interface_enum_option(ctx, w, &option, value)?,
        IfType::Numeric => {
            let v = match value {
                Some(v) => v,
                None => default_if_option(&option).map(|n| n.to_string()).ok_or_else(|| ctx.err(ErrorKind::Missing, format!("The '{}' option requires a value", option)))?,
            };
            let n = parse_numeric(&v).filter(|n| *n <= max_if_option(&option)).ok_or_else(|| ctx.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for option {}", v, option)))?;
            if option == "mss" {
                ctx.cfg.caps.require_feature(Cap::TcpmssTarget, &format!("mss={}", v), true, ctx.location.clone())?;
            }
            if option == "routefilter" && n != 0 && ctx.cfg.conf.log_martians == TriValue::Keep {
                w.ioptions.insert("logmartians".into(), 1);
            }
            w.ioptions.insert(option.clone(), n as u32);
            if hostopt {
                w.hostoptions.insert(option.clone(), n as u32);
            }
        }
        IfType::IpList => interface_list_option(ctx, w, &option, value)?,
        IfType::Str => interface_physical_option(ctx, zm, w, &option, value)?,
        IfType::Obsolete => {
            ctx.warn(&format!("The {} interface option is obsolete and ignored", option));
        }
    }
    Ok(())
}

/// `arp_ignore[=value]` and `dbl=value`.
fn interface_enum_option(ctx: &Ctx, w: &mut IfaceEntry, option: &str, value: Option<String>) -> Result<()> {
    if option == "arp_ignore" {
        if w.physwild {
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
        w.ioptions.insert("arp_ignore".into(), v);
    } else {
        let v = value.ok_or_else(|| ctx.err(ErrorKind::Missing, "The 'dbl' option requires a value"))?;
        if v == "none" {
            w.ioptions.insert("dbl".into(), 0);
        } else {
            let s = match v.as_str() {
                "src" => DblFlags::SRC,
                "dst" => DblFlags::DST,
                "src-dst" => DblFlags::SRC_DST,
                _ => return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid setting ({}) for 'dbl'", v))),
            };
            *w.ioptions.entry("dbl".into()).or_insert(0) |= s.bits();
        }
    }
    Ok(())
}

/// `nets=list` (or `nets=dynamic`) and `sfilter=list`.
fn interface_list_option(ctx: &Ctx, w: &mut IfaceEntry, option: &str, value: Option<String>) -> Result<()> {
    let v = value.ok_or_else(|| ctx.err(ErrorKind::Missing, format!("The '{}' option requires a value", option)))?;
    let v = if v.starts_with('!') { format!("{},{}", ctx.family.allip(), v) } else { v };
    if option == "nets" {
        let Some(zid) = w.zone_id else {
            return Err(ctx.err(ErrorKind::InvalidValue, "\"nets=\" may not be specified for a multi-zone interface"));
        };
        if w.nets.is_some() || w.nets_dynamic.is_some() {
            return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate {} option", option)));
        }
        if v == "dynamic" {
            ctx.cfg.caps.require_feature(Cap::IpsetV5, "Dynamic nets", false, ctx.location.clone())?;
            w.hostoptions.insert("dynamic".into(), 1);
            w.nets_dynamic = Some(zid);
        } else {
            w.hostoptions.insert("multicast".into(), 1);
            w.nets = Some(split_list(&v, "address")?);
        }
        w.hostoptions.insert("broadcast".into(), 1);
    } else {
        w.filter = split_list(&v, "address")?;
        for a in &w.filter {
            ipctx(ctx).validate_net(a, false)?;
        }
    }
    Ok(())
}

/// `physical=name`.
fn interface_physical_option(ctx: &Ctx, zm: &ZoneModel, w: &mut IfaceEntry, option: &str, value: Option<String>) -> Result<()> {
    let v = value.filter(|s| !s.is_empty()).ok_or_else(|| ctx.err(ErrorKind::Missing, format!("The '{}' option requires a value", option)))?;
    if w.interface.chars().any(|c| "()[]*?%".contains(c)) {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid interface name ({})", w.interface)));
    }
    if v.rsplit_once(':').is_some_and(|(_, d)| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())) {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Virtual interfaces ({}) are not supported", v)));
    }
    if zm.lookup(&v).is_some() && w.port.is_empty() {
        return Err(ctx.err(ErrorKind::Duplicate, format!("Duplicate physical interface name ({})", v)));
    }
    check_physical_name(ctx, &v)?;
    w.physwild = v.ends_with('+');
    if w.wildcard && !w.physwild {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("The type of 'physical' name ({}) doesn't match the type of interface name ({})", v, w.interface)));
    }
    w.physical = v;
    Ok(())
}

/// The checks and defaults once every option of an entry has been read.
fn check_interface_options(ctx: &mut Ctx, zm: &mut ZoneModel, w: &mut IfaceEntry) -> Result<()> {
    let family = ctx.family;
    check_physical_name(ctx, &w.physical)?;

    let snap = w.ioptions.clone();
    let has = |k: &str| snap.get(k).copied().unwrap_or(0) != 0;
    if (has("required") && has("optional")) || (has("required") && has("ignore")) || (has("optional") && has("ignore")) {
        return Err(ctx.err(ErrorKind::InvalidValue, "The 'required', 'optional' and 'ignore' options are mutually exclusive"));
    }
    if has("rpfilter") {
        ctx.cfg.caps.require_feature(Cap::RpfilterMatch, "The 'rpfilter' option", true, ctx.location.clone())?;
        if has("routefilter") || !w.filter.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, "The 'routefilter', 'sfilter' and 'rpfilter' options are mutually exclusive"));
        }
    } else if has("routefilter") && !w.filter.is_empty() {
        return Err(ctx.err(ErrorKind::InvalidValue, "The 'routefilter', 'sfilter' and 'rpfilter' options are mutually exclusive"));
    }
    match w.ioptions.get("ignore") {
        Some(0) => return Err(ctx.err(ErrorKind::InvalidValue, "Invalid value ignore=0")),
        Some(_) => {}
        None => {
            w.ioptions.insert("ignore".into(), 0);
        }
    }
    // the warnings are sorted
    let mut keys: Vec<String> = w.ioptions.keys().cloned().collect();
    keys.sort();
    for k in keys {
        if !w.root.is_empty() {
            if w.physwild && is_proc_option(&k) {
                ctx.warn(&format!("The '{}' option is ignored when used with a wildcard physical name", k));
            }
        } else if !interface_option(family, &k).is_some_and(|s| s.wildok) {
            ctx.warn(&format!("The '{}' option is ignored when used with interface name '+'", k));
        }
    }
    if let Some(zid) = w.nets_dynamic {
        let mut ipset = if family == Family::Ipv4 { w.zone.clone() } else { format!("6_{}", w.zone) };
        if !zm.zone(zid).options.in_out.dynamic_shared {
            let b = zm.var_bases.var_base_keep_dash(&w.physical);
            ipset = format!("{}_{}", ipset, b);
        }
        w.nets = Some(vec![format!("+{}", ipset)]);
        zm.add_ipset(&ipset);
    }
    if has("bridge") {
        ctx.cfg.caps.require_feature(Cap::PhysdevMatch, "The \"bridge\" option", true, ctx.location.clone())?;
        if w.physwild {
            return Err(ctx.err(ErrorKind::InvalidValue, "Bridges may not have wildcard names"));
        }
        if !w.ioptions.contains_key("routeback") {
            w.ioptions.insert("routeback".into(), 1);
            w.hostoptions.insert("routeback".into(), 1);
            w.implicit_routeback = true;
        }
    }
    if !w.ioptions.contains_key("routeback") && !has("unmanaged") {
        let b = is_a_bridge(ctx, &w.physical) as u32;
        w.ioptions.insert("routeback".into(), b);
        w.hostoptions.insert("routeback".into(), b);
        w.implicit_routeback = true;
    }
    Ok(())
}

/// The `loopback` and `unmanaged` options; returns whether the interface
/// is unmanaged.
fn interface_loopback_unmanaged(ctx: &Ctx, zm: &mut ZoneModel, w: &mut IfaceEntry) -> Result<bool> {
    if w.ioptions.get("loopback").copied().unwrap_or(0) == 0 {
        w.ioptions.insert("loopback".into(), (w.physical == "lo") as u32);
    }
    if w.ioptions["loopback"] != 0 {
        if !zm.loopback_interface.is_empty() {
            return Err(ctx.err(ErrorKind::Duplicate, "Only one 'loopback' interface is allowed"));
        }
        zm.loopback_interface = w.physical.clone();
    }

    let unmanaged = w.ioptions.get("unmanaged").copied().unwrap_or(0) != 0;
    if unmanaged {
        if w.ioptions["loopback"] != 0 && !zm.vserver_zones().is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("The loopback interface ({}) may not be unmanaged when there are vserver zones", zm.loopback_interface)));
        }
        let mut keys: Vec<&String> = w.ioptions.keys().collect();
        keys.sort();
        for k in keys {
            if prohibit_unmanaged(k) {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("The {} option may not be specified with 'unmanaged'", k)));
            }
        }
    } else if !w.ioptions.contains_key("tcpflags") {
        w.ioptions.insert("tcpflags".into(), 1);
        w.hostoptions.insert("tcpflags".into(), 1);
    }
    Ok(unmanaged)
}

/// Add the interface to the zone model (its root, filter and broadcasts
/// move into it).
fn add_interface_entry(ctx: &Ctx, zm: &mut ZoneModel, w: &mut IfaceEntry, nextinum: u32) -> IfaceId {
    let base = zm.var_bases.var_base(&w.physical);
    let orig = origin(ctx);
    let iface = Interface {
        name: w.interface.clone(),
        bridge: w.bridge.clone(),
        filter: std::mem::take(&mut w.filter),
        nets: 0,
        number: nextinum,
        root: std::mem::take(&mut w.root),
        broadcasts: w.broadcasts.take(),
        options: w.ioptions.clone(),
        zone: String::new(),
        physical: w.physical.clone(),
        base,
        zones: IndexSet::new(),
        origin: orig,
        wildcard: w.wildcard,
        physwild: w.physwild,
        ports: 0,
        ipsec: false,
        nodbl: Vec::new(),
    };
    let iid = zm.add_interface(iface);
    if w.physical != w.interface {
        zm.aliases.insert(w.physical.clone(), w.interface.clone());
    }
    iid
}

/// An interface with a ZONE: its host groups in the zone (all networks, or
/// `nets=`, and the multicast networks with `nets=`).
fn interface_zone_groups(ctx: &mut Ctx, zm: &mut ZoneModel, w: IfaceEntry, iid: IfaceId, unmanaged: bool) -> Result<()> {
    let family = ctx.family;
    let IfaceEntry { zone, zone_id, zone_type, interface, bridge, physical, ioptions, hostoptions, nets, implicit_routeback, .. } = w;
    if let (Some(zid), Some(zone_type)) = (zone_id, zone_type) {
        if unmanaged {
            return Err(ctx.err(ErrorKind::InvalidValue, "Unmanaged interfaces may not be associated with a zone"));
        }
        if ioptions["loopback"] != 0 {
            if !ctx.cfg.opts.test && zone_type != ZoneType::Loopback {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Only a loopback zone may be assigned to '{}'", physical)));
            }
            if bridge != interface {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid definition of '{}'", physical)));
            }
            for o in [
                "arp_filter", "arp_ignore", "bridge", "detectnets", "dhcp", "maclist", "logmartians", "norfc1918", "nosmurfs", "proxyarp", "routeback", "routefilter", "rpfilter", "sfilter", "sourceroute", "upnp", "upnpclient", "mss",
            ] {
                // the `routeback` set by default does not count; `sfilter` is kept in
                // the interface's filter list, not in its options
                let given = match o {
                    "routeback" => ioptions.contains_key(o) && !implicit_routeback,
                    "sfilter" => !zm.iface(iid).filter.is_empty(),
                    _ => ioptions.contains_key(o),
                };
                if given {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("The '{}' interface may not specify the '{}' option", physical, o)));
                }
            }
        } else if zone_type == ZoneType::Loopback {
            return Err(ctx.err(ErrorKind::InvalidValue, "A loopback zone may only be assigned to the loopback interface"));
        }
        let netsv = nets.clone().unwrap_or_else(|| vec![family.allip().to_string()]);
        let multicast = hostoptions.get("multicast").copied().unwrap_or(0) != 0;
        add_group_to_zone(ctx, zm, &NewGroup { zid, gtype: zone_type, iid, networks: &netsv, inherit: true }, hostoptions)?;
        if multicast && zm.iface(iid).zone != zone {
            let mc = if family == Family::Ipv4 { IPV4_MULTICAST } else { IPV6_MULTICAST };
            let mut o = IndexMap::new();
            o.insert("destonly".to_string(), 1);
            add_group_to_zone(ctx, zm, &NewGroup { zid, gtype: zone_type, iid, networks: &[mc.to_string()], inherit: false }, o)?;
        }
    }
    Ok(())
}

/// Read the interfaces file.
pub fn validate_interfaces_file(ctx: &mut Ctx, zm: &mut ZoneModel) -> Result<()> {
    let mut nextinum = 1;
    let mut ifaces: Vec<IfaceId> = Vec::new();
    if ctx.open_file("interfaces", 2, false, false, 1)? {
        ctx.reader.first_entry("Validating interfaces file...");
        while let Some(l) = ctx.read_line(ReadOpts::NORMAL_READ)? {
            let fmt = ctx.reader.file_format;
            let line = InterfaceLine::parse(ctx, &l.text, fmt)?;
            ifaces.push(process_interface(ctx, zm, line, nextinum)?);
            nextinum += 1;
        }
    } else {
        return Err(ctx.err(ErrorKind::File, "The 'interfaces' file does not exist or has zero size"));
    }
    ctx.location = None;
    // bridge ports immediately precede their bridge
    for &iid in &ifaces {
        let interface = zm.iface(iid).name.clone();
        if zm.iface(iid).opt("bridge") != 0 {
            let ports: Vec<String> = ifaces.iter().map(|&p| zm.iface(p)).filter(|p| p.opt("port") != 0 && p.bridge == interface).map(|p| p.name.clone()).collect();
            if ports.is_empty() {
                zm.iface_mut(iid).options.insert("routeback".into(), 1);
            } else {
                zm.order_if.extend(ports);
            }
        }
        if zm.iface(iid).opt("port") == 0 {
            zm.order_if.push(interface);
        }
    }
    if zm.order_if.is_empty() {
        return Err(ctx.err(ErrorKind::Missing, "No network interfaces defined"));
    }
    if zm.loopback_interface.is_empty() {
        let mut options = IndexMap::new();
        options.insert("loopback".to_string(), 1);
        options.insert("ignore".to_string(), IfaceIgnore::NO_UPDOWN.bits());
        zm.interfaces.insert(
            "lo".into(),
            Interface { name: "lo".into(), bridge: "lo".into(), number: nextinum, root: "lo".into(), options, physical: "lo".into(), ..Default::default() },
        );
        nextinum += 1;
        zm.order_if.push("lo".into());
        zm.loopback_interface = "lo".into();
    }
    if !zm.vserver_zones().is_empty() {
        let n = "%vserver%".to_string();
        let lo = zm.loopback_interface.clone();
        zm.interfaces.insert(n.clone(), Interface { name: n.clone(), bridge: n.clone(), number: nextinum, root: n.clone(), physical: lo, ..Default::default() });
        zm.order_if.push(n);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Hosts file
// ---------------------------------------------------------------------------

/// A line of the hosts file. A column is `None` when omitted or `-`.
struct HostLine {
    zone: Option<String>,
    hosts: Option<String>,
    options: Option<String>,
}

impl HostLine {
    fn parse(ctx: &mut Ctx, text: &str) -> Result<HostLine> {
        let mut sp = split_line(text, "hosts file", &["zone", "hosts", "options"], &SplitOpts::default())?;
        for w in &sp.warnings {
            ctx.warn(w);
        }
        let [zone, hosts, options] = sp.take();
        Ok(HostLine { zone, hosts, options })
    }
}

fn process_host(ctx: &mut Ctx, zm: &mut ZoneModel, line: HostLine) -> Result<bool> {
    let mut ipsec = false;
    let Some(zone) = line.zone else {
        return Err(ctx.err(ErrorKind::Missing, "ZONE must be specified"));
    };
    let Some(hosts_col) = line.hosts else {
        return Err(ctx.err(ErrorKind::Missing, "HOSTS must be specified"));
    };
    let Some(zid) = zm.zone_id(&zone) else {
        return Err(ctx.err(ErrorKind::Undefined, format!("Unknown ZONE ({})", zone)));
    };
    let mut ztype = zm.zone(zid).ztype;
    if ztype == ZoneType::Firewall {
        return Err(ctx.err(ErrorKind::InvalidValue, "Firewall zone not allowed in ZONE column of hosts record"));
    }
    let family = ctx.family;
    let pats: Vec<&Regex> = if family == Family::Ipv4 {
        vec![static_re!(r"^([\w.@%-]+\+?):(.*)$")]
    } else {
        vec![
            static_re!(r"^([\w.@%-]+\+?):<(.*)>$"),
            static_re!(r"^([\w.@%-]+\+?):\[(.*)\]$"),
            static_re!(r"^([\w.@%-]+\+?):(!?\[.+\](?:/\d+)?)$"),
            static_re!(r"^([\w.@%-]+\+?):(!?\+.*)$"),
            static_re!(r"^([\w.@%-]+\+?):(dynamic)$"),
        ]
    };
    let Some((interface, mut hosts)) = pats.iter().find_map(|p| p.captures(&hosts_col).map(|c| (c[1].to_string(), c[2].to_string()))) else {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid HOST(S) column contents: {}", hosts_col)));
    };
    let iid = match zm.lookup_id(&interface) {
        Some(i) if !zm.iface(i).root.is_empty() => i,
        _ => return Err(ctx.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface))),
    };
    let interface = zm.iface(iid).name.clone();
    if zm.iface(iid).opt("unmanaged") != 0 {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Unmanaged interfaces may not be associated with a zone ({})", interface)));
    }
    let lo = zm.loopback_interface.clone();
    if zm.iface(iid).physical == lo {
        if !ctx.cfg.opts.test && ztype != ZoneType::Loopback {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Only a loopback zone may be associated with the loopback interface ({})", lo)));
        }
    } else if ztype == ZoneType::Loopback && !ctx.cfg.opts.test {
        return Err(ctx.err(ErrorKind::InvalidValue, format!("Loopback zones may only be associated with the loopback interface ({})", lo)));
    }
    if hosts.starts_with('+') || hosts.starts_with("!+") {
        zm.zone_mut(zid).complex = true;
        if hosts.contains('[') || hosts.contains(']') {
            return Err(ctx.err(ErrorKind::InvalidValue, "ipset name qualification is disallowed in this file"));
        }
        if !static_re!(r"^!?\+[a-zA-Z][-\w]*$").is_match(&hosts) {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid ipset name ({})", hosts)));
        }
    }
    if ztype == ZoneType::Bport {
        let zb = zm.zone(zid).bridge.clone();
        let ib = zm.iface(iid).bridge.clone();
        if zb.is_empty() {
            if zm.iface(iid).opt("port") == 0 {
                return Err(ctx.err(ErrorKind::InvalidValue, "Bridge Port Zones may only be associated with bridge ports"));
            }
            zm.zone_mut(zid).bridge = ib;
        } else if zb != ib {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("Interface {} is not a port on bridge {}", interface, zb)));
        }
    }
    let mut hostopts: IndexMap<String, u32> = IndexMap::new();
    hostopts.insert("dynamic".into(), 0);
    if let Some(options) = line.options {
        let valid: &[&str] = if family == Family::Ipv4 {
            &["blacklist", "maclist", "nosmurfs", "routeback", "tcpflags", "broadcast", "destonly", "sourceonly", "mss", "nodbl"]
        } else {
            &["blacklist", "maclist", "routeback", "tcpflags", "mss", "nodbl"]
        };
        for option in split_list(&options, "option")? {
            if option == "ipsec" {
                ctx.cfg.caps.require_feature(Cap::PolicyMatch, "The 'ipsec' option", true, ctx.location.clone())?;
                ztype = ZoneType::Ipsec;
                zm.zone_mut(zid).complex = true;
                zm.iface_mut(iid).ipsec = true;
                ipsec = true;
            } else if option == "norfc1918" {
                ctx.warn("The 'norfc1918' host option is no longer supported");
            } else if option == "blacklist" {
                ctx.warn("The 'blacklist' option is no longer supported");
                zm.zone_mut(zid).options.in_.blacklist = true;
            } else if let Some(c) = static_re!(r"^mss=(\d+)$").captures(&option) {
                let n: u64 = c[1].parse().unwrap_or(0);
                if n < 500 {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid mss ({})", &c[1])));
                }
                ctx.cfg.caps.require_feature(Cap::TcpmssTarget, &option, true, ctx.location.clone())?;
                hostopts.insert("mss".into(), n.min(u32::MAX as u64) as u32);
            } else if option == "nodbl" {
                if ztype != ZoneType::Ip {
                    return Err(ctx.err(ErrorKind::InvalidValue, "The 'nodbl' option is only allowed in 'ip' zones"));
                }
                hostopts.insert("nodbl".into(), 1);
            } else if valid.contains(&option.as_str()) {
                // every host option is refused in a vserver zone
                if ztype == ZoneType::Vserver {
                    return Err(ctx.err(ErrorKind::InvalidValue, format!("The \"{}\" option is not allowed with Vserver zones", option)));
                }
                hostopts.insert(option, 1);
            } else {
                return Err(ctx.err(ErrorKind::InvalidValue, format!("Invalid option ({})", option)));
            }
        }
        if ipsec && zm.zone(zid).ztype == ZoneType::Vserver {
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
        if ztype == ZoneType::Vserver {
            return Err(ctx.err(ErrorKind::InvalidValue, "Vserver zones may not be dynamic"));
        }
        ctx.cfg.caps.require_feature(Cap::IpsetMatch, "Dynamic nets", false, ctx.location.clone())?;
        let mut set = if family == Family::Ipv4 { zone.clone() } else { format!("6_{}", zone) };
        if !zm.zone(zid).options.in_out.dynamic_shared {
            let phys = zm.known_interface(&interface).map(|i| i.physical).unwrap_or_else(|| interface.clone());
            let b = zm.var_bases.var_base_keep_dash(&phys);
            set = format!("{}_{}", set, b);
        }
        hosts = format!("+{}", set);
        hostopts.insert("dynamic".into(), 1);
        zm.add_ipset(&set);
    }
    // the hosts of a vserver zone are on the `%vserver%` pseudo-interface
    let group_iid = if ztype == ZoneType::Vserver {
        zm.iface_id("%vserver%").ok_or_else(|| ctx.err(ErrorKind::Undefined, "internal error: no %vserver% interface"))?
    } else {
        iid
    };
    let nodbl = hostopts.get("nodbl").copied().unwrap_or(0) != 0;
    let list = split_list(&hosts, "host")?;
    let hostref = add_group_to_zone(ctx, zm, &NewGroup { zid, gtype: ztype, iid: group_iid, networks: &list, inherit: false }, hostopts)?;
    if nodbl {
        zm.iface_mut(iid).nodbl.push(hostref);
    }
    Ok(ipsec)
}

/// Read the hosts file.
pub fn validate_hosts_file(ctx: &mut Ctx, zm: &mut ZoneModel) -> Result<()> {
    let mut ipsec = false;
    if ctx.open_file("hosts", 1, false, false, 1)? {
        ctx.reader.first_entry("Validating hosts file...");
        while let Some(l) = ctx.read_line(ReadOpts::NORMAL_READ)? {
            let line = HostLine::parse(ctx, &l.text)?;
            ipsec |= process_host(ctx, zm, line)?;
        }
    }
    ctx.location = None;
    zm.have_ipsec = ipsec || zm.zones.values().any(|z| z.ztype == ZoneType::Ipsec);
    for z in zm.zones.values_mut() {
        z.complex = z.complex || z.interfaces.len() > 1;
    }
    Ok(())
}

/// Lines of the zone report (also emitted as progress messages).
pub fn zone_report(ctx: &mut Ctx, zm: &ZoneModel) -> Result<Vec<String>> {
    let mut out = Vec::new();
    ctx.diag.progress2("Determining Hosts in Zones...");
    for zone in zm.order.clone() {
        let z = zm.zones[&zone].clone();
        out.push(format!("   {} ({})", zone, z.ztype.name(ctx.family)));
        let mut printed = false;
        for ifs in z.hosts.values() {
            for (iface, groups) in ifs {
                let phys = zm.interfaces[iface].physical.clone();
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
            let common = zm.zones[p].interfaces.iter().any(|pi| z.interfaces.iter().any(|ci| interface_match(zm, pi, ci)));
            if !common {
                ctx.warn(&format!("Zone {} is defined as a sub-zone of {}, yet the two zones have no interface in common", zone, p));
            }
        }
        if !printed && z.ztype == ZoneType::Bport && z.bridge.is_empty() {
            return Err(ctx.err(ErrorKind::InvalidValue, format!("No bridge has been associated with zone {}", zone)));
        }
        if !printed && z.ztype != ZoneType::Firewall {
            ctx.warn(&format!("*** {} is an EMPTY ZONE ***", zone));
        }
    }
    for l in &out {
        ctx.diag.progress(l);
    }
    Ok(out)
}

fn interface_match(z: &ZoneModel, piface: &str, ciface: &str) -> bool {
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
        c.cfg_mut().config_path = crate::config::reader::ConfigPath { dirs: vec![d.path().to_path_buf()] };
        c.cfg_mut().conf.globals.max_zone_name_length = 10;
        (c, d)
    }

    /// Physical interface names: letters, digits, `.`, `_`, `-`, a trailing
    /// `+`, at most 15 bytes. A logical name with `physical=` is not checked.
    #[test]
    fn physical_interface_names() {
        let check = |interfaces: &str| {
            let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nnet ip\nloc ip\n"), ("interfaces", &format!("?FORMAT 2\n{}", interfaces))]);
            let mut zm = ZoneModel::default();
            determine_zones(&mut c, &mut zm).unwrap();
            validate_interfaces_file(&mut c, &mut zm).map(|_| ()).map_err(|e| e.to_string())
        };
        for ok in [
            "net eth0\nloc eth1.100\n",
            "net abcdefghijklmno\nloc br-lan_2\n",
            "net ppp+\nloc abcdefghijklmn+\n",
            "net all physical=+,routeback\n",
            "net NET@IF physical=eth0\nloc LOC_IF physical=wlan0-1\n",
            "net ...\nloc .eth0\n",
            "net NET_IF physical=.+\nloc LOC_IF physical=..+\n",
        ] {
            assert_eq!(check(ok), Ok(()), "{}", ok);
        }
        for (bad, name) in [
            ("net eth0@x\n", "eth0@x"),
            ("net eth+0\n", "eth+0"),
            ("net eth0++\n", "eth0++"),
            ("net abcdefghijklmnop\n", "abcdefghijklmnop"),
            ("net abcdefghijklmno+\n", "abcdefghijklmno+"),
            ("net NET_IF physical=eth0>x\n", "eth0>x"),
            ("net NET_IF physical=a.very.long.name\n", "a.very.long.name"),
            ("net all physical=eth!+\n", "eth!+"),
            ("net .\n", "."),
            ("net ..\n", ".."),
            ("net NET_IF physical=.\n", "."),
            ("net NET_IF physical=..\n", ".."),
        ] {
            let e = check(bad).unwrap_err();
            assert!(e.contains(&format!("Invalid physical interface name ({})", name)) && e.contains("interfaces:2:"), "{}: {}", bad, e);
        }
    }

    /// Names from the interface columns of other files: one defined in the
    /// interfaces file is accepted as it is (also a logical name); one
    /// matched by a wildcard entry is checked by the physical name it maps
    /// to, which is then also the only way it is known; any other name is
    /// checked as written.
    #[test]
    fn interface_names_of_other_files() {
        let (mut c, _d) = ctx_with(
            Family::Ipv4,
            &[("zones", "fw firewall\nnet ip\nloc ip\n"), ("interfaces", "?FORMAT 2\nnet ppp+\nnet NET@IF physical=eth0\nloc LOC+ physical=wlan+\n")],
        );
        let mut zm = ZoneModel::default();
        determine_zones(&mut c, &mut zm).unwrap();
        validate_interfaces_file(&mut c, &mut zm).unwrap();
        for ok in ["ppp+", "ppp0", "NET@IF", "eth0", "LOC1", "wlan+", "ifb0", "eth1.100", "abcdefghijklmno", "+"] {
            assert_eq!(zm.interface_name_error(ok), None, "{}", ok);
        }
        assert_eq!(zm.known_interface("LOC1").map(|i| i.physical), Some("wlan1".to_string()));
        for (bad, physical) in [
            ("ppp0|x", "ppp0|x"),
            ("ppp0>x", "ppp0>x"),
            ("LOC@1", "wlan@1"),
            ("ifb0$x", "ifb0$x"),
            ("eth+0", "eth+0"),
            ("..", ".."),
            ("ppp0123456789abc", "ppp0123456789abc"),
            ("LOC0123456789ab", "wlan0123456789ab"),
        ] {
            let e = zm.interface_name_error(bad).unwrap_or_else(|| panic!("{} accepted", bad));
            assert!(e.starts_with(&format!("Invalid physical interface name ({})", physical)), "{}: {}", bad, e);
        }
        // a wildcard match with an invalid physical name is not a known interface
        for bad in ["ppp0|x", "LOC@1", "LOC0123456789ab"] {
            assert!(zm.known_interface(bad).is_none(), "{}", bad);
            assert!(zm.find_interface(bad).is_err(), "{}", bad);
        }
    }

    /// The check in each file that takes an interface name, at the line of
    /// the entry.
    #[test]
    fn interface_names_in_configuration() {
        use crate::compiler::tests_support::case_script_error as case_error;
        let msg = "Invalid physical interface name";
        for (case, file, line, name) in [
            ("v4-tc-htb", "tcdevices", "ifb1|true\t-\t5mbit", "ifb1|true"),
            ("v4-tc-htb", "tcdevices", "9:ifb1>x\t-\t5mbit", "ifb1>x"),
            ("v4-tc-simple", "tcinterfaces", "eth4|x\t-\t-\t10mbit", "eth4|x"),
            ("v4-tc-simple", "tcpri", "1\t-\t-\t-\t-\teth2|x", "eth2|x"),
            ("v4-providers", "providers", "ISP4\t4\t4\t-\teth5|x\t-\t-", "eth5|x"),
            ("v4-providers", "providers", "ISP4\t4\t4\tmain\teth3\t-\t-\teth2,eth|x", "eth|x"),
            ("v4-providers", "routes", "ISP1\t10.11.0.0/16\t-\teth2|x", "eth2|x"),
            ("v4-providers", "routes", "ISP1\t10.11.0.0/16\t-\tabcdefghijklmnop", "abcdefghijklmnop"),
            ("v4-providers", "rtrules", "eth2|x\t-\tISP2\t11001", "eth2|x"),
            ("v4-providers", "rtrules", "eth2>x:192.168.9.0/24\t-\tISP2\t11002", "eth2>x"),
            ("v4-providers", "rtrules", "&eth2|x\t-\tISP2\t11003", "eth2|x"),
            ("v4-nat", "proxyarp", "155.186.235.9\tLOC_IF\teth0|x", "eth0|x"),
            ("v4-nat", "proxyarp", "155.186.235.9\teth1|x\tNET_IF", "eth1|x"),
            ("v4-nat", "nat", "206.124.146.182\teth0|x\t192.168.1.7", "eth0|x"),
            ("v4-nat", "netmap", "SNAT\t192.168.3.0/24\teth0|x\t10.10.11.0/24", "eth0|x"),
            ("v4-maclist", "maclist", "ACCEPT\teth1|x\t00:A0:CC:63:66:90", "eth1|x"),
            ("v4-mangle", "ecn", "eth0|x", "eth0|x"),
            ("v4-mangle", "mangle", "MARK(18)\teth1|x\t-", "eth1|x"),
            ("v4-arprules", "arprules", "DROP\teth0|x:10.0.0.2", "eth0|x"),
            ("v4-arprules", "arprules", "DROP\t-\teth0|x:10.0.0.2", "eth0|x"),
            ("v4-snat", "snat", "MASQUERADE\t192.168.27.0/24\tppp0|x", "ppp0|x"),
            ("v4-snat", "snat", "MASQUERADE\teth1|x\teth0", "eth1|x"),
            ("v4-rules", "rules", "ACCEPT\tnet:eth0|x\t$FW\ttcp\t22", "eth0|x"),
            ("v4-rules", "rules", "ACCEPT\tnet\tloc:eth1>x\ttcp\t22", "eth1>x"),
            ("v4-rules", "rules", "ACCEPT\tnet\t$FW:&eth0|x\ttcp\t22", "eth0|x"),
            ("v4-rules", "blrules", "DROP\tnet:eth0|x\tall", "eth0|x"),
            ("v4-rules", "stoppedrules", "ACCEPT\teth1|x\t-", "eth1|x"),
            ("v4-rules", "conntrack", "NOTRACK:P\teth0|x\t-\tudp\t53", "eth0|x"),
            ("v4-accounting", "accounting", "COUNT\t-\t-\teth0|x\ttcp\t80", "eth0|x"),
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases").join(case).join("config").join(file);
            let mut text = std::fs::read_to_string(&path).unwrap_or_default();
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(line);
            text.push('\n');
            let n = text.lines().count();
            let e = case_error(case, &[(file, &text)]);
            assert!(e.contains(&format!("{} ({})", msg, name)) && e.contains(&format!("/{}:{}:", file, n)), "{} {}: {}", case, line, e);
        }
        // proxyndp, and a name matched by a wildcard entry
        let e = case_error("v6-ifopts", &[("proxyndp", "2001:db8::5\tbr0\teth0|x\n")]);
        assert!(e.contains(&format!("{} (eth0|x)", msg)) && e.contains("/proxyndp:1:"), "{}", e);
        let interfaces = "?FORMAT 2\nnet\teth0\ttcpflags\nnet\tppp+\toptional\nloc\teth1\n";
        let e = case_error("v4-snat", &[("interfaces", interfaces), ("snat", "MASQUERADE\t192.168.1.0/24\tppp0123456789abc\n")]);
        assert!(e.contains(&format!("{} (ppp0123456789abc): longer than 15 bytes", msg)) && e.contains("/snat:1:"), "{}", e);
    }

    /// A hosts entry on an unmanaged interface is refused at its line,
    /// with the interface's name, with both back ends.
    #[test]
    fn hosts_on_unmanaged_interface() {
        use crate::compiler::tests_support::{case_error, case_error_nftables};
        let interfaces = "?FORMAT 2\nnet\tNET_IF\tdhcp,physical=eth0\nloc\tLOC_IF\tphysical=eth1\n-\teth2\tunmanaged\n";
        let files = [("interfaces", interfaces), ("hosts", "#ZONE\tHOSTS\nloc\teth2:192.168.2.0/24\n")];
        for e in [case_error("v4-two-interfaces", &files), case_error_nftables("v4-two-interfaces", &files)] {
            assert!(e.ends_with("/hosts:2: Unmanaged interfaces may not be associated with a zone (eth2)"), "{}", e);
        }
    }

    /// A second `=` in an interface option is an error that names the
    /// option.
    #[test]
    fn interface_option_with_two_equals_signs() {
        use crate::compiler::tests_support::{case_error, case_error_nftables};
        for (option, name) in [("mss=1400=9999", "mss"), ("routefilter=0=1", "routefilter"), ("mss=1400=routeback", "mss"), ("dbl=src=dst", "dbl"), ("physical=eth1=x", "physical")] {
            let interfaces = format!("?FORMAT 2\nnet\tNET_IF\tdhcp,physical=eth0\nloc\tLOC_IF\ttcpflags,{}\n", option);
            let interfaces = if name == "physical" { interfaces } else { interfaces.replace("tcpflags,", "tcpflags,physical=eth1,") };
            let files = [("interfaces", interfaces.as_str())];
            for e in [case_error("v4-two-interfaces", &files), case_error_nftables("v4-two-interfaces", &files)] {
                assert!(e.ends_with(&format!("/interfaces:3: The value of option {} may not contain '=' ({})", name, option)), "{}", e);
            }
        }
    }

    #[test]
    fn simple_zones_and_report() {
        let (mut c, _d) = ctx_with(
            Family::Ipv4,
            &[("zones", "fw firewall\nnet ipv4\nloc ip\n"), ("interfaces", "?FORMAT 2\nnet eth0 dhcp\nloc eth1 tcpflags=0\n")],
        );
        let mut zm = ZoneModel::default();
        determine_zones(&mut c, &mut zm).unwrap();
        validate_interfaces_file(&mut c, &mut zm).unwrap();
        validate_hosts_file(&mut c, &mut zm).unwrap();
        let r = zone_report(&mut c, &zm).unwrap();
        assert_eq!(r, vec!["   fw (firewall)", "   net (ipv4)", "      eth0:0.0.0.0/0", "   loc (ipv4)", "      eth1:0.0.0.0/0"]);
        assert_eq!(zm.off_firewall_zones(), vec!["net", "loc"]);
        assert_eq!(zm.lookup("eth1").unwrap().opt("tcpflags"), 0);
        assert_eq!(zm.lookup("eth0").unwrap().opt("tcpflags"), 1);
        assert_eq!(zm.loopback_interface, "lo");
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
        let mut zm = ZoneModel::default();
        determine_zones(&mut c, &mut zm).unwrap();
        validate_interfaces_file(&mut c, &mut zm).unwrap();
        validate_hosts_file(&mut c, &mut zm).unwrap();
        let r = zone_report(&mut c, &zm).unwrap();
        assert!(r.contains(&"      eth1:10.0.0.0/8!10.1.0.0/16".to_string()), "{:?}", r);
        assert!(zm.zones["loc"].complex);
    }

    #[test]
    fn wildcard_interfaces() {
        let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nnet ip\n"), ("interfaces", "?FORMAT 2\n- lo ignore\nnet all dhcp,physical=+,routeback\n")]);
        let mut zm = ZoneModel::default();
        determine_zones(&mut c, &mut zm).unwrap();
        validate_interfaces_file(&mut c, &mut zm).unwrap();
        assert_eq!(zm.lookup("all").unwrap().physical, "+");
        assert_eq!(zm.loopback_interface, "lo");
        assert_eq!(zm.get_physical("all").unwrap(), "+");
    }

    /// Handles come from lookups by name; a physical name finds the same
    /// interface as its logical name, and the zone and interface sets record
    /// each other.
    #[test]
    fn zone_and_interface_handles() {
        let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nnet ip\nloc ip\n"), ("interfaces", "?FORMAT 2\nnet NET_IF physical=eth0\nloc eth1\n")]);
        let mut zm = ZoneModel::default();
        determine_zones(&mut c, &mut zm).unwrap();
        validate_interfaces_file(&mut c, &mut zm).unwrap();
        let z = &zm;
        assert_eq!(z.zone_id("nosuch"), None);
        assert_eq!(z.iface_id("eth0"), None);
        let net = z.zone_id("net").unwrap();
        let ifc = z.iface_id("NET_IF").unwrap();
        assert_eq!(z.lookup_id("eth0"), Some(ifc));
        assert_eq!(z.lookup_id("NET_IF"), Some(ifc));
        assert_eq!(z.zone(net).name, "net");
        assert_eq!(z.iface(ifc).physical, "eth0");
        assert!(z.zone(net).interfaces.contains("NET_IF"));
        assert!(z.iface(ifc).zones.contains("net"));
        assert_eq!(z.iface(ifc).zone, "net");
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
            let mut zm = ZoneModel::default();
            let r = determine_zones(&mut c, &mut zm).and_then(|_| validate_interfaces_file(&mut c, &mut zm));
            let e = r.expect_err(msg).to_string();
            assert!(e.contains(msg), "{} not in {}", msg, e);
        }
    }

    /// A loopback zone on the loopback interface: the `routeback` set by
    /// default does not count as given, an option given in OPTIONS is still
    /// refused (naming the interface), and the zone gets the interface.
    #[test]
    fn loopback_zone_on_lo() {
        let run = |interfaces: &str| {
            let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nlb loopback\nnet ip\n"), ("interfaces", &format!("?FORMAT 2\n{}", interfaces))]);
            let mut zm = ZoneModel::default();
            determine_zones(&mut c, &mut zm).unwrap();
            validate_interfaces_file(&mut c, &mut zm).map(|_| zm).map_err(|e| e.to_string())
        };
        for ok in ["lb lo\nnet eth0\n", "lb lo -\nnet eth0\n", "lb lo tcpflags=0\nnet eth0\n", "net eth0\nlb LO physical=lo\n"] {
            let zm = run(ok).unwrap_or_else(|e| panic!("{}: {}", ok, e));
            let lo = zm.lookup("lo").unwrap();
            assert_eq!(lo.opt("loopback"), 1, "{}", ok);
            assert_eq!(lo.opt("routeback"), 0, "{}", ok);
            assert_eq!(zm.loopback_interface, "lo", "{}", ok);
            assert_eq!(zm.loopback_zones, vec!["lb"], "{}", ok);
            assert!(zm.zones["lb"].interfaces.contains(&lo.name), "{}", ok);
        }
        for (bad, msg) in [
            ("lb lo routeback\nnet eth0\n", "The 'lo' interface may not specify the 'routeback' option"),
            ("lb lo routeback=0\nnet eth0\n", "The 'lo' interface may not specify the 'routeback' option"),
            ("lb lo dhcp\nnet eth0\n", "The 'lo' interface may not specify the 'dhcp' option"),
            ("lb lo nosmurfs\nnet eth0\n", "The 'lo' interface may not specify the 'nosmurfs' option"),
            ("net eth0\nlb LO physical=lo,sfilter=10.0.0.0/8\n", "The 'lo' interface may not specify the 'sfilter' option"),
            ("net lo\nlb eth0\n", "Only a loopback zone may be assigned to 'lo'"),
            ("lb eth0\nnet eth1\n", "A loopback zone may only be assigned to the loopback interface"),
        ] {
            let e = run(bad).map(|_| ()).expect_err(bad);
            assert!(e.contains(msg) && e.contains("interfaces:"), "{}: {}", bad, e);
        }
    }

    #[test]
    fn subzones_are_ordered_first() {
        let (mut c, _d) = ctx_with(Family::Ipv4, &[("zones", "fw firewall\nparent ip\nchild:parent ip\n")]);
        let mut zm = ZoneModel::default();
        determine_zones(&mut c, &mut zm).unwrap();
        assert_eq!(zm.all_zones(), vec!["fw", "child", "parent"]);
    }

    #[test]
    fn var_base_is_unique() {
        let mut z = VarBases::default();
        assert_eq!(z.var_base("eth0"), "eth0");
        assert_eq!(z.var_base("eth0"), "eth0");
        assert_eq!(z.var_base("eth+"), "eth_plus");
        assert_eq!(z.var_base("br0.5"), "br0_5");
        assert!(z.var_base("1x").starts_with("if_1x_"));
    }
}
