// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Multi-ISP support: the providers, rtrules (route_rules) and routes files,
//! optional interfaces as pseudo-providers, route marking and SAME stickiness
//! (Perl: Providers.pm).
//!
//! Perl writes the provider functions into the script while it reads the
//! providers file (right after the common rules), and the body of
//! `setup_routing_and_traffic_shaping()` after the rules. The port does the same
//! work at the same points of the pipeline and keeps the text in two writers
//! (`ProvState::functions` and `ProvState::routing`) that the script generator
//! splices in.

use crate::chains::{names, ChainId, Jump, Match, Table, To, DONT_DELETE, DONT_MOVE, DONT_OPTIMIZE};
use crate::config::columns::{split_line, split_list, split_list1, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::{ErrorKind, Result};
use crate::domatch::{in_hex, numeric_value, re};
use crate::family::Family;
use crate::script::writer::Writer;
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap};

pub const LOCAL_TABLE: i64 = 255;
pub const MAIN_TABLE: i64 = 254;
pub const DEFAULT_TABLE: i64 = 253;
pub const BALANCE_TABLE: i64 = 250;
pub const UNSPEC_TABLE: i64 = 0;

const ROUTEMARKED_SHARED: u8 = 1;
const ROUTEMARKED_UNSHARED: u8 = 2;

/// One entry of the provider table (Perl: `%providers`).
#[derive(Debug, Clone, Default)]
pub struct Provider {
    pub name: String,
    pub number: i64,
    /// Name or number, depending on USE_RT_NAMES.
    pub id: String,
    /// The MARK column as written (`-` when none).
    pub rawmark: String,
    /// The mark in hex, or `0`.
    pub mark: String,
    pub interface: String,
    pub physical: String,
    pub optional: bool,
    pub wildcard: bool,
    pub gateway: String,
    pub gatewaycase: String,
    pub shared: bool,
    pub default: i64,
    pub copy: String,
    pub balance: u64,
    pub pref: Option<i64>,
    pub mtu: String,
    pub noautosrc: bool,
    pub track: bool,
    pub loose: bool,
    pub duplicate: String,
    pub address: Option<String>,
    pub mac: String,
    pub local: bool,
    pub tproxy: bool,
    /// `load=` as `%1.8f`, empty when not given.
    pub load: String,
    pub pseudo: bool,
    pub what: &'static str,
    pub hostroute: bool,
    pub rules: Vec<String>,
    pub persistent_rules: Vec<String>,
    pub routes: Vec<String>,
    pub persistent_routes: Vec<String>,
    pub routedests: BTreeSet<String>,
    pub persistent: bool,
}

/// Providers.pm package state.
#[derive(Debug, Default)]
pub struct ProvState {
    /// All providers, including the builtin tables (local, main, default, balance, unspec).
    pub table: IndexMap<String, Provider>,
    /// Declared providers and pseudo-providers, in order (Perl: `@providers`).
    pub order: Vec<String>,
    pub routemarked_providers: Vec<String>,
    pub routemarked_interfaces: Vec<String>,
    routemarked_map: HashMap<String, u8>,
    /// Interface -> non-shared provider (Perl: `%provider_interfaces`).
    pub provider_interfaces: IndexMap<String, String>,
    pub load_providers: Vec<String>,
    balancing: bool,
    fallback: bool,
    balanced_providers: u32,
    fallback_providers: u32,
    metrics: bool,
    first_default_route: bool,
    first_fallback_route: bool,
    maxload: f64,
    tproxies: u32,
    lastmark: u64,
    /// Number of real providers (Perl: `$providers`).
    pub providers: u32,
    pub pseudoproviders: u32,
    /// The `gateway` interface option set by the providers file, keyed by the
    /// interfaces-table name it was set on.
    pub iface_gateway: HashMap<String, String>,
    /// Script text written while the tc and providers files are read.
    pub functions: Writer,
    /// Body of `setup_routing_and_traffic_shaping()`.
    pub routing: Writer,
}

impl ProvState {
    pub fn new() -> ProvState {
        let mut s = ProvState { first_default_route: true, first_fallback_route: true, ..Default::default() };
        for (n, num) in [("local", LOCAL_TABLE), ("main", MAIN_TABLE), ("default", DEFAULT_TABLE), ("balance", BALANCE_TABLE), ("unspec", UNSPEC_TABLE)] {
            s.table.insert(n.to_string(), Provider { name: n.into(), number: num, mark: "0".into(), id: num.to_string(), ..Default::default() });
        }
        let mut r = Writer::new();
        r.push_indent();
        s.routing = r;
        s
    }
}

/// Perl's `in_hex` on a string: kept when it already starts with `0x`,
/// otherwise the (decimal) numeric value of the string in hex.
pub fn in_hex_str(s: &str) -> String {
    if s.starts_with("0x") {
        return s.to_string();
    }
    let digits: String = s.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
    in_hex(digits.parse::<u64>().unwrap_or(0))
}

/// Perl's default number formatting (`%.15g`).
pub fn perl_num(f: f64) -> String {
    if f == f.trunc() && f.abs() < 1e15 {
        return format!("{}", f as i64);
    }
    let digits = 15 - (f.abs().log10().floor() as i32) - 1;
    let s = format!("{:.*}", digits.max(0) as usize, f);
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

fn allip(family: Family) -> &'static str {
    family.allip()
}

impl Ctx {
    fn prov_err(&self, msg: impl Into<String>) -> crate::diag::Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    fn require_mangle_cap(&self, cap: &str, desc: &str, singular: bool) -> Result<()> {
        self.conf.require_mangle_capability(&self.caps, cap, desc, singular).map_err(|e| e.locate(self.location.as_ref()))
    }

    /// Perl: Zones.pm::set_interface_option($interface, 'gateway', ...)
    fn set_interface_gateway(&mut self, interface: &str, value: &str) {
        let key = self.zones.lookup(interface).map(|i| i.name.clone()).unwrap_or_else(|| interface.to_string());
        self.prov.iface_gateway.insert(key, value.to_string());
    }

    /// The `gateway` option of an interface given by any name (Perl: get_interface_option($i, 'gateway')).
    pub fn interface_gateway_option(&self, interface: &str) -> Option<String> {
        let key = match self.zones.lookup(interface) {
            Some(i) => i.name.clone(),
            None if self.prov.iface_gateway.contains_key(interface) => interface.to_string(),
            None => self.zones.known_interface(interface)?.name,
        };
        self.prov.iface_gateway.get(&key).cloned()
    }

    /// Perl: Providers.pm::lookup_provider
    fn lookup_provider(&self, provider: &str) -> Option<String> {
        if self.prov.table.contains_key(provider) {
            return Some(provider.to_string());
        }
        let n = numeric_value(provider)? as i64;
        self.prov.table.values().find(|p| p.number == n).map(|p| p.name.clone())
    }

    /// The provider named or numbered in an rtrules/routes entry.
    fn find_provider_by_name_or_number(&self, provider: &str) -> Result<String> {
        if self.prov.table.contains_key(provider) {
            return Ok(provider.to_string());
        }
        if re(r"^(0x[a-f0-9]+|0[0-7]*|[0-9]*)$").is_match(&provider.to_lowercase()) {
            let n = numeric_value(provider).map(|v| v as i64);
            if let Some(p) = self.prov.table.values().find(|p| Some(p.number) == n || (n.is_none() && p.number == 0)) {
                return Ok(p.name.clone());
            }
        }
        Err(self.err(ErrorKind::Undefined, format!("Unknown provider ({})", provider)))
    }

    /// Look up a provider; returns its realm (its number) if it is a shared provider, else 0.
    // Perl: Providers.pm::provider_realm
    pub fn provider_realm(&self, provider: &str) -> Result<i64> {
        let p = match self.prov.table.get(provider) {
            Some(p) => p,
            None => {
                if !re(r"^(0x[a-f0-9]+|0[0-7]*|[0-9]*)$").is_match(provider) {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown provider ({})", provider)));
                }
                let n = numeric_value(provider).map(|v| v as i64).unwrap_or(0);
                match self.prov.table.values().find(|p| p.number == n) {
                    Some(p) => p,
                    None => return Err(self.err(ErrorKind::Undefined, format!("Unknown provider ({})", provider))),
                }
            }
        };
        Ok(if p.shared { p.number } else { 0 })
    }

    // Perl: Providers.pm::have_providers
    pub fn have_providers(&self) -> bool {
        self.prov.providers > 0
    }

    /// One providers-file entry (or a pseudo-provider for an optional interface).
    /// Returns false when a pseudo-provider is skipped (wildcard interface).
    // Perl: Providers.pm::process_a_provider
    fn process_a_provider(&mut self, pseudo: bool, cols: &[String]) -> Result<bool> {
        let (mut table, mut number_s, mut mark, duplicate, interface_col, gateway_col, options, copy) =
            (cols[0].clone(), cols[1].clone(), cols[2].clone(), cols[3].clone(), cols[4].clone(), cols[5].clone(), cols[6].clone(), cols[7].clone());
        if self.prov.table.contains_key(&table) {
            return Err(self.prov_err(format!("Duplicate provider ({})", table)));
        }
        if table == "-" {
            return Err(self.err(ErrorKind::Missing, "NAME must be specified"));
        }
        let number: i64;
        if !pseudo {
            if !re(r"^[A-Za-z]\w*$").is_match(&table) {
                return Err(self.prov_err(format!("Invalid Provider Name ({})", table)));
            }
            if number_s == "-" {
                return Err(self.err(ErrorKind::Missing, "NUMBER must be specified"));
            }
            let Some(num) = numeric_value(&number_s) else { return Err(self.prov_err(format!("Invalid Provider number ({})", number_s))) };
            number = num as i64;
            number_s = number.to_string();
            if self.prov.table.values().any(|p| p.number == number) {
                return Err(self.prov_err(format!("Duplicate provider number ({})", number)));
            }
        } else {
            number = number_s.parse().unwrap_or(0);
        }
        if interface_col == "-" {
            return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
        }
        let (mut interface, mut address) = match interface_col.split_once(':') {
            Some((i, a)) => (i.to_string(), Some(a.to_string())),
            None => (interface_col.clone(), None),
        };
        let mut shared = false;
        let mut noautosrc = false;
        let mut mac = String::new();
        if let Some(a) = &address {
            self.ipctx().validate_address(a, false).map_err(|e| e.locate(self.location.as_ref()))?;
            shared = true;
            self.require_capability("REALM_MATCH", "Configuring multiple providers through one interface", true)?;
        }
        let Some(iref) = self.zones.known_interface(&interface) else { return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", interface))) };
        if !self.zones.port_to_bridge(&interface).is_empty() {
            return Err(self.prov_err(format!("A bridge port ({}) may not be configured as a provider interface", interface)));
        }
        let physical;
        if interface == iref.name {
            physical = iref.physical.clone();
        } else {
            physical = interface.clone();
            if !iref.wildcard {
                interface = iref.name.clone();
            }
        }
        if physical.ends_with('+') {
            if pseudo {
                return Ok(false);
            }
            return Err(self.prov_err(format!("Wildcard interfaces ({}) may not be used as provider interfaces", physical)));
        }

        let mut gateway = gateway_col.clone();
        let gatewaycase;
        let gw = gateway.to_lowercase();
        if gw == "detect" {
            if shared {
                return Err(self.prov_err("Configuring multiple providers through one interface requires an explicit gateway"));
            }
            gateway = self.get_interface_gateway_p(&interface, false, &number_s)?;
            gatewaycase = "detect";
            self.set_interface_gateway(&interface, "detect");
        } else if gw == "none" {
            if shared {
                return Err(self.prov_err("Configuring multiple providers through one interface requires a gateway"));
            }
            gatewaycase = "none";
            gateway = String::new();
            self.set_interface_gateway(&interface, "none");
        } else if !gateway.is_empty() && gateway != "-" {
            let list = crate::chains::expand::split_host_list(&gateway, false).map_err(|e| e.locate(self.location.as_ref()))?;
            gateway = list.first().cloned().unwrap_or_default();
            let m = list.get(1).cloned();
            if self.family == Family::Ipv6 {
                if let Some(c) = re(r"^\[(.+)\]$").captures(&gateway) {
                    gateway = c[1].to_string();
                }
            }
            self.ipctx().validate_address(&gateway, false).map_err(|e| e.locate(self.location.as_ref()))?;
            if let Some(m) = m {
                let mut m = m.replace('-', ":");
                if let Some(r) = m.strip_prefix('~') {
                    m = r.to_string();
                }
                if !re(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$").is_match(&m) {
                    return Err(self.prov_err(format!("Invalid MAC address ({})", m)));
                }
                mac = m;
            }
            gatewaycase = "specified";
            let g = gateway.clone();
            self.set_interface_gateway(&interface, &g);
        } else {
            gatewaycase = "omitted";
            if shared {
                return Err(self.prov_err("Configuring multiple providers through one interface requires a gateway"));
            }
            gateway = String::new();
            self.set_interface_gateway(&interface, if pseudo { "detect" } else { "omitted" });
        }

        let (mut loose, mut track, mut balance, mut default, mut default_balance, mut optional, mut mtu, mut tproxy, mut local, mut load, what, mut hostroute, mut persistent);
        if pseudo {
            (loose, track, balance, default, default_balance, optional, mtu, tproxy, local, load, what, hostroute, persistent) = (false, false, 0u64, 0i64, 0u64, true, String::new(), false, false, String::new(), "interface", false, false);
        } else {
            let opt = self.zones.known_interface(&interface).is_some_and(|i| i.opt("optional") != 0) && self.zones.lookup(&interface).is_some();
            (loose, track, balance, default, default_balance, optional, mtu, tproxy, local, load, what, hostroute, persistent) =
                (false, self.conf.flag("TRACK_PROVIDERS"), 0u64, 0i64, if self.conf.flag("BALANCE_PROVIDERS") { 1 } else { 0 }, opt, String::new(), false, false, String::new(), "provider", true, false);
        }
        let mut loadval = 0f64;
        if options != "-" {
            for option in split_list(&options, "option").map_err(|e| e.locate(self.location.as_ref()))? {
                let none_err = |ctx: &Ctx, o: &str| ctx.prov_err(format!("'{}' may not be specified when GATEWAY is 'none'", o));
                if option == "track" {
                    self.require_mangle_cap("MANGLE_ENABLED", "The 'track' option", true)?;
                    track = true;
                } else if option == "notrack" {
                    track = false;
                } else if let Some(c) = re(r"^balance=(\d+)$").captures(&option) {
                    if gatewaycase == "none" {
                        return Err(none_err(self, "balance"));
                    }
                    let v: u64 = c[1].parse().unwrap_or(0);
                    if v == 0 {
                        return Err(self.prov_err("The balance setting must be non-zero"));
                    }
                    balance = v;
                } else if option == "balance" || option == "primary" {
                    if gatewaycase == "none" {
                        return Err(none_err(self, &option));
                    }
                    balance = 1;
                } else if option == "loose" {
                    loose = true;
                    default_balance = 0;
                } else if option == "optional" {
                    if !shared {
                        self.warn("The 'optional' provider option is deprecated - use the 'optional' interface option instead");
                        if let Some(i) = self.zones.interfaces.get_mut(&interface) {
                            i.options.insert("optional".into(), 1);
                        }
                    }
                    optional = true;
                } else if let Some(c) = re(r"^src=(.*)$").captures(&option) {
                    if shared {
                        return Err(self.prov_err("OPTION 'src' not allowed on shared interface"));
                    }
                    let a = self.ipctx().validate_address(&c[1], true).map_err(|e| e.locate(self.location.as_ref()))?;
                    address = a.into_iter().next();
                } else if let Some(c) = re(r"^mtu=(\d+)$").captures(&option) {
                    mtu = format!("mtu {} ", &c[1]);
                } else if let Some(c) = re(r"^fallback=(\d+)$").captures(&option) {
                    if gatewaycase == "none" {
                        return Err(none_err(self, "fallback"));
                    }
                    default = c[1].parse().unwrap_or(0);
                    default_balance = 0;
                    if default == 0 {
                        return Err(self.prov_err("fallback must be non-zero"));
                    }
                } else if option == "fallback" {
                    if gatewaycase == "none" {
                        return Err(none_err(self, "fallback"));
                    }
                    default = -1;
                    default_balance = 0;
                } else if option == "local" || option == "tproxy" {
                    if option == "local" {
                        self.warn("The 'local' provider option is deprecated in favor of 'tproxy'");
                        local = true;
                    }
                    tproxy = true;
                    if self.conf.flag("TRACK_PROVIDERS") {
                        track = false;
                    }
                    if self.conf.flag("USE_DEFAULT_RT") {
                        default_balance = 0;
                    }
                } else if let Some(c) = re(r"^load=(0?\.\d{1,8})").captures(&option) {
                    if gatewaycase == "none" {
                        return Err(none_err(self, "fallback"));
                    }
                    let v: f64 = format!("0{}", &c[1]).parse().unwrap_or(0.0);
                    load = format!("{:1.8}", v);
                    loadval = load.parse().unwrap_or(0.0);
                    self.require_capability("STATISTIC_MATCH", &format!("load={}", &c[1]), true)?;
                } else if option == "autosrc" {
                    noautosrc = false;
                } else if option == "noautosrc" {
                    noautosrc = true;
                } else if option == "hostroute" {
                    hostroute = true;
                } else if option == "nohostroute" {
                    hostroute = false;
                } else if option == "persistent" {
                    if self.conf.flag("RESTORE_DEFAULT_ROUTE") {
                        self.warn("When RESTORE_DEFAULT_ROUTE=Yes, the 'persistent' option may not work as expected");
                    }
                    persistent = true;
                } else {
                    return Err(self.prov_err(format!("Invalid option ({})", option)));
                }
            }
        }
        if balance != 0 {
            if default != 0 {
                return Err(self.prov_err("The 'balance' and 'fallback' options are mutually exclusive"));
            }
            self.prov.balanced_providers += 1;
        } else if default != 0 {
            self.prov.fallback_providers += 1;
        }
        if !load.is_empty() {
            if balance > 1 {
                return Err(self.prov_err("The 'balance=<weight>' and 'load=<load-factor>' options are mutually exclusive"));
            }
            if default > 1 {
                return Err(self.prov_err("The 'fallback=<weight>' and 'load=<load-factor>' options are mutually exclusive"));
            }
            self.prov.maxload += loadval;
        }
        if !tproxy && self.zones.interface_zones(&interface).is_empty() {
            return Err(self.prov_err("A provider interface must have at least one associated zone"));
        }
        if shared && optional {
            return Err(self.prov_err("An interface supporting multiple providers may not be optional"));
        }
        if !pseudo {
            if local {
                if gatewaycase != "omitted" {
                    return Err(self.prov_err("GATEWAY not valid with 'local' provider"));
                }
                if track {
                    return Err(self.prov_err("'track' not valid with 'local'"));
                }
                if duplicate != "-" {
                    return Err(self.prov_err("DUPLICATE not valid with 'local'"));
                }
                if persistent {
                    return Err(self.prov_err("'persistent' is not valid with 'local"));
                }
            } else if tproxy {
                let t = self.prov.tproxies;
                self.prov.tproxies += 1;
                if t > 0 {
                    return Err(self.prov_err("Only one 'tproxy' provider is allowed"));
                }
                if gatewaycase != "omitted" {
                    return Err(self.prov_err("GATEWAY not valid with 'tproxy' provider"));
                }
                if track {
                    return Err(self.prov_err("'track' not valid with 'tproxy'"));
                }
                if duplicate != "-" {
                    return Err(self.prov_err("DUPLICATE not valid with 'tproxy'"));
                }
                if mark != "-" {
                    return Err(self.prov_err("MARK not allowed with 'tproxy'"));
                }
                if persistent {
                    return Err(self.prov_err("'persistent' is not valid with 'tproxy"));
                }
                mark = self.conf.globals.tproxy_mark.to_string();
            } else {
                let rf = self.conf.str("ROUTE_FILTER") == "on";
                if rf || self.zones.known_interface(&interface).is_some_and(|i| i.options.contains_key("routefilter")) {
                    if self.conf.flag("USE_DEFAULT_RT") {
                        return Err(self.prov_err(if rf {
                            "There may be no providers when ROUTE_FILTER=Yes and USE_DEFAULT_RT=Yes"
                        } else {
                            "Providers interfaces may not specify 'routefilter' when USE_DEFAULT_RT=Yes"
                        }));
                    } else if balance == 0 {
                        return Err(self.prov_err(if rf {
                            "The 'balance' option is required when ROUTE_FILTER=Yes"
                        } else {
                            "Provider interfaces may not specify 'routefilter' without 'balance' or 'primary'"
                        }));
                    }
                }
            }
        }

        let mut val: u64 = 0;
        let mut pref = None;
        if mark == "-" && track {
            self.prov.lastmark += 1u64 << self.conf.num("PROVIDER_OFFSET");
            mark = self.prov.lastmark.to_string();
        }
        if mark != "-" {
            self.require_mangle_cap("MANGLE_ENABLED", "Provider marks", false)?;
            if tproxy && !local {
                val = self.conf.globals.tproxy_mark;
                pref = Some(1);
            } else {
                match numeric_value(&mark) {
                    Some(v) if v != 0 => val = v,
                    _ => return Err(self.prov_err(format!("Invalid Mark Value ({})", mark))),
                }
                self.verify_mark(&mark)?;
                if val & self.conf.globals.provider_mask != val {
                    return Err(self.prov_err(format!("Invalid Mark Value ({})", mark)));
                }
                if self.conf.num("PROVIDER_BITS") == 0 {
                    return Err(self.prov_err("Provider MARK may not be specified when PROVIDER_BITS=0"));
                }
                if self.prov.table.values().any(|p| numeric_value(&p.mark) == Some(val)) {
                    return Err(self.prov_err(format!("Duplicate mark value ({})", mark)));
                }
                self.prov.lastmark = val;
                pref = Some(10000 + number - 1);
            }
        }
        if !(loose || pseudo) {
            if self.zones.known_interface(&interface).is_some_and(|i| i.opt("proxyarp") != 0) {
                self.warn("The 'proxyarp' option is dangerous when specified on a Provider interface");
            }
            if self.zones.known_interface(&interface).is_some_and(|i| i.opt("proxyndp") != 0) {
                self.warn("The 'proxyndp' option is dangerous when specified on a Provider interface");
            }
        }
        if balance == 0 && gatewaycase != "none" {
            balance = default_balance;
        }
        if let Some(p) = self.prov.provider_interfaces.get(&interface) {
            return Err(self.prov_err(format!("Interface {} is already associated with non-shared provider {}", interface, p)));
        }
        if duplicate != "-" {
            if self.conf.flag("USE_DEFAULT_RT") {
                return Err(self.prov_err("The DUPLICATE column must be empty when USE_DEFAULT_RT=Yes"));
            }
            let p = self.lookup_provider(&duplicate).and_then(|n| self.prov.table.get(&n).cloned());
            let n = p.as_ref().map(|p| p.number).unwrap_or(0);
            if !(n != 0 && (n == MAIN_TABLE || n < BALANCE_TABLE)) {
                self.warn(&format!("Unknown routing table ({})", duplicate));
            }
            if p.is_some_and(|p| p.optional) {
                self.warn(&format!("An optional provider ({}) is listed in the DUPLICATE column - enable and disable will not work correctly on that provider", duplicate));
            }
        } else if copy != "-" {
            if self.conf.flag("USE_DEFAULT_RT") {
                return Err(self.prov_err("The COPY column must be empty when USE_DEFAULT_RT=Yes"));
            }
            if copy != "none" {
                return Err(self.prov_err("A non-empty COPY column requires that a routing table be specified in the DUPLICATE column"));
            }
        }
        if persistent && !optional {
            self.warn(&format!("Provider {} is not optional -- the 'persistent' option is ignored", table));
            persistent = false;
        }
        let id = if self.conf.flag("USE_RT_NAMES") { table.clone() } else { number.to_string() };
        let p = Provider {
            name: table.clone(),
            number,
            id,
            rawmark: mark.clone(),
            mark: if val != 0 { in_hex(val) } else { "0".into() },
            interface: interface.clone(),
            physical,
            optional,
            wildcard: iref.wildcard,
            gateway,
            gatewaycase: gatewaycase.into(),
            shared,
            default,
            copy,
            balance,
            pref,
            mtu,
            noautosrc,
            track,
            loose,
            duplicate,
            address,
            mac,
            local,
            tproxy,
            load: load.clone(),
            pseudo,
            what,
            hostroute,
            persistent,
            ..Default::default()
        };
        self.prov.table.insert(table.clone(), p);
        if !shared {
            self.prov.provider_interfaces.insert(interface.clone(), table.clone());
        }
        if track {
            match self.prov.routemarked_map.get(&interface) {
                Some(&v) => {
                    if v == ROUTEMARKED_UNSHARED {
                        return Err(self.prov_err(format!("Interface {} is tracked through an earlier provider", interface)));
                    }
                    if !shared {
                        return Err(self.prov_err("Multiple providers through the same interface must have their IP address specified in the INTERFACES column"));
                    }
                }
                None => {
                    self.prov.routemarked_map.insert(interface.clone(), if shared { ROUTEMARKED_SHARED } else { ROUTEMARKED_UNSHARED });
                    self.prov.routemarked_interfaces.push(interface.clone());
                }
            }
            self.prov.routemarked_providers.push(table.clone());
        }
        if !load.is_empty() {
            self.prov.load_providers.push(table.clone());
        }
        self.prov.order.push(std::mem::take(&mut table));
        Ok(true)
    }

    fn balance_default_route(&mut self, w: &mut Writer, weight: u64, gateway: &str, interface: &str, realm: &str) {
        self.prov.balancing = true;
        w.emit("");
        if self.prov.first_default_route {
            if self.prov.balanced_providers == 1 {
                if !gateway.is_empty() {
                    w.emit(&format!("DEFAULT_ROUTE=\"via {} dev {} {}\"", gateway, interface, realm));
                } else {
                    w.emit(&format!("DEFAULT_ROUTE=\"dev {} {}\"", interface, realm));
                }
            } else if !gateway.is_empty() {
                w.emit(&format!("DEFAULT_ROUTE=\"nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
            } else {
                w.emit(&format!("DEFAULT_ROUTE=\"nexthop dev {} weight {} {}\"", interface, weight, realm));
            }
            self.prov.first_default_route = false;
        } else if !gateway.is_empty() {
            w.emit(&format!("DEFAULT_ROUTE=\"$DEFAULT_ROUTE nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
        } else {
            w.emit(&format!("DEFAULT_ROUTE=\"$DEFAULT_ROUTE nexthop dev {} weight {} {}\"", interface, weight, realm));
        }
    }

    fn balance_fallback_route(&mut self, w: &mut Writer, weight: i64, gateway: &str, interface: &str, realm: &str) {
        self.prov.fallback = true;
        w.emit("");
        if self.prov.first_fallback_route {
            if self.prov.fallback_providers == 1 {
                if !gateway.is_empty() {
                    w.emit(&format!("FALLBACK_ROUTE=\"via {} dev {} {}\"", gateway, interface, realm));
                } else {
                    w.emit(&format!("FALLBACK_ROUTE=\"dev {} {}\"", interface, realm));
                }
            } else if !gateway.is_empty() {
                w.emit(&format!("FALLBACK_ROUTE=\"nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
            } else {
                w.emit(&format!("FALLBACK_ROUTE=\"nexthop dev {} weight {} {}\"", interface, weight, realm));
            }
            self.prov.first_fallback_route = false;
        } else if !gateway.is_empty() {
            w.emit(&format!("FALLBACK_ROUTE=\"$FALLBACK_ROUTE nexthop via {} dev {} weight {} {}\"", gateway, interface, weight, realm));
        } else {
            w.emit(&format!("FALLBACK_ROUTE=\"$FALLBACK_ROUTE nexthop dev {} weight {} {}\"", interface, weight, realm));
        }
    }

    // Perl: Providers.pm::start_provider
    fn start_provider(&self, w: &mut Writer, what: &str, table: &str, number: i64, id: &str, test: &str) {
        w.emit(&format!("\n#\n# Add {} {} ({})\n#", what, table, number));
        if number >= 0 {
            w.emit(&format!("start_provider_{}() {{", table));
        } else {
            w.emit(&format!("start_interface_{}() {{", table));
        }
        w.push_indent();
        w.emit(test);
        w.push_indent();
        if number >= 0 {
            w.emit(&format!("qt ip -{} route flush table {}", self.family.number(), id));
            w.emit(&format!("echo \"$IP -{} route flush table {} > /dev/null 2>&1\" > ${{VARDIR}}/undo_{}_routing", self.family.number(), id, table));
        } else {
            w.emit(&format!("> ${{VARDIR}}/undo_{}_routing", table));
        }
    }

    // Perl: Providers.pm::copy_table
    fn copy_table(&self, w: &mut Writer, duplicate: &str, number: i64, realm: &str) {
        let f = self.family.number();
        let filter = if self.family == Family::Ipv6 { "grep -vF ' cache ' | sed 's/ via :: / /' | " } else { "" };
        w.emit("");
        if !realm.is_empty() {
            w.emit(&format!("$IP -{} -o route show table {} | sed -r 's/ realm [[:alnum:]_]+//' | {}while read net route; do", f, duplicate, filter));
        } else {
            w.emit(&format!("$IP -{} -o route show table {} | {}while read net route; do", f, duplicate, filter));
        }
        w.emit_all(&["    case $net in", "        default)", "            ;;", "        *)"]);
        let skip = if self.family == Family::Ipv4 { "255.255.255.255*)" } else { "fe80:*)" };
        w.emit_all(&[
            "            case $net in",
            &format!("                {}", skip),
            "                    ;;",
            "                *)",
            &format!("                    run_ip route add table {} $net $route {}", number, realm),
            "                    ;;",
            "            esac",
        ]);
        w.emit_all(&["            ;;", "    esac", "done\n"]);
    }

    // Perl: Providers.pm::copy_and_edit_table
    fn copy_and_edit_table(&self, w: &mut Writer, duplicate: &str, id: &str, copy: &str, realm: &str) -> Result<()> {
        let f = self.family.number();
        let filter = if self.family == Family::Ipv6 { "grep -vF ' cache ' | sed 's/ via :: / /' | " } else { "" };
        let mut copied = BTreeSet::new();
        let mut cp = Vec::new();
        let mut bup = Vec::new();
        for c in copy.split(',') {
            if copied.insert(c.to_string()) {
                if self.zones.known_interface(c).is_some() {
                    cp.push(c.to_string());
                } else if matches!(c, "blackhole" | "unreachable" | "prohibit") {
                    bup.push(c.to_string());
                } else {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown interface ({})", c)));
                }
            }
        }
        let bup_copy = bup.join("|");
        let copy = cp.iter().map(|c| self.zones.known_interface(c).map(|i| i.physical).unwrap_or_else(|| c.clone())).collect::<Vec<_>>().join("|").replace('+', "*");
        w.emit("");
        if !realm.is_empty() {
            w.emit(&format!("$IP -{} -o route show table {} | sed -r 's/ realm [[:alnum:]_]+//' | {}while read net route; do", f, duplicate, filter));
        } else {
            w.emit(&format!("$IP -{} -o route show table {} | {}while read net route; do", f, duplicate, filter));
        }
        w.emit_all(&["    case $net in", "        default)", "            ;;"]);
        if !bup_copy.is_empty() {
            w.emit_all(&[&format!("        {})", bup_copy), &format!("            run_ip route add table {} $net $route {}", id, realm), "            ;;"]);
        }
        w.emit_all(&["        *)", "            case $(find_device $route) in", &format!("                {})", copy)]);
        let skip = if self.family == Family::Ipv4 { "255.255.255.255*)" } else { "fe80:*)" };
        w.emit_all(&[
            "                    case $net in",
            &format!("                        {}", skip),
            "                            ;;",
            "                        *)",
            &format!("                            run_ip route add table {} $net $route {}", id, realm),
            "                            ;;",
            "                    esac",
        ]);
        w.emit_all(&["                    ;;", "            esac", "            ;;", "    esac", "done\n"]);
        Ok(())
    }

    /// The `/proc` settings of an interface, applied when it is enabled.
    // Perl: Proc.pm::setup_interface_proc
    fn setup_interface_proc(&self, w: &mut Writer, interface: &str) {
        let Some(i) = self.zones.known_interface(interface) else { return };
        let physical = i.physical.clone();
        let mut emitted = Vec::new();
        for (opt, file) in [
            ("arp_filter", "/proc/sys/net/ipv4/conf/P/arp_filter"),
            ("arp_ignore", "/proc/sys/net/ipv4/conf/P/arp_ignore"),
            ("routefilter", "/proc/sys/net/ipv4/conf/P/rp_filter"),
            ("logmartians", "/proc/sys/net/ipv4/conf/P/log_martians"),
            ("sourceroute", "/proc/sys/net/ipv4/conf/P/accept_source_route"),
            ("forward", "/proc/sys/net/ipv6/conf/P/forwarding"),
        ] {
            if let Some(v) = i.options.get(opt) {
                emitted.push(format!("echo {} > {}", v, file.replace("/P/", &format!("/{}/", physical))));
            }
        }
        if let Some(v) = i.options.get("accept_ra") {
            emitted.push(format!("if [ -f /proc/sys/net/ipv6/conf/{}/accept_ra ]; then", physical));
            emitted.push(format!("    echo {} > /proc/sys/net/ipv6/conf/{}/accept_ra", v, physical));
            emitted.push("fi".into());
        }
        if !emitted.is_empty() {
            w.emit("if [ $COMMAND = enable ]; then");
            w.push_indent();
            for e in &emitted {
                w.emit(e);
            }
            w.pop_indent();
            w.emit("fi\n");
        }
    }

    fn used_address_variable(&self, interface: &str) -> bool {
        let name = self.zones.lookup(interface).map(|i| i.name.clone()).unwrap_or_else(|| interface.to_string());
        self.rt.borrow().used_address.contains(&name)
    }

    fn used_gateway_variable(&self, interface: &str) -> bool {
        let phys = self.zones.known_interface(interface).map(|i| i.physical).unwrap_or_else(|| interface.to_string());
        self.rt.borrow().used_gateway.contains(&phys)
    }

    fn emit_started_message(w: &mut Writer, spaces: &str, level: &str, pseudo: bool, name: &str, number: i64) {
        if pseudo {
            w.emit(&format!("{}progress_message{} \"Optional interface {} Started\"", spaces, level, name));
        } else {
            w.emit(&format!("{}progress_message{} \"Provider {} ({}) Started\"", spaces, level, name, number));
        }
    }

    /// The `start_provider_X()` (and `stop_provider_X()`) functions of a provider.
    // Perl: Providers.pm::add_a_provider
    fn add_a_provider(&mut self, w: &mut Writer, name: &str, tcdevices: &BTreeSet<String>) -> Result<()> {
        let p = self.prov.table[name].clone();
        let f = self.family.number();
        let (table, number, id, mark, interface, physical) = (p.name.as_str(), p.number, p.id.as_str(), p.rawmark.as_str(), p.interface.as_str(), p.physical.as_str());
        let (optional, gateway, gatewaycase, shared, default, balance) = (p.optional, p.gateway.as_str(), p.gatewaycase.as_str(), p.shared, p.default, p.balance);
        let (pref, mtu, noautosrc, loose, duplicate, mut address) = (p.pref, p.mtu.as_str(), p.noautosrc, p.loose, p.duplicate.as_str(), p.address.clone().unwrap_or_default());
        let (local, tproxy, load, pseudo, what, hostroute, persistent) = (p.local, p.tproxy, p.load.as_str(), p.pseudo, p.what, p.hostroute, p.persistent);
        let label = if pseudo { "Optional Interface" } else { "Provider" };
        let dev = self.zones.var_base(physical);
        let base = dev.to_ascii_uppercase();
        let mut realm = String::new();
        let undo = format!("${{VARDIR}}/undo_{}_routing", table);
        let allip = allip(self.family);

        if persistent {
            w.emit_all(&["", "#", &format!("# Persistent {} {} is currently disabled", what, table), "#", &format!("do_persistent_{}_{}() {{", what, table)]);
            w.push_indent();
            w.emit(&format!("if interface_is_up {}; then", physical));
            w.push_indent();
            if gatewaycase == "omitted" {
                if tproxy {
                    w.emit(&format!("run_ip route add local {} dev {} table {}", allip, physical, id));
                } else {
                    w.emit(&format!("run_ip route replace default dev {} table {}", physical, id));
                }
            }
            if !gateway.is_empty() {
                if address.is_empty() {
                    address = self.get_interface_address_p(interface, true);
                }
                w.emit(&format!("[ -z \"{}\" ] && return\n", address));
                if hostroute {
                    w.emit(&format!("run_ip route replace {} src {} dev {} {}", gateway, address, physical, mtu));
                    w.emit(&format!("run_ip route replace {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
                    w.emit(&format!("echo \"$IP route del {} src {} dev {} {} > /dev/null 2>&1\" >> {}", gateway, address, physical, mtu, undo));
                    w.emit(&format!("echo \"$IP route del {} src {} dev {} {}table {} {} > /dev/null 2>&1\" >> {}", gateway, address, physical, mtu, id, realm, undo));
                }
                w.emit(&format!("run_ip route replace default via {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
                w.emit(&format!("echo \"$IP route del default via {} src {} dev {} {}table {} {} > /dev/null 2>&1\"  >> {}", gateway, address, physical, mtu, id, realm, undo));
            }
            if !noautosrc {
                if shared {
                    w.emit(&format!("qt $IP -{} rule del from {}", f, address));
                    w.emit(&format!("run_ip rule add from {} pref 20000 table {}", address, id));
                    w.emit(&format!("echo \"$IP -{} rule del from {} pref 20000> /dev/null 2>&1\" >> {}", f, address, undo));
                } else {
                    w.emit_all(&[
                        "",
                        &format!("find_interface_addresses {} | while read address; do", physical),
                        &format!("    qt $IP -{} rule del from $address", f),
                        &format!("    run_ip rule add from $address pref 20000 table {}", id),
                        &format!("    echo \"$IP -{} rule del from $address pref 20000 > /dev/null 2>&1\" >> {}", f, undo),
                        "    rulenum=$(($rulenum + 1))",
                        "done",
                    ]);
                }
            }
            if !p.persistent_routes.is_empty() {
                w.emit("");
                for r in &p.persistent_routes {
                    w.emit(r);
                }
            }
            if !p.persistent_rules.is_empty() {
                w.emit("");
                for r in &p.persistent_rules {
                    w.emit(r);
                }
            }
            w.pop_indent();
            w.emit_all(&["fi\n", &format!("echo 1 > ${{VARDIR}}/{}_disabled", physical)]);
            w.pop_indent();
            w.emit("}\n");
        }

        if shared {
            let variable = self.get_interface_mac(gateway, interface, table, &p.mac);
            self.prov.table.get_mut(table).unwrap().mac = variable.clone();
            realm = format!("realm {}", number);
            self.start_provider(w, label, table, number, id, &format!("if interface_is_usable {} && [ -n \"{}\" ]; then", physical, variable));
        } else if pseudo {
            self.start_provider(w, label, table, number, id, &format!("if [ -n \"$SW_{}_IS_USABLE\" ]; then", base));
        } else {
            if optional {
                self.start_provider(w, label, table, number, id, &format!("if [ -n \"$SW_{}_IS_USABLE\" ]; then", base));
            } else if gatewaycase == "detect" {
                self.start_provider(w, label, table, number, id, &format!("if interface_is_usable {} && [ -n \"{}\" ]; then", physical, gateway));
            } else {
                self.start_provider(w, label, table, number, id, &format!("if interface_is_usable {}; then", physical));
            }
            self.prov.provider_interfaces.insert(interface.to_string(), table.to_string());
            if gatewaycase == "omitted" {
                if tproxy {
                    w.emit(&format!("run_ip route add local {} dev {} table {}", allip, physical, id));
                } else {
                    w.emit(&format!("run_ip route replace default dev {} table {}", physical, id));
                }
            }
        }

        if !load.is_empty() {
            w.emit(&format!("echo {} > ${{VARDIR}}/{}_load", load, table));
            w.emit(&format!("echo {}/{} > ${{VARDIR}}/{}_mark", in_hex_str(mark), in_hex(self.conf.globals.provider_mask), table));
            w.emit(&format!("echo {} > ${{VARDIR}}/{}_interface", physical, table));
        }
        w.emit_all(&["", &format!("cat <<EOF >> {}", undo)]);
        w.emit_unindented("case \\$COMMAND in");
        w.emit_unindented("    enable|disable)");
        w.emit_unindented("        ;;");
        w.emit_unindented("    *)");
        if !load.is_empty() {
            w.emit_unindented(&format!("        rm -f ${{VARDIR}}/{}_load", physical));
            w.emit_unindented(&format!("        rm -f ${{VARDIR}}/{}_mark", physical));
        }
        w.emit_unindented(&format!("        rm -f ${{VARDIR}}/{}.status\n        ;;\nesac\nEOF", physical));
        self.setup_interface_proc(w, interface);

        if mark != "-" {
            let hexmark = in_hex_str(mark);
            let mask = if self.caps.have("FWMARK_RT_MASK")? {
                format!("/{}", in_hex(if tproxy && !local { self.conf.globals.tproxy_mark } else { self.conf.globals.provider_mask }))
            } else {
                String::new()
            };
            if persistent || self.conf.flag("DELETE_THEN_ADD") {
                w.emit(&format!("qt $IP -{} rule del fwmark {}{}", f, hexmark, mask));
            }
            w.emit(&format!("run_ip rule add fwmark {}{} pref {} table {}", hexmark, mask, pref.unwrap_or(0), id));
            w.emit(&format!("echo \"$IP -{} rule del fwmark {}{} > /dev/null 2>&1\" >> {}", f, hexmark, mask, undo));
        }

        if duplicate != "-" {
            if p.copy == "-" {
                self.copy_table(w, duplicate, number, &realm);
            } else {
                let copy = if p.copy == "none" { interface.to_string() } else { format!("{},{}", interface, p.copy) };
                self.copy_and_edit_table(w, duplicate, id, &copy, &realm)?;
            }
        }

        if !gateway.is_empty() {
            if address.is_empty() {
                address = self.get_interface_address_p(interface, true);
            }
            if hostroute {
                w.emit(&format!("run_ip route replace {} src {} dev {} {}", gateway, address, physical, mtu));
                w.emit(&format!("run_ip route replace {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
            }
            w.emit(&format!("run_ip route replace default via {} src {} dev {} {}table {} {}", gateway, address, physical, mtu, id, realm));
        }

        if balance != 0 {
            self.balance_default_route(w, balance, gateway, physical, &realm);
        } else if default > 0 {
            self.balance_fallback_route(w, default, gateway, physical, &realm);
        } else if default != 0 {
            let did = self.prov.table["default"].id.clone();
            w.emit("");
            if !gateway.is_empty() {
                if hostroute {
                    w.emit(&format!("run_ip route replace {}/32 dev {} table {}", gateway, physical, did));
                }
                w.emit(&format!("run_ip route replace default via {} src {} dev {} table {} metric {}", gateway, address, physical, did, number));
                w.emit(&format!("echo \"$IP -{} route del default via {} table {} > /dev/null 2>&1\" >> {}", f, gateway, did, undo));
                if self.family == Family::Ipv4 {
                    w.emit(&format!("echo \"$IP -4 route del {}/32 dev {} table {} > /dev/null 2>&1\" >> {}", gateway, physical, did, undo));
                }
            } else {
                w.emit(&format!("run_ip route replace default table {} dev {} metric {}", did, physical, number));
                w.emit(&format!("echo \"$IP -{} route del default dev {} table {} > /dev/null 2>&1\" >> {}", f, physical, did, undo));
            }
            if persistent {
                w.emit("g_fallback=Yes");
            }
            self.prov.metrics = true;
        }

        if self.family == Family::Ipv6 {
            let did = self.prov.table["default"].id.clone();
            w.emit_all(&[
                "\n",
                "if ! $IP -6 rule ls | egrep -q \"32767:[[:space:]]+from all lookup (default|253)\"; then",
                &format!("    qt $IP -6 rule add from all table {} prio 32767\n", did),
                "fi",
            ]);
        }

        if !tproxy {
            w.emit("");
            if loose {
                if self.conf.flag("DELETE_THEN_ADD") {
                    w.emit_all(&[&format!("find_interface_addresses {} | while read address; do", physical), &format!("    qt $IP -{} rule del from $address", f), "done"]);
                }
            } else if !noautosrc {
                if shared {
                    if persistent {
                        w.emit_all(&[
                            &format!("if ! egrep -q \"^20000:[[:space:]]+from {} lookup {}\"; then", address, id),
                            &format!("    qt $IP -{} rule del from {} pref 20000", f, address),
                            &format!("    run_ip rule add from {} pref 20000 table {}", address, id),
                            &format!("    echo \"$IP -{} rule del from {} pref 20000> /dev/null 2>&1\" >> {} ", f, address, undo),
                            "fi",
                        ]);
                    } else {
                        if self.conf.flag("DELETE_THEN_ADD") {
                            w.emit(&format!("qt $IP -{} rule del from {}", f, address));
                        }
                        w.emit(&format!("run_ip rule add from {} pref 20000 table {}", address, id));
                        w.emit(&format!("echo \"$IP -{} rule del from {} pref 20000> /dev/null 2>&1\" >> {}", f, address, undo));
                    }
                } else if !pseudo {
                    w.emit(&format!("find_interface_addresses {} | while read address; do", physical));
                    if persistent || self.conf.flag("DELETE_THEN_ADD") {
                        w.emit(&format!("    qt $IP -{} rule del from $address", f));
                    }
                    w.emit_all(&[
                        &format!("    run_ip rule add from $address pref 20000 table {}", id),
                        &format!("    echo \"$IP -{} rule del from $address pref 20000 > /dev/null 2>&1\" >> {}", f, undo),
                        "    rulenum=$(($rulenum + 1))",
                        "done",
                    ]);
                }
            }
        }

        if !p.rules.is_empty() {
            w.emit("");
            for r in &p.rules {
                w.emit(r);
            }
        }
        if !p.routes.is_empty() {
            w.emit("");
            for r in &p.routes {
                w.emit(r);
            }
        }
        w.emit("");
        w.emit(&format!("echo 0 > ${{VARDIR}}/{}.status", physical));
        let tblname = |ctx: &Ctx| -> String {
            let k = if default != 0 {
                "default"
            } else if ctx.conf.flag("USE_DEFAULT_RT") {
                "balance"
            } else {
                "main"
            };
            ctx.prov.table[k].id.clone()
        };
        let mut weight: i64;
        if optional {
            w.emit_all(&["", "if [ $COMMAND = enable ]; then"]);
            w.push_indent();
            if balance != 0 || default > 0 {
                let tbl = tblname(self);
                weight = if balance != 0 { balance as i64 } else { default };
                if !gateway.is_empty() {
                    w.emit(&format!("add_gateway \"nexthop via {} dev {} weight {} {}\" {}", gateway, physical, weight, realm, tbl));
                } else {
                    w.emit(&format!("add_gateway \"nexthop dev {} weight {} {}\" {}", physical, weight, realm, tbl));
                }
            } else {
                weight = 1;
            }
            if !load.is_empty() {
                w.emit(&format!("distribute_load {} {}", perl_num(self.prov.maxload), self.prov.load_providers.join(" ")));
            }
            if !shared && tcdevices.contains(interface) {
                w.emit(&format!("setup_{}_tc", dev));
            }
            w.emit(&format!("rm -f ${{VARDIR}}/{}_disabled", physical));
            if pseudo {
                w.emit(&format!("run_enabled_exit {} {}", physical, interface));
            } else {
                w.emit(&format!("run_enabled_exit {} {} {}", physical, interface, table));
            }
            if !pseudo && self.conf.flag("USE_DEFAULT_RT") && self.conf.flag("RESTORE_DEFAULT_ROUTE") {
                w.emit_all(&[
                    "#",
                    "# We now have a viable default route in the 'default' table so delete any default routes in the main table",
                    "#",
                    &format!("while qt \\$IP -$family route del default table {}; do", MAIN_TABLE),
                    "    true",
                    "done",
                    "",
                ]);
            }
            Self::emit_started_message(w, "", "2", pseudo, table, number);
            let used_addr = self.used_address_variable(interface);
            let used_gw = self.used_gateway_variable(interface);
            if used_addr || used_gw {
                w.emit_all(&[
                    "",
                    "if [ -n \"$g_forcereload\" ]; then",
                    &format!("    progress_message2 \"The IP address or gateway of {} has changed -- forcing reload of the ruleset\"", physical),
                    "    COMMAND=reload",
                    "    detect_configuration",
                    "    define_firewall",
                    "fi",
                ]);
            }
            w.pop_indent();
            if !pseudo {
                w.emit("else");
                w.emit(&format!("    echo {} > ${{VARDIR}}/{}_weight", weight, physical));
                if persistent {
                    w.emit(&format!("    rm -f ${{VARDIR}}/{}_disabled", physical));
                }
                Self::emit_started_message(w, "    ", "", pseudo, table, number);
            }
            w.emit("fi\n");
            if used_addr {
                let variable = self.get_interface_address(interface);
                w.emit(&format!("echo {} > ${{VARDIR}}/{}.address", variable, physical));
            }
            if used_gw {
                let variable = self.get_interface_gateway(interface, false)?;
                w.emit(&format!("echo \"{}\" > ${{VARDIR}}/{}.gateway\n", variable, physical));
            }
        } else {
            w.emit(&format!("progress_message \"Provider {} ({}) Started\"", table, number));
        }
        w.pop_indent();
        w.emit("else");
        w.push_indent();
        w.emit(&format!("echo 1 > ${{VARDIR}}/{}.status", physical));
        if optional {
            if persistent {
                w.emit(&format!("do_persistent_{}_{}\n", what, table));
            }
            if shared {
                w.emit(&format!("error_message \"WARNING: Gateway {} is not reachable -- Provider {} ({}) not Started\"", gateway, table, number));
            } else if pseudo {
                w.emit(&format!("error_message \"WARNING: Optional Interface {} is not usable -- {} not Started\"", physical, table));
            } else {
                w.emit(&format!("error_message \"WARNING: Interface {} is not usable -- Provider {} ({}) not Started\"", physical, table, number));
            }
            if self.used_address_variable(interface) {
                // Perl: interface_address( $interface ) -- the logical name
                let variable = format!("sw_{}_address", self.rt_base(interface)).to_ascii_uppercase();
                w.emit(&format!("\necho ${} > ${{VARDIR}}/{}.address", variable, physical));
            }
            if self.used_gateway_variable(interface) {
                // Perl: interface_gateway( $interface ) -- the logical name
                let variable = format!("sw_{}_gateway", self.rt_base(interface)).to_ascii_uppercase();
                w.emit(&format!("\necho \"${}\" > ${{VARDIR}}/{}.gateway", variable, physical));
            }
        } else if shared {
            w.emit(&format!("fatal_error \"Gateway {} is not reachable -- Provider {} ({}) Cannot be Started\"", gateway, table, number));
        } else {
            w.emit(&format!("fatal_error \"Interface {} is not usable -- Provider {} ({}) Cannot be Started\"", physical, table, number));
        }
        w.pop_indent();
        w.emit("fi");
        w.pop_indent();
        w.emit(&format!("}} # End of start_{}_{}();", what, table));

        if optional {
            w.emit_all(&["", "#", &format!("# Stop {} {}", what, table), "#", &format!("stop_{}_{}() {{", what, table)]);
            w.push_indent();
            w.emit(&format!("if [ -f {} ]; then", undo));
            w.push_indent();
            if balance != 0 || default > 0 {
                let tbl = tblname(self);
                weight = if balance != 0 { balance as i64 } else { default };
                let mut via = if !gateway.is_empty() { format!("via {} dev {}", gateway, physical) } else { format!("dev {}", physical) };
                if weight >= 0 {
                    via.push_str(&format!(" weight {}", weight));
                }
                if !realm.is_empty() {
                    via.push_str(&format!(" {}", realm));
                }
                w.emit(&format!("delete_gateway \"{}\" {} {}", via, tbl, physical));
            }
            w.emit(&format!(". {}", undo));
            if pseudo {
                w.emit(&format!("rm -f {}", undo));
            } else {
                w.emit(&format!("> {}", undo));
            }
            if !load.is_empty() {
                w.emit_all(&["", &format!("distribute_load {} {}", perl_num(self.prov.maxload), self.prov.load_providers.join(" "))]);
            }
            if persistent {
                w.emit_all(&[
                    "",
                    "if [ $COMMAND = disable ]; then",
                    &format!("    do_persistent_{}_{}", what, table),
                    "else",
                    &format!("    echo 1 > ${{VARDIR}}/{}_disabled", physical),
                    "fi\n",
                ]);
            }
            if !shared && tcdevices.contains(interface) {
                w.emit_all(&["", &format!("qt $TC qdisc del dev {} root", physical), &format!("qt $TC qdisc del dev {} ingress\n", physical)]);
            }
            w.emit(&format!("echo 1 > ${{VARDIR}}/{}.status", physical));
            if pseudo {
                w.emit(&format!("run_disabled_exit {} {}", physical, interface));
                w.emit(&format!("progress_message2 \"Optional Interface {} stopped\"", table));
            } else {
                w.emit(&format!("run_disabled_exit {} {} {}", physical, interface, table));
                w.emit(&format!("progress_message2 \"Provider {} ({}) stopped\"", table, number));
            }
            w.pop_indent();
            w.emit_all(&["else", &format!("    startup_error \"{} does not exist\"", undo), "fi"]);
            w.pop_indent();
            w.emit("}");
        }
        Ok(())
    }

    /// The source column of an rtrules entry: `from ...` / `iif ...`.
    fn rtrule_source(&self, source: &str) -> Result<String> {
        let ip = self.ipctx();
        let loc = |e: crate::diag::Error| e.locate(self.location.as_ref());
        let physical = |i: &str| self.zones.known_interface(i).map(|r| r.physical).unwrap_or_else(|| i.to_string());
        if source == "-" {
            return Ok(format!("from {}", allip(self.family)));
        }
        if let Some(s) = source.strip_prefix('&') {
            // Perl: record_runtime_address returns the variable followed by a space
            return Ok(format!("from {} ", self.record_runtime_address_provider(s)?));
        }
        if self.family == Family::Ipv4 {
            if source.contains(':') {
                let parts: Vec<&str> = source.splitn(3, ':').collect();
                if parts.len() > 2 {
                    return Err(self.prov_err("Invalid SOURCE"));
                }
                let net = ip.validate_net(parts[1], false).map_err(loc)?;
                Ok(format!("iif {} from {}", physical(parts[0]), net))
            } else if re(r"\..*\..*").is_match(source) {
                Ok(format!("from {}", ip.validate_net(source, false).map_err(loc)?))
            } else {
                Ok(format!("iif {}", physical(source)))
            }
        } else if let Some(c) = re(r"^(.+?):<(.+)>\s*$").captures(source).or_else(|| re(r"^(.+?):\[(.+)\]\s*$").captures(source)).or_else(|| re(r"^(.+?):(\[.+?\](?:/\d+))$").captures(source)) {
            // Deliberate divergence from Perl 5.2.9 (user decision 2026-12-11):
            // Perl's branch declares a new lexical $source (`my ($interface,
            // $source) = ...`), so its rule gets the raw SOURCE column (`ip -6
            // rule add eth2:[2001:db8::]/64 ...`), which fails at run time. We
            // emit the intended `iif <physical> from <net>`, as for IPv4.
            let net = ip.validate_net(&c[2], false).map_err(loc)?;
            Ok(format!("iif {} from {}", physical(&c[1]), net))
        } else if re(r":.*:").is_match(source) || re(r"\..*\..*").is_match(source) {
            Ok(format!("from {}", ip.validate_net(source, false).map_err(loc)?))
        } else {
            Ok(format!("iif {}", physical(source)))
        }
    }

    // Perl: Providers.pm::add_an_rtrule1
    fn add_an_rtrule1(&mut self, source: &str, dest: &str, provider: &str, priority: &str, originalmark: &str) -> Result<()> {
        let provider = self.find_provider_by_name_or_number(provider)?;
        let (number, id) = {
            let p = &self.prov.table[&provider];
            (p.number, p.id.clone())
        };
        if number == LOCAL_TABLE || number == UNSPEC_TABLE {
            return Err(self.prov_err(format!("You may not add rules for the {} provider", provider)));
        }
        if source == "-" && dest == "-" {
            return Err(self.prov_err("You must specify either the source or destination in a rtrules entry"));
        }
        let dest = if dest == "-" {
            format!("to {}", allip(self.family))
        } else {
            format!("to {}", self.ipctx().validate_net(dest, false).map_err(|e| e.locate(self.location.as_ref()))?)
        };
        let source = self.rtrule_source(source)?;
        let mut mark = String::new();
        if originalmark != "-" {
            self.validate_mark(originalmark)?;
            let (m, mask) = match originalmark.split_once('/') {
                Some((m, k)) => (m.to_string(), Some(k.to_string())),
                None => (originalmark.to_string(), None),
            };
            let mask = match mask.filter(|k| !k.is_empty()) {
                Some(k) => in_hex_str(&k),
                None => in_hex(self.conf.globals.provider_mask),
            };
            mark = format!(" fwmark {}/{}", in_hex_str(&m), mask);
        }
        let (priority, persistent) = match priority.strip_suffix('!') {
            Some(p) => (p.to_string(), true),
            None => (priority.to_string(), false),
        };
        if priority.is_empty() || priority == "0" || !re(r"^\d{1,5}$").is_match(&priority) {
            return Err(self.prov_err(format!("Invalid priority ({})", priority)));
        }
        let priority = format!("pref {}", priority);
        let f = self.family.number();
        let dta = self.conf.flag("DELETE_THEN_ADD");
        let p = self.prov.table.get_mut(&provider).unwrap();
        if persistent || dta {
            p.rules.push(format!("qt $IP -{} rule del {} {}{} {}", f, source, dest, mark, priority));
        }
        p.rules.push(format!("run_ip rule add {} {}{} {} table {}", source, dest, mark, priority, id));
        if persistent {
            p.persistent_rules.push(format!("qt $IP -{} rule del {} {}{} {}", f, source, dest, mark, priority));
            p.persistent_rules.push(format!("run_ip rule add {} {}{} {} table {}", source, dest, mark, priority, id));
        }
        p.rules.push(format!("echo \"$IP -{} rule del {} {}{} {} > /dev/null 2>&1\" >> ${{VARDIR}}/undo_{}_routing", f, source, dest, mark, priority, provider));
        Ok(())
    }

    // Perl: Providers.pm::add_an_rtrule
    fn add_an_rtrule(&mut self, text: &str) -> Result<()> {
        let sp = split_line(text, "rtrules file", &["source", "dest", "provider", "priority", "mark"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
        let c = sp.columns;
        for s in split_list(&c[0], "source").map_err(|e| e.locate(self.location.as_ref()))? {
            for d in split_list(&c[1], "dest").map_err(|e| e.locate(self.location.as_ref()))? {
                self.add_an_rtrule1(&s, &d, &c[2], &c[3], &c[4])?;
            }
        }
        Ok(())
    }

    // Perl: Providers.pm::add_a_route
    fn add_a_route(&mut self, text: &str) -> Result<()> {
        let sp = split_line(text, "routes file", &["provider", "dest", "gateway", "device", "options"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
        let c = sp.columns;
        let (provider, dest, gateway, device, options) = (&c[0], &c[1], &c[2], &c[3], &c[4]);
        if provider == "-" {
            return Err(self.err(ErrorKind::Missing, "PROVIDER must be specified"));
        }
        let provider = self.find_provider_by_name_or_number(provider)?;
        if dest == "-" {
            return Err(self.err(ErrorKind::Missing, "DEST must be specified"));
        }
        let mut dest = self.ipctx().validate_net(dest, false).map_err(|e| e.locate(self.location.as_ref()))?;
        let mut null = None;
        if matches!(gateway.as_str(), "blackhole" | "unreachable" | "prohibit") {
            if device != "-" {
                return Err(self.prov_err(format!("'{}' routes may not specify a DEVICE", gateway)));
            }
            null = Some(gateway.clone());
        } else if gateway != "-" {
            self.ipctx().validate_address(gateway, true).map_err(|e| e.locate(self.location.as_ref()))?;
        }
        let (number, id, pphys) = {
            let p = &self.prov.table[&provider];
            (p.number, p.id.clone(), p.physical.clone())
        };
        let physical = if device == "-" { pphys } else { self.zones.known_interface(device).map(|i| i.physical).unwrap_or_else(|| device.clone()) };
        if number == LOCAL_TABLE || number == UNSPEC_TABLE {
            return Err(self.prov_err(format!("You may not add routes to the {} table", provider)));
        }
        if !dest.contains('/') {
            dest = format!("{}/{}", dest, self.ipctx().vlsm_width());
        }
        if self.prov.table[&provider].routedests.contains(&dest) {
            return Err(self.prov_err(format!("Duplicate DEST ({}) in table ({})", dest, provider)));
        }
        self.prov.table.get_mut(&provider).unwrap().routedests.insert(dest.clone());
        let mut persistent = false;
        if options != "-" {
            for _ in split_list1(options, "option", false).map_err(|e| e.locate(self.location.as_ref()))? {
                // Perl splits $options (not the list element) on '='
                let mut it = options.splitn(2, '=');
                let option = it.next().unwrap_or("");
                let value = it.next();
                if option == "persistent" {
                    if value.is_some_and(|v| !v.is_empty() && v != "-") {
                        return Err(self.prov_err("The 'persistent' option does not accept a value"));
                    }
                    persistent = true;
                } else {
                    return Err(self.prov_err(format!("Invalid route option({})", option)));
                }
            }
        }
        let f = self.family.number();
        let undo = format!("${{VARDIR}}/undo_{}_routing", provider);
        let (route, del) = if gateway != "-" {
            if device != "-" {
                (format!("run_ip route replace {} via {} dev {} table {}", dest, gateway, physical, id), format!("echo \"$IP -{} route del {} via {} dev {} table {} > /dev/null 2>&1\" >> {}", f, dest, gateway, physical, id, undo))
            } else if let Some(n) = &null {
                (format!("run_ip route replace {} {} table {}", n, dest, id), format!("echo \"$IP -{} route del {} {} table {} > /dev/null 2>&1\" >> {}", f, n, dest, id, undo))
            } else {
                (format!("run_ip route replace {} via {} table {}", dest, gateway, id), format!("echo \"$IP -{} route del {} via {} table {} > /dev/null 2>&1\" >> {}", f, dest, gateway, id, undo))
            }
        } else {
            if physical.is_empty() {
                return Err(self.prov_err("You must specify a device for this route"));
            }
            (format!("run_ip route replace {} dev {} table {}", dest, physical, id), format!("echo \"$IP -{} route del {} dev {} table {} > /dev/null 2>&1\" >> {}", f, dest, physical, id, undo))
        };
        let p = self.prov.table.get_mut(&provider).unwrap();
        p.routes.push(route.clone());
        if persistent {
            p.persistent_routes.push(route);
        }
        if number >= DEFAULT_TABLE {
            p.routes.push(del);
        }
        Ok(())
    }

    /// Read the providers, rtrules and routes files and write the provider
    /// functions (after the tc device functions already in `prov.functions`).
    // Perl: Providers.pm::process_providers
    pub fn process_providers(&mut self, tcdevices: &BTreeSet<String>) -> Result<()> {
        let rt_names = self.conf.flag("USE_RT_NAMES");
        for p in self.prov.table.values_mut() {
            p.id = if rt_names { p.name.clone() } else { p.number.to_string() };
        }
        self.prov.lastmark = 0;
        let mut w = std::mem::take(&mut self.prov.functions);
        if self.open_file("providers", 1, false, false, 1)? {
            let mut first = true;
            while let Some(item) = self.read(crate::config::reader::opt::NORMAL_READ)? {
                let Item::Line(l) = item else { continue };
                if first {
                    first = false;
                    self.diag.progress2(&format!("Compiling {}...", self.config_path.find_file("providers").display()));
                }
                let sp = split_line(&l.text, "providers file", &["table", "number", "mark", "duplicate", "interface", "gateway", "options", "copy"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
                for x in &sp.warnings {
                    self.warn(x);
                }
                if self.process_a_provider(false, &sp.columns)? {
                    self.prov.providers += 1;
                    self.diag.progress(&format!("   Provider \"{}\" Compiled", l.text));
                }
            }
        }
        self.location = None;
        let mut num: i64 = -65536;
        let optional: Vec<String> = self.real_interfaces().into_iter().filter(|i| self.zones.interfaces.get(i).is_some_and(|r| r.opt("optional") != 0) && !self.prov.provider_interfaces.contains_key(i)).collect();
        for i in optional {
            num += 1;
            let table = self.zones.var_base(&i);
            let cols: Vec<String> = [table.as_str(), &num.to_string(), "-", "-", i.as_str(), "-", "-", "-"].iter().map(|s| s.to_string()).collect();
            if self.process_a_provider(true, &cols)? {
                self.prov.pseudoproviders += 1;
            }
        }
        if self.prov.providers > 0 {
            // Perl: the 'fallback' weight check uses $fallback and $metrics, which are
            // only set later by add_a_provider, so it never fires.
            let mut name = "route_rules";
            let mut found = self.open_file(name, 1, false, false, 1)?;
            if found {
                let f1 = self.config_path.find_file("rtrules");
                if f1.is_file() {
                    let f = self.config_path.find_file("route_rules");
                    self.warn(&format!("Both {} and {} exist: {} will be ignored", f.display(), f1.display(), f1.display()));
                }
            } else {
                name = "rtrules";
                found = self.open_file(name, 1, false, false, 1)?;
            }
            if found {
                let mut first = true;
                while let Some(item) = self.read(crate::config::reader::opt::NORMAL_READ)? {
                    let Item::Line(l) = item else { continue };
                    if first {
                        first = false;
                        self.diag.progress2(&format!("Compiling {}...", self.config_path.find_file(name).display()));
                        w.emit("");
                    }
                    self.add_an_rtrule(&l.text)?;
                }
                self.location = None;
            }
        }
        if self.open_file("routes", 1, false, false, 1)? {
            let mut first = true;
            while let Some(item) = self.read(crate::config::reader::opt::NORMAL_READ)? {
                let Item::Line(l) = item else { continue };
                if first {
                    first = false;
                    self.diag.progress2(&format!("Compiling {}...", self.config_path.find_file("routes").display()));
                    w.emit("");
                }
                self.add_a_route(&l.text)?;
            }
            self.location = None;
        }
        for name in self.prov.order.clone() {
            self.add_a_provider(&mut w, &name, tcdevices)?;
        }
        self.enable_disable_provider(&mut w);
        self.prov.functions = w;
        Ok(())
    }

    // Perl: Providers.pm::process_providers (enable_provider / disable_provider)
    fn enable_disable_provider(&self, w: &mut Writer) {
        let f = self.family.number();
        w.emit("\n#\n# Enable an optional provider\n#\nenable_provider() {\n    g_interface=$1;\n\n    case $g_interface in");
        w.push_indent();
        w.push_indent();
        for name in &self.prov.order {
            let p = &self.prov.table[name];
            if !p.optional {
                continue;
            }
            if p.shared || p.physical == *name {
                w.emit(&format!("{})", name));
            } else {
                w.emit(&format!("{}|{})", p.physical, name));
            }
            if p.pseudo {
                w.emit_all(&[&format!("    if [ ! -f ${{VARDIR}}/undo_{}_routing ]; then", name), &format!("        start_interface_{}", name)]);
            } else if p.persistent {
                w.emit_all(&[&format!("    if [ -f ${{VARDIR}}/{}_disabled ]; then", p.physical), &format!("        start_provider_{}", name)]);
            } else {
                w.emit_all(&[&format!("    if [ -z \"`$IP -{} route ls table {}`\" ]; then", f, p.number), &format!("        start_provider_{}", name)]);
            }
            w.emit_all(&["    elif [ -z \"$2\" ]; then", &format!("        startup_error \"Interface {} is already enabled\"", p.physical), "    fi", "    ;;"]);
        }
        w.pop_indent();
        w.pop_indent();
        w.emit("        *)\n            startup_error \"$g_interface is not an optional provider or interface\"\n            ;;\n    esac\n}\n\n#\n# Disable an optional provider\n#\ndisable_provider() {\n    g_interface=$1;\n\n    case $g_interface in");
        w.push_indent();
        w.push_indent();
        for name in &self.prov.order {
            let p = &self.prov.table[name];
            if !p.optional {
                continue;
            }
            if *name == p.physical {
                w.emit(&format!("{})", name));
            } else {
                w.emit(&format!("{}|{})", p.physical, name));
            }
            if p.pseudo {
                w.emit(&format!("    if [ -f ${{VARDIR}}/undo_{}_routing ]; then", name));
            } else if p.persistent {
                w.emit(&format!("    if [ ! -f ${{VARDIR}}/{}_disabled ]; then", p.physical));
            } else {
                w.emit(&format!("    if [ -n \"`$IP -{} route ls table {}`\" ]; then", f, p.number));
            }
            w.emit_all(&[
                &format!("        stop_{}_{}", p.what, name),
                "    elif [ -z \"$2\" ]; then",
                &format!("        startup_error \"Interface {} is already disabled\"", p.physical),
                "    else",
                &format!("        echo 1 > ${{VARDIR}}/{}.status", p.physical),
                "    fi",
                "    ;;",
            ]);
        }
        w.pop_indent();
        w.pop_indent();
        w.emit("        *)\n            startup_error \"$g_interface is not an optional provider interface\"\n            ;;\n    esac\n}\n");
    }

    /// `case $interface in <provider>) interface=<physical>` in detect_configuration.
    // Perl: Providers.pm::map_provider_to_interface
    pub fn map_provider_to_interface(&self, w: &mut Writer) {
        let mut have = false;
        for name in &self.prov.order {
            let p = &self.prov.table[name];
            if !p.optional {
                continue;
            }
            if !have {
                have = true;
                w.emit_all(&["if [ -n \"$interface\" ]; then", "    case $interface in"]);
                w.push_indent();
                w.push_indent();
            }
            w.emit_all(&[&format!("{})", p.name), &format!("    interface={}", p.physical), "    ;;"]);
        }
        if have {
            w.pop_indent();
            w.pop_indent();
            w.emit_all(&["    esac", "fi\n"]);
        }
    }

    // Perl: Providers.pm::setup_null_routing
    fn setup_null_routing(&mut self, w: &mut Writer) {
        let t = self.conf.str("NULL_ROUTE_RFC1918").to_string();
        w.save_progress_message("Null Routing the RFC 1918 subnets");
        w.emit("> ${VARDIR}/undo_rfc1918_routing\n");
        for n in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
            if self.prov.table["main"].routedests.contains(n) {
                self.warn(&format!("No NULL_ROUTE_RFC1918 route added for {}; there is already a route to that network defined in the routes file", n));
            } else {
                w.emit_all(&[
                    &format!("if ! $IP -4 route ls | grep -q '^{}.* dev '; then", n),
                    &format!("    run_ip route replace {} {}", t, n),
                    &format!("    echo \"$IP -4 route del {} {} > /dev/null 2>&1\" >> ${{VARDIR}}/undo_rfc1918_routing", t, n),
                    "fi\n",
                ]);
            }
        }
    }

    // Perl: Providers.pm::start_providers
    fn start_providers(&self, w: &mut Writer) {
        w.emit_all(&["#", "# Undo any changes made since the last time that we [re]started -- this will not restore the default route", "#", "undo_routing"]);
        if !self.conf.flag("KEEP_RT_TABLES") {
            w.emit_all(&[
                "\n#\n# Update the routing table database\n#",
                "if ! [ -d /etc/iproute2 ] ; then",
                "    mkdir /etc/iproute2 2> /dev/null",
                "fi",
                "",
                "if ! [ -f /etc/iproute2/rt_tables ]; then",
                "    cp /usr/share/iproute2/rt_tables /etc/iproute2/ 2> /dev/null",
                "    chmod 644 /etc/iproute2/rt_tables 2> /dev/null",
                "fi",
                "",
                "if [ -w /etc/iproute2/rt_tables ]; then",
                "    cat > /etc/iproute2/rt_tables <<EOF",
            ]);
            let dflt = if self.conf.flag("USE_DEFAULT_RT") { format!("{}\tdefault\n{}\tbalance", DEFAULT_TABLE, BALANCE_TABLE) } else { format!("{}\tdefault", DEFAULT_TABLE) };
            w.emit_unindented(&["#".to_string(), "# reserved values".into(), "#".into(), format!("{}\tlocal", LOCAL_TABLE), format!("{}\tmain", MAIN_TABLE), dflt, "0\tunspec".into(), "#".into(), "# local".into(), "#".into()].join("\n"));
            for n in &self.prov.order {
                let p = &self.prov.table[n];
                if !p.pseudo {
                    w.emit_unindented(&format!("{}\t{}", p.number, n));
                }
            }
            w.emit_unindented("EOF");
            w.emit_all(&["else", "    error_message \"WARNING: /etc/iproute2/rt_tables is missing or is not writeable\"", "fi\n"]);
        }
        w.emit_all(&[
            "#",
            "# Capture the default route(s) if we don't have it (them) already.",
            "#",
            &format!("[ -f ${{VARDIR}}/default_route ] || $IP -{} route list | save_default_route > ${{VARDIR}}/default_route", self.family.number()),
        ]);
        w.save_progress_message("Adding Providers...");
        w.emit_all(&["DEFAULT_ROUTE=", "FALLBACK_ROUTE=", ""]);
        for p in ["main", "default"] {
            self.standard_routes(w, p);
        }
    }

    fn standard_routes(&self, w: &mut Writer, p: &str) {
        w.emit("");
        w.emit(&format!("> ${{VARDIR}}/undo_{}_routing ", p));
        w.emit("");
        for r in &self.prov.table[p].routes {
            w.emit(r);
        }
        w.emit("");
        for r in &self.prov.table[p].rules {
            w.emit(r);
        }
    }

    // Perl: Providers.pm::finish_providers
    fn finish_providers(&self, w: &mut Writer) {
        let f = self.family.number();
        let main = self.prov.table["main"].id.clone();
        let mut table = main.clone();
        let balance = self.prov.table["balance"].id.clone();
        let default = self.prov.table["default"].id.clone();
        let allip = allip(self.family);
        let udrt = self.conf.flag("USE_DEFAULT_RT");
        if udrt {
            w.emit_all(&[
                &format!("run_ip rule add from {} table {} pref 999", allip, main),
                &format!("run_ip rule add from {} table {} pref 32765", allip, balance),
                &format!("$IP -{} rule del from {} table {} pref 32766", f, allip, main),
                &format!("echo \"$IP -{} rule add from {} table {} pref 32766 > /dev/null 2>&1\" >> ${{VARDIR}}/undo_main_routing", f, allip, main),
                &format!("echo \"$IP -{} rule del from {} table {} pref 999 > /dev/null 2>&1\" >> ${{VARDIR}}/undo_main_routing", f, allip, main),
                &format!("echo \"$IP -{} rule del from {} table {} pref 32765 > /dev/null 2>&1\" >> ${{VARDIR}}/undo_balance_routing", f, allip, balance),
                "",
            ]);
            table = balance.clone();
        }
        if self.prov.balancing {
            w.emit("if [ -n \"$DEFAULT_ROUTE\" ]; then");
            if self.family == Family::Ipv4 {
                w.emit(&format!("    run_ip route replace default scope global table {} $DEFAULT_ROUTE", table));
            } else {
                w.emit_all(&[
                    "    if echo $DEFAULT_ROUTE | grep -q 'nexthop.+nexthop'; then",
                    &format!("        while qt $IP -6 route delete default table {}; do true; done", table),
                    &format!("        run_ip route add default scope global table {} $DEFAULT_ROUTE", table),
                    "    else",
                    &format!("        run_ip route replace default scope global table {} $DEFAULT_ROUTE", table),
                    "    fi",
                    "",
                ]);
            }
            if udrt {
                w.emit_all(&["", &format!("    while qt $IP -{} route del default table {}; do", f, main), "        true", "    done", ""]);
            }
            w.emit_all(&[
                "    progress_message \"Default route '$(echo $DEFAULT_ROUTE | sed 's/$\\s*//')' Added\"",
                "else",
                "    error_message \"WARNING: No Default route added (all 'balance' providers are down)\"",
            ]);
            if self.conf.flag("RESTORE_DEFAULT_ROUTE") {
                w.emit(&format!("    [ -z \"${{FALLBACK_ROUTE}}${{g_fallback}}\" ] && restore_default_route {} && error_message \"NOTICE: Default route restored\"", self.conf.str("USE_DEFAULT_RT")));
            } else {
                w.emit(&format!("    qt $IP -{} route del default table {} && error_message \"WARNING: Default route deleted from table {}\"", f, table, table));
            }
            w.emit_all(&["fi", ""]);
        } else {
            if (self.prov.fallback || !self.prov.load_providers.is_empty()) && udrt {
                w.emit_all(&["#", "# Delete any default routes in the 'main' table", "#", &format!("while qt $IP -{} route del default table {}; do", f, main), "    true", "done", ""]);
            } else {
                w.emit_all(&[
                    "#",
                    "# We don't have any 'balance'. 'load='  or 'fallback=' providers so we restore any default route that we've saved",
                    "#",
                    &format!("restore_default_route {}", self.conf.str("USE_DEFAULT_RT")),
                    "",
                ]);
            }
            w.emit_all(&["#", "# Delete any default routes with metric 0 in the 'balance' table", "#", &format!("while qt $IP -{} route del default table {}; do", f, balance), "    true", "done", ""]);
        }
        if self.prov.fallback {
            w.emit("if [ -n \"$FALLBACK_ROUTE\" ]; then");
            if self.family == Family::Ipv4 {
                w.emit(&format!("    run_ip route replace default scope global table {} $FALLBACK_ROUTE", default));
            } else {
                w.emit(&format!("    while qt $IP -6 route delete default table {}; do true; done", default));
                w.emit(&format!("    run_ip route add default scope global table {} $FALLBACK_ROUTE", default));
            }
            w.emit_all(&[
                "    progress_message \"Fallback route '$(echo $FALLBACK_ROUTE | sed 's/$\\s*//')' Added\"",
                "else",
                "    #",
                "    # We don't have any 'fallback' providers so we delete any default routes in the default table",
                "    #",
                &format!("    delete_default_routes {}", default),
                "fi",
                "",
            ]);
        } else if udrt {
            w.emit_all(&["#", "# No balanced fallback routes - delete any routes with metric 0 from the 'default' table", "#", &format!("delete_default_routes {}", default), ""]);
        }
    }

    /// The provider part of `setup_routing_and_traffic_shaping()` and the
    /// route-marking rules.
    // Perl: Providers.pm::setup_providers
    pub fn setup_providers(&mut self) -> Result<()> {
        let mut w = std::mem::take(&mut self.prov.routing);
        if self.prov.providers > 0 {
            let maxload = self.prov.maxload;
            if maxload != 0.0 {
                if maxload > 1.0 {
                    self.warn("The sum of the provider interface loads exceeds 1.000000");
                }
                if maxload < 1.0 {
                    self.warn("The sum of the provider interface loads is less than 1.000000");
                }
            }
            w.emit("\nif [ -z \"$g_noroutes\" ]; then");
            w.push_indent();
            self.start_providers(&mut w);
            if self.conf.flag("NULL_ROUTE_RFC1918") {
                self.setup_null_routing(&mut w);
                w.emit("");
            }
            if !self.prov.order.is_empty() {
                for n in &self.prov.order {
                    w.emit(&format!("start_{}_{}", self.prov.table[n].what, n));
                }
                w.emit("");
            }
            self.finish_providers(&mut w);
            w.emit("\nrun_ip route flush cache");
            w.pop_indent();
            w.emit("fi");
            if !self.prov.routemarked_interfaces.is_empty() || !self.prov.load_providers.is_empty() {
                self.setup_route_marking()?;
            }
        } else {
            w.emit("\nif [ -z \"$g_noroutes\" ]; then");
            w.push_indent();
            w.emit("undo_routing");
            w.emit(&format!("restore_default_route {}", self.conf.str("USE_DEFAULT_RT")));
            if self.prov.pseudoproviders > 0 {
                w.emit("");
                for n in &self.prov.order {
                    w.emit(&format!("start_{}_{}", self.prov.table[n].what, n));
                }
            }
            let standard_routes = !self.prov.table["main"].routes.is_empty() || !self.prov.table["default"].routes.is_empty();
            if self.conf.flag("NULL_ROUTE_RFC1918") {
                w.emit("");
                self.setup_null_routing(&mut w);
                if !standard_routes {
                    w.emit("\nrun_ip route flush cache");
                }
            }
            if standard_routes {
                for p in ["main", "default"] {
                    self.standard_routes(&mut w, p);
                }
                w.emit("\nrun_ip route flush cache");
            }
            w.pop_indent();
            w.emit("fi");
        }
        self.prov.routing = w;
        Ok(())
    }

    fn mangle(&self, name: &str) -> Result<ChainId> {
        self.chains.id(Table::Mangle, name)
    }

    /// Marking for `track`ed providers and `load=` balancing.
    // Perl: Providers.pm::setup_route_marking
    fn setup_route_marking(&mut self) -> Result<()> {
        let mask = in_hex(self.conf.globals.provider_mask);
        let exmask = if self.caps.have("EXMARK")? { format!("/{}", mask) } else { String::new() };
        for c in ["CONNMARK_MATCH", "CONNMARK"] {
            self.require_capability(c, "The provider 'track' option", true)?;
        }
        let pre = self.mangle("PREROUTING")?;
        let out = self.mangle("OUTPUT")?;
        if self.conf.flag("ZERO_MARKS") {
            for c in [pre, out] {
                self.chains.add_ijump(c, Jump::J, "MARK --set-mark 0", vec![])?;
            }
        }
        let restore = format!("CONNMARK --restore-mark --mask {}", mask);
        for c in [pre, out] {
            if self.conf.flag("RESTORE_ROUTEMARKS") {
                self.chains.add_ijump(c, Jump::J, restore.as_str(), vec![])?;
            } else {
                self.chains.add_ijump(c, Jump::J, restore.as_str(), vec![Match::new("connmark", format!("! --mark 0/{}", mask))])?;
            }
        }
        let chainref = self.chains.new_chain(Table::Mangle, "routemark")?;
        if !self.prov.routemarked_providers.is_empty() {
            let c1 = self.chains.new_chain(Table::Mangle, "setsticky")?;
            let c2 = self.chains.new_chain(Table::Mangle, "setsticko")?;
            let mut marked = BTreeSet::new();
            for name in self.prov.routemarked_providers.clone() {
                let p = self.prov.table[&name].clone();
                if marked.insert(p.interface.clone()) {
                    self.chains.add_ijump(pre, Jump::J, To::Chain(chainref), vec![Match::i(p.physical.clone()), Match::new("mark", format!("--mark 0/{}", mask))])?;
                    self.chains.add_ijump(pre, Jump::J, To::Chain(c1), vec![Match::i(format!("! {}", p.physical)), Match::new("mark", format!("--mark  {}/{}", p.mark, mask))])?;
                    self.chains.add_ijump(out, Jump::J, To::Chain(c2), vec![Match::new("mark", format!("--mark  {}/{}", p.mark, mask))])?;
                    if self.zones.have_ipsec {
                        let fwd = names::forward_chain(&self.ibase(&p.interface));
                        let target = format!("CONNMARK --set-mark 0{}", exmask);
                        let mut m = self.state_imatch("NEW");
                        m.push(Match::new("policy", "--dir in --pol ipsec"));
                        if let (true, Some(fc)) = (self.caps.have("MARK_ANYWHERE")?, self.chains.find(Table::Filter, &fwd)) {
                            self.chains.add_ijump(fc, Jump::J, target.as_str(), m)?;
                        } else if self.caps.have("MANGLE_FORWARD")? {
                            let mf = self.mangle("FORWARD")?;
                            let mut m2 = vec![Match::i(p.physical.clone())];
                            m2.extend(m);
                            self.chains.add_ijump(mf, Jump::J, target.as_str(), m2)?;
                        }
                    }
                }
                let target = format!("MARK --set-mark {}{}", p.mark, exmask);
                let mut m = self.imatch_source_dev(&p.interface)?;
                if p.shared {
                    if p.optional {
                        self.chains.add_commands(chainref, &[&format!("if [ -n \"{}\" ]; then", p.mac)]);
                        self.chains.incr_cmd_level(chainref);
                    }
                    m.push(Match::new("mac", format!("--mac-source {}", p.mac)));
                    self.chains.add_ijump(chainref, Jump::J, target.as_str(), m)?;
                    if p.optional {
                        self.chains.decr_cmd_level(chainref);
                        self.chains.add_commands(chainref, &["fi\n"]);
                    }
                } else {
                    self.chains.add_ijump(chainref, Jump::J, target.as_str(), m)?;
                }
            }
            self.chains.add_ijump(chainref, Jump::J, format!("CONNMARK --save-mark --mask {}", mask).as_str(), vec![Match::new("mark", format!("! --mark 0/{}", mask))])?;
        }
        if !self.prov.load_providers.is_empty() {
            let c1 = self.chains.new_chain(Table::Mangle, "balance")?;
            self.chains.add_ijump(chainref, Jump::G, To::Chain(c1), vec![Match::new("mark", format!("--mark 0/{}", mask))])?;
            let mut m = self.state_imatch("NEW,RELATED");
            m.push(Match::new("mark", format!("--mark 0/{}", mask)));
            self.chains.add_ijump(out, Jump::J, To::Chain(c1), m)?;
            for p in self.prov.load_providers.clone() {
                let c2 = self.chains.new_chain(Table::Mangle, &format!("~{}", p))?;
                self.chains.set_optflags(c2, DONT_OPTIMIZE | DONT_MOVE | DONT_DELETE);
                self.chains.add_ijump(c1, Jump::J, To::Chain(c2), vec![Match::new("mark", format!("--mark 0/{}", mask))])?;
            }
        }
        Ok(())
    }

    /// Apply the SAME rules collected in `tcpre`/`tcout` to the tracked providers.
    // Perl: Providers.pm::handle_stickiness
    pub fn handle_stickiness(&mut self, havesticky: bool) -> Result<()> {
        let mask = in_hex(self.conf.globals.provider_mask);
        let setsticky = self.chains.find(Table::Mangle, "setsticky");
        let setsticko = self.chains.find(Table::Mangle, "setsticko");
        let mut sticky = 1;
        if havesticky {
            if self.prov.routemarked_providers.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, "There are SAME tcrules but no 'track' providers"));
            }
            let tcpre = self.mangle("tcpre")?;
            let tcout = self.mangle("tcout")?;
            for name in self.prov.routemarked_providers.clone() {
                let mark = self.prov.table[&name].mark.clone();
                let pre_rules: Vec<_> = self.chains.get(tcpre).rules.iter().filter(|r| r.cmd.is_none() && r.target == "sticky").cloned().collect();
                for r in pre_rules {
                    let stickyref = self.chains.ensure_mangle_chain("sticky")?;
                    let list = format!("sticky{:03}", sticky);
                    sticky += 1;
                    let t = r.get("t").unwrap_or("").to_string();
                    let mut r1 = r.clone();
                    r1.jump = Some(Jump::J);
                    r1.target = "MARK".into();
                    r1.targetopts = format!("--set-mark {}", mark);
                    crate::chains::add_match(&mut r1.matches, Match::new("recent", format!("--name {} --update --seconds {} --reap", list, t)), self.chains.kludgefree)?;
                    let mut r2 = r.clone();
                    clear_target(&mut r2);
                    crate::chains::add_match(&mut r2.matches, Match::new("mark", format!("--mark 0/{}", mask)), self.chains.kludgefree)?;
                    crate::chains::add_match(&mut r2.matches, Match::new("recent", format!("--name {} --remove", list)), self.chains.kludgefree)?;
                    self.add_trule(stickyref, r1);
                    self.add_trule(stickyref, r2);
                    if let Some(ss) = setsticky {
                        let mut r1 = r.clone();
                        clear_target(&mut r1);
                        crate::chains::add_match(&mut r1.matches, Match::new("mark", format!("--mark {}/{}", mark, mask)), self.chains.kludgefree)?;
                        crate::chains::add_match(&mut r1.matches, Match::new("recent", format!("--name {} --set", list)), self.chains.kludgefree)?;
                        self.add_trule(ss, r1);
                    }
                }
                let out_rules: Vec<_> = self.chains.get(tcout).rules.iter().filter(|r| r.cmd.is_none() && r.target == "sticko").cloned().collect();
                for r in out_rules {
                    let list = format!("sticky{:03}", sticky);
                    sticky += 1;
                    let stickoref = self.chains.ensure_mangle_chain("sticko")?;
                    let t = r.get("t").unwrap_or("").to_string();
                    let mut r1 = r.clone();
                    r1.jump = Some(Jump::J);
                    r1.target = "MARK".into();
                    r1.targetopts = format!("--set-mark {}", mark);
                    crate::chains::add_match(&mut r1.matches, Match::new("recent", format!(" --name {} --rdest --update --seconds {} --reap", list, t)), self.chains.kludgefree)?;
                    let mut r2 = r.clone();
                    clear_target(&mut r2);
                    crate::chains::add_match(&mut r2.matches, Match::new("mark", format!("--mark 0/{}", mask)), self.chains.kludgefree)?;
                    crate::chains::add_match(&mut r2.matches, Match::new("recent", format!("--name {} --rdest --remove", list)), self.chains.kludgefree)?;
                    self.add_trule(stickoref, r1);
                    self.add_trule(stickoref, r2);
                    if let Some(so) = setsticko {
                        let mut r1 = r.clone();
                        clear_target(&mut r1);
                        crate::chains::add_match(&mut r1.matches, Match::new("mark", format!("--mark {}", mark)), self.chains.kludgefree)?;
                        crate::chains::add_match(&mut r1.matches, Match::new("recent", format!("--name {} --rdest --set", list)), self.chains.kludgefree)?;
                        self.add_trule(so, r1);
                    }
                }
            }
        }
        if !self.prov.routemarked_providers.is_empty() || !self.prov.load_providers.is_empty() {
            let pre = self.mangle("PREROUTING")?;
            let out = self.mangle("OUTPUT")?;
            if let Some(ss) = setsticky {
                if self.chains.get(ss).rules.is_empty() {
                    self.chains.delete_jumps(pre, ss);
                }
            }
            if let Some(so) = setsticko {
                if self.chains.get(so).rules.is_empty() {
                    self.chains.delete_jumps(out, so);
                }
            }
        }
        Ok(())
    }

    // Perl: Chains.pm::add_trule
    fn add_trule(&mut self, chain: ChainId, r: crate::chains::Rule) {
        let c = self.chains.get_mut(chain);
        if r.target == "RETURN" {
            c.optflags |= crate::chains::RETURNS_DONT_MOVE;
        }
        c.rules.push(r);
        c.referenced = true;
    }

    /// `distribute_load` call for `load=` providers.
    // Perl: Providers.pm::setup_load_distribution
    pub fn setup_load_distribution(&self, w: &mut Writer) {
        if !self.prov.load_providers.is_empty() {
            w.emit_all(&["", &format!("distribute_load {} {}", perl_num(self.prov.maxload), self.prov.load_providers.join(" ")), ""]);
        }
    }

    /// Set the `SW_<IF>_IS_USABLE` variables of the optional interfaces. Returns true
    /// if anything was emitted.
    // Perl: Providers.pm::handle_optional_interfaces
    pub fn handle_optional_interfaces(&mut self, w: &mut Writer) -> Result<bool> {
        // (interface, provider name if it is a provider interface)
        let mut interfaces: Vec<String> = Vec::new();
        let mut wildcards = false;
        for name in &self.prov.order {
            let p = &self.prov.table[name];
            if p.optional {
                interfaces.push(p.interface.clone());
                wildcards |= p.wildcard;
            }
        }
        for n in self.real_interfaces() {
            let Some(i) = self.zones.interfaces.get(&n) else { continue };
            if i.opt("optional") != 0 && !self.prov.provider_interfaces.contains_key(&n) {
                interfaces.push(n.clone());
                wildcards |= i.wildcard;
            }
        }
        if interfaces.is_empty() {
            return Ok(false);
        }
        let require = self.conf.flag("REQUIRE_INTERFACE");
        if require {
            w.emit_all(&["HAVE_INTERFACE=", ""]);
        }
        for i in &interfaces {
            let phys = self.zones.get_physical(i)?;
            let base = self.zones.var_base(&phys).to_ascii_uppercase();
            w.emit(&format!("SW_{}_IS_USABLE=", base));
        }
        if wildcards {
            w.emit_all(&["", "for interface in $(find_all_interfaces1); do"]);
            w.push_indent();
            w.emit("case \"$interface\" in");
            w.push_indent();
        } else {
            w.emit("");
        }
        for interface in &interfaces {
            let physical = self.zones.get_physical(interface)?;
            let base = self.zones.var_base(&physical).to_ascii_uppercase();
            if let Some(provider) = self.prov.provider_interfaces.get(interface).cloned() {
                let p = self.prov.table[&provider].clone();
                let iref = self.zones.known_interface(interface).unwrap();
                if wildcards {
                    w.emit(&format!("{})", physical));
                    w.push_indent();
                }
                w.emit(&format!("if [ -z \"$interface\" -o \"$interface\" = \"{}\" ]; then", physical));
                w.push_indent();
                if p.gatewaycase == "detect" {
                    w.emit(&format!("if interface_is_usable {} && [ -n \"{}\" ]; then", physical, p.gateway));
                } else {
                    w.emit(&format!("if interface_is_usable {}; then", physical));
                }
                if require {
                    w.emit("    HAVE_INTERFACE=Yes");
                }
                w.emit(&format!("    SW_{}_IS_USABLE=Yes", base));
                if iref.wildcard {
                    w.emit(&format!("    SW_{}_IS_USABLE=Yes", iref.base.to_ascii_uppercase()));
                }
                w.emit("fi");
                if self.used_address_variable(interface) {
                    let variable = self.get_interface_address(interface);
                    w.emit_all(&[
                        "",
                        &format!("if [ -f ${{VARDIR}}/{}.address ]; then", physical),
                        &format!("    if [ $(cat ${{VARDIR}}/{}.address) != {} ]; then", physical, variable),
                        "        g_forcereload=Yes",
                        "    fi",
                        "fi",
                    ]);
                }
                if self.used_gateway_variable(interface) {
                    let variable = self.get_interface_gateway(interface, false)?;
                    w.emit_all(&[
                        "",
                        &format!("if [ -f ${{VARDIR}}/{}.gateway ]; then", physical),
                        &format!("    if [ $(cat ${{VARDIR}}/{}.gateway) != \"{}\" ]; then", physical, variable),
                        "        g_forcereload=Yes",
                        "    fi",
                        "fi",
                    ]);
                }
                w.pop_indent();
                w.emit("fi\n");
                if wildcards {
                    w.emit(";;");
                    w.pop_indent();
                }
            } else {
                let mut case = physical.clone();
                let wild = case.ends_with('+');
                if wild {
                    case.pop();
                    case.push('*');
                }
                // Perl: interface_address( $interface ) -- by the name in the list
                let variable = format!("sw_{}_address", self.rt_base(interface)).to_ascii_uppercase();
                if wildcards {
                    w.emit(&format!("{})", case));
                    w.push_indent();
                    if wild {
                        w.emit(&format!("if [ -z \"$SW_{}_IS_USABLE\" ]; then", base));
                        w.push_indent();
                        w.emit("if interface_is_usable $interface; then");
                    } else {
                        w.emit(&format!("if interface_is_usable {}; then", physical));
                    }
                } else {
                    w.emit(&format!("if interface_is_usable {}; then", physical));
                }
                if require {
                    w.emit("    HAVE_INTERFACE=Yes");
                }
                w.emit_all(&[&format!("    SW_{}_IS_USABLE=Yes", base), "fi"]);
                if self.used_address_variable(interface) {
                    w.emit_all(&[
                        "",
                        &format!("if [ -f ${{VARDIR}}/{}.address ]; then", physical),
                        &format!("    if [ $(cat ${{VARDIR}}/{}.address) != ${} ]; then", physical, variable),
                        "        g_forcereload=Yes",
                        "    fi",
                        "fi",
                    ]);
                }
                if wildcards {
                    if wild {
                        w.pop_indent();
                        w.emit("fi");
                    }
                    w.emit(";;");
                    w.pop_indent();
                }
            }
        }
        if wildcards {
            w.emit_all(&["*)", "    ;;"]);
            w.pop_indent();
            w.emit("esac");
            w.pop_indent();
            w.emit("done");
        }
        if require {
            w.emit_all(&["", "if [ -z \"$HAVE_INTERFACE\" ]; then", "    case \"$COMMAND\" in", "        start|reload|restore)"]);
            w.emit(if self.family == Family::Ipv4 { "            if shorewall_is_started; then" } else { "            if shorewall6_is_started; then" });
            w.emit_all(&[
                "                fatal_error \"No network interface available\"",
                "            else",
                "                startup_error \"No network interface available\"",
                "            fi",
                "            ;;",
                "    esac",
                "fi",
            ]);
        }
        Ok(true)
    }

    /// The `updown` case for optional non-shared providers (and pseudo-providers).
    // Perl: Providers.pm::compile_updown (nonshared providers)
    pub fn updown_providers(&self, w: &mut Writer) {
        let mut tables: Vec<&String> = self.prov.provider_interfaces.values().collect();
        if self.opts.test {
            tables.sort();
        }
        let nonshared: Vec<&String> = tables.into_iter().filter(|t| self.prov.table[*t].optional).collect();
        if nonshared.is_empty() {
            return;
        }
        let ifs: Vec<&str> = nonshared.iter().map(|t| self.prov.table[*t].physical.as_str()).collect();
        w.emit(&format!("{})", ifs.join("|")));
        w.push_indent();
        w.emit_all(&[
            "if [ \"$state\" = started ]; then",
            "    if [ \"$COMMAND\" = up ]; then",
            "        progress_message3 \"Attempting enable on interface $1\"",
            "        COMMAND=enable",
            "        detect_configuration $1",
            "        enable_provider $1",
            "    else",
            "        progress_message3 \"Attempting disable on interface $1\"",
            "        COMMAND=disable",
            "        detect_configuration $1",
            "        disable_provider $1",
            "    fi",
            "elif [ \"$COMMAND\" = up ]; then",
            "    echo 0 > ${VARDIR}/${1}.status",
            "    COMMAND=start",
            "    progress_message3 \"$g_product attempting start\"",
            "    detect_configuration",
            "    define_firewall",
            "else",
            "    progress_message3 \"$COMMAND on interface $1 ignored\"",
            "fi",
            ";;",
        ]);
        w.pop_indent();
    }

    /// The `updown` case for optional interfaces that are not provider interfaces.
    // Perl: Providers.pm::compile_updown (optional interfaces)
    pub fn updown_optional_plain(&self, w: &mut Writer) -> Result<()> {
        let optional = self.zones.find_interfaces_by_option("optional", false);
        let mut ifs = Vec::new();
        for i in optional.iter().filter(|i| !self.prov.provider_interfaces.contains_key(*i)) {
            ifs.push(self.zones.get_physical(i)?);
        }
        if ifs.is_empty() {
            return Ok(());
        }
        let mut list = ifs.join("|");
        let wild = list.contains('+');
        list = list.replace('+', "*");
        if wild || ifs.len() > 1 {
            w.emit_all(&[&format!("{})", list), "    if [ \"$COMMAND\" = up ]; then", "        echo 0 > ${VARDIR}/${1}.state", "    else", "        echo 1 > ${VARDIR}/${1}.state", "    fi"]);
        } else {
            w.emit_all(&[
                &format!("{})", list),
                "    if [ \"$COMMAND\" = up ]; then",
                &format!("        echo 0 > ${{VARDIR}}/{}.state", list),
                "    else",
                &format!("        echo 1 > ${{VARDIR}}/{}.state", list),
                "    fi",
            ]);
        }
        w.emit_all(&[
            "",
            "    if [ \"$state\" = started ]; then",
            "        COMMAND=reload",
            "        progress_message3 \"$g_product attempting reload\"",
            "        detect_configuration",
            "        define_firewall",
            "    elif [ \"$state\" = stopped ]; then",
            "        COMMAND=start",
            "        progress_message3 \"$g_product attempting start\"",
            "        detect_configuration",
            "        define_firewall",
            "    else",
            "        progress_message3 \"$COMMAND on interface $1 ignored\"",
            "    fi",
            "    ;;",
        ]);
        Ok(())
    }

    pub(crate) fn ipctx(&self) -> crate::ipaddrs::IpCtx<'_> {
        crate::ipaddrs::IpCtx::new(self.family, self.conf.flag("DEFER_DNS_RESOLUTION"), &*self.sys)
    }
}

// Perl: Chains.pm::clear_rule_target
fn clear_target(r: &mut crate::chains::Rule) {
    r.jump = None;
    r.target.clear();
    r.targetopts.clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Errors (message text checked against Perl 5.2.9).
    #[test]
    fn provider_errors_like_perl() {
        use crate::compiler::tests_support::case_error;
        let one = "ISP1 1 1 - eth0 1.2.3.4 -\n";
        for (files, msg) in [
            (vec![("providers", "ISP1 1 1 - eth0 1.2.3.4 balance,fallback\n"), ("mangle", "")], "The 'balance' and 'fallback' options are mutually exclusive"),
            (vec![("providers", "ISP1 1 1 - eth0 1.2.3.4 balance=0\n"), ("mangle", "")], "The balance setting must be non-zero"),
            (vec![("providers", "ISP1 1 1 - eth0 1.2.3.4 -\nISP2 1 2 - eth1 1.2.3.5 -\n"), ("mangle", "")], "Duplicate provider number (1)"),
            (vec![("providers", one), ("rtrules", "- - ISP1 1000\n"), ("mangle", "")], "You must specify either the source or destination in a rtrules entry"),
            (vec![("providers", one), ("routes", "ISP9 10.0.0.0/8 1.2.3.4\n"), ("mangle", "")], "Unknown provider (ISP9)"),
            (vec![("providers", "ISP1 1 1 - eth0 1.2.3.4 frob\n"), ("mangle", "")], "Invalid option (frob)"),
            (vec![("providers", one), ("mangle", ""), ("snat", "MASQUERADE 192.168.1.0/24 eth0(ISP1)\n")], "ISP1 is not a shared-interface provider"),
            (vec![("providers", "ISP1 1 1 - eth0 1.2.3.4 notrack\n")], "There are SAME tcrules but no 'track' providers"),
        ] {
            let mut files = files;
            for f in ["rtrules", "routes"] {
                if !files.iter().any(|(n, _)| *n == f) {
                    files.push((f, ""));
                }
            }
            let e = case_error("v4-providers", &files);
            assert!(e.contains(msg), "expected '{}', got '{}'", msg, e);
        }
    }

    /// Perl 5.2.9 dies in handle_stickiness ("Can't use an undefined value as an
    /// ARRAY reference") when there are load= providers but no tracked ones;
    /// the port compiles such a configuration.
    #[test]
    fn load_providers_without_track_compile() {
        let (mut c, _d) = crate::compiler::tests_support::case_ctx_with(
            "v4-tc-simple",
            &[("providers", "ISP1 1 0x100 - eth0 206.124.146.254 notrack,load=0.6\nISP2 2 0x200 - eth1 detect notrack,load=0.4\n")],
        );
        let text = crate::compiler::compile_to_preview(&mut c).unwrap();
        assert!(text.contains("-j ~ISP1"), "{}", text);
        assert!(!text.contains("setsticky"));
    }

    /// The provider rule lines (`ip rule` add/del and the undo echo) of a
    /// modified case compiled to a script.
    fn rule_lines(case: &str, files: &[(&str, &str)]) -> Vec<String> {
        let (mut c, _d) = crate::compiler::tests_support::case_ctx_with(case, files);
        let text = crate::compiler::compile_to_script(&mut c).unwrap();
        text.lines().map(str::trim).filter(|l| l.contains(" rule add ") || l.contains(" rule del ")).map(String::from).collect()
    }

    /// IPv6 rtrules `iface:net` SOURCE: deliberate divergence from Perl 5.2.9,
    /// which emits the raw column. We emit `iif <physical> from <net>` in the
    /// add, del (persistent/DELETE_THEN_ADD) and undo lines, with the
    /// bracketed form with and without a prefix length, the `<net>` form, and a
    /// logical interface name mapped to its physical name.
    #[test]
    fn v6_rtrules_interface_network_source() {
        let interfaces = "?FORMAT 2\nnet\teth0\t\ttcpflags,forward=1\nnet\teth1\t\toptional,forward=1\nloc\teth2\t\tforward=1\nloc\tlan5\t\tphysical=eth5\n";
        let rtrules = "eth2:[2001:db8:10::]/64\t-\tISP1\t1000\nlan5:[2001:db8:50::1]\t-\tISP2\t1100!\neth2:<2001:db8:60::/56>\t2001:db8:20::/48\tISP1\t1200\n";
        let lines = rule_lines("v6-providers", &[("interfaces", interfaces), ("rtrules", rtrules)]);
        let has = |s: &str| lines.iter().any(|l| l == s);
        for want in [
            "qt $IP -6 rule del iif eth2 from 2001:db8:10::/64 to ::/0 pref 1000",
            "run_ip rule add iif eth2 from 2001:db8:10::/64 to ::/0 pref 1000 table ISP1",
            "echo \"$IP -6 rule del iif eth2 from 2001:db8:10::/64 to ::/0 pref 1000 > /dev/null 2>&1\" >> ${VARDIR}/undo_ISP1_routing",
            "qt $IP -6 rule del iif eth5 from 2001:db8:50::1 to ::/0 pref 1100",
            "run_ip rule add iif eth5 from 2001:db8:50::1 to ::/0 pref 1100 table ISP2",
            "echo \"$IP -6 rule del iif eth5 from 2001:db8:50::1 to ::/0 pref 1100 > /dev/null 2>&1\" >> ${VARDIR}/undo_ISP2_routing",
            "run_ip rule add iif eth2 from 2001:db8:60::/56 to 2001:db8:20::/48 pref 1200 table ISP1",
        ] {
            assert!(has(want), "missing '{}' in\n{}", want, lines.join("\n"));
        }
        assert!(!lines.iter().any(|l| l.contains("eth2:") || l.contains("lan5") || l.contains('[')), "{}", lines.join("\n"));
    }

    /// The IPv4 `iface:net` SOURCE is unchanged (as Perl: physical name, `iif
    /// <dev> from <net>`).
    #[test]
    fn v4_rtrules_interface_network_source_unchanged() {
        let interfaces = "?FORMAT 2\nnet\teth0\t\ttcpflags\nnet\teth1\t\ttcpflags\nnet\teth4\t\toptional\nloc\teth2\t\trouteback\ndmz\teth3\t\toptional\nloc\tlan5\t\tphysical=eth5\n";
        let rtrules = "eth2:192.168.1.0/24\t-\tISP1\t1000\nlan5:10.5.0.1\t-\tISP2\t1100\n";
        let lines = rule_lines("v4-providers", &[("interfaces", interfaces), ("rtrules", rtrules)]);
        for want in [
            "run_ip rule add iif eth2 from 192.168.1.0/24 to 0.0.0.0/0 pref 1000 table 1",
            "echo \"$IP -4 rule del iif eth2 from 192.168.1.0/24 to 0.0.0.0/0 pref 1000 > /dev/null 2>&1\" >> ${VARDIR}/undo_ISP1_routing",
            "run_ip rule add iif eth5 from 10.5.0.1 to 0.0.0.0/0 pref 1100 table 2",
        ] {
            assert!(lines.iter().any(|l| l == want), "missing '{}' in\n{}", want, lines.join("\n"));
        }
    }

    #[test]
    fn perl_number_formatting() {
        assert_eq!(perl_num(1.0), "1");
        assert_eq!(perl_num(0.5), "0.5");
        assert_eq!(perl_num(0.25 + 0.5), "0.75");
        assert_eq!(perl_num(0.1 + 0.2), "0.3");
    }

    #[test]
    fn in_hex_of_strings() {
        assert_eq!(in_hex_str("0x100"), "0x100");
        assert_eq!(in_hex_str("256"), "0x100");
        assert_eq!(in_hex_str("010"), "0xa");
    }
}
