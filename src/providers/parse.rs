// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Reading the providers, rtrules and routes files into `ProvState`, and the
//! route-marking and stickiness rules (Perl: Providers.pm). Writes no script
//! text: `emit.rs` does that from the data.

use crate::ruleset::RuleBuilder;
use super::*;
use crate::chains::{names, ChainId, Jump, Match, OptFlags, Table, To};
use crate::config::capabilities::Cap;
use crate::config::columns::{split_column_list, split_line, split_list, split_list1, SplitOpts};
use crate::config::values::{RouteFilter, TriValue};

/// The columns of a providers entry (`None`: omitted or `-`).
struct ProviderLine {
    table: Option<String>,
    number: Option<String>,
    mark: Option<String>,
    duplicate: Option<String>,
    interface: Option<String>,
    gateway: Option<String>,
    options: Option<String>,
    copy: Option<String>,
}

/// One providers entry while `process_a_provider` works through it: the
/// columns, then what each step works out for the next.
struct ProvEntry {
    pseudo: bool,
    table: String,
    /// The number as decimal text once checked.
    number_s: String,
    number: i64,
    /// The MARK column (until `track` or `tproxy` assigns one).
    mark: Option<String>,
    duplicate: Option<String>,
    copy: Option<String>,
    interface: String,
    /// The address after `interface:`, or from `src=`.
    address: Option<String>,
    /// More than one provider through the interface (`interface:address`).
    shared: bool,
    noautosrc: bool,
    mac: String,
    physical: String,
    wildcard: bool,
    gateway: String,
    /// `detect`, `none`, `specified` or `omitted`.
    gatewaycase: &'static str,
    loose: bool,
    track: bool,
    balance: u64,
    /// `fallback` (-1, or its weight).
    default: i64,
    /// The balance a provider gets without `balance` or `fallback`.
    default_balance: u64,
    optional: bool,
    mtu: String,
    tproxy: bool,
    local: bool,
    /// The `load=` factor.
    load: Option<f64>,
    /// `provider` or `interface` (a pseudo-provider).
    what: &'static str,
    hostroute: bool,
    persistent: bool,
    /// The mark value (0 without a mark).
    val: u64,
    pref: Option<i64>,
}

impl RuleBuilder<'_> {
    fn prov_err(&self, msg: impl Into<String>) -> crate::diag::Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    fn require_mangle_cap(&self, cap: Cap, desc: &str, singular: bool) -> Result<()> {
        self.cx.cfg.conf.require_mangle_capability(&self.cx.cfg.caps, cap, desc, singular)
    }

    /// Perl: Zones.pm::set_interface_option($interface, 'gateway', ...)
    fn set_interface_gateway(&mut self, interface: &str, value: &str) {
        let key = self.cx.zones.lookup(interface).map(|i| i.name.clone()).unwrap_or_else(|| interface.to_string());
        self.prov.iface_gateway.insert(key, value.to_string());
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
        if static_re!(r"^(0x[a-f0-9]+|0[0-7]*|[0-9]*)$").is_match(&provider.to_lowercase()) {
            let n = numeric_value(provider).map(|v| v as i64);
            if let Some(p) = self.prov.table.values().find(|p| Some(p.number) == n || (n.is_none() && p.number == 0)) {
                return Ok(p.name.clone());
            }
        }
        Err(self.err(ErrorKind::Undefined, format!("Unknown provider ({})", provider)))
    }

    /// One providers-file entry (or a pseudo-provider for an optional interface).
    /// Returns false when a pseudo-provider is skipped (wildcard interface).
    // Perl: Providers.pm::process_a_provider
    fn process_a_provider(&mut self, pseudo: bool, line: ProviderLine) -> Result<bool> {
        let ProviderLine { table, number, mark, duplicate, interface: interface_col, gateway: gateway_col, options, copy } = line;
        let Some(table) = table else {
            return Err(self.err(ErrorKind::Missing, "NAME must be specified"));
        };
        if self.prov.table.contains_key(&table) {
            return Err(self.prov_err(format!("Duplicate provider ({})", table)));
        }
        let mut w = ProvEntry {
            pseudo,
            table,
            number_s: String::new(),
            number: 0,
            mark,
            duplicate,
            copy,
            interface: String::new(),
            address: None,
            shared: false,
            noautosrc: false,
            mac: String::new(),
            physical: String::new(),
            wildcard: false,
            gateway: String::new(),
            gatewaycase: "",
            loose: false,
            track: false,
            balance: 0,
            default: 0,
            default_balance: 0,
            optional: false,
            mtu: String::new(),
            tproxy: false,
            local: false,
            load: None,
            what: "",
            hostroute: false,
            persistent: false,
            val: 0,
            pref: None,
        };
        self.provider_number(&mut w, number)?;
        if !self.provider_interface(&mut w, interface_col.as_deref())? {
            return Ok(false);
        }
        self.provider_gateway(&mut w, gateway_col.as_deref())?;
        self.provider_defaults(&mut w);
        if let Some(options) = options {
            for option in split_list(&options, "option")? {
                self.provider_option(&mut w, &option)?;
            }
        }
        self.check_provider_options(&mut w)?;
        self.provider_mark(&mut w)?;
        self.check_provider_table(&mut w)?;
        self.add_provider(w)
    }

    /// The NUMBER column (a pseudo-provider's number is given by the caller).
    fn provider_number(&self, w: &mut ProvEntry, number: Option<String>) -> Result<()> {
        if !w.pseudo {
            if !static_re!(r"^[A-Za-z]\w*$").is_match(&w.table) {
                return Err(self.prov_err(format!("Invalid Provider Name ({})", w.table)));
            }
            let Some(number) = number else {
                return Err(self.err(ErrorKind::Missing, "NUMBER must be specified"));
            };
            let Some(num) = numeric_value(&number) else { return Err(self.prov_err(format!("Invalid Provider number ({})", number))) };
            w.number = num as i64;
            if self.prov.table.values().any(|p| p.number == w.number) {
                return Err(self.prov_err(format!("Duplicate provider number ({})", w.number)));
            }
        } else {
            w.number = number.and_then(|n| n.parse().ok()).unwrap_or(0);
        }
        w.number_s = w.number.to_string();
        Ok(())
    }

    /// The INTERFACE column (`interface[:address]`); false for a
    /// pseudo-provider on a wildcard interface, which is skipped.
    fn provider_interface(&mut self, w: &mut ProvEntry, interface_col: Option<&str>) -> Result<bool> {
        let Some(interface_col) = interface_col else {
            return Err(self.err(ErrorKind::Missing, "INTERFACE must be specified"));
        };
        let (mut interface, address) = match interface_col.split_once(':') {
            Some((i, a)) => (i.to_string(), Some(a.to_string())),
            None => (interface_col.to_string(), None),
        };
        if let Some(a) = &address {
            self.ipctx().validate_address(a, false)?;
            w.shared = true;
            self.require_capability(Cap::RealmMatch, "Configuring multiple providers through one interface", true)?;
        }
        w.address = address;
        self.check_interface_name(&interface)?;
        let Some(iref) = self.cx.zones.known_interface(&interface) else { return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", interface))) };
        if !self.cx.zones.port_to_bridge(&interface).is_empty() {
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
            if w.pseudo {
                return Ok(false);
            }
            return Err(self.prov_err(format!("Wildcard interfaces ({}) may not be used as provider interfaces", physical)));
        }
        w.interface = interface;
        w.physical = physical;
        w.wildcard = iref.wildcard;
        Ok(true)
    }

    /// The GATEWAY column (`detect`, `none`, or `address[,mac]`).
    fn provider_gateway(&mut self, w: &mut ProvEntry, gateway_col: Option<&str>) -> Result<()> {
        let mut gateway = gateway_col.unwrap_or_default().to_string();
        let gatewaycase;
        let gw = gateway.to_lowercase();
        if gw == "detect" {
            if w.shared {
                return Err(self.prov_err("Configuring multiple providers through one interface requires an explicit gateway"));
            }
            gateway = self.get_interface_gateway_p(&w.interface, false, &w.number_s)?;
            gatewaycase = "detect";
            self.set_interface_gateway(&w.interface, "detect");
        } else if gw == "none" {
            if w.shared {
                return Err(self.prov_err("Configuring multiple providers through one interface requires a gateway"));
            }
            gatewaycase = "none";
            gateway = String::new();
            self.set_interface_gateway(&w.interface, "none");
        } else if !gateway.is_empty() {
            let list = crate::chains::expand::split_host_list(&gateway, false)?;
            gateway = list.first().cloned().unwrap_or_default();
            let m = list.get(1).cloned();
            if self.cx.family == Family::Ipv6 {
                if let Some(c) = static_re!(r"^\[(.+)\]$").captures(&gateway) {
                    gateway = c[1].to_string();
                }
            }
            self.ipctx().validate_address(&gateway, false)?;
            if let Some(m) = m {
                let mut m = m.replace('-', ":");
                if let Some(r) = m.strip_prefix('~') {
                    m = r.to_string();
                }
                if !static_re!(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$").is_match(&m) {
                    return Err(self.prov_err(format!("Invalid MAC address ({})", m)));
                }
                w.mac = m;
            }
            gatewaycase = "specified";
            let g = gateway.clone();
            self.set_interface_gateway(&w.interface, &g);
        } else {
            gatewaycase = "omitted";
            if w.shared {
                return Err(self.prov_err("Configuring multiple providers through one interface requires a gateway"));
            }
            gateway = String::new();
            self.set_interface_gateway(&w.interface, if w.pseudo { "detect" } else { "omitted" });
        }
        w.gateway = gateway;
        w.gatewaycase = gatewaycase;
        Ok(())
    }

    /// The settings before the OPTIONS column (a pseudo-provider's, or a
    /// provider's from the configuration and the interface).
    fn provider_defaults(&self, w: &mut ProvEntry) {
        if w.pseudo {
            (w.loose, w.track, w.balance, w.default, w.default_balance, w.optional, w.mtu, w.tproxy, w.local, w.load, w.what, w.hostroute, w.persistent) = (false, false, 0u64, 0i64, 0u64, true, String::new(), false, false, None, "interface", false, false);
        } else {
            let opt = self.cx.zones.known_interface(&w.interface).is_some_and(|i| self.iface_optional(&i)) && self.cx.zones.lookup(&w.interface).is_some();
            (w.loose, w.track, w.balance, w.default, w.default_balance, w.optional, w.mtu, w.tproxy, w.local, w.load, w.what, w.hostroute, w.persistent) =
                (false, self.cx.cfg.conf.track_providers, 0u64, 0i64, if self.cx.cfg.conf.balance_providers { 1 } else { 0 }, opt, String::new(), false, false, None, "provider", true, false);
        }
    }

    /// One option of the OPTIONS column.
    fn provider_option(&mut self, w: &mut ProvEntry, option: &str) -> Result<()> {
        let option = option.to_string();
        let none_err = |ctx: &RuleBuilder, o: &str| ctx.prov_err(format!("'{}' may not be specified when GATEWAY is 'none'", o));
        if option == "track" {
            self.require_mangle_cap(Cap::MangleEnabled, "The 'track' option", true)?;
            w.track = true;
        } else if option == "notrack" {
            w.track = false;
        } else if let Some(c) = static_re!(r"^balance=(\d+)$").captures(&option) {
            if w.gatewaycase == "none" {
                return Err(none_err(self, "balance"));
            }
            let v: u64 = c[1].parse().unwrap_or(0);
            if v == 0 {
                return Err(self.prov_err("The balance setting must be non-zero"));
            }
            w.balance = v;
        } else if option == "balance" || option == "primary" {
            if w.gatewaycase == "none" {
                return Err(none_err(self, &option));
            }
            w.balance = 1;
        } else if option == "loose" {
            w.loose = true;
            w.default_balance = 0;
        } else if option == "optional" {
            if !w.shared {
                self.warn("The 'optional' provider option is deprecated - use the 'optional' interface option instead");
                if self.cx.zones.interfaces.contains_key(&w.interface) {
                    self.prov.iface_optional.insert(w.interface.clone());
                }
            }
            w.optional = true;
        } else if let Some(c) = static_re!(r"^src=(.*)$").captures(&option) {
            if w.shared {
                return Err(self.prov_err("OPTION 'src' not allowed on shared interface"));
            }
            let a = self.ipctx().validate_address(&c[1], true)?;
            w.address = a.into_iter().next().map(|a| a.text);
        } else if let Some(c) = static_re!(r"^mtu=(\d+)$").captures(&option) {
            w.mtu = format!("mtu {} ", &c[1]);
        } else if let Some(c) = static_re!(r"^fallback=(\d+)$").captures(&option) {
            if w.gatewaycase == "none" {
                return Err(none_err(self, "fallback"));
            }
            w.default = c[1].parse().unwrap_or(0);
            w.default_balance = 0;
            if w.default == 0 {
                return Err(self.prov_err("fallback must be non-zero"));
            }
        } else if option == "fallback" {
            if w.gatewaycase == "none" {
                return Err(none_err(self, "fallback"));
            }
            w.default = -1;
            w.default_balance = 0;
        } else if option == "local" || option == "tproxy" {
            if option == "local" {
                self.warn("The 'local' provider option is deprecated in favor of 'tproxy'");
                w.local = true;
            }
            w.tproxy = true;
            if self.cx.cfg.conf.track_providers {
                w.track = false;
            }
            if self.cx.cfg.conf.use_default_rt {
                w.default_balance = 0;
            }
        } else if let Some(c) = static_re!(r"^load=(0?\.\d{1,8})").captures(&option) {
            if w.gatewaycase == "none" {
                return Err(none_err(self, "fallback"));
            }
            // (at most 8 decimals: the value prints back as written with `%1.8f`)
            w.load = Some(format!("0{}", &c[1]).parse().unwrap_or(0.0));
            self.require_capability(Cap::StatisticMatch, &format!("load={}", &c[1]), true)?;
        } else if option == "autosrc" {
            w.noautosrc = false;
        } else if option == "noautosrc" {
            w.noautosrc = true;
        } else if option == "hostroute" {
            w.hostroute = true;
        } else if option == "nohostroute" {
            w.hostroute = false;
        } else if option == "persistent" {
            if self.cx.cfg.conf.restore_default_route {
                self.warn("When RESTORE_DEFAULT_ROUTE=Yes, the 'persistent' option may not work as expected");
            }
            w.persistent = true;
        } else {
            return Err(self.prov_err(format!("Invalid option ({})", option)));
        }
        Ok(())
    }

    /// The options that exclude each other, and those that `local` and
    /// `tproxy` providers and ROUTE_FILTER rule out; a `tproxy` provider
    /// gets the TPROXY mark.
    fn check_provider_options(&mut self, w: &mut ProvEntry) -> Result<()> {
        if w.balance != 0 {
            if w.default != 0 {
                return Err(self.prov_err("The 'balance' and 'fallback' options are mutually exclusive"));
            }
            self.prov.balanced_providers += 1;
        } else if w.default != 0 {
            self.prov.fallback_providers += 1;
        }
        if let Some(load) = w.load {
            if w.balance > 1 {
                return Err(self.prov_err("The 'balance=<weight>' and 'load=<load-factor>' options are mutually exclusive"));
            }
            if w.default > 1 {
                return Err(self.prov_err("The 'fallback=<weight>' and 'load=<load-factor>' options are mutually exclusive"));
            }
            self.prov.maxload += load;
        }
        if !w.tproxy && self.cx.zones.interface_zones(&w.interface).is_empty() {
            return Err(self.prov_err("A provider interface must have at least one associated zone"));
        }
        if w.shared && w.optional {
            return Err(self.prov_err("An interface supporting multiple providers may not be optional"));
        }
        if !w.pseudo {
            if w.local {
                if w.gatewaycase != "omitted" {
                    return Err(self.prov_err("GATEWAY not valid with 'local' provider"));
                }
                if w.track {
                    return Err(self.prov_err("'track' not valid with 'local'"));
                }
                if w.duplicate.is_some() {
                    return Err(self.prov_err("DUPLICATE not valid with 'local'"));
                }
                if w.persistent {
                    return Err(self.prov_err("'persistent' is not valid with 'local"));
                }
            } else if w.tproxy {
                let t = self.prov.tproxies;
                self.prov.tproxies += 1;
                if t > 0 {
                    return Err(self.prov_err("Only one 'tproxy' provider is allowed"));
                }
                if w.gatewaycase != "omitted" {
                    return Err(self.prov_err("GATEWAY not valid with 'tproxy' provider"));
                }
                if w.track {
                    return Err(self.prov_err("'track' not valid with 'tproxy'"));
                }
                if w.duplicate.is_some() {
                    return Err(self.prov_err("DUPLICATE not valid with 'tproxy'"));
                }
                if w.mark.is_some() {
                    return Err(self.prov_err("MARK not allowed with 'tproxy'"));
                }
                if w.persistent {
                    return Err(self.prov_err("'persistent' is not valid with 'tproxy"));
                }
                w.mark = Some(self.cx.cfg.conf.globals.tproxy_mark.to_string());
            } else {
                let rf = self.cx.cfg.conf.route_filter == RouteFilter::Tri(TriValue::On);
                if rf || self.cx.zones.known_interface(&w.interface).is_some_and(|i| i.options.contains_key("routefilter")) {
                    if self.cx.cfg.conf.use_default_rt {
                        return Err(self.prov_err(if rf {
                            "There may be no providers when ROUTE_FILTER=Yes and USE_DEFAULT_RT=Yes"
                        } else {
                            "Providers interfaces may not specify 'routefilter' when USE_DEFAULT_RT=Yes"
                        }));
                    } else if w.balance == 0 {
                        return Err(self.prov_err(if rf {
                            "The 'balance' option is required when ROUTE_FILTER=Yes"
                        } else {
                            "Provider interfaces may not specify 'routefilter' without 'balance' or 'primary'"
                        }));
                    }
                }
            }
        }
        Ok(())
    }

    /// The MARK column (assigned with `track`) and the routing rule's
    /// priority.
    fn provider_mark(&mut self, w: &mut ProvEntry) -> Result<()> {
        if w.mark.is_none() && w.track {
            self.prov.lastmark += 1u64 << u64::from(self.cx.cfg.conf.provider_offset);
            w.mark = Some(self.prov.lastmark.to_string());
        }
        if let Some(mark) = &w.mark {
            self.require_mangle_cap(Cap::MangleEnabled, "Provider marks", false)?;
            if w.tproxy && !w.local {
                w.val = self.cx.cfg.conf.globals.tproxy_mark;
                w.pref = Some(1);
            } else {
                match numeric_value(mark) {
                    Some(v) if v != 0 => w.val = v,
                    _ => return Err(self.prov_err(format!("Invalid Mark Value ({})", mark))),
                }
                self.verify_mark(mark)?;
                if w.val & self.cx.cfg.conf.globals.provider_mask != w.val {
                    return Err(self.prov_err(format!("Invalid Mark Value ({})", mark)));
                }
                if u64::from(self.cx.cfg.conf.provider_bits) == 0 {
                    return Err(self.prov_err("Provider MARK may not be specified when PROVIDER_BITS=0"));
                }
                if self.prov.table.values().any(|p| p.mark == w.val) {
                    return Err(self.prov_err(format!("Duplicate mark value ({})", mark)));
                }
                self.prov.lastmark = w.val;
                w.pref = Some(10000 + w.number - 1);
            }
        }
        Ok(())
    }

    /// The warnings about the interface, the default balance, and the
    /// DUPLICATE and COPY columns.
    fn check_provider_table(&mut self, w: &mut ProvEntry) -> Result<()> {
        if !(w.loose || w.pseudo) {
            if self.cx.zones.known_interface(&w.interface).is_some_and(|i| i.opt("proxyarp") != 0) {
                self.warn("The 'proxyarp' option is dangerous when specified on a Provider interface");
            }
            if self.cx.zones.known_interface(&w.interface).is_some_and(|i| i.opt("proxyndp") != 0) {
                self.warn("The 'proxyndp' option is dangerous when specified on a Provider interface");
            }
        }
        if w.balance == 0 && w.gatewaycase != "none" {
            w.balance = w.default_balance;
        }
        if let Some(p) = self.prov.provider_interfaces.get(&w.interface) {
            return Err(self.prov_err(format!("Interface {} is already associated with non-shared provider {}", w.interface, p)));
        }
        if let Some(duplicate) = &w.duplicate {
            if self.cx.cfg.conf.use_default_rt {
                return Err(self.prov_err("The DUPLICATE column must be empty when USE_DEFAULT_RT=Yes"));
            }
            let p = self.lookup_provider(duplicate).and_then(|n| self.prov.table.get(&n).cloned());
            let n = p.as_ref().map(|p| p.number).unwrap_or(0);
            if !(n != 0 && (n == MAIN_TABLE || n < BALANCE_TABLE)) {
                self.warn(&format!("Unknown routing table ({})", duplicate));
            }
            if p.is_some_and(|p| p.optional) {
                self.warn(&format!("An optional provider ({}) is listed in the DUPLICATE column - enable and disable will not work correctly on that provider", duplicate));
            }
            // the interfaces of the COPY column (checked here, where the
            // line is known; they are looked up with the provider's script)
            if let Some(copy) = w.copy.as_deref().filter(|c| *c != "none") {
                for c in copy.split(',') {
                    self.check_interface_name(c)?;
                }
            }
        } else if let Some(copy) = &w.copy {
            if self.cx.cfg.conf.use_default_rt {
                return Err(self.prov_err("The COPY column must be empty when USE_DEFAULT_RT=Yes"));
            }
            if copy != "none" {
                return Err(self.prov_err("A non-empty COPY column requires that a routing table be specified in the DUPLICATE column"));
            }
        }
        if w.persistent && !w.optional {
            self.warn(&format!("Provider {} is not optional -- the 'persistent' option is ignored", w.table));
            w.persistent = false;
        }
        Ok(())
    }

    /// Record the provider, and its interface as tracked.
    fn add_provider(&mut self, w: ProvEntry) -> Result<bool> {
        let ProvEntry {
            pseudo, mut table, number, mark, duplicate, copy, interface, address, shared, noautosrc, mac, physical, wildcard, gateway, gatewaycase, loose, track, balance, default, optional, mtu, tproxy, local, load, what, hostroute, persistent, val, pref, ..
        } = w;
        let id = if self.cx.cfg.conf.use_rt_names { table.clone() } else { number.to_string() };
        let p = Provider {
            name: table.clone(),
            number,
            id,
            rawmark: mark,
            mark: val,
            interface: interface.clone(),
            physical,
            optional,
            wildcard,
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
            load,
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
                    if v == RouteMarked::Unshared {
                        return Err(self.prov_err(format!("Interface {} is tracked through an earlier provider", interface)));
                    }
                    if !shared {
                        return Err(self.prov_err("Multiple providers through the same interface must have their IP address specified in the INTERFACES column"));
                    }
                }
                None => {
                    self.prov.routemarked_map.insert(interface.clone(), if shared { RouteMarked::Shared } else { RouteMarked::Unshared });
                    self.prov.routemarked_interfaces.push(interface.clone());
                }
            }
            self.prov.routemarked_providers.push(table.clone());
        }
        if load.is_some() {
            self.prov.load_providers.push(table.clone());
        }
        self.prov.order.push(std::mem::take(&mut table));
        Ok(true)
    }

    /// The SOURCE column of an rtrules entry.
    fn rtrule_source(&mut self, source: Option<&str>) -> Result<RuleSource> {
        let ip = self.ipctx();
        let physical = |i: &str| -> Result<String> {
            self.check_interface_name(i)?;
            Ok(self.cx.zones.known_interface(i).map(|r| r.physical).unwrap_or_else(|| i.to_string()))
        };
        let Some(source) = source else {
            return Ok(RuleSource::All);
        };
        if let Some(s) = source.strip_prefix('&') {
            return Ok(RuleSource::Runtime(self.record_runtime_address_provider(s)?));
        }
        if self.cx.family == Family::Ipv4 {
            if source.contains(':') {
                let parts: Vec<&str> = source.splitn(3, ':').collect();
                if parts.len() > 2 {
                    return Err(self.prov_err("Invalid SOURCE"));
                }
                let net = ip.validate_net(parts[1], false)?;
                Ok(RuleSource::IifFrom(physical(parts[0])?, net.to_string()))
            } else if static_re!(r"\..*\..*").is_match(source) {
                Ok(RuleSource::From(ip.validate_net(source, false)?.to_string()))
            } else {
                Ok(RuleSource::Iif(physical(source)?))
            }
        } else if let Some(c) = static_re!(r"^(.+?):<(.+)>\s*$").captures(source).or_else(|| static_re!(r"^(.+?):\[(.+)\]\s*$").captures(source)).or_else(|| static_re!(r"^(.+?):(\[.+?\](?:/\d+))$").captures(source)) {
            // Deliberate divergence from Perl 5.2.9 (user decision 2026-12-11):
            // Perl's branch declares a new lexical $source (`my ($interface,
            // $source) = ...`), so its rule gets the raw SOURCE column (`ip -6
            // rule add eth2:[2001:db8::]/64 ...`), which fails at run time. We
            // emit the intended `iif <physical> from <net>`, as for IPv4.
            let net = ip.validate_net(&c[2], false)?;
            Ok(RuleSource::IifFrom(physical(&c[1])?, net.to_string()))
        } else if static_re!(r":.*:").is_match(source) || static_re!(r"\..*\..*").is_match(source) {
            Ok(RuleSource::From(ip.validate_net(source, false)?.to_string()))
        } else {
            Ok(RuleSource::Iif(physical(source)?))
        }
    }

    // Perl: Providers.pm::add_an_rtrule1
    fn add_an_rtrule1(&mut self, source: Option<&str>, dest: Option<&str>, provider: &str, priority: &str, originalmark: Option<&str>) -> Result<()> {
        let provider = self.find_provider_by_name_or_number(provider)?;
        let number = self.prov.table[&provider].number;
        if number == LOCAL_TABLE || number == UNSPEC_TABLE {
            return Err(self.prov_err(format!("You may not add rules for the {} provider", provider)));
        }
        if source.is_none() && dest.is_none() {
            return Err(self.prov_err("You must specify either the source or destination in a rtrules entry"));
        }
        let dest = match dest {
            Some(d) => Some(self.ipctx().validate_net(d, false)?.to_string()),
            None => None,
        };
        let source = self.rtrule_source(source)?;
        let mut mark = None;
        if let Some(originalmark) = originalmark {
            self.validate_mark(originalmark)?;
            let (m, mask) = match originalmark.split_once('/') {
                Some((m, k)) => (m.to_string(), Some(k.to_string())),
                None => (originalmark.to_string(), None),
            };
            let mask = match mask.filter(|k| !k.is_empty()) {
                Some(k) => in_hex_str(&k),
                None => in_hex(self.cx.cfg.conf.globals.provider_mask),
            };
            mark = Some((in_hex_str(&m), mask));
        }
        let (priority, persistent) = match priority.strip_suffix('!') {
            Some(p) => (p.to_string(), true),
            None => (priority.to_string(), false),
        };
        if priority.is_empty() || priority == "0" || !static_re!(r"^\d{1,5}$").is_match(&priority) {
            return Err(self.prov_err(format!("Invalid priority ({})", priority)));
        }
        self.prov.provider_mut(&provider).rules.push(RtRule { source, dest, mark, priority, persistent });
        Ok(())
    }

    // Perl: Providers.pm::add_an_rtrule
    fn add_an_rtrule(&mut self, text: &str) -> Result<()> {
        let mut sp = split_line(text, "rtrules file", &["source", "dest", "provider", "priority", "mark"], &SplitOpts::default())?;
        let [sources, dests, provider, priority, mark] = sp.take();
        // (PROVIDER and PRIORITY are checked as written: `-` is unknown or invalid)
        let (provider, priority) = (provider.unwrap_or_else(|| "-".into()), priority.unwrap_or_else(|| "-".into()));
        for s in split_column_list(sources.as_deref(), "source")? {
            for d in split_column_list(dests.as_deref(), "dest")? {
                self.add_an_rtrule1(s.as_deref(), d.as_deref(), &provider, &priority, mark.as_deref())?;
            }
        }
        Ok(())
    }

    // Perl: Providers.pm::add_a_route
    fn add_a_route(&mut self, text: &str) -> Result<()> {
        let mut sp = split_line(text, "routes file", &["provider", "dest", "gateway", "device", "options"], &SplitOpts::default())?;
        let [provider, dest, gateway, device, options] = sp.take();
        let Some(provider) = provider else {
            return Err(self.err(ErrorKind::Missing, "PROVIDER must be specified"));
        };
        let provider = self.find_provider_by_name_or_number(&provider)?;
        let Some(dest) = dest else {
            return Err(self.err(ErrorKind::Missing, "DEST must be specified"));
        };
        let mut dest = self.ipctx().validate_net(&dest, false)?.to_string();
        let mut null = None;
        match gateway.as_deref() {
            Some(g @ ("blackhole" | "unreachable" | "prohibit")) => {
                if device.is_some() {
                    return Err(self.prov_err(format!("'{}' routes may not specify a DEVICE", g)));
                }
                null = Some(g.to_string());
            }
            Some(g) => {
                self.ipctx().validate_address(g, true)?;
            }
            None => {}
        }
        let (number, pphys) = {
            let p = &self.prov.table[&provider];
            (p.number, p.physical.clone())
        };
        if let Some(device) = &device {
            self.check_interface_name(device)?;
        }
        let physical = match &device {
            None => pphys,
            Some(device) => self.cx.zones.known_interface(device).map(|i| i.physical).unwrap_or_else(|| device.clone()),
        };
        if number == LOCAL_TABLE || number == UNSPEC_TABLE {
            return Err(self.prov_err(format!("You may not add routes to the {} table", provider)));
        }
        if !dest.contains('/') {
            dest = format!("{}/{}", dest, self.ipctx().vlsm_width());
        }
        if self.prov.table[&provider].routedests.contains(&dest) {
            return Err(self.prov_err(format!("Duplicate DEST ({}) in table ({})", dest, provider)));
        }
        self.prov.provider_mut(&provider).routedests.insert(dest.clone());
        let mut persistent = false;
        if let Some(options) = &options {
            for _ in split_list1(options, "option", false)? {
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
        let via = if let Some(gateway) = gateway {
            if device.is_some() {
                RouteVia::Gateway { gateway, device: Some(physical) }
            } else if let Some(n) = null {
                RouteVia::Null(n)
            } else {
                RouteVia::Gateway { gateway, device: None }
            }
        } else {
            if physical.is_empty() {
                return Err(self.prov_err("You must specify a device for this route"));
            }
            RouteVia::Device(physical)
        };
        if provider == "main" && !self.cx.cfg.conf.null_route_rfc1918.is_empty() && RFC1918.contains(&dest.as_str()) {
            self.warn(&format!("No NULL_ROUTE_RFC1918 route added for {}; there is already a route to that network defined in the routes file", dest));
        }
        self.prov.provider_mut(&provider).routes.push(Route { dest, via, persistent });
        Ok(())
    }

    /// Read the providers, rtrules and routes files into `prov`, and prepare
    /// what the provider functions need (`Provider::script`).
    // Perl: Providers.pm::process_providers
    pub fn process_providers(&mut self, tcdevices: &BTreeSet<String>) -> Result<()> {
        let rt_names = self.cx.cfg.conf.use_rt_names;
        for p in self.prov.table.values_mut() {
            p.id = if rt_names { p.name.clone() } else { p.number.to_string() };
        }
        self.prov.lastmark = 0;
        if self.open_file("providers", 1, false, false, 1)? {
            let mut first = true;
            while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
                if first {
                    first = false;
                    self.cx.diag.progress2(&format!("Compiling {}...", self.cx.cfg.config_path.find_file("providers").display()));
                }
                let mut sp = split_line(&l.text, "providers file", &["table", "number", "mark", "duplicate", "interface", "gateway", "options", "copy"], &SplitOpts::default())?;
                for x in &sp.warnings {
                    self.warn(x);
                }
                let [table, number, mark, duplicate, interface, gateway, options, copy] = sp.take();
                if self.process_a_provider(false, ProviderLine { table, number, mark, duplicate, interface, gateway, options, copy })? {
                    self.prov.providers += 1;
                    self.cx.diag.progress(&format!("   Provider \"{}\" Compiled", l.text));
                }
            }
        }
        self.cx.location = None;
        let mut num: i64 = -65536;
        let optional: Vec<String> = self.real_interfaces().into_iter().filter(|i| self.cx.zones.interfaces.get(i).is_some_and(|r| self.iface_optional(r)) && !self.prov.provider_interfaces.contains_key(i)).collect();
        for i in optional {
            num += 1;
            let table = self.cx.var_bases.var_base(&i);
            let line = ProviderLine { table: Some(table), number: Some(num.to_string()), mark: None, duplicate: None, interface: Some(i), gateway: None, options: None, copy: None };
            if self.process_a_provider(true, line)? {
                self.prov.pseudoproviders += 1;
            }
        }
        if self.prov.providers > 0 {
            // Perl: the 'fallback' weight check uses $fallback and $metrics, which are
            // only set later by add_a_provider (prepare_provider_script here), so it
            // never fires.
            let mut name = "route_rules";
            let mut found = self.open_file(name, 1, false, false, 1)?;
            if found {
                let f1 = self.cx.cfg.config_path.find_file("rtrules");
                if f1.is_file() {
                    let f = self.cx.cfg.config_path.find_file("route_rules");
                    self.warn(&format!("Both {} and {} exist: {} will be ignored", f.display(), f1.display(), f1.display()));
                }
            } else {
                name = "rtrules";
                found = self.open_file(name, 1, false, false, 1)?;
            }
            if found {
                let mut first = true;
                while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
                    if first {
                        first = false;
                        self.cx.diag.progress2(&format!("Compiling {}...", self.cx.cfg.config_path.find_file(name).display()));
                        self.prov.blank_line = true;
                    }
                    self.add_an_rtrule(&l.text)?;
                }
                self.cx.location = None;
            }
        }
        if self.open_file("routes", 1, false, false, 1)? {
            let mut first = true;
            while let Some(l) = self.read(crate::config::reader::ReadOpts::NORMAL_READ)? {
                if first {
                    first = false;
                    self.cx.diag.progress2(&format!("Compiling {}...", self.cx.cfg.config_path.find_file("routes").display()));
                    self.prov.blank_line = true;
                }
                self.add_a_route(&l.text)?;
            }
            self.cx.location = None;
        }
        for name in self.prov.order.clone() {
            self.prepare_provider_script(&name, tcdevices)?;
        }
        Ok(())
    }


    /// What the functions of provider `name` need from the reading stage
    /// (`Provider::script`). Perl computes these in add_a_provider while it
    /// writes the functions: the variable base of the interface, the run-time
    /// address, MAC and gateway variables it records, the fwmark mask (a
    /// capability check) and the COPY list (which may be in error). Done here,
    /// for each provider in order, so that they happen at the same point.
    // Perl: Providers.pm::add_a_provider
    fn prepare_provider_script(&mut self, name: &str, tcdevices: &BTreeSet<String>) -> Result<()> {
        let p = self.prov.table[name].clone();
        let interface = p.interface.as_str();
        let mut s = ProviderScript { dev: self.cx.var_bases.var_base(&p.physical), address: p.address.clone().unwrap_or_default(), ..Default::default() };
        if p.persistent && !p.gateway.is_empty() && s.address.is_empty() {
            s.address = self.get_interface_address_p(interface, true);
        }
        if p.shared {
            let variable = self.get_interface_mac(&p.gateway, interface, &p.name, &p.mac);
            self.prov.provider_mut(name).mac = variable;
        } else if !p.pseudo {
            self.prov.provider_interfaces.insert(p.interface.clone(), p.name.clone());
        }
        if p.rawmark.is_some() && self.cx.cfg.caps.have(Cap::FwmarkRtMask) {
            let g = &self.cx.cfg.conf.globals;
            s.mark_mask = format!("/{}", in_hex(if p.tproxy && !p.local { g.tproxy_mark } else { g.provider_mask }));
        }
        if let (Some(_), Some(copy)) = (&p.duplicate, &p.copy) {
            let copy = if copy == "none" { interface.to_string() } else { format!("{},{}", interface, copy) };
            s.copy = Some(self.copy_routes(&copy)?);
        }
        if !p.gateway.is_empty() && s.address.is_empty() {
            s.address = self.get_interface_address_p(interface, true);
        }
        if p.balance != 0 {
            self.prov.balancing = true;
        } else if p.default > 0 {
            self.prov.fallback = true;
        } else if p.default != 0 {
            self.prov.metrics = true;
        }
        s.tc = !p.shared && tcdevices.contains(interface);
        if p.optional {
            let used_addr = self.used_address_variable(interface);
            let used_gw = self.used_gateway_variable(interface);
            if used_addr {
                s.used_address = Some(self.get_interface_address(interface));
            }
            if used_gw {
                s.used_gateway = Some(self.get_interface_gateway(interface, false)?);
            }
        }
        self.prov.provider_mut(name).script = s;
        Ok(())
    }

    /// The COPY list of a provider with DUPLICATE (its own interface first):
    /// interfaces and null-route types, each once.
    // Perl: Providers.pm::copy_and_edit_table
    fn copy_routes(&self, copy: &str) -> Result<CopyRoutes> {
        let mut copied = BTreeSet::new();
        let mut r = CopyRoutes::default();
        for c in copy.split(',') {
            if copied.insert(c.to_string()) {
                if let Some(i) = self.cx.zones.known_interface(c) {
                    r.interfaces.push(i.physical);
                } else if matches!(c, "blackhole" | "unreachable" | "prohibit") {
                    r.null_routes.push(c.to_string());
                } else {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown interface ({})", c)));
                }
            }
        }
        Ok(r)
    }

    /// The warnings of the provider part of `setup_routing_and_traffic_shaping()`
    /// (`emit::routing` writes it), and the route-marking rules.
    // Perl: Providers.pm::setup_providers
    pub fn setup_providers(&mut self) -> Result<()> {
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
            if !self.prov.routemarked_interfaces.is_empty() || !self.prov.load_providers.is_empty() {
                self.setup_route_marking()?;
            }
        }
        Ok(())
    }

    fn mangle(&self, name: &str) -> Result<ChainId> {
        self.chains.id(Table::Mangle, name)
    }

    /// Marking for `track`ed providers and `load=` balancing.
    // Perl: Providers.pm::setup_route_marking
    fn setup_route_marking(&mut self) -> Result<()> {
        let mask = in_hex(self.cx.cfg.conf.globals.provider_mask);
        let exmask = if self.cx.cfg.caps.have(Cap::Exmark) { format!("/{}", mask) } else { String::new() };
        for c in [Cap::ConnmarkMatch, Cap::Connmark] {
            self.require_capability(c, "The provider 'track' option", true)?;
        }
        let pre = self.mangle("PREROUTING")?;
        let out = self.mangle("OUTPUT")?;
        if self.cx.cfg.conf.zero_marks {
            for c in [pre, out] {
                self.chains.add_ijump(c, Jump::J, "MARK --set-mark 0", vec![])?;
            }
        }
        let restore = format!("CONNMARK --restore-mark --mask {}", mask);
        for c in [pre, out] {
            if self.cx.cfg.conf.restore_routemarks {
                self.chains.add_ijump(c, Jump::J, restore.as_str(), vec![])?;
            } else {
                self.chains.add_ijump(c, Jump::J, restore.as_str(), vec![Match::module("connmark", format!("! --mark 0/{}", mask))])?;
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
                    self.chains.add_ijump(pre, Jump::J, To::Chain(chainref), vec![Match::i(p.physical.clone()), Match::module("mark", format!("--mark 0/{}", mask))])?;
                    self.chains.add_ijump(pre, Jump::J, To::Chain(c1), vec![Match::i(format!("! {}", p.physical)), Match::module("mark", format!("--mark  {}/{}", p.mark_text(), mask))])?;
                    self.chains.add_ijump(out, Jump::J, To::Chain(c2), vec![Match::module("mark", format!("--mark  {}/{}", p.mark_text(), mask))])?;
                    if self.cx.zones.have_ipsec {
                        let fwd = names::forward_chain(&self.ibase(&p.interface));
                        let target = format!("CONNMARK --set-mark 0{}", exmask);
                        let mut m = self.state_imatch("NEW");
                        m.push(Match::module("policy", "--dir in --pol ipsec"));
                        if let (true, Some(fc)) = (self.cx.cfg.caps.have(Cap::MarkAnywhere), self.chains.find(Table::Filter, &fwd)) {
                            self.chains.add_ijump(fc, Jump::J, target.as_str(), m)?;
                        } else if self.cx.cfg.caps.have(Cap::MangleForward) {
                            let mf = self.mangle("FORWARD")?;
                            let mut m2 = vec![Match::i(p.physical.clone())];
                            m2.extend(m);
                            self.chains.add_ijump(mf, Jump::J, target.as_str(), m2)?;
                        }
                    }
                }
                let target = format!("MARK --set-mark {}{}", p.mark_text(), exmask);
                let mut m = self.imatch_source_dev(&p.interface)?;
                if p.shared {
                    if p.optional {
                        self.chains.add_commands(chainref, &[&format!("if [ -n \"{}\" ]; then", p.mac)]);
                        self.chains.incr_cmd_level(chainref);
                    }
                    m.push(Match::module("mac", format!("--mac-source {}", p.mac)));
                    self.chains.add_ijump(chainref, Jump::J, target.as_str(), m)?;
                    if p.optional {
                        self.chains.decr_cmd_level(chainref);
                        self.chains.add_commands(chainref, &["fi\n"]);
                    }
                } else {
                    self.chains.add_ijump(chainref, Jump::J, target.as_str(), m)?;
                }
            }
            self.chains.add_ijump(chainref, Jump::J, format!("CONNMARK --save-mark --mask {}", mask).as_str(), vec![Match::module("mark", format!("! --mark 0/{}", mask))])?;
        }
        if !self.prov.load_providers.is_empty() {
            let c1 = self.chains.new_chain(Table::Mangle, "balance")?;
            self.chains.add_ijump(chainref, Jump::G, To::Chain(c1), vec![Match::module("mark", format!("--mark 0/{}", mask))])?;
            let mut m = self.state_imatch("NEW,RELATED");
            m.push(Match::module("mark", format!("--mark 0/{}", mask)));
            self.chains.add_ijump(out, Jump::J, To::Chain(c1), m)?;
            for p in self.prov.load_providers.clone() {
                let c2 = self.chains.new_chain(Table::Mangle, &format!("~{}", p))?;
                self.chains.set_optflags(c2, OptFlags::DONT_OPTIMIZE | OptFlags::DONT_MOVE | OptFlags::DONT_DELETE);
                self.chains.add_ijump(c1, Jump::J, To::Chain(c2), vec![Match::module("mark", format!("--mark 0/{}", mask))])?;
            }
        }
        Ok(())
    }

    /// Apply the SAME rules collected in `tcpre`/`tcout` to the tracked providers.
    // Perl: Providers.pm::handle_stickiness
    pub fn handle_stickiness(&mut self, havesticky: bool) -> Result<()> {
        let mask = in_hex(self.cx.cfg.conf.globals.provider_mask);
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
                let mark = self.prov.table[&name].mark_text();
                let pre_rules: Vec<_> = self.chains.get(tcpre).rules.iter().filter(|r| r.cmd.is_none() && r.target == "sticky").cloned().collect();
                for r in pre_rules {
                    let stickyref = self.chains.ensure_mangle_chain("sticky")?;
                    let list = format!("sticky{:03}", sticky);
                    sticky += 1;
                    let t = r.module("t").unwrap_or("").to_string();
                    let mut r1 = r.clone();
                    r1.jump = Some(Jump::J);
                    r1.target = "MARK".into();
                    r1.targetopts = format!("--set-mark {}", mark);
                    crate::chains::add_match(&mut r1.matches, Match::module("recent", format!("--name {} --update --seconds {} --reap", list, t)), self.chains.kludgefree)?;
                    let mut r2 = r.clone();
                    clear_target(&mut r2);
                    crate::chains::add_match(&mut r2.matches, Match::module("mark", format!("--mark 0/{}", mask)), self.chains.kludgefree)?;
                    crate::chains::add_match(&mut r2.matches, Match::module("recent", format!("--name {} --remove", list)), self.chains.kludgefree)?;
                    self.add_trule(stickyref, r1);
                    self.add_trule(stickyref, r2);
                    if let Some(ss) = setsticky {
                        let mut r1 = r.clone();
                        clear_target(&mut r1);
                        crate::chains::add_match(&mut r1.matches, Match::module("mark", format!("--mark {}/{}", mark, mask)), self.chains.kludgefree)?;
                        crate::chains::add_match(&mut r1.matches, Match::module("recent", format!("--name {} --set", list)), self.chains.kludgefree)?;
                        self.add_trule(ss, r1);
                    }
                }
                let out_rules: Vec<_> = self.chains.get(tcout).rules.iter().filter(|r| r.cmd.is_none() && r.target == "sticko").cloned().collect();
                for r in out_rules {
                    let list = format!("sticky{:03}", sticky);
                    sticky += 1;
                    let stickoref = self.chains.ensure_mangle_chain("sticko")?;
                    let t = r.module("t").unwrap_or("").to_string();
                    let mut r1 = r.clone();
                    r1.jump = Some(Jump::J);
                    r1.target = "MARK".into();
                    r1.targetopts = format!("--set-mark {}", mark);
                    crate::chains::add_match(&mut r1.matches, Match::module("recent", format!(" --name {} --rdest --update --seconds {} --reap", list, t)), self.chains.kludgefree)?;
                    let mut r2 = r.clone();
                    clear_target(&mut r2);
                    crate::chains::add_match(&mut r2.matches, Match::module("mark", format!("--mark 0/{}", mask)), self.chains.kludgefree)?;
                    crate::chains::add_match(&mut r2.matches, Match::module("recent", format!("--name {} --rdest --remove", list)), self.chains.kludgefree)?;
                    self.add_trule(stickoref, r1);
                    self.add_trule(stickoref, r2);
                    if let Some(so) = setsticko {
                        let mut r1 = r.clone();
                        clear_target(&mut r1);
                        crate::chains::add_match(&mut r1.matches, Match::module("mark", format!("--mark {}", mark)), self.chains.kludgefree)?;
                        crate::chains::add_match(&mut r1.matches, Match::module("recent", format!("--name {} --rdest --set", list)), self.chains.kludgefree)?;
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
            c.optflags |= OptFlags::RETURNS_DONT_MOVE;
        }
        c.rules.push(r);
        c.referenced = true;
    }
}

// Perl: Chains.pm::clear_rule_target
fn clear_target(r: &mut crate::chains::Rule) {
    r.jump = None;
    r.target.clear();
    r.targetopts.clear();
    r.logprefix = false;
}
