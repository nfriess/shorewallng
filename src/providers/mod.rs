// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Multi-ISP support: the providers, rtrules (route_rules) and routes files,
//! optional interfaces as pseudo-providers, route marking and SAME
//! stickiness.
//!
//! * `parse.rs` reads the files into the typed `ProvState`: the providers,
//!   their rtrules and routes, and what their functions need from the reading
//!   stage (`Provider::script`). It also builds the route-marking and
//!   stickiness rules.
//! * `emit.rs` writes the provider functions, the provider part of
//!   `setup_routing_and_traffic_shaping()` and the optional-interface code of
//!   the script from that data, in the script stage.
//!
//! The reading stage records the run-time variables (addresses, gateways,
//! MAC addresses) and variable names that the provider functions use, at
//! the point where each provider is read and in the same order, and keeps
//! the results; the functions' text is written later from them.

pub mod emit;
mod parse;

use crate::ruleset::RuleBuilder;
use crate::diag::{ErrorKind, Result};
use crate::domatch::{in_hex, numeric_value};
use crate::family::Family;
use crate::zones::ZoneModel;
use indexmap::{IndexMap, IndexSet};
use std::collections::{BTreeSet, HashMap};

pub const LOCAL_TABLE: i64 = 255;
pub const MAIN_TABLE: i64 = 254;
pub const DEFAULT_TABLE: i64 = 253;
pub const BALANCE_TABLE: i64 = 250;
pub const UNSPEC_TABLE: i64 = 0;

/// How a tracked interface is routemarked:
/// `ROUTEMARKED_UNSHARED`): by providers sharing the interface, or by one
/// provider alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteMarked {
    Shared,
    Unshared,
}

/// The SOURCE of an rtrules entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    /// `-`: from any address.
    All,
    /// A network: `from <net>`.
    From(String),
    /// An interface (its physical name): `iif <dev>`.
    Iif(String),
    /// `interface:net`: `iif <dev> from <net>`.
    IifFrom(String, String),
    /// `&interface` or `&{name}`: the run-time address variable (`$NAME`).
    Runtime(String),
}

/// One rtrules entry, kept with the provider it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtRule {
    pub source: RuleSource,
    /// The DEST network; `None` for `-` (any address).
    pub dest: Option<String>,
    /// The MARK column: the mark and the mask, in hex.
    pub mark: Option<(String, String)>,
    /// The PRIORITY, without a trailing `!`.
    pub priority: String,
    /// The PRIORITY ended in `!`: a persistent provider also adds the rule
    /// while it is disabled.
    pub persistent: bool,
}

/// Where a routes entry sends its traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteVia {
    /// GATEWAY, with the physical name of DEVICE when it is given.
    Gateway { gateway: String, device: Option<String> },
    /// GATEWAY `blackhole`, `unreachable` or `prohibit`.
    Null(String),
    /// No GATEWAY: the physical device (DEVICE, or the provider's interface).
    Device(String),
}

/// One routes entry, kept with the provider it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The DEST network, with a prefix length.
    pub dest: String,
    pub via: RouteVia,
    /// The `persistent` option.
    pub persistent: bool,
}

/// The routes a provider with DUPLICATE and COPY copies from the duplicated
/// table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CopyRoutes {
    /// The physical interfaces (the provider's own first) whose routes are copied.
    pub interfaces: Vec<String>,
    /// The `blackhole`, `unreachable` and `prohibit` entries of COPY.
    pub null_routes: Vec<String>,
}

/// What the functions of a provider need from the reading stage.
/// Computing these records run-time variables and variable names, and
/// checks a capability, so the reading stage does it at that point and
/// keeps the results.
#[derive(Debug, Clone, Default)]
pub struct ProviderScript {
    /// The variable base of the physical interface (`setup_<dev>_tc`,
    /// `SW_<DEV>_IS_USABLE`).
    pub dev: String,
    /// The source address of the provider's routes: the address in the
    /// INTERFACE column, `src=`, or the interface's address variable when
    /// there is a gateway. Empty otherwise.
    pub address: String,
    /// The mask of the `fwmark` rule (`/0x...`); empty without the
    /// FWMARK_RT_MASK capability.
    pub mark_mask: String,
    /// DUPLICATE with COPY: what is copied.
    pub copy: Option<CopyRoutes>,
    /// The interface has a shaped tc device (non-shared providers only).
    pub tc: bool,
    /// An optional provider whose interface's address variable the
    /// configuration used before the providers file: the variable.
    pub used_address: Option<String>,
    /// The same for the interface's gateway variable.
    pub used_gateway: Option<String>,
}

/// One entry of the provider table.
#[derive(Debug, Clone, Default)]
pub struct Provider {
    pub name: String,
    pub number: i64,
    /// Name or number, depending on USE_RT_NAMES.
    pub id: String,
    /// The MARK column as written, or the mark that `track` or `tproxy`
    /// assigned (in decimal); `None` without a mark.
    pub rawmark: Option<String>,
    /// The mark value (0 without a mark).
    pub mark: u64,
    pub interface: String,
    pub physical: String,
    pub optional: bool,
    pub wildcard: bool,
    pub gateway: String,
    pub gatewaycase: String,
    pub shared: bool,
    pub default: i64,
    /// The COPY column.
    pub copy: Option<String>,
    pub balance: u64,
    pub pref: Option<i64>,
    pub mtu: String,
    pub noautosrc: bool,
    pub track: bool,
    pub loose: bool,
    /// The DUPLICATE column.
    pub duplicate: Option<String>,
    pub address: Option<String>,
    /// The MAC address of the gateway; for a shared provider, its run-time
    /// variable once the functions are prepared.
    pub mac: String,
    pub local: bool,
    pub tproxy: bool,
    /// The `load=` factor.
    pub load: Option<f64>,
    pub pseudo: bool,
    pub what: &'static str,
    pub hostroute: bool,
    /// The rtrules entries for this provider's table.
    pub rules: Vec<RtRule>,
    /// The routes entries for this provider's table.
    pub routes: Vec<Route>,
    /// The DEST of each routes entry for this table.
    pub routedests: BTreeSet<String>,
    pub persistent: bool,
    pub script: ProviderScript,
}

/// The state of the providers.
#[derive(Debug, Default, Clone)]
pub struct ProvState {
    /// All providers, including the builtin tables (local, main, default, balance, unspec).
    pub table: IndexMap<String, Provider>,
    /// Declared providers and pseudo-providers, in order.
    pub order: Vec<String>,
    pub routemarked_providers: Vec<String>,
    pub routemarked_interfaces: Vec<String>,
    routemarked_map: HashMap<String, RouteMarked>,
    /// Interface -> non-shared provider.
    pub provider_interfaces: IndexMap<String, String>,
    pub load_providers: Vec<String>,
    /// There is a balance provider.
    balancing: bool,
    /// There is a provider with a `fallback=` weight.
    fallback: bool,
    balanced_providers: u32,
    fallback_providers: u32,
    metrics: bool,
    maxload: f64,
    tproxies: u32,
    lastmark: u64,
    /// Number of real providers.
    pub providers: u32,
    pub pseudoproviders: u32,
    /// The `gateway` interface option set by the providers file, keyed by the
    /// interfaces-table name it was set on.
    pub iface_gateway: HashMap<String, String>,
    /// Interfaces made optional by the deprecated `optional` provider option
    /// (the providers file sets it on the interface), by
    /// interfaces-table name. See [`ProvState::iface_optional()`].
    pub iface_optional: IndexSet<String>,
    /// A blank line goes before the provider functions when the
    /// rtrules or the routes file has an entry.
    pub blank_line: bool,
}

impl Provider {
    /// The mark in hex, or `0` without a mark.
    pub fn mark_text(&self) -> String {
        if self.mark != 0 {
            in_hex(self.mark)
        } else {
            "0".into()
        }
    }

    /// The `load=` factor as `%1.8f`.
    pub fn load_text(&self) -> Option<String> {
        self.load.map(|l| format!("{:1.8}", l))
    }
}

impl ProvState {
    /// The provider `name`, already found by a lookup.
    fn provider_mut(&mut self, name: &str) -> &mut Provider {
        // invariant: callers pass a name taken from `table` or returned by
        // find_provider_by_name_or_number; providers are never removed
        self.table.get_mut(name).expect("provider found before")
    }

    pub fn new() -> ProvState {
        let mut s = ProvState::default();
        for (n, num) in [("local", LOCAL_TABLE), ("main", MAIN_TABLE), ("default", DEFAULT_TABLE), ("balance", BALANCE_TABLE), ("unspec", UNSPEC_TABLE)] {
            s.table.insert(n.to_string(), Provider { name: n.into(), number: num, id: num.to_string(), ..Default::default() });
        }
        s
    }

    /// The `gateway` option of an interface given by any name.
    pub fn interface_gateway_option(&self, zm: &ZoneModel, interface: &str) -> Option<String> {
        let key = match zm.lookup(interface) {
            Some(i) => i.name.clone(),
            None if self.iface_gateway.contains_key(interface) => interface.to_string(),
            None => zm.known_interface(interface)?.name,
        };
        self.iface_gateway.get(&key).cloned()
    }

    /// Whether an interface (as found in the zone model) is optional: by its
    /// `optional` option, or because the providers file made it optional
    /// (the providers file's `optional` option).
    pub fn iface_optional(&self, i: &crate::zones::Interface) -> bool {
        i.opt("optional") != 0 || self.iface_optional.contains(&i.name)
    }

    /// The optional interfaces, in the order of the interfaces file
    /// (the interfaces with the `optional` option).
    pub fn optional_interfaces(&self, zm: &ZoneModel) -> Vec<String> {
        zm.order_if.iter().filter(|n| zm.interfaces.get(n.as_str()).is_some_and(|i| !i.root.is_empty() && (i.options.contains_key("optional") || self.iface_optional.contains(n.as_str())))).cloned().collect()
    }

    pub fn have_providers(&self) -> bool {
        self.providers > 0
    }
}

/// A string as hex: kept when it already starts with `0x`,
/// otherwise the (decimal) numeric value of the string in hex.
pub fn in_hex_str(s: &str) -> String {
    if s.starts_with("0x") {
        return s.to_string();
    }
    let digits: String = s.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
    in_hex(digits.parse::<u64>().unwrap_or(0))
}

/// A number as `%.15g` formats it, without trailing zeros (an integer has
/// no fraction).
pub fn format_number(f: f64) -> String {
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

/// The networks NULL_ROUTE_RFC1918 routes.
const RFC1918: [&str; 3] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"];

fn allip(family: Family) -> &'static str {
    family.allip()
}

impl RuleBuilder<'_> {
    /// The `gateway` option of an interface given by any name.
    pub fn interface_gateway_option(&self, interface: &str) -> Option<String> {
        self.prov.interface_gateway_option(&self.cx.zones, interface)
    }

    /// Whether an interface (as found in the zone model) is optional: by its
    /// `optional` option, or because the providers file made it optional
    /// (the providers file's `optional` option).
    pub fn iface_optional(&self, i: &crate::zones::Interface) -> bool {
        self.prov.iface_optional(i)
    }

    /// The optional interfaces, in the order of the interfaces file
    /// (the interfaces with the `optional` option).
    pub fn optional_interfaces(&self) -> Vec<String> {
        self.prov.optional_interfaces(&self.cx.zones)
    }

    /// Look up a provider; returns its realm (its number) if it is a shared provider, else 0.
    pub fn provider_realm(&self, provider: &str) -> Result<i64> {
        let p = match self.prov.table.get(provider) {
            Some(p) => p,
            None => {
                if !static_re!(r"^(0x[a-f0-9]+|0[0-7]*|[0-9]*)$").is_match(provider) {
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

    /// Whether the address variable of an interface has been used.
    fn used_address_variable(&self, interface: &str) -> bool {
        self.rt.used_address_variable(&self.cx.zones, interface)
    }

    /// Whether the gateway variable of an interface has been used.
    fn used_gateway_variable(&self, interface: &str) -> bool {
        self.rt.used_gateway_variable(&self.cx.zones, interface)
    }

    pub(crate) fn ipctx(&self) -> crate::ipaddrs::IpCtx<'_> {
        crate::ipaddrs::IpCtx::new(self.cx.family, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    /// Errors and their message texts.
    #[test]
    fn provider_errors() {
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

    /// load= providers without tracked ones compile.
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

    /// With BALANCE_PROVIDERS=Yes a `tproxy` (or `local`) provider takes no
    /// part in the balanced default route: v4-tc-script's route is that of
    /// its one balanced provider.
    #[test]
    fn tproxy_provider_is_not_balanced() {
        for option in ["tproxy", "local"] {
            let providers = format!("ISP1\t1\t1\t-\teth0\t206.124.146.254\ttrack,primary,hostroute,noautosrc\nISP2\t2\t2\t-\teth1\tnone\ttrack\nTPX\t3\t-\t-\tlo\t-\t{option}\n");
            let (mut c, _d) = crate::compiler::tests_support::case_ctx_with("v4-tc-script", &[("providers", providers.as_str())]);
            let text = crate::compiler::compile_to_script(&mut c).unwrap();
            assert!(c.cfg.conf.balance_providers);
            let routes: Vec<&str> = text.lines().map(str::trim).filter(|l| l.starts_with("DEFAULT_ROUTE=\"")).collect();
            assert_eq!(routes, ["DEFAULT_ROUTE=\"via 206.124.146.254 dev eth0 \""], "{option}");
            assert!(!text.contains("dev lo weight"), "{option}");
        }
    }

    /// The provider rule lines (`ip rule` add/del and the undo echo) of a
    /// modified case compiled to a script.
    fn rule_lines(case: &str, files: &[(&str, &str)]) -> Vec<String> {
        let (mut c, _d) = crate::compiler::tests_support::case_ctx_with(case, files);
        let text = crate::compiler::compile_to_script(&mut c).unwrap();
        text.lines().map(str::trim).filter(|l| l.contains(" rule add ") || l.contains(" rule del ")).map(String::from).collect()
    }

    /// IPv6 rtrules `iface:net` SOURCE: emitted as `iif <physical> from <net>`,
    /// as for IPv4 (not the raw column). The test covers the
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

    /// The IPv4 `iface:net` SOURCE: the physical name, `iif
    /// <dev> from <net>`.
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

    /// The rtrules and routes entries are kept as data with the provider they
    /// name; the script stage writes them.
    #[test]
    fn rtrules_and_routes_are_data() {
        let mut c = crate::compiler::tests_support::case_ctx("v4-providers");
        let rs = crate::compiler::build_ruleset(&mut c).unwrap();
        let t = &rs.prov.table;
        let route = |dest: &str, via: RouteVia| Route { dest: dest.into(), via, persistent: false };
        assert_eq!(t["ISP1"].routes, [route("10.10.0.0/16", RouteVia::Gateway { gateway: "206.124.146.250".into(), device: None })]);
        assert_eq!(t["main"].routes, [route("10.20.0.0/16", RouteVia::Gateway { gateway: "192.168.1.1".into(), device: Some("eth2".into()) })]);
        assert_eq!(t["ISP2"].routes, [route("10.30.0.0/16", RouteVia::Null("blackhole".into()))]);
        assert_eq!(t["ISP3"].routes, [route("10.40.0.0/16", RouteVia::Device("eth4".into()))]);
        let rule = |source: RuleSource, dest: Option<&str>, mark: Option<(&str, &str)>, priority: &str| RtRule {
            source,
            dest: dest.map(String::from),
            mark: mark.map(|(m, k)| (m.into(), k.into())),
            priority: priority.into(),
            persistent: false,
        };
        assert_eq!(t["ISP1"].rules[0], rule(RuleSource::All, Some("172.20.0.0/24"), None, "1000"));
        assert!(matches!(&t["ISP1"].rules[1].source, RuleSource::Runtime(v) if v.starts_with('$')), "{:?}", t["ISP1"].rules[1]);
        assert_eq!(t["ISP2"].rules, [rule(RuleSource::Iif("eth2".into()), None, None, "11000")]);
        assert_eq!(t["main"].rules, [rule(RuleSource::From("192.168.1.0/24".into()), Some("10.0.0.0/8"), None, "1500")]);
        assert_eq!(t["ISP3"].rules, [rule(RuleSource::From("192.168.2.0/24".into()), None, Some(("0x3", "0xff")), "25000")]);
        // what the functions need from the reading stage
        assert_eq!(t["ISP1"].script.copy, Some(CopyRoutes { interfaces: vec!["eth0".into(), "eth2".into()], null_routes: vec![] }));
        assert_eq!(t["ISP1"].script.mark_mask, "/0xff");
        assert!(t["ISP3"].optional && t["ISP3"].script.address.starts_with('$'), "{:?}", t["ISP3"].script);
    }

    /// The provider text is written from the data alone: writing it twice
    /// gives the same text, and the script has it.
    #[test]
    fn provider_text_is_written_from_the_data() {
        for case in ["v4-providers", "v6-providers"] {
            let mut c = crate::compiler::tests_support::case_ctx(case);
            let rs = crate::compiler::build_ruleset(&mut c).unwrap();
            let text = || {
                let (mut f, mut r) = (crate::script::writer::Writer::new(), crate::script::writer::Writer::new());
                emit::functions(&c, &rs, &mut f);
                emit::routing(&c, &rs, &mut r);
                (f.out, r.out)
            };
            let (functions, routing) = text();
            assert_eq!((&functions, &routing), (&text().0, &text().1), "{}", case);
            assert!(functions.contains("start_provider_ISP1() {") && functions.contains("enable_provider() {"), "{}", case);
            assert!(routing.contains("start_provider_ISP1\n"), "{}", case);
            let script = crate::script::gen::generate_script(&mut c, &rs).unwrap();
            assert!(script.contains(functions.trim()) && script.contains(routing.trim()), "{}", case);
        }
    }

    /// An unknown interface in COPY is reported after
    /// the rtrules and routes files.
    #[test]
    fn unknown_copy_interface() {
        let e = crate::compiler::tests_support::case_error("v4-providers", &[("providers", "ISP1 1 1 main eth0 1.2.3.4 - eth9\n"), ("rtrules", ""), ("routes", ""), ("mangle", "")]);
        assert!(e.contains("Unknown interface (eth9)"), "{}", e);
    }

    #[test]
    fn number_formatting() {
        assert_eq!(format_number(1.0), "1");
        assert_eq!(format_number(0.5), "0.5");
        assert_eq!(format_number(0.25 + 0.5), "0.75");
        assert_eq!(format_number(0.1 + 0.2), "0.3");
    }

    #[test]
    fn in_hex_of_strings() {
        assert_eq!(in_hex_str("0x100"), "0x100");
        assert_eq!(in_hex_str("256"), "0x100");
        assert_eq!(in_hex_str("010"), "0xa");
    }
}
