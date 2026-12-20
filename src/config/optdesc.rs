// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The `shorewallng.conf` options: one table of names, typed fields, kinds
//! of value and readers (Config.pm %config). It generates [`Opt`] and
//! [`Values`], the validated options with one typed field each.

use super::values::{Automake, Backend, Clampmss, DynamicBlacklist, LogZone, Optimize, OptionValue, RouteFilter, SaveIpsets, Spelled, TableOption, TcEnabled, TrackRules, TriValue};
use crate::family::Family;
use std::any::Any;
use std::borrow::Cow;
use Kind::*;
use TriDefault::*;
use YesNoDefault::*;

/// The kind of value an option takes, as `Conf::validate` checks it. The
/// kinds that carry a default are defaulted from the table; the others are
/// defaulted, if at all, by their own code in `validate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Yes or No (any case), stored as `Yes` or empty.
    YesNo(YesNoDefault),
    /// On, Off or Keep (any case, also Yes and No), stored as `on`, `off`
    /// or empty.
    Tri(TriDefault),
    /// A number of bits, at most 32 (`numeric_option`); a smaller value
    /// becomes `min`.
    Bits { default: u64, min: u64 },
    /// A number, checked by its own rule.
    Number,
    /// A verbosity, -1 to 2.
    Verbosity,
    /// A log level, with an optional `:tag` (`default_log_level`).
    Level(&'static str),
    /// A disposition (DROP, REJECT, A_DROP, ...); which ones are allowed
    /// depends on the option.
    Disposition(&'static str),
    /// One of a few words.
    Choice,
    /// The name of an action, or `none`.
    Action,
    /// A program: a path, or a name looked up in PATH.
    Program,
    /// A file or directory name, or a list of directories.
    Path,
    /// Text kept as written.
    Text,
    /// A syntax of its own (a list, a rate, a mix of yes/no and words, ...).
    Special,
}

/// The default of a yes/no option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YesNoDefault {
    Yes,
    No,
    /// Yes for IPv4, No for IPv6.
    Ipv4Yes,
    /// Computed by `validate` from the capabilities or another option.
    Derived,
}

/// The default of a tri-valued option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriDefault {
    On,
    Off,
    Keep,
    /// On for IPv4, Off for IPv6.
    Ipv4On,
}

impl YesNoDefault {
    /// The default; `None` if it is derived.
    pub const fn value(self, family: Family) -> Option<bool> {
        match (self, family) {
            (Yes, _) | (Ipv4Yes, Family::Ipv4) => Some(true),
            (No, _) | (Ipv4Yes, Family::Ipv6) => Some(false),
            (Derived, _) => None,
        }
    }

    /// The default as stored (`Yes` or empty); `None` if it is derived.
    pub const fn text(self, family: Family) -> Option<&'static str> {
        match self.value(family) {
            Some(true) => Some("Yes"),
            Some(false) => Some(""),
            None => None,
        }
    }
}

impl TriDefault {
    /// The default.
    pub const fn value(self, family: Family) -> TriValue {
        match (self, family) {
            (On, _) | (Ipv4On, Family::Ipv4) => TriValue::On,
            (Off, _) | (Ipv4On, Family::Ipv6) => TriValue::Off,
            (Keep, _) => TriValue::Keep,
        }
    }

    /// The default as stored (`on`, `off` or empty).
    pub const fn text(self, family: Family) -> &'static str {
        match self.value(family) {
            TriValue::On => "on",
            TriValue::Off => "off",
            TriValue::Keep => "",
        }
    }
}

impl Kind {
    /// The fixed default of a yes/no, tri-valued, log level or disposition
    /// option, as stored.
    pub const fn default_text(self, family: Family) -> Option<&'static str> {
        match self {
            YesNo(d) => d.text(family),
            Tri(d) => Some(d.text(family)),
            Level(d) | Disposition(d) => Some(d),
            _ => None,
        }
    }
}

/// Generates `enum Opt` and its lookups, and `struct Values`, from the
/// table. `Opt::ALL` keeps the table's order. A line is
/// `Variant = "NAME", field: Type, kind, CLI|-` and, for an option of one
/// family only, `, Ipv4` or `, Ipv6`. `CLI` marks the options the CLI reads.
macro_rules! options {
    (@cli CLI) => { true };
    (@cli -) => { false };
    (@family) => { None };
    (@family $fam:ident) => { Some(Family::$fam) };
    ($($variant:ident = $name:literal, $field:ident: $ty:ty, $kind:expr, $cli:tt $(, $fam:ident)?;)*) => {
        /// An option of `shorewallng.conf` / `shorewallng6.conf`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Opt {
            $($variant,)*
        }

        /// The options after validation (`Conf::validate`), one typed field
        /// per option. An option that is only text (a path, a program, a
        /// log level, ...) holds it as written or as normalized.
        #[derive(Debug, Clone, Default)]
        pub struct Values {
            $(pub $field: $ty,)*
        }

        impl Values {
            /// The value as text: what `$NAME` expands to in the
            /// configuration files and what the script is given.
            pub fn text(&self, opt: Opt) -> Cow<'_, str> {
                match opt {
                    $(Opt::$variant => OptionValue::text(&self.$field),)*
                }
            }

            /// The field of `opt`, for the validator's typed setters.
            pub(super) fn slot_mut(&mut self, opt: Opt) -> &mut dyn Any {
                match opt {
                    $(Opt::$variant => &mut self.$field,)*
                }
            }
        }

        impl Opt {
            /// Every option, in the order of the table.
            pub const ALL: &'static [Opt] = &[$(Opt::$variant,)*];

            /// Number of options.
            pub const COUNT: usize = Opt::ALL.len();

            /// Name as in the configuration file (`LOG_LEVEL`).
            pub const fn name(self) -> &'static str {
                match self {
                    $(Opt::$variant => $name,)*
                }
            }

            /// The option with this name, in either family.
            pub fn from_name(name: &str) -> Option<Opt> {
                match name {
                    $($name => Some(Opt::$variant),)*
                    _ => None,
                }
            }

            /// The kind of value it takes.
            pub const fn kind(self) -> Kind {
                match self {
                    $(Opt::$variant => $kind,)*
                }
            }

            /// Whether the CLI reads it.
            pub const fn cli(self) -> bool {
                match self {
                    $(Opt::$variant => options!(@cli $cli),)*
                }
            }

            /// The family it belongs to; `None` for both.
            pub const fn family(self) -> Option<Family> {
                match self {
                    $(Opt::$variant => options!(@family $($fam)?),)*
                }
            }
        }
    };
}

// Perl: Config.pm::initialize (%config)
options! {
    Verbosity = "VERBOSITY", verbosity: String, Verbosity, CLI;
    Logformat = "LOGFORMAT", logformat: String, Special, CLI;
    Logtagonly = "LOGTAGONLY", logtagonly: bool, YesNo(No), -;
    Loglimit = "LOGLIMIT", loglimit: String, Special, -;
    Logallnew = "LOGALLNEW", logallnew: String, Level(""), -;
    BlacklistLogLevel = "BLACKLIST_LOG_LEVEL", blacklist_log_level: String, Level(""), -;
    RelatedLogLevel = "RELATED_LOG_LEVEL", related_log_level: String, Level(""), -;
    // only the empty setting is accepted
    Rfc1918LogLevel = "RFC1918_LOG_LEVEL", rfc1918_log_level: (), Special, -;
    MaclistLogLevel = "MACLIST_LOG_LEVEL", maclist_log_level: String, Level(""), -;
    TcpFlagsLogLevel = "TCP_FLAGS_LOG_LEVEL", tcp_flags_log_level: String, Level(""), -;
    SmurfLogLevel = "SMURF_LOG_LEVEL", smurf_log_level: String, Level(""), -;
    LogMartians = "LOG_MARTIANS", log_martians: TriValue, Tri(Ipv4On), -;
    SfilterLogLevel = "SFILTER_LOG_LEVEL", sfilter_log_level: String, Level("info"), -;
    RpfilterLogLevel = "RPFILTER_LOG_LEVEL", rpfilter_log_level: String, Level("info"), -;
    InvalidLogLevel = "INVALID_LOG_LEVEL", invalid_log_level: String, Level(""), -;
    UntrackedLogLevel = "UNTRACKED_LOG_LEVEL", untracked_log_level: String, Level(""), -;
    LogBackend = "LOG_BACKEND", log_backend: String, Choice, -;
    LogLevel = "LOG_LEVEL", log_level: String, Level("info"), -;
    LogZone = "LOG_ZONE", log_zone: LogZone, Choice, -;
    Ip = "IP", ip: String, Program, CLI;
    Tc = "TC", tc: String, Program, CLI;
    Ipset = "IPSET", ipset: String, Program, CLI;
    Path = "PATH", path: String, Path, CLI;
    ShorewallShell = "SHOREWALL_SHELL", shorewall_shell: String, Program, CLI;
    Subsyslock = "SUBSYSLOCK", subsyslock: String, Path, -;
    Modulesdir = "MODULESDIR", modulesdir: String, Path, -;
    ConfigPath = "CONFIG_PATH", config_path: String, Path, CLI;
    Restorefile = "RESTOREFILE", restorefile: String, Path, CLI;
    Lockfile = "LOCKFILE", lockfile: String, Path, CLI;
    Geoipdir = "GEOIPDIR", geoipdir: String, Path, -;
    Nfacct = "NFACCT", nfacct: String, Program, CLI;
    DropDefault = "DROP_DEFAULT", drop_default: String, Action, -;
    RejectDefault = "REJECT_DEFAULT", reject_default: String, Action, -;
    AcceptDefault = "ACCEPT_DEFAULT", accept_default: String, Action, -;
    QueueDefault = "QUEUE_DEFAULT", queue_default: String, Action, -;
    NfqueueDefault = "NFQUEUE_DEFAULT", nfqueue_default: String, Action, -;
    BlacklistDefault = "BLACKLIST_DEFAULT", blacklist_default: String, Action, -;
    // Yes is an error
    Bridging = "BRIDGING", bridging: bool, YesNo(No), -;
    IpForwarding = "IP_FORWARDING", ip_forwarding: TriValue, Tri(On), -;
    AddIpAliases = "ADD_IP_ALIASES", add_ip_aliases: bool, YesNo(Ipv4Yes), -;
    AddSnatAliases = "ADD_SNAT_ALIASES", add_snat_aliases: bool, YesNo(No), -;
    RetainAliases = "RETAIN_ALIASES", retain_aliases: bool, YesNo(No), -;
    TcEnabled = "TC_ENABLED", tc_enabled: Spelled<TcEnabled>, Choice, CLI;
    TcExpert = "TC_EXPERT", tc_expert: bool, YesNo(No), -;
    TcPriomap = "TC_PRIOMAP", tc_priomap: String, Special, -;
    ClearTc = "CLEAR_TC", clear_tc: bool, YesNo(Ipv4Yes), -;
    MarkInForwardChain = "MARK_IN_FORWARD_CHAIN", mark_in_forward_chain: bool, YesNo(No), -;
    // Yes, No or a number
    Clampmss = "CLAMPMSS", clampmss: Clampmss, Special, -;
    // also 0, 1 or 2
    RouteFilter = "ROUTE_FILTER", route_filter: RouteFilter, Tri(Keep), -;
    DetectDnatIpaddrs = "DETECT_DNAT_IPADDRS", detect_dnat_ipaddrs: bool, YesNo(No), -;
    MutexTimeout = "MUTEX_TIMEOUT", mutex_timeout: Spelled<u64>, Number, CLI;
    Adminisabsentminded = "ADMINISABSENTMINDED", adminisabsentminded: bool, YesNo(No), -;
    Blacklist = "BLACKLIST", blacklist: String, Special, -;
    // Yes is ignored with a warning
    Delayblacklistload = "DELAYBLACKLISTLOAD", delayblacklistload: bool, YesNo(No), -;
    // Yes is ignored with a warning
    DynamicZones = "DYNAMIC_ZONES", dynamic_zones: bool, YesNo(No), -;
    MaclistTable = "MACLIST_TABLE", maclist_table: TableOption, Choice, -;
    // seconds, not checked
    MaclistTtl = "MACLIST_TTL", maclist_ttl: String, Text, -;
    SaveIpsets = "SAVE_IPSETS", save_ipsets: SaveIpsets, Special, CLI;
    SaveArptables = "SAVE_ARPTABLES", save_arptables: bool, YesNo(No), CLI;
    Fastaccept = "FASTACCEPT", fastaccept: bool, YesNo(No), -;
    ImplicitContinue = "IMPLICIT_CONTINUE", implicit_continue: bool, YesNo(No), -;
    IpsetWarnings = "IPSET_WARNINGS", ipset_warnings: bool, YesNo(Yes), -;
    // No is ignored with a warning
    UseActions = "USE_ACTIONS", use_actions: bool, YesNo(Yes), -;
    Optimize = "OPTIMIZE", optimize: Optimize, Special, -;
    ExpandPolicies = "EXPAND_POLICIES", expand_policies: bool, YesNo(No), -;
    KeepRtTables = "KEEP_RT_TABLES", keep_rt_tables: bool, YesNo(No), -;
    DeleteThenAdd = "DELETE_THEN_ADD", delete_then_add: bool, YesNo(Yes), -;
    Multicast = "MULTICAST", multicast: bool, YesNo(No), -;
    // a list of modules
    DontLoad = "DONT_LOAD", dont_load: String, Text, -;
    Autocomment = "AUTOCOMMENT", autocomment: bool, YesNo(Yes), -;
    // the default is the MANGLE_ENABLED capability
    MangleEnabled = "MANGLE_ENABLED", mangle_enabled: bool, YesNo(Derived), CLI;
    // Yes is ignored with a warning
    Rfc1918Strict = "RFC1918_STRICT", rfc1918_strict: bool, YesNo(No), -;
    NullRouteRfc1918 = "NULL_ROUTE_RFC1918", null_route_rfc1918: String, Special, -;
    UseDefaultRt = "USE_DEFAULT_RT", use_default_rt: bool, YesNo(No), -;
    RestoreDefaultRoute = "RESTORE_DEFAULT_ROUTE", restore_default_route: bool, YesNo(Yes), -;
    Automake = "AUTOMAKE", automake: Spelled<Automake>, Special, CLI;
    TrackProviders = "TRACK_PROVIDERS", track_providers: bool, YesNo(Yes), -;
    Zone2zone = "ZONE2ZONE", zone2zone: String, Choice, -;
    Accounting = "ACCOUNTING", accounting: bool, YesNo(Yes), -;
    OptimizeAccounting = "OPTIMIZE_ACCOUNTING", optimize_accounting: bool, YesNo(No), -;
    AccountingTable = "ACCOUNTING_TABLE", accounting_table: TableOption, Choice, -;
    DynamicBlacklist = "DYNAMIC_BLACKLIST", dynamic_blacklist: DynamicBlacklist, Special, CLI;
    RequireInterface = "REQUIRE_INTERFACE", require_interface: bool, YesNo(No), -;
    // the default is the MARK capability
    ForwardClearMark = "FORWARD_CLEAR_MARK", forward_clear_mark: bool, YesNo(Derived), -;
    Complete = "COMPLETE", complete: bool, YesNo(No), -;
    Exportmodules = "EXPORTMODULES", exportmodules: bool, YesNo(No), -;
    UsePhysicalNames = "USE_PHYSICAL_NAMES", use_physical_names: bool, YesNo(No), -;
    Helpers = "HELPERS", helpers: String, Special, -;
    Autohelpers = "AUTOHELPERS", autohelpers: bool, YesNo(Yes), -;
    RestoreRoutemarks = "RESTORE_ROUTEMARKS", restore_routemarks: bool, YesNo(Yes), -;
    // read while the file is read, so by the CLI too
    Ignoreunknownvariables = "IGNOREUNKNOWNVARIABLES", ignoreunknownvariables: bool, YesNo(No), CLI;
    Warnoldcapversion = "WARNOLDCAPVERSION", warnoldcapversion: bool, YesNo(Yes), -;
    DeferDnsResolution = "DEFER_DNS_RESOLUTION", defer_dns_resolution: bool, YesNo(Yes), -;
    UseRtNames = "USE_RT_NAMES", use_rt_names: bool, YesNo(No), -;
    TrackRules = "TRACK_RULES", track_rules: TrackRules, Special, -;
    RejectAction = "REJECT_ACTION", reject_action: String, Action, -;
    BasicFilters = "BASIC_FILTERS", basic_filters: bool, YesNo(No), -;
    Workarounds = "WORKAROUNDS", workarounds: bool, YesNo(Yes), CLI;
    Restart = "RESTART", restart: String, Choice, -;
    Docker = "DOCKER", docker: bool, YesNo(No), -;
    Miniupnpd = "MINIUPNPD", miniupnpd: bool, YesNo(No), -;
    VerboseMessages = "VERBOSE_MESSAGES", verbose_messages: bool, YesNo(Yes), -;
    ZeroMarks = "ZERO_MARKS", zero_marks: bool, YesNo(No), -;
    // the default is USE_DEFAULT_RT
    BalanceProviders = "BALANCE_PROVIDERS", balance_providers: bool, YesNo(Derived), -;
    UseNflogSize = "USE_NFLOG_SIZE", use_nflog_size: bool, YesNo(No), -;
    RenameCombined = "RENAME_COMBINED", rename_combined: bool, YesNo(Yes), -;
    // an interface; docker0 with DOCKER=Yes
    DockerBridge = "DOCKER_BRIDGE", docker_bridge: String, Text, -;
    MaclistDisposition = "MACLIST_DISPOSITION", maclist_disposition: String, Disposition("REJECT"), -;
    TcpFlagsDisposition = "TCP_FLAGS_DISPOSITION", tcp_flags_disposition: String, Disposition("DROP"), -;
    BlacklistDisposition = "BLACKLIST_DISPOSITION", blacklist_disposition: String, Disposition("DROP"), -;
    SmurfDisposition = "SMURF_DISPOSITION", smurf_disposition: String, Disposition("DROP"), -;
    SfilterDisposition = "SFILTER_DISPOSITION", sfilter_disposition: String, Disposition("DROP"), -;
    RpfilterDisposition = "RPFILTER_DISPOSITION", rpfilter_disposition: String, Disposition("DROP"), -;
    RelatedDisposition = "RELATED_DISPOSITION", related_disposition: String, Disposition("ACCEPT"), -;
    InvalidDisposition = "INVALID_DISPOSITION", invalid_disposition: String, Disposition("CONTINUE"), -;
    UntrackedDisposition = "UNTRACKED_DISPOSITION", untracked_disposition: String, Disposition("CONTINUE"), -;
    TcBits = "TC_BITS", tc_bits: u32, Bits { default: 8, min: 0 }, -;
    ProviderBits = "PROVIDER_BITS", provider_bits: u32, Bits { default: 8, min: 0 }, -;
    ProviderOffset = "PROVIDER_OFFSET", provider_offset: u32, Bits { default: 0, min: 0 }, -;
    MaskBits = "MASK_BITS", mask_bits: u32, Bits { default: 8, min: 0 }, -;
    ZoneBits = "ZONE_BITS", zone_bits: u32, Bits { default: 0, min: 0 }, -;
    // nftables (the default) or iptables
    Backend = "BACKEND", backend: Backend, Choice, CLI;
    Nft = "NFT", nft: String, Program, CLI;
    Iptables = "IPTABLES", iptables: String, Program, CLI, Ipv4;
    Arptables = "ARPTABLES", arptables: String, Program, CLI, Ipv4;
    Ip6tables = "IP6TABLES", ip6tables: String, Program, CLI, Ipv6;
}

impl Opt {
    /// Position in [`Opt::ALL`].
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Whether `shorewallng.conf` (IPv4) or `shorewallng6.conf` (IPv6) has
    /// it: IPTABLES and ARPTABLES are IPv4 only, IP6TABLES IPv6 only.
    pub fn in_family(self, family: Family) -> bool {
        self.family().is_none_or(|f| f == family)
    }
}

/// The name, as in the configuration file.
impl std::fmt::Display for Opt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_in_table_order() {
        for (i, o) in Opt::ALL.iter().enumerate() {
            assert_eq!(o.index(), i);
            assert_eq!(Opt::from_name(o.name()), Some(*o));
        }
        assert_eq!(Opt::COUNT, 126);
        assert_eq!(Opt::ALL[0].name(), "VERBOSITY");
        assert_eq!(Opt::from_name("STARTUP_ENABLED"), None);
        assert_eq!(Opt::from_name("LOGFILE"), None);
        assert_eq!(Opt::from_name("DISABLE_IPV6"), None);
        assert_eq!(Opt::ALL[Opt::COUNT - 6].name(), "ZONE_BITS");
        assert_eq!(Opt::from_name("EXPAND_RULES"), None);
        assert_eq!(Opt::from_name("log_level"), None);
    }

    #[test]
    fn families() {
        let v4: Vec<&str> = Opt::ALL.iter().filter(|o| !o.in_family(Family::Ipv6)).map(|o| o.name()).collect();
        let v6: Vec<&str> = Opt::ALL.iter().filter(|o| !o.in_family(Family::Ipv4)).map(|o| o.name()).collect();
        assert_eq!(v4, ["IPTABLES", "ARPTABLES"]);
        assert_eq!(v6, ["IP6TABLES"]);
    }

    #[test]
    fn defaults() {
        assert_eq!(Opt::AddIpAliases.kind().default_text(Family::Ipv4), Some("Yes"));
        assert_eq!(Opt::AddIpAliases.kind().default_text(Family::Ipv6), Some(""));
        assert_eq!(Opt::MangleEnabled.kind().default_text(Family::Ipv4), None);
        assert_eq!(Opt::LogMartians.kind().default_text(Family::Ipv4), Some("on"));
        assert_eq!(Opt::LogMartians.kind().default_text(Family::Ipv6), Some("off"));
        assert_eq!(Opt::RouteFilter.kind().default_text(Family::Ipv4), Some(""));
        assert_eq!(Opt::SfilterLogLevel.kind().default_text(Family::Ipv4), Some("info"));
        assert_eq!(Opt::InvalidDisposition.kind().default_text(Family::Ipv4), Some("CONTINUE"));
        assert_eq!(Opt::TcBits.kind(), Kind::Bits { default: 8, min: 0 });
        assert_eq!(Opt::Lockfile.kind().default_text(Family::Ipv4), None);
    }

    /// The kinds that have one type hold it: yes/no a `bool`, a tri-value a
    /// `TriValue`, a number of bits a `u32`; the other options are text
    /// unless the table gives them a type of their own.
    #[test]
    fn field_types_follow_the_kinds() {
        let mut v = Values::default();
        let mut own = Vec::new();
        for &o in Opt::ALL {
            let slot = v.slot_mut(o);
            let ok = match o.kind() {
                YesNo(_) => slot.is::<bool>(),
                Tri(_) => slot.is::<TriValue>() || o == Opt::RouteFilter,
                Bits { .. } => slot.is::<u32>(),
                _ => {
                    if !slot.is::<String>() {
                        own.push(o.name());
                    }
                    true
                }
            };
            assert!(ok, "{}", o);
        }
        assert_eq!(
            own,
            [
                "RFC1918_LOG_LEVEL",
                "LOG_ZONE",
                "TC_ENABLED",
                "CLAMPMSS",
                "MUTEX_TIMEOUT",
                "MACLIST_TABLE",
                "SAVE_IPSETS",
                "OPTIMIZE",
                "AUTOMAKE",
                "ACCOUNTING_TABLE",
                "DYNAMIC_BLACKLIST",
                "TRACK_RULES",
                "BACKEND"
            ]
        );
    }

    #[test]
    fn cli_options() {
        let cli: Vec<&str> = Opt::ALL.iter().filter(|o| o.cli()).map(|o| o.name()).collect();
        assert_eq!(
            cli,
            [
                "VERBOSITY",
                "LOGFORMAT",
                "IP",
                "TC",
                "IPSET",
                "PATH",
                "SHOREWALL_SHELL",
                "CONFIG_PATH",
                "RESTOREFILE",
                "LOCKFILE",
                "NFACCT",
                "TC_ENABLED",
                "MUTEX_TIMEOUT",
                "SAVE_IPSETS",
                "SAVE_ARPTABLES",
                "MANGLE_ENABLED",
                "AUTOMAKE",
                "DYNAMIC_BLACKLIST",
                "IGNOREUNKNOWNVARIABLES",
                "WORKAROUNDS",
                "BACKEND",
                "NFT",
                "IPTABLES",
                "ARPTABLES",
                "IP6TABLES",
            ]
        );
    }
}
