// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The main configuration file (`shorewallng.conf` / `shorewallng6.conf`):
//! option table, dropped-option checks, defaults and validation.
//!
//! Deviation from the plan: options are held in a string-keyed table with typed
//! accessors, plus a typed [`Globals`] struct for the computed values, instead of
//! a ~140-field struct.

use super::capabilities::Capabilities;
use super::columns::split_list;
use crate::diag::{Diag, Error, ErrorKind, Result};
use crate::family::Family;
use indexmap::IndexMap;
use std::path::PathBuf;

/// Every option of the configuration file (IPTABLES / IP6TABLES / ARPTABLES are added per family).
// Perl: Config.pm::initialize (%config)
const OPTION_NAMES: &[&str] = &[
    "STARTUP_ENABLED",
    "VERBOSITY",
    "LOGFILE",
    "LOGFORMAT",
    "LOGTAGONLY",
    "LOGLIMIT",
    "LOGRATE",
    "LOGBURST",
    "LOGALLNEW",
    "BLACKLIST_LOG_LEVEL",
    "RELATED_LOG_LEVEL",
    "RFC1918_LOG_LEVEL",
    "MACLIST_LOG_LEVEL",
    "TCP_FLAGS_LOG_LEVEL",
    "SMURF_LOG_LEVEL",
    "LOG_MARTIANS",
    "LOG_VERBOSITY",
    "STARTUP_LOG",
    "SFILTER_LOG_LEVEL",
    "RPFILTER_LOG_LEVEL",
    "INVALID_LOG_LEVEL",
    "UNTRACKED_LOG_LEVEL",
    "LOG_BACKEND",
    "LOG_LEVEL",
    "LOG_ZONE",
    "IP",
    "TC",
    "IPSET",
    "PERL",
    "PATH",
    "SHOREWALL_SHELL",
    "SUBSYSLOCK",
    "MODULESDIR",
    "CONFIG_PATH",
    "RESTOREFILE",
    "LOCKFILE",
    "GEOIPDIR",
    "NFACCT",
    "DROP_DEFAULT",
    "REJECT_DEFAULT",
    "ACCEPT_DEFAULT",
    "QUEUE_DEFAULT",
    "NFQUEUE_DEFAULT",
    "BLACKLIST_DEFAULT",
    "RSH_COMMAND",
    "RCP_COMMAND",
    "BRIDGING",
    "IP_FORWARDING",
    "ADD_IP_ALIASES",
    "ADD_SNAT_ALIASES",
    "RETAIN_ALIASES",
    "TC_ENABLED",
    "TC_EXPERT",
    "TC_PRIOMAP",
    "CLEAR_TC",
    "MARK_IN_FORWARD_CHAIN",
    "CLAMPMSS",
    "ROUTE_FILTER",
    "DETECT_DNAT_IPADDRS",
    "MUTEX_TIMEOUT",
    "ADMINISABSENTMINDED",
    "BLACKLIST",
    "BLACKLISTNEWONLY",
    "DELAYBLACKLISTLOAD",
    "DISABLE_IPV6",
    "DYNAMIC_ZONES",
    "PKTTYPE",
    "MACLIST_TABLE",
    "MACLIST_TTL",
    "SAVE_IPSETS",
    "SAVE_ARPTABLES",
    "FASTACCEPT",
    "IMPLICIT_CONTINUE",
    "IPSET_WARNINGS",
    "HIGH_ROUTE_MARKS",
    "USE_ACTIONS",
    "OPTIMIZE",
    "SHOREWALL_COMPILER",
    "EXPAND_POLICIES",
    "KEEP_RT_TABLES",
    "DELETE_THEN_ADD",
    "MULTICAST",
    "DONT_LOAD",
    "AUTOCOMMENT",
    "MANGLE_ENABLED",
    "RFC1918_STRICT",
    "NULL_ROUTE_RFC1918",
    "USE_DEFAULT_RT",
    "RESTORE_DEFAULT_ROUTE",
    "FAST_STOP",
    "AUTOMAKE",
    "WIDE_TC_MARKS",
    "TRACK_PROVIDERS",
    "ZONE2ZONE",
    "ACCOUNTING",
    "OPTIMIZE_ACCOUNTING",
    "ACCOUNTING_TABLE",
    "DYNAMIC_BLACKLIST",
    "REQUIRE_INTERFACE",
    "FORWARD_CLEAR_MARK",
    "COMPLETE",
    "EXPORTMODULES",
    "USE_PHYSICAL_NAMES",
    "HELPERS",
    "AUTOHELPERS",
    "RESTORE_ROUTEMARKS",
    "IGNOREUNKNOWNVARIABLES",
    "WARNOLDCAPVERSION",
    "DEFER_DNS_RESOLUTION",
    "USE_RT_NAMES",
    "TRACK_RULES",
    "REJECT_ACTION",
    "BASIC_FILTERS",
    "WORKAROUNDS",
    "LEGACY_RESTART",
    "RESTART",
    "DOCKER",
    "PAGER",
    "MINIUPNPD",
    "VERBOSE_MESSAGES",
    "ZERO_MARKS",
    "FIREWALL",
    "BALANCE_PROVIDERS",
    "PERL_HASH_SEED",
    "USE_NFLOG_SIZE",
    "RENAME_COMBINED",
    "DOCKER_BRIDGE",
    "MACLIST_DISPOSITION",
    "TCP_FLAGS_DISPOSITION",
    "BLACKLIST_DISPOSITION",
    "SMURF_DISPOSITION",
    "SFILTER_DISPOSITION",
    "RPFILTER_DISPOSITION",
    "RELATED_DISPOSITION",
    "INVALID_DISPOSITION",
    "UNTRACKED_DISPOSITION",
    "TC_BITS",
    "PROVIDER_BITS",
    "PROVIDER_OFFSET",
    "MASK_BITS",
    "ZONE_BITS",
];

/// Options removed in shorewallng (plan section 8): eliminated by Shorewall 5.2.
// Perl: Config.pm::%eliminated
const ELIMINATED: &[&str] = &[
    "LOGRATE",
    "LOGBURST",
    "EXPORTPARAMS",
    "LEGACY_FASTSTART",
    "IPSECFILE",
    "WIDE_TC_MARKS",
    "HIGH_ROUTE_MARKS",
    "BLACKLISTNEWONLY",
    "CHAIN_SCRIPTS",
    "MODULE_SUFFIX",
    "MAPOLDACTIONS",
    "INLINE_MATCHES",
    "LOAD_HELPERS_ONLY",
];

/// Renamed-option aliases, now errors.
// Perl: Config.pm::%renamed
const RENAMED: &[(&str, &str)] = &[("AUTO_COMMENT", "AUTOCOMMENT"), ("BLACKLIST_LOGLEVEL", "BLACKLIST_LOG_LEVEL")];

/// Options that exist in the Perl conf but are only reported here (never valid).
const SEE_README: &str = "see the list of dropped features in README.md";

pub const OPTIMIZE_POLICY_MASK: u32 = 0x02;
pub const OPTIMIZE_RULESET_MASK: u32 = 0x1C;
pub const OPTIMIZE_MASK: u32 = 0x1E;
pub const OPTIMIZE_ALL: u32 = 0x1F;

/// Dynamic blacklisting flags.
pub mod dbl {
    pub const NONE: u32 = 0;
    pub const SRC: u32 = 1;
    pub const DST: u32 = 2;
    pub const SRC_DST: u32 = 3;
    pub const CLASSIC: u32 = 4;
    pub const IPSET: u32 = 8;
    pub const DISCONNECT: u32 = 16;
    pub const LOG: u32 = 32;
    pub const NOUPDATE: u32 = 64;
}

/// Values computed from the options (`%globals` in the Perl code).
#[derive(Debug, Clone, Default)]
pub struct Globals {
    pub blacklist_states: String,
    pub dbl: u32,
    pub dbl_ipset_name: String,
    pub dbl_timeout: u32,
    pub dbl_tag: String,
    pub dbl_level: String,
    pub loglimit: String,
    pub logilimit: Vec<String>,
    pub logtagonly: bool,
    pub saved_ipsets: Vec<String>,
    pub zone_offset: u32,
    pub exclusion_mask: u64,
    pub tproxy_mark: u64,
    pub event_mark: u64,
    pub provider_min: u64,
    pub tc_max: u64,
    pub tc_mask: u64,
    pub provider_mask: u64,
    pub zone_mask: u64,
    pub user_mask: u64,
    pub user_bits: u32,
    pub small_max: u64,
    pub maclist_target: String,
    pub related_target: String,
    pub invalid_target: String,
    pub untracked_target: String,
    pub marking_chain: String,
    pub log_rule_numbers: bool,
    pub max_zone_name_length: u32,
    pub tc_script: Option<PathBuf>,
    pub blacklist_log_tag: String,
    pub related_log_tag: String,
    pub maclist_log_tag: String,
    pub tcp_flags_log_tag: String,
    pub smurf_log_tag: String,
    pub rpfilter_log_tag: String,
    pub invalid_log_tag: String,
    pub untracked_log_tag: String,
}

/// The option table.
#[derive(Debug, Clone)]
pub struct Conf {
    family: Family,
    values: IndexMap<String, Option<String>>,
    /// Where each option was set (file:line).
    pub origin: IndexMap<String, String>,
    pub globals: Globals,
    /// Whether NFLOG options use `size` instead of `range` (USE_NFLOG_SIZE).
    nflog_size: bool,
    /// `SW_DBL_IPSET` / `SW_DBL_TIMEOUT` shell variables set by DYNAMIC_BLACKLIST.
    pub sw_dbl: (String, String),
}

/// Services needed while validating.
pub struct ValidateEnv<'a> {
    pub caps: &'a mut Capabilities,
    pub diag: &'a mut Diag,
    pub export: bool,
    /// `find_file` over the CONFIG_PATH.
    pub find_file: &'a dyn Fn(&str) -> Option<PathBuf>,
    pub version: &'a str,
}

fn conf_err(kind: ErrorKind, msg: impl Into<String>) -> Error {
    Error::config(kind, msg, None)
}

fn supplied(v: &Option<String>) -> bool {
    v.as_deref().is_some_and(|s| !s.is_empty())
}

fn perl_true(s: &str) -> bool {
    !s.is_empty() && s != "0"
}

impl Conf {
    pub fn new(family: Family) -> Conf {
        let mut values = IndexMap::new();
        for n in OPTION_NAMES {
            values.insert((*n).to_string(), None);
        }
        values.insert("DONT_LOAD".into(), Some(String::new()));
        match family {
            Family::Ipv4 => {
                values.insert("IPTABLES".into(), None);
                values.insert("ARPTABLES".into(), None);
            }
            Family::Ipv6 => {
                values.insert("IP6TABLES".into(), None);
            }
        }
        Conf { family, values, origin: IndexMap::new(), globals: Globals::default(), nflog_size: false, sw_dbl: (String::new(), "0".into()) }
    }

    /// A minimal table for unit tests in other modules.
    pub fn for_tests(family: Family) -> Conf {
        let mut c = Conf::new(family);
        c.set("IGNOREUNKNOWNVARIABLES", "Yes");
        c.set("VERBOSE_MESSAGES", "Yes");
        c.set("AUTOCOMMENT", "Yes");
        c
    }

    pub fn family(&self) -> Family {
        self.family
    }

    pub fn exists(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    /// Value, `None` if the option is unset.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(|v| v.as_deref())
    }

    /// Value or the empty string.
    pub fn str(&self, name: &str) -> &str {
        self.get(name).unwrap_or("")
    }

    /// Perl truthiness of the value.
    pub fn flag(&self, name: &str) -> bool {
        self.get(name).is_some_and(perl_true)
    }

    /// Numeric value, 0 if unset or not a number.
    pub fn num(&self, name: &str) -> u64 {
        self.get(name).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.values.insert(name.to_string(), Some(value.to_string()));
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v.as_deref().unwrap_or("")))
    }

    /// Check an option name read from the file. Returns the canonical name, or `None` if
    /// the option is unknown (the caller warns and skips it).
    // Perl: Config.pm::process_shorewall_conf
    pub fn check_option_name(&self, var: &str) -> Result<Option<String>> {
        if var == "LEGACY_RESTART" {
            return Err(conf_err(
                ErrorKind::Dropped,
                format!("the LEGACY_RESTART option is no longer supported; use RESTART=restart|reload ({})", SEE_README),
            ));
        }
        if ELIMINATED.contains(&var) {
            return Err(conf_err(
                ErrorKind::Dropped,
                format!("the {} configuration option is no longer supported ({})", var, SEE_README),
            ));
        }
        if let Some((_, new)) = RENAMED.iter().find(|(old, _)| *old == var) {
            return Err(conf_err(ErrorKind::Dropped, format!("the {} option has been renamed; use {}", var, new)));
        }
        if self.exists(var) {
            Ok(Some(var.to_string()))
        } else {
            Ok(None)
        }
    }

    fn default(&mut self, var: &str, val: &str) {
        if !supplied(self.values.get(var).unwrap_or(&None)) {
            self.set(var, val);
        }
    }

    // Perl: Config.pm::default_yes_no
    fn default_yes_no(&mut self, var: &str, val: &str, other: Option<&str>) -> Result<bool> {
        let mut result = true;
        let cur = self.values.get(var).cloned().unwrap_or(None);
        if supplied(&cur) {
            let cur = cur.unwrap().to_lowercase();
            if cur == "no" {
                self.set(var, "");
            } else if let Some(other) = other {
                if other == "*" {
                    if cur == "yes" {
                        self.set(var, "Yes");
                    } else {
                        result = false;
                    }
                } else if cur == other {
                    self.set(var, &cur);
                }
            } else {
                if cur != "yes" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value for {} ({})", var, cur)));
                }
                self.set(var, "Yes");
            }
        } else {
            self.set(var, val);
        }
        Ok(result)
    }

    // Perl: Config.pm::numeric_option
    fn numeric_option(&mut self, option: &str, default: u64, min: u64) -> Result<()> {
        let value = self.get(option).map(str::to_string);
        let mut val = default;
        if let Some(v) = value.filter(|v| !v.is_empty()) {
            val = parse_numeric(&v)
                .filter(|n| *n <= 32)
                .ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for '{}'", v, option)))?;
        }
        if val < min {
            val = min;
        }
        self.set(option, &val.to_string());
        Ok(())
    }

    // Perl: Config.pm::check_trivalue
    fn check_trivalue(&mut self, var: &str, default: &str) -> Result<()> {
        match self.get(var).map(str::to_lowercase) {
            Some(v) => match v.as_str() {
                "yes" | "on" => self.set(var, "on"),
                "no" | "off" => self.set(var, "off"),
                "keep" => self.set(var, ""),
                "" => self.set(var, default),
                _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for {}", v, var))),
            },
            None => self.set(var, default),
        }
        Ok(())
    }

    // Perl: Config.pm::validate_level
    pub fn validate_level(&self, caps: &Capabilities, rawlevel: &str, option: Option<&str>) -> Result<String> {
        let level_error = |lvl: &str| match option {
            Some(o) => conf_err(ErrorKind::InvalidValue, format!("invalid log level ({}) for option {}", lvl, o)),
            None => conf_err(ErrorKind::InvalidValue, format!("invalid log level ({})", lvl)),
        };
        if rawlevel.is_empty() {
            return Ok(String::new());
        }
        let level = rawlevel.to_uppercase();
        let level = level.strip_suffix('!').unwrap_or(&level).to_string();
        let mut value = level.clone();
        let mut qualifier = String::new();
        let is_digit_level = |s: &str| s.len() == 1 && s.as_bytes()[0] >= b'0' && s.as_bytes()[0] <= b'7';
        if !is_digit_level(&value) {
            let vb = value.as_bytes();
            if !vb.is_empty() && (b'0'..=b'7').contains(&vb[0]) {
                qualifier = value[1..].to_string();
                value = value[..1].to_string();
            } else {
                let end = value.bytes().take_while(|c| c.is_ascii_alphanumeric()).count();
                if end == 0 {
                    return Err(level_error(&level));
                }
                let word = value[..end].to_string();
                qualifier = value[end..].to_string();
                value = match valid_level(&word) {
                    Some(v) => v.to_string(),
                    None => return Err(level_error(&level)),
                };
            }
        }
        let describe = |l: &str| match option {
            Some(o) => format!("Log level {} for option {}", l, o),
            None => format!("Log level {}", l),
        };
        if is_digit_level(&value) {
            if !qualifier.is_empty() {
                let mut options = String::new();
                let inner = qualifier
                    .strip_prefix('(')
                    .and_then(|q| q.strip_suffix(')'))
                    .ok_or_else(|| level_error(rawlevel))?
                    .to_lowercase();
                let mut seen: Vec<&str> = Vec::new();
                for o in inner.split(',') {
                    let full = log_option(o).ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("unknown LOG option ({})", o)))?;
                    if !seen.contains(&full) {
                        if !options.is_empty() {
                            options.push(',');
                        }
                        options.push_str(full);
                        seen.push(full);
                    }
                }
                if !options.is_empty() {
                    value = format!("{}({})", value, options);
                }
            }
            caps.require("LOG_TARGET", &describe(&level), true, None)?;
            return Ok(value);
        }
        if value.is_empty() {
            return Ok(String::new());
        }
        if value == "ULOG" {
            return Err(conf_err(ErrorKind::Dropped, "ULOG logging is no longer supported; use NFLOG"));
        }
        caps.require(&format!("{}_TARGET", value), &describe(&level), true, None)?;
        if value == "NFLOG" {
            let suffixes = if self.nflog_size {
                ["group", "size", "threshold", "nlgroup", "cprange", "qthreshold"]
            } else {
                ["group", "range", "threshold", "nlgroup", "cprange", "qthreshold"]
            };
            let mut olevel = value.clone();
            if let Some(inner) = qualifier.strip_prefix('(').and_then(|q| q.strip_suffix(')')) {
                let opts: Vec<&str> = inner.split(',').collect();
                if opts.len() > 3 {
                    return Err(level_error(rawlevel));
                }
                for (i, o) in opts.iter().enumerate() {
                    if !o.is_empty() {
                        if !o.as_bytes()[0].is_ascii_digit() {
                            return Err(level_error(rawlevel));
                        }
                        olevel.push_str(&format!(" --nflog-{} {}", suffixes[i], o));
                    }
                }
            } else if qualifier.starts_with(" --") {
                return Ok(rawlevel.to_string());
            } else if !qualifier.is_empty() {
                return Err(level_error(rawlevel));
            }
            return Ok(olevel);
        }
        // LOGMARK
        let sublevel;
        if !qualifier.is_empty() {
            if qualifier.starts_with(" --") {
                return Ok(rawlevel.to_string());
            }
            let inner = qualifier
                .strip_prefix('(')
                .and_then(|q| q.strip_suffix(')'))
                .filter(|q| !q.is_empty())
                .ok_or_else(|| level_error(rawlevel))?;
            sublevel = if is_digit_level(inner) {
                inner.to_string()
            } else {
                match valid_level(inner) {
                    Some(v) if is_digit_level(v) => v.to_string(),
                    _ => return Err(level_error(rawlevel)),
                }
            };
        } else {
            sublevel = "6".to_string();
        }
        Ok(format!("LOGMARK --log-level {}", sublevel))
    }

    // Perl: Config.pm::default_log_level
    fn default_log_level(&mut self, name: &str, default: &str, caps: &Capabilities) -> Result<()> {
        let mut value = self.str(name).to_string();
        if value == "$LOG_LEVEL" {
            value = self.str("LOG_LEVEL").to_string();
        }
        if value.is_empty() {
            let v = self.validate_level(caps, default, Some(name))?;
            self.set(name, &v);
        } else {
            let (lv, tag) = match value.split_once(':') {
                Some((a, b)) => (a.to_string(), Some(b.to_string())),
                None => (value.clone(), None),
            };
            let v = self.validate_level(caps, &lv, Some(name))?;
            self.set(name, &v);
            if let Some(tag) = tag.filter(|t| !t.is_empty()) {
                let g = &mut self.globals;
                match name {
                    "BLACKLIST_LOG_LEVEL" => g.blacklist_log_tag = tag,
                    "RELATED_LOG_LEVEL" => g.related_log_tag = tag,
                    "MACLIST_LOG_LEVEL" => g.maclist_log_tag = tag,
                    "TCP_FLAGS_LOG_LEVEL" => g.tcp_flags_log_tag = tag,
                    "SMURF_LOG_LEVEL" => g.smurf_log_tag = tag,
                    "RPFILTER_LOG_LEVEL" => g.rpfilter_log_tag = tag,
                    "INVALID_LOG_LEVEL" => g.invalid_log_tag = tag,
                    "UNTRACKED_LOG_LEVEL" => g.untracked_log_tag = tag,
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Validate the options, supply defaults and compute the globals.
    // Perl: Config.pm::get_configuration (from the helpers section to the end)
    pub fn validate(&mut self, env: &mut ValidateEnv) -> Result<()> {
        let family = self.family;
        let v6 = family == Family::Ipv6;
        let version = env.version.to_string();

        self.select_helpers(env.caps)?;

        // LOGLIMIT
        let rate = self.str("LOGLIMIT").to_string();
        if !rate.is_empty() {
            self.globals.loglimit = parse_loglimit(&rate, env.caps)?;
        } else {
            self.globals.loglimit = String::new();
        }
        if !self.globals.loglimit.is_empty() {
            let l = self.globals.loglimit.trim_end().to_string();
            let mut it = l.splitn(3, ' ');
            let _ = it.next();
            self.globals.logilimit = it.map(str::to_string).collect();
        } else {
            self.globals.logilimit = Vec::new();
        }

        self.check_trivalue("IP_FORWARDING", "on")?;

        if env.caps.number("KERNELVERSION") < 20631 {
            self.check_trivalue("ROUTE_FILTER", "")?;
        } else {
            let val = self.str("ROUTE_FILTER").to_string();
            if !val.is_empty() && val.bytes().any(|c| c.is_ascii_digit()) {
                let n = parse_numeric(&val).unwrap_or(99);
                if n >= 3 {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for ROUTE_FILTER", val)));
                }
            } else {
                self.check_trivalue("ROUTE_FILTER", "")?;
            }
        }

        if v6 {
            let val = self.str("ROUTE_FILTER");
            if !val.is_empty() && val != "off" {
                return Err(conf_err(ErrorKind::InvalidValue, format!("ROUTE_FILTER={} is not supported in IPv6", val)));
            }
            self.check_trivalue("LOG_MARTIANS", "off")?;
            if self.str("LOG_MARTIANS") == "on" {
                return Err(conf_err(ErrorKind::InvalidValue, "LOG_MARTIANS=On is not supported in IPv6"));
            }
        } else {
            self.check_trivalue("LOG_MARTIANS", "on")?;
        }

        self.default("SHOREWALL_SHELL", "/bin/sh");
        self.default("STARTUP_LOG", "");

        if !self.str("STARTUP_LOG").is_empty() {
            if self.get("LOG_VERBOSITY").is_some_and(|v| v.is_empty()) {
                self.set("LOG_VERBOSITY", "2");
            } else if let Some(v) = self.get("LOG_VERBOSITY").map(str::to_string) {
                let n = parse_signed(&v).filter(|n| (-1..=2).contains(n)).ok_or_else(|| {
                    conf_err(ErrorKind::InvalidValue, format!("invalid LOG_VERBOSITY ({})", v))
                })?;
                if n < 0 {
                    self.set("STARTUP_LOG", "");
                }
                self.set("LOG_VERBOSITY", &n.to_string());
            } else {
                self.set("LOG_VERBOSITY", "2");
            }
        } else {
            self.set("LOG_VERBOSITY", "-1");
        }

        self.default_yes_no("ADD_IP_ALIASES", if v6 { "" } else { "Yes" }, None)?;
        self.default_yes_no("ADD_SNAT_ALIASES", "", None)?;
        self.default_yes_no("DETECT_DNAT_IPADDRS", "", None)?;
        self.default_yes_no("CLEAR_TC", if v6 { "" } else { "Yes" }, None)?;

        let clampmss = self.get("CLAMPMSS").map(str::to_string);
        match clampmss.filter(|v| !v.is_empty()) {
            Some(v) => {
                if !v.bytes().all(|c| c.is_ascii_digit()) {
                    self.default_yes_no("CLAMPMSS", "", None)?;
                }
                if self.flag("CLAMPMSS") {
                    env.caps.require("TCPMSS_TARGET", &format!("CLAMPMSS={}", v), true, None)?;
                }
            }
            None => self.set("CLAMPMSS", ""),
        }

        if !(self.flag("ADD_IP_ALIASES") || self.flag("ADD_SNAT_ALIASES")) {
            self.set("RETAIN_ALIASES", "");
        } else {
            self.default_yes_no("RETAIN_ALIASES", "", None)?;
            if v6 && self.flag("RETAIN_ALIASES") {
                env.diag.warning(None, "RETAIN_ALIASES=Yes is ignored for IPv6");
            }
        }

        self.default_yes_no("ADMINISABSENTMINDED", "", None)?;
        self.default_yes_no("DISABLE_IPV6", "", None)?;

        self.unsupported_yes_no_warning("DYNAMIC_ZONES", &version, env.diag)?;
        self.unsupported_yes_no("BRIDGING", &version)?;
        self.unsupported_yes_no_warning("RFC1918_STRICT", &version, env.diag)?;

        let val = self.str("SAVE_IPSETS").to_string();
        if !self.default_yes_no("SAVE_IPSETS", "", Some("*"))? {
            if val == "ipv4" {
                if v6 {
                    return Err(conf_err(ErrorKind::InvalidValue, "SAVE_IPSETS=ipv4 is invalid in shorewallng6.conf"));
                }
            } else {
                let sets = split_list(&val, "ipset")?;
                self.globals.saved_ipsets = sets;
                self.set("SAVE_IPSETS", "");
            }
            if self.flag("SAVE_IPSETS") {
                env.caps.require("IPSET_V5", &format!("SAVE_IPSETS={}", val), true, None)?;
            }
        }

        self.default_yes_no("SAVE_ARPTABLES", "", None)?;
        self.default_yes_no("STARTUP_ENABLED", "Yes", None)?;
        self.default_yes_no("DELAYBLACKLISTLOAD", "", None)?;
        if self.flag("DELAYBLACKLISTLOAD") {
            env.diag.warning(None, &format!("DELAYBLACKLISTLOAD=Yes is not supported by Shorewallng {}", version));
        }
        self.default_yes_no("LOGTAGONLY", "", None)?;
        self.globals.logtagonly = self.flag("LOGTAGONLY");
        self.default_yes_no("FASTACCEPT", "", None)?;

        // BLACKLIST states
        let val = self.get("BLACKLIST").map(str::to_string).filter(|v| !v.is_empty());
        if let Some(val) = val {
            if val == "ALL" {
                self.globals.blacklist_states = "ALL".into();
            } else {
                let mut states: Vec<&str> = Vec::new();
                let list = split_list(&val, "BLACKLIST")?;
                for s in &list {
                    if !["NEW", "RELATED", "ESTABLISHED", "INVALID", "UNTRACKED"].contains(&s.as_str()) {
                        return Err(conf_err(ErrorKind::InvalidValue, format!("invalid BLACKLIST state ({})", s)));
                    }
                    if states.contains(&s.as_str()) {
                        return Err(conf_err(ErrorKind::Duplicate, format!("duplicate BLACKLIST state({})", s)));
                    }
                    states.push(s.as_str());
                }
                if self.flag("FASTACCEPT") && states.contains(&"ESTABLISHED") {
                    return Err(conf_err(ErrorKind::InvalidValue, "ESTABLISHED state may not be specified when FASTACCEPT=Yes"));
                }
                if states.contains(&"UNTRACKED") {
                    env.caps.require("RAW_TABLE", "UNTRACKED state", true, None)?;
                }
                let ordered: Vec<&str> = ["NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"].into_iter().filter(|s| states.contains(s)).collect();
                self.globals.blacklist_states = ordered.join(",");
            }
        } else if env.caps.have("RAW_TABLE")? {
            self.globals.blacklist_states = if self.flag("FASTACCEPT") { "NEW,INVALID,UNTRACKED" } else { "NEW,ESTABLISHED,INVALID,UNTRACKED" }.into();
        } else {
            self.globals.blacklist_states = if self.flag("FASTACCEPT") { "NEW,INVALID" } else { "NEW,INVALID,ESTABLISHED" }.into();
        }

        self.default_yes_no("IMPLICIT_CONTINUE", "", None)?;
        self.default_yes_no("TC_EXPERT", "", None)?;
        self.default_yes_no("USE_ACTIONS", "Yes", None)?;
        if !self.flag("USE_ACTIONS") {
            env.diag.warning(None, &format!("USE_ACTIONS=No is not supported by Shorewallng {}", version));
        }
        self.default_yes_no("EXPAND_POLICIES", "", None)?;
        self.default_yes_no("KEEP_RT_TABLES", "", None)?;
        self.default_yes_no("USE_RT_NAMES", "", None)?;
        self.default_yes_no("DELETE_THEN_ADD", "Yes", None)?;
        self.default_yes_no("AUTOCOMMENT", "Yes", None)?;
        self.default_yes_no("MULTICAST", "", None)?;
        self.default_yes_no("MARK_IN_FORWARD_CHAIN", "", None)?;
        self.default_yes_no("RENAME_COMBINED", "Yes", None)?;

        match self.get("TRACK_RULES").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if v.eq_ignore_ascii_case("file") {
                    self.set("TRACK_RULES", "File");
                } else {
                    self.default_yes_no("TRACK_RULES", "", None)?;
                }
            }
            None => self.set("TRACK_RULES", ""),
        }
        if self.str("TRACK_RULES") != "File" {
            self.origin.clear();
        }

        self.default_yes_no("BASIC_FILTERS", "", None)?;
        self.default_yes_no("WORKAROUNDS", "Yes", None)?;
        self.default_yes_no("DOCKER", "", None)?;

        if self.flag("DOCKER") {
            if v6 {
                return Err(conf_err(ErrorKind::InvalidValue, "DOCKER=Yes is not allowed in shorewallng6"));
            }
            env.caps.require("IPTABLES_S", "DOCKER=Yes", true, None)?;
            env.caps.require("ADDRTYPE", "  DOCKER=Yes", true, None)?;
            self.default("DOCKER_BRIDGE", "docker0");
        } else if v6 {
            if let Some(v) = self.get("DOCKER_BRIDGE").filter(|v| !v.is_empty()) {
                env.diag.warning(None, &format!("DOCKER_BRIDGE={} ignored by shorewallng6", v));
            }
        }

        match self.get("RESTART").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if v != "restart" && v != "reload" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value for RESTART ({})", v)));
                }
            }
            None => self.set("RESTART", "reload"),
        }

        if self.flag("BASIC_FILTERS") {
            env.caps.require("BASIC_EMATCH", "BASIC_FILTERS=Yes", true, None)?;
        }

        let val = self.str("REJECT_ACTION").to_string();
        if !val.is_empty() {
            let ok = val.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && val.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            if !ok {
                return Err(conf_err(ErrorKind::InvalidValue, format!("invalid Reject Action Name ({})", val)));
            }
        } else {
            self.set("REJECT_ACTION", "");
        }

        if self.flag("TRACK_RULES") {
            env.caps.require("COMMENTS", "TRACK_RULES=Yes", true, None)?;
        }

        let mangle_default = if env.caps.have("MANGLE_ENABLED")? { "Yes" } else { "" };
        self.default_yes_no("MANGLE_ENABLED", mangle_default, None)?;
        self.default_yes_no("USE_DEFAULT_RT", "", None)?;
        self.default_yes_no("RESTORE_DEFAULT_ROUTE", "Yes", None)?;
        self.default_yes_no("TRACK_PROVIDERS", "Yes", None)?;
        let bp = if self.flag("USE_DEFAULT_RT") { "Yes" } else { "" };
        self.default_yes_no("BALANCE_PROVIDERS", bp, None)?;
        self.default_yes_no("USE_NFLOG_SIZE", "", None)?;

        let val = self.str("AUTOMAKE").to_string();
        if !(val.eq_ignore_ascii_case("recursive")) {
            let numeric = !val.is_empty() && val.len() <= 2 && val.bytes().all(|c| c.is_ascii_digit());
            if !numeric {
                self.default_yes_no("AUTOMAKE", "", None)?;
            }
        }

        if self.flag("USE_NFLOG_SIZE") {
            if env.caps.have("NFLOG_SIZE")? {
                self.nflog_size = true;
            } else {
                return Err(conf_err(ErrorKind::Capability, "USE_NFLOG_SIZE=Yes, but the --nflog-size capability is not present"));
            }
        } else {
            self.nflog_size = false;
        }

        let v = self.str("NULL_ROUTE_RFC1918").to_string();
        if !["blackhole", "unreachable", "prohibit"].contains(&v.as_str()) {
            self.default_yes_no("NULL_ROUTE_RFC1918", "", None)?;
            if self.flag("NULL_ROUTE_RFC1918") {
                self.set("NULL_ROUTE_RFC1918", "blackhole");
            }
        }

        self.default_yes_no("ACCOUNTING", "Yes", None)?;
        self.default_yes_no("OPTIMIZE_ACCOUNTING", "", None)?;

        match self.get("ACCOUNTING_TABLE").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(value) => {
                if value != "filter" && value != "mangle" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid ACCOUNTING_TABLE setting ({})", value)));
                }
                if value == "mangle" && !self.flag("MANGLE_ENABLED") {
                    return Err(conf_err(ErrorKind::InvalidValue, "ACCOUNTING_TABLE=mangle not allowed with MANGLE_ENABLED=No"));
                }
            }
            None => self.set("ACCOUNTING_TABLE", "filter"),
        }

        self.validate_dynamic_blacklist(env)?;

        self.default_yes_no("REQUIRE_INTERFACE", "", None)?;
        let fcm = if env.caps.have("MARK")? { "Yes" } else { "" };
        self.default_yes_no("FORWARD_CLEAR_MARK", fcm, None)?;
        self.default_yes_no("COMPLETE", "", None)?;
        self.default_yes_no("EXPORTMODULES", "", None)?;
        self.default_yes_no("USE_PHYSICAL_NAMES", "", None)?;
        self.default_yes_no("IPSET_WARNINGS", "Yes", None)?;
        self.default_yes_no("AUTOHELPERS", "Yes", None)?;
        self.default_yes_no("RESTORE_ROUTEMARKS", "Yes", None)?;
        self.default_yes_no("IGNOREUNKNOWNVARIABLES", "Yes", None)?;
        self.default_yes_no("WARNOLDCAPVERSION", "Yes", None)?;
        self.default_yes_no("DEFER_DNS_RESOLUTION", "Yes", None)?;
        self.default_yes_no("MINIUPNPD", "", None)?;
        self.default_yes_no("VERBOSE_MESSAGES", "Yes", None)?;
        self.default_yes_no("ZERO_MARKS", "", None)?;

        if self.get("IPSET") == Some("ipset") {
            self.set("IPSET", "");
        }

        if self.flag("FORWARD_CLEAR_MARK") {
            self.require_mangle_capability(env.caps, "MARK", "FORWARD_CLEAR_MARK=Yes", true)?;
        }

        self.validate_mark_geometry(env)?;

        match self.get("ZONE2ZONE").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if v != "2" && v != "-" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid ZONE2ZONE value ( {} )", v)));
                }
            }
            None => self.set("ZONE2ZONE", "-"),
        }

        self.default("BLACKLIST_DISPOSITION", "DROP");
        let val = self.str("BLACKLIST_DISPOSITION").to_string();
        if !(val == "DROP" || val == "A_DROP" || val.starts_with("REJECT") || val.starts_with("A_REJECT")) {
            return Err(conf_err(ErrorKind::InvalidValue, "BLACKLIST_DISPOSITION must be 'DROP', 'A_DROP', 'REJECT' or 'A_REJECT'"));
        }
        if val.starts_with("A_") {
            env.caps.require("AUDIT_TARGET", &format!("BLACKLIST_DISPOSITION={}", val), true, None)?;
        }

        self.default("SMURF_DISPOSITION", "DROP");
        let val = self.str("SMURF_DISPOSITION").to_string();
        if val != "DROP" && val != "A_DROP" {
            return Err(conf_err(ErrorKind::InvalidValue, "SMURF_DISPOSITION must be 'DROP' or 'A_DROP'"));
        }
        if val.starts_with("A_") {
            env.caps.require("AUDIT_TARGET", &format!("SMURF_DISPOSITION={}", val), true, None)?;
        }

        match self.get("LOG_LEVEL").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                let _ = self.validate_level(env.caps, &v, None)?;
            }
            None => self.set("LOG_LEVEL", "info"),
        }

        let caps_ro: &Capabilities = env.caps;
        // clone to satisfy the borrow checker while mutating self
        self.default_log_level("BLACKLIST_LOG_LEVEL", "", caps_ro)?;
        self.default_log_level("MACLIST_LOG_LEVEL", "", caps_ro)?;
        self.default_log_level("TCP_FLAGS_LOG_LEVEL", "", caps_ro)?;
        if self.flag("RFC1918_LOG_LEVEL") {
            return Err(conf_err(
                ErrorKind::Dropped,
                format!("RFC1918_LOG_LEVEL={} is no longer supported; the 'norfc1918' interface/host option was removed", self.str("RFC1918_LOG_LEVEL")),
            ));
        }
        self.set("RFC1918_LOG_LEVEL", "");
        self.default_log_level("RELATED_LOG_LEVEL", "", caps_ro)?;
        self.default_log_level("INVALID_LOG_LEVEL", "", caps_ro)?;
        self.default_log_level("UNTRACKED_LOG_LEVEL", "", caps_ro)?;

        if let Some(val) = self.get("LOG_BACKEND").map(str::to_string).filter(|v| !v.is_empty()) {
            let v = match val.as_str() {
                "ULOG" => return Err(conf_err(ErrorKind::Dropped, "LOG_BACKEND=ULOG is no longer supported; use netlink (NFLOG)")),
                "netlink" => "nfnetlink_log".to_string(),
                "LOG" => if v6 { "ip6t_LOG" } else { "ipt_LOG" }.to_string(),
                _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid LOG Backend ({})", val))),
            };
            self.set("LOG_BACKEND", &v);
        }

        match self.get("LOG_ZONE").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                let l = v.to_lowercase();
                if !["src", "dst", "both"].contains(&l.as_str()) {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid LOG_ZONE setting ({})", v)));
                }
                self.set("LOG_ZONE", &l);
            }
            None => self.set("LOG_ZONE", "both"),
        }

        self.default_log_level("SMURF_LOG_LEVEL", "", caps_ro)?;
        self.default_log_level("LOGALLNEW", "", caps_ro)?;
        self.default_log_level("SFILTER_LOG_LEVEL", "info", caps_ro)?;

        match self.get("SFILTER_DISPOSITION").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if !is_a_drop_reject(&v) {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid SFILTER_DISPOSITION setting ({})", v)));
                }
                if v.starts_with("A_") {
                    env.caps.require("AUDIT_TARGET", &format!("SFILTER_DISPOSITION={}", v), true, None)?;
                }
            }
            None => self.set("SFILTER_DISPOSITION", "DROP"),
        }

        self.default_log_level("RPFILTER_LOG_LEVEL", "info", caps_ro)?;

        match self.get("RPFILTER_DISPOSITION").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if !is_a_drop_reject(&v) {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid RPFILTER_DISPOSITION setting ({})", v)));
                }
                if v.starts_with("A_") {
                    env.caps.require("AUDIT_TARGET", &format!("RPFILTER_DISPOSITION={}", v), true, None)?;
                }
            }
            None => self.set("RPFILTER_DISPOSITION", "DROP"),
        }

        // MACLIST / RELATED / INVALID / UNTRACKED dispositions
        match self.get("MACLIST_DISPOSITION").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                self.globals.maclist_target = match v.as_str() {
                    "DROP" | "A_DROP" => v.clone(),
                    "REJECT" => "reject".into(),
                    "A_REJECT" => v.clone(),
                    "ACCEPT" => "RETURN".into(),
                    _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for MACLIST_DISPOSITION", v))),
                };
                if v.starts_with("A_") {
                    env.caps.require("AUDIT_TARGET", &format!("MACLIST_DISPOSITION={}", v), true, None)?;
                }
            }
            None => {
                self.set("MACLIST_DISPOSITION", "REJECT");
                self.globals.maclist_target = "reject".into();
            }
        }

        self.target_disposition("RELATED_DISPOSITION", true, "ACCEPT", env.caps)?;
        self.target_disposition("INVALID_DISPOSITION", false, "CONTINUE", env.caps)?;
        self.target_disposition("UNTRACKED_DISPOSITION", true, "CONTINUE", env.caps)?;

        match self.get("MACLIST_TABLE").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if v == "mangle" {
                    if matches!(self.str("MACLIST_DISPOSITION"), "REJECT" | "A_REJECT") {
                        return Err(conf_err(ErrorKind::InvalidValue, format!("MACLIST_DISPOSITION={} is not allowed with MACLIST_TABLE=mangle", self.str("MACLIST_DISPOSITION"))));
                    }
                } else if v != "filter" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for MACLIST_TABLE option", v)));
                }
            }
            None => self.default("MACLIST_TABLE", "filter"),
        }

        match self.get("TCP_FLAGS_DISPOSITION").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                let ok = v == "ACCEPT" || is_a_drop_reject(&v) || v.starts_with("REJECT") || v.starts_with("A_REJECT") || v.starts_with("DROP") || v.starts_with("A_DROP");
                if !ok {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for TCP_FLAGS_DISPOSITION", v)));
                }
                if v.starts_with("A_") {
                    env.caps.require("AUDIT_TARGET", &format!("TCP_FLAGS_DISPOSITION={}", v), true, None)?;
                }
            }
            None => self.set("TCP_FLAGS_DISPOSITION", "DROP"),
        }

        self.default("TC_ENABLED", if v6 { "no" } else { "Internal" });
        let val = self.str("TC_ENABLED").to_lowercase();
        match val.as_str() {
            "yes" => {
                let file = (env.find_file)("tcstart");
                match file {
                    Some(f) if f.is_file() => self.globals.tc_script = Some(f),
                    _ => return Err(conf_err(ErrorKind::File, "unable to find tcstart file")),
                }
            }
            "internal" => self.set("TC_ENABLED", "Internal"),
            "shared" => self.set("TC_ENABLED", "Shared"),
            "simple" => self.set("TC_ENABLED", "Simple"),
            "no" => self.set("TC_ENABLED", ""),
            _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for TC_ENABLED", self.str("TC_ENABLED")))),
        }

        if self.flag("TC_ENABLED") {
            if !self.flag("MANGLE_ENABLED") {
                return Err(conf_err(ErrorKind::InvalidValue, format!("TC_ENABLED={} is not allowed with MANGLE_ENABLED=No", self.str("TC_ENABLED"))));
            }
            let d = format!("TC_ENABLED={}", self.str("TC_ENABLED"));
            self.require_mangle_capability(env.caps, "MANGLE_ENABLED", &d, true)?;
        }

        match self.get("TC_PRIOMAP").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(val) => {
                let words: Vec<&str> = val.split_whitespace().collect();
                if words.len() != 16 {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid TC_PRIOMAP ({})", val)));
                }
                let mut out = Vec::new();
                for w in words {
                    match w {
                        "1" | "2" | "3" => out.push((w.as_bytes()[0] - b'1').to_string()),
                        _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid TC_PRIOMAP entry ({})", w))),
                    }
                }
                self.set("TC_PRIOMAP", &out.join(" "));
            }
            None => self.set("TC_PRIOMAP", "1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1"),
        }

        self.default("RESTOREFILE", "restore");
        for d in ["DROP_DEFAULT", "REJECT_DEFAULT", "BLACKLIST_DEFAULT", "QUEUE_DEFAULT", "NFQUEUE_DEFAULT", "ACCEPT_DEFAULT"] {
            self.default(d, "none");
            if self.str(d).eq_ignore_ascii_case("none") {
                self.set(d, "none");
            }
        }

        self.default("OPTIMIZE", "0");
        let val = self.str("OPTIMIZE").to_string();
        let optimize = if val.eq_ignore_ascii_case("all") {
            OPTIMIZE_ALL
        } else if val.eq_ignore_ascii_case("none") {
            0
        } else {
            parse_numeric(&val)
                .filter(|n| *n <= OPTIMIZE_ALL as u64)
                .ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid OPTIMIZE value ({})", val)))? as u32
        };
        self.set("OPTIMIZE", &optimize.to_string());
        if optimize & 16 != 0 {
            env.caps.require("XMULTIPORT", "OPTIMIZE level 16", true, None)?;
        }

        self.globals.marking_chain = if self.flag("MARK_IN_FORWARD_CHAIN") { "tcfor" } else { "tcpre" }.into();

        self.validate_logformat()?;

        if self.flag("LOCKFILE") {
            let lf = PathBuf::from(self.str("LOCKFILE"));
            let dir = lf.parent().map(PathBuf::from).unwrap_or_default();
            if !env.export && !dir.as_os_str().is_empty() && !dir.is_dir() {
                return Err(conf_err(
                    ErrorKind::File,
                    format!("LOCKFILE={}: Directory {} does not exist", lf.display(), dir.display()),
                ));
            }
        } else {
            self.set("LOCKFILE", "");
        }

        env.caps.require("MULTIPORT", &format!("Shorewallng {}", version), true, None)?;
        if self.flag("MACLIST_TTL") {
            env.caps.require("RECENT_MATCH", "MACLIST_TTL", true, None)?;
        }
        if self.num("PROVIDER_OFFSET") > 0 {
            env.caps.require("XCONNMARK", "PROVIDER_OFFSET > 0", true, None)?;
        }
        if self.flag("TC_ENABLED") {
            env.caps.require("MANGLE_ENABLED", "Traffic Shaping", true, None)?;
        }

        if self.flag("WARNOLDCAPVERSION") {
            let cv = env.caps.number("CAPVERSION");
            if cv != 0 {
                if cv < 50207 {
                    env.diag.warning(None, &format!("your capabilities file is out of date -- it does not contain all of the capabilities defined by Shorewallng version {}", version));
                }
            } else {
                env.diag.warning(None, &format!("your capabilities file may not contain all of the capabilities defined by Shorewallng version {}", version));
            }
        }

        match self.get("MUTEX_TIMEOUT").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if !(v.bytes().all(|c| c.is_ascii_digit()) && v != "0") {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for MUTEX_TIMEOUT", v)));
                }
            }
            None => self.set("MUTEX_TIMEOUT", "60"),
        }
        Ok(())
    }

    fn target_disposition(&mut self, opt: &str, accept_ok: bool, default: &str, caps: &Capabilities) -> Result<()> {
        let target_slot = |g: &mut Globals, v: String| match opt {
            "RELATED_DISPOSITION" => g.related_target = v,
            "INVALID_DISPOSITION" => g.invalid_target = v,
            _ => g.untracked_target = v,
        };
        match self.get(opt).map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                let t = if v == "DROP" || v == "A_DROP" || (accept_ok && (v == "ACCEPT" || v == "A_ACCEPT")) {
                    v.clone()
                } else if v == "REJECT" {
                    "reject".into()
                } else if v == "A_REJECT" {
                    v.clone()
                } else if v == "CONTINUE" {
                    String::new()
                } else {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for {}", v, opt)));
                };
                target_slot(&mut self.globals, t);
                if v.starts_with("A_") {
                    caps.require("AUDIT_TARGET", &format!("{}={}", opt, v), true, None)?;
                }
            }
            None => {
                self.set(opt, default);
                target_slot(&mut self.globals, if default == "CONTINUE" { String::new() } else { default.to_string() });
            }
        }
        Ok(())
    }

    fn unsupported_yes_no(&mut self, option: &str, version: &str) -> Result<()> {
        self.default_yes_no(option, "", None)?;
        if self.flag(option) {
            return Err(conf_err(ErrorKind::Unsupported, format!("{}=Yes is not supported by Shorewallng {}", option, version)));
        }
        Ok(())
    }

    fn unsupported_yes_no_warning(&mut self, option: &str, version: &str, diag: &mut Diag) -> Result<()> {
        self.default_yes_no(option, "", None)?;
        if self.flag(option) {
            diag.warning(None, &format!("{}=Yes is not supported by Shorewallng {}", option, version));
        }
        Ok(())
    }

    // Perl: Config.pm::require_mangle_capability
    pub fn require_mangle_capability(&self, caps: &Capabilities, cap: &str, description: &str, singular: bool) -> Result<()> {
        if self.flag("MANGLE_ENABLED") {
            caps.require(cap, description, singular, None)
        } else {
            Err(conf_err(
                ErrorKind::Capability,
                format!("{} {} not available when MANGLE_ENABLED=No in {}", description, if singular { "is" } else { "are" }, self.family.conf_name()),
            ))
        }
    }

    // Perl: Config.pm::get_configuration (HELPERS handling)
    fn select_helpers(&mut self, caps: &mut Capabilities) -> Result<()> {
        const ALL: [&str; 15] = [
            "amanda", "ftp", "ftp-0", "h323", "irc", "irc-0", "netbios-ns", "pptp", "sane", "sane-0", "sip", "sip-0", "snmp", "tftp", "tftp-0",
        ];
        let mut all = false;
        let val: String = match self.get("HELPERS").map(str::to_string).filter(|v| !v.is_empty()) {
            Some(v) => {
                if v == "none" {
                    String::new()
                } else {
                    v
                }
            }
            None => {
                all = true;
                ALL.iter().filter(|h| !h.ends_with("-0")).copied().collect::<Vec<_>>().join(",")
            }
        };
        if !val.is_empty() {
            let mut enabled: Vec<&str> = Vec::new();
            for name in split_list(&val, "helper")? {
                if !ALL.contains(&name.as_str()) {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("unknown Helper ({})", name)));
                }
                let cap = format!("{}_HELPER", name.replace('-', "_").to_uppercase());
                if all {
                    if caps.have(&cap)? {
                        enabled.push(ALL.iter().find(|h| **h == name).copied().unwrap());
                    }
                } else {
                    caps.require(&cap, &format!("The {} helper", name), true, None)?;
                    enabled.push(ALL.iter().find(|h| **h == name).copied().unwrap());
                }
            }
            for h in ALL {
                if !enabled.contains(&h) {
                    let cap = format!("{}_HELPER", h.replace("-0", "0").replace('-', "_").to_uppercase());
                    caps.set(&cap, "");
                }
            }
        } else if caps.have("CT_TARGET")? {
            caps.clear_helpers();
        }
        Ok(())
    }

    // Perl: Config.pm::get_configuration (DYNAMIC_BLACKLIST)
    fn validate_dynamic_blacklist(&mut self, env: &mut ValidateEnv) -> Result<()> {
        let family = self.family;
        let val = self.get("DYNAMIC_BLACKLIST").map(str::to_string).filter(|v| !v.is_empty());
        self.set_sw_dbl("", "0");
        if let Some(val) = val.filter(|v| v.starts_with("ipset")) {
            let mut setting = dbl::IPSET | dbl::SRC;
            if !val.starts_with("ipset-only") {
                setting |= dbl::CLASSIC;
            }
            // `/,(src-)?dst[,:]/`
            if has_dst_option(&val) {
                setting |= dbl::DST;
            }
            let mut parts = val.splitn(5, ':');
            let key_opts = parts.next().unwrap_or("");
            let set = parts.next().map(str::to_string);
            let level = parts.next().map(str::to_string);
            let tag = parts.next().map(str::to_string);
            let rest = parts.next();
            let mut kopts = split_list(key_opts, "option")?;
            let key = kopts.remove(0);
            for o in kopts {
                if let Some(t) = o.strip_prefix("timeout=") {
                    if t.bytes().all(|c| c.is_ascii_digit()) && !t.is_empty() {
                        self.globals.dbl_timeout = t.parse().unwrap_or(0);
                        continue;
                    }
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid Timeout ({})", t)));
                }
                match o.as_str() {
                    "src-dst" => setting |= dbl::SRC_DST,
                    "disconnect" => setting |= dbl::DISCONNECT,
                    "log" => setting |= dbl::LOG,
                    "noupdate" => setting |= dbl::NOUPDATE,
                    _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid ipset option ({})", o))),
                }
            }
            if !(key == "ipset" || key == "ipset-only") || rest.is_some() {
                return Err(conf_err(ErrorKind::InvalidValue, format!("invalid DYNAMIC_BLACKLIST setting ( {} )", val)));
            }
            let set = match set.filter(|s| !s.is_empty()) {
                Some(s) => {
                    let ok = s.chars().next().is_some_and(|c| c.is_ascii_alphabetic());
                    if !ok {
                        return Err(conf_err(ErrorKind::InvalidValue, "invalid DYNAMIC_BLACKLIST ipset name"));
                    }
                    s
                }
                None => format!("SW_DBL{}", family.number()),
            };
            self.globals.dbl_ipset_name = set.clone();
            let level = self.validate_level(env.caps, level.as_deref().unwrap_or(""), None)?;
            let tag = tag.unwrap_or_default();
            self.set("DYNAMIC_BLACKLIST", &format!("{}:{}:{}:{}", key, set, level, tag));
            env.caps.require("IPSET_V5", "DYNAMIC_BLACKLIST=ipset...", true, None)?;
            let timeout = self.globals.dbl_timeout.to_string();
            self.set_sw_dbl(&set, &timeout);
            self.globals.dbl = setting;
            self.globals.dbl_level = level;
            self.globals.dbl_tag = tag;
        } else {
            self.default_yes_no("DYNAMIC_BLACKLIST", "Yes", None)?;
            self.globals.dbl = if self.flag("DYNAMIC_BLACKLIST") { dbl::CLASSIC } else { dbl::NONE };
        }
        Ok(())
    }

    fn set_sw_dbl(&mut self, set: &str, timeout: &str) {
        // exposed to the configuration as shell variables by the caller
        self.sw_dbl = (set.to_string(), timeout.to_string());
    }

    // Perl: Config.pm::get_configuration (mark geometry)
    fn validate_mark_geometry(&mut self, env: &mut ValidateEnv) -> Result<()> {
        self.numeric_option("TC_BITS", 8, 0)?;
        self.numeric_option("MASK_BITS", 8, 0)?;
        self.numeric_option("PROVIDER_OFFSET", 0, 0)?;
        self.numeric_option("PROVIDER_BITS", 8, 0)?;
        self.numeric_option("ZONE_BITS", 0, 0)?;

        if self.flag("ZONE_BITS") {
            env.caps.require("MARK_ANYWHERE", "A non-zero ZONE_BITS setting", true, None)?;
        }

        let (tc_bits, mask_bits, mut provider_offset, provider_bits, zone_bits) =
            (self.num("TC_BITS"), self.num("MASK_BITS"), self.num("PROVIDER_OFFSET"), self.num("PROVIDER_BITS"), self.num("ZONE_BITS"));

        let zone_offset;
        if provider_offset != 0 {
            if provider_offset < mask_bits {
                provider_offset = mask_bits;
                self.set("PROVIDER_OFFSET", &provider_offset.to_string());
            }
            zone_offset = provider_offset + provider_bits;
        } else if mask_bits >= provider_bits {
            zone_offset = mask_bits;
        } else {
            zone_offset = provider_bits;
        }
        if zone_bits + zone_offset > 30 {
            return Err(conf_err(ErrorKind::InvalidValue, "invalid packet mark layout"));
        }
        let shl = |v: u64, n: u64| -> Result<u64> {
            v.checked_shl(n as u32).ok_or_else(|| conf_err(ErrorKind::InvalidValue, "invalid packet mark layout"))
        };
        let g = &mut self.globals;
        g.zone_offset = zone_offset as u32;
        g.exclusion_mask = shl(1, zone_offset + zone_bits)?;
        g.tproxy_mark = shl(g.exclusion_mask, 1)?;
        g.event_mark = shl(g.tproxy_mark, 1)?;
        g.provider_min = shl(1, provider_offset)?;
        g.tc_max = make_mask(tc_bits);
        g.tc_mask = make_mask(mask_bits);
        g.provider_mask = shl(make_mask(provider_bits), provider_offset)?;
        g.zone_mask = if zone_bits != 0 { shl(make_mask(zone_bits), zone_offset)? } else { 0 };
        if provider_offset > tc_bits {
            let userbits = provider_offset - tc_bits;
            g.user_mask = shl(make_mask(userbits), tc_bits)?;
            g.user_bits = userbits as u32;
        } else {
            g.user_mask = 0;
            g.user_bits = 0;
        }
        g.small_max = if provider_offset != 0 { make_mask(provider_offset) } else { g.tc_mask };
        Ok(())
    }

    // Perl: Config.pm::get_configuration (LOGFORMAT)
    fn validate_logformat(&mut self) -> Result<()> {
        let val = self.str("LOGFORMAT").to_string();
        if !val.is_empty() {
            let has_d = val.contains("%d");
            self.globals.log_rule_numbers = has_d;
            let args: Vec<String> = if has_d {
                vec!["fooxx2barxx".into(), "1".into(), "ACCEPT".into()]
            } else {
                vec!["fooxx2barxx".into(), "ACCEPT".into()]
            };
            let result = sprintf(&val, &args).ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid LOGFORMAT ({})", val)))?;
            if result.len() > 29 {
                return Err(conf_err(ErrorKind::InvalidValue, format!("LOGFORMAT string is longer than 29 characters ({})", val)));
            }
            self.globals.max_zone_name_length = (5 + (29 - result.len() as i64) / 2) as u32;
        } else {
            self.set("LOGFORMAT", "Shorewall:%s:%s:");
            self.globals.max_zone_name_length = 5;
        }
        Ok(())
    }
}

fn has_dst_option(val: &str) -> bool {
    // Perl: /,(src-)?dst[,:]/
    let b = val.as_bytes();
    for (i, _) in val.match_indices(',') {
        let rest = &val[i + 1..];
        let rest = rest.strip_prefix("src-").unwrap_or(rest);
        if let Some(after) = rest.strip_prefix("dst") {
            if after.as_bytes().first().is_some_and(|c| *c == b',' || *c == b':') {
                return true;
            }
        }
    }
    let _ = b;
    false
}

fn is_a_drop_reject(v: &str) -> bool {
    matches!(v, "DROP" | "A_DROP" | "REJECT" | "A_REJECT")
}

/// Value of a named log level.
// Perl: Config.pm::%validlevels (without ULOG)
fn valid_level(name: &str) -> Option<&'static str> {
    Some(match name {
        "DEBUG" => "7",
        "INFO" => "6",
        "NOTICE" => "5",
        "WARNING" | "WARN" => "4",
        "ERR" | "ERROR" => "3",
        "CRIT" => "2",
        "ALERT" => "1",
        "EMERG" | "PANIC" => "0",
        "NONE" => "",
        "NFLOG" => "NFLOG",
        "LOGMARK" => "LOGMARK",
        "ULOG" => "ULOG",
        _ => return None,
    })
}

fn log_option(name: &str) -> Option<&'static str> {
    Some(match name {
        "tcp_sequence" | "--log-tcp-sequence" => "--log-tcp-sequence",
        "ip_options" | "--log-ip-options" => "--log-ip-options",
        "tcp_options" | "--log-tcp-options" => "--log-tcp-options",
        "uid" | "--log-uid" => "--log-uid",
        "macdecode" | "--log-macdecode" => "--log-macdecode",
        _ => return None,
    })
}

/// Perl's `numeric_value`: decimal, or hex with a `0x` prefix.
// Perl: Config.pm::numeric_value
pub fn parse_numeric(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

fn parse_signed(s: &str) -> Option<i64> {
    if let Some(n) = s.strip_prefix('-') {
        parse_numeric(n).map(|v| -(v as i64))
    } else {
        parse_numeric(s).map(|v| v as i64)
    }
}

/// A mask with the low `n` bits set (`n` is at most 32).
// Perl: Config.pm::make_mask
pub fn make_mask(n: u64) -> u64 {
    if n == 0 {
        0
    } else if n >= 32 {
        0xffff_ffff
    } else {
        0xffff_ffffu64 >> (32 - n)
    }
}

// Perl: Config.pm::get_configuration (LOGLIMIT)
fn parse_loglimit(rate: &str, caps: &Capabilities) -> Result<String> {
    let units_ok = |u: &str| ["sec", "min", "second", "minute", "hour", "day"].contains(&u);
    let parse_rate = |r: &str| -> Option<(String, Option<String>)> {
        // N[/unit]
        let (n, unit) = match r.split_once('/') {
            Some((n, u)) => (n, Some(u)),
            None => (r, None),
        };
        if n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if let Some(u) = unit {
            if !units_ok(u) {
                return None;
            }
        }
        Some((r.to_string(), unit.map(str::to_string)))
    };
    let invalid_rate = |r: &str| conf_err(ErrorKind::InvalidValue, format!("invalid rate ({})", r));
    let invalid_burst = |b: &str| conf_err(ErrorKind::InvalidValue, format!("invalid burst value ({})", b));
    let nonzero = |s: &str| s.parse::<u64>().map(|n| n != 0).unwrap_or(false);

    if rate.starts_with("s:") || rate.starts_with("d:") {
        caps.require("HASHLIMIT_MATCH", "Per-ip log rate limiting", false, None)?;
        let mut limit = String::from("-m hashlimit ");
        let rest = &rate[2..];
        let units;
        let (r, burst) = match rest.split_once(':') {
            Some((r, b)) => (r, Some(b)),
            None => (rest, None),
        };
        let (rate_s, u) = parse_rate(r).ok_or_else(|| invalid_rate(rate))?;
        let n = rate_s.split('/').next().unwrap_or("");
        if !nonzero(n) {
            return Err(invalid_rate(&rate_s));
        }
        units = u;
        match burst {
            Some(b) => {
                if !b.bytes().all(|c| c.is_ascii_digit()) || b.is_empty() {
                    return Err(invalid_rate(rate));
                }
                if !nonzero(b) {
                    return Err(invalid_burst(b));
                }
                limit.push_str(&format!("--hashlimit-upto {} --hashlimit-burst {} --hashlimit-name lograte --hashlimit-mode ", rate_s, b));
            }
            None => limit.push_str(&format!("--hashlimit-upto {} --hashlimit-name lograte --hashlimit-mode ", rate_s)),
        }
        limit.push_str(if rate.starts_with("s:") { "srcip " } else { "dstip " });
        if let Some(u) = units.filter(|u| u != "sec") {
            let mut expire: u64 = 60000;
            if u != "min" {
                expire = expire.checked_mul(60).unwrap_or(expire);
                if u == "day" {
                    expire = expire.checked_mul(24).unwrap_or(expire);
                }
            }
            limit.push_str(&format!("--hashlimit-htable-expire {} ", expire));
        }
        return Ok(limit);
    }
    if let Some((r, b)) = rate.split_once(':') {
        let (rs, _) = parse_rate(r).ok_or_else(|| invalid_rate(rate))?;
        if !b.bytes().all(|c| c.is_ascii_digit()) || b.is_empty() {
            return Err(invalid_rate(rate));
        }
        if !nonzero(rs.split('/').next().unwrap_or("")) {
            return Err(invalid_rate(&rs));
        }
        if !nonzero(b) {
            return Err(invalid_burst(b));
        }
        return Ok(format!("-m limit --limit {} --limit-burst {} ", rs, b));
    }
    let (rs, _) = parse_rate(rate).ok_or_else(|| invalid_rate(rate))?;
    if !nonzero(rs.split('/').next().unwrap_or("")) {
        return Err(invalid_rate(&rs));
    }
    Ok(format!("-m limit --limit {} ", rate))
}

/// A tiny `sprintf` supporting `%s`, `%d` and `%%` with optional width/`-`.
fn sprintf(fmt: &str, args: &[String]) -> Option<String> {
    let mut out = String::new();
    let mut it = fmt.chars().peekable();
    let mut ai = 0;
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut left = false;
        let mut width = String::new();
        loop {
            match it.peek() {
                Some('-') => {
                    left = true;
                    it.next();
                }
                Some(d) if d.is_ascii_digit() => {
                    width.push(*d);
                    it.next();
                }
                _ => break,
            }
        }
        match it.next()? {
            '%' => out.push('%'),
            's' | 'd' => {
                let a = args.get(ai).cloned().unwrap_or_default();
                ai += 1;
                let w: usize = width.parse().unwrap_or(0);
                if left {
                    out.push_str(&format!("{:<w$}", a, w = w));
                } else {
                    out.push_str(&format!("{:>w$}", a, w = w));
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: &str = include_str!("../../tests/fixtures/capabilities/ipv4.capabilities");

    fn caps() -> Capabilities {
        Capabilities::parse(V4, "caps", &mut Vec::new()).unwrap()
    }

    fn validated(f: Family, opts: &[(&str, &str)]) -> Result<(Conf, Diag)> {
        let mut c = Conf::new(f);
        for (k, v) in opts {
            c.set(k, v);
        }
        let mut caps = caps();
        let mut diag = Diag::buffered(1);
        let ff = |_: &str| None;
        let mut env = ValidateEnv { caps: &mut caps, diag: &mut diag, export: false, find_file: &ff, version: "5.2.9-Beta1" };
        c.validate(&mut env)?;
        Ok((c, diag))
    }

    #[test]
    fn defaults() {
        let (c, d) = validated(Family::Ipv4, &[]).unwrap();
        assert_eq!(c.str("IP_FORWARDING"), "on");
        assert_eq!(c.str("LOG_LEVEL"), "info");
        assert_eq!(c.str("OPTIMIZE"), "0");
        assert_eq!(c.str("TC_ENABLED"), "Internal");
        assert_eq!(c.str("RESTART"), "reload");
        assert_eq!(c.str("LOG_ZONE"), "both");
        assert_eq!(c.str("ZONE2ZONE"), "-");
        assert_eq!(c.str("MUTEX_TIMEOUT"), "60");
        assert_eq!(c.str("LOGFORMAT"), "Shorewall:%s:%s:");
        assert_eq!(c.str("TC_PRIOMAP"), "1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1");
        assert_eq!(c.globals.blacklist_states, "NEW,ESTABLISHED,INVALID,UNTRACKED");
        assert!(c.flag("ACCOUNTING"));
        assert!(!c.flag("IMPLICIT_CONTINUE"));
        assert_eq!(c.globals.dbl, dbl::CLASSIC);
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    }

    #[test]
    fn ipv6_defaults() {
        let (c, _) = validated(Family::Ipv6, &[]).unwrap();
        assert_eq!(c.str("TC_ENABLED"), "");
        assert_eq!(c.str("LOG_MARTIANS"), "off");
        assert!(!c.flag("CLEAR_TC"));
        let e = validated(Family::Ipv6, &[("LOG_MARTIANS", "Yes")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::InvalidValue));
    }

    #[test]
    fn optimize_values() {
        for (v, n) in [("All", "31"), ("all", "31"), ("None", "0"), ("0", "0"), ("8", "8"), ("0x10", "16")] {
            let r = validated(Family::Ipv4, &[("OPTIMIZE", v)]);
            if v == "0x10" || v == "8" {
                // level 16 needs XMULTIPORT, which the fixture has
                assert_eq!(r.unwrap().0.str("OPTIMIZE"), n);
            } else {
                assert_eq!(r.unwrap().0.str("OPTIMIZE"), n);
            }
        }
        assert!(validated(Family::Ipv4, &[("OPTIMIZE", "32")]).is_err());
        assert!(validated(Family::Ipv4, &[("OPTIMIZE", "bogus")]).is_err());
    }

    #[test]
    fn mark_geometry() {
        let (c, _) = validated(Family::Ipv4, &[]).unwrap();
        let g = &c.globals;
        assert_eq!(g.tc_max, 0xff);
        assert_eq!(g.tc_mask, 0xff);
        assert_eq!(g.zone_offset, 8);
        assert_eq!(g.exclusion_mask, 0x100);
        assert_eq!(g.tproxy_mark, 0x200);
        assert_eq!(g.event_mark, 0x400);
        assert_eq!(g.provider_mask, 0xff);
        assert_eq!(g.zone_mask, 0);
        assert_eq!(g.provider_min, 1);
        // limits: layout beyond 30 bits is rejected, 33 bits is rejected
        assert!(validated(Family::Ipv4, &[("PROVIDER_OFFSET", "20"), ("PROVIDER_BITS", "8"), ("ZONE_BITS", "8")]).is_err());
        assert!(validated(Family::Ipv4, &[("TC_BITS", "33")]).is_err());
        assert_eq!(make_mask(0), 0);
        assert_eq!(make_mask(8), 0xff);
        assert_eq!(make_mask(32), 0xffff_ffff);
    }

    #[test]
    fn dropped_options_report_their_name() {
        let c = Conf::new(Family::Ipv4);
        for name in ELIMINATED {
            let e = c.check_option_name(name).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Dropped));
            assert!(e.to_string().contains(name), "{}", e);
        }
        let e = c.check_option_name("LEGACY_RESTART").unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        let e = c.check_option_name("AUTO_COMMENT").unwrap_err();
        assert!(e.to_string().contains("AUTOCOMMENT"));
        let e = c.check_option_name("BLACKLIST_LOGLEVEL").unwrap_err();
        assert!(e.to_string().contains("BLACKLIST_LOG_LEVEL"));
        assert_eq!(c.check_option_name("NO_SUCH_OPTION").unwrap(), None);
        assert_eq!(c.check_option_name("LOG_LEVEL").unwrap(), Some("LOG_LEVEL".into()));
    }

    #[test]
    fn ulog_and_rfc1918_are_dropped() {
        let e = validated(Family::Ipv4, &[("LOG_BACKEND", "ULOG")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        let e = validated(Family::Ipv4, &[("RFC1918_LOG_LEVEL", "info")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        let e = validated(Family::Ipv4, &[("LOG_LEVEL", "ULOG")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        // empty RFC1918_LOG_LEVEL is fine
        assert!(validated(Family::Ipv4, &[("RFC1918_LOG_LEVEL", "")]).is_ok());
    }

    #[test]
    fn log_levels() {
        let c = Conf::new(Family::Ipv4);
        let caps = caps();
        assert_eq!(c.validate_level(&caps, "info", None).unwrap(), "6");
        assert_eq!(c.validate_level(&caps, "DEBUG", None).unwrap(), "7");
        assert_eq!(c.validate_level(&caps, "warn!", None).unwrap(), "4");
        assert_eq!(c.validate_level(&caps, "5", None).unwrap(), "5");
        assert_eq!(c.validate_level(&caps, "info(tcp_options,ip_options)", None).unwrap(), "6(--log-tcp-options,--log-ip-options)");
        assert_eq!(c.validate_level(&caps, "none", None).unwrap(), "");
        assert_eq!(c.validate_level(&caps, "", None).unwrap(), "");
        assert!(c.validate_level(&caps, "bogus", None).is_err());
        assert!(c.validate_level(&caps, "info(nope)", None).is_err());
        // NFLOG capability is absent in the fixture
        let e = c.validate_level(&caps, "NFLOG", None).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
    }

    #[test]
    fn loglimit() {
        let c = caps();
        assert_eq!(parse_loglimit("s:1/sec:10", &c).unwrap(), "-m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip ");
        assert_eq!(parse_loglimit("5", &c).unwrap(), "-m limit --limit 5 ");
        assert_eq!(parse_loglimit("3/min:7", &c).unwrap(), "-m limit --limit 3/min --limit-burst 7 ");
        assert_eq!(
            parse_loglimit("d:2/hour", &c).unwrap(),
            "-m hashlimit --hashlimit-upto 2/hour --hashlimit-name lograte --hashlimit-mode dstip --hashlimit-htable-expire 3600000 "
        );
        assert!(parse_loglimit("0", &c).is_err());
        assert!(parse_loglimit("x", &c).is_err());
        assert!(parse_loglimit("1/week", &c).is_err());
        assert!(parse_loglimit("s:1/sec:0", &c).is_err());
    }

    #[test]
    fn dispositions() {
        let (c, _) = validated(Family::Ipv4, &[("MACLIST_DISPOSITION", "ACCEPT"), ("RELATED_DISPOSITION", "REJECT")]).unwrap();
        assert_eq!(c.globals.maclist_target, "RETURN");
        assert_eq!(c.globals.related_target, "reject");
        assert_eq!(c.globals.invalid_target, "");
        assert!(validated(Family::Ipv4, &[("SMURF_DISPOSITION", "REJECT")]).is_err());
        // audit targets need AUDIT_TARGET, absent in the fixture
        let e = validated(Family::Ipv4, &[("BLACKLIST_DISPOSITION", "A_DROP")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
    }

    #[test]
    fn yes_no_values() {
        assert!(validated(Family::Ipv4, &[("FASTACCEPT", "maybe")]).is_err());
        let (c, _) = validated(Family::Ipv4, &[("FASTACCEPT", "yes"), ("IMPLICIT_CONTINUE", "No")]).unwrap();
        assert_eq!(c.str("FASTACCEPT"), "Yes");
        assert_eq!(c.str("IMPLICIT_CONTINUE"), "");
    }

    #[test]
    fn unsupported_options() {
        let e = validated(Family::Ipv4, &[("BRIDGING", "Yes")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Unsupported));
        let (_, d) = validated(Family::Ipv4, &[("DYNAMIC_ZONES", "Yes")]).unwrap();
        assert_eq!(d.warnings.len(), 1);
    }

    #[test]
    fn logformat() {
        let (c, _) = validated(Family::Ipv4, &[("LOGFORMAT", "%s %s ")]).unwrap();
        assert_eq!(c.globals.max_zone_name_length, 5 + (29 - "fooxx2barxx ACCEPT ".len() as u32) / 2);
        assert!(validated(Family::Ipv4, &[("LOGFORMAT", "%q")]).is_err());
        let (c, _) = validated(Family::Ipv4, &[("LOGFORMAT", "FW%d:%s:%s:")]).unwrap();
        assert!(c.globals.log_rule_numbers);
    }

    #[test]
    fn blacklist_states() {
        let (c, _) = validated(Family::Ipv4, &[("BLACKLIST", "INVALID,NEW")]).unwrap();
        assert_eq!(c.globals.blacklist_states, "NEW,INVALID");
        assert!(validated(Family::Ipv4, &[("BLACKLIST", "BOGUS")]).is_err());
        assert!(validated(Family::Ipv4, &[("BLACKLIST", "NEW,NEW")]).is_err());
        assert!(validated(Family::Ipv4, &[("BLACKLIST", "ESTABLISHED"), ("FASTACCEPT", "Yes")]).is_err());
    }

    #[test]
    fn sprintf_basics() {
        assert_eq!(sprintf("%s %s ", &["a".into(), "b".into()]).unwrap(), "a b ");
        assert_eq!(sprintf("%-5s|%3s|%%", &["a".into(), "b".into()]).unwrap(), "a    |  b|%");
        assert!(sprintf("%z", &[]).is_none());
    }
}
