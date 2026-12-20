// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The main configuration file (`shorewallng.conf` / `shorewallng6.conf`):
//! option table, dropped-option checks, defaults and validation.
//!
//! The options are named by [`Opt`], generated from the table in
//! `config/optdesc.rs`. The file as read is a [`RawConf`], the text of each
//! option; both front ends read it. [`Conf::validate`] turns it into a
//! [`Conf`]: one typed field per option ([`Values`], which `Conf`
//! dereferences to), plus a [`Globals`] struct for the computed values.

use super::capabilities::{Cap, Capabilities};
use super::columns::split_list;
pub use super::optdesc::{Kind, Opt, Values};
use super::values::{self, perl_true, Automake, Clampmss, DynamicBlacklist, LogZone, Optimize, RouteFilter, SaveIpsets, Spelled, TableOption, TcEnabled, TrackRules, TriValue};
use crate::diag::{Diag, Error, ErrorKind, Location, Result};
use crate::family::Family;
use indexmap::IndexMap;
use std::borrow::Cow;
use std::path::PathBuf;

/// An option that `shorewallng.conf` may no longer set: Shorewall 5 removed
/// or renamed it, or shorewallng does not use it. A setting, even an empty
/// one, is an error for the commands that compile and a warning for the
/// others ([`crate::config::read_conf_file`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovedOption {
    pub name: &'static str,
    /// What to do instead. `{product}` stands for `shorewallng` or
    /// `shorewallng6`.
    pub instead: &'static str,
}

const DELETE: &str = "delete the line";

/// Every removed option.
// Perl: Config.pm::%eliminated, %renamed and LEGACY_RESTART
pub const REMOVED_OPTIONS: &[RemovedOption] = &[
    // removed by Shorewall 5
    RemovedOption { name: "LOGRATE", instead: "use LOGLIMIT" },
    RemovedOption { name: "LOGBURST", instead: "use LOGLIMIT" },
    RemovedOption { name: "EXPORTPARAMS", instead: DELETE },
    RemovedOption { name: "LEGACY_FASTSTART", instead: DELETE },
    RemovedOption { name: "IPSECFILE", instead: "IPsec zones are defined in the zones file; delete the line" },
    RemovedOption { name: "WIDE_TC_MARKS", instead: "use TC_BITS, MASK_BITS, PROVIDER_BITS and PROVIDER_OFFSET" },
    RemovedOption { name: "HIGH_ROUTE_MARKS", instead: "use TC_BITS, MASK_BITS, PROVIDER_BITS and PROVIDER_OFFSET" },
    RemovedOption { name: "BLACKLISTNEWONLY", instead: "use BLACKLIST" },
    RemovedOption { name: "CHAIN_SCRIPTS", instead: "embedded Perl is not supported; delete the line" },
    RemovedOption { name: "MODULE_SUFFIX", instead: DELETE },
    RemovedOption { name: "MAPOLDACTIONS", instead: DELETE },
    RemovedOption { name: "INLINE_MATCHES", instead: "use ;; to add matches to a rule, and delete the line" },
    RemovedOption { name: "LOAD_HELPERS_ONLY", instead: "only the modules in the helpers file are loaded; delete the line" },
    RemovedOption { name: "LEGACY_RESTART", instead: "use RESTART=restart or RESTART=reload" },
    // renamed by Shorewall
    RemovedOption { name: "AUTO_COMMENT", instead: "use AUTOCOMMENT" },
    RemovedOption { name: "BLACKLIST_LOGLEVEL", instead: "use BLACKLIST_LOG_LEVEL" },
    // removed by shorewallng
    RemovedOption {
        name: "STARTUP_ENABLED",
        instead: "the init system decides whether the firewall starts at boot (systemctl enable {product}, update-rc.d {product} enable, or /etc/init.d/{product} enable on OpenWrt); delete the line",
    },
    RemovedOption { name: "PAGER", instead: "set PAGER in the environment; delete the line" },
    RemovedOption { name: "PERL", instead: "shorewallng does not use Perl; delete the line" },
    RemovedOption { name: "PERL_HASH_SEED", instead: "shorewallng does not use Perl; delete the line" },
    RemovedOption { name: "SHOREWALL_COMPILER", instead: "shorewallng has one compiler; delete the line" },
    RemovedOption { name: "RSH_COMMAND", instead: "the remote commands are not supported; delete the line" },
    RemovedOption { name: "RCP_COMMAND", instead: "the remote commands are not supported; delete the line" },
    RemovedOption { name: "FIREWALL", instead: "the remote commands are not supported; delete the line" },
    RemovedOption { name: "PKTTYPE", instead: "Shorewall 5.2.9 ignored it too; delete the line" },
    RemovedOption { name: "FAST_STOP", instead: "Shorewall 5.2.9 ignored it too; delete the line" },
    RemovedOption {
        name: "LOGFILE",
        instead: "the log commands find the packet log themselves (the systemd journal, logread, or /var/log/kern.log, messages or syslog); give --log-file=PATH to show log, dump, hits or logwatch for another file; delete the line",
    },
    RemovedOption {
        name: "STARTUP_LOG",
        instead: "the init system keeps the start-up output (journalctl -u {product} under systemd), and errors of start, restart and reload go to the system log when standard error is neither a terminal nor the journal; delete the line",
    },
    RemovedOption { name: "LOG_VERBOSITY", instead: "the start-up log is gone with STARTUP_LOG; delete the line" },
    RemovedOption {
        name: "DISABLE_IPV6",
        instead: "to disable IPv6, set the sysctl net.ipv6.conf.all.disable_ipv6=1 (or give shorewallng6 a configuration whose policies drop); delete the line",
    },
];

impl RemovedOption {
    /// The removed option of this name.
    pub fn find(name: &str) -> Option<&'static RemovedOption> {
        REMOVED_OPTIONS.iter().find(|r| r.name == name)
    }

    /// The message: the option is gone, and what to do instead.
    pub fn message(&self, family: Family) -> String {
        format!("the {} option has been removed: {}", self.name, self.instead.replace("{product}", family.product()))
    }
}

bitflags::bitflags! {
    /// Dynamic blacklisting (Perl: Config.pm `DBL_*`): the global
    /// DYNAMIC_BLACKLIST setting, and an interface's `dbl` option (`SRC`,
    /// `DST` or both). No blacklisting is `empty()`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DblFlags: u32 {
        const SRC = 1;
        const DST = 2;
        const SRC_DST = Self::SRC.bits() | Self::DST.bits();
        const CLASSIC = 4;
        const IPSET = 8;
        const DISCONNECT = 16;
        const LOG = 32;
        const NOUPDATE = 64;
    }
}

/// Values computed from the options (`%globals` in the Perl code).
#[derive(Debug, Clone, Default)]
pub struct Globals {
    pub blacklist_states: String,
    pub dbl: DblFlags,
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
    pub sfilter_log_tag: String,
    pub logallnew_tag: String,
}

/// `shorewallng.conf` as read: the text of each option, before validation.
/// The compiler validates it ([`Conf::validate`]); the CLI reads the options
/// it uses from it with the parsers in [`values`].
#[derive(Debug, Clone)]
pub struct RawConf {
    family: Family,
    /// One entry per [`Opt`]: `None` = not set.
    values: Vec<Option<String>>,
    /// Where each option was set (file:line), in the order of the file.
    pub origin: IndexMap<Opt, String>,
}

impl RawConf {
    pub fn new(family: Family) -> RawConf {
        let mut values = vec![None; Opt::COUNT];
        values[Opt::DontLoad.index()] = Some(String::new());
        RawConf { family, values, origin: IndexMap::new() }
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// The option of this family with this name (IPTABLES and ARPTABLES
    /// are IPv4 options, IP6TABLES an IPv6 one).
    pub fn lookup(&self, name: &str) -> Option<Opt> {
        Opt::from_name(name).filter(|o| o.in_family(self.family))
    }

    /// The text as written, `None` if the option is not set.
    pub fn get(&self, opt: Opt) -> Option<&str> {
        self.values[opt.index()].as_deref()
    }

    /// The text as written, empty if the option is not set.
    pub fn text(&self, opt: Opt) -> &str {
        self.get(opt).unwrap_or("")
    }

    pub fn set(&mut self, opt: Opt, value: &str) {
        self.values[opt.index()] = Some(value.to_string());
    }

    /// Check an option name read from the file: the option, or what is
    /// wrong with the name, as an error without a location. A removed
    /// option is [`ErrorKind::Dropped`], with what replaces it; any other
    /// name that is not an option of this family is
    /// [`ErrorKind::Undefined`], with a "did you mean" hint when an option
    /// is spelled almost the same ([`unknown_option_message`]). The caller
    /// decides whether that is an error or a warning.
    // Perl: Config.pm::process_shorewall_conf
    pub fn check_option_name(&self, var: &str) -> Result<Opt> {
        if let Some(r) = RemovedOption::find(var) {
            return Err(conf_err(ErrorKind::Dropped, r.message(self.family)));
        }
        self.lookup(var).ok_or_else(|| conf_err(ErrorKind::Undefined, unknown_option_message(var, self.family)))
    }
}

/// The message for a name in the `.conf` file that is not an option: the
/// closest option name, if one is close enough to be a likely typo, else
/// where user variables go.
pub fn unknown_option_message(name: &str, family: Family) -> String {
    match closest_option(name, family) {
        Some(opt) => format!("Unknown configuration option ({name}); did you mean {opt}?"),
        None => format!("Unknown configuration option ({name}); to define your own variable, put it in params or the environment"),
    }
}

/// The option of this family whose name is closest to `name` (ignoring
/// case), if the edit distance is at most 1 for a name of up to five
/// characters, else at most a third of its length (at least 2). Ties go to
/// the alphabetically first name, so the hint is always the same.
fn closest_option(name: &str, family: Family) -> Option<Opt> {
    let upper = name.to_ascii_uppercase();
    let len = upper.chars().count();
    let limit = if len <= 5 { 1 } else { (len / 3).max(2) };
    Opt::ALL
        .iter()
        .filter(|o| o.in_family(family))
        .map(|&o| (edit_distance(&upper, o.name()), o.name(), o))
        .filter(|(d, _, _)| *d <= limit)
        .min_by_key(|(d, n, _)| (*d, *n))
        .map(|(_, _, o)| o)
}

/// The Levenshtein distance: the fewest single-character insertions,
/// deletions and substitutions that turn `a` into `b`.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (diagonal + usize::from(ca != cb)).min(above + 1).min(row[j] + 1);
            diagonal = above;
        }
    }
    row[b.len()]
}

/// What variable expansion and `?IF` expressions see of the options: the
/// file as read while it is being read ([`RawConf`]), the validated values
/// afterwards ([`Conf`]).
pub trait OptionSource {
    fn family(&self) -> Family;

    /// The value of an option as text (empty if not set).
    fn text(&self, opt: Opt) -> Cow<'_, str>;

    /// IGNOREUNKNOWNVARIABLES.
    fn ignore_unknown_variables(&self) -> bool;

    /// VERBOSE_MESSAGES.
    fn verbose_messages(&self) -> bool;

    /// The option of this family with this name.
    fn lookup(&self, name: &str) -> Option<Opt> {
        Opt::from_name(name).filter(|o| o.in_family(self.family()))
    }
}

/// While the file is read the yes/no options are still text, tested with
/// Perl's truth (so a `No` read earlier in the file counts as true).
/// IGNOREUNKNOWNVARIABLES does not apply to the file itself: it takes
/// effect once the file has been read, so an undefined variable in the
/// file is always an error, wherever the option's line is.
impl OptionSource for RawConf {
    fn family(&self) -> Family {
        self.family
    }

    fn text(&self, opt: Opt) -> Cow<'_, str> {
        Cow::Borrowed(RawConf::text(self, opt))
    }

    fn ignore_unknown_variables(&self) -> bool {
        false
    }

    fn verbose_messages(&self) -> bool {
        perl_true(RawConf::text(self, Opt::VerboseMessages))
    }
}

impl OptionSource for Conf {
    fn family(&self) -> Family {
        self.family
    }

    fn text(&self, opt: Opt) -> Cow<'_, str> {
        self.values.text(opt)
    }

    fn ignore_unknown_variables(&self) -> bool {
        self.ignoreunknownvariables
    }

    fn verbose_messages(&self) -> bool {
        self.verbose_messages
    }
}

/// The validated options: their typed values (through `Deref`, as
/// `conf.fastaccept`, `conf.tc_enabled.value`, ...) and the computed
/// [`Globals`].
#[derive(Debug, Clone)]
pub struct Conf {
    family: Family,
    values: Values,
    /// Where each option was set (file:line), in the order of the file;
    /// kept only with TRACK_RULES=File.
    pub origin: IndexMap<Opt, String>,
    pub globals: Globals,
    /// Whether NFLOG options use `size` instead of `range` (USE_NFLOG_SIZE).
    nflog_size: bool,
    /// `SW_DBL_IPSET` / `SW_DBL_TIMEOUT` shell variables set by DYNAMIC_BLACKLIST.
    pub sw_dbl: (String, String),
}

impl std::ops::Deref for Conf {
    type Target = Values;

    fn deref(&self) -> &Values {
        &self.values
    }
}

/// Services needed while validating.
pub struct ValidateEnv<'a> {
    pub caps: &'a mut Capabilities,
    pub diag: &'a mut Diag,
    /// `find_file` over the CONFIG_PATH.
    pub find_file: &'a dyn Fn(&str) -> Option<PathBuf>,
    pub version: &'a str,
}

fn conf_err(kind: ErrorKind, msg: impl Into<String>) -> Error {
    Error::config(kind, msg, None)
}

/// Where `opt` was set, from an `origin` map (`file:line`), if it was.
pub fn origin_location(origin: &IndexMap<Opt, String>, opt: Opt) -> Option<Location> {
    let (file, line) = origin.get(&opt)?.rsplit_once(':')?;
    Some(Location::new(file.to_string(), line.parse().ok()?))
}

/// The text of an option as written, `None` if it is not set or empty.
fn supplied(raw: &RawConf, opt: Opt) -> Option<String> {
    raw.get(opt).filter(|v| !v.is_empty()).map(str::to_string)
}

impl Conf {
    /// Options that have not been validated: every value is its type's
    /// default (`false`, empty, ...).
    pub fn new(family: Family) -> Conf {
        Conf { family, values: Values::default(), origin: IndexMap::new(), globals: Globals::default(), nflog_size: false, sw_dbl: (String::new(), "0".into()) }
    }

    /// A minimal set of options for unit tests in other modules.
    pub fn for_tests(family: Family) -> Conf {
        let mut c = Conf::new(family);
        c.values.verbose_messages = true;
        c.values.autocomment = true;
        c
    }

    /// The same with IGNOREUNKNOWNVARIABLES set to `on`.
    #[cfg(test)]
    pub fn for_tests_ignoring_unknown(family: Family, on: bool) -> Conf {
        let mut c = Conf::for_tests(family);
        c.values.ignoreunknownvariables = on;
        c
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// The value of an option as text (see [`Values::text`]).
    pub fn text(&self, opt: Opt) -> Cow<'_, str> {
        self.values.text(opt)
    }

    /// Set the typed field of `opt`.
    fn set<T: 'static>(&mut self, opt: Opt, value: T) {
        match self.values.slot_mut(opt).downcast_mut::<T>() {
            Some(slot) => *slot = value,
            None => unreachable!("{} does not hold a {}", opt, std::any::type_name::<T>()),
        }
    }

    /// The table's default for a yes/no, tri-valued, log level or
    /// disposition option, as text.
    fn table_default(&self, opt: Opt) -> &'static str {
        let d = opt.kind().default_text(self.family);
        debug_assert!(d.is_some(), "{} has no fixed default", opt);
        d.unwrap_or("")
    }

    /// A yes/no value: `default` if the option is empty, an error if it is
    /// not yes or no (any case).
    // Perl: Config.pm::default_yes_no
    fn yes_no_value(raw: &RawConf, var: Opt, default: bool) -> Result<bool> {
        match supplied(raw, var) {
            Some(v) => values::yes_no(&v).ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid value for {} ({})", var, v.to_lowercase()))),
            None => Ok(default),
        }
    }

    /// A yes/no option with the table's default, or with `default` if the
    /// table's is derived.
    fn yes_no_or(&mut self, raw: &RawConf, var: Opt, default: bool) -> Result<bool> {
        let v = Conf::yes_no_value(raw, var, default)?;
        self.set(var, v);
        Ok(v)
    }

    /// A yes/no option with the table's default.
    fn yes_no(&mut self, raw: &RawConf, var: Opt) -> Result<bool> {
        let default = match var.kind() {
            Kind::YesNo(d) => d.value(self.family),
            _ => None,
        };
        debug_assert!(default.is_some(), "{} has no fixed yes/no default", var);
        self.yes_no_or(raw, var, default.unwrap_or(false))
    }

    // Perl: Config.pm::numeric_option
    fn numeric_option(&mut self, raw: &RawConf, option: Opt) -> Result<u32> {
        let Kind::Bits { default, min } = option.kind() else {
            unreachable!("{} is not a number of bits", option);
        };
        let mut val = default;
        if let Some(v) = supplied(raw, option) {
            val = values::parse_numeric(&v)
                .filter(|n| *n <= 32)
                .ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for '{}'{}", v, option, values::octal_note(&v))))?;
        }
        if val < min {
            val = min;
        }
        // at most 32
        let val = val as u32;
        self.set(option, val);
        Ok(val)
    }

    /// A tri-value; the table's default if the option is empty.
    // Perl: Config.pm::check_trivalue
    fn trivalue(&self, raw: &RawConf, var: Opt) -> Result<TriValue> {
        match supplied(raw, var) {
            Some(v) => values::trivalue(&v).ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for {}", v.to_lowercase(), var))),
            None => match var.kind() {
                Kind::Tri(d) => Ok(d.value(self.family)),
                _ => Ok(TriValue::Keep),
            },
        }
    }

    fn check_trivalue(&mut self, raw: &RawConf, var: Opt) -> Result<TriValue> {
        let v = self.trivalue(raw, var)?;
        self.set(var, v);
        Ok(v)
    }

    // Perl: Config.pm::validate_level
    pub fn validate_level(&self, caps: &Capabilities, rawlevel: &str, option: Option<Opt>) -> Result<String> {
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
            caps.require_feature(Cap::LogTarget, &describe(&level), true, None)?;
            return Ok(value);
        }
        if value.is_empty() {
            return Ok(String::new());
        }
        if value == "ULOG" {
            return Err(conf_err(ErrorKind::Dropped, "ULOG logging is no longer supported; use NFLOG"));
        }
        // valid_level leaves NFLOG or LOGMARK here
        let target = if value == "NFLOG" { Cap::NflogTarget } else { Cap::LogmarkTarget };
        caps.require_feature(target, &describe(&level), true, None)?;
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
        let sublevel = if !qualifier.is_empty() {
            if qualifier.starts_with(" --") {
                return Ok(rawlevel.to_string());
            }
            let inner = qualifier
                .strip_prefix('(')
                .and_then(|q| q.strip_suffix(')'))
                .filter(|q| !q.is_empty())
                .ok_or_else(|| level_error(rawlevel))?;
            if is_digit_level(inner) {
                inner.to_string()
            } else {
                match valid_level(inner) {
                    Some(v) if is_digit_level(v) => v.to_string(),
                    _ => return Err(level_error(rawlevel)),
                }
            }
        } else {
            "6".to_string()
        };
        Ok(format!("LOGMARK --log-level {}", sublevel))
    }

    // Perl: Config.pm::default_log_level
    fn default_log_level(&mut self, raw: &RawConf, name: Opt, caps: &Capabilities) -> Result<()> {
        let default = self.table_default(name);
        let mut value = raw.text(name).to_string();
        if value == "$LOG_LEVEL" {
            value = self.log_level.clone();
        }
        if value.is_empty() {
            let v = self.validate_level(caps, default, Some(name))?;
            self.set(name, v);
        } else {
            let (lv, tag) = match value.split_once(':') {
                Some((a, b)) => (a.to_string(), Some(b.to_string())),
                None => (value.clone(), None),
            };
            let v = self.validate_level(caps, &lv, Some(name))?;
            self.set(name, v);
            if let Some(tag) = tag.filter(|t| !t.is_empty()) {
                let g = &mut self.globals;
                match name {
                    Opt::BlacklistLogLevel => g.blacklist_log_tag = tag,
                    Opt::RelatedLogLevel => g.related_log_tag = tag,
                    Opt::MaclistLogLevel => g.maclist_log_tag = tag,
                    Opt::TcpFlagsLogLevel => g.tcp_flags_log_tag = tag,
                    Opt::SmurfLogLevel => g.smurf_log_tag = tag,
                    Opt::RpfilterLogLevel => g.rpfilter_log_tag = tag,
                    Opt::InvalidLogLevel => g.invalid_log_tag = tag,
                    Opt::UntrackedLogLevel => g.untracked_log_tag = tag,
                    Opt::SfilterLogLevel => g.sfilter_log_tag = tag,
                    Opt::Logallnew => g.logallnew_tag = tag,
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Validate the options as read, supply defaults and compute the
    /// globals.
    // Perl: Config.pm::get_configuration (from the helpers section to the end)
    pub fn validate(raw: &RawConf, env: &mut ValidateEnv) -> Result<Conf> {
        let mut c = Conf::new(raw.family);
        c.origin = raw.origin.clone();
        // the options that are text start as written
        for &o in Opt::ALL {
            if let Some(slot) = c.values.slot_mut(o).downcast_mut::<String>() {
                *slot = raw.text(o).to_string();
            }
        }
        c.validate_options(raw, env)?;
        Ok(c)
    }

    /// The options in the order Shorewall 5.2.9 checks them, one group per
    /// step. The order is significant: the first invalid value is the one
    /// reported, warnings come in this order, and later groups read values
    /// set by earlier ones (FASTACCEPT, MANGLE_ENABLED, MACLIST_DISPOSITION,
    /// ...).
    fn validate_options(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        self.validate_backend(raw)?;
        env.caps.set_nftables_writer(self.backend == values::Backend::Nftables);
        self.select_helpers(raw, env.caps)?;
        self.validate_loglimit(raw, env.caps)?;
        self.validate_forwarding(raw, env.caps)?;
        self.validate_shell();
        self.validate_aliases(raw, env)?;
        self.validate_save_and_start(raw, env)?;
        self.validate_blacklist_states(raw, env.caps)?;
        self.validate_rule_options(raw, env)?;
        self.validate_docker(raw, env)?;
        self.validate_restart_and_actions(raw, env.caps)?;
        self.validate_routing(raw, env.caps)?;
        self.validate_accounting(raw)?;
        self.validate_dynamic_blacklist(raw, env)?;
        self.validate_marks_and_misc(raw, env.caps)?;
        self.validate_mark_geometry(raw, env)?;
        self.validate_blacklist_dispositions(raw, env.caps)?;
        self.validate_log_levels(raw, env.caps)?;
        self.validate_filter_dispositions(raw, env.caps)?;
        self.validate_maclist_disposition(raw, env.caps)?;
        self.target_disposition(raw, Opt::RelatedDisposition, true, env.caps)?;
        self.target_disposition(raw, Opt::InvalidDisposition, false, env.caps)?;
        self.target_disposition(raw, Opt::UntrackedDisposition, true, env.caps)?;
        self.validate_maclist_table(raw)?;
        self.validate_tcp_flags_disposition(raw, env.caps)?;
        self.validate_tc(raw, env)?;
        self.validate_defaults(raw);
        self.validate_optimize(raw, env.caps)?;
        self.globals.marking_chain = if self.mark_in_forward_chain { "tcfor" } else { "tcpre" }.into();
        self.validate_logformat()?;
        self.validate_lockfile()?;
        self.require_option_capabilities(env)?;
        self.validate_mutex_timeout(raw)
    }

    /// BACKEND (`nftables` when it is empty or not set). NFT is a program
    /// name, kept as written.
    fn validate_backend(&mut self, raw: &RawConf) -> Result<()> {
        let v = raw.text(Opt::Backend);
        let backend = values::backend(v).ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid value for BACKEND ({v}): use iptables or nftables")))?;
        self.set(Opt::Backend, backend);
        Ok(())
    }

    /// LOGLIMIT.
    fn validate_loglimit(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        let rate = raw.text(Opt::Loglimit).to_string();
        if !rate.is_empty() {
            self.globals.loglimit = parse_loglimit(&rate, caps)?;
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
        Ok(())
    }

    /// IP_FORWARDING, ROUTE_FILTER and LOG_MARTIANS.
    fn validate_forwarding(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        let v6 = self.family == Family::Ipv6;
        self.check_trivalue(raw, Opt::IpForwarding)?;

        if caps.number(Cap::Kernelversion) < 20631 {
            self.values.route_filter = RouteFilter::Tri(self.trivalue(raw, Opt::RouteFilter)?);
        } else {
            let val = raw.text(Opt::RouteFilter).to_string();
            if !val.is_empty() && val.bytes().any(|c| c.is_ascii_digit()) {
                let n = values::parse_numeric(&val).unwrap_or(99);
                if n >= 3 {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for ROUTE_FILTER", val)));
                }
                self.values.route_filter = RouteFilter::Mode(val);
            } else {
                self.values.route_filter = RouteFilter::Tri(self.trivalue(raw, Opt::RouteFilter)?);
            }
        }

        if v6 {
            let val = self.route_filter.as_str();
            if !val.is_empty() && val != "off" {
                return Err(conf_err(ErrorKind::InvalidValue, format!("ROUTE_FILTER={} is not supported in IPv6", val)));
            }
            if self.check_trivalue(raw, Opt::LogMartians)? == TriValue::On {
                return Err(conf_err(ErrorKind::InvalidValue, "LOG_MARTIANS=On is not supported in IPv6"));
            }
        } else {
            self.check_trivalue(raw, Opt::LogMartians)?;
        }
        Ok(())
    }

    /// SHOREWALL_SHELL (default `/bin/sh`).
    fn validate_shell(&mut self) {
        if self.shorewall_shell.is_empty() {
            self.values.shorewall_shell = "/bin/sh".into();
        }
    }

    /// ADD_IP_ALIASES, ADD_SNAT_ALIASES, DETECT_DNAT_IPADDRS, CLEAR_TC,
    /// CLAMPMSS and RETAIN_ALIASES.
    fn validate_aliases(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        let v6 = self.family == Family::Ipv6;
        self.yes_no(raw, Opt::AddIpAliases)?;
        self.yes_no(raw, Opt::AddSnatAliases)?;
        self.yes_no(raw, Opt::DetectDnatIpaddrs)?;
        self.yes_no(raw, Opt::ClearTc)?;

        match supplied(raw, Opt::Clampmss) {
            Some(v) => {
                self.values.clampmss = if v.bytes().all(|c| c.is_ascii_digit()) {
                    Clampmss::Mss(v.clone())
                } else if Conf::yes_no_value(raw, Opt::Clampmss, false)? {
                    Clampmss::Pmtu
                } else {
                    Clampmss::No
                };
                // Perl's truth: an MSS of 0 counts as not set here
                if perl_true(&self.text(Opt::Clampmss)) {
                    env.caps.require_feature(Cap::TcpmssTarget, &format!("CLAMPMSS={}", v), true, None)?;
                }
            }
            None => self.values.clampmss = Clampmss::No,
        }

        if !(self.add_ip_aliases || self.add_snat_aliases) {
            self.values.retain_aliases = false;
        } else if self.yes_no(raw, Opt::RetainAliases)? && v6 {
            env.diag.warning(None, "RETAIN_ALIASES=Yes is ignored for IPv6");
        }
        Ok(())
    }

    /// ADMINISABSENTMINDED, the unsupported DYNAMIC_ZONES,
    /// BRIDGING and RFC1918_STRICT, SAVE_IPSETS, SAVE_ARPTABLES,
    /// DELAYBLACKLISTLOAD, LOGTAGONLY and FASTACCEPT.
    fn validate_save_and_start(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        let v6 = self.family == Family::Ipv6;
        let version = env.version;
        self.yes_no(raw, Opt::Adminisabsentminded)?;

        self.unsupported_yes_no_warning(raw, Opt::DynamicZones, version, env.diag)?;
        self.unsupported_yes_no(raw, Opt::Bridging, version)?;
        self.unsupported_yes_no_warning(raw, Opt::Rfc1918Strict, version, env.diag)?;

        // a yes/no value, `ipv4`, or a list of sets
        let val = raw.text(Opt::SaveIpsets).to_string();
        self.values.save_ipsets = match (val.is_empty(), values::yes_no(&val)) {
            (true, _) | (_, Some(false)) => SaveIpsets::No,
            (_, Some(true)) => SaveIpsets::Yes,
            (_, None) => {
                if val == "ipv4" {
                    if v6 {
                        return Err(conf_err(ErrorKind::InvalidValue, "SAVE_IPSETS=ipv4 is invalid in shorewallng6.conf"));
                    }
                    env.caps.require_feature(Cap::IpsetV5, &format!("SAVE_IPSETS={}", val), true, None)?;
                    SaveIpsets::Ipv4
                } else {
                    self.globals.saved_ipsets = split_list(&val, "ipset")?;
                    SaveIpsets::No
                }
            }
        };

        self.yes_no(raw, Opt::SaveArptables)?;
        if self.yes_no(raw, Opt::Delayblacklistload)? {
            env.diag.warning(None, &format!("DELAYBLACKLISTLOAD=Yes is not supported by Shorewallng {}", version));
        }
        self.globals.logtagonly = self.yes_no(raw, Opt::Logtagonly)?;
        self.yes_no(raw, Opt::Fastaccept)?;
        Ok(())
    }

    /// BLACKLIST: the states blacklisted (needs FASTACCEPT).
    fn validate_blacklist_states(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        if let Some(val) = supplied(raw, Opt::Blacklist) {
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
                if self.fastaccept && states.contains(&"ESTABLISHED") {
                    return Err(conf_err(ErrorKind::InvalidValue, "ESTABLISHED state may not be specified when FASTACCEPT=Yes"));
                }
                if states.contains(&"UNTRACKED") {
                    caps.require_feature(Cap::RawTable, "UNTRACKED state", true, None)?;
                }
                let ordered: Vec<&str> = ["NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED"].into_iter().filter(|s| states.contains(s)).collect();
                self.globals.blacklist_states = ordered.join(",");
            }
        } else if caps.feature(Cap::RawTable) {
            self.globals.blacklist_states = if self.fastaccept { "NEW,INVALID,UNTRACKED" } else { "NEW,ESTABLISHED,INVALID,UNTRACKED" }.into();
        } else {
            self.globals.blacklist_states = if self.fastaccept { "NEW,INVALID" } else { "NEW,INVALID,ESTABLISHED" }.into();
        }
        Ok(())
    }

    /// IMPLICIT_CONTINUE to RENAME_COMBINED, TRACK_RULES, BASIC_FILTERS and
    /// WORKAROUNDS.
    fn validate_rule_options(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        self.yes_no(raw, Opt::ImplicitContinue)?;
        self.yes_no(raw, Opt::TcExpert)?;
        if !self.yes_no(raw, Opt::UseActions)? {
            env.diag.warning(None, &format!("USE_ACTIONS=No is not supported by Shorewallng {}", env.version));
        }
        self.yes_no(raw, Opt::ExpandPolicies)?;
        self.yes_no(raw, Opt::KeepRtTables)?;
        self.yes_no(raw, Opt::UseRtNames)?;
        self.yes_no(raw, Opt::DeleteThenAdd)?;
        self.yes_no(raw, Opt::Autocomment)?;
        self.yes_no(raw, Opt::Multicast)?;
        self.yes_no(raw, Opt::MarkInForwardChain)?;
        self.yes_no(raw, Opt::RenameCombined)?;

        self.values.track_rules = match supplied(raw, Opt::TrackRules) {
            Some(v) if v.eq_ignore_ascii_case("file") => TrackRules::File,
            Some(_) => {
                if Conf::yes_no_value(raw, Opt::TrackRules, false)? {
                    TrackRules::Yes
                } else {
                    TrackRules::No
                }
            }
            None => TrackRules::No,
        };
        if self.track_rules != TrackRules::File {
            self.origin.clear();
        }

        self.yes_no(raw, Opt::BasicFilters)?;
        self.yes_no(raw, Opt::Workarounds)?;
        Ok(())
    }

    /// DOCKER and DOCKER_BRIDGE.
    fn validate_docker(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        let v6 = self.family == Family::Ipv6;
        if self.yes_no(raw, Opt::Docker)? {
            if v6 {
                return Err(conf_err(ErrorKind::InvalidValue, "DOCKER=Yes is not allowed in shorewallng6"));
            }
            env.caps.require_feature(Cap::IptablesS, "DOCKER=Yes", true, None)?;
            env.caps.require_feature(Cap::Addrtype, "  DOCKER=Yes", true, None)?;
            if self.docker_bridge.is_empty() {
                self.values.docker_bridge = "docker0".into();
            }
        } else if v6 && !self.docker_bridge.is_empty() {
            env.diag.warning(None, &format!("DOCKER_BRIDGE={} ignored by shorewallng6", self.docker_bridge));
        }
        Ok(())
    }

    /// RESTART, the capabilities of BASIC_FILTERS and TRACK_RULES, and
    /// REJECT_ACTION.
    fn validate_restart_and_actions(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        match supplied(raw, Opt::Restart) {
            Some(v) => {
                if v != "restart" && v != "reload" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value for RESTART ({})", v)));
                }
            }
            None => self.values.restart = "reload".into(),
        }

        if self.basic_filters {
            caps.require_feature(Cap::BasicEmatch, "BASIC_FILTERS=Yes", true, None)?;
        }

        let val = self.reject_action.clone();
        if !val.is_empty() {
            let ok = val.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && val.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            if !ok {
                return Err(conf_err(ErrorKind::InvalidValue, format!("invalid Reject Action Name ({})", val)));
            }
        }

        if self.track_rules != TrackRules::No {
            caps.require_feature(Cap::Comments, "TRACK_RULES=Yes", true, None)?;
        }
        Ok(())
    }

    /// MANGLE_ENABLED, the provider options, USE_NFLOG_SIZE, AUTOMAKE and
    /// NULL_ROUTE_RFC1918.
    fn validate_routing(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        let mangle_default = caps.feature(Cap::MangleEnabled);
        self.yes_no_or(raw, Opt::MangleEnabled, mangle_default)?;
        let use_default_rt = self.yes_no(raw, Opt::UseDefaultRt)?;
        self.yes_no(raw, Opt::RestoreDefaultRoute)?;
        self.yes_no(raw, Opt::TrackProviders)?;
        self.yes_no_or(raw, Opt::BalanceProviders, use_default_rt)?;
        self.yes_no(raw, Opt::UseNflogSize)?;

        // `recursive` and a depth are kept as written; a yes/no value is
        // normalized, and anything else is rejected
        let val = raw.text(Opt::Automake).to_string();
        self.values.automake = match values::automake(&val) {
            Some(a @ Automake::Recursive) => Spelled::new(a, val),
            Some(a @ Automake::Depth(_)) if values::is_automake_depth(&val) => Spelled::new(a, val),
            Some(a @ Automake::Depth(_)) => Spelled::new(a, "Yes"),
            Some(Automake::No) => Spelled::new(Automake::No, ""),
            None => {
                return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value for AUTOMAKE ({}): write Yes, No, Recursive, recursive or a depth from 1 to 99", val)));
            }
        };

        if self.use_nflog_size {
            if caps.have(Cap::NflogSize) {
                self.nflog_size = true;
            } else {
                return Err(conf_err(ErrorKind::Capability, "USE_NFLOG_SIZE=Yes, but the --nflog-size capability is not present"));
            }
        } else {
            self.nflog_size = false;
        }

        let v = raw.text(Opt::NullRouteRfc1918).to_string();
        if !["blackhole", "unreachable", "prohibit"].contains(&v.as_str()) {
            let yes = Conf::yes_no_value(raw, Opt::NullRouteRfc1918, false)?;
            self.values.null_route_rfc1918 = if yes { "blackhole" } else { "" }.into();
        }
        Ok(())
    }

    /// ACCOUNTING, OPTIMIZE_ACCOUNTING and ACCOUNTING_TABLE (needs
    /// MANGLE_ENABLED).
    fn validate_accounting(&mut self, raw: &RawConf) -> Result<()> {
        self.yes_no(raw, Opt::Accounting)?;
        self.yes_no(raw, Opt::OptimizeAccounting)?;

        self.values.accounting_table = match supplied(raw, Opt::AccountingTable) {
            Some(value) => {
                if value != "filter" && value != "mangle" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid ACCOUNTING_TABLE setting ({})", value)));
                }
                if value == "mangle" && !self.mangle_enabled {
                    return Err(conf_err(ErrorKind::InvalidValue, "ACCOUNTING_TABLE=mangle not allowed with MANGLE_ENABLED=No"));
                }
                if value == "mangle" {
                    TableOption::Mangle
                } else {
                    TableOption::Filter
                }
            }
            None => TableOption::Filter,
        };
        Ok(())
    }

    /// REQUIRE_INTERFACE to ZERO_MARKS (FORWARD_CLEAR_MARK defaults to the
    /// MARK capability), and IPSET.
    fn validate_marks_and_misc(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        self.yes_no(raw, Opt::RequireInterface)?;
        let fcm = caps.feature(Cap::Mark);
        self.yes_no_or(raw, Opt::ForwardClearMark, fcm)?;
        self.yes_no(raw, Opt::Complete)?;
        self.yes_no(raw, Opt::Exportmodules)?;
        self.yes_no(raw, Opt::UsePhysicalNames)?;
        self.yes_no(raw, Opt::IpsetWarnings)?;
        self.yes_no(raw, Opt::Autohelpers)?;
        self.yes_no(raw, Opt::RestoreRoutemarks)?;
        self.yes_no(raw, Opt::Ignoreunknownvariables)?;
        self.yes_no(raw, Opt::Warnoldcapversion)?;
        self.yes_no(raw, Opt::DeferDnsResolution)?;
        self.yes_no(raw, Opt::Miniupnpd)?;
        self.yes_no(raw, Opt::VerboseMessages)?;
        self.yes_no(raw, Opt::ZeroMarks)?;

        if self.ipset == "ipset" {
            self.values.ipset.clear();
        }

        if self.forward_clear_mark {
            self.require_mangle_capability(caps, Cap::Mark, "FORWARD_CLEAR_MARK=Yes", true)?;
        }
        Ok(())
    }

    /// ZONE2ZONE, BLACKLIST_DISPOSITION and SMURF_DISPOSITION.
    fn validate_blacklist_dispositions(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        match supplied(raw, Opt::Zone2zone) {
            Some(v) => {
                if v != "2" && v != "-" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid ZONE2ZONE value ( {} )", v)));
                }
            }
            None => self.values.zone2zone = "-".into(),
        }

        if self.blacklist_disposition.is_empty() {
            self.values.blacklist_disposition = "DROP".into();
        }
        let val = self.blacklist_disposition.clone();
        if !(val == "DROP" || val == "A_DROP" || val.starts_with("REJECT") || val.starts_with("A_REJECT")) {
            return Err(conf_err(ErrorKind::InvalidValue, "BLACKLIST_DISPOSITION must be 'DROP', 'A_DROP', 'REJECT' or 'A_REJECT'"));
        }
        if val.starts_with("A_") {
            caps.require_feature(Cap::AuditTarget, &format!("BLACKLIST_DISPOSITION={}", val), true, None)?;
        }

        if self.smurf_disposition.is_empty() {
            self.values.smurf_disposition = "DROP".into();
        }
        let val = self.smurf_disposition.clone();
        if val != "DROP" && val != "A_DROP" {
            return Err(conf_err(ErrorKind::InvalidValue, "SMURF_DISPOSITION must be 'DROP' or 'A_DROP'"));
        }
        if val.starts_with("A_") {
            caps.require_feature(Cap::AuditTarget, &format!("SMURF_DISPOSITION={}", val), true, None)?;
        }
        Ok(())
    }

    /// LOG_LEVEL, the other log levels up to SFILTER_LOG_LEVEL, LOG_BACKEND
    /// and LOG_ZONE.
    fn validate_log_levels(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        let v6 = self.family == Family::Ipv6;
        match supplied(raw, Opt::LogLevel) {
            Some(v) => {
                let _ = self.validate_level(caps, &v, None)?;
            }
            None => self.values.log_level = "info".into(),
        }

        self.default_log_level(raw, Opt::BlacklistLogLevel, caps)?;
        self.default_log_level(raw, Opt::MaclistLogLevel, caps)?;
        self.default_log_level(raw, Opt::TcpFlagsLogLevel, caps)?;
        if perl_true(raw.text(Opt::Rfc1918LogLevel)) {
            return Err(conf_err(
                ErrorKind::Dropped,
                format!("RFC1918_LOG_LEVEL={} is no longer supported; the 'norfc1918' interface/host option was removed", raw.text(Opt::Rfc1918LogLevel)),
            ));
        }
        self.default_log_level(raw, Opt::RelatedLogLevel, caps)?;
        self.default_log_level(raw, Opt::InvalidLogLevel, caps)?;
        self.default_log_level(raw, Opt::UntrackedLogLevel, caps)?;

        if let Some(val) = supplied(raw, Opt::LogBackend) {
            let v = match val.as_str() {
                "ULOG" => return Err(conf_err(ErrorKind::Dropped, "LOG_BACKEND=ULOG is no longer supported; use netlink (NFLOG)")),
                "netlink" => "nfnetlink_log".to_string(),
                "LOG" => if v6 { "ip6t_LOG" } else { "ipt_LOG" }.to_string(),
                _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid LOG Backend ({})", val))),
            };
            self.values.log_backend = v;
        }

        self.values.log_zone = match supplied(raw, Opt::LogZone) {
            Some(v) => match v.to_lowercase().as_str() {
                "src" => LogZone::Src,
                "dst" => LogZone::Dst,
                "both" => LogZone::Both,
                _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid LOG_ZONE setting ({})", v))),
            },
            None => LogZone::Both,
        };

        self.default_log_level(raw, Opt::SmurfLogLevel, caps)?;
        self.default_log_level(raw, Opt::Logallnew, caps)?;
        self.default_log_level(raw, Opt::SfilterLogLevel, caps)
    }

    /// SFILTER_DISPOSITION, RPFILTER_LOG_LEVEL and RPFILTER_DISPOSITION.
    fn validate_filter_dispositions(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        match supplied(raw, Opt::SfilterDisposition) {
            Some(v) => {
                if !is_a_drop_reject(&v) {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid SFILTER_DISPOSITION setting ({})", v)));
                }
                if v.starts_with("A_") {
                    caps.require_feature(Cap::AuditTarget, &format!("SFILTER_DISPOSITION={}", v), true, None)?;
                }
            }
            None => self.values.sfilter_disposition = "DROP".into(),
        }

        self.default_log_level(raw, Opt::RpfilterLogLevel, caps)?;

        match supplied(raw, Opt::RpfilterDisposition) {
            Some(v) => {
                // The rpfilter checks run in the mangle table, which cannot
                // reject a packet.
                if let Some(audit) = v.strip_suffix("REJECT").filter(|p| p.is_empty() || *p == "A_") {
                    return Err(conf_err(
                        ErrorKind::InvalidValue,
                        format!("RPFILTER_DISPOSITION={} is not possible: the rpfilter checks run in the mangle table, which cannot reject a packet; use {}DROP", v, audit),
                    ));
                }
                if !is_a_drop_reject(&v) {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid RPFILTER_DISPOSITION setting ({})", v)));
                }
                if v.starts_with("A_") {
                    caps.require_feature(Cap::AuditTarget, &format!("RPFILTER_DISPOSITION={}", v), true, None)?;
                }
            }
            None => self.values.rpfilter_disposition = "DROP".into(),
        }
        Ok(())
    }

    /// MACLIST_DISPOSITION and its target.
    fn validate_maclist_disposition(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        match supplied(raw, Opt::MaclistDisposition) {
            Some(v) => {
                self.globals.maclist_target = match v.as_str() {
                    "DROP" | "A_DROP" => v.clone(),
                    "REJECT" => "reject".into(),
                    "A_REJECT" => v.clone(),
                    "ACCEPT" => "RETURN".into(),
                    _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for MACLIST_DISPOSITION", v))),
                };
                if v.starts_with("A_") {
                    caps.require_feature(Cap::AuditTarget, &format!("MACLIST_DISPOSITION={}", v), true, None)?;
                }
            }
            None => {
                self.values.maclist_disposition = "REJECT".into();
                self.globals.maclist_target = "reject".into();
            }
        }
        Ok(())
    }

    /// MACLIST_TABLE (needs MACLIST_DISPOSITION).
    fn validate_maclist_table(&mut self, raw: &RawConf) -> Result<()> {
        self.values.maclist_table = match supplied(raw, Opt::MaclistTable) {
            Some(v) => {
                if v == "mangle" {
                    if matches!(self.maclist_disposition.as_str(), "REJECT" | "A_REJECT") {
                        return Err(conf_err(ErrorKind::InvalidValue, format!("MACLIST_DISPOSITION={} is not allowed with MACLIST_TABLE=mangle", self.maclist_disposition)));
                    }
                    TableOption::Mangle
                } else if v != "filter" {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for MACLIST_TABLE option", v)));
                } else {
                    TableOption::Filter
                }
            }
            None => TableOption::Filter,
        };
        Ok(())
    }

    /// TCP_FLAGS_DISPOSITION.
    fn validate_tcp_flags_disposition(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        match supplied(raw, Opt::TcpFlagsDisposition) {
            Some(v) => {
                let ok = v == "ACCEPT" || is_a_drop_reject(&v) || v.starts_with("REJECT") || v.starts_with("A_REJECT") || v.starts_with("DROP") || v.starts_with("A_DROP");
                if !ok {
                    return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for TCP_FLAGS_DISPOSITION", v)));
                }
                if v.starts_with("A_") {
                    caps.require_feature(Cap::AuditTarget, &format!("TCP_FLAGS_DISPOSITION={}", v), true, None)?;
                }
            }
            None => self.values.tcp_flags_disposition = "DROP".into(),
        }
        Ok(())
    }

    /// TC_ENABLED (needs MANGLE_ENABLED) and TC_PRIOMAP.
    fn validate_tc(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        let v6 = self.family == Family::Ipv6;
        let written = supplied(raw, Opt::TcEnabled).unwrap_or_else(|| if v6 { "no" } else { "Internal" }.to_string());
        self.values.tc_enabled = match written.to_lowercase().as_str() {
            "yes" => {
                let file = (env.find_file)("tcstart");
                match file {
                    Some(f) if f.is_file() => self.globals.tc_script = Some(f),
                    _ => return Err(conf_err(ErrorKind::File, "unable to find tcstart file")),
                }
                Spelled::new(TcEnabled::Yes, written)
            }
            "internal" => Spelled::new(TcEnabled::Internal, "Internal"),
            "shared" => Spelled::new(TcEnabled::Shared, "Shared"),
            "simple" => Spelled::new(TcEnabled::Simple, "Simple"),
            "no" => Spelled::new(TcEnabled::No, ""),
            _ => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for TC_ENABLED", written))),
        };

        if self.tc_enabled.value != TcEnabled::No {
            if !self.mangle_enabled {
                return Err(conf_err(ErrorKind::InvalidValue, format!("TC_ENABLED={} is not allowed with MANGLE_ENABLED=No", self.tc_enabled.text)));
            }
            let d = format!("TC_ENABLED={}", self.tc_enabled.text);
            self.require_mangle_capability(env.caps, Cap::MangleEnabled, &d, true)?;
        }

        self.values.tc_priomap = match supplied(raw, Opt::TcPriomap) {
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
                out.join(" ")
            }
            None => "1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1".into(),
        };
        Ok(())
    }

    /// RESTOREFILE and the default actions (DROP_DEFAULT, ...).
    fn validate_defaults(&mut self, raw: &RawConf) {
        if self.restorefile.is_empty() {
            self.values.restorefile = "restore".into();
        }
        for d in [Opt::DropDefault, Opt::RejectDefault, Opt::BlacklistDefault, Opt::QueueDefault, Opt::NfqueueDefault, Opt::AcceptDefault] {
            let v = raw.text(d);
            let v = if v.is_empty() || v.eq_ignore_ascii_case("none") { "none".to_string() } else { v.to_string() };
            self.set(d, v);
        }
    }

    /// OPTIMIZE.
    fn validate_optimize(&mut self, raw: &RawConf, caps: &Capabilities) -> Result<()> {
        let val = supplied(raw, Opt::Optimize).unwrap_or_else(|| "0".into());
        let optimize = if val.eq_ignore_ascii_case("all") {
            Optimize::all()
        } else if val.eq_ignore_ascii_case("none") {
            Optimize::empty()
        } else {
            values::parse_numeric(&val)
                .and_then(|n| u32::try_from(n).ok())
                .and_then(Optimize::from_bits)
                .ok_or_else(|| conf_err(ErrorKind::InvalidValue, format!("invalid OPTIMIZE value ({}){}", val, values::octal_note(&val))))?
        };
        self.values.optimize = optimize;
        if optimize.contains(Optimize::MULTIPORT) {
            caps.require_feature(Cap::Xmultiport, "OPTIMIZE level 16", true, None)?;
        }
        Ok(())
    }

    /// LOCKFILE: its directory must exist.
    fn validate_lockfile(&mut self) -> Result<()> {
        if perl_true(&self.lockfile) {
            let lf = PathBuf::from(&self.lockfile);
            let dir = lf.parent().map(PathBuf::from).unwrap_or_default();
            if !dir.as_os_str().is_empty() && !dir.is_dir() {
                return Err(conf_err(
                    ErrorKind::File,
                    format!("LOCKFILE={}: Directory {} does not exist", lf.display(), dir.display()),
                ));
            }
        } else {
            self.values.lockfile.clear();
        }
        Ok(())
    }

    /// The capabilities that the options need, and WARNOLDCAPVERSION.
    fn require_option_capabilities(&mut self, env: &mut ValidateEnv) -> Result<()> {
        let version = env.version;
        env.caps.require_feature(Cap::Multiport, &format!("Shorewallng {}", version), true, None)?;
        if perl_true(&self.maclist_ttl) {
            env.caps.require_feature(Cap::RecentMatch, "MACLIST_TTL", true, None)?;
        }
        if self.provider_offset > 0 {
            env.caps.require_feature(Cap::Xconnmark, "PROVIDER_OFFSET > 0", true, None)?;
        }
        if self.tc_enabled.value != TcEnabled::No {
            env.caps.require_feature(Cap::MangleEnabled, "Traffic Shaping", true, None)?;
        }

        if self.warnoldcapversion {
            let cv = env.caps.number(Cap::Capversion);
            if cv != 0 {
                if cv < 50207 {
                    env.diag.warning(None, &format!("your capabilities file is out of date -- it does not contain all of the capabilities defined by Shorewallng version {}", version));
                }
            } else {
                env.diag.warning(None, &format!("your capabilities file may not contain all of the capabilities defined by Shorewallng version {}", version));
            }
        }
        Ok(())
    }

    /// MUTEX_TIMEOUT.
    fn validate_mutex_timeout(&mut self, raw: &RawConf) -> Result<()> {
        self.values.mutex_timeout = match supplied(raw, Opt::MutexTimeout) {
            Some(v) => match values::mutex_timeout(&v) {
                Some(n) => Spelled::new(n, v),
                None => return Err(conf_err(ErrorKind::InvalidValue, format!("invalid value ({}) for MUTEX_TIMEOUT", v))),
            },
            None => Spelled::new(values::DEFAULT_MUTEX_TIMEOUT, values::DEFAULT_MUTEX_TIMEOUT.to_string()),
        };
        Ok(())
    }

    fn target_disposition(&mut self, raw: &RawConf, opt: Opt, accept_ok: bool, caps: &Capabilities) -> Result<()> {
        let default = self.table_default(opt);
        let target_slot = |g: &mut Globals, v: String| match opt {
            Opt::RelatedDisposition => g.related_target = v,
            Opt::InvalidDisposition => g.invalid_target = v,
            _ => g.untracked_target = v,
        };
        match supplied(raw, opt) {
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
                    caps.require_feature(Cap::AuditTarget, &format!("{}={}", opt, v), true, None)?;
                }
            }
            None => {
                self.set(opt, default.to_string());
                target_slot(&mut self.globals, if default == "CONTINUE" { String::new() } else { default.to_string() });
            }
        }
        Ok(())
    }

    fn unsupported_yes_no(&mut self, raw: &RawConf, option: Opt, version: &str) -> Result<()> {
        if self.yes_no(raw, option)? {
            return Err(conf_err(ErrorKind::Rejected, format!("{}=Yes is not supported by Shorewallng {}", option, version)));
        }
        Ok(())
    }

    fn unsupported_yes_no_warning(&mut self, raw: &RawConf, option: Opt, version: &str, diag: &mut Diag) -> Result<()> {
        if self.yes_no(raw, option)? {
            diag.warning(None, &format!("{}=Yes is not supported by Shorewallng {}", option, version));
        }
        Ok(())
    }

    // Perl: Config.pm::require_mangle_capability
    pub fn require_mangle_capability(&self, caps: &Capabilities, cap: Cap, description: &str, singular: bool) -> Result<()> {
        if self.mangle_enabled {
            caps.require_feature(cap, description, singular, None)
        } else {
            Err(conf_err(
                ErrorKind::Capability,
                format!("{} {} not available when MANGLE_ENABLED=No in {}", description, if singular { "is" } else { "are" }, self.family.conf_name()),
            ))
        }
    }

    // Perl: Config.pm::get_configuration (HELPERS handling)
    fn select_helpers(&mut self, raw: &RawConf, caps: &mut Capabilities) -> Result<()> {
        // the names HELPERS accepts (those of the documentation)
        const ALL: [(&str, Cap); 10] = [
            ("amanda", Cap::AmandaHelper),
            ("ftp", Cap::FtpHelper),
            ("h323", Cap::H323Helper),
            ("irc", Cap::IrcHelper),
            ("netbios-ns", Cap::NetbiosNsHelper),
            ("pptp", Cap::PptpHelper),
            ("sane", Cap::SaneHelper),
            ("sip", Cap::SipHelper),
            ("snmp", Cap::SnmpHelper),
            ("tftp", Cap::TftpHelper),
        ];
        // the kernel's `-0` registrations of some helpers: not accepted in
        // HELPERS (the probe and the capabilities file alias the plain name
        // to them), cleared whenever HELPERS selects the helpers
        const ZERO: [Cap; 5] = [Cap::Ftp0Helper, Cap::Irc0Helper, Cap::Sane0Helper, Cap::Sip0Helper, Cap::Tftp0Helper];
        let mut all = false;
        let val: String = match supplied(raw, Opt::Helpers) {
            Some(v) => {
                if v == "none" {
                    String::new()
                } else {
                    v
                }
            }
            None => {
                all = true;
                ALL.iter().map(|h| h.0).collect::<Vec<_>>().join(",")
            }
        };
        if !val.is_empty() {
            let mut enabled: Vec<&str> = Vec::new();
            for name in split_list(&val, "helper")? {
                let Some(&(h, cap)) = ALL.iter().find(|h| h.0 == name) else {
                    let msg = match name.strip_suffix("-0").filter(|base| ALL.iter().any(|h| h.0 == *base)) {
                        Some(base) => format!("unknown Helper ({}); use {}", name, base),
                        None => format!("unknown Helper ({})", name),
                    };
                    return Err(conf_err(ErrorKind::InvalidValue, msg));
                };
                if all {
                    if caps.have(cap) {
                        enabled.push(h);
                    }
                } else {
                    caps.require_feature(cap, &format!("The {} helper", name), true, None)?;
                    enabled.push(h);
                }
            }
            for (h, cap) in ALL {
                if !enabled.contains(&h) {
                    caps.set(cap, "");
                }
            }
            for cap in ZERO {
                caps.set(cap, "");
            }
        } else if caps.feature(Cap::CtTarget) {
            caps.clear_helpers();
        }
        Ok(())
    }

    // Perl: Config.pm::get_configuration (DYNAMIC_BLACKLIST)
    fn validate_dynamic_blacklist(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        self.set_sw_dbl("", "0");
        match values::dynamic_blacklist(raw.text(Opt::DynamicBlacklist), self.family)? {
            Some(DynamicBlacklist::Ipset(mut d)) => {
                let mut setting = DblFlags::IPSET | DblFlags::SRC;
                if !d.only {
                    setting |= DblFlags::CLASSIC;
                }
                if d.dst {
                    setting |= DblFlags::DST;
                }
                for (on, flag) in [(d.src_dst, DblFlags::SRC_DST), (d.disconnect, DblFlags::DISCONNECT), (d.log, DblFlags::LOG), (d.noupdate, DblFlags::NOUPDATE)] {
                    if on {
                        setting |= flag;
                    }
                }
                // a timeout too large for a u32 is 0, as before
                self.globals.dbl_timeout = d.timeout.as_deref().map(|t| t.parse().unwrap_or(0)).unwrap_or(0);
                self.globals.dbl_ipset_name = d.set.clone();
                d.level = self.validate_level(env.caps, &d.level, None)?;
                self.values.dynamic_blacklist = DynamicBlacklist::Ipset(d.clone());
                env.caps.require_feature(Cap::IpsetV5, "DYNAMIC_BLACKLIST=ipset...", true, None)?;
                let timeout = self.globals.dbl_timeout.to_string();
                self.set_sw_dbl(&d.set, &timeout);
                self.globals.dbl = setting;
                self.globals.dbl_level = d.level;
                self.globals.dbl_tag = d.tag;
            }
            setting => {
                // empty: Yes
                let chain = !matches!(setting, Some(DynamicBlacklist::No));
                self.values.dynamic_blacklist = if chain { DynamicBlacklist::Chain } else { DynamicBlacklist::No };
                self.globals.dbl = if chain { DblFlags::CLASSIC } else { DblFlags::empty() };
            }
        }
        Ok(())
    }

    fn set_sw_dbl(&mut self, set: &str, timeout: &str) {
        // exposed to the configuration as shell variables by the caller
        self.sw_dbl = (set.to_string(), timeout.to_string());
    }

    // Perl: Config.pm::get_configuration (mark geometry)
    fn validate_mark_geometry(&mut self, raw: &RawConf, env: &mut ValidateEnv) -> Result<()> {
        let tc_bits = u64::from(self.numeric_option(raw, Opt::TcBits)?);
        let mask_bits = u64::from(self.numeric_option(raw, Opt::MaskBits)?);
        let mut provider_offset = u64::from(self.numeric_option(raw, Opt::ProviderOffset)?);
        let provider_bits = u64::from(self.numeric_option(raw, Opt::ProviderBits)?);
        let zone_bits = u64::from(self.numeric_option(raw, Opt::ZoneBits)?);

        if zone_bits != 0 {
            env.caps.require_feature(Cap::MarkAnywhere, "A non-zero ZONE_BITS setting", true, None)?;
        }

        let zone_offset;
        if provider_offset != 0 {
            if provider_offset < mask_bits {
                provider_offset = mask_bits;
                self.values.provider_offset = self.mask_bits;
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
        let val = self.logformat.clone();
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
            self.values.logformat = "Shorewall:%s:%s:".into();
            self.globals.max_zone_name_length = 5;
        }
        Ok(())
    }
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
        caps.require_feature(Cap::HashlimitMatch, "Per-ip log rate limiting", false, None)?;
        let mut limit = String::from("-m hashlimit ");
        let rest = &rate[2..];
        let (r, burst) = match rest.split_once(':') {
            Some((r, b)) => (r, Some(b)),
            None => (rest, None),
        };
        let (rate_s, u) = parse_rate(r).ok_or_else(|| invalid_rate(rate))?;
        let n = rate_s.split('/').next().unwrap_or("");
        if !nonzero(n) {
            return Err(invalid_rate(&rate_s));
        }
        let units = u;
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

    fn validated(f: Family, opts: &[(Opt, &str)]) -> Result<(Conf, Diag)> {
        let mut raw = RawConf::new(f);
        for (k, v) in opts {
            raw.set(*k, v);
        }
        let mut caps = caps();
        let mut diag = Diag::buffered(1);
        let ff = |_: &str| None;
        let mut env = ValidateEnv { caps: &mut caps, diag: &mut diag, find_file: &ff, version: "5.2.9-Beta1" };
        let c = Conf::validate(&raw, &mut env)?;
        Ok((c, diag))
    }

    #[test]
    fn backend() {
        use crate::config::values::Backend;
        for f in [Family::Ipv4, Family::Ipv6] {
            assert_eq!(validated(f, &[]).unwrap().0.backend, Backend::Nftables);
            for (v, b) in [("", Backend::Nftables), ("iptables", Backend::Iptables), ("nftables", Backend::Nftables)] {
                let (c, d) = validated(f, &[(Opt::Backend, v)]).unwrap();
                assert_eq!(c.backend, b, "{}", v);
                assert_eq!(c.text(Opt::Backend), b.as_str());
                // the warning is the reader's (get_configuration), not the validator's
                assert!(d.captured().is_empty(), "{}", d.captured());
            }
            for v in ["nft", "NFTABLES", "Iptables", "ip6tables"] {
                let e = validated(f, &[(Opt::Backend, v)]).unwrap_err();
                assert_eq!(e.to_string(), format!("invalid value for BACKEND ({v}): use iptables or nftables"));
            }
            let (c, _) = validated(f, &[(Opt::Nft, "/usr/local/sbin/nft")]).unwrap();
            assert_eq!(c.nft, "/usr/local/sbin/nft");
        }
    }

    #[test]
    fn defaults() {
        let (c, d) = validated(Family::Ipv4, &[]).unwrap();
        assert_eq!(c.text(Opt::IpForwarding), "on");
        assert_eq!(c.text(Opt::LogLevel), "info");
        assert_eq!(c.text(Opt::Optimize), "0");
        assert_eq!(c.text(Opt::TcEnabled), "Internal");
        assert_eq!(c.text(Opt::Restart), "reload");
        assert_eq!(c.text(Opt::LogZone), "both");
        assert_eq!(c.text(Opt::Zone2zone), "-");
        assert_eq!(c.text(Opt::MutexTimeout), "60");
        assert_eq!(c.text(Opt::Logformat), "Shorewall:%s:%s:");
        assert_eq!(c.text(Opt::TcPriomap), "1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1");
        assert_eq!(c.globals.blacklist_states, "NEW,ESTABLISHED,INVALID,UNTRACKED");
        assert!(c.accounting);
        assert!(!c.implicit_continue);
        assert_eq!(c.globals.dbl, DblFlags::CLASSIC);
        assert!(!c.ignoreunknownvariables);
        assert!(!c.ignore_unknown_variables());
        assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    }

    /// A `:tag` on a log level is kept for the rules that log at it,
    /// SFILTER_LOG_LEVEL and LOGALLNEW included.
    #[test]
    fn log_level_tags_are_kept() {
        let (c, _) = validated(Family::Ipv4, &[(Opt::SfilterLogLevel, "warn:spoof"), (Opt::Logallnew, "debug:new"), (Opt::SmurfLogLevel, "info:smurf")]).unwrap();
        assert_eq!(c.text(Opt::SfilterLogLevel), "4");
        assert_eq!(c.globals.sfilter_log_tag, "spoof");
        assert_eq!(c.text(Opt::Logallnew), "7");
        assert_eq!(c.globals.logallnew_tag, "new");
        assert_eq!(c.globals.smurf_log_tag, "smurf");
        let (c, _) = validated(Family::Ipv4, &[(Opt::SfilterLogLevel, "warn"), (Opt::Logallnew, "debug")]).unwrap();
        assert_eq!(c.globals.sfilter_log_tag, "");
        assert_eq!(c.globals.logallnew_tag, "");
    }

    /// Every option whose default is in the table gets it.
    #[test]
    fn table_defaults_are_applied() {
        for f in [Family::Ipv4, Family::Ipv6] {
            let (c, _) = validated(f, &[]).unwrap();
            for &o in Opt::ALL.iter().filter(|o| o.in_family(f)) {
                let got = c.text(o);
                match o.kind() {
                    Kind::Bits { default, .. } => assert_eq!(got, default.to_string(), "{}", o),
                    Kind::Level(d) if !d.is_empty() => {
                        // stored as validated, except LOG_LEVEL
                        let v = c.validate_level(&caps(), d, None).unwrap();
                        assert!(got == d || got == v.as_str(), "{}: {:?}", o, got);
                    }
                    k => {
                        if let Some(d) = k.default_text(f) {
                            assert_eq!(got, d, "{}", o);
                        }
                    }
                }
            }
        }
    }

    /// The text of each option after validation (what `$NAME` and the
    /// script see) is the value as Shorewall 5.2.9 normalizes it.
    #[test]
    fn option_text_is_todays_text() {
        // the options set, the option, its text
        type Case<'a> = (&'a [(Opt, &'a str)], Opt, &'a str);
        #[rustfmt::skip]
        let cases: &[Case] = &[
            (&[(Opt::Fastaccept, "yes")], Opt::Fastaccept, "Yes"),
            (&[(Opt::Fastaccept, "NO")], Opt::Fastaccept, ""),
            (&[], Opt::Autocomment, "Yes"),
            (&[(Opt::IpForwarding, "Yes")], Opt::IpForwarding, "on"),
            (&[(Opt::IpForwarding, "KEEP")], Opt::IpForwarding, ""),
            (&[(Opt::RouteFilter, "0x1")], Opt::RouteFilter, "0x1"),
            (&[(Opt::RouteFilter, "No")], Opt::RouteFilter, "off"),
            (&[(Opt::Clampmss, "01400")], Opt::Clampmss, "01400"),
            (&[(Opt::Clampmss, "yes")], Opt::Clampmss, "Yes"),
            (&[(Opt::TcEnabled, "SIMPLE")], Opt::TcEnabled, "Simple"),
            (&[(Opt::TcEnabled, "no"), (Opt::MangleEnabled, "No"), (Opt::ForwardClearMark, "No")], Opt::TcEnabled, ""),
            (&[(Opt::Automake, "recursive")], Opt::Automake, "recursive"),
            (&[(Opt::Automake, "12")], Opt::Automake, "12"),
            (&[(Opt::Automake, "yes")], Opt::Automake, "Yes"),
            (&[(Opt::MutexTimeout, "007")], Opt::MutexTimeout, "007"),
            (&[(Opt::SaveIpsets, "a,b")], Opt::SaveIpsets, ""),
            (&[(Opt::SaveIpsets, "YES")], Opt::SaveIpsets, "Yes"),
            (&[(Opt::NullRouteRfc1918, "yes")], Opt::NullRouteRfc1918, "blackhole"),
            (&[(Opt::NullRouteRfc1918, "prohibit")], Opt::NullRouteRfc1918, "prohibit"),
            (&[(Opt::TrackRules, "file")], Opt::TrackRules, "File"),
            (&[(Opt::DynamicBlacklist, "")], Opt::DynamicBlacklist, "Yes"),
            (&[(Opt::Optimize, "all")], Opt::Optimize, "31"),
            (&[(Opt::LogZone, "SRC")], Opt::LogZone, "src"),
            (&[(Opt::LogBackend, "LOG")], Opt::LogBackend, "ipt_LOG"),
            (&[(Opt::Lockfile, "0")], Opt::Lockfile, ""),
            (&[(Opt::MaclistTable, "mangle"), (Opt::MaclistDisposition, "DROP")], Opt::MaclistTable, "mangle"),
            (&[(Opt::Ipset, "ipset")], Opt::Ipset, ""),
            (&[(Opt::TcBits, "0x10")], Opt::TcBits, "16"),
            (&[(Opt::DropDefault, "NONE")], Opt::DropDefault, "none"),
            (&[(Opt::Rfc1918LogLevel, "0")], Opt::Rfc1918LogLevel, ""),
            (&[(Opt::BlacklistLogLevel, "info:tag")], Opt::BlacklistLogLevel, "6"),
            (&[(Opt::LogLevel, "debug")], Opt::LogLevel, "debug"),
        ];
        for (opts, opt, text) in cases {
            let (c, _) = validated(Family::Ipv4, opts).unwrap_or_else(|e| panic!("{:?}: {}", opts, e));
            assert_eq!(c.text(*opt), *text, "{:?}", opts);
        }
    }

    #[test]
    fn ipv6_defaults() {
        let (c, _) = validated(Family::Ipv6, &[]).unwrap();
        assert_eq!(c.text(Opt::TcEnabled), "");
        assert_eq!(c.text(Opt::LogMartians), "off");
        assert!(!c.clear_tc);
        let e = validated(Family::Ipv6, &[(Opt::LogMartians, "Yes")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::InvalidValue));
    }

    #[test]
    fn optimize_values() {
        for (v, n) in [("All", "31"), ("all", "31"), ("None", "0"), ("0", "0"), ("8", "8"), ("0x10", "16")] {
            let r = validated(Family::Ipv4, &[(Opt::Optimize, v)]);
            if v == "0x10" || v == "8" {
                // level 16 needs XMULTIPORT, which the fixture has
                assert_eq!(r.unwrap().0.text(Opt::Optimize), n);
            } else {
                assert_eq!(r.unwrap().0.text(Opt::Optimize), n);
            }
        }
        assert!(validated(Family::Ipv4, &[(Opt::Optimize, "32")]).is_err());
        assert!(validated(Family::Ipv4, &[(Opt::Optimize, "bogus")]).is_err());
    }

    /// Every kind of numeric option reads a leading 0 as octal and `0x` as
    /// hexadecimal, as Shorewall 5.2.9 does; `08` is an error that names the
    /// option. MUTEX_TIMEOUT and CLAMPMSS are digits, kept as written.
    #[test]
    fn numeric_options_read_octal_and_hex() {
        // the options set, the option, its text
        type Case<'a> = (&'a [(Opt, &'a str)], Opt, &'a str);
        #[rustfmt::skip]
        let ok: &[Case] = &[
            // the numbers of bits (TC_BITS, MASK_BITS, PROVIDER_BITS, PROVIDER_OFFSET, ZONE_BITS)
            (&[(Opt::TcBits, "010")], Opt::TcBits, "8"),
            (&[(Opt::TcBits, "0x8")], Opt::TcBits, "8"),
            (&[(Opt::TcBits, "00")], Opt::TcBits, "0"),
            (&[(Opt::MaskBits, "010"), (Opt::TcBits, "06")], Opt::MaskBits, "8"),
            (&[(Opt::ProviderBits, "04")], Opt::ProviderBits, "4"),
            (&[(Opt::ProviderOffset, "00")], Opt::ProviderOffset, "0"),
            (&[(Opt::ZoneBits, "02")], Opt::ZoneBits, "2"),
            (&[(Opt::Optimize, "010")], Opt::Optimize, "8"),
            (&[(Opt::Optimize, "037")], Opt::Optimize, "31"),
            (&[(Opt::RouteFilter, "02")], Opt::RouteFilter, "02"),
            (&[(Opt::MutexTimeout, "010")], Opt::MutexTimeout, "010"),
            (&[(Opt::Clampmss, "01400")], Opt::Clampmss, "01400"),
        ];
        for (opts, opt, text) in ok {
            let (c, _) = validated(Family::Ipv4, opts).unwrap_or_else(|e| panic!("{:?}: {}", opts, e));
            assert_eq!(c.text(*opt), *text, "{:?}", opts);
        }
        let octal = "; a number that starts with 0 is octal";
        #[rustfmt::skip]
        let bad: &[(&[(Opt, &str)], &str)] = &[
            (&[(Opt::TcBits, "08")], "invalid value (08) for 'TC_BITS'"),
            (&[(Opt::MaskBits, "09")], "invalid value (09) for 'MASK_BITS'"),
            (&[(Opt::ProviderBits, "018")], "invalid value (018) for 'PROVIDER_BITS'"),
            (&[(Opt::ProviderOffset, "08")], "invalid value (08) for 'PROVIDER_OFFSET'"),
            (&[(Opt::ZoneBits, "08")], "invalid value (08) for 'ZONE_BITS'"),
            (&[(Opt::Optimize, "08")], "invalid OPTIMIZE value (08)"),
        ];
        for (opts, msg) in bad {
            let e = validated(Family::Ipv4, opts).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::InvalidValue), "{:?}", opts);
            assert!(e.to_string().contains(&format!("{}{}", msg, octal)), "{:?}: {}", opts, e);
        }
        // 041 is 33, more than 32 bits
        let e = validated(Family::Ipv4, &[(Opt::TcBits, "041")]).unwrap_err().to_string();
        assert!(e.contains("invalid value (041) for 'TC_BITS'") && !e.contains(octal), "{}", e);
        // ROUTE_FILTER: 03 is out of range, like 3; MUTEX_TIMEOUT stays decimal
        assert!(validated(Family::Ipv4, &[(Opt::RouteFilter, "03")]).is_err());
        assert!(validated(Family::Ipv4, &[(Opt::RouteFilter, "08")]).is_err());
        assert!(validated(Family::Ipv4, &[(Opt::MutexTimeout, "08")]).is_ok());
    }

    /// AUTOMAKE takes what Shorewall 5.2.9 takes; the rest are errors.
    #[test]
    fn automake_values() {
        for (v, text) in [("", ""), ("No", ""), ("no", ""), ("Yes", "Yes"), ("YES", "Yes"), ("Recursive", "Recursive"), ("recursive", "recursive"), ("1", "1"), ("99", "99")] {
            let (c, _) = validated(Family::Ipv4, &[(Opt::Automake, v)]).unwrap_or_else(|e| panic!("{}: {}", v, e));
            assert_eq!(c.text(Opt::Automake), text, "{}", v);
        }
        for v in ["0", "00", "05", "100", "RECURSIVE", "-1", "maybe"] {
            let e = validated(Family::Ipv4, &[(Opt::Automake, v)]).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::InvalidValue), "{}", v);
            assert!(e.to_string().contains(&format!("invalid value for AUTOMAKE ({}): write Yes, No, Recursive, recursive or a depth from 1 to 99", v)), "{}: {}", v, e);
        }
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
        assert!(validated(Family::Ipv4, &[(Opt::ProviderOffset, "20"), (Opt::ProviderBits, "8"), (Opt::ZoneBits, "8")]).is_err());
        assert!(validated(Family::Ipv4, &[(Opt::TcBits, "33")]).is_err());
        assert_eq!(make_mask(0), 0);
        assert_eq!(make_mask(8), 0xff);
        assert_eq!(make_mask(32), 0xffff_ffff);
    }

    #[test]
    fn removed_options_report_their_name_and_replacement() {
        for family in [Family::Ipv4, Family::Ipv6] {
            let c = RawConf::new(family);
            for r in REMOVED_OPTIONS {
                let e = c.check_option_name(r.name).unwrap_err();
                assert_eq!(e.kind(), Some(ErrorKind::Dropped));
                let msg = e.to_string();
                assert!(msg.contains(&format!("the {} option has been removed: ", r.name)), "{}", msg);
                assert!(!msg.contains("{product}"), "{}", msg);
                // no removed option is still in the option table
                assert_eq!(Opt::from_name(r.name), None, "{}", r.name);
            }
        }
        let c = RawConf::new(Family::Ipv4);
        let e = c.check_option_name("AUTO_COMMENT").unwrap_err();
        assert!(e.to_string().contains("use AUTOCOMMENT"));
        let e = c.check_option_name("BLACKLIST_LOGLEVEL").unwrap_err();
        assert!(e.to_string().contains("use BLACKLIST_LOG_LEVEL"));
        let e = c.check_option_name("LOGRATE").unwrap_err();
        assert!(e.to_string().contains("use LOGLIMIT"));
        let e = c.check_option_name("STARTUP_ENABLED").unwrap_err();
        assert!(e.to_string().contains("systemctl enable shorewallng,"), "{}", e);
        let e = RawConf::new(Family::Ipv6).check_option_name("STARTUP_ENABLED").unwrap_err();
        assert!(e.to_string().contains("systemctl enable shorewallng6,"), "{}", e);
        let e = c.check_option_name("PAGER").unwrap_err();
        assert!(e.to_string().contains("set PAGER in the environment"), "{}", e);
        for name in ["PERL", "PERL_HASH_SEED", "RSH_COMMAND", "RCP_COMMAND", "SHOREWALL_COMPILER", "PKTTYPE", "FAST_STOP", "FIREWALL"] {
            let e = c.check_option_name(name).unwrap_err();
            assert!(e.to_string().ends_with("delete the line"), "{}", e);
        }
        assert_eq!(c.check_option_name("LOG_LEVEL").unwrap(), Opt::LogLevel);
    }

    /// A name that is not an option gets the closest option name when one
    /// is close enough, else the advice where user variables go.
    #[test]
    fn unknown_option_names_get_a_hint() {
        let c = RawConf::new(Family::Ipv4);
        let hint = |name: &str| {
            let e = c.check_option_name(name).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Undefined), "{name}");
            e.to_string()
        };
        assert_eq!(hint("BLACKLIST_DISPOSITON"), "Unknown configuration option (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?");
        assert_eq!(hint("AUTOHELPRES"), "Unknown configuration option (AUTOHELPRES); did you mean AUTOHELPERS?");
        assert_eq!(hint("ip_forwarding"), "Unknown configuration option (ip_forwarding); did you mean IP_FORWARDING?");
        assert_eq!(hint("LOG_LEVL"), "Unknown configuration option (LOG_LEVL); did you mean LOG_LEVEL?");
        assert_eq!(hint("MYFEATURE"), "Unknown configuration option (MYFEATURE); to define your own variable, put it in params or the environment");
        assert_eq!(hint("WAN_HAS_IP"), "Unknown configuration option (WAN_HAS_IP); to define your own variable, put it in params or the environment");
        // short names allow one edit only
        assert!(hint("IPX").ends_with("did you mean IP?"), "{}", hint("IPX"));
        assert!(hint("XY").ends_with("put it in params or the environment"));
        // the other family's options are not options here
        assert!(hint("IP6TABLES").ends_with("did you mean IPTABLES?"), "{}", hint("IP6TABLES"));
        assert!(RawConf::new(Family::Ipv6).check_option_name("IPTABLES").unwrap_err().to_string().ends_with("did you mean IP6TABLES?"));
    }

    #[test]
    fn edit_distances() {
        assert_eq!(edit_distance("", ""), 0);
        assert_eq!(edit_distance("ABC", ""), 3);
        assert_eq!(edit_distance("", "ABC"), 3);
        assert_eq!(edit_distance("KITTEN", "SITTING"), 3);
        assert_eq!(edit_distance("AUTOHELPRES", "AUTOHELPERS"), 2);
        assert_eq!(edit_distance("SAME", "SAME"), 0);
    }

    #[test]
    fn ulog_and_rfc1918_are_dropped() {
        let e = validated(Family::Ipv4, &[(Opt::LogBackend, "ULOG")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        let e = validated(Family::Ipv4, &[(Opt::Rfc1918LogLevel, "info")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        let e = validated(Family::Ipv4, &[(Opt::LogLevel, "ULOG")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        // empty RFC1918_LOG_LEVEL is fine
        assert!(validated(Family::Ipv4, &[(Opt::Rfc1918LogLevel, "")]).is_ok());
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
        assert!(e.to_string().contains("requires NFLOG Target"), "{}", e);
        let e = c.validate_level(&caps, "LOGMARK", None).unwrap_err();
        assert!(e.to_string().contains("requires LOGMARK Target"), "{}", e);
        let mut on = Capabilities::parse(V4, "caps", &mut Vec::new()).unwrap();
        on.set(Cap::NflogTarget, "1");
        on.set(Cap::LogmarkTarget, "1");
        assert_eq!(c.validate_level(&on, "NFLOG", None).unwrap(), "NFLOG");
        assert_eq!(c.validate_level(&on, "LOGMARK", None).unwrap(), "LOGMARK --log-level 6");
    }

    fn select_helpers(helpers: Option<&str>, enabled: &[&str]) -> Result<Capabilities> {
        let mut text = V4.to_string();
        for h in enabled {
            text = text.replace(&format!("\n{}=\n", h), &format!("\n{}=Yes\n", h));
        }
        let mut caps = Capabilities::parse(&text, "caps", &mut Vec::new()).unwrap();
        let mut raw = RawConf::new(Family::Ipv4);
        if let Some(h) = helpers {
            raw.set(Opt::Helpers, h);
        }
        Conf::new(Family::Ipv4).select_helpers(&raw, &mut caps)?;
        Ok(caps)
    }

    #[test]
    fn helpers_select_the_helper_capabilities() {
        let caps = select_helpers(Some("ftp"), &["FTP_HELPER", "SNMP_HELPER"]).unwrap();
        assert!(caps.have(Cap::FtpHelper));
        assert!(!caps.have(Cap::SnmpHelper));
        // all helpers: the available ones stay
        let caps = select_helpers(None, &["FTP_HELPER", "SNMP_HELPER"]).unwrap();
        assert!(caps.have(Cap::FtpHelper) && caps.have(Cap::SnmpHelper));
        assert!(!caps.have(Cap::SipHelper));
        // none: CT_TARGET is in the fixture, so every helper is cleared
        let caps = select_helpers(Some("none"), &["FTP_HELPER"]).unwrap();
        assert!(Cap::ALL.iter().filter(|c| c.is_helper()).all(|&c| !caps.have(c)));
        let e = select_helpers(Some("snmp"), &[]).unwrap_err();
        assert!(e.to_string().contains("The snmp helper requires SNMP Helper"), "{}", e);
        assert!(select_helpers(Some("bogus"), &[]).unwrap_err().to_string().contains("unknown Helper (bogus)"));
        // the kernel's -0 names are not HELPERS names (Shorewall 5.2.9
        // listed them and then failed on an unknown capability)
        for (list, msg) in [("ftp,ftp-0", "unknown Helper (ftp-0); use ftp"), ("tftp-0", "unknown Helper (tftp-0); use tftp"), ("snmp-0", "unknown Helper (snmp-0)")] {
            let e = select_helpers(Some(list), &["FTP_HELPER", "FTP0_HELPER", "TFTP0_HELPER"]).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::InvalidValue), "{}", e);
            assert!(e.to_string().contains(msg), "{}", e);
        }
        // the alias of a -0 registration stays: ftp is accepted
        let caps = select_helpers(Some("ftp"), &["FTP0_HELPER"]).unwrap();
        assert!(caps.have(Cap::FtpHelper) && !caps.have(Cap::Ftp0Helper));
        assert_eq!(caps.helper_alias("ftp").as_deref(), Some("ftp-0"));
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
        let (c, _) = validated(Family::Ipv4, &[(Opt::MaclistDisposition, "ACCEPT"), (Opt::RelatedDisposition, "REJECT")]).unwrap();
        assert_eq!(c.globals.maclist_target, "RETURN");
        assert_eq!(c.globals.related_target, "reject");
        assert_eq!(c.globals.invalid_target, "");
        assert!(validated(Family::Ipv4, &[(Opt::SmurfDisposition, "REJECT")]).is_err());
        // audit targets need AUDIT_TARGET, absent in the fixture
        let e = validated(Family::Ipv4, &[(Opt::Backend, "iptables"), (Opt::BlacklistDisposition, "A_DROP")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
    }

    /// The rpfilter checks run in the mangle table, so RPFILTER_DISPOSITION
    /// cannot be REJECT or A_REJECT.
    #[test]
    fn rpfilter_disposition_cannot_reject() {
        for (v, instead) in [("REJECT", "use DROP"), ("A_REJECT", "use A_DROP")] {
            let e = validated(Family::Ipv4, &[(Opt::RpfilterDisposition, v)]).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::InvalidValue), "{}", v);
            let m = e.to_string();
            assert!(m.contains(&format!("RPFILTER_DISPOSITION={} is not possible", v)) && m.ends_with(instead), "{}", m);
        }
        let (c, _) = validated(Family::Ipv4, &[(Opt::RpfilterDisposition, "DROP")]).unwrap();
        assert_eq!(c.rpfilter_disposition, "DROP");
        let e = validated(Family::Ipv4, &[(Opt::RpfilterDisposition, "ACCEPT")]).unwrap_err();
        assert!(e.to_string().contains("invalid RPFILTER_DISPOSITION setting (ACCEPT)"), "{}", e);
        // the audited form still needs AUDIT_TARGET, absent in the fixture
        let e = validated(Family::Ipv4, &[(Opt::Backend, "iptables"), (Opt::RpfilterDisposition, "A_DROP")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
    }

    #[test]
    fn yes_no_values() {
        assert!(validated(Family::Ipv4, &[(Opt::Fastaccept, "maybe")]).is_err());
        let (c, _) = validated(Family::Ipv4, &[(Opt::Fastaccept, "yes"), (Opt::ImplicitContinue, "No")]).unwrap();
        assert_eq!(c.text(Opt::Fastaccept), "Yes");
        assert_eq!(c.text(Opt::ImplicitContinue), "");
    }

    #[test]
    fn unsupported_options() {
        let e = validated(Family::Ipv4, &[(Opt::Bridging, "Yes")]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Rejected));
        let (_, d) = validated(Family::Ipv4, &[(Opt::DynamicZones, "Yes")]).unwrap();
        assert_eq!(d.warnings.len(), 1);
    }

    #[test]
    fn logformat() {
        let (c, _) = validated(Family::Ipv4, &[(Opt::Logformat, "%s %s ")]).unwrap();
        assert_eq!(c.globals.max_zone_name_length, 5 + (29 - "fooxx2barxx ACCEPT ".len() as u32) / 2);
        assert!(validated(Family::Ipv4, &[(Opt::Logformat, "%q")]).is_err());
        let (c, _) = validated(Family::Ipv4, &[(Opt::Logformat, "FW%d:%s:%s:")]).unwrap();
        assert!(c.globals.log_rule_numbers);
    }

    #[test]
    fn blacklist_states() {
        let (c, _) = validated(Family::Ipv4, &[(Opt::Blacklist, "INVALID,NEW")]).unwrap();
        assert_eq!(c.globals.blacklist_states, "NEW,INVALID");
        assert!(validated(Family::Ipv4, &[(Opt::Blacklist, "BOGUS")]).is_err());
        assert!(validated(Family::Ipv4, &[(Opt::Blacklist, "NEW,NEW")]).is_err());
        assert!(validated(Family::Ipv4, &[(Opt::Blacklist, "ESTABLISHED"), (Opt::Fastaccept, "Yes")]).is_err());
    }

    #[test]
    fn sprintf_basics() {
        assert_eq!(sprintf("%s %s ", &["a".into(), "b".into()]).unwrap(), "a b ");
        assert_eq!(sprintf("%-5s|%3s|%%", &["a".into(), "b".into()]).unwrap(), "a    |  b|%");
        assert!(sprintf("%z", &[]).is_none());
    }
}
