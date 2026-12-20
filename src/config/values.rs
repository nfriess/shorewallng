// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Parsers for `shorewallng.conf` values, one per kind of value. The
//! compiler (`Conf::validate`) and the CLI (`cli::env::get_config` and the
//! commands that read the configuration) both call these, so a value means
//! the same on both sides. The rules are the compiler's (Shorewall 5.2.9's
//! documented forms).
//!
//! Each parser only classifies a value. Defaults for an empty or unset
//! option, and the error messages, stay with the caller.
//!
//! The types of the validated values ([`TriValue`], [`Automake`], [`TcEnabled`],
//! ...) are here too, with [`OptionValue`], which gives a value's text as the
//! configuration files (`$NAME`) and the generated script see it.

use super::columns::split_list;
use crate::diag::{Error, ErrorKind};
use crate::family::Family;
use crate::system::System;
use std::borrow::Cow;
use std::path::Path;

/// A validated option value and its text: what `$NAME` expands to in the
/// configuration files, and what the script is given (`"Yes"` or empty for
/// a yes/no option, `on`, `off` or empty for a tri-value, a number in
/// decimal, a word as written or normalized by `Conf::validate`).
pub trait OptionValue {
    fn text(&self) -> Cow<'_, str>;
}

impl OptionValue for bool {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(if *self { "Yes" } else { "" })
    }
}

impl OptionValue for String {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(self)
    }
}

/// An option that can never be set (eliminated, or accepted only empty).
impl OptionValue for () {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed("")
    }
}

impl OptionValue for u32 {
    fn text(&self) -> Cow<'_, str> {
        Cow::Owned(self.to_string())
    }
}

bitflags::bitflags! {
    /// The OPTIMIZE categories. `ALL` is every category; `none` is
    /// `empty()`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Optimize: u32 {
        /// Category 1: leave out rules that the policies make redundant
        /// (a sparse zone matrix, wildcard rules matching the policy).
        const MATRIX = 1;
        /// Category 2: leave out ACCEPT rules before an ACCEPT policy.
        const POLICY = 2;
        /// Category 4: optimize short chains away.
        const SHORT_CHAINS = 4;
        /// Category 8: merge chains with identical rules.
        const MERGE_CHAINS = 8;
        /// Category 16: combine adjacent rules into multiport rules.
        const MULTIPORT = 16;
        /// The categories that rewrite the finished ruleset.
        const RULESET = Self::SHORT_CHAINS.bits() | Self::MERGE_CHAINS.bits() | Self::MULTIPORT.bits();
    }
}

/// The number, as `OPTIMIZE` gives it.
impl OptionValue for Optimize {
    fn text(&self) -> Cow<'_, str> {
        Cow::Owned(self.bits().to_string())
    }
}

impl OptionValue for i32 {
    fn text(&self) -> Cow<'_, str> {
        Cow::Owned(self.to_string())
    }
}

/// A value whose text is kept as written (a number with leading zeros, the
/// spelling of a word), next to its meaning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spelled<T> {
    pub value: T,
    pub text: String,
}

impl<T> Spelled<T> {
    pub fn new(value: T, text: impl Into<String>) -> Spelled<T> {
        Spelled { value, text: text.into() }
    }
}

impl<T> OptionValue for Spelled<T> {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.text)
    }
}

/// Perl's truth of a string: not empty and not `0`. Only for values that
/// are still text (the file as read, a text option).
pub fn perl_true(s: &str) -> bool {
    !s.is_empty() && s != "0"
}

/// A yes/no value, in any case: `Yes`, `yes`, `YES`, `yEs`, ... and the same
/// for `no`. `None` for anything else, including the empty value.
// Perl: Config.pm::default_yes_no (the `lc` comparison)
pub fn yes_no(v: &str) -> Option<bool> {
    if v.eq_ignore_ascii_case("yes") {
        Some(true)
    } else if v.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

/// The three-valued options (IP_FORWARDING, ROUTE_FILTER, LOG_MARTIANS).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TriValue {
    /// `Yes` or `On`.
    On,
    /// `No` or `Off`.
    Off,
    /// `Keep`: leave the system's setting alone.
    #[default]
    Keep,
}

impl TriValue {
    /// `on`, `off` or empty.
    pub const fn as_str(self) -> &'static str {
        match self {
            TriValue::On => "on",
            TriValue::Off => "off",
            TriValue::Keep => "",
        }
    }
}

impl OptionValue for TriValue {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.as_str())
    }
}

/// ROUTE_FILTER: a tri-value, or (kernel 2.6.31 and later) a mode, 0 to 2,
/// kept as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteFilter {
    Tri(TriValue),
    /// A mode, as written (`2`, `0x1`, ...).
    Mode(String),
}

impl Default for RouteFilter {
    fn default() -> RouteFilter {
        RouteFilter::Tri(TriValue::Keep)
    }
}

impl RouteFilter {
    /// `on`, `off`, empty or the mode as written.
    pub fn as_str(&self) -> &str {
        match self {
            RouteFilter::Tri(t) => t.as_str(),
            RouteFilter::Mode(m) => m,
        }
    }
}

impl OptionValue for RouteFilter {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.as_str())
    }
}

/// A tri-value, in any case (Perl's `lc`). `None` for anything else,
/// including the empty value.
// Perl: Config.pm::check_trivalue
pub fn trivalue(v: &str) -> Option<TriValue> {
    match v.to_lowercase().as_str() {
        "yes" | "on" => Some(TriValue::On),
        "no" | "off" => Some(TriValue::Off),
        "keep" => Some(TriValue::Keep),
        _ => None,
    }
}

/// AUTOMAKE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Automake {
    #[default]
    No,
    /// `Yes` (= 1) or a search depth, 1 to 99.
    Depth(u32),
    Recursive,
}

/// AUTOMAKE, as Shorewall 5.2.9 accepts it: `Recursive` or `recursive`, a
/// depth from 1 to 99 written without a leading zero, or a yes/no value
/// (any case). The empty value is `No`. `0`, `05`, `RECURSIVE` and anything
/// else are `None`.
// Perl: Config.pm::get_configuration (AUTOMAKE); shell: lib.cli-std
pub fn automake(v: &str) -> Option<Automake> {
    if v == "Recursive" || v == "recursive" {
        Some(Automake::Recursive)
    } else if is_automake_depth(v) {
        v.parse().ok().map(Automake::Depth)
    } else if v.is_empty() {
        Some(Automake::No)
    } else {
        yes_no(v).map(|y| if y { Automake::Depth(1) } else { Automake::No })
    }
}

/// AUTOMAKE written as a depth, not as a word: `1` to `99`, without a
/// leading zero (the shell CLI's `[1-9]` and `[1-9][0-9]`).
pub fn is_automake_depth(v: &str) -> bool {
    let b = v.as_bytes();
    (1..=2).contains(&b.len()) && (b'1'..=b'9').contains(&b[0]) && b.iter().all(u8::is_ascii_digit)
}

/// BACKEND: what the compiler writes the rules for, and what the commands
/// act on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Backend {
    /// `iptables`: iptables-restore input.
    Iptables,
    /// `nftables`: nft commands, loaded into shorewallng's own table (the
    /// default).
    #[default]
    Nftables,
}

impl Backend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Backend::Iptables => "iptables",
            Backend::Nftables => "nftables",
        }
    }
}

impl OptionValue for Backend {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.as_str())
    }
}

/// BACKEND: `iptables` or `nftables`, as written (lower case); the empty
/// value is `nftables`. Anything else is `None`.
pub fn backend(v: &str) -> Option<Backend> {
    match v {
        "iptables" => Some(Backend::Iptables),
        "" | "nftables" => Some(Backend::Nftables),
        _ => None,
    }
}

/// TC_ENABLED.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TcEnabled {
    /// `No`: no traffic shaping.
    #[default]
    No,
    /// `Yes`: the user's `tcstart` file.
    Yes,
    Internal,
    Shared,
    Simple,
}

/// MACLIST_TABLE and ACCOUNTING_TABLE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TableOption {
    #[default]
    Filter,
    Mangle,
}

impl OptionValue for TableOption {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self {
            TableOption::Filter => "filter",
            TableOption::Mangle => "mangle",
        })
    }
}

/// LOG_ZONE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogZone {
    Src,
    Dst,
    #[default]
    Both,
}

impl LogZone {
    pub const fn as_str(self) -> &'static str {
        match self {
            LogZone::Src => "src",
            LogZone::Dst => "dst",
            LogZone::Both => "both",
        }
    }
}

impl OptionValue for LogZone {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.as_str())
    }
}

/// CLAMPMSS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Clampmss {
    #[default]
    No,
    /// `Yes`: clamp to the path MTU.
    Pmtu,
    /// An MSS, the digits as written.
    Mss(String),
}

impl OptionValue for Clampmss {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self {
            Clampmss::No => "",
            Clampmss::Pmtu => "Yes",
            Clampmss::Mss(m) => m,
        })
    }
}

/// SAVE_IPSETS (a list of sets is kept apart, as `Globals::saved_ipsets`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SaveIpsets {
    #[default]
    No,
    Yes,
    /// `ipv4`: the IPv4 sets only.
    Ipv4,
}

impl OptionValue for SaveIpsets {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self {
            SaveIpsets::No => "",
            SaveIpsets::Yes => "Yes",
            SaveIpsets::Ipv4 => "ipv4",
        })
    }
}

/// TRACK_RULES.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TrackRules {
    #[default]
    No,
    Yes,
    /// `File`: comments name the file and line.
    File,
}

impl OptionValue for TrackRules {
    fn text(&self) -> Cow<'_, str> {
        Cow::Borrowed(match self {
            TrackRules::No => "",
            TrackRules::Yes => "Yes",
            TrackRules::File => "File",
        })
    }
}

/// The ipset form of DYNAMIC_BLACKLIST:
/// `ipset[-only][,option...][:[setname][:[level][:tag]]]`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DblIpset {
    /// `ipset-only` (no `dynamic` chain).
    pub only: bool,
    /// The setting has `,dst` or `,src-dst` before a `,` or `:`.
    pub dst: bool,
    pub src_dst: bool,
    pub disconnect: bool,
    pub log: bool,
    pub noupdate: bool,
    /// `timeout=`: the digits as written.
    pub timeout: Option<String>,
    /// The set; `SW_DBL4` or `SW_DBL6` when not given.
    pub set: String,
    /// The log level as written (the compiler validates it).
    pub level: String,
    pub tag: String,
}

impl DblIpset {
    /// The key word: `ipset` or `ipset-only`.
    pub const fn key(&self) -> &'static str {
        if self.only {
            "ipset-only"
        } else {
            "ipset"
        }
    }
}

/// DYNAMIC_BLACKLIST.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DynamicBlacklist {
    #[default]
    No,
    /// `Yes`: the `dynamic` chain.
    Chain,
    Ipset(DblIpset),
}

impl OptionValue for DynamicBlacklist {
    fn text(&self) -> Cow<'_, str> {
        match self {
            DynamicBlacklist::No => Cow::Borrowed(""),
            DynamicBlacklist::Chain => Cow::Borrowed("Yes"),
            DynamicBlacklist::Ipset(d) => Cow::Owned(format!("{}:{}:{}:{}", d.key(), d.set, d.level, d.tag)),
        }
    }
}

fn invalid(msg: String) -> Error {
    Error::config(ErrorKind::InvalidValue, msg, None)
}

/// DYNAMIC_BLACKLIST: the ipset form, or a yes/no value (any case). `None`
/// for the empty value. The level of the ipset form is not checked here
/// (that needs the capabilities). The error is the compiler's message.
// Perl: Config.pm::get_configuration (DYNAMIC_BLACKLIST)
pub fn dynamic_blacklist(val: &str, family: Family) -> crate::diag::Result<Option<DynamicBlacklist>> {
    if val.is_empty() {
        return Ok(None);
    }
    if !val.starts_with("ipset") {
        return match yes_no(val) {
            Some(true) => Ok(Some(DynamicBlacklist::Chain)),
            Some(false) => Ok(Some(DynamicBlacklist::No)),
            None => Err(invalid(format!("invalid value for DYNAMIC_BLACKLIST ({})", val.to_lowercase()))),
        };
    }
    let mut d = DblIpset { only: val.starts_with("ipset-only"), dst: has_dst_option(val), ..DblIpset::default() };
    let mut parts = val.splitn(5, ':');
    let key_opts = parts.next().unwrap_or("");
    let set = parts.next();
    let level = parts.next();
    let tag = parts.next();
    let rest = parts.next();
    let mut kopts = split_list(key_opts, "option")?;
    let key = kopts.remove(0);
    for o in kopts {
        if let Some(t) = o.strip_prefix("timeout=") {
            if t.bytes().all(|c| c.is_ascii_digit()) && !t.is_empty() {
                d.timeout = Some(t.to_string());
                continue;
            }
            return Err(invalid(format!("invalid Timeout ({})", t)));
        }
        match o.as_str() {
            "src-dst" => d.src_dst = true,
            "disconnect" => d.disconnect = true,
            "log" => d.log = true,
            "noupdate" => d.noupdate = true,
            _ => return Err(invalid(format!("invalid ipset option ({})", o))),
        }
    }
    if !(key == "ipset" || key == "ipset-only") || rest.is_some() {
        return Err(invalid(format!("invalid DYNAMIC_BLACKLIST setting ( {} )", val)));
    }
    d.set = match set.filter(|s| !s.is_empty()) {
        Some(s) => {
            if !s.starts_with(|c: char| c.is_ascii_alphabetic()) {
                return Err(invalid("invalid DYNAMIC_BLACKLIST ipset name".to_string()));
            }
            s.to_string()
        }
        None => format!("SW_DBL{}", family.number()),
    };
    d.level = level.unwrap_or("").to_string();
    d.tag = tag.unwrap_or("").to_string();
    Ok(Some(DynamicBlacklist::Ipset(d)))
}

/// Perl's `/,(src-)?dst[,:]/`.
fn has_dst_option(val: &str) -> bool {
    val.match_indices(',').any(|(i, _)| {
        let rest = &val[i + 1..];
        let rest = rest.strip_prefix("src-").unwrap_or(rest);
        rest.strip_prefix("dst").is_some_and(|after| after.starts_with([',', ':']))
    })
}

/// A number as Shorewall 5.2.9 reads it (Perl's `numeric_value`): decimal
/// (`10`), octal with a leading `0` (`010` is 8), or hexadecimal with `0x`
/// or `0X` (`0x10` is 16). `08`, `0x`, a sign and anything else are `None`,
/// and so is a value too large for a `u64`. The compiler and the CLI read
/// with it every value that Shorewall 5.2.9 reads with `numeric_value`:
/// the numeric options, marks, masks, priorities, ports given as numbers,
/// and so on. MUTEX_TIMEOUT and an AUTOMAKE depth are decimal, as in the
/// shell CLI.
// Perl: Config.pm::numeric_value
pub fn parse_numeric(s: &str) -> Option<u64> {
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8)
    } else {
        (s, 10)
    };
    // `from_str_radix` would also take a sign
    if digits.is_empty() || !digits.bytes().all(|c| if radix == 16 { c.is_ascii_hexdigit() } else { c.is_ascii_digit() }) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// The note added to an error about a numeric value that is not a number
/// only because it starts with `0` and has an `8` or `9` (`08`, `-019`):
/// such a value is octal. Empty for any other value.
pub fn octal_note(s: &str) -> &'static str {
    let d = s.strip_prefix('-').unwrap_or(s);
    if d.len() > 1 && d.starts_with('0') && d.bytes().all(|c| c.is_ascii_digit()) && d.bytes().any(|c| c >= b'8') {
        "; a number that starts with 0 is octal"
    } else {
        ""
    }
}

/// [`parse_numeric`] with an optional leading `-`.
pub fn parse_signed(s: &str) -> Option<i64> {
    if let Some(n) = s.strip_prefix('-') {
        parse_numeric(n).map(|v| -(v as i64))
    } else {
        parse_numeric(s).map(|v| v as i64)
    }
}

/// VERBOSITY, which only the CLI reads: exactly `-1`, `0`, `1` or `2`, as
/// the shell CLI's `case` accepts it.
// Perl/shell: lib.cli-std std_get_config (VERBOSITY)
pub fn cli_verbosity(v: &str) -> Option<i32> {
    match v {
        "-1" | "0" | "1" | "2" => v.parse().ok(),
        _ => None,
    }
}

/// The default MUTEX_TIMEOUT, in seconds.
pub const DEFAULT_MUTEX_TIMEOUT: u64 = 60;

/// MUTEX_TIMEOUT: decimal digits, not `0`. A value too large for a `u64`
/// saturates. The empty value is the caller's default.
// Perl: Config.pm::get_configuration (MUTEX_TIMEOUT)
pub fn mutex_timeout(v: &str) -> Option<u64> {
    if v.is_empty() || v == "0" || !v.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(v.parse().unwrap_or(u64::MAX))
}

/// A regular file with an execute bit set (the shell's `[ -x ]` on a file).
pub fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// Resolve a program setting (TC, IP, IPSET): a value with a `/` must be
/// executable, a bare name is looked up in PATH. The error is the message.
// Perl/shell: lib.cli-std std_get_config
pub fn resolve_program(option: &str, value: &str, sys: &dyn System) -> Result<String, String> {
    if value.contains('/') {
        if !is_executable(Path::new(value)) {
            return Err(format!("The program specified in {} ({}) does not exist or is not executable", option, value));
        }
        Ok(value.to_string())
    } else {
        sys.which(value).map(|p| p.display().to_string()).ok_or_else(|| format!("Can't find {} executable", value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yes_no_any_case() {
        for v in ["Yes", "yes", "YES", "yEs"] {
            assert_eq!(yes_no(v), Some(true), "{}", v);
        }
        for v in ["No", "no", "NO", "nO"] {
            assert_eq!(yes_no(v), Some(false), "{}", v);
        }
        for v in ["", "y", "1", "on", "yes ", "maybe"] {
            assert_eq!(yes_no(v), None, "{}", v);
        }
    }

    #[test]
    fn trivalues() {
        assert_eq!(trivalue("Yes"), Some(TriValue::On));
        assert_eq!(trivalue("ON"), Some(TriValue::On));
        assert_eq!(trivalue("no"), Some(TriValue::Off));
        assert_eq!(trivalue("Off"), Some(TriValue::Off));
        assert_eq!(trivalue("KEEP"), Some(TriValue::Keep));
        assert_eq!(trivalue(""), None);
        assert_eq!(trivalue("2"), None);
    }

    #[test]
    fn automake_forms() {
        assert_eq!(automake(""), Some(Automake::No));
        assert_eq!(automake("No"), Some(Automake::No));
        assert_eq!(automake("NO"), Some(Automake::No));
        assert_eq!(automake("yes"), Some(Automake::Depth(1)));
        assert_eq!(automake("YES"), Some(Automake::Depth(1)));
        assert_eq!(automake("Recursive"), Some(Automake::Recursive));
        assert_eq!(automake("recursive"), Some(Automake::Recursive));
        assert_eq!(automake("1"), Some(Automake::Depth(1)));
        assert_eq!(automake("10"), Some(Automake::Depth(10)));
        assert_eq!(automake("99"), Some(Automake::Depth(99)));
        // what Shorewall 5.2.9 refuses
        for v in ["0", "00", "05", "010", "100", "-1", "+1", "0x1", "1x", "RECURSIVE", "rECURSIVE", "maybe", " 1"] {
            assert_eq!(automake(v), None, "{}", v);
        }
        assert!(is_automake_depth("7"));
        assert!(!is_automake_depth("07"));
        assert!(!is_automake_depth("yes"));
    }

    #[test]
    fn numbers() {
        for (v, n) in [
            ("0", 0),
            ("10", 10),
            ("255", 255),
            // a leading 0: octal
            ("00", 0),
            ("07", 7),
            ("010", 8),
            ("0377", 255),
            ("0x10", 16),
            ("0X1f", 31),
            ("0xFF", 255),
            ("0xffffffffffffffff", u64::MAX),
        ] {
            assert_eq!(parse_numeric(v), Some(n), "{}", v);
        }
        for v in ["", "08", "09", "019", "0x", "0X", "0xg", "0x+1", "0+7", "+1", "-1", "1a", " 1", "1 ", "0o7", "0b1", "18446744073709551616"] {
            assert_eq!(parse_numeric(v), None, "{}", v);
        }
        assert_eq!(parse_signed("-0x1"), Some(-1));
        assert_eq!(parse_signed("-3"), Some(-3));
        assert_eq!(parse_signed("-010"), Some(-8));
        assert_eq!(parse_signed("-08"), None);
        assert_eq!(parse_signed("--1"), None);
        for v in ["08", "019", "-09", "0098"] {
            assert_eq!(octal_note(v), "; a number that starts with 0 is octal", "{}", v);
        }
        for v in ["8", "010", "0x8", "x08", "", "0", "-8"] {
            assert_eq!(octal_note(v), "", "{}", v);
        }
    }

    #[test]
    fn verbosities() {
        for (v, n) in [("-1", -1), ("0", 0), ("1", 1), ("2", 2)] {
            assert_eq!(cli_verbosity(v), Some(n), "{}", v);
        }
        for v in ["", "3", "-2", "+1", "x", "08", "010", "-01", "-0x1"] {
            assert_eq!(cli_verbosity(v), None, "{}", v);
        }
        assert_eq!(cli_verbosity("2"), Some(2));
        assert_eq!(cli_verbosity("02"), None);
        assert_eq!(cli_verbosity("0x2"), None);
    }

    #[test]
    fn dynamic_blacklists() {
        let dbl = |v: &str| dynamic_blacklist(v, Family::Ipv4);
        assert_eq!(dbl("").unwrap(), None);
        assert_eq!(dbl("YES").unwrap(), Some(DynamicBlacklist::Chain));
        assert_eq!(dbl("no").unwrap(), Some(DynamicBlacklist::No));
        let Some(DynamicBlacklist::Ipset(d)) = dbl("ipset-only,src-dst,disconnect,log,noupdate,timeout=60:blk:info:tag").unwrap() else { panic!() };
        assert_eq!(
            d,
            DblIpset { only: true, dst: true, src_dst: true, disconnect: true, log: true, noupdate: true, timeout: Some("60".into()), set: "blk".into(), level: "info".into(), tag: "tag".into() }
        );
        let Some(DynamicBlacklist::Ipset(d)) = dynamic_blacklist("ipset", Family::Ipv6).unwrap() else { panic!() };
        assert_eq!((d.only, d.dst, d.set.as_str(), d.timeout), (false, false, "SW_DBL6", None));
        for (v, msg) in [
            ("maybe", "invalid value for DYNAMIC_BLACKLIST (maybe)"),
            ("ipset,timeout=x", "invalid Timeout (x)"),
            ("ipset,dst", "invalid ipset option (dst)"),
            ("ipsetx", "invalid DYNAMIC_BLACKLIST setting ( ipsetx )"),
            ("ipset:a:b:c:d", "invalid DYNAMIC_BLACKLIST setting ( ipset:a:b:c:d )"),
            ("ipset:1a", "invalid DYNAMIC_BLACKLIST ipset name"),
            ("ipset,,log", "invalid option list (ipset,,log)"),
        ] {
            assert!(dbl(v).unwrap_err().to_string().contains(msg), "{}", v);
        }
    }

    #[test]
    fn mutex_timeouts() {
        assert_eq!(mutex_timeout("60"), Some(60));
        assert_eq!(mutex_timeout("00"), Some(0));
        assert_eq!(mutex_timeout("99999999999999999999"), Some(u64::MAX));
        for v in ["", "0", "-1", "+5", "0x10", "x"] {
            assert_eq!(mutex_timeout(v), None, "{}", v);
        }
    }
}
