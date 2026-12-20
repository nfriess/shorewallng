// SPDX-License-Identifier: GPL-2.0-or-later
//! The sets file (BACKEND=nftables): the named sets of shorewallng's
//! nftables table, which `+name` in the address columns and the ADD and DEL
//! actions refer to.
//!
//! Each line declares one set, in the columns NAME, TYPE, FLAGS, TIMEOUT
//! and ELEMENTS:
//!
//! * NAME: a letter, then letters, digits, `_` and `-`.
//! * TYPE: an nftables set type, or several joined with `.` (a
//!   concatenation): `ipv4_addr`, `ipv6_addr`, `ether_addr`, `inet_proto`,
//!   `inet_service`, `mark`, `ifname`, and `addr`, the address type of the
//!   family being compiled, so that one file serves both families.
//! * FLAGS: `interval`, `timeout`, `dynamic` and `counter`, separated by
//!   commas; `-` for none.
//! * TIMEOUT: how long an element stays when nothing else is given, as an
//!   nftables time (`1h`, `30m`, `1d12h`) or in seconds; `-` for ever.
//! * ELEMENTS: the elements as nftables writes them, separated by commas;
//!   `<file` to read them from a file at compile time, one element per
//!   line (`#` starts a comment), a relative name being taken from the
//!   directory of the sets file; `-` for none. The fields of an element of
//!   a concatenation are joined by ` . `, with the spaces, so such elements
//!   can only be given in a file.
//!
//! Besides the sets of the file, the compile declares the sets that it
//! relies on itself: the dynamic blacklist set (DYNAMIC_BLACKLIST=ipset...)
//! and the sets of the dynamic zones. The dynamic blacklist set takes
//! networks and ranges unless a rule adds to it
//! ([`RuleBuilder::finish_sets`]). A load carries their elements over,
//! and those of the sets that SAVE_IPSETS names (`Yes`: every set of the
//! file) ([`SetDecl::carried`]).
//!
//! With BACKEND=iptables the file is not read: `+name` refers to an ipset,
//! as in Shorewall.

use crate::chains::{Table, Target};
use crate::config::columns::{split_line, split_list, SplitOpts};
use crate::config::values::{Backend, SaveIpsets};
use crate::diag::{ErrorKind, Result};
use crate::family::Family;
use crate::ruleset::RuleBuilder;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The type of one field of a set's elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Ipv4Addr,
    Ipv6Addr,
    EtherAddr,
    InetProto,
    InetService,
    Mark,
    Ifname,
}

impl Field {
    /// The field of the type `t` of the TYPE column, in a compile for
    /// `family`.
    fn parse(t: &str, family: Family) -> Option<Field> {
        Some(match t {
            "addr" if family == Family::Ipv4 => Field::Ipv4Addr,
            "addr" => Field::Ipv6Addr,
            "ipv4_addr" => Field::Ipv4Addr,
            "ipv6_addr" => Field::Ipv6Addr,
            "ether_addr" => Field::EtherAddr,
            "inet_proto" => Field::InetProto,
            "inet_service" => Field::InetService,
            "mark" => Field::Mark,
            "ifname" => Field::Ifname,
            _ => return None,
        })
    }

    /// The nftables type.
    pub fn nft_type(self) -> &'static str {
        match self {
            Field::Ipv4Addr => "ipv4_addr",
            Field::Ipv6Addr => "ipv6_addr",
            Field::EtherAddr => "ether_addr",
            Field::InetProto => "inet_proto",
            Field::InetService => "inet_service",
            Field::Mark => "mark",
            Field::Ifname => "ifname",
        }
    }

    /// The address family of an address field.
    fn family(self) -> Option<Family> {
        match self {
            Field::Ipv4Addr => Some(Family::Ipv4),
            Field::Ipv6Addr => Some(Family::Ipv6),
            _ => None,
        }
    }
}

/// Where a set's declaration comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The sets file.
    File,
    /// The dynamic blacklist (DYNAMIC_BLACKLIST=ipset...).
    Blacklist,
    /// A dynamic zone (the `dynamic` hosts of the hosts file).
    DynamicZone,
}

/// One set of shorewallng's nftables table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDecl {
    /// The name as the configuration gives it.
    pub name: String,
    /// The type of each field of an element.
    pub fields: Vec<Field>,
    pub interval: bool,
    pub timeout_flag: bool,
    pub dynamic: bool,
    pub counter: bool,
    /// The default timeout of an element, as an nftables time.
    pub timeout: Option<String>,
    /// The elements, each as its fields, as nft reads them.
    pub elements: Vec<Vec<String>>,
    pub origin: Origin,
    /// A load keeps the elements that the set has in the table it
    /// replaces.
    pub carried: bool,
}

impl SetDecl {
    /// A set that the compile declares for its own use: addresses of the
    /// family, single ones with a timeout (`timeout`), or networks.
    fn own(name: &str, family: Family, timeout: bool, origin: Origin) -> SetDecl {
        SetDecl {
            name: name.to_string(),
            fields: vec![if family == Family::Ipv4 { Field::Ipv4Addr } else { Field::Ipv6Addr }],
            interval: !timeout,
            timeout_flag: timeout,
            dynamic: false,
            counter: false,
            timeout: None,
            elements: Vec::new(),
            origin,
            carried: true,
        }
    }

    /// A set of the sets file for tests: `types` as in the TYPE column (of
    /// IPv4), `flags` as in the FLAGS column, no elements.
    #[cfg(test)]
    pub fn for_test(name: &str, types: &str, flags: &str) -> SetDecl {
        let has = |f: &str| flags.split(',').any(|x| x == f);
        SetDecl {
            name: name.to_string(),
            fields: types.split('.').map(|t| Field::parse(t, Family::Ipv4).unwrap()).collect(),
            interval: has("interval"),
            timeout_flag: has("timeout"),
            dynamic: has("dynamic"),
            counter: has("counter"),
            timeout: None,
            elements: Vec::new(),
            origin: Origin::File,
            carried: false,
        }
    }

    /// Can an element be given a timeout of its own?
    pub fn takes_timeouts(&self) -> bool {
        self.timeout_flag || self.timeout.is_some()
    }
}

/// An nftables time: digits with `d`, `h`, `m`, `s` and `ms` units, in
/// that order, or a number of seconds.
fn nft_time(v: &str) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    if v.bytes().all(|b| b.is_ascii_digit()) {
        return Some(format!("{}s", v.trim_start_matches('0').parse::<u64>().unwrap_or(0)));
    }
    static_re!(r"^(\d+d)?(\d+h)?(\d+m)?(\d+s)?(\d+ms)?$").is_match(v).then(|| v.to_string())
}

/// A number of a set element: decimal or hexadecimal, at most `max`.
fn number(v: &str, max: u64) -> bool {
    let n = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) if !h.is_empty() => u64::from_str_radix(h, 16).ok(),
        Some(_) => None,
        None if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => v.parse().ok(),
        None => None,
    };
    n.is_some_and(|n| n <= max)
}

/// Does nft read `v` as a name (of a protocol or a service)?
fn name(v: &str) -> bool {
    static_re!(r"^[a-z][a-z0-9-]*$").is_match(v)
}

/// One field of an element, as nft reads it, and whether it is a range
/// (a network, an address or number range, an interface name pattern),
/// which needs the `interval` flag. An error says what is wrong.
fn field(f: Field, v: &str) -> std::result::Result<(String, bool), String> {
    let bad = || Err(format!("Invalid {} element ({})", f.nft_type(), v));
    let address = |v: &str| match f {
        Field::Ipv4Addr => v.parse::<Ipv4Addr>().is_ok(),
        _ => v.parse::<Ipv6Addr>().is_ok(),
    };
    match f {
        Field::Ipv4Addr | Field::Ipv6Addr => {
            let bits = if f == Field::Ipv4Addr { 32 } else { 128 };
            if let Some((a, len)) = v.split_once('/') {
                if address(a) && len.parse::<u32>().is_ok_and(|l| l <= bits) && !len.starts_with('+') {
                    return Ok((v.to_string(), true));
                }
                return bad();
            }
            if address(v) {
                return Ok((v.to_string(), false));
            }
            match v.split_once('-') {
                Some((a, b)) if address(a) && address(b) => Ok((v.to_string(), true)),
                _ => bad(),
            }
        }
        Field::EtherAddr => {
            if static_re!(r"^[0-9a-fA-F]{2}([:-][0-9a-fA-F]{2}){5}$").is_match(v) {
                Ok((v.replace('-', ":").to_ascii_lowercase(), false))
            } else {
                bad()
            }
        }
        Field::InetProto => {
            if number(v, 255) || name(v) {
                Ok((v.to_string(), false))
            } else {
                bad()
            }
        }
        Field::InetService | Field::Mark => {
            let max = if f == Field::Mark { u32::MAX as u64 } else { 65535 };
            if number(v, max) || (f == Field::InetService && name(v)) {
                return Ok((v.to_string(), false));
            }
            match v.split_once('-') {
                Some((a, b)) if number(a, max) && number(b, max) => Ok((v.to_string(), true)),
                _ => bad(),
            }
        }
        Field::Ifname => {
            let (base, pattern) = match v.strip_suffix('+') {
                Some(b) => (b, true),
                None => (v, false),
            };
            if base.is_empty() || base.len() > 15 || !base.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
                return bad();
            }
            Ok((format!("\"{}{}\"", base, if pattern { "*" } else { "" }), pattern))
        }
    }
}

/// An element of a set with `fields` and the `interval` flag (or not), as
/// written in the sets file or its element file: its fields as nft reads
/// them.
pub fn element(fields: &[Field], interval: bool, text: &str) -> std::result::Result<Vec<String>, String> {
    let parts: Vec<&str> = if fields.len() > 1 { static_re!(r"\s+\.\s+").split(text.trim()).collect() } else { vec![text.trim()] };
    if parts.len() != fields.len() {
        return Err(format!("The element {} does not have the {} fields of the type, joined by \" . \"", text.trim(), fields.len()));
    }
    let mut out = Vec::new();
    for (f, v) in fields.iter().zip(parts) {
        let (v, range) = field(*f, v)?;
        if range && !interval {
            return Err(format!("The element {} needs the interval flag", text.trim()));
        }
        out.push(v);
    }
    Ok(out)
}

/// A line of the sets file. A column is `None` when omitted or `-`.
struct SetLine {
    name: Option<String>,
    stype: Option<String>,
    flags: Option<String>,
    timeout: Option<String>,
    elements: Option<String>,
}

impl SetLine {
    fn parse(text: &str) -> Result<SetLine> {
        let [name, stype, flags, timeout, elements] = split_line(text, "sets file", &["name", "type", "flags", "timeout", "elements"], &SplitOpts::default())?.take();
        Ok(SetLine { name, stype, flags, timeout, elements })
    }
}

/// The longest set name, in bytes, so that its name in the table
/// (`.k` and the name) is one nftables takes.
pub const MAX_NAME: usize = 200;

impl RuleBuilder<'_> {
    fn nftables(&self) -> bool {
        self.cx.cfg.conf.backend == Backend::Nftables
    }

    /// Read the sets file and declare the sets the compile needs of its
    /// own (BACKEND=nftables only), into `self.ms.sets`.
    pub fn read_sets(&mut self) -> Result<()> {
        if !self.nftables() {
            return Ok(());
        }
        let family = self.cx.family;
        let saved = self.cx.cfg.conf.globals.saved_ipsets.clone();
        let save_all = match self.cx.cfg.conf.save_ipsets {
            SaveIpsets::Yes => true,
            SaveIpsets::Ipv4 => family == Family::Ipv4,
            SaveIpsets::No => false,
        };
        let mut sets: Vec<SetDecl> = Vec::new();
        if self.open_file("sets", 1, false, false, 1)? {
            while let Some(l) = self.read_line()? {
                let line = SetLine::parse(&l.text)?;
                let decl = self.set_line(line, &sets, save_all)?;
                sets.push(decl);
            }
            self.cx.location = None;
        }
        for d in sets.iter_mut() {
            d.carried |= saved.contains(&d.name);
        }
        if let Some(s) = saved.iter().find(|s| !sets.iter().any(|d| d.name == **s)) {
            return Err(self.err(ErrorKind::InvalidValue, format!("SAVE_IPSETS names the set {}, which the sets file does not declare", s)));
        }
        let mut own = Vec::new();
        let dbl = self.cx.cfg.conf.globals.dbl_ipset_name.clone();
        if !dbl.is_empty() {
            own.push(SetDecl::own(&dbl, family, true, Origin::Blacklist));
        }
        for z in &self.cx.zones.ipsets {
            own.push(SetDecl::own(z, family, false, Origin::DynamicZone));
        }
        for o in own {
            if let Some(d) = sets.iter().find(|d| d.name == o.name) {
                let what = if o.origin == Origin::Blacklist { "the dynamic blacklist set (DYNAMIC_BLACKLIST)" } else { "the set of a dynamic zone" };
                return Err(self.err(ErrorKind::InvalidValue, format!("The sets file declares the set {}, which is {}: shorewallng declares that set itself", d.name, what)));
            }
            sets.push(o);
        }
        self.ms.sets = sets;
        Ok(())
    }

    /// Once the rules are made (BACKEND=nftables): the dynamic blacklist
    /// set holds networks and ranges too (the interval flag), as the ipset
    /// of the iptables back end does, unless a rule adds to it or deletes
    /// from it (a DYNAMIC_BLACKLIST timeout that the matches renew, a
    /// BLACKLIST policy, ADD or DEL), which nftables does only with a set
    /// of single addresses.
    pub fn finish_sets(&mut self) {
        let Some(d) = self.ms.sets.iter().position(|d| d.origin == Origin::Blacklist) else {
            return;
        };
        let name = self.ms.sets[d].name.clone();
        let updated = [Table::Raw, Table::Nat, Table::Mangle, Table::Filter]
            .iter()
            .flat_map(|&t| self.chains.table(t).values())
            .any(|&id| self.chains.get(id).rules.iter().any(|r| matches!(&r.target, Target::Set(u) if u.name == name)));
        self.ms.sets[d].interval = !updated;
    }

    /// The set that a line of the sets file declares; `earlier` are the
    /// sets declared before it.
    fn set_line(&mut self, l: SetLine, earlier: &[SetDecl], carried: bool) -> Result<SetDecl> {
        let inv = |s: &Self, msg: String| s.err(ErrorKind::InvalidValue, msg);
        let name = l.name.ok_or_else(|| inv(self, "NAME must be specified".into()))?;
        if !static_re!(r"^[A-Za-z][A-Za-z0-9_-]*$").is_match(&name) || name.len() > MAX_NAME {
            return Err(inv(self, format!("Invalid set name ({}): a letter, then letters, digits, '_' and '-'", name)));
        }
        if earlier.iter().any(|d| d.name == name) {
            return Err(inv(self, format!("Duplicate set name ({})", name)));
        }
        let stype = l.stype.ok_or_else(|| inv(self, "TYPE must be specified".into()))?;
        let mut fields = Vec::new();
        for t in stype.split('.') {
            fields.push(Field::parse(t, self.cx.family).ok_or_else(|| inv(self, format!("Invalid set type ({})", stype)))?);
        }
        let (mut interval, mut timeout_flag, mut dynamic, mut counter) = (false, false, false, false);
        if let Some(flags) = &l.flags {
            for f in split_list(flags, "set flag")? {
                let flag = match f.as_str() {
                    "interval" => &mut interval,
                    "timeout" => &mut timeout_flag,
                    "dynamic" => &mut dynamic,
                    "counter" => &mut counter,
                    _ => return Err(inv(self, format!("Invalid set flag ({})", f))),
                };
                if *flag {
                    return Err(inv(self, format!("Duplicate set flag ({})", f)));
                }
                *flag = true;
            }
        }
        let timeout = match &l.timeout {
            Some(t) => Some(nft_time(t).ok_or_else(|| inv(self, format!("Invalid TIMEOUT ({})", t)))?),
            None => None,
        };
        let mut elements = Vec::new();
        if let Some(list) = &l.elements {
            let texts: Vec<String> = match list.strip_prefix('<') {
                Some(file) => self.element_file(file)?,
                None => split_list(list, "element")?,
            };
            for t in texts {
                elements.push(element(&fields, interval, &t).map_err(|m| inv(self, m))?);
            }
        }
        Ok(SetDecl { name, fields, interval, timeout_flag, dynamic, counter, timeout, elements, origin: Origin::File, carried })
    }

    /// The elements of the file `file` of the ELEMENTS column (`<file`):
    /// one a line, without the comments and empty lines.
    fn element_file(&self, file: &str) -> Result<Vec<String>> {
        let mut path = std::path::PathBuf::from(file);
        if path.is_relative() {
            let here = self.cx.location.as_ref().map(|l| std::path::PathBuf::from(&l.file)).and_then(|p| p.parent().map(|d| d.to_path_buf()));
            if let Some(dir) = here {
                path = dir.join(path);
            }
        }
        // read as the configuration files are
        let bytes = std::fs::read(&path).map_err(|e| self.err(ErrorKind::File, format!("Cannot read the element file {}: {}", path.display(), e)))?;
        Ok(String::from_utf8_lossy(&bytes)
            .lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| !l.is_empty()).map(str::to_string).collect())
    }

    /// The declared set of a reference `+name` with `dirs` directions
    /// (BACKEND=nftables): an error when the set is not declared, is
    /// compared with fewer fields than it has, or holds addresses of the
    /// other family. `update` is for ADD and DEL: Some(true) when the
    /// element is given a timeout.
    pub fn check_set_reference(&self, name: &str, dirs: usize, update: Option<bool>) -> Result<()> {
        if !self.nftables() {
            return Ok(());
        }
        let inv = |msg: String| self.err(ErrorKind::InvalidValue, msg);
        let Some(d) = self.ms.sets.iter().find(|d| d.name == name) else {
            return Err(inv(format!("Unknown set ({}): with BACKEND=nftables a set must be declared in the sets file", name)));
        };
        if dirs < d.fields.len() {
            return Err(inv(format!("The set {} has {} fields in each element, and the reference gives {} (src or dst for each field)", name, d.fields.len(), dirs)));
        }
        if let Some(f) = d.fields.iter().find(|f| f.family().is_some_and(|fam| fam != self.cx.family)) {
            return Err(inv(format!("The set {} holds {} elements, which a rule of this family cannot match", name, f.nft_type())));
        }
        if let Some(timeout) = update {
            if d.interval {
                return Err(inv(format!("The set {} has the interval flag: nftables cannot add to it or delete from it in a rule", name)));
            }
            if timeout && !d.takes_timeouts() {
                return Err(inv(format!("The set {} has neither the timeout flag nor a TIMEOUT: its elements cannot have a timeout", name)));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(nft_time("3600").as_deref(), Some("3600s"));
        assert_eq!(nft_time("1h").as_deref(), Some("1h"));
        assert_eq!(nft_time("1d12h30m").as_deref(), Some("1d12h30m"));
        assert_eq!(nft_time("500ms").as_deref(), Some("500ms"));
        assert_eq!(nft_time("1x"), None);
        assert_eq!(nft_time("h"), None);
        assert_eq!(nft_time(""), None);
    }

    #[test]
    fn types() {
        assert_eq!(Field::parse("addr", Family::Ipv4), Some(Field::Ipv4Addr));
        assert_eq!(Field::parse("addr", Family::Ipv6), Some(Field::Ipv6Addr));
        assert_eq!(Field::parse("inet_service", Family::Ipv6), Some(Field::InetService));
        assert_eq!(Field::parse("hash:ip", Family::Ipv4), None);
    }

    #[test]
    fn elements() {
        use Field::*;
        let ok = |f: &[Field], i: bool, t: &str| element(f, i, t).unwrap();
        assert_eq!(ok(&[Ipv4Addr], false, "10.0.0.1"), ["10.0.0.1"]);
        assert_eq!(ok(&[Ipv4Addr], true, "10.0.0.0/8"), ["10.0.0.0/8"]);
        assert_eq!(ok(&[Ipv4Addr], true, "10.0.0.1-10.0.0.9"), ["10.0.0.1-10.0.0.9"]);
        assert!(element(&[Ipv4Addr], false, "10.0.0.0/8").unwrap_err().contains("needs the interval flag"));
        assert!(element(&[Ipv4Addr], true, "10.0.0.0/33").is_err());
        assert!(element(&[Ipv4Addr], false, "2001:db8::1").is_err());
        assert_eq!(ok(&[Ipv6Addr], true, "2001:db8::/32"), ["2001:db8::/32"]);
        assert_eq!(ok(&[EtherAddr], false, "00-11-22-AA-bb-cc"), ["00:11:22:aa:bb:cc"]);
        assert_eq!(ok(&[InetProto], false, "tcp"), ["tcp"]);
        assert_eq!(ok(&[InetProto], false, "17"), ["17"]);
        assert!(element(&[InetProto], false, "256").is_err());
        assert_eq!(ok(&[InetService], true, "80-90"), ["80-90"]);
        assert_eq!(ok(&[InetService], false, "http"), ["http"]);
        assert!(element(&[InetService], false, "65536").is_err());
        assert_eq!(ok(&[Mark], false, "0x100"), ["0x100"]);
        assert_eq!(ok(&[Ifname], false, "eth0"), ["\"eth0\""]);
        assert_eq!(ok(&[Ifname], true, "ppp+"), ["\"ppp*\""]);
        assert!(element(&[Ifname], false, "ppp+").is_err());
        assert!(element(&[Ifname], false, "a\"b").is_err());
        assert!(element(&[Ifname], false, "$(id)").is_err());
        assert_eq!(ok(&[Ipv4Addr, InetService], false, "10.0.0.1 . 80"), ["10.0.0.1", "80"]);
        assert_eq!(ok(&[Ipv4Addr, InetProto, InetService], true, " 10.0.0.0/8  .  tcp . 22 "), ["10.0.0.0/8", "tcp", "22"]);
        assert!(element(&[Ipv4Addr, InetService], false, "10.0.0.1.80").unwrap_err().contains("does not have the 2 fields"));
        assert!(element(&[Ipv4Addr], false, "1.2.3.4; flush ruleset").is_err());
    }

    /// The errors of the sets file and of the references to its sets.
    #[test]
    fn sets_file_errors() {
        use crate::compiler::tests_support::case_error_nftables;
        let short = |e: String| e.lines().next().unwrap_or("").split(": ").skip(1).collect::<Vec<_>>().join(": ");
        let err = |sets: &str, rules: &str| short(case_error_nftables("v4-two-interfaces", &[("sets", sets), ("rules", rules)]));
        let ok_rules = "?SECTION NEW\n";
        for (sets, what) in [
            ("1bad\taddr\n", "Invalid set name (1bad): a letter, then letters, digits, '_' and '-'"),
            ("s\taddr\ns\taddr\n", "Duplicate set name (s)"),
            ("s\thash:ip\n", "Invalid set type (hash:ip)"),
            ("s\taddr\tbitmap\n", "Invalid set flag (bitmap)"),
            ("s\taddr\ttimeout,timeout\n", "Duplicate set flag (timeout)"),
            ("s\taddr\t-\tsoon\n", "Invalid TIMEOUT (soon)"),
            ("s\taddr\t-\t-\t10.0.0.0/8\n", "The element 10.0.0.0/8 needs the interval flag"),
            ("s\taddr\t-\t-\t2001:db8::1\n", "Invalid ipv4_addr element (2001:db8::1)"),
            ("s\taddr\t-\t-\t<nosuchfile\n", "Cannot read the element file"),
        ] {
            let e = err(sets, ok_rules);
            assert!(e.contains(what), "{:?}: {}", sets, e);
        }
        let sets = "trusted\taddr\tinterval\nbl\taddr\ttimeout\nsvc\taddr.inet_service\nv6\tipv6_addr\n";
        for (rules, what) in [
            ("ACCEPT\tloc:+nosuch\t$FW\n", "Unknown set (nosuch): with BACKEND=nftables a set must be declared in the sets file"),
            ("ACCEPT\tloc:+svc\t$FW\n", "The set svc has 2 fields in each element, and the reference gives 1 (src or dst for each field)"),
            ("ACCEPT\tloc:+v6\t$FW\n", "The set v6 holds ipv6_addr elements, which a rule of this family cannot match"),
            ("ADD(+trusted:src)\tloc\t$FW\n", "The set trusted has the interval flag: nftables cannot add to it or delete from it in a rule"),
            ("ADD(+svc:src,dst:60)\tloc\t$FW\ttcp\t22\n", "The set svc has neither the timeout flag nor a TIMEOUT: its elements cannot have a timeout"),
        ] {
            let e = err(sets, &format!("?SECTION NEW\n{}", rules));
            assert!(e.contains(what), "{:?}: {}", rules, e);
        }
        // the references compile
        let (mut c, d) = crate::compiler::tests_support::case_ctx_with("v4-two-interfaces", &[("sets", sets), ("rules", "?SECTION NEW\nACCEPT\tloc:+trusted,+svc[src,dst]\t$FW\ttcp\t22\nADD(+bl:src:60)\tloc\t$FW\ttcp\t23\n")]);
        let conf = d.path().join("shorewallng.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        std::fs::write(&conf, format!("{}\nBACKEND=nftables\n", text)).unwrap();
        let case = crate::compiler::cases::Case::load(&crate::compiler::cases::cases_dir(), "v4-two-interfaces");
        c.cfg_mut().opts.capabilities = Some(case.nftables_capabilities_file());
        let p = crate::compiler::compile_to_preview(&mut c).unwrap();
        assert!(p.contains("add set ip shorewallng .ktrusted { type ipv4_addr; flags interval; }\n"), "{}", p);
        assert!(p.contains("tcp dport 23 counter update @.kbl { ip saddr timeout 60s }"), "{}", p);
    }
}
