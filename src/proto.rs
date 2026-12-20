// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The PROTO, DEST PORT(S) and SOURCE PORT(S) columns: one parser and two
//! renderers (Perl: Chains.pm `do_proto`, `do_iproto`, `validate_port`,
//! `validate_portpair`, `validate_port_list`).
//!
//! [`RuleBuilder::parse_proto_ports`] checks the columns and returns a [`ProtoSpec`].
//! [`ProtoSpec::to_rule_matches`] gives its matches for the rules files
//! ([`RuleBuilder::do_proto`]); [`ProtoSpec::to_matches`] gives those of
//! `stoppedrules` ([`RuleBuilder::do_iproto`]), which differ only for ipp2p
//! (as in Perl). Both files accept the same syntax,
//! Shorewall 5.2.9's: `lo:hi`, `lo-hi`, `:hi`, `lo:`, hex ports, `%{var}`
//! run-time ports, `+ipset`, and the MULTIPORT, XMULTIPORT and EMULTIPORT
//! checks.
//!
//! Ports and ICMP types are typed from the validators to the renderers:
//! [`Port`], [`PortRange`], [`PortSpec`] (one port or range, or a run-time
//! variable), [`PortList`] and [`IcmpType`]. A service name is resolved to a
//! [`Port`] once, when the column is checked. Each type's `Display` gives the
//! text Perl writes, so the output is unchanged.
//!
//! Differences from Perl: ipp2p never emits the old `--ipp2p` syntax
//! (OLD_IPP2P_MATCH is ignored, see the README), and `stoppedrules` gets the
//! same checks as the rules files (Perl's `do_iproto` lacked the EMULTIPORT
//! check and the `:!syn` suffix).

use std::fmt;

use crate::config::capabilities::Cap;
use crate::chains::{Header, Match};
use crate::config::columns::split_list;
use crate::ruleset::RuleBuilder;
use crate::diag::{Error, ErrorKind, Result};
use crate::domatch::numeric_value;
use crate::family::Family;
use crate::ipaddrs::{self, DCCP, ICMP, IPV6_ICMP, SCTP, TCP, UDP, UDPLITE};

/// The `:syn` / `:!syn` suffix of a tcp PROTO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Syn {
    Any,
    Syn,
    NotSyn,
}

/// A port number. [`RuleBuilder::validate_port`] rejects 0, but a port
/// column may hold a bare `0` ([`RuleBuilder::validate_portpair`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port(pub u16);

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A port range `lo:hi`, with `lo < hi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub lo: Port,
    pub hi: Port,
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.lo, self.hi)
    }
}

/// One validated port or port range. `Display` gives the iptables text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortSpec {
    Single(Port),
    Range(PortRange),
    /// A port or range with a run-time variable (`%{var}` is written
    /// `${var}`), or a DEST PORT(S) beginning with `$`, which passes
    /// unchecked. The text is what the script gets.
    RuntimeVar(String),
    /// Nothing: the column held only `!`. Perl renders the match with an
    /// empty port.
    Empty,
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortSpec::Single(p) => fmt::Display::fmt(p, f),
            PortSpec::Range(r) => fmt::Display::fmt(r, f),
            PortSpec::RuntimeVar(v) => f.write_str(v),
            PortSpec::Empty => Ok(()),
        }
    }
}

/// A multiport list (`22,1000:2000`). `Display` joins it with `,`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortList(pub Vec<PortSpec>);

impl fmt::Display for PortList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, p) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            fmt::Display::fmt(p, f)?;
        }
        Ok(())
    }
}

/// What a port column selects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortSel {
    /// `+ipset`: the flags from `get_set_flags` (with their trailing space).
    Set(String),
    /// A multiport list.
    List(PortList),
    /// One port or range.
    Single(PortSpec),
}

/// One port column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ports {
    pub invert: bool,
    pub sel: PortSel,
}

/// A validated ICMP or ICMPv6 type (Perl: IPAddrs.pm `validate_icmp`,
/// `validate_icmp6`): `any`, a type, or `type/code`. The text is what the
/// script gets: the table's numbers for a name, the numbers as written
/// otherwise (`08` stays `08`, as in Perl).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpType {
    /// `None` for `any`.
    pub typ: Option<u8>,
    pub code: Option<u8>,
    text: String,
}

impl IcmpType {
    /// `any`, `type` or `type/code`, each number decimal and below 256.
    pub(crate) fn parse(t: &str) -> Option<IcmpType> {
        if t == "any" {
            return Some(IcmpType { typ: None, code: None, text: t.to_string() });
        }
        let num = |s: &str| if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) { s.parse::<u8>().ok() } else { None };
        let (typ, code) = match t.split_once('/') {
            Some((a, b)) => (num(a)?, Some(num(b)?)),
            None => (num(t)?, None),
        };
        Some(IcmpType { typ: Some(typ), code, text: t.to_string() })
    }

    /// The type and the code as written (`any` has no code).
    pub fn parts(&self) -> (&str, Option<&str>) {
        match self.text.split_once('/') {
            Some((t, c)) => (t, Some(c)),
            None => (&self.text, None),
        }
    }

    /// The same type, rendered as `text`.
    fn written_as(self, text: &str) -> IcmpType {
        IcmpType { text: text.to_string(), ..self }
    }
}

impl fmt::Display for IcmpType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// An ICMP type list. `Display` joins it with `,`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpList(pub Vec<IcmpType>);

impl fmt::Display for IcmpList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, t) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            fmt::Display::fmt(t, f)?;
        }
        Ok(())
    }
}

/// The parsed PROTO / DEST PORT(S) / SOURCE PORT(S) columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoSpec {
    /// No protocol (and so no ports).
    Any,
    /// `ipp2p[:tcp|udp|all]`: the protocol name and the ` --option` list.
    Ipp2p { proto: String, options: String },
    /// A protocol by number.
    Proto {
        num: u32,
        invert: bool,
        syn: Syn,
        dports: Option<Ports>,
        /// `=` in SOURCE PORT(S): DEST PORT(S) matches either direction (`--ports`).
        both: bool,
        sports: Option<Ports>,
        /// The ICMP or IPv6-ICMP type (or type list), and its inversion.
        icmp: Option<(bool, IcmpList)>,
    },
}

fn bang(invert: bool) -> &'static str {
    if invert {
        "! "
    } else {
        ""
    }
}

fn strip_bang(s: &str) -> (bool, String) {
    match s.strip_prefix('!') {
        Some(r) => (true, r.to_string()),
        None => (false, s.to_string()),
    }
}

fn port_count(s: &str) -> usize {
    s.matches([',', ':']).count() + 1
}

impl ProtoSpec {
    /// The matches of the rules files, as Perl's `do_proto` writes them
    /// (`-p tcp -m ipp2p ...` for ipp2p).
    pub fn to_rule_matches(&self) -> Vec<Match> {
        match self {
            ProtoSpec::Ipp2p { proto, options } => vec![Match::p(proto.clone()), Match::of("ipp2p", options)],
            _ => self.to_matches(),
        }
    }

    /// Typed matches, as Perl's `do_iproto` builds them.
    pub fn to_matches(&self) -> Vec<Match> {
        match self {
            ProtoSpec::Any => Vec::new(),
            // Perl: `ipp2p => "-p $name $options"`, and $options starts with " --"
            ProtoSpec::Ipp2p { proto, options } => vec![Match::module("ipp2p", format!("-p {} {}", proto, options))],
            ProtoSpec::Proto { num, invert, syn, dports, both, sports, icmp } => {
                let mut out = vec![match syn {
                    Syn::Any => Match::p(format!("{}{}", bang(*invert), num)),
                    Syn::Syn => Match::p(format!("{} --syn", num)),
                    Syn::NotSyn => Match::p(format!("{} ! --syn", num)),
                }];
                if let Some(Ports { invert, sel }) = dports {
                    let inv = bang(*invert);
                    out.push(match sel {
                        PortSel::Set(flags) => Match::module("set", format!("{}{}", inv, flags.trim_end())),
                        PortSel::List(p) if *both => Match::module("multiport", format!("{}--ports {}", inv, p)),
                        PortSel::Single(p) if *both => Match::module("multiport", format!("{}--ports {}", inv, p)),
                        PortSel::List(p) => Match::module("multiport", format!("{}--dports {}", inv, p)),
                        PortSel::Single(p) => Match::dport(format!("{}{}", inv, p)),
                    });
                }
                if let Some(Ports { invert, sel }) = sports {
                    let inv = bang(*invert);
                    out.push(match sel {
                        PortSel::Set(flags) => Match::module("set", format!("{}{}", inv, flags.trim_end())),
                        PortSel::List(p) => Match::module("multiport", format!("{}--sports {}", inv, p)),
                        PortSel::Single(p) => Match::sport(format!("{}{}", inv, p)),
                    });
                }
                if let Some((invert, types)) = icmp {
                    let kw = if *num == ICMP { Header::IcmpType } else { Header::Icmpv6Type };
                    out.push(Match::header(kw, format!("{}{}", bang(*invert), types)));
                }
                out
            }
        }
    }
}

impl RuleBuilder<'_> {
    fn bad_port(&self, msg: impl Into<String>) -> Error {
        self.err(ErrorKind::InvalidValue, msg)
    }

    // Perl: Chains.pm::record_runtime_port
    pub(crate) fn record_runtime_port(&mut self, variable: &str) -> Result<String> {
        let r = static_re!(r"^\{([a-zA-Z_]\w*)\}$");
        match r.captures(variable) {
            Some(c) => {
                let name = c[1].to_string();
                if self.ms.address_variables.contains_key(&name) {
                    return Err(self.bad_port(format!("Variable {} is already used as an address variable", name)));
                }
                self.ms.port_variables.insert(name);
            }
            None => return Err(self.bad_port(format!("Invalid port variable (%{})", variable))),
        }
        Ok(format!("${}", variable))
    }

    /// One port: a number (decimal or `0x` hex, 1-65535), `%{var}` or a
    /// service name. Gives [`PortSpec::Single`] or [`PortSpec::RuntimeVar`].
    // Perl: Chains.pm::validate_port
    pub fn validate_port(&mut self, proto: &str, port: &str) -> Result<PortSpec> {
        if port.bytes().all(|c| c.is_ascii_digit()) && !port.is_empty() || port.starts_with("0x") {
            if let Some(v) = numeric_value(port).filter(|v| *v != 0).and_then(|v| u16::try_from(v).ok()) {
                return Ok(PortSpec::Single(Port(v)));
            }
        } else if let Some(v) = port.strip_prefix('%') {
            return Ok(PortSpec::RuntimeVar(self.record_runtime_port(v)?));
        } else {
            let p = if proto.bytes().all(|c| c.is_ascii_digit()) { ipaddrs::proto_name(proto) } else { proto.to_string() };
            let p = if p == "ipv6-icmp" { "icmp".to_string() } else { p };
            if let Some(n) = ipaddrs::service_by_name(port, &p) {
                return Ok(PortSpec::Single(Port(n)));
            }
        }
        if static_re!(r"^\d+-\d+$").is_match(port) {
            return Err(self.bad_port(format!("The separator for a port range is ':', not '-' ({})", port)));
        }
        // the protocol as the user knows it (Perl names its number)
        Err(self.bad_port(format!("Invalid/Unknown {} port/service ({})", ipaddrs::proto_name(proto), port)))
    }

    /// A port or a range `lo:hi` (also `lo-hi`, `:hi` and `lo:`). A bare `0`
    /// is accepted as port 0, and an empty port as [`PortSpec::Empty`].
    // Perl: Chains.pm::validate_portpair
    pub fn validate_portpair(&mut self, proto: &str, portpair: &str) -> Result<PortSpec> {
        let mut pair = portpair.to_string();
        if static_re!(r"^[-0-9]+$").is_match(&pair) {
            pair = pair.replace('-', ":");
        }
        if pair.matches(':').count() > 1 {
            return Err(self.bad_port(format!("Invalid port range ({})", portpair)));
        }
        if pair.starts_with(':') {
            pair = format!("0{}", pair);
        }
        if pair.ends_with(':') {
            pair = format!("{}65535", pair);
        }
        let protonum = ipaddrs::resolve_proto(self.cx.family, proto).ok().flatten().unwrap_or(0);
        // Perl validates each end that is neither empty nor `0`. Only a
        // single port can be empty: the ends of a range were filled in above.
        let mut end = |p: &str| -> Result<PortSpec> {
            match p {
                "" => Ok(PortSpec::Empty),
                "0" => Ok(PortSpec::Single(Port(0))),
                _ => self.validate_port(&protonum.to_string(), p),
            }
        };
        let (spec, what) = match pair.split_once(':') {
            Some((lo, hi)) => {
                let spec = match (end(lo)?, end(hi)?) {
                    (PortSpec::Single(lo), PortSpec::Single(hi)) if lo < hi => PortSpec::Range(PortRange { lo, hi }),
                    (lo @ PortSpec::RuntimeVar(_), hi) | (lo, hi @ PortSpec::RuntimeVar(_)) => PortSpec::RuntimeVar(format!("{}:{}", lo, hi)),
                    _ => return Err(self.bad_port(format!("Invalid port range ({})", portpair))),
                };
                (spec, "port range")
            }
            None => (end(&pair)?, "port"),
        };
        if !matches!(protonum, TCP | UDP | UDPLITE | SCTP | DCCP) {
            return Err(self.bad_port(format!("Using a {} ( {} ) requires PROTO TCP, UDP, UDPLITE, SCTP or DCCP", what, portpair)));
        }
        Ok(spec)
    }

    /// A comma-separated list of ports and ranges.
    // Perl: Chains.pm::validate_port_list
    pub fn validate_port_list(&mut self, proto: &str, list: &str) -> Result<PortList> {
        let l = split_list(list, "port")?;
        if l.len() > 1 && list.contains([':', '-']) {
            self.require_capability(Cap::Xmultiport, "Port ranges in a port list", false)?;
        }
        let mut out = Vec::new();
        for p in l {
            out.push(self.validate_portpair(proto, &p)?);
        }
        Ok(PortList(out))
    }

    fn check_port_count(&self, ports: &str, invert: bool, restricted: bool) -> Result<()> {
        if port_count(ports) > 15 {
            if restricted {
                return Err(self.bad_port("A port list in this file may only have up to 15 ports"));
            } else if invert {
                return Err(self.bad_port("An inverted port list may only have up to 15 ports"));
            }
        }
        Ok(())
    }

    /// Check the PROTO, DEST PORT(S) and SOURCE PORT(S) columns (`None`
    /// when not given; an empty value is the same). `restricted` limits port
    /// lists to 15 ports and forbids ICMP type lists.
    // Perl: Chains.pm::do_proto
    pub fn parse_proto_ports(&mut self, proto: Option<&str>, ports: Option<&str>, sports: Option<&str>, restricted: bool) -> Result<ProtoSpec> {
        let mut proto = proto.unwrap_or_default().to_string();
        let ports = ports.unwrap_or_default().to_string();
        let mut sports = sports.unwrap_or_default().to_string();
        if proto.is_empty() {
            if !ports.is_empty() || !sports.is_empty() {
                return Err(self.bad_port("SOURCE/DEST PORT(S) not allowed without PROTO"));
            }
            return Ok(ProtoSpec::Any);
        }
        let synre = static_re!(r"(?i):(!)?syn$");
        let syn = match synre.captures(&proto) {
            Some(c) if c.get(1).is_some() => Syn::NotSyn,
            Some(_) => Syn::Syn,
            None => Syn::Any,
        };
        if syn != Syn::Any {
            proto = synre.replace(&proto, "").into_owned();
        }
        let allre = static_re!(r"(?i):all$");
        let all = allre.is_match(&proto);
        if all {
            proto = allre.replace(&proto, "").into_owned();
        }
        let (invert, proto) = strip_bang(&proto);
        let Some(num) = ipaddrs::resolve_proto(self.cx.family, &proto)? else {
            if syn != Syn::Any {
                return Err(self.bad_port("\":syn\" is only allowed with tcp"));
            }
            let p = if all { format!("{}:all", proto) } else { proto.clone() };
            let c = static_re!(r"(?i)^(ipp2p(:(tcp|udp|all))?)$").captures(&p).map(|c| c.get(3).map(|m| m.as_str().to_ascii_lowercase()));
            if let Some(sub) = c {
                let pr = sub.unwrap_or_else(|| "tcp".into());
                self.require_capability(Cap::Ipp2pMatch, &format!("PROTO = {}", p), true)?;
                let mut options = String::new();
                if ports != "ipp2p" {
                    for o in ports.split(',').filter(|o| !o.is_empty()) {
                        options.push_str(&format!(" --{}", o));
                    }
                }
                if options.is_empty() {
                    options = " --edk --kazaa --gnu --dc".into();
                }
                let pn = ipaddrs::resolve_proto(self.cx.family, &pr).ok().flatten().map(|n| ipaddrs::proto_name(&n.to_string())).unwrap_or(pr);
                return Ok(ProtoSpec::Ipp2p { proto: pn, options });
            }
            return Err(self.bad_port(format!("Invalid/Unknown protocol ({})", p)));
        };
        if invert && num == 0 {
            return Err(self.bad_port("'!0' not allowed in the PROTO column"));
        }
        let pname = ipaddrs::proto_name(&num.to_string());
        if syn == Syn::Any {
            if all && num != TCP {
                return Err(self.bad_port("\":all\" is only allowed with tcp"));
            }
        } else if num != TCP || invert {
            return Err(self.bad_port("\":syn\" is only allowed with tcp"));
        }
        if invert && (!ports.is_empty() || !sports.is_empty()) {
            return Err(self.bad_port(format!("SOURCE/DEST PORT(S) not allowed with PROTO !{}", pname)));
        }
        let (mut dports, mut both, mut sports_spec, mut icmp) = (None, false, None, None);
        if matches!(num, TCP | UDP | SCTP | DCCP | UDPLITE) {
            let mut multiport = num == UDPLITE;
            if !ports.is_empty() {
                let (inv, ports) = strip_bang(&ports);
                let sel = if ports.starts_with('+') {
                    PortSel::Set(self.get_set_flags(&ports, "dst")?)
                } else {
                    both = sports == "=";
                    if both {
                        sports.clear();
                        self.require_capability(Cap::Multiport, "'=' in the SOURCE PORT(S) column", true)?;
                    }
                    if multiport || ports.contains(',') || sports.contains(',') {
                        if !self.cx.cfg.caps.feature(Cap::Multiport) {
                            return Err(self.err(ErrorKind::Capability, "Port lists require Multiport support in your kernel/iptables"));
                        }
                        self.check_port_count(&ports, inv, restricted)?;
                        multiport = true;
                        PortSel::List(self.validate_port_list(&pname, &ports)?)
                    } else if ports.starts_with('$') {
                        PortSel::Single(PortSpec::RuntimeVar(ports))
                    } else {
                        PortSel::Single(self.validate_portpair(&pname, &ports)?)
                    }
                };
                dports = Some(Ports { invert: inv, sel });
            } else {
                multiport = multiport || sports.contains(',');
            }
            if multiport && num != TCP && num != UDP {
                self.require_capability(Cap::Emultiport, &format!("Protocol {}", pname), true)?;
            }
            if !sports.is_empty() {
                if sports == "=" {
                    return Err(self.bad_port("'=' in the SOURCE PORT(S) column requires one or more ports in the DEST PORT(S) column"));
                }
                let (inv, sports) = strip_bang(&sports);
                let sel = if sports.starts_with('+') {
                    PortSel::Set(self.get_set_flags(&sports, "src")?)
                } else if multiport {
                    self.check_port_count(&sports, inv, restricted)?;
                    PortSel::List(self.validate_port_list(&pname, &sports)?)
                } else {
                    PortSel::Single(self.validate_portpair(&pname, &sports)?)
                };
                sports_spec = Some(Ports { invert: inv, sel });
            }
        } else if num == ICMP || num == IPV6_ICMP {
            if num == ICMP && self.cx.family == Family::Ipv6 {
                return Err(self.bad_port("ICMP not permitted in an IPv6 configuration"));
            }
            if num == IPV6_ICMP && self.cx.family == Family::Ipv4 {
                return Err(self.bad_port("IPv6_ICMP not permitted in an IPv4 configuration"));
            }
            if !ports.is_empty() {
                let (inv, ports) = strip_bang(&ports);
                if self.cx.family == Family::Ipv6 && proto == "icmp" {
                    self.warn_icmp_numbers(&ports);
                }
                let val = |t: &str| -> Result<IcmpType> {
                    if num == ICMP {
                        ipaddrs::validate_icmp(t)
                    } else {
                        ipaddrs::validate_icmp6(t)
                    }
                };
                let types = if ports.contains(',') {
                    if inv {
                        return Err(self.bad_port("An inverted ICMP list may only contain a single type"));
                    }
                    if restricted {
                        return Err(self.bad_port("An ICMP type list is not allowed in this context"));
                    }
                    let mut types = Vec::new();
                    for t in split_list(&ports, "ICMP type list")? {
                        let v = val(&t)?;
                        // Perl keeps the first type as written
                        types.push(if types.is_empty() { v.written_as(&t) } else { v });
                    }
                    IcmpList(types)
                } else {
                    IcmpList(vec![val(&ports)?])
                };
                icmp = Some((inv, types));
            }
            if !sports.is_empty() {
                return Err(self.bad_port(format!("SOURCE PORT(S) not permitted with {}", if num == ICMP { "ICMP" } else { "IPv6-ICMP" })));
            }
        } else if !ports.is_empty() || !sports.is_empty() {
            return Err(self.bad_port(format!("SOURCE/DEST PORT(S) not allowed with PROTO {}", pname)));
        }
        Ok(ProtoSpec::Proto { num, invert, syn, dports, both, sports: sports_spec, icmp })
    }

    /// `icmp` is Shorewall's name for `ipv6-icmp` in an IPv6 configuration
    /// (Perl: IPAddrs.pm `resolve_proto`), so an ICMP type given by number
    /// is an ICMPv6 type: `icmp 8` (an ICMPv4 echo request) matches ICMPv6
    /// type 8, which does not exist. Warn about the numbers; names are
    /// looked up in the ICMPv6 table.
    fn warn_icmp_numbers(&mut self, types: &str) {
        let numbers: Vec<&str> = types.split(',').filter(|t| t.starts_with(|c: char| c.is_ascii_digit())).collect();
        if numbers.is_empty() {
            return;
        }
        let msg = match numbers.as_slice() {
            [one] => format!("PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP type {} is interpreted as an ICMPv6 type", one),
            many => format!("PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP types {} are interpreted as ICMPv6 types", many.join(",")),
        };
        self.cx.warn_once(&msg);
    }

    /// Protocol and port matches (the rules files).
    // Perl: Chains.pm::do_proto
    pub fn do_proto(&mut self, proto: Option<&str>, ports: Option<&str>, sports: Option<&str>, restricted: bool) -> Result<Vec<Match>> {
        Ok(self.parse_proto_ports(proto, ports, sports, restricted)?.to_rule_matches())
    }

    /// Protocol and port matches as typed matches (`stoppedrules`). The same
    /// checks as [`RuleBuilder::do_proto`] with `restricted`.
    // Perl: Chains.pm::do_iproto
    pub fn do_iproto(&mut self, proto: Option<&str>, ports: Option<&str>, sports: Option<&str>) -> Result<Vec<Match>> {
        Ok(self.parse_proto_ports(proto, ports, sports, true)?.to_matches())
    }
}

#[cfg(test)]
mod tests {
    use crate::config::columns::given;
    use crate::chains::Match;
    use crate::config::capabilities::Cap;
    use crate::compiler::tests_support::case_ctx;
    use crate::ruleset::RuleBuilder;

    fn ctx(name: &str) -> crate::compiler::tests_support::CaseCtx {
        let mut c = case_ctx(name);
        crate::compiler::tests_support::load(&mut c).unwrap();
        crate::compiler::tests_support::zone_model(&mut c).unwrap();
        c
    }

    fn show(m: Vec<Match>) -> Vec<String> {
        m.into_iter().map(|m| format!("{}={}", m.key(), m.value_text())).collect()
    }

    /// The rules files (`do_proto`, restricted as in the rules file).
    fn rules(c: &mut RuleBuilder, p: &str, d: &str, s: &str) -> Result<String, String> {
        c.do_proto(given(p), given(d), given(s), true).map(|m| crate::chains::MatchSeq::from(m).to_text()).map_err(|e| e.to_string())
    }

    /// `stoppedrules` (`do_iproto`).
    fn stopped(c: &mut RuleBuilder, p: &str, d: &str, s: &str) -> Result<Vec<String>, String> {
        c.do_iproto(given(p), given(d), given(s)).map(show).map_err(|e| e.to_string())
    }

    /// Both files accept the columns: the rules text and the stoppedrules matches.
    fn ok(c: &mut RuleBuilder, (p, d, s): (&str, &str, &str), text: &str, m: &[&str]) {
        assert_eq!(rules(c, p, d, s), Ok(text.to_string()), "rules: {} {} {}", p, d, s);
        assert_eq!(stopped(c, p, d, s), Ok(m.iter().map(|s| s.to_string()).collect()), "stoppedrules: {} {} {}", p, d, s);
    }

    /// Both files reject the columns with the same message.
    fn err(c: &mut RuleBuilder, (p, d, s): (&str, &str, &str), msg: &str) {
        assert_eq!(rules(c, p, d, s), Err(msg.to_string()), "rules: {} {} {}", p, d, s);
        assert_eq!(stopped(c, p, d, s), Err(msg.to_string()), "stoppedrules: {} {} {}", p, d, s);
    }

    #[test]
    fn protocol_and_ports() {
        let mut cx = ctx("v4-one-interface");
        let mut c = RuleBuilder::new(&mut cx);
        ok(&mut c, ("tcp", "22", "-"), "-p 6 --dport 22 ", &["p=6", "dport=22"]);
        ok(&mut c, ("udp", "67:68", "-"), "-p 17 --dport 67:68 ", &["p=17", "dport=67:68"]);
        ok(&mut c, ("icmp", "8", "-"), "-p 1 --icmp-type 8 ", &["p=1", "icmp-type=8"]);
        ok(&mut c, ("tcp", "22,80", "-"), "-p 6 -m multiport --dports 22,80 ", &["p=6", "multiport=--dports 22,80"]);
        ok(&mut c, ("tcp:syn", "ssh", "1024:"), "-p 6 --syn --dport 22 --sport 1024:65535 ", &["p=6 --syn", "dport=22", "sport=1024:65535"]);
        ok(&mut c, ("!tcp", "-", "-"), "! -p 6 ", &["p=! 6"]);
        ok(&mut c, ("-", "-", "-"), "", &[]);
        ok(&mut c, ("tcp", "!22", "1,2"), "-p 6 -m multiport ! --dports 22 -m multiport --sports 1,2 ", &["p=6", "multiport=! --dports 22", "multiport=--sports 1,2"]);
        ok(&mut c, ("tcp", "%{WEB}", "-"), "-p 6 --dport ${WEB} ", &["p=6", "dport=${WEB}"]);
        ok(&mut c, ("tcp", "0", "-"), "-p 6 --dport 0 ", &["p=6", "dport=0"]);
        err(&mut c, ("-", "22", "-"), "SOURCE/DEST PORT(S) not allowed without PROTO");
        err(&mut c, ("icmp", "8", "5"), "SOURCE PORT(S) not permitted with ICMP");
        err(&mut c, ("tcp", "70000", "-"), "Invalid/Unknown tcp port/service (70000)");
        err(&mut c, ("tcp", "nosuch", "-"), "Invalid/Unknown tcp port/service (nosuch)");
        err(&mut c, ("udp", "+set", "-"), "ipset names in Shorewall configuration files require Ipset Match in your kernel and iptables");
        let mut c6x = ctx("v6-one-interface");
        let mut c6 = RuleBuilder::new(&mut c6x);
        ok(&mut c6, ("ipv6-icmp", "128", "-"), "-p 58 --icmpv6-type 128 ", &["p=58", "icmpv6-type=128"]);
        ok(&mut c6, ("icmp", "-", "-"), "-p 58 ", &["p=58"]);
        ok(&mut c6, ("icmp", "echo-request", "-"), "-p 58 --icmpv6-type 128 ", &["p=58", "icmpv6-type=128"]);
    }

    /// In IPv6, `icmp` with a type number warns that the number is an
    /// ICMPv6 type, once per place; type names and `ipv6-icmp` do not.
    /// Nothing is refused.
    #[test]
    fn ipv6_icmp_type_numbers_warn() {
        let mut cx = ctx("v6-one-interface");
        let mut c = RuleBuilder::new(&mut cx);
        ok(&mut c, ("icmp", "8", "-"), "-p 58 --icmpv6-type 8 ", &["p=58", "icmpv6-type=8"]);
        ok(&mut c, ("icmp", "echo-request", "-"), "-p 58 --icmpv6-type 128 ", &["p=58", "icmpv6-type=128"]);
        ok(&mut c, ("ipv6-icmp", "8", "-"), "-p 58 --icmpv6-type 8 ", &["p=58", "icmpv6-type=8"]);
        assert_eq!(c.do_proto(Some("icmp"), Some("!1,2/0,packet-too-big"), None, false).map_err(|e| e.to_string()), Err("An inverted ICMP list may only contain a single type".to_string()));
        assert_eq!(crate::chains::emit::matches_text(&c.do_proto(Some("icmp"), Some("1,2/0,packet-too-big"), None, false).unwrap()), "-p 58 --icmpv6-type 1,2/0,2 ");
        let p = "PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP";
        assert_eq!(
            c.cx.diag.warnings.lines(),
            [format!("   WARNING: {} type 8 is interpreted as an ICMPv6 type", p), format!("   WARNING: {} types 1,2/0 are interpreted as ICMPv6 types", p)]
        );
    }

    fn shown<T: std::fmt::Display>(r: crate::diag::Result<T>) -> String {
        match r {
            Ok(v) => format!("={}", v),
            Err(e) => format!("!{}", e),
        }
    }

    /// The port and ICMP validators, one line per input: `=` and the text
    /// the script gets, or `!` and the error.
    #[test]
    fn port_validators_pinned() {
        let mut cx = ctx("v4-one-interface");
        let mut c = RuleBuilder::new(&mut cx);
        let mut out = Vec::new();
        for p in ["22", "00022", "0", "00", "0x16", "0x0", "0x10000", "65535", "65536", "70000", "ssh", "domain", "nosuch", "%{WEB}", "%bad", "%{1x}", "$P", "1000-2000", "", "+22"] {
            out.push(format!("port {} {}", p, shown(c.validate_port("6", p))));
        }
        for p in [
            "22", "0", "", "1000-2000", "1-2-3", ":1024", "1024:", ":", "22:22", "2000:1000", "0:5", "-0", "0-5", "0x10:0x20", "ssh:http", "http:ssh", "%{A}:%{B}", "22:%{B}", "%{A}:22", "%{A}", "1:2:3", "70000:80000",
        ] {
            out.push(format!("pair {} {}", p, shown(c.validate_portpair("tcp", p))));
        }
        out.push(format!("pair-icmp {}", shown(c.validate_portpair("icmp", "22"))));
        out.push(format!("pair-icmp-range {}", shown(c.validate_portpair("icmp", "22:23"))));
        out.push(format!("pair-icmp-empty {}", shown(c.validate_portpair("icmp", ""))));
        for p in ["22,80", "22,1000:2000", "ssh,0x50", "0,1", "", "22,%{V}", "22,,80", "1-2,3", "22,!80"] {
            out.push(format!("list {} {}", p, shown(c.validate_port_list("tcp", p))));
        }
        for t in ["any", "8", "08", "3/4", "003/04", "255", "256", "8/256", "echo-request", "fragmentation-needed", "", "x", "3/", "/4", "+8"] {
            out.push(format!("icmp {} {}", t, shown(crate::ipaddrs::validate_icmp(t))));
            out.push(format!("icmp6 {} {}", t, shown(crate::ipaddrs::validate_icmp6(t))));
        }
        for (p, d, s) in [
            ("tcp", "!", "-"),
            ("tcp", "-", "!"),
            ("udplite", "!", "-"),
            ("tcp", "!22:%{V}", "-"),
            ("tcp", "0:5", "0"),
            ("icmp", "echo-request,echo-reply", "-"),
            ("icmp", "08", "-"),
            ("icmp", "any", "-"),
            ("tcp", "ssh,http", "1024:"),
        ] {
            out.push(format!("proto {} {} {} {}", p, d, s, shown(c.do_proto(given(p), given(d), given(s), false).map(|m| crate::chains::emit::matches_text(&m)))));
            out.push(format!("iproto {} {} {} {}", p, d, s, c.do_iproto(given(p), given(d), given(s)).map(show).map(|v| v.join(" ")).unwrap_or_else(|e| format!("!{}", e))));
        }
        // `|` ends each line, so trailing spaces show
        let out: Vec<String> = out.into_iter().map(|l| l + "|").collect();
        let expected: Vec<String> = EXPECTED.lines().map(str::to_string).collect();
        assert_eq!(out, expected, "\n{}\n", out.join("\n"));
    }

    const EXPECTED: &str = r#"port 22 =22|
port 00022 =18|
port 0 !Invalid/Unknown tcp port/service (0)|
port 00 !Invalid/Unknown tcp port/service (00)|
port 0x16 =22|
port 0x0 !Invalid/Unknown tcp port/service (0x0)|
port 0x10000 !Invalid/Unknown tcp port/service (0x10000)|
port 65535 =65535|
port 65536 !Invalid/Unknown tcp port/service (65536)|
port 70000 !Invalid/Unknown tcp port/service (70000)|
port ssh =22|
port domain =53|
port nosuch !Invalid/Unknown tcp port/service (nosuch)|
port %{WEB} =${WEB}|
port %bad !Invalid port variable (%bad)|
port %{1x} !Invalid port variable (%{1x})|
port $P !Invalid/Unknown tcp port/service ($P)|
port 1000-2000 !The separator for a port range is ':', not '-' (1000-2000)|
port  !Invalid/Unknown tcp port/service ()|
port +22 !Invalid/Unknown tcp port/service (+22)|
pair 22 =22|
pair 0 =0|
pair  =|
pair 1000-2000 =1000:2000|
pair 1-2-3 !Invalid port range (1-2-3)|
pair :1024 =0:1024|
pair 1024: =1024:65535|
pair : =0:65535|
pair 22:22 !Invalid port range (22:22)|
pair 2000:1000 !Invalid port range (2000:1000)|
pair 0:5 =0:5|
pair -0 !Invalid port range (-0)|
pair 0-5 =0:5|
pair 0x10:0x20 =16:32|
pair ssh:http =22:80|
pair http:ssh !Invalid port range (http:ssh)|
pair %{A}:%{B} =${A}:${B}|
pair 22:%{B} =22:${B}|
pair %{A}:22 =${A}:22|
pair %{A} =${A}|
pair 1:2:3 !Invalid port range (1:2:3)|
pair 70000:80000 !Invalid/Unknown tcp port/service (70000)|
pair-icmp !Using a port ( 22 ) requires PROTO TCP, UDP, UDPLITE, SCTP or DCCP|
pair-icmp-range !Using a port range ( 22:23 ) requires PROTO TCP, UDP, UDPLITE, SCTP or DCCP|
pair-icmp-empty !Using a port (  ) requires PROTO TCP, UDP, UDPLITE, SCTP or DCCP|
list 22,80 =22,80|
list 22,1000:2000 =22,1000:2000|
list ssh,0x50 =22,80|
list 0,1 =0,1|
list  =|
list 22,%{V} =22,${V}|
list 22,,80 !invalid port list (22,,80)|
list 1-2,3 =1:2,3|
list 22,!80 !Invalid/Unknown tcp port/service (!80)|
icmp any =any|
icmp6 any =any|
icmp 8 =8|
icmp6 8 =8|
icmp 08 =08|
icmp6 08 =08|
icmp 3/4 =3/4|
icmp6 3/4 =3/4|
icmp 003/04 =003/04|
icmp6 003/04 =003/04|
icmp 255 =255|
icmp6 255 =255|
icmp 256 !Invalid ICMP Type (256)|
icmp6 256 !Invalid IPv6 ICMP Type (256)|
icmp 8/256 !Invalid ICMP Type (8/256)|
icmp6 8/256 !Invalid IPv6 ICMP Type (8/256)|
icmp echo-request =8|
icmp6 echo-request =128|
icmp fragmentation-needed =3/4|
icmp6 fragmentation-needed !Invalid IPv6 ICMP Type (fragmentation-needed)|
icmp  !Invalid ICMP Type ()|
icmp6  !Invalid IPv6 ICMP Type ()|
icmp x !Invalid ICMP Type (x)|
icmp6 x !Invalid IPv6 ICMP Type (x)|
icmp 3/ !Invalid ICMP Type (3/)|
icmp6 3/ !Invalid IPv6 ICMP Type (3/)|
icmp /4 !Invalid ICMP Type (/4)|
icmp6 /4 !Invalid IPv6 ICMP Type (/4)|
icmp +8 !Invalid ICMP Type (+8)|
icmp6 +8 !Invalid IPv6 ICMP Type (+8)|
proto tcp ! - =-p 6 ! --dport  |
iproto tcp ! - p=6 dport=! |
proto tcp - ! =-p 6 ! --sport  |
iproto tcp - ! p=6 sport=! |
proto udplite ! - =-p 136 -m multiport ! --dports |
iproto udplite ! - p=136 multiport=! --dports |
proto tcp !22:%{V} - =-p 6 ! --dport 22:${V} |
iproto tcp !22:%{V} - p=6 dport=! 22:${V}|
proto tcp 0:5 0 =-p 6 --dport 0:5 --sport 0 |
iproto tcp 0:5 0 p=6 dport=0:5 sport=0|
proto icmp echo-request,echo-reply - =-p 1 --icmp-type echo-request,0 |
iproto icmp echo-request,echo-reply - !An ICMP type list is not allowed in this context|
proto icmp 08 - =-p 1 --icmp-type 08 |
iproto icmp 08 - p=1 icmp-type=08|
proto icmp any - =-p 1 --icmp-type any |
iproto icmp any - p=1 icmp-type=any|
proto tcp ssh,http 1024: =-p 6 -m multiport --dports 22,80 -m multiport --sports 1024:65535 |
iproto tcp ssh,http 1024: p=6 multiport=--dports 22,80 multiport=--sports 1024:65535|"#;

    /// The validators give typed values; service names are resolved once.
    #[test]
    fn typed_ports_and_icmp_types() {
        use super::{IcmpType, Port, PortList, PortRange, PortSpec};
        let mut cx = ctx("v4-one-interface");
        let mut c = RuleBuilder::new(&mut cx);
        let range = |lo, hi| PortSpec::Range(PortRange { lo: Port(lo), hi: Port(hi) });
        assert_eq!(c.validate_port("6", "ssh").unwrap(), PortSpec::Single(Port(22)));
        assert_eq!(c.validate_port("6", "0x16").unwrap(), PortSpec::Single(Port(22)));
        assert_eq!(c.validate_port("6", "%{WEB}").unwrap(), PortSpec::RuntimeVar("${WEB}".into()));
        assert_eq!(c.validate_portpair("tcp", "ssh:http").unwrap(), range(22, 80));
        assert_eq!(c.validate_portpair("tcp", ":1024").unwrap(), range(0, 1024));
        assert_eq!(c.validate_portpair("tcp", "0").unwrap(), PortSpec::Single(Port(0)));
        assert_eq!(c.validate_portpair("tcp", "").unwrap(), PortSpec::Empty);
        assert_eq!(c.validate_portpair("tcp", "22:%{B}").unwrap(), PortSpec::RuntimeVar("22:${B}".into()));
        assert_eq!(c.validate_port_list("tcp", "22,1000-2000").unwrap(), PortList(vec![PortSpec::Single(Port(22)), range(1000, 2000)]));
        let t = crate::ipaddrs::validate_icmp("fragmentation-needed").unwrap();
        assert_eq!((t.typ, t.code, t.parts()), (Some(3), Some(4), ("3", Some("4"))));
        let t = crate::ipaddrs::validate_icmp("08").unwrap();
        assert_eq!((t.typ, t.code, t.to_string()), (Some(8), None, "08".to_string()));
        assert_eq!(IcmpType::parse("any").map(|t| (t.typ, t.code)), Some((None, None)));
        assert_eq!(IcmpType::parse("3/256"), None);
    }

    /// The forms on which the two files used to differ. stoppedrules had its
    /// own validator; it now follows the rules files (Shorewall 5.2.9's syntax).
    #[test]
    fn stoppedrules_follows_the_rules_syntax() {
        let mut cx = ctx("v4-one-interface");
        let mut c = RuleBuilder::new(&mut cx);
        // `a-b` ranges (stoppedrules: "Unknown service name").
        ok(&mut c, ("tcp", "1000-2000", "-"), "-p 6 --dport 1000:2000 ", &["p=6", "dport=1000:2000"]);
        // `lo:lo` (stoppedrules accepted it).
        err(&mut c, ("tcp", "22:22", "-"), "Invalid port range (22:22)");
        // `:hi` (stoppedrules: "Invalid port range").
        ok(&mut c, ("tcp", ":1024", "-"), "-p 6 --dport 0:1024 ", &["p=6", "dport=0:1024"]);
        // hex ports (stoppedrules: "Unknown service name").
        ok(&mut c, ("tcp", "0x16", "-"), "-p 6 --dport 22 ", &["p=6", "dport=22"]);
        // `$` ports pass unchecked (stoppedrules: "Unknown service name").
        ok(&mut c, ("tcp", "$P", "-"), "-p 6 --dport $P ", &["p=6", "dport=$P"]);
        // ports with esp: the same message in both, before and now.
        err(&mut c, ("esp", "22", "-"), "SOURCE/DEST PORT(S) not allowed with PROTO esp");
        // `:!syn` (stoppedrules dropped the suffix and matched any tcp).
        ok(&mut c, ("tcp:!syn", "22", "-"), "-p 6 ! --syn --dport 22 ", &["p=6 ! --syn", "dport=22"]);
        // more than 15 source ports (stoppedrules did not count them).
        let many = "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16";
        err(&mut c, ("tcp", "1,2", many), "A port list in this file may only have up to 15 ports");
        err(&mut c, ("tcp", many, "-"), "A port list in this file may only have up to 15 ports");
        // ICMP types: one validator (stoppedrules used IpCtx::validate_icmp_type).
        ok(&mut c, ("icmp", "!echo-request", "-"), "-p 1 ! --icmp-type 8 ", &["p=1", "icmp-type=! 8"]);
        err(&mut c, ("icmp", "bogus", "-"), "Invalid ICMP Type (bogus)");
        err(&mut c, ("icmp", "8,0", "-"), "An ICMP type list is not allowed in this context");
        // stoppedrules: "An ICMP type list is not allowed in this context".
        err(&mut c, ("icmp", "!8,0", "-"), "An inverted ICMP list may only contain a single type");
        // ipp2p: no OLD_IPP2P_MATCH, and an empty column means the default
        // options (stoppedrules wrote `--ipp2p`, or a bare ` --`).
        c.cx.cfg_mut().caps.set_flag(Cap::Ipp2pMatch, true);
        c.cx.cfg_mut().caps.set_flag(Cap::OldIpp2pMatch, true);
        ok(&mut c, ("ipp2p", "-", "-"), "-p tcp -m ipp2p --edk --kazaa --gnu --dc ", &["ipp2p=-p tcp  --edk --kazaa --gnu --dc"]);
        ok(&mut c, ("ipp2p:udp", "bit", "-"), "-p udp -m ipp2p --bit ", &["ipp2p=-p udp  --bit"]);
        c.cx.cfg_mut().caps.set(Cap::Ipp2pMatch, "");
        // stoppedrules: "... require IPP2P Match ...".
        err(&mut c, ("ipp2p", "-", "-"), "PROTO = ipp2p requires IPP2P Match in your kernel and iptables");
        // XMULTIPORT for a range in a list (stoppedrules: no check).
        c.cx.cfg_mut().caps.set(Cap::Xmultiport, "");
        err(&mut c, ("tcp", "22,1000:2000", "-"), "Port ranges in a port list require Extended Multi-port Match in your kernel and iptables");
        ok(&mut c, ("tcp", "22,80", "-"), "-p 6 -m multiport --dports 22,80 ", &["p=6", "multiport=--dports 22,80"]);
        // EMULTIPORT for a list with another protocol (stoppedrules: no check).
        c.cx.cfg_mut().caps.set(Cap::Emultiport, "");
        err(&mut c, ("sctp", "22,23", "-"), "Protocol sctp requires Enhanced Multi-port Match in your kernel and iptables");
        // MULTIPORT for `=` in SOURCE PORT(S) (stoppedrules: no check).
        ok(&mut c, ("tcp", "22", "-"), "-p 6 --dport 22 ", &["p=6", "dport=22"]);
        c.cx.cfg_mut().caps.set_flag(Cap::Multiport, true);
        ok(&mut c, ("tcp", "22", "="), "-p 6 -m multiport --ports 22 ", &["p=6", "multiport=--ports 22"]);
        c.cx.cfg_mut().caps.set(Cap::Multiport, "");
        err(&mut c, ("tcp", "22", "="), "'=' in the SOURCE PORT(S) column requires Multi-port Match in your kernel and iptables");
    }
}
