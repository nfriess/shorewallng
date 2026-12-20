// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The matches of a rule (Perl: the option keys of a rule hash in
//! Chains.pm), how repeated options are merged (`add_match`, Perl:
//! `set_rule_option`), and the parser for user-written iptables text
//! (`transform`, Perl: `transform_rule`).
//!
//! The match builders return typed matches; only the emitter
//! (`emit::format_match`) turns them into text. Iptables text is parsed only
//! where the configuration supplies it (the text after `;;`, `IPTABLES(...)`
//! and the like); [`MatchSeq`] merges such text with the typed matches
//! around it exactly as Perl merges the concatenated text.
//!
//! Every match module the compiler writes is typed ([`Match::Mark`],
//! [`Match::Policy`], ...; their values are in `matchtypes.rs`); a module
//! that only the configuration's iptables text names (`-m u32`, `-m string`,
//! ...) is [`Match::Module`] with its arguments as text. A typed match is
//! made from the module's arguments by [`Match::module`] when they read back
//! to the same text (`modargs.rs`), so that a match has one form whichever
//! way it was built.

use super::matchtypes::*;
use super::modargs;
use crate::diag::{Error, ErrorKind, Result};

/// The header options of iptables, each of which may appear once in a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Header {
    /// `-i`
    In,
    /// `-o`
    Out,
    /// `-s`
    Source,
    /// `-d`
    Dest,
    /// `-p`
    Proto,
    /// `--dport`
    Dport,
    /// `--sport`
    Sport,
    /// `--icmp-type`
    IcmpType,
    /// `--icmpv6-type`
    Icmpv6Type,
}

impl Header {
    /// Every header option, in the order Perl's `%opttype` lists them for
    /// the optimizer (`merge_rules`, `compatible`).
    pub const ALL: [Header; 9] = [Header::Proto, Header::Dport, Header::Sport, Header::IcmpType, Header::Icmpv6Type, Header::Source, Header::Dest, Header::In, Header::Out];

    /// The option name: `i` is written `-i`, `dport` is written `--dport`.
    pub fn key(self) -> &'static str {
        match self {
            Header::In => "i",
            Header::Out => "o",
            Header::Source => "s",
            Header::Dest => "d",
            Header::Proto => "p",
            Header::Dport => "dport",
            Header::Sport => "sport",
            Header::IcmpType => "icmp-type",
            Header::Icmpv6Type => "icmpv6-type",
        }
    }

    fn from_key(key: &str) -> Option<Header> {
        Header::ALL.into_iter().find(|h| h.key() == key)
    }
}

/// One match of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Match {
    /// A header option (`-p 6`, `! -s 10.0.0.0/8`, `--dport 22`): at most
    /// one of each in a rule (`-p` may be repeated with the same protocol).
    /// Tests of the TCP header written after the value belong to it
    /// (`-p 6 --syn`, `--dport 22 ! --tcp-flags FIN,SYN,RST,ACK SYN`).
    Header {
        opt: Header,
        /// Written as `! -s ...`.
        invert: bool,
        value: String,
        tcp: Vec<TcpOpt>,
    },
    /// One field of the connection tracking entry (`-m conntrack --ctstate
    /// NEW`, `-m conntrack ! --ctorigdst 1.2.3.4`). Repeated ones (the same
    /// field and inversion) are joined with commas.
    Conntrack {
        field: CtField,
        invert: bool,
        value: String,
    },
    /// Several fields of the connection tracking entry in one match
    /// (`-m conntrack --ctstate NEW --ctorigdst 1.2.3.4`).
    CtTests(Vec<CtTest>),
    /// The connection state, the older way (`-m state --state NEW`).
    State { invert: bool, states: String },
    /// The packet or connection mark (`-m mark`, `-m connmark`).
    Mark { of: MarkOf, tests: Vec<MarkTest> },
    /// Port lists (`-m multiport`).
    Multiport(Vec<MultiportOpt>),
    /// Address types (`-m addrtype`).
    AddrType(Vec<AddrTypeOpt>),
    /// The IPsec policy (`-m policy`).
    Policy(Vec<PolicyOpt>),
    /// Membership of sets (`-m set`).
    Set(Vec<SetOpt>),
    /// Address lists with time stamps (`-m recent`).
    Recent(Vec<RecentOpt>),
    /// A rate limit per bucket of addresses or ports (`-m hashlimit`).
    HashLimit(Vec<HashLimitOpt>),
    /// A rate limit (`-m limit`).
    Limit(Vec<LimitOpt>),
    /// A comment, which matches every packet (`-m comment`): the text
    /// between the quotes, as written.
    Comment(String),
    /// The TCP header (`-m tcp`).
    Tcp(Vec<TcpOpt>),
    /// The interface and its flags (`-m iface`).
    Iface(Vec<IfaceOpt>),
    /// The source MAC address (`-m mac`).
    Mac(Vec<ValueTest>),
    /// The number of connections per address (`-m connlimit`).
    ConnLimit(Vec<ConnLimitOpt>),
    /// The time of day and the date (`-m time`).
    Time(Vec<TimeOpt>),
    /// The owner of a local socket (`-m owner`).
    Owner(Vec<OwnerOpt>),
    /// The IPv4 type of service field (`-m tos`).
    Tos(Vec<MarkTest>),
    /// The bytes or packets of the connection so far (`-m connbytes`).
    ConnBytes(Vec<ConnBytesOpt>),
    /// The connection tracking helper (`-m helper`).
    Helper(Vec<ValueTest>),
    /// The packet length, a number or `low:high` (`-m length`).
    Length(Vec<ValueTest>),
    /// The IPv6 extension headers (`-m ipv6header`).
    Ipv6Header(Vec<Ipv6HeaderOpt>),
    /// A share of the packets (`-m statistic`).
    Statistic(Vec<StatisticOpt>),
    /// A switch, set at run time (`-m condition`).
    Condition(Vec<ValueTest>),
    /// The DSCP field (`-m dscp`).
    Dscp(Vec<DscpOpt>),
    /// Counting in a named accounting object (`-m nfacct`).
    Nfacct(Vec<String>),
    /// Bridge ports (`-m physdev`).
    Physdev(Vec<PhysdevOpt>),
    /// Address ranges (`-m iprange`).
    IpRange(Vec<IpRangeOpt>),
    /// The country of an address (`-m geoip`).
    GeoIp(Vec<GeoIpOpt>),
    /// The TCP maximum segment size, a number or `low:high` (`-m tcpmss`).
    TcpMss(Vec<ValueTest>),
    /// The routing realm (`-m realm`).
    Realm(Vec<MarkTest>),
    /// A local socket for the packet (`-m socket`).
    Socket(Vec<SocketOpt>),
    /// The reverse path test (`-m rpfilter`).
    RpFilter(Vec<RpFilterOpt>),
    /// Peer-to-peer protocols, by name (`-m ipp2p`).
    Ipp2p(Vec<String>),
    /// The IPv4 TTL (`-m ttl`).
    Ttl(Vec<TtlTest>),
    /// The IPv6 hop limit (`-m hl`).
    HopLimit(Vec<TtlTest>),
    /// A match module that only the configuration's iptables text names,
    /// and its arguments as written after `-m <module>` (`-m u32 ...`), and
    /// a typed module whose arguments do not read as that type. The SAME
    /// timeout (`-t`) is the module `t` and is never written.
    Module { module: String, args: String },
}

/// The key of an option in a rule ([`Match::opt_key`]): options with the
/// same key are merged (Perl: the keys of the rule hash).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OptKey {
    Header(Header),
    /// A conntrack field and whether it is inverted.
    Conntrack(CtField, bool),
    /// A match module, typed or not.
    Module(String),
}

/// How a repeated option is merged (Perl: Chains.pm `%opttype`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptType {
    /// May appear once (`-p`, `-s`, ...).
    Unique,
    /// Repeated values are joined with commas (`state`, the conntrack options).
    Exclusive,
    /// Any other match module.
    Match,
    Nfacct,
    /// Costly to evaluate (`set`, `geoip`): written after the other matches.
    Expensive,
    Recent,
}

/// `! ` before an inverted value.
fn bang(invert: bool) -> &'static str {
    if invert {
        "! "
    } else {
        ""
    }
}

/// A value written as `! value` is inverted.
fn split_bang(v: String) -> (bool, String) {
    match v.strip_prefix("! ") {
        Some(r) => (true, r.to_string()),
        None => (false, v),
    }
}

impl Match {
    /// A header option; a value that starts with `! ` is inverted, and
    /// tests of the TCP header after the first word belong to the option
    /// (when they read back as the same text).
    pub fn header(opt: Header, v: impl Into<String>) -> Match {
        let (invert, value) = split_bang(v.into());
        if let Some((first, rest)) = value.split_once(' ') {
            if let Some(tcp) = modargs::tcp_tail(rest) {
                if !first.is_empty() && super::emit::tcp_text(&tcp) == rest {
                    return Match::Header { opt, invert, value: first.to_string(), tcp };
                }
            }
        }
        Match::Header { opt, invert, value, tcp: Vec::new() }
    }

    /// `-i eth0`, `! -i eth0` (a value that starts with `! `).
    pub fn i(v: impl Into<String>) -> Match {
        Match::header(Header::In, v)
    }
    /// `-o eth0`
    pub fn o(v: impl Into<String>) -> Match {
        Match::header(Header::Out, v)
    }
    /// `-s 10.0.0.0/8`
    pub fn s(v: impl Into<String>) -> Match {
        Match::header(Header::Source, v)
    }
    /// `-d 10.0.0.0/8`
    pub fn d(v: impl Into<String>) -> Match {
        Match::header(Header::Dest, v)
    }
    /// `-p 6`
    pub fn p(v: impl Into<String>) -> Match {
        Match::header(Header::Proto, v)
    }
    /// `--dport 22`
    pub fn dport(v: impl Into<String>) -> Match {
        Match::header(Header::Dport, v)
    }
    /// `--sport 22`
    pub fn sport(v: impl Into<String>) -> Match {
        Match::header(Header::Sport, v)
    }

    /// `-m <module> <args>`: the typed match when the arguments read as
    /// one and are written back the same, otherwise [`Match::Module`].
    pub fn module(module: impl Into<String>, args: impl Into<String>) -> Match {
        let (module, args) = (module.into(), args.into());
        match modargs::read(&module, &args) {
            Some(m) if super::emit::module_args(&m) == args => m,
            _ => Match::Module { module, args },
        }
    }

    /// A module match whose arguments are put together as iptables text:
    /// they are spaced as `transform` reads text (one space between words).
    pub fn of(module: &str, args: &str) -> Match {
        Match::module(module, args.split_whitespace().collect::<Vec<_>>().join(" "))
    }

    /// `-m conntrack [!] <option> <value>`
    pub fn conntrack(option: &str, invert: bool, value: impl Into<String>) -> Match {
        Match::Conntrack { field: modargs::ct_field(option), invert, value: value.into() }
    }

    /// `-m conntrack --ctstate X`
    pub fn state(v: impl Into<String>) -> Match {
        Match::Conntrack { field: CtField::State, invert: false, value: v.into() }
    }

    /// The match with its values spaced as `transform` reads them (one
    /// space between words).
    fn spaced(&self) -> Match {
        let sp = |v: &str| v.split_whitespace().collect::<Vec<_>>().join(" ");
        match self {
            Match::Header { opt, .. } => Match::header(*opt, sp(&self.value_text())),
            Match::Conntrack { field, invert, value } => Match::Conntrack { field: field.clone(), invert: *invert, value: sp(value) },
            _ => Match::module(self.module_name().unwrap_or_default(), sp(&self.value_text())),
        }
    }

    /// The match an option of iptables text gives: `name` is the option
    /// (`p`, `dport`, ...) or the module after `-m`, `value` the rest.
    pub fn from_option(name: &str, value: String) -> Match {
        if let Some(opt) = Header::from_key(name) {
            return Match::header(opt, value);
        }
        Match::module(name, value)
    }

    /// The name Perl gives the option in a rule hash (`p`, `dport`,
    /// `conntrack --ctstate`, `conntrack ! --ctorigdst`, `mark`, ...). The
    /// optimizer and the log chains compare rules by these names and
    /// [`Match::value_text`].
    pub fn key(&self) -> String {
        match self {
            Match::Header { opt, .. } => opt.key().to_string(),
            Match::Conntrack { field, invert, .. } => format!("conntrack {}{}", bang(*invert), modargs::ct_option(field)),
            _ => self.module_name().unwrap_or_default().to_string(),
        }
    }

    /// The value Perl stores under [`Match::key`]: a header option's value
    /// with its `! `, a conntrack option's value, a module's arguments.
    pub fn value_text(&self) -> String {
        match self {
            Match::Header { invert, value, tcp, .. } if tcp.is_empty() => format!("{}{}", bang(*invert), value),
            Match::Header { invert, value, tcp, .. } => format!("{}{} {}", bang(*invert), value, super::emit::tcp_text(tcp)),
            Match::Conntrack { value, .. } => value.clone(),
            Match::Module { args, .. } => args.clone(),
            _ => super::emit::module_args(self),
        }
    }

    /// The header option, if this is one.
    pub fn header_opt(&self) -> Option<Header> {
        match self {
            Match::Header { opt, .. } => Some(*opt),
            _ => None,
        }
    }

    /// The module name, if this is a module match (typed or not; not the
    /// header options and not [`Match::Conntrack`]).
    pub fn module_name(&self) -> Option<&str> {
        Some(match self {
            Match::Header { .. } | Match::Conntrack { .. } => return None,
            Match::Module { module, .. } => module,
            Match::CtTests(_) => "conntrack",
            Match::State { .. } => "state",
            Match::Mark { of: MarkOf::Packet, .. } => "mark",
            Match::Mark { of: MarkOf::Conn, .. } => "connmark",
            Match::Multiport(_) => "multiport",
            Match::AddrType(_) => "addrtype",
            Match::Policy(_) => "policy",
            Match::Set(_) => "set",
            Match::Recent(_) => "recent",
            Match::HashLimit(_) => "hashlimit",
            Match::Limit(_) => "limit",
            Match::Comment(_) => "comment",
            Match::Tcp(_) => "tcp",
            Match::Iface(_) => "iface",
            Match::Mac(_) => "mac",
            Match::ConnLimit(_) => "connlimit",
            Match::Time(_) => "time",
            Match::Owner(_) => "owner",
            Match::Tos(_) => "tos",
            Match::ConnBytes(_) => "connbytes",
            Match::Helper(_) => "helper",
            Match::Length(_) => "length",
            Match::Ipv6Header(_) => "ipv6header",
            Match::Statistic(_) => "statistic",
            Match::Condition(_) => "condition",
            Match::Dscp(_) => "dscp",
            Match::Nfacct(_) => "nfacct",
            Match::Physdev(_) => "physdev",
            Match::IpRange(_) => "iprange",
            Match::GeoIp(_) => "geoip",
            Match::TcpMss(_) => "tcpmss",
            Match::Realm(_) => "realm",
            Match::Socket(_) => "socket",
            Match::RpFilter(_) => "rpfilter",
            Match::Ipp2p(_) => "ipp2p",
            Match::Ttl(_) => "ttl",
            Match::HopLimit(_) => "hl",
        })
    }

    /// The key of the option in a rule (Perl: the key of the rule hash):
    /// a header option, a conntrack field with its inversion, or a module.
    pub fn opt_key(&self) -> OptKey {
        match self {
            Match::Header { opt, .. } => OptKey::Header(*opt),
            Match::Conntrack { field, invert, .. } => OptKey::Conntrack(field.clone(), *invert),
            _ => OptKey::Module(self.module_name().unwrap_or_default().to_string()),
        }
    }

    /// The SAME timeout (`-t`), a control value that is never written.
    pub fn is_control(&self) -> bool {
        self.module_name() == Some("t")
    }

    /// `set` and `geoip` matches are written after the others.
    pub fn is_expensive(&self) -> bool {
        self.opttype() == OptType::Expensive
    }

    /// How a repeated option is merged.
    // Perl: Chains.pm::get_opttype
    pub fn opttype(&self) -> OptType {
        match self {
            Match::Header { .. } => OptType::Unique,
            Match::Conntrack { .. } | Match::State { .. } => OptType::Exclusive,
            Match::Nfacct(_) => OptType::Nfacct,
            Match::Recent(_) => OptType::Recent,
            Match::Set(_) | Match::GeoIp(_) => OptType::Expensive,
            // a module left as text merges as its module does
            Match::Module { module, .. } => match module.as_str() {
                "state" => OptType::Exclusive,
                "nfacct" => OptType::Nfacct,
                "recent" => OptType::Recent,
                "set" | "geoip" => OptType::Expensive,
                _ => OptType::Match,
            },
            _ => OptType::Match,
        }
    }

    /// The same option as `other` (Perl: the same key of the rule hash).
    pub fn same_option(&self, other: &Match) -> bool {
        self.opt_key() == other.opt_key()
    }

    /// A conntrack match with exactly one option (`--ctstate NEW` or
    /// `! --ctstate NEW`) is that option (Perl: the COMPLEX case of
    /// `set_rule_option`).
    fn split_conntrack(self) -> Match {
        if let Match::Module { module, args } = &self {
            if module == "conntrack" {
                let toks: Vec<&str> = args.split_whitespace().collect();
                if toks.len() == 3 && toks[0] == "!" {
                    return Match::conntrack(toks[1], true, toks[2]);
                } else if toks.len() == 2 {
                    return Match::conntrack(toks[0], false, toks[1]);
                }
            }
        }
        self
    }

    /// Join the values of `other`, a repeated option (see [`add_match`]),
    /// to this match's, after `sep`: the values of a conntrack field are a
    /// comma list. Any other option is joined as iptables joins the
    /// arguments of a module given once (`emit::join_text`).
    pub(crate) fn append(&mut self, sep: char, other: &Match) {
        match (&mut *self, other) {
            (Match::Conntrack { value, .. }, Match::Conntrack { value: more, .. }) => {
                value.push(sep);
                value.push_str(more);
            }
            _ => super::emit::join_text(self, sep, other),
        }
    }

    /// The parameters of the option in the text form, as `transform` reads
    /// them back: a header option's value (with its `!`), the arguments of
    /// a module (with a conntrack option and its value).
    fn params(&self) -> String {
        match self {
            Match::Conntrack { field, invert, value } => format!("{}{} {}", bang(*invert), modargs::ct_option(field), value),
            _ => self.value_text(),
        }
    }

    /// The option with more parameters after it (text that continues the
    /// option, see [`MatchSeq`]).
    fn with_params(&self, more: &[&str]) -> Match {
        let mut params: Vec<String> = self.params().split_whitespace().map(str::to_string).collect();
        params.extend(more.iter().map(|t| t.to_string()));
        let value = params.join(" ");
        match self {
            Match::Header { opt, .. } => Match::header(*opt, value),
            Match::Conntrack { .. } => Match::module("conntrack", value),
            _ => Match::module(self.module_name().unwrap_or_default(), value),
        }
    }
}

/// Add one option to a rule's match list, merging repeated options the way Perl does.
// Perl: Chains.pm::set_rule_option
pub fn add_match(v: &mut Vec<Match>, m: Match, kludgefree: bool) -> Result<()> {
    let m = m.split_conntrack();
    let t = m.opttype();
    if let Some(pos) = v.iter().position(|x| x.same_option(&m)) {
        match t {
            OptType::Match | OptType::Nfacct | OptType::Recent | OptType::Expensive => {
                if kludgefree {
                    if v.iter().filter(|x| x.same_option(&m)).count() == 1 && v[pos] == m {
                        return Ok(());
                    }
                } else {
                    if v[pos] != m {
                        v[pos].append(' ', &m);
                    }
                    return Ok(());
                }
            }
            OptType::Exclusive => {
                v[pos].append(',', &m);
                return Ok(());
            }
            OptType::Unique => {
                // `-p` again with the protocol the first `-p` starts with
                let same_proto = match (&v[pos], &m) {
                    (Match::Header { opt: Header::Proto, invert, value, .. }, Match::Header { invert: false, value: proto, tcp, .. }) if tcp.is_empty() => {
                        let first = if *invert { Some("!") } else { value.split_whitespace().next() };
                        first == Some(proto.as_str())
                    }
                    _ => false,
                };
                if same_proto {
                    return Ok(());
                }
                return Err(Error::config(ErrorKind::InvalidValue, format!("Multiple {} settings in one rule is prohibited", m.key()), None));
            }
        }
    }
    v.push(m);
    Ok(())
}

/// Merge a sequence of matches, in order, into a rule's match list.
pub fn merge_matches(matches: impl IntoIterator<Item = Match>, kludgefree: bool) -> Result<Vec<Match>> {
    let mut v = Vec::new();
    for m in matches {
        add_match(&mut v, m, kludgefree)?;
    }
    Ok(v)
}

/// A rule parsed from iptables syntax.
#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub matches: Vec<Match>,
    /// (`j`/`g`, target, target options)
    pub jump: Option<(super::Jump, String, String)>,
}

fn option_alias(o: &str) -> Option<&'static str> {
    Some(match o {
        "protocol" => "p",
        "source" => "s",
        "destination" => "d",
        "jump" => "j",
        "goto" => "g",
        "in-interface" => "i",
        "out-interface" => "o",
        "dport" => "dport",
        "sport" => "sport",
        "icmp-type" => "icmp-type",
        "icmpv6-type" => "icmpv6-type",
        _ => return None,
    })
}

fn is_short(t: &str) -> bool {
    t.len() == 2 && t.starts_with('-') && "psdjgiomt".contains(&t[1..])
}

fn is_alias(t: &str) -> bool {
    t.strip_prefix("--").and_then(option_alias).is_some()
}

/// One option of iptables text, before it is merged.
pub(crate) enum Opt {
    Match(Match),
    Jump(super::Jump, String, String),
}

/// The options of iptables text, in order, each given to `f` (Perl: the
/// loop of `transform_rule`). Each option takes the parameters after it up
/// to the next option; a `!` before an option inverts it.
fn options(toks: &[&str], mut f: impl FnMut(Opt) -> Result<()>) -> Result<()> {
    let bad = |m: String| Error::config(ErrorKind::Syntax, m, None);
    let mut i = 0;
    while i < toks.len() {
        let mut invert = false;
        if toks[i] == "!" && i + 1 < toks.len() && (is_short(toks[i + 1]) || toks[i + 1].starts_with("--")) {
            invert = true;
            i += 1;
        }
        let tok = toks[i];
        let mut option: String = if is_short(tok) {
            tok[1..].to_string()
        } else if let Some(o) = tok.strip_prefix("--") {
            match option_alias(o) {
                Some(a) => a.to_string(),
                None => return Err(bad(format!("Unrecognized iptables option ({})", o))),
            }
        } else {
            return Err(bad(format!("Unrecognized iptables option string ({})", toks[i..].join(" "))));
        };
        i += 1;
        let mut jump = None;
        if option == "j" || option == "g" {
            let target = toks.get(i).copied().unwrap_or("").to_string();
            i += 1;
            jump = Some((if option == "g" { super::Jump::G } else { super::Jump::J }, target));
        } else if option == "m" {
            option = toks.get(i).copied().unwrap_or("").to_string();
            i += 1;
        }
        let mut params: Vec<&str> = if invert { vec!["!"] } else { Vec::new() };
        // (`-m` or `-j` at the end leaves `i` past the end)
        i += parameters(toks.get(i..).unwrap_or_default(), &mut params);
        let value = params.join(" ");
        f(match jump {
            Some((j, target)) => Opt::Jump(j, target, value),
            None => Opt::Match(Match::from_option(&option, value)),
        })?;
    }
    Ok(())
}

/// The options of a rule's iptables text (the words after `-A chain`), in
/// order and not merged; a conntrack match with one option is that option.
pub(crate) fn read_rule(words: &[&str]) -> Result<Vec<Opt>> {
    let mut v = Vec::new();
    options(words, |o| {
        v.push(match o {
            Opt::Match(m) => Opt::Match(m.split_conntrack()),
            o => o,
        });
        Ok(())
    })?;
    Ok(v)
}

/// The parameters of an option at the start of `toks`: everything up to the
/// next option. A `!` is a parameter when the next token is not an option.
/// Returns the number of tokens taken.
fn parameters<'a>(toks: &[&'a str], params: &mut Vec<&'a str>) -> usize {
    let mut i = 0;
    loop {
        while i < toks.len() && toks[i] != "!" && !is_short(toks[i]) {
            if is_alias(toks[i]) {
                break;
            }
            params.push(toks[i]);
            i += 1;
        }
        if i + 1 < toks.len() && toks[i] == "!" && !toks[i + 1].starts_with('-') {
            params.push("!");
            i += 1;
            continue;
        }
        if i + 1 < toks.len() && toks[i] == "!" && toks[i + 1].starts_with("--") && !is_alias(toks[i + 1]) {
            params.push("!");
            i += 1;
            continue;
        }
        break;
    }
    i
}

/// Parse iptables rule text (matches and optionally `-j target opts`).
// Perl: Chains.pm::transform_rule
pub fn transform(input: &str, kludgefree: bool) -> Result<Parsed> {
    let toks: Vec<&str> = input.split_whitespace().collect();
    let mut out = Parsed::default();
    options(&toks, |o| {
        match o {
            Opt::Jump(j, target, value) => out.jump = Some((j, target, value)),
            Opt::Match(m) => add_match(&mut out.matches, m, kludgefree)?,
        }
        Ok(())
    })?;
    Ok(out)
}

/// One item of a [`MatchSeq`].
#[derive(Debug, Clone)]
enum Item {
    Match(Match),
    /// More parameters of the option before (Perl writes the options of the
    /// `tcp` match after `-p tcp`, as in `-p 6 --tcp-flags SYN,RST SYN`).
    Params(String),
    /// Iptables text from the configuration.
    Text(String),
}

/// The matches of a rule while it is built: typed matches and iptables text
/// from the configuration, in order, not yet merged (Perl builds the rule as
/// text and merges it in `transform_rule`).
///
/// [`MatchSeq::merge`] merges them as Perl merges the concatenated text: the
/// typed matches are merged as they are (spaced as in text), and only the
/// text is parsed. Text
/// that starts with parameters continues the option before it (`;; --syn`
/// after `--dport 22` gives `--dport 22 --syn`). Text that ends in a token
/// that applies to the next option (`!`, `-m`, `-j`, `-g`) is read
/// together with the text form of the matches after it.
#[derive(Debug, Clone, Default)]
pub struct MatchSeq {
    items: Vec<Item>,
}

impl From<Vec<Match>> for MatchSeq {
    fn from(v: Vec<Match>) -> MatchSeq {
        MatchSeq { items: v.into_iter().map(Item::Match).collect() }
    }
}

impl MatchSeq {
    pub fn new() -> MatchSeq {
        MatchSeq::default()
    }

    /// Iptables text from the configuration.
    pub fn text(t: &str) -> MatchSeq {
        let mut s = MatchSeq::new();
        s.push_text(t);
        s
    }

    pub fn push(&mut self, m: Match) {
        self.items.push(Item::Match(m));
    }

    pub fn extend(&mut self, v: impl IntoIterator<Item = Match>) {
        self.items.extend(v.into_iter().map(Item::Match));
    }

    /// Add iptables text from the configuration.
    pub fn push_text(&mut self, t: &str) {
        if t.is_empty() {
            return;
        }
        match self.items.last_mut() {
            Some(Item::Text(prev)) => prev.push_str(t),
            _ => self.items.push(Item::Text(t.to_string())),
        }
    }

    /// More parameters of the option before.
    pub fn push_params(&mut self, params: &str) {
        self.items.push(Item::Params(params.to_string()));
    }

    /// Add the items of `other` after these.
    pub fn append(&mut self, other: &MatchSeq) {
        for i in &other.items {
            match i {
                Item::Text(t) => self.push_text(t),
                i => self.items.push(i.clone()),
            }
        }
    }

    /// `self` followed by `other`.
    pub fn then(&self, other: &MatchSeq) -> MatchSeq {
        let mut s = self.clone();
        s.append(other);
        s
    }

    /// No matches and no text.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The rule as iptables text (for messages that quote it, and for text
    /// that has to be read together with the matches after it).
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for i in &self.items {
            match i {
                Item::Match(m) => {
                    let mut t = String::new();
                    super::emit::format_match(m, &mut t);
                    out.push_str(t.trim_start());
                    out.push(' ');
                }
                Item::Params(t) => {
                    out.push_str(t);
                    out.push(' ');
                }
                Item::Text(t) => out.push_str(t),
            }
        }
        out
    }

    /// The items must be read as one text: a text ends in a token that
    /// applies to the next option, or it is not followed by white space;
    /// or a match without a module name (from `-m` at the end of a text)
    /// takes what follows as its name.
    fn needs_text(&self) -> bool {
        let n = self.items.len();
        self.items.iter().enumerate().any(|(k, i)| matches!(i, Item::Match(Match::Module { module, args }) if module.is_empty() && (k + 1 < n || !args.is_empty())))
            || self.items.windows(2).any(|w| match w {
                [Item::Text(t), Item::Match(_) | Item::Params(_)] => {
                    let last = t.split_whitespace().next_back();
                    !t.ends_with(char::is_whitespace) && last.is_some() || matches!(last, Some("!" | "-m" | "-j" | "-g" | "--jump" | "--goto"))
                }
                _ => false,
            })
    }

    /// Merge the matches (Perl: `transform_rule` of the rule's text).
    pub fn merge(&self, kludgefree: bool) -> Result<Parsed> {
        if self.needs_text() {
            return transform(&self.to_text(), kludgefree);
        }
        let mut out = Parsed::default();
        // the last option, which text after it may continue
        let mut last: Option<Match> = None;
        for i in &self.items {
            match i {
                Item::Match(m) => {
                    if let Some(l) = last.replace(m.spaced()) {
                        add_match(&mut out.matches, l, kludgefree)?;
                    }
                }
                Item::Params(t) => {
                    let Some(l) = last.take() else {
                        // no option to continue: the text gives the error
                        return transform(&self.to_text(), kludgefree);
                    };
                    let more: Vec<&str> = t.split_whitespace().collect();
                    last = Some(l.with_params(&more));
                }
                Item::Text(t) => {
                    let toks: Vec<&str> = t.split_whitespace().collect();
                    let mut start = 0;
                    if let Some(l) = last.take() {
                        let mut more = Vec::new();
                        start = parameters(&toks, &mut more);
                        let l = if more.is_empty() { l } else { l.with_params(&more) };
                        add_match(&mut out.matches, l, kludgefree)?;
                    }
                    let rest = &toks[start..];
                    let mut opts = Vec::new();
                    if let Err(e) = options(rest, |o| {
                        opts.push(o);
                        Ok(())
                    }) {
                        // the message quotes the text after the error, matches included
                        return match transform(&self.to_text(), kludgefree) {
                            Err(e2) => Err(e2),
                            Ok(_) => Err(e),
                        };
                    }
                    // the last option of the text may be continued by more text
                    // only (text items are joined), so it is merged now unless
                    // it is a match that the next item could continue
                    let n = opts.len();
                    for (k, o) in opts.into_iter().enumerate() {
                        match o {
                            Opt::Jump(j, target, value) => out.jump = Some((j, target, value)),
                            Opt::Match(m) if k + 1 == n => last = Some(m),
                            Opt::Match(m) => add_match(&mut out.matches, m, kludgefree)?,
                        }
                    }
                }
            }
        }
        if let Some(l) = last {
            add_match(&mut out.matches, l, kludgefree)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed() -> Vec<Match> {
        vec![
            Match::p("6"),
            Match::header(Header::Source, "! 1.2.3.4"),
            Match::dport("22"),
            Match::state("NEW"),
            Match::conntrack("--ctorigdst", true, "1.2.3.5".to_string()),
            Match::of("mark", "--mark 0x1"),
            Match::of("mark", "! --mark 0x2"),
            Match::of("set", "--match-set s1 src"),
            Match::of("state", "--state NEW"),
            Match::of("recent", "--name r1 --rcheck"),
            Match::module("", ""),
            Match::module("recent", " --name r2  --set "),
            Match::p("6  --syn"),
            Match::of("policy", "--pol none --dir in"),
            Match::of("multiport", "--dports 80,443"),
            Match::of("limit", "--limit 1/sec --limit-burst 5"),
            Match::p("6 --syn"),
            Match::dport("81 ! --tcp-flags FIN,SYN,RST,ACK SYN"),
            Match::of("multiport", "--dports 81,82 ! --tcp-flags FIN,SYN,RST,ACK SYN"),
            Match::of("socket", ""),
            Match::of("conntrack", "--ctstate NEW --ctorigdst 1.2.3.5"),
        ]
    }

    const TEXTS: &[&str] = &[
        "-m mark --mark 0x3 ",
        " --syn",
        "--syn ",
        "! --syn -m tcp --tcp-flags SYN,ACK SYN ",
        "-m conntrack --ctstate NEW ",
        "-m conntrack ! --ctstate ESTABLISHED ",
        "-m conntrack --ctstate NEW --ctorigdst 1.2.3.5 ",
        "-p 6 ",
        "-m set --match-set s1 src ",
        "! ",
        "-m ",
        "-m",
        "-j ACCEPT ",
        "--jump ACCEPT ",
        "--bogus 1 ",
        "foo ",
        "-m mark --mark 0x1 -m mark --mark 0x1 ",
        "-m policy --pol none --dir in ",
        "-m comment --comment \"a \"b\" c\" ",
        "-m tcp --tcp-flags SYN,RST SYN ",
        "-m socket --transparent ",
    ];

    /// Merging typed matches and text gives what merging their text gives,
    /// errors included.
    #[test]
    fn merge_is_merge_of_text() {
        let mut items: Vec<MatchSeq> = typed().into_iter().map(|m| MatchSeq::from(vec![m])).collect();
        items.extend(TEXTS.iter().map(|t| MatchSeq::text(t)));
        let mut p = MatchSeq::new();
        p.push_params("--tcp-flags SYN,RST SYN");
        items.push(p);
        let mut n = 0;
        for a in &items {
            for b in &items {
                for c in &items {
                    let seq = a.then(b).then(c);
                    for kludgefree in [true, false] {
                        let typed = seq.merge(kludgefree);
                        let text = transform(&seq.to_text(), kludgefree);
                        let same = match (&typed, &text) {
                            (Ok(x), Ok(y)) => x.matches == y.matches && x.jump == y.jump,
                            (Err(x), Err(y)) => x.to_string() == y.to_string(),
                            _ => false,
                        };
                        assert!(same, "{:?}\n typed: {:?}\n text: {:?}", seq, typed.map(|p| p.matches), text.map(|p| p.matches));
                        n += 1;
                    }
                }
            }
        }
        assert!(n > 10000);
    }

    #[test]
    fn module_name_missing_at_end() {
        let p = transform("-p 6 -m", true).unwrap();
        assert_eq!(p.matches, vec![Match::p("6"), Match::module("", "")]);
        let p = transform("-j", true).unwrap();
        assert_eq!(p.jump, Some((super::super::Jump::J, String::new(), String::new())));
    }
}

#[cfg(test)]
#[path = "matches_corpus_tests.rs"]
mod corpus_tests;
