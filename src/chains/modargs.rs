// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Reading the arguments of an iptables match module (the text after
//! `-m mark`, `-m policy`, ...) into a typed [`Match`], and the iptables
//! names of the typed values (options, address types, set directions, ...).
//!
//! [`read`] reads the arguments the way the module does: options in any
//! order, `! ` before an option that can be inverted, words separated by one
//! space. It gives `None` for arguments it cannot type (an unknown option, a
//! missing value, other spacing); the match then stays
//! [`Match::Module`].

use super::matchtypes::*;
use super::Match;

/// The modules whose arguments [`read`] types.
pub const TYPED_MODULES: [&str; 37] = [
    "mark",
    "connmark",
    "state",
    "multiport",
    "addrtype",
    "policy",
    "set",
    "recent",
    "hashlimit",
    "limit",
    "comment",
    "conntrack",
    "tcp",
    "iface",
    "mac",
    "connlimit",
    "time",
    "owner",
    "tos",
    "connbytes",
    "helper",
    "length",
    "ipv6header",
    "statistic",
    "condition",
    "dscp",
    "nfacct",
    "physdev",
    "iprange",
    "geoip",
    "tcpmss",
    "realm",
    "socket",
    "rpfilter",
    "ipp2p",
    "ttl",
    "hl",
];

/// The typed match of `-m <module> <args>`, or None.
pub fn read(module: &str, args: &str) -> Option<Match> {
    match module {
        "mark" => mark(MarkOf::Packet, args),
        "connmark" => mark(MarkOf::Conn, args),
        "state" => state(args),
        "multiport" => opts(args, multiport).map(Match::Multiport),
        "addrtype" => opts(args, addrtype).map(Match::AddrType),
        "policy" => opts(args, policy).map(Match::Policy),
        "set" => opts(args, set).map(Match::Set),
        "recent" => opts(args, recent).map(Match::Recent),
        "hashlimit" => opts(args, hashlimit).map(Match::HashLimit),
        "limit" => opts(args, limit).map(Match::Limit),
        "comment" => comment(args),
        "conntrack" => conntrack(args),
        "tcp" => opts_or_none(args, tcp).map(Match::Tcp),
        "iface" => opts(args, iface).map(Match::Iface),
        "mac" => opts(args, |i, n, w| value_test(i, n, "mac-source", w)).map(Match::Mac),
        "connlimit" => opts(args, connlimit).map(Match::ConnLimit),
        "time" => opts(args, time).map(Match::Time),
        "owner" => opts(args, owner).map(Match::Owner),
        "tos" => opts(args, |i, n, w| if n == "tos" { masked(i, w) } else { None }).map(Match::Tos),
        "connbytes" => opts(args, connbytes).map(Match::ConnBytes),
        "helper" => opts(args, |i, n, w| value_test(i, n, "helper", w)).map(Match::Helper),
        "length" => opts(args, |i, n, w| value_test(i, n, "length", w)).map(Match::Length),
        "ipv6header" => opts(args, ipv6header).map(Match::Ipv6Header),
        "statistic" => opts(args, statistic).map(Match::Statistic),
        "condition" => opts(args, |i, n, w| value_test(i, n, "condition", w)).map(Match::Condition),
        "dscp" => opts(args, dscp).map(Match::Dscp),
        "nfacct" => opts(args, |i, n, w| if n == "nfacct-name" { plain(i, w.value()?) } else { None }).map(Match::Nfacct),
        "physdev" => opts(args, physdev).map(Match::Physdev),
        "iprange" => opts(args, iprange).map(Match::IpRange),
        "geoip" => opts(args, geoip).map(Match::GeoIp),
        "tcpmss" => opts(args, |i, n, w| value_test(i, n, "mss", w)).map(Match::TcpMss),
        "realm" => opts(args, |i, n, w| if n == "realm" { masked(i, w) } else { None }).map(Match::Realm),
        "socket" => opts_or_none(args, socket).map(Match::Socket),
        "rpfilter" => opts_or_none(args, rpfilter).map(Match::RpFilter),
        "ipp2p" => opts(args, ipp2p).map(Match::Ipp2p),
        "ttl" => opts(args, |i, n, w| ttl("ttl-", i, n, w)).map(Match::Ttl),
        "hl" => opts(args, |i, n, w| ttl("hl-", i, n, w)).map(Match::HopLimit),
        _ => None,
    }
}

/// The tests of the TCP header that iptables text gives after the value of
/// a header option (`--syn` in `-p 6 --syn`), or None.
pub fn tcp_tail(text: &str) -> Option<Vec<TcpOpt>> {
    opts(text, tcp)
}

/// The words of the arguments, read in order.
struct Words<'a> {
    words: Vec<&'a str>,
    at: usize,
}

impl<'a> Words<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let w = self.words.get(self.at).copied();
        self.at += 1;
        w
    }

    /// The value of an option: a word that is not an option and not `!`.
    fn value(&mut self) -> Option<String> {
        self.next().filter(|v| value_ok(v)).map(str::to_string)
    }

    fn done(&self) -> bool {
        self.at >= self.words.len()
    }
}

/// A value word: not empty, not `!`, not an option.
fn value_ok(v: &str) -> bool {
    !v.is_empty() && v != "!" && !v.starts_with('-')
}

/// Read the options of `args` with `opt`, which gets the inversion, the
/// option name without its `--` and the words after it.
fn opts<T>(args: &str, mut opt: impl FnMut(bool, &str, &mut Words) -> Option<T>) -> Option<Vec<T>> {
    if args.is_empty() {
        return None;
    }
    let mut w = Words { words: args.split(' ').collect(), at: 0 };
    let mut out = Vec::new();
    while !w.done() {
        let mut word = w.next()?;
        let invert = word == "!";
        if invert {
            word = w.next()?;
        }
        out.push(opt(invert, word.strip_prefix("--")?, &mut w)?);
    }
    Some(out)
}

/// [`opts`] for a module whose arguments may be empty.
fn opts_or_none<T>(args: &str, opt: impl FnMut(bool, &str, &mut Words) -> Option<T>) -> Option<Vec<T>> {
    if args.is_empty() {
        Some(Vec::new())
    } else {
        opts(args, opt)
    }
}

/// An option that cannot be inverted.
fn plain<T>(invert: bool, v: T) -> Option<T> {
    (!invert).then_some(v)
}

/// The option `option` and its value.
fn value_test(invert: bool, name: &str, option: &str, w: &mut Words) -> Option<ValueTest> {
    (name == option).then_some(())?;
    Some(ValueTest { invert, value: w.value()? })
}

/// An option's value `value` or `value/mask`.
fn masked(invert: bool, w: &mut Words) -> Option<MarkTest> {
    let v = w.value()?;
    let (value, mask) = match v.split_once('/') {
        Some((v, m)) => (v.to_string(), Some(m.to_string())),
        None => (v, None),
    };
    if value.is_empty() || mask.as_deref().is_some_and(|m| m.is_empty() || m.contains('/')) {
        return None;
    }
    Some(MarkTest { invert, value, mask })
}

fn mark(of: MarkOf, args: &str) -> Option<Match> {
    let tests = opts(args, |invert, name, w| if name == "mark" { masked(invert, w) } else { None })?;
    Some(Match::Mark { of, tests })
}

/// One option: the connection tracking field of a [`Match::Conntrack`];
/// several: [`Match::CtTests`].
fn conntrack(args: &str) -> Option<Match> {
    let mut v = opts(args, |invert, name, w| Some(CtTest { field: ct_field(&format!("--{}", name)), invert, value: w.value()? }))?;
    if v.len() == 1 {
        let t = v.pop()?;
        return Some(Match::Conntrack { field: t.field, invert: t.invert, value: t.value });
    }
    Some(Match::CtTests(v))
}

fn tcp(invert: bool, name: &str, w: &mut Words) -> Option<TcpOpt> {
    let flags = |v: String| v.split(',').map(|f| TcpFlag::ALL.into_iter().find(|t| tcp_flag_name(*t) == f)).collect::<Option<Vec<_>>>();
    Some(match name {
        "syn" => TcpOpt::Syn { invert },
        "tcp-flags" => TcpOpt::Flags { invert, mask: flags(w.value()?)?, set: flags(w.value()?)? },
        "tcp-option" => TcpOpt::Option { invert, kind: w.value()? },
        "sport" => TcpOpt::Port { invert, dir: PortDir::Src, ports: w.value()? },
        "dport" => TcpOpt::Port { invert, dir: PortDir::Dst, ports: w.value()? },
        _ => return None,
    })
}

fn multiport(invert: bool, name: &str, w: &mut Words) -> Option<MultiportOpt> {
    match PortDir::ALL.into_iter().find(|d| port_option(*d) == name) {
        Some(dir) => Some(MultiportOpt::Ports(PortList { invert, dir, ports: w.value()? })),
        None => tcp(invert, name, w).map(MultiportOpt::Tcp),
    }
}

fn iface(invert: bool, name: &str, w: &mut Words) -> Option<IfaceOpt> {
    if let Some(flag) = IfaceFlag::ALL.into_iter().find(|f| iface_flag_name(*f) == name) {
        return Some(IfaceOpt::Flag { invert, flag });
    }
    let o = match name {
        "iface" => IfaceOpt::Name(w.value()?),
        "dev-in" => IfaceOpt::DevIn,
        "dev-out" => IfaceOpt::DevOut,
        _ => return None,
    };
    plain(invert, o)
}

fn connlimit(invert: bool, name: &str, w: &mut Words) -> Option<ConnLimitOpt> {
    let o = match name {
        "connlimit-upto" => return Some(ConnLimitOpt::Upto(ValueTest { invert, value: w.value()? })),
        "connlimit-above" => return Some(ConnLimitOpt::Above(ValueTest { invert, value: w.value()? })),
        "connlimit-mask" => ConnLimitOpt::Mask(w.value()?),
        "connlimit-saddr" => ConnLimitOpt::SAddr,
        "connlimit-daddr" => ConnLimitOpt::DAddr,
        _ => return None,
    };
    plain(invert, o)
}

fn time(invert: bool, name: &str, w: &mut Words) -> Option<TimeOpt> {
    let o = match name {
        "monthday" => return Some(TimeOpt::MonthDays(ValueTest { invert, value: w.value()? })),
        "weekday" => return Some(TimeOpt::WeekDays(ValueTest { invert, value: w.value()? })),
        "datestart" => TimeOpt::DateStart(w.value()?),
        "datestop" => TimeOpt::DateStop(w.value()?),
        "timestart" => TimeOpt::TimeStart(w.value()?),
        "timestop" => TimeOpt::TimeStop(w.value()?),
        "contiguous" => TimeOpt::Contiguous,
        "kerneltz" => TimeOpt::KernelTz,
        "utc" => TimeOpt::Utc,
        "localtz" => TimeOpt::LocalTz,
        _ => return None,
    };
    plain(invert, o)
}

fn owner(invert: bool, name: &str, w: &mut Words) -> Option<OwnerOpt> {
    Some(match name {
        "uid-owner" => OwnerOpt::Uid(ValueTest { invert, value: w.value()? }),
        "gid-owner" => OwnerOpt::Gid(ValueTest { invert, value: w.value()? }),
        "socket-exists" => OwnerOpt::SocketExists { invert },
        "suppl-groups" => plain(invert, OwnerOpt::SupplGroups)?,
        _ => return None,
    })
}

fn connbytes(invert: bool, name: &str, w: &mut Words) -> Option<ConnBytesOpt> {
    let o = match name {
        "connbytes" => return Some(ConnBytesOpt::Range(ValueTest { invert, value: w.value()? })),
        "connbytes-dir" => {
            let d = w.value()?;
            ConnBytesOpt::Dir(ConnBytesDir::ALL.into_iter().find(|x| connbytes_dir_name(*x) == d)?)
        }
        "connbytes-mode" => {
            let m = w.value()?;
            ConnBytesOpt::Mode(ConnBytesMode::ALL.into_iter().find(|x| connbytes_mode_name(*x) == m)?)
        }
        _ => return None,
    };
    plain(invert, o)
}

fn ipv6header(invert: bool, name: &str, w: &mut Words) -> Option<Ipv6HeaderOpt> {
    match name {
        "header" => Some(Ipv6HeaderOpt::Header(ValueTest { invert, value: w.value()? })),
        "soft" => plain(invert, Ipv6HeaderOpt::Soft),
        _ => None,
    }
}

fn statistic(invert: bool, name: &str, w: &mut Words) -> Option<StatisticOpt> {
    let o = match name {
        "probability" => return Some(StatisticOpt::Probability(ValueTest { invert, value: w.value()? })),
        "every" => return Some(StatisticOpt::Every(ValueTest { invert, value: w.value()? })),
        "mode" => StatisticOpt::Mode(match w.next()? {
            "random" => StatisticMode::Random,
            "nth" => StatisticMode::Nth,
            _ => return None,
        }),
        "packet" => StatisticOpt::Packet(w.value()?),
        _ => return None,
    };
    plain(invert, o)
}

fn dscp(invert: bool, name: &str, w: &mut Words) -> Option<DscpOpt> {
    match name {
        "dscp" => Some(DscpOpt::Value(ValueTest { invert, value: w.value()? })),
        "dscp-class" => Some(DscpOpt::Class(ValueTest { invert, value: w.value()? })),
        _ => None,
    }
}

fn physdev(invert: bool, name: &str, w: &mut Words) -> Option<PhysdevOpt> {
    Some(match name {
        "physdev-in" => PhysdevOpt::In(ValueTest { invert, value: w.value()? }),
        "physdev-out" => PhysdevOpt::Out(ValueTest { invert, value: w.value()? }),
        "physdev-is-in" => PhysdevOpt::IsIn { invert },
        "physdev-is-out" => PhysdevOpt::IsOut { invert },
        "physdev-is-bridged" => PhysdevOpt::IsBridged { invert },
        _ => return None,
    })
}

fn iprange(invert: bool, name: &str, w: &mut Words) -> Option<IpRangeOpt> {
    match name {
        "src-range" => Some(IpRangeOpt::Src(ValueTest { invert, value: w.value()? })),
        "dst-range" => Some(IpRangeOpt::Dst(ValueTest { invert, value: w.value()? })),
        _ => None,
    }
}

fn geoip(invert: bool, name: &str, w: &mut Words) -> Option<GeoIpOpt> {
    match name {
        "src-cc" => Some(GeoIpOpt::Src(ValueTest { invert, value: w.value()? })),
        "dst-cc" => Some(GeoIpOpt::Dst(ValueTest { invert, value: w.value()? })),
        _ => None,
    }
}

fn socket(invert: bool, name: &str, _: &mut Words) -> Option<SocketOpt> {
    plain(invert, SocketOpt::ALL.into_iter().find(|o| socket_opt_name(*o) == name)?)
}

fn rpfilter(invert: bool, name: &str, _: &mut Words) -> Option<RpFilterOpt> {
    plain(invert, RpFilterOpt::ALL.into_iter().find(|o| rpfilter_opt_name(*o) == name)?)
}

/// A protocol of the ipp2p match: an option without a value.
fn ipp2p(invert: bool, name: &str, _: &mut Words) -> Option<String> {
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())).then_some(())?;
    plain(invert, name.to_string())
}

/// `--ttl-eq N` (`prefix` is `ttl-` or `hl-`); only `eq` can be inverted.
fn ttl(prefix: &str, invert: bool, name: &str, w: &mut Words) -> Option<TtlTest> {
    let cmp = Cmp::ALL.into_iter().find(|c| name.strip_prefix(prefix) == Some(cmp_name(*c)))?;
    if invert && cmp != Cmp::Eq {
        return None;
    }
    Some(TtlTest { invert, cmp, value: w.value()? })
}

fn state(args: &str) -> Option<Match> {
    let mut v = opts(args, |invert, name, w| if name == "state" { Some((invert, w.value()?)) } else { None })?;
    if v.len() != 1 {
        return None;
    }
    let (invert, states) = v.pop()?;
    Some(Match::State { invert, states })
}

fn addrtype(invert: bool, name: &str, w: &mut Words) -> Option<AddrTypeOpt> {
    let side = match name {
        "src-type" => AddrSide::Src,
        "dst-type" => AddrSide::Dst,
        "limit-iface-in" => return plain(invert, AddrTypeOpt::LimitIfaceIn),
        "limit-iface-out" => return plain(invert, AddrTypeOpt::LimitIfaceOut),
        _ => return None,
    };
    let kinds = w.value()?.split(',').map(|k| AddrKind::ALL.into_iter().find(|a| addr_kind_name(*a) == k)).collect::<Option<Vec<_>>>()?;
    Some(AddrTypeOpt::Type { invert, side, kinds })
}

fn policy(invert: bool, name: &str, w: &mut Words) -> Option<PolicyOpt> {
    let o = match name {
        "dir" => match w.next()? {
            "in" => PolicyOpt::Dir(PolicyDir::In),
            "out" => PolicyOpt::Dir(PolicyDir::Out),
            _ => return None,
        },
        "pol" => match w.next()? {
            "none" => PolicyOpt::Pol(PolicyKind::None),
            "ipsec" => PolicyOpt::Pol(PolicyKind::Ipsec),
            _ => return None,
        },
        "strict" => PolicyOpt::Strict,
        "next" => PolicyOpt::Next,
        _ => {
            let field = IpsecField::ALL.into_iter().find(|f| ipsec_option(*f) == name)?;
            return Some(PolicyOpt::Elem { invert, field, value: w.value()? });
        }
    };
    plain(invert, o)
}

fn set(invert: bool, name: &str, w: &mut Words) -> Option<SetOpt> {
    let o = match name {
        "match-set" => {
            let name = w.value()?;
            let dirs = w.value()?.split(',').map(|d| SetDir::ALL.into_iter().find(|s| set_dir_name(*s) == d)).collect::<Option<Vec<_>>>()?;
            return Some(SetOpt::Member { invert, name, dirs });
        }
        "return-nomatch" => SetOpt::ReturnNomatch,
        // only the inverted form exists
        "update-counters" if invert => return Some(SetOpt::NoUpdateCounters),
        "update-subcounters" if invert => return Some(SetOpt::NoUpdateSubcounters),
        _ => {
            let (counter, cmp) = name.split_once('-')?;
            let counter = SetCounter::ALL.into_iter().find(|c| set_counter_name(*c) == counter)?;
            let cmp = Cmp::ALL.into_iter().find(|c| cmp_name(*c) == cmp)?;
            return Some(SetOpt::Counter { invert, counter, cmp, value: w.value()? });
        }
    };
    plain(invert, o)
}

fn recent(invert: bool, name: &str, w: &mut Words) -> Option<RecentOpt> {
    if let Some(cmd) = RecentCmd::ALL.into_iter().find(|c| recent_cmd_name(*c) == name) {
        return Some(RecentOpt::Cmd { invert, cmd });
    }
    let o = match name {
        "name" => RecentOpt::Name(w.value()?),
        "seconds" => RecentOpt::Seconds(w.value()?),
        "reap" => RecentOpt::Reap,
        "hitcount" => RecentOpt::Hitcount(w.value()?),
        "rttl" => RecentOpt::Rttl,
        "rsource" => RecentOpt::Rsource,
        "rdest" => RecentOpt::Rdest,
        "mask" => RecentOpt::Mask(w.value()?),
        _ => return None,
    };
    plain(invert, o)
}

/// `N` or `N/unit`, the unit a prefix of `second`, `minute`, `hour` or `day`.
fn rate(v: &str) -> Option<Rate> {
    let (count, per) = match v.split_once('/') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(p) = per {
        if p.is_empty() || !["second", "minute", "hour", "day"].iter().any(|u| u.starts_with(p)) {
            return None;
        }
    }
    Some(Rate { count: count.to_string(), per: per.map(str::to_string) })
}

fn hashlimit(invert: bool, name: &str, w: &mut Words) -> Option<HashLimitOpt> {
    let name = name.strip_prefix("hashlimit-")?;
    let o = match name {
        "upto" => HashLimitOpt::Upto(rate(&w.value()?)?),
        "above" => HashLimitOpt::Above(rate(&w.value()?)?),
        "burst" => HashLimitOpt::Burst(w.value()?),
        "name" => HashLimitOpt::Name(w.value()?),
        "mode" => HashLimitOpt::Mode(w.value()?.split(',').map(|m| HashMode::ALL.into_iter().find(|h| hash_mode_name(*h) == m)).collect::<Option<Vec<_>>>()?),
        "srcmask" => HashLimitOpt::SrcMask(w.value()?),
        "dstmask" => HashLimitOpt::DstMask(w.value()?),
        "htable-size" => HashLimitOpt::HtableSize(w.value()?),
        "htable-max" => HashLimitOpt::HtableMax(w.value()?),
        "htable-expire" => HashLimitOpt::HtableExpire(w.value()?),
        "htable-gcinterval" => HashLimitOpt::HtableGcInterval(w.value()?),
        _ => return None,
    };
    plain(invert, o)
}

fn limit(invert: bool, name: &str, w: &mut Words) -> Option<LimitOpt> {
    let o = match name {
        "limit" => LimitOpt::Rate(rate(&w.value()?)?),
        "limit-burst" => LimitOpt::Burst(w.value()?),
        _ => return None,
    };
    plain(invert, o)
}

/// `--comment "text"`: the text between the first and the last double
/// quote, as written.
fn comment(args: &str) -> Option<Match> {
    let text = args.strip_prefix("--comment \"")?.strip_suffix('"')?;
    Some(Match::Comment(text.to_string()))
}

// The iptables names of the typed values. Each is the only place that
// spells them; the reader above and the iptables writer both use them.

/// The conntrack option of a field (`--ctstate`, ...).
pub fn ct_option(f: &CtField) -> &str {
    match f {
        CtField::State => "--ctstate",
        CtField::Status => "--ctstatus",
        CtField::Proto => "--ctproto",
        CtField::OrigSrc => "--ctorigsrc",
        CtField::OrigDst => "--ctorigdst",
        CtField::ReplSrc => "--ctreplsrc",
        CtField::ReplDst => "--ctrepldst",
        CtField::OrigSrcPort => "--ctorigsrcport",
        CtField::OrigDstPort => "--ctorigdstport",
        CtField::ReplSrcPort => "--ctreplsrcport",
        CtField::ReplDstPort => "--ctrepldstport",
        CtField::Expire => "--ctexpire",
        CtField::Dir => "--ctdir",
        CtField::Other(o) => o,
    }
}

/// The field of a conntrack option; an option the match does not have is
/// [`CtField::Other`].
pub fn ct_field(option: &str) -> CtField {
    CtField::KNOWN.into_iter().find(|f| ct_option(f) == option).unwrap_or_else(|| CtField::Other(option.to_string()))
}

impl PortDir {
    const ALL: [PortDir; 3] = [PortDir::Src, PortDir::Dst, PortDir::Either];
}

impl IpsecField {
    const ALL: [IpsecField; 6] = [IpsecField::Reqid, IpsecField::Spi, IpsecField::Proto, IpsecField::Mode, IpsecField::TunnelSrc, IpsecField::TunnelDst];
}

impl SetDir {
    const ALL: [SetDir; 2] = [SetDir::Src, SetDir::Dst];
}

impl SetCounter {
    const ALL: [SetCounter; 2] = [SetCounter::Packets, SetCounter::Bytes];
}

impl Cmp {
    const ALL: [Cmp; 3] = [Cmp::Eq, Cmp::Lt, Cmp::Gt];
}

impl RecentCmd {
    const ALL: [RecentCmd; 4] = [RecentCmd::Set, RecentCmd::Check, RecentCmd::Update, RecentCmd::Remove];
}

impl HashMode {
    const ALL: [HashMode; 4] = [HashMode::SrcIp, HashMode::SrcPort, HashMode::DstIp, HashMode::DstPort];
}

impl TcpFlag {
    const ALL: [TcpFlag; 8] = [TcpFlag::Fin, TcpFlag::Syn, TcpFlag::Rst, TcpFlag::Psh, TcpFlag::Ack, TcpFlag::Urg, TcpFlag::All, TcpFlag::None];
}

impl IfaceFlag {
    const ALL: [IfaceFlag; 12] = [
        IfaceFlag::Up,
        IfaceFlag::Broadcast,
        IfaceFlag::Loopback,
        IfaceFlag::PointToPoint,
        IfaceFlag::Running,
        IfaceFlag::NoArp,
        IfaceFlag::Arp,
        IfaceFlag::Promisc,
        IfaceFlag::Multicast,
        IfaceFlag::Dynamic,
        IfaceFlag::LowerUp,
        IfaceFlag::Dormant,
    ];
}

impl ConnBytesDir {
    const ALL: [ConnBytesDir; 3] = [ConnBytesDir::Original, ConnBytesDir::Reply, ConnBytesDir::Both];
}

impl ConnBytesMode {
    const ALL: [ConnBytesMode; 3] = [ConnBytesMode::Packets, ConnBytesMode::Bytes, ConnBytesMode::AvgPkt];
}

impl SocketOpt {
    const ALL: [SocketOpt; 3] = [SocketOpt::Transparent, SocketOpt::NoWildcard, SocketOpt::RestoreSkmark];
}

impl RpFilterOpt {
    const ALL: [RpFilterOpt; 4] = [RpFilterOpt::Loose, RpFilterOpt::ValidMark, RpFilterOpt::AcceptLocal, RpFilterOpt::Invert];
}

pub fn tcp_flag_name(f: TcpFlag) -> &'static str {
    match f {
        TcpFlag::Fin => "FIN",
        TcpFlag::Syn => "SYN",
        TcpFlag::Rst => "RST",
        TcpFlag::Psh => "PSH",
        TcpFlag::Ack => "ACK",
        TcpFlag::Urg => "URG",
        TcpFlag::All => "ALL",
        TcpFlag::None => "NONE",
    }
}

/// The iface flag option without `--`.
pub fn iface_flag_name(f: IfaceFlag) -> &'static str {
    match f {
        IfaceFlag::Up => "up",
        IfaceFlag::Broadcast => "broadcast",
        IfaceFlag::Loopback => "loopback",
        IfaceFlag::PointToPoint => "pointtopoint",
        IfaceFlag::Running => "running",
        IfaceFlag::NoArp => "noarp",
        IfaceFlag::Arp => "arp",
        IfaceFlag::Promisc => "promisc",
        IfaceFlag::Multicast => "multicast",
        IfaceFlag::Dynamic => "dynamic",
        IfaceFlag::LowerUp => "lower-up",
        IfaceFlag::Dormant => "dormant",
    }
}

pub fn connbytes_dir_name(d: ConnBytesDir) -> &'static str {
    match d {
        ConnBytesDir::Original => "original",
        ConnBytesDir::Reply => "reply",
        ConnBytesDir::Both => "both",
    }
}

pub fn connbytes_mode_name(m: ConnBytesMode) -> &'static str {
    match m {
        ConnBytesMode::Packets => "packets",
        ConnBytesMode::Bytes => "bytes",
        ConnBytesMode::AvgPkt => "avgpkt",
    }
}

/// The socket option without `--`.
pub fn socket_opt_name(o: SocketOpt) -> &'static str {
    match o {
        SocketOpt::Transparent => "transparent",
        SocketOpt::NoWildcard => "nowildcard",
        SocketOpt::RestoreSkmark => "restore-skmark",
    }
}

/// The rpfilter option without `--`.
pub fn rpfilter_opt_name(o: RpFilterOpt) -> &'static str {
    match o {
        RpFilterOpt::Loose => "loose",
        RpFilterOpt::ValidMark => "validmark",
        RpFilterOpt::AcceptLocal => "accept-local",
        RpFilterOpt::Invert => "invert",
    }
}

/// The multiport option without `--`.
pub fn port_option(d: PortDir) -> &'static str {
    match d {
        PortDir::Src => "sports",
        PortDir::Dst => "dports",
        PortDir::Either => "ports",
    }
}

pub fn addr_kind_name(k: AddrKind) -> &'static str {
    match k {
        AddrKind::Unspec => "UNSPEC",
        AddrKind::Unicast => "UNICAST",
        AddrKind::Local => "LOCAL",
        AddrKind::Broadcast => "BROADCAST",
        AddrKind::Anycast => "ANYCAST",
        AddrKind::Multicast => "MULTICAST",
        AddrKind::Blackhole => "BLACKHOLE",
        AddrKind::Unreachable => "UNREACHABLE",
        AddrKind::Prohibit => "PROHIBIT",
        AddrKind::Throw => "THROW",
        AddrKind::Nat => "NAT",
        AddrKind::Xresolve => "XRESOLVE",
    }
}

/// The policy element option without `--`.
pub fn ipsec_option(f: IpsecField) -> &'static str {
    match f {
        IpsecField::Reqid => "reqid",
        IpsecField::Spi => "spi",
        IpsecField::Proto => "proto",
        IpsecField::Mode => "mode",
        IpsecField::TunnelSrc => "tunnel-src",
        IpsecField::TunnelDst => "tunnel-dst",
    }
}

pub fn set_dir_name(d: SetDir) -> &'static str {
    match d {
        SetDir::Src => "src",
        SetDir::Dst => "dst",
    }
}

pub fn set_counter_name(c: SetCounter) -> &'static str {
    match c {
        SetCounter::Packets => "packets",
        SetCounter::Bytes => "bytes",
    }
}

pub fn cmp_name(c: Cmp) -> &'static str {
    match c {
        Cmp::Eq => "eq",
        Cmp::Lt => "lt",
        Cmp::Gt => "gt",
    }
}

/// The recent option without `--`.
pub fn recent_cmd_name(c: RecentCmd) -> &'static str {
    match c {
        RecentCmd::Set => "set",
        RecentCmd::Check => "rcheck",
        RecentCmd::Update => "update",
        RecentCmd::Remove => "remove",
    }
}

pub fn hash_mode_name(m: HashMode) -> &'static str {
    match m {
        HashMode::SrcIp => "srcip",
        HashMode::SrcPort => "srcport",
        HashMode::DstIp => "dstip",
        HashMode::DstPort => "dstport",
    }
}

#[cfg(test)]
mod tests {
    use super::super::emit::{format_rule, module_args};
    use super::super::heredoc::Quote;
    use super::super::{add_match, Chains, Header, Jump};
    use super::*;
    use crate::family::Family;

    fn s(v: &str) -> String {
        v.to_string()
    }

    fn mark(invert: bool, value: &str, mask: Option<&str>) -> MarkTest {
        MarkTest { invert, value: s(value), mask: mask.map(s) }
    }

    fn rate(count: &str, per: Option<&str>) -> Rate {
        Rate { count: s(count), per: per.map(s) }
    }

    /// Each typed match, alone and inverted, with the iptables text it is
    /// written as. Addresses of both families where the match takes one.
    fn cases() -> Vec<(Match, &'static str)> {
        use AddrTypeOpt as A;
        use HashLimitOpt as H;
        use PolicyOpt as P;
        use RecentOpt as R;
        vec![
            (Match::state("ESTABLISHED,RELATED"), "-m conntrack --ctstate ESTABLISHED,RELATED"),
            (Match::Conntrack { field: CtField::State, invert: true, value: s("INVALID") }, "-m conntrack ! --ctstate INVALID"),
            (Match::Conntrack { field: CtField::OrigDst, invert: false, value: s("192.0.2.1") }, "-m conntrack --ctorigdst 192.0.2.1"),
            (Match::Conntrack { field: CtField::OrigDst, invert: true, value: s("2001:db8::1") }, "-m conntrack ! --ctorigdst 2001:db8::1"),
            (Match::Conntrack { field: CtField::OrigDstPort, invert: false, value: s("8080") }, "-m conntrack --ctorigdstport 8080"),
            (Match::Conntrack { field: CtField::Other(s("--bogus")), invert: false, value: s("1") }, "-m conntrack --bogus 1"),
            (Match::State { invert: false, states: s("NEW") }, "-m state --state NEW"),
            (Match::State { invert: true, states: s("NEW,INVALID") }, "-m state ! --state NEW,INVALID"),
            (Match::Mark { of: MarkOf::Packet, tests: vec![mark(false, "0x100", Some("0xff00"))] }, "-m mark --mark 0x100/0xff00"),
            (Match::Mark { of: MarkOf::Packet, tests: vec![mark(true, "0", Some("0xff"))] }, "-m mark ! --mark 0/0xff"),
            (Match::Mark { of: MarkOf::Packet, tests: vec![mark(false, "1", None), mark(true, "0x2", Some("0x2"))] }, "-m mark --mark 1 ! --mark 0x2/0x2"),
            (Match::Mark { of: MarkOf::Conn, tests: vec![mark(false, "0x1", Some("0xff"))] }, "-m connmark --mark 0x1/0xff"),
            (Match::Mark { of: MarkOf::Conn, tests: vec![mark(true, "0", Some("0xff"))] }, "-m connmark ! --mark 0/0xff"),
            (Match::Multiport(vec![MultiportOpt::Ports(PortList { invert: false, dir: PortDir::Dst, ports: s("80,443") })]), "-m multiport --dports 80,443"),
            (Match::Multiport(vec![MultiportOpt::Ports(PortList { invert: true, dir: PortDir::Src, ports: s("1024:65535") })]), "-m multiport ! --sports 1024:65535"),
            (Match::Multiport(vec![MultiportOpt::Ports(PortList { invert: false, dir: PortDir::Either, ports: s("500,4500") })]), "-m multiport --ports 500,4500"),
            (Match::AddrType(vec![A::Type { invert: false, side: AddrSide::Dst, kinds: vec![AddrKind::Broadcast] }]), "-m addrtype --dst-type BROADCAST"),
            (Match::AddrType(vec![A::Type { invert: true, side: AddrSide::Src, kinds: vec![AddrKind::Local, AddrKind::Multicast] }, A::LimitIfaceIn]), "-m addrtype ! --src-type LOCAL,MULTICAST --limit-iface-in"),
            (Match::Policy(vec![P::Dir(PolicyDir::Out), P::Pol(PolicyKind::None)]), "-m policy --dir out --pol none"),
            (Match::Policy(vec![P::Pol(PolicyKind::Ipsec), P::Dir(PolicyDir::In), P::Elem { invert: false, field: IpsecField::Mode, value: s("tunnel") }, P::Elem { invert: false, field: IpsecField::TunnelSrc, value: s("192.0.2.0/24") }]), "-m policy --pol ipsec --dir in --mode tunnel --tunnel-src 192.0.2.0/24"),
            (
                Match::Policy(vec![P::Pol(PolicyKind::Ipsec), P::Dir(PolicyDir::Out), P::Strict, P::Elem { invert: true, field: IpsecField::TunnelDst, value: s("2001:db8:1::/48") }, P::Next, P::Elem { invert: false, field: IpsecField::Reqid, value: s("1") }]),
                "-m policy --pol ipsec --dir out --strict ! --tunnel-dst 2001:db8:1::/48 --next --reqid 1",
            ),
            (Match::Set(vec![SetOpt::Member { invert: false, name: s("s1"), dirs: vec![SetDir::Src] }]), "-m set --match-set s1 src"),
            (Match::Set(vec![SetOpt::Member { invert: true, name: s("s2"), dirs: vec![SetDir::Dst, SetDir::Src] }, SetOpt::ReturnNomatch, SetOpt::NoUpdateCounters]), "-m set ! --match-set s2 dst,src --return-nomatch ! --update-counters"),
            (
                Match::Set(vec![SetOpt::Member { invert: false, name: s("s3"), dirs: vec![SetDir::Src] }, SetOpt::NoUpdateSubcounters, SetOpt::Counter { invert: true, counter: SetCounter::Packets, cmp: Cmp::Eq, value: s("5") }, SetOpt::Counter { invert: false, counter: SetCounter::Bytes, cmp: Cmp::Gt, value: s("100") }]),
                "-m set --match-set s3 src ! --update-subcounters ! --packets-eq 5 --bytes-gt 100",
            ),
            (Match::Recent(vec![R::Name(s("sticky001")), R::Cmd { invert: false, cmd: RecentCmd::Set }]), "-m recent --name sticky001 --set"),
            (
                Match::Recent(vec![R::Cmd { invert: true, cmd: RecentCmd::Check }, R::Seconds(s("60")), R::Reap, R::Hitcount(s("2")), R::Name(s("SSH")), R::Rsource]),
                "-m recent ! --rcheck --seconds 60 --reap --hitcount 2 --name SSH --rsource",
            ),
            (Match::Recent(vec![R::Name(s("x")), R::Rdest, R::Cmd { invert: false, cmd: RecentCmd::Update }, R::Rttl, R::Mask(s("255.255.255.0"))]), "-m recent --name x --rdest --update --rttl --mask 255.255.255.0"),
            (Match::Recent(vec![R::Cmd { invert: false, cmd: RecentCmd::Remove }, R::Name(s("y")), R::Mask(s("ffff:ffff::"))]), "-m recent --remove --name y --mask ffff:ffff::"),
            (
                Match::HashLimit(vec![H::Upto(rate("1", Some("sec"))), H::Burst(s("10")), H::Name(s("lograte")), H::Mode(vec![HashMode::SrcIp])]),
                "-m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip",
            ),
            (
                Match::HashLimit(vec![H::Above(rate("5", Some("min"))), H::Name(s("shorewallng0")), H::DstMask(s("56")), H::Mode(vec![HashMode::DstIp, HashMode::DstPort]), H::HtableExpire(s("60000"))]),
                "-m hashlimit --hashlimit-above 5/min --hashlimit-name shorewallng0 --hashlimit-dstmask 56 --hashlimit-mode dstip,dstport --hashlimit-htable-expire 60000",
            ),
            (
                Match::HashLimit(vec![H::Upto(rate("3", None)), H::SrcMask(s("24")), H::HtableSize(s("16")), H::HtableMax(s("32")), H::HtableGcInterval(s("1000")), H::Mode(vec![HashMode::SrcIp, HashMode::SrcPort])]),
                "-m hashlimit --hashlimit-upto 3 --hashlimit-srcmask 24 --hashlimit-htable-size 16 --hashlimit-htable-max 32 --hashlimit-htable-gcinterval 1000 --hashlimit-mode srcip,srcport",
            ),
            (Match::Limit(vec![LimitOpt::Rate(rate("5", Some("min"))), LimitOpt::Burst(s("5"))]), "-m limit --limit 5/min --limit-burst 5"),
            (Match::Limit(vec![LimitOpt::Rate(rate("2", Some("second")))]), "-m limit --limit 2/second"),
            (Match::Comment(s("Ping from net")), "-m comment --comment \"Ping from net\""),
            (Match::Comment(s("Allow \"quoted\" $(id) `id`")), "-m comment --comment \"Allow \"quoted\" $(id) `id`\""),
        ]
    }

    fn v(invert: bool, value: &str) -> ValueTest {
        ValueTest { invert, value: s(value) }
    }

    /// The modules typed in addition to [`cases`], alone and inverted where
    /// they can be, with the iptables text each is written as.
    fn more_cases() -> Vec<(Match, &'static str)> {
        use TcpFlag as F;
        let ct = |field: CtField, invert: bool, value: &str| CtTest { field, invert, value: s(value) };
        vec![
            (Match::CtTests(vec![ct(CtField::State, false, "NEW"), ct(CtField::OrigDst, false, "192.0.2.1")]), "-m conntrack --ctstate NEW --ctorigdst 192.0.2.1"),
            (Match::CtTests(vec![ct(CtField::State, true, "INVALID"), ct(CtField::OrigDst, true, "2001:db8::1"), ct(CtField::OrigDstPort, false, "80")]), "-m conntrack ! --ctstate INVALID ! --ctorigdst 2001:db8::1 --ctorigdstport 80"),
            (Match::Tcp(vec![TcpOpt::Flags { invert: false, mask: vec![F::Syn, F::Rst], set: vec![F::Syn] }]), "-m tcp --tcp-flags SYN,RST SYN"),
            (Match::Tcp(vec![TcpOpt::Flags { invert: true, mask: vec![F::All], set: vec![F::None] }, TcpOpt::Syn { invert: true }]), "-m tcp ! --tcp-flags ALL NONE ! --syn"),
            (Match::Tcp(vec![TcpOpt::Option { invert: true, kind: s("8") }, TcpOpt::Port { invert: false, dir: PortDir::Dst, ports: s("22") }]), "-m tcp ! --tcp-option 8 --dport 22"),
            (Match::Multiport(vec![MultiportOpt::Ports(PortList { invert: false, dir: PortDir::Dst, ports: s("81,82") }), MultiportOpt::Tcp(TcpOpt::Flags { invert: true, mask: vec![F::Fin, F::Syn, F::Rst, F::Ack], set: vec![F::Syn] })]), "-m multiport --dports 81,82 ! --tcp-flags FIN,SYN,RST,ACK SYN"),
            (Match::Iface(vec![IfaceOpt::DevIn, IfaceOpt::Flag { invert: false, flag: IfaceFlag::Loopback }]), "-m iface --dev-in --loopback"),
            (Match::Iface(vec![IfaceOpt::Name(s("eth0")), IfaceOpt::Flag { invert: true, flag: IfaceFlag::Up }]), "-m iface --iface eth0 ! --up"),
            (Match::Mac(vec![v(false, "00:11:22:33:44:55")]), "-m mac --mac-source 00:11:22:33:44:55"),
            (Match::Mac(vec![v(true, "00:11:22:33:44:55")]), "-m mac ! --mac-source 00:11:22:33:44:55"),
            (Match::ConnLimit(vec![ConnLimitOpt::Above(v(false, "4")), ConnLimitOpt::Mask(s("24")), ConnLimitOpt::DAddr]), "-m connlimit --connlimit-above 4 --connlimit-mask 24 --connlimit-daddr"),
            (Match::ConnLimit(vec![ConnLimitOpt::Above(v(true, "2")), ConnLimitOpt::Mask(s("64")), ConnLimitOpt::SAddr]), "-m connlimit ! --connlimit-above 2 --connlimit-mask 64 --connlimit-saddr"),
            (Match::ConnLimit(vec![ConnLimitOpt::Upto(v(false, "8"))]), "-m connlimit --connlimit-upto 8"),
            (
                Match::Time(vec![TimeOpt::TimeStart(s("8:00")), TimeOpt::TimeStop(s("17:30")), TimeOpt::WeekDays(v(false, "Mon,Tue")), TimeOpt::Utc]),
                "-m time --timestart 8:00 --timestop 17:30 --weekday Mon,Tue --utc",
            ),
            (
                Match::Time(vec![TimeOpt::DateStart(s("2020-01-01")), TimeOpt::DateStop(s("2021-01-01T12:00")), TimeOpt::MonthDays(v(true, "1,15")), TimeOpt::KernelTz, TimeOpt::LocalTz, TimeOpt::Contiguous]),
                "-m time --datestart 2020-01-01 --datestop 2021-01-01T12:00 ! --monthday 1,15 --kerneltz --localtz --contiguous",
            ),
            (Match::Owner(vec![OwnerOpt::Uid(v(false, "1000")), OwnerOpt::Gid(v(false, "100-200"))]), "-m owner --uid-owner 1000 --gid-owner 100-200"),
            (Match::Owner(vec![OwnerOpt::Uid(v(true, "0")), OwnerOpt::SocketExists { invert: true }, OwnerOpt::SupplGroups]), "-m owner ! --uid-owner 0 ! --socket-exists --suppl-groups"),
            (Match::Tos(vec![mark(false, "0x10", Some("0xff"))]), "-m tos --tos 0x10/0xff"),
            (Match::Tos(vec![mark(true, "0x08", None)]), "-m tos ! --tos 0x08"),
            (Match::ConnBytes(vec![ConnBytesOpt::Range(v(false, "100:")), ConnBytesOpt::Dir(ConnBytesDir::Both), ConnBytesOpt::Mode(ConnBytesMode::Bytes)]), "-m connbytes --connbytes 100: --connbytes-dir both --connbytes-mode bytes"),
            (
                Match::ConnBytes(vec![ConnBytesOpt::Range(v(true, "0:10")), ConnBytesOpt::Dir(ConnBytesDir::Original), ConnBytesOpt::Mode(ConnBytesMode::Packets)]),
                "-m connbytes ! --connbytes 0:10 --connbytes-dir original --connbytes-mode packets",
            ),
            (Match::ConnBytes(vec![ConnBytesOpt::Range(v(false, "1:2")), ConnBytesOpt::Dir(ConnBytesDir::Reply), ConnBytesOpt::Mode(ConnBytesMode::AvgPkt)]), "-m connbytes --connbytes 1:2 --connbytes-dir reply --connbytes-mode avgpkt"),
            (Match::Helper(vec![v(false, "ftp")]), "-m helper --helper ftp"),
            (Match::Helper(vec![v(true, "sip")]), "-m helper ! --helper sip"),
            (Match::Length(vec![v(false, "0:100")]), "-m length --length 0:100"),
            (Match::Length(vec![v(true, "1500")]), "-m length ! --length 1500"),
            (Match::Ipv6Header(vec![Ipv6HeaderOpt::Header(v(false, "hop,frag")), Ipv6HeaderOpt::Soft]), "-m ipv6header --header hop,frag --soft"),
            (Match::Ipv6Header(vec![Ipv6HeaderOpt::Header(v(true, "ipv6-route"))]), "-m ipv6header ! --header ipv6-route"),
            (Match::Statistic(vec![StatisticOpt::Mode(StatisticMode::Random), StatisticOpt::Probability(v(false, "0.25"))]), "-m statistic --mode random --probability 0.25"),
            (Match::Statistic(vec![StatisticOpt::Mode(StatisticMode::Nth), StatisticOpt::Every(v(true, "3")), StatisticOpt::Packet(s("1"))]), "-m statistic --mode nth ! --every 3 --packet 1"),
            (Match::Condition(vec![v(false, "sw1")]), "-m condition --condition sw1"),
            (Match::Condition(vec![v(true, "sw2")]), "-m condition ! --condition sw2"),
            (Match::Dscp(vec![DscpOpt::Value(v(false, "46"))]), "-m dscp --dscp 46"),
            (Match::Dscp(vec![DscpOpt::Value(v(true, "0x0a")), DscpOpt::Class(v(true, "EF"))]), "-m dscp ! --dscp 0x0a ! --dscp-class EF"),
            (Match::Nfacct(vec![s("acct1")]), "-m nfacct --nfacct-name acct1"),
            (Match::Physdev(vec![PhysdevOpt::In(v(false, "eth0"))]), "-m physdev --physdev-in eth0"),
            (Match::Physdev(vec![PhysdevOpt::IsBridged { invert: true }, PhysdevOpt::Out(v(false, "eth1"))]), "-m physdev ! --physdev-is-bridged --physdev-out eth1"),
            (Match::Physdev(vec![PhysdevOpt::IsIn { invert: false }, PhysdevOpt::IsOut { invert: true }, PhysdevOpt::Out(v(true, "eth2"))]), "-m physdev --physdev-is-in ! --physdev-is-out ! --physdev-out eth2"),
            (Match::IpRange(vec![IpRangeOpt::Src(v(false, "192.0.2.1-192.0.2.9"))]), "-m iprange --src-range 192.0.2.1-192.0.2.9"),
            (Match::IpRange(vec![IpRangeOpt::Dst(v(true, "2001:db8::1-2001:db8::9"))]), "-m iprange ! --dst-range 2001:db8::1-2001:db8::9"),
            (Match::GeoIp(vec![GeoIpOpt::Src(v(false, "CA,US"))]), "-m geoip --src-cc CA,US"),
            (Match::GeoIp(vec![GeoIpOpt::Dst(v(true, "FR"))]), "-m geoip ! --dst-cc FR"),
            (Match::TcpMss(vec![v(false, "1400:")]), "-m tcpmss --mss 1400:"),
            (Match::TcpMss(vec![v(true, "536")]), "-m tcpmss ! --mss 536"),
            (Match::Realm(vec![mark(false, "0x10", Some("0xff"))]), "-m realm --realm 0x10/0xff"),
            (Match::Realm(vec![mark(true, "3", None)]), "-m realm ! --realm 3"),
            (Match::Socket(vec![SocketOpt::Transparent]), "-m socket --transparent"),
            (Match::Socket(vec![SocketOpt::NoWildcard, SocketOpt::RestoreSkmark]), "-m socket --nowildcard --restore-skmark"),
            (Match::RpFilter(vec![RpFilterOpt::ValidMark, RpFilterOpt::Invert]), "-m rpfilter --validmark --invert"),
            (Match::RpFilter(vec![RpFilterOpt::Loose, RpFilterOpt::AcceptLocal]), "-m rpfilter --loose --accept-local"),
            (Match::Ipp2p(vec![s("edk"), s("kazaa"), s("gnu"), s("dc")]), "-m ipp2p --edk --kazaa --gnu --dc"),
            (Match::Ttl(vec![TtlTest { invert: false, cmp: Cmp::Lt, value: s("5") }]), "-m ttl --ttl-lt 5"),
            (Match::Ttl(vec![TtlTest { invert: true, cmp: Cmp::Eq, value: s("64") }]), "-m ttl ! --ttl-eq 64"),
            (Match::HopLimit(vec![TtlTest { invert: false, cmp: Cmp::Gt, value: s("1") }]), "-m hl --hl-gt 1"),
            (Match::HopLimit(vec![TtlTest { invert: true, cmp: Cmp::Eq, value: s("255") }]), "-m hl ! --hl-eq 255"),
        ]
    }

    /// Each typed match is written as its iptables text in both families,
    /// and that text reads back as the same typed match.
    #[test]
    fn typed_matches_write_and_read_back() {
        for family in [Family::Ipv4, Family::Ipv6] {
            let mut c = Chains::new(family, true);
            c.initialize_chain_table(false, false, false).unwrap();
            let f = c.new_standard_chain("fw-net").unwrap();
            for (k, (m, text)) in cases().into_iter().chain(more_cases()).enumerate() {
                c.add_ijump(f, Jump::J, "ACCEPT", vec![m.clone()]).unwrap();
                let rule = &c.get(f).rules[k];
                assert_eq!(rule.matches, vec![m.clone()], "{}", text);
                assert_eq!(format_rule(c.get(f), rule, Quote::Raw), format!("-A fw-net {} -j ACCEPT", text));
                let (module, args) = text.strip_prefix("-m ").unwrap().split_once(' ').unwrap();
                let read = match &m {
                    Match::Conntrack { .. } => super::super::transform(text, true).unwrap().matches.remove(0),
                    _ => Match::module(module, args),
                };
                assert_eq!(read, m, "{}", text);
                if !matches!(m, Match::Conntrack { .. }) {
                    assert_eq!((m.key(), m.value_text(), m.module_name()), (module.to_string(), args.to_string(), Some(module)));
                    assert_eq!(module_args(&m), args);
                }
            }
        }
    }

    /// Arguments that do not read as the typed form exactly stay text.
    #[test]
    fn untyped_arguments_stay_text() {
        for (module, args) in [
            ("mark", "--mark  0x1"),
            ("mark", "--mark 0x1 "),
            ("mark", "--mark ! 0x1"),
            ("mark", "--mark 0x1/"),
            ("mark", "--mark"),
            ("mark", ""),
            ("state", "--state NEW --state INVALID"),
            ("state", "--state NEW,--state INVALID"),
            ("multiport", "--destination-ports 80"),
            ("multiport", "--dports 81 ! --tcp-flags FIN,SYN,RST,ACK SYN,82"),
            ("addrtype", "--dst-type local"),
            ("addrtype", "! --limit-iface-in"),
            ("policy", "! --dir in"),
            ("policy", "--pol foo"),
            ("set", "--match-set s1"),
            ("set", "--match-set s1 src,foo"),
            ("set", "--update-counters"),
            ("recent", "! --name x"),
            ("recent", "--bogus"),
            ("hashlimit", "--hashlimit-upto 1/s3c"),
            ("hashlimit", "! --hashlimit-upto 1/sec"),
            ("hashlimit", "--hashlimit-mode srcip,foo"),
            ("limit", "--limit 1/SEC"),
            ("limit", "--limit x/sec"),
            ("limit", "! --limit 1/sec"),
            ("comment", "--comment x"),
            ("comment", "--comment \"x\" "),
            ("conntrack", "--ctstate"),
            ("conntrack", "! --ctstate NEW --ctdir"),
            ("conntrack", "--ctstate NEW  --ctorigdst 1.2.3.4"),
            ("tcp", "--tcp-flags SYN,RST"),
            ("tcp", "--tcp-flags syn,rst syn"),
            ("tcp", "--tcp-flags SYN,FOO SYN"),
            ("tcp", "--source-port 22"),
            ("iface", "--dev-in --lo"),
            ("iface", "! --dev-in"),
            ("iface", ""),
            ("mac", "--mac-source"),
            ("connlimit", "! --connlimit-mask 24"),
            ("time", "--weekdays Mon"),
            ("time", "! --utc"),
            ("owner", "! --suppl-groups"),
            ("tos", "--tos 0x10/"),
            ("connbytes", "--connbytes-dir sideways"),
            ("connbytes", "! --connbytes-mode bytes"),
            ("helper", "--helper"),
            ("ipv6header", "! --soft"),
            ("statistic", "--mode often"),
            ("statistic", "! --packet 1"),
            ("dscp", "--dscp-class"),
            ("nfacct", "! --nfacct-name x"),
            ("physdev", "--physdev-in"),
            ("iprange", "--range 1-2"),
            ("geoip", "--cc CA"),
            ("tcpmss", "--mss"),
            ("realm", "--realm /0xff"),
            ("socket", "! --transparent"),
            ("socket", " --transparent"),
            ("rpfilter", "--strict"),
            ("ipp2p", "! --edk"),
            ("ipp2p", "--Edk"),
            ("ttl", "! --ttl-lt 5"),
            ("ttl", "--ttl-ne 5"),
            ("hl", "--ttl-eq 5"),
        ] {
            assert_eq!(Match::module(module, args), Match::Module { module: module.into(), args: args.into() }, "{} {}", module, args);
        }
        // modules that are not typed, and the control and empty modules
        for (module, args) in [("u32", "--u32 \"0>>22&0x3C@12>>26&0x3F=0\""), ("string", "--string x --algo bm"), ("t", "60"), ("", "")] {
            assert!(matches!(Match::module(module, args), Match::Module { .. }));
        }
        // modules that may have no arguments
        for module in ["tcp", "socket", "rpfilter"] {
            let m = Match::module(module, "");
            assert!(!matches!(m, Match::Module { .. }), "{}", module);
            assert_eq!(module_args(&m), "");
        }
    }

    /// A conntrack match with one option is that option's field.
    #[test]
    fn conntrack_with_one_option() {
        assert_eq!(Match::module("conntrack", "! --ctstate NEW"), Match::Conntrack { field: CtField::State, invert: true, value: s("NEW") });
        assert_eq!(Match::module("conntrack", "--ctfoo 1"), Match::Conntrack { field: CtField::Other(s("--ctfoo")), invert: false, value: s("1") });
    }

    /// Tests of the TCP header after a header option's value belong to it;
    /// they are written back as they were given.
    #[test]
    fn tcp_tests_after_a_header_value() {
        use TcpFlag as F;
        let syn_rst = TcpOpt::Flags { invert: false, mask: vec![F::Syn, F::Rst], set: vec![F::Syn] };
        let not_syn = TcpOpt::Flags { invert: true, mask: vec![F::Fin, F::Syn, F::Rst, F::Ack], set: vec![F::Syn] };
        for (m, text, value, tcp) in [
            (Match::p("6 --syn"), "-p 6 --syn", "6", vec![TcpOpt::Syn { invert: false }]),
            (Match::p("6 ! --syn"), "-p 6 ! --syn", "6", vec![TcpOpt::Syn { invert: true }]),
            (Match::p("tcp --tcp-flags SYN,RST SYN"), "-p tcp --tcp-flags SYN,RST SYN", "tcp", vec![syn_rst.clone()]),
            (Match::p("tcp --syn --sport 0"), "-p tcp --syn --sport 0", "tcp", vec![TcpOpt::Syn { invert: false }, TcpOpt::Port { invert: false, dir: PortDir::Src, ports: s("0") }]),
            (Match::dport("81 ! --tcp-flags FIN,SYN,RST,ACK SYN"), "--dport 81 ! --tcp-flags FIN,SYN,RST,ACK SYN", "81", vec![not_syn.clone()]),
            (Match::sport("! 1024: --tcp-flags SYN,RST SYN"), "! --sport 1024: --tcp-flags SYN,RST SYN", "1024:", vec![syn_rst.clone()]),
        ] {
            let Match::Header { value: v, tcp: t, .. } = &m else { panic!("{:?}", m) };
            assert_eq!((v.as_str(), t), (value, &tcp), "{}", text);
            let mut out = String::new();
            super::super::emit::format_match(&m, &mut out);
            assert_eq!(out.trim_start(), text);
            // `--sport` and `--dport` in text are options of their own
            let read = super::super::transform(text, true).unwrap().matches;
            if text.contains("-sport 0") {
                assert_eq!(super::super::emit::matches_text(&read), format!("{} ", text));
            } else {
                assert_eq!(read, vec![m.clone()], "{}", text);
            }
        }
        // text that is not exactly TCP tests stays in the value
        for value in ["6  --syn", "6 --syn ", "6 --foo", "6 --tcp-flags SYN", "1.2.3.4 5.6.7.8", " --syn"] {
            assert_eq!(Match::p(value), Match::Header { opt: Header::Proto, invert: false, value: s(value), tcp: Vec::new() }, "{}", value);
        }
    }

    /// Repeated typed matches are joined (without KLUDGEFREE) or kept apart
    /// as the text form is, and the joined text is typed again.
    #[test]
    fn repeated_typed_matches_merge_as_text() {
        let m1 = Match::module("mark", "--mark 0x1/0xff");
        let m2 = Match::module("mark", "! --mark 0x2");
        let mut v = Vec::new();
        add_match(&mut v, m1.clone(), false).unwrap();
        add_match(&mut v, m2.clone(), false).unwrap();
        assert_eq!(v, vec![Match::Mark { of: MarkOf::Packet, tests: vec![mark(false, "0x1", Some("0xff")), mark(true, "0x2", None)] }]);
        let mut v = Vec::new();
        add_match(&mut v, m1.clone(), true).unwrap();
        add_match(&mut v, m2.clone(), true).unwrap();
        assert_eq!(v, vec![m1, m2]);
        // the state module's values are joined with a comma, which leaves text
        let mut v = Vec::new();
        add_match(&mut v, Match::module("state", "--state NEW"), true).unwrap();
        add_match(&mut v, Match::module("state", "--state INVALID"), true).unwrap();
        assert_eq!(v, vec![Match::module("state", "--state NEW,--state INVALID")]);
        assert!(matches!(v[0], Match::Module { .. }));
    }

    #[test]
    fn rate_units() {
        for (per, unit) in [("s", RateUnit::Second), ("sec", RateUnit::Second), ("min", RateUnit::Minute), ("minute", RateUnit::Minute), ("hour", RateUnit::Hour), ("d", RateUnit::Day)] {
            assert_eq!(super::rate(&format!("1/{}", per)).map(|r| r.unit()), Some(unit));
        }
        assert_eq!(super::rate("7").map(|r| r.unit()), Some(RateUnit::Second));
        assert_eq!(super::rate("1/week"), None);
    }

    #[test]
    fn conntrack_fields() {
        for f in CtField::KNOWN {
            assert_eq!(ct_field(ct_option(&f)), f);
        }
        assert_eq!(ct_field("--ctfoo"), CtField::Other(s("--ctfoo")));
    }
}
