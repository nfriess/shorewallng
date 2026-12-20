// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Rendering rules and the `--preview` output (Perl: Chains.pm::format_rule, preview_netfilter_load).

use super::heredoc::{literal, Load, Quote, Sink};
use super::matchtypes::*;
use super::modargs;
use super::targetargs;
use super::targettypes::*;
use super::{Chain, Chains, Match, Rule, Table};

/// Write one match as iptables text (with a leading space). This,
/// [`matches_text`] and [`format_rule`] are the only places where matches
/// become text.
pub fn format_match(m: &Match, out: &mut String) {
    let bang = |invert: bool| if invert { " !" } else { "" };
    match m {
        Match::Header { opt, invert, value, tcp } => {
            let k = opt.key();
            let dash = if k.len() == 1 { "-" } else { "--" };
            out.push_str(&format!("{} {}{} {}", bang(*invert), dash, k, value));
            if !tcp.is_empty() {
                out.push(' ');
                out.push_str(&tcp_text(tcp));
            }
        }
        Match::Conntrack { field, invert, value } => {
            out.push_str(&format!(" -m conntrack {}{} {}", if *invert { "! " } else { "" }, modargs::ct_option(field), value.trim_end()));
        }
        Match::Module { module, args } => out.push_str(&format!(" -m {} {}", module, args.trim_end())),
        _ => out.push_str(&format!(" -m {} {}", m.module_name().unwrap_or_default(), module_args(m))),
    }
}

/// `! ` before an inverted option.
fn bang(invert: bool) -> &'static str {
    if invert {
        "! "
    } else {
        ""
    }
}

/// An option and its value (`--helper ftp`, `! --mac-source ...`).
fn test(option: &str, t: &ValueTest) -> String {
    format!("{}--{} {}", bang(t.invert), option, t.value)
}

/// An option with a value and an optional mask (`--mark 1/0xff`).
fn masked(option: &str, t: &MarkTest) -> String {
    match &t.mask {
        Some(mask) => format!("{}--{} {}/{}", bang(t.invert), option, t.value, mask),
        None => format!("{}--{} {}", bang(t.invert), option, t.value),
    }
}

/// Tests of the TCP header as iptables text (`--syn`, `! --tcp-flags
/// FIN,SYN,RST,ACK SYN`, ...).
pub fn tcp_text(v: &[TcpOpt]) -> String {
    let flags = |f: &[TcpFlag]| f.iter().map(|f| modargs::tcp_flag_name(*f)).collect::<Vec<_>>().join(",");
    v.iter()
        .map(|o| match o {
            TcpOpt::Syn { invert } => format!("{}--syn", bang(*invert)),
            TcpOpt::Flags { invert, mask, set } => format!("{}--tcp-flags {} {}", bang(*invert), flags(mask), flags(set)),
            TcpOpt::Option { invert, kind } => format!("{}--tcp-option {}", bang(*invert), kind),
            TcpOpt::Port { invert, dir, ports } => format!("{}--{} {}", bang(*invert), if *dir == PortDir::Src { "sport" } else { "dport" }, ports),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Join the values of `other` to those of `m`, the same option, after
/// `sep`, as iptables text: Perl writes a repeated module once, with the
/// arguments of both (without KLUDGEFREE), and the states of `-m state`
/// as one comma list of the arguments. The joined text is read again.
pub(crate) fn join_text(m: &mut Match, sep: char, other: &Match) {
    let joined = format!("{}{}{}", m.value_text(), sep, other.value_text());
    *m = match m {
        Match::Header { opt, .. } => Match::header(*opt, joined),
        Match::Module { module, .. } => Match::Module { module: std::mem::take(module), args: joined },
        Match::Conntrack { field, invert, .. } => Match::Conntrack { field: field.clone(), invert: *invert, value: joined },
        _ => Match::module(m.module_name().unwrap_or_default(), joined),
    };
}

/// The arguments of a module match as iptables text (empty for the header
/// options).
pub fn module_args(m: &Match) -> String {
    let join = |v: Vec<String>| v.join(" ");
    let list = |v: Vec<&str>| v.join(",");
    let rate = |r: &Rate| match &r.per {
        Some(p) => format!("{}/{}", r.count, p),
        None => r.count.clone(),
    };
    match m {
        Match::Header { .. } => String::new(),
        Match::Conntrack { field, invert, value } => format!("{}{} {}", bang(*invert), modargs::ct_option(field), value),
        Match::CtTests(v) => join(v.iter().map(|t| format!("{}{} {}", bang(t.invert), modargs::ct_option(&t.field), t.value)).collect()),
        Match::Module { args, .. } => args.clone(),
        Match::State { invert, states } => format!("{}--state {}", bang(*invert), states),
        Match::Mark { tests, .. } => join(tests.iter().map(|t| masked("mark", t)).collect()),
        Match::Multiport(v) => join(
            v.iter()
                .map(|o| match o {
                    MultiportOpt::Ports(p) => format!("{}--{} {}", bang(p.invert), modargs::port_option(p.dir), p.ports),
                    MultiportOpt::Tcp(t) => tcp_text(std::slice::from_ref(t)),
                })
                .collect(),
        ),
        Match::AddrType(v) => join(
            v.iter()
                .map(|o| match o {
                    AddrTypeOpt::Type { invert, side, kinds } => {
                        let side = if *side == AddrSide::Src { "src" } else { "dst" };
                        format!("{}--{}-type {}", bang(*invert), side, list(kinds.iter().map(|k| modargs::addr_kind_name(*k)).collect()))
                    }
                    AddrTypeOpt::LimitIfaceIn => "--limit-iface-in".to_string(),
                    AddrTypeOpt::LimitIfaceOut => "--limit-iface-out".to_string(),
                })
                .collect(),
        ),
        Match::Policy(v) => join(
            v.iter()
                .map(|o| match o {
                    PolicyOpt::Dir(d) => format!("--dir {}", if *d == PolicyDir::In { "in" } else { "out" }),
                    PolicyOpt::Pol(p) => format!("--pol {}", if *p == PolicyKind::None { "none" } else { "ipsec" }),
                    PolicyOpt::Strict => "--strict".to_string(),
                    PolicyOpt::Next => "--next".to_string(),
                    PolicyOpt::Elem { invert, field, value } => format!("{}--{} {}", bang(*invert), modargs::ipsec_option(*field), value),
                })
                .collect(),
        ),
        Match::Set(v) => join(
            v.iter()
                .map(|o| match o {
                    SetOpt::Member { invert, name, dirs } => format!("{}--match-set {} {}", bang(*invert), name, list(dirs.iter().map(|d| modargs::set_dir_name(*d)).collect())),
                    SetOpt::ReturnNomatch => "--return-nomatch".to_string(),
                    SetOpt::NoUpdateCounters => "! --update-counters".to_string(),
                    SetOpt::NoUpdateSubcounters => "! --update-subcounters".to_string(),
                    SetOpt::Counter { invert, counter, cmp, value } => format!("{}--{}-{} {}", bang(*invert), modargs::set_counter_name(*counter), modargs::cmp_name(*cmp), value),
                })
                .collect(),
        ),
        Match::Recent(v) => join(
            v.iter()
                .map(|o| match o {
                    RecentOpt::Name(n) => format!("--name {}", n),
                    RecentOpt::Cmd { invert, cmd } => format!("{}--{}", bang(*invert), modargs::recent_cmd_name(*cmd)),
                    RecentOpt::Seconds(n) => format!("--seconds {}", n),
                    RecentOpt::Reap => "--reap".to_string(),
                    RecentOpt::Hitcount(n) => format!("--hitcount {}", n),
                    RecentOpt::Rttl => "--rttl".to_string(),
                    RecentOpt::Rsource => "--rsource".to_string(),
                    RecentOpt::Rdest => "--rdest".to_string(),
                    RecentOpt::Mask(n) => format!("--mask {}", n),
                })
                .collect(),
        ),
        Match::HashLimit(v) => join(
            v.iter()
                .map(|o| match o {
                    HashLimitOpt::Upto(r) => format!("--hashlimit-upto {}", rate(r)),
                    HashLimitOpt::Above(r) => format!("--hashlimit-above {}", rate(r)),
                    HashLimitOpt::Burst(n) => format!("--hashlimit-burst {}", n),
                    HashLimitOpt::Name(n) => format!("--hashlimit-name {}", n),
                    HashLimitOpt::Mode(m) => format!("--hashlimit-mode {}", list(m.iter().map(|h| modargs::hash_mode_name(*h)).collect())),
                    HashLimitOpt::SrcMask(n) => format!("--hashlimit-srcmask {}", n),
                    HashLimitOpt::DstMask(n) => format!("--hashlimit-dstmask {}", n),
                    HashLimitOpt::HtableSize(n) => format!("--hashlimit-htable-size {}", n),
                    HashLimitOpt::HtableMax(n) => format!("--hashlimit-htable-max {}", n),
                    HashLimitOpt::HtableExpire(n) => format!("--hashlimit-htable-expire {}", n),
                    HashLimitOpt::HtableGcInterval(n) => format!("--hashlimit-htable-gcinterval {}", n),
                })
                .collect(),
        ),
        Match::Limit(v) => join(
            v.iter()
                .map(|o| match o {
                    LimitOpt::Rate(r) => format!("--limit {}", rate(r)),
                    LimitOpt::Burst(n) => format!("--limit-burst {}", n),
                })
                .collect(),
        ),
        Match::Comment(text) => format!("--comment \"{}\"", text),
        Match::Tcp(v) => tcp_text(v),
        Match::Iface(v) => join(
            v.iter()
                .map(|o| match o {
                    IfaceOpt::Name(n) => format!("--iface {}", n),
                    IfaceOpt::DevIn => "--dev-in".to_string(),
                    IfaceOpt::DevOut => "--dev-out".to_string(),
                    IfaceOpt::Flag { invert, flag } => format!("{}--{}", bang(*invert), modargs::iface_flag_name(*flag)),
                })
                .collect(),
        ),
        Match::Mac(v) => join(v.iter().map(|t| test("mac-source", t)).collect()),
        Match::ConnLimit(v) => join(
            v.iter()
                .map(|o| match o {
                    ConnLimitOpt::Upto(t) => test("connlimit-upto", t),
                    ConnLimitOpt::Above(t) => test("connlimit-above", t),
                    ConnLimitOpt::Mask(n) => format!("--connlimit-mask {}", n),
                    ConnLimitOpt::SAddr => "--connlimit-saddr".to_string(),
                    ConnLimitOpt::DAddr => "--connlimit-daddr".to_string(),
                })
                .collect(),
        ),
        Match::Time(v) => join(
            v.iter()
                .map(|o| match o {
                    TimeOpt::DateStart(d) => format!("--datestart {}", d),
                    TimeOpt::DateStop(d) => format!("--datestop {}", d),
                    TimeOpt::TimeStart(t) => format!("--timestart {}", t),
                    TimeOpt::TimeStop(t) => format!("--timestop {}", t),
                    TimeOpt::MonthDays(t) => test("monthday", t),
                    TimeOpt::WeekDays(t) => test("weekday", t),
                    TimeOpt::Contiguous => "--contiguous".to_string(),
                    TimeOpt::KernelTz => "--kerneltz".to_string(),
                    TimeOpt::Utc => "--utc".to_string(),
                    TimeOpt::LocalTz => "--localtz".to_string(),
                })
                .collect(),
        ),
        Match::Owner(v) => join(
            v.iter()
                .map(|o| match o {
                    OwnerOpt::Uid(t) => test("uid-owner", t),
                    OwnerOpt::Gid(t) => test("gid-owner", t),
                    OwnerOpt::SocketExists { invert } => format!("{}--socket-exists", bang(*invert)),
                    OwnerOpt::SupplGroups => "--suppl-groups".to_string(),
                })
                .collect(),
        ),
        Match::Tos(v) => join(v.iter().map(|t| masked("tos", t)).collect()),
        Match::ConnBytes(v) => join(
            v.iter()
                .map(|o| match o {
                    ConnBytesOpt::Range(t) => test("connbytes", t),
                    ConnBytesOpt::Dir(d) => format!("--connbytes-dir {}", modargs::connbytes_dir_name(*d)),
                    ConnBytesOpt::Mode(m) => format!("--connbytes-mode {}", modargs::connbytes_mode_name(*m)),
                })
                .collect(),
        ),
        Match::Helper(v) => join(v.iter().map(|t| test("helper", t)).collect()),
        Match::Length(v) => join(v.iter().map(|t| test("length", t)).collect()),
        Match::Ipv6Header(v) => join(
            v.iter()
                .map(|o| match o {
                    Ipv6HeaderOpt::Header(t) => test("header", t),
                    Ipv6HeaderOpt::Soft => "--soft".to_string(),
                })
                .collect(),
        ),
        Match::Statistic(v) => join(
            v.iter()
                .map(|o| match o {
                    StatisticOpt::Mode(m) => format!("--mode {}", if *m == StatisticMode::Random { "random" } else { "nth" }),
                    StatisticOpt::Probability(t) => test("probability", t),
                    StatisticOpt::Every(t) => test("every", t),
                    StatisticOpt::Packet(n) => format!("--packet {}", n),
                })
                .collect(),
        ),
        Match::Condition(v) => join(v.iter().map(|t| test("condition", t)).collect()),
        Match::Dscp(v) => join(
            v.iter()
                .map(|o| match o {
                    DscpOpt::Value(t) => test("dscp", t),
                    DscpOpt::Class(t) => test("dscp-class", t),
                })
                .collect(),
        ),
        Match::Nfacct(v) => join(v.iter().map(|n| format!("--nfacct-name {}", n)).collect()),
        Match::Physdev(v) => join(
            v.iter()
                .map(|o| match o {
                    PhysdevOpt::In(t) => test("physdev-in", t),
                    PhysdevOpt::Out(t) => test("physdev-out", t),
                    PhysdevOpt::IsIn { invert } => format!("{}--physdev-is-in", bang(*invert)),
                    PhysdevOpt::IsOut { invert } => format!("{}--physdev-is-out", bang(*invert)),
                    PhysdevOpt::IsBridged { invert } => format!("{}--physdev-is-bridged", bang(*invert)),
                })
                .collect(),
        ),
        Match::IpRange(v) => join(
            v.iter()
                .map(|o| match o {
                    IpRangeOpt::Src(t) => test("src-range", t),
                    IpRangeOpt::Dst(t) => test("dst-range", t),
                })
                .collect(),
        ),
        Match::GeoIp(v) => join(
            v.iter()
                .map(|o| match o {
                    GeoIpOpt::Src(t) => test("src-cc", t),
                    GeoIpOpt::Dst(t) => test("dst-cc", t),
                })
                .collect(),
        ),
        Match::TcpMss(v) => join(v.iter().map(|t| test("mss", t)).collect()),
        Match::Realm(v) => join(v.iter().map(|t| masked("realm", t)).collect()),
        Match::Socket(v) => join(v.iter().map(|o| format!("--{}", modargs::socket_opt_name(*o))).collect()),
        Match::RpFilter(v) => join(v.iter().map(|o| format!("--{}", modargs::rpfilter_opt_name(*o))).collect()),
        Match::Ipp2p(v) => join(v.iter().map(|n| format!("--{}", n)).collect()),
        Match::Ttl(v) => join(v.iter().map(|t| format!("{}--ttl-{} {}", bang(t.invert), modargs::cmp_name(t.cmp), t.value)).collect()),
        Match::HopLimit(v) => join(v.iter().map(|t| format!("{}--hl-{} {}", bang(t.invert), modargs::cmp_name(t.cmp), t.value)).collect()),
    }
}

/// Matches as iptables text, with a trailing space (for the commands of the
/// script that take a rule's matches).
pub fn matches_text(v: &[Match]) -> String {
    let mut s = String::new();
    for m in v {
        format_match(m, &mut s);
    }
    if s.is_empty() {
        s
    } else {
        format!("{} ", s.trim_start())
    }
}

/// The log prefix of a log rule whose prefix is text from the
/// configuration (see `Rule::logprefix`), or None.
pub fn log_prefix(r: &Rule) -> Option<&str> {
    if !r.logprefix {
        return None;
    }
    match &r.target {
        Target::Text { opts, .. } => text_log_prefix(opts).map(|(_, text)| text),
        t => t.log_prefix(),
    }
}

/// The log prefix at the end of the options of a target that is not
/// typed, and where its text starts. The text before the prefix is a
/// validated log level and its options, so the first `-prefix "` is the
/// prefix's own.
fn text_log_prefix(opts: &str) -> Option<(usize, &str)> {
    let start = opts.find("-prefix \"")? + "-prefix \"".len();
    let text = opts.get(start..)?.strip_suffix('"')?;
    Some((start, text))
}

/// The options of a target as iptables text (no leading space). This and
/// [`format_rule`] are the only places where targets become text.
pub fn target_args(t: &Target) -> String {
    target_options(t, Quote::Raw)
}

/// The options of a target, its log prefix written for `quote`.
fn target_options(t: &Target, quote: Quote) -> String {
    let mut w: Vec<String> = Vec::new();
    fn opt(w: &mut Vec<String>, name: &str, value: Option<&str>) {
        match value {
            Some(v) => w.push(format!("--{} {}", name, v)),
            None => w.push(format!("--{}", name)),
        }
    }
    let prefix = |w: &mut Vec<String>, name: &str, p: &Option<String>| {
        if let Some(p) = p {
            w.push(format!("--{} \"{}\"", name, literal(p, quote)));
        }
    };
    let some = |w: &mut Vec<String>, name: &str, v: &Option<String>| {
        if let Some(v) = v {
            opt(w, name, Some(v));
        }
    };
    match t {
        Target::None | Target::Chain(_) | Target::Accept | Target::Drop | Target::Return | Target::Queue | Target::Notrack | Target::Trace => {}
        Target::Text { opts, .. } => return opts.clone(),
        Target::Reject(with) => some(&mut w, "reject-with", with),
        Target::Log(l) => {
            for f in &l.flags {
                opt(&mut w, targetargs::log_flag_name(*f), None);
            }
            some(&mut w, "log-level", &l.level);
            prefix(&mut w, "log-prefix", &l.prefix);
        }
        Target::Nflog(l) => {
            some(&mut w, "nflog-group", &l.group);
            match &l.len {
                Some(NflogLen::Range(v)) => opt(&mut w, "nflog-range", Some(v)),
                Some(NflogLen::Size(v)) => opt(&mut w, "nflog-size", Some(v)),
                None => {}
            }
            some(&mut w, "nflog-threshold", &l.threshold);
            prefix(&mut w, "nflog-prefix", &l.prefix);
        }
        Target::Ulog(l) => {
            some(&mut w, "ulog-nlgroup", &l.nlgroup);
            some(&mut w, "ulog-cprange", &l.cprange);
            some(&mut w, "ulog-qthreshold", &l.qthreshold);
            prefix(&mut w, "ulog-prefix", &l.prefix);
        }
        Target::Logmark(l) => {
            some(&mut w, "log-level", &l.level);
            prefix(&mut w, "log-prefix", &l.prefix);
        }
        Target::Audit(v) => opt(&mut w, "type", Some(v)),
        Target::Mark(m) => match m {
            MarkSet::Set(v) => opt(&mut w, "set-mark", Some(v)),
            MarkSet::And(v) => opt(&mut w, "and-mark", Some(v)),
            MarkSet::Or(v) => opt(&mut w, "or-mark", Some(v)),
            MarkSet::Xor(v) => opt(&mut w, "xor-mark", Some(v)),
        },
        Target::Connmark(c) => match c {
            ConnmarkSet::Set(v) => opt(&mut w, "set-mark", Some(v)),
            ConnmarkSet::Save(mask) | ConnmarkSet::Restore(mask) => {
                opt(&mut w, if matches!(c, ConnmarkSet::Save(_)) { "save-mark" } else { "restore-mark" }, None);
                some(&mut w, "mask", mask);
            }
        },
        Target::Snat(v) | Target::Dnat(v) | Target::Masquerade(v) | Target::Redirect(v) => {
            let (to, ports) = match t {
                Target::Snat(_) => ("to-source", ""),
                Target::Dnat(_) => ("to-destination", ""),
                Target::Masquerade(_) => ("", "to-ports"),
                _ => ("", "to-port"),
            };
            for o in v {
                match o {
                    NatOpt::To(a) => opt(&mut w, to, Some(a)),
                    NatOpt::Ports(p) => opt(&mut w, ports, Some(p)),
                    NatOpt::Random => opt(&mut w, "random", None),
                    NatOpt::RandomFully => opt(&mut w, "random-fully", None),
                    NatOpt::Persistent => opt(&mut w, "persistent", None),
                }
            }
        }
        Target::Netmap(v) => opt(&mut w, "to", Some(v)),
        Target::Ct(v) => {
            for o in v {
                match o {
                    CtOpt::Notrack => opt(&mut w, "notrack", None),
                    CtOpt::Helper(x) => opt(&mut w, "helper", Some(x)),
                    CtOpt::CtEvents(x) => opt(&mut w, "ctevents", Some(x)),
                    CtOpt::ExpEvents(x) => opt(&mut w, "expevents", Some(x)),
                    CtOpt::Zone(x) => opt(&mut w, "zone", Some(x)),
                    CtOpt::Timeout(x) => opt(&mut w, "timeout", Some(x)),
                }
            }
        }
        Target::Classify(v) => opt(&mut w, "set-class", Some(v)),
        Target::Set(u) => {
            let dirs: Vec<&str> = u.dirs.iter().map(|d| targetargs::set_dir_name(*d)).collect();
            w.push(format!("--{} {} {}", if u.add { "add-set" } else { "del-set" }, u.name, dirs.join(",")));
            for o in &u.opts {
                match o {
                    SetUpdateOpt::Exist => opt(&mut w, "exist", None),
                    SetUpdateOpt::Timeout(x) => opt(&mut w, "timeout", Some(x)),
                }
            }
        }
        Target::EcnTcpRemove => opt(&mut w, "ecn-tcp-remove", None),
        Target::Connsecmark(c) => opt(&mut w, if *c == SecmarkCopy::Save { "save" } else { "restore" }, None),
        Target::Secmark(v) => opt(&mut w, "selctx", Some(v)),
        Target::Ttl(h) => opt(&mut w, &format!("ttl-{}", targetargs::header_op_name(h.op)), Some(&h.value)),
        Target::HopLimit(h) => opt(&mut w, &format!("hl-{}", targetargs::header_op_name(h.op)), Some(&h.value)),
        Target::Dscp(DscpSet::Value(v)) => opt(&mut w, "set-dscp", Some(v)),
        Target::Dscp(DscpSet::Class(v)) => opt(&mut w, "set-dscp-class", Some(v)),
        Target::Tos(v) => opt(&mut w, "set-tos", Some(v)),
        Target::Ipmark(v) => {
            for o in v {
                match o {
                    IpmarkOpt::Addr(d) => opt(&mut w, "addr", Some(targetargs::set_dir_name(*d))),
                    IpmarkOpt::AndMask(x) => opt(&mut w, "and-mask", Some(x)),
                    IpmarkOpt::OrMask(x) => opt(&mut w, "or-mask", Some(x)),
                    IpmarkOpt::Shift(x) => opt(&mut w, "shift", Some(x)),
                }
            }
        }
        Target::Nfqueue(v) => {
            for o in v {
                match o {
                    NfqueueOpt::Num(x) => opt(&mut w, "queue-num", Some(x)),
                    NfqueueOpt::Balance(x) => opt(&mut w, "queue-balance", Some(x)),
                    NfqueueOpt::Bypass => opt(&mut w, "queue-bypass", None),
                    NfqueueOpt::CpuFanout => opt(&mut w, "queue-cpu-fanout", None),
                }
            }
        }
        Target::Account { addr, table } => {
            opt(&mut w, "addr", Some(addr));
            opt(&mut w, "tname", Some(table));
        }
        Target::Tproxy(p) => {
            opt(&mut w, "on-port", Some(&p.port));
            some(&mut w, "on-ip", &p.ip);
            some(&mut w, "tproxy-mark", &p.mark);
        }
        Target::Tarpit(m) => match m {
            Some(TarpitMode::Tarpit) => opt(&mut w, "tarpit", None),
            Some(TarpitMode::Honeypot) => opt(&mut w, "honeypot", None),
            Some(TarpitMode::Reset) => opt(&mut w, "reset", None),
            None => {}
        },
        Target::ChecksumFill => opt(&mut w, "checksum-fill", None),
        Target::Tcpmss(MssSet::ClampToPmtu) => opt(&mut w, "clamp-mss-to-pmtu", None),
        Target::Tcpmss(MssSet::Set(v)) => opt(&mut w, "set-mss", Some(v)),
        Target::Imq(v) => opt(&mut w, "todev", Some(v)),
    }
    w.join(" ")
}

/// Render one rule as iptables-restore input. `quote` says how the rule's
/// comment and log prefix, which are text from the configuration, are
/// written; the rest of the rule is written as it is, so that it keeps its
/// run-time expansions (`$address`, `$SW_ETH0_ADDRESS`, ...).
// Perl: Chains.pm::format_rule
pub fn format_rule(chain: &Chain, r: &Rule, quote: Quote) -> String {
    if let Some(c) = &r.cmd {
        return c.clone();
    }
    let mut s = format!("-A {}", chain.name);
    // `set` and `geoip` matches are "expensive": emitted last unless nfacct/recent are present.
    let has_special = r.matches.iter().any(|m| matches!(m.opttype(), super::OptType::Nfacct | super::OptType::Recent));
    let expensive = |m: &Match| m.is_expensive();
    for m in &r.matches {
        // `t` (the SAME timeout) is a CONTROL item in Perl: never rendered.
        if m.is_control() || (expensive(m) && !has_special) {
            continue;
        }
        format_match(m, &mut s);
    }
    if !has_special {
        for m in r.matches.iter().filter(|m| expensive(m)) {
            format_match(m, &mut s);
        }
    }
    if let Some(j) = r.jump {
        if !r.target.is_empty() {
            let flag = match j {
                super::Jump::G => 'g',
                _ => 'j',
            };
            s.push_str(&format!(" -{} {}", flag, r.target.name()));
            // the log prefix is text from the configuration only when the
            // rule says so; other target text is written as it is
            let quote = if r.logprefix { quote } else { Quote::Raw };
            let opts = match &r.target {
                Target::Text { opts, .. } => match text_log_prefix(opts).filter(|_| r.logprefix) {
                    Some((start, text)) => format!("{}{}\"", &opts[..start], literal(text, quote)),
                    None => opts.clone(),
                },
                t => target_options(t, quote),
            };
            if !opts.is_empty() {
                s.push(' ');
                s.push_str(&opts);
            }
        }
    }
    if !r.comment.is_empty() {
        s.push_str(&format!(" -m comment --comment \"{}\"", literal(&r.comment, quote)));
    }
    s
}

/// Tables that exist for this configuration, `filter` last.
// Perl: Chains.pm::valid_tables
pub fn valid_tables(raw: bool, nat: bool, mangle: bool) -> Vec<Table> {
    let mut v = Vec::new();
    if raw {
        v.push(Table::Raw);
    }
    if nat {
        v.push(Table::Nat);
    }
    if mangle {
        v.push(Table::Mangle);
    }
    v.push(Table::Filter);
    v
}

/// The `--preview` text (Perl's `*_mode1` functions and `emitstd`).
struct Preview {
    out: String,
}

impl Preview {
    fn line(&mut self, indent: usize, s: &str) {
        // emitstd turns each 8 columns of indentation into a tab
        for _ in 0..indent / 8 {
            self.out.push('\t');
        }
        for _ in 0..indent % 8 {
            self.out.push(' ');
        }
        self.out.push_str(s);
        self.out.push('\n');
    }
}

impl Sink for Preview {
    const PREVIEW: bool = true;

    fn open(&mut self) {
        self.out.push('\n');
        self.line(4, "cat << __EOF__ >&3");
    }

    fn close(&mut self) {
        self.out.push_str("__EOF__\n\n");
    }

    fn text(&mut self, line: &str) {
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn command(&mut self, level: u32, line: &str) {
        self.line(4 + 4 * level as usize, line);
    }
}

/// The conditional declaration of a chain created by Docker (DOCKER=Yes), or
/// None for any other chain. `preview` reproduces the misspelled
/// `$g_dockeisostage` test of Perl's preview_netfilter_load.
// Perl: Chains.pm::create_netfilter_load / preview_netfilter_load
pub fn docker_chain_decl(name: &str, preview: bool) -> Option<String> {
    let var = match name {
        "DOCKER" => "-n \"$g_docker\"",
        "DOCKER-ISOLATION" => "-n \"$g_dockeriso\"",
        "DOCKER-INGRESS" => "-n \"$g_dockeringress\"",
        "DOCKER-USER" => "-n \"$g_dockeruser\"",
        n if n.starts_with("DOCKER-ISOLATION") => {
            if preview {
                "\"$g_dockeisostage\""
            } else {
                "-n \"$g_dockerisostage\""
            }
        }
        _ => return None,
    };
    Some(format!("[ {} ] && echo \":{} - [0:0]\" >&3", var, name))
}

/// The text of `--preview`: the iptables-restore input for every table.
// Perl: Chains.pm::preview_netfilter_load
pub fn preview_netfilter_load(chains: &Chains, tables: &[Table], test: bool) -> String {
    let mut l = Load::new(Preview { out: String::new() });
    l.enter_cat();
    l.text("#");
    if !test {
        l.text("# Generated by Shorewall");
    }
    l.text("#");
    l.tables(chains, tables, false);
    l.enter_cmd();
    let mut out = l.into_sink().out;
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::{Jump, Match};
    use crate::family::Family;

    #[test]
    fn rule_formatting() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        let f = c.new_standard_chain("fw-net").unwrap();
        c.add_ijump(f, Jump::J, "ACCEPT", vec![Match::state("ESTABLISHED,RELATED")]).unwrap();
        let mut rule = c.get(f).rules[0].clone();
        assert_eq!(format_rule(c.get(f), &rule, Quote::Raw), "-A fw-net -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
        c.get_mut(f).complete = false;
        c.add_ijump(f, Jump::J, "DROP", vec![Match::p("udp"), Match::dport("67:68"), Match::s("! 1.2.3.4"), Match::module("set", "x"), Match::module("limit", "--limit 1/s")]).unwrap();
        rule = c.get(f).rules[1].clone();
        assert_eq!(format_rule(c.get(f), &rule, Quote::Raw), "-A fw-net -p udp --dport 67:68 ! -s 1.2.3.4 -m limit --limit 1/s -m set x -j DROP");
        let mut r2 = rule.clone();
        r2.target = Target::of_text("REJECT --reject-with tcp-reset");
        r2.comment = "Ping".into();
        r2.matches.clear();
        assert_eq!(format_rule(c.get(f), &r2, Quote::Raw), "-A fw-net -j REJECT --reject-with tcp-reset -m comment --comment \"Ping\"");
    }

    /// The comment and a log prefix are text from the configuration: for the
    /// script they are escaped for iptables-restore and the here-document;
    /// the preview shows them as they are.
    #[test]
    fn comment_and_log_prefix_quoting() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        c.log.logformat = "q\"$`\\%s:".into();
        let f = c.new_standard_chain("fw-net").unwrap();
        c.comment = "a \"b\" $(id) `id` \\c".into();
        c.log_irule_limit(&mut crate::diag::Here { diag: &mut crate::diag::Diag::buffered(1), location: None }, f, &crate::chains::logging::LogRule::new("6", "fw-net", "DROP", ""), vec![]).unwrap();
        let r = c.get(f).rules[0].clone();
        assert_eq!(log_prefix(&r), Some("q\"$`\\fw-net:"));
        assert_eq!(format_rule(c.get(f), &r, Quote::Raw), r#"-A fw-net -j LOG --log-level 6 --log-prefix "q"$`\fw-net:" -m comment --comment "a "b" $(id) `id` \c""#);
        assert_eq!(format_rule(c.get(f), &r, Quote::Script), r#"-A fw-net -j LOG --log-level 6 --log-prefix "q\\"\$\`\\\\fw-net:" -m comment --comment "a \\"b\\" \$(id) \`id\` \\\\c""#);
        // a rule whose target options merely look like a log prefix
        let mut r2 = r.clone();
        r2.logprefix = false;
        r2.comment.clear();
        assert_eq!(format_rule(c.get(f), &r2, Quote::Script), r#"-A fw-net -j LOG --log-level 6 --log-prefix "q"$`\fw-net:""#);
        // ordinary text is unchanged
        c.comment = "Ping".into();
        c.log.logformat = "%s %s ".into();
        c.log_irule_limit(&mut crate::diag::Here { diag: &mut crate::diag::Diag::buffered(1), location: None }, f, &crate::chains::logging::LogRule::new("6", "fw-net", "DROP", ""), vec![]).unwrap();
        let r3 = c.get(f).rules[1].clone();
        assert_eq!(format_rule(c.get(f), &r3, Quote::Script), format_rule(c.get(f), &r3, Quote::Raw));
    }

    #[test]
    fn preview_shape() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        let b = c.new_standard_chain("Broadcast").unwrap();
        c.add_ijump(input, Jump::J, b, vec![]).unwrap();
        c.add_commands(b, &["for address in $ALL_BCASTS; do"]);
        c.incr_cmd_level(b);
        c.add_ijump(b, Jump::J, "DROP", vec![Match::d("$address")]).unwrap();
        c.decr_cmd_level(b);
        c.add_commands(b, &["done"]);
        let out = preview_netfilter_load(&c, &[Table::Filter], true);
        let expect = "\n    cat << __EOF__ >&3\n#\n#\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n:Broadcast - [0:0]\n:reject - [0:0]\n-A INPUT -j Broadcast\n__EOF__\n\n    for address in $ALL_BCASTS; do\n\techo \"-A Broadcast -d $address -j DROP\" >&3\n    done\n\n    cat << __EOF__ >&3\nCOMMIT\n__EOF__\n\n\n";
        assert_eq!(out, expect);
    }
}
