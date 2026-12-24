// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Reading the options of an iptables target (the text after `-j LOG`,
//! `-j MARK`, ...) into a typed [`Target`], and the iptables names of the
//! typed values.
//!
//! [`read`] reads the options with one space between words; a log prefix is
//! the last option, its text in double quotes up to the end. It gives
//! `None` for options it cannot type (an unknown option, a missing value);
//! [`Target::read`] keeps the typed form only when the writer gives back the
//! same text, so the order and spelling of the options are checked there.

use super::matchtypes::SetDir;
use super::targettypes::*;

/// The targets whose options [`read`] types.
pub const TYPED_TARGETS: [&str; 37] = [
    "ACCEPT",
    "DROP",
    "RETURN",
    "QUEUE",
    "NOTRACK",
    "TRACE",
    "REJECT",
    "LOG",
    "NFLOG",
    "ULOG",
    "LOGMARK",
    "AUDIT",
    "MARK",
    "CONNMARK",
    "SNAT",
    "DNAT",
    "MASQUERADE",
    "REDIRECT",
    "NETMAP",
    "CT",
    "CLASSIFY",
    "SET",
    "ECN",
    "CONNSECMARK",
    "SECMARK",
    "TTL",
    "HL",
    "DSCP",
    "TOS",
    "IPMARK",
    "NFQUEUE",
    "ACCOUNT",
    "TPROXY",
    "TARPIT",
    "CHECKSUM",
    "TCPMSS",
    "IMQ",
];

/// The typed target `name` with the options `opts`, or None.
pub fn read(name: &str, opts: &str) -> Option<Target> {
    let mut w = Words { text: opts, at: 0 };
    let t = match name {
        "ACCEPT" => Target::Accept,
        "DROP" => Target::Drop,
        "RETURN" => Target::Return,
        "QUEUE" => Target::Queue,
        "NOTRACK" => Target::Notrack,
        "TRACE" => Target::Trace,
        "REJECT" => Target::Reject(optional(&mut w, |n, w| (n == "reject-with").then(|| w.value()).flatten())?),
        "LOG" => Target::Log(log(&mut w)?),
        "NFLOG" => Target::Nflog(nflog(&mut w)?),
        "ULOG" => Target::Ulog(ulog(&mut w)?),
        "LOGMARK" => Target::Logmark(logmark(&mut w)?),
        "AUDIT" => Target::Audit(one(&mut w, |n, w| (n == "type").then(|| w.value()).flatten())?),
        "MARK" => Target::Mark(one(&mut w, mark)?),
        "CONNMARK" => Target::Connmark(connmark(&mut w)?),
        "SNAT" => Target::Snat(list(&mut w, |n, w| nat(n, w, Some("to-source"), None))?),
        "DNAT" => Target::Dnat(list(&mut w, |n, w| nat(n, w, Some("to-destination"), None))?),
        "MASQUERADE" => Target::Masquerade(list_or_none(&mut w, |n, w| nat(n, w, None, Some("to-ports")))?),
        "REDIRECT" => Target::Redirect(list_or_none(&mut w, |n, w| nat(n, w, None, Some("to-port")))?),
        "NETMAP" => Target::Netmap(one(&mut w, |n, w| (n == "to").then(|| w.value()).flatten())?),
        "CT" => Target::Ct(list(&mut w, ct)?),
        "CLASSIFY" => Target::Classify(one(&mut w, |n, w| (n == "set-class").then(|| w.value()).flatten())?),
        "SET" => Target::Set(set(&mut w)?),
        "ECN" => one(&mut w, |n, _| (n == "ecn-tcp-remove").then_some(Target::EcnTcpRemove))?,
        "CONNSECMARK" => Target::Connsecmark(one(&mut w, |n, _| match n {
            "save" => Some(SecmarkCopy::Save),
            "restore" => Some(SecmarkCopy::Restore),
            _ => None,
        })?),
        "SECMARK" => Target::Secmark(one(&mut w, |n, w| (n == "selctx").then(|| w.value()).flatten())?),
        "TTL" => Target::Ttl(one(&mut w, |n, w| header_set("ttl-", n, w))?),
        "HL" => Target::HopLimit(one(&mut w, |n, w| header_set("hl-", n, w))?),
        "DSCP" => Target::Dscp(one(&mut w, |n, w| match n {
            "set-dscp" => Some(DscpSet::Value(w.value()?)),
            "set-dscp-class" => Some(DscpSet::Class(w.value()?)),
            _ => None,
        })?),
        "TOS" => Target::Tos(one(&mut w, |n, w| (n == "set-tos").then(|| w.value()).flatten())?),
        "IPMARK" => Target::Ipmark(list(&mut w, ipmark)?),
        "NFQUEUE" => Target::Nfqueue(list(&mut w, nfqueue)?),
        "ACCOUNT" => account(&mut w)?,
        "TPROXY" => Target::Tproxy(tproxy(&mut w)?),
        "TARPIT" => Target::Tarpit(optional(&mut w, |n, _| match n {
            "tarpit" => Some(TarpitMode::Tarpit),
            "honeypot" => Some(TarpitMode::Honeypot),
            "reset" => Some(TarpitMode::Reset),
            _ => None,
        })?),
        "CHECKSUM" => one(&mut w, |n, _| (n == "checksum-fill").then_some(Target::ChecksumFill))?,
        "TCPMSS" => Target::Tcpmss(one(&mut w, |n, w| match n {
            "clamp-mss-to-pmtu" => Some(MssSet::ClampToPmtu),
            "set-mss" => Some(MssSet::Set(w.value()?)),
            _ => None,
        })?),
        "IMQ" => Target::Imq(one(&mut w, |n, w| (n == "todev").then(|| w.value()).flatten())?),
        _ => return None,
    };
    w.done().then_some(t)
}

/// The words of the options, read in order, one space between words.
struct Words<'a> {
    text: &'a str,
    /// The start of the next word; past the end when all are read.
    at: usize,
}

impl<'a> Words<'a> {
    fn next(&mut self) -> Option<&'a str> {
        let rest = self.text.get(self.at..)?;
        let end = rest.find(' ').unwrap_or(rest.len());
        self.at += end + 1;
        Some(&rest[..end])
    }

    /// The name of the next option, without its `--`.
    fn option(&mut self) -> Option<&'a str> {
        self.next()?.strip_prefix("--").filter(|n| !n.is_empty())
    }

    /// The value of an option: a word that is not an option and not `!`.
    fn value(&mut self) -> Option<String> {
        self.next().filter(|v| !v.is_empty() && *v != "!" && !v.starts_with('-')).map(str::to_string)
    }

    /// A text in double quotes that runs to the end of the options (a log
    /// prefix); the text without the quotes.
    fn quoted_rest(&mut self) -> Option<String> {
        let rest = self.text.get(self.at..)?;
        let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
        self.at = self.text.len() + 1;
        Some(inner.to_string())
    }

    fn done(&self) -> bool {
        self.at >= self.text.len() + usize::from(!self.text.is_empty())
    }
}

/// Exactly one option.
fn one<'a, T>(w: &mut Words<'a>, f: impl FnOnce(&'a str, &mut Words<'a>) -> Option<T>) -> Option<T> {
    let n = w.option()?;
    f(n, w)
}

/// No options, or one.
fn optional<'a, T>(w: &mut Words<'a>, f: impl FnOnce(&'a str, &mut Words<'a>) -> Option<T>) -> Option<Option<T>> {
    if w.text.is_empty() {
        return Some(None);
    }
    one(w, f).map(Some)
}

/// One option or more, in order.
fn list<'a, T>(w: &mut Words<'a>, mut f: impl FnMut(&'a str, &mut Words<'a>) -> Option<T>) -> Option<Vec<T>> {
    let mut v = Vec::new();
    loop {
        let n = w.option()?;
        v.push(f(n, w)?);
        if w.done() {
            return Some(v);
        }
    }
}

/// [`list`], or no options.
fn list_or_none<'a, T>(w: &mut Words<'a>, f: impl FnMut(&'a str, &mut Words<'a>) -> Option<T>) -> Option<Vec<T>> {
    if w.text.is_empty() {
        return Some(Vec::new());
    }
    list(w, f)
}

/// Each option once at most, by `f`, which tells whether it knew the option.
fn each<'a>(w: &mut Words<'a>, mut f: impl FnMut(&'a str, &mut Words<'a>) -> Option<bool>) -> Option<()> {
    while !w.done() {
        let n = w.option()?;
        if !f(n, w)? {
            return None;
        }
    }
    Some(())
}

/// Set `slot` once.
fn put<T>(slot: &mut Option<T>, v: Option<T>) -> Option<bool> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(v?);
    Some(true)
}

fn log(w: &mut Words) -> Option<LogTarget> {
    let mut t = LogTarget::default();
    each(w, |n, w| match n {
        "log-level" => put(&mut t.level, w.value()),
        "log-prefix" => put(&mut t.prefix, w.quoted_rest()),
        _ => {
            t.flags.push(log_flag(n)?);
            Some(true)
        }
    })?;
    Some(t)
}

fn nflog(w: &mut Words) -> Option<NflogTarget> {
    let mut t = NflogTarget::default();
    each(w, |n, w| match n {
        "nflog-group" => put(&mut t.group, w.value()),
        "nflog-range" => put(&mut t.len, w.value().map(NflogLen::Range)),
        "nflog-size" => put(&mut t.len, w.value().map(NflogLen::Size)),
        "nflog-threshold" => put(&mut t.threshold, w.value()),
        "nflog-prefix" => put(&mut t.prefix, w.quoted_rest()),
        _ => None,
    })?;
    Some(t)
}

fn ulog(w: &mut Words) -> Option<UlogTarget> {
    let mut t = UlogTarget::default();
    each(w, |n, w| match n {
        "ulog-nlgroup" => put(&mut t.nlgroup, w.value()),
        "ulog-cprange" => put(&mut t.cprange, w.value()),
        "ulog-qthreshold" => put(&mut t.qthreshold, w.value()),
        "ulog-prefix" => put(&mut t.prefix, w.quoted_rest()),
        _ => None,
    })?;
    Some(t)
}

fn logmark(w: &mut Words) -> Option<LogmarkTarget> {
    let mut t = LogmarkTarget::default();
    each(w, |n, w| match n {
        "log-level" => put(&mut t.level, w.value()),
        "log-prefix" => put(&mut t.prefix, w.quoted_rest()),
        _ => None,
    })?;
    Some(t)
}

fn mark(n: &str, w: &mut Words) -> Option<MarkSet> {
    Some(match n {
        "set-mark" => MarkSet::Set(w.value()?),
        "and-mark" => MarkSet::And(w.value()?),
        "or-mark" => MarkSet::Or(w.value()?),
        "xor-mark" => MarkSet::Xor(w.value()?),
        _ => return None,
    })
}

fn connmark(w: &mut Words) -> Option<ConnmarkSet> {
    let n = w.option()?;
    let copy = |w: &mut Words| -> Option<Option<String>> {
        if w.done() {
            return Some(None);
        }
        (w.option()? == "mask").then(|| w.value()).flatten().map(Some)
    };
    Some(match n {
        "set-mark" => ConnmarkSet::Set(w.value()?),
        "save-mark" => ConnmarkSet::Save(copy(w)?),
        "restore-mark" => ConnmarkSet::Restore(copy(w)?),
        _ => return None,
    })
}

/// An option of a NAT target: `to` names its address option, `ports` its
/// port option.
fn nat(n: &str, w: &mut Words, to: Option<&str>, ports: Option<&str>) -> Option<NatOpt> {
    Some(match n {
        "random" => NatOpt::Random,
        "random-fully" => NatOpt::RandomFully,
        "persistent" => NatOpt::Persistent,
        _ if Some(n) == to => NatOpt::To(w.value()?),
        _ if Some(n) == ports => NatOpt::Ports(w.value()?),
        _ => return None,
    })
}

fn ct(n: &str, w: &mut Words) -> Option<CtOpt> {
    Some(match n {
        "notrack" => CtOpt::Notrack,
        "helper" => CtOpt::Helper(w.value()?),
        "ctevents" => CtOpt::CtEvents(w.value()?),
        "expevents" => CtOpt::ExpEvents(w.value()?),
        "zone" => CtOpt::Zone(w.value()?),
        "timeout" => CtOpt::Timeout(w.value()?),
        _ => return None,
    })
}

fn set(w: &mut Words) -> Option<SetUpdate> {
    let add = match w.option()? {
        "add-set" => true,
        "del-set" => false,
        _ => return None,
    };
    let name = w.value()?;
    let dirs = w.value()?.split(',').map(set_dir).collect::<Option<Vec<_>>>()?;
    let mut opts = Vec::new();
    while !w.done() {
        opts.push(match w.option()? {
            "exist" => SetUpdateOpt::Exist,
            "timeout" => SetUpdateOpt::Timeout(w.value()?),
            _ => return None,
        });
    }
    Some(SetUpdate { add, name, dirs, opts })
}

fn set_dir(d: &str) -> Option<SetDir> {
    match d {
        "src" => Some(SetDir::Src),
        "dst" => Some(SetDir::Dst),
        _ => None,
    }
}

fn header_set(prefix: &str, n: &str, w: &mut Words) -> Option<HeaderSet> {
    let op = match n.strip_prefix(prefix)? {
        "set" => HeaderOp::Set,
        "inc" => HeaderOp::Inc,
        "dec" => HeaderOp::Dec,
        _ => return None,
    };
    Some(HeaderSet { op, value: w.value()? })
}

fn ipmark(n: &str, w: &mut Words) -> Option<IpmarkOpt> {
    Some(match n {
        "addr" => IpmarkOpt::Addr(set_dir(&w.value()?)?),
        "and-mask" => IpmarkOpt::AndMask(w.value()?),
        "or-mask" => IpmarkOpt::OrMask(w.value()?),
        "shift" => IpmarkOpt::Shift(w.value()?),
        _ => return None,
    })
}

fn nfqueue(n: &str, w: &mut Words) -> Option<NfqueueOpt> {
    Some(match n {
        "queue-num" => NfqueueOpt::Num(w.value()?),
        "queue-balance" => NfqueueOpt::Balance(w.value()?),
        "queue-bypass" => NfqueueOpt::Bypass,
        "queue-cpu-fanout" => NfqueueOpt::CpuFanout,
        _ => return None,
    })
}

fn account(w: &mut Words) -> Option<Target> {
    let addr = (w.option()? == "addr").then(|| w.value()).flatten()?;
    let table = (w.option()? == "tname").then(|| w.value()).flatten()?;
    Some(Target::Account { addr, table })
}

fn tproxy(w: &mut Words) -> Option<TproxyTarget> {
    let (mut port, mut ip, mut mark) = (None, None, None);
    each(w, |n, w| match n {
        "on-port" => put(&mut port, w.value()),
        "on-ip" => put(&mut ip, w.value()),
        "tproxy-mark" => put(&mut mark, w.value()),
        _ => None,
    })?;
    Some(TproxyTarget { port: port?, ip, mark })
}

/// The LOG flag of the option `n` (without `--`).
pub fn log_flag(n: &str) -> Option<LogFlag> {
    Some(match n {
        "log-tcp-sequence" => LogFlag::TcpSequence,
        "log-tcp-options" => LogFlag::TcpOptions,
        "log-ip-options" => LogFlag::IpOptions,
        "log-uid" => LogFlag::Uid,
        "log-macdecode" => LogFlag::MacDecode,
        _ => return None,
    })
}

/// The option (without `--`) of a LOG flag.
pub fn log_flag_name(f: LogFlag) -> &'static str {
    match f {
        LogFlag::TcpSequence => "log-tcp-sequence",
        LogFlag::TcpOptions => "log-tcp-options",
        LogFlag::IpOptions => "log-ip-options",
        LogFlag::Uid => "log-uid",
        LogFlag::MacDecode => "log-macdecode",
    }
}

/// The name of a set direction.
pub fn set_dir_name(d: SetDir) -> &'static str {
    match d {
        SetDir::Src => "src",
        SetDir::Dst => "dst",
    }
}

/// The name of a header change (`set`, `inc`, `dec`).
pub fn header_op_name(op: HeaderOp) -> &'static str {
    match op {
        HeaderOp::Set => "set",
        HeaderOp::Inc => "inc",
        HeaderOp::Dec => "dec",
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::emit::{format_rule, log_prefix, target_args};
    use crate::chains::heredoc::Quote;
    use crate::chains::{Chains, Jump, Rule, Table};
    use crate::family::Family;

    fn s(v: &str) -> String {
        v.to_string()
    }

    /// Every typed target: its name, its options as iptables text, and the
    /// typed value they read to. IPv4 and IPv6 values where the target
    /// takes an address.
    fn cases() -> Vec<(&'static str, &'static str, Target)> {
        use NatOpt::*;
        vec![
            ("ACCEPT", "", Target::Accept),
            ("DROP", "", Target::Drop),
            ("RETURN", "", Target::Return),
            ("QUEUE", "", Target::Queue),
            ("NOTRACK", "", Target::Notrack),
            ("TRACE", "", Target::Trace),
            ("REJECT", "", Target::Reject(None)),
            ("REJECT", "--reject-with tcp-reset", Target::Reject(Some(s("tcp-reset")))),
            ("REJECT", "--reject-with icmp6-adm-prohibited", Target::Reject(Some(s("icmp6-adm-prohibited")))),
            ("LOG", "", Target::Log(LogTarget::default())),
            ("LOG", "--log-level 6", Target::Log(LogTarget { level: Some(s("6")), ..Default::default() })),
            ("LOG", "--log-level info --log-prefix \"net-fw DROP \"", Target::Log(LogTarget { level: Some(s("info")), prefix: Some(s("net-fw DROP ")), ..Default::default() })),
            (
                "LOG",
                "--log-tcp-sequence --log-tcp-options --log-ip-options --log-uid --log-macdecode --log-level 4 --log-prefix \"a \"b\" $c\"",
                Target::Log(LogTarget { flags: vec![LogFlag::TcpSequence, LogFlag::TcpOptions, LogFlag::IpOptions, LogFlag::Uid, LogFlag::MacDecode], level: Some(s("4")), prefix: Some(s("a \"b\" $c")) }),
            ),
            ("LOG", "--log-prefix \"\"", Target::Log(LogTarget { prefix: Some(s("")), ..Default::default() })),
            ("NFLOG", "", Target::Nflog(NflogTarget::default())),
            (
                "NFLOG",
                "--nflog-group 1 --nflog-range 0 --nflog-threshold 1 --nflog-prefix \"fw DROP \"",
                Target::Nflog(NflogTarget { group: Some(s("1")), len: Some(NflogLen::Range(s("0"))), threshold: Some(s("1")), prefix: Some(s("fw DROP ")) }),
            ),
            ("NFLOG", "--nflog-group 2 --nflog-size 128", Target::Nflog(NflogTarget { group: Some(s("2")), len: Some(NflogLen::Size(s("128"))), ..Default::default() })),
            (
                "ULOG",
                "--ulog-nlgroup 1 --ulog-cprange 64 --ulog-qthreshold 10 --ulog-prefix \"x \"",
                Target::Ulog(UlogTarget { nlgroup: Some(s("1")), cprange: Some(s("64")), qthreshold: Some(s("10")), prefix: Some(s("x ")) }),
            ),
            ("ULOG", "", Target::Ulog(UlogTarget::default())),
            ("LOGMARK", "--log-level 6 --log-prefix \"fw:\"", Target::Logmark(LogmarkTarget { level: Some(s("6")), prefix: Some(s("fw:")) })),
            ("LOGMARK", "--log-level 6", Target::Logmark(LogmarkTarget { level: Some(s("6")), prefix: None })),
            ("AUDIT", "--type drop", Target::Audit(s("drop"))),
            ("AUDIT", "--type DROP", Target::Audit(s("DROP"))),
            ("MARK", "--set-mark 0x100/0xff00", Target::Mark(MarkSet::Set(s("0x100/0xff00")))),
            ("MARK", "--set-mark $MARK", Target::Mark(MarkSet::Set(s("$MARK")))),
            ("MARK", "--and-mark 0xfeffffff", Target::Mark(MarkSet::And(s("0xfeffffff")))),
            ("MARK", "--or-mark 0x1000000", Target::Mark(MarkSet::Or(s("0x1000000")))),
            ("MARK", "--xor-mark 0x1", Target::Mark(MarkSet::Xor(s("0x1")))),
            ("CONNMARK", "--set-mark 1/0xff", Target::Connmark(ConnmarkSet::Set(s("1/0xff")))),
            ("CONNMARK", "--save-mark --mask 0xff", Target::Connmark(ConnmarkSet::Save(Some(s("0xff"))))),
            ("CONNMARK", "--restore-mark --mask 0xff", Target::Connmark(ConnmarkSet::Restore(Some(s("0xff"))))),
            ("CONNMARK", "--save-mark", Target::Connmark(ConnmarkSet::Save(None))),
            ("CONNMARK", "--restore-mark", Target::Connmark(ConnmarkSet::Restore(None))),
            ("SNAT", "--to-source 192.0.2.1", Target::Snat(vec![To(s("192.0.2.1"))])),
            ("SNAT", "--to-source 2001:db8::1-2001:db8::9", Target::Snat(vec![To(s("2001:db8::1-2001:db8::9"))])),
            ("SNAT", "--to-source $SW_ETH0_ADDRESS:1024-2048", Target::Snat(vec![To(s("$SW_ETH0_ADDRESS:1024-2048"))])),
            ("SNAT", "--to-source 192.0.2.1 --persistent --random", Target::Snat(vec![To(s("192.0.2.1")), Persistent, Random])),
            ("SNAT", "--to-source [2001:db8::1]:1024-2048 --random-fully", Target::Snat(vec![To(s("[2001:db8::1]:1024-2048")), RandomFully])),
            ("DNAT", "--to-destination 192.168.1.3:80", Target::Dnat(vec![To(s("192.168.1.3:80"))])),
            ("DNAT", "--to-destination [2001:db8:1::3]:80", Target::Dnat(vec![To(s("[2001:db8:1::3]:80"))])),
            ("DNAT", "--to-destination :22", Target::Dnat(vec![To(s(":22"))])),
            ("MASQUERADE", "", Target::Masquerade(vec![])),
            ("MASQUERADE", "--to-ports 1024-2048", Target::Masquerade(vec![Ports(s("1024-2048"))])),
            ("MASQUERADE", "--random", Target::Masquerade(vec![Random])),
            ("REDIRECT", "", Target::Redirect(vec![])),
            ("REDIRECT", "--to-port 3128", Target::Redirect(vec![Ports(s("3128"))])),
            ("NETMAP", "--to 10.0.0.0/24", Target::Netmap(s("10.0.0.0/24"))),
            ("NETMAP", "--to 2001:db8:2::/64", Target::Netmap(s("2001:db8:2::/64"))),
            ("CT", "--notrack", Target::Ct(vec![CtOpt::Notrack])),
            ("CT", "--helper ftp-21 --expevents new", Target::Ct(vec![CtOpt::Helper(s("ftp-21")), CtOpt::ExpEvents(s("new"))])),
            ("CT", "--ctevents new,related --zone 1 --timeout tcp1", Target::Ct(vec![CtOpt::CtEvents(s("new,related")), CtOpt::Zone(s("1")), CtOpt::Timeout(s("tcp1"))])),
            ("CLASSIFY", "--set-class 1:10", Target::Classify(s("1:10"))),
            ("SET", "--add-set SW_DBL4 src --exist --timeout 3600", Target::Set(SetUpdate { add: true, name: s("SW_DBL4"), dirs: vec![SetDir::Src], opts: vec![SetUpdateOpt::Exist, SetUpdateOpt::Timeout(s("3600"))] })),
            ("SET", "--add-set bad6 src --timeout 60 --exist", Target::Set(SetUpdate { add: true, name: s("bad6"), dirs: vec![SetDir::Src], opts: vec![SetUpdateOpt::Timeout(s("60")), SetUpdateOpt::Exist] })),
            ("SET", "--del-set myset dst,src", Target::Set(SetUpdate { add: false, name: s("myset"), dirs: vec![SetDir::Dst, SetDir::Src], opts: vec![] })),
            ("ECN", "--ecn-tcp-remove", Target::EcnTcpRemove),
            ("CONNSECMARK", "--save", Target::Connsecmark(SecmarkCopy::Save)),
            ("CONNSECMARK", "--restore", Target::Connsecmark(SecmarkCopy::Restore)),
            ("SECMARK", "--selctx system_u:object_r:ssh_packet_t:s0", Target::Secmark(s("system_u:object_r:ssh_packet_t:s0"))),
            ("TTL", "--ttl-set 64", Target::Ttl(HeaderSet { op: HeaderOp::Set, value: s("64") })),
            ("TTL", "--ttl-inc 1", Target::Ttl(HeaderSet { op: HeaderOp::Inc, value: s("1") })),
            ("TTL", "--ttl-dec 2", Target::Ttl(HeaderSet { op: HeaderOp::Dec, value: s("2") })),
            ("HL", "--hl-set 64", Target::HopLimit(HeaderSet { op: HeaderOp::Set, value: s("64") })),
            ("HL", "--hl-dec 1", Target::HopLimit(HeaderSet { op: HeaderOp::Dec, value: s("1") })),
            ("DSCP", "--set-dscp 0x08", Target::Dscp(DscpSet::Value(s("0x08")))),
            ("DSCP", "--set-dscp-class EF", Target::Dscp(DscpSet::Class(s("EF")))),
            ("TOS", "--set-tos 0x10/0xff", Target::Tos(s("0x10/0xff"))),
            (
                "IPMARK",
                "--addr src --and-mask 0xff --or-mask 0x100 --shift 8",
                Target::Ipmark(vec![IpmarkOpt::Addr(SetDir::Src), IpmarkOpt::AndMask(s("0xff")), IpmarkOpt::OrMask(s("0x100")), IpmarkOpt::Shift(s("8"))]),
            ),
            ("IPMARK", "--addr dst", Target::Ipmark(vec![IpmarkOpt::Addr(SetDir::Dst)])),
            ("NFQUEUE", "--queue-num 1", Target::Nfqueue(vec![NfqueueOpt::Num(s("1"))])),
            ("NFQUEUE", "--queue-balance 0:3 --queue-bypass --queue-cpu-fanout", Target::Nfqueue(vec![NfqueueOpt::Balance(s("0:3")), NfqueueOpt::Bypass, NfqueueOpt::CpuFanout])),
            ("ACCOUNT", "--addr 192.168.1.0/24 --tname tbl", Target::Account { addr: s("192.168.1.0/24"), table: s("tbl") }),
            ("TPROXY", "--on-port 3128 --on-ip 127.0.0.1 --tproxy-mark 0x1/0x1", Target::Tproxy(TproxyTarget { port: s("3128"), ip: Some(s("127.0.0.1")), mark: Some(s("0x1/0x1")) })),
            ("TPROXY", "--on-port 3128 --on-ip ::1 --tproxy-mark 0x1/0x1", Target::Tproxy(TproxyTarget { port: s("3128"), ip: Some(s("::1")), mark: Some(s("0x1/0x1")) })),
            ("TPROXY", "--on-port 0", Target::Tproxy(TproxyTarget { port: s("0"), ip: None, mark: None })),
            ("TARPIT", "", Target::Tarpit(None)),
            ("TARPIT", "--tarpit", Target::Tarpit(Some(TarpitMode::Tarpit))),
            ("TARPIT", "--honeypot", Target::Tarpit(Some(TarpitMode::Honeypot))),
            ("TARPIT", "--reset", Target::Tarpit(Some(TarpitMode::Reset))),
            ("CHECKSUM", "--checksum-fill", Target::ChecksumFill),
            ("TCPMSS", "--clamp-mss-to-pmtu", Target::Tcpmss(MssSet::ClampToPmtu)),
            ("TCPMSS", "--set-mss 1400", Target::Tcpmss(MssSet::Set(s("1400")))),
            ("IMQ", "--todev 0", Target::Imq(s("0"))),
        ]
    }

    /// Each target reads to its typed value, is written back as it was, and
    /// is written so in a rule of each family.
    #[test]
    fn typed_targets_write_and_read_back() {
        let cases = cases();
        for name in TYPED_TARGETS {
            assert!(cases.iter().any(|(n, _, _)| *n == name), "no case for {}", name);
        }
        for family in [Family::Ipv4, Family::Ipv6] {
            let mut c = Chains::new(family, true);
            c.initialize_chain_table(true, true, true).unwrap();
            let f = c.new_standard_chain("fw-net").unwrap();
            for (name, opts, typed) in &cases {
                let t = Target::read(name, opts);
                assert_eq!(&t, typed, "{} {}", name, opts);
                assert_eq!(t.name(), *name);
                assert_eq!(target_args(&t), *opts, "{}", name);
                assert_eq!(t.has_options(), !opts.is_empty());
                assert_eq!(Target::of_text(format!("{} {}", name, opts).trim_end()), t);
                for j in [Jump::J, Jump::G] {
                    let r = Rule { jump: Some(j), target: t.clone(), ..Default::default() };
                    let flag = if j == Jump::G { 'g' } else { 'j' };
                    let text = format!("-A fw-net -{} {} {}", flag, name, opts);
                    assert_eq!(format_rule(c.get(f), &r, Quote::Raw), text.trim_end());
                    assert_eq!(format_rule(c.get(f), &r, Quote::Script), text.trim_end());
                }
                // through the chain table, as the builders add them
                if crate::chains::is_builtin_target(name) {
                    c.get_mut(f).complete = false;
                    let tgt = format!("{} {}", name, opts);
                    c.add_ijump(f, Jump::J, tgt.trim_end(), vec![]).unwrap();
                    assert_eq!(&c.get(f).rules.last().unwrap().target, typed);
                }
            }
        }
    }

    /// Option texts that stay text: other spacing or order, an option the
    /// typed form does not have or has once only, a missing value, an
    /// unquoted or unterminated log prefix, another spelling of an option.
    #[test]
    fn untyped_options_stay_text() {
        for (name, opts) in [
            ("ACCEPT", "--foo"),
            ("REJECT", "--reject-with"),
            ("REJECT", "--reject-with  tcp-reset"),
            ("REJECT", "--reject-with tcp-reset "),
            ("LOG", "--log-prefix \"x\" --log-level 6"),
            ("LOG", "--log-level 6 --log-level 7"),
            ("LOG", "--log-level 6 --log-prefix x"),
            ("LOG", "--log-level 6 --log-prefix \"x"),
            ("LOG", "--log-level 6  --log-prefix \"x\""),
            ("LOG", "--log-ip-options  --log-tcp-options --log-level 6"),
            ("LOG", "--log-level 6 --log-ip-options"),
            ("NFLOG", "--nflog-range 0 --nflog-group 1"),
            ("NFLOG", "--nflog-range 0 --nflog-size 1"),
            ("NFLOG", "--nflog-group"),
            ("ULOG", "--ulog-prefix \"x\" --ulog-nlgroup 1"),
            ("LOGMARK", "--log-nfmask 0xff"),
            ("AUDIT", ""),
            ("AUDIT", "--type drop --type accept"),
            ("MARK", ""),
            ("MARK", "--set-xmark 0x1/0x1"),
            ("MARK", "--set-mark 1 --and-mark 2"),
            ("CONNMARK", "--save-mark --nfmask 0xff --ctmask 0xff"),
            ("CONNMARK", "--set-mark 1 --mask 0xff"),
            ("SNAT", ""),
            ("SNAT", "--to-ports 80"),
            ("SNAT", "--to-source $SW_ETH0_ADDRESS  --persistent"),
            ("DNAT", "--to-source 1.2.3.4"),
            ("MASQUERADE", "--to-port 80"),
            ("REDIRECT", "--to-ports 80"),
            ("NETMAP", "--to"),
            ("CT", ""),
            ("CT", "--helper"),
            ("SET", "--add-set x"),
            ("SET", "--add-set x src,both"),
            ("SET", "--add-set x src --map-set y src"),
            ("ECN", "--ecn-tcp-cwr"),
            ("ECN", ""),
            ("CONNSECMARK", "--save --restore"),
            ("TTL", "--ttl-mul 2"),
            ("HL", "--ttl-set 2"),
            ("DSCP", "--set-dscp"),
            ("TOS", "--and-tos 0x1"),
            ("IPMARK", "--addr both"),
            ("NFQUEUE", "--queue-num"),
            ("ACCOUNT", "--tname t --addr 1.2.3.4/24"),
            ("TPROXY", "--on-ip 1.2.3.4 --on-port 1"),
            ("TPROXY", "--tproxy-mark 1"),
            ("TARPIT", "--tarpit --reset"),
            ("CHECKSUM", ""),
            ("TCPMSS", "--set-mss"),
            ("IMQ", ""),
            ("CHAOS", "--delude"),
            ("CLUSTERIP", ""),
        ] {
            assert_eq!(Target::read(name, opts), Target::Text { name: s(name), opts: s(opts) }, "{} {}", name, opts);
            let r = Rule { jump: Some(Jump::J), target: Target::read(name, opts), ..Default::default() };
            let mut c = Chains::new(Family::Ipv4, true);
            c.initialize_chain_table(true, true, true).unwrap();
            let f = c.new_standard_chain("fw-net").unwrap();
            let text = if opts.is_empty() { format!("-A fw-net -j {}", name) } else { format!("-A fw-net -j {} {}", name, opts) };
            assert_eq!(format_rule(c.get(f), &r, Quote::Script), text);
        }
    }

    /// Chains and other names without options; no target.
    #[test]
    fn chains_and_no_target() {
        assert_eq!(Target::read("", ""), Target::None);
        assert!(Target::None.is_empty() && !Target::None.has_options());
        assert_eq!(Target::read("", "x"), Target::Text { name: s(""), opts: s("x") });
        assert!(Target::read("", "x").is_empty());
        for name in ["net-fw", "~log0", "sticky", "A_DROP", "MINIUPNPD-POSTROUTING"] {
            assert_eq!(Target::read(name, ""), Target::Chain(s(name)));
            assert_eq!(Target::of_text(name).name(), name);
        }
        // a chain with options (iptables text) stays text
        assert_eq!(Target::read("net-fw", "--x"), Target::Text { name: s("net-fw"), opts: s("--x") });
        // the options start after the spaces that follow the name
        assert_eq!(Target::of_text("MARK  --set-mark 1"), Target::Mark(MarkSet::Set(s("1"))));
        assert_eq!(Target::of_text("MARK --set-mark 1 "), Target::Text { name: s("MARK"), opts: s("--set-mark 1 ") });
    }

    /// A renamed target keeps its options exactly.
    #[test]
    fn renamed_keeps_options() {
        assert_eq!(Target::read("net-fw", "").renamed("ACCEPT"), Target::Accept);
        assert_eq!(Target::read("net-fw", "").renamed("~comb0"), Target::Chain(s("~comb0")));
        assert_eq!(Target::read("net-fw", "--x").renamed("ACCEPT"), Target::Text { name: s("ACCEPT"), opts: s("--x") });
        assert_eq!(Target::read("x", "--set-mark 1").renamed("MARK"), Target::Mark(MarkSet::Set(s("1"))));
    }

    /// Targets compare as their texts do: equal exactly when name and
    /// options are the same text.
    #[test]
    fn equal_targets_are_equal_texts() {
        let mut all: Vec<(String, String)> = cases().iter().map(|(n, o, _)| (s(n), s(o))).collect();
        all.extend([("LOG", "--log-prefix \"x\" --log-level 6"), ("net-fw", ""), ("net-fw", "--x"), ("CHAOS", ""), ("", ""), ("", "x")].map(|(n, o)| (s(n), s(o))));
        for (n1, o1) in &all {
            for (n2, o2) in &all {
                assert_eq!(Target::read(n1, o1) == Target::read(n2, o2), (n1, o1) == (n2, o2), "{} {} / {} {}", n1, o1, n2, o2);
            }
        }
    }

    /// A log prefix built from the configuration is written literally for
    /// the script; one given as iptables text is written as it is. Both
    /// for typed log targets and for log text that is not typed.
    #[test]
    fn log_prefix_quoting() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        for (target, written) in [
            ("LOG --log-level 6 --log-prefix \"a\"$b \"", "LOG --log-level 6 --log-prefix \"a\\\\\"\\$b \""),
            ("NFLOG --nflog-group 1 --nflog-prefix \"a\"$b \"", "NFLOG --nflog-group 1 --nflog-prefix \"a\\\\\"\\$b \""),
            ("LOGMARK --log-level 6 --log-prefix \"a\"$b \"", "LOGMARK --log-level 6 --log-prefix \"a\\\\\"\\$b \""),
            ("ULOG --ulog-prefix \"a\"$b \"", "ULOG --ulog-prefix \"a\\\\\"\\$b \""),
            // not typed (the level is written twice): the prefix is found in the text
            ("LOG --log-level 6 --log-level 6 --log-prefix \"a\"$b \"", "LOG --log-level 6 --log-level 6 --log-prefix \"a\\\\\"\\$b \""),
        ] {
            let mut r = Rule { jump: Some(Jump::J), target: Target::of_text(target), ..Default::default() };
            assert_eq!(log_prefix(&r), None);
            assert_eq!(format_rule(c.get(f), &r, Quote::Script), format!("-A INPUT -j {}", target));
            r.logprefix = true;
            assert_eq!(log_prefix(&r), Some("a\"$b "), "{}", target);
            assert_eq!(format_rule(c.get(f), &r, Quote::Raw), format!("-A INPUT -j {}", target));
            assert_eq!(format_rule(c.get(f), &r, Quote::Script), format!("-A INPUT -j {}", written));
        }
    }

    /// The log rules of the chain table get typed targets, with the
    /// prefix from LOGFORMAT.
    #[test]
    fn log_rules_are_typed() {
        use crate::chains::logging::{LogCfg, LogRule};
        use crate::diag::{Diag, Here};
        let mut c = Chains::new(Family::Ipv6, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.log = LogCfg { logformat: "%s %s ".into(), ..Default::default() };
        let f = c.find(Table::Filter, "INPUT").unwrap();
        for (level, target) in [
            ("6", Target::Log(LogTarget { level: Some(s("6")), prefix: Some(s("INPUT DROP ")), ..Default::default() })),
            ("6(--log-uid,--log-ip-options)", Target::Log(LogTarget { flags: vec![LogFlag::Uid, LogFlag::IpOptions], level: Some(s("6")), prefix: Some(s("INPUT DROP ")) })),
            ("NFLOG --nflog-group 1 --nflog-range 0", Target::Nflog(NflogTarget { group: Some(s("1")), len: Some(NflogLen::Range(s("0"))), threshold: None, prefix: Some(s("INPUT DROP ")) })),
            ("LOGMARK --log-level 6", Target::Logmark(LogmarkTarget { level: Some(s("6")), prefix: Some(s("INPUT DROP ")) })),
        ] {
            c.log_irule_limit(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogRule::new(level, "INPUT", "DROP", ""), vec![]).unwrap();
            let r = c.get(f).rules.last().unwrap();
            assert_eq!(r.target, target, "{}", level);
            assert!(r.logprefix);
        }
        // without LOGFORMAT: no prefix
        c.log.logformat.clear();
        c.log_irule_limit(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogRule::new("4", "INPUT", "DROP", ""), vec![]).unwrap();
        let r = c.get(f).rules.last().unwrap();
        assert_eq!(r.target, Target::Log(LogTarget { level: Some(s("4")), ..Default::default() }));
        assert!(!r.logprefix);
    }
}

#[cfg(test)]
#[path = "targets_corpus_tests.rs"]
mod corpus_tests;
