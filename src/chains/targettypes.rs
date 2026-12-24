// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The target of a rule, typed: what the rule does with a packet that
//! matches, not how a back end writes it.
//!
//! As with the typed matches ([`super::matchtypes`]), values that come from
//! the configuration (addresses, ports, marks, names, log levels) are kept
//! as written: they may be shell variables that the script expands when it
//! runs (`$SW_ETH0_ADDRESS`), and a writer gives them back unchanged.
//! Options that a target may take more than once, or in any order, are kept
//! in the order they were given.
//!
//! [`Target::read`] gives the typed form of a target and its options only
//! when the iptables writer gives back the same text; any other text stays
//! [`Target::Text`], so a rule's target is a function of its text and two
//! targets are equal exactly when their texts are.

use super::matchtypes::SetDir;

/// The target of a rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum Target {
    /// No target: the rule only matches (and counts).
    #[default]
    None,
    /// A chain, or a target that takes no options and is not one of the
    /// targets below (a user builtin, a chain made outside the compiler).
    Chain(String),
    /// Accept the packet.
    Accept,
    /// Drop the packet.
    Drop,
    /// Return to the calling chain.
    Return,
    /// Pass the packet to user space (queue 0).
    Queue,
    /// Do not track the connection.
    Notrack,
    /// Trace the packet through the ruleset.
    Trace,
    /// Reject the packet, with the given reply when there is one (a reply
    /// type as written: `tcp-reset`, `icmp-host-prohibited`, ...).
    Reject(Option<String>),
    /// Log the packet to the kernel log.
    Log(LogTarget),
    /// Log the packet through netlink (nfnetlink_log).
    Nflog(NflogTarget),
    /// Log the packet through the old netlink logging (ULOG).
    Ulog(UlogTarget),
    /// Log the packet with its marks.
    Logmark(LogmarkTarget),
    /// Write an audit record of the given type (as written: `drop`,
    /// `accept`, `reject`).
    Audit(String),
    /// Change the packet mark.
    Mark(MarkSet),
    /// Change the connection mark, or copy between the packet and the
    /// connection mark.
    Connmark(ConnmarkSet),
    /// Source NAT.
    Snat(Vec<NatOpt>),
    /// Destination NAT.
    Dnat(Vec<NatOpt>),
    /// Source NAT to the address of the outgoing interface.
    Masquerade(Vec<NatOpt>),
    /// Destination NAT to the local machine.
    Redirect(Vec<NatOpt>),
    /// Map the network part of the address to the given network (as written).
    Netmap(String),
    /// Connection tracking settings for the connection.
    Ct(Vec<CtOpt>),
    /// Set the traffic control class (`major:minor`, as written).
    Classify(String),
    /// Add the packet's addresses or ports to a set, or delete them.
    Set(SetUpdate),
    /// Clear the ECN bits of the TCP header.
    EcnTcpRemove,
    /// Copy the security mark between the packet and the connection.
    Connsecmark(SecmarkCopy),
    /// Set the packet's security context (as written).
    Secmark(String),
    /// Change the IPv4 time to live.
    Ttl(HeaderSet),
    /// Change the IPv6 hop limit.
    HopLimit(HeaderSet),
    /// Set the DSCP field.
    Dscp(DscpSet),
    /// Change the TOS field: `value/mask` as written.
    Tos(String),
    /// Set the packet mark from an address of the packet.
    Ipmark(Vec<IpmarkOpt>),
    /// Pass the packet to a user-space queue.
    Nfqueue(Vec<NfqueueOpt>),
    /// Account the packet in a table of per-address counters.
    Account { addr: String, table: String },
    /// Divert the packet to a local socket without changing it.
    Tproxy(TproxyTarget),
    /// Hold a TCP connection open (or answer it) without resources.
    Tarpit(Option<TarpitMode>),
    /// Fill in the checksum of the packet.
    ChecksumFill,
    /// Change the TCP MSS option.
    Tcpmss(MssSet),
    /// Send the packet through an IMQ device (number as written).
    Imq(String),
    /// A target with options that the compiler does not type, or that are
    /// not written as the typed form writes them: the name and the options
    /// as the configuration gives them.
    Text { name: String, opts: String },
}

/// A LOG option that adds a part of the packet to the log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFlag {
    TcpSequence,
    TcpOptions,
    IpOptions,
    Uid,
    MacDecode,
}

/// [`Target::Log`]: the flags in order, then the level, then the prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct LogTarget {
    pub flags: Vec<LogFlag>,
    /// The log level as written (`6`, `info`, ...).
    pub level: Option<String>,
    /// The log prefix text.
    pub prefix: Option<String>,
}

/// How many bytes of the packet [`Target::Nflog`] copies, as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NflogLen {
    /// The older option, which the kernel ignores (`--nflog-range`).
    Range(String),
    /// The option that limits the copy (`--nflog-size`).
    Size(String),
}

/// [`Target::Nflog`]: group, length, threshold, prefix, in that order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NflogTarget {
    pub group: Option<String>,
    pub len: Option<NflogLen>,
    pub threshold: Option<String>,
    pub prefix: Option<String>,
}

/// [`Target::Ulog`]: netlink group, copy range, queue threshold, prefix, in
/// that order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct UlogTarget {
    pub nlgroup: Option<String>,
    pub cprange: Option<String>,
    pub qthreshold: Option<String>,
    pub prefix: Option<String>,
}

/// [`Target::Logmark`]: level, then prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct LogmarkTarget {
    pub level: Option<String>,
    pub prefix: Option<String>,
}

/// A change of the packet mark ([`Target::Mark`]); values as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MarkSet {
    /// Set the mark (or the bits of the mask, `value/mask`).
    Set(String),
    /// AND the mark with the value.
    And(String),
    /// OR the mark with the value.
    Or(String),
    /// XOR the mark with the value.
    Xor(String),
}

/// What [`Target::Connmark`] does; values as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnmarkSet {
    /// Set the connection mark (`value` or `value/mask`).
    Set(String),
    /// Copy the packet mark to the connection mark (the bits of the mask
    /// when given).
    Save(Option<String>),
    /// Copy the connection mark to the packet mark (the bits of the mask
    /// when given).
    Restore(Option<String>),
}

/// One option of a NAT target ([`Target::Snat`], [`Target::Dnat`],
/// [`Target::Masquerade`], [`Target::Redirect`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NatOpt {
    /// The new address, address range and ports, as written
    /// (`1.2.3.4`, `$SW_ETH0_ADDRESS:1024-2048`, `[2001:db8::1]:80`, `:22`).
    To(String),
    /// The new ports (`80`, `1024-2048`), as written.
    Ports(String),
    /// Randomize the source port.
    Random,
    /// Fully randomize the source port.
    RandomFully,
    /// Give a client the same address for each connection.
    Persistent,
}

/// One option of [`Target::Ct`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CtOpt {
    /// Do not track the connection.
    Notrack,
    /// Assign the connection tracking helper (name as written).
    Helper(String),
    /// Report only these connection events (list as written).
    CtEvents(String),
    /// Report only these expectation events (list as written).
    ExpEvents(String),
    /// Put the connection in a conntrack zone (as written).
    Zone(String),
    /// Use the timeout policy (name as written).
    Timeout(String),
}

/// [`Target::Set`]: add to or delete from the set `name` the packet's
/// fields in `dirs` order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SetUpdate {
    pub add: bool,
    pub name: String,
    pub dirs: Vec<SetDir>,
    pub opts: Vec<SetUpdateOpt>,
}

/// An option of [`SetUpdate`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SetUpdateOpt {
    /// Adding an element already in the set is not an error (and resets
    /// its timeout).
    Exist,
    /// The timeout of the added element, in seconds, as written.
    Timeout(String),
}

/// The direction of [`Target::Connsecmark`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecmarkCopy {
    /// Packet to connection.
    Save,
    /// Connection to packet.
    Restore,
}

/// A change of a header field ([`Target::Ttl`], [`Target::HopLimit`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeaderSet {
    pub op: HeaderOp,
    /// The value as written.
    pub value: String,
}

/// How [`HeaderSet`] changes the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderOp {
    Set,
    Inc,
    Dec,
}

/// [`Target::Dscp`]: a value, or a class name; as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DscpSet {
    Value(String),
    Class(String),
}

/// One option of [`Target::Ipmark`]; values as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpmarkOpt {
    /// The address the mark is taken from.
    Addr(SetDir),
    AndMask(String),
    OrMask(String),
    Shift(String),
}

/// One option of [`Target::Nfqueue`]; values as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NfqueueOpt {
    /// The queue number.
    Num(String),
    /// Balance over the queues `first:last`.
    Balance(String),
    /// Accept the packet when no program listens on the queue.
    Bypass,
    /// Choose the queue by the CPU.
    CpuFanout,
}

/// [`Target::Tproxy`]: port, address, mark, in that order; as written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TproxyTarget {
    pub port: String,
    pub ip: Option<String>,
    /// `value/mask`.
    pub mark: Option<String>,
}

/// The mode of [`Target::Tarpit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TarpitMode {
    Tarpit,
    Honeypot,
    Reset,
}

/// [`Target::Tcpmss`]: clamp to the path MTU, or set a value (as written).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MssSet {
    ClampToPmtu,
    Set(String),
}

impl Target {
    /// The target of a rule: the target `name` with the options `opts`, as
    /// iptables text. Typed when the iptables writer gives back the same
    /// name and options; [`Target::Text`] otherwise.
    pub fn read(name: &str, opts: &str) -> Target {
        if name.is_empty() && opts.is_empty() {
            return Target::None;
        }
        match super::targetargs::read(name, opts) {
            Some(t) if t.name() == name && super::emit::target_args(&t) == opts => t,
            _ if opts.is_empty() && !name.is_empty() && !super::is_builtin_target(name) && !super::targetargs::TYPED_TARGETS.contains(&name) => Target::Chain(name.to_string()),
            _ => Target::Text { name: name.to_string(), opts: opts.to_string() },
        }
    }

    /// The target of `text`: its first word is the name, the rest (after
    /// the spaces that follow the name) the options.
    pub fn of_text(text: &str) -> Target {
        match text.split_once(' ') {
            Some((t, o)) => Target::read(t, o.trim_start()),
            None => Target::read(text, ""),
        }
    }

    /// The same target and options, under the name `name` (a chain that
    /// was renamed).
    pub fn renamed(&self, name: &str) -> Target {
        Target::read(name, &super::emit::target_args(self))
    }

    /// The name of the target: the chain, or the iptables name of a
    /// builtin target; empty for [`Target::None`].
    pub fn name(&self) -> &str {
        match self {
            Target::None => "",
            Target::Chain(n) => n,
            Target::Text { name, .. } => name,
            Target::Accept => "ACCEPT",
            Target::Drop => "DROP",
            Target::Return => "RETURN",
            Target::Queue => "QUEUE",
            Target::Notrack => "NOTRACK",
            Target::Trace => "TRACE",
            Target::Reject(_) => "REJECT",
            Target::Log(_) => "LOG",
            Target::Nflog(_) => "NFLOG",
            Target::Ulog(_) => "ULOG",
            Target::Logmark(_) => "LOGMARK",
            Target::Audit(_) => "AUDIT",
            Target::Mark(_) => "MARK",
            Target::Connmark(_) => "CONNMARK",
            Target::Snat(_) => "SNAT",
            Target::Dnat(_) => "DNAT",
            Target::Masquerade(_) => "MASQUERADE",
            Target::Redirect(_) => "REDIRECT",
            Target::Netmap(_) => "NETMAP",
            Target::Ct(_) => "CT",
            Target::Classify(_) => "CLASSIFY",
            Target::Set(_) => "SET",
            Target::EcnTcpRemove => "ECN",
            Target::Connsecmark(_) => "CONNSECMARK",
            Target::Secmark(_) => "SECMARK",
            Target::Ttl(_) => "TTL",
            Target::HopLimit(_) => "HL",
            Target::Dscp(_) => "DSCP",
            Target::Tos(_) => "TOS",
            Target::Ipmark(_) => "IPMARK",
            Target::Nfqueue(_) => "NFQUEUE",
            Target::Account { .. } => "ACCOUNT",
            Target::Tproxy(_) => "TPROXY",
            Target::Tarpit(_) => "TARPIT",
            Target::ChecksumFill => "CHECKSUM",
            Target::Tcpmss(_) => "TCPMSS",
            Target::Imq(_) => "IMQ",
        }
    }

    /// No target name (the rule only matches).
    pub fn is_empty(&self) -> bool {
        self.name().is_empty()
    }

    /// The target has options.
    pub fn has_options(&self) -> bool {
        !super::emit::target_args(self).is_empty()
    }

    /// The log prefix of a log target, when it has one.
    pub fn log_prefix(&self) -> Option<&str> {
        match self {
            Target::Log(LogTarget { prefix, .. }) | Target::Nflog(NflogTarget { prefix, .. }) | Target::Ulog(UlogTarget { prefix, .. }) | Target::Logmark(LogmarkTarget { prefix, .. }) => prefix.as_deref(),
            _ => None,
        }
    }
}
