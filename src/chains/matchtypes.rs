// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The values of the typed matches in [`super::Match`]: what a match tests,
//! not how a back end writes it.
//!
//! Values that come from the configuration (numbers, names, addresses, port
//! lists, connection states) are kept as written: they may be shell
//! variables that the script expands when it runs (`$SW_ETH0_ADDRESS`), and
//! a writer gives them back unchanged. The tests of a match are kept in the
//! order they were given; a match may test the same thing more than once.

/// A connection tracking field tested by [`super::Match::Conntrack`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CtField {
    /// The connection state (`NEW`, `ESTABLISHED`, ...).
    State,
    /// The connection status (`EXPECTED`, `SEEN_REPLY`, ...).
    Status,
    /// The layer 4 protocol.
    Proto,
    /// The source address of the original direction.
    OrigSrc,
    /// The destination address of the original direction.
    OrigDst,
    /// The source address of the reply direction.
    ReplSrc,
    /// The destination address of the reply direction.
    ReplDst,
    /// The source port of the original direction.
    OrigSrcPort,
    /// The destination port of the original direction.
    OrigDstPort,
    /// The source port of the reply direction.
    ReplSrcPort,
    /// The destination port of the reply direction.
    ReplDstPort,
    /// The remaining lifetime in seconds.
    Expire,
    /// The direction of the packet (`ORIGINAL` or `REPLY`).
    Dir,
    /// An option that the connection tracking match does not have, as the
    /// configuration's text gives it.
    Other(String),
}

impl CtField {
    /// Every field but [`CtField::Other`].
    pub const KNOWN: [CtField; 13] = [
        CtField::State,
        CtField::Status,
        CtField::Proto,
        CtField::OrigSrc,
        CtField::OrigDst,
        CtField::ReplSrc,
        CtField::ReplDst,
        CtField::OrigSrcPort,
        CtField::OrigDstPort,
        CtField::ReplSrcPort,
        CtField::ReplDstPort,
        CtField::Expire,
        CtField::Dir,
    ];
}

/// Whose mark a [`super::Match::Mark`] tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MarkOf {
    /// The packet mark.
    Packet,
    /// The connection mark.
    Conn,
}

/// One mark test: the mark, masked with `mask` when given, equals `value`.
/// The TOS and realm tests have the same form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MarkTest {
    pub invert: bool,
    pub value: String,
    pub mask: Option<String>,
}

/// Which ports a [`PortList`] tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortDir {
    Src,
    Dst,
    /// The source or the destination port.
    Either,
}

/// One port list test of a [`super::Match::Multiport`]: the port is one of
/// `ports`, a comma list of ports and `low:high` ranges.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortList {
    pub invert: bool,
    pub dir: PortDir,
    pub ports: String,
}

/// One test of a [`super::Match::Multiport`]: a port list, or a test of
/// the TCP header that the rule gives after the port list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MultiportOpt {
    Ports(PortList),
    Tcp(TcpOpt),
}

/// A TCP flag, or all or none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TcpFlag {
    Fin,
    Syn,
    Rst,
    Psh,
    Ack,
    Urg,
    All,
    None,
}

/// One test of the TCP header ([`super::Match::Tcp`], and the tests a rule
/// gives after its protocol or ports, see [`super::Match::Header`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TcpOpt {
    /// SYN is set and ACK, RST and FIN are clear (a connection request).
    Syn { invert: bool },
    /// Of the flags in `mask`, exactly those in `set` are set.
    Flags { invert: bool, mask: Vec<TcpFlag>, set: Vec<TcpFlag> },
    /// The TCP option of kind `kind` is present.
    Option { invert: bool, kind: String },
    /// The source ([`PortDir::Src`]) or destination port is in `ports` (a
    /// port or a `low:high` range).
    Port { invert: bool, dir: PortDir, ports: String },
}

/// A test that a value equals, or for an inverted test differs from,
/// `value` (as written: a number, a name, a range).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueTest {
    pub invert: bool,
    pub value: String,
}

/// An address type (the routing table's type of an address).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddrKind {
    Unspec,
    Unicast,
    Local,
    Broadcast,
    Anycast,
    Multicast,
    Blackhole,
    Unreachable,
    Prohibit,
    Throw,
    Nat,
    Xresolve,
}

impl AddrKind {
    /// Every address type.
    pub const ALL: [AddrKind; 12] = [
        AddrKind::Unspec,
        AddrKind::Unicast,
        AddrKind::Local,
        AddrKind::Broadcast,
        AddrKind::Anycast,
        AddrKind::Multicast,
        AddrKind::Blackhole,
        AddrKind::Unreachable,
        AddrKind::Prohibit,
        AddrKind::Throw,
        AddrKind::Nat,
        AddrKind::Xresolve,
    ];
}

/// Which address an [`AddrTypeOpt::Type`] tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddrSide {
    Src,
    Dst,
}

/// One test of a [`super::Match::AddrType`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AddrTypeOpt {
    /// The address is of one of `kinds`.
    Type { invert: bool, side: AddrSide, kinds: Vec<AddrKind> },
    /// Look the address up for the incoming interface only.
    LimitIfaceIn,
    /// Look the address up for the outgoing interface only.
    LimitIfaceOut,
}

/// The direction of the IPsec policy test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyDir {
    /// The policy used for decapsulation.
    In,
    /// The policy that will be used for encapsulation.
    Out,
}

/// The policy the packet is subject to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyKind {
    /// No IPsec policy.
    None,
    /// An IPsec policy.
    Ipsec,
}

/// A field of an IPsec policy element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpsecField {
    Reqid,
    Spi,
    /// `ah`, `esp` or `ipcomp`.
    Proto,
    /// `tunnel` or `transport`.
    Mode,
    TunnelSrc,
    TunnelDst,
}

/// One test of a [`super::Match::Policy`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyOpt {
    Dir(PolicyDir),
    Pol(PolicyKind),
    /// The policy must match exactly, element by element.
    Strict,
    /// Start the next element of a strict policy.
    Next,
    /// A field of the current element equals `value`.
    Elem { invert: bool, field: IpsecField, value: String },
}

/// Which address or port of the packet a set element is compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetDir {
    Src,
    Dst,
}

/// The counter a [`SetOpt::Counter`] compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetCounter {
    Packets,
    Bytes,
}

/// A comparison of a counter with a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cmp {
    Eq,
    Lt,
    Gt,
}

/// One test or option of a [`super::Match::Set`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SetOpt {
    /// The packet is in the set `name`, its fields taken in `dirs` order.
    Member { invert: bool, name: String, dirs: Vec<SetDir> },
    /// A `nomatch` element of the set gives a match.
    ReturnNomatch,
    /// Matching does not update the element's counters.
    NoUpdateCounters,
    /// Matching does not update the counters of the member sets.
    NoUpdateSubcounters,
    /// The element's counter compares as `cmp` with `value`.
    Counter { invert: bool, counter: SetCounter, cmp: Cmp, value: String },
}

/// What a [`super::Match::Recent`] does with its address list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecentCmd {
    /// Add the address (always matches).
    Set,
    /// The address is in the list.
    Check,
    /// The address is in the list; refresh its time stamp.
    Update,
    /// The address is in the list; remove it.
    Remove,
}

/// One option of a [`super::Match::Recent`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RecentOpt {
    /// The list's name.
    Name(String),
    Cmd { invert: bool, cmd: RecentCmd },
    /// Only entries seen in the last `n` seconds.
    Seconds(String),
    /// Purge entries older than `Seconds`.
    Reap,
    /// Only entries seen at least `n` times.
    Hitcount(String),
    /// The TTL must also be the one recorded.
    Rttl,
    /// The list holds source addresses.
    Rsource,
    /// The list holds destination addresses.
    Rdest,
    /// The netmask applied to the address.
    Mask(String),
}

/// A packet rate: `count` per `per` (a second when not given). `per` is
/// kept as written; [`Rate::unit`] reads it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rate {
    pub count: String,
    pub per: Option<String>,
}

/// The time unit of a [`Rate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateUnit {
    Second,
    Minute,
    Hour,
    Day,
}

impl Rate {
    /// The time unit (`sec`, `s`, `second` are all a second).
    pub fn unit(&self) -> RateUnit {
        match self.per.as_deref().and_then(|p| p.chars().next()) {
            Some('m') => RateUnit::Minute,
            Some('h') => RateUnit::Hour,
            Some('d') => RateUnit::Day,
            _ => RateUnit::Second,
        }
    }
}

/// The fields a hashlimit bucket is kept per.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashMode {
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
}

/// One option of a [`super::Match::HashLimit`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HashLimitOpt {
    /// Match while the bucket's rate is at most this.
    Upto(Rate),
    /// Match while the bucket's rate is above this.
    Above(Rate),
    Burst(String),
    /// The name of the hash table.
    Name(String),
    Mode(Vec<HashMode>),
    /// The source prefix length the buckets are kept per.
    SrcMask(String),
    /// The destination prefix length the buckets are kept per.
    DstMask(String),
    HtableSize(String),
    HtableMax(String),
    /// Milliseconds after which an idle bucket expires.
    HtableExpire(String),
    HtableGcInterval(String),
}

/// One option of a [`super::Match::Limit`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LimitOpt {
    Rate(Rate),
    Burst(String),
}

/// One test of a connection tracking match with several options
/// ([`super::Match::CtTests`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CtTest {
    pub field: CtField,
    pub invert: bool,
    pub value: String,
}

/// A flag of a network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IfaceFlag {
    Up,
    Broadcast,
    Loopback,
    PointToPoint,
    Running,
    NoArp,
    Arp,
    Promisc,
    Multicast,
    Dynamic,
    LowerUp,
    Dormant,
}

/// One option of a [`super::Match::Iface`]: which interface, and the
/// flags it must have.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IfaceOpt {
    /// The interface named `name`.
    Name(String),
    /// The interface the packet came in on.
    DevIn,
    /// The interface the packet goes out on.
    DevOut,
    /// The interface has (or, inverted, lacks) the flag.
    Flag { invert: bool, flag: IfaceFlag },
}

/// One option of a [`super::Match::ConnLimit`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnLimitOpt {
    /// At most `n` connections (inverted: more than `n`).
    Upto(ValueTest),
    /// More than `n` connections (inverted: at most `n`).
    Above(ValueTest),
    /// The prefix length that groups the addresses.
    Mask(String),
    /// Count connections per source address.
    SAddr,
    /// Count connections per destination address.
    DAddr,
}

/// One option of a [`super::Match::Time`]. Times and dates are kept as
/// written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TimeOpt {
    DateStart(String),
    DateStop(String),
    TimeStart(String),
    TimeStop(String),
    /// Days of the month, a comma list.
    MonthDays(ValueTest),
    /// Days of the week, a comma list of names or numbers (1 is Monday).
    WeekDays(ValueTest),
    /// A time range that passes midnight is one range.
    Contiguous,
    /// The times are in the kernel's time zone.
    KernelTz,
    /// The times are UTC.
    Utc,
    /// The times are local time.
    LocalTz,
}

/// One option of a [`super::Match::Owner`] (locally generated packets).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnerOpt {
    /// The socket's user, a number, a `low-high` range or a name.
    Uid(ValueTest),
    /// The socket's group.
    Gid(ValueTest),
    /// The packet has a socket.
    SocketExists { invert: bool },
    /// The group test also takes the supplementary groups.
    SupplGroups,
}

/// The direction a [`super::Match::ConnBytes`] counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnBytesDir {
    Original,
    Reply,
    Both,
}

/// What a [`super::Match::ConnBytes`] counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnBytesMode {
    Packets,
    Bytes,
    /// The average packet size.
    AvgPkt,
}

/// One option of a [`super::Match::ConnBytes`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnBytesOpt {
    /// The count is in `from:to` (`to` may be empty: no upper bound).
    Range(ValueTest),
    Dir(ConnBytesDir),
    Mode(ConnBytesMode),
}

/// One option of a [`super::Match::Ipv6Header`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ipv6HeaderOpt {
    /// The packet has exactly the extension headers of the comma list
    /// (with [`Ipv6HeaderOpt::Soft`], at least all of them).
    Header(ValueTest),
    Soft,
}

/// How a [`super::Match::Statistic`] picks packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatisticMode {
    Random,
    /// Every n-th packet.
    Nth,
}

/// One option of a [`super::Match::Statistic`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StatisticOpt {
    Mode(StatisticMode),
    /// The probability of a match, between 0 and 1.
    Probability(ValueTest),
    /// Match every n-th packet.
    Every(ValueTest),
    /// The counter's initial value.
    Packet(String),
}

/// One option of a [`super::Match::Dscp`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DscpOpt {
    /// The DSCP value, a number.
    Value(ValueTest),
    /// A DiffServ class name (`EF`, `AF11`, ...).
    Class(ValueTest),
}

/// One option of a [`super::Match::Physdev`] (bridge ports).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PhysdevOpt {
    /// The bridge port the packet came in on.
    In(ValueTest),
    /// The bridge port the packet goes out on.
    Out(ValueTest),
    /// The packet came in on a bridge port.
    IsIn { invert: bool },
    /// The packet goes out on a bridge port.
    IsOut { invert: bool },
    /// The packet is bridged (not routed).
    IsBridged { invert: bool },
}

/// One option of a [`super::Match::IpRange`]: the address is in the range
/// `low-high` (as written).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpRangeOpt {
    Src(ValueTest),
    Dst(ValueTest),
}

/// One option of a [`super::Match::GeoIp`]: the address is in one of the
/// countries of the comma list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GeoIpOpt {
    Src(ValueTest),
    Dst(ValueTest),
}

/// One option of a [`super::Match::Socket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocketOpt {
    /// The socket is transparent.
    Transparent,
    /// Do not look up sockets bound to the wildcard address.
    NoWildcard,
    /// Set the packet mark from the socket's mark.
    RestoreSkmark,
}

/// One option of a [`super::Match::RpFilter`] (reverse path test).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpFilterOpt {
    /// The reverse route may use any interface.
    Loose,
    /// Use the packet mark in the route lookup.
    ValidMark,
    /// Accept packets from local addresses.
    AcceptLocal,
    /// Match packets that fail the test.
    Invert,
}

/// One test of a [`super::Match::Ttl`] (the IPv4 TTL) or
/// [`super::Match::HopLimit`] (the IPv6 hop limit).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TtlTest {
    /// Only [`Cmp::Eq`] can be inverted.
    pub invert: bool,
    pub cmp: Cmp,
    pub value: String,
}
