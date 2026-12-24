// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The capabilities: one table of names and descriptions, which
//! generates [`Cap`].

/// Generates `enum Cap` and its name/description lookups from the table.
/// `Cap::ALL` keeps the table's order.
macro_rules! capabilities {
    ($($variant:ident = $name:literal, $desc:literal;)*) => {
        /// A capability of the target system: its iptables, nftables,
        /// kernel and tools.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Cap {
            $($variant,)*
        }

        impl Cap {
            /// Every capability, in the order of the table.
            pub const ALL: &'static [Cap] = &[$(Cap::$variant,)*];

            /// Number of capabilities.
            pub const COUNT: usize = Cap::ALL.len();

            /// Name as in a capabilities file (`NAT_ENABLED`).
            pub const fn name(self) -> &'static str {
                match self {
                    $(Cap::$variant => $name,)*
                }
            }

            /// Description, as used in error messages.
            pub const fn description(self) -> &'static str {
                match self {
                    $(Cap::$variant => $desc,)*
                }
            }

            /// The capability with this name, if there is one.
            pub fn from_name(name: &str) -> Option<Cap> {
                match name {
                    $($name => Some(Cap::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

// The capability table: name and description of each.
capabilities! {
    NatEnabled = "NAT_ENABLED", "NAT";
    MangleEnabled = "MANGLE_ENABLED", "Packet Mangling";
    Multiport = "MULTIPORT", "Multi-port Match";
    Xmultiport = "XMULTIPORT", "Extended Multi-port Match";
    Emultiport = "EMULTIPORT", "Enhanced Multi-port Match";
    ConntrackMatch = "CONNTRACK_MATCH", "Connection Tracking Match";
    OldConntrackMatch = "OLD_CONNTRACK_MATCH", "Old conntrack match syntax";
    NewConntrackMatch = "NEW_CONNTRACK_MATCH", "Extended Connection Tracking Match";
    PolicyMatch = "POLICY_MATCH", "Policy Match";
    PhysdevMatch = "PHYSDEV_MATCH", "Physdev Match";
    PhysdevBridge = "PHYSDEV_BRIDGE", "Physdev-is-bridged support";
    LengthMatch = "LENGTH_MATCH", "Packet length Match";
    IprangeMatch = "IPRANGE_MATCH", "IP Range Match";
    RecentMatch = "RECENT_MATCH", "Recent Match";
    ReapOption = "REAP_OPTION", "Recent Match \"--reap\" option";
    OwnerMatch = "OWNER_MATCH", "Owner Match";
    OwnerNameMatch = "OWNER_NAME_MATCH", "Owner Name Match";
    IpsetMatch = "IPSET_MATCH", "Ipset Match";
    OldIpsetMatch = "OLD_IPSET_MATCH", "Old Ipset Match";
    IpsetMatchNomatch = "IPSET_MATCH_NOMATCH", "Ipset Match nomatch";
    IpsetMatchCounters = "IPSET_MATCH_COUNTERS", "Ipset Match counters";
    IpsetV5 = "IPSET_V5", "Version 5 or later ipset";
    Connmark = "CONNMARK", "CONNMARK Target";
    Xconnmark = "XCONNMARK", "Extended CONNMARK Target";
    ConnmarkMatch = "CONNMARK_MATCH", "Connmark Match";
    XconnmarkMatch = "XCONNMARK_MATCH", "Extended Connmark Match";
    RawTable = "RAW_TABLE", "Raw Table";
    Ipp2pMatch = "IPP2P_MATCH", "IPP2P Match";
    OldIpp2pMatch = "OLD_IPP2P_MATCH", "Old IPP2P Match Syntax";
    ClassifyTarget = "CLASSIFY_TARGET", "CLASSIFY Target";
    EnhancedReject = "ENHANCED_REJECT", "Extended Reject";
    Kludgefree = "KLUDGEFREE", "Repeat match";
    Mark = "MARK", "MARK Target";
    Xmark = "XMARK", "Extended Mark Target";
    Exmark = "EXMARK", "Extended Mark Target 2";
    MangleForward = "MANGLE_FORWARD", "Mangle FORWARD Chain";
    Comments = "COMMENTS", "Comments";
    Addrtype = "ADDRTYPE", "Address Type Match";
    TcpmssMatch = "TCPMSS_MATCH", "TCPMSS Match";
    HashlimitMatch = "HASHLIMIT_MATCH", "Hashlimit Match";
    NfqueueTarget = "NFQUEUE_TARGET", "NFQUEUE Target";
    RealmMatch = "REALM_MATCH", "Realm Match";
    HelperMatch = "HELPER_MATCH", "Helper Match";
    ConnlimitMatch = "CONNLIMIT_MATCH", "Connlimit Match";
    TimeMatch = "TIME_MATCH", "Time Match";
    GotoTarget = "GOTO_TARGET", "Goto Support";
    LogTarget = "LOG_TARGET", "LOG Target";
    UlogTarget = "ULOG_TARGET", "ULOG Target";
    NflogTarget = "NFLOG_TARGET", "NFLOG Target";
    LogmarkTarget = "LOGMARK_TARGET", "LOGMARK Target";
    IpmarkTarget = "IPMARK_TARGET", "IPMARK Target";
    PersistentSnat = "PERSISTENT_SNAT", "Persistent SNAT";
    OldHlMatch = "OLD_HL_MATCH", "Old Hash Limit Match";
    TproxyTarget = "TPROXY_TARGET", "TPROXY Target";
    FlowFilter = "FLOW_FILTER", "Flow Classifier";
    FwmarkRtMask = "FWMARK_RT_MASK", "fwmark route mask";
    MarkAnywhere = "MARK_ANYWHERE", "Mark in the filter and nat tables";
    HeaderMatch = "HEADER_MATCH", "Header Match";
    AccountTarget = "ACCOUNT_TARGET", "ACCOUNT Target";
    AuditTarget = "AUDIT_TARGET", "AUDIT Target";
    ConditionMatch = "CONDITION_MATCH", "Condition Match";
    IptablesS = "IPTABLES_S", "iptables -S";
    BasicFilter = "BASIC_FILTER", "Basic Filter";
    BasicEmatch = "BASIC_EMATCH", "Basic Filter ematch";
    CtTarget = "CT_TARGET", "CT Target";
    StatisticMatch = "STATISTIC_MATCH", "Statistics Match";
    ImqTarget = "IMQ_TARGET", "IMQ Target";
    DscpMatch = "DSCP_MATCH", "DSCP Match";
    DscpTarget = "DSCP_TARGET", "DSCP Target";
    GeoipMatch = "GEOIP_MATCH", "GeoIP Match";
    RpfilterMatch = "RPFILTER_MATCH", "RPFilter Match";
    NfacctMatch = "NFACCT_MATCH", "NFAcct Match";
    ChecksumTarget = "CHECKSUM_TARGET", "Checksum Target";
    Arptablesjf = "ARPTABLESJF", "Arptables JF";
    MasqueradeTgt = "MASQUERADE_TGT", "MASQUERADE Target";
    Udpliteredirect = "UDPLITEREDIRECT", "UDPLITE Port Redirection";
    NewTosMatch = "NEW_TOS_MATCH", "New tos Match";
    TarpitTarget = "TARPIT_TARGET", "TARPIT Target";
    IfaceMatch = "IFACE_MATCH", "Iface Match";
    TcpmssTarget = "TCPMSS_TARGET", "TCPMSS Target";
    WaitOption = "WAIT_OPTION", "iptables --wait option";
    CpuFanout = "CPU_FANOUT", "NFQUEUE CPU Fanout";
    NetmapTarget = "NETMAP_TARGET", "NETMAP Target";
    NflogSize = "NFLOG_SIZE", "--nflog-size support";
    RestoreWaitOption = "RESTORE_WAIT_OPTION", "iptables-restore --wait option";
    NatInputChain = "NAT_INPUT_CHAIN", "INPUT chain in NAT table";
    ConnmarkAction = "CONNMARK_ACTION", "TC connmark support";
    AmandaHelper = "AMANDA_HELPER", "Amanda Helper";
    FtpHelper = "FTP_HELPER", "FTP Helper";
    Ftp0Helper = "FTP0_HELPER", "FTP-0 Helper";
    H323Helper = "H323_HELPER", "H323 Helpers";
    IrcHelper = "IRC_HELPER", "IRC Helper";
    Irc0Helper = "IRC0_HELPER", "IRC-0 Helper";
    NetbiosNsHelper = "NETBIOS_NS_HELPER", "Netbios-ns Helper";
    PptpHelper = "PPTP_HELPER", "PPTP Helper";
    SaneHelper = "SANE_HELPER", "SANE Helper";
    Sane0Helper = "SANE0_HELPER", "SANE-0 Helper";
    SipHelper = "SIP_HELPER", "SIP Helper";
    Sip0Helper = "SIP0_HELPER", "SIP-0 Helper";
    SnmpHelper = "SNMP_HELPER", "SNMP Helper";
    TftpHelper = "TFTP_HELPER", "TFTP Helper";
    Tftp0Helper = "TFTP0_HELPER", "TFTP-0 Helper";
    IptablesAvailable = "IPTABLES_AVAILABLE", "iptables";
    NftAvailable = "NFT_AVAILABLE", "nft";
    NftVersion = "NFT_VERSION", "nft Version";
    NftJson = "NFT_JSON", "nft JSON support";
    NftNat = "NFT_NAT", "nftables NAT";
    NftFib = "NFT_FIB", "nftables fib Expression";
    NftRegBitwise = "NFT_REG_BITWISE", "nftables Mark Arithmetic with two Registers";
    NftLogPrefixMax = "NFT_LOG_PREFIX_MAX", "nftables Log Prefix Length";
    NftConnlimit = "NFT_CONNLIMIT", "nftables Connection Count";
    NftXfrm = "NFT_XFRM", "nftables IPsec Match";
    NftNflog = "NFT_NFLOG", "nftables Log Group";
    NftQueue = "NFT_QUEUE", "nftables Queue";
    NftTproxy = "NFT_TPROXY", "nftables TPROXY";
    NftSocket = "NFT_SOCKET", "nftables Socket Match";
    NftBridge = "NFT_BRIDGE", "nftables Bridge Family";
    NftArp = "NFT_ARP", "nftables ARP Family";
    NftSecmark = "NFT_SECMARK", "nftables Secmark Objects";
    LogOptions = "LOG_OPTIONS", "Log Options";
    Capversion = "CAPVERSION", "Capability Version";
    Kernelversion = "KERNELVERSION", "Kernel Version";
}

/// Which part of the capability probe answers a capability, and which
/// back end it describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapGroup {
    /// Probed with iptables (and ipset, arptables, nfacct): empty when
    /// there is no iptables program (`IPTABLES_AVAILABLE` is None).
    Iptables,
    /// Probed with nft: the `NFT_` capabilities.
    Nftables,
    /// The kernel's conntrack helpers: answered by nft when it can be used,
    /// otherwise by iptables.
    Kernel,
    /// Probed with tc or ip alone, whatever else is installed.
    Tool,
    /// Set by the compiler: the two versions and `LOG_OPTIONS`.
    Compiler,
}

impl Cap {
    /// `CAPVERSION` and `KERNELVERSION`: their value is a number, not a flag.
    pub const fn is_version(self) -> bool {
        matches!(self, Cap::Capversion | Cap::Kernelversion)
    }

    /// A capability whose value is kept as written (a version or a
    /// length), not an on/off flag.
    pub const fn is_value(self) -> bool {
        matches!(self, Cap::Capversion | Cap::Kernelversion | Cap::NftVersion | Cap::NftLogPrefixMax)
    }

    /// `IPTABLES_AVAILABLE` and `NFT_AVAILABLE`: written `Yes` or `None`.
    pub const fn is_availability(self) -> bool {
        matches!(self, Cap::IptablesAvailable | Cap::NftAvailable)
    }

    /// The part of the probe that answers the capability.
    pub fn group(self) -> CapGroup {
        match self {
            Cap::Capversion | Cap::Kernelversion | Cap::LogOptions => CapGroup::Compiler,
            Cap::FlowFilter | Cap::BasicFilter | Cap::BasicEmatch | Cap::ConnmarkAction | Cap::FwmarkRtMask => CapGroup::Tool,
            c if c.is_helper() => CapGroup::Kernel,
            c if c.name().starts_with("NFT_") => CapGroup::Nftables,
            _ => CapGroup::Iptables,
        }
    }

    /// The OpenWrt package that gives the capability with the nftables
    /// back end, for the ones that a package gives: the nft program and
    /// the nf_tables kernel modules beyond the core that the shorewallng
    /// package depends on (`kmod-nft-core`, `kmod-nft-nat`,
    /// `kmod-nft-fib`), and the conntrack helpers.
    pub fn openwrt_package(self) -> Option<&'static str> {
        Some(match self {
            Cap::NftAvailable | Cap::NftJson => "nftables-json",
            Cap::NftNat => "kmod-nft-nat",
            Cap::NftFib => "kmod-nft-fib",
            Cap::NftConnlimit => "kmod-nft-connlimit",
            Cap::NftXfrm => "kmod-nft-xfrm",
            Cap::NftNflog => "kmod-nfnetlink-log",
            Cap::NftQueue => "kmod-nft-queue",
            Cap::NftTproxy => "kmod-nft-tproxy",
            Cap::NftSocket => "kmod-nft-socket",
            Cap::NftBridge => "kmod-nft-bridge",
            Cap::NftArp => "kmod-nft-arp",
            Cap::FtpHelper | Cap::Ftp0Helper => "kmod-nf-nathelper",
            c if c.is_helper() => "kmod-nf-nathelper-extra",
            _ => return None,
        })
    }

    /// A conntrack helper (`FTP_HELPER`, `FTP0_HELPER`, ...).
    pub fn is_helper(self) -> bool {
        self.name().ends_with("_HELPER")
    }

    /// Index into a table with one entry per capability.
    pub const fn index(self) -> usize {
        self as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every nftables capability that a package gives names it (not the
    /// version, the log prefix length, the two-register arithmetic or
    /// secmark, which come with the kernel), and every conntrack helper;
    /// no iptables capability does.
    #[test]
    fn openwrt_packages() {
        for c in Cap::ALL {
            let expected = match c.group() {
                CapGroup::Nftables => !matches!(c, Cap::NftVersion | Cap::NftLogPrefixMax | Cap::NftRegBitwise | Cap::NftSecmark),
                CapGroup::Kernel => true,
                _ => false,
            };
            assert_eq!(c.openwrt_package().is_some(), expected, "{}", c.name());
        }
        assert_eq!(Cap::NftConnlimit.openwrt_package(), Some("kmod-nft-connlimit"));
        assert_eq!(Cap::FtpHelper.openwrt_package(), Some("kmod-nf-nathelper"));
        assert_eq!(Cap::SipHelper.openwrt_package(), Some("kmod-nf-nathelper-extra"));
    }

    #[test]
    fn names_round_trip_in_table_order() {
        assert_eq!(Cap::COUNT, 122);
        for (i, c) in Cap::ALL.iter().enumerate() {
            assert_eq!(c.index(), i);
            assert_eq!(Cap::from_name(c.name()), Some(*c));
        }
        assert_eq!(Cap::ALL[0].name(), "NAT_ENABLED");
        assert_eq!(Cap::ALL[Cap::COUNT - 1].name(), "KERNELVERSION");
        assert_eq!(Cap::Addrtype.description(), "Address Type Match");
        assert_eq!(Cap::from_name("FTP_0_HELPER"), None);
        assert_eq!(Cap::from_name("nat_enabled"), None);
    }

    #[test]
    fn helpers_and_versions() {
        let helpers: Vec<&str> = Cap::ALL.iter().filter(|c| c.is_helper()).map(|c| c.name()).collect();
        assert_eq!(helpers.len(), 15);
        assert!(!Cap::HelperMatch.is_helper());
        let versions: Vec<Cap> = Cap::ALL.iter().copied().filter(|c| c.is_version()).collect();
        assert_eq!(versions, [Cap::Capversion, Cap::Kernelversion]);
        let values: Vec<Cap> = Cap::ALL.iter().copied().filter(|c| c.is_value()).collect();
        assert_eq!(values, [Cap::NftVersion, Cap::NftLogPrefixMax, Cap::Capversion, Cap::Kernelversion]);
    }

    #[test]
    fn groups() {
        let count = |g: CapGroup| Cap::ALL.iter().filter(|c| c.group() == g).count();
        // the 105 iptables, kernel, tool and compiler capabilities, and IPTABLES_AVAILABLE
        assert_eq!(count(CapGroup::Iptables) + count(CapGroup::Kernel) + count(CapGroup::Tool) + count(CapGroup::Compiler), 106);
        assert_eq!(count(CapGroup::Kernel), 15);
        assert_eq!(count(CapGroup::Tool), 5);
        assert_eq!(count(CapGroup::Compiler), 3);
        assert_eq!(count(CapGroup::Nftables), 16);
        assert_eq!(Cap::IptablesAvailable.group(), CapGroup::Iptables);
        assert_eq!(Cap::NftAvailable.group(), CapGroup::Nftables);
        assert_eq!(Cap::Ftp0Helper.group(), CapGroup::Kernel);
        assert!(Cap::ALL.iter().filter(|c| c.is_availability()).all(|c| c.name().ends_with("_AVAILABLE")));
    }
}
