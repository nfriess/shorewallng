// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The capabilities: one table of names and descriptions (Config.pm
//! %capdesc), which generates [`Cap`].

/// Generates `enum Cap` and its name/description lookups from the table.
/// `Cap::ALL` keeps the table's order.
macro_rules! capabilities {
    ($($variant:ident = $name:literal, $desc:literal;)*) => {
        /// A capability of the target iptables/netfilter.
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

// Perl: Config.pm::%capdesc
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
    LogOptions = "LOG_OPTIONS", "Log Options";
    Capversion = "CAPVERSION", "Capability Version";
    Kernelversion = "KERNELVERSION", "Kernel Version";
}

impl Cap {
    /// `CAPVERSION` and `KERNELVERSION`: their value is a number, not a flag.
    pub const fn is_version(self) -> bool {
        matches!(self, Cap::Capversion | Cap::Kernelversion)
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

    #[test]
    fn names_round_trip_in_table_order() {
        assert_eq!(Cap::COUNT, 105);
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
    }
}
