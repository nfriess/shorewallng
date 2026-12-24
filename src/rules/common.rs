// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The common rules (the reject chain, Docker, dynamic blacklisting, the per-interface
//! rules and the SYN-flood chains) and the mangle skeleton.

use crate::config::values::{Clampmss, RouteFilter, TriValue};
use crate::config::capabilities::Cap;
use super::*;
use crate::chains::logging::LogRule;
use crate::chains::{names, ChainId, Jump, Match, OptFlags, Restriction, Table};
use crate::config::conf::DblFlags;
use crate::ruleset::RuleBuilder;
use crate::diag::ErrorKind;
use crate::zones::{HostGroup, HostType, Interface};

/// The command that puts the rules of the `dynamic` chain back, as the
/// last `stop`, `restart` or `reload` saved them (iptables text).
pub const DYNAMIC_RULES: &str = "[ -f ${VARDIR}/.dynamic ] && cat ${VARDIR}/.dynamic >&3";

/// The commands that put back the rules that miniupnpd added to the
/// `UPnP`, `MINIUPNPD-POSTROUTING` and `forwardUPnP` chains, as the last
/// `reload` saved them (in the back end's own form).
pub const UPNP_RULES: &str = "[ -s /${VARDIR}/.UPnP ] && cat ${VARDIR}/.UPnP >&3";
pub const MINIUPNPD_RULES: &str = "[ -s /${VARDIR}/.MINIUPNPD-POSTROUTING ] && cat ${VARDIR}/.MINIUPNPD-POSTROUTING >&3";
pub const FORWARD_UPNP_RULES: &str = "[ -f ${VARDIR}/.forwardUPnP ] && cat ${VARDIR}/.forwardUPnP >&3";

/// A host entry as returned by `find_hosts_by_option`.
#[derive(Debug, Clone)]
pub struct HostEntry {
    pub interface: String,
    /// The host group's type; `None` for an interface entry.
    pub ipsec: Option<HostType>,
    pub net: String,
    pub exclusions: Vec<String>,
    pub value: u32,
}

/// The dynamic blacklisting chains and targets (`setup_dbl_chains`).
struct DblChains {
    /// The `dynamic` chain of classic blacklisting.
    dynamic: Option<ChainId>,
    /// The ipset of ipset blacklisting (empty without it).
    ipset: String,
    src_target: String,
    dst_target: String,
}

/// The targets of the sfilter rules (`setup_sfilter_chains`).
struct Sfilter {
    /// For the input option chains.
    target: String,
    /// For the forward option chains (`sfilter1` with IPSEC zones).
    target1: String,
    jump1: Jump,
    /// The policy match of packets that did not arrive encrypted (empty
    /// without IPSEC zones).
    ipsec_in: Vec<Match>,
}

/// An interface's option chains.
struct OptionChains {
    fwd: ChainId,
    input: ChainId,
    output: ChainId,
}

/// Where an interface's blacklisting rules go: its option chains, or the
/// `nodbl` chains that replace them, and the policy matches to add.
struct DblJumps {
    input: ChainId,
    fwd: ChainId,
    output: ChainId,
    classic_target: Option<ChainId>,
    in_policy: Vec<Match>,
    out_policy: Vec<Match>,
}

impl RuleBuilder<'_> {
    /// Interface name used as the base of per-interface chain names.
    pub fn ibase(&self, interface: &str) -> String {
        if self.cx.cfg.conf.use_physical_names {
            self.cx.zones.lookup(interface).map(|i| i.base.clone()).unwrap_or_else(|| interface.to_string())
        } else {
            interface.to_string()
        }
    }

    /// `all_real_interfaces`
    pub fn real_interfaces(&self) -> Vec<String> {
        self.cx.zones.all_real_interfaces()
    }

    /// The hosts that have `option`.
    pub fn find_hosts_by_option(&self, option: &str) -> Vec<HostEntry> {
        let mut v = Vec::new();
        let mut done: Vec<String> = Vec::new();
        for n in &self.cx.zones.order_if {
            let i = &self.cx.zones.interfaces[n];
            let val = i.opt(option);
            if i.zone.is_empty() && val != 0 {
                v.push(HostEntry { interface: n.clone(), ipsec: None, net: self.cx.family.allip().to_string(), exclusions: Vec::new(), value: val });
                done.push(n.clone());
            }
        }
        for z in self.cx.zones.all_zones() {
            let Some(zone) = self.cx.zones.find_zone(&z) else { continue };
            if zone.ztype == crate::zones::ZoneType::Firewall {
                continue;
            }
            let mut types: Vec<&HostType> = zone.hosts.keys().collect();
            if self.cx.cfg.opts.test {
                types.sort();
            }
            for t in types {
                let ifs = &zone.hosts[t];
                let mut names: Vec<&String> = ifs.keys().collect();
                if self.cx.cfg.opts.test {
                    names.sort();
                }
                for i in names {
                    for h in &ifs[i] {
                        if done.contains(i) {
                            continue;
                        }
                        let val = h.options.get(option).copied().unwrap_or(0);
                        if val != 0 {
                            for net in &h.hosts {
                                v.push(HostEntry { interface: i.clone(), ipsec: Some(h.htype), net: net.clone(), exclusions: h.exclusions.clone(), value: val });
                            }
                        }
                    }
                }
            }
        }
        v
    }

    // A chain that excludes nothing: the target itself.
    pub(crate) fn source_exclusion_name(&mut self, exclusions: &[String], target: ChainId) -> Result<ChainId> {
        if exclusions.is_empty() {
            return Ok(target);
        }
        let table = self.chains.get(target).table;
        let name = self.chains.new_exclusion_name(table);
        let c = self.chains.new_chain(table, &name)?;
        self.chains.set_optflags(c, OptFlags::DONT_MOVE);
        for e in exclusions {
            let m = self.imatch_source_net(e)?;
            self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
        }
        self.chains.add_ijump(c, Jump::G, crate::chains::To::Chain(target), vec![])?;
        Ok(c)
    }

    /// Process the REJECT_ACTION, which is always an inline action.
    fn process_reject_action(&mut self, action: &str, rejectref: ChainId) -> Result<()> {
        let save = self.rules.section;
        self.rules.section = Some(super::Section::PolicyAction);
        let file = self.rules.actions.get(action).map(|a| a.file.clone()).unwrap_or_default();
        self.cx.diag.progress2(&format!("Processing {} for chain reject...", file));
        self.process_inline(action, rejectref, "", super::actions::Invocation { matches: Vec::new(), matches1: Vec::new(), param: "", c: super::Cols::default() })?;
        // back to the section before
        self.rules.section = save;
        Ok(())
    }

    /// The common rules: the reject chain, Docker, the dynamic blacklisting
    /// chains, MSS clamping, FASTACCEPT, the sfilter, blacklisting and
    /// FASTACCEPT rules of each interface, rpfilter, smurfs, DHCP, tcpflags,
    /// UPnP and the SYN-flood chains, in that order.
    pub fn add_common_rules(&mut self) -> Result<()> {
        let state: Vec<Match> = self.state_imatch(&self.cx.cfg.conf.globals.blacklist_states.clone());
        let faststate = if self.cx.cfg.conf.related_disposition.as_str() == "ACCEPT" && self.cx.cfg.conf.related_log_level.is_empty() { "ESTABLISHED,RELATED" } else { "ESTABLISHED" };
        self.setup_reject_chain()?;
        // Docker's rules come early in the builtin chains
        if self.cx.cfg.conf.docker {
            let bridge = self.cx.cfg.conf.docker_bridge.clone();
            let iref = self.cx.zones.known_interface(&bridge);
            let est = self.state_imatch("ESTABLISHED,RELATED");
            self.chains.create_docker_rules(&bridge, iref.is_some(), iref.as_ref().is_some_and(|i| i.opt("routeback") != 0), est)?;
        }
        let dbl = self.setup_dbl_chains()?;

        self.setup_mss()?;

        if self.cx.cfg.conf.fastaccept {
            let out = self.chains.id(Table::Filter, "OUTPUT")?;
            let m = self.state_imatch(faststate);
            self.chains.add_ijump(out, Jump::J, "ACCEPT", m)?;
        }

        let sf = self.setup_sfilter_chains()?;
        for interface in self.real_interfaces() {
            self.add_interface_common_rules(&interface, &sf, &dbl, &state, faststate)?;
        }
        for n in ["sfilter", "sfilter1"] {
            if let Some(c) = self.chains.find(Table::Filter, n) {
                if self.chains.get(c).references.is_empty() {
                    self.chains.get_mut(c).referenced = false;
                }
            }
        }
        self.setup_rpfilter(&sf.ipsec_in)?;
        self.setup_smurfs()?;
        self.setup_dhcp()?;
        self.setup_tcpflags()?;
        self.setup_upnp()?;
        self.setup_syn_flood_chains()?;
        Ok(())
    }

    /// The `reject` chain: the REJECT_ACTION, or the standard rules.
    fn setup_reject_chain(&mut self) -> Result<()> {
        let family = self.cx.family;
        let rejectref = self.chains.id(Table::Filter, "reject")?;
        let reject_action = self.cx.cfg.conf.reject_action.clone();
        if !reject_action.is_empty() {
            self.process_reject_action(&reject_action, rejectref)?;
            if !self.chains.terminating_chain(rejectref) {
                return Err(self.err(ErrorKind::InvalidValue, format!("The REJECT_ACTION ({}) is not terminating", reject_action)));
            }
        } else {
            if self.cx.cfg.caps.feature(Cap::Addrtype) {
                self.chains.add_ijump(rejectref, Jump::J, "DROP", vec![Match::module("addrtype", "--src-type BROADCAST")])?;
            } else {
                let all_casts = if family == Family::Ipv4 { "$ALL_BCASTS" } else { "$ALL_ACASTS" };
                self.chains.add_commands(rejectref, &[&format!("for address in {}; do", all_casts)]);
                self.chains.incr_cmd_level(rejectref);
                self.chains.add_ijump(rejectref, Jump::J, "DROP", vec![Match::d("$address")])?;
                self.chains.decr_cmd_level(rejectref);
                self.chains.add_commands(rejectref, &["done"]);
            }
            let mcast = if family == Family::Ipv4 { "224.0.0.0/4" } else { "ff00::/8" };
            self.chains.add_ijump(rejectref, Jump::J, "DROP", vec![Match::s(mcast)])?;
            self.chains.add_ijump(rejectref, Jump::J, "DROP", vec![Match::p("2")])?;
            self.chains.add_ijump(rejectref, Jump::J, "REJECT --reject-with tcp-reset", vec![Match::p("6")])?;
            if self.cx.cfg.caps.feature(Cap::EnhancedReject) {
                self.chains.add_ijump(rejectref, Jump::J, "REJECT", vec![Match::p("17")])?;
                if family == Family::Ipv4 {
                    self.chains.add_ijump(rejectref, Jump::J, "REJECT --reject-with icmp-host-unreachable", vec![Match::p("1")])?;
                    self.chains.add_ijump(rejectref, Jump::J, "REJECT --reject-with icmp-host-prohibited", vec![])?;
                } else {
                    self.chains.add_ijump(rejectref, Jump::J, "REJECT --reject-with icmp6-addr-unreachable", vec![Match::p("58")])?;
                    self.chains.add_ijump(rejectref, Jump::J, "REJECT --reject-with icmp6-adm-prohibited", vec![])?;
                }
            } else {
                self.chains.add_ijump(rejectref, Jump::J, "REJECT", vec![])?;
            }
        }
        Ok(())
    }

    /// The chains of DYNAMIC_BLACKLIST: `logdrop`, `logreject` and
    /// `dynamic` (classic), and the ipset targets.
    fn setup_dbl_chains(&mut self) -> Result<DblChains> {
        let dbl_v = self.cx.cfg.conf.globals.dbl;
        let mut dbl = DblChains { dynamic: None, ipset: String::new(), src_target: String::new(), dst_target: String::new() };
        if !dbl_v.is_empty() {
            if dbl_v.contains(DblFlags::CLASSIC) {
                let level = self.cx.cfg.conf.blacklist_log_level.clone();
                let tag = self.cx.cfg.conf.globals.blacklist_log_tag.clone();
                let ld = self.chains.new_standard_chain("logdrop")?;
                self.chains.set_optflags(ld, OptFlags::DONT_OPTIMIZE | OptFlags::DONT_DELETE);
                self.add_rule_pair(ld, "DROP", &level, &tag)?;
                let lr = self.chains.new_standard_chain("logreject")?;
                self.chains.set_optflags(lr, OptFlags::DONT_OPTIMIZE | OptFlags::DONT_DELETE);
                self.add_rule_pair(lr, "reject", &level, &tag)?;
                let d = self.chains.new_standard_chain("dynamic")?;
                self.chains.set_optflags(d, OptFlags::DONT_OPTIMIZE);
                self.chains.add_commands(d, &[DYNAMIC_RULES]);
                dbl.dynamic = Some(d);
            }
            if dbl_v.contains(DblFlags::IPSET) {
                // ipset-based blacklisting - not mutually exclusive with the classic type
                dbl.ipset = self.cx.cfg.conf.globals.dbl_ipset_name.clone();
                self.setup_dbl_ipset_chains(&mut dbl)?;
            }
        }
        Ok(dbl)
    }

    /// The targets of ipset blacklisting: `dbl_src`/`dbl_dst` or `dbl_log`
    /// (with a timeout or a log level), else DROP.
    fn setup_dbl_ipset_chains(&mut self, dbl: &mut DblChains) -> Result<()> {
        let dbl_v = self.cx.cfg.conf.globals.dbl;
        let dbl_level = self.cx.cfg.conf.globals.dbl_level.clone();
        let dbl_tag = self.cx.cfg.conf.globals.dbl_tag.clone();
        let dbl_timeout = self.cx.cfg.conf.globals.dbl_timeout;
        if dbl_timeout != 0 {
            dbl.src_target = if dbl_v.contains(DblFlags::SRC_DST) { "dbl_src".into() } else { "dbl_log".into() };
            let c = self.chains.new_standard_chain(&dbl.src_target)?;
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(&dbl_level, "dbl_log", "DROP", &dbl_tag), vec![])?;
            if !dbl_v.contains(DblFlags::NOUPDATE) {
                let t = format!("SET --add-set {} src --exist --timeout {}", dbl.ipset, dbl_timeout);
                self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
            }
            self.chains.add_ijump(c, Jump::J, "DROP", vec![])?;
            if dbl.src_target == "dbl_src" {
                dbl.dst_target = "dbl_dst".into();
                let c = self.chains.new_standard_chain("dbl_dst")?;
                self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(&dbl_level, "dbl_log", "DROP", &dbl_tag), vec![])?;
                let t = format!("SET --add-set {} dst --exist --timeout {}", dbl.ipset, dbl_timeout);
                self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
                self.chains.add_ijump(c, Jump::J, "DROP", vec![])?;
            } else {
                dbl.dst_target = dbl.src_target.clone();
            }
        } else if !dbl_level.is_empty() {
            dbl.src_target = "dbl_log".into();
            dbl.dst_target = "dbl_log".into();
            let c = self.chains.new_standard_chain("dbl_log")?;
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(&dbl_level, "dbl_log", "DROP", &dbl_tag), vec![])?;
            self.chains.add_ijump(c, Jump::J, "DROP", vec![])?;
        } else {
            dbl.src_target = "DROP".into();
            dbl.dst_target = "DROP".into();
        }
        Ok(())
    }

    /// The `sfilter` and `sfilter1` chains (SFILTER_DISPOSITION and
    /// SFILTER_LOG_LEVEL), and the targets the interface rules jump to.
    fn setup_sfilter_chains(&mut self) -> Result<Sfilter> {
        let policy_raw = self.cx.cfg.conf.sfilter_disposition.clone();
        let level = self.cx.cfg.conf.sfilter_log_level.clone();
        // the tag of SFILTER_LOG_LEVEL is kept, as for the other log levels
        let tag = self.cx.cfg.conf.globals.sfilter_log_tag.clone();
        let audit = policy_raw.starts_with("A_");
        let policy = policy_raw.trim_start_matches("A_").to_string();
        let target: String = if !level.is_empty() || audit {
            let c = self.chains.new_standard_chain("sfilter")?;
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(&level, "sfilter", &policy, &tag), vec![])?;
            if audit {
                let t = format!("AUDIT --type {}", policy.to_lowercase());
                self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
            }
            self.chains.add_ijump(c, Jump::G, if policy == "REJECT" { "reject" } else { policy.as_str() }, vec![])?;
            "sfilter".into()
        } else if policy == "REJECT" {
            "reject".into()
        } else {
            policy.clone()
        };
        let have_ipsec = self.cx.zones.have_ipsec;
        let ipsec_in: Vec<Match> = if have_ipsec { vec![Match::module("policy", "--pol none --dir in")] } else { Vec::new() };
        let target1: String = if have_ipsec {
            // sfilter1 is used in the FORWARD chain where traffic entering the interface may
            // leave it encrypted ('--dir out' cannot be used in the input chain)
            let c = self.chains.new_standard_chain("sfilter1")?;
            self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::module("policy", "--pol ipsec --dir out")])?;
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(&level, "sfilter1", &policy, &tag), vec![])?;
            if audit {
                let t = format!("AUDIT --type {}", policy.to_lowercase());
                self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
            }
            self.chains.add_ijump(c, Jump::G, if policy == "REJECT" { "reject" } else { policy.as_str() }, vec![])?;
            "sfilter1".into()
        } else {
            target.clone()
        };
        let jump1 = if have_ipsec { Jump::J } else { Jump::G };
        Ok(Sfilter { target, target1, jump1, ipsec_in })
    }

    /// The interface's chains, then (except for `lo`) its sfilter,
    /// blacklisting and FASTACCEPT rules.
    fn add_interface_common_rules(&mut self, interface: &str, sf: &Sfilter, dbl: &DblChains, state: &[Match], faststate: &str) -> Result<()> {
        let base = self.ibase(interface);
        for n in [names::forward_chain(&base), names::input_chain(&base), names::output_chain(&base), names::forward_option_chain(&base), names::input_option_chain(&base), names::output_option_chain(&base)] {
            self.chains.ensure_chain(Table::Filter, &n)?;
        }
        let iface = self.cx.zones.find_interface(interface)?;
        if iface.physical == "lo" {
            return Ok(());
        }
        let ops = OptionChains {
            fwd: self.chains.id(Table::Filter, &names::forward_option_chain(&base))?,
            input: self.chains.id(Table::Filter, &names::input_option_chain(&base))?,
            output: self.chains.id(Table::Filter, &names::output_option_chain(&base))?,
        };
        if !iface.ignore().contains(crate::zones::IfaceIgnore::NO_SFILTER) && iface.opt("rpfilter") == 0 {
            self.add_sfilter_rules(interface, &iface, sf, &ops)?;
        }
        if !iface.dbl().is_empty() {
            self.add_dbl_rules(&iface, &base, &ops, dbl, state)?;
        }
        if self.cx.cfg.conf.fastaccept {
            for c in [ops.fwd, ops.input] {
                let m = self.state_imatch(faststate);
                if let Some(i) = self.chains.add_ijump(c, Jump::J, "ACCEPT", m)? {
                    self.chains.get_mut(c).rules[i].comment = String::new();
                }
            }
        }
        Ok(())
    }

    /// The sfilter rules of an interface: its `sfilter` networks, or on a
    /// bridge without route filtering the packets that leave by the same
    /// interface.
    fn add_sfilter_rules(&mut self, interface: &str, iface: &Interface, sf: &Sfilter, ops: &OptionChains) -> Result<()> {
        if !iface.filter.is_empty() {
            for f in &iface.filter {
                let mut m = self.imatch_source_net(f)?;
                m.extend(sf.ipsec_in.clone());
                self.chains.add_ijump(ops.fwd, sf.jump1, sf.target1.as_str(), m)?;
                self.chains.get_mut(ops.fwd).filtered += 1;
            }
        } else if iface.bridge == interface && self.cx.cfg.conf.route_filter != RouteFilter::Tri(TriValue::On) && iface.opt("routeback") == 0 && iface.opt("routefilter") == 0 && iface.physical != "+" {
            let mut m = self.imatch_dest_dev(interface)?;
            m.extend(sf.ipsec_in.clone());
            self.chains.add_ijump(ops.fwd, sf.jump1, sf.target1.as_str(), m)?;
            self.chains.get_mut(ops.fwd).filtered += 1;
        }
        for f in &iface.filter {
            let mut m = self.imatch_source_net(f)?;
            m.extend(sf.ipsec_in.clone());
            self.chains.add_ijump(ops.input, Jump::G, sf.target.as_str(), m)?;
            self.chains.get_mut(ops.input).filtered += 1;
        }
        Ok(())
    }

    /// The dynamic blacklisting rules of an interface with the `dbl`
    /// option, its `nodbl` hosts excepted.
    fn add_dbl_rules(&mut self, iface: &Interface, base: &str, ops: &OptionChains, dbl: &DblChains, state: &[Match]) -> Result<()> {
        let setting = iface.dbl();
        let have_ipsec = self.cx.zones.have_ipsec;
        let mut d = DblJumps {
            input: ops.input,
            fwd: ops.fwd,
            output: ops.output,
            classic_target: dbl.dynamic,
            in_policy: if have_ipsec { vec![Match::module("policy", "--pol none --dir in")] } else { Vec::new() },
            out_policy: if have_ipsec { vec![Match::module("policy", "--pol none --dir out")] } else { Vec::new() },
        };
        let nodbl = iface.nodbl.clone();
        // the ipset rules of this interface were written with the exclusion
        // of its single `nodbl` host
        let mut ipset_done = false;
        if let Some(first) = nodbl.first() {
            if nodbl.len() > 1 || first.hosts.len() > 1 {
                self.add_nodbl_chains(&nodbl, base, dbl, &mut d)?;
            } else if !dbl.ipset.is_empty() {
                // one host: the ipset rules exclude it themselves
                let ipset = dbl.ipset.clone();
                let excl = |ctx: &mut RuleBuilder, chain: ChainId, target: &str, src: bool, pol: &[Match]| -> Result<()> {
                    for net in &first.hosts {
                        let mut m = if src { ctx.imatch_source_net(&format!("!{}", net))? } else { ctx.imatch_dest_net(&format!("!{}", net))? };
                        m.extend(state.iter().cloned());
                        m.extend(pol.iter().cloned());
                        m.push(Match::module("set", format!("--match-set {} {}", ipset, if src { "src" } else { "dst" })));
                        ctx.chains.add_ijump(chain, Jump::J, target, m)?;
                    }
                    Ok(())
                };
                if setting.contains(DblFlags::SRC) {
                    excl(self, d.input, &dbl.src_target, true, &d.in_policy)?;
                    excl(self, d.fwd, &dbl.src_target, true, &d.in_policy)?;
                }
                if setting.contains(DblFlags::DST) {
                    excl(self, d.fwd, &dbl.dst_target, false, &d.out_policy)?;
                    excl(self, d.output, &dbl.dst_target, false, &d.out_policy)?;
                }
                ipset_done = true;
            }
            if setting.contains(DblFlags::CLASSIC) {
                let c = self.chains.new_standard_chain(&format!("{}_ncbl", base))?;
                for h in &nodbl {
                    for net in &h.hosts {
                        let m = self.imatch_source_net(net)?;
                        self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
                    }
                }
                let dy = dbl.dynamic.ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: dynamic chain"))?;
                self.chains.add_ijump(c, Jump::J, dy, vec![])?;
                d.classic_target = Some(c);
            }
        }
        if !ipset_done && !dbl.ipset.is_empty() {
            let ipset = dbl.ipset.clone();
            let add = |ctx: &mut RuleBuilder, chain: ChainId, target: &str, dir: &str, pol: &[Match]| -> Result<()> {
                let mut m = state.to_vec();
                m.extend(pol.iter().cloned());
                m.push(Match::module("set", format!("--match-set {} {}", ipset, dir)));
                ctx.chains.add_ijump(chain, Jump::J, target, m)?;
                Ok(())
            };
            if setting.contains(DblFlags::SRC) {
                add(self, d.input, &dbl.src_target, "src", &d.in_policy)?;
                add(self, d.fwd, &dbl.src_target, "src", &d.in_policy)?;
            }
            if setting.contains(DblFlags::DST) {
                add(self, d.fwd, &dbl.dst_target, "dst", &d.out_policy)?;
                add(self, d.output, &dbl.dst_target, "dst", &d.out_policy)?;
            }
        }
        if setting.contains(DblFlags::CLASSIC) {
            let dy = d.classic_target.ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: dynamic chain"))?;
            let mut m = state.to_vec();
            m.extend(d.in_policy.clone());
            self.chains.add_ijump(d.input, Jump::J, dy, m.clone())?;
            self.chains.add_ijump(d.fwd, Jump::J, dy, m)?;
        }
        Ok(())
    }

    /// Several `nodbl` hosts: the `_nobl` chain (and `_ndbl` when source
    /// and destination blacklisting differ) returns for them, and the
    /// blacklisting rules move there.
    fn add_nodbl_chains(&mut self, nodbl: &[HostGroup], base: &str, dbl: &DblChains, d: &mut DblJumps) -> Result<()> {
        // complex case - an intermediate chain
        let c = self.chains.new_standard_chain(&format!("{}_nobl", base))?;
        for h in nodbl {
            for net in &h.hosts {
                let m = self.imatch_source_net(net)?;
                self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
            }
        }
        self.chains.add_ijump(d.input, Jump::J, c, d.in_policy.clone())?;
        self.chains.add_ijump(d.fwd, Jump::J, c, d.in_policy.clone())?;
        d.input = c;
        d.fwd = c;
        if dbl.src_target != dbl.dst_target {
            let c = self.chains.new_standard_chain(&format!("{}_ndbl", base))?;
            for h in nodbl {
                for net in &h.hosts {
                    let m = self.imatch_dest_net(net)?;
                    self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
                }
            }
            // the jumps come from the (already replaced) forward chain
            self.chains.add_ijump(d.fwd, Jump::J, c, d.out_policy.clone())?;
            self.chains.add_ijump(d.output, Jump::J, c, d.out_policy.clone())?;
            d.output = c;
        }
        d.in_policy.clear();
        d.out_policy.clear();
        Ok(())
    }

    /// The `rpfilter` chain (mangle table) of the interfaces with the
    /// `rpfilter` option, and `rplog` (RPFILTER_DISPOSITION and
    /// RPFILTER_LOG_LEVEL).
    fn setup_rpfilter(&mut self, ipsec_in: &[Match]) -> Result<()> {
        let list = self.cx.zones.find_interfaces_by_option("rpfilter", false);
        if list.is_empty() {
            return Ok(());
        }
        let policy_raw = self.cx.cfg.conf.rpfilter_disposition.clone();
        let level = self.cx.cfg.conf.rpfilter_log_level.clone();
        let tag = self.cx.cfg.conf.globals.rpfilter_log_tag.clone();
        let audit = policy_raw.starts_with("A_");
        let policy = policy_raw.trim_start_matches("A_").to_string();
        let target: String = if !level.is_empty() || audit {
            let c = self.chains.ensure_mangle_chain("rplog")?;
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(&level, "rplog", &policy, &tag), vec![])?;
            if audit {
                let t = format!("AUDIT --type {}", policy.to_lowercase());
                self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
            }
            // DROP: the option rejects REJECT, which the mangle table cannot do
            self.chains.add_ijump(c, Jump::G, policy.as_str(), vec![])?;
            "rplog".into()
        } else {
            policy.clone()
        };
        let rp = self.chains.ensure_mangle_chain("rpfilter")?;
        if self.cx.family == Family::Ipv4 {
            for i in &list {
                if self.cx.zones.get_interface_option(i, "dhcp")?.unwrap_or(0) != 0 {
                    self.chains.add_ijump(rp, Jump::J, "RETURN", vec![Match::s("0.0.0.0"), Match::p("17"), Match::dport("67"), Match::sport("68")])?;
                    break;
                }
            }
        }
        let mut m = vec![Match::module("rpfilter", "--validmark --invert")];
        m.extend(self.state_imatch("NEW,RELATED,INVALID"));
        m.extend(ipsec_in.iter().cloned());
        self.chains.add_ijump(rp, Jump::J, target.as_str(), m)?;
        Ok(())
    }

    /// The `smurfs` chain (and `smurflog`) for the hosts with `nosmurfs`.
    fn setup_smurfs(&mut self) -> Result<()> {
        let family = self.cx.family;
        let list = self.find_hosts_by_option("nosmurfs");
        if list.is_empty() {
            return Ok(());
        }
        let c = self.chains.new_standard_chain("smurfs")?;
        let mut smurfdest = self.cx.cfg.conf.smurf_disposition.clone();
        if !self.cx.cfg.conf.smurf_log_level.is_empty() {
            let sl = self.chains.new_chain(Table::Filter, "smurflog")?;
            let lv = self.cx.cfg.conf.smurf_log_level.clone();
            let tag = self.cx.cfg.conf.globals.smurf_log_tag.clone();
            self.chains.log_irule_limit(&mut self.cx.here(), sl, &LogRule::new(&lv, "smurfs", "DROP", &tag), vec![])?;
            if smurfdest == "A_DROP" {
                self.chains.add_ijump(sl, Jump::J, "AUDIT --type drop", vec![])?;
            }
            self.chains.add_ijump(sl, Jump::J, "DROP", vec![])?;
            smurfdest = "smurflog".into();
        } else if smurfdest == "A_DROP" {
            self.verify_audit(&smurfdest, None, None)?;
        }
        let (zero, cast, mcast) = if family == Family::Ipv4 { ("0.0.0.0", "$ALL_BCASTS", "224.0.0.0/4") } else { ("::", "$ALL_ACASTS", "ff00::/8") };
        if self.cx.cfg.caps.feature(Cap::Addrtype) {
            self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::s(zero)])?;
            self.chains.add_ijump(c, Jump::G, smurfdest.as_str(), vec![Match::module("addrtype", "--src-type BROADCAST")])?;
        } else {
            self.chains.add_commands(c, &[&format!("for address in {}; do", cast)]);
            self.chains.incr_cmd_level(c);
            self.chains.add_ijump(c, Jump::G, smurfdest.as_str(), vec![Match::s("$address")])?;
            self.chains.decr_cmd_level(c);
            self.chains.add_commands(c, &["done"]);
        }
        self.chains.add_ijump(c, Jump::G, smurfdest.as_str(), vec![Match::s(mcast)])?;
        let st = if self.cx.cfg.caps.feature(Cap::RawTable) { "NEW,INVALID,UNTRACKED" } else { "NEW,INVALID" };
        let st = self.state_imatch(st);
        self.add_host_option_jumps(&list, c, &st)
    }

    /// The jumps from the input and forward option chains of each host
    /// entry to `chain` (or to its exclusion chain), for the packets that
    /// `first` matches from the host.
    fn add_host_option_jumps(&mut self, list: &[HostEntry], chain: ChainId, first: &[Match]) -> Result<()> {
        let have_ipsec = self.cx.zones.have_ipsec;
        for h in list {
            let t = self.source_exclusion_name(&h.exclusions, chain)?;
            let base = self.ibase(&h.interface);
            for n in [names::forward_option_chain(&base), names::input_option_chain(&base)] {
                let oc = self.chains.id(Table::Filter, &n)?;
                let mut m = first.to_vec();
                m.extend(self.imatch_source_net(&h.net)?);
                if let Some(t) = h.ipsec.filter(|_| have_ipsec) {
                    m.push(Match::module("policy", format!("--pol {} --dir in", t.policy())));
                }
                self.chains.add_ijump(oc, Jump::J, t, m)?;
            }
        }
        Ok(())
    }

    /// The DHCP rules of the interfaces with the `dhcp` option.
    fn setup_dhcp(&mut self) -> Result<()> {
        let family = self.cx.family;
        let dh = self.cx.zones.find_interfaces_by_option("dhcp", false);
        if dh.is_empty() {
            return Ok(());
        }
        let ports = if family == Family::Ipv4 { "67:68" } else { "546:547" };
        for interface in dh {
            let base = self.ibase(&interface);
            for n in [names::input_option_chain(&base), names::output_option_chain(&base)] {
                let c = self.chains.id(Table::Filter, &n)?;
                if let Some(i) = self.chains.add_ijump(c, Jump::J, "ACCEPT", vec![Match::p(format!("udp --dport {}", ports))])? {
                    self.chains.get_mut(c).rules[i].dhcp = true;
                }
            }
            let iface = self.cx.zones.find_interface(&interface)?;
            if iface.opt("bridge") != 0 {
                let fop = self.chains.id(Table::Filter, &names::forward_option_chain(&base))?;
                let mut m = vec![Match::p(format!("udp --dport {}", ports))];
                m.extend(self.imatch_dest_dev(&interface)?);
                self.chains.add_ijump(fop, Jump::J, "ACCEPT", m)?;
            }
            if family == Family::Ipv4 && iface.opt("allip") == 0 {
                let ic = self.chains.id(Table::Filter, &names::input_chain(&base))?;
                self.chains.add_ijump(ic, Jump::J, "ACCEPT", vec![Match::p(format!("udp --dport {}", ports)), Match::s("0.0.0.0/32")])?;
            }
        }
        Ok(())
    }

    /// The `tcpflags` chain (and `logflags`) for the hosts with `tcpflags`.
    fn setup_tcpflags(&mut self) -> Result<()> {
        let list = self.find_hosts_by_option("tcpflags");
        if list.is_empty() {
            return Ok(());
        }
        let level = self.cx.cfg.conf.tcp_flags_log_level.clone();
        let tag = self.cx.cfg.conf.globals.tcp_flags_log_tag.clone();
        let mut disposition = self.cx.cfg.conf.tcp_flags_disposition.clone();
        let audit = disposition.starts_with("A_");
        let c = self.chains.new_standard_chain("tcpflags")?;
        if !level.is_empty() {
            let lf = self.chains.new_standard_chain("logflags")?;
            let save = self.chains.log.logparms.clone();
            self.chains.log.logparms = format!("{}--log-ip-options ", save);
            self.chains.log_irule_limit(&mut self.cx.here(), lf, &LogRule::new(&level, "logflags", &disposition, &tag), vec![])?;
            self.chains.log.logparms = save;
            if audit {
                disposition = disposition[2..].to_string();
                let t = format!("AUDIT --type {}", disposition.to_lowercase());
                self.chains.add_ijump(lf, Jump::J, t.as_str(), vec![])?;
            }
            if disposition == "REJECT" {
                self.chains.add_ijump(lf, Jump::J, "REJECT --reject-with tcp-reset", vec![Match::p("6")])?;
            } else {
                self.chains.add_ijump(lf, Jump::J, disposition.as_str(), vec![])?;
            }
            disposition = "logflags".into();
        } else if audit {
            self.require_capability(Cap::AuditTarget, &format!("TCP_FLAGS_DISPOSITION={}", disposition), true)?;
            self.verify_audit(&disposition, None, None)?;
        }
        for flags in ["tcp --tcp-flags ALL FIN,URG,PSH", "tcp --tcp-flags ALL NONE", "tcp --tcp-flags SYN,RST SYN,RST", "tcp --tcp-flags FIN,RST FIN,RST", "tcp --tcp-flags SYN,FIN SYN,FIN", "tcp --tcp-flags ACK,PSH,FIN PSH,FIN", "tcp --syn --sport 0"] {
            self.chains.add_ijump(c, Jump::G, disposition.as_str(), vec![Match::p(flags)])?;
        }
        self.add_host_option_jumps(&list, c, &[Match::p("tcp")])
    }

    /// The `UPnP` (and MINIUPNPD) nat chains of the interfaces with `upnp`,
    /// and the rules of those with `upnpclient`.
    fn setup_upnp(&mut self) -> Result<()> {
        let mut announced = false;
        let list = self.cx.zones.find_interfaces_by_option("upnp", false);
        if !list.is_empty() {
            self.cx.diag.progress2("Compiling UPnP");
            let c = self.chains.new_nat_chain("UPnP")?;
            self.chains.set_optflags(c, OptFlags::DONT_OPTIMIZE);
            self.chains.add_commands(c, &[UPNP_RULES]);
            let mut c1 = None;
            if self.cx.cfg.conf.miniupnpd {
                let m = self.chains.new_nat_chain("MINIUPNPD-POSTROUTING")?;
                self.chains.set_optflags(m, OptFlags::DONT_OPTIMIZE);
                // the restore command goes to the UPnP chain, not to MINIUPNPD-POSTROUTING
                self.chains.add_commands(c, &[MINIUPNPD_RULES]);
                c1 = Some(m);
            }
            announced = true;
            let pre = self.chains.id(Table::Nat, "PREROUTING")?;
            let pr = self.chains.postrouting.clone();
            let post = self.chains.id(Table::Nat, &pr)?;
            for i in &list {
                let m = self.imatch_source_dev(i)?;
                self.chains.add_ijump(pre, Jump::J, c, m)?;
                if let Some(m1) = c1 {
                    let m = self.imatch_dest_dev(i)?;
                    self.chains.add_ijump(post, Jump::J, m1, m)?;
                }
            }
        }
        // upnp client
        let list = self.cx.zones.find_interfaces_by_option("upnpclient", false);
        if !list.is_empty() {
            if !announced {
                self.cx.diag.progress2("Compiling UPnP");
            }
            for i in &list {
                let base = self.ibase(i);
                let c = self.chains.id(Table::Filter, &names::input_option_chain(&base))?;
                let physical = self.cx.zones.find_interface(i)?.physical.clone();
                let vbase = self.cx.var_bases.var_base(&physical).to_ascii_uppercase();
                let optional = self.iface_optional(&self.cx.zones.find_interface(i)?);
                let variable = self.get_interface_gateway(i, !optional)?;
                let mut m = self.imatch_source_dev(i)?;
                m.push(Match::s(&variable));
                m.push(Match::p("udp"));
                if optional {
                    self.chains.add_commands(c, &[&format!("if [ -n \"SW_${}_IS_USABLE\" -a -n \"{}\" ]; then", vbase, variable)]);
                    self.chains.incr_cmd_level(c);
                    self.chains.add_ijump(c, Jump::J, "ACCEPT", m)?;
                    self.chains.decr_cmd_level(c);
                    self.chains.add_commands(c, &["fi"]);
                } else {
                    self.chains.add_ijump(c, Jump::J, "ACCEPT", m)?;
                }
            }
        }
        Ok(())
    }

    fn setup_syn_flood_chains(&mut self) -> Result<()> {
        let nzones = self.cx.zones.non_firewall_zones().len();
        for c in self.rules.policy_chains.clone() {
            let ch = self.chains.get(c);
            let Some(syn) = ch.synflood() else { continue };
            let name = format!("@{}", syn.chain);
            if self.chains.find(Table::Filter, &name).is_some() {
                continue;
            }
            let limit = syn.params.clone();
            let level = ch.as_policy().map(|p| p.loglevel.clone()).unwrap_or_default();
            let (cname, logname) = if nzones > 1 { (name.clone(), syn.log.clone()) } else { (format!("@{}", ch.name), format!("@{}", ch.logname)) };
            let sc = self.chains.new_chain(Table::Filter, &cname)?;
            self.chains.get_mut(sc).logname = logname.clone();
            let m = self.merge_matches(&limit.into())?;
            self.chains.add_ijump(sc, Jump::J, "RETURN", m)?;
            if !level.is_empty() {
                let limit: Vec<Match> = if self.chains.log.loglimit.is_empty() { vec![Match::module("limit", "--limit 5/min --limit-burst 5")] } else { self.chains.log.loglimit.clone() };
                self.chains.log_irule_limit(&mut self.cx.here(), sc, &LogRule { limit: &limit, ..LogRule::new(&level, &logname, "DROP", "") }, vec![])?;
            }
            self.chains.add_ijump(sc, Jump::J, "DROP", vec![])?;
        }
        Ok(())
    }

    fn add_rule_pair(&mut self, c: ChainId, target: &str, level: &str, tag: &str) -> Result<()> {
        if !level.is_empty() {
            let name = self.chains.get(c).name.clone();
            self.chains.log_irule_limit(&mut self.cx.here(), c, &LogRule::new(level, &name, &target.to_ascii_uppercase(), tag), vec![])?;
        }
        self.chains.add_ijump(c, Jump::J, target, vec![])?;
        Ok(())
    }

    fn setup_mss(&mut self) -> Result<()> {
        let clamp = self.cx.cfg.conf.clampmss.clone();
        let clampmss = clamp != Clampmss::No;
        let have_ipsec = self.cx.zones.have_ipsec;
        let tcpmss_match = self.cx.cfg.caps.have(Cap::TcpmssMatch);
        let mut m = Vec::new();
        let mut option = String::new();
        if clampmss {
            if let Clampmss::Mss(mss) = &clamp {
                if tcpmss_match {
                    m.push(Match::module("tcpmss", format!("--mss {}:", mss)));
                }
                option = format!("--set-mss {}", mss);
            } else {
                option = "--clamp-mss-to-pmtu".to_string();
            }
            if have_ipsec {
                m.push(Match::module("policy", "--pol none --dir out"));
            }
        }
        let mut chain = self.chains.id(Table::Mangle, "FORWARD")?;
        let interfaces = self.cx.zones.find_interfaces_by_option("mss", false);
        if !interfaces.is_empty() {
            chain = self.chains.new_chain(Table::Filter, "settcpmss")?;
            let fwd = self.chains.id(Table::Filter, "FORWARD")?;
            self.chains.add_ijump(fwd, Jump::J, chain, vec![Match::p("tcp --tcp-flags SYN,RST SYN")])?;
            let (in_match, out_match) = if have_ipsec {
                (vec![Match::module("policy", "--pol none --dir in")], vec![Match::module("policy", "--pol none --dir out")])
            } else {
                (Vec::new(), Vec::new())
            };
            for i in &interfaces {
                let mss = self.cx.zones.get_interface_option(i, "mss")?.unwrap_or(0);
                let mssmatch = if tcpmss_match { vec![Match::module("tcpmss", format!("--mss {}:", mss))] } else { Vec::new() };
                let source = self.imatch_source_dev(i)?;
                let dest = self.imatch_dest_dev(i)?;
                let target = format!("TCPMSS --set-mss {}", mss);
                let mut r = dest.clone();
                r.push(Match::p("tcp --tcp-flags SYN,RST SYN"));
                r.extend(mssmatch.clone());
                r.extend(out_match.clone());
                self.chains.add_ijump(chain, Jump::J, target.as_str(), r)?;
                if clampmss {
                    self.chains.add_ijump(chain, Jump::J, "RETURN", dest)?;
                }
                let mut r = source.clone();
                r.push(Match::p("tcp --tcp-flags SYN,RST SYN"));
                r.extend(mssmatch);
                r.extend(in_match.clone());
                self.chains.add_ijump(chain, Jump::J, target.as_str(), r)?;
                if clampmss {
                    self.chains.add_ijump(chain, Jump::J, "RETURN", source)?;
                }
            }
        }
        if clampmss {
            let mut r = vec![Match::p("tcp --tcp-flags SYN,RST SYN")];
            r.extend(m);
            self.chains.add_ijump(chain, Jump::J, format!("TCPMSS {}", option).as_str(), r)?;
        }
        Ok(())
    }

    /// The mangle skeleton (the tc chains and the jumps to them), then the tc
    /// script and the mangle files.
    pub fn setup_tc(&mut self) -> Result<()> {
        if self.cx.cfg.conf.mangle_enabled {
            use crate::chains::MangleChains as MC;
            let pre = self.chains.ensure_mangle_chain_n("tcpre", MC::PREROUTING, Restriction::PREROUTE)?;
            let out = self.chains.ensure_mangle_chain_n("tcout", MC::OUTPUT, Restriction::OUTPUT)?;
            // tcfor, tcpost and tcin, with MANGLE_FORWARD
            let forward_chains = if self.cx.cfg.caps.feature(Cap::MangleForward) {
                let tcfor = self.chains.ensure_mangle_chain_n("tcfor", MC::FORWARD, Restriction::empty())?;
                let tcpost = self.chains.ensure_mangle_chain_n("tcpost", MC::POSTROUTING, Restriction::POSTROUTE)?;
                let tcin = self.chains.ensure_mangle_chain_n("tcin", MC::INPUT, Restriction::INPUT)?;
                Some((tcfor, tcpost, tcin))
            } else {
                None
            };
            let prerouting = self.chains.id(Table::Mangle, "PREROUTING")?;
            let output = self.chains.id(Table::Mangle, "OUTPUT")?;
            let mut mark_part = vec![];
            if !self.prov.routemarked_interfaces.is_empty() && !self.cx.cfg.conf.tc_expert {
                mark_part.push(Match::module("mark", format!("--mark 0/0x{:x}", self.cx.cfg.conf.globals.provider_mask)));
                if !self.cx.cfg.conf.track_providers {
                    // without TRACK_PROVIDERS, everything that arrives on a route-marked
                    // interface goes to the PREROUTING mark chain too
                    for i in self.prov.routemarked_interfaces.clone() {
                        let m = self.imatch_source_dev(&i)?;
                        self.chains.add_ijump(prerouting, Jump::J, pre, m)?;
                    }
                }
            }
            self.chains.add_ijump(prerouting, Jump::J, pre, mark_part.clone())?;
            self.chains.add_ijump(output, Jump::J, out, mark_part)?;
            if let Some((tcfor, tcpost, tcin)) = forward_chains {
                let mask = if self.cx.cfg.caps.feature(Cap::Exmark) && self.cx.cfg.caps.have(Cap::FwmarkRtMask) { format!("/0x{:x}", self.cx.cfg.conf.globals.provider_mask) } else { String::new() };
                let fwd = self.chains.id(Table::Mangle, "FORWARD")?;
                if self.cx.cfg.conf.forward_clear_mark {
                    self.chains.add_ijump(fwd, Jump::J, format!("MARK --set-mark 0{}", mask).as_str(), vec![])?;
                }
                self.chains.add_ijump(fwd, Jump::J, tcfor, vec![])?;
                let post = self.chains.id(Table::Mangle, "POSTROUTING")?;
                self.chains.add_ijump(post, Jump::J, tcpost, vec![])?;
                let inp = self.chains.id(Table::Mangle, "INPUT")?;
                self.chains.add_ijump(inp, Jump::J, tcin, vec![])?;
            }
        }
        self.setup_tc_script()?;
        if self.cx.cfg.conf.mangle_enabled {
            self.process_mangle_files()?;
        }
        Ok(())
    }
}


#[cfg(test)]
mod tests {
    use crate::compiler::tests_support::{case_ctx_with, case_preview_nftables};

    const INTERFACES: &str = "?FORMAT 2\nnet\tNET_IF\tdbl=src,physical=eth0\nloc\tLOC_IF\tdbl=src,physical=eth1\ndmz\tDMZ_IF\tdbl=src,physical=eth2\n";

    /// The files of v4-ifopts (ipset blacklisting, no saved sets) with
    /// `dbl=src` on three interfaces and one `nodbl` host on `interface`.
    fn files(interface: &str) -> [(&'static str, String); 4] {
        let conf = std::fs::read_to_string(crate::compiler::cases::cases_dir().join("v4-ifopts/config/shorewallng.conf")).unwrap();
        let conf = conf.replace("SAVE_IPSETS=myset,other", "SAVE_IPSETS=");
        [
            ("shorewallng.conf", conf),
            ("zones", "fw\tfirewall\nadm\tipv4\nnet\tipv4\nloc\tipv4\ndmz\tipv4\n".to_string()),
            ("interfaces", INTERFACES.to_string()),
            ("hosts", format!("adm\t{}:198.51.100.7\tnodbl\n", interface)),
        ]
    }

    /// A `nodbl` host on one interface leaves the ipset blacklisting of
    /// the other interfaces alone, wherever that interface is in the
    /// interfaces file; on its own interface the set rules exclude it.
    /// (An interface of one zone has its option chains copied into the
    /// zone's chains: its rules are in `<zone>-fw` and `<zone>-adm`.)
    #[test]
    fn nodbl_host_keeps_other_interfaces_blacklisting() {
        let ifaces = [("NET_IF", "net"), ("LOC_IF", "loc"), ("DMZ_IF", "dmz")];
        for (nodbl, _) in ifaces {
            let f = files(nodbl);
            let f: Vec<(&str, &str)> = f.iter().map(|(n, t)| (*n, t.as_str())).collect();
            let (mut c, _d) = case_ctx_with("v4-ifopts", &f);
            let iptables = crate::compiler::compile_to_preview(&mut c).unwrap();
            let nftables = case_preview_nftables("v4-ifopts", &f);
            for (iface, zone) in ifaces {
                let (chains, exclusion, nft_exclusion) = if iface == nodbl {
                    ([format!("{iface}_iop"), format!("{iface}_fop")], "! -s 198.51.100.7 ", "ip saddr != 198.51.100.7 ")
                } else {
                    ([format!("{zone}-fw"), format!("{zone}-adm")], "", "")
                };
                for chain in chains {
                    let rules: Vec<&str> = iptables.lines().filter(|l| l.starts_with(&format!("-A {chain} ")) && l.contains("--match-set SW_DBL4 src")).collect();
                    assert_eq!(rules, [format!("-A {chain} {exclusion}-m conntrack --ctstate NEW,INVALID,UNTRACKED -m set --match-set SW_DBL4 src -j dbl_src")], "nodbl on {nodbl}");
                    let rules: Vec<&str> = nftables.lines().filter(|l| l.starts_with(&format!("add rule ip shorewallng {chain} ")) && l.contains("ip saddr @SW_DBL4")).collect();
                    assert_eq!(rules, [format!("add rule ip shorewallng {chain} {nft_exclusion}ct state new,invalid,untracked ip saddr @SW_DBL4 counter jump dbl_src")], "nodbl on {nodbl}");
                }
            }
        }
    }
}
