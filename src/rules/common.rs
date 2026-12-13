// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The common rules (Perl: Misc.pm::add_common_rules and friends) and the mangle skeleton
//! (Perl: Tc.pm::setup_tc).

use super::*;
use crate::chains::{names, ChainId, Jump, Match, Table, DONT_DELETE, DONT_OPTIMIZE};
use crate::config::conf::dbl;
use crate::context::Ctx;
use crate::diag::ErrorKind;

/// A host entry as returned by `find_hosts_by_option`.
#[derive(Debug, Clone)]
pub struct HostEntry {
    pub interface: String,
    /// "" (interface entry), "ipsec" or "none"
    pub ipsec: String,
    pub net: String,
    pub exclusions: Vec<String>,
    pub value: u32,
}

impl Ctx {
    /// Interface name used as the base of per-interface chain names.
    pub fn ibase(&self, interface: &str) -> String {
        if self.conf.flag("USE_PHYSICAL_NAMES") {
            self.zones.lookup(interface).map(|i| i.base.clone()).unwrap_or_else(|| interface.to_string())
        } else {
            interface.to_string()
        }
    }

    /// `all_real_interfaces`
    // Perl: Zones.pm::all_real_interfaces
    pub fn real_interfaces(&self) -> Vec<String> {
        self.zones.all_real_interfaces()
    }

    /// Perl: Zones.pm::find_hosts_by_option
    pub fn find_hosts_by_option(&self, option: &str) -> Vec<HostEntry> {
        let mut v = Vec::new();
        let mut done: Vec<String> = Vec::new();
        for n in &self.zones.order_if {
            let i = &self.zones.interfaces[n];
            let val = i.opt(option);
            if i.zone.is_empty() && val != 0 {
                v.push(HostEntry { interface: n.clone(), ipsec: String::new(), net: self.family.allip().to_string(), exclusions: Vec::new(), value: val });
                done.push(n.clone());
            }
        }
        for z in self.zones.all_zones() {
            let Some(zone) = self.zones.find_zone(&z) else { continue };
            if zone.ztype & crate::zones::FIREWALL != 0 {
                continue;
            }
            let mut types: Vec<&String> = zone.hosts.keys().collect();
            if self.opts.test {
                types.sort();
            }
            for t in types {
                let ifs = &zone.hosts[t];
                let mut names: Vec<&String> = ifs.keys().collect();
                if self.opts.test {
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
                                v.push(HostEntry { interface: i.clone(), ipsec: h.ipsec.clone(), net: net.clone(), exclusions: h.exclusions.clone(), value: val });
                            }
                        }
                    }
                }
            }
        }
        v
    }

    // Perl: Chains.pm::source_exclusion (no exclusions only)
    pub(crate) fn source_exclusion_name(&mut self, exclusions: &[String], target: ChainId) -> Result<ChainId> {
        if exclusions.is_empty() {
            return Ok(target);
        }
        let table = self.chains.get(target).table;
        let name = self.chains.new_exclusion_name(table);
        let c = self.chains.new_chain(table, &name)?;
        self.chains.set_optflags(c, crate::chains::DONT_MOVE);
        for e in exclusions {
            let m = self.imatch_source_net(e)?;
            self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
        }
        self.chains.add_ijump(c, Jump::G, crate::chains::To::Chain(target), vec![])?;
        Ok(c)
    }

    /// Perl: Rules.pm::process_reject_action (the REJECT_ACTION is always an inline action)
    fn process_reject_action(&mut self, action: &str, rejectref: ChainId) -> Result<()> {
        let save = self.rules.section;
        self.rules.section = super::POLICYACTION_SECTION;
        let file = self.rules.actions.get(action).map(|a| a.file.clone()).unwrap_or_default();
        self.diag.progress2(&format!("Processing {} for chain reject...", file));
        self.process_inline(action, rejectref, Vec::new(), Vec::new(), "", "", super::Cols::dashes())?;
        // Perl sets $section = '' afterwards
        self.rules.section = save;
        Ok(())
    }

    /// Perl: Misc.pm::add_common_rules
    pub fn add_common_rules(&mut self) -> Result<()> {
        let family = self.family;
        let state: Vec<Match> = self.state_imatch(&self.conf.globals.blacklist_states.clone());
        let faststate = if self.conf.str("RELATED_DISPOSITION") == "ACCEPT" && self.conf.str("RELATED_LOG_LEVEL").is_empty() { "ESTABLISHED,RELATED" } else { "ESTABLISHED" };
        let rejectref = self.chains.id(Table::Filter, "reject")?;
        let reject_action = self.conf.str("REJECT_ACTION").to_string();
        if !reject_action.is_empty() {
            self.process_reject_action(&reject_action, rejectref)?;
            if !self.chains.terminating_chain(rejectref) {
                return Err(self.err(ErrorKind::InvalidValue, format!("The REJECT_ACTION ({}) is not terminating", reject_action)));
            }
        } else {
            if self.caps.have("ADDRTYPE")? {
                self.chains.add_ijump(rejectref, Jump::J, "DROP", vec![Match::new("addrtype", "--src-type BROADCAST")])?;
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
            if self.caps.have("ENHANCED_REJECT")? {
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
        // Perl: Misc.pm::create_docker_rules (early in the builtin chains)
        if self.conf.flag("DOCKER") {
            let bridge = self.conf.str("DOCKER_BRIDGE").to_string();
            let iref = self.zones.known_interface(&bridge);
            let est = self.state_imatch("ESTABLISHED,RELATED");
            self.chains.create_docker_rules(&bridge, iref.is_some(), iref.as_ref().is_some_and(|i| i.opt("routeback") != 0), est)?;
        }

        let dbl_v = self.conf.globals.dbl;
        let mut dynamicref: Option<ChainId> = None;
        let mut dbl_ipset = String::new();
        let mut dbl_src_target = String::new();
        let mut dbl_dst_target = String::new();
        if dbl_v != 0 {
            if dbl_v & dbl::CLASSIC != 0 {
                let level = self.conf.str("BLACKLIST_LOG_LEVEL").to_string();
                let tag = self.conf.globals.blacklist_log_tag.clone();
                let ld = self.chains.new_standard_chain("logdrop")?;
                self.chains.set_optflags(ld, DONT_OPTIMIZE | DONT_DELETE);
                self.add_rule_pair(ld, "DROP", &level, &tag)?;
                let lr = self.chains.new_standard_chain("logreject")?;
                self.chains.set_optflags(lr, DONT_OPTIMIZE | DONT_DELETE);
                self.add_rule_pair(lr, "reject", &level, &tag)?;
                let d = self.chains.new_standard_chain("dynamic")?;
                self.chains.set_optflags(d, DONT_OPTIMIZE);
                self.chains.add_commands(d, &["[ -f ${VARDIR}/.dynamic ] && cat ${VARDIR}/.dynamic >&3"]);
                dynamicref = Some(d);
            }
            if dbl_v & dbl::IPSET != 0 {
                // ipset-based blacklisting - not mutually exclusive with the classic type
                dbl_ipset = self.conf.globals.dbl_ipset_name.clone();
                let dbl_level = self.conf.globals.dbl_level.clone();
                let dbl_tag = self.conf.globals.dbl_tag.clone();
                let dbl_timeout = self.conf.globals.dbl_timeout;
                if dbl_timeout != 0 {
                    dbl_src_target = if dbl_v & dbl::SRC_DST == dbl::SRC_DST { "dbl_src".into() } else { "dbl_log".into() };
                    let c = self.chains.new_standard_chain(&dbl_src_target)?;
                    self.chains.log_irule_limit(&dbl_level, c, "dbl_log", "DROP", &[], &dbl_tag, false, vec![])?;
                    if dbl_v & dbl::NOUPDATE == 0 {
                        let t = format!("SET --add-set {} src --exist --timeout {}", dbl_ipset, dbl_timeout);
                        self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
                    }
                    self.chains.add_ijump(c, Jump::J, "DROP", vec![])?;
                    if dbl_src_target == "dbl_src" {
                        dbl_dst_target = "dbl_dst".into();
                        let c = self.chains.new_standard_chain("dbl_dst")?;
                        self.chains.log_irule_limit(&dbl_level, c, "dbl_log", "DROP", &[], &dbl_tag, false, vec![])?;
                        let t = format!("SET --add-set {} dst --exist --timeout {}", dbl_ipset, dbl_timeout);
                        self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
                        self.chains.add_ijump(c, Jump::J, "DROP", vec![])?;
                    } else {
                        dbl_dst_target = dbl_src_target.clone();
                    }
                } else if !dbl_level.is_empty() {
                    dbl_src_target = "dbl_log".into();
                    dbl_dst_target = "dbl_log".into();
                    let c = self.chains.new_standard_chain("dbl_log")?;
                    self.chains.log_irule_limit(&dbl_level, c, "dbl_log", "DROP", &[], &dbl_tag, false, vec![])?;
                    self.chains.add_ijump(c, Jump::J, "DROP", vec![])?;
                } else {
                    dbl_src_target = "DROP".into();
                    dbl_dst_target = "DROP".into();
                }
            }
        }

        self.setup_mss()?;

        if self.conf.flag("FASTACCEPT") {
            let out = self.chains.id(Table::Filter, "OUTPUT")?;
            let m = self.state_imatch(faststate);
            self.chains.add_ijump(out, Jump::J, "ACCEPT", m)?;
        }

        // sfilter
        let policy_raw = self.conf.str("SFILTER_DISPOSITION").to_string();
        let level = self.conf.str("SFILTER_LOG_LEVEL").to_string();
        let tag = self.conf.str("SFILTER_LOG_TAG").to_string();
        let audit = policy_raw.starts_with("A_");
        let policy = policy_raw.trim_start_matches("A_").to_string();
        let target: String = if !level.is_empty() || audit {
            let c = self.chains.new_standard_chain("sfilter")?;
            self.chains.log_irule_limit(&level, c, "sfilter", &policy, &[], &tag, false, vec![])?;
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
        let have_ipsec = self.zones.have_ipsec;
        let ipsec_in: Vec<Match> = if have_ipsec { vec![Match::new("policy", "--pol none --dir in")] } else { Vec::new() };
        let target1: String = if have_ipsec {
            // sfilter1 is used in the FORWARD chain where traffic entering the interface may
            // leave it encrypted ('--dir out' cannot be used in the input chain)
            let c = self.chains.new_standard_chain("sfilter1")?;
            self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::new("policy", "--pol ipsec --dir out")])?;
            self.chains.log_irule_limit(&level, c, "sfilter1", &policy, &[], &tag, false, vec![])?;
            if audit {
                let t = format!("AUDIT --type {}", policy.to_lowercase());
                self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
            }
            self.chains.add_ijump(c, Jump::G, if policy == "REJECT" { "reject" } else { policy.as_str() }, vec![])?;
            "sfilter1".into()
        } else {
            target.clone()
        };
        let j1 = if have_ipsec { Jump::J } else { Jump::G };

        for interface in self.real_interfaces() {
            let base = self.ibase(&interface);
            for n in [names::forward_chain(&base), names::input_chain(&base), names::output_chain(&base), names::forward_option_chain(&base), names::input_option_chain(&base), names::output_option_chain(&base)] {
                self.chains.ensure_chain(Table::Filter, &n)?;
            }
            let iface = self.zones.find_interface(&interface)?;
            if iface.physical == "lo" {
                continue;
            }
            let fop = self.chains.id(Table::Filter, &names::forward_option_chain(&base))?;
            let iop = self.chains.id(Table::Filter, &names::input_option_chain(&base))?;
            let oop = self.chains.id(Table::Filter, &names::output_option_chain(&base))?;
            if iface.opt("ignore") & crate::zones::NO_SFILTER == 0 && iface.opt("rpfilter") == 0 {
                if !iface.filter.is_empty() {
                    for f in &iface.filter {
                        let mut m = self.imatch_source_net(f)?;
                        m.extend(ipsec_in.clone());
                        self.chains.add_ijump(fop, j1, target1.as_str(), m)?;
                        self.chains.get_mut(fop).filtered += 1;
                    }
                } else if iface.bridge == interface && self.conf.str("ROUTE_FILTER") != "on" && iface.opt("routeback") == 0 && iface.opt("routefilter") == 0 && iface.physical != "+" {
                    let mut m = self.imatch_dest_dev(&interface)?;
                    m.extend(ipsec_in.clone());
                    self.chains.add_ijump(fop, j1, target1.as_str(), m)?;
                    self.chains.get_mut(fop).filtered += 1;
                }
                for f in &iface.filter {
                    let mut m = self.imatch_source_net(f)?;
                    m.extend(ipsec_in.clone());
                    self.chains.add_ijump(iop, Jump::G, target.as_str(), m)?;
                    self.chains.get_mut(iop).filtered += 1;
                }
            }
            let setting = iface.opt("dbl");
            if setting != dbl::NONE {
                let (mut in_c, mut fwd_c, mut out_c) = (iop, fop, oop);
                let mut classic_target = dynamicref;
                let mut in_policy: Vec<Match> = if have_ipsec { vec![Match::new("policy", "--pol none --dir in")] } else { Vec::new() };
                let mut out_policy: Vec<Match> = if have_ipsec { vec![Match::new("policy", "--pol none --dir out")] } else { Vec::new() };
                let nodbl = iface.nodbl.clone();
                if let Some(first) = nodbl.first() {
                    if nodbl.len() > 1 || first.hosts.len() > 1 {
                        // complex case - an intermediate chain
                        let c = self.chains.new_standard_chain(&format!("{}_nobl", base))?;
                        for h in &nodbl {
                            for net in &h.hosts {
                                let m = self.imatch_source_net(net)?;
                                self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
                            }
                        }
                        self.chains.add_ijump(in_c, Jump::J, c, in_policy.clone())?;
                        self.chains.add_ijump(fwd_c, Jump::J, c, in_policy.clone())?;
                        in_c = c;
                        fwd_c = c;
                        if dbl_src_target != dbl_dst_target {
                            let c = self.chains.new_standard_chain(&format!("{}_ndbl", base))?;
                            for h in &nodbl {
                                for net in &h.hosts {
                                    let m = self.imatch_dest_net(net)?;
                                    self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
                                }
                            }
                            // Perl adds these jumps from the (already replaced) forward chain
                            self.chains.add_ijump(fwd_c, Jump::J, c, out_policy.clone())?;
                            self.chains.add_ijump(out_c, Jump::J, c, out_policy.clone())?;
                            out_c = c;
                        }
                        in_policy.clear();
                        out_policy.clear();
                    } else if !dbl_ipset.is_empty() {
                        let ipset = dbl_ipset.clone();
                        // easy case
                        let excl = |ctx: &mut Ctx, chain: ChainId, target: &str, src: bool, pol: &[Match]| -> Result<()> {
                            for net in &first.hosts {
                                let mut m = if src { ctx.imatch_source_net(&format!("!{}", net))? } else { ctx.imatch_dest_net(&format!("!{}", net))? };
                                m.extend(state.clone());
                                m.extend(pol.iter().cloned());
                                m.push(Match::new("set", format!("--match-set {} {}", ipset, if src { "src" } else { "dst" })));
                                ctx.chains.add_ijump(chain, Jump::J, target, m)?;
                            }
                            Ok(())
                        };
                        if setting & dbl::SRC != 0 {
                            excl(self, in_c, &dbl_src_target, true, &in_policy)?;
                            excl(self, fwd_c, &dbl_src_target, true, &in_policy)?;
                        }
                        if setting & dbl::DST != 0 {
                            excl(self, fwd_c, &dbl_dst_target, false, &out_policy)?;
                            excl(self, out_c, &dbl_dst_target, false, &out_policy)?;
                        }
                        // Perl clears the shared $dbl_ipset here ("All ipset jumps have been
                        // added"), so later interfaces get no ipset blacklisting at all
                        dbl_ipset.clear();
                    }
                    if setting & dbl::CLASSIC != 0 {
                        let c = self.chains.new_standard_chain(&format!("{}_ncbl", base))?;
                        for h in &nodbl {
                            for net in &h.hosts {
                                let m = self.imatch_source_net(net)?;
                                self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
                            }
                        }
                        let d = dynamicref.ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: dynamic chain"))?;
                        self.chains.add_ijump(c, Jump::J, d, vec![])?;
                        classic_target = Some(c);
                    }
                }
                if !dbl_ipset.is_empty() {
                    let ipset = dbl_ipset.clone();
                    let add = |ctx: &mut Ctx, chain: ChainId, target: &str, dir: &str, pol: &[Match]| -> Result<()> {
                        let mut m = state.clone();
                        m.extend(pol.iter().cloned());
                        m.push(Match::new("set", format!("--match-set {} {}", ipset, dir)));
                        ctx.chains.add_ijump(chain, Jump::J, target, m)?;
                        Ok(())
                    };
                    if setting & dbl::SRC != 0 {
                        add(self, in_c, &dbl_src_target, "src", &in_policy)?;
                        add(self, fwd_c, &dbl_src_target, "src", &in_policy)?;
                    }
                    if setting & dbl::DST != 0 {
                        add(self, fwd_c, &dbl_dst_target, "dst", &out_policy)?;
                        add(self, out_c, &dbl_dst_target, "dst", &out_policy)?;
                    }
                }
                if setting & dbl::CLASSIC != 0 {
                    let d = classic_target.ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: dynamic chain"))?;
                    let mut m = state.clone();
                    m.extend(in_policy.clone());
                    self.chains.add_ijump(in_c, Jump::J, d, m.clone())?;
                    self.chains.add_ijump(fwd_c, Jump::J, d, m)?;
                }
            }
            if self.conf.flag("FASTACCEPT") {
                for c in [fop, iop] {
                    let m = self.state_imatch(faststate);
                    if let Some(i) = self.chains.add_ijump(c, Jump::J, "ACCEPT", m)? {
                        self.chains.get_mut(c).rules[i].comment = String::new();
                    }
                }
            }
        }
        for n in ["sfilter", "sfilter1"] {
            if let Some(c) = self.chains.find(Table::Filter, n) {
                if self.chains.get(c).references.is_empty() {
                    self.chains.get_mut(c).referenced = false;
                }
            }
        }
        // rpfilter
        let list = self.zones.find_interfaces_by_option("rpfilter", false);
        if !list.is_empty() {
            let policy_raw = self.conf.str("RPFILTER_DISPOSITION").to_string();
            let level = self.conf.str("RPFILTER_LOG_LEVEL").to_string();
            let tag = self.conf.globals.rpfilter_log_tag.clone();
            let audit = policy_raw.starts_with("A_");
            let policy = policy_raw.trim_start_matches("A_").to_string();
            let target: String = if !level.is_empty() || audit {
                let c = self.chains.ensure_mangle_chain("rplog")?;
                self.chains.log_irule_limit(&level, c, "rplog", &policy, &[], &tag, false, vec![])?;
                if audit {
                    let t = format!("AUDIT --type {}", policy.to_lowercase());
                    self.chains.add_ijump(c, Jump::J, t.as_str(), vec![])?;
                }
                self.chains.add_ijump(c, Jump::G, if policy == "REJECT" { "reject" } else { policy.as_str() }, vec![])?;
                "rplog".into()
            } else if policy == "REJECT" {
                "reject".into()
            } else {
                policy.clone()
            };
            let rp = self.chains.ensure_mangle_chain("rpfilter")?;
            if family == Family::Ipv4 {
                for i in &list {
                    if self.zones.get_interface_option(i, "dhcp")?.unwrap_or(0) != 0 {
                        self.chains.add_ijump(rp, Jump::J, "RETURN", vec![Match::s("0.0.0.0"), Match::p("17"), Match::new("dport", "67"), Match::new("sport", "68")])?;
                        break;
                    }
                }
            }
            let mut m = vec![Match::new("rpfilter", "--validmark --invert")];
            m.extend(self.state_imatch("NEW,RELATED,INVALID"));
            m.extend(ipsec_in.clone());
            self.chains.add_ijump(rp, Jump::J, target.as_str(), m)?;
        }

        // smurfs
        let list = self.find_hosts_by_option("nosmurfs");
        if !list.is_empty() {
            let c = self.chains.new_standard_chain("smurfs")?;
            let mut smurfdest = self.conf.str("SMURF_DISPOSITION").to_string();
            if !self.conf.str("SMURF_LOG_LEVEL").is_empty() {
                let sl = self.chains.new_chain(Table::Filter, "smurflog")?;
                let lv = self.conf.str("SMURF_LOG_LEVEL").to_string();
                let tag = self.conf.globals.smurf_log_tag.clone();
                self.chains.log_irule_limit(&lv, sl, "smurfs", "DROP", &[], &tag, false, vec![])?;
                if smurfdest == "A_DROP" {
                    self.chains.add_ijump(sl, Jump::J, "AUDIT --type drop", vec![])?;
                }
                self.chains.add_ijump(sl, Jump::J, "DROP", vec![])?;
                smurfdest = "smurflog".into();
            } else if smurfdest == "A_DROP" {
                self.verify_audit(&smurfdest, None, None)?;
            }
            let (zero, cast, mcast) = if family == Family::Ipv4 { ("0.0.0.0", "$ALL_BCASTS", "224.0.0.0/4") } else { ("::", "$ALL_ACASTS", "ff00::/8") };
            if self.caps.have("ADDRTYPE")? {
                self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::s(zero)])?;
                self.chains.add_ijump(c, Jump::G, smurfdest.as_str(), vec![Match::new("addrtype", "--src-type BROADCAST")])?;
            } else {
                self.chains.add_commands(c, &[&format!("for address in {}; do", cast)]);
                self.chains.incr_cmd_level(c);
                self.chains.add_ijump(c, Jump::G, smurfdest.as_str(), vec![Match::s("$address")])?;
                self.chains.decr_cmd_level(c);
                self.chains.add_commands(c, &["done"]);
            }
            self.chains.add_ijump(c, Jump::G, smurfdest.as_str(), vec![Match::s(mcast)])?;
            let st = if self.caps.have("RAW_TABLE")? { "NEW,INVALID,UNTRACKED" } else { "NEW,INVALID" };
            for h in &list {
                let t = self.source_exclusion_name(&h.exclusions, c)?;
                let base = self.ibase(&h.interface);
                for n in [names::forward_option_chain(&base), names::input_option_chain(&base)] {
                    let oc = self.chains.id(Table::Filter, &n)?;
                    let mut m = self.state_imatch(st);
                    m.extend(self.imatch_source_net(&h.net)?);
                    if !h.ipsec.is_empty() && have_ipsec {
                        m.push(Match::new("policy", format!("--pol {} --dir in", h.ipsec)));
                    }
                    self.chains.add_ijump(oc, Jump::J, t, m)?;
                }
            }
        }

        // DHCP
        let dh = self.zones.find_interfaces_by_option("dhcp", false);
        if !dh.is_empty() {
            let ports = if family == Family::Ipv4 { "67:68" } else { "546:547" };
            for interface in dh {
                let base = self.ibase(&interface);
                for n in [names::input_option_chain(&base), names::output_option_chain(&base)] {
                    let c = self.chains.id(Table::Filter, &n)?;
                    if let Some(i) = self.chains.add_ijump(c, Jump::J, "ACCEPT", vec![Match::p(format!("udp --dport {}", ports))])? {
                        self.chains.get_mut(c).rules[i].dhcp = true;
                    }
                }
                let iface = self.zones.find_interface(&interface)?;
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
        }

        // tcpflags
        let list = self.find_hosts_by_option("tcpflags");
        if !list.is_empty() {
            let level = self.conf.str("TCP_FLAGS_LOG_LEVEL").to_string();
            let tag = self.conf.globals.tcp_flags_log_tag.clone();
            let mut disposition = self.conf.str("TCP_FLAGS_DISPOSITION").to_string();
            let audit = disposition.starts_with("A_");
            let c = self.chains.new_standard_chain("tcpflags")?;
            if !level.is_empty() {
                let lf = self.chains.new_standard_chain("logflags")?;
                let save = self.chains.log.logparms.clone();
                self.chains.log.logparms = format!("{}--log-ip-options ", save);
                self.chains.log_irule_limit(&level, lf, "logflags", &disposition, &[], &tag, false, vec![])?;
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
                self.require_capability("AUDIT_TARGET", &format!("TCP_FLAGS_DISPOSITION={}", disposition), true)?;
                self.verify_audit(&disposition, None, None)?;
            }
            for flags in ["tcp --tcp-flags ALL FIN,URG,PSH", "tcp --tcp-flags ALL NONE", "tcp --tcp-flags SYN,RST SYN,RST", "tcp --tcp-flags FIN,RST FIN,RST", "tcp --tcp-flags SYN,FIN SYN,FIN", "tcp --tcp-flags ACK,PSH,FIN PSH,FIN", "tcp --syn --sport 0"] {
                self.chains.add_ijump(c, Jump::G, disposition.as_str(), vec![Match::p(flags)])?;
            }
            for h in &list {
                let t = self.source_exclusion_name(&h.exclusions, c)?;
                let base = self.ibase(&h.interface);
                for n in [names::forward_option_chain(&base), names::input_option_chain(&base)] {
                    let oc = self.chains.id(Table::Filter, &n)?;
                    let mut m = vec![Match::p("tcp")];
                    m.extend(self.imatch_source_net(&h.net)?);
                    if !h.ipsec.is_empty() && have_ipsec {
                        m.push(Match::new("policy", format!("--pol {} --dir in", h.ipsec)));
                    }
                    self.chains.add_ijump(oc, Jump::J, t, m)?;
                }
            }
        }
        // upnp
        let mut announced = false;
        let list = self.zones.find_interfaces_by_option("upnp", false);
        if !list.is_empty() {
            self.diag.progress2("Compiling UPnP");
            let c = self.chains.new_nat_chain("UPnP")?;
            self.chains.set_optflags(c, DONT_OPTIMIZE);
            self.chains.add_commands(c, &["[ -s /${VARDIR}/.UPnP ] && cat ${VARDIR}/.UPnP >&3"]);
            let mut c1 = None;
            if self.conf.flag("MINIUPNPD") {
                let m = self.chains.new_nat_chain("MINIUPNPD-POSTROUTING")?;
                self.chains.set_optflags(m, DONT_OPTIMIZE);
                // Perl adds the restore command to the UPnP chain, not to MINIUPNPD-POSTROUTING
                self.chains.add_commands(c, &["[ -s /${VARDIR}/.MINIUPNPD-POSTROUTING ] && cat ${VARDIR}/.MINIUPNPD-POSTROUTING >&3"]);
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
        let list = self.zones.find_interfaces_by_option("upnpclient", false);
        if !list.is_empty() {
            if !announced {
                self.diag.progress2("Compiling UPnP");
            }
            for i in &list {
                let base = self.ibase(i);
                let c = self.chains.id(Table::Filter, &names::input_option_chain(&base))?;
                let physical = self.zones.find_interface(i)?.physical.clone();
                let vbase = self.zones.var_base(&physical).to_ascii_uppercase();
                let optional = self.zones.find_interface(i)?.opt("optional") != 0;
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
        self.setup_syn_flood_chains()?;
        Ok(())
    }

    // Perl: Misc.pm::setup_syn_flood_chains
    fn setup_syn_flood_chains(&mut self) -> Result<()> {
        let nzones = self.zones.non_firewall_zones().len();
        for c in self.rules.policy_chains.clone() {
            let ch = self.chains.get(c).clone();
            let limit = ch.synparams.clone();
            let name = format!("@{}", ch.synchain);
            if limit.is_empty() || self.chains.find(Table::Filter, &name).is_some() {
                continue;
            }
            let level = ch.loglevel.clone();
            let (cname, logname) = if nzones > 1 { (name.clone(), ch.synlog.clone()) } else { (format!("@{}", ch.name), format!("@{}", ch.logname)) };
            let sc = self.chains.new_chain(Table::Filter, &cname)?;
            self.chains.get_mut(sc).logname = logname.clone();
            let m = self.parse_matches(&limit)?;
            self.chains.add_ijump(sc, Jump::J, "RETURN", m)?;
            if !level.is_empty() {
                let limit: Vec<Match> = if self.chains.log.loglimit.is_empty() { vec![Match::new("limit", "--limit 5/min --limit-burst 5")] } else { self.chains.log.loglimit.clone() };
                self.chains.log_irule_limit(&level, sc, &logname, "DROP", &limit, "", false, vec![])?;
            }
            self.chains.add_ijump(sc, Jump::J, "DROP", vec![])?;
        }
        Ok(())
    }

    // Perl: Misc.pm::add_rule_pair
    fn add_rule_pair(&mut self, c: ChainId, target: &str, level: &str, tag: &str) -> Result<()> {
        if !level.is_empty() {
            let name = self.chains.get(c).name.clone();
            self.chains.log_irule_limit(level, c, &name, &target.to_ascii_uppercase(), &[], tag, false, vec![])?;
        }
        self.chains.add_ijump(c, Jump::J, target, vec![])?;
        Ok(())
    }

    // Perl: Misc.pm::setup_mss
    fn setup_mss(&mut self) -> Result<()> {
        let clamp = self.conf.str("CLAMPMSS").to_string();
        let clampmss = !clamp.is_empty() && !clamp.eq_ignore_ascii_case("no");
        let have_ipsec = self.zones.have_ipsec;
        let tcpmss_match = self.caps.have("TCPMSS_MATCH")?;
        let mut m = Vec::new();
        let mut option = String::new();
        if clampmss {
            if clamp.eq_ignore_ascii_case("yes") {
                option = "--clamp-mss-to-pmtu".to_string();
            } else {
                if tcpmss_match {
                    m.push(Match::new("tcpmss", format!("--mss {}:", clamp)));
                }
                option = format!("--set-mss {}", clamp);
            }
            if have_ipsec {
                m.push(Match::new("policy", "--pol none --dir out"));
            }
        }
        let mut chain = self.chains.id(Table::Mangle, "FORWARD")?;
        let interfaces = self.zones.find_interfaces_by_option("mss", false);
        if !interfaces.is_empty() {
            chain = self.chains.new_chain(Table::Filter, "settcpmss")?;
            let fwd = self.chains.id(Table::Filter, "FORWARD")?;
            self.chains.add_ijump(fwd, Jump::J, chain, vec![Match::p("tcp --tcp-flags SYN,RST SYN")])?;
            let (in_match, out_match) = if have_ipsec {
                (vec![Match::new("policy", "--pol none --dir in")], vec![Match::new("policy", "--pol none --dir out")])
            } else {
                (Vec::new(), Vec::new())
            };
            for i in &interfaces {
                let mss = self.zones.get_interface_option(i, "mss")?.unwrap_or(0);
                let mssmatch = if tcpmss_match { vec![Match::new("tcpmss", format!("--mss {}:", mss))] } else { Vec::new() };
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

    /// Perl: Tc.pm::setup_tc (mangle skeleton only)
    pub fn setup_tc(&mut self) -> Result<()> {
        if self.conf.flag("MANGLE_ENABLED") {
            use super::mangle as mg;
            let pre = self.chains.ensure_mangle_chain_n("tcpre", mg::PREROUTING, crate::chains::PREROUTE_RESTRICT)?;
            let out = self.chains.ensure_mangle_chain_n("tcout", mg::OUTPUT, crate::chains::OUTPUT_RESTRICT)?;
            let mf = self.caps.have("MANGLE_FORWARD")?;
            let (mut tcfor, mut tcpost, mut tcin) = (None, None, None);
            if mf {
                tcfor = Some(self.chains.ensure_mangle_chain_n("tcfor", mg::FORWARD, crate::chains::NO_RESTRICT)?);
                tcpost = Some(self.chains.ensure_mangle_chain_n("tcpost", mg::POSTROUTING, crate::chains::POSTROUTE_RESTRICT)?);
                tcin = Some(self.chains.ensure_mangle_chain_n("tcin", mg::INPUT, crate::chains::INPUT_RESTRICT)?);
            }
            let prerouting = self.chains.id(Table::Mangle, "PREROUTING")?;
            let output = self.chains.id(Table::Mangle, "OUTPUT")?;
            let mut mark_part = vec![];
            if !self.prov.routemarked_interfaces.is_empty() && !self.conf.flag("TC_EXPERT") {
                mark_part.push(Match::new("mark", format!("--mark 0/0x{:x}", self.conf.globals.provider_mask)));
                if !self.conf.flag("TRACK_PROVIDERS") {
                    // Perl: "overloading TRACK_PROVIDERS a bit"
                    for i in self.prov.routemarked_interfaces.clone() {
                        let m = self.imatch_source_dev(&i)?;
                        self.chains.add_ijump(prerouting, Jump::J, pre, m)?;
                    }
                }
            }
            self.chains.add_ijump(prerouting, Jump::J, pre, mark_part.clone())?;
            self.chains.add_ijump(output, Jump::J, out, mark_part)?;
            if mf {
                let mask = if self.caps.have("EXMARK")? && self.caps.have("FWMARK_RT_MASK")? { format!("/0x{:x}", self.conf.globals.provider_mask) } else { String::new() };
                let fwd = self.chains.id(Table::Mangle, "FORWARD")?;
                if self.conf.flag("FORWARD_CLEAR_MARK") {
                    self.chains.add_ijump(fwd, Jump::J, format!("MARK --set-mark 0{}", mask).as_str(), vec![])?;
                }
                self.chains.add_ijump(fwd, Jump::J, tcfor.unwrap(), vec![])?;
                let post = self.chains.id(Table::Mangle, "POSTROUTING")?;
                self.chains.add_ijump(post, Jump::J, tcpost.unwrap(), vec![])?;
                let inp = self.chains.id(Table::Mangle, "INPUT")?;
                self.chains.add_ijump(inp, Jump::J, tcin.unwrap(), vec![])?;
            }
        }
        self.setup_tc_script()?;
        if self.conf.flag("MANGLE_ENABLED") {
            self.process_mangle_files()?;
        }
        Ok(())
    }

    /// True if the file exists and contains something other than comments and blank lines.
    /// Legacy files that Shorewall 5.2 converts with `shorewall update` are
    /// errors (README: dropped features).
    pub fn check_legacy_files(&self) -> Result<()> {
        for (f, new) in [("masq", "snat"), ("tcrules", "mangle"), ("blacklist", "blrules"), ("routestopped", "stoppedrules"), ("notrack", "conntrack"), ("tos", "mangle")] {
            if self.file_has_entries(f) {
                let p = self.config_path.find_file(f);
                return Err(Error::config(
                    ErrorKind::Dropped,
                    format!("the {} file ({}) is no longer supported; convert it to a {} file with Shorewall 5.2 ('shorewall update') (see the list of dropped features in README.md)", f, p.display(), new),
                    None,
                ));
            }
        }
        // Perl: Compiler.pm::compiler and Misc.pm::add_common_rules (run_user_exit):
        // these two user exits are Perl code run inside the compiler
        for f in ["compile", "initdone"] {
            if self.file_has_entries(f) {
                let p = self.config_path.find_file(f);
                return Err(Error::config(
                    ErrorKind::Dropped,
                    format!("the {} user exit ({}) is Perl code run by the compiler; embedded Perl is no longer supported (see the list of dropped features in README.md)", f, p.display()),
                    None,
                ));
            }
        }
        Ok(())
    }

    pub fn file_has_entries(&self, name: &str) -> bool {
        let p = self.config_path.find_file(name);
        match std::fs::read_to_string(&p) {
            Ok(t) => t.lines().any(|l| {
                let l = l.trim();
                !l.is_empty() && !l.starts_with('#') && !l.starts_with("?FORMAT")
            }),
            Err(_) => false,
        }
    }
}
