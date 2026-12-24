// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The zone matrix: the jumps from the builtin and interface chains to the rules chains, and the interface option chains.

use crate::config::capabilities::Cap;
use crate::config::values::Optimize;
use super::*;
use crate::chains::logging::LogRule;
use crate::chains::{names, ChainId, Jump, Match, OptFlags, Table, To};
use indexmap::IndexMap;
use crate::ruleset::RuleBuilder;
use crate::diag::ErrorKind;
use crate::zones::{HostGroup, HostType, Zone, ZoneType};
use indexmap::IndexSet;

/// State of one `generate_matrix` run.
#[derive(Default)]
pub struct MatrixState {
    input_jump_added: IndexSet<String>,
    output_jump_added: IndexSet<String>,
    forward_jump_added: IndexSet<String>,
    ipsec_jump_added: IndexSet<String>,
    vservers: Vec<String>,
}

/// One network of a zone's host group and the interface it is on: what
/// the jumps of the rule matrix are generated for.
#[derive(Clone, Copy)]
struct HostNet<'a> {
    zone: &'a str,
    interface: &'a str,
    h: &'a HostGroup,
    net: &'a str,
    /// The interface is a bridge port.
    isport: bool,
    /// The bridge of a bridge port.
    bridge: &'a str,
}

/// A nested zone, and whether a parent zone has DNAT or conntrack rules
/// (the result of `handle_nested_zone`).
#[derive(Debug, Clone, Copy, Default)]
struct Nesting {
    nested: bool,
    parenthasnat: bool,
    parenthasnotrack: bool,
}

impl RuleBuilder<'_> {
    fn filter_id(&self, name: &str) -> Result<ChainId> {
        self.chains.id(Table::Filter, name)
    }

    /// Move the interface option chains' rules into the interface chains;
    /// with blacklist rules, see `add_interface_options_bl`.
    pub fn add_interface_options(&mut self, blrules: bool) -> Result<()> {
        if blrules {
            return self.add_interface_options_bl();
        }
        for interface in self.real_interfaces() {
            let base = self.ibase(&interface);
            for which in [IfaceChain::Input, IfaceChain::Forward, IfaceChain::Output] {
                let (o, c) = match which {
                    IfaceChain::Input => (names::input_option_chain(&base), names::input_chain(&base)),
                    IfaceChain::Forward => (names::forward_option_chain(&base), names::forward_chain(&base)),
                    IfaceChain::Output => (names::output_option_chain(&base), names::output_chain(&base)),
                };
                let oc = self.filter_id(&o)?;
                if !self.chains.get(oc).rules.is_empty() {
                    let cc = self.filter_id(&c)?;
                    self.chains.move_rules(oc, cc);
                    if self.cx.zones.interfaces.contains_key(&interface) {
                        self.rules.iface_chains.insert((interface.clone(), which));
                    }
                }
            }
        }
        Ok(())
    }

    /// `add_interface_options` when there are blacklist rules: copy the option chain
    /// rules into the rules chains, or jump to the option chains.
    fn add_interface_options_bl(&mut self) -> Result<()> {
        let mut input = IndexMap::new();
        let mut forward = IndexMap::new();
        let mut digest = IndexMap::new();
        for interface in self.real_interfaces() {
            let base = self.ibase(&interface);
            let ic = self.filter_id(&names::input_option_chain(&base))?;
            let fc = self.filter_id(&names::forward_option_chain(&base))?;
            for c in [ic, fc] {
                let ch = self.chains.get(c);
                let d: Vec<String> = ch.rules.iter().map(|r| crate::chains::emit::format_rule(ch, r, crate::chains::heredoc::Quote::Raw).replacen(&format!("-A {}", ch.name), "", 1)).collect();
                digest.insert(c, d.join(" |"));
            }
            input.insert(interface.clone(), ic);
            forward.insert(interface, fc);
        }
        let copy_options = |ctx: &RuleBuilder, i: &str| ctx.cx.zones.interface_zones(i).len() == 1;
        for zone1 in self.cx.zones.off_firewall_zones() {
            // in sorted order
            let mut input_interfaces = self.cx.zones.zone_interfaces(&zone1);
            input_interfaces.sort();
            let mut forward_interfaces = input_interfaces.clone();
            if input_interfaces.len() > 1 {
                let first = &digest[&input[&input_interfaces[0]]];
                if input_interfaces.iter().all(|i| &digest[&input[i]] == first) {
                    input_interfaces.truncate(1);
                }
                let first = &digest[&forward[&forward_interfaces[0]]];
                if forward_interfaces.iter().all(|i| &digest[&forward[i]] == first) {
                    forward_interfaces.truncate(1);
                }
            }
            for zone2 in self.cx.zones.all_zones() {
                let Some(chainref) = self.chains.find(Table::Filter, &self.chains.rules_chain(&zone1, &zone2)) else { continue };
                let tofw = self.cx.zones.find_zone(&zone2).is_some_and(|z| z.ztype.is_firewall_or_vserver());
                let (ifs, map) = if tofw { (&input_interfaces, &input) } else { (&forward_interfaces, &forward) };
                if ifs.len() == 1 && copy_options(self, &ifs[0]) {
                    let c1 = map[&ifs[0]];
                    if !self.chains.get(c1).rules.is_empty() {
                        self.chains.copy_rules(c1, chainref, true);
                        self.chains.get_mut(chainref).referenced = true;
                    }
                } else {
                    for i in ifs.clone() {
                        let c1 = map[&i];
                        let m = if ifs.len() > 1 { self.imatch_source_dev(&i)? } else { Vec::new() };
                        self.chains.add_ijump(chainref, Jump::J, To::Chain(c1), m)?;
                    }
                }
            }
        }
        let mut z1s = vec![self.cx.zones.firewall_zone().to_string()];
        z1s.extend(self.cx.zones.vserver_zones());
        for zone1 in z1s {
            for zone2 in self.cx.zones.off_firewall_zones() {
                let Some(chainref) = self.chains.find(Table::Filter, &self.chains.rules_chain(&zone1, &zone2)) else { continue };
                let mut ifs = self.cx.zones.zone_interfaces(&zone2);
                ifs.sort();
                for i in ifs {
                    let base = self.ibase(&i);
                    let c1 = self.filter_id(&names::output_option_chain(&base))?;
                    if !self.chains.get(c1).rules.is_empty() {
                        self.chains.copy_rules(c1, chainref, true);
                        self.chains.get_mut(chainref).referenced = true;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn rules_target(&mut self, zone: &str, zone1: &str) -> Result<String> {
        let chain = self.chains.rules_chain(zone, zone1);
        let c = self.chains.find(Table::Filter, &chain);
        if let Some(c) = c {
            if self.chains.get(c).referenced {
                return Ok(chain);
            }
        }
        if zone == zone1 {
            return Ok("ACCEPT".into());
        }
        let c = c.ok_or_else(|| self.err(ErrorKind::Syntax, format!("internal error: no chain {}", chain)))?;
        let policy = self.chains.get(c).policy().unwrap_or("").to_string();
        if policy != "CONTINUE" {
            let p = self.chains.get(c).policychain().ok_or_else(|| Error::config(ErrorKind::Undefined, format!("internal error: chain {} has no policy chain", chain), None))?;
            if p != c {
                return Ok(self.chains.get(p).name.clone());
            }
            return Ok(if policy == "REJECT" { "reject".into() } else { policy });
        }
        Ok(String::new())
    }

    /// The IPsec policy match of incoming traffic from a zone's hosts. A super
    /// zone (one with an IPsec sub-zone) gets none.
    pub(crate) fn match_ipsec_in(&self, zone: &str, h: &HostGroup) -> Vec<Match> {
        let Some(z) = self.cx.zones.find_zone(zone) else { return Vec::new() };
        if z.super_ || z.ztype == ZoneType::Vserver {
            return Vec::new();
        }
        let o = &z.options;
        let m = if z.ztype == ZoneType::Ipsec {
            format!("--dir in --pol ipsec {}{}", o.in_out.ipsec, o.in_.ipsec)
        } else if self.cx.zones.have_ipsec {
            format!("--dir in --pol {} {}{}", h.htype.policy(), o.in_out.ipsec, o.in_.ipsec)
        } else {
            return Vec::new();
        };
        vec![Match::module("policy", m)]
    }

    /// The IPsec policy match of outgoing traffic to a zone's hosts. As for
    /// incoming traffic, a super zone (one with an IPsec sub-zone) gets none:
    /// its hosts are reached with and without encryption.
    pub(crate) fn match_ipsec_out(&self, zone: &str, h: &HostGroup) -> Vec<Match> {
        let Some(z) = self.cx.zones.find_zone(zone) else { return Vec::new() };
        if z.super_ || z.ztype == ZoneType::Vserver {
            return Vec::new();
        }
        let o = &z.options;
        let m = if z.ztype == ZoneType::Ipsec {
            format!("--dir out --pol ipsec {}{}", o.in_out.ipsec, o.out.ipsec)
        } else if self.cx.zones.have_ipsec {
            format!("--dir out --pol {} {}{}", h.htype.policy(), o.in_out.ipsec, o.out.ipsec)
        } else {
            return Vec::new();
        };
        vec![Match::module("policy", m)]
    }

    /// `imatch_source_dev( $interface, 1 )`: physdev only for bridge ports.
    pub(crate) fn imatch_source_dev_nodev(&self, interface: &str) -> Result<Vec<Match>> {
        let t = self.match_source_dev(interface, true)?;
        self.merge_matches(&t.into())
    }

    /// `imatch_dest_dev( $interface, 1 )`
    pub(crate) fn imatch_dest_dev_nodev(&self, interface: &str) -> Result<Vec<Match>> {
        let t = self.match_dest_dev(interface, true)?;
        self.merge_matches(&t.into())
    }

    fn vserver_hosts(&self, zone: &str) -> Vec<HostGroup> {
        self.cx.zones.find_zone(zone).and_then(|z| z.hosts.get(&HostType::Ip)).and_then(|t| t.get("%vserver%")).cloned().unwrap_or_default()
    }

    fn generate_dest_rules(&mut self, chainref: ChainId, chain: &str, z2: &str, matches: Vec<Match>) -> Result<()> {
        if self.cx.zones.zone_type(z2) == Some(ZoneType::Vserver) {
            for h in self.vserver_hosts(z2) {
                let excl = self.exclusion_target(&h.exclusions, chain, Table::Filter, false)?;
                for net in &h.hosts {
                    let mut m = self.imatch_dest_net(net)?;
                    m.extend(matches.clone());
                    self.chains.add_ijump(chainref, Jump::J, excl.as_str(), m)?;
                }
            }
        } else {
            self.chains.add_ijump(chainref, Jump::J, chain, matches)?;
        }
        Ok(())
    }

    fn generate_source_rules(&mut self, outchain: ChainId, z1: &str, z2: &str, matches: Vec<Match>) -> Result<()> {
        let chain = self.rules_target(z1, z2)?;
        if !chain.is_empty() && chain != "NONE" {
            for h in self.vserver_hosts(z1) {
                let ipsec = self.match_ipsec_in(z1, &h);
                let excl = self.exclusion_target(&h.exclusions, &chain, Table::Filter, true)?;
                for net in &h.hosts {
                    let mut m = self.imatch_source_net(net)?;
                    m.extend(matches.clone());
                    m.extend(ipsec.clone());
                    self.generate_dest_rules(outchain, &excl, z2, m)?;
                }
            }
        }
        Ok(())
    }

    fn handle_loopback_traffic(&mut self) -> Result<()> {
        let mut zones = self.cx.zones.vserver_zones();
        zones.push(self.cx.zones.firewall_zone().to_string());
        let natout = self.chains.id(Table::Nat, "OUTPUT")?;
        let rawout = self.chains.find(Table::Raw, "OUTPUT");
        let mut rulenum = 0;
        let loopback = !self.cx.zones.loopback_zones.is_empty();
        let lo = self.cx.zones.loopback_interface.clone();
        let loref = self.cx.zones.known_interface(&lo);
        let iface_match = self.cx.cfg.caps.feature(Cap::IfaceMatch);
        let mut unmanaged = false;
        let mut outchain: Option<ChainId> = None;
        let mut rule: Vec<Match> = Vec::new();
        let output = self.filter_id("OUTPUT")?;
        if zones.len() > 1 {
            let c = self.chains.new_standard_chain("loopback")?;
            let m = if iface_match { vec![Match::module("iface", "--dev-out --loopback")] } else { vec![Match::o(lo.clone())] };
            self.chains.add_ijump(output, Jump::J, c, m)?;
            outchain = Some(c);
        } else {
            unmanaged = loref.as_ref().is_some_and(|i| i.opt("unmanaged") != 0);
            if unmanaged {
                let m = if iface_match { vec![Match::module("iface", "--dev-out --loopback")] } else { vec![Match::o(lo.clone())] };
                self.chains.add_ijump(output, Jump::J, "ACCEPT", m)?;
            } else {
                outchain = Some(output);
                rule = if iface_match { vec![Match::module("iface", "--dev-out --loopback")] } else { vec![Match::o(lo.clone())] };
            }
        }
        for z1 in &zones {
            let type1 = self.cx.zones.zone_type(z1);
            let natref = self.chains.find(Table::Nat, &names::dnat_chain(z1));
            let notrackref = self.chains.find(Table::Raw, &names::notrack_chain(z1));
            if type1 == Some(ZoneType::Firewall) {
                for z2 in &zones {
                    if z1 == z2 && (loopback || unmanaged) {
                        continue;
                    }
                    let chain = self.rules_target(z1, z2)?;
                    if !chain.is_empty() {
                        // an unmanaged loopback interface has no output chain
                        let oc = outchain.ok_or_else(|| self.err(ErrorKind::InvalidValue, "Can't add rules to the unmanaged loopback interface"))?;
                        self.generate_dest_rules(oc, &chain, z2, rule.clone())?;
                    }
                }
                if let (Some(n), Some(ro)) = (notrackref, rawout) {
                    if self.chains.get(n).referenced {
                        self.chains.add_ijump(ro, Jump::J, n, vec![])?;
                    }
                }
            } else {
                let oc = outchain.ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: loopback chain"))?;
                for z2 in &zones {
                    self.generate_source_rules(oc, z1, z2, rule.clone())?;
                }
                if let (Some(n), Some(ro)) = (notrackref, rawout) {
                    if self.chains.get(n).referenced {
                        let nn = self.chains.get(n).name.clone();
                        for h in self.vserver_hosts(z1) {
                            let excl = self.exclusion_target(&h.exclusions, &nn, Table::Raw, true)?;
                            let ipsec = self.match_ipsec_in(z1, &h);
                            for net in &h.hosts {
                                let mut m = self.imatch_source_net(net)?;
                                m.extend(ipsec.clone());
                                let idx = self.chains.next_insert(ro);
                                self.chains.insert_ijump(ro, Jump::J, excl.as_str(), idx, m)?;
                            }
                        }
                    }
                }
            }
            if let Some(nr) = natref.filter(|c| self.chains.get(*c).referenced) {
                let nn = self.chains.get(nr).name.clone();
                let hosts: Vec<HostGroup> = self.cx.zones.find_zone(z1).map(|z| z.hosts.values().filter_map(|t| t.get("%vserver%")).flatten().cloned().collect()).unwrap_or_default();
                for h in hosts {
                    let excl = self.exclusion_target(&h.exclusions, &nn, Table::Nat, true)?;
                    for net in &h.hosts {
                        let m = self.imatch_source_net(net)?;
                        self.chains.insert_ijump(natout, Jump::J, excl.as_str(), rulenum, m)?;
                        rulenum += 1;
                    }
                }
            }
        }
        Ok(())
    }

    fn add_interface_jumps(&mut self, st: &mut MatrixState, all: &[String]) -> Result<()> {
        let interfaces: Vec<String> = all.iter().filter(|i| i.as_str() != "%vserver%").cloned().collect();
        let lo = self.cx.zones.loopback_interface.clone();
        let mut lo_jump_added = !self.cx.zones.interface_zone(&lo).is_empty() && self.cx.zones.get_interface_option(&lo, "destonly")?.unwrap_or(0) == 0;
        for interface in all {
            let base = self.ibase(interface);
            let m = self.imatch_dest_dev(interface)?;
            let pr = self.chains.postrouting.clone();
            self.addnatjump(&pr, &format!("{}_snat", base), m)?;
        }
        if self.cx.cfg.conf.docker {
            self.addnatjump("POSTROUTING", "SHOREWALLNG", vec![])?;
        }
        for interface in &interfaces {
            let base = self.ibase(interface);
            let m = self.imatch_source_dev(interface)?;
            self.addnatjump("PREROUTING", &names::input_chain(&base), m)?;
            let m = self.imatch_dest_dev(interface)?;
            let pr = self.chains.postrouting.clone();
            self.addnatjump(&pr, &names::output_chain(&base), m)?;
            let m = self.imatch_dest_dev(interface)?;
            self.addnatjump(&pr, &names::masq_chain(&base), m)?;
            if self.cx.zones.known_interface(interface).is_some_and(|i| i.options.contains_key("rpfilter")) {
                let pre = self.chains.id(Table::Mangle, "PREROUTING")?;
                let m = self.imatch_source_dev(interface)?;
                let rp = self.chains.id(Table::Mangle, "rpfilter")?;
                self.chains.add_ijump(pre, Jump::J, rp, m)?;
            }
        }
        let input = self.filter_id("INPUT")?;
        let fwd = self.filter_id("FORWARD")?;
        let out = self.filter_id("OUTPUT")?;
        for interface in &interfaces {
            let base = self.ibase(interface);
            let forwardref = self.filter_id(&names::forward_chain(&base))?;
            let inputref = self.filter_id(&names::input_chain(&base))?;
            let outputref = self.filter_id(&names::output_chain(&base))?;
            let iface = self.cx.zones.find_interface(interface)?;
            if iface.physical == "+" && !lo_jump_added {
                lo_jump_added = true;
                self.add_lo_accept(input)?;
            }
            if iface.opt("port") != 0 {
                let bbase = self.ibase(&iface.bridge);
                let bfwd = self.filter_id(&names::forward_chain(&bbase))?;
                if iface.nets == 0 {
                    let mut m = self.imatch_source_dev_nodev(interface)?;
                    m.extend(self.imatch_dest_dev_nodev(interface)?);
                    self.chains.add_ijump(bfwd, Jump::J, "ACCEPT", m)?;
                }
                if !st.forward_jump_added.contains(interface) && self.use_forward_chain(interface, forwardref)? {
                    let m = self.imatch_source_dev_nodev(interface)?;
                    self.chains.add_ijump(bfwd, Jump::J, forwardref, m)?;
                }
                if !st.input_jump_added.contains(interface) && self.use_interface_chain(interface, IfaceChain::Input)? {
                    let bin = self.filter_id(&names::input_chain(&bbase))?;
                    let m = self.imatch_source_dev_nodev(interface)?;
                    self.chains.add_ijump(bin, Jump::J, inputref, m)?;
                }
                // the output jump is skipped for ports
            } else {
                if iface.nets == 0 && iface.opt("bridge") != 0 {
                    let mut m = self.imatch_source_dev(interface)?;
                    m.extend(self.imatch_dest_dev(interface)?);
                    self.chains.add_ijump(fwd, Jump::J, "ACCEPT", m)?;
                }
                if self.use_forward_chain(interface, forwardref)? && st.forward_jump_added.insert(interface.clone()) {
                    let m = self.imatch_source_dev(interface)?;
                    self.chains.add_ijump(fwd, Jump::J, forwardref, m)?;
                }
                if self.use_interface_chain(interface, IfaceChain::Input)? && st.input_jump_added.insert(interface.clone()) {
                    let m = self.imatch_source_dev(interface)?;
                    self.chains.add_ijump(input, Jump::J, inputref, m)?;
                }
                if self.use_interface_chain(interface, IfaceChain::Output)? && st.output_jump_added.insert(interface.clone()) {
                    let m = self.imatch_dest_dev(interface)?;
                    self.chains.add_ijump(out, Jump::J, outputref, m)?;
                }
            }
        }
        if !lo_jump_added {
            self.add_lo_accept(input)?;
        }
        self.handle_loopback_traffic()
    }

    fn add_lo_accept(&mut self, input: ChainId) -> Result<()> {
        if self.cx.cfg.caps.feature(Cap::IfaceMatch) {
            self.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::module("iface", "--dev-in --loopback")])?;
        } else {
            let lo = self.cx.zones.loopback_interface.clone();
            self.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::i(lo)])?;
        }
        Ok(())
    }

    fn handle_complex_zone(&mut self, st: &mut MatrixState, zone: &str) -> Result<()> {
        let zr = self.cx.zones.find_zone(zone).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
        let frwd = self.filter_id(&names::zone_forward_chain(zone))?;
        if let Some(mark) = zr.mark.filter(|m| *m != 0) {
            let t = format!("MARK --set-mark {}/{}", crate::domatch::in_hex(mark), crate::domatch::in_hex(self.cx.cfg.conf.globals.zone_mask));
            self.chains.add_ijump(frwd, Jump::J, t.as_str(), vec![])?;
        }
        if self.cx.zones.have_ipsec {
            let source = zr.hosts.get(&HostType::Ipsec).cloned().unwrap_or_default();
            let mut ifs: Vec<&String> = source.keys().collect();
            if self.cx.cfg.opts.test {
                ifs.sort();
            }
            let fwd = self.filter_id("FORWARD")?;
            for interface in ifs {
                let base = self.ibase(interface);
                let mut sourcechain = self.filter_id(&names::forward_chain(&base))?;
                let iface = self.cx.zones.find_interface(interface)?;
                if iface.opt("destonly") != 0 {
                    continue;
                }
                let mut interfacematch = Vec::new();
                if self.use_forward_chain(interface, sourcechain)? {
                    if iface.ports != 0 && iface.opt("bridge") != 0 {
                        interfacematch = self.imatch_source_dev(interface)?;
                        if st.ipsec_jump_added.insert(zone.to_string()) {
                            self.chains.copy_rules(sourcechain, frwd, true);
                        }
                        sourcechain = fwd;
                    } else if iface.opt("port") != 0 {
                        if st.forward_jump_added.insert(interface.clone()) {
                            let bbase = self.ibase(&iface.bridge);
                            let bf = self.filter_id(&names::forward_chain(&bbase))?;
                            let m = self.imatch_source_dev_nodev(interface)?;
                            self.chains.add_ijump(bf, Jump::J, sourcechain, m)?;
                        }
                    } else if st.forward_jump_added.insert(interface.clone()) {
                        let m = self.imatch_source_dev(interface)?;
                        self.chains.add_ijump(fwd, Jump::J, sourcechain, m)?;
                    }
                } else {
                    if iface.opt("port") != 0 {
                        let bbase = self.ibase(&iface.bridge);
                        sourcechain = self.filter_id(&names::forward_chain(&bbase))?;
                        interfacematch = self.imatch_source_dev_nodev(interface)?;
                    } else {
                        sourcechain = fwd;
                        interfacematch = self.imatch_source_dev(interface)?;
                    }
                    let ifwd = self.filter_id(&names::forward_chain(&base))?;
                    self.chains.move_rules(ifwd, frwd);
                }
                let jump = if zr.parents.is_empty() { Jump::G } else { Jump::J };
                let frwdname = self.chains.get(frwd).name.clone();
                for h in &source[interface] {
                    let ipsec = self.match_ipsec_in(zone, h);
                    let t = self.exclusion_target(&h.exclusions, &frwdname, Table::Filter, true)?;
                    for net in &h.hosts {
                        let mut m = interfacematch.clone();
                        m.extend(self.imatch_source_net(net)?);
                        m.extend(ipsec.clone());
                        self.chains.add_ijump(sourcechain, jump, t.as_str(), m)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_nested_zone(&mut self, zone: &str, zr: &Zone) -> Nesting {
        let (mut nested, mut parenthasnat, mut parenthasnotrack) = (true, false, false);
        for parent in &zr.parents {
            if self.chains.find(Table::Nat, &names::dnat_chain(parent)).is_some_and(|c| self.chains.get(c).referenced) {
                parenthasnat = true;
            }
            if self.chains.find(Table::Raw, &names::notrack_chain(parent)).is_some_and(|c| self.chains.get(c).referenced) {
                parenthasnotrack = true;
            }
            if parenthasnat && parenthasnotrack {
                break;
            }
        }
        if parenthasnat || parenthasnotrack {
            for zone1 in self.cx.zones.all_zones() {
                let rc = self.chains.rules_chain(zone, &zone1);
                if self.chains.find(Table::Filter, &rc).is_some_and(|c| self.chains.get(c).policy() == Some("CONTINUE")) {
                    nested = false;
                    break;
                }
            }
        } else {
            nested = false;
        }
        Nesting { nested, parenthasnat, parenthasnotrack }
    }

    fn add_output_jumps(&mut self, st: &mut MatrixState, hn: &HostNet) -> Result<()> {
        let HostNet { zone, interface, h, net, isport, bridge } = *hn;
        let fw = self.cx.zones.firewall_zone().to_string();
        let chain1 = self.rules_target(&fw, zone)?;
        let chain1ref = self.chains.find(Table::Filter, &chain1);
        let nextchain = self.exclusion_target(&h.exclusions, &chain1, Table::Filter, false)?;
        let base = self.ibase(interface);
        let interfacechainref = self.filter_id(&names::output_chain(&base))?;
        let dest = self.imatch_dest_net(net)?;
        let ipsec_out = self.match_ipsec_out(zone, h);
        let zone_ifs = self.cx.zones.zone_interfaces(zone).len();
        let out = self.filter_id("OUTPUT")?;
        let mut use_output = false;
        let outputref;
        let mut interfacematch = Vec::new();
        if !st.vservers.is_empty() || self.use_interface_chain(interface, IfaceChain::Output)? || (!self.chains.get(interfacechainref).rules.is_empty() && chain1ref.is_none()) || zone_ifs > 1 {
            outputref = interfacechainref;
            if st.output_jump_added.insert(interface.to_string()) {
                if isport {
                    let bbase = self.ibase(bridge);
                    let bo = self.filter_id(&names::output_chain(&bbase))?;
                    let m = self.imatch_dest_dev_nodev(interface)?;
                    self.chains.add_ijump(bo, Jump::J, outputref, m)?;
                } else {
                    let m = self.imatch_dest_dev(interface)?;
                    self.chains.add_ijump(out, Jump::J, outputref, m)?;
                }
            }
            use_output = true;
            if !net.eq_ignore_ascii_case(crate::ipaddrs::IPV6_LINKLOCAL) {
                for vzone in st.vservers.clone() {
                    self.generate_source_rules(outputref, &vzone, zone, dest.clone())?;
                }
            }
        } else if isport {
            let bbase = self.ibase(bridge);
            outputref = self.filter_id(&names::output_chain(&bbase))?;
            interfacematch = self.imatch_dest_dev_nodev(interface)?;
        } else {
            outputref = out;
            interfacematch = self.imatch_dest_dev(interface)?;
        }
        let mut m = interfacematch.clone();
        m.extend(dest);
        m.extend(ipsec_out.clone());
        self.chains.add_ijump(outputref, Jump::J, nextchain.as_str(), m)?;
        if self.cx.family == Family::Ipv4 && h.options.get("broadcast").copied().unwrap_or(0) != 0 {
            let mut m = interfacematch;
            m.push(Match::d("255.255.255.255"));
            m.extend(ipsec_out);
            self.chains.add_ijump(outputref, Jump::J, nextchain.as_str(), m)?;
        }
        if !use_output {
            if let Some(c1) = chain1ref {
                self.chains.move_rules(interfacechainref, c1);
            }
        }
        Ok(())
    }

    /// The jumps to the zone's DNAT and conntrack chains (and the RETURNs
    /// of a nested zone). For a loopback zone they go in the OUTPUT chains
    /// of the nat and raw tables, matching the loopback interface as the
    /// output device: the connection is set up there, when the firewall
    /// sends its first packet, and a looped-back packet that reaches
    /// PREROUTING already has its connection, so rules there never apply.
    fn add_prerouting_jumps(&mut self, hn: &HostNet, nesting: Nesting) -> Result<()> {
        let HostNet { zone, interface, h, net, .. } = *hn;
        let Nesting { nested, parenthasnat, parenthasnotrack } = nesting;
        let dnat = self.chains.find(Table::Nat, &names::dnat_chain(zone)).filter(|c| self.chains.get(*c).referenced);
        let notrack = self.chains.find(Table::Raw, &names::notrack_chain(zone)).filter(|c| self.chains.get(*c).referenced);
        let ipsec_in = self.match_ipsec_in(zone, h);
        let source = self.imatch_source_net(net)?;
        let loopback = self.cx.zones.zone_type(zone) == Some(ZoneType::Loopback);
        let hook = if loopback { "OUTPUT" } else { "PREROUTING" };
        let mut m = if loopback { self.imatch_dest_dev(interface)? } else { self.imatch_source_dev(interface)? };
        m.extend(source.clone());
        m.extend(ipsec_in);
        if let Some(d) = dnat {
            let pre = self.chains.id(Table::Nat, hook)?;
            let dn = self.chains.get(d).name.clone();
            let t = self.exclusion_target(&h.exclusions, &dn, Table::Nat, true)?;
            self.chains.add_ijump(pre, Jump::J, t.as_str(), m.clone())?;
            // a jump that matches SOURCE keeps a DNAT chain whose rules match SOURCE
            // from being optimized
            if !source.is_empty() && self.cx.cfg.conf.optimize.contains(Optimize::SHORT_CHAINS) && self.chains.get(d).rules.iter().any(|r| r.header(crate::chains::Header::Source).is_some()) {
                self.chains.set_optflags(d, OptFlags::DONT_OPTIMIZE);
            }
        }
        if let Some(n) = notrack {
            let raw = self.chains.id(Table::Raw, hook)?;
            let nn = self.chains.get(n).name.clone();
            let t = self.exclusion_target(&h.exclusions, &nn, Table::Raw, true)?;
            let idx = self.chains.next_insert(raw);
            self.chains.insert_ijump(raw, Jump::J, t.as_str(), idx, m.clone())?;
        }
        if nested {
            if parenthasnat {
                let pre = self.chains.id(Table::Nat, hook)?;
                self.chains.add_ijump(pre, Jump::J, "RETURN", m.clone())?;
            }
            if parenthasnotrack {
                let raw = self.chains.id(Table::Raw, hook)?;
                let idx = self.chains.next_insert(raw);
                self.chains.insert_ijump(raw, Jump::J, "RETURN", idx, m)?;
            }
        }
        Ok(())
    }

    fn add_input_jumps(&mut self, st: &mut MatrixState, hn: &HostNet) -> Result<()> {
        let HostNet { zone, interface, h, net, isport, bridge } = *hn;
        let fw = self.cx.zones.firewall_zone().to_string();
        let chain2 = self.rules_target(zone, &fw)?;
        let chain2ref = self.chains.find(Table::Filter, &chain2);
        let base = self.ibase(interface);
        let interfacechainref = self.filter_id(&names::input_chain(&base))?;
        let source = self.imatch_source_net(net)?;
        let ipsec_in = self.match_ipsec_in(zone, h);
        let input = self.filter_id("INPUT")?;
        let inputref;
        let mut interfacematch = Vec::new();
        let mut use_input = false;
        if !st.vservers.is_empty() || self.use_interface_chain(interface, IfaceChain::Input)? || chain2.is_empty() || (!self.chains.get(interfacechainref).rules.is_empty() && chain2ref.is_none()) {
            inputref = interfacechainref;
            if st.input_jump_added.insert(interface.to_string()) {
                if isport {
                    let bbase = self.ibase(bridge);
                    let bi = self.filter_id(&names::input_chain(&bbase))?;
                    let m = self.imatch_source_dev_nodev(interface)?;
                    self.chains.add_ijump(bi, Jump::J, inputref, m)?;
                } else {
                    let m = self.imatch_source_dev(interface)?;
                    self.chains.add_ijump(input, Jump::J, inputref, m)?;
                }
            }
            use_input = true;
            if !net.eq_ignore_ascii_case(crate::ipaddrs::IPV6_LINKLOCAL) {
                for vzone in st.vservers.clone() {
                    let target = self.rules_target(zone, &vzone)?;
                    if !target.is_empty() {
                        let mut m = source.clone();
                        m.extend(ipsec_in.clone());
                        self.generate_dest_rules(inputref, &target, &vzone, m)?;
                    }
                }
            }
        } else if isport {
            let bbase = self.ibase(bridge);
            inputref = self.filter_id(&names::input_chain(&bbase))?;
            interfacematch = self.imatch_source_dev_nodev(interface)?;
        } else {
            inputref = input;
            interfacematch = self.imatch_source_dev(interface)?;
        }
        if !chain2.is_empty() {
            let mut m = interfacematch;
            m.extend(source);
            m.extend(ipsec_in);
            let t = self.exclusion_target(&h.exclusions, &chain2, Table::Filter, true)?;
            self.chains.add_ijump(inputref, Jump::J, t.as_str(), m)?;
            if !use_input {
                if let Some(c2) = chain2ref {
                    self.chains.move_rules(interfacechainref, c2);
                }
            }
        }
        Ok(())
    }

    fn add_forward_jump(&mut self, st: &mut MatrixState, hn: &HostNet, frwd: ChainId) -> Result<()> {
        let HostNet { zone, interface, h, net, isport, bridge } = *hn;
        let base = self.ibase(interface);
        let source = self.imatch_source_net(net)?;
        let ipsec_in = self.match_ipsec_in(zone, h);
        let frwdname = self.chains.get(frwd).name.clone();
        let r = self.exclusion_target(&h.exclusions, &frwdname, Table::Filter, true)?;
        let forwardref = self.filter_id(&names::forward_chain(&base))?;
        let fwd = self.filter_id("FORWARD")?;
        if self.use_forward_chain(interface, forwardref)? {
            let mut m = source;
            m.extend(ipsec_in);
            self.chains.add_ijump(forwardref, Jump::J, r.as_str(), m)?;
            if st.forward_jump_added.insert(interface.to_string()) {
                if isport {
                    let bbase = self.ibase(bridge);
                    let bf = self.filter_id(&names::forward_chain(&bbase))?;
                    let m = self.imatch_source_dev_nodev(interface)?;
                    self.chains.add_ijump(bf, Jump::J, forwardref, m)?;
                } else {
                    let m = self.imatch_source_dev(interface)?;
                    self.chains.add_ijump(fwd, Jump::J, forwardref, m)?;
                }
            }
        } else {
            let (target_chain, mut m) = if isport {
                let bbase = self.ibase(bridge);
                (self.filter_id(&names::forward_chain(&bbase))?, self.imatch_source_dev_nodev(interface)?)
            } else {
                (fwd, self.imatch_source_dev(interface)?)
            };
            m.extend(source);
            m.extend(ipsec_in);
            self.chains.add_ijump(target_chain, Jump::J, r.as_str(), m)?;
            self.chains.move_rules(forwardref, frwd);
        }
        Ok(())
    }

    /// Drop destination zones whose policy-only chain is the same as the previous one.
    fn optimize1_zones(&mut self, zone: &str, zoneref: &Zone, zones: &[String]) -> Result<(String, Vec<String>)> {
        let mut last_chain = String::new();
        let mut dest_zones: Vec<String> = Vec::new();
        let mut temp_zones: Vec<String> = Vec::new();
        for zone1 in zones {
            let z1r = self.cx.zones.find_zone(zone1).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
            let rc = self.chains.rules_chain(zone, zone1);
            let policy = match self.chains.find(Table::Filter, &rc) {
                Some(c) => self.chains.get(c).policy().unwrap_or("").to_string(),
                None => String::new(),
            };
            if policy == "NONE" {
                continue;
            }
            let chain = self.rules_target(zone, zone1)?;
            if chain.is_empty() {
                continue;
            }
            if zone == zone1.as_str() && zoneref.interfaces.len() < 2 && !zoneref.options.in_out.routeback {
                continue;
            }
            if z1r.ztype == ZoneType::Bport && zoneref.bridge != z1r.bridge {
                continue;
            }
            if chain.ends_with("2all") || chain.ends_with("-all") {
                if chain != last_chain {
                    last_chain = chain;
                    dest_zones.append(&mut temp_zones);
                    temp_zones = vec![zone1.clone()];
                } else if policy == "ACCEPT" {
                    temp_zones.push(zone1.clone());
                } else {
                    last_chain = chain;
                    temp_zones = vec![zone1.clone()];
                }
            } else {
                dest_zones.append(&mut temp_zones);
                dest_zones.push(zone1.clone());
                last_chain.clear();
            }
        }
        if !last_chain.is_empty() && temp_zones.len() == 1 {
            dest_zones.append(&mut temp_zones);
            last_chain.clear();
        }
        Ok((last_chain, dest_zones))
    }

    fn use_forward_chain(&self, interface: &str, chain: ChainId) -> Result<bool> {
        if interface == self.cx.zones.loopback_interface && self.cx.zones.loopback_zones.is_empty() {
            return Ok(false);
        }
        let iface = self.cx.zones.find_interface(interface)?;
        if !self.chains.get(chain).references.is_empty() {
            return Ok(true);
        }
        if self.cx.zones.interface_zones(interface).len() > 1 || iface.nets > 1 || iface.ports != 0 || iface.zone.is_empty() {
            return Ok(true);
        }
        Ok(self.rules.iface_chains.contains(&(iface.name.clone(), IfaceChain::Forward)) && self.cx.zones.zone_interfaces(&iface.zone).len() > 1)
    }

    fn use_interface_chain(&self, interface: &str, which: IfaceChain) -> Result<bool> {
        let iface = self.cx.zones.find_interface(interface)?;
        if self.cx.zones.interface_zones(interface).len() > 1 || iface.nets > 1 || iface.ports != 0 {
            return Ok(true);
        }
        if iface.nets == 0 {
            return Ok(false);
        }
        if iface.zone.is_empty() {
            return Ok(true);
        }
        Ok(self.rules.iface_chains.contains(&(iface.name.clone(), which)) && self.cx.zones.zone_interfaces(&iface.zone).len() > 1)
    }

    fn addnatjump(&mut self, source: &str, dest: &str, matches: Vec<Match>) -> Result<()> {
        if let Some(d) = self.chains.find(Table::Nat, dest) {
            if self.chains.get(d).referenced {
                let s = self.chains.id(Table::Nat, source)?;
                self.chains.add_ijump(s, Jump::J, d, matches)?;
            }
        }
        Ok(())
    }

    /// The name to jump to for a source or destination exclusion, given a
    /// chain name or builtin target.
    pub(crate) fn exclusion_target(&mut self, ex: &[String], target: &str, table: Table, source: bool) -> Result<String> {
        if ex.is_empty() {
            return Ok(target.to_string());
        }
        let name = self.chains.new_exclusion_name(table);
        let c = self.chains.new_chain(table, &name)?;
        self.chains.set_optflags(c, OptFlags::DONT_MOVE);
        for e in ex {
            let m = if source { self.imatch_source_net(e)? } else { self.imatch_dest_net(e)? };
            self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
        }
        match self.chains.find(table, target) {
            Some(t) => self.chains.add_ijump(c, Jump::G, t, vec![])?,
            None => self.chains.add_ijump(c, Jump::G, target, vec![])?,
        };
        Ok(name)
    }

    /// The rule matrix: the jumps from the builtin chains through the interface
    /// chains to the rules chains, for every pair of zones.
    pub fn generate_matrix(&mut self) -> Result<()> {
        let interfaces = self.cx.zones.managed_interfaces();
        let zones = self.cx.zones.off_firewall_zones();
        let mut st = MatrixState { vservers: self.cx.zones.vserver_zones(), ..Default::default() };
        let mut interface_jumps_added = false;
        self.cx.diag.progress2("Generating Rule Matrix...");
        self.cx.diag.progress("  Handling complex zones...");
        for zone in &zones {
            let zr = self.cx.zones.find_zone(zone).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
            if zr.ztype != ZoneType::Local {
                if zones.len() > 2 || zr.complex {
                    self.handle_complex_zone(&mut st, zone)?;
                } else if zones.len() > 1 {
                    self.chains.new_standard_chain(&names::zone_forward_chain(zone))?;
                }
            }
        }
        self.cx.diag.progress("  Entering main matrix-generation loop...");
        for zone in &zones {
            let zr = self.cx.zones.find_zone(zone).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
            let frwd = self.chains.find(Table::Filter, &names::zone_forward_chain(zone));
            self.chains.ensure_chain(Table::Nat, &names::dnat_chain(zone))?;
            let nesting = if zr.parents.is_empty() { Nesting::default() } else { self.handle_nested_zone(zone, &zr) };
            let mut types: Vec<&HostType> = zr.hosts.keys().collect();
            if self.cx.cfg.opts.test {
                types.sort();
            }
            for t in types {
                let typeref = &zr.hosts[t];
                let mut ifs: Vec<&String> = typeref.keys().collect();
                if self.cx.cfg.opts.test {
                    ifs.sort();
                }
                for interface in ifs {
                    if self.cx.zones.get_physical(interface)? == "+" && !interface_jumps_added {
                        interface_jumps_added = true;
                        self.add_interface_jumps(&mut st, &interfaces)?;
                    }
                    let iface = self.cx.zones.find_interface(interface)?;
                    let isport = iface.opt("port") != 0;
                    let bridge = iface.bridge.clone();
                    for h in &typeref[interface] {
                        for net in &h.hosts {
                            let hn = HostNet { zone, interface, h, net, isport, bridge: &bridge };
                            let fwz = self.cx.zones.firewall_zone().to_string();
                            if !self.rules_target(&fwz, zone)?.is_empty() && self.cx.zones.zone_type(zone) != Some(ZoneType::Bport) {
                                self.add_output_jumps(&mut st, &hn)?;
                            }
                            if h.options.get("destonly").copied().unwrap_or(0) == 0 {
                                self.add_prerouting_jumps(&hn, nesting)?;
                                self.add_input_jumps(&mut st, &hn)?;
                                if let Some(f) = frwd {
                                    if h.htype != HostType::Ipsec {
                                        self.add_forward_jump(&mut st, &hn, f)?;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(frwd) = frwd {
                let (last_chain, dest_zones) = if self.cx.cfg.conf.optimize.contains(Optimize::MATRIX) { self.optimize1_zones(zone, &zr, &zones)? } else { (String::new(), zones.clone()) };
                for zone1 in &dest_zones {
                    let z1r = self.cx.zones.find_zone(zone1).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, "zone"))?;
                    let rc = self.chains.rules_chain(zone, zone1);
                    if self.chains.find(Table::Filter, &rc).is_some_and(|c| self.chains.get(c).policy() == Some("NONE")) {
                        continue;
                    }
                    let chain = self.rules_target(zone, zone1)?;
                    if chain.is_empty() {
                        continue;
                    }
                    let mut num_ifaces = 0;
                    if zone == zone1 {
                        num_ifaces = zr.interfaces.len();
                        if num_ifaces < 2 && !zr.options.in_out.routeback {
                            continue;
                        }
                    }
                    if z1r.ztype == ZoneType::Bport && zr.bridge != z1r.bridge {
                        continue;
                    }
                    let mut types: Vec<&HostType> = z1r.hosts.keys().collect();
                    if self.cx.cfg.opts.test {
                        types.sort();
                    }
                    for t in types {
                        let typeref = &z1r.hosts[t];
                        let mut ifs: Vec<&String> = typeref.keys().collect();
                        if self.cx.cfg.opts.test {
                            ifs.sort();
                        }
                        for interface in ifs {
                            for h in &typeref[interface] {
                                if h.options.get("sourceonly").copied().unwrap_or(0) != 0 {
                                    continue;
                                }
                                if zone != zone1 || num_ifaces > 1 || h.options.get("routeback").copied().unwrap_or(0) != 0 {
                                    let ipsec_out = self.match_ipsec_out(zone1, h);
                                    let de = self.exclusion_target(&h.exclusions, &chain, Table::Filter, false)?;
                                    for net in &h.hosts {
                                        let mut m = self.imatch_dest_dev(interface)?;
                                        m.extend(self.imatch_dest_net(net)?);
                                        m.extend(ipsec_out.clone());
                                        self.chains.add_ijump(frwd, Jump::J, de.as_str(), m)?;
                                    }
                                }
                            }
                        }
                    }
                }
                if !last_chain.is_empty() {
                    self.chains.add_ijump(frwd, Jump::G, last_chain.as_str(), vec![])?;
                }
            }
        }
        self.cx.diag.progress("  Finishing matrix...");
        self.addnatjump("PREROUTING", "nat_in", vec![])?;
        let pr = self.chains.postrouting.clone();
        self.addnatjump(&pr, "nat_out", vec![])?;
        if !interface_jumps_added {
            self.add_interface_jumps(&mut st, &interfaces)?;
        }
        if !self.cx.cfg.conf.complete {
            for i in self.cx.zones.unmanaged_interfaces() {
                let p = self.cx.zones.get_physical(&i)?;
                let input = self.filter_id("INPUT")?;
                self.chains.add_ijump(input, Jump::J, "ACCEPT", vec![Match::i(p.clone())])?;
                let out = self.filter_id("OUTPUT")?;
                self.chains.add_ijump(out, Jump::J, "ACCEPT", vec![Match::o(p)])?;
            }
            let fw = self.cx.zones.firewall_zone().to_string();
            let input = self.filter_id("INPUT")?;
            self.complete_standard_chain(input, "all", &fw, "DROP")?;
            let out = self.filter_id("OUTPUT")?;
            self.complete_standard_chain(out, &fw, "all", "REJECT")?;
            let fwd = self.filter_id("FORWARD")?;
            self.complete_standard_chain(fwd, "all", "all", "REJECT")?;
        }
        let logallnew = self.cx.cfg.conf.logallnew.clone();
        // the tag of LOGALLNEW is kept, as for the other log levels
        let tag = self.cx.cfg.conf.globals.logallnew_tag.clone();
        if !logallnew.is_empty() {
            let mut tables: Vec<(Table, &str, &[&str])> = vec![(Table::Mangle, "mangle", &["PREROUTING", "INPUT", "FORWARD", "POSTROUTING"]), (Table::Nat, "nat", &["PREROUTING", "OUTPUT", "POSTROUTING"])];
            tables.push((Table::Filter, "filter", &["INPUT", "FORWARD", "OUTPUT"]));
            for (t, tname, chains) in tables {
                for c in chains {
                    let Some(id) = self.chains.find(t, c) else { continue };
                    let m = self.state_imatch("NEW");
                    self.chains.log_irule_limit(&mut self.cx.here(), id, &LogRule { insert: true, ..LogRule::new(&logallnew, tname, c, &tag) }, m)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::compiler::tests_support::{case_ctx_with, case_preview_nftables};

    const ZONES: &str = "fw\tfirewall\nnet\tipv4\nloc\tipv4\nvpn:loc\tipsec\n";
    const HOSTS: &str = "vpn\tLOC_IF:192.168.1.128/25\tipsec\n";

    /// A zone with an IPsec sub-zone (a super zone) gets no policy match in
    /// either direction. A loc host outside 192.168.1.128/25 whose traffic
    /// is encrypted is loc on the way in (no match), and the replies to it
    /// must reach the loc chains on the way out too: the jumps to them carry
    /// no `--pol none`.
    #[test]
    fn super_zone_has_no_policy_match() {
        let files = [("zones", ZONES), ("hosts", HOSTS)];
        let (mut c, _d) = case_ctx_with("v4-nat", &files);
        let text = crate::compiler::compile_to_preview(&mut c).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        // The sub-zone: policy matches in both directions.
        assert!(lines.contains(&"-A LOC_IF_in -s 192.168.1.128/25 -m policy --dir in --pol ipsec -j vpn-fw"), "{}", text);
        assert!(lines.contains(&"-A LOC_IF_out -d 192.168.1.128/25 -m policy --dir out --pol ipsec -j fw-vpn"), "{}", text);
        assert!(lines.contains(&"-A net_frwd -o eth1 -d 192.168.1.128/25 -m policy --dir out --pol ipsec -j net-vpn"), "{}", text);
        // The super zone: none, in either direction.
        assert!(lines.contains(&"-A INPUT -i eth1 -j LOC_IF_in"), "{}", text);
        assert!(lines.contains(&"-A net_frwd -o eth1 -j net-loc"), "{}", text);
        assert!(lines.contains(&"-A vpn_frwd -o eth1 -j vpn-loc"), "{}", text);
        let to_loc: Vec<&&str> = lines.iter().filter(|l| l.contains("-o eth1") && l.contains("--pol none")).collect();
        assert!(to_loc.is_empty(), "{:#?}", to_loc);
        // A zone without IPsec sub-zones keeps its `--pol none`.
        assert!(lines.contains(&"-A FORWARD -i eth0 -m policy --dir in --pol none -j net_frwd"), "{}", text);
        assert!(lines.contains(&"-A vpn_frwd -o eth0 -m policy --dir out --pol none -j vpn-net"), "{}", text);

        let nft = case_preview_nftables("v4-nat", &files);
        let jumps: Vec<&str> = nft.lines().filter(|l| l.contains("net-loc") || l.contains("vpn-loc")).collect();
        assert!(!jumps.is_empty(), "{}", nft);
        assert!(jumps.iter().all(|l| !l.contains("ipsec")), "{:#?}", jumps);
        assert!(nft.lines().any(|l| l.contains("rt ipsec missing") && l.contains("vpn-net")), "{}", nft);
    }
}
