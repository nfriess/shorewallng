// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The nat (one-to-one NAT) and netmap files (Perl: Nat.pm::setup_nat,
//! do_one_nat, setup_netmap, add_addresses).

use super::*;
use crate::chains::{names, ChainId, Jump, Match, Table, To};
use crate::chains::expand::split_host_list;
use crate::config::columns::{split_line, split_list, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::ErrorKind;

impl Ctx {
    // Perl: Nat.pm::validate_nat_column
    fn validate_nat_column(&self, what: &str, val: &str) -> Result<bool> {
        let v = val.to_lowercase();
        match v.as_str() {
            "yes" => Ok(true),
            "no" | "-" | "" => Ok(false),
            _ => Err(self.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for {}", v, what))),
        }
    }

    fn add_nat_rule(&mut self, chain: &str, text: &str) -> Result<()> {
        let c = self.chains.ensure_chain(Table::Nat, chain)?;
        let p = crate::chains::transform(text, self.chains.kludgefree).map_err(|e| e.locate(self.location.as_ref()))?;
        let (j, t, o) = p.jump.ok_or_else(|| self.err(ErrorKind::InvalidValue, "internal error: nat rule without target"))?;
        let tgt = if o.is_empty() { t } else { format!("{} {}", t, o) };
        self.chains.add_ijump(c, j, To::Name(&tgt), p.matches)?;
        Ok(())
    }

    // Perl: Nat.pm::do_one_nat
    fn do_one_nat(&mut self, external: &str, fullinterface: &str, internal: &str, allints: &str, localnat: &str) -> Result<()> {
        let parts: Vec<&str> = fullinterface.splitn(3, ':').collect();
        let mut interface = parts[0].to_string();
        let alias = parts.get(1).copied();
        if parts.len() > 2 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid alias ({}:{})", alias.unwrap_or(""), parts[2])));
        }
        let iref = self.zones.known_interface(&interface).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)))?;
        let (mut rulein, mut ruleout) = (String::new(), String::new());
        if !iref.root.is_empty() {
            if interface == iref.physical {
                interface = iref.name.clone();
            }
        } else {
            rulein = self.match_source_dev(&interface, false)?;
            ruleout = self.match_dest_dev(&interface, false)?;
            interface = iref.name.clone();
        }
        let (policyin, policyout) = if self.zones.have_ipsec { (" -m policy --pol none --dir in", "-m policy --pol none --dir out") } else { ("", "") };
        let mut add_ip_aliases = self.conf.flag("ADD_IP_ALIASES");
        if add_ip_aliases && alias == Some("") {
            add_ip_aliases = false;
        }
        let allints = self.validate_nat_column("ALL INTERFACES", allints)?;
        let localnat = self.validate_nat_column("LOCAL", localnat)?;
        if allints {
            self.add_nat_rule("nat_in", &format!("-d {} {}  -j DNAT --to-destination {}", external, policyin, internal))?;
            self.add_nat_rule("nat_out", &format!("-s {} {} -j SNAT --to-source {}", internal, policyout, external))?;
        } else {
            let base = self.ibase(&interface);
            self.add_nat_rule(&names::input_chain(&base), &format!("{}-d {} {} -j DNAT --to-destination {}", rulein, external, policyin, internal))?;
            self.add_nat_rule(&names::output_chain(&base), &format!("{}-s {} {} -j SNAT --to-source {}", ruleout, internal, policyout, external))?;
        }
        if localnat {
            self.add_nat_rule("OUTPUT", &format!("-d {} {} -j DNAT --to-destination {} ", external, policyout, internal))?;
        }
        if add_ip_aliases && !self.rules.addresses_to_add.iter().any(|(e, _)| e == external) {
            self.rules.addresses_to_add.push((external.to_string(), fullinterface.to_string()));
        }
        Ok(())
    }

    /// Perl: Nat.pm::setup_nat
    pub fn setup_nat(&mut self) -> Result<()> {
        if !self.open_file("nat", 1, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            if first {
                first = false;
                self.diag.progress2("Processing nat...");
                self.require_capability("NAT_ENABLED", "a non-empty nat file", true)?;
            }
            let sp = split_line(&l.text, "nat file", &["external", "interface", "internal", "allints", "local"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
            let c = sp.columns;
            let (external, internal, allints, localnat) = (c[0].clone(), c[2].clone(), c[3].clone(), c[4].clone());
            let (interfacelist, digit) = match c[1].split_once(':') {
                Some((a, d)) => (a.to_string(), format!(":{}", d.split(':').next().unwrap_or(""))),
                None => (c[1].clone(), String::new()),
            };
            if external == "-" {
                return Err(self.err(ErrorKind::Missing, "EXTERNAL must be specified"));
            }
            if interfacelist == "-" {
                return Err(self.err(ErrorKind::Missing, "INTERNAL must be specified"));
            }
            for interface in split_list(&interfacelist, "interface").map_err(|e| e.locate(self.location.as_ref()))? {
                if interface.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Interface List ({})", interfacelist)));
                }
                self.do_one_nat(&external, &format!("{}{}", interface, digit), &internal, &allints, &localnat)?;
            }
        }
        self.location = None;
        Ok(())
    }

    // Perl: Chains.pm::source_iexclusion / dest_iexclusion
    fn iexclusion(&mut self, chain: ChainId, target: &str, net: &str, extra: Vec<Match>, source: bool) -> Result<()> {
        let table = self.chains.get(chain).table;
        let netm = |ctx: &Ctx, n: &str| if source { ctx.imatch_source_net(n) } else { ctx.imatch_dest_net(n) };
        let parts: Vec<&str> = net.split('!').collect();
        if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
            let exclusion = split_host_list(parts[1], self.conf.flag("DEFER_DNS_RESOLUTION"))?;
            let name = self.chains.new_exclusion_name(table);
            let c1 = self.chains.new_chain(table, &name)?;
            self.chains.set_optflags(c1, crate::chains::DONT_MOVE);
            for e in &exclusion {
                let m = netm(self, e)?;
                self.chains.add_ijump(c1, Jump::J, To::Name("RETURN"), m)?;
            }
            let m1 = if source { Vec::new() } else { extra.clone() };
            self.chains.add_ijump(c1, Jump::J, To::Name(target), m1)?;
            let mut m = netm(self, parts[0])?;
            m.extend(extra);
            self.chains.add_ijump(chain, Jump::J, To::Chain(c1), m)?;
        } else {
            let mut m = netm(self, net)?;
            m.extend(extra);
            self.chains.add_ijump(chain, Jump::J, To::Name(target), m)?;
        }
        Ok(())
    }

    /// Perl: Nat.pm::setup_netmap
    pub fn setup_netmap(&mut self) -> Result<()> {
        if !self.open_file("netmap", 1, true, false, 1)? {
            return Ok(());
        }
        self.diag.progress2("Processing netmap...");
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            let sp = split_line(&l.text, "netmap file", &["type", "net1", "interface", "net2", "net3", "proto", "dport", "sport"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
            let c = sp.columns;
            let (ntype, mut net1, interfacelist, mut net2) = (c[0].clone(), c[1].clone(), c[2].clone(), c[3].clone());
            let net3 = if c[4] == "-" { self.family.allip().to_string() } else { c[4].clone() };
            for iface in split_list(&interfacelist, "interface").map_err(|e| e.locate(self.location.as_ref()))? {
                let mut interface = iface.clone();
                let iref = self.zones.known_interface(&interface).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)))?;
                // Perl computes the PROTO/DPORT/SPORT matches (validating them) but never
                // adds them to the NETMAP rule; reproduced, with a warning.
                let _rule = self.parse_matches(&self.do_proto(&c[5], &c[6], &c[7], true)?)?;
                if c[5] != "-" || c[6] != "-" || c[7] != "-" {
                    self.warn("PROTO, DPORT and SPORT in the netmap file are ignored (as in Shorewall 5.2)");
                }
                let ip = crate::ipaddrs::IpCtx::new(self.family, false, &*self.sys);
                net1 = ip.validate_net(&net1, false).map_err(|e| e.locate(self.location.as_ref()))?;
                net2 = ip.validate_net(&net2, false).map_err(|e| e.locate(self.location.as_ref()))?;
                let (mut rulein, mut ruleout) = (Vec::new(), Vec::new());
                if !iref.root.is_empty() {
                    if interface == iref.physical {
                        interface = iref.name.clone();
                    }
                } else {
                    rulein = self.imatch_source_dev(&interface)?;
                    ruleout = self.imatch_dest_dev(&interface)?;
                    interface = iref.name.clone();
                }
                self.require_capability("NETMAP_TARGET", "Stateful Netmap Entries", false)?;
                let base = self.ibase(&interface);
                let target = format!("NETMAP --to {}", net2);
                match ntype.as_str() {
                    "DNAT" => {
                        let ch = self.chains.ensure_chain(Table::Nat, &names::input_chain(&base))?;
                        let mut extra = rulein;
                        extra.extend(self.imatch_source_net(&net3)?);
                        self.iexclusion(ch, &target, &net1, extra, false)?;
                    }
                    "SNAT" => {
                        let ch = self.chains.ensure_chain(Table::Nat, &names::output_chain(&base))?;
                        let mut extra = ruleout;
                        extra.extend(self.imatch_dest_net(&net3)?);
                        self.iexclusion(ch, &target, &net1, extra, true)?;
                    }
                    "-" => return Err(self.err(ErrorKind::Missing, "TYPE must be specified")),
                    _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid type ({})", ntype))),
                }
            }
        }
        self.location = None;
        Ok(())
    }

    /// Shell commands that add the nat-file addresses (ADD_IP_ALIASES).
    // Perl: Nat.pm::add_addresses
    pub fn add_addresses_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.rules.addresses_to_add.is_empty() {
            return out;
        }
        let mut arg = String::new();
        let mut n = 0;
        for (addr, interface) in &self.rules.addresses_to_add {
            arg.push_str(&format!(" {} {}", addr, interface));
            if !self.conf.flag("RETAIN_ALIASES") {
                if n == 0 {
                    out.push(String::new());
                }
                n += 1;
                let i = interface.as_str().split(':').next().unwrap_or("");
                out.push(format!("del_ip_addr {} {}", addr, i));
            }
        }
        out.push(format!("\nadd_ip_aliases {}", arg));
        out
    }
}
