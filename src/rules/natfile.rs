// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The nat (one-to-one NAT) and netmap files (Perl: Nat.pm::setup_nat,
//! do_one_nat, setup_netmap, add_addresses).

use crate::config::capabilities::Cap;
use super::*;
use crate::chains::{names, ChainId, Jump, Match, MatchSeq, OptFlags, Table, To};
use crate::chains::expand::split_host_list;
use crate::config::columns::{split_line, split_list, SplitOpts};
use crate::ruleset::RuleBuilder;
use crate::diag::ErrorKind;

/// A line of the nat file. A column is `None` when omitted or `-`.
struct NatLine {
    external: Option<String>,
    interface: Option<String>,
    internal: Option<String>,
    allints: Option<String>,
    local: Option<String>,
}

impl NatLine {
    fn parse(text: &str) -> Result<NatLine> {
        let [external, interface, internal, allints, local] = split_line(text, "nat file", &["external", "interface", "internal", "allints", "local"], &SplitOpts::default())?.take();
        Ok(NatLine { external, interface, internal, allints, local })
    }
}

/// A line of the netmap file. A column is `None` when omitted or `-`.
struct NetmapLine {
    ntype: Option<String>,
    net1: Option<String>,
    interface: Option<String>,
    net2: Option<String>,
    net3: Option<String>,
    proto: Option<String>,
    dport: Option<String>,
    sport: Option<String>,
}

impl NetmapLine {
    fn parse(text: &str) -> Result<NetmapLine> {
        let [ntype, net1, interface, net2, net3, proto, dport, sport] = split_line(text, "netmap file", &["type", "net1", "interface", "net2", "net3", "proto", "dport", "sport"], &SplitOpts::default())?.take();
        Ok(NetmapLine { ntype, net1, interface, net2, net3, proto, dport, sport })
    }
}

impl RuleBuilder<'_> {
    // Perl: Nat.pm::validate_nat_column
    fn validate_nat_column(&self, what: &str, val: Option<&str>) -> Result<bool> {
        let v = val.unwrap_or_default().to_lowercase();
        match v.as_str() {
            "yes" => Ok(true),
            "no" | "" => Ok(false),
            _ => Err(self.err(ErrorKind::InvalidValue, format!("Invalid value ({}) for {}", v, what))),
        }
    }

    /// A rule of the nat file. EXTERNAL and INTERNAL are not checked, as in
    /// Perl, so the rest of the rule and its target stay iptables text.
    fn add_nat_rule(&mut self, chain: &str, dev: Vec<Match>, text: &str) -> Result<()> {
        let c = self.chains.ensure_chain(Table::Nat, chain)?;
        let mut seq = MatchSeq::from(dev);
        seq.push_text(text);
        let p = seq.merge(self.chains.kludgefree)?;
        let (j, t, o) = p.jump.ok_or_else(|| self.err(ErrorKind::InvalidValue, "internal error: nat rule without target"))?;
        let tgt = if o.is_empty() { t } else { format!("{} {}", t, o) };
        self.chains.add_ijump(c, j, To::Name(&tgt), p.matches)?;
        Ok(())
    }

    // Perl: Nat.pm::do_one_nat
    fn do_one_nat(&mut self, external: &str, fullinterface: &str, internal: &str, allints: Option<&str>, localnat: Option<&str>) -> Result<()> {
        let parts: Vec<&str> = fullinterface.splitn(3, ':').collect();
        let mut interface = parts[0].to_string();
        let alias = parts.get(1).copied();
        if parts.len() > 2 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid alias ({}:{})", alias.unwrap_or(""), parts[2])));
        }
        self.check_interface_name(&interface)?;
        let iref = self.cx.zones.known_interface(&interface).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)))?;
        let (mut rulein, mut ruleout) = (Vec::new(), Vec::new());
        if !iref.root.is_empty() {
            if interface == iref.physical {
                interface = iref.name.clone();
            }
        } else {
            rulein = self.match_source_dev(&interface, false)?;
            ruleout = self.match_dest_dev(&interface, false)?;
            interface = iref.name.clone();
        }
        let (policyin, policyout) = if self.cx.zones.have_ipsec { (" -m policy --pol none --dir in", "-m policy --pol none --dir out") } else { ("", "") };
        let mut add_ip_aliases = self.cx.cfg.conf.add_ip_aliases;
        if add_ip_aliases && alias == Some("") {
            add_ip_aliases = false;
        }
        let allints = self.validate_nat_column("ALL INTERFACES", allints)?;
        let localnat = self.validate_nat_column("LOCAL", localnat)?;
        if allints {
            self.add_nat_rule("nat_in", Vec::new(), &format!("-d {} {}  -j DNAT --to-destination {}", external, policyin, internal))?;
            self.add_nat_rule("nat_out", Vec::new(), &format!("-s {} {} -j SNAT --to-source {}", internal, policyout, external))?;
        } else {
            let base = self.ibase(&interface);
            self.add_nat_rule(&names::input_chain(&base), rulein, &format!("-d {} {} -j DNAT --to-destination {}", external, policyin, internal))?;
            self.add_nat_rule(&names::output_chain(&base), ruleout, &format!("-s {} {} -j SNAT --to-source {}", internal, policyout, external))?;
        }
        if localnat {
            self.add_nat_rule("OUTPUT", Vec::new(), &format!("-d {} {} -j DNAT --to-destination {} ", external, policyout, internal))?;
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
        while let Some(l) = self.read_line()? {
            if first {
                first = false;
                self.cx.diag.progress2("Processing nat...");
                self.require_capability(Cap::NatEnabled, "a non-empty nat file", true)?;
            }
            let line = NatLine::parse(&l.text)?;
            // INTERNAL goes into the rules as written, `-` when not given
            let internal = line.internal.unwrap_or_else(|| "-".into());
            // INTERFACE[:digit]; `-:digit` is no interface too
            let (interfacelist, digit) = match line.interface.as_deref().map(|i| i.split_once(':')) {
                Some(Some((a, d))) => (Some(a.to_string()).filter(|a| a != "-"), format!(":{}", d.split(':').next().unwrap_or(""))),
                Some(None) => (line.interface.clone(), String::new()),
                None => (None, String::new()),
            };
            let Some(external) = line.external else {
                return Err(self.err(ErrorKind::Missing, "EXTERNAL must be specified"));
            };
            let Some(interfacelist) = interfacelist else {
                return Err(self.err(ErrorKind::Missing, "INTERNAL must be specified"));
            };
            for interface in split_list(&interfacelist, "interface")? {
                if interface.is_empty() {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Interface List ({})", interfacelist)));
                }
                self.do_one_nat(&external, &format!("{}{}", interface, digit), &internal, line.allints.as_deref(), line.local.as_deref())?;
            }
        }
        self.cx.location = None;
        Ok(())
    }

    // Perl: Chains.pm::source_iexclusion / dest_iexclusion
    fn iexclusion(&mut self, chain: ChainId, target: &str, net: &str, extra: Vec<Match>, source: bool) -> Result<()> {
        let table = self.chains.get(chain).table;
        let netm = |ctx: &mut RuleBuilder, n: &str| if source { ctx.imatch_source_net(n) } else { ctx.imatch_dest_net(n) };
        let parts: Vec<&str> = net.split('!').collect();
        if parts.len() == 2 && !parts[0].is_empty() && !parts[1].is_empty() {
            let exclusion = split_host_list(parts[1], self.cx.cfg.conf.defer_dns_resolution)?;
            let name = self.chains.new_exclusion_name(table);
            let c1 = self.chains.new_chain(table, &name)?;
            self.chains.set_optflags(c1, OptFlags::DONT_MOVE);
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
        self.cx.diag.progress2("Processing netmap...");
        while let Some(l) = self.read_line()? {
            let line = NetmapLine::parse(&l.text)?;
            // NET1, INTERFACE and NET2 are checked as written, `-` when not given
            let as_written = |c: &Option<String>| c.clone().unwrap_or_else(|| "-".into());
            let (mut net1, interfacelist, mut net2) = (as_written(&line.net1), as_written(&line.interface), as_written(&line.net2));
            let net3 = line.net3.clone().unwrap_or_else(|| self.cx.family.allip().to_string());
            for iface in split_list(&interfacelist, "interface")? {
                let mut interface = iface.clone();
                self.check_interface_name(&interface)?;
                let iref = self.cx.zones.known_interface(&interface).ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown interface ({})", interface)))?;
                // Perl computes the PROTO/DPORT/SPORT matches (validating them) but never
                // adds them to the NETMAP rule; reproduced, with a warning.
                let t = self.do_proto(line.proto.as_deref(), line.dport.as_deref(), line.sport.as_deref(), true)?;
                let _rule = self.merge_matches(&t.into())?;
                if line.proto.is_some() || line.dport.is_some() || line.sport.is_some() {
                    self.warn("PROTO, DPORT and SPORT in the netmap file are ignored (as in Shorewall 5.2)");
                }
                let ip = crate::ipaddrs::IpCtx::new(self.cx.family, false, &*self.cx.sys);
                net1 = ip.validate_net(&net1, false)?.to_string();
                net2 = ip.validate_net(&net2, false)?.to_string();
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
                self.require_capability(Cap::NetmapTarget, "Stateful Netmap Entries", false)?;
                let base = self.ibase(&interface);
                let target = format!("NETMAP --to {}", net2);
                match line.ntype.as_deref() {
                    Some("DNAT") => {
                        let ch = self.chains.ensure_chain(Table::Nat, &names::input_chain(&base))?;
                        let mut extra = rulein;
                        extra.extend(self.imatch_source_net(&net3)?);
                        self.iexclusion(ch, &target, &net1, extra, false)?;
                    }
                    Some("SNAT") => {
                        let ch = self.chains.ensure_chain(Table::Nat, &names::output_chain(&base))?;
                        let mut extra = ruleout;
                        extra.extend(self.imatch_dest_net(&net3)?);
                        self.iexclusion(ch, &target, &net1, extra, true)?;
                    }
                    None => return Err(self.err(ErrorKind::Missing, "TYPE must be specified")),
                    Some(ntype) => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid type ({})", ntype))),
                }
            }
        }
        self.cx.location = None;
        Ok(())
    }
}

impl RulesState {
    /// Shell commands that add the nat-file addresses (ADD_IP_ALIASES).
    // Perl: Nat.pm::add_addresses
    pub fn add_addresses_lines(&self, retain_aliases: bool) -> Vec<String> {
        let mut out = Vec::new();
        if self.addresses_to_add.is_empty() {
            return out;
        }
        let mut arg = String::new();
        let mut n = 0;
        for (addr, interface) in &self.addresses_to_add {
            arg.push_str(&format!(" {} {}", addr, interface));
            if !retain_aliases {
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
