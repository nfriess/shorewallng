// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! MAC verification: the `maclist` interface/host option and the maclist file
//! (Perl: Misc.pm::setup_mac_lists).

use super::*;
use crate::chains::{names, Jump, Match, Table};
use crate::config::columns::{split_line, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::ErrorKind;
use crate::family::Family;

impl Ctx {
    // Perl: Chains.pm::mac_chain
    fn mac_chain(&self, interface: &str) -> String {
        if self.conf.flag("USE_PHYSICAL_NAMES") {
            format!("{}_mac", self.ibase(interface))
        } else {
            let logical = self.zones.known_interface(interface).map(|i| i.name).unwrap_or_else(|| interface.to_string());
            format!("{}_mac", logical)
        }
    }

    // Perl: Chains.pm::macrecent_target
    fn macrecent_target(&self, chain: &str) -> String {
        if self.conf.flag("MACLIST_TTL") {
            format!("{}_rec", chain)
        } else {
            "RETURN".into()
        }
    }

    // Perl: Chains.pm::get_interface_addresses. Perl records the variable in
    // %interfaceaddrs but never emits it; reproduced (only NOT_RESTORE is set).
    fn get_interface_addresses(&self, logical: &str) -> String {
        let phys = self.zones.known_interface(logical).map(|i| i.physical).unwrap_or_else(|| logical.to_string());
        let base = self.zones.lookup(&phys).filter(|i| i.physical == phys).map(|i| i.base.clone()).unwrap_or_else(|| phys.replace(['.', '-'], "_"));
        self.rt.borrow_mut().global |= crate::rtvars::NOT_RESTORE;
        format!("$SW_{}_ADDRESSES", base.to_ascii_uppercase())
    }

    fn maclist_table(&self) -> Table {
        if self.conf.str("MACLIST_TABLE") == "mangle" {
            Table::Mangle
        } else {
            Table::Filter
        }
    }

    /// Perl: Misc.pm::setup_mac_lists
    pub fn setup_mac_lists(&mut self, phase: u32) -> Result<()> {
        let table = self.maclist_table();
        let mangle = table == Table::Mangle;
        let hosts = self.find_hosts_by_option("maclist");
        let target = self.conf.globals.maclist_target.clone();
        let level = self.conf.str("MACLIST_LOG_LEVEL").to_string();
        let tag = self.conf.globals.maclist_log_tag.clone();
        let mut disposition = self.conf.str("MACLIST_DISPOSITION").to_string();
        let audit = if let Some(d) = disposition.strip_prefix("A_") {
            disposition = d.to_string();
            true
        } else {
            false
        };
        let ttl = self.conf.str("MACLIST_TTL").to_string();
        self.diag.progress2(&format!("Compiling MAC Filtration -- Phase {}...", phase));
        let mut interfaces: Vec<String> = Vec::new();
        for h in &hosts {
            if !interfaces.contains(&h.interface) {
                interfaces.push(h.interface.clone());
            }
        }
        interfaces.sort();
        if phase == 1 {
            for interface in &interfaces {
                let name = self.mac_chain(interface);
                let c = self.chains.new_chain(table, &name)?;
                if self.family == Family::Ipv4 {
                    if mangle && self.zones.get_interface_option(interface, "dhcp")?.unwrap_or(0) != 0 {
                        let m = self.parse_matches("-s 0.0.0.0 -d 255.255.255.255 -p udp --dport 67:68 ")?;
                        self.chains.add_ijump(c, Jump::J, "RETURN", m)?;
                    }
                } else {
                    self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::s("ff80::/10")])?;
                    self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::d("ff80::/10")])?;
                    self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::d("ff00::/8")])?;
                }
                if !ttl.is_empty() {
                    let rec = self.macrecent_target(interface);
                    let c1 = self.chains.new_chain(table, &rec)?;
                    self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::new("recent", format!("--rcheck --seconds {} --name {}", ttl, name))])?;
                    self.chains.add_ijump(c, Jump::J, crate::chains::To::Chain(c1), vec![])?;
                    self.chains.add_ijump(c, Jump::J, "RETURN", vec![Match::new("recent", format!("--update --name {}", name))])?;
                    self.chains.add_ijump(c, Jump::None, "", vec![Match::new("recent", format!("--set --name {}", name))])?;
                }
            }
            if self.open_file("maclist", 1, true, false, 1)? {
                self.diag.progress2("Processing maclist...");
                while let Some(item) = self.read_line()? {
                    let Item::Line(l) = item else { continue };
                    let sp = split_line(&l.text, "maclist file", &["disposition", "interface", "mac", "addresses"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
                    let c = sp.columns;
                    let original = c[0].clone();
                    let parts: Vec<&str> = original.splitn(3, ':').collect();
                    let disp = parts[0].to_string();
                    let lvl = parts.get(1).map(|s| s.to_string()).unwrap_or_default();
                    let lvl = if lvl.is_empty() { lvl } else { self.conf.validate_level(&self.caps, &lvl, None).map_err(|e| e.locate(self.location.as_ref()))? };
                    if parts.len() > 2 || disp.is_empty() {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Invalid DISPOSITION ({})", original)));
                    }
                    let (tgt, mangle_ok) = match disp.as_str() {
                        "ACCEPT" => ("RETURN", true),
                        "REJECT" => ("reject", false),
                        "DROP" => ("DROP", true),
                        _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid DISPOSITION ({})", original))),
                    };
                    if mangle && !mangle_ok {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Invalid DISPOSITION ({})", original)));
                    }
                    let interface = c[1].clone();
                    if self.zones.known_interface(&interface).is_none() {
                        return Err(self.err(ErrorKind::Undefined, format!("Unknown Interface ({})", interface)));
                    }
                    if !interfaces.contains(&interface) {
                        return Err(self.err(ErrorKind::InvalidValue, format!("No hosts on {} have the maclist option specified", interface)));
                    }
                    let macchain = self.mac_chain(&interface);
                    let cname = if !ttl.is_empty() { self.macrecent_target(&interface) } else { macchain.clone() };
                    let chain = self.chains.id(table, &cname)?;
                    let mac = if c[2].is_empty() || c[2] == "-" { String::new() } else { c[2].clone() };
                    let addresses = if c[3] == "-" { String::new() } else { c[3].clone() };
                    if mac.is_empty() && addresses.is_empty() {
                        return Err(self.err(ErrorKind::Missing, "You must specify a MAC address or an IP address"));
                    }
                    let mac = if mac.is_empty() { String::new() } else { self.do_mac(&mac)? };
                    let preds: Vec<Vec<Match>> = if addresses.is_empty() {
                        vec![self.parse_matches(&mac)?]
                    } else {
                        let mut v = Vec::new();
                        for a in addresses.split(',') {
                            let mut m = self.parse_matches(&mac)?;
                            m.extend(self.imatch_source_net(a)?);
                            v.push(m);
                        }
                        v
                    };
                    for m in preds {
                        if !lvl.is_empty() {
                            self.chains.log_irule_limit(&lvl, chain, &macchain, &disp, &[], "", false, m.clone())?;
                        }
                        if audit && disp != "ACCEPT" {
                            self.chains.add_ijump(chain, Jump::J, format!("AUDIT --type {}", disp.to_lowercase()).as_str(), vec![])?;
                        }
                        self.chains.add_ijump(chain, Jump::J, tgt, m)?;
                    }
                }
                self.location = None;
            }
            let mut hs = hosts.clone();
            if self.opts.test {
                hs.sort_by(|a, b| a.interface.cmp(&b.interface));
            }
            let state = self.state_imatch(if self.caps.have("RAW_TABLE")? { "NEW,UNTRACKED" } else { "NEW" });
            for h in &hs {
                let source = self.imatch_source_net(&h.net)?;
                let macc = self.chains.id(table, &self.mac_chain(&h.interface))?;
                let t = self.source_exclusion_name(&h.exclusions, macc)?;
                let mut m = source.clone();
                m.extend(state.iter().cloned());
                if !mangle {
                    let base = self.ibase(&h.interface);
                    for ch in [names::forward_option_chain(&base), names::input_option_chain(&base)] {
                        let oc = self.chains.ensure_chain(Table::Filter, &ch)?;
                        self.chains.add_ijump(oc, Jump::J, crate::chains::To::Chain(t), m.clone())?;
                    }
                } else {
                    let pre = self.chains.id(Table::Mangle, "PREROUTING")?;
                    let mut mm = self.imatch_source_dev(&h.interface)?;
                    mm.extend(m);
                    self.chains.add_ijump(pre, Jump::J, crate::chains::To::Chain(t), mm)?;
                }
            }
        } else {
            if audit {
                self.ensure_audit_chain(&target, Some(&disposition), None, table)?;
            }
            for interface in &interfaces {
                let macchain = self.mac_chain(interface);
                let cname = if !ttl.is_empty() { self.macrecent_target(interface) } else { macchain.clone() };
                let chain = self.chains.id(table, &cname)?;
                let chainname = self.chains.get(chain).name.clone();
                if self.family == Family::Ipv4 && (!level.is_empty() || disposition != "ACCEPT") {
                    let bridge = self.zones.known_interface(interface).map(|i| i.bridge.clone()).unwrap_or_default();
                    let variable = self.get_interface_addresses(&bridge);
                    if self.caps.have("ADDRTYPE")? {
                        self.chains.add_commands(chain, &[&format!("for address in {}; do", variable)]);
                        self.chains.incr_cmd_level(chain);
                        self.chains.add_ijump(chain, Jump::J, "RETURN", vec![Match::s("$address"), Match::new("addrtype", "--dst-type BROADCAST")])?;
                        self.chains.add_ijump(chain, Jump::J, "RETURN", vec![Match::s("$address"), Match::d("224.0.0.0/4")])?;
                        self.chains.decr_cmd_level(chain);
                        self.chains.add_commands(chain, &["done"]);
                    } else {
                        return Err(Error::unsupported("the maclist option without the ADDRTYPE capability"));
                    }
                }
                if !level.is_empty() {
                    self.chains.log_irule_limit(&level, chain, &chainname, &disposition, &[], &tag, false, vec![])?;
                }
                self.chains.add_ijump(chain, Jump::J, target.as_str(), vec![])?;
            }
        }
        Ok(())
    }
}
