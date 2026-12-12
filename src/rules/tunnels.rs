// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The tunnels file (Perl: Tunnels.pm::setup_tunnels).

use super::*;
use crate::chains::expand::handle_network_list;
use crate::chains::{ChainId, Jump, Match};
use crate::config::columns::{split_line, split_list, SplitOpts};
use crate::config::reader::Item;
use crate::context::Ctx;
use crate::diag::ErrorKind;
use crate::zones::{BPORT, FIREWALL};

/// `(proto text, multiport text, add state options)` for one tunnel rule.
struct TRule {
    inbound: bool,
    proto: String,
    multiport: Option<&'static str>,
    state: bool,
}

fn r(inbound: bool, proto: impl Into<String>) -> TRule {
    TRule { inbound, proto: proto.into(), multiport: None, state: false }
}

impl Ctx {
    // Perl: Chains.pm::add_tunnel_rule
    fn add_tunnel_rule(&mut self, chain: ChainId, t: &TRule, net: &[Match], options: &[Match]) -> Result<()> {
        let mut m = self.parse_matches(&format!("-p {} ", t.proto))?;
        m.extend(net.iter().cloned());
        if let Some(mp) = t.multiport {
            m.extend(self.parse_matches(&format!("-m multiport {} ", mp))?);
        }
        if t.state {
            m.extend(options.iter().cloned());
        }
        let pos = self.chains.get(chain).newpos;
        self.chains.get_mut(chain).newpos += 1;
        self.chains.insert_ijump(chain, Jump::J, "ACCEPT", pos, m)?;
        Ok(())
    }

    fn tunnel_rules(&mut self, inc: ChainId, outc: ChainId, rules: &[TRule], source: &[Match], dest: &[Match], options: &[Match]) -> Result<()> {
        for t in rules {
            let (c, n) = if t.inbound { (inc, source) } else { (outc, dest) };
            self.add_tunnel_rule(c, t, n, options)?;
        }
        Ok(())
    }

    // Perl: setup_one_openvpn* (protocol and port)
    fn openvpn_port(&self, kind: &str) -> Result<(String, String)> {
        let parts: Vec<&str> = kind.splitn(4, ':').collect();
        if parts.len() > 3 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid port ({}:{})", parts[2], parts[3])));
        }
        let (mut protocol, mut port) = ("udp".to_string(), "1194".to_string());
        let proto = parts.get(1).copied().filter(|s| !s.is_empty());
        let p = parts.get(2).copied().filter(|s| !s.is_empty());
        if let Some(p) = p {
            port = p.to_string();
            protocol = proto.unwrap_or("").to_string();
        } else if let Some(proto) = proto {
            let l = proto.to_lowercase();
            if l.contains("udp") || l.contains("tcp") {
                protocol = proto.to_string();
            } else {
                port = proto.to_string();
            }
        }
        Ok((protocol, port))
    }

    // Perl: setup_one_tunnel
    fn setup_one_tunnel(&mut self, kind: &str, zone: &str, gateways: &str, gatewayzones: &str) -> Result<()> {
        let fw = self.zones.firewall_zone().to_string();
        if self.zones.find_zone(zone).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)));
        }
        if self.zones.zone_type(zone) & (FIREWALL | BPORT) != 0 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid tunnel ZONE ({})", zone)));
        }
        let inc = self.ensure_rules_chain(zone, &fw)?;
        let outc = self.ensure_rules_chain(&fw, zone)?;
        let gateways = if gateways == "-" { self.family.allip().to_string() } else { gateways.to_string() };
        handle_network_list(&gateways, "src").map_err(|e| e.locate(self.location.as_ref()))?;
        let (_, excl) = handle_network_list(&gateways, "dst").map_err(|e| e.locate(self.location.as_ref()))?;
        if !excl.is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, "Exclusion is not allowed in the GATEWAYS column"));
        }
        let kind = kind.to_lowercase();
        let ktype = kind.split(':').next().unwrap_or("").to_string();
        for gateway in split_list(&gateways, "GATEWAYS").map_err(|e| e.locate(self.location.as_ref()))? {
            let source = self.imatch_source_net(&gateway)?;
            let dest = self.imatch_dest_net(&gateway)?;
            let rules: Vec<TRule> = match ktype.as_str() {
                "ipsec" | "ipsecnat" => {
                    self.setup_one_ipsec(inc, outc, &kind, &ktype, &source, &dest, gatewayzones)?;
                    continue;
                }
                "ipip" => vec![r(true, "4"), r(false, "4")],
                "gre" => vec![r(true, "47"), r(false, "47")],
                "6to4" | "6in4" => vec![r(true, "41"), r(false, "41")],
                "pptpclient" => vec![r(false, "47"), r(true, "47"), r(false, "tcp --dport 1723")],
                "pptpserver" => vec![r(true, "47"), r(false, "47"), r(true, "tcp --dport 1723")],
                "tinc" => vec![r(true, "udp --dport 655"), r(false, "udp --dport 655"), r(true, "tcp --dport 655"), r(false, "tcp --dport 655")],
                "openvpn" => {
                    let (pr, po) = self.openvpn_port(&kind)?;
                    vec![r(true, format!("{} --dport {}", pr, po)), r(false, format!("{} --dport {}", pr, po))]
                }
                "openvpnclient" => {
                    let (pr, po) = self.openvpn_port(&kind)?;
                    vec![r(true, format!("{} --sport {}", pr, po)), r(false, format!("{} --dport {}", pr, po))]
                }
                "openvpnserver" => {
                    let (pr, po) = self.openvpn_port(&kind)?;
                    vec![r(true, format!("{} --dport {}", pr, po)), r(false, format!("{} --sport {}", pr, po))]
                }
                "l2tp" => {
                    if let Some((_, rest)) = kind.split_once(':') {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Unknown option ({})", rest)));
                    }
                    vec![r(true, "udp --sport 1701 --dport 1701"), r(false, "udp --sport 1701 --dport 1701")]
                }
                "generic" => {
                    let parts: Vec<&str> = kind.split(':').collect();
                    let text = if parts.len() >= 3 {
                        format!("{} --dport {}", parts[1], parts[2])
                    } else if parts.len() == 2 {
                        format!("{} ", parts[1])
                    } else {
                        "udp ".to_string()
                    };
                    vec![r(true, text.clone()), r(false, text)]
                }
                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Tunnels of type {} are not supported", ktype))),
            };
            self.tunnel_rules(inc, outc, &rules, &source, &dest, &[])?;
        }
        Ok(())
    }

    // Perl: setup_one_ipsec
    #[allow(clippy::too_many_arguments)]
    fn setup_one_ipsec(&mut self, inc: ChainId, outc: ChainId, kind: &str, ktype: &str, source: &[Match], dest: &[Match], gatewayzones: &str) -> Result<()> {
        let parts: Vec<&str> = kind.splitn(3, ':').collect();
        if parts.len() > 2 {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid IPSEC modifier ({}:{})", parts[1], parts[2])));
        }
        let mut noah = true;
        if let Some(q) = parts.get(1) {
            if *q == "ah" {
                if ktype == "ipsecnat" {
                    return Err(self.err(ErrorKind::InvalidValue, ":ah not allowed with ipsecnat tunnels"));
                }
                noah = false;
            } else if *q != "noah" {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid IPSEC modifier ({})", q)));
            }
        }
        let options = self.state_imatch(if self.caps.have("RAW_TABLE")? { "NEW,UNTRACKED" } else { "NEW" });
        let esp_ah = |noah: bool| {
            let mut v = vec![r(true, "50"), r(false, "50")];
            if !noah {
                v.push(r(true, "51"));
                v.push(r(false, "51"));
            }
            v
        };
        let ike = |ipsec: bool| {
            if ipsec {
                vec![TRule { inbound: true, proto: "udp --dport 500".into(), multiport: None, state: true }, TRule { inbound: false, proto: "udp --dport 500".into(), multiport: None, state: true }]
            } else {
                vec![
                    TRule { inbound: true, proto: "udp".into(), multiport: Some("--dports 500,4500"), state: true },
                    TRule { inbound: false, proto: "udp".into(), multiport: Some("--dports 500,4500"), state: true },
                ]
            }
        };
        let ipsec = ktype == "ipsec";
        let mut rules = esp_ah(noah);
        rules.extend(ike(ipsec));
        self.tunnel_rules(inc, outc, &rules, source, dest, &options)?;
        if gatewayzones != "-" {
            let fw = self.zones.firewall_zone().to_string();
            for zone in split_list(gatewayzones, "zone").map_err(|e| e.locate(self.location.as_ref()))? {
                if self.zones.find_zone(&zone).is_none() {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)));
                }
                let t = self.zones.zone_type(&zone);
                if t == FIREWALL || t == BPORT {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid zone ({}) for GATEWAY ZONE", zone)));
                }
                let inc = self.ensure_rules_chain(&zone, &fw)?;
                let outc = self.ensure_rules_chain(&fw, &zone)?;
                let mut rules = if self.zones.have_ipsec { Vec::new() } else { esp_ah(noah) };
                rules.extend(ike(ipsec));
                self.tunnel_rules(inc, outc, &rules, source, dest, &options)?;
            }
        }
        Ok(())
    }

    /// Perl: Tunnels.pm::setup_tunnels
    pub fn setup_tunnels(&mut self) -> Result<()> {
        if !self.open_file("tunnels", 1, true, false, 1)? {
            return Ok(());
        }
        let mut first = true;
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            if first {
                first = false;
                self.diag.progress2("Processing tunnels...");
            }
            let sp = split_line(&l.text, "tunnels file", &["type", "zone", "gateway", "gateway_zone"], &SplitOpts::default()).map_err(|e| e.locate(self.location.as_ref()))?;
            let c = sp.columns;
            if c[0] == "-" {
                return Err(self.err(ErrorKind::Missing, "TYPE must be specified"));
            }
            if c[1] == "-" {
                return Err(self.err(ErrorKind::Missing, "ZONE must be specified"));
            }
            self.setup_one_tunnel(&c[0], &c[1], &c[2], &c[3])?;
        }
        self.location = None;
        Ok(())
    }
}
