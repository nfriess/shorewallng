// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The tunnels file (Perl: Tunnels.pm::setup_tunnels).

use crate::config::capabilities::Cap;
use super::*;
use crate::chains::expand::handle_network_list;
use crate::chains::{ChainId, Jump, Match, MatchSeq};
use crate::config::columns::{split_line, split_list, SplitOpts};
use crate::ruleset::RuleBuilder;
use crate::diag::ErrorKind;
use crate::zones::ZoneType;

/// A line of the tunnels file. A column is `None` when omitted or `-`.
struct TunnelLine {
    ttype: Option<String>,
    zone: Option<String>,
    gateway: Option<String>,
    gateway_zone: Option<String>,
}

impl TunnelLine {
    /// Column/value pairs that replace a value give no warning in this file.
    fn parse(text: &str) -> Result<TunnelLine> {
        let [ttype, zone, gateway, gateway_zone] = split_line(text, "tunnels file", &["type", "zone", "gateway", "gateway_zone"], &SplitOpts::default())?.take();
        Ok(TunnelLine { ttype, zone, gateway, gateway_zone })
    }
}

/// `(protocol matches, multiport text, add state options)` for one tunnel rule.
struct TRule {
    inbound: bool,
    /// The protocol and its ports; iptables text for those of `openvpn`
    /// and `generic`, which are not checked (as in Perl).
    proto: MatchSeq,
    multiport: Option<&'static str>,
    state: bool,
}

/// The rules chains between a tunnel's zone and the firewall, and the
/// matches of one of its gateways.
struct TunnelGateway<'a> {
    inc: ChainId,
    outc: ChainId,
    source: &'a [Match],
    dest: &'a [Match],
}

fn r(inbound: bool, proto: Vec<Match>) -> TRule {
    TRule { inbound, proto: proto.into(), multiport: None, state: false }
}

/// A rule whose protocol and ports are written by the user.
fn rt(inbound: bool, proto: &str) -> TRule {
    TRule { inbound, proto: MatchSeq::text(&format!("-p {} ", proto)), multiport: None, state: false }
}

fn p(proto: &str) -> Vec<Match> {
    vec![Match::p(proto)]
}

fn pd(proto: &str, dport: &str) -> Vec<Match> {
    vec![Match::p(proto), Match::dport(dport)]
}

impl RuleBuilder<'_> {
    // Perl: Chains.pm::add_tunnel_rule
    fn add_tunnel_rule(&mut self, chain: ChainId, t: &TRule, net: &[Match], options: &[Match]) -> Result<()> {
        let mut m = self.merge_matches(&t.proto)?;
        m.extend(net.iter().cloned());
        if let Some(mp) = t.multiport {
            m.push(Match::of("multiport", mp));
        }
        if t.state {
            m.extend(options.iter().cloned());
        }
        // (the chains are the zone's rules chains to and from the firewall)
        let r = self.chains.rules_mut(chain)?;
        let pos = r.newpos;
        r.newpos += 1;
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
    fn setup_one_tunnel(&mut self, kind: &str, zone: &str, gateways: Option<&str>, gatewayzones: Option<&str>) -> Result<()> {
        let fw = self.cx.zones.firewall_zone().to_string();
        if self.cx.zones.find_zone(zone).is_none() {
            return Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)));
        }
        if matches!(self.cx.zones.zone_type(zone), Some(ZoneType::Firewall | ZoneType::Bport)) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid tunnel ZONE ({})", zone)));
        }
        let inc = self.ensure_rules_chain(zone, &fw)?;
        let outc = self.ensure_rules_chain(&fw, zone)?;
        let gateways = gateways.unwrap_or(self.cx.family.allip()).to_string();
        handle_network_list(&gateways, "src")?;
        let (_, excl) = handle_network_list(&gateways, "dst")?;
        if !excl.is_empty() {
            return Err(self.err(ErrorKind::InvalidValue, "Exclusion is not allowed in the GATEWAYS column"));
        }
        let kind = kind.to_lowercase();
        let ktype = kind.split(':').next().unwrap_or("").to_string();
        for gateway in split_list(&gateways, "GATEWAYS")? {
            let source = self.imatch_source_net(&gateway)?;
            let dest = self.imatch_dest_net(&gateway)?;
            let rules: Vec<TRule> = match ktype.as_str() {
                "ipsec" | "ipsecnat" => {
                    self.setup_one_ipsec(&TunnelGateway { inc, outc, source: &source, dest: &dest }, &kind, &ktype, gatewayzones)?;
                    continue;
                }
                "ipip" => vec![r(true, p("4")), r(false, p("4"))],
                "gre" => vec![r(true, p("47")), r(false, p("47"))],
                "6to4" | "6in4" => vec![r(true, p("41")), r(false, p("41"))],
                "pptpclient" => vec![r(false, p("47")), r(true, p("47")), r(false, pd("tcp", "1723"))],
                "pptpserver" => vec![r(true, p("47")), r(false, p("47")), r(true, pd("tcp", "1723"))],
                "tinc" => vec![r(true, pd("udp", "655")), r(false, pd("udp", "655")), r(true, pd("tcp", "655")), r(false, pd("tcp", "655"))],
                "openvpn" => {
                    let (pr, po) = self.openvpn_port(&kind)?;
                    vec![rt(true, &format!("{} --dport {}", pr, po)), rt(false, &format!("{} --dport {}", pr, po))]
                }
                "openvpnclient" => {
                    let (pr, po) = self.openvpn_port(&kind)?;
                    vec![rt(true, &format!("{} --sport {}", pr, po)), rt(false, &format!("{} --dport {}", pr, po))]
                }
                "openvpnserver" => {
                    let (pr, po) = self.openvpn_port(&kind)?;
                    vec![rt(true, &format!("{} --dport {}", pr, po)), rt(false, &format!("{} --sport {}", pr, po))]
                }
                "l2tp" => {
                    if let Some((_, rest)) = kind.split_once(':') {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Unknown option ({})", rest)));
                    }
                    let l2tp = || vec![Match::p("udp"), Match::sport("1701"), Match::dport("1701")];
                    vec![r(true, l2tp()), r(false, l2tp())]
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
                    vec![rt(true, &text), rt(false, &text)]
                }
                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Tunnels of type {} are not supported", ktype))),
            };
            self.tunnel_rules(inc, outc, &rules, &source, &dest, &[])?;
        }
        Ok(())
    }

    // Perl: setup_one_ipsec
    fn setup_one_ipsec(&mut self, g: &TunnelGateway, kind: &str, ktype: &str, gatewayzones: Option<&str>) -> Result<()> {
        let TunnelGateway { inc, outc, source, dest } = *g;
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
        let options = self.state_imatch(if self.cx.cfg.caps.feature(Cap::RawTable) { "NEW,UNTRACKED" } else { "NEW" });
        let esp_ah = |noah: bool| {
            let mut v = vec![r(true, p("50")), r(false, p("50"))];
            if !noah {
                v.push(r(true, p("51")));
                v.push(r(false, p("51")));
            }
            v
        };
        let ike = |ipsec: bool| {
            if ipsec {
                vec![TRule { inbound: true, proto: pd("udp", "500").into(), multiport: None, state: true }, TRule { inbound: false, proto: pd("udp", "500").into(), multiport: None, state: true }]
            } else {
                vec![
                    TRule { inbound: true, proto: p("udp").into(), multiport: Some("--dports 500,4500"), state: true },
                    TRule { inbound: false, proto: p("udp").into(), multiport: Some("--dports 500,4500"), state: true },
                ]
            }
        };
        let ipsec = ktype == "ipsec";
        let mut rules = esp_ah(noah);
        rules.extend(ike(ipsec));
        self.tunnel_rules(inc, outc, &rules, source, dest, &options)?;
        if let Some(gatewayzones) = gatewayzones {
            let fw = self.cx.zones.firewall_zone().to_string();
            for zone in split_list(gatewayzones, "zone")? {
                if self.cx.zones.find_zone(&zone).is_none() {
                    return Err(self.err(ErrorKind::Undefined, format!("Unknown zone ({})", zone)));
                }
                let t = self.cx.zones.zone_type(&zone);
                if matches!(t, Some(ZoneType::Firewall | ZoneType::Bport)) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid zone ({}) for GATEWAY ZONE", zone)));
                }
                let inc = self.ensure_rules_chain(&zone, &fw)?;
                let outc = self.ensure_rules_chain(&fw, &zone)?;
                let mut rules = if self.cx.zones.have_ipsec { Vec::new() } else { esp_ah(noah) };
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
        while let Some(l) = self.read_line()? {
            if first {
                first = false;
                self.cx.diag.progress2("Processing tunnels...");
            }
            let line = TunnelLine::parse(&l.text)?;
            let Some(kind) = line.ttype else {
                return Err(self.err(ErrorKind::Missing, "TYPE must be specified"));
            };
            let Some(zone) = line.zone else {
                return Err(self.err(ErrorKind::Missing, "ZONE must be specified"));
            };
            self.setup_one_tunnel(&kind, &zone, line.gateway.as_deref(), line.gateway_zone.as_deref())?;
        }
        self.cx.location = None;
        Ok(())
    }
}
