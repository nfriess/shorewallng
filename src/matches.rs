// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Builders for rule matches: interfaces, networks, protocol/ports, state
//! (Perl: Chains.pm `imatch_*`, `do_iproto`, `state_imatch`).
//!
//! Features that no sample configuration needs (ipsets, MAC addresses, GeoIP,
//! address ranges, runtime address variables, port-list splitting, rate limits ...)
//! return `Unsupported` instead of producing wrong output.

use crate::chains::Match;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use crate::ipaddrs::{self, IpCtx, DCCP, ICMP, IPV6_ICMP, SCTP, TCP, UDP, UDPLITE};

fn invalid(ctx: &Ctx, msg: impl Into<String>) -> Error {
    ctx.err(ErrorKind::InvalidValue, msg)
}

impl Ctx {
    /// Perl: Chains.pm::state_imatch
    pub fn state_imatch(&self, state: &str) -> Vec<Match> {
        if state == "ALL" {
            return Vec::new();
        }
        if self.caps.have("CONNTRACK_MATCH").unwrap_or(false) {
            vec![Match::state(state)]
        } else {
            vec![Match::new("state", format!("--state {}", state))]
        }
    }

    /// Perl: Chains.pm::imatch_source_dev
    pub fn imatch_source_dev(&self, interface: &str) -> Result<Vec<Match>> {
        self.imatch_dev(interface, true)
    }

    /// Perl: Chains.pm::imatch_dest_dev
    pub fn imatch_dest_dev(&self, interface: &str) -> Result<Vec<Match>> {
        self.imatch_dev(interface, false)
    }

    fn imatch_dev(&self, interface: &str, source: bool) -> Result<Vec<Match>> {
        let t = if source { self.match_source_dev(interface, false)? } else { self.match_dest_dev(interface, false)? };
        self.parse_matches(&t)
    }

    fn net_match(&self, net: &str, source: bool) -> Result<Vec<Match>> {
        // run-time addresses are protected here (Perl passes $protect = 1)
        let (inv, n) = match net.strip_prefix('!') {
            Some(n) => ("! ", n),
            None => ("", net),
        };
        if let Some(t) = n.chars().next().filter(|c| *c == '&' || *c == '%') {
            if n.len() > 1 {
                let a = self.record_runtime_address_p(t, &n[1..], true)?;
                let name = if source { "s" } else { "d" };
                return Ok(vec![Match::new(name, format!("{}{}", inv, a))]);
            }
        }
        let t = self.match_net(net, 0, source, None)?;
        self.parse_matches(&t)
    }

    /// Perl: Chains.pm::imatch_source_net
    pub fn imatch_source_net(&self, net: &str) -> Result<Vec<Match>> {
        self.net_match(net, true)
    }

    /// Perl: Chains.pm::imatch_dest_net
    pub fn imatch_dest_net(&self, net: &str) -> Result<Vec<Match>> {
        self.net_match(net, false)
    }

    // Perl: Chains.pm::validate_port
    pub(crate) fn validate_port(&self, proto: &str, port: &str) -> Result<String> {
        if !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit()) {
            return match port.parse::<u32>() {
                Ok(n) if n <= 65535 => Ok(n.to_string()),
                _ => Err(invalid(self, format!("Invalid port number ({})", port))),
            };
        }
        if let Some(v) = port.strip_prefix('%') {
            return self.record_runtime_port(v);
        }
        let p = if proto == "ipv6-icmp" { "icmp" } else { proto };
        ipaddrs::service_by_name(port, p).map(|n| n.to_string()).ok_or_else(|| invalid(self, format!("Unknown service name ({})", port)))
    }

    // Perl: Chains.pm::validate_portpair
    fn validate_portpair(&self, proto: &str, portpair: &str) -> Result<String> {
        if portpair.starts_with(':') || portpair.matches(':').count() > 1 {
            return Err(invalid(self, format!("Invalid port range ({})", portpair)));
        }
        match portpair.split_once(':') {
            None => self.validate_port(proto, portpair),
            Some((a, b)) => {
                let lo = if a.is_empty() { "0".to_string() } else { self.validate_port(proto, a)? };
                let hi = if b.is_empty() { "65535".to_string() } else { self.validate_port(proto, b)? };
                if lo.parse::<u32>().unwrap_or(0) > hi.parse::<u32>().unwrap_or(0) {
                    return Err(invalid(self, format!("Invalid port range ({})", portpair)));
                }
                Ok(format!("{}:{}", lo, hi))
            }
        }
    }

    // Perl: Chains.pm::validate_port_list
    fn validate_port_list(&self, proto: &str, list: &str) -> Result<String> {
        let mut out = Vec::new();
        for p in list.split(',') {
            out.push(self.validate_portpair(proto, p)?);
        }
        Ok(out.join(","))
    }

    /// Protocol, destination ports and source ports as matches.
    // Perl: Chains.pm::do_iproto
    pub fn do_iproto(&self, proto: &str, ports: &str, sports: &str) -> Result<Vec<Match>> {
        let family = self.family;
        let (mut proto, mut ports, mut sports) = (proto.to_string(), ports.to_string(), sports.to_string());
        if proto == "-" {
            proto.clear();
        }
        if ports == "-" {
            ports.clear();
        }
        if sports == "-" {
            sports.clear();
        }
        let mut out = Vec::new();
        if proto.is_empty() {
            if !ports.is_empty() || !sports.is_empty() {
                return Err(invalid(self, "SOURCE/DEST PORT(S) not allowed without PROTO"));
            }
            return Ok(out);
        }
        let lower = proto.to_ascii_lowercase();
        let synonly = lower.ends_with(":syn");
        if synonly {
            proto.truncate(proto.len() - 4);
        }
        let all = proto.to_ascii_lowercase().ends_with(":all");
        if all {
            proto.truncate(proto.len() - 4);
        }
        let invert = if let Some(p) = proto.strip_prefix('!') {
            let p = p.to_string();
            proto = p;
            "! "
        } else {
            ""
        };
        let Some(protonum) = ipaddrs::resolve_proto(family, &proto).map_err(|e| e.locate(self.location.as_ref()))? else {
            if synonly {
                return Err(invalid(self, "\":syn\" is only allowed with tcp"));
            }
            let full = if all { format!("{}:all", proto) } else { proto.clone() };
            let c = crate::domatch::re(r"(?i)^(ipp2p(:(tcp|udp|all))?)$").captures(&full).map(|c| c.get(3).map(|m| m.as_str().to_ascii_lowercase()));
            if let Some(p) = c {
                let p = p.unwrap_or_else(|| "tcp".to_string());
                self.require_capability("IPP2P_MATCH", &format!("PROTO = {}", full), false)?;
                let mut options = String::new();
                if ports != "ipp2p" {
                    for o in ports.split(',') {
                        options.push_str(&format!(" --{}", o));
                    }
                }
                if options.is_empty() {
                    options = if self.caps.have("OLD_IPP2P_MATCH")? { " --ipp2p".to_string() } else { " --edk --kazaa --gnu --dc".to_string() };
                }
                // Perl pushes `ipp2p => "-p <name> <options>"`
                out.push(Match::new("ipp2p", format!("-p {} {}", ipaddrs::proto_name(&p), options)));
                return Ok(out);
            }
            return Err(invalid(self, format!("Invalid/Unknown protocol ({})", proto)));
        };
        if !invert.is_empty() && protonum == 0 {
            return Err(invalid(self, "'!0' not allowed in the PROTO column"));
        }
        let pname = ipaddrs::proto_name(&protonum.to_string());
        if synonly {
            if protonum != TCP || !invert.is_empty() {
                return Err(invalid(self, "\":syn\" is only allowed with tcp"));
            }
            out.push(Match::p(format!("{} --syn", protonum)));
        } else {
            if all && protonum != TCP {
                return Err(invalid(self, "\":all\" is only allowed with tcp"));
            }
            out.push(Match::p(format!("{}{}", invert, protonum)));
        }
        if !invert.is_empty() && (!ports.is_empty() || !sports.is_empty()) {
            return Err(invalid(self, format!("SOURCE/DEST PORT(S) not allowed with PROTO !{}", pname)));
        }
        if matches!(protonum, TCP | UDP | SCTP | DCCP | UDPLITE) {
            let multiport = protonum == UDPLITE;
            let mut multiport = multiport;
            let mut srcndst = false;
            if !ports.is_empty() {
                let inv = if let Some(p) = ports.strip_prefix('!') {
                    let p = p.to_string();
                    ports = p;
                    "! "
                } else {
                    ""
                };
                if ports.starts_with('+') {
                    out.push(Match::new("set", format!("{}{}", inv, self.get_set_flags(&ports, "dst")?.trim_end())));
                } else {
                if sports == "=" {
                    srcndst = true;
                    sports.clear();
                }
                if multiport || ports.contains(',') || sports.contains(',') {
                    if !self.caps.have("MULTIPORT")? {
                        return Err(self.err(ErrorKind::Capability, "Port lists require Multiport support in your kernel/iptables"));
                    }
                    if ports.matches([',', ':']).count() + 1 > 15 {
                        return Err(invalid(self, "A port list in this file may only have up to 15 ports"));
                    }
                    let v = self.validate_port_list(&pname, &ports)?;
                    out.push(Match::new("multiport", if srcndst { format!("{}--ports {}", inv, v) } else { format!("{}--dports {}", inv, v) }));
                    multiport = true;
                } else {
                    let v = self.validate_portpair(&pname, &ports)?;
                    if srcndst {
                        out.push(Match::new("multiport", format!("{}--ports {}", inv, v)));
                    } else {
                        out.push(Match::new("dport", format!("{}{}", inv, v)));
                    }
                }
                }
            } else {
                multiport = multiport || sports.contains(',');
            }
            if !sports.is_empty() {
                if sports == "=" {
                    return Err(invalid(self, "'=' in the SOURCE PORT(S) column requires one or more ports in the DEST PORT(S) column"));
                }
                let inv = if let Some(p) = sports.strip_prefix('!') {
                    let p = p.to_string();
                    sports = p;
                    "! "
                } else {
                    ""
                };
                if sports.starts_with('+') {
                    out.push(Match::new("set", format!("{}{}", inv, self.get_set_flags(&sports, "src")?.trim_end())));
                } else if multiport {
                    let v = self.validate_port_list(&pname, &sports)?;
                    out.push(Match::new("multiport", format!("{}--sports {}", inv, v)));
                } else {
                    let v = self.validate_portpair(&pname, &sports)?;
                    out.push(Match::new("sport", format!("{}{}", inv, v)));
                }
            }
        } else if protonum == ICMP || protonum == IPV6_ICMP {
            if protonum == ICMP && family == Family::Ipv6 {
                return Err(invalid(self, "ICMP not permitted in an IPv6 configuration"));
            }
            if protonum == IPV6_ICMP && family == Family::Ipv4 {
                return Err(invalid(self, "IPv6_ICMP not permitted in an IPv4 configuration"));
            }
            if !ports.is_empty() {
                let inv = if let Some(p) = ports.strip_prefix('!') {
                    let p = p.to_string();
                    ports = p;
                    "! "
                } else {
                    ""
                };
                if ports.contains(',') {
                    return Err(invalid(self, "An ICMP type list is not allowed in this context"));
                }
                let t = IpCtx::new(family, false, &*self.sys).validate_icmp_type(&ports).map_err(|e| e.locate(self.location.as_ref()))?;
                out.push(Match::new(if protonum == ICMP { "icmp-type" } else { "icmpv6-type" }, format!("{}{}", inv, t)));
            }
            if !sports.is_empty() {
                return Err(invalid(self, format!("SOURCE PORT(S) not permitted with {}", if protonum == ICMP { "ICMP" } else { "IPv6-ICMP" })));
            }
        } else if !ports.is_empty() || !sports.is_empty() {
            return Err(invalid(self, format!("SOURCE/DEST PORT(S) not allowed with PROTO {}", pname)));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests_support::case_ctx;

    fn ctx(name: &str) -> Ctx {
        let mut c = case_ctx(name);
        crate::compiler::load_configuration(&mut c).unwrap();
        crate::compiler::determine_zone_model(&mut c).unwrap();
        c
    }

    fn show(m: Vec<Match>) -> Vec<String> {
        m.into_iter().map(|m| format!("{}={}", m.name, m.value)).collect()
    }

    #[test]
    fn protocol_and_ports() {
        let c = ctx("v4-one-interface");
        assert_eq!(show(c.do_iproto("tcp", "22", "-").unwrap()), vec!["p=6", "dport=22"]);
        assert_eq!(show(c.do_iproto("udp", "67:68", "-").unwrap()), vec!["p=17", "dport=67:68"]);
        assert_eq!(show(c.do_iproto("icmp", "8", "-").unwrap()), vec!["p=1", "icmp-type=8"]);
        assert_eq!(show(c.do_iproto("tcp", "22,80", "-").unwrap()), vec!["p=6", "multiport=--dports 22,80"]);
        assert_eq!(show(c.do_iproto("tcp:syn", "ssh", "1024:").unwrap()), vec!["p=6 --syn", "dport=22", "sport=1024:65535"]);
        assert_eq!(show(c.do_iproto("!tcp", "-", "-").unwrap()), vec!["p=! 6"]);
        assert!(c.do_iproto("-", "22", "-").is_err());
        assert!(c.do_iproto("icmp", "8", "5").is_err());
        assert!(c.do_iproto("tcp", "70000", "-").is_err());
        assert!(c.do_iproto("esp", "22", "-").is_err());
        assert!(c.do_iproto("udp", "+set", "-").is_err());
        assert_eq!(show(c.do_iproto("-", "-", "-").unwrap()), Vec::<String>::new());
        let c6 = ctx("v6-one-interface");
        assert_eq!(show(c6.do_iproto("ipv6-icmp", "128", "-").unwrap()), vec!["p=58", "icmpv6-type=128"]);
        assert_eq!(show(c6.do_iproto("icmp", "-", "-").unwrap()), vec!["p=58"]);
    }

    #[test]
    fn nets_and_devs() {
        let c = ctx("v4-three-interfaces");
        assert_eq!(show(c.imatch_source_net("0.0.0.0/0").unwrap()), Vec::<String>::new());
        assert_eq!(show(c.imatch_source_net("10.0.0.0/8").unwrap()), vec!["s=10.0.0.0/8"]);
        assert_eq!(show(c.imatch_dest_net("!10.0.0.1").unwrap()), vec!["d=! 10.0.0.1"]);
        assert!(c.imatch_dest_net("+set").is_err());
        assert!(c.imatch_dest_net("1.1.1.1-1.1.1.9").is_err());
        assert_eq!(show(c.imatch_source_dev("NET_IF").unwrap()), vec!["i=eth0"]);
        assert_eq!(show(c.imatch_dest_dev("!LOC_IF").unwrap()), vec!["o=! eth1"]);
        let u = ctx("v4-Universal");
        assert_eq!(show(u.imatch_source_dev("all").unwrap()), Vec::<String>::new());
        assert_eq!(show(c.state_imatch("NEW,INVALID")), vec!["conntrack --ctstate=NEW,INVALID"]);
        assert_eq!(show(c.state_imatch("ALL")), Vec::<String>::new());
    }
}
