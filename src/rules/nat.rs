// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The nat-table part of DNAT and REDIRECT rules (Perl: Nat.pm::handle_nat_rule).
//!
//! DNAT, DNAT-, REDIRECT and REDIRECT- rules, and actions that contain them.

use crate::config::capabilities::Cap;
use super::*;
use super::rule::ZoneRef;
use crate::chains::expand::ExpandArgs;
use crate::chains::{names, Match, Restriction, Table};
use crate::ruleset::RuleBuilder;
use crate::config::columns::given_owned;
use crate::proto::PortSpec;

/// Result of `handle_nat_rule`: the destination port(s) after NAT, the original
/// destination port (for `--ctorigdstport`) and the server address (`None`:
/// not given).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatResult {
    pub ports: Option<String>,
    /// The original destination port, when DEST PORT(S) holds one port.
    pub origdstports: Option<PortSpec>,
    pub server: Option<String>,
}

/// Number of ports in a port list (Perl: Chains.pm::port_count).
fn port_count(ports: &str) -> usize {
    ports.matches([',', ':']).count() + 1
}

/// Split `server:port` (IPv4) or `[server]:port` (IPv6) into its parts.
/// Returns `None` when there is no port.
pub fn split_server_port(family: Family, dest: &str) -> Option<(String, String)> {
    match family {
        Family::Ipv4 => {
            let p = dest.rfind(':')?;
            // `^(.*)(?::(.+))$`: greedy server part, port not empty
            if p + 1 >= dest.len() {
                return None;
            }
            Some((dest[..p].to_string(), dest[p + 1..].to_string()))
        }
        Family::Ipv6 => {
            let rest = dest.strip_prefix('[')?;
            let p = rest.rfind("]:")?;
            if p + 2 >= rest.len() {
                return None;
            }
            Some((rest[..p].to_string(), rest[p + 2..].to_string()))
        }
    }
}

/// Arguments of `handle_nat_rule`; a column is `None` when not given.
pub struct NatArgs<'a> {
    pub dest: Option<&'a str>,
    pub proto: Option<&'a str>,
    pub ports: Option<&'a str>,
    pub origdest: Option<&'a str>,
    /// If the target is an action, the name of the action chain to jump to.
    pub action_target: &'a str,
    /// `DNAT` or `REDIRECT`.
    pub action: &'a str,
    pub sourceref: Option<&'a ZoneRef>,
    /// Name of the action chain if the rule is in an action.
    pub action_chain: &'a str,
    pub rule: Vec<Match>,
    pub source: Option<&'a str>,
    pub loglevel: &'a str,
    pub log_action: &'a str,
    pub wildcard: bool,
}

impl RuleBuilder<'_> {
    /// Add the nat-table rule of a DNAT/REDIRECT rule.
    // Perl: Nat.pm::handle_nat_rule
    pub fn handle_nat_rule(&mut self, a: NatArgs) -> Result<NatResult> {
        let family = self.cx.family;
        // A DEST that is not given is taken as written (`-`): a server that
        // fails the checks of a DNAT or REDIRECT rule, and none when the
        // rule invokes an action. A PROTO that is not given is named `-` in
        // the port checks and their messages.
        let mut dest = a.dest.unwrap_or("-").to_string();
        let proto = a.proto.unwrap_or("-");
        let mut ports = a.ports.map(str::to_string);
        let mut origdest = a.origdest.map(str::to_string);
        let (mut server, mut serverport, mut origdstports) = (String::new(), String::new(), None);
        let randomize = if let Some(d) = dest.strip_suffix(":random") {
            dest = d.to_string();
            " --random"
        } else {
            ""
        };
        if let Some((s, p)) = split_server_port(family, &dest) {
            server = s;
            serverport = p;
            let p0 = proto.split(':').next().unwrap_or("");
            if crate::ipaddrs::resolve_proto(family, p0)? == Some(crate::ipaddrs::UDPLITE) && !self.cx.cfg.caps.have(Cap::Udpliteredirect) {
                return Err(self.err(ErrorKind::Capability, "UDPLITE Port Redirection requires the UDPLITE Port Redirection capability"));
            }
            if let Some(p) = ports.as_deref().filter(|p| !p.is_empty() && port_count(p) == 1) {
                origdstports = Some(self.validate_port(proto, p)?);
            }
            let pname = crate::ipaddrs::proto_name(proto);
            if let Some((lo, hi)) = serverport.split_once('-').filter(|(l, h)| !l.is_empty() && !h.is_empty() && l.bytes().all(|c| c.is_ascii_digit()) && h.bytes().all(|c| c.is_ascii_digit())) {
                if lo.parse::<u32>().unwrap_or(0) >= hi.parse::<u32>().unwrap_or(0) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid port range ({})", serverport)));
                }
                self.validate_port(&pname, lo)?;
                self.validate_port(&pname, hi)?;
                ports = Some(serverport.replace('-', ":"));
            } else {
                serverport = self.validate_port(&pname, &serverport)?.to_string();
                ports = Some(serverport.clone());
            }
        } else if dest != ":" {
            server = dest.clone();
        }
        if server.contains(',') {
            return Err(self.err(ErrorKind::InvalidValue, format!("An address list ({}) is not allowed in the DEST column of a {} RULE", server, a.action)));
        }
        let nil = crate::rtvars::nilip(family);
        let mut target;
        if a.action == "REDIRECT" {
            if !server.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, format!("A server IP address ({}) may not be specified in a REDIRECT rule", server)));
            }
            target = "REDIRECT".to_string();
            if !serverport.is_empty() {
                target.push_str(&format!(" --to-port {}", serverport));
            }
            match origdest.as_deref() {
                None | Some("") => origdest = Some(family.allip().to_string()),
                Some("detect") => {
                    if !a.action_chain.is_empty() {
                        return Err(self.err(ErrorKind::InvalidValue, "ORIGINAL DEST \"detect\" is invalid in an action"));
                    }
                    origdest = Some(self.detect_dnat_origdest(a.sourceref.map(|z| z.name.as_str()).unwrap_or("")));
                }
                Some(_) => {}
            }
        } else if !a.action_target.is_empty() {
            if !serverport.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, format!("A server port ({}) is not allowed in {} rule", serverport, a.action)));
            }
            target = a.action_target.to_string();
        } else {
            if server.is_empty() {
                if serverport.is_empty() {
                    return Err(self.err(ErrorKind::Missing, format!("A server and/or port must be specified in the DEST column in {} rules", a.action)));
                }
            } else if server == family.allip() || server == nil {
                return Err(self.err(ErrorKind::InvalidValue, "Invalid or missing server IP address"));
            } else if let Some((lo, hi)) = range_parts(family, &server) {
                let ip = crate::ipaddrs::IpCtx::new(family, false, &*self.cx.sys);
                ip.validate_range(&lo, &hi)?;
                server = format!("{}-{}", lo, hi);
            } else {
                if family == Family::Ipv6 {
                    if let Some(s) = server.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                        server = s.to_string();
                    }
                }
                if server == family.allip() || server == nil {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid server IP address ({})", server)));
                }
                let servers = if let Some(t) = server.chars().next().filter(|c| *c == '&' || *c == '%') {
                    vec![self.record_runtime_address(t, &server[1..])?]
                } else {
                    let ip = crate::ipaddrs::IpCtx::new(family, self.cx.cfg.conf.defer_dns_resolution, &*self.cx.sys);
                    ip.validate_address(&server, true)?.into_iter().map(|a| a.text).collect()
                };
                server = servers.join(",");
            }
            target = "DNAT".to_string();
            if a.action != "DNAT" {
                target.clear();
            } else if !server.is_empty() {
                let sp = if serverport.is_empty() { String::new() } else { format!(":{}", serverport) };
                for s in server.split(',') {
                    if family == Family::Ipv4 {
                        target.push_str(&format!(" --to-destination {}{}", s, sp));
                    } else {
                        target.push_str(&format!(" --to-destination [{}]{}", s, sp));
                    }
                }
            } else {
                target.push_str(&format!(" --to-destination :{}", serverport));
            }
            if matches!(origdest.as_deref(), None | Some("" | "detect")) {
                origdest = Some(if a.action_chain.is_empty() && self.cx.cfg.conf.detect_dnat_ipaddrs { self.detect_dnat_origdest(a.sourceref.map(|z| z.name.as_str()).unwrap_or("")) } else { family.allip().to_string() });
            }
        }
        target.push_str(randomize);

        let firewallsource = a.sourceref.is_some_and(|z| z.ztype.is_firewall_or_vserver());
        let chainname = if !a.action_chain.is_empty() {
            a.action_chain.to_string()
        } else if firewallsource {
            "OUTPUT".to_string()
        } else {
            names::dnat_chain(a.sourceref.map(|z| z.name.as_str()).unwrap_or(""))
        };
        let chain = self.chains.ensure_chain(Table::Nat, &chainname)?;
        let exceptionrule = if serverport.is_empty() {
            Vec::new()
        } else {
            let t = self.do_proto(a.proto, None, None, true)?;
            self.merge_matches(&t.into())?
        };
        if !self.unreachable_warning(a.wildcard, chain) {
            self.expand_rule(ExpandArgs {
                chain,
                restriction: if firewallsource { Restriction::OUTPUT } else { Restriction::PREROUTE },
                prerule: Vec::new(),
                rule: a.rule,
                source: a.source.map(str::to_string),
                dest: origdest,
                origdest: None,
                target,
                loglevel: a.loglevel.to_string(),
                disposition: a.log_action.to_string(),
                exceptionrule,
                usergenerated: false,
                logname: String::new(),
                device: String::new(),
                classid: String::new(),
            })?;
        }
        // the server of a DEST that is not given is none
        Ok(NatResult { ports, origdstports, server: given_owned(server) })
    }

    /// `detect:<interfaces of the zone>` (DETECT_DNAT_IPADDRS=Yes), or ALLIP.
    fn detect_dnat_origdest(&self, zone: &str) -> String {
        if !self.cx.cfg.conf.detect_dnat_ipaddrs {
            return self.cx.family.allip().to_string();
        }
        let ifs = self.cx.zones.zone_interfaces(zone);
        if ifs.is_empty() {
            self.cx.family.allip().to_string()
        } else {
            format!("detect:{}", ifs.join(" "))
        }
    }

    /// Warn (once per chain) and return true when the chain is already complete.
    // Perl: Chains.pm::unreachable_warning
    pub fn unreachable_warning(&mut self, ignore: bool, chain: crate::chains::ChainId) -> bool {
        if !ignore && self.chains.get(chain).complete {
            if !self.chains.get(chain).unreachable_warned {
                self.chains.get_mut(chain).unreachable_warned = true;
                let n = self.chains.get(chain).name.clone();
                self.warn(&format!("One or more unreachable rules in chain {} have been discarded", n));
            }
            return true;
        }
        false
    }
}

/// `a-b` address range of a server (IPv6 ranges may be bracketed).
fn range_parts(family: Family, server: &str) -> Option<(String, String)> {
    let s = if family == Family::Ipv6 {
        match server.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Some(inner) => inner.replace("]-[", "-"),
            None => server.to_string(),
        }
    } else {
        server.to_string()
    };
    // `^(.+)-(.+)$` (greedy first part)
    let p = s.rfind('-')?;
    if p == 0 || p + 1 >= s.len() {
        return None;
    }
    Some((s[..p].to_string(), s[p + 1..].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_and_port() {
        assert_eq!(split_server_port(Family::Ipv4, "10.0.0.1:80"), Some(("10.0.0.1".into(), "80".into())));
        assert_eq!(split_server_port(Family::Ipv4, ":8080"), Some(("".into(), "8080".into())));
        assert_eq!(split_server_port(Family::Ipv4, "10.0.0.1"), None);
        assert_eq!(split_server_port(Family::Ipv4, "10.0.0.1:"), None);
        assert_eq!(split_server_port(Family::Ipv6, "[2001:db8::1]:80"), Some(("2001:db8::1".into(), "80".into())));
        assert_eq!(split_server_port(Family::Ipv6, "2001:db8::1"), None);
        assert_eq!(port_count("80"), 1);
        assert_eq!(port_count("80:90"), 2);
        assert_eq!(port_count("80,443"), 2);
        assert_eq!(range_parts(Family::Ipv4, "10.0.0.1-10.0.0.9"), Some(("10.0.0.1".into(), "10.0.0.9".into())));
        assert_eq!(range_parts(Family::Ipv4, "10.0.0.1"), None);
    }
}
