// SPDX-License-Identifier: GPL-2.0-or-later
//! The rules of the arprules file in shorewallng's `arp` table
//! (`table arp shorewallng`), which an IPv4 load writes with the `ip` table,
//! in the same transaction.
//!
//! The arptables INPUT and OUTPUT chains become base chains at the input
//! and output hooks of the arp family, with the policy accept. An entry
//! tests the interface (`iifname`, `oifname`), the sender's and the
//! target's IP and MAC addresses (`arp saddr ip`, `arp daddr ether`, a MAC
//! address with a mask as `arp saddr ether & ff:ff:ff:00:00:00 ==
//! 00:11:22:00:00:00`) and the operation (`arp operation request`). SNAT,
//! DNAT, SMAT and DMAT change the sender's or the target's address in the
//! packet (`arp saddr ip set 10.0.0.9`) and accept it, or, with the actions
//! that end in C, go on to the next rule; SMAT and DMAT test the length of
//! the hardware address first (`arp hlen 6`), as with arptables.
//!
//! The arp family has no forward hook, so an entry with both SOURCE and
//! DEST (ARP between two ports of a bridge, the arptables FORWARD chain)
//! is refused.

use super::rules::Missing;
use crate::rules::arp::{ArpAction, ArpAddr, ArpChain, ArpField, ArpRule, ArpTables};

/// The name of a base chain of the arp table.
pub fn chain_name(chain: ArpChain) -> &'static str {
    match chain {
        ArpChain::Input => "INPUT",
        ArpChain::Output => "OUTPUT",
        ArpChain::Forward => "FORWARD",
    }
}

/// The nft name of an ARP operation (the OPCODE column, 1 to 9).
fn operation(n: usize) -> String {
    match n {
        1 => "request".to_string(),
        2 => "reply".to_string(),
        3 => "rrequest".to_string(),
        4 => "rreply".to_string(),
        8 => "inrequest".to_string(),
        9 => "inreply".to_string(),
        n => n.to_string(),
    }
}

/// The bytes of a MAC address `00:11:22:33:44:55`.
fn mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = mac.split(':').map(|b| u8::from_str_radix(b, 16).ok()).collect::<Option<_>>()?;
    v.try_into().ok()
}

/// The tests of the sender (`side` `saddr`) or the target (`daddr`).
fn address(side: &str, a: &ArpAddr, out: &mut Vec<String>) -> Result<(), Missing> {
    if !a.net.is_empty() {
        out.push(format!("arp {} ip {}{}", side, if a.invert { "!= " } else { "" }, a.net));
    }
    if let Some(m) = &a.mac {
        let op = if m.invert { "!=" } else { "==" };
        match &m.mask {
            None => out.push(format!("arp {} ether {}{}", side, if m.invert { "!= " } else { "" }, m.addr.to_ascii_lowercase())),
            Some(mask) => {
                let (Some(addr), Some(mask)) = (mac_bytes(&m.addr), mac_bytes(mask)) else { return Err(Missing::NotYet(format!("the MAC address {}/{}", m.addr, mask))) };
                let text = |b: [u8; 6]| b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(":");
                let masked: [u8; 6] = std::array::from_fn(|i| addr[i] & mask[i]);
                out.push(format!("arp {} ether & {} {} {}", side, text(mask), op, text(masked)));
            }
        }
    }
    Ok(())
}

/// The body of the `add rule` command of an entry (in the INPUT or OUTPUT
/// chain).
pub fn rule_body(r: &ArpRule) -> Result<String, Missing> {
    if r.chain == ArpChain::Forward {
        return Err(Missing::Unsupported(
            "arprules entries with both SOURCE and DEST (ARP between the ports of a bridge: the arp family of nftables has no forward hook)".to_string(),
        ));
    }
    let mut parts = Vec::new();
    if let Some(i) = &r.iif {
        parts.push(format!("iifname \"{}\"", i));
    }
    if let Some(o) = &r.oif {
        parts.push(format!("oifname \"{}\"", o));
    }
    if let Some(a) = &r.sender {
        address("saddr", a, &mut parts)?;
    }
    if let Some(a) = &r.target {
        address("daddr", a, &mut parts)?;
    }
    if let Some((invert, n)) = r.opcode {
        parts.push(format!("arp operation {}{}", if invert { "!= " } else { "" }, operation(n)));
    }
    let verdict = match &r.action {
        ArpAction::Accept => "counter accept".to_string(),
        ArpAction::Drop => "counter drop".to_string(),
        ArpAction::Mangle { field, value, cont } => {
            let (test, set) = match field {
                ArpField::SenderIp => (None, format!("arp saddr ip set {}", value)),
                ArpField::TargetIp => (None, format!("arp daddr ip set {}", value)),
                ArpField::SenderMac => (Some("arp hlen 6"), format!("arp saddr ether set {}", value.to_ascii_lowercase())),
                ArpField::TargetMac => (Some("arp hlen 6"), format!("arp daddr ether set {}", value.to_ascii_lowercase())),
            };
            if let Some(t) = test {
                parts.push(t.to_string());
            }
            format!("counter {}{}", set, if *cont { "" } else { " accept" })
        }
    };
    parts.push(verdict);
    Ok(parts.join(" "))
}

/// A base chain of the arp table: its name and, for each entry, the body
/// of its `add rule` command and the entry's origin.
pub type ArpChainRules = (&'static str, Vec<(String, String)>);

/// The base chains of the arp table that have entries, in the order
/// INPUT, OUTPUT, each with its entries: the body of each `add rule`
/// command and the entry's origin.
pub fn chains(t: &ArpTables) -> Result<Vec<ArpChainRules>, (Missing, String)> {
    let mut out: Vec<ArpChainRules> = Vec::new();
    for chain in [ArpChain::Input, ArpChain::Output, ArpChain::Forward] {
        let mut rules = Vec::new();
        for r in t.rules.iter().filter(|r| r.chain == chain) {
            rules.push((rule_body(r).map_err(|m| (m, r.origin.clone()))?, r.origin.clone()));
        }
        if !rules.is_empty() {
            out.push((chain_name(chain), rules));
        }
    }
    Ok(out)
}

/// The declaration of a base chain of the arp table, after `add chain arp
/// shorewallng`.
pub fn base_chain(name: &str) -> String {
    let hook = if name == "OUTPUT" { "output" } else { "input" };
    format!("{} {{ type filter hook {} priority filter; policy accept; }}", name, hook)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::arp::ArpMac;

    fn rule(chain: ArpChain, action: ArpAction) -> ArpRule {
        ArpRule { chain, iif: None, oif: None, sender: None, target: None, opcode: None, action, origin: "/etc/x/arprules:3".into() }
    }

    fn addr(invert: bool, net: &str, mac: Option<(bool, &str, Option<&str>)>) -> Option<ArpAddr> {
        Some(ArpAddr { invert, net: net.into(), mac: mac.map(|(i, a, m)| ArpMac { invert: i, addr: a.into(), mask: m.map(str::to_string) }) })
    }

    #[test]
    fn matches() {
        let mut r = rule(ArpChain::Input, ArpAction::Drop);
        r.iif = Some("eth0".into());
        r.sender = addr(false, "10.0.0.1", None);
        assert_eq!(rule_body(&r).unwrap(), "iifname \"eth0\" arp saddr ip 10.0.0.1 counter drop");
        r.sender = addr(false, "10.0.0.0/8", Some((false, "00:11:22:33:44:55", None)));
        r.opcode = Some((false, 1));
        r.action = ArpAction::Accept;
        assert_eq!(rule_body(&r).unwrap(), "iifname \"eth0\" arp saddr ip 10.0.0.0/8 arp saddr ether 00:11:22:33:44:55 arp operation request counter accept");
        let mut r = rule(ArpChain::Output, ArpAction::Drop);
        r.oif = Some("eth0".into());
        r.target = addr(true, "192.168.1.0/24", Some((true, "00:11:22:33:44:55", Some("ff:ff:ff:ff:ff:00"))));
        r.opcode = Some((true, 2));
        assert_eq!(
            rule_body(&r).unwrap(),
            "oifname \"eth0\" arp daddr ip != 192.168.1.0/24 arp daddr ether & ff:ff:ff:ff:ff:00 != 00:11:22:33:44:00 arp operation != reply counter drop"
        );
        r.opcode = Some((false, 5));
        assert!(rule_body(&r).unwrap().contains("arp operation 5 "));
    }

    #[test]
    fn mangling() {
        let m = |field, value: &str, cont| ArpAction::Mangle { field, value: value.into(), cont };
        let mut r = rule(ArpChain::Input, m(ArpField::SenderIp, "10.0.0.9", false));
        r.iif = Some("eth0".into());
        assert_eq!(rule_body(&r).unwrap(), "iifname \"eth0\" counter arp saddr ip set 10.0.0.9 accept");
        r.action = m(ArpField::TargetIp, "10.0.0.8", true);
        assert_eq!(rule_body(&r).unwrap(), "iifname \"eth0\" counter arp daddr ip set 10.0.0.8");
        r.action = m(ArpField::SenderMac, "00:11:22:33:44:66", false);
        assert_eq!(rule_body(&r).unwrap(), "iifname \"eth0\" arp hlen 6 counter arp saddr ether set 00:11:22:33:44:66 accept");
        r.action = m(ArpField::TargetMac, "00:11:22:33:44:AA", true);
        assert_eq!(rule_body(&r).unwrap(), "iifname \"eth0\" arp hlen 6 counter arp daddr ether set 00:11:22:33:44:aa");
    }

    /// Bridged ARP (both SOURCE and DEST) is refused; the chains with
    /// entries come in the order INPUT, OUTPUT.
    #[test]
    fn chains_of_the_table() {
        let mut t = ArpTables::default();
        t.rules.push(rule(ArpChain::Output, ArpAction::Accept));
        t.rules.push(rule(ArpChain::Input, ArpAction::Drop));
        let c = chains(&t).unwrap();
        assert_eq!(c.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["INPUT", "OUTPUT"]);
        assert_eq!(c[0].1, [("counter drop".to_string(), "/etc/x/arprules:3".to_string())]);
        assert_eq!(base_chain("INPUT"), "INPUT { type filter hook input priority filter; policy accept; }");
        assert_eq!(base_chain("OUTPUT"), "OUTPUT { type filter hook output priority filter; policy accept; }");
        t.rules.push(rule(ArpChain::Forward, ArpAction::Drop));
        assert!(matches!(chains(&t), Err((Missing::Unsupported(_), o)) if o == "/etc/x/arprules:3"));
    }
}
