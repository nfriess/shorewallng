// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Writing the traffic-shaping parts of the script from the data that
//! `parse.rs` left in `TcState` (Perl: Tc.pm, the `emit` calls).

use super::*;
use crate::context::Ctx;
use crate::ruleset::RuleSet;
use crate::diag::Result;
use crate::providers::perl_num;
use crate::script::writer::Writer;

/// The `setup_<dev>_tc` functions; the script has them before the provider
/// functions.
// Perl: Tc.pm::process_simple_device, process_traffic_shaping
pub fn functions(w: &mut Writer, tc: &TcState) {
    if tc.script.blank_line {
        w.emit("");
    }
    for f in &tc.script.functions {
        match f {
            TcFunction::Simple(d) => simple_device(w, d),
            TcFunction::Shaped(d) => shaped_device(w, tc, d),
        }
    }
}

/// The traffic-shaping part of `setup_routing_and_traffic_shaping()`, after
/// the provider part (`w` is at the function's level).
// Perl: Tc.pm::setup_tc, setup_traffic_shaping
pub fn setup(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    w.push_indent();
    let r = setup1(ctx, rs, w);
    w.pop_indent();
    r
}

fn setup1(ctx: &Ctx, rs: &RuleSet, w: &mut Writer) -> Result<()> {
    match &rs.tc.script.setup {
        TcSetup::None => {}
        TcSetup::Script(f) => {
            w.save_progress_message("'Setting up Traffic Control...'");
            crate::script::gen::append_file(ctx, w, &f.display().to_string(), false)?;
        }
        TcSetup::Calls(vars) => {
            w.save_progress_message("\"Setting up Traffic Control...\"");
            for var in vars {
                w.emit(&format!("setup_{}_tc", var));
            }
        }
    }
    Ok(())
}

// Perl: Tc.pm::handle_in_bandwidth
fn in_bandwidth(w: &mut Writer, physical: &str, stab: &str, bw: &Option<InBandwidth>, basic_filter: bool) {
    let Some(b) = bw else { return };
    w.emit(&format!("run_tc qdisc add dev {} handle ffff: {}ingress", physical, stab));
    if basic_filter {
        if b.rate != 0.0 {
            w.emit_all(&[
                &format!("run_tc filter add dev {} parent ffff: protocol all prio 10 basic \\", physical),
                &format!("    police mpu 64 rate {}kbit burst {} drop\n", perl_num(b.rate), b.burst),
            ]);
        } else {
            w.emit_all(&[
                &format!("run_tc filter add dev {} parent ffff: protocol all prio 10 \\", physical),
                &format!("    estimator {} {} basic \\", b.interval, b.decay),
                &format!("    police avrate {}kbit drop\n", perl_num(b.avrate)),
            ]);
        }
    } else {
        w.emit_all(&[
            &format!("run_tc filter add dev {} parent ffff: protocol all prio 10 \\", physical),
            &format!("    u32 match ip src {} \\", Family::Ipv4.allip()),
            &format!("    police rate {}kbit burst {} drop flowid :1", perl_num(b.rate), b.burst),
            "",
            &format!("run_tc filter add dev {} parent ffff: protocol all prio 10 \\", physical),
            &format!("    u32 match ip6 src {} \\", Family::Ipv6.allip()),
            &format!("    police rate {}kbit burst {} drop flowid :1\n", perl_num(b.rate), b.burst),
        ]);
    }
}

// Perl: Tc.pm::process_simple_device
fn simple_device(w: &mut Writer, d: &SimpleDevice) {
    let physical = d.physical.as_str();
    let mut number = in_hexp(d.number as u64);
    w.emit_all(&["", "#", &format!("# Setup Simple Traffic Shaping for {}", physical), "#", &format!("setup_{}_tc() {{", d.var)]);
    w.push_indent();
    w.emit(&format!("if interface_is_up {}; then", physical));
    w.push_indent();
    w.emit_all(&[&format!("qt $TC qdisc del dev {} root", physical), &format!("qt $TC qdisc del dev {} ingress\n", physical)]);
    in_bandwidth(w, physical, "", &d.in_bandwidth, d.basic_filter);
    if let Some(t) = &d.tbf {
        let mut command = format!("run_tc qdisc add dev {} root handle {}: tbf rate {}kbit burst {} latency {} mpu 64", physical, number, perl_num(t.rate), t.burst, t.latency);
        if let Some(p) = &t.peak {
            command.push_str(&format!(" peakrate {}", p));
        }
        if let Some(m) = &t.minburst {
            command.push_str(&format!(" minburst {}", m));
        }
        w.emit(&command);
        let id = number;
        number = in_hexp((d.number | 0x100) as u64);
        w.emit(&format!("run_tc qdisc add dev {} parent {}: handle {}: prio bands 3 priomap {}", physical, id, number, d.priomap));
    } else {
        w.emit(&format!("run_tc qdisc add dev {} root handle {}: prio bands 3 priomap {}", physical, number, d.priomap));
    }
    for i in 1..=3u32 {
        let prio = 16 | i;
        let j = i + 3;
        w.emit(&format!("run_tc qdisc add dev {} parent {}:{} handle {}{}: sfq quantum 1875 limit 127 perturb 10", physical, number, i, number, i));
        w.emit(&format!("run_tc filter add dev {} protocol all prio {} parent {}: handle {} fw classid {}:{}", physical, prio, number, i, number, i));
        if let Some(keys) = &d.flow_keys {
            w.emit(&format!("run_tc filter add dev {} protocol all prio 1 parent {}{}: handle {} flow hash keys {} divisor 1024", physical, number, i, j, keys));
        }
        w.emit("");
    }
    w.emit(&format!(
        "run_tc filter add dev {} parent {}:0 protocol all prio 1 u32\\\n    match ip protocol 6 0xff\\\n    match u8 0x05 0x0f at 0\\\n    match u16 0x0000 0xffc0 at 2\\\n    match u8 0x10 0xff at 33 flowid {}:1\n",
        physical, number, number
    ));
    w.emit(&format!("run_tc filter add dev {} parent {}:0 protocol all prio 1 u32\\\n    match ip6 protocol 6 0xff\\\n    match u8 0x10 0xff at 53 flowid {}:1\n", physical, number, number));
    w.emit(&format!("progress_message \"   TC Device {} defined.\"", physical));
    w.pop_indent();
    w.emit("else");
    w.push_indent();
    w.emit(&format!("error_message \"WARNING: Device {} is not in the UP state -- traffic-shaping configuration skipped\"", physical));
    w.pop_indent();
    w.emit("fi");
    w.pop_indent();
    w.emit("}\n");
}

/// The `stab` option of a device with a link layer.
fn stab(d: &TcDevice) -> String {
    if d.linklayer.is_empty() {
        return String::new();
    }
    let mut s = format!("stab linklayer {} overhead {} ", d.linklayer, d.overhead);
    if d.mtu != 0 {
        s.push_str(&format!("mtu {} ", d.mtu));
    }
    if d.mpu != 0 {
        s.push_str(&format!("mpu {} ", d.mpu));
    }
    if d.tsize != 0 {
        s.push_str(&format!("tsize {} ", d.tsize));
    }
    s
}

/// The options of a `red` or `fq_codel` qdisc, in Perl's order.
fn qdisc_options(table: &[(&str, OptType)], values: &BTreeMap<String, String>) -> String {
    let mut options = String::new();
    for (name, t) in table {
        if let Some(v) = values.get(*name).filter(|v| truthy(v)) {
            if *t == OptType::None {
                options.push_str(&format!(" {}", name));
            } else {
                options.push_str(&format!(" {} {}", name, v));
            }
        }
    }
    options
}

// Perl: Tc.pm::process_traffic_shaping (the loop over the devices)
fn shaped_device(w: &mut Writer, tc: &TcState, d: &ShapedDevice) {
    let devref = &tc.devices[&d.name];
    let classes = &tc.classes[&d.name];
    let (device, dev) = (d.physical.as_str(), d.var.as_str());
    let devnum = in_hexp(devref.number as u64);
    let defmark = in_hexp(d.default as u64);
    let htb = devref.qdisc == "htb";
    w.emit_all(&["", "#", &format!("# Configure Traffic Shaping for {}", device), "#", &format!("setup_{}_tc() {{", dev)]);
    w.push_indent();
    w.emit(&format!("if interface_is_up {}; then", device));
    w.push_indent();
    w.emit_all(&[&format!("qt $TC qdisc del dev {} root", device), &format!("qt $TC qdisc del dev {} ingress", device)]);
    if htb {
        w.emit_all(&[&format!("{}_mtu=$(get_device_mtu {})", dev, device), &format!("{}_mtu1=$(get_device_mtu1 {})", dev, device)]);
    }
    let stab = stab(devref);
    if htb {
        w.emit_all(&[
            &format!("run_tc qdisc add dev {} {}root handle {}: htb default {} r2q {}", device, stab, devnum, defmark, d.r2q),
            &format!("run_tc class add dev {} parent {}: classid {}:1 htb rate {} ${}_mtu1", device, devnum, devnum, devref.out_bandwidth, dev),
        ]);
    } else {
        w.emit_all(&[
            &format!("run_tc qdisc add dev {} {}root handle {}: hfsc default {}", device, stab, devnum, defmark),
            &format!("run_tc class add dev {} parent {}: classid {}:1 hfsc sc rate {} ul rate {}", device, devnum, devnum, devref.out_bandwidth, devref.out_bandwidth),
        ]);
    }
    if devref.occurs {
        let command = format!("$TC filter add dev {} parent {}:0 prio 65535 protocol all fw", device, devnum);
        w.emit_all(&[
            &format!("if ! qt {} ; then", command),
            &format!("    if ! $TC filter list dev {} | grep -q 65535; then", device),
            &format!("        error_message \"ERROR: Command '{}' failed\"", command),
            "        stop_firewall",
            "        exit 1",
            "    fi",
            "fi",
        ]);
    }
    in_bandwidth(w, device, &stab, &devref.in_bandwidth, d.basic_filter);
    for phyrdev in &d.redirected {
        w.emit(&format!("run_tc qdisc add dev {} handle ffff: ingress", phyrdev));
        w.emit(&format!(
            "run_tc filter add dev {} parent ffff: protocol all u32 match u32 0 0{} action mirred egress redirect dev {} > /dev/null",
            phyrdev,
            if devref.connmark { " action connmark" } else { "" },
            device
        ));
    }
    for c in &d.classes {
        let tcref = &classes[&c.number];
        let classnum = in_hexp(c.number as u64);
        let classid = format!("{}:{}", devnum, classnum);
        let rate = format!("{}kbit", perl_num(tcref.rate));
        let parent = in_hexp(tcref.parent as u64);
        if let Some(quantum) = c.quantum {
            w.emit(&format!("[ ${d}_mtu -gt {q} ] && quantum=${d}_mtu || quantum={q}", d = dev, q = quantum));
            w.emit(&format!(
                "run_tc class add dev {} parent {}:{} classid {} htb rate {} ceil {}kbit prio {} ${}_mtu1 quantum $quantum",
                device,
                devnum,
                parent,
                classid,
                rate,
                perl_num(tcref.ceiling),
                tcref.priority,
                dev
            ));
        } else {
            let mut rule = format!("run_tc class add dev {} parent {}:{} classid {} hfsc", device, devnum, parent, classid);
            if truthy(&tcref.dmax) {
                let umax = if truthy(&tcref.umax) { format!("{}b", tcref.umax) } else { format!("$(get_device_mtu {})b", device) };
                rule.push_str(&format!(" sc umax {} dmax {}ms", umax, tcref.dmax));
                if tcref.rate != 0.0 {
                    rule.push_str(&format!(" rate {}", rate));
                }
            } else if tcref.rate != 0.0 {
                rule.push_str(&format!(" sc rate {}", rate));
            }
            if tcref.lsceil != 0.0 {
                rule.push_str(&format!(" ls rate {}kbit", perl_num(tcref.lsceil)));
            }
            if tcref.ceiling != 0.0 {
                rule.push_str(&format!(" ul rate {}kbit", perl_num(tcref.ceiling)));
            }
            w.emit(&rule);
        }
        if tcref.leaf {
            let handle = &c.handle;
            if tcref.red {
                w.emit(&format!("run_tc qdisc add dev {} parent {} handle {}: red{}", device, classid, handle, qdisc_options(RED_OPTIONS, &tcref.redopts)));
            } else if tcref.fq_codel {
                w.emit(&format!("run_tc qdisc add dev {} parent {} handle {}: fq_codel{}", device, classid, handle, qdisc_options(CODEL_OPTIONS, &tcref.codelopts)));
            } else if !tcref.pfifo {
                if htb {
                    w.emit(&format!("run_tc qdisc add dev {} parent {} handle {}: sfq quantum $quantum limit {} perturb 10", device, classid, handle, tcref.limit));
                } else {
                    w.emit(&format!("run_tc qdisc add dev {} parent {} handle {}: sfq limit {} perturb 10", device, classid, handle, tcref.limit));
                }
            }
        }
        if let (Some(mark), 1) = (tcref.mark, tcref.occurs) {
            w.emit(&format!(
                "run_tc filter add dev {} protocol all parent {}:0 prio {} handle {} fw classid {}",
                device,
                devnum,
                tcref.markprio.map(|p| p.to_string()).unwrap_or_default(),
                mark,
                classid
            ));
        }
        if !tcref.flow.is_empty() {
            w.emit(&format!("run_tc filter add dev {} protocol all prio 1 parent {}: handle {} flow hash keys {} divisor 1024", device, c.handle, classnum, tcref.flow));
        }
        if let Some(ack) = tcref.tcp_ack {
            w.emit(&format!(
                "run_tc filter add dev {} parent {}:0 protocol ip prio {} u32\\\n    match ip protocol 6 0xff\\\n    match u8 0x05 0x0f at 0\\\n    match u16 0x0000 0xffc0 at 2\\\n    match u8 0x10 0xff at 33 flowid {}",
                device, devnum, ack, classid
            ));
        }
        for tospair in &tcref.tos {
            let (pair, priority) = tospair.split_once(':').unwrap_or((tospair, ""));
            let (tos, mask) = pair.split_once('/').unwrap_or((pair, ""));
            w.emit(&format!("run_tc filter add dev {} parent {}:0 protocol ip prio {} u32 match ip tos {} {} flowid {}", device, devnum, priority, tos, mask, classid));
        }
        w.emit(&format!("progress_message \"   TC Class {} defined.\"", classid));
        w.emit("");
    }
    w.emit("");
    for f in &devref.filters {
        for line in filter_lines(f) {
            w.emit(&line);
        }
    }
    w.emit(&format!("progress_message \"   TC Device {} defined.\"", device));
    w.pop_indent();
    w.emit("else");
    w.push_indent();
    w.emit(&format!("error_message \"WARNING: Device {} is not in the UP state -- traffic-shaping configuration skipped\"", device));
    w.pop_indent();
    w.emit("fi\n");
    w.pop_indent();
    w.emit("}\n");
}

/// The lines of a filter, each written with `emit`.
fn filter_lines(f: &TcFilter) -> Vec<String> {
    match f {
        TcFilter::U32(f) => u32_lines(f),
        TcFilter::Basic(f) => vec![format!("\nrun_tc {}\\", basic_rule(f)), format!("   flowid {}:{}", f.devnum, f.class)],
    }
}

fn ip_word(fam: Family) -> &'static str {
    if fam == Family::Ipv4 {
        "ip"
    } else {
        "ipv6"
    }
}

/// `filter add ... u32` and the matches.
fn u32_head(h: &U32Head) -> String {
    let (ip32, lo) = if h.family == Family::Ipv4 { ("ip", 2) } else { ("ip6", 4) };
    let mut rule = format!("filter add dev {} protocol {} parent {}:0 prio {} u32", h.physical, ip_word(h.family), h.devnum, h.prio);
    for m in &h.matches {
        match m {
            U32Match::Src { net, prefix } => rule.push_str(&format!("\\\n   match {} src {}/{}", ip32, net, prefix)),
            U32Match::Dst { net, prefix } => rule.push_str(&format!("\\\n   match {} dst {}/{}", ip32, net, prefix)),
            U32Match::Tos { value, mask } => rule.push_str(&format!("\\\n  match {} tos {} {}", ip32, value, mask)),
            U32Match::Length { mask } => rule.push_str(&format!("\\\n   match u16 0x0000 {} at {}", mask, lo)),
            U32Match::Protocol(n) => rule.push_str(&format!("\\\n   match {} protocol {} 0xff", ip32, n)),
        }
    }
    rule
}

/// A port match of a u32 filter in the hash table.
fn u32_port_match(proto: u32, dir: &str, port: Port, mask: u16) -> String {
    match proto {
        TCP => format!("match tcp {} {} 0x{:04x}", dir, port, mask),
        UDP => format!("match udp {} {} 0x{:04x}", dir, port, mask),
        _ => {
            if dir == "src" {
                format!("match u32 0x{:04x}0000 0x{:04x}0000 at nexthdr+0", port.0, mask)
            } else {
                format!("match u32 0x0000{:04x} 0x0000{:04x} at nexthdr+0", port.0, mask)
            }
        }
    }
}

// Perl: Tc.pm::process_tc_filter1 (the filter text)
fn u32_lines(f: &U32Filter) -> Vec<String> {
    let h = &f.head;
    let rule = u32_head(h);
    let flowid = format!("   flowid {}:{}", h.devnum, f.class);
    let Some(p) = &f.ports else {
        return vec![format!("\nrun_tc {}\\", rule), flowid, String::new()];
    };
    let ip = ip_word(h.family);
    let mut lines = Vec::new();
    if p.new_table {
        lines.push(format!("\nrun_tc filter add dev {} parent {}:0 protocol {} prio {} handle {}: u32 divisor 1", h.physical, h.devnum, ip, h.prio, p.table));
    }
    lines.push(format!("\nrun_tc {}\\", rule));
    if h.family == Family::Ipv4 {
        lines.push(format!("   link {}:0 offset at 0 mask 0x0F00 shift 6 plus 0 eat", p.table));
    } else {
        lines.push(format!("   link {}:0 offset plus 40 eat", p.table));
    }
    let rule = format!("filter add dev {} protocol {} parent {}:0 prio {} u32 ht {}:0", h.physical, ip, h.devnum, h.prio, p.table);
    for r in &p.rules {
        lines.push(format!("\nrun_tc {}\\", rule));
        match r {
            U32PortRule::Ports { dport, sport } => {
                if let Some((port, mask)) = dport {
                    lines.push(format!("   {}\\", u32_port_match(p.proto, "dst", *port, *mask)));
                }
                if let Some((port, mask)) = sport {
                    lines.push(format!("   {}\\", u32_port_match(p.proto, "src", *port, *mask)));
                }
            }
            U32PortRule::Icmp(v) => {
                let (t, code) = v.parts();
                let mut rule1 = format!("   match icmp type {} 0xff", t);
                if let Some(c) = code {
                    rule1.push_str(&format!("\\\n   match icmp code {} 0xff", c));
                }
                lines.push(format!("{}\\", rule1));
            }
        }
        lines.push(flowid.clone());
    }
    lines
}

/// `( a or b ... )` over the ports of a basic filter, with `cmp` written by `one`.
fn basic_port_list<T>(rule: &mut String, list: &[T], one: impl Fn(&T) -> String) {
    let multiple = list.len() > 1;
    if multiple {
        rule.push_str("\\\n   \\(");
    }
    for (i, p) in list.iter().enumerate() {
        rule.push_str(&one(p));
        if i + 1 < list.len() {
            rule.push_str(" or");
        }
    }
    if multiple {
        rule.push_str("\\\n   \\)");
    }
}

fn ematch_text(e: &Ematch) -> String {
    match e {
        Ematch::Set { name, options } => format!("ipset\\({} {}\\)", name, options),
        Ematch::All(sets) => {
            let mut result = String::new();
            let n = sets.len();
            for (i, s) in sets.iter().enumerate() {
                if i > 0 {
                    result.push_str(" and");
                }
                if n > 1 {
                    result.push_str("\\\n   ");
                }
                result.push_str(&ematch_text(s));
            }
            result
        }
    }
}

/// The `cmp` ematch of a basic filter's TOS value and mask (two-digit hex
/// numbers). The kernel compares `(data & mask) == value`, so the value is
/// masked. IPv4: the TOS byte at offset 1. IPv6: the traffic class, bits 4
/// to 11 of the 16 bits at offset 0 (after the version).
fn basic_tos(family: Family, tos: &str, mask: &str) -> String {
    let hex = |v: &str| u16::from_str_radix(v.trim_start_matches("0x"), 16).unwrap_or(0);
    let (t, m) = (hex(tos), hex(mask));
    if family == Family::Ipv4 {
        format!("cmp\\( u8 at 1 mask 0x{:02x} eq 0x{:02x} \\)", m, t & m)
    } else {
        format!("cmp\\( u16 at 0 mask 0x{:04x} eq 0x{:04x} \\)", m << 4, (t & m) << 4)
    }
}

// Perl: Tc.pm::process_tc_filter2 (the filter text)
//
// The PROTO match reads the protocol at offset 9 of the IPv4 header and the
// next header at offset 6 of the IPv6 header, and the TOS match reads the
// TOS byte or the traffic class (`basic_tos`). Perl read `u8 at 6` (the
// IPv4 fragment field) and `u16 at 1` (for IPv4 the total length, for IPv6
// the flow label), so its IPv4 filters with a PROTO, and its filters with a
// TOS, never matched. A SOURCE PORT given with a DEST PORT is compared with
// its own value; Perl wrote `eq 0xsport`, which tc reads as port 0.
fn basic_rule(f: &BasicFilter) -> String {
    let lo = if f.family == Family::Ipv4 { 2 } else { 4 };
    let proto_at = if f.family == Family::Ipv4 { 9 } else { 6 };
    let mut have_rule = false;
    let mut rule = format!("filter add dev {} protocol {} parent {}:0 prio {} basic match", f.physical, ip_word(f.family), f.devnum, f.prio);
    if let Some((t, m)) = &f.tos {
        rule.push_str(&format!("\\\n  {}", basic_tos(f.family, t, m)));
        have_rule = true;
    }
    if let Some((mask, len)) = f.length {
        if have_rule {
            rule.push_str(" and");
        }
        rule.push_str(&format!("\\\n   cmp\\(u16 at {} mask {} eq {}\\)", lo, mask, len));
        have_rule = true;
    }
    if let Some(n) = f.proto {
        if have_rule {
            rule.push_str(" and ");
        }
        rule.push_str(&format!("\\\n   cmp\\( u8 at {} mask 0xff eq {} \\)", proto_at, n));
        have_rule = true;
    }
    if let Some(ports) = &f.ports {
        rule.push_str(" and");
        match ports {
            BasicPorts::Source(list) => {
                basic_port_list(&mut rule, list, |(sport, smask)| format!("\\\n   cmp\\( u16 at 0 layer 2 mask 0x{:04x} eq 0x{:04x} \\)", smask, sport.0));
            }
            BasicPorts::Icmp(types) => {
                if types.len() > 1 {
                    rule.push_str("\\\n   \\(");
                }
                for (i, t) in types.iter().enumerate() {
                    if i > 0 {
                        rule.push_str(" or");
                    }
                    rule.push_str(&format!("\\\n   cmp\\( u16 at 0 layer 2 mask 0xffff eq 0x{:04x} \\)", t));
                }
                if types.len() > 1 {
                    rule.push_str("\\\n   \\)");
                }
            }
            BasicPorts::Dest { dports, sports } => {
                basic_port_list(&mut rule, dports, |(port, mask)| format!("\\\n   cmp\\( u16 at 2 layer 2 mask 0x{:04x} eq 0x{:04x} \\)", mask, port.0));
                if let Some(sports) = sports {
                    rule.push_str(" and");
                    basic_port_list(&mut rule, sports, |(sport, smask)| format!("\\\n   cmp\\( u16 at 0 layer 2 mask 0x{:04x} eq 0x{:04x} \\)", smask, sport.0));
                }
            }
        }
    }
    for (addr, base4, base6) in [(&f.src, 12, 8), (&f.dst, 16, 24)] {
        let Some(addr) = addr else { continue };
        if have_rule {
            rule.push_str(" and");
        }
        match addr {
            BasicAddr::Sets(e) => rule.push_str(&format!("\\\n   {}", ematch_text(e))),
            BasicAddr::Net(pairs) => {
                if f.family == Family::Ipv4 {
                    // an IPv4 network is one (mask, value) pair
                    if let Some((mask, value)) = pairs.first() {
                        rule.push_str(&format!("\\\n   cmp\\( u32 at {} mask {} eq {} \\)", base4, mask, value));
                    }
                } else {
                    let mut offset = base6;
                    let n = pairs.len();
                    for (i, (mask, value)) in pairs.iter().enumerate() {
                        rule.push_str(&format!("\\\n   cmp\\( u32 at {} mask {} eq {} \\)", offset, mask, value));
                        offset += 4;
                        if i + 1 < n {
                            rule.push_str(" and");
                        }
                    }
                }
            }
        }
        have_rule = true;
    }
    rule
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(family: Family, tos: Option<(&str, &str)>, proto: Option<u32>) -> BasicFilter {
        BasicFilter {
            family,
            physical: "eth0".into(),
            devnum: "1".into(),
            prio: 10,
            class: "10".into(),
            tos: tos.map(|(t, m)| (t.to_string(), m.to_string())),
            length: None,
            proto,
            ports: None,
            src: None,
            dst: None,
        }
    }

    /// PROTO reads the IPv4 protocol at offset 9 and the IPv6 next header
    /// at offset 6; TOS reads the IPv4 TOS byte at offset 1 (u8) and the
    /// IPv6 traffic class (bits 4-11 of the u16 at offset 0), with the
    /// value masked.
    #[test]
    fn basic_filter_proto_and_tos_offsets() {
        let v4 = basic_rule(&filter(Family::Ipv4, Some(("0x10", "0xfc")), Some(6)));
        assert!(v4.contains("cmp\\( u8 at 1 mask 0xfc eq 0x10 \\)"), "{}", v4);
        assert!(v4.contains("cmp\\( u8 at 9 mask 0xff eq 6 \\)"), "{}", v4);
        let v6 = basic_rule(&filter(Family::Ipv6, Some(("0x10", "0xfc")), Some(58)));
        assert!(v6.contains("cmp\\( u16 at 0 mask 0x0fc0 eq 0x0100 \\)"), "{}", v6);
        assert!(v6.contains("cmp\\( u8 at 6 mask 0xff eq 58 \\)"), "{}", v6);
        // a value with bits outside the mask is masked
        assert_eq!(basic_tos(Family::Ipv4, "0x13", "0x1e"), "cmp\\( u8 at 1 mask 0x1e eq 0x12 \\)");
        assert_eq!(basic_tos(Family::Ipv6, "0xff", "0xff"), "cmp\\( u16 at 0 mask 0x0ff0 eq 0x0ff0 \\)");
        assert!(!v4.contains("u16 at 1") && !v4.contains("u8 at 6"), "{}", v4);
    }

    /// A SOURCE PORT given with a DEST PORT is compared with its value, each
    /// list in parentheses when it has more than one element.
    #[test]
    fn basic_filter_source_ports() {
        use crate::proto::Port;
        let mut f = filter(Family::Ipv4, None, Some(6));
        f.ports = Some(BasicPorts::Dest { dports: vec![(Port(80), 0xffff)], sports: Some(vec![(Port(1000), 0xffff)]) });
        assert_eq!(
            basic_rule(&f),
            concat!(
                r"filter add dev eth0 protocol ip parent 1:0 prio 10 basic match\",
                "\n",
                r"   cmp\( u8 at 9 mask 0xff eq 6 \) and\",
                "\n",
                r"   cmp\( u16 at 2 layer 2 mask 0xffff eq 0x0050 \) and\",
                "\n",
                r"   cmp\( u16 at 0 layer 2 mask 0xffff eq 0x03e8 \)"
            )
        );
        f.ports = Some(BasicPorts::Dest { dports: vec![(Port(53), 0xffff)], sports: Some(vec![(Port(1024), 0xfc00), (Port(2048), 0xf800)]) });
        let r = basic_rule(&f);
        let tail = concat!(
            r"eq 0x0035 \) and\",
            "\n",
            r"   \(\",
            "\n",
            r"   cmp\( u16 at 0 layer 2 mask 0xfc00 eq 0x0400 \) or\",
            "\n",
            r"   cmp\( u16 at 0 layer 2 mask 0xf800 eq 0x0800 \)\",
            "\n",
            r"   \)"
        );
        assert!(r.ends_with(tail), "{}", r);
        assert!(!r.contains("sport") && !r.contains("and and"), "{}", r);
        f.ports = Some(BasicPorts::Source(vec![(Port(22), 0xffff)]));
        let r = basic_rule(&f);
        assert!(r.ends_with(concat!(r"eq 6 \) and\", "\n", r"   cmp\( u16 at 0 layer 2 mask 0xffff eq 0x0016 \)")), "{}", r);
    }
}
