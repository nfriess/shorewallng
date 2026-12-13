// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `dump [-x] [-l] [-m] [-c]` (plan 5.3, phase 12): everything the other
//! reporting commands show, in one listing, through the user's `dumpfilter`
//! file when there is one.
//!
//! Perl/shell: lib.cli do_dump_command, dump_command, dump_filter.

use super::lifecycle;
use super::log::{self, LogReader};
use super::report::{heading, Rep};
use super::show::{self, parse_letters, perip_accounting, resolve_arptables, show_events, show_ipsec, show_nfacct, show_routing, show_tc1};
use super::{CliError, Output};
use std::path::Path;

/// Parse dump's options into `rep`; returns the remaining arguments.
pub fn parse_dump_options(rep: &mut Rep, args: &[String]) -> Result<Vec<String>, CliError> {
    let (mut x, mut m, mut l, mut c) = (false, false, false, false);
    let rest = parse_letters(args, "dump", |ch| {
        match ch {
            'x' => x = true,
            'm' => m = true,
            'l' => l = true,
            'c' => c = true,
            _ => return false,
        }
        true
    })?;
    rep.exact |= x;
    rep.showmacs |= m;
    rep.line_numbers |= l;
    rep.routecache |= c;
    Ok(rest)
}

/// The dump itself (before the dump filter).
// Perl/shell: lib.cli do_dump_command
pub fn dump_text(rep: &Rep, log: &LogReader, out: &mut Output) -> Result<(), CliError> {
    let arptables = resolve_arptables(rep);
    let fam = format!("-{}", rep.fam());
    let tool = rep.tool();
    let opts = rep.ipt_options();
    let with_opts = |a: &[&'static str]| -> Vec<&'static str> {
        let mut v = a.to_vec();
        v.extend(&opts);
        v
    };
    log::clear_term(rep, out);
    out.line(&rep.header("Dump"));
    out.line("");
    if !rep.v4() {
        // Shorewall6 named the IPv4 product here; there is one product
        out.line(&format!("   {} {}", rep.env.display_product().trim_end_matches('6'), crate::VERSION));
        out.line("");
    }
    let (status, _) = lifecycle::show_status(rep.env, rep.cc, rep.sys, &rep.runner(), rep.verbosity.max(2));
    out.text(&status);
    rep.show_reset(out);
    rep.cat(out, tool, &with_opts(&["-L"]));

    if let Some(a) = &arptables {
        heading(out, "ARP rules");
        rep.cat(out, a, &["-L", "-n", "-v"]);
    }

    heading(out, &format!("Log ({})", log.logfile));
    log::packet_log(rep, log, 20, out);

    for (table, title) in [("nat", "NAT Table"), ("mangle", "Mangle Table"), ("raw", "Raw Table")] {
        if rep.quiet(tool, &["-t", table, "-L", "-n"]) {
            heading(out, title);
            let mut a = vec!["-t", table, "-L"];
            a.extend(&opts);
            rep.cat(out, tool, &a);
        }
    }

    let count_max = |dir: &str, c: &str, m: &str| -> Option<(String, String)> { Some((rep.read(&Path::new(dir).join(c))?, rep.read(&Path::new(dir).join(m))?)) };
    if rep.read(Path::new("/proc/sys/net/netfilter/nf_conntrack_count")).is_some() {
        let (c, m) = count_max("/proc/sys/net/netfilter", "nf_conntrack_count", "nf_conntrack_max").unwrap_or_default();
        heading(out, &format!("Conntrack Table ({} out of {})", c, m));
    } else if let Some((c, m)) = count_max("/proc/sys/net/ipv4/netfilter", "ip_conntrack_count", "ip_conntrack_max") {
        heading(out, &format!("Conntrack Table ({} out of {})", c, m));
    } else {
        heading(out, "Conntrack Table");
    }
    if let Some(ct) = rep.which("conntrack") {
        // 2> /dev/null
        let f = format!("ipv{}", rep.fam());
        out.text(&rep.sys.run(&ct, &["-f", &f, "-L"]).map(|o| o.stdout).unwrap_or_default());
    } else {
        let t = rep.sys.read_file(Path::new("/proc/net/ip_conntrack")).ok().filter(|_| rep.v4()).or_else(|| {
            rep.sys.read_file(Path::new("/proc/net/nf_conntrack")).ok().map(|t| t.lines().filter(|l| l.starts_with("ipv6") != rep.v4()).map(|l| format!("{}\n", l)).collect())
        });
        match t {
            Some(t) => out.text(&t),
            None => eprintln!("   WARNING: conntrack is not installed and /proc/net/nf_conntrack does not exist; the conntrack table cannot be listed"),
        }
    }

    heading(out, "IP Configuration");
    rep.cat(out, "ip", &[&fam, "addr", "list"]);
    heading(out, "IP Stats");
    rep.cat(out, "ip", &["-stat", "link", "list"]);

    if let Some(b) = rep.which("brctl") {
        heading(out, "Bridges");
        rep.cat(out, &b, &["show"]);
    }

    show_routing(rep, out);

    if rep.v4() {
        heading(out, "Per-IP Counters");
        perip_accounting(rep, out);
    }
    heading(out, "NF Accounting");
    show_nfacct(rep, out);
    heading(out, "Events");
    let _ = show_events(rep, None, out);
    show_ipsec(rep, out);

    heading(out, "/proc");
    rep.show_proc(out, "/proc/version");
    let (conf, files): (&str, &[&str]) = if rep.v4() {
        rep.show_proc(out, "/proc/sys/net/ipv4/ip_forward");
        rep.show_proc(out, "/proc/sys/net/ipv4/icmp_echo_ignore_all");
        ("/proc/sys/net/ipv4/conf", &["proxy_arp", "arp_filter", "arp_ignore", "rp_filter", "log_martians"])
    } else {
        ("/proc/sys/net/ipv6/conf", &["forwarding", "proxy_ra", "proxy_ndp"])
    };
    for d in rep.sys.list_dir(Path::new(conf)).unwrap_or_default() {
        for f in files {
            rep.show_proc(out, &format!("{}/{}/{}", conf, d, f));
        }
    }

    if rep.v4() {
        heading(out, "ARP");
        match rep.which("arp") {
            Some(a) => {
                rep.cat(out, &a, &["-na"]);
            }
            None => {
                rep.cat(out, "ip", &["-4", "neigh", "ls"]);
                rep.cat(out, "ip", &["-4", "neigh", "ls", "proxy"]);
            }
        }
    } else {
        heading(out, "Neighbors");
        rep.cat(out, "ip", &["-6", "neigh", "ls"]);
    }

    if let Some(l) = rep.which("lsmod") {
        heading(out, "Modules");
        let re = regex_lite::Regex::new(if rep.v4() { "^(ip_|ipt_|iptable_|nf_|xt_)" } else { "^(x_|ip6|nf_|xt_)" }).unwrap();
        let mut mods: Vec<String> = rep.stdout(&l, &[]).lines().filter(|l| re.is_match(l)).map(str::to_string).collect();
        mods.sort();
        for m in mods {
            out.line(&m);
        }
    }

    let caps = show::probe_capabilities(rep)?;
    out.line("");
    out.text(&show::report_capabilities(rep.family(), &caps));
    out.line("");

    if let Some(ss) = rep.which("ss") {
        let a = format!("-{}tunap", rep.fam());
        rep.cat(out, &ss, &[&a]);
    } else if let Some(ns) = rep.which("netstat") {
        rep.cat(out, &ns, &["-tunap"]);
    }

    let tc = rep.cc.conf.get("TC_ENABLED").unwrap_or("");
    if !matches!(tc, "No" | "NO" | "no") {
        heading(out, "Traffic Control");
        show_tc1(rep, None, out);
    }
    Ok(())
}

/// `dump`; `args` exclude the command word.
// Perl/shell: lib.cli dump_command
pub fn dump(rep: &mut Rep, args: &[String], out: &mut Output) -> Result<(), CliError> {
    let rest = parse_dump_options(rep, args)?;
    let log = log::setup_logread(rep)?;
    rep.verbosity = rep.verbosity.max(2);
    if let Some(a) = rest.first() {
        return Err(CliError::fatal(format!("Too many arguments: {}", a)));
    }
    let mut body = Output::default();
    dump_text(rep, &log, &mut body)?;
    out.pager = rep.cc.pager.clone();
    out.text(&rep.user_filter("dumpfilter", body.contents().to_string()));
    Ok(())
}
