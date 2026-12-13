// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `show` (alias `list`, `ls`) and its sub-forms (plan 5.3, phases 10 and
//! 12). Perl/shell: lib.cli show_command and the show_* functions.

use super::env::{get_config, CliConf, CliEnv};
use super::log;
use super::report::*;
use super::{only_root, CliError, Globals, Output};
use crate::config::capabilities::Capabilities;
use crate::config::probe::{self, ProbeEnv};
use crate::config::shorewallrc::{DEFAULT_SBINDIR, DEFAULT_VARLIB};
use crate::family::Family;
use crate::system::System;

/// Options of `show` (lib.cli show_command).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ShowOptions {
    pub verbose: u32,
    /// -x
    pub exact: bool,
    /// -m
    pub macs: bool,
    /// -f
    pub filemode: bool,
    /// -t <table>
    pub table: Option<String>,
    /// -l
    pub line_numbers: bool,
    /// -c
    pub routecache: bool,
    /// -b
    pub brief: bool,
}

/// Parse the clustered options of `show`; returns them and the remaining arguments.
// Perl/shell: lib.cli show_command (option loop)
pub fn parse_show_options(args: &[String]) -> Result<(ShowOptions, Vec<String>), CliError> {
    let mut o = ShowOptions::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" || a == "-" {
            i += 1;
            break;
        }
        let Some(cluster) = a.strip_prefix('-') else { break };
        let mut chars = cluster.chars();
        while let Some(c) = chars.next() {
            match c {
                'v' => o.verbose += 1,
                'x' => o.exact = true,
                'm' => o.macs = true,
                'f' => o.filemode = true,
                'l' => o.line_numbers = true,
                'c' => o.routecache = true,
                'b' => o.brief = true,
                '-' => break,
                't' if chars.as_str().is_empty() => {
                    let t = args.get(i + 1).ok_or_else(|| CliError::fatal("The -t option requires a value"))?;
                    if !matches!(t.as_str(), "mangle" | "nat" | "filter" | "raw") {
                        return Err(CliError::fatal(format!("Invalid table name ({})", t)));
                    }
                    o.table = Some(t.clone());
                    i += 1;
                }
                other => return Err(CliError::fatal(format!("The show command does not accept this option: -{}", other))),
            }
        }
        i += 1;
    }
    Ok((o, args[i..].to_vec()))
}

/// Parse the option clusters of a reporting command whose letters take no
/// value: `letter` returns false for a letter it does not accept. `-` and
/// `--` end the options. Returns the remaining arguments.
pub fn parse_letters(args: &[String], command: &str, mut letter: impl FnMut(char) -> bool) -> Result<Vec<String>, CliError> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(cluster) = a.strip_prefix('-') else { break };
        i += 1;
        if cluster.is_empty() || cluster == "-" {
            break;
        }
        for c in cluster.chars() {
            if c == '-' {
                break;
            }
            if !letter(c) {
                return Err(CliError::fatal(format!("The {} command does not accept this option: -{}", command, c)));
            }
        }
    }
    Ok(args[i..].to_vec())
}

/// The ipset of DYNAMIC_BLACKLIST (`g_blacklistipset`), checking the
/// setting as lib.cli setup_dbl does.
// Perl/shell: lib.cli setup_dbl
pub fn setup_dbl(value: &str, family: Family, have_conntrack: bool) -> Result<Option<String>, CliError> {
    super::dynamic::parse_dbl(value, family, have_conntrack).map(|d| d.ipset)
}

/// `show ...`; `args` excludes the command word. Returns the exit status.
// Perl/shell: lib.cli show_command
pub fn show(env: &CliEnv, g: &Globals, sys: &dyn System, args: &[String], out: &mut Output) -> Result<u8, CliError> {
    let (o, rest) = parse_show_options(args)?;
    // the shell reads the configuration before every show command
    let cc = get_config(env, g, sys, false)?;
    let mut rep = Rep::new(env, &cc, g, sys);
    rep.exact |= o.exact;
    rep.line_numbers = o.line_numbers;
    rep.verbosity = cc.verbosity + o.verbose as i32;
    rep.showmacs = o.macs;
    rep.routecache = o.routecache;
    let rep = rep;
    let what = rest.first().map(String::as_str).unwrap_or("");
    let too_many = |n: usize| -> Result<(), CliError> {
        match rest.get(n) {
            Some(a) => Err(CliError::fatal(format!("Too many arguments: {}", a))),
            None => Ok(()),
        }
    };
    let root = || only_root(sys, format!("show {}", what).trim_end());
    // the forms that go through the pager (`eval ... $g_pager`)
    let pager = |out: &mut Output| out.pager = cc.pager.clone();
    match what {
        "connections" => {
            root()?;
            pager(out);
            show_connections(&rep, &rest[1..], out)?;
        }
        "filter" | "nat" | "raw" | "mangle" => {
            root()?;
            too_many(1)?;
            if let Some(t) = &o.table {
                if t != what {
                    return Err(CliError::fatal(format!("\"{}\" is not allowed when \"-t {}\" is given", what, t)));
                }
            }
            pager(out);
            show_table(&rep, what, o.brief, out);
        }
        "tos" => {
            root()?;
            too_many(1)?;
            if o.table.as_deref().is_some_and(|t| t != "mangle") {
                return Err(CliError::fatal("\"show tos\" is only valid in the mangle table"));
            }
            pager(out);
            show_table(&rep, "mangle", o.brief, out);
        }
        "log" => {
            too_many(2)?;
            root()?;
            let log = log::setup_logread(&rep)?;
            pager(out);
            out.line(&rep.header(&format!("Log ({})", log.logfile)));
            out.line("");
            rep.show_reset(out);
            match rest.get(1) {
                Some(re) => log::search_log(&rep, &log, re, out),
                None => log::packet_log(&rep, &log, if cc.pager.is_some() { 100 } else { 20 }, out),
            }
        }
        "tc" => {
            root()?;
            too_many(2)?;
            pager(out);
            out.line(&rep.header("Traffic Control"));
            out.line("");
            let dev = rest.get(1).map(String::as_str);
            if dev.is_none() {
                let t = rep.stdout(rep.tool(), &["-t", "mangle", "-L", "-n", "-v"]);
                out.text(&brief_if(o.brief, t));
                out.line("");
            }
            show_tc1(&rep, dev, out);
        }
        "classifiers" | "filters" => {
            root()?;
            too_many(1)?;
            pager(out);
            out.line(&rep.header("Classifiers"));
            out.line("");
            out.line("Warning: This command is deprecated in favor of the 'show tc' command");
            out.line("");
            for dev in link_names(&rep.stdout("ip", &["-o", "link", "list"])) {
                if !rep.stdout("tc", &["qdisc", "list", "dev", &dev]).trim_end_matches('\n').is_empty() {
                    out.line(&format!("Device {}:", dev));
                    show_one_classifier(&rep, &dev, out);
                }
            }
        }
        "zones" => {
            root()?;
            too_many(1)?;
            let f = env.vardir.join("zones");
            let Ok(text) = sys.read_file(&f) else {
                return Err(CliError::fatal(format!("{} does not exist", f.display())));
            };
            out.line(&rep.header("Zones"));
            out.line("");
            out.text(&zones_text(&text));
        }
        "ip" => {
            too_many(1)?;
            pager(out);
            out.line(&rep.header("IP"));
            out.line("");
            let fam = format!("-{}", rep.fam());
            rep.cat(out, "ip", &[&fam, "addr", "list"]);
        }
        "routing" => {
            too_many(1)?;
            pager(out);
            out.line(&rep.header("Routing"));
            out.line("");
            show_routing(&rep, out);
        }
        "chain" => {
            root()?;
            pager(out);
            let table = o.table.clone().unwrap_or_else(|| "filter".into());
            if rest.len() > 1 {
                show_chains(&rep, &rest[1..], &table, o.brief, out);
            } else {
                show_table(&rep, &table, o.brief, out);
            }
        }
        "policies" => {
            root()?;
            too_many(1)?;
            pager(out);
            out.line(&rep.header("Policies"));
            out.line("");
            if let Ok(t) = sys.read_file(&env.vardir.join("policies")) {
                out.text(&t);
            }
        }
        "ipa" => {
            root()?;
            if !rep.v4() {
                return Err(CliError::fatal(format!("'show ipa' is not available in {}", env.display_product())));
            }
            too_many(1)?;
            pager(out);
            out.line(&rep.header("per-IP Accounting"));
            out.line("");
            perip_accounting(&rep, out);
        }
        "marks" => {
            too_many(1)?;
            root()?;
            out.line(&rep.header("Mark Layout"));
            out.line("");
            if let Ok(t) = sys.read_file(&env.vardir.join("marks")) {
                out.text(&t);
            }
        }
        "nfacct" => {
            too_many(1)?;
            root()?;
            pager(out);
            out.line(&rep.header("NF Accounting"));
            out.line("");
            show_nfacct(&rep, out);
        }
        "arptables" => {
            too_many(1)?;
            root()?;
            match resolve_arptables(&rep) {
                Some(a) => {
                    pager(out);
                    out.line(&rep.header("arptables"));
                    out.line("");
                    rep.cat(out, &a, &["-L", "-n", "-v"]);
                }
                None => eprintln!("Cannot locate the arptables executable"),
            }
        }
        "event" => {
            if rest.len() < 2 {
                return Err(CliError::fatal("Missing argument"));
            }
            root()?;
            out.line(&rep.header("events"));
            out.line("");
            return Ok(show_events(&rep, Some(&rest[1..]), out));
        }
        "events" => {
            too_many(1)?;
            root()?;
            pager(out);
            out.line(&rep.header("events"));
            out.line("");
            show_events(&rep, None, out);
        }
        "bl" | "blacklists" => {
            too_many(1)?;
            root()?;
            let set = setup_dbl(cc.conf.get("DYNAMIC_BLACKLIST").unwrap_or(""), env.family, rep.which("conntrack").is_some())?;
            pager(out);
            out.line(&rep.header("blacklist chains"));
            out.line("");
            if let Some(set) = set {
                out.text(&blacklist_members(&rep.stdout("ipset", &["-L", &set])));
                out.line("");
            }
            let mut a = vec!["-L"];
            a.extend(rep.ipt_options());
            out.text(&blacklist_chains(&rep.stdout(rep.tool(), &a)));
        }
        "opens" => {
            too_many(1)?;
            root()?;
            out.line(&rep.header("Temporarily opened connections"));
            if rep.quiet(rep.tool(), &["-t", "filter", "-L", "dynamic", "-n"]) {
                let mut a = vec!["-t", "filter", "-L", "dynamic"];
                a.extend(rep.ipt_options());
                a.push("--line-numbers");
                let t = rep.stdout(rep.tool(), &a);
                for l in t.lines().take(2) {
                    out.line(l);
                }
                let accepts: String = t.lines().filter(|l| l.contains("ACCEPT")).map(|l| format!("{}\n", l)).collect();
                out.text(&brief_if(o.brief, accepts));
            }
        }
        "ipsec" => {
            too_many(1)?;
            root()?;
            pager(out);
            out.line(&rep.header("IPSEC"));
            show_ipsec(&rep, out);
        }
        "saves" => {
            too_many(1)?;
            show_saves(&rep, out);
        }
        "action" => {
            if rest.len() < 2 {
                return Err(CliError::fatal("Missing <action>"));
            }
            too_many(2)?;
            match find_asset(&cc, "Actions", &format!("action.{}", rest[1])) {
                Some(f) => {
                    pager(out);
                    out.line(&rep.header(&format!("Action {}", rest[1])));
                    out.text(&shipped_text(env, &f));
                }
                None => eprintln!("   WARNING: Action {} not found", rest[1]),
            }
        }
        "actions" => {
            too_many(1)?;
            pager(out);
            show_actions(&rep, out);
        }
        "macro" => {
            if rest.len() < 2 {
                return Err(CliError::fatal("Missing <macro>"));
            }
            too_many(2)?;
            match find_asset(&cc, "Macros", &format!("macro.{}", rest[1])) {
                Some(f) => {
                    pager(out);
                    out.line(&rep.header(&format!("Macro {}", rest[1])));
                    out.text(&shipped_text(env, &f));
                }
                None => eprintln!("   WARNING: Macro {} not found", rest[1]),
            }
        }
        "macros" => {
            too_many(1)?;
            pager(out);
            show_macros(&cc, out);
        }
        "vardir" => {
            too_many(1)?;
            out.line(&env.vardir.display().to_string());
        }
        "rc" => {
            too_many(2)?;
            show_rc(env, rest.get(1).map(String::as_str), out)?;
        }
        "config" => {
            too_many(1)?;
            show_config(env, o.filemode, out);
        }
        "capabilities" => {
            too_many(1)?;
            only_root(sys, "show capabilities")?;
            let caps = probe_capabilities(&rep)?;
            pager(out);
            let text = if o.filemode { report_capabilities_file(env.family, &caps, &sys.localtime(sys.now()).ctime()) } else { report_capabilities(env.family, &caps) };
            out.text(&text);
        }
        "" => {
            root()?;
            pager(out);
            show_table(&rep, o.table.as_deref().unwrap_or("filter"), o.brief, out);
        }
        "dynamic" if rest.len() > 1 => {
            root()?;
            too_many(2)?;
            list_zone(&rep, &rest[1], out)?;
        }
        _ => {
            root()?;
            let table = match &o.table {
                Some(t) => t.clone(),
                None => {
                    for chain in &rest {
                        let mut a = vec!["-t", "filter", "-L", chain.as_str()];
                        a.extend(rep.ipt_options());
                        if !rep.quiet(rep.tool(), &a) {
                            eprintln!("   ERROR: Chain '{}' is not recognized by {}.", chain, rep.tool());
                            return Ok(1);
                        }
                    }
                    "filter".to_string()
                }
            };
            pager(out);
            show_chains(&rep, &rest, &table, o.brief, out);
        }
    }
    Ok(0)
}

fn brief_if(brief: bool, text: String) -> String {
    if brief {
        brief_output(&text)
    } else {
        text
    }
}

/// lib.cli show_table.
fn show_table(rep: &Rep, table: &str, brief: bool, out: &mut Output) {
    out.line(&rep.header(&format!("{} Table", table)));
    out.line("");
    rep.show_reset(out);
    let mut a = vec!["-t", table, "-L"];
    a.extend(rep.ipt_options());
    out.text(&brief_if(brief, rep.stdout(rep.tool(), &a)));
}

/// lib.cli show_chains (and show_chain, whose heading is garbled in 5.2.9).
fn show_chains(rep: &Rep, chains: &[String], table: &str, brief: bool, out: &mut Output) {
    out.line(&rep.header(&format!("{}{}", if chains.len() > 1 { "Chains " } else { "Chain " }, chains.join(" "))));
    out.line("");
    rep.show_reset(out);
    for c in chains {
        let mut a = vec!["-t", table, "-L", c.as_str()];
        a.extend(rep.ipt_options());
        out.text(&brief_if(brief, rep.stdout(rep.tool(), &a)));
        out.line("");
    }
}

/// lib.cli show_connections.
fn show_connections(rep: &Rep, extra: &[String], out: &mut Output) -> Result<(), CliError> {
    let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
    let nf = std::path::Path::new("/proc/sys/net/netfilter");
    let counts = || -> Option<(String, String)> { Some((rep.read(&nf.join("nf_conntrack_count"))?, rep.read(&nf.join("nf_conntrack_max"))?)) };
    let conntrack = rep.which("conntrack");
    let fam = format!("ipv{}", rep.fam());
    if rep.v4() || conntrack.is_some() {
        match (rep.v4() && rep.sys.list_dir(nf).is_ok()).then(counts).flatten() {
            Some((count, max)) => out.line(&rep.header(&format!("Connections ({} out of {})", count, max))),
            None => out.line(&rep.header("Connections")),
        }
        out.line("");
    }
    if let Some(c) = conntrack {
        let mut a = vec!["-f", fam.as_str(), "-L"];
        a.extend(&extra);
        let t = rep.stdout(&c, &a);
        out.text(&rep.user_filter("scfilter", t));
        return Ok(());
    }
    if let Some(a) = extra.first() {
        return Err(CliError::fatal(format!("Too many arguments: {}", a)));
    }
    let proc_ct = std::path::Path::new("/proc/net/nf_conntrack");
    if rep.v4() {
        let t = match rep.sys.read_file(std::path::Path::new("/proc/net/ip_conntrack")) {
            Ok(t) => t,
            Err(_) => match rep.sys.read_file(proc_ct) {
                Ok(t) => t.lines().filter(|l| !l.starts_with("ipv6")).map(|l| format!("{}\n", l)).collect(),
                Err(_) => {
                    eprintln!("   WARNING: conntrack is not installed and {} does not exist; connections cannot be listed", proc_ct.display());
                    String::new()
                }
            },
        };
        out.text(&rep.user_filter("scfilter", t));
    } else {
        // Shorewall 5.2.9 tests a file that never exists here and prints
        // nothing; this lists the kernel's table when there is one
        match rep.sys.read_file(proc_ct) {
            Ok(t) => {
                match counts() {
                    Some((count, max)) => out.line(&rep.header(&format!("Connections ({} of {})", count, max))),
                    None => out.line(&rep.header("Connections")),
                }
                out.line("");
                let t: String = t.lines().filter(|l| l.starts_with("ipv6")).map(|l| format!("{}\n", l)).collect();
                out.text(&rep.user_filter("scfilter", shorten_v6(&t)));
            }
            Err(_) => eprintln!("   WARNING: conntrack is not installed and {} does not exist; connections cannot be listed", proc_ct.display()),
        }
    }
    Ok(())
}

/// lib.cli show_tc1: traffic control of one or every device.
pub fn show_tc1(rep: &Rep, dev: Option<&str>, out: &mut Output) {
    let devs = match dev {
        Some(d) => vec![d.to_string()],
        None => link_names(&rep.stdout("ip", &["-o", "link", "list"])),
    };
    for d in devs {
        let d = d.split('@').next().unwrap_or(&d).to_string();
        if rep.stdout("tc", &["qdisc", "list", "dev", &d]).trim_end_matches('\n').is_empty() {
            continue;
        }
        out.line(&format!("Device {}:", d));
        rep.cat(out, "tc", &["-s", "-d", "qdisc", "show", "dev", &d]);
        out.line("");
        rep.cat(out, "tc", &["-s", "-d", "class", "show", "dev", &d]);
        out.line("");
        show_one_classifier(rep, &d, out);
    }
}

/// lib.cli show_one_classifier.
fn show_one_classifier(rep: &Rep, dev: &str, out: &mut Output) {
    if rep.quiet("tc", &["-s", "filter", "ls", "root", "dev", dev]) {
        let t = rep.stdout("tc", &["-s", "filter", "ls", "root", "dev", dev]);
        for l in t.lines().filter(|l| !l.is_empty()) {
            out.line(l);
        }
    }
    rep.cat(out, "tc", &["filter", "show", "dev", dev]);
    for class in leaf_classes(&rep.stdout("tc", &["class", "show", "dev", dev])) {
        out.line("");
        out.line(&format!("Node {}", class));
        rep.cat(out, "tc", &["filter", "show", "dev", dev, "parent", &class]);
    }
    out.line("");
}

/// lib.cli show_routing.
pub fn show_routing(rep: &Rep, out: &mut Output) {
    let fam = format!("-{}", rep.fam());
    let rules = rep.stdout("ip", &[&fam, "rule", "list"]);
    // `2>/dev/null`
    let routes = |table: Option<&str>| -> String {
        let Some(ip) = rep.which("ip") else { return String::new() };
        let mut a = vec![fam.as_str(), "-o", "route", "list"];
        if let Some(t) = table {
            a.push("table");
            a.push(t);
        }
        let t = rep.sys.run(&ip, &a).map(|o| o.stdout).unwrap_or_default();
        let t: String = if rep.v4() { t } else { t.lines().filter(|l| !l.contains("cache")).map(|l| format!("{}\n", l)).collect() };
        sort_routes(&t, rep.family())
    };
    if !rules.trim_end_matches('\n').is_empty() {
        heading(out, "Routing Rules");
        out.text(&rules);
        for table in find_tables(&rules) {
            heading(out, &format!("Table {}:", table));
            out.text(&routes(Some(&table)));
        }
        if rep.routecache {
            heading(out, "Route Cache");
            rep.cat(out, "ip", &[&fam, "route", "list", "cache"]);
        }
    } else {
        heading(out, "Routing Table");
        out.text(&routes(if rep.v4() { Some("main") } else { None }));
    }
}

/// lib.cli perip_accounting.
pub fn perip_accounting(rep: &Rep, out: &mut Output) {
    let Some(ipta) = rep.which("iptaccount") else {
        out.line("   iptaccount is not installed");
        return;
    };
    let tables = iptaccount_tables(&rep.stdout(&ipta, &["-a"]));
    if tables.is_empty() {
        out.line("   No IP Accounting Tables Defined");
        out.line("");
        return;
    }
    for t in tables {
        for l in rep.stdout(&ipta, &["-l", &t]).lines().filter(|l| l.starts_with("IP:") || l.starts_with("Show")) {
            out.line(l);
        }
        out.line("");
    }
}

/// lib.cli show_nfacct.
pub fn show_nfacct(rep: &Rep, out: &mut Output) {
    let configured = rep.cc.conf.get("NFACCT").unwrap_or("");
    let nfacct = if !configured.is_empty() && !is_executable(std::path::Path::new(configured)) {
        eprintln!("   WARNING: NFACCT={} does not exist or is not executable", configured);
        None
    } else {
        let p = rep.which("nfacct");
        if p.is_none() {
            out.line("No NF Accounting defined (nfacct not found)");
        }
        p
    };
    if let Some(n) = nfacct {
        rep.cat(out, &n, &["list"]);
        out.line("");
    }
}

fn is_executable(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// lib.cli show_events: the xt_recent lists (all, or the named ones).
/// Returns 1 when the last named event does not exist (the shell's status).
pub fn show_events(rep: &Rep, names: Option<&[String]>, out: &mut Output) -> u8 {
    let mut status = 0;
    let dir = std::path::Path::new("/proc/net/xt_recent");
    let ct = dir.join("%CURRENTTIME");
    let mut currenttime = 0i64;
    if rep.sys.read_file(&ct).is_ok() {
        let _ = rep.sys.write_file(&ct, "-127.0.0.1\n");
        let _ = rep.sys.write_file(&ct, "+127.0.0.1\n");
        currenttime = rep.read(&ct).and_then(|t| t.lines().next().and_then(|l| l.split(' ').nth(4)).and_then(|v| v.parse().ok())).unwrap_or(0);
    }
    match names {
        Some(names) => {
            for ev in names {
                match rep.sys.read_file(&dir.join(ev)) {
                    Ok(t) => {
                        out.line(&format!("{}:", ev));
                        out.text(&show_event(&t, rep.family(), currenttime));
                        out.line("");
                        status = 0;
                    }
                    Err(_) => {
                        eprintln!("   WARNING: Event {} not found", ev);
                        status = 1;
                    }
                }
            }
        }
        None => {
            for base in rep.sys.list_dir(dir).unwrap_or_default() {
                if base == "%CURRENTTIME" {
                    continue;
                }
                out.line(&base);
                out.text(&show_event(&rep.sys.read_file(&dir.join(&base)).unwrap_or_default(), rep.family(), currenttime));
                out.line("");
            }
        }
    }
    status
}

/// lib.cli show_ipsec.
pub fn show_ipsec(rep: &Rep, out: &mut Output) {
    let fam = format!("-{}", rep.fam());
    heading(out, "PFKEY SPD");
    out.text(&spd_filter(&rep.stdout(&rep.cc.ip, &["-s", &fam, "xfrm", "policy"]), rep.family()));
    heading(out, "PFKEY SAD");
    out.text(&sad_filter(&rep.stdout(&rep.cc.ip, &["-s", &fam, "xfrm", "state"])));
}

/// lib.cli resolve_arptables: ARPTABLES or `arptables` in PATH, if executable.
pub fn resolve_arptables(rep: &Rep) -> Option<String> {
    let a = rep.cc.conf.get("ARPTABLES").filter(|v| !v.is_empty()).unwrap_or("arptables");
    if a.contains('/') {
        is_executable(std::path::Path::new(a)).then(|| a.to_string())
    } else {
        rep.which(a)
    }
}

/// `ls -l`'s time column as `cut -d ' ' -f '6 7 8'` leaves it.
pub fn ls_time(sys: &dyn System, mtime: i64) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = sys.localtime(mtime);
    let now = sys.now();
    // GNU ls: the time of day for files from the last six months
    let recent = mtime <= now && now - mtime < 31_556_952 / 2;
    let col = if recent { format!("{} {:2} {:02}:{:02}", MONTHS[((t.month.max(1) - 1) % 12) as usize], t.day, t.hour, t.min) } else { format!("{} {:2}  {}", MONTHS[((t.month.max(1) - 1) % 12) as usize], t.day, t.year) };
    col.split(' ').take(3).collect::<Vec<_>>().join(" ")
}

/// lib.cli show_saves_command.
fn show_saves(rep: &Rep, out: &mut Output) {
    out.line(&rep.header("Saves"));
    out.line("Saved snapshots are:");
    out.line("");
    for name in rep.sys.list_dir(&rep.env.vardir).unwrap_or_default() {
        let Some(base) = name.strip_suffix("-iptables") else { continue };
        let mtime = std::fs::metadata(rep.env.vardir.join(&name)).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
        let label = if base == rep.cc.restorefile { format!("{} (default)", base) } else { base.to_string() };
        out.line(&format!("   {} {}", ls_time(rep.sys, mtime), label));
    }
    out.line("");
}

/// `show dynamic <zone>`: the members of a dynamic zone's ipsets.
// Perl/shell: lib.cli list_zone, find_sets
fn list_zone(rep: &Rep, zone: &str, out: &mut Output) -> Result<(), CliError> {
    let ipset = match rep.cc.ipset.as_str() {
        "" => rep.which("ipset").ok_or_else(|| CliError::fatal("The ipset utility cannot be located"))?,
        s => s.to_string(),
    };
    let all = rep.stdout(&ipset, &["-L"]);
    let re = regex_lite::Regex::new(&format!("^Name: {}(_.+)?$", regex_lite::escape(zone))).unwrap();
    let sets: Vec<String> = all.lines().filter(|l| re.is_match(l)).filter_map(|l| l.split_whitespace().nth(1)).map(str::to_string).collect();
    for set in sets {
        out.line(&format!("{}:", set.strip_prefix(&format!("{}_", zone)).unwrap_or(&set)));
        let mut prnt = false;
        for l in rep.stdout(&ipset, &["-L", &set]).lines() {
            if l.starts_with("Members:") {
                prnt = true;
                continue;
            }
            if l.starts_with("Bindings:") {
                prnt = false;
            }
            if prnt {
                out.line(&format!("    {}", l.split_whitespace().next().unwrap_or("")));
            }
        }
    }
    Ok(())
}

/// An action or macro file: first in the CONFIG_PATH directories, then in
/// their `Actions/` or `Macros/` subdirectories (as the compiler finds them).
fn find_asset(cc: &CliConf, sub: &str, name: &str) -> Option<std::path::PathBuf> {
    cc.config_path.iter().map(|d| d.join(name)).find(|f| f.is_file()).or_else(|| cc.config_path.iter().map(|d| d.join(sub).join(name)).find(|f| f.is_file()))
}

/// A file to print: shipped files (under SHAREDIR) as the family sees them.
fn shipped_text(env: &CliEnv, f: &std::path::Path) -> String {
    let text = std::fs::read_to_string(f).unwrap_or_default();
    if f.starts_with(env.paths.sharedir()) {
        family_view(&text, env.family)
    } else {
        text
    }
}

/// lib.cli show_actions.
fn show_actions(rep: &Rep, out: &mut Output) {
    let std = shipped_text(rep.env, &rep.env.paths.sharedir().join("actions.std"));
    let actions = rep.find_file("actions");
    let text = match std::fs::read_to_string(&actions) {
        Ok(a) => format!("{}{}", a, std),
        Err(_) => std,
    };
    out.text(&sort_actions(&text));
}

/// lib.cli show_macros: each CONFIG_PATH directory (and its `Macros/`
/// subdirectory) with its macros and their descriptions.
fn show_macros(cc: &CliConf, out: &mut Output) {
    for d in &cc.config_path {
        for dir in [d.clone(), d.join("Macros")] {
            let mut names: Vec<String> = std::fs::read_dir(&dir).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("macro.")).collect()).unwrap_or_default();
            names.sort();
            if names.is_empty() {
                continue;
            }
            out.line("");
            out.line(&format!("Macros in {}:", dir.display()));
            out.line("");
            for n in names {
                let text = std::fs::read_to_string(dir.join(&n)).unwrap_or_default();
                if let Some(l) = macro_line(&n, &text) {
                    out.text(&l);
                }
            }
        }
    }
}

/// Probe the kernel for `show capabilities` and `dump`.
pub fn probe_capabilities(rep: &Rep) -> Result<Capabilities, CliError> {
    let cc = rep.cc;
    // bare tool names are found in the configuration's PATH, as the shell
    // CLI (which sets PATH itself) finds them
    let resolve = |t: &str| if t.contains('/') { t.to_string() } else { rep.which(t).unwrap_or_else(|| t.to_string()) };
    let arptables = cc.conf.get("ARPTABLES").unwrap_or("").to_string();
    let pe = ProbeEnv { family: rep.family(), iptables: cc.iptables.clone(), ipset: cc.ipset.clone(), tc: resolve(&cc.tc), ip: resolve(&cc.ip), arptables, sys: rep.sys };
    let mut caps = probe::determine_capabilities(&pe)?;
    // the compiler does not use WAIT_OPTION; the report shows it as
    // lib.cli determine_capabilities probes it
    if rep.quiet(rep.tool(), &["--wait", "-t", "filter", "-L", "INPUT", "-n", "-v"]) {
        caps.set("WAIT_OPTION", "Yes");
    }
    Ok(caps)
}

/// `show rc [<directory>]`. No shorewallrc is installed (plan S6): this shows
/// the `--rc` file if one was given, else the built-in paths in rc syntax.
fn show_rc(env: &CliEnv, dir: Option<&str>, out: &mut Output) -> Result<(), CliError> {
    let file = match dir {
        Some(d) if std::path::Path::new(d).is_dir() => Some(std::path::Path::new(d).join("shorewallngrc")),
        Some(d) => return Err(CliError::fatal(format!("{} is not a directory", d))),
        None => env.rc_file.clone(),
    };
    if let Some(f) = file {
        let text = std::fs::read_to_string(&f).map_err(|e| CliError::fatal(format!("Cannot read {}: {}", f.display(), e)))?;
        out.text(&text);
        return Ok(());
    }
    out.line("#");
    out.line("# shorewallng has no shorewallrc file; these are its built-in paths");
    out.line("#");
    out.line(&format!("SHAREDIR={}", env.paths.sharedir_parent.display()));
    out.line(&format!("CONFDIR={}", env.paths.confdir_parent.display()));
    out.line(&format!("SBINDIR={}", DEFAULT_SBINDIR));
    out.line(&format!("VARLIB={}", env.paths.varlib.display()));
    out.line("VARDIR=${VARLIB}/${PRODUCT}");
    Ok(())
}

/// `show [-f] config`.
fn show_config(env: &CliEnv, filemode: bool, out: &mut Output) {
    let cp = env.paths.default_config_path();
    let cp = cp.strip_prefix(':').unwrap_or(&cp);
    let default_vardir = std::path::Path::new(DEFAULT_VARLIB).join(env.product());
    if filemode {
        out.line(&format!("CONFIG_PATH={}", cp));
        out.line(&format!("VARDIR={}", env.vardir.display()));
        out.line(&format!("SHAREDIR={}", env.paths.sharedir().display()));
        out.line(&format!("SBINDIR={}", DEFAULT_SBINDIR));
        out.line(&format!("CONFDIR={}", env.paths.confdir_parent.display()));
    } else {
        out.line(&format!("Default CONFIG_PATH is {}", cp));
        out.line(&format!("Default VARDIR is {}", default_vardir.display()));
        if env.vardir != default_vardir {
            out.line(&format!("VARDIR is {}", env.vardir.display()));
        }
        out.line(&format!("SHAREDIR is {}", env.paths.sharedir().display()));
        out.line(&format!("SBINDIR is {}", DEFAULT_SBINDIR));
        out.line(&format!("CONFDIR is {}", env.paths.confdir_parent.display()));
    }
}

/// `(description, capability, shown only if all these are available)`, as in
/// lib.cli report_capabilities_unsorted. `{tool}` is iptables or ip6tables.
const REPORT: &[(&str, &str, &[&str])] = &[
    ("NAT (NAT_ENABLED)", "NAT_ENABLED", &[]),
    ("Packet Mangling (MANGLE_ENABLED)", "MANGLE_ENABLED", &[]),
    ("Multi-port Match (MULTIPORT)", "MULTIPORT", &[]),
    ("Extended Multi-port Match (XMULIPORT)", "XMULTIPORT", &["MULTIPORT"]),
    ("Enhanced Multi-port Match (EMULIPORT)", "EMULTIPORT", &["EMULTIPORT"]),
    ("Connection Tracking Match (CONNTRACK_MATCH)", "CONNTRACK_MATCH", &[]),
    ("Extended Connection Tracking Match Support (NEW_CONNTRACK_MATCH)", "NEW_CONNTRACK_MATCH", &["CONNTRACK_MATCH"]),
    ("Old Connection Tracking Match Syntax (OLD_CONNTRACK_MATCH)", "OLD_CONNTRACK_MATCH", &["CONNTRACK_MATCH", "OLD_CONNTRACK_MATCH"]),
    ("Policy Match (POLICY_MATCH)", "POLICY_MATCH", &[]),
    ("Physdev Match (PHYSDEV_MATCH)", "PHYSDEV_MATCH", &[]),
    ("Physdev-is-bridged Support (PHYSDEV_BRIDGE)", "PHYSDEV_BRIDGE", &[]),
    ("Packet length Match (LENGTH_MATCH)", "LENGTH_MATCH", &[]),
    ("IP range Match(IPRANGE_MATCH)", "IPRANGE_MATCH", &[]),
    ("Recent Match (RECENT_MATCH)", "RECENT_MATCH", &[]),
    ("Recent Match \"--reap\" option (REAP_OPTION)", "REAP_OPTION", &["RECENT_MATCH"]),
    ("Owner Match (OWNER_MATCH)", "OWNER_MATCH", &[]),
    ("Owner Name Match (OWNER_NAME_MATCH)", "OWNER_NAME_MATCH", &[]),
    ("Ipset Match (IPSET_MATCH)", "IPSET_MATCH", &[]),
    ("OLD_Ipset Match (OLD_IPSET_MATCH)", "OLD_IPSET_MATCH", &["IPSET_MATCH", "OLD_IPSET_MATCH"]),
    ("Ipset Match Nomatch (IPSET_MATCH_NOMATCH)", "IPSET_MATCH_NOMATCH", &["IPSET_MATCH", "IPSET_MATCH_NOMATCH"]),
    ("Ipset Match Counters (IPSET_MATCH_COUNTERS)", "IPSET_MATCH_COUNTERS", &["IPSET_MATCH", "IPSET_MATCH_NOMATCH"]),
    ("CONNMARK Target (CONNMARK)", "CONNMARK", &[]),
    ("Extended CONNMARK Target (XCONNMARK)", "XCONNMARK", &["CONNMARK"]),
    ("Connmark Match (CONNMARK_MATCH)", "CONNMARK_MATCH", &[]),
    ("Extended Connmark Match (XCONNMARK_MATCH)", "XCONNMARK_MATCH", &["CONNMARK_MATCH"]),
    ("Raw Table (RAW_TABLE)", "RAW_TABLE", &[]),
    ("IPP2P Match (IPP2P_MATCH)", "IPP2P_MATCH", &[]),
    ("Old IPP2P Match Syntax (OLD_IPP2P_MATCH)", "OLD_IPP2P_MATCH", &["OLD_IPP2P_MATCH"]),
    ("CLASSIFY Target (CLASSIFY_TARGET)", "CLASSIFY_TARGET", &[]),
    ("Extended REJECT (ENHANCED_REJECT)", "ENHANCED_REJECT", &[]),
    ("Repeat match (KLUDGEFREE)", "KLUDGEFREE", &[]),
    ("MARK Target (MARK)", "MARK", &[]),
    ("Extended MARK Target (XMARK)", "XMARK", &["MARK"]),
    ("Extended MARK Target 2 (EXMARK)", "EXMARK", &["XMARK"]),
    ("Mangle FORWARD Chain (MANGLE_FORWARD)", "MANGLE_FORWARD", &[]),
    ("Comments (COMMENTS)", "COMMENTS", &[]),
    ("Address Type Match (ADDRTYPE)", "ADDRTYPE", &[]),
    ("TCPMSS Match (TCPMSS_MATCH)", "TCPMSS_MATCH", &[]),
    ("Hashlimit Match (HASHLIMIT_MATCH)", "HASHLIMIT_MATCH", &[]),
    ("Old Hashlimit Match (OLD_HL_MATCH)", "OLD_HL_MATCH", &["OLD_HL_MATCH"]),
    ("NFQUEUE Target (NFQUEUE_TARGET)", "NFQUEUE_TARGET", &[]),
    ("Realm Match (REALM_MATCH)", "REALM_MATCH", &[]),
    ("Helper Match (HELPER_MATCH)", "HELPER_MATCH", &[]),
    ("Connlimit Match (CONNLIMIT_MATCH)", "CONNLIMIT_MATCH", &[]),
    ("Time Match (TIME_MATCH)", "TIME_MATCH", &[]),
    ("Goto Support (GOTO_TARGET)", "GOTO_TARGET", &[]),
    ("LOGMARK Target (LOGMARK_TARGET)", "LOGMARK_TARGET", &[]),
    ("IPMARK Target (IPMARK_TARGET)", "IPMARK_TARGET", &[]),
    ("LOG Target (LOG_TARGET)", "LOG_TARGET", &[]),
    ("ULOG Target (ULOG_TARGET)", "ULOG_TARGET", &[]),
    ("NFLOG Target (NFLOG_TARGET)", "NFLOG_TARGET", &[]),
    ("Persistent SNAT (PERSISTENT_SNAT)", "PERSISTENT_SNAT", &[]),
    ("TPROXY Target (TPROXY_TARGET)", "TPROXY_TARGET", &[]),
    ("FLOW Classifier (FLOW_FILTER)", "FLOW_FILTER", &[]),
    ("fwmark route mask (FWMARK_RT_MASK)", "FWMARK_RT_MASK", &[]),
    ("Mark in the filter table (MARK_ANYWHERE)", "MARK_ANYWHERE", &[]),
    ("Header Match (HEADER_MATCH)", "HEADER_MATCH", &[]),
    ("ACCOUNT Target (ACCOUNT_TARGET)", "ACCOUNT_TARGET", &[]),
    ("AUDIT Target (AUDIT_TARGET)", "AUDIT_TARGET", &[]),
    ("ipset V5 (IPSET_V5)", "IPSET_V5", &[]),
    ("Condition Match (CONDITION_MATCH)", "CONDITION_MATCH", &[]),
    ("Statistic Match (STATISTIC_MATCH)", "STATISTIC_MATCH", &[]),
    ("IMQ Target (IMQ_TARGET)", "IMQ_TARGET", &[]),
    ("DSCP Match (DSCP_MATCH)", "DSCP_MATCH", &[]),
    ("DSCP Target (DSCP_TARGET)", "DSCP_TARGET", &[]),
    ("Geo IP Match (GEOIP_MATCH)", "GEOIP_MATCH", &[]),
    ("RPFilter Match (RPFILTER_MATCH)", "RPFILTER_MATCH", &[]),
    ("NFAcct Match", "NFACCT_MATCH", &[]),
    ("Checksum Target (CHECKSUM_TARGET)", "CHECKSUM_TARGET", &[]),
    ("Arptables JF (ARPTABLESJF)", "ARPTABLESJF", &[]),
    ("MASQUERADE Target (MASQUERADE_TGT)", "MASQUERADE_TGT", &[]),
    ("UDPLITE Port Redirection (UDPLITEREDIRECT)", "UDPLITEREDIRECT", &[]),
    ("New tos Match (NEW_TOS_MATCH)", "NEW_TOS_MATCH", &[]),
    ("TARPIT Target (TARPIT_TARGET)", "TARPIT_TARGET", &[]),
    ("Iface Match (IFACE_MATCH)", "IFACE_MATCH", &[]),
    ("TCPMSS Target (TCPMSS_TARGET)", "TCPMSS_TARGET", &[]),
    ("Amanda Helper", "AMANDA_HELPER", &[]),
    ("FTP Helper", "FTP_HELPER", &[]),
    ("FTP-0 Helper", "FTP0_HELPER", &[]),
    ("IRC Helper", "IRC_HELPER", &[]),
    ("IRC-0 Helper", "IRC0_HELPER", &[]),
    ("Netbios_ns Helper", "NETBIOS_NS_HELPER", &[]),
    ("H323 Helper", "H323_HELPER", &[]),
    ("PPTP Helper", "PPTP_HELPER", &[]),
    ("SANE Helper", "SANE_HELPER", &[]),
    ("SANE-0 Helper", "SANE0_HELPER", &[]),
    ("SIP Helper", "SIP_HELPER", &[]),
    ("SIP-0 Helper", "SIP0_HELPER", &[]),
    ("SNMP Helper", "SNMP_HELPER", &[]),
    ("TFTP Helper", "TFTP_HELPER", &[]),
    ("TFTP-0 Helper", "TFTP0_HELPER", &[]),
    ("{tool} -S (IPTABLES_S)", "IPTABLES_S", &[]),
    ("{tool} --wait option (WAIT_OPTION)", "WAIT_OPTION", &[]),
    ("{tool}-restore --wait option (RESTORE_WAIT_OPTION)", "RESTORE_WAIT_OPTION", &[]),
    ("Basic Filter (BASIC_FILTER)", "BASIC_FILTER", &[]),
    ("Basic Ematch (BASIC_EMATCH)", "BASIC_EMATCH", &[]),
    ("CT Target (CT_TARGET)", "CT_TARGET", &[]),
    ("NFQUEUE CPU Fanout (CPU_FANOUT)", "CPU_FANOUT", &[]),
    ("NETMAP Target (NETMAP_TARGET)", "NETMAP_TARGET", &[]),
    ("--nflog-size support (NFLOG_SIZE)", "NFLOG_SIZE", &[]),
    ("INPUT chain in nat table (NAT_INPUT_CHAIN)", "NAT_INPUT_CHAIN", &[]),
    ("TC connmark support (CONNMARK_ACTION)", "CONNMARK_ACTION", &[]),
];

/// The capabilities written by `show -f capabilities`, in lib.cli
/// report_capabilities_unsorted1 order (the output is sorted anyway).
const FILE_CAPS: &[&str] = &[
    "NAT_ENABLED", "MANGLE_ENABLED", "MULTIPORT", "XMULTIPORT", "EMULTIPORT", "CONNTRACK_MATCH", "NEW_CONNTRACK_MATCH", "OLD_CONNTRACK_MATCH", "POLICY_MATCH", "PHYSDEV_MATCH", "PHYSDEV_BRIDGE",
    "LENGTH_MATCH", "IPRANGE_MATCH", "RECENT_MATCH", "REAP_OPTION", "OWNER_MATCH", "OWNER_NAME_MATCH", "IPSET_MATCH", "OLD_IPSET_MATCH", "IPSET_MATCH_NOMATCH", "IPSET_MATCH_COUNTERS", "CONNMARK",
    "XCONNMARK", "CONNMARK_MATCH", "XCONNMARK_MATCH", "RAW_TABLE", "IPP2P_MATCH", "OLD_IPP2P_MATCH", "CLASSIFY_TARGET", "ENHANCED_REJECT", "KLUDGEFREE", "MARK", "XMARK", "EXMARK",
    "MANGLE_FORWARD", "COMMENTS", "ADDRTYPE", "TCPMSS_MATCH", "HASHLIMIT_MATCH", "OLD_HL_MATCH", "NFQUEUE_TARGET", "REALM_MATCH", "HELPER_MATCH", "CONNLIMIT_MATCH", "TIME_MATCH",
    "GOTO_TARGET", "LOGMARK_TARGET", "IPMARK_TARGET", "LOG_TARGET", "ULOG_TARGET", "NFLOG_TARGET", "PERSISTENT_SNAT", "TPROXY_TARGET", "FLOW_FILTER", "FWMARK_RT_MASK", "MARK_ANYWHERE",
    "HEADER_MATCH", "ACCOUNT_TARGET", "AUDIT_TARGET", "IPSET_V5", "CONDITION_MATCH", "IPTABLES_S", "BASIC_FILTER", "BASIC_EMATCH", "CT_TARGET", "STATISTIC_MATCH", "IMQ_TARGET", "DSCP_MATCH",
    "DSCP_TARGET", "GEOIP_MATCH", "RPFILTER_MATCH", "NFACCT_MATCH", "CHECKSUM_TARGET", "ARPTABLESJF", "MASQUERADE_TGT", "UDPLITEREDIRECT", "NEW_TOS_MATCH", "TARPIT_TARGET", "IFACE_MATCH",
    "TCPMSS_TARGET", "WAIT_OPTION", "CPU_FANOUT", "NETMAP_TARGET", "NFLOG_SIZE", "RESTORE_WAIT_OPTION", "NAT_INPUT_CHAIN", "CONNMARK_ACTION", "AMANDA_HELPER", "FTP_HELPER", "FTP0_HELPER",
    "IRC_HELPER", "IRC0_HELPER", "NETBIOS_NS_HELPER", "H323_HELPER", "PPTP_HELPER", "SANE_HELPER", "SANE0_HELPER", "SIP_HELPER", "SIP0_HELPER", "SNMP_HELPER", "TFTP_HELPER", "TFTP0_HELPER",
];

fn available(caps: &Capabilities, name: &str) -> bool {
    caps.value(name).is_some_and(|v| !v.is_empty() && v != "0")
}

/// `show capabilities`: a header and the sorted report lines.
// Perl/shell: lib.cli report_capabilities
pub fn report_capabilities(family: Family, caps: &Capabilities) -> String {
    let tool = family.tool_name();
    let mut lines: Vec<String> = REPORT
        .iter()
        .filter(|(_, _, cond)| cond.iter().all(|c| available(caps, c)))
        .map(|(desc, name, _)| format!("   {}: {}", desc.replace("{tool}", tool), if available(caps, name) { "Available" } else { "Not available" }))
        .collect();
    lines.push(format!("   Kernel Version (KERNELVERSION): {}", caps.value("KERNELVERSION").unwrap_or("")));
    lines.push(format!("   Capabilities Version (CAPVERSION): {}", caps.value("CAPVERSION").unwrap_or("")));
    lines.sort();
    format!("{} has detected the following iptables/netfilter capabilities:\n{}\n", super::env::display_product(family), lines.join("\n"))
}

/// `show -f capabilities`: a capabilities file the compiler reads.
// Perl/shell: lib.cli report_capabilities1
pub fn report_capabilities_file(family: Family, caps: &Capabilities, date: &str) -> String {
    let mut lines: Vec<String> = FILE_CAPS.iter().map(|n| format!("{}={}", n, if available(caps, n) { "Yes" } else { "" })).collect();
    lines.push(format!("CAPVERSION={}", caps.value("CAPVERSION").unwrap_or(probe::CAPVERSION)));
    lines.push(format!("KERNELVERSION={}", caps.value("KERNELVERSION").unwrap_or("")));
    lines.sort();
    format!(
        "#\n# {} {} detected the following iptables/netfilter capabilities - {}\n#\n{}\n",
        super::env::display_product(family),
        crate::VERSION,
        date,
        lines.join("\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> Capabilities {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/capabilities/ipv4.capabilities")).unwrap();
        Capabilities::parse(&text, "ipv4.capabilities", &mut Vec::new()).unwrap()
    }

    #[test]
    fn show_options() {
        let a: Vec<String> = ["-xf", "-t", "nat", "capabilities"].iter().map(|s| s.to_string()).collect();
        let (o, rest) = parse_show_options(&a).unwrap();
        assert!(o.exact && o.filemode);
        assert_eq!(o.table.as_deref(), Some("nat"));
        assert_eq!(rest, vec!["capabilities".to_string()]);
        assert!(parse_show_options(&["-t".to_string(), "bogus".to_string()]).is_err());
        assert!(parse_show_options(&["-q".to_string()]).is_err());
        assert!(parse_show_options(&["-t".to_string()]).is_err());
    }

    #[test]
    fn capability_file_round_trips() {
        let c = caps();
        let text = report_capabilities_file(Family::Ipv4, &c, "Sat Dec 12 00:00:00 2026");
        assert!(text.starts_with("#\n# Shorewallng "));
        let mut w = Vec::new();
        let back = Capabilities::parse(&text, "x", &mut w).unwrap();
        assert!(w.is_empty(), "{:?}", w);
        for n in FILE_CAPS {
            assert_eq!(available(&back, n), available(&c, n), "{}", n);
        }
        assert_eq!(back.value("KERNELVERSION"), c.value("KERNELVERSION"));
        let body: Vec<&str> = text.lines().skip(3).collect();
        let mut sorted = body.clone();
        sorted.sort();
        assert_eq!(body, sorted);
        assert!(body.contains(&"NAT_ENABLED=Yes"));
    }

    #[test]
    fn capability_report() {
        let c = caps();
        let text = report_capabilities(Family::Ipv6, &c);
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some("Shorewallng6 has detected the following iptables/netfilter capabilities:"));
        assert!(text.contains("   NAT (NAT_ENABLED): Available\n"));
        assert!(text.contains("   ip6tables -S (IPTABLES_S): "));
        assert!(text.contains("   Kernel Version (KERNELVERSION): "));
        // conditional lines follow their base capability
        assert_eq!(text.contains("(XMULIPORT)"), available(&c, "MULTIPORT"));
        assert!(!text.contains("OLD_CONNTRACK_MATCH"));
    }
}
