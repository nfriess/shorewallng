// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `show` (alias `list`, `ls`) and its sub-forms. Perl/shell: lib.cli
//! show_command and the show_* functions.

use super::args::command_options;
use super::env::{get_config, CliConf, CliEnv};
use super::log;
use super::nft;
use super::report::*;
use super::{only_root, CliError, Globals, Output};
use crate::chains::Table;
use crate::config::capabilities::{Cap, CapGroup, Capabilities};
use crate::config::probe::{self, ProbeEnv};
use crate::system::XtablesWait;
use crate::config::shorewallrc::{DEFAULT_SBINDIR, DEFAULT_VARLIB};
use crate::config::values::{is_executable, DynamicBlacklist};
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
    /// --log-file (show log)
    pub log_file: Option<String>,
}

impl ShowOptions {
    /// The options of `show` (also `list` and `ls`); returns them and the
    /// remaining arguments.
    // Perl/shell: lib.cli show_command (option loop)
    pub fn from_args(args: &[String]) -> Result<(ShowOptions, Vec<String>), CliError> {
        let (o, rest) = command_options("show", args)?;
        for (_, t) in o.values.iter().filter(|(c, _)| *c == 't') {
            if !matches!(t.as_str(), "mangle" | "nat" | "filter" | "raw") {
                return Err(CliError::usage(format!("Invalid table name ({})", t)));
            }
        }
        let s = ShowOptions {
            verbose: o.count('v') as u32,
            exact: o.has('x'),
            macs: o.has('m'),
            filemode: o.has('f'),
            table: o.value('t').map(str::to_string),
            line_numbers: o.has('l'),
            routecache: o.has('c'),
            brief: o.has('b'),
            log_file: o.long_value("log-file").map(str::to_string),
        };
        Ok((s, rest))
    }
}

/// The ipset of DYNAMIC_BLACKLIST (`g_blacklistipset`), checking the
/// setting as lib.cli setup_dbl does.
// Perl/shell: lib.cli setup_dbl
pub fn setup_dbl(setting: &Result<DynamicBlacklist, String>, have_conntrack: bool) -> Result<Option<String>, CliError> {
    super::dynamic::parse_dbl(setting, have_conntrack).map(|d| d.ipset)
}

/// `show ...`; `args` excludes the command word. Returns the exit status.
// Perl/shell: lib.cli show_command
pub fn show(env: &CliEnv, g: &Globals, sys: &dyn System, args: &[String], out: &mut Output) -> Result<u8, CliError> {
    let (o, rest) = ShowOptions::from_args(args)?;
    if o.log_file.is_some() && rest.first().map(String::as_str) != Some("log") {
        return Err(CliError::usage("--log-file is only valid with show log"));
    }
    // the shell reads the configuration before every show command;
    // `show capabilities` probes nftables too, so it needs no iptables
    let cc = if rest.first().map(String::as_str) == Some("capabilities") { super::env::get_config_without_iptables(env, g, sys)? } else { get_config(env, g, sys, false)? };
    let mut rep = Rep::new(env, &cc, g, sys);
    rep.exact |= o.exact;
    rep.line_numbers = o.line_numbers;
    rep.verbosity = cc.verbosity + o.verbose as i32;
    rep.showmacs = o.macs;
    rep.routecache = o.routecache;
    let s = ShowCtx { env, sys, o: &o, rest: &rest, cc: &cc, rep: &rep };
    let what = s.what();
    match SUBCOMMANDS.iter().find(|sub| sub.names.contains(&what) && (!sub.operand || rest.len() > 1)) {
        Some(sub) => sub.run(&s, out),
        None => show_named_chains(&s, out),
    }
}

/// What a `show` sub-command works with.
struct ShowCtx<'a> {
    env: &'a CliEnv,
    sys: &'a dyn System,
    o: &'a ShowOptions,
    /// The sub-command and its arguments.
    rest: &'a [String],
    cc: &'a CliConf,
    rep: &'a Rep<'a>,
}

impl ShowCtx<'_> {
    /// The sub-command word (empty for `show` alone).
    fn what(&self) -> &str {
        self.rest.first().map(String::as_str).unwrap_or("")
    }

    /// A usage error if there are more than `n` words.
    fn too_many(&self, n: usize) -> Result<(), CliError> {
        match self.rest.get(n) {
            Some(a) => Err(CliError::usage(format!("Too many arguments: {}", a))),
            None => Ok(()),
        }
    }

    fn root(&self) -> Result<(), CliError> {
        only_root(self.sys, format!("show {}", self.what()).trim_end())
    }

    /// The forms that go through the pager (`eval ... $g_pager`).
    fn pager(&self, out: &mut Output) {
        out.pager = self.cc.pager.clone();
    }
}

/// A `show` sub-command. Before `run`, the checks are made in this order:
/// at least `min` words (else a usage error with the message), IPv4 only,
/// at most `max` words, `check`, root, then the pager is set up. A
/// sub-command that uses the pager only on success (or after a check of
/// its own) sets it up itself.
struct Sub {
    names: &'static [&'static str],
    /// Only with an operand: `show dynamic` alone shows the chain named
    /// `dynamic`.
    operand: bool,
    min: Option<(usize, &'static str)>,
    v4_only: bool,
    max: Option<usize>,
    check: Option<Check>,
    root: bool,
    pager: bool,
    body: Body,
}

/// A check made before a sub-command runs.
type Check = fn(&ShowCtx) -> Result<(), CliError>;
/// A sub-command; returns the exit status.
type Body = fn(&ShowCtx, &mut Output) -> Result<u8, CliError>;

impl Sub {
    fn run(&self, s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
        if let Some((n, msg)) = self.min {
            if s.rest.len() < n {
                return Err(CliError::usage(msg));
            }
        }
        if self.v4_only && !s.rep.v4() {
            return Err(CliError::usage(format!("'show {}' is not available in {}", s.what(), s.env.display_product())));
        }
        if let Some(n) = self.max {
            s.too_many(n)?;
        }
        if let Some(check) = self.check {
            check(s)?;
        }
        if self.root {
            s.root()?;
        }
        if self.pager {
            s.pager(out);
        }
        (self.body)(s, out)
    }
}

/// A table row with the common defaults: no operand needed, no minimum,
/// both families, no check.
const fn sub(names: &'static [&'static str], max: Option<usize>, root: bool, pager: bool, body: Body) -> Sub {
    Sub { names, operand: false, min: None, v4_only: false, max, check: None, root, pager, body }
}

/// The sub-commands of `show`, in lib.cli's order. Anything else is a list
/// of chain names ([`show_named_chains`]).
const SUBCOMMANDS: &[Sub] = &[
    sub(&["connections"], None, true, true, |s, out| show_connections(s.rep, &s.rest[1..], out).map(|()| 0)),
    Sub {
        check: Some(check_table_option),
        ..sub(&["filter", "nat", "raw", "mangle"], Some(1), true, true, |s, out| {
            show_table(s.rep, s.what(), s.o.brief, out);
            Ok(0)
        })
    },
    Sub {
        check: Some(check_tos_table),
        ..sub(&["tos"], Some(1), true, true, |s, out| {
            show_table(s.rep, "mangle", s.o.brief, out);
            Ok(0)
        })
    },
    sub(&["log"], Some(2), true, false, show_log),
    sub(&["tc"], Some(2), true, true, show_tc),
    sub(&["classifiers", "filters"], Some(1), true, true, show_classifiers),
    sub(&["zones"], Some(1), true, false, show_zones),
    sub(&["ip"], Some(1), false, true, show_ip),
    sub(&["routing"], Some(1), false, true, |s, out| {
        out.line(&s.rep.header("Routing"));
        out.line("");
        show_routing(s.rep, out);
        Ok(0)
    }),
    sub(&["chain"], None, true, true, show_chain),
    sub(&["policies"], Some(1), true, true, |s, out| show_vardir_file(s, "Policies", "policies", out)),
    Sub {
        v4_only: true,
        ..sub(&["ipa"], Some(1), true, true, |s, out| {
            out.line(&s.rep.header("per-IP Accounting"));
            out.line("");
            perip_accounting(s.rep, out);
            Ok(0)
        })
    },
    sub(&["marks"], Some(1), true, false, |s, out| show_vardir_file(s, "Mark Layout", "marks", out)),
    sub(&["nfacct"], Some(1), true, true, |s, out| {
        out.line(&s.rep.header("NF Accounting"));
        out.line("");
        show_nfacct(s.rep, out);
        Ok(0)
    }),
    sub(&["arptables"], Some(1), true, false, show_arptables),
    Sub {
        min: Some((2, "Missing argument")),
        ..sub(&["event"], None, true, false, |s, out| {
            out.line(&s.rep.header("events"));
            out.line("");
            Ok(show_events(s.rep, Some(&s.rest[1..]), out))
        })
    },
    sub(&["events"], Some(1), true, true, |s, out| {
        out.line(&s.rep.header("events"));
        out.line("");
        show_events(s.rep, None, out);
        Ok(0)
    }),
    sub(&["bl", "blacklists"], Some(1), true, false, show_blacklists),
    sub(&["opens"], Some(1), true, false, show_opens),
    sub(&["ipsec"], Some(1), true, true, |s, out| {
        out.line(&s.rep.header("IPSEC"));
        show_ipsec(s.rep, out);
        Ok(0)
    }),
    sub(&["saves"], Some(1), false, false, |s, out| {
        show_saves(s.rep, out);
        Ok(0)
    }),
    Sub { min: Some((2, "Missing <action>")), ..sub(&["action"], Some(2), false, false, |s, out| show_asset(s, "Actions", "Action", out)) },
    sub(&["actions"], Some(1), false, true, |s, out| {
        show_actions(s.rep, out);
        Ok(0)
    }),
    Sub { min: Some((2, "Missing <macro>")), ..sub(&["macro"], Some(2), false, false, |s, out| show_asset(s, "Macros", "Macro", out)) },
    sub(&["macros"], Some(1), false, true, |s, out| {
        show_macros(s.cc, out);
        Ok(0)
    }),
    sub(&["vardir"], Some(1), false, false, |s, out| {
        out.line(&s.env.vardir.display().to_string());
        Ok(0)
    }),
    sub(&["rc"], Some(2), false, false, |s, out| show_rc(s.env, s.rest.get(1).map(String::as_str), out).map(|()| 0)),
    sub(&["config"], Some(1), false, false, |s, out| {
        show_config(s.env, s.o.filemode, out);
        Ok(0)
    }),
    sub(&["capabilities"], Some(1), true, false, show_capabilities),
    sub(&[""], None, true, true, |s, out| {
        show_table(s.rep, s.o.table.as_deref().unwrap_or("filter"), s.o.brief, out);
        Ok(0)
    }),
    Sub { operand: true, ..sub(&["dynamic"], Some(2), true, false, |s, out| list_zone(s.rep, &s.rest[1], out).map(|()| 0)) },
];

/// `show filter|nat|raw|mangle`: `-t` must name the same table.
fn check_table_option(s: &ShowCtx) -> Result<(), CliError> {
    if let Some(t) = &s.o.table {
        if t != s.what() {
            return Err(CliError::usage(format!("\"{}\" is not allowed when \"-t {}\" is given", s.what(), t)));
        }
    }
    Ok(())
}

/// `show tos`: only the mangle table.
fn check_tos_table(s: &ShowCtx) -> Result<(), CliError> {
    if s.o.table.as_deref().is_some_and(|t| t != "mangle") {
        return Err(CliError::usage("\"show tos\" is only valid in the mangle table"));
    }
    Ok(())
}

/// `show log [<regex>]`.
fn show_log(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    let log = log::setup_logread(rep, s.o.log_file.as_deref())?;
    s.pager(out);
    out.line(&rep.header(&format!("Log ({})", log.name)));
    out.line("");
    rep.show_reset(out);
    match s.rest.get(1) {
        Some(re) => log::search_log(rep, &log, re, out),
        None => log::packet_log(rep, &log, if s.cc.pager.is_some() { 100 } else { 20 }, out),
    }
    Ok(0)
}

/// `show tc [<device>]`.
fn show_tc(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    out.line(&rep.header("Traffic Control"));
    out.line("");
    let dev = s.rest.get(1).map(String::as_str);
    if dev.is_none() && rep.nftables() {
        nft::list(rep, nft::Select::Table(Table::Mangle), s.o.brief, out);
        out.line("");
    } else if dev.is_none() {
        let t = rep.stdout(rep.tool(), &["-t", "mangle", "-L", "-n", "-v"]);
        out.text(&brief_if(s.o.brief, t));
        out.line("");
    }
    show_tc1(rep, dev, out);
    Ok(0)
}

/// `show classifiers` (deprecated).
fn show_classifiers(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    out.line(&rep.header("Classifiers"));
    out.line("");
    out.line("Warning: This command is deprecated in favor of the 'show tc' command");
    out.line("");
    for dev in link_names(&rep.stdout("ip", &["-o", "link", "list"])) {
        if !rep.stdout("tc", &["qdisc", "list", "dev", &dev]).trim_end_matches('\n').is_empty() {
            out.line(&format!("Device {}:", dev));
            show_one_classifier(rep, &dev, out);
        }
    }
    Ok(0)
}

/// `show zones`: the zones file in VARDIR.
fn show_zones(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let f = s.env.vardir.join("zones");
    let Ok(text) = s.sys.read_file(&f) else {
        return Err(CliError::fatal(format!("{} does not exist", f.display())));
    };
    out.line(&s.rep.header("Zones"));
    out.line("");
    out.text(&zones_text(&text));
    Ok(0)
}

/// `show ip`.
fn show_ip(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    out.line(&rep.header("IP"));
    out.line("");
    let fam = format!("-{}", rep.fam());
    rep.cat(out, "ip", &[&fam, "addr", "list"]);
    Ok(0)
}

/// `show chain [<chain> ...]`.
fn show_chain(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let table = s.o.table.clone().unwrap_or_else(|| "filter".into());
    if s.rest.len() > 1 {
        show_chains(s.rep, &s.rest[1..], &table, s.o.brief, out);
    } else {
        show_table(s.rep, &table, s.o.brief, out);
    }
    Ok(0)
}

/// `show policies` and `show marks`: a file that `start` wrote to VARDIR,
/// if there is one.
fn show_vardir_file(s: &ShowCtx, title: &str, name: &str, out: &mut Output) -> Result<u8, CliError> {
    out.line(&s.rep.header(title));
    out.line("");
    if let Ok(t) = s.sys.read_file(&s.env.vardir.join(name)) {
        out.text(&t);
    }
    Ok(0)
}

/// `show arptables`.
fn show_arptables(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    // with nftables, shorewallng's arp table
    if rep.nftables() {
        s.pager(out);
        out.line(&rep.header("arptables"));
        out.line("");
        match nft::arp_listing(rep) {
            Some(l) => out.text(&l),
            None => out.line("   No arp table (the arprules file has no entries, or the firewall is not started)"),
        }
        return Ok(0);
    }
    match resolve_arptables(rep) {
        Some(a) => {
            s.pager(out);
            out.line(&rep.header("arptables"));
            out.line("");
            rep.cat(out, &a, &["-L", "-n", "-v"]);
        }
        None => eprintln!("Cannot locate the arptables executable"),
    }
    Ok(0)
}

/// `show bl`: the blacklist ipset and chains.
fn show_blacklists(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    let set = setup_dbl(&s.cc.dynamic_blacklist, rep.which("conntrack").is_some())?;
    s.pager(out);
    out.line(&rep.header("blacklist chains"));
    out.line("");
    if rep.nftables() {
        nft::show_blacklists(rep, set.as_deref(), out);
        return Ok(0);
    }
    if let Some(set) = set {
        out.text(&blacklist_members(&rep.stdout("ipset", &["-L", &set])));
        out.line("");
    }
    let mut a = vec!["-L"];
    a.extend(rep.ipt_options());
    out.text(&blacklist_chains(&rep.stdout(rep.tool(), &a)));
    Ok(0)
}

/// `show opens`: the connections `open` accepted.
fn show_opens(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let rep = s.rep;
    out.line(&rep.header("Temporarily opened connections"));
    if rep.nftables() {
        nft::show_opens(rep, s.o.brief, out);
        return Ok(0);
    }
    if rep.quiet(rep.tool(), &["-t", "filter", "-L", "dynamic", "-n"]) {
        let mut a = vec!["-t", "filter", "-L", "dynamic"];
        a.extend(rep.ipt_options());
        a.push("--line-numbers");
        let t = rep.stdout(rep.tool(), &a);
        for l in t.lines().take(2) {
            out.line(l);
        }
        let accepts: String = t.lines().filter(|l| l.contains("ACCEPT")).map(|l| format!("{}\n", l)).collect();
        out.text(&brief_if(s.o.brief, accepts));
    }
    Ok(0)
}

/// `show action <action>` and `show macro <macro>`: the shipped file.
fn show_asset(s: &ShowCtx, dir: &str, kind: &str, out: &mut Output) -> Result<u8, CliError> {
    let name = &s.rest[1];
    match find_asset(s.cc, dir, &format!("{}.{}", kind.to_lowercase(), name)) {
        Some(f) => {
            s.pager(out);
            out.line(&s.rep.header(&format!("{} {}", kind, name)));
            out.text(&shipped_text(s.env, &f));
        }
        None => eprintln!("   WARNING: {} {} not found", kind, name),
    }
    Ok(0)
}

/// `show capabilities [-f]`.
fn show_capabilities(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    let caps = probe_capabilities(s.rep)?;
    s.pager(out);
    let text = if s.o.filemode { report_capabilities_file(s.env.family, &caps, &s.sys.localtime(s.sys.now()).ctime()) } else { report_capabilities(s.env.family, &caps) };
    out.text(&text);
    Ok(0)
}

/// `show <chain> ...`: chains of the `-t` table, or of the filter table
/// if each one exists there.
fn show_named_chains(s: &ShowCtx, out: &mut Output) -> Result<u8, CliError> {
    s.root()?;
    let rep = s.rep;
    let table = match &s.o.table {
        Some(t) => t.clone(),
        None if rep.nftables() => {
            for chain in s.rest {
                if nft::has_filter_chain(rep, chain) == Some(false) {
                    eprintln!("   ERROR: Chain '{}' is not recognized by {}.", chain, nft::setting(rep));
                    return Ok(1);
                }
            }
            "filter".to_string()
        }
        None => {
            for chain in s.rest {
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
    s.pager(out);
    show_chains(rep, s.rest, &table, s.o.brief, out);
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
    if rep.nftables() {
        nft::list(rep, nft::Select::Table(table_of(table)), brief, out);
        return;
    }
    let mut a = vec!["-t", table, "-L"];
    a.extend(rep.ipt_options());
    out.text(&brief_if(brief, rep.stdout(rep.tool(), &a)));
}

/// The iptables table of a `-t` value (checked by [`ShowOptions::from_args`]).
fn table_of(name: &str) -> Table {
    match name {
        "raw" => Table::Raw,
        "nat" => Table::Nat,
        "mangle" => Table::Mangle,
        _ => Table::Filter,
    }
}

/// lib.cli show_chains (and show_chain, whose heading is garbled in 5.2.9).
fn show_chains(rep: &Rep, chains: &[String], table: &str, brief: bool, out: &mut Output) {
    out.line(&rep.header(&format!("{}{}", if chains.len() > 1 { "Chains " } else { "Chain " }, chains.join(" "))));
    out.line("");
    rep.show_reset(out);
    if rep.nftables() {
        nft::list(rep, nft::Select::Chains(table_of(table), chains), brief, out);
        return;
    }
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
        return Err(CliError::usage(format!("Too many arguments: {}", a)));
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
    if rep.nftables() {
        nft::show_counters(rep, out);
        out.line("");
        return;
    }
    let configured = rep.cc.nfacct.as_str();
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
    let a = Some(rep.cc.arptables.as_str()).filter(|v| !v.is_empty()).unwrap_or("arptables");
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
        let suffix = if rep.nftables() { "-nft" } else { "-iptables" };
        let Some(base) = name.strip_suffix(suffix) else { continue };
        let mtime = std::fs::metadata(rep.env.vardir.join(&name)).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0);
        let label = if base == rep.cc.restorefile { format!("{} (default)", base) } else { base.to_string() };
        out.line(&format!("   {} {}", ls_time(rep.sys, mtime), label));
    }
    out.line("");
}

/// `show dynamic <zone>`: the members of a dynamic zone's ipsets.
// Perl/shell: lib.cli list_zone, find_sets
fn list_zone(rep: &Rep, zone: &str, out: &mut Output) -> Result<(), CliError> {
    if rep.nftables() {
        nft::show_zone_sets(rep, zone, out);
        return Ok(());
    }
    let ipset = match rep.cc.ipset.as_str() {
        "" => rep.which("ipset").ok_or_else(|| CliError::fatal("The ipset utility cannot be located"))?,
        s => s.to_string(),
    };
    let all = rep.stdout(&ipset, &["-L"]);
    let re = valid_regex(&format!("^Name: {}(_.+)?$", regex_lite::escape(zone)));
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
    let arptables = cc.arptables.clone();
    // NFT as the compiler finds it: a path that exists, or a name in PATH
    let nft = match cc.nft.as_str() {
        "" => rep.sys.which("nft").map(|p| p.display().to_string()).unwrap_or_default(),
        n if n.contains('/') => if rep.sys.exists(std::path::Path::new(n)) { n.to_string() } else { String::new() },
        n => rep.sys.which(n).map(|p| p.display().to_string()).unwrap_or_default(),
    };
    let pe = ProbeEnv {
        family: rep.family(),
        iptables: cc.iptables.clone(),
        nft,
        ipset: cc.ipset.clone(),
        tc: resolve(&cc.tc),
        ip: resolve(&cc.ip),
        arptables,
        lock_wait: XtablesWait::DEFAULT,
        // as the compiler: the nftables back end works without iptables
        iptables_optional: rep.nftables(),
        sys: rep.sys,
    };
    // WAIT_OPTION is the probe's own detection of `-w`
    Ok(probe::determine_capabilities(&pe)?)
}

/// `show rc [<directory>]`. No shorewallrc is installed: this shows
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
const REPORT: &[(&str, Cap, &[Cap])] = &[
    ("NAT (NAT_ENABLED)", Cap::NatEnabled, &[]),
    ("Packet Mangling (MANGLE_ENABLED)", Cap::MangleEnabled, &[]),
    ("Multi-port Match (MULTIPORT)", Cap::Multiport, &[]),
    ("Extended Multi-port Match (XMULTIPORT)", Cap::Xmultiport, &[Cap::Multiport]),
    ("Enhanced Multi-port Match (EMULTIPORT)", Cap::Emultiport, &[Cap::Emultiport]),
    ("Connection Tracking Match (CONNTRACK_MATCH)", Cap::ConntrackMatch, &[]),
    ("Extended Connection Tracking Match Support (NEW_CONNTRACK_MATCH)", Cap::NewConntrackMatch, &[Cap::ConntrackMatch]),
    ("Old Connection Tracking Match Syntax (OLD_CONNTRACK_MATCH)", Cap::OldConntrackMatch, &[Cap::ConntrackMatch, Cap::OldConntrackMatch]),
    ("Policy Match (POLICY_MATCH)", Cap::PolicyMatch, &[]),
    ("Physdev Match (PHYSDEV_MATCH)", Cap::PhysdevMatch, &[]),
    ("Physdev-is-bridged Support (PHYSDEV_BRIDGE)", Cap::PhysdevBridge, &[]),
    ("Packet length Match (LENGTH_MATCH)", Cap::LengthMatch, &[]),
    ("IP range Match (IPRANGE_MATCH)", Cap::IprangeMatch, &[]),
    ("Recent Match (RECENT_MATCH)", Cap::RecentMatch, &[]),
    ("Recent Match \"--reap\" option (REAP_OPTION)", Cap::ReapOption, &[Cap::RecentMatch]),
    ("Owner Match (OWNER_MATCH)", Cap::OwnerMatch, &[]),
    ("Owner Name Match (OWNER_NAME_MATCH)", Cap::OwnerNameMatch, &[]),
    ("Ipset Match (IPSET_MATCH)", Cap::IpsetMatch, &[]),
    ("OLD_Ipset Match (OLD_IPSET_MATCH)", Cap::OldIpsetMatch, &[Cap::IpsetMatch, Cap::OldIpsetMatch]),
    ("Ipset Match Nomatch (IPSET_MATCH_NOMATCH)", Cap::IpsetMatchNomatch, &[Cap::IpsetMatch, Cap::IpsetMatchNomatch]),
    ("Ipset Match Counters (IPSET_MATCH_COUNTERS)", Cap::IpsetMatchCounters, &[Cap::IpsetMatch, Cap::IpsetMatchNomatch]),
    ("CONNMARK Target (CONNMARK)", Cap::Connmark, &[]),
    ("Extended CONNMARK Target (XCONNMARK)", Cap::Xconnmark, &[Cap::Connmark]),
    ("Connmark Match (CONNMARK_MATCH)", Cap::ConnmarkMatch, &[]),
    ("Extended Connmark Match (XCONNMARK_MATCH)", Cap::XconnmarkMatch, &[Cap::ConnmarkMatch]),
    ("Raw Table (RAW_TABLE)", Cap::RawTable, &[]),
    ("IPP2P Match (IPP2P_MATCH)", Cap::Ipp2pMatch, &[]),
    ("Old IPP2P Match Syntax (OLD_IPP2P_MATCH)", Cap::OldIpp2pMatch, &[Cap::OldIpp2pMatch]),
    ("CLASSIFY Target (CLASSIFY_TARGET)", Cap::ClassifyTarget, &[]),
    ("Extended REJECT (ENHANCED_REJECT)", Cap::EnhancedReject, &[]),
    ("Repeat match (KLUDGEFREE)", Cap::Kludgefree, &[]),
    ("MARK Target (MARK)", Cap::Mark, &[]),
    ("Extended MARK Target (XMARK)", Cap::Xmark, &[Cap::Mark]),
    ("Extended MARK Target 2 (EXMARK)", Cap::Exmark, &[Cap::Xmark]),
    ("Mangle FORWARD Chain (MANGLE_FORWARD)", Cap::MangleForward, &[]),
    ("Comments (COMMENTS)", Cap::Comments, &[]),
    ("Address Type Match (ADDRTYPE)", Cap::Addrtype, &[]),
    ("TCPMSS Match (TCPMSS_MATCH)", Cap::TcpmssMatch, &[]),
    ("Hashlimit Match (HASHLIMIT_MATCH)", Cap::HashlimitMatch, &[]),
    ("Old Hashlimit Match (OLD_HL_MATCH)", Cap::OldHlMatch, &[Cap::OldHlMatch]),
    ("NFQUEUE Target (NFQUEUE_TARGET)", Cap::NfqueueTarget, &[]),
    ("Realm Match (REALM_MATCH)", Cap::RealmMatch, &[]),
    ("Helper Match (HELPER_MATCH)", Cap::HelperMatch, &[]),
    ("Connlimit Match (CONNLIMIT_MATCH)", Cap::ConnlimitMatch, &[]),
    ("Time Match (TIME_MATCH)", Cap::TimeMatch, &[]),
    ("Goto Support (GOTO_TARGET)", Cap::GotoTarget, &[]),
    ("LOGMARK Target (LOGMARK_TARGET)", Cap::LogmarkTarget, &[]),
    ("IPMARK Target (IPMARK_TARGET)", Cap::IpmarkTarget, &[]),
    ("LOG Target (LOG_TARGET)", Cap::LogTarget, &[]),
    ("ULOG Target (ULOG_TARGET)", Cap::UlogTarget, &[]),
    ("NFLOG Target (NFLOG_TARGET)", Cap::NflogTarget, &[]),
    ("Persistent SNAT (PERSISTENT_SNAT)", Cap::PersistentSnat, &[]),
    ("TPROXY Target (TPROXY_TARGET)", Cap::TproxyTarget, &[]),
    ("FLOW Classifier (FLOW_FILTER)", Cap::FlowFilter, &[]),
    ("fwmark route mask (FWMARK_RT_MASK)", Cap::FwmarkRtMask, &[]),
    ("Mark in the filter table (MARK_ANYWHERE)", Cap::MarkAnywhere, &[]),
    ("Header Match (HEADER_MATCH)", Cap::HeaderMatch, &[]),
    ("ACCOUNT Target (ACCOUNT_TARGET)", Cap::AccountTarget, &[]),
    ("AUDIT Target (AUDIT_TARGET)", Cap::AuditTarget, &[]),
    ("ipset V5 (IPSET_V5)", Cap::IpsetV5, &[]),
    ("Condition Match (CONDITION_MATCH)", Cap::ConditionMatch, &[]),
    ("Statistic Match (STATISTIC_MATCH)", Cap::StatisticMatch, &[]),
    ("IMQ Target (IMQ_TARGET)", Cap::ImqTarget, &[]),
    ("DSCP Match (DSCP_MATCH)", Cap::DscpMatch, &[]),
    ("DSCP Target (DSCP_TARGET)", Cap::DscpTarget, &[]),
    ("Geo IP Match (GEOIP_MATCH)", Cap::GeoipMatch, &[]),
    ("RPFilter Match (RPFILTER_MATCH)", Cap::RpfilterMatch, &[]),
    ("NFAcct Match (NFACCT_MATCH)", Cap::NfacctMatch, &[]),
    ("Checksum Target (CHECKSUM_TARGET)", Cap::ChecksumTarget, &[]),
    ("Arptables JF (ARPTABLESJF)", Cap::Arptablesjf, &[]),
    ("MASQUERADE Target (MASQUERADE_TGT)", Cap::MasqueradeTgt, &[]),
    ("UDPLITE Port Redirection (UDPLITEREDIRECT)", Cap::Udpliteredirect, &[]),
    ("New tos Match (NEW_TOS_MATCH)", Cap::NewTosMatch, &[]),
    ("TARPIT Target (TARPIT_TARGET)", Cap::TarpitTarget, &[]),
    ("Iface Match (IFACE_MATCH)", Cap::IfaceMatch, &[]),
    ("TCPMSS Target (TCPMSS_TARGET)", Cap::TcpmssTarget, &[]),
    ("Amanda Helper", Cap::AmandaHelper, &[]),
    ("FTP Helper", Cap::FtpHelper, &[]),
    ("FTP-0 Helper", Cap::Ftp0Helper, &[]),
    ("IRC Helper", Cap::IrcHelper, &[]),
    ("IRC-0 Helper", Cap::Irc0Helper, &[]),
    ("Netbios_ns Helper", Cap::NetbiosNsHelper, &[]),
    ("H323 Helper", Cap::H323Helper, &[]),
    ("PPTP Helper", Cap::PptpHelper, &[]),
    ("SANE Helper", Cap::SaneHelper, &[]),
    ("SANE-0 Helper", Cap::Sane0Helper, &[]),
    ("SIP Helper", Cap::SipHelper, &[]),
    ("SIP-0 Helper", Cap::Sip0Helper, &[]),
    ("SNMP Helper", Cap::SnmpHelper, &[]),
    ("TFTP Helper", Cap::TftpHelper, &[]),
    ("TFTP-0 Helper", Cap::Tftp0Helper, &[]),
    ("{tool} -S (IPTABLES_S)", Cap::IptablesS, &[]),
    ("{tool} --wait option (WAIT_OPTION)", Cap::WaitOption, &[]),
    ("{tool}-restore --wait option (RESTORE_WAIT_OPTION)", Cap::RestoreWaitOption, &[]),
    ("Basic Filter (BASIC_FILTER)", Cap::BasicFilter, &[]),
    ("Basic Ematch (BASIC_EMATCH)", Cap::BasicEmatch, &[]),
    ("CT Target (CT_TARGET)", Cap::CtTarget, &[]),
    ("NFQUEUE CPU Fanout (CPU_FANOUT)", Cap::CpuFanout, &[]),
    ("NETMAP Target (NETMAP_TARGET)", Cap::NetmapTarget, &[]),
    ("--nflog-size support (NFLOG_SIZE)", Cap::NflogSize, &[]),
    ("INPUT chain in nat table (NAT_INPUT_CHAIN)", Cap::NatInputChain, &[]),
    ("TC connmark support (CONNMARK_ACTION)", Cap::ConnmarkAction, &[]),
    ("{tool} (IPTABLES_AVAILABLE)", Cap::IptablesAvailable, &[]),
];

/// Not in `show capabilities` or a capabilities file written by `show -f
/// capabilities` as a flag: the two versions are written separately, and
/// LOG_OPTIONS is the compiler's own.
fn reported(cap: Cap) -> bool {
    !matches!(cap, Cap::Capversion | Cap::Kernelversion | Cap::LogOptions)
}

/// Reported in the nftables part of `show capabilities` and of a
/// capabilities file.
fn nftables(cap: Cap) -> bool {
    cap.group() == CapGroup::Nftables
}

fn available(caps: &Capabilities, cap: Cap) -> bool {
    caps.value(cap).is_some_and(|v| !v.is_empty() && v != "0")
}

/// How `show capabilities` shows a value.
fn shown(caps: &Capabilities, cap: Cap) -> String {
    match caps.value(cap) {
        Some(v) if cap.is_value() && !v.is_empty() => v.to_string(),
        _ if available(caps, cap) => "Available".into(),
        _ if cap.is_availability() => "None".into(),
        _ => "Not available".into(),
    }
}

/// How a capabilities file records a value.
fn recorded(caps: &Capabilities, cap: Cap) -> String {
    match caps.value(cap) {
        Some(v) if cap.is_value() => v.to_string(),
        _ if available(caps, cap) => "Yes".into(),
        _ if cap.is_availability() => "None".into(),
        _ => String::new(),
    }
}

/// `show capabilities`: for each back end a header and the sorted report
/// lines; the iptables part as Shorewall 5.2.9 shows it, with
/// IPTABLES_AVAILABLE.
// Perl/shell: lib.cli report_capabilities
pub fn report_capabilities(family: Family, caps: &Capabilities) -> String {
    let tool = family.tool_name();
    let mut lines: Vec<String> = REPORT
        .iter()
        .filter(|(_, _, cond)| cond.iter().all(|&c| available(caps, c)))
        .map(|&(desc, cap, _)| format!("   {}: {}", desc.replace("{tool}", tool), shown(caps, cap)))
        .collect();
    lines.push(format!("   Kernel Version (KERNELVERSION): {}", caps.value(Cap::Kernelversion).unwrap_or("")));
    lines.push(format!("   Capabilities Version (CAPVERSION): {}", caps.value(Cap::Capversion).unwrap_or("")));
    lines.sort();
    let mut nft: Vec<String> = Cap::ALL.iter().filter(|&&c| nftables(c)).map(|&c| format!("   {} ({}): {}", c.description(), c.name(), shown(caps, c))).collect();
    nft.sort();
    let product = super::env::display_product(family);
    format!(
        "{} has detected the following iptables/netfilter capabilities:\n{}\n{} has detected the following nftables capabilities:\n{}\n",
        product,
        lines.join("\n"),
        product,
        nft.join("\n")
    )
}

/// `show -f capabilities`: a capabilities file the compiler reads. The
/// iptables part (with the kernel's and the tools' capabilities and the
/// versions) as Shorewall 5.2.9 writes it, with IPTABLES_AVAILABLE; then
/// the nftables part.
// Perl/shell: lib.cli report_capabilities1
pub fn report_capabilities_file(family: Family, caps: &Capabilities, date: &str) -> String {
    // sorted below, so the table order does not matter
    let line = |c: Cap| format!("{}={}", c.name(), recorded(caps, c));
    let mut lines: Vec<String> = Cap::ALL.iter().filter(|&&c| reported(c) && !nftables(c)).map(|&c| line(c)).collect();
    lines.push(format!("CAPVERSION={}", caps.value(Cap::Capversion).unwrap_or(probe::CAPVERSION)));
    lines.push(format!("KERNELVERSION={}", caps.value(Cap::Kernelversion).unwrap_or("")));
    lines.sort();
    let mut nft: Vec<String> = Cap::ALL.iter().filter(|&&c| nftables(c)).map(|&c| line(c)).collect();
    nft.sort();
    format!(
        "#\n# {} {} detected the following iptables/netfilter capabilities - {}\n#\n{}\n#\n# nftables\n#\n{}\n",
        super::env::display_product(family),
        crate::VERSION,
        date,
        lines.join("\n"),
        nft.join("\n")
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
        let (o, rest) = ShowOptions::from_args(&a).unwrap();
        assert!(o.exact && o.filemode);
        assert_eq!(o.table.as_deref(), Some("nat"));
        assert_eq!(rest, vec!["capabilities".to_string()]);
        assert!(ShowOptions::from_args(&["-t".to_string(), "bogus".to_string()]).unwrap_err().msg.contains("Invalid table name (bogus)"));
        assert!(ShowOptions::from_args(&["-q".to_string()]).is_err());
        assert!(ShowOptions::from_args(&["-t".to_string()]).is_err());
    }

    #[test]
    fn capability_file_round_trips() {
        let c = caps();
        let text = report_capabilities_file(Family::Ipv4, &c, "Sat Dec 12 00:00:00 2026");
        assert!(text.starts_with("#\n# Shorewallng "));
        let mut w = Vec::new();
        let back = Capabilities::parse(&text, "x", &mut w).unwrap();
        assert!(w.is_empty(), "{:?}", w);
        for &cap in Cap::ALL.iter().filter(|&&c| reported(c)) {
            assert_eq!(available(&back, cap), available(&c, cap), "{}", cap.name());
            assert_eq!(text.lines().filter(|l| l.split_once('=').is_some_and(|(n, _)| n == cap.name())).count(), 1, "{}", cap.name());
        }
        // every capability but LOG_OPTIONS, and the nftables heading
        assert_eq!(text.lines().skip(3).count(), Cap::COUNT - 1 + 3);
        assert_eq!(back.value(Cap::Kernelversion), c.value(Cap::Kernelversion));
        // each part sorted: the iptables part, then the nftables part
        let body: Vec<&str> = text.lines().skip(3).collect();
        let at = body.iter().position(|l| *l == "# nftables").unwrap();
        assert_eq!(body[at - 1..at + 2], ["#", "# nftables", "#"]);
        for part in [&body[..at - 1], &body[at + 2..]] {
            let mut sorted = part.to_vec();
            sorted.sort();
            assert_eq!(part, &sorted[..]);
        }
        assert!(body[..at].contains(&"NAT_ENABLED=Yes"));
        assert!(body[..at].contains(&"IPTABLES_AVAILABLE=Yes"));
        assert!(body[at..].iter().all(|l| l.starts_with('#') || l.starts_with("NFT_")));
        // the fixture is an old file: nothing is known about nftables
        assert!(body.contains(&"NFT_AVAILABLE=None") && body.contains(&"NFT_VERSION="));
        assert!(back.lists_nftables());
    }

    #[test]
    fn capability_file_records_values_and_none() {
        let mut c = caps();
        c.set_flag(Cap::IptablesAvailable, false);
        c.set_flag(Cap::NftAvailable, true);
        c.set(Cap::NftVersion, "1.1.6");
        c.set(Cap::NftLogPrefixMax, "127");
        c.set_flag(Cap::NftConnlimit, true);
        let text = report_capabilities_file(Family::Ipv4, &c, "x");
        for l in ["IPTABLES_AVAILABLE=None", "NFT_AVAILABLE=Yes", "NFT_VERSION=1.1.6", "NFT_LOG_PREFIX_MAX=127", "NFT_CONNLIMIT=Yes", "NFT_XFRM="] {
            assert!(text.lines().any(|x| x == l), "{} in\n{}", l, text);
        }
        let back = Capabilities::parse(&text, "x", &mut Vec::new()).unwrap();
        assert!(!back.have(Cap::IptablesAvailable) && back.have(Cap::NftAvailable) && back.have(Cap::NftConnlimit) && !back.have(Cap::NftXfrm));
        assert_eq!(back.value(Cap::NftVersion), Some("1.1.6"));
        let report = report_capabilities(Family::Ipv4, &c);
        for l in ["   iptables (IPTABLES_AVAILABLE): None", "   nft (NFT_AVAILABLE): Available", "   nft Version (NFT_VERSION): 1.1.6", "   nftables Log Prefix Length (NFT_LOG_PREFIX_MAX): 127", "   nftables IPsec Match (NFT_XFRM): Not available"] {
            assert!(report.lines().any(|x| x == l), "{} in\n{}", l, report);
        }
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
        assert_eq!(text.contains("(XMULTIPORT)"), available(&c, Cap::Multiport));
        assert!(!text.contains("OLD_CONNTRACK_MATCH"));
        assert!(text.contains("   ip6tables (IPTABLES_AVAILABLE): Available\n"));
        // then the nftables part: nothing known from an old file
        let (ipt, nft) = text.split_once("Shorewallng6 has detected the following nftables capabilities:\n").unwrap();
        assert!(!ipt.contains("NFT_"));
        assert_eq!(nft.lines().count(), 16);
        assert!(nft.starts_with("   nft (NFT_AVAILABLE): None\n"), "{}", nft);
        assert!(nft.lines().skip(1).all(|l| l.ends_with(": Not available")), "{}", nft);
    }

    /// A label that names its capability names it correctly; only the
    /// helpers and the two versions are shown without the name.
    #[test]
    fn capability_report_labels_name_their_capability() {
        for &(desc, cap, _) in REPORT {
            if cap.is_helper() {
                assert!(!desc.contains('('), "{}", desc);
            } else {
                assert!(desc.ends_with(&format!(" ({})", cap.name())), "{}", desc);
            }
        }
    }

    #[test]
    fn capability_report_covers_every_capability_once() {
        for &cap in Cap::ALL {
            let n = REPORT.iter().filter(|(_, c, _)| *c == cap).count() + usize::from(nftables(cap));
            assert_eq!(n, usize::from(reported(cap)), "{}", cap.name());
        }
    }
}
