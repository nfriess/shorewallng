// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The dynamic commands: drop, logdrop, reject,
//! logreject, blacklist[!] and allow (DYNAMIC_BLACKLIST in its chain form,
//! the `dynamic` chain, and its ipset form, an ipset with a timeout),
//! open/close (ACCEPT rules at the top of the `dynamic` chain), add/delete
//! (the ipsets of dynamic zones) and iptrace/noiptrace (raw-table TRACE).
//! With BACKEND=nftables the commands of the child module `nft`
//! (`dynamic_nft.rs`) change shorewallng's table instead.
//!
//! Every tool runs through [`System`] (via [`Rep`]), so the unit tests use
//! [`crate::system::FakeSystem`]. Exit statuses follow the CLI's table
//! ([`super::status`]): drop, logdrop, reject, logreject and blacklist exit
//! 1 when a rule or set member could not be added; allow exits 0 when an
//! address was not
//! blacklisted (a warning); iptrace/noiptrace exit with the status of the
//! first iptables run that failed. The command line is checked
//! ([`check_arguments`]) before the root check.

use super::env::{get_config, CliEnv};
use super::lifecycle::{mutex_on, product_is_started, timestamp};
use super::report::Rep;
use super::{only_root, status, CliError, Globals, Output};
use crate::config::values::{is_executable, DynamicBlacklist};
use crate::family::Family;
use crate::ipaddrs::{parse_addr, parse_tunnel_net};
use crate::system::{System, XtablesWait};
use std::cell::RefCell;

/// The commands of this module.
pub const COMMANDS: &[&str] = &["drop", "logdrop", "reject", "logreject", "blacklist", "blacklist!", "allow", "open", "close", "add", "delete", "iptrace", "noiptrace"];

/// DYNAMIC_BLACKLIST as the CLI sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dbl {
    /// `g_blacklistipset`: the ipset of the ipset form.
    pub ipset: Option<String>,
    /// `g_dbltimeout`: the `timeout=` option (empty when not given).
    pub timeout: String,
    /// `g_dbllog`: the `log` option.
    pub log: bool,
    /// `g_disconnect`: `src` (the `disconnect` option) or `src-dst`.
    pub disconnect: Option<&'static str>,
}

/// DYNAMIC_BLACKLIST for the dynamic commands, from
/// the setting as the compiler parses it ([`CliConf::dynamic_blacklist`]).
/// An invalid setting is an error here. `have_conntrack` says whether
/// conntrack is in PATH (needed by `disconnect`).
///
/// [`CliConf::dynamic_blacklist`]: super::env::CliConf::dynamic_blacklist
pub fn parse_dbl(setting: &Result<DynamicBlacklist, String>, have_conntrack: bool) -> Result<Dbl, CliError> {
    let setting = setting.as_ref().map_err(|v| CliError::fatal(format!("Invalid value ({}) for DYNAMIC_BLACKLIST", v)))?;
    let DynamicBlacklist::Ipset(d) = setting else {
        return Ok(Dbl::default());
    };
    if d.disconnect && !have_conntrack {
        return Err(CliError::fatal("The 'disconnect' option requires that the conntrack utility be installed"));
    }
    Ok(Dbl {
        ipset: Some(d.set.clone()),
        timeout: d.timeout.clone().unwrap_or_default(),
        log: d.log,
        disconnect: d.disconnect.then_some(if d.src_dst { "src-dst" } else { "src" }),
    })
}

/// A comma-separated list as words (square
/// brackets enclose lists that stay together). Warnings go to `warn`.
pub fn separate_list(list: &str, warn: &mut dyn FnMut(String)) -> Vec<String> {
    separate_list_joined(list, warn).split_whitespace().map(str::to_string).collect()
}

fn separate_list_joined(list: &str, warn: &mut dyn FnMut(String)) -> String {
    let bad = list.ends_with(',') || list.starts_with(',') || list.contains(",,") || list.contains(char::is_whitespace);
    if bad {
        warn(format!("WARNING -- invalid comma-separated list \"{}\"", list));
    } else if let Some(open) = list.find('[') {
        if list[open + 1..].contains(']') {
            let firstpart = &list[..open];
            let after = &list[open + 1..];
            let close = after.find(']').unwrap_or(after.len());
            let enclosure = &after[..close];
            let lastpart = &after[(close + 1).min(after.len())..];
            // `separate_list ${x}`: the unquoted words, joined again by "$@"
            let mut sep = |s: &str| separate_list_joined(&s.split_whitespace().collect::<Vec<_>>().join(" "), warn);
            return match (lastpart.strip_prefix(','), firstpart.strip_suffix(',')) {
                (Some(l), Some(f)) => format!("{} [{}] {}", sep(f), enclosure, sep(l)),
                (Some(l), None) => format!("{}[{}] {}", sep(firstpart), enclosure, sep(l)),
                (None, Some(f)) => format!("{} [{}]{}", sep(f), enclosure, sep(lastpart)),
                (None, None) => format!("{}[{}]{}", sep(firstpart), enclosure, sep(lastpart)),
            };
        }
    }
    list.split(',').collect::<Vec<_>>().join(" ")
}

/// Does `s` match the shell pattern `[0-9]*` (starts with a digit)?
fn starts_with_digit(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_digit())
}

/// Check an address argument of the dynamic commands: an address or a
/// network (`address/length`) of `family`, or, with `range`, also a range
/// (`low-high`). Names, lists and anything else are refused, so that only
/// an address reaches iptables, ipset or nft (which reads its arguments as
/// command text, where `;` starts a command of its own).
pub fn check_address(family: Family, a: &str, range: bool) -> Result<(), CliError> {
    // iptables, ipset and nft read a prefix length with a leading zero as
    // octal (`/010` is 8), so it is refused rather than passed on
    if let Some((_, length)) = a.split_once('/').filter(|(_, l)| l.len() > 1 && l.starts_with('0')) {
        return Err(CliError::fatal(format!("{}: the prefix length /{} has a leading zero", super::shown(a), super::shown(length))));
    }
    let ok = match a.split_once('-') {
        Some((low, high)) if range => matches!((parse_addr(family, low), parse_addr(family, high)), (Ok(l), Ok(h)) if l <= h),
        _ => parse_tunnel_net(family, a).is_ok(),
    };
    if ok {
        return Ok(());
    }
    Err(CliError::fatal(format!("{} is not an {} address, network{}", super::shown(a), family, if range { " or range" } else { "" })))
}

/// Check the protocol and the port arguments of open and close: a name or
/// a number, and ports, port ranges, service names or an ICMP type
/// (`type[/code]`), for iptables or nft to read.
fn check_open_word(what: &str, w: &str, extra: &[char]) -> Result<(), CliError> {
    if !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') || extra.contains(&c)) {
        return Ok(());
    }
    Err(CliError::usage(format!("Invalid {} ({})", what, super::shown(w))))
}

/// The state of one dynamic command.
struct Dyn<'a> {
    rep: Rep<'a>,
    dbl: Dbl,
    /// What went to standard error (also printed), for the unit tests.
    errs: RefCell<Vec<String>>,
}

impl<'a> Dyn<'a> {
    fn product(&self) -> &'static str {
        self.rep.env.display_product()
    }

    fn sys(&self) -> &dyn System {
        self.rep.sys
    }

    fn v4(&self) -> bool {
        self.rep.v4()
    }

    /// A line on standard error.
    fn err(&self, msg: &str) {
        eprintln!("{}", msg);
        self.errs.borrow_mut().push(msg.to_string());
    }

    /// lib.common error_message.
    fn error_message(&self, msg: &str) {
        self.err(&format!("   {}", msg));
    }

    /// As `progress_message2` of the runtime library: shown at VERBOSITY 1 and more.
    fn progress2(&self, out: &mut Output, msg: &str) {
        if self.rep.cc.verbosity > 0 {
            let ts = if self.rep.g.timestamp { timestamp(self.sys()) } else { String::new() };
            out.line(&format!("{}{}", ts, msg));
        }
    }

    /// `$g_tool args`: standard output to ours, standard error passed on
    /// unless `quiet_err`. Returns the exit status (127 when the tool
    /// could not run).
    fn tool(&self, out: &mut Output, args: &[&str], quiet_err: bool) -> i32 {
        self.prog(out, &self.rep.cc.iptables, args, quiet_err)
    }

    fn prog(&self, out: &mut Output, prog: &str, args: &[&str], quiet_err: bool) -> i32 {
        self.report(out, prog, self.sys().run(prog, args), quiet_err)
    }

    /// The result of a run of `prog`: standard output to ours, standard
    /// error passed on unless `quiet_err`; its exit status (127 when it
    /// could not run).
    fn report(&self, out: &mut Output, prog: &str, r: std::io::Result<crate::system::CmdOutput>, quiet_err: bool) -> i32 {
        match r {
            Ok(o) => {
                out.text(&o.stdout);
                if !quiet_err && !o.stderr.is_empty() {
                    for l in o.stderr.lines() {
                        self.err(l);
                    }
                }
                o.status
            }
            Err(e) => {
                if !quiet_err {
                    self.err(&format!("{}: {}", prog, e));
                }
                127
            }
        }
    }

    /// lib.common qt with `$g_tool`.
    fn qt(&self, args: &[&str]) -> bool {
        self.qt_prog(&self.rep.cc.iptables, args)
    }

    fn qt_prog(&self, prog: &str, args: &[&str]) -> bool {
        self.sys().run(prog, args).map(|o| o.status == 0).unwrap_or(false)
    }

    /// lib.common chain_exists (filter table), retried while another
    /// process holds the xtables lock (the policy of [`XtablesWait`], as for
    /// the capability probe).
    fn chain_exists(&self, chain: &str) -> bool {
        let r = XtablesWait::DEFAULT.run(self.sys(), &self.rep.cc.iptables, &["-t", "filter", "-L", chain, "-n"], false);
        matches!(r, Ok(o) if o.status == 0)
    }

    fn started(&self) -> bool {
        product_is_started(self.rep.cc, self.sys())
    }

    fn lock(&self) -> Result<Option<super::lock::Mutex>, CliError> {
        mutex_on(self.rep.cc, self.rep.g, &self.rep.path)
    }

    /// `$IPSET`, resolved as blacklist_command, allow_command and
    /// determine_ipset_version do: an absolute IPSET must be executable, the
    /// default `ipset` must be in PATH.
    fn ipset(&self) -> Result<String, CliError> {
        let v = if self.rep.cc.ipset.is_empty() { "ipset" } else { self.rep.cc.ipset.as_str() };
        if v.contains('/') {
            if !is_executable(std::path::Path::new(v)) {
                return Err(CliError::fatal(format!("IPSET={} does not exist or is not executable", v)));
            }
            return Ok(v.to_string());
        }
        self.rep.which(v).ok_or_else(|| CliError::fatal("The ipset utility cannot be located"))
    }

    /// lib.common mylogger.
    fn mylogger(&self, level: &str, msg: &str) {
        let Some(logger) = self.rep.which("logger") else {
            self.err("logger: not found");
            return;
        };
        let tag = self.sys().env("SW_LOGGERTAG").filter(|t| !t.is_empty());
        let mut args = vec!["-p", level];
        if let Some(t) = &tag {
            args.push("-t");
            args.push(t);
        }
        args.extend(msg.split_whitespace());
        let mut sink = Output::default();
        self.prog(&mut sink, &logger, &args, false);
    }
}

/// Run a dynamic command; `args` excludes the command word. Returns the
/// exit status.
pub fn run(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System, out: &mut Output) -> Result<u8, CliError> {
    check_arguments(command, args, family)?;
    only_root(sys, command)?;
    let env = CliEnv::new(family, g)?;
    let cc = get_config(&env, g, sys, false)?;
    let rep = Rep::new(&env, &cc, g, sys);
    // only these commands need the DYNAMIC_BLACKLIST setting
    let dbl = if matches!(command, "blacklist" | "blacklist!" | "allow" | "drop" | "logdrop" | "reject") {
        parse_dbl(&cc.dynamic_blacklist, rep.which("conntrack").is_some())?
    } else {
        Dbl::default()
    };
    let d = Dyn { rep, dbl, errs: RefCell::new(Vec::new()) };
    dispatch(&d, command, args, out)
}

/// The checks that need nothing but the command line: missing and extra
/// arguments, a malformed temporary open number, more than one ICMP type.
/// [`run`] makes them before the root check.
pub fn check_arguments(command: &str, args: &[String], family: Family) -> Result<(), CliError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match command {
        "drop" | "logdrop" | "reject" | "logreject" | "allow" if args.is_empty() => Err(CliError::usage("Missing argument")),
        "blacklist" | "blacklist!" if args.is_empty() => Err(CliError::usage("Missing address")),
        "open" | "close" => {
            if args.len() > 4 {
                return Err(CliError::usage("Too many parameters"));
            }
            if args.len() < if command == "open" { 2 } else { 1 } {
                return Err(CliError::usage("Too few parameters"));
            }
            match args.as_slice() {
                [n] if !is_open_number(n) => Err(CliError::usage(format!("{} is not a valid temporary open number", super::shown(n)))),
                [_] => Ok(()),
                _ => open_rule(&args, family).map(|_| ()),
            }
        }
        _ => Ok(()),
    }
}

fn dispatch(d: &Dyn, command: &str, args: &[String], out: &mut Output) -> Result<u8, CliError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if d.rep.nftables() {
        return nft::dispatch(d, command, &args, out);
    }
    match command {
        "drop" | "logdrop" | "reject" | "logreject" => block_command(d, command, &args, out),
        "blacklist" | "blacklist!" => blacklist(d, command == "blacklist!", &args, out),
        "allow" => allow(d, &args, out),
        "open" | "close" => open_close(d, command, &args, out),
        "add" => add_delete(d, true, &args, out),
        "delete" => add_delete(d, false, &args, out),
        "iptrace" | "noiptrace" => iptrace(d, command == "iptrace", &args, out),
        _ => unreachable!("not a dynamic command: {}", command),
    }
}

/// `drop`, `logdrop`, `reject` and `logreject`.
fn block_command(d: &Dyn, command: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if !d.started() {
        return Err(CliError::fatal(format!("{} is not started", d.product())));
    }
    let (chain, finished) = match command {
        "drop" => ("DROP", "Dropped"),
        "logdrop" => ("logdrop", "Dropped"),
        "reject" => ("reject", "Rejected"),
        _ => ("logreject", "Rejected"),
    };
    if matches!(command, "drop" | "logdrop") && !d.chain_exists("dynamic") {
        out.line(&format!("Dynamic blacklisting is not supported in the current {} configuration", d.product()));
        return Ok(status::FAILURE);
    }
    let _m = d.lock()?;
    block(d, chain, finished, args, out)
}

/// Replace any dynamic rule for each address with one that
/// jumps to `chain`.
fn block(d: &Dyn, chain: &str, finished: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if !d.chain_exists("dynamic") {
        d.err(&format!("Dynamic blacklisting is not enabled in the current {} configuration", d.product()));
        return Ok(status::FAILURE);
    }
    let (mut which, mut range) = ("-s", "--src-range");
    for &a in args {
        match a {
            "from" => {
                (which, range) = ("-s", "--src-range");
                continue;
            }
            "to" => {
                (which, range) = ("-d", "--dst-range");
                continue;
            }
            _ => {}
        }
        check_address(d.rep.family(), a, true)?;
        let spec: Vec<&str> = if a.contains('-') { vec!["-m", "iprange", range, a] } else { vec![which, a] };
        for target in ["reject", "DROP", "logreject", "logdrop"] {
            let mut v = vec!["-D", "dynamic"];
            v.extend(&spec);
            v.extend(["-j", target]);
            d.qt(&v);
        }
        let mut v = vec!["-A", "dynamic"];
        v.extend(&spec);
        v.extend(["-j", chain]);
        if d.tool(out, &v, false) != 0 {
            return Ok(status::FAILURE);
        }
        out.line(&format!("{} {}", a, finished));
    }
    Ok(0)
}

/// `blacklist[!] <address> [option ...]`: add to the DYNAMIC_BLACKLIST
/// ipset (with the configured timeout; `blacklist!` with none).
fn blacklist(d: &Dyn, permanent: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let _m = d.lock()?;
    // check_arguments: there is one
    let first = args[0];
    check_address(d.rep.family(), first, true)?;
    let Some(set) = &d.dbl.ipset else {
        return Err(CliError::fatal(format!("The blacklist command is not supported in the current {} configuration", d.product())));
    };
    let ipset = d.ipset()?;
    let mut v = vec!["-A", set.as_str()];
    v.extend(args);
    // `timeout $g_dbltimeout` unless the arguments give one; without a
    // timeout= option in DYNAMIC_BLACKLIST no timeout is given, and the set's
    // default applies
    if permanent {
        v.extend(["timeout", "0"]);
    } else if !format!("{}\n", args.join(" ")).contains(" timeout ") && !d.dbl.timeout.is_empty() {
        v.extend(["timeout", d.dbl.timeout.as_str()]);
    }
    v.push("-exist");
    if d.prog(out, &ipset, &v, false) != 0 {
        d.error_message(&format!("ERROR: Address {} not blacklisted", first));
        return Ok(status::FAILURE);
    }
    d.progress2(out, &format!("{} Blacklisted", first));
    if d.dbl.log {
        d.mylogger("daemon.info", &format!("{}: {} Blacklisted", d.product(), first));
    }
    if let Some(disc) = d.dbl.disconnect {
        disconnect(d, "-s", "src", first, out);
        if disc == "src-dst" {
            disconnect(d, "-d", "dst", first, out);
        }
    }
    Ok(0)
}

/// Delete the connections of a blacklisted address (`conntrack -D`) and
/// report as blacklist_command does.
fn disconnect(d: &Dyn, flag: &str, word: &str, addr: &str, out: &mut Output) {
    let msg = match d.rep.which("conntrack") {
        Some(c) => match d.sys().run(&c, &["-D", flag, addr]) {
            Ok(o) => format!("{}{}", o.stdout, o.stderr),
            Err(e) => format!("conntrack: {}\n", e),
        },
        None => "conntrack: not found\n".to_string(),
    };
    let msg = msg.trim_end_matches('\n');
    if msg.is_empty() || d.rep.cc.verbosity <= 0 {
        return;
    }
    // awk '/have been deleted/ { sub(/^.*: /, ""); sub(/ /, " src "); }; { print; }'
    let edit = |l: &str| -> String {
        let l = l.rfind(": ").map(|i| &l[i + 2..]).unwrap_or(l);
        l.replacen(' ', &format!(" {} ", word), 1)
    };
    if d.rep.cc.verbosity > 1 {
        for l in msg.lines() {
            out.line(&if l.contains("have been deleted") { edit(l) } else { l.to_string() });
        }
    } else {
        out.line(&edit(msg.lines().next().unwrap_or("")));
    }
}

/// `allow <address> ...`: remove dynamic blacklist entries (chain and
/// ipset forms).
fn allow(d: &Dyn, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let ipset = match &d.dbl.ipset {
        Some(_) => Some(d.ipset()?),
        None => None,
    };
    let dynexists = d.chain_exists("dynamic");
    if !dynexists && ipset.is_none() {
        if !d.started() {
            d.error_message(&format!("ERROR: {} is not started", d.product()));
            return Ok(status::FAILURE);
        }
        return Err(CliError::fatal(format!("Dynamic blacklisting is not enabled in the current {} configuration", d.product())));
    }
    let _m = d.lock()?;
    let (mut which, mut range) = ("-s", "--src-range");
    for &a in args {
        match a {
            "from" => {
                (which, range) = ("-s", "--src-range");
                continue;
            }
            "to" => {
                (which, range) = ("-d", "--dst-range");
                continue;
            }
            _ => {}
        }
        check_address(d.rep.family(), a, true)?;
        let mut allowed = false;
        if let (Some(ipset), Some(set)) = (&ipset, &d.dbl.ipset) {
            if d.qt_prog(ipset, &["-D", set, a]) {
                allowed = true;
                if d.dbl.log {
                    d.mylogger("daemon.info", &format!("{}: {} Allowed", d.product(), a));
                }
            }
        }
        if dynexists {
            let spec: Vec<&str> = if a.contains('-') { vec!["-m", "iprange", range, a] } else { vec![which, a] };
            // the first deletion that succeeds (`qt ... || qt ...`)
            for target in ["reject", "DROP", "logdrop", "logreject"] {
                let mut v = vec!["-D", "dynamic"];
                v.extend(&spec);
                v.extend(["-j", target]);
                if d.qt(&v) {
                    allowed = true;
                    break;
                }
            }
        }
        if allowed {
            d.progress2(out, &format!("{} Allowed", a));
        } else {
            d.error_message(&format!("WARNING: {} already allowed (not dynamically blacklisted)", a));
        }
    }
    Ok(0)
}

/// Is `s` a temporary open number (`[1-9]|[1-9][0-9]|[1-9][0-9][0-9]*`)?
fn is_open_number(s: &str) -> bool {
    let b = s.as_bytes();
    let d = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let first = b.first().is_some_and(|c| (b'1'..=b'9').contains(c));
    first && (b.len() == 1 || (b.len() == 2 && d(1)) || (b.len() >= 3 && d(1) && d(2)))
}

/// The rule of `open`/`close <source> <dest> [proto [port]]` (the
/// arguments after `-I`/`-D`) and its description.
pub fn open_rule(args: &[&str], family: Family) -> Result<(Vec<String>, String), CliError> {
    for a in &args[..2] {
        if *a != "all" {
            check_address(family, a, false).map_err(|e| CliError::usage(e.msg))?;
        }
    }
    if let Some(p) = args.get(2) {
        check_open_word("protocol", p, &[])?;
    }
    if let Some(p) = args.get(3) {
        check_open_word("port", p, &[',', ':', '/'])?;
    }
    let mut cmd: Vec<String> = vec!["dynamic".into()];
    if args[0] != "all" {
        cmd.extend(["-s".into(), args[0].into()]);
    }
    if args[1] != "all" {
        cmd.extend(["-d".into(), args[1].into()]);
    }
    let mut desc = format!("from {} to {}", args[0], args[1]);
    let mut icmptype: Option<&str> = None;
    if let Some(&p) = args.get(2) {
        let proto = if p == "icmp" && family == Family::Ipv6 { "58" } else { p };
        cmd.extend(["-p".into(), proto.into()]);
        desc.push_str(&if starts_with_digit(p) { format!(" protocol {}", p) } else { format!(" {}", p) });
        // protocol 1 is ICMP
        icmptype = match family {
            Family::Ipv4 if proto == "1" || proto == "icmp" => Some("--icmp-type"),
            Family::Ipv6 if proto == "58" || proto == "ipv6-icmp" => Some("--icmpv6-type"),
            _ => None,
        };
    }
    if let Some(&port) = args.get(3) {
        if let Some(t) = icmptype {
            if port.contains(',') {
                return Err(CliError::usage("Only a single ICMP type may be specified"));
            }
            desc.push_str(&if starts_with_digit(port) { format!(" type {}", port) } else { format!(" {}", port) });
            cmd.extend([t.into(), port.into()]);
        } else {
            if port.contains(',') {
                cmd.extend(["-m".into(), "multiport".into(), "--dports".into(), port.into()]);
            } else {
                cmd.extend(["--dport".into(), port.into()]);
            }
            desc.push_str(&if starts_with_digit(port) && port.ends_with(',') {
                format!(" ports {}", port)
            } else if starts_with_digit(port) {
                format!(" port {}", port)
            } else {
                format!(" {}", port)
            });
        }
    }
    cmd.extend(["-j".into(), "ACCEPT".into()]);
    Ok((cmd, desc))
}

/// `open <source> <dest> [proto [port]]`, `close` with the same arguments
/// or `close <number>`.
fn open_close(d: &Dyn, command: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    // check_arguments has checked the number of arguments
    // open_close_setup: the lock, then the checks
    let setup = || -> Result<Option<super::lock::Mutex>, CliError> {
        let m = d.lock()?;
        if !d.started() {
            return Err(CliError::fatal(format!("The {} command requires the firewall to be running", command)));
        }
        if !d.chain_exists("dynamic") {
            return Err(CliError::fatal(format!("The {} command requires DYNAMIC_BLACKLIST=Yes in the running configuration", command)));
        }
        Ok(m)
    };
    if args.len() == 1 {
        let n = args[0];
        let _m = setup()?;
        // `$g_tool -L dynamic --line-numbers | grep -q "^$1 .* ACCEPT "`
        // (with -n: no name lookups; the columns are the same)
        let listing = d.sys().run(&d.rep.cc.iptables, &["-L", "dynamic", "-n", "--line-numbers"]).map(|o| o.stdout).unwrap_or_default();
        let prefix = format!("{} ", n);
        let found = listing.lines().any(|l| l.strip_prefix(&prefix).is_some_and(|r| r.contains(" ACCEPT ")));
        if !found {
            return Err(CliError::fatal(format!("{} is not a valid temporary open number", n)));
        }
        if d.tool(out, &["-D", "dynamic", n], false) == 0 {
            out.line(&format!("Temporary open #{} closed", n));
            return Ok(0);
        }
        return Ok(status::FAILURE);
    }
    let (rule, desc) = open_rule(args, d.rep.family())?;
    let _m = setup()?;
    let rule: Vec<&str> = rule.iter().map(String::as_str).collect();
    if command == "open" {
        let mut v = vec!["-I"];
        v.extend(&rule);
        if d.tool(out, &v, false) == 0 {
            out.line(&format!("Firewall dynamically opened for connections {}", desc));
            return Ok(0);
        }
        return Ok(status::FAILURE);
    }
    let mut v = vec!["-D"];
    v.extend(&rule);
    if d.tool(out, &v, true) == 0 {
        out.line(&format!("Firewall dynamically closed for connections {} (may still be permitted by rules/policies)", desc));
        return Ok(0);
    }
    Err(CliError::fatal(format!("Connections {} are not currently opened", desc)))
}

/// One host of add/delete: the interface and the member.
struct HostEntry {
    interface: String,
    host: String,
}

/// The hosts of add/delete: of a zone (`<iface>[:<hosts>] ... <zone>`),
/// each with the set of its interface, or of a set named on the command
/// line (`<ipset> <hosts> ...`).
enum ZoneHosts {
    Zone { zone: String, entries: Vec<(String, HostEntry)> },
    Set { set: String, hosts: Vec<String> },
}

impl ZoneHosts {
    /// Check every host: an address, a network or a range of `family`.
    /// There must be at least one.
    fn check(&self, family: Family) -> Result<(), CliError> {
        match self {
            ZoneHosts::Zone { entries, .. } if entries.is_empty() => Err(CliError::fatal("Missing host list")),
            ZoneHosts::Set { hosts, .. } if hosts.is_empty() => Err(CliError::fatal("Missing host list")),
            ZoneHosts::Zone { entries, .. } => entries.iter().try_for_each(|(_, e)| check_address(family, &e.host, true)),
            // IPv6 `<interface>|<hosts> <zone>` whose hosts have no colon
            // reads as `<set> <hosts>`: the error names the hosts after the
            // `|`, which are the ones that are wrong
            ZoneHosts::Set { set, hosts } => hosts.iter().try_for_each(|h| check_address(family, h, true)).map_err(|e| match set.split_once('|') {
                Some((_, written)) if family == Family::Ipv6 => written.split(',').filter(|h| !h.is_empty()).find_map(|h| check_address(family, h, true).err()).unwrap_or(e),
                _ => e,
            }),
        }
    }
}

/// Read the arguments of add/delete. A host list with white space in it
/// is refused.
fn zone_hosts(d: &Dyn, args: &[&str]) -> Result<ZoneHosts, CliError> {
    let v4 = d.v4();
    let mut warn = |w: String| d.err(&w);
    let mut hostlist: Vec<String> = Vec::new();
    let n = args.len();
    let lists = if args.first().is_some_and(|a| a.contains(':')) { &args[..n - 1] } else { args.get(1..).unwrap_or_default() };
    if let Some(a) = lists.iter().find(|a| a.contains(char::is_whitespace)) {
        return Err(CliError::fatal(format!("Invalid host list \"{}\": white space is not allowed", super::shown(a))));
    }
    if args.first().is_some_and(|a| a.contains(':')) {
        if n == 1 {
            return Err(CliError::fatal("Missing zone"));
        }
        for a in &args[..n - 1] {
            let sep = if v4 { ':' } else { '|' };
            let (interface, host) = match a.split_once(sep) {
                Some((i, h)) => (i, h),
                None => (*a, ""),
            };
            if host.is_empty() {
                hostlist.push(format!("{}:{}", interface, if v4 { "0.0.0.0/0" } else { "::/0" }));
            } else {
                for h in separate_list(host, &mut warn) {
                    hostlist.push(format!("{}:{}", interface, h));
                }
            }
        }
        if let Some(zone) = args.last().filter(|z| !z.is_empty()) {
            let entries = hostlist
                .iter()
                .map(|h| {
                    // IPv4: the interface is everything before the last
                    // colon, IPv6 before the first; the host follows the
                    // first colon
                    let interface = if v4 { h.rsplit_once(':').map(|x| x.0) } else { h.split_once(':').map(|x| x.0) }.unwrap_or(h).to_string();
                    let host = h.split_once(':').map(|x| x.1).unwrap_or(h).to_string();
                    let set = if v4 { format!("{}_{}", zone, interface) } else { format!("6_{}_{}", zone, interface) }.replace('.', "_");
                    (set, HostEntry { interface, host })
                })
                .collect();
            return Ok(ZoneHosts::Zone { zone: zone.to_string(), entries });
        }
        return Ok(ZoneHosts::Set { set: String::new(), hosts: hostlist });
    }
    let set = args.first().map(|s| s.to_string()).unwrap_or_default();
    for a in args.iter().skip(1) {
        hostlist.extend(separate_list(a, &mut warn));
    }
    Ok(ZoneHosts::Set { set, hosts: hostlist })
}

/// `add`/`delete <iface>[:<hosts>] ... <zone>` or `<ipset> <hosts> ...`:
/// change the members of a dynamic zone's ipset.
fn add_delete(d: &Dyn, add: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if !d.started() {
        return Err(CliError::fatal(format!("{} Not Started", d.product())));
    }
    // determine_ipset_version: only the IPSET lookup matters here
    let ipset_prog = d.ipset()?;
    let hosts = zone_hosts(d, args)?;
    hosts.check(d.rep.family())?;
    let (verb, prep) = if add { ("-A", "added to") } else { ("-D", "deleted from") };
    match hosts {
        ZoneHosts::Zone { zone, entries } => {
            for (set, e) in entries {
                let list: &[&str] = if add { &["-L", &set] } else { &["-L", &set, "-n"] };
                if !d.qt_prog(&ipset_prog, list) {
                    return Err(CliError::fatal(format!("Zone {}, interface {} does not have a dynamic host list", zone, e.interface)));
                }
                if d.prog(out, &ipset_prog, &[verb, &set, &e.host], false) == 0 {
                    if add {
                        out.line(&format!("Host {}:{} added to zone {}", e.interface, e.host, zone));
                    } else {
                        out.line(&format!("Host {} deleted from zone {}", e.host, zone));
                    }
                } else if add {
                    return Err(CliError::fatal(format!("Unable to add {}:{} to zone {}", e.interface, e.host, zone)));
                } else {
                    d.error_message(&format!("WARNING: Unable to delete host {} from zone {}", e.host, zone));
                }
            }
        }
        ZoneHosts::Set { set: set_name, hosts: hostlist } => {
            // `qt $IPSET -L $ipset`: an empty name is no argument at all
            let mut list: Vec<&str> = vec!["-L"];
            if !set_name.is_empty() {
                list.push(&set_name);
            }
            if !add {
                list.push("-n");
            }
            if !d.qt_prog(&ipset_prog, &list) {
                return Err(CliError::fatal(format!("Zone {} is not dynamic", set_name)));
            }
            for h in &hostlist {
                if d.prog(out, &ipset_prog, &[verb, &set_name, h], false) == 0 {
                    out.line(&format!("Host {} {} zone {}", h, prep, set_name));
                } else if add {
                    return Err(CliError::fatal(format!("Unable to add {} to zone {}", h, set_name)));
                } else {
                    d.error_message(&format!("WARNING: Unable to delete host {} from zone {}", h, set_name));
                }
            }
        }
    }
    Ok(0)
}

/// `iptrace`/`noiptrace <iptables match>`: TRACE rules in the raw table's
/// PREROUTING and OUTPUT chains.
fn iptrace(d: &Dyn, on: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if !d.started() {
        return Err(CliError::fatal(format!("{} is not started", d.product())));
    }
    let op = if on { "-A" } else { "-D" };
    let mut status = 0;
    for chain in ["PREROUTING", "OUTPUT"] {
        let mut v = vec!["-t", "raw", op, chain];
        v.extend(args);
        v.extend(["-j", "TRACE"]);
        let st = d.tool(out, &v, false);
        if status == 0 {
            status = st;
        }
    }
    Ok(super::own_status(status))
}

#[path = "dynamic_nft.rs"]
mod nft;

#[cfg(test)]
#[path = "dynamic_tests.rs"]
mod tests;
