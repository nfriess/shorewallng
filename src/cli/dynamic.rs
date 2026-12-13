// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The dynamic commands (plan 5.3, phase 13): drop, logdrop, reject,
//! logreject, blacklist[!] and allow (DYNAMIC_BLACKLIST in its chain form,
//! the `dynamic` chain, and its ipset form, an ipset with a timeout),
//! open/close (ACCEPT rules at the top of the `dynamic` chain), add/delete
//! (the ipsets of dynamic zones) and iptrace/noiptrace (raw-table TRACE).
//!
//! Perl/shell: lib.cli shorewall_cli (the per-command preambles), block,
//! drop_command, logdrop_command, reject_command, blacklist_command,
//! allow_command, open_close_command, add_command, delete_command,
//! separate_list, determine_ipset_version, iptrace_command,
//! noiptrace_command, setup_dbl, and lib.cli-std std_get_config (which calls
//! setup_dbl for blacklist, allow, drop, logdrop and reject).
//!
//! Every tool runs through [`System`] (via [`Rep`]), so the unit tests use
//! [`crate::system::FakeSystem`]. Exit statuses are the shell CLI's,
//! including its quirks: drop, logdrop, reject, logreject, allow and
//! blacklist exit 0 even when a rule or set member could not be changed
//! (the shell's last command is mutex_off); open/close exit 2 when iptables
//! fails; iptrace/noiptrace exit with the status of the last iptables run.

use super::env::{get_config, CliEnv};
use super::lifecycle::{mutex_on, product_is_started, timestamp};
use super::report::Rep;
use super::{only_root, CliError, Globals, Output};
use crate::family::Family;
use crate::system::System;
use std::cell::RefCell;

/// The commands of this module.
pub const COMMANDS: &[&str] = &["drop", "logdrop", "reject", "logreject", "blacklist", "blacklist!", "allow", "open", "close", "add", "delete", "iptrace", "noiptrace"];

/// DYNAMIC_BLACKLIST as the CLI sees it (lib.cli setup_dbl).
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

/// Parse DYNAMIC_BLACKLIST as lib.cli setup_dbl does. `have_conntrack`
/// says whether conntrack is in PATH (needed by `disconnect`).
// Perl/shell: lib.cli setup_dbl
pub fn parse_dbl(value: &str, family: Family, have_conntrack: bool) -> Result<Dbl, CliError> {
    let invalid = || CliError::fatal(format!("Invalid value ({}) for DYNAMIC_BLACKLIST", value));
    let mut d = Dbl::default();
    let mut v = value.to_string();
    if v.contains(':') && v.ends_with(',') {
        return Err(invalid());
    }
    if v.starts_with("ipset") {
        if v.contains(",disconnect") {
            if !have_conntrack {
                return Err(CliError::fatal("The 'disconnect' option requires that the conntrack utility be installed"));
            }
            d.disconnect = Some("src");
            v = v.replacen(",disconnect", "", 1);
        }
        if v.contains(",src-dst") {
            v = v.replacen(",src-dst", "", 1);
            if d.disconnect.is_some() {
                d.disconnect = Some("src-dst");
            }
        }
        if v.contains(",log") {
            v = v.replacen(",log", "", 1);
            d.log = true;
        }
        if v.contains(",noupdate") {
            v = v.replacen(",noupdate", "", 1);
        }
        if v.contains(",timeout") {
            if let Some(t) = v.split(',').find_map(|f| f.strip_prefix("timeout=")) {
                d.timeout = t.split(':').next().unwrap_or("").to_string();
            }
            let re = regex_lite::Regex::new(r",timeout=[0-9]+").unwrap();
            v = re.replace(&v, "").into_owned();
        }
    }
    let name_after = |prefix: &str| -> Option<String> {
        let rest = v.strip_prefix(prefix)?;
        rest.starts_with(|c: char| c.is_ascii_alphabetic()).then(|| rest.split(':').next().unwrap_or("").to_string())
    };
    d.ipset = match v.as_str() {
        "" | "No" | "no" | "Yes" | "yes" => None,
        "ipset" | "ipset-only" => Some(format!("SW_DBL{}", family.number())),
        x if x.starts_with("ipset::") || x.starts_with("ipset-only::") => Some(format!("SW_DBL{}", family.number())),
        _ => Some(name_after("ipset:").or_else(|| name_after("ipset-only:")).ok_or_else(invalid)?),
    };
    Ok(d)
}

/// lib.cli separate_list: a comma-separated list as words (square
/// brackets enclose lists that stay together). Warnings go to `warn`.
// Perl/shell: lib.cli separate_list
pub fn separate_list(list: &str, warn: &mut dyn FnMut(String)) -> Vec<String> {
    separate_list1(list, warn).split_whitespace().map(str::to_string).collect()
}

fn separate_list1(list: &str, warn: &mut dyn FnMut(String)) -> String {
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
            let mut sep = |s: &str| separate_list1(&s.split_whitespace().collect::<Vec<_>>().join(" "), warn);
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

    /// lib.core progress_message2.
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
        match self.sys().run(prog, args) {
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

    /// lib.common chain_exists (filter table), retried while the xtables
    /// lock is busy (status 4) as qt1 does.
    fn chain_exists(&self, chain: &str) -> bool {
        for _ in 0..100 {
            match self.sys().run(&self.rep.cc.iptables, &["-t", "filter", "-L", chain, "-n"]) {
                Ok(o) if o.status == 4 => std::thread::sleep(std::time::Duration::from_millis(100)),
                Ok(o) => return o.status == 0,
                Err(_) => return false,
            }
        }
        false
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
            if !is_executable(v) {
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

fn is_executable(p: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// Run a dynamic command; `args` excludes the command word. Returns the
/// exit status.
// Perl/shell: lib.cli shorewall_cli (drop ... noiptrace)
pub fn run(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System, out: &mut Output) -> Result<u8, CliError> {
    only_root(sys, command)?;
    let env = CliEnv::new(family, g)?;
    let cc = get_config(&env, g, sys, false)?;
    let rep = Rep::new(&env, &cc, g, sys);
    // lib.cli-std std_get_config: setup_dbl for these commands only
    let dbl = if matches!(command, "blacklist" | "blacklist!" | "allow" | "drop" | "logdrop" | "reject") {
        parse_dbl(cc.conf.get("DYNAMIC_BLACKLIST").unwrap_or(""), family, rep.which("conntrack").is_some())?
    } else {
        Dbl::default()
    };
    let d = Dyn { rep, dbl, errs: RefCell::new(Vec::new()) };
    dispatch(&d, command, args, out)
}

fn dispatch(d: &Dyn, command: &str, args: &[String], out: &mut Output) -> Result<u8, CliError> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match command {
        "drop" | "logdrop" | "reject" | "logreject" => {
            if args.is_empty() {
                return Err(CliError::fatal("Missing argument"));
            }
            block_command(d, command, &args, out)
        }
        "blacklist" | "blacklist!" => blacklist(d, command == "blacklist!", &args, out),
        "allow" => {
            if args.is_empty() {
                return Err(CliError::fatal("Missing argument"));
            }
            allow(d, &args, out)
        }
        "open" | "close" => open_close(d, command, &args, out),
        "add" => add_delete(d, true, &args, out),
        "delete" => add_delete(d, false, &args, out),
        "iptrace" | "noiptrace" => iptrace(d, command == "iptrace", &args, out),
        _ => unreachable!("not a dynamic command: {}", command),
    }
}

/// drop_command, logdrop_command, reject_command (also logreject).
// Perl/shell: lib.cli drop_command, logdrop_command, reject_command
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
        return Ok(2);
    }
    let _m = d.lock()?;
    block(d, chain, finished, args, out)
}

/// lib.cli block: replace any dynamic rule for each address with one that
/// jumps to `chain`.
// Perl/shell: lib.cli block
fn block(d: &Dyn, chain: &str, finished: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if !d.chain_exists("dynamic") {
        d.err(&format!("Dynamic blacklisting is not enabled in the current {} configuration", d.product()));
        return Ok(2);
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
            break;
        }
        out.line(&format!("{} {}", a, finished));
    }
    Ok(0)
}

/// `blacklist[!] <address> [option ...]`: add to the DYNAMIC_BLACKLIST
/// ipset (with the configured timeout; `blacklist!` with none).
// Perl/shell: lib.cli blacklist_command
fn blacklist(d: &Dyn, permanent: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let _m = d.lock()?;
    let Some(first) = args.first() else { return Err(CliError::fatal("Missing address")) };
    let Some(set) = &d.dbl.ipset else {
        return Err(CliError::fatal(format!("The blacklist command is not supported in the current {} configuration", d.product())));
    };
    let ipset = d.ipset()?;
    let mut v = vec!["-A", set.as_str()];
    v.extend(args);
    // `timeout $g_dbltimeout` unless the arguments give one; 5.2.9 passes
    // a bare `timeout` when DYNAMIC_BLACKLIST has no timeout= option (an
    // ipset syntax error); shorewallng then leaves the set's default
    if permanent {
        v.extend(["timeout", "0"]);
    } else if !format!("{}\n", args.join(" ")).contains(" timeout ") && !d.dbl.timeout.is_empty() {
        v.extend(["timeout", d.dbl.timeout.as_str()]);
    }
    v.push("-exist");
    if d.prog(out, &ipset, &v, false) != 0 {
        d.error_message(&format!("ERROR: Address {} not blacklisted", first));
        return Ok(0);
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
// Perl/shell: lib.cli allow_command
fn allow(d: &Dyn, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let ipset = match &d.dbl.ipset {
        Some(_) => Some(d.ipset()?),
        None => None,
    };
    let dynexists = d.chain_exists("dynamic");
    if !dynexists && ipset.is_none() {
        if !d.started() {
            d.error_message(&format!("ERROR: {} is not started", d.product()));
            return Ok(2);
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
// Perl/shell: lib.cli open_close_command
pub fn open_rule(args: &[&str], family: Family) -> Result<(Vec<String>, String), CliError> {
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
        // 5.2.9 tests IPv4 `$proto = 6` (TCP) here; protocol 1 is ICMP
        icmptype = match family {
            Family::Ipv4 if proto == "1" || proto == "icmp" => Some("--icmp-type"),
            Family::Ipv6 if proto == "58" || proto == "ipv6-icmp" => Some("--icmpv6-type"),
            _ => None,
        };
    }
    if let Some(&port) = args.get(3) {
        if let Some(t) = icmptype {
            if port.contains(',') {
                return Err(CliError::fatal("Only a single ICMP type may be specified"));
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
// Perl/shell: lib.cli open_close_command
fn open_close(d: &Dyn, command: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if args.len() > 4 {
        return Err(CliError::fatal("Too many parameters"));
    }
    if args.len() < if command == "open" { 2 } else { 1 } {
        return Err(CliError::fatal("Too few parameters"));
    }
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
        if !is_open_number(n) {
            return Err(CliError::fatal(format!("{} is not a valid temporary open number", n)));
        }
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
        return Ok(2);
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
        return Ok(2);
    }
    let mut v = vec!["-D"];
    v.extend(&rule);
    if d.tool(out, &v, true) == 0 {
        out.line(&format!("Firewall dynamically closed for connections {} (may still be permitted by rules/policies)", desc));
        return Ok(0);
    }
    Err(CliError::fatal(format!("Connections {} are not currently opened", desc)))
}

/// One host of add/delete: the ipset (or the zone's set) and the member.
struct HostEntry {
    interface: String,
    host: String,
}

/// `add`/`delete <iface>[:<hosts>] ... <zone>` or `<ipset> <hosts> ...`:
/// change the members of a dynamic zone's ipset.
// Perl/shell: lib.cli add_command, delete_command
fn add_delete(d: &Dyn, add: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    if !d.started() {
        return Err(CliError::fatal(format!("{} Not Started", d.product())));
    }
    // determine_ipset_version: only the IPSET lookup matters here
    let ipset_prog = d.ipset()?;
    let v4 = d.v4();
    let mut warn = |w: String| d.err(&w);
    let mut hostlist: Vec<String> = Vec::new();
    let zone: Option<&str>;
    let mut set_name = String::new();
    if args.first().is_some_and(|a| a.contains(':')) {
        let n = args.len();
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
        zone = args.last().copied();
    } else {
        if let Some(s) = args.first() {
            set_name = s.to_string();
        }
        for a in args.iter().skip(1) {
            hostlist.extend(separate_list(a, &mut warn));
        }
        zone = None;
    }
    let (verb, prep) = if add { ("-A", "added to") } else { ("-D", "deleted from") };
    match zone.filter(|z| !z.is_empty()) {
        Some(zone) => {
            let entries: Vec<HostEntry> = hostlist
                .iter()
                .map(|h| {
                    // IPv4: the interface is everything before the last
                    // colon, IPv6 before the first; the host follows the
                    // first colon
                    let interface = if v4 { h.rsplit_once(':').map(|x| x.0) } else { h.split_once(':').map(|x| x.0) }.unwrap_or(h).to_string();
                    let host = h.split_once(':').map(|x| x.1).unwrap_or(h).to_string();
                    HostEntry { interface, host }
                })
                .collect();
            for e in entries {
                let set = if v4 { format!("{}_{}", zone, e.interface) } else { format!("6_{}_{}", zone, e.interface) }.replace('.', "_");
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
        None => {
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
// Perl/shell: lib.cli iptrace_command, noiptrace_command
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
        status = d.tool(out, &v, false);
    }
    Ok(status.clamp(0, 255) as u8)
}

#[cfg(test)]
#[path = "dynamic_tests.rs"]
mod tests;
