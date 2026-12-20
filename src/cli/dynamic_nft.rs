// SPDX-License-Identifier: GPL-2.0-or-later
//! The dynamic commands with BACKEND=nftables: what they do in
//! shorewallng's nftables table where the iptables back end runs iptables
//! and ipset.
//!
//! * drop, logdrop, reject, logreject (the chain form of
//!   DYNAMIC_BLACKLIST) add a rule to the dynamic blacklist chain
//!   (`.kdynamic`), after deleting the rules of the chain for the same
//!   address; allow deletes one. blacklist and allow (the set form) add an
//!   element to, or delete one from, the dynamic blacklist set.
//! * open inserts a rule that accepts at the top of the dynamic chain;
//!   close deletes it, by the same arguments or by its handle, the number
//!   that `show opens` lists.
//! * add and delete change the elements of a dynamic zone's set.
//! * iptrace adds a rule that sets `meta nftrace` to the raw PREROUTING and
//!   OUTPUT chains (adding the chains when the table has none);
//!   `nft monitor trace` shows the traced packets. noiptrace deletes it.
//!
//! The rules are written from iptables rule text as the compiler writes
//! the rules of a configuration
//! ([`crate::backend::nftables::command::rule_body`]). A rule is found by
//! comparing the rules of the chain, as nft lists them in JSON, with the
//! rule wanted as nft itself writes it: the wanted rule is added to a chain
//! of its own ([`SCRATCH_CHAIN`], which no rule jumps to), read back, and
//! that chain is deleted, so that addresses, ports and protocols compare as
//! nft writes them whatever their spelling. Rules are deleted by handle.
//!
//! The dynamic blacklist chain's rules and the elements of the sets stay
//! over `reload`, `restart` and `stop`/`start` (the script carries them);
//! the rules of `open` stay only until the next load or stop, as with the
//! iptables back end.

use super::{disconnect, open_rule, zone_hosts, Dyn, ZoneHosts};
use crate::backend::nftables::command::rule_body;
use crate::backend::nftables::json::Json;
use crate::backend::nftables::listing::{RuleItem, SetItem};
use crate::backend::nftables::names::{chain_name, set_name};
use crate::backend::nftables::{base_chain, family_name, TABLE};
use crate::chains::Table;
use crate::cli::nft::{program, setting};
use crate::cli::{own_status, status, CliError, Output};

/// The chain of the table that the commands add the rule they look for
/// to, to read it as nft writes it. No chain of a configuration has this
/// name (a `/` is escaped in a filter chain's name).
pub const SCRATCH_CHAIN: &str = "cli/rule";

/// The filter chains that the rules of the dynamic blacklist jump to, by
/// their iptables names, with DROP: the order in which allow takes them.
const BLOCK_TARGETS: [&str; 4] = ["reject", "DROP", "logdrop", "logreject"];

/// nft, with the family of the table.
struct Nft<'a> {
    d: &'a Dyn<'a>,
    prog: String,
    family: &'static str,
}

impl<'a> Nft<'a> {
    fn new(d: &'a Dyn<'a>) -> Result<Nft<'a>, CliError> {
        let prog = program(&d.rep).ok_or_else(|| CliError::fatal(format!("{}: not found", setting(&d.rep))))?;
        Ok(Nft { d, prog, family: family_name(d.rep.family()) })
    }

    /// Run nft with the commands `cmds` (one transaction). Its standard
    /// output goes to `out`, its errors to standard error unless `quiet`.
    /// Returns its exit status.
    fn exec(&self, out: &mut Output, cmds: &str, quiet: bool) -> i32 {
        self.d.prog(out, &self.prog, &[cmds], quiet)
    }

    /// `<family> shorewallng <name>`: an object of the table.
    fn of(&self, name: &str) -> String {
        format!("{} {} {}", self.family, TABLE, name)
    }

    fn chain_exists(&self, chain: &str) -> bool {
        self.d.qt_prog(&self.prog, &["list", "chain", self.family, TABLE, chain])
    }

    /// The rules of a chain of the table, as nft lists them.
    fn rules(&self, chain: &str) -> Result<Vec<RuleItem>, String> {
        let l = crate::cli::nft::json(&self.d.rep, &self.prog, &["list", "chain", self.family, TABLE, chain])?;
        Ok(l.rules(self.family, TABLE).filter(|r| r.chain == chain).cloned().collect())
    }

    /// A set of the table, by its name in the table.
    fn set(&self, name: &str) -> Option<SetItem> {
        let l = crate::cli::nft::json(&self.d.rep, &self.prog, &["list", "set", self.family, TABLE, name]).ok()?;
        let found = l.sets(self.family, TABLE).find(|s| s.name == name).cloned();
        found
    }

    /// The rule `body` as nft writes it (without its counter), or nft's
    /// message when it refuses the rule.
    fn canonical(&self, body: &str) -> Result<Vec<Json>, String> {
        let c = self.of(SCRATCH_CHAIN);
        let r = self.d.sys().run(&self.prog, &[&format!("add chain {c}; flush chain {c}; add rule {c} {body}")]);
        match r {
            Ok(o) if o.status == 0 => {}
            Ok(o) => return Err(o.stderr.trim_end().to_string()),
            Err(e) => return Err(format!("{}: {}", self.prog, e)),
        }
        let rules = self.rules(SCRATCH_CHAIN);
        self.d.qt_prog(&self.prog, &[&format!("flush chain {c}; delete chain {c}")]);
        let rules = rules?;
        let rule = rules.first().ok_or_else(|| format!("{}: the rule was not added", self.prog))?;
        Ok(rule.uncounted().into_iter().cloned().collect())
    }
}

/// Run the dynamic command `command` with BACKEND=nftables.
pub(super) fn dispatch(d: &Dyn, command: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let n = Nft::new(d)?;
    match command {
        "drop" | "logdrop" | "reject" | "logreject" => block_command(&n, command, args, out),
        "blacklist" | "blacklist!" => blacklist(&n, command == "blacklist!", args, out),
        "allow" => allow(&n, args, out),
        "open" | "close" => open_close(&n, command, args, out),
        "add" => add_delete(&n, true, args, out),
        "delete" => add_delete(&n, false, args, out),
        "iptrace" | "noiptrace" => iptrace(&n, command == "iptrace", args, out),
        _ => unreachable!("not a dynamic command: {}", command),
    }
}

/// The dynamic blacklist chain's name in the table.
fn dynamic_chain() -> String {
    chain_name(Table::Filter, "dynamic")
}

/// The match of an address argument of the blacklist commands, as iptables
/// text: `-s <address>`, or a range with `-m iprange`.
fn address_match(a: &str, to: bool) -> String {
    match (a.contains('-'), to) {
        (true, false) => format!("-m iprange --src-range {}", a),
        (true, true) => format!("-m iprange --dst-range {}", a),
        (false, false) => format!("-s {}", a),
        (false, true) => format!("-d {}", a),
    }
}

/// A rule body of the dynamic blacklist chain, or the error as a message.
fn dynamic_body(n: &Nft, text: &str) -> Result<String, String> {
    rule_body(n.d.rep.family(), Table::Filter, text, &["reject", "logdrop", "logreject", "dynamic"])
}

/// The verdict of a rule of the dynamic blacklist chain, as the iptables
/// name of its target (`DROP`, `reject`, ...), when it is one of those of
/// the blacklist commands.
fn block_target(v: &Json) -> Option<&'static str> {
    if v.get("drop").is_some() {
        return Some("DROP");
    }
    let to = v.get("jump").and_then(|j| j.str_of("target"))?;
    BLOCK_TARGETS.iter().copied().find(|t| *t != "DROP" && chain_name(Table::Filter, t) == to)
}

/// The rules of the dynamic chain that test `matches` (as nft writes
/// them) and nothing else, and jump to a blacklist target: each handle
/// with the target.
fn blocking_rules(rules: &[RuleItem], matches: &[Json]) -> Vec<(u64, &'static str)> {
    rules
        .iter()
        .filter_map(|r| {
            let s = r.uncounted();
            let (verdict, rest) = s.split_last()?;
            let same = rest.len() == matches.len() && rest.iter().zip(matches).all(|(a, b)| *a == b);
            if !same {
                return None;
            }
            Some((r.handle?, block_target(verdict)?))
        })
        .collect()
}

/// drop, logdrop, reject, logreject.
// Perl/shell: lib.cli drop_command, logdrop_command, reject_command, block
fn block_command(n: &Nft, command: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let d = n.d;
    if !d.started() {
        return Err(CliError::fatal(format!("{} is not started", d.product())));
    }
    let (target, finished) = match command {
        "drop" => ("DROP", "Dropped"),
        "logdrop" => ("logdrop", "Dropped"),
        "reject" => ("reject", "Rejected"),
        _ => ("logreject", "Rejected"),
    };
    let dynamic = dynamic_chain();
    if matches!(command, "drop" | "logdrop") && !n.chain_exists(&dynamic) {
        out.line(&format!("Dynamic blacklisting is not supported in the current {} configuration", d.product()));
        return Ok(status::FAILURE);
    }
    let _m = d.lock()?;
    if !n.chain_exists(&dynamic) {
        d.err(&format!("Dynamic blacklisting is not enabled in the current {} configuration", d.product()));
        return Ok(status::FAILURE);
    }
    let mut to = false;
    for &a in args {
        match a {
            "from" => {
                to = false;
                continue;
            }
            "to" => {
                to = true;
                continue;
            }
            _ => {}
        }
        let spec = address_match(a, to);
        let (body, matches) = match dynamic_body(n, &format!("{} -j {}", spec, target)).and_then(|b| Ok((b, n.canonical(&dynamic_body(n, &spec)?)?))) {
            Ok(x) => x,
            Err(e) => {
                d.err(&e);
                return Ok(status::FAILURE);
            }
        };
        let rules = n.rules(&dynamic).unwrap_or_default();
        // one transaction: the rules for the address go, the new one comes
        let mut cmds: Vec<String> = blocking_rules(&rules, &matches).iter().map(|(h, _)| format!("delete rule {} handle {}", n.of(&dynamic), h)).collect();
        cmds.push(format!("add rule {} {}", n.of(&dynamic), body));
        if n.exec(out, &cmds.join("; "), false) != 0 {
            return Ok(status::FAILURE);
        }
        out.line(&format!("{} {}", a, finished));
    }
    Ok(0)
}

/// The elements of a blacklist command for the set: the address and its
/// timeout (`None` for none); an option other than `timeout <seconds>` is
/// an error.
fn blacklist_element(n: &Nft, permanent: bool, args: &[&str]) -> Result<(String, Option<String>), CliError> {
    let first = args[0];
    let mut timeout: Option<String> = None;
    let mut rest = args[1..].iter();
    while let Some(&o) = rest.next() {
        match (o, rest.next()) {
            ("timeout", Some(t)) if t.chars().all(|c| c.is_ascii_digit()) && !t.is_empty() => timeout = Some(t.to_string()),
            _ => return Err(CliError::fatal(format!("The blacklist option {} is not supported with BACKEND=nftables (only timeout <seconds>)", o))),
        }
    }
    let timeout = if permanent {
        None
    } else {
        // the command's timeout, else DYNAMIC_BLACKLIST's; 0 is none
        timeout.or_else(|| Some(n.d.dbl.timeout.clone()).filter(|t| !t.is_empty()))
    };
    Ok((first.to_string(), timeout.filter(|t| !t.trim_start_matches('0').is_empty())))
}

/// Is `a` (an address argument) more than one address: a network or a
/// range?
fn several_addresses(a: &str) -> bool {
    a.contains('-') || a.split_once('/').is_some_and(|(_, len)| len != "32" && len != "128")
}

/// `blacklist[!] <address> [timeout <seconds>]`: add the address (a
/// network, a range) to the dynamic blacklist set; with `blacklist!`, for
/// ever.
// Perl/shell: lib.cli blacklist_command
fn blacklist(n: &Nft, permanent: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let d = n.d;
    let _m = d.lock()?;
    let Some(set) = &d.dbl.ipset else {
        return Err(CliError::fatal(format!("The blacklist command is not supported in the current {} configuration", d.product())));
    };
    let (addr, timeout) = blacklist_element(n, permanent, args)?;
    let name = set_name(set);
    if several_addresses(&addr) && n.set(&name).is_some_and(|s| !s.flags.iter().any(|f| f == "interval")) {
        d.error_message(&format!("ERROR: Address {} not blacklisted: the dynamic blacklist set holds single addresses, because rules of the configuration add to it", addr));
        return Ok(status::FAILURE);
    }
    let element = match &timeout {
        Some(t) => format!("{} timeout {}s", addr, t),
        None => addr.clone(),
    };
    // added, deleted and added again: an element that is there gets the
    // new timeout
    let s = n.of(&name);
    let cmds = format!("add element {s} {{ {a} }}; delete element {s} {{ {a} }}; add element {s} {{ {e} }}", a = addr, e = element);
    if n.exec(out, &cmds, false) != 0 {
        d.error_message(&format!("ERROR: Address {} not blacklisted", addr));
        return Ok(status::FAILURE);
    }
    d.progress2(out, &format!("{} Blacklisted", addr));
    if d.dbl.log {
        d.mylogger("daemon.info", &format!("{}: {} Blacklisted", d.product(), addr));
    }
    if let Some(disc) = d.dbl.disconnect {
        disconnect(d, "-s", "src", &addr, out);
        if disc == "src-dst" {
            disconnect(d, "-d", "dst", &addr, out);
        }
    }
    Ok(0)
}

/// `allow <address> ...`: remove the address from the dynamic blacklist
/// set and one rule for it from the dynamic chain.
// Perl/shell: lib.cli allow_command
fn allow(n: &Nft, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let d = n.d;
    let dynamic = dynamic_chain();
    let dynexists = n.chain_exists(&dynamic);
    if !dynexists && d.dbl.ipset.is_none() {
        if !d.started() {
            d.error_message(&format!("ERROR: {} is not started", d.product()));
            return Ok(status::FAILURE);
        }
        return Err(CliError::fatal(format!("Dynamic blacklisting is not enabled in the current {} configuration", d.product())));
    }
    let _m = d.lock()?;
    let mut to = false;
    for &a in args {
        match a {
            "from" => {
                to = false;
                continue;
            }
            "to" => {
                to = true;
                continue;
            }
            _ => {}
        }
        let mut allowed = false;
        if let Some(set) = &d.dbl.ipset {
            let mut sink = Output::default();
            if n.exec(&mut sink, &format!("delete element {} {{ {} }}", n.of(&set_name(set)), a), true) == 0 {
                allowed = true;
                if d.dbl.log {
                    d.mylogger("daemon.info", &format!("{}: {} Allowed", d.product(), a));
                }
            }
        }
        if dynexists {
            let found = dynamic_body(n, &address_match(a, to)).ok().and_then(|b| n.canonical(&b).ok()).map(|m| blocking_rules(&n.rules(&dynamic).unwrap_or_default(), &m)).unwrap_or_default();
            // the first target of the order that has a rule
            let first = BLOCK_TARGETS.iter().find_map(|t| found.iter().find(|(_, ft)| ft == t));
            if let Some((h, _)) = first {
                let mut sink = Output::default();
                if n.exec(&mut sink, &format!("delete rule {} handle {}", n.of(&dynamic), h), true) == 0 {
                    allowed = true;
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

/// Does the rule accept (its verdict, the last statement)?
fn accepts(r: &RuleItem) -> bool {
    r.expr.last().is_some_and(|v| v.get("accept").is_some())
}

/// `open <source> <dest> [proto [port]]`, `close` with the same arguments
/// or `close <handle>`.
// Perl/shell: lib.cli open_close_command
fn open_close(n: &Nft, command: &str, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let d = n.d;
    let dynamic = dynamic_chain();
    let setup = || -> Result<Option<super::super::lock::Mutex>, CliError> {
        let m = d.lock()?;
        if !d.started() {
            return Err(CliError::fatal(format!("The {} command requires the firewall to be running", command)));
        }
        if !n.chain_exists(&dynamic) {
            return Err(CliError::fatal(format!("The {} command requires DYNAMIC_BLACKLIST=Yes in the running configuration", command)));
        }
        Ok(m)
    };
    if args.len() == 1 {
        let h = args[0];
        let _m = setup()?;
        let rules = n.rules(&dynamic).map_err(CliError::fatal)?;
        if !rules.iter().any(|r| accepts(r) && r.handle.is_some_and(|x| x.to_string() == h)) {
            return Err(CliError::fatal(format!("{} is not a valid temporary open number", h)));
        }
        if n.exec(out, &format!("delete rule {} handle {}", n.of(&dynamic), h), false) == 0 {
            out.line(&format!("Temporary open #{} closed", h));
            return Ok(0);
        }
        return Ok(status::FAILURE);
    }
    let (rule, desc) = open_rule(args, d.rep.family())?;
    let body = dynamic_body(n, &rule[1..].join(" ")).map_err(CliError::fatal)?;
    let _m = setup()?;
    if command == "open" {
        if n.exec(out, &format!("insert rule {} {}", n.of(&dynamic), body), false) == 0 {
            out.line(&format!("Firewall dynamically opened for connections {}", desc));
            return Ok(0);
        }
        return Ok(status::FAILURE);
    }
    let wanted = n.canonical(&body).map_err(CliError::fatal)?;
    let rules = n.rules(&dynamic).map_err(CliError::fatal)?;
    let found = rules.iter().find(|r| r.uncounted().into_iter().eq(wanted.iter())).and_then(|r| r.handle);
    if let Some(h) = found {
        let mut sink = Output::default();
        if n.exec(&mut sink, &format!("delete rule {} handle {}", n.of(&dynamic), h), true) == 0 {
            out.line(&format!("Firewall dynamically closed for connections {} (may still be permitted by rules/policies)", desc));
            return Ok(0);
        }
    }
    Err(CliError::fatal(format!("Connections {} are not currently opened", desc)))
}

/// `add`/`delete <iface>[:<hosts>] ... <zone>` or `<set> <hosts> ...`:
/// change the elements of a dynamic zone's set.
// Perl/shell: lib.cli add_command, delete_command
fn add_delete(n: &Nft, add: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let d = n.d;
    if !d.started() {
        return Err(CliError::fatal(format!("{} Not Started", d.product())));
    }
    let verb = if add { "add" } else { "delete" };
    let change = |set: &str, host: &str| -> i32 { n.exec(&mut Output::default(), &format!("{} element {} {{ {} }}", verb, n.of(&set_name(set)), host), false) };
    let exists = |set: &str| !set.is_empty() && n.set(&set_name(set)).is_some();
    match zone_hosts(d, args) {
        ZoneHosts::Zone { zone, entries } => {
            for (set, e) in entries {
                if !exists(&set) {
                    return Err(CliError::fatal(format!("Zone {}, interface {} does not have a dynamic host list", zone, e.interface)));
                }
                if change(&set, &e.host) == 0 {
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
        ZoneHosts::Set { set, hosts } => {
            if !exists(&set) {
                return Err(CliError::fatal(format!("Zone {} is not dynamic", set)));
            }
            let prep = if add { "added to" } else { "deleted from" };
            for h in &hosts {
                if change(&set, h) == 0 {
                    out.line(&format!("Host {} {} zone {}", h, prep, set));
                } else if add {
                    return Err(CliError::fatal(format!("Unable to add {} to zone {}", h, set)));
                } else {
                    d.error_message(&format!("WARNING: Unable to delete host {} from zone {}", h, set));
                }
            }
        }
    }
    Ok(0)
}

/// `iptrace`/`noiptrace <iptables match>`: a rule that sets `meta nftrace`
/// in the raw PREROUTING and OUTPUT chains.
// Perl/shell: lib.cli iptrace_command, noiptrace_command
fn iptrace(n: &Nft, on: bool, args: &[&str], out: &mut Output) -> Result<u8, CliError> {
    let d = n.d;
    if !d.started() {
        return Err(CliError::fatal(format!("{} is not started", d.product())));
    }
    let mut text = args.join(" ");
    text.push_str(" -j TRACE");
    let body = rule_body(d.rep.family(), Table::Raw, text.trim_start(), &[]).map_err(CliError::fatal)?;
    let wanted = if on { None } else { Some(n.canonical(&body).map_err(CliError::fatal)?) };
    let mut status = 0;
    for builtin in ["PREROUTING", "OUTPUT"] {
        let chain = chain_name(Table::Raw, builtin);
        let st = match &wanted {
            None => {
                let (kind, hook, priority) = base_chain(Table::Raw, builtin).expect("the raw table's base chains");
                let cmds = format!("add chain {c} {{ type {kind} hook {hook} priority {priority}; policy accept; }}; add rule {c} {body}", c = n.of(&chain));
                n.exec(out, &cmds, false)
            }
            Some(w) => {
                let found = n.rules(&chain).unwrap_or_default().into_iter().find(|r| r.uncounted().into_iter().eq(w.iter())).and_then(|r| r.handle);
                match found {
                    Some(h) => n.exec(out, &format!("delete rule {} handle {}", n.of(&chain), h), false),
                    None => {
                        d.error_message(&format!("ERROR: The chain {} has no rule that traces these packets", chain));
                        1
                    }
                }
            }
        };
        if status == 0 {
            status = st;
        }
    }
    Ok(own_status(status))
}
