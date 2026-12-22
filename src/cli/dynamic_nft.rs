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
//! Every address argument is checked to be an address, a network or a
//! range of the family ([`super::check_address`]) before a command is
//! written, and nft runs only with text made by [`run`], which checks each
//! value it puts into a command, so that no argument can add nft commands
//! of its own.
//!
//! The dynamic blacklist chain's rules and the elements of the sets stay
//! over `reload`, `restart` and `stop`/`start` (the script carries them);
//! the rules of `open` stay only until the next load or stop, as with the
//! iptables back end.

use super::{check_address, disconnect, open_rule, zone_hosts, Dyn, ZoneHosts};
use crate::backend::nftables::command::rule_body;
use crate::backend::nftables::json::Json;
use crate::backend::nftables::listing::{RuleItem, SetItem};
use crate::backend::nftables::names::{chain_name, set_name};
use crate::backend::nftables::base_chain;
use crate::chains::Table;
use crate::cli::{own_status, status, CliError, Output};
use run::{Nft, Text, Val};

/// The chain of the table that the commands add the rule they look for
/// to, to read it as nft writes it. No chain of a configuration has this
/// name (a `/` is escaped in a filter chain's name).
pub const SCRATCH_CHAIN: &str = "cli/rule";

/// The filter chains that the rules of the dynamic blacklist jump to, by
/// their iptables names, with DROP: the order in which allow takes them.
const BLOCK_TARGETS: [&str; 4] = ["reject", "DROP", "logdrop", "logreject"];

/// Running nft. nft reads its arguments as command text, in which `;` and
/// a line break end a command, so a value that is put into a command must
/// not be able to add text of its own. Everything this module runs nft
/// with is a [`Text`], and a `Text` can only be made by [`Nft::text`],
/// which checks each value it substitutes; outside this module neither
/// the program nor a `Text`'s contents can be reached.
mod run {
    use super::super::Dyn;
    use crate::backend::nftables::listing::Listing;
    use crate::backend::nftables::{family_name, TABLE};
    use crate::cli::nft::{program, setting};
    use crate::cli::{CliError, Output};
    use crate::system::CmdOutput;

    /// nft command text, its values checked.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Text(String);

    impl Text {
        /// The commands of `texts` as one (one transaction).
        pub fn join(texts: Vec<Text>) -> Text {
            Text(texts.into_iter().map(|t| t.0).collect::<Vec<_>>().join("; "))
        }
    }

    /// A value substituted into nft command text.
    #[derive(Clone, Copy)]
    pub enum Val<'v> {
        /// One word (an address, a number, an element's timeout, a keyword
        /// of a base chain): letters, digits and `. : / - _` only.
        Word(&'v str),
        /// An object of shorewallng's table by its name (a chain, a set),
        /// written `<family> shorewallng <name>`: the name a word.
        Obj(&'v str),
        /// A rule body written by the nftables writer: no `;`, `#` or line
        /// break outside its quoted strings, no line break inside them,
        /// and its quotes paired.
        Body(&'v str),
    }

    /// Is `w` a word ([`Val::Word`])?
    fn is_word(w: &str) -> bool {
        !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '/' | '-' | '_'))
    }

    /// Is `b` a rule body ([`Val::Body`])? nft's quoted strings have no
    /// escapes: a string ends at the next `"`.
    fn is_body(b: &str) -> bool {
        let mut quoted = false;
        for c in b.chars() {
            match c {
                '"' => quoted = !quoted,
                '\n' | '\r' => return false,
                ';' | '#' if !quoted => return false,
                c if c.is_control() => return false,
                _ => {}
            }
        }
        !b.is_empty() && !quoted
    }

    /// The text `template` with each `%` replaced by the next of `values`,
    /// an object of the table of the nftables family `family`.
    fn text(family: &str, template: &'static str, values: &[Val]) -> Result<Text, String> {
        let mut out = String::with_capacity(template.len() + 64);
        let mut values = values.iter();
        for (i, piece) in template.split('%').enumerate() {
            if i > 0 {
                let v = values.next().ok_or_else(|| format!("nft command text: a value is missing for {}", template))?;
                match *v {
                    Val::Word(w) if is_word(w) => out.push_str(w),
                    Val::Obj(name) if is_word(name) => out.push_str(&format!("{} {} {}", family, TABLE, name)),
                    Val::Body(b) if is_body(b) => out.push_str(b),
                    Val::Word(x) | Val::Obj(x) | Val::Body(x) => return Err(format!("{:?} cannot be written in an nft command", x)),
                }
            }
            out.push_str(piece);
        }
        if values.next().is_some() {
            return Err(format!("nft command text: too many values for {}", template));
        }
        Ok(Text(out))
    }

    /// nft, with the family of the table.
    pub struct Nft<'a> {
        pub d: &'a Dyn<'a>,
        prog: String,
        family: &'static str,
    }

    impl<'a> Nft<'a> {
        pub fn new(d: &'a Dyn<'a>) -> Result<Nft<'a>, CliError> {
            let prog = program(&d.rep).ok_or_else(|| CliError::fatal(format!("{}: not found", setting(&d.rep))))?;
            Ok(Nft { d, prog, family: family_name(d.rep.family()) })
        }

        /// The text `template` (this module's own text) with each `%`
        /// replaced by the next of `values`; an error when a value is not
        /// of the form of its kind.
        pub fn text(&self, template: &'static str, values: &[Val]) -> Result<Text, String> {
            text(self.family, template, values)
        }

        /// Run nft with the commands `t`, after `-j` with `json`: the
        /// only place that runs nft here.
        fn run(&self, json: bool, t: &Text) -> std::io::Result<CmdOutput> {
            let args: &[&str] = if json { &["-j", &t.0] } else { &[&t.0] };
            self.d.sys().run(&self.prog, args)
        }

        /// Run nft with the commands `t` (one transaction). Its standard
        /// output goes to `out`, its errors to standard error unless
        /// `quiet`. Returns its exit status.
        pub fn exec(&self, out: &mut Output, t: &Text, quiet: bool) -> i32 {
            self.d.report(out, &self.prog, self.run(false, t), quiet)
        }

        /// Does nft accept the commands `t`? Nothing is shown.
        pub fn qt(&self, t: &Text) -> bool {
            matches!(self.run(false, t), Ok(o) if o.status == 0)
        }

        /// Run nft with the commands `t` and its nft's message when it
        /// fails.
        pub fn checked(&self, t: &Text) -> Result<(), String> {
            match self.run(false, t) {
                Ok(o) if o.status == 0 => Ok(()),
                Ok(o) => Err(o.stderr.trim_end().to_string()),
                Err(e) => Err(self.message(&e.to_string())),
            }
        }

        /// `nft -j <t>`, read: nft's message or the reason it cannot be
        /// read when it fails.
        pub fn json(&self, t: &Text) -> Result<Listing, String> {
            match self.run(true, t) {
                Ok(o) if o.status == 0 => Listing::read(&o.stdout).map_err(|e| format!("{} -j {}: {}", self.prog, t.0, e)),
                Ok(o) => Err(o.stderr.trim_end().to_string()),
                Err(e) => Err(self.message(&e.to_string())),
            }
        }

        /// `msg` as a message about nft (the program's name first).
        pub fn message(&self, msg: &str) -> String {
            format!("{}: {}", self.prog, msg)
        }

        /// The nftables family of the table (`ip`, `ip6`).
        pub fn family(&self) -> &'static str {
            self.family
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn words_and_bodies() {
            for w in ["192.0.2.1", "2001:db8::/32", "10.0.0.1-10.0.0.9", ".kdynamic", "cli/rule", "60", "-300"] {
                assert!(is_word(w), "{}", w);
            }
            for w in ["", "a b", "1;2", "x}", "{x", "\"x\"", "a\nb", "#", "$x", "a,b"] {
                assert!(!is_word(w), "{}", w);
            }
            for b in ["ip saddr 10.0.0.1 counter drop", "udp dport { 53, 67-68 } counter accept", "iifname \"eth0\" counter accept", "counter log prefix \"a;b #c\" drop"] {
                assert!(is_body(b), "{}", b);
            }
            for b in ["", "counter drop; flush ruleset", "counter drop\nflush ruleset", "iifname \"eth0\"; flush ruleset; \"\" accept", "counter drop # x", "iifname \"eth0", "log prefix \"a\nb\" drop", "counter\tdrop\x00"] {
                assert!(!is_body(b), "{:?}", b);
            }
        }

        #[test]
        fn values_in_text() {
            let t = |tpl: &'static str, v: &[Val]| text("ip", tpl, v);
            assert_eq!(t("add element % { % timeout %s }", &[Val::Obj("SW_DBL4"), Val::Word("192.0.2.1"), Val::Word("60")]).unwrap().0, "add element ip shorewallng SW_DBL4 { 192.0.2.1 timeout 60s }");
            assert_eq!(t("insert rule % %", &[Val::Obj(".kdynamic"), Val::Body("tcp dport { 22, 80 } counter accept")]).unwrap().0, "insert rule ip shorewallng .kdynamic tcp dport { 22, 80 } counter accept");
            let joined = Text::join(vec![t("delete rule % handle %", &[Val::Obj("x"), Val::Word("5")]).unwrap(), t("list chain %", &[Val::Obj("y")]).unwrap()]);
            assert_eq!(joined.0, "delete rule ip shorewallng x handle 5; list chain ip shorewallng y");
            // values that would add text of their own
            for (tpl, v) in [
                ("add element % { % }", [Val::Obj("SW_DBL4"), Val::Word("192.0.2.9 }; flush ruleset; add element ip shorewallng SW_DBL4 { 192.0.2.9")]),
                ("add element % { % }", [Val::Obj("SW_DBL4; flush ruleset"), Val::Word("192.0.2.9")]),
                ("add rule % %", [Val::Obj(".kdynamic"), Val::Body("ip saddr 1.2.3.4 counter drop; flush ruleset")]),
                ("add rule % %", [Val::Obj(".kdynamic"), Val::Body("ip saddr 1.2.3.4 counter drop\nflush ruleset")]),
                ("delete rule % handle %", [Val::Obj(".kdynamic"), Val::Word("5\"")]),
            ] {
                assert!(t(tpl, &v).is_err(), "{} {:?}", tpl, v.iter().map(|x| match x { Val::Word(s) | Val::Obj(s) | Val::Body(s) => *s }).collect::<Vec<_>>());
            }
            // the number of values must be that of the places
            assert!(t("list chain %", &[]).is_err());
            assert!(t("list chain %", &[Val::Obj("a"), Val::Obj("b")]).is_err());
        }
    }
}

impl Nft<'_> {
    fn chain_exists(&self, chain: &str) -> bool {
        self.text("list chain %", &[Val::Obj(chain)]).is_ok_and(|t| self.qt(&t))
    }

    /// The rules of a chain of the table, as nft lists them.
    fn rules(&self, chain: &str) -> Result<Vec<RuleItem>, String> {
        let l = self.json(&self.text("list chain %", &[Val::Obj(chain)])?)?;
        Ok(l.rules(self.family(), crate::backend::nftables::TABLE).filter(|r| r.chain == chain).cloned().collect())
    }

    /// A set of the table, by its name in the table.
    fn set(&self, name: &str) -> Option<SetItem> {
        let l = self.json(&self.text("list set %", &[Val::Obj(name)]).ok()?).ok()?;
        let found = l.sets(self.family(), crate::backend::nftables::TABLE).find(|s| s.name == name).cloned();
        found
    }

    /// The command that deletes the rule `handle` of `chain`.
    fn delete_rule(&self, chain: &str, handle: &str) -> Result<Text, String> {
        self.text("delete rule % handle %", &[Val::Obj(chain), Val::Word(handle)])
    }

    /// The rule `body` as nft writes it (without its counter), or nft's
    /// message when it refuses the rule.
    fn canonical(&self, body: &str) -> Result<Vec<Json>, String> {
        let c = Val::Obj(SCRATCH_CHAIN);
        let add = self.text("add chain %; flush chain %; add rule % %", &[c, c, c, Val::Body(body)])?;
        self.checked(&add)?;
        let rules = self.rules(SCRATCH_CHAIN);
        if let Ok(t) = self.text("flush chain %; delete chain %", &[c, c]) {
            self.qt(&t);
        }
        let rules = rules?;
        let rule = rules.first().ok_or_else(|| self.message("the rule was not added"))?;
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
        check_address(d.rep.family(), a, true)?;
        let spec = address_match(a, to);
        let cmds = (|| -> Result<Text, String> {
            let body = dynamic_body(n, &format!("{} -j {}", spec, target))?;
            let matches = n.canonical(&dynamic_body(n, &spec)?)?;
            let rules = n.rules(&dynamic).unwrap_or_default();
            // one transaction: the rules for the address go, the new one comes
            let mut cmds = blocking_rules(&rules, &matches).iter().map(|(h, _)| n.delete_rule(&dynamic, &h.to_string())).collect::<Result<Vec<_>, _>>()?;
            cmds.push(n.text("add rule % %", &[Val::Obj(&dynamic), Val::Body(&body)])?);
            Ok(Text::join(cmds))
        })();
        let cmds = match cmds {
            Ok(c) => c,
            Err(e) => {
                d.err(&e);
                return Ok(status::FAILURE);
            }
        };
        if n.exec(out, &cmds, false) != 0 {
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
    check_address(d.rep.family(), &addr, true)?;
    let name = set_name(set);
    if several_addresses(&addr) && n.set(&name).is_some_and(|s| !s.flags.iter().any(|f| f == "interval")) {
        d.error_message(&format!("ERROR: Address {} not blacklisted: the dynamic blacklist set holds single addresses, because rules of the configuration add to it", addr));
        return Ok(status::FAILURE);
    }
    // added, deleted and added again: an element that is there gets the
    // new timeout
    let (o, a) = (Val::Obj(&name), Val::Word(&addr));
    let cmds = match &timeout {
        Some(t) => n.text("add element % { % }; delete element % { % }; add element % { % timeout %s }", &[o, a, o, a, o, a, Val::Word(t)]),
        None => n.text("add element % { % }; delete element % { % }; add element % { % }", &[o, a, o, a, o, a]),
    }
    .map_err(CliError::fatal)?;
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
        check_address(d.rep.family(), a, true)?;
        let mut allowed = false;
        if let Some(set) = &d.dbl.ipset {
            let mut sink = Output::default();
            let cmd = n.text("delete element % { % }", &[Val::Obj(&set_name(set)), Val::Word(a)]).map_err(CliError::fatal)?;
            if n.exec(&mut sink, &cmd, true) == 0 {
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
                if n.exec(&mut sink, &n.delete_rule(&dynamic, &h.to_string()).map_err(CliError::fatal)?, true) == 0 {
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
        if n.exec(out, &n.delete_rule(&dynamic, h).map_err(CliError::fatal)?, false) == 0 {
            out.line(&format!("Temporary open #{} closed", h));
            return Ok(0);
        }
        return Ok(status::FAILURE);
    }
    let (rule, desc) = open_rule(args, d.rep.family())?;
    let body = dynamic_body(n, &rule[1..].join(" ")).map_err(CliError::fatal)?;
    let _m = setup()?;
    if command == "open" {
        if n.exec(out, &n.text("insert rule % %", &[Val::Obj(&dynamic), Val::Body(&body)]).map_err(CliError::fatal)?, false) == 0 {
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
        if n.exec(&mut sink, &n.delete_rule(&dynamic, &h.to_string()).map_err(CliError::fatal)?, true) == 0 {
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
    let template = if add { "add element % { % }" } else { "delete element % { % }" };
    let change = |set: &str, host: &str| -> Result<i32, CliError> {
        let cmd = n.text(template, &[Val::Obj(&set_name(set)), Val::Word(host)]).map_err(CliError::fatal)?;
        Ok(n.exec(&mut Output::default(), &cmd, false))
    };
    let exists = |set: &str| !set.is_empty() && n.set(&set_name(set)).is_some();
    let hosts = zone_hosts(d, args);
    hosts.check(d.rep.family())?;
    match hosts {
        ZoneHosts::Zone { zone, entries } => {
            for (set, e) in entries {
                if !exists(&set) {
                    return Err(CliError::fatal(format!("Zone {}, interface {} does not have a dynamic host list", zone, e.interface)));
                }
                if change(&set, &e.host)? == 0 {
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
                if change(&set, h)? == 0 {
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
    // the match is iptables text of the user's own: a character that only
    // nft's command syntax uses is refused here, with its argument
    if let Some(a) = args.iter().find(|a| a.chars().any(|c| matches!(c, ';' | '{' | '}' | '"' | '#') || c.is_control())) {
        return Err(CliError::fatal(format!("Invalid {} argument ({}): ; {{ }} \" # and control characters are not allowed", if on { "iptrace" } else { "noiptrace" }, a)));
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
                let c = Val::Obj(&chain);
                let cmds = n.text("add chain % { type % hook % priority %; policy accept; }; add rule % %", &[c, Val::Word(kind), Val::Word(hook), Val::Word(priority), c, Val::Body(&body)]).map_err(CliError::fatal)?;
                n.exec(out, &cmds, false)
            }
            Some(w) => {
                let found = n.rules(&chain).unwrap_or_default().into_iter().find(|r| r.uncounted().into_iter().eq(w.iter())).and_then(|r| r.handle);
                match found {
                    Some(h) => n.exec(out, &n.delete_rule(&chain, &h.to_string()).map_err(CliError::fatal)?, false),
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
