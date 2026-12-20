// SPDX-License-Identifier: GPL-2.0-or-later
//! The reports with BACKEND=nftables: what `show`, `dump` and `reset` do
//! where the iptables back end runs iptables.
//!
//! The listings are nft's own text, as `nft list table` prints it, and
//! nothing else: shorewallng's table (`ip shorewallng` or
//! `ip6 shorewallng`), or some of its chains. Which chains there are is
//! read from nft's JSON output (`nft -j list chains`, read with
//! [`crate::backend::nftables::listing`]); the text is then cut into its
//! top-level objects (a line `\tchain <name> {` up to the line `\t}`) and
//! the chains asked for are printed in the table's frame
//! (`table ip shorewallng {` ... `}`).
//!
//! * The chains of an iptables table (`show`, `show filter|nat|mangle|raw`,
//!   `show tos`, `show tc`) are those that the writer names for it
//!   ([`iptables_table`]: `nat/PREROUTING` is the nat table's).
//! * A chain asked for by its iptables name (`show chain`, `show <chain>`)
//!   is looked up by its name in the table ([`chain_name`]); a name that
//!   is already a chain's name in the table is taken as it is.
//! * `-l` lists the rule handles (`nft -a`); `-x` changes nothing (nft
//!   prints exact counts); `-b` keeps only the rules whose counter has
//!   counted packets, and the chains that keep any.
//! * `dump` lists the whole table, sets included.
//! * `reset <chain>` gives the script the chains' names in the table
//!   ([`reset_chain_names`]).

use super::report::Rep;
use super::{CliError, Output};
use crate::backend::nftables::listing::{element_text, iptables_table, Listing};
use crate::backend::nftables::names::{chain_name, set_name};
use crate::backend::nftables::{family_name, TABLE};
use crate::chains::Table;

/// Which chains of shorewallng's table a listing shows.
pub enum Select<'a> {
    /// The whole table, as nft lists it.
    All,
    /// The chains of one iptables table.
    Table(Table),
    /// Chains by their iptables names, in this order, in the iptables
    /// table given.
    Chains(Table, &'a [String]),
    /// The chains whose iptables names (or names in the table) the
    /// function takes.
    Matching(&'a dyn Fn(&str) -> bool),
}

/// NFT as the configuration gives it, else `nft`.
pub fn setting<'a>(rep: &'a Rep) -> &'a str {
    if rep.cc.nft.is_empty() {
        "nft"
    } else {
        &rep.cc.nft
    }
}

/// The nft program: NFT when it is a path, else that name (or `nft`) from
/// the configuration's PATH.
pub fn program(rep: &Rep) -> Option<String> {
    let nft = setting(rep);
    if nft.contains('/') {
        Some(nft.to_string())
    } else {
        rep.which(nft)
    }
}

/// shorewallng's arp table (the entries of the arprules file) as `nft list
/// table arp shorewallng` lists it; None when there is none (or no nft).
pub fn arp_listing(rep: &Rep) -> Option<String> {
    let nft = program(rep)?;
    rep.sys.run(&nft, &["list", "table", "arp", TABLE]).ok().filter(|o| o.status == 0).map(|o| o.stdout)
}

/// `nft -j <args>`, read: nft's message or the reason it cannot be read
/// when it fails.
pub fn json(rep: &Rep, nft: &str, args: &[&str]) -> Result<Listing, String> {
    let mut a = vec!["-j"];
    a.extend(args);
    match rep.sys.run(nft, &a) {
        Ok(o) if o.status == 0 => Listing::read(&o.stdout).map_err(|e| format!("{} -j {}: {}", nft, args.join(" "), e)),
        Ok(o) => Err(o.stderr.trim_end().to_string()),
        Err(e) => Err(format!("{}: {}", nft, e)),
    }
}

/// The names of the chains of shorewallng's table, in the order nft lists
/// them.
pub fn chain_names(rep: &Rep, nft: &str) -> Result<Vec<String>, String> {
    let family = family_name(rep.family());
    let l = json(rep, nft, &["list", "chains", family])?;
    Ok(l.chains(family, TABLE).map(|c| c.name.clone()).collect())
}

/// One top-level object of a text listing: its kind (`chain`, `set`, ...),
/// its name and its lines.
#[derive(Debug, PartialEq, Eq)]
struct Object<'a> {
    kind: &'a str,
    name: &'a str,
    lines: Vec<&'a str>,
}

/// A text listing of one table cut into its objects: the first line, the
/// objects and the last line. `None` if it is not laid out that way.
fn objects(text: &str) -> Option<(&str, Vec<Object<'_>>, &str)> {
    let lines: Vec<&str> = text.lines().collect();
    let (first, rest) = lines.split_first()?;
    let (last, body) = rest.split_last()?;
    if !first.starts_with("table ") || !first.contains(" {") || *last != "}" {
        return None;
    }
    let mut v = Vec::new();
    let mut cur: Option<Object> = None;
    for l in body {
        match cur.as_mut() {
            None if l.is_empty() => {}
            None => {
                let head = l.strip_prefix('\t').filter(|h| !h.starts_with('\t'))?;
                let mut words = head.split(' ');
                let kind = words.next()?;
                let name = if kind == "ct" {
                    words.nth(1)?
                } else {
                    words.next()?
                };
                if !head.contains(" {") {
                    return None;
                }
                cur = Some(Object { kind, name, lines: vec![l] });
            }
            Some(o) => {
                o.lines.push(l);
                if *l == "\t}" {
                    v.extend(cur.take());
                }
            }
        }
    }
    cur.is_none().then_some((*first, v, *last))
}

/// Has the rule (its lines, joined) a counter that has counted packets?
fn counted(rule: &str) -> bool {
    static_re!(r"\bcounter packets ([0-9]+) ").captures(rule).is_some_and(|c| &c[1] != "0")
}

/// The lines of a chain with `-b`: the rules whose counter has counted
/// packets, with the chain's first lines (its name, and a base chain's
/// type); nothing when it keeps no rule.
fn brief_chain(o: &Object) -> Vec<String> {
    chain_rules(o, &counted)
}

/// The lines of a chain with only the rules that `keep` takes (given the
/// rule's lines, joined), with the chain's first lines (its name, and a
/// base chain's type); nothing when it keeps no rule. A rule is a line
/// with two tabs and the lines with more that follow it.
fn chain_rules(o: &Object, keep: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut out: Vec<String> = vec![o.lines[0].to_string()];
    let mut kept = false;
    let mut rule: Vec<&str> = Vec::new();
    let flush = |rule: &mut Vec<&str>, out: &mut Vec<String>, kept: &mut bool| {
        let text = rule.join("\n");
        if !rule.is_empty() && keep(&text) {
            out.extend(rule.iter().map(|l| l.to_string()));
            *kept = true;
        }
        rule.clear();
    };
    for l in &o.lines[1..o.lines.len() - 1] {
        if l.starts_with("\t\ttype ") && rule.is_empty() && out.len() == 1 {
            out.push(l.to_string());
        } else if l.starts_with("\t\t\t") && !rule.is_empty() {
            rule.push(l);
        } else {
            flush(&mut rule, &mut out, &mut kept);
            rule.push(l);
        }
    }
    flush(&mut rule, &mut out, &mut kept);
    if !kept {
        return Vec::new();
    }
    out.push("\t}".to_string());
    out
}

/// Is the chain with the name `nft` in the table one that `sel` asks for?
fn selected(sel: &Select, nft: &str) -> bool {
    match sel {
        Select::All => true,
        Select::Table(t) => iptables_table(nft) == *t,
        Select::Chains(..) => false,
        Select::Matching(f) => {
            let name = crate::backend::nftables::names::parse_chain_name(nft).map(|(_, n)| n);
            f(name.as_deref().unwrap_or(nft))
        }
    }
}

/// The name in the table of the chain `name` of the iptables table
/// `table`: as the writer names it, or `name` itself when that is a chain
/// of the table and the writer's name is not.
fn table_chain_name(table: Table, name: &str, chains: &[String]) -> String {
    let n = chain_name(table, name);
    if !chains.contains(&n) && chains.iter().any(|c| c == name) {
        name.to_string()
    } else {
        n
    }
}

/// Does shorewallng's table have the filter chain `name` (by its iptables
/// name, or its name in the table)? `None` when nft cannot say.
pub fn has_filter_chain(rep: &Rep, name: &str) -> Option<bool> {
    let nft = program(rep)?;
    let chains = chain_names(rep, &nft).ok()?;
    Some(chains.contains(&table_chain_name(Table::Filter, name, &chains)))
}

/// List shorewallng's table, or the chains of it that `sel` asks for, as
/// nft lists them. Returns nft's exit status.
pub fn list(rep: &Rep, sel: Select, brief: bool, out: &mut Output) -> i32 {
    let Some(nft) = program(rep) else {
        eprintln!("{}: not found", setting(rep));
        return 127;
    };
    let family = family_name(rep.family());
    let mut args = vec!["list", "table", family, TABLE];
    if rep.line_numbers {
        args.insert(0, "-a");
    }
    let Some(o) = rep.run(&nft, &args) else { return 127 };
    if o.status != 0 {
        return o.status;
    }
    if matches!(sel, Select::All) && !brief {
        out.text(&o.stdout);
        return 0;
    }
    let names = match chain_names(rep, &nft) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("   WARNING: the chains of the table cannot be read ({}); the whole table is listed", e);
            out.text(&o.stdout);
            return 0;
        }
    };
    let Some((first, objects, last)) = objects(&o.stdout) else {
        eprintln!("   WARNING: the listing of the table is not laid out as expected; the whole table is listed");
        out.text(&o.stdout);
        return 0;
    };
    let lines = |o: &Object| -> Vec<String> { o.lines.iter().map(|l| l.to_string()).collect() };
    let mut body: Vec<Vec<String>> = Vec::new();
    if matches!(sel, Select::All) {
        // -b: the chains' counted rules, the other objects as they are
        body = objects.iter().map(|o| if o.kind == "chain" { brief_chain(o) } else { lines(o) }).collect();
    } else {
        // the chains, in the order asked for or in the table's
        let wanted: Vec<String> = match &sel {
            Select::Chains(table, chains) => chains.iter().map(|c| table_chain_name(*table, c, &names)).collect(),
            _ => names.iter().filter(|n| selected(&sel, n)).cloned().collect(),
        };
        for name in &wanted {
            match objects.iter().find(|o| o.kind == "chain" && o.name == name.as_str()) {
                Some(o) if brief => body.push(brief_chain(o)),
                Some(o) => body.push(lines(o)),
                // nft says that there is no such chain
                None => {
                    rep.run(&nft, &["list", "chain", family, TABLE, name]);
                }
            }
        }
    }
    out.line(first);
    let mut sep = false;
    for b in body.iter().filter(|b| !b.is_empty()) {
        if sep {
            out.line("");
        }
        for l in b {
            out.line(l);
        }
        sep = true;
    }
    out.line(last);
    0
}

/// `show bl`: the dynamic blacklist set (by its name in the configuration)
/// and the blacklist chains (those whose names end in `~`, and `dynamic`).
pub fn show_blacklists(rep: &Rep, set: Option<&str>, out: &mut Output) {
    if let Some(set) = set {
        if let Some(nft) = program(rep) {
            rep.cat(out, &nft, &["list", "set", family_name(rep.family()), TABLE, &set_name(set)]);
            out.line("");
        }
    }
    let blacklist = |n: &str| n.ends_with('~') || n == "dynamic";
    list(rep, Select::Matching(&blacklist), false, out);
}

/// Does the rule (its lines, joined, as `nft -a` lists them) accept?
fn accepts(rule: &str) -> bool {
    let text = rule.rsplit_once(" # handle ").map_or(rule, |(r, _)| r);
    text.ends_with(" accept")
}

/// `show opens`: the rules of the dynamic blacklist chain that accept (the
/// connections that `open` opened), with their handles, which `close`
/// takes; with `-b`, those that have counted packets.
pub fn show_opens(rep: &Rep, brief: bool, out: &mut Output) {
    let Some(nft) = program(rep) else {
        eprintln!("{}: not found", setting(rep));
        return;
    };
    let chain = chain_name(Table::Filter, "dynamic");
    let Some(o) = rep.sys.run(&nft, &["-a", "list", "chain", family_name(rep.family()), TABLE, &chain]).ok().filter(|o| o.status == 0) else {
        return;
    };
    let Some((first, objects, last)) = objects(&o.stdout) else {
        out.text(&o.stdout);
        return;
    };
    let keep = |r: &str| accepts(r) && (!brief || counted(r));
    out.line(first);
    for c in objects.iter().filter(|c| c.kind == "chain") {
        let lines = chain_rules(c, &keep);
        if lines.is_empty() {
            // the chain without rules
            out.line(c.lines[0]);
            out.line("\t}");
        }
        for l in lines {
            out.line(&l);
        }
    }
    out.line(last);
}

/// `show dynamic <zone>`: the elements of the sets of the dynamic zone
/// `zone` (the sets named `<zone>` or `<zone>_<interface>` in the
/// configuration, `6_<zone>...` for IPv6), each set under its name
/// without `<zone>_`.
pub fn show_zone_sets(rep: &Rep, zone: &str, out: &mut Output) {
    let Some(nft) = program(rep) else {
        eprintln!("{}: not found", setting(rep));
        return;
    };
    let family = family_name(rep.family());
    let l = match json(rep, &nft, &["list", "sets", family]) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("{}", e);
            return;
        }
    };
    let stem = if rep.v4() { zone.to_string() } else { format!("6_{}", zone) };
    for s in l.sets(family, TABLE) {
        let Some((Table::Filter, name)) = crate::backend::nftables::names::parse_chain_name(&s.name) else { continue };
        if name != stem && name.strip_prefix(&format!("{}_", stem)).is_none_or(|r| r.is_empty()) {
            continue;
        }
        out.line(&format!("{}:", name.strip_prefix(&format!("{}_", zone)).unwrap_or(&name)));
        // `list sets` may leave the elements out
        let elements = if s.elements.is_empty() {
            json(rep, &nft, &["list", "set", family, TABLE, &s.name]).ok().and_then(|l| l.sets(family, TABLE).next().map(|x| x.elements.clone())).unwrap_or_default()
        } else {
            s.elements.clone()
        };
        for e in &elements {
            out.line(&format!("    {}", element_text(e)));
        }
    }
}

/// The text of `nft list table` that `save` keeps: the rules of the
/// dynamic blacklist chain that accept (those of `open`) left out, as the
/// iptables back end leaves them out.
pub fn without_opens(text: &str) -> String {
    let dynamic = chain_name(Table::Filter, "dynamic");
    let head = format!("\tchain {} {{", dynamic);
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    let mut rule: Vec<&str> = Vec::new();
    let flush = |rule: &mut Vec<&str>, out: &mut String| {
        if !accepts(&rule.join("\n")) {
            for l in rule.iter() {
                out.push_str(l);
                out.push('\n');
            }
        }
        rule.clear();
    };
    for l in text.lines() {
        if !inside {
            out.push_str(l);
            out.push('\n');
            inside = l == head || l.starts_with(&format!("{} ", head));
            continue;
        }
        if l.starts_with("\t\t\t") && !rule.is_empty() {
            rule.push(l);
            continue;
        }
        flush(&mut rule, &mut out);
        if l.starts_with("\t\t") {
            rule.push(l);
        } else {
            out.push_str(l);
            out.push('\n');
            inside = l != "\t}";
        }
    }
    flush(&mut rule, &mut out);
    out
}

/// `show nfacct`: the named counters of the table (NFACCT objects are
/// counters named `nfacct.<name>`).
pub fn show_counters(rep: &Rep, out: &mut Output) {
    match program(rep) {
        Some(nft) => {
            rep.cat(out, &nft, &["list", "counters", "table", family_name(rep.family()), TABLE]);
        }
        None => eprintln!("{}: not found", setting(rep)),
    }
}

/// The arguments of `reset` for a script of this back end: each
/// `[<table>:]<chain>` as the chain's name in the table. A chain without a
/// table is in the table of the argument before it (filter for the
/// first), as in the iptables script.
pub fn reset_chain_names(args: &[String]) -> Result<Vec<String>, CliError> {
    let mut table = Table::Filter;
    let mut v = Vec::new();
    for a in args {
        let chain = match a.split_once(':') {
            Some(_) => {
                // the shell's ${chain%:*} and ${chain#*:}
                let t = &a[..a.rfind(':').unwrap_or(0)];
                table = match t {
                    "raw" => Table::Raw,
                    "nat" => Table::Nat,
                    "mangle" => Table::Mangle,
                    "filter" => Table::Filter,
                    _ => return Err(CliError::fatal(format!("Invalid table name ({})", t))),
                };
                &a[a.find(':').map_or(0, |i| i + 1)..]
            }
            None => a.as_str(),
        };
        v.push(chain_name(table, chain));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "table ip shorewallng {
\tset SW_DBL4 {
\t\ttype ipv4_addr
\t\tflags timeout
\t}

\tchain INPUT {
\t\ttype filter hook input priority filter; policy drop;
\t\tiifname \"lo\" counter packets 3 bytes 180 accept
\t\tct state established,related counter packets 0 bytes 0 accept
\t\tjump net-fw
\t}

\tchain net-fw {
\t\tip saddr { 10.0.0.1, 10.0.0.2,
\t\t\t     10.0.0.3 } counter packets 7 bytes 400 drop
\t\tcounter packets 0 bytes 0 drop
\t}

\tchain nat/PREROUTING {
\t\ttype nat hook prerouting priority dstnat; policy accept;
\t}

\tct helper ftp {
\t\ttype \"ftp\" protocol tcp
\t\tl3proto ip
\t}
}
";

    #[test]
    fn listing_objects() {
        let (first, objs, last) = objects(LISTING).unwrap();
        assert_eq!((first, last), ("table ip shorewallng {", "}"));
        let kinds: Vec<(&str, &str, usize)> = objs.iter().map(|o| (o.kind, o.name, o.lines.len())).collect();
        assert_eq!(kinds, [("set", "SW_DBL4", 4), ("chain", "INPUT", 6), ("chain", "net-fw", 5), ("chain", "nat/PREROUTING", 3), ("ct", "ftp", 4)]);
        // handles (-a)
        let (_, objs, _) = objects("table ip shorewallng { # handle 3\n\tchain INPUT { # handle 1\n\t\tjump x # handle 4\n\t}\n}\n").unwrap();
        assert_eq!((objs[0].kind, objs[0].name), ("chain", "INPUT"));
        for bad in ["", "table ip x {\n", "x\n}\n", "table ip x {\n\tchain a {\n}\n", "table ip x {\n\t\tchain a {\n\t}\n}\n", "table ip x {\n\tchain\n\t}\n}\n"] {
            assert_eq!(objects(bad), None, "{:?}", bad);
        }
    }

    #[test]
    fn brief_keeps_counted_rules() {
        let (_, objs, _) = objects(LISTING).unwrap();
        assert_eq!(brief_chain(&objs[1]).join("\n"), "\tchain INPUT {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiifname \"lo\" counter packets 3 bytes 180 accept\n\t}");
        // a rule over several lines
        assert_eq!(brief_chain(&objs[2]).join("\n"), "\tchain net-fw {\n\t\tip saddr { 10.0.0.1, 10.0.0.2,\n\t\t\t     10.0.0.3 } counter packets 7 bytes 400 drop\n\t}");
        assert!(brief_chain(&objs[3]).is_empty());
    }

    /// `save` leaves out the rules of the dynamic chain that accept, and
    /// only those; `show opens` keeps only them.
    #[test]
    fn opens_left_out_or_kept() {
        let table = "table ip shorewallng {
\tchain INPUT {
\t\ttype filter hook input priority filter; policy drop;
\t\tcounter packets 0 bytes 0 accept
\t}

\tchain .kdynamic {
\t\tip saddr 10.0.0.1 tcp dport 22 counter packets 0 bytes 0 accept
\t\tip saddr 10.0.0.2 counter packets 3 bytes 9 drop
\t\tip saddr { 10.0.0.3, 10.0.0.4,
\t\t\t     10.0.0.5 } counter packets 0 bytes 0 accept
\t\tip saddr 10.0.0.6 counter packets 0 bytes 0 jump .kreject
\t}
}
";
        let kept = without_opens(table);
        assert_eq!(kept.lines().filter(|l| l.ends_with(" accept")).count(), 1, "{}", kept);
        assert!(kept.contains("\t\tip saddr 10.0.0.2 counter packets 3 bytes 9 drop\n\t\tip saddr 10.0.0.6 ") && !kept.contains("10.0.0.5"), "{}", kept);
        assert_eq!(kept.lines().count(), table.lines().count() - 3);
        assert_eq!(without_opens("table ip shorewallng {\n}\n"), "table ip shorewallng {\n}\n");
        let listed = "table ip shorewallng {\n\tchain .kdynamic { # handle 3\n\t\tip saddr 10.0.0.1 counter packets 0 bytes 0 accept # handle 9\n\t\tip saddr 10.0.0.2 counter packets 0 bytes 0 drop # handle 10\n\t}\n}\n";
        let (_, objs, _) = objects(listed).unwrap();
        assert_eq!(chain_rules(&objs[0], &accepts), ["\tchain .kdynamic { # handle 3", "\t\tip saddr 10.0.0.1 counter packets 0 bytes 0 accept # handle 9", "\t}"]);
        assert!(chain_rules(&objs[0], &|r| accepts(r) && counted(r)).is_empty());
        assert_eq!(without_opens(listed).lines().count(), 5);
    }

    #[test]
    fn reset_arguments() {
        let a = |v: &[&str]| reset_chain_names(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["INPUT", "nat:PREROUTING", "POSTROUTING", "filter:reject", "mangle:tcpre", "raw:PREROUTING"]).unwrap(), ["INPUT", "nat/PREROUTING", "nat/POSTROUTING", ".kreject", "mangle/tcpre", "raw/PREROUTING"]);
        assert_eq!(a(&["net-fw~"]).unwrap(), ["net-fw.t"]);
        assert_eq!(a(&["bogus:INPUT"]).unwrap_err().msg, "Invalid table name (bogus)");
        // the shell takes everything before the last colon as the table
        assert_eq!(a(&["nat:x:y"]).unwrap_err().msg, "Invalid table name (nat:x)");
    }

    #[test]
    fn chains_by_iptables_name() {
        let chains: Vec<String> = ["INPUT", ".kreject", "nat/PREROUTING", "net-fw.t"].iter().map(|s| s.to_string()).collect();
        assert_eq!(table_chain_name(Table::Filter, "reject", &chains), ".kreject");
        assert_eq!(table_chain_name(Table::Filter, "net-fw~", &chains), "net-fw.t");
        assert_eq!(table_chain_name(Table::Nat, "PREROUTING", &chains), "nat/PREROUTING");
        // a name in the table, as it is
        assert_eq!(table_chain_name(Table::Filter, "nat/PREROUTING", &chains), "nat/PREROUTING");
        assert_eq!(table_chain_name(Table::Filter, ".kreject", &chains), ".kreject");
        // neither: the writer's name (nft reports it missing)
        assert_eq!(table_chain_name(Table::Filter, "nosuch", &chains), ".knosuch");
    }
}
