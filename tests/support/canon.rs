// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Ruleset canonicalizer and structural comparison (plan 11.3).
//!
//! Input is either the `--preview` text or a whole generated script. Both are
//! shell fragments made of `cat << __EOF__ >&3` here-documents (iptables-restore
//! input) with a few recognised shell constructs in between. Recognised shell
//! becomes template items; anything else inside the ruleset region of a preview
//! fails loudly.

#![allow(dead_code)]

use indexmap::IndexMap;
use std::collections::{BTreeMap, HashMap, HashSet};

/// What kind of text is being canonicalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// `--preview` output: only ruleset material; unknown shell is an error.
    Preview,
    /// A whole script: rulesets are collected per enclosing shell function.
    Script,
}

/// A canonical item in a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Rule(String),
    /// `for VAR in $LIST; do echo "<rule>" >&3; done`
    Loop { var: String, list: String, rules: Vec<String> },
    /// `[ -f FILE ] && cat FILE >&3`
    Include(String),
    /// `if TEST; then echo "<rule>" >&3 ... fi`
    Cond { test: String, rules: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chain {
    pub policy: String,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Table {
    pub chains: IndexMap<String, Chain>,
}

/// One canonical ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ruleset {
    pub tables: IndexMap<String, Table>,
}

/// All rulesets found in one input, keyed by the enclosing function
/// (`"preview"` for preview input).
pub type Canon = BTreeMap<String, Ruleset>;

// ---------------------------------------------------------------------------
// Parsing: text -> raw rulesets
// ---------------------------------------------------------------------------

/// Substitutions applied before comparing scripts: Perl product names to ours.
pub const RENAMES: &[(&str, &str)] = &[
    ("/var/lib/shorewall6", "/var/lib/shorewallng6"),
    ("/var/lib/shorewall", "/var/lib/shorewallng"),
    ("/etc/shorewall6", "/etc/shorewallng6"),
    ("/etc/shorewall", "/etc/shorewallng"),
    ("/usr/share/shorewall6", "/usr/share/shorewallng"),
    ("/usr/share/shorewall", "/usr/share/shorewallng"),
    ("shorewall6.conf", "shorewallng6.conf"),
    ("shorewall.conf", "shorewallng.conf"),
];

/// Apply the fixed rename substitutions (Perl names to shorewallng names).
/// A name that already continues with `ng` is left alone.
pub fn apply_renames(text: &str) -> String {
    let mut s = text.to_string();
    for (from, to) in RENAMES {
        let mut out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(pos) = rest.find(from) {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + from.len()..];
            if after.starts_with("ng") {
                out.push_str(from);
            } else {
                out.push_str(to);
            }
            rest = after;
        }
        out.push_str(rest);
        s = out;
    }
    s
}

/// Split a line into shell words (quotes removed, backslash escapes honoured).
pub fn shell_words(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut have = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if have {
                    out.push(std::mem::take(&mut cur));
                    have = false;
                }
            }
            '"' => {
                have = true;
                loop {
                    match chars.next() {
                        None => return Err(format!("unterminated double quote in: {}", line)),
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(n @ ('"' | '\\' | '$' | '`')) => cur.push(n),
                            Some(n) => {
                                cur.push('\\');
                                cur.push(n)
                            }
                            None => return Err(format!("dangling backslash in: {}", line)),
                        },
                        Some(n) => cur.push(n),
                    }
                }
            }
            '\'' => {
                have = true;
                loop {
                    match chars.next() {
                        None => return Err(format!("unterminated single quote in: {}", line)),
                        Some('\'') => break,
                        Some(n) => cur.push(n),
                    }
                }
            }
            '\\' => {
                have = true;
                match chars.next() {
                    Some(n) => cur.push(n),
                    None => return Err(format!("dangling backslash in: {}", line)),
                }
            }
            _ => {
                have = true;
                cur.push(c)
            }
        }
    }
    if have {
        out.push(cur);
    }
    Ok(out)
}

#[derive(Default)]
struct RawBuilder {
    ruleset: Ruleset,
    table: Option<String>,
    /// chain of the previous rule, for placing shell items
    last_chain: Option<String>,
}

impl RawBuilder {
    fn raw_line(&mut self, line: &str, loop_ctx: Option<usize>) -> Result<(), String> {
        let _ = loop_ctx;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some(t) = line.strip_prefix('*') {
            let t = t.trim().to_string();
            self.ruleset.tables.entry(t.clone()).or_default();
            self.table = Some(t);
            self.last_chain = None;
            return Ok(());
        }
        if line == "COMMIT" {
            self.table = None;
            self.last_chain = None;
            return Ok(());
        }
        let table = self.table.clone().ok_or_else(|| format!("rule outside a table: {}", line))?;
        let t = self.ruleset.tables.get_mut(&table).expect("table exists");
        if let Some(rest) = line.strip_prefix(':') {
            let w = shell_words(rest)?;
            if w.len() < 2 {
                return Err(format!("bad chain declaration: {}", line));
            }
            let c = t.chains.entry(w[0].clone()).or_default();
            c.policy = w[1].clone();
            return Ok(());
        }
        if line.starts_with("-A ") || line.starts_with("-I ") {
            let w = shell_words(line)?;
            let chain = w.get(1).cloned().ok_or_else(|| format!("bad rule: {}", line))?;
            let rule = normalize_rule(&w[2..])?;
            t.chains.entry(chain.clone()).or_default().items.push(Item::Rule(rule));
            self.last_chain = Some(chain);
            return Ok(());
        }
        Err(format!("unrecognized ruleset line: {}", line))
    }

    fn place(&mut self, item: Item) -> Result<(), String> {
        let table = self.table.clone().ok_or_else(|| "shell item outside a table".to_string())?;
        let chain = self.last_chain.clone().unwrap_or_default();
        let t = self.ruleset.tables.get_mut(&table).expect("table exists");
        t.chains.entry(chain).or_default().items.push(item);
        Ok(())
    }
}

/// Does this line open a here-document that feeds the ruleset (`>&3`)?
fn heredoc_target(line: &str) -> Option<(bool, String)> {
    let idx = line.find("<<")?;
    let rest = line[idx + 2..].trim_start();
    let rest = rest.strip_prefix('-').unwrap_or(rest).trim_start();
    let word: String = rest
        .chars()
        .take_while(|c| !c.is_whitespace())
        .filter(|c| *c != '\'' && *c != '"')
        .collect();
    if word.is_empty() {
        return None;
    }
    let to_ruleset = line.contains(">&3");
    Some((to_ruleset, word))
}

fn function_name(line: &str) -> Option<String> {
    // `name() {`, `name()` at column 0 (before any comment)
    let l = line.trim_end();
    if l.starts_with(char::is_whitespace) {
        return None;
    }
    let (name, rest) = l.split_once("()")?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let rest = rest.trim();
    if rest.is_empty() || rest.starts_with('{') || rest.starts_with('#') {
        Some(name.to_string())
    } else {
        None
    }
}

/// Parse text into canonical rulesets.
// Perl: (reference) Chains.pm::create_netfilter_load output shape
pub fn canonicalize(text: &str, source: Source) -> Result<Canon, String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut builders: BTreeMap<String, RawBuilder> = BTreeMap::new();
    let mut func = String::from("preview");
    let mut i = 0;
    let key = |f: &str| f.to_string();
    while i < lines.len() {
        let line = lines[i];
        if source == Source::Script {
            if let Some(f) = function_name(line) {
                func = f;
                i += 1;
                continue;
            }
        }
        let trimmed = line.trim();
        // here-document
        if let Some((to_rs, word)) = heredoc_target(trimmed) {
            let mut body = Vec::new();
            i += 1;
            let mut closed = false;
            while i < lines.len() {
                if lines[i].trim() == word {
                    closed = true;
                    break;
                }
                body.push(lines[i]);
                i += 1;
            }
            if !closed {
                return Err(format!("unterminated here-document '{}'", word));
            }
            i += 1;
            if to_rs {
                let b = builders.entry(key(&func)).or_default();
                for l in body {
                    b.raw_line(l, None).map_err(|e| format!("{}: {}", func, e))?;
                }
            }
            continue;
        }
        // for VAR in $LIST; do ... done
        if let Some(rest) = trimmed.strip_prefix("for ") {
            if let Some((var, list)) = parse_for(rest) {
                let mut j = i + 1;
                let mut rules = Vec::new();
                let mut ok = true;
                let mut ruleset_loop = false;
                while j < lines.len() && lines[j].trim() != "done" {
                    let t = lines[j].trim();
                    if t.is_empty() {
                        j += 1;
                        continue;
                    }
                    match parse_echo_rule(t) {
                        Some(r) => {
                            ruleset_loop = true;
                            rules.push(r)
                        }
                        None => ok = false,
                    }
                    j += 1;
                }
                if ruleset_loop {
                    if !ok {
                        return Err(format!("{}: unrecognized shell inside ruleset loop at line {}", func, i + 1));
                    }
                    let mut norm = Vec::new();
                    for r in rules {
                        let w = shell_words(&r)?;
                        if w.first().map(String::as_str) != Some("-A") || w.len() < 2 {
                            return Err(format!("bad rule in loop: {}", r));
                        }
                        norm.push(format!("{} {}", w[1], normalize_rule(&w[2..])?));
                    }
                    let b = builders.entry(key(&func)).or_default();
                    b.place(Item::Loop { var, list, rules: norm }).map_err(|e| format!("{}: {}", func, e))?;
                    i = j + 1;
                    continue;
                }
            }
        }
        // if TEST; then <echo rules> fi (run-time conditionals around rules)
        if let Some(test) = trimmed.strip_prefix("if ").and_then(|r| r.strip_suffix("; then")) {
            let mut j = i + 1;
            let mut rules = Vec::new();
            let mut ok = true;
            while j < lines.len() && lines[j].trim() != "fi" {
                let t = lines[j].trim();
                if !t.is_empty() {
                    match parse_echo_rule(t) {
                        Some(r) => rules.push(r),
                        None => ok = false,
                    }
                }
                j += 1;
            }
            if ok && !rules.is_empty() {
                let mut norm = Vec::new();
                let mut chain = String::new();
                for r in rules {
                    let w = shell_words(&r)?;
                    if w.first().map(String::as_str) != Some("-A") || w.len() < 2 {
                        return Err(format!("bad rule in conditional: {}", r));
                    }
                    chain = w[1].clone();
                    norm.push(format!("{} {}", w[1], normalize_rule(&w[2..])?));
                }
                let b = builders.entry(key(&func)).or_default();
                b.last_chain = Some(chain);
                b.place(Item::Cond { test: test.trim().to_string(), rules: norm }).map_err(|e| format!("{}: {}", func, e))?;
                i = j + 1;
                continue;
            }
        }
        // [ TEST ] && echo ":CHAIN - [0:0]" >&3 / [ TEST ] && echo "-A ..." >&3 (DOCKER=Yes)
        if let Some((test, body)) = trimmed.strip_prefix("[ ").and_then(|r| r.split_once(" ]")).and_then(|(t, b)| b.trim_start().strip_prefix("&& echo \"").map(|b| (t, b))).and_then(|(t, b)| b.strip_suffix("\" >&3").map(|b| (t, b))) {
            let b = builders.entry(key(&func)).or_default();
            if let Some(rest) = body.strip_prefix(':') {
                let w = shell_words(rest)?;
                let table = b.table.clone().ok_or_else(|| format!("chain declaration outside a table: {}", trimmed))?;
                let t = b.ruleset.tables.get_mut(&table).expect("table exists");
                t.chains.entry(w[0].clone()).or_default().policy = format!("{}?{}", w.get(1).cloned().unwrap_or_default(), test.trim());
                i += 1;
                continue;
            }
            if body.starts_with("-A ") {
                let w = shell_words(&body.replace("\\\"", "\""))?;
                let chain = w[1].clone();
                let norm = format!("{} {}", w[1], normalize_rule(&w[2..])?);
                b.last_chain = Some(chain);
                b.place(Item::Cond { test: test.trim().to_string(), rules: vec![norm] }).map_err(|e| format!("{}: {}", func, e))?;
                i += 1;
                continue;
            }
        }
        // [ -f FILE ] && cat FILE >&3
        if let Some(f) = parse_include(trimmed) {
            let b = builders.entry(key(&func)).or_default();
            b.place(Item::Include(f)).map_err(|e| format!("{}: {}", func, e))?;
            i += 1;
            continue;
        }
        // the arptables part of a preview (Perl: preview_arptables_load); its
        // rules are `-A <rule>` without a chain name and are kept verbatim
        if source == Source::Preview && trimmed == "*filter" {
            let mut rs = Ruleset::default();
            let t = rs.tables.entry("arptables".into()).or_default();
            let mut j = i + 1;
            while j < lines.len() && !lines[j].trim().is_empty() {
                let l = lines[j].trim();
                if let Some(rest) = l.strip_prefix(':') {
                    let w = shell_words(rest)?;
                    t.chains.entry(w[0].clone()).or_default().policy = w.get(1).cloned().unwrap_or_default();
                } else if l != "COMMIT" {
                    t.chains.entry(String::new()).or_default().items.push(Item::Rule(l.to_string()));
                }
                j += 1;
            }
            builders.entry("arptables".into()).or_default().ruleset = rs;
            i = j;
            continue;
        }
        // anything else
        let banner = trimmed.ends_with(" configuration verified");
        if source == Source::Preview && !trimmed.is_empty() && !trimmed.starts_with('#') && !banner {
            return Err(format!("unrecognized shell in preview at line {}: {}", i + 1, trimmed));
        }
        i += 1;
    }
    let mut out = Canon::new();
    for (k, b) in builders {
        out.insert(k, finish(b.ruleset));
    }
    if source == Source::Preview && out.is_empty() {
        return Err("no ruleset found".into());
    }
    Ok(out)
}

fn parse_for(rest: &str) -> Option<(String, String)> {
    // "address in $ALL_BCASTS; do"
    let rest = rest.trim().strip_suffix("do")?.trim().trim_end_matches(';').trim();
    let (var, list) = rest.split_once(" in ")?;
    Some((var.trim().to_string(), list.trim().to_string()))
}

fn parse_echo_rule(line: &str) -> Option<String> {
    // echo "-A Broadcast -d $address -j DROP" >&3
    let rest = line.strip_prefix("echo ")?.trim();
    let rest = rest.strip_suffix(">&3")?.trim();
    let w = shell_words(rest).ok()?;
    if w.len() == 1 {
        Some(w[0].clone())
    } else {
        None
    }
}

fn parse_include(line: &str) -> Option<String> {
    // [ -f ${VARDIR}/.dynamic ] && cat ${VARDIR}/.dynamic >&3
    // [ -s /${VARDIR}/.UPnP ] && cat ${VARDIR}/.UPnP >&3
    let rest = line.strip_prefix("[ -f ").or_else(|| line.strip_prefix("[ -s "))?;
    let (file, rest) = rest.split_once(" ] && cat ")?;
    let (file2, tail) = rest.split_once(' ')?;
    let norm = |f: &str| f.trim().trim_start_matches('/').replace("${VARDIR}", "$VARDIR");
    if norm(file) == norm(file2) && tail.trim() == ">&3" {
        Some(file2.trim().to_string())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Rule normalization
// ---------------------------------------------------------------------------

const BASE_OPTS: &[&str] = &["-p", "-s", "-d", "-i", "-o", "-f", "--source", "--destination", "--in-interface", "--out-interface", "--protocol"];
const STATEFUL: &[&str] = &["limit", "hashlimit", "recent", "connlimit", "statistic", "quota", "nfacct"];
const MARK_OPTS: &[&str] = &["--mark", "--set-mark", "--set-xmark", "--and-mark", "--or-mark", "--xor-mark", "--nfmask", "--ctmask", "--restore-mark"];
const PORT_OPTS: &[&str] = &["--dport", "--sport", "--dports", "--sports", "--ports", "--destination-port", "--source-port"];
/// Protocol-implicit module names (`-m tcp` after `-p tcp`).
const PROTO_MODS: &[&str] = &["tcp", "udp", "icmp", "icmp6", "sctp", "udplite", "dccp", "ah", "esp"];

fn proto_number(p: &str) -> String {
    match p {
        "icmp" => "1",
        "tcp" => "6",
        "udp" => "17",
        "ipv6-icmp" | "icmpv6" | "icmp6" => "58",
        "esp" => "50",
        "ah" => "51",
        "gre" => "47",
        "sctp" => "132",
        "udplite" => "136",
        "ospf" => "89",
        "ipencap" | "ipip" => "4",
        "igmp" => "2",
        "all" => "0",
        other => other,
    }
    .to_string()
}

fn service_port(p: &str) -> String {
    match p {
        "ftp" => "21",
        "ssh" => "22",
        "telnet" => "23",
        "smtp" => "25",
        "domain" => "53",
        "bootps" => "67",
        "bootpc" => "68",
        "tftp" => "69",
        "www" | "http" => "80",
        "pop3" => "110",
        "ntp" => "123",
        "imap" | "imap2" => "143",
        "snmp" => "161",
        "https" => "443",
        "submission" => "587",
        "imaps" => "993",
        "pop3s" => "995",
        "dhcpv6-client" => "546",
        "dhcpv6-server" => "547",
        other => other,
    }
    .to_string()
}

fn norm_port_list(v: &str) -> String {
    v.split(',')
        .map(|part| part.split(':').map(service_port).collect::<Vec<_>>().join(":"))
        .collect::<Vec<_>>()
        .join(",")
}

fn parse_num(s: &str) -> Option<u64> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn norm_mark(v: &str) -> String {
    let (val, mask) = match v.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (v, None),
    };
    match (parse_num(val), mask.map(parse_num)) {
        (Some(a), None) => format!("{:#x}", a),
        (Some(a), Some(Some(m))) => format!("{:#x}/{:#x}", a, m),
        _ => v.to_string(),
    }
}

fn norm_addr(v: &str) -> String {
    if let Some(a) = v.strip_suffix("/32") {
        if !a.contains(':') {
            return a.to_string();
        }
    }
    if let Some(a) = v.strip_suffix("/128") {
        if a.contains(':') {
            return a.to_string();
        }
    }
    v.to_string()
}

/// A normalized option: name, negation, arguments.
#[derive(Debug, Clone)]
struct Opt {
    neg: bool,
    name: String,
    args: Vec<String>,
}

impl Opt {
    fn render(&self) -> String {
        let mut s = String::new();
        if self.neg {
            s.push_str("! ");
        }
        s.push_str(&self.name);
        for a in &self.args {
            s.push(' ');
            s.push_str(&quote(a));
        }
        s
    }
}

fn quote(a: &str) -> String {
    if a.is_empty() || a.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", a.replace('"', "\\\""))
    } else {
        a.to_string()
    }
}

/// How many arguments each option takes (for options that need splitting
/// correctly). Unknown `--x` options take arguments until the next `-`-prefixed
/// token that is a known option start; we use a conservative rule instead.
fn is_flag(name: &str) -> bool {
    matches!(
        name,
        "--syn" | "--log-ip-options" | "--log-tcp-options" | "--log-tcp-sequence" | "--log-uid" | "--clamp-mss-to-pmtu" | "--rcheck" | "--update" | "--set" | "--remove" | "--rttl" | "--rsource" | "--rdest" | "--persistent" | "--fragment" | "--notrack" | "--to-destination-ipv6"
    )
}

/// Tokenize options following `-A chain`.
fn tokenize_opts(w: &[String]) -> Result<Vec<Opt>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut neg_next = false;
    while i < w.len() {
        let t = &w[i];
        if t == "!" {
            neg_next = true;
            i += 1;
            continue;
        }
        if !t.starts_with('-') {
            return Err(format!("unexpected token '{}' in rule", t));
        }
        let mut o = Opt { neg: neg_next, name: t.clone(), args: Vec::new() };
        neg_next = false;
        i += 1;
        // old form: `-s ! 1.2.3.4`
        if i < w.len() && w[i] == "!" && !is_flag(&o.name) {
            o.neg = true;
            i += 1;
        }
        let nargs = if is_flag(&o.name) {
            0
        } else {
            // take values until the next token that looks like an option name
            let mut n = 0;
            while i + n < w.len() {
                let v = &w[i + n];
                let looks_opt = v.starts_with('-') && v.len() > 1 && !v.chars().nth(1).is_some_and(|c| c.is_ascii_digit());
                if looks_opt || v == "!" {
                    break;
                }
                n += 1;
                // single-argument options
                if !multi_arg(&o.name) {
                    break;
                }
            }
            n
        };
        o.args = w[i..i + nargs].to_vec();
        i += nargs;
        out.push(o);
    }
    Ok(out)
}

fn multi_arg(name: &str) -> bool {
    // options taking more than one value token
    matches!(name, "--tcp-flags" | "--add-set" | "--del-set" | "--match-set" | "--set-class")
}

/// Normalize the values of one option (marks, ports, state lists).
fn norm_values(o: &Opt) -> Opt {
    let mut r = o.clone();
    if MARK_OPTS.contains(&o.name.as_str()) {
        r.args = o.args.iter().map(|a| norm_mark(a)).collect();
    } else if PORT_OPTS.contains(&o.name.as_str()) {
        r.args = o.args.iter().map(|a| norm_port_list(a)).collect();
    } else if matches!(o.name.as_str(), "--ctstate" | "--state" | "--ctstatus" | "--ctproto") {
        r.args = o
            .args
            .iter()
            .map(|a| {
                let mut v: Vec<&str> = a.split(',').collect();
                v.sort();
                v.join(",")
            })
            .collect();
    }
    r
}

/// Group into blocks, normalize and sort.
fn normalize_rule(w: &[String]) -> Result<String, String> {
    let opts = tokenize_opts(w)?;
    // blocks: (key, rendered options)
    #[derive(Debug)]
    struct Block {
        key: String,
        stateful: bool,
        opts: Vec<String>,
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut target: Option<Vec<String>> = None;
    let mut proto: Option<String> = None;
    let mut cur: Option<usize> = None; // index of block receiving "--" options
    let mut base: Vec<String> = Vec::new();
    let mut iter = opts.into_iter().peekable();
    while let Some(mut o) = iter.next() {
        // target and its options come last
        if o.name == "-j" || o.name == "-g" || o.name == "--jump" || o.name == "--goto" {
            let mut t = vec![format!("{} {}", if o.name.contains('g') { "-g" } else { "-j" }, o.args.join(" "))];
            while let Some(r) = iter.next() {
                if r.name == "-m" && r.args.first().map(String::as_str) == Some("comment") {
                    if iter.peek().is_some_and(|n| n.name == "--comment") {
                        iter.next();
                    }
                    continue;
                }
                t.push(norm_values(&r).render());
            }
            target = Some(t);
            break;
        }
        match o.name.as_str() {
            "-m" | "--match" => {
                let m = o.args.first().cloned().unwrap_or_default();
                if m == "comment" {
                    // drop the comment option that follows
                    if let Some(n) = iter.peek() {
                        if n.name == "--comment" {
                            iter.next();
                        }
                    }
                    cur = None;
                    continue;
                }
                if PROTO_MODS.contains(&m.as_str()) && proto.as_deref().map(proto_number) == Some(proto_number(&m)) {
                    // explicit protocol module: fold into the protocol block
                    let idx = blocks.iter().position(|b| b.key.starts_with("proto:"));
                    cur = idx;
                    continue;
                }
                blocks.push(Block { key: format!("m:{}", m), stateful: STATEFUL.contains(&m.as_str()), opts: Vec::new() });
                cur = Some(blocks.len() - 1);
            }
            "-p" | "--protocol" => {
                let p = o.args.first().cloned().unwrap_or_default();
                let pn = proto_number(&p);
                o.args = vec![pn.clone()];
                proto = Some(p);
                blocks.push(Block { key: format!("proto:{}", pn), stateful: false, opts: vec![o.render()] });
                cur = Some(blocks.len() - 1);
            }
            "-s" | "-d" | "--source" | "--destination" => {
                o.name = if o.name.starts_with("-s") || o.name == "--source" { "-s".into() } else { "-d".into() };
                o.args = o.args.iter().map(|a| a.split(',').map(norm_addr).collect::<Vec<_>>().join(",")).collect();
                base.push(o.render());
                cur = None;
            }
            "-i" | "-o" | "--in-interface" | "--out-interface" => {
                o.name = if o.name == "-i" || o.name == "--in-interface" { "-i".into() } else { "-o".into() };
                base.push(o.render());
                cur = None;
            }
            _ => {
                let mut rendered = norm_values(&o);
                if PORT_OPTS.contains(&o.name.as_str()) {
                    // single-element multiport -> plain option of the protocol block
                    if matches!(o.name.as_str(), "--dports" | "--sports") && rendered.args.len() == 1 && !rendered.args[0].contains(',') {
                        let plain = if o.name == "--dports" { "--dport" } else { "--sport" };
                        rendered.name = plain.into();
                        // move to the protocol block, drop the multiport block if now empty
                        let multiport_cur = cur;
                        if let Some(pi) = blocks.iter().position(|b| b.key.starts_with("proto:")) {
                            blocks[pi].opts.push(rendered.render());
                            if let Some(ci) = multiport_cur {
                                if blocks[ci].key == "m:multiport" && blocks[ci].opts.is_empty() && ci == blocks.len() - 1 {
                                    blocks.pop();
                                    cur = Some(pi);
                                }
                            }
                            continue;
                        }
                    }
                }
                match cur {
                    Some(ci) => blocks[ci].opts.push(rendered.render()),
                    None => {
                        // implicit match options without -m: attach to the protocol block
                        if let Some(pi) = blocks.iter().position(|b| b.key.starts_with("proto:")) {
                            blocks[pi].opts.push(rendered.render());
                        } else {
                            blocks.push(Block { key: "misc".into(), stateful: false, opts: vec![rendered.render()] });
                            cur = Some(blocks.len() - 1);
                        }
                    }
                }
            }
        }
    }
    // single --dport in a lone multiport block with a ranged value stays as is
    // Sort stateless blocks between stateful barriers.
    let mut segments: Vec<Vec<String>> = vec![Vec::new()];
    // base options form one stateless block first
    let mut stateless: Vec<String> = Vec::new();
    if !base.is_empty() {
        base.sort();
        stateless.push(base.join(" "));
    }
    let mut out_parts: Vec<String> = Vec::new();
    for b in &blocks {
        let text = if b.key.starts_with("m:") {
            format!("-m {} {}", &b.key[2..], b.opts.join(" "))
        } else {
            b.opts.join(" ")
        };
        let text = text.trim().to_string();
        if b.stateful {
            // barrier: flush the sorted stateless segment, then the stateful block in place
            let mut seg = std::mem::take(segments.last_mut().expect("segment"));
            seg.sort();
            out_parts.extend(seg);
            out_parts.push(text);
            segments.push(Vec::new());
        } else {
            segments.last_mut().expect("segment").push(text);
        }
    }
    let mut last = segments.pop().unwrap_or_default();
    // base options belong before everything else when there is no earlier barrier
    last.extend(stateless);
    last.sort();
    out_parts.extend(last);
    if let Some(t) = target {
        out_parts.push(t.join(" "));
    }
    Ok(out_parts.join(" ; "))
}

// ---------------------------------------------------------------------------
// Chain identity normalization, empty-chain pruning
// ---------------------------------------------------------------------------

const BUILTIN_CHAINS: &[&str] = &["INPUT", "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING"];

/// Generated chain names (optimizer, hash-based) contain one of these characters.
pub fn is_generated(name: &str) -> bool {
    name.chars().any(|c| matches!(c, '~' | '%' | '@' | '^'))
}

fn target_of(rule: &str) -> Option<&str> {
    let (_, t) = rule.rsplit_once(" ; ").map(|(a, b)| (a, b)).unwrap_or(("", rule));
    let t = t.trim();
    t.strip_prefix("-j ").or_else(|| t.strip_prefix("-g ")).map(|s| s.split(' ').next().unwrap_or(""))
}

fn finish(mut rs: Ruleset) -> Ruleset {
    for table in rs.tables.values_mut() {
        // references in order of appearance from built-in chains
        let mut rename: HashMap<String, String> = HashMap::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = BUILTIN_CHAINS.iter().map(|s| s.to_string()).collect();
        // add every other non-generated chain as a root so their references are walked too
        let mut roots: Vec<String> = table.chains.keys().filter(|k| !is_generated(k) && !BUILTIN_CHAINS.contains(&k.as_str())).cloned().collect();
        roots.sort();
        queue.extend(roots);
        let mut counter = 0;
        let mut qi = 0;
        while qi < queue.len() {
            let name = queue[qi].clone();
            qi += 1;
            if !seen.insert(name.clone()) {
                continue;
            }
            let Some(chain) = table.chains.get(&name) else { continue };
            let mut refs: Vec<String> = Vec::new();
            for it in &chain.items {
                if let Item::Rule(r) = it {
                    if let Some(t) = target_of(r) {
                        refs.push(t.to_string());
                    }
                }
            }
            for t in refs {
                if is_generated(&t) && !rename.contains_key(&t) {
                    counter += 1;
                    rename.insert(t.clone(), format!("~g{}", counter));
                }
                if table.chains.contains_key(&t) {
                    queue.push(t);
                }
            }
        }
        // unreferenced generated chains
        let mut rest: Vec<String> = table.chains.keys().filter(|k| is_generated(k) && !rename.contains_key(*k)).cloned().collect();
        rest.sort();
        for r in rest {
            counter += 1;
            rename.insert(r, format!("~g{}", counter));
        }
        let mut new_chains: IndexMap<String, Chain> = IndexMap::new();
        for (name, mut chain) in std::mem::take(&mut table.chains) {
            for it in &mut chain.items {
                if let Item::Rule(r) = it {
                    for (from, to) in &rename {
                        *r = replace_target(r, from, to);
                    }
                }
            }
            let new_name = rename.get(&name).cloned().unwrap_or(name);
            new_chains.insert(new_name, chain);
        }
        // sort chains by name for stable comparison; rule order inside stays
        new_chains.sort_keys();
        // drop unreferenced empty chains
        let referenced: HashSet<String> = new_chains
            .values()
            .flat_map(|c| c.items.iter())
            .filter_map(|it| match it {
                Item::Rule(r) => target_of(r).map(|s| s.to_string()),
                _ => None,
            })
            .collect();
        new_chains.retain(|name, c| {
            BUILTIN_CHAINS.contains(&name.as_str()) || !c.items.is_empty() || referenced.contains(name) || name.is_empty()
        });
        table.chains = new_chains;
    }
    rs
}

fn replace_target(rule: &str, from: &str, to: &str) -> String {
    let needle_j = format!("-j {}", from);
    let needle_g = format!("-g {}", from);
    let mut out = rule.to_string();
    for (n, p) in [(needle_j, "-j"), (needle_g, "-g")] {
        if let Some(pos) = out.rfind(&n) {
            let end = pos + n.len();
            let ok = out[end..].is_empty() || out[end..].starts_with(' ');
            let start_ok = pos == 0 || out[..pos].ends_with(' ');
            if ok && start_ok {
                out.replace_range(pos..end, &format!("{} {}", p, to));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Rendering and comparison
// ---------------------------------------------------------------------------

impl Ruleset {
    /// Deterministic text form (used for diffs and snapshots).
    pub fn render(&self) -> String {
        let mut s = String::new();
        for (tn, t) in &self.tables {
            s.push_str(&format!("*{}\n", tn));
            for (cn, c) in &t.chains {
                s.push_str(&format!("[{}] policy {}\n", cn, c.policy));
                for it in &c.items {
                    match it {
                        Item::Rule(r) => s.push_str(&format!("  {}\n", r)),
                        Item::Loop { var, list, rules } => {
                            s.push_str(&format!("  for {} in {}:\n", var, list));
                            for r in rules {
                                s.push_str(&format!("    {}\n", r));
                            }
                        }
                        Item::Include(f) => s.push_str(&format!("  include {}\n", f)),
                        Item::Cond { test, rules } => {
                            s.push_str(&format!("  if {}:\n", test));
                            for r in rules {
                                s.push_str(&format!("    {}\n", r));
                            }
                        }
                    }
                }
            }
        }
        s
    }
}

/// Accepted divergence: `(function, table, chain)` pairs; empty chain name means the whole table.
#[derive(Debug, Clone, Default)]
pub struct Accepted(pub Vec<(String, String)>);

fn first_diff(a: &[String], b: &[String]) -> usize {
    a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count()
}

/// Compare two canonical sets. Returns a readable report of the first
/// differing chain, or `None` when equal. Chains listed in `accepted` are skipped.
pub fn compare(perl: &Canon, rust: &Canon, accepted: &Accepted) -> Option<String> {
    let funcs: Vec<&String> = perl.keys().chain(rust.keys().filter(|k| !perl.contains_key(*k))).collect();
    for f in funcs {
        let (Some(a), Some(b)) = (perl.get(f), rust.get(f)) else {
            return Some(format!("ruleset '{}' only present in {}", f, if perl.contains_key(f) { "Perl" } else { "Rust" }));
        };
        let tnames: Vec<&String> = a.tables.keys().chain(b.tables.keys().filter(|k| !a.tables.contains_key(*k))).collect();
        for t in tnames {
            let (Some(ta), Some(tb)) = (a.tables.get(t), b.tables.get(t)) else {
                return Some(format!("[{}] table '{}' only present in {}", f, t, if a.tables.contains_key(t) { "Perl" } else { "Rust" }));
            };
            let cnames: Vec<&String> = ta.chains.keys().chain(tb.chains.keys().filter(|k| !ta.chains.contains_key(*k))).collect();
            for c in cnames {
                if accepted.0.iter().any(|(ch, _)| ch == c) {
                    continue;
                }
                match (ta.chains.get(c), tb.chains.get(c)) {
                    (Some(ca), Some(cb)) => {
                        if ca != cb {
                            let ra: Vec<String> = chain_lines(ca);
                            let rb: Vec<String> = chain_lines(cb);
                            let n = first_diff(&ra, &rb);
                            let mut rep = format!("[{}] table {} chain {}: first difference at line {}\n", f, t, c, n + 1);
                            rep.push_str(&format!("  Perl: {}\n  Rust: {}\n", ra.get(n).map(String::as_str).unwrap_or("<end>"), rb.get(n).map(String::as_str).unwrap_or("<end>")));
                            return Some(rep);
                        }
                    }
                    (Some(_), None) => return Some(format!("[{}] table {} chain {} missing in Rust", f, t, c)),
                    (None, Some(_)) => return Some(format!("[{}] table {} chain {} missing in Perl", f, t, c)),
                    (None, None) => {}
                }
            }
        }
    }
    None
}

fn chain_lines(c: &Chain) -> Vec<String> {
    let mut v = vec![format!("policy {}", c.policy)];
    for it in &c.items {
        match it {
            Item::Rule(r) => v.push(r.clone()),
            Item::Loop { var, list, rules } => {
                v.push(format!("for {} in {}", var, list));
                v.extend(rules.iter().map(|r| format!("  {}", r)));
            }
            Item::Include(f) => v.push(format!("include {}", f)),
            Item::Cond { test, rules } => {
                v.push(format!("if {}", test));
                v.extend(rules.iter().map(|r| format!("  {}", r)));
            }
        }
    }
    v
}
