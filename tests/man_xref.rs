// SPDX-License-Identifier: GPL-2.0-or-later
//! Cross-check of the man pages (plan phase 14) against the code: the
//! options documented in shorewallng.conf(5) against the conf reader, and
//! the commands documented in shorewallng(8) against the CLI command table.
//! The DocBook sources in docs/man are parsed directly (no xsltproc).
//!
//! shorewallng.conf.xml layout relied on here:
//! - the OPTIONS refsect1 holds one `<term>NAME=...</term>` per supported
//!   option;
//! - the OPTIONS NOT SUPPORTED refsect1 (id="dropped") holds a
//!   `<variablelist role="rejected">` (names the reader rejects) and a
//!   `<variablelist role="ignored">` (names it accepts and ignores) and a
//!   `<variablelist role="limited">` (names it accepts with one setting
//!   only).
//!
//! shorewallng.xml layout: the Commands refsect1 has one top-level
//! `<term>` per command, starting with the command name (aliases separated
//! by ", "); the dropped commands appear as `<command>name</command>` in the
//! NOT SUPPORTED refsect1 (id="notsupported").

use std::collections::BTreeSet;
use std::path::PathBuf;

use shorewallng::config::conf::Conf;
use shorewallng::family::Family;

/// Accepted option names that need no entry of their own, with the reason.
const UNDOCUMENTED_OK: &[(&str, &str)] = &[];

fn man_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/man")
}

fn read(page: &str) -> String {
    let p = man_dir().join(page);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
}

/// The text of the refsect1 whose `<title>` is `title`.
fn refsect1<'a>(doc: &'a str, title: &str) -> &'a str {
    for part in doc.split("<refsect1").skip(1) {
        let body = part.split("</refsect1>").next().unwrap();
        let t = body.split("<title>").nth(1).and_then(|s| s.split("</title>").next()).unwrap_or("");
        if t.trim() == title {
            return body;
        }
    }
    panic!("no refsect1 titled {:?}", title);
}

/// Strip tags, decode the entities used in the pages and collapse
/// white-space.
fn text(s: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    let out = out.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The `<term>` contents of `s`, with their `<variablelist>` nesting depth
/// (1 = the outermost list in `s`).
fn terms(s: &str) -> Vec<(usize, String)> {
    let mut v = Vec::new();
    let mut depth = 0usize;
    let mut rest = s;
    while let Some(i) = rest.find('<') {
        rest = &rest[i..];
        if rest.starts_with("<variablelist") {
            depth += 1;
        } else if rest.starts_with("</variablelist>") {
            depth -= 1;
        } else if rest.starts_with("<term>") {
            let end = rest.find("</term>").expect("unterminated <term>");
            v.push((depth, text(&rest[6..end])));
            rest = &rest[end..];
        }
        rest = &rest[1..];
    }
    v
}

/// The option names (`NAME=`) in a term.
fn option_names(term: &str) -> Vec<String> {
    let mut v = Vec::new();
    let b = term.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_uppercase() && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) {
            let start = i;
            while i < b.len() && (b[i].is_ascii_uppercase() || b[i].is_ascii_digit() || b[i] == b'_') {
                i += 1;
            }
            if i < b.len() && b[i] == b'=' {
                v.push(term[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    v
}

/// The body of the `<variablelist role="role">` in `s`.
fn variablelist<'a>(s: &'a str, role: &str) -> &'a str {
    let open = format!("<variablelist role=\"{}\">", role);
    let i = s.find(&open).unwrap_or_else(|| panic!("no {}", open));
    let body = &s[i + open.len()..];
    &body[..body.find("</variablelist>").expect("unterminated variablelist")]
}

fn names_in(s: &str) -> BTreeSet<String> {
    terms(s).iter().flat_map(|(_, t)| option_names(t)).collect()
}

/// (accepted, rejected): the option names the conf reader accepts (in
/// either family) and those it rejects outright.
fn reader_names(candidates: &BTreeSet<String>) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut accepted = BTreeSet::new();
    let mut rejected = BTreeSet::new();
    for family in [Family::Ipv4, Family::Ipv6] {
        let conf = Conf::new(family);
        let mut all: BTreeSet<String> = conf.iter().map(|(k, _)| k.to_string()).collect();
        all.extend(candidates.iter().cloned());
        for name in all {
            match conf.check_option_name(&name) {
                Ok(Some(n)) => {
                    accepted.insert(n);
                }
                Ok(None) => {}
                Err(_) => {
                    rejected.insert(name);
                }
            }
        }
    }
    (accepted, rejected)
}

#[test]
fn conf_options_match_the_reader() {
    let doc = read("shorewallng.conf.xml");
    let documented = names_in(refsect1(&doc, "OPTIONS"));
    let dropped = refsect1(&doc, "OPTIONS NOT SUPPORTED");
    let doc_rejected = names_in(variablelist(dropped, "rejected"));
    let doc_ignored = names_in(variablelist(dropped, "ignored"));
    let doc_limited = names_in(variablelist(dropped, "limited"));

    assert!(documented.len() > 100, "only {} options found: has the page layout changed?", documented.len());
    let mut candidates = documented.clone();
    candidates.extend(doc_rejected.iter().cloned());
    candidates.extend(doc_ignored.iter().cloned());
    candidates.extend(doc_limited.iter().cloned());
    let (accepted, rejected) = reader_names(&candidates);
    let ok: BTreeSet<String> = UNDOCUMENTED_OK.iter().map(|(n, _)| n.to_string()).collect();

    let mut errors = Vec::new();
    for n in &documented {
        if !accepted.contains(n) {
            errors.push(format!("{} is documented in OPTIONS but the conf reader does not accept it", n));
        }
    }
    for n in &doc_ignored {
        if !accepted.contains(n) {
            errors.push(format!("{} is documented as accepted and ignored but the conf reader does not accept it", n));
        }
        if documented.contains(n) {
            errors.push(format!("{} is documented both as an option and as ignored", n));
        }
    }
    for n in &doc_limited {
        if !accepted.contains(n) {
            errors.push(format!("{} is documented as accepted with one setting but the conf reader does not accept it", n));
        }
        if documented.contains(n) || doc_ignored.contains(n) {
            errors.push(format!("{} is documented twice", n));
        }
    }
    for n in &doc_rejected {
        if !rejected.contains(n) {
            errors.push(format!("{} is documented as rejected but the conf reader does not reject it", n));
        }
    }
    for n in &accepted {
        if !documented.contains(n) && !doc_ignored.contains(n) && !doc_limited.contains(n) && !ok.contains(n) {
            errors.push(format!("{} is accepted by the conf reader but not documented", n));
        }
    }
    for n in &rejected {
        if !doc_rejected.contains(n) {
            errors.push(format!("{} is rejected by the conf reader but not listed under OPTIONS NOT SUPPORTED", n));
        }
    }
    for n in &ok {
        if !accepted.contains(n) {
            errors.push(format!("{} is in UNDOCUMENTED_OK but the conf reader does not accept it", n));
        }
    }
    assert!(errors.is_empty(), "shorewallng.conf(5) is out of step with the conf reader:\n{}", errors.join("\n"));
}

/// The command names at the start of a command term: "list, ls",
/// "blacklist[!] address", "safe-reload, safe-restart [-n] ...".
fn command_words(term: &str) -> Vec<String> {
    let mut v = Vec::new();
    for word in term.split_whitespace() {
        let (w, more) = match word.strip_suffix(',') {
            Some(w) => (w, true),
            None => (word, false),
        };
        if let Some(base) = w.strip_suffix("[!]") {
            v.push(base.to_string());
            v.push(format!("{}!", base));
        } else {
            v.push(w.to_string());
        }
        if !more {
            break;
        }
    }
    v
}

#[test]
fn commands_match_the_cli() {
    let doc = read("shorewallng.xml");
    let documented: BTreeSet<String> = terms(refsect1(&doc, "Commands"))
        .iter()
        .filter(|(d, _)| *d == 1)
        .flat_map(|(_, t)| command_words(t))
        .collect();
    assert!(documented.len() > 40, "only {} commands found: has the page layout changed?", documented.len());
    let notsupported = refsect1(&doc, "NOT SUPPORTED");
    let dropped: BTreeSet<String> = shorewallng::cli::dropped_command_names().iter().map(|s| s.to_string()).collect();
    let implemented: BTreeSet<String> =
        shorewallng::cli::command_names().iter().map(|s| s.to_string()).filter(|c| !dropped.contains(c)).collect();

    let mut errors = Vec::new();
    for c in &documented {
        if !implemented.contains(c) {
            errors.push(format!("command {} is documented but not in the CLI command table", c));
        }
    }
    for c in &implemented {
        if !documented.contains(c) {
            errors.push(format!("command {} is in the CLI command table but not documented", c));
        }
    }
    for c in &dropped {
        if !notsupported.contains(&format!("<command>{}</command>", c)) {
            errors.push(format!("dropped command {} is not listed under NOT SUPPORTED", c));
        }
    }
    // Every command also appears in the synopsis.
    let synopsis = doc.split("<refsynopsisdiv>").nth(1).unwrap().split("</refsynopsisdiv>").next().unwrap();
    let mut in_synopsis = BTreeSet::new();
    for part in synopsis.split("<command>").skip(1) {
        let c = part.split("</command>").next().unwrap();
        for w in c.split('|') {
            in_synopsis.extend(command_words(w));
        }
    }
    for c in &implemented {
        if !in_synopsis.contains(c) {
            errors.push(format!("command {} is missing from the synopsis", c));
        }
    }
    assert!(errors.is_empty(), "shorewallng(8) is out of step with the CLI:\n{}", errors.join("\n"));
}

#[test]
fn parser_helpers() {
    assert_eq!(option_names("ADMINISABSENTMINDED=[Yes|No]"), vec!["ADMINISABSENTMINDED"]);
    assert_eq!(option_names("LOGRATE=, LOGBURST="), vec!["LOGRATE", "LOGBURST"]);
    assert!(option_names("RELATED_DISPOSITION is").is_empty());
    assert_eq!(command_words("list, ls"), vec!["list", "ls"]);
    assert_eq!(command_words("blacklist[!] address"), vec!["blacklist", "blacklist!"]);
    assert_eq!(command_words("check [-r]"), vec!["check"]);
    assert_eq!(text("<emphasis>a</emphasis>\n  &lt;b&gt;"), "a <b>");
    let t = terms("<variablelist><term>a</term><variablelist><term>b</term></variablelist></variablelist>");
    assert_eq!(t, vec![(1, "a".to_string()), (2, "b".to_string())]);
}
