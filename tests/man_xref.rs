// SPDX-License-Identifier: GPL-2.0-or-later
//! Cross-check of the man pages against the code: the
//! options documented in shorewallng.conf(5) against the conf reader, and
//! the commands and command-line options documented in shorewallng(8)
//! against the CLI command table and option table. The options the conf
//! reader rejects and the commands that only print a hint are checked
//! against docs/MIGRATION.md, which lists them.
//! The DocBook sources in docs/man are parsed directly (no xsltproc).
//!
//! shorewallng.conf.xml layout relied on here: the OPTIONS refsect1 holds
//! one `<term>NAME=...</term>` per accepted option.
//!
//! MIGRATION.md layout: the tables of section 5 ("## 5. ...") have the
//! rejected option names in their first column ("LOGRATE, LOGBURST");
//! the table of section 11 names the removed commands in backquotes.
//!
//! shorewallng.xml layout: the Commands refsect1 has one top-level
//! `<term>` per command, starting with the command name (aliases separated
//! by ", ").
//!
//! The command-line options in shorewallng.xml: the Global Options refsect1
//! has one top-level `<term>` per global option (`<option>` elements); the
//! `check` entry of Commands has a nested `<variablelist>` with the
//! compile/check options; each `<cmdsynopsis>` of the synopsis lists a
//! command's own options as `<arg>-x ...</arg>`; options a command accepts
//! and ignores are named (`<option>`) in the text of its Commands entry,
//! which ends at the first `</varlistentry>` indented by six spaces.

use std::collections::BTreeSet;
use std::path::PathBuf;

use shorewallng::cli::args::{Opt, Scope, OPTIONS};
use shorewallng::config::conf::{Opt as ConfOpt, RawConf};
use shorewallng::config::migration::REMOVED_OPTIONS;
use shorewallng::family::Family;
use shorewallng::diag::ErrorKind;

/// Accepted option names that need no entry of their own, with the reason.
const UNDOCUMENTED_OK: &[(&str, &str)] = &[];

fn man_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/man")
}

fn read(page: &str) -> String {
    let p = man_dir().join(page);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e))
}

/// The body of the section of docs/MIGRATION.md whose heading starts
/// with `## <number>.`, up to the next `## ` heading.
fn migration_section(number: u32) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/MIGRATION.md");
    let doc = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
    let head = format!("## {}. ", number);
    let start = doc.lines().position(|l| l.starts_with(&head)).unwrap_or_else(|| panic!("no section {} in MIGRATION.md", number));
    doc.lines().skip(start + 1).take_while(|l| !l.starts_with("## ")).collect::<Vec<_>>().join("\n")
}

/// The option names in the first column of the tables of MIGRATION.md
/// section 5: the options the conf reader rejects.
fn migration_rejected_options() -> BTreeSet<String> {
    let mut v = BTreeSet::new();
    for line in migration_section(5).lines() {
        let Some(row) = line.strip_prefix('|') else { continue };
        let first = row.split('|').next().unwrap_or("");
        for name in first.split(',').map(str::trim) {
            if !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
                v.insert(name.to_string());
            }
        }
    }
    v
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

fn names_in(s: &str) -> BTreeSet<String> {
    terms(s).iter().flat_map(|(_, t)| option_names(t)).collect()
}

/// (accepted, rejected): the option names the conf reader accepts (in
/// either family) and those it rejects outright, from the option table and
/// the candidates.
fn reader_names(candidates: &BTreeSet<String>) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut accepted = BTreeSet::new();
    let mut rejected = BTreeSet::new();
    for family in [Family::Ipv4, Family::Ipv6] {
        let conf = RawConf::new(family);
        let mut all: BTreeSet<String> = ConfOpt::ALL.iter().map(|o| o.name().to_string()).collect();
        all.extend(candidates.iter().cloned());
        for name in all {
            match conf.check_option_name(&name) {
                Ok(o) => {
                    accepted.insert(o.name().to_string());
                }
                // not an option (of this family)
                Err(e) if e.kind() == Some(ErrorKind::Undefined) => {}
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
    let doc_rejected = migration_rejected_options();

    assert!(documented.len() > 100, "only {} options found: has the page layout changed?", documented.len());
    assert!(doc_rejected.len() > 20, "only {} removed options found in MIGRATION.md: has its layout changed?", doc_rejected.len());
    let mut candidates = documented.clone();
    candidates.extend(doc_rejected.iter().cloned());
    candidates.extend(REMOVED_OPTIONS.iter().map(|r| r.name.to_string()));
    let (accepted, rejected) = reader_names(&candidates);
    let ok: BTreeSet<String> = UNDOCUMENTED_OK.iter().map(|(n, _)| n.to_string()).collect();

    let mut errors = Vec::new();
    for n in &documented {
        if !accepted.contains(n) {
            errors.push(format!("{} is documented in OPTIONS but the conf reader does not accept it", n));
        }
    }
    for n in &doc_rejected {
        if !rejected.contains(n) {
            errors.push(format!("{} is listed as removed in MIGRATION.md but the conf reader does not reject it", n));
        }
    }
    for n in &accepted {
        if !documented.contains(n) && !ok.contains(n) {
            errors.push(format!("{} is accepted by the conf reader but not documented", n));
        }
    }
    for n in &rejected {
        if !doc_rejected.contains(n) {
            errors.push(format!("{} is rejected by the conf reader but not listed in MIGRATION.md section 5", n));
        }
    }
    for n in &ok {
        if !accepted.contains(n) {
            errors.push(format!("{} is in UNDOCUMENTED_OK but the conf reader does not accept it", n));
        }
    }
    // the table of removed options
    for r in REMOVED_OPTIONS {
        if !doc_rejected.contains(r.name) {
            errors.push(format!("{} is a removed option but not listed in MIGRATION.md section 5", r.name));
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
    let notsupported = migration_section(11);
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
        if !notsupported.contains(&format!("`{}`", c)) {
            errors.push(format!("dropped command {} is not listed in MIGRATION.md section 11", c));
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

/// The EXIT STATUS section of shorewallng(8) has a table with one row per
/// group of commands: the first `<entry>` of a row names them
/// (`<command>name</command>`). Every command of the CLI is in it once.
#[test]
fn exit_status_table_covers_every_command() {
    let doc = read("shorewallng.xml");
    let section = refsect1(&doc, "EXIT STATUS");
    let table = section.split("<informaltable>").nth(1).expect("no table in EXIT STATUS").split("</informaltable>").next().unwrap();
    let mut listed = Vec::new();
    for row in table.split("<row>").skip(2) {
        let first = row.split("<entry>").nth(1).unwrap().split("</entry>").next().unwrap();
        for part in first.split("<command>").skip(1) {
            listed.push(part.split("</command>").next().unwrap().to_string());
        }
    }
    let dropped: BTreeSet<String> = shorewallng::cli::dropped_command_names().iter().map(|s| s.to_string()).collect();
    let mut errors = Vec::new();
    for c in shorewallng::cli::command_names() {
        // `blacklist!` is a form of blacklist
        if dropped.contains(c) || c == "blacklist!" {
            continue;
        }
        match listed.iter().filter(|l| *l == c).count() {
            1 => {}
            n => errors.push(format!("command {} is in the exit-status table {} times", c, n)),
        }
    }
    for l in &listed {
        if !shorewallng::cli::command_names().contains(&l.as_str()) {
            errors.push(format!("{} in the exit-status table is not a command", l));
        }
    }
    assert!(errors.is_empty(), "shorewallng(8) EXIT STATUS:\n{}", errors.join("\n"));
}

/// The option names in `<option>` elements: "-x", "--family" (without
/// "=..."); words that are not options (`from`, `nolock`) are left out.
fn option_tokens(s: &str) -> BTreeSet<String> {
    s.split("<option>")
        .skip(1)
        .map(|p| text(p.split("</option>").next().unwrap()))
        .filter(|t| t.starts_with('-') && t.len() > 1)
        .map(|t| t.split('=').next().unwrap().to_string())
        .collect()
}

/// The names of a table row ("-N", "--nolock").
fn row_names(o: &Opt) -> Vec<String> {
    o.short.map(|c| format!("-{}", c)).into_iter().chain(o.long.map(|l| format!("--{}", l))).collect()
}

fn names_of(rows: impl Iterator<Item = &'static Opt>) -> BTreeSet<String> {
    rows.flat_map(row_names).collect()
}

/// Compare the documented and the parsed options of one place.
fn compare(what: &str, documented: &BTreeSet<String>, parsed: &BTreeSet<String>, errors: &mut Vec<String>) {
    for n in documented.difference(parsed) {
        errors.push(format!("{}: {} is documented but not in the option table", what, n));
    }
    for n in parsed.difference(documented) {
        errors.push(format!("{}: {} is in the option table but not documented", what, n));
    }
}

/// The text of a command's top-level entry under Commands.
fn command_entry<'a>(commands: &'a str, command: &str) -> &'a str {
    let start = commands.find(&format!("<term><emphasis role=\"bold\">{}</emphasis>", command)).unwrap_or_else(|| panic!("no Commands entry for {}", command));
    let rest = &commands[start..];
    &rest[..rest.find("\n      </varlistentry>").expect("unterminated entry")]
}

#[test]
fn options_match_the_parser() {
    let doc = read("shorewallng.xml");
    let mut errors = Vec::new();
    // the global options
    let global_doc: BTreeSet<String> = terms(refsect1(&doc, "Global Options")).iter().filter(|(d, _)| *d == 1).flat_map(|(_, t)| option_tokens_text(t)).collect();
    let global = names_of(OPTIONS.iter().filter(|o| matches!(o.scope, Scope::Global | Scope::GlobalAll | Scope::Shared)));
    assert!(global.len() > 15, "{:?}", global);
    compare("global options", &global_doc, &global, &mut errors);
    // the compile/check options: the nested list of the check entry
    let commands = refsect1(&doc, "Commands");
    let check = command_entry(commands, "check");
    let compiler_doc: BTreeSet<String> = terms(check).iter().filter(|(d, _)| *d == 1).flat_map(|(_, t)| option_tokens_text(t)).collect();
    let compiler = names_of(OPTIONS.iter().filter(|o| matches!(o.scope, Scope::Shared | Scope::Compiler)));
    compare("compile/check options", &compiler_doc, &compiler, &mut errors);
    // each command's options: the synopsis
    let synopsis = doc.split("<refsynopsisdiv>").nth(1).unwrap().split("</refsynopsisdiv>").next().unwrap();
    let mut seen = BTreeSet::new();
    for syn in synopsis.split("<cmdsynopsis>").skip(1) {
        let syn = syn.split("</cmdsynopsis>").next().unwrap();
        let Some(cmd) = syn.split("<command>").nth(1).map(|c| c.split("</command>").next().unwrap()) else { continue };
        if cmd.starts_with("shorewallng") {
            continue;
        }
        let documented: BTreeSet<String> = syn
            .split("<arg")
            .skip(1)
            .map(|a| text(&a[a.find('>').unwrap() + 1..a.find("</arg>").unwrap_or(a.len())]))
            .filter_map(|t| t.split_whitespace().next().filter(|w| w.starts_with('-')).map(str::to_string))
            .collect();
        for c in cmd.split('|').map(|c| c.trim_end_matches("[!]")) {
            seen.insert(c.to_string());
            if c == "compile" || c == "check" {
                continue;
            }
            let parsed = names_of(OPTIONS.iter().filter(|o| !o.ignored && matches!(o.scope, Scope::Command(cs) if cs.contains(&c))));
            compare(&format!("{} (synopsis)", c), &documented, &parsed, &mut errors);
        }
    }
    // every command with options has a synopsis; the ignored options are named in an entry
    for o in OPTIONS {
        let Scope::Command(cs) = o.scope else { continue };
        for c in cs {
            if !seen.contains(*c) {
                errors.push(format!("{} has options but no synopsis", c));
            }
        }
        if o.ignored {
            let named = cs.iter().any(|c| option_tokens(command_entry(commands, c)).iter().any(|n| row_names(o).contains(n)));
            if !named {
                errors.push(format!("{:?} is accepted and ignored by {:?} but not named in their entries", row_names(o), cs));
            }
        }
    }
    assert!(errors.is_empty(), "shorewallng(8) is out of step with the option table:\n{}", errors.join("\n"));
}

/// [`option_tokens`] of a term already reduced to text by [`terms`]: the
/// words that start with a dash, up to an "=".
fn option_tokens_text(term: &str) -> Vec<String> {
    term.split(|c: char| c.is_whitespace() || c == ',' || c == '{' || c == '}' || c == '[' || c == ']')
        .filter(|w| w.starts_with('-') && w.len() > 1)
        .map(|w| w.split('=').next().unwrap().to_string())
        .collect()
}

#[test]
fn parser_helpers() {
    assert_eq!(option_names("ADMINISABSENTMINDED=[Yes|No]"), vec!["ADMINISABSENTMINDED"]);
    assert_eq!(option_names("LOGRATE=, LOGBURST="), vec!["LOGRATE", "LOGBURST"]);
    assert!(option_names("RELATED_DISPOSITION is").is_empty());
    assert_eq!(command_words("list, ls"), vec!["list", "ls"]);
    assert_eq!(command_words("blacklist[!] address"), vec!["blacklist", "blacklist!"]);
    assert_eq!(command_words("check [-r]"), vec!["check"]);
    assert_eq!(option_tokens("<option>-c</option> x, <option>--rc=</option>f <option>from</option>"), ["-c", "--rc"].iter().map(|s| s.to_string()).collect());
    assert_eq!(option_tokens_text("-4, -6, --family={4|6}"), vec!["-4", "-6", "--family"]);
    assert_eq!(text("<emphasis>a</emphasis>\n  &lt;b&gt;"), "a <b>");
    let t = terms("<variablelist><term>a</term><variablelist><term>b</term></variablelist></variablelist>");
    assert_eq!(t, vec![(1, "a".to_string()), (2, "b".to_string())]);
}
