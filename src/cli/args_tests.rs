// SPDX-License-Identifier: GPL-2.0-or-later
//! The command-line corpus: about 280 command lines with what the parser
//! made of them, recorded from the earlier hand-written parsers and kept in
//! `tests/fixtures/cli/corpus.txt`.
//!
//! Each entry is a `$ <command line>` followed by either
//! - `= <result>`: the result, unchanged; or
//! - `- <old result>`, `+ <new result>` and `> <reason>[: <command line>]`:
//!   a deliberate change. When the reason names a command line (the new
//!   form of a replaced one), that line must give the old result.
//!
//! A result is `error`, `help`, `compiler help`, `version`, `no command`,
//! the compile/check `Options`, or the global options, the command and what
//! its own options came to. Error messages are not compared here (see
//! tests/golden/cli/status.txt). `@DIR@` stands for an existing directory.

use super::args::{self, command_options, commands_with_options, Invocation};
use super::show::ShowOptions;
use super::command_names;
use std::collections::BTreeMap;
use std::ffi::OsString;

const CORPUS: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/cli/corpus.txt"));

/// The reasons a result may change, as written after `> `.
const REASONS: &[&str] = &[
    // a form lexopt cannot parse, replaced by the form after the colon
    "replaced",
    // -d and --directory are removed; -c names the directory
    "-d removed",
    // an attached value, as lexopt reads it
    "now accepted",
    // a new option: the new form of a replaced one
    "new option",
    // a global option that has no effect with compile and check
    "no effect with compile and check",
    // an unknown option before the command is an error, not "no command"
    "invalid option",
    // -h in a cluster before compile/check is the global -h
    "help in a cluster",
];

/// A command's options; the long ones only when there are any.
fn neutral(o: &args::CmdOpts, rest: &[String]) -> String {
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for c in &o.letters {
        *counts.entry(*c).or_default() += 1;
    }
    let vals: BTreeMap<char, String> = o.values.iter().cloned().collect();
    let long: BTreeMap<&str, String> = o.long_values.iter().cloned().collect();
    let long = if long.is_empty() { String::new() } else { format!(" long={:?}", long) };
    format!("opts={:?} values={:?}{} rest={:?}", counts, vals, long, rest)
}

/// What the parser makes of a command line.
fn render(argv: &[OsString]) -> String {
    let (g, command, rest) = match args::parse("shorewallng", argv.to_vec()) {
        Ok(Invocation::Help) => return "help".into(),
        Ok(Invocation::Version) => return "version".into(),
        Ok(Invocation::NoCommand) => return "no command".into(),
        Ok(Invocation::CompilerHelp) => return "compiler help".into(),
        Ok(Invocation::Compiler(o)) => return format!("{:?}", o),
        Ok(Invocation::Command { globals, command, args }) => (globals, command, args),
        Err(_) => return "error".into(),
    };
    if !command_names().contains(&command.as_str()) {
        return "error".into();
    }
    let detail = match command.as_str() {
        // the log file only when it is given
        "show" | "list" | "ls" => ShowOptions::from_args(&rest).map(|(o, r)| format!("{:?} rest={:?}", o, r).replace(", log_file: None", "")),
        c if commands_with_options().contains(&c) => command_options(c, &rest).map(|(o, r)| neutral(&o, &r)),
        _ => Ok(format!("rest={:?}", rest)),
    };
    match detail {
        Ok(d) => format!("{:?} {} {}", g, command, d),
        Err(_) => "error".into(),
    }
}

fn words(line: &str, dir: &str) -> Vec<OsString> {
    line.split_whitespace().map(|w| OsString::from(w.replace("@DIR@", dir))).collect()
}

struct Entry {
    line: String,
    old: String,
    new: String,
    reason: Option<String>,
}

fn entries() -> Vec<Entry> {
    let mut v: Vec<Entry> = Vec::new();
    for l in CORPUS.lines() {
        if l.starts_with('#') || l.is_empty() {
            continue;
        }
        if let Some(c) = l.strip_prefix('$') {
            v.push(Entry { line: c.trim().to_string(), old: String::new(), new: String::new(), reason: None });
            continue;
        }
        let e = v.last_mut().expect("a result before the first command line");
        let (tag, text) = l.split_at(2);
        match tag {
            "= " => {
                e.old = text.to_string();
                e.new = text.to_string();
            }
            "- " => e.old = text.to_string(),
            "+ " => e.new = text.to_string(),
            "> " => e.reason = Some(text.to_string()),
            _ => panic!("bad corpus line: {}", l),
        }
    }
    v
}

#[test]
fn corpus() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().to_str().unwrap().to_string();
    let run = |line: &str| render(&words(line, &dir)).replace(&dir, "@DIR@");
    // SW_CORPUS_WRITE=<file> writes what the parser gives now, in the `=` form
    if let Ok(out) = std::env::var("SW_CORPUS_WRITE") {
        let text: String = entries().iter().map(|e| format!("$ {}\n= {}\n", e.line, run(&e.line))).collect();
        std::fs::write(out, text).unwrap();
    }
    let entries = entries();
    assert!(entries.len() > 250, "only {} entries", entries.len());
    let mut errors = Vec::new();
    for e in &entries {
        assert!(!e.old.is_empty() && !e.new.is_empty(), "{}: incomplete entry", e.line);
        let got = run(&e.line);
        if got != e.new {
            errors.push(format!("$ {}\n  expected: {}\n  got:      {}", e.line, e.new, got));
        }
        match &e.reason {
            None => assert_eq!(e.old, e.new, "{}: a changed result needs a reason", e.line),
            Some(r) => {
                assert_ne!(e.old, e.new, "{}: a reason without a change", e.line);
                let (kind, equivalent) = match r.split_once(": ") {
                    Some((k, eq)) => (k, Some(eq)),
                    None => (r.as_str(), None),
                };
                assert!(REASONS.contains(&kind), "{}: unknown reason {:?}", e.line, kind);
                if matches!(kind, "replaced" | "-d removed") {
                    let eq = equivalent.unwrap_or_else(|| panic!("{}: the new form is missing", e.line));
                    assert_eq!(e.new, "error", "{}: a replaced form must be rejected", e.line);
                    let got = run(eq);
                    if got != e.old {
                        errors.push(format!("$ {} (the new form of {})\n  expected: {}\n  got:      {}", eq, e.line, e.old, got));
                    }
                }
            }
        }
    }
    assert!(errors.is_empty(), "{} corpus lines differ:\n{}", errors.len(), errors.join("\n"));
}
