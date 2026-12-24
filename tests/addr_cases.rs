// SPDX-License-Identifier: GPL-2.0-or-later
//! `ipcalc`, `ipdecimal` and `iprange` against the expected results of
//! `tests/fixtures/addresses/cases.txt`, which were computed independently
//! of shorewallng (the fixture's header gives its format). Unlike the
//! snapshot of `tests/addr_golden.rs`, this fixture is never rewritten from
//! the binary's output: each line states what a correct IPv4 calculator
//! answers, or that the input is refused (exit status 2, nothing on
//! standard output, an error naming the input).
//!
//! A case marked `~ <reason>` is known to fail; `make test` skips it, and
//! [`known_failures`] (run with `--ignored`) runs only those cases, so a fix
//! can drop the mark once that test passes for it.

use std::path::PathBuf;
use std::process::Command;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/addresses/cases.txt")
}

/// What a case expects.
#[derive(Debug)]
enum Expect {
    /// Exit status 0, this standard output, no standard error.
    Output(String),
    /// Exit status 2, no standard output, standard error with `ERROR:` and this text.
    Refused(String),
}

#[derive(Debug)]
struct Case {
    /// Line number of the `$` line.
    lineno: usize,
    args: Vec<String>,
    expect: Expect,
    /// Why the case fails at present (`~`).
    known_failure: Option<String>,
}

/// One argument of a `$` line, with its escapes undone.
fn unescape(word: &str) -> String {
    if word == "\\e" {
        return String::new();
    }
    let mut s = String::new();
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            s.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => s.push(' '),
            Some('t') => s.push('\t'),
            Some('n') => s.push('\n'),
            Some('\\') => s.push('\\'),
            other => panic!("bad escape \\{:?} in {:?}", other, word),
        }
    }
    s
}

fn read_cases() -> Vec<Case> {
    let text = std::fs::read_to_string(fixture()).unwrap();
    let mut cases: Vec<Case> = Vec::new();
    for (i, l) in text.lines().enumerate() {
        let lineno = i + 1;
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some(cmd) = l.strip_prefix("$ ") {
            cases.push(Case { lineno, args: cmd.split(' ').map(unescape).collect(), expect: Expect::Output(String::new()), known_failure: None });
            continue;
        }
        let c = cases.last_mut().unwrap_or_else(|| panic!("line {}: no command line before it", lineno));
        if let Some(out) = l.strip_prefix("> ").or(if l == ">" { Some("") } else { None }) {
            match &mut c.expect {
                Expect::Output(s) => {
                    s.push_str(out);
                    s.push('\n');
                }
                Expect::Refused(_) => panic!("line {}: output after a refusal", lineno),
            }
        } else if let Some(name) = l.strip_prefix("! ") {
            assert!(matches!(&c.expect, Expect::Output(s) if s.is_empty()), "line {}: a refusal after output", lineno);
            c.expect = Expect::Refused(name.to_string());
        } else if let Some(reason) = l.strip_prefix("~ ") {
            assert!(c.known_failure.is_none(), "line {}: a second reason", lineno);
            c.known_failure = Some(reason.to_string());
        } else {
            panic!("line {}: unexpected {:?}", lineno, l);
        }
    }
    cases
}

/// The difference between what the case expects and what the binary did,
/// or `None` when it did what the case expects.
fn check(c: &Case) -> Option<String> {
    let o = Command::new(env!("CARGO_BIN_EXE_shorewallng")).args(&c.args).output().expect("run");
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    let status = o.status.code().unwrap_or(-1);
    let good = match &c.expect {
        Expect::Output(want) => status == 0 && stdout == want.as_str() && stderr.is_empty(),
        Expect::Refused(name) => status == 2 && stdout.is_empty() && stderr.contains("ERROR:") && stderr.contains(name.as_str()),
    };
    if good {
        None
    } else {
        Some(format!("line {}: {:?}\n  expected: {:?}\n  got:      status {} stdout {:?} stderr {:?}", c.lineno, c.args, c.expect, status, stdout, stderr))
    }
}

#[test]
fn independent_expectations() {
    let cases = read_cases();
    // every tool, both outcomes
    for tool in ["ipcalc", "ipdecimal", "iprange"] {
        let of = |refused: bool| cases.iter().filter(|c| c.args.iter().any(|a| a == tool) && matches!(c.expect, Expect::Refused(_)) == refused).count();
        assert!(of(false) >= 20 && of(true) >= 20, "{}: {} answers and {} refusals", tool, of(false), of(true));
    }
    let failures: Vec<String> = cases.iter().filter(|c| c.known_failure.is_none()).filter_map(check).collect();
    assert!(failures.is_empty(), "{} of {} cases differ from the expected results:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// The cases marked `~`: each must pass before its mark is removed.
#[test]
#[ignore = "runs the cases known to fail at present"]
fn known_failures() {
    let cases = read_cases();
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|c| c.known_failure.as_ref().and_then(|r| check(c).map(|f| format!("{}\n  marked: {}", f, r))))
        .collect();
    assert!(failures.is_empty(), "{} known failures still fail:\n{}", failures.len(), failures.join("\n"));
}
