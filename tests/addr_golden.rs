// SPDX-License-Identifier: GPL-2.0-or-later
//! Snapshot tests for the pure commands `ipcalc`, `iprange` and `ipdecimal`:
//! the binary runs each command line of `tests/fixtures/addresses/commands.txt`
//! without privileges; its exit status, standard output and standard error
//! must equal the ones recorded there. `SW_GOLDEN_UPDATE=1` rewrites the file from the
//! binary's output (review every changed line).
//!
//! The input the commands accept and refuse is described in src/cli/addr.rs.
//! [`documented_differences`] checks a few inputs whose answers differ from
//! the shell's arithmetic on purpose: octets or VLSMs with a leading 0
//! followed by 8 or 9 (decimal), non-numeric `ipdecimal` arguments, and
//! malformed addresses and integers (refused).

use std::path::PathBuf;
use std::process::Command;

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/addresses/commands.txt")
}

/// One command line of the fixture: `-<family> <command> <argument>...`,
/// with its exit status, standard output and standard error.
struct Entry {
    line: String,
    status: i32,
    stdout: String,
    stderr: String,
}

/// The fixture's comment header and its entries.
fn read_fixture(text: &str) -> (String, Vec<Entry>) {
    let mut header = String::new();
    let mut entries: Vec<Entry> = Vec::new();
    for l in text.lines() {
        if let Some(cmd) = l.strip_prefix("$ ") {
            entries.push(Entry { line: cmd.to_string(), status: -1, stdout: String::new(), stderr: String::new() });
        } else if let Some(st) = l.strip_prefix("? ") {
            entries.last_mut().expect("a status before the first command line").status = st.parse().expect("an exit status");
        } else if let Some(out) = l.strip_prefix("> ") {
            let e = entries.last_mut().expect("output before the first command line");
            e.stdout.push_str(out);
            e.stdout.push('\n');
        } else if let Some(err) = l.strip_prefix("! ") {
            let e = entries.last_mut().expect("standard error before the first command line");
            e.stderr.push_str(err);
            e.stderr.push('\n');
        } else if entries.is_empty() {
            header.push_str(l);
            header.push('\n');
        } else {
            panic!("unexpected line in {}: {:?}", fixture().display(), l);
        }
    }
    (header, entries)
}

fn write_fixture(header: &str, entries: &[Entry]) -> String {
    let mut t = header.to_string();
    for e in entries {
        t.push_str(&format!("$ {}\n? {}\n", e.line, e.status));
        for l in e.stdout.lines() {
            t.push_str(&format!("> {}\n", l));
        }
        for l in e.stderr.lines() {
            t.push_str(&format!("! {}\n", l));
        }
    }
    t
}

fn run(cmd: &mut Command) -> (String, i32) {
    let (stdout, _, status) = run_full(cmd);
    (stdout, status)
}

/// Standard output, standard error and exit status.
fn run_full(cmd: &mut Command) -> (String, String, i32) {
    let o = cmd.output().expect("run");
    (String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned(), o.status.code().unwrap_or(-1))
}

#[test]
fn pure_commands_match_their_snapshot() {
    let text = std::fs::read_to_string(fixture()).unwrap();
    let (header, entries) = read_fixture(&text);
    // every command, in both families, with the usage errors
    for cmd in ["ipcalc", "iprange", "ipdecimal"] {
        for family in ["-4", "-6"] {
            assert!(entries.iter().any(|e| e.line.starts_with(&format!("{} {}", family, cmd))), "no {} {} entry", family, cmd);
        }
        assert!(entries.iter().any(|e| e.line == format!("-4 {}", cmd)), "no {} entry without arguments", cmd);
    }
    assert!(entries.len() >= 125, "only {} entries", entries.len());
    let mut now = Vec::new();
    let mut failures = Vec::new();
    for e in &entries {
        assert!(e.stdout.is_empty() || e.stdout.ends_with('\n'));
        let (stdout, stderr, status) = run_full(Command::new(env!("CARGO_BIN_EXE_shorewallng")).args(e.line.split(' ')));
        if (stdout.as_str(), stderr.as_str(), status) != (e.stdout.as_str(), e.stderr.as_str(), e.status) {
            failures.push(format!(
                "{}:\n  recorded ({}): {:?} {:?}\n  now      ({}): {:?} {:?}",
                e.line, e.status, e.stdout, e.stderr, status, stdout, stderr
            ));
        }
        assert!(stdout.is_empty() || stdout.ends_with('\n'), "{}: output without a final newline", e.line);
        assert!(stderr.is_empty() || stderr.ends_with('\n'), "{}: error without a final newline", e.line);
        // a refusal says why, and a success prints no error
        assert_eq!(status != 0, !stderr.is_empty(), "{}: status {} with error {:?}", e.line, status, stderr);
        assert!(status == 0 || stdout.is_empty(), "{}: output with status {}", e.line, status);
        now.push(Entry { line: e.line.clone(), status, stdout, stderr });
    }
    if std::env::var("SW_GOLDEN_UPDATE").is_ok_and(|v| v == "1") {
        std::fs::write(fixture(), write_fixture(&header, &now)).unwrap();
        return;
    }
    assert_eq!(write_fixture(&header, &entries), text, "the fixture is not in its canonical form");
    assert!(failures.is_empty(), "{} of {} differ (SW_GOLDEN_UPDATE=1 rewrites the fixture):\n{}", failures.len(), entries.len(), failures.join("\n"));
}

/// The input the two treat differently on purpose: the shell reads a leading
/// 0 as octal in arithmetic and fails on 08/09, evaluates a non-number as
/// a variable name, and computes with any number of octets and with
/// integers outside 0..4294967295 (wrapping them); shorewallng rejects these
/// or reads them as decimal.
#[test]
fn documented_differences() {
    let bin = env!("CARGO_BIN_EXE_shorewallng");
    for args in [
        &["ipdecimal", "1.2.3.4.5"][..],
        &["ipdecimal", "4294967297"],
        &["ipdecimal", "-1"],
        &["ipcalc", "1.2.3/8"],
        &["iprange", "1.2.3.4.5-1.2.3.4.9"],
    ] {
        let (out, err, status) = run_full(Command::new(bin).args(args));
        assert_eq!((out.as_str(), status), ("", 2), "{:?}", args);
        assert!(err.contains("ERROR: "), "{:?}: {}", args, err);
    }
    let (out, status) = run(Command::new(bin).args(["ipdecimal", "abc"]));
    assert_eq!((out.as_str(), status), ("", 2));
    let (out, status) = run(Command::new(bin).args(["ipdecimal", "08"]));
    assert_eq!((out.as_str(), status), ("", 2));
    let (out, status) = run(Command::new(bin).args(["ipcalc", "1.2.3.08/24"]));
    assert_eq!(status, 0);
    assert!(out.contains("NETWORK=1.2.3.0"), "{}", out);
    let (_, status) = run(Command::new(bin).args(["ipcalc", "1.2.3.4/x"]));
    assert_eq!(status, 2);
}
