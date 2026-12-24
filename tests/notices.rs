// SPDX-License-Identifier: GPL-2.0-or-later
//! The licence and attribution notices stay where they are.
//!
//! `tests/notices.txt` lists every notice in the repository, one line per
//! file and notice: the file's path (relative to the repository, with `/`
//! separators), a tab, and the notice line exactly as it is in the file.
//! A notice is a copyright line or a credit, a "Derived from" or "Adapted
//! from" header and the modification notice beside it, a licence
//! identifier (`SPDX-License-Identifier`, `License:` in pkg/deb/copyright,
//! `license =` in Cargo.toml, `PKG_LICENSE` of the OpenWrt package), the
//! line of a licence grant that names the licence and its version, the
//! title of a licence text, the author credits of the man pages and of the
//! sample configurations, and the line that `shorewallng version -a`
//! prints.
//!
//! Two tests check the list against the files:
//!
//! * every listed notice is still in its file, as a whole line
//!   ([`every_listed_notice_is_in_its_file`]): an edit that removes or
//!   changes a notice fails;
//! * every line of the scanned files that looks like a notice ([`NOTICE`])
//!   is listed ([`every_notice_is_listed`]): the list stays complete, and a
//!   new or changed notice shows in it.
//!
//! The list may hold lines that no pattern matches (the continuation lines
//! of a copyright field, for example); only the first test checks those.
//! A notice that moves to another file is listed under the new file.
//!
//! Scanned for the second test: `src/`, `tests/`, `docs/`, `pkg/`, `share/`
//! and the files at the top of the repository, as `tests/doc_refs.rs`
//! scans them. Not scanned (see [`skipped`]): this file and the list, which
//! hold the patterns and the notices themselves; the snapshots, which are
//! program output (the compiled scripts copy the headers of `lib.runtime`
//! and `prog.footer`);
//! the guides directly in `docs/` (Markdown) and `CLAUDE.md`, which
//! describe the notices and carry none (`README.md` carries the project's);
//! HTML files directly in `docs/`, which are not part of the repository.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use regex_lite::Regex;

/// Lines that are notices. Each line of a scanned file that matches one of
/// these must be in `tests/notices.txt`.
const NOTICE: &[(&str, &str)] = &[
    (r"SPDX-License-Identifier:", "a licence identifier"),
    (r"(?i)derived from Shorewall", "a derivation notice"),
    (r"Modified for shorewallng since", "a modification notice"),
    (r"Adapted from the OpenWrt", "a derivation notice"),
    (r"tc4shorewall", "the traffic-shaping credit"),
    (r"(?i)\bcopyright\b.*(\(c\)|©|\b(19|20)[0-9]{2}\b)", "a copyright line"),
    (r"\([cC]\)\s*(19|20)[0-9]{2}", "a copyright line"),
    (r"©", "a copyright line"),
    (r"^\s+(19|20)[0-9]{2}(-[0-9]{4})? [A-Za-z]", "a copyright holder"),
    (r"^\t(Thomas M\. Eastep|Paul D\. Gear|Cristian Rodriguez|Francesca Smith)$", "an author credit"),
    (r"(?i)either version 2(\.1)? of the licen[cs]e", "a licence grant"),
    (r"terms of Version 2 of the GNU General Public License", "a licence grant"),
    (r"version 2\.1 of the License", "a licence grant"),
    (r"GNU (LESSER )?GENERAL PUBLIC LICENSE", "a licence text"),
    (r"^License: ", "a licence identifier"),
    (r"^license = ", "a licence identifier"),
    (r"^PKG_LICENSE:=", "a licence identifier"),
    (r"<(firstname|surname)>", "an author credit"),
];

/// The list of notices.
const LIST: &str = "tests/notices.txt";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Files that are not scanned for notices (see the module comment), by
/// their path relative to the repository root.
fn skipped(rel: &str) -> bool {
    if rel == "tests/notices.rs" || rel == LIST || rel == "CLAUDE.md" {
        return true;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
        ["docs", name] => name.ends_with(".html") || name.ends_with(".md"),
        // tests/golden/extra/<name>/expected/...: snapshots; the case.toml
        // and config/ are inputs and are scanned
        ["tests", "golden", "extra", _, "expected", ..] => true,
        ["tests", "golden", "extra", ..] => false,
        // tests/golden/<case>/... and tests/golden/cli/...: snapshots
        ["tests", "golden", _, ..] => true,
        // tests/golden-nft/...: the nftables snapshots
        ["tests", "golden-nft", ..] => true,
        // tests/golden-kernel/...: the transcripts of the kernel tests
        ["tests", "golden-kernel", ..] => true,
        _ => false,
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.filter_map(|e| e.ok()) {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk(&p, out);
        } else if ft.is_file() {
            out.push(p);
        }
    }
}

/// Every scanned file, by its path relative to the repository root.
fn scanned_files() -> Vec<(String, PathBuf)> {
    let root = root();
    let mut files = Vec::new();
    for d in ["src", "tests", "docs", "pkg", "share"] {
        walk(&root.join(d), &mut files);
    }
    if let Ok(rd) = std::fs::read_dir(&root) {
        for e in rd.filter_map(|e| e.ok()) {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                files.push(e.path());
            }
        }
    }
    let mut out: Vec<(String, PathBuf)> = files
        .into_iter()
        .filter_map(|p| {
            let rel = p.strip_prefix(&root).ok()?.to_string_lossy().replace('\\', "/");
            (!skipped(&rel)).then_some((rel, p))
        })
        .collect();
    out.sort();
    out
}

/// The entries of the list: (path, notice line), in the list's order.
fn listed() -> Vec<(String, String)> {
    let text = std::fs::read_to_string(root().join(LIST)).unwrap_or_else(|e| panic!("{}: {}", LIST, e));
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((path, notice)) = line.split_once('\t') else {
            panic!("{}:{}: not <path><TAB><notice>: {}", LIST, n + 1, line);
        };
        assert!(!notice.is_empty(), "{}:{}: no notice after the path", LIST, n + 1);
        out.push((path.to_string(), notice.to_string()));
    }
    out
}

fn patterns() -> Vec<(Regex, &'static str)> {
    NOTICE.iter().map(|(p, what)| (Regex::new(p).unwrap(), *what)).collect()
}

/// Every pattern of [`NOTICE`] needs one of these in the line, or the line
/// to start with white space and a year or with a tab; other lines are not
/// matched against the patterns (the regular expressions are slow on the
/// whole tree in a debug build).
const KEYWORDS: &[&str] = &["SPDX", "erived", "Modified for", "Adapted", "tc4shorewall", "opyright", "(c)", "(C)", "©", "ersion 2", "LICENSE", "icense", "name>"];

fn is_notice<'a>(pats: &'a [(Regex, &'static str)], line: &str) -> Option<&'a str> {
    let year = line.starts_with(char::is_whitespace) && ["19", "20"].iter().any(|y| line.trim_start().starts_with(y));
    if !(year || line.starts_with('\t') || KEYWORDS.iter().any(|k| line.contains(k))) {
        return None;
    }
    pats.iter().find(|(re, _)| re.is_match(line)).map(|(_, what)| *what)
}

#[test]
fn every_listed_notice_is_in_its_file() {
    let entries = listed();
    assert!(entries.iter().any(|(p, _)| p == "COPYING"), "{} lists no notice of COPYING", LIST);
    let mut seen = BTreeSet::new();
    let mut missing = Vec::new();
    for (path, notice) in &entries {
        assert!(seen.insert((path.clone(), notice.clone())), "{}: listed twice: {}\t{}", LIST, path, notice);
        let text = match std::fs::read_to_string(root().join(path)) {
            Ok(t) => t,
            Err(e) => {
                missing.push(format!("{}: cannot read the file ({}); notice: {}", path, e, notice));
                continue;
            }
        };
        if !text.lines().any(|l| l == notice) {
            missing.push(format!("{}: {}", path, notice));
        }
    }
    assert!(
        missing.is_empty(),
        "notices that are no longer in their files (a notice must stay; if it moved, list it under its new file in {}):\n{}",
        LIST,
        missing.join("\n")
    );
}

#[test]
fn every_notice_is_listed() {
    let pats = patterns();
    let list: BTreeSet<(String, String)> = listed().into_iter().collect();
    let files = scanned_files();
    assert!(files.iter().any(|(rel, _)| rel == "src/lib.rs"), "the scan found no sources under {}", root().display());
    let mut unlisted = Vec::new();
    for (rel, path) in &files {
        // binary files are not text to check
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for line in text.lines() {
            if let Some(what) = is_notice(&pats, line) {
                if !list.contains(&(rel.clone(), line.to_string())) {
                    unlisted.push(format!("{}\t{}\t({})", rel, line, what));
                }
            }
        }
    }
    unlisted.dedup();
    assert!(
        unlisted.is_empty(),
        "lines that look like notices but are not in {} (add each as <path><TAB><line>, without the part in parentheses):\n{}",
        LIST,
        unlisted.join("\n")
    );
}

#[test]
fn the_patterns_tell_notices_from_ordinary_lines() {
    let pats = patterns();
    for notice in [
        "// SPDX-License-Identifier: GPL-2.0-or-later",
        "// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.",
        "// Modified for shorewallng since 2026.",
        "// Traffic shaping based on tc4shorewall 0.5, (c) 2005 Arne Bernin.",
        "#     (c) 2010-2018 - Tom Eastep (teastep@shorewall.net)",
        "# Copyright (C) 2006-2014 by the Shorewall Team",
        "#     Copyright 2011 Jonathan Underwood <jonathan.underwood@gmail.com>",
        "Comment: Derived from Shorewall 5.2.9, © Tom Eastep and contributors.",
        "           2005 Arne Bernin <arne@ucbering.de>",
        "\tPaul D. Gear",
        "# it under the terms of Version 2 of the GNU General Public License",
        "#       Free Software Foundation, either version 2 of the license or, at your",
        "    version 2.1 of the License, or (at your option) any later version.",
        "License: LGPL-2.1+",
        "PKG_LICENSE:=GPL-2.0-or-later GPL-2.0-only",
        "      <surname>Eastep</surname>",
        "    out.line(&format!(\"shorewallng: {} (derived from Shorewall 5.2.9)\", crate::VERSION));",
    ] {
        assert!(is_notice(&pats, notice).is_some(), "not caught: {}", notice);
    }
    for ordinary in [
        "            Some(c) => c,",
        "/// the Shorewall version it is derived from",
        "# This program is part of Shorewall.",
        "#	GNU General Public License for more details.",
        "the value is derived from the interface",
    ] {
        assert!(is_notice(&pats, ordinary).is_none(), "wrongly caught: {}", ordinary);
    }
}
