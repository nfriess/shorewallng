// SPDX-License-Identifier: GPL-2.0-or-later
//! The repository's own text refers only to what is in the repository.
//!
//! The port was made with the help of notes, task lists and work logs that
//! are not part of the repository. References to them ("plan 7.3",
//! "phase 12", their file names) mean nothing to a reader of the code, and
//! module comments that describe how a module was ported, rather than what
//! it does, go stale. This test fails on either:
//!
//! * a reference to those documents in a source, test, documentation,
//!   packaging, shipped-data or build file ([`FORBIDDEN`]);
//! * a module comment (`//!`) in `src/` that describes the porting state
//!   ([`STALE_MODULE_DOC`]), or a file in `src/` without a module comment.
//!
//! Scanned: `src/`, `tests/`, `docs/`, `pkg/`, `share/` and the files at the
//! top of the repository. Not scanned (see [`skipped`]):
//! * this file, which holds the patterns and examples of what they catch;
//! * `docs/CRITIC.md`, a dated code review that keeps its own section and
//!   finding numbers;
//! * the golden snapshots (`tests/golden/<case>/`,
//!   `tests/golden/extra/<name>/expected/` and `tests/golden-nft/`) and the
//!   Perl reference outputs
//!   (`tests/cases/<case>/perl/`): program output, which contains the
//!   compiler's progress message "MAC Filtration -- Phase 1...";
//! * `largetest/` (private, not in the repository) and `target/`, which are
//!   not under the scanned directories.
//!
//! Ordinary uses of the words ("the build phase", "if you plan to use") are
//! not matched: the patterns need a number or a section after the word.

use std::path::{Path, PathBuf};

use regex_lite::Regex;

/// References to documents outside the repository (case-insensitive).
const FORBIDDEN: &[(&str, &str)] = &[
    (r"\bplans?\s+(section\s+)?[0-9]", "a numbered plan section"),
    (r"\bplan\s+S[0-9]", "a plan decision"),
    (r"\bplan\s+R[0-9]", "a plan decision"),
    (r"\(plan\b", "a plan reference"),
    (r"(^|[^a-z])(the|porting|refactoring)[ _]plans?([^a-z]|$)", "a plan reference"),
    (r"\bphases?\s+[0-9]", "a numbered phase"),
    (r"secondconversion|firstconversion|refactorplan", "a plan file"),
    (r"\bPROGRESS\.md\b", "the progress log"),
    (r"\brefactor", "the refactoring"),
];

/// Porting-state claims in `//!` module comments (case-insensitive).
const STALE_MODULE_DOC: &[(&str, &str)] = &[
    (r"not\s+(yet\s+)?ported\s+yet|not\s+yet\s+ported", "porting state"),
    (r"ported\s+in\s+stages|as\s+they\s+are\s+ported", "porting state"),
    (r"(sample|example)\s+configurations?\s+(need|needs|exercise)", "a claim about the samples"),
    (r"(reported|fail|fails|return|returns)\s+(as\s+)?(an\s+)?(explicit\s+)?`?unsupported", "a claim about unported features"),
    (r"unsupported\s+yet", "porting state"),
];

/// Every pattern above contains one of these words; a line without any of
/// them is not matched against the patterns (the regular expressions are
/// slow on the whole tree in a debug build).
const KEYWORDS: &[&str] = &["plan", "phase", "conversion", "progress", "refactor", "ported", "configuration", "unsupported"];

/// Program output that matches a pattern above and may appear in the
/// scanned files.
const ALLOWED: &[&str] = &["MAC Filtration -- Phase"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Files that are not scanned (see the module comment), by their path
/// relative to the repository root, with `/` separators.
fn skipped(rel: &str) -> bool {
    if rel == "docs/CRITIC.md" || rel == "tests/doc_refs.rs" {
        return true;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
        // tests/cases/<case>/perl/...
        ["tests", "cases", _, "perl", ..] => true,
        // tests/golden/extra/<name>/expected/...: snapshots; the case.toml
        // and config/ are inputs and are scanned
        ["tests", "golden", "extra", _, "expected", ..] => true,
        ["tests", "golden", "extra", ..] => false,
        // tests/golden/<case>/... and tests/golden/cli/...: snapshots
        ["tests", "golden", _, ..] => true,
        // tests/golden-nft/...: the nftables snapshots
        ["tests", "golden-nft", ..] => true,
        _ => false,
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            walk(&p, out);
        } else if ft.is_file() {
            out.push(p);
        }
    }
}

/// Every scanned file: the directories that exist (a packaging build tree
/// may lack some) and the regular files at the top of the repository.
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

fn compile(table: &[(&str, &'static str)]) -> Vec<(Regex, &'static str)> {
    table.iter().map(|(p, what)| (Regex::new(&format!("(?i){}", p)).unwrap(), *what)).collect()
}

/// The `line` with the allowed program output removed.
fn without_allowed(line: &str) -> String {
    ALLOWED.iter().fold(line.to_string(), |l, a| l.replace(a, ""))
}

fn matches(pats: &[(Regex, &'static str)], text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if !KEYWORDS.iter().any(|k| lower.contains(k)) {
        return None;
    }
    let text = without_allowed(text);
    pats.iter().find(|(re, _)| re.is_match(&text)).map(|(_, what)| *what)
}

#[test]
fn no_references_to_documents_outside_the_repository() {
    let pats = compile(FORBIDDEN);
    let files = scanned_files();
    assert!(files.iter().any(|(rel, _)| rel == "src/lib.rs"), "the scan found no sources under {}", root().display());
    let mut found = Vec::new();
    for (rel, path) in &files {
        // binary files (none today) are not text to check
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for (n, line) in text.lines().enumerate() {
            if let Some(what) = matches(&pats, line) {
                found.push(format!("{}:{}: {}: {}", rel, n + 1, what, line.trim()));
            }
        }
    }
    assert!(found.is_empty(), "references to documents outside the repository; describe the code as it is instead:\n{}", found.join("\n"));
}

/// The lines of a file's `//!` comment, trimmed, with their line numbers.
fn module_doc(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .filter_map(|(n, l)| l.trim_start().strip_prefix("//!").map(|d| (n + 1, d.trim().to_string())))
        .collect()
}

#[test]
fn module_comments_describe_the_code() {
    let pats = compile(STALE_MODULE_DOC);
    let mut found = Vec::new();
    for (rel, path) in scanned_files() {
        if !(rel.starts_with("src/") && rel.ends_with(".rs")) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let doc = module_doc(&text);
        if doc.is_empty() {
            found.push(format!("{}: no module comment (//!) saying what the module does", rel));
            continue;
        }
        // each line together with the next, so that a phrase split over
        // two lines is found once, at its first line
        for (i, (n, line)) in doc.iter().enumerate() {
            let next = doc.get(i + 1).map(|(_, l)| l.as_str()).unwrap_or("");
            if let Some(what) = matches(&pats, &format!("{} {}", line, next)) {
                if matches(&pats, next).is_none() {
                    found.push(format!("{}:{}: {}: {}", rel, n, what, line));
                }
            }
        }
    }
    assert!(found.is_empty(), "module comments that do not describe the code as it is:\n{}", found.join("\n"));
}

#[test]
fn the_patterns_tell_references_from_ordinary_words() {
    let refs = compile(FORBIDDEN);
    for hit in [
        "Errors, warnings and progress messages (plan 7.3).",
        "No shorewallrc is installed (plan S6)",
        "Changes for shorewallng (plan R8).",
        "Feature removed (plan section 8).",
        "Unit tests of the dynamic commands (phase 13)",
        "being ported in stages (phases 10-13)",
        "see docs/secondconversion.html",
        "fn defaults_follow_the_plan()",
        "Deviation from the plan",
        "a refactoring step",
    ] {
        assert!(matches(&refs, hit).is_some(), "not caught: {}", hit);
    }
    for ordinary in [
        "If you do not plan to use traffic shaping for a device",
        "Compiling MAC Filtration -- Phase 1...",
        "the build phase of the package",
        "Perl's string to number conversion",
        "Convert with Shorewall 5.2 first; all conversions",
        "setup_mac_lists(&mut self, phase: u32)",
    ] {
        assert!(matches(&refs, ordinary).is_none(), "wrongly caught: {}", ordinary);
    }
    let stale = compile(STALE_MODULE_DOC);
    for hit in [
        "Phases are added as they are ported; anything",
        "Only what the sample configurations need is ported; anything else returns an",
        "lists, MAC addresses, ipsets and similar are reported as `Unsupported` by the",
        "address ranges, runtime address variables, rate limits ...) return `Unsupported` instead",
        "not ported yet is an explicit \"unsupported yet\" error.",
    ] {
        assert!(matches(&stale, hit).is_some(), "not caught: {}", hit);
    }
    assert!(matches(&stale, "MODULESDIR handling is not ported): the probes rely on module autoloading.").is_none());
}
