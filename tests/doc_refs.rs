// SPDX-License-Identifier: GPL-2.0-or-later
//! The repository's own text refers only to what is in the repository.
//!
//! The code was written with the help of notes, task lists and work logs that
//! are not part of the repository. References to them ("plan 7.3",
//! "phase 12", their file names) mean nothing to a reader of the code, and
//! module comments that describe how a module was ported, rather than what
//! it does, go stale. This test fails on either:
//!
//! * a reference to those documents in a source, test, documentation,
//!   packaging, shipped-data or build file ([`FORBIDDEN`]);
//! * a module comment (`//!`) in `src/` that describes the porting state
//!   ([`STALE_MODULE_DOC`]), or a file in `src/` without a module comment;
//! * a line that names the program shorewallng is derived from, or the
//!   language of its compiler ([`ORIGIN`]), or one of its names for what
//!   shorewallng names after itself ([`OLD_NAMES`]), in any scanned file
//!   but the test input data ([`origin_test_data`]), outside the places
//!   that may name them (see [`origin_allowed`]).
//!
//! Scanned: `src/`, `tests/`, `docs/`, `pkg/`, `share/` and the files at the
//! top of the repository. Not scanned (see [`skipped`]):
//! * this file, which holds the patterns and examples of what they catch;
//! * the snapshots (`tests/golden/<case>/`,
//!   `tests/golden/extra/<name>/expected/`, `tests/golden-nft/` and
//!   `tests/golden-kernel/`): program output, which contains the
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

/// The names of the original program and of the language of its
/// compiler, and its last version: "Perl" in any case at the start of a
/// word (`perl_num` too), "Shorewall" or "Shorewall6" as a word of its own
/// (not "Shorewallng", not "SHOREWALL" or the lowercase chain and file
/// names) and "5.2.9".
const ORIGIN: &[(&str, &str)] = &[
    (r"(?i)(^|[^a-z])perl", "Perl"),
    (r"\bShorewall6?\b", "Shorewall"),
    (r"5\.2\.9", "5.2.9"),
];

/// Files that may name the original program: the migration hints, which
/// recognise what a configuration or command line written for it still
/// contains; the documents for its users: the README's history and
/// dropped features, the migration guide, the list of differences and the
/// changelogs (which name the old names an upgrade replaces); the Debian
/// copyright file, which states what is derived from it; and the notice
/// list and its check, whose entries, patterns and examples are notices.
const ORIGIN_FILES: &[&str] = &[
    "src/config/migration.rs",
    "README.md",
    "CHANGELOG.md",
    "docs/MIGRATION.md",
    "docs/DIFFERENCES.md",
    "pkg/deb/changelog",
    "pkg/deb/copyright",
    "tests/notices.txt",
    "tests/notices.rs",
];

/// Whether `rel` is test input data that keeps the text it was made from:
/// the configurations of the test cases (`tests/cases/<case>/config/` and
/// `tests/golden/extra/<name>/config/`), copied from the samples and from
/// configurations written for the original program with their comments,
/// and recorded program output (the capabilities files and nft listings in
/// `tests/fixtures/capabilities/` and `tests/fixtures/nft-json/`). The test
/// code, the `case.toml` files and the other fixtures are checked.
fn origin_test_data(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    matches!(
        parts.as_slice(),
        ["tests", "cases", _, "config", _, ..]
            | ["tests", "golden", "extra", _, "config", _, ..]
            | ["tests", "fixtures", "capabilities", _, ..]
            | ["tests", "fixtures", "nft-json", _, ..]
    )
}

/// Lines of test code that must write an original name as data, as
/// `(file, trimmed line)`. The test fails on an entry that no longer
/// matches a line, so the list cannot go stale.
const ORIGIN_LINES: &[(&str, &str)] = &[
    // the private large test's configuration keeps the original directory
    // and file names, and its migration renames the shell option
    (
        "tests/largetest.rs",
        r#"const IPV4: Fam = Fam { family: Family::Ipv4, source: "shorewall", conf: "shorewall.conf", ng_conf: "shorewallng.conf", capabilities: "ipv4", reference: "ipv4" };"#,
    ),
    ("tests/largetest.rs", r#"const RENAMED_OPTIONS: &[(&str, &str)] = &[("SHOREWALL_SHELL", "SHOREWALLNG_SHELL")];"#),
    ("tests/largetest.rs", r#"assert_eq!(rename_option("SHOREWALL_SHELL=/bin/dash"), "SHOREWALLNG_SHELL=/bin/dash");"#),
    // a packet log line with the prefix of LOGFORMAT="Shorewall:%s:%s:",
    // which the log commands read as well as the default prefix
    (
        "tests/support/sequences.rs",
        r#"format!("{other}  1 09:00:00 {h} kernel: [ 100.000001] Shorewall:net-fw:DROP:IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1 DF PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),"#,
    ),
];


/// The original program's names for the things that shorewallng names
/// after itself: the chain that marks a started firewall (`-L shorewall`,
/// `.kshorewall`), the nat chain of DOCKER=Yes, the script's variables and
/// functions, the option that names the shell, and the generated names
/// of hashlimit tables. Checked where [`ORIGIN`] is.
const OLD_NAMES: &[(&str, &str)] = &[
    (r"\b(shorewall6?_is_started|g_shorewalldir|SHOREWALL_VERSION|SHOREWALL_SHELL)\b", "an old script name"),
    (r"\.kshorewall\b", "the old started chain"),
    (r"(-[LNAFX]|chain|chain_exists|deletechain)\s+'?shorewall\b", "the old started chain"),
    (r#""(shorewall|SHOREWALL)""#, "an old chain name"),
    (r"shorewall\{\}|hashlimit-name shorewall[0-9]", "an old hashlimit table name"),
];

/// The `(file, line)` pairs of `tests/notices.txt`: the licence and
/// attribution notices, which name the original program on purpose.
fn notices() -> std::collections::HashSet<(String, String)> {
    let text = std::fs::read_to_string(root().join("tests/notices.txt")).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
        .map(|(f, n)| (f.to_string(), n.to_string()))
        .collect()
}

/// Whether line `n` (0-based) of `lines` in `rel` may name the original
/// program: a notice listed in `tests/notices.txt` (as a whole line), a
/// line of [`ORIGIN_LINES`], a line with a link to shorewall.org or the
/// line just before one (which introduces it), or a file of
/// [`ORIGIN_FILES`].
fn origin_allowed(rel: &str, lines: &[&str], n: usize, notices: &std::collections::HashSet<(String, String)>) -> bool {
    let line = lines[n];
    ORIGIN_FILES.contains(&rel)
        || notices.contains(&(rel.to_string(), line.to_string()))
        || ORIGIN_LINES.contains(&(rel, line.trim()))
        || line.contains("shorewall.org")
        || lines.get(n + 1).is_some_and(|next| next.contains("shorewall.org"))
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Files that are not scanned (see the module comment), by their path
/// relative to the repository root, with `/` separators.
fn skipped(rel: &str) -> bool {
    if rel == "tests/doc_refs.rs" {
        return true;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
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

fn origin_patterns() -> Vec<(Regex, &'static str)> {
    ORIGIN.iter().chain(OLD_NAMES).map(|(p, what)| (Regex::new(p).unwrap(), *what)).collect()
}

#[test]
fn the_original_program_is_named_only_where_allowed() {
    let pats = origin_patterns();
    let notices = notices();
    let mut found = Vec::new();
    for (rel, path) in scanned_files() {
        if origin_test_data(&rel) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let Some((_, what)) = pats.iter().find(|(re, _)| re.is_match(line)) else { continue };
            if !origin_allowed(&rel, &lines, n, &notices) {
                found.push(format!("{}:{}: {}: {}", rel, n + 1, what, line.trim()));
            }
        }
    }
    assert!(found.is_empty(), "lines that name the original program or its names; describe shorewallng as it is, or move a migration hint to src/config/migration.rs:\n{}", found.join("\n"));
    let stale: Vec<String> = ORIGIN_LINES
        .iter()
        .filter(|(rel, line)| !std::fs::read_to_string(root().join(rel)).is_ok_and(|t| t.lines().any(|l| l.trim() == *line)))
        .map(|(rel, line)| format!("{}: {}", rel, line))
        .collect();
    assert!(stale.is_empty(), "ORIGIN_LINES entries that match no line; remove them:\n{}", stale.join("\n"));
    for rel in ORIGIN_FILES {
        assert!(root().join(rel).is_file(), "ORIGIN_FILES names {}, which does not exist", rel);
    }
}

#[test]
fn the_origin_patterns_tell_names_from_ordinary_words() {
    let pats = origin_patterns();
    let hit = |s: &str| pats.iter().any(|(re, _)| re.is_match(s));
    for s in [
        "// Perl: Chains.pm::add_rule",
        "as in Perl, any value",
        "fn perl_num(f: f64)",
        "embedded_perl(l)",
        "PERL_HASH_SEED",
        "(as in Shorewall 5.2)",
        "Shorewall's own scripts",
        "Shorewall-lite",
        "# Shorewall6 version 5.2 - Sample Rules File",
        "derived from 5.2.9",
        "SHOREWALL_SHELL=/bin/sh",
        "echo $SHOREWALL_VERSION",
        "if shorewall_is_started; then",
        "shorewall6_is_started() {",
        "[ -n \"$g_shorewalldir\" ]",
        "qt1 $IPTABLES -L shorewall -n",
        "do_iptables -N shorewall",
        "the chain shorewall",
        "deletechain shorewall",
        "if chain_exists shorewall; then",
        "$NFT list chain $g_nftable .kshorewall",
        "new_nat_chain(\"SHOREWALL\")",
        "format!(\"shorewall{}\", n)",
        "--hashlimit-name shorewall0",
    ] {
        assert!(hit(s), "not caught: {}", s);
    }
    for s in [
        "shorewallng",
        "Shorewallng 0.1.0",
        "SHOREWALLNG_SHELL=/bin/sh",
        "echo $SHOREWALLNG_VERSION",
        "if shorewallng_is_started; then",
        "shorewallng6_is_started() {",
        "$g_shorewallngdir",
        "qt1 $IPTABLES -L shorewallng -n",
        "the chain shorewallng",
        "$NFT list chain $g_nftable .kshorewallng",
        "new_nat_chain(\"SHOREWALLNG\")",
        "--hashlimit-name shorewallng0",
        "SHOREWALL_INIT_SCRIPT",
        "/etc/shorewall",
        "/usr/share/shorewall6/macro.Ping",
        "a hyperlink",
        "superlative",
        "5.2.10",
    ] {
        assert!(!hit(s), "wrongly caught: {}", s);
    }
    let notices = std::collections::HashSet::new();
    let lines = ["see", "https://shorewall.org/x.html", "Shorewall 5.2.9"];
    assert!(origin_allowed("src/x.rs", &lines, 0, &notices) && origin_allowed("src/x.rs", &lines, 1, &notices));
    assert!(!origin_allowed("src/x.rs", &lines, 2, &notices));
    assert!(origin_allowed("src/config/migration.rs", &lines, 2, &notices));
    for rel in ["docs/man/shorewallng.xml", "CLAUDE.md", "Cargo.toml", "COPYING", "pkg/default", "tests/cli.rs", "tests/cases/v4-nat/case.toml", "tests/fixtures/addresses/corpus.txt"] {
        assert!(!origin_test_data(rel), "not checked: {}", rel);
    }
    for rel in ["tests/cases/v4-nat/config/zones", "tests/golden/extra/snat-v6/config/policy", "tests/fixtures/capabilities/ipv4.capabilities"] {
        assert!(origin_test_data(rel), "checked: {}", rel);
    }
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
