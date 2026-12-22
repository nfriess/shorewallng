// SPDX-License-Identifier: GPL-2.0-or-later
//! Golden tests: the exact output of the compiler and the CLI, compared byte
//! for byte with the snapshot committed under `tests/golden/`.
//!
//! * For every case in `tests/cases/` and `tests/golden/extra/`, the preview
//!   (`check -r`) and the script (`compile`) go to `tests/golden/<case>/`
//!   (`tests/golden/extra/<name>/expected/` for the extra cases). A run that
//!   fails stores its error message instead.
//! * Warnings and progress messages are not stored: their order is not part
//!   of the output. The warnings listed in `WARNINGS` must be shown, each
//!   at its location, by the runs of their case. No run shows a warning
//!   about BACKEND=nftables, which no case sets.
//! * With BACKEND=nftables, the same outputs of every case go to a second
//!   snapshot, `tests/golden-nft/<case>/` (`tests/golden-nft/extra/<name>/`
//!   for the extra cases), most of them still the nftables writer's error
//!   for a feature it does not support. A run gives each of its warnings
//!   once (the settings that the back end ignores), and a case that the
//!   iptables back end refuses fails with the same error.
//! * Every generated script must pass `sh -n`, `bash -n` and `busybox ash -n`.
//! * In `extra/quoting`, the params block of the script, run on its own by
//!   each of those shells, gives every variable exactly its params value.
//! * In `extra/comments`, the ruleset lines with a comment or log prefix, run
//!   through each of those shells, give iptables-restore every comment and
//!   log prefix exactly as written in the configuration.
//! * The CLI's help and version texts and a table of exit statuses go to
//!   `tests/golden/cli/`.
//!
//! The only normalization: the case's configuration directory becomes
//! `@CFG@`, the repository root `@ROOT@`, the crate version `@VERSION@`, and
//! each of the two runtime libraries copied into a script (lib.runtime and
//! lib.common) becomes one line with its SHA-1.
//!
//! A mismatch fails with a unified diff. `SW_GOLDEN_UPDATE=1` (`make
//! golden-update`) rewrites both snapshots instead; review the diff of
//! `tests/golden/` and `tests/golden-nft/` before committing it.
//! `SW_CASES=a,b` limits the cases.

#[path = "support/cases.rs"]
mod cases;
#[path = "support/restore_args.rs"]
mod restore_args;

use cases::{root, share_parent, Case, CaseFamily};
use shorewallng::backend::NFTABLES_IGNORES;
use shorewallng::context::Ctx;
use shorewallng::diag::Diag;
use shorewallng::family::Family;
use shorewallng::options::{Command, Options};
use shorewallng::system::RealSystem;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn golden_dir() -> PathBuf {
    root().join("tests/golden")
}

fn extra_dir() -> PathBuf {
    golden_dir().join("extra")
}

fn updating() -> bool {
    std::env::var("SW_GOLDEN_UPDATE").is_ok_and(|v| v == "1")
}

// ---------------------------------------------------------------------------
// Normalization

/// Replace the crate version where it stands alone (not inside an address
/// such as 10.0.1.0 or a longer version).
fn replace_version(text: &str) -> String {
    let v = env!("CARGO_PKG_VERSION");
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find(v) {
        let before = rest[..i].chars().next_back().or_else(|| out.chars().next_back());
        let after = &rest[i + v.len()..];
        let mut a = after.chars();
        let next = a.next();
        let next2 = a.next();
        let bad_before = before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '.');
        let bad_after = next.is_some_and(|c| c.is_ascii_alphanumeric() || (c == '.' && next2.is_some_and(|d| d.is_ascii_digit())));
        out.push_str(&rest[..i]);
        out.push_str(if bad_before || bad_after { v } else { "@VERSION@" });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The path replacements, then the runtime library blocks.
fn normalize(text: &str, cfg: Option<&Path>) -> String {
    let mut t = text.to_string();
    if let Some(cfg) = cfg {
        t = t.replace(&cfg.display().to_string(), "@CFG@");
    }
    t = t.replace(&root().display().to_string(), "@ROOT@");
    t = replace_version(&t);
    hash_runtime_blocks(&t)
}

const RUNTIME_START: &str = "# Functions imported from lib.runtime";
const IMPORT_START: &str = "#   Functions imported from ";
const IMPORT_END: &str = "#   End of imports from ";

/// Replace the two runtime libraries copied into a script with one line each:
/// lib.runtime from its "Functions imported from" line up to the banner of
/// lib.common, and lib.common from its "Functions imported from" line to its
/// "End of imports from" line, both included. Other imports (lib.private) are
/// kept.
fn hash_runtime_blocks(text: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let bare = |i: usize| lines[i].trim_end_matches('\n');
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < lines.len() {
        let l = bare(i);
        let mut end = None;
        if l == RUNTIME_START {
            // up to the "####" line that opens the next import's banner
            end = (i + 1..lines.len()).find(|&j| bare(j).starts_with(IMPORT_START) && j > i + 1 && is_rule_line(bare(j - 1))).map(|j| j - 2);
        } else if let Some(name) = l.strip_prefix(IMPORT_START).filter(|&n| n == "lib.common") {
            let close = format!("{}{}", IMPORT_END, name);
            end = (i + 1..lines.len()).find(|&j| bare(j) == close);
        }
        match end {
            Some(e) => {
                let block: String = lines[i..=e].concat();
                let name = l.rsplit(' ').next().unwrap_or("");
                out.push_str(&format!("# @IMPORTED@ {}: {} lines, SHA-1 {}\n", name, e + 1 - i, sha1_smol::Sha1::from(block.as_bytes()).digest()));
                i = e + 1;
            }
            None => {
                out.push_str(lines[i]);
                i += 1;
            }
        }
    }
    out
}

fn is_rule_line(l: &str) -> bool {
    l.len() > 10 && l.bytes().all(|b| b == b'#')
}

// ---------------------------------------------------------------------------
// Unified diff (the first hunks only)

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Same(usize, usize),
    Del(usize),
    Ins(usize),
}

/// The edit script from `a` to `b`: the common prefix and suffix, and an LCS
/// of the rest when it is small enough (otherwise all of it is replaced).
fn edit_script(a: &[&str], b: &[&str]) -> Vec<Op> {
    let mut p = 0;
    while p < a.len() && p < b.len() && a[p] == b[p] {
        p += 1;
    }
    let mut s = 0;
    while s < a.len() - p && s < b.len() - p && a[a.len() - 1 - s] == b[b.len() - 1 - s] {
        s += 1;
    }
    let (ma, mb) = (&a[p..a.len() - s], &b[p..b.len() - s]);
    let mut ops: Vec<Op> = (0..p).map(|i| Op::Same(i, i)).collect();
    if ma.len().saturating_mul(mb.len()) <= 4_000_000 {
        let w = mb.len() + 1;
        let mut l = vec![0u32; (ma.len() + 1) * w];
        for i in (0..ma.len()).rev() {
            for j in (0..mb.len()).rev() {
                l[i * w + j] = if ma[i] == mb[j] { l[(i + 1) * w + j + 1] + 1 } else { l[(i + 1) * w + j].max(l[i * w + j + 1]) };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < ma.len() || j < mb.len() {
            if i < ma.len() && j < mb.len() && ma[i] == mb[j] {
                ops.push(Op::Same(p + i, p + j));
                i += 1;
                j += 1;
            } else if j == mb.len() || (i < ma.len() && l[(i + 1) * w + j] >= l[i * w + j + 1]) {
                ops.push(Op::Del(p + i));
                i += 1;
            } else {
                ops.push(Op::Ins(p + j));
                j += 1;
            }
        }
    } else {
        ops.extend((0..ma.len()).map(|i| Op::Del(p + i)));
        ops.extend((0..mb.len()).map(|j| Op::Ins(p + j)));
    }
    ops.extend((0..s).map(|k| Op::Same(a.len() - s + k, b.len() - s + k)));
    ops
}

/// A unified diff (3 lines of context) of at most `max_hunks` hunks.
fn unified_diff(expected: &str, actual: &str, max_hunks: usize) -> String {
    const CONTEXT: usize = 3;
    let a: Vec<&str> = expected.lines().collect();
    let b: Vec<&str> = actual.lines().collect();
    let ops = edit_script(&a, &b);
    let changes: Vec<usize> = (0..ops.len()).filter(|&k| !matches!(ops[k], Op::Same(..))).collect();
    let mut out = String::new();
    let mut hunks = 0;
    let mut k = 0;
    while k < changes.len() {
        if hunks == max_hunks {
            out.push_str("... (more differences)\n");
            break;
        }
        let start = changes[k].saturating_sub(CONTEXT);
        let mut last = changes[k];
        k += 1;
        while k < changes.len() && changes[k] <= last + 2 * CONTEXT + 1 {
            last = changes[k];
            k += 1;
        }
        let end = (last + CONTEXT + 1).min(ops.len());
        let (mut a0, mut b0) = (None, None);
        let (mut na, mut nb) = (0, 0);
        let mut body = String::new();
        for op in &ops[start..end] {
            match *op {
                Op::Same(i, j) => {
                    a0.get_or_insert(i);
                    b0.get_or_insert(j);
                    na += 1;
                    nb += 1;
                    body.push_str(&format!(" {}\n", a[i]));
                }
                Op::Del(i) => {
                    a0.get_or_insert(i);
                    na += 1;
                    body.push_str(&format!("-{}\n", a[i]));
                }
                Op::Ins(j) => {
                    b0.get_or_insert(j);
                    nb += 1;
                    body.push_str(&format!("+{}\n", b[j]));
                }
            }
        }
        // the start of an empty side is the line before the hunk
        let pos = |first: Option<usize>, n: usize, ops: &[Op], side_a: bool| -> usize {
            match first {
                Some(f) => f + 1,
                None => ops[..start]
                    .iter()
                    .filter(|o| match o {
                        Op::Same(..) => true,
                        Op::Del(_) => side_a,
                        Op::Ins(_) => !side_a,
                    })
                    .count()
                    + usize::from(n > 0),
            }
        };
        out.push_str(&format!("@@ -{},{} +{},{} @@\n", pos(a0, na, &ops, true), na, pos(b0, nb, &ops, false), nb));
        out.push_str(&body);
        hunks += 1;
    }
    if !expected.is_empty() && !actual.is_empty() && expected.ends_with('\n') != actual.ends_with('\n') {
        out.push_str("\\ the final newline differs\n");
    }
    out
}

// ---------------------------------------------------------------------------
// The snapshot

/// Compares (or, when updating, writes) files of the snapshot and collects
/// the failures.
struct Snapshot {
    update: bool,
    failures: Vec<String>,
    updated: Vec<String>,
}

impl Snapshot {
    fn new() -> Snapshot {
        Snapshot { update: updating(), failures: Vec::new(), updated: Vec::new() }
    }

    fn rel(path: &Path) -> String {
        path.strip_prefix(root()).unwrap_or(path).display().to_string()
    }

    /// Compare `actual` with the file `dir/name`.
    fn check(&mut self, dir: &Path, name: &str, actual: &str) {
        let path = dir.join(name);
        let expected = std::fs::read_to_string(&path).ok();
        if expected.as_deref() == Some(actual) {
            return;
        }
        if self.update {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(&path, actual).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
            self.updated.push(Snapshot::rel(&path));
            return;
        }
        match expected {
            None => self.failures.push(format!("{}: missing from the snapshot", Snapshot::rel(&path))),
            Some(e) => self.failures.push(format!(
                "{} differs from the snapshot (--- snapshot, +++ now):\n{}",
                Snapshot::rel(&path),
                unified_diff(&e, actual, 5)
            )),
        }
    }

    /// Files in `dir` that `check` was not called for are stale.
    fn stale_files(&mut self, dir: &Path, produced: &BTreeSet<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut stale: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file() && !produced.contains(&p.file_name().unwrap().to_string_lossy().into_owned())).collect();
        stale.sort();
        for p in stale {
            if self.update {
                std::fs::remove_file(&p).unwrap();
                self.updated.push(format!("{} (removed)", Snapshot::rel(&p)));
            } else {
                self.failures.push(format!("{}: stale snapshot file (the run produced no such output)", Snapshot::rel(&p)));
            }
        }
    }

    fn finish(self, what: &str) {
        if !self.updated.is_empty() {
            eprintln!("golden: {}: updated {} file(s):\n  {}", what, self.updated.len(), self.updated.join("\n  "));
        }
        assert!(
            self.failures.is_empty(),
            "{} golden failure(s) in {}; if the change is intended, review it and run `make golden-update`\n\n{}",
            self.failures.len(),
            what,
            self.failures.join("\n\n")
        );
    }
}

// ---------------------------------------------------------------------------
// Shell syntax

/// A shell that can check syntax with `-n`: a name and the command prefix.
struct Shell {
    name: &'static str,
    argv: &'static [&'static str],
}

const SHELLS: &[Shell] = &[
    Shell { name: "sh (dash)", argv: &["/bin/sh"] },
    Shell { name: "bash", argv: &["bash"] },
    Shell { name: "busybox ash", argv: &["busybox", "ash"] },
];

/// Run `-n` on `script` with each available shell; the syntax errors found.
/// A missing shell is skipped with a note (once per process).
fn shell_syntax_errors(script: &Path) -> Vec<String> {
    static NOTED: std::sync::Once = std::sync::Once::new();
    let mut errors = Vec::new();
    let mut missing = Vec::new();
    for sh in SHELLS {
        let r = std::process::Command::new(sh.argv[0]).args(&sh.argv[1..]).arg("-n").arg(script).output();
        match r {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => missing.push(sh.name),
            Err(e) => errors.push(format!("{}: {}", sh.name, e)),
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr);
                // busybox without the ash applet
                if sh.argv[0] == "busybox" && err.contains("applet not found") {
                    missing.push(sh.name);
                } else {
                    // the shells name the file themselves
                    errors.push(format!("{} -n: {}", sh.name, err.trim()));
                }
            }
        }
    }
    if !missing.is_empty() {
        NOTED.call_once(|| eprintln!("golden: shell syntax check skipped for {} (not installed)", missing.join(", ")));
    }
    errors
}

/// The params of `extra/quoting` and the values the script must give them.
const QUOTING_PARAMS: &[(&str, &str)] = &[
    ("AMP", "http://example/?a=1&b=2"),
    ("BACKSLASH", "back\\slash"),
    ("BRACE", "x}y"),
    ("DOLLAR", "cost$5"),
    ("DOUBLE", "say \"hi\""),
    ("EMPTY", ""),
    ("GLOB", "*"),
    ("NET_IF", "eth0"),
    ("PLAIN", "192.168.1.0/24,10.0.0.1"),
    ("SEMI", "a;b"),
    ("SINGLE", "it's here"),
    ("SPACES", "a   b        c"),
    ("SUBST", "$(id) `id`"),
    ("TILDE", "~root"),
];

/// The lines of the script's "From the params file" block.
fn params_block(script: &str) -> Vec<&str> {
    let mut lines = script.lines().skip_while(|l| l.trim() != "# From the params file");
    lines.next();
    lines.next(); // the closing '#'
    lines.take_while(|l| !l.trim().is_empty()).collect()
}

/// Run the params block alone with each shell and compare every variable
/// with `QUOTING_PARAMS`; the differences found.
fn params_round_trip(script: &str) -> Vec<String> {
    let block = params_block(script);
    let mut errors = Vec::new();
    if block.len() != QUOTING_PARAMS.len() {
        errors.push(format!("the params block has {} lines, expected {}: {:?}", block.len(), QUOTING_PARAMS.len(), block));
    }
    let print: Vec<String> = QUOTING_PARAMS.iter().map(|(n, _)| format!("\"${}\"", n)).collect();
    let program = format!("{}\nprintf '%s\\0' {}\n", block.join("\n"), print.join(" "));
    for sh in SHELLS {
        let r = std::process::Command::new(sh.argv[0]).args(&sh.argv[1..]).arg("-c").arg(&program).output();
        let Ok(o) = r else { continue };
        if !o.status.success() {
            let err = String::from_utf8_lossy(&o.stderr);
            if !err.contains("applet not found") {
                errors.push(format!("{}: the params block fails: {}", sh.name, err.trim()));
            }
            continue;
        }
        let out = String::from_utf8_lossy(&o.stdout);
        let values: Vec<&str> = out.split('\0').collect();
        for (i, (name, want)) in QUOTING_PARAMS.iter().enumerate() {
            if values.get(i) != Some(want) {
                errors.push(format!("{}: {} is {:?}, expected {:?}", sh.name, name, values.get(i), want));
            }
        }
    }
    errors
}

/// The rule comments of `extra/comments`, exactly as written there.
const COMMENTS: &[&str] = &[
    "Allow web \"quoted\" $(id) `id` back\\slash $HOME a        b",
    "dnat \"x\" \\y $(id)",
    "snat \"q\" $(id) `id` a        b \\x",
];

/// The start of every log prefix of `extra/comments` (its LOGFORMAT).
const LOG_PREFIX_START: &str = "$(id)`\\";

/// Run the ruleset lines of the script that have a comment or a log prefix
/// (here-document lines and the `echo`/`printf` lines of the run-time loops)
/// through each shell, and check what iptables-restore would read in them
/// against `COMMENTS` and `LOG_PREFIX_START`; the differences found.
fn comments_round_trip(script: &str) -> Vec<String> {
    let wanted = |l: &str| l.contains("--comment") || l.contains("--log-prefix");
    let heredoc: Vec<&str> = script.lines().filter(|l| l.starts_with("-A ") && wanted(l)).collect();
    let commands: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|l| (l.starts_with("echo \"-A ") || l.starts_with("printf '%s\\n' \"-A ")) && wanted(l))
        .map(|l| l.strip_suffix(" >&3").unwrap_or(l))
        .collect();
    let mut errors = Vec::new();
    if !commands.iter().any(|l| l.starts_with("printf")) {
        errors.push("no printf line with a comment in the script".to_string());
    }
    let program = format!("source=10.0.0.0/8; SW_ETH0_ADDRESS=10.1.0.2\ncat << __EOF__\n{}\n__EOF__\n{}\n", heredoc.join("\n"), commands.join("\n"));
    for sh in SHELLS {
        let r = std::process::Command::new(sh.argv[0]).args(&sh.argv[1..]).arg("-c").arg(&program).output();
        let Ok(o) = r else { continue };
        let err = String::from_utf8_lossy(&o.stderr);
        if err.contains("applet not found") {
            continue;
        }
        if !o.status.success() {
            errors.push(format!("{}: the ruleset lines fail: {}", sh.name, err.trim()));
            continue;
        }
        let out = String::from_utf8_lossy(&o.stdout);
        let lines: Vec<&str> = out.lines().collect();
        if lines.len() != heredoc.len() + commands.len() {
            errors.push(format!("{}: {} lines out, {} in", sh.name, lines.len(), heredoc.len() + commands.len()));
        }
        let mut seen = BTreeSet::new();
        for l in &lines {
            for c in restore_args::option_values(l, "--comment") {
                if c.contains(['"', '$', '`', '\\']) || c.contains("  ") {
                    if COMMENTS.contains(&c.as_str()) {
                        seen.insert(c);
                    } else {
                        errors.push(format!("{}: comment {:?} in {}", sh.name, c, l));
                    }
                }
            }
            for p in restore_args::option_values(l, "--log-prefix") {
                if !p.starts_with(LOG_PREFIX_START) {
                    errors.push(format!("{}: log prefix {:?} in {}", sh.name, p, l));
                }
            }
        }
        for c in COMMENTS {
            if !seen.contains(*c) {
                errors.push(format!("{}: comment {:?} not found", sh.name, c));
            }
        }
    }
    errors
}

// ---------------------------------------------------------------------------
// The compiler cases

fn options(case: &Case, cfg: &Path, command: Command) -> Options {
    let family = if case.family() == CaseFamily::V6 { Family::Ipv6 } else { Family::Ipv4 };
    let mut opts = Options::new(command, family);
    opts.test = true;
    opts.directory = Some(cfg.to_path_buf());
    opts.capabilities = Some(case.capabilities_file());
    opts.share_parent = Some(share_parent());
    opts
}

/// The outputs of one case, compiled from the configuration `cfg`: (file
/// name, normalized text), and the raw script. The normalized diagnostics of
/// the two runs go to `diags` (preview, then script).
fn run_case(case: &Case, cfg: &Path, diags: &mut Vec<String>) -> (Vec<(String, String)>, Option<String>) {
    run_case_with(case, cfg, case.capabilities_file(), diags)
}

/// [`run_case`] with the capabilities file `caps`.
fn run_case_with(case: &Case, cfg: &Path, caps: PathBuf, diags: &mut Vec<String>) -> (Vec<(String, String)>, Option<String>) {
    let n = |t: &str| normalize(t, Some(cfg));
    let mut files = Vec::new();
    let options = |case: &Case, cfg: &Path, command: Command| {
        let mut o = options(case, cfg, command);
        o.capabilities = Some(caps.clone());
        o
    };

    let mut opts = options(case, cfg, Command::Check);
    opts.preview = true;
    let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(case.environment())), Diag::buffered(1));
    match shorewallng::compiler::compile_to_preview(&mut ctx) {
        Ok(p) => files.push(("preview".to_string(), n(&p))),
        Err(e) => files.push(("error.preview".to_string(), n(&format!("{}\n", e)))),
    }
    diags.push(n(&ctx.diag.captured()));

    let mut ctx = Ctx::new(options(case, cfg, Command::Compile), Box::new(RealSystem::with_environment(case.environment())), Diag::buffered(1));
    let raw = match shorewallng::compiler::compile_to_script(&mut ctx) {
        Ok(s) => {
            files.push(("script".to_string(), n(&s)));
            Some(s)
        }
        Err(e) => {
            files.push(("error.script".to_string(), n(&format!("{}\n", e))));
            None
        }
    };
    diags.push(n(&ctx.diag.captured()));
    (files, raw)
}

/// The runs that must show a warning.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// `check -r` and `compile`.
    Both,
    /// `compile` only (the stopped firewall's rules are compiled only there).
    Script,
}
use Runs::{Both, Script};

/// Warnings that the runs of a case must show (normalized, after
/// `WARNING: `), in any order: (case, runs, warning).
const WARNINGS: &[(&str, Runs, &str)] = &[
    ("v4-arprules", Both, "@CFG@/arprules:4: arptables versions through 0.3.4 ignore '!' after '--opcode'"),
    ("v4-builtins", Both, "@ROOT@/target/test-share/shorewallng/Actions/action.Limit:29 (action Limit used at @CFG@/rules:3): The Limit action is deprecated in favor of per-IP rate limiting using the RATE LIMIT column"),
    ("v4-builtins", Both, "@ROOT@/target/test-share/shorewallng/Actions/action.Limit:29 (action Limit used at @CFG@/rules:4): The Limit action is deprecated in favor of per-IP rate limiting using the RATE LIMIT column"),
    ("v4-nat", Both, "@CFG@/netmap:4: PROTO, DPORT and SPORT in the netmap file are ignored (as in Shorewall 5.2)"),
    ("v4-nat", Both, "@CFG@/netmap:5: PROTO, DPORT and SPORT in the netmap file are ignored (as in Shorewall 5.2)"),
    ("v4-providers", Both, "@CFG@/providers:4: When RESTORE_DEFAULT_ROUTE=Yes, the 'persistent' option may not work as expected"),
    ("v4-rules", Both, "@CFG@/rules:38: The destination zone (loc) is ignored in DNAT rules"),
    ("v4-rules", Both, "@CFG@/rules:40: The destination zone (loc) is ignored in NONAT rules"),
    ("v4-tc-htb", Both, "@CFG@/mangle:5: Non-leaf Class (1:30) - tcrule ignored"),
    ("v4-tc-simple", Both, "The sum of the provider interface loads is less than 1.000000"),
    ("v6-providers", Both, "@CFG@/providers:4: The 'optional' provider option is deprecated - use the 'optional' interface option instead"),
    ("extra/accounting-legacy-ipsec", Both, "@CFG@/accounting:5: Adding rule to unreferenced accounting chain newchain"),
    ("extra/accounting-legacy-ipsec", Both, "Accounting chain newchain has no references"),
    ("extra/broken", Both, "a warning before the error"),
    ("extra/comments", Both, "@CFG@/snat:26: Using an interface as the masq SOURCE requires the interface to be up and configured when Shorewallng starts/restarts/reloads"),
    ("extra/icmp-v6", Both, "@CFG@/shorewallng6.conf:70: CONFIG_PATH does not list @ROOT@/target/test-share/shorewallng/ipv6/ before @ROOT@/target/test-share/shorewallng/, so the IPv4 versions of the shipped macros (such as Ping and Trcrt) will be used"),
    ("extra/icmp-v6", Both, "@ROOT@/target/test-share/shorewallng/Macros/macro.Ping:9 (macro Ping used at @CFG@/rules:37): PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP type 8 is interpreted as an ICMPv6 type"),
    ("extra/icmp-v6", Both, "@ROOT@/target/test-share/shorewallng/Macros/macro.Ping:9 (macro Ping used at @CFG@/rules:43): PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP type 8 is interpreted as an ICMPv6 type"),
    ("extra/icmp-v6", Both, "@CFG@/rules:48: PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP type 8 is interpreted as an ICMPv6 type"),
    ("extra/icmp-v6", Both, "@CFG@/rules:49: PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP type 1/3 is interpreted as an ICMPv6 type"),
    ("extra/icmp-v6", Script, "@CFG@/stoppedrules:18: PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP type 135 is interpreted as an ICMPv6 type"),
    ("extra/providers-balance", Both, "*** vpn is an EMPTY ZONE ***"),
    ("extra/providers-balance", Both, "@CFG@/providers:3: The 'proxyarp' option is dangerous when specified on a Provider interface"),
    ("extra/providers-balance", Both, "@CFG@/providers:5: The 'optional' provider option is deprecated - use the 'optional' interface option instead"),
    ("extra/providers-balance", Both, "@CFG@/providers:9: The 'local' provider option is deprecated in favor of 'tproxy'"),
    ("extra/providers-balance", Both, "@CFG@/routes:3: No NULL_ROUTE_RFC1918 route added for 10.0.0.0/8; there is already a route to that network defined in the routes file"),
    ("extra/providers-branches", Both, "@CFG@/providers:2: When RESTORE_DEFAULT_ROUTE=Yes, the 'persistent' option may not work as expected"),
    ("extra/providers-branches", Both, "@CFG@/providers:2: Provider ISP1 is not optional -- the 'persistent' option is ignored"),
    ("extra/providers-branches", Both, "@CFG@/providers:3: Unknown routing table (ISP1x)"),
    ("extra/loopback-zone", Both, "@CFG@/rules:5: $FW to $FW rules are ignored when there is a defined 'loopback' zone"),
    ("extra/providers-branches", Both, "@CFG@/providers:4: An optional provider (ISP2) is listed in the DUPLICATE column - enable and disable will not work correctly on that provider"),
    ("extra/providers-fallback", Both, "@CFG@/providers:7: The 'proxyarp' option is dangerous when specified on a Provider interface"),
    ("extra/providers-fallback", Both, "@CFG@/route_rules:1: Both @CFG@/route_rules and @CFG@/rtrules exist: @CFG@/rtrules will be ignored"),
    ("extra/rule-branches", Both, "@CFG@/rules:14: Entry generated no iptables rules"),
    ("extra/rule-branches", Both, "@CFG@/rules:19: The destination zone (net) is ignored in HELPER rules"),
    ("extra/rule-branches", Both, "@CFG@/rules:27: The SOURCE zone in this rule is 'destonly'"),
    ("extra/rule-branches", Both, "@CFG@/rules:33: The destination zone (net) is ignored in NONAT rules"),
    ("extra/rule-branches", Both, "@CFG@/rules:34: The destination zone (net) is ignored in NONAT rules"),
    ("extra/rule-branches", Both, "@CFG@/rules:57: The destination zone (net) is ignored in NONAT rules"),
    ("extra/rule-branches", Both, "@ROOT@/target/test-share/shorewallng/Actions/action.Broadcast:32: The SOURCE zone in this rule is 'destonly'"),
    ("extra/rule-branches", Both, "@ROOT@/target/test-share/shorewallng/Actions/action.Broadcast:33: The SOURCE zone in this rule is 'destonly'"),
    ("extra/rule-branches", Both, "@ROOT@/target/test-share/shorewallng/Actions/action.Multicast:32: The SOURCE zone in this rule is 'destonly'"),
    ("extra/snat-branches", Both, "@CFG@/snat:9: Entry generated no rule"),
    ("extra/snat-branches", Both, "@CFG@/snat:11: Interface eth1 entry generated no rule"),
    ("extra/snat-v6", Both, "RETAIN_ALIASES=Yes is ignored for IPv6"),
    ("extra/snat-v6", Both, "DOCKER_BRIDGE=docker0 ignored by shorewallng6"),
    ("extra/tc-basic", Both, "@CFG@/tcfilters:6: Degenerate filter ignored"),
    ("extra/tc-basic", Both, "@CFG@/tcfilters:8: The 'src' ipset flag is used in a Destination column"),
    ("extra/tc-classes", Both, "@CFG@/tcclasses:3: limit ignored with pfifo queuing"),
    ("extra/tc-classes", Both, "@CFG@/tcclasses:5: MARK (3) is ignored on an occurring class"),
    ("extra/tc-classes", Both, "@CFG@/tcclasses:10: Total RATE of sub classes (1600kbits) exceeds RATE of parent class (1000kbits)"),
    ("extra/tc-classes", Both, "@CFG@/tcclasses:12: Total RATE of classes (1200kbits) exceeds OUT-BANDWIDTH (1000kbits)"),
    ("extra/tc-shared", Both, "@CFG@/providers:4: When RESTORE_DEFAULT_ROUTE=Yes, the 'persistent' option may not work as expected"),
    ("extra/tc-u32", Both, "@CFG@/tcfilters:7: Degenerate tcfilter ignored"),
    ("extra/tc-u32", Both, "@CFG@/tcfilters:8: Filter specifying a non-leaf CLASS (2:11) ignored"),
    ("extra/tc-u32", Both, "@CFG@/providers:4: When RESTORE_DEFAULT_ROUTE=Yes, the 'persistent' option may not work as expected"),
    ("extra/zones-branches", Both, "@CFG@/zones:6: The 'blacklist' option is no longer supported"),
    ("extra/zones-branches", Both, "@CFG@/zones:6: Redundant 'blacklist' in IN_OPTIONS"),
    ("extra/zones-branches", Both, "@CFG@/zones:7: The 'blacklist' option is no longer supported"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:2: Support for the detectnets interface option has been removed from Shorewall"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:3: Shorewall no longer uses broadcast addresses in rule generation when Address Type Match is available"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:3: The 'blacklist' interface option is no longer supported"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:6: The 'blacklist' interface option is no longer supported"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:6: The 'blacklist' option is ignored on multi-zone interfaces"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:10: The 'logmartians' option is ignored when used with a wildcard physical name"),
    ("extra/zones-branches", Both, "@CFG@/interfaces:10: The 'routefilter' option is ignored when used with a wildcard physical name"),
    ("extra/zones-branches", Both, "Zone sec is defined as a sub-zone of loc, yet the two zones have no interface in common"),
    ("extra/zones-branches", Both, "*** sec is an EMPTY ZONE ***"),
    ("extra/zones-branches", Both, "*** lz is an EMPTY ZONE ***"),
    ("extra/zones-plain", Both, "@CFG@/interfaces:3: The 'dhcp' option is ignored when used with interface name '+'"),
    ("extra/zones-plain", Both, "@CFG@/interfaces:3: The 'tcpflags' option is ignored when used with interface name '+'"),
    ("extra/zones-v6", Both, "@CFG@/zones:5: Bridge Port zones should have a parent zone"),
    ("extra/zones-v6", Both, "@CFG@/providers:2: The 'proxyndp' option is dangerous when specified on a Provider interface"),
];

/// The warnings of `WARNINGS` for `label` that the runs did not show.
fn missing_warnings(label: &str, diags: &[String]) -> Vec<String> {
    let mut missing = Vec::new();
    for &(case, runs, text) in WARNINGS.iter().filter(|w| w.0 == label) {
        let line = format!("   WARNING: {}", text);
        for (i, run) in ["check -r", "compile"].iter().enumerate() {
            if (runs == Both || i == 1) && !diags.get(i).is_some_and(|d| d.lines().any(|l| l == line)) {
                missing.push(format!("{}: {} did not show the warning\n{}", case, run, line));
            }
        }
    }
    missing
}

#[test]
fn golden_cases() {
    let mut snap = Snapshot::new();
    let scripts_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("golden-scripts");
    let _ = std::fs::remove_dir_all(&scripts_dir);
    std::fs::create_dir_all(&scripts_dir).unwrap();

    let main = Case::all(&cases::cases_dir());
    let extra = Case::all(&extra_dir());
    let filtered = std::env::var("SW_CASES").is_ok();
    if !filtered {
        assert!(main.len() >= 44, "expected the 44 cases of tests/cases, found {}", main.len());
    }
    for c in &extra {
        assert!(!main.iter().any(|m| m.name == c.name), "extra case {} has the name of a case in tests/cases", c.name);
    }
    let mut shell_checked = 0;
    for (case, out_dir, label) in main
        .iter()
        .map(|c| (c, golden_dir().join(&c.name), c.name.clone()))
        .chain(extra.iter().map(|c| (c, c.dir.join("expected"), format!("extra/{}", c.name))))
    {
        // a copy: the cases of tests/cases keep the removed options for
        // Perl, and every case gets BACKEND=iptables (cases::with_backend)
        let copy = case.config_copy();
        let mut diags = Vec::new();
        let (files, raw) = run_case(case, copy.path(), &mut diags);
        snap.failures.extend(missing_warnings(&label, &diags));
        // BACKEND=iptables ignores no setting
        if diags.iter().any(|d| d.contains(NFTABLES_IGNORES)) {
            snap.failures.push(format!("{}: a warning about BACKEND=nftables without it:\n{}", label, diags.join("")));
        }
        let mut produced = BTreeSet::new();
        for (name, text) in &files {
            snap.check(&out_dir, name, text);
            produced.insert(name.clone());
        }
        snap.stale_files(&out_dir, &produced);
        if let Some(raw) = raw {
            let path = scripts_dir.join(format!("{}.sh", label.replace('/', "-")));
            std::fs::write(&path, &raw).unwrap();
            for e in shell_syntax_errors(&path) {
                snap.failures.push(format!("{}: shell syntax: {}", label, e));
            }
            if label == "extra/quoting" {
                for e in params_round_trip(&raw) {
                    snap.failures.push(format!("{}: {}", label, e));
                }
            }
            if label == "extra/comments" {
                for e in comments_round_trip(&raw) {
                    snap.failures.push(format!("{}: {}", label, e));
                }
            }
            shell_checked += 1;
        }
    }
    // case directories in the snapshot whose case is gone
    if !filtered {
        for (case, _, _) in WARNINGS {
            if !main.iter().any(|c| c.name == *case) && !extra.iter().any(|c| format!("extra/{}", c.name) == *case) {
                snap.failures.push(format!("WARNINGS lists {}, which is not a case", case));
            }
        }
        let known: BTreeSet<String> = main.iter().map(|c| c.name.clone()).chain(["cli".to_string(), "extra".to_string()]).collect();
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(golden_dir()).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        for d in dirs {
            if !known.contains(&d.file_name().unwrap().to_string_lossy().into_owned()) {
                if snap.update {
                    std::fs::remove_dir_all(&d).unwrap();
                    snap.updated.push(format!("{} (removed)", Snapshot::rel(&d)));
                } else {
                    snap.failures.push(format!("{}: snapshot of a case that no longer exists", Snapshot::rel(&d)));
                }
            }
        }
    }
    eprintln!("golden: {} case(s), {} script(s) syntax-checked", main.len() + extra.len(), shell_checked);
    snap.finish("the compiler cases");
}

fn golden_nft_dir() -> PathBuf {
    root().join("tests/golden-nft")
}

/// The nftables snapshot: every case of `tests/cases` and
/// `tests/golden/extra`, compiled with BACKEND=nftables
/// ([`ConfigCopy::set_backend`]) and the nftables capabilities
/// ([`Case::nftables_capabilities_file`]), into `tests/golden-nft/<case>/`
/// and `tests/golden-nft/extra/<name>/`, as [`golden_cases`] does for the
/// iptables back end. A case that the iptables back end refuses fails with
/// the same error; every run gives each warning about a setting that the
/// back end ignores once; every script passes the shells' syntax checks. `SW_GOLDEN_UPDATE=1`
/// rewrites this snapshot too.
#[test]
fn golden_nftables_cases() {
    let mut snap = Snapshot::new();
    let scripts_dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("golden-nft-scripts");
    let _ = std::fs::remove_dir_all(&scripts_dir);
    std::fs::create_dir_all(&scripts_dir).unwrap();
    let main = Case::all(&cases::cases_dir());
    let extra = Case::all(&extra_dir());
    let filtered = std::env::var("SW_CASES").is_ok();
    let (mut written, mut shell_checked) = (0, 0);
    for (case, out_dir, ipt_dir, label) in main
        .iter()
        .map(|c| (c, golden_nft_dir().join(&c.name), golden_dir().join(&c.name), c.name.clone()))
        .chain(extra.iter().map(|c| (c, golden_nft_dir().join("extra").join(&c.name), c.dir.join("expected"), format!("extra/{}", c.name))))
    {
        let copy = case.config_copy();
        copy.set_backend("nftables");
        let mut diags = Vec::new();
        let (files, raw) = run_case_with(case, copy.path(), case.nftables_capabilities_file(), &mut diags);
        for (run, d) in ["check -r", "compile"].iter().zip(&diags) {
            let ignored: Vec<&str> = d.lines().filter(|l| l.contains(NFTABLES_IGNORES)).collect();
            if ignored.iter().collect::<BTreeSet<_>>().len() != ignored.len() {
                snap.failures.push(format!("{}: {}: a warning about an ignored setting is given more than once:\n{}", label, run, d));
            }
        }
        let mut produced = BTreeSet::new();
        for (name, text) in &files {
            written += usize::from(!name.starts_with("error."));
            // what the iptables back end refuses, this one refuses the same way
            if let Ok(ipt_error) = std::fs::read_to_string(ipt_dir.join(format!("error.{}", name.trim_start_matches("error.")))) {
                if &ipt_error != text {
                    snap.failures.push(format!("{}: {}: the iptables back end fails with\n{}but the nftables back end gives\n{}", label, name, ipt_error, text));
                }
            }
            snap.check(&out_dir, name, text);
            produced.insert(name.clone());
        }
        snap.stale_files(&out_dir, &produced);
        if let Some(raw) = raw {
            let path = scripts_dir.join(format!("{}.sh", label.replace('/', "-")));
            std::fs::write(&path, &raw).unwrap();
            for e in shell_syntax_errors(&path) {
                snap.failures.push(format!("{}: shell syntax: {}", label, e));
            }
            shell_checked += 1;
        }
    }
    if !filtered {
        let mut known: BTreeSet<PathBuf> = main.iter().map(|c| golden_nft_dir().join(&c.name)).collect();
        known.extend(extra.iter().map(|c| golden_nft_dir().join("extra").join(&c.name)));
        let mut dirs = Vec::new();
        for d in [golden_nft_dir(), golden_nft_dir().join("extra")] {
            if let Ok(rd) = std::fs::read_dir(&d) {
                dirs.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir() && *p != golden_nft_dir().join("extra") && *p != golden_nft_dir().join("cli")));
            }
        }
        dirs.sort();
        for d in dirs {
            if !known.contains(&d) {
                if snap.update {
                    std::fs::remove_dir_all(&d).unwrap();
                    snap.updated.push(format!("{} (removed)", Snapshot::rel(&d)));
                } else {
                    snap.failures.push(format!("{}: snapshot of a case that no longer exists", Snapshot::rel(&d)));
                }
            }
        }
    }
    eprintln!("golden-nft: {} case(s), {} file(s) written, {} script(s) syntax-checked", main.len() + extra.len(), written, shell_checked);
    snap.finish("the nftables cases");
}

/// The capability fixtures are capabilities files as older versions wrote
/// them, without the nftables capabilities: every golden case compiles with
/// one. With the nftables capabilities added
/// ([`Case::nftables_capabilities_file`]), the iptables back end writes
/// exactly the same.
#[test]
fn nftables_capabilities_do_not_change_iptables_output() {
    let mut failures = Vec::new();
    for case in Case::all(&cases::cases_dir()) {
        let copy = case.config_copy();
        let run = |caps: PathBuf| -> Result<String, String> {
            let mut opts = options(&case, copy.path(), Command::Check);
            opts.preview = true;
            opts.capabilities = Some(caps);
            let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(case.environment())), Diag::buffered(1));
            shorewallng::compiler::compile_to_preview(&mut ctx).map_err(|e| e.to_string())
        };
        let old = case.capabilities_file();
        assert!(!std::fs::read_to_string(&old).unwrap().contains("NFT_AVAILABLE"), "{}", old.display());
        if run(old) != run(case.nftables_capabilities_file()) {
            failures.push(case.name.clone());
        }
    }
    assert!(failures.is_empty(), "the nftables capabilities change the output of: {}", failures.join(", "));
}

// ---------------------------------------------------------------------------
// The CLI

/// A scratch installation under `target/golden-cli` (inside the repository,
/// so its paths normalize to `@ROOT@`): an rc file that puts CONFDIR and
/// VARLIB there, a shorewallng.conf copied from a case, and the case's
/// configuration in `cfg` (`@CFG@`), both without the removed options.
fn cli_scratch() -> PathBuf {
    let dir = root().join("target/golden-cli");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("var")).unwrap();
    let case = cases::cases_dir().join("v4-two-interfaces/config");
    cases::copy_config(&case, &dir.join("cfg"));
    std::fs::create_dir_all(dir.join("etc/shorewallng")).unwrap();
    std::fs::copy(dir.join("cfg/shorewallng.conf"), dir.join("etc/shorewallng/shorewallng.conf")).unwrap();
    std::fs::write(dir.join("rc"), format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", dir.display())).unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_shorewallng"), dir.join("shorewallng6")).unwrap();
    dir
}

/// The capabilities file of `@CAPS@`: the `ipv4` fixture with the nftables
/// capabilities, for both back ends: `@CFG@` (a [`cases::copy_config`])
/// sets BACKEND=iptables, and `@BROKEN@` (compiled as committed) uses the
/// default, nftables.
fn cli_capabilities() -> PathBuf {
    Case::load(&cases::cases_dir(), "v4-two-interfaces").nftables_capabilities_file()
}

/// Expand the placeholders of a command line.
fn expand(arg: &str, scratch: &Path) -> String {
    let r = root();
    arg.replace("@RC@", &format!("--rc={}", scratch.join("rc").display()))
        .replace("@SHARE@", &format!("--share-dir={}", r.join("share").display()))
        .replace("@CAPS@", &format!("--capabilities={}", cli_capabilities().display()))
        .replace("@CFG@", &scratch.join("cfg").display().to_string())
        .replace("@BROKEN@", &extra_dir().join("broken/config").display().to_string())
        .replace("@TMP@", &scratch.display().to_string())
}

/// Run the binary (as `shorewallng6` when `v6`) with a clean environment.
fn run_cli(scratch: &Path, v6: bool, args: &[&str]) -> (i32, String, String) {
    let exe = if v6 { scratch.join("shorewallng6") } else { PathBuf::from(env!("CARGO_BIN_EXE_shorewallng")) };
    let args: Vec<String> = args.iter().map(|a| expand(a, scratch)).collect();
    let o = std::process::Command::new(exe)
        .args(&args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .current_dir(scratch)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run shorewallng");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// The texts: (snapshot file, run as shorewallng6, command line).
const CLI_TEXTS: &[(&str, bool, &[&str])] = &[
    ("help", false, &["help"]),
    ("help-6", true, &["help"]),
    ("--help", false, &["--help"]),
    ("-h", false, &["-h"]),
    ("no-command", false, &[]),
    ("compile--help", false, &["compile", "--help"]),
    ("check--help", false, &["check", "--help"]),
    ("--version", false, &["--version"]),
    ("-V", false, &["-V"]),
    ("version", false, &["@RC@", "version"]),
    ("version-a", false, &["@RC@", "version", "-a"]),
];

/// The exit-status table: (run as shorewallng6, command line). Only the
/// status, the first line of standard output and the first line of standard
/// error (and the first ERROR line, if that is another one) are kept. None of them may need root: the table is
/// skipped when the tests run as root.
const CLI_STATUS: &[(bool, &[&str])] = &[
    // the global options
    (false, &[]),
    (false, &["-z"]),
    (false, &["-qz", "version"]),
    (false, &["--bogus"]),
    (false, &["--family=5", "version"]),
    (false, &["--family", "5", "version"]),
    (false, &["--family"]),
    (false, &["-c"]),
    (false, &["-c", "/nonexistent/shorewallng", "version"]),
    (false, &["--rc"]),
    (false, &["@RC@", "-vvT", "version"]),
    (false, &["@RC@", "-xNq", "-4", "version"]),
    (false, &["@RC@", "--verbosity=2", "-q", "-6", "-Dnftp", "version"]),
    (false, &["@RC@", "--verbosity", "-1", "version"]),
    (false, &["@RC@", "--verbosity=3", "version"]),
    (false, &["@RC@", "-qc", "@CFG@", "version"]),
    (false, &["@RC@", "-c=@CFG@", "version"]),
    (false, &["@RC@", "--nolock", "version"]),
    (false, &["@RC@", "--", "version"]),
    // the replaced forms
    (false, &["@RC@", "-v2q", "-6", "-Dnftp", "version"]),
    (false, &["@RC@", "-v-1", "version"]),
    (false, &["@RC@", "-qV", "version"]),
    (false, &["@RC@", "-cq", "@CFG@", "version"]),
    (false, &["@RC@", "nolock", "version"]),
    (false, &["@RC@", "-", "version"]),
    (false, &["@RC@", "-q-x", "version"]),
    (false, &["co"]),
    (false, &["ck", "-r"]),
    (false, &["-e", "version"]),
    (false, &["--export", "check"]),
    (false, &["--update", "check"]),
    (false, &["-d", "/x", "show", "vardir"]),
    (false, &["--test", "show", "vardir"]),
    // commands
    (false, &["bogus"]),
    (false, &["@RC@", "version", "-x"]),
    (false, &["@RC@", "version", "-"]),
    (false, &["@RC@", "version", "extra"]),
    (false, &["@RC@", "version", "-a"]),
    (false, &["@RC@", "show", "vardir"]),
    (false, &["export"]),
    (false, &["update"]),
    (false, &["remote-start", "host"]),
    (false, &["ipcalc"]),
    (false, &["ipcalc", "192.168.1.77/24"]),
    (false, &["ipdecimal", "10.0.0.1"]),
    (false, &["-6", "iprange", "10.0.0.0-10.0.0.3"]),
    (true, &["ipcalc", "10.0.0.1/8"]),
    (false, &["@RC@", "run"]),
    (false, &["@RC@", "stop", "now"]),
    (false, &["@RC@", "start"]),
    (false, &["@RC@", "drop", "1.2.3.4"]),
    (false, &["@RC@", "dump"]),
    (false, &["@RC@", "logwatch", "-30"]),
    (false, &["@RC@", "restart", "-z"]),
    (false, &["@RC@", "try"]),
    (false, &["@RC@", "safe-start", "-t", "10"]),
    (false, &["@RC@", "open", "all"]),
    (false, &["@RC@", "close", "x"]),
    (false, &["@RC@", "show", "zones", "extra"]),
    // compile and check
    (false, &["compile", "--bogus"]),
    (false, &["check", "-c"]),
    (false, &["check", "-c", "/nonexistent/shorewallng"]),
    (false, &["check", "-d", "@CFG@"]),
    (false, &["check", "--test", "@CAPS@", "@SHARE@", "-c", "@CFG@"]),
    (false, &["check", "--test", "@CAPS@", "@SHARE@", "@CFG@"]),
    (false, &["@SHARE@", "-c", "@CFG@", "check", "--test", "@CAPS@"]),
    (false, &["check", "-q", "--test", "@CAPS@", "@SHARE@", "@BROKEN@"]),
    (false, &["compile", "-q", "--test", "@CAPS@", "@SHARE@", "@BROKEN@", "@TMP@/broken.sh"]),
    (false, &["compile", "-q", "--test", "@CAPS@", "@SHARE@", "-c", "@CFG@", "@TMP@/fw.sh"]),
    (false, &["compile", "-q", "--test", "@CAPS@", "@SHARE@", "@CFG@", "@TMP@/fw.sh"]),
    (false, &["compile", "-r", "--test", "@CAPS@", "@SHARE@", "-c", "@CFG@", "@TMP@/fw.sh"]),
    (false, &["compile", "-t", "-q", "--test", "@CAPS@", "@SHARE@", "-c", "@CFG@", "@TMP@/fw.sh"]),
    (false, &["-t", "compile", "-q", "--test", "@CAPS@", "@SHARE@", "-c", "@CFG@", "@TMP@/fw.sh"]),
    (false, &["-N", "check", "-q", "--test", "@CAPS@", "@SHARE@", "@CFG@"]),
    (false, &["check", "-q", "-l", "@TMP@/check.log", "--test", "@CAPS@", "@SHARE@", "@CFG@"]),
    (false, &["check", "-q", "--log-verbosity=2", "--test", "@CAPS@", "@SHARE@", "@CFG@"]),
    (false, &["compile", "-q", "--test", "@CAPS@", "@SHARE@", "-c", "@CFG@", "@TMP@/no-such-dir/fw.sh"]),
];

fn first_lines(stderr: &str) -> String {
    let first = stderr.lines().next().unwrap_or("");
    match stderr.lines().find(|l| l.contains("ERROR:")) {
        Some(e) if e != first => format!("{}\n    error: {}", first, e),
        _ => first.to_string(),
    }
}

fn shown(v6: bool, args: &[&str]) -> String {
    let mut s = String::from(if v6 { "shorewallng6" } else { "shorewallng" });
    for a in args {
        s.push(' ');
        s.push_str(a);
    }
    s
}

#[test]
fn golden_cli() {
    let scratch = cli_scratch();
    let dir = golden_dir().join("cli");
    let n = |t: &str| normalize(t, None);
    let mut snap = Snapshot::new();
    let mut produced = BTreeSet::new();
    for (name, v6, args) in CLI_TEXTS {
        let (st, out, err) = run_cli(&scratch, *v6, args);
        let text = format!("$ {}\nstatus: {}\n--- stdout\n{}--- stderr\n{}", shown(*v6, args), st, n(&out), n(&err));
        let file = format!("{}.txt", name);
        snap.check(&dir, &file, &text);
        produced.insert(file);
    }
    if is_root() {
        eprintln!("golden: running as root; the CLI exit-status table is skipped");
        produced.insert("status.txt".to_string());
    } else {
        let mut table = String::from("# [exit status] command line, then the first line of standard output and of standard error (and the first ERROR line)\n");
        for (v6, args) in CLI_STATUS {
            let (st, out, err) = run_cli(&scratch, *v6, args);
            let out = out.lines().next().unwrap_or("");
            let field = |name: &str, v: &str| if v.is_empty() { format!("    {}:\n", name) } else { format!("    {}: {}\n", name, v) };
            table.push_str(&format!("[{}] {}\n", st, shown(*v6, args)));
            table.push_str(&field("stdout", n(out).trim_end()));
            table.push_str(&field("stderr", &n(&first_lines(&err))));
        }
        snap.check(&dir, "status.txt", &table);
        produced.insert("status.txt".to_string());
    }
    snap.stale_files(&dir, &produced);
    let _ = std::fs::remove_dir_all(&scratch);
    snap.finish("the CLI");
}

/// The reports of `show` and `dump` with BACKEND=nftables, run as root
/// against recorded nft output ([`shorewallng::system::FakeSystem`]): nft
/// 1.0.9's listing of v4-two-interfaces' table
/// (`tests/fixtures/nft-json/nft-1.0.9`), with some counters made non-zero
/// for `-b`. Into `tests/golden-nft/cli/reports.txt`: each command line,
/// its exit status and its standard output.
#[test]
fn golden_nftables_reports() {
    use shorewallng::cli::{run_command, Globals, Output};
    use shorewallng::system::{CmdOutput, FakeSystem};
    let fixtures = root().join("tests/fixtures/nft-json/nft-1.0.9");
    let mut listing = std::fs::read_to_string(fixtures.join("v4-two-interfaces.table.txt")).unwrap();
    for rule in ["iifname \"lo\" counter packets 0 bytes 0", "tcp dport 22 counter packets 0 bytes 0", "oifname \"eth0\" counter packets 0 bytes 0 jump nat"] {
        listing = listing.replacen(rule, &rule.replace("packets 0 bytes 0", "packets 5 bytes 300"), 1);
    }
    let chains = std::fs::read_to_string(fixtures.join("v4-two-interfaces.chains.json")).unwrap();
    let d = tempfile::tempdir().unwrap();
    let (etc, var) = (d.path().join("etc/shorewallng"), d.path().join("var/shorewallng"));
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&var).unwrap();
    // the reports run as root: VARDIR must not be group-writable (the
    // umask may make it so)
    std::fs::set_permissions(&var, <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700)).unwrap();
    std::fs::write(etc.join("shorewallng.conf"), format!("BACKEND=nftables\nCONFIG_PATH={}\nLOGFORMAT=\nVERBOSITY=1\nTC_ENABLED=No\n", etc.display())).unwrap();
    for f in ["restore-nft", "old-iptables"] {
        let f = std::fs::File::create(var.join(f)).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_799_000_000)).unwrap();
    }
    let rc = d.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", d.path().display())).unwrap();
    let ok = |s: &str| CmdOutput { status: 0, stdout: s.to_string(), stderr: String::new() };
    let mut sys = FakeSystem::new();
    sys.uid = 0;
    sys.programs = ["nft", "ip"].iter().map(|s| s.to_string()).collect();
    sys.commands.insert("date".into(), ok("DATE\n"));
    sys.commands.insert("/usr/sbin/nft list table ip shorewallng".into(), ok(&listing));
    sys.commands.insert("/usr/sbin/nft -j list chains ip".into(), ok(&chains));
    sys.commands.insert("/usr/sbin/nft list chain ip shorewallng .knosuch".into(), CmdOutput { status: 1, stdout: String::new(), stderr: "Error: No such file or directory\n".into() });
    sys.commands.insert("/usr/sbin/nft list counters table ip shorewallng".into(), ok("table ip shorewallng {\n\tcounter nfacct.web {\n\t\tpackets 3 bytes 180\n\t}\n}\n"));
    sys.commands.insert("/usr/sbin/nft list chain ip shorewallng .kshorewall".into(), ok(""));
    sys.contents.insert(var.join("restarted"), "RESTARTED\n".into());
    sys.contents.insert(var.join("restore-nft"), String::new());
    sys.contents.insert(var.join("old-iptables"), String::new());
    sys.contents.insert(var.join("state"), "Started DATE\n".into());
    sys.contents.insert(PathBuf::from("/var/log/messages"), "Dec  1 09:00:00 gw kernel: [ 1.0] net-fw DROP IN=eth0 OUT= SRC=203.0.113.5 DST=10.1.0.2 LEN=60 PROTO=TCP SPT=4 DPT=22\n".into());
    let g = Globals { rc: Some(rc), nopager: true, ..Globals::default() };
    let host = format!(" at {} - ", shorewallng::cli::env::hostname());
    let mut text = String::new();
    for args in [
        &["show"][..],
        &["show", "nat"],
        &["show", "mangle"],
        &["show", "-b"],
        &["show", "chain", "INPUT", "reject"],
        &["show", "-t", "nat", "chain", "POSTROUTING"],
        &["show", "chain", "nosuch"],
        &["show", "net-fw", "Broadcast"],
        &["show", "nosuch"],
        &["show", "bl"],
        &["show", "nfacct"],
        &["show", "saves"],
        &["dump"],
    ] {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Output::default();
        let st = match run_command("shorewallng", &g, &args[0], &args[1..], &sys, &mut out) {
            Ok(st) => st.to_string(),
            Err(e) => format!("{} ({})", e.status(), e.msg),
        };
        let stdout = out.contents().replace(&host, " at @HOST@ - ").replace(&d.path().display().to_string(), "@TMP@");
        text.push_str(&format!("$ shorewallng {}\nstatus: {}\n{}\n", args.join(" "), st, normalize(&stdout, None)));
    }
    let mut snap = Snapshot::new();
    snap.check(&golden_nft_dir().join("cli"), "reports.txt", &text);
    snap.stale_files(&golden_nft_dir().join("cli"), &BTreeSet::from(["reports.txt".to_string()]));
    snap.finish("the nftables reports");
}

fn is_root() -> bool {
    std::process::Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Optimizer level 8: the expected rule sets of extra/level8-chains and
// extra/level8-nat, written by hand from the unoptimized rule set of each
// case (OPTIMIZE=0) and what level 8 does: chains taken by first character
// (highest first), then by name; each chain absorbs the later identical
// ones that are not absorbed yet; jumps and policy chains follow to the
// chain that absorbed; each absorbing chain is renamed ~comb<n> in the
// order of the old names, from 0 in each table.

/// The `*<table>` block of a preview, up to its COMMIT.
fn table_block(preview: &str, table: &str) -> String {
    let start = format!("*{}\n", table);
    let i = preview.find(&start).unwrap_or_else(|| panic!("no {} table", table));
    let rest = &preview[i..];
    let end = rest.find("COMMIT\n").unwrap_or_else(|| panic!("no COMMIT after {}", table)) + "COMMIT\n".len();
    rest[..end].to_string()
}

/// The preview and the script of an extra case (from a copy with
/// BACKEND=iptables, as [`golden_cases`] compiles it).
fn level8_outputs(name: &str) -> (String, String) {
    let case = Case::load(&extra_dir(), name);
    let copy = case.config_copy();
    let mut diags = Vec::new();
    let (files, _) = run_case(&case, copy.path(), &mut diags);
    let get = |n: &str| files.iter().find(|(f, _)| f == n).map(|(_, t)| t.clone()).unwrap_or_else(|| panic!("{}: no {} ({:?})", name, n, files));
    (get("preview"), get("script"))
}

fn assert_text(what: &str, expected: &str, actual: &str) {
    assert!(expected == actual, "{}: differs from the expected text\n{}", what, unified_diff(expected, actual, 5));
}

/// The common chains of both cases (not identical to any other chain).
const REJECT_SFILTER_TCPFLAGS: &str = "\
-A reject -m addrtype --src-type BROADCAST -j DROP
-A reject -s 224.0.0.0/4 -j DROP
-A reject -p 2 -j DROP
-A reject -p 6 -j REJECT --reject-with tcp-reset
-A reject -p 17 -j REJECT
-A reject -p 1 -j REJECT --reject-with icmp-host-unreachable
-A reject -j REJECT --reject-with icmp-host-prohibited
-A sfilter -j LOG --log-level 6 --log-prefix \"Shorewall:sfilter:DROP:\"
-A sfilter -j DROP
-A tcpflags -p tcp --tcp-flags ALL FIN,URG,PSH -j DROP
-A tcpflags -p tcp --tcp-flags ALL NONE -j DROP
-A tcpflags -p tcp --tcp-flags SYN,RST SYN,RST -j DROP
-A tcpflags -p tcp --tcp-flags FIN,RST FIN,RST -j DROP
-A tcpflags -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
-A tcpflags -p tcp --tcp-flags ACK,PSH,FIN PSH,FIN -j DROP
-A tcpflags -p tcp --syn --sport 0 -j DROP
";

/// extra/level8-chains. Unoptimized: net-all, loc-all and dmz-all are each
/// `-j DROP`; net-fw, loc-fw and dmz-fw are each tcpflags, ESTABLISHED,
/// tcp 22, then a goto to their own policy chain; the _frwd chains differ
/// in their -o matches. Order: tcpflags, sfilter, reject, net-all, net-fw,
/// net_frwd, loc-all, loc-fw, loc_frwd, fw-all, dmz-all, dmz-fw, dmz_frwd.
/// net-all absorbs loc-all and dmz-all, which makes the gotos of loc-fw and
/// dmz-fw `-g net-all`; net-fw then absorbs loc-fw and dmz-fw (same round).
/// loc-all and loc-fw are absorbed and absorb nothing. Renamed: net-all
/// ~comb0, net-fw ~comb1. The next round combines nothing.
#[test]
fn level8_chains_rule_set() {
    let (preview, _) = level8_outputs("level8-chains");
    let expected = String::from(
        "\
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
:dmz_frwd - [0:0]
:fw-all - [0:0]
:loc_frwd - [0:0]
:net_frwd - [0:0]
:reject - [0:0]
:sfilter - [0:0]
:tcpflags - [0:0]
:~comb0 - [0:0]
:~comb1 - [0:0]
-A INPUT -i eth0 -j ~comb1
-A INPUT -i eth1 -j ~comb1
-A INPUT -i eth2 -j ~comb1
-A INPUT -m iface --dev-in --loopback -j ACCEPT
-A INPUT -j LOG --log-level 6 --log-prefix \"Shorewall:INPUT:DROP:\"
-A INPUT -j DROP
-A FORWARD -i eth0 -j net_frwd
-A FORWARD -i eth1 -j loc_frwd
-A FORWARD -i eth2 -j dmz_frwd
-A FORWARD -j LOG --log-level 6 --log-prefix \"Shorewall:FORWARD:REJECT:\"
-A FORWARD -g reject
-A OUTPUT -o eth0 -j fw-all
-A OUTPUT -o eth1 -j fw-all
-A OUTPUT -o eth2 -j fw-all
-A OUTPUT -m iface --dev-out --loopback -j ACCEPT
-A OUTPUT -j ACCEPT
-A dmz_frwd -o eth2 -g sfilter
-A dmz_frwd -p tcp -j tcpflags
-A dmz_frwd -o eth0 -j ~comb0
-A dmz_frwd -o eth1 -j ~comb0
-A fw-all -j ACCEPT
-A loc_frwd -o eth1 -g sfilter
-A loc_frwd -p tcp -j tcpflags
-A loc_frwd -o eth0 -j ~comb0
-A loc_frwd -o eth2 -j ~comb0
-A net_frwd -o eth0 -g sfilter
-A net_frwd -p tcp -j tcpflags
-A net_frwd -o eth1 -j ~comb0
-A net_frwd -o eth2 -j ~comb0
",
    ) + REJECT_SFILTER_TCPFLAGS
        + "\
-A ~comb0 -j DROP
-A ~comb1 -p tcp -j tcpflags
-A ~comb1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A ~comb1 -p 6 --dport 22 -j ACCEPT
-A ~comb1 -g ~comb0
COMMIT
";
    assert_text("level8-chains filter table", &expected, &table_block(&preview, "filter"));
}

/// extra/level8-chains, the policy listing of the script: every zone pair
/// whose source is net, loc or dmz, with rules (the -fw chains, now
/// ~comb1) or without, has the policy chain that net-all, loc-all and
/// dmz-all were combined into: ~comb0, which is in use.
#[test]
fn level8_chains_policy_listing() {
    let (_, script) = level8_outputs("level8-chains");
    let listing: Vec<&str> = script.lines().filter(|l| l.contains("\t=>\t")).collect();
    let mut expected = vec![
        "fw \t=>\tnet\tACCEPT using chain fw-all".to_string(),
        "fw \t=>\tloc\tACCEPT using chain fw-all".to_string(),
        "fw \t=>\tdmz\tACCEPT using chain fw-all".to_string(),
    ];
    for z1 in ["net", "loc", "dmz"] {
        for z2 in ["fw", "net", "loc", "dmz"] {
            if z1 != z2 {
                expected.push(format!("{} \t=>\t{}\tDROP using chain ~comb0", z1, z2));
            }
        }
    }
    assert_eq!(listing, expected);
}

/// extra/level8-nat. nat, unoptimized: net_dnat, loc_dnat and vpn_dnat are
/// each the DNAT of tcp 80 to 10.0.2.5. Order: vpn_dnat, net_dnat,
/// loc_dnat; vpn_dnat absorbs both: the nat table's ~comb0. filter:
/// net-dmz, loc-dmz and vpn-dmz are each ESTABLISHED, the DNAT-ed tcp 80,
/// goto all-all. Order: vpn-dmz, vpn_frwd, tcpflags, sfilter, reject,
/// net-dmz, net_frwd, loc-dmz, loc_frwd, fw-all, dmz_frwd, all-all;
/// vpn-dmz absorbs net-dmz and loc-dmz: the filter table's ~comb0. The
/// _frwd chains still differ in their -o matches; nothing else combines.
/// The four interfaces' input option rules (the tcpflags jump) go to the
/// head of all-all once, not once per interface.
#[test]
fn level8_nat_rule_set() {
    let (preview, _) = level8_outputs("level8-nat");
    let nat = "\
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:~comb0 - [0:0]
-A PREROUTING -i eth0 -j ~comb0
-A PREROUTING -i eth1 -j ~comb0
-A PREROUTING -i eth3 -j ~comb0
-A ~comb0 -p 6 --dport 80 -j DNAT --to-destination 10.0.2.5
COMMIT
";
    assert_text("level8-nat nat table", nat, &table_block(&preview, "nat"));
    let filter = String::from(
        "\
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
:all-all - [0:0]
:dmz_frwd - [0:0]
:fw-all - [0:0]
:loc_frwd - [0:0]
:net_frwd - [0:0]
:reject - [0:0]
:sfilter - [0:0]
:tcpflags - [0:0]
:vpn_frwd - [0:0]
:~comb0 - [0:0]
-A INPUT -i eth0 -j all-all
-A INPUT -i eth1 -j all-all
-A INPUT -i eth3 -j all-all
-A INPUT -i eth2 -j all-all
-A INPUT -m iface --dev-in --loopback -j ACCEPT
-A INPUT -g reject
-A FORWARD -i eth0 -j net_frwd
-A FORWARD -i eth1 -j loc_frwd
-A FORWARD -i eth3 -j vpn_frwd
-A FORWARD -i eth2 -j dmz_frwd
-A FORWARD -g reject
-A OUTPUT -o eth0 -j fw-all
-A OUTPUT -o eth1 -j fw-all
-A OUTPUT -o eth3 -j fw-all
-A OUTPUT -o eth2 -j fw-all
-A OUTPUT -m iface --dev-out --loopback -j ACCEPT
-A OUTPUT -j ACCEPT
-A all-all -p tcp -j tcpflags
-A all-all -g reject
-A dmz_frwd -o eth2 -g sfilter
-A dmz_frwd -p tcp -j tcpflags
-A dmz_frwd -o eth0 -j all-all
-A dmz_frwd -o eth1 -j all-all
-A dmz_frwd -o eth3 -j all-all
-A fw-all -j ACCEPT
-A loc_frwd -o eth1 -g sfilter
-A loc_frwd -p tcp -j tcpflags
-A loc_frwd -o eth0 -j all-all
-A loc_frwd -o eth3 -j all-all
-A loc_frwd -o eth2 -j ~comb0
-A net_frwd -o eth0 -g sfilter
-A net_frwd -p tcp -j tcpflags
-A net_frwd -o eth1 -j all-all
-A net_frwd -o eth3 -j all-all
-A net_frwd -o eth2 -j ~comb0
",
    ) + REJECT_SFILTER_TCPFLAGS
        + "\
-A vpn_frwd -o eth3 -g sfilter
-A vpn_frwd -p tcp -j tcpflags
-A vpn_frwd -o eth0 -j all-all
-A vpn_frwd -o eth1 -j all-all
-A vpn_frwd -o eth2 -j ~comb0
-A ~comb0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A ~comb0 -d 10.0.2.5 -p 6 --dport 80 -j ACCEPT
-A ~comb0 -g all-all
COMMIT
";
    assert_text("level8-nat filter table", &filter, &table_block(&preview, "filter"));
}

// ---------------------------------------------------------------------------
// Tests of the harness itself

/// The params round trip notices a value that the script changes.
#[test]
fn params_round_trip_finds_changed_values() {
    let good: Vec<String> = QUOTING_PARAMS.iter().map(|(n, v)| format!("    {}='{}'", n, v.replace('\'', "'\\''"))).collect();
    let script = |block: &[String]| format!("initialize() {{\n    #\n    # From the params file\n    #\n{}\n\n}}\n", block.join("\n"));
    assert_eq!(params_round_trip(&script(&good)), Vec::<String>::new());
    // the old form of a '"' in single quotes keeps the backslash
    let mut bad = good.clone();
    bad[4] = "    DOUBLE='say \\\"hi\\\"'".to_string();
    let e = params_round_trip(&script(&bad));
    assert!(!e.is_empty() && e.iter().all(|e| e.contains("DOUBLE")), "{:?}", e);
    assert!(!params_round_trip(&script(&good[1..])).is_empty());
}

#[test]
fn comments_round_trip_finds_unescaped_text() {
    assert_eq!(restore_args::restore_args(r#"-A x -m comment --comment "a \"b\" \\c" -j LOG"#), ["-A", "x", "-m", "comment", "--comment", "a \"b\" \\c", "-j", "LOG"]);
    // the unescaped form: a '"' ends the argument early, $(id) and `id` run
    let unescaped: Vec<String> = COMMENTS.iter().map(|c| format!("-A x -j ACCEPT -m comment --comment \"{}\"", c)).collect();
    // a correctly escaped printf line with a log prefix
    let prefix = LOG_PREFIX_START.replace('\\', "\\\\\\\\").replace('$', "\\$").replace('`', "\\`");
    let raw = format!("{}\n\tprintf '%s\\n' \"-A y -j LOG --log-prefix \\\"{}x \\\"\" >&3\n", unescaped.join("\n"), prefix);
    let e = comments_round_trip(&raw);
    assert!(e.iter().any(|e| e.contains("not found")), "{:?}", e);
    assert!(!e.iter().any(|e| e.contains("log prefix")), "{:?}", e);
}

#[test]
fn shell_check_finds_syntax_errors() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("golden-shell-check");
    std::fs::create_dir_all(&dir).unwrap();
    let good = dir.join("good.sh");
    std::fs::write(&good, "#!/bin/sh\nif true; then\n    echo ok\nfi\n").unwrap();
    assert!(shell_syntax_errors(&good).is_empty());
    let bad = dir.join("bad.sh");
    std::fs::write(&bad, "#!/bin/sh\nf() {\n    if true; then\n        echo x\n    }\n").unwrap();
    let errors = shell_syntax_errors(&bad);
    let available = SHELLS.iter().filter(|s| std::process::Command::new(s.argv[0]).args(&s.argv[1..]).arg("-n").arg(&good).status().is_ok_and(|st| st.success())).count();
    assert_eq!(errors.len(), available, "{:?}", errors);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn normalization() {
    let r = root().display().to_string();
    let cfg = root().join("tests/cases/x/config");
    let v = env!("CARGO_PKG_VERSION");
    let t = format!("{0}/tests/cases/x/config/rules {1}/share\nshorewallng {2}\n10.{2}/24 {2}.1 x{2}\n", r, r, v);
    assert_eq!(normalize(&t, Some(&cfg)), format!("@CFG@/rules @ROOT@/share\nshorewallng @VERSION@\n10.{0}/24 {0}.1 x{0}\n", v));
    let hashes = "#!/bin/sh\n".to_string()
        + RUNTIME_START
        + "\nf() {\n    true\n}\n\n################################################################################\n"
        + IMPORT_START
        + "lib.common\n################################################################################\ng() {\n    true\n}\n"
        + IMPORT_END
        + "lib.common\n################################################################################\nrest\n";
    let h = hash_runtime_blocks(&hashes);
    let lines: Vec<&str> = h.lines().collect();
    assert_eq!(lines.len(), 6, "{}", h);
    assert!(lines[1].starts_with("# @IMPORTED@ lib.runtime: 5 lines, SHA-1 "), "{}", h);
    assert_eq!(lines[2], "################################################################################");
    assert!(lines[3].starts_with("# @IMPORTED@ lib.common: 6 lines, SHA-1 "), "{}", h);
    assert_eq!(&lines[4..], ["################################################################################", "rest"]);
}

#[test]
fn diff_shows_the_changed_lines() {
    let a: String = (1..=20).map(|i| format!("line {}\n", i)).collect();
    let b = a.replace("line 10\n", "line ten\n").replace("line 2\n", "");
    let d = unified_diff(&a, &b, 5);
    assert_eq!(d, "@@ -1,5 +1,4 @@\n line 1\n-line 2\n line 3\n line 4\n line 5\n@@ -7,7 +6,7 @@\n line 7\n line 8\n line 9\n-line 10\n+line ten\n line 11\n line 12\n line 13\n");
    assert_eq!(unified_diff(&a, &a, 5), "");
    assert_eq!(unified_diff("", "x\n", 5), "@@ -0,0 +1,1 @@\n+x\n");
    assert!(unified_diff(&a, &b, 1).ends_with("... (more differences)\n"));
}

/// The shared case reader (tests/support/cases.rs). Its tests live here
/// so that they run once, not in every crate that includes the module.
mod case_toml_tests {
    use super::cases::*;

    #[test]
    fn values_comments_and_repeated_keys() {
        let t = CaseToml::parse(
            "# comment\n\nfamily = 4\ncapabilities = \"full\"  # trailing\nexpect=script # x\n\
             accepted_command = 'a \"b\" ==> c'\naccepted_command = 'd ==> e'\nk = ''\n",
        )
        .unwrap();
        assert_eq!(t.get("family"), Some("4"));
        assert_eq!(t.get("capabilities"), Some("full"));
        assert_eq!(t.get("expect"), Some("script"));
        assert_eq!(t.get_all("accepted_command"), vec!["a \"b\" ==> c", "d ==> e"]);
        assert_eq!(t.get("accepted_command"), Some("d ==> e"));
        assert_eq!(t.get("k"), Some(""));
        assert_eq!(t.get("missing"), None);
        assert!(CaseToml::parse("x = \"open\n").is_err());
        assert!(CaseToml::parse("x = \"a\" b\n").is_err());
        assert!(CaseToml::parse("novalue\n").is_err());
    }

    /// The copies compile for iptables unless they say otherwise:
    /// `BACKEND=iptables` is added when the main configuration file sets no
    /// BACKEND; `set_backend` replaces it in place and `use_default_backend`
    /// blanks it out, so that the other lines keep their numbers.
    #[test]
    fn copies_set_the_back_end() {
        assert_eq!(with_backend("A=1\n"), "A=1\nBACKEND=iptables\n");
        assert_eq!(with_backend("A=1"), "A=1\nBACKEND=iptables\n");
        assert_eq!(with_backend(""), "BACKEND=iptables\n");
        assert_eq!(with_backend("BACKEND=\nA=1\n"), "BACKEND=\nA=1\nBACKEND=iptables\n");
        for set in ["BACKEND=nftables\n", "BACKEND=\"iptables\"\n", "  BACKEND=nft\n"] {
            assert_eq!(with_backend(set), set);
        }
        let case = Case::load(&cases_dir(), "v4-two-interfaces");
        let original = drop_removed_options(&std::fs::read_to_string(case.config_dir().join("shorewallng.conf")).unwrap());
        let copy = case.config_copy();
        let read = || std::fs::read_to_string(copy.path().join("shorewallng.conf")).unwrap();
        assert_eq!(read(), format!("{}BACKEND=iptables\n", original));
        copy.set_backend("nftables");
        assert_eq!(read(), format!("{}BACKEND=nftables\n", original));
        copy.use_default_backend();
        assert_eq!(read(), format!("{}\n", original));
        copy.set_backend("iptables");
        assert_eq!(read(), format!("{}\nBACKEND=iptables\n", original));
    }

    #[test]
    fn removed_options_are_dropped_from_copies() {
        let text = "# STARTUP_ENABLED=Yes\nSTARTUP_ENABLED=No\n  PERL=/usr/bin/perl\nLOG_LEVEL=info\nPAGER=\nPAGERX=1\nFIREWALL";
        assert_eq!(drop_removed_options(text), "# STARTUP_ENABLED=Yes\n\n\nLOG_LEVEL=info\n\nPAGERX=1\nFIREWALL");
        // every case sets at least one removed option; the copy sets none,
        // keeps its line numbers and every other file, and goes away
        for c in Case::all(&cases_dir()) {
            let conf = if c.family() == CaseFamily::V6 { "shorewallng6.conf" } else { "shorewallng.conf" };
            let original = std::fs::read_to_string(c.config_dir().join(conf)).unwrap();
            assert_ne!(drop_removed_options(&original), original, "{}", c.name);
            let copy = c.config_copy();
            let copied = std::fs::read_to_string(copy.path().join(conf)).unwrap();
            // and BACKEND=iptables as an extra last line
            assert_eq!(copied, format!("{}BACKEND=iptables\n", drop_removed_options(&original)), "{}", c.name);
            assert_eq!(copied.lines().count(), original.lines().count() + 1, "{}", c.name);
            let names = |d: &std::path::Path| {
                let mut v: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name()).collect();
                v.sort();
                v
            };
            assert_eq!(names(copy.path()), names(&c.config_dir()), "{}", c.name);
            let path = copy.path().to_path_buf();
            drop(copy);
            assert!(!path.exists(), "{}", c.name);
        }
    }

    #[test]
    fn every_case_toml_parses() {
        for c in Case::all(&cases_dir()) {
            assert!(matches!(c.toml.get("expect"), Some("pending" | "preview" | "script")), "{}", c.name);
            assert!(c.capabilities_file().is_file(), "{}", c.name);
            assert_eq!(c.family() == CaseFamily::V6, c.name.starts_with("v6-"), "{}", c.name);
        }
    }

    #[test]
    fn topology_lines() {
        let l = TopologyLink::parse("eth0 203.0.113.1/24 203.0.113.2 198.51.100.7 default").unwrap();
        assert_eq!(l.interface, "eth0");
        assert_eq!(l.firewall.to_string(), "203.0.113.1");
        assert_eq!(l.prefix, 24);
        assert_eq!(l.hosts.len(), 2);
        assert!(l.default_route);
        assert!(l.on_link(l.hosts[0]) && !l.on_link(l.hosts[1]));
        let l = TopologyLink::parse("  eth1   2001:db8:2::1/64 2001:db8:2::2 ").unwrap();
        assert!(!l.default_route && l.on_link(l.hosts[0]) && l.prefix == 64);
        for bad in [
            "",
            "eth0",
            "eth0 10.0.0.1 10.0.0.2",
            "eth0 10.0.0.1/33 10.0.0.2",
            "eth0 10.0.0.1/24",
            "eth0 10.0.0.1/24 default",
            "eth0 10.0.0.1/24 10.0.0.2 default 10.0.0.3",
            "eth0 10.0.0.1/24 10.0.0.1",
            "eth0 10.0.0.1/24 10.0.0.2 10.0.0.2",
            "eth0 10.0.0.1/24 2001:db8::2",
            "eth0 10.0.0.1/24 192.0.2.7 10.0.0.2",
            "eth0 10.0.0.1/24 192.0.2.7 default",
            "an-interface-name-too-long 10.0.0.1/24 10.0.0.2",
            "eth0 10.0.0.1/24 host",
        ] {
            assert!(TopologyLink::parse(bad).is_err(), "{:?}", bad);
        }
    }

    /// Every topology reads, and names an interface of the case's
    /// `interfaces` file (as the physical name, which may be a wildcard
    /// such as `eth+` or `+`).
    #[test]
    fn every_topology_reads() {
        let mut n = 0;
        for base in [cases_dir(), root().join("tests/golden/extra")] {
            for c in Case::all(&base) {
                let links = c.topology().unwrap_or_else(|e| panic!("{}", e));
                if links.is_empty() {
                    continue;
                }
                n += 1;
                let interfaces = std::fs::read_to_string(c.config_dir().join("interfaces")).unwrap();
                for l in &links {
                    let named = interfaces.lines().filter(|x| !x.trim_start().starts_with('#')).any(|x| {
                        x.split_whitespace().any(|w| w == l.interface)
                            || x.split(|ch: char| ch.is_whitespace() || ch == ',').filter_map(|w| w.strip_prefix("physical=")).any(|p| p == l.interface || p.strip_suffix('+').is_some_and(|prefix| l.interface.starts_with(prefix)))
                    });
                    assert!(named, "{}: {} is not in the interfaces file", c.name, l.interface);
                }
            }
        }
        assert!(n >= 4, "only {} cases with a topology", n);
        let mut t = Case::load(&cases_dir(), "v4-two-interfaces");
        t.toml = CaseToml::parse("topology = \"eth0 2001:db8::1/64 2001:db8::2\"").unwrap();
        assert!(t.topology().is_err());
        t.toml = CaseToml::parse("topology = \"eth0 10.0.0.1/24 10.0.0.2 default\"\ntopology = \"eth1 10.1.0.1/24 10.1.0.2 default\"").unwrap();
        assert!(t.topology().is_err());
        t.toml = CaseToml::parse("topology = \"eth0 10.0.0.1/24 10.0.0.2\"\ntopology = \"eth0 10.1.0.1/24 10.1.0.2\"").unwrap();
        assert!(t.topology().is_err());
        t.toml = CaseToml::parse("topology = \"eth0 10.0.0.1/24 10.0.0.2\"\ntopology = \"eth1 10.1.0.1/24 10.0.0.2\"").unwrap();
        assert!(t.topology().is_err());
    }
}
