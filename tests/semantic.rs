// SPDX-License-Identifier: GPL-2.0-or-later
//! Semantic differential tests: Rust output versus the committed Perl reference
//! (plan 11.3). One test per case directory under tests/cases/.

#[path = "support/canon.rs"]
mod canon;
#[path = "support/script_cmp.rs"]
mod script_cmp;

use shorewallng::context::Ctx;
use shorewallng::diag::{Diag, ErrorKind};
use shorewallng::family::Family;
use shorewallng::options::{Command, Options};
use shorewallng::system::RealSystem;
use std::path::{Path, PathBuf};

fn cases_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases")
}

/// Minimal reader for case.toml: `key = "value"` / `key = value` lines.
fn read_case_toml(dir: &Path) -> std::collections::HashMap<String, String> {
    let text = std::fs::read_to_string(dir.join("case.toml")).expect("case.toml");
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains('='))
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.trim().to_string(), v.trim().trim_matches('"').to_string())
        })
        .collect()
}

fn case_names() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(cases_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("case.toml").exists())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    // SW_CASES=a,b limits the run to some cases (debugging aid)
    if let Ok(only) = std::env::var("SW_CASES") {
        let only: Vec<&str> = only.split(',').collect();
        v.retain(|c| only.contains(&c.as_str()));
    }
    v.sort();
    v
}

fn perl_ref(case: &str, what: &str) -> String {
    std::fs::read_to_string(cases_dir().join(case).join("perl").join(what))
        .unwrap_or_else(|e| panic!("{}: perl/{}: {}", case, what, e))
}

/// A directory whose `shorewallng` entry is the repository's `share/` tree.
fn share_parent() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parent = root.join("target/test-share");
    let _ = std::fs::create_dir_all(&parent);
    let link = parent.join("shorewallng");
    if !link.exists() {
        let _ = std::os::unix::fs::symlink(root.join("share"), &link);
    }
    parent
}

fn case_options(case: &str, command: Command) -> Options {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = cases_dir().join(case);
    let family = if case.starts_with("v6-") { Family::Ipv6 } else { Family::Ipv4 };
    let mut opts = Options::new(command, family);
    opts.test = true;
    opts.directory = Some(dir.join("config"));
    let toml = read_case_toml(&dir);
    let default = if family == Family::Ipv6 { "ipv6" } else { "ipv4" };
    let caps = toml.get("capabilities").map(String::as_str).unwrap_or(default);
    opts.capabilities = Some(root.join("tests/fixtures/capabilities").join(format!("{}.capabilities", caps)));
    opts.share_parent = Some(share_parent());
    opts
}

/// Run the Rust compiler on a case in preview mode.
fn run_rust_preview(case: &str) -> Result<String, shorewallng::diag::Error> {
    let mut opts = case_options(case, Command::Check);
    opts.preview = true;
    let mut ctx = Ctx::new(opts, Box::new(RealSystem), Diag::buffered(1));
    shorewallng::compiler::compile_to_preview(&mut ctx)
}

/// Run the Rust compiler on a case and return the generated script.
fn run_rust_script(case: &str) -> Result<String, shorewallng::diag::Error> {
    let opts = case_options(case, Command::Compile);
    let mut ctx = Ctx::new(opts, Box::new(RealSystem), Diag::buffered(1));
    shorewallng::compiler::compile_to_script(&mut ctx)
}

/// Check one case in script mode: preview, runtime commands and both rulesets.
fn check_script(case: &str, toml: &std::collections::HashMap<String, String>) -> Result<(), String> {
    let preview = run_rust_preview(case).map_err(|e| format!("preview: {}", e))?;
    if let Ok(dump) = std::env::var("SW_DUMP_PREVIEW") {
        std::fs::write(Path::new(&dump).join(format!("{}.preview", case)), &preview).unwrap();
    }
    let perl_p = canon::canonicalize(&perl_ref(case, "preview"), canon::Source::Preview).unwrap();
    let rust_p = canon::canonicalize(&preview, canon::Source::Preview).map_err(|e| format!("rust preview: {}", e))?;
    if let Some(d) = canon::compare(&perl_p, &rust_p, &accepted_of(toml)) {
        return Err(format!("preview differs from Perl\n{}", d));
    }
    let rust = run_rust_script(case).map_err(|e| format!("script: {}", e))?;
    if let Ok(dump) = std::env::var("SW_DUMP_SCRIPT") {
        std::fs::write(Path::new(&dump).join(format!("{}.sh", case)), &rust).unwrap();
    }
    let perl = perl_ref(case, "script");
    let cfg = format!("{}/", cases_dir().join(case).join("config").display());
    let sp = share_parent();
    let sp = sp.display().to_string();
    let env = script_cmp::Env { perl_cfg: format!("/PERLREF/cfg-{}/", case), rust_cfg: cfg, rust_share_parent: &sp };
    let unused = script_cmp::global_accepted_unused(&perl, &env);
    if !unused.is_empty() {
        return Err(format!("global accepted command differences not found in the Perl script: {:?}", unused));
    }
    let accepted_cmds = accepted_commands_of(&cases_dir().join(case));
    if let Some(d) = script_cmp::compare_accepting(&perl, &rust, &env, &accepted_cmds) {
        return Err(format!("script commands differ from Perl\n{}", d));
    }
    let pc = canon::canonicalize(&perl, canon::Source::Script).map_err(|e| format!("perl script rulesets: {}", e))?;
    let rc = canon::canonicalize(&rust, canon::Source::Script).map_err(|e| format!("rust script rulesets: {}", e))?;
    if let Some(d) = canon::compare(&pc, &rc, &accepted_of(toml)) {
        return Err(format!("script rulesets differ from Perl\n{}", d));
    }
    Ok(())
}

/// `accepted_command = 'PERL LINE ==> RUST LINE'` entries of case.toml (the key
/// may repeat; single quotes so the lines may hold double quotes). Each is one
/// accepted difference in the script's run-time commands: a Perl command line
/// (whitespace-normalized, after the Perl-to-ng substitutions) that the Rust
/// script deliberately replaces by the given line. Only exact whole lines are
/// matched, and an entry that matches no Perl line fails the case.
fn accepted_commands_of(dir: &Path) -> Vec<script_cmp::AcceptedCommand> {
    let text = std::fs::read_to_string(dir.join("case.toml")).expect("case.toml");
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            if k.trim() != "accepted_command" {
                return None;
            }
            let v = v.trim();
            let v = v.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')).unwrap_or_else(|| panic!("{}: accepted_command must be a single-quoted string", dir.display()));
            let (from, to) = v.split_once(" ==> ").unwrap_or_else(|| panic!("{}: accepted_command needs 'PERL ==> RUST'", dir.display()));
            Some((from.to_string(), to.to_string()))
        })
        .collect()
}

/// `accepted = "function:table:chain, ..."` entries of case.toml.
fn accepted_of(toml: &std::collections::HashMap<String, String>) -> canon::Accepted {
    let mut v = Vec::new();
    if let Some(a) = toml.get("accepted") {
        for item in a.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let (t, c) = item.split_once(':').unwrap_or((item, ""));
            v.push((t.to_string(), c.to_string()));
        }
    }
    canon::Accepted(v)
}

#[test]
fn every_case_has_perl_reference_equal_to_itself() {
    let names = case_names();
    assert!(names.len() >= 16, "expected at least the 8 samples x 2 optimizer variants");
    for case in names {
        let preview = perl_ref(&case, "preview");
        let a = canon::canonicalize(&preview, canon::Source::Preview).unwrap_or_else(|e| panic!("{}: {}", case, e));
        let b = canon::canonicalize(&preview, canon::Source::Preview).unwrap();
        assert!(canon::compare(&a, &b, &canon::Accepted::default()).is_none(), "{}", case);
        assert!(!a["preview"].tables.is_empty());

        let script = perl_ref(&case, "script");
        let s = canon::canonicalize(&script, canon::Source::Script).unwrap_or_else(|e| panic!("{}: {}", case, e));
        assert!(s.contains_key("setup_netfilter"), "{}: no setup_netfilter ruleset", case);
        assert!(canon::compare(&s, &s.clone(), &canon::Accepted::default()).is_none());
    }
}

#[test]
fn script_ruleset_equals_preview_ruleset() {
    // The preview is the setup_netfilter ruleset (plus the stop ruleset is separate).
    for case in case_names() {
        let p = canon::canonicalize(&perl_ref(&case, "preview"), canon::Source::Preview).unwrap();
        let s = canon::canonicalize(&perl_ref(&case, "script"), canon::Source::Script).unwrap();
        let mut left = canon::Canon::new();
        left.insert("x".into(), p["preview"].clone());
        let mut right = canon::Canon::new();
        right.insert("x".into(), s["setup_netfilter"].clone());
        if let Some(d) = canon::compare(&left, &right, &canon::Accepted::default()) {
            panic!("{}: preview and script ruleset differ\n{}", case, d);
        }
    }
}

#[test]
fn semantic_cases() {
    let mut pending = 0;
    let mut previews = 0;
    let mut scripts = 0;
    let mut failures: Vec<String> = Vec::new();
    for case in case_names() {
        let toml = read_case_toml(&cases_dir().join(&case));
        let expect = toml.get("expect").map(String::as_str).unwrap_or("pending");
        match expect {
            "pending" => {
                let r = run_rust_preview(&case);
                match r {
                    Err(e) => assert_eq!(e.kind(), Some(ErrorKind::Unsupported), "{}: {}", case, e),
                    Ok(_) => panic!("{}: compile succeeded but case.toml says pending; update expect", case),
                }
                pending += 1;
            }
            "preview" => {
                let rust = run_rust_preview(&case).unwrap_or_else(|e| panic!("{}: {}", case, e));
                if let Ok(dump) = std::env::var("SW_DUMP_PREVIEW") {
                    std::fs::write(Path::new(&dump).join(format!("{}.preview", case)), &rust).unwrap();
                }
                let perl = canon::canonicalize(&perl_ref(&case, "preview"), canon::Source::Preview).unwrap();
                let rustc = canon::canonicalize(&rust, canon::Source::Preview).unwrap_or_else(|e| panic!("{}: rust output: {}", case, e));
                if let Some(d) = canon::compare(&perl, &rustc, &accepted_of(&toml)) {
                    failures.push(format!("{}: preview differs from Perl\n{}", case, d));
                    continue;
                }
                previews += 1;
            }
            "script" => match check_script(&case, &toml) {
                Ok(()) => scripts += 1,
                Err(e) => failures.push(format!("{}: {}", case, e)),
            },
            other => panic!("{}: expect = {} is not implemented in the harness yet", case, other),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(pending + previews + scripts, case_names().len());
}
