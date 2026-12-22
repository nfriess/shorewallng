// SPDX-License-Identifier: GPL-2.0-or-later
//! Semantic differential tests: Rust output versus the committed Perl reference.
//! One test per case directory under tests/cases/. The compiler reads a copy
//! of each configuration without the options that shorewallng has removed
//! (`cases::ConfigCopy`); Perl read the configuration as committed.

#[path = "support/canon.rs"]
mod canon;
#[path = "support/script_cmp.rs"]
mod script_cmp;

#[path = "support/cases.rs"]
mod cases;

use cases::{cases_dir, share_parent, Case, CaseFamily, CaseToml, ConfigCopy};
use shorewallng::context::Ctx;
use shorewallng::diag::{Diag, ErrorKind};
use shorewallng::family::Family;
use shorewallng::options::{Command, Options};
use shorewallng::system::RealSystem;
use std::path::Path;

fn case_names() -> Vec<String> {
    cases::case_names(&cases_dir())
}

fn perl_ref(case: &str, what: &str) -> String {
    std::fs::read_to_string(cases_dir().join(case).join("perl").join(what))
        .unwrap_or_else(|e| panic!("{}: perl/{}: {}", case, what, e))
}

fn case_options(case: &str, cfg: &ConfigCopy, command: Command) -> Options {
    let case = Case::load(&cases_dir(), case);
    let family = if case.family() == CaseFamily::V6 { Family::Ipv6 } else { Family::Ipv4 };
    let mut opts = Options::new(command, family);
    opts.test = true;
    opts.directory = Some(cfg.path().to_path_buf());
    opts.capabilities = Some(case.capabilities_file());
    opts.share_parent = Some(share_parent());
    opts
}

/// The configuration of a case, as the compiler reads it.
fn config_copy(case: &str) -> ConfigCopy {
    Case::load(&cases_dir(), case).config_copy()
}

/// Run the Rust compiler on a case in preview mode.
fn run_rust_preview(case: &str, cfg: &ConfigCopy) -> Result<String, shorewallng::diag::Error> {
    let mut opts = case_options(case, cfg, Command::Check);
    opts.preview = true;
    let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
    shorewallng::compiler::compile_to_preview(&mut ctx)
}

/// Run the Rust compiler on a case and return the generated script.
fn run_rust_script(case: &str, cfg: &ConfigCopy) -> Result<String, shorewallng::diag::Error> {
    let opts = case_options(case, cfg, Command::Compile);
    let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
    shorewallng::compiler::compile_to_script(&mut ctx)
}

/// Check one case in script mode: preview, runtime commands and both rulesets.
fn check_script(case: &str, toml: &CaseToml) -> Result<(), String> {
    let copy = config_copy(case);
    let preview = run_rust_preview(case, &copy).map_err(|e| format!("preview: {}", e))?;
    if let Ok(dump) = std::env::var("SW_DUMP_PREVIEW") {
        std::fs::write(Path::new(&dump).join(format!("{}.preview", case)), &preview).unwrap();
    }
    let mut perl_p = canon::canonicalize(&perl_ref(case, "preview"), canon::Source::Preview).unwrap();
    apply_accepted_rules(case, toml, &mut perl_p).map_err(|e| format!("preview: {}", e))?;
    let mut rust_p = canon::canonicalize(&preview, canon::Source::Preview).map_err(|e| format!("rust preview: {}", e))?;
    apply_kept_chains(case, toml, &perl_p, &mut rust_p).map_err(|e| format!("preview: {}", e))?;
    if let Some(d) = canon::compare(&perl_p, &rust_p, &accepted_of(toml)) {
        return Err(format!("preview differs from Perl\n{}", d));
    }
    let rust = run_rust_script(case, &copy).map_err(|e| format!("script: {}", e))?;
    if let Ok(dump) = std::env::var("SW_DUMP_SCRIPT") {
        std::fs::write(Path::new(&dump).join(format!("{}.sh", case)), &rust).unwrap();
    }
    let perl = perl_ref(case, "script");
    let cfg = format!("{}/", copy.path().display());
    let sp = share_parent();
    let sp = sp.display().to_string();
    let env = script_cmp::Env { perl_cfg: format!("/PERLREF/cfg-{}/", case), rust_cfg: cfg, rust_share_parent: &sp };
    let family = if Case::load(&cases_dir(), case).family() == CaseFamily::V6 { 6 } else { 4 };
    let unused = script_cmp::global_accepted_unused(&perl, &env, family);
    if !unused.is_empty() {
        return Err(format!("global accepted command differences not found in the Perl script: {:?}", unused));
    }
    let accepted_cmds = accepted_commands_of(case, toml);
    if let Some(d) = script_cmp::compare_accepting(&perl, &rust, &env, &accepted_cmds) {
        return Err(format!("script commands differ from Perl\n{}", d));
    }
    let mut pc = canon::canonicalize(&perl, canon::Source::Script).map_err(|e| format!("perl script rulesets: {}", e))?;
    apply_accepted_rules(case, toml, &mut pc).map_err(|e| format!("script: {}", e))?;
    let mut rc = canon::canonicalize(&rust, canon::Source::Script).map_err(|e| format!("rust script rulesets: {}", e))?;
    apply_kept_chains(case, toml, &pc, &mut rc).map_err(|e| format!("script: {}", e))?;
    if let Some(d) = canon::compare(&pc, &rc, &accepted_of(toml)) {
        return Err(format!("script rulesets differ from Perl\n{}", d));
    }
    Ok(())
}

/// `accepted_command = 'PERL LINE ==> RUST LINE'` entries of case.toml (the key
/// may repeat; single quotes so the lines may hold double quotes). Each is one
/// accepted difference in the script's run-time commands: a Perl command line
/// (whitespace-normalized, after the Perl-to-ng substitutions) that the Rust
/// script deliberately replaces by the given line; with nothing after the
/// arrow (`'PERL LINE ==>'`), the Rust script deliberately has no such line.
/// Only exact whole lines are matched, and an entry that matches no Perl line
/// fails the case. Lines joined by ` <NL> ` on both sides
/// (`script_cmp::ACCEPTED_NEXT_LINE`) are a run of consecutive lines, for a
/// line that is to be replaced only where it follows another.
fn accepted_commands_of(case: &str, toml: &CaseToml) -> Vec<script_cmp::AcceptedCommand> {
    toml.get_all("accepted_command")
        .into_iter()
        .map(|v| {
            let (from, to) = v
                .split_once(" ==> ")
                .or_else(|| v.strip_suffix(" ==>").map(|from| (from, "")))
                .unwrap_or_else(|| panic!("{}: accepted_command needs 'PERL ==> RUST' or 'PERL ==>'", case));
            (from.to_string(), to.to_string())
        })
        .collect()
}

/// `accepted_rule = 'TABLE:CHAIN PERL RULE ==> RUST RULE'` entries of
/// case.toml (the key may repeat). Each is one accepted difference in a rule:
/// in every ruleset of the Perl reference, each rule of chain CHAIN in table
/// TABLE that equals PERL RULE, in the canonical form that a failure reports
/// (`-p 6 --dport 22 ; -j ACCEPT`), is replaced by RUST RULE before the
/// comparison. An entry that replaces no rule fails the case.
fn apply_accepted_rules(case: &str, toml: &CaseToml, perl: &mut canon::Canon) -> Result<(), String> {
    for v in toml.get_all("accepted_rule") {
        let bad = || panic!("{}: accepted_rule needs 'TABLE:CHAIN PERL RULE ==> RUST RULE': {}", case, v);
        let (from, to) = v.split_once(" ==> ").unwrap_or_else(bad);
        let (place, from) = from.split_once(' ').unwrap_or_else(bad);
        let (table, chain) = place.split_once(':').unwrap_or_else(bad);
        let mut replaced = 0;
        for rs in perl.values_mut() {
            let Some(c) = rs.tables.get_mut(table).and_then(|t| t.chains.get_mut(chain)) else { continue };
            for item in &mut c.items {
                if matches!(item, canon::Item::Rule(r) if r.as_str() == from) {
                    *item = canon::Item::Rule(to.to_string());
                    replaced += 1;
                }
            }
        }
        if replaced == 0 {
            return Err(format!("accepted_rule matches no Perl rule: {}", v));
        }
    }
    Ok(())
}

/// `accepted_kept_chain = 'TABLE:CHAIN'` entries of case.toml (the key may
/// repeat): a chain that shorewallng's optimizer keeps where 5.2.9's copied
/// its rules into the chains that end with a jump to it (and deleted it
/// when nothing else jumped to it; `optimize::is_kept_chain`). In every
/// ruleset of the Rust output, each rule that is only a jump or goto to
/// CHAIN of table TABLE is replaced by CHAIN's rules before the
/// comparison, and CHAIN is left out where the Perl reference has no such
/// chain. An entry that replaces no rule fails the case.
fn apply_kept_chains(case: &str, toml: &CaseToml, perl: &canon::Canon, rust: &mut canon::Canon) -> Result<(), String> {
    for v in toml.get_all("accepted_kept_chain") {
        let (table, chain) = v.split_once(':').unwrap_or_else(|| panic!("{}: accepted_kept_chain needs 'TABLE:CHAIN': {}", case, v));
        let jumps = [format!("-j {}", chain), format!("-g {}", chain)];
        let mut replaced = 0;
        for (f, rs) in rust.iter_mut() {
            let in_perl = perl.get(f).and_then(|p| p.tables.get(table)).is_some_and(|t| t.chains.contains_key(chain));
            let Some(t) = rs.tables.get_mut(table) else { continue };
            let Some(kept) = (if in_perl { t.chains.get(chain).cloned() } else { t.chains.shift_remove(chain) }) else { continue };
            for c in t.chains.values_mut() {
                let mut items = Vec::with_capacity(c.items.len());
                for item in std::mem::take(&mut c.items) {
                    match item {
                        canon::Item::Rule(r) if jumps.contains(&r) => {
                            items.extend(kept.items.iter().cloned());
                            replaced += 1;
                        }
                        other => items.push(other),
                    }
                }
                c.items = items;
            }
        }
        if replaced == 0 {
            return Err(format!("accepted_kept_chain replaces no jump: {}", v));
        }
    }
    Ok(())
}

/// `accepted = "function:table:chain, ..."` entries of case.toml.
fn accepted_of(toml: &CaseToml) -> canon::Accepted {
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
        let toml = CaseToml::read(&cases_dir().join(&case));
        let expect = toml.get("expect").unwrap_or("pending");
        match expect {
            "pending" => {
                let r = run_rust_preview(&case, &config_copy(&case));
                match r {
                    Err(e) => assert_eq!(e.kind(), Some(ErrorKind::Unsupported), "{}: {}", case, e),
                    Ok(_) => panic!("{}: compile succeeded but case.toml says pending; update expect", case),
                }
                pending += 1;
            }
            "preview" => {
                let rust = run_rust_preview(&case, &config_copy(&case)).unwrap_or_else(|e| panic!("{}: {}", case, e));
                if let Ok(dump) = std::env::var("SW_DUMP_PREVIEW") {
                    std::fs::write(Path::new(&dump).join(format!("{}.preview", case)), &rust).unwrap();
                }
                let mut perl = canon::canonicalize(&perl_ref(&case, "preview"), canon::Source::Preview).unwrap();
                if let Err(e) = apply_accepted_rules(&case, &toml, &mut perl) {
                    failures.push(format!("{}: preview: {}", case, e));
                    continue;
                }
                let mut rustc = canon::canonicalize(&rust, canon::Source::Preview).unwrap_or_else(|e| panic!("{}: rust output: {}", case, e));
                if let Err(e) = apply_kept_chains(&case, &toml, &perl, &mut rustc) {
                    failures.push(format!("{}: preview: {}", case, e));
                    continue;
                }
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
