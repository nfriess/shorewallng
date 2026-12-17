// SPDX-License-Identifier: GPL-2.0-or-later
//! Where variables come from, end to end: copies of the v4-two-interfaces
//! case compiled with a given environment (the real system, with exactly
//! the environment given; the shell runs only on the scratch copy).

use super::*;
use crate::compiler::cases::{cases_dir, copy_config, test_environment, Case};
use crate::compiler::tests_support::{family_of, share_parent};
use crate::context::Ctx;
use crate::diag::Diag;
use crate::options::{Command, Options};
use crate::system::RealSystem;

/// A rule that is easy to find in the output.
const RULE: &str = "ACCEPT\t\tnet\t\t$FW\t\ttcp\t4711\n";
const MARK: &str = "--dport 4711";

/// A copy of v4-two-interfaces with `text` appended to each named file.
fn config(edits: &[(&str, &str)]) -> tempfile::TempDir {
    let case = Case::load(&cases_dir(), "v4-two-interfaces");
    let d = tempfile::tempdir().unwrap();
    copy_config(&case.config_dir(), d.path());
    for (file, text) in edits {
        let p = d.path().join(file);
        let mut old = std::fs::read_to_string(&p).unwrap_or_default();
        old.push_str(text);
        std::fs::write(&p, old).unwrap();
    }
    d
}

/// Compile `dir` (`check -r` with `preview`, else the script) with the
/// test environment plus `env`.
fn compile(dir: &std::path::Path, env: &[(&str, &str)], preview: bool) -> Result<String, String> {
    let case = Case::load(&cases_dir(), "v4-two-interfaces");
    compile_with(dir, env, preview, &case.capabilities_file())
}

/// [`compile`] with another capabilities file.
fn compile_with(dir: &std::path::Path, env: &[(&str, &str)], preview: bool, caps: &std::path::Path) -> Result<String, String> {
    let case = Case::load(&cases_dir(), "v4-two-interfaces");
    let mut o = Options::new(if preview { Command::Check } else { Command::Compile }, family_of(&case));
    o.preview = preview;
    o.test = true;
    o.directory = Some(dir.to_path_buf());
    o.capabilities = Some(caps.to_path_buf());
    o.share_parent = Some(share_parent());
    let extra: Vec<(String, String)> = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let sys = RealSystem::with_environment(test_environment(&extra));
    let mut ctx = Ctx::new(o, Box::new(sys), Diag::buffered(1));
    let r = if preview { crate::compiler::compile_to_preview(&mut ctx) } else { crate::compiler::compile_to_script(&mut ctx) };
    r.map_err(|e| e.to_string())
}

fn preview(edits: &[(&str, &str)], env: &[(&str, &str)]) -> Result<String, String> {
    let d = config(edits);
    compile(d.path(), env, true)
}

fn guarded(var: &str) -> String {
    format!("?if ${var}\n{RULE}?endif\n")
}

/// The record in a script's header.
fn record(script: &str) -> EnvRecord {
    EnvRecord::from_script(script).unwrap()
}

fn lookup<'a>(env: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |n: &str| env.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string())
}

// The scenarios of the design discussion, with their results now.

/// Scenario 1: A name that is not an option, set in shorewallng.conf, is
/// an error at its line that says where user variables go; the same name
/// in params is a variable, and the rule is generated.
#[test]
fn scenario_1_unknown_name_in_the_conf_file() {
    let d = config(&[("shorewallng.conf", "MYFEATURE=Yes\n"), ("rules", &guarded("MYFEATURE"))]);
    let e = compile(d.path(), &[], true).unwrap_err();
    let line = std::fs::read_to_string(d.path().join("shorewallng.conf")).unwrap().lines().count();
    let want = format!("shorewallng.conf:{line}: Unknown configuration option (MYFEATURE); to define your own variable, put it in params or the environment");
    assert!(e.ends_with(&want), "{e}");
    let p = preview(&[("params", "MYFEATURE=Yes\n"), ("rules", &guarded("MYFEATURE"))], &[]).unwrap();
    assert!(p.contains(MARK));
}

/// Scenario 2: An environment variable in `?if`: the rule is generated.
#[test]
fn scenario_2_environment_in_if() {
    let edits = [("rules", guarded("WAN_HAS_IP"))];
    let edits: Vec<(&str, &str)> = edits.iter().map(|(f, t)| (*f, t.as_str())).collect();
    assert!(preview(&edits, &[("WAN_HAS_IP", "1")]).unwrap().contains(MARK));
    assert!(!preview(&edits, &[]).unwrap().contains(MARK));
    assert!(!preview(&edits, &[("WAN_HAS_IP", "0")]).unwrap().contains(MARK));
}

/// Scenario 3: params (native parser) takes the value from the environment.
#[test]
fn scenario_3_native_params_from_the_environment() {
    let g = guarded("WAN_HAS_IP");
    let edits = [("params", "WAN_HAS_IP=$WAN_HAS_IP\n"), ("rules", g.as_str())];
    assert!(preview(&edits, &[("WAN_HAS_IP", "1")]).unwrap().contains(MARK));
    assert!(!preview(&edits, &[]).unwrap().contains(MARK));
}

/// Scenario 4: The params shell fallback in a full environment (PATH, HOME, ...):
/// no "PATH is reserved", and the value from the environment.
#[test]
fn scenario_4_shell_params_from_the_environment() {
    let g = guarded("WAN_HAS_IP");
    let edits = [("params", "WAN_HAS_IP=${WAN_HAS_IP:-0}\n"), ("rules", g.as_str())];
    let full = [("HOME", "/root"), ("LANG", "C.UTF-8"), ("USER", "root"), ("SHELL", "/bin/bash"), ("TERM", "xterm"), ("SUDO_USER", "admin")];
    let mut env = full.to_vec();
    env.push(("WAN_HAS_IP", "1"));
    assert!(preview(&edits, &env).unwrap().contains(MARK));
    // `${WAN_HAS_IP:-0}` gives 0, which ?if takes as false
    assert!(!preview(&edits, &full).unwrap().contains(MARK));
}

/// Scenario 5: `?if` on an undefined variable is false, without an error, with
/// IGNOREUNKNOWNVARIABLES=No.
#[test]
fn scenario_5_undefined_in_if() {
    let g = guarded("UNDEFINED");
    let p = preview(&[("shorewallng.conf", "IGNOREUNKNOWNVARIABLES=No\n"), ("rules", &g)], &[]).unwrap();
    assert!(!p.contains(MARK));
}

/// Scenario 6: An undefined variable in a column is an error with
/// IGNOREUNKNOWNVARIABLES=No; from the environment it is the value.
#[test]
fn scenario_6_column_value() {
    let edits = [("shorewallng.conf", "IGNOREUNKNOWNVARIABLES=No\n"), ("rules", "ACCEPT\t\tnet\t\t$FW\t\ttcp\t$WPORT\n")];
    let e = preview(&edits, &[]).unwrap_err();
    assert!(e.contains("undefined shell variable ($WPORT)"), "{}", e);
    assert!(preview(&edits, &[("WPORT", "4711")]).unwrap().contains(MARK));
}

/// Scenario 7: The same rule with the default IGNOREUNKNOWNVARIABLES (No): an
/// error, not a rule that accepts all TCP from the Internet.
#[test]
fn scenario_7_default_is_strict() {
    let d = config(&[("rules", "ACCEPT\t\tnet\t\t$FW\t\ttcp\t$WPORT\n")]);
    let conf = d.path().join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let text: String = text.lines().filter(|l| !l.starts_with("IGNOREUNKNOWNVARIABLES=")).map(|l| format!("{l}\n")).collect();
    std::fs::write(&conf, text).unwrap();
    let e = compile(d.path(), &[], true).unwrap_err();
    assert!(e.contains("undefined shell variable ($WPORT)"), "{}", e);
}

/// Built-in variables, options and capabilities are not taken from the
/// environment; other variables are, also in shorewallng.conf values.
#[test]
fn builtins_options_and_capabilities_are_not_visible() {
    let rules = "?if $CONFDIR eq '/nowhere' || $FW ne 'fw' || $OPTIMIZE eq '99' || $AUTOHELPERS || $KERNELVERSION == 1 || $SW_DBL_IPSET\nACCEPT\t\tnet\t\t$FW\t\ttcp\t4711\n?endif\n";
    let env = [("CONFDIR", "/nowhere"), ("FW", "gw"), ("OPTIMIZE", "99"), ("AUTOHELPERS", "Yes"), ("KERNELVERSION", "1"), ("SW_DBL_IPSET", "x"), ("IGNOREUNKNOWNVARIABLES", "Yes")];
    let edits = [("rules", rules), ("shorewallng.conf", "LOGFORMAT=\"$MY_FORMAT%s \"\n")];
    let p = preview(&edits, &[("MY_FORMAT", "fromenv:"), env[0], env[1], env[2], env[3], env[4], env[5], env[6]]).unwrap();
    assert!(!p.contains(MARK), "an option, built-in or capability came from the environment");
    assert!(p.contains("fromenv:"), "LOGFORMAT does not use the environment");
    // IGNOREUNKNOWNVARIABLES from the environment does not apply
    let e = preview(&[("rules", "ACCEPT\t\tnet\t\t$FW\t\ttcp\t$WPORT\n")], &env).unwrap_err();
    assert!(e.contains("undefined shell variable ($WPORT)"), "{}", e);
}

/// `?SET` and params take precedence over the environment; `?RESET` of an
/// environment variable removes it.
#[test]
fn params_and_set_take_precedence_and_reset_removes() {
    let rules = format!("?if $A eq 'env'\n{RULE}?endif\n?if $B eq 'env'\n{RULE}?endif\n?reset C\n?if $C\n{RULE}?endif\n");
    let p = preview(&[("params", "A=params\n"), ("rules", &format!("?set B 'set'\n{rules}"))], &[("A", "env"), ("B", "env"), ("C", "1")]).unwrap();
    assert!(!p.contains(MARK), "{}", p);
    let p = preview(&[("rules", "?reset C\n?set C 1\n?if $C\nACCEPT\t\tnet\t\t$FW\t\ttcp\t4711\n?endif\n")], &[("C", "")]).unwrap();
    assert!(p.contains(MARK));
}

// The record for AUTOMAKE.

/// The script records what the compile read: WAN_HAS_IP unset, then 1,
/// then unset again changes the record; an unrelated variable does not
/// matter.
#[test]
fn the_script_records_the_environment_it_used() {
    let g = guarded("WAN_HAS_IP");
    let d = config(&[("rules", &g)]);
    let unset = compile(d.path(), &[("UNRELATED", "a")], false).unwrap();
    let r = record(&unset);
    assert_eq!(r.vars, vec![("WAN_HAS_IP".to_string(), None)]);
    assert!(!unset.contains(MARK));
    assert!(unset.lines().nth(3).unwrap().starts_with(RECORD_PREFIX), "the fourth line");
    // the environment it would now run with
    assert_eq!(r.changed(&lookup(&[("UNRELATED", "b")])), None);
    assert_eq!(r.changed(&lookup(&[("WAN_HAS_IP", "1")])), Some(Stale::Changed("WAN_HAS_IP".into())));
    let set = compile(d.path(), &[("WAN_HAS_IP", "1")], false).unwrap();
    assert!(set.contains(MARK));
    let r = record(&set);
    assert_eq!(r.vars, vec![("WAN_HAS_IP".to_string(), Some("1".to_string()))]);
    assert_eq!(r.changed(&lookup(&[("WAN_HAS_IP", "1"), ("UNRELATED", "c")])), None);
    assert_eq!(r.changed(&lookup(&[])), Some(Stale::Changed("WAN_HAS_IP".into())));
    assert_eq!(r.changed(&lookup(&[("WAN_HAS_IP", "2")])), Some(Stale::Changed("WAN_HAS_IP".into())));
}

/// A configuration that reads no environment variable gets no record: its
/// script is the same as before.
#[test]
fn no_record_without_environment_use() {
    let d = config(&[]);
    let s = compile(d.path(), &[("WAN_HAS_IP", "1"), ("HOME", "/root")], false).unwrap();
    assert!(!s.contains(RECORD_PREFIX));
    assert_eq!(s, compile(d.path(), &[], false).unwrap());
}

/// Shell code at compile time (the params fallback, ?BEGIN SHELL, SHELL)
/// marks the script: AUTOMAKE always recompiles it.
#[test]
fn shell_code_marks_the_script() {
    for edits in [
        vec![("params", "LOC_PORT=$(echo 4711)\n"), ("rules", "ACCEPT\t\tnet\t\t$FW\t\ttcp\t$LOC_PORT\n")],
        vec![("rules", "?BEGIN SHELL\necho 'ACCEPT net $FW tcp 4711'\n?END SHELL\n")],
        vec![("rules", "SHELL echo 'ACCEPT net $FW tcp 4711'\n")],
    ] {
        let d = config(&edits);
        let s = compile(d.path(), &[], false).unwrap();
        assert!(s.contains(MARK), "{:?}", edits);
        let r = record(&s);
        assert!(r.shell, "{:?}", edits);
        assert_eq!(r.changed(&lookup(&[])), Some(Stale::Shell));
    }
}

/// The built-in variables of the BLACKLIST action come from
/// DYNAMIC_BLACKLIST.
#[test]
fn dynamic_blacklist_variables_are_built_in() {
    let d = config(&[("shorewallng.conf", "DYNAMIC_BLACKLIST=ipset-only:mydbl::\n"), ("rules", "BLACKLIST\tnet:192.0.2.1\t$FW\n")]);
    let caps = crate::compiler::cases::root().join("tests/fixtures/capabilities/full.capabilities");
    let p = compile_with(d.path(), &[("SW_DBL_IPSET", "fromenv")], true, &caps).unwrap();
    assert!(p.contains("--add-set mydbl src"), "{}", p);
    assert!(!p.contains("fromenv"));
}
