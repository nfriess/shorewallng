// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The `params` file: a native parser for plain `VAR=value` files and
//! a `/bin/sh` fallback for anything that uses shell constructs.
//!
//! Both see the process environment, below the built-in variables (CONFDIR,
//! SHAREDIR, VARDIR, PRODUCT, CONFIG_PATH). A variable counts as set by the
//! file only when the file creates it or changes its value; only those are
//! checked against the reserved names and exported into the script. The
//! shell fallback runs in the real environment, and its starting point is
//! what the same shell reports for an empty file, so names the shell sets
//! itself do not count either.

use super::conf::RawConf;
use super::environment::Environment;
use crate::diag::{Error, ErrorKind, Location, Result};
use crate::script::quote::shell_quote;
use crate::system::System;
use indexmap::IndexMap;

/// Names the params file may not set.
const RESERVED: &[&str] = &["COMMAND", "CONFDIR", "SHAREDIR", "VARDIR"];

/// Result of reading a params file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
    /// Variables that the file set or changed (name -> value), in order.
    pub vars: IndexMap<String, String>,
    /// True if the shell fallback was needed.
    pub used_shell: bool,
}

/// What the native parser found: each variable with its value and the
/// line of its last assignment, or why the shell is needed.
#[derive(Debug)]
enum Native {
    Ok(IndexMap<String, (String, u32)>),
    NeedsShell(String),
}

fn is_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// Parse a params file natively. A reference finds the file's own
/// variables first, then `exports` (the built-in variables), then the
/// environment.
fn parse_native(text: &str, file: &str, env: &Environment, exports: &IndexMap<String, String>) -> Native {
    let mut vars: IndexMap<String, (String, u32)> = IndexMap::new();
    let lookup = |name: &str, vars: &IndexMap<String, (String, u32)>| -> String {
        if let Some((v, _)) = vars.get(name) {
            return v.clone();
        }
        exports.get(name).map(String::as_str).or_else(|| env.get_any(name)).unwrap_or_default().to_string()
    };
    for (i, raw) in text.lines().enumerate() {
        let lineno = (i + 1) as u32;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let shell = |why: &str| Native::NeedsShell(format!("{}:{}: {}", file, lineno, why));
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some((name, rest)) = line.split_once('=') else {
            // `export NAME` with no value is fine when NAME is already set
            if is_name(line) && (vars.contains_key(line) || exports.contains_key(line) || env.contains(line)) {
                continue;
            }
            return shell("not a simple assignment");
        };
        if !is_name(name) {
            return shell("not a simple assignment");
        }
        let mut value = String::new();
        let chars: Vec<char> = rest.chars().collect();
        let mut p = 0;
        while p < chars.len() {
            let c = chars[p];
            match c {
                '\'' => {
                    p += 1;
                    loop {
                        match chars.get(p) {
                            None => return shell("unterminated quote"),
                            Some('\'') => {
                                p += 1;
                                break;
                            }
                            Some(ch) => {
                                value.push(*ch);
                                p += 1;
                            }
                        }
                    }
                }
                '"' => {
                    p += 1;
                    loop {
                        match chars.get(p) {
                            None => return shell("unterminated quote"),
                            Some('"') => {
                                p += 1;
                                break;
                            }
                            Some('\\') => match chars.get(p + 1) {
                                Some(n @ ('"' | '\\' | '$' | '`')) => {
                                    value.push(*n);
                                    p += 2;
                                }
                                _ => return shell("backslash escape"),
                            },
                            Some('`') => return shell("command substitution"),
                            Some('$') => match expand_ref(&chars, p, &|n| lookup(n, &vars)) {
                                Ok((v, np)) => {
                                    value.push_str(&v);
                                    p = np;
                                }
                                Err(w) => return shell(w),
                            },
                            Some(ch) => {
                                value.push(*ch);
                                p += 1;
                            }
                        }
                    }
                }
                '$' => match expand_ref(&chars, p, &|n| lookup(n, &vars)) {
                    Ok((v, np)) => {
                        value.push_str(&v);
                        p = np;
                    }
                    Err(w) => return shell(w),
                },
                ' ' | '\t' => {
                    // the rest must be blank or a comment
                    let tail: String = chars[p..].iter().collect();
                    let t = tail.trim();
                    if !(t.is_empty() || t.starts_with('#')) {
                        return shell("more than one word");
                    }
                    break;
                }
                '\\' | '`' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '*' | '?' | '[' | '~' | '{' | '!' => {
                    return shell("shell syntax");
                }
                ch => {
                    value.push(ch);
                    p += 1;
                }
            }
        }
        vars.insert(name.to_string(), (value, lineno));
    }
    Native::Ok(vars)
}

/// Expand `$NAME` or `${NAME}` at `chars[p]`. Returns the value and the new position,
/// or a reason why the shell is needed.
fn expand_ref(chars: &[char], p: usize, lookup: &dyn Fn(&str) -> String) -> std::result::Result<(String, usize), &'static str> {
    let mut q = p + 1;
    match chars.get(q) {
        Some('{') => {
            q += 1;
            let start = q;
            while chars.get(q).is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_') {
                q += 1;
            }
            if chars.get(q) != Some(&'}') || q == start {
                return Err("parameter expansion");
            }
            let name: String = chars[start..q].iter().collect();
            Ok((lookup(&name), q + 1))
        }
        Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
            let start = q;
            while chars.get(q).is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_') {
                q += 1;
            }
            let name: String = chars[start..q].iter().collect();
            Ok((lookup(&name), q))
        }
        Some('(') => Err("command substitution"),
        _ => Err("special parameter"),
    }
}

/// The shell program that runs a params file (argument 1) with `exports`
/// set and prints the resulting environment, NUL-separated.
fn shell_script(exports: &IndexMap<String, String>) -> String {
    let mut script = String::new();
    for (k, v) in exports {
        script.push_str(&format!("{}={}; export {}; ", k, shell_quote(v), k));
    }
    script.push_str("set -a; . \"$1\" >&2; set +a; env -0");
    script
}

/// The variables in `env -0` output.
fn env_entries(out: &str) -> IndexMap<String, String> {
    let mut vars = IndexMap::new();
    for entry in out.split('\0') {
        let Some((k, v)) = entry.split_once('=') else { continue };
        if is_name(k) && !matches!(k, "SHLVL" | "OLDPWD" | "PWD" | "_") {
            vars.insert(k.to_string(), v.to_string());
        }
    }
    vars
}

/// Run the file through `/bin/sh` in the real environment and collect the
/// variables it created or changed: the difference from the same shell run
/// on an empty file (`/dev/null`).
fn run_shell(file: &str, exports: &IndexMap<String, String>, sys: &dyn System) -> Result<IndexMap<String, String>> {
    let script = shell_script(exports);
    let run = |arg: &str| -> Result<IndexMap<String, String>> {
        let out = sys.run_sh(&script, &[arg]).map_err(|e| Error::io(file.to_string(), e))?;
        if out.status != 0 {
            return Err(Error::config(ErrorKind::File, format!("processing of {} failed", file), None));
        }
        Ok(env_entries(&out.stdout))
    };
    let base = run("/dev/null")?;
    let after = run(file)?;
    Ok(after.into_iter().filter(|(k, v)| base.get(k) != Some(v)).collect())
}

/// The line of the first assignment to `name` in a file run by the shell
/// (`NAME=` or `export NAME=` at the start of a line), if there is one.
fn assignment_line(text: &str, name: &str) -> Option<u32> {
    text.lines().position(|l| {
        let l = l.trim_start();
        let l = l.strip_prefix("export").filter(|r| r.starts_with([' ', '\t'])).map(str::trim_start).unwrap_or(l);
        l.strip_prefix(name).is_some_and(|r| r.starts_with('='))
    })
    .map(|i| i as u32 + 1)
}

/// Read the params file text. `env` is the process environment; `exports`
/// are the built-in variables, visible to the file and set in the shell's
/// environment (`CONFDIR`, `SHAREDIR`, `VARDIR`, `PRODUCT`, `CONFIG_PATH`).
pub fn get_params(text: &str, file: &str, env: &Environment, exports: &IndexMap<String, String>, conf: &RawConf, sys: &dyn System) -> Result<Params> {
    let (vars, used_shell) = match parse_native(text, file, env, exports) {
        // an assignment that leaves a value as it was sets nothing
        Native::Ok(v) => {
            let unchanged = |k: &str, v: &str| exports.get(k).map(String::as_str).or_else(|| env.peek(k)) == Some(v);
            (v.into_iter().filter(|(k, (v, _))| !unchanged(k, v)).map(|(k, (v, line))| (k, (v, Some(line)))).collect::<IndexMap<_, _>>(), false)
        }
        Native::NeedsShell(_why) => (run_shell(file, exports, sys)?.into_iter().map(|(k, v)| {
            let line = assignment_line(text, &k);
            (k, (v, line))
        }).collect(), true),
    };
    let mut out = IndexMap::new();
    for (name, (value, line)) in vars {
        if !matches!(name.as_str(), "SHOREWALL_INIT_SCRIPT" | "SW_LOGGERTAG" | "SW_CONFDIR") {
            let reserved = name.starts_with("SW_")
                || name.starts_with("SHOREWALL_")
                || name.starts_with("SHOREWALLNG_")
                || (conf.lookup(&name).is_some() && !env.contains(&name))
                || RESERVED.contains(&name.as_str());
            if reserved {
                let msg = format!("the variable name {} is reserved and may not be set in the params file", name);
                return Err(match line {
                    Some(line) => Error::config(ErrorKind::InvalidValue, msg, Some(Location::new(file, line))),
                    None => Error::config(ErrorKind::InvalidValue, format!("{}: {}", file, msg), None),
                });
            }
        }
        out.insert(name, value);
    }
    Ok(Params { vars: out, used_shell })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::family::Family;
    use crate::system::{CmdOutput, FakeSystem, RealSystem};

    fn env() -> Environment {
        Environment::new([("HOME", "/root"), ("PATH", "/bin")])
    }

    fn run(text: &str) -> Result<Params> {
        get_params(text, "params", &env(), &IndexMap::new(), &RawConf::new(Family::Ipv4), &FakeSystem::new())
    }

    #[test]
    fn simple_assignments_and_comments() {
        let p = run("# c\n\nA=1\nB=two words_no\nexport C=3 # trailing\n").unwrap_err();
        // "two words_no" has two words: needs the shell, which the fake lacks
        let _ = p;
        let p = run("# c\n\nA=1\nB=two\nexport C=3 # trailing\n").unwrap();
        assert!(!p.used_shell);
        assert_eq!(p.vars["A"], "1");
        assert_eq!(p.vars["B"], "two");
        assert_eq!(p.vars["C"], "3");
    }

    #[test]
    fn quotes_and_references() {
        let p = run("NET=eth0\nA='single $quoted'\nB=\"double $NET ${NET}x \\\"q\\\"\"\nC=$NET\nD=\"\"\nE=$HOME/x\nF=$UNSET\n").unwrap();
        assert!(!p.used_shell);
        assert_eq!(p.vars["A"], "single $quoted");
        assert_eq!(p.vars["B"], "double eth0 eth0x \"q\"");
        assert_eq!(p.vars["C"], "eth0");
        assert_eq!(p.vars["D"], "");
        assert_eq!(p.vars["E"], "/root/x");
        assert_eq!(p.vars["F"], "");
    }

    /// A reference finds the built-in variables before the environment;
    /// every lookup that reached the environment is recorded.
    #[test]
    fn references_reach_the_environment_and_are_recorded() {
        let env = Environment::new([("WAN_HAS_IP", "1"), ("CONFDIR", "/env"), ("PATH", "/bin")]);
        let mut exports = IndexMap::new();
        exports.insert("CONFDIR".to_string(), "/etc".to_string());
        let text = "WAN=$WAN_HAS_IP\nDIR=$CONFDIR/x\nP=$PATH\nN=${NOTSET}\n";
        let p = get_params(text, "params", &env, &exports, &RawConf::new(Family::Ipv4), &FakeSystem::new()).unwrap();
        assert_eq!(p.vars["WAN"], "1");
        assert_eq!(p.vars["DIR"], "/etc/x");
        assert_eq!(p.vars["P"], "/bin");
        assert_eq!(p.vars["N"], "");
        let r = env.record();
        assert_eq!(r.vars, vec![("NOTSET".to_string(), None), ("PATH".to_string(), Some("/bin".to_string())), ("WAN_HAS_IP".to_string(), Some("1".to_string()))]);
    }

    /// An assignment that keeps the value from the environment sets
    /// nothing: no reserved-name error, nothing to export.
    #[test]
    fn unchanged_values_are_not_set() {
        let env = Environment::new([("PATH", "/bin"), ("SW_LOGGERTAG", "x"), ("WAN_HAS_IP", "1")]);
        let p = get_params("PATH=$PATH\nSW_LOGGERTAG=x\nexport WAN_HAS_IP\nWAN_HAS_IP=${WAN_HAS_IP}\nA=1\n", "params", &env, &IndexMap::new(), &RawConf::new(Family::Ipv4), &FakeSystem::new()).unwrap();
        assert_eq!(p.vars.keys().collect::<Vec<_>>(), ["A"]);
        let p = get_params("WAN_HAS_IP=0\n", "params", &env, &IndexMap::new(), &RawConf::new(Family::Ipv4), &FakeSystem::new()).unwrap();
        assert_eq!(p.vars["WAN_HAS_IP"], "0");
    }

    #[test]
    fn empty_values() {
        let p = run("A=\nB=''\n").unwrap();
        assert_eq!(p.vars["A"], "");
        assert_eq!(p.vars["B"], "");
    }

    #[test]
    fn shell_constructs_need_the_fallback() {
        for text in ["A=$(date)\n", "A=`date`\n", "if true; then A=1; fi\n", "A=1 B=2\n", ". other\n", "A=${X:-y}\n", "A=a*b\n", "A=\"$(x)\"\n", "A=b\\\n"] {
            let e = run(text).unwrap_err();
            // the fake system has no shell scripts registered
            assert!(matches!(e, Error::Io { .. }), "{}: {:?}", text, e);
        }
    }

    const SCRIPT: &str = "CONFDIR='/etc'; export CONFDIR; set -a; . \"$1\" >&2; set +a; env -0";

    fn out(stdout: &str) -> CmdOutput {
        CmdOutput { status: 0, stdout: stdout.into(), stderr: String::new() }
    }

    /// The variables the shell reports after the file that it does not
    /// report for an empty file.
    #[test]
    fn fallback_parses_nul_separated_env() {
        let mut sys = FakeSystem::new();
        sys.shell.insert(format!("{} /dev/null", SCRIPT), out("HOME=/root\0PATH=/bin\0SHLVL=1\0_=/usr/bin/env\0CONFDIR=/etc\0SHELLSET=1\0"));
        sys.shell.insert(format!("{} params", SCRIPT), out("HOME=/root\0PATH=/bin\0X=multi\nline\0SHLVL=2\0_=/usr/bin/env\0CONFDIR=/etc\0SHELLSET=1\0Y=\0bad name=1\0"));
        let mut exports = IndexMap::new();
        exports.insert("CONFDIR".to_string(), "/etc".to_string());
        let p = get_params("A=$(x)\n", "params", &env(), &exports, &RawConf::new(Family::Ipv4), &sys).unwrap();
        assert!(p.used_shell);
        assert_eq!(p.vars.len(), 2, "{:?}", p.vars);
        assert_eq!(p.vars["X"], "multi\nline");
        assert_eq!(p.vars["Y"], "");
    }

    #[test]
    fn fallback_failure_is_an_error() {
        let mut sys = FakeSystem::new();
        sys.shell.insert(
            "set -a; . \"$1\" >&2; set +a; env -0".into(),
            CmdOutput { status: 3, stdout: String::new(), stderr: String::new() },
        );
        let e = get_params("A=$(x)\n", "params", &env(), &IndexMap::new(), &RawConf::new(Family::Ipv4), &sys).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::File));
    }

    #[test]
    fn reserved_names() {
        for name in ["COMMAND", "CONFDIR", "SHAREDIR", "VARDIR", "SW_FOO", "SHOREWALL_FOO", "SHOREWALLNG_VERSION", "LOG_LEVEL", "OPTIMIZE"] {
            let e = run(&format!("# comment\n{}=x\n", name)).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::InvalidValue), "{}", name);
            // at the line of the assignment
            assert_eq!(e.location().map(|l| l.line), Some(2), "{}", name);
        }
        // allowed exceptions, and names that exist in the environment
        assert!(run("SW_LOGGERTAG=x\nSHOREWALL_INIT_SCRIPT=1\n").is_ok());
        assert!(run("PATH=/x\n").is_ok());
    }

    /// In the shell fallback the error names the first line that assigns
    /// the variable, or only the file when no line does.
    #[test]
    fn reserved_names_in_the_shell_fallback() {
        let mut sys = FakeSystem::new();
        sys.shell.insert(format!("{} /dev/null", SCRIPT), out("HOME=/root\0CONFDIR=/etc\0"));
        sys.shell.insert(format!("{} params", SCRIPT), out("HOME=/root\0CONFDIR=/etc\0SW_X=1\0"));
        let mut exports = IndexMap::new();
        exports.insert("CONFDIR".to_string(), "/etc".to_string());
        let read = |text: &str| get_params(text, "params", &env(), &exports, &RawConf::new(Family::Ipv4), &sys).unwrap_err();
        let e = read("A=$(x)\n  export SW_X=$(echo 1)\n");
        assert_eq!(e.location().map(|l| l.line), Some(2));
        assert_eq!(e.to_string(), "params:2: the variable name SW_X is reserved and may not be set in the params file");
        let e = read("eval SW_$(echo X)=1\n");
        assert_eq!(e.location(), None);
        assert_eq!(e.to_string(), "params: the variable name SW_X is reserved and may not be set in the params file");
        assert_eq!(assignment_line("exportSW_X=1\nSW_XY=1\nexport\tSW_X=2\n", "SW_X"), Some(3));
    }

    #[test]
    fn export_without_value() {
        assert!(run("A=1\nexport A\n").is_ok());
        assert!(run("export HOME\n").is_ok());
        assert!(run("export NOTSET\n").is_err());
    }

    /// The shell fallback with the real /bin/sh and a full environment (as
    /// under systemd or sudo: PATH, HOME, LANG, ...): only what the file
    /// sets counts, PATH from the environment is not taken for a params
    /// variable, and the file sees the environment and the built-in
    /// variables. Runs only the shell, on a scratch file.
    #[test]
    fn shell_fallback_with_a_full_environment() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("params");
        let text = "# a comment\nLOC_IF=$(echo eth1)\nif [ -n \"$WAN_HAS_IP\" ]; then\n    WAN=up\nfi\nexport FROM_HOME=\"$HOME/x\"\nDIR=${CONFDIR:-none}\nPATH=$PATH\n";
        std::fs::write(&file, text).unwrap();
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into());
        let full = [("PATH", path.as_str()), ("HOME", "/root"), ("LANG", "C.UTF-8"), ("USER", "root"), ("LOGNAME", "root"), ("SHELL", "/bin/bash"), ("TERM", "xterm"), ("INVOCATION_ID", "0123"), ("WAN_HAS_IP", "1")];
        let sys = RealSystem::with_environment(full.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let env = Environment::new(full);
        let mut exports = IndexMap::new();
        exports.insert("CONFDIR".to_string(), "/etc".to_string());
        let name = file.display().to_string();
        let p = get_params(text, &name, &env, &exports, &RawConf::new(Family::Ipv4), &sys).unwrap();
        assert!(p.used_shell);
        let sorted = |p: &Params| {
            let mut v: Vec<(String, String)> = p.vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            v.sort();
            v
        };
        let pairs = |v: &[(&str, &str)]| v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
        assert_eq!(sorted(&p), pairs(&[("DIR", "/etc"), ("FROM_HOME", "/root/x"), ("LOC_IF", "eth1"), ("WAN", "up")]));
        // the same file with a minimal environment
        let min = [("PATH", "/usr/bin:/bin")];
        let sys = RealSystem::with_environment(min.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let p = get_params(text, &name, &Environment::new(min), &exports, &RawConf::new(Family::Ipv4), &sys).unwrap();
        assert_eq!(sorted(&p), pairs(&[("DIR", "/etc"), ("FROM_HOME", "/x"), ("LOC_IF", "eth1")]));
        // a reserved name set by the file, at its line
        std::fs::write(&file, "A=$(echo 1)\nSW_FOO=$A\n").unwrap();
        let e = get_params("A=$(echo 1)\nSW_FOO=$A\n", &name, &env, &exports, &RawConf::new(Family::Ipv4), &RealSystem::with_environment(full.iter().map(|(k, v)| (k.to_string(), v.to_string())))).unwrap_err();
        assert_eq!(e.to_string(), format!("{}:2: the variable name SW_FOO is reserved and may not be set in the params file", name));
    }
}
