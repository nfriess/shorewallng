// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The `params` file (plan 7.6): a native parser for plain `VAR=value` files and
//! a `/bin/sh` fallback for anything that uses shell constructs.

use super::conf::Conf;
use crate::diag::{Error, ErrorKind, Location, Result};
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

/// Why the native parser gave up.
#[derive(Debug)]
enum Native {
    Ok(IndexMap<String, String>),
    NeedsShell(String),
    Error(Error),
}

fn is_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// Parse a params file natively.
fn parse_native(text: &str, file: &str, base: &IndexMap<String, String>) -> Native {
    let mut vars: IndexMap<String, String> = IndexMap::new();
    let lookup = |name: &str, vars: &IndexMap<String, String>| -> String {
        vars.get(name).or_else(|| base.get(name)).cloned().unwrap_or_default()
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
            if is_name(line) && (vars.contains_key(line) || base.contains_key(line)) {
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
        let mut ended_by_space = false;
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
                    ended_by_space = true;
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
        let _ = ended_by_space;
        vars.insert(name.to_string(), value);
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

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Run the file through `/bin/sh` and collect the variables it changed.
fn run_shell(file: &str, base: &IndexMap<String, String>, exports: &IndexMap<String, String>, sys: &dyn System) -> Result<IndexMap<String, String>> {
    let mut script = String::new();
    for (k, v) in exports {
        script.push_str(&format!("{}={}; export {}; ", k, shell_quote(v), k));
    }
    script.push_str("set -a; . \"$1\" >&2; set +a; env -0");
    let out = sys.run_sh(&script, &[file]).map_err(|e| Error::io(file.to_string(), e))?;
    if out.status != 0 {
        return Err(Error::config(ErrorKind::File, format!("processing of {} failed", file), None));
    }
    let mut vars = IndexMap::new();
    for entry in out.stdout.split('\0') {
        let Some((k, v)) = entry.split_once('=') else { continue };
        if !is_name(k) || matches!(k, "SHLVL" | "OLDPWD" | "PWD" | "_") {
            continue;
        }
        if base.get(k).map(String::as_str) != Some(v) && exports.get(k).map(String::as_str) != Some(v) {
            vars.insert(k.to_string(), v.to_string());
        }
    }
    Ok(vars)
}

/// Read the params file text. `base` is the environment the compiler started with
/// (plus the shorewallrc variables); `exports` are extra variables made visible to the
/// file when the shell is used (`CONFDIR`, `SHAREDIR`, `VARDIR`, `PRODUCT`, `CONFIG_PATH`).
// Perl: Config.pm::get_params
pub fn get_params(text: &str, file: &str, base: &IndexMap<String, String>, exports: &IndexMap<String, String>, conf: &Conf, sys: &dyn System) -> Result<Params> {
    let (vars, used_shell) = match parse_native(text, file, base) {
        Native::Ok(v) => (v, false),
        Native::Error(e) => return Err(e),
        Native::NeedsShell(_why) => (run_shell(file, base, exports, sys)?, true),
    };
    let mut out = IndexMap::new();
    for (name, value) in vars {
        if !is_name(&name) {
            continue;
        }
        if !matches!(name.as_str(), "SHOREWALL_INIT_SCRIPT" | "SW_LOGGERTAG" | "SW_CONFDIR") {
            let reserved = name.starts_with("SW_")
                || name.starts_with("SHOREWALL_")
                || (conf.exists(&name) && !base.contains_key(&name))
                || RESERVED.contains(&name.as_str());
            if reserved {
                return Err(Error::config(
                    ErrorKind::InvalidValue,
                    format!("the variable name {} is reserved and may not be set in the params file", name),
                    Some(Location::new(file, 1)),
                ));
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
    use crate::system::{CmdOutput, FakeSystem};

    fn base() -> IndexMap<String, String> {
        let mut b = IndexMap::new();
        b.insert("HOME".to_string(), "/root".to_string());
        b.insert("PATH".to_string(), "/bin".to_string());
        b
    }

    fn run(text: &str) -> Result<Params> {
        get_params(text, "params", &base(), &IndexMap::new(), &Conf::new(Family::Ipv4), &FakeSystem::new())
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

    #[test]
    fn fallback_parses_nul_separated_env() {
        let mut sys = FakeSystem::new();
        let script = "CONFDIR='/etc'; export CONFDIR; set -a; . \"$1\" >&2; set +a; env -0";
        sys.shell.insert(
            script.into(),
            CmdOutput {
                status: 0,
                stdout: "HOME=/root\0PATH=/bin\0X=multi\nline\0SHLVL=2\0_=/usr/bin/env\0CONFDIR=/etc\0Y=\0bad name=1\0".into(),
                stderr: String::new(),
            },
        );
        let mut exports = IndexMap::new();
        exports.insert("CONFDIR".to_string(), "/etc".to_string());
        let p = get_params("A=$(x)\n", "params", &base(), &exports, &Conf::new(Family::Ipv4), &sys).unwrap();
        assert!(p.used_shell);
        assert_eq!(p.vars.len(), 2);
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
        let e = get_params("A=$(x)\n", "params", &base(), &IndexMap::new(), &Conf::new(Family::Ipv4), &sys).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::File));
    }

    #[test]
    fn reserved_names() {
        for name in ["COMMAND", "CONFDIR", "SHAREDIR", "VARDIR", "SW_FOO", "SHOREWALL_FOO", "LOG_LEVEL", "OPTIMIZE"] {
            let e = run(&format!("{}=x\n", name)).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::InvalidValue), "{}", name);
        }
        // allowed exceptions, and names that exist in the environment
        assert!(run("SW_LOGGERTAG=x\nSHOREWALL_INIT_SCRIPT=1\n").is_ok());
        assert!(run("PATH=/x\n").is_ok());
    }

    #[test]
    fn export_without_value() {
        assert!(run("A=1\nexport A\n").is_ok());
        assert!(run("export NOTSET\n").is_err());
    }
}
