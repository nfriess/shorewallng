// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The process environment as the configuration sees it, and the record of
//! what a compile read from it.
//!
//! Precedence, highest first: the built-in variables ([`BUILTINS`]), then
//! `params` (and `?SET`), then the environment. An environment variable
//! with the name of a built-in variable, an option or a capability is not
//! visible in the configuration files ([`hidden`]): options come only from
//! `shorewallng.conf` or their defaults. The `params` file sees the whole
//! environment, as the shell that may run it does.
//!
//! Every lookup that reaches the environment is recorded, with the value
//! found or as "not set" ([`Environment::record`]). The compiled script
//! carries the record in a header line ([`EnvRecord::header_line`]), and
//! AUTOMAKE reuses a script only while every recorded variable still has
//! its value ([`EnvRecord::changed`]). A compile that ran shell code (the
//! params shell fallback, `?BEGIN SHELL`, `SHELL`) cannot know what that
//! code read; its script is marked so that AUTOMAKE always recompiles.

use super::capabilities::Cap;
use super::conf::Opt;
use indexmap::IndexMap;
use std::cell::{Cell, RefCell};

/// The built-in variables. The compiler sets them; the environment never
/// supplies them.
pub const BUILTINS: &[&str] = &["CONFDIR", "SHAREDIR", "VARDIR", "PRODUCT", "CONFIG_PATH", "FW", "SW_DBL_IPSET", "SW_DBL_TIMEOUT"];

/// Is `name` hidden from the configuration files when it comes from the
/// environment? Built-in variables, options (of either family) and
/// capabilities are.
pub fn hidden(name: &str) -> bool {
    BUILTINS.contains(&name) || Opt::from_name(name).is_some() || Cap::from_name(name).is_some()
}

fn is_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic() || f == '_') && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

/// The environment a compile started from, and what it read from it.
#[derive(Debug, Default)]
pub struct Environment {
    vars: IndexMap<String, String>,
    /// Every name looked up, with the value found (None: not set), in the
    /// order of the first lookup.
    used: RefCell<IndexMap<String, Option<String>>>,
    /// Shell code ran during the compile.
    shell: Cell<bool>,
}

impl Environment {
    /// The environment with these variables. Entries whose name is not a
    /// shell variable name are left out.
    pub fn new<I, K, V>(vars: I) -> Environment
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let vars = vars.into_iter().map(|(k, v)| (k.into(), v.into())).filter(|(k, _)| is_name(k)).collect();
        Environment { vars, ..Environment::default() }
    }

    /// A variable for the configuration files: None for a [`hidden`] name
    /// (not recorded) or a variable that is not set (recorded).
    pub fn get(&self, name: &str) -> Option<&str> {
        if hidden(name) {
            return None;
        }
        self.get_any(name)
    }

    /// Any variable, for the params file. Recorded.
    pub fn get_any(&self, name: &str) -> Option<&str> {
        let v = self.vars.get(name).map(String::as_str);
        self.used.borrow_mut().entry(name.to_string()).or_insert_with(|| v.map(str::to_string));
        v
    }

    /// Whether the variable is set, without recording the lookup.
    pub fn contains(&self, name: &str) -> bool {
        self.vars.contains_key(name)
    }

    /// The value, without recording the lookup.
    pub fn peek(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    /// Note that the compile ran shell code.
    pub fn note_shell(&self) {
        self.shell.set(true);
    }

    /// What the compile read so far.
    pub fn record(&self) -> EnvRecord {
        let mut vars: Vec<(String, Option<String>)> = self.used.borrow().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        vars.sort();
        EnvRecord { vars, shell: self.shell.get() }
    }
}

/// What a compile read from the environment: each variable with its value
/// (None: not set), sorted by name, and whether shell code ran.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvRecord {
    pub vars: Vec<(String, Option<String>)>,
    pub shell: bool,
}

/// The start of the header line that carries an [`EnvRecord`].
pub const RECORD_PREFIX: &str = "# Environment read by this compile:";

/// The header line of a compile that ran shell code (after the prefix).
const SHELL_MARK: &str = "(shell code ran at compile time; AUTOMAKE always recompiles)";

/// The bytes written as they are in a recorded value; any other is `%XX`.
fn plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_.,:/+@-=".contains(&b)
}

fn encode(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for b in v.bytes() {
        if plain(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn decode(v: &str) -> Option<String> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = v.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else if plain(b[i]) {
            out.push(b[i]);
            i += 1;
        } else {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Why a compiled script no longer matches the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stale {
    /// The configuration ran shell code at compile time.
    Shell,
    /// The variable has another value, or was set or unset, since.
    Changed(String),
    /// The record in the script cannot be read.
    Unreadable,
}

impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stale::Shell => write!(f, "the configuration runs shell code at compile time"),
            Stale::Changed(name) => write!(f, "the environment variable {} has changed since the last compile", name),
            Stale::Unreadable => write!(f, "the environment record of the compiled script cannot be read"),
        }
    }
}

impl EnvRecord {
    /// Nothing was read from the environment and no shell code ran.
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty() && !self.shell
    }

    /// The header line (without a newline); None when the record is empty,
    /// so that a script whose configuration reads no environment variable
    /// has no such line. A variable is `NAME=value`, the value with every
    /// byte other than letters, digits and `_.,:/+@-=` written as `%XX`;
    /// `NAME` alone was not set.
    pub fn header_line(&self) -> Option<String> {
        if self.shell {
            return Some(format!("{} {}", RECORD_PREFIX, SHELL_MARK));
        }
        if self.vars.is_empty() {
            return None;
        }
        let mut line = RECORD_PREFIX.to_string();
        for (name, value) in &self.vars {
            line.push(' ');
            line.push_str(name);
            if let Some(v) = value {
                line.push('=');
                line.push_str(&encode(v));
            }
        }
        Some(line)
    }

    /// The record in a script's header (its first ten lines); empty when
    /// there is none. `Err` when the line is there but cannot be read.
    pub fn from_script(text: &str) -> Result<EnvRecord, Stale> {
        let Some(line) = text.lines().take(10).find(|l| l.starts_with(RECORD_PREFIX)) else {
            return Ok(EnvRecord::default());
        };
        let rest = line[RECORD_PREFIX.len()..].trim();
        if rest == SHELL_MARK {
            return Ok(EnvRecord { vars: Vec::new(), shell: true });
        }
        let mut vars = Vec::new();
        for token in rest.split(' ') {
            let (name, value) = match token.split_once('=') {
                Some((n, v)) => (n, Some(decode(v).ok_or(Stale::Unreadable)?)),
                None => (token, None),
            };
            if !is_name(name) {
                return Err(Stale::Unreadable);
            }
            vars.push((name.to_string(), value));
        }
        Ok(EnvRecord { vars, shell: false })
    }

    /// The first reason why a script with this record is out of date with
    /// the environment `env`; None if it is not.
    pub fn changed(&self, env: &dyn Fn(&str) -> Option<String>) -> Option<Stale> {
        if self.shell {
            return Some(Stale::Shell);
        }
        self.vars.iter().find(|(name, value)| env(name) != *value).map(|(name, _)| Stale::Changed(name.clone()))
    }
}

/// Is the compiled script `text` out of date with the environment `env`?
/// The reason, or None.
pub fn script_is_stale(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Option<Stale> {
    match EnvRecord::from_script(text) {
        Ok(r) => r.changed(env),
        Err(e) => Some(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_names() {
        for n in ["CONFDIR", "FW", "PATH", "AUTOHELPERS", "IP6TABLES", "IPTABLES", "KERNELVERSION", "COMMENTS", "SW_DBL_IPSET"] {
            assert!(hidden(n), "{}", n);
        }
        for n in ["WAN_HAS_IP", "HOME", "PAGER", "STARTUP_ENABLED", "path"] {
            assert!(!hidden(n), "{}", n);
        }
    }

    #[test]
    fn lookups_are_recorded() {
        let e = Environment::new([("WAN_HAS_IP", "1"), ("PATH", "/bin"), ("bad name", "x"), ("HOME", "/root")]);
        assert_eq!(e.get("WAN_HAS_IP"), Some("1"));
        assert_eq!(e.get("PATH"), None);
        assert_eq!(e.get("NOTSET"), None);
        assert!(!e.contains("bad name"));
        assert!(e.contains("HOME"));
        assert_eq!(e.peek("HOME"), Some("/root"));
        assert_eq!(e.get_any("PATH"), Some("/bin"));
        let r = e.record();
        assert_eq!(r.vars, vec![("NOTSET".to_string(), None), ("PATH".to_string(), Some("/bin".to_string())), ("WAN_HAS_IP".to_string(), Some("1".to_string()))]);
        assert!(!r.shell);
        e.note_shell();
        assert!(e.record().shell);
    }

    #[test]
    fn header_line_round_trip() {
        assert_eq!(EnvRecord::default().header_line(), None);
        let r = EnvRecord {
            vars: vec![("A".into(), Some("1".into())), ("B".into(), None), ("C".into(), Some("a b%\n'\"$x=é".into())), ("D".into(), Some(String::new()))],
            shell: false,
        };
        let line = r.header_line().unwrap();
        assert_eq!(line, "# Environment read by this compile: A=1 B C=a%20b%25%0A%27%22%24x=%C3%A9 D=");
        let script = format!("#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng\n{}\n#\n", line);
        assert_eq!(EnvRecord::from_script(&script), Ok(r));
        let shell = EnvRecord { vars: vec![("A".into(), None)], shell: true };
        let line = shell.header_line().unwrap();
        assert_eq!(line, "# Environment read by this compile: (shell code ran at compile time; AUTOMAKE always recompiles)");
        assert_eq!(EnvRecord::from_script(&line), Ok(EnvRecord { vars: Vec::new(), shell: true }));
        assert_eq!(EnvRecord::from_script("#!/bin/sh\n#\n"), Ok(EnvRecord::default()));
        for bad in ["A=%G0", "A=%2", "1A=x", "A=a\tb", ""] {
            assert_eq!(EnvRecord::from_script(&format!("{} {}", RECORD_PREFIX, bad)), Err(Stale::Unreadable), "{}", bad);
        }
    }

    #[test]
    fn changes() {
        let r = EnvRecord { vars: vec![("WAN_HAS_IP".into(), None), ("X".into(), Some("1".into()))], shell: false };
        let env = |pairs: &'static [(&'static str, &'static str)]| move |n: &str| pairs.iter().find(|(k, _)| *k == n).map(|(_, v)| v.to_string());
        assert_eq!(r.changed(&env(&[("X", "1"), ("OTHER", "2")])), None);
        assert_eq!(r.changed(&env(&[("X", "1"), ("WAN_HAS_IP", "1")])), Some(Stale::Changed("WAN_HAS_IP".into())));
        assert_eq!(r.changed(&env(&[("X", "2")])), Some(Stale::Changed("X".into())));
        assert_eq!(r.changed(&env(&[])), Some(Stale::Changed("X".into())));
        assert_eq!(EnvRecord { vars: Vec::new(), shell: true }.changed(&env(&[])), Some(Stale::Shell));
        assert_eq!(script_is_stale(&format!("{} 1A", RECORD_PREFIX), &env(&[])), Some(Stale::Unreadable));
        assert_eq!(script_is_stale("#!/bin/sh\n", &env(&[])), None);
        assert_eq!(Stale::Changed("X".into()).to_string(), "the environment variable X has changed since the last compile");
    }
}

#[cfg(test)]
#[path = "environment_tests.rs"]
mod scenario_tests;
