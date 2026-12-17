// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Variable expansion: `$VAR`, `${VAR}`, `$1` and `@1`, `@{name}` in actions.

use super::capabilities::{Cap, Capabilities};
use super::conf::OptionSource;
use super::environment::{hidden, Environment};
use super::expr;
use crate::diag::{Error, ErrorKind, Location, Result};
use crate::family::Family;
use indexmap::IndexMap;
use std::rc::Rc;

/// Shell-like variables: the built-in variables, params and `?SET` in
/// their own map, then the environment ([`Environment`], shared by every
/// copy, which records what is read from it). The options are looked up
/// separately ([`OptionSource`]).
#[derive(Debug, Default, Clone)]
pub struct Variables {
    map: IndexMap<String, String>,
    env: Rc<Environment>,
    /// Names that `?RESET` removed while the environment has them: the
    /// environment is not consulted for them until they are set again.
    reset: Vec<String>,
}

impl Variables {
    /// No variables and an empty environment.
    pub fn new() -> Variables {
        Variables::default()
    }

    /// No variables yet, on top of `env`.
    pub fn with_environment(env: Rc<Environment>) -> Variables {
        Variables { env, ..Variables::default() }
    }

    /// A variable that the compiler, params or `?SET` set (not the
    /// environment).
    pub fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(String::as_str)
    }

    /// The environment's value for a name that is not set otherwise (None
    /// for a hidden or reset name); the lookup is recorded.
    pub fn from_environment(&self, name: &str) -> Option<&str> {
        if self.reset.iter().any(|n| n == name) {
            return None;
        }
        self.env.get(name)
    }

    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.reset.retain(|n| n != name);
        self.map.insert(name.to_string(), value.into());
    }

    /// `?RESET`: false if the variable does not exist.
    pub fn remove(&mut self, name: &str) -> bool {
        let set = self.map.shift_remove(name).is_some();
        let from_env = !self.reset.iter().any(|n| n == name) && !hidden(name) && self.env.contains(name);
        if from_env {
            self.reset.push(name.to_string());
        }
        set || from_env
    }

    /// The environment these variables started from.
    pub fn environment(&self) -> &Rc<Environment> {
        &self.env
    }
}

/// Parameters of the action currently being compiled (`%actparams`).
#[derive(Debug, Clone, Default)]
pub struct ActParams {
    /// True inside the body of an action (`$actparams{0}`).
    pub active: bool,
    /// Name of the action.
    pub action: String,
    map: IndexMap<String, String>,
    /// Set when `?SET @var` / `?RESET @var` changed the parameters.
    pub modified: bool,
    /// Set when `@caller`, `@callfile` or `@callline` was read.
    pub used_caller: bool,
    /// Location the action was invoked from.
    pub call_file: String,
    pub call_line: u32,
}

impl ActParams {
    pub fn new() -> ActParams {
        let mut a = ActParams::default();
        for k in ["loglevel", "logtag", "chain", "disposition", "caller", "callfile", "callline"] {
            a.map.insert(k.to_string(), String::new());
        }
        a
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(String::as_str)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.map.insert(name.to_string(), value.into());
    }

    pub fn remove(&mut self, name: &str) {
        self.map.shift_remove(name);
    }

    /// The chain being built; empty outside an action body.
    pub fn chain(&self) -> &str {
        self.get("chain").unwrap_or("")
    }
}

/// Everything expansion and expression evaluation need to look at.
pub struct ExpandEnv<'a> {
    pub family: Family,
    pub vars: &'a mut Variables,
    pub act: &'a mut ActParams,
    /// The options: as read while shorewallng.conf is read, validated afterwards.
    pub conf: &'a dyn OptionSource,
    pub caps: &'a Capabilities,
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Find the leftmost `<sigil>[{]name[}]` in `text`. `name` is digits or an identifier
/// (identifiers may start with `_` only if `underscore` is set).
/// Returns (start, end, name).
fn find_ref(text: &str, sigil: u8, underscore: bool) -> Option<(usize, usize, String)> {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == sigil {
            let mut j = i + 1;
            let brace = j < b.len() && b[j] == b'{';
            if brace {
                j += 1;
            }
            let ns = j;
            if j < b.len() && b[j].is_ascii_digit() {
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
            } else if j < b.len() && (b[j].is_ascii_alphabetic() || (underscore && b[j] == b'_')) {
                while j < b.len() && is_ident(b[j]) {
                    j += 1;
                }
            } else {
                i += 1;
                continue;
            }
            let name = text[ns..j].to_string();
            if brace {
                if j < b.len() && b[j] == b'}' {
                    return Some((i, j + 1, name));
                }
                i += 1;
                continue;
            }
            return Some((i, j, name));
        }
        i += 1;
    }
    None
}

fn err(kind: ErrorKind, msg: String, loc: &Location) -> Error {
    Error::config(kind, msg, Some(loc.clone()))
}

/// Expand `$var` and (in actions) `@var` in a configuration line.
// Perl: Config.pm::expand_variables
pub fn expand_variables(line: &str, env: &mut ExpandEnv, loc: &Location) -> Result<String> {
    let mut line = line.to_string();
    let mut count = 0;
    let in_action = !env.act.chain().is_empty();
    while let Some((s, e, var)) = find_ref(&line, b'$', true) {
        let val: String = if var.as_bytes()[0].is_ascii_digit() {
            if !in_action {
                return Err(err(ErrorKind::Undefined, format!("action parameters (${}) may only be referenced within the body of an action", var), loc));
            }
            if env.conf.ignore_unknown_variables() {
                if var.len() > 1 && var.starts_with('0') {
                    return Err(err(ErrorKind::InvalidValue, format!("invalid action parameter (${})", var), loc));
                }
            } else if env.act.get(&var).is_none() || (var.len() > 1 && var.starts_with('0')) {
                return Err(err(ErrorKind::Undefined, format!("undefined parameter (${})", var), loc));
            }
            if var == "0" {
                env.act.action.clone()
            } else {
                env.act.get(&var).unwrap_or("").to_string()
            }
        } else if let Some(v) = env.vars.get(&var) {
            v.to_string()
        } else if let Some(v) = env.act.get(&var).map(str::to_string) {
            if var == "caller" {
                env.act.used_caller = true;
            }
            v
        } else if let Some(opt) = env.conf.lookup(&var) {
            env.conf.text(opt).into_owned()
        } else if let Some(v) = env.vars.from_environment(&var) {
            v.to_string()
        } else {
            if !env.conf.ignore_unknown_variables() {
                return Err(err(ErrorKind::Undefined, format!("undefined shell variable (${})", var), loc));
            }
            String::new()
        };
        line.replace_range(s..e, &val);
        count += 1;
        if count > 100 {
            return Err(err(ErrorKind::Preprocessor, "variable expansion loop".into(), loc));
        }
    }
    if in_action {
        // allow escaping at signs (@) for u32
        line = line.replace("\\@", "??");
        while let Some((s, e, var)) = find_ref(&line, b'@', true) {
            let val = if var == "0" { env.act.chain().to_string() } else { env.act.get(&var).unwrap_or("").to_string() };
            if var == "caller" {
                env.act.used_caller = true;
            }
            line.replace_range(s..e, &val);
            count += 1;
            if count > 100 {
                return Err(err(ErrorKind::Preprocessor, "variable expansion loop".into(), loc));
            }
        }
        line = line.replace("??", "@");
    }
    Ok(line)
}

/// Quote a substituted value for the expression parser unless it is numeric or
/// already inside quotes.
// Perl: Config.pm::join_parts
fn join_parts(first: &str, val: &str, rest: &str, just_expand: bool) -> String {
    let numeric = {
        let v = val.strip_prefix('-').unwrap_or(val);
        !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit())
    };
    let odd = |q: char| first.chars().filter(|c| *c == q).count() % 2 == 1;
    let quoted = if just_expand || numeric || odd('"') || odd('\'') { val.to_string() } else { format!("'{}'", val) };
    format!("{}{}{}", first, quoted, rest)
}

/// Evaluate an expression from `?IF`, `?ELSIF`, `?SET`, `?ERROR` etc.
/// With `just_expand` only variables are substituted (used for messages).
// Perl: Config.pm::evaluate_expression
pub fn evaluate_expression(expression: &str, env: &mut ExpandEnv, loc: &Location, just_expand: bool) -> Result<expr::Val> {
    let mut expression = expression.to_string();
    let mut count = 0;
    let chain = env.act.chain().to_string();

    while let Some((s, e, var)) = find_ref(&expression, b'$', true) {
        let val: String = if var.as_bytes()[0].is_ascii_digit() {
            if chain.is_empty() {
                return Err(err(ErrorKind::Undefined, format!("action parameters (${}) may only be referenced within the body of an action", var), loc));
            }
            if var == "0" {
                env.act.action.clone()
            } else {
                env.act.get(&var).unwrap_or("").to_string()
            }
        } else if let Some(v) = env.vars.get(&var) {
            v.to_string()
        } else if let Some(opt) = env.conf.lookup(&var) {
            // Perl adds %config to %variables after reading the configuration
            env.conf.text(opt).into_owned()
        } else if let Some(cap) = Cap::from_name(&var) {
            if env.caps.have_known(cap)? {
                env.caps.value(cap).unwrap_or("1").to_string()
            } else {
                String::new()
            }
        } else {
            env.vars.from_environment(&var).unwrap_or("").to_string()
        };
        let (first, rest) = (expression[..s].to_string(), expression[e..].to_string());
        expression = join_parts(&first, &val, &rest, just_expand);
        count += 1;
        if count > 100 {
            return Err(err(ErrorKind::Preprocessor, "variable expansion loop".into(), loc));
        }
    }

    if !chain.is_empty() {
        while let Some((s, e, var)) = find_ref(&expression, b'@', false) {
            let val = if var.as_bytes()[0].is_ascii_digit() {
                let n: u64 = var.parse().map_err(|_| err(ErrorKind::InvalidValue, format!("invalid number ({})", var), loc))?;
                if n == 0 {
                    chain.clone()
                } else {
                    env.act.get(&n.to_string()).unwrap_or("").to_string()
                }
            } else {
                if matches!(var.as_str(), "caller" | "callfile" | "callline") {
                    env.act.used_caller = true;
                }
                env.act.get(&var).unwrap_or("").to_string()
            };
            let (first, rest) = (expression[..s].to_string(), expression[e..].to_string());
            expression = join_parts(&first, &val, &rest, just_expand);
            count += 1;
            if count > 100 {
                return Err(err(ErrorKind::Preprocessor, "variable expansion loop".into(), loc));
            }
        }
    }

    // __CAPABILITY, __IPV4, __IPV6
    while let Some((s, e)) = find_cap(&expression) {
        let inner = expression[s + 2..e].trim_start_matches('{').trim_end_matches('}').to_string();
        let val = if let Some(cap) = Cap::from_name(&inner) {
            if env.caps.have_known(cap)? {
                let v = env.caps.value(cap).unwrap_or("1");
                if v.bytes().all(|c| c.is_ascii_digit()) {
                    v.to_string()
                } else {
                    format!("'{}'", v)
                }
            } else {
                "''".to_string()
            }
        } else if inner == "IPV4" {
            if env.family == Family::Ipv4 { "1" } else { "0" }.to_string()
        } else if inner == "IPV6" {
            if env.family == Family::Ipv6 { "1" } else { "0" }.to_string()
        } else {
            return Err(err(ErrorKind::Undefined, format!("unknown capability ({})", inner), loc));
        };
        expression.replace_range(s..e, &val);
        count += 1;
        if count > 100 {
            return Err(err(ErrorKind::Preprocessor, "variable expansion loop".into(), loc));
        }
    }

    let expression = expression.trim().to_string();
    if just_expand || (!expression.is_empty() && expression.bytes().all(|c| c.is_ascii_digit())) {
        return Ok(expr::Val::Str(expression));
    }
    expr::eval(&expression).map_err(|m| {
        err(
            ErrorKind::Preprocessor,
            format!("couldn't evaluate expression ({}): {} (embedded Perl evaluation is no longer supported)", expression, m),
            loc,
        )
    })
}

/// Find `__NAME` or `__{NAME}`: returns (start, end).
fn find_cap(text: &str) -> Option<(usize, usize)> {
    let b = text.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if b[i] == b'_' && b[i + 1] == b'_' {
            let mut j = i + 2;
            let brace = j < b.len() && b[j] == b'{';
            if brace {
                j += 1;
            }
            let ns = j;
            while j < b.len() && is_ident(b[j]) {
                j += 1;
            }
            if j > ns {
                if brace {
                    if j < b.len() && b[j] == b'}' {
                        return Some((i, j + 1));
                    }
                } else {
                    return Some((i, j));
                }
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> Capabilities {
        let mut w = Vec::new();
        Capabilities::parse("COMMENTS=Yes\nCT_TARGET=Yes\nKERNELVERSION=61212\nCAPVERSION=50207\n", "t", &mut w).unwrap()
    }

    fn loc() -> Location {
        Location::new("f", 1)
    }

    fn run<T>(act: &mut ActParams, vars: &Variables, f: impl FnOnce(&mut ExpandEnv) -> T) -> T {
        run_with(super::super::conf::Conf::for_tests(Family::Ipv4), act, vars, f)
    }

    fn run_with<T>(conf: super::super::conf::Conf, act: &mut ActParams, vars: &Variables, f: impl FnOnce(&mut ExpandEnv) -> T) -> T {
        let mut vars = vars.clone();
        let c = caps();
        let mut env = ExpandEnv { family: Family::Ipv4, vars: &mut vars, act, conf: &conf, caps: &c };
        f(&mut env)
    }

    #[test]
    fn expands_shell_variables() {
        let mut v = Variables::new();
        v.set("NET_IF", "eth0");
        v.set("A", "$NET_IF");
        let mut act = ActParams::new();
        let r = run(&mut act, &v, |e| expand_variables("x $NET_IF ${NET_IF}y $A", e, &loc()).unwrap());
        assert_eq!(r, "x eth0 eth0y eth0");
    }

    #[test]
    fn undefined_variable_is_error_unless_ignored() {
        let v = Variables::new();
        let mut act = ActParams::new();
        // IGNOREUNKNOWNVARIABLES defaults to No: an error that names the variable
        let e = run(&mut act, &v, |e| expand_variables("x $NOPE y", e, &loc())).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Undefined));
        assert!(e.to_string().contains("undefined shell variable ($NOPE)"), "{}", e);
        // an option of this family is a variable
        let r = run(&mut act, &v, |e| expand_variables("$VERBOSE_MESSAGES", e, &loc())).unwrap();
        assert_eq!(r, "Yes");
        // with IGNOREUNKNOWNVARIABLES=Yes it expands to empty
        let conf = super::super::conf::Conf::for_tests_ignoring_unknown(Family::Ipv4, true);
        let r = run_with(conf, &mut act, &v, |e| expand_variables("x $NOPE y", e, &loc())).unwrap();
        assert_eq!(r, "x  y");
    }

    #[test]
    fn undefined_action_parameter_is_error_unless_ignored() {
        let v = Variables::new();
        let mut act = ActParams::new();
        act.active = true;
        act.action = "Foo".into();
        act.set("chain", "Foo");
        act.set("1", "ACCEPT");
        let e = run(&mut act, &v, |e| expand_variables("$1 $2", e, &loc())).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Undefined));
        assert!(e.to_string().contains("undefined parameter ($2)"), "{}", e);
        let conf = super::super::conf::Conf::for_tests_ignoring_unknown(Family::Ipv4, true);
        let r = run_with(conf, &mut act, &v, |e| expand_variables("$1 $2", e, &loc())).unwrap();
        assert_eq!(r, "ACCEPT ");
    }

    #[test]
    fn action_parameters() {
        let v = Variables::new();
        let mut act = ActParams::new();
        act.active = true;
        act.action = "Foo".into();
        act.set("chain", "Foo");
        act.set("1", "ACCEPT");
        let r = run(&mut act, &v, |e| expand_variables("@1 $1 @{1} @chain \\@x", e, &loc()).unwrap());
        assert_eq!(r, "ACCEPT ACCEPT ACCEPT Foo @x");
        // outside an action $1 is an error
        let mut none = ActParams::new();
        let e = run(&mut none, &v, |e| expand_variables("$1", e, &loc()));
        assert_eq!(e.unwrap_err().kind(), Some(ErrorKind::Undefined));
    }

    #[test]
    fn expression_substitution_quotes_strings() {
        let mut v = Variables::new();
        v.set("X", "abc");
        v.set("N", "42");
        let mut act = ActParams::new();
        let t = |act: &mut ActParams, s: &str| run(act, &v, |e| evaluate_expression(s, e, &loc(), false).unwrap().truthy());
        assert!(t(&mut act, "$X eq 'abc'"));
        assert!(t(&mut act, "$N == 42"));
        assert!(t(&mut act, "\"$X\" eq 'abc'"));
        assert!(!t(&mut act, "$UNSET"));
        assert!(t(&mut act, "__IPV4"));
        assert!(!t(&mut act, "__IPV6"));
        assert!(t(&mut act, "__COMMENTS"));
        assert!(!t(&mut act, "__ADDRTYPE"));
        assert!(t(&mut act, "$COMMENTS"));
        assert!(t(&mut act, "$AUTOHELPERS || __CT_TARGET"));
        // configuration options are variables too
        assert!(t(&mut act, "$VERBOSE_MESSAGES"));
        assert!(!t(&mut act, "! $AUTOCOMMENT"));
        assert!(t(&mut act, "__{CT_TARGET} && ! __ADDRTYPE"));
    }

    #[test]
    fn expression_action_params() {
        let v = Variables::new();
        let mut act = ActParams::new();
        act.active = true;
        act.set("chain", "Foo");
        act.set("1", "audit");
        act.set("2", "-");
        let t = |act: &mut ActParams, s: &str| run(act, &v, |e| evaluate_expression(s, e, &loc(), false).unwrap().truthy());
        assert!(t(&mut act, "@1 eq 'audit'"));
        assert!(t(&mut act, "passed(@1)"));
        assert!(!t(&mut act, "passed(@2)"));
        assert!(!t(&mut act, "passed(@3)"));
        assert!(t(&mut act, "passed @1"));
        assert!(t(&mut act, "@{1} =~ /^a/"));
        let r = run(&mut act, &v, |e| evaluate_expression("49150 + @{1}", e, &loc(), false));
        assert!(r.is_ok());
    }

    #[test]
    fn just_expand_keeps_text() {
        let mut v = Variables::new();
        v.set("X", "abc def");
        let mut act = ActParams::new();
        let r = run(&mut act, &v, |e| evaluate_expression("Hello $X!", e, &loc(), true).unwrap());
        assert_eq!(r.to_str(), "Hello abc def!");
    }

    #[test]
    fn unknown_capability_is_an_error() {
        let v = Variables::new();
        let mut act = ActParams::new();
        let r = run(&mut act, &v, |e| evaluate_expression("__NOT_A_CAP", e, &loc(), false));
        assert_eq!(r.unwrap_err().kind(), Some(ErrorKind::Undefined));
    }

    #[test]
    fn bad_expression_names_it() {
        let v = Variables::new();
        let mut act = ActParams::new();
        let r = run(&mut act, &v, |e| evaluate_expression("system('ls')", e, &loc(), false));
        let e = r.unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Preprocessor));
        assert!(e.to_string().contains("system('ls')"));
    }
}
