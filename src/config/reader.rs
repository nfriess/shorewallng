// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Configuration file reader and preprocessor: continuation lines, comments,
//! INCLUDE, `?IF/?ELSIF/?ELSE/?ENDIF`, `?SET/?RESET`, `?FORMAT`, `?COMMENT`,
//! `?ERROR/?WARNING/?INFO`, `?REQUIRE`, `?SECTION` and embedded shell.
//! Embedded Perl is a dropped feature (plan section 8).

use super::vars::{evaluate_expression, expand_variables, ExpandEnv};
use crate::diag::{Diag, Error, ErrorKind, Location, Result};
use crate::system::System;
use regex_lite::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// `read_a_line` option bits.
pub mod opt {
    pub const PLAIN_READ: u32 = 0;
    pub const EMBEDDED_ENABLED: u32 = 1;
    pub const EXPAND_VARIABLES: u32 = 2;
    pub const STRIP_COMMENTS: u32 = 4;
    pub const SUPPRESS_WHITESPACE: u32 = 8;
    pub const CHECK_GUNK: u32 = 16;
    pub const CONFIG_CONTINUATION: u32 = 32;
    pub const DO_INCLUDE: u32 = 64;
    pub const DO_SECTION: u32 = 128;
    pub const NORMAL_READ: u32 = 255;
}

/// Maximum INCLUDE / shell nesting.
pub const INCLUDE_LIMIT: usize = 20;

/// The CONFIG_PATH search list (each entry ends with '/').
#[derive(Debug, Clone, Default)]
pub struct ConfigPath {
    pub dirs: Vec<PathBuf>,
}

impl ConfigPath {
    /// Build from a CONFIG_PATH string.
    // Perl: Config.pm::ensure_config_path
    pub fn parse(path: &str, shorewall_dir: Option<&Path>, skip_system_dir: bool) -> ConfigPath {
        let mut p = path.to_string();
        let chop = p.starts_with(':');
        if chop {
            p.remove(0);
        }
        while p.contains("::") {
            p = p.replace("::", ":");
        }
        let mut dirs: Vec<String> = p.split(':').filter(|s| !s.is_empty()).map(str::to_string).collect();
        if chop && skip_system_dir && !dirs.is_empty() {
            dirs.remove(0);
        }
        let mut dirs: Vec<PathBuf> = dirs
            .into_iter()
            .map(|mut d| {
                if !d.ends_with('/') {
                    d.push('/');
                }
                while d.contains("//") {
                    d = d.replace("//", "/");
                }
                PathBuf::from(d)
            })
            .collect();
        if let Some(dir) = shorewall_dir {
            let mut d = dir.to_string_lossy().into_owned();
            if !d.ends_with('/') {
                d.push('/');
            }
            let d = PathBuf::from(d);
            if dirs.first() != Some(&d) {
                dirs.insert(0, d);
            }
        }
        ConfigPath { dirs }
    }

    /// The path as a ':'-separated string.
    pub fn to_config_string(&self) -> String {
        self.dirs.iter().map(|d| d.to_string_lossy().into_owned()).collect::<Vec<_>>().join(":")
    }

    /// Search the path for a file.
    // Perl: Config.pm::find_file
    pub fn find_file(&self, name: &str) -> PathBuf {
        if name.contains('/') {
            return PathBuf::from(name);
        }
        for d in &self.dirs {
            let f = d.join(name);
            if f.is_file() {
                return f;
            }
        }
        match self.dirs.first() {
            Some(d) => d.join(name),
            None => PathBuf::from(name),
        }
    }
}

/// Everything the reader needs from the outside.
pub struct ReadEnv<'a> {
    pub ex: ExpandEnv<'a>,
    pub diag: &'a mut Diag,
    pub sys: &'a dyn System,
    pub config_path: &'a ConfigPath,
}

/// One logical line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Text after continuation, comment removal and variable expansion.
    pub text: String,
    /// Text before variable expansion.
    pub raw: String,
    /// First physical line number.
    pub number: u32,
    pub file: String,
}

/// What the reader hands back.
#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    Line(Line),
    /// A `?SECTION name` directive (only with `DO_SECTION`).
    Section(String),
    /// A `?BUILTIN name` directive (action files only): the action is implemented natively.
    Builtin(String),
}

#[derive(Debug, Clone)]
struct Source {
    name: String,
    lines: Vec<String>,
    /// index of the next line to read
    next: usize,
    /// physical line number of the last line read
    number: u32,
    /// `@ifstack` depth when the file was opened
    if_base: usize,
}

/// Saved per-file state on the include stack.
#[derive(Debug, Clone)]
struct Saved {
    src: Source,
    file_format: u32,
    max_format: u32,
    comment: String,
    nocomment: bool,
    sr_comment: bool,
}

#[derive(Debug, Clone)]
struct IfEntry {
    keyword: &'static str,
    prior_omit: bool,
    included: bool,
    line: u32,
}

fn re_directive() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)^\s*\?(?:IF|ELSE|ELSIF|ENDIF|SET|RESET|FORMAT|COMMENT|ERROR|WARNING|INFO|REQUIRE)").expect("regex")
    })
}

/// `?BUILTIN name` -> name
fn builtin_directive(line: &str) -> Option<String> {
    let t = line.trim();
    let rest = t.strip_prefix('?')?;
    let (kw, name) = rest.split_once(char::is_whitespace)?;
    if !kw.eq_ignore_ascii_case("BUILTIN") {
        return None;
    }
    let name = name.trim();
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')).then(|| name.to_string())
}

fn re_directive_full() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)^\s*\?(IF\s+|ELSE|ELSIF\s+|ENDIF|SET\s+|RESET\s+|FORMAT\s+|COMMENT\s*|ERROR\s+|WARNING\s+|INFO\s+|WARNING!\s+|INFO!\s+|REQUIRE\s+)(.*)$")
            .expect("regex")
    })
}

/// The file reader and preprocessor state.
#[derive(Debug, Default)]
pub struct Reader {
    cur: Option<Source>,
    includes: Vec<Saved>,
    opens: Vec<Vec<Saved>>,
    ifstack: Vec<IfEntry>,
    omitting: bool,
    pub file_format: u32,
    pub max_format: u32,
    pub comments_allowed: bool,
    nocomment: bool,
    /// Current `?COMMENT` text.
    pub comment: String,
    /// The comment applies to the current rule only.
    pub sr_comment: bool,
    first_entry: Option<String>,
    warned_comments: bool,
    /// Value of `[?]FORMAT`, readable by the caller (`file_format`).
    pub section_allowed: bool,
}

impl Reader {
    pub fn new() -> Reader {
        Reader { file_format: 1, max_format: 1, ..Reader::default() }
    }

    /// Is a file open?
    pub fn is_open(&self) -> bool {
        self.cur.is_some()
    }

    /// Message to print (via progress_message2) when the first non-blank line is read.
    // Perl: Config.pm::first_entry
    pub fn first_entry(&mut self, msg: impl Into<String>) {
        self.first_entry = Some(msg.into());
    }

    /// The location of the line last read (including the include stack).
    // Perl: Config.pm::currentlineinfo
    pub fn location(&self) -> Option<Location> {
        let cur = self.cur.as_ref()?;
        let mut loc = Location::new(cur.name.clone(), cur.number.max(1));
        for s in self.includes.iter() {
            loc.stack.push((s.src.name.clone(), s.src.number.max(1)));
        }
        for stack in self.opens.iter() {
            for s in stack.iter() {
                loc.stack.push((s.src.name.clone(), s.src.number.max(1)));
            }
        }
        Some(loc)
    }

    /// Add the include stack to an error located in the current file.
    fn add_stack(&self, e: Error, file: &str) -> Error {
        match (e, self.location()) {
            (Error::Config { kind, msg, location: Some(mut l) }, Some(cur)) if l.file == file && l.stack.is_empty() => {
                l.stack = cur.stack;
                Error::Config { kind, msg, location: Some(l) }
            }
            (e, _) => e,
        }
    }

    fn err(&self, kind: ErrorKind, msg: impl Into<String>) -> Error {
        Error::config(kind, msg, self.location())
    }

    fn err_at(kind: ErrorKind, msg: impl Into<String>, file: &str, line: u32) -> Error {
        Error::config(kind, msg, Some(Location::new(file, line)))
    }

    /// Open a configuration file. Returns false if it does not exist or is empty.
    // Perl: Config.pm::open_file
    pub fn open_file(&mut self, config_path: &ConfigPath, fname: &str, max_format: u32, comments_allowed: bool, nocomment: bool, default_format: u32) -> Result<bool> {
        let path = config_path.find_file(fname);
        self.open_path(&path, max_format, comments_allowed, nocomment, default_format)
    }

    /// Open a file given by path.
    pub fn open_path(&mut self, path: &Path, max_format: u32, comments_allowed: bool, nocomment: bool, default_format: u32) -> Result<bool> {
        assert!(self.cur.is_none(), "open_file: a file is already open");
        match std::fs::metadata(path) {
            Ok(md) if md.is_file() && md.len() > 0 => {
                self.first_entry = None;
                self.file_format = if default_format != 0 { default_format } else { 1 };
                self.max_format = if max_format != 0 { max_format } else { 1 };
                self.comments_allowed = comments_allowed;
                self.nocomment = nocomment;
                self.do_open(path)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Start reading from in-memory text (used by tests and embedded shell).
    pub fn open_text(&mut self, name: &str, text: &str, max_format: u32, comments_allowed: bool) {
        assert!(self.cur.is_none(), "open_text: a file is already open");
        self.first_entry = None;
        self.file_format = 1;
        self.max_format = if max_format != 0 { max_format } else { 1 };
        self.comments_allowed = comments_allowed;
        self.nocomment = false;
        self.cur = Some(Source { name: name.to_string(), lines: split_lines(text), next: 0, number: 0, if_base: self.ifstack.len() });
    }

    fn do_open(&mut self, path: &Path) -> Result<()> {
        let bytes = std::fs::read(path).map_err(|e| Error::io(path.display().to_string(), e))?;
        let text = String::from_utf8_lossy(&bytes);
        self.cur = Some(Source { name: path.display().to_string(), lines: split_lines(&text), next: 0, number: 0, if_base: self.ifstack.len() });
        Ok(())
    }

    fn push_include(&mut self) {
        if let Some(src) = self.cur.take() {
            self.includes.push(Saved {
                src,
                file_format: self.file_format,
                max_format: self.max_format,
                comment: self.comment.clone(),
                nocomment: self.nocomment,
                sr_comment: self.sr_comment,
            });
        }
    }

    // Perl: Config.pm::pop_include
    fn pop_include(&mut self) -> Result<()> {
        // (no current file: it was already closed at EOF and checked then)
        let cur_base = self.cur.as_ref().map(|c| c.if_base).unwrap_or(self.ifstack.len());
        if cur_base != self.ifstack.len() {
            let last = self.ifstack.last().map(|e| e.line).unwrap_or(0);
            let mut loc = self.location().unwrap_or_default();
            loc.line = loc.line.max(1);
            return Err(Error::config(ErrorKind::Preprocessor, format!("missing \"?ENDIF\" to match ?IF at line number {}", last), Some(loc)));
        }
        match self.includes.pop() {
            Some(s) => {
                self.cur = Some(s.src);
                self.file_format = s.file_format;
                self.max_format = s.max_format;
                self.comment = s.comment;
                self.nocomment = s.nocomment;
                self.sr_comment = s.sr_comment;
            }
            None => {
                self.cur = None;
                self.clear_comment();
            }
        }
        Ok(())
    }

    /// Close the current file early.
    // Perl: Config.pm::close_file
    pub fn close_file(&mut self) -> Result<()> {
        if self.cur.is_some() {
            self.first_entry = None;
            self.pop_include()?;
        }
        Ok(())
    }

    /// Open a file while another one is being read (action files, macros).
    // Perl: Config.pm::push_open
    pub fn push_open(&mut self, config_path: &ConfigPath, fname: &str, max_format: u32, comments_allowed: bool, nocomment: bool, default_format: u32) -> Result<bool> {
        self.push_include();
        let saved: Vec<Saved> = std::mem::take(&mut self.includes);
        self.opens.push(saved);
        self.sr_comment = false;
        let ca = self.comments_allowed || comments_allowed;
        self.open_file(config_path, fname, max_format, ca, nocomment, default_format)
    }

    // Perl: Config.pm::pop_open
    pub fn pop_open(&mut self) -> Result<()> {
        self.includes = self.opens.pop().unwrap_or_default();
        self.pop_include()
    }

    // Perl: Config.pm::clear_comment
    pub fn clear_comment(&mut self) {
        self.comment.clear();
        self.nocomment = false;
        self.sr_comment = false;
    }

    /// Read the next logical line (or `?SECTION`).
    // Perl: Config.pm::read_a_line
    pub fn read(&mut self, env: &mut ReadEnv, options: u32) -> Result<Option<Item>> {
        use opt::*;
        'line: while self.cur.is_some() {
            let mut currentline = String::new();
            let mut linenumber: u32 = 0;
            loop {
                let (text, number) = {
                    let src = self.cur.as_mut().expect("open");
                    if src.next >= src.lines.len() {
                        break;
                    }
                    let t = src.lines[src.next].clone();
                    src.next += 1;
                    src.number = src.next as u32;
                    (t, src.number)
                };
                let mut l = text;

                // ?BUILTIN <name> replaces the embedded Perl of the original action files
                if let Some(name) = builtin_directive(&l) {
                    if self.omitting {
                        continue;
                    }
                    self.handle_first_entry(env);
                    return Ok(Some(Item::Builtin(name)));
                }

                // directives
                if re_directive().is_match(&l) {
                    let name = self.cur.as_ref().map(|c| c.name.clone()).unwrap_or_default();
                    if let Err(e) = self.process_directive(env, &l, &name, number) {
                        return Err(self.add_stack(e, &name));
                    }
                    continue;
                }
                if self.omitting {
                    continue;
                }
                if linenumber == 0 {
                    linenumber = number;
                }
                if !currentline.is_empty() && options & CONFIG_CONTINUATION != 0 && (currentline.ends_with(',') || currentline.ends_with(':')) {
                    l = l.trim_start().to_string();
                }
                if options & STRIP_COMMENTS != 0 && l.ends_with(|c: char| c != '\\') && has_continued_comment(&l) {
                    l = strip_comment(&l);
                }
                currentline.push_str(&l);
                if currentline.ends_with('\\') {
                    currentline.pop();
                    continue;
                }

                if options & EMBEDDED_ENABLED != 0 {
                    if let Some(rest) = embedded_perl(&currentline) {
                        let _ = rest;
                        self.handle_first_entry(env);
                        return Err(self.err(
                            ErrorKind::Dropped,
                            "embedded Perl (?BEGIN PERL / ?PERL) is no longer supported; use ?BEGIN SHELL or rewrite the entry",
                        ));
                    }
                    if let Some((multiline, rest)) = embedded_shell(&currentline) {
                        self.handle_first_entry(env);
                        self.embedded_shell(env, multiline, &rest, linenumber)?;
                        continue 'line;
                    }
                }

                if options & STRIP_COMMENTS != 0 {
                    currentline = strip_comment(&currentline);
                }
                if options & SUPPRESS_WHITESPACE != 0 {
                    if currentline.trim().is_empty() {
                        continue 'line;
                    }
                    currentline = currentline.trim_end().to_string();
                }
                self.handle_first_entry(env);
                let raw = currentline.clone();
                if options & EXPAND_VARIABLES != 0 {
                    let loc = self.location().unwrap_or_default();
                    currentline = expand_variables(&currentline, &mut env.ex, &Location { line: linenumber, ..loc })?;
                }

                if options & DO_INCLUDE != 0 && is_include(&currentline) {
                    self.include(env, &currentline)?;
                    continue 'line;
                } else if options & DO_SECTION != 0 && starts_section(&currentline).is_some() {
                    let name = starts_section(&currentline).unwrap_or_default();
                    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                        return Err(self.err(ErrorKind::Syntax, format!("invalid SECTION name ({})", name)));
                    }
                    if !self.section_allowed {
                        return Err(self.err(ErrorKind::Syntax, "this file does not allow ?SECTION"));
                    }
                    return Ok(Some(Item::Section(name)));
                } else {
                    if options != 0 && !currentline.chars().all(|c| c.is_whitespace() || (' '..='~').contains(&c)) {
                        return Err(self.err(ErrorKind::Syntax, "non-ASCII characters in file"));
                    }
                    let file = self.cur.as_ref().map(|c| c.name.clone()).unwrap_or_default();
                    return Ok(Some(Item::Line(Line { text: currentline, raw, number: linenumber, file })));
                }
            }
            // end of this file
            self.close_file()?;
        }
        Ok(None)
    }

    fn handle_first_entry(&mut self, env: &mut ReadEnv) {
        if let Some(m) = self.first_entry.take() {
            env.diag.progress2(&m);
        }
    }

    // Perl: Config.pm::read_a_line (INCLUDE)
    fn include(&mut self, env: &mut ReadEnv, line: &str) -> Result<()> {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() != 2 {
            return Err(self.err(ErrorKind::Syntax, "invalid INCLUDE command"));
        }
        if self.includes.len() >= INCLUDE_LIMIT {
            return Err(self.err(ErrorKind::Syntax, "INCLUDEs/Scripts nested too deeply"));
        }
        let path = env.config_path.find_file(words[1]);
        if !path.exists() {
            return Err(self.err(ErrorKind::File, format!("INCLUDE file {} not found", path.display())));
        }
        if path.is_dir() {
            return Err(self.err(ErrorKind::File, format!("directory ({}) not allowed in INCLUDE", path.display())));
        }
        if !path.is_file() {
            return Err(self.err(ErrorKind::File, format!("INCLUDE file {} not found", path.display())));
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size > 0 {
            self.push_include();
            self.do_open(&path)?;
        }
        Ok(())
    }

    // Perl: Config.pm::embedded_shell
    fn embedded_shell(&mut self, env: &mut ReadEnv, multiline: bool, rest: &str, linenumber: u32) -> Result<()> {
        if self.includes.len() >= INCLUDE_LIMIT {
            return Err(self.err(ErrorKind::Syntax, "INCLUDEs nested too deeply"));
        }
        let mut command = if multiline { String::new() } else { String::from(rest) };
        let fname = self.cur.as_ref().map(|c| c.name.clone()).unwrap_or_default();
        if multiline {
            if !rest.trim().is_empty() {
                return Err(self.err(ErrorKind::Syntax, "invalid BEGIN SHELL directive"));
            }
            let mut last = false;
            // read raw lines until END SHELL
            loop {
                let line = {
                    let src = self.cur.as_mut().expect("open");
                    if src.next >= src.lines.len() {
                        break;
                    }
                    let t = src.lines[src.next].clone();
                    src.next += 1;
                    src.number = src.next as u32;
                    t
                };
                if let Some(tail) = end_shell(&line) {
                    if !tail.trim().is_empty() {
                        return Err(self.err(ErrorKind::Syntax, "invalid END SHELL directive"));
                    }
                    last = true;
                    break;
                }
                command.push_str(&line);
                command.push('\n');
            }
            if !last {
                return Err(self.err(ErrorKind::Syntax, "missing END SHELL"));
            }
        }
        let out = env
            .sys
            .run_sh(&command, &[])
            .map_err(|e| self.err(ErrorKind::File, format!("shell command failed: {}", e)))?;
        if out.status != 0 {
            return Err(self.err(ErrorKind::File, "SHELL script failed"));
        }
        self.push_include();
        self.cur = Some(Source {
            name: format!("SHELL@{}:{}", fname, linenumber),
            lines: split_lines(&out.stdout),
            next: 0,
            number: 0,
            if_base: self.ifstack.len(),
        });
        Ok(())
    }

    fn eval(&self, env: &mut ReadEnv, expr: &str, file: &str, line: u32, just_expand: bool) -> Result<super::expr::Val> {
        evaluate_expression(expr, &mut env.ex, &Location::new(file, line), just_expand)
    }

    /// Process one `?` directive.
    // Perl: Config.pm::process_compiler_directive
    fn process_directive(&mut self, env: &mut ReadEnv, line: &str, file: &str, lineno: u32) -> Result<()> {
        let derr = |msg: String| Self::err_at(ErrorKind::Preprocessor, msg, file, lineno);
        let Some(caps) = re_directive_full().captures(line) else {
            return Err(derr(format!("invalid compiler directive ({})", line)));
        };
        let keyword = caps.get(1).map(|m| m.as_str()).unwrap_or("").trim().to_uppercase();
        let mut expression = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
        if !expression.is_empty() {
            if let Some(p) = expression.find('#') {
                expression.truncate(p);
            }
            expression = expression.trim_end().to_string();
        }
        let (last_keyword, prior_omit, included, last_line) = match self.ifstack.last() {
            Some(e) => (e.keyword, e.prior_omit, e.included, e.line),
            None => ("", false, false, 0),
        };
        let base = self.cur.as_ref().map(|c| c.if_base).unwrap_or(0);
        let in_if = self.ifstack.len() > base && last_keyword.contains("IF");

        match keyword.as_str() {
            "IF" => {
                if expression.is_empty() {
                    return Err(derr("missing IF expression".into()));
                }
                let next_omitting = self.omitting || !self.eval(env, &expression, file, lineno, false)?.truthy();
                self.ifstack.push(IfEntry { keyword: "IF", prior_omit: self.omitting, included: !next_omitting, line: lineno });
                self.omitting = next_omitting;
            }
            "ELSIF" => {
                if !in_if {
                    return Err(derr("?ELSIF has no matching ?IF".into()));
                }
                if expression.is_empty() {
                    return Err(derr("missing IF expression".into()));
                }
                let mut inc = included;
                if self.omitting && !included {
                    self.omitting = prior_omit || !self.eval(env, &expression, file, lineno, false)?.truthy();
                    inc = !self.omitting;
                } else {
                    self.omitting = true;
                }
                *self.ifstack.last_mut().expect("if") = IfEntry { keyword: "ELSIF", prior_omit, included: inc, line: last_line };
            }
            "ELSE" => {
                if !expression.is_empty() {
                    return Err(derr("invalid ?ELSE".into()));
                }
                if !in_if {
                    return Err(derr("?ELSE has no matching ?IF".into()));
                }
                if !prior_omit {
                    self.omitting = included || !self.omitting;
                }
                *self.ifstack.last_mut().expect("if") = IfEntry { keyword: "ELSE", prior_omit, included: true, line: last_line };
            }
            "ENDIF" => {
                if !expression.is_empty() {
                    return Err(derr("invalid ?ENDIF".into()));
                }
                if self.ifstack.len() <= base {
                    return Err(derr("unexpected \"?ENDIF\" without matching ?IF or ?ELSE".into()));
                }
                self.omitting = prior_omit;
                self.ifstack.pop();
            }
            "SET" => {
                if !self.omitting {
                    if expression.is_empty() {
                        return Err(derr("missing SET variable".into()));
                    }
                    let (var, expr) = match expression.split_once(char::is_whitespace) {
                        Some((v, e)) => (v.to_string(), e.trim_start().to_string()),
                        None => (expression.clone(), String::new()),
                    };
                    let (sigil, name) = parse_set_var(&var).ok_or_else(|| derr(format!("invalid SET variable ({})", var)))?;
                    if expr.is_empty() {
                        return Err(derr("missing SET expression".into()));
                    }
                    if sigil == '@' {
                        let mut name = name;
                        if name.as_bytes()[0].is_ascii_digit() {
                            name = name.parse::<u64>().map(|n| n.to_string()).unwrap_or(name);
                        }
                        if !env.ex.act.active {
                            return Err(derr("Shorewall variables may only be SET in the body of an action".into()));
                        }
                        let v = self.eval(env, &expr, file, lineno, false)?.to_str();
                        env.ex.act.set(&name, v);
                        env.ex.act.modified = true;
                    } else {
                        let v = self.eval(env, &expr, file, lineno, false)?.to_str();
                        env.ex.vars.set(&name, v);
                    }
                }
            }
            "FORMAT" => {
                if !self.omitting {
                    if self.max_format <= 1 {
                        return Err(derr("?FORMAT is not allowed in this file".into()));
                    }
                    if expression.is_empty() {
                        return Err(derr("missing format".into()));
                    }
                    let n: u32 = expression.parse().map_err(|_| derr(format!("invalid format ({})", expression)))?;
                    if n == 0 || n > self.max_format {
                        return Err(derr(format!("format must be between 1 and {}", self.max_format)));
                    }
                    self.file_format = n;
                }
            }
            "RESET" => {
                if !self.omitting {
                    let var = expression.clone();
                    if var.is_empty() {
                        return Err(derr("missing RESET variable".into()));
                    }
                    let (sigil, name) = parse_set_var(&var).ok_or_else(|| derr(format!("invalid RESET variable ({})", var)))?;
                    // Perl: `$var = $2 || 'chain'`
                    let name = if sigil == '@' && name == "0" { "chain".to_string() } else { name };
                    if sigil == '@' {
                        if !env.ex.act.active {
                            return Err(derr("Shorewall variables may only be RESET in the body of an action".into()));
                        }
                        if env.ex.act.contains(&name) {
                            if matches!(name.as_str(), "loglevel" | "logtag" | "chain" | "disposition" | "caller" | "callfile" | "callline") {
                                env.ex.act.set(&name, "");
                            } else {
                                env.ex.act.remove(&name);
                            }
                            if self.ifstack.len() > base {
                                env.ex.act.modified = true;
                            }
                        } else {
                            env.diag.warning(Some(&Location::new(file, lineno)), &format!("Shorewall variable {} does not exist", name));
                        }
                    } else if !env.ex.vars.remove(&name) {
                        env.diag.warning(Some(&Location::new(file, lineno)), &format!("Shell variable {} does not exist", name));
                    }
                }
            }
            "COMMENT" => {
                if !self.omitting {
                    if self.comments_allowed {
                        if !self.nocomment {
                            if env.ex.caps.have("COMMENTS")? {
                                let c = line.trim_start();
                                let c = c[1..].trim_start_matches(|ch: char| ch.is_ascii_alphabetic()).trim().to_string();
                                self.comment = c;
                                self.sr_comment = false;
                            } else if !self.warned_comments {
                                self.warned_comments = true;
                                env.diag.warning(Some(&Location::new(file, lineno)), "COMMENTs ignored -- require comment support in iptables/Netfilter");
                            }
                        }
                    } else {
                        return Err(derr("?COMMENT is not allowed in this file".into()));
                    }
                }
            }
            "ERROR" => {
                if !self.omitting {
                    let msg = self.eval(env, &expression, file, lineno, true)?.to_str();
                    if env.ex.act.active {
                        let (f, l) = (env.ex.act.call_file.clone(), env.ex.act.call_line);
                        return Err(Self::err_at(ErrorKind::Preprocessor, msg, &f, l));
                    }
                    return Err(Self::err_at(ErrorKind::Preprocessor, msg, file, lineno));
                }
            }
            "WARNING" | "INFO" | "WARNING!" | "INFO!" => {
                if !self.omitting {
                    let verbose = env.ex.conf.flag("VERBOSE_MESSAGES");
                    let located = if keyword.ends_with('!') { !verbose } else { verbose };
                    let msg = self.eval(env, &expression, file, lineno, true)?.to_str();
                    let loc = if located {
                        if env.ex.act.active {
                            Some(Location::new(env.ex.act.call_file.clone(), env.ex.act.call_line))
                        } else {
                            Some(Location::new(file, lineno))
                        }
                    } else {
                        None
                    };
                    if keyword.starts_with("WARNING") {
                        env.diag.warning(loc.as_ref(), &msg);
                    } else {
                        env.diag.info(loc.as_ref(), &msg);
                    }
                }
            }
            "REQUIRE" => {
                if !self.omitting {
                    if !env.ex.act.active {
                        return Err(derr("?REQUIRE may only be used within action files".into()));
                    }
                    let Some(desc) = super::capabilities::Capabilities::description(&expression) else {
                        return Err(derr(format!("unknown capability ({})", expression)));
                    };
                    if !env.ex.caps.have(&expression)? {
                        let (f, l) = (env.ex.act.call_file.clone(), env.ex.act.call_line);
                        return Err(Self::err_at(
                            ErrorKind::Capability,
                            format!("the {} action requires the {} capability", env.ex.act.action, desc),
                            &f,
                            l,
                        ));
                    }
                }
            }
            "BUILTIN" => unreachable!("handled by the action reader"),
            other => return Err(derr(format!("invalid compiler directive ({})", other))),
        }
        Ok(())
    }

    /// Is the reader currently skipping lines (inside a false `?IF`)?
    pub fn omitting(&self) -> bool {
        self.omitting
    }

    /// Reset conditional state (used between independent files in tests).
    pub fn reset_state(&mut self) {
        self.ifstack.clear();
        self.omitting = false;
        self.includes.clear();
        self.opens.clear();
        self.cur = None;
        self.clear_comment();
    }
}

fn split_lines(text: &str) -> Vec<String> {
    let mut v: Vec<String> = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l).to_string()).collect();
    if v.last().is_some_and(|l| l.is_empty()) {
        v.pop();
    }
    v
}

/// `[\\]\s*#.*$` : a continuation backslash followed by a comment.
fn has_continued_comment(l: &str) -> bool {
    match l.find('#') {
        Some(p) => l[..p].trim_end().ends_with('\\'),
        None => false,
    }
}

/// Remove `\s*#.*$`.
fn strip_comment(l: &str) -> String {
    match l.find('#') {
        Some(p) => l[..p].trim_end().to_string(),
        None => l.to_string(),
    }
}

fn is_include(l: &str) -> bool {
    let t = l.trim_start();
    let t = t.strip_prefix('?').unwrap_or(t);
    t.starts_with("INCLUDE") && t[7..].starts_with(char::is_whitespace)
}

fn starts_section(l: &str) -> Option<String> {
    let t = l.trim_start();
    let rest = t.strip_prefix('?')?;
    if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case("SECTION") && rest[7..].starts_with(char::is_whitespace) {
        return Some(rest[7..].trim_start().to_string());
    }
    None
}

/// `^\s*\??(BEGIN\s+)PERL\s*;?` or `^\s*\??PERL\s*` (case-insensitive).
fn embedded_perl(l: &str) -> Option<bool> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"(?i)^\s*\??(BEGIN\s+)?PERL(\s|;|$)").expect("regex"));
    r.captures(l).map(|c| c.get(1).is_some())
}

/// Recognise `[?]BEGIN SHELL`, `?SHELL` and `SHELL <cmd>`; returns (multiline, rest).
fn embedded_shell(l: &str) -> Option<(bool, String)> {
    static R1: OnceLock<Regex> = OnceLock::new();
    static R2: OnceLock<Regex> = OnceLock::new();
    static R3: OnceLock<Regex> = OnceLock::new();
    let r1 = R1.get_or_init(|| Regex::new(r"(?i)^\s*\??BEGIN\s+SHELL\s*;?").expect("regex"));
    let r2 = R2.get_or_init(|| Regex::new(r"(?i)^\s*\?SHELL\s*").expect("regex"));
    let r3 = R3.get_or_init(|| Regex::new(r"^\s*SHELL\s+").expect("regex"));
    if let Some(m) = r1.find(l) {
        return Some((true, l[m.end()..].to_string()));
    }
    if let Some(m) = r2.find(l) {
        return Some((false, l[m.end()..].to_string()));
    }
    if let Some(m) = r3.find(l) {
        return Some((false, l[m.end()..].to_string()));
    }
    None
}

/// `^\s*\??END(\s+SHELL)?\s*(?:;\s*)?$` -> remaining text (empty on a match).
fn end_shell(l: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"(?i)^\s*\??END(\s+SHELL)?\s*(?:;\s*)?$").expect("regex"));
    if r.is_match(l) {
        Some(String::new())
    } else {
        None
    }
}

/// `^(\$)?([a-zA-Z]\w*)$` or `^(@)(\d+|[a-zA-Z]\w*)`.
fn parse_set_var(v: &str) -> Option<(char, String)> {
    let (sigil, name) = if let Some(n) = v.strip_prefix('@') {
        ('@', n)
    } else if let Some(n) = v.strip_prefix('$') {
        ('$', n)
    } else {
        ('$', v)
    };
    // The '@' pattern is not anchored at the end: Perl's $2 is the leading
    // digits, or a letter followed by word characters; the rest is ignored.
    let digits = name.bytes().take_while(|c| c.is_ascii_digit()).count();
    let ok = if sigil == '@' {
        digits > 0 || name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    } else {
        name.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if !ok || name.is_empty() {
        return None;
    }
    let name: String = if sigil == '@' && digits > 0 {
        name[..digits].to_string()
    } else if sigil == '@' {
        name.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()
    } else {
        name.to_string()
    };
    Some((sigil, name))
}

#[cfg(test)]
mod tests {
    #[test]
    fn set_variable_names_follow_the_perl_patterns() {
        use super::parse_set_var;
        assert_eq!(parse_set_var("$abc"), Some(('$', "abc".to_string())));
        assert_eq!(parse_set_var("abc_1"), Some(('$', "abc_1".to_string())));
        assert_eq!(parse_set_var("1abc"), None);
        assert_eq!(parse_set_var("$a-b"), None);
        assert_eq!(parse_set_var("@abc"), Some(('@', "abc".to_string())));
        assert_eq!(parse_set_var("@a-b"), Some(('@', "a".to_string())));
        assert_eq!(parse_set_var("@12"), Some(('@', "12".to_string())));
        // /^(@)(\d+|[a-zA-Z]\w*)/ is not anchored at the end: $2 is "1"
        assert_eq!(parse_set_var("@1abc"), Some(('@', "1".to_string())));
        assert_eq!(parse_set_var("@-1"), None);
        assert_eq!(parse_set_var("@"), None);
    }

    use super::super::capabilities::Capabilities;
    use super::super::conf::Conf;
    use super::super::vars::{ActParams, Variables};
    use super::*;
    use crate::family::Family;
    use crate::system::FakeSystem;

    struct Fixture {
        vars: Variables,
        act: ActParams,
        conf: Conf,
        caps: Capabilities,
        diag: Diag,
        sys: FakeSystem,
        path: ConfigPath,
    }

    impl Fixture {
        fn new() -> Fixture {
            let mut w = Vec::new();
            Fixture {
                vars: Variables::new(),
                act: ActParams::new(),
                conf: Conf::for_tests(Family::Ipv4),
                caps: Capabilities::parse("COMMENTS=Yes\nCT_TARGET=Yes\nKERNELVERSION=61212\nCAPVERSION=50207\n", "t", &mut w).unwrap(),
                diag: Diag::buffered(1),
                sys: FakeSystem::new(),
                path: ConfigPath::default(),
            }
        }

        fn read_all(&mut self, rd: &mut Reader, options: u32) -> Result<Vec<String>> {
            let mut out = Vec::new();
            loop {
                let mut env = ReadEnv {
                    ex: ExpandEnv { family: Family::Ipv4, vars: &mut self.vars, act: &mut self.act, conf: &self.conf, caps: &self.caps },
                    diag: &mut self.diag,
                    sys: &self.sys,
                    config_path: &self.path,
                };
                match rd.read(&mut env, options)? {
                    Some(Item::Line(l)) => out.push(l.text),
                    Some(Item::Section(s)) => out.push(format!("SECTION:{}", s)),
                    Some(Item::Builtin(n)) => out.push(format!("BUILTIN:{}", n)),
                    None => return Ok(out),
                }
            }
        }
    }

    fn lines(text: &str, options: u32) -> Result<Vec<String>> {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", text, 2, true);
        f.read_all(&mut rd, options)
    }

    const NORMAL: u32 = opt::STRIP_COMMENTS | opt::SUPPRESS_WHITESPACE | opt::CHECK_GUNK | opt::EXPAND_VARIABLES;

    #[test]
    fn comments_and_blank_lines() {
        let r = lines("# c\n\na b  # trailing\n   \nc d\n", NORMAL).unwrap();
        assert_eq!(r, ["a b", "c d"]);
    }

    #[test]
    fn plain_read_keeps_everything() {
        let r = lines("# c\n\na b\n", opt::PLAIN_READ).unwrap();
        assert_eq!(r, ["# c", "", "a b"]);
    }

    #[test]
    fn continuation_lines() {
        let r = lines("a b \\\n c d\ne\n", NORMAL).unwrap();
        assert_eq!(r, ["a b  c d", "e"]);
        // a comment after the backslash is removed
        let r = lines("a \\ # note\nb\n", NORMAL).unwrap();
        assert_eq!(r, ["a b"]);
    }

    #[test]
    fn config_continuation_strips_leading_blanks() {
        let r = lines("a,\n   b,\n   c\n", NORMAL | opt::CONFIG_CONTINUATION).unwrap();
        // without a backslash lines are separate records
        assert_eq!(r, ["a,", "   b,", "   c"]);
        let r = lines("a,\\\n   b\n", NORMAL | opt::CONFIG_CONTINUATION).unwrap();
        assert_eq!(r, ["a,b"]);
    }

    #[test]
    fn if_else_endif() {
        let r = lines("?if 1\na\n?else\nb\n?endif\n?if 0\nc\n?elsif 1\nd\n?else\ne\n?endif\nf\n", NORMAL).unwrap();
        assert_eq!(r, ["a", "d", "f"]);
    }

    #[test]
    fn nested_ifs_and_omission() {
        let r = lines("?if 0\n?if 1\nx\n?else\ny\n?endif\n?endif\nz\n", NORMAL).unwrap();
        assert_eq!(r, ["z"]);
        let r = lines("?if 1\n?if 0\nx\n?elsif 1\ny\n?elsif 1\nw\n?endif\n?endif\n", NORMAL).unwrap();
        assert_eq!(r, ["y"]);
    }

    #[test]
    fn unmatched_directives_report_kind_and_line() {
        for (text, line) in [("a\n?else\n", 2), ("?endif\n", 1), ("a\nb\n?elsif 1\n", 3)] {
            let e = lines(text, NORMAL).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Preprocessor), "{}", text);
            assert_eq!(e.location().map(|l| l.line), Some(line), "{}", text);
        }
        let e = lines("?if 1\na\n", NORMAL).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Preprocessor));
        assert!(e.to_string().contains("?ENDIF"));
        let e = lines("?if\n", NORMAL).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Preprocessor));
    }

    #[test]
    fn set_reset_and_variables() {
        let r = lines("?set X 'abc'\nvalue $X\n?reset X\nafter $X\n", NORMAL).unwrap();
        assert_eq!(r, ["value abc", "after "]);
        let r = lines("?set N 40 + 2\n$N\n", NORMAL).unwrap();
        assert_eq!(r, ["42"]);
    }

    #[test]
    fn reset_of_unknown_variable_warns() {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", "?reset NOPE\n", 2, true);
        f.read_all(&mut rd, NORMAL).unwrap();
        assert_eq!(f.diag.warnings.len(), 1);
    }

    #[test]
    fn error_directive() {
        let e = lines("a\n?error bad thing $X\n", NORMAL).unwrap_err();
        assert_eq!(e.location().map(|l| l.line), Some(2));
        assert!(e.to_string().contains("bad thing"));
        // not executed when omitted
        assert!(lines("?if 0\n?error no\n?endif\nok\n", NORMAL).is_ok());
    }

    #[test]
    fn warning_and_info() {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", "?warning careful\n?info fyi\n", 2, true);
        f.read_all(&mut rd, NORMAL).unwrap();
        assert_eq!(f.diag.warnings.len(), 1);
        assert!(f.diag.captured().contains("INFO"));
    }

    #[test]
    fn format_directive_limits() {
        let r = lines("?format 2\na\n", NORMAL).unwrap();
        assert_eq!(r, ["a"]);
        assert!(lines("?format 3\n", NORMAL).is_err());
        assert!(lines("?format x\n", NORMAL).is_err());
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", "a\n", 1, true);
        assert!(f.read_all(&mut rd, NORMAL).is_ok());
        let mut rd = Reader::new();
        rd.open_text("test", "?format 2\n", 1, true);
        assert_eq!(f.read_all(&mut rd, NORMAL).unwrap_err().kind(), Some(ErrorKind::Preprocessor));
    }

    #[test]
    fn comment_directive() {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", "?comment Web access\na\n", 2, true);
        f.read_all(&mut rd, NORMAL).unwrap();
        // comment is cleared when the file is closed
        assert_eq!(rd.comment, "");
        let mut rd = Reader::new();
        rd.open_text("test", "?comment x\n", 2, false);
        assert!(f.read_all(&mut rd, NORMAL).is_err());
        // the comment is visible while reading
        let mut rd = Reader::new();
        rd.open_text("test", "?comment Web access\na\n", 2, true);
        let mut env = ReadEnv {
            ex: ExpandEnv { family: Family::Ipv4, vars: &mut f.vars, act: &mut f.act, conf: &f.conf, caps: &f.caps },
            diag: &mut f.diag,
            sys: &f.sys,
            config_path: &f.path,
        };
        rd.read(&mut env, NORMAL).unwrap();
        assert_eq!(rd.comment, "Web access");
    }

    #[test]
    fn sections() {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.section_allowed = true;
        rd.open_text("test", "?SECTION NEW\na\n", 2, true);
        assert_eq!(f.read_all(&mut rd, NORMAL | opt::DO_SECTION).unwrap(), ["SECTION:NEW", "a"]);
        let mut rd = Reader::new();
        rd.open_text("test", "?SECTION NEW\n", 2, true);
        assert!(f.read_all(&mut rd, NORMAL | opt::DO_SECTION).is_err());
        let mut rd = Reader::new();
        rd.section_allowed = true;
        rd.open_text("test", "?SECTION bad name!\n", 2, true);
        assert!(f.read_all(&mut rd, NORMAL | opt::DO_SECTION).is_err());
    }

    #[test]
    fn gunk_is_rejected() {
        let e = lines("a\u{e9}b\n", NORMAL).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Syntax));
    }

    #[test]
    fn embedded_perl_is_dropped() {
        for text in ["?BEGIN PERL\n1;\n?END PERL\n", "BEGIN PERL\nx\n", "?PERL print 1\n", "PERL foo\n"] {
            let e = lines(text, NORMAL | opt::EMBEDDED_ENABLED).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Dropped), "{}", text);
            assert!(e.to_string().contains("Perl"));
        }
        // not recognised unless embedded scripts are enabled
        assert!(lines("PERLZONE x\n", NORMAL).is_ok());
    }

    #[test]
    fn embedded_shell_runs_and_feeds_lines() {
        let mut f = Fixture::new();
        f.sys.shell.insert("echo hello world".into(), crate::system::CmdOutput { status: 0, stdout: "hello world\n".into(), stderr: String::new() });
        let mut rd = Reader::new();
        rd.open_text("test", "before\nSHELL echo hello world\nafter\n", 2, true);
        let r = f.read_all(&mut rd, NORMAL | opt::EMBEDDED_ENABLED).unwrap();
        assert_eq!(r, ["before", "hello world", "after"]);
        let mut f2 = Fixture::new();
        f2.sys.shell.insert("echo a\necho b\n".into(), crate::system::CmdOutput { status: 0, stdout: "a\nb\n".into(), stderr: String::new() });
        let mut rd = Reader::new();
        rd.open_text("test", "?BEGIN SHELL\necho a\necho b\n?END SHELL\nz\n", 2, true);
        assert_eq!(f2.read_all(&mut rd, NORMAL | opt::EMBEDDED_ENABLED).unwrap(), ["a", "b", "z"]);
        // failure
        let mut f3 = Fixture::new();
        f3.sys.shell.insert("false".into(), crate::system::CmdOutput { status: 1, stdout: String::new(), stderr: String::new() });
        let mut rd = Reader::new();
        rd.open_text("test", "SHELL false\n", 2, true);
        assert!(f3.read_all(&mut rd, NORMAL | opt::EMBEDDED_ENABLED).is_err());
        let mut rd = Reader::new();
        rd.open_text("test", "?BEGIN SHELL\necho a\n", 2, true);
        assert!(f3.read_all(&mut rd, NORMAL | opt::EMBEDDED_ENABLED).is_err());
    }

    #[test]
    fn include_files_and_location_tracking() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main"), "a\nINCLUDE inc\nb\n").unwrap();
        std::fs::write(dir.path().join("inc"), "x\n# c\ny\n?error from include\n").unwrap();
        let mut f = Fixture::new();
        f.path = ConfigPath::parse(&dir.path().to_string_lossy(), None, false);
        let mut rd = Reader::new();
        assert!(rd.open_file(&f.path.clone(), "main", 1, false, false, 1).unwrap());
        let e = f.read_all(&mut rd, NORMAL | opt::DO_INCLUDE).unwrap_err();
        let loc = e.location().unwrap();
        assert!(loc.file.ends_with("inc"));
        assert_eq!(loc.line, 4);
        assert_eq!(loc.stack.len(), 1);
        assert!(loc.stack[0].0.ends_with("main"));
        assert_eq!(loc.stack[0].1, 2);
    }

    #[test]
    fn include_order_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main"), "a\nINCLUDE inc\nb\n").unwrap();
        std::fs::write(dir.path().join("inc"), "x\ny\n").unwrap();
        let mut f = Fixture::new();
        f.path = ConfigPath::parse(&dir.path().to_string_lossy(), None, false);
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "main", 1, false, false, 1).unwrap();
        assert_eq!(f.read_all(&mut rd, NORMAL | opt::DO_INCLUDE).unwrap(), ["a", "x", "y", "b"]);
        // missing include
        std::fs::write(dir.path().join("bad"), "INCLUDE nothere\n").unwrap();
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "bad", 1, false, false, 1).unwrap();
        assert_eq!(f.read_all(&mut rd, NORMAL | opt::DO_INCLUDE).unwrap_err().kind(), Some(ErrorKind::File));
        // directory include
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("dir"), "INCLUDE sub\n").unwrap();
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "dir", 1, false, false, 1).unwrap();
        assert!(f.read_all(&mut rd, NORMAL | opt::DO_INCLUDE).is_err());
        // bad syntax
        std::fs::write(dir.path().join("syn"), "INCLUDE a b\n").unwrap();
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "syn", 1, false, false, 1).unwrap();
        assert_eq!(f.read_all(&mut rd, NORMAL | opt::DO_INCLUDE).unwrap_err().kind(), Some(ErrorKind::Syntax));
    }

    #[test]
    fn include_nesting_limit() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("loop"), "INCLUDE loop\n").unwrap();
        let mut f = Fixture::new();
        f.path = ConfigPath::parse(&dir.path().to_string_lossy(), None, false);
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "loop", 1, false, false, 1).unwrap();
        let e = f.read_all(&mut rd, NORMAL | opt::DO_INCLUDE).unwrap_err();
        assert!(e.to_string().contains("nested too deeply"));
    }

    #[test]
    fn config_path_order_and_chop() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        std::fs::write(a.path().join("f"), "from a\n").unwrap();
        std::fs::write(b.path().join("f"), "from b\n").unwrap();
        std::fs::write(b.path().join("g"), "only b\n").unwrap();
        let p = format!(":{}:{}", a.path().display(), b.path().display());
        let cp = ConfigPath::parse(&p, None, false);
        assert_eq!(cp.find_file("f"), a.path().join("f"));
        assert_eq!(cp.find_file("g"), b.path().join("g"));
        // non-root users skip the first (system) directory
        let cp = ConfigPath::parse(&p, None, true);
        assert_eq!(cp.find_file("f"), b.path().join("f"));
        // an explicit directory goes first
        let cp = ConfigPath::parse(&p, Some(Path::new("/cfg")), true);
        assert_eq!(cp.dirs[0], PathBuf::from("/cfg/"));
        // slashes in names bypass the search
        assert_eq!(cp.find_file("/abs/x"), PathBuf::from("/abs/x"));
        // missing files resolve into the first directory
        assert_eq!(cp.find_file("nope"), PathBuf::from("/cfg/nope"));
    }

    #[test]
    fn missing_or_empty_file_is_not_opened() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("empty"), "").unwrap();
        let cp = ConfigPath::parse(&dir.path().to_string_lossy(), None, false);
        let mut rd = Reader::new();
        assert!(!rd.open_file(&cp, "empty", 1, false, false, 1).unwrap());
        assert!(!rd.open_file(&cp, "missing", 1, false, false, 1).unwrap());
        assert!(!rd.is_open());
    }

    #[test]
    fn first_entry_message_on_first_nonblank_line() {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", "# only comments\n", 1, false);
        rd.first_entry("Processing x...");
        f.read_all(&mut rd, NORMAL).unwrap();
        assert_eq!(f.diag.captured(), "");
        let mut rd = Reader::new();
        rd.open_text("test", "a\n", 1, false);
        rd.first_entry("Processing x...");
        f.read_all(&mut rd, NORMAL).unwrap();
        assert_eq!(f.diag.captured(), "Processing x...\n");
    }

    #[test]
    fn action_parameters_in_directives() {
        let mut f = Fixture::new();
        f.act.active = true;
        f.act.action = "Foo".into();
        f.act.set("chain", "Foo");
        f.act.set("1", "audit");
        let mut rd = Reader::new();
        rd.open_text("test", "?if @1 eq 'audit'\nyes @1\n?else\nno\n?endif\n?if passed(@2)\nbad\n?endif\n?set @x 5\nv @x\n", 2, true);
        assert_eq!(f.read_all(&mut rd, NORMAL).unwrap(), ["yes audit", "v 5"]);
        assert!(f.act.modified);
    }

    #[test]
    fn require_directive() {
        let mut f = Fixture::new();
        f.act.active = true;
        f.act.action = "Foo".into();
        f.act.set("chain", "Foo");
        f.act.call_file = "rules".into();
        f.act.call_line = 12;
        let mut rd = Reader::new();
        rd.open_text("test", "?require COMMENTS\nok\n", 2, true);
        assert_eq!(f.read_all(&mut rd, NORMAL).unwrap(), ["ok"]);
        let mut rd = Reader::new();
        rd.open_text("test", "?require ADDRTYPE\nok\n", 2, true);
        let e = f.read_all(&mut rd, NORMAL).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Capability));
        assert_eq!(e.location().map(|l| l.line), Some(12));
        let mut g = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", "?require COMMENTS\n", 2, true);
        assert!(g.read_all(&mut rd, NORMAL).is_err());
    }
}
