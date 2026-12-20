// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Configuration file reader and preprocessor: continuation lines, comments,
//! INCLUDE, `?IF/?ELSIF/?ELSE/?ENDIF`, `?SET/?RESET`, `?FORMAT`, `?COMMENT`,
//! `?ERROR/?WARNING/?INFO`, `?REQUIRE`, `?SECTION` and embedded shell.
//! Embedded Perl is not supported (a `Dropped` error).

use super::capabilities::Cap;
use super::vars::{evaluate_expression, expand_variables, ExpandEnv};
use crate::diag::{Diag, Error, ErrorKind, Frame, FrameKind, Location, Result};
use crate::system::System;
use regex_lite::Regex;
use std::path::{Path, PathBuf};

bitflags::bitflags! {
    /// What `Reader::read` does to a line (Perl: Config.pm `read_a_line`
    /// options). `PLAIN_READ` is none of them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ReadOpts: u32 {
        const EMBEDDED_ENABLED = 1;
        const EXPAND_VARIABLES = 2;
        const STRIP_COMMENTS = 4;
        const SUPPRESS_WHITESPACE = 8;
        const CHECK_GUNK = 16;
        const CONFIG_CONTINUATION = 32;
        const DO_INCLUDE = 64;
        const DO_SECTION = 128;
        const NORMAL_READ = 255;
    }
}

impl ReadOpts {
    pub const PLAIN_READ: ReadOpts = ReadOpts::empty();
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

/// The message for `?BUILTIN` in any file but an action file.
pub const BUILTIN_ONLY_IN_ACTIONS: &str = "?BUILTIN is only allowed in action files";

impl Item {
    /// The line of an item read from a file that is not an action file,
    /// such as `shorewallng.conf`, `zones` or a macro. `?BUILTIN` is refused,
    /// at `at` (its line).
    ///
    /// Use it only for files read without sections: `?SECTION` reaches the
    /// caller only while [`Reader::section_allowed`] is set (the rules and
    /// accounting files, which handle every kind of item themselves);
    /// anywhere else the reader refuses it.
    pub fn into_line(self, at: Option<&Location>) -> Result<Line> {
        match self {
            Item::Line(l) => Ok(l),
            Item::Builtin(_) => Err(Error::config(ErrorKind::Rejected, BUILTIN_ONLY_IN_ACTIONS, at.cloned())),
            // invariant: see above; the file's own loop handles sections
            Item::Section(name) => unreachable!("?SECTION {} in a file without sections", name),
        }
    }
}

#[derive(Debug, Clone)]
struct Source {
    name: String,
    lines: Vec<String>,
    /// index of the next line to read
    next: usize,
    /// physical line number of the last line read
    number: u32,
    /// first physical line of the last logical line handed back
    line_start: u32,
    /// `@ifstack` depth when the file was opened
    if_base: usize,
}

/// A file opened by [`Reader::push_open`] for a macro or an action.
#[derive(Debug, Clone)]
struct Open {
    /// What opened the file.
    kind: FrameKind,
    /// The include stack it interrupted, the calling file last.
    includes: Vec<Saved>,
    /// [`Reader::section_allowed`] of the calling file: a macro or an
    /// action file has no sections (Perl clears the section function).
    section_allowed: bool,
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
    static_re!(r"(?i)^\s*\?(?:IF|ELSE|ELSIF|ENDIF|SET|RESET|FORMAT|COMMENT|ERROR|WARNING|INFO|REQUIRE)")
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
    static_re!(r"(?i)^\s*\?(IF\s+|ELSE|ELSIF\s+|ENDIF|SET\s+|RESET\s+|FORMAT\s+|COMMENT\s*|ERROR\s+|WARNING\s+|INFO\s+|WARNING!\s+|INFO!\s+|REQUIRE\s+)(.*)$")
}

/// The file reader and preprocessor state.
#[derive(Debug, Default)]
pub struct Reader {
    cur: Option<Source>,
    includes: Vec<Saved>,
    /// For each `push_open`: what opened the file (a macro or an action)
    /// and the include stack it interrupted, the calling file last.
    opens: Vec<Open>,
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
    /// The open file may have `?SECTION` lines (the rules and accounting
    /// files, and the files they INCLUDE; not the macros and actions they
    /// use). Elsewhere `?SECTION` is an error.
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

    /// The location of the line last read, with the stack of INCLUDEs and
    /// macro and action uses that led to it. An INCLUDE frame names the
    /// INCLUDE line; a macro or action frame names the first line of the
    /// entry that uses it.
    // Perl: Config.pm::currentlineinfo
    pub fn location(&self) -> Option<Location> {
        let cur = self.cur.as_ref()?;
        let mut loc = Location::new(cur.name.clone(), cur.number.max(1));
        for Open { kind, includes: saved, .. } in self.opens.iter() {
            for (i, s) in saved.iter().enumerate() {
                if i + 1 == saved.len() {
                    let line = if s.src.line_start > 0 { s.src.line_start } else { s.src.number.max(1) };
                    loc.stack.push(Frame { kind: kind.clone(), file: s.src.name.clone(), line });
                } else {
                    loc.stack.push(Frame::include(s.src.name.clone(), s.src.number.max(1)));
                }
            }
        }
        for s in self.includes.iter() {
            loc.stack.push(Frame::include(s.src.name.clone(), s.src.number.max(1)));
        }
        Some(loc)
    }

    /// The location of the logical line last handed back by [`Reader::read`]
    /// (its first physical line), with the stack.
    pub fn line_location(&self) -> Option<Location> {
        let mut loc = self.location()?;
        if let Some(cur) = self.cur.as_ref().filter(|c| c.line_start > 0) {
            loc.line = cur.line_start;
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

    /// `file:line`, with the stack when `file` is the current file.
    fn at(&self, file: &str, line: u32) -> Location {
        let stack = self.location().filter(|l| l.file == file).map(|l| l.stack).unwrap_or_default();
        Location { file: file.to_string(), line, stack }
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
        self.cur = Some(Source { name: name.to_string(), lines: split_lines(text), next: 0, number: 0, line_start: 0, if_base: self.ifstack.len() });
    }

    fn do_open(&mut self, path: &Path) -> Result<()> {
        let bytes = std::fs::read(path).map_err(|e| Error::io(path.display().to_string(), e))?;
        let text = String::from_utf8_lossy(&bytes);
        self.cur = Some(Source { name: path.display().to_string(), lines: split_lines(&text), next: 0, number: 0, line_start: 0, if_base: self.ifstack.len() });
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

    /// Open a file while another one is being read (action files, macros),
    /// as every caller in Perl does: FORMAT 2 at most and by default,
    /// comments allowed. `kind` says what the entry being processed uses
    /// (for the locations).
    // Perl: Config.pm::push_open
    pub fn push_open(&mut self, kind: FrameKind, config_path: &ConfigPath, fname: &str, nocomment: bool) -> Result<bool> {
        self.push_include();
        let includes: Vec<Saved> = std::mem::take(&mut self.includes);
        let section_allowed = std::mem::take(&mut self.section_allowed);
        self.opens.push(Open { kind, includes, section_allowed });
        self.sr_comment = false;
        self.open_file(config_path, fname, 2, true, nocomment, 2)
    }

    // Perl: Config.pm::pop_open
    pub fn pop_open(&mut self) -> Result<()> {
        if let Some(o) = self.opens.pop() {
            self.includes = o.includes;
            self.section_allowed = o.section_allowed;
        } else {
            self.includes = Vec::new();
        }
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
    pub fn read(&mut self, env: &mut ReadEnv, options: ReadOpts) -> Result<Option<Item>> {
        'line: while self.cur.is_some() {
            let mut currentline = String::new();
            let mut linenumber: u32 = 0;
            loop {
                let (text, number) = {
                    // invariant: the outer loop runs only while a file is
                    // open, and nothing in this loop closes it (an INCLUDE
                    // or an embedded SHELL continues the outer loop)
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
                    self.set_line_start(number);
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
                if !currentline.is_empty() && options.contains(ReadOpts::CONFIG_CONTINUATION) && (currentline.ends_with(',') || currentline.ends_with(':')) {
                    l = l.trim_start().to_string();
                }
                if options.contains(ReadOpts::STRIP_COMMENTS) && l.ends_with(|c: char| c != '\\') && has_continued_comment(&l) {
                    l = strip_comment(&l);
                }
                currentline.push_str(&l);
                if currentline.ends_with('\\') {
                    currentline.pop();
                    continue;
                }

                if options.contains(ReadOpts::EMBEDDED_ENABLED) {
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

                if options.contains(ReadOpts::STRIP_COMMENTS) {
                    currentline = strip_comment(&currentline);
                }
                if options.contains(ReadOpts::SUPPRESS_WHITESPACE) {
                    if currentline.trim().is_empty() {
                        continue 'line;
                    }
                    currentline = currentline.trim_end().to_string();
                }
                self.handle_first_entry(env);
                let raw = currentline.clone();
                if options.contains(ReadOpts::EXPAND_VARIABLES) {
                    let loc = self.location().unwrap_or_default();
                    currentline = expand_variables(&currentline, &mut env.ex, &Location { line: linenumber, ..loc })?;
                }

                if options.contains(ReadOpts::DO_INCLUDE) && is_include(&currentline) {
                    self.include(env, &currentline)?;
                    continue 'line;
                } else if options.contains(ReadOpts::DO_SECTION) && starts_section(&currentline).is_some() {
                    let name = starts_section(&currentline).unwrap_or_default();
                    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                        return Err(self.err(ErrorKind::Syntax, format!("invalid SECTION name ({})", name)));
                    }
                    if !self.section_allowed {
                        return Err(self.err(ErrorKind::Syntax, "this file does not allow ?SECTION"));
                    }
                    self.set_line_start(linenumber);
                    return Ok(Some(Item::Section(name)));
                } else {
                    if !options.is_empty() && !currentline.chars().all(|c| c.is_whitespace() || (' '..='~').contains(&c)) {
                        return Err(self.err(ErrorKind::Syntax, "non-ASCII characters in file"));
                    }
                    let file = self.cur.as_ref().map(|c| c.name.clone()).unwrap_or_default();
                    self.set_line_start(linenumber);
                    return Ok(Some(Item::Line(Line { text: currentline, raw, number: linenumber, file })));
                }
            }
            // end of this file
            self.close_file()?;
        }
        Ok(None)
    }

    fn set_line_start(&mut self, line: u32) {
        if let Some(c) = self.cur.as_mut() {
            c.line_start = line;
        }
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
                    // invariant: called from read() while a file is open;
                    // the file is replaced only after this loop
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
        // the compiled script cannot record what the code read
        env.ex.vars.environment().note_shell();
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
            line_start: 0,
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

        match keyword.as_str() {
            "IF" | "ELSIF" | "ELSE" | "ENDIF" => self.conditional_directive(env, &keyword, &expression, file, lineno)?,
            "SET" => {
                if !self.omitting {
                    self.set_directive(env, &expression, file, lineno)?;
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
                    self.reset_directive(env, &expression, file, lineno)?;
                }
            }
            "COMMENT" => {
                if !self.omitting {
                    self.comment_directive(env, line, file, lineno)?;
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
                    self.message_directive(env, &keyword, &expression, file, lineno)?;
                }
            }
            "REQUIRE" => {
                if !self.omitting {
                    self.require_directive(env, &expression, file, lineno)?;
                }
            }
            "BUILTIN" => unreachable!("handled by the action reader"),
            other => return Err(derr(format!("invalid compiler directive ({})", other))),
        }
        Ok(())
    }

    /// `?IF`, `?ELSIF`, `?ELSE` and `?ENDIF`.
    fn conditional_directive(&mut self, env: &mut ReadEnv, keyword: &str, expression: &str, file: &str, lineno: u32) -> Result<()> {
        let derr = |msg: String| Self::err_at(ErrorKind::Preprocessor, msg, file, lineno);
        let (last_keyword, prior_omit, included, last_line) = match self.ifstack.last() {
            Some(e) => (e.keyword, e.prior_omit, e.included, e.line),
            None => ("", false, false, 0),
        };
        let base = self.cur.as_ref().map(|c| c.if_base).unwrap_or(0);
        let in_if = self.ifstack.len() > base && last_keyword.contains("IF");

        match keyword {
            "IF" => {
                if expression.is_empty() {
                    return Err(derr("missing IF expression".into()));
                }
                let next_omitting = self.omitting || !self.eval(env, expression, file, lineno, false)?.truthy();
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
                    self.omitting = prior_omit || !self.eval(env, expression, file, lineno, false)?.truthy();
                    inc = !self.omitting;
                } else {
                    self.omitting = true;
                }
                // invariant: in_if implies a non-empty ifstack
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
                // invariant: in_if implies a non-empty ifstack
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
            _ => unreachable!("not a conditional directive"),
        }
        Ok(())
    }

    /// `?SET`, outside an omitted block.
    fn set_directive(&mut self, env: &mut ReadEnv, expression: &str, file: &str, lineno: u32) -> Result<()> {
        let derr = |msg: String| Self::err_at(ErrorKind::Preprocessor, msg, file, lineno);
        if expression.is_empty() {
            return Err(derr("missing SET variable".into()));
        }
        let (var, expr) = match expression.split_once(char::is_whitespace) {
            Some((v, e)) => (v.to_string(), e.trim_start().to_string()),
            None => (expression.to_string(), String::new()),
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
        Ok(())
    }

    /// `?RESET`, outside an omitted block.
    fn reset_directive(&mut self, env: &mut ReadEnv, expression: &str, file: &str, lineno: u32) -> Result<()> {
        let derr = |msg: String| Self::err_at(ErrorKind::Preprocessor, msg, file, lineno);
        let base = self.cur.as_ref().map(|c| c.if_base).unwrap_or(0);
        let var = expression.to_string();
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
                env.diag.warning(Some(&self.at(file, lineno)), &format!("Shorewall variable {} does not exist", name));
            }
        } else if !env.ex.vars.remove(&name) {
            env.diag.warning(Some(&self.at(file, lineno)), &format!("Shell variable {} does not exist", name));
        }
        Ok(())
    }

    /// `?COMMENT`, outside an omitted block.
    fn comment_directive(&mut self, env: &mut ReadEnv, line: &str, file: &str, lineno: u32) -> Result<()> {
        let derr = |msg: String| Self::err_at(ErrorKind::Preprocessor, msg, file, lineno);
        if self.comments_allowed {
            if !self.nocomment {
                if env.ex.caps.preprocessor_value(Cap::Comments)?.is_some() {
                    let c = line.trim_start();
                    let c = c[1..].trim_start_matches(|ch: char| ch.is_ascii_alphabetic()).trim().to_string();
                    self.comment = c;
                    self.sr_comment = false;
                } else if !self.warned_comments {
                    self.warned_comments = true;
                    env.diag.warning(Some(&self.at(file, lineno)), "COMMENTs ignored -- require comment support in iptables/Netfilter");
                }
            }
        } else {
            return Err(derr("?COMMENT is not allowed in this file".into()));
        }
        Ok(())
    }

    /// `?WARNING`, `?INFO`, `?WARNING!` and `?INFO!`, outside an omitted
    /// block.
    fn message_directive(&mut self, env: &mut ReadEnv, keyword: &str, expression: &str, file: &str, lineno: u32) -> Result<()> {
        let verbose = env.ex.conf.verbose_messages();
        let located = if keyword.ends_with('!') { !verbose } else { verbose };
        let msg = self.eval(env, expression, file, lineno, true)?.to_str();
        let loc = if located {
            if env.ex.act.active {
                Some(Location::new(env.ex.act.call_file.clone(), env.ex.act.call_line))
            } else {
                Some(self.at(file, lineno))
            }
        } else {
            None
        };
        if keyword.starts_with("WARNING") {
            env.diag.warning(loc.as_ref(), &msg);
        } else {
            env.diag.info(loc.as_ref(), &msg);
        }
        Ok(())
    }

    /// `?REQUIRE`, outside an omitted block.
    fn require_directive(&mut self, env: &mut ReadEnv, expression: &str, file: &str, lineno: u32) -> Result<()> {
        let derr = |msg: String| Self::err_at(ErrorKind::Preprocessor, msg, file, lineno);
        if !env.ex.act.active {
            return Err(derr("?REQUIRE may only be used within action files".into()));
        }
        let Some(cap) = Cap::from_name(expression) else {
            return Err(derr(format!("unknown capability ({})", expression)));
        };
        if env.ex.caps.preprocessor_value(cap)?.is_none() {
            let (f, l) = (env.ex.act.call_file.clone(), env.ex.act.call_line);
            return Err(Self::err_at(
                ErrorKind::Capability,
                format!("the {} action requires the {} capability", env.ex.act.action, cap.description()),
                &f,
                l,
            ));
        }
        Ok(())
    }

    /// Is the reader currently skipping lines (inside a false `?IF`)?
    pub fn omitting(&self) -> bool {
        self.omitting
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
    let r = static_re!(r"(?i)^\s*\??(BEGIN\s+)?PERL(\s|;|$)");
    r.captures(l).map(|c| c.get(1).is_some())
}

/// Recognise `[?]BEGIN SHELL`, `?SHELL` and `SHELL <cmd>`; returns (multiline, rest).
fn embedded_shell(l: &str) -> Option<(bool, String)> {
    let r1 = static_re!(r"(?i)^\s*\??BEGIN\s+SHELL\s*;?");
    let r2 = static_re!(r"(?i)^\s*\?SHELL\s*");
    let r3 = static_re!(r"^\s*SHELL\s+");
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
    let r = static_re!(r"(?i)^\s*\??END(\s+SHELL)?\s*(?:;\s*)?$");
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

        fn read(&mut self, rd: &mut Reader, options: ReadOpts) -> Result<Option<Item>> {
            let mut env = ReadEnv {
                ex: ExpandEnv { family: Family::Ipv4, vars: &mut self.vars, act: &mut self.act, conf: &self.conf, caps: &self.caps },
                diag: &mut self.diag,
                sys: &self.sys,
                config_path: &self.path,
            };
            rd.read(&mut env, options)
        }

        fn read_all(&mut self, rd: &mut Reader, options: ReadOpts) -> Result<Vec<String>> {
            let mut out = Vec::new();
            loop {
                match self.read(rd, options)? {
                    Some(Item::Line(l)) => out.push(l.text),
                    Some(Item::Section(s)) => out.push(format!("SECTION:{}", s)),
                    Some(Item::Builtin(n)) => out.push(format!("BUILTIN:{}", n)),
                    None => return Ok(out),
                }
            }
        }
    }

    fn lines(text: &str, options: ReadOpts) -> Result<Vec<String>> {
        let mut f = Fixture::new();
        let mut rd = Reader::new();
        rd.open_text("test", text, 2, true);
        f.read_all(&mut rd, options)
    }

    const NORMAL: ReadOpts = ReadOpts::STRIP_COMMENTS.union(ReadOpts::SUPPRESS_WHITESPACE).union(ReadOpts::CHECK_GUNK).union(ReadOpts::EXPAND_VARIABLES);

    #[test]
    fn comments_and_blank_lines() {
        let r = lines("# c\n\na b  # trailing\n   \nc d\n", NORMAL).unwrap();
        assert_eq!(r, ["a b", "c d"]);
    }

    #[test]
    fn plain_read_keeps_everything() {
        let r = lines("# c\n\na b\n", ReadOpts::PLAIN_READ).unwrap();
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
        let r = lines("a,\n   b,\n   c\n", NORMAL | ReadOpts::CONFIG_CONTINUATION).unwrap();
        // without a backslash lines are separate records
        assert_eq!(r, ["a,", "   b,", "   c"]);
        let r = lines("a,\\\n   b\n", NORMAL | ReadOpts::CONFIG_CONTINUATION).unwrap();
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
        let r = lines("?set X 'abc'\nvalue $X\n?reset X\n?if ! $X\nafter\n?endif\n", NORMAL).unwrap();
        assert_eq!(r, ["value abc", "after"]);
        // once reset, the variable is undefined (IGNOREUNKNOWNVARIABLES=No)
        let e = lines("?set X 'abc'\n?reset X\nafter $X\n", NORMAL).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Undefined));
        assert_eq!(e.location().map(|l| l.line), Some(3));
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
        assert_eq!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_SECTION).unwrap(), ["SECTION:NEW", "a"]);
        let mut rd = Reader::new();
        rd.open_text("test", "?SECTION NEW\n", 2, true);
        assert!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_SECTION).is_err());
        let mut rd = Reader::new();
        rd.section_allowed = true;
        rd.open_text("test", "?SECTION bad name!\n", 2, true);
        assert!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_SECTION).is_err());
    }

    #[test]
    fn gunk_is_rejected() {
        let e = lines("a\u{e9}b\n", NORMAL).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Syntax));
    }

    #[test]
    fn embedded_perl_is_dropped() {
        for text in ["?BEGIN PERL\n1;\n?END PERL\n", "BEGIN PERL\nx\n", "?PERL print 1\n", "PERL foo\n"] {
            let e = lines(text, NORMAL | ReadOpts::EMBEDDED_ENABLED).unwrap_err();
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
        let r = f.read_all(&mut rd, NORMAL | ReadOpts::EMBEDDED_ENABLED).unwrap();
        assert_eq!(r, ["before", "hello world", "after"]);
        let mut f2 = Fixture::new();
        f2.sys.shell.insert("echo a\necho b\n".into(), crate::system::CmdOutput { status: 0, stdout: "a\nb\n".into(), stderr: String::new() });
        let mut rd = Reader::new();
        rd.open_text("test", "?BEGIN SHELL\necho a\necho b\n?END SHELL\nz\n", 2, true);
        assert_eq!(f2.read_all(&mut rd, NORMAL | ReadOpts::EMBEDDED_ENABLED).unwrap(), ["a", "b", "z"]);
        // failure
        let mut f3 = Fixture::new();
        f3.sys.shell.insert("false".into(), crate::system::CmdOutput { status: 1, stdout: String::new(), stderr: String::new() });
        let mut rd = Reader::new();
        rd.open_text("test", "SHELL false\n", 2, true);
        assert!(f3.read_all(&mut rd, NORMAL | ReadOpts::EMBEDDED_ENABLED).is_err());
        let mut rd = Reader::new();
        rd.open_text("test", "?BEGIN SHELL\necho a\n", 2, true);
        assert!(f3.read_all(&mut rd, NORMAL | ReadOpts::EMBEDDED_ENABLED).is_err());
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
        let e = f.read_all(&mut rd, NORMAL | ReadOpts::DO_INCLUDE).unwrap_err();
        let loc = e.location().unwrap();
        assert!(loc.file.ends_with("inc"));
        assert_eq!(loc.line, 4);
        assert_eq!(loc.stack.len(), 1);
        assert!(loc.stack[0].file.ends_with("main"));
        assert_eq!(loc.stack[0].line, 2);
        assert_eq!(loc.stack[0].kind, FrameKind::Include);
    }

    /// A file opened for a macro (or action) records the entry that uses
    /// it (its first line), under the INCLUDEs that led to that entry; the
    /// INCLUDEs inside the macro come last.
    #[test]
    fn push_open_frames_name_the_entry_that_uses_the_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main"), "a\nINCLUDE inc\n").unwrap();
        std::fs::write(dir.path().join("inc"), "x\ny \\\n  z\n").unwrap();
        std::fs::write(dir.path().join("macro.M"), "m1\nINCLUDE minc\n").unwrap();
        std::fs::write(dir.path().join("minc"), "i1\n").unwrap();
        let mut f = Fixture::new();
        let path = ConfigPath::parse(&dir.path().to_string_lossy(), None, false);
        f.path = path.clone();
        let mut rd = Reader::new();
        assert!(rd.open_file(&path, "main", 1, false, false, 1).unwrap());
        let mut next = |rd: &mut Reader| match f.read(rd, NORMAL | ReadOpts::DO_INCLUDE).unwrap() {
            Some(Item::Line(l)) => l.text,
            other => panic!("{:?}", other),
        };
        assert_eq!(next(&mut rd), "a");
        assert_eq!(next(&mut rd), "x");
        assert!(next(&mut rd).starts_with('y'));
        assert!(rd.push_open(FrameKind::Macro("M".into()), &path, "macro.M", false).unwrap());
        assert_eq!(next(&mut rd), "m1");
        assert_eq!(next(&mut rd), "i1");
        let loc = rd.line_location().unwrap();
        let shown = loc.to_string().replace(&format!("{}/", dir.path().display()), "");
        assert_eq!(shown, "minc:1 (included from macro.M:2) (macro M used at inc:2) (included from main:2)");
        rd.pop_include().unwrap();
        rd.pop_open().unwrap();
        // back in the caller, at the line that used the macro
        assert_eq!(rd.line_location().unwrap().line, 2);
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
        assert_eq!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_INCLUDE).unwrap(), ["a", "x", "y", "b"]);
        // missing include
        std::fs::write(dir.path().join("bad"), "INCLUDE nothere\n").unwrap();
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "bad", 1, false, false, 1).unwrap();
        assert_eq!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_INCLUDE).unwrap_err().kind(), Some(ErrorKind::File));
        // directory include
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("dir"), "INCLUDE sub\n").unwrap();
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "dir", 1, false, false, 1).unwrap();
        assert!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_INCLUDE).is_err());
        // bad syntax
        std::fs::write(dir.path().join("syn"), "INCLUDE a b\n").unwrap();
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "syn", 1, false, false, 1).unwrap();
        assert_eq!(f.read_all(&mut rd, NORMAL | ReadOpts::DO_INCLUDE).unwrap_err().kind(), Some(ErrorKind::Syntax));
    }

    #[test]
    fn include_nesting_limit() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("loop"), "INCLUDE loop\n").unwrap();
        let mut f = Fixture::new();
        f.path = ConfigPath::parse(&dir.path().to_string_lossy(), None, false);
        let mut rd = Reader::new();
        rd.open_file(&f.path.clone(), "loop", 1, false, false, 1).unwrap();
        let e = f.read_all(&mut rd, NORMAL | ReadOpts::DO_INCLUDE).unwrap_err();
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

    /// The preprocessor's capability tests (`__NAME`, `__{NAME}`, `$NAME`,
    /// `?REQUIRE`) answer the capability with the iptables back end, and the
    /// feature of the nftables writer with the nftables back end: here a
    /// host without iptables' address types, CT target and audit target,
    /// whose nft has fib but no connlimit. A capability the nftables writer
    /// does not write answers itself with either.
    #[test]
    fn capability_tests_answer_the_feature_of_the_back_end() {
        let text = "?if __ADDRTYPE\naddrtype\n?endif\n?if $CT_TARGET\nct\n?endif\n?if __{CONNLIMIT_MATCH}\nconnlimit\n?endif\n\
                    ?if __CONDITION_MATCH\ncondition\n?endif\n?if __KERNELVERSION == 61212\nkernel\n?endif\n?if __NFT_FIB\nfib\n?endif\n";
        let caps = "ADDRTYPE=\nCT_TARGET=\nAUDIT_TARGET=\nCONNLIMIT_MATCH=Yes\nCONDITION_MATCH=Yes\nNFT_AVAILABLE=Yes\nNFT_FIB=Yes\nNFT_CONNLIMIT=\n\
                    KERNELVERSION=61212\nCAPVERSION=50207\n";
        for nftables in [false, true] {
            let mut f = Fixture::new();
            f.caps = Capabilities::parse(caps, "t", &mut Vec::new()).unwrap();
            f.caps.set_nftables_writer(nftables);
            f.act.active = true;
            f.act.action = "Foo".into();
            f.act.set("chain", "Foo");
            let mut rd = Reader::new();
            rd.open_text("test", text, 2, true);
            let expected: &[&str] = if nftables { &["addrtype", "ct", "condition", "kernel", "fib"] } else { &["connlimit", "condition", "kernel", "fib"] };
            assert_eq!(f.read_all(&mut rd, NORMAL).unwrap(), expected, "nftables {}", nftables);
            let mut rd = Reader::new();
            rd.open_text("test", "?require AUDIT_TARGET\nok\n", 2, true);
            assert_eq!(f.read_all(&mut rd, NORMAL).is_ok(), nftables, "nftables {}", nftables);
            // `show capabilities` and the compiler's own checks still see the capability
            assert!(!f.caps.have(Cap::Addrtype) && f.caps.have(Cap::ConnlimitMatch));
        }
    }
}
