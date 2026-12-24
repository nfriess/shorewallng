// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The script writer: `emit`, `emit_unindented`, `push_indent` and friends,
//! plus `copy` and `copy_runtime_file` for the runtime library files.

use crate::config::reader::BUILTIN_ONLY_IN_ACTIONS;
use crate::diag::{Error, ErrorKind, Frame, Location, Result};
use std::rc::Rc;

/// A line of the script that was copied from a file (a user exit, an
/// INCLUDEd file, lib.private or lib.common): used to say where a shell
/// syntax error in the script comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// The line of the writer's text (from 1).
    pub line: usize,
    pub file: Rc<str>,
    /// The line of `file` (from 1).
    pub file_line: usize,
}

/// Output buffer with the script's indentation and blank-line rules.
#[derive(Debug, Default)]
pub struct Writer {
    pub out: String,
    indent1: String,
    indent2: String,
    last_blank: bool,
    /// The copied lines, in order.
    pub origins: Vec<Origin>,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    /// The number of complete lines written so far.
    fn lines(&self) -> usize {
        self.out.bytes().filter(|b| *b == b'\n').count()
    }

    /// Append one copied line, recording where it came from.
    fn push_copied(&mut self, line: &str, file: &Rc<str>, file_line: usize, next: &mut usize) {
        self.out.push_str(line);
        self.out.push('\n');
        self.origins.push(Origin { line: *next, file: file.clone(), file_line });
        *next += 1;
    }

    fn indent(&self) -> String {
        format!("{}{}", self.indent1, self.indent2)
    }

    pub fn push_indent(&mut self) {
        if !self.indent2.is_empty() {
            self.indent2.clear();
            self.indent1.push('\t');
        } else {
            self.indent2 = "    ".into();
        }
    }

    pub fn pop_indent(&mut self) {
        if !self.indent2.is_empty() {
            self.indent2.clear();
        } else {
            self.indent1.pop();
            self.indent2 = "    ".into();
        }
    }

    /// Write one string with the current indentation. Replaces runs of eight
    /// spaces with a tab and suppresses consecutive blank lines.
    pub fn emit(&mut self, s: &str) {
        if s.trim().is_empty() {
            if !self.last_blank {
                self.out.push('\n');
            }
            self.last_blank = true;
            return;
        }
        let mut line = s;
        if self.last_blank {
            if let Some(r) = line.strip_prefix('\n') {
                line = r;
            }
        }
        let ind = self.indent();
        let mut text = String::new();
        if ind.is_empty() {
            text.push_str(line);
        } else {
            // `s/^/$indent/gm`: every line start except one after a final newline
            let mut at_start = true;
            let n = line.len();
            for (i, ch) in line.char_indices() {
                if at_start {
                    text.push_str(&ind);
                    at_start = false;
                }
                text.push(ch);
                if ch == '\n' && i + 1 < n {
                    at_start = true;
                }
            }
        }
        let text = text.replace("        ", "\t");
        // `s/[ \t]+\n/\n/gm`
        let mut stripped = String::with_capacity(text.len());
        for (i, l) in text.split('\n').enumerate() {
            if i > 0 {
                stripped.push('\n');
            }
            stripped.push_str(l);
        }
        let mut final_text = String::with_capacity(stripped.len());
        let parts: Vec<&str> = stripped.split('\n').collect();
        for (i, p) in parts.iter().enumerate() {
            if i + 1 < parts.len() {
                final_text.push_str(p.trim_end_matches([' ', '\t']));
                final_text.push('\n');
            } else {
                final_text.push_str(p);
            }
        }
        self.out.push_str(&final_text);
        self.out.push('\n');
        self.last_blank = final_text.ends_with('\n');
    }

    /// Write `s` (a command that contains a quoted value) after the current
    /// indentation, and nothing else: unlike `emit`, the text itself is not
    /// indented after a newline, its spaces are not turned into tabs and
    /// trailing blanks are kept, so a quoted value stays exactly as it was.
    /// For a one-line `s` without runs of eight spaces the result is the
    /// same as `emit`'s.
    pub fn emit_literal(&mut self, s: &str) {
        let ind = self.indent().replace("        ", "\t");
        self.out.push_str(&ind);
        self.out.push_str(s);
        self.out.push('\n');
        self.last_blank = false;
    }

    pub fn emit_all(&mut self, lines: &[&str]) {
        for l in lines {
            self.emit(l);
        }
    }

    /// Write a line with no indentation (does not touch the blank-line state).
    pub fn emit_unindented(&mut self, s: &str) {
        self.out.push_str(s);
        self.out.push('\n');
    }

    /// A `progress_message2` command surrounded by blank lines.
    pub fn save_progress_message(&mut self, msg: &str) {
        self.emit(&format!("\nprogress_message2 {}\n", msg));
    }

    /// Copy a runtime file, evaluating `?if __IPV4 / ?else / ?endif`.
    pub fn copy(&mut self, text: &str, ipv4: bool) -> Result<()> {
        let mut dir = Directives::new(ipv4);
        for line in text.lines() {
            if line.trim_start().starts_with('?') {
                dir.process(line, None)?;
                continue;
            }
            if dir.omitting() {
                continue;
            }
            if line.trim().is_empty() {
                if !self.last_blank {
                    self.out.push('\n');
                }
                self.last_blank = true;
            } else {
                self.out.push_str(line);
                self.out.push('\n');
                self.last_blank = false;
            }
        }
        dir.finish()
    }

    /// Copy a runtime file, replacing its leading comments with a short banner.
    pub fn copy_runtime_file(&mut self, text: &str, name: &str, ipv4: bool) -> Result<()> {
        let file: Rc<str> = Rc::from(name);
        let mut lines = text.lines().enumerate();
        let mut first = None;
        for (i, l) in lines.by_ref() {
            if !l.starts_with('#') {
                first = Some((i + 1, l));
                break;
            }
        }
        let Some((first_line, first)) = first else { return Ok(()) };
        self.emit("################################################################################\n#   Functions imported from NAME\n################################################################################\n".replace("NAME", name).as_str());
        if !first.trim().is_empty() {
            self.emit(first);
            self.origins.push(Origin { line: self.lines(), file: file.clone(), file_line: first_line });
        }
        let mut next = self.lines() + 1;
        let mut dir = Directives::new(ipv4);
        for (i, line) in lines {
            if line.trim_start().starts_with('?') {
                dir.process(line, Some(Location::new(name, i as u32 + 1)))?;
                continue;
            }
            if dir.omitting() {
                continue;
            }
            if line.trim().is_empty() {
                if !self.last_blank {
                    self.out.push('\n');
                    next += 1;
                }
                self.last_blank = true;
            } else {
                self.push_copied(line, &file, i + 1, &mut next);
                self.last_blank = false;
            }
        }
        dir.finish()?;
        if !self.last_blank {
            self.out.push('\n');
        }
        self.emit("################################################################################");
        self.emit(&format!("#   End of imports from {}", name));
        self.emit("################################################################################");
        Ok(())
    }
}

impl Writer {
    /// Copy a user exit (extension script) into the script with the current
    /// indentation. Here-documents and continuation lines are copied unchanged.
    /// Returns true if the file contains anything other than blank lines and comments.
    /// Only `?if __IPV4`/`__IPV6` conditionals are supported. `INCLUDE` finds nothing.
    #[cfg(test)]
    pub fn copy_user_exit(&mut self, text: &str, name: &str, ipv4: bool) -> Result<bool> {
        self.copy_user_exit_with(text, name, ipv4, &|f| Err(Error::config(ErrorKind::File, format!("INCLUDE file {} not found", f), None)))
    }

    /// Copy a user exit (extension script) into the script, with `INCLUDE
    /// file` resolved by `include` (which returns the file's path and text,
    /// or None when it is empty). `name` is the path of the file that `text`
    /// was read from. Errors name the file and line (and the INCLUDE lines
    /// that led there).
    /// Only `?if __IPV4`/`__IPV6` conditionals are supported.
    pub fn copy_user_exit_with(&mut self, text: &str, name: &str, ipv4: bool, include: &Include<'_>) -> Result<bool> {
        let next = self.lines() + 1;
        let mut st = CopyState { result: false, do_indent: true, here_doc: String::new(), dir: Directives::new(ipv4), next };
        self.copy_user_exit_inner(text, &Rc::from(name), &mut st, include, &[])?;
        st.dir.finish()?;
        self.last_blank = false;
        Ok(st.result)
    }

    /// `stack`: the INCLUDE lines that led to `file`, outermost first.
    fn copy_user_exit_inner(&mut self, text: &str, file: &Rc<str>, st: &mut CopyState, include: &Include<'_>, stack: &[Frame]) -> Result<()> {
        let CopyState { result, do_indent, here_doc, dir, next } = st;
        let indent = !self.indent1.is_empty() || !self.indent2.is_empty();
        let at = |i: usize| Location { file: file.to_string(), line: i as u32 + 1, stack: stack.to_vec() };
        for (i, raw) in text.lines().enumerate() {
            let mut line = raw.to_string();
            if line.trim_start().starts_with('?') {
                dir.process(&line, Some(at(i)))?;
                continue;
            }
            if dir.omitting() {
                continue;
            }
            // `/^${here_documents}\s*$/`: the end of a here-document, or a blank line
            if line.starts_with(here_doc.as_str()) && line[here_doc.len()..].trim().is_empty() {
                let end = here_doc.clone();
                self.push_copied(&end, file, i + 1, next);
                *do_indent = true;
                here_doc.clear();
                continue;
            }
            if *do_indent {
                if let Some(p) = line.find("<<") {
                    let after = line[p + 2..].trim_start();
                    let word: String = after.chars().take_while(|c| *c != ' ').collect();
                    if !word.is_empty() {
                        *here_doc = word;
                        line = self.indent_line(&line);
                        *do_indent = false;
                        self.push_copied(&line, file, i + 1, next);
                        *result = true;
                        continue;
                    }
                }
                let t = line.trim_start();
                if t.starts_with("INCLUDE") && !t[7..].starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                    let parts: Vec<&str> = t.split_whitespace().collect();
                    if parts.len() != 2 {
                        return Err(Error::config(ErrorKind::Syntax, "Invalid INCLUDE command", Some(at(i))));
                    }
                    if stack.len() >= 20 {
                        return Err(Error::config(ErrorKind::Syntax, "INCLUDEs nested too deeply", Some(at(i))));
                    }
                    if let Some((path, inc)) = include(parts[1]).map_err(|e| e.locate(Some(&at(i))))? {
                        let mut sub = CopyState {
                            result: *result,
                            do_indent: *do_indent,
                            here_doc: std::mem::take(here_doc),
                            dir: std::mem::replace(dir, Directives::new(true)),
                            next: *next,
                        };
                        let mut inner = stack.to_vec();
                        inner.push(Frame::include(file.to_string(), i as u32 + 1));
                        self.copy_user_exit_inner(&inc, &Rc::from(path.as_str()), &mut sub, include, &inner)?;
                        *result = sub.result;
                        *do_indent = sub.do_indent;
                        *here_doc = sub.here_doc;
                        *dir = sub.dir;
                        *next = sub.next;
                    }
                    continue;
                }
                if indent {
                    line = self.indent_line(&line);
                }
            }
            self.push_copied(&line, file, i + 1, next);
            *do_indent = here_doc.is_empty() && !line.ends_with('\\');
            let t = line.trim_start();
            if !(t.is_empty() || t.starts_with('#')) {
                *result = true;
            }
        }
        Ok(())
    }

    /// `s/^(\s*)/$indent1$1$indent2/; s/        /\t/ if $indent2`
    fn indent_line(&self, line: &str) -> String {
        let ws = line.len() - line.trim_start().len();
        let mut l = format!("{}{}{}{}", self.indent1, &line[..ws], self.indent2, &line[ws..]);
        if !self.indent2.is_empty() {
            l = l.replacen("        ", "\t", 1);
        }
        l
    }
}

/// Resolves `INCLUDE name` in a user exit: the file's path and text, or None
/// when it is empty.
pub type Include<'a> = dyn Fn(&str) -> Result<Option<(String, String)>> + 'a;

struct CopyState {
    result: bool,
    do_indent: bool,
    here_doc: String,
    dir: Directives,
    /// The script line the next copied line becomes.
    next: usize,
}

/// Minimal evaluator for the `?if __IPV4` conditionals of the runtime files.
struct Directives {
    ipv4: bool,
    /// (omitting before the `?if`, condition value, seen `?else`, where the
    /// `?if` is)
    stack: Vec<(bool, bool, bool, Option<Location>)>,
    omit: bool,
}

impl Directives {
    fn new(ipv4: bool) -> Directives {
        Directives { ipv4, stack: Vec::new(), omit: false }
    }

    fn omitting(&self) -> bool {
        self.omit
    }

    /// A directive this evaluator does not implement.
    fn unsupported(what: String, at: Option<Location>) -> Error {
        let hint = "only ?if __IPV4, ?if __IPV6, ?else and ?endif are".to_string();
        Error::Unsupported { feature: what, hint, location: at }
    }

    /// A misplaced or missing `?else` / `?endif`.
    fn err(msg: &str, at: Option<Location>) -> Error {
        Error::config(ErrorKind::Preprocessor, msg, at)
    }

    /// Process the directive `line`, which is at `at`.
    fn process(&mut self, line: &str, at: Option<Location>) -> Result<()> {
        let t = line.trim_start().trim_start_matches('?');
        let word: String = t.chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_lowercase();
        let rest = t[word.len()..].trim();
        match word.as_str() {
            "if" => {
                let cond = match rest.split('#').next().unwrap_or("").trim() {
                    "__IPV4" => self.ipv4,
                    "__IPV6" => !self.ipv4,
                    other => return Err(Self::unsupported(format!("?if {} in a copied file", other), at)),
                };
                self.stack.push((self.omit, cond, false, at));
                self.omit = self.omit || !cond;
            }
            "else" => {
                let Some(top) = self.stack.last_mut() else { return Err(Self::err("?else without ?if", at)) };
                if top.2 {
                    return Err(Self::err("duplicate ?else", at));
                }
                top.2 = true;
                self.omit = top.0 || top.1;
            }
            "endif" => {
                let Some(top) = self.stack.pop() else { return Err(Self::err("?endif without ?if", at)) };
                self.omit = top.0;
            }
            "builtin" => return Err(Error::config(ErrorKind::Rejected, BUILTIN_ONLY_IN_ACTIONS, at)),
            _ => {
                let name = t.split_whitespace().next().unwrap_or("");
                return Err(Self::unsupported(format!("?{} in a copied file", name), at));
            }
        }
        Ok(())
    }

    /// At the end of the copy: every `?if` has its `?endif`. The error is
    /// at the `?if`.
    fn finish(&self) -> Result<()> {
        match self.stack.last() {
            None => Ok(()),
            Some((.., at)) => Err(Self::err("missing ?endif to match this ?if", at.clone())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_suppresses_blank_runs_and_indents() {
        let mut w = Writer::new();
        w.emit("a");
        w.emit("");
        w.emit("  ");
        w.emit("b");
        assert_eq!(w.out, "a\n\nb\n");
        w.push_indent();
        w.emit("c");
        w.push_indent();
        w.emit("d");
        w.pop_indent();
        w.pop_indent();
        w.emit("e");
        assert_eq!(w.out, "a\n\nb\n    c\n\td\ne\n");
    }

    #[test]
    fn trailing_newline_makes_a_blank_line_that_is_not_repeated() {
        let mut w = Writer::new();
        w.emit("x\n");
        w.emit("\ny");
        assert_eq!(w.out, "x\n\ny\n");
        let mut w = Writer::new();
        w.push_indent();
        w.emit("\nprogress_message2 hi\n");
        assert_eq!(w.out, "\n    progress_message2 hi\n\n");
    }

    #[test]
    fn copy_handles_conditionals_and_blank_runs() {
        let mut w = Writer::new();
        w.copy("a\n\n\nb\n?if __IPV4\nfour\n?else\nsix\n?endif # x\nz\n", true).unwrap();
        assert_eq!(w.out, "a\n\nb\nfour\nz\n");
        let mut w = Writer::new();
        w.copy("?if __IPV4\nfour\n?else\nsix\n?endif\n", false).unwrap();
        assert_eq!(w.out, "six\n");
        assert!(Writer::new().copy("?if __IPV4\nx\n", true).is_err());
    }

    #[test]
    fn copy_user_exit_indents_and_keeps_here_documents() {
        let mut w = Writer::new();
        w.push_indent();
        let r = w.copy_user_exit("# comment\n\nreturn 0\ncat <<EOF\n  raw\nEOF\nx \\\n  y\n", "f", true).unwrap();
        assert!(r);
        assert_eq!(w.out, "    # comment\n\n    return 0\n    cat <<EOF\n  raw\nEOF\n    x \\\n  y\n");
        let mut w = Writer::new();
        assert!(!w.copy_user_exit("# only\n\n", "f", true).unwrap());
        assert!(Writer::new().copy_user_exit("INCLUDE foo\n", "f", true).is_err());
        let mut w = Writer::new();
        let inc = |f: &str| -> Result<Option<(String, String)>> { Ok(Some((format!("/d/{}", f), format!("echo {}\n", f)))) };
        assert!(w.copy_user_exit_with("a\nINCLUDE inc\nb\n", "/d/exit", true, &inc).unwrap());
        assert_eq!(w.out, "a\necho inc\nb\n");
        // blanks before INCLUDE and between its words are allowed
        for text in ["  INCLUDE inc\n", "INCLUDE  inc\n", "\tINCLUDE\tinc \n"] {
            let mut w = Writer::new();
            assert!(w.copy_user_exit_with(text, "f", true, &inc).unwrap(), "{:?}", text);
            assert_eq!(w.out, "echo inc\n", "{:?}", text);
        }
        assert!(Writer::new().copy_user_exit_with("  INCLUDE\n", "f", true, &inc).is_err());
    }

    /// Errors in a copied file name its line, and the INCLUDE lines that
    /// led there; a directive that is not evaluated is `Unsupported`, a
    /// misplaced one a preprocessor error, and `?BUILTIN` is refused.
    #[test]
    fn copy_errors_are_located() {
        use crate::diag::ErrorKind;
        let inc = |f: &str| -> Result<Option<(String, String)>> {
            Ok(Some((format!("/d/{}", f), if f == "inner" { "x\n?endif\n".to_string() } else { "y\nINCLUDE inner\n".to_string() })))
        };
        let e = Writer::new().copy_user_exit_with("a\nINCLUDE outer\n", "/d/exit", true, &inc).unwrap_err();
        assert_eq!(e.to_string(), "/d/inner:2 (included from /d/outer:2) (included from /d/exit:2): ?endif without ?if");
        assert_eq!(e.kind(), Some(ErrorKind::Preprocessor));
        let e = Writer::new().copy_user_exit_with("a\n?SET X 1\n", "/d/exit", true, &inc).unwrap_err();
        assert_eq!(e.to_string(), "/d/exit:2: ?SET in a copied file is not supported yet (only ?if __IPV4, ?if __IPV6, ?else and ?endif are)");
        assert_eq!(e.kind(), Some(ErrorKind::Unsupported));
        let e = Writer::new().copy_user_exit_with("a\n?BUILTIN Limit\n", "/d/exit", true, &inc).unwrap_err();
        assert_eq!(e.to_string(), "/d/exit:2: ?BUILTIN is only allowed in action files");
        assert_eq!(e.kind(), Some(ErrorKind::Rejected));
        let e = Writer::new().copy_user_exit_with("?if __IPV4\n?if $X\n", "/d/exit", true, &inc).unwrap_err();
        assert_eq!(e.to_string(), "/d/exit:2: ?if $X in a copied file is not supported yet (only ?if __IPV4, ?if __IPV6, ?else and ?endif are)");
        let e = Writer::new().copy_runtime_file("# c\nf() {\n?if __IPV6\n}\n", "/d/lib.private", true).unwrap_err();
        assert_eq!(e.to_string(), "/d/lib.private:3: missing ?endif to match this ?if");
        let e = Writer::new().copy_user_exit("a\n INCLUDE x y\n", "/d/exit", true).unwrap_err();
        assert_eq!(e.to_string(), "/d/exit:2: Invalid INCLUDE command");
        let e = Writer::new().copy_user_exit("INCLUDE nosuch\n", "/d/exit", true).unwrap_err();
        assert_eq!(e.to_string(), "/d/exit:1: INCLUDE file nosuch not found");
    }

    fn origins(w: &Writer) -> Vec<(usize, String, usize)> {
        w.origins.iter().map(|o| (o.line, o.file.to_string(), o.file_line)).collect()
    }

    /// Each copied line records its file and line, through INCLUDE, `?if`
    /// and an `append` to another writer.
    #[test]
    fn emit_literal_keeps_the_text() {
        let mut w = Writer::new();
        w.push_indent();
        w.push_indent();
        w.push_indent();
        w.emit_literal("X='a        b \n  c'");
        assert_eq!(w.out, "\t    X='a        b \n  c'\n");
        let mut a = Writer::new();
        a.push_indent();
        a.emit("\n");
        a.emit_literal("Y=1");
        let mut b = Writer::new();
        b.push_indent();
        b.emit("\n");
        b.emit("Y=1");
        assert_eq!(a.out, b.out);
    }

    #[test]
    fn copied_lines_record_their_origin() {
        let mut w = Writer::new();
        w.emit("start() {");
        let inc = |f: &str| -> Result<Option<(String, String)>> { Ok(Some((format!("/d/{}", f), "one\ntwo\n".to_string()))) };
        w.copy_user_exit_with("a\n?if __IPV6\nsix\n?endif\nINCLUDE inc\ncat <<EOF\nx\nEOF\n", "/d/exit", true, &inc).unwrap();
        assert_eq!(w.out, "start() {\na\none\ntwo\ncat <<EOF\nx\nEOF\n");
        let exit = |l, f: &str, n| (l, f.to_string(), n);
        let expect = vec![exit(2, "/d/exit", 1), exit(3, "/d/inc", 1), exit(4, "/d/inc", 2), exit(5, "/d/exit", 6), exit(6, "/d/exit", 7), exit(7, "/d/exit", 8)];
        assert_eq!(origins(&w), expect);
        // copy_runtime_file counts the dropped header comments and the collapsed blank lines
        let mut w = Writer::new();
        w.copy_runtime_file("# c\nfirst\n\n\nthird\n", "/d/lib", true).unwrap();
        let lines: Vec<&str> = w.out.lines().collect();
        for (line, file, n) in origins(&w) {
            assert_eq!(file, "/d/lib");
            assert_eq!(lines[line - 1], ["# c", "first", "", "", "third"][n - 1]);
        }
        assert_eq!(w.origins.len(), 2);
    }

    #[test]
    fn copy_runtime_file_drops_header_comments() {
        let mut w = Writer::new();
        w.copy_runtime_file("# c1\n# c2\nfoo() {\n  true\n}\n", "/x/lib", true).unwrap();
        assert!(w.out.starts_with("####"));
        assert!(w.out.contains("#   Functions imported from /x/lib\n"));
        assert!(!w.out.contains("c1"));
        assert!(w.out.contains("foo() {\n  true\n}\n"));
        assert!(w.out.trim_end().ends_with("####"));
    }
}
