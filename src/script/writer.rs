// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The script writer: Perl's `emit`, `emit_unindented`, `push_indent` and friends,
//! plus `copy` and `copy2` for the runtime library files (Config.pm).

use crate::diag::{Error, Result};

/// Output buffer with Shorewall's indentation and blank-line rules.
#[derive(Debug, Default)]
pub struct Writer {
    pub out: String,
    indent1: String,
    indent2: String,
    last_blank: bool,
}

impl Writer {
    pub fn new() -> Writer {
        Writer::default()
    }

    /// Append text produced by another (fresh) writer as if it had been
    /// emitted here: a leading newline is dropped when this writer has just
    /// written a blank line, as `emit` would have done.
    pub fn append(&mut self, other: &Writer) {
        if other.out.is_empty() {
            return;
        }
        let text = if self.last_blank { other.out.strip_prefix('\n').unwrap_or(&other.out) } else { &other.out };
        self.out.push_str(text);
        self.last_blank = other.last_blank || (self.last_blank && text.is_empty());
    }

    fn indent(&self) -> String {
        format!("{}{}", self.indent1, self.indent2)
    }

    // Perl: Config.pm::push_indent
    pub fn push_indent(&mut self) {
        if !self.indent2.is_empty() {
            self.indent2.clear();
            self.indent1.push('\t');
        } else {
            self.indent2 = "    ".into();
        }
    }

    // Perl: Config.pm::pop_indent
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
    // Perl: Config.pm::emit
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

    pub fn emit_all(&mut self, lines: &[&str]) {
        for l in lines {
            self.emit(l);
        }
    }

    /// Write a line with no indentation (does not touch the blank-line state).
    // Perl: Config.pm::emit_unindented
    pub fn emit_unindented(&mut self, s: &str) {
        self.out.push_str(s);
        self.out.push('\n');
    }

    /// A `progress_message2` command surrounded by blank lines.
    // Perl: Config.pm::save_progress_message
    pub fn save_progress_message(&mut self, msg: &str) {
        self.emit(&format!("\nprogress_message2 {}\n", msg));
    }

    /// Copy a runtime file, evaluating `?if __IPV4 / ?else / ?endif`.
    // Perl: Config.pm::copy
    pub fn copy(&mut self, text: &str, ipv4: bool) -> Result<()> {
        let mut dir = Directives::new(ipv4);
        for line in text.lines() {
            if line.trim_start().starts_with('?') {
                dir.process(line)?;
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
    // Perl: Config.pm::copy2
    pub fn copy2(&mut self, text: &str, name: &str, ipv4: bool) -> Result<()> {
        let mut lines = text.lines();
        let mut first = None;
        for l in lines.by_ref() {
            if !l.starts_with('#') {
                first = Some(l);
                break;
            }
        }
        let Some(first) = first else { return Ok(()) };
        self.emit("################################################################################\n#   Functions imported from NAME\n################################################################################\n".replace("NAME", name).as_str());
        if !first.trim().is_empty() {
            self.emit(first);
        }
        let mut dir = Directives::new(ipv4);
        for line in lines {
            if line.trim_start().starts_with('?') {
                dir.process(line)?;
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
    /// Only `?if __IPV4`/`__IPV6` conditionals are supported (the Perl compiler
    /// accepted any preprocessor directive), and `INCLUDE` is not.
    // Perl: Config.pm::copy1
    pub fn copy1(&mut self, text: &str, ipv4: bool) -> Result<bool> {
        self.copy1_with(text, ipv4, &|_| Err(Error::unsupported("INCLUDE in this file")))
    }

    /// `copy1` with `INCLUDE file` resolved by `include` (which returns the
    /// file's text, or None when it is empty).
    pub fn copy1_with(&mut self, text: &str, ipv4: bool, include: &dyn Fn(&str) -> Result<Option<String>>) -> Result<bool> {
        let mut st = CopyState { result: false, do_indent: true, here_doc: String::new(), dir: Directives::new(ipv4) };
        self.copy1_inner(text, &mut st, include, 0)?;
        st.dir.finish()?;
        self.last_blank = false;
        Ok(st.result)
    }

    fn copy1_inner(&mut self, text: &str, st: &mut CopyState, include: &dyn Fn(&str) -> Result<Option<String>>, depth: usize) -> Result<()> {
        let CopyState { result, do_indent, here_doc, dir } = st;
        let indent = !self.indent1.is_empty() || !self.indent2.is_empty();
        for raw in text.lines() {
            let mut line = raw.to_string();
            if line.trim_start().starts_with('?') {
                dir.process(&line)?;
                continue;
            }
            if dir.omitting() {
                continue;
            }
            // `/^${here_documents}\s*$/`: the end of a here-document, or a blank line
            if line.starts_with(here_doc.as_str()) && line[here_doc.len()..].trim().is_empty() {
                self.out.push_str(here_doc);
                self.out.push('\n');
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
                        self.out.push_str(&line);
                        self.out.push('\n');
                        *result = true;
                        continue;
                    }
                }
                let t = line.trim_start();
                if t.starts_with("INCLUDE") && !t[7..].starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                    // Perl splits on single spaces, so leading blanks make the command invalid
                    let mut parts: Vec<&str> = line.split(' ').collect();
                    while parts.last() == Some(&"") {
                        parts.pop();
                    }
                    if parts.len() != 2 {
                        return Err(Error::config(crate::diag::ErrorKind::Syntax, "Invalid INCLUDE command", None));
                    }
                    if depth >= 20 {
                        return Err(Error::config(crate::diag::ErrorKind::Syntax, "INCLUDEs nested too deeply", None));
                    }
                    if let Some(inc) = include(parts[1])? {
                        let mut sub = CopyState { result: *result, do_indent: *do_indent, here_doc: std::mem::take(here_doc), dir: std::mem::replace(dir, Directives::new(true)) };
                        self.copy1_inner(&inc, &mut sub, include, depth + 1)?;
                        *result = sub.result;
                        *do_indent = sub.do_indent;
                        *here_doc = sub.here_doc;
                        *dir = sub.dir;
                    }
                    continue;
                }
                if indent {
                    line = self.indent_line(&line);
                }
            }
            self.out.push_str(&line);
            self.out.push('\n');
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

struct CopyState {
    result: bool,
    do_indent: bool,
    here_doc: String,
    dir: Directives,
}

/// Minimal evaluator for the `?if __IPV4` conditionals of the runtime files.
struct Directives {
    ipv4: bool,
    /// (omitting before the `?if`, condition value, seen `?else`)
    stack: Vec<(bool, bool, bool)>,
    omit: bool,
}

impl Directives {
    fn new(ipv4: bool) -> Directives {
        Directives { ipv4, stack: Vec::new(), omit: false }
    }

    fn omitting(&self) -> bool {
        self.omit
    }

    fn err(msg: &str) -> Error {
        Error::unsupported(format!("runtime file directive: {}", msg))
    }

    fn process(&mut self, line: &str) -> Result<()> {
        let t = line.trim_start().trim_start_matches('?');
        let word: String = t.chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_lowercase();
        let rest = t[word.len()..].trim();
        match word.as_str() {
            "if" => {
                let cond = match rest.split('#').next().unwrap_or("").trim() {
                    "__IPV4" => self.ipv4,
                    "__IPV6" => !self.ipv4,
                    other => return Err(Self::err(other)),
                };
                self.stack.push((self.omit, cond, false));
                self.omit = self.omit || !cond;
            }
            "else" => {
                let Some(top) = self.stack.last_mut() else { return Err(Self::err("?else without ?if")) };
                if top.2 {
                    return Err(Self::err("duplicate ?else"));
                }
                top.2 = true;
                self.omit = top.0 || top.1;
            }
            "endif" => {
                let Some(top) = self.stack.pop() else { return Err(Self::err("?endif without ?if")) };
                self.omit = top.0;
            }
            other => return Err(Self::err(other)),
        }
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        if self.stack.is_empty() {
            Ok(())
        } else {
            Err(Self::err("missing ?endif"))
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
    fn copy1_indents_and_keeps_here_documents() {
        let mut w = Writer::new();
        w.push_indent();
        let r = w.copy1("# comment\n\nreturn 0\ncat <<EOF\n  raw\nEOF\nx \\\n  y\n", true).unwrap();
        assert!(r);
        assert_eq!(w.out, "    # comment\n\n    return 0\n    cat <<EOF\n  raw\nEOF\n    x \\\n  y\n");
        let mut w = Writer::new();
        assert!(!w.copy1("# only\n\n", true).unwrap());
        assert!(Writer::new().copy1("INCLUDE foo\n", true).is_err());
        let mut w = Writer::new();
        let inc = |f: &str| -> Result<Option<String>> { Ok(Some(format!("echo {}\n", f))) };
        assert!(w.copy1_with("a\nINCLUDE inc\nb\n", true, &inc).unwrap());
        assert_eq!(w.out, "a\necho inc\nb\n");
        assert!(Writer::new().copy1_with("  INCLUDE inc\n", true, &inc).is_err());
    }

    #[test]
    fn copy2_drops_header_comments() {
        let mut w = Writer::new();
        w.copy2("# c1\n# c2\nfoo() {\n  true\n}\n", "/x/lib", true).unwrap();
        assert!(w.out.starts_with("####"));
        assert!(w.out.contains("#   Functions imported from /x/lib\n"));
        assert!(!w.out.contains("c1"));
        assert!(w.out.contains("foo() {\n  true\n}\n"));
        assert!(w.out.trim_end().ends_with("####"));
    }
}
