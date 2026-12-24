// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Expression language for `?IF`, `?ELSIF` and `?SET`. It replaces
//! a small Pratt parser.
//!
//! The input is the expression text *after* variable substitution, so strings
//! are already quoted. Supported: numbers (decimal, hex), single- and
//! double-quoted strings, `passed(x)` / `passed x`, `! not && || and or`,
//! `== != < > <= >= eq ne lt gt le ge`, `=~ !~` with `/re/i`, `+ - * / % .`,
//! `?:` and parentheses. A value is true unless it is empty, `0` or the number 0.

use regex_lite::RegexBuilder;

/// A value: a string or a number, each converted to the other as needed.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    Num(f64),
}

impl Val {
    pub fn truthy(&self) -> bool {
        match self {
            Val::Str(s) => !(s.is_empty() || s == "0"),
            Val::Num(n) => *n != 0.0,
        }
    }

    pub fn to_num(&self) -> f64 {
        match self {
            Val::Num(n) => *n,
            Val::Str(s) => str_to_num(s),
        }
    }

    pub fn to_str(&self) -> String {
        match self {
            Val::Str(s) => s.clone(),
            Val::Num(n) => num_to_string(*n),
        }
    }

    fn bool(b: bool) -> Val {
        if b {
            Val::Num(1.0)
        } else {
            Val::Str(String::new())
        }
    }
}

fn num_to_string(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{}", n)
    }
}

/// String to number conversion: the longest numeric prefix, else 0.
fn str_to_num(s: &str) -> f64 {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let ds = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i == ds {
        return 0.0;
    }
    t[..i].parse::<f64>().unwrap_or(0.0)
}

struct Parser<'a> {
    s: &'a [u8],
    src: &'a str,
    pos: usize,
}

type R<T> = Result<T, String>;

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.pos < self.s.len() && self.s[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    /// The character at byte offset `at` (always a character boundary: the
    /// lexer steps over whole characters, escaped ones included).
    fn char_at(&self, at: usize) -> Option<char> {
        self.src.get(at..).and_then(|s| s.chars().next())
    }

    fn starts(&self, t: &str) -> bool {
        self.src[self.pos..].starts_with(t)
    }

    /// Match a symbolic operator (not followed by a char that would make it longer).
    fn op(&mut self, t: &str, not_followed: &[u8]) -> bool {
        self.ws();
        if self.starts(t) {
            let next = self.s.get(self.pos + t.len()).copied();
            if let Some(n) = next {
                if not_followed.contains(&n) {
                    return false;
                }
            }
            self.pos += t.len();
            true
        } else {
            false
        }
    }

    /// Match a word operator on a word boundary.
    fn word(&mut self, w: &str) -> bool {
        self.ws();
        if self.starts(w) {
            let next = self.s.get(self.pos + w.len()).copied();
            if next.is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                return false;
            }
            self.pos += w.len();
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> R<Val> {
        let mut l = self.parse_and()?;
        while self.word("or") {
            let r = self.parse_and()?;
            l = if l.truthy() { l } else { r };
        }
        Ok(l)
    }

    fn parse_and(&mut self) -> R<Val> {
        let mut l = self.parse_not()?;
        while self.word("and") {
            let r = self.parse_not()?;
            l = if l.truthy() { r } else { l };
        }
        Ok(l)
    }

    fn parse_not(&mut self) -> R<Val> {
        if self.word("not") {
            let v = self.parse_not()?;
            return Ok(Val::bool(!v.truthy()));
        }
        self.parse_ternary()
    }

    fn parse_ternary(&mut self) -> R<Val> {
        let c = self.parse_oror()?;
        if self.op("?", &[]) {
            let a = self.parse_ternary()?;
            if !self.op(":", &[]) {
                return Err("expected ':' in conditional expression".into());
            }
            let b = self.parse_ternary()?;
            return Ok(if c.truthy() { a } else { b });
        }
        Ok(c)
    }

    fn parse_oror(&mut self) -> R<Val> {
        let mut l = self.parse_andand()?;
        while self.op("||", &[]) {
            let r = self.parse_andand()?;
            l = if l.truthy() { l } else { r };
        }
        Ok(l)
    }

    fn parse_andand(&mut self) -> R<Val> {
        let mut l = self.parse_equality()?;
        while self.op("&&", &[]) {
            let r = self.parse_equality()?;
            l = if l.truthy() { r } else { l };
        }
        Ok(l)
    }

    fn parse_equality(&mut self) -> R<Val> {
        let mut l = self.parse_relational()?;
        loop {
            if self.op("==", &[]) {
                let r = self.parse_relational()?;
                l = Val::bool(l.to_num() == r.to_num());
            } else if self.op("!=", &[]) {
                let r = self.parse_relational()?;
                l = Val::bool(l.to_num() != r.to_num());
            } else if self.word("eq") {
                let r = self.parse_relational()?;
                l = Val::bool(l.to_str() == r.to_str());
            } else if self.word("ne") {
                let r = self.parse_relational()?;
                l = Val::bool(l.to_str() != r.to_str());
            } else {
                return Ok(l);
            }
        }
    }

    fn parse_relational(&mut self) -> R<Val> {
        let mut l = self.parse_additive()?;
        loop {
            if self.op("<=", &[]) {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_num() <= r.to_num());
            } else if self.op(">=", &[]) {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_num() >= r.to_num());
            } else if self.op("<", b"<=") {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_num() < r.to_num());
            } else if self.op(">", b">=") {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_num() > r.to_num());
            } else if self.word("le") {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_str() <= r.to_str());
            } else if self.word("ge") {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_str() >= r.to_str());
            } else if self.word("lt") {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_str() < r.to_str());
            } else if self.word("gt") {
                let r = self.parse_additive()?;
                l = Val::bool(l.to_str() > r.to_str());
            } else {
                return Ok(l);
            }
        }
    }

    fn parse_additive(&mut self) -> R<Val> {
        let mut l = self.parse_mul()?;
        loop {
            if self.op("+", &[]) {
                let r = self.parse_mul()?;
                l = Val::Num(l.to_num() + r.to_num());
            } else if self.op("-", &[]) {
                let r = self.parse_mul()?;
                l = Val::Num(l.to_num() - r.to_num());
            } else if self.op(".", &[]) {
                let r = self.parse_mul()?;
                l = Val::Str(format!("{}{}", l.to_str(), r.to_str()));
            } else {
                return Ok(l);
            }
        }
    }

    fn parse_mul(&mut self) -> R<Val> {
        let mut l = self.parse_match()?;
        loop {
            if self.op("*", b"*") {
                let r = self.parse_match()?;
                l = Val::Num(l.to_num() * r.to_num());
            } else if self.op("/", &[]) {
                let r = self.parse_match()?;
                if r.to_num() == 0.0 {
                    return Err("Illegal division by zero".into());
                }
                l = Val::Num(l.to_num() / r.to_num());
            } else if self.op("%", &[]) {
                let r = self.parse_match()?;
                let (a, b) = (l.to_num().trunc() as i64, r.to_num().trunc() as i64);
                if b == 0 {
                    return Err("Illegal modulus zero".into());
                }
                l = Val::Num(a.rem_euclid(b) as f64);
            } else {
                return Ok(l);
            }
        }
    }

    fn parse_match(&mut self) -> R<Val> {
        let l = self.parse_unary()?;
        let neg = if self.op("=~", &[]) {
            false
        } else if self.op("!~", &[]) {
            true
        } else {
            return Ok(l);
        };
        let (re, flags) = self.regex_literal()?;
        let re = RegexBuilder::new(&re)
            .case_insensitive(flags.contains('i'))
            .build()
            .map_err(|e| format!("bad regular expression: {}", e))?;
        let m = re.is_match(&l.to_str());
        Ok(Val::bool(m != neg))
    }

    fn regex_literal(&mut self) -> R<(String, String)> {
        self.ws();
        if self.peek() != Some(b'/') {
            return Err("expected /regex/ after =~".into());
        }
        self.pos += 1;
        let mut re = String::new();
        loop {
            match self.peek() {
                None => return Err("unterminated regular expression".into()),
                Some(b'\\') => {
                    // the escape covers the whole next character
                    let n = self.char_at(self.pos + 1).ok_or_else(|| "unterminated regular expression".to_string())?;
                    match n {
                        '/' => re.push('/'),
                        // no non-ASCII character is special in a regex:
                        // escaped, it stands for itself
                        c if !c.is_ascii() => re.push(c),
                        c => {
                            re.push('\\');
                            re.push(c)
                        }
                    }
                    self.pos += 1 + n.len_utf8();
                }
                Some(b'/') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => {
                    let ch = self.char_at(self.pos).ok_or_else(|| "unterminated regular expression".to_string())?;
                    re.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        let mut flags = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphabetic() {
                flags.push(c as char);
                self.pos += 1;
            } else {
                break;
            }
        }
        if flags.chars().any(|c| c != 'i') {
            return Err(format!("unsupported regular expression flags ({})", flags));
        }
        Ok((re, flags))
    }

    fn parse_unary(&mut self) -> R<Val> {
        self.ws();
        if self.op("!", b"=~") {
            let v = self.parse_unary()?;
            return Ok(Val::bool(!v.truthy()));
        }
        if self.op("-", &[]) {
            let v = self.parse_unary()?;
            return Ok(Val::Num(-v.to_num()));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> R<Val> {
        self.ws();
        let c = self.peek().ok_or_else(|| "unexpected end of expression".to_string())?;
        match c {
            b'(' => {
                self.pos += 1;
                let v = self.parse_or()?;
                if !self.op(")", &[]) {
                    return Err("missing ')'".into());
                }
                Ok(v)
            }
            b'\'' | b'"' => self.string(c),
            b'0'..=b'9' => self.number(),
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                    self.pos += 1;
                }
                let word = &self.src[start..self.pos];
                if word == "passed" {
                    self.ws();
                    let v = if self.peek() == Some(b'(') {
                        self.pos += 1;
                        let v = self.parse_or()?;
                        if !self.op(")", &[]) {
                            return Err("missing ')' after passed(".into());
                        }
                        v
                    } else {
                        self.parse_unary()?
                    };
                    let s = v.to_str();
                    Ok(Val::bool(!s.is_empty() && s != "-"))
                } else {
                    Err(format!("unsupported term '{}'", word))
                }
            }
            other => Err(format!("unexpected character '{}'", other as char)),
        }
    }

    fn string(&mut self, q: u8) -> R<Val> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.peek() {
                None => return Err("unterminated string".into()),
                Some(c) if c == q => {
                    self.pos += 1;
                    return Ok(Val::Str(out));
                }
                Some(b'\\') => {
                    // the escape covers the whole next character
                    let n = self.char_at(self.pos + 1).ok_or_else(|| "unterminated string".to_string())?;
                    if n == q as char || n == '\\' {
                        out.push(n);
                    } else {
                        out.push('\\');
                        out.push(n);
                    }
                    self.pos += 1 + n.len_utf8();
                }
                Some(_) => {
                    let ch = self.char_at(self.pos).ok_or_else(|| "unterminated string".to_string())?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }

    fn number(&mut self) -> R<Val> {
        let start = self.pos;
        if self.starts("0x") || self.starts("0X") {
            self.pos += 2;
            let hs = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                self.pos += 1;
            }
            let v = u64::from_str_radix(&self.src[hs..self.pos], 16).map_err(|_| "bad hex number".to_string())?;
            return Ok(Val::Num(v as f64));
        }
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') && self.s.get(self.pos + 1).is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        self.src[start..self.pos].parse::<f64>().map(Val::Num).map_err(|_| "bad number".to_string())
    }
}

/// Evaluate an expression whose variables have already been substituted.
pub fn eval(expr: &str) -> Result<Val, String> {
    let mut p = Parser { s: expr.as_bytes(), src: expr, pos: 0 };
    let v = p.parse_or()?;
    p.ws();
    if p.pos < p.s.len() {
        return Err(format!("unexpected '{}'", &expr[p.pos..]));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(e: &str) -> bool {
        eval(e).unwrap_or_else(|m| panic!("{}: {}", e, m)).truthy()
    }

    fn s(e: &str) -> String {
        eval(e).unwrap().to_str()
    }

    #[test]
    fn literals_and_truthiness() {
        assert!(t("1"));
        assert!(!t("0"));
        assert!(!t("''"));
        assert!(!t("'0'"));
        assert!(t("'00'"));
        assert!(t("'abc'"));
        assert!(!t("0.0"));
    }

    #[test]
    fn logical_operators() {
        assert!(t("1 && 'x'"));
        assert!(!t("1 && 0"));
        assert!(t("0 || 1"));
        assert!(t("! 0"));
        assert!(!t("!1"));
        assert!(t("not 0 and 1"));
        assert!(t("0 or 1"));
        assert_eq!(s("0 || 'dflt'"), "dflt");
        assert_eq!(s("'a' && 'b'"), "b");
        assert!(t("( 1 && ! 0 && 1 )"));
    }

    #[test]
    fn comparisons() {
        assert!(t("'audit' eq 'audit'"));
        assert!(t("'a' ne 'b'"));
        assert!(t("2 > 1"));
        assert!(t("5 >= 5"));
        assert!(!t("5 < 5"));
        assert!(t("'abc' lt 'abd'"));
        assert!(t("10 == 10.0"));
        assert!(t("'3' > 2"));
        // non-numeric strings are 0 in numeric context
        assert!(!t("'abc' > 1024"));
    }

    #[test]
    fn a_backslash_escapes_a_whole_non_ascii_character() {
        // two, three and four bytes: the escape keeps the backslash in a
        // string, as for an ASCII character other than the quote
        assert_eq!(s("'\\\u{e9}x'"), "\\\u{e9}x");
        assert_eq!(s("'\\\u{20ac}'"), "\\\u{20ac}");
        assert_eq!(s("\"\\\u{1f600}\""), "\\\u{1f600}");
        assert!(t("'\\\u{e9}' eq '\\\u{e9}'"));
        assert!(!t("'\\\u{e9}' eq '\\\u{c3}'"));
        // in a regex, an escaped non-ASCII character matches itself
        assert!(t("'caf\u{e9}' =~ /caf\\\u{e9}$/"));
        assert!(!t("'caf\u{c3}' =~ /caf\\\u{e9}$/"));
        assert!(t("'x\u{20ac}y' =~ /x\\\u{20ac}y/"));
        assert!(t("'a/b' =~ /a\\/b/"));
        // non-ASCII characters themselves are read whole
        assert_eq!(s("'\u{20ac}x'"), "\u{20ac}x");
        assert_eq!(eval("'x\\").unwrap_err(), "unterminated string");
    }

    #[test]
    fn regex_match() {
        assert!(t("'tcp-reset' =~ /tcp-reset$/"));
        assert!(!t("'abc' =~ /^\\d+/"));
        assert!(t("'abc' !~ /^\\d+/"));
        assert!(t("'ABC' =~ /abc/i"));
        assert!(t("'1' =~ /^[01]$/"));
        assert!(!t("'2' =~ /^[01]$/"));
        assert!(eval("'x' =~ /(/").is_err());
    }

    #[test]
    fn arithmetic() {
        assert_eq!(s("49150 + 1"), "49151");
        assert_eq!(s("2 * 3 + 4"), "10");
        assert_eq!(s("10 % 3"), "1");
        assert_eq!(s("'a' . 'b'"), "ab");
        assert_eq!(s("7 / 2"), "3.5");
        assert!(eval("1 / 0").is_err());
    }

    #[test]
    fn passed_function() {
        assert!(t("passed('audit')"));
        assert!(!t("passed('-')"));
        assert!(!t("passed('')"));
        assert!(t("passed 'x'"));
        assert!(!t("! passed('x')"));
        assert!(t("passed(1)"));
    }

    #[test]
    fn ternary_and_hex() {
        assert_eq!(s("1 ? 'a' : 'b'"), "a");
        assert_eq!(s("0 ? 'a' : 'b'"), "b");
        assert_eq!(s("0x10 + 1"), "17");
    }

    #[test]
    fn unsupported_syntax_errors() {
        assert!(eval("system('x')").is_err());
        assert!(eval("1 +").is_err());
        assert!(eval("(1").is_err());
        assert!(eval("1 2").is_err());
        assert!(eval("'abc").is_err());
        assert!(eval("$x").is_err());
    }

    #[test]
    fn shipped_expressions_after_substitution() {
        // forms that occur in the shipped files, post-substitution
        assert!(t("'audit' eq 'audit'"));
        assert!(t("'tcp-reset' =~ /tcp-reset$/"));
        assert!(t("'abc' !~ /^\\d+/ || ! 'abc' || 'abc' > 1024"));
        assert!(!t("'' && 1"));
        assert!(t("'' ne 'none'"));
        assert!(t("'x' =~ /^[01]$/ || 1"));
        assert!(t("1 && ! 0 && 1"));
    }
}
