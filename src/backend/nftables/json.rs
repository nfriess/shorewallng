// SPDX-License-Identifier: GPL-2.0-or-later
//! A small JSON reader for the output of `nft -j` (RFC 8259).
//!
//! The CLI reads the state of the running ruleset (which tables and chains
//! there are, rule handles, set elements, counters) from nft's JSON output
//! rather than from its text listing, whose layout changes between nft
//! versions. This reader is shorewallng's own, so that the build needs no
//! further crate; `docs/DEVELOPMENT.md` says why a standard library would
//! be the safer choice.
//!
//! [`parse`] reads a whole document into a [`Json`] value. Objects keep
//! their members in the order of the text; numbers keep their text, and
//! [`Json::as_i64`] / [`Json::as_u64`] read integers from it (nft writes
//! only integers). Strings are decoded: escapes, `\u` escapes with
//! surrogate pairs, UTF-8 as it is. Anything that is not JSON is an error
//! with the byte offset where reading stopped; nesting deeper than
//! [`MAX_DEPTH`] is an error too, so that no input can exhaust the stack.

use std::fmt;

/// The deepest nesting of arrays and objects that [`parse`] reads.
pub const MAX_DEPTH: usize = 256;

/// A JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    /// A number, as written.
    Number(String),
    String(String),
    Array(Vec<Json>),
    /// The members, in the order of the text.
    Object(Vec<(String, Json)>),
}

/// Why [`parse`] stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    /// The byte offset in the text.
    pub offset: usize,
    pub message: &'static str,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JSON at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for JsonError {}

impl Json {
    /// The member `key` of an object (the first, if there are several).
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// A number without a fraction or exponent that fits an `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Number(n) => n.parse().ok(),
            _ => None,
        }
    }

    /// A number without a fraction or exponent that fits a `u64`.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Number(n) => n.parse().ok(),
            _ => None,
        }
    }

    /// The member `key` as a string.
    pub fn str_of(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Json::as_str)
    }
}

/// Read the JSON document `text`: one value, with white space around it.
pub fn parse(text: &str) -> Result<Json, JsonError> {
    let mut p = Parser { s: text.as_bytes(), i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.err("text after the value"));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl Parser<'_> {
    fn err(&self, message: &'static str) -> JsonError {
        JsonError { offset: self.i, message }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    /// Take `word` (true, false, null).
    fn word(&mut self, word: &str, v: Json) -> Result<Json, JsonError> {
        if self.s[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(self.err("unknown word"))
        }
    }

    fn value(&mut self) -> Result<Json, JsonError> {
        match self.peek() {
            None => Err(self.err("unexpected end of text")),
            Some(b'{') => self.nested(Parser::object),
            Some(b'[') => self.nested(Parser::array),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.word("true", Json::Bool(true)),
            Some(b'f') => self.word("false", Json::Bool(false)),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err("unexpected character")),
        }
    }

    /// An array or object, one level deeper.
    fn nested(&mut self, f: fn(&mut Self) -> Result<Json, JsonError>) -> Result<Json, JsonError> {
        if self.depth >= MAX_DEPTH {
            return Err(self.err("nested too deeply"));
        }
        self.depth += 1;
        let v = f(self);
        self.depth -= 1;
        v
    }

    fn array(&mut self) -> Result<Json, JsonError> {
        self.i += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value()?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Array(items));
                }
                _ => return Err(self.err("expected , or ]")),
            }
        }
    }

    fn object(&mut self) -> Result<Json, JsonError> {
        self.i += 1;
        let mut members = Vec::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected a member name"));
            }
            let key = self.string()?;
            self.ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected :"));
            }
            self.i += 1;
            self.ws();
            let v = self.value()?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Object(members));
                }
                _ => return Err(self.err("expected , or }")),
            }
        }
    }

    /// `-? (0 | [1-9][0-9]*) (. [0-9]+)? ([eE] [+-]? [0-9]+)?`
    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.i;
        let digits = |p: &mut Self| -> usize {
            let from = p.i;
            while matches!(p.peek(), Some(b'0'..=b'9')) {
                p.i += 1;
            }
            p.i - from
        };
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                digits(self);
            }
            _ => return Err(self.err("expected a digit")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if digits(self) == 0 {
                return Err(self.err("expected a digit after ."));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return Err(self.err("expected a digit in the exponent"));
            }
        }
        // only ASCII was taken
        Ok(Json::Number(String::from_utf8_lossy(&self.s[start..self.i]).into_owned()))
    }

    /// Four hexadecimal digits of a `\u` escape.
    fn hex4(&mut self) -> Result<u32, JsonError> {
        let h = self.s.get(self.i..self.i + 4).ok_or_else(|| self.err("short \\u escape"))?;
        let mut v = 0;
        for &b in h {
            let d = (b as char).to_digit(16).ok_or_else(|| self.err("invalid \\u escape"))?;
            v = v * 16 + d;
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(b) = self.peek() else { return Err(self.err("unterminated string")) };
            match b {
                b'"' => {
                    self.i += 1;
                    // the input is a &str and escapes give whole characters
                    return String::from_utf8(out).map_err(|_| self.err("invalid UTF-8"));
                }
                b'\\' => {
                    self.i += 1;
                    let Some(e) = self.peek() else { return Err(self.err("unterminated string")) };
                    self.i += 1;
                    let c = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape()?,
                        _ => {
                            self.i -= 1;
                            return Err(self.err("invalid escape"));
                        }
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return Err(self.err("control character in a string")),
                _ => {
                    out.push(b);
                    self.i += 1;
                }
            }
        }
    }

    /// The character of a `\u` escape (after the `\u`), with the second
    /// half of a surrogate pair.
    fn unicode_escape(&mut self) -> Result<char, JsonError> {
        let hi = self.hex4()?;
        let code = match hi {
            0xd800..=0xdbff => {
                if !self.s[self.i..].starts_with(b"\\u") {
                    return Err(self.err("unpaired surrogate"));
                }
                self.i += 2;
                let lo = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&lo) {
                    return Err(self.err("unpaired surrogate"));
                }
                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
            }
            0xdc00..=0xdfff => return Err(self.err("unpaired surrogate")),
            c => c,
        };
        char::from_u32(code).ok_or_else(|| self.err("invalid \\u escape"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Json {
        Json::String(v.into())
    }

    fn n(v: &str) -> Json {
        Json::Number(v.into())
    }

    #[test]
    fn values() {
        assert_eq!(parse("null"), Ok(Json::Null));
        assert_eq!(parse(" true "), Ok(Json::Bool(true)));
        assert_eq!(parse("\n\tfalse\r\n"), Ok(Json::Bool(false)));
        for num in ["0", "-0", "12", "-150", "18446744073709551615", "1.5", "-0.25e-3", "2E+10", "1e5"] {
            assert_eq!(parse(num), Ok(n(num)), "{}", num);
        }
        assert_eq!(parse("\"\""), Ok(s("")));
        assert_eq!(parse("[]"), Ok(Json::Array(vec![])));
        assert_eq!(parse("{}"), Ok(Json::Object(vec![])));
        assert_eq!(parse("[1, \"a\", [null], {\"k\": false}]"), Ok(Json::Array(vec![n("1"), s("a"), Json::Array(vec![Json::Null]), Json::Object(vec![("k".into(), Json::Bool(false))])])));
    }

    #[test]
    fn members_keep_their_order_and_the_first_is_found() {
        let v = parse(r#"{"b": 1, "a": 2, "b": 3}"#).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["b", "a", "b"]);
        assert_eq!(v.get("b").and_then(Json::as_i64), Some(1));
        assert_eq!(v.get("c"), None);
        assert_eq!(n("1").get("a"), None);
    }

    #[test]
    fn strings_and_escapes() {
        assert_eq!(parse(r#""a\"b\\c\/d""#), Ok(s("a\"b\\c/d")));
        assert_eq!(parse(r#""\b\f\n\r\t""#), Ok(s("\u{8}\u{c}\n\r\t")));
        assert_eq!(parse(r#""\u0041\u00e9\u20AC""#), Ok(s("Aé€")));
        // a surrogate pair is one character
        assert_eq!(parse(r#""\ud83d\ude00""#), Ok(s("\u{1f600}")));
        // UTF-8 as it is
        assert_eq!(parse("\"é – 😀 'x' $y\""), Ok(s("é – 😀 'x' $y")));
        assert_eq!(parse(r#""\u0000""#), Ok(s("\0")));
    }

    #[test]
    fn numbers_as_integers() {
        assert_eq!(n("-150").as_i64(), Some(-150));
        assert_eq!(n("18446744073709551615").as_u64(), Some(u64::MAX));
        assert_eq!(n("18446744073709551615").as_i64(), None);
        assert_eq!(n("-1").as_u64(), None);
        assert_eq!(n("1.5").as_i64(), None);
        assert_eq!(s("1").as_i64(), None);
    }

    #[test]
    fn errors_name_the_offset() {
        for (text, offset, message) in [
            ("", 0, "unexpected end of text"),
            ("   ", 3, "unexpected end of text"),
            ("[1,]", 3, "unexpected character"),
            ("[1 2]", 3, "expected , or ]"),
            ("{\"a\" 1}", 5, "expected :"),
            ("{1: 2}", 1, "expected a member name"),
            ("{\"a\": 1,}", 8, "expected a member name"),
            ("{\"a\": 1", 7, "expected , or }"),
            ("\"abc", 4, "unterminated string"),
            ("\"a\\x\"", 3, "invalid escape"),
            ("\"a\nb\"", 2, "control character in a string"),
            ("\"\\u12zz\"", 3, "invalid \\u escape"),
            ("\"\\u12", 3, "short \\u escape"),
            ("\"\\ud800\"", 7, "unpaired surrogate"),
            ("\"\\ud800\\u0041\"", 13, "unpaired surrogate"),
            ("\"\\udc00\"", 7, "unpaired surrogate"),
            ("tru", 0, "unknown word"),
            ("nul", 0, "unknown word"),
            ("01", 1, "text after the value"),
            ("-", 1, "expected a digit"),
            ("1.", 2, "expected a digit after ."),
            ("1e", 2, "expected a digit in the exponent"),
            ("+1", 0, "unexpected character"),
            ("[] []", 3, "text after the value"),
            ("{\"a\":1}}", 7, "text after the value"),
        ] {
            assert_eq!(parse(text), Err(JsonError { offset, message }), "{:?}", text);
        }
        assert_eq!(parse("[1,]").unwrap_err().to_string(), "invalid JSON at byte 3: unexpected character");
    }

    #[test]
    fn nesting_is_limited() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        assert!(parse(&ok).is_ok());
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert_eq!(parse(&deep).unwrap_err().message, "nested too deeply");
        // far deeper than the stack would take
        let huge = "{\"a\":".repeat(100_000);
        assert_eq!(parse(&huge).unwrap_err().message, "nested too deeply");
    }

    #[test]
    fn every_prefix_of_a_document_is_refused_or_read() {
        // no panic on truncated input
        let doc = r#"{"nftables": [{"metainfo": {"version": "1.0.9", "json_schema_version": 1}}, {"chain": {"name": "a\"\u00e9", "prio": -150}}]}"#;
        for i in 0..doc.len() {
            if doc.is_char_boundary(i) {
                assert!(parse(&doc[..i]).is_err(), "{}", &doc[..i]);
            }
        }
        assert!(parse(doc).is_ok());
    }
}
