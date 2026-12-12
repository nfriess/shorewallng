// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Splitting configuration lines into columns, column/value pairs and lists.
//! Errors carry no location; callers add it (see `Error::locate`).

use crate::diag::{Error, ErrorKind, Result};

fn syn(msg: impl Into<String>) -> Error {
    Error::config(ErrorKind::Syntax, msg, None)
}

/// Is a value supplied (defined and non-empty)?
// Perl: Config.pm::supplied
pub fn supplied(v: &str) -> bool {
    !v.is_empty()
}

/// Was an action argument passed (supplied and not `-`)?
// Perl: Config.pm::passed
pub fn passed(v: &str) -> bool {
    !v.is_empty() && v != "-"
}

fn bad_list(list: &str) -> bool {
    list.starts_with(',') || list.ends_with(',') || list.contains(",,") || list.contains("!,") || list.ends_with(",!") || list.contains(",!,")
}

/// Split a comma-separated list.
// Perl: Config.pm::split_list
pub fn split_list(list: &str, kind: &str) -> Result<Vec<String>> {
    if bad_list(list) {
        return Err(syn(format!("invalid {} list ({})", kind, list)));
    }
    Ok(list.split(',').map(str::to_string).collect())
}

fn count(s: &str, c: char) -> usize {
    s.chars().filter(|x| *x == c).count()
}

/// Comma-separated list whose elements may be parenthesised and contain commas;
/// the parentheses are removed unless `keepparens`.
// Perl: Config.pm::split_list1
pub fn split_list1(list: &str, kind: &str, keepparens: bool) -> Result<Vec<String>> {
    if bad_list(list) {
        return Err(syn(format!("invalid {} list ({})", kind, list)));
    }
    let err = || syn(format!("invalid {} list ({})", kind, list));
    let mut out: Vec<String> = Vec::new();
    let mut element = String::new();
    for part in list.split(',') {
        let mut p = part.to_string();
        let opens = count(&p, '(');
        let closes = count(&p, ')');
        if opens > 0 {
            if !element.is_empty() || opens > 1 {
                return Err(err());
            }
            if !keepparens {
                p = p.replacen('(', "", 1);
            }
            if closes > 0 {
                if closes > 1 {
                    return Err(err());
                }
                if !keepparens {
                    p = p.replacen(')', "", 1);
                }
                out.push(p);
            } else {
                element = p;
            }
        } else if closes > 0 {
            if element.is_empty() || closes != 1 {
                return Err(err());
            }
            if !keepparens {
                p = p.replacen(')', "", 1);
            }
            out.push(format!("{},{}", element, p));
            element.clear();
        } else if !element.is_empty() {
            element = format!("{},{}", element, p);
        } else {
            out.push(p);
        }
    }
    Ok(out)
}

/// Shared implementation of split_list2/3 and split_columns: split on `sep`,
/// re-joining pieces inside (arbitrarily nested) parentheses.
fn split_nested(list: &str, sep: char, kind: &str, allow_empty_elements: bool, err_prefix_invalid: bool) -> Result<Vec<String>> {
    let err = || {
        if err_prefix_invalid {
            syn(format!("invalid {} ({})", kind, list))
        } else {
            syn(format!("mismatched parentheses ({})", list))
        }
    };
    let mut out = Vec::new();
    let mut element = String::new();
    let mut open: i64 = 0;
    let sepstr = sep.to_string();
    let pieces: Vec<&str> = if sep == ' ' { list.split_whitespace().collect() } else { list.split(sep).collect() };
    for piece in pieces {
        let opens = count(piece, '(') as i64;
        let closes = count(piece, ')') as i64;
        if opens > 0 {
            open += opens;
            element = if element.is_empty() { piece.to_string() } else { format!("{}{}{}", element, sepstr, piece) };
            if closes > 0 {
                open -= closes;
                if open == 0 {
                    out.push(std::mem::take(&mut element));
                } else if open < 0 {
                    return Err(err());
                }
            }
        } else if closes > 0 {
            if element.is_empty() && err_prefix_invalid {
                return Err(err());
            }
            element = if element.is_empty() { piece.to_string() } else { format!("{}{}{}", element, sepstr, piece) };
            open -= closes;
            if open == 0 {
                out.push(std::mem::take(&mut element));
            } else if open < 0 {
                return Err(err());
            }
        } else if element.is_empty() {
            if !allow_empty_elements && piece.is_empty() {
                return Err(err());
            }
            out.push(piece.to_string());
        } else {
            element = format!("{}{}{}", element, sepstr, piece);
        }
    }
    if open != 0 {
        return Err(err());
    }
    Ok(out)
}

/// Split on ':' honouring nested parentheses.
// Perl: Config.pm::split_list2
pub fn split_list2(list: &str, kind: &str) -> Result<Vec<String>> {
    if list.starts_with(':') {
        return Err(syn(format!("invalid {} ({})", kind, list)));
    }
    split_nested(list, ':', kind, false, true)
}

/// Split on ',' honouring nested parentheses; omitted arguments become '-'.
// Perl: Config.pm::split_list3
pub fn split_list3(list: &str, kind: &str) -> Result<Vec<String>> {
    let mut l = list.to_string();
    if l.starts_with(',') {
        l.insert(0, '-');
    }
    if l.ends_with(',') {
        l.push('-');
    }
    while l.contains(",,") {
        l = l.replace(",,", ",-,");
    }
    split_nested(&l, ',', kind, true, true)
}

/// Split on whitespace (with an optional leading comma) without splitting
/// double-quoted strings.
// Perl: Config.pm::split_list4
pub fn split_list4(list: &str) -> Result<Vec<String>> {
    // split( /,?\s+/ ) keeping the separators when there are quotes
    let mut parts: Vec<(String, String)> = Vec::new(); // (element, separator that followed)
    let b: Vec<char> = list.chars().collect();
    let mut i = 0;
    let mut cur = String::new();
    while i < b.len() {
        let mut j = i;
        if b[j] == ',' {
            j += 1;
        }
        if j < b.len() && b[j].is_whitespace() {
            let mut k = j;
            while k < b.len() && b[k].is_whitespace() {
                k += 1;
            }
            parts.push((std::mem::take(&mut cur), b[i..k].iter().collect()));
            i = k;
        } else {
            cur.push(b[i]);
            i += 1;
        }
    }
    parts.push((cur, String::new()));
    if !list.contains('"') {
        return Ok(parts.into_iter().map(|(e, _)| e).collect());
    }
    let has_unescaped_quote = |s: &str| {
        let c: Vec<char> = s.chars().collect();
        (1..c.len()).any(|i| c[i] == '"' && c[i - 1] != '\\')
    };
    let two_unescaped = |s: &str| {
        let c: Vec<char> = s.chars().collect();
        let n = (1..c.len()).filter(|&i| c[i] == '"' && c[i - 1] != '\\').count();
        n >= 2
    };
    let mut out = Vec::new();
    let mut element = String::new();
    let mut prev_sep = String::new();
    for (e, sep) in &parts {
        if has_unescaped_quote(e) {
            if two_unescaped(e) {
                if !element.is_empty() {
                    return Err(syn(format!("unescaped embedded quote ({}{}{})", element, prev_sep, e)));
                }
                out.push(e.clone());
            } else if !element.is_empty() {
                if !e.ends_with('"') {
                    return Err(syn(format!("quoting error ({}{}{})", element, prev_sep, e)));
                }
                out.push(format!("{}{}{}", element, prev_sep, e));
                element.clear();
            } else {
                element = e.clone();
            }
        } else if !element.is_empty() {
            element = format!("{}{}{}", element, prev_sep, e);
        } else {
            out.push(e.clone());
        }
        prev_sep = sep.clone();
    }
    if !element.is_empty() {
        return Err(syn(format!("mismatched quotes ({})", list)));
    }
    Ok(out)
}

/// Split the columns of a record on whitespace, keeping parenthesised groups together.
// Perl: Config.pm::split_columns
pub fn split_columns(list: &str) -> Result<Vec<String>> {
    if !list.contains(['(', ')']) {
        return Ok(list.split_whitespace().map(str::to_string).collect());
    }
    let mut out = Vec::new();
    let mut element = String::new();
    let mut open: i64 = 0;
    for piece in list.split_whitespace() {
        let opens = count(piece, '(') as i64;
        let closes = count(piece, ')') as i64;
        if opens > 0 {
            open += opens;
            element = if element.is_empty() { piece.to_string() } else { format!("{} {}", element, piece) };
            if closes > 0 {
                open -= closes;
                if open == 0 {
                    out.push(std::mem::take(&mut element));
                } else if open < 0 {
                    return Err(syn(format!("mismatched parentheses ({})", piece)));
                }
            }
        } else if closes > 0 {
            element = format!("{} {}", element, piece);
            open -= closes;
            if open == 0 {
                out.push(std::mem::take(&mut element));
            } else if open < 0 {
                return Err(syn(format!("mismatched parentheses ({})", piece)));
            }
        } else if element.is_empty() {
            out.push(piece.to_string());
        } else {
            element = format!("{} {}", element, piece);
        }
    }
    if open != 0 {
        return Err(syn(format!("mismatched parentheses ({})", list)));
    }
    Ok(out)
}

/// Options for [`split_line`].
#[derive(Debug, Default, Clone)]
pub struct SplitOpts<'a> {
    /// First-column values that are returned unpadded; the number is the exact
    /// column count required (0 = any).
    pub nopad: &'a [(&'a str, usize)],
    /// Maximum number of columns (default: the number of named columns).
    pub maxcolumns: Option<usize>,
    /// Look for `;;` raw iptables input.
    pub inline: bool,
    /// `?COMMENT` is allowed in this file (for `comment=` pairs).
    pub comments_allowed: bool,
    /// The COMMENTS capability is available.
    pub have_comments: bool,
}

/// Result of splitting a line.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Split {
    pub columns: Vec<String>,
    /// Text after `;;` (raw iptables input).
    pub inline_matches: String,
    /// A `comment=` pair applies to this rule only.
    pub comment: Option<String>,
    pub warnings: Vec<String>,
}

fn all_printable(s: &str) -> bool {
    s.chars().all(|c| c.is_whitespace() || (' '..='~').contains(&c))
}

/// Pre-process a record: handle `;;`, `;` and `{ }` column/value pairs and pad to
/// the full number of columns with `-`.
// Perl: Config.pm::split_line2
pub fn split_line(line: &str, description: &str, columns: &[&str], o: &SplitOpts) -> Result<Split> {
    let maxcolumns = o.maxcolumns.unwrap_or(columns.len());
    let mut result = Split::default();
    let mut currline = line.to_string();
    let mut inline = o.inline;

    if inline {
        let parts: Vec<&str> = currline.split(";;").collect();
        if parts.len() > 1 {
            if parts.len() > 2 {
                return Err(syn("only one set of double semicolons (';;') allowed on a line"));
            }
            result.inline_matches = parts[1].to_string();
            currline = parts[0].trim_end().to_string();
            inline = false;
        }
    }
    let _ = inline;

    let semis: Vec<&str> = currline.splitn(3, ';').collect();
    let (cols_str, pairs): (String, String);
    if semis.len() >= 2 && !semis[1].is_empty() {
        if currline.matches(';').count() > 1 {
            return Err(syn("only one semicolon (';') allowed on a line"));
        }
        cols_str = semis[0].to_string();
        pairs = semis[1].to_string();
    } else if let Some((c, p)) = curly_pairs(&currline) {
        cols_str = c;
        pairs = p;
    } else {
        cols_str = semis[0].to_string();
        pairs = String::new();
    }

    let iptables_form = {
        let t = currline.trim_start();
        (t.starts_with("IPTABLES(") || t.starts_with("IP6TABLES(")) && t.contains(')')
    };
    if !iptables_form && cols_str.contains(['"', '`', '\\']) {
        return Err(syn("configuration file entries may not contain double quotes, single back quotes or backslashes"));
    }
    if !all_printable(&cols_str) {
        return Err(syn("non-ASCII characters in file"));
    }

    let mut cols = split_columns(&cols_str)?;
    let first = cols.first().map(String::as_str).filter(|s| !s.is_empty()).unwrap_or("-");
    if let Some((_, n)) = o.nopad.iter().find(|(k, _)| *k == first) {
        if *n != 0 && cols.len() != *n {
            return Err(syn(format!("invalid {} entry", first)));
        }
        result.columns = cols;
        return Ok(result);
    }

    if currline.contains('\'') {
        return Err(syn("configuration file entries may not contain single quotes"));
    }
    if cols.len() > maxcolumns {
        return Err(syn(format!("invalid {} entry (too many columns)", description)));
    }
    while cols.len() < maxcolumns {
        cols.push("-".into());
    }

    if !pairs.is_empty() {
        let pairs = pairs.trim();
        for pair in split_list4(pairs)? {
            let (column, value) = parse_pair(&pair).ok_or_else(|| syn(format!("invalid column/value pair ({})", pair)))?;
            let mut value = value.to_string();
            if value.ends_with('"') {
                if !(value.len() >= 2 && value.starts_with('"')) {
                    return Err(syn(format!("invalid value ( {} )", value)));
                }
                value = value[1..value.len() - 1].to_string();
            }
            if column == "comment" {
                if o.comments_allowed {
                    if o.have_comments {
                        result.comment = Some(value);
                    } else {
                        result.warnings.push("\"comment\" ignored -- requires comment support in iptables/Netfilter".into());
                    }
                } else {
                    return Err(syn("\"comment\" is not allowed in this file"));
                }
            } else {
                let idx = columns
                    .iter()
                    .position(|c| c.split('|').any(|n| n.eq_ignore_ascii_case(&column)))
                    .ok_or_else(|| syn(format!("unknown column ({})", column)))?;
                if value.len() > 2 && value.starts_with('"') && value.ends_with('"') && !value[1..value.len() - 1].contains('"') {
                    value = value[1..value.len() - 1].to_string();
                }
                let value = value.replace("\\\"", "\"");
                if !all_printable(&value) {
                    return Err(syn(format!("non-ASCII characters in the value of the {} column", column)));
                }
                if cols[idx] != "-" {
                    result.warnings.push(format!("replacing \"{}\" with \"{}\" in the {} column", cols[idx], value, column.to_uppercase()));
                }
                cols[idx] = value;
            }
        }
    }
    result.columns = cols;
    Ok(result)
}

/// `{ pairs }` at the end of the line: `^(\s*|.*[^&@%])\{(.*)\}$`.
fn curly_pairs(line: &str) -> Option<(String, String)> {
    if !line.ends_with('}') {
        return None;
    }
    let open = line.find('{')?;
    let before = &line[..open];
    if !(before.trim().is_empty() || !matches!(before.chars().last(), Some('&' | '@' | '%'))) {
        return None;
    }
    // greedy `.*` before `\{` means the LAST `{` that satisfies the pattern
    let mut idx = None;
    for (i, c) in line.char_indices() {
        if c == '{' {
            let b = &line[..i];
            if b.trim().is_empty() || !matches!(b.chars().last(), Some('&' | '@' | '%')) {
                idx = Some(i);
            }
        }
    }
    let i = idx?;
    Some((line[..i].to_string(), line[i + 1..line.len() - 1].to_string()))
}

/// `^(\w+)(?:=>?|:)(.+)$` -> (lowercased column, value)
fn parse_pair(pair: &str) -> Option<(String, String)> {
    let name_len = pair.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
    if name_len == 0 {
        return None;
    }
    let rest = &pair[name_len..];
    let value = if let Some(r) = rest.strip_prefix("=>") {
        r
    } else if let Some(r) = rest.strip_prefix('=') {
        r
    } else if let Some(r) = rest.strip_prefix(':') {
        r
    } else {
        return None;
    };
    if value.is_empty() {
        return None;
    }
    Some((pair[..name_len].to_lowercase(), value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLS: &[&str] = &["action", "source", "dest", "proto", "dport"];

    fn sl(line: &str) -> Result<Split> {
        split_line(line, "rules", COLS, &SplitOpts { comments_allowed: true, have_comments: true, inline: true, ..Default::default() })
    }

    #[test]
    fn pads_trailing_columns() {
        let s = sl("ACCEPT net fw").unwrap();
        assert_eq!(s.columns, ["ACCEPT", "net", "fw", "-", "-"]);
    }

    #[test]
    fn too_many_columns() {
        assert!(sl("A B C D E F").is_err());
    }

    #[test]
    fn column_value_pairs_after_semicolon() {
        let s = sl("ACCEPT net fw ; proto=tcp dport=22").unwrap();
        assert_eq!(s.columns, ["ACCEPT", "net", "fw", "tcp", "22"]);
        let s = sl("ACCEPT net fw ; PROTO=>udp").unwrap();
        assert_eq!(s.columns[3], "udp");
        let s = sl("ACCEPT net fw ; dport:53").unwrap();
        assert_eq!(s.columns[4], "53");
    }

    #[test]
    fn column_value_pairs_in_braces() {
        let s = sl("ACCEPT net fw { proto=tcp dport=22 }").unwrap();
        assert_eq!(s.columns, ["ACCEPT", "net", "fw", "tcp", "22"]);
    }

    #[test]
    fn pair_replacing_a_value_warns() {
        let s = sl("ACCEPT net fw tcp ; proto=udp").unwrap();
        assert_eq!(s.columns[3], "udp");
        assert_eq!(s.warnings.len(), 1);
    }

    #[test]
    fn unknown_column_and_bad_pair() {
        assert!(sl("ACCEPT net fw ; bogus=1").is_err());
        assert!(sl("ACCEPT net fw ; nonsense").is_err());
    }

    #[test]
    fn quoted_pair_value() {
        let s = sl("ACCEPT net fw ; dport=\"22,80\"").unwrap();
        assert_eq!(s.columns[4], "22,80");
    }

    #[test]
    fn comment_pair() {
        let s = sl("ACCEPT net fw ; comment=\"web access\"").unwrap();
        assert_eq!(s.comment.as_deref(), Some("web access"));
        let r = split_line("A B", "x", COLS, &SplitOpts::default());
        assert!(r.is_ok());
        assert!(split_line("A B ; comment=hi", "x", COLS, &SplitOpts::default()).is_err());
    }

    #[test]
    fn inline_matches() {
        let s = sl("ACCEPT net fw ;; -m foo --bar").unwrap();
        assert_eq!(s.inline_matches, " -m foo --bar");
        assert_eq!(s.columns[0], "ACCEPT");
        assert!(sl("A ;; x ;; y").is_err());
    }

    #[test]
    fn forbidden_characters() {
        assert!(sl("ACCEPT net fw \"x\"").is_err());
        assert!(sl("ACCEPT net fw `x`").is_err());
        assert!(sl("ACCEPT net fw x\\y").is_err());
        assert!(sl("ACCEPT net fw 'x'").is_err());
        assert!(sl("ACCEPT net fw \u{e9}").is_err());
    }

    #[test]
    fn nopad_entries() {
        let o = SplitOpts { nopad: &[("COMMENT", 0), ("SECTION", 2)], ..Default::default() };
        let s = split_line("SECTION NEW", "x", COLS, &o).unwrap();
        assert_eq!(s.columns, ["SECTION", "NEW"]);
        assert!(split_line("SECTION", "x", COLS, &o).is_err());
        let s = split_line("COMMENT some words here", "x", COLS, &o).unwrap();
        assert_eq!(s.columns.len(), 4);
    }

    #[test]
    fn parenthesised_columns_stay_together() {
        let s = sl("Ping(ACCEPT,a b) net fw").unwrap();
        assert_eq!(s.columns[0], "Ping(ACCEPT,a b)");
        assert!(split_columns("a (b c").is_err());
        assert_eq!(split_columns("a (b c) d").unwrap(), ["a", "(b c)", "d"]);
    }

    #[test]
    fn lists() {
        assert_eq!(split_list("a,b,c", "x").unwrap(), ["a", "b", "c"]);
        for bad in [",a", "a,", "a,,b", "a!,b"] {
            assert!(split_list(bad, "x").is_err(), "{}", bad);
        }
        assert_eq!(split_list1("a,(b,c),d", "x", false).unwrap(), ["a", "b,c", "d"]);
        assert_eq!(split_list1("a,(b,c),d", "x", true).unwrap(), ["a", "(b,c)", "d"]);
        assert!(split_list1("a,((b),c", "x", false).is_err());
        assert_eq!(split_list2("a:(b:c):d", "x").unwrap(), ["a", "(b:c)", "d"]);
        assert!(split_list2(":a", "x").is_err());
        assert!(split_list2("a:(b", "x").is_err());
        assert_eq!(split_list3("a,,b,", "x").unwrap(), ["a", "-", "b", "-"]);
        assert_eq!(split_list3("f(a,b),c", "x").unwrap(), ["f(a,b)", "c"]);
        assert_eq!(split_list4("a b  c").unwrap(), ["a", "b", "c"]);
        assert_eq!(split_list4("a=\"x y\" b").unwrap(), ["a=\"x y\"", "b"]);
        assert!(split_list4("a=\"x y b").is_err());
    }

    #[test]
    fn supplied_and_passed() {
        assert!(supplied("x") && !supplied(""));
        assert!(passed("x") && !passed("-") && !passed(""));
    }
}
