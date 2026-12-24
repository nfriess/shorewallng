// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Splitting configuration lines into columns, column/value pairs and lists.
//! Errors carry no location; callers add it (see `Error::locate`).

use crate::diag::{Error, ErrorKind, Result};

fn syn(msg: impl Into<String>) -> Error {
    Error::config(ErrorKind::Syntax, msg, None)
}

fn bad_list(list: &str) -> bool {
    list.starts_with(',') || list.ends_with(',') || list.contains(",,") || list.contains("!,") || list.ends_with(",!") || list.contains(",!,")
}

/// Split a comma-separated list.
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
pub fn split_paren_list(list: &str, kind: &str, keepparens: bool) -> Result<Vec<String>> {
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

/// Shared implementation of split_colon_list/3 and split_columns: split on `sep`,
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
pub fn split_colon_list(list: &str, kind: &str) -> Result<Vec<String>> {
    if list.starts_with(':') {
        return Err(syn(format!("invalid {} ({})", kind, list)));
    }
    split_nested(list, ':', kind, false, true)
}

/// Split on ',' honouring nested parentheses; omitted arguments become '-'.
pub fn split_paren_args(list: &str, kind: &str) -> Result<Vec<String>> {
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
pub fn split_quoted_words(list: &str) -> Result<Vec<String>> {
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
    /// Look for `;;` raw iptables input (and `;;nft` nftables text).
    pub inline: bool,
    /// nftables text after `;;nft` is allowed (BACKEND=nftables).
    pub nft: bool,
    /// `?COMMENT` is allowed in this file (for `comment=` pairs).
    pub comments_allowed: bool,
    /// The COMMENTS capability is available.
    pub have_comments: bool,
    /// Renamed columns (old name, new name): a column=value pair with an
    /// old name is an error that names the new one
    /// ([`crate::config::migration::renamed_column`]).
    pub renamed: &'a [crate::config::migration::RenamedColumn],
}

/// Result of splitting a line.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Split {
    /// The columns as written, padded with `-` to the full number of
    /// columns. The typed line structs of the files take them apart with
    /// [`Split::take`].
    pub columns: Vec<String>,
    /// Text after `;;` (raw iptables input), with the text after `;;nft`
    /// in its iptables-text form ([`nft_text_match`]).
    pub inline_matches: String,
    /// A `comment=` pair applies to this rule only.
    pub comment: Option<String>,
    pub warnings: Vec<String>,
}

/// A column value: `None` when the column is `-`. A column that was
/// omitted is `-` too (`split_line` pads with it), so the two mean the
/// same. An empty value (only possible from a column/value pair such as
/// `dest=""`) is `Some("")`.
pub fn given(value: &str) -> Option<&str> {
    (value != "-").then_some(value)
}

/// [`given`] for an owned value.
pub fn given_owned(value: String) -> Option<String> {
    (value != "-").then_some(value)
}

/// The elements of a list column such as PROTO ([`split_list`]), each
/// `None` when it is `-`. A column that is not given is one `None` element.
pub fn split_column_list(column: Option<&str>, kind: &str) -> Result<Vec<Option<String>>> {
    match column {
        Some(c) => Ok(split_list(c, kind)?.into_iter().map(given_owned).collect()),
        None => Ok(vec![None]),
    }
}

impl Split {
    /// The first `N` columns, each `None` when omitted or `-` ([`given`]).
    /// A line has at least `N` columns unless it is one of the
    /// [`SplitOpts::nopad`] entries; missing ones are `None` too.
    pub fn take<const N: usize>(&mut self) -> [Option<String>; N] {
        let mut it = std::mem::take(&mut self.columns).into_iter();
        std::array::from_fn(|_| it.next().and_then(given_owned))
    }
}

/// Raw iptables text (the text after `;;`, and the text of
/// `IPTABLES(...)`/`IP6TABLES(...)`) goes into the ruleset as written, inside
/// an unquoted here-document of the script. Check that the shell cannot run
/// or break anything in it: `$(` and back-quotes are refused, quotes must be
/// balanced (inside double quotes a backslash escapes the next character)
/// and the text may not end with a backslash. The check sees the line after
/// the reader has replaced `$NAME` and `${NAME}`;
/// any other `$` form without `(`, such as `${NAME:-default}`, is left for the
/// shell, as before.
pub fn check_raw_iptables(text: &str) -> Result<()> {
    let reason = if text.contains("$(") {
        "'$(' is not allowed; only $NAME and ${NAME} may be used"
    } else if text.contains('`') {
        "back-quotes are not allowed"
    } else if !quotes_balanced(text) {
        "unbalanced quotes"
    } else if text.trim_end().ends_with('\\') {
        "a backslash at the end is not allowed"
    } else {
        return Ok(());
    };
    Err(Error::config(ErrorKind::InvalidValue, format!("Invalid iptables text ({}): {}", text.trim(), reason), None))
}

/// nftables text from the configuration (the text after `;;nft`, and the
/// text of `NFT(...)`) goes into the ruleset as written, like raw iptables
/// text ([`check_raw_iptables`]), and is checked the same way; besides, a
/// `;` (which ends an nft command) and a `#` (which starts an nft comment)
/// are allowed only inside double quotes.
pub fn check_nft_text(text: &str) -> Result<()> {
    let reason = if text.trim().is_empty() {
        "no text"
    } else if text.contains("$(") {
        "'$(' is not allowed; only $NAME and ${NAME} may be used"
    } else if text.contains('`') {
        "back-quotes are not allowed"
    } else if !quotes_balanced(text) {
        "unbalanced quotes"
    } else if text.trim_end().ends_with('\\') {
        "a backslash at the end is not allowed"
    } else if let Some(c) = unquoted(text).find(|c| *c == ';' || *c == '#') {
        if c == ';' {
            "';' is only allowed inside double quotes"
        } else {
            "'#' is only allowed inside double quotes"
        }
    } else {
        return Ok(());
    };
    Err(Error::config(ErrorKind::InvalidValue, format!("Invalid nftables text ({}): {}", text.trim(), reason), None))
}

/// The characters of `text` outside double quotes (a backslash inside
/// them escapes the next character).
fn unquoted(text: &str) -> impl Iterator<Item = char> + '_ {
    let mut quoted = false;
    let mut escaped = false;
    text.chars().filter(move |&c| {
        if escaped {
            escaped = false;
            return false;
        }
        match c {
            '"' => {
                quoted = !quoted;
                false
            }
            '\\' if quoted => {
                escaped = true;
                false
            }
            _ => !quoted,
        }
    })
}

/// The name that nftables text from the configuration has in iptables
/// text: `-m ;;nft <word>` among the matches, `;;nft <word>` as a target,
/// `<word>` being the text with its white space and `%` written as `%XX`
/// ([`nft_text_word`]). The configuration cannot give it, as `;;` cannot
/// appear in a column or in the text after `;;`, so the text goes through
/// macros, actions and the merging of matches like any iptables text, and
/// only the nftables writer reads it back ([`nft_text_of_words`]).
pub const NFT_TEXT: &str = ";;nft";

/// nftables text as one word of iptables text (see [`NFT_TEXT`]).
pub fn nft_text_word(text: &str) -> String {
    let mut out = String::new();
    for (i, c) in text.trim().chars().enumerate() {
        if c.is_whitespace() || c == '%' || !c.is_ascii() || (i == 0 && (c == '-' || c == '!')) {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{:02X}", b));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// The nftables text of the words given by [`nft_text_word`] (several
/// when matches were joined), one space between their texts.
pub fn nft_text_of_words(words: &str) -> String {
    let word = |w: &str| {
        let mut bytes = Vec::new();
        let b = w.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match (b[i], w.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())) {
                (b'%', Some(v)) => {
                    bytes.push(v);
                    i += 3;
                }
                (c, _) => {
                    bytes.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    };
    words.split_whitespace().map(word).collect::<Vec<_>>().join(" ")
}

/// nftables text as a match of iptables text (see [`NFT_TEXT`]).
pub fn nft_text_match(text: &str) -> String {
    format!("-m {} {}", NFT_TEXT, nft_text_word(text))
}

/// nftables text as a target of iptables text (see [`NFT_TEXT`]).
pub fn nft_text_target(text: &str) -> String {
    format!("{} {}", NFT_TEXT, nft_text_word(text))
}

/// The text after `;;` of a line: the iptables text, and the nftables text
/// after `;;nft` as a match ([`nft_text_match`]) before the iptables
/// text's `-j`/`-g`, if it has one, or after it.
fn inline_text(iptables: Option<&str>, nft: Option<&str>) -> String {
    let ipt = iptables.unwrap_or("");
    let Some(nft) = nft else { return ipt.to_string() };
    let m = nft_text_match(nft);
    if ipt.trim().is_empty() {
        return format!(" {}", m);
    }
    match static_re!(r"(^|\s)-[jg]\s").find(ipt) {
        Some(j) => format!("{} {}{}", &ipt[..j.start()], m, &ipt[j.start()..]),
        None => format!("{} {}", ipt.trim_end(), m),
    }
}

/// Every `"` or `'` that opens a quoted part is closed by the same quote.
fn quotes_balanced(text: &str) -> bool {
    let mut quote = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            None if c == '"' || c == '\'' => quote = Some(c),
            None => {}
            Some('"') if c == '\\' => {
                chars.next();
            }
            Some(q) if c == q => quote = None,
            Some(_) => {}
        }
    }
    quote.is_none()
}

fn all_printable(s: &str) -> bool {
    s.chars().all(|c| c.is_whitespace() || (' '..='~').contains(&c))
}

/// Pre-process a record: handle `;;`, `;` and `{ }` column/value pairs and pad to
/// the full number of columns with `-`.
pub fn split_line(line: &str, description: &str, columns: &[&str], o: &SplitOpts) -> Result<Split> {
    let maxcolumns = o.maxcolumns.unwrap_or(columns.len());
    let mut result = Split::default();
    let mut currline = line.to_string();
    let mut inline = o.inline;

    if inline {
        let parts: Vec<&str> = currline.split(";;").collect();
        if parts.len() > 1 {
            // `;;nft` text, then white space or nothing
            let nft_part = |p: &str| p.strip_prefix("nft").filter(|t| t.is_empty() || t.starts_with(char::is_whitespace)).map(str::to_string);
            let (mut iptables, mut nft) = (None, None);
            for p in &parts[1..] {
                match nft_part(p) {
                    Some(t) => {
                        if !o.nft {
                            return Err(Error::config(ErrorKind::InvalidValue, format!("nftables text (;;nft{}) needs BACKEND=nftables", t.trim_end()), None));
                        }
                        if nft.replace(t).is_some() {
                            return Err(syn("only one ';;nft' allowed on a line"));
                        }
                    }
                    None => {
                        if iptables.replace(p.to_string()).is_some() {
                            return Err(syn("only one set of double semicolons (';;') allowed on a line"));
                        }
                    }
                }
            }
            if let Some(t) = &iptables {
                check_raw_iptables(t)?;
            }
            if let Some(t) = &nft {
                check_nft_text(t)?;
            }
            result.inline_matches = inline_text(iptables.as_deref(), nft.as_deref());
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
        (t.starts_with("IPTABLES(") || t.starts_with("IP6TABLES(") || t.starts_with("NFT(")) && t.contains(')')
    };
    if !iptables_form && cols_str.contains(['"', '`', '\\']) {
        return Err(syn("configuration file entries may not contain double quotes, single back quotes or backslashes"));
    }
    if !all_printable(&cols_str) {
        return Err(syn("non-ASCII characters in file"));
    }

    let mut cols = split_columns(&cols_str)?;
    if iptables_form {
        // the other columns of such a line may also have quotes and backslashes
        let nft = currline.trim_start().starts_with("NFT(");
        for c in &cols {
            if nft {
                check_nft_text(c)?;
            } else {
                check_raw_iptables(c)?;
            }
        }
    }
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
        for pair in split_quoted_words(pairs)? {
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
                let Some(idx) = columns.iter().position(|c| c.split('|').any(|n| n.eq_ignore_ascii_case(&column))) else {
                    return Err(syn(match o.renamed.iter().find(|(old, _)| *old == column) {
                        Some((old, new)) => crate::config::migration::renamed_column(old, new, &value),
                        None => format!("unknown column ({})", column),
                    }));
                };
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
    if !before.trim().is_empty() && matches!(before.chars().last(), Some('&' | '@' | '%')) {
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

    /// Raw iptables text: `$(`, back-quotes, unbalanced quotes and a
    /// backslash at the end are refused; everything else is as written.
    #[test]
    fn raw_iptables_text() {
        for ok in [
            "",
            " -m length --length 0:100 -j MARK --set-mark 12",
            "-m comment --comment \"it's\"",
            "-m comment --comment 'a \"b\" c'",
            "-m comment --comment \"a\\\"b\"",
            "-m comment --comment \"a\\\\\"",
            "-m set --match-set $SET src -m comment --comment ${NAME}",
            "-m comment --comment ${NAME:-default}",
            "-m u32 --u32 \"0>>22&0x3C@8&0xffff=0x0100 && 0>>22&0x3C@12&0xffff0000=0x00010000\"",
            "-m string --string US$ --algo bm",
            "ACCEPT \\ -m foo",
        ] {
            assert!(check_raw_iptables(ok).is_ok(), "{}", ok);
        }
        for (bad, reason) in [
            ("-m comment --comment $(id)", "'$(' is not allowed"),
            ("-m comment --comment $((1+1))", "'$(' is not allowed"),
            ("-m comment --comment \"$(id)\"", "'$(' is not allowed"),
            ("-m comment --comment `id`", "back-quotes are not allowed"),
            ("-m comment --comment 'x`'", "back-quotes are not allowed"),
            ("-m comment --comment \"abc", "unbalanced quotes"),
            ("-m comment --comment 'abc", "unbalanced quotes"),
            ("-m comment --comment \"abc\\\"", "unbalanced quotes"),
            ("-m comment --comment \"a\" b'", "unbalanced quotes"),
            ("ACCEPT \\", "a backslash at the end is not allowed"),
            ("ACCEPT \\  ", "a backslash at the end is not allowed"),
        ] {
            let e = check_raw_iptables(bad).unwrap_err().to_string();
            assert!(e.contains(&format!("Invalid iptables text ({}): {}", bad.trim(), reason)), "{}: {}", bad, e);
        }
    }

    /// The text after `;;` and the columns of an `IPTABLES(...)` line are
    /// checked when the line is split; other lines keep their own rule.
    #[test]
    fn raw_iptables_text_in_lines() {
        assert_eq!(sl("ACCEPT net fw ;; -m comment --comment \"x y\"").unwrap().inline_matches, " -m comment --comment \"x y\"");
        assert!(sl("IPTABLES(ACCEPT -m comment --comment \"x y\") net fw").is_ok());
        for (bad, text) in [
            ("ACCEPT net fw ;; -m comment --comment $(id)", "-m comment --comment $(id)"),
            ("ACCEPT net fw ;;+ -m comment --comment \"x", "+ -m comment --comment \"x"),
            ("IPTABLES(ACCEPT -m comment --comment `id`) net fw", "IPTABLES(ACCEPT -m comment --comment `id`)"),
            ("IP6TABLES(ACCEPT) net fw tcp \"22", "\"22"),
        ] {
            let e = sl(bad).unwrap_err().to_string();
            assert!(e.contains(&format!("Invalid iptables text ({})", text)), "{}: {}", bad, e);
        }
        // `$(` in an ordinary column is not raw iptables text
        assert!(sl("ACCEPT net:$(x) fw").is_ok());
        assert!(sl("ACCEPT net fw tcp \"22").is_err());
    }

    /// The errors name the file and line, in every file with raw iptables
    /// text, also in the `IPTABLES(...)` target of a mangle or conntrack
    /// entry and of a rule from a macro.
    #[test]
    fn raw_iptables_text_in_configuration() {
        use crate::compiler::tests_support::case_error;
        for (case, file, line, text) in [
            ("v4-rules", "rules", "ACCEPT\tloc\t$FW\ttcp\t8003 ;; -m comment --comment $(id)", "-m comment --comment $(id)"),
            ("v4-rules", "rules", "IPTABLES(ACCEPT -m comment --comment \"x)\tloc\t$FW\ttcp\t8004", "IPTABLES(ACCEPT -m comment --comment \"x)"),
            ("v4-rules", "rules", "IPTABLES(ACCEPT \\)\tloc\t$FW\ttcp\t8004", "ACCEPT \\"),
            ("v4-rules", "conntrack", "IPTABLES(NOTRACK -m comment --comment `id`):P\tNET_IF\t-\tudp\t124", "IPTABLES(NOTRACK -m comment --comment `id`):P"),
            ("v4-mangle", "mangle", "IPTABLES(MARK --set-mark 14 \\)\teth1\t-\tudp", "MARK --set-mark 14 \\"),
            ("v4-mangle", "mangle", "INLINE\teth1\t-\ttcp\t;; -m comment --comment $(id) -j MARK --set-mark 12", "-m comment --comment $(id) -j MARK --set-mark 12"),
            ("v4-snat", "snat", "SNAT(10.0.0.18)\t192.168.28.0/24\teth0\t;; -m comment --comment \"x", "-m comment --comment \"x"),
            ("v4-accounting", "accounting", "INLINE\t-\t-\t-\t;; -m comment --comment `id`", "-m comment --comment `id`"),
        ] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases").join(case).join("config").join(file);
            let mut text_of_file = std::fs::read_to_string(&path).unwrap();
            if !text_of_file.ends_with('\n') {
                text_of_file.push('\n');
            }
            text_of_file.push_str(line);
            text_of_file.push('\n');
            let n = text_of_file.lines().count();
            let e = case_error(case, &[(file, &text_of_file)]);
            assert!(e.contains(&format!("Invalid iptables text ({})", text)) && e.contains(&format!("/{}:{}:", file, n)), "{} {}: {}", case, line, e);
        }
        // in an action body: the action file and line, and where it is used
        let e = case_error("v4-zones", &[("action.myreject", "INLINE\t-\t-\ttcp\t;; -j REJECT --reject-with `id`\n")]);
        assert!(e.contains("Invalid iptables text (-j REJECT --reject-with `id`)") && e.contains("/action.myreject:1"), "{}", e);
    }

    fn sl_nft(line: &str) -> Result<Split> {
        split_line(line, "rules", COLS, &SplitOpts { comments_allowed: true, have_comments: true, inline: true, nft: true, ..Default::default() })
    }

    /// nftables text after `;;nft`: as a match of iptables text, after the
    /// `;;` text or before its `-j`; refused without BACKEND=nftables.
    #[test]
    fn nftables_text_in_lines() {
        let m = |t: &str| nft_text_match(t);
        assert_eq!(sl_nft("ACCEPT net fw ;;nft meta mark 1").unwrap().inline_matches, format!(" {}", m("meta mark 1")));
        assert_eq!(m("meta mark 1"), "-m ;;nft meta%20mark%201");
        assert_eq!(sl_nft("ACCEPT net fw ;; -m mark --mark 1 ;;nft ip ttl 1").unwrap().inline_matches, format!(" -m mark --mark 1 {}", m("ip ttl 1")));
        assert_eq!(sl_nft("ACCEPT net fw ;;nft ip ttl 1 ;; -m mark --mark 1").unwrap().inline_matches, format!(" -m mark --mark 1 {}", m("ip ttl 1")));
        assert_eq!(sl_nft("INLINE net fw ;; -m mark --mark 1 -j ACCEPT ;;nft ip ttl 1").unwrap().inline_matches, format!(" -m mark --mark 1 {} -j ACCEPT ", m("ip ttl 1")));
        assert_eq!(sl_nft("INLINE net fw ;;nft ip ttl 1 ;; -j ACCEPT").unwrap().inline_matches, format!(" {} -j ACCEPT", m("ip ttl 1")));
        // `;;nftx` is iptables text
        assert_eq!(sl_nft("ACCEPT net fw ;;nftx").unwrap().inline_matches, "nftx");
        for (line, error) in [
            ("ACCEPT net fw ;;nft a ;;nft b", "only one ';;nft' allowed on a line"),
            ("ACCEPT net fw ;; -p 6 ;;nft a ;; -p 17", "only one set of double semicolons (';;') allowed on a line"),
            ("ACCEPT net fw ;;nft", "Invalid nftables text (): no text"),
            ("ACCEPT net fw ;;nft meta mark 1; flush ruleset", "Invalid nftables text (meta mark 1; flush ruleset): ';' is only allowed inside double quotes"),
            ("ACCEPT net fw ;;nft meta mark $(id)", "'$(' is not allowed"),
            ("ACCEPT net fw ;; -p 6 $(id) ;;nft meta mark 1", "Invalid iptables text (-p 6 $(id))"),
        ] {
            let e = sl_nft(line).unwrap_err().to_string();
            assert!(e.contains(error), "{}: {}", line, e);
        }
        let e = sl("ACCEPT net fw ;;nft meta mark 1").unwrap_err().to_string();
        assert!(e.contains("nftables text (;;nft meta mark 1) needs BACKEND=nftables"), "{}", e);
    }

    /// The checks of nftables text, and its iptables-text form read back.
    #[test]
    fn nftables_text() {
        for ok in ["meta mark 1", "log prefix \"a;b#c\" accept", "comment \"x\\\"; y\"", "ip saddr { 1.2.3.4, 5.6.7.8 } tcp flags & (syn|ack) == syn", "meta mark ${M}"] {
            assert!(check_nft_text(ok).is_ok(), "{}", ok);
        }
        for (bad, reason) in [
            ("meta mark 1 # x", "'#' is only allowed inside double quotes"),
            ("accept; flush ruleset", "';' is only allowed inside double quotes"),
            ("log prefix \"a\" ; drop", "';' is only allowed inside double quotes"),
            ("meta mark `id`", "back-quotes are not allowed"),
            ("log prefix \"a", "unbalanced quotes"),
            ("accept \\", "a backslash at the end is not allowed"),
            ("  ", "no text"),
        ] {
            let e = check_nft_text(bad).unwrap_err().to_string();
            assert!(e.contains(&format!("Invalid nftables text ({}): {}", bad.trim(), reason)), "{}: {}", bad, e);
        }
        for t in ["meta mark 1", "-1 !x 100%  é\t\"a  b\"", "!= 3"] {
            assert!(!nft_text_word(t).contains(char::is_whitespace) && !nft_text_word(t).starts_with(['-', '!']), "{}", t);
            assert_eq!(nft_text_of_words(&nft_text_word(t)), t.trim(), "{}", t);
        }
        // matches joined by a space
        assert_eq!(nft_text_of_words(&format!("{} {}", nft_text_word("a b"), nft_text_word("c"))), "a b c");
    }

    /// With BACKEND=iptables, `;;nft` and `NFT(...)` are errors at their
    /// line in every file that takes them; with BACKEND=nftables, text the
    /// checks refuse is.
    #[test]
    fn nftables_text_in_configuration() {
        use crate::compiler::tests_support::{case_error, case_error_nftables};
        let with_line = |case: &str, file: &str, line: &str| {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases").join(case).join("config").join(file);
            let mut text = std::fs::read_to_string(&path).unwrap_or_else(|_| if file == "conntrack" { "?FORMAT 3\n".to_string() } else { String::new() });
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(line);
            text.push('\n');
            let n = text.lines().count();
            (text, n)
        };
        for (case, file, line, text) in [
            ("v4-rules", "rules", "ACCEPT\tloc\t$FW\ttcp\t8003 ;;nft meta mark 1", "(;;nft meta mark 1)"),
            ("v4-rules", "rules", "NFT(accept)\tloc\t$FW\ttcp\t8004", "(NFT(accept))"),
            ("v4-rules", "conntrack", "NFT(notrack):P\tNET_IF\t-\tudp\t124", "(NFT(notrack))"),
            ("v4-rules", "conntrack", "NOTRACK:P\tNET_IF\t-\tudp\t124 ;;nft ip ttl 1", "(;;nft ip ttl 1)"),
            ("v4-mangle", "mangle", "NFT(meta mark set 1)\teth1\t-\tudp", "(NFT(meta mark set 1))"),
            ("v4-mangle", "mangle", "MARK(1)\teth1\t-\tudp\t;;nft ip ttl 1", "(;;nft ip ttl 1)"),
            ("v4-snat", "snat", "SNAT(10.0.0.18)\t192.168.28.0/24\teth0\t;;nft meta mark 1", "(;;nft meta mark 1)"),
            ("v4-accounting", "accounting", "INLINE\t-\t-\t-\t;;nft meta length 1-99", "(;;nft meta length 1-99)"),
            ("v6-rules", "rules", "NFT(accept)\tloc\t$FW\ttcp\t8004", "(NFT(accept))"),
        ] {
            let (t, n) = with_line(case, file, line);
            let e = case_error(case, &[(file, &t)]);
            assert!(e.contains(&format!("nftables text {} needs BACKEND=nftables", text)) && e.contains(&format!("/{}:{}:", file, n)), "{} {}: {}", case, line, e);
        }
        for (case, file, line, text) in [
            ("v4-two-interfaces", "rules", "ACCEPT\tloc\t$FW\ttcp\t8003 ;;nft meta mark 1; drop", "meta mark 1; drop"),
            ("v4-two-interfaces", "rules", "NFT(log prefix \"a)\tloc\t$FW\ttcp\t8004", "NFT(log prefix \"a)"),
            ("v4-two-interfaces", "conntrack", "NFT(notrack `id`):P\tnet\t-\tudp\t124", "NFT(notrack `id`):P"),
            ("v4-two-interfaces", "mangle", "NFT(meta mark set $(id))\teth1\t-\tudp", "NFT(meta mark set $(id))"),
            ("v6-two-interfaces", "rules", "NFT(accept \\)\tloc\t$FW\ttcp\t8004", "accept \\"),
        ] {
            let (t, n) = with_line(case, file, line);
            let e = case_error_nftables(case, &[(file, &t)]);
            assert!(e.contains(&format!("Invalid nftables text ({})", text)) && e.contains(&format!("/{}:{}:", file, n)), "{} {}: {}", case, line, e);
        }
        // in an action body: the action file and line
        let e = case_error("v4-zones", &[("action.myreject", "INLINE\t-\t-\ttcp\t;;nft meta mark 1\n")]);
        assert!(e.contains("nftables text (;;nft meta mark 1) needs BACKEND=nftables") && e.contains("/action.myreject:1"), "{}", e);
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
        assert_eq!(sl("ACCEPT net fw ; bogus=1").unwrap_err().to_string(), "unknown column (bogus)");
    }

    /// A renamed column's old name is an error that names the pair to
    /// write; any case, any pair form.
    #[test]
    fn renamed_column() {
        let o = SplitOpts { renamed: &[("bogus", "dport")], ..Default::default() };
        let msg = "unknown column (bogus); the column is named dport: write dport=22 (see MIGRATION.md, section 7)";
        for line in ["ACCEPT net fw ; bogus=22", "ACCEPT net fw ; BOGUS:22", "ACCEPT net fw { bogus=>22 }"] {
            assert_eq!(split_line(line, "x", COLS, &o).unwrap_err().to_string(), msg, "{line}");
        }
        assert_eq!(split_line("ACCEPT net fw ; dport=22", "x", COLS, &o).unwrap().columns[4], "22");
        assert_eq!(split_line("ACCEPT net fw ; other=22", "x", COLS, &o).unwrap_err().to_string(), "unknown column (other)");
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
        assert_eq!(split_paren_list("a,(b,c),d", "x", false).unwrap(), ["a", "b,c", "d"]);
        assert_eq!(split_paren_list("a,(b,c),d", "x", true).unwrap(), ["a", "(b,c)", "d"]);
        assert!(split_paren_list("a,((b),c", "x", false).is_err());
        assert_eq!(split_colon_list("a:(b:c):d", "x").unwrap(), ["a", "(b:c)", "d"]);
        assert!(split_colon_list(":a", "x").is_err());
        assert!(split_colon_list("a:(b", "x").is_err());
        assert_eq!(split_paren_args("a,,b,", "x").unwrap(), ["a", "-", "b", "-"]);
        assert_eq!(split_paren_args("f(a,b),c", "x").unwrap(), ["f(a,b)", "c"]);
        assert_eq!(split_quoted_words("a b  c").unwrap(), ["a", "b", "c"]);
        assert_eq!(split_quoted_words("a=\"x y\" b").unwrap(), ["a=\"x y\"", "b"]);
        assert!(split_quoted_words("a=\"x y b").is_err());
    }
}
