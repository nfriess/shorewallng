// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Shell quoting: the one place where text from the configuration is made
//! safe to put into the generated script (or into a command for `/bin/sh`).
//!
//! Every value from `shorewallng.conf`, `params`, the rc file or a
//! configuration file that is not checked against a strict grammar reaches the
//! script through one of these functions, so the script sees exactly the
//! configured text: a back-quote, `$(…)`, `$VAR`, `;` or `&` in a value is
//! data, never a command.
//!
//! The functions keep the form the script has always used for ordinary
//! values (bare words, `NAME="value"`, `"${NAME:=value}"`), so only values
//! that need quoting look different.

/// Characters that never need quoting in a shell word.
fn is_plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c)
}

/// `s` in single quotes, with each `'` written as `'\''`. The result is one
/// shell word whose value is exactly `s`.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", sq_inner(s))
}

/// `s` as one shell word: bare when every character is in
/// `[A-Za-z0-9_@%+=:,./-]`, otherwise `shell_quote`d. The empty string stays
/// empty, so `NAME=` + `shell_word("")` is the assignment of an empty value;
/// use `shell_quote` where an empty argument must remain an argument.
pub fn shell_word(s: &str) -> String {
    if s.chars().all(is_plain) {
        s.to_string()
    } else {
        shell_quote(s)
    }
}

/// The value of a `NAME=value` assignment in the double-quoted form the
/// script has always used (`"value"`) when the value has none of `"`, `$`,
/// back-quote and backslash (the only characters special inside double
/// quotes), otherwise `shell_quote`d.
pub fn dq_literal(s: &str) -> String {
    if s.contains(['"', '$', '`', '\\']) {
        shell_quote(s)
    } else {
        format!("\"{}\"", s)
    }
}

/// The line that gives `name` the default `value` when it is unset or empty.
/// For an ordinary value this is the form the script has always used,
/// `[ -n "${NAME:=value}" ]`. A value with a character that is special in a
/// double-quoted `${NAME:=word}` (`"`, `$`, back-quote, backslash, `}`, and
/// `'`, which bash treats as a quote there) uses the equivalent
/// `[ -n "$NAME" ] || NAME='value'` instead.
pub fn param_default(name: &str, value: &str) -> String {
    if value.contains(['"', '$', '`', '\\', '}', '\'']) {
        format!("[ -n \"${}\" ] || {}={}", name, name, shell_quote(value))
    } else {
        format!("[ -n \"${{{}:={}}}\" ]", name, value)
    }
}

/// `s` for use inside an existing single-quoted string (`'...'`): each `'`
/// becomes `'\''`.
pub fn sq_inner(s: &str) -> String {
    s.replace('\'', "'\\''")
}

/// `s` for use inside an existing double-quoted string (`"..."`): `\`, `$`,
/// back-quote and `"` get a backslash.
pub fn dq_inner(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '$' | '`' | '"') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `s` for use as a line, or part of a line, of an unquoted here-document
/// (`<< __EOF__`): `\`, `$` and back-quote get a backslash, so the shell
/// neither expands nor runs anything in it. `s` must not contain a newline.
pub fn heredoc_inner(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const AWKWARD: &[&str] = &[
        "",
        "plain",
        "a b",
        "it's",
        "it\"s",
        "a&b",
        "a;b",
        "cost$5",
        "$(id)",
        "`id`",
        "back\\slash",
        "brace}",
        "~user",
        "*?[x]",
        "a\nb",
        "'\"'\"",
        "x=y,z:1/2@3%4+5.6-7",
    ];

    /// Run `script` with /bin/sh and return its standard output.
    fn sh(script: &str) -> String {
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(script).output().unwrap();
        assert!(out.status.success(), "{}: {}", script, String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn ordinary_values_keep_their_form() {
        assert_eq!(shell_word("192.168.1.0/24"), "192.168.1.0/24");
        assert_eq!(shell_word("80,443"), "80,443");
        assert_eq!(shell_word(""), "");
        assert_eq!(shell_word("hello world"), "'hello world'");
        assert_eq!(shell_word("a(b)"), "'a(b)'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(dq_literal("/sbin:/bin"), "\"/sbin:/bin\"");
        assert_eq!(dq_literal(""), "\"\"");
        assert_eq!(dq_literal("a b"), "\"a b\"");
        assert_eq!(dq_literal("a$b"), "'a$b'");
        assert_eq!(param_default("VARDIR", "/var/lib/shorewallng"), "[ -n \"${VARDIR:=/var/lib/shorewallng}\" ]");
        assert_eq!(param_default("X", "a'b"), "[ -n \"$X\" ] || X='a'\\''b'");
        assert_eq!(sq_inner("plain"), "plain");
        assert_eq!(dq_inner("plain"), "plain");
        assert_eq!(dq_inner("a\"$`\\"), "a\\\"\\$\\`\\\\");
        assert_eq!(heredoc_inner("plain \"text\""), "plain \"text\"");
        assert_eq!(heredoc_inner("a$`\\"), "a\\$\\`\\\\");
    }

    /// Each form gives the shell exactly the original text.
    #[test]
    fn values_reach_the_shell_unchanged() {
        for v in AWKWARD {
            let expect = format!("[{}]", v);
            assert_eq!(sh(&format!("X={}; printf '[%s]' \"$X\"", shell_word(v))), expect, "shell_word {:?}", v);
            assert_eq!(sh(&format!("printf '[%s]' {}", shell_quote(v))), expect, "shell_quote {:?}", v);
            assert_eq!(sh(&format!("X={}; printf '[%s]' \"$X\"", dq_literal(v))), expect, "dq_literal {:?}", v);
            assert_eq!(sh(&format!("printf '[%s]' '{}'", sq_inner(v))), expect, "sq_inner {:?}", v);
            assert_eq!(sh(&format!("printf '[%s]' \"{}\"", dq_inner(v))), expect, "dq_inner {:?}", v);
            if !v.contains('\n') {
                assert_eq!(sh(&format!("cat << __EOF__\n[{}]\n__EOF__", heredoc_inner(v))), format!("{}\n", expect), "heredoc_inner {:?}", v);
            }
            if !v.is_empty() {
                assert_eq!(sh(&format!("unset X; {}; printf '[%s]' \"$X\"", param_default("X", v))), expect, "param_default {:?}", v);
                // an existing value is kept
                assert_eq!(sh(&format!("X=keep; {}; printf '[%s]' \"$X\"", param_default("X", v))), "[keep]", "param_default {:?}", v);
            }
        }
    }
}
