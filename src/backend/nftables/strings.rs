// SPDX-License-Identifier: GPL-2.0-or-later
//! Text from the configuration in the nftables ruleset: rule comments and
//! log prefixes, written as nft quoted strings (`comment "..."`,
//! `log prefix "..."`).
//!
//! An nft quoted string has no escapes: every character up to the next `"`
//! is taken as it is, a backslash included, so a `"` cannot be written in
//! one. In a log prefix nft also reads each `$` as the start of one of its
//! own variables, so a `$` cannot be written in a log prefix either. Text
//! with such a character is refused ([`nft_string`]).
//!
//! nftables limits a comment to 128 bytes ([`COMMENT_MAX`]) and a log
//! prefix to `NFT_LOG_PREFIX_MAX` bytes (126 for nft 1.0.9,
//! [`LOG_PREFIX_MAX`]); a longer text is cut at the last whole character
//! that fits.
//!
//! In the script, the ruleset lines are in an unquoted here-document, or in
//! the double-quoted argument of an `echo` or `printf` line, so that their
//! run-time expansions (`$address`, ...) work. A comment or log prefix gets
//! the here-document's escapes there ([`quoted`]), so that nft reads it
//! exactly as written.

use crate::script::quote::heredoc_inner;

/// The longest rule comment nftables takes, in bytes.
pub const COMMENT_MAX: usize = 128;

/// The longest log prefix, in bytes, when the capabilities do not give
/// `NFT_LOG_PREFIX_MAX`: what nft 1.0.9 takes (nft 1.1.6 takes 127).
pub const LOG_PREFIX_MAX: usize = 126;

/// What a string of the ruleset is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A rule comment.
    Comment,
    /// A log prefix built from the configuration.
    LogPrefix,
    /// A log prefix given as iptables text, which keeps its shell
    /// expansions: written as it is and not cut (its length is known only
    /// once the shell has expanded it).
    ExpandedLogPrefix,
}

impl Kind {
    /// The name of the kind, for messages.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Comment => "a comment",
            Kind::LogPrefix | Kind::ExpandedLogPrefix => "a log prefix",
        }
    }
}

/// `text` as the inside of an nft quoted string of kind `kind`, cut to
/// `max` bytes (whole characters). The character that nft cannot take in
/// such a string, if `text` has one.
pub fn nft_string(text: &str, kind: Kind, max: usize) -> Result<&str, char> {
    if let Some(c) = text.chars().find(|&c| c == '"' || (c == '$' && kind == Kind::LogPrefix)) {
        return Err(c);
    }
    if kind == Kind::ExpandedLogPrefix || text.len() <= max {
        return Ok(text);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Ok(&text[..end])
}

/// The quoted string `"inner"`, for the script (`script`) or the preview.
/// In the script, a comment and a log prefix built from the configuration
/// get the here-document's escapes (`\`, `$` and back-quote); a log prefix
/// given as iptables text keeps its shell expansions.
pub fn quoted(inner: &str, kind: Kind, script: bool) -> String {
    if script && kind != Kind::ExpandedLogPrefix {
        format!("\"{}\"", heredoc_inner(inner))
    } else {
        format!("\"{}\"", inner)
    }
}

/// True when `inner` (a comment or log prefix built from the
/// configuration) cannot be passed on as it is by an `echo` line of the
/// script: a backslash is interpreted by some shells' `echo` (dash's), and
/// the script writer turns a run of eight spaces in a command into a tab.
/// Such a line is written with `printf '%s\n'` instead.
pub fn needs_printf(inner: &str) -> bool {
    inner.contains('\\') || inner.contains("        ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_characters() {
        assert_eq!(nft_string("say \"hi\"", Kind::Comment, COMMENT_MAX), Err('"'));
        assert_eq!(nft_string("say \"hi\"", Kind::LogPrefix, LOG_PREFIX_MAX), Err('"'));
        assert_eq!(nft_string("say \"hi\"", Kind::ExpandedLogPrefix, LOG_PREFIX_MAX), Err('"'));
        assert_eq!(nft_string("cost $5", Kind::LogPrefix, LOG_PREFIX_MAX), Err('$'));
        // a comment is not expanded by nft; an expanded log prefix is
        // expanded by the shell before nft reads it
        assert_eq!(nft_string("cost $5 $(id)", Kind::Comment, COMMENT_MAX), Ok("cost $5 $(id)"));
        assert_eq!(nft_string("$PREFIX", Kind::ExpandedLogPrefix, LOG_PREFIX_MAX), Ok("$PREFIX"));
    }

    #[test]
    fn other_characters_are_kept() {
        for t in ["back\\slash \\\\ \\n", "it's 'here'", "`id` ; # {x} %s", "a        b\tc", "é ü 日本"] {
            assert_eq!(nft_string(t, Kind::Comment, COMMENT_MAX), Ok(t));
            assert_eq!(nft_string(t, Kind::LogPrefix, LOG_PREFIX_MAX), Ok(t));
        }
    }

    #[test]
    fn limits_are_bytes_of_whole_characters() {
        let c128 = "c".repeat(128);
        assert_eq!(nft_string(&c128, Kind::Comment, COMMENT_MAX), Ok(c128.as_str()));
        assert_eq!(nft_string(&format!("{}d", c128), Kind::Comment, COMMENT_MAX), Ok(c128.as_str()));
        // 127 bytes and a two-byte character: the character does not fit
        let c127 = "c".repeat(127);
        assert_eq!(nft_string(&format!("{}é", c127), Kind::Comment, COMMENT_MAX), Ok(c127.as_str()));
        assert_eq!(nft_string(&format!("{}é", "c".repeat(126)), Kind::Comment, COMMENT_MAX).map(str::len), Ok(128));
        let p126 = "p".repeat(126);
        assert_eq!(nft_string(&format!("{}q", p126), Kind::LogPrefix, LOG_PREFIX_MAX), Ok(p126.as_str()));
        assert_eq!(nft_string(&format!("{}q", p126), Kind::LogPrefix, 127).map(str::len), Ok(127));
        assert_eq!(nft_string(&"日".repeat(50), Kind::LogPrefix, LOG_PREFIX_MAX), Ok("日".repeat(42).as_str()));
        // an expanded prefix is not cut
        let long = "x".repeat(200);
        assert_eq!(nft_string(&long, Kind::ExpandedLogPrefix, LOG_PREFIX_MAX), Ok(long.as_str()));
    }

    #[test]
    fn quoting() {
        let t = "a \\ $x `id` 'q' é";
        assert_eq!(quoted(t, Kind::Comment, false), "\"a \\ $x `id` 'q' é\"");
        assert_eq!(quoted(t, Kind::Comment, true), "\"a \\\\ \\$x \\`id\\` 'q' é\"");
        assert_eq!(quoted("$P x", Kind::ExpandedLogPrefix, true), "\"$P x\"");
        assert!(needs_printf("a\\b"));
        assert!(needs_printf("a        b"));
        assert!(!needs_printf("a $x `id` 'q'"));
    }

    /// The script's escaping gives nft every comment exactly as written,
    /// through each shell, in a here-document and in an echo or printf line.
    #[test]
    fn script_lines_give_the_text_back() {
        let texts = ["plain", "back\\slash \\\\ \\n \\c", "$HOME $(id) `id` ${x}", "it's 'q'", "a        b", "é ü 日本 ; # {}"];
        let mut program = String::from("cat << __EOF__\n");
        for t in texts {
            program.push_str(&format!("comment {}\n", quoted(t, Kind::Comment, true)));
        }
        program.push_str("__EOF__\n");
        for t in texts {
            let line = format!("comment {}", quoted(t, Kind::Comment, true)).replace('"', "\\\"");
            if needs_printf(t) {
                program.push_str(&format!("printf '%s\\n' \"{}\"\n", line));
            } else {
                program.push_str(&format!("echo \"{}\"\n", line));
            }
        }
        let want: Vec<String> = texts.iter().chain(texts.iter()).map(|t| format!("comment \"{}\"", t)).collect();
        for shell in [&["sh", "-c"][..], &["bash", "-c"], &["busybox", "ash", "-c"]] {
            let Ok(o) = std::process::Command::new(shell[0]).args(&shell[1..]).arg(&program).output() else { continue };
            let err = String::from_utf8_lossy(&o.stderr);
            if err.contains("applet not found") {
                continue;
            }
            assert!(o.status.success(), "{}: {}", shell[0], err);
            let out = String::from_utf8(o.stdout).unwrap();
            assert_eq!(out.lines().collect::<Vec<_>>(), want, "{}", shell[0]);
        }
    }
}
