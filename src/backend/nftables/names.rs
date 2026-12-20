// SPDX-License-Identifier: GPL-2.0-or-later
//! The names of shorewallng's chains in its nftables table.
//!
//! The chains of the four iptables tables (raw, nat, mangle, filter) share
//! one name space in the nftables table, and nftables takes only some
//! names: an unquoted chain name is `[A-Za-z_.][A-Za-z0-9/_.-]*` (a quoted
//! one is refused), and a name that nft reads as one of its keywords
//! (`reject`, `dynamic`, `log`, ...) is refused too. [`chain_name`] maps a
//! chain to a name nftables takes; [`parse_chain_name`] maps it back. The
//! mapping is one to one, so no two chains get the same name:
//!
//! * Each character that nftables refuses is written as `.` and a letter:
//!   `~` `.t`, `%` `.p`, `+` `.a`, `@` `.o`, `^` `.c`, `=` `.e`, and `.`
//!   itself `..`; `/` (which nftables takes, but which separates the table
//!   below) `.s`. Any other character, and a digit or `-` at the start of
//!   the name, is written byte by byte as `.x` and two hexadecimal digits.
//!   `~excl0` becomes `.texcl0`, `net-fw~` `net-fw.t`.
//! * A chain of the raw, nat or mangle table gets its table's name and `/`
//!   in front (`nat/PREROUTING`, `mangle/tcpre`); the filter table's chains
//!   keep their names.
//! * A name that could be an nft keyword, which is any name made of
//!   lower-case letters and digits only, gets `.k` in front (`.kreject`).
//!   nft's keywords differ between versions, so every such name gets it.
//!
//! The copy of a raw chain that runs after connection tracking (to give
//! connections their helpers, see `super::targets`) is named with `ct/` in
//! front instead ([`conntrack_chain_name`]: `ct/PREROUTING`); no other chain
//! name starts that way. Neither does a name that starts with `mark/` or
//! `tproxy/`: those are the chains that the writer adds of its own (see
//! `super::targets`).
//!
//! Log prefixes and comments keep the chains' own names: only the nftables
//! ruleset uses these.
//!
//! The sets of the configuration ([`set_name`]) and the conntrack helper
//! objects are named in the table as a chain of the filter table would be.

use crate::chains::Table;

/// The longest chain name nftables takes, in bytes.
pub const MAX_NAME: usize = 255;

/// The characters written as `.` and a letter, with their letters.
const ESCAPES: [(char, char); 8] = [('.', '.'), ('~', 't'), ('%', 'p'), ('+', 'a'), ('@', 'o'), ('^', 'c'), ('=', 'e'), ('/', 's')];

/// The tables whose chains get a prefix, with the prefix's name.
const PREFIXED: [(Table, &str); 3] = [(Table::Raw, "raw"), (Table::Nat, "nat"), (Table::Mangle, "mangle")];

/// Could nft read `s` as a keyword: lower-case letters and digits, starting
/// with a letter?
fn keyword_like(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_lowercase()) && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// `name` with each character that nftables refuses escaped.
pub(super) fn escape(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for (i, c) in name.chars().enumerate() {
        if let Some(&(_, letter)) = ESCAPES.iter().find(|(e, _)| *e == c) {
            out.push('.');
            out.push(letter);
        } else if c.is_ascii_alphabetic() || c == '_' || (i > 0 && (c.is_ascii_digit() || c == '-')) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!(".x{:02x}", b));
            }
        }
    }
    out
}

/// The name of the chain `name` of the iptables table `table` in
/// shorewallng's nftables table.
pub fn chain_name(table: Table, name: &str) -> String {
    let escaped = escape(name);
    let full = match PREFIXED.iter().find(|(t, _)| *t == table) {
        Some((_, prefix)) => format!("{}/{}", prefix, escaped),
        None => escaped,
    };
    if keyword_like(&full) {
        format!(".k{}", full)
    } else {
        full
    }
}

/// The name in the table of the set `name` of the configuration (the sets
/// file, the dynamic blacklist and dynamic zones): as a chain of the filter
/// table would be named (`blocked` is `.kblocked`, `SW_DBL4` stays). The
/// sets that the writer adds of its own have a `.` after a word
/// (`recent.x`), which this never gives.
pub fn set_name(name: &str) -> String {
    chain_name(Table::Filter, name)
}

/// The name of the copy of the raw chain `name` that runs after connection
/// tracking.
pub fn conntrack_chain_name(name: &str) -> String {
    format!("ct/{}", escape(name))
}

/// The table and the name of the chain that [`chain_name`] calls `nft`, or
/// None when `nft` is not a name that it gives.
pub fn parse_chain_name(nft: &str) -> Option<(Table, String)> {
    let full = match nft.strip_prefix(".k") {
        Some(rest) => rest,
        None => nft,
    };
    let (table, escaped) = match full.split_once('/') {
        Some((prefix, rest)) => (PREFIXED.iter().find(|(_, p)| *p == prefix)?.0, rest),
        None => (Table::Filter, full),
    };
    let mut bytes = Vec::with_capacity(escaped.len());
    let mut it = escaped.bytes();
    while let Some(b) = it.next() {
        if b != b'.' {
            bytes.push(b);
            continue;
        }
        match it.next()? {
            b'x' => {
                let hex = [it.next()?, it.next()?];
                bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
            }
            letter => bytes.push(ESCAPES.iter().find(|(_, l)| *l as u8 == letter)?.0 as u8),
        }
    }
    let name = String::from_utf8(bytes).ok()?;
    // only the one spelling that chain_name gives
    (chain_name(table, &name) == nft).then_some((table, name))
}

/// Is `s` a chain name that nft reads as a name (not a keyword, not quoted)?
pub fn is_nft_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
        && chars.all(|c| c.is_ascii_alphanumeric() || "/_.-".contains(c))
        && !keyword_like(s)
        && s.len() <= MAX_NAME
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn escapes() {
        for (name, nft) in [
            ("~excl0", ".texcl0"),
            ("net-fw~", "net-fw.t"),
            ("%DropSmurfs", ".pDropSmurfs"),
            ("Limit%", "Limit.p"),
            ("+dmz-fw", ".admz-fw"),
            ("@loc-fw", ".oloc-fw"),
            ("^loc-fw", ".cloc-fw"),
            ("=net-fw", ".enet-fw"),
            ("a.b", "a..b"),
            ("a/b", "a.sb"),
            ("ppp+_fwd", "ppp.a_fwd"),
            ("2fw", ".x32fw"),
            ("-x", ".x2dx"),
            ("a-2", "a-2"),
            ("a b", "a.x20b"),
            ("é", ".xc3.xa9"),
            ("net-fw", "net-fw"),
            ("INPUT", "INPUT"),
            ("Broadcast", "Broadcast"),
            ("_x", "_x"),
        ] {
            assert_eq!(chain_name(Table::Filter, name), nft, "{}", name);
            assert_eq!(parse_chain_name(nft), Some((Table::Filter, name.to_string())), "{}", nft);
        }
    }

    #[test]
    fn keywords_and_tables() {
        assert_eq!(chain_name(Table::Filter, "reject"), ".kreject");
        assert_eq!(chain_name(Table::Filter, "dynamic"), ".kdynamic");
        assert_eq!(chain_name(Table::Filter, "ip6"), ".kip6");
        assert_eq!(chain_name(Table::Filter, "logdrop"), ".klogdrop");
        assert_eq!(chain_name(Table::Filter, "Reject"), "Reject");
        assert_eq!(chain_name(Table::Filter, "net_dnat"), "net_dnat");
        assert_eq!(chain_name(Table::Nat, "PREROUTING"), "nat/PREROUTING");
        assert_eq!(chain_name(Table::Nat, "reject"), "nat/reject");
        assert_eq!(chain_name(Table::Mangle, "tcpre"), "mangle/tcpre");
        assert_eq!(chain_name(Table::Raw, "~excl0"), "raw/.texcl0");
        assert_eq!(chain_name(Table::Raw, "a/b"), "raw/a.sb");
        for (t, n) in [(Table::Filter, "reject"), (Table::Nat, "PREROUTING"), (Table::Mangle, "tcpre"), (Table::Raw, "a/b"), (Table::Raw, "~excl0")] {
            assert_eq!(parse_chain_name(&chain_name(t, n)), Some((t, n.to_string())));
        }
    }

    /// The copies of the raw chains after connection tracking get names that
    /// no chain of any table gets.
    #[test]
    fn conntrack_copies() {
        assert_eq!(conntrack_chain_name("PREROUTING"), "ct/PREROUTING");
        assert_eq!(conntrack_chain_name("~log0"), "ct/.tlog0");
        assert_eq!(parse_chain_name(&conntrack_chain_name("PREROUTING")), None);
        for t in [Table::Filter, Table::Nat, Table::Mangle, Table::Raw] {
            for n in ["ct/PREROUTING", "PREROUTING", "ct"] {
                assert!(!chain_name(t, n).starts_with("ct/"), "{}", n);
            }
        }
    }

    /// Only the spelling that `chain_name` gives reads back.
    #[test]
    fn other_spellings_do_not_read() {
        for nft in ["reject", ".k.texcl0", ".knet-fw", "filter/x", "foo/x", ".q", ".x2", ".xzz", ".", "a.", ".x41", "~x", "a b", ".kNAT"] {
            assert_eq!(parse_chain_name(nft), None, "{}", nft);
        }
    }

    /// Every chain name in the golden previews (`:<name> ...` lines under
    /// `*<table>`) maps to a name that nft reads as a name, which maps back
    /// to the same table and chain, and no two chains get the same name.
    #[test]
    fn every_golden_chain_name() {
        fn previews(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()) {
                let p = e.path();
                if p.is_dir() {
                    previews(&p, out);
                } else if p.file_name().is_some_and(|n| n == "preview") {
                    out.push(p);
                }
            }
        }
        let mut files = Vec::new();
        previews(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden"), &mut files);
        assert!(files.len() >= 90, "only {} golden previews", files.len());
        let mut seen: BTreeMap<String, (Table, String)> = BTreeMap::new();
        let mut chains = 0;
        for f in &files {
            let text = std::fs::read_to_string(f).unwrap();
            let mut table = None;
            for l in text.lines() {
                if let Some(t) = l.strip_prefix('*') {
                    table = [Table::Raw, Table::Nat, Table::Mangle, Table::Filter].into_iter().find(|x| x.name() == t);
                } else if let (Some(t), Some(decl)) = (table, l.strip_prefix(':')) {
                    let name = decl.split(' ').next().unwrap();
                    let nft = chain_name(t, name);
                    assert!(is_nft_identifier(&nft), "{}: {} {} -> {}", f.display(), t.name(), name, nft);
                    assert_eq!(parse_chain_name(&nft), Some((t, name.to_string())), "{}: {}", f.display(), nft);
                    if let Some(old) = seen.insert(nft.clone(), (t, name.to_string())) {
                        assert_eq!(old, (t, name.to_string()), "{} and {} {} are both {}", old.1, t.name(), name, nft);
                    }
                    chains += 1;
                }
            }
        }
        assert!(seen.len() >= 400, "only {} distinct chains in {} declarations", seen.len(), chains);
        // each kind of escape, the keywords, and the table prefixes are all there
        for nft in [".texcl0", "net-fw.t", ".pDropSmurfs", ".admz-fw", ".oloc-fw", ".cloc-fw", ".enet-fw", ".kreject", ".kdynamic", "nat/PREROUTING", "mangle/tcpre", "raw/OUTPUT"] {
            assert!(seen.contains_key(nft), "{} not among the golden chains", nft);
        }
    }
}
