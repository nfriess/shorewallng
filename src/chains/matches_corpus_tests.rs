// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Every rule of the golden previews read back into matches: each match is
//! written back as it was, and every match is typed.

use super::super::census::{golden_previews as previews, preview_census, rule_text};
use super::super::emit::format_match;
use super::super::modargs::TYPED_MODULES;
use super::super::Jump;
use super::*;
use std::collections::BTreeMap;

/// The one text form of a typed module that the compiler writes: the
/// optimizer's merge of adjacent port rules (OPTIMIZE=16) joins the values
/// of `--dport` options that carry TCP flags into one `--dports` list, so
/// the flags' comparison list ends in a port (`SYN,82`). That is not a
/// valid match; it stays text.
fn untyped_ok(module: &str, args: &str) -> bool {
    let w: Vec<&str> = args.split(' ').collect();
    module == "multiport" && w.iter().enumerate().any(|(i, x)| *x == "--tcp-flags" && w.get(i + 2).is_some_and(|set| set.split(',').any(|f| f.parse::<u32>().is_ok())))
}

#[test]
fn golden_preview_matches_round_trip() {
    let files = previews();
    assert!(files.len() >= 96, "{} previews", files.len());
    let mut rules = 0;
    let mut typed: BTreeMap<String, usize> = BTreeMap::new();
    let mut untyped = Vec::new();
    let mut refused = 0;
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        for line in text.lines() {
            let Some(rule) = rule_text(line) else { continue };
            let words: Vec<&str> = rule.split_whitespace().collect();
            let mut out = format!("-A {}", words[1]);
            for o in read_rule(&words[2..]).unwrap_or_else(|e| panic!("{}: {}: {}", f.display(), rule, e)) {
                match o {
                    Opt::Match(m) => format_match(&m, &mut out),
                    Opt::Jump(j, target, opts) => {
                        out.push_str(&format!(" -{} {}", if j == Jump::G { 'g' } else { 'j' }, target));
                        if !opts.is_empty() {
                            out.push(' ');
                            out.push_str(&opts);
                        }
                    }
                }
            }
            assert_eq!(out.split_whitespace().collect::<Vec<_>>(), words, "{}", f.display());
            rules += 1;
        }
        let c = preview_census(&text).unwrap();
        for (k, n) in c.typed {
            *typed.entry(k).or_default() += n;
        }
        for (module, args) in c.text_typed_modules {
            if untyped_ok(&module, &args) {
                refused += 1;
            } else {
                untyped.push(format!("{}: -m {} {}", f.display(), module, args));
            }
        }
        if c.text_other_modules > 0 || c.text_headers > 0 {
            untyped.push(format!("{}: modules that are not typed {:?}, {} header values of several words", f.display(), c.other_modules, c.text_headers));
        }
    }
    println!("{} previews, {} rules; typed module matches: {:?}; refused: {}", files.len(), rules, typed, refused);
    assert!(untyped.is_empty(), "matches left as text:\n{}", untyped.join("\n"));
    assert_eq!(refused, 2, "the merged port lists with TCP flags");
    // every typed module the compiler writes occurs in the previews
    for name in TYPED_MODULES.iter().filter(|n| !["state", "ttl", "hl"].contains(n)) {
        assert!(typed.get(*name).is_some_and(|n| *n > 0), "no typed {} match in the previews: {:?}", name, typed);
    }
    assert!(rules > 10000, "{} rules", rules);
}
