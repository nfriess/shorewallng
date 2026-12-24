// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Every target of the golden previews read into a [`Target`]: each is
//! written back as it was, and every target the compiler writes is typed.

use super::super::census::{golden_previews, preview_census, rule_target, rule_text};
use super::super::emit::target_args;
use super::super::matches::{read_rule, Opt};
use super::*;
use std::collections::BTreeMap;

#[test]
fn golden_preview_targets_round_trip() {
    let files = golden_previews();
    assert!(files.len() >= 96, "{} previews", files.len());
    let (mut rules, mut jumps) = (0, 0);
    let mut typed: BTreeMap<String, usize> = BTreeMap::new();
    let mut text = Vec::new();
    for f in &files {
        let preview = std::fs::read_to_string(f).unwrap();
        for line in preview.lines() {
            let Some(rule) = rule_text(line) else { continue };
            rules += 1;
            let words: Vec<&str> = rule.split_whitespace().collect();
            let has_jump = read_rule(&words[2..]).unwrap().iter().any(|o| matches!(o, Opt::Jump(..)));
            let Some((name, opts)) = rule_target(&rule) else {
                assert!(!has_jump, "{}: the target of {} not found", f.display(), rule);
                continue;
            };
            jumps += 1;
            let t = Target::read(&name, &opts);
            assert_eq!((t.name(), target_args(&t).as_str()), (name.as_str(), opts.as_str()), "{}", f.display());
        }
        let c = preview_census(&preview).unwrap();
        for (k, n) in c.targets {
            *typed.entry(k).or_default() += n;
        }
        text.extend(c.text_targets.into_iter().map(|(n, o)| format!("{}: -j {} {}", f.display(), n, o)));
    }
    println!("{} previews, {} rules, {} with a target; typed targets: {:?}", files.len(), rules, jumps, typed);
    assert!(text.is_empty(), "targets left as text:\n{}", text.join("\n"));
    // every typed target the compiler writes occurs in the previews
    for name in TYPED_TARGETS.iter().filter(|n| !["TRACE", "ULOG", "LOGMARK", "IMQ"].contains(n)) {
        assert!(typed.get(*name).is_some_and(|n| *n > 0), "no typed {} target in the previews: {:?}", name, typed);
    }
    assert!(jumps > 10000, "{} rules with a target", jumps);
}
