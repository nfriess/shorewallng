// SPDX-License-Identifier: GPL-2.0-or-later
//! A count of the matches and targets of a `--preview` text by form:
//! typed, or left as iptables text ([`Match::Module`], a header value that
//! is not one word, [`Target::Text`]). The tests use it to check that the
//! matches and targets the compiler writes are typed; only the
//! configuration's iptables text may name a module or give a target that is
//! not.

use super::matches::{read_rule, Opt};
use super::{Match, Target};
use crate::diag::Result;
use std::collections::{BTreeMap, BTreeSet};

/// The counts of [`preview_census`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Census {
    /// Rules read (not the arptables rules).
    pub rules: usize,
    /// Matches read.
    pub matches: usize,
    /// Typed matches, by module (`conntrack` for one option, as
    /// [`Match::Conntrack`]).
    pub typed: BTreeMap<String, usize>,
    /// Matches of a typed module whose arguments stay text, with the module
    /// and the arguments.
    pub text_typed_modules: Vec<(String, String)>,
    /// Matches of a module that is not typed.
    pub text_other_modules: usize,
    /// The modules that are not typed.
    pub other_modules: BTreeSet<String>,
    /// Header options whose value is more than one word.
    pub text_headers: usize,
    /// Typed targets, by name (`chain` for [`Target::Chain`]).
    pub targets: BTreeMap<String, usize>,
    /// Targets left as text, with their name and options.
    pub text_targets: Vec<(String, String)>,
}

/// The rule of a preview line: `-A chain ...` as it is, or the text of
/// `echo "-A chain ..." >&3` (the preview writes it unescaped, but for the
/// double quotes of a comment, `\"`). None for other lines and for the
/// arptables rules (`-A -i eth0 ...`).
pub fn rule_text(line: &str) -> Option<String> {
    let t = line.trim_start();
    let rule = if t.starts_with("-A ") {
        t.to_string()
    } else {
        let start = t.find("echo \"-A ")? + "echo \"".len();
        t[start..].strip_suffix("\" >&3")?.replace("\\\"", "\"")
    };
    rule.split_whitespace().nth(1).filter(|c| !c.starts_with('-'))?;
    Some(rule)
}

/// The target of a rule's text and its options as they are written (up
/// to the rule's comment), when the rule has a target.
pub fn rule_target(rule: &str) -> Option<(String, String)> {
    let words: Vec<&str> = rule.split_whitespace().collect();
    let (j, name, value) = read_rule(words.get(2..)?).ok()?.into_iter().find_map(|o| match o {
        Opt::Jump(j, name, value) => Some((j, name, value)),
        Opt::Match(_) => None,
    })?;
    let flag = if j == super::Jump::G { 'g' } else { 'j' };
    let jump = format!(" -{} {}", flag, name);
    // the first place where the jump is followed by its options
    rule.match_indices(&jump).find_map(|(at, _)| {
        let rest = &rule[at + jump.len()..];
        if !rest.is_empty() && !rest.starts_with(' ') {
            return None;
        }
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        let opts = match rest.find(" -m comment --comment \"") {
            Some(end) => &rest[..end],
            None if rest.starts_with("-m comment --comment \"") => "",
            None => rest,
        };
        (opts.split_whitespace().collect::<Vec<_>>().join(" ") == value).then(|| (name.clone(), opts.to_string()))
    })
}

/// Read every rule of a `--preview` text and count its matches and its
/// target by form.
pub fn preview_census(preview: &str) -> Result<Census> {
    let mut c = Census::default();
    for line in preview.lines() {
        let Some(rule) = rule_text(line) else { continue };
        let words: Vec<&str> = rule.split_whitespace().collect();
        c.rules += 1;
        for o in read_rule(&words[2..])? {
            let Opt::Match(m) = o else { continue };
            c.matches += 1;
            match &m {
                Match::Header { value, .. } => c.text_headers += usize::from(value.split_whitespace().nth(1).is_some()),
                Match::Conntrack { .. } => *c.typed.entry("conntrack".into()).or_default() += 1,
                Match::Module { module, args } if super::modargs::TYPED_MODULES.contains(&module.as_str()) => c.text_typed_modules.push((module.clone(), args.clone())),
                Match::Module { module, .. } => {
                    c.text_other_modules += 1;
                    c.other_modules.insert(module.clone());
                }
                _ => *c.typed.entry(m.module_name().unwrap_or_default().to_string()).or_default() += 1,
            }
        }
        if let Some((name, opts)) = rule_target(&rule) {
            match Target::read(&name, &opts) {
                Target::Text { name, opts } => c.text_targets.push((name, opts)),
                Target::Chain(_) => *c.targets.entry("chain".into()).or_default() += 1,
                t => *c.targets.entry(t.name().to_string()).or_default() += 1,
            }
        }
    }
    Ok(c)
}

/// The `--preview` files of the golden snapshot, except those of the cases
/// of raw iptables text in the user's own spellings (`extra/rawtext-*`),
/// which the compiler writes as the configuration gives them.
#[cfg(test)]
pub(crate) fn golden_previews() -> Vec<std::path::PathBuf> {
    use std::path::{Path, PathBuf};
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut v = Vec::new();
    let dirs = |d: &Path| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(d).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default();
        v.sort();
        v
    };
    for d in dirs(&golden) {
        v.push(d.join("preview"));
    }
    for d in dirs(&golden.join("extra")) {
        if !d.file_name().is_some_and(|n| n.to_string_lossy().starts_with("rawtext-")) {
            v.push(d.join("expected/preview"));
        }
    }
    v.retain(|p| p.is_file());
    v
}
