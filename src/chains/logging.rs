// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Log rules (Perl: Chains.pm::log_irule_limit, logchain).

use super::{ChainId, Chains, Jump, Match, To};
use crate::diag::{Here, Result};

/// Logging configuration taken from shorewallng.conf.
#[derive(Debug, Clone, Default)]
pub struct LogCfg {
    pub logformat: String,
    pub logparms: String,
    pub logtagonly: bool,
    pub log_rule_numbers: bool,
    /// The default rate limit as matches (empty when LOGLIMIT is not set).
    pub loglimit: Vec<Match>,
}

/// Parse a `-m name args` limit string such as the `LOGLIMIT` expansion.
pub fn parse_limit(s: &str) -> Vec<Match> {
    let s = s.trim();
    let Some(rest) = s.strip_prefix("-m ") else { return Vec::new() };
    let (name, args) = rest.split_once(' ').unwrap_or((rest, ""));
    vec![Match::module(name, args.trim_end())]
}

/// A LOG rule's parameters (Perl: the arguments of log_irule_limit): the
/// log level and tag, the chain name and disposition for the log prefix,
/// the rate limit (empty: LOGLIMIT), and whether the rule goes at the head
/// of the chain.
#[derive(Debug, Clone, Copy)]
pub struct LogRule<'a> {
    pub level: &'a str,
    pub chain_name: &'a str,
    pub disposition: &'a str,
    pub tag: &'a str,
    pub limit: &'a [Match],
    pub insert: bool,
}

impl<'a> LogRule<'a> {
    /// A rule appended to the chain, with the default limit.
    pub fn new(level: &'a str, chain_name: &'a str, disposition: &'a str, tag: &'a str) -> Self {
        LogRule { level, chain_name, disposition, tag, limit: &[], insert: false }
    }
}

/// The key of a logging chain (Perl: the arguments of logchain): the log
/// level and tag, the disposition, and the rule that jumps on to `target`
/// after logging.
#[derive(Debug, Clone, Copy)]
pub struct LogJump<'a> {
    pub level: &'a str,
    pub tag: &'a str,
    pub exceptionrule: &'a [Match],
    pub disposition: &'a str,
    pub target: &'a str,
}

impl Chains {
    /// Add (or insert at the head) a LOG rule for `r.level`. A level of `""` or `"none"` adds nothing.
    /// A shortened prefix is a warning, shown at once at the position in
    /// `at` (the entry that logs).
    // Perl: Chains.pm::log_irule_limit
    pub fn log_irule_limit(&mut self, at: &mut Here<'_>, chain: ChainId, r: &LogRule, matches: Vec<Match>) -> Result<()> {
        let LogRule { level, chain_name: chn, disposition: dispo, tag, limit, insert } = *r;
        if level.is_empty() {
            return Ok(());
        }
        let chain_name = if self.action_chain.is_empty() { chn.to_string() } else { self.action_chain.clone() };
        let mut disposition = if self.action_disposition.is_empty() { dispo.to_string() } else { self.action_disposition.clone() };
        let mut matches = matches;
        let has_limit = matches.iter().any(|m| matches!(m.module_name(), Some("limit" | "hashlimit")));
        if !has_limit {
            let l: &[Match] = if limit.is_empty() { &self.log.loglimit } else { limit };
            matches.extend(l.iter().cloned());
        }
        let mut level = level.to_string();
        let prefix;
        // whether `prefix` ends with a quoted prefix text (see Rule::logprefix)
        let mut has_text = false;
        if self.log.logformat.trim().is_empty() {
            if level.starts_with("NFLOG") {
                prefix = level.clone();
            } else {
                let mut flags = self.log.logparms.clone();
                if let Some((l, extra)) = split_paren(&level) {
                    level = l;
                    flags = format!("{} {} ", flags, extra).replace(',', " ");
                }
                prefix = format!("LOG {}--log-level {}", flags, level);
            }
        } else {
            let mut cname = chain_name;
            let mut tag = tag.to_string();
            if !tag.is_empty() {
                if self.log.logtagonly && tag != "," {
                    if let Some(t) = tag.strip_prefix(',') {
                        disposition = t.replace(',', "");
                    } else if let Some((c, d)) = tag.split_once(',') {
                        cname = c.to_string();
                        disposition = d.to_string();
                    } else {
                        cname = tag.clone();
                    }
                    tag.clear();
                } else {
                    tag.push(' ');
                }
            }
            let disposition = disposition.split_whitespace().next().unwrap_or("").to_string();
            let mut p = if self.log.log_rule_numbers {
                let n = self.get(chain).log;
                self.get_mut(chain).log += 1;
                sprintf3(&self.log.logformat, &cname, Some(n), &disposition)
            } else {
                sprintf3(&self.log.logformat, &cname, None, &disposition)
            };
            p.push_str(&tag);
            if p.len() > 29 {
                p = format!("{} ", &p[..28]);
                at.warn(&format!("Log Prefix shortened to \"{}\"", p));
            }
            has_text = true;
            if level.starts_with("NFLOG") {
                prefix = format!("{} --nflog-prefix \"{}\"", level, p);
            } else if level.starts_with("LOGMARK") {
                if p.len() > 13 {
                    p = format!("{}:", &p[..12]);
                }
                prefix = format!("{} --log-prefix \"{}\"", level, p);
            } else {
                let mut options = self.log.logparms.clone();
                if let Some((l, extra)) = split_paren(&level) {
                    level = l;
                    options = format!("{} {} ", options, extra).replace(',', " ");
                }
                prefix = format!("LOG {}--log-level {} --log-prefix \"{}\"", options, level, p);
            }
        }
        let index = if insert { Some(self.insert_ijump(chain, Jump::J, To::Name(&prefix), 0, matches)?) } else { self.add_ijump(chain, Jump::J, To::Name(&prefix), matches)? };
        if let Some(i) = index.filter(|_| has_text) {
            self.get_mut(chain).rules[i].logprefix = true;
        }
        Ok(())
    }

    /// Find or create the logging chain for the given parameters.
    // Perl: Chains.pm::logchain
    pub fn logchain(&mut self, at: &mut Here<'_>, chain: ChainId, j: &LogJump) -> Result<ChainId> {
        let LogJump { level: loglevel, tag: logtag, exceptionrule, disposition, target } = *j;
        let key = format!("{}:{}:{}:{}:{}", loglevel, logtag, exceptionrule.iter().map(|m| format!("{}={}", m.key(), m.value_text())).collect::<Vec<_>>().join(","), disposition, target);
        if let Some(id) = self.get(chain).logchains.get(&key) {
            return Ok(*id);
        }
        let table = self.get(chain).table;
        let seq = self.next_seq(table.name()) - 1;
        let lc = self.new_chain(table, &format!("~log{}", seq))?;
        let logname = self.get(chain).logname.clone();
        self.log_irule_limit(at, lc, &LogRule::new(loglevel, &logname, disposition, logtag), Vec::new())?;
        self.add_ijump(lc, Jump::J, To::Name(target), exceptionrule.to_vec())?;
        self.get_mut(chain).logchains.insert(key, lc);
        Ok(lc)
    }

    /// `log_irule` with the default limit and chain log name.
    // Perl: Chains.pm::log_irule
    pub fn log_irule(&mut self, at: &mut Here<'_>, level: &str, chain: ChainId, disposition: &str, matches: Vec<Match>) -> Result<()> {
        let logname = self.get(chain).logname.clone();
        self.log_irule_limit(at, chain, &LogRule::new(level, &logname, disposition, ""), matches)
    }
}

/// `level(opts)` -> (level, opts)
fn split_paren(level: &str) -> Option<(String, String)> {
    let inner = level.strip_suffix(')')?;
    let (l, o) = inner.split_once('(')?;
    (!l.is_empty()).then(|| (l.to_string(), o.to_string()))
}

/// The subset of sprintf that LOGFORMAT permits (`%s`, `%d`, `%%`).
fn sprintf3(fmt: &str, chain: &str, number: Option<u32>, disposition: &str) -> String {
    let mut out = String::new();
    let mut args: Vec<String> = vec![chain.to_string()];
    if let Some(n) = number {
        args.push(n.to_string());
    }
    args.push(disposition.to_string());
    let mut it = args.into_iter();
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('s') | Some('d') => out.push_str(&it.next().unwrap_or_default()),
            Some(o) => {
                out.push('%');
                out.push(o);
            }
            None => out.push('%'),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::{Chains, Table};
    use crate::diag::{Diag, Location};
    use crate::family::Family;

    fn chains() -> Chains {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.log = LogCfg { logformat: "%s %s ".into(), logparms: String::new(), logtagonly: false, log_rule_numbers: false, loglimit: parse_limit("-m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip ") };
        c
    }

    fn last(c: &Chains, id: ChainId) -> String {
        crate::chains::emit::format_rule(c.get(id), c.get(id).rules.last().unwrap(), crate::chains::heredoc::Quote::Raw)
    }

    #[test]
    fn log_prefix_and_limit() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        c.log_irule_limit(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogRule::new("6", "INPUT", "REJECT", ""), vec![]).unwrap();
        assert_eq!(last(&c, f), "-A INPUT -m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip -j LOG --log-level 6 --log-prefix \"INPUT REJECT \"");
    }

    #[test]
    fn long_prefix_is_shortened_with_warning() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        let mut d = Diag::buffered(1);
        let rule = Location::new("rules", 12);
        c.log_irule_limit(&mut Here { diag: &mut d, location: Some(&rule) }, f, &LogRule::new("6", "averyveryverylongzonename-another", "REJECT", ""), vec![]).unwrap();
        assert!(last(&c, f).contains("--log-prefix \"averyveryverylongzonename-an \""));
        // shown at once, at the entry that logs
        assert_eq!(d.warnings.lines(), ["   WARNING: rules:12: Log Prefix shortened to \"averyveryverylongzonename-an \""]);
    }

    #[test]
    fn empty_level_adds_nothing_and_tag_only() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        c.log_irule_limit(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogRule::new("", "INPUT", "REJECT", ""), vec![]).unwrap();
        assert!(c.get(f).rules.is_empty());
        c.log.logtagonly = true;
        c.log_irule_limit(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogRule::new("info", "INPUT", "DROP", "mytag"), vec![]).unwrap();
        assert!(last(&c, f).ends_with("--log-level info --log-prefix \"mytag DROP \""), "{}", last(&c, f));
    }

    #[test]
    fn log_chain_is_reused() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        let a = c.logchain(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogJump { level: "6", tag: "", exceptionrule: &[], disposition: "DROP", target: "DROP" }).unwrap();
        let b = c.logchain(&mut Here { diag: &mut Diag::buffered(1), location: None }, f, &LogJump { level: "6", tag: "", exceptionrule: &[], disposition: "DROP", target: "DROP" }).unwrap();
        assert_eq!(a, b);
        assert_eq!(c.get(a).name, "~log0");
        assert_eq!(c.get(a).rules.len(), 2);
    }

    #[test]
    fn sprintf_subset() {
        assert_eq!(sprintf3("%s %s ", "a", None, "DROP"), "a DROP ");
        assert_eq!(sprintf3("Shorewall:%s:%s:", "a", None, "DROP"), "Shorewall:a:DROP:");
        assert_eq!(sprintf3("%s %d %s ", "a", Some(3), "DROP"), "a 3 DROP ");
    }

    /// ULOG never reaches the log rules: the level is rejected first, both
    /// as a rule's action and as a log level.
    #[test]
    fn ulog_is_rejected_before_logging() {
        use crate::compiler::tests_support::case_error;
        for rule in ["ULOG\tloc\t$FW\ttcp\t22\n", "ACCEPT:ULOG\tloc\t$FW\ttcp\t22\n"] {
            let e = case_error("v4-two-interfaces", &[("rules", rule)]);
            assert!(e.contains("ULOG logging is no longer supported"), "{}: {}", rule, e);
        }
    }
}
