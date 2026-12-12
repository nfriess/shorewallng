// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Log rules (Perl: Chains.pm::log_irule_limit, logchain).

use super::{ChainId, Chains, Jump, Match, To};
use crate::diag::Result;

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
    vec![Match::new(name, args.trim_end())]
}

impl Chains {
    /// Add (or insert at the head) a LOG rule for `level`. A level of `""` or `"none"` adds nothing.
    /// `limit` empty means "use the default limit".
    // Perl: Chains.pm::log_irule_limit
    #[allow(clippy::too_many_arguments)]
    pub fn log_irule_limit(&mut self, level: &str, chain: ChainId, chn: &str, dispo: &str, limit: &[Match], tag: &str, insert: bool, matches: Vec<Match>) -> Result<()> {
        if level.is_empty() {
            return Ok(());
        }
        let chain_name = if self.action_chain.is_empty() { chn.to_string() } else { self.action_chain.clone() };
        let mut disposition = if self.action_disposition.is_empty() { dispo.to_string() } else { self.action_disposition.clone() };
        let mut matches = matches;
        let has_limit = matches.iter().any(|m| m.name == "limit" || m.name == "hashlimit");
        if !has_limit {
            let l: &[Match] = if limit.is_empty() { &self.log.loglimit } else { limit };
            matches.extend(l.iter().cloned());
        }
        let mut level = level.to_string();
        let prefix;
        if self.log.logformat.trim().is_empty() {
            if level.starts_with("ULOG") || level.starts_with("NFLOG") {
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
                self.warnings.push(format!("Log Prefix shortened to \"{}\"", p));
            }
            if level.starts_with("ULOG") {
                prefix = format!("{} --ulog-prefix \"{}\"", level, p);
            } else if level.starts_with("NFLOG") {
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
        if insert {
            self.insert_ijump(chain, Jump::J, To::Name(&prefix), 0, matches)?;
        } else {
            self.add_ijump(chain, Jump::J, To::Name(&prefix), matches)?;
        }
        Ok(())
    }

    /// Find or create the logging chain for the given parameters.
    // Perl: Chains.pm::logchain
    pub fn logchain(&mut self, chain: ChainId, loglevel: &str, logtag: &str, exceptionrule: &[Match], disposition: &str, target: &str) -> Result<ChainId> {
        let key = format!("{}:{}:{}:{}:{}", loglevel, logtag, exceptionrule.iter().map(|m| format!("{}={}", m.name, m.value)).collect::<Vec<_>>().join(","), disposition, target);
        if let Some(id) = self.get(chain).logchains.get(&key) {
            return Ok(*id);
        }
        let table = self.get(chain).table;
        let seq = self.next_seq(table.name()) - 1;
        let lc = self.new_chain(table, &format!("~log{}", seq))?;
        let logname = self.get(chain).logname.clone();
        self.log_irule_limit(loglevel, lc, &logname, disposition, &[], logtag, false, Vec::new())?;
        self.add_ijump(lc, Jump::J, To::Name(target), exceptionrule.to_vec())?;
        self.get_mut(chain).logchains.insert(key, lc);
        Ok(lc)
    }

    /// `log_irule` with the default limit and chain log name.
    // Perl: Chains.pm::log_irule
    pub fn log_irule(&mut self, level: &str, chain: ChainId, disposition: &str, matches: Vec<Match>) -> Result<()> {
        let logname = self.get(chain).logname.clone();
        self.log_irule_limit(level, chain, &logname, disposition, &[], "", false, matches)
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
    use crate::family::Family;

    fn chains() -> Chains {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        c.log = LogCfg { logformat: "%s %s ".into(), logparms: String::new(), logtagonly: false, log_rule_numbers: false, loglimit: parse_limit("-m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip ") };
        c
    }

    fn last(c: &Chains, id: ChainId) -> String {
        crate::chains::emit::format_rule(c.get(id), c.get(id).rules.last().unwrap())
    }

    #[test]
    fn log_prefix_and_limit() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        c.log_irule_limit("6", f, "INPUT", "REJECT", &[], "", false, vec![]).unwrap();
        assert_eq!(last(&c, f), "-A INPUT -m hashlimit --hashlimit-upto 1/sec --hashlimit-burst 10 --hashlimit-name lograte --hashlimit-mode srcip -j LOG --log-level 6 --log-prefix \"INPUT REJECT \"");
    }

    #[test]
    fn long_prefix_is_shortened_with_warning() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        c.log_irule_limit("6", f, "averyveryverylongzonename-another", "REJECT", &[], "", false, vec![]).unwrap();
        assert!(last(&c, f).contains("--log-prefix \"averyveryverylongzonename-an \""));
        assert_eq!(c.warnings.len(), 1);
    }

    #[test]
    fn empty_level_adds_nothing_and_tag_only() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        c.log_irule_limit("", f, "INPUT", "REJECT", &[], "", false, vec![]).unwrap();
        assert!(c.get(f).rules.is_empty());
        c.log.logtagonly = true;
        c.log_irule_limit("info", f, "INPUT", "DROP", &[], "mytag", false, vec![]).unwrap();
        assert!(last(&c, f).ends_with("--log-level info --log-prefix \"mytag DROP \""), "{}", last(&c, f));
    }

    #[test]
    fn log_chain_is_reused() {
        let mut c = chains();
        let f = c.find(Table::Filter, "INPUT").unwrap();
        let a = c.logchain(f, "6", "", &[], "DROP", "DROP").unwrap();
        let b = c.logchain(f, "6", "", &[], "DROP", "DROP").unwrap();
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
}
