// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Rendering rules and the `--preview` output (Perl: Chains.pm::format_rule, preview_netfilter_load).

use super::heredoc::{literal, Load, Quote, Sink};
use super::{Chain, Chains, Match, Rule, Table};

/// Write one match as iptables text (with a leading space). This,
/// [`matches_text`] and [`format_rule`] are the only places where matches
/// become text.
pub fn format_match(m: &Match, out: &mut String) {
    let bang = |invert: bool| if invert { " !" } else { "" };
    match m {
        Match::Header { opt, invert, value } => {
            let k = opt.key();
            let dash = if k.len() == 1 { "-" } else { "--" };
            out.push_str(&format!("{} {}{} {}", bang(*invert), dash, k, value));
        }
        Match::Conntrack { option, invert, value } => {
            out.push_str(&format!(" -m conntrack {}{} {}", if *invert { "! " } else { "" }, option, value.trim_end()));
        }
        Match::Module { module, args } => out.push_str(&format!(" -m {} {}", module, args.trim_end())),
    }
}

/// Matches as iptables text, with a trailing space (for the commands of the
/// script that take a rule's matches).
pub fn matches_text(v: &[Match]) -> String {
    let mut s = String::new();
    for m in v {
        format_match(m, &mut s);
    }
    if s.is_empty() {
        s
    } else {
        format!("{} ", s.trim_start())
    }
}

/// The log prefix text at the end of a log rule's target options (see
/// `Rule::logprefix`) and where it starts, or None.
pub fn log_prefix(r: &Rule) -> Option<(usize, &str)> {
    if !r.logprefix {
        return None;
    }
    // The text before the prefix is a validated log level and its options,
    // so the first `-prefix "` is the prefix's own.
    let start = r.targetopts.find("-prefix \"")? + "-prefix \"".len();
    let text = r.targetopts.get(start..)?.strip_suffix('"')?;
    Some((start, text))
}

/// Render one rule as iptables-restore input. `quote` says how the rule's
/// comment and log prefix, which are text from the configuration, are
/// written; the rest of the rule is written as it is, so that it keeps its
/// run-time expansions (`$address`, `$SW_ETH0_ADDRESS`, ...).
// Perl: Chains.pm::format_rule
pub fn format_rule(chain: &Chain, r: &Rule, quote: Quote) -> String {
    if let Some(c) = &r.cmd {
        return c.clone();
    }
    let mut s = format!("-A {}", chain.name);
    // `set` and `geoip` matches are "expensive": emitted last unless nfacct/recent are present.
    let has_special = r.matches.iter().any(|m| matches!(m.opttype(), super::OptType::Nfacct | super::OptType::Recent));
    let expensive = |m: &Match| m.is_expensive();
    for m in &r.matches {
        // `t` (the SAME timeout) is a CONTROL item in Perl: never rendered.
        if m.is_control() || (expensive(m) && !has_special) {
            continue;
        }
        format_match(m, &mut s);
    }
    if !has_special {
        for m in r.matches.iter().filter(|m| expensive(m)) {
            format_match(m, &mut s);
        }
    }
    if let Some(j) = r.jump {
        if !r.target.is_empty() {
            let flag = match j {
                super::Jump::G => 'g',
                _ => 'j',
            };
            s.push_str(&format!(" -{} {}", flag, r.target));
            if !r.targetopts.is_empty() {
                s.push(' ');
                match log_prefix(r) {
                    Some((start, text)) => {
                        s.push_str(&r.targetopts[..start]);
                        s.push_str(&literal(text, quote));
                        s.push('"');
                    }
                    None => s.push_str(&r.targetopts),
                }
            }
        }
    }
    if !r.comment.is_empty() {
        s.push_str(&format!(" -m comment --comment \"{}\"", literal(&r.comment, quote)));
    }
    s
}

/// Tables that exist for this configuration, `filter` last.
// Perl: Chains.pm::valid_tables
pub fn valid_tables(raw: bool, nat: bool, mangle: bool) -> Vec<Table> {
    let mut v = Vec::new();
    if raw {
        v.push(Table::Raw);
    }
    if nat {
        v.push(Table::Nat);
    }
    if mangle {
        v.push(Table::Mangle);
    }
    v.push(Table::Filter);
    v
}

/// The `--preview` text (Perl's `*_mode1` functions and `emitstd`).
struct Preview {
    out: String,
}

impl Preview {
    fn line(&mut self, indent: usize, s: &str) {
        // emitstd turns each 8 columns of indentation into a tab
        for _ in 0..indent / 8 {
            self.out.push('\t');
        }
        for _ in 0..indent % 8 {
            self.out.push(' ');
        }
        self.out.push_str(s);
        self.out.push('\n');
    }
}

impl Sink for Preview {
    const PREVIEW: bool = true;

    fn open(&mut self) {
        self.out.push('\n');
        self.line(4, "cat << __EOF__ >&3");
    }

    fn close(&mut self) {
        self.out.push_str("__EOF__\n\n");
    }

    fn text(&mut self, line: &str) {
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn command(&mut self, level: u32, line: &str) {
        self.line(4 + 4 * level as usize, line);
    }
}

/// The conditional declaration of a chain created by Docker (DOCKER=Yes), or
/// None for any other chain. `preview` reproduces the misspelled
/// `$g_dockeisostage` test of Perl's preview_netfilter_load.
// Perl: Chains.pm::create_netfilter_load / preview_netfilter_load
pub fn docker_chain_decl(name: &str, preview: bool) -> Option<String> {
    let var = match name {
        "DOCKER" => "-n \"$g_docker\"",
        "DOCKER-ISOLATION" => "-n \"$g_dockeriso\"",
        "DOCKER-INGRESS" => "-n \"$g_dockeringress\"",
        "DOCKER-USER" => "-n \"$g_dockeruser\"",
        n if n.starts_with("DOCKER-ISOLATION") => {
            if preview {
                "\"$g_dockeisostage\""
            } else {
                "-n \"$g_dockerisostage\""
            }
        }
        _ => return None,
    };
    Some(format!("[ {} ] && echo \":{} - [0:0]\" >&3", var, name))
}

/// The text of `--preview`: the iptables-restore input for every table.
// Perl: Chains.pm::preview_netfilter_load
pub fn preview_netfilter_load(chains: &Chains, tables: &[Table], test: bool) -> String {
    let mut l = Load::new(Preview { out: String::new() });
    l.enter_cat();
    l.text("#");
    if !test {
        l.text("# Generated by Shorewall");
    }
    l.text("#");
    l.tables(chains, tables, false);
    l.enter_cmd();
    let mut out = l.into_sink().out;
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chains::{Jump, Match};
    use crate::family::Family;

    #[test]
    fn rule_formatting() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        let f = c.new_standard_chain("fw-net").unwrap();
        c.add_ijump(f, Jump::J, "ACCEPT", vec![Match::state("ESTABLISHED,RELATED")]).unwrap();
        let mut rule = c.get(f).rules[0].clone();
        assert_eq!(format_rule(c.get(f), &rule, Quote::Raw), "-A fw-net -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
        c.get_mut(f).complete = false;
        c.add_ijump(f, Jump::J, "DROP", vec![Match::p("udp"), Match::dport("67:68"), Match::s("! 1.2.3.4"), Match::module("set", "x"), Match::module("limit", "--limit 1/s")]).unwrap();
        rule = c.get(f).rules[1].clone();
        assert_eq!(format_rule(c.get(f), &rule, Quote::Raw), "-A fw-net -p udp --dport 67:68 ! -s 1.2.3.4 -m limit --limit 1/s -m set x -j DROP");
        let mut r2 = rule.clone();
        r2.target = "REJECT".into();
        r2.targetopts = "--reject-with tcp-reset".into();
        r2.comment = "Ping".into();
        r2.matches.clear();
        assert_eq!(format_rule(c.get(f), &r2, Quote::Raw), "-A fw-net -j REJECT --reject-with tcp-reset -m comment --comment \"Ping\"");
    }

    /// The comment and a log prefix are text from the configuration: for the
    /// script they are escaped for iptables-restore and the here-document;
    /// the preview shows them as they are.
    #[test]
    fn comment_and_log_prefix_quoting() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        c.log.logformat = "q\"$`\\%s:".into();
        let f = c.new_standard_chain("fw-net").unwrap();
        c.comment = "a \"b\" $(id) `id` \\c".into();
        c.log_irule_limit(&mut crate::diag::Here { diag: &mut crate::diag::Diag::buffered(1), location: None }, f, &crate::chains::logging::LogRule::new("6", "fw-net", "DROP", ""), vec![]).unwrap();
        let r = c.get(f).rules[0].clone();
        assert_eq!(log_prefix(&r).map(|(_, t)| t), Some("q\"$`\\fw-net:"));
        assert_eq!(format_rule(c.get(f), &r, Quote::Raw), r#"-A fw-net -j LOG --log-level 6 --log-prefix "q"$`\fw-net:" -m comment --comment "a "b" $(id) `id` \c""#);
        assert_eq!(format_rule(c.get(f), &r, Quote::Script), r#"-A fw-net -j LOG --log-level 6 --log-prefix "q\\"\$\`\\\\fw-net:" -m comment --comment "a \\"b\\" \$(id) \`id\` \\\\c""#);
        // a rule whose target options merely look like a log prefix
        let mut r2 = r.clone();
        r2.logprefix = false;
        r2.comment.clear();
        assert_eq!(format_rule(c.get(f), &r2, Quote::Script), r#"-A fw-net -j LOG --log-level 6 --log-prefix "q"$`\fw-net:""#);
        // ordinary text is unchanged
        c.comment = "Ping".into();
        c.log.logformat = "%s %s ".into();
        c.log_irule_limit(&mut crate::diag::Here { diag: &mut crate::diag::Diag::buffered(1), location: None }, f, &crate::chains::logging::LogRule::new("6", "fw-net", "DROP", ""), vec![]).unwrap();
        let r3 = c.get(f).rules[1].clone();
        assert_eq!(format_rule(c.get(f), &r3, Quote::Script), format_rule(c.get(f), &r3, Quote::Raw));
    }

    #[test]
    fn preview_shape() {
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(true, true, true).unwrap();
        let input = c.find(Table::Filter, "INPUT").unwrap();
        let b = c.new_standard_chain("Broadcast").unwrap();
        c.add_ijump(input, Jump::J, b, vec![]).unwrap();
        c.add_commands(b, &["for address in $ALL_BCASTS; do"]);
        c.incr_cmd_level(b);
        c.add_ijump(b, Jump::J, "DROP", vec![Match::d("$address")]).unwrap();
        c.decr_cmd_level(b);
        c.add_commands(b, &["done"]);
        let out = preview_netfilter_load(&c, &[Table::Filter], true);
        let expect = "\n    cat << __EOF__ >&3\n#\n#\n*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n:Broadcast - [0:0]\n:reject - [0:0]\n-A INPUT -j Broadcast\n__EOF__\n\n    for address in $ALL_BCASTS; do\n\techo \"-A Broadcast -d $address -j DROP\" >&3\n    done\n\n    cat << __EOF__ >&3\nCOMMIT\n__EOF__\n\n\n";
        assert_eq!(out, expect);
    }
}
