// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The iptables-restore input as written by the script and by `--preview`:
//! rule text inside `cat ... << __EOF__` here-documents, with shell commands
//! (the rules that need run-time values) between them.
//!
//! [`Load`] holds the one state machine (cat mode, command mode, and the
//! switches between them) and the
//! table loop shared by `create_netfilter_load`, `create_stop_load` and
//! `preview_netfilter_load`. A [`Sink`] supplies what differs between the
//! script and the preview: the opening and closing lines and the indentation.
//!
//! The rule text keeps its run-time expansions (`$address`,
//! `$SW_ETH0_ADDRESS`, `${WEBPORT}`, ...), so the here-document delimiter is
//! not quoted. The two parts of a rule that are text from the configuration,
//! its comment and its log prefix, are escaped here instead ([`literal`]), so
//! that the ruleset gets them exactly as written.

use std::borrow::Cow;

use super::emit::{docker_chain_decl, format_rule, log_prefix};
use super::{Chains, Rule, Table, BUILTINS};
use crate::script::quote::heredoc_inner;

/// How text from the configuration (a rule comment, a log prefix) is
/// written inside its double-quoted iptables-restore argument.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Quote {
    /// As it is: the `--preview` text and the rule digests.
    Raw,
    /// For the script, where the rule is a line of an unquoted here-document
    /// or the double-quoted argument of an `echo`/`printf` command.
    Script,
}

/// `text` (a rule comment or log prefix) for the inside of its
/// double-quoted iptables-restore argument. For the script, two layers:
/// iptables-restore's own quoting (`"` and `\` get a backslash), then the
/// here-document's (`\`, `$` and back-quote get a backslash). In an
/// `echo "..."` line, `tables` also escapes each `"`, which completes the
/// double-quote escaping.
pub fn literal(text: &str, quote: Quote) -> Cow<'_, str> {
    if quote == Quote::Raw || !text.contains(['"', '\\', '$', '`']) {
        return Cow::Borrowed(text);
    }
    let restore = text.replace('\\', "\\\\").replace('"', "\\\"");
    Cow::Owned(heredoc_inner(&restore))
}

/// True when the rule's comment or log prefix has a character that an
/// `echo` line cannot pass on as it is: a backslash (which iptables-restore
/// quoting also produces for `"`) is interpreted by some shells' `echo`
/// (dash's), and the script writer turns a run of eight spaces in a command
/// into a tab. Such a rule is written with `printf '%s\n'` instead.
fn needs_printf(r: &Rule) -> bool {
    let odd = |t: &str| t.contains(['"', '\\']) || t.contains("        ");
    odd(&r.comment) || log_prefix(r).is_some_and(odd)
}

/// Where the lines of a load go.
pub trait Sink {
    /// True for the `--preview` text, which writes a rule's comment and log
    /// prefix as they are ([`Quote::Raw`]); the lines are the script's.
    const PREVIEW: bool;
    /// Open a here-document.
    fn open(&mut self);
    /// Close the open here-document.
    fn close(&mut self);
    /// A line of iptables-restore input (inside the here-document).
    fn text(&mut self, line: &str);
    /// A shell command, nested `level` steps of four columns below the
    /// load's own indentation.
    fn command(&mut self, level: u32, line: &str);
    /// As `command`, but the text after the indentation is written exactly
    /// as it is (it contains text from the configuration).
    fn literal_command(&mut self, level: u32, line: &str) {
        self.command(level, line);
    }
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Null,
    Cat,
    Cmd,
}

/// The here-document state machine over a [`Sink`].
pub struct Load<S: Sink> {
    sink: S,
    mode: Mode,
}

impl<S: Sink> Load<S> {
    pub fn new(sink: S) -> Self {
        Load { sink, mode: Mode::Null }
    }

    /// The sink, once the load is complete.
    pub fn into_sink(self) -> S {
        self.sink
    }

    pub fn enter_cat(&mut self) {
        self.sink.open();
        self.mode = Mode::Cat;
    }

    pub fn enter_cmd(&mut self) {
        if self.mode == Mode::Cat {
            self.sink.close();
        }
        self.mode = Mode::Cmd;
    }

    pub fn ensure_cat(&mut self) {
        if self.mode != Mode::Cat {
            self.enter_cat();
        }
    }

    pub fn ensure_cmd(&mut self) {
        if self.mode != Mode::Cmd {
            self.enter_cmd();
        }
    }

    /// A line of iptables-restore input; the caller is in here-document mode.
    pub fn text(&mut self, line: &str) {
        self.sink.text(line);
    }

    /// A shell command between the lines of the load, nested `level` steps
    /// (command mode).
    pub fn command(&mut self, level: u32, line: &str) {
        self.ensure_cmd();
        self.sink.command(level, line);
    }

    /// As [`Self::command`], for a command whose text after the indentation
    /// must be written exactly as it is.
    pub fn literal_command(&mut self, level: u32, line: &str) {
        self.ensure_cmd();
        self.sink.literal_command(level, line);
    }

    /// The sections of `tables`, each ending with COMMIT. `sha1` declares the
    /// two checksum chains in the filter table (the start ruleset only).
    pub fn tables(&mut self, chains: &Chains, tables: &[Table], sha1: bool) {
        let quote = if S::PREVIEW { Quote::Raw } else { Quote::Script };
        for &t in tables {
            self.sink.text(&format!("*{}", t.name()));
            let mut list = Vec::new();
            for b in BUILTINS {
                if let Some(id) = chains.find(t, b) {
                    self.sink.text(&format!(":{} {} [0:0]", b, chains.get(id).policy().unwrap_or("")));
                    list.push(id);
                }
            }
            for id in chains.referenced_sorted(t) {
                let c = chains.get(id);
                if !c.is_builtin() {
                    if let Some(d) = docker_chain_decl(&c.name) {
                        self.ensure_cmd();
                        self.sink.command(0, &d);
                    } else {
                        self.ensure_cat();
                        self.sink.text(&format!(":{} - [0:0]", c.name));
                    }
                    list.push(id);
                }
            }
            if sha1 && t == Table::Filter {
                self.sink.text(":$g_sha1sum1 - [0:0]");
                self.sink.text(":$g_sha1sum2 - [0:0]");
            }
            self.ensure_cat();
            for id in list {
                let c = chains.get(id);
                for r in &c.rules {
                    // a plain rule goes into the here-document; a command, or a rule inside
                    // a command block, is written in command mode
                    if r.cmd.is_none() && r.cmdlevel == 0 {
                        self.ensure_cat();
                        self.sink.text(&format_rule(c, r, quote));
                    } else {
                        self.ensure_cmd();
                        match &r.cmd {
                            Some(cmd) => self.sink.command(r.cmdlevel, cmd),
                            None => {
                                let rule = format_rule(c, r, quote).replace('"', "\\\"");
                                if quote == Quote::Script && needs_printf(r) {
                                    self.sink.literal_command(r.cmdlevel, &format!("printf '%s\\n' \"{}\" >&3", rule));
                                } else {
                                    self.sink.command(r.cmdlevel, &format!("echo \"{}\" >&3", rule));
                                }
                            }
                        }
                    }
                }
            }
            self.ensure_cat();
            self.sink.text("COMMIT");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records the calls, to show the transitions.
    #[derive(Default)]
    struct Trace(Vec<String>);

    impl Sink for Trace {
        const PREVIEW: bool = false;
        fn open(&mut self) {
            self.0.push("open".into());
        }
        fn close(&mut self) {
            self.0.push("close".into());
        }
        fn text(&mut self, line: &str) {
            self.0.push(format!("text {}", line));
        }
        fn command(&mut self, level: u32, line: &str) {
            self.0.push(format!("cmd{} {}", level, line));
        }
    }

    /// In a run-time loop, a rule whose comment needs escapes beyond `echo`'s
    /// is written with `printf '%s\n'`; the others keep `echo`.
    #[test]
    fn loop_rules_with_special_comments_use_printf() {
        use crate::chains::{Jump, Match};
        use crate::family::Family;
        let mut c = Chains::new(Family::Ipv4, true);
        c.initialize_chain_table(false, false, false).unwrap();
        let b = c.new_standard_chain("b").unwrap();
        c.add_commands(b, &["for address in $ALL_BCASTS; do"]);
        c.incr_cmd_level(b);
        c.comment = "x $(id)".into();
        c.add_ijump(b, Jump::J, "DROP", vec![Match::d("$address")]).unwrap();
        c.comment = "a \"b\" \\c".into();
        c.add_ijump(b, Jump::J, "ACCEPT", vec![Match::d("$address")]).unwrap();
        c.decr_cmd_level(b);
        c.add_commands(b, &["done"]);
        let mut l = Load::new(Trace::default());
        l.tables(&c, &[Table::Filter], false);
        let lines = l.into_sink().0;
        assert!(lines.contains(&r#"cmd1 echo "-A b -d $address -j DROP -m comment --comment \"x \$(id)\"" >&3"#.to_string()), "{:?}", lines);
        assert!(lines.contains(&r#"cmd1 printf '%s\n' "-A b -d $address -j ACCEPT -m comment --comment \"a \\\"b\\\" \\\\c\"" >&3"#.to_string()), "{:?}", lines);
    }

    /// `--preview` writes the shell commands of the load as the script does:
    /// the Docker chain declarations (indented, with the script's tests) and
    /// a command nested in a run-time block at its level.
    #[test]
    fn preview_commands_are_the_scripts() {
        use crate::chains::{Jump, Match};
        let mut c = crate::compiler::tests_support::case_ctx("v4-docker");
        let mut rs = crate::compiler::build_ruleset(&mut c).unwrap();
        let chains = &mut rs.chains;
        let b = chains.new_standard_chain("b").unwrap();
        chains.add_commands(b, &["for address in $ALL_BCASTS; do"]);
        chains.incr_cmd_level(b);
        chains.add_commands(b, &["if [ -n \"$address\" ]; then"]);
        chains.incr_cmd_level(b);
        chains.add_ijump(b, Jump::J, "DROP", vec![Match::d("$address")]).unwrap();
        chains.decr_cmd_level(b);
        chains.add_commands(b, &["fi"]);
        chains.decr_cmd_level(b);
        chains.add_commands(b, &["done"]);
        let input = chains.find(Table::Filter, "INPUT").unwrap();
        chains.add_ijump(input, Jump::J, "b", vec![]).unwrap();
        let preview = super::super::emit::preview_netfilter_load(&rs.chains, &rs.tables, true);
        let mut w = crate::script::writer::Writer::new();
        w.push_indent();
        let mut l = Load::new(&mut w);
        l.enter_cat();
        l.tables(&rs.chains, &rs.tables, false);
        l.ensure_cmd();
        // the commands: the indented lines other than the here-documents' `cat`
        let commands = |text: &str| -> Vec<String> { text.lines().filter(|l| l.starts_with([' ', '\t']) && !l.trim_start().starts_with("cat ")).map(String::from).collect() };
        let (p, s) = (commands(&preview), commands(&w.out));
        assert_eq!(p, s);
        for line in [
            "    [ -n \"$g_dockerisostage\" ] && echo \":DOCKER-ISOLATION-STAGE-1 - [0:0]\" >&3",
            "    [ -n \"$g_docker\" ] && echo \":DOCKER - [0:0]\" >&3",
            "\tif [ -n \"$address\" ]; then",
            "\t    echo \"-A b -d $address -j DROP\" >&3",
            "\tfi",
        ] {
            assert!(p.iter().any(|l| l == line), "{:?}: {:#?}", line, p);
        }
    }

    #[test]
    fn mode_transitions() {
        let mut l = Load::new(Trace::default());
        l.ensure_cmd(); // from the initial state: nothing to close
        l.ensure_cat();
        l.ensure_cat();
        l.text("a");
        l.ensure_cmd();
        l.ensure_cmd();
        l.enter_cmd();
        l.enter_cat();
        l.enter_cmd();
        assert_eq!(l.into_sink().0, ["open", "text a", "close", "open", "close"].map(String::from));
    }
}
