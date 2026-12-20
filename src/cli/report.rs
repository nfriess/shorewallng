// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Shared pieces of the reporting commands: the
//! context they run in ([`Rep`]: the shell CLI's `g_*` globals for show,
//! dump, hits and logwatch) and the text filters that lib.cli builds from
//! awk, sed, sort and `read` loops, as pure functions over recorded tool
//! output.
//!
//! Every system tool runs through [`System`], so the unit tests use
//! [`crate::system::FakeSystem`]. Tools are looked up in the configuration's
//! PATH (lib.common mywhich); bare `ip` and `tc` are used where lib.cli uses
//! them, `$IP` where it uses that. Sorting is bytewise (the shell's `sort`
//! follows the locale; the side-by-side tests run both with LC_ALL=C).

use super::env::{CliConf, CliEnv};
use super::script::{RunFlags, Runner, DEFAULT_PATH};
use super::{Globals, Output};
use crate::family::Family;
use crate::system::{CmdOutput, System};
use std::cell::OnceCell;
use std::path::{Path, PathBuf};

/// The state of one reporting command.
pub struct Rep<'a> {
    pub env: &'a CliEnv,
    pub cc: &'a CliConf,
    pub g: &'a Globals,
    pub sys: &'a dyn System,
    /// PATH for the tools: the configuration's, or the shell CLI's default.
    pub path: String,
    /// `g_ipt_options`: `-nv`, or `-xnv` with `-x`.
    pub exact: bool,
    /// `g_ipt_options1`: `--line-numbers` (`-l`).
    pub line_numbers: bool,
    /// VERBOSITY (show `-v` and logwatch `-v`/`-q` change it).
    pub verbosity: i32,
    /// `g_showmacs` (`-m`).
    pub showmacs: bool,
    /// `g_routecache` (`-c`).
    pub routecache: bool,
    date: OnceCell<String>,
}

impl<'a> Rep<'a> {
    pub fn new(env: &'a CliEnv, cc: &'a CliConf, g: &'a Globals, sys: &'a dyn System) -> Rep<'a> {
        Rep {
            env,
            cc,
            g,
            sys,
            path: cc.path.clone().unwrap_or_else(|| DEFAULT_PATH.to_string()),
            exact: g.exact,
            line_numbers: false,
            verbosity: cc.verbosity,
            showmacs: false,
            routecache: false,
            date: OnceCell::new(),
        }
    }

    pub fn family(&self) -> Family {
        self.env.family
    }

    pub fn v4(&self) -> bool {
        self.env.family == Family::Ipv4
    }

    /// `4` or `6`, for `ip -4` and friends.
    pub fn fam(&self) -> &'static str {
        if self.v4() {
            "4"
        } else {
            "6"
        }
    }

    /// BACKEND=nftables: the reports list shorewallng's nftables table
    /// ([`super::nft`]) where they would run iptables.
    pub fn nftables(&self) -> bool {
        self.cc.backend == crate::backend::Backend::Nftables
    }

    /// `$g_tool`: IPTABLES or IP6TABLES, resolved by get_config (root only).
    pub fn tool(&self) -> &str {
        &self.cc.iptables
    }

    /// `$g_ipt_options $g_ipt_options1` as words.
    pub fn ipt_options(&self) -> Vec<&'static str> {
        let mut v = vec![if self.exact { "-xnv" } else { "-nv" }];
        if self.line_numbers {
            v.push("--line-numbers");
        }
        v
    }

    /// lib.common mywhich in the configuration's PATH.
    pub fn which(&self, name: &str) -> Option<String> {
        self.sys.which_in_path(name, &self.path).map(|p| p.display().to_string())
    }

    fn resolve(&self, prog: &str) -> Option<String> {
        if prog.contains('/') {
            Some(prog.to_string())
        } else {
            self.which(prog)
        }
    }

    /// Run a tool; its standard error goes to ours, as in the shell. A tool
    /// that cannot be found is reported as the shell would (`not found`).
    pub fn run(&self, prog: &str, args: &[&str]) -> Option<CmdOutput> {
        let Some(p) = self.resolve(prog) else {
            eprintln!("{}: not found", prog);
            return None;
        };
        match self.sys.run(&p, args) {
            Ok(o) => {
                eprint!("{}", o.stderr);
                Some(o)
            }
            Err(e) => {
                eprintln!("{}: {}", prog, e);
                None
            }
        }
    }

    /// The standard output of a tool (empty if it could not run).
    pub fn stdout(&self, prog: &str, args: &[&str]) -> String {
        self.run(prog, args).map(|o| o.stdout).unwrap_or_default()
    }

    /// Run a tool and append its standard output.
    pub fn cat(&self, out: &mut Output, prog: &str, args: &[&str]) -> i32 {
        match self.run(prog, args) {
            Some(o) => {
                out.text(&o.stdout);
                o.status
            }
            None => 127,
        }
    }

    /// lib.common qt: does the command succeed (all output discarded)?
    pub fn quiet(&self, prog: &str, args: &[&str]) -> bool {
        let Some(p) = self.resolve(prog) else { return false };
        self.sys.run(&p, args).map(|o| o.status == 0).unwrap_or(false)
    }

    /// `$(date)`.
    pub fn date(&self) -> String {
        self.date
            .get_or_init(|| match self.sys.run("date", &[]) {
                Ok(o) if o.status == 0 => o.stdout.trim_end_matches('\n').to_string(),
                _ => self.sys.localtime(self.sys.now()).ctime(),
            })
            .clone()
    }

    /// `$g_product $SHOREWALL_VERSION <what> at $g_hostname - $(date)`.
    pub fn header(&self, what: &str) -> String {
        format!("{} {} {} at {} - {}", self.env.display_product(), crate::VERSION, what, self.env.hostname, self.date())
    }

    /// A file's contents as `$(cat file)` gives them (trailing newlines
    /// removed), if it can be read.
    pub fn read(&self, path: &Path) -> Option<String> {
        self.sys.read_file(path).ok().map(|s| s.trim_end_matches('\n').to_string())
    }

    /// lib.cli show_reset.
    pub fn show_reset(&self, out: &mut Output) {
        if let Some(t) = self.read(&self.env.vardir.join("restarted")) {
            out.line(&format!("Counters reset {}", t));
            out.line("");
        }
    }

    /// lib.cli show_proc.
    pub fn show_proc(&self, out: &mut Output, path: &str) {
        if let Some(t) = self.read(Path::new(path)) {
            out.line(&format!("   {} = {}", path, t));
        }
    }

    /// lib.common find_file: the first CONFIG_PATH directory with the file,
    /// else the configuration directory.
    pub fn find_file(&self, name: &str) -> PathBuf {
        for d in &self.cc.config_path {
            let f = d.join(name);
            if f.is_file() {
                return f;
            }
        }
        self.env.config_dir().join(name)
    }

    /// The run_it environment for `$VARDIR/firewall info` (show_status).
    pub fn runner(&self) -> Runner {
        Runner {
            shell: self.cc.shell.clone(),
            vardir: self.env.vardir.clone(),
            path: self.path.clone(),
            verbosity: self.verbosity.min(2),
            flags: RunFlags { debugging: self.g.debugging, noroutes: self.g.noroutes, timestamp: self.g.timestamp, ..RunFlags::default() },
            restorefile: self.cc.restorefile.clone(),
            syslog_errors: false,
        }
    }

    /// Pass text through a user filter file (`scfilter`, `dumpfilter`) when
    /// one exists: it runs with the interpreter named on its `#!` line, or
    /// SHOREWALL_SHELL.
    // Perl/shell: lib.cli show_connections_filter, dump_filter
    pub fn user_filter(&self, name: &str, text: String) -> String {
        let f = self.find_file(name);
        if !f.is_file() {
            return text;
        }
        let first = std::fs::read_to_string(&f).unwrap_or_default().lines().next().unwrap_or("").to_string();
        let command = first.strip_prefix("#!").map(str::to_string).unwrap_or_else(|| self.cc.shell.clone());
        let mut words = command.split_whitespace();
        let Some(prog) = words.next() else { return text };
        let fs = f.display().to_string();
        let mut args: Vec<&str> = words.collect();
        args.push(&fs);
        match self.sys.run_input(prog, &args, &text) {
            Ok(o) => {
                eprint!("{}", o.stderr);
                o.stdout
            }
            Err(e) => {
                eprintln!("{}: {}", prog, e);
                String::new()
            }
        }
    }
}

/// lib.cli heading: a blank line, the text, a blank line.
pub fn heading(out: &mut Output, s: &str) {
    out.line("");
    out.line(s);
    out.line("");
}

/// The fields of a line as the shell's `read a b c` assigns them: backslash
/// escapes are removed (`read` without `-r`), fields split on blanks, and
/// the last variable takes the rest of the line (trimmed).
pub fn read_fields(line: &str, n: usize) -> Vec<String> {
    let mut s = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(d) = chars.next() {
                s.push(d);
            }
        } else {
            s.push(c);
        }
    }
    let blank = |c: char| c == ' ' || c == '\t' || c == '\n';
    let mut out = Vec::with_capacity(n);
    let mut rest = s.trim_start_matches(blank);
    for i in 0..n {
        if i + 1 == n {
            out.push(rest.trim_end_matches(blank).to_string());
            break;
        }
        let end = rest.find(blank).unwrap_or(rest.len());
        out.push(rest[..end].to_string());
        rest = rest[end..].trim_start_matches(blank);
    }
    out
}

/// The words of a string, as an unquoted `echo $x` prints them.
pub fn echo_words(s: &str) -> String {
    s.split([' ', '\t', '\n']).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

/// show's `-b`: drop the rules whose counters are zero, and the chains left
/// empty (lib.cli brief_output).
pub fn brief_output(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines();
    let (mut h1, mut h2) = (String::new(), String::new());
    let mut printed = false;
    let zero = static_re!(r"^ +0 +0 ");
    while let Some(l) = lines.next() {
        if l.starts_with("Chain ") {
            h1 = l.to_string();
            if let Some(n) = lines.next() {
                h2 = n.to_string();
            }
            printed = false;
            continue;
        }
        if zero.is_match(l) {
            continue;
        }
        if l.is_empty() {
            if printed {
                out.push('\n');
            }
            continue;
        }
        if !printed {
            out.push_str(&h1);
            out.push('\n');
            out.push_str(&h2);
            out.push('\n');
            printed = true;
        }
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// The blacklist chains of `iptables -L` (lib.cli show_bl's awk program).
pub fn blacklist_chains(text: &str) -> String {
    let mut out = String::new();
    let mut prnt = false;
    let tilde = static_re!(r"Chain .*~ ");
    for l in text.lines() {
        if l.is_empty() {
            if prnt {
                out.push('\n');
            }
            prnt = false;
        }
        if tilde.is_match(l) || l.contains("Chain dynamic ") {
            prnt = true;
        }
        if prnt {
            out.push_str(l);
            out.push('\n');
        }
    }
    if prnt {
        out.push('\n');
    }
    out
}

/// The members of an ipset as show_bl prints them (lib.cli blacklist_filter).
pub fn blacklist_members(text: &str) -> String {
    let mut out = String::new();
    let mut prnt = false;
    for l in text.lines() {
        if l.starts_with("Members:") {
            out.push_str("Dynamic:\n");
            prnt = true;
            continue;
        }
        if prnt {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// Logical lines of shell `read` input: a line ending in a backslash
/// continues on the next one.
fn logical_lines(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut cur = String::new();
    for l in text.lines() {
        let trailing = l.len() - l.trim_end_matches('\\').len();
        if trailing % 2 == 1 {
            cur.push_str(&l[..l.len() - 1]);
            continue;
        }
        cur.push_str(l);
        v.push(std::mem::take(&mut cur));
    }
    if !cur.is_empty() {
        v.push(cur);
    }
    v
}

/// lib.cli sort_routes: routes ordered by prefix length, longest first, the
/// default route last; whitespace collapsed (`echo $rest`).
pub fn sort_routes(text: &str, family: Family) -> String {
    let maxvlsm = if family == Family::Ipv4 { "032" } else { "128" };
    let vlsm = |s: &str| -> String {
        let v = s.split_once('/').map(|(_, v)| v).unwrap_or("");
        format!("{:03}", v.parse::<i64>().unwrap_or(0))
    };
    let mut keyed: Vec<String> = Vec::new();
    for line in logical_lines(text) {
        let f = read_fields(&line, 3);
        let (dest, second, rest) = (&f[0], &f[1], &f[2]);
        if dest.is_empty() {
            continue;
        }
        let rule = format!("{} {} {}", dest, second, rest);
        let key = match dest.as_str() {
            "default" => "000".to_string(),
            "blackhole" | "local" => {
                if second.contains('/') {
                    vlsm(second)
                } else {
                    maxvlsm.to_string()
                }
            }
            d if d.contains('/') => vlsm(d),
            _ => maxvlsm.to_string(),
        };
        keyed.push(format!("{} {}", key, rule));
    }
    keyed.sort();
    keyed.reverse();
    let mut out = String::new();
    for k in keyed {
        let f = read_fields(&k, 2);
        out.push_str(&echo_words(&f[1]));
        out.push('\n');
    }
    out
}

/// lib.cli find_tables + `sort -u`: the routing tables named by `ip rule`.
pub fn find_tables(rules: &str) -> Vec<String> {
    let mut v: Vec<String> = rules
        .lines()
        .map(|l| read_fields(l.trim_end(), 1).remove(0))
        .map(|r| r.rsplit(' ').next().unwrap_or("").to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// lib.cli spd_filter: the non-empty SPD entries of the family.
pub fn spd_filter(text: &str, family: Family) -> String {
    let mut out = String::new();
    let mut held: Vec<&str> = Vec::new();
    let (mut afok, mut p) = (false, false);
    let flush = |held: &[&str], out: &mut String| {
        for l in held {
            out.push_str(l);
            out.push('\n');
        }
    };
    for l in text.lines() {
        if l.starts_with("src ") {
            if p {
                flush(&held, &mut out);
            }
            afok = if family == Family::Ipv4 { !l.contains(':') } else { !l.contains('.') };
            p = false;
            held.clear();
        }
        if afok {
            held.push(l);
        }
        if l.contains("tmpl") {
            p = afok;
        }
    }
    if p {
        flush(&held, &mut out);
    }
    out
}

/// show_ipsec's SAD listing without the keys (`egrep -v
/// '[[:space:]]+(auth-trunc|enc )'`).
pub fn sad_filter(text: &str) -> String {
    let re = static_re!(r"[ \t\n\r\f\v]+(auth-trunc|enc )");
    text.lines().filter(|l| !re.is_match(l)).map(|l| format!("{}\n", l)).collect()
}

/// lib.cli show_event: the entries of one xt_recent list of the family,
/// with the ages of their packets.
pub fn show_event(text: &str, family: Family, currenttime: i64) -> String {
    let triple = static_re!(r"([0-9]{3}) ");
    let mut out = String::new();
    for l in text.lines() {
        let f = read_fields(l, 8);
        let address = &f[0];
        if address.contains('.') {
            if family != Family::Ipv4 {
                continue;
            }
        } else if address.contains(':') {
            if family != Family::Ipv6 {
                continue;
            }
        } else {
            continue;
        }
        let oldest: i64 = f[6].parse().unwrap_or(0);
        let (mut t1, mut t2) = (String::new(), String::new());
        for (count, time) in f[7].split_whitespace().enumerate() {
            let time = time.strip_suffix(',').unwrap_or(time);
            let t = currenttime.wrapping_sub(time.parse::<i64>().unwrap_or(0));
            let t = if t < 10 {
                format!("000{}", t)
            } else if t < 100 {
                format!("00{}", t)
            } else if t < 1000 {
                format!("0{}", t)
            } else {
                t.to_string()
            };
            if (count as i64) < oldest {
                t2.push(' ');
                t2.push_str(&t);
            } else {
                t1.push(' ');
                t1.push_str(&t);
            }
        }
        let mut times = format!("{}{}", t1, t2);
        if !times.is_empty() {
            times = triple.replace_all(&format!("{} ", times), ".$1, ").into_owned();
            times = times.strip_suffix(", ").map(str::to_string).unwrap_or(times);
        }
        out.push_str(&format!("   {} : {}\n", address, times));
    }
    out
}

/// `show zones` from `$VARDIR/zones`.
pub fn zones_text(text: &str) -> String {
    let mut out = String::new();
    for l in text.lines() {
        let f = read_fields(l, 3);
        out.push_str(&format!("{} ({})\n", f[0], f[1]));
        for host in f[2].split_whitespace() {
            if host == "exclude" {
                out.push_str("  exclude:\n");
            } else {
                out.push_str(&format!("   {}\n", host));
            }
        }
    }
    out.push('\n');
    out
}

/// GNU `sort -k 1,2` key: from the start of the line to the end of the
/// second field (a field is its leading blanks and the non-blanks after).
fn key_1_2(line: &str) -> &str {
    let b = line.as_bytes();
    let mut i = 0;
    for _ in 0..2 {
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        while i < b.len() && b[i] != b' ' && b[i] != b'\t' {
            i += 1;
        }
    }
    &line[..i]
}

/// lib.cli sort_actions: the action records (`?if` lines and continuation
/// lines kept with their action), sorted by action name.
pub fn sort_actions(text: &str) -> String {
    const SEP: &str = "##";
    let ifre = static_re!(r"^\?(if|IF|If)");
    let mut recs: Vec<String> = Vec::new();
    let mut action = String::new();
    let mut ifrec = String::new();
    let mut nr = 0usize;
    for (i, l) in text.lines().enumerate() {
        let n = i + 1;
        if l.starts_with('#') {
            continue;
        }
        if ifre.is_match(l) {
            ifrec = l.to_string();
            nr = n;
            continue;
        }
        if l.starts_with(' ') || l.starts_with('\t') || l.starts_with('?') {
            if !action.is_empty() {
                recs.push(format!("{} {} {}{}", action, n, SEP, l));
            }
            continue;
        }
        action = l.split_whitespace().next().unwrap_or("").to_string();
        if nr != 0 {
            recs.push(format!("{} {} {}{}", action, nr, SEP, ifrec));
            nr = 0;
        }
        recs.push(format!("{} {} {}{}", action, n, SEP, l));
    }
    recs.sort_by(|a, b| key_1_2(a).cmp(key_1_2(b)).then_with(|| a.cmp(b)));
    recs.iter().map(|r| format!("{}\n", r.rfind(SEP).map(|p| &r[p + SEP.len()..]).unwrap_or(r))).collect()
}

/// A shipped file of the merged share tree as the family sees it: `?if`
/// blocks on `__IPV4` / `__IPV6` are resolved (their directives dropped),
/// so the text matches Shorewall's per-family file. Blocks on any other
/// condition are kept as written.
pub fn family_view(text: &str, family: Family) -> String {
    // per open ?if: Some(state) for a family block, None for another one
    #[derive(Clone, Copy)]
    struct Fam {
        /// a branch of this block was already taken
        taken: bool,
        /// the current branch is active
        active: bool,
    }
    let known = |cond: &str| -> Option<bool> {
        let c = cond.trim();
        let (neg, c) = match c.strip_prefix('!') {
            Some(r) => (true, r.trim()),
            None => (false, c),
        };
        let v = match c {
            "__IPV4" => family == Family::Ipv4,
            "__IPV6" => family == Family::Ipv6,
            _ => return None,
        };
        Some(v != neg)
    };
    let directive = |l: &str| -> Option<(String, String)> {
        let t = l.trim_start();
        let rest = t.strip_prefix('?')?;
        let word_end = rest.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(rest.len());
        Some((rest[..word_end].to_ascii_lowercase(), rest[word_end..].to_string()))
    };
    let mut stack: Vec<Option<Fam>> = Vec::new();
    let emitting = |stack: &[Option<Fam>]| stack.iter().all(|s| s.is_none_or(|f| f.active));
    // replace the innermost block (the callers have just seen it)
    let set_top = |stack: &mut [Option<Fam>], v: Option<Fam>| {
        if let Some(t) = stack.last_mut() {
            *t = v;
        }
    };
    let mut out = String::new();
    for l in text.lines() {
        if let Some((word, arg)) = directive(l) {
            match word.as_str() {
                "if" => {
                    let outer = emitting(&stack);
                    match known(&arg) {
                        Some(v) => stack.push(Some(Fam { taken: v, active: v })),
                        None => {
                            if outer {
                                out.push_str(l);
                                out.push('\n');
                            }
                            stack.push(None);
                        }
                    }
                    continue;
                }
                "elsif" | "else" | "endif" => {
                    let top = stack.last().copied();
                    let parent = emitting(&stack[..stack.len().saturating_sub(1)]);
                    match top {
                        Some(Some(mut f)) => {
                            match word.as_str() {
                                "endif" => {
                                    stack.pop();
                                }
                                "else" => {
                                    f.active = !f.taken;
                                    f.taken = true;
                                    set_top(&mut stack, Some(f));
                                }
                                _ => match known(&arg) {
                                    Some(v) => {
                                        f.active = !f.taken && v;
                                        f.taken |= v;
                                        set_top(&mut stack, Some(f));
                                    }
                                    None if f.taken => {
                                        f.active = false;
                                        set_top(&mut stack, Some(f));
                                    }
                                    None => {
                                        // the rest of the block becomes a kept
                                        // `?if <cond>` block
                                        if parent {
                                            out.push_str(&format!("?if{}\n", arg));
                                        }
                                        set_top(&mut stack, None);
                                    }
                                },
                            }
                            continue;
                        }
                        Some(None) => {
                            if word == "endif" {
                                stack.pop();
                            }
                            if parent {
                                out.push_str(l);
                                out.push('\n');
                            }
                            continue;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        if emitting(&stack) {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

/// One line of `show macros` (lib.cli show_macro): the macro's name and
/// the sentence after "This macro" in its file, if it has one.
pub fn macro_line(file_name: &str, text: &str) -> Option<String> {
    let desc: Vec<String> = text.lines().filter(|l| l.contains("This macro")).map(|l| l.replacen("This macro ", "", 1)).collect();
    let desc = desc.join("\n");
    let desc = desc.trim_end_matches('\n');
    if desc.is_empty() {
        return None;
    }
    let name = file_name.split_once('.').map(|(_, n)| n).unwrap_or(file_name);
    let desc = desc.rfind('.').map(|p| &desc[..p]).unwrap_or(desc);
    let desc = desc.strip_prefix('#').unwrap_or(desc);
    let tabs = if name.chars().count() > 5 { "\t" } else { "\t\t" };
    Some(format!("  {}{}{}\n", name, tabs, desc))
}

/// The classes of `tc class show` that have a leaf qdisc (show_one_classifier).
pub fn leaf_classes(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.contains("leaf ") && !l.contains(" hfsc"))
        .map(|l| {
            let after = l.rfind("leaf ").map(|p| &l[p + 5..]).unwrap_or(l);
            after.split(' ').next().unwrap_or("").to_string()
        })
        .map(|c| read_fields(&c, 1).remove(0))
        .filter(|c| !c.is_empty())
        .collect()
}

/// The interface names of `ip -o link list` (`read inx interface details`,
/// `${interface%:}`, `${device%@*}`).
pub fn link_names(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| read_fields(l, 3).swap_remove(1))
        .filter(|i| !i.is_empty())
        .map(|i| {
            let i = i.strip_suffix(':').unwrap_or(&i).to_string();
            match i.rfind('@') {
                Some(p) => i[..p].to_string(),
                None => i,
            }
        })
        .collect()
}

/// The tables of `iptaccount -a` (`grep '^Found table:' | cut -d ' ' -f 3`).
pub fn iptaccount_tables(text: &str) -> Vec<String> {
    text.lines().filter(|l| l.starts_with("Found table:")).map(|l| l.split(' ').nth(2).unwrap_or("").to_string()).collect()
}

/// IPv6 conntrack entries from /proc as show_connections prints them.
pub fn shorten_v6(text: &str) -> String {
    let a = static_re!("0000:");
    let b = static_re!(":::+");
    let c = static_re!(":0+");
    text.lines()
        .map(|l| {
            let l = a.replace_all(l, ":");
            let l = b.replace_all(&l, "::");
            let l = c.replace_all(&l, ":");
            format!("{}\n", l)
        })
        .collect()
}

/// Translate a POSIX basic regular expression (grep, sed) to regex-lite
/// syntax: `\( \) \{ \} \| \+ \?` are the operators, the bare characters
/// are literal.
pub fn bre(pattern: &str) -> String {
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    let mut in_bracket = false;
    while let Some(c) = chars.next() {
        if in_bracket {
            if c == ']' {
                in_bracket = false;
            }
            if c == '\\' {
                out.push_str("\\\\");
            } else {
                out.push(c);
            }
            continue;
        }
        match c {
            '\\' => match chars.next() {
                Some(d @ ('(' | ')' | '{' | '}' | '|' | '+' | '?')) => out.push(d),
                Some('<') | Some('>') => out.push_str("\\b"),
                Some(d @ ('b' | 'B' | 'w' | 'W' | 's' | 'S')) => {
                    out.push('\\');
                    out.push(d);
                }
                Some(d) => out.push_str(&regex_lite::escape(&d.to_string())),
                None => out.push_str("\\\\"),
            },
            '(' | ')' | '{' | '}' | '|' | '+' | '?' => {
                out.push('\\');
                out.push(c);
            }
            '[' => {
                in_bracket = true;
                out.push(c);
                if let Some(c) = chars.next_if_eq(&'^') {
                    out.push(c);
                }
                if chars.peek() == Some(&']') {
                    out.push_str("\\]");
                    chars.next();
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// A regular expression from user input: a BRE if it compiles, else the
/// literal text.
pub fn user_regex(pattern: &str) -> regex_lite::Regex {
    regex_lite::Regex::new(&bre(pattern)).unwrap_or_else(|_| valid_regex(&regex_lite::escape(pattern)))
}

/// Compile a pattern that is valid by construction: a fixed pattern, or one
/// whose variable parts went through `regex_lite::escape`.
pub fn valid_regex(pattern: &str) -> regex_lite::Regex {
    // invariant: callers pass only fixed patterns (exercised by the unit
    // tests) and escaped text; a size limit is out of reach for these
    regex_lite::Regex::new(pattern).expect("pattern valid by construction")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_fields_like_the_shell() {
        assert_eq!(read_fields("  a  b   c d  ", 3), vec!["a", "b", "c d"]);
        assert_eq!(read_fields("a", 3), vec!["a", "", ""]);
        assert_eq!(read_fields("x\\ y\\\\z w", 2), vec!["x", "y\\z w"]);
        assert_eq!(echo_words(" a \t b  "), "a b");
    }

    #[test]
    fn brief_drops_unused_rules() {
        let t = "Chain INPUT (policy DROP 0 packets, 0 bytes)\n pkts bytes target\n    0     0 ACCEPT all\n    5   300 DROP   all\n\nChain FORWARD (policy DROP 0 packets, 0 bytes)\n pkts bytes target\n    0     0 ACCEPT all\n\n";
        assert_eq!(brief_output(t), "Chain INPUT (policy DROP 0 packets, 0 bytes)\n pkts bytes target\n    5   300 DROP   all\n\n");
        // the opens form has no chain headings: two empty heading lines
        assert_eq!(brief_output("1  3 120 ACCEPT\n"), "\n\n1  3 120 ACCEPT\n");
    }

    #[test]
    fn blacklist_filters() {
        let t = "Chain INPUT (policy ACCEPT)\nx\n\nChain dynamic (4 references)\n pkts bytes target\n    1    60 DROP all 1.2.3.4\n\nChain blacklst~ (1 references)\ny\n\nChain OUTPUT (policy ACCEPT)\n";
        assert_eq!(blacklist_chains(t), "Chain dynamic (4 references)\n pkts bytes target\n    1    60 DROP all 1.2.3.4\n\nChain blacklst~ (1 references)\ny\n\n");
        assert_eq!(blacklist_chains("Chain dynamic (1 references)\nz"), "Chain dynamic (1 references)\nz\n\n");
        assert_eq!(blacklist_members("Name: SW_DBL4\nType: hash:net\nMembers:\n1.2.3.4 timeout 60\n"), "Dynamic:\n1.2.3.4 timeout 60\n");
    }

    #[test]
    fn routes_sort_longest_prefix_first() {
        let t = "default via 10.1.0.1 dev eth0 \n10.1.0.0/24 dev eth0 proto kernel scope link src 10.1.0.2 \n10.20.0.0/16 via 10.2.0.254 dev eth1\nlocal 10.1.0.2 dev eth0 table local proto kernel scope host src 10.1.0.2\nbroadcast 10.1.0.255 dev eth0\nblackhole 10.0.0.0/8 \n";
        assert_eq!(
            sort_routes(t, Family::Ipv4),
            "local 10.1.0.2 dev eth0 table local proto kernel scope host src 10.1.0.2\nbroadcast 10.1.0.255 dev eth0\n10.1.0.0/24 dev eth0 proto kernel scope link src 10.1.0.2\n10.20.0.0/16 via 10.2.0.254 dev eth1\nblackhole 10.0.0.0/8\ndefault via 10.1.0.1 dev eth0\n"
        );
        assert_eq!(sort_routes("2001:db8::/64 dev eth0 proto kernel metric 256 pref medium\nfe80::/64 dev eth0\nanycast 2001:db8:: dev eth0\n", Family::Ipv6), "anycast 2001:db8:: dev eth0\nfe80::/64 dev eth0\n2001:db8::/64 dev eth0 proto kernel metric 256 pref medium\n");
        assert_eq!(find_tables("0:\tfrom all lookup local\n10000:\tfrom all fwmark 0x1/0xff lookup ISP1 \n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n32765: from all lookup main\n"), vec!["ISP1", "default", "local", "main"]);
    }

    #[test]
    fn ipsec_filters() {
        let spd = "src 10.0.0.0/24 dst 10.1.0.0/24 \n\tdir out priority 0 \n\ttmpl src 1.2.3.4 dst 5.6.7.8\nsrc ::/0 dst ::/0 \n\tsocket in priority 0 \n\ttmpl src :: dst ::\nsrc 0.0.0.0/0 dst 0.0.0.0/0 \n\tsocket out priority 0 \n";
        assert_eq!(spd_filter(spd, Family::Ipv4), "src 10.0.0.0/24 dst 10.1.0.0/24 \n\tdir out priority 0 \n\ttmpl src 1.2.3.4 dst 5.6.7.8\n");
        assert_eq!(spd_filter(spd, Family::Ipv6), "src ::/0 dst ::/0 \n\tsocket in priority 0 \n\ttmpl src :: dst ::\n");
        assert_eq!(sad_filter("src 1.2.3.4 dst 5.6.7.8\n\tauth-trunc hmac(sha1) 0x00 96\n\tenc cbc(aes) 0x11\n\tproto esp\n"), "src 1.2.3.4 dst 5.6.7.8\n\tproto esp\n");
    }

    #[test]
    fn events_show_packet_ages() {
        let t = "src=10.0.0.1 ttl: 64 last_seen: 5000 oldest_pkt: 1 4000, 4990, 5000\nsrc=2001:db8::1 ttl: 64 last_seen: 5000 oldest_pkt: 0 4000\nbogus\n";
        assert_eq!(show_event(t, Family::Ipv4, 5005), "   src=10.0.0.1 :  0.015, 0.005, 1.005\n");
        assert_eq!(show_event(t, Family::Ipv6, 5005), "   src=2001:db8::1 :  1.005\n");
        assert_eq!(show_event("src=1.2.3.4 ttl: 0 last_seen: 0 oldest_pkt: 0\n", Family::Ipv4, 0), "   src=1.2.3.4 : \n");
    }

    #[test]
    fn zones_listing() {
        assert_eq!(zones_text("fw firewall\nnet ipv4 eth0:0.0.0.0/0 exclude eth0:10.0.0.0/8\n"), "fw (firewall)\nnet (ipv4)\n   eth0:0.0.0.0/0\n  exclude:\n   eth0:10.0.0.0/8\n\n");
    }

    #[test]
    fn actions_sorted_with_their_conditions() {
        let t = "#ACTION\nzeta inline\n?if __ADDRTYPE\nBroadcast inline\n?else\nBroadcast noinline\n?endif\nEstablished inline,\\\n\t     state=ESTABLISHED\nalpha x\n";
        assert_eq!(sort_actions(t), "?if __ADDRTYPE\nBroadcast inline\n?else\nBroadcast noinline\n?endif\nEstablished inline,\\\n\t     state=ESTABLISHED\nalpha x\nzeta inline\n");
        assert_eq!(key_1_2("abc 12 ##x y"), "abc 12");
        assert_eq!(key_1_2(" 12 ##"), " 12 ##");
    }

    #[test]
    fn family_view_resolves_family_blocks() {
        let t = "#c\n?if __IPV4\nA v4\n?else\nA v6\n?endif\n?if __IPV6\nB noinline\n?elsif __ADDRTYPE\nB inline\n?else\nB other\n?endif\n?if __ADDRTYPE\n?if !__IPV6\nC 4\n?endif\nC any\n?endif\nD\n";
        assert_eq!(family_view(t, Family::Ipv4), "#c\nA v4\n?if __ADDRTYPE\nB inline\n?else\nB other\n?endif\n?if __ADDRTYPE\nC 4\nC any\n?endif\nD\n");
        assert_eq!(family_view(t, Family::Ipv6), "#c\nA v6\nB noinline\n?if __ADDRTYPE\nC any\n?endif\nD\n");
    }

    #[test]
    fn macro_descriptions() {
        assert_eq!(macro_line("macro.FTP", "#\n# Shorewall -- /usr/share/shorewall/macro.FTP\n#\n# This macro handles FTP traffic.\n").unwrap(), "  FTP\t\t handles FTP traffic\n");
        assert_eq!(macro_line("macro.Amanda", "# This macro handles Amanda Backup. It\n").unwrap(), "  Amanda\t handles Amanda Backup\n");
        assert!(macro_line("macro.X", "# nothing\n").is_none());
    }

    #[test]
    fn tc_and_link_helpers() {
        assert_eq!(leaf_classes("class htb 1:10 root leaf 110: prio 1 rate 50Mbit\nclass htb 1:1 root rate 1Mbit\nclass hfsc 1:2 leaf 120: x\n"), vec!["110:"]);
        assert_eq!(link_names("1: lo: <LOOPBACK> mtu 65536\\    link/loopback\n5: veth0@if4: <UP> mtu 1500\n"), vec!["lo", "veth0"]);
        assert_eq!(iptaccount_tables("Found table: lan\nx\nFound table: wan\n"), vec!["lan", "wan"]);
        assert_eq!(shorten_v6("ipv6 2 tcp src=2001:0db8:0000:0000:0000:0000:0000:0001\n"), "ipv6 2 tcp src=2001:db8::1\n");
    }

    #[test]
    fn basic_regular_expressions() {
        assert!(user_regex("1.2.3.4").is_match("SRC=1.2.3.4 "));
        assert!(user_regex("a+b").is_match("xa+b"));
        assert!(!user_regex("a+b").is_match("aab"));
        assert!(user_regex("a\\+b").is_match("aab"));
        assert!(user_regex("\\(ab\\)\\{2\\}").is_match("abab"));
        assert!(user_regex("[0-9]\\{1,5\\}/").is_match("22/tcp"));
        assert!(user_regex("(").is_match("a(b"));
        assert!(user_regex("[]x]").is_match("]"));
    }
}
