// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Reading the firewall log (plan 5.3, phase 12): LOGFILE, busybox
//! `logread` (a `syslogd -C` or `logd -S` circular buffer, as on OpenWrt)
//! and the systemd journal (`LOGFILE=systemd`); `show log`, the log part of
//! `dump`, `hits` and `logwatch`.
//!
//! Perl/shell: lib.cli setup_logread, syslog_circular_buffer, packet_log,
//! search_log, hits_command, logwatch, logwatch_command.

use super::report::{bre, read_fields, user_regex, Rep};
use super::{CliError, Output};
use crate::family::Family;
use crate::system::System;
use regex_lite::Regex;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Where the log lines come from (`g_logread`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogSource {
    /// A readable LOGFILE.
    File(PathBuf),
    /// `journalctl` (LOGFILE=systemd).
    Journal,
    /// busybox `logread`.
    Logread,
}

/// The log as setup_logread finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogReader {
    /// LOGFILE as the headings show it.
    pub logfile: String,
    pub source: LogSource,
}

/// lib.cli syslog_circular_buffer: is a `syslogd -C` or `logd -S` running?
pub fn syslog_circular_buffer(rep: &Rep) -> bool {
    let Some(ps) = rep.which("ps") else { return false };
    let Ok(o) = rep.sys.run(&ps, &["w"]) else { return false };
    o.stdout.lines().any(|l| {
        let f = read_fields(l, 6);
        let path = f[4].as_str();
        let args = f[5].split_whitespace();
        if path == "syslogd" || path.ends_with("/syslogd") {
            args.clone().any(|a| a.starts_with("-C"))
        } else if path == "logd" || path.ends_with("/logd") {
            args.clone().any(|a| a.starts_with("-S"))
        } else {
            false
        }
    })
}

/// lib.cli setup_logread.
pub fn setup_logread(rep: &Rep) -> Result<LogReader, CliError> {
    let mut logfile = rep.cc.conf.get("LOGFILE").unwrap_or("").to_string();
    if logfile.is_empty() {
        logfile = "/var/log/messages".into();
    }
    if syslog_circular_buffer(rep) {
        return Ok(LogReader { logfile: "logread".into(), source: LogSource::Logread });
    }
    if logfile == "systemd" {
        return Ok(LogReader { logfile, source: LogSource::Journal });
    }
    let p = PathBuf::from(&logfile);
    if rep.sys.read_file(&p).is_ok() {
        return Ok(LogReader { logfile, source: LogSource::File(p) });
    }
    Err(CliError::fatal(format!("LOGFILE ({}) does not exist or is not readable!", logfile)))
}

impl LogReader {
    /// The last `n` lines that `keep` accepts, oldest first (all of them
    /// when `n` is `None`). The journal is read newest first and only as far
    /// as needed, as `journalctl -r | grep | head` does.
    pub fn matching(&self, rep: &Rep, n: Option<usize>, keep: &dyn Fn(&str) -> bool) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        match &self.source {
            LogSource::File(p) => {
                let text = rep.sys.read_file(p).unwrap_or_default();
                found = text.lines().filter(|l| keep(l)).map(str::to_string).collect();
            }
            LogSource::Logread => {
                found = rep.stdout("logread", &[]).lines().filter(|l| keep(l)).map(str::to_string).collect();
            }
            LogSource::Journal => {
                let Some(j) = rep.which("journalctl") else {
                    eprintln!("journalctl: not found");
                    return found;
                };
                let mut rev = Vec::new();
                let _ = rep.sys.run_lines(&j, &["-r"], &mut |l| {
                    if keep(l) {
                        rev.push(l.to_string());
                    }
                    n.is_none_or(|n| rev.len() < n)
                });
                rev.reverse();
                return rev;
            }
        }
        if let Some(n) = n {
            if found.len() > n {
                found.drain(..found.len() - n);
            }
        }
        found
    }
}

/// The packet lines of the family (packet_log's and search_log's grep).
fn packet_pattern(family: Family) -> Regex {
    Regex::new(if family == Family::Ipv4 { r"IN=.* OUT=.*SRC=.*\..*DST=" } else { r"IN=.* OUT=.*SRC=.*:.*DST=" }).unwrap()
}

/// The `sed` edits of packet_log and search_log: drop ` kernel:`, the MAC
/// (unless `-m` or VERBOSITY > 2), the kernel time stamp, the host name
/// and the LOGFORMAT prefix; IPv6 addresses shortened.
pub struct LogEdit {
    family: Family,
    macs: bool,
    mac: Regex,
    stamp: Regex,
    host: Regex,
    z1: Regex,
    z2: Regex,
    z3: Regex,
}

impl LogEdit {
    /// `host` is the short host name; `logformat` LOGFORMAT up to its first `%`.
    pub fn new(family: Family, macs: bool, host: &str, logformat: &str) -> LogEdit {
        let host_re = Regex::new(&bre(&format!(" {} {}", host, logformat))).unwrap_or_else(|_| Regex::new(&regex_lite::escape(&format!(" {} {}", host, logformat))).unwrap());
        LogEdit {
            family,
            macs,
            mac: Regex::new("MAC=.* SRC=").unwrap(),
            stamp: Regex::new(r"\[.*\] ").unwrap(),
            host: host_re,
            z1: Regex::new("0000:").unwrap(),
            z2: Regex::new(":::+").unwrap(),
            z3: Regex::new(":0+").unwrap(),
        }
    }

    pub fn apply(&self, l: &str) -> String {
        let mut s = l.replacen(" kernel:", "", 1);
        if !self.macs {
            s = self.mac.replace(&s, "SRC=").into_owned();
        }
        s = self.stamp.replace(&s, "").into_owned();
        if self.family == Family::Ipv6 {
            s = self.z1.replace_all(&s, ":").into_owned();
            s = self.z2.replace_all(&s, "::").into_owned();
            s = self.z3.replace_all(&s, ":").into_owned();
        }
        self.host.replace(&s, " ").into_owned()
    }
}

/// LOGFORMAT as the CLI uses it: the configured value (default
/// `Shorewall:%s.%s`) up to its first `%`.
pub fn logformat_prefix(conf: &str) -> String {
    let f = if conf.is_empty() { "Shorewall:%s.%s" } else { conf };
    f.split('%').next().unwrap_or("").to_string()
}

/// The host name up to its first dot.
pub fn short_host(h: &str) -> &str {
    h.split('.').next().unwrap_or(h)
}

/// The edits for this command (MACs with `-m` or VERBOSITY > 2).
pub fn log_edit(rep: &Rep) -> LogEdit {
    LogEdit::new(rep.family(), rep.showmacs || rep.verbosity > 2, short_host(&rep.env.hostname), &logformat_prefix(rep.cc.conf.get("LOGFORMAT").unwrap_or("")))
}

/// lib.cli packet_log: the last `n` packets logged.
pub fn packet_log(rep: &Rep, log: &LogReader, n: usize, out: &mut Output) {
    let pat = packet_pattern(rep.family());
    let edit = log_edit(rep);
    for l in log.matching(rep, Some(n), &|l| pat.is_match(l)) {
        out.line(&edit.apply(&l));
    }
}

/// lib.cli search_log: the packets whose log line matches `regex` (a basic
/// regular expression, as grep reads it).
pub fn search_log(rep: &Rep, log: &LogReader, regex: &str, out: &mut Output) {
    let pat = packet_pattern(rep.family());
    let re = user_regex(regex);
    let edit = log_edit(rep);
    for l in log.matching(rep, None, &|l| pat.is_match(l) && re.is_match(l)) {
        out.line(&edit.apply(&l));
    }
}

/// `sort | uniq -c | sort -rn`: the distinct lines with their counts, most
/// frequent first, ties in reverse byte order (C locale).
pub fn count_sorted(lines: impl Iterator<Item = String>) -> Vec<(usize, String)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for l in lines {
        *m.entry(l).or_default() += 1;
    }
    let mut v: Vec<(usize, String)> = m.into_iter().map(|(k, c)| (c, k)).collect();
    v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    v
}

fn num(s: &str) -> i64 {
    s.parse().unwrap_or(0)
}

/// The services of a port in an /etc/services text, comma-separated
/// (`grep "^[^#].*\bPORT/" | cut -f 1 | cut -f 1 -d' ' | sort -u`).
pub fn services_for(services: &str, port: &str) -> String {
    let Ok(re) = Regex::new(&format!(r"^[^#].*\b{}/", regex_lite::escape(port))) else { return String::new() };
    let mut v: Vec<String> = services
        .lines()
        .filter(|l| re.is_match(l))
        .map(|l| l.split('\t').next().unwrap_or("").split(' ').next().unwrap_or("").to_string())
        .collect();
    v.sort();
    v.dedup();
    v.join(",")
}

/// The body of `hits` (lib.cli hits_command) for the log lines; `today` is
/// the `-t` date prefix (`Dec 12`, `Dec  2`).
pub fn hits_report(lines: &[String], today: Option<&str>, services: &str) -> String {
    let today = today.map(|t| format!("^{}.*", regex_lite::escape(t))).unwrap_or_default();
    let base = Regex::new(&format!("{}IN=.* OUT=", today)).unwrap();
    let dpt = Regex::new(&format!("{}IN=.* OUT=.*DPT", today)).unwrap();
    let hits: Vec<&String> = lines.iter().filter(|l| base.is_match(l)).collect();
    let mut out = String::new();
    if hits.is_empty() {
        return out;
    }
    let s1 = Regex::new(r"^(.{6})(.*SRC=)(.*)( DST=.*)$").unwrap();
    let s2 = Regex::new(r"^(.*SRC=)(.*)( DST=.*DPT=)([0-9]{1,5})(.*)$").unwrap();
    let s3 = Regex::new(r"^(.*SRC=)(.*)( DST=.*)$").unwrap();
    let s4 = Regex::new(r"^(.{6})(.*)$").unwrap();
    let s5 = Regex::new(r"^(.*DPT=)([0-9]{1,5})(.*)$").unwrap();
    let sub = |re: &Regex, l: &str, rep: &str| -> Option<String> { re.captures(l).map(|c| { let mut d = String::new(); c.expand(rep, &mut d); d }) };

    out.push_str("   HITS IP\t        DATE\n   ---- --------------- ------\n");
    for (count, l) in count_sorted(hits.iter().map(|l| sub(&s1, l, "${3}\t${1}").unwrap_or_else(|| l.to_string()))) {
        let f = read_fields(&l, 3);
        out.push_str(&format!("{:7} {:<15} {:>3} {:2}\n", count, f[0], f[1], num(&f[2])));
    }
    out.push('\n');

    out.push_str("   HITS IP\t        PORT\n   ---- --------------- -----\n");
    for (count, l) in count_sorted(hits.iter().map(|l| sub(&s2, l, "${2}\t${4}").or_else(|| sub(&s3, l, "${2}")).unwrap_or_else(|| l.to_string()))) {
        let f = read_fields(&l, 2);
        out.push_str(&format!("{:7} {:<15} {}\n", count, f[0], num(&f[1])));
    }
    out.push('\n');

    out.push_str("   HITS DATE\n   ---- ------\n");
    for (count, l) in count_sorted(hits.iter().map(|l| sub(&s4, l, "${1}").unwrap_or_else(|| l.to_string()))) {
        let f = read_fields(&l, 2);
        out.push_str(&format!("{:7} {:>3} {:2}\n", count, f[0], num(&f[1])));
    }
    out.push('\n');

    out.push_str("   HITS  PORT SERVICE(S)\n   ---- ----- ----------\n");
    for (count, l) in count_sorted(lines.iter().filter(|l| dpt.is_match(l)).map(|l| sub(&s5, l, "${2}").unwrap_or_else(|| l.to_string()))) {
        let port = read_fields(&l, 1).remove(0);
        let srv = services_for(services, &port);
        if srv.is_empty() {
            out.push_str(&format!("{:7} {:5}\n", count, num(&port)));
        } else {
            out.push_str(&format!("{:7} {:5} {}\n", count, num(&port), srv));
        }
    }
    out
}

/// `date +'%b %_d'` (English month names, as syslog writes them).
pub fn month_day(sys: &dyn System) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let t = sys.localtime(sys.now());
    format!("{} {:2}", MONTHS[((t.month.max(1) - 1) % 12) as usize], t.day)
}

/// lib.cli clear_term: clear a terminal.
pub fn clear_term(rep: &Rep, out: &mut Output) {
    if rep.sys.stdout_is_terminal() {
        if let Some(c) = rep.which("clear") {
            if let Ok(o) = rep.sys.run(&c, &[]) {
                out.text(&o.stdout);
            }
        }
    }
}

/// `hits [-t]`; `args` exclude the command word.
// Perl/shell: lib.cli hits_command
pub fn hits(rep: &Rep, log: &LogReader, args: &[String], out: &mut Output) -> Result<(), CliError> {
    let mut today = false;
    let rest = super::show::parse_letters(args, "hits", |c| match c {
        't' => {
            today = true;
            true
        }
        _ => false,
    })?;
    if let Some(a) = rest.first() {
        return Err(CliError::fatal(format!("Too many arguments: {}", a)));
    }
    clear_term(rep, out);
    out.line(&rep.header("Hits"));
    out.line("");
    let lines = log.matching(rep, None, &|_| true);
    let services = rep.sys.read_file(std::path::Path::new("/etc/services")).unwrap_or_default();
    let day = month_day(rep.sys);
    out.text(&hits_report(&lines, today.then_some(day.as_str()), &services));
    Ok(())
}

/// Environment variable of a hidden test hook: logwatch stops after this
/// many screens.
pub const TEST_ITERATIONS: &str = "SHOREWALLNG_TEST_ITERATIONS";

/// Wait up to `secs` for a line on standard input (`read -t`); at end of
/// input, wait out the time (the shell sleeps when `read -t` fails).
fn timed_read(rep: &Rep, secs: u64) {
    use std::time::{Duration, Instant};
    if rep.sys.env(super::lifecycle::TEST_CLOCK).as_deref() == Some("instant") {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        // SAFETY: pfd is a valid pollfd for the duration of the call.
        let r = unsafe { libc::poll(&mut pfd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        if r <= 0 {
            if r < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return;
            }
            Ok(_) => return,
        }
    }
}

/// `logwatch [interval]`: the packet log, refreshed every `interval`
/// seconds (default 30); with a negative interval, wait for a key press
/// after each change. Runs until interrupted.
// Perl/shell: lib.cli logwatch_command, logwatch
pub fn logwatch(rep: &mut Rep, log: &LogReader, args: &[String]) -> Result<(), CliError> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(cluster) = a.strip_prefix('-') else { break };
        if cluster.is_empty() || cluster.parse::<i64>().is_ok() {
            // a negative interval
            if cluster.is_empty() {
                i += 1;
            }
            break;
        }
        let mut done = false;
        for c in cluster.chars() {
            match c {
                'v' => rep.verbosity += 1,
                'q' => rep.verbosity -= 1,
                'm' => rep.showmacs = true,
                '-' => {
                    done = true;
                    break;
                }
                other => return Err(CliError::fatal(format!("The logwatch command does not accept this option: -{}", other))),
            }
        }
        i += 1;
        if done {
            break;
        }
    }
    let rest = &args[i..];
    let interval: i64 = match rest {
        [] => 30,
        [v] => v.parse().map_err(|_| CliError::fatal(format!("Invalid refresh interval ({})", v)))?,
        [_, b, ..] => return Err(CliError::fatal(format!("Too many arguments: {}", b))),
    };
    let (timeout, pause) = if interval < 0 { (interval.unsigned_abs(), true) } else { (interval as u64, false) };
    let banner = format!("{} {} Logwatch at {} -", rep.env.display_product(), crate::VERSION, rep.env.hostname);
    let rejects = |rep: &Rep| -> String {
        let o = rep.stdout(rep.tool(), &["-L", "-v", "-n"]);
        o.lines().filter(|l| l.contains("LOG")).collect::<Vec<_>>().join("\n")
    };
    let mut oldrejects = rejects(rep);
    let limit: Option<u64> = rep.sys.env(TEST_ITERATIONS).and_then(|v| v.parse().ok());
    let mut n = 0u64;
    loop {
        if limit.is_some_and(|l| n >= l) {
            return Ok(());
        }
        n += 1;
        let mut out = Output::default();
        clear_term(rep, &mut out);
        let date = match rep.sys.run("date", &[]) {
            Ok(o) => o.stdout.trim_end().to_string(),
            Err(_) => rep.sys.localtime(rep.sys.now()).ctime(),
        };
        out.line(&format!("{} {}", banner, date));
        out.line("");
        out.line(&format!("Dropped/Rejected Packet Log ({})", log.logfile));
        out.line("");
        rep.show_reset(&mut out);
        let r = rejects(rep);
        if r != oldrejects {
            oldrejects = r;
            out.text("\x07");
            packet_log(rep, log, 40, &mut out);
            if pause {
                out.line("");
                out.text("Enter any character to continue: ");
                out.flush();
                if rep.sys.env(super::lifecycle::TEST_CLOCK).as_deref() != Some("instant") {
                    let mut s = String::new();
                    let _ = std::io::stdin().read_line(&mut s);
                }
            } else {
                out.flush();
                timed_read(rep, timeout);
            }
        } else {
            out.line("");
            packet_log(rep, log, 40, &mut out);
            out.flush();
            timed_read(rep, timeout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "Dec  1 09:00:00 gw kernel: [ 100.000001] Shorewall:net-fw:DROP:IN=eth0 OUT= MAC=02:00:00:00:00:00:02:00:00:00:00:09:08:00 SRC=203.0.113.5 DST=10.1.0.2 LEN=60 PROTO=TCP SPT=40000 DPT=22 WINDOW=64240\n\
Dec  1 09:00:05 gw systemd[1]: Started something.\n\
Dec 11 23:59:59 other kernel: [ 200.5] net-loc REJECT IN=eth1 OUT=eth0 SRC=192.168.1.10 DST=198.51.100.7 LEN=84 PROTO=ICMP TYPE=8 CODE=0\n\
Dec 12 08:00:01 gw kernel: [ 301.1] net-fw DROP IN=eth0 OUT= MAC=02:00 SRC=203.0.113.5 DST=10.1.0.2 LEN=60 PROTO=TCP SPT=40002 DPT=443 WINDOW=1\n\
Dec 12 08:00:02 gw kernel: [ 302.1] net-fw DROP IN=eth0 OUT= SRC=2001:0db8:0000:0000:0000:0000:0000:0005 DST=2001:db8:1::2 LEN=80 PROTO=TCP SPT=40003 DPT=22\n";

    fn lines() -> Vec<String> {
        LOG.lines().map(str::to_string).collect()
    }

    #[test]
    fn log_edits() {
        let e = LogEdit::new(Family::Ipv4, false, "gw", "Shorewall:");
        let l = lines();
        assert_eq!(e.apply(&l[0]), "Dec  1 09:00:00 net-fw:DROP:IN=eth0 OUT= SRC=203.0.113.5 DST=10.1.0.2 LEN=60 PROTO=TCP SPT=40000 DPT=22 WINDOW=64240");
        assert_eq!(e.apply(&l[2]), "Dec 11 23:59:59 other net-loc REJECT IN=eth1 OUT=eth0 SRC=192.168.1.10 DST=198.51.100.7 LEN=84 PROTO=ICMP TYPE=8 CODE=0");
        let m = LogEdit::new(Family::Ipv4, true, "gw", "");
        assert!(m.apply(&l[0]).starts_with("Dec  1 09:00:00 Shorewall:net-fw:DROP:IN=eth0 OUT= MAC=02:"));
        // IPv6: addresses shortened (the time stamp too, as in the shell)
        let six = LogEdit::new(Family::Ipv6, false, "gw", "");
        assert_eq!(six.apply(&l[4]), "Dec 12 08::2 net-fw DROP IN=eth0 OUT= SRC=2001:db8::5 DST=2001:db8:1::2 LEN=80 PROTO=TCP SPT=40003 DPT=22");
        assert!(packet_pattern(Family::Ipv4).is_match(&l[0]) && !packet_pattern(Family::Ipv4).is_match(&l[4]));
        assert!(packet_pattern(Family::Ipv6).is_match(&l[4]) && !packet_pattern(Family::Ipv6).is_match(&l[1]));
        assert_eq!(logformat_prefix(""), "Shorewall:");
        assert_eq!(logformat_prefix("%s %s "), "");
        assert_eq!(logformat_prefix("fw:%s:%s:"), "fw:");
        assert_eq!(short_host("gw.example.org"), "gw");
    }

    #[test]
    fn hits_tables() {
        let services = "# comment\nssh\t\t22/tcp\t\t\t# SSH Remote Login Protocol\nhttps\t\t443/tcp\nhttps\t\t443/udp\nhttp-alt 8443/tcp\n";
        let r = hits_report(&lines(), None, services);
        let expected = [
            "   HITS IP\t        DATE",
            "   ---- --------------- ------",
            "      1 203.0.113.5     Dec 12",
            "      1 203.0.113.5     Dec  1",
            "      1 2001:0db8:0000:0000:0000:0000:0000:0005 Dec 12",
            "      1 192.168.1.10    Dec 11",
            "",
            "   HITS IP\t        PORT",
            "   ---- --------------- -----",
            "      1 203.0.113.5     443",
            "      1 203.0.113.5     22",
            "      1 2001:0db8:0000:0000:0000:0000:0000:0005 22",
            "      1 192.168.1.10    0",
            "",
            "   HITS DATE",
            "   ---- ------",
            "      2 Dec 12",
            "      1 Dec 11",
            "      1 Dec  1",
            "",
            "   HITS  PORT SERVICE(S)",
            "   ---- ----- ----------",
            "      2    22 ssh",
            "      1   443 https",
        ];
        assert_eq!(r, expected.iter().map(|l| format!("{}\n", l)).collect::<String>());
        let t = hits_report(&lines(), Some("Dec 12"), services);
        assert!(t.contains("      1 203.0.113.5     Dec 12\n") && !t.contains("Dec  1"));
        assert_eq!(hits_report(&lines(), Some("Jan  1"), services), "");
        assert_eq!(services_for(services, "443"), "https");
        assert_eq!(services_for(services, "8443"), "http-alt");
        assert_eq!(services_for(services, "44"), "");
    }

    #[test]
    fn counting_like_uniq() {
        let v = count_sorted(["b", "a", "b", "c", "a", "d"].iter().map(|s| s.to_string()));
        assert_eq!(v, vec![(2, "b".into()), (2, "a".into()), (1, "d".into()), (1, "c".into())]);
    }
}
