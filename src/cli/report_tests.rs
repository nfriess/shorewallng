// SPDX-License-Identifier: GPL-2.0-or-later
//! Unit tests of the reporting commands: show, dump, hits and
//! logwatch run against recorded tool output through [`FakeSystem`]. No
//! system tool runs and no real log or /proc file is read.

use super::env::{resolve_pager, CliEnv};
use super::log::{setup_logread, LogReader, LogSource};
use super::report::Rep;
use super::env::read_dynamic_blacklist;
use super::show;
use super::{run_command, Globals, Output};
use crate::family::Family;
use crate::system::{CmdOutput, FakeSystem};
use std::path::PathBuf;

fn ok(s: &str) -> CmdOutput {
    CmdOutput { status: 0, stdout: s.to_string(), stderr: String::new() }
}

fn fail() -> CmdOutput {
    CmdOutput { status: 1, stdout: String::new(), stderr: "iptables: No chain/target/match by that name.\n".into() }
}

/// A scratch installation (configuration, rc file, VARDIR) and a fake
/// system that answers as root with recorded tool output.
struct Inst {
    _d: tempfile::TempDir,
    var: PathBuf,
    g: Globals,
    sys: FakeSystem,
}

const FILTER: &str = "Chain INPUT (policy DROP 0 packets, 0 bytes)\n pkts bytes target     prot opt in     out     source               destination         \n   12   720 net-fw     0    --  eth0   *       0.0.0.0/0            0.0.0.0/0           \n    0     0 ACCEPT     0    --  lo     *       0.0.0.0/0            0.0.0.0/0           \n\nChain FORWARD (policy DROP 0 packets, 0 bytes)\n pkts bytes target     prot opt in     out     source               destination         \n    0     0 ACCEPT     0    --  *      *       0.0.0.0/0            0.0.0.0/0           \n\nChain dynamic (2 references)\n pkts bytes target     prot opt in     out     source               destination         \n    3   180 DROP       0    --  *      *       203.0.113.5          0.0.0.0/0           \n";

const LOG: &str = "Dec  1 09:00:00 gw kernel: [ 1.0] net-fw DROP IN=eth0 OUT= MAC=02:00 SRC=203.0.113.5 DST=10.1.0.2 LEN=60 PROTO=TCP SPT=4 DPT=22\n\
Dec  1 09:00:01 gw sshd[9]: not a packet\n\
Dec  2 10:00:00 gw kernel: [ 2.0] net-fw DROP IN=eth0 OUT= MAC=02:00 SRC=198.51.100.1 DST=10.1.0.2 LEN=60 PROTO=UDP SPT=5 DPT=53\n";

impl Inst {
    fn new(conf: &str) -> Inst {
        let d = tempfile::tempdir().unwrap();
        let etc = d.path().join("etc/shorewallng");
        let var = d.path().join("var/shorewallng");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&var).unwrap();
        // VARDIR as root needs it (the umask may leave it group-writable)
        std::fs::set_permissions(&var, <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700)).unwrap();
        // the iptables back end unless the test sets BACKEND
        let backend = if conf.contains("BACKEND=") { "" } else { "BACKEND=iptables\n" };
        std::fs::write(etc.join("shorewallng.conf"), format!("IPTABLES=/bin/true\nCONFIG_PATH={}\nLOGFORMAT=\nVERBOSITY=1\n{}{}", etc.display(), conf, backend)).unwrap();
        let rc = d.path().join("rc");
        std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", d.path().display())).unwrap();
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        sys.host = "gw".into();
        sys.programs = ["ip", "tc", "ps"].iter().map(|s| s.to_string()).collect();
        sys.commands.insert("date".into(), ok("DATE\n"));
        sys.commands.insert("/usr/sbin/ps w".into(), ok("  PID TTY      STAT   TIME COMMAND\n    1 ?        Ss     0:01 /sbin/init\n"));
        sys.commands.insert("/bin/true -t filter -L -nv".into(), ok(FILTER));
        sys.commands.insert("/bin/true -t filter -L INPUT -nv".into(), ok(&FILTER[..FILTER.find("\nChain FORWARD").unwrap() + 1]));
        sys.commands.insert("/bin/true -t filter -L nosuch -nv".into(), fail());
        sys.commands.insert("/bin/true -L -nv".into(), ok(FILTER));
        sys.contents.insert(PathBuf::from("/var/log/messages"), LOG.into());
        sys.contents.insert(var.join("restarted"), "RESTARTED\n".into());
        Inst { g: Globals { rc: Some(rc), nopager: true, ..Globals::default() }, var, _d: d, sys }
    }

    fn run(&self, c: &str, args: &[&str]) -> (u8, String) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Output::default();
        match run_command("shorewallng", &self.g, c, &args, &self.sys, &mut out) {
            Ok(st) => (st, out.contents().to_string()),
            Err(e) => (e.status(), format!("ERROR: {}", e.msg)),
        }
    }
}

fn host() -> String {
    super::env::hostname()
}

#[test]
fn show_tables_and_chains() {
    let i = Inst::new("");
    let h = host();
    let (st, out) = i.run("show", &[]);
    assert_eq!(st, 0);
    assert_eq!(out, format!("shorewallng {} filter Table at {} - DATE\n\nCounters reset RESTARTED\n\n{}", crate::VERSION, h, FILTER));
    // -b drops the rules that have not been used, and the empty chains
    let (_, out) = i.run("show", &["-b", "filter"]);
    assert!(out.contains("   12   720 net-fw") && !out.contains("ACCEPT") && !out.contains("Chain FORWARD") && out.contains("Chain dynamic"), "{}", out);
    let (st, out) = i.run("show", &["INPUT"]);
    assert_eq!(st, 0);
    assert!(out.starts_with(&format!("shorewallng {} Chain INPUT at ", crate::VERSION)) && out.contains("\n\nCounters reset RESTARTED\n\nChain INPUT (policy DROP") && !out.contains("FORWARD"), "{}", out);
    // `show chain` without -t lists the filter table's chain
    assert_eq!(i.run("show", &["chain", "INPUT"]).1, out);
    // an unknown chain: exit status 1
    assert_eq!(i.run("show", &["nosuch"]).0, 1);
    let (st, e) = i.run("show", &["-t", "nat", "filter"]);
    assert_eq!(st, 2);
    assert!(e.contains("\"filter\" is not allowed when \"-t nat\" is given"), "{}", e);
    assert!(i.run("show", &["zones", "x"]).1.contains("Too many arguments: x"));
    // the kernel-state forms need root
    let mut j = Inst::new("");
    j.sys.uid = 1000;
    assert_eq!(j.run("show", &["nat"]), (1, "ERROR: The 'show nat' command may only be run by root".to_string()));
    // usage errors come before the root check: status 2 for everyone
    assert_eq!(j.run("show", &["zones", "x"]), (2, "ERROR: Too many arguments: x".to_string()));
    assert_eq!(j.run("show", &["-t", "nat", "filter"]).0, 2);
    assert_eq!(j.run("dump", &["extra"]), (2, "ERROR: Too many arguments: extra".to_string()));
    assert_eq!(j.run("hits", &["-z"]).0, 2);
}

#[test]
fn show_vardir_files() {
    let mut i = Inst::new("");
    assert!(i.run("show", &["zones"]).1.contains("zones does not exist"));
    i.sys.contents.insert(i.var.join("zones"), "fw firewall\nnet ipv4 eth0:0.0.0.0/0\n".into());
    i.sys.contents.insert(i.var.join("policies"), "net\t=>\tfw\tDROP\n".into());
    i.sys.contents.insert(i.var.join("marks"), "Zone: Not Enabled\n".into());
    let (_, z) = i.run("show", &["zones"]);
    assert!(z.ends_with("Zones at gw - DATE\n\nfw (firewall)\nnet (ipv4)\n   eth0:0.0.0.0/0\n\n") || z.ends_with("\n\nfw (firewall)\nnet (ipv4)\n   eth0:0.0.0.0/0\n\n"), "{}", z);
    assert!(i.run("show", &["policies"]).1.ends_with("\n\nnet\t=>\tfw\tDROP\n"));
    assert!(i.run("show", &["marks"]).1.ends_with("\n\nZone: Not Enabled\n"));
}

#[test]
fn show_routing_sorted() {
    let mut i = Inst::new("");
    i.sys.commands.insert("/usr/sbin/ip -4 rule list".into(), ok("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n"));
    i.sys.commands.insert("/usr/sbin/ip -4 -o route list table local".into(), ok("local 10.1.0.2 dev eth0 proto kernel scope host src 10.1.0.2 \n"));
    i.sys.commands.insert("/usr/sbin/ip -4 -o route list table main".into(), ok("default via 10.1.0.1 dev eth0 \n10.1.0.0/24 dev eth0 proto kernel scope link src 10.1.0.2 \n"));
    let (st, out) = i.run("show", &["routing"]);
    assert_eq!(st, 0);
    let body = out.split_once("DATE\n\n").unwrap().1;
    assert_eq!(body, "\nRouting Rules\n\n0:\tfrom all lookup local\n32766:\tfrom all lookup main\n\nTable local:\n\nlocal 10.1.0.2 dev eth0 proto kernel scope host src 10.1.0.2\n\nTable main:\n\n10.1.0.0/24 dev eth0 proto kernel scope link src 10.1.0.2\ndefault via 10.1.0.1 dev eth0\n");
}

#[test]
fn show_tc_devices() {
    let mut i = Inst::new("");
    i.sys.commands.insert("/usr/sbin/ip -o link list".into(), ok("1: lo: <LOOPBACK> mtu 65536\\    link/loopback\n2: eth0: <UP> mtu 1500\\    link/ether\n"));
    i.sys.commands.insert("/usr/sbin/tc qdisc list dev lo".into(), ok(""));
    i.sys.commands.insert("/usr/sbin/tc qdisc list dev eth0".into(), ok("qdisc htb 1: root\n"));
    i.sys.commands.insert("/usr/sbin/tc -s -d qdisc show dev eth0".into(), ok("qdisc htb 1: root r2q 10\n Sent 0 bytes 0 pkt\n"));
    i.sys.commands.insert("/usr/sbin/tc -s -d class show dev eth0".into(), ok("class htb 1:10 root leaf 110: prio 1\n"));
    i.sys.commands.insert("/usr/sbin/tc -s filter ls root dev eth0".into(), ok("filter parent 1: protocol ip pref 1 u32\n\n"));
    i.sys.commands.insert("/usr/sbin/tc filter show dev eth0".into(), ok("filter parent 1: protocol ip pref 1 u32\n"));
    i.sys.commands.insert("/usr/sbin/tc class show dev eth0".into(), ok("class htb 1:10 root leaf 110: prio 1\n"));
    i.sys.commands.insert("/usr/sbin/tc filter show dev eth0 parent 110:".into(), ok(""));
    i.sys.commands.insert("/bin/true -t mangle -L -n -v".into(), ok("Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)\n"));
    let (st, out) = i.run("show", &["tc"]);
    assert_eq!(st, 0);
    let body = out.split_once("DATE\n\n").unwrap().1;
    assert_eq!(
        body,
        "Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)\n\nDevice eth0:\nqdisc htb 1: root r2q 10\n Sent 0 bytes 0 pkt\n\nclass htb 1:10 root leaf 110: prio 1\n\nfilter parent 1: protocol ip pref 1 u32\nfilter parent 1: protocol ip pref 1 u32\n\nNode 110:\n\n"
    );
    // one device: no mangle table
    let (_, out) = i.run("show", &["tc", "eth0"]);
    assert!(out.split_once("DATE\n\n").unwrap().1.starts_with("Device eth0:\n"));
}

#[test]
fn show_log_and_hits() {
    let i = Inst::new("");
    let (st, out) = i.run("show", &["log"]);
    assert_eq!(st, 0);
    assert!(out.contains("Log (/var/log/messages) at "), "{}", out);
    let body = out.split_once("RESTARTED\n\n").unwrap().1;
    let h = super::log::short_host(&host()).to_string();
    // the host name is removed only when it is this host's (here: "gw" is not)
    let expect = |l: &str| if h == "gw" { l.replace("gw ", "") } else { l.to_string() };
    assert_eq!(
        body,
        expect("Dec  1 09:00:00 gw net-fw DROP IN=eth0 OUT= SRC=203.0.113.5 DST=10.1.0.2 LEN=60 PROTO=TCP SPT=4 DPT=22\nDec  2 10:00:00 gw net-fw DROP IN=eth0 OUT= SRC=198.51.100.1 DST=10.1.0.2 LEN=60 PROTO=UDP SPT=5 DPT=53\n")
    );
    // a regex selects lines; -m keeps the MAC
    let (_, out) = i.run("show", &["-m", "log", "198\\.51"]);
    let body = out.split_once("RESTARTED\n\n").unwrap().1;
    assert_eq!(body.lines().count(), 1);
    assert!(body.contains("MAC=02:00 SRC=198.51.100.1"));
    // no packet log anywhere: the message names --log-file
    let mut j = Inst::new("");
    j.sys.contents.clear();
    assert!(j.run("show", &["log"]).1.contains("No packet log found: no systemd journal, no logread and none of /var/log/kern.log, /var/log/messages, /var/log/syslog is readable; name the log file with --log-file=PATH"));
    // --log-file names it (show log only)
    j.sys.contents.insert(PathBuf::from("/var/log/ulogd.log"), LOG.into());
    let (st, out) = j.run("show", &["--log-file=/var/log/ulogd.log", "log"]);
    assert_eq!(st, 0, "{}", out);
    assert!(out.contains("Log (/var/log/ulogd.log) at ") && out.contains("SRC=198.51.100.1"), "{}", out);
    assert_eq!(j.run("show", &["--log-file=/var/log/ulogd.log", "zones"]), (2, "ERROR: --log-file is only valid with show log".to_string()));
    assert!(j.run("show", &["--log-file=/nonexistent", "log"]).1.contains("The log file /nonexistent (--log-file) does not exist or is not readable"));
    // and for hits
    let (st, out) = j.run("hits", &["--log-file", "/var/log/ulogd.log"]);
    assert_eq!(st, 0, "{}", out);
    assert!(out.contains("      1 198.51.100.1    Dec  2\n"), "{}", out);
    // hits (IPv4 only)
    let (st, out) = i.run("hits", &[]);
    assert_eq!(st, 0);
    assert!(out.contains("   HITS IP\t        DATE\n   ---- --------------- ------\n      1 203.0.113.5     Dec  1\n      1 198.51.100.1    Dec  2\n"), "{}", out);
    let g6 = Globals { family: Some(Family::Ipv6), ..i.g.clone() };
    let mut o = Output::default();
    let e = run_command("shorewallng", &g6, "hits", &[], &i.sys, &mut o).unwrap_err();
    assert!(e.msg.contains("does not support the hits command"));
    assert!(i.run("hits", &["-x"]).1.contains("does not accept this option: -x"));
}

#[test]
fn logwatch_one_screen() {
    let mut i = Inst::new("");
    i.sys.environment.insert(super::log::TEST_ITERATIONS.into(), "1".into());
    i.sys.environment.insert(super::lifecycle::TEST_CLOCK.into(), "instant".into());
    i.sys.commands.insert("/bin/true -L -v -n".into(), ok(FILTER));
    assert_eq!(i.run("logwatch", &["5"]).0, 0);
    assert!(i.run("logwatch", &["5", "6"]).1.contains("Too many arguments: 6"));
    assert!(i.run("logwatch", &["x"]).1.contains("Invalid refresh interval"));
    // a negative interval follows --
    assert_eq!(i.run("logwatch", &["-m", "--", "-10"]).0, 0);
    assert!(i.run("logwatch", &["-m", "-10"]).1.contains("logwatch -- -30"));
    // the hint, and status 2, whoever runs it
    i.sys.uid = 1000;
    let (st, e) = i.run("logwatch", &["-30"]);
    assert_eq!(st, 2);
    assert!(e.contains("logwatch -- -30"), "{}", e);
    assert_eq!(i.run("logwatch", &["--", "-30"]).0, 1);
}

#[test]
fn show_blacklists() {
    let mut i = Inst::new("DYNAMIC_BLACKLIST=ipset,timeout=60:SW_DBL4\n");
    i.sys.programs.push("ipset".into());
    i.sys.commands.insert("/usr/sbin/ipset -L SW_DBL4".into(), ok("Name: SW_DBL4\nMembers:\n203.0.113.5 timeout 50\n"));
    let (st, out) = i.run("show", &["bl"]);
    assert_eq!(st, 0);
    let body = out.split_once("DATE\n\n").unwrap().1;
    assert_eq!(body, "Dynamic:\n203.0.113.5 timeout 50\n\nChain dynamic (2 references)\n pkts bytes target     prot opt in     out     source               destination         \n    3   180 DROP       0    --  *      *       203.0.113.5          0.0.0.0/0           \n\n");
    let setup_dbl = |v: &str, family: Family, have_conntrack: bool| show::setup_dbl(&read_dynamic_blacklist(v, family), have_conntrack);
    assert_eq!(setup_dbl("Yes", Family::Ipv4, false).unwrap(), None);
    assert_eq!(setup_dbl("ipset", Family::Ipv6, false).unwrap(), Some("SW_DBL6".into()));
    assert_eq!(setup_dbl("ipset-only::30", Family::Ipv4, false).unwrap(), Some("SW_DBL4".into()));
    assert_eq!(setup_dbl("ipset:mybl:30,src-dst,log", Family::Ipv4, false).unwrap(), Some("mybl".into()));
    assert!(setup_dbl("ipset,disconnect", Family::Ipv4, false).unwrap_err().msg.contains("requires that the conntrack utility"));
    assert_eq!(setup_dbl("ipset,disconnect", Family::Ipv4, true).unwrap(), Some("SW_DBL4".into()));
    assert!(setup_dbl("ipset:a:b:c:d", Family::Ipv4, false).is_err());
    assert!(setup_dbl("bogus", Family::Ipv4, false).is_err());
}

#[test]
fn show_events_and_arptables_missing() {
    let mut i = Inst::new("");
    i.sys.contents.insert(PathBuf::from("/proc/net/xt_recent/%CURRENTTIME"), "src=127.0.0.1 ttl: 0 last_seen: 5000 oldest_pkt: 1 5000\n".into());
    i.sys.contents.insert(PathBuf::from("/proc/net/xt_recent/SSH"), "src=10.0.0.1 ttl: 64 last_seen: 4990 oldest_pkt: 1 4990\n".into());
    let (st, out) = i.run("show", &["events"]);
    assert_eq!(st, 0);
    assert!(out.ends_with("DATE\n\nSSH\n   src=10.0.0.1 :  0.010\n\n"), "{}", out);
    assert!(i.sys.log.borrow().iter().any(|l| l == "write /proc/net/xt_recent/%CURRENTTIME +127.0.0.1\n"));
    let (st, out) = i.run("show", &["event", "SSH", "NOSUCH"]);
    assert_eq!(st, 1);
    assert!(out.contains("SSH:\n   src=10.0.0.1 :  0.010\n"));
    assert!(i.run("show", &["event"]).1.contains("Missing argument"));
    // arptables is not installed: a message, exit status 0, no output
    let (st, out) = i.run("show", &["arptables"]);
    assert_eq!((st, out.as_str()), (0, ""));
    // iptaccount and nfacct are not installed
    assert!(i.run("show", &["ipa"]).1.ends_with("\n\n   iptaccount is not installed\n"));
    assert!(i.run("show", &["nfacct"]).1.ends_with("\n\nNo NF Accounting defined (nfacct not found)\n"));
}

#[test]
fn dump_sections() {
    let mut i = Inst::new("TC_ENABLED=No\n");
    let pid = std::process::id();
    for cmd in [format!("/bin/true -N fooX{}", pid), format!("/bin/true -A fooX{} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", pid)] {
        i.sys.commands.insert(cmd, ok(""));
    }
    i.sys.commands.insert("/bin/true -L shorewallng -n".into(), ok(""));
    i.sys.commands.insert("/bin/true -t nat -L -n".into(), ok(""));
    i.sys.commands.insert("/bin/true -t nat -L -nv".into(), ok("Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)\n"));
    i.sys.commands.insert("/usr/sbin/ip -4 addr list".into(), ok("1: lo: <LOOPBACK>\n"));
    i.sys.commands.insert("/usr/sbin/ip -stat link list".into(), ok("1: lo: stats\n"));
    i.sys.commands.insert("/usr/sbin/ip -4 rule list".into(), ok(""));
    i.sys.commands.insert("/usr/sbin/ip -4 -o route list table main".into(), ok(""));
    i.sys.contents.insert(PathBuf::from("/proc/version"), "Linux version 6\n".into());
    i.sys.contents.insert(PathBuf::from("/proc/sys/net/ipv4/ip_forward"), "1\n".into());
    i.sys.contents.insert(PathBuf::from("/proc/sys/net/netfilter/nf_conntrack_count"), "3\n".into());
    i.sys.contents.insert(PathBuf::from("/proc/sys/net/netfilter/nf_conntrack_max"), "100\n".into());
    std::fs::write(i.var.join("state"), "Started DATE\n").unwrap();
    let (st, out) = i.run("dump", &[]);
    assert_eq!(st, 0, "{}", out);
    let want = [
        &format!("shorewallng {} Dump at ", crate::VERSION)[..],
        "shorewallng is running\nState:Started DATE\n\nCounters reset RESTARTED\n\nChain INPUT",
        "\nLog (/var/log/messages)\n\nDec  1 09:00:00 ",
        "\nNAT Table\n\nChain PREROUTING",
        "\nConntrack Table (3 out of 100)\n\n",
        "\nIP Configuration\n\n1: lo: <LOOPBACK>\n\nIP Stats\n\n1: lo: stats\n",
        "\nRouting Table\n\n\nPer-IP Counters\n\n   iptaccount is not installed\n",
        "\n/proc\n\n   /proc/version = Linux version 6\n   /proc/sys/net/ipv4/ip_forward = 1\n\nARP\n",
        "\nshorewallng has detected the following iptables/netfilter capabilities:\n",
    ];
    let mut at = 0;
    for w in want {
        let p = out[at..].find(w).unwrap_or_else(|| panic!("{:?} not found after {} in\n{}", w, at, out));
        at += p + w.len();
    }
    assert!(!out.contains("Traffic Control"));
    assert!(i.run("dump", &["extra"]).1.contains("Too many arguments: extra"));
    assert!(i.run("dump", &["-z"]).1.contains("The dump command does not accept this option: -z"));
}

#[test]
fn log_sources_and_pager() {
    let i = Inst::new("");
    let env = CliEnv::new(Family::Ipv4, &i.g).unwrap();
    let cc = super::env::get_config(&env, &i.g, &i.sys, false).unwrap();
    let source = |sys: &FakeSystem, log_file: Option<&str>| -> Result<LogReader, String> { setup_logread(&Rep::new(&env, &cc, &i.g, sys), log_file).map_err(|e| e.msg) };
    let file = |p: &str| Ok(LogReader { name: p.to_string(), source: LogSource::File(PathBuf::from(p)) });
    let journal = Ok(LogReader { name: "journalctl -k".into(), source: LogSource::Journal });
    let logread = Ok(LogReader { name: "logread".into(), source: LogSource::Logread });
    // no journal, no logread: the first readable log file of kern.log,
    // messages and syslog
    assert_eq!(source(&i.sys, None), file("/var/log/messages"));
    let mut s = i.sys.clone();
    s.contents.insert(PathBuf::from("/var/log/syslog"), LOG.into());
    assert_eq!(source(&s, None), file("/var/log/messages"));
    s.contents.insert(PathBuf::from("/var/log/kern.log"), LOG.into());
    assert_eq!(source(&s, None), file("/var/log/kern.log"));
    s.contents.remove(&PathBuf::from("/var/log/kern.log"));
    s.contents.remove(&PathBuf::from("/var/log/messages"));
    assert_eq!(source(&s, None), file("/var/log/syslog"));
    // the systemd journal: it runs and journalctl is there; it wins over
    // the files, but not without either
    let mut sj = i.sys.clone();
    sj.files.push(PathBuf::from("/run/systemd/journal"));
    assert_eq!(source(&sj, None), file("/var/log/messages"));
    sj.programs.push("journalctl".into());
    assert_eq!(source(&sj, None), journal);
    sj.files.clear();
    assert_eq!(source(&sj, None), file("/var/log/messages"));
    // logread: with a busybox circular buffer (OpenWrt) it wins over the
    // files; without one, only when there is no readable file
    let mut sl = i.sys.clone();
    sl.programs.push("logread".into());
    sl.commands.insert("/usr/sbin/logread".into(), ok(LOG));
    assert_eq!(source(&sl, None), file("/var/log/messages"));
    sl.commands.insert("/usr/sbin/ps w".into(), ok("  PID USER       VSZ STAT COMMAND\n  700 root      1200 S    /sbin/syslogd -C16\n"));
    let rep2 = Rep::new(&env, &cc, &i.g, &sl);
    let l = setup_logread(&rep2, None).unwrap();
    assert_eq!(Ok(l.clone()), logread);
    assert_eq!(l.matching(&rep2, Some(1), &|l| l.contains("IN=")).len(), 1);
    sl.commands.insert("/usr/sbin/ps w".into(), ok("  PID USER       VSZ STAT COMMAND\n  700 root      1200 S    /sbin/logd -S 64\n"));
    assert_eq!(source(&sl, None), logread);
    sl.commands.remove("/usr/sbin/ps w");
    sl.contents.clear();
    assert_eq!(source(&sl, None), logread);
    // the journal wins over logread
    sl.files.push(PathBuf::from("/run/systemd/journal"));
    sl.programs.push("journalctl".into());
    assert_eq!(source(&sl, None), journal);
    // nothing at all
    let mut none = i.sys.clone();
    none.contents.clear();
    assert!(source(&none, None).unwrap_err().contains("name the log file with --log-file=PATH"));
    // --log-file overrides the detection, whatever is there; it must be
    // readable
    sj.files.push(PathBuf::from("/run/systemd/journal"));
    sj.contents.insert(PathBuf::from("/var/log/ulogd/ulogd_syslogemu.log"), LOG.into());
    assert_eq!(source(&sj, Some("/var/log/ulogd/ulogd_syslogemu.log")), file("/var/log/ulogd/ulogd_syslogemu.log"));
    assert_eq!(source(&sl, Some("/var/log/messages")), Err("The log file /var/log/messages (--log-file) does not exist or is not readable".to_string()));
    // the journal's kernel messages, newest first, only as far as needed
    sj.commands.insert("/usr/sbin/journalctl -k -r".into(), ok(&LOG.lines().rev().map(|l| format!("{}\n", l)).collect::<String>()));
    let rep3 = Rep::new(&env, &cc, &i.g, &sj);
    let l = setup_logread(&rep3, None).unwrap();
    assert_eq!(l.source, LogSource::Journal);
    let got = l.matching(&rep3, Some(1), &|l| l.contains("IN="));
    assert_eq!(got.len(), 1);
    assert!(got[0].starts_with("Dec  2"));
    // the pager: the PAGER environment variable split on white space, only
    // on a terminal and without -p
    let mut s = FakeSystem::new();
    s.programs.push("less".into());
    s.programs.push("cat".into());
    let words = |w: &[&str]| Some(w.iter().map(|x| x.to_string()).collect::<Vec<String>>());
    assert_eq!(resolve_pager(false, true, Some("less"), &s).unwrap(), words(&["/usr/sbin/less"]));
    assert_eq!(resolve_pager(false, true, Some("cat -A"), &s).unwrap(), words(&["/usr/sbin/cat", "-A"]));
    assert_eq!(resolve_pager(false, true, Some(" less\t-R  -X "), &s).unwrap(), words(&["/usr/sbin/less", "-R", "-X"]));
    assert_eq!(resolve_pager(true, true, Some("less"), &s).unwrap(), None);
    assert_eq!(resolve_pager(false, false, Some("less"), &s).unwrap(), None);
    assert_eq!(resolve_pager(false, true, None, &s).unwrap(), None);
    assert_eq!(resolve_pager(false, true, Some(" "), &s).unwrap(), None);
    assert!(resolve_pager(false, true, Some("more -d"), &s).unwrap_err().msg.contains("PAGER more not found"));
    assert!(resolve_pager(false, true, Some("/no/such/pager -x"), &s).unwrap_err().msg.contains("PAGER /no/such/pager does not exist"));
    // `show log` shows 100 lines through a pager, 20 without; PAGER="cat
    // -A" in the environment is used
    let mut t = Inst::new("");
    t.g.nopager = false;
    t.sys.tty = true;
    t.sys.programs.push("cat".into());
    t.sys.environment.insert("PAGER".into(), "cat -A".into());
    let mut out = Output::default();
    run_command("shorewallng", &t.g, "show", &["log".to_string()], &t.sys, &mut out).unwrap();
    assert_eq!(out.pager, words(&["/usr/sbin/cat", "-A"]));
    let mut out = Output::default();
    run_command("shorewallng", &t.g, "show", &["zones".to_string()], &t.sys, &mut out).unwrap_err();
    assert_eq!(out.pager, None);
    // no PAGER in the environment: no pager, whatever shorewallng.conf (a
    // removed option, a warning here) and DEFAULT_PAGER in the rc file say
    let mut t = Inst::new("PAGER=less\n");
    t.g.nopager = false;
    t.sys.tty = true;
    t.sys.programs.push("less".into());
    let rc = t.g.rc.clone().unwrap();
    std::fs::write(&rc, std::fs::read_to_string(&rc).unwrap() + "DEFAULT_PAGER=less\n").unwrap();
    let mut out = Output::default();
    run_command("shorewallng", &t.g, "show", &["log".to_string()], &t.sys, &mut out).unwrap();
    assert_eq!(out.pager, None);
}

/// `show capabilities` with an iptables program in PATH that does not
/// work (a link to a busybox without the applet): with BACKEND=nftables
/// the report shows iptables as None, as without the program; with
/// BACKEND=iptables it is the probe's error.
#[test]
fn show_capabilities_with_an_iptables_that_does_not_work() {
    let broken = CmdOutput { status: 127, stdout: String::new(), stderr: "iptables: applet not found\n".into() };
    for (conf, works) in [("BACKEND=nftables\n", true), ("IPTABLES=\n", false)] {
        let mut i = Inst::new(conf);
        i.sys.programs.push("iptables".into());
        i.sys.program_output.insert("/usr/sbin/iptables".into(), broken.clone());
        let (st, out) = i.run("show", &["capabilities"]);
        if works {
            assert_eq!(st, 0, "{}", out);
            assert!(out.contains("\n   iptables (IPTABLES_AVAILABLE): None\n"), "{}", out);
            assert!(out.contains("\n   Multi-port Match (MULTIPORT): Not available\n"), "{}", out);
        } else {
            assert_ne!(st, 0, "{}", out);
            assert!(out.contains("Your kernel/iptables (/usr/sbin/iptables) do not include state match support"), "{}", out);
        }
        // the start of the probe ran with the program
        assert!(i.sys.log.borrow().iter().any(|l| l.starts_with("/usr/sbin/iptables -N fooX")), "{:?}", i.sys.log.borrow());
    }
}
