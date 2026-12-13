// SPDX-License-Identifier: GPL-2.0-or-later
//! Unit tests of the reporting commands (phase 12): show, dump, hits and
//! logwatch run against recorded tool output through [`FakeSystem`]. No
//! system tool runs and no real log or /proc file is read.

use super::env::{resolve_pager, CliEnv};
use super::log::{setup_logread, LogSource};
use super::report::Rep;
use super::show::setup_dbl;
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
        std::fs::write(etc.join("shorewallng.conf"), format!("IPTABLES=/bin/true\nCONFIG_PATH={}\nLOGFILE=/log/messages\nLOGFORMAT=\nVERBOSITY=1\n{}", etc.display(), conf)).unwrap();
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
        sys.contents.insert(PathBuf::from("/log/messages"), LOG.into());
        sys.contents.insert(var.join("restarted"), "RESTARTED\n".into());
        Inst { g: Globals { rc: Some(rc), nopager: true, ..Globals::default() }, var, _d: d, sys }
    }

    fn run(&self, c: &str, args: &[&str]) -> (u8, String) {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Output::default();
        match run_command("shorewallng", &self.g, c, &args, &self.sys, &mut out) {
            Ok(st) => (st, out.contents().to_string()),
            Err(e) => (e.status, format!("ERROR: {}", e.msg)),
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
    assert_eq!(out, format!("Shorewallng {} filter Table at {} - DATE\n\nCounters reset RESTARTED\n\n{}", crate::VERSION, h, FILTER));
    // -b drops the rules that have not been used, and the empty chains
    let (_, out) = i.run("show", &["-b", "filter"]);
    assert!(out.contains("   12   720 net-fw") && !out.contains("ACCEPT") && !out.contains("Chain FORWARD") && out.contains("Chain dynamic"), "{}", out);
    let (st, out) = i.run("show", &["INPUT"]);
    assert_eq!(st, 0);
    assert!(out.starts_with(&format!("Shorewallng {} Chain INPUT at ", crate::VERSION)) && out.contains("\n\nCounters reset RESTARTED\n\nChain INPUT (policy DROP") && !out.contains("FORWARD"), "{}", out);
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
    assert!(j.run("show", &["nat"]).1.contains("may only be run by root"));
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
    assert!(out.contains("Log (/log/messages) at "), "{}", out);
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
    // a missing LOGFILE
    let mut j = Inst::new("");
    j.sys.contents.clear();
    assert!(j.run("show", &["log"]).1.contains("LOGFILE (/log/messages) does not exist or is not readable!"));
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
    assert_eq!(i.run("logwatch", &["-m", "-10"]).0, 0);
}

#[test]
fn show_blacklists() {
    let mut i = Inst::new("DYNAMIC_BLACKLIST=ipset:SW_DBL4,timeout=60\n");
    i.sys.programs.push("ipset".into());
    i.sys.commands.insert("/usr/sbin/ipset -L SW_DBL4".into(), ok("Name: SW_DBL4\nMembers:\n203.0.113.5 timeout 50\n"));
    let (st, out) = i.run("show", &["bl"]);
    assert_eq!(st, 0);
    let body = out.split_once("DATE\n\n").unwrap().1;
    assert_eq!(body, "Dynamic:\n203.0.113.5 timeout 50\n\nChain dynamic (2 references)\n pkts bytes target     prot opt in     out     source               destination         \n    3   180 DROP       0    --  *      *       203.0.113.5          0.0.0.0/0           \n\n");
    assert_eq!(setup_dbl("Yes", Family::Ipv4, false).unwrap(), None);
    assert_eq!(setup_dbl("ipset", Family::Ipv6, false).unwrap(), Some("SW_DBL6".into()));
    assert_eq!(setup_dbl("ipset-only::30", Family::Ipv4, false).unwrap(), Some("SW_DBL4".into()));
    assert_eq!(setup_dbl("ipset:mybl:30,src-dst,log", Family::Ipv4, false).unwrap(), Some("mybl".into()));
    assert!(setup_dbl("ipset,disconnect", Family::Ipv4, false).unwrap_err().msg.contains("requires that the conntrack utility"));
    assert_eq!(setup_dbl("ipset,disconnect", Family::Ipv4, true).unwrap(), Some("SW_DBL4".into()));
    assert!(setup_dbl("ipset:a:b,", Family::Ipv4, false).is_err());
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
        i.sys.shell.insert(format!("{} > /dev/null 2>&1 < /dev/null", cmd), ok(""));
    }
    i.sys.commands.insert("/bin/true -L shorewall -n".into(), ok(""));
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
        &format!("Shorewallng {} Dump at ", crate::VERSION)[..],
        "Shorewallng is running\nState:Started DATE\n\nCounters reset RESTARTED\n\nChain INPUT",
        "\nLog (/log/messages)\n\nDec  1 09:00:00 ",
        "\nNAT Table\n\nChain PREROUTING",
        "\nConntrack Table (3 out of 100)\n\n",
        "\nIP Configuration\n\n1: lo: <LOOPBACK>\n\nIP Stats\n\n1: lo: stats\n",
        "\nRouting Table\n\n\nPer-IP Counters\n\n   iptaccount is not installed\n",
        "\n/proc\n\n   /proc/version = Linux version 6\n   /proc/sys/net/ipv4/ip_forward = 1\n\nARP\n",
        "\nShorewallng has detected the following iptables/netfilter capabilities:\n",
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
    let rep = Rep::new(&env, &cc, &i.g, &i.sys);
    assert_eq!(setup_logread(&rep).unwrap().source, LogSource::File(PathBuf::from("/log/messages")));
    // a busybox circular buffer wins, as in setup_logread
    let mut s2 = i.sys.clone();
    s2.commands.insert("/usr/sbin/ps w".into(), ok("  PID USER       VSZ STAT COMMAND\n  700 root      1200 S    /sbin/syslogd -C16\n"));
    s2.programs.push("logread".into());
    s2.commands.insert("/usr/sbin/logread".into(), ok(LOG));
    let rep2 = Rep::new(&env, &cc, &i.g, &s2);
    let l = setup_logread(&rep2).unwrap();
    assert_eq!((l.logfile.as_str(), &l.source), ("logread", &LogSource::Logread));
    assert_eq!(l.matching(&rep2, Some(1), &|l| l.contains("IN=")).len(), 1);
    // LOGFILE=systemd reads the journal newest first, only as far as needed
    let j = Inst::new("LOGFILE=systemd\n");
    let mut s3 = j.sys.clone();
    s3.programs.push("journalctl".into());
    s3.commands.insert("/usr/sbin/journalctl -r".into(), ok(&LOG.lines().rev().map(|l| format!("{}\n", l)).collect::<String>()));
    let env3 = CliEnv::new(Family::Ipv4, &j.g).unwrap();
    let cc3 = super::env::get_config(&env3, &j.g, &s3, false).unwrap();
    let rep3 = Rep::new(&env3, &cc3, &j.g, &s3);
    let l = setup_logread(&rep3).unwrap();
    assert_eq!(l.source, LogSource::Journal);
    let got = l.matching(&rep3, Some(1), &|l| l.contains("IN="));
    assert_eq!(got.len(), 1);
    assert!(got[0].starts_with("Dec  2"));
    // the pager: only on a terminal and without -p; PAGER before DEFAULT_PAGER
    let mut s = FakeSystem::new();
    s.programs.push("less".into());
    assert_eq!(resolve_pager(false, true, "less", "more", &s).unwrap(), Some("/usr/sbin/less".into()));
    assert_eq!(resolve_pager(true, true, "less", "", &s).unwrap(), None);
    assert_eq!(resolve_pager(false, false, "less", "", &s).unwrap(), None);
    assert_eq!(resolve_pager(false, true, "", "", &s).unwrap(), None);
    assert!(resolve_pager(false, true, "", "more", &s).unwrap_err().msg.contains("PAGER more not found"));
    assert!(resolve_pager(false, true, "/no/such/pager", "", &s).unwrap_err().msg.contains("does not exist"));
    // `show log` shows 100 lines through a pager, 20 without
    let mut t = Inst::new("PAGER=less\n");
    t.g.nopager = false;
    t.sys.tty = true;
    t.sys.programs.push("less".into());
    let mut out = Output::default();
    run_command("shorewallng", &t.g, "show", &["log".to_string()], &t.sys, &mut out).unwrap();
    assert_eq!(out.pager.as_deref(), Some("/usr/sbin/less"));
    let mut out = Output::default();
    run_command("shorewallng", &t.g, "show", &["zones".to_string()], &t.sys, &mut out).unwrap_err();
    assert_eq!(out.pager, None);
}
