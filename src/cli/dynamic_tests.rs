// SPDX-License-Identifier: GPL-2.0-or-later
//! Unit tests of the dynamic commands against [`FakeSystem`]:
//! every iptables, ipset, conntrack and logger run is recorded, no tool
//! runs. These are the only tests of the ipset forms (ipset and conntrack
//! are not installed where the side-by-side tests run).

use crate::cli::env::read_dynamic_blacklist;
use super::*;
use crate::system::{CmdOutput, FakeSystem};

fn ok(s: &str) -> CmdOutput {
    CmdOutput { status: 0, stdout: s.to_string(), stderr: String::new() }
}

fn failed(status: i32, err: &str) -> CmdOutput {
    CmdOutput { status, stdout: String::new(), stderr: err.to_string() }
}

/// The fake's name for `$g_tool` (an executable the configuration names).
const T: &str = "/bin/true";

/// A scratch installation and a fake system that answers as root.
struct Inst {
    _d: tempfile::TempDir,
    family: Family,
    g: Globals,
    sys: FakeSystem,
}

/// What a command did.
#[derive(Debug)]
struct Res {
    /// Exit status (2 for an error).
    status: u8,
    stdout: String,
    /// Standard error lines, the error message last.
    stderr: Vec<String>,
    /// The commands that ran, without the started/chain probes.
    log: Vec<String>,
}

impl Inst {
    fn new(family: Family, conf: &str) -> Inst {
        let d = tempfile::tempdir().unwrap();
        let product = if family == Family::Ipv4 { "shorewallng" } else { "shorewallng6" };
        let etc = d.path().join("etc").join(product);
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(d.path().join("var").join(product)).unwrap();
        let tool = if family == Family::Ipv4 { "IPTABLES" } else { "IP6TABLES" };
        std::fs::write(etc.join(format!("{}.conf", product)), format!("{}={}\nCONFIG_PATH={}\nVERBOSITY=1\n{}", tool, T, etc.display(), conf)).unwrap();
        let rc = d.path().join("rc");
        std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", d.path().display())).unwrap();
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        sys.programs = ["ip", "tc", "logger"].iter().map(|s| s.to_string()).collect();
        Inst { _d: d, family, g: Globals { rc: Some(rc), nopager: true, ..Globals::default() }, sys }
    }

    fn cmd(&mut self, c: &str, out: CmdOutput) {
        self.sys.commands.insert(c.replace("$T", T), out);
    }

    /// A started firewall with (or without) the dynamic chain.
    fn started(mut self, dynamic: bool) -> Inst {
        self.cmd("$T -L shorewall -n", ok(""));
        if dynamic {
            self.cmd("$T -t filter -L dynamic -n", ok(""));
        }
        self
    }

    fn with_ipset(mut self) -> Inst {
        self.sys.programs.push("ipset".into());
        self
    }

    fn run(&self, c: &str, args: &[&str]) -> Res {
        self.sys.log.borrow_mut().clear();
        let env = CliEnv::new(self.family, &self.g).unwrap();
        let cc = get_config(&env, &self.g, &self.sys, false).unwrap();
        let rep = Rep::new(&env, &cc, &self.g, &self.sys);
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out = Output::default();
        let r = (|| {
            // as run does, before the root check
            check_arguments(c, &args, self.family)?;
            let dbl = if matches!(c, "blacklist" | "blacklist!" | "allow" | "drop" | "logdrop" | "reject") {
                parse_dbl(&cc.dynamic_blacklist, rep.which("conntrack").is_some())?
            } else {
                Dbl::default()
            };
            let d = Dyn { rep, dbl, errs: RefCell::new(Vec::new()) };
            let r = dispatch(&d, c, &args, &mut out);
            Ok::<_, CliError>((r, d.errs.into_inner()))
        })();
        let (status, mut stderr) = match r {
            Ok((Ok(st), errs)) => (st, errs),
            Ok((Err(e), errs)) => (e.status(), errs.into_iter().chain([format!("ERROR: {}", e.msg)]).collect()),
            Err(e) => (e.status(), vec![format!("ERROR: {}", e.msg)]),
        };
        stderr.retain(|l| !l.is_empty());
        let probes = [format!("{} -L shorewall -n", T), format!("{} -t filter -L dynamic -n", T)];
        let log = self.sys.log.borrow().iter().filter(|l| !probes.contains(l) && !l.starts_with("date")).cloned().collect();
        Res { status, stdout: out.contents().to_string(), stderr, log }
    }
}

/// DYNAMIC_BLACKLIST=`v` as the dynamic commands see it.
fn dbl(v: &str, family: Family, have_conntrack: bool) -> Result<Dbl, CliError> {
    parse_dbl(&read_dynamic_blacklist(v, family), have_conntrack)
}

#[test]
fn dynamic_blacklist_settings() {
    let p = |v: &str| dbl(v, Family::Ipv4, true);
    assert_eq!(p("Yes").unwrap(), Dbl::default());
    assert_eq!(p("").unwrap(), Dbl::default());
    assert_eq!(p("No").unwrap(), Dbl::default());
    // yes/no in any case, as the compiler reads it
    assert_eq!(p("YES").unwrap(), Dbl::default());
    assert_eq!(p("nO").unwrap(), Dbl::default());
    assert_eq!(p("ipset").unwrap().ipset.as_deref(), Some("SW_DBL4"));
    assert_eq!(dbl("ipset-only", Family::Ipv6, false).unwrap().ipset.as_deref(), Some("SW_DBL6"));
    let d = p("ipset-only,src-dst,timeout=3600:SW_DBL4:info").unwrap();
    assert_eq!(d, Dbl { ipset: Some("SW_DBL4".into()), timeout: "3600".into(), log: false, disconnect: None });
    let d = p("ipset,disconnect,src-dst,log,noupdate,timeout=60:blk:info:tag").unwrap();
    assert_eq!(d, Dbl { ipset: Some("blk".into()), timeout: "60".into(), log: true, disconnect: Some("src-dst") });
    let d = p("ipset,timeout=7,disconnect::info").unwrap();
    assert_eq!(d, Dbl { ipset: Some("SW_DBL4".into()), timeout: "7".into(), log: false, disconnect: Some("src") });
    assert!(dbl("ipset,disconnect", Family::Ipv4, false).unwrap_err().msg.contains("requires that the conntrack utility be installed"));
    assert_eq!(p("bogus").unwrap_err().msg, "Invalid value (bogus) for DYNAMIC_BLACKLIST");
    assert!(p("ipset:1abc").is_err());
    // the compiler's grammar: options only before the first colon, at most
    // four fields, no unknown option; the level is the compiler's to check
    assert_eq!(p("ipset:blk:info,").unwrap().ipset.as_deref(), Some("blk"));
    assert_eq!(p("ipset:").unwrap().ipset.as_deref(), Some("SW_DBL4"));
    assert_eq!(p("ipset,log,log:blk").unwrap(), Dbl { ipset: Some("blk".into()), timeout: String::new(), log: true, disconnect: None });
    assert_eq!(p("ipset:blk,log").unwrap(), Dbl { ipset: Some("blk,log".into()), timeout: String::new(), log: false, disconnect: None });
    for v in ["ipset:blk:info:tag:x", "ipset,bogus", "ipset,timeout=x", "ipsetx", "ipset,dst"] {
        assert_eq!(p(v).unwrap_err().msg, format!("Invalid value ({}) for DYNAMIC_BLACKLIST", v), "{}", v);
    }
}

#[test]
fn comma_separated_lists() {
    let mut warnings = Vec::new();
    let mut s = |l: &str| separate_list(l, &mut |w| warnings.push(w));
    assert_eq!(s("a,b,c"), ["a", "b", "c"]);
    assert_eq!(s("10.0.0.1"), ["10.0.0.1"]);
    assert_eq!(s("a,[b,c],d"), ["a", "[b,c]", "d"]);
    assert_eq!(s("x[1,2],y"), ["x[1,2]", "y"]);
    assert_eq!(s("a,[b,c]z"), ["a", "[b,c]z"]);
    assert_eq!(s("a,,b"), ["a", "b"]);
    assert_eq!(s("a,"), ["a"]);
    assert_eq!(warnings, ["WARNING -- invalid comma-separated list \"a,,b\"", "WARNING -- invalid comma-separated list \"a,\""]);
}

#[test]
fn drop_reject_and_ranges() {
    let mut i = Inst::new(Family::Ipv4, "").started(true);
    for a in ["-s 203.0.113.1 -j DROP", "-d 198.51.100.1 -j reject", "-m iprange --src-range 203.0.113.10-203.0.113.20 -j logdrop", "-m iprange --dst-range 10.0.0.1-10.0.0.3 -j logreject"] {
        i.cmd(&format!("$T -A dynamic {}", a), ok(""));
    }
    let r = i.run("drop", &["203.0.113.1"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "203.0.113.1 Dropped\n"));
    assert_eq!(
        r.log,
        [
            "/bin/true -D dynamic -s 203.0.113.1 -j reject",
            "/bin/true -D dynamic -s 203.0.113.1 -j DROP",
            "/bin/true -D dynamic -s 203.0.113.1 -j logreject",
            "/bin/true -D dynamic -s 203.0.113.1 -j logdrop",
            "/bin/true -A dynamic -s 203.0.113.1 -j DROP",
        ]
    );
    let r = i.run("reject", &["to", "198.51.100.1"]);
    assert_eq!(r.stdout, "198.51.100.1 Rejected\n");
    let r = i.run("logdrop", &["to", "x", "from", "203.0.113.10-203.0.113.20"]);
    // `x` fails (no canned answer): the loop stops there, exit status 1
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert!(r.stderr[0].contains("fake: no command"), "{:?}", r.stderr);
    let r = i.run("logdrop", &["from", "203.0.113.10-203.0.113.20"]);
    assert_eq!(r.stdout, "203.0.113.10-203.0.113.20 Dropped\n");
    assert!(r.log.contains(&"/bin/true -D dynamic -m iprange --src-range 203.0.113.10-203.0.113.20 -j logreject".to_string()));
    let r = i.run("logreject", &["to", "10.0.0.1-10.0.0.3"]);
    assert_eq!(r.stdout, "10.0.0.1-10.0.0.3 Rejected\n");
    // missing argument
    assert_eq!(i.run("drop", &[]).stderr, ["ERROR: Missing argument"]);
    // an iptables error: its message, no "Dropped", exit status 1
    i.cmd("$T -A dynamic -s 999.1.1.1 -j DROP", failed(2, "iptables v1.8.10 (nf_tables): host/network `999.1.1.1' not found\n"));
    let r = i.run("drop", &["999.1.1.1", "203.0.113.1"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr, ["iptables v1.8.10 (nf_tables): host/network `999.1.1.1' not found"]);
}

#[test]
fn block_without_the_dynamic_chain_or_firewall() {
    let i = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=No\n").started(false);
    let r = i.run("drop", &["1.2.3.4"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, "Dynamic blacklisting is not supported in the current Shorewallng configuration\n"));
    let r = i.run("reject", &["1.2.3.4"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr, ["Dynamic blacklisting is not enabled in the current Shorewallng configuration"]);
    let r = i.run("allow", &["1.2.3.4"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: Dynamic blacklisting is not enabled in the current Shorewallng configuration".to_string()][..]));
    let r = i.run("open", &["all", "all"]);
    assert_eq!(r.stderr, ["ERROR: The open command requires DYNAMIC_BLACKLIST=Yes in the running configuration"]);
    let stopped = Inst::new(Family::Ipv6, "");
    for c in ["drop", "logdrop", "reject", "logreject", "iptrace", "noiptrace"] {
        let r = stopped.run(c, &["2001:db8::1"]);
        assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: Shorewallng6 is not started".to_string()][..]), "{}", c);
    }
    assert_eq!(stopped.run("allow", &["2001:db8::1"]).stderr, ["   ERROR: Shorewallng6 is not started"]);
    assert_eq!(stopped.run("close", &["1"]).stderr, ["ERROR: The close command requires the firewall to be running"]);
    assert_eq!(stopped.run("add", &["eth0:2001:db8::1", "net"]).stderr, ["ERROR: Shorewallng6 Not Started"]);
    // an invalid DYNAMIC_BLACKLIST stops the commands that read it, not logreject
    let bad = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=bogus\n").started(true);
    assert_eq!(bad.run("drop", &["1.2.3.4"]).stderr, ["ERROR: Invalid value (bogus) for DYNAMIC_BLACKLIST"]);
    assert_eq!(bad.run("logreject", &["1.2.3.4"]).stderr.len(), 1);
}

#[test]
fn allow_chain_form() {
    let mut i = Inst::new(Family::Ipv4, "").started(true);
    i.cmd("$T -D dynamic -s 203.0.113.1 -j DROP", ok(""));
    i.cmd("$T -D dynamic -m iprange --dst-range 10.0.0.1-10.0.0.3 -j reject", ok(""));
    let r = i.run("allow", &["203.0.113.1", "203.0.113.2", "to", "10.0.0.1-10.0.0.3"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "203.0.113.1 Allowed\n10.0.0.1-10.0.0.3 Allowed\n"));
    assert_eq!(r.stderr, ["   WARNING: 203.0.113.2 already allowed (not dynamically blacklisted)"]);
    // the first deletion that succeeds ends the search
    assert_eq!(r.log[..2], ["/bin/true -D dynamic -s 203.0.113.1 -j reject", "/bin/true -D dynamic -s 203.0.113.1 -j DROP"]);
    assert_eq!(r.log[2], "/bin/true -D dynamic -s 203.0.113.2 -j reject");
    assert_eq!(i.run("allow", &[]).stderr, ["ERROR: Missing argument"]);
    // VERBOSITY 0: no progress message
    let q = Inst { g: Globals { verbose_offset: -1, ..i.g.clone() }, ..i };
    let r = q.run("allow", &["203.0.113.1"]);
    assert_eq!(r.stdout, "");
}

#[test]
fn blacklist_ipset_form() {
    let mut i = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=ipset-only,timeout=3600:SW_DBL4\n").with_ipset();
    i.cmd("/usr/sbin/ipset -A SW_DBL4 203.0.113.1 timeout 3600 -exist", ok(""));
    i.cmd("/usr/sbin/ipset -A SW_DBL4 203.0.113.2 timeout 0 -exist", ok(""));
    i.cmd("/usr/sbin/ipset -A SW_DBL4 203.0.113.3 timeout 60 -exist", ok(""));
    i.cmd("/usr/sbin/ipset -A SW_DBL4 bogus timeout 3600 -exist", failed(1, "ipset v7.19: Syntax error: cannot parse bogus: resolving to IPv4 address failed\n"));
    // the firewall need not be running
    let r = i.run("blacklist", &["203.0.113.1"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "203.0.113.1 Blacklisted\n"));
    assert_eq!(r.log, ["/usr/sbin/ipset -A SW_DBL4 203.0.113.1 timeout 3600 -exist"]);
    assert_eq!(i.run("blacklist!", &["203.0.113.2"]).stdout, "203.0.113.2 Blacklisted\n");
    assert_eq!(i.run("blacklist", &["203.0.113.3", "timeout", "60"]).stdout, "203.0.113.3 Blacklisted\n");
    let r = i.run("blacklist", &["bogus"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr[1], "   ERROR: Address bogus not blacklisted");
    assert_eq!(i.run("blacklist", &[]).stderr, ["ERROR: Missing address"]);
    // without timeout=: the set's default timeout (5.2.9 passes a bare `timeout`)
    let mut n = Inst::new(Family::Ipv6, "DYNAMIC_BLACKLIST=ipset:blk\n").with_ipset();
    n.cmd("/usr/sbin/ipset -A blk 2001:db8::1 -exist", ok(""));
    assert_eq!(n.run("blacklist", &["2001:db8::1"]).stdout, "2001:db8::1 Blacklisted\n");
    // chain form: not supported; ipset form without ipset: a clear error
    let c = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=Yes\n").with_ipset();
    assert_eq!(c.run("blacklist", &["1.2.3.4"]).stderr, ["ERROR: The blacklist command is not supported in the current Shorewallng configuration"]);
    let m = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=ipset\n");
    assert_eq!(m.run("blacklist", &["1.2.3.4"]).stderr, ["ERROR: The ipset utility cannot be located"]);
    assert_eq!(m.started(true).run("allow", &["1.2.3.4"]).stderr, ["ERROR: The ipset utility cannot be located"]);
}

#[test]
fn blacklist_log_and_disconnect() {
    let mut i = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=ipset,disconnect,src-dst,log,timeout=60\nVERBOSITY=2\n").with_ipset();
    i.sys.programs.push("conntrack".into());
    i.sys.environment.insert("SW_LOGGERTAG".into(), "fw".into());
    i.cmd("/usr/sbin/ipset -A SW_DBL4 203.0.113.1 timeout 60 -exist", ok(""));
    i.cmd("/usr/sbin/logger -p daemon.info -t fw Shorewallng: 203.0.113.1 Blacklisted", ok(""));
    i.cmd(
        "/usr/sbin/conntrack -D -s 203.0.113.1",
        CmdOutput { status: 0, stdout: "tcp      6 431999 ESTABLISHED src=203.0.113.1 dst=10.1.0.2\n".into(), stderr: "conntrack v1.4.8 (conntrack-tools): 1 flow entries have been deleted.\n".into() },
    );
    i.cmd("/usr/sbin/conntrack -D -d 203.0.113.1", failed(1, "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n"));
    let r = i.run("blacklist", &["203.0.113.1"]);
    assert_eq!(r.stdout, "203.0.113.1 Blacklisted\ntcp      6 431999 ESTABLISHED src=203.0.113.1 dst=10.1.0.2\n1 src flow entries have been deleted.\n0 dst flow entries have been deleted.\n");
    assert!(r.log.contains(&"/usr/sbin/logger -p daemon.info -t fw Shorewallng: 203.0.113.1 Blacklisted".to_string()));
    // VERBOSITY 1: the first line only
    let q = Inst { g: Globals { verbose_offset: -1, ..i.g.clone() }, ..i };
    assert_eq!(q.run("blacklist", &["203.0.113.1"]).stdout, "203.0.113.1 Blacklisted\ntcp src      6 431999 ESTABLISHED src=203.0.113.1 dst=10.1.0.2\n0 dst flow entries have been deleted.\n");
}

#[test]
fn allow_ipset_and_chain_forms() {
    let mut i = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=ipset,log:blk\n").with_ipset().started(true);
    i.cmd("/usr/sbin/ipset -D blk 203.0.113.1", ok(""));
    i.cmd("/usr/sbin/logger -p daemon.info Shorewallng: 203.0.113.1 Allowed", ok(""));
    i.cmd("$T -D dynamic -s 203.0.113.2 -j logdrop", ok(""));
    let r = i.run("allow", &["203.0.113.1", "203.0.113.2", "203.0.113.3"]);
    assert_eq!(r.stdout, "203.0.113.1 Allowed\n203.0.113.2 Allowed\n");
    assert_eq!(r.stderr, ["   WARNING: 203.0.113.3 already allowed (not dynamically blacklisted)"]);
    assert!(r.log.contains(&"/usr/sbin/logger -p daemon.info Shorewallng: 203.0.113.1 Allowed".to_string()));
    // ipset-only, nothing started: the set alone
    let mut o = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=ipset-only\n").with_ipset();
    o.cmd("/usr/sbin/ipset -D SW_DBL4 203.0.113.9", ok(""));
    let r = o.run("allow", &["203.0.113.9"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "203.0.113.9 Allowed\n"));
    assert_eq!(r.log, ["/usr/sbin/ipset -D SW_DBL4 203.0.113.9"]);
}

#[test]
fn open_rules_and_descriptions() {
    let v4 = |a: &[&str]| open_rule(a, Family::Ipv4).map(|(r, d)| (r.join(" "), d));
    let v6 = |a: &[&str]| open_rule(a, Family::Ipv6).map(|(r, d)| (r.join(" "), d));
    assert_eq!(v4(&["all", "all"]).unwrap(), ("dynamic -j ACCEPT".into(), "from all to all".into()));
    assert_eq!(v4(&["192.168.1.0/24", "all", "tcp", "22"]).unwrap(), ("dynamic -s 192.168.1.0/24 -p tcp --dport 22 -j ACCEPT".into(), "from 192.168.1.0/24 to all tcp port 22".into()));
    assert_eq!(v4(&["all", "10.1.0.2", "udp", "53,123"]).unwrap(), ("dynamic -d 10.1.0.2 -p udp -m multiport --dports 53,123 -j ACCEPT".into(), "from all to 10.1.0.2 udp port 53,123".into()));
    assert_eq!(v4(&["all", "all", "6", "ssh"]).unwrap(), ("dynamic -p 6 --dport ssh -j ACCEPT".into(), "from all to all protocol 6 ssh".into()));
    assert_eq!(v4(&["all", "all", "icmp", "8"]).unwrap(), ("dynamic -p icmp --icmp-type 8 -j ACCEPT".into(), "from all to all icmp type 8".into()));
    assert_eq!(v4(&["all", "all", "1", "echo-request"]).unwrap(), ("dynamic -p 1 --icmp-type echo-request -j ACCEPT".into(), "from all to all protocol 1 echo-request".into()));
    assert_eq!(v4(&["all", "all", "tcp", "22,"]).unwrap().1, "from all to all tcp ports 22,");
    assert_eq!(v4(&["all", "all", "icmp", "8,0"]).unwrap_err().msg, "Only a single ICMP type may be specified");
    assert_eq!(v6(&["all", "all", "icmp", "128"]).unwrap(), ("dynamic -p 58 --icmpv6-type 128 -j ACCEPT".into(), "from all to all icmp type 128".into()));
    assert_eq!(v6(&["2001:db8::/64", "all", "ipv6-icmp"]).unwrap().0, "dynamic -s 2001:db8::/64 -p ipv6-icmp -j ACCEPT");
    for (n, valid) in [("1", true), ("99", true), ("100", true), ("1000x", true), ("0", false), ("10x", false), ("x", false), ("", false)] {
        assert_eq!(is_open_number(n), valid, "{}", n);
    }
}

#[test]
fn open_and_close() {
    let mut i = Inst::new(Family::Ipv4, "").started(true);
    i.cmd("$T -I dynamic -s 192.168.1.0/24 -p tcp --dport 22 -j ACCEPT", ok(""));
    i.cmd("$T -D dynamic -s 192.168.1.0/24 -p tcp --dport 22 -j ACCEPT", ok(""));
    i.cmd("$T -I dynamic -p tcp --dport 99999 -j ACCEPT", failed(2, "iptables v1.8.10 (nf_tables): invalid port/service `99999' specified\n"));
    i.cmd("$T -L dynamic -n --line-numbers", ok("Chain dynamic (2 references)\nnum  target     prot opt source               destination         \n1    ACCEPT     6    --  192.168.1.0/24       0.0.0.0/0            tcp dpt:22\n2    DROP       0    --  203.0.113.1          0.0.0.0/0           \n"));
    i.cmd("$T -D dynamic 1", ok(""));
    let r = i.run("open", &["192.168.1.0/24", "all", "tcp", "22"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "Firewall dynamically opened for connections from 192.168.1.0/24 to all tcp port 22\n"));
    let r = i.run("close", &["192.168.1.0/24", "all", "tcp", "22"]);
    assert_eq!(r.stdout, "Firewall dynamically closed for connections from 192.168.1.0/24 to all tcp port 22 (may still be permitted by rules/policies)\n");
    let r = i.run("close", &["all", "all"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: Connections from all to all are not currently opened".to_string()][..]));
    let r = i.run("open", &["all", "all", "tcp", "99999"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr.len(), 1);
    let r = i.run("close", &["1"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "Temporary open #1 closed\n"));
    for n in ["2", "3", "0", "x"] {
        let r = i.run("close", &[n]);
        assert_eq!(r.stderr, [format!("ERROR: {} is not a valid temporary open number", n)]);
    }
    assert_eq!(i.run("open", &["all"]).stderr, ["ERROR: Too few parameters"]);
    assert_eq!(i.run("close", &[]).stderr, ["ERROR: Too few parameters"]);
    assert_eq!(i.run("open", &["a", "b", "c", "d", "e"]).stderr, ["ERROR: Too many parameters"]);
    // argument errors come before the running check
    assert_eq!(Inst::new(Family::Ipv4, "").run("open", &["all", "all", "icmp", "8,0"]).stderr, ["ERROR: Only a single ICMP type may be specified"]);
}

#[test]
fn add_and_delete_dynamic_zones() {
    let mut i = Inst::new(Family::Ipv4, "").with_ipset().started(false);
    i.cmd("/usr/sbin/ipset -L loc_eth1", ok(""));
    i.cmd("/usr/sbin/ipset -L loc_eth1 -n", ok(""));
    i.cmd("/usr/sbin/ipset -L loc_eth1_10", ok(""));
    i.cmd("/usr/sbin/ipset -L dmz", ok(""));
    i.cmd("/usr/sbin/ipset -L dmz -n", ok(""));
    for (op, h) in [("-A", "192.168.1.5"), ("-A", "192.168.1.6"), ("-A", "0.0.0.0/0"), ("-D", "192.168.1.5"), ("-A", "10.0.0.1")] {
        i.cmd(&format!("/usr/sbin/ipset {} loc_eth1 {}", op, h), ok(""));
    }
    i.cmd("/usr/sbin/ipset -A loc_eth1_10 172.16.0.1", ok(""));
    i.cmd("/usr/sbin/ipset -A dmz 10.9.0.1", ok(""));
    i.cmd("/usr/sbin/ipset -D dmz 10.9.0.1", ok(""));
    i.cmd("/usr/sbin/ipset -D loc_eth1 192.168.1.6", failed(1, "ipset v7.19: Element cannot be deleted from the set: it's not added\n"));
    let r = i.run("add", &["eth1:192.168.1.5,192.168.1.6", "eth1", "loc"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "Host eth1:192.168.1.5 added to zone loc\nHost eth1:192.168.1.6 added to zone loc\nHost eth1:0.0.0.0/0 added to zone loc\n"));
    // dots in the interface name become underscores
    assert_eq!(i.run("add", &["eth1.10:172.16.0.1", "loc"]).stdout, "Host eth1.10:172.16.0.1 added to zone loc\n");
    let r = i.run("delete", &["eth1:192.168.1.5,192.168.1.6", "loc"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "Host 192.168.1.5 deleted from zone loc\n"));
    assert_eq!(r.stderr, ["ipset v7.19: Element cannot be deleted from the set: it's not added", "   WARNING: Unable to delete host 192.168.1.6 from zone loc"]);
    // the ipset form
    assert_eq!(i.run("add", &["dmz", "10.9.0.1"]).stdout, "Host 10.9.0.1 added to zone dmz\n");
    assert_eq!(i.run("delete", &["dmz", "10.9.0.1"]).stdout, "Host 10.9.0.1 deleted from zone dmz\n");
    assert_eq!(i.run("add", &["nosuch", "10.9.0.1"]).stderr, ["ERROR: Zone nosuch is not dynamic"]);
    assert_eq!(i.run("add", &["eth2:10.0.0.1", "loc"]).stderr, ["ERROR: Zone loc, interface eth2 does not have a dynamic host list"]);
    i.cmd("/usr/sbin/ipset -L loc_eth2", ok(""));
    i.cmd("/usr/sbin/ipset -A loc_eth2 10.0.0.1", failed(1, "ipset v7.19: Syntax error\n"));
    assert_eq!(i.run("add", &["eth2:10.0.0.1", "loc"]).stderr.last().unwrap(), "ERROR: Unable to add eth2:10.0.0.1 to zone loc");
    // no ipset: a clear error
    let n = Inst::new(Family::Ipv4, "").started(false);
    for c in ["add", "delete"] {
        let r = n.run(c, &["eth1:192.168.1.5", "loc"]);
        assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: The ipset utility cannot be located".to_string()][..]));
    }
    // IPv6: `interface|hosts`, sets named 6_<zone>_<interface>
    let mut s = Inst::new(Family::Ipv6, "").with_ipset().started(false);
    s.cmd("/usr/sbin/ipset -L 6_loc_eth1", ok(""));
    s.cmd("/usr/sbin/ipset -A 6_loc_eth1 2001:db8:2::5", ok(""));
    s.cmd("/usr/sbin/ipset -A 6_loc_eth1 ::/0", ok(""));
    assert_eq!(s.run("add", &["eth1|2001:db8:2::5", "loc"]).stdout, "Host eth1:2001:db8:2::5 added to zone loc\n");
    // as in 5.2.9, `eth1:` is not split on IPv6: the whole word is the
    // interface, the host `::/0` follows its colon
    s.cmd("/usr/sbin/ipset -A 6_loc_eth1 :::/0", failed(1, "ipset v7.19: Syntax error\n"));
    assert_eq!(s.run("add", &["eth1:", "loc"]).stderr.last().unwrap(), "ERROR: Unable to add eth1::::/0 to zone loc");
}

#[test]
fn iptrace_and_noiptrace() {
    let mut i = Inst::new(Family::Ipv4, "").started(false);
    i.cmd("$T -t raw -A PREROUTING -s 203.0.113.7 -j TRACE", ok(""));
    i.cmd("$T -t raw -A OUTPUT -s 203.0.113.7 -j TRACE", ok(""));
    i.cmd("$T -t raw -D PREROUTING -s 203.0.113.7 -j TRACE", ok(""));
    i.cmd("$T -t raw -D OUTPUT -s 203.0.113.7 -j TRACE", failed(1, "iptables: Bad rule (does a matching rule exist in that chain?).\n"));
    let r = i.run("iptrace", &["-s", "203.0.113.7"]);
    assert_eq!((r.status, r.log.len()), (0, 2));
    let r = i.run("noiptrace", &["-s", "203.0.113.7"]);
    assert_eq!(r.status, 1);
    assert_eq!(r.stderr, ["iptables: Bad rule (does a matching rule exist in that chain?)."]);
    // the first failure counts, also when the second run succeeds
    i.cmd("$T -t raw -A PREROUTING -s 203.0.113.8 -j TRACE", failed(4, "iptables: Resource temporarily unavailable.\n"));
    i.cmd("$T -t raw -A OUTPUT -s 203.0.113.8 -j TRACE", ok(""));
    let r = i.run("iptrace", &["-s", "203.0.113.8"]);
    assert_eq!((r.status, r.log.len()), (4, 2));
}
