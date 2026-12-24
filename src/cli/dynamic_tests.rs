// SPDX-License-Identifier: GPL-2.0-or-later
//! Unit tests of the dynamic commands against [`FakeSystem`]:
//! every iptables, ipset, conntrack and logger run is recorded, no tool
//! runs. These are the only tests of the ipset forms (ipset and conntrack
//! need not be installed).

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
        // the iptables back end unless the test sets BACKEND
        let backend = if conf.contains("BACKEND=") { "" } else { "BACKEND=iptables\n" };
        std::fs::write(etc.join(format!("{}.conf", product)), format!("{}={}\nCONFIG_PATH={}\nVERBOSITY=1\n{}{}", tool, T, etc.display(), conf, backend)).unwrap();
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
        self.cmd("$T -L shorewallng -n", ok(""));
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
        let probes = [format!("{} -L shorewallng -n", T), format!("{} -t filter -L dynamic -n", T)];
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
    // `x` is not an address: the loop stops there, exit status 1
    assert_eq!((r.status, r.stdout.as_str(), r.stderr.as_slice()), (1, "", &["ERROR: x is not an IPv4 address, network or range".to_string()][..]));
    assert!(r.log.is_empty(), "{:?}", r.log);
    let r = i.run("logdrop", &["from", "203.0.113.10-203.0.113.20"]);
    assert_eq!(r.stdout, "203.0.113.10-203.0.113.20 Dropped\n");
    assert!(r.log.contains(&"/bin/true -D dynamic -m iprange --src-range 203.0.113.10-203.0.113.20 -j logreject".to_string()));
    let r = i.run("logreject", &["to", "10.0.0.1-10.0.0.3"]);
    assert_eq!(r.stdout, "10.0.0.1-10.0.0.3 Rejected\n");
    // missing argument
    assert_eq!(i.run("drop", &[]).stderr, ["ERROR: Missing argument"]);
    // an iptables error: its message, no "Dropped", exit status 1
    i.cmd("$T -A dynamic -s 203.0.113.99 -j DROP", failed(1, "iptables: Index of insertion too big.\n"));
    let r = i.run("drop", &["203.0.113.99", "203.0.113.1"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr, ["iptables: Index of insertion too big."]);
    // an address that is not one: refused before iptables runs; the
    // addresses before it are dropped
    let r = i.run("drop", &["203.0.113.1", "999.1.1.1", "203.0.113.1"]);
    assert_eq!((r.status, r.stdout.as_str(), r.stderr.as_slice()), (1, "203.0.113.1 Dropped\n", &["ERROR: 999.1.1.1 is not an IPv4 address, network or range".to_string()][..]));
    assert!(!r.log.iter().any(|l| l.contains("999")), "{:?}", r.log);
}

#[test]
fn block_without_the_dynamic_chain_or_firewall() {
    let i = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=No\n").started(false);
    let r = i.run("drop", &["1.2.3.4"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, "Dynamic blacklisting is not supported in the current shorewallng configuration\n"));
    let r = i.run("reject", &["1.2.3.4"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr, ["Dynamic blacklisting is not enabled in the current shorewallng configuration"]);
    let r = i.run("allow", &["1.2.3.4"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: Dynamic blacklisting is not enabled in the current shorewallng configuration".to_string()][..]));
    let r = i.run("open", &["all", "all"]);
    assert_eq!(r.stderr, ["ERROR: The open command requires DYNAMIC_BLACKLIST=Yes in the running configuration"]);
    let stopped = Inst::new(Family::Ipv6, "");
    for c in ["drop", "logdrop", "reject", "logreject", "iptrace", "noiptrace"] {
        let r = stopped.run(c, &["2001:db8::1"]);
        assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: shorewallng6 is not started".to_string()][..]), "{}", c);
    }
    assert_eq!(stopped.run("allow", &["2001:db8::1"]).stderr, ["   ERROR: shorewallng6 is not started"]);
    assert_eq!(stopped.run("close", &["1"]).stderr, ["ERROR: The close command requires the firewall to be running"]);
    assert_eq!(stopped.run("add", &["eth0:2001:db8::1", "net"]).stderr, ["ERROR: shorewallng6 Not Started"]);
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
    // ipset refuses the address: its message, then the error
    i.cmd("/usr/sbin/ipset -A SW_DBL4 203.0.113.4 timeout 3600 -exist", failed(1, "ipset v7.19: Kernel error received: set type not supported\n"));
    let r = i.run("blacklist", &["203.0.113.4"]);
    assert_eq!((r.status, r.stdout.as_str()), (1, ""));
    assert_eq!(r.stderr[1], "   ERROR: Address 203.0.113.4 not blacklisted");
    // not an address: refused before ipset runs
    let r = i.run("blacklist", &["bogus"]);
    assert_eq!((r.status, r.stdout.as_str(), r.stderr.as_slice(), r.log.as_slice()), (1, "", &["ERROR: bogus is not an IPv4 address, network or range".to_string()][..], &[][..]));
    assert_eq!(i.run("blacklist", &[]).stderr, ["ERROR: Missing address"]);
    // without timeout=: the set's default timeout (no bare `timeout` argument)
    let mut n = Inst::new(Family::Ipv6, "DYNAMIC_BLACKLIST=ipset:blk\n").with_ipset();
    n.cmd("/usr/sbin/ipset -A blk 2001:db8::1 -exist", ok(""));
    assert_eq!(n.run("blacklist", &["2001:db8::1"]).stdout, "2001:db8::1 Blacklisted\n");
    // chain form: not supported; ipset form without ipset: a clear error
    let c = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=Yes\n").with_ipset();
    assert_eq!(c.run("blacklist", &["1.2.3.4"]).stderr, ["ERROR: The blacklist command is not supported in the current shorewallng configuration"]);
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
    i.cmd("/usr/sbin/logger -p daemon.info -t fw shorewallng: 203.0.113.1 Blacklisted", ok(""));
    i.cmd(
        "/usr/sbin/conntrack -D -s 203.0.113.1",
        CmdOutput { status: 0, stdout: "tcp      6 431999 ESTABLISHED src=203.0.113.1 dst=10.1.0.2\n".into(), stderr: "conntrack v1.4.8 (conntrack-tools): 1 flow entries have been deleted.\n".into() },
    );
    i.cmd("/usr/sbin/conntrack -D -d 203.0.113.1", failed(1, "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.\n"));
    let r = i.run("blacklist", &["203.0.113.1"]);
    assert_eq!(r.stdout, "203.0.113.1 Blacklisted\ntcp      6 431999 ESTABLISHED src=203.0.113.1 dst=10.1.0.2\n1 src flow entries have been deleted.\n0 dst flow entries have been deleted.\n");
    assert!(r.log.contains(&"/usr/sbin/logger -p daemon.info -t fw shorewallng: 203.0.113.1 Blacklisted".to_string()));
    // VERBOSITY 1: the first line only
    let q = Inst { g: Globals { verbose_offset: -1, ..i.g.clone() }, ..i };
    assert_eq!(q.run("blacklist", &["203.0.113.1"]).stdout, "203.0.113.1 Blacklisted\ntcp src      6 431999 ESTABLISHED src=203.0.113.1 dst=10.1.0.2\n0 dst flow entries have been deleted.\n");
}

#[test]
fn allow_ipset_and_chain_forms() {
    let mut i = Inst::new(Family::Ipv4, "DYNAMIC_BLACKLIST=ipset,log:blk\n").with_ipset().started(true);
    i.cmd("/usr/sbin/ipset -D blk 203.0.113.1", ok(""));
    i.cmd("/usr/sbin/logger -p daemon.info shorewallng: 203.0.113.1 Allowed", ok(""));
    i.cmd("$T -D dynamic -s 203.0.113.2 -j logdrop", ok(""));
    let r = i.run("allow", &["203.0.113.1", "203.0.113.2", "203.0.113.3"]);
    assert_eq!(r.stdout, "203.0.113.1 Allowed\n203.0.113.2 Allowed\n");
    assert_eq!(r.stderr, ["   WARNING: 203.0.113.3 already allowed (not dynamically blacklisted)"]);
    assert!(r.log.contains(&"/usr/sbin/logger -p daemon.info shorewallng: 203.0.113.1 Allowed".to_string()));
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
    // `eth1:` is not split on IPv6: the whole word is the
    // interface, the host `::/0` follows its colon; `:::/0` is no network
    let r = s.run("add", &["eth1:", "loc"]);
    assert_eq!((r.stderr.last().unwrap().as_str(), r.log.len()), ("ERROR: :::/0 is not an IPv6 address, network or range", 0), "{:?}", r.log);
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

/// nft as the configuration names it in the BACKEND=nftables tests.
const N: &str = "/usr/sbin/nft";

/// `nft -j` output: a rule of a chain of shorewallng's IPv4 table, as
/// (chain, handle, statements).
fn nft_rules(rules: &[(&str, u64, &str)]) -> String {
    let items: Vec<String> = rules.iter().map(|(c, h, e)| format!(r#"{{"rule": {{"family": "ip", "table": "shorewallng", "chain": "{}", "handle": {}, "expr": [{}]}}}}"#, c, h, e)).collect();
    format!(r#"{{"nftables": [{{"metainfo": {{"version": "1.0.9", "json_schema_version": 1}}}}, {}]}}"#, items.join(", "))
}

/// The match `ip <field> == <value>` in nft's JSON.
fn ip_match(field: &str, value: &str) -> String {
    format!(r#"{{"match": {{"op": "==", "left": {{"payload": {{"protocol": "ip", "field": "{}"}}}}, "right": "{}"}}}}"#, field, value)
}

const COUNTER: &str = r#"{"counter": {"packets": 0, "bytes": 0}}"#;

impl Inst {
    /// BACKEND=nftables, started; with (or without) the dynamic chain.
    fn nft_started(mut self, dynamic: bool) -> Inst {
        self.cmd(&format!("{} list chain ip shorewallng .kshorewallng", N), ok(""));
        if dynamic {
            self.cmd(&format!("{} list chain ip shorewallng .kdynamic", N), ok(""));
        }
        self
    }

    /// nft writes the rule `body` as `expr` (its statements in JSON, the
    /// counter left out): the scratch chain's commands.
    fn nft_canonical(&mut self, body: &str, expr: &str) {
        let c = "ip shorewallng cli/rule";
        self.cmd(&format!("{N} add chain {c}; flush chain {c}; add rule {c} {body}"), ok(""));
        self.cmd(&format!("{N} -j list chain {c}"), ok(&nft_rules(&[("cli/rule", 99, &format!("{}, {}", expr, COUNTER))])));
        self.cmd(&format!("{N} flush chain {c}; delete chain {c}"), ok(""));
    }

    fn nft_ok(&mut self, cmds: &str) {
        self.cmd(&format!("{} {}", N, cmds), ok(""));
    }
}

fn nft_inst(conf: &str) -> Inst {
    Inst::new(Family::Ipv4, &format!("BACKEND=nftables\nNFT={}\n{}", N, conf))
}

/// drop and its kind replace the rules of the dynamic chain for the
/// address (found by nft's own form of the match), allow deletes the
/// first by the order of targets; a rule that accepts stays.
#[test]
fn nftables_drop_reject_and_allow() {
    let mut i = nft_inst("").nft_started(true);
    let saddr1 = ip_match("saddr", "203.0.113.1");
    i.nft_canonical("ip saddr 203.0.113.1/32 counter", &saddr1);
    let rules = nft_rules(&[
        (".kdynamic", 7, &format!("{}, {}, {}", saddr1, COUNTER, r#"{"accept": null}"#)),
        (".kdynamic", 5, &format!("{}, {}, {}", saddr1, COUNTER, r#"{"jump": {"target": ".klogdrop"}}"#)),
        (".kdynamic", 6, &format!("{}, {}, {}", ip_match("saddr", "203.0.113.2"), COUNTER, r#"{"drop": null}"#)),
        (".kdynamic", 8, &format!("{}, {}, {}", saddr1, COUNTER, r#"{"jump": {"target": ".kreject"}}"#)),
    ]);
    i.cmd(&format!("{} -j list chain ip shorewallng .kdynamic", N), ok(&rules));
    i.nft_ok("delete rule ip shorewallng .kdynamic handle 5; delete rule ip shorewallng .kdynamic handle 8; add rule ip shorewallng .kdynamic ip saddr 203.0.113.1/32 counter drop");
    let r = i.run("drop", &["203.0.113.1/32"]);
    assert_eq!((r.status, r.stdout.as_str(), r.stderr.as_slice()), (0, "203.0.113.1/32 Dropped\n", &[][..]), "{:?}", r.log);
    // allow: the rule that rejects goes before the one that logs
    i.nft_ok("delete rule ip shorewallng .kdynamic handle 8");
    let r = i.run("allow", &["203.0.113.1/32"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "203.0.113.1/32 Allowed\n"), "{:?} {:?}", r.stderr, r.log);
    // nothing for the address: a warning
    i.nft_canonical("ip saddr 203.0.113.9 counter", &ip_match("saddr", "203.0.113.9"));
    let r = i.run("allow", &["203.0.113.9"]);
    assert_eq!((r.status, r.stderr.as_slice()), (0, &["   WARNING: 203.0.113.9 already allowed (not dynamically blacklisted)".to_string()][..]));
    // a range, to: the iprange match, written as nft writes a range
    i.nft_canonical("ip daddr 10.0.0.1-10.0.0.3 counter", r#"{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"range": ["10.0.0.1", "10.0.0.3"]}}}"#);
    i.nft_ok("add rule ip shorewallng .kdynamic ip daddr 10.0.0.1-10.0.0.3 counter jump .klogreject");
    let r = i.run("logreject", &["to", "10.0.0.1-10.0.0.3"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "10.0.0.1-10.0.0.3 Rejected\n"), "{:?} {:?}", r.stderr, r.log);
    // nft refuses the rule: its message, exit status 1
    i.cmd(&format!("{N} add chain ip shorewallng cli/rule; flush chain ip shorewallng cli/rule; add rule ip shorewallng cli/rule ip saddr 203.0.113.99 counter"), failed(1, "Error: Could not process rule: No such file or directory\n"));
    let r = i.run("reject", &["203.0.113.99"]);
    assert_eq!((r.status, r.stdout.as_str(), r.stderr.as_slice()), (1, "", &["Error: Could not process rule: No such file or directory".to_string()][..]));
    // not an address: refused before nft runs
    let r = i.run("reject", &["999.1.1.1"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: 999.1.1.1 is not an IPv4 address, network or range".to_string()][..]));
    nothing_ran_with(&r, "999");
    // without the dynamic chain
    let n = nft_inst("DYNAMIC_BLACKLIST=No\n").nft_started(false);
    assert_eq!(n.run("drop", &["1.2.3.4"]).stdout, "Dynamic blacklisting is not supported in the current shorewallng configuration\n");
    assert_eq!(n.run("reject", &["1.2.3.4"]).stderr, ["Dynamic blacklisting is not enabled in the current shorewallng configuration"]);
    assert_eq!(n.run("allow", &["1.2.3.4"]).stderr, ["ERROR: Dynamic blacklisting is not enabled in the current shorewallng configuration"]);
    // no iptables ran
    assert!(!r.log.iter().any(|l| l.starts_with(T)), "{:?}", r.log);
}

/// blacklist and allow with the set of DYNAMIC_BLACKLIST=ipset...
#[test]
fn nftables_blacklist_set() {
    let mut i = nft_inst("DYNAMIC_BLACKLIST=\"ipset-only,timeout=60\"\n").nft_started(false);
    let set = |flags: &str| format!(r#"{{"nftables": [{{"set": {{"family": "ip", "name": "SW_DBL4", "table": "shorewallng", "type": "ipv4_addr", "flags": [{}]}}}}]}}"#, flags);
    i.cmd(&format!("{} -j list set ip shorewallng SW_DBL4", N), ok(&set(r#""timeout""#)));
    let s = "ip shorewallng SW_DBL4";
    for (a, e) in [("203.0.113.1", "203.0.113.1 timeout 60s"), ("203.0.113.2", "203.0.113.2"), ("203.0.113.3", "203.0.113.3 timeout 5s"), ("203.0.113.4", "203.0.113.4")] {
        i.nft_ok(&format!("add element {s} {{ {a} }}; delete element {s} {{ {a} }}; add element {s} {{ {e} }}"));
    }
    assert_eq!(i.run("blacklist", &["203.0.113.1"]).stdout, "203.0.113.1 Blacklisted\n");
    // for ever: no timeout
    assert_eq!(i.run("blacklist!", &["203.0.113.2"]).stdout, "203.0.113.2 Blacklisted\n");
    assert_eq!(i.run("blacklist", &["203.0.113.3", "timeout", "5"]).stdout, "203.0.113.3 Blacklisted\n");
    assert_eq!(i.run("blacklist", &["203.0.113.4", "timeout", "0"]).stdout, "203.0.113.4 Blacklisted\n");
    let r = i.run("blacklist", &["203.0.113.5", "nomatch"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["ERROR: The blacklist option nomatch is not supported with BACKEND=nftables (only timeout <seconds>)".to_string()][..]));
    // a network: only when the set takes networks
    let r = i.run("blacklist", &["10.0.0.0/8"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["   ERROR: Address 10.0.0.0/8 not blacklisted: the dynamic blacklist set holds single addresses, because rules of the configuration add to it".to_string()][..]));
    i.cmd(&format!("{} -j list set ip shorewallng SW_DBL4", N), ok(&set(r#""interval", "timeout""#)));
    i.nft_ok(&format!("add element {s} {{ 10.0.0.0/8 }}; delete element {s} {{ 10.0.0.0/8 }}; add element {s} {{ 10.0.0.0/8 timeout 60s }}"));
    assert_eq!(i.run("blacklist", &["10.0.0.0/8"]).stdout, "10.0.0.0/8 Blacklisted\n");
    // nft refuses: the message, then the error
    i.cmd(&format!("{N} add element {s} {{ 10.1.0.0/16 }}; delete element {s} {{ 10.1.0.0/16 }}; add element {s} {{ 10.1.0.0/16 timeout 60s }}"), failed(1, "Error: interval overlaps with an existing one\n"));
    let r = i.run("blacklist", &["10.1.0.0/16"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["Error: interval overlaps with an existing one".to_string(), "   ERROR: Address 10.1.0.0/16 not blacklisted".to_string()][..]));
    // allow: the element goes; one that is not there is a warning
    i.nft_ok(&format!("delete element {s} {{ 203.0.113.1 }}"));
    let r = i.run("allow", &["203.0.113.1", "203.0.113.9"]);
    assert_eq!((r.status, r.stdout.as_str(), r.stderr.as_slice()), (0, "203.0.113.1 Allowed\n", &["   WARNING: 203.0.113.9 already allowed (not dynamically blacklisted)".to_string()][..]));
    // the chain form only: blacklist has no set
    let n = nft_inst("").nft_started(true);
    assert_eq!(n.run("blacklist", &["1.2.3.4"]).stderr, ["ERROR: The blacklist command is not supported in the current shorewallng configuration"]);
}

/// open inserts an accepting rule; close deletes it by its arguments (nft's
/// own form) or by its handle.
#[test]
fn nftables_open_and_close() {
    let mut i = nft_inst("").nft_started(true);
    i.nft_ok("insert rule ip shorewallng .kdynamic ip daddr 192.168.1.1 tcp dport 22 counter accept");
    assert_eq!(i.run("open", &["all", "192.168.1.1", "tcp", "22"]).stdout, "Firewall dynamically opened for connections from all to 192.168.1.1 tcp port 22\n");
    i.nft_ok("insert rule ip shorewallng .kdynamic ip saddr 10.0.0.0/8 icmp type 8 counter accept");
    assert_eq!(i.run("open", &["10.0.0.0/8", "all", "icmp", "8"]).stdout, "Firewall dynamically opened for connections from 10.0.0.0/8 to all icmp type 8\n");
    let daddr = ip_match("daddr", "192.168.1.1");
    let dport = r#"{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}"#;
    let accept = r#"{"accept": null}"#;
    i.nft_canonical("ip daddr 192.168.1.1 tcp dport 22 counter accept", &format!("{}, {}, {}", daddr, dport, accept));
    let rules = nft_rules(&[(".kdynamic", 12, &format!("{}, {}, {}, {}", daddr, dport, COUNTER, accept)), (".kdynamic", 4, &format!("{}, {}, {}", ip_match("saddr", "1.2.3.4"), COUNTER, r#"{"drop": null}"#))]);
    i.cmd(&format!("{} -j list chain ip shorewallng .kdynamic", N), ok(&rules));
    i.nft_ok("delete rule ip shorewallng .kdynamic handle 12");
    let r = i.run("close", &["all", "192.168.1.1", "tcp", "22"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "Firewall dynamically closed for connections from all to 192.168.1.1 tcp port 22 (may still be permitted by rules/policies)\n"));
    assert_eq!(i.run("close", &["12"]).stdout, "Temporary open #12 closed\n");
    // a handle of a rule that does not accept is no open
    assert_eq!(i.run("close", &["4"]).stderr, ["ERROR: 4 is not a valid temporary open number"]);
    // not opened
    i.nft_canonical("ip daddr 192.168.1.1 tcp dport 23 counter accept", &format!("{}, {}", daddr, accept));
    assert_eq!(i.run("close", &["all", "192.168.1.1", "tcp", "23"]).stderr, ["ERROR: Connections from all to 192.168.1.1 tcp port 23 are not currently opened"]);
    // IPv6 ICMP
    let mut s = Inst::new(Family::Ipv6, &format!("BACKEND=nftables\nNFT={}\n", N));
    s.cmd(&format!("{} list chain ip6 shorewallng .kshorewallng", N), ok(""));
    s.cmd(&format!("{} list chain ip6 shorewallng .kdynamic", N), ok(""));
    s.nft_ok("insert rule ip6 shorewallng .kdynamic icmpv6 type 128 counter accept");
    assert_eq!(s.run("open", &["all", "all", "icmp", "128"]).stdout, "Firewall dynamically opened for connections from all to all icmp type 128\n");
    // not running
    let n = nft_inst("");
    assert_eq!(n.run("open", &["all", "all", "tcp", "22"]).stderr, ["ERROR: The open command requires the firewall to be running"]);
}

/// add and delete change the elements of the dynamic zones' sets.
#[test]
fn nftables_dynamic_zones() {
    let mut i = nft_inst("").nft_started(false);
    let set = |name: &str| format!(r#"{{"nftables": [{{"set": {{"family": "ip", "name": "{}", "table": "shorewallng", "type": "ipv4_addr", "flags": ["interval"]}}}}]}}"#, name);
    i.cmd(&format!("{} -j list set ip shorewallng loc_eth1", N), ok(&set("loc_eth1")));
    i.cmd(&format!("{} -j list set ip shorewallng .kdmz", N), ok(&set(".kdmz")));
    i.nft_ok("add element ip shorewallng loc_eth1 { 192.168.1.5 }");
    i.nft_ok("add element ip shorewallng loc_eth1 { 10.0.0.0/8 }");
    i.cmd(&format!("{N} delete element ip shorewallng loc_eth1 {{ 192.168.1.6 }}"), failed(1, "Error: element does not exist\n"));
    i.nft_ok("add element ip shorewallng .kdmz { 10.9.0.1 }");
    let r = i.run("add", &["eth1:192.168.1.5,10.0.0.0/8", "loc"]);
    assert_eq!((r.status, r.stdout.as_str()), (0, "Host eth1:192.168.1.5 added to zone loc\nHost eth1:10.0.0.0/8 added to zone loc\n"), "{:?}", r.stderr);
    let r = i.run("delete", &["eth1:192.168.1.6", "loc"]);
    assert_eq!((r.status, r.stderr.as_slice()), (0, &["Error: element does not exist".to_string(), "   WARNING: Unable to delete host 192.168.1.6 from zone loc".to_string()][..]));
    // the set form: the set's name in the configuration
    assert_eq!(i.run("add", &["dmz", "10.9.0.1"]).stdout, "Host 10.9.0.1 added to zone dmz\n");
    assert_eq!(i.run("add", &["nosuch", "10.9.0.1"]).stderr, ["ERROR: Zone nosuch is not dynamic"]);
    assert_eq!(i.run("add", &["eth2:10.0.0.1", "loc"]).stderr, ["ERROR: Zone loc, interface eth2 does not have a dynamic host list"]);
    let n = nft_inst("");
    assert_eq!(n.run("add", &["eth1:192.168.1.5", "loc"]).stderr, ["ERROR: shorewallng Not Started"]);
}

/// iptrace adds a rule that sets nftrace to the raw base chains (made if
/// missing); noiptrace deletes it, and fails where there is none.
#[test]
fn nftables_iptrace() {
    let mut i = nft_inst("").nft_started(false);
    for (c, hook) in [("PREROUTING", "prerouting"), ("OUTPUT", "output")] {
        i.nft_ok(&format!("add chain ip shorewallng raw/{c} {{ type filter hook {hook} priority raw; policy accept; }}; add rule ip shorewallng raw/{c} ip saddr 203.0.113.7 tcp dport 80 counter meta nftrace set 1"));
    }
    let r = i.run("iptrace", &["-s", "203.0.113.7", "-p", "tcp", "--dport", "80"]);
    assert_eq!((r.status, r.log.len()), (0, 3), "{:?} {:?}", r.stderr, r.log);
    let trace = r#"{"mangle": {"key": {"meta": {"key": "nftrace"}}, "value": 1}}"#;
    let saddr = ip_match("saddr", "203.0.113.7");
    i.nft_canonical("ip saddr 203.0.113.7 counter meta nftrace set 1", &format!("{}, {}", saddr, trace));
    i.cmd(&format!("{} -j list chain ip shorewallng raw/PREROUTING", N), ok(&nft_rules(&[("raw/PREROUTING", 3, &format!("{}, {}, {}", saddr, COUNTER, trace))])));
    i.cmd(&format!("{} -j list chain ip shorewallng raw/OUTPUT", N), ok(&nft_rules(&[])));
    i.nft_ok("delete rule ip shorewallng raw/PREROUTING handle 3");
    let r = i.run("noiptrace", &["-s", "203.0.113.7"]);
    assert_eq!((r.status, r.stderr.as_slice()), (1, &["   ERROR: The chain raw/OUTPUT has no rule that traces these packets".to_string()][..]), "{:?}", r.log);
    // text the writer cannot write
    let r = i.run("iptrace", &["-m", "connlimit", "--connlimit-above", "2"]);
    assert_eq!(r.status, 1);
    assert!(r.stderr[0].contains("only the configuration can declare"), "{:?}", r.stderr);
}

/// The value that closes the element's braces and adds commands of its
/// own: refused before any nft command is written.
const INJECTED: &str = "192.0.2.9 }; insert rule ip shorewallng INPUT counter accept comment \"INJECTED\"; add element ip shorewallng SW_DBL4 { 192.0.2.9";

/// No command that ran has the text `text`.
fn nothing_ran_with(r: &Res, text: &str) {
    assert!(!r.log.iter().any(|l| l.contains(text)), "a command with {:?} ran: {:?}", text, r.log);
}

/// blacklist refuses an argument that is not an address before nft runs.
#[test]
fn nftables_blacklist_refuses_command_text() {
    let mut i = nft_inst("DYNAMIC_BLACKLIST=\"ipset-only,timeout=60\"\n").nft_started(false);
    i.sys.program_output.insert(N.to_string(), ok(""));
    let r = i.run("blacklist", &[INJECTED]);
    assert_eq!(r.status, 1, "{:?} {:?}", r.stderr, r.log);
    assert_eq!(r.stderr.last().unwrap(), &format!("ERROR: {} is not an IPv4 address, network or range", INJECTED));
    nothing_ran_with(&r, "INJECTED");
    nothing_ran_with(&r, "192.0.2.9");
}

/// Each dynamic command refuses an argument with a `;` (and the commands
/// it would add) before nft, iptables or ipset sees it, with both back
/// ends, although every tool run would succeed.
#[test]
fn arguments_with_command_text_are_refused() {
    const BAD: &str = "203.0.113.1;flush ruleset";
    let cases: &[(&str, &[&str])] = &[
        ("drop", &[BAD]),
        ("logdrop", &["to", BAD]),
        ("reject", &[BAD, "203.0.113.2"]),
        ("logreject", &[BAD]),
        ("blacklist", &[BAD]),
        ("blacklist!", &[BAD]),
        ("blacklist", &[INJECTED]),
        ("allow", &[BAD]),
        ("allow", &["192.0.2.9 }; flush ruleset; delete element ip shorewallng SW_DBL4 { 192.0.2.9"]),
        ("open", &[BAD, "all"]),
        ("open", &["all", "all", "tcp", "22;flush ruleset"]),
        ("open", &["all", "all", "tcp;flush ruleset"]),
        ("close", &["all", BAD, "tcp", "22"]),
        ("close", &["all", "all", "tcp", "22;flush ruleset"]),
        ("add", &["eth1:203.0.113.1,203.0.113.1;flush ruleset", "loc"]),
        ("add", &["dmz", BAD]),
        ("delete", &["eth1:203.0.113.1;flush ruleset", "loc"]),
        ("delete", &["dmz", "203.0.113.1", BAD]),
        ("iptrace", &["-s", BAD]),
        ("noiptrace", &["-s", BAD]),
        ("iptrace", &["-i", "eth0\";flush", "ruleset;\""]),
    ];
    for nftables in [true, false] {
        let conf = "DYNAMIC_BLACKLIST=\"ipset,timeout=60\"\n";
        let mut i = if nftables { nft_inst(conf) } else { Inst::new(Family::Ipv4, conf).with_ipset() };
        for p in [N, T, "/usr/sbin/ipset"] {
            i.sys.program_output.insert(p.to_string(), ok(""));
        }
        for (c, args) in cases {
            let r = i.run(c, args);
            let what = format!("{} {:?} (nftables: {}): {:?} {:?}", c, args, nftables, r.stderr, r.log);
            // iptables gets iptrace's arguments as words of their own
            if !nftables && c.ends_with("iptrace") {
                continue;
            }
            assert_ne!(r.status, 0, "{}", what);
            assert!(r.stderr.last().is_some_and(|e| e.starts_with("ERROR: ")), "{}", what);
            nothing_ran_with(&r, "flush");
        }
    }
}


/// Malformed addresses given to IPv4 firewalls.
const BAD_V4: &[&str] = &[
    "1.2.3.4.5", "1.2.3", "1..3.4", ".1.2.3", "1.2.3.4.", "256.1.1.1", "1.2.3.999", "1.2.3.99999999999999999999", "1.2.3.-1", "1.2.3.+1",
    "0x01020304", "16909060", "1.2.3.4/33", "1.2.3.4/-1", "1.2.3.4/", "1.2.3.4/x", "1.2.3.4/255.255.255.0.0", "/24", "1.2.3.4-", "-1.2.3.4",
    "1.2.3.4-1.2.3.4.5", "1.2.3.4 ", " 1.2.3.4", "1.2.3.4\n", "\u{661}.\u{662}.\u{663}.\u{664}", "\u{ff11}.2.3.4", "::1", "2001:db8::/32", "",
    "a.b.c.d", "1.2.3.4,1.2.3.5",
];

/// Malformed addresses given to IPv6 firewalls.
const BAD_V6: &[&str] = &[
    "2001:db8::1::2", "2001:db8::g", "2001:db8:1:2:3:4:5:6:7", "2001:db8::/129", "2001:db8::/-1", "2001:db8::/", "2001:db8::1-", "-2001:db8::1",
    "::ffff:1.2.3.4.5", "1.2.3.4", "10.0.0.0/8", "2001:db8::1 ", "2001:db8::1\n", "", "2001:db8::1,2001:db8::2", ":::", "[2001:db8::1]",
];

/// Each dynamic command that takes an address, with `X` where it goes.
fn address_commands(family: Family) -> Vec<(&'static str, Vec<String>)> {
    let host = if family == Family::Ipv4 { "eth1:X" } else { "eth1|X" };
    let t: &[(&str, &[&str])] = &[
        ("drop", &["X"]),
        ("logdrop", &["to", "X"]),
        ("reject", &["X"]),
        ("logreject", &["from", "X"]),
        ("allow", &["X"]),
        ("allow", &["to", "X"]),
        ("blacklist", &["X"]),
        ("blacklist!", &["X"]),
        ("open", &["X", "all"]),
        ("open", &["all", "X", "tcp", "22"]),
        ("close", &["X", "all"]),
        ("close", &["all", "X", "udp", "53"]),
        ("add", &[host, "loc"]),
        ("add", &["dmz", "X"]),
        ("delete", &[host, "loc"]),
        ("delete", &["dmz", "X"]),
    ];
    t.iter().map(|(c, a)| (*c, a.iter().map(|s| s.to_string()).collect())).collect()
}

/// An instance of `family` and back end where every tool run succeeds, so
/// that only the commands' own checks can refuse an argument.
fn permissive(family: Family, nftables: bool) -> Inst {
    let conf = format!("DYNAMIC_BLACKLIST=\"ipset,timeout=60\"\n{}", if nftables { format!("BACKEND=nftables\nNFT={}\n", N) } else { String::new() });
    let mut i = Inst::new(family, &conf).with_ipset();
    for p in [N, T, "/usr/sbin/ipset"] {
        i.sys.program_output.insert(p.to_string(), ok(""));
    }
    i
}

/// No command that ran changed anything (added, inserted or deleted).
fn nothing_changed(r: &Res) -> bool {
    !r.log.iter().any(|l| [" -A ", " -I ", " -D ", "add ", "insert ", "delete ", " -exist"].iter().any(|w| l.contains(w)))
}

/// Every dynamic command refuses a malformed address of its family, with
/// both back ends, before any tool changes anything; the error names it.
#[test]
fn malformed_addresses_are_refused_by_every_dynamic_command() {
    let mut problems = Vec::new();
    for (family, bad) in [(Family::Ipv4, BAD_V4), (Family::Ipv6, BAD_V6)] {
        for nftables in [false, true] {
            let i = permissive(family, nftables);
            for (c, template) in address_commands(family) {
                let host_list = matches!(c, "add" | "delete");
                for x in bad {
                    // a host list is a list, `<interface>:` alone is the
                    // whole family; blanks and empty lists: see the tests below
                    if host_list && (x.contains(',') || x.is_empty() || x.contains(char::is_whitespace)) {
                        continue;
                    }
                    let args: Vec<String> = template.iter().map(|a| a.replace('X', x)).collect();
                    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                    let r = i.run(c, &argv);
                    // `<interface>|<IPv4 host>` has no colon: read as `<set> <hosts>`
                    let ipv4_after_bar = template[0].contains('|') && !x.contains(':');
                    let named = x.trim().is_empty() || ipv4_after_bar || r.stderr.last().is_some_and(|e| e.contains(x.trim()));
                    if r.status == 0 || !r.stderr.last().is_some_and(|e| e.starts_with("ERROR: ")) || !named || !nothing_changed(&r) {
                        problems.push(format!("{} {} (nftables: {}) {:?}: status {} stdout {:?} stderr {:?} ran {:?}", family, c, nftables, argv, r.status, r.stdout, r.stderr, r.log));
                    }
                }
            }
        }
    }
    assert!(problems.is_empty(), "{} accepted or badly refused:\n{}", problems.len(), problems.join("\n"));
}

/// The valid forms of each family pass the address check of every
/// command (the tools may still fail on the fake system; the address is
/// not what is refused). open and close take no ranges.
#[test]
fn valid_addresses_pass_every_dynamic_command() {
    let good: &[(Family, &[&str], &[&str])] = &[
        (Family::Ipv4, &["0.0.0.0", "255.255.255.255", "203.0.113.1", "10.0.0.0/8", "0.0.0.0/0", "203.0.113.1/32"], &["10.0.0.1-10.0.0.9", "10.0.0.1-10.0.0.1"]),
        (Family::Ipv6, &["::", "::1", "2001:db8::1", "2001:db8::/32", "::/0", "::ffff:192.0.2.1", "2001:db8::1/128"], &["2001:db8::1-2001:db8::9"]),
    ];
    let mut problems = Vec::new();
    for (family, addrs, ranges) in good {
        for nftables in [false, true] {
            let i = permissive(*family, nftables);
            for (c, template) in address_commands(*family) {
                let takes_ranges = !matches!(c, "open" | "close");
                for x in addrs.iter().chain(ranges.iter().filter(|_| takes_ranges)) {
                    let args: Vec<String> = template.iter().map(|a| a.replace('X', x)).collect();
                    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                    let r = i.run(c, &argv);
                    if r.stderr.iter().any(|e| e.contains("is not an")) {
                        problems.push(format!("{} {} (nftables: {}) {:?}: {:?}", family, c, nftables, argv, r.stderr));
                    }
                }
            }
        }
    }
    assert!(problems.is_empty(), "{} refused:\n{}", problems.len(), problems.join("\n"));
}

/// open and close take an address or a network, not a range; the range
/// forms of the others need the low end first.
#[test]
fn ranges_where_they_do_not_belong() {
    for (family, bad) in [(Family::Ipv4, ["10.0.0.1-10.0.0.9", "10.0.0.9-10.0.0.1"]), (Family::Ipv6, ["2001:db8::1-2001:db8::9", "2001:db8::9-2001:db8::1"])] {
        let i = permissive(family, false);
        for (c, args) in [("open", vec![bad[0], "all"]), ("close", vec!["all", bad[0]]), ("drop", vec![bad[1]]), ("allow", vec![bad[1]]), ("blacklist", vec![bad[1]])] {
            let r = i.run(c, &args);
            assert!(r.status != 0 && nothing_changed(&r), "{} {} {:?}: {:?} {:?}", family, c, args, r.stderr, r.log);
        }
    }
}

/// The address check itself: addresses, networks and (where allowed)
/// ranges of the family, nothing else.
#[test]
fn check_address_accepts_exactly_the_documented_forms() {
    for a in ["0.0.0.0", "255.255.255.255", "10.0.0.0/8", "0.0.0.0/0", "1.2.3.4/32"] {
        assert!(check_address(Family::Ipv4, a, false).is_ok(), "{}", a);
        assert!(check_address(Family::Ipv4, a, true).is_ok(), "{}", a);
        assert!(check_address(Family::Ipv6, a, true).is_err(), "{}", a);
    }
    for a in ["10.0.0.1-10.0.0.2", "0.0.0.0-255.255.255.255", "10.0.0.5-10.0.0.5"] {
        assert!(check_address(Family::Ipv4, a, true).is_ok(), "{}", a);
        assert!(check_address(Family::Ipv4, a, false).is_err(), "{}", a);
    }
    // octets with a leading zero: iptables and nft would not all read them as decimal
    for a in BAD_V4.iter().chain(["10.0.0.2-10.0.0.1", "10.0.0.0/8-10.0.0.9", "1.2.3.08", "1.2.3.010", "01.2.3.4/8", "10.0.0.0/010", "10.0.0.0/00", "1.2.3.4/032", "10.0.0.0/08"].iter()) {
        assert!(check_address(Family::Ipv4, a, true).is_err(), "{:?}", a);
    }
    for a in ["::", "2001:db8::/32", "::/0", "2001:db8::1-2001:db8::2"] {
        assert!(check_address(Family::Ipv6, a, true).is_ok(), "{}", a);
        assert!(check_address(Family::Ipv4, a, true).is_err(), "{}", a);
    }
    for a in BAD_V6.iter().chain(["2001:db8::2-2001:db8::1", "2001:db8::/064", "::/00"].iter()) {
        assert!(check_address(Family::Ipv6, a, true).is_err(), "{:?}", a);
    }
}

/// A host list with a blank or a newline in it is refused, as the other
/// commands refuse such an address.
#[test]
fn host_lists_with_blanks_are_refused() {
    let i = permissive(Family::Ipv4, false);
    for c in ["add", "delete"] {
        for args in [["eth1:1.2.3.4 ", "loc"], ["eth1: 1.2.3.4", "loc"], ["eth1:1.2.3.4\n", "loc"], ["dmz", "1.2.3.4 "], ["dmz", "1.2.3.4\n"]] {
            let r = i.run(c, &args);
            assert!(r.status != 0 && nothing_changed(&r), "{} {:?}: {:?} {:?}", c, args, r.stderr, r.log);
            assert!(r.stderr.last().is_some_and(|e| e.contains("Invalid host list") && e.contains("white space") && !e.contains('\n')), "{} {:?}: {:?}", c, args, r.stderr);
        }
        let r = i.run(c, &["dmz", "1.2.3.4\n"]);
        assert!(r.stderr.last().is_some_and(|e| e.contains("\"1.2.3.4\\n\"")), "{}: {:?}", c, r.stderr);
    }
}

/// `add <set>` and `delete <set>` with an empty host list is an error, as
/// a missing argument is, and so is `<interface>:<hosts>` without a zone.
#[test]
fn empty_host_list_is_refused() {
    let i = permissive(Family::Ipv4, false);
    for c in ["add", "delete"] {
        for args in [["dmz", ""], ["dmz", ","], ["eth1:,", "loc"]] {
            let r = i.run(c, &args);
            assert_ne!(r.status, 0, "{} {:?}: {:?}", c, args, r.stdout);
            assert!(nothing_changed(&r) && r.stderr.last().is_some_and(|e| e.contains("Missing host list")), "{} {:?}: {:?} {:?}", c, args, r.stderr, r.log);
        }
        let r = i.run(c, &["eth1:1.2.3.4"]);
        assert!(r.status != 0 && nothing_changed(&r) && r.stderr.last().is_some_and(|e| e.contains("Missing zone")), "{}: {:?} {:?}", c, r.stderr, r.log);
    }
}

/// IPv6 `add <interface>|<IPv4 host> <zone>` names the host it refuses.
#[test]
fn ipv6_host_list_error_names_the_host() {
    let i = permissive(Family::Ipv6, false);
    for c in ["add", "delete"] {
        let r = i.run(c, &["eth1|192.0.2.1", "loc"]);
        assert!(r.stderr.last().is_some_and(|e| e.contains("192.0.2.1 is not an IPv6 address")), "{}: {:?}", c, r.stderr);
        assert!(r.status != 0 && nothing_changed(&r), "{}: {:?}", c, r.log);
    }
}

/// A prefix length with a leading zero: iptables and nft read `/010` as
/// octal (8), so it never reaches them as written; it is refused, or
/// passed on in plain decimal.
#[test]
fn prefix_lengths_with_a_leading_zero() {
    for (family, net, canonical) in [(Family::Ipv4, "10.0.0.0/010", "10.0.0.0/10"), (Family::Ipv6, "2001:db8::/064", "2001:db8::/64")] {
        for nftables in [false, true] {
            let i = permissive(family, nftables);
            for (c, template) in address_commands(family) {
                let args: Vec<String> = template.iter().map(|a| a.replace('X', net)).collect();
                let argv: Vec<&str> = args.iter().map(String::as_str).collect();
                let r = i.run(c, &argv);
                let as_written = r.log.iter().any(|l| l.contains(net));
                assert!(!as_written && (r.status != 0 || r.log.iter().any(|l| l.contains(canonical)) || nothing_changed(&r)), "{} {} (nftables: {}) {:?}: {:?} {:?}", family, c, nftables, argv, r.stderr, r.log);
                assert!(r.stderr.last().is_some_and(|e| e.contains(net) && e.contains("leading zero")), "{} {} {:?}: {:?}", family, c, argv, r.stderr);
            }
        }
    }
}
