// SPDX-License-Identifier: GPL-2.0-or-later
//! Command sequences of the kernel tests (`make test-kernel`,
//! `cli_sequences_*` in tests/kernel.rs): the lifecycle commands, `try`
//! and `safe-*`, the reporting commands and the dynamic commands, run
//! through the CLI with BACKEND=iptables on five configurations, each
//! sequence in its own `unshare -rnm` namespace with dummy links and
//! private tmpfs mounts.
//!
//! After every step the transcript records the exit status, the
//! normalised standard output (reporting steps) and standard error
//! (dynamic steps), and, where it changed since the step before, the
//! kernel state (iptables-save and ip6tables-save, `ip rule`, the routes
//! of all tables, tc qdiscs, classes and filters, IP forwarding) and the
//! VARDIR files. The transcript of each configuration and sequence must
//! equal `tests/golden-kernel/<configuration>/<sequence>.txt`;
//! `SW_GOLDEN_UPDATE=1` rewrites it (review every changed line).
//!
//! The expected transcripts are what the tools of the test machine show:
//! iptables-save, ip and tc of another version may list the same state in
//! another form. Paths, dates, counters, the host name, the product
//! version, loaded modules and the probed capability values are replaced
//! with placeholders.
//!
//! The host firewall, routing and tc are never touched: everything that
//! changes kernel state runs inside the namespace. Every step runs under
//! timeout(1) (`SW_SEQUENCE_STEP_TIMEOUT` seconds, default 60) and is
//! recorded as a timeout; all the sequences of a configuration share
//! `SW_SEQUENCE_CASE_TIMEOUT` (default 1800 s), after which the driver's
//! process group is killed. The namespaces resolve names from files only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::cases::{self, cases_dir, root};

/// Seconds each step of a sequence may take.
fn step_timeout() -> u64 {
    std::env::var("SW_SEQUENCE_STEP_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(60)
}

/// Seconds all the sequences of one configuration may take together.
fn case_timeout() -> Duration {
    Duration::from_secs(std::env::var("SW_SEQUENCE_CASE_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(1800))
}

/// Run `unshare -rnm sh <script>` in its own process group, with standard
/// output and error in a file next to the script. Past `deadline` the
/// whole group is killed and an error returned. Returns the standard error.
pub fn run_driver(script: &Path, deadline: Instant) -> Result<String, String> {
    use std::os::unix::process::CommandExt;
    let log = script.with_extension("log");
    let err = std::fs::File::create(&log).unwrap();
    let mut child = Command::new("unshare")
        .args(["-rnm", "sh"])
        .arg(script)
        .env_clear()
        .envs(cases::test_environment(&[]))
        .stdin(std::process::Stdio::null())
        .stdout(err.try_clone().unwrap())
        .stderr(err)
        .process_group(0)
        .spawn()
        .unwrap();
    let pgid = child.id() as libc::pid_t;
    loop {
        match child.try_wait().unwrap() {
            Some(st) => {
                let text = read(&log);
                return if st.success() { Ok(text) } else { Err(format!("the driver exited with {}:\n{}", st, text)) };
            }
            None if Instant::now() >= deadline => {
                // SAFETY: kill(2) on the process group created above
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
                let _ = child.wait();
                return Err(format!("the case timeout ({} s) expired; the driver was killed", case_timeout().as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

pub fn netns_usable() -> bool {
    Command::new("unshare").args(["-rnm", "sh", "-c", "iptables-save >/dev/null 2>&1 && ip link add d0 type dummy && mount -t tmpfs tmpfs /run"]).status().map(|s| s.success()).unwrap_or(false)
}

pub fn have(tool: &str) -> bool {
    Command::new("sh").args(["-c", &format!("PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin command -v {} >/dev/null", tool)]).status().map(|s| s.success()).unwrap_or(false)
}

/// The capabilities of the family (4 or 6), probed once by the CLI in a
/// namespace and written into each configuration of that family.
fn capabilities(family: u32) -> &'static str {
    static CAPS: OnceLock<(String, String)> = OnceLock::new();
    let caps = CAPS.get_or_init(|| {
        let probe = |family: u32| -> String {
            // with the configuration of the two-interfaces sample, BACKEND=iptables
            let tmp = tempfile::tempdir().unwrap();
            let cfg = tmp.path().join("cfg");
            let case = if family == 4 { "v4-two-interfaces" } else { "v6-two-interfaces" };
            cases::copy_config(&cases_dir().join(case).join("config"), &cfg);
            let _ = std::fs::remove_file(cfg.join("capabilities"));
            let rc = tmp.path().join("rc");
            std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", tmp.path().display())).unwrap();
            let script = format!(
                "mount -t tmpfs tmpfs /var/log && {} -{} --rc={} --share-dir={} -c {} show -f capabilities",
                env!("CARGO_BIN_EXE_shorewallng"),
                family,
                rc.display(),
                root().join("share").display(),
                cfg.display()
            );
            let out = Command::new("timeout").args(["-k", "5", "300", "unshare", "-rnm", "sh", "-c", &script]).env_clear().envs(cases::test_environment(&[])).output().unwrap();
            assert!(out.status.success(), "show -f capabilities failed:\n{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        (probe(4), probe(6))
    });
    if family == 4 {
        &caps.0
    } else {
        &caps.1
    }
}

/// A configuration and the network it runs on.
pub struct Case {
    pub name: &'static str,
    family: u32,
    /// Configuration files (shorewallng[6].conf and the others).
    files: BTreeMap<String, String>,
    /// Shell commands that build the network in the namespace.
    network: &'static str,
    /// An optional interface for enable/disable/reenable.
    optional: Option<&'static str>,
}

const NET4: &str = "ip link add eth0 address 02:00:00:00:00:00 type dummy; ip link add eth1 address 02:00:00:00:00:01 type dummy; \
    ip addr add 10.1.0.2/24 dev eth0; ip addr add 192.168.1.1/24 dev eth1; ip link set eth0 up; ip link set eth1 up; \
    ip route add default via 10.1.0.1 dev eth0";
const NET6: &str = "ip link add eth0 address 02:00:00:00:00:00 type dummy; ip link add eth1 address 02:00:00:00:00:01 type dummy; \
    ip addr add 2001:db8:1::2/64 dev eth0 nodad; ip addr add 2001:db8:2::1/64 dev eth1 nodad; ip link set eth0 up; ip link set eth1 up; \
    ip -6 route add default via 2001:db8:1::1 dev eth0";
const NET4_PROVIDERS_TC: &str = "for i in 0 1 2; do ip link add eth$i address 02:00:00:00:00:0$i type dummy; done; \
    ip addr add 10.1.0.2/24 dev eth0; ip addr add 10.2.0.2/24 dev eth1; ip addr add 192.168.1.1/24 dev eth2; \
    for i in 0 1 2; do ip link set eth$i up; done";
const NET4_PROVIDERS: &str = "for i in 0 1 2 3 4; do ip link add eth$i address 02:00:00:00:00:0$i type dummy; done; \
    ip addr add 206.124.146.1/24 dev eth0; ip addr add 10.2.0.2/24 dev eth1; ip addr add 192.168.1.1/24 dev eth2; \
    ip addr add 192.168.2.1/24 dev eth3; ip addr add 172.20.1.1/24 dev eth4; \
    for i in 0 1 2 3 4; do ip link set eth$i up; done; \
    ip route add default via 206.124.146.254 dev eth0; ip route add default via 10.2.0.1 dev eth1 metric 10";
// USE_RT_NAMES=Yes: the provider names must be in (the namespace's private
// copy of) rt_tables
const NET6_PROVIDERS: &str = "printf '1 ISP1\\n2 ISP2\\n3 ISP3\\n250 balance\\n' >> /etc/iproute2/rt_tables; \
    for i in 0 1 2 3; do ip link add eth$i address 02:00:00:00:00:0$i type dummy; done; \
    ip addr add 2001:db8:1::2/64 dev eth0 nodad; ip addr add 2001:db8:2::2/64 dev eth3 nodad; \
    ip addr add 2001:db8:3::2/64 dev eth1 nodad; ip addr add 2001:db8:10::1/64 dev eth2 nodad; \
    for i in 0 1 2 3; do ip link set eth$i up; done; \
    ip -6 route add default via 2001:db8:1::1 dev eth0";

fn case_files(case: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for e in std::fs::read_dir(cases_dir().join(case).join("config")).unwrap() {
        let e = e.unwrap();
        let n = e.file_name().to_string_lossy().into_owned();
        if n != "capabilities" && n != "README.txt" {
            m.insert(n, std::fs::read_to_string(e.path()).unwrap());
        }
    }
    m
}

/// The five configurations.
pub fn cases() -> Vec<Case> {
    let mut v = Vec::new();
    // the two-interfaces samples
    for (name, family, network) in [("v4-two-interfaces", 4, NET4), ("v6-two-interfaces", 6, NET6)] {
        v.push(Case { name, family, files: case_files(name), network, optional: None });
    }
    // providers and traffic shaping
    {
        let mut files = BTreeMap::new();
        for f in ["zones", "policy", "rules"] {
            files.insert(f.to_string(), std::fs::read_to_string(cases_dir().join("v4-tc-script/config").join(f)).unwrap());
        }
        let conf = std::fs::read_to_string(cases_dir().join("v4-tc-htb/config/shorewallng.conf")).unwrap();
        let conf = conf.replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No").replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=");
        files.insert("shorewallng.conf".into(), conf);
        for (n, t) in [
            ("interfaces", "?FORMAT 2\nnet eth0 -\nnet eth1 -\nloc eth2 routeback\n"),
            ("providers", "ISP1 1 1 - eth0 10.1.0.1 track,balance\nISP2 2 2 - eth1 10.2.0.1 track,balance=2,optional\n"),
            ("rtrules", "192.168.1.0/24 - ISP1 1000\n"),
            ("routes", "ISP2 10.20.0.0/16 10.2.0.254\n"),
            ("tcdevices", "eth2 - 100mbit\n"),
            ("tcclasses", "eth2:10 1 50mbit full 1 default\neth2:20 2 10mbit 20mbit 2 tcp-ack\n"),
            ("tcfilters", "eth2:20 - - tcp 22\n"),
            ("snat", "MASQUERADE 192.168.1.0/24 eth0\nMASQUERADE 192.168.1.0/24 eth1\n"),
        ] {
            files.insert(n.into(), t.into());
        }
        v.push(Case { name: "v4-providers-tc", family: 4, files, network: NET4_PROVIDERS_TC, optional: Some("eth1") });
    }
    // the multi-ISP feature case
    v.push(Case { name: "v4-providers", family: 4, files: case_files("v4-providers"), network: NET4_PROVIDERS, optional: Some("eth4") });
    // IPv6 providers and traffic shaping, without the rtrules line with an
    // interface:network SOURCE (tests/kernel.rs
    // start_stop_v6_rtrules_interface_network covers it)
    {
        let mut files = case_files("v6-providers");
        let rt: String = files["rtrules"].lines().filter(|l| !l.starts_with("eth2:[")).map(|l| format!("{}\n", l)).collect();
        files.insert("rtrules".into(), rt);
        // Two providers through one interface (`eth0:<address>`) need the
        // realm match, which ip6tables does not have: here ISP2 gets an
        // interface of its own
        let pv = files["providers"].replace("eth0:2001:db8:1::1", "eth0").replace("eth0:2001:db8:2::1", "eth3");
        files.insert("providers".into(), pv);
        let sn = files["snat"].replace("eth0(ISP1)", "eth0").replace("eth0(ISP2)", "eth3");
        files.insert("snat".into(), sn);
        let it = files["interfaces"].replace("loc\teth2\t", "net\teth3\t\ttcpflags,forward=1\nloc\teth2\t");
        files.insert("interfaces".into(), it);
        v.push(Case { name: "v6-providers", family: 6, files, network: NET6_PROVIDERS, optional: Some("eth1") });
    }
    v
}

/// One command of a sequence: a shell fragment that sees `$CLI` (the
/// command), `$CFG` (the configuration directory), `$CONF` (the .conf
/// file), `$TRY` (a second configuration directory), `$VARDIR`.
pub struct Step {
    pub label: String,
    pub cmd: String,
    /// Record the normalised standard output (the reporting commands).
    stdout: bool,
    /// Record the normalised standard error (the dynamic commands).
    stderr: bool,
}

fn same(label: &str, cmd: &str) -> Step {
    Step { label: label.into(), cmd: cmd.into(), stdout: false, stderr: false }
}

/// A reporting step: standard output recorded.
fn rep(cmd: &str) -> Step {
    Step { label: cmd.replace("$CLI ", ""), cmd: cmd.into(), stdout: true, stderr: false }
}

fn rep_named(label: &str, cmd: &str) -> Step {
    Step { label: label.into(), cmd: cmd.into(), stdout: true, stderr: false }
}

/// The lifecycle sequence every configuration runs.
pub fn lifecycle_steps(case: &Case, notes: &mut Vec<String>) -> Vec<Step> {
    let mut s = vec![
        same("status before start", "$CLI status"),
        same("stop before start", "$CLI stop"),
        same("start", "$CLI start"),
        same("status -i", "$CLI status -i"),
        same("start when running", "$CLI start"),
        same("reload", "$CLI reload"),
        same("restart", "$CLI restart"),
        same("restart -f", "$CLI restart -f"),
        same("reload -C", "$CLI reload -C"),
        same("restart -c (compile)", "$CLI restart -c"),
        same("reset", "$CLI reset"),
        same("reset filter chains", "$CLI reset INPUT nat:PREROUTING"),
        same("save", "$CLI save"),
        same("save -C keep", "$CLI save -C keep"),
        same("stop", "$CLI stop"),
        same("status when stopped", "$CLI status"),
        same("restore", "$CLI restore"),
        same("clear", "$CLI clear"),
        same("status when clear", "$CLI status"),
        same("restore -C keep", "$CLI restore -C keep"),
        same("forget keep", "$CLI forget keep"),
        same("restore keep (forgotten)", "$CLI restore keep"),
        same("run", "$CLI run echo hello"),
        same("call", "$CLI call info_command"),
        same("savesets", "$CLI savesets"),
        same("restart without the lock", "$CLI -N restart"),
        rep_named("restart without the lock (--nolock)", "$CLI --nolock restart"),
        rep_named("restart at VERBOSITY 0 (--verbosity=0)", "$CLI --verbosity=0 restart"),
        rep_named("status at VERBOSITY -1 (--verbosity=-1)", "$CLI --verbosity=-1 status"),
        same("start -f when running", "$CLI start -f"),
        same("stop", "$CLI stop"),
        same("start -f (AUTOMAKE, up to date)", "$CLI start -f"),
        same("touch the configuration, then restart (recompile)", "sleep 1; touch $CFG/rules; $CLI restart"),
        same("forget", "$CLI forget"),
        // STARTUP_ENABLED is a removed option: start fails, save and
        // restore only warn
        same("STARTUP_ENABLED=No: start refused", "$CLI stop >/dev/null; echo STARTUP_ENABLED=No >> $CONF; $CLI start; st=$?; sed -i '/^STARTUP_ENABLED=/d' $CONF; exit $st"),
        same("STARTUP_ENABLED=No: restore still works", "echo STARTUP_ENABLED=No >> $CONF; $CLI save >/dev/null 2>&1; $CLI restore; st=$?; sed -i '/^STARTUP_ENABLED=/d' $CONF; exit $st"),
        same("start with a directory", "$CLI stop >/dev/null; $CLI start $TRY"),
        same("restart with a directory", "$CLI restart $CFG"),
        same("bad option", "$CLI restart -z"),
        same("too many arguments", "$CLI stop now"),
    ];
    if let Some(i) = case.optional {
        s.push(same("disable", &format!("$CLI disable {}", i)));
        s.push(same("status -i after disable", "$CLI status -i"));
        s.push(same("enable", &format!("$CLI enable {}", i)));
        s.push(same("reenable", &format!("$CLI reenable {}", i)));
        s.push(same("status -i after enable", "$CLI status -i"));
    } else {
        s.push(same("enable (not optional)", "$CLI enable eth1"));
    }
    if have("conntrack") {
        s.push(same("restart -p", "$CLI restart -p"));
        s.push(same("restore -p", "$CLI restore -p"));
    } else {
        notes.push(format!("{}: conntrack is not installed; skipping restart -p and restore -p (purge)", case.name));
    }
    if case.family == 4 {
        if have("arptables") {
            s.push(same(
                "save with SAVE_ARPTABLES=Yes",
                "sed -i 's/^SAVE_ARPTABLES=.*/SAVE_ARPTABLES=Yes/' $CONF; grep -q '^SAVE_ARPTABLES=' $CONF || echo SAVE_ARPTABLES=Yes >> $CONF; arptables -A INPUT -s 10.9.9.9 -j DROP 2>/dev/null; $CLI save; st=$?; sed -i 's/^SAVE_ARPTABLES=.*/SAVE_ARPTABLES=No/' $CONF; exit $st",
            ));
        } else {
            notes.push(format!("{}: arptables is not installed; skipping SAVE_ARPTABLES", case.name));
        }
    }
    if have("ipset") {
        s.push(same(
            "save with SAVE_IPSETS=Yes",
            "sed -i 's/^SAVE_IPSETS=.*/SAVE_IPSETS=Yes/' $CONF; $CLI save; st=$?; sed -i 's/^SAVE_IPSETS=.*/SAVE_IPSETS=No/' $CONF; exit $st",
        ));
    } else {
        notes.push(format!("{}: ipset is not installed; skipping SAVE_IPSETS", case.name));
    }
    s.push(same("stop at the end", "$CLI stop"));
    s
}

/// try and safe-*: the confirm path and the timeout path, driven by the
/// test hooks of debug builds, and once by a real one-second timeout.
pub fn try_safe_steps() -> Vec<Step> {
    vec![
        same("try without timeout (starts)", "$CLI try $TRY"),
        same("clear", "$CLI clear"),
        same("try with timeout (starts, then clears)", "$CLI try $TRY 1s"),
        same("start", "$CLI start"),
        same("try with timeout (reloads, then restores)", "$CLI try $TRY 1s"),
        same("try without timeout (reloads)", "$CLI try $TRY"),
        same("restart -c", "$CLI restart -c"),
        same("safe-restart, confirmed", "SHOREWALLNG_TEST_ANSWER=y $CLI safe-restart"),
        same("safe-reload of the try directory, timed out", "SHOREWALLNG_TEST_CLOCK=instant $CLI safe-reload -t 1s $TRY"),
        same("safe-restart of the try directory, real timeout", "sleep 3 | $CLI safe-restart -t 1s $TRY"),
        same("safe-start when running", "SHOREWALLNG_TEST_ANSWER=y $CLI safe-start"),
        same("clear", "$CLI clear"),
        same("safe-start, confirmed", "SHOREWALLNG_TEST_ANSWER=y $CLI safe-start"),
        same("clear", "$CLI clear"),
        same("safe-start, timed out", "SHOREWALLNG_TEST_CLOCK=instant $CLI safe-start -t 1s"),
        same("safe-restart when stopped, refused", "SHOREWALLNG_TEST_ANSWER=n $CLI safe-restart"),
        same("safe-start, bad timeout", "$CLI safe-start -t 10"),
        same("try, missing directory", "$CLI try"),
        same("stop at the end", "$CLI stop"),
    ]
}

/// The reporting commands, after `start`: every show sub-form, dump, hits
/// and logwatch, reading a synthetic log (`/var/log/messages`), which the
/// CLI finds by itself (no journal and no logread run in the namespace).
pub fn report_steps(case: &Case, notes: &mut Vec<String>) -> Vec<Step> {
    let v4 = case.family == 4;
    let (ipt, lo) = if v4 { ("iptables", "127.0.0.1") } else { ("ip6tables", "::1") };
    let mut s = vec![
        same("start", "$CLI start"),
        rep("$CLI show"),
        rep("$CLI show filter"),
        rep("$CLI -x show nat"),
        rep("$CLI show mangle"),
        rep("$CLI show raw"),
        rep("$CLI show tos"),
        rep("$CLI show -t mangle tos"),
        rep("$CLI show -t nat tos"),
        rep("$CLI show -b filter"),
        rep("$CLI show -t nat filter"),
        rep("$CLI show INPUT OUTPUT"),
        rep("$CLI show -l INPUT"),
        rep("$CLI show -x -t nat PREROUTING"),
        rep("$CLI show nosuchchain"),
        rep("$CLI show -t filter chain INPUT"),
        rep("$CLI show chain INPUT OUTPUT"),
        rep("$CLI show dynamic"),
        rep("$CLI show zones"),
        rep("$CLI show zones extra"),
        rep("$CLI show policies"),
        rep("$CLI show marks"),
        rep("$CLI show opens"),
        rep("$CLI show -b opens"),
        rep("$CLI show bl"),
        rep("$CLI show blacklists"),
        rep("$CLI show ip"),
        rep("$CLI show routing"),
        rep("$CLI show -c routing"),
        rep("$CLI show ipsec"),
        rep("$CLI show nfacct"),
        rep("$CLI show ipa"),
        rep("$CLI show tc"),
        rep("$CLI show tc eth0"),
        rep("$CLI show classifiers"),
        rep("$CLI show filters"),
        rep("$CLI show actions"),
        rep("$CLI show action Established"),
        rep("$CLI show action NoSuchAction"),
        rep(if v4 { "$CLI show macro FTP" } else { "$CLI show macro Ping" }),
        rep("$CLI show macro NoSuchMacro"),
        rep("$CLI show macros"),
        rep("$CLI show capabilities"),
        rep("$CLI show vardir"),
        rep("$CLI show log"),
        rep("$CLI show -m log"),
        rep("$CLI show -v log"),
        rep("$CLI show log 203.0.113"),
        same("a recent list with an entry", &format!("{} -I INPUT -i lo -m recent --name TESTEV --set; ping -{} -c 1 -W 1 {} >/dev/null 2>&1; true", ipt, case.family, lo)),
        rep("$CLI show events"),
        rep("$CLI show event TESTEV"),
        rep("$CLI show event NOSUCH"),
        rep("$CLI show event"),
        same("save", "$CLI save"),
        rep("$CLI show saves"),
        rep("$CLI dump"),
        rep("$CLI dump -x -l"),
        rep("$CLI -x dump -m"),
        rep("$CLI hits"),
        rep("$CLI hits -t"),
        rep_named("logwatch (first screen)", "SHOREWALLNG_TEST_ITERATIONS=1 SHOREWALLNG_TEST_CLOCK=instant $CLI logwatch 5"),
        rep_named("logwatch with a negative interval (first screen)", "SHOREWALLNG_TEST_ITERATIONS=1 SHOREWALLNG_TEST_CLOCK=instant $CLI logwatch -- -30"),
        rep("$CLI show -z"),
        rep("$CLI show -t bogus nat"),
        rep("$CLI dump extra"),
        rep("$CLI hits -z"),
    ];
    if have("arptables") {
        s.push(rep("$CLI show arptables"));
    } else {
        notes.push(format!("{}: arptables is not installed; skipping show arptables", case.name));
    }
    if v4 || have("conntrack") {
        s.push(rep("$CLI show connections"));
    } else {
        notes.push(format!("{}: conntrack is not installed; skipping show connections (IPv6)", case.name));
    }
    s.push(same("stop", "$CLI stop"));
    s.push(rep("$CLI show"));
    s.push(rep("$CLI show bl"));
    s.push(rep("$CLI dump"));
    s
}

/// A dynamic-command step: standard output and standard error recorded.
fn dy(cmd: &str) -> Step {
    Step { label: cmd.replace("$CLI ", ""), cmd: cmd.into(), stdout: true, stderr: true }
}

/// A dynamic-command step run with DYNAMIC_BLACKLIST temporarily set to
/// `value` (the commands read it from the configuration; nothing is
/// recompiled).
fn dy_dbl(value: &str, cmd: &str) -> Step {
    let c = format!("sed -i 's/^DYNAMIC_BLACKLIST=.*/DYNAMIC_BLACKLIST={value}/' $CONF; {cmd}; st=$?; sed -i 's/^DYNAMIC_BLACKLIST=.*/DYNAMIC_BLACKLIST=Yes/' $CONF; exit $st");
    Step { label: format!("[DYNAMIC_BLACKLIST={}] {}", value, cmd.replace("$CLI ", "")), cmd: c, stdout: true, stderr: true }
}

/// The dynamic commands: drop, logdrop, reject, logreject, allow and
/// blacklist with DYNAMIC_BLACKLIST in its chain form, open and close,
/// iptrace and noiptrace, before and after start, across restart,
/// save/restore and reload, with DYNAMIC_BLACKLIST=No, and the errors of
/// the ipset forms when ipset (or conntrack) is not installed.
pub fn dynamic_steps(case: &Case, notes: &mut Vec<String>) -> Vec<Step> {
    let v4 = case.family == 4;
    // blacklisted sources, a destination, ranges, a bad address, the LAN
    // and the firewall's address
    let (a, dst, range, drange, bad, lan, fw, icmp) = if v4 {
        (["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6"], "198.51.100.1", "203.0.113.10-203.0.113.20", "198.51.100.10-198.51.100.12", "999.1.1.1", "192.168.1.0/24", "10.1.0.2", "8")
    } else {
        (["2001:db8:9::1", "2001:db8:9::2", "2001:db8:9::3", "2001:db8:9::4", "2001:db8:9::5", "2001:db8:9::6"], "2001:db8:8::1", "2001:db8:9::10-2001:db8:9::20", "2001:db8:8::10-2001:db8:8::12", "2001:db8:::1", "2001:db8:2::/64", "2001:db8:1::2", "128")
    };
    let f = |t: &str| -> String {
        let mut t = t.replace("A1", a[0]).replace("A2", a[1]).replace("A3", a[2]).replace("A4", a[3]).replace("A5", a[4]).replace("A6", a[5]);
        t = t.replace("DRANGE", drange).replace("RANGE", range).replace("DST", dst).replace("BAD", bad).replace("LAN", lan).replace("FW", fw).replace("ICMP", icmp);
        t
    };
    let d = |t: &str| dy(&f(t));
    let mut s = vec![
        // before start
        d("$CLI drop A1"),
        d("$CLI reject A1"),
        d("$CLI allow A1"),
        d("$CLI open all all"),
        d("$CLI close 1"),
        d("$CLI iptrace -s A1"),
        same("start", "$CLI start"),
        // the chain form of DYNAMIC_BLACKLIST
        d("$CLI drop A1 A2"),
        d("$CLI logdrop A3"),
        d("$CLI reject A4"),
        d("$CLI logreject A5"),
        d("$CLI drop to DST"),
        d("$CLI drop from RANGE"),
        d("$CLI reject to DRANGE"),
        d("$CLI logdrop A4"),
        d("$CLI drop A2 BAD A6"),
        d("$CLI drop"),
        d("$CLI logreject"),
        d("$CLI drop from"),
        d("$CLI show bl"),
        d("$CLI show dynamic"),
        d("$CLI allow A1 A1"),
        d("$CLI allow to DST from RANGE"),
        d("$CLI allow A6"),
        d("$CLI allow"),
        d("$CLI -q allow A2"),
        d("$CLI drop A2"),
        d("$CLI blacklist A6"),
        d("$CLI blacklist"),
        d("$CLI blacklist! A6"),
        // open and close
        d("$CLI open all all"),
        d("$CLI open LAN all tcp 22"),
        d("$CLI open all FW udp 53,123"),
        d("$CLI open all all icmp ICMP"),
        d("$CLI open all all icmp ICMP,0"),
        d("$CLI open all all tcp ssh"),
        d("$CLI open LAN FW 17 domain"),
        d("$CLI open all all tcp 22,"),
        d("$CLI open all all tcp 99999"),
        d("$CLI show opens"),
        d("$CLI show -b opens"),
        d("$CLI close LAN all tcp 22"),
        d("$CLI close LAN all tcp 22"),
        d("$CLI close 1"),
        d("$CLI close 99"),
        d("$CLI close 0"),
        d("$CLI close x"),
        d("$CLI open all"),
        d("$CLI close"),
        d("$CLI open a b c d e"),
        d("$CLI show opens"),
        // TRACE in the raw table
        d("$CLI iptrace -s A1"),
        d("$CLI iptrace -p tcp --dport 22"),
        d("$CLI noiptrace -s A1"),
        d("$CLI noiptrace -s A1"),
        d("$CLI noiptrace -p tcp --dport 22"),
        d("$CLI iptrace --bogus"),
        // the dynamic chain across restart, save/restore and reload
        same("restart", "$CLI restart"),
        d("$CLI show bl"),
        d("$CLI show opens"),
        same("save", "$CLI save"),
        same("stop", "$CLI stop"),
        same("restore", "$CLI restore"),
        d("$CLI show bl"),
        d("$CLI show opens"),
        same("reload", "$CLI reload"),
        d("$CLI show bl"),
        d("$CLI close 1"),
        d("$CLI -N drop A3"),
        d("$CLI -t allow A3"),
        // DYNAMIC_BLACKLIST settings the commands read from the configuration
        dy_dbl("bogus", &f("$CLI drop A1")),
        dy_dbl("bogus", &f("$CLI logreject A1")),
        dy_dbl("ipset:1blk", &f("$CLI allow A1")),
        dy_dbl("ipset-only,timeout=60", "$CLI blacklist"),
    ];
    if have("ipset") {
        notes.push(format!("{}: ipset is installed, but the ipset forms are only covered by unit tests", case.name));
    } else {
        notes.push(format!("{}: ipset is not installed; the ipset forms (blacklist, allow, add, delete) are only covered up to the missing-tool error", case.name));
        s.push(dy_dbl("ipset-only,timeout=60", &f("$CLI blacklist A1")));
        s.push(dy_dbl("ipset,timeout=60", &f("$CLI allow A1")));
        s.push(dy_dbl("ipset", &f("$CLI blacklist! A1")));
        if v4 {
            s.push(d("$CLI add eth1:192.168.1.5 loc"));
            s.push(d("$CLI delete eth1:192.168.1.5,192.168.1.6 loc"));
            s.push(d("$CLI add dynset 192.168.1.5"));
        } else {
            s.push(d("$CLI add 'eth1|2001:db8:2::5' loc"));
            s.push(d("$CLI delete 'eth1|2001:db8:2::5' loc"));
        }
    }
    if have("conntrack") {
        notes.push(format!("{}: conntrack is installed; the disconnect option is only covered by unit tests", case.name));
    } else {
        s.push(dy_dbl("ipset,disconnect,timeout=60", &f("$CLI blacklist A1")));
    }
    s.extend([
        // DYNAMIC_BLACKLIST=No: no dynamic chain
        same("DYNAMIC_BLACKLIST=No, restart", "sed -i 's/^DYNAMIC_BLACKLIST=.*/DYNAMIC_BLACKLIST=No/' $CONF; $CLI restart"),
        d("$CLI drop A1"),
        d("$CLI logdrop A1"),
        d("$CLI reject A1"),
        d("$CLI logreject A1"),
        d("$CLI allow A1"),
        d("$CLI open all all"),
        d("$CLI close 1"),
        d("$CLI close all all"),
        d("$CLI blacklist A1"),
        d("$CLI show bl"),
        same("DYNAMIC_BLACKLIST=Yes, restart", "sed -i 's/^DYNAMIC_BLACKLIST=.*/DYNAMIC_BLACKLIST=Yes/' $CONF; $CLI restart"),
        // stopped
        same("stop", "$CLI stop"),
        d("$CLI drop A1"),
        d("$CLI allow A1"),
        d("$CLI open all all"),
        d("$CLI noiptrace -s A1"),
        d("$CLI add eth1:10.0.0.1 loc"),
        d("$CLI show bl"),
    ]);
    s
}

/// Where one run keeps its files.
struct Side {
    out: PathBuf,
    cli: String,
    cfg: PathBuf,
    conf: PathBuf,
    try_dir: PathBuf,
    vardir: PathBuf,
    /// Commands that set up the run's mounts.
    mounts: String,
}

fn write_config(dir: &Path, files: &BTreeMap<String, String>, caps: &str, extra_rule: bool) {
    std::fs::create_dir_all(dir).unwrap();
    for (n, t) in files {
        let text = t.clone();
        let text = if extra_rule && n == "rules" { format!("{}ACCEPT\tnet\t$FW\ttcp\t2222\n", text) } else { text };
        std::fs::write(dir.join(n), text).unwrap();
    }
    std::fs::write(dir.join("capabilities"), caps).unwrap();
    // as the packages install it: the CLI warns about a configuration
    // directory (or file) that group or others can write
    use std::os::unix::fs::PermissionsExt;
    for e in std::fs::read_dir(dir).unwrap() {
        std::fs::set_permissions(e.unwrap().path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// The driver script: build the namespace, run every step and dump the
/// state after it.
fn driver(case: &Case, side: &Side, steps: &[Step]) -> String {
    let q = |p: &Path| format!("'{}'", p.display());
    let mut s = format!(
        "set -u\nexport LC_ALL=C\nOUT={out}\nCLI=\"{cli}\"\nCFG={cfg}\nCONF={conf}\nTRY={try_}\nVARDIR={vardir}\n\
         mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; ip link set lo up\n\
         # the namespace's own sysfs: /sys/class/net lists its links only\n\
         mount -t sysfs sysfs /sys\n\
         # the stand-in logger: nothing goes to the host's system log\n\
         {stub}\n\
         [ -f {log} ] && cp {log} /var/log/messages\n\
         # a private, writable /etc/iproute2 (USE_RT_NAMES writes rt_tables)\n\
         rt=$(mktemp -d); cp -r /etc/iproute2/. \"$rt\"; mount -t tmpfs tmpfs /etc/iproute2; cp -r \"$rt\"/. /etc/iproute2; rm -rf \"$rt\"\n\
         # no name service: the host's nameserver is unreachable from the\n\
         # namespace, so every reverse lookup would wait for the resolver\n\
         # timeouts; resolve from files only\n\
         printf 'hosts: files\\nnetworks: files\\n' > /run/nsswitch.conf; mount --bind /run/nsswitch.conf /etc/nsswitch.conf\n\
         printf 'nameserver 127.0.0.1\\noptions timeout:1 attempts:1\\n' > /run/resolv.conf; mount --bind /run/resolv.conf /etc/resolv.conf\n\
         # forwarding starts off, whatever the host's settings\n\
         echo 0 > /proc/sys/net/ipv4/ip_forward; echo 0 > /proc/sys/net/ipv6/conf/all/forwarding\n\
         {mounts}\n{net}\n\
         dump() {{\n\
           d=$OUT/$1; mkdir -p $d/vardir\n\
           iptables-save > $d/iptables 2>&1; ip6tables-save > $d/ip6tables 2>&1\n\
           ip -4 rule show > $d/rule4 2>&1; ip -6 rule show > $d/rule6 2>&1\n\
           ip -4 route show table all > $d/route4 2>&1; ip -6 route show table all > $d/route6 2>&1\n\
           tc qdisc show > $d/tc 2>&1; for i in $(ip -o link show | sed 's/^[0-9]*: \\([^:@]*\\).*/\\1/'); do echo \"== $i\"; tc class show dev $i; tc filter show dev $i; done >> $d/tc 2>&1\n\
           cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding > $d/forward 2>&1\n\
           [ -d $VARDIR ] && cp -a $VARDIR/. $d/vardir/ 2>/dev/null\n\
           true\n\
         }}\n",
        out = q(&side.out),
        cli = side.cli,
        cfg = q(&side.cfg),
        conf = q(&side.conf),
        try_ = q(&side.try_dir),
        vardir = q(&side.vardir),
        mounts = side.mounts,
        stub = cases::stub_logger_mounts(),
        net = case.network,
        log = q(&side.out.with_file_name("messages")),
    );
    for (i, st) in steps.iter().enumerate() {
        // each step in its own file, run under timeout(1) (which kills the
        // step's whole process group); 124 or 137 with the marker file is
        // recorded as a timeout
        let vars = format!("CLI=\"{}\"\nCFG={}\nCONF={}\nTRY={}\nVARDIR={}\n", side.cli, q(&side.cfg), q(&side.conf), q(&side.try_dir), q(&side.vardir));
        std::fs::write(side.out.join(format!("{:02}.sh", i)), format!("{}{}\n", vars, st.cmd)).unwrap();
        s.push_str(&format!(
            "timeout -k 5 {t} sh $OUT/{i:02}.sh > $OUT/{i:02}.stdout 2> $OUT/{i:02}.stderr < /dev/null; st=$?; echo $st > $OUT/{i:02}.status\n\
             case $st in 124|137) echo {t} > $OUT/{i:02}.timeout;; esac; dump {i:02}\n",
            t = step_timeout(),
            i = i
        ));
    }
    s
}

/// iptables-save output with comments and counters removed and the chains
/// of each table in a fixed order.
pub fn normalize_iptables(text: &str) -> String {
    let mut out = String::new();
    // the `*table` line, its chain declarations, its rules by chain
    type Table = (String, Vec<String>, BTreeMap<String, Vec<String>>);
    let mut table: Option<Table> = None;
    let flush = |t: &mut Option<Table>, out: &mut String| {
        if let Some((name, mut chains, rules)) = t.take() {
            chains.sort();
            out.push_str(&name);
            out.push('\n');
            for c in &chains {
                out.push_str(c);
                out.push('\n');
            }
            for r in rules.values() {
                for l in r {
                    out.push_str(l);
                    out.push('\n');
                }
            }
        }
    };
    let mut tables: Vec<String> = Vec::new();
    for l in text.lines() {
        if l.starts_with('#') || l.trim().is_empty() {
            continue;
        }
        let l = strip_counters(l);
        let l = l.as_str();
        if l.starts_with('*') {
            let mut o = String::new();
            flush(&mut table, &mut o);
            if !o.is_empty() {
                tables.push(o);
            }
            table = Some((l.to_string(), Vec::new(), BTreeMap::new()));
        } else if let Some(c) = l.strip_prefix(':') {
            let name = c.split_whitespace().next().unwrap_or("");
            // the two chains named after the script's SHA1 digest
            let name = if name.starts_with("sha-lh-") || name.starts_with("sha-rh-") { &name[..7] } else { name };
            let policy = c.split_whitespace().nth(1).unwrap_or("");
            if let Some(t) = table.as_mut() {
                t.1.push(format!(":{} {}", name, policy));
            }
        } else if l.starts_with("-A ") {
            let chain = l.split_whitespace().nth(1).unwrap_or("").to_string();
            if let Some(t) = table.as_mut() {
                t.2.entry(chain).or_default().push(l.to_string());
            }
        } else if l != "COMMIT" {
            out.push_str(l);
            out.push('\n');
        }
    }
    let mut o = String::new();
    flush(&mut table, &mut o);
    if !o.is_empty() {
        tables.push(o);
    }
    tables.sort();
    out.push_str(&tables.concat());
    out
}

/// The lines only in `a` (`-`) and only in `b` (`+`), in order (an LCS diff).
pub fn diff(what: &str, a: &str, b: &str) -> String {
    format!("{} differs (- expected, + now):\n{}", what, changes(a, b))
}

/// The lines only in `a` (`- `) and only in `b` (`+ `), in order.
fn changes(a: &str, b: &str) -> String {
    let a: Vec<&str> = a.lines().collect();
    let b: Vec<&str> = b.lines().collect();
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let mut out = String::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
        } else if j < b.len() && (i == a.len() || lcs[i][j + 1] >= lcs[i + 1][j]) {
            out.push_str(&format!("+ {}\n", b[j]));
            j += 1;
        } else {
            out.push_str(&format!("- {}\n", a[i]));
            i += 1;
        }
    }
    out
}

fn strip_counters(l: &str) -> String {
    // `[packets:bytes] -A ...` with --counters
    if let Some(rest) = l.strip_prefix('[') {
        if let Some(i) = rest.find("] ") {
            return rest[i + 2..].to_string();
        }
    }
    l.to_string()
}

/// tc output without the parts that are not configuration:
/// `direct_packets_stat` counts the packets an HTB qdisc sent without
/// classifying them, and a stray packet in the namespace (an IPv6 router
/// solicitation, say) changes it between runs.
pub fn normalize_tc(text: &str) -> String {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex_lite::Regex::new(r"direct_packets_stat [0-9]+").unwrap());
    text.lines().map(|l| format!("{}\n", re.replace_all(l.trim_end(), "direct_packets_stat N"))).collect()
}

/// The run's paths as placeholders.
struct Norm {
    pairs: Vec<(String, String)>,
}

impl Norm {
    fn apply(&self, s: &str) -> String {
        let mut s = s.to_string();
        for (from, to) in &self.pairs {
            s = s.replace(from, to);
        }
        s
    }
}

/// `date` output (C or English locale) as `<date>`.
pub fn strip_dates(t: &str) -> String {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex_lite::Regex::new(r"(?:[A-Z][a-z]{2} +[0-9]{1,2} +[A-Z][a-z]{2} +[0-9]{4} +[0-9:]{8}(?: [AP]M)?(?: [A-Z]+)?)|(?:[A-Z][a-z]{2} +[A-Z][a-z]{2} +[0-9]{1,2} +[0-9:]{8}(?: [A-Z]+)? +[0-9]{4})").unwrap()
    });
    re.replace_all(t, "<date>").into_owned()
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// The recorded form of one VARDIR file, or None for a file whose text is
/// not recorded: a compiled script (executable; only its presence is
/// recorded), the date of the last start, the kernel's module directory.
fn vardir_file(name: &str, p: &Path, n: &Norm) -> Option<String> {
    if is_executable(p) || matches!(name, "restarted" | ".modulesdir") {
        return None;
    }
    let t = n.apply(&String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()));
    Some(if name == "state" {
        // `Started <date> from <dir>`, `Restored <date> from <file> <date>`, ...
        strip_dates(&t)
    } else if name.ends_with("-arptables") {
        // arptables-save's comments carry the time
        t.lines().filter(|l| !l.starts_with('#')).map(|l| format!("{}\n", l)).collect()
    } else if name.ends_with("-iptables") || name.ends_with("-ip6tables") || name.contains("tables-restore") {
        normalize_iptables(&t)
    } else {
        t
    })
}

fn listing(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// The expected transcript of `case` and `seq`.
fn expected_file(case: &Case, seq: &str) -> PathBuf {
    root().join("tests/golden-kernel").join(case.name).join(format!("{}.txt", seq.replace('/', "-")))
}

/// Run `steps` for `case` and write its transcript. Returns the
/// transcript, or an error when the driver did not finish.
fn transcript(case: &Case, seq: &str, steps: &[Step], deadline: Instant) -> Result<String, String> {
    let w = tempfile::tempdir().unwrap();
    let w = w.keep();
    let caps = capabilities(case.family);
    let product = if case.family == 4 { "shorewallng" } else { "shorewallng6" };
    // its own CONFDIR and VARLIB through --rc
    let ng = w.join("ng");
    let cfg = ng.join("etc").join(product);
    let try_dir = w.join("try");
    write_config(&cfg, &case.files, caps, false);
    write_config(&try_dir, &case.files, caps, true);
    let rc = ng.join("rc");
    std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var/lib\n", ng.display())).unwrap();
    let vardir = ng.join("var/lib").join(product);
    std::fs::create_dir_all(&vardir).unwrap();
    let side = Side {
        out: w.join("out"),
        cli: format!("{} -{} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), case.family, rc.display(), root().join("share").display()),
        cfg: cfg.clone(),
        conf: cfg.join(format!("{}.conf", product)),
        try_dir: try_dir.clone(),
        vardir: vardir.clone(),
        // the CLI refuses a VARDIR that group or others can write (a tmpfs
        // is 1777 unless told otherwise)
        mounts: format!("mount -t tmpfs -o mode=0700 tmpfs '{}'", vardir.display()),
    };
    std::fs::write(w.join("messages"), synthetic_log()).unwrap();
    std::fs::create_dir_all(&side.out).unwrap();
    let file = w.join("driver.sh");
    std::fs::write(&file, driver(case, &side, steps)).unwrap();
    if let Err(e) = run_driver(&file, deadline) {
        // name the step that was running (the first without a status)
        let running = (0..steps.len()).find(|i| !side.out.join(format!("{:02}.status", i)).exists());
        let at = running.map(|i| format!(" during step {:02} '{}'", i, steps[i].label)).unwrap_or_default();
        return Err(format!("{} [{}]: {}{}\n(outputs kept in {})", case.name, seq, e, at, w.display()));
    }
    let share = root().join("share");
    let n = Norm {
        pairs: vec![
            (cfg.display().to_string(), "<CFG>".into()),
            (try_dir.display().to_string(), "<TRY>".into()),
            (vardir.display().to_string(), "<VARDIR>".into()),
            (rc.display().to_string(), "<RC>".into()),
            (share.join("ipv6/Macros").display().to_string(), "<SHARE6>".into()),
            (share.join("ipv6").display().to_string(), "<SHARE6>".into()),
            (share.join("Macros").display().to_string(), "<SHARE>".into()),
            (share.display().to_string(), "<SHARE>".into()),
            (ng.display().to_string(), "<NG>".into()),
            (env!("CARGO_BIN_EXE_shorewallng").to_string(), "<BIN>".into()),
            (w.display().to_string(), "<W>".into()),
        ],
    };
    let mut t = String::new();
    let mut last: BTreeMap<String, String> = BTreeMap::new();
    // a block in full the first time, then as the lines removed (-) and
    // added (+) when it changes
    let mut record = |t: &mut String, what: &str, text: String| {
        match last.get(what) {
            Some(before) if *before == text => return,
            Some(before) => t.push_str(&format!("-- {} changed\n{}", what, changes(before, &text))),
            None => {
                t.push_str(&format!("-- {}\n{}", what, text));
                if !text.is_empty() && !text.ends_with('\n') {
                    t.push('\n');
                }
            }
        }
        last.insert(what.to_string(), text);
    };
    for (i, step) in steps.iter().enumerate() {
        let num = format!("{:02}", i);
        let d = side.out.join(&num);
        t.push_str(&format!("== {} {}\n", num, step.label));
        if side.out.join(format!("{}.timeout", num)).exists() {
            t.push_str(&format!("TIMEOUT after {} s\n", step_timeout()));
        }
        t.push_str(&format!("status {}\n", read(&side.out.join(format!("{}.status", num))).trim()));
        if step.stdout {
            t.push_str(&format!("-- stdout\n{}", normalize_stdout(&read(&side.out.join(format!("{}.stdout", num))), &n)));
        }
        if step.stderr {
            t.push_str(&format!("-- stderr\n{}", normalize_stderr(&read(&side.out.join(format!("{}.stderr", num))), &n)));
        }
        if !t.ends_with('\n') {
            t.push('\n');
        }
        for f in ["iptables", "ip6tables"] {
            record(&mut t, f, normalize_iptables(&read(&d.join(f))));
        }
        for f in ["rule4", "rule6", "route4", "route6", "forward"] {
            record(&mut t, f, read(&d.join(f)));
        }
        record(&mut t, "tc", normalize_tc(&read(&d.join("tc"))));
        let files = listing(&d.join("vardir"));
        let shown: Vec<String> = files.iter().map(|f| if is_executable(&d.join("vardir").join(f)) { format!("{}*", f) } else { f.clone() }).collect();
        record(&mut t, "vardir", format!("{}\n", shown.join(" ")));
        for f in &files {
            if let Some(text) = vardir_file(f, &d.join("vardir").join(f), &n) {
                record(&mut t, &format!("vardir/{}", f), text);
            }
        }
    }
    // the sequence must have done something: its first start succeeded
    if let Some(i) = steps.iter().position(|s| s.label == "start" || s.label.starts_with("try without")) {
        let st = read(&side.out.join(format!("{:02}.status", i)));
        if st.trim() != "0" {
            return Err(format!("{} [{}]: '{}' failed with status {}:\n{}\n(outputs kept in {})", case.name, seq, steps[i].label, st.trim(), read(&side.out.join(format!("{:02}.stderr", i))), w.display()));
        }
    }
    let _ = std::fs::remove_dir_all(&w);
    Ok(t)
}

/// Run `steps` for `case` and compare the transcript with the expected
/// one (or write it, with `SW_GOLDEN_UPDATE=1`). Returns the failures.
fn run_sequence(case: &Case, seq: &str, steps: &[Step], deadline: Instant) -> Vec<String> {
    let t = match transcript(case, seq, steps, deadline) {
        Ok(t) => t,
        Err(e) => return vec![e],
    };
    let file = expected_file(case, seq);
    if std::env::var("SW_GOLDEN_UPDATE").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        if read(&file) != t {
            std::fs::write(&file, &t).unwrap();
            eprintln!("{} [{}]: {} written", case.name, seq, file.display());
        }
        return Vec::new();
    }
    let expected = read(&file);
    eprintln!("{} [{}]: {} steps", case.name, seq, steps.len());
    if expected == t {
        return Vec::new();
    }
    // step by step: the steps whose part differs
    let parts = |s: &str| -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for l in s.split_inclusive('\n') {
            if l.starts_with("== ") || v.is_empty() {
                v.push(String::new());
            }
            v.last_mut().unwrap().push_str(l);
        }
        v
    };
    let (pe, pn) = (parts(&expected), parts(&t));
    let mut out = Vec::new();
    for i in 0..pe.len().max(pn.len()) {
        let (e, n) = (pe.get(i).map_or("", |s| s.as_str()), pn.get(i).map_or("", |s| s.as_str()));
        if e != n {
            out.push(diff(n.lines().next().or(e.lines().next()).unwrap_or("step"), e, n));
        }
    }
    vec![format!("{} [{}]: the transcript differs from {} (SW_GOLDEN_UPDATE=1 rewrites it):\n{}", case.name, seq, file.display(), out.join("\n"))]
}

/// The short host name (the CLI strips it from log lines).
fn short_hostname() -> String {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    h.trim().split('.').next().unwrap_or("").to_string()
}

/// Today's date as the log writes it (`Dec 22`, `Jan  5`), and a month
/// that is not today's.
fn log_dates() -> (String, &'static str) {
    let today = Command::new("date").env("LC_ALL", "C").arg("+%b %_d").output().map(|o| String::from_utf8_lossy(&o.stdout).trim_end().to_string()).unwrap_or_default();
    let other = if today.starts_with("Jan") { "Feb" } else { "Jan" };
    (today, other)
}

/// A fixed, synthetic firewall log (the host's own logs are never read):
/// IPv4 and IPv6 packets, lines from this host and another, lines from
/// today (for `hits -t`) and from another month, and a line that is not a
/// packet. The transcripts show the dates as `<TODAY>` and `<MONTH>`.
fn synthetic_log() -> String {
    let h = short_hostname();
    let (today, other) = log_dates();
    let mac = "MAC=02:00:00:00:00:00:02:00:00:00:00:09:08:00";
    [
        format!("{other}  1 09:00:00 {h} kernel: [ 100.000001] Shorewall:net-fw:DROP:IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1 DF PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),
        format!("{other}  1 09:00:05 {h} systemd[1]: Started something."),
        format!("{other}  1 09:01:00 {h} kernel: [ 160.000001] net-fw DROP IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=40 TOS=0x00 PREC=0x00 TTL=52 ID=2 PROTO=TCP SPT=40001 DPT=23 WINDOW=1024 RES=0x00 SYN URGP=0"),
        format!("{other} 11 23:59:59 otherhost kernel: [ 200.5] net-loc REJECT IN=eth1 OUT=eth0 SRC=192.168.1.10 DST=198.51.100.7 LEN=84 TOS=0x00 PREC=0x00 TTL=63 ID=3 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1"),
        format!("{today} 08:00:00 {h} kernel: [ 300.1] fw-net DROP IN= OUT=eth0 SRC=10.1.0.2 DST=203.0.113.9 LEN=76 TOS=0x00 PREC=0x00 TTL=64 ID=4 PROTO=UDP SPT=123 DPT=123 LEN=56"),
        format!("{today} 08:00:01 {h} kernel: [ 301.1] net-fw DROP IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=5 DF PROTO=TCP SPT=40002 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0"),
        format!("{today} 08:00:02 {h} kernel: [ 302.1] net-fw DROP IN=eth0 OUT= MAC=02:00:00:00:00:00:02:00:00:00:00:09:86:dd SRC=2001:0db8:0000:0000:0000:0000:0000:0005 DST=2001:db8:1::2 LEN=80 TC=0 HOPLIMIT=60 FLOWLBL=0 PROTO=TCP SPT=40003 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),
        format!("{today} 08:00:03 {h} kernel: [ 303.1] net-fw DROP IN=eth0 OUT= SRC=2001:db8::7 DST=2001:db8:1::2 LEN=80 TC=0 HOPLIMIT=60 FLOWLBL=0 PROTO=UDP SPT=5353 DPT=5353 LEN=40"),
    ]
    .iter()
    .map(|l| format!("{}\n", l))
    .collect()
}

/// Standard output of a step with the parts that depend on the machine or
/// the moment replaced: paths, the product version, the host name, dates,
/// times, counters, loaded modules, the probed capability values and the
/// kernel version.
fn normalize_stdout(t: &str, n: &Norm) -> String {
    static RES: OnceLock<Vec<(regex_lite::Regex, &'static str)>> = OnceLock::new();
    let res = RES.get_or_init(|| {
        [
            // the product version
            (r"\b(shorewallng6?) [0-9][0-9A-Za-z.\-+]*", "$1 <VERSION>"),
            (r"version [0-9][0-9A-Za-z.\-+]*", "version <VERSION>"),
            // the modification times of saved snapshots (show saves)
            (r"(?m)^   [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2} ", "   <MTIME> "),
            // the time of day that -t puts before a message
            (r"(?m)^[0-9]{2}:[0-9]{2}:[0-9]{2} ", "<TIME> "),
            // the two chains named after the script's SHA1 digest
            (r"sha-(lh|rh)-[0-9a-f]+", "sha-$1-<SHA>"),
            // interface statistics (ip -stat link): lines of numbers only
            (r"(?m)^[ 0-9]+$", "<numbers>"),
            // the ages of the entries of xt_recent lists (jiffies)
            (r"(?m)^(   src=[^ ]+ :) .*$", "$1 <ages>"),
            // packet and byte counters of iptables -L -v (with --line-numbers, after the number)
            (r"(?m)^( *[0-9]+)? +[0-9]+[KMGT]? +[0-9]+[KMGT]? ", "$1 <N> <N> "),
            (r"policy ([A-Z]+) [0-9]+[KMGT]? packets, [0-9]+[KMGT]? bytes", "policy $1 <N> packets, <N> bytes"),
            // tc statistics
            (r"(?m)^( *(Sent|backlog|rate|lended|tokens|requeues|  maxpacket|  new_flows|  ecn_mark|  drop_overlimit)\b.*)$", "<tc statistics>"),
            // the kernel's build and the tools' versions
            (r"(?m)^(   /proc/version = ).*$", "${1}<kernel>"),
            (r"\b(iptables|ip6tables|nft|ipset|tc|ip) v[0-9][0-9.]*", "$1 v<VERSION>"),
            // the probed capabilities: the values depend on the kernel
            (r"(?m)^(   [^\n]*\([A-Z0-9_]+\)): .*$", "$1: <value>"),
        ]
        .iter()
        .map(|(r, s)| (regex_lite::Regex::new(r).unwrap(), *s))
        .collect()
    });
    let mut t = drop_loaded_modules(&n.apply(t));
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host = host.trim();
    if !host.is_empty() {
        t = t.replace(&format!(" at {} - ", host), " at <HOST> - ");
        t = t.replace(&format!(" {} kernel:", short_hostname()), " <HOST> kernel:");
    }
    t = strip_dates(&t);
    for (re, s) in res {
        t = re.replace_all(&t, *s).into_owned();
    }
    let (today, other) = log_dates();
    t.replace(&today, "<TODAY>").replace(&format!("{}  1 ", other), "<MONTH>  1 ").replace(&format!("{} 11 ", other), "<MONTH> 11 ")
}

/// `dump`'s list of loaded modules (the lines between its "Modules" heading
/// and the next empty line) replaced by `<modules>`: lsmod lists the
/// host's modules, not the namespace's.
pub fn drop_loaded_modules(t: &str) -> String {
    let lines: Vec<&str> = t.split_inclusive('\n').collect();
    let mut out = String::new();
    let mut i = 0;
    while i < lines.len() {
        out.push_str(lines[i]);
        let heading = lines[i] == "Modules\n" && i > 0 && lines[i - 1] == "\n" && lines.get(i + 1) == Some(&"\n");
        i += 1;
        if heading {
            out.push_str("\n<modules>\n");
            i += 1;
            while i < lines.len() && lines[i] != "\n" {
                i += 1;
            }
        }
    }
    out
}

/// Standard error of a step: paths and the tools' versions replaced.
fn normalize_stderr(t: &str, n: &Norm) -> String {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex_lite::Regex::new(r"\b(iptables|ip6tables|nft|ipset|tc|ip) v[0-9][0-9.]*").unwrap());
    re.replace_all(&n.apply(t), "$1 v<VERSION>").into_owned()
}

/// Run the sequences of the configuration `name`: lifecycle, try/safe
/// (with `try_safe`), report and dynamic.
pub fn run_cases(name: &str, try_safe: bool) {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables, dummy links and tmpfs is not usable here; skipped");
        return;
    }
    let mut failures = Vec::new();
    let mut notes = Vec::new();
    // SW_SEQUENCE=lifecycle|try/safe|report|dynamic runs one sequence only
    let only = std::env::var("SW_SEQUENCE").ok();
    let wanted = |seq: &str| only.as_deref().is_none_or(|o| o == seq);
    for case in cases().iter().filter(|c| c.name == name) {
        let deadline = Instant::now() + case_timeout();
        if wanted("lifecycle") {
            let steps = lifecycle_steps(case, &mut notes);
            failures.extend(run_sequence(case, "lifecycle", &steps, deadline));
        }
        if try_safe && wanted("try/safe") {
            failures.extend(run_sequence(case, "try/safe", &try_safe_steps(), deadline));
        }
        if wanted("report") {
            let steps = report_steps(case, &mut notes);
            failures.extend(run_sequence(case, "report", &steps, deadline));
        }
        if wanted("dynamic") {
            let steps = dynamic_steps(case, &mut notes);
            failures.extend(run_sequence(case, "dynamic", &steps, deadline));
        }
    }
    for n in &notes {
        eprintln!("note: {}", n);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
