// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in side-by-side tests of the lifecycle commands:
//! the original Shorewall 5.2.9 shell CLI with its Perl compiler, staged into
//! a scratch directory by tests/tools/stage-old-shorewall.sh (the old tree is
//! only read), and shorewallng run the same command sequences against the
//! same configuration, each in its own `unshare -rnm` namespace with the same
//! dummy links and private tmpfs mounts. After every step the test compares
//! the exit status, the kernel state (iptables-save and ip6tables-save,
//! `ip rule`, the routes in all tables, tc qdiscs, classes and filters
//! without counters, IP forwarding) and the VARDIR files.
//!
//! The host firewall, routing and tc are never touched: everything that
//! changes kernel state runs inside the namespace.
//!
//! Run with `make test-cli` (or `cargo test --test cli_side -- --ignored`).
//! Steps that need tools that are not installed (conntrack for `-p`, ipset,
//! arptables) are skipped with a message.
//!
//! Every step runs under timeout(1) (CLI_SIDE_STEP_TIMEOUT seconds, default
//! 60) and fails as a TIMEOUT naming the step; all the sequences of a case
//! share CLI_SIDE_CASE_TIMEOUT (default 1800 s), after which the driver's
//! process group is killed. The namespaces resolve names from files only
//! (the host's nameserver is unreachable there).

#[path = "support/cases.rs"]
mod cases;

use cases::{cases_dir, root};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Seconds each step of a sequence may take (CLI_SIDE_STEP_TIMEOUT,
/// default 60); the driver runs every step under timeout(1).
fn step_timeout() -> u64 {
    std::env::var("CLI_SIDE_STEP_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(60)
}

/// Seconds all the sequences of one case may take together, both sides
/// (CLI_SIDE_CASE_TIMEOUT, default 1800).
fn case_timeout() -> Duration {
    Duration::from_secs(std::env::var("CLI_SIDE_CASE_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(1800))
}

/// Run `unshare -rnm sh <script>` in its own process group, with standard
/// output and error in files next to the script. Past `deadline` the whole
/// group is killed and an error returned. Returns the standard error.
fn run_driver(script: &Path, deadline: Instant) -> Result<String, String> {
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

fn netns_usable() -> bool {
    Command::new("unshare").args(["-rnm", "sh", "-c", "iptables-save >/dev/null 2>&1 && ip link add d0 type dummy && mount -t tmpfs tmpfs /run"]).status().map(|s| s.success()).unwrap_or(false)
}

fn have(tool: &str) -> bool {
    Command::new("sh").args(["-c", &format!("PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin command -v {} >/dev/null", tool)]).status().map(|s| s.success()).unwrap_or(false)
}

/// The staged original Shorewall: the sandbox root and the probed
/// capabilities files (IPv4, IPv6).
struct Staged {
    dir: tempfile::TempDir,
    sandbox: PathBuf,
    caps4: String,
    caps6: String,
}

static STAGED: OnceLock<Option<Staged>> = OnceLock::new();

fn staged() -> Option<&'static Staged> {
    STAGED
        .get_or_init(|| {
            let old = root().join("../old/shorewall");
            if !old.join("Shorewall-core/lib.cli").is_file() {
                eprintln!("the original Shorewall tree ({}) is not present; skipping", old.display());
                return None;
            }
            if !netns_usable() {
                eprintln!("unshare -rnm with iptables, dummy links and tmpfs is not usable here; skipping");
                return None;
            }
            let dir = tempfile::tempdir().unwrap();
            // a static is never dropped: remove the sandbox when the test
            // binary exits
            extern "C" fn remove_sandbox() {
                if let Some(Some(st)) = STAGED.get() {
                    let _ = std::fs::remove_dir_all(st.dir.path());
                }
            }
            // SAFETY: registers a plain extern "C" function
            unsafe { libc::atexit(remove_sandbox) };
            // --sorted: the Perl compiler orders hash keys as with --test,
            // as shorewallng always does (see the script)
            let out = Command::new(root().join("tests/tools/stage-old-shorewall.sh")).arg("--sorted").arg(dir.path()).output().unwrap();
            assert!(out.status.success(), "staging the original Shorewall failed:\n{}", String::from_utf8_lossy(&out.stderr));
            let sandbox = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            // capabilities, probed once by the original CLI, used by both sides
            let probe = |cli: &str| -> String {
                // the shell's show reads LOGFILE (/var/log/messages): a private, empty one
                let script = format!("mount -t tmpfs tmpfs /var/log && touch /var/log/messages && {} show -f capabilities", cli);
                let out = Command::new("timeout").args(["-k", "5", "300", "unshare", "-rnm", "sh", "-c", &script]).output().unwrap();
                assert!(out.status.success(), "{} show -f capabilities failed:\n{}", cli, String::from_utf8_lossy(&out.stderr));
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
            let caps4 = probe(&sandbox.join("sbin/shorewall").display().to_string());
            let caps6 = probe(&sandbox.join("sbin/shorewall6").display().to_string());
            Some(Staged { dir, sandbox, caps4, caps6 })
        })
        .as_ref()
}

/// A configuration and the network it runs on.
struct Case {
    name: &'static str,
    family: u32,
    /// Configuration files in shorewallng form (shorewallng[6].conf).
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

/// STARTUP_ENABLED=Yes, which the original CLI needs to start the
/// firewall. shorewallng has no such option: its side gets the
/// configuration without it ([`write_config`]).
fn enable_startup(conf: &str) -> String {
    let mut s: String = conf
        .lines()
        .map(|l| if l.starts_with("STARTUP_ENABLED=") { "STARTUP_ENABLED=Yes".to_string() } else { l.to_string() })
        .map(|l| l + "\n")
        .collect();
    if !s.contains("\nSTARTUP_ENABLED=") {
        s.push_str("STARTUP_ENABLED=Yes\n");
    }
    s
}

fn cases() -> Vec<Case> {
    let mut v = Vec::new();
    // the two-interfaces samples
    for (name, family, network) in [("v4-two-interfaces", 4, NET4), ("v6-two-interfaces", 6, NET6)] {
        let mut files = case_files(name);
        let conf = if family == 4 { "shorewallng.conf" } else { "shorewallng6.conf" };
        files.insert(conf.into(), enable_startup(&files[conf]));
        v.push(Case { name, family, files, network, optional: None });
    }
    // providers and traffic shaping (as in tests/kernel.rs)
    {
        let mut files = BTreeMap::new();
        for f in ["zones", "policy", "rules"] {
            files.insert(f.to_string(), std::fs::read_to_string(cases_dir().join("v4-tc-script/config").join(f)).unwrap());
        }
        let conf = std::fs::read_to_string(cases_dir().join("v4-tc-htb/config/shorewallng.conf")).unwrap();
        let conf = conf.replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No").replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=");
        files.insert("shorewallng.conf".into(), enable_startup(&conf));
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
    {
        let mut files = case_files("v4-providers");
        files.insert("shorewallng.conf".into(), enable_startup(&files["shorewallng.conf"]));
        v.push(Case { name: "v4-providers", family: 4, files, network: NET4_PROVIDERS, optional: Some("eth4") });
    }
    // IPv6 providers with shared-interface providers and traffic shaping;
    // the rtrules line with an interface:network SOURCE is left out (Perl
    // 5.2.9 writes a broken `ip -6 rule` for it, an intentional difference)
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
        // after eth1: outside --test, shorewallng orders a zone's interfaces
        // as in the file, Perl by name (with --sorted)
        let it = files["interfaces"].replace("loc\teth2\t", "net\teth3\t\ttcpflags,forward=1\nloc\teth2\t");
        files.insert("interfaces".into(), it);
        files.insert("shorewallng6.conf".into(), enable_startup(&files["shorewallng6.conf"]));
        v.push(Case { name: "v6-providers", family: 6, files, network: NET6_PROVIDERS, optional: Some("eth1") });
    }
    v
}

/// One command of a sequence: a shell fragment for each side. The fragments
/// see `$CLI` (the command), `$CFG` (the configuration directory), `$CONF`
/// (the .conf file), `$TRY` (a second configuration directory), `$VARDIR`.
struct Step {
    label: String,
    old: String,
    new: String,
    /// Compare the normalised standard output too (the reporting commands).
    stdout: bool,
    /// Compare the normalised standard error too (the dynamic commands).
    stderr: bool,
    /// The new side runs `new_syntax(old)` (see [`syntax`]).
    translated: bool,
}

fn same(label: &str, cmd: &str) -> Step {
    Step { label: label.into(), old: cmd.into(), new: cmd.into(), stdout: false, stderr: false, translated: false }
}

fn pair(label: &str, old: &str, new: &str) -> Step {
    Step { label: label.into(), old: old.into(), new: new.into(), stdout: false, stderr: false, translated: false }
}

/// A reporting step: the same command, standard output compared.
fn rep(cmd: &str) -> Step {
    Step { label: cmd.replace("$CLI ", ""), old: cmd.into(), new: cmd.into(), stdout: true, stderr: false, translated: false }
}

fn rep_pair(label: &str, old: &str, new: &str) -> Step {
    Step { label: label.into(), old: old.into(), new: new.into(), stdout: true, stderr: false, translated: false }
}

/// A step in a command-line form of Shorewall's that shorewallng replaced:
/// the original CLI runs `cmd`, shorewallng its new form. Reason: the
/// command-line syntax changes (docs/DIFFERENCES.md, "Command-line
/// changes"). Status, kernel state, VARDIR and standard output are all
/// compared.
fn syntax(label: &str, cmd: &str) -> Step {
    Step { label: label.into(), old: cmd.into(), new: new_syntax(cmd), stdout: true, stderr: false, translated: true }
}

/// The commands that read options of their own, and the letters among
/// them that take a value.
fn command_value_letters(command: &str) -> Option<&'static str> {
    match command {
        "show" | "list" | "ls" | "safe-start" | "safe-restart" | "safe-reload" => Some("t"),
        "dump" | "hits" | "logwatch" | "version" | "status" | "start" | "restart" | "reload" | "restore" | "save" | "try" => Some(""),
        _ => None,
    }
}

/// Rewrite the command-line forms that shorewallng replaced, after each
/// `$CLI` of a shell fragment, into their new forms, and nothing else:
/// `-vN`/`-VN` (also inside a cluster) -> `--verbosity=N`, `-V` inside a
/// cluster -> `-v`, `nolock` -> `--nolock`, `co`/`ck` -> `compile`/`check`,
/// a lone `-` -> `--`, a `-` inside a cluster -> the letters before it (and,
/// among a command's options, `--`), `-c` with more letters -> `-c`, and
/// `logwatch -N` -> `logwatch -- -N`.
fn new_syntax(cmd: &str) -> String {
    // split on single spaces, so that joining gives the fragment back
    let words: Vec<&str> = cmd.split(' ').collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i];
        out.push(w.to_string());
        i += 1;
        if w != "$CLI" {
            continue;
        }
        // the global options
        if words.get(i) == Some(&"nolock") {
            out.push("--nolock".into());
            i += 1;
        }
        while let Some(&w) = words.get(i) {
            if w == "-" || w == "--" {
                out.push("--".into());
                i += 1;
                break;
            }
            if let Some(long) = w.strip_prefix("--") {
                out.push(w.into());
                i += 1;
                if matches!(long, "family" | "rc" | "share-dir" | "verbosity") {
                    if let Some(v) = words.get(i) {
                        out.push(v.to_string());
                        i += 1;
                    }
                }
                continue;
            }
            let Some(cluster) = w.strip_prefix('-').filter(|c| !c.is_empty()) else { break };
            i += 1;
            let mut letters = String::new();
            let mut extra: Vec<String> = Vec::new();
            let mut rest = cluster;
            let mut takes_value = false;
            while let Some(c) = rest.chars().next() {
                rest = &rest[c.len_utf8()..];
                match c {
                    'v' | 'V' => {
                        if let Some(r) = rest.strip_prefix("-1") {
                            extra.push("--verbosity=-1".into());
                            rest = r;
                        } else if let Some(d) = rest.chars().next().filter(|d| ('0'..='2').contains(d)) {
                            extra.push(format!("--verbosity={}", d));
                            rest = &rest[1..];
                        } else {
                            letters.push('v');
                        }
                    }
                    'c' => {
                        // the rest of the cluster was ignored
                        letters.push('c');
                        takes_value = true;
                        break;
                    }
                    '-' => break,
                    other => letters.push(other),
                }
            }
            if !letters.is_empty() {
                out.push(format!("-{}", letters));
            }
            out.extend(extra);
            if takes_value {
                if let Some(v) = words.get(i) {
                    out.push(v.to_string());
                    i += 1;
                }
            }
        }
        // the command word
        let Some(&command) = words.get(i) else { continue };
        out.push(match command {
            "co" => "compile".into(),
            "ck" => "check".into(),
            other => other.into(),
        });
        i += 1;
        // the command's options
        let Some(valued) = command_value_letters(command) else { continue };
        while let Some(&w) = words.get(i) {
            if w == "--" || w == "-" {
                out.push("--".into());
                i += 1;
                break;
            }
            if command == "logwatch" && w.strip_prefix('-').is_some_and(|n| n.parse::<u64>().is_ok()) {
                out.push("--".into());
                break;
            }
            let Some(cluster) = w.strip_prefix('-').filter(|c| !c.is_empty()) else { break };
            i += 1;
            match cluster.split_once('-') {
                Some((before, _)) => {
                    if !before.is_empty() {
                        out.push(format!("-{}", before));
                    }
                    out.push("--".into());
                    break;
                }
                None => {
                    out.push(w.into());
                    if cluster.ends_with(|c: char| valued.contains(c)) {
                        if let Some(v) = words.get(i) {
                            out.push(v.to_string());
                            i += 1;
                        }
                    }
                }
            }
        }
    }
    out.join(" ")
}

/// The lifecycle sequence every case runs.
fn lifecycle_steps(case: &Case, notes: &mut Vec<String>) -> Vec<Step> {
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
        // the shell CLI loops forever on -N (its option loop never consumes
        // the N); its legacy first argument `nolock` (shorewallng:
        // `--nolock`) is the same flag
        pair("restart without the lock", "$CLI nolock restart", "$CLI -N restart"),
        // the replaced forms on the original CLI, their new forms on shorewallng
        syntax("restart without the lock (nolock)", "$CLI nolock restart"),
        syntax("restart at VERBOSITY 0 (-v0)", "$CLI -v0 restart"),
        syntax("status at VERBOSITY -1 (-v-1)", "$CLI -v-1 status"),
        same("start -f when running", "$CLI start -f"),
        same("stop", "$CLI stop"),
        same("start -f (AUTOMAKE, up to date)", "$CLI start -f"),
        same("touch the configuration, then restart (recompile)", "sleep 1; touch $CFG/rules; $CLI restart"),
        same("forget", "$CLI forget"),
        // STARTUP_ENABLED=No: the original CLI refuses to start (status 6);
        // shorewallng has removed the option, so the setting fails start
        // (status 1) and is only a warning for save and restore
        pair(
            "STARTUP_ENABLED=No: start refused",
            "$CLI stop >/dev/null; sed -i 's/^STARTUP_ENABLED=Yes/STARTUP_ENABLED=No/' $CONF; $CLI start; st=$?; sed -i 's/^STARTUP_ENABLED=No/STARTUP_ENABLED=Yes/' $CONF; exit $st",
            "$CLI stop >/dev/null; echo STARTUP_ENABLED=No >> $CONF; $CLI start; st=$?; sed -i '/^STARTUP_ENABLED=/d' $CONF; exit $st",
        ),
        pair(
            "STARTUP_ENABLED=No: restore still works",
            "sed -i 's/^STARTUP_ENABLED=Yes/STARTUP_ENABLED=No/' $CONF; $CLI save >/dev/null 2>&1; $CLI restore; st=$?; sed -i 's/^STARTUP_ENABLED=No/STARTUP_ENABLED=Yes/' $CONF; exit $st",
            "echo STARTUP_ENABLED=No >> $CONF; $CLI save >/dev/null 2>&1; $CLI restore; st=$?; sed -i '/^STARTUP_ENABLED=/d' $CONF; exit $st",
        ),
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

/// try and safe-*: the confirm path and the timeout path. The original CLI
/// reads the answer from standard input (bash's `read -t`; with dash as
/// /bin/sh a suffixed `-t` value makes bash reject at once, which is the
/// timeout outcome); shorewallng is driven by its hidden test hook, and once
/// by a real one-second timeout.
fn try_safe_steps() -> Vec<Step> {
    vec![
        same("try without timeout (starts)", "$CLI try $TRY"),
        same("clear", "$CLI clear"),
        same("try with timeout (starts, then clears)", "$CLI try $TRY 1s"),
        same("start", "$CLI start"),
        same("try with timeout (reloads, then restores)", "$CLI try $TRY 1s"),
        same("try without timeout (reloads)", "$CLI try $TRY"),
        same("restart -c", "$CLI restart -c"),
        pair("safe-restart, confirmed", "echo y | $CLI safe-restart", "SHOREWALLNG_TEST_ANSWER=y $CLI safe-restart"),
        pair("safe-reload of the try directory, timed out", "sleep 3 | $CLI safe-reload -t 1s $TRY", "SHOREWALLNG_TEST_CLOCK=instant $CLI safe-reload -t 1s $TRY"),
        pair("safe-restart of the try directory, real timeout", "sleep 3 | $CLI safe-restart -t 1s $TRY", "sleep 3 | $CLI safe-restart -t 1s $TRY"),
        pair("safe-start when running", "echo y | $CLI safe-start", "SHOREWALLNG_TEST_ANSWER=y $CLI safe-start"),
        same("clear", "$CLI clear"),
        pair("safe-start, confirmed", "echo y | $CLI safe-start", "SHOREWALLNG_TEST_ANSWER=y $CLI safe-start"),
        same("clear", "$CLI clear"),
        pair("safe-start, timed out", "sleep 3 | $CLI safe-start -t 1s", "SHOREWALLNG_TEST_CLOCK=instant $CLI safe-start -t 1s"),
        pair("safe-restart when stopped, refused", "echo n | $CLI safe-restart", "SHOREWALLNG_TEST_ANSWER=n $CLI safe-restart"),
        same("safe-start, bad timeout", "$CLI safe-start -t 10"),
        same("try, missing directory", "$CLI try"),
        same("stop at the end", "$CLI stop"),
    ]
}

/// The reporting commands, after `start`: every show sub-form,
/// dump, hits and logwatch, reading the synthetic log
/// (`/var/log/messages`): the original through LOGFILE, shorewallng by
/// finding it (no journal and no logread run in the namespace).
fn report_steps(case: &Case, notes: &mut Vec<String>) -> Vec<Step> {
    let v4 = case.family == 4;
    let (ipt, lo) = if v4 { ("iptables", "127.0.0.1") } else { ("ip6tables", "::1") };
    let mut s = vec![
        pair(
            "set LOGFILE (original), start",
            "sed -i 's|^LOGFILE=.*|LOGFILE=/var/log/messages|' $CONF; grep -q '^LOGFILE=' $CONF || echo LOGFILE=/var/log/messages >> $CONF; $CLI start",
            "sed -i '/^LOGFILE=/d' $CONF; $CLI start",
        ),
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
        rep_pair(
            "logwatch (first screen)",
            "timeout 3 $CLI logwatch 5 < /dev/null; [ $? = 124 ]",
            "SHOREWALLNG_TEST_ITERATIONS=1 SHOREWALLNG_TEST_CLOCK=instant $CLI logwatch 5",
        ),
        rep_pair(
            "logwatch with a negative interval (first screen)",
            "timeout 3 $CLI logwatch -- -30 < /dev/null; [ $? = 124 ]",
            "SHOREWALLNG_TEST_ITERATIONS=1 SHOREWALLNG_TEST_CLOCK=instant $CLI logwatch -- -30",
        ),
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

/// A dynamic-command step: the same command, standard output and
/// standard error compared.
fn dy(cmd: &str) -> Step {
    Step { label: cmd.replace("$CLI ", ""), old: cmd.into(), new: cmd.into(), stdout: true, stderr: true, translated: false }
}

/// A dynamic-command step run with DYNAMIC_BLACKLIST temporarily set to
/// `value` (the commands read it from the configuration; nothing is
/// recompiled).
fn dy_dbl(value: &str, cmd: &str) -> Step {
    let c = format!("sed -i 's/^DYNAMIC_BLACKLIST=.*/DYNAMIC_BLACKLIST={value}/' $CONF; {cmd}; st=$?; sed -i 's/^DYNAMIC_BLACKLIST=.*/DYNAMIC_BLACKLIST=Yes/' $CONF; exit $st");
    Step { label: format!("[DYNAMIC_BLACKLIST={}] {}", value, cmd.replace("$CLI ", "")), old: c.clone(), new: c, stdout: true, stderr: true, translated: false }
}

/// The dynamic commands: drop, logdrop, reject, logreject,
/// allow and blacklist with DYNAMIC_BLACKLIST in its chain form, open and
/// close, iptrace and noiptrace, before and after start, across restart,
/// save/restore and reload, with DYNAMIC_BLACKLIST=No, and the errors of
/// the ipset forms when ipset (or conntrack) is not installed.
fn dynamic_steps(case: &Case, notes: &mut Vec<String>) -> Vec<Step> {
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
        // 5.2.9 loops forever on -N (its option loop never consumes the
        // N); its legacy first argument `nolock` (shorewallng: `--nolock`)
        // is the same flag
        {
            let mut st = dy(&f("$CLI -N drop A3"));
            st.old = f("$CLI nolock drop A3");
            st
        },
        d("$CLI -t allow A3"),
        // DYNAMIC_BLACKLIST settings the commands read from the configuration
        dy_dbl("bogus", &f("$CLI drop A1")),
        dy_dbl("bogus", &f("$CLI logreject A1")),
        // an invalid ipset form (lib.cli also rejected `ipset:blk:info,`,
        // which the compiler's grammar, now read by both, accepts)
        dy_dbl("ipset:1blk", &f("$CLI allow A1")),
        dy_dbl("ipset-only,timeout=60", "$CLI blacklist"),
    ];
    if have("ipset") {
        notes.push(format!("{}: ipset is installed, but the ipset forms are only covered by unit tests", case.name));
    } else {
        notes.push(format!("{}: ipset is not installed; the ipset forms (blacklist, allow, add, delete) are only compared up to the missing-tool error", case.name));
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

struct Side {
    out: PathBuf,
    cli: String,
    cfg: PathBuf,
    conf: PathBuf,
    try_dir: PathBuf,
    vardir: PathBuf,
    /// Commands that set up the side's mounts.
    mounts: String,
}

fn write_config(dir: &Path, files: &BTreeMap<String, String>, caps: &str, old: bool, extra_rule: bool) {
    std::fs::create_dir_all(dir).unwrap();
    for (n, t) in files {
        let (name, text) = if old && n.starts_with("shorewallng") {
            // the shorewallng form -> the Perl names (as tests/tools/gen-perl-ref.sh)
            let name = n.replace("shorewallng", "shorewall");
            let text = t.replace("${SHAREDIR}/shorewallng/ipv6", "${SHAREDIR}/shorewall6").replace("/shorewallng6", "/shorewall6").replace("/shorewallng", "/shorewall");
            (name, text)
        } else if n.starts_with("shorewallng") && n.ends_with(".conf") {
            // shorewallng refuses the options it has removed
            // (and with BACKEND=iptables unless the case sets BACKEND)
            (n.clone(), cases::with_backend(&cases::drop_removed_options(t)))
        } else {
            (n.clone(), t.clone())
        };
        let text = if extra_rule && name == "rules" { format!("{}ACCEPT\tnet\t$FW\ttcp\t2222\n", text) } else { text };
        std::fs::write(dir.join(name), text).unwrap();
    }
    std::fs::write(dir.join("capabilities"), caps).unwrap();
    // as the packages install it: shorewallng warns about a configuration
    // directory (or file) that group or others can write, which the umask
    // may give
    use std::os::unix::fs::PermissionsExt;
    for e in std::fs::read_dir(dir).unwrap() {
        std::fs::set_permissions(e.unwrap().path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// The driver script for one side: build the namespace, run every step and
/// dump the state after it.
fn driver(case: &Case, side: &Side, steps: &[Step], old: bool) -> String {
    let q = |p: &Path| format!("'{}'", p.display());
    let mut s = format!(
        "set -u\nexport LC_ALL=C\nOUT={out}\nCLI=\"{cli}\"\nCFG={cfg}\nCONF={conf}\nTRY={try_}\nVARDIR={vardir}\n\
         mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; ip link set lo up\n\
         # the stand-in logger: neither side writes to the host's system log\n\
         {stub}\n\
         [ -f {log} ] && cp {log} /var/log/messages\n\
         # a private, writable /etc/iproute2 (USE_RT_NAMES writes rt_tables)\n\
         rt=$(mktemp -d); cp -r /etc/iproute2/. \"$rt\"; mount -t tmpfs tmpfs /etc/iproute2; cp -r \"$rt\"/. /etc/iproute2; rm -rf \"$rt\"\n\
         # no name service: the host's nameserver is unreachable from the\n\
         # namespace (its packets leave by a dummy link), so every reverse\n\
         # lookup of `iptables -L` without -n (5.2.9's `close <number>`)\n\
         # waited for the resolver timeouts; resolve from files only\n\
         printf 'hosts: files\\nnetworks: files\\n' > /run/nsswitch.conf; mount --bind /run/nsswitch.conf /etc/nsswitch.conf\n\
         printf 'nameserver 127.0.0.1\\noptions timeout:1 attempts:1\\n' > /run/resolv.conf; mount --bind /run/resolv.conf /etc/resolv.conf\n\
         {mounts}\n{net}\n\
         dump() {{\n\
           d=$OUT/$1; mkdir -p $d/vardir\n\
           iptables-save > $d/iptables 2>&1; ip6tables-save > $d/ip6tables 2>&1\n\
           ip -4 rule show > $d/rule4 2>&1; ip -6 rule show > $d/rule6 2>&1\n\
           ip -4 route show table all > $d/route4 2>&1; ip -6 route show table all > $d/route6 2>&1\n\
           tc qdisc show > $d/tc 2>&1; for i in $(ls /sys/class/net); do echo \"== $i\"; tc class show dev $i; tc filter show dev $i; done >> $d/tc 2>&1\n\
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
        let cmd = if old { &st.old } else { &st.new };
        // each step in its own file, run under timeout(1) (which kills the
        // step's whole process group); 124 or 137 with the marker file is
        // reported as a timeout, not as a difference
        // (the variables are not exported: the Perl compiler refuses an
        // environment VARDIR)
        let vars = format!("CLI=\"{}\"\nCFG={}\nCONF={}\nTRY={}\nVARDIR={}\n", side.cli, q(&side.cfg), q(&side.conf), q(&side.try_dir), q(&side.vardir));
        std::fs::write(side.out.join(format!("{:02}.sh", i)), format!("{}{}\n", vars, cmd)).unwrap();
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
/// of each table in a fixed order (the nft back end lists them in creation
/// order).
fn normalize_iptables(text: &str) -> String {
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
fn diff(what: &str, a: &str, b: &str) -> String {
    let a: Vec<&str> = a.lines().collect();
    let b: Vec<&str> = b.lines().collect();
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] = if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let mut out = format!("{} differs (- original, + shorewallng):\n", what);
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

/// tc output: drop the per-namespace parts that are not configuration.
/// `direct_packets_stat` counts packets an HTB qdisc sent without
/// classifying them; a stray packet in the namespace (an IPv6 router
/// solicitation, say) changes it between runs.
fn normalize_tc(text: &str) -> String {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex_lite::Regex::new(r"direct_packets_stat [0-9]+").unwrap());
    text.lines()
        .map(|l| format!("{}\n", re.replace_all(l.trim_end(), "direct_packets_stat N")))
        .collect()
}

/// A side's paths as placeholders, and dates out of the state file.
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
fn strip_dates(t: &str) -> String {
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

/// Compare one VARDIR file; `None` when equal (after normalisation).
fn compare_vardir_file(name: &str, a: &Path, b: &Path, na: &Norm, nb: &Norm) -> Option<String> {
    let (ea, eb) = (is_executable(a), is_executable(b));
    if ea || eb {
        // a compiled script (firewall, .start, a saved configuration, ...):
        // the two compilers write different text
        return (ea != eb).then(|| format!("{}: executable {} vs {}", name, ea, eb));
    }
    match name {
        // the date of the last start; S10's MODULESDIR change (accepted
        // in share/runtime/CHANGES)
        "restarted" | ".modulesdir" => return None,
        _ => {}
    }
    let ta = na.apply(&String::from_utf8_lossy(&std::fs::read(a).unwrap_or_default()));
    let tb = nb.apply(&String::from_utf8_lossy(&std::fs::read(b).unwrap_or_default()));
    let (ta, tb) = if name == "state" {
        // `Started <date> from <dir>`, `Restored <date> from <file> <date>`, ...
        (strip_dates(&ta), strip_dates(&tb))
    } else if name.ends_with("-arptables") {
        // arptables-save's comments carry the time
        let strip = |t: &str| -> String { t.lines().filter(|l| !l.starts_with('#')).map(|l| format!("{}\n", l)).collect() };
        (strip(&ta), strip(&tb))
    } else if name.ends_with("-iptables") || name.ends_with("-ip6tables") || name.contains("tables-restore") {
        (normalize_iptables(&ta), normalize_iptables(&tb))
    } else {
        (ta, tb)
    };
    (ta != tb).then(|| diff(name, &ta, &tb))
}

fn listing(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// Run `steps` on both sides for `case` and compare.
fn side_by_side(case: &Case, seq: &str, steps: &[Step], deadline: Instant) -> Vec<String> {
    let st = staged().expect("staged");
    let w = tempfile::tempdir().unwrap();
    let w = w.keep();
    let (caps, product_old, product_new) = if case.family == 4 { (&st.caps4, "shorewall", "shorewallng") } else { (&st.caps6, "shorewall6", "shorewallng6") };
    // the original side: the case configuration is bind-mounted on the
    // sandbox's CONFDIR/<product>, and VARDIR is a tmpfs
    let old_cfg_src = w.join("cfg-old");
    let old_try = w.join("try-old");
    write_config(&old_cfg_src, &case.files, caps, true, false);
    write_config(&old_try, &case.files, caps, true, true);
    let old_cfg = st.sandbox.join("etc").join(product_old);
    let old_var = st.sandbox.join("var/lib").join(product_old);
    let old = Side {
        out: w.join("out-old"),
        cli: st.sandbox.join("sbin").join(product_old).display().to_string(),
        cfg: old_cfg.clone(),
        conf: old_cfg.join(format!("{}.conf", product_old)),
        try_dir: old_try.clone(),
        vardir: old_var.clone(),
        mounts: format!("mount --bind '{}' '{}'; mount -t tmpfs tmpfs '{}'", old_cfg_src.display(), old_cfg.display(), old_var.display()),
    };
    // shorewallng: its own CONFDIR and VARLIB through --rc
    let ng = w.join("ng");
    let new_cfg = ng.join("etc").join(product_new);
    let new_try = w.join("try-new");
    write_config(&new_cfg, &case.files, caps, false, false);
    write_config(&new_try, &case.files, caps, false, true);
    let rc = ng.join("rc");
    std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var/lib\n", ng.display())).unwrap();
    let new_var = ng.join("var/lib").join(product_new);
    std::fs::create_dir_all(&new_var).unwrap();
    let new = Side {
        out: w.join("out-new"),
        cli: format!("{} -{} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), case.family, rc.display(), root().join("share").display()),
        cfg: new_cfg.clone(),
        conf: new_cfg.join(format!("{}.conf", product_new)),
        try_dir: new_try.clone(),
        vardir: new_var.clone(),
        // shorewallng refuses a VARDIR that group or others can write (a
        // tmpfs is 1777 unless told otherwise)
        mounts: format!("mount -t tmpfs -o mode=0700 tmpfs '{}'", new_var.display()),
    };
    std::fs::write(w.join("messages"), synthetic_log()).unwrap();
    for (side, is_old) in [(&old, true), (&new, false)] {
        std::fs::create_dir_all(&side.out).unwrap();
        let script = driver(case, side, steps, is_old);
        let file = w.join(if is_old { "driver-old.sh" } else { "driver-new.sh" });
        std::fs::write(&file, &script).unwrap();
        if let Err(e) = run_driver(&file, deadline) {
            // name the step that was running (the first without a status)
            let running = (0..steps.len()).find(|i| !side.out.join(format!("{:02}.status", i)).exists());
            let at = running.map(|i| format!(" during step {:02} '{}'", i, steps[i].label)).unwrap_or_default();
            let msg = format!("{} [{}] {}: {}{}\n(outputs kept in {})", case.name, seq, if is_old { "original" } else { "shorewallng" }, e, at, w.display());
            eprintln!("{}", msg);
            return vec![msg];
        }
    }
    let old_share = st.sandbox.join("usr/share");
    let new_share = root().join("share");
    let na = Norm {
        pairs: vec![
            (old_cfg_src.display().to_string(), "<CFG>".into()),
            (old_cfg.display().to_string(), "<CFG>".into()),
            (old_try.display().to_string(), "<TRY>".into()),
            (old_var.display().to_string(), "<VARDIR>".into()),
            (old_share.join("shorewall6").display().to_string(), "<SHARE6>".into()),
            (old_share.join("shorewall").display().to_string(), "<SHARE>".into()),
        ],
    };
    let nb = Norm {
        pairs: vec![
            (new_cfg.display().to_string(), "<CFG>".into()),
            (new_try.display().to_string(), "<TRY>".into()),
            (new_var.display().to_string(), "<VARDIR>".into()),
            // the merged share tree keeps macros in Macros/ subdirectories
            (new_share.join("ipv6/Macros").display().to_string(), "<SHARE6>".into()),
            (new_share.join("ipv6").display().to_string(), "<SHARE6>".into()),
            (new_share.join("Macros").display().to_string(), "<SHARE>".into()),
            (new_share.display().to_string(), "<SHARE>".into()),
        ],
    };
    let mut failures = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let n = format!("{:02}", i);
        let (da, db) = (old.out.join(&n), new.out.join(&n));
        let mut diffs = Vec::new();
        for (side, name) in [(&old, "original"), (&new, "shorewallng")] {
            if side.out.join(format!("{}.timeout", n)).exists() {
                diffs.push(format!("TIMEOUT: the {} CLI did not finish within {} s (killed)", name, step_timeout()));
            }
        }
        let (sa, sb) = (read(&old.out.join(format!("{}.status", n))), read(&new.out.join(format!("{}.status", n))));
        if sa != sb && !(step.stdout && accepted_status(&step.label, sa.trim(), sb.trim())) && !gnu_status(&step.label, sa.trim(), sb.trim()) {
            diffs.push(format!("exit status {} vs {}", sa.trim(), sb.trim()));
        }
        for f in ["iptables", "ip6tables"] {
            let (a, b) = (normalize_iptables(&read(&da.join(f))), normalize_iptables(&read(&db.join(f))));
            if a != b {
                diffs.push(diff(f, &a, &b));
            }
        }
        // the new firewall is stopped or cleared (its state file), as the
        // old one is
        let state = read(&db.join("vardir").join("state"));
        let stopped = state.starts_with("Stopped") || state.starts_with("Cleared");
        for f in ["rule4", "rule6", "route4", "route6", "forward"] {
            let (a, b) = (read(&da.join(f)), read(&db.join(f)));
            let b = if f == "forward" { accepted_forwarding(&a, b, stopped) } else { b };
            if a != b {
                diffs.push(diff(f, &a, &b));
            }
        }
        let (a, b) = (normalize_tc(&read(&da.join("tc"))), normalize_tc(&read(&db.join("tc"))));
        if a != b {
            diffs.push(diff("tc", &a, &b));
        }
        if step.stderr {
            let a = normalize_stderr(&read(&old.out.join(format!("{}.stderr", n))), &na);
            let b = normalize_stderr(&read(&new.out.join(format!("{}.stderr", n))), &nb);
            let (a, b) = accepted_stderr(&step.label, case.family, a, b);
            if a != b {
                diffs.push(diff("stderr", &a, &b));
            }
        }
        if step.stdout {
            let a = normalize_stdout(&read(&old.out.join(format!("{}.stdout", n))), &na);
            let b = normalize_stdout(&read(&new.out.join(format!("{}.stdout", n))), &nb);
            let (a, b) = accepted_stdout(&step.label, case.family, a, b);
            let b = accepted_forwarding(&a, b, stopped);
            if a != b {
                diffs.push(diff("stdout", &a, &b));
            }
        }
        let (la, lb) = (listing(&da.join("vardir")), listing(&db.join("vardir")));
        if la != lb {
            diffs.push(format!("VARDIR files differ: {:?} vs {:?}", la, lb));
        }
        for f in la.iter().filter(|f| lb.contains(f)) {
            if let Some(d) = compare_vardir_file(f, &da.join("vardir").join(f), &db.join("vardir").join(f), &na, &nb) {
                diffs.push(d);
            }
        }
        if !diffs.is_empty() {
            failures.push(format!(
                "{} [{}] step {} '{}':\n{}\n--- original stdout/stderr\n{}{}--- shorewallng stdout/stderr\n{}{}",
                case.name,
                seq,
                n,
                step.label,
                diffs.join("\n"),
                read(&old.out.join(format!("{}.stdout", n))),
                read(&old.out.join(format!("{}.stderr", n))),
                read(&new.out.join(format!("{}.stdout", n))),
                read(&new.out.join(format!("{}.stderr", n))),
            ));
        }
    }
    // the sequence must have done something: the first start succeeded
    if let Some(i) = steps.iter().position(|s| s.label == "start" || s.label.ends_with(", start") || s.label.starts_with("try without")) {
        let st = read(&new.out.join(format!("{:02}.status", i)));
        if st.trim() != "0" {
            failures.push(format!("{} [{}]: '{}' failed with status {} on both sides:\n{}", case.name, seq, steps[i].label, st.trim(), read(&new.out.join(format!("{:02}.stderr", i)))));
        }
    }
    if failures.is_empty() {
        let _ = std::fs::remove_dir_all(&w);
    } else {
        failures.push(format!("(outputs kept in {})", w.display()));
    }
    eprintln!("{} [{}]: {} steps compared, {} with differences", case.name, seq, steps.len(), failures.iter().filter(|f| f.contains("' step ") || f.contains("] step ")).count());
    failures
}

/// The short host name (the shell CLI strips it from log lines).
fn short_hostname() -> String {
    let h = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    h.trim().split('.').next().unwrap_or("").to_string()
}

/// A fixed, synthetic firewall log (the host's own logs are never read):
/// IPv4 and IPv6 packets, lines from this host and another, lines from
/// today (for `hits -t`), and a line that is not a packet.
fn synthetic_log() -> String {
    let h = short_hostname();
    let today = Command::new("date").env("LC_ALL", "C").arg("+%b %_d").output().map(|o| String::from_utf8_lossy(&o.stdout).trim_end().to_string()).unwrap_or_default();
    let mac = "MAC=02:00:00:00:00:00:02:00:00:00:00:09:08:00";
    [
        format!("Dec  1 09:00:00 {h} kernel: [ 100.000001] Shorewall:net-fw:DROP:IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1 DF PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),
        format!("Dec  1 09:00:05 {h} systemd[1]: Started something."),
        format!("Dec  1 09:01:00 {h} kernel: [ 160.000001] net-fw DROP IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=40 TOS=0x00 PREC=0x00 TTL=52 ID=2 PROTO=TCP SPT=40001 DPT=23 WINDOW=1024 RES=0x00 SYN URGP=0"),
        "Dec 11 23:59:59 otherhost kernel: [ 200.5] net-loc REJECT IN=eth1 OUT=eth0 SRC=192.168.1.10 DST=198.51.100.7 LEN=84 TOS=0x00 PREC=0x00 TTL=63 ID=3 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1".to_string(),
        format!("{today} 08:00:00 {h} kernel: [ 300.1] fw-net DROP IN= OUT=eth0 SRC=10.1.0.2 DST=203.0.113.9 LEN=76 TOS=0x00 PREC=0x00 TTL=64 ID=4 PROTO=UDP SPT=123 DPT=123 LEN=56"),
        format!("{today} 08:00:01 {h} kernel: [ 301.1] net-fw DROP IN=eth0 OUT= {mac} SRC=203.0.113.5 DST=10.1.0.2 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=5 DF PROTO=TCP SPT=40002 DPT=443 WINDOW=64240 RES=0x00 SYN URGP=0"),
        format!("{today} 08:00:02 {h} kernel: [ 302.1] net-fw DROP IN=eth0 OUT= MAC=02:00:00:00:00:00:02:00:00:00:00:09:86:dd SRC=2001:0db8:0000:0000:0000:0000:0000:0005 DST=2001:db8:1::2 LEN=80 TC=0 HOPLIMIT=60 FLOWLBL=0 PROTO=TCP SPT=40003 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0"),
        format!("{today} 08:00:03 {h} kernel: [ 303.1] net-fw DROP IN=eth0 OUT= SRC=2001:db8::7 DST=2001:db8:1::2 LEN=80 TC=0 HOPLIMIT=60 FLOWLBL=0 PROTO=UDP SPT=5353 DPT=5353 LEN=40"),
    ]
    .iter()
    .map(|l| format!("{}\n", l))
    .collect()
}

/// Standard output of a reporting command with the parts that may
/// legitimately differ replaced: install paths, product names
/// and versions, the host name, dates, packet and byte counters.
fn normalize_stdout(t: &str, n: &Norm) -> String {
    static RES: OnceLock<Vec<(regex_lite::Regex, &'static str)>> = OnceLock::new();
    let res = RES.get_or_init(|| {
        [
            // product names and versions
            (r"\bShorewall(?:ng)?6?( [0-9][0-9A-Za-z.\-]*)? (Dump|Hits|Logwatch|Status|Saves|Zones|Policies|Mark|events|blacklist|Temporarily|IPSEC|IP |Routing|Traffic|Classifiers|NF |per-IP|Log |Connections|arptables|Action|Macro|Chain|filter|nat |mangle|raw )", "<PRODUCT> <VERSION> $2"),
            (r"\bShorewall(?:ng)?6? [0-9][0-9A-Za-z.\-]*\b", "<PRODUCT> <VERSION>"),
            (r"by Shorewall(?:ng)?6? version [^ )]+", "by <PRODUCT> version <VERSION>"),
            (r"\bShorewall(?:ng)?6? (is|has|configuration)", "<PRODUCT> $1"),
            // the generated script's progress lines (the translated lifecycle steps)
            (r"\b(Starting|Stopping|Restarting|Reloading|Clearing) Shorewall(?:ng)?6?\b", "$1 <PRODUCT>"),
            // lsmod's use counts are host-wide and change while other
            // namespaces run (module name, size, count)
            (r"(?m)^([A-Za-z0-9_]+ +[0-9]+ +)[0-9]+", "${1}<USED>"),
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
    }
    t = strip_dates(&t);
    for (re, s) in res {
        t = re.replace_all(&t, *s).into_owned();
    }
    t
}

/// `dump`'s list of loaded modules (the lines between its "Modules" heading
/// and the next empty line) replaced by `<modules>`. lsmod lists the host's
/// modules, not the namespace's, so a case running in parallel can load one
/// (xt_TRACE, for example) between the two halves of a comparison.
fn drop_loaded_modules(t: &str) -> String {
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

/// Standard error of a dynamic command: paths and product names replaced.
fn normalize_stderr(t: &str, n: &Norm) -> String {
    static RE: OnceLock<regex_lite::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| regex_lite::Regex::new(r"\bShorewall(?:ng)?6?\b").unwrap());
    re.replace_all(&n.apply(t), "<PRODUCT>").into_owned()
}

/// The accepted difference of IP_FORWARDING=On: `stop`, and `clear`, which
/// stops the firewall first, turn forwarding off (Shorewall 5.2.9 turned it
/// on). Lines of `b` that differ from the line of `a` at the same place
/// only by that are made equal: the progress message of stop_firewall
/// ("IPv4 Forwarding Disabled!" for "... Enabled") at any time, and while
/// the new firewall is stopped or cleared (`stopped`), a forwarding sysctl
/// that reads 0 for 1 (the `forward` file, and the sysctl lines of `dump`).
fn accepted_forwarding(a: &str, b: String, stopped: bool) -> String {
    let (la, lb): (Vec<&str>, Vec<&str>) = (a.lines().collect(), b.lines().collect());
    if la.len() != lb.len() {
        return b;
    }
    let sysctl = |x: &str, y: &str| {
        stopped
            && (x == "1" && y == "0"
                || ["/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"]
                    .iter()
                    .any(|f| x.trim() == format!("{} = 1", f) && y.trim() == format!("{} = 0", f) && x.len() == y.len()))
    };
    let lines: Vec<&str> = la
        .iter()
        .zip(&lb)
        .map(|(x, y)| {
            let progress = ["IPv4", "IPv6"].iter().any(|f| *x == format!("{} Forwarding Enabled", f) && *y == format!("{} Forwarding Disabled!", f));
            if progress || sysctl(x, y) {
                *x
            } else {
                *y
            }
        })
        .collect();
    let mut out = lines.join("\n");
    if b.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Accepted differences in the standard output of reporting steps, each
/// narrow and justified. Returns the two outputs with the accepted part
/// made equal.
fn accepted_stdout(label: &str, _family: u32, a: String, b: String) -> (String, String) {
    match label {
        // `show chain <chain> ...` without -t: Shorewall 5.2.9 runs
        // `iptables -t  -L <chain>` (an empty table name, "Bad argument")
        // and garbles the heading ("Chains \nChain a b"). shorewallng lists
        // the chains of the filter table, as `show <chain> ...` does.
        "show chain INPUT OUTPUT" if a.contains("<VERSION> Chains \nChain INPUT OUTPUT at") && !a.contains("Chain INPUT (policy") => {
            let ok = b.contains("<VERSION> Chains INPUT OUTPUT at") && b.contains("Chain INPUT (policy") && b.contains("Chain OUTPUT (policy");
            let mark = "<show chain without -t: broken in 5.2.9>\n".to_string();
            (mark.clone(), if ok { mark } else { b })
        }
        // `show log <regex>`: Shorewall 5.2.9 calls show_log without
        // arguments, so the regex is ignored and the last packets are
        // shown; shorewallng shows the packets that match it. Accepted: the
        // new output is the old one restricted to the matching lines.
        "show log 203.0.113" => {
            let is_packet = |l: &str| l.contains(" IN=");
            let a: String = a.lines().filter(|l| !is_packet(l) || l.contains("203.0.113")).map(|l| format!("{}\n", l)).collect();
            (a, b)
        }
        // `show capabilities` and the same report in every form of `dump`:
        // Shorewall 5.2.9 misspells four labels (two capability names, a
        // missing space, a missing name); shorewallng spells them correctly.
        // Accepted: the old output with those labels corrected. shorewallng
        // also reports whether iptables is available (IPTABLES_AVAILABLE)
        // and the nftables capabilities, which 5.2.9 does not probe.
        l if l == "show capabilities" || l.split_whitespace().any(|w| w == "dump") => (corrected_capability_labels(&a), without_nftables_capabilities(&b)),
        _ => (a, b),
    }
}

/// The capability report in `t` without what Shorewall 5.2.9 does not
/// report: the IPTABLES_AVAILABLE line and the nftables part (its heading
/// and its indented lines).
fn without_nftables_capabilities(t: &str) -> String {
    let mut out = String::new();
    let mut in_nft = false;
    for l in t.split_inclusive('\n') {
        if l.trim_end().ends_with("has detected the following nftables capabilities:") {
            in_nft = true;
            continue;
        }
        if in_nft && l.starts_with("   ") {
            continue;
        }
        in_nft = false;
        if !l.contains("(IPTABLES_AVAILABLE): ") {
            out.push_str(l);
        }
    }
    out
}

/// The capability report in `t` with Shorewall 5.2.9's misspelt labels
/// corrected, its lines sorted again as the report sorts them.
fn corrected_capability_labels(t: &str) -> String {
    let fixed = t
        .replace("(XMULIPORT):", "(XMULTIPORT):")
        .replace("(EMULIPORT):", "(EMULTIPORT):")
        .replace("IP range Match(IPRANGE_MATCH):", "IP range Match (IPRANGE_MATCH):")
        .replace("NFAcct Match:", "NFAcct Match (NFACCT_MATCH):");
    let mut lines: Vec<&str> = fixed.lines().collect();
    if let Some(h) = lines.iter().position(|l| l.ends_with("has detected the following iptables/netfilter capabilities:")) {
        let body = h + 1;
        let end = lines[body..].iter().position(|l| !l.starts_with("   ")).map_or(lines.len(), |p| body + p);
        lines[body..end].sort_unstable();
    }
    let mut out: String = lines.iter().map(|l| format!("{}\n", l)).collect();
    if !fixed.ends_with('\n') {
        out.pop();
    }
    out
}

/// Accepted differences in the standard error of steps, each narrow and
/// justified. Returns the two outputs with the accepted part made equal.
fn accepted_stderr(label: &str, family: u32, a: String, b: String) -> (String, String) {
    // `drop <address> <bad address> <address>`: shorewallng checks each
    // address before it builds a command, and stops at the bad one with
    // its own error, where 5.2.9 showed the message of iptables when it
    // failed to add the rule (docs/DIFFERENCES.md, "Dynamic commands").
    // The address before it is dropped on both sides.
    let bad = if family == 4 { "999.1.1.1" } else { "2001:db8:::1" };
    if label.starts_with("drop ") && label.contains(&format!(" {} ", bad)) {
        let ours = format!("   ERROR: {} is not an IPv{} address, network or range\n", bad, family);
        if b == ours && a.contains(bad) {
            return (b.clone(), b);
        }
    }
    (a, b)
}

/// Accepted differences in the exit status of reporting steps.
fn accepted_status(label: &str, old: &str, new: &str) -> bool {
    match label {
        // Shorewall's `show ipsec` ends with `ip xfrm state | egrep -v ...`,
        // whose status is 1 when the SAD is empty: an accident of the
        // pipeline. shorewallng exits 0.
        "show ipsec" => old == "1" && new == "0",
        // Shorewall runs `do_dump_command $@ | dump_filter_wrapper`: the
        // usage error happens in the left side of the pipeline, so the
        // command exits with the filter's status 0. shorewallng exits 2,
        // as for every other usage error.
        "dump extra" => old == "0" && new == "2",
        _ => false,
    }
}

/// Accepted differences in the exit status, from the GNU-style exit
/// statuses (docs/DIFFERENCES.md, "Exit statuses"): a run-time failure
/// exits 1 where the shell CLI exited 2, or 0 when it went on after a
/// failed rule or set member; and a generated script that fails makes the
/// command exit 1 whatever it returned (the shell CLI passed on its
/// status, 143 when the script's fatal error ends it with SIGTERM), except
/// in run and call, which pass it on as the shell CLI did. Narrow: the
/// command of the step and the status pair.
fn gnu_status(label: &str, old: &str, new: &str) -> bool {
    // a dynamic step's label is its command line, after any
    // `[DYNAMIC_BLACKLIST=...] ` prefix
    let command_line = label.rsplit("] ").next().unwrap_or(label);
    let command = command_line.split(' ').next().unwrap_or("");
    match (old, new) {
        // the dynamic commands: not running, no dynamic chain, an ipset
        // form without ipset, an iptables failure, an invalid
        // DYNAMIC_BLACKLIST, a close of an open that does not exist
        ("2", "1") if matches!(command, "drop" | "logdrop" | "reject" | "logreject" | "allow" | "blacklist" | "blacklist!" | "open" | "close" | "add" | "delete" | "iptrace" | "noiptrace") => true,
        // never started; a restore file that does not exist; a safe-*
        // whose new configuration was not accepted
        ("2", "1") => matches!(
            label,
            "stop before start"
                | "restore keep (forgotten)"
                | "STARTUP_ENABLED=No: restore still works"
                | "safe-reload of the try directory, timed out"
                | "safe-restart of the try directory, real timeout"
                | "safe-restart when stopped, refused"
                | "safe-start, timed out"
        ),
        // drop ... logreject when ip[6]tables cannot add a rule (an
        // invalid address), blacklist when ipset cannot add the address:
        // the shell CLI went on and exited 0
        ("0", "1") => matches!(command, "drop" | "logdrop" | "reject" | "logreject" | "blacklist" | "blacklist!"),
        // the generated script's fatal error (an interface that is not
        // optional)
        ("143", "1") => label == "enable (not optional)",
        // STARTUP_ENABLED: "not configured" there, a removed option here
        ("6", "1") => label == "STARTUP_ENABLED=No: start refused",
        _ => false,
    }
}

fn run_cases(filter: impl Fn(&Case) -> bool, try_safe: bool) {
    if staged().is_none() {
        return;
    }
    let mut failures = Vec::new();
    let mut notes = Vec::new();
    // CLI_SIDE_SEQ=lifecycle|try/safe|report|dynamic runs one sequence only
    let only = std::env::var("CLI_SIDE_SEQ").ok();
    let wanted = |seq: &str| only.as_deref().is_none_or(|o| o == seq);
    for case in cases().iter().filter(|c| filter(c)) {
        let deadline = Instant::now() + case_timeout();
        if wanted("lifecycle") {
            let steps = lifecycle_steps(case, &mut notes);
            failures.extend(side_by_side(case, "lifecycle", &steps, deadline));
        }
        if try_safe && wanted("try/safe") {
            failures.extend(side_by_side(case, "try/safe", &try_safe_steps(), deadline));
        }
        if wanted("report") {
            let steps = report_steps(case, &mut notes);
            failures.extend(side_by_side(case, "report", &steps, deadline));
        }
        if wanted("dynamic") {
            let steps = dynamic_steps(case, &mut notes);
            failures.extend(side_by_side(case, "dynamic", &steps, deadline));
        }
    }
    for n in &notes {
        eprintln!("note: {}", n);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

#[test]
#[ignore]
fn v4_two_interfaces() {
    run_cases(|c| c.name == "v4-two-interfaces", true);
}

#[test]
#[ignore]
fn v6_two_interfaces() {
    run_cases(|c| c.name == "v6-two-interfaces", true);
}

#[test]
#[ignore]
fn v4_providers_tc() {
    run_cases(|c| c.name == "v4-providers-tc", true);
}

#[test]
#[ignore]
fn v4_providers() {
    run_cases(|c| c.name == "v4-providers", false);
}

#[test]
#[ignore]
fn v6_providers() {
    run_cases(|c| c.name == "v6-providers", false);
}

#[test]
fn normalisation() {
    let a = "# Generated\n*filter\n:INPUT DROP [1:2]\n:b - [0:0]\n:a - [0:0]\n[5:6] -A b -j ACCEPT\n-A a -j DROP\n-A INPUT -j a\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n";
    let b = "*nat\n:PREROUTING ACCEPT [9:9]\nCOMMIT\n*filter\n:a - [0:0]\n:INPUT DROP [0:0]\n:b - [0:0]\n-A INPUT -j a\n-A a -j DROP\n-A b -j ACCEPT\nCOMMIT\n";
    assert_eq!(normalize_iptables(a), normalize_iptables(b));
    assert_ne!(normalize_iptables(a), normalize_iptables(&b.replace("-A a -j DROP", "-A a -j ACCEPT")));
    assert_eq!(strip_dates("Restored Sat 12 Dec 2026 12:34:00 PM CST from /v/restore Sat Dec 12 12:34:07 CST 2026\n"), "Restored <date> from /v/restore <date>\n");
    assert_eq!(diff("f", "a\nb\nc\n", "a\nc\nd\n"), "f differs (- original, + shorewallng):\n- b\n+ d\n");
    let modules = |m: &str| format!("Neighbors\n\nx\n\nModules\n\n{}\n<PRODUCT> has detected\nModules\nkept\n", m);
    let want = modules("<modules>\n");
    assert_eq!(drop_loaded_modules(&modules("nf_conntrack 1 2\nxt_TRACE 3 0\n")), want);
    assert_eq!(drop_loaded_modules(&modules("nf_conntrack 1 2\n")), want);
    assert_eq!(drop_loaded_modules(&modules("")), want);
}

#[test]
fn the_nftables_capabilities_are_left_out_of_the_comparison() {
    let report = "X has detected the following iptables/netfilter capabilities:\n   NAT (NAT_ENABLED): Available\n   iptables (IPTABLES_AVAILABLE): Available\n   Kernel Version (KERNELVERSION): 61200\nX has detected the following nftables capabilities:\n   nft (NFT_AVAILABLE): Available\n   nft Version (NFT_VERSION): 1.0.9\n\nNext\n";
    assert_eq!(without_nftables_capabilities(report), "X has detected the following iptables/netfilter capabilities:\n   NAT (NAT_ENABLED): Available\n   Kernel Version (KERNELVERSION): 61200\n\nNext\n");
}

#[test]
fn gnu_status_differences_are_narrow() {
    assert!(gnu_status("drop 203.0.113.1", "2", "1"));
    assert!(gnu_status("[DYNAMIC_BLACKLIST=bogus] drop 203.0.113.1", "2", "1"));
    assert!(gnu_status("safe-start, timed out", "2", "1"));
    assert!(gnu_status("enable (not optional)", "143", "1"));
    assert!(gnu_status("drop 203.0.113.2 999.1.1.1 203.0.113.6", "0", "1"));
    assert!(gnu_status("[DYNAMIC_BLACKLIST=ipset] blacklist 203.0.113.1", "0", "1"));
    // run and call pass the status on, as the shell CLI does
    assert!(!gnu_status("call", "143", "1"));
    assert!(!gnu_status("run", "0", "1"));
    assert!(!gnu_status("allow 203.0.113.1", "0", "1"));
    assert!(!gnu_status("stop", "0", "1"));
    assert!(gnu_status("STARTUP_ENABLED=No: start refused", "6", "1"));
    assert!(!gnu_status("start", "6", "1"));
    // other pairs, and other commands, are still differences
    assert!(!gnu_status("drop 203.0.113.1", "1", "0"));
    assert!(!gnu_status("open all all", "0", "1"));
    assert!(!gnu_status("drop 203.0.113.1", "1", "2"));
    assert!(!gnu_status("start", "2", "1"));
    assert!(!gnu_status("show zones", "2", "1"));
    assert!(!gnu_status("run", "143", "1"));
}

#[test]
fn new_syntax_rewrites_only_the_replaced_forms() {
    for (old, new) in [
        ("$CLI -v0 restart", "$CLI --verbosity=0 restart"),
        ("$CLI -v-1 status", "$CLI --verbosity=-1 status"),
        ("$CLI -qv2x -VV -qV show", "$CLI -qx --verbosity=2 -vv -qv show"),
        ("$CLI nolock restart", "$CLI --nolock restart"),
        ("$CLI - status", "$CLI -- status"),
        ("$CLI -q-x status", "$CLI -q status"),
        ("$CLI -cq $CFG status", "$CLI -c $CFG status"),
        ("$CLI co $CFG out", "$CLI compile $CFG out"),
        ("$CLI ck -r", "$CLI check -r"),
        ("$CLI logwatch -30", "$CLI logwatch -- -30"),
        ("$CLI logwatch -m -30", "$CLI logwatch -m -- -30"),
        ("$CLI show -x- log", "$CLI show -x -- log"),
        ("$CLI restart -n- $CFG", "$CLI restart -n -- $CFG"),
        ("$CLI start - $CFG", "$CLI start -- $CFG"),
        ("sleep 3 | $CLI safe-restart -t 1s $TRY; $CLI -v2 status", "sleep 3 | $CLI safe-restart -t 1s $TRY; $CLI --verbosity=2 status"),
    ] {
        assert_eq!(new_syntax(old), new, "{}", old);
        assert_eq!(new_syntax(new), new, "{}", new);
    }
    // no other step reaches shorewallng in a replaced form, or is changed
    let mut notes = Vec::new();
    let mut n = 0;
    for case in cases() {
        let mut steps = lifecycle_steps(&case, &mut notes);
        steps.extend(try_safe_steps());
        steps.extend(report_steps(&case, &mut notes));
        steps.extend(dynamic_steps(&case, &mut notes));
        for st in &steps {
            assert_eq!(new_syntax(&st.new), st.new, "{}: {}", case.name, st.label);
            if st.translated {
                assert_ne!(st.old, st.new, "{}", st.label);
                n += 1;
            }
        }
    }
    assert!(n > 0);
}

/// A driver that does not finish is killed at the deadline, with the
/// children of its steps (the process group).
#[test]
fn driver_deadline() {
    if !netns_usable() {
        return;
    }
    let w = tempfile::tempdir().unwrap();
    let script = w.path().join("driver.sh");
    std::fs::write(&script, "sleep 300 & sleep 300\n").unwrap();
    let t = Instant::now();
    let r = run_driver(&script, Instant::now() + Duration::from_secs(1));
    assert!(r.is_err_and(|e| e.contains("timeout")));
    assert!(t.elapsed() < Duration::from_secs(10));
    std::fs::write(&script, "echo ok >&2\n").unwrap();
    assert_eq!(run_driver(&script, Instant::now() + Duration::from_secs(30)).unwrap(), "ok\n");
}
