// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in kernel acceptance test: compile a sample configuration, then start and
//! stop the generated script inside an unprivileged user+network+mount namespace
//! (`unshare -rnm`). The host firewall and network configuration are never
//! touched: iptables only ever runs inside the new namespace, /var/log and /run
//! are private tmpfs mounts there, and VARDIR is a temporary directory.
//!
//! Run with `make test-kernel` (or `cargo test --test kernel -- --ignored`).

#[path = "support/restore_args.rs"]
mod restore_args;
// the configurations of tests/cases, copied
#[path = "support/cases.rs"]
mod cases;
// the command sequences and their transcripts (tests/golden-kernel)
#[path = "support/sequences.rs"]
mod sequences;

use std::path::Path;
use std::process::Command;

fn netns_usable() -> bool {
    Command::new("unshare").args(["-rnm", "sh", "-c", "iptables-save >/dev/null 2>&1 && ip link add d0 type dummy"]).status().map(|s| s.success()).unwrap_or(false)
}

fn run_case(case: &str, family: u32, probe: bool) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(stdout) = start_stop(&root.join("tests/cases").join(case).join("config"), family, probe, "") else { return };
    let count = |tag: &str| -> usize { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()).unwrap_or(0) };
    let started = count("STARTED ");
    let stopped = count("STOPPED ");
    eprintln!("{}: {} rules after start, {} after stop", case, started, stopped);
    assert!(started > 20, "too few rules after start ({})\n{}", started, stdout);
    assert!(stopped < started, "stop did not replace the ruleset\n{}", stdout);
}

/// Compile the configuration in `config` (probing the capabilities inside
/// the namespace when `probe`), then start and stop the script in a
/// namespace, running the shell commands `checks` in between. The script's
/// standard output, with `STARTED <rules>`, the `iptables-save` output after
/// start between `SAVE-BEGIN` and `SAVE-END` lines, the output of `checks`
/// and `STOPPED <rules>`; None when namespaces are not usable here.
fn start_stop(config: &Path, family: u32, probe: bool, checks: &str) -> Option<String> {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return None;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    cases::copy_config(config, &cfg);
    if probe {
        let _ = std::fs::remove_file(cfg.join("capabilities"));
    }
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
    let script = tmp.path().join("firewall");
    let compile = format!(
        "{} --family={} --rc={} --share-dir={} compile -c {} {}",
        env!("CARGO_BIN_EXE_shorewallng"),
        family,
        rc.display(),
        root.join("share").display(),
        cfg.display(),
        script.display()
    );
    // with probing, the compiler itself runs iptables: only inside the namespace
    let out = if probe { Command::new("unshare").args(["-rn", "sh", "-c", &compile]).output().unwrap() } else { Command::new("sh").args(["-c", &compile]).output().unwrap() };
    assert!(out.status.success(), "compile failed: {}", String::from_utf8_lossy(&out.stderr));
    let (save, a1, a2, gw, nodad) = if family == 4 {
        ("iptables-save", "10.1.0.2/24", "192.168.1.1/24", "10.1.0.1", "")
    } else {
        ("ip6tables-save", "2001:db8:1::2/64", "2001:db8:2::1/64", "2001:db8:1::1", " nodad")
    };
    let s = script.display();
    let stub = cases::stub_logger_mounts();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add {a1} dev eth0{nodad}; ip addr add {a2} dev eth1{nodad}; ip link set eth0 up; ip link set eth1 up; \
         ip route add default via {gw} dev eth0 || true; \
         {s} start; echo STARTED $({save} | grep -c '^-A'); \
         echo SAVE-BEGIN; {save}; echo SAVE-END; \
         {checks} \
         {s} stop; echo STOPPED $({save} | grep -c '^-A')"
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    Some(stdout)
}

#[test]
#[ignore]
fn start_stop_v4_two_interfaces() {
    run_case("v4-two-interfaces", 4, false);
}

#[test]
#[ignore]
fn start_stop_v6_two_interfaces() {
    run_case("v6-two-interfaces", 6, false);
}

#[test]
#[ignore]
fn probe_then_start_stop_v4() {
    run_case("v4-two-interfaces", 4, true);
}

#[test]
#[ignore]
fn probe_then_start_stop_v6() {
    run_case("v6-two-interfaces", 6, true);
}

/// Rule comments and log prefixes with `"`, `$(...)`, `$VAR`, back-quotes,
/// backslashes and runs of spaces (the golden case `extra/comments`): the
/// script loads them with iptables-restore (in here-documents and in the
/// `printf` lines of run-time loops), and `iptables-save` shows each of them
/// exactly as written in the configuration; nothing in them was run.
#[test]
#[ignore]
fn comments_and_log_prefixes_read_back_literally() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(stdout) = start_stop(&root.join("tests/golden/extra/comments/config"), 4, true, "") else { return };
    let save: Vec<&str> = stdout.lines().skip_while(|l| *l != "SAVE-BEGIN").skip(1).take_while(|l| *l != "SAVE-END").collect();
    let comments: Vec<String> = save.iter().flat_map(|l| restore_args::option_values(l, "--comment")).collect();
    let prefixes: Vec<String> = save.iter().flat_map(|l| restore_args::option_values(l, "--log-prefix")).collect();
    for want in [
        "Allow web \"quoted\" $(id) `id` back\\slash $HOME a        b",
        "dnat \"x\" \\y $(id)",
        "snat \"q\" $(id) `id` a        b \\x",
    ] {
        assert!(comments.iter().any(|c| c == want), "comment {:?} not read back; comments: {:?}", want, comments);
    }
    for p in ["$(id)`\\loc-fw:ACCEPT tag ", "$(id)`\\net_dnat:DNAT tag ", "$(id)`\\INPUT:REJECT "] {
        assert!(prefixes.iter().any(|x| x == p), "log prefix {:?} not read back; prefixes: {:?}", p, prefixes);
    }
    // no comment or log prefix was expanded or run: every one that is not a
    // plain word comes from the configuration
    assert!(!save.iter().any(|l| l.contains("uid=")), "a command ran:\n{}", save.join("\n"));
}

/// Shell functions for the loopback checks: `ping_to ADDR` prints `PING ADDR
/// ok|fail`; `tcp_to ADDR PORT` connects (nothing listens) and prints `TCP
/// ADDR PORT` and what happened: `refused` (the SYN was accepted and answered
/// with a reset, or rejected with one), `timeout` (dropped), `eperm` or
/// `open`.
const LOOPBACK_CHECKS: &str = r#"ping_to() { if ping -c1 -W2 "$1" >/dev/null 2>&1; then echo "PING $1 ok"; else echo "PING $1 fail"; fi; };
tcp_to() { r=$( (timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1) && echo " rc=0" || echo " rc=$?");
  case "$r" in *rc=0) x=open;; *rc=124) x=timeout;; *refused*) x=refused;; *'not permitted'*) x=eperm;; *) x="other $r";; esac;
  echo "TCP $1 $2 $x"; };"#;

/// A loopback zone on `lo` (the golden cases `extra/loopback-zone` and
/// `extra/loopback-zone-v6`): traffic from the firewall to itself goes
/// through the firewall-to-loopback rules on the way out and the
/// loopback-to-firewall rules on the way in, and follows their policies;
/// REDIRECT from the loopback zone takes effect. Only inside the namespace.
#[test]
#[ignore]
fn loopback_zone_traffic_follows_the_policy() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // (family, case, checks, expected lines)
    let cases: [(u32, &str, &str, &[&str]); 2] = [
        (
            4,
            "loopback-zone",
            "ping_to 127.0.0.1; ping_to 127.0.0.2; ping_to 10.1.0.2; tcp_to 127.0.0.1 22; tcp_to 127.0.0.1 2222; tcp_to 127.0.0.1 23; tcp_to 127.0.0.1 2227; tcp_to 10.1.0.2 22;",
            &[
                // $FW -> lb ACCEPT; lb -> $FW: echo request accepted by a rule
                "PING 127.0.0.1 ok",
                // $FW -> lb2 has the all-all REJECT policy
                "PING 127.0.0.2 fail",
                // the firewall's own address is reached through lo as well
                "PING 10.1.0.2 ok",
                // lb -> $FW ACCEPT rule: the closed port answers with a reset
                "TCP 127.0.0.1 22 refused",
                // lb -> $FW DROP policy
                "TCP 127.0.0.1 2222 timeout",
                // $FW -> lb DROP rule, on the way out
                "TCP 127.0.0.1 23 timeout",
                // REDIRECT 2227 -> 2226, accepted by the rule's ACCEPT part
                "TCP 127.0.0.1 2227 refused",
                "TCP 10.1.0.2 22 refused",
            ],
        ),
        (
            6,
            "loopback-zone-v6",
            "ping_to 2001:db8:1::2; tcp_to ::1 22; tcp_to ::1 23; tcp_to 2001:db8:1::2 2222; tcp_to 2001:db8:1::2 2227; tcp_to 2001:db8:1::2 22;",
            &[
                // lb -> $FW: echo request accepted by a rule
                "PING 2001:db8:1::2 ok",
                // ::1 is the nested zone 'self': self -> $FW ACCEPT rule
                "TCP ::1 22 refused",
                // $FW -> self DROP rule, on the way out (self -> $FW would
                // reject it with a reset)
                "TCP ::1 23 timeout",
                // lb -> $FW DROP policy
                "TCP 2001:db8:1::2 2222 timeout",
                // REDIRECT 2227 -> 2226, accepted by the rule's ACCEPT part
                "TCP 2001:db8:1::2 2227 refused",
                // no rule for lb -> $FW 22: the DROP policy
                "TCP 2001:db8:1::2 22 timeout",
            ],
        ),
    ];
    for (family, case, checks, want) in cases {
        let config = root.join("tests/golden/extra").join(case).join("config");
        let Some(stdout) = start_stop(&config, family, true, &format!("{} {}", LOOPBACK_CHECKS.replace('\n', " "), checks)) else { return };
        let save: Vec<&str> = stdout.lines().skip_while(|l| *l != "SAVE-BEGIN").skip(1).take_while(|l| *l != "SAVE-END").collect();
        // no blanket ACCEPT of loopback traffic: it goes to the zone's chains
        assert!(save.contains(&"-A INPUT -i lo -j lo_in") && save.contains(&"-A OUTPUT -o lo -j lo_out"), "{}: loopback jumps missing\n{}", case, save.join("\n"));
        assert!(!save.iter().any(|l| l.starts_with("-A INPUT") && l.contains(" -i lo") && l.ends_with("-j ACCEPT")), "{}: loopback traffic accepted unconditionally\n{}", case, save.join("\n"));
        let results: Vec<&str> = stdout.lines().filter(|l| l.starts_with("PING ") || l.starts_with("TCP ")).collect();
        eprintln!("{}: {:?}", case, results);
        assert_eq!(results, want.to_vec(), "{}\n{}", case, stdout);
    }
}

/// Providers and traffic shaping: two tracked, balanced providers plus HTB
/// shaping on the local interface (and simple TC on nothing else). Checks
/// that `start` creates the provider routing tables, rules and qdiscs, and
/// that `stop` removes them again. Everything runs in the namespace.
#[test]
#[ignore]
fn start_stop_v4_providers_and_tc() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    for f in ["zones", "policy", "rules"] {
        std::fs::copy(root.join("tests/cases/v4-tc-script/config").join(f), cfg.join(f)).unwrap();
    }
    let conf = std::fs::read_to_string(root.join("tests/cases/v4-tc-htb/config/shorewallng.conf")).unwrap();
    let conf = conf.replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No").replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=");
    std::fs::write(cfg.join("shorewallng.conf"), conf).unwrap();
    let files = [
        ("interfaces", "?FORMAT 2\nnet eth0 -\nnet eth1 -\nloc eth2 routeback\n"),
        ("providers", "ISP1 1 1 - eth0 10.1.0.1 track,balance\nISP2 2 2 - eth1 10.2.0.1 track,balance=2\n"),
        ("rtrules", "192.168.1.0/24 - ISP1 1000\n"),
        ("routes", "ISP2 10.20.0.0/16 10.2.0.254\n"),
        ("tcdevices", "eth2 - 100mbit\n"),
        ("tcclasses", "eth2:10 1 50mbit full 1 default\neth2:20 2 10mbit 20mbit 2 tcp-ack\n"),
        ("tcfilters", "eth2:20 - - tcp 22\n"),
        ("snat", "MASQUERADE 192.168.1.0/24 eth0\nMASQUERADE 192.168.1.0/24 eth1\n"),
    ];
    for (n, t) in files {
        std::fs::write(cfg.join(n), t).unwrap();
    }
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
    let script = tmp.path().join("firewall");
    let compile = format!(
        "{} --family=4 --rc={} --share-dir={} compile -c {} {}",
        env!("CARGO_BIN_EXE_shorewallng"),
        rc.display(),
        root.join("share").display(),
        cfg.display(),
        script.display()
    );
    // the compiler probes the capabilities: only inside a namespace
    let out = Command::new("unshare").args(["-rn", "sh", "-c", &compile]).output().unwrap();
    assert!(out.status.success(), "compile failed: {}", String::from_utf8_lossy(&out.stderr));
    let s = script.display();
    let stub = cases::stub_logger_mounts();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         for i in 0 1 2; do ip link add eth$i type dummy; done; \
         ip addr add 10.1.0.2/24 dev eth0; ip addr add 10.2.0.2/24 dev eth1; ip addr add 192.168.1.1/24 dev eth2; \
         for i in 0 1 2; do ip link set eth$i up; done; \
         {s} start; \
         echo RULES $(ip rule show | grep -c 'lookup [12]\\b'); \
         echo QDISC $(tc qdisc show dev eth2 | grep -c htb); \
         echo CLASSES $(tc class show dev eth2 | grep -c htb); \
         echo TABLE1 $(ip route show table 1 | grep -c default); \
         echo DEFAULT $(ip route show | grep -c '^default'); \
         echo MANGLE $(iptables-save -t mangle | grep -c -- '-j MARK'); \
         {s} stop; \
         echo STOPRULES $(ip rule show | grep -c 'lookup [12]\\b'); \
         echo STOPQDISC $(tc qdisc show dev eth2 | grep -c htb)"
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let count = |tag: &str| -> usize { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()).unwrap_or(0) };
    eprintln!("providers/tc: {}", stdout.lines().filter(|l| l.chars().next().is_some_and(|c| c.is_ascii_uppercase())).collect::<Vec<_>>().join(", "));
    assert!(count("RULES ") >= 3, "provider routing rules missing\n{}", stdout);
    assert_eq!(count("QDISC "), 1, "htb qdisc missing\n{}", stdout);
    assert!(count("CLASSES ") >= 3, "htb classes missing\n{}", stdout);
    assert_eq!(count("TABLE1 "), 1, "provider table 1 has no default route\n{}", stdout);
    assert_eq!(count("DEFAULT "), 1, "no balanced default route\n{}", stdout);
    assert!(count("MANGLE ") >= 2, "route marking rules missing\n{}", stdout);
    assert_eq!(count("STOPRULES "), 0, "stop left provider rules\n{}", stdout);
}

/// Basic tcfilters (BASIC_FILTERS=Yes) on networks: a DEST network written
/// with host bits (`10.1.2.3/8`) and an IPv6 network, whose full 32-bit words
/// and partial word the kernel compares as (data & mask) == value. A probe to
/// an address in the network is put in the filter's class; one outside it is
/// not.
#[test]
#[ignore]
fn basic_filters_match_their_networks() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // family, zone type, address of eth0, filter DEST, probe outside, probe inside
    let cases = [
        (4, "ipv4", "10.0.0.1/8", "10.1.2.3/8", "172.16.0.9", "10.9.9.9"),
        (6, "ipv6", "2001:db8::1/32", "2001:db8:abcd::5/40", "2001:db8:1200::9", "2001:db8:ab12::9"),
    ];
    for (family, ztype, addr, dest, outside, inside) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        let conf_name = if family == 4 { "shorewallng.conf" } else { "shorewallng6.conf" };
        let case = if family == 4 { "v4-tc-htb" } else { "v6-tc" };
        let conf = std::fs::read_to_string(root.join("tests/cases").join(case).join("config").join(conf_name)).unwrap();
        let conf = conf
            .replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No")
            .replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=")
            .replace("BASIC_FILTERS=No", "BASIC_FILTERS=Yes");
        std::fs::write(cfg.join(conf_name), conf).unwrap();
        let files = [
            ("zones", format!("fw firewall\nnet {}\n", ztype)),
            ("interfaces", "?FORMAT 2\nnet eth0 -\n".to_string()),
            ("policy", "$FW all ACCEPT\nnet all DROP\nall all DROP\n".to_string()),
            ("rules", String::new()),
            ("tcdevices", "eth0 - 100mbit\n".to_string()),
            ("tcclasses", "eth0:10 1 50mbit full 1 default\neth0:20 2 10mbit full 2\n".to_string()),
            ("tcfilters", format!("eth0:20 - {} -\n", dest)),
        ];
        for (n, t) in files {
            std::fs::write(cfg.join(n), t).unwrap();
        }
        let rc = tmp.path().join("rc");
        std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
        let script = tmp.path().join("firewall");
        let compile = format!(
            "{} --family={} --rc={} --share-dir={} compile -c {} {}",
            env!("CARGO_BIN_EXE_shorewallng"),
            family,
            rc.display(),
            root.join("share").display(),
            cfg.display(),
            script.display()
        );
        let out = Command::new("unshare").args(["-rn", "sh", "-c", &compile]).output().unwrap();
        assert!(out.status.success(), "compile failed: {}", String::from_utf8_lossy(&out.stderr));
        let s = script.display();
        let stub = cases::stub_logger_mounts();
        let (ping, nodad, other) = if family == 4 { ("ping -4", "", "172.16.0.1/12") } else { ("ping -6", " nodad", "2001:db8:1200::1/40") };
        let body = format!(
            "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
             ip link add eth0 type dummy; ip addr add {addr} dev eth0{nodad}; ip addr add {other} dev eth0{nodad}; ip link set eth0 up; \
             {s} start; \
             sent() {{ tc -s class show dev eth0 | awk '/^class [a-z]+ 1:20 /{{f=1; next}} f && /Sent/{{print $4; exit}}'; }}; \
             {ping} -c1 -W1 {outside} >/dev/null 2>&1 || true; echo OUTSIDE $(sent); \
             {ping} -c1 -W1 {inside} >/dev/null 2>&1 || true; echo INSIDE $(sent); \
             tc filter show dev eth0 | grep -c basic | sed 's/^/FILTERS /'; \
             {s} stop"
        );
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        let count = |tag: &str| -> Option<u64> { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()) };
        eprintln!("basic filter {}: {}", dest, stdout.lines().filter(|l| l.chars().next().is_some_and(|c| c.is_ascii_uppercase())).collect::<Vec<_>>().join(", "));
        assert!(count("FILTERS ").unwrap_or(0) >= 1, "{}: no basic filter\n{}", dest, stdout);
        assert_eq!(count("OUTSIDE "), Some(0), "{}: a probe to {} was classified\n{}", dest, outside, stdout);
        assert!(count("INSIDE ").unwrap_or(0) >= 1, "{}: the probe to {} was not classified\n{}", dest, inside, stdout);
    }
}

/// Basic tcfilters (BASIC_FILTERS=Yes) with a PROTO (and DEST PORT) or a
/// TOS: the IPv4 protocol is read at offset 9 and the next header at 6, the
/// IPv4 TOS byte at offset 1 and the IPv6 traffic class from the 16 bits at
/// offset 0. A probe that the filter describes is put in its class; one
/// that it does not describe is not.
#[test]
#[ignore]
fn basic_filters_match_protocol_and_tos() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tcp80 = |dst: &str| format!("timeout 2 bash -c 'exec 3<>/dev/tcp/{}/80' 2>/dev/null || true", dst);
    let (v4, v6) = ("10.9.9.9", "2001:db8:ab12::9");
    // family, tcfilters line, probe outside, probe inside
    let cases = [
        (4, "eth0:20 - - tcp 80", format!("ping -4 -c1 -W1 {v4}"), tcp80(v4)),
        (4, "eth0:20 - - - - - 0x10", format!("ping -4 -c1 -W1 {v4}"), format!("ping -4 -c1 -W1 -Q 0x10 {v4}")),
        (6, "eth0:20 - - tcp 80", format!("ping -6 -c1 -W1 {v6}"), tcp80(v6)),
        (6, "eth0:20 - - - - - 0x10", format!("ping -6 -c1 -W1 {v6}"), format!("ping -6 -c1 -W1 -Q 0x10 {v6}")),
    ];
    let mut failures = Vec::new();
    for (family, filter, outside, inside) in cases {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        let conf_name = if family == 4 { "shorewallng.conf" } else { "shorewallng6.conf" };
        let case = if family == 4 { "v4-tc-htb" } else { "v6-tc" };
        let conf = std::fs::read_to_string(root.join("tests/cases").join(case).join("config").join(conf_name)).unwrap();
        let conf = conf
            .replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No")
            .replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=")
            .replace("BASIC_FILTERS=No", "BASIC_FILTERS=Yes");
        std::fs::write(cfg.join(conf_name), conf).unwrap();
        let ztype = if family == 4 { "ipv4" } else { "ipv6" };
        let files = [
            ("zones", format!("fw firewall\nnet {}\n", ztype)),
            ("interfaces", "?FORMAT 2\nnet eth0 -\n".to_string()),
            ("policy", "$FW all ACCEPT\nnet all DROP\nall all DROP\n".to_string()),
            ("rules", String::new()),
            ("tcdevices", "eth0 - 100mbit\n".to_string()),
            ("tcclasses", "eth0:10 1 50mbit full 1 default\neth0:20 2 10mbit full 2\n".to_string()),
            ("tcfilters", format!("{}\n", filter)),
        ];
        for (n, t) in files {
            std::fs::write(cfg.join(n), t).unwrap();
        }
        let rc = tmp.path().join("rc");
        std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
        let script = tmp.path().join("firewall");
        let compile = format!(
            "{} --family={} --rc={} --share-dir={} compile -c {} {}",
            env!("CARGO_BIN_EXE_shorewallng"),
            family,
            rc.display(),
            root.join("share").display(),
            cfg.display(),
            script.display()
        );
        let out = Command::new("unshare").args(["-rn", "sh", "-c", &compile]).output().unwrap();
        assert!(out.status.success(), "compile failed: {}", String::from_utf8_lossy(&out.stderr));
        let s = script.display();
        let stub = cases::stub_logger_mounts();
        let (addr, nodad) = if family == 4 { ("10.0.0.1/8", "") } else { ("2001:db8::1/32", " nodad") };
        let body = format!(
            "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
             ip link add eth0 type dummy; ip addr add {addr} dev eth0{nodad}; ip link set eth0 up; \
             {s} start; \
             sent() {{ tc -s class show dev eth0 | awk '/^class [a-z]+ 1:20 /{{f=1; next}} f && /Sent/{{print $4; exit}}'; }}; \
             {outside} >/dev/null 2>&1 || true; echo OUTSIDE $(sent); \
             {inside} >/dev/null 2>&1 || true; echo INSIDE $(sent); \
             tc filter show dev eth0 | grep -c basic | sed 's/^/FILTERS /'; \
             {s} stop"
        );
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        let count = |tag: &str| -> Option<u64> { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()) };
        eprintln!("IPv{} basic filter '{}': {}", family, filter, stdout.lines().filter(|l| l.chars().next().is_some_and(|c| c.is_ascii_uppercase())).collect::<Vec<_>>().join(", "));
        if count("FILTERS ").unwrap_or(0) == 0 {
            failures.push(format!("IPv{family} '{filter}': no basic filter\n{stdout}"));
        }
        if count("OUTSIDE ") != Some(0) {
            failures.push(format!("IPv{family} '{filter}': '{outside}' was classified\n{stdout}"));
        }
        if count("INSIDE ").unwrap_or(0) == 0 {
            failures.push(format!("IPv{family} '{filter}': '{inside}' was not classified\n{stdout}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Starts a firewall with one tcfilters line on a dummy `eth0` (classes 1:10,
/// the default, and 1:20) inside `unshare -rnm`, runs each probe and returns
/// the number of filters of the filter kind (`basic` or `u32`) and the
/// packets each probe added to class 1:20, with the start's output.
fn tc_filter_probes(family: u8, basic: bool, filter: &str, probes: &[String]) -> (u64, Vec<u64>, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    let conf_name = if family == 4 { "shorewallng.conf" } else { "shorewallng6.conf" };
    let case = if family == 4 { "v4-tc-htb" } else { "v6-tc" };
    let conf = std::fs::read_to_string(root.join("tests/cases").join(case).join("config").join(conf_name)).unwrap();
    let conf = conf
        .replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No")
        .replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=")
        .replace("BASIC_FILTERS=No", if basic { "BASIC_FILTERS=Yes" } else { "BASIC_FILTERS=No" });
    std::fs::write(cfg.join(conf_name), conf).unwrap();
    let ztype = if family == 4 { "ipv4" } else { "ipv6" };
    let files = [
        ("zones", format!("fw firewall\nnet {}\n", ztype)),
        ("interfaces", "?FORMAT 2\nnet eth0 -\n".to_string()),
        ("policy", "$FW all ACCEPT\nnet all DROP\nall all DROP\n".to_string()),
        ("rules", String::new()),
        ("tcdevices", "eth0 - 100mbit\n".to_string()),
        ("tcclasses", "eth0:10 1 50mbit full 1 default\neth0:20 2 10mbit full 2\n".to_string()),
        ("tcfilters", format!("{}\n", filter)),
    ];
    for (n, t) in files {
        std::fs::write(cfg.join(n), t).unwrap();
    }
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
    let script = tmp.path().join("firewall");
    let compile = format!(
        "{} --family={} --rc={} --share-dir={} compile -c {} {}",
        env!("CARGO_BIN_EXE_shorewallng"),
        family,
        rc.display(),
        root.join("share").display(),
        cfg.display(),
        script.display()
    );
    let out = Command::new("unshare").args(["-rn", "sh", "-c", &compile]).output().unwrap();
    assert!(out.status.success(), "compile failed: {}", String::from_utf8_lossy(&out.stderr));
    let s = script.display();
    let stub = cases::stub_logger_mounts();
    let (addr, nodad) = if family == 4 { ("10.0.0.1/8", "") } else { ("2001:db8::1/32", " nodad") };
    let kind = if basic { "basic" } else { "u32" };
    let mut body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip addr add {addr} dev eth0{nodad}; ip link set eth0 up; \
         {s} start; \
         sent() {{ tc -s class show dev eth0 | awk '/^class [a-z]+ 1:20 /{{f=1; next}} f && /Sent/{{print $4; exit}}'; }}; \
         echo FILTERS $(tc filter show dev eth0 | grep -c ' {kind} '); "
    );
    for (i, p) in probes.iter().enumerate() {
        body.push_str(&format!("b=$(sent); {p} >/dev/null 2>&1 || true; echo PROBE{i} $(( $(sent) - b )); "));
    }
    body.push_str(&format!("{s} stop"));
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let count = |tag: &str| -> u64 { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()).unwrap_or(0) };
    let counts = (0..probes.len()).map(|i| count(&format!("PROBE{i} "))).collect();
    (count("FILTERS "), counts, stdout)
}

/// tcfilters with a SOURCE PORT: with a DEST PORT (basic filters compare
/// the source port with its value), as a range, alone with an empty DEST PORT
/// (`dport=""`, an omitted column) in basic and u32 filters, and for IPv6.
/// Each probe must be classified exactly when the filter describes it.
#[test]
#[ignore]
fn tc_filters_match_source_ports() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let nc_ok = Command::new("sh").args(["-c", "nc -h 2>&1 | grep -q -- '-p source_port'"]).status().is_ok_and(|s| s.success());
    if !nc_ok {
        eprintln!("an nc with -p (OpenBSD netcat) is not installed; skipping");
        return;
    }
    let (v4, v6) = ("10.9.9.9", "2001:db8:ab12::9");
    let tcp = |fam: u8, sport: u16, dport: u16| {
        let dst = if fam == 4 { v4 } else { v6 };
        format!("nc -{fam} -z -w1 -p {sport} {dst} {dport}")
    };
    let udp = |sport: u16, dport: u16| format!("echo x | nc -4 -u -w1 -p {sport} {v4} {dport}");
    // family, basic filter, tcfilters line, (probe, classified)
    let cases = [
        (4, true, "eth0:20 - - tcp 80 1000", vec![(tcp(4, 1000, 80), true), (tcp(4, 1001, 80), false), (tcp(4, 1002, 81), false)]),
        (4, true, "eth0:20 - - tcp 80 1024:65535", vec![(tcp(4, 1003, 80), false), (tcp(4, 40000, 80), true)]),
        (4, true, "eth0:20 - - udp ; dport=\"\" sport=1000", vec![(udp(1000, 53), true), (udp(1001, 53), false)]),
        (4, false, "eth0:20 - - udp ; dport=\"\" sport=1000", vec![(udp(1000, 53), true), (udp(1001, 53), false)]),
        (6, true, "eth0:20 - - tcp 80 1004", vec![(tcp(6, 1004, 80), true), (tcp(6, 1005, 80), false)]),
    ];
    let mut failures = Vec::new();
    for (family, basic, filter, probes) in cases {
        let cmds: Vec<String> = probes.iter().map(|(p, _)| p.clone()).collect();
        let (filters, counts, stdout) = tc_filter_probes(family, basic, filter, &cmds);
        eprintln!("IPv{} {} filter '{}': {} filters, probes {:?}", family, if basic { "basic" } else { "u32" }, filter, filters, counts);
        if filters == 0 {
            failures.push(format!("IPv{family} '{filter}': no filter\n{stdout}"));
        }
        for ((probe, inside), n) in probes.iter().zip(counts) {
            if *inside && n == 0 {
                failures.push(format!("IPv{family} '{filter}': '{probe}' was not classified"));
            } else if !*inside && n != 0 {
                failures.push(format!("IPv{family} '{filter}': '{probe}' was classified"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// IPv6 rtrules with an `interface:network` SOURCE.
/// The generated `iif <dev> from <net>` rules must be accepted by `ip -6 rule
/// add` in the namespace on `start`, map the logical interface (LOC_IF) to its
/// physical name (eth1), and be removed again on `stop`.
#[test]
#[ignore]
fn start_stop_v6_rtrules_interface_network() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    cases::copy_config(&root.join("tests/cases/v6-two-interfaces/config"), &cfg);
    let files = [
        ("providers", "ISP1 1 1 - NET_IF 2001:db8:1::1 track\n"),
        ("rtrules", "LOC_IF:[2001:db8:2::]/64 - ISP1 1000\nLOC_IF:[2001:db8:2::5] - ISP1 1001\nLOC_IF:<2001:db8:3::/64> 2001:db8:9::/48 ISP1 1002\n"),
    ];
    for (n, t) in files {
        std::fs::write(cfg.join(n), t).unwrap();
    }
    // the sample fixture lacks the provider capabilities: probe them instead
    std::fs::remove_file(cfg.join("capabilities")).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
    let script = tmp.path().join("firewall");
    let compile = format!(
        "{} --family=6 --rc={} --share-dir={} compile -c {} {}",
        env!("CARGO_BIN_EXE_shorewallng"),
        rc.display(),
        root.join("share").display(),
        cfg.display(),
        script.display()
    );
    // the compiler probes the capabilities: only inside a namespace
    let out = Command::new("unshare").args(["-rn", "sh", "-c", &compile]).output().unwrap();
    assert!(out.status.success(), "compile failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(&script).unwrap();
    assert!(text.contains("run_ip rule add iif eth1 from 2001:db8:2::/64 to ::/0 pref 1000 table 1"), "rule not emitted");
    let s = script.display();
    let stub = cases::stub_logger_mounts();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add 2001:db8:1::2/64 dev eth0 nodad; ip addr add 2001:db8:2::1/64 dev eth1 nodad; \
         ip link set eth0 up; ip link set eth1 up; \
         {s} start; \
         ip -6 rule show | sed 's/^/RULE /'; \
         echo IIF $(ip -6 rule show | grep -c 'iif eth1 lookup 1'); \
         {s} stop; \
         echo STOPIIF $(ip -6 rule show | grep -c 'iif eth1')"
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let count = |tag: &str| -> usize { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()).unwrap_or(0) };
    eprintln!("v6 rtrules:\n{}", stdout);
    for want in ["from 2001:db8:2::/64 iif eth1 lookup 1", "from 2001:db8:2::5 iif eth1 lookup 1", "from 2001:db8:3::/64 to 2001:db8:9::/48 iif eth1 lookup 1"] {
        assert!(stdout.lines().any(|l| l.starts_with("RULE ") && l.contains(want)), "rule '{}' not in the kernel\n{}", want, stdout);
    }
    assert_eq!(count("IIF "), 3, "expected 3 iif rules\n{}", stdout);
    assert_eq!(count("STOPIIF "), 0, "stop left the iif rules\n{}", stdout);
}

/// `show capabilities` and `show -f capabilities` probe the kernel inside the
/// namespace; the capabilities file they write compiles a sample
/// configuration. Outside the namespace (not root) the command is refused.
#[test]
#[ignore]
fn show_capabilities_in_namespace() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_shorewallng");
    for (family, case) in [(4, "v4-two-interfaces"), (6, "v6-two-interfaces")] {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("cfg");
        cases::copy_config(&root.join("tests/cases").join(case).join("config"), &cfg);
        let _ = std::fs::remove_file(cfg.join("capabilities"));
        let rc = tmp.path().join("rc");
        std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", tmp.path().display())).unwrap();
        let caps = tmp.path().join("caps");
        let common = format!("{} -{} --rc={} --share-dir={} -c {}", bin, family, rc.display(), root.join("share").display(), cfg.display());
        let script = format!("{common} show -f capabilities > {caps} && {common} show capabilities", caps = caps.display());
        let out = Command::new("unshare").args(["-rn", "sh", "-c", &script]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}: show capabilities failed:\n{}\n{}", case, stdout, String::from_utf8_lossy(&out.stderr));
        let product = if family == 4 { "shorewallng" } else { "shorewallng6" };
        assert!(stdout.starts_with(&format!("{} has detected the following iptables/netfilter capabilities:\n", product)), "{}", stdout);
        assert!(stdout.contains("   Multi-port Match (MULTIPORT): Available"), "{}", stdout);
        let file = std::fs::read_to_string(&caps).unwrap();
        assert!(file.contains("\nMULTIPORT=Yes\n") && file.contains("\nKERNELVERSION="), "{}", file);
        // the file is a valid capabilities file for the compiler
        let out = Command::new(bin)
            .arg(format!("--family={}", family))
            .args(["--test", "--share-dir"])
            .arg(root.join("share"))
            .arg("--capabilities")
            .arg(&caps)
            .arg("check")
            .arg(&cfg)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}: check with the probed capabilities failed:\n{}", case, String::from_utf8_lossy(&out.stderr));
        // not root: refused, a failure
        let out = Command::new("sh").args(["-c", &format!("{common} show capabilities")]).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("may only be run by root"));
    }
}

/// The capability probe covers both back ends, whatever is installed: with
/// iptables and nft; with iptables alone (NFT names a missing program); with
/// nft alone and with neither (a PATH without iptables). `show -f
/// capabilities` and `show capabilities` record a missing program's group as
/// None and its capabilities as empty; without iptables the conntrack
/// helpers still come from nft, and the tc and ip capabilities are still
/// probed. The files compile for the back ends they record (the nftables
/// back end also without iptables), and a compile that probes needs only
/// the program of its back end (the default, nftables, also when BACKEND
/// is empty). The nftables probe leaves no table behind.
#[test]
#[ignore]
fn capabilities_of_both_back_ends() {
    use shorewallng::config::capabilities::{Cap, CapGroup};
    if !netns_usable() || !Command::new("unshare").args(["-rn", "sh", "-c", "nft list tables"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn with iptables and nft is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_shorewallng");
    for (family, case) in [(4, "v4-two-interfaces"), (6, "v6-two-interfaces")] {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let conf_name = if family == 4 { "shorewallng.conf" } else { "shorewallng6.conf" };
        // the configuration with a setting added to its .conf file
        let config = |name: &str, line: &str| {
            let cfg = t.join(name);
            cases::copy_config(&root.join("tests/cases").join(case).join("config"), &cfg);
            let _ = std::fs::remove_file(cfg.join("capabilities"));
            let conf = cfg.join(conf_name);
            let text = std::fs::read_to_string(&conf).unwrap();
            std::fs::write(&conf, format!("{text}{line}\n")).unwrap();
            cfg.display().to_string()
        };
        let (cfg, nonft, nftables) = (config("cfg", ""), config("nonft", "NFT=/nonexistent/nft"), config("nftables", "BACKEND=nftables"));
        // BACKEND empty (after the copy's BACKEND=iptables): the default, nftables
        let default = config("default", "BACKEND=");
        let rc = t.join("rc");
        std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", t.display())).unwrap();
        std::fs::create_dir_all(t.join("bin-nft")).unwrap();
        std::fs::create_dir_all(t.join("bin-none")).unwrap();
        let common = format!("{} -{} --rc={} --share-dir={}", bin, family, rc.display(), root.join("share").display());
        let compile = format!("{} --family={} --rc={} --share-dir={} compile", bin, family, rc.display(), root.join("share").display());
        let body = format!(
            "ln -s \"$(command -v nft)\" {t}/bin-nft/nft; \
             for run in 'both::{cfg}' 'nonft::{nonft}' 'noipt:{t}/bin-nft:{cfg}' 'none:{t}/bin-none:{nonft}'; do \
               name=${{run%%:*}}; rest=${{run#*:}}; path=${{rest%%:*}}; c=${{rest#*:}}; \
               ( if [ -n \"$path\" ]; then PATH=$path; fi; \
                 {common} -c $c show -f capabilities > {t}/out-$name 2> {t}/out-$name.err && {common} -c $c show capabilities > {t}/out-$name.report 2>> {t}/out-$name.err ); \
               echo SHOW $name $?; \
             done; \
             for b in both noipt; do \
               {compile} --capabilities={t}/out-$b {cfg} {t}/fw-$b-ipt 2> {t}/out-$b.ipt.err; echo FILE-IPT $b $?; \
               {compile} --capabilities={t}/out-$b {nftables} {t}/fw-$b-nft 2> {t}/out-$b.nft.err; echo FILE-NFT $b $?; \
             done; \
             (PATH={t}/bin-nft; {compile} {cfg} {t}/fw 2> {t}/out-probe.ipt.err; echo PROBE-IPT $?; {compile} {nftables} {t}/fw-probe-nft 2> {t}/out-probe.nft.err; echo PROBE-NFT $?; {compile} {default} {t}/fw-probe-default 2> {t}/out-probe.default.err; echo PROBE-DEFAULT $?); \
             echo PROBE-TABLES $(nft list tables | grep -c shorewallng_probe)",
            t = t.display()
        );
        let out = Command::new("unshare").args(["-rn", "sh", "-c", &body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let read = |n: &str| std::fs::read_to_string(t.join(format!("out-{n}"))).unwrap_or_default();
        for name in ["both", "nonft", "noipt", "none"] {
            assert!(stdout.lines().any(|l| l == format!("SHOW {name} 0")), "{case}: {name}:\n{stdout}\n{}", read(&format!("{name}.err")));
        }
        let value = |name: &str, cap: Cap| -> String {
            let file = read(name);
            file.lines().find_map(|l| l.strip_prefix(&format!("{}=", cap.name()))).unwrap_or_else(|| panic!("{case}: {name}: no {} in\n{file}", cap.name())).to_string()
        };
        let group = |name: &str, g: CapGroup| -> Vec<(Cap, String)> { Cap::ALL.iter().filter(|c| c.group() == g && !c.is_availability() && *c != &Cap::LogOptions).map(|&c| (c, value(name, c))).collect() };
        let empty = |name: &str, g: CapGroup| group(name, g).into_iter().all(|(_, v)| v.is_empty());
        // both programs
        assert_eq!((value("both", Cap::IptablesAvailable), value("both", Cap::NftAvailable)), ("Yes".into(), "Yes".into()), "{case}");
        assert_eq!(value("both", Cap::Multiport), "Yes", "{case}");
        assert!(!value("both", Cap::NftVersion).is_empty() && value("both", Cap::NftNat) == "Yes", "{case}");
        // iptables alone
        assert_eq!((value("nonft", Cap::IptablesAvailable), value("nonft", Cap::NftAvailable)), ("Yes".into(), "None".into()), "{case}");
        assert!(empty("nonft", CapGroup::Nftables) && value("nonft", Cap::Multiport) == "Yes", "{case}");
        // nft alone: the helpers from nft as with both, the tools as with
        // both, the rest of the iptables part empty
        assert_eq!((value("noipt", Cap::IptablesAvailable), value("noipt", Cap::NftAvailable)), ("None".into(), "Yes".into()), "{case}");
        assert!(empty("noipt", CapGroup::Iptables), "{case}:\n{}", read("noipt"));
        for g in [CapGroup::Kernel, CapGroup::Tool, CapGroup::Nftables] {
            assert_eq!(group("noipt", g), group("both", g), "{case}: {g:?}");
        }
        // neither
        assert_eq!((value("none", Cap::IptablesAvailable), value("none", Cap::NftAvailable)), ("None".into(), "None".into()), "{case}");
        assert!(empty("none", CapGroup::Iptables) && empty("none", CapGroup::Nftables) && empty("none", CapGroup::Kernel), "{case}");
        // the reports say the same
        let tool = if family == 4 { "iptables" } else { "ip6tables" };
        for (name, ipt, nft) in [("both", "Available", "Available"), ("nonft", "Available", "None"), ("noipt", "None", "Available"), ("none", "None", "None")] {
            let report = read(&format!("{name}.report"));
            assert!(report.contains(&format!("\n   {tool} (IPTABLES_AVAILABLE): {ipt}\n")), "{case}: {name}:\n{report}");
            assert!(report.contains(&format!("has detected the following nftables capabilities:\n   nft (NFT_AVAILABLE): {nft}\n")), "{case}: {name}:\n{report}");
        }
        // the files compile for the back ends they record
        let status = |tag: &str| stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse::<i32>().ok());
        assert_eq!(status("FILE-IPT both "), Some(0), "{case}: {}", read("both.ipt.err"));
        assert_eq!(status("FILE-NFT both "), Some(0), "{case}: {}", read("both.nft.err"));
        assert_eq!(status("FILE-IPT noipt "), Some(1), "{case}");
        assert!(read("noipt.ipt.err").contains(&format!("records {tool} as not available (IPTABLES_AVAILABLE=None); BACKEND=iptables needs it")), "{case}: {}", read("noipt.ipt.err"));
        // without iptables the nftables back end compiles: the features of
        // the configuration go by the nftables capabilities
        assert_eq!(status("FILE-NFT noipt "), Some(0), "{case}: {}", read("noipt.nft.err"));
        // probing without iptables: the iptables back end needs it, the
        // nftables back end does not
        assert_eq!(status("PROBE-IPT "), Some(1), "{case}");
        assert!(read("probe.ipt.err").contains(&format!("Can't find {tool} executable (and no capabilities file was given)")), "{case}: {}", read("probe.ipt.err"));
        assert_eq!(status("PROBE-NFT "), Some(0), "{case}: {}", read("probe.nft.err"));
        // and so does a configuration that leaves BACKEND empty
        assert_eq!(status("PROBE-DEFAULT "), Some(0), "{case}: {}", read("probe.default.err"));
        let script = std::fs::read_to_string(t.join("fw-probe-default")).unwrap();
        assert!(script.lines().take(10).any(|l| l == shorewallng::backend::NFTABLES_HEADER), "{case}");
        assert_eq!(status("PROBE-TABLES "), Some(0), "{case}: {stdout}");
    }
}

/// BACKEND=nftables through the CLI, inside the namespace, for each
/// family: `start` loads shorewallng's table (and nothing of iptables) with
/// the chain that says it is started, and `status` says so; the state file
/// and the start time are written. A `reload` after changing the table by
/// hand (a set element added, a rule deleted, a rule and a chain added)
/// gives the table that `start` gave, and so does one after the table was
/// made again with a base chain of another priority and policy (a
/// known state). The rules of the dynamic blacklist chain survive
/// `reload`, `restart` and `stop`/`start`. `stop` loads the stopped
/// ruleset; a reload that nft refuses (an NFT wrapper that refuses the
/// ruleset) leaves the stopped ruleset, and one whose stopped ruleset is
/// refused too leaves the ruleset that was there: never an empty table.
/// `clear` deletes the table. A table of the same family that is not
/// shorewallng's goes with the first load; tables of the other family and
/// `inet` tables stay. IPTABLES (IP6TABLES), set to a program that does not
/// exist, is ignored with a warning from each command.
#[test]
#[ignore]
fn nftables_back_end_lifecycle() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    for (case, family) in [("v4-two-interfaces", 4), ("v6-two-interfaces", 6)] {
        nftables_lifecycle(case, family);
    }
}

/// A listing without the chain that says the firewall is started, and
/// without empty lines.
fn without_started_chain(listing: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for l in listing.lines() {
        if l == "\tchain .kshorewallng {" {
            skip = true;
        } else if skip && l == "\t}" {
            skip = false;
        } else if !skip && !l.is_empty() {
            out.push_str(l);
            out.push('\n');
        }
    }
    out
}

fn nftables_lifecycle(case: &str, family: u32) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let (dir, conf, fam, other, a1, a2, gw, nodad, blocked) = if family == 4 {
        ("shorewallng", "shorewallng.conf", "ip", "ip6", "10.1.0.2/24", "192.168.1.1/24", "10.1.0.1", "", "192.0.2.9")
    } else {
        ("shorewallng6", "shorewallng6.conf", "ip6", "ip", "2001:db8:1::2/64", "2001:db8:2::1/64", "2001:db8:1::1", " nodad", "2001:db8:9::9")
    };
    let etc = tmp.path().join("etc").join(dir);
    let c = cases::Case::load(&root.join("tests/cases"), case);
    cases::copy_config(&c.config_dir(), &etc);
    std::fs::copy(c.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
    let conf = etc.join(conf);
    let text = std::fs::read_to_string(&conf).unwrap();
    // a setting that the nftables back end ignores
    let iptables_opt = if family == 4 { "IPTABLES" } else { "IP6TABLES" };
    std::fs::write(&conf, format!("{text}BACKEND=nftables\n{iptables_opt}=/nonexistent/iptables\n")).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n")).unwrap();
    // nft, refusing the ruleset of a start or reload; and also the stopped one
    write_script(&tmp.path().join("nft-refuses"), "#!/bin/sh\ncase \"$*\" in *.nft-input*) echo 'refused' >&2; exit 1;; esac\nexec nft \"$@\"\n");
    write_script(&tmp.path().join("nft-refuses-all"), "#!/bin/sh\ncase \"$*\" in *.nft-input*|*.nft-stop-input*) echo 'refused' >&2; exit 1;; esac\nexec nft \"$@\"\n");
    let cli = format!("{} --family={} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), family, rc.display(), root.join("share").display());
    let stub = cases::stub_logger_mounts();
    let var = format!("{t}/var/{dir}");
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add {a1} dev eth0{nodad}; ip addr add {a2} dev eth1{nodad}; ip link set eth0 up; ip link set eth1 up; \
         ip route add default via {gw} dev eth0 || true; \
         nft add table {fam} mine; nft add chain {fam} mine keep; nft add table {other} theirs; nft add table inet both; \
         run() {{ tag=$1; shift; if \"$@\" > {t}/$tag.out 2> {t}/$tag.err; then echo \"$tag 0\"; else echo \"$tag $?\"; fi; }}; \
         listing() {{ nft -s list table {fam} shorewallng > {t}/$1 2>/dev/null && echo \"$1 $(grep -c \"$(printf '^\\t\\t')\" {t}/$1)\" || echo \"$1 none\"; }}; \
         started() {{ nft list chain {fam} shorewallng .kshorewallng >/dev/null 2>&1 && echo \"$1 yes\" || echo \"$1 no\"; }}; \
         dynamic() {{ echo \"$1 $(nft list chain {fam} shorewallng .kdynamic 2>/dev/null | grep -c '{blocked} counter packets 0 bytes 0 drop')\"; }}; \
         run start {cli} start; listing after-start; started started-1; run status-1 {cli} status; \
         echo STATE-STARTED $(cut -d' ' -f1 {var}/state) $(test -s {var}/restarted && echo restarted); \
         echo TABLES-STARTED $(nft list tables | LC_ALL=C sort | tr '\\n' ' '); \
         nft add element {fam} shorewallng hashlimit.lograte '{{ {blocked} }}'; \
         nft delete rule {fam} shorewallng INPUT handle $(nft -a list chain {fam} shorewallng INPUT | sed -n '/chain /!s/.* # handle //p' | head -1); \
         nft add rule {fam} shorewallng INPUT accept; nft add chain {fam} shorewallng extra; \
         run reload {cli} reload; listing after-reload; started started-2; \
         nft delete table {fam} shorewallng; nft add table {fam} shorewallng; \
         nft add chain {fam} shorewallng INPUT '{{ type filter hook input priority 10; policy drop; }}'; \
         run reload-remade {cli} reload; listing after-reload-remade; started started-remade; \
         nft add rule {fam} shorewallng .kdynamic {fam} saddr {blocked} counter drop; dynamic dynamic-added; \
         run reload-dynamic {cli} reload; dynamic dynamic-reloaded; run restart {cli} restart; dynamic dynamic-restarted; \
         run stop {cli} stop; listing after-stop; started started-3; run status-2 {cli} status; \
         echo STATE-STOPPED $(cut -d' ' -f1 {var}/state); \
         run start-again {cli} start; started started-4; dynamic dynamic-started; \
         nft delete rule {fam} shorewallng .kdynamic handle $(nft -a list chain {fam} shorewallng .kdynamic | sed -n '/chain /!s/.* # handle //p' | head -1); \
         listing after-start-again; \
         echo NFT={t}/nft-refuses-all >> {conf}; run reload-refused-all {cli} reload; listing after-refused-all; started started-refused-all; \
         sed -i '$d' {conf}; run start-third {cli} start; \
         echo NFT={t}/nft-refuses >> {conf}; run reload-refused {cli} reload; listing after-refused; started started-5; \
         sed -i '$d' {conf}; run clear {cli} clear; listing after-clear; started started-6; run status-3 {cli} status; \
         echo STATE-CLEARED $(cut -d' ' -f1 {var}/state); \
         echo TABLES-CLEARED $(nft list tables | LC_ALL=C sort | tr '\\n' ' '); \
         echo IPTABLES $({ipt}-save 2>/dev/null | grep -c '^-A' || true)",
        conf = conf.display(),
        ipt = if family == 4 { "iptables" } else { "ip6tables" },
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{case}:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let value = |tag: &str| -> String { stdout.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").to_string() };
    let err = |tag: &str| std::fs::read_to_string(tmp.path().join(format!("{tag}.err"))).unwrap_or_default();
    for tag in ["start", "reload", "reload-remade", "reload-dynamic", "restart", "stop", "start-again", "start-third", "clear", "status-1"] {
        assert_eq!(value(tag), "0", "{case}: {tag}: {}\n{stdout}", err(tag));
    }
    for tag in ["reload-refused", "reload-refused-all"] {
        assert_eq!(value(tag), "1", "{case}: {tag}: {}\n{stdout}", err(tag));
        assert!(err(tag).contains("ERROR: nft Failed. Input is in "), "{case}: {tag}: {}", err(tag));
    }
    // status: running, then stopped, then cleared (3)
    assert_eq!((value("status-2"), value("status-3")), ("3".to_string(), "3".to_string()), "{case}\n{stdout}");
    assert_eq!(value("STATE-STARTED"), "Started restarted", "{case}\n{stdout}");
    assert_eq!((value("STATE-STOPPED"), value("STATE-CLEARED")), ("Stopped".to_string(), "Cleared".to_string()), "{case}\n{stdout}");
    let rules = |tag: &str| -> usize { value(tag).parse().unwrap_or_else(|_| panic!("{case}: {tag}: {}\n{stdout}", value(tag))) };
    assert!(rules("after-start") > 20, "{case}: too few rules after start\n{stdout}");
    assert!(rules("after-stop") < rules("after-start") && rules("after-stop") > 0, "{case}: stop did not load the stopped ruleset\n{stdout}");
    let read = |f: &str| std::fs::read_to_string(tmp.path().join(f)).unwrap();
    assert_eq!(read("after-start"), read("after-reload"), "{case}: the reload did not give the table that start gave");
    assert_eq!(read("after-start"), read("after-reload-remade"), "{case}: the reload did not give the table that start gave after the table was made again");
    assert_eq!(read("after-start"), read("after-start-again"), "{case}: a start after the dynamic rules did not give the table of the first start");
    for tag in ["dynamic-added", "dynamic-reloaded", "dynamic-restarted", "dynamic-started"] {
        assert_eq!(value(tag), "1", "{case}: {tag}: the dynamic blacklist rule was not carried over\n{stdout}");
    }
    assert_eq!(read("after-stop"), read("after-refused"), "{case}: a refused reload did not leave the stopped ruleset");
    assert_eq!(without_started_chain(&read("after-start")), without_started_chain(&read("after-refused-all")), "{case}: a reload whose stopped ruleset was refused too did not leave the ruleset that was there");
    assert_eq!(value("after-clear"), "none", "{case}: clear left the table\n{stdout}");
    for (tag, want) in [("started-1", "yes"), ("started-2", "yes"), ("started-remade", "yes"), ("started-3", "no"), ("started-4", "yes"), ("started-refused-all", "no"), ("started-5", "no"), ("started-6", "no")] {
        assert_eq!(value(tag), want, "{case}: {tag}\n{stdout}");
    }
    // the table of the same family went with the first load; the other
    // family's and the inet table stay; nothing of iptables was loaded
    let tables = |list: &[String]| -> String {
        let mut v = list.to_vec();
        v.sort();
        v.join(" ")
    };
    assert_eq!(value("TABLES-STARTED"), tables(&[format!("table {fam} shorewallng"), format!("table {other} theirs"), "table inet both".into()]), "{case}\n{stdout}");
    assert_eq!(value("TABLES-CLEARED"), tables(&[format!("table {other} theirs"), "table inet both".into()]), "{case}\n{stdout}");
    assert_eq!(value("IPTABLES"), "0", "{case}\n{stdout}");
    let warning = format!("   WARNING: {}:{}: {iptables_opt} {}\n", conf.display(), text.lines().count() + 2, shorewallng::backend::NFTABLES_IGNORES);
    for tag in ["start", "reload", "stop", "clear"] {
        assert_eq!(err(tag).matches(&warning).count(), 1, "{case}: {tag}: {}", err(tag));
        assert!(!err(tag).contains("ERROR"), "{case}: {tag}: {}", err(tag));
    }
}

/// The reports with the nftables back end, run with a PATH that has no
/// iptables (and no IPTABLES setting): `status`, `show` (tables, chains,
/// `-l`, `-b`, a missing chain), `dump`, and `reset` of chains and of the
/// whole table, whose effect is read from nft's JSON listing with
/// shorewallng's reader; a bad table name and a missing chain in `reset`.
/// The chains reset have rules with anonymous sets (a port list added to
/// the case, and rules merged by OPTIMIZE category 16), on which `nft
/// reset rules` of nft 1.0.9 crashes unless the set elements are loaded;
/// the port list's rule has counted packets before the reset.
#[test]
#[ignore]
fn nftables_reports() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    for (case, family) in [("v4-two-interfaces", 4), ("v6-two-interfaces", 6)] {
        nftables_reports_of(case, family);
    }
}

fn nftables_reports_of(case: &str, family: u32) {
    use shorewallng::backend::nftables::listing::Listing;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    // the address in the net zone that the port list's packets go to, and
    // a chain whose rules are reset with a rule merged into one with an
    // anonymous set
    let (dir, conf, fam, a1, a2, nodad, lo, net_host, url_host, merged) = if family == 4 {
        ("shorewallng", "shorewallng.conf", "ip", "10.1.0.2/24", "192.168.1.1/24", "", "127.0.0.1", "10.1.0.9", "10.1.0.9", "OUTPUT")
    } else {
        ("shorewallng6", "shorewallng6.conf", "ip6", "2001:db8:1::2/64", "2001:db8:2::1/64", " nodad", "::1", "2001:db8:1::9", "[2001:db8:1::9]", "AllowICMPs")
    };
    let reset_chains = if merged == "OUTPUT" { "OUTPUT fw-net".to_string() } else { format!("OUTPUT fw-net {merged}") };
    let etc = tmp.path().join("etc").join(dir);
    let c = cases::Case::load(&root.join("tests/cases"), case);
    cases::copy_config(&c.config_dir(), &etc);
    std::fs::copy(c.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
    let conf = etc.join(conf);
    let text = std::fs::read_to_string(&conf).unwrap();
    assert!(!text.lines().any(|l| l.starts_with("IPTABLES=") && l.len() > 9 || l.starts_with("IP6TABLES=") && l.len() > 10), "{case}: IPTABLES is set");
    std::fs::write(&conf, format!("{text}BACKEND=nftables\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\n")).unwrap();
    // a port list: `tcp dport { 80, 443 }` in fw-net
    let rules = etc.join("rules");
    let text = std::fs::read_to_string(&rules).unwrap();
    std::fs::write(&rules, format!("{text}ACCEPT\t$FW\tnet\ttcp\t80,443\n")).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n")).unwrap();
    std::fs::create_dir_all(tmp.path().join("nobin")).unwrap();
    std::fs::write(tmp.path().join("log"), "").unwrap();
    // the CLI without iptables in its PATH (the script has the configuration's)
    let cli = format!("env PATH={t}/nobin {} --family={} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), family, rc.display(), root.join("share").display());
    let stub = cases::stub_logger_mounts();
    let var = format!("{t}/var/{dir}");
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add {a1} dev eth0{nodad}; ip addr add {a2} dev eth1{nodad}; ip link set eth0 up; ip link set eth1 up; \
         run() {{ tag=$1; shift; if \"$@\" > {t}/$tag.out 2> {t}/$tag.err; then echo \"$tag 0\"; else echo \"$tag $?\"; fi; }}; \
         json() {{ nft -j list table {fam} shorewallng > {t}/$1.json; }}; \
         run start {cli} start; run status {cli} status; \
         run show {cli} show; run show-mangle {cli} show mangle; run show-chain {cli} show chain INPUT reject; \
         run show-l {cli} show -l chain INPUT; run show-missing {cli} show nosuch; \
         run dump {cli} dump --log-file={t}/log; \
         ping -c2 -W1 {lo} >/dev/null 2>&1 || true; \
         echo POKE $(command -v nc || command -v curl || echo none); \
         if command -v nc; then nc -z -w1 {net_host} 80; nc -z -w1 {net_host} 443; else curl -s -m1 http://{url_host}:80/; curl -s -m1 http://{url_host}:443/; fi > /dev/null 2>&1 || true; \
         json before; run show-b {cli} show -b; \
         run reset-chain {cli} reset {reset_chains}; json after-chain; \
         rm -f {var}/restarted; run reset {cli} reset; json after-reset; echo RESTARTED $(test -s {var}/restarted && echo yes); \
         run reset-bad {cli} reset bogus:INPUT; run reset-missing {cli} reset nosuch; \
         run clear {cli} clear; run reset-cleared {cli} reset; \
         echo IPTABLES $({ipt}-save 2>/dev/null | grep -c '^-A' || true)",
        ipt = if family == 4 { "iptables" } else { "ip6tables" },
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{case}:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let value = |tag: &str| -> String { stdout.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").to_string() };
    let read = |f: &str| std::fs::read_to_string(tmp.path().join(f)).unwrap_or_default();
    for (tag, want) in [("start", "0"), ("status", "0"), ("show", "0"), ("show-mangle", "0"), ("show-chain", "0"), ("show-l", "0"), ("show-missing", "1"), ("dump", "0"), ("show-b", "0"), ("reset-chain", "0"), ("reset", "0"), ("reset-bad", "1"), ("reset-missing", "0"), ("clear", "0"), ("reset-cleared", "1")] {
        assert_eq!(value(tag), want, "{case}: {tag}: {}{}\n{stdout}", read(&format!("{tag}.out")), read(&format!("{tag}.err")));
    }
    let head = format!("table {fam} shorewallng {{");
    let chains = |f: &str| -> Vec<String> { read(f).lines().filter_map(|l| l.strip_prefix("\tchain ")).filter_map(|l| l.split(' ').next()).map(str::to_string).collect() };
    assert!(read("status.out").contains("is running"), "{case}: {}", read("status.out"));
    assert!(read("show.out").contains(&head) && chains("show.out").contains(&"INPUT".to_string()), "{case}: {}", read("show.out"));
    assert!(chains("show.out").iter().all(|c| !c.contains('/')), "{case}: show lists other tables' chains: {:?}", chains("show.out"));
    assert_eq!(chains("show-mangle.out"), ["mangle/FORWARD"], "{case}");
    assert_eq!(chains("show-chain.out"), ["INPUT", ".kreject"], "{case}");
    assert!(read("show-l.out").contains("# handle "), "{case}: {}", read("show-l.out"));
    assert!(read("show-missing.err").contains("Chain 'nosuch' is not recognized by nft"), "{case}: {}", read("show-missing.err"));
    assert!(read("dump.out").contains(" Dump at ") && read("dump.out").contains(&head) && read("dump.out").contains("\tset "), "{case}: {}", read("dump.out"));
    // the counters, from nft's JSON listing
    let counted = |f: &str, chain: &str| -> u64 {
        let l = Listing::read(&read(f)).unwrap_or_else(|e| panic!("{case}: {f}: {e}"));
        l.rules(fam, "shorewallng").filter(|r| chain.is_empty() || r.chain == chain).filter_map(|r| r.counter).map(|c| c.0).sum()
    };
    assert!(counted("before.json", "INPUT") > 0 && counted("before.json", "OUTPUT") > 0, "{case}: the loopback packets were not counted");
    let brief = read("show-b.out");
    assert!(brief.contains("meta iiftype loopback") && !brief.contains("counter packets 0 "), "{case}: {}", brief);
    // the chains reset have rules with anonymous sets; the port list's
    // rule counted the packets sent to the net zone
    // (the field matched by each rule with an anonymous set, its counter)
    let anonymous = |f: &str, chain: &str| -> Vec<(String, Option<(u64, u64)>)> {
        let l = Listing::read(&read(f)).unwrap_or_else(|e| panic!("{case}: {f}: {e}"));
        l.rules(fam, "shorewallng")
            .filter(|r| r.chain == chain)
            .filter_map(|r| {
                let m = r.expr.iter().filter_map(|e| e.get("match")).find(|m| m.get("right").and_then(|r| r.get("set")).is_some())?;
                let field = m.get("left").and_then(|l| l.get("payload").or_else(|| l.get("fib"))).and_then(|p| p.str_of("field").or_else(|| p.str_of("result"))).unwrap_or("");
                Some((field.to_string(), r.counter))
            })
            .collect()
    };
    let ports: Vec<_> = anonymous("before.json", "fw-net").into_iter().filter(|(f, _)| f == "dport").collect();
    assert_eq!(ports.len(), 1, "{case}: the port list in fw-net\n{}", read("before.json"));
    assert!(anonymous("before.json", merged).iter().any(|(f, _)| f != "dport"), "{case}: no merged rule with an anonymous set in {merged}\n{}", read("before.json"));
    if value("POKE") == "none" {
        eprintln!("{case}: neither nc nor curl; the port list's counter is not checked before the reset");
    } else {
        assert!(ports[0].1.is_some_and(|c| c.0 > 0), "{case}: the packets to ports 80 and 443 were not counted\n{stdout}");
    }
    for chain in ["OUTPUT", "fw-net", merged] {
        assert_eq!(counted("after-chain.json", chain), 0, "{case}: reset {chain}");
        assert!(read("reset-chain.out").contains(&format!("Completed counter reset of chain {chain}\n")), "{case}: {}", read("reset-chain.out"));
    }
    assert!(counted("after-chain.json", "INPUT") > 0, "{case}: reset OUTPUT reset INPUT too");
    for tag in ["reset-chain", "reset"] {
        assert_eq!(read(&format!("{tag}.err")), "", "{case}: {tag}");
    }
    assert_eq!(counted("after-reset.json", ""), 0, "{case}: reset");
    assert_eq!(value("RESTARTED"), "yes", "{case}");
    assert!(read("reset-bad.err").contains("Invalid table name (bogus)"), "{case}: {}", read("reset-bad.err"));
    assert!(read("reset-missing.err").contains("WARNING: chain .knosuch does not exist"), "{case}: {}", read("reset-missing.err"));
    assert!(read("reset-cleared.err").contains("is not running"), "{case}: {}", read("reset-cleared.err"));
    assert_eq!(value("IPTABLES"), "0", "{case}\n{stdout}");
}

/// BACKEND=nftables starts with an iptables program in PATH that does not
/// work (as OpenWrt leaves /usr/sbin/iptables, a link to a busybox without
/// the applet, when the iptables packages are removed), probing the
/// capabilities (no capabilities file): `start`, `status`, `show
/// capabilities` (which shows iptables as None) and `clear`. The same
/// configuration with BACKEND=iptables stops at the probe's state match
/// error.
#[test]
#[ignore]
fn nftables_starts_with_an_iptables_that_does_not_work() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    for (case, family) in [("v4-two-interfaces", 4), ("v6-two-interfaces", 6)] {
        nftables_with_a_broken_iptables(case, family);
    }
}

fn nftables_with_a_broken_iptables(case: &str, family: u32) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let (dir, conf_name, fam, a1, a2, nodad, tool) = if family == 4 {
        ("shorewallng", "shorewallng.conf", "ip", "10.1.0.2/24", "192.168.1.1/24", "", "iptables")
    } else {
        ("shorewallng6", "shorewallng6.conf", "ip6", "2001:db8:1::2/64", "2001:db8:2::1/64", " nodad", "ip6tables")
    };
    // every iptables program answers as busybox does without the applet,
    // and notes that it ran
    let broken = tmp.path().join("broken");
    std::fs::create_dir_all(&broken).unwrap();
    for p in ["iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "iptables-save", "ip6tables-save", "iptables-legacy-save", "ip6tables-legacy-save"] {
        let f = broken.join(p);
        std::fs::write(&f, format!("#!/bin/sh\necho \"$0 $*\" >> {t}/calls\necho \"{p}: applet not found\" >&2\nexit 127\n")).unwrap();
        std::fs::set_permissions(&f, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    let path = format!("{t}/broken:/sbin:/bin:/usr/sbin:/usr/bin");
    let c = cases::Case::load(&root.join("tests/cases"), case);
    let config = |name: &str, backend: &str| -> String {
        let etc = tmp.path().join(name).join(dir);
        cases::copy_config(&c.config_dir(), &etc);
        let _ = std::fs::remove_file(etc.join("capabilities"));
        let conf = etc.join(conf_name);
        let text: String = std::fs::read_to_string(&conf).unwrap().lines().filter(|l| !l.starts_with("BACKEND=")).map(|l| format!("{l}\n")).collect();
        std::fs::write(&conf, format!("{text}BACKEND={backend}\nPATH={path}\n")).unwrap();
        let rc = tmp.path().join(format!("{name}.rc"));
        std::fs::write(&rc, format!("CONFDIR={t}/{name}\nVARLIB={t}/{name}-var\n")).unwrap();
        format!("env PATH={path} {} --family={} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), family, rc.display(), root.join("share").display())
    };
    let (nft, ipt) = (config("nft", "nftables"), config("ipt", "iptables"));
    let stub = cases::stub_logger_mounts();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add {a1} dev eth0{nodad}; ip addr add {a2} dev eth1{nodad}; ip link set eth0 up; ip link set eth1 up; \
         run() {{ tag=$1; shift; if \"$@\" > {t}/$tag.out 2> {t}/$tag.err; then echo \"$tag 0\"; else echo \"$tag $?\"; fi; }}; \
         run start {nft} start; echo TABLE $(nft list tables | grep -c \"^table {fam} shorewallng$\" || true); \
         run status {nft} status; run caps {nft} show capabilities; run clear {nft} clear; \
         echo CLEARED $(nft list tables | grep -c \"^table {fam} shorewallng$\" || true); \
         run ipt-start {ipt} start"
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{case}:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let value = |tag: &str| -> String { stdout.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").to_string() };
    let read = |f: &str| std::fs::read_to_string(tmp.path().join(f)).unwrap_or_default();
    for (tag, want) in [("start", "0"), ("TABLE", "1"), ("status", "0"), ("caps", "0"), ("clear", "0"), ("CLEARED", "0"), ("ipt-start", "1")] {
        assert_eq!(value(tag), want, "{case}: {tag}: {}{}\n{stdout}", read(&format!("{tag}.out")), read(&format!("{tag}.err")));
    }
    assert!(read("status.out").contains("is running"), "{case}: {}", read("status.out"));
    assert!(read("caps.out").contains(&format!("\n   {tool} (IPTABLES_AVAILABLE): None\n")), "{case}: {}", read("caps.out"));
    assert!(read("caps.out").contains("   nft (NFT_AVAILABLE): Available\n"), "{case}: {}", read("caps.out"));
    // nothing about iptables on the way, but the probe did try it
    for tag in ["start", "status", "caps", "clear"] {
        assert!(!read(&format!("{tag}.err")).contains("applet") && !read(&format!("{tag}.out")).contains("applet"), "{case}: {tag}: {}", read(&format!("{tag}.err")));
    }
    assert!(read("calls").lines().any(|l| l.starts_with(&format!("{t}/broken/{tool} -N fooX"))), "{case}: {}", read("calls"));
    assert!(read("ipt-start.err").contains(&format!("Your kernel/iptables ({t}/broken/{tool}) do not include state match support")), "{case}: {}", read("ipt-start.err"));
}

/// A configuration of `dir` (`tests/cases` or `tests/golden/extra`) for
/// the nftables back end under `tmp/etc/shorewallng`, with an rc file and
/// the command line of the CLI; returns (configuration file, command line).
fn nftables_config(tmp: &Path, dir: &str, case: &str) -> (std::path::PathBuf, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let etc = tmp.join("etc").join("shorewallng");
    let c = cases::Case::load(&root.join(dir), case);
    cases::copy_config(&c.config_dir(), &etc);
    std::fs::copy(c.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
    let conf = etc.join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}BACKEND=nftables\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\n")).unwrap();
    let rc = tmp.join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n", t = tmp.display())).unwrap();
    let cli = format!("{} --family=4 --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), rc.display(), root.join("share").display());
    (conf, cli)
}

/// With the nftables back end, the rules that miniupnpd adds to the UPnP
/// chains of shorewallng's table are kept over a `reload` (saved as nft
/// commands and loaded again in the same transaction; `restart` is a
/// reload unless RESTART=restart), and `start` begins with the chains
/// empty, as with iptables. With DOCKER=Yes, Docker's own
/// tables (`ip filter` with a FORWARD policy of drop, `ip nat`) are never
/// touched, and shorewallng accepts the traffic of Docker's bridge when
/// Docker's chains are there.
#[test]
#[ignore]
fn nftables_back_end_keeps_upnp_and_docker_rules() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    let links = "ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; ip addr add 10.1.0.2/24 dev eth0; \
                 ip addr add 192.168.1.1/24 dev eth1; ip link set eth0 up; ip link set eth1 up; ip route add default via 10.1.0.1 dev eth0";
    let run = |body: &str| -> String {
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        stdout
    };

    // UPnP
    let tmp = tempfile::tempdir().unwrap();
    let (_, cli) = nftables_config(tmp.path(), "tests/golden/extra", "upnp");
    let stub = cases::stub_logger_mounts();
    let t = tmp.path().display();
    let out = run(&format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; \
         rules() {{ echo \"$1 $(nft list chain ip shorewallng nat/UPnP | grep -c 'dnat to') $(nft list chain ip shorewallng nat/MINIUPNPD-POSTROUTING | grep -c masquerade) $(nft list chain ip shorewallng forwardUPnP | grep -c accept)\"; }}; \
         {cli} start > {t}/start.out 2>&1; rules started; \
         nft add rule ip shorewallng nat/UPnP iifname eth0 tcp dport 1234 dnat to 192.168.1.10:1234 comment '\"miniupnpd x\"'; \
         nft add rule ip shorewallng nat/MINIUPNPD-POSTROUTING ip saddr 192.168.1.10 tcp sport 1234 masquerade; \
         nft add rule ip shorewallng forwardUPnP ip daddr 192.168.1.10 tcp dport 1234 accept; rules added; \
         {cli} reload > {t}/reload.out 2>&1; rules reloaded; \
         nft list chain ip shorewallng nat/UPnP | grep -q 'comment \"miniupnpd x\"' && echo COMMENT kept; \
         {cli} reload > {t}/reload2.out 2>&1; rules reloaded-again; \
         {cli} restart > {t}/restart.out 2>&1; rules restarted; \
         {cli} stop > {t}/stop.out 2>&1; {cli} start > {t}/start2.out 2>&1; rules started-again"
    ));
    let value = |out: &str, tag: &str| -> String { out.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };
    for (tag, want) in [("started", "0 0 0"), ("added", "1 1 1"), ("reloaded", "1 1 1"), ("reloaded-again", "1 1 1"), ("restarted", "1 1 1"), ("started-again", "0 0 0")] {
        assert_eq!(value(&out, tag), want, "{tag}\n{out}");
    }
    assert_eq!(value(&out, "COMMENT"), "kept", "{out}");

    // Docker
    let tmp = tempfile::tempdir().unwrap();
    let (_, cli) = nftables_config(tmp.path(), "tests/cases", "v4-docker");
    let t = tmp.path().display();
    let out = run(&format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; ip link add docker0 type dummy; ip link set docker0 up; \
         nft add table ip filter; nft add chain ip filter FORWARD '{{ type filter hook forward priority filter; policy drop; }}'; \
         nft add chain ip filter DOCKER; nft add rule ip filter FORWARD oifname docker0 jump DOCKER; \
         nft add table ip nat; nft add chain ip nat DOCKER; nft add rule ip nat DOCKER iifname docker0 return; \
         nft list table ip filter > {t}/filter-before; nft list table ip nat > {t}/nat-before; \
         for c in start reload stop start clear; do {cli} $c > {t}/$c.out 2>&1 || echo \"FAILED $c\"; \
             nft list table ip filter | cmp -s - {t}/filter-before && nft list table ip nat | cmp -s - {t}/nat-before && echo \"KEPT $c\"; \
             [ $c = start ] && echo \"BRIDGE $(nft list chain ip shorewallng FORWARD | grep -c 'docker0.*accept')\"; done; true"
    ));
    assert!(!out.contains("FAILED"), "{out}");
    assert_eq!(out.lines().filter(|l| l.starts_with("KEPT ")).count(), 5, "{out}");
    assert!(value(&out, "BRIDGE").parse::<usize>().is_ok_and(|n| n >= 2), "{out}");
}

/// The dynamic commands with the nftables back end, through the CLI:
/// `drop`, `reject`, `logdrop` and `open` change the dynamic chain,
/// `iptrace` adds a rule to the raw base chains that nft's trace monitor
/// sees, and `show opens` lists the open. `save`, `reload`, `restart` and
/// `stop` then `start` keep the blacklist and leave the open out; `allow`,
/// `close` and `noiptrace` undo the commands; with DYNAMIC_BLACKLIST set to
/// a set, `blacklist` and `allow` change its elements, which `reload`
/// keeps. `clear` deletes the table.
#[test]
#[ignore]
fn nftables_dynamic_commands() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    let links = "ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; ip addr add 10.1.0.2/24 dev eth0; \
                 ip addr add 192.168.1.1/24 dev eth1; ip link set eth0 up; ip link set eth1 up; ip route add default via 10.1.0.1 dev eth0";
    let run = |body: &str| -> String {
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        stdout
    };
    let stub = cases::stub_logger_mounts();
    let value = |out: &str, tag: &str| -> String { out.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };

    // the chain form
    let tmp = tempfile::tempdir().unwrap();
    let (_, cli) = nftables_config(tmp.path(), "tests/cases", "v4-two-interfaces");
    let t = tmp.path().display();
    let out = run(&format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; \
         rules() {{ d=$(nft list chain ip shorewallng .kdynamic); echo \"$1 $(echo \"$d\" | grep -c 'saddr 203.0.113.1 .*drop') $(echo \"$d\" | grep -c 'saddr 198.51.100.0/24 .*jump .kreject') $(echo \"$d\" | grep -c 'saddr 203.0.113.0/30 .*jump .klogdrop') $(echo \"$d\" | grep -c 'dport 8080 .*accept')\"; }}; \
         {cli} start > {t}/start.out 2>&1; rules started; \
         {cli} drop 203.0.113.1 >> {t}/cmds.out 2>&1; {cli} reject 198.51.100.0/24 >> {t}/cmds.out 2>&1; {cli} logdrop 203.0.113.0/30 >> {t}/cmds.out 2>&1; \
         {cli} open all 10.1.0.2 tcp 8080 >> {t}/cmds.out 2>&1; {cli} drop 203.0.113.1/32 >> {t}/cmds.out 2>&1; rules changed; \
         echo \"OPENS $({cli} show opens | grep -c 'dport 8080')\"; \
         {cli} iptrace -p icmp -d 127.0.0.1 >> {t}/cmds.out 2>&1; \
         nft monitor trace > {t}/trace.out 2>&1 & m=$!; sleep 0.5; ping -c1 -W1 127.0.0.1 > /dev/null || true; sleep 0.5; kill $m; wait $m || true; \
         echo \"TRACED $(grep -c 'shorewallng raw/OUTPUT rule .*nftrace set 1' {t}/trace.out)\"; \
         {cli} noiptrace -p 1 -d 127.0.0.1/32 >> {t}/cmds.out 2>&1; echo \"UNTRACED $(nft list table ip shorewallng | grep -c nftrace || true)\"; \
         {cli} save > {t}/save.out 2>&1; v=$(dirname $(find {t}/var -name restore-nft)); echo \"SAVED $(grep -c 'saddr 203.0.113.0/30' $v/restore-nft) $(grep -c 'dport 8080' $v/restore-nft || true)\"; \
         {cli} reload > {t}/reload.out 2>&1; rules reloaded; echo \"KEPT $(grep -c saddr $v/.nft-dynamic) $(grep -c accept $v/.nft-dynamic || true)\"; \
         {cli} open all 10.1.0.2 tcp 8080 >> {t}/cmds.out 2>&1; {cli} restart > {t}/restart.out 2>&1; rules restarted; \
         {cli} stop > {t}/stop.out 2>&1; {cli} start > {t}/start2.out 2>&1; rules started-again; \
         {cli} open all 10.1.0.2 tcp 8080 >> {t}/cmds.out 2>&1; h=$(nft -a list chain ip shorewallng .kdynamic | sed -n 's/.*dport 8080 .*accept # handle //p'); \
         {cli} close $h >> {t}/cmds.out 2>&1; {cli} allow 203.0.113.1 198.51.100.0/24 203.0.113.0/30 >> {t}/cmds.out 2>&1; rules allowed; \
         {cli} clear > {t}/clear.out 2>&1; echo \"CLEARED $(nft list tables | grep -c shorewallng || true)\"; cat {t}/cmds.out"
    ));
    for (tag, want) in [("started", "0 0 0 0"), ("changed", "1 1 1 1"), ("reloaded", "1 1 1 0"), ("restarted", "1 1 1 0"), ("started-again", "1 1 1 0"), ("allowed", "0 0 0 0")] {
        assert_eq!(value(&out, tag), want, "{tag}\n{out}");
    }
    // the echo request and its reply each pass raw/OUTPUT
    for (tag, want) in [("OPENS", "1"), ("TRACED", "2"), ("UNTRACED", "0"), ("SAVED", "1 0"), ("KEPT", "3 0"), ("CLEARED", "0")] {
        assert_eq!(value(&out, tag), want, "{tag}\n{out}");
    }
    assert!(out.contains("Temporary open #") && out.contains("203.0.113.0/30 Allowed") && !out.contains("ERROR"), "{out}");

    // the set form
    let tmp = tempfile::tempdir().unwrap();
    let (conf, cli) = nftables_config(tmp.path(), "tests/cases", "v4-two-interfaces");
    let text = std::fs::read_to_string(&conf).unwrap().replace("DYNAMIC_BLACKLIST=Yes", "DYNAMIC_BLACKLIST=ipset-only");
    std::fs::write(&conf, text).unwrap();
    let t = tmp.path().display();
    let out = run(&format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; \
         set_() {{ echo \"$1 $(nft list set ip shorewallng SW_DBL4 | grep -c '203.0.113.1,\\|203.0.113.1 \\|203.0.113.1$') $(nft list set ip shorewallng SW_DBL4 | grep -c '198.51.100.0/24')\"; }}; \
         {cli} start > {t}/start.out 2>&1; set_ started; \
         {cli} blacklist 203.0.113.1 >> {t}/cmds.out 2>&1; {cli} blacklist 198.51.100.0/24 timeout 600 >> {t}/cmds.out 2>&1; set_ blacklisted; \
         {cli} reload > {t}/reload.out 2>&1; set_ reloaded; \
         {cli} allow 203.0.113.1 198.51.100.0/24 >> {t}/cmds.out 2>&1; set_ allowed; cat {t}/cmds.out"
    ));
    for (tag, want) in [("started", "0 0"), ("blacklisted", "1 1"), ("reloaded", "1 1"), ("allowed", "0 0")] {
        assert_eq!(value(&out, tag), want, "{tag}\n{out}");
    }
    assert!(!out.contains("ERROR"), "{out}");
}

/// With OPTIMIZE=8, RENAME_COMBINED=Yes, the classic dynamic blacklist and
/// UPnP, level 8 leaves the chains of the `level8-logdrop` case that are
/// referred to by name as they are, with both back ends: `logdrop` and
/// `forwardUPnP` are there by those names, next to a combined `~comb0`;
/// the DROP policy chain `ext-all` stays a chain of its own; and the
/// `logdrop`, `logreject` and `reject` commands add their jumps to the
/// dynamic chain and exit 0.
#[test]
#[ignore]
fn logdrop_keeps_its_name_under_level8() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with iptables, nft and dummy links is not usable here; skipping");
        return;
    }
    let links = "ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; ip addr add 10.1.0.2/24 dev eth0; \
                 ip addr add 192.168.1.1/24 dev eth1; ip link set eth0 up; ip link set eth1 up";
    let stub = cases::stub_logger_mounts();
    let value = |out: &str, tag: &str| -> String { out.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };
    for backend in ["iptables", "nftables"] {
        let tmp = tempfile::tempdir().unwrap();
        let (conf, cli) = nftables_config(tmp.path(), "tests/golden/extra", "level8-logdrop");
        let t = tmp.path().display();
        let (listing, dynamic) = if backend == "iptables" {
            // no capabilities file: the CLI probes them inside the namespace
            std::fs::remove_file(conf.with_file_name("capabilities")).unwrap();
            let text = std::fs::read_to_string(&conf).unwrap().replace("BACKEND=nftables", "BACKEND=iptables");
            std::fs::write(&conf, text).unwrap();
            ("iptables -S", "iptables -S dynamic")
        } else {
            ("nft list table ip shorewallng", "nft list chain ip shorewallng .kdynamic")
        };
        let (logdrop, upnp, comb, to_policy, dyn_drop, dyn_reject, dyn_plain) = if backend == "iptables" {
            ("^-N logdrop$", "^-N forwardUPnP$", "^-N ~comb0$", "-g ext-all", "203.0.113.1/32 -j logdrop", "203.0.113.2/32 -j logreject", "203.0.113.3/32 -j reject")
        } else {
            ("chain .klogdrop ", "chain forwardUPnP ", "chain .*comb0 ", "goto ext-all", "saddr 203.0.113.1 .*jump .klogdrop", "saddr 203.0.113.2 .*jump .klogreject", "saddr 203.0.113.3 .*jump .kreject")
        };
        let body = format!(
            "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; \
             {cli} start > {t}/start.out 2>&1 || {{ cat {t}/start.out; exit 1; }}; \
             echo \"CHAINS $({listing} | grep -c -- '{logdrop}') $({listing} | grep -c -- '{upnp}') $({listing} | grep -c -- '{comb}')\"; \
             echo \"POLICY $({listing} | grep -c -- '{to_policy}')\"; \
             rc=0; {cli} logdrop 203.0.113.1 > {t}/cmds.out 2>&1 || rc=$?; echo \"LOGDROP $rc\"; \
             rc=0; {cli} logreject 203.0.113.2 >> {t}/cmds.out 2>&1 || rc=$?; echo \"LOGREJECT $rc\"; \
             rc=0; {cli} reject 203.0.113.3 >> {t}/cmds.out 2>&1 || rc=$?; echo \"REJECT $rc\"; \
             echo \"DYNAMIC $({dynamic} | grep -c -- '{dyn_drop}') $({dynamic} | grep -c -- '{dyn_reject}') $({dynamic} | grep -c -- '{dyn_plain}')\"; \
             {cli} clear > {t}/clear.out 2>&1; cat {t}/cmds.out"
        );
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{backend}: {}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        assert_eq!(value(&stdout, "CHAINS"), "1 1 1", "{backend}: logdrop, forwardUPnP and ~comb0 are in the ruleset\n{stdout}");
        assert!(value(&stdout, "POLICY").parse::<u32>().unwrap_or(0) >= 1, "{backend}: the policy jumps go to ext-all\n{stdout}");
        assert_eq!(value(&stdout, "LOGDROP"), "0", "{backend}\n{stdout}");
        assert_eq!(value(&stdout, "LOGREJECT"), "0", "{backend}\n{stdout}");
        assert_eq!(value(&stdout, "REJECT"), "0", "{backend}\n{stdout}");
        assert_eq!(value(&stdout, "DYNAMIC"), "1 1 1", "{backend}\n{stdout}");
        assert!(!stdout.contains("ERROR"), "{backend}\n{stdout}");
    }
}

/// An argument that closes the set element's braces and adds nft commands
/// of its own (an accepting rule at the top of INPUT) is refused by
/// `blacklist` and `allow` with an error (`drop`, without the dynamic
/// chain in this configuration, fails earlier): each exits 1, and the
/// ruleset is the same afterwards.
#[test]
#[ignore]
fn nftables_dynamic_commands_refuse_command_text() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    let links = "ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; ip addr add 10.1.0.2/24 dev eth0; \
                 ip addr add 192.168.1.1/24 dev eth1; ip link set eth0 up; ip link set eth1 up; ip route add default via 10.1.0.1 dev eth0";
    let stub = cases::stub_logger_mounts();
    let tmp = tempfile::tempdir().unwrap();
    let (conf, cli) = nftables_config(tmp.path(), "tests/cases", "v4-two-interfaces");
    let text = std::fs::read_to_string(&conf).unwrap().replace("DYNAMIC_BLACKLIST=Yes", "DYNAMIC_BLACKLIST=ipset-only");
    std::fs::write(&conf, text).unwrap();
    let payload = "192.0.2.9 }; insert rule ip shorewallng INPUT counter accept comment \"INJECTED\"; add element ip shorewallng SW_DBL4 { 192.0.2.9";
    std::fs::write(tmp.path().join("payload"), payload).unwrap();
    let t = tmp.path().display();
    let out = Command::new("unshare")
        .args([
            "-rnm",
            "sh",
            "-c",
            &format!(
                "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; p=$(cat {t}/payload); \
                 {cli} start > {t}/start.out 2>&1; nft -s list ruleset > {t}/before; \
                 for c in blacklist allow drop; do st=0; {cli} $c \"$p\" > {t}/$c.out 2>&1 || st=$?; echo \"STATUS $c $st\"; cat {t}/$c.out; done; \
                 nft -s list ruleset > {t}/after; cmp -s {t}/before {t}/after && echo UNCHANGED; grep -c INJECTED {t}/after || true"
            ),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    for c in ["blacklist", "allow", "drop"] {
        assert!(stdout.contains(&format!("STATUS {} 1\n", c)), "{c}\n{stdout}");
    }
    assert_eq!(stdout.matches(&format!("ERROR: {} is not an IPv4 address, network or range", payload)).count(), 2, "{stdout}");
    assert!(stdout.contains("UNCHANGED\n0\n"), "{stdout}");
}

/// The configurations of `cases` (`(dir, case)`, each `tests/cases` or
/// `tests/golden/extra`) for the nftables back end under `tmp/etc`, the
/// IPv4 one in `shorewallng` with `extra` added to its shorewallng.conf, the
/// IPv6 one in `shorewallng6`, and an rc file; returns the command lines of
/// the CLI for IPv4 and IPv6.
fn nftables_configs(tmp: &Path, v4: (&str, &str), v6: (&str, &str), extra: &str) -> (String, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for ((dir, case), (sub, conf, extra)) in [(v4, ("shorewallng", "shorewallng.conf", extra)), (v6, ("shorewallng6", "shorewallng6.conf", ""))] {
        let etc = tmp.join("etc").join(sub);
        let c = cases::Case::load(&root.join(dir), case);
        cases::copy_config(&c.config_dir(), &etc);
        std::fs::copy(c.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
        let conf = etc.join(conf);
        let text = std::fs::read_to_string(&conf).unwrap();
        std::fs::write(&conf, format!("{text}BACKEND=nftables\n{extra}")).unwrap();
    }
    let rc = tmp.join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n", t = tmp.display())).unwrap();
    let cli = |f: u32| format!("{} --family={} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), f, rc.display(), root.join("share").display());
    (cli(4), cli(6))
}

/// With IP_FORWARDING=On, `start` turns forwarding on and `stop` turns it
/// off again, for IPv4 (`/proc/sys/net/ipv4/ip_forward`) and IPv6
/// (`/proc/sys/net/ipv6/conf/all/forwarding`), with both back ends; `clear`
/// turns it off too, from a started firewall as from a stopped one.
/// The sysctls are those
/// of the namespace.
#[test]
#[ignore]
fn stop_turns_forwarding_off() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with iptables, nft and dummy links is not usable here; skipping");
        return;
    }
    let links = "ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; \
                 ip addr add 10.1.0.2/24 dev eth0; ip addr add 192.168.1.1/24 dev eth1; \
                 ip addr add 2001:db8:1::2/64 dev eth0 nodad; ip addr add 2001:db8:2::1/64 dev eth1 nodad; \
                 ip link set eth0 up; ip link set eth1 up; ip route add default via 10.1.0.1 dev eth0; \
                 ip -6 route add default via 2001:db8:1::1 dev eth0";
    let stub = cases::stub_logger_mounts();
    let value = |out: &str, tag: &str| -> String { out.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };
    for backend in ["iptables", "nftables"] {
        let tmp = tempfile::tempdir().unwrap();
        let (cli4, cli6) = nftables_configs(tmp.path(), ("tests/cases", "v4-two-interfaces"), ("tests/cases", "v6-two-interfaces"), "");
        for (sub, conf) in [("shorewallng", "shorewallng.conf"), ("shorewallng6", "shorewallng6.conf")] {
            let dir = tmp.path().join("etc").join(sub);
            let mut text = std::fs::read_to_string(dir.join(conf)).unwrap().replace("IP_FORWARDING=Keep", "IP_FORWARDING=On");
            if backend == "iptables" {
                // no capabilities file: the CLI probes them inside the namespace
                std::fs::remove_file(dir.join("capabilities")).unwrap();
                text = text.replace("BACKEND=nftables", "BACKEND=iptables");
            }
            assert!(text.contains("\nIP_FORWARDING=On\n"), "{conf}");
            std::fs::write(dir.join(conf), text).unwrap();
        }
        let t = tmp.path().display();
        let (v4, v6) = ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding");
        let body = format!(
            "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; \
             echo 0 > {v4}; echo 0 > {v6}; \
             {cli4} start > {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             {cli6} start >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             echo \"STARTED $(cat {v4}) $(cat {v6})\"; \
             {cli4} stop >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             echo \"STOPPED4 $(cat {v4}) $(cat {v6})\"; \
             {cli6} stop >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             echo \"STOPPED $(cat {v4}) $(cat {v6})\"; \
             {cli4} clear >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             {cli6} clear >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             echo \"CLEARED $(cat {v4}) $(cat {v6})\"; \
             {cli4} start >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             {cli6} start >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             echo \"RESTARTED $(cat {v4}) $(cat {v6})\"; \
             {cli4} clear >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             {cli6} clear >> {t}/out 2>&1 || {{ cat {t}/out; exit 1; }}; \
             echo \"CLEARED2 $(cat {v4}) $(cat {v6})\"; cat {t}/out"
        );
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{backend}: {}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        assert_eq!(value(&stdout, "STARTED"), "1 1", "{backend}: start turns forwarding on\n{stdout}");
        assert_eq!(value(&stdout, "STOPPED4"), "0 1", "{backend}: the IPv4 stop turns only IPv4 forwarding off\n{stdout}");
        assert_eq!(value(&stdout, "STOPPED"), "0 0", "{backend}: stop turns forwarding off\n{stdout}");
        assert_eq!(value(&stdout, "CLEARED"), "0 0", "{backend}: clear of a stopped firewall leaves forwarding off\n{stdout}");
        assert_eq!(value(&stdout, "RESTARTED"), "1 1", "{backend}: start after clear turns forwarding on\n{stdout}");
        assert_eq!(value(&stdout, "CLEARED2"), "0 0", "{backend}: clear of a started firewall turns forwarding off\n{stdout}");
        assert_eq!(stdout.matches("Forwarding Enabled").count(), 4, "{backend}: only the four starts turn forwarding on\n{stdout}");
        assert!(stdout.contains("IPv4 Forwarding Disabled") && stdout.contains("IPv6 Forwarding Disabled"), "{backend}\n{stdout}");
    }
}

/// Which tables the nftables back end deletes, and
/// coexistence of the two families: with tables of both families,
/// `inet`, `bridge` and `netdev` tables, iptables-nft's tables and a
/// `docker*` table present, each of `start`, `reload`, `stop` and `clear`
/// of one family deletes exactly its own family's tables (`ip` and `arp`
/// for IPv4, `ip6` for IPv6) and leaves the other family's firewall
/// running as it was. With DOCKER=Yes the iptables-nft and `docker*`
/// tables stay unchanged. `nft monitor` sees a reload as one transaction
/// that deletes the old tables and adds every rule.
#[test]
#[ignore]
fn nftables_loads_replace_only_their_family_tables() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    let links = "ip link set lo up; ip link add eth0 type dummy; ip link add eth1 type dummy; \
                 ip addr add 10.1.0.2/24 dev eth0; ip addr add 192.168.1.1/24 dev eth1; \
                 ip addr add 2001:db8:1::2/64 dev eth0 nodad; ip addr add 2001:db8:2::1/64 dev eth1 nodad; \
                 ip link set eth0 up; ip link set eth1 up; ip route add default via 10.1.0.1 dev eth0; \
                 ip -6 route add default via 2001:db8:1::1 dev eth0";
    // the tables of other users, added again before each command
    let others = "others() { for t in 'ip mine' 'ip docker-x' 'arp ar' 'ip6 mine6' 'ip6 docker-y' 'inet both' 'bridge br' 'netdev nd'; do nft add table $t; done; \
                  iptables-nft -A INPUT -j ACCEPT; iptables-nft -t nat -A POSTROUTING -j ACCEPT; iptables-nft -t mangle -A PREROUTING -j ACCEPT; \
                  iptables-nft -t raw -A PREROUTING -j ACCEPT; ip6tables-nft -A INPUT -j ACCEPT; }";
    let tables = "tables() { echo \"$1 $(nft list tables | LC_ALL=C sort | tr '\\n' ' ')\"; }";
    let stub = cases::stub_logger_mounts();
    let run = |body: &str| -> String {
        let out = Command::new("unshare").args(["-rnm", "sh", "-c", body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
        stdout
    };
    let value = |out: &str, tag: &str| -> String { out.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };
    let sorted = |v: &[&str]| -> String {
        let mut v: Vec<String> = v.iter().map(|t| format!("table {t}")).collect();
        v.sort();
        v.join(" ")
    };
    const V4: &[&str] = &["ip mine", "ip docker-x", "arp ar", "ip filter", "ip nat", "ip mangle", "ip raw"];
    const V6: &[&str] = &["ip6 mine6", "ip6 docker-y", "ip6 filter"];
    const ANY: &[&str] = &["inet both", "bridge br", "netdev nd"];
    let with = |lists: &[&[&str]], extra: &[&str]| -> String {
        let mut v: Vec<&str> = lists.concat();
        v.extend_from_slice(extra);
        sorted(&v)
    };

    // both families, DOCKER=No
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let (cli4, cli6) = nftables_configs(tmp.path(), ("tests/cases", "v4-two-interfaces"), ("tests/cases", "v6-two-interfaces"), "");
    let out = run(&format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; {others}; {tables}; \
         c() {{ tag=$1; shift; others; \"$@\" > {t}/$tag.out 2>&1 || echo \"FAILED $tag\"; tables $tag; }}; \
         v6listing() {{ nft -s list table ip6 shorewallng > {t}/$1 2>/dev/null || echo none > {t}/$1; }}; \
         v4listing() {{ nft -s list table ip shorewallng > {t}/$1 2>/dev/null || echo none > {t}/$1; }}; \
         c v4-start {cli4} start; c v6-start {cli6} start; v6listing v6-started; v4listing v4-started; \
         nft monitor > {t}/monitor 2>&1 & monitor=$!; sleep 0.3; \
         c v4-reload {cli4} reload; sleep 0.3; kill $monitor; \
         echo RULES $(nft -a list table ip shorewallng | grep -c \"$(printf '^\\t\\t').*# handle [0-9]*$\"); \
         v6listing v6-after-v4-reload; \
         c v4-stop {cli4} stop; v6listing v6-after-v4-stop; \
         c v4-clear {cli4} clear; v6listing v6-after-v4-clear; \
         nft list chain ip6 shorewallng .kshorewallng > /dev/null && echo V6-RUNNING yes; \
         c v4-start-again {cli4} start; v4listing v4-started-again; \
         c v6-reload {cli6} reload; c v6-stop {cli6} stop; c v6-clear {cli6} clear; v4listing v4-after-v6-clear; \
         nft list chain ip shorewallng .kshorewallng > /dev/null && echo V4-RUNNING yes"
    ));
    assert!(!out.contains("FAILED"), "{out}\n{}", std::fs::read_to_string(tmp.path().join("v4-start.out")).unwrap_or_default());
    let v4 = |extra: &[&str]| with(&[V6, ANY], extra);
    assert_eq!(value(&out, "v4-start"), v4(&["ip shorewallng"]), "{out}");
    assert_eq!(value(&out, "v6-start"), with(&[V4, ANY], &["ip shorewallng", "ip6 shorewallng"]), "{out}");
    for tag in ["v4-reload", "v4-stop", "v4-start-again"] {
        assert_eq!(value(&out, tag), v4(&["ip shorewallng", "ip6 shorewallng"]), "{tag}\n{out}");
    }
    assert_eq!(value(&out, "v4-clear"), v4(&["ip6 shorewallng"]), "{out}");
    for tag in ["v6-reload", "v6-stop"] {
        assert_eq!(value(&out, tag), with(&[V4, ANY], &["ip shorewallng", "ip6 shorewallng"]), "{tag}\n{out}");
    }
    assert_eq!(value(&out, "v6-clear"), with(&[V4, ANY], &["ip shorewallng"]), "{out}");
    // the other family's firewall runs on, unchanged
    let read = |f: &str| std::fs::read_to_string(tmp.path().join(f)).unwrap();
    for f in ["v6-after-v4-reload", "v6-after-v4-stop", "v6-after-v4-clear"] {
        assert_eq!(read("v6-started"), read(f), "{f}");
    }
    assert_eq!(read("v4-started"), read("v4-started-again"));
    assert_eq!(read("v4-started"), read("v4-after-v6-clear"));
    assert_eq!((value(&out, "V6-RUNNING"), value(&out, "V4-RUNNING")), ("yes".to_string(), "yes".to_string()), "{out}");
    // the reload is one transaction: the generation that deletes the old
    // tables also adds every rule of the new table, and no other adds any
    let monitor = read("monitor");
    let generations: Vec<&str> = monitor.split("# new generation").collect();
    let load: Vec<&&str> = generations.iter().filter(|g| g.contains("delete table ip shorewallng")).collect();
    assert_eq!(load.len(), 1, "{monitor}");
    for line in ["delete table ip mine", "delete table arp ar", "delete table ip filter", "add table ip shorewallng"] {
        assert!(load[0].lines().any(|l| l == line), "{line}\n{monitor}");
    }
    let rules: usize = value(&out, "RULES").parse().unwrap();
    assert!(rules > 20, "{out}");
    assert_eq!(load[0].lines().filter(|l| l.starts_with("add rule ip shorewallng ")).count(), rules, "{monitor}");
    assert_eq!(monitor.lines().filter(|l| l.starts_with("add rule ip shorewallng ")).count(), rules, "{monitor}");

    // DOCKER=Yes: iptables-nft's tables and docker* stay, unchanged
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let (cli4, cli6) = nftables_configs(tmp.path(), ("tests/cases", "v4-docker"), ("tests/cases", "v6-two-interfaces"), "DOCKER=Yes\nPATH=/sbin:/bin:/usr/sbin:/usr/bin\n");
    let out = run(&format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {links}; ip link add docker0 type dummy; ip link set docker0 up; \
         {others}; {tables}; others; \
         kept() {{ for x in 'ip filter' 'ip nat' 'ip mangle' 'ip raw' 'ip docker-x' 'ip6 filter' 'ip6 docker-y'; do nft list table $x; done; }}; \
         kept > {t}/kept-before; \
         for c in start reload stop start clear; do {cli4} $c > {t}/$c.out 2>&1 || echo \"FAILED $c\"; tables v4-$c; \
             kept | cmp -s - {t}/kept-before && echo \"KEPT $c\"; nft add table ip mine; nft add table arp ar; done; \
         {cli6} start > {t}/v6.out 2>&1 || echo 'FAILED v6'; tables v6-start"
    ));
    assert!(!out.contains("FAILED"), "{out}\n{}", std::fs::read_to_string(tmp.path().join("start.out")).unwrap_or_default());
    assert_eq!(out.lines().filter(|l| l.starts_with("KEPT ")).count(), 5, "{out}");
    let docker4 = ["ip filter", "ip nat", "ip mangle", "ip raw", "ip docker-x"];
    for c in ["start", "reload", "stop"] {
        assert_eq!(value(&out, &format!("v4-{c}")), with(&[V6, ANY, &docker4], &["ip shorewallng"]), "{c}\n{out}");
    }
    assert_eq!(value(&out, "v4-clear"), with(&[V6, ANY, &docker4], &[]), "{out}");
    // DOCKER=Yes is for IPv4 only: an IPv6 load deletes every ip6 table
    assert_eq!(value(&out, "v6-start"), with(&[ANY, &docker4], &["ip mine", "arp ar", "ip6 shorewallng"]), "{out}");
}

/// A switch of back end is refused before anything changes, in each
/// direction, and the message says to clear with the old setting:
/// BACKEND=nftables while shorewallng's iptables firewall is started
/// (iptables-nft's `filter` table has the chain `shorewallng`) or while the
/// legacy iptables tables have rules; BACKEND=iptables while shorewallng's
/// nftables table is there (started or stopped). After `clear` with the old
/// setting, the new back end starts.
#[test]
#[ignore]
fn switching_back_ends_is_refused_until_cleared() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let etc = tmp.path().join("etc/shorewallng");
    let c = cases::Case::load(&root.join("tests/cases"), "v4-two-interfaces");
    cases::copy_config(&c.config_dir(), &etc);
    std::fs::copy(c.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
    let conf = etc.join("shorewallng.conf");
    // iptables-legacy-save lists only the filter table: in the namespace it
    // cannot read /proc/net/ip_tables_names, which belongs to the host's root
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let legacy = ["/usr/sbin/iptables-legacy-save", "/sbin/iptables-legacy-save"].into_iter().find(|p| Path::new(p).exists());
    if let Some(l) = legacy {
        write_script(&bin.join("iptables-legacy-save"), &format!("#!/bin/sh\nexec {l} -t filter\n"));
    }
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}PATH={}:/sbin:/bin:/usr/sbin:/usr/bin\nBACKEND=iptables\n", bin.display())).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n")).unwrap();
    let cli = format!("{} --family=4 --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), rc.display(), root.join("share").display());
    let stub = cases::stub_logger_mounts();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; ip addr add 10.1.0.2/24 dev eth0; ip addr add 192.168.1.1/24 dev eth1; \
         ip link set eth0 up; ip link set eth1 up; ip route add default via 10.1.0.1 dev eth0; \
         backend() {{ sed -i \"s/^BACKEND=.*/BACKEND=$1/\" {conf}; }}; \
         run() {{ tag=$1; shift; if \"$@\" > {t}/$tag.out 2> {t}/$tag.err; then echo \"$tag 0\"; else echo \"$tag $?\"; fi; }}; \
         snapshot() {{ {{ iptables-save | grep -v '^#' || true; nft list ruleset; }} > {t}/$1; }}; \
         refused() {{ tag=$1; shift; snapshot before-$tag; run $tag \"$@\"; snapshot after-$tag; cmp -s {t}/before-$tag {t}/after-$tag && echo \"UNCHANGED $tag\"; }}; \
         run ipt-start {cli} start; \
         backend nftables; refused nft-start {cli} start; refused nft-reload {cli} reload; refused nft-restart {cli} restart; \
         backend iptables; run ipt-clear {cli} clear; \
         backend nftables; run nft-start-2 {cli} start; \
         backend iptables; refused ipt-start-2 {cli} start; refused ipt-reload {cli} reload; \
         backend nftables; run nft-stop {cli} stop; backend iptables; refused ipt-start-stopped {cli} start; \
         backend nftables; run nft-clear {cli} clear; \
         backend iptables; run ipt-start-3 {cli} start; run ipt-clear-3 {cli} clear; \
         if [ -x {bin}/iptables-legacy-save ] && [ -e /proc/net/ip_tables_names ] && iptables-legacy -A INPUT -s 192.0.2.1 -j DROP; then \
             backend nftables; refused nft-start-legacy {cli} start; iptables-legacy -F; run nft-start-3 {cli} start; fi",
        conf = conf.display(),
        bin = bin.display(),
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let value = |tag: &str| -> String { stdout.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").to_string() };
    let err = |tag: &str| std::fs::read_to_string(tmp.path().join(format!("{tag}.err"))).unwrap_or_default();
    for tag in ["ipt-start", "ipt-clear", "nft-start-2", "nft-stop", "nft-clear", "ipt-start-3", "ipt-clear-3"] {
        assert_eq!(value(tag), "0", "{tag}: {}\n{stdout}", err(tag));
    }
    let mut refused = vec![("nft-start", "nftables", "iptables"), ("nft-reload", "nftables", "iptables"), ("nft-restart", "nftables", "iptables"), ("ipt-start-2", "iptables", "nftables"), ("ipt-reload", "iptables", "nftables"), ("ipt-start-stopped", "iptables", "nftables")];
    if stdout.contains("nft-start-legacy ") {
        refused.push(("nft-start-legacy", "nftables", "iptables"));
        assert_eq!(value("nft-start-3"), "0", "{}\n{stdout}", err("nft-start-3"));
    } else {
        eprintln!("legacy iptables is not usable in the namespace; that part was not run");
    }
    for (tag, configured, other) in refused {
        assert_eq!(value(tag), "1", "{tag}: {}\n{stdout}", err(tag));
        assert!(stdout.lines().any(|l| l == format!("UNCHANGED {tag}")), "{tag}: the ruleset changed\n{stdout}");
        let message = format!(
            "   ERROR: BACKEND={configured}, but the running firewall uses {other}.\n       Clear the old rules first: set BACKEND={other} again and run\n       \"shorewallng clear\", then set BACKEND={configured} and start.\n"
        );
        assert!(err(tag).contains(&message), "{tag}: {}", err(tag));
    }
}

/// save, restore, safe-restart and try with the nftables back end,
/// for the two-interfaces samples of both families:
/// * `save` writes the compiled script and the table as nft lists it;
///   `restore` replaces the family's tables with it in one transaction
///   (whatever was changed in the table, and another table of the family,
///   are gone; the other family's and inet tables stay), with the counters
///   at zero unless `-C` (saved with `-C` too);
/// * a rejected `safe-restart` puts the saved table back; an accepted one
///   keeps the new configuration; `try` with a timeout puts the table back
///   when it ends, without one keeps the new configuration;
/// * when nft refuses a load, the script names the configuration line of
///   the rule it refused, and restores RESTOREFILE if it was saved by a
///   script of this back end (not when the file is an iptables script);
/// * with ADMINISABSENTMINDED=Yes the stopped ruleset has no output chain
///   and accepts the established connections; with No it drops output;
/// * the run-time checks of address and port variables (`nft_takes`) take
///   valid values and refuse others, without iptables.
#[test]
#[ignore]
fn nftables_save_restore_safe_and_try() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    for (case, family) in [("v4-two-interfaces", 4), ("v6-two-interfaces", 6)] {
        nftables_save_restore(case, family);
    }
}

/// save and restore with the nftables back end for providers and traffic
/// shaping (the configuration of `start_stop_v4_providers_and_tc`): the
/// restored table is the saved one, and the provider routing and the
/// qdiscs stay as they were.
#[test]
#[ignore]
fn nftables_save_restore_providers_and_tc() {
    if !netns_usable() || !Command::new("unshare").args(["-rn", "nft", "list", "ruleset"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rnm with nft and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let cfg = tmp.path().join("etc/shorewallng");
    std::fs::create_dir_all(&cfg).unwrap();
    for f in ["zones", "policy", "rules"] {
        std::fs::copy(root.join("tests/cases/v4-tc-script/config").join(f), cfg.join(f)).unwrap();
    }
    let conf = std::fs::read_to_string(root.join("tests/cases/v4-tc-htb/config/shorewallng.conf")).unwrap();
    let conf = conf.replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No").replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=");
    std::fs::write(cfg.join("shorewallng.conf"), conf.replace("\nBACKEND=iptables\n", "\nBACKEND=nftables\n")).unwrap();
    let files = [
        ("interfaces", "?FORMAT 2\nnet eth0 -\nnet eth1 -\nloc eth2 routeback\n"),
        ("providers", "ISP1 1 1 - eth0 10.1.0.1 track,balance\nISP2 2 2 - eth1 10.2.0.1 track,balance=2\n"),
        ("rtrules", "192.168.1.0/24 - ISP1 1000\n"),
        ("routes", "ISP2 10.20.0.0/16 10.2.0.254\n"),
        ("tcdevices", "eth2 - 100mbit\n"),
        ("tcclasses", "eth2:10 1 50mbit full 1 default\neth2:20 2 10mbit 20mbit 2 tcp-ack\n"),
        ("tcfilters", "eth2:20 - - tcp 22\n"),
        ("snat", "MASQUERADE 192.168.1.0/24 eth0\nMASQUERADE 192.168.1.0/24 eth1\n"),
    ];
    for (n, text) in files {
        std::fs::write(cfg.join(n), text).unwrap();
    }
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n")).unwrap();
    let cli = format!("{} --family=4 --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), rc.display(), root.join("share").display());
    let stub = cases::stub_logger_mounts();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         for i in 0 1 2; do ip link add eth$i type dummy; done; \
         ip addr add 10.1.0.2/24 dev eth0; ip addr add 10.2.0.2/24 dev eth1; ip addr add 192.168.1.1/24 dev eth2; \
         for i in 0 1 2; do ip link set eth$i up; done; \
         run() {{ tag=$1; shift; if \"$@\" > {t}/$tag.out 2> {t}/$tag.err; then echo \"$tag 0\"; else echo \"$tag $?\"; fi; }}; \
         state() {{ nft -s list table ip shorewallng > {t}/$1; {{ ip rule show; ip route show table 1; tc qdisc show dev eth2; tc class show dev eth2; }} > {t}/$1-routing; }}; \
         run start {cli} start; state started; \
         run save {cli} save; \
         nft add chain ip shorewallng extra; nft flush chain ip shorewallng mangle/PREROUTING; \
         run restore {cli} restore; state restored; \
         echo MARKS $(grep -c 'meta mark set' {t}/restored); \
         run stop {cli} stop",
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let value = |tag: &str| -> String { stdout.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };
    let err = |tag: &str| std::fs::read_to_string(tmp.path().join(format!("{tag}.err"))).unwrap_or_default();
    let read = |f: &str| std::fs::read_to_string(tmp.path().join(f)).unwrap();
    for tag in ["start", "save", "restore", "stop"] {
        assert_eq!(value(tag), "0", "{tag}: {}\n{stdout}", err(tag));
    }
    assert_eq!(read("started"), read("restored"), "restore did not give the saved table");
    assert!(value("MARKS").parse::<usize>().is_ok_and(|n| n >= 2), "{stdout}");
    assert_eq!(read("started-routing"), read("restored-routing"), "restore changed the routing or the qdiscs");
}

fn nftables_save_restore(case: &str, family: u32) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path().display();
    let (dir, conf, fam, other, a1, a2, gw, nodad, blocked, lo, addr, bad_addr) = if family == 4 {
        ("shorewallng", "shorewallng.conf", "ip", "ip6", "10.1.0.2/24", "192.168.1.1/24", "10.1.0.1", "", "192.0.2.9", "127.0.0.1", "10.0.0.0/8", "10.0.0.300")
    } else {
        ("shorewallng6", "shorewallng6.conf", "ip6", "ip", "2001:db8:1::2/64", "2001:db8:2::1/64", "2001:db8:1::1", " nodad", "2001:db8:9::9", "::1", "2001:db8::/32", "2001:db8::g")
    };
    let etc = tmp.path().join("etc").join(dir);
    let c = cases::Case::load(&root.join("tests/cases"), case);
    cases::copy_config(&c.config_dir(), &etc);
    std::fs::copy(c.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
    let conf = etc.join(conf);
    let text = std::fs::read_to_string(&conf).unwrap();
    assert!(text.contains("\nADMINISABSENTMINDED=Yes\n"), "{case}");
    std::fs::write(&conf, format!("{text}BACKEND=nftables\n")).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={t}/etc\nVARLIB={t}/var\n")).unwrap();
    // nft, made to refuse the rule of the SSH macro in a start or reload:
    // it jumps to a chain that is not there
    write_script(
        &tmp.path().join("nft-refuses-ssh"),
        "#!/bin/sh\ncase \"$*\" in *.nft-input) n=$(grep -n 'tcp dport 22 counter accept' \"$2\" | head -1 | cut -d: -f1); sed -i \"${n}s/counter accept/counter jump nosuchchain/\" \"$2\";; esac\nexec nft \"$@\"\n",
    );
    let cli = format!("{} --family={} --rc={} --share-dir={}", env!("CARGO_BIN_EXE_shorewallng"), family, rc.display(), root.join("share").display());
    let stub = cases::stub_logger_mounts();
    let var = format!("{t}/var/{dir}");
    let lib = root.join("share/runtime/lib.nftables");
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add {a1} dev eth0{nodad}; ip addr add {a2} dev eth1{nodad}; ip link set eth0 up; ip link set eth1 up; \
         ip route add default via {gw} dev eth0 || true; \
         nft add table {other} theirs; nft add table inet both; \
         run() {{ tag=$1; shift; if \"$@\" > {t}/$tag.out 2> {t}/$tag.err; then echo \"$tag 0\"; else echo \"$tag $?\"; fi; }}; \
         listing() {{ nft -s list table {fam} shorewallng > {t}/$1 2>/dev/null && echo \"$1 $(grep -c \"$(printf '^\\t\\t')\" {t}/$1)\" || echo \"$1 none\"; }}; \
         started() {{ nft list chain {fam} shorewallng .kshorewallng >/dev/null 2>&1 && echo \"$1 yes\" || echo \"$1 no\"; }}; \
         lo() {{ echo \"$1 $(nft list chain {fam} shorewallng INPUT | grep -c 'iiftype loopback counter packets [1-9]')\"; }}; \
         run start {cli} start; \
         nft add rule {fam} shorewallng .kdynamic {fam} saddr {blocked} counter drop; \
         ping -c 2 -W 1 {lo} > /dev/null 2>&1 && echo PING ok; lo lo-pinged; listing saved; \
         run save {cli} save; echo FILES $(test -x {var}/restore && echo script) $(test -f {var}/restore-nft && echo table); \
         echo SAVED-COUNTS $(grep -c 'packets [1-9]' {var}/restore-nft); \
         run save-counted {cli} save -C counted; echo COUNTED $(grep -c 'iiftype loopback counter packets [1-9]' {var}/counted-nft); \
         nft add table {fam} mine; nft add chain {fam} shorewallng extra; nft flush chain {fam} shorewallng .kdynamic; \
         nft delete rule {fam} shorewallng INPUT handle $(nft -a list chain {fam} shorewallng INPUT | sed -n '/chain /!s/.* # handle //p' | head -1); \
         run restore {cli} restore; listing restored; started started-restored; \
         echo TABLES-RESTORED $(nft list tables | LC_ALL=C sort | tr '\\n' ' '); \
         run restore-counted {cli} restore -C counted; lo lo-counted; \
         run restore-zeroed {cli} restore counted; lo lo-zeroed; \
         listing before-safe; \
         echo 'ACCEPT net $FW tcp 9999' >> {etc}/rules; \
         run safe-rejected env SHOREWALLNG_TEST_ANSWER=n {cli} safe-restart; listing safe-rejected; \
         run safe-accepted env SHOREWALLNG_TEST_ANSWER=y {cli} safe-restart; listing safe-accepted; \
         echo NEW-RULE $(grep -c 'dport 9999' {t}/safe-accepted); \
         sed -i '$d' {etc}/rules; \
         run try-timeout env SHOREWALLNG_TEST_CLOCK=instant {cli} try {etc} 1s; listing try-timeout; \
         run try {cli} try {etc}; listing tried; \
         echo TRIED $(grep -c 'dport 9999' {t}/tried); \
         run save-again {cli} save; listing before-refused; \
         echo NFT={t}/nft-refuses-ssh >> {conf}; \
         run reload-refused {cli} reload; listing after-refused; started started-refused; \
         printf '#!/bin/sh\\necho ran > {t}/iptables-restore-ran\\n' > {var}/restore; \
         run reload-refused-ipt {cli} reload; listing after-refused-ipt; started started-refused-ipt; \
         echo IPTABLES-RESTORE $(test -f {t}/iptables-restore-ran && echo ran || echo not-run); \
         sed -i '$d' {conf}; \
         run start-admin {cli} start; run stop-admin {cli} stop; nft list table {fam} shorewallng > {t}/stopped-admin; \
         sed -i 's/^ADMINISABSENTMINDED=Yes/ADMINISABSENTMINDED=No/' {conf}; \
         run start-noadmin {cli} start; run stop-noadmin {cli} stop; nft list table {fam} shorewallng > {t}/stopped-noadmin; \
         VARDIR={var}; NFT=nft; g_nftable='{fam} shorewallng'; qt() {{ \"$@\" > /dev/null 2>&1; }}; grep -v '^?' {lib} > {t}/lib.nftables; . {t}/lib.nftables; \
         nft_takes '{fam} saddr' {addr} && echo TAKES-ADDRESS yes; nft_takes '{fam} saddr' {bad_addr} || echo REFUSES-ADDRESS yes; \
         nft_takes 'tcp dport' 22 && echo TAKES-PORT yes; nft_takes 'tcp dport' 99999 || echo REFUSES-PORT yes",
        conf = conf.display(),
        etc = etc.display(),
        lib = lib.display(),
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{case}:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let value = |tag: &str| -> String { stdout.lines().find_map(|l| l.strip_prefix(&format!("{} ", tag))).unwrap_or("").trim_end().to_string() };
    let err = |tag: &str| std::fs::read_to_string(tmp.path().join(format!("{tag}.err"))).unwrap_or_default();
    let read = |f: &str| std::fs::read_to_string(tmp.path().join(f)).unwrap();
    for tag in ["start", "save", "save-counted", "restore", "restore-counted", "restore-zeroed", "safe-accepted", "try-timeout", "try", "save-again", "start-admin", "stop-admin", "start-noadmin", "stop-noadmin"] {
        assert_eq!(value(tag), "0", "{case}: {tag}: {}\n{stdout}", err(tag));
    }
    // save and restore
    assert_eq!(value("FILES"), "script table", "{case}\n{stdout}");
    assert_eq!(value("SAVED-COUNTS"), "0", "{case}: save without -C kept counters\n{stdout}");
    assert_eq!(read("saved"), read("restored"), "{case}: restore did not give the saved table");
    assert!(read("restored").contains(&format!("{fam} saddr {blocked} counter drop")), "{case}: the dynamic rule was not restored");
    assert_eq!(value("started-restored"), "yes", "{case}\n{stdout}");
    let tables = |list: &[String]| -> String {
        let mut v = list.to_vec();
        v.sort();
        v.join(" ")
    };
    assert_eq!(value("TABLES-RESTORED"), tables(&[format!("table {fam} shorewallng"), format!("table {other} theirs"), "table inet both".into()]), "{case}\n{stdout}");
    if value("PING") == "ok" {
        assert_eq!(value("lo-pinged"), "1", "{case}\n{stdout}");
        assert_eq!(value("COUNTED"), "1", "{case}: save -C did not keep the counters\n{stdout}");
        assert_eq!(value("lo-counted"), "1", "{case}: restore -C did not restore the counters\n{stdout}");
        assert_eq!(value("lo-zeroed"), "0", "{case}: restore without -C kept the counters\n{stdout}");
    } else {
        eprintln!("{case}: ping does not work in the namespace; the counters were not checked");
    }
    // safe-restart and try
    assert_eq!(value("safe-rejected"), "1", "{case}: {}\n{stdout}", err("safe-rejected"));
    assert!(read("safe-rejected.out").contains("New configuration has been rejected and the old one restored"), "{case}\n{stdout}");
    assert_eq!(read("before-safe"), read("safe-rejected"), "{case}: a rejected safe-restart did not put the table back");
    assert_eq!(value("NEW-RULE"), "1", "{case}: an accepted safe-restart did not keep the new configuration\n{stdout}");
    assert_eq!(read("safe-accepted"), read("try-timeout"), "{case}: try did not put the table back after its timeout");
    assert_eq!(value("TRIED"), "0", "{case}: try without a timeout did not keep the new configuration\n{stdout}");
    // a refused load: the configuration line of the rule, and RESTOREFILE
    assert_ne!(value("reload-refused"), "0", "{case}\n{stdout}");
    let e = err("reload-refused");
    assert!(e.contains("Error: Could not process rule"), "{case}: {e}");
    assert!(e.contains(".nft-input comes from ") && e.contains(&format!("(macro SSH used at {}/rules:33)", etc.display())), "{case}: {e}");
    assert!(read("reload-refused.out").contains(&format!("restored from {var}/restore")), "{case}: {}", read("reload-refused.out"));
    assert_eq!(read("before-refused"), read("after-refused"), "{case}: RESTOREFILE was not restored");
    assert_eq!(value("started-refused"), "yes", "{case}\n{stdout}");
    assert_ne!(value("reload-refused-ipt"), "0", "{case}\n{stdout}");
    assert_eq!(value("IPTABLES-RESTORE"), "not-run", "{case}: a RESTOREFILE of the iptables back end was run\n{stdout}");
    assert_eq!(value("started-refused-ipt"), "no", "{case}: the firewall was not stopped\n{stdout}");
    // ADMINISABSENTMINDED
    let stopped = read("stopped-admin");
    assert!(!stopped.contains("hook output") && stopped.contains("ct state established,related"), "{case}: {stopped}");
    let stopped = read("stopped-noadmin");
    assert!(stopped.contains("hook output priority filter; policy drop;"), "{case}: {stopped}");
    // run-time variable checks
    for tag in ["TAKES-ADDRESS", "REFUSES-ADDRESS", "TAKES-PORT", "REFUSES-PORT"] {
        assert_eq!(value(tag), "yes", "{case}: {tag}\n{stdout}");
    }
}

/// A copy of the v4-two-interfaces configuration without its capabilities
/// file (so that the compiler probes), with IPTABLES and IPSET set to the
/// given programs, and an rc file; returns (configuration, rc file).
fn probing_config(tmp: &Path, iptables: &Path, ipset: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cfg = tmp.join("cfg");
    cases::copy_config(&root.join("tests/cases/v4-two-interfaces/config"), &cfg);
    let _ = std::fs::remove_file(cfg.join("capabilities"));
    let conf = std::fs::read_to_string(cfg.join("shorewallng.conf")).unwrap();
    let conf = conf.replace("\nIPTABLES=\n", &format!("\nIPTABLES={}\n", iptables.display())).replace("\nIPSET=\n", &format!("\nIPSET={}\n", ipset.display()));
    std::fs::write(cfg.join("shorewallng.conf"), conf).unwrap();
    let rc = tmp.join("rc");
    std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", tmp.display())).unwrap();
    (cfg, rc)
}

fn write_script(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The first line starting with `tag`, as a number.
fn tagged(stdout: &str, tag: &str) -> Option<i64> {
    stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok())
}

/// Probing while another process holds the xtables lock (iptables-legacy,
/// with /run private to the namespace): a lock held for 3 seconds is waited
/// for, and the capabilities are the same as without it; a lock held longer
/// than the 10-second wait fails the compile with a message instead of
/// recording capabilities as absent. No scratch chain is left behind. Every
/// command runs under `timeout`, so the test cannot hang.
#[test]
#[ignore]
fn probing_under_a_held_xtables_lock() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let legacy = Command::new("unshare").args(["-rnm", "sh", "-c", "mount -t tmpfs tmpfs /run && iptables-legacy -w 1 -n -L INPUT >/dev/null 2>&1 && command -v flock >/dev/null"]).status().map(|s| s.success()).unwrap_or(false);
    if !legacy {
        eprintln!("iptables-legacy (or flock) is not usable in the namespace; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_shorewallng");
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let ipt = t.join("iptables");
    write_script(&ipt, "#!/bin/sh\nexec iptables-legacy \"$@\"\n");
    write_script(&t.join("iptables-restore"), "#!/bin/sh\nexec iptables-legacy-restore \"$@\"\n");
    let (cfg, rc) = probing_config(t, &ipt, Path::new("ipset"));
    let common = format!("timeout 60 {} -4 --rc={} --share-dir={} -c {}", bin, rc.display(), root.join("share").display(), cfg.display());
    let compile = format!("timeout 60 {} --family=4 --rc={} --share-dir={} compile -c {} {}", bin, rc.display(), root.join("share").display(), cfg.display(), t.join("firewall").display());
    let ms = "$(( ($(date +%s%N) - s) / 1000000 ))";
    let body = format!(
        "mount -t tmpfs tmpfs /run; \
         {common} show capabilities > {t}/free 2>&1; echo FREE $?; \
         flock /run/xtables.lock sleep 3 & sleep 0.5; \
         s=$(date +%s%N); {common} show capabilities > {t}/held 2>&1; echo HELD $?; echo WAITED {ms}; wait; \
         flock /run/xtables.lock sleep 14 & sleep 0.5; \
         s=$(date +%s%N); {compile} 2> {t}/err; echo STATUS $?; echo FAILED_AFTER {ms}; wait; \
         echo LEFT $(for t in filter mangle raw nat; do iptables-legacy-save -t $t; done 2>/dev/null | grep -c fooX)",
        t = t.display()
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let read = |n: &str| std::fs::read_to_string(t.join(n)).unwrap_or_default();
    eprintln!("held lock: {}", stdout.lines().collect::<Vec<_>>().join(", "));
    assert_eq!(tagged(&stdout, "FREE "), Some(0), "{}\n{}", stdout, read("free"));
    assert_eq!(tagged(&stdout, "HELD "), Some(0), "{}\n{}", stdout, read("held"));
    // waited for the lock, and found the same capabilities
    assert!(tagged(&stdout, "WAITED ").unwrap() >= 2000, "{}", stdout);
    assert_eq!(read("held"), read("free"));
    assert!(read("free").contains("(WAIT_OPTION): Available"), "{}", read("free"));
    assert!(read("free").contains("(MULTIPORT): Available"), "{}", read("free"));
    // held too long: the compile fails after the 10-second wait
    let err = read("err");
    assert_eq!(tagged(&stdout, "STATUS "), Some(1), "{}\n{}", stdout, err);
    assert!(err.contains("could not get the xtables lock within 10 seconds"), "{}", err);
    let after = tagged(&stdout, "FAILED_AFTER ").unwrap();
    assert!((9000..30000).contains(&after), "{}", stdout);
    assert!(!t.join("firewall").exists());
    assert_eq!(tagged(&stdout, "LEFT "), Some(0), "{}", stdout);
}

/// A probe killed with SIGTERM while its scratch objects exist: the chains
/// (filter, mangle, raw), the ipset and the nfacct object are removed, and
/// the compiler then dies of the signal (status 143). The ipset and nfacct
/// programs are stand-ins that record the objects as files; iptables is a
/// wrapper that sends the signal to the compiler when it sees a given probe
/// command, and records how many scratch objects existed then.
#[test]
#[ignore]
fn a_killed_probe_leaves_nothing_behind() {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let bin = env!("CARGO_BIN_EXE_shorewallng");
    let real = ["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"].into_iter().find(|p| Path::new(p).exists()).expect("iptables");
    // (kill when a command contains this, the scratch objects that exist then)
    let points = [
        ("--ctstate ESTABLISHED", "chains"),
        ("-t mangle -A", "chains"),
        ("-j CT --notrack", "chains"),
        ("--match-set", "objects"),
        ("--nfacct-name", "objects"),
    ];
    for (point, what) in points {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let (bindir, state) = (t.join("bin"), t.join("state"));
        std::fs::create_dir_all(&bindir).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let ipt = bindir.join("iptables");
        write_script(
            &ipt,
            &format!(
                "#!/bin/sh\ncase \" $* \" in *'{point}'*)\n  {{ for t in filter mangle raw nat; do {real}-save -t $t; done; }} 2>/dev/null | grep -c '^:fooX\\|^:foo1X' > {t}/chains\n  ls {state} | wc -l > {t}/objects\n  kill -TERM $PPID;;\nesac\nexec {real} \"$@\"\n",
                t = t.display(),
                state = state.display()
            ),
        );
        let ipset = bindir.join("ipset");
        write_script(&ipset, &format!("#!/bin/sh\ncase \"$1\" in -N) touch {s}/ipset.$2;; -X) rm -f {s}/ipset.$2;; esac\nexit 0\n", s = state.display()));
        write_script(&bindir.join("nfacct"), &format!("#!/bin/sh\ncase \"$1\" in add) touch {s}/nfacct.$2;; del) rm -f {s}/nfacct.$2;; esac\nexit 0\n", s = state.display()));
        let (cfg, rc) = probing_config(t, &ipt, &ipset);
        let compile = format!("{} --family=4 --rc={} --share-dir={} compile -c {} {}", bin, rc.display(), root.join("share").display(), cfg.display(), t.join("firewall").display());
        let body = format!(
            "PATH={b}:$PATH; export PATH; timeout 120 {compile} > /dev/null 2> {t}/err; echo STATUS $?; \
             echo LEFT $(for t in filter mangle raw nat; do {real}-save -t $t; done 2>/dev/null | grep -c 'fooX'); \
             echo OBJECTS $(ls {s} | wc -l)",
            b = bindir.display(),
            t = t.display(),
            s = state.display()
        );
        let out = Command::new("unshare").args(["-rn", "sh", "-c", &body]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let at_kill: i64 = std::fs::read_to_string(t.join(what)).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        eprintln!("killed at {:?}: {} {} at the kill; {}", point, at_kill, what, stdout.lines().collect::<Vec<_>>().join(", "));
        let err = std::fs::read_to_string(t.join("err")).unwrap_or_default();
        assert_eq!(tagged(&stdout, "STATUS "), Some(143), "{}: {}\n{}", point, stdout, err);
        assert!(at_kill > 0, "{}: no scratch {} existed when the signal was sent", point, what);
        assert_eq!(tagged(&stdout, "LEFT "), Some(0), "{}: {}", point, stdout);
        assert_eq!(tagged(&stdout, "OBJECTS "), Some(0), "{}: {}", point, stdout);
        assert!(!t.join("firewall").exists());
    }
}

// The command sequences of tests/support/sequences.rs: lifecycle, try and
// safe-*, the reporting and the dynamic commands, each transcript compared
// with tests/golden-kernel/<configuration>/<sequence>.txt.

#[test]
#[ignore]
fn cli_sequences_v4_two_interfaces() {
    sequences::run_cases("v4-two-interfaces", true);
}

#[test]
#[ignore]
fn cli_sequences_v6_two_interfaces() {
    sequences::run_cases("v6-two-interfaces", true);
}

#[test]
#[ignore]
fn cli_sequences_v4_providers_tc() {
    sequences::run_cases("v4-providers-tc", true);
}

#[test]
#[ignore]
fn cli_sequences_v4_providers() {
    sequences::run_cases("v4-providers", false);
}

#[test]
#[ignore]
fn cli_sequences_v6_providers() {
    sequences::run_cases("v6-providers", false);
}

#[test]
fn cli_sequences_normalisation() {
    use sequences::*;
    let a = "# Generated\n*filter\n:INPUT DROP [1:2]\n:b - [0:0]\n:a - [0:0]\n[5:6] -A b -j ACCEPT\n-A a -j DROP\n-A INPUT -j a\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n";
    let b = "*nat\n:PREROUTING ACCEPT [9:9]\nCOMMIT\n*filter\n:a - [0:0]\n:INPUT DROP [0:0]\n:b - [0:0]\n-A INPUT -j a\n-A a -j DROP\n-A b -j ACCEPT\nCOMMIT\n";
    assert_eq!(normalize_iptables(a), normalize_iptables(b));
    assert_ne!(normalize_iptables(a), normalize_iptables(&b.replace("-A a -j DROP", "-A a -j ACCEPT")));
    assert_eq!(strip_dates("Restored Sat 12 Dec 2026 12:34:00 PM CST from /v/restore Sat Dec 12 12:34:07 CST 2026\n"), "Restored <date> from /v/restore <date>\n");
    assert_eq!(diff("f", "a\nb\nc\n", "a\nc\nd\n"), "f differs (- expected, + now):\n- b\n+ d\n");
    let modules = |m: &str| format!("Neighbors\n\nx\n\nModules\n\n{}\nshorewallng has detected\nModules\nkept\n", m);
    let want = modules("<modules>\n");
    assert_eq!(drop_loaded_modules(&modules("nf_conntrack 1 2\nxt_TRACE 3 0\n")), want);
    assert_eq!(drop_loaded_modules(&modules("nf_conntrack 1 2\n")), want);
    assert_eq!(drop_loaded_modules(&modules("")), want);
    // the HTB counter of packets sent without a class
    assert_eq!(normalize_tc("qdisc htb 1: root refcnt 2 r2q 10 default 0x10 direct_packets_stat 3 direct_qlen 1000\n"), "qdisc htb 1: root refcnt 2 r2q 10 default 0x10 direct_packets_stat N direct_qlen 1000\n");
}

/// A driver that does not finish is killed at the deadline, with the
/// children of its steps (the process group).
#[test]
fn cli_sequences_driver_deadline() {
    use std::time::{Duration, Instant};
    if !sequences::netns_usable() {
        return;
    }
    let w = tempfile::tempdir().unwrap();
    let script = w.path().join("driver.sh");
    std::fs::write(&script, "sleep 300 & sleep 300\n").unwrap();
    let t = Instant::now();
    let r = sequences::run_driver(&script, Instant::now() + Duration::from_secs(1));
    assert!(r.is_err_and(|e| e.contains("timeout")));
    assert!(t.elapsed() < Duration::from_secs(10));
    std::fs::write(&script, "echo ok >&2\n").unwrap();
    assert_eq!(sequences::run_driver(&script, Instant::now() + Duration::from_secs(30)).unwrap(), "ok\n");
}
