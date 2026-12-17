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
// the configurations of tests/cases are copied without the removed options
#[path = "support/cases.rs"]
mod cases;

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
    let conf = cases::drop_removed_options(&conf).replace("NULL_ROUTE_RFC1918=unreachable", "NULL_ROUTE_RFC1918=No").replace("LOG_LEVEL=\"info\"", "LOG_LEVEL=");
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

/// IPv6 rtrules with an `interface:network` SOURCE (deliberate divergence from
/// Perl 5.2.9, which emits the raw column and so a broken `ip -6 rule add`).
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
        let product = if family == 4 { "Shorewallng" } else { "Shorewallng6" };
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
