// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in kernel acceptance test: compile a sample configuration, then start and
//! stop the generated script inside an unprivileged user+network+mount namespace
//! (`unshare -rnm`). The host firewall and network configuration are never
//! touched: iptables only ever runs inside the new namespace, /var/log and /run
//! are private tmpfs mounts there, and VARDIR is a temporary directory.
//!
//! Run with `make test-kernel` (or `cargo test --test kernel -- --ignored`).

use std::path::Path;
use std::process::Command;

fn netns_usable() -> bool {
    Command::new("unshare").args(["-rnm", "sh", "-c", "iptables-save >/dev/null 2>&1 && ip link add d0 type dummy"]).status().map(|s| s.success()).unwrap_or(false)
}

fn run_case(case: &str, family: u32, probe: bool) {
    if !netns_usable() {
        eprintln!("unshare -rnm with iptables and dummy links is not usable here; skipping");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    for e in std::fs::read_dir(root.join("tests/cases").join(case).join("config")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), cfg.join(e.file_name())).unwrap();
    }
    if probe {
        std::fs::remove_file(cfg.join("capabilities")).unwrap();
    }
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("VARLIB={}\n", tmp.path().join("var").display())).unwrap();
    let script = tmp.path().join("firewall");
    let compile = format!(
        "{} --family={} --rc={} --share-dir={} compile -d {} {}",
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
    let (save, a1, a2, gw) = if family == 4 {
        ("iptables-save", "10.1.0.2/24", "192.168.1.1/24", "10.1.0.1")
    } else {
        ("ip6tables-save", "2001:db8:1::2/64", "2001:db8:2::1/64", "2001:db8:1::1")
    };
    let s = script.display();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; ip link set lo up; \
         ip link add eth0 type dummy; ip link add eth1 type dummy; \
         ip addr add {a1} dev eth0; ip addr add {a2} dev eth1; ip link set eth0 up; ip link set eth1 up; \
         ip route add default via {gw} dev eth0 || true; \
         {s} start; echo STARTED $({save} | grep -c '^-A'); \
         {s} stop; echo STOPPED $({save} | grep -c '^-A')"
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "start/stop failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    let count = |tag: &str| -> usize { stdout.lines().find_map(|l| l.strip_prefix(tag)).and_then(|v| v.trim().parse().ok()).unwrap_or(0) };
    let started = count("STARTED ");
    let stopped = count("STOPPED ");
    eprintln!("{}: {} rules after start, {} after stop", case, started, stopped);
    assert!(started > 20, "too few rules after start ({})\n{}", started, stdout);
    assert!(stopped < started, "stop did not replace the ruleset\n{}", stdout);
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
        "{} --family=4 --rc={} --share-dir={} compile -d {} {}",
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
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; ip link set lo up; \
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
    std::fs::create_dir_all(&cfg).unwrap();
    for e in std::fs::read_dir(root.join("tests/cases/v6-two-interfaces/config")).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), cfg.join(e.file_name())).unwrap();
    }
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
        "{} --family=6 --rc={} --share-dir={} compile -d {} {}",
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
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; ip link set lo up; \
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
        std::fs::create_dir_all(&cfg).unwrap();
        for e in std::fs::read_dir(root.join("tests/cases").join(case).join("config")).unwrap() {
            let e = e.unwrap();
            if e.file_name() != "capabilities" {
                std::fs::copy(e.path(), cfg.join(e.file_name())).unwrap();
            }
        }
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
        // not root: refused
        let out = Command::new("sh").args(["-c", &format!("{common} show capabilities")]).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("may only be run by root"));
    }
}
