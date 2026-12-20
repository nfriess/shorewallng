// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in packet tests (`make test-packets`): what a loaded firewall does to
//! real packets.
//!
//! For each case with a `topology` in its `case.toml`
//! ([`cases::TopologyLink`]), inside `unshare -rnm`: the new network
//! namespace is the firewall; each topology line adds a namespace for the
//! hosts behind one interface, joined to the firewall by a veth pair whose
//! firewall end has the interface's name. The case is compiled (with the
//! capabilities probed inside a namespace) and the script started there.
//! Then the probe helper (this test binary, run as `packets --probe-helper
//! <spec>` inside the namespaces; `support/probe.rs`) sends TCP, UDP and
//! ICMP echo probes from every namespace (the firewall's included) to every
//! address of every other namespace, on a fixed set of ports and on every
//! port the compiled ruleset names, and reports one line per probe: what
//! the sender saw, and where the probe arrived and from which address. The
//! host's own network namespace is never touched.
//!
//! The results are not written by hand: they are what the loaded ruleset
//! does. The tests check that two runs give the same lines, that the lines
//! change when one ACCEPT rule is deleted from the loaded ruleset (with
//! each back end), and that the case compiled for the nftables back end
//! (BACKEND=nftables) gives the same lines as the case compiled for
//! iptables, which is the reference. A case that the nftables back end
//! does not compile yet is reported and skipped. To compare two rulesets
//! for the same case, run both with the same [`Prepared`] probes and
//! compare with [`differences`]. Each run's lines are written to
//! `target/test-packets/<case>-<run>.txt`.
//!
//! Static neighbour entries replace ARP and neighbour discovery, and the
//! ICMP rate limits of every namespace are off, so that the results do not
//! depend on timing. Marks are seen only through what they decide: a case
//! whose rules accept a port only for one mark value (`extra/mark-masks`)
//! shows whether the mangle rules made that value. Accounting is seen in
//! the counters after the probes (`extra/accounting-counters`), and the
//! maclist file through the fixed MAC addresses of the hosts. A case with
//! a sets file (`extra/sets`, BACKEND=nftables) is compared with an
//! iptables run of its rules with each set replaced by its elements: the
//! iptables back end would need ipset, which the tests do not assume. The
//! dynamic commands are run through the CLI on the started firewall and
//! seen by the probes (`dynamic_commands_are_seen`, both back ends;
//! `dynamic_sets_are_seen`, the set forms, nftables only). Not
//! covered:
//! logging (not readable in an unprivileged namespace), rate limits beyond
//! a single probe, and routing by provider.
//!
//! `cargo test` alone (`make test`) runs nothing here: the tests need
//! `--ignored`, which `make test-packets` passes. Arguments without a
//! leading `-` select tests whose name contains one of them.

#[path = "support/cases.rs"]
mod cases;
#[path = "support/probe.rs"]
mod probe;

use cases::{Case, CaseFamily, TopologyLink};
use probe::{Namespace, Probe, Proto, Spec};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

/// Ports probed in every case, besides those the ruleset names.
const FIXED_PORTS: &[u16] = &[22, 25, 53, 80, 443, 8080];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--probe-helper") {
        return helper(args.get(1).map(String::as_str).unwrap_or(""));
    }
    if !args.iter().any(|a| a == "--ignored" || a == "--include-ignored") {
        println!("packet tests: opt-in, run with `make test-packets`");
        return ExitCode::SUCCESS;
    }
    let filters: Vec<&str> = args.iter().filter(|a| !a.starts_with('-')).map(String::as_str).collect();
    if let Some(missing) = missing_tools() {
        println!("packet tests skipped: {}", missing);
        return ExitCode::SUCCESS;
    }
    let mut tests: Vec<(String, Box<dyn Fn()>)> = Vec::new();
    let nft = nft_usable();
    for case in cases_with_topology().into_iter().filter(|c| !has_sets_file(c)) {
        let c = case.clone();
        tests.push((format!("two_runs_agree::{}", case.name), Box::new(move || two_runs_agree(&c))));
    }
    for name in ["v4-two-interfaces", "v6-two-interfaces"] {
        tests.push((format!("deleted_accept_rule_is_seen::{}", name), Box::new(move || deleted_accept_rule_is_seen(name, Backend::Iptables))));
    }
    if nft {
        for case in cases_with_topology() {
            let c = case.clone();
            if has_sets_file(&case) {
                tests.push((format!("sets_match_their_elements::{}", case.name), Box::new(move || sets_match_their_elements(&c))));
            } else {
                tests.push((format!("backends_agree::{}", case.name), Box::new(move || backends_agree(&c))));
            }
        }
        for name in ["v4-two-interfaces", "v6-two-interfaces"] {
            tests.push((format!("deleted_accept_rule_is_seen::nftables::{}", name), Box::new(move || deleted_accept_rule_is_seen(name, Backend::Nftables))));
            tests.push((format!("reloads_change_no_result::nftables::{}", name), Box::new(move || reloads_change_no_result(name))));
        }
        for name in ["v4-two-interfaces", "v6-two-interfaces"] {
            tests.push((format!("dynamic_commands_are_seen::{}", name), Box::new(move || dynamic_commands_are_seen(name))));
            tests.push((format!("dynamic_sets_are_seen::nftables::{}", name), Box::new(move || dynamic_sets_are_seen(name))));
        }
        for name in ["mark-masks", "mark-masks-v6"] {
            tests.push((format!("ipmark_gives_the_marks::{}", name), Box::new(move || ipmark_gives_the_marks(name))));
        }
        tests.push(("accounting_counts::accounting-counters".to_string(), Box::new(|| accounting_counts("accounting-counters"))));
    } else {
        println!("nftables packet tests skipped: nft is missing, or does not run in `unshare -rn`");
    }
    tests.retain(|(n, _)| filters.is_empty() || filters.iter().any(|f| n.contains(f)));
    let mut failed = Vec::new();
    println!("\nrunning {} packet tests", tests.len());
    for (name, f) in &tests {
        let start = std::time::Instant::now();
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok();
        println!("test {} ... {} ({:.1}s)", name, if ok { "ok" } else { "FAILED" }, start.elapsed().as_secs_f64());
        if !ok {
            failed.push(name.clone());
        }
    }
    println!("\npacket tests: {} passed, {} failed", tests.len() - failed.len(), failed.len());
    for f in &failed {
        println!("    {}", f);
    }
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Inside the namespaces: run the probes of the spec file, print the
/// result lines.
fn helper(spec: &str) -> ExitCode {
    let text = match std::fs::read_to_string(spec) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{}: {}", spec, e);
            return ExitCode::FAILURE;
        }
    };
    match Spec::parse(&text).and_then(|s| probe::run(&s)) {
        Ok(lines) => {
            for l in lines {
                println!("{}", l);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("probe helper: {}", e);
            ExitCode::FAILURE
        }
    }
}

/// What is missing to run the tests here, if anything: the tools, or
/// unprivileged user namespaces with network namespaces inside them.
fn missing_tools() -> Option<String> {
    let tools = ["unshare", "nsenter", "ip", "iptables-save", "ip6tables-save", "iptables", "ip6tables"];
    let missing: Vec<&str> = tools.iter().copied().filter(|t| !Command::new("sh").args(["-c", &format!("command -v {} >/dev/null", t)]).status().is_ok_and(|s| s.success())).collect();
    if !missing.is_empty() {
        return Some(format!("missing {}", missing.join(", ")));
    }
    let check = "mount -t tmpfs tmpfs /run && mkdir /run/netns && ip netns add t && iptables-save >/dev/null && ip6tables-save >/dev/null";
    let ok = Command::new("unshare").args(["-rnm", "sh", "-c", check]).output().is_ok_and(|o| o.status.success());
    (!ok).then(|| "`unshare -rnm` with network namespaces and iptables is not usable here (unprivileged user namespaces disabled?)".to_string())
}

/// Can nft load a ruleset in a new user and network namespace here?
fn nft_usable() -> bool {
    let check = "command -v nft >/dev/null && nft add table ip t && nft list ruleset >/dev/null";
    Command::new("unshare").args(["-rn", "sh", "-c", check]).output().is_ok_and(|o| o.status.success())
}

/// The back end a case is compiled for.
#[derive(Clone, Copy, PartialEq)]
enum Backend {
    Iptables,
    Nftables,
}

impl Backend {
    fn name(self) -> &'static str {
        match self {
            Backend::Iptables => "iptables",
            Backend::Nftables => "nftables",
        }
    }
}

/// Every case under `tests/cases` and `tests/golden/extra` that has a
/// topology.
fn cases_with_topology() -> Vec<Case> {
    let mut v = Vec::new();
    for base in [cases::cases_dir(), cases::root().join("tests/golden/extra")] {
        for c in Case::all(&base) {
            if !c.topology().unwrap_or_else(|e| panic!("{}", e)).is_empty() {
                v.push(c);
            }
        }
    }
    v
}

/// Does the case have a sets file (sets for BACKEND=nftables; with
/// BACKEND=iptables its rules use ipsets)?
fn has_sets_file(case: &Case) -> bool {
    case.config_dir().join("sets").is_file()
}

fn find_case(name: &str) -> Case {
    cases_with_topology().into_iter().find(|c| c.name == name).unwrap_or_else(|| panic!("no case {} with a topology", name))
}

/// A compiled case and the probes for it.
struct Prepared {
    case: Case,
    links: Vec<TopologyLink>,
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    script: PathBuf,
    spec: Spec,
}

impl Prepared {
    fn v6(&self) -> bool {
        self.case.family() == CaseFamily::V6
    }
}

/// Compile the case (probing the capabilities inside `unshare -rn`) for
/// the iptables back end and work out its probes.
fn prepare(case: &Case) -> Prepared {
    prepare_edited(case, "", |_| {})
}

/// [`prepare`] with the iptables script compiled after `edit` changed the
/// copy of the configuration ([`compile_edited`]).
fn prepare_edited(case: &Case, label: &str, edit: impl Fn(&std::path::Path)) -> Prepared {
    let links = case.topology().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let script = compile_edited(case, &dir, Backend::Iptables, label, edit).unwrap_or_else(|e| panic!("{}: compile failed: {}", case.name, e));
    let text = std::fs::read_to_string(&script).unwrap();
    let mut ports: Vec<u16> = FIXED_PORTS.to_vec();
    ports.extend(ruleset_ports(&text));
    ports.sort();
    ports.dedup();
    let spec = probe_spec(&links, &ports);
    Prepared { case: case.clone(), links, _tmp: tmp, dir, script, spec }
}

/// Compile the case for `backend` (the capabilities probed inside
/// `unshare -rn`) into `dir`: the script, or the compiler's error output.
fn compile(case: &Case, dir: &std::path::Path, backend: Backend) -> Result<PathBuf, String> {
    compile_edited(case, dir, backend, "", |_| {})
}

/// [`compile`] after `edit` changed the copy of the configuration
/// (directory and script named with `label` too).
fn compile_edited(case: &Case, dir: &std::path::Path, backend: Backend, label: &str, edit: impl Fn(&std::path::Path)) -> Result<PathBuf, String> {
    let cfg = dir.join(format!("cfg-{}{}", backend.name(), label));
    cases::copy_config(&case.config_dir(), &cfg);
    edit(&cfg);
    let _ = std::fs::remove_file(cfg.join("capabilities"));
    if backend == Backend::Nftables {
        let conf = ["shorewallng.conf", "shorewallng6.conf"].iter().map(|f| cfg.join(f)).find(|f| f.is_file()).expect("a shorewallng.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        std::fs::write(&conf, format!("{}{}BACKEND=nftables\n", text, if text.ends_with('\n') || text.is_empty() { "" } else { "\n" })).unwrap();
    }
    let rc = dir.join("rc");
    std::fs::write(&rc, format!("VARLIB={}\n", dir.join("var").display())).unwrap();
    let script = dir.join(format!("firewall-{}{}", backend.name(), label));
    let family = if case.family() == CaseFamily::V6 { "6" } else { "4" };
    let out = Command::new("unshare")
        .arg("-rn")
        .arg(env!("CARGO_BIN_EXE_shorewallng"))
        .arg(format!("--family={}", family))
        .arg(format!("--rc={}", rc.display()))
        .arg(format!("--share-dir={}", cases::root().join("share").display()))
        .args(["compile", "-c"])
        .arg(&cfg)
        .arg(&script)
        .env_clear()
        .envs(case.environment())
        .output()
        .unwrap();
    if out.status.success() {
        Ok(script)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// The ports that the ruleset text names: destination ports
/// (`--dport`, `--dports`, also as ranges and lists) and the ports of
/// DNAT and REDIRECT.
fn ruleset_ports(text: &str) -> Vec<u16> {
    let mut v = Vec::new();
    let words: Vec<&str> = text.split_whitespace().collect();
    for w in words.windows(2) {
        let value = w[1].trim_matches(|c| c == '"' || c == '\'');
        match w[0] {
            "--dport" | "--dports" | "--destination-port" | "--destination-ports" | "--to-ports" => {
                v.extend(value.split([',', ':', '-']).filter_map(|p| p.parse::<u16>().ok()));
            }
            "--to-destination" | "--to" => {
                // address[:port[-port]], [v6address]:port
                let port = match value.rsplit_once("]:") {
                    Some((_, p)) => Some(p),
                    None if value.matches(':').count() == 1 => value.split_once(':').map(|(_, p)| p),
                    None => None,
                };
                if let Some(p) = port {
                    v.extend(p.split('-').filter_map(|p| p.parse::<u16>().ok()));
                }
            }
            _ => {}
        }
    }
    v.retain(|p| *p != 0);
    v
}

/// The namespaces and probes: from the firewall and from each host, an
/// ICMP echo request and a TCP and a UDP probe per port to every address
/// of every other namespace.
fn probe_spec(links: &[TopologyLink], ports: &[u16]) -> Spec {
    let mut namespaces = vec![Namespace { name: "fw".into(), path: None, addresses: links.iter().map(|l| l.firewall).collect() }];
    for l in links {
        namespaces.push(Namespace { name: l.interface.clone(), path: Some(format!("/run/netns/{}", l.interface)), addresses: l.hosts.clone() });
    }
    let mut sources: Vec<(String, Option<IpAddr>)> = vec![("fw".into(), None)];
    for l in links {
        sources.extend(l.hosts.iter().map(|h| (l.interface.clone(), Some(*h))));
    }
    let mut probes = Vec::new();
    for (ns, src) in &sources {
        for target in namespaces.iter().filter(|n| n.name != *ns) {
            for dst in &target.addresses {
                let mut add = |proto, port| {
                    let id = probes.len() as u32 + 1;
                    probes.push(Probe { id, proto, src_ns: ns.clone(), src: *src, dst: *dst, port });
                };
                add(Proto::Icmp, 0);
                for p in ports {
                    add(Proto::Tcp, *p);
                    add(Proto::Udp, *p);
                }
            }
        }
    }
    Spec { namespaces, ports: ports.to_vec(), probes }
}

/// The shell commands that build the namespaces of the topology. Run in
/// the firewall's namespace, with `/run` private. The MAC addresses are
/// fixed, so that a maclist file can name them: on the n-th link (from 1)
/// the firewall's end is `02:00:00:00:0n:01` and the hosts' end
/// `02:00:00:00:0n:02` (in hexadecimal).
fn topology_commands(links: &[TopologyLink], v6: bool) -> String {
    // ICMP errors are never rate-limited, neighbours are static, no DAD
    let w = |f: &str, v: &str| format!("if [ -w /proc/sys/{f} ]; then echo {v} > /proc/sys/{f}; fi; ");
    let mut quiet = String::new();
    for (f, v) in [
        ("net/ipv4/icmp_ratelimit", "0"),
        ("net/ipv4/icmp_ratemask", "0"),
        ("net/ipv4/icmp_msgs_per_sec", "100000"),
        ("net/ipv4/icmp_msgs_burst", "100000"),
        ("net/ipv6/icmp/ratelimit", "0"),
        // an empty mask also keeps ICMPv6 errors out of the global limit,
        // whose credit starts at 0 in a new namespace: errors sent at the
        // same time while it is first filled can be lost
        ("net/ipv6/icmp/ratemask", "''"),
        ("net/ipv6/conf/all/accept_dad", "0"),
        ("net/ipv6/conf/default/accept_dad", "0"),
    ] {
        quiet.push_str(&w(f, v));
    }
    let nodad = if v6 { " nodad" } else { "" };
    let full = if v6 { 128 } else { 32 };
    let mut s = String::new();
    s.push_str("mkdir -p /run/netns; ip link set lo up; ");
    s.push_str(&quiet);
    s.push_str(&w(if v6 { "net/ipv6/conf/all/forwarding" } else { "net/ipv4/ip_forward" }, "1"));
    for (i, l) in links.iter().enumerate() {
        let (ifc, fw) = (&l.interface, l.firewall);
        let fw_mac = format!("02:00:00:00:{:02x}:01", i + 1);
        let host_mac = format!("02:00:00:00:{:02x}:02", i + 1);
        s.push_str(&format!("ip netns add {ifc}; nsenter --net=/run/netns/{ifc} sh -c '{quiet} ip link set lo up'; "));
        s.push_str(&format!("ip link add {ifc} address {fw_mac} type veth peer name host0 address {host_mac} netns {ifc}; "));
        s.push_str(&format!("ip addr add {fw}/{} dev {ifc}{nodad}; ip link set {ifc} up; ", l.prefix));
        for h in &l.hosts {
            let len = if l.on_link(*h) { l.prefix } else { full };
            s.push_str(&format!("ip -n {ifc} addr add {h}/{len} dev host0{nodad}; "));
        }
        s.push_str(&format!("ip -n {ifc} link set host0 up; ip -n {ifc} neigh replace {fw} lladdr {fw_mac} dev host0 nud permanent; "));
        s.push_str(&format!("ip -n {ifc} route add default via {fw} dev host0; "));
        for h in l.hosts.iter().filter(|h| l.on_link(**h)) {
            s.push_str(&format!("ip neigh replace {h} lladdr {host_mac} dev {ifc} nud permanent; "));
        }
        let gw = l.hosts[0];
        if l.default_route {
            s.push_str(&format!("ip route add default via {gw} dev {ifc}; "));
        } else {
            for h in l.hosts.iter().filter(|h| !l.on_link(**h)) {
                s.push_str(&format!("ip route add {h}/{full} via {gw} dev {ifc}; "));
            }
        }
    }
    s
}

/// Build the topology, start the firewall (the iptables script of `p`),
/// run `change` (shell commands, may be empty), send the probes. Returns
/// the result lines (also written to
/// `target/test-packets/<case>-<label>.txt`) and the output of `change`.
fn run(p: &Prepared, label: &str, change: &str) -> (Vec<String>, String) {
    run_script(p, &p.script, label, change)
}

/// [`run`] with the firewall script `script`.
fn run_script(p: &Prepared, script: &std::path::Path, label: &str, change: &str) -> (Vec<String>, String) {
    let (lines, changed, _) = run_script_after(p, script, label, change, "");
    (lines, changed)
}

/// [`run_script`], then run `after` (shell commands) once the probes are
/// done: also returns its output.
fn run_script_after(p: &Prepared, script: &std::path::Path, label: &str, change: &str, after: &str) -> (Vec<String>, String, String) {
    let spec_file = p.dir.join(format!("spec-{}", label));
    std::fs::write(&spec_file, p.spec.to_text()).unwrap();
    let helper = std::env::current_exe().unwrap();
    let body = format!(
        "set -e; mount -t tmpfs tmpfs /var/log; mount -t tmpfs tmpfs /run; {stub}; {topology}\n\
         if ! {script} start > {dir}/start.out 2>&1; then cat {dir}/start.out; exit 1; fi\n\
         echo CHANGE-BEGIN; {change}\necho CHANGE-END\n\
         echo RESULTS-BEGIN; {helper} --probe-helper {spec}; echo RESULTS-END\n\
         echo AFTER-BEGIN; {after}\necho AFTER-END",
        stub = cases::stub_logger_mounts(),
        topology = topology_commands(&p.links, p.v6()),
        script = script.display(),
        dir = p.dir.display(),
        helper = helper.display(),
        spec = spec_file.display(),
        after = if after.is_empty() { ":" } else { after },
    );
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", &body]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{} ({}): run failed:\n{}\n{}", p.case.name, label, stdout, String::from_utf8_lossy(&out.stderr));
    let section = |begin: &str, end: &str| -> Vec<String> { stdout.lines().skip_while(|l| *l != begin).skip(1).take_while(|l| *l != end).map(String::from).collect() };
    let lines = section("RESULTS-BEGIN", "RESULTS-END");
    let changed = section("CHANGE-BEGIN", "CHANGE-END").join("\n");
    let after = section("AFTER-BEGIN", "AFTER-END").join("\n");
    let outdir = cases::root().join("target/test-packets");
    let _ = std::fs::create_dir_all(&outdir);
    std::fs::write(outdir.join(format!("{}-{}.txt", p.case.name, label)), lines.join("\n") + "\n").unwrap();
    assert_eq!(lines.len(), p.spec.probes.len() + lines.iter().filter(|l| l.starts_with("unmatched: ")).count(), "{} ({}): results incomplete:\n{}", p.case.name, label, stdout);
    (lines, changed, after)
}

/// The lines that differ between two runs of the same probes, as
/// `- <first>` / `+ <second>` pairs.
fn differences(a: &[String], b: &[String]) -> Vec<String> {
    let mut d = Vec::new();
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        if x != y {
            d.push(format!("- {}\n+ {}", x.map(String::as_str).unwrap_or(""), y.map(String::as_str).unwrap_or("")));
        }
    }
    d
}

fn outcome(line: &str) -> &str {
    line.split_once(": ").map(|(_, o)| o.split(';').next().unwrap_or("")).unwrap_or("")
}

/// Counts of outcomes, for the log.
fn summary(lines: &[String]) -> String {
    let mut m: std::collections::BTreeMap<String, usize> = Default::default();
    for l in lines {
        let o = outcome(l);
        let key = if o.starts_with("icmp ") { o.split(" from").next().unwrap_or(o) } else { o };
        *m.entry(key.to_string()).or_default() += 1;
    }
    m.iter().map(|(k, v)| format!("{} {}", v, k)).collect::<Vec<_>>().join(", ")
}

/// The same firewall gives the same results twice, and the results show
/// both traffic that passes and traffic that is stopped.
fn two_runs_agree(case: &Case) {
    let p = prepare(case);
    let (a, _) = run(&p, "first", "");
    let (b, _) = run(&p, "second", "");
    eprintln!("{}: {} probes, {} ports: {}", case.name, p.spec.probes.len(), p.spec.ports.len(), summary(&a));
    let d = differences(&a, &b);
    assert!(d.is_empty(), "{}: two runs differ:\n{}", case.name, d.join("\n"));
    assert!(!a.iter().any(|l| l.starts_with("unmatched: ") || outcome(l).starts_with("error")), "{}: errors:\n{}", case.name, a.join("\n"));
    let passed = a.iter().filter(|l| matches!(outcome(l), "open" | "reply")).count();
    let stopped = a.iter().filter(|l| matches!(outcome(l), "timeout" | "reset" | "dropped") || outcome(l).starts_with("icmp ")).count();
    assert!(passed > 0 && stopped > 0, "{}: {} probes passed, {} were stopped", case.name, passed, stopped);
}

/// The case compiled for the nftables back end stops and passes the same
/// probes as the case compiled for iptables. A case that the nftables
/// back end does not compile ("Not yet supported", "does not support", or text that nft
/// cannot hold) is reported and skipped; any other compile error fails.
fn backends_agree(case: &Case) {
    let p = prepare(case);
    let refusal = |e: &str| e.lines().find(|l| l.contains("by the nftables back end (BACKEND=nftables)") || l.contains("The nftables back end (BACKEND=nftables) does not support") || l.contains("The nftables back end (BACKEND=nftables) cannot write")).map(|l| l.trim().to_string());
    let nft = match compile(case, &p.dir, Backend::Nftables) {
        Ok(s) => s,
        Err(e) if refusal(&e).is_some() => {
            eprintln!("{}: skipped, the nftables back end does not compile it: {}", case.name, refusal(&e).unwrap_or_default());
            return;
        }
        Err(e) => panic!("{}: the nftables compile failed: {}", case.name, e),
    };
    let (a, _) = run(&p, "iptables", "");
    let (b, listed) = run_script(&p, &nft, "nftables", "nft list tables");
    assert!(listed.lines().any(|l| l.ends_with(" shorewallng")), "{}: no shorewallng table after start: {:?}", case.name, listed);
    eprintln!("{}: {} probes, {} ports: {}", case.name, p.spec.probes.len(), p.spec.ports.len(), summary(&b));
    let d = differences(&a, &b);
    assert!(d.is_empty(), "{}: the back ends differ (- iptables, + nftables):\n{}", case.name, d.join("\n"));
}

/// The sets of the sets file: the case compiled for nftables gives the same
/// lines as the case compiled for iptables with its rules file replaced by
/// `rules.addresses`, the rules with each set replaced by its elements
/// (and the rules that the sets' changes decide written as they decide
/// them). The probes run in parallel, so the sets that rules change
/// decide no probe's result: the host of net is put in the set blocked
/// before the probes, and the sets are checked after them: the set that an
/// ADD rule of the loc hosts fills has each of them, with a counter; the
/// ADD rule of the net host gave its element in blocked the rule's
/// timeout; a DEL rule emptied the set gone.
fn sets_match_their_elements(case: &Case) {
    let mut p = prepare_edited(case, "-addresses", |cfg| std::fs::rename(cfg.join("rules.addresses"), cfg.join("rules")).unwrap());
    let name = &case.name;
    let nft = compile(case, &p.dir, Backend::Nftables).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
    // the ports of the nftables rules too (those of the ADD and DEL rules,
    // which rules.addresses does not have)
    let text = std::fs::read_to_string(&nft).unwrap();
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut ports = p.spec.ports.clone();
    ports.extend(words.windows(2).filter(|w| w[0] == "dport").filter_map(|w| w[1].parse::<u16>().ok()));
    ports.sort();
    ports.dedup();
    p.spec = probe_spec(&p.links, &ports);
    let (a, _) = run(&p, "iptables-addresses", "");
    let (b, _, after) = run_script_after(
        &p,
        &nft,
        "nftables",
        "nft add element ip shorewallng .kblocked { 203.0.113.2 timeout 1h }",
        "nft list set ip shorewallng .kseen; nft list set ip shorewallng .kblocked; nft list set ip shorewallng .kgone",
    );
    eprintln!("{}: {} probes, {} ports: {}", name, p.spec.probes.len(), p.spec.ports.len(), summary(&b));
    let d = differences(&a, &b);
    assert!(d.is_empty(), "{}: the sets differ from their elements (- iptables with the elements, + nftables with the sets):\n{}", name, d.join("\n"));
    let (seen, rest) = after.split_once("set .kblocked").unwrap_or_else(|| panic!("{}: the sets are not listed:\n{}", name, after));
    let (blocked, gone) = rest.split_once("set .kgone").unwrap_or_else(|| panic!("{}: the sets are not listed:\n{}", name, after));
    for host in ["192.168.1.2", "192.168.1.3", "192.168.1.4"] {
        assert!(seen.contains(&format!("{} counter packets ", host)), "{}: {} is not in the set seen:\n{}", name, host, after);
    }
    // what is left of the element's timeout is under a minute (nft shows
    // the element's own timeout only in some versions)
    let expires = blocked.split_once("203.0.113.2 ").and_then(|(_, r)| r.split_once("expires ")).map(|(_, r)| r.trim_start_matches(|c: char| c.is_ascii_digit()));
    assert!(expires.is_some_and(|r| r.starts_with('s')), "{}: the ADD rule did not give the element of blocked its timeout:\n{}", name, after);
    assert!(!gone.contains("elements"), "{}: the set gone is not empty:\n{}", name, after);
}

/// The IPMARK target, which the iptables of the host may not have: the
/// case compiled for nftables with its MARK rules for port 1004 (one per
/// host) replaced by the IPMARK rule that gives each host the same mark
/// gives the same lines as the case compiled for iptables.
fn ipmark_gives_the_marks(name: &str) {
    let case = find_case(name);
    let p = prepare(&case);
    let edit = |cfg: &std::path::Path| {
        let file = cfg.join("mangle");
        let text = std::fs::read_to_string(&file).unwrap();
        let mut out = String::new();
        let mut replaced = false;
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.first().is_some_and(|a| a.starts_with("MARK(0x10")) && f.get(4) == Some(&"1004") {
                if !replaced {
                    out.push_str("IPMARK(src,0xff,0x100):P\teth1\t-\ttcp\t1004\n");
                    replaced = true;
                }
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        assert!(replaced, "{}: no MARK rules for port 1004", name);
        std::fs::write(&file, out).unwrap();
    };
    let nft = compile_edited(&case, &p.dir, Backend::Nftables, "-ipmark", edit).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
    assert!(std::fs::read_to_string(&nft).unwrap().contains("meta mark set @nh,"), "{}: no IPMARK rule in the nftables script", name);
    let (a, _) = run(&p, "iptables", "");
    let (b, _) = run_script(&p, &nft, "nftables-ipmark", "");
    let d = differences(&a, &b);
    assert!(d.is_empty(), "{}: IPMARK differs from the MARK rules (- iptables with MARK, + nftables with IPMARK):\n{}", name, d.join("\n"));
}

/// The rules of the mangle table, by chain, from `iptables-save -c`
/// output: whether each counted a packet, and whether it is a counting rule
/// (without a target).
fn iptables_counts(save: &str) -> std::collections::BTreeMap<String, Vec<(bool, bool)>> {
    let mut m: std::collections::BTreeMap<String, Vec<(bool, bool)>> = Default::default();
    for l in save.lines() {
        let Some((counts, rule)) = l.strip_prefix('[').and_then(|l| l.split_once("] -A ")) else { continue };
        let counting = !rule.contains(" -j ") && !rule.contains(" -g ");
        let packets: u64 = counts.split(':').next().and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("counts in {:?}", l));
        m.entry(rule.split(' ').next().unwrap_or_default().to_string()).or_default().push((packets > 0, counting));
    }
    m
}

/// The rules of the mangle table's chains (`mangle/<name>`) in
/// `nft list table` output, by iptables chain name: whether each counted a
/// packet (every rule has a counter), and whether it is a counting rule
/// (nothing after its counter but a comment). A rule that counts in a
/// named counter is left out.
fn nftables_counts(listing: &str) -> std::collections::BTreeMap<String, Vec<(bool, bool)>> {
    let mut m: std::collections::BTreeMap<String, Vec<(bool, bool)>> = Default::default();
    let mut chain = None;
    for l in listing.lines().map(str::trim) {
        if let Some(name) = l.strip_prefix("chain ").and_then(|c| c.strip_suffix(" {")) {
            chain = name.strip_prefix("mangle/").map(str::to_string);
            continue;
        }
        let (Some(c), Some((_, rest))) = (&chain, l.split_once("counter packets ")) else { continue };
        if l.contains("counter name ") {
            continue;
        }
        let packets: u64 = rest.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("counts in {:?}", l));
        // `<packets> bytes <bytes>`, then the target, if any
        let after: Vec<&str> = rest.splitn(4, ' ').collect();
        let counting = after.get(3).is_none_or(|t| t.starts_with("comment "));
        m.entry(c.clone()).or_default().push((packets > 0, counting));
    }
    m
}

/// The named counters in `nft list table` output, with their packets.
fn named_counters(listing: &str) -> Vec<(String, u64)> {
    let mut v = Vec::new();
    let mut lines = listing.lines().map(str::trim);
    while let Some(l) = lines.next() {
        if let Some(name) = l.strip_prefix("counter ").and_then(|c| c.strip_suffix(" {")) {
            let packets = lines.next().and_then(|n| n.strip_prefix("packets ")).and_then(|n| n.split(' ').next()).and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("no packets for counter {}", name));
            v.push((name.to_string(), packets));
        }
    }
    v
}

/// The accounting rules count the probes alike with both back ends: once
/// the probes are done, the same rules of the mangle table
/// (ACCOUNTING_TABLE=mangle) have counted packets, the counting rules of
/// the accounting chains and the rules that jump to them or leave them
/// alike.
/// The nftables run has an NFACCT rule added (the iptables of this host
/// may lack the nfacct program that the iptables script needs for it),
/// whose named counters must have counted the TCP probes that leave by
/// eth0.
fn accounting_counts(name: &str) {
    let case = find_case(name);
    let p = prepare(&case);
    let edit = |cfg: &std::path::Path| {
        let file = cfg.join("accounting");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.lines().filter(|l| l.starts_with("?SECTION")).next_back() == Some("?SECTION POSTROUTING"), "{}: the accounting file must end with the POSTROUTING section", name);
        std::fs::write(&file, format!("{}NFACCT(probes,all!)\t-\t-\teth0\ttcp\n", text)).unwrap();
    };
    let nft = compile_edited(&case, &p.dir, Backend::Nftables, "-nfacct", edit).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
    let family = if p.v6() { "ip6" } else { "ip" };
    let save = if p.v6() { "ip6tables-save" } else { "iptables-save" };
    let (_, _, saved) = run_script_after(&p, &p.script, "iptables-counts", "", &format!("{} -c -t mangle", save));
    let (_, _, listed) = run_script_after(&p, &nft, "nftables-counts", "", &format!("nft list table {} shorewallng", family));
    let (a, b) = (iptables_counts(&saved), nftables_counts(&listed));
    eprintln!("{}: rules (chain: [(counted, counting rule)]) {:?}", name, a);
    let counting = a.values().flatten().filter(|(_, counting)| *counting);
    assert!(counting.clone().any(|(c, _)| *c) && counting.clone().any(|(c, _)| !*c), "{}: the probes must reach some counting rules and not others: {:?}", name, a);
    let targets = a.values().flatten().filter(|(_, counting)| !*counting);
    assert!(targets.clone().any(|(c, _)| *c), "{}: the probes must reach some rules with a target: {:?}", name, a);
    assert_eq!(a, b, "{}: the rules that counted differ (left iptables, right nftables)", name);
    let mut counters = named_counters(&listed);
    counters.sort();
    assert_eq!(counters.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), ["nfacct.all", "nfacct.probes"], "{}: {}", name, listed);
    assert!(counters.iter().all(|(_, n)| *n > 0), "{}: a named counter counted nothing: {:?}", name, counters);
}

/// Deleting the loaded rule that accepts SSH from `loc` (behind eth1) to
/// the firewall changes what the probes see: the probe from the eth1 host
/// to the firewall's eth1 address on port 22 is no longer accepted. With
/// iptables the rule is found in `iptables-save` output; with nftables in
/// `nft -a list chain` output, and deleted by its handle.
fn deleted_accept_rule_is_seen(name: &str, backend: Backend) {
    let case = find_case(name);
    let p = prepare(&case);
    let (script, delete, rule) = match backend {
        Backend::Iptables => {
            let (iptables, save) = if p.v6() { ("ip6tables", "ip6tables-save") } else { ("iptables", "iptables-save") };
            let delete = format!(
                "line=$({save} -t filter | grep -e '^-A loc-fw ' | grep -e '--dport 22 ' | grep -m1 -e '-j ACCEPT'); \
                 echo \"$line\"; eval \"{iptables} -t filter -D ${{line#-A }}\""
            );
            (p.script.clone(), delete, "-A loc-fw ")
        }
        Backend::Nftables => {
            let script = compile(&case, &p.dir, Backend::Nftables).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
            let family = if p.v6() { "ip6" } else { "ip" };
            let delete = format!(
                "line=$(nft -a list chain {family} shorewallng loc-fw | grep -e 'tcp dport 22 ' | grep -m1 -e ' accept'); \
                 echo \"$line\"; nft delete rule {family} shorewallng loc-fw handle ${{line##*# handle }}"
            );
            (script, delete, "tcp dport 22 ")
        }
    };
    let (before, _) = run_script(&p, &script, &format!("{}-before-delete", backend.name()), "");
    let (after, deleted) = run_script(&p, &script, &format!("{}-after-delete", backend.name()), &delete);
    let deleted = deleted.trim().to_string();
    assert!(deleted.contains(rule), "{}: no rule deleted: {:?}", name, deleted);
    let d = differences(&before, &after);
    eprintln!("{}: deleted `{}`; {} results differ:\n{}", name, deleted, d.len(), d.join("\n"));
    assert!(!d.is_empty(), "{}: deleting `{}` changed no result", name, deleted);
    let eth1 = p.links.iter().find(|l| l.interface == "eth1").expect("an eth1 link");
    let label = format!("tcp eth1 {} -> {} 22: ", eth1.hosts[0], eth1.firewall);
    let find = |lines: &[String]| lines.iter().find(|l| l.starts_with(&label)).cloned().unwrap_or_default();
    assert_eq!(outcome(&find(&before)), "open", "{}", find(&before));
    assert_ne!(outcome(&find(&after)), "open", "{}", find(&after));
}

/// A load of the nftables back end is one transaction: with the firewall
/// reloaded again and again while the probes run, every probe has the
/// result it has without the reloads (the ruleset before and after each
/// reload is the same, and no packet meets a half-loaded one).
fn reloads_change_no_result(name: &str) {
    let case = find_case(name);
    let p = prepare(&case);
    let script = compile(&case, &p.dir, Backend::Nftables).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
    let (quiet, _) = run_script(&p, &script, "nftables-quiet", "");
    let dir = p.dir.display();
    let reloads = format!(
        "rm -f {dir}/reloads {dir}/stop-reloading; \
         ( while [ ! -f {dir}/stop-reloading ]; do {s} reload > /dev/null 2>&1 && echo ok >> {dir}/reloads || echo failed >> {dir}/reloads; done ) &",
        s = script.display()
    );
    let stop = format!("touch {dir}/stop-reloading; wait; echo RELOADS $(grep -c ok {dir}/reloads) $(grep -c failed {dir}/reloads || true)");
    let (busy, _, after) = run_script_after(&p, &script, "nftables-reloading", &reloads, &stop);
    let counts = after.lines().find_map(|l| l.strip_prefix("RELOADS ")).unwrap_or("").to_string();
    eprintln!("{}: {} probes, reloads (ok failed): {}", name, p.spec.probes.len(), counts);
    let ok: usize = counts.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    assert!(ok > 0 && counts.ends_with(" 0"), "{}: reloads: {:?}", name, counts);
    let d = differences(&quiet, &busy);
    assert!(d.is_empty(), "{}: results differ while the firewall was reloaded (- quiet, + reloading):\n{}", name, d.join("\n"));
}

/// The command line of the CLI for the configuration that `script` was
/// compiled from (`cfg-<back end><label>` in the directory of `p`), with
/// the script's VARDIR: an rc file and a CONFDIR that names it.
fn cli_command(p: &Prepared, backend: Backend, label: &str) -> String {
    let product = if p.v6() { "shorewallng6" } else { "shorewallng" };
    let etc = p.dir.join(format!("etc-{}{}", backend.name(), label));
    let _ = std::fs::create_dir_all(&etc);
    let link = etc.join(product);
    if !link.exists() {
        std::os::unix::fs::symlink(p.dir.join(format!("cfg-{}{}", backend.name(), label)), &link).unwrap();
    }
    let rc = p.dir.join(format!("rc-cli-{}{}", backend.name(), label));
    std::fs::write(&rc, format!("CONFDIR={}\nVARLIB={}\n", etc.display(), p.dir.join("var").display())).unwrap();
    format!(
        "{} --family={} --rc={} --share-dir={}",
        env!("CARGO_BIN_EXE_shorewallng"),
        if p.v6() { 6 } else { 4 },
        rc.display(),
        cases::root().join("share").display()
    )
}

/// Run `script` with `change` from a VARDIR without the files of earlier
/// runs (the rules of the dynamic chain, the carried set elements).
fn run_fresh(p: &Prepared, script: &std::path::Path, label: &str, change: &str) -> (Vec<String>, String) {
    let _ = std::fs::remove_dir_all(p.dir.join("var"));
    run_script(p, script, label, change)
}

/// The result line of the probe of `proto` from `src` to `dst` on `port`.
fn probe_line<'a>(lines: &'a [String], proto: &str, src: IpAddr, dst: IpAddr, port: u16) -> &'a str {
    let head = format!(" {} -> {} {}: ", src, dst, port);
    lines.iter().find(|l| l.starts_with(&format!("{} ", proto)) && l.contains(&head)).map(String::as_str).unwrap_or_else(|| panic!("no probe {} {} -> {} {}", proto, src, dst, port))
}

fn passed(line: &str) -> bool {
    matches!(outcome(line), "open" | "reply")
}

/// The dynamic commands of the chain form of DYNAMIC_BLACKLIST, through
/// the CLI, with each back end: `drop` of the loc host, `reject` of the
/// second net host and `open` of TCP port 8080 on the firewall's net
/// address for the first net host. The probes see each of them, alike
/// with both back ends; after a `reload` the blacklist stays and the open
/// is gone, alike with both.
fn dynamic_commands_are_seen(name: &str) {
    let case = find_case(name);
    let p = prepare(&case);
    let nft = compile(&case, &p.dir, Backend::Nftables).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
    let (net, loc) = (&p.links[0], &p.links[1]);
    let (h1, h2, fw, lochost) = (net.hosts[0], net.hosts[1], net.firewall, loc.hosts[0]);
    let mut results = Vec::new();
    for (backend, script) in [(Backend::Iptables, p.script.clone()), (Backend::Nftables, nft)] {
        let b = backend.name();
        let cli = cli_command(&p, backend, "");
        let cmds = format!("{cli} drop {lochost} && {cli} reject {h2} && {cli} open {h1} {fw} tcp 8080");
        let (base, _) = run_fresh(&p, &script, &format!("{}-dynamic-base", b), "");
        let (with, said) = run_fresh(&p, &script, &format!("{}-dynamic", b), &format!("{cmds} 2>&1"));
        let (reloaded, _) = run_fresh(&p, &script, &format!("{}-dynamic-reload", b), &format!("{cmds} >/dev/null 2>&1 && {} reload >/dev/null 2>&1; echo $?", script.display()));
        assert!(said.contains(&format!("{} Dropped", lochost)) && said.contains(&format!("{} Rejected", h2)) && said.contains("Firewall dynamically opened"), "{}: {}: {}", name, b, said);
        let open = |l: &[String]| outcome(probe_line(l, "tcp", h1, fw, 8080)).to_string();
        assert_ne!(open(&base), "open", "{}: {}", name, b);
        assert_eq!(open(&with), "open", "{}: {}: open had no effect", name, b);
        assert_eq!(open(&reloaded), open(&base), "{}: {}: the open stayed over the reload", name, b);
        for (i, l) in base.iter().enumerate() {
            let from = |h: IpAddr| l.contains(&format!(" {} -> ", h));
            if passed(l) && (from(lochost) || from(h2)) {
                assert!(!passed(&with[i]), "{}: {}: still passes after drop/reject: {}", name, b, with[i]);
                assert!(!passed(&reloaded[i]), "{}: {}: passes again after the reload: {}", name, b, reloaded[i]);
            }
        }
        eprintln!("{}: {}: {} results changed by the commands", name, b, differences(&base, &with).len());
        results.push((with, reloaded));
    }
    let d = differences(&results[0].0, &results[1].0);
    assert!(d.is_empty(), "{}: after the commands the back ends differ (- iptables, + nftables):\n{}", name, d.join("\n"));
    let d = differences(&results[0].1, &results[1].1);
    assert!(d.is_empty(), "{}: after the commands and a reload the back ends differ (- iptables, + nftables):\n{}", name, d.join("\n"));
}

/// The network of the host `h`: its /24, or /64 for IPv6.
fn network_of(h: IpAddr) -> String {
    match h {
        IpAddr::V4(a) => {
            let o = a.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// The set forms (BACKEND=nftables; the iptables back end would need
/// ipset): with DYNAMIC_BLACKLIST=ipset-only, `blacklist` of the loc
/// host's network stops every probe from that host; with a
/// dynamic zone `dmz` in net whose hosts may reach TCP port 8080 on the
/// firewall, `add` of the first net host lets that probe pass. The probes
/// between the other hosts do not change. Both stay over a `reload`;
/// `allow` and `delete` undo them.
fn dynamic_sets_are_seen(name: &str) {
    let case = find_case(name);
    let p = prepare(&case);
    let v6 = p.v6();
    let edit = |cfg: &std::path::Path| {
        let conf = cfg.join(if v6 { "shorewallng6.conf" } else { "shorewallng.conf" });
        let text = std::fs::read_to_string(&conf).unwrap();
        let text: String = text.lines().filter(|l| !l.starts_with("DYNAMIC_BLACKLIST=")).map(|l| format!("{}\n", l)).collect();
        std::fs::write(&conf, format!("{}DYNAMIC_BLACKLIST=ipset-only:SW_DBLT\n", text)).unwrap();
        let append = |f: &str, line: &str| {
            let path = cfg.join(f);
            let old = std::fs::read_to_string(&path).unwrap_or_default();
            std::fs::write(&path, format!("{}{}", old, line)).unwrap();
        };
        append("zones", &format!("dmz:net\t{}\n", if v6 { "ipv6" } else { "ipv4" }));
        append("hosts", "dmz\tNET_IF:dynamic\n");
        append("rules", "ACCEPT\tdmz\t$FW\ttcp\t8080\n");
    };
    let nft = compile_edited(&case, &p.dir, Backend::Nftables, "-sets", edit).unwrap_or_else(|e| panic!("{}: the nftables compile failed: {}", name, e));
    let (net, h1, h2, fw) = (&p.links[0], p.links[0].hosts[0], p.links[1].hosts[0], p.links[0].firewall);
    let cli = cli_command(&p, Backend::Nftables, "-sets");
    let network = network_of(h2);
    let iface = &net.interface;
    let sep = if v6 { "|" } else { ":" };
    let cmds = format!("{cli} blacklist {network} && {cli} add '{iface}{sep}{h1}' dmz");
    let (base, _) = run_fresh(&p, &nft, "nftables-sets-base", "");
    let (with, said) = run_fresh(&p, &nft, "nftables-sets", &format!("{cmds} 2>&1 && {cli} show dynamic dmz 2>&1"));
    assert!(said.contains(&format!("{} Blacklisted", network)) && said.contains("added to zone dmz") && said.contains(&format!("    {}", h1)), "{}: {}", name, said);
    let (reloaded, _) = run_fresh(&p, &nft, "nftables-sets-reload", &format!("{cmds} >/dev/null 2>&1 && {} reload >/dev/null 2>&1", nft.display()));
    let (undone, said) = run_fresh(&p, &nft, "nftables-sets-undone", &format!("{cmds} >/dev/null 2>&1 && {cli} allow {network} 2>&1 && {cli} delete '{iface}{sep}{h1}' dmz 2>&1"));
    assert!(said.contains(&format!("{} Allowed", network)) && said.contains("deleted from zone dmz"), "{}: {}", name, said);
    let port = |l: &[String]| outcome(probe_line(l, "tcp", h1, fw, 8080)).to_string();
    assert_ne!(port(&base), "open", "{}", name);
    assert_eq!(port(&with), "open", "{}: add had no effect", name);
    // the first net host is in dmz now, which changes the zone of its
    // other probes too; those of the other hosts stay as they were
    let mut changed = 0;
    for (i, l) in base.iter().enumerate() {
        let from = |h: IpAddr| l.contains(&format!(" {} -> ", h));
        let to = |h: IpAddr| l.contains(&format!(" -> {} ", h));
        if from(h2) {
            assert!(!passed(&with[i]), "{}: passes with its network blacklisted: {}", name, with[i]);
            changed += usize::from(passed(l));
        } else if !from(h1) && !to(h1) && !to(h2) {
            assert_eq!(*l, with[i], "{}: changed by blacklist/add", name);
        }
    }
    assert!(changed > 0, "{}: no probe from {} passed before", name, h2);
    let d = differences(&with, &reloaded);
    assert!(d.is_empty(), "{}: the reload changed the results (- before, + after):\n{}", name, d.join("\n"));
    let d = differences(&base, &undone);
    assert!(d.is_empty(), "{}: allow and delete did not undo blacklist and add (- before, + after):\n{}", name, d.join("\n"));
}
