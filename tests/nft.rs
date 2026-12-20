// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in acceptance tests of the nftables back end's output by nft itself:
//! `nft --check`, then a real load and `nft list table`, each inside an
//! unprivileged user and network namespace (`unshare -rn`), so that nothing
//! reaches the host's ruleset.
//!
//! * Every case of `tests/cases` and `tests/golden/extra` that the nftables
//!   back end compiles: the script's own `setup_netfilter` writes the
//!   commands and loads them (and its `stop_firewall` the stopped ruleset), they pass `nft --check`, and the listing has every
//!   chain of the preview and every comment and log prefix as the
//!   configuration gives it.
//!   nft's JSON listing of each loaded table, read with shorewallng's own
//!   reader (`backend::nftables::listing`), agrees with the text listing;
//!   the outputs are kept in `target/tmp/nft-json/` (the source of the
//!   parser's fixtures of this nft version).
//! * Every chain name of the golden previews, as the writer names it, is a
//!   name that nft takes (declared, and the target of a jump).
//! * The elements of the sets are carried over a reload, a stop and a
//!   start: those that rules and the administrator added to the dynamic
//!   blacklist and dynamic zone sets, and with SAVE_IPSETS=Yes those of
//!   the sets file's sets (with their timeouts); without it, a reload
//!   gives the sets file's sets the file's elements again; elements that
//!   the new sets do not take give a warning and a load without them.
//! * Comments and log prefixes with the characters that nft strings take
//!   (backslashes, quotes, UTF-8, ...) and at their length limits load and
//!   list back as written, in the text listing and in the JSON one.
//!
//! Run with `make test-nft` (`cargo test --test nft -- --ignored`).

#[path = "support/cases.rs"]
mod cases;

use cases::{root, share_parent, Case, CaseFamily};
use shorewallng::backend::nftables::listing::Listing;
use shorewallng::backend::nftables::names::chain_name;
use shorewallng::backend::nftables::strings::{COMMENT_MAX, LOG_PREFIX_MAX};
use shorewallng::chains::Table;
use shorewallng::context::Ctx;
use shorewallng::diag::Diag;
use shorewallng::family::Family;
use shorewallng::options::{Command as Cmd, Options};
use shorewallng::system::RealSystem;
use std::path::Path;
use std::process::Command;

/// Can nft run in a new user and network namespace here?
fn nft_usable() -> bool {
    let ok = Command::new("unshare").args(["-rn", "sh", "-c", "nft list ruleset >/dev/null"]).status().is_ok_and(|s| s.success());
    if !ok {
        eprintln!("unshare -rn with nft is not usable here; skipped");
    }
    ok
}

/// Run the shell commands `body` in a new user and network namespace; the
/// status, standard output and standard error.
fn in_namespace(body: &str) -> (bool, String, String) {
    let o = cases::hermetic(&mut Command::new("unshare")).args(["-rn", "sh", "-c", body]).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// Check, load and list the commands in `file`: the listing, or the error.
fn check_and_load(file: &Path, family: &str) -> Result<String, String> {
    let f = file.display();
    let (ok, out, err) = in_namespace(&format!("nft --check -f {f} && nft -f {f} && nft list table {family} shorewallng"));
    if ok {
        Ok(out)
    } else {
        Err(err)
    }
}

/// The options of a compile of `case` from `cfg` with the nftables
/// capabilities.
fn options(case: &Case, cfg: &Path, command: Cmd) -> Options {
    let family = if case.family() == CaseFamily::V6 { Family::Ipv6 } else { Family::Ipv4 };
    let mut opts = Options::new(command, family);
    opts.test = true;
    opts.directory = Some(cfg.to_path_buf());
    opts.capabilities = Some(case.nftables_capabilities_file());
    opts.share_parent = Some(share_parent());
    opts
}

/// The run-time variables of the MAC addresses of gateways that `preview`
/// uses (`$SW_ETH0_ISP1_MAC`).
fn run_time_macs(preview: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (i, _) in preview.match_indices("$SW_") {
        let name: String = preview[i + 1..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.ends_with("_MAC") && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// The values between `"` after each `key "` in `text`.
fn strings_after(text: &str, key: &str) -> Vec<String> {
    let pat = format!("{} \"", key);
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(&pat) {
        let after = &rest[i + pat.len()..];
        let end = after.find('"').unwrap();
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

/// The line between the outputs of the commands in one namespace.
const JSON_MARK: &str = "@@json@@";

/// The names after `\t<kind> ` up to ` {` of the top-level objects of a
/// text listing.
fn object_names(listing: &str, kind: &str) -> Vec<String> {
    let head = format!("\t{} ", kind);
    listing.lines().filter_map(|l| l.strip_prefix(&head)).filter_map(|r| r.strip_suffix(" {")).map(str::to_string).collect()
}

/// What nft's JSON listing of a table says, read with shorewallng's
/// reader, agrees with its text listing: the same chains in the same order
/// (also in `nft -j list chains`), sets, named counters, rules and
/// comments, with a handle for each rule. Returns the disagreements.
fn json_agrees(case: &str, family: &str, listing: &str, table: &str, chains: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let l = match Listing::read(table) {
        Ok(l) => l,
        Err(e) => return vec![format!("{case}: nft -j list table cannot be read: {e}")],
    };
    let c = match Listing::read(chains) {
        Ok(c) => c,
        Err(e) => return vec![format!("{case}: nft -j list chains cannot be read: {e}")],
    };
    if l.version.is_none() || l.schema != Some(1) || !l.has_table(family, "shorewallng") {
        failures.push(format!("{case}: metainfo or table missing: {:?} {:?}", l.version, l.schema));
    }
    let names: Vec<String> = l.chains(family, "shorewallng").map(|c| c.name.clone()).collect();
    let listed: Vec<String> = c.chains(family, "shorewallng").map(|c| c.name.clone()).collect();
    if names != object_names(listing, "chain") || listed != names {
        failures.push(format!("{case}: the chains differ:\njson  {:?}\nchains {:?}\ntext  {:?}", names, listed, object_names(listing, "chain")));
    }
    let mut sets: Vec<String> = l.sets(family, "shorewallng").map(|s| s.name.clone()).collect();
    let mut text_sets = object_names(listing, "set");
    text_sets.extend(object_names(listing, "map"));
    sets.sort();
    text_sets.sort();
    if sets != text_sets {
        failures.push(format!("{case}: the sets differ: {:?} {:?}", sets, text_sets));
    }
    let counters: Vec<String> = l.counters(family, "shorewallng").map(|c| c.name.clone()).collect();
    let text_counters: Vec<String> = object_names(listing, "counter").into_iter().map(|n| n.trim_matches('"').to_string()).collect();
    if counters != text_counters {
        failures.push(format!("{case}: the named counters differ: {:?} {:?}", counters, text_counters));
    }
    let rules: Vec<_> = l.rules(family, "shorewallng").collect();
    // the lines with two tabs in the chains, but a base chain's type
    let mut in_chain = false;
    let mut text_rules = 0;
    for l in listing.lines() {
        if l.starts_with("\tchain ") {
            in_chain = true;
        } else if l == "\t}" {
            in_chain = false;
        } else if in_chain && l.starts_with("\t\t") && !l.starts_with("\t\t\t") && !l.starts_with("\t\ttype ") {
            text_rules += 1;
        }
    }
    if rules.len() != text_rules || rules.iter().any(|r| r.handle.is_none() || r.chain.is_empty()) {
        failures.push(format!("{case}: {} rules in JSON, {} in the text, or one without a handle", rules.len(), text_rules));
    }
    let mut comments: Vec<String> = rules.iter().filter_map(|r| r.comment.clone()).collect();
    let mut text_comments = strings_after(listing, "comment");
    comments.sort();
    text_comments.sort();
    if comments != text_comments {
        failures.push(format!("{case}: the comments differ:\n{:?}\n{:?}", comments, text_comments));
    }
    // every rule of the writer has a counter, and nothing has counted yet
    if rules.iter().any(|r| r.counter.is_some_and(|c| c != (0, 0))) {
        failures.push(format!("{case}: a counter that has counted"));
    }
    failures
}

#[test]
#[ignore]
fn compiled_cases_load() {
    if !nft_usable() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut loaded = Vec::new();
    let cases: Vec<Case> = Case::all(&cases::cases_dir()).into_iter().chain(Case::all(&root().join("tests/golden/extra"))).collect();
    let mut failures = Vec::new();
    for case in &cases {
        let copy = case.config_copy();
        copy.set_backend("nftables");
        // the script's initialize looks for nft in PATH, which some test
        // configurations leave empty
        for f in ["shorewallng.conf", "shorewallng6.conf"].map(|f| copy.path().join(f)).iter().filter(|f| f.is_file()) {
            let text = std::fs::read_to_string(f).unwrap();
            if !text.lines().any(|l| l.starts_with("PATH=") && l != "PATH=" && l != "PATH=\"\"") {
                std::fs::write(f, format!("{text}PATH=/sbin:/bin:/usr/sbin:/usr/bin\n")).unwrap();
            }
        }
        let mut opts = options(case, copy.path(), Cmd::Check);
        opts.preview = true;
        let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(case.environment())), Diag::buffered(1));
        let Ok(preview) = shorewallng::compiler::compile_to_preview(&mut ctx) else { continue };
        let mut ctx = Ctx::new(options(case, copy.path(), Cmd::Compile), Box::new(RealSystem::with_environment(case.environment())), Diag::buffered(1));
        // the script can still need what only it does (a provider load= name, ...)
        let script = match shorewallng::compiler::compile_to_script(&mut ctx) {
            Ok(s) => s,
            Err(e) if e.to_string().starts_with("Not yet supported by the nftables back end") => continue,
            Err(e) => panic!("{}: the preview compiles, the script does not: {}", case.name, e),
        };
        let family = if case.family() == CaseFamily::V6 { "ip6" } else { "ip" };
        let dir = tmp.path().join(case.name.replace('/', "-"));
        std::fs::create_dir_all(&dir).unwrap();
        // the script's own setup_netfilter writes the commands and loads
        // them (its functions, without the part that runs a command; its
        // initialize finds nft)
        let cut = script.find("# E X E C U T I O N    B E G I N S   H E R E").expect("the start of the script's commands");
        std::fs::write(dir.join("functions"), &script[..cut]).unwrap();
        // the MAC addresses of the providers' gateways, which the script
        // finds before it loads the ruleset
        let macs: String = run_time_macs(&preview).iter().map(|v| format!("{}=02:00:00:00:00:01; ", v)).collect();
        let (ok, out, err) = in_namespace(&format!(
            "VARDIR={d}; VERBOSITY=0; {macs}. {d}/functions; initialize && setup_netfilter && nft list table {family} shorewallng && echo {JSON_MARK} && nft -j list table {family} shorewallng && echo {JSON_MARK} && nft -j list chains {family}",
            d = dir.display()
        ));
        if !ok {
            failures.push(format!("{}: the script's setup_netfilter fails:\n{}", case.name, err));
            continue;
        }
        let parts: Vec<&str> = out.split(&format!("{JSON_MARK}\n")).collect();
        let [listing, json_table, json_chains] = parts[..] else { panic!("{}: {}", case.name, out) };
        let listing = listing.to_string();
        failures.extend(json_agrees(&case.name, family, &listing, json_table, json_chains));
        let fixtures = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nft-json");
        std::fs::create_dir_all(&fixtures).unwrap();
        let label = case.name.replace('/', "-");
        for (suffix, text) in [("table.txt", listing.as_str()), ("table.json", json_table), ("chains.json", json_chains)] {
            std::fs::write(fixtures.join(format!("{label}.{suffix}")), text).unwrap();
        }
        // which nft --check also takes, in a namespace of its own
        let input = dir.join(".nft-input");
        if let Err(e) = check_and_load(&input, family) {
            failures.push(format!("{}: nft refuses the script's commands:\n{}", case.name, e));
            continue;
        }
        // the stopped ruleset: stop_firewall loads it in place of the
        // ruleset
        let (ok, stopped, err) = in_namespace(&format!(
            "VARDIR={d}; VERBOSITY=0; COMMAND=stop; {macs}. {d}/functions; initialize && setup_netfilter && stop_firewall && nft list table {family} shorewallng",
            d = dir.display()
        ));
        if !ok || err.contains("ERROR") || stopped == listing {
            failures.push(format!("{}: the script's stop_firewall does not load the stopped ruleset ({}):\n{}{}", case.name, if ok { "loaded" } else { "failed" }, err, stopped));
            continue;
        }
        // after the ruleset, whose other tables (the arp table) it deletes
        let (ok, _, err) = in_namespace(&format!("nft -f {i} && nft --check -f {s} && nft -f {s} && nft list table {family} shorewallng", i = input.display(), s = dir.join(".nft-stop-input").display()));
        if !ok {
            failures.push(format!("{}: nft refuses the script's stopped ruleset:\n{}", case.name, err));
            continue;
        }
        // the arprules entries: shorewallng's arp table, with a rule for each
        let arp_rules = preview.lines().filter(|l| l.starts_with("add rule arp shorewallng ")).count();
        if arp_rules > 0 {
            let (ok, out, err) = in_namespace(&format!("nft -f {} && nft list table arp shorewallng", input.display()));
            let listed = out.lines().filter(|l| l.contains(" counter packets ")).count();
            if !ok || listed != arp_rules {
                failures.push(format!("{}: the arp table has {} rules, not {}:\n{}{}", case.name, listed, arp_rules, err, out));
                continue;
            }
        }
        // every chain of the preview, and every comment and log prefix as
        // the configuration gives it (the preview shows them unescaped), is
        // in the listing
        for l in preview.lines().filter_map(|l| l.strip_prefix(&format!("add chain {} shorewallng ", family))) {
            let name = l.split(' ').next().unwrap();
            if !listing.contains(&format!("\tchain {} {{", name)) {
                failures.push(format!("{}: chain {} is not in the listing", case.name, name));
            }
        }
        for key in ["comment", "log prefix"] {
            for s in strings_after(&preview, key) {
                if !listing.contains(&format!("{} \"{}\"", key, s)) {
                    failures.push(format!("{}: {} {:?} is not in the listing:\n{}", case.name, key, s, listing));
                }
            }
        }
        loaded.push(case.name.clone());
    }
    eprintln!("nft: {} of {} cases compile and load: {}", loaded.len(), cases.len(), loaded.join(", "));
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
    // cases that must load whatever else the back end does not write yet
    for name in ["nft-minimal", "nft-minimal-v6", "v4-maclist", "accounting-counters", "accounting-nfacct", "accounting-ipsec-dir", "maclist-ttl", "maclist-ttl-v6", "sets", "sets-v6", "common-dbl", "zones-branches", "arprules-nft", "stoppedrules-ports", "v4-params"] {
        assert!(loaded.iter().any(|c| c == name), "{} did not compile", name);
    }
}

#[test]
#[ignore]
fn every_golden_chain_name_is_taken() {
    if !nft_usable() {
        return;
    }
    fn previews(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()) {
            let p = e.path();
            if p.is_dir() {
                previews(&p, out);
            } else if p.file_name().is_some_and(|n| n == "preview") {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    previews(&root().join("tests/golden"), &mut files);
    let mut names = std::collections::BTreeSet::new();
    for f in files {
        let mut table = None;
        for l in std::fs::read_to_string(f).unwrap().lines() {
            if let Some(t) = l.strip_prefix('*') {
                table = [Table::Raw, Table::Nat, Table::Mangle, Table::Filter].into_iter().find(|x| x.name() == t);
            } else if let (Some(t), Some(decl)) = (table, l.strip_prefix(':')) {
                names.insert(chain_name(t, decl.split(' ').next().unwrap()));
            }
        }
    }
    assert!(names.len() >= 400, "{}", names.len());
    let mut commands = String::from("add table ip shorewallng\nadd chain ip shorewallng from-here\n");
    for n in &names {
        commands.push_str(&format!("add chain ip shorewallng {}\n", n));
    }
    for n in &names {
        commands.push_str(&format!("add rule ip shorewallng from-here jump {}\n", n));
    }
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("names.nft");
    std::fs::write(&file, commands).unwrap();
    let listing = check_and_load(&file, "ip").unwrap_or_else(|e| panic!("nft refuses a chain name:\n{}", e));
    for n in &names {
        assert!(listing.contains(&format!("\tchain {} {{", n)) && listing.contains(&format!("jump {}\n", n)), "{} is not listed", n);
    }
    eprintln!("nft: {} chain names taken", names.len());
}

#[test]
#[ignore]
fn strings_load_as_written() {
    if !nft_usable() {
        return;
    }
    let comments = [
        r"back\slash \\ \n \ end".to_string(),
        "it's 'single' ; # {braces} $HOME $(id) `id` %s".to_string(),
        "é ü 日本".to_string(),
        "c".repeat(COMMENT_MAX - 2) + "é",
    ];
    let prefixes = ["a\\b 'q' %s #z ;w".to_string(), "p".repeat(LOG_PREFIX_MAX - 3) + "日"];
    let mut commands = String::from("add table ip shorewallng\nadd chain ip shorewallng c\n");
    for c in &comments {
        commands.push_str(&format!("add rule ip shorewallng c accept comment \"{}\"\n", c));
    }
    for p in &prefixes {
        commands.push_str(&format!("add rule ip shorewallng c log prefix \"{}\"\n", p));
    }
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("strings.nft");
    std::fs::write(&file, commands).unwrap();
    let listing = check_and_load(&file, "ip").unwrap_or_else(|e| panic!("nft refuses a string:\n{}", e));
    for c in &comments {
        assert!(listing.contains(&format!("comment \"{}\"", c)), "{:?} not in\n{}", c, listing);
    }
    for p in &prefixes {
        assert!(listing.contains(&format!("log prefix \"{}\"", p)), "{:?} not in\n{}", p, listing);
    }
    // nft's JSON listing gives them as written too, read with shorewallng's
    // reader (kept as a fixture source in target/tmp/nft-json)
    let (ok, json, err) = in_namespace(&format!("nft -f {} && nft -j list table ip shorewallng", file.display()));
    assert!(ok, "{}", err);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nft-json");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("strings.table.json"), &json).unwrap();
    let l = Listing::read(&json).unwrap();
    let read: Vec<String> = l.rules("ip", "shorewallng").filter_map(|r| r.comment.clone()).collect();
    assert_eq!(read, comments);
    let read: Vec<String> = l.rules("ip", "shorewallng").filter_map(|r| r.expr.iter().find_map(|e| e.get("log")?.str_of("prefix").map(str::to_string))).collect();
    assert_eq!(read, prefixes);
    // one byte more than the limits: refused by nft, which is why the
    // writer cuts them
    for (what, cmd) in [("comment", format!("accept comment \"{}\"", "c".repeat(COMMENT_MAX + 1))), ("log prefix", format!("log prefix \"{}\"", "p".repeat(LOG_PREFIX_MAX + 2)))] {
        std::fs::write(&file, format!("add table ip t\nadd chain ip t c\nadd rule ip t c {}\n", cmd)).unwrap();
        assert!(check_and_load(&file, "ip").is_err(), "nft takes a {} over the limit", what);
    }
}

/// The functions of the script of `case` compiled with the nftables back
/// end, in `dir` (`dir/functions`).
fn script_functions(case: &Case, dir: &Path) {
    let copy = case.config_copy();
    copy.set_backend("nftables");
    let mut ctx = Ctx::new(options(case, copy.path(), Cmd::Compile), Box::new(RealSystem::with_environment(case.environment())), Diag::buffered(1));
    let script = shorewallng::compiler::compile_to_script(&mut ctx).unwrap_or_else(|e| panic!("{}: {}", case.name, e));
    let cut = script.find("# E X E C U T I O N    B E G I N S   H E R E").expect("the start of the script's commands");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("functions"), &script[..cut]).unwrap();
}

/// The lines of each set of a `nft list table` listing (its type, flags
/// and elements), one string per set, its words joined by single spaces.
fn set_elements(listing: &str) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    let mut set = None;
    let mut text = String::new();
    for l in listing.lines().map(str::trim) {
        if let Some(n) = l.strip_prefix("set ").and_then(|r| r.strip_suffix(" {")) {
            set = Some(n.to_string());
            text.clear();
        } else if let Some(n) = &set {
            if l == "}" {
                out.insert(n.clone(), text.split_whitespace().collect::<Vec<_>>().join(" "));
                set = None;
            } else {
                text.push(' ');
                text.push_str(l);
            }
        }
    }
    out
}

#[test]
#[ignore]
fn set_elements_are_carried_over() {
    if !nft_usable() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    // IPv6, SAVE_IPSETS=Yes: every set
    let case = Case::load(&root().join("tests/golden/extra"), "sets-v6");
    let dir = tmp.path().join("v6");
    script_functions(&case, &dir);
    let add = "nft add element ip6 shorewallng SW_DBL6 { 2001:db8:5::5 timeout 1h }; \
               nft add element ip6 shorewallng .x36_dyn_eth2 { 2001:db8:6::/64 }; \
               nft add element ip6 shorewallng .kseen { 2001:db8:7::7 timeout 300s }; \
               nft add element ip6 shorewallng .kmarks { 0x9 }";
    let (ok, out, err) = in_namespace(&format!(
        "VARDIR={d}; VERBOSITY=0; COMMAND=start; . {d}/functions; initialize && setup_netfilter && {add} && \
         setup_netfilter && nft list table ip6 shorewallng && echo ==== && \
         COMMAND=stop && stop_firewall && nft list table ip6 shorewallng && echo ==== && \
         COMMAND=start && setup_netfilter && nft list table ip6 shorewallng",
        d = dir.display()
    ));
    assert!(ok && !err.contains("WARNING") && !err.contains("ERROR"), "{}{}", err, out);
    let runs: Vec<&str> = out.split("====\n").collect();
    assert_eq!(runs.len(), 3, "{}", out);
    for (run, listing) in ["reload", "stop", "start"].iter().zip(&runs) {
        let e = set_elements(listing);
        for (set, element) in [("SW_DBL6", "2001:db8:5::5 timeout 1h"), (".x36_dyn_eth2", "2001:db8:6::/64"), (".kseen", "2001:db8:7::7 timeout 5m"), (".kmarks", "0x00000009"), (".kadmins", "2001:db8:2::/124")] {
            let got = e.get(set).unwrap_or_else(|| panic!("{}: no set {} in\n{}", run, set, listing));
            assert!(got.contains(element.split(' ').next().unwrap()), "{}: {} lost {}: {}", run, set, element, got);
            // a timeout carried over is what was left of it
            if let Some(t) = element.split(' ').nth(2) {
                assert!(got.contains(" timeout ") && !got.contains(&format!("timeout {} expires {}", t, t)), "{}: {}: {}", run, set, got);
            }
        }
    }
    // across a reboot (a new namespace: no table): stop saved the elements
    // to ipsets.save, which start loads with SAVE_IPSETS=Yes
    let (ok, out, err) = in_namespace(&format!(
        "VARDIR={d}; VERBOSITY=0; rm -f {d}/ipsets.save; COMMAND=start; . {d}/functions; initialize && setup_netfilter && {add} && \
         COMMAND=stop && stop_firewall && grep -c '^add element' {d}/ipsets.save",
        d = dir.display()
    ));
    assert!(ok && out.trim().parse::<usize>().is_ok_and(|n| n >= 4), "{}{}", err, out);
    let (ok, out, err) = in_namespace(&format!("VARDIR={d}; VERBOSITY=0; COMMAND=start; . {d}/functions; initialize && setup_netfilter && nft list table ip6 shorewallng", d = dir.display()));
    assert!(ok && !err.contains("WARNING") && !err.contains("ERROR"), "{}{}", err, out);
    let e = set_elements(&out);
    for (set, element) in [("SW_DBL6", "2001:db8:5::5"), (".x36_dyn_eth2", "2001:db8:6::/64"), (".kseen", "2001:db8:7::7"), (".kmarks", "0x00000009")] {
        assert!(e.get(set).is_some_and(|s| s.contains(element)), "after a reboot: {} lost {}\n{}", set, element, out);
    }
    // elements that the new ruleset's sets do not take (here a network,
    // in a set that is no longer an interval set): a warning, and the load
    // without the elements carried over
    let functions = dir.join("functions");
    let text = std::fs::read_to_string(&functions).unwrap();
    let edited: String = text
        .lines()
        .filter(|l| !l.starts_with("add element ip6 shorewallng .kadmins "))
        .map(|l| if l.starts_with("add set ip6 shorewallng .kadmins ") { "add set ip6 shorewallng .kadmins { type ipv6_addr; }" } else { l })
        .map(|l| format!("{}\n", l))
        .collect();
    std::fs::write(dir.join("edited"), edited).unwrap();
    let (ok, out, err) = in_namespace(&format!(
        "VARDIR={d}; VERBOSITY=0; COMMAND=start; . {d}/functions; initialize && setup_netfilter && {add} && \
         . {d}/edited && setup_netfilter && nft list table ip6 shorewallng",
        d = dir.display()
    ));
    assert!(ok && err.contains("WARNING: The elements of the sets could not be carried over; loading without them"), "{}{}", err, out);
    let e = set_elements(&out);
    assert_eq!(e.get(".kadmins").map(String::as_str), Some("type ipv6_addr"), "{}", out);
    assert!(e.get("SW_DBL6").is_some_and(|s| !s.contains("elements")), "{}", out);
    assert!(e.get(".kmarks").is_some_and(|s| s.contains("elements = { 0x00000001, 0x00000002 }")), "{}", out);
    // IPv4, SAVE_IPSETS=No: a reload gives the sets file's sets the file's
    // elements again
    let case = Case::load(&root().join("tests/golden/extra"), "sets");
    let dir = tmp.path().join("v4");
    script_functions(&case, &dir);
    let (ok, out, err) = in_namespace(&format!(
        "VARDIR={d}; VERBOSITY=0; COMMAND=start; . {d}/functions; initialize && setup_netfilter && \
         nft add element ip shorewallng .ktrusted {{ 10.9.9.9 }} && setup_netfilter && nft list table ip shorewallng",
        d = dir.display()
    ));
    assert!(ok && !err.contains("WARNING"), "{}{}", err, out);
    let e = set_elements(&out);
    assert!(e.get(".ktrusted").is_some_and(|s| s.contains("elements = { 192.168.1.2 }") && !s.contains("10.9.9.9")), "{}", out);
    assert!(e.get(".ksvc").is_some_and(|s| s.contains("192.168.1.3 . 8080")), "{}", out);
}
