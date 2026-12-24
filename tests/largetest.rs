// SPDX-License-Identifier: GPL-2.0-or-later
//! The large test: real-world configurations kept outside the repository's
//! tracked files, in the git-ignored `largetest/`, compiled with both back
//! ends and compared with their reference, the output that shorewallng
//! wrote for them before.
//!
//! `largetest/shorewall` is an IPv4 configuration and `largetest/shorewall6`
//! an IPv6 one, both in the layout before migration (docs/MIGRATION.md).
//! Each is used in place and never modified; a family whose directory is
//! absent is skipped, and
//! without `largetest/` the test passes with a note.
//!
//! The test copies a configuration into a scratch directory under the cargo
//! target directory, which it deletes afterwards, and applies the
//! documented migration (docs/MIGRATION.md): renamed options get their new
//! names ([`rename_option`]), the settings of removed
//! options are blanked ([`drop_removed_options`]), `shorewall.conf`
//! (`shorewall6.conf`) is renamed to `shorewallng.conf`
//! (`shorewallng6.conf`) and `CONFIG_PATH` names shorewallng's directories
//! ([`migrate_config_path`]). The capabilities fixture of the family is
//! added. Each configuration is compiled twice: as it is, and with every
//! `*_HELPER` capability (and `HELPER_MATCH`) available, so that the
//! `CT:helper` entries of its conntrack file are compiled (`helpers/`).
//!
//! Each of those runs compiles the preview (`check -r`) and the script
//! (`compile`), once for each back end: BACKEND=iptables, and the default
//! back end, nftables (the BACKEND line blanked out and the nftables
//! capabilities added). The nftables compile must succeed or stop with the
//! nftables writer's error for what it does not support (or for text it
//! refuses, such as raw iptables text without an nftables form). The
//! outputs (`preview`, `script`, or `error.preview` and `error.script`,
//! and `warnings.preview` and `warnings.script`, the warnings of each
//! compile) are compared with the reference in
//! `largetest/reference/<ipv4|ipv6>/<iptables|nftables>/` (and its
//! `helpers/`), byte for byte after the configuration directory has been
//! replaced with `@CFG@` and the repository's directory with `@ROOT@`. A
//! difference fails the test with counts only (the lines that only the
//! reference has, and those that only the new output has): the
//! configurations are private.
//!
//! `SW_LARGETEST_UPDATE=1` writes the outputs to the reference instead of
//! comparing them, which makes them the new reference (see docs/TESTING.md:
//! only after the change has been checked).
//!
//! `SW_DUMP_LARGETEST=DIR` writes the IPv4 iptables outputs as they are,
//! before the paths are replaced (the run with helpers in `DIR/helpers`),
//! and `SW_DUMP_LARGETEST_NFT=DIR2` the IPv4 nftables outputs (in a
//! directory of its own), so that two versions of the compiler can be
//! compared with `diff -r`.
//!
//! Each iptables run prints how many of the preview's matches are left as
//! iptables text (counts only; seen with `--nocapture`), and each nftables
//! run the numbers of chains and rules, or the kind of error.

#[path = "support/cases.rs"]
mod cases;

use cases::{root, share_parent, ConfigCopy};
use shorewallng::context::Ctx;
use shorewallng::diag::Diag;
use shorewallng::family::Family;
use shorewallng::options::{Command, Options};
use shorewallng::system::RealSystem;
use std::path::{Path, PathBuf};

/// The family of a large-test configuration: its directory under
/// `largetest/`, its main configuration file there and here, the
/// capabilities fixture and the name of the reference directory.
#[derive(Clone, Copy)]
struct Fam {
    family: Family,
    source: &'static str,
    conf: &'static str,
    ng_conf: &'static str,
    capabilities: &'static str,
    reference: &'static str,
}

const IPV4: Fam = Fam { family: Family::Ipv4, source: "shorewall", conf: "shorewall.conf", ng_conf: "shorewallng.conf", capabilities: "ipv4", reference: "ipv4" };
impl Fam {
    /// What the names of the scratch copies under the cargo target
    /// directory add for the family (nothing for IPv4).
    fn dir_suffix(self) -> &'static str {
        if self.family == Family::Ipv6 {
            "-ipv6"
        } else {
            ""
        }
    }
}

const IPV6: Fam = Fam { family: Family::Ipv6, source: "shorewall6", conf: "shorewall6.conf", ng_conf: "shorewallng6.conf", capabilities: "ipv6", reference: "ipv6" };

/// The options that shorewallng has renamed: the old name and the new.
const RENAMED_OPTIONS: &[(&str, &str)] = &[("SHOREWALL_SHELL", "SHOREWALLNG_SHELL")];

/// A line of a main configuration file with a renamed option
/// ([`RENAMED_OPTIONS`]) under its new name. Other lines are returned as
/// they are.
fn rename_option(line: &str) -> String {
    for (old, new) in RENAMED_OPTIONS {
        if let Some(rest) = line.trim_start().strip_prefix(old).filter(|r| r.starts_with('=')) {
            let indent = &line[..line.len() - line.trim_start().len()];
            return format!("{}{}{}", indent, new, rest);
        }
    }
    line.to_string()
}

/// `text` (a main configuration file) with every setting of an option
/// that shorewallng has removed blanked out. The line stays, empty, so
/// that the other lines keep their numbers.
fn drop_removed_options(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        let name_len = t.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
        let removed = t.as_bytes().get(name_len) == Some(&b'=') && shorewallng::config::migration::RemovedOption::find(&t[..name_len]).is_some();
        if removed {
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

/// A `CONFIG_PATH=` line with the old `shorewall` directories replaced by
/// shorewallng's, as docs/MIGRATION.md describes: `${CONFDIR}/shorewall6`
/// becomes `${CONFDIR}/shorewallng6`, `${SHAREDIR}/shorewall6`
/// `${SHAREDIR}/shorewallng/ipv6`, and any other `}/shorewall` directory
/// `}/shorewallng`. Other lines are returned as they are.
fn migrate_config_path(line: &str) -> String {
    if !line.starts_with("CONFIG_PATH=") {
        return line.to_string();
    }
    let mut out = String::new();
    let mut rest = line;
    while let Some(i) = rest.find("}/shorewall") {
        let (head, tail) = rest.split_at(i);
        out.push_str(head);
        let after = &tail["}/shorewall".len()..];
        let ends = |s: &str| s.is_empty() || s.starts_with([':', '"', '/', '\'']);
        if let Some(a) = after.strip_prefix('6').filter(|a| ends(a)) {
            out.push_str(if head.ends_with("${SHAREDIR") { "}/shorewallng/ipv6" } else { "}/shorewallng6" });
            rest = a;
        } else if ends(after) {
            out.push_str("}/shorewallng");
            rest = after;
        } else {
            out.push_str("}/shorewall");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Copy the configuration of `fam`, migrate it to shorewallng's names and
/// set BACKEND=iptables. With `helpers`, every `*_HELPER` capability (and
/// `HELPER_MATCH`) is set. The copy is deleted when the result is dropped.
fn migrated_config(fam: Fam, helpers: bool) -> ConfigCopy {
    let src = root().join("largetest").join(fam.source);
    let name = format!("largetest-config{}{}", fam.dir_suffix(), if helpers { "-helpers" } else { "" });
    let copy = ConfigCopy::at(&src, &PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name));
    let dir = copy.path();
    let conf = dir.join(fam.conf);
    if conf.exists() {
        let text = std::fs::read_to_string(&conf).unwrap();
        let text: String = text.lines().map(|l| rename_option(l) + "\n").collect();
        let text: String = drop_removed_options(&text).lines().map(|l| migrate_config_path(l) + "\n").collect();
        std::fs::write(dir.join(fam.ng_conf), text).unwrap();
        std::fs::remove_file(&conf).unwrap();
    }
    copy.set_backend("iptables");
    let caps = std::fs::read_to_string(root().join(format!("tests/fixtures/capabilities/{}.capabilities", fam.capabilities))).unwrap();
    let caps: String = caps
        .lines()
        .map(|l| match l.split_once('=') {
            Some((k, _)) if helpers && (k.ends_with("_HELPER") || k == "HELPER_MATCH") => format!("{}=Yes\n", k),
            _ => format!("{}\n", l),
        })
        .collect();
    std::fs::write(dir.join("capabilities"), caps).unwrap();
    copy
}

/// A copy of the migrated configuration `cfg` for the default back end
/// (nftables): the BACKEND setting blanked out and the nftables
/// capabilities added.
fn nftables_config(cfg: &Path, at: PathBuf) -> ConfigCopy {
    let copy = ConfigCopy::at(cfg, &at);
    copy.use_default_backend();
    let nft_caps = std::fs::read_to_string(root().join("tests/fixtures/capabilities/nftables.capabilities")).unwrap();
    let caps = std::fs::read_to_string(copy.path().join("capabilities")).unwrap();
    std::fs::write(copy.path().join("capabilities"), format!("{}{}", caps, nft_caps)).unwrap();
    copy
}

fn options(fam: Fam, cfg: &Path, command: Command) -> Options {
    let mut opts = Options::new(command, fam.family);
    opts.test = true;
    opts.directory = Some(cfg.to_path_buf());
    opts.capabilities = Some(cfg.join("capabilities"));
    opts.share_parent = Some(share_parent());
    opts
}

/// Compile the preview or the script of `cfg`: the text and the warnings.
fn compile(fam: Fam, cfg: &Path, command: Command) -> (shorewallng::diag::Result<String>, String) {
    let mut opts = options(fam, cfg, command);
    opts.preview = command == Command::Check;
    let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
    let r = if command == Command::Check { shorewallng::compiler::compile_to_preview(&mut ctx) } else { shorewallng::compiler::compile_to_script(&mut ctx) };
    (r, ctx.diag.captured())
}

/// The outputs of one run: (file name, text).
type Outputs = Vec<(String, String)>;

/// The iptables outputs of `cfg`. A compile error fails the test (with
/// its kind only).
fn iptables_outputs(fam: Fam, cfg: &Path, label: &str) -> Outputs {
    let mut out = Vec::new();
    for (command, name) in [(Command::Check, "preview"), (Command::Compile, "script")] {
        let (r, warnings) = compile(fam, cfg, command);
        let text = r.unwrap_or_else(|e| panic!("largetest {}: the iptables {} fails: {}", label, name, e.kind().map_or("error".to_string(), |k| format!("{:?}", k))));
        if command == Command::Check {
            // counts only: the configuration is private
            let c = shorewallng::chains::census::preview_census(&text).unwrap_or_else(|_| panic!("census: a rule of the preview does not read"));
            println!(
                "largetest ({}): {} rules, {} matches, {} targets; left as text: {} of typed modules, {} of {} modules that are not typed, {} header values, {} targets",
                label,
                c.rules,
                c.matches,
                c.targets.values().sum::<usize>() + c.text_targets.len(),
                c.text_typed_modules.len(),
                c.text_other_modules,
                c.other_modules.len(),
                c.text_headers,
                c.text_targets.len()
            );
        }
        out.push((name.to_string(), text));
        out.push((format!("warnings.{}", name), warnings));
    }
    out
}

/// The nftables outputs of `cfg` (a copy for the default back end): the
/// preview and the script, or the writer's error for what the back end
/// does not support.
fn nftables_outputs(fam: Fam, cfg: &Path, label: &str) -> Outputs {
    let mut out = Vec::new();
    let mut summary = Vec::new();
    for (command, name) in [(Command::Check, "preview"), (Command::Compile, "script")] {
        let (r, warnings) = compile(fam, cfg, command);
        match r {
            Ok(t) => {
                let count = |p: &str| t.lines().filter(|l| l.trim_start().starts_with(p) || l.contains(&format!("\"{}", p))).count();
                summary.push(format!("{}: {} chains, {} rules", name, count("add chain "), count("add rule ")));
                out.push((name.to_string(), t));
            }
            Err(e) => {
                // only the kind of error: its text names the configuration's chains
                assert_eq!(e.kind(), Some(shorewallng::diag::ErrorKind::Unsupported), "largetest {}: nftables {}: not the writer's error", label, name);
                let kind = if e.to_string().starts_with("Not yet supported by the nftables back end") {
                    "not yet supported"
                } else if e.to_string().contains("The nftables back end (BACKEND=nftables) does not support ") {
                    "not supported"
                } else {
                    "refused text"
                };
                summary.push(format!("{}: {}", name, kind));
                out.push((format!("error.{}", name), format!("{}\n", e)));
            }
        }
        out.push((format!("warnings.{}", name), warnings));
    }
    println!("largetest nftables ({}): {}", label, summary.join("; "));
    out
}

/// Write `outputs` as they are to the dump directory named by the
/// variable `var` (`/helpers` below it for a run with helpers).
fn dump(var: &str, helpers: bool, outputs: &Outputs) {
    let Ok(d) = std::env::var(var) else { return };
    let d = if helpers { Path::new(&d).join("helpers") } else { PathBuf::from(d) };
    std::fs::create_dir_all(&d).unwrap();
    for (name, text) in outputs {
        std::fs::write(d.join(name), text).unwrap();
    }
}

/// `text` with the configuration directory `cfg` and the repository's
/// directory replaced, so that the reference does not depend on where the
/// repository is.
fn normalize(text: &str, cfg: &Path) -> String {
    text.replace(&cfg.display().to_string(), "@CFG@").replace(&root().display().to_string(), "@ROOT@")
}

/// The reference directory of one run.
fn reference_dir(fam: Fam, backend: &str, helpers: bool) -> PathBuf {
    let d = root().join("largetest/reference").join(fam.reference).join(backend);
    if helpers {
        d.join("helpers")
    } else {
        d
    }
}

/// How many lines only `a` has and how many only `b` has (as multisets):
/// a measure of a difference that shows nothing of the text.
fn line_counts(a: &str, b: &str) -> (usize, usize) {
    let mut m: std::collections::HashMap<&str, i64> = std::collections::HashMap::new();
    for l in a.lines() {
        *m.entry(l).or_default() += 1;
    }
    for l in b.lines() {
        *m.entry(l).or_default() -= 1;
    }
    let only_a = m.values().filter(|v| **v > 0).map(|v| *v as usize).sum();
    let only_b = m.values().filter(|v| **v < 0).map(|v| (-*v) as usize).sum();
    (only_a, only_b)
}

/// Compare the normalized `outputs` of one run with its reference, or
/// write them there with `SW_LARGETEST_UPDATE=1`. Returns the differences
/// (file names and counts only).
fn check_reference(dir: &Path, outputs: &Outputs, cfg: &Path, label: &str) -> Vec<String> {
    let outputs: Vec<(String, String)> = outputs.iter().map(|(n, t)| (n.clone(), normalize(t, cfg))).collect();
    if std::env::var("SW_LARGETEST_UPDATE").is_ok_and(|v| v == "1") {
        std::fs::create_dir_all(dir).unwrap();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_file() {
                std::fs::remove_file(&p).unwrap();
            }
        }
        for (name, text) in &outputs {
            std::fs::write(dir.join(name), text).unwrap();
        }
        println!("largetest ({}): reference written", label);
        return Vec::new();
    }
    if !dir.is_dir() {
        return vec![format!("{}: no reference in {}; write it with SW_LARGETEST_UPDATE=1 (docs/TESTING.md)", label, dir.display())];
    }
    let mut problems = Vec::new();
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()).filter(|e| e.path().is_file()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    for name in &names {
        if !outputs.iter().any(|(n, _)| n == name) {
            problems.push(format!("{}: {} is in the reference but no longer written", label, name));
        }
    }
    for (name, text) in &outputs {
        match std::fs::read_to_string(dir.join(name)) {
            Err(_) => problems.push(format!("{}: {} is not in the reference", label, name)),
            Ok(reference) if reference != *text => {
                let (old, new) = line_counts(&reference, text);
                problems.push(format!("{}: {} differs from the reference: {} lines only in the reference, {} only in the new output", label, name, old, new));
            }
            Ok(_) => {}
        }
    }
    problems
}

/// Run one family with and without helpers, with both back ends, and
/// compare with the reference.
fn run(fam: Fam) {
    let src = root().join("largetest").join(fam.source);
    if !src.is_dir() {
        eprintln!("largetest: {} is absent; skipped", src.display());
        return;
    }
    let mut problems = Vec::new();
    for helpers in [false, true] {
        let label = format!("{}{}", fam.reference, if helpers { " with helpers" } else { "" });
        let ipt = migrated_config(fam, helpers);
        let outputs = iptables_outputs(fam, ipt.path(), &label);
        if fam.reference == "ipv4" {
            dump("SW_DUMP_LARGETEST", helpers, &outputs);
        }
        problems.extend(check_reference(&reference_dir(fam, "iptables", helpers), &outputs, ipt.path(), &format!("{} iptables", label)));

        let name = format!("largetest-config{}-nft{}", fam.dir_suffix(), if helpers { "-helpers" } else { "" });
        let nft = nftables_config(ipt.path(), PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name));
        let outputs = nftables_outputs(fam, nft.path(), &label);
        if fam.reference == "ipv4" {
            if let (Ok(d), Ok(ipt)) = (std::env::var("SW_DUMP_LARGETEST_NFT"), std::env::var("SW_DUMP_LARGETEST")) {
                assert_ne!(Path::new(&d), Path::new(&ipt), "SW_DUMP_LARGETEST_NFT must name a directory of its own");
            }
            dump("SW_DUMP_LARGETEST_NFT", helpers, &outputs);
        }
        problems.extend(check_reference(&reference_dir(fam, "nftables", helpers), &outputs, nft.path(), &format!("{} nftables", label)));
    }
    assert!(problems.is_empty(), "largetest: the output differs from its reference (largetest/reference); if the change is intended, check it and write the reference again (docs/TESTING.md):\n{}", problems.join("\n"));
}

#[test]
fn largetest_ipv4_matches_its_reference() {
    run(IPV4);
}

#[test]
fn largetest_ipv6_matches_its_reference() {
    run(IPV6);
}

/// The run-time variables that a preview uses (`$SW_NAME`, `${SW_NAME}`),
/// with a value for each: the script's detect_configuration finds them
/// from the interfaces, which the namespace of the load tests does not
/// have. An address (TEST-NET-1) or, for `_NETWORKS`, a network.
fn run_time_values(preview: &str) -> String {
    let mut names = std::collections::BTreeSet::new();
    let mut rest = preview;
    while let Some(i) = rest.find('$') {
        rest = &rest[i + 1..];
        let name: String = rest.trim_start_matches('{').chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if name.starts_with("SW_") {
            names.insert(name);
        }
    }
    names.iter().map(|n| format!("{}={}; ", n, if n.ends_with("_NETWORKS") { "192.0.2.0/24" } else { "192.0.2.1" })).collect()
}

/// Load the script `script` (its functions: `initialize`, then
/// `setup_netfilter`) inside a new user and network namespace, from the
/// directory `dir` (the checksums, which only a written script has, are
/// stand-ins), with the environment `env` besides PATH; the load time in
/// milliseconds, or the error (only its status and the number of lines, as
/// the messages name the configuration).
fn load_in_namespace(script: &str, preview: &str, dir: &Path, env: &[(&str, String)]) -> Result<u64, String> {
    use std::os::unix::fs::PermissionsExt;
    let cut = script.find("# E X E C U T I O N    B E G I N S   H E R E").expect("the start of the script's commands");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("functions"), &script[..cut]).unwrap();
    let body = format!(
        "{vars}g_sha1sum1=sha-lh-0; g_sha1sum2=sha-rh-0; VARDIR={d}; VERBOSITY=0; . {d}/functions; initialize && t0=$(date +%s%N) && setup_netfilter && t1=$(date +%s%N) && echo LOADTIME $(( (t1 - t0) / 1000000 ))",
        vars = run_time_values(preview),
        d = dir.display()
    );
    let o = std::process::Command::new("unshare").args(["-rn", "sh", "-c", &body]).env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").envs(env.iter().map(|(k, v)| (k, v))).output().unwrap();
    let out = String::from_utf8_lossy(&o.stdout);
    match out.lines().find_map(|l| l.strip_prefix("LOADTIME ")) {
        Some(ms) if o.status.success() => Ok(ms.trim().parse().unwrap()),
        _ => Err(format!("status {:?}, {} lines of error output", o.status.code(), String::from_utf8_lossy(&o.stderr).lines().count())),
    }
}

/// The large test with each back end's script loaded in a namespace (the
/// output of the nftables back end also through `nft --check`), with the
/// compile and load times and counts of the nftables output (counts only).
/// Opt-in: `make test-nft` runs it; skipped without `largetest/` or a
/// usable `unshare -rn` with nft and iptables-restore.
#[test]
#[ignore]
fn largetest_loads_with_both_back_ends() {
    let src = root().join("largetest/shorewall");
    if !src.is_dir() {
        eprintln!("largetest: {} is absent; skipped", src.display());
        return;
    }
    let usable = |c: &str| std::process::Command::new("unshare").args(["-rn", "sh", "-c", c]).output().is_ok_and(|o| o.status.success());
    if !usable("nft list ruleset >/dev/null && iptables-restore --version >/dev/null") {
        eprintln!("unshare -rn with nft and iptables-restore is not usable here; skipped");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let ipt = migrated_config(IPV4, false);
    let nft = nftables_config(ipt.path(), tmp.path().join("config-nft"));
    let mut report = Vec::new();
    for (name, cfg) in [("iptables", ipt.path()), ("nftables", nft.path())] {
        let mut opts = options(IPV4, cfg, Command::Check);
        opts.preview = true;
        let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
        let preview = shorewallng::compiler::compile_to_preview(&mut ctx).unwrap_or_else(|e| panic!("{} preview: {}", name, e.kind().map_or("error".to_string(), |k| format!("{:?}", k))));
        let started = std::time::Instant::now();
        let mut ctx = Ctx::new(options(IPV4, cfg, Command::Compile), Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
        let script = shorewallng::compiler::compile_to_script(&mut ctx).unwrap_or_else(|e| panic!("{} script: {}", name, e.kind().map_or("error".to_string(), |k| format!("{:?}", k))));
        let compile_ms = started.elapsed().as_millis();
        assert_eq!(script.lines().take(10).any(|l| l == shorewallng::backend::NFTABLES_HEADER), name == "nftables", "{}: the script is for the other back end", name);
        let dir = tmp.path().join(format!("load-{}", name));
        // iptables-nft cannot send a batch this large from an unprivileged
        // namespace (it cannot raise its socket's buffer): the legacy
        // iptables-restore loads the iptables output, where there is one
        let env = match (name, ["/usr/sbin", "/sbin"].iter().map(|d| Path::new(d).join("iptables-legacy")).find(|p| p.exists())) {
            ("iptables", Some(legacy)) => vec![("IPTABLES", legacy.display().to_string()), ("XTABLES_LOCKFILE", tmp.path().join("xtables.lock").display().to_string())],
            ("iptables", None) => {
                report.push("iptables: no iptables-legacy, not loaded".to_string());
                continue;
            }
            _ => Vec::new(),
        };
        let load_ms = load_in_namespace(&script, &preview, &dir, &env).unwrap_or_else(|e| panic!("{}: the script's setup_netfilter fails: {}", name, e));
        let mut line = format!("{}: compile {} ms, load {} ms", name, compile_ms, load_ms);
        if name == "nftables" {
            let input = dir.join(".nft-input");
            assert!(usable(&format!("nft --check -f {}", input.display())), "nft --check refuses the nftables input");
            let chains: Vec<&str> = preview.lines().filter_map(|l| l.strip_prefix("add chain ip shorewallng ")).map(|l| l.split(' ').next().unwrap()).collect();
            // with those that the script writes for each run-time network
            let rules = preview.lines().filter(|l| l.contains("add rule ")).count();
            let sets = preview.lines().filter(|l| l.starts_with("add set ")).count();
            // names written otherwise than in iptables: a table's name in
            // front, or a character or keyword escaped with `.`
            let prefixed = chains.iter().filter(|c| c.contains('/')).count();
            let escaped = chains.iter().filter(|c| c.contains('.')).count();
            // the chains that copy part of a mark one value per rule
            let mark_rules = preview.lines().filter(|l| l.starts_with("add rule ip shorewallng mark/")).count();
            line.push_str(&format!(
                "; {} chains ({} with a table prefix, {} with an escape), {} rules, {} sets, {} rules in the mark copy chains, {} run-time values",
                chains.len(),
                prefixed,
                escaped,
                rules,
                sets,
                mark_rules,
                run_time_values(&preview).matches('=').count()
            ));
        } else {
            let rules = preview.lines().filter(|l| l.starts_with("-A ") || l.trim_start().starts_with("echo \"-A ")).count();
            let chains = preview.lines().filter(|l| l.starts_with(':')).count();
            line.push_str(&format!("; {} chains, {} rules", chains, rules));
        }
        report.push(line);
    }
    println!("largetest loads: {}", report.join(" | "));
}

#[test]
fn config_path_migration() {
    assert_eq!(migrate_config_path(r#"CONFIG_PATH=":${CONFDIR}/shorewall:${SHAREDIR}/shorewall""#), r#"CONFIG_PATH=":${CONFDIR}/shorewallng:${SHAREDIR}/shorewallng""#);
    assert_eq!(rename_option("SHOREWALL_SHELL=/bin/dash"), "SHOREWALLNG_SHELL=/bin/dash");
    assert_eq!(rename_option("SHOREWALL_SHELLX=1"), "SHOREWALL_SHELLX=1");
    assert_eq!(
        migrate_config_path(r#"CONFIG_PATH="${CONFDIR}/shorewall6:${SHAREDIR}/shorewall6:${SHAREDIR}/shorewall""#),
        r#"CONFIG_PATH="${CONFDIR}/shorewallng6:${SHAREDIR}/shorewallng/ipv6:${SHAREDIR}/shorewallng""#
    );
    assert_eq!(migrate_config_path("CONFIG_PATH=${SHAREDIR}/shorewall/macros:${SHAREDIR}/shorewallx"), "CONFIG_PATH=${SHAREDIR}/shorewallng/macros:${SHAREDIR}/shorewallx");
    assert_eq!(migrate_config_path("LOGFILE=${SHAREDIR}/shorewall"), "LOGFILE=${SHAREDIR}/shorewall");
    assert_eq!(drop_removed_options("STARTUP_ENABLED=Yes\nIP_FORWARDING=On\n"), "\nIP_FORWARDING=On\n");
}
