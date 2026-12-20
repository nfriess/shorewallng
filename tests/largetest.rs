// SPDX-License-Identifier: GPL-2.0-or-later
//! Differential test against a real-world configuration kept outside the
//! repository's tracked files: `largetest/shorewall` (a Shorewall 5.2 IPv4
//! configuration, used in place and never modified) and its Perl reference in
//! `largetest/perl/` (made by `tests/tools/gen-largetest-ref.sh`).
//!
//! The test skips (passes with a note) when either directory is absent.
//!
//! The configuration is written for Shorewall (`shorewall.conf`,
//! `CONFIG_PATH=...${SHAREDIR}/shorewall`). The test copies it into a scratch
//! directory under the cargo target directory, which it deletes afterwards,
//! and applies the documented migration (docs/MIGRATION.md):
//! the settings of removed options are dropped
//! ([`cases::drop_removed_options`]), `shorewall.conf` is renamed to
//! `shorewallng.conf` and `CONFIG_PATH` points at the `shorewallng`
//! directories. The fixture `ipv4.capabilities` is added, as it was for the
//! Perl run.
//!
//! `SW_DUMP_LARGETEST=DIR` writes the output of each run (`preview`,
//! `script`, `warnings.preview`, `warnings.script`; the run with helpers in
//! `DIR/helpers`), so that two versions of the compiler can be compared with
//! `diff -r`.
//!
//! Each run prints how many of the preview's matches are left as iptables
//! text (counts only; seen with `--nocapture`).
//!
//! The copy sets BACKEND=iptables ([`cases::with_backend`]); each run also
//! compiles the configuration for the default back end, nftables (BACKEND
//! not set, and the nftables capabilities added), which must either succeed or stop with the
//! nftables writer's error for what it does not support; it prints counts
//! only (commands, chains and rules, or the kind of error).
//! `SW_DUMP_LARGETEST_NFT=DIR` writes those outputs (`preview` or
//! `error.preview`, `script` or `error.script`, `warnings.preview`,
//! `warnings.script`; the run with helpers in `DIR/helpers`). It is a
//! directory of its own: the iptables dump directory holds only the
//! iptables outputs, so that two of them compare with `diff -r`.

#[path = "support/canon.rs"]
mod canon;
#[path = "support/cases.rs"]
mod cases;
#[path = "support/script_cmp.rs"]
mod script_cmp;

use cases::{root, share_parent, ConfigCopy};
use shorewallng::context::Ctx;
use shorewallng::diag::Diag;
use shorewallng::family::Family;
use shorewallng::options::{Command, Options};
use shorewallng::system::RealSystem;
use std::path::{Path, PathBuf};

/// Copy the configuration (without the removed options) and migrate it to
/// the shorewallng names. With `helpers`, every `*_HELPER` capability (and
/// `HELPER_MATCH`) is set, as in the `largetest/perl-helpers` reference. The
/// copy is deleted when the result is dropped.
fn migrated_config(src: &Path, helpers: bool) -> ConfigCopy {
    let copy = ConfigCopy::at(src, &PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(if helpers { "largetest-config-helpers" } else { "largetest-config" }));
    let dir = copy.path();
    let conf = dir.join("shorewall.conf");
    if conf.exists() {
        let text = std::fs::read_to_string(&conf).unwrap();
        let text: String = text
            .lines()
            .map(|l| {
                if l.starts_with("CONFIG_PATH=") {
                    l.replace("}/shorewall:", "}/shorewallng:").replace("}/shorewall\"", "}/shorewallng\"").replace("}/shorewall/", "}/shorewallng/")
                } else {
                    l.to_string()
                }
            })
            .map(|l| l + "\n")
            .collect();
        std::fs::write(dir.join("shorewallng.conf"), text).unwrap();
        std::fs::remove_file(&conf).unwrap();
    }
    let caps = std::fs::read_to_string(root().join("tests/fixtures/capabilities/ipv4.capabilities")).unwrap();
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

fn options(cfg: &Path, command: Command) -> Options {
    let mut opts = Options::new(command, Family::Ipv4);
    opts.test = true;
    opts.directory = Some(cfg.to_path_buf());
    opts.capabilities = Some(cfg.join("capabilities"));
    opts.share_parent = Some(share_parent());
    opts
}

#[test]
fn largetest_matches_perl() {
    run("perl", false);
}

/// The same configuration with all conntrack helper capabilities available.
#[test]
fn largetest_with_helpers_matches_perl() {
    run("perl-helpers", true);
}

fn run(reference: &str, helpers: bool) {
    let src = root().join("largetest/shorewall");
    let perl_dir = root().join("largetest").join(reference);
    if !src.is_dir() || !perl_dir.join("script").is_file() {
        eprintln!("largetest: {} or its Perl reference {} is absent; skipped", src.display(), perl_dir.display());
        return;
    }
    let copy = migrated_config(&src, helpers);
    let cfg = copy.path();
    run_nftables(reference, helpers, cfg);

    let mut opts = options(cfg, Command::Check);
    opts.preview = true;
    let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
    let preview = shorewallng::compiler::compile_to_preview(&mut ctx).unwrap_or_else(|e| panic!("preview: {}", e));
    let dump = std::env::var("SW_DUMP_LARGETEST").ok().map(|d| if helpers { format!("{}/helpers", d) } else { d });
    if let Some(d) = &dump {
        std::fs::create_dir_all(d).unwrap();
    }
    if let Some(d) = &dump {
        std::fs::write(Path::new(d).join("preview"), &preview).unwrap();
        std::fs::write(Path::new(d).join("warnings.preview"), ctx.diag.captured()).unwrap();
    }
    // counts only: the configuration is private
    let c = shorewallng::chains::census::preview_census(&preview).unwrap_or_else(|_| panic!("census: a rule of the preview does not read"));
    println!(
        "largetest ({}): {} rules, {} matches, {} targets; left as text: {} of typed modules, {} of {} modules that are not typed, {} header values, {} targets",
        reference,
        c.rules,
        c.matches,
        c.targets.values().sum::<usize>() + c.text_targets.len(),
        c.text_typed_modules.len(),
        c.text_other_modules,
        c.other_modules.len(),
        c.text_headers,
        c.text_targets.len()
    );
    let mut failures = Vec::new();
    let perl_preview = std::fs::read_to_string(perl_dir.join("preview")).unwrap();
    let pp = canon::canonicalize(&perl_preview, canon::Source::Preview).unwrap();
    let rp = canon::canonicalize(&preview, canon::Source::Preview).unwrap_or_else(|e| panic!("rust preview: {}", e));
    if let Some(d) = canon::compare(&pp, &rp, &canon::Accepted::default()) {
        failures.push(format!("preview differs from Perl\n{}", d));
    }

    let mut ctx = Ctx::new(options(cfg, Command::Compile), Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
    let script = match shorewallng::compiler::compile_to_script(&mut ctx) {
        Ok(s) => s,
        Err(e) => panic!("{}\nscript: {}", failures.join("\n"), e),
    };
    if let Some(d) = &dump {
        std::fs::write(Path::new(d).join("script"), &script).unwrap();
        std::fs::write(Path::new(d).join("warnings.script"), ctx.diag.captured()).unwrap();
    }

    let perl_script = std::fs::read_to_string(perl_dir.join("script")).unwrap();
    let sp = share_parent().display().to_string();
    let env = script_cmp::Env {
        perl_cfg: "/PERLREF/cfg-largetest/".into(),
        rust_cfg: format!("{}/", cfg.display()),
        rust_share_parent: &sp,
    };
    if let Some(d) = script_cmp::compare(&perl_script, &script, &env) {
        failures.push(format!("script commands differ from Perl\n{}", d));
    }
    let pc = canon::canonicalize(&perl_script, canon::Source::Script).unwrap();
    let rc = canon::canonicalize(&script, canon::Source::Script).unwrap_or_else(|e| panic!("rust script rulesets: {}", e));
    if let Some(d) = canon::compare(&pc, &rc, &canon::Accepted::default()) {
        failures.push(format!("script rulesets differ from Perl\n{}", d));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
    let ipt = migrated_config(&src, false);
    let nft = ConfigCopy::at(ipt.path(), &tmp.path().join("config-nft"));
    nft.use_default_backend();
    let caps = std::fs::read_to_string(nft.path().join("capabilities")).unwrap();
    let nft_caps = std::fs::read_to_string(root().join("tests/fixtures/capabilities/nftables.capabilities")).unwrap();
    std::fs::write(nft.path().join("capabilities"), format!("{}{}", caps, nft_caps)).unwrap();
    let mut report = Vec::new();
    for (name, cfg) in [("iptables", ipt.path()), ("nftables", nft.path())] {
        let mut opts = options(cfg, Command::Check);
        opts.preview = true;
        let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
        let preview = shorewallng::compiler::compile_to_preview(&mut ctx).unwrap_or_else(|e| panic!("{} preview: {}", name, e.kind().map_or("error".to_string(), |k| format!("{:?}", k))));
        let started = std::time::Instant::now();
        let mut ctx = Ctx::new(options(cfg, Command::Compile), Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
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

/// Compile the migrated configuration `cfg` for the default back end
/// (nftables: the copy's BACKEND setting blanked out), from a copy of its
/// own; print counts only, and write the outputs to
/// `SW_DUMP_LARGETEST_NFT` when it is set.
fn run_nftables(reference: &str, helpers: bool, cfg: &Path) {
    let copy = ConfigCopy::at(cfg, &PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(if helpers { "largetest-config-nft-helpers" } else { "largetest-config-nft" }));
    copy.use_default_backend();
    let nft_caps = std::fs::read_to_string(root().join("tests/fixtures/capabilities/nftables.capabilities")).unwrap();
    let caps = std::fs::read_to_string(copy.path().join("capabilities")).unwrap();
    std::fs::write(copy.path().join("capabilities"), format!("{}{}", caps, nft_caps)).unwrap();
    let dump = std::env::var("SW_DUMP_LARGETEST_NFT").ok().map(|d| if helpers { format!("{}/helpers", d) } else { d });
    if let (Some(d), Ok(ipt)) = (&dump, std::env::var("SW_DUMP_LARGETEST")) {
        assert_ne!(Path::new(d.trim_end_matches("/helpers")), Path::new(&ipt), "SW_DUMP_LARGETEST_NFT must name a directory of its own");
    }
    if let Some(d) = &dump {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut summary = Vec::new();
    for (command, name) in [(Command::Check, "preview"), (Command::Compile, "script")] {
        let mut opts = options(copy.path(), command);
        opts.preview = command == Command::Check;
        let mut ctx = Ctx::new(opts, Box::new(RealSystem::with_environment(cases::test_environment(&[]))), Diag::buffered(1));
        let r = if command == Command::Check { shorewallng::compiler::compile_to_preview(&mut ctx) } else { shorewallng::compiler::compile_to_script(&mut ctx) };
        let (file, text) = match &r {
            Ok(t) => {
                let count = |p: &str| t.lines().filter(|l| l.trim_start().starts_with(p) || l.contains(&format!("\"{}", p))).count();
                summary.push(format!("{}: {} chains, {} rules", name, count("add chain "), count("add rule ")));
                (name.to_string(), t.clone())
            }
            Err(e) => {
                // only the kind of error: its text names the configuration's chains
                assert_eq!(e.kind(), Some(shorewallng::diag::ErrorKind::Unsupported), "nftables {}: not the writer's error", name);
                let kind = if e.to_string().starts_with("Not yet supported by the nftables back end") {
                    "not yet supported"
                } else if e.to_string().contains("The nftables back end (BACKEND=nftables) does not support ") {
                    "not supported"
                } else {
                    "refused text"
                };
                summary.push(format!("{}: {}", name, kind));
                (format!("error.{}", name), format!("{}\n", e))
            }
        };
        if let Some(d) = &dump {
            std::fs::write(Path::new(d).join(file), text).unwrap();
            std::fs::write(Path::new(d).join(format!("warnings.{}", name)), ctx.diag.captured()).unwrap();
        }
    }
    println!("largetest nftables ({}): {}", reference, summary.join("; "));
}
