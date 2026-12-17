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
