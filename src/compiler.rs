// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Pipeline driver (plan 3.2). Phases are added as they are ported; anything
//! not ported yet is an explicit "unsupported yet" error.

use crate::config::{self, shorewallrc, ConfigInput};
use crate::context::Ctx;
use crate::diag::{Error, Result};
use crate::options::Command;
use crate::zones;
use indexmap::IndexMap;

/// The `capabilities` file in the configuration directory or on the default CONFIG_PATH.
// Perl: Config.pm::get_configuration (open_file 'capabilities')
fn find_capabilities_file(ctx: &Ctx, paths: &shorewallrc::Paths) -> Option<std::path::PathBuf> {
    let cp = crate::config::reader::ConfigPath::parse(&paths.default_config_path(), ctx.opts.directory.as_deref(), ctx.sys.euid() != 0);
    let f = cp.find_file("capabilities");
    f.is_file().then_some(f)
}

/// Read the base configuration (shorewallng.conf, params, capabilities).
// Perl: Compiler.pm::compiler (get_configuration)
pub fn load_configuration(ctx: &mut Ctx) -> Result<()> {
    let family = ctx.family;
    let mut paths = match &ctx.opts.rc {
        Some(rc) => {
            let text = std::fs::read_to_string(rc).map_err(|e| Error::io(rc.display().to_string(), e))?;
            shorewallrc::Paths::from_rc(family, &text, &rc.display().to_string())?
        }
        None => shorewallrc::Paths::defaults(family),
    };
    if let Some(p) = &ctx.opts.share_parent {
        paths.sharedir_parent = p.clone();
    }
    if let Some(d) = &ctx.opts.share_dir {
        paths.share_override = Some(d.clone());
    } else if ctx.opts.rc.is_none() && ctx.opts.share_parent.is_none() && !paths.sharedir().is_dir() {
        // Running from a source tree (target/<profile>/shorewallng): use the repository's share/.
        if let Some(root) = std::env::current_exe().ok().and_then(|e| e.parent()?.parent()?.parent().map(|p| p.to_path_buf())) {
            if root.join("share/actions.std").is_file() {
                paths.share_override = Some(root.join("share"));
            }
        }
    }
    let cap_file = match &ctx.opts.capabilities {
        Some(f) => Some(f.clone()),
        None => find_capabilities_file(ctx, &paths),
    };
    let capabilities = match &cap_file {
        Some(f) => Some((std::fs::read_to_string(f).map_err(|e| Error::io(f.display().to_string(), e))?, f.display().to_string())),
        None => None,
    };
    ctx.paths = paths.clone();
    let inp = ConfigInput {
        family,
        paths,
        config_dir: ctx.opts.directory.clone(),
        capabilities,
        env: IndexMap::new(),
        is_root: ctx.sys.euid() == 0,
        export: ctx.opts.export,
        sys: &*ctx.sys,
    };
    let c = config::get_configuration(&inp, &mut ctx.diag)?;
    ctx.set_configuration(c);
    Ok(())
}

/// Zones, interfaces and hosts; returns the zone report.
// Perl: Compiler.pm::compiler (determine_zones .. zone_report)
pub fn determine_zone_model(ctx: &mut Ctx) -> Result<Vec<String>> {
    zones::determine_zones(ctx)?;
    zones::validate_interfaces_file(ctx, ctx.opts.export)?;
    zones::validate_hosts_file(ctx)?;
    zones::zone_report(ctx)
}

/// Build the chain table for the loaded configuration.
// Perl: Compiler.pm::compiler (initialize_chain_table)
fn init_chains(ctx: &mut Ctx) -> Result<()> {
    let goto = ctx.caps.have("GOTO_TARGET")?;
    ctx.chains = crate::chains::Chains::new(ctx.family, goto);
    ctx.chains.kludgefree = ctx.caps.have("KLUDGEFREE")?;
    ctx.rules = crate::rules::RulesState::new(ctx.family);
    ctx.chains.log = crate::chains::logging::LogCfg {
        logformat: ctx.conf.str("LOGFORMAT").to_string(),
        logparms: String::new(),
        logtagonly: ctx.conf.globals.logtagonly,
        log_rule_numbers: ctx.conf.globals.log_rule_numbers,
        loglimit: crate::chains::logging::parse_limit(&ctx.conf.globals.loglimit),
    };
    ctx.chains.log_zone = ctx.conf.str("LOG_ZONE").to_ascii_lowercase();
    ctx.chains.zone2zone = ctx.conf.str("ZONE2ZONE").to_string();
    let nat_input = ctx.caps.have("NAT_INPUT_CHAIN")?;
    let mf = ctx.caps.have("MANGLE_FORWARD")?;
    ctx.chains.initialize_chain_table(true, nat_input, mf)?;
    if ctx.conf.flag("DOCKER") {
        ctx.chains.init_docker_chains(true)?;
    }
    Ok(())
}

/// Tables that exist for this configuration, `filter` last.
// Perl: Chains.pm::valid_tables
pub fn valid_tables(ctx: &Ctx) -> Result<Vec<crate::chains::Table>> {
    Ok(crate::chains::emit::valid_tables(ctx.caps.have("RAW_TABLE")?, ctx.caps.have("NAT_ENABLED")?, ctx.conf.flag("MANGLE_ENABLED") && ctx.caps.have("MANGLE_ENABLED")?))
}

/// Remove unreferenced chains and run the optimizer selected by OPTIMIZE.
// Perl: Compiler.pm::compiler (optimize_level0 .. optimize_policy_chains)
pub fn optimize(ctx: &mut Ctx) -> Result<()> {
    ctx.chains.optimize_level0();
    let optimize = ctx.conf.num("OPTIMIZE") as u32;
    if optimize & crate::config::conf::OPTIMIZE_MASK != 0 {
        ctx.diag.progress2("Optimizing Ruleset...");
        if optimize & crate::config::conf::OPTIMIZE_RULESET_MASK != 0 {
            let tables = valid_tables(ctx)?;
            let cfg = crate::chains::optimize::OptConfig {
                optimize,
                conntrack_match: ctx.caps.have("CONNTRACK_MATCH")?,
                rename_combined: ctx.conf.flag("RENAME_COMBINED"),
            };
            ctx.chains.optimize_ruleset(&tables, cfg);
        }
        if optimize & crate::config::conf::OPTIMIZE_POLICY_MASK != 0 {
            ctx.optimize_policy_chains();
        }
    }
    Ok(())
}

/// Run the compiler pipeline as far as the optimized ruleset; returns the tables in use.
// Perl: Compiler.pm::compiler
pub fn build_ruleset(ctx: &mut Ctx) -> Result<Vec<crate::chains::Table>> {
    load_configuration(ctx)?;
    ctx.check_legacy_files()?;
    determine_zone_model(ctx)?;
    init_chains(ctx)?;
    ctx.process_actions()?;
    ctx.process_policies()?;
    ctx.add_common_rules()?;
    let tcdevices = ctx.process_tc()?;
    ctx.process_providers(&tcdevices)?;
    if ctx.family == crate::family::Family::Ipv4 {
        ctx.rules.arp = ctx.process_arprules()?;
    }
    ctx.setup_snat()?;
    ctx.setup_nat()?;
    ctx.setup_netmap()?;
    ctx.setup_mac_lists(1)?;
    ctx.process_rules()?;
    ctx.setup_conntrack()?;
    ctx.setup_tunnels()?;
    ctx.setup_mac_lists(2)?;
    ctx.complete_policy_chains()?;
    if ctx.conf.flag("ACCOUNTING") {
        ctx.setup_accounting()?;
    }
    ctx.setup_providers()?;
    ctx.setup_tc()?;
    ctx.setup_ecn()?;
    ctx.generate_matrix()?;
    optimize(ctx)?;
    let tables = valid_tables(ctx)?;
    for w in std::mem::take(&mut ctx.chains.warnings) {
        ctx.warn(&w);
    }
    ctx.flush_warnings();
    Ok(tables)
}

/// Compile a configuration as far as the ruleset and return the `--preview` text.
// Perl: Compiler.pm::compiler
pub fn compile_to_preview(ctx: &mut Ctx) -> Result<String> {
    let tables = build_ruleset(ctx)?;
    let mut out = crate::chains::emit::preview_netfilter_load(&ctx.chains, &tables, ctx.opts.test);
    if let Some(a) = &ctx.rules.arp {
        out.push_str(&a.preview());
    }
    Ok(out)
}

/// Compile a configuration and return the text of the firewall script.
// Perl: Compiler.pm::compiler
pub fn compile_to_script(ctx: &mut Ctx) -> Result<String> {
    let tables = build_ruleset(ctx)?;
    crate::script::generate_script(ctx, &tables)
}

/// Write the script through a temporary file, then rename it into place with mode 0700.
// Perl: Config.pm::create_temp_script, finalize_script
pub fn write_script(ctx: &mut Ctx, path: &std::path::Path, text: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let io = |e: std::io::Error| Error::io(path.display().to_string(), e);
    if path.as_os_str() == "-" {
        print!("{}", text);
        return Ok(());
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let fatal = |m: String| Error::config(crate::diag::ErrorKind::File, m, None);
    let meta = std::fs::symlink_metadata(&dir).map_err(|_| fatal(format!("Directory {} does not exist", dir.display())))?;
    if meta.file_type().is_symlink() {
        return Err(fatal(format!("{} is a Symbolic Link", dir.display())));
    }
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.file_type().is_symlink() {
            return Err(fatal(format!("{} is a Symbolic Link", path.display())));
        }
        if m.is_dir() {
            return Err(fatal(format!("{} is a Directory", path.display())));
        }
        if m.permissions().mode() & 0o111 == 0 {
            return Err(fatal(format!("{} exists and is not a compiled script", path.display())));
        }
    }
    let mut text = text.to_string();
    if !ctx.opts.test {
        let mut h = sha1_smol::Sha1::new();
        h.update(text.as_bytes());
        let hex = h.digest().to_string();
        let s1 = format!("sha-lh-{}", &hex[..20]);
        let s2 = format!("sha-rh-{}", &hex[hex.len() - 20..]);
        text = text.lines().map(|l| l.replacen("g_sha1sum1=", &format!("g_sha1sum1={}", s1), 1).replacen("g_sha1sum2=", &format!("g_sha1sum2={}", s2), 1)).collect::<Vec<_>>().join("\n") + "\n";
    }
    let tmp = dir.join(format!("tempfile{}", std::process::id()));
    std::fs::write(&tmp, text).map_err(io)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(e));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(io)?;
    ctx.diag.progress3(&format!("{} configuration compiled to {}", ctx.family.product(), path.display()));
    Ok(())
}

/// Compile (or check) a configuration.
// Perl: Compiler.pm::compiler
pub fn compile(ctx: &mut Ctx) -> Result<()> {
    if ctx.opts.preview {
        let text = compile_to_preview(ctx)?;
        print!("{}", text);
        return Ok(());
    }
    match ctx.opts.command {
        Command::Compile => match ctx.opts.output.clone() {
            Some(out) => {
                let text = compile_to_script(ctx)?;
                write_script(ctx, &out, &text)
            }
            None => {
                build_ruleset(ctx)?;
                ctx.diag.progress3(&format!("{} configuration verified", ctx.family.product()));
                Ok(())
            }
        },
        Command::Check => {
            build_ruleset(ctx)?;
            crate::script::gen::check_stoppedrules(ctx)?;
            ctx.diag.progress3(&format!("{} configuration verified", ctx.family.product()));
            Ok(())
        }
    }
}

/// Helpers shared by unit tests that need a sample configuration.
#[cfg(test)]
pub mod tests_support {
    use crate::context::Ctx;
    use crate::diag::Diag;
    use crate::family::Family;
    use crate::options::{Command, Options};
    use crate::system::FakeSystem;
    use std::path::Path;

    /// A directory whose `shorewallng` entry is the repository's `share/` tree.
    pub fn share_parent() -> std::path::PathBuf {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let parent = root.join("target/test-share");
        let _ = std::fs::create_dir_all(&parent);
        let link = parent.join("shorewallng");
        if !link.exists() {
            let _ = std::os::unix::fs::symlink(root.join("share"), &link);
        }
        parent
    }

    pub fn case_ctx(name: &str) -> Ctx {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let family = if name.starts_with("v6") { Family::Ipv6 } else { Family::Ipv4 };
        let mut o = Options::new(Command::Check, family);
        o.preview = true;
        o.test = true;
        o.directory = Some(root.join("tests/cases").join(name).join("config"));
        let toml = std::fs::read_to_string(root.join("tests/cases").join(name).join("case.toml")).unwrap_or_default();
        let caps = toml.lines().find_map(|l| l.strip_prefix("capabilities").map(|r| r.trim_start_matches([' ', '=']).trim().trim_matches('"').to_string()));
        let caps = caps.unwrap_or_else(|| if family == Family::Ipv6 { "ipv6".into() } else { "ipv4".into() });
        o.capabilities = Some(root.join("tests/fixtures/capabilities").join(format!("{}.capabilities", caps)));
        o.share_parent = Some(share_parent());
        Ctx::new(o, Box::new(FakeSystem::new()), Diag::buffered(1))
    }

    /// `case_ctx` on a copy of a case's configuration with some files replaced
    /// (an empty text removes the file).
    pub fn case_ctx_with(name: &str, files: &[(&str, &str)]) -> (Ctx, tempfile::TempDir) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let d = tempfile::tempdir().unwrap();
        for e in std::fs::read_dir(root.join("tests/cases").join(name).join("config")).unwrap() {
            let e = e.unwrap();
            std::fs::copy(e.path(), d.path().join(e.file_name())).unwrap();
        }
        for (n, t) in files {
            if t.is_empty() {
                let _ = std::fs::remove_file(d.path().join(n));
            } else {
                std::fs::write(d.path().join(n), t).unwrap();
            }
        }
        let mut c = case_ctx(name);
        c.opts.directory = Some(d.path().to_path_buf());
        (c, d)
    }

    /// The error message of compiling a modified case to a preview.
    pub fn case_error(name: &str, files: &[(&str, &str)]) -> String {
        let (mut c, _d) = case_ctx_with(name, files);
        match crate::compiler::compile_to_preview(&mut c) {
            Ok(_) => panic!("{}: compiled without error", name),
            Err(e) => e.to_string(),
        }
    }

    pub fn case_names() -> Vec<String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases");
        // only the eight shipped samples (and their -opt0 variants); feature cases are tested in tests/semantic.rs
        let samples = ["one-interface", "two-interfaces", "three-interfaces", "Universal"];
        let mut v: Vec<String> = std::fs::read_dir(root).unwrap().filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| samples.contains(&n[3..].trim_end_matches("-opt0"))).collect();
        v.sort();
        v
    }

}

#[cfg(test)]
mod tests {
    use super::tests_support::*;
    use super::*;

    #[test]
    fn preview_of_one_interface_case() {
        let mut c = case_ctx("v4-one-interface-opt0");
        let text = compile_to_preview(&mut c).unwrap();
        assert!(text.contains("-A net-fw -m conntrack --ctstate INVALID -p 6 -j DROP\n"));
        assert!(text.contains("-A net-fw -p 1 --icmp-type 8 -j DROP -m comment --comment \"Ping\"\n"));
        assert!(text.contains("-A INPUT -i lo -j ACCEPT\n"));
        assert!(text.contains("echo \"-A Broadcast -d $address -j DROP\" >&3"));
    }

    #[test]
    fn zone_model_of_every_sample() {
        for name in case_names() {
            let mut c = case_ctx(&name);
            load_configuration(&mut c).unwrap_or_else(|e| panic!("{}: {}", name, e));
            let r = determine_zone_model(&mut c).unwrap_or_else(|e| panic!("{}: {}", name, e));
            let v6 = name.starts_with("v6");
            let wild = name.contains("Universal");
            let expect: Vec<&str> = match (name.trim_end_matches("-opt0").rsplit('-').next().unwrap(), wild) {
                (_, true) => vec!["   fw (firewall)", "   net (ipv?)", "      +:ALL"],
                ("interface", _) => vec!["   fw (firewall)", "   net (ipv?)", "      eth0:ALL"],
                ("interfaces", _) if name.contains("three") => vec![
                    "   fw (firewall)",
                    "   net (ipv?)",
                    "      eth0:ALL",
                    "   loc (ipv?)",
                    "      eth1:ALL",
                    "   dmz (ipv?)",
                    "      eth2:ALL",
                ],
                _ => vec!["   fw (firewall)", "   net (ipv?)", "      eth0:ALL", "   loc (ipv?)", "      eth1:ALL"],
            };
            let all = if v6 { "[::/0]" } else { "0.0.0.0/0" };
            let fam = if v6 { "ipv6" } else { "ipv4" };
            let expect: Vec<String> = expect.iter().map(|l| l.replace("ipv?", fam).replace(":ALL", &format!(":{}", all))).collect();
            assert_eq!(r, expect, "{}", name);
            assert!(c.diag.warnings.is_empty(), "{}: {:?}", name, c.diag.warnings);
        }
    }
}
