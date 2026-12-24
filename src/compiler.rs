// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The compiler pipeline. A compile runs
//! three stages in order, each returning an immutable result that the later
//! ones read:
//!
//! 1. the Config stage ([`load_configuration`]): `shorewallng.conf`,
//!    `params` and the capabilities;
//! 2. the ZoneModel stage ([`determine_zone_model`]): the zones, interfaces
//!    and hosts files;
//! 3. the RuleSet stage ([`rule_set`]): the rule files, processed into the
//!    chain table and optimized.
//!
//! The rule set then goes to `--preview` ([`preview`]) or to the script
//! stage ([`crate::script`]); [`compile`] writes a checked script
//! ([`check_script_syntax`], [`write_script`]).

use crate::config::capabilities::Cap;
use crate::config::values::Optimize;
use crate::config::{self, install_paths, Config, ConfigInput};
use crate::chains::Chains;
use crate::context::Ctx;
use crate::diag::{Diag, Error, ErrorKind, Location, Result};
use crate::options::{Command, Options};
use crate::ruleset::{RuleBuilder, RuleSet};
use crate::system::System;
use crate::zones::{self, ZoneModel};
use std::rc::Rc;

/// The `capabilities` file in the configuration directory or on the default CONFIG_PATH.
fn find_capabilities_file(opts: &Options, sys: &dyn System, paths: &install_paths::Paths) -> Option<std::path::PathBuf> {
    let cp = crate::config::reader::ConfigPath::parse(&paths.default_config_path(), opts.directory.as_deref(), sys.euid() != 0);
    let f = cp.find_file("capabilities");
    f.is_file().then_some(f)
}

/// The Config stage: read the base configuration (shorewallng.conf,
/// params, capabilities) once.
pub fn load_configuration(opts: &Options, sys: &Rc<dyn System>, diag: &mut Diag) -> Result<Config> {
    let family = opts.family;
    let paths = install_paths::resolve_paths(family, opts.rc.as_deref(), opts.share_parent.as_deref(), opts.share_dir.as_deref())?;
    let cap_file = match &opts.capabilities {
        Some(f) => Some(f.clone()),
        None => find_capabilities_file(opts, &**sys, &paths),
    };
    let capabilities = match &cap_file {
        Some(f) => Some((std::fs::read_to_string(f).map_err(|e| Error::io(f.display().to_string(), e))?, f.display().to_string())),
        None => None,
    };
    let inp = ConfigInput {
        family,
        paths: paths.clone(),
        config_dir: opts.directory.clone(),
        capabilities,
        env: sys.environment().into_iter().collect(),
        is_root: sys.euid() == 0,
        compiling: true,
        sys: &**sys,
        probe_sys: Some(sys.clone()),
    };
    let c = config::get_configuration(&inp, diag)?;
    Ok(Config { family, opts: opts.clone(), paths, conf: c.conf, caps: c.caps, config_path: c.config_path, vars: c.vars, params: c.params })
}

/// The ZoneModel stage: read the zones, interfaces and hosts files and
/// make the zone report. Uses the installed Config stage; the reader's
/// variables get `$FW`. An error without a location gets the position of
/// the line being processed.
pub fn determine_zone_model(ctx: &mut Ctx) -> Result<ZoneModel> {
    let mut zm = ZoneModel::default();
    let r = zone_files(ctx, &mut zm);
    r.map_err(|e| ctx.locate(e))?;
    Ok(zm)
}

fn zone_files(ctx: &mut Ctx, zm: &mut ZoneModel) -> Result<()> {
    zones::determine_zones(ctx, zm)?;
    zones::validate_interfaces_file(ctx, zm)?;
    zones::validate_hosts_file(ctx, zm)?;
    zm.report = zones::zone_report(ctx, zm)?;
    Ok(())
}

/// Build the chain table for the loaded configuration.
fn init_chains(cfg: &Config) -> Result<Chains> {
    let mut chains = Chains::new(cfg.family, cfg.caps.feature(Cap::GotoTarget));
    chains.kludgefree = cfg.caps.feature(Cap::Kludgefree);
    chains.log = crate::chains::logging::LogCfg {
        logformat: cfg.conf.logformat.clone(),
        logparms: String::new(),
        logtagonly: cfg.conf.globals.logtagonly,
        log_rule_numbers: cfg.conf.globals.log_rule_numbers,
        loglimit: crate::chains::logging::parse_limit(&cfg.conf.globals.loglimit),
    };
    chains.log_zone = cfg.conf.log_zone.as_str().to_string();
    chains.zone2zone = cfg.conf.zone2zone.clone();
    let nat_input = cfg.caps.feature(Cap::NatInputChain);
    let mf = cfg.caps.feature(Cap::MangleForward);
    chains.initialize_chain_table(true, nat_input, mf)?;
    if cfg.conf.docker {
        chains.init_docker_chains(true)?;
    }
    Ok(chains)
}

/// Tables that exist for this configuration, `filter` last.
pub fn valid_tables(cfg: &Config) -> Result<Vec<crate::chains::Table>> {
    Ok(crate::chains::emit::valid_tables(cfg.caps.feature(Cap::RawTable), cfg.caps.feature(Cap::NatEnabled), cfg.conf.mangle_enabled && cfg.caps.feature(Cap::MangleEnabled)))
}

/// Remove unreferenced chains and run the optimizer selected by OPTIMIZE.
pub fn optimize(rb: &mut RuleBuilder) -> Result<()> {
    rb.chains.optimize_level0();
    let optimize = rb.cx.cfg.conf.optimize;
    if optimize.intersects(Optimize::POLICY | Optimize::RULESET) {
        rb.cx.diag.progress2("Optimizing Ruleset...");
        if optimize.intersects(Optimize::RULESET) {
            let tables = valid_tables(&rb.cx.cfg)?;
            let cfg = crate::chains::optimize::OptConfig {
                optimize,
                conntrack_match: rb.cx.cfg.caps.feature(Cap::ConntrackMatch),
                rename_combined: rb.cx.cfg.conf.rename_combined,
            };
            rb.chains.optimize_ruleset(&tables, cfg);
        }
        if optimize.contains(Optimize::POLICY) {
            rb.optimize_policy_chains();
        }
    }
    Ok(())
}

/// The RuleSet stage: process the rule files into the chain table, optimize
/// it, and return the rule set. Uses the installed Config and ZoneModel
/// stages; reads through `ctx`. An
/// error without a location gets the position of the line being processed
/// (inside a macro or action, with the frames of the lines that use it).
pub fn rule_set(ctx: &mut Ctx) -> Result<RuleSet> {
    let r = rule_files(ctx);
    r.map_err(|e| ctx.locate(e))
}

fn rule_files(ctx: &mut Ctx) -> Result<RuleSet> {
    let mut rb = RuleBuilder::new(ctx);
    rb.chains = init_chains(&rb.cx.cfg)?;
    rb.read_sets()?;
    rb.process_actions()?;
    rb.process_policies()?;
    rb.add_common_rules()?;
    let tcdevices = rb.process_tc()?;
    rb.process_providers(&tcdevices)?;
    if rb.cx.family == crate::family::Family::Ipv4 {
        rb.rules.arp = rb.process_arprules()?;
    }
    rb.setup_snat()?;
    rb.setup_nat()?;
    rb.setup_netmap()?;
    rb.setup_mac_lists(1)?;
    rb.process_rules()?;
    rb.setup_conntrack()?;
    rb.setup_tunnels()?;
    rb.setup_mac_lists(2)?;
    rb.complete_policy_chains()?;
    if rb.cx.cfg.conf.accounting {
        rb.setup_accounting()?;
    }
    rb.setup_providers()?;
    rb.setup_tc()?;
    rb.setup_ecn()?;
    rb.generate_matrix()?;
    optimize(&mut rb)?;
    rb.finish_sets();
    let tables = valid_tables(&rb.cx.cfg)?;
    Ok(rb.finish(tables))
}

/// Run the compiler pipeline as far as the optimized ruleset: the Config,
/// ZoneModel and RuleSet stages.
pub fn build_ruleset(ctx: &mut Ctx) -> Result<RuleSet> {
    let cfg = load_configuration(&ctx.cfg.opts, &ctx.sys, &mut ctx.diag)?;
    ctx.set_config(cfg);
    let r = ruleset_stages(ctx);
    probe_failure_first(ctx, r)
}

fn ruleset_stages(ctx: &mut Ctx) -> Result<RuleSet> {
    crate::config::migration::check_legacy_files(&ctx.cfg)?;
    let zm = determine_zone_model(ctx)?;
    ctx.set_zone_model(zm);
    rule_set(ctx)
}

/// The failure of a lazy capability probe (a capability the capabilities
/// file does not list), if one failed, rather than `r`: the compile took
/// that capability as absent, so its result or error is not to be trusted.
fn probe_failure_first<T>(ctx: &Ctx, r: Result<T>) -> Result<T> {
    match ctx.cfg.caps.take_probe_failure() {
        Some(e) => Err(e),
        None => r,
    }
}

/// The `--preview` text of a rule set, written by the back end's writer
/// (for iptables: the iptables-restore input, then the arptables part).
pub fn preview(cfg: &Config, rs: &RuleSet, compiletime: &str) -> Result<String> {
    crate::backend::preview(cfg, rs, compiletime)
}

/// Compile a configuration as far as the ruleset and return the `--preview` text.
pub fn compile_to_preview(ctx: &mut Ctx) -> Result<String> {
    let rs = build_ruleset(ctx)?;
    preview(&ctx.cfg, &rs, &ctx.compiletime)
}

/// Compile a configuration and return the text of the firewall script.
pub fn compile_to_script(ctx: &mut Ctx) -> Result<String> {
    let rs = build_ruleset(ctx)?;
    let r = crate::backend::script(ctx, &rs).map(|s| s.text);
    probe_failure_first(ctx, r)
}

/// `compile_to_script`, then `check_script_syntax`.
pub fn compile_to_checked_script(ctx: &mut Ctx) -> Result<String> {
    let rs = build_ruleset(ctx)?;
    let r = crate::backend::script(ctx, &rs);
    let script = probe_failure_first(ctx, r)?;
    check_script_syntax(ctx, &script)?;
    Ok(script.text)
}

/// The shell that checks the script: SHOREWALLNG_SHELL, or /bin/sh when that
/// is empty or not executable (the CLI runs the script the same way).
fn syntax_shell(cfg: &Config) -> String {
    let shell = cfg.conf.shorewallng_shell.as_str();
    if !shell.is_empty() && config::values::is_executable(std::path::Path::new(shell)) {
        shell.to_string()
    } else {
        "/bin/sh".to_string()
    }
}

/// Run `<shell> -n` on `text`; on a syntax error, the shell's first message
/// line split into the line number and the message (without the file name).
fn shell_syntax_error(ctx: &Ctx, shell: &str, text: &str) -> Result<Option<(Option<usize>, String)>> {
    let out = ctx.sys.run_input(shell, &["-n", "/dev/stdin"], text).map_err(|e| Error::io(shell.to_string(), e))?;
    if out.status == 0 {
        return Ok(None);
    }
    let first = out.stderr.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string();
    Ok(Some(parse_shell_error(&first, out.status)))
}

/// `/dev/stdin: 12: msg` (dash) or `/dev/stdin: line 12: msg` (bash, busybox ash).
fn parse_shell_error(first: &str, status: i32) -> (Option<usize>, String) {
    if first.is_empty() {
        return (None, format!("exit status {}", status));
    }
    let Some(rest) = first.strip_prefix("/dev/stdin: ") else { return (None, first.to_string()) };
    let num = rest.strip_prefix("line ").unwrap_or(rest);
    let digits = num.len() - num.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    match (num[..digits].parse::<usize>(), num[digits..].strip_prefix(": ")) {
        (Ok(n), Some(msg)) => (Some(n), msg.to_string()),
        _ => (None, rest.to_string()),
    }
}

/// Check the generated script with `$SHOREWALLNG_SHELL -n` (see `syntax_shell`).
/// A syntax error is an error that names the script line and, when the
/// error is in (or just after) lines copied from a user exit, an INCLUDEd
/// file or lib.private, that file and line. An error that the shell reports
/// elsewhere (an unterminated quote is found only at the end of the script)
/// is traced by checking the copied lines of each file on their own.
pub fn check_script_syntax(ctx: &Ctx, script: &crate::script::gen::Script) -> Result<()> {
    let shell = syntax_shell(&ctx.cfg);
    let Some((line, msg)) = shell_syntax_error(ctx, &shell, &script.text)? else { return Ok(()) };
    let fails = |at: Option<usize>| match at {
        Some(n) => format!("the generated script fails `{} -n` at line {}: {}", shell, n, msg),
        None => format!("the generated script fails `{} -n`: {}", shell, msg),
    };
    let syntax = |m: String, loc: Option<Location>| Error::config(ErrorKind::Syntax, m, loc);
    if let Some(n) = line {
        if let Some(o) = script.origins.iter().find(|o| o.line == n) {
            return Err(syntax(fails(line), Some(Location::new(o.file.to_string(), o.file_line as u32))));
        }
        if let Some(o) = script.origins.iter().find(|o| o.line + 1 == n) {
            return Err(syntax(format!("{} (after the end of {})", fails(line), o.file), None));
        }
    }
    // each copied file on its own
    let lines: Vec<&str> = script.text.lines().collect();
    let mut files: Vec<&str> = Vec::new();
    for o in &script.origins {
        if !files.contains(&&*o.file) {
            files.push(&o.file);
        }
    }
    for file in files {
        let copied: Vec<_> = script.origins.iter().filter(|o| &*o.file == file).collect();
        let text: String = copied.iter().filter_map(|o| lines.get(o.line - 1)).map(|l| format!("{}\n", l)).collect();
        if let Some((at, _)) = shell_syntax_error(ctx, &shell, &text)? {
            let loc = at.and_then(|i| copied.get(i.saturating_sub(1))).map(|o| Location::new(file, o.file_line as u32));
            return Err(match loc {
                Some(loc) => syntax(fails(line), Some(loc)),
                None => syntax(format!("{} (in the lines copied from {})", fails(line), file), None),
            });
        }
    }
    Err(syntax(fails(line), None))
}

/// The text that marks a file written by compile, in the third line of
/// every script: this text, then the end of the line or a blank (and the
/// version and the time of the compile).
pub const SCRIPT_HEADER: &str = "Compiled firewall script generated by shorewallng";

/// Whether `line` carries [`SCRIPT_HEADER`], with the name in either
/// capitalisation: "shorewallng", or "Shorewallng" as earlier versions
/// wrote it.
fn is_script_header(line: &str) -> bool {
    let name = "shorewallng";
    let lead = &SCRIPT_HEADER[..SCRIPT_HEADER.len() - name.len()];
    let Some(at) = line.find(lead) else { return false };
    let rest = &line[at + lead.len()..];
    [name, "Shorewallng"].iter().any(|n| rest.strip_prefix(n).is_some_and(|r| r.is_empty() || r.starts_with(' ')))
}

/// Whether an existing output file was written by compile: an executable
/// regular file that starts with `#!` and has [`SCRIPT_HEADER`] in one of
/// its first five lines ([`is_script_header`]). Only such a file is
/// overwritten.
fn is_compiled_script(path: &std::path::Path, meta: &std::fs::Metadata) -> std::io::Result<bool> {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Ok(false);
    }
    let mut head = Vec::new();
    std::fs::File::open(path)?.take(4096).read_to_end(&mut head)?;
    let head = String::from_utf8_lossy(&head);
    Ok(head.starts_with("#!") && head.lines().take(5).any(is_script_header))
}

/// The name of the temporary file for `base`: hidden, in the same
/// directory, and unique to this process, time and attempt `n`.
fn temp_name(base: &std::ffi::OsStr, n: u32) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStrExt;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    // stay well below NAME_MAX (255)
    let base = &base.as_bytes()[..base.len().min(200)];
    let mut name = std::ffi::OsString::from(".");
    name.push(std::ffi::OsStr::from_bytes(base));
    name.push(format!(".{}.{}.{}", std::process::id(), nanos, n));
    name
}

/// Create a new file in `dir`, readable only by its owner, under the first
/// free name `name(0)`, `name(1)`, ... (up to 100 attempts). `O_EXCL` means
/// an existing file or symbolic link at the name is never opened or
/// followed.
fn create_temp(dir: &std::path::Path, mut name: impl FnMut(u32) -> std::ffi::OsString) -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut n = 0;
    loop {
        let p = dir.join(name(n));
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o700).open(&p) {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 99 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Write `text` to the new file `f`, mode 0700 whatever the umask, and
/// flush it to disk.
fn fill_temp(mut f: std::fs::File, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    f.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

/// Write the script through a temporary file, then rename it into place with mode 0700.
///
/// The temporary file is created next to the target with `O_EXCL` and mode
/// 0700, written and synced, then renamed over the target; the directory
/// is synced after the rename. An existing target is replaced only if it is
/// a compiled script ([`is_compiled_script`]).
pub fn write_script(ctx: &mut Ctx, path: &std::path::Path, text: &str) -> Result<()> {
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
        if !is_compiled_script(path, &m).map_err(io)? {
            return Err(fatal(format!(
                "{} exists and is not a compiled script: only an executable file whose first lines carry the \"{}...\" header is overwritten; remove it or choose another output file",
                path.display(),
                SCRIPT_HEADER
            )));
        }
    }
    let mut text = text.to_string();
    if !ctx.cfg.opts.test {
        let mut h = sha1_smol::Sha1::new();
        h.update(text.as_bytes());
        let hex = h.digest().to_string();
        let s1 = format!("sha-lh-{}", &hex[..20]);
        let s2 = format!("sha-rh-{}", &hex[hex.len() - 20..]);
        text = text.lines().map(|l| l.replacen("g_sha1sum1=", &format!("g_sha1sum1={}", s1), 1).replacen("g_sha1sum2=", &format!("g_sha1sum2={}", s2), 1)).collect::<Vec<_>>().join("\n") + "\n";
    }
    let base = path.file_name().unwrap_or(path.as_os_str());
    let (tmp, f) = create_temp(&dir, |n| temp_name(base, n)).map_err(|e| Error::io(format!("{} (temporary file)", dir.display()), e))?;
    if let Err(e) = fill_temp(f, &text).and_then(|()| std::fs::rename(&tmp, path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(e));
    }
    // make the rename durable; some file systems cannot sync a directory
    match std::fs::File::open(&dir).and_then(|d| d.sync_all()) {
        Err(e) if !matches!(e.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported) => {
            return Err(Error::io(dir.display().to_string(), e));
        }
        _ => {}
    }
    ctx.diag.progress3(&format!("{} configuration compiled to {}", ctx.family.product(), path.display()));
    Ok(())
}

/// Compile (or check) a configuration.
pub fn compile(ctx: &mut Ctx) -> Result<()> {
    if ctx.cfg.opts.preview {
        let text = compile_to_preview(ctx)?;
        print!("{}", text);
        return Ok(());
    }
    match ctx.cfg.opts.command {
        Command::Compile => match ctx.cfg.opts.output.clone() {
            Some(out) => {
                let text = compile_to_checked_script(ctx)?;
                write_script(ctx, &out, &text)
            }
            None => {
                build_ruleset(ctx)?;
                ctx.diag.progress3(&format!("{} configuration verified", ctx.family.product()));
                Ok(())
            }
        },
        Command::Check => {
            // the whole script, in memory (this also compiles stoppedrules)
            compile_to_checked_script(ctx)?;
            ctx.diag.progress3(&format!("{} configuration verified", ctx.family.product()));
            Ok(())
        }
    }
}

/// The reader of the test cases under `tests/cases/`, shared with the
/// integration tests.
#[cfg(test)]
#[path = "../tests/support/cases.rs"]
pub mod cases;

/// Helpers shared by unit tests that need a sample configuration.
#[cfg(test)]
pub mod tests_support {
    use super::cases::{cases_dir, Case, CaseFamily, ConfigCopy};
    use crate::context::Ctx;
    use crate::diag::Diag;
    use crate::family::Family;
    use crate::options::{Command, Options};
    use crate::system::FakeSystem;

    pub use super::cases::{copy_config, share_parent};

    /// The address family of a case.
    pub fn family_of(case: &Case) -> Family {
        match case.family() {
            CaseFamily::V4 => Family::Ipv4,
            CaseFamily::V6 => Family::Ipv6,
        }
    }

    /// A context for `check -r` of a case's configuration in `dir`.
    fn ctx_in(case: &Case, dir: &std::path::Path) -> Ctx {
        let mut o = Options::new(Command::Check, family_of(case));
        o.preview = true;
        o.test = true;
        o.directory = Some(dir.to_path_buf());
        o.capabilities = Some(case.capabilities_file());
        o.share_parent = Some(share_parent());
        Ctx::new(o, Box::new(FakeSystem::new()), Diag::buffered(1))
    }

    /// A context for a case, and the copy of its configuration that it
    /// reads (deleted with it). Dereferences to the [`Ctx`].
    pub struct CaseCtx {
        ctx: Ctx,
        _config: ConfigCopy,
    }

    impl std::ops::Deref for CaseCtx {
        type Target = Ctx;
        fn deref(&self) -> &Ctx {
            &self.ctx
        }
    }

    impl std::ops::DerefMut for CaseCtx {
        fn deref_mut(&mut self) -> &mut Ctx {
            &mut self.ctx
        }
    }

    /// A context for `check -r` of a case (a copy of its configuration,
    /// [`ConfigCopy`]).
    pub fn case_ctx(name: &str) -> CaseCtx {
        let case = Case::load(&cases_dir(), name);
        let config = case.config_copy();
        CaseCtx { ctx: ctx_in(&case, config.path()), _config: config }
    }

    /// Run the Config stage and install its result in `c`.
    pub fn load(c: &mut Ctx) -> crate::diag::Result<()> {
        let cfg = super::load_configuration(&c.cfg.opts, &c.sys, &mut c.diag)?;
        c.set_config(cfg);
        Ok(())
    }

    /// Run the ZoneModel stage and install its result in `c`.
    pub fn zone_model(c: &mut Ctx) -> crate::diag::Result<()> {
        let zm = super::determine_zone_model(c)?;
        c.set_zone_model(zm);
        Ok(())
    }

    /// `case_ctx` on a copy of a case's configuration with some files replaced
    /// (an empty text removes the file).
    pub fn case_ctx_with(name: &str, files: &[(&str, &str)]) -> (Ctx, tempfile::TempDir) {
        let case = Case::load(&cases_dir(), name);
        let d = tempfile::tempdir().unwrap();
        copy_config(&case.config_dir(), d.path());
        for (n, t) in files {
            if t.is_empty() {
                let _ = std::fs::remove_file(d.path().join(n));
            } else {
                std::fs::write(d.path().join(n), t).unwrap();
            }
        }
        (ctx_in(&case, d.path()), d)
    }

    /// [`case_ctx`] for the nftables back end
    /// ([`Case::config_copy_nftables`]).
    pub fn case_ctx_nftables(name: &str) -> CaseCtx {
        let case = Case::load(&cases_dir(), name);
        let config = case.config_copy_nftables();
        let mut ctx = ctx_in(&case, config.path());
        ctx.cfg_mut().opts.capabilities = Some(case.nftables_capabilities_file());
        CaseCtx { ctx, _config: config }
    }

    /// The error message of compiling a modified case to a preview with
    /// BACKEND=nftables (and the case's nftables capabilities).
    pub fn case_error_nftables(name: &str, files: &[(&str, &str)]) -> String {
        let (mut c, _d) = case_ctx_with_nftables(name, files);
        match crate::compiler::compile_to_preview(&mut c) {
            Ok(_) => panic!("{}: compiled without error", name),
            Err(e) => e.to_string(),
        }
    }

    /// The preview of a modified case with BACKEND=nftables (and the
    /// case's nftables capabilities).
    pub fn case_preview_nftables(name: &str, files: &[(&str, &str)]) -> String {
        let (mut c, _d) = case_ctx_with_nftables(name, files);
        crate::compiler::compile_to_preview(&mut c).unwrap()
    }

    /// [`case_ctx_with`] with BACKEND=nftables (and the case's nftables
    /// capabilities).
    fn case_ctx_with_nftables(name: &str, files: &[(&str, &str)]) -> (Ctx, tempfile::TempDir) {
        let case = Case::load(&cases_dir(), name);
        let (mut c, d) = case_ctx_with(name, files);
        let conf = d.path().join(c.cfg.opts.family.conf_name());
        let text = std::fs::read_to_string(&conf).unwrap();
        std::fs::write(&conf, format!("{}\nBACKEND=nftables\n", text)).unwrap();
        c.cfg_mut().opts.capabilities = Some(case.nftables_capabilities_file());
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

    /// The error message of compiling a modified case to a script (which
    /// also reads the files only the script uses, such as proxyarp).
    pub fn case_script_error(name: &str, files: &[(&str, &str)]) -> String {
        let (mut c, _d) = case_ctx_with(name, files);
        match crate::compiler::compile_to_script(&mut c) {
            Ok(_) => panic!("{}: compiled without error", name),
            Err(e) => e.to_string(),
        }
    }

    /// The eight shipped samples and their -opt0 variants (the feature
    /// cases are tested in tests/golden.rs).
    pub fn case_names() -> Vec<String> {
        let samples = ["one-interface", "two-interfaces", "three-interfaces", "Universal"];
        let mut v = super::cases::case_names(&cases_dir());
        v.retain(|n| samples.contains(&n[3..].trim_end_matches("-opt0")));
        v
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::*;
    use super::*;

    /// The start of the nftables writer's error for what it does not
    /// support (after the configuration line, when there is one).
    const NFT_REFUSED: &str = "The nftables back end (BACKEND=nftables) does not support ";

    /// BACKEND=nftables: no warning of its own; the whole configuration
    /// read, then the preview and the script, in both families; for a
    /// rule that the writer does not support, its error, for the preview
    /// and for the script.
    #[test]
    fn nftables_back_end_writes_or_refuses() {
        for name in ["v4-two-interfaces", "v6-two-interfaces"] {
            let mut c = case_ctx_nftables(name);
            let preview = compile_to_preview(&mut c).unwrap();
            assert!(preview.contains(&format!("add table {} shorewallng\n", if name.starts_with("v4") { "ip" } else { "ip6" })), "{}", preview);
            assert!(!c.diag.captured().contains("BACKEND"), "{}: {}", name, c.diag.captured());
            let mut c = case_ctx_nftables(name);
            let script = compile_to_script(&mut c).unwrap();
            assert!(script.contains("setup_netfilter()"), "{}", name);
            assert!(!c.diag.captured().contains("BACKEND"), "{}: {}", name, c.diag.captured());
        }
        // NAT
        for (name, what) in [("v4-nat", "add rule ip shorewallng nat/PREROUTING ip daddr 206.124.146.179 counter dnat to 192.168.1.4\n"), ("v6-snat", " counter snat to ")] {
            let mut c = case_ctx_nftables(name);
            let preview = compile_to_preview(&mut c).unwrap();
            assert!(preview.contains(what), "{}: {}", name, preview);
        }
        // cases with a rule that the nftables back end does not support
        for (name, what) in [("v4-snat", "the condition match (-m condition: the SWITCH column) (nat chain eth0_masq)"), ("v4-builtins", "the hit count of the recent match (-m recent --hitcount) (nat chain net_dnat)")] {
            // the message, with the configuration copy's directory as @CFG@
            let message = |c: &Ctx, e: &crate::diag::Error| e.to_string().replace(&c.cfg.opts.directory.clone().unwrap().display().to_string(), "@CFG@");
            let mut c = case_ctx_nftables(name);
            let e = compile_to_preview(&mut c).unwrap_err();
            assert!(e.to_string().contains(NFT_REFUSED) && e.to_string().contains(what), "{}: {}", name, e);
            assert_eq!(e.kind(), Some(ErrorKind::Unsupported));
            // the rule files were read: the zones are known
            assert!(c.zones.zones.len() > 1, "{}", name);
            let e = message(&c, &e);
            let mut c = case_ctx_nftables(name);
            let s = compile_to_script(&mut c).unwrap_err();
            assert_eq!(message(&c, &s), e, "{}", name);
            let mut c = case_ctx_nftables(name);
            let s = compile_to_checked_script(&mut c).unwrap_err();
            assert_eq!(message(&c, &s), e, "{}", name);
        }
    }

    /// nftables is the default back end: a configuration that sets no
    /// BACKEND, or sets it empty, compiles for nftables, the same as with
    /// BACKEND=nftables; with the iptables capabilities only, it is refused
    /// with the capabilities error.
    #[test]
    fn nftables_is_the_default_back_end() {
        for name in ["v4-two-interfaces", "v6-two-interfaces"] {
            let mut c = case_ctx_nftables(name);
            let expected = compile_to_preview(&mut c).unwrap();
            for setting in [None, Some("")] {
                // the copy without its BACKEND=nftables line (blanked out)
                let without = || {
                    let c = case_ctx_nftables(name);
                    let conf = c.cfg.opts.directory.clone().unwrap().join(c.cfg.opts.family.conf_name());
                    let text: String = std::fs::read_to_string(&conf).unwrap().lines().map(|l| if l.starts_with("BACKEND=") { String::from("\n") } else { format!("{}\n", l) }).collect();
                    std::fs::write(&conf, setting.map_or_else(|| text.clone(), |v| format!("{}BACKEND={}\n", text, v))).unwrap();
                    c
                };
                let mut c = without();
                assert_eq!(compile_to_preview(&mut c).unwrap(), expected, "{}: {:?}", name, setting);
                assert!(!c.diag.captured().contains("BACKEND"), "{}: {}", name, c.diag.captured());
                let mut c = without();
                let script = compile_to_script(&mut c).unwrap();
                assert!(script.lines().take(10).any(|l| l == crate::backend::NFTABLES_HEADER), "{}: {:?}", name, setting);
                // the iptables capabilities fixture has no nftables capabilities
                let mut c = without();
                let case = super::cases::Case::load(&super::cases::cases_dir(), name);
                c.cfg_mut().opts.capabilities = Some(case.capabilities_file());
                let e = compile_to_preview(&mut c).unwrap_err();
                assert!(e.to_string().contains("has no nftables capabilities"), "{}: {}", name, e);
            }
        }
    }

    /// `$BACKEND` in `?if` is the back end in use: `nftables` also when
    /// the option is not set or empty.
    #[test]
    fn backend_variable_is_the_back_end_in_use() {
        for setting in [None, Some(""), Some("nftables"), Some("iptables")] {
            let c = case_ctx_nftables("v4-two-interfaces");
            let dir = c.cfg.opts.directory.clone().unwrap();
            let conf = dir.join("shorewallng.conf");
            let text: String = std::fs::read_to_string(&conf).unwrap().lines().filter(|l| !l.starts_with("BACKEND=")).map(|l| format!("{}\n", l)).collect();
            std::fs::write(&conf, setting.map_or_else(|| text.clone(), |v| format!("{}BACKEND={}\n", text, v))).unwrap();
            let rules = std::fs::read_to_string(dir.join("rules")).unwrap();
            std::fs::write(dir.join("rules"), format!("{}?if $BACKEND eq 'nftables'\nACCEPT net $FW tcp 4242\n?else\nACCEPT net $FW tcp 4343\n?endif\n", rules)).unwrap();
            let mut c = c;
            if setting == Some("iptables") {
                let case = super::cases::Case::load(&super::cases::cases_dir(), "v4-two-interfaces");
                c.cfg_mut().opts.capabilities = Some(case.capabilities_file());
            }
            let preview = compile_to_preview(&mut c).unwrap();
            let nft = setting != Some("iptables");
            assert_eq!((preview.contains("4242"), preview.contains("4343")), (nft, !nft), "{:?}", setting);
        }
    }

    /// BACKEND=nftables ignores the settings of the iptables programs: a
    /// warning at each one that is set, once, also when a command has
    /// shown it before it compiles; the capability probe and the script do
    /// not use them (the script has no IPSET line). BACKEND=iptables
    /// gives no such warning.
    #[test]
    fn nftables_back_end_ignores_the_iptables_programs() {
        for (name, opts) in [("v4-two-interfaces", &["IPTABLES", "ARPTABLES", "IPSET"][..]), ("v6-two-interfaces", &["IP6TABLES", "IPSET"][..])] {
            let settings: String = opts.iter().map(|o| format!("{}=/nonexistent/{}\n", o, o.to_lowercase())).collect();
            let append = |c: &Ctx| {
                let conf = c.cfg.opts.directory.clone().unwrap().join(c.cfg.opts.family.conf_name());
                let text = std::fs::read_to_string(&conf).unwrap();
                std::fs::write(&conf, format!("{}{}", text, settings)).unwrap();
                (conf.display().to_string(), text.lines().count() as u32)
            };
            let warnings = |file: &str, first: u32| -> Vec<crate::diag::Warning> {
                opts.iter().enumerate().map(|(i, o)| crate::diag::Warning { location: Some(crate::diag::Location::new(file.to_string(), first + 1 + i as u32)), message: crate::backend::ignored_message(crate::config::conf::Opt::from_name(o).unwrap()) }).collect()
            };
            let mut c = case_ctx_nftables(name);
            let (file, last) = append(&c);
            let script = compile_to_script(&mut c).unwrap();
            for w in warnings(&file, last) {
                assert_eq!(c.diag.captured().matches(&format!("{}\n", w)).count(), 1, "{}: {}", name, c.diag.captured());
            }
            assert!(!script.contains("IPSET=") && !script.contains("nonexistent"), "{}", name);
            // a command that warned itself (the lifecycle commands)
            let mut c = case_ctx_nftables(name);
            let (file, last) = append(&c);
            for w in warnings(&file, last) {
                c.diag.shown_by_caller(w);
            }
            compile_to_preview(&mut c).unwrap();
            assert!(!c.diag.captured().contains("BACKEND=nftables"), "{}: {}", name, c.diag.captured());
            // BACKEND=iptables: no warning (the probe is not run: a capabilities file)
            let mut c = case_ctx(name);
            append(&c);
            compile_to_preview(&mut c).unwrap();
            assert!(!c.diag.captured().contains("BACKEND=nftables"), "{}: {}", name, c.diag.captured());
        }
    }

    /// Every shipped macro and action, used in a rule of the two-interfaces
    /// case (with parameters where it needs them; BLACKLIST in the blrules
    /// file), compiles with BACKEND=nftables, in both families, except:
    /// those that also fail with BACKEND=iptables, with the same error
    /// (the IPv4-only ones in IPv6), and those that use `-m recent
    /// --hitcount`, which the nftables back end does not support.
    #[test]
    fn shipped_macros_and_actions_with_nftables() {
        use super::cases::Case;
        let share = share_parent().join("shorewallng");
        let mut names = Vec::new();
        for (dir, prefix) in [("Macros", "macro."), ("Actions", "action.")] {
            for e in std::fs::read_dir(share.join(dir)).unwrap() {
                let file = e.unwrap().file_name().to_string_lossy().into_owned();
                if let Some(name) = file.strip_prefix(prefix) {
                    if !["template", "mangletemplate"].contains(&name) {
                        names.push((prefix == "macro.", name.to_string()));
                    }
                }
            }
        }
        names.sort();
        assert!(names.len() > 150, "{}", names.len());
        let hitcount = ["AutoBL", "IfEvent", "Limit"];
        // the IPv4-only macros, and the actions that actions.std declares
        // for IPv4 only
        let ipv4_only = ["A_AllowICMPs", "Rfc1918", "VRRP", "A_REJECT", "A_REJECT!", "DNSAmp", "GlusterFS", "Limit", "allowinUPnP"];
        for case_name in ["v4-two-interfaces", "v6-two-interfaces"] {
            let case = Case::load(&super::cases::cases_dir(), case_name);
            let compile = |backend: &str, macro_: bool, name: &str| {
                let rules_path = case.config_dir().join("rules");
                let mut rules = std::fs::read_to_string(&rules_path).unwrap();
                let mut blrules = String::new();
                let invocation = match name {
                    _ if macro_ => format!("{}(ACCEPT)", name),
                    "AutoBL" => "AutoBL(SSH)".into(),
                    "AutoBLL" => "AutoBLL(EV,DROP,info)".into(),
                    "IfEvent" => "IfEvent(EV,ACCEPT,10,3)".into(),
                    "Limit" => "Limit(LIM,5,60)".into(),
                    "ResetEvent" => "ResetEvent(EV)".into(),
                    "SetEvent" => "SetEvent(EV,ACCEPT)".into(),
                    _ => name.to_string(),
                };
                if name == "BLACKLIST" {
                    blrules = "BLACKLIST\tnet\tall\tudp\t53\nBLACKLIST(DROP,60)\tnet\tall\ttcp\t22\n".into();
                } else {
                    rules.push_str(&format!("{}\tloc\t$FW\n", invocation));
                }
                let mut files = vec![("rules", rules.as_str())];
                if !blrules.is_empty() {
                    files.push(("blrules", blrules.as_str()));
                }
                let (mut c, d) = case_ctx_with(case_name, &files);
                let conf = d.path().join(c.cfg.opts.family.conf_name());
                let text = std::fs::read_to_string(&conf).unwrap();
                std::fs::write(&conf, format!("{}\nBACKEND={}\n", text, backend)).unwrap();
                // all the capabilities (for the AUDIT target of A_REJECT)
                let fixtures = share_parent().join("shorewallng/../tests/fixtures/capabilities");
                let mut caps = std::fs::read_to_string(fixtures.join(if case_name.starts_with("v4") { "full.capabilities" } else { "full6.capabilities" })).unwrap();
                if backend == "nftables" {
                    caps.push_str(&std::fs::read_to_string(fixtures.join("nftables.capabilities")).unwrap());
                }
                std::fs::write(d.path().join("caps"), caps).unwrap();
                c.cfg_mut().opts.capabilities = Some(d.path().join("caps"));
                compile_to_preview(&mut c).map_err(|e| e.to_string().replace(&d.path().display().to_string(), "@CFG@"))
            };
            let mut failures = Vec::new();
            for (macro_, name) in &names {
                let Err(e) = compile("nftables", *macro_, name) else { continue };
                if hitcount.contains(&name.as_str()) && e.contains("the hit count of the recent match (-m recent --hitcount)") && e.contains(NFT_REFUSED) {
                    continue;
                }
                match compile("iptables", *macro_, name) {
                    Err(ipt) if ipt == e && case_name.starts_with("v6") && ipv4_only.contains(&name.as_str()) => {}
                    other => failures.push(format!("{} {}: {} (with BACKEND=iptables: {:?})", case_name, name, e, other.map(|_| "compiles"))),
                }
            }
            assert!(failures.is_empty(), "{}", failures.join("\n"));
        }
    }

    /// With the nftables back end, port lists, per-address log rate limits
    /// and the UNTRACKED state need no iptables capability: a host without
    /// iptables compiles a configuration that uses them.
    #[test]
    fn nftables_back_end_without_iptables_capabilities() {
        let caps = "IPTABLES_AVAILABLE=None\nNFT_AVAILABLE=Yes\nNFT_NAT=Yes\nNFT_LOG_PREFIX_MAX=126\nKERNELVERSION=61200\nCAPVERSION=50207\n";
        let conf = "LOGLIMIT=s:1/sec:10\nBLACKLIST=NEW,INVALID,UNTRACKED\n";
        for backend in ["nftables", "iptables"] {
            let (mut c, d) = case_ctx_with("v4-two-interfaces", &[("rules", "?SECTION NEW\nACCEPT\tloc\t$FW\ttcp\t22,80,443\n")]);
            let file = d.path().join("shorewallng.conf");
            let text = std::fs::read_to_string(&file).unwrap();
            std::fs::write(&file, format!("{}{}BACKEND={}\n", text, conf, backend)).unwrap();
            std::fs::write(d.path().join("caps"), caps).unwrap();
            c.cfg_mut().opts.capabilities = Some(d.path().join("caps"));
            match (backend, compile_to_preview(&mut c)) {
                ("nftables", Ok(p)) => {
                    assert!(p.contains("tcp dport { 22, 80, 443 } counter accept"), "{}", p);
                    assert!(p.contains("update @hashlimit.lograte { ip saddr limit rate 1/second burst 10 packets }"), "{}", p);
                    assert!(p.contains("ct state new,invalid,untracked counter jump .kdynamic"), "{}", p);
                }
                ("iptables", Err(e)) => assert!(e.to_string().contains("IPTABLES_AVAILABLE=None"), "{}", e),
                (b, r) => panic!("{}: {:?}", b, r.map(|_| ())),
            }
        }
    }

    /// A configuration error comes before the nftables writer's error.
    #[test]
    fn nftables_back_end_reports_configuration_errors_first() {
        let (mut c, _d) = case_ctx_with("v4-two-interfaces", &[("rules", "ACCEPT\tnosuchzone\tfw\n")]);
        let conf = c.cfg.opts.directory.clone().unwrap().join("shorewallng.conf");
        let text = std::fs::read_to_string(&conf).unwrap();
        std::fs::write(&conf, format!("{}BACKEND=nftables\n", text)).unwrap();
        c.cfg_mut().opts.capabilities = Some(super::cases::Case::load(&super::cases::cases_dir(), "v4-two-interfaces").nftables_capabilities_file());
        let e = compile_to_preview(&mut c).unwrap_err().to_string();
        assert!(e.contains("rules:1") && e.contains("nosuchzone"), "{}", e);
    }

    /// The iptables back end gives no back-end warning, whether BACKEND is
    /// not set, empty or `iptables`.
    #[test]
    fn iptables_back_end_does_not_warn() {
        for v in [None, Some("iptables")] {
            let (mut c, _d) = case_ctx_with("v4-two-interfaces", &[]);
            if let Some(v) = v {
                let conf = c.cfg.opts.directory.clone().unwrap().join("shorewallng.conf");
                let text = std::fs::read_to_string(&conf).unwrap();
                std::fs::write(&conf, format!("{}BACKEND={}\n", text, v)).unwrap();
            }
            let text = compile_to_preview(&mut c).unwrap();
            assert!(text.contains("*filter"), "{:?}", v);
            assert!(!c.diag.captured().contains("BACKEND"), "{:?}: {}", v, c.diag.captured());
        }
    }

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
            load(&mut c).unwrap_or_else(|e| panic!("{}: {}", name, e));
            let r = determine_zone_model(&mut c).unwrap_or_else(|e| panic!("{}: {}", name, e)).report;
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

    /// The Config stage is installed once and seeds the reader's
    /// variables; what later stages set (`$FW`) stays in the reader's.
    #[test]
    fn config_seeds_the_reader_variables() {
        let mut c = case_ctx("v4-one-interface");
        load(&mut c).unwrap();
        assert_eq!(c.cfg.family, c.family);
        assert!(c.cfg.vars.get("CONFIG_PATH").is_some_and(|p| !p.is_empty()));
        assert_eq!(c.vars.get("CONFIG_PATH"), c.cfg.vars.get("CONFIG_PATH"));
        determine_zone_model(&mut c).unwrap();
        assert_eq!(c.vars.get("FW"), Some("fw"));
        assert_eq!(c.cfg.vars.get("FW"), None);
    }

    /// The ZoneModel stage is installed once; what later stages find out
    /// about an interface (the deprecated `optional` provider option, the
    /// interface chains of the zone matrix, the variable names they give)
    /// is their own state, not a change to the model.
    #[test]
    fn later_stages_do_not_change_the_zone_model() {
        let ifs = "?FORMAT 2\nnet\teth0\t\ttcpflags,forward=1\nnet\teth1\t\tforward=1\nloc\teth2\t\tforward=1\n";
        let (mut c, _d) = case_ctx_with("v6-providers", &[("interfaces", ifs)]);
        let rs = build_ruleset(&mut c).unwrap();
        let eth1 = &c.zones.interfaces["eth1"];
        assert_eq!(eth1.opt("optional"), 0);
        assert!(rs.prov.iface_optional.contains("eth1"));
        assert!(rs.prov.iface_optional(eth1));
        assert_eq!(rs.prov.optional_interfaces(&c.zones), ["eth1"]);
        assert!(c.diag.warnings.lines().iter().any(|w| w.contains("The 'optional' provider option is deprecated")));
        assert!(c.zones.interfaces.values().all(|i| !i.options.keys().any(|k| k.starts_with("use_"))));
        // the names given later continue the zone model's
        let eth0 = c.zones.interfaces["eth0"].base.clone();
        let mut vb = c.zones.var_bases.clone();
        assert_eq!(vb.var_base("eth0"), eth0);
        assert_eq!(c.var_bases.var_base("eth0"), eth0);
    }

    /// Every warning is shown when its cause is read, at its location:
    /// the chain table's ("Log Prefix shortened") and the match builders'
    /// at the rule that raises them, in the order the files are read.
    #[test]
    fn warnings_are_shown_in_the_order_read() {
        let dir = super::cases::cases_dir().join("v4-mangle").join("config");
        let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
        let rules = read("rules") + "ACCEPT:info:averyveryverylongtag\tnet\t$FW\ttcp\t2222\nACCEPT\tnet:+myset[dst]\t$FW\ttcp\t2223\n";
        // the line numbers of the two mangle lines added here
        let (tos, dport) = (read("mangle").lines().count() + 1, read("mangle").lines().count() + 2);
        let mangle = read("mangle") + "MARK(3)\teth1\t-\t-\t-\t-\t-\t-\t-\t0x10/0x0f\nMARK(4)\teth1\t-\ttcp\t25 ; dport=26\n";
        let (mut c, _d) = case_ctx_with("v4-mangle", &[("rules", &rules), ("mangle", &mangle)]);
        compile_to_preview(&mut c).unwrap();
        let w: Vec<_> = c.diag.warnings.iter().collect();
        assert_eq!(w.len(), 4, "{:?}", c.diag.warnings.lines());
        let at = |i: usize| w[i].location.as_ref().map(|l| format!("{}:{}", std::path::Path::new(&l.file).file_name().unwrap().to_string_lossy(), l.line));
        // the chain table's, at the rule that logs
        assert_eq!((at(0).as_deref(), w[0].message.as_str()), (Some("rules:3"), "Log Prefix shortened to \"net-fw ACCEPT averyveryveryl \""));
        // a match builder's, at its rule
        assert_eq!((at(1).as_deref(), w[1].message.as_str()), (Some("rules:4"), "The 'dst' ipset flag is used in a src column"));
        // the mangle file is read after the rules
        assert_eq!((at(2).as_deref(), w[2].message.as_str()), (Some(format!("mangle:{tos}").as_str()), "Unmatchable TOS (0x10/0x0f)"));
        assert_eq!((at(3).as_deref(), w[3].message.as_str()), (Some(format!("mangle:{dport}").as_str()), "replacing \"25\" with \"26\" in the DPORT column"));
        // each printed when it was raised, between the progress messages
        let out = c.diag.captured();
        assert_eq!(out.matches("WARNING").count(), 4);
        let pos = |s: &str| out.find(s).unwrap_or_else(|| panic!("{} not in {}", s, out));
        assert!(pos("Processing rules...") < pos("Log Prefix shortened"), "{}", out);
        assert!(pos("Log Prefix shortened") < pos("Unmatchable TOS"), "{}", out);
    }

    /// Paths shortened to their last part, in an error or warning text.
    fn short(s: &str) -> String {
        regex_lite::Regex::new(r"(^|[\s(])/(?:[^/\s:()]+/)*").unwrap().replace_all(s, "${1}").into_owned()
    }

    /// An error in a macro, an action or an INCLUDEd file also names the
    /// line that leads there.
    #[test]
    fn errors_name_the_lines_that_lead_to_them() {
        let case = "v4-two-interfaces";
        let e = case_error(case, &[("rules", "SSH(ACCEPT)\tnet:\t$FW\n")]);
        assert_eq!(short(&e), "macro.SSH:9 (macro SSH used at rules:1): Missing SOURCE Qualifier (net:)");
        let e = case_error(case, &[("rules", "ACCEPT\tloc\t$FW\tudp\t53\nINCLUDE rules.inc\n"), ("rules.inc", "\nACCEPT\tnet\t$FW\ttcp\t99999\n")]);
        assert_eq!(short(&e), "rules.inc:2 (included from rules:2): Invalid/Unknown tcp port/service (99999)");
        let e = case_error(case, &[("actions", "MyAct\n"), ("action.MyAct", "ACCEPT\t-\t-\ttcp\t99999\n"), ("rules", "ACCEPT\tloc\t$FW\tudp\t53\nMyAct \\\n\tnet\t$FW\n")]);
        assert_eq!(short(&e), "action.MyAct:1 (action MyAct used at rules:2): Invalid/Unknown tcp port/service (99999)");
        // the rest of the rule is checked at the rule again
        let e = case_error(case, &[("rules", "SSH(ACCEPT)\tnet\t$FW\t-\t-\t-\t-\tbad\n")]);
        assert!(short(&e).starts_with("macro.SSH:9 (macro SSH used at rules:1): "), "{}", e);
    }

    /// `?BUILTIN` is refused in the rules file, at its line.
    #[test]
    fn builtin_in_rules_is_rejected_at_its_line() {
        let (mut c, _d) = case_ctx_with("v4-two-interfaces", &[("rules", "ACCEPT\tloc\t$FW\ttcp\t22\n?BUILTIN Limit\n")]);
        let e = compile_to_preview(&mut c).unwrap_err();
        assert_eq!(e.kind(), Some(crate::diag::ErrorKind::Rejected));
        assert_eq!(short(&e.to_string()), "rules:2: ?BUILTIN is only allowed in action files");
    }

    use crate::compiler::cases::cases_dir;

    /// A case's configuration file with `first` inserted as its first line.
    fn with_first_line(case: &str, file: &str, first: &str) -> String {
        let text = std::fs::read_to_string(cases_dir().join(case).join("config").join(file)).unwrap_or_default();
        format!("{}\n{}", first, text)
    }

    /// `?BUILTIN` outside an action file is refused at its line, in every
    /// file the reader reads: shorewallng.conf (where it used to end the
    /// reading, so that later options were ignored), the zone and rule
    /// files, a file INCLUDEd from the rules, a macro, and the actions
    /// list.
    #[test]
    fn builtin_outside_action_files_is_rejected_at_its_line() {
        let case = "v4-two-interfaces";
        let b = "?BUILTIN Limit";
        let first = |file: &str| (file.to_string(), with_first_line(case, file, b));
        let conf = (String::from("shorewallng.conf"), format!("{}BOGUS_OPTION_XYZ=1\n", with_first_line(case, "shorewallng.conf", "?BUILTIN Foo")));
        let tries: Vec<(Vec<(String, String)>, &str)> = vec![
            (vec![conf], "shorewallng.conf:1"),
            (vec![first("zones")], "zones:1"),
            (vec![first("interfaces")], "interfaces:1"),
            (vec![first("policy")], "policy:1"),
            (vec![first("snat")], "snat:1"),
            (vec![first("stoppedrules")], "stoppedrules:1"),
            (vec![("accounting".into(), format!("{}\n", b))], "accounting:1"),
            (vec![("actions".into(), format!("{}\n", b))], "actions:1"),
            (vec![("rules".into(), "INCLUDE rules.inc\n".into()), ("rules.inc".into(), format!("\n{}\n", b))], "rules.inc:2 (included from rules:1)"),
            (vec![("rules".into(), "MyMacro(ACCEPT)\tloc\t$FW\n".into()), ("macro.MyMacro".into(), format!("PARAM\t-\t-\ttcp\t22\n{}\n", b))], "macro.MyMacro:2 (macro MyMacro used at rules:1)"),
        ];
        for (files, at) in tries {
            let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (n.as_str(), t.as_str())).collect();
            let (mut c, _d) = case_ctx_with(case, &files);
            let e = compile_to_script(&mut c).unwrap_err();
            assert_eq!(e.kind(), Some(crate::diag::ErrorKind::Rejected), "{}: {}", at, e);
            assert_eq!(short(&e.to_string()), format!("{}: ?BUILTIN is only allowed in action files", at));
        }
    }

    /// The built-in actions are written for the filter table: `?BUILTIN` in
    /// an inline action used from the mangle or snat file is refused at its
    /// line, even for a known built-in action.
    #[test]
    fn builtin_in_mangle_and_snat_inline_actions_is_unsupported() {
        let case = "v4-two-interfaces";
        let (mut c, _d) = case_ctx_with(case, &[("actions", "MyInline inline,nat\n"), ("action.MyInline", "?BUILTIN Broadcast\n"), ("snat", "MyInline\t-\tNET_IF\n")]);
        let e = compile_to_script(&mut c).unwrap_err();
        assert_eq!(e.kind(), Some(crate::diag::ErrorKind::Unsupported), "{}", e);
        assert_eq!(short(&e.to_string()), "action.MyInline:1 (inline action MyInline used at snat:1): ?BUILTIN in an inline action used from the snat file is not supported yet");
        let (mut c, _d) = case_ctx_with(case, &[("actions", "MyInline inline,mangle\n"), ("action.MyInline", "?BUILTIN Broadcast\n"), ("mangle", "MyInline\t-\t-\n")]);
        c.cfg_mut().opts.capabilities = Some(crate::compiler::cases::root().join("tests/fixtures/capabilities/full.capabilities"));
        let e = compile_to_preview(&mut c).unwrap_err();
        assert_eq!(e.kind(), Some(crate::diag::ErrorKind::Unsupported), "{}", e);
        assert_eq!(short(&e.to_string()), "action.MyInline:1 (inline action MyInline used at mangle:1): ?BUILTIN in an inline action used from the mangle file is not supported yet");
        // the rules file's inline actions and the nat and mangle action
        // bodies still run it (an unknown name shows that it got there)
        let e = case_error(case, &[("actions", "MyAct nat\n"), ("action.MyAct", "?BUILTIN Nosuch\n"), ("snat", "MyAct\t-\tNET_IF\n")]);
        assert!(short(&e).ends_with("Unknown ?BUILTIN action (Nosuch)"), "{}", e);
    }

    /// The DNAT/REDIRECT server port and a DNAT rule's single DPORT are
    /// checked like every other port: no port 0, the common messages.
    #[test]
    fn dnat_and_redirect_ports_use_the_common_validator() {
        let case = "v4-two-interfaces";
        for (rule, msg) in [
            ("DNAT\tnet\tloc:192.168.1.10:0\ttcp\t80\n", "Invalid/Unknown tcp port/service (0)"),
            ("DNAT\tnet\tloc:192.168.1.10:70000\ttcp\t80\n", "Invalid/Unknown tcp port/service (70000)"),
            ("DNAT\tnet\tloc:192.168.1.10:nosuch\ttcp\t80\n", "Invalid/Unknown tcp port/service (nosuch)"),
            ("DNAT\tnet\tloc:192.168.1.10:0-80\ttcp\t80\n", "Invalid/Unknown tcp port/service (0)"),
            ("DNAT\tnet\tloc:192.168.1.10:8080\ttcp\t0\n", "Invalid/Unknown tcp port/service (0)"),
            ("REDIRECT\tloc\t0\ttcp\t80\n", "Invalid/Unknown tcp port/service (0)"),
            ("REDIRECT\tloc\t08\ttcp\t80\n", "Invalid/Unknown tcp port/service (08)"),
        ] {
            let e = case_error(case, &[("rules", rule)]);
            assert_eq!(short(&e), format!("rules:1: {}", msg), "{}", rule);
        }
    }

    /// `?SECTION` belongs to the rules and accounting files and the files
    /// they INCLUDE, not to the macros and actions they use.
    #[test]
    fn section_in_a_macro_or_action_is_refused() {
        let case = "v4-two-interfaces";
        let e = case_error(case, &[("rules", "?SECTION NEW\nMyMacro(ACCEPT)\tloc\t$FW\n"), ("macro.MyMacro", "?SECTION NEW\nPARAM\t-\t-\ttcp\t22\n")]);
        assert_eq!(short(&e), "macro.MyMacro:1 (macro MyMacro used at rules:2): this file does not allow ?SECTION");
        let e = case_error(case, &[("actions", "MyAct\n"), ("action.MyAct", "?SECTION NEW\n"), ("rules", "MyAct\tloc\t$FW\n")]);
        assert_eq!(short(&e), "action.MyAct:1 (action MyAct used at rules:1): this file does not allow ?SECTION");
        // an INCLUDEd file is part of the rules file
        let (mut c, _d) = case_ctx_with(case, &[("rules", "INCLUDE rules.inc\nACCEPT\tloc\t$FW\ttcp\t22\n"), ("rules.inc", "?SECTION NEW\n")]);
        compile_to_preview(&mut c).unwrap();
    }

    /// COR-2: in IPv6, `icmp` is `ipv6-icmp`. A numeric type warns (once per
    /// line, however many rules the line becomes), a type name does not, and
    /// nothing is refused. A CONFIG_PATH without the ipv6 share directory
    /// warns that the IPv4 macros (Ping: `icmp 8`) are used.
    #[test]
    fn ipv6_icmp_numbers_warn() {
        let case = "v6-two-interfaces";
        let conf = std::fs::read_to_string(cases_dir().join(case).join("config/shorewallng6.conf")).unwrap();
        let conf = conf.replace("${SHAREDIR}/shorewallng/ipv6:", "");
        let rules = "Ping(ACCEPT)\tloc\t$FW\nACCEPT\tall\t$FW\ticmp\t8\nACCEPT\tloc\t$FW\ticmp\techo-request\nACCEPT\tloc\t$FW\ticmp\t1/3\nACCEPT\tloc\t$FW\tipv6-icmp\t128\n";
        let (mut c, _d) = case_ctx_with(case, &[("shorewallng6.conf", &conf), ("rules", rules)]);
        let text = compile_to_preview(&mut c).unwrap();
        assert!(text.contains("-A loc-fw -p 58 --icmpv6-type 8 -j ACCEPT -m comment --comment \"Ping\"\n"), "{}", text);
        let warnings: Vec<String> = c.diag.warnings.lines().iter().map(|l| short(l)).collect();
        let p = "PROTO icmp means ipv6-icmp in an IPv6 configuration, so ICMP";
        let share = share_parent().join("shorewallng");
        assert_eq!(
            warnings,
            [
                short(&format!("   WARNING: /c/shorewallng6.conf:73: CONFIG_PATH does not list {0}/ipv6/ before {0}/, so the IPv4 versions of the shipped macros (such as Ping and Trcrt) will be used", share.display())),
                format!("   WARNING: macro.Ping:9 (macro Ping used at rules:1): {} type 8 is interpreted as an ICMPv6 type", p),
                format!("   WARNING: rules:2: {} type 8 is interpreted as an ICMPv6 type", p),
                format!("   WARNING: rules:4: {} type 1/3 is interpreted as an ICMPv6 type", p),
            ]
        );
        // with the ipv6 share directory: no warning at all
        let (mut c, _d) = case_ctx_with(case, &[("rules", "Ping(ACCEPT)\tloc\t$FW\nTrcrt(ACCEPT)\tloc\t$FW\nAllowICMPs\tloc\t$FW\n")]);
        compile_to_preview(&mut c).unwrap();
        assert_eq!(c.diag.warnings.lines(), Vec::<String>::new());
    }

    /// The match builders' warnings raised while the stopped firewall's
    /// rules are built are shown, where they were raised.
    #[test]
    fn script_stage_warnings_are_shown() {
        let (mut c, _d) = case_ctx_with("v4-rules", &[("stoppedrules", "ACCEPT\tLOC_IF:+myset[dst]\t-\ttcp\t22\n")]);
        compile_to_script(&mut c).unwrap();
        let last = c.diag.warnings.lines().last().map(|l| short(l)).unwrap_or_default();
        assert_eq!(last, "   WARNING: stoppedrules:1: The 'dst' ipset flag is used in a src column");
    }

    /// The script stage reads the rule set and leaves it as it is: the
    /// stopped firewall's rules (here with an ipset) go to a builder of
    /// their own, so the chain table and the match builders' state do not
    /// change, and writing the script again from the same rule set gives
    /// the same text.
    #[test]
    fn script_stage_leaves_the_rule_set_alone() {
        let stopped = "ACCEPT\tLOC_IF:+myset\t-\ttcp\t22\n";
        let (mut c, _d) = case_ctx_with("v4-rules", &[("stoppedrules", stopped)]);
        let rs = build_ruleset(&mut c).unwrap();
        let before = preview(&c.cfg, &rs, &c.compiletime).unwrap();
        assert_eq!(rs.ms.ipset_rules, 0);
        let first = crate::script::generate_script(&mut c, &rs).unwrap();
        assert_eq!(preview(&c.cfg, &rs, &c.compiletime).unwrap(), before);
        assert_eq!(rs.ms.ipset_rules, 0);
        let stop = &first[first.find("stop_firewall() {").unwrap()..];
        assert!(stop.contains("-A FORWARD -p 6 --dport 22 -i eth1 -m set --match-set myset src -j ACCEPT"), "{}", stop);
        assert_eq!(crate::script::generate_script(&mut c, &rs).unwrap(), first);
    }

    /// The first message line of dash, bash and busybox ash.
    #[test]
    fn shell_error_lines() {
        let dash = "/dev/stdin: 12: Syntax error: \"}\" unexpected (expecting \"fi\")";
        assert_eq!(parse_shell_error(dash, 2), (Some(12), "Syntax error: \"}\" unexpected (expecting \"fi\")".to_string()));
        let bash = "/dev/stdin: line 7: syntax error near unexpected token `;'";
        assert_eq!(parse_shell_error(bash, 2), (Some(7), "syntax error near unexpected token `;'".to_string()));
        let ash = "/dev/stdin: line 5: syntax error: unterminated quoted string";
        assert_eq!(parse_shell_error(ash, 2), (Some(5), "syntax error: unterminated quoted string".to_string()));
        assert_eq!(parse_shell_error("sh: cannot open /dev/stdin", 2), (None, "sh: cannot open /dev/stdin".to_string()));
        assert_eq!(parse_shell_error("", 2), (None, "exit status 2".to_string()));
    }

    /// The files in `dir`, sorted.
    fn dir_names(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    /// The temporary file is hidden, named after the target, this process
    /// and the attempt, and no longer `tempfile<pid>`; none is left behind.
    #[test]
    fn temporary_file_names() {
        let pid = std::process::id();
        let n = temp_name(std::ffi::OsStr::new("firewall"), 3).into_string().unwrap();
        let parts: Vec<&str> = n.split('.').collect();
        assert_eq!((parts.len(), parts[0], parts[1], parts[2], parts[4]), (5, "", "firewall", pid.to_string().as_str(), "3"), "{}", n);
        assert!(parts[3].parse::<u32>().is_ok(), "{}", n);
        assert!(!n.contains("tempfile"), "{}", n);
        let long = "x".repeat(255);
        assert!(temp_name(std::ffi::OsStr::new(&long), 99).len() < 255);
        // after a write, only the script is in the directory
        let d = tempfile::tempdir().unwrap();
        let mut ctx = case_ctx("v4-one-interface");
        write_script(&mut ctx, &d.path().join("fw"), "#!/bin/sh\n").unwrap();
        assert_eq!(dir_names(d.path()), ["fw"]);
    }

    /// A file or symbolic link already at the temporary name is neither
    /// opened nor followed: the next name is used. The new file is
    /// private from the start.
    #[test]
    fn temporary_file_is_created_exclusively() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "precious\n").unwrap();
        std::os::unix::fs::symlink(&victim, d.path().join(".t.0")).unwrap();
        std::fs::write(d.path().join(".t.1"), "other\n").unwrap();
        let (p, f) = create_temp(d.path(), |n| format!(".t.{}", n).into()).unwrap();
        assert_eq!(p, d.path().join(".t.2"));
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o077, 0);
        fill_temp(f, "new\n").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious\n");
        assert_eq!(std::fs::read_to_string(d.path().join(".t.1")).unwrap(), "other\n");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new\n");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o700);
        // the attempts are bounded
        let e = create_temp(d.path(), |_| ".t.1".into()).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
    }

    /// The final mode is 0700 whatever the umask and the old file's mode.
    #[test]
    fn script_mode_is_0700() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("fw");
        std::fs::write(&out, "#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng 1.0.0 - x\n").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut ctx = case_ctx("v4-one-interface");
        write_script(&mut ctx, &out, "#!/bin/sh\nnew\n").unwrap();
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "#!/bin/sh\nnew\n");
    }

    /// Only an executable file that starts with `#!` and has the compiled
    /// script header in its first five lines is overwritten.
    #[test]
    fn only_compiled_scripts_are_overwritten() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("fw");
        let mut ctx = case_ctx("v4-one-interface");
        let ours = "#!/bin/sh\n#\n# Compiled firewall script generated by shorewallng 1.0.0 - today\n#\n";
        let earlier = "#!/bin/sh\n#\n# Compiled firewall script generated by Shorewallng 0.1.0 - today\n#\n";
        let fifth = "#!/bin/bash\n#\n#\n#\n# Compiled firewall script generated by shorewallng\n";
        let other = crate::config::migration::COMPILED_BY_SHOREWALL;
        for (text, mode, ok) in [
            (ours, 0o700, true),
            (earlier, 0o755, true),
            (fifth, 0o500, true),
            (ours, 0o600, false),
            (other, 0o755, false),
            ("#!/bin/sh\n# Compiled firewall script generated by shorewallngx\n", 0o755, false),
            ("#!/bin/sh\n# Compiled firewall script generated by SHOREWALLNG\n", 0o755, false),
            ("#!/bin/sh\necho hello\n", 0o755, false),
            ("\x7fELF\x02\x01\x01\0\0\0", 0o755, false),
            ("# Compiled firewall script generated by shorewallng\n", 0o755, false),
            ("#!/bin/sh\n#\n#\n#\n#\n# Compiled firewall script generated by shorewallng\n", 0o755, false),
            ("", 0o755, false),
        ] {
            std::fs::write(&out, text).unwrap();
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(mode)).unwrap();
            let r = write_script(&mut ctx, &out, "#!/bin/sh\nnew\n");
            assert_eq!(r.is_ok(), ok, "{:?} {:o}: {:?}", text, mode, r.err());
            if ok {
                assert_eq!(std::fs::read_to_string(&out).unwrap(), "#!/bin/sh\nnew\n");
            } else {
                let e = r.unwrap_err();
                assert_eq!(e.kind(), Some(ErrorKind::File));
                assert!(e.to_string().starts_with(&format!("{} exists and is not a compiled script", out.display())), "{}", e);
                assert_eq!(std::fs::read(&out).unwrap(), text.as_bytes(), "{:?} was changed", text);
            }
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(dir_names(d.path()), ["fw"]);
        }
        // a named pipe with the executable bit is not opened
        std::fs::remove_file(&out).unwrap();
        assert!(std::process::Command::new("mkfifo").args(["-m", "0755"]).arg(&out).status().unwrap().success());
        assert!(write_script(&mut ctx, &out, "#!/bin/sh\n").unwrap_err().to_string().contains("is not a compiled script"));
    }

    /// The nftables back end compiles the same script on a host without
    /// iptables: each case that compiles for it, with its capabilities and
    /// with them as the probe gives them without iptables
    /// (IPTABLES_AVAILABLE None and every iptables capability empty). The
    /// features of its writer go by the nftables capabilities
    /// ([`Capabilities::feature`](crate::config::capabilities::Capabilities::feature)),
    /// and so do the preprocessor's tests of them (`?if __ADDRTYPE` in
    /// Broadcast and Multicast, `?if __CT_TARGET` in the helper macros).
    #[test]
    fn nftables_output_does_not_depend_on_iptables() {
        use crate::config::capabilities::{Cap, CapGroup};
        let d = tempfile::tempdir().unwrap();
        let compile = |name: &str, file: &std::path::Path| -> Result<String> {
            let mut c = case_ctx_nftables(name);
            c.cfg_mut().opts.capabilities = Some(file.to_path_buf());
            let dir = c.cfg.opts.directory.clone().unwrap().display().to_string();
            compile_to_script(&mut c).map(|s| s.replace(&dir, "@CFG@"))
        };
        // the capabilities file with each line changed by `f`
        let write = |name: &str, text: &str, f: &dyn Fn(Cap) -> Option<&'static str>| -> std::path::PathBuf {
            let out: String = text
                .lines()
                .map(|l| match l.split_once('=').and_then(|(n, _)| Cap::ALL.iter().find(|c| c.name() == n)).and_then(|&c| f(c).map(|v| (c, v))) {
                    Some((c, v)) => format!("{}={}\n", c.name(), v),
                    None => format!("{}\n", l),
                })
                .collect();
            let file = d.path().join(name);
            std::fs::write(&file, out).unwrap();
            file
        };
        let without_iptables = |c: Cap| match c {
            Cap::IptablesAvailable => Some("None"),
            c if c.group() == CapGroup::Iptables => Some(""),
            _ => None,
        };
        let mut compared = 0;
        let mut differ = Vec::new();
        for case in super::cases::Case::all(&super::cases::cases_dir()) {
            let file = case.nftables_capabilities_file();
            let Ok(with) = compile(&case.name, &file) else { continue };
            let text = std::fs::read_to_string(&file).unwrap();
            match compile(&case.name, &write(&format!("{}-without", case.name), &text, &without_iptables)) {
                Ok(s) if s == with => {}
                Ok(_) => differ.push(case.name.clone()),
                Err(e) => differ.push(format!("{}: {}", case.name, e)),
            }
            compared += 1;
        }
        assert!(compared > 25, "{}", compared);
        assert!(differ.is_empty(), "{:#?}", differ);
    }

    /// The `compile` and `initdone` user exits are not supported:
    /// a file with entries is an error, one with only comments is not.
    #[test]
    fn compiler_user_exits_are_refused() {
        for f in ["compile", "initdone"] {
            let e = case_error("v4-one-interface", &[(f, "# comment\nprint \"hi\\n\";\n")]);
            assert!(e.contains(&format!("the {} user exit", f)) && e.contains("MIGRATION.md"), "{}", e);
            let (mut c, _d) = case_ctx_with("v4-one-interface", &[(f, "#\n# only comments\n\n")]);
            compile_to_preview(&mut c).unwrap();
        }
    }
}
