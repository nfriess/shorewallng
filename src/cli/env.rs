// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The CLI's view of the installation and configuration:
//! product names, paths, VARDIR (with the `vardir` file), the host name, and
//! the subset of shorewallng.conf the CLI itself uses, read in "CLI mode"
//! (no params, no capability probing, no compiler validation).

use super::{CliError, Globals};
use crate::config::conf::Opt;
use crate::config::shorewallrc::{self, Paths};
pub use crate::config::values::{Automake, Backend};
use crate::config::values::{self, is_executable, DynamicBlacklist};
use crate::config::{read_conf_file, ConfigInput};
use crate::diag::{Diag, Warning};
use crate::family::Family;
use crate::system::System;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Display name of the product (the shell's `g_product`).
pub fn display_product(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "Shorewallng",
        Family::Ipv6 => "Shorewallng6",
    }
}

/// The host name, from gethostname(2) only (the shell CLI runs `hostname`,
/// then `uname -n`, then uses `localhost`). Empty if the call fails.
pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid for buf.len() bytes; gethostname NUL-terminates
    // unless the name is truncated, which the take_while below handles.
    let r = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if r != 0 {
        return String::new();
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Parse the text of a `vardir` file: shell assignments, of which `VARDIR`
/// counts. `$NAME`/`${NAME}` expand from `vars` and earlier assignments.
/// Returns the VARDIR it sets, if any (an empty value counts as unset, as with
/// the shell's `${VARDIR:=...}`).
// Perl/shell: lib.cli shorewall_cli (`. ${g_confdir}/vardir`)
pub fn parse_vardir_file(text: &str, file: &str, vars: &BTreeMap<String, String>) -> Result<Option<String>, CliError> {
    let mut vars = vars.clone();
    let mut vardir = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let bad = || CliError::fatal(format!("{}:{}: unrecognized line in the vardir file (only NAME=value assignments are allowed)", file, i + 1));
        let (name, value) = line.split_once('=').ok_or_else(bad)?;
        if name.is_empty() || !name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(bad());
        }
        // a trailing comment, then one level of quotes
        let value = match value.find(" #") {
            Some(p) if !value.starts_with('\'') && !value.starts_with('"') => value[..p].trim_end(),
            _ => value.trim_end(),
        };
        let value = if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
            value[1..value.len() - 1].to_string()
        } else {
            let v = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') { &value[1..value.len() - 1] } else { value };
            shorewallrc::expand_rc_vars(v, &vars).map_err(|m| CliError::fatal(format!("{}:{}: {}", file, i + 1, m)))?
        };
        if name == "VARDIR" {
            vardir = Some(value.clone()).filter(|v| !v.is_empty());
        }
        vars.insert(name.to_string(), value);
    }
    Ok(vardir)
}

/// Where VARDIR came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VardirSource {
    /// The compiled-in default, `<VARLIB>/<product>`.
    Default,
    /// `$CONFDIR/<product>/vardir`.
    VardirFile,
    /// `VARLIB=` or `VARDIR=` in the `--rc` file.
    Rc,
}

/// Installation and product facts for one run of the CLI.
#[derive(Debug, Clone)]
pub struct CliEnv {
    pub family: Family,
    pub paths: Paths,
    /// The `--rc` file, if given.
    pub rc_file: Option<PathBuf>,
    /// Product configuration directory (`g_confdir`), `<CONFDIR>/<product>`.
    pub confdir: PathBuf,
    /// `-c <directory>` (`g_shorewalldir`).
    pub shorewalldir: Option<PathBuf>,
    pub vardir: PathBuf,
    pub vardir_source: VardirSource,
    pub hostname: String,
}

impl CliEnv {
    /// Resolve the paths and VARDIR: the compiled-in default, then `--rc`
    /// (when it sets VARLIB or VARDIR), then the `vardir` file in the product
    /// configuration directory, which wins as in the shell CLI (it is sourced
    /// after the shorewallrc file).
    pub fn new(family: Family, g: &Globals) -> Result<CliEnv, CliError> {
        let paths = shorewallrc::resolve_paths(family, g.rc.as_deref(), None, g.share_dir.as_deref())?;
        let confdir = paths.confdir();
        let mut vardir = paths.vardir();
        let mut source = VardirSource::Default;
        if g.rc.is_some() && (paths.extra.get("VARLIB").is_some_and(|v| !v.is_empty()) || paths.extra.get("VARDIR").is_some_and(|v| !v.is_empty())) {
            source = VardirSource::Rc;
        }
        let vfile = confdir.join("vardir");
        if vfile.is_file() {
            let text = std::fs::read_to_string(&vfile).map_err(|e| CliError::fatal(format!("Cannot read {}: {}", vfile.display(), e)))?;
            let mut vars = BTreeMap::new();
            vars.insert("PRODUCT".to_string(), family.product().to_string());
            vars.insert("CONFDIR".to_string(), paths.confdir_parent.display().to_string());
            vars.insert("SHAREDIR".to_string(), paths.sharedir_parent.display().to_string());
            vars.insert("VARLIB".to_string(), paths.varlib.display().to_string());
            vars.insert("VARDIR".to_string(), vardir.display().to_string());
            if let Some(v) = parse_vardir_file(&text, &vfile.display().to_string(), &vars)? {
                vardir = PathBuf::from(v);
                source = VardirSource::VardirFile;
            }
        }
        Ok(CliEnv { family, paths, rc_file: g.rc.clone(), confdir, shorewalldir: g.shorewalldir.clone(), vardir, vardir_source: source, hostname: hostname() })
    }

    pub fn product(&self) -> &'static str {
        self.family.product()
    }

    /// `g_product`.
    pub fn display_product(&self) -> &'static str {
        display_product(self.family)
    }

    /// `$VARDIR/firewall` (`g_firewall`).
    pub fn firewall(&self) -> PathBuf {
        self.vardir.join("firewall")
    }

    /// The configuration directory in use: `-c <directory>` or the product's.
    pub fn config_dir(&self) -> &Path {
        self.shorewalldir.as_deref().unwrap_or(&self.confdir)
    }
}

/// The shorewallng.conf options the CLI uses, typed, checked as
/// std_get_config does, except that a value the compiler also reads is
/// parsed by the compiler's rules ([`crate::config::values`]). Where the
/// CLI treats a value differently from the compiler (an invalid
/// SAVE_ARPTABLES, checks made only as root or only by some commands), the
/// field says so in its type.
#[derive(Debug, Clone)]
pub struct CliConf {
    /// CONFIG_PATH as directories (with `-c <directory>` first).
    pub config_path: Vec<PathBuf>,
    /// The file that was read.
    pub file: PathBuf,
    /// Effective verbosity (-1..2) after -q/-v.
    pub verbosity: i32,
    pub automake: Automake,
    pub restorefile: String,
    pub lockfile: PathBuf,
    /// MUTEX_TIMEOUT in seconds; 0 (written `00`) takes no lock.
    pub mutex_timeout: i64,
    /// SHOREWALL_SHELL (default /bin/sh).
    pub shell: String,
    /// IPTABLES or IP6TABLES, resolved (root only, as in the shell); empty
    /// when there is none, for `show capabilities`
    /// ([`get_config_without_iptables`]) and with BACKEND=nftables.
    pub iptables: String,
    pub ip: String,
    pub tc: String,
    /// IPSET resolved; empty for the default.
    pub ipset: String,
    /// ARPTABLES and NFACCT as written (resolved by the commands that use
    /// them).
    pub arptables: String,
    pub nfacct: String,
    /// PATH from the conf file (used when the generated script runs).
    pub path: Option<String>,
    /// LOGFORMAT as written (empty for the default).
    pub logformat: String,
    /// The pager when stdout is a terminal and -p was not given: the
    /// program, then its arguments ([`resolve_pager`]).
    pub pager: Option<Vec<String>>,
    /// MANGLE_ENABLED / WORKAROUNDS as booleans.
    pub mangle_enabled: bool,
    pub workarounds: bool,
    /// TC_ENABLED is a yes/no value and No: `dump` shows no traffic control.
    pub tc_disabled: bool,
    /// SAVE_ARPTABLES and SAVE_IPSETS for `save` (empty: No; SAVE_IPSETS
    /// also `ipv4` and `ipv6`: No); `Err` with the text if invalid, which
    /// `save` reports as a warning.
    pub save_arptables: Result<bool, String>,
    pub save_ipsets: Result<bool, String>,
    /// DYNAMIC_BLACKLIST, read by the compiler's parser
    /// ([`values::dynamic_blacklist`]; empty is the chain form); `Err` with
    /// the text if invalid, an error only in the commands that use it.
    pub dynamic_blacklist: Result<DynamicBlacklist, String>,
    /// BACKEND (an invalid value is an error for every command).
    pub backend: Backend,
    /// The warnings given for the settings that BACKEND ignores
    /// ([`crate::backend::ignored_options`]).
    pub backend_warnings: Vec<Warning>,
    /// NFT as written (empty: `nft` from PATH).
    pub nft: String,
    /// The address family of the command.
    pub family: Family,
}

/// Resolve a program setting the way std_get_config does: a path must be
/// executable, a bare name is looked up in PATH.
fn resolve_program(option: &str, value: &str, sys: &dyn System) -> Result<String, CliError> {
    values::resolve_program(option, value, sys).map_err(CliError::fatal)
}

/// A yes/no value for the CLI: empty is `default`, `Err` with the text if
/// it is not yes or no (any case).
fn yes_no_or(v: &str, default: bool) -> Result<bool, String> {
    if v.is_empty() {
        Ok(default)
    } else {
        values::yes_no(v).ok_or_else(|| v.to_string())
    }
}

/// DYNAMIC_BLACKLIST as the CLI keeps it: the compiler's parse (the empty
/// value is the chain form), or the text if it is invalid.
pub fn read_dynamic_blacklist(v: &str, family: Family) -> Result<DynamicBlacklist, String> {
    match values::dynamic_blacklist(v, family) {
        Ok(d) => Ok(d.unwrap_or(DynamicBlacklist::Chain)),
        Err(_) => Err(v.to_string()),
    }
}

/// Read the configuration in CLI mode and check the options the CLI uses.
/// `compiling`: the command compiles the configuration (start, restart,
/// reload, try, safe-*), so a removed option is an error, as for the
/// compiler; the other commands show it as a warning and go on. As root,
/// an iptables program must exist unless BACKEND=nftables.
// Perl/shell: lib.cli-std std_get_config
pub fn get_config(env: &CliEnv, g: &Globals, sys: &dyn System, compiling: bool) -> Result<CliConf, CliError> {
    read_config(env, g, sys, compiling, true)
}

/// [`get_config`] for `show capabilities`, which also works as root
/// without an iptables program: IPTABLES or IP6TABLES is then empty, and
/// the probe reports the iptables capabilities as not available.
pub fn get_config_without_iptables(env: &CliEnv, g: &Globals, sys: &dyn System) -> Result<CliConf, CliError> {
    read_config(env, g, sys, false, false)
}

fn read_config(env: &CliEnv, g: &Globals, sys: &dyn System, compiling: bool, need_iptables: bool) -> Result<CliConf, CliError> {
    let family = env.family;
    let is_root = sys.euid() == 0;
    if let Some(d) = &env.shorewalldir {
        // with -c the file must be in that directory
        let f = d.join(family.conf_name());
        if !f.is_file() {
            return Err(CliError::fatal(format!("{} does not exist!", f.display())));
        }
    }
    let inp = ConfigInput {
        family,
        paths: env.paths.clone(),
        config_dir: env.shorewalldir.clone(),
        capabilities: None,
        env: sys.environment().into_iter().collect(),
        // the CLI reads the product's configuration directory as any user
        is_root: true,
        compiling,
        sys,
        probe_sys: None,
    };
    let mut diag = Diag::new(-1);
    let cf = read_conf_file(&inp, &mut diag).map_err(CliError::from)?;
    for w in &cf.skipped {
        eprintln!("{}", w);
    }
    let config_path = cf.config_path.dirs.clone();
    let raw = cf.conf;
    let backend = values::backend(raw.text(Opt::Backend)).ok_or_else(|| CliError::fatal(format!("Invalid BACKEND setting ({}): use iptables or nftables", raw.text(Opt::Backend))))?;
    let backend_warnings = crate::backend::ignored_options(&raw);
    for w in &backend_warnings {
        eprintln!("{}", w);
    }
    // only the options marked CLI in the option table
    let get = |o: Opt| -> String {
        debug_assert!(o.cli(), "{} is not marked CLI in the option table", o);
        raw.text(o).to_string()
    };

    // verbosity
    // only the CLI reads VERBOSITY, so it keeps the shell's forms
    let base: i32 = match get(Opt::Verbosity).as_str() {
        "" => 2,
        v => values::cli_verbosity(v).ok_or_else(|| CliError::fatal(format!("Invalid VERBOSITY setting ({})", v)))?,
    };
    let verbosity = g.use_verbosity.unwrap_or(base + g.verbose_offset).clamp(-1, 2);

    let restorefile = match get(Opt::Restorefile) {
        r if r.is_empty() => "restore".to_string(),
        r => r,
    };
    // the nftables back end needs no iptables program
    let need_iptables = need_iptables && backend == Backend::Iptables;
    // with BACKEND=nftables, the settings of the iptables programs are
    // ignored (a warning above): the programs come from PATH
    let get_program = |o: Opt| {
        debug_assert!(o.cli(), "{} is not marked CLI in the option table", o);
        crate::backend::used_setting(&raw, o).to_string()
    };
    let root = if is_root { root_settings(env, sys, &get_program, &restorefile, need_iptables)? } else { RootSettings::default() };

    let mut shell = get(Opt::ShorewallShell);
    if shell.is_empty() {
        shell = "/bin/sh".into();
    } else if !is_executable(Path::new(&shell)) {
        eprintln!("   WARNING: The program specified in SHOREWALL_SHELL does not exist or is not executable; falling back to /bin/sh");
        shell = "/bin/sh".into();
    }
    let ip = match get(Opt::Ip).as_str() {
        "" => "ip".to_string(),
        v => resolve_program(Opt::Ip.name(), v, sys)?,
    };

    let mangle_enabled = yes_no_or(&get(Opt::MangleEnabled), false).map_err(|v| CliError::fatal(format!("Invalid MANGLE_ENABLED setting ({})", v)))?;
    let automake = get(Opt::Automake);
    let automake = values::automake(&automake).ok_or_else(|| CliError::fatal(format!("Invalid AUTOMAKE setting ({})", automake)))?;
    let workarounds = yes_no_or(&get(Opt::Workarounds), false).map_err(|v| CliError::fatal(format!("Invalid setting ({}) for WORKAROUNDS", v)))?;
    let mutex_timeout = match get(Opt::MutexTimeout).as_str() {
        "" => values::DEFAULT_MUTEX_TIMEOUT,
        v => values::mutex_timeout(v).ok_or_else(|| CliError::fatal(format!("Invalid MUTEX_TIMEOUT ({})", v)))?,
    };
    let mutex_timeout = i64::try_from(mutex_timeout).unwrap_or(i64::MAX);
    let lockfile = match get(Opt::Lockfile).as_str() {
        "" => env.vardir.join("lock"),
        v => PathBuf::from(v),
    };
    let path = Some(get(Opt::Path)).filter(|p| !p.is_empty());

    let pager = resolve_pager(g.nopager, sys.stdout_is_terminal(), sys.env("PAGER").as_deref(), sys)?;

    let save_ipsets = match get(Opt::SaveIpsets).as_str() {
        "ipv4" | "ipv6" => Ok(false),
        v => yes_no_or(v, false),
    };

    Ok(CliConf {
        config_path,
        file: cf.file,
        verbosity,
        automake,
        restorefile,
        lockfile,
        mutex_timeout,
        shell,
        iptables: root.iptables,
        ip,
        tc: root.tc,
        ipset: root.ipset,
        arptables: get_program(Opt::Arptables),
        nfacct: get(Opt::Nfacct),
        path,
        logformat: get(Opt::Logformat),
        pager,
        mangle_enabled,
        workarounds,
        tc_disabled: values::yes_no(&get(Opt::TcEnabled)) == Some(false),
        save_arptables: yes_no_or(&get(Opt::SaveArptables), false),
        save_ipsets,
        dynamic_blacklist: read_dynamic_blacklist(&get(Opt::DynamicBlacklist), family),
        backend,
        backend_warnings,
        nft: get(Opt::Nft),
        family,
    })
}

/// The settings `get_config` reads only as root (as std_get_config does):
/// the programs and RESTOREFILE.
struct RootSettings {
    iptables: String,
    ipset: String,
    tc: String,
}

impl Default for RootSettings {
    fn default() -> RootSettings {
        RootSettings { iptables: String::new(), ipset: String::new(), tc: "tc".to_string() }
    }
}

// Perl/shell: lib.cli-std std_get_config (the root part)
fn root_settings(env: &CliEnv, sys: &dyn System, get: &dyn Fn(Opt) -> String, restorefile: &str, need_iptables: bool) -> Result<RootSettings, CliError> {
    let family = env.family;
    let (opt, tool) = if family == Family::Ipv4 { (Opt::Iptables, "iptables") } else { (Opt::Ip6tables, "ip6tables") };
    let v = get(opt);
    let iptables = if !v.is_empty() {
        if !is_executable(Path::new(&v)) {
            return Err(CliError::fatal(format!("The program specified in {} does not exist or is not executable", opt)));
        }
        v
    } else {
        match sys.which(tool) {
            Some(p) => p.display().to_string(),
            None if !need_iptables => String::new(),
            None => return Err(CliError::fatal(format!("Can't find {} executable", tool))),
        }
    };
    let ipset = match get(Opt::Ipset).as_str() {
        // old configuration files had this as the default
        "" | "ipset" => String::new(),
        v => resolve_program(Opt::Ipset.name(), v, sys)?,
    };
    let tc = match get(Opt::Tc).as_str() {
        "" => "tc".into(),
        v => resolve_program(Opt::Tc.name(), v, sys)?,
    };
    validate_restorefile(restorefile, Opt::Restorefile.name()).map_err(CliError::fatal)?;
    Ok(RootSettings { iptables, ipset, tc })
}

/// The pager (`g_pager`): the PAGER environment variable, split on white
/// space into the program and its arguments (`PAGER="less -R"`), only when
/// it is set, standard output is a terminal and `-p` was not given;
/// otherwise none. An absolute program name must exist and be executable; a
/// bare name is looked up in PATH.
pub fn resolve_pager(nopager: bool, tty: bool, pager: Option<&str>, sys: &dyn System) -> Result<Option<Vec<String>>, CliError> {
    if nopager || !tty {
        return Ok(None);
    }
    let mut words = pager.unwrap_or("").split_whitespace().map(str::to_string);
    let Some(p) = words.next() else { return Ok(None) };
    let program = if p.starts_with('/') {
        if !sys.exists(Path::new(&p)) {
            return Err(CliError::fatal(format!("PAGER {} does not exist", p)));
        }
        if Path::new(&p).exists() && !is_executable(Path::new(&p)) {
            return Err(CliError::fatal(format!("PAGER {} is not executable", p)));
        }
        p
    } else {
        sys.which(&p).map(|x| x.display().to_string()).ok_or_else(|| CliError::fatal(format!("PAGER {} not found", p)))?
    };
    Ok(Some(std::iter::once(program).chain(words).collect()))
}

/// RESTOREFILE (or a file name argument) must be a simple, unreserved name.
/// Returns the message; the caller decides whether it is a failure (the
/// setting) or a usage error (the argument).
// Perl/shell: lib.cli validate_restorefile
pub fn validate_restorefile(name: &str, label: &str) -> Result<(), String> {
    if name.contains('/') {
        return Err(format!("{} must specify a simple file name: {}", label, name));
    }
    if name != ".safe" && name != ".try" && (name.starts_with('.') || name == "NONE") {
        return Err(format!("Reserved File Name: {}", name));
    }
    Ok(())
}

/// Is the file or directory of `m` owned by the user this process runs as
/// and not writable by group or others? The VARDIR check below applies
/// only when the CLI runs as root, so that user is root (the unit tests
/// run the CLI as a fake root over files of the user who runs them, and
/// `unshare -r` shows that user's files as root's).
fn owned_and_private(m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid never fails and has no preconditions.
    m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0
}

/// VARDIR, when the CLI runs as root: root runs the compiled script from
/// it, so it must be a directory owned by root that group and others
/// cannot write; otherwise an error names it and the fix. With `create`,
/// a missing VARDIR is made first, with mode 0700 (and so are its missing
/// parents). Nothing is checked for another user.
pub fn check_vardir(vardir: &Path, sys: &dyn System, create: bool) -> Result<(), CliError> {
    use std::os::unix::fs::DirBuilderExt;
    if sys.euid() != 0 {
        if create {
            std::fs::create_dir_all(vardir).map_err(|e| CliError::fatal(format!("Can't create {}: {}", vardir.display(), e)))?;
        }
        return Ok(());
    }
    if create && !vardir.exists() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(vardir).map_err(|e| CliError::fatal(format!("Can't create {}: {}", vardir.display(), e)))?;
    }
    match std::fs::metadata(vardir) {
        Ok(m) if m.is_dir() && owned_and_private(&m) => Ok(()),
        Ok(m) if !m.is_dir() => Err(CliError::fatal(format!("VARDIR ({}) is not a directory", vardir.display()))),
        Ok(_) => Err(CliError::fatal(format!(
            "VARDIR ({0}) must be owned by root and not writable by group or others: root runs the compiled firewall script from it. Fix it with: chown root {0} && chmod go-w {0}",
            vardir.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::fatal(format!("Can't read {}: {}", vardir.display(), e))),
    }
}

/// The warnings about the configuration directory `dir`, when the CLI runs
/// as root: root runs its `params` file and its user exits, so the
/// directory and the files in it should not be writable by others. One
/// warning for each that is; none when the CLI runs as another user. The
/// owner, group write and read access are not checked. A symbolic link in
/// the directory is judged by what it points to (a dangling one is
/// skipped).
pub fn config_dir_warnings(dir: &Path, sys: &dyn System) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    if sys.euid() != 0 {
        return Vec::new();
    }
    let mut paths = vec![dir.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(dir) {
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        paths.extend(files);
    }
    paths
        .into_iter()
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.mode() & 0o002 != 0))
        .map(|p| format!("{0} is writable by others; root runs the configuration's params file and user exits (chmod o-w {0})", p.display()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    /// As root: a missing VARDIR is made with mode 0700; one that group or
    /// others can write, or a file, is refused; as another user nothing is
    /// made or checked here.
    #[test]
    fn vardir_checks() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let mut root = FakeSystem::new();
        root.uid = 0;
        let var = d.path().join("var/lib/shorewallng");
        check_vardir(&var, &root, false).unwrap();
        assert!(!var.exists());
        check_vardir(&var, &root, true).unwrap();
        assert_eq!(std::fs::metadata(&var).unwrap().permissions().mode() & 0o777, 0o700);
        let mode = |m: u32| std::fs::set_permissions(&var, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o755);
        check_vardir(&var, &root, false).unwrap();
        for m in [0o775, 0o757, 0o777] {
            mode(m);
            let e = check_vardir(&var, &root, true).unwrap_err();
            assert_eq!(e.msg, format!("VARDIR ({0}) must be owned by root and not writable by group or others: root runs the compiled firewall script from it. Fix it with: chown root {0} && chmod go-w {0}", var.display()));
        }
        let mut user = FakeSystem::new();
        user.uid = 1000;
        check_vardir(&var, &user, false).unwrap();
        let file = d.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(check_vardir(&file, &root, false).unwrap_err().msg, format!("VARDIR ({}) is not a directory", file.display()));
    }

    /// As root: a warning for the configuration directory and for each file
    /// in it that others can write, and for a file that a symbolic link in
    /// it points to; none for group write or read access, and none as
    /// another user.
    #[test]
    fn config_dir_checks() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("cfg");
        let cfg = cfg.as_path();
        std::fs::create_dir(cfg).unwrap();
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        for f in ["params", "rules"] {
            std::fs::write(cfg.join(f), "").unwrap();
            mode(&cfg.join(f), 0o600);
        }
        mode(cfg, 0o700);
        let mut root = FakeSystem::new();
        root.uid = 0;
        assert!(config_dir_warnings(cfg, &root).is_empty());
        // readable by everyone, writable by group: no warning
        mode(cfg, 0o775);
        mode(&cfg.join("params"), 0o664);
        mode(&cfg.join("rules"), 0o644);
        // another owner (a link to a file of the real root's, which the
        // test does not run as): no warning
        std::os::unix::fs::symlink("/etc/passwd", cfg.join("passwd")).unwrap();
        assert!(config_dir_warnings(cfg, &root).is_empty(), "{:?}", config_dir_warnings(cfg, &root));
        std::fs::remove_file(cfg.join("passwd")).unwrap();
        // writable by others: one warning each
        mode(cfg, 0o777);
        mode(&cfg.join("params"), 0o666);
        let w = config_dir_warnings(cfg, &root);
        assert_eq!(w, vec![
            format!("{0} is writable by others; root runs the configuration's params file and user exits (chmod o-w {0})", cfg.display()),
            format!("{0} is writable by others; root runs the configuration's params file and user exits (chmod o-w {0})", cfg.join("params").display()),
        ]);
        mode(cfg, 0o757);
        mode(&cfg.join("params"), 0o646);
        assert_eq!(config_dir_warnings(cfg, &root).len(), 2);
        // a symbolic link is judged by its target; a dangling one is skipped
        mode(cfg, 0o755);
        mode(&cfg.join("params"), 0o644);
        let outside = d.path().join("outside");
        std::fs::write(&outside, "").unwrap();
        mode(&outside, 0o644);
        std::os::unix::fs::symlink(&outside, cfg.join("start")).unwrap();
        std::os::unix::fs::symlink(d.path().join("missing"), cfg.join("stop")).unwrap();
        assert!(config_dir_warnings(cfg, &root).is_empty(), "{:?}", config_dir_warnings(cfg, &root));
        mode(&outside, 0o666);
        let w = config_dir_warnings(cfg, &root);
        assert_eq!(w.len(), 1, "{:?}", w);
        assert!(w[0].starts_with(&format!("{} is writable by others", cfg.join("start").display())), "{:?}", w);
        let mut user = FakeSystem::new();
        user.uid = 1000;
        assert!(config_dir_warnings(cfg, &user).is_empty());
    }

    fn vars() -> BTreeMap<String, String> {
        let mut v = BTreeMap::new();
        v.insert("PRODUCT".to_string(), "shorewallng".to_string());
        v.insert("VARLIB".to_string(), "/var/lib".to_string());
        v
    }

    #[test]
    fn vardir_file_forms() {
        assert_eq!(parse_vardir_file("VARDIR=/tmp/state/shorewallng\n", "f", &vars()).unwrap(), Some("/tmp/state/shorewallng".into()));
        assert_eq!(parse_vardir_file("# c\n\nVARDIR=\"/x/y\"\n", "f", &vars()).unwrap(), Some("/x/y".into()));
        assert_eq!(parse_vardir_file("VARDIR=${VARLIB}/$PRODUCT # comment\n", "f", &vars()).unwrap(), Some("/var/lib/shorewallng".into()));
        assert_eq!(parse_vardir_file("BASE=/tmp\nexport VARDIR=$BASE/s\n", "f", &vars()).unwrap(), Some("/tmp/s".into()));
        assert_eq!(parse_vardir_file("VARDIR='/a/$b'\n", "f", &vars()).unwrap(), Some("/a/$b".into()));
        assert_eq!(parse_vardir_file("VARDIR=\n", "f", &vars()).unwrap(), None);
        assert_eq!(parse_vardir_file("OTHER=1\n", "f", &vars()).unwrap(), None);
        let e = parse_vardir_file("x\n[ -d /tmp ] && VARDIR=/tmp\n", "f", &vars()).unwrap_err();
        assert!(e.msg.contains("f:1"), "{}", e.msg);
    }

    #[test]
    fn hostname_is_the_kernel_name() {
        let h = hostname();
        assert!(!h.is_empty());
        let uts = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        if !uts.is_empty() {
            assert_eq!(h, uts.trim());
        }
    }

    #[test]
    fn restorefile_names() {
        assert!(validate_restorefile("restore", "RESTOREFILE").is_ok());
        assert!(validate_restorefile(".safe", "RESTOREFILE").is_ok());
        assert!(validate_restorefile("a/b", "RESTOREFILE").unwrap_err().contains("simple file name"));
        assert!(validate_restorefile(".x", "RESTOREFILE").unwrap_err().contains("Reserved"));
        assert!(validate_restorefile("NONE", "RESTOREFILE").is_err());
    }

    fn setup(conf: &str) -> (tempfile::TempDir, CliEnv, Globals) {
        let d = tempfile::tempdir().unwrap();
        let etc = d.path().join("etc/shorewallng");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::write(etc.join("shorewallng.conf"), conf).unwrap();
        let rc = d.path().join("rc");
        std::fs::write(&rc, format!("CONFDIR={}/etc\nSHAREDIR={}/share\n", d.path().display(), d.path().display())).unwrap();
        let g = Globals { rc: Some(rc), ..Globals::default() };
        let env = CliEnv::new(Family::Ipv4, &g).unwrap();
        (d, env, g)
    }

    #[test]
    fn vardir_resolution() {
        let (d, env, g) = setup("");
        assert_eq!(env.vardir_source, VardirSource::Default);
        assert_eq!(env.vardir, PathBuf::from(crate::config::shorewallrc::DEFAULT_VARLIB).join("shorewallng"));
        std::fs::write(d.path().join("etc/shorewallng/vardir"), "VARDIR=/tmp/state/shorewallng\n").unwrap();
        let env = CliEnv::new(Family::Ipv4, &g).unwrap();
        assert_eq!(env.vardir, PathBuf::from("/tmp/state/shorewallng"));
        assert_eq!(env.vardir_source, VardirSource::VardirFile);
        assert_eq!(env.firewall(), PathBuf::from("/tmp/state/shorewallng/firewall"));
        // the vardir file wins over VARLIB in --rc (as in the shell)
        let rc = g.rc.clone().unwrap();
        let mut text = std::fs::read_to_string(&rc).unwrap();
        text.push_str("VARLIB=/v\n");
        std::fs::write(&rc, text).unwrap();
        let env = CliEnv::new(Family::Ipv4, &g).unwrap();
        assert_eq!(env.vardir, PathBuf::from("/tmp/state/shorewallng"));
        assert_eq!(env.vardir_source, VardirSource::VardirFile);
        // without the vardir file, --rc counts
        std::fs::remove_file(d.path().join("etc/shorewallng/vardir")).unwrap();
        let env = CliEnv::new(Family::Ipv4, &g).unwrap();
        assert_eq!(env.vardir, PathBuf::from("/v/shorewallng"));
        assert_eq!(env.vardir_source, VardirSource::Rc);
        // the file sees the --rc VARDIR
        std::fs::write(d.path().join("etc/shorewallng/vardir"), "VARDIR=${VARDIR}/sub\n").unwrap();
        let env = CliEnv::new(Family::Ipv4, &g).unwrap();
        assert_eq!(env.vardir, PathBuf::from("/v/shorewallng/sub"));
    }

    #[test]
    fn conf_subset_defaults() {
        // a comment only: an empty file cannot be read, as in Shorewall
        let (_d, env, g) = setup("# defaults\n");
        let mut sys = FakeSystem::new();
        sys.uid = 1000;
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!(c.verbosity, 2);
        assert_eq!(c.mutex_timeout, 60);
        assert_eq!(c.lockfile, env.vardir.join("lock"));
        assert_eq!(c.restorefile, "restore");
        assert_eq!(c.shell, "/bin/sh");
        assert_eq!(c.automake, Automake::No);
        assert_eq!(c.pager, None);
        assert!(c.save_arptables == Ok(false) && c.save_ipsets == Ok(false) && !c.tc_disabled);
        assert_eq!(c.dynamic_blacklist, Ok(DynamicBlacklist::Chain));
    }

    #[test]
    fn conf_subset_values_and_errors() {
        let (_d, env, mut g) = setup("VERBOSITY=0\nMUTEX_TIMEOUT=5\nLOCKFILE=/run/x.lock\nAUTOMAKE=12\nBACKEND=iptables\nIPTABLES=/bin/true\n");
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        g.verbose_offset = 1;
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!(c.verbosity, 1);
        assert_eq!(c.mutex_timeout, 5);
        assert_eq!(c.lockfile, PathBuf::from("/run/x.lock"));
        assert_eq!(c.automake, Automake::Depth(12));
        assert_eq!(c.iptables, "/bin/true");
        g.use_verbosity = Some(-1);
        assert_eq!(get_config(&env, &g, &sys, false).unwrap().verbosity, -1);
        // nothing guards a start
        assert_eq!(get_config(&env, &g, &sys, true).unwrap().verbosity, -1);
        for (conf, msg) in [
            ("VERBOSITY=3\n", "Invalid VERBOSITY"),
            ("AUTOMAKE=maybe\n", "Invalid AUTOMAKE"),
            ("MANGLE_ENABLED=1\n", "Invalid MANGLE_ENABLED"),
            ("WORKAROUNDS=x\n", "WORKAROUNDS"),
            ("MUTEX_TIMEOUT=x\n", "MUTEX_TIMEOUT"),
            ("IPTABLES=/no/such\n", "IPTABLES"),
            ("RESTOREFILE=a/b\n", "simple file name"),
        ] {
            let conf = if conf.starts_with("IPTABLES") { format!("BACKEND=iptables\n{}", conf) } else { format!("BACKEND=iptables\nIPTABLES=/bin/true\n{}", conf) };
            let (_d, env, g) = setup(&conf);
            let e = get_config(&env, &g, &sys, false).unwrap_err();
            // an invalid setting is a failure
            assert_eq!(e.status(), 1, "{}", conf);
            assert!(e.msg.contains(msg), "{}: {}", conf, e.msg);
        }
    }

    /// Does the compiler (`Conf::validate`) accept `option=value`? A
    /// rejection must name the option and the value.
    fn compiler_accepts(option: &str, value: &str) -> bool {
        use crate::config::capabilities::Capabilities;
        use crate::config::conf::ValidateEnv;
        let caps_text = include_str!("../../tests/fixtures/capabilities/ipv4.capabilities");
        let mut caps = Capabilities::parse(caps_text, "caps", &mut Vec::new()).unwrap();
        use crate::config::conf::{Conf, RawConf};
        let mut c = RawConf::new(Family::Ipv4);
        c.set(Opt::from_name(option).unwrap(), value);
        // TC_ENABLED=Internal (the IPv4 default) and FORWARD_CLEAR_MARK
        // need MANGLE_ENABLED
        if option == "MANGLE_ENABLED" {
            c.set(Opt::TcEnabled, "No");
            c.set(Opt::ForwardClearMark, "No");
        }
        let mut diag = Diag::buffered(1);
        let ff = |_: &str| None;
        let mut venv = ValidateEnv { caps: &mut caps, diag: &mut diag, find_file: &ff, version: crate::VERSION };
        match Conf::validate(&c, &mut venv) {
            Ok(_) => true,
            Err(e) => {
                let m = e.to_string();
                assert!(m.contains(option) && m.to_lowercase().contains(&format!("({})", value.to_lowercase())), "{}={}: {}", option, value, m);
                false
            }
        }
    }

    /// Does the CLI (`get_config`, as root, for a command that starts the
    /// firewall) accept `option=value`? A rejection must name the option and
    /// the value.
    fn cli_accepts(option: &str, value: &str) -> bool {
        let (_d, env, g) = setup(&format!("IPTABLES=/bin/true\n{}={}\n", option, value));
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        match get_config(&env, &g, &sys, true) {
            Ok(_) => true,
            Err(e) => {
                assert!(e.msg.contains(option) && e.msg.contains(value), "{}={}: {}", option, value, e.msg);
                false
            }
        }
    }

    /// The values both the compiler and the CLI read, fed to both front
    /// ends. Columns: option, value, accepted (by both, with the compiler's
    /// rules), and whether the CLI accepted it when it had its own, narrower
    /// shell forms (kept as the record of what changed).
    #[rustfmt::skip]
    const SHARED_VALUES: &[(&str, &str, bool, bool)] = &[
        ("MANGLE_ENABLED", "Yes", true, true),
        ("MANGLE_ENABLED", "YES", true, true),
        ("MANGLE_ENABLED", "yEs", true, false),
        ("MANGLE_ENABLED", "no", true, true),
        ("MANGLE_ENABLED", "nO", true, false),
        ("MANGLE_ENABLED", "1", false, false),
        ("WORKAROUNDS", "Yes", true, true),
        ("WORKAROUNDS", "YES", true, false),
        ("WORKAROUNDS", "No", true, true),
        ("WORKAROUNDS", "NO", true, false),
        ("WORKAROUNDS", "x", false, false),
        ("AUTOMAKE", "Yes", true, true),
        ("AUTOMAKE", "YES", true, false),
        ("AUTOMAKE", "no", true, true),
        ("AUTOMAKE", "NO", true, false),
        ("AUTOMAKE", "recursive", true, true),
        ("AUTOMAKE", "Recursive", true, true),
        ("AUTOMAKE", "RECURSIVE", false, false),
        ("AUTOMAKE", "0", false, false),
        ("AUTOMAKE", "00", false, false),
        ("AUTOMAKE", "05", false, false),
        ("AUTOMAKE", "1", true, true),
        ("AUTOMAKE", "12", true, true),
        ("AUTOMAKE", "99", true, true),
        ("AUTOMAKE", "100", false, false),
        ("AUTOMAKE", "-1", false, false),
        ("AUTOMAKE", "maybe", false, false),
        ("MUTEX_TIMEOUT", "60", true, true),
        ("MUTEX_TIMEOUT", "1", true, true),
        ("MUTEX_TIMEOUT", "00", true, true),
        ("MUTEX_TIMEOUT", "0", false, true),
        ("MUTEX_TIMEOUT", "-1", false, true),
        ("MUTEX_TIMEOUT", "+5", false, true),
        ("MUTEX_TIMEOUT", "0x10", false, false),
        ("MUTEX_TIMEOUT", "x", false, false),
        ("MUTEX_TIMEOUT", "99999999999999999999", true, false),
    ];

    #[test]
    fn front_ends_agree_on_shared_values() {
        let mut changed = 0;
        for &(option, value, accepted, cli_before) in SHARED_VALUES {
            assert_eq!(compiler_accepts(option, value), accepted, "compiler: {}={}", option, value);
            assert_eq!(cli_accepts(option, value), accepted, "CLI: {}={}", option, value);
            changed += usize::from(accepted != cli_before);
        }
        // 10 rows changed for the CLI: 7 forms it now accepts, and
        // MUTEX_TIMEOUT 0, -1 and +5, which it now rejects
        assert_eq!(changed, 10);
    }

    /// BACKEND: both front ends accept the same words, and the CLI keeps the
    /// back end and NFT.
    #[test]
    fn backend_and_nft() {
        for (v, ok) in [("", true), ("iptables", true), ("nftables", true), ("NFTABLES", false), ("Iptables", false), ("nft", false), ("iptables-legacy", false)] {
            assert_eq!(compiler_accepts("BACKEND", v), ok, "compiler: BACKEND={}", v);
            if !v.is_empty() {
                assert_eq!(cli_accepts("BACKEND", v), ok, "CLI: BACKEND={}", v);
            }
        }
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        // nftables without a setting; IPTABLES is ignored with it
        let (_d, env, g) = setup("IPTABLES=/bin/true\n");
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!((c.backend, c.nft.as_str(), c.iptables.as_str()), (Backend::Nftables, "", ""));
        let (_d, env, g) = setup("IPTABLES=/bin/true\nBACKEND=iptables\n");
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!((c.backend, c.nft.as_str(), c.iptables.as_str()), (Backend::Iptables, "", "/bin/true"));
        let (_d, env, g) = setup("IPTABLES=/bin/true\nBACKEND=nftables\nNFT=/usr/sbin/nft\n");
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!((c.backend, c.nft.as_str()), (Backend::Nftables, "/usr/sbin/nft"));
        // BACKEND=nftables ignores the settings of the iptables programs
        let (_d, env, g) = setup("IPTABLES=/no/such\nIPSET=/no/such\nARPTABLES=/no/such\nBACKEND=nftables\n");
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!((c.iptables.as_str(), c.ipset.as_str(), c.arptables.as_str()), ("", "", ""));
        assert_eq!(c.backend_warnings.iter().map(|w| w.message.as_str()).collect::<Vec<_>>(), ["IPTABLES is not used with BACKEND=nftables; the setting is ignored", "ARPTABLES is not used with BACKEND=nftables; the setting is ignored", "IPSET is not used with BACKEND=nftables; the setting is ignored"]);
        // an invalid value is an error for the commands that do not compile too
        let (_d, env, g) = setup("IPTABLES=/bin/true\nBACKEND=nft\n");
        assert_eq!(get_config(&env, &g, &sys, false).unwrap_err().msg, "Invalid BACKEND setting (nft): use iptables or nftables");
    }

    /// What the CLI makes of the forms it newly accepts.
    #[test]
    fn shared_values_mean_the_same() {
        let conf = "IPTABLES=/bin/true\nMANGLE_ENABLED=YES\nWORKAROUNDS=NO\nAUTOMAKE=recursive\nMUTEX_TIMEOUT=99999999999999999999\n";
        let (_d, env, g) = setup(conf);
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        let c = get_config(&env, &g, &sys, true).unwrap();
        assert!(c.mangle_enabled);
        assert!(!c.workarounds);
        assert_eq!(c.automake, Automake::Recursive);
        assert_eq!(c.mutex_timeout, i64::MAX);
        for (v, a) in [("YES", Automake::Depth(1)), ("nO", Automake::No), ("7", Automake::Depth(7))] {
            let (_d, env, g) = setup(&format!("IPTABLES=/bin/true\nAUTOMAKE={}\n", v));
            assert_eq!(get_config(&env, &g, &sys, false).unwrap().automake, a, "{}", v);
        }
        // `00` is accepted by the compiler and takes no lock
        let (_d, env, g) = setup("IPTABLES=/bin/true\nMUTEX_TIMEOUT=00\n");
        assert_eq!(get_config(&env, &g, &sys, false).unwrap().mutex_timeout, 0);
        // VERBOSITY, read only by the CLI, keeps the shell's forms
        for v in ["0x1", "01"] {
            let (_d, env, g) = setup(&format!("VERBOSITY={}\n", v));
            assert!(get_config(&env, &g, &sys, false).unwrap_err().msg.contains("Invalid VERBOSITY"), "{}", v);
        }
    }

    /// The CLI reads DYNAMIC_BLACKLIST with the compiler's parser: it
    /// accepts a setting when the compiler does (its log level aside, which
    /// needs the capabilities), and finds the same set.
    #[test]
    fn dynamic_blacklist_is_read_as_the_compiler_reads_it() {
        use crate::config::capabilities::Capabilities;
        use crate::config::conf::{Conf, RawConf, ValidateEnv};
        let caps_text = include_str!("../../tests/fixtures/capabilities/full.capabilities");
        for v in ["", "Yes", "nO", "ipset", "ipset-only,log::info", "ipset,timeout=60:blk", "ipset:blk,log", "ipset:", "ipset,log,log", "bogus", "ipset,bogus", "ipset:1x", "ipset:a:info:t:x", "ipset,timeout="] {
            let mut caps = Capabilities::parse(caps_text, "caps", &mut Vec::new()).unwrap();
            let mut raw = RawConf::new(Family::Ipv4);
            raw.set(Opt::DynamicBlacklist, v);
            let mut diag = Diag::buffered(1);
            let ff = |_: &str| None;
            let mut venv = ValidateEnv { caps: &mut caps, diag: &mut diag, find_file: &ff, version: crate::VERSION };
            let compiled = Conf::validate(&raw, &mut venv).map(|c| c.globals.dbl_ipset_name.clone());
            let cli = read_dynamic_blacklist(v, Family::Ipv4);
            assert_eq!(compiled.is_ok(), cli.is_ok(), "{}", v);
            if let (Ok(set), Ok(DynamicBlacklist::Ipset(d))) = (&compiled, &cli) {
                assert_eq!(set, &d.set, "{}", v);
            }
        }
    }

    /// A removed option (each of them) is an error for the commands that
    /// compile, with the message of the compiler; the others read the rest
    /// of the file.
    #[test]
    fn removed_options_fail_compiling_commands_only() {
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        for r in crate::config::conf::REMOVED_OPTIONS {
            let (_d, env, g) = setup(&format!("IPTABLES=/bin/true\n{}=x\nVERBOSITY=1\n", r.name));
            let e = get_config(&env, &g, &sys, true).unwrap_err();
            assert_eq!(e.status(), 1, "{}", r.name);
            assert!(e.msg.ends_with(&format!("shorewallng.conf:2: {}", r.message(Family::Ipv4))), "{}", e.msg);
            assert_eq!(get_config(&env, &g, &sys, false).unwrap().verbosity, 1, "{}", r.name);
        }
    }

    #[test]
    fn missing_conf_and_c_directory() {
        let (d, env, g) = setup("");
        let mut g2 = g.clone();
        g2.shorewalldir = Some(d.path().join("other"));
        let env2 = CliEnv::new(Family::Ipv4, &g2).unwrap();
        let mut sys = FakeSystem::new();
        sys.uid = 1000;
        let e = get_config(&env2, &g2, &sys, false).unwrap_err();
        assert!(e.msg.contains("does not exist"), "{}", e.msg);
        std::fs::remove_file(env.confdir.join("shorewallng.conf")).unwrap();
        assert!(get_config(&env, &g, &sys, false).is_err());
    }
}
