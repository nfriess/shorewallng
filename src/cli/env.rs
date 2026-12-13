// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The CLI's view of the installation and configuration (plan 5.1, 5.4):
//! product names, paths, VARDIR (with the `vardir` file), the host name, and
//! the subset of shorewallng.conf the CLI itself uses, read in "CLI mode"
//! (no params, no capability probing, no compiler validation).

use super::{CliError, Globals};
use crate::config::conf::Conf;
use crate::config::shorewallrc::{self, Paths};
use crate::config::{read_conf_file, ConfigInput};
use crate::diag::Diag;
use crate::family::Family;
use crate::system::System;
use indexmap::IndexMap;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Display name of the product (the shell's `g_product`).
pub fn display_product(family: Family) -> &'static str {
    match family {
        Family::Ipv4 => "Shorewallng",
        Family::Ipv6 => "Shorewallng6",
    }
}

/// The host name, from gethostname(2) only (plan S5).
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

/// AUTOMAKE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Automake {
    No,
    /// `Yes` (= 1) or a depth limit 1-99.
    Depth(u32),
    Recursive,
}

/// The shorewallng.conf options the CLI uses, checked as std_get_config does.
#[derive(Debug, Clone)]
pub struct CliConf {
    pub conf: Conf,
    /// CONFIG_PATH as directories (with `-c <directory>` first).
    pub config_path: Vec<PathBuf>,
    /// The file that was read.
    pub file: PathBuf,
    /// Effective verbosity (-1..2) after -q/-v.
    pub verbosity: i32,
    /// STARTUP_ENABLED as Yes/No (`None` if unset or not a yes/no value).
    pub startup_enabled: Option<bool>,
    /// STARTUP_ENABLED as written; several commands only test that it is
    /// not empty, as the shell does (`[ -n "$STARTUP_ENABLED" ]`).
    pub startup_enabled_raw: String,
    pub automake: Automake,
    pub restorefile: String,
    pub lockfile: PathBuf,
    pub mutex_timeout: i64,
    /// SHOREWALL_SHELL (default /bin/sh).
    pub shell: String,
    /// IPTABLES or IP6TABLES, resolved (root only, as in the shell).
    pub iptables: String,
    pub ip: String,
    pub tc: String,
    /// IPSET resolved; empty for the default.
    pub ipset: String,
    /// PATH from the conf file (used when the generated script runs).
    pub path: Option<String>,
    /// STARTUP_LOG and LOG_VERBOSITY (-1 when there is no startup log).
    pub startup_log: String,
    pub log_verbosity: i32,
    /// The pager command when stdout is a terminal and -p was not given.
    pub pager: Option<String>,
    /// MANGLE_ENABLED / WORKAROUNDS as booleans.
    pub mangle_enabled: bool,
    pub workarounds: bool,
}

fn yes_no(v: &str) -> Option<bool> {
    match v {
        "Yes" | "yes" | "YES" => Some(true),
        "No" | "no" | "NO" => Some(false),
        _ => None,
    }
}

/// Resolve a program setting the way std_get_config does: a path must be
/// executable, a bare name is looked up in PATH.
fn resolve_program(option: &str, value: &str, sys: &dyn System) -> Result<String, CliError> {
    if value.contains('/') {
        if !is_executable(Path::new(value)) {
            return Err(CliError::fatal(format!("The program specified in {} ({}) does not exist or is not executable", option, value)));
        }
        Ok(value.to_string())
    } else {
        sys.which(value).map(|p| p.display().to_string()).ok_or_else(|| CliError::fatal(format!("Can't find {} executable", value)))
    }
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// Read the configuration in CLI mode and check the options the CLI uses.
/// `starting`: the command starts the firewall, so STARTUP_ENABLED=No is an
/// error (exit status 6).
// Perl/shell: lib.cli-std std_get_config
pub fn get_config(env: &CliEnv, g: &Globals, sys: &dyn System, starting: bool) -> Result<CliConf, CliError> {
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
        env: IndexMap::new(),
        // the CLI reads the product's configuration directory as any user
        is_root: true,
        export: false,
        sys,
    };
    let mut diag = Diag::new(-1);
    let cf = read_conf_file(&inp, &mut diag).map_err(CliError::from)?;
    let config_path = cf.config_path.dirs.clone();
    let conf = cf.conf;
    let get = |n: &str| conf.get(n).unwrap_or("").to_string();

    // verbosity
    let base: i32 = match get("VERBOSITY").as_str() {
        "" => 2,
        v @ ("-1" | "0" | "1" | "2") => v.parse().unwrap_or(2),
        v => return Err(CliError::fatal(format!("Invalid VERBOSITY setting ({})", v))),
    };
    let verbosity = g.use_verbosity.unwrap_or(base + g.verbose_offset).clamp(-1, 2);

    let mut iptables = String::new();
    let mut ipset = String::new();
    let mut tc = "tc".to_string();
    let mut startup_log = String::new();
    let mut log_verbosity = -1;
    let restorefile = match get("RESTOREFILE") {
        r if r.is_empty() => "restore".to_string(),
        r => r,
    };
    let startup_enabled_raw = get("STARTUP_ENABLED");
    let startup_enabled = yes_no(&startup_enabled_raw);
    if is_root {
        let (opt, tool) = if family == Family::Ipv4 { ("IPTABLES", "iptables") } else { ("IP6TABLES", "ip6tables") };
        let v = get(opt);
        iptables = if !v.is_empty() {
            if !is_executable(Path::new(&v)) {
                return Err(CliError::fatal(format!("The program specified in {} does not exist or is not executable", opt)));
            }
            v
        } else {
            sys.which(tool).map(|p| p.display().to_string()).ok_or_else(|| CliError::fatal(format!("Can't find {} executable", tool)))?
        };
        ipset = match get("IPSET").as_str() {
            // old configuration files had this as the default
            "" | "ipset" => String::new(),
            v => resolve_program("IPSET", v, sys)?,
        };
        tc = match get("TC").as_str() {
            "" => "tc".into(),
            v => resolve_program("TC", v, sys)?,
        };
        validate_restorefile(&restorefile, "RESTOREFILE")?;
        // validated only by the commands that start the firewall
        // (std_get_config's second argument)
        if starting {
            match yes_no(&startup_enabled_raw) {
                Some(false) => {
                    return Err(CliError::not_configured(format!(
                        "{} startup is disabled. To enable startup, set STARTUP_ENABLED=Yes in {}",
                        env.display_product(),
                        env.confdir.join(family.conf_name()).display()
                    )))
                }
                None if !startup_enabled_raw.is_empty() => return Err(CliError::not_configured(format!("Invalid Value for STARTUP_ENABLED: {}", startup_enabled_raw))),
                _ => {}
            }
        }
        startup_log = get("STARTUP_LOG");
        if !startup_log.is_empty() {
            log_verbosity = match get("LOG_VERBOSITY").as_str() {
                "" => 2,
                v @ ("-1" | "0" | "1" | "2") => v.parse().unwrap_or(2),
                v => return Err(CliError::fatal(format!("Invalid LOG_VERBOSITY ({})", v))),
            };
        }
    }

    let mut shell = get("SHOREWALL_SHELL");
    if shell.is_empty() {
        shell = "/bin/sh".into();
    } else if !is_executable(Path::new(&shell)) {
        eprintln!("   WARNING: The program specified in SHOREWALL_SHELL does not exist or is not executable; falling back to /bin/sh");
        shell = "/bin/sh".into();
    }
    let ip = match get("IP").as_str() {
        "" => "ip".to_string(),
        v => resolve_program("IP", v, sys)?,
    };

    let mangle_enabled = match get("MANGLE_ENABLED").as_str() {
        "" => false,
        v => yes_no(v).ok_or_else(|| CliError::fatal(format!("Invalid MANGLE_ENABLED setting ({})", v)))?,
    };
    let automake = match get("AUTOMAKE").as_str() {
        "" | "No" | "no" => Automake::No,
        "Yes" | "yes" => Automake::Depth(1),
        "Recursive" | "recursive" => Automake::Recursive,
        v if (1..=2).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_digit()) && !v.starts_with('0') => Automake::Depth(v.parse().unwrap_or(1)),
        v => return Err(CliError::fatal(format!("Invalid AUTOMAKE setting ({})", v))),
    };
    let workarounds = match get("WORKAROUNDS").as_str() {
        "" => false,
        "Yes" | "yes" => true,
        "No" | "no" => false,
        v => return Err(CliError::fatal(format!("Invalid setting ({}) for WORKAROUNDS", v))),
    };
    let mutex_timeout = match get("MUTEX_TIMEOUT").as_str() {
        "" => 60,
        v => v.parse::<i64>().map_err(|_| CliError::fatal(format!("Invalid MUTEX_TIMEOUT ({})", v)))?,
    };
    let lockfile = match get("LOCKFILE").as_str() {
        "" => env.vardir.join("lock"),
        v => PathBuf::from(v),
    };
    let path = Some(get("PATH")).filter(|p| !p.is_empty());

    // PAGER, or DEFAULT_PAGER from the rc file
    let pager = resolve_pager(g.nopager, sys.stdout_is_terminal(), &get("PAGER"), env.paths.extra.get("DEFAULT_PAGER").map(String::as_str).unwrap_or(""), sys)?;

    Ok(CliConf {
        conf,
        config_path,
        file: cf.file,
        verbosity,
        startup_enabled,
        startup_enabled_raw,
        automake,
        restorefile,
        lockfile,
        mutex_timeout,
        shell,
        iptables,
        ip,
        tc,
        ipset,
        path,
        startup_log,
        log_verbosity,
        pager,
        mangle_enabled,
        workarounds,
    })
}

/// The pager (`g_pager`): PAGER, else DEFAULT_PAGER from the rc file, only
/// when standard output is a terminal and `-p` was not given. An absolute
/// name must exist; a bare name is looked up in PATH; either must be
/// executable.
// Perl/shell: lib.cli-std std_get_config (the PAGER block)
pub fn resolve_pager(nopager: bool, tty: bool, pager: &str, default_pager: &str, sys: &dyn System) -> Result<Option<String>, CliError> {
    if nopager || !tty {
        return Ok(None);
    }
    let p = if pager.is_empty() { default_pager } else { pager };
    if p.is_empty() {
        return Ok(None);
    }
    let resolved = if p.starts_with('/') {
        if !sys.exists(Path::new(p)) {
            return Err(CliError::fatal(format!("PAGER {} does not exist", p)));
        }
        if Path::new(p).exists() && !is_executable(Path::new(p)) {
            return Err(CliError::fatal(format!("PAGER {} is not executable", p)));
        }
        p.to_string()
    } else {
        sys.which(p).map(|x| x.display().to_string()).ok_or_else(|| CliError::fatal(format!("PAGER {} not found", p)))?
    };
    Ok(Some(resolved))
}

/// RESTOREFILE (or a file name argument) must be a simple, unreserved name.
// Perl/shell: lib.cli validate_restorefile
pub fn validate_restorefile(name: &str, label: &str) -> Result<(), CliError> {
    if name.contains('/') {
        return Err(CliError::fatal(format!("{} must specify a simple file name: {}", label, name)));
    }
    if name != ".safe" && name != ".try" && (name.starts_with('.') || name == "NONE") {
        return Err(CliError::fatal(format!("Reserved File Name: {}", name)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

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
        assert!(validate_restorefile("a/b", "RESTOREFILE").unwrap_err().msg.contains("simple file name"));
        assert!(validate_restorefile(".x", "RESTOREFILE").unwrap_err().msg.contains("Reserved"));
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
        let (_d, env, g) = setup("STARTUP_ENABLED=No\n");
        let mut sys = FakeSystem::new();
        sys.uid = 1000;
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!(c.verbosity, 2);
        assert_eq!(c.mutex_timeout, 60);
        assert_eq!(c.lockfile, env.vardir.join("lock"));
        assert_eq!(c.restorefile, "restore");
        assert_eq!(c.shell, "/bin/sh");
        assert_eq!(c.automake, Automake::No);
        assert_eq!(c.log_verbosity, -1);
        // STARTUP_ENABLED is only checked when starting
        assert_eq!(c.startup_enabled, Some(false));
        assert_eq!(c.startup_enabled_raw, "No");
    }

    #[test]
    fn conf_subset_values_and_errors() {
        let (_d, env, mut g) = setup("VERBOSITY=0\nMUTEX_TIMEOUT=5\nLOCKFILE=/run/x.lock\nAUTOMAKE=12\nSTARTUP_ENABLED=No\nIPTABLES=/bin/true\nSTARTUP_LOG=/var/log/sw\n");
        let mut sys = FakeSystem::new();
        sys.uid = 0;
        g.verbose_offset = 1;
        let c = get_config(&env, &g, &sys, false).unwrap();
        assert_eq!(c.verbosity, 1);
        assert_eq!(c.mutex_timeout, 5);
        assert_eq!(c.lockfile, PathBuf::from("/run/x.lock"));
        assert_eq!(c.automake, Automake::Depth(12));
        assert_eq!(c.startup_enabled, Some(false));
        assert_eq!(c.iptables, "/bin/true");
        assert_eq!(c.log_verbosity, 2);
        g.use_verbosity = Some(-1);
        assert_eq!(get_config(&env, &g, &sys, false).unwrap().verbosity, -1);
        // starting with STARTUP_ENABLED=No: "not configured", exit status 6
        let e = get_config(&env, &g, &sys, true).unwrap_err();
        assert_eq!(e.status, 6);
        for (conf, msg) in [
            ("VERBOSITY=3\n", "Invalid VERBOSITY"),
            ("AUTOMAKE=maybe\n", "Invalid AUTOMAKE"),
            ("MANGLE_ENABLED=1\n", "Invalid MANGLE_ENABLED"),
            ("WORKAROUNDS=x\n", "WORKAROUNDS"),
            ("MUTEX_TIMEOUT=x\n", "MUTEX_TIMEOUT"),
            ("IPTABLES=/no/such\n", "IPTABLES"),
            ("RESTOREFILE=a/b\n", "simple file name"),
        ] {
            let conf = if conf.starts_with("IPTABLES") { conf.to_string() } else { format!("IPTABLES=/bin/true\n{}", conf) };
            let (_d, env, g) = setup(&conf);
            let e = get_config(&env, &g, &sys, false).unwrap_err();
            assert_eq!(e.status, 2, "{}", conf);
            assert!(e.msg.contains(msg), "{}: {}", conf, e.msg);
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
