// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Phase 1: the configuration layer.

pub mod capabilities;
pub mod probe;
pub mod capdesc;
pub mod columns;
pub mod conf;
pub mod expr;
pub mod params;
pub mod reader;
pub mod shorewallrc;
pub mod vars;

use crate::diag::{Diag, Error, ErrorKind, Location, Result};
use crate::family::Family;
use crate::system::System;
use capabilities::Capabilities;
use conf::{Conf, ValidateEnv};
use indexmap::IndexMap;
use reader::{opt, ConfigPath, Item, ReadEnv, Reader};
use std::path::PathBuf;
use vars::{expand_variables, ActParams, ExpandEnv, Variables};

/// Inputs to [`get_configuration`].
pub struct ConfigInput<'a> {
    pub family: Family,
    pub paths: shorewallrc::Paths,
    /// Directory given on the command line (searched first).
    pub config_dir: Option<PathBuf>,
    /// Text and file name of the capabilities file, if any.
    pub capabilities: Option<(String, String)>,
    /// Starting environment for variable expansion.
    pub env: IndexMap<String, String>,
    pub is_root: bool,
    pub export: bool,
    pub sys: &'a dyn System,
}

/// The result of reading the base configuration.
#[derive(Debug)]
pub struct Configuration {
    pub conf: Conf,
    pub caps: Capabilities,
    pub vars: Variables,
    pub config_path: ConfigPath,
    pub params_used_shell: bool,
    /// Variables set by the params file, in file order.
    pub params: IndexMap<String, String>,
}

/// The `.conf` file as read, before params, capabilities and validation.
#[derive(Debug)]
pub struct ConfFile {
    pub conf: Conf,
    pub vars: Variables,
    pub config_path: ConfigPath,
    /// The file that was read.
    pub file: PathBuf,
}

/// Read the `.conf` file (with CONFIG_PATH applied) but nothing else: no params,
/// no capabilities and no validation. The compiler continues from here; the
/// CLI uses it alone ("CLI mode", plan 5.1).
// Perl: Config.pm::get_configuration (the process_shorewall_conf part)
pub fn read_conf_file(inp: &ConfigInput, diag: &mut Diag) -> Result<ConfFile> {
    let family = inp.family;
    let skip_sys = !inp.is_root;

    let mut config_path = ConfigPath::parse(&inp.paths.default_config_path(), inp.config_dir.as_deref(), skip_sys);
    let mut conf = Conf::new(family);
    let mut vars = Variables::new();
    for (k, v) in &inp.env {
        vars.set(k, v.clone());
    }
    vars.set("CONFDIR", inp.paths.confdir_parent.to_string_lossy().into_owned());
    vars.set("SHAREDIR", inp.paths.sharedir_parent.to_string_lossy().into_owned());
    vars.set("VARDIR", inp.paths.vardir().to_string_lossy().into_owned());
    vars.set("PRODUCT", family.product());
    vars.set("CONFIG_PATH", config_path.to_config_string());

    // the .conf file
    let conf_name = family.conf_name().to_string();
    let file = config_path.find_file(&conf_name);
    if !file.is_file() {
        return Err(Error::config(ErrorKind::File, format!("{} does not exist!", file.display()), None));
    }
    let mut act = ActParams::new();
    let mut rd = Reader::new();
    if !rd.open_path(&file, 1, false, false, 1)? {
        return Err(Error::config(ErrorKind::File, format!("Cannot read {} (Hint: Are you root?)", file.display()), None));
    }
    rd.first_entry(format!("Processing {}...", file.display()));
    loop {
        let item = {
            let snapshot = Conf::new(family);
            let mut env = ReadEnv {
                ex: ExpandEnv { family, vars: &mut vars, act: &mut act, conf: &snapshot, caps: &Capabilities::new() },
                diag,
                sys: inp.sys,
                config_path: &config_path,
            };
            rd.read(&mut env, opt::STRIP_COMMENTS | opt::SUPPRESS_WHITESPACE | opt::CHECK_GUNK)?
        };
        let Some(Item::Line(l)) = item else { break };
        let loc = rd.location().unwrap_or_else(|| Location::new(l.file.clone(), l.number));
        let t = l.text.trim_start();
        let name_len = t.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
        if name_len == 0 || !t.as_bytes()[0].is_ascii_alphabetic() || t.as_bytes().get(name_len) != Some(&b'=') {
            return Err(Error::config(ErrorKind::Syntax, "Unrecognized configuration file entry", Some(loc)));
        }
        let (var, val) = (&t[..name_len], &t[name_len + 1..]);
        let var = match conf.check_option_name(var).map_err(|e| e.locate(Some(&loc)))? {
            Some(v) => v,
            None => {
                diag.warning(Some(&loc), &format!("Unknown configuration option ({}) ignored", var));
                continue;
            }
        };
        let mut val = val.to_string();
        if !(val.len() >= 2 && val.starts_with('\'') && val.ends_with('\'')) {
            let snapshot = conf.clone();
            let mut env = ExpandEnv { family, vars: &mut vars, act: &mut act, conf: &snapshot, caps: &Capabilities::new() };
            val = expand_variables(&val, &mut env, &loc)?;
        }
        if let Some(inner) = val.strip_suffix('"').and_then(|v| v.rfind('"').map(|i| v[i + 1..].to_string())) {
            val = inner;
        }
        conf.set(&var, &val);
        conf.origin.insert(var, format!("{}:{}", l.file, l.number));
    }

    if let Some(cp) = conf.get("CONFIG_PATH").filter(|s| !s.is_empty()) {
        config_path = ConfigPath::parse(cp, inp.config_dir.as_deref(), skip_sys);
        if inp.paths.share_override.is_some() {
            // CONFIG_PATH names `${SHAREDIR}/shorewallng`; point it at the overridden directory.
            let mut from = inp.paths.sharedir_parent.join(shorewallrc::SHARE_NAME).to_string_lossy().into_owned();
            from.push('/');
            let mut to = inp.paths.sharedir().to_string_lossy().into_owned();
            to.push('/');
            // Rewrite the whole prefix, so subdirectories such as `ipv6/` (the
            // IPv6 Macros/Actions overrides) move with it.
            for d in config_path.dirs.iter_mut() {
                let s = d.to_string_lossy().into_owned();
                if let Some(rest) = s.strip_prefix(&from) {
                    *d = PathBuf::from(format!("{}{}", to, rest));
                }
            }
        }
        vars.set("CONFIG_PATH", config_path.to_config_string());
    }

    Ok(ConfFile { conf, vars, config_path, file })
}

/// Read shorewallng.conf, params and the capabilities, and validate the options.
// Perl: Config.pm::get_configuration
pub fn get_configuration(inp: &ConfigInput, diag: &mut Diag) -> Result<Configuration> {
    let family = inp.family;
    let ConfFile { mut conf, mut vars, config_path, .. } = read_conf_file(inp, diag)?;

    // params
    let mut params_used_shell = false;
    let mut params = IndexMap::new();
    let pfile = config_path.find_file("params");
    if pfile.is_file() {
        let text = std::fs::read_to_string(&pfile).map_err(|e| Error::io(pfile.display().to_string(), e))?;
        let mut base = IndexMap::new();
        for (k, v) in &inp.env {
            base.insert(k.clone(), v.clone());
        }
        let mut exports = IndexMap::new();
        for k in ["CONFDIR", "SHAREDIR", "VARDIR", "PRODUCT", "CONFIG_PATH"] {
            exports.insert(k.to_string(), vars.get(k).unwrap_or("").to_string());
        }
        let p = params::get_params(&text, &pfile.display().to_string(), &base, &exports, &conf, inp.sys)?;
        params_used_shell = p.used_shell;
        for (k, v) in p.vars {
            vars.set(&k, v.clone());
            params.insert(k, v);
        }
    }

    // capabilities
    let mut caps = match &inp.capabilities {
        Some((text, name)) => {
            let mut w = Vec::new();
            let c = Capabilities::parse(text, name, &mut w)?;
            for m in w {
                diag.warning(None, &m);
            }
            c
        }
        None => {
            // Perl: determine_capabilities (no capabilities file)
            let prog = |opt: &str, dflt: &str| -> String {
                let v = conf.get(opt).unwrap_or("").to_string();
                if !v.is_empty() {
                    v
                } else {
                    inp.sys.which(dflt).map(|p| p.display().to_string()).unwrap_or_default()
                }
            };
            let (iopt, iprog) = if family == Family::Ipv6 { ("IP6TABLES", "ip6tables") } else { ("IPTABLES", "iptables") };
            let iptables = prog(iopt, iprog);
            if iptables.is_empty() {
                return Err(Error::config(ErrorKind::File, format!("Can't find {} executable (and no capabilities file was given)", iprog), None));
            }
            diag.progress2("Determining capabilities...");
            let e = probe::ProbeEnv { family, iptables, ipset: conf.get("IPSET").unwrap_or("").to_string(), tc: prog("TC", "tc"), ip: prog("IP", "ip"), arptables: conf.get("ARPTABLES").unwrap_or("").to_string(), sys: inp.sys };
            probe::determine_capabilities(&e)?
        }
    };

    let cp = config_path.clone();
    let find = move |n: &str| {
        let f = cp.find_file(n);
        f.is_file().then_some(f)
    };
    let mut venv = ValidateEnv { caps: &mut caps, diag, export: inp.export, find_file: &find, version: crate::VERSION };
    conf.validate(&mut venv)?;

    Ok(Configuration { conf, caps, vars, config_path, params_used_shell, params })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    fn cases() -> Vec<std::path::PathBuf> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cases");
        let mut v: Vec<_> = std::fs::read_dir(root).unwrap().map(|e| e.unwrap().path()).filter(|p| p.join("config").is_dir()).collect();
        v.sort();
        v
    }

    #[test]
    fn every_sample_configuration_loads() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for case in cases() {
            let name = case.file_name().unwrap().to_string_lossy().into_owned();
            let family = if name.starts_with("v6") { Family::Ipv6 } else { Family::Ipv4 };
            let toml = std::fs::read_to_string(case.join("case.toml")).unwrap_or_default();
            let named = toml.lines().find_map(|l| l.trim().strip_prefix("capabilities = \"").and_then(|r| r.strip_suffix('"')).map(|n| format!("{}.capabilities", n)));
            let fixture = root.join("tests/fixtures/capabilities").join(named.unwrap_or_else(|| if family == Family::Ipv6 { "ipv6.capabilities".into() } else { "ipv4.capabilities".into() }));
            let sys = FakeSystem::new();
            let mut paths = shorewallrc::Paths::defaults(family);
            paths.sharedir_parent = crate::compiler::tests_support::share_parent();
            let inp = ConfigInput {
                family,
                paths,
                config_dir: Some(case.join("config")),
                capabilities: Some((std::fs::read_to_string(&fixture).unwrap(), fixture.display().to_string())),
                env: IndexMap::new(),
                is_root: false,
                export: false,
                sys: &sys,
            };
            let mut diag = Diag::buffered(1);
            let c = get_configuration(&inp, &mut diag).unwrap_or_else(|e| panic!("{}: {}", name, e));
            assert!(!c.conf.str("LOG_LEVEL").is_empty(), "{}", name);
            if name.ends_with("-opt0") {
                assert_eq!(c.conf.str("OPTIMIZE"), "0", "{}", name);
            }
        }
    }

    #[test]
    fn missing_conf_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::new();
        let mut paths = shorewallrc::Paths::defaults(Family::Ipv4);
        paths.confdir_parent = d.path().to_path_buf();
        paths.sharedir_parent = d.path().to_path_buf();
        let inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env: IndexMap::new(), is_root: false, export: false, sys: &sys };
        let e = get_configuration(&inp, &mut Diag::buffered(1)).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::File));
    }

    #[test]
    fn dropped_option_in_conf_is_reported_with_location() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("shorewallng.conf"), "# c\nLEGACY_RESTART=Yes\n").unwrap();
        let sys = FakeSystem::new();
        let mut paths = shorewallrc::Paths::defaults(Family::Ipv4);
        paths.confdir_parent = d.path().to_path_buf();
        paths.sharedir_parent = d.path().to_path_buf();
        let inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env: IndexMap::new(), is_root: false, export: false, sys: &sys };
        let e = get_configuration(&inp, &mut Diag::buffered(1)).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        assert_eq!(e.location().map(|l| l.line), Some(2));
    }
}
