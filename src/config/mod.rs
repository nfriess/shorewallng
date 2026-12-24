// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The configuration layer: the file reader and preprocessor, variables,
//! `shorewallng.conf` and its options, `params`, the capabilities, and the
//! installation paths. [`get_configuration`] reads the base configuration,
//! from which `compiler::load_configuration` builds the Config stage
//! ([`Config`]); the CLI reads only the `.conf` file ([`read_conf_file`]).

pub mod capabilities;
pub mod probe;
pub mod nftprobe;
pub mod capdesc;
pub mod columns;
pub mod conf;
pub mod environment;
pub mod optdesc;
pub mod expr;
pub mod params;
pub mod reader;
pub mod install_paths;
pub mod migration;
pub mod values;
pub mod vars;

use crate::diag::{Diag, Error, ErrorKind, Location, Result, Warning};
use crate::family::Family;
use crate::options::Options;
use crate::system::{System, XtablesWait};
use capabilities::{Cap, Capabilities};
use conf::{Conf, Opt, RawConf, ValidateEnv};
use indexmap::IndexMap;
use reader::{ConfigPath, ReadEnv, ReadOpts, Reader};
use std::borrow::Cow;
use std::path::PathBuf;
use std::rc::Rc;
use values::Backend;
use vars::{expand_variables, ActParams, ExpandEnv, Variables};

/// Inputs to [`get_configuration`].
pub struct ConfigInput<'a> {
    pub family: Family,
    pub paths: install_paths::Paths,
    /// Directory given on the command line (searched first).
    pub config_dir: Option<PathBuf>,
    /// Text and file name of the capabilities file, if any.
    pub capabilities: Option<(String, String)>,
    /// The process environment (the starting point of variable
    /// expansion, below the built-in variables and params).
    pub env: IndexMap<String, String>,
    pub is_root: bool,
    /// The command compiles: a removed option or a name that is not an
    /// option in the `.conf` file is an error. Otherwise (the CLI reading
    /// its own settings) it is a warning.
    pub compiling: bool,
    pub sys: &'a dyn System,
    /// The system on which a capability that the capabilities file does not
    /// list is probed when it is needed (as root). None: such a capability
    /// is absent.
    pub probe_sys: Option<Rc<dyn System>>,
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

/// The Config stage: everything the compiler knows before it reads the
/// zones. It is read once (`compiler::load_configuration`) and is then
/// read-only; later stages receive `&Config`.
#[derive(Debug)]
pub struct Config {
    pub family: Family,
    pub opts: Options,
    /// Installation paths in effect.
    pub paths: install_paths::Paths,
    /// Validated shorewallng.conf: the options and the values computed from them.
    pub conf: Conf,
    pub caps: Capabilities,
    pub config_path: ConfigPath,
    /// The variables known after shorewallng.conf and params. Each read
    /// starts from them; what `?SET` changes is the reader's own state.
    pub vars: Variables,
    /// Variables set by the params file (exported into the script).
    pub params: IndexMap<String, String>,
}

impl Config {
    /// The options alone, before anything is read: the defaults of every
    /// other part.
    pub fn new(opts: Options) -> Config {
        let family = opts.family;
        Config {
            family,
            opts,
            paths: install_paths::Paths::defaults(family),
            conf: Conf::new(family),
            caps: Capabilities::new(),
            config_path: ConfigPath::default(),
            vars: Variables::new(),
            params: IndexMap::new(),
        }
    }
}

/// The `.conf` file as read, before params, capabilities and validation.
#[derive(Debug)]
pub struct ConfFile {
    pub conf: RawConf,
    pub vars: Variables,
    pub config_path: ConfigPath,
    /// The file that was read.
    pub file: PathBuf,
    /// The settings of removed options and of names that are not options,
    /// when they are warnings ([`ConfigInput::compiling`] is false), in
    /// file order.
    pub skipped: Vec<Warning>,
}

/// How a value in the `.conf` file is written (the text after `NAME=`, with
/// comments and trailing white space already removed).
#[derive(Debug, PartialEq, Eq)]
enum ConfValue<'a> {
    /// No white space and no quotes; variables are expanded.
    Bare(&'a str),
    /// `"..."`: variables are expanded. `\"` stands for `"`, the only escape;
    /// any other backslash is kept.
    Double(String),
    /// `'...'`: taken as written; may contain `"`.
    Single(&'a str),
}

impl<'a> ConfValue<'a> {
    /// `None` for any other form: white space or a quote in a bare value,
    /// a quote that is not closed, text after the closing quote.
    fn parse(text: &'a str) -> Option<ConfValue<'a>> {
        if let Some(rest) = text.strip_prefix('\'') {
            let (inner, after) = rest.split_once('\'')?;
            return after.is_empty().then_some(ConfValue::Single(inner));
        }
        if let Some(rest) = text.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = rest.char_indices();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' if rest[i + 1..].starts_with('"') => {
                        out.push('"');
                        chars.next();
                    }
                    '"' => return rest[i + 1..].is_empty().then_some(ConfValue::Double(out)),
                    _ => out.push(c),
                }
            }
            return None;
        }
        if text.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
            return None;
        }
        Some(ConfValue::Bare(text))
    }
}

/// Read the `.conf` file (with CONFIG_PATH applied) but nothing else: no params,
/// no capabilities and no validation. The compiler continues from here; the
/// CLI uses it alone ("CLI mode").
pub fn read_conf_file(inp: &ConfigInput, diag: &mut Diag) -> Result<ConfFile> {
    let family = inp.family;
    let skip_sys = !inp.is_root;

    let mut config_path = ConfigPath::parse(&inp.paths.default_config_path(), inp.config_dir.as_deref(), skip_sys);
    let mut conf = RawConf::new(family);
    let mut vars = Variables::with_environment(Rc::new(environment::Environment::new(inp.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))));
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
    let mut skipped = Vec::new();
    let mut rd = Reader::new();
    if !rd.open_path(&file, 1, false, false, 1)? {
        return Err(Error::config(ErrorKind::File, format!("Cannot read {} (Hint: Are you root?)", file.display()), None));
    }
    rd.first_entry(format!("Processing {}...", file.display()));
    loop {
        let item = {
            let snapshot = RawConf::new(family);
            let mut env = ReadEnv {
                ex: ExpandEnv { family, vars: &mut vars, act: &mut act, conf: &snapshot, caps: &Capabilities::new() },
                diag,
                sys: inp.sys,
                config_path: &config_path,
            };
            rd.read(&mut env, ReadOpts::STRIP_COMMENTS | ReadOpts::SUPPRESS_WHITESPACE | ReadOpts::CHECK_GUNK)?
        };
        let Some(item) = item else { break };
        let l = item.into_line(rd.line_location().as_ref())?;
        let loc = rd.location().unwrap_or_else(|| Location::new(l.file.clone(), l.number));
        let t = l.text.trim_start();
        let name_len = t.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
        if name_len == 0 || !t.as_bytes()[0].is_ascii_alphabetic() || t.as_bytes().get(name_len) != Some(&b'=') {
            return Err(Error::config(ErrorKind::Syntax, "Unrecognized configuration file entry", Some(loc)));
        }
        let (var, val) = (&t[..name_len], &t[name_len + 1..]);
        // a removed option or an unknown name: an error when compiling, else
        // a warning, and the line is skipped
        let var = match conf.check_option_name(var) {
            Ok(opt) => opt,
            Err(e) if inp.compiling => return Err(e.locate(Some(&loc))),
            Err(e) => {
                let message = e.to_string();
                diag.warning(Some(&loc), &message);
                skipped.push(Warning { location: Some(loc), message });
                continue;
            }
        };
        let (text, expand) = match ConfValue::parse(val) {
            Some(ConfValue::Bare(text)) => (Cow::Borrowed(text), true),
            Some(ConfValue::Double(text)) => (Cow::Owned(text), true),
            Some(ConfValue::Single(text)) => (Cow::Borrowed(text), false),
            None => {
                let name = var.name();
                return Err(Error::config(
                    ErrorKind::Syntax,
                    format!("invalid value for {name} ({val}): write {name}=value (no spaces or quotes), {name}=\"value\" or {name}='value'"),
                    Some(loc),
                ));
            }
        };
        let val = if expand {
            let mut env = ExpandEnv { family, vars: &mut vars, act: &mut act, conf: &conf, caps: &Capabilities::new() };
            expand_variables(&text, &mut env, &loc)?
        } else {
            text.into_owned()
        };
        conf.set(var, &val);
        conf.origin.insert(var, format!("{}:{}", l.file, l.number));
    }

    if let Some(cp) = conf.get(Opt::ConfigPath).filter(|s| !s.is_empty()) {
        config_path = ConfigPath::parse(cp, inp.config_dir.as_deref(), skip_sys);
        if inp.paths.share_override.is_some() {
            // CONFIG_PATH names `${SHAREDIR}/shorewallng`; point it at the overridden directory.
            let mut from = inp.paths.sharedir_parent.join(install_paths::SHARE_NAME).to_string_lossy().into_owned();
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

    Ok(ConfFile { conf, vars, config_path, file, skipped })
}

/// An IPv6 CONFIG_PATH that lists the share directory but not its `ipv6`
/// subdirectory before it finds the IPv4 versions of the macros that the
/// `ipv6` directory overrides, such as Ping with `icmp 8`. Warn, at the
/// CONFIG_PATH setting. (A configuration copied from an older product
/// often has such a path.)
fn check_ipv6_share_dir(inp: &ConfigInput, raw: &RawConf, config_path: &ConfigPath, diag: &mut Diag) {
    let share = inp.paths.sharedir();
    let ipv6 = share.join("ipv6");
    let position = |dir: &std::path::Path| config_path.dirs.iter().position(|d| d == dir);
    let Some(share_at) = position(&share) else { return };
    if position(&ipv6).is_some_and(|at| at < share_at) {
        return;
    }
    let loc = conf::origin_location(&raw.origin, Opt::ConfigPath);
    diag.warning(loc.as_ref(), &format!("CONFIG_PATH does not list {}/ before {}/, so the IPv4 versions of the shipped macros (such as Ping and Trcrt) will be used", ipv6.display(), share.display()));
}

/// The nft program for the probe: NFT if it names a program that exists
/// (a path, or a name found in PATH), else `nft` from PATH; empty if there
/// is none.
fn nft_program(raw: &RawConf, sys: &dyn System) -> String {
    let v = match raw.text(Opt::Nft) {
        "" => "nft",
        v => v,
    };
    if v.contains('/') {
        if sys.exists(std::path::Path::new(v)) { v.to_string() } else { String::new() }
    } else {
        sys.which(v).map(|p| p.display().to_string()).unwrap_or_default()
    }
}

/// The selected back end needs its own group of capabilities: from the
/// probe (`file` None), or a capabilities file that has them and records
/// the back end's program as available. An invalid BACKEND is reported by
/// the validation that follows, as the default back end here.
fn check_backend_capabilities(family: Family, backend: Backend, caps: &Capabilities, file: Option<&str>) -> Result<()> {
    let (cap, unusable) = match backend {
        Backend::Iptables => (Cap::IptablesAvailable, &caps.iptables_unusable),
        Backend::Nftables => (Cap::NftAvailable, &caps.nft_unusable),
    };
    let msg = match file {
        None if caps.have(cap) => return Ok(()),
        None => {
            let why = unusable.as_deref().unwrap_or("Can't determine the capabilities");
            return Err(Error::config(ErrorKind::File, format!("{} (and no capabilities file was given)", why), None));
        }
        Some(f) if backend == Backend::Nftables && !caps.lists_nftables() => format!(
            "The capabilities file {} has no nftables capabilities (it was written for the iptables back end only); BACKEND=nftables needs them: write it again with \"{} show -f capabilities > {}\"",
            f,
            family.product(),
            f
        ),
        Some(_) if caps.have(cap) => return Ok(()),
        Some(f) => {
            let program = if cap == Cap::IptablesAvailable { family.tool_name() } else { cap.description() };
            format!("The capabilities file {} records {} as not available ({}=None); BACKEND={} needs it", f, program, cap.name(), backend.as_str())
        }
    };
    Err(Error::config(ErrorKind::Capability, msg, None))
}

/// Read shorewallng.conf, params and the capabilities, and validate the options.
pub fn get_configuration(inp: &ConfigInput, diag: &mut Diag) -> Result<Configuration> {
    let family = inp.family;
    let ConfFile { conf: raw, mut vars, config_path, .. } = read_conf_file(inp, diag)?;
    if family == Family::Ipv6 {
        check_ipv6_share_dir(inp, &raw, &config_path, diag);
    }
    // once: a command that compiles in-process may have given them already
    for w in crate::backend::ignored_options(&raw) {
        diag.warning_once(w.location.as_ref(), &w.message);
    }

    // params
    let mut params_used_shell = false;
    let mut params = IndexMap::new();
    let pfile = config_path.find_file("params");
    if pfile.is_file() {
        let text = std::fs::read_to_string(&pfile).map_err(|e| Error::io(pfile.display().to_string(), e))?;
        let mut exports = IndexMap::new();
        for k in ["CONFDIR", "SHAREDIR", "VARDIR", "PRODUCT", "CONFIG_PATH"] {
            exports.insert(k.to_string(), vars.get(k).unwrap_or("").to_string());
        }
        let env = vars.environment().clone();
        let p = params::get_params(&text, &pfile.display().to_string(), &env, &exports, &raw, inp.sys)?;
        params_used_shell = p.used_shell;
        if p.used_shell {
            env.note_shell();
        }
        for (k, v) in p.vars {
            vars.set(&k, v.clone());
            params.insert(k, v);
        }
    }

    // capabilities
    // with BACKEND=nftables the settings of the iptables programs are
    // ignored: the iptables probe finds the programs in PATH
    let setting = |opt: Opt| crate::backend::used_setting(&raw, opt).to_string();
    let prog = |opt: Opt, dflt: &str| -> String {
        let v = setting(opt);
        if !v.is_empty() {
            v
        } else {
            inp.sys.which(dflt).map(|p| p.display().to_string()).unwrap_or_default()
        }
    };
    let (iopt, iprog) = if family == Family::Ipv6 { (Opt::Ip6tables, "ip6tables") } else { (Opt::Iptables, "iptables") };
    // the back end as validated below (an invalid BACKEND is reported there)
    let backend = values::backend(raw.text(Opt::Backend)).unwrap_or_default();
    // the nftables back end works without iptables: an iptables program
    // that does not work counts as missing
    let iptables_optional = backend == Backend::Nftables;
    let mut caps = match &inp.capabilities {
        Some((text, name)) => {
            let mut w = Vec::new();
            let mut c = Capabilities::parse(text, name, &mut w)?;
            for m in w {
                diag.warning(None, &m);
            }
            // a capability the file does not list is probed when needed, as
            // root on this host; otherwise it is absent
            let iptables = if inp.is_root { prog(iopt, iprog) } else { String::new() };
            if let Some(sys) = inp.probe_sys.as_ref().filter(|_| !iptables.is_empty()) {
                c.probe_lacking(probe::LazyProbe {
                    family,
                    iptables,
                    ipset: setting(Opt::Ipset),
                    tc: prog(Opt::Tc, "tc"),
                    ip: prog(Opt::Ip, "ip"),
                    arptables: setting(Opt::Arptables),
                    lock_wait: XtablesWait::DEFAULT,
                    iptables_optional,
                    sys: sys.clone(),
                    wait_option: Default::default(),
                });
            }
            c
        }
        None => {
            // no capabilities file: probe them
            diag.progress2("Determining capabilities...");
            let e = probe::ProbeEnv {
                family,
                iptables: prog(iopt, iprog),
                nft: nft_program(&raw, inp.sys),
                ipset: setting(Opt::Ipset),
                tc: prog(Opt::Tc, "tc"),
                ip: prog(Opt::Ip, "ip"),
                arptables: setting(Opt::Arptables),
                lock_wait: XtablesWait::DEFAULT,
                iptables_optional,
                sys: inp.sys,
            };
            probe::determine_capabilities(&e)?
        }
    };
    let file = inp.capabilities.as_ref().map(|(_, name)| name.as_str());
    check_backend_capabilities(family, backend, &caps, file)?;

    let cp = config_path.clone();
    let find = move |n: &str| {
        let f = cp.find_file(n);
        f.is_file().then_some(f)
    };
    let mut venv = ValidateEnv { caps: &mut caps, diag, find_file: &find, version: crate::VERSION };
    let conf = Conf::validate(&raw, &mut venv);
    // a failed lazy probe comes first: validation took the capability as absent
    if let Some(e) = caps.take_probe_failure() {
        return Err(e);
    }
    let conf = conf?;
    // built-in variables of the actions (action.BLACKLIST)
    vars.set("SW_DBL_IPSET", conf.sw_dbl.0.clone());
    vars.set("SW_DBL_TIMEOUT", conf.sw_dbl.1.clone());

    Ok(Configuration { conf, caps, vars, config_path, params_used_shell, params })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    /// Every case configuration loads, from a copy without the removed
    /// options.
    #[test]
    fn every_sample_configuration_loads() {
        use crate::compiler::cases::{cases_dir, Case};
        use crate::compiler::tests_support::{family_of, share_parent};
        for case in Case::all(&cases_dir()) {
            let name = &case.name;
            let family = family_of(&case);
            let fixture = case.capabilities_file();
            let sys = FakeSystem::new();
            let mut paths = install_paths::Paths::defaults(family);
            paths.sharedir_parent = share_parent();
            let config = case.config_copy();
            let inp = ConfigInput {
                family,
                paths,
                config_dir: Some(config.path().to_path_buf()),
                capabilities: Some((std::fs::read_to_string(&fixture).unwrap(), fixture.display().to_string())),
                env: IndexMap::new(),
                is_root: false,
                compiling: true,
                sys: &sys,
                probe_sys: None,
            };
            let mut diag = Diag::buffered(1);
            let c = get_configuration(&inp, &mut diag).unwrap_or_else(|e| panic!("{}: {}", name, e));
            assert!(!c.conf.log_level.is_empty(), "{}", name);
            if name.ends_with("-opt0") {
                assert_eq!(c.conf.optimize, crate::config::values::Optimize::empty(), "{}", name);
            }
        }
    }

    /// The back end needs its group of capabilities: an old capabilities
    /// file (without the nftables capabilities) is read as before for
    /// iptables and refused for nftables; a group recorded as None is
    /// refused for its back end.
    #[test]
    fn the_back_end_needs_its_capabilities() {
        use crate::compiler::cases::{cases_dir, Case};
        use crate::compiler::tests_support::share_parent;
        let case = Case::load(&cases_dir(), "v4-two-interfaces");
        let old = std::fs::read_to_string(case.capabilities_file()).unwrap();
        let new = std::fs::read_to_string(case.nftables_capabilities_file()).unwrap();
        let load = |backend: &str, caps: &str| -> std::result::Result<Configuration, String> {
            let config = case.config_copy();
            if !backend.is_empty() {
                config.set_backend(backend);
            }
            let sys = FakeSystem::new();
            let mut paths = install_paths::Paths::defaults(Family::Ipv4);
            paths.sharedir_parent = share_parent();
            let inp = ConfigInput {
                family: Family::Ipv4,
                paths,
                config_dir: Some(config.path().to_path_buf()),
                capabilities: Some((caps.to_string(), "/etc/caps".into())),
                env: IndexMap::new(),
                is_root: false,
                compiling: true,
                sys: &sys,
                probe_sys: None,
            };
            get_configuration(&inp, &mut Diag::buffered(1)).map_err(|e| {
                assert_eq!(e.kind(), Some(ErrorKind::Capability));
                e.to_string()
            })
        };
        // iptables: an old file and a new one; the nftables capabilities
        // are only read
        for backend in ["", "iptables"] {
            let c = load(backend, &old).unwrap();
            assert!(c.caps.have(Cap::IptablesAvailable) && !c.caps.lists_nftables());
            let c = load(backend, &new).unwrap();
            assert!(c.caps.have(Cap::NftAvailable) && c.caps.lists_nftables());
        }
        // nftables: a new file only
        assert!(load("nftables", &new).is_ok());
        assert_eq!(
            load("nftables", &old).unwrap_err(),
            "The capabilities file /etc/caps has no nftables capabilities (it was written for the iptables back end only); BACKEND=nftables needs them: write it again with \"shorewallng show -f capabilities > /etc/caps\""
        );
        // a back end whose program the file records as missing
        let none = new.replace("NFT_AVAILABLE=Yes", "NFT_AVAILABLE=None");
        assert_eq!(load("nftables", &none).unwrap_err(), "The capabilities file /etc/caps records nft as not available (NFT_AVAILABLE=None); BACKEND=nftables needs it");
        assert!(load("iptables", &none).is_ok());
        let none = format!("{}IPTABLES_AVAILABLE=None\n", new);
        assert_eq!(load("", &none).unwrap_err(), "The capabilities file /etc/caps records iptables as not available (IPTABLES_AVAILABLE=None); BACKEND=iptables needs it");
        assert!(load("nftables", &none).is_ok());
    }

    /// Without a capabilities file both probes run whatever the back end;
    /// the back end's own program must be usable.
    #[test]
    fn the_probe_needs_the_program_of_the_back_end() {
        let caps = |ipt: bool, nft: bool| {
            let mut c = Capabilities::new();
            c.set_nftables_listed();
            c.set_flag(Cap::IptablesAvailable, ipt);
            c.set_flag(Cap::NftAvailable, nft);
            if !ipt {
                c.iptables_unusable = Some("Can't find iptables executable".into());
            }
            if !nft {
                c.nft_unusable = Some("/usr/sbin/nft cannot use nf_tables: Error: Could not process rule: Operation not permitted".into());
            }
            c
        };
        let check = |b: Backend, c: &Capabilities| check_backend_capabilities(Family::Ipv4, b, c, None).map_err(|e| (e.kind(), e.to_string()));
        assert!(check(Backend::Iptables, &caps(true, false)).is_ok());
        assert!(check(Backend::Nftables, &caps(false, true)).is_ok());
        assert_eq!(check(Backend::Iptables, &caps(false, true)).unwrap_err(), (Some(ErrorKind::File), "Can't find iptables executable (and no capabilities file was given)".to_string()));
        assert_eq!(
            check(Backend::Nftables, &caps(true, false)).unwrap_err(),
            (Some(ErrorKind::File), "/usr/sbin/nft cannot use nf_tables: Error: Could not process rule: Operation not permitted (and no capabilities file was given)".to_string())
        );
    }

    #[test]
    fn nft_program() {
        let mut raw = RawConf::new(Family::Ipv4);
        let mut sys = FakeSystem::new();
        assert_eq!(super::nft_program(&raw, &sys), "");
        sys.programs.push("nft".into());
        assert_eq!(super::nft_program(&raw, &sys), "/usr/sbin/nft");
        raw.set(Opt::Nft, "/opt/nft");
        assert_eq!(super::nft_program(&raw, &sys), "");
        sys.files.push(PathBuf::from("/opt/nft"));
        assert_eq!(super::nft_program(&raw, &sys), "/opt/nft");
        raw.set(Opt::Nft, "nft2");
        assert_eq!(super::nft_program(&raw, &sys), "");
    }

    #[test]
    fn value_forms() {
        use ConfValue::*;
        for (text, want) in [
            ("", Some(Bare(""))),
            ("Yes", Some(Bare("Yes"))),
            ("NFLOG(1,0,1)", Some(Bare("NFLOG(1,0,1)"))),
            ("/a\\b", Some(Bare("/a\\b"))),
            ("\"\"", Some(Double(String::new()))),
            ("\"%s %s \"", Some(Double("%s %s ".into()))),
            ("\"say \\\"hi\\\"\"", Some(Double("say \"hi\"".into()))),
            ("\"/lib/a\\b\"", Some(Double("/lib/a\\b".into()))),
            ("\"it's\"", Some(Double("it's".into()))),
            ("''", Some(Single(""))),
            ("'say \"hi\" $X'", Some(Single("say \"hi\" $X"))),
            ("say\"hi\"", None),
            ("\"say\"hi", None),
            ("\"a\" \"b\"", None),
            ("\"a", None),
            ("\"a\\\"", None),
            ("'a", None),
            ("'a'b", None),
            ("'a''b'", None),
            ("it's", None),
            ("a b", None),
            (" a", None),
            ("a\tb", None),
        ] {
            assert_eq!(ConfValue::parse(text), want, "{text:?}");
        }
    }

    /// Read a `.conf` file with `text`; the result and the file's path.
    fn read_conf_text(text: &str, compiling: bool) -> (Result<ConfFile>, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("shorewallng.conf");
        std::fs::write(&file, text).unwrap();
        let sys = FakeSystem::new();
        let mut paths = install_paths::Paths::defaults(Family::Ipv4);
        paths.confdir_parent = d.path().to_path_buf();
        paths.sharedir_parent = d.path().to_path_buf();
        let mut env = IndexMap::new();
        env.insert("X".to_string(), "ex".to_string());
        let inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env, is_root: false, compiling, sys: &sys, probe_sys: None };
        (read_conf_file(&inp, &mut Diag::buffered(1)), file)
    }

    /// Bare and double-quoted values are expanded, single-quoted ones are
    /// taken as written.
    #[test]
    fn values_are_read_by_their_quoting() {
        let text = "LOGFORMAT=a$X\nRESTOREFILE=\"say \\\"hi\\\" $X\"\nSUBSYSLOCK='say \"hi\" $X'\nMODULESDIR=\"/lib/a\\b c\" # comment\nLOCKFILE=\nIPTABLES=''\n";
        let (f, _) = read_conf_text(text, true);
        let c = f.unwrap().conf;
        assert_eq!(c.text(Opt::Logformat), "aex");
        assert_eq!(c.text(Opt::Restorefile), "say \"hi\" ex");
        assert_eq!(c.text(Opt::Subsyslock), "say \"hi\" $X");
        assert_eq!(c.text(Opt::Modulesdir), "/lib/a\\b c");
        assert_eq!(c.text(Opt::Lockfile), "");
        assert_eq!(c.text(Opt::Iptables), "");
    }

    /// Any other form is an error at its line, for every command, naming
    /// the option and the accepted forms.
    #[test]
    fn other_value_forms_are_errors() {
        for (value, compiling) in [("say\"hi\"", true), ("\"say\"hi", true), ("'a", false), ("/var/lock/it's", true), ("a b", false), ("\"a\"b", true)] {
            let (f, file) = read_conf_text(&format!("# c\nRESTOREFILE={value}\n"), compiling);
            let e = f.unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Syntax), "{value}");
            assert_eq!(e.location().map(|l| l.line), Some(2), "{value}");
            let want = format!("{}:2: invalid value for RESTOREFILE ({value}): write RESTOREFILE=value (no spaces or quotes), RESTOREFILE=\"value\" or RESTOREFILE='value'", file.display());
            assert_eq!(e.to_string(), want);
        }
    }

    /// A capability tested in shorewallng.conf (`__NAME` or `$NAME` in an
    /// expression) is an error at its line: the capabilities are read after
    /// that file.
    #[test]
    fn a_capability_test_is_an_error_at_its_line() {
        for test in ["?IF __COMMENTS", "?IF $COMMENTS", "?SET X __NAT_ENABLED"] {
            let (f, file) = read_conf_text(&format!("# c\n{test}\nLOGFORMAT=a\n?ENDIF\n"), true);
            let e = f.unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Rejected), "{test}");
            assert_eq!(e.location().map(|l| l.line), Some(2), "{test}");
            let s = e.to_string();
            assert!(s.starts_with(&format!("{}:2: the capability ", file.display())), "{s}");
            assert!(s.contains("cannot be tested in shorewallng.conf"), "{s}");
        }
    }

    /// A name that is not an option is an error at its line when compiling,
    /// with a hint; otherwise a warning with the same message, and the rest
    /// of the file is read.
    #[test]
    fn unknown_names_are_errors_when_compiling_else_warnings() {
        let text = "# c\nBLACKLIST_DISPOSITON=DROP\nVERBOSITY=1\nMYFEATURE=Yes\n";
        let (f, file) = read_conf_text(text, true);
        let e = f.unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Undefined));
        assert_eq!(e.to_string(), format!("{}:2: Unknown configuration option (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?", file.display()));
        let (f, file) = read_conf_text("MYFEATURE=Yes\n", true);
        assert_eq!(f.unwrap_err().to_string(), format!("{}:1: Unknown configuration option (MYFEATURE); to define your own variable, put it in params or the environment", file.display()));
        let (f, _) = read_conf_text(text, false);
        let f = f.unwrap();
        assert_eq!(f.conf.text(Opt::Verbosity), "1");
        assert_eq!(f.conf.text(Opt::BlacklistDisposition), "");
        let shown: Vec<String> = f.skipped.iter().map(|w| format!("{}:{}", w.location.as_ref().unwrap().line, w.message)).collect();
        assert_eq!(
            shown,
            [
                "2:Unknown configuration option (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?",
                "4:Unknown configuration option (MYFEATURE); to define your own variable, put it in params or the environment"
            ]
        );
    }

    /// IGNOREUNKNOWNVARIABLES does not apply to shorewallng.conf itself: an
    /// undefined variable there is an error wherever the option's line is,
    /// and for every command. Defined ones (here X from the environment)
    /// are expanded.
    #[test]
    fn undefined_variables_in_the_conf_file_are_always_errors() {
        for compiling in [true, false] {
            for text in ["IGNOREUNKNOWNVARIABLES=Yes\nLOGFORMAT=$UNDEFINED\n", "LOGFORMAT=$UNDEFINED\nIGNOREUNKNOWNVARIABLES=Yes\n", "IGNOREUNKNOWNVARIABLES=No\nLOGFORMAT=$UNDEFINED\n"] {
                let (f, file) = read_conf_text(text, compiling);
                let e = f.unwrap_err();
                assert_eq!(e.kind(), Some(ErrorKind::Undefined), "{text:?}");
                let line = if text.starts_with("LOGFORMAT") { 1 } else { 2 };
                assert_eq!(e.to_string(), format!("{}:{line}: undefined shell variable ($UNDEFINED)", file.display()), "{text:?}");
            }
        }
        let (f, _) = read_conf_text("IGNOREUNKNOWNVARIABLES=Yes\nLOGFORMAT=$X\n", true);
        assert_eq!(f.unwrap().conf.text(Opt::Logformat), "ex");
    }

    #[test]
    fn missing_conf_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let sys = FakeSystem::new();
        let mut paths = install_paths::Paths::defaults(Family::Ipv4);
        paths.confdir_parent = d.path().to_path_buf();
        paths.sharedir_parent = d.path().to_path_buf();
        let inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env: IndexMap::new(), is_root: false, compiling: true, sys: &sys, probe_sys: None };
        let e = get_configuration(&inp, &mut Diag::buffered(1)).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::File));
    }

    /// Without a capabilities file, an iptables program that does not work
    /// (a link to a busybox without the applet) stops the compile with
    /// BACKEND=iptables; with BACKEND=nftables it counts as missing.
    #[test]
    fn an_iptables_that_does_not_work_is_needed_only_by_its_back_end() {
        use crate::system::CmdOutput;
        let mut sys = FakeSystem::new();
        sys.programs = vec!["iptables".into(), "nft".into()];
        sys.program_output.insert("/usr/sbin/iptables".into(), CmdOutput { status: 127, stdout: String::new(), stderr: "iptables: applet not found\n".into() });
        sys.program_output.insert("/usr/sbin/nft".into(), CmdOutput { status: 0, stdout: String::new(), stderr: String::new() });
        for backend in ["iptables", "nftables", ""] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join("shorewallng.conf"), format!("BACKEND={backend}\n")).unwrap();
            let mut paths = install_paths::Paths::defaults(Family::Ipv4);
            paths.confdir_parent = d.path().to_path_buf();
            paths.sharedir_parent = d.path().to_path_buf();
            let inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env: IndexMap::new(), is_root: true, compiling: true, sys: &sys, probe_sys: None };
            let mut diag = Diag::buffered(1);
            match get_configuration(&inp, &mut diag) {
                Err(e) if backend == "iptables" => assert_eq!(e.to_string(), "Your kernel/iptables (/usr/sbin/iptables) do not include state match support (are you root? otherwise use a capabilities file)"),
                Ok(c) if backend != "iptables" => {
                    assert!(!c.caps.have(Cap::IptablesAvailable) && c.caps.have(Cap::NftAvailable), "BACKEND={backend}");
                    assert!(diag.warnings.is_empty(), "BACKEND={backend}: {:?}", diag.warnings);
                }
                r => panic!("BACKEND={backend}: {:?}", r.map(|_| ())),
            }
        }
    }

    #[test]
    fn dropped_option_in_conf_is_reported_with_location() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("shorewallng.conf"), "# c\nLEGACY_RESTART=Yes\n").unwrap();
        let sys = FakeSystem::new();
        let mut paths = install_paths::Paths::defaults(Family::Ipv4);
        paths.confdir_parent = d.path().to_path_buf();
        paths.sharedir_parent = d.path().to_path_buf();
        let inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env: IndexMap::new(), is_root: false, compiling: true, sys: &sys, probe_sys: None };
        let e = get_configuration(&inp, &mut Diag::buffered(1)).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        assert_eq!(e.location().map(|l| l.line), Some(2));
    }

    /// A removed option is an error when compiling and a warning, with the
    /// same message, when the CLI reads its own settings; the rest of the
    /// file is read.
    #[test]
    fn removed_option_is_an_error_when_compiling_else_a_warning() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("shorewallng.conf"), "STARTUP_ENABLED=Yes\nVERBOSITY=1\nPAGER=less\n").unwrap();
        let sys = FakeSystem::new();
        let mut paths = install_paths::Paths::defaults(Family::Ipv4);
        paths.confdir_parent = d.path().to_path_buf();
        paths.sharedir_parent = d.path().to_path_buf();
        let mut inp = ConfigInput { family: Family::Ipv4, paths, config_dir: Some(d.path().to_path_buf()), capabilities: None, env: IndexMap::new(), is_root: false, compiling: true, sys: &sys, probe_sys: None };
        let e = read_conf_file(&inp, &mut Diag::buffered(1)).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
        assert_eq!(e.location().map(|l| l.line), Some(1));
        assert!(e.to_string().contains("the STARTUP_ENABLED option has been removed: "), "{}", e);
        inp.compiling = false;
        let mut diag = Diag::buffered(1);
        let f = read_conf_file(&inp, &mut diag).unwrap();
        assert_eq!(f.conf.text(Opt::Verbosity), "1");
        let shown: Vec<String> = f.skipped.iter().map(|w| format!("{}:{}", w.location.as_ref().unwrap().line, w.message)).collect();
        assert_eq!(shown.len(), 2, "{:?}", shown);
        assert!(shown[0].starts_with("1:the STARTUP_ENABLED option has been removed: "), "{:?}", shown);
        assert_eq!(shown[1], "3:the PAGER option has been removed: set PAGER in the environment; delete the line (see MIGRATION.md, section 5)");
        assert_eq!(diag.warnings.lines().len(), 2);
    }
}
