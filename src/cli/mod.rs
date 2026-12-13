// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The command-line front end (plan section 5): global options, the command
//! table, usage and the dispatcher (Perl/shell: Shorewall-core/shorewall and
//! lib.cli shorewall_cli).
//!
//! `compile` and `check` keep their own option parser ([`crate::options`]);
//! global options given before them are translated and passed on.

pub mod addr;
pub mod dump;
pub mod dynamic;
pub mod env;
pub mod lifecycle;
pub mod lock;
pub mod log;
pub mod report;
#[cfg(test)]
mod report_tests;
pub mod script;
pub mod show;

use crate::diag::{Diag, ErrorKind};
use crate::family::Family;
use crate::options::{parse_args, Parsed};
use crate::system::{RealSystem, System};
use env::CliEnv;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// An error that ends the command, with the shell CLI's exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// 1 usage, 2 fatal_error, 6 not_configured_error.
    pub status: u8,
    pub msg: String,
    /// Print the usage text after the message.
    pub usage: bool,
}

impl CliError {
    /// lib.core fatal_error: exit status 2.
    pub fn fatal(msg: impl Into<String>) -> CliError {
        CliError { status: 2, msg: msg.into(), usage: false }
    }

    /// lib.core not_configured_error: exit status 6.
    pub fn not_configured(msg: impl Into<String>) -> CliError {
        CliError { status: 6, msg: msg.into(), usage: false }
    }
}

impl From<crate::diag::Error> for CliError {
    fn from(e: crate::diag::Error) -> CliError {
        CliError::fatal(e.to_string())
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

/// The scripted debugging mode of `-T` / `-D` (`g_debugging`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Debugging {
    /// -T: the generated script traces with `set -x`.
    Trace,
    /// -D: debug iptables commands.
    Debug,
}

/// Global options (lib.cli shorewall_cli).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Globals {
    /// -4 / -6 / --family
    pub family: Option<Family>,
    /// -q / -v (each one step)
    pub verbose_offset: i32,
    /// -v<N> / -V<N> with N in -1..2
    pub use_verbosity: Option<i32>,
    /// -x: exact counters (`g_ipt_options=-xnv`)
    pub exact: bool,
    /// -f: fast restore
    pub fast: bool,
    /// -n: no routing changes
    pub noroutes: bool,
    /// -t: timestamp messages
    pub timestamp: bool,
    /// -p: no pager
    pub nopager: bool,
    pub debugging: Option<Debugging>,
    /// -N (or the legacy first argument `nolock`): don't take the lock
    pub nolock: bool,
    /// -c <directory>
    pub shorewalldir: Option<PathBuf>,
    /// --rc FILE
    pub rc: Option<PathBuf>,
    /// --share-dir DIR
    pub share_dir: Option<PathBuf>,
}

/// What the global part of the command line asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Invocation {
    Help,
    Version,
    /// No command: usage, exit status 1.
    NoCommand,
    Command {
        globals: Globals,
        command: String,
        args: Vec<OsString>,
        /// Options before the command that only `compile` and `check` know.
        passthrough: Vec<OsString>,
    },
}

/// Long options of `compile`/`check` that take a separate value.
const PASS_LONG_WITH_VALUE: &[&str] = &["directory", "log", "log-verbosity", "config-path", "capabilities"];

fn lossy(a: &OsString) -> String {
    a.to_string_lossy().into_owned()
}

/// Parse the global options before the command (shorewall_cli's option loop).
pub fn parse_globals(args: &[OsString]) -> Result<Invocation, CliError> {
    let mut g = Globals::default();
    let mut passthrough: Vec<OsString> = Vec::new();
    let mut i = 0;
    if args.first().map(lossy).as_deref() == Some("nolock") {
        g.nolock = true;
        i = 1;
    }
    let value_of = |i: &mut usize, inline: Option<&str>, name: &str| -> Result<String, CliError> {
        if let Some(v) = inline {
            return Ok(v.to_string());
        }
        *i += 1;
        args.get(*i).map(lossy).ok_or_else(|| CliError::fatal(format!("The {} option requires a value", name)))
    };
    while i < args.len() {
        let a = lossy(&args[i]);
        if a == "-" || a == "--" {
            i += 1;
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (long, None),
            };
            match name {
                "help" => return Ok(Invocation::Help),
                "version" => return Ok(Invocation::Version),
                "family" => {
                    let v = value_of(&mut i, inline, "--family")?;
                    g.family = Some(v.parse::<u32>().ok().and_then(Family::from_number).ok_or_else(|| CliError { usage: true, ..CliError::fatal(format!("invalid family '{}' (must be 4 or 6)", v)) })?);
                }
                "rc" => g.rc = Some(PathBuf::from(value_of(&mut i, inline, "--rc")?)),
                "share-dir" => g.share_dir = Some(PathBuf::from(value_of(&mut i, inline, "--share-dir")?)),
                "export" => return Err(export_dropped()),
                "update" => return Err(update_dropped()),
                _ => {
                    passthrough.push(args[i].clone());
                    if inline.is_none() && PASS_LONG_WITH_VALUE.contains(&name) {
                        if let Some(v) = args.get(i + 1) {
                            passthrough.push(v.clone());
                            i += 1;
                        }
                    }
                }
            }
            i += 1;
            continue;
        }
        let Some(cluster) = a.strip_prefix('-') else { break };
        match cluster {
            "h" => return Ok(Invocation::Help),
            "V" => return Ok(Invocation::Version),
            _ => {}
        }
        if is_global_cluster(cluster) {
            parse_global_cluster(cluster, &mut g, &mut i, args)?;
        } else {
            // a compile/check option such as -d DIR or -l FILE
            passthrough.push(args[i].clone());
            let first_valued = cluster.find(['d', 'l']);
            if first_valued == Some(cluster.len() - 1) {
                if let Some(v) = args.get(i + 1) {
                    passthrough.push(v.clone());
                    i += 1;
                }
            }
        }
        i += 1;
    }
    match args.get(i) {
        None => Ok(Invocation::NoCommand),
        Some(c) => Ok(Invocation::Command { globals: g, command: lossy(c), args: args[i + 1..].to_vec(), passthrough }),
    }
}

/// Is every letter of the cluster a global option of shorewall_cli?
fn is_global_cluster(cluster: &str) -> bool {
    !cluster.is_empty() && cluster.chars().all(|c| "xqfvVntp46TDNce-".contains(c) || c.is_ascii_digit())
}

fn export_dropped() -> CliError {
    CliError::fatal("-e/--export (compiling for Shorewall-lite) is not supported in shorewallng; compile on the target system instead")
}

fn update_dropped() -> CliError {
    CliError::fatal("--update is no longer supported; convert the configuration with Shorewall 5.2's 'shorewall update' first")
}

// Perl/shell: lib.cli shorewall_cli (the inner `case $option`)
fn parse_global_cluster(cluster: &str, g: &mut Globals, i: &mut usize, args: &[OsString]) -> Result<(), CliError> {
    let mut rest = cluster;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            'c' => {
                *i += 1;
                let d = args.get(*i).map(lossy).ok_or_else(|| CliError::fatal("The -c option requires a value"))?;
                let p = PathBuf::from(&d);
                if !p.is_dir() {
                    return Err(CliError::fatal(if p.exists() { format!("{} is not a directory", d) } else { format!("Directory {} does not exist", d) }));
                }
                g.shorewalldir = Some(std::path::absolute(&p).unwrap_or(p));
                // the rest of the cluster is ignored, as in the shell
                return Ok(());
            }
            'e' => return Err(export_dropped()),
            'x' => g.exact = true,
            'q' => g.verbose_offset -= 1,
            'f' => g.fast = true,
            'v' | 'V' => {
                if let Some(r) = rest.strip_prefix("-1") {
                    g.use_verbosity = Some(-1);
                    rest = r;
                } else if let Some(d) = rest.chars().next().filter(|d| ('0'..='2').contains(d)) {
                    g.use_verbosity = Some(d as i32 - '0' as i32);
                    rest = &rest[1..];
                } else {
                    g.verbose_offset += 1;
                    g.use_verbosity = None;
                }
            }
            'n' => g.noroutes = true,
            't' => g.timestamp = true,
            'p' => g.nopager = true,
            '6' => g.family = Some(Family::Ipv6),
            '4' => g.family = Some(Family::Ipv4),
            'T' => g.debugging = Some(Debugging::Trace),
            'D' => g.debugging = Some(Debugging::Debug),
            // the shell does not consume the rest of the cluster after N, so
            // `-Nx` loops forever there; here the rest is still parsed
            'N' => g.nolock = true,
            '-' => return Ok(()),
            other => return Err(CliError::fatal(format!("Invalid option: -{}", other))),
        }
    }
    Ok(())
}

/// Standard output, through the pager when one is configured.
#[derive(Debug, Default)]
pub struct Output {
    pub pager: Option<String>,
    buf: String,
}

impl Output {
    pub fn line(&mut self, s: &str) {
        self.buf.push_str(s);
        self.buf.push('\n');
    }

    pub fn text(&mut self, s: &str) {
        self.buf.push_str(s);
    }

    /// The text written so far (tests).
    pub fn contents(&self) -> &str {
        &self.buf
    }

    /// Write everything out (`eval ... $g_pager`).
    pub fn flush(&mut self) {
        let text = std::mem::take(&mut self.buf);
        if let Some(p) = &self.pager {
            if let Ok(mut child) = std::process::Command::new(p).stdin(std::process::Stdio::piped()).spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = child.wait();
                return;
            }
        }
        let mut o = std::io::stdout().lock();
        let _ = o.write_all(text.as_bytes());
        let _ = o.flush();
    }
}

/// lib.cli only_root.
pub fn only_root(sys: &dyn System, command: &str) -> Result<(), CliError> {
    if sys.euid() != 0 {
        return Err(CliError::fatal(format!("The '{}' command may only be run by root", command)));
    }
    Ok(())
}

/// How a command is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Implemented here (help, version, the pure commands, show).
    Here,
    /// A lifecycle command ([`lifecycle`]).
    Lifecycle,
    /// dump, hits, logwatch ([`dump`], [`log`]).
    Report,
    /// drop ... noiptrace ([`dynamic`]).
    Dynamic,
    /// The compiler commands.
    Compiler,
    /// Dropped (plan section 11).
    Remote,
    Export,
    Update,
}

/// The command table (plan 5.3), with the 5.2 abbreviations.
const COMMANDS: &[(&str, Kind)] = &[
    ("compile", Kind::Compiler),
    ("co", Kind::Compiler),
    ("check", Kind::Compiler),
    ("ck", Kind::Compiler),
    ("version", Kind::Here),
    ("help", Kind::Here),
    ("ipcalc", Kind::Here),
    ("iprange", Kind::Here),
    ("ipdecimal", Kind::Here),
    ("show", Kind::Here),
    ("list", Kind::Here),
    ("ls", Kind::Here),
    ("start", Kind::Lifecycle),
    ("stop", Kind::Lifecycle),
    ("clear", Kind::Lifecycle),
    ("reset", Kind::Lifecycle),
    ("restart", Kind::Lifecycle),
    ("reload", Kind::Lifecycle),
    ("restore", Kind::Lifecycle),
    ("save", Kind::Lifecycle),
    ("forget", Kind::Lifecycle),
    ("savesets", Kind::Lifecycle),
    ("enable", Kind::Lifecycle),
    ("disable", Kind::Lifecycle),
    ("reenable", Kind::Lifecycle),
    ("run", Kind::Lifecycle),
    ("call", Kind::Lifecycle),
    ("status", Kind::Lifecycle),
    ("try", Kind::Lifecycle),
    ("safe-start", Kind::Lifecycle),
    ("safe-restart", Kind::Lifecycle),
    ("safe-reload", Kind::Lifecycle),
    ("dump", Kind::Report),
    ("hits", Kind::Report),
    ("logwatch", Kind::Report),
    ("drop", Kind::Dynamic),
    ("logdrop", Kind::Dynamic),
    ("reject", Kind::Dynamic),
    ("logreject", Kind::Dynamic),
    ("blacklist", Kind::Dynamic),
    ("blacklist!", Kind::Dynamic),
    ("allow", Kind::Dynamic),
    ("open", Kind::Dynamic),
    ("close", Kind::Dynamic),
    ("add", Kind::Dynamic),
    ("delete", Kind::Dynamic),
    ("iptrace", Kind::Dynamic),
    ("noiptrace", Kind::Dynamic),
    ("remote-start", Kind::Remote),
    ("remote-restart", Kind::Remote),
    ("remote-reload", Kind::Remote),
    ("remote-getrc", Kind::Remote),
    ("remote-getcaps", Kind::Remote),
    ("export", Kind::Export),
    ("update", Kind::Update),
];

/// Every command name the CLI accepts (for documentation checks).
pub fn command_names() -> Vec<&'static str> {
    COMMANDS.iter().map(|(n, _)| *n).collect()
}

/// The command names that are recognized only to report that the command
/// was dropped (remote-*, export, update).
pub fn dropped_command_names() -> Vec<&'static str> {
    COMMANDS.iter().filter(|(_, k)| matches!(k, Kind::Remote | Kind::Export | Kind::Update)).map(|(n, _)| *n).collect()
}

/// The usage text (lib.cli usage), for the given family.
pub fn usage(program: &str, family: Family) -> String {
    let tool = family.tool_name();
    let mut u = format!(
        "Usage: {program} [ -4 | -6 | --family=4|6 ] [ -T ] [ -D ] [ -N ] [ -q ] [ -v[-1|{{0-2}}] ] [ -t ] [ -x ] [ -n ] [ -f ] [ -p ] [ -c <directory> ] <command>
   -4, -6 : Address family (default: 6 when run as shorewallng6)
   -T : Direct the generated script to produce a shell trace to standard error
   -D : Debug {tool} commands
   -N : Don't take the {program} lock
   -q : Standard Shorewallng verbosity control
   -v : Standard Shorewallng verbosity control
   -t : Timestamp all messages
   -x : Exact packet and byte counters
   -n : Don't change the routing
   -f : Don't recompile if $VARDIR/firewall is up to date
   -p : Don't use a pager
   -c : Configuration directory
   --rc=<file> : Read the installation paths from <file>
   --share-dir=<directory> : Shared files directory
where <command> is one of:
   add <interface>[:<host-list>] ... <zone>
   add <zone> <host-list>
   allow [ from | to ] <address> ...
   blacklist[!] <address> [ <option> ... ]
   call <function> [ <parameter> ... ]
   [ check | ck ] [ -r ] [ <options> ] [ <directory> ]
   clear
   [ compile | co ] [ <options> ] [ <directory name> ] [ <path name> ]
   close {{ <open number> | <source> <dest> [ <protocol> [ <port> ] ] }}
   delete <interface>[:<host-list>] ... <zone>
   delete <zone> <host-list>
   disable {{ <interface> | <provider> }}
   drop [ from | to ] <address> ...
   dump [ -x ] [ -l ] [ -m ] [ -c ]
   enable {{ <interface> | <provider> }}
   forget [ <file name> ]
   help
   hits [ -t ]
"
    );
    if family == Family::Ipv4 {
        u.push_str("   ipcalc { <address>/<vlsm> | <address> <netmask> }\n   ipdecimal { <address> | <integer> }\n   iprange <address>-<address>\n");
    }
    u.push_str(&format!(
        "   iptrace <{tool} match expression>
   logdrop [ from | to ] <address> ...
   logreject [ from | to ] <address> ...
   logwatch [ -m ] [ -v ] [ -q ] [<refresh interval>]
   noiptrace <{tool} match expression>
   open <source> <dest> [ <protocol> [ <port> ] ]
   reenable {{ <interface> | <provider> }}
   reject [ from | to ] <address> ...
   reload [ -n ] [ -p ] [ -f ] [ -c ] [ -C ] [ <directory> ]
   reset [ <chain> ... ]
   restart [ -n ] [ -p ] [ -f ] [ -c ] [ -C ] [ <directory> ]
   restore [ -n ] [ -p ] [ -C ] [ <file name> ]
   run <command> [ <parameter> ... ]
   safe-reload [ -n ] [ -t <timeout> ] [ <directory> ]
   safe-restart [ -n ] [ -t <timeout> ] [ <directory> ]
   safe-start [ -n ] [ -t <timeout> ] [ <directory> ]
   save [ -C ] [ <file name> ]
   savesets
   [ show | list | ls ] [ -b ] [ -x ] [ -l ] [ -t {{filter|mangle|nat|raw}} ] [ {{chain [<chain> [ <chain> ... ]}} ]
   [ show | list | ls ] actions
   [ show | list | ls ] action <action>
   [ show | list | ls ] arptables
   [ show | list | ls ] [ -f ] capabilities
   [ show | list | ls ] [ -x ] {{bl|blacklists}}
   [ show | list | ls ] {{classifiers|filters}}
   [ show | list | ls ] [ -f ] config
   [ show | list | ls ] connections [ <filter parameter> ... ]
   [ show | list | ls ] dynamic [ <zone> ]
   [ show | list | ls ] event [ <event> ...]
   [ show | list | ls ] events
   [ show | list | ls ] ip
"
    ));
    if family == Family::Ipv4 {
        u.push_str("   [ show | list | ls ] ipa\n");
    }
    u.push_str(
        "   [ show | list | ls ] ipsec
   [ show | list | ls ] [ -m ] log [<regex>]
   [ show | list | ls ] [ -x ] filter|mangle|nat|raw
   [ show | list | ls ] macro <macro>
   [ show | list | ls ] macros
   [ show | list | ls ] marks
   [ show | list | ls ] nfacct
   [ show | list | ls ] [ -b ] opens
   [ show | list | ls ] policies
   [ show | list | ls ] rc [ <directory> ]
   [ show | list | ls ] [ -c ] routing
   [ show | list | ls ] saves
   [ show | list | ls ] tc [ device ]
   [ show | list | ls ] tos
   [ show | list | ls ] vardir
   [ show | list | ls ] zones
   start [ -f ] [ -p ] [ -c ] [ -C ] [ <directory> ]
   status [ -i ]
   stop
   try [ -n ] <directory> [ <timeout> ]
   version [ -a ]
",
    );
    u
}

/// `version [-a]`.
// Perl/shell: lib.cli version_command
fn version_command(env: &CliEnv, sys: &dyn System, args: &[String], out: &mut Output) -> Result<(), CliError> {
    let mut all = false;
    let mut rest = args;
    while let Some(a) = rest.first() {
        if a == "--" || a == "-" {
            rest = &rest[1..];
            break;
        }
        let Some(cluster) = a.strip_prefix('-') else { break };
        for c in cluster.chars() {
            match c {
                'a' => all = true,
                other => return Err(CliError::fatal(format!("The version command does not accept this option: -{}", other))),
            }
        }
        rest = &rest[1..];
    }
    if let Some(a) = rest.first() {
        return Err(CliError::fatal(format!("Too many arguments: {}", a)));
    }
    if !all {
        out.line(crate::VERSION);
        return Ok(());
    }
    out.line(&format!("shorewallng: {} (derived from Shorewall 5.2.9)", crate::VERSION));
    let fw = env.firewall();
    if sys.euid() == 0 && fw.is_file() {
        let run = |cmd: &str| -> String {
            std::process::Command::new(&fw)
                .env("VARDIR", &env.vardir)
                .args(["-V", "1", cmd])
                .stderr(std::process::Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default()
        };
        out.line(&compiled_by(&fw.display().to_string(), &run("info"), || run("version")));
    }
    Ok(())
}

/// The `version -a` line about `$VARDIR/firewall`, from its `info` output.
fn compiled_by(firewall: &str, info: &str, version: impl FnOnce() -> String) -> String {
    if info.starts_with("compiled ") {
        format!("{} was {}", firewall, info)
    } else {
        format!("{} was compiled by Shorewall version {}", firewall, version())
    }
}

/// Run `compile` or `check` through the compiler's option parser.
fn compiler_command(argv0: &str, g: &Globals, command: &str, args: &[OsString], passthrough: &[OsString]) -> ExitCode {
    let mut v: Vec<OsString> = Vec::new();
    if let Some(f) = g.family {
        v.push(if f == Family::Ipv4 { "-4".into() } else { "-6".into() });
    }
    for _ in 0..g.verbose_offset.max(0) {
        v.push("-v".into());
    }
    for _ in 0..(-g.verbose_offset).max(0) {
        v.push("-q".into());
    }
    if g.timestamp {
        v.push("-t".into());
    }
    if let Some(d) = &g.shorewalldir {
        v.push("-d".into());
        v.push(d.into());
    }
    if let Some(r) = &g.rc {
        v.push("--rc".into());
        v.push(r.into());
    }
    if let Some(s) = &g.share_dir {
        v.push("--share-dir".into());
        v.push(s.into());
    }
    v.extend(passthrough.iter().cloned());
    v.push(command.into());
    v.extend(args.iter().cloned());
    let mut opts = match parse_args(argv0, v) {
        Ok(Parsed::Help) => {
            print!("{}", crate::options::USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Version) => {
            println!("shorewallng {}", crate::VERSION);
            return ExitCode::SUCCESS;
        }
        Ok(Parsed::Run(o)) => *o,
        Err(e) => {
            eprintln!("shorewallng: {}", e);
            if e.kind() == Some(ErrorKind::Usage) {
                eprint!("{}", crate::options::USAGE);
                return ExitCode::from(2);
            }
            return ExitCode::from(1);
        }
    };
    if let Some(n) = g.use_verbosity {
        opts.verbosity = n;
    }
    // compile without an output file: `$VARDIR/firewall`, as in the shell CLI
    if opts.command == crate::options::Command::Compile && opts.output.is_none() && !opts.preview {
        let eg = Globals { rc: opts.rc.clone(), share_dir: opts.share_dir.clone(), ..Globals::default() };
        match CliEnv::new(opts.family, &eg) {
            Ok(env) => opts.output = Some(env.firewall()),
            Err(e) => {
                eprintln!("   ERROR: {}", e.msg);
                return ExitCode::from(e.status);
            }
        }
    }
    let diag = Diag::new(opts.verbosity);
    let mut ctx = crate::context::Ctx::new(opts, Box::new(RealSystem), diag);
    match crate::compiler::compile(&mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("   ERROR: {}", e);
            ExitCode::from(1)
        }
    }
}

/// Run one CLI command (everything but compile and check).
/// Returns the exit status.
pub fn run_command(argv0: &str, g: &Globals, command: &str, args: &[String], sys: &dyn System, out: &mut Output) -> Result<u8, CliError> {
    let family = g.family.unwrap_or_else(|| Family::from_program_name(argv0));
    let program = argv0.rsplit('/').next().unwrap_or(argv0);
    let kind = COMMANDS.iter().find(|(n, _)| *n == command).map(|(_, k)| *k).ok_or_else(|| CliError::fatal(format!("Invalid command: {}", command)))?;
    let v4_only = |what: &str| -> Result<(), CliError> {
        if family == Family::Ipv6 {
            return Err(CliError::fatal(format!("{} does not support the {} command", env::display_product(family), what)));
        }
        Ok(())
    };
    match kind {
        Kind::Compiler => unreachable!("compile and check are dispatched before run_command"),
        Kind::Remote => Err(CliError::fatal(format!("{} is not supported in shorewallng; run shorewallng on the target system", command))),
        Kind::Export => Err(CliError::fatal("export (compiling for Shorewall-lite) is not supported in shorewallng; run shorewallng on the target system")),
        Kind::Update => Err(update_dropped()),
        Kind::Lifecycle => lifecycle::run(family, g, command, args, sys),
        Kind::Report => report_command(family, g, command, args, sys, out),
        Kind::Dynamic => dynamic::run(family, g, command, args, sys, out),
        Kind::Here => match command {
            "help" => {
                out.text(&usage(program, family));
                Ok(0)
            }
            "ipcalc" => {
                v4_only("ipcalc")?;
                addr::ipcalc(args)?.iter().for_each(|l| out.line(l));
                Ok(0)
            }
            "iprange" => {
                v4_only("iprange")?;
                addr::iprange(args)?.iter().for_each(|l| out.line(l));
                Ok(0)
            }
            "ipdecimal" => {
                v4_only("ipdecimal")?;
                addr::ipdecimal(args)?.iter().for_each(|l| out.line(l));
                Ok(0)
            }
            "version" => {
                let env = CliEnv::new(family, g)?;
                version_command(&env, sys, args, out).map(|()| 0)
            }
            "show" | "list" | "ls" => {
                let env = CliEnv::new(family, g)?;
                show::show(&env, g, sys, args, out)
            }
            _ => unreachable!("command table and dispatcher disagree on {}", command),
        },
    }
}

/// dump, hits and logwatch (lib.cli shorewall_cli: only_root, then
/// `get_config Yes No Yes`, which sets up the log).
fn report_command(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System, out: &mut Output) -> Result<u8, CliError> {
    if command == "hits" && family == Family::Ipv6 {
        return Err(CliError::fatal(format!("{} does not support the hits command", env::display_product(family))));
    }
    only_root(sys, command)?;
    let env = CliEnv::new(family, g)?;
    let cc = env::get_config(&env, g, sys, false)?;
    let mut rep = report::Rep::new(&env, &cc, g, sys);
    match command {
        "dump" => dump::dump(&mut rep, args, out)?,
        "hits" => {
            let l = log::setup_logread(&rep)?;
            log::hits(&rep, &l, args, out)?
        }
        "logwatch" => {
            let l = log::setup_logread(&rep)?;
            log::logwatch(&mut rep, &l, args)?
        }
        _ => unreachable!("not a report command: {}", command),
    }
    Ok(0)
}

/// The program's entry point: parse, dispatch, report errors.
pub fn main(argv0: &str, args: Vec<OsString>) -> ExitCode {
    let program = argv0.rsplit('/').next().unwrap_or(argv0).to_string();
    let default_family = Family::from_program_name(argv0);
    let report = |e: &CliError, family: Family| -> ExitCode {
        eprintln!("   ERROR: {}", e.msg);
        if e.usage {
            eprint!("{}", usage(&program, family));
        }
        ExitCode::from(e.status)
    };
    let (g, command, rest, passthrough) = match parse_globals(&args) {
        Ok(Invocation::Help) => {
            print!("{}", usage(&program, default_family));
            return ExitCode::SUCCESS;
        }
        Ok(Invocation::Version) => {
            println!("shorewallng {}", crate::VERSION);
            return ExitCode::SUCCESS;
        }
        Ok(Invocation::NoCommand) => {
            print!("{}", usage(&program, default_family));
            return ExitCode::from(1);
        }
        Ok(Invocation::Command { globals, command, args, passthrough }) => (globals, command, args, passthrough),
        Err(e) => return report(&e, default_family),
    };
    let family = g.family.unwrap_or(default_family);
    if matches!(command.as_str(), "compile" | "co" | "check" | "ck") {
        return compiler_command(argv0, &g, &command, &rest, &passthrough);
    }
    if let Some(p) = passthrough.first() {
        let e = CliError::fatal(format!("{} is only valid with compile and check", lossy(p)));
        return report(&e, family);
    }
    let rest: Vec<String> = rest.iter().map(lossy).collect();
    let mut out = Output::default();
    let r = run_command(argv0, &g, &command, &rest, &RealSystem, &mut out);
    out.flush();
    match r {
        Ok(status) => ExitCode::from(status),
        Err(e) => report(&e, family),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn cmd(v: &[&str]) -> (Globals, String, Vec<OsString>, Vec<OsString>) {
        match parse_globals(&os(v)).unwrap() {
            Invocation::Command { globals, command, args, passthrough } => (globals, command, args, passthrough),
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn clustered_global_flags() {
        let (g, c, a, p) = cmd(&["-vvT", "-xN", "show", "-x", "vardir"]);
        assert_eq!(g.verbose_offset, 2);
        assert_eq!(g.debugging, Some(Debugging::Trace));
        assert!(g.exact && g.nolock);
        assert_eq!(c, "show");
        assert_eq!(a, os(&["-x", "vardir"]));
        assert!(p.is_empty());
        let (g, ..) = cmd(&["-v2q", "-6", "-Dnftp", "status"]);
        assert_eq!(g.use_verbosity, Some(2));
        assert_eq!(g.verbose_offset, -1);
        assert_eq!(g.family, Some(Family::Ipv6));
        assert!(g.noroutes && g.fast && g.timestamp && g.nopager);
        assert_eq!(g.debugging, Some(Debugging::Debug));
        let (g, ..) = cmd(&["-v-1", "-V0", "x"]);
        assert_eq!(g.use_verbosity, Some(0));
        let (g, ..) = cmd(&["nolock", "-4", "--", "-x"]);
        assert!(g.nolock);
        assert_eq!(g.family, Some(Family::Ipv4));
    }

    #[test]
    fn long_options_and_passthrough() {
        let (g, c, a, p) = cmd(&["--family=6", "--rc", "/r", "--share-dir=/s", "-d", "/cfg", "--test", "--log-verbosity", "2", "compile", "out"]);
        assert_eq!(g.family, Some(Family::Ipv6));
        assert_eq!(g.rc, Some(PathBuf::from("/r")));
        assert_eq!(g.share_dir, Some(PathBuf::from("/s")));
        assert_eq!(c, "compile");
        assert_eq!(a, os(&["out"]));
        assert_eq!(p, os(&["-d", "/cfg", "--test", "--log-verbosity", "2"]));
        let (_, c, _, p) = cmd(&["-vd", "/cfg", "check"]);
        assert_eq!(c, "check");
        assert_eq!(p, os(&["-vd", "/cfg"]));
    }

    #[test]
    fn help_version_and_errors() {
        assert_eq!(parse_globals(&os(&[])).unwrap(), Invocation::NoCommand);
        assert_eq!(parse_globals(&os(&["-q"])).unwrap(), Invocation::NoCommand);
        assert_eq!(parse_globals(&os(&["--help"])).unwrap(), Invocation::Help);
        assert_eq!(parse_globals(&os(&["-h"])).unwrap(), Invocation::Help);
        assert_eq!(parse_globals(&os(&["-V"])).unwrap(), Invocation::Version);
        for a in [&["-e", "compile"][..], &["-ve", "show"], &["--export", "check"]] {
            let e = parse_globals(&os(a)).unwrap_err();
            assert!(e.msg.contains("not supported in shorewallng"), "{:?}: {}", a, e.msg);
            assert_eq!(e.status, 2);
        }
        assert!(parse_globals(&os(&["--family=5", "x"])).unwrap_err().usage);
        assert!(parse_globals(&os(&["-c"])).is_err());
        assert!(parse_globals(&os(&["-c", "/no/such/dir", "show"])).unwrap_err().msg.contains("does not exist"));
        let d = tempfile::tempdir().unwrap();
        let (g, ..) = cmd(&["-c", d.path().to_str().unwrap(), "show"]);
        assert_eq!(g.shorewalldir.as_deref(), Some(d.path()));
    }

    fn run(argv0: &str, g: &Globals, c: &str, a: &[&str]) -> Result<String, CliError> {
        let mut out = Output::default();
        let args: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        run_command(argv0, g, c, &args, &FakeSystem::new(), &mut out)?;
        Ok(out.contents().to_string())
    }

    #[test]
    fn dropped_and_dynamic_commands() {
        let g = Globals::default();
        for c in ["remote-start", "remote-restart", "remote-reload", "remote-getrc", "remote-getcaps"] {
            let e = run("shorewallng", &g, c, &["x"]).unwrap_err();
            assert_eq!(e.status, 2);
            assert!(e.msg.contains("not supported in shorewallng; run shorewallng on the target system"), "{}", e.msg);
        }
        assert!(run("shorewallng", &g, "export", &[]).unwrap_err().msg.contains("not supported"));
        assert!(run("shorewallng", &g, "update", &[]).unwrap_err().msg.contains("no longer supported"));
        // the dynamic commands (phase 13) need root
        let mut sys = FakeSystem::new();
        sys.uid = 1000;
        for c in dynamic::COMMANDS {
            let e = run_command("shorewallng", &g, c, &["x".to_string()], &sys, &mut Output::default()).unwrap_err();
            assert_eq!(e.msg, format!("The '{}' command may only be run by root", c));
        }
        let e = run("shorewallng", &g, "frobnicate", &[]).unwrap_err();
        assert_eq!(e.msg, "Invalid command: frobnicate");
    }

    #[test]
    fn pure_commands_and_family() {
        let g = Globals::default();
        assert_eq!(run("shorewallng", &g, "ipdecimal", &["10.0.0.1"]).unwrap(), "   167772161\n");
        assert_eq!(run("shorewallng", &g, "iprange", &["10.0.0.0-10.0.0.3"]).unwrap(), "10.0.0.0/30\n");
        assert!(run("shorewallng", &g, "ipcalc", &["10.0.0.1/8"]).unwrap().contains("BROADCAST=10.255.255.255"));
        let e = run("shorewallng6", &g, "ipcalc", &["10.0.0.1/8"]).unwrap_err();
        assert!(e.msg.contains("Shorewallng6 does not support the ipcalc command"));
        let g4 = Globals { family: Some(Family::Ipv4), ..Globals::default() };
        assert!(run("shorewallng6", &g4, "ipdecimal", &["1"]).is_ok());
    }

    #[test]
    fn usage_text() {
        let u4 = usage("shorewallng", Family::Ipv4);
        let u6 = usage("shorewallng6", Family::Ipv6);
        assert!(u4.contains("   ipcalc {") && !u6.contains("   ipcalc {"));
        assert!(u6.contains("<ip6tables match expression>"));
        assert!(!u4.contains("remote-") && !u4.contains("export") && !u4.contains("update"));
        assert_eq!(run("shorewallng", &Globals::default(), "help", &[]).unwrap(), u4);
        // every non-dropped command appears in the usage text
        for (n, k) in COMMANDS {
            // `blacklist!` is an undocumented form of blacklist in the shell too
            if !matches!(k, Kind::Remote | Kind::Export | Kind::Update) && *n != "blacklist!" {
                assert!(u4.contains(n), "{} missing from usage", n);
            }
        }
    }

    #[test]
    fn version_lines() {
        assert_eq!(compiled_by("/v/firewall", "compiled Sat Dec 12 by Shorewallng version 0.1.0", || unreachable!()), "/v/firewall was compiled Sat Dec 12 by Shorewallng version 0.1.0");
        assert_eq!(compiled_by("/v/firewall", "", || "5.2.9".into()), "/v/firewall was compiled by Shorewall version 5.2.9");
        let d = tempfile::tempdir().unwrap();
        let rc = d.path().join("rc");
        std::fs::write(&rc, format!("CONFDIR={0}\nVARLIB={0}\n", d.path().display())).unwrap();
        let g = Globals { rc: Some(rc), ..Globals::default() };
        assert_eq!(run("shorewallng", &g, "version", &[]).unwrap(), format!("{}\n", crate::VERSION));
        assert!(run("shorewallng", &g, "version", &["-a"]).unwrap().starts_with("shorewallng: "));
        assert!(run("shorewallng", &g, "version", &["-b"]).is_err());
        assert!(run("shorewallng", &g, "version", &["x"]).unwrap_err().msg.contains("Too many arguments: x"));
    }
}
