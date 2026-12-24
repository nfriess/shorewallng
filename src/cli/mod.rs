// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The command-line front end: the command table, usage and
//! the dispatcher. The command line itself is parsed in [`args`].

pub mod addr;
pub mod args;
pub mod dump;
pub mod dynamic;
pub mod env;
pub mod lifecycle;
pub mod lock;
pub mod log;
pub mod nft;
pub mod panic_hook;
pub mod report;
#[cfg(test)]
mod args_tests;
#[cfg(test)]
mod report_tests;
pub mod script;
pub mod show;
pub mod switch;
pub mod syslog;

use crate::config::migration;
use crate::diag::{Diag, ErrorKind};
use crate::family::Family;
use crate::options::Options;
use crate::system::{RealSystem, System};
use env::CliEnv;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// The exit statuses (GNU style):
///
/// | status | meaning |
/// |---|---|
/// | 0 | success |
/// | 1 | the command failed: a compile error, a failed script run, a lock that cannot be taken, a missing file or directory, a command that needs root, any other run-time error |
/// | 2 | usage error: the command line is wrong (no command, an invalid command or option, a missing or invalid option value, a missing, extra or malformed argument, options that may not be combined, a removed or replaced form) |
/// | 70 | internal error: a panic, reported by [`panic_hook`] (`EX_SOFTWARE`) |
///
/// Not errors, and passed on as they are: `status` (0 running, 3 stopped or
/// cleared, 4 unknown), `run` and `call` (the status of the command or
/// function, [`own_status`]) and `iptrace`/`noiptrace` (the status of the
/// first iptables run that failed). [`ExitKind::status`] is the one mapping
/// from an error to its status; a usage error prints its message, and the
/// usage text where it helps, on standard error.
pub mod status {
    pub const SUCCESS: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    /// `EX_SOFTWARE` from sysexits.h.
    pub const INTERNAL_ERROR: u8 = 70;
}

/// What kind of error ended a command; it decides the exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitKind {
    /// The command failed (status 1).
    Failure,
    /// The command line is wrong (status 2).
    Usage,
}

impl ExitKind {
    pub fn status(self) -> u8 {
        match self {
            ExitKind::Failure => status::FAILURE,
            ExitKind::Usage => status::USAGE,
        }
    }

    /// The kind of a compiler error: a usage error, or a failure.
    pub fn of(e: &crate::diag::Error) -> ExitKind {
        if e.kind() == Some(ErrorKind::Usage) {
            ExitKind::Usage
        } else {
            ExitKind::Failure
        }
    }
}

/// The status of a failed step that reports a status of its own (the
/// generated script, a user exit): 0 stays 0, anything else is a failure.
pub fn failure_status(st: i32) -> u8 {
    if st == 0 {
        status::SUCCESS
    } else {
        status::FAILURE
    }
}

/// The status of a command whose status is passed on (`run`, `call`): the
/// status itself, as the shell reports it (128 + signal for a signal).
/// One that does not fit an exit status is a failure.
pub fn own_status(st: i32) -> u8 {
    u8::try_from(st).unwrap_or(status::FAILURE)
}

/// A command-line argument as an error message shows it: control
/// characters escaped (a newline as `\n`, a tab as `\t`), so that the
/// message stays on one line.
pub fn shown(arg: &str) -> std::borrow::Cow<'_, str> {
    if arg.contains(char::is_control) {
        arg.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect::<String>().into()
    } else {
        arg.into()
    }
}

/// An error that ends the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub kind: ExitKind,
    pub msg: String,
    /// Print the usage text after the message.
    pub show_usage: bool,
}

impl CliError {
    /// A run-time failure: exit status 1.
    pub fn fatal(msg: impl Into<String>) -> CliError {
        CliError { kind: ExitKind::Failure, msg: msg.into(), show_usage: false }
    }

    /// A usage error: exit status 2.
    pub fn usage(msg: impl Into<String>) -> CliError {
        CliError { kind: ExitKind::Usage, msg: msg.into(), show_usage: false }
    }

    /// The exit status.
    pub fn status(&self) -> u8 {
        self.kind.status()
    }
}

impl From<crate::diag::Error> for CliError {
    fn from(e: crate::diag::Error) -> CliError {
        CliError { kind: ExitKind::of(&e), msg: e.to_string(), show_usage: false }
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

/// Global options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Globals {
    /// -4 / -6 / --family
    pub family: Option<Family>,
    /// -q / -v (each one step)
    pub verbose_offset: i32,
    /// --verbosity=N with N in -1..2
    pub use_verbosity: Option<i32>,
    /// -x: exact counters (`g_ipt_options=-xnv`)
    pub exact: bool,
    /// -f: fast restore
    pub fast: bool,
    /// -n: no routing changes
    pub noroutes: bool,
    /// -t: timestamp messages (not valid with compile and check)
    pub timestamp: bool,
    /// -p: no pager
    pub nopager: bool,
    pub debugging: Option<Debugging>,
    /// -N, --nolock: don't take the lock
    pub nolock: bool,
    /// -c <directory>
    pub shorewallngdir: Option<PathBuf>,
    /// --rc FILE
    pub rc: Option<PathBuf>,
    /// --share-dir DIR
    pub share_dir: Option<PathBuf>,
}

/// Standard output, through the pager when one is configured.
#[derive(Debug, Default)]
pub struct Output {
    /// The pager program and its arguments.
    pub pager: Option<Vec<String>>,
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
        if let Some((p, args)) = self.pager.as_deref().and_then(<[String]>::split_first) {
            if let Ok(mut child) = std::process::Command::new(p).args(args).stdin(std::process::Stdio::piped()).spawn() {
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

/// Refuse a command that needs root when the caller is not root.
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
    /// Commands that shorewallng does not have (remote commands, export,
    /// update); they fail with a message saying so.
    Remote,
    Export,
    Update,
}

/// The command table: every command word, with its aliases, and its kind.
const COMMANDS: &[(&str, Kind)] = &[
    ("compile", Kind::Compiler),
    ("check", Kind::Compiler),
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

/// The usage text, for the given family.
pub use args::usage;

/// `version [-a]`.
fn version_command(env: &CliEnv, sys: &dyn System, args: &[String], out: &mut Output) -> Result<(), CliError> {
    let (o, rest) = args::command_options("version", args)?;
    let all = o.has('a');
    if let Some(a) = rest.first() {
        return Err(CliError::usage(format!("Too many arguments: {}", a)));
    }
    if !all {
        out.line(crate::VERSION);
        return Ok(());
    }
    out.line(&format!("shorewallng: {} (derived from Shorewall 5.2.9)", crate::VERSION));
    let fw = env.firewall();
    if sys.euid() == 0 && fw.is_file() {
        env::check_vardir(&env.vardir, sys, false)?;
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
        format!("{} was compiled by version {}", firewall, version())
    }
}

/// Run `compile` or `check` with the parsed options.
fn compiler_command(mut opts: Options) -> ExitCode {
    // compile without an output file: `$VARDIR/firewall`
    let sys = RealSystem::new();
    let eg = Globals { rc: opts.rc.clone(), share_dir: opts.share_dir.clone(), ..Globals::default() };
    let env = CliEnv::new(opts.family, &eg);
    if opts.command == crate::options::Command::Compile && opts.output.is_none() && !opts.preview {
        match env.as_ref().map_err(Clone::clone).and_then(|env| env::check_vardir(&env.vardir, &sys, true).map(|_| env.firewall())) {
            Ok(fw) => opts.output = Some(fw),
            Err(e) => {
                eprintln!("   ERROR: {}", e.msg);
                return ExitCode::from(e.status());
            }
        }
    }
    // root runs the configuration's params file
    if let Some(dir) = opts.directory.clone().or_else(|| env.as_ref().ok().map(|e| e.confdir.clone())) {
        for w in env::config_dir_warnings(&dir, &sys) {
            eprintln!("   WARNING: {}", w);
        }
    }
    let diag = Diag::new(opts.verbosity);
    let mut ctx = crate::context::Ctx::new(opts, Box::new(sys), diag);
    match crate::compiler::compile(&mut ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("   ERROR: {}", e);
            ExitCode::from(ExitKind::of(&e).status())
        }
    }
}

/// Run one CLI command (everything but compile and check).
/// Returns the exit status.
pub fn run_command(argv0: &str, g: &Globals, command: &str, args: &[String], sys: &dyn System, out: &mut Output) -> Result<u8, CliError> {
    let family = g.family.unwrap_or_else(|| Family::from_program_name(argv0));
    let program = argv0.rsplit('/').next().unwrap_or(argv0);
    let kind = COMMANDS.iter().find(|(n, _)| *n == command).map(|(_, k)| *k).ok_or_else(|| args::invalid_command(command))?;
    let v4_only = |what: &str| -> Result<(), CliError> {
        if family == Family::Ipv6 {
            return Err(CliError::usage(format!("{} does not support the {} command", env::display_product(family), what)));
        }
        Ok(())
    };
    match kind {
        Kind::Compiler => unreachable!("compile and check are dispatched before run_command"),
        Kind::Remote => Err(CliError::usage(migration::remote_command(command))),
        Kind::Export => Err(CliError::usage(migration::export_command())),
        Kind::Update => Err(CliError::usage(migration::update(None))),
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

/// dump, hits and logwatch (only root, then the configuration, which
/// sets up the log). The command line is
/// checked first, so that a usage error is reported whoever runs it.
fn report_command(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System, out: &mut Output) -> Result<u8, CliError> {
    if command == "hits" && family == Family::Ipv6 {
        return Err(CliError::usage(format!("{} does not support the hits command", env::display_product(family))));
    }
    let (o, rest) = args::command_options(command, args)?;
    let interval = match command {
        "logwatch" => log::logwatch_interval(&rest)?,
        _ => match rest.first() {
            Some(a) => return Err(CliError::usage(format!("Too many arguments: {}", a))),
            None => 0,
        },
    };
    only_root(sys, command)?;
    let env = CliEnv::new(family, g)?;
    let cc = env::get_config(&env, g, sys, false)?;
    let mut rep = report::Rep::new(&env, &cc, g, sys);
    match command {
        "dump" => dump::dump(&mut rep, &o, out)?,
        "hits" => {
            let l = log::setup_logread(&rep, o.long_value("log-file"))?;
            log::hits(&rep, &l, o.has('t'), out)?
        }
        "logwatch" => {
            let l = log::setup_logread(&rep, o.long_value("log-file"))?;
            log::logwatch(&mut rep, &l, &o, interval)?
        }
        _ => unreachable!("not a report command: {}", command),
    }
    Ok(0)
}

/// The program's entry point: parse, dispatch, report errors.
pub fn main(argv0: &str, argv: Vec<OsString>) -> ExitCode {
    let program = argv0.rsplit('/').next().unwrap_or(argv0).to_string();
    let default_family = Family::from_program_name(argv0);
    let report = |e: &CliError, family: Family| -> ExitCode {
        eprintln!("   ERROR: {}", e.msg);
        if e.show_usage {
            eprint!("{}", usage(&program, family));
        }
        ExitCode::from(e.status())
    };
    let (g, command, rest) = match args::parse(argv0, argv) {
        Ok(args::Invocation::Help) => {
            print!("{}", usage(&program, default_family));
            return ExitCode::SUCCESS;
        }
        // the bare version, as the version command prints it
        Ok(args::Invocation::Version) => {
            println!("{}", crate::VERSION);
            return ExitCode::SUCCESS;
        }
        // a usage error: the text goes with the error, to standard error
        Ok(args::Invocation::NoCommand) => {
            eprint!("{}", usage(&program, default_family));
            return ExitCode::from(status::USAGE);
        }
        Ok(args::Invocation::CompilerHelp) => {
            print!("{}", args::compiler_usage(&program, default_family));
            return ExitCode::SUCCESS;
        }
        Ok(args::Invocation::Compiler(opts)) => return compiler_command(*opts),
        Ok(args::Invocation::Command { globals, command, args }) => (globals, command, args),
        Err(args::ArgError::Cli(e)) => return report(&e, default_family),
        Err(args::ArgError::Compiler(e)) => {
            eprintln!("shorewallng: {}", e);
            let kind = args::compiler_arg_error_kind(&e);
            if e.kind() == Some(ErrorKind::Usage) {
                eprint!("{}", args::compiler_usage(&program, default_family));
            }
            return ExitCode::from(kind.status());
        }
    };
    let family = g.family.unwrap_or(default_family);
    let mut out = Output::default();
    let r = run_command(argv0, &g, &command, &rest, &RealSystem::new(), &mut out);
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

    fn run(argv0: &str, g: &Globals, c: &str, a: &[&str]) -> Result<String, CliError> {
        let mut out = Output::default();
        let args: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        run_command(argv0, g, c, &args, &FakeSystem::new(), &mut out)?;
        Ok(out.contents().to_string())
    }

    #[test]
    fn arguments_in_messages_stay_on_one_line() {
        assert_eq!(shown("10.0.0.1"), "10.0.0.1");
        assert_eq!(shown("1.2.3.4\n"), "1.2.3.4\\n");
        assert_eq!(shown("a\tb\r\u{1}"), "a\\tb\\r\\u{1}");
        assert_eq!(shown("é 1"), "é 1");
    }

    #[test]
    fn dropped_and_dynamic_commands() {
        let g = Globals::default();
        for c in ["remote-start", "remote-restart", "remote-reload", "remote-getrc", "remote-getcaps"] {
            let e = run("shorewallng", &g, c, &["x"]).unwrap_err();
            assert_eq!(e.status(), 2);
            assert!(e.msg.contains("not supported in shorewallng; run shorewallng on the target system"), "{}", e.msg);
        }
        assert!(run("shorewallng", &g, "export", &[]).unwrap_err().msg.contains("not supported"));
        assert!(run("shorewallng", &g, "update", &[]).unwrap_err().msg.starts_with("the update command is no longer supported; "));
        // the dynamic commands need root
        let mut sys = FakeSystem::new();
        sys.uid = 1000;
        for c in dynamic::COMMANDS {
            let args: Vec<String> = if matches!(*c, "open" | "close") { vec!["all".into(), "all".into()] } else { vec!["x".into()] };
            let e = run_command("shorewallng", &g, c, &args, &sys, &mut Output::default()).unwrap_err();
            assert_eq!(e.msg, format!("The '{}' command may only be run by root", c));
            assert_eq!(e.status(), 1);
        }
        // a usage error comes first, whoever runs the command
        for (c, a, msg) in [("open", &["x"][..], "Too few parameters"), ("logwatch", &["-30"], "logwatch -- -30"), ("restart", &["-z"], "-z"), ("stop", &["now"], "Too many arguments")] {
            let args: Vec<String> = a.iter().map(|s| s.to_string()).collect();
            let e = run_command("shorewallng", &g, c, &args, &sys, &mut Output::default()).unwrap_err();
            assert_eq!(e.status(), 2, "{} {:?}: {}", c, a, e.msg);
            assert!(e.msg.contains(msg), "{} {:?}: {}", c, a, e.msg);
        }
        let e = run("shorewallng", &g, "frobnicate", &[]).unwrap_err();
        assert_eq!(e.msg, "Invalid command: frobnicate");
        // the dropped abbreviations and the legacy `nolock` name the new form
        assert_eq!(run("shorewallng", &g, "co", &[]).unwrap_err().msg, "Invalid command: co; use compile");
        assert_eq!(run("shorewallng", &g, "nolock", &[]).unwrap_err().msg, "Invalid command: nolock; use --nolock or -N");
    }

    #[test]
    fn passed_on_statuses() {
        for st in [0, 1, 2, 3, 70, 127, 143, 255] {
            assert_eq!(i32::from(own_status(st)), st);
        }
        // a status that cannot be an exit status is a failure
        for st in [-1, 256, i32::MAX] {
            assert_eq!(own_status(st), status::FAILURE);
        }
        assert_eq!((failure_status(0), failure_status(2), failure_status(143)), (0, 1, 1));
    }

    #[test]
    fn pure_commands_and_family() {
        let g = Globals::default();
        assert_eq!(run("shorewallng", &g, "ipdecimal", &["10.0.0.1"]).unwrap(), "   167772161\n");
        assert_eq!(run("shorewallng", &g, "iprange", &["10.0.0.0-10.0.0.3"]).unwrap(), "10.0.0.0/30\n");
        assert!(run("shorewallng", &g, "ipcalc", &["10.0.0.1/8"]).unwrap().contains("BROADCAST=10.255.255.255"));
        let e = run("shorewallng6", &g, "ipcalc", &["10.0.0.1/8"]).unwrap_err();
        assert!(e.msg.contains("shorewallng6 does not support the ipcalc command"));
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
        assert_eq!(compiled_by("/v/firewall", "compiled Sat Dec 12 by shorewallng version 1.0.0", || unreachable!()), "/v/firewall was compiled Sat Dec 12 by shorewallng version 1.0.0");
        assert_eq!(compiled_by("/v/firewall", "", || "1.0.0".into()), "/v/firewall was compiled by version 1.0.0");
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
