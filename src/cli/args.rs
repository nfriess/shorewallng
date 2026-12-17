// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The command line: one option table ([`OPTIONS`]) and one parser on
//! lexopt for the global options, the `compile`/`check` options and the
//! options of each command (Perl/shell: lib.cli shorewall_cli's option loop,
//! the per-command option loops, and compiler.pl's options).
//!
//! The global parser reads options up to the command word. A command with
//! options reads them with a fresh parser ([`command_options`]) up to its
//! first operand; the rest goes to the command untouched. `compile` and
//! `check` take options anywhere, as before, and build [`Options`]
//! directly.

use super::{CliError, Debugging, ExitKind, Globals};
use crate::diag::{Error, ErrorKind};
use crate::family::Family;
use crate::options::{Command, Options};
use lexopt::prelude::*;
use std::ffi::OsString;
use std::path::PathBuf;

/// What an option of the global or the compile/check part does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Id {
    Family4,
    Family6,
    Family,
    Quiet,
    Verbose,
    Verbosity,
    Timestamp,
    Trace,
    Debug,
    NoLock,
    Exact,
    NoRoutes,
    Fast,
    NoPager,
    ConfigDir,
    Rc,
    ShareDir,
    Help,
    Version,
    Preview,
    Test,
    ConfigPath,
    Capabilities,
    /// An option of a command; the command reads it by its letter.
    Letter,
    /// `--log-file=PATH` of the log commands: the packet log to read.
    LogFile,
}

/// Where an option is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// A global option (before the command) that has no effect with
    /// `compile` and `check`: a usage error with them.
    Global,
    /// A global option that also applies to `compile` and `check`, given
    /// before the command only.
    GlobalAll,
    /// A global option that is also a `compile`/`check` option.
    Shared,
    /// A `compile`/`check` option; also accepted before `compile` or
    /// `check`, and an error before any other command.
    Compiler,
    /// An option of the named commands, after the command word.
    Command(&'static [&'static str]),
}

/// One row of the option table.
#[derive(Debug)]
pub struct Opt {
    pub short: Option<char>,
    pub long: Option<&'static str>,
    /// The value's name in help texts, or `None` for a flag.
    pub value: Option<&'static str>,
    pub scope: Scope,
    pub id: Id,
    /// Accepted and ignored, for compatibility with Shorewall.
    pub ignored: bool,
    pub help: &'static str,
}

const fn opt(short: Option<char>, long: Option<&'static str>, value: Option<&'static str>, scope: Scope, id: Id, help: &'static str) -> Opt {
    Opt { short, long, value, scope, id, ignored: false, help }
}

const fn flag(c: char, commands: &'static [&'static str], help: &'static str) -> Opt {
    opt(Some(c), None, None, Scope::Command(commands), Id::Letter, help)
}

const fn ignored(c: char, commands: &'static [&'static str], help: &'static str) -> Opt {
    Opt { short: Some(c), long: None, value: None, scope: Scope::Command(commands), id: Id::Letter, ignored: true, help }
}

const SHOW: &[&str] = &["show", "list", "ls"];
const RESTART: &[&str] = &["restart", "reload"];
const START_RESTART: &[&str] = &["start", "restart", "reload"];
const SAFE: &[&str] = &["safe-start", "safe-restart", "safe-reload"];
/// The commands that read the packet log.
const LOG_READERS: &[&str] = &["show", "list", "ls", "dump", "hits", "logwatch"];

/// Every option of the command line.
pub const OPTIONS: &[Opt] = &[
    // global options; those of scope Shared and Compiler are also
    // compile/check options. The help texts are those of the usage text
    // ({tool}: iptables or ip6tables; {program}: the program's name).
    opt(Some('4'), None, None, Scope::Shared, Id::Family4, "IPv4"),
    opt(Some('6'), None, None, Scope::Shared, Id::Family6, "IPv6 (the default when run as shorewallng6)"),
    opt(None, Some("family"), Some("4|6"), Scope::Shared, Id::Family, "The address family"),
    opt(Some('q'), None, None, Scope::Shared, Id::Quiet, "Less output (repeatable)"),
    opt(None, Some("quiet"), None, Scope::Compiler, Id::Quiet, "Less output (repeatable)"),
    opt(Some('v'), None, None, Scope::Shared, Id::Verbose, "More output (repeatable)"),
    opt(None, Some("verbose"), None, Scope::Compiler, Id::Verbose, "More output (repeatable)"),
    opt(None, Some("verbosity"), Some("N"), Scope::GlobalAll, Id::Verbosity, "Run at VERBOSITY N (-1, 0, 1 or 2)"),
    opt(Some('t'), None, None, Scope::Global, Id::Timestamp, "Timestamp all messages"),
    opt(Some('T'), None, None, Scope::Global, Id::Trace, "Direct the generated script to produce a shell trace to standard error"),
    opt(Some('D'), None, None, Scope::Global, Id::Debug, "Debug {tool} commands"),
    opt(Some('N'), Some("nolock"), None, Scope::Global, Id::NoLock, "Don't take the {program} lock"),
    opt(Some('x'), None, None, Scope::Global, Id::Exact, "Exact packet and byte counters"),
    opt(Some('n'), None, None, Scope::Global, Id::NoRoutes, "Don't change the routing"),
    opt(Some('f'), None, None, Scope::Global, Id::Fast, "Don't recompile if $VARDIR/firewall is up to date"),
    opt(Some('p'), None, None, Scope::Global, Id::NoPager, "Don't use a pager"),
    opt(Some('c'), None, Some("DIR"), Scope::Shared, Id::ConfigDir, "The configuration directory"),
    opt(None, Some("rc"), Some("FILE"), Scope::Shared, Id::Rc, "Read the installation paths from FILE"),
    opt(None, Some("share-dir"), Some("DIR"), Scope::Shared, Id::ShareDir, "Use DIR instead of <SHAREDIR>/shorewallng for shared files"),
    opt(Some('h'), Some("help"), None, Scope::Shared, Id::Help, "Print this text"),
    opt(Some('V'), Some("version"), None, Scope::Shared, Id::Version, "Print the version"),
    // compile and check only
    opt(Some('r'), Some("preview"), None, Scope::Compiler, Id::Preview, "(check) Print the ruleset instead of compiling"),
    opt(None, Some("test"), None, Scope::Compiler, Id::Test, "Deterministic output (no timestamps or versions)"),
    opt(None, Some("config-path"), Some("PATH"), Scope::Compiler, Id::ConfigPath, "Override CONFIG_PATH"),
    opt(None, Some("capabilities"), Some("FILE"), Scope::Compiler, Id::Capabilities, "Read the capabilities from FILE (default: a capabilities file in the configuration directory)"),
    // the commands' options
    flag('b', SHOW, "only the rules that matched packets"),
    flag('x', SHOW, "exact packet and byte counters"),
    flag('l', SHOW, "rule numbers"),
    flag('m', SHOW, "MAC addresses in the log"),
    flag('f', SHOW, "write a capabilities file (capabilities); file names (config)"),
    flag('c', SHOW, "the route cache (routing)"),
    flag('v', SHOW, "more output (repeatable)"),
    opt(Some('t'), None, Some("TABLE"), Scope::Command(SHOW), Id::Letter, "the table: filter, mangle, nat or raw"),
    flag('x', &["dump"], "exact packet and byte counters"),
    flag('l', &["dump"], "rule numbers"),
    flag('m', &["dump"], "MAC addresses in the log"),
    flag('c', &["dump"], "the route cache"),
    flag('t', &["hits"], "today's hits only"),
    flag('m', &["logwatch"], "MAC addresses in the log"),
    flag('v', &["logwatch"], "more output (repeatable)"),
    flag('q', &["logwatch"], "less output (repeatable)"),
    flag('a', &["version"], "how $VARDIR/firewall was compiled"),
    flag('i', &["status"], "the state of the optional interfaces"),
    flag('f', START_RESTART, "use $VARDIR/firewall if it is up to date"),
    flag('p', START_RESTART, "purge the conntrack table"),
    flag('c', START_RESTART, "compile even if $VARDIR/firewall is up to date"),
    flag('C', START_RESTART, "restore the packet and byte counters"),
    flag('n', RESTART, "don't change the routing"),
    ignored('d', START_RESTART, "accepted and ignored"),
    ignored('T', START_RESTART, "accepted and ignored"),
    ignored('D', START_RESTART, "accepted and ignored"),
    ignored('i', RESTART, "accepted and ignored"),
    flag('n', &["restore"], "don't change the routing"),
    flag('p', &["restore"], "purge the conntrack table"),
    flag('C', &["restore"], "restore the packet and byte counters"),
    flag('C', &["save"], "save the packet and byte counters"),
    flag('n', &["try"], "don't change the routing"),
    flag('n', SAFE, "don't change the routing"),
    opt(Some('t'), None, Some("TIMEOUT"), Scope::Command(SAFE), Id::Letter, "seconds to wait for the confirmation (s, m or h suffix)"),
    opt(None, Some("log-file"), Some("PATH"), Scope::Command(LOG_READERS), Id::LogFile, "read the packet log from PATH (show log, dump, hits, logwatch)"),
];

fn options() -> impl Iterator<Item = &'static Opt> {
    OPTIONS.iter()
}

/// The commands that have options of their own.
pub fn commands_with_options() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for o in options() {
        if let Scope::Command(cs) = o.scope {
            for c in cs {
                if !v.contains(c) {
                    v.push(c);
                }
            }
        }
    }
    v
}

/// The commands and their arguments, for the usage text (indented there).
/// The options of a command are listed with it
/// (`table_matches_the_usage_text` checks them against the table).
/// `{tool}`: iptables or ip6tables. The lines marked `4|` are for IPv4
/// only.
const COMMAND_LIST: &str = "\
add <interface>[:<host-list>] ... <zone>
add <zone> <host-list>
allow [ from | to ] <address> ...
blacklist[!] <address> [ <option> ... ]
call <function> [ <parameter> ... ]
check [ <options> ] [ <directory> ]
clear
compile [ <options> ] [ [ <directory> ] <output file> ]
close { <open number> | <source> <dest> [ <protocol> [ <port> ] ] }
delete <interface>[:<host-list>] ... <zone>
delete <zone> <host-list>
disable { <interface> | <provider> }
drop [ from | to ] <address> ...
dump [ -x ] [ -l ] [ -m ] [ -c ] [ --log-file=<path> ]
enable { <interface> | <provider> }
forget [ <file name> ]
help
hits [ -t ] [ --log-file=<path> ]
4|ipcalc { <address>/<vlsm> | <address> <netmask> }
4|ipdecimal { <address> | <integer> }
4|iprange <address>-<address>
iptrace <{tool} match expression>
logdrop [ from | to ] <address> ...
logreject [ from | to ] <address> ...
logwatch [ -m ] [ -v ] [ -q ] [ --log-file=<path> ] [ <refresh interval> ]
noiptrace <{tool} match expression>
open <source> <dest> [ <protocol> [ <port> ] ]
reenable { <interface> | <provider> }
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
[ show | list | ls ] [ -b ] [ -x ] [ -l ] [ -v ] [ -t {filter|mangle|nat|raw} ] [ {chain [<chain> [ <chain> ... ]} ]
[ show | list | ls ] actions
[ show | list | ls ] action <action>
[ show | list | ls ] arptables
[ show | list | ls ] [ -f ] capabilities
[ show | list | ls ] [ -x ] {bl|blacklists}
[ show | list | ls ] {classifiers|filters}
[ show | list | ls ] [ -f ] config
[ show | list | ls ] connections [ <filter parameter> ... ]
[ show | list | ls ] dynamic [ <zone> ]
[ show | list | ls ] event [ <event> ...]
[ show | list | ls ] events
[ show | list | ls ] ip
4|[ show | list | ls ] ipa
[ show | list | ls ] ipsec
[ show | list | ls ] [ -m ] [ --log-file=<path> ] log [<regex>]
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
";

/// The names of a group of rows (same option, one section): the short
/// names first, then the long ones, each with its value.
fn option_names(rows: &[&Opt]) -> String {
    let shorts = rows.iter().filter_map(|o| o.short.map(|c| (c, o.value)));
    let longs = rows.iter().filter_map(|o| o.long.map(|l| (l, o.value)));
    let mut names: Vec<String> = shorts.map(|(c, v)| v.map_or(format!("-{}", c), |v| format!("-{} {}", c, v))).collect();
    names.extend(longs.map(|(l, v)| v.map_or(format!("--{}", l), |v| format!("--{}={}", l, v))));
    names.join(", ")
}

/// The option lines of a section: the rows that `select` picks, those of
/// one option together, in table order.
fn option_lines(select: impl Fn(&Opt) -> bool) -> Vec<(String, &'static str)> {
    let mut ids: Vec<Id> = Vec::new();
    for o in options().filter(|o| select(o)) {
        if !ids.contains(&o.id) {
            ids.push(o.id);
        }
    }
    ids.iter()
        .map(|id| {
            let rows: Vec<&Opt> = options().filter(|o| select(o) && o.id == *id).collect();
            (option_names(&rows), rows[0].help)
        })
        .collect()
}

fn global_lines() -> Vec<(String, &'static str)> {
    option_lines(|o| matches!(o.scope, Scope::Global | Scope::GlobalAll | Scope::Shared))
}

fn compiler_lines() -> Vec<(String, &'static str)> {
    option_lines(|o| matches!(o.scope, Scope::Shared | Scope::Compiler))
}

/// The width of the option column: the same in every section.
fn name_width() -> usize {
    global_lines().iter().chain(compiler_lines().iter()).map(|(n, _)| n.len()).max().unwrap_or(0) + 2
}

fn render_lines(lines: &[(String, &str)], program: &str, family: Family) -> String {
    let w = name_width();
    lines.iter().map(|(n, h)| format!("  {:w$}{}\n", n, h.replace("{tool}", family.tool_name()).replace("{program}", program), w = w)).collect()
}

/// The compile/check section of the usage text (`compile --help`).
fn compiler_section(program: &str, family: Family) -> String {
    format!(
        "compile and check:
  {program} [ <global options> ] compile [ <options> ] [ [ <directory> ] <output file> ]
  {program} [ <global options> ] check [ <options> ] [ <directory> ]
Options of compile and check (also accepted before the command):
{}",
        render_lines(&compiler_lines(), program, family)
    )
}

/// The usage text (lib.cli usage), rendered from [`OPTIONS`]: the global
/// options, the commands, and the compile/check section. `help` prints it.
pub fn usage(program: &str, family: Family) -> String {
    let no_effect: Vec<String> = options().filter(|o| o.scope == Scope::Global).map(|o| name_of(o, true)).collect();
    // invariant: OPTIONS is a fixed table with global-only options (-q, -v,
    // -N, ...); every usage test renders it
    let (last, first) = no_effect.split_last().expect("global options without effect on the compiler");
    let commands: String = COMMAND_LIST
        .lines()
        .filter_map(|l| match l.strip_prefix("4|") {
            Some(l) => (family == Family::Ipv4).then_some(l),
            None => Some(l),
        })
        .map(|l| format!("   {}\n", l.replace("{tool}", family.tool_name())))
        .collect();
    format!(
        "Usage: {program} [ <global options> ] <command> [ <options> ] [ <arguments> ]

Global options:
{}  ({} and {} are not valid with compile and check)

where <command> is one of:
{}
{}",
        render_lines(&global_lines(), program, family),
        first.join(", "),
        last,
        commands,
        compiler_section(program, family)
    )
}

/// `compile --help` and `check --help`: the compile/check section of the
/// usage text, and where to find the rest.
pub fn compiler_usage(program: &str, family: Family) -> String {
    format!("{}\n'{} help' lists the other commands and the global options.\n", compiler_section(program, family), program)
}

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Invocation {
    /// The usage text.
    Help,
    Version,
    /// No command: the usage text, exit status 2.
    NoCommand,
    /// `compile --help`, `check --help`.
    CompilerHelp,
    /// `compile` or `check`, ready to run.
    Compiler(Box<Options>),
    /// Any other command, with the arguments after the command word.
    Command { globals: Globals, command: String, args: Vec<String> },
}

/// A command-line error.
#[derive(Debug)]
pub enum ArgError {
    /// Before the command, or in a command's options.
    Cli(CliError),
    /// `compile`/`check`: printed with the compile/check usage text when it
    /// is a usage error.
    Compiler(Error),
}

/// The kind of a `compile`/`check` command-line error: a directory that does
/// not exist is a failure (as before the command); every other one is a
/// usage error.
pub fn compiler_arg_error_kind(e: &Error) -> ExitKind {
    if e.kind() == Some(ErrorKind::File) {
        ExitKind::Failure
    } else {
        ExitKind::Usage
    }
}

impl From<CliError> for ArgError {
    fn from(e: CliError) -> ArgError {
        ArgError::Cli(e)
    }
}

fn lossy(a: &OsString) -> String {
    a.to_string_lossy().into_owned()
}

fn find_short(c: char, global: bool, command: Option<&str>) -> Option<&'static Opt> {
    options().find(|o| o.short == Some(c) && in_scope(o, global, command))
}

fn find_long(name: &str, global: bool, command: Option<&str>) -> Option<&'static Opt> {
    options().find(|o| o.long == Some(name) && in_scope(o, global, command))
}

/// Is the option valid before the command (`global`), or among the
/// compile/check options (`command` = "compile"), or among a command's?
fn in_scope(o: &Opt, global: bool, command: Option<&str>) -> bool {
    match (o.scope, command) {
        (Scope::Command(cs), Some(c)) => cs.contains(&c),
        (Scope::Command(_), None) => false,
        (Scope::Global | Scope::GlobalAll, _) => global,
        (Scope::Shared | Scope::Compiler, Some("compile")) => true,
        (Scope::Shared | Scope::Compiler, _) => global,
    }
}

fn name_of(o: &Opt, short: bool) -> String {
    match (short, o.short, o.long) {
        (true, Some(c), _) | (false, Some(c), None) => format!("-{}", c),
        (_, _, Some(l)) => format!("--{}", l),
        _ => unreachable!("an option without a name"),
    }
}

fn export_dropped() -> String {
    "-e/--export (compiling for Shorewall-lite) is not supported in shorewallng; compile on the target system instead".to_string()
}

pub fn update_dropped() -> String {
    "--update is no longer supported; convert the configuration with Shorewall 5.2's 'shorewall update' first".to_string()
}

/// `-d` and `--directory` (removed; `-c` names the directory).
fn directory_removed(name: &str) -> String {
    format!("invalid option '{}': use -c <directory>", name)
}

const VERBOSITY_HINT: &str = "use --verbosity=N instead of -vN";

/// The message for lexopt's errors, in the CLI's words where it has them.
fn lex_message(e: lexopt::Error) -> String {
    match e {
        lexopt::Error::MissingValue { option: Some(o) } => format!("The {} option requires a value", o),
        lexopt::Error::UnexpectedOption(o) => format!("invalid option '{}'", o),
        other => other.to_string(),
    }
}

fn usage_error(msg: impl Into<String>) -> Error {
    Error::config(ErrorKind::Usage, msg, None)
}

/// The error for a `-c` directory that does not exist: a failure, except
/// for the replaced form `-cq DIR`, a usage error with a hint (a `-c` value
/// that is the rest of a cluster, made of option letters).
fn config_dir_error(msg: String, attached: bool, v: &str) -> CliError {
    if attached && !v.is_empty() && v.chars().all(|c| c.is_ascii_alphabetic()) {
        CliError::usage(format!("{}: the rest of a cluster after -c is the directory; for -c{} DIR use -{}c DIR", msg, v, v))
    } else {
        CliError::fatal(msg)
    }
}

/// A directory option or argument: it must exist; the result is absolute.
fn existing_dir(d: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(d);
    if !p.is_dir() {
        return Err(if p.exists() { format!("{} is not a directory", d) } else { format!("Directory {} does not exist", d) });
    }
    Ok(std::path::absolute(&p).unwrap_or(p))
}

fn parse_family(v: &str) -> Result<Family, String> {
    v.parse::<u32>().ok().and_then(Family::from_number).ok_or_else(|| format!("invalid family '{}' (must be 4 or 6)", v))
}

/// A command word that stands for a replaced form, with the new form.
fn replaced_command(word: &str) -> Option<&'static str> {
    match word {
        "nolock" => Some("use --nolock or -N"),
        "co" => Some("use compile"),
        "ck" => Some("use check"),
        "-" => Some("use -- to end the options"),
        _ => None,
    }
}

/// `Invalid command: <word>`, with the new form of a replaced one.
pub fn invalid_command(word: &str) -> CliError {
    match replaced_command(word) {
        Some(hint) => CliError::usage(format!("Invalid command: {}; {}", word, hint)),
        None => CliError::usage(format!("Invalid command: {}", word)),
    }
}

/// A compile/check option given before the command: the row, whether its
/// short name was used, and its value.
type CompilerOpt = (&'static Opt, bool, Option<OsString>);

/// Parse the whole command line. `argv0` selects the default family.
// Perl/shell: lib.cli shorewall_cli (the global option loop)
pub fn parse(argv0: &str, args: Vec<OsString>) -> Result<Invocation, ArgError> {
    let mut p = lexopt::Parser::from_args(args);
    let mut g = Globals::default();
    // compile/check options before the command
    let mut pre: Vec<CompilerOpt> = Vec::new();
    // the first global option that has no effect with compile and check
    let mut no_effect: Option<String> = None;
    // the previous short option, and whether more letters followed it in its cluster
    let mut prev: Option<(char, bool)> = None;
    let fatal = |msg: String| ArgError::Cli(CliError::usage(msg));
    loop {
        let arg = p.next().map_err(|e| fatal(lex_message(e)))?;
        let Some(arg) = arg else { return Ok(Invocation::NoCommand) };
        let o = match arg {
            Value(word) => {
                let command = lossy(&word);
                let rest: Vec<OsString> = p.raw_args().map_err(|e| fatal(lex_message(e)))?.collect();
                if replaced_command(&command).is_some() {
                    return Err(invalid_command(&command).into());
                }
                if command == "compile" || command == "check" {
                    if let Some(name) = no_effect {
                        return Err(ArgError::Compiler(usage_error(format!("the global {} option is not valid with compile or check", name))));
                    }
                    return compiler(argv0, &command, &g, pre, rest).map_err(ArgError::Compiler);
                }
                if let Some((o, short, _)) = pre.first() {
                    return Err(fatal(format!("{} is only valid with compile and check", name_of(o, *short))));
                }
                return Ok(Invocation::Command { globals: g, command, args: rest.iter().map(lossy).collect() });
            }
            Short(c) => {
                let more = p.try_raw_args().is_none();
                let after_v = matches!(prev, Some(('v' | 'V', true)));
                let in_cluster = more || prev.is_some_and(|(_, m)| m);
                prev = Some((c, more));
                match c {
                    'V' if in_cluster => {
                        let rest = if more { p.optional_value().map(|v| lossy(&v)).unwrap_or_default() } else { String::new() };
                        if rest.starts_with(|d: char| d.is_ascii_digit() || d == '-') {
                            return Err(fatal(format!("invalid option '-V{}': {}", rest, VERBOSITY_HINT)));
                        }
                        return Err(fatal("invalid option '-V' in a cluster of options: -V means --version; use -v for more output".into()));
                    }
                    'e' => return Err(fatal(export_dropped())),
                    'd' => return Err(fatal(directory_removed("-d"))),
                    d if after_v && (d == '-' || (d.is_ascii_digit() && d != '4' && d != '6')) => {
                        let rest = if more { p.optional_value().map(|v| lossy(&v)).unwrap_or_default() } else { String::new() };
                        return Err(fatal(format!("invalid option '-v{}{}': {}", d, rest, VERBOSITY_HINT)));
                    }
                    '-' => return Err(fatal("invalid option '-' in a cluster of options: use -- on its own to end the options".into())),
                    _ => {}
                }
                let o = find_short(c, true, None).ok_or_else(|| fatal(format!("invalid option '-{}'", c)))?;
                (o, true)
            }
            Long(name) => {
                prev = None;
                match name {
                    "export" => return Err(fatal(export_dropped())),
                    "update" => return Err(fatal(update_dropped())),
                    "directory" => return Err(fatal(directory_removed("--directory"))),
                    _ => {}
                }
                let o = find_long(name, true, None).ok_or_else(|| fatal(format!("invalid option '--{}'", name)))?;
                (o, false)
            }
        };
        let (o, short) = o;
        // the value is the rest of a cluster (`-cq DIR`: Shorewall ignored the `q`)
        let attached = short && o.value.is_some() && p.try_raw_args().is_none();
        let value = match o.value {
            Some(_) => Some(p.value().map_err(|e| fatal(lex_message(e)))?),
            None => None,
        };
        if o.scope == Scope::Compiler {
            pre.push((o, short, value));
            continue;
        }
        if o.scope == Scope::Global && no_effect.is_none() {
            no_effect = Some(name_of(o, short));
        }
        let v = value.as_ref().map(lossy).unwrap_or_default();
        match o.id {
            Id::Help => return Ok(Invocation::Help),
            Id::Version => return Ok(Invocation::Version),
            Id::Family4 => g.family = Some(Family::Ipv4),
            Id::Family6 => g.family = Some(Family::Ipv6),
            Id::Family => g.family = Some(parse_family(&v).map_err(|m| ArgError::Cli(CliError { show_usage: true, ..CliError::usage(m) }))?),
            Id::Quiet => g.verbose_offset -= 1,
            Id::Verbose => {
                g.verbose_offset += 1;
                g.use_verbosity = None;
            }
            Id::Verbosity => {
                let n = v.parse::<i32>().ok().filter(|n| (-1..=2).contains(n)).ok_or_else(|| fatal(format!("invalid verbosity '{}' (must be -1, 0, 1 or 2)", v)))?;
                g.use_verbosity = Some(n);
            }
            Id::Timestamp => g.timestamp = true,
            Id::Trace => g.debugging = Some(Debugging::Trace),
            Id::Debug => g.debugging = Some(Debugging::Debug),
            Id::NoLock => g.nolock = true,
            Id::Exact => g.exact = true,
            Id::NoRoutes => g.noroutes = true,
            Id::Fast => g.fast = true,
            Id::NoPager => g.nopager = true,
            Id::ConfigDir => g.shorewalldir = Some(existing_dir(&v).map_err(|m| ArgError::Cli(config_dir_error(m, attached, &v)))?),
            Id::Rc => g.rc = value.map(PathBuf::from),
            Id::ShareDir => g.share_dir = value.map(PathBuf::from),
            Id::Preview | Id::Test | Id::ConfigPath | Id::Capabilities | Id::Letter | Id::LogFile => unreachable!("not a global option: {:?}", o.id),
        }
    }
}

/// The options of `compile` and `check`: the global ones that apply, then
/// those given before the command, then those after it (anywhere among
/// the operands).
// Perl: compiler.pl (option processing); the interface is new in shorewallng.
fn compiler(argv0: &str, command: &str, g: &Globals, pre: Vec<CompilerOpt>, rest: Vec<OsString>) -> Result<Invocation, Error> {
    let command = if command == "compile" { Command::Compile } else { Command::Check };
    let mut o = Options::new(command, Family::from_program_name(argv0));
    if let Some(f) = g.family {
        o.family = f;
    }
    // the global -v and -q, one step each
    for _ in 0..g.verbose_offset.max(0) {
        o.verbosity = o.verbosity.saturating_add(1).min(3);
    }
    for _ in 0..(-g.verbose_offset).max(0) {
        o.verbosity = o.verbosity.saturating_sub(1).max(-1);
    }
    o.directory = g.shorewalldir.clone();
    o.rc = g.rc.clone();
    o.share_dir = g.share_dir.clone();
    // lexopt's own messages, as before
    let lex = |e: lexopt::Error| usage_error(e.to_string());
    let mut items = pre.into_iter();
    let mut positional: Vec<String> = Vec::new();
    let mut p = lexopt::Parser::from_args(rest);
    // Shorewall's `check -r`
    let mut r_flag = false;
    loop {
        // the options before the command first, then this parser's
        let item = if let Some(item) = items.next() {
            item
        } else {
            let Some(arg) = p.next().map_err(lex)? else { break };
            let (opt, short) = match arg {
                Value(v) => {
                    positional.push(v.string().map_err(lex)?);
                    continue;
                }
                Short('e') | Long("export") => return Err(Error::config(ErrorKind::Dropped, export_dropped(), None)),
                Short('u') | Long("update") => return Err(Error::config(ErrorKind::Dropped, update_dropped(), None)),
                Short('d') => return Err(usage_error(directory_removed("-d"))),
                Long("directory") => return Err(usage_error(directory_removed("--directory"))),
                Short(c) => (find_short(c, false, Some("compile")).ok_or_else(|| usage_error(format!("invalid option '-{}'", c)))?, true),
                Long(l) => (find_long(l, false, Some("compile")).ok_or_else(|| usage_error(format!("invalid option '--{}'", l)))?, false),
            };
            let value = match opt.value {
                Some(_) => Some(p.value().map_err(lex)?),
                None => None,
            };
            (opt, short, value)
        };
        let (opt, short, value) = item;
        let v = value.as_ref().map(lossy).unwrap_or_default();
        match opt.id {
            Id::Help => return Ok(Invocation::CompilerHelp),
            Id::Version => return Ok(Invocation::Version),
            Id::Family4 => o.family = Family::Ipv4,
            Id::Family6 => o.family = Family::Ipv6,
            Id::Family => o.family = parse_family(&v).map_err(usage_error)?,
            Id::Verbose => o.verbosity = o.verbosity.saturating_add(1).min(3),
            Id::Quiet => o.verbosity = o.verbosity.saturating_sub(1).max(-1),
            Id::ConfigDir => o.directory = Some(existing_dir(&v).map_err(|m| Error::config(ErrorKind::File, m, None))?),
            Id::Rc => o.rc = value.map(PathBuf::from),
            Id::ShareDir => o.share_dir = value.map(PathBuf::from),
            Id::Preview => {
                o.preview = true;
                r_flag |= short;
            }
            Id::Test => o.test = true,
            Id::ConfigPath => o.config_path = Some(value.unwrap_or_default().string().map_err(lex)?),
            Id::Capabilities => o.capabilities = value.map(PathBuf::from),
            other => unreachable!("not a compile/check option: {:?}", other),
        }
    }
    if let Some(n) = g.use_verbosity {
        o.verbosity = n;
    }
    if r_flag && command == Command::Compile {
        return Err(usage_error("-r is only valid with check"));
    }
    // Shorewall's forms: `compile [directory] [file]` and `check [directory]`
    let max = if command == Command::Compile { 2 } else { 1 };
    if positional.len() > max {
        return Err(usage_error(format!("too many arguments: {}", positional[max])));
    }
    let dir_arg = if positional.len() == max { Some(positional.remove(0)) } else { None };
    if let Some(d) = dir_arg {
        if o.directory.is_some() {
            return Err(usage_error(format!("a directory has already been specified: {}", d)));
        }
        let p = PathBuf::from(&d);
        if !p.is_dir() {
            let msg = if p.exists() { format!("{} is not a directory", d) } else { format!("Directory {} does not exist", d) };
            return Err(Error::config(ErrorKind::File, msg, None));
        }
        o.directory = Some(p);
    }
    if command == Command::Compile {
        o.output = positional.pop().map(PathBuf::from);
    }
    if o.preview && command == Command::Compile && o.output.is_some() {
        return Err(usage_error("--preview does not write an output file"));
    }
    Ok(Invocation::Compiler(Box::new(o)))
}

/// The options a command was given, in order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CmdOpts {
    /// The flags, once per occurrence.
    pub letters: Vec<char>,
    /// The options with a value.
    pub values: Vec<(char, String)>,
    /// The long options (with their value), by name.
    pub long_values: Vec<(&'static str, String)>,
}

impl CmdOpts {
    pub fn has(&self, c: char) -> bool {
        self.letters.contains(&c)
    }

    pub fn count(&self, c: char) -> usize {
        self.letters.iter().filter(|&&l| l == c).count()
    }

    /// The last value of an option.
    pub fn value(&self, c: char) -> Option<&str> {
        self.values.iter().rev().find(|(l, _)| *l == c).map(|(_, v)| v.as_str())
    }

    /// The last value of a long option (`--log-file`).
    pub fn long_value(&self, name: &str) -> Option<&str> {
        self.long_values.iter().rev().find(|(l, _)| *l == name).map(|(_, v)| v.as_str())
    }
}

/// `The <command> command does not accept this option: -<c>`.
pub fn option_error(command: &str, option: &str) -> CliError {
    CliError::usage(format!("The {} command does not accept this option: {}", command, option))
}

/// Read a command's options, up to its first operand (`--` ends them too);
/// returns them and the remaining arguments, untouched.
// Perl/shell: lib.cli and lib.cli-std, the option loops of show_command,
// dump_command, hits_command, logwatch_command, version_command,
// status_command, std_start_command, std_restart_command, restore_command,
// save_command, try_command and safe_commands
pub fn command_options(command: &str, args: &[String]) -> Result<(CmdOpts, Vec<String>), CliError> {
    let mut p = lexopt::Parser::from_args(args.iter().map(OsString::from));
    let mut o = CmdOpts::default();
    loop {
        let arg = p.next().map_err(|e| CliError::usage(lex_message(e)))?;
        match arg {
            None => return Ok((o, Vec::new())),
            Some(Value(v)) => {
                if v == "-" {
                    return Err(CliError::usage(format!("The {} command does not accept '-': use -- to end the options", command)));
                }
                let mut rest = vec![lossy(&v)];
                rest.extend(p.raw_args().map_err(|e| CliError::usage(lex_message(e)))?.map(|a| lossy(&a)));
                return Ok((o, rest));
            }
            Some(Long(l)) => {
                let Some(row) = find_long(l, false, Some(command)) else {
                    return Err(option_error(command, &format!("--{}", l)));
                };
                let name = row.long.unwrap_or_default();
                let v = match row.value {
                    Some(_) => lossy(&p.value().map_err(|e| CliError::usage(lex_message(e)))?),
                    None => String::new(),
                };
                o.long_values.push((name, v));
            }
            Some(Short(c)) => {
                let Some(row) = find_short(c, false, Some(command)) else {
                    if c == '-' {
                        return Err(CliError::usage(format!("The {} command does not accept '-' in a cluster of options: use -- on its own to end the options", command)));
                    }
                    if command == "logwatch" && c.is_ascii_digit() {
                        return Err(CliError::usage(format!("The logwatch command does not accept this option: -{}; a negative refresh interval follows --, as in logwatch -- -30", c)));
                    }
                    return Err(option_error(command, &format!("-{}", c)));
                };
                match row.value {
                    Some(_) => {
                        let v = p.value().map_err(|e| CliError::usage(lex_message(e)))?;
                        o.values.push((c, lossy(&v)));
                    }
                    None => o.letters.push(c),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|a| a.to_string()).collect()
    }

    fn cmd(v: &[&str]) -> (Globals, String, Vec<String>) {
        match parse("shorewallng", os(v)).unwrap() {
            Invocation::Command { globals, command, args } => (globals, command, args),
            other => panic!("{:?}", other),
        }
    }

    fn compiler_opts(v: &[&str]) -> Options {
        match parse("shorewallng", os(v)).unwrap() {
            Invocation::Compiler(o) => *o,
            other => panic!("{:?}", other),
        }
    }

    fn cli_err(v: &[&str]) -> CliError {
        match parse("shorewallng", os(v)) {
            Err(ArgError::Cli(e)) => e,
            other => panic!("{:?}", other),
        }
    }

    fn compiler_err(v: &[&str]) -> Error {
        match parse("shorewallng", os(v)) {
            Err(ArgError::Compiler(e)) => e,
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn clustered_global_flags() {
        let (g, c, a) = cmd(&["-vvT", "-xN", "show", "-x", "vardir"]);
        assert_eq!(g.verbose_offset, 2);
        assert_eq!(g.debugging, Some(Debugging::Trace));
        assert!(g.exact && g.nolock);
        assert_eq!(c, "show");
        assert_eq!(a, s(&["-x", "vardir"]));
        let (g, ..) = cmd(&["--verbosity=2", "-q", "-6", "-Dnftp", "status"]);
        assert_eq!(g.use_verbosity, Some(2));
        assert_eq!(g.verbose_offset, -1);
        assert_eq!(g.family, Some(Family::Ipv6));
        assert!(g.noroutes && g.fast && g.timestamp && g.nopager);
        assert_eq!(g.debugging, Some(Debugging::Debug));
        let (g, ..) = cmd(&["--verbosity", "-1", "x"]);
        assert_eq!(g.use_verbosity, Some(-1));
        // a later -v cancels the value
        let (g, ..) = cmd(&["--verbosity=0", "-v", "x"]);
        assert_eq!((g.use_verbosity, g.verbose_offset), (None, 1));
        let (g, ..) = cmd(&["--nolock", "-4", "--", "-x"]);
        assert!(g.nolock);
        assert_eq!(g.family, Some(Family::Ipv4));
    }

    #[test]
    fn replaced_forms_have_hints() {
        for (a, hint) in [
            (&["-v2", "status"][..], "--verbosity=N"),
            (&["-qv0", "status"], "--verbosity=N"),
            (&["-v-1", "status"], "--verbosity=N"),
            (&["-V0", "status"], "--verbosity=N"),
            (&["-qV", "status"], "-V means --version"),
            (&["-VV", "status"], "-V means --version"),
            (&["nolock", "status"], "use --nolock or -N"),
            (&["co"], "use compile"),
            (&["ck", "-r"], "use check"),
            (&["-", "status"], "use --"),
            (&["-q-x", "status"], "use -- on its own"),
            (&["-d", "/x", "check"], "use -c"),
            (&["--directory=/x", "check"], "use -c"),
            (&["-cq", "/nonexistent", "status"], "for -cq DIR use -qc DIR"),
        ] {
            let e = cli_err(a);
            assert_eq!(e.status(), 2, "{:?}", a);
            assert!(e.msg.contains(hint), "{:?}: {}", a, e.msg);
        }
        // a directory named by letters, or not in a cluster: no hint, and a
        // failure (status 1)
        assert_eq!(cli_err(&["-c", "q", "status"]).msg, "Directory q does not exist");
        let e = cli_err(&["-c/nonexistent", "status"]);
        assert_eq!((e.msg.as_str(), e.status()), ("Directory /nonexistent does not exist", 1));
        assert!(compiler_err(&["compile", "-d", "/x"]).to_string().contains("use -c"));
        assert!(compiler_err(&["check", "--directory", "/x"]).to_string().contains("use -c"));
    }

    #[test]
    fn global_options_without_effect_on_the_compiler() {
        for a in ["-t", "-x", "-n", "-f", "-p", "-T", "-D", "-N", "--nolock"] {
            for c in ["compile", "check"] {
                let e = compiler_err(&[a, c]);
                assert_eq!(e.kind(), Some(ErrorKind::Usage));
                assert_eq!(e.to_string(), format!("the global {} option is not valid with compile or check", a));
            }
        }
        // the first one is named
        assert!(compiler_err(&["-qnx", "check"]).to_string().contains("global -n option"));
    }

    #[test]
    fn compiler_options_before_and_after_the_command() {
        let d = tempfile::tempdir().unwrap();
        let ds = d.path().to_str().unwrap();
        let o = compiler_opts(&["--family=6", "--rc", "/r", "--share-dir=/s", "-c", ds, "--test", "--config-path", "a:b", "compile", "out"]);
        assert_eq!(o.family, Family::Ipv6);
        assert_eq!(o.rc, Some(PathBuf::from("/r")));
        assert_eq!(o.share_dir, Some(PathBuf::from("/s")));
        assert_eq!(o.directory.as_deref(), Some(d.path()));
        assert!(o.test);
        assert_eq!(o.config_path.as_deref(), Some("a:b"));
        assert_eq!(o.output, Some(PathBuf::from("out")));
        let o = compiler_opts(&["check", &format!("-c{}", ds), "-qr"]);
        assert_eq!(o.directory.as_deref(), Some(d.path()));
        assert!(o.preview);
        assert_eq!(o.verbosity, 0);
        // --verbosity applies to the compiler too
        assert_eq!(compiler_opts(&["--verbosity=-1", "compile", "-vv"]).verbosity, -1);
        // the global -v/-q first, then --verbose/--quiet before the command, then the rest
        assert_eq!(compiler_opts(&["-qqq", "--verbose", "compile"]).verbosity, 0);
        assert_eq!(compiler_opts(&["compile", "-vvvvv"]).verbosity, 3);
        assert_eq!(parse("shorewallng", os(&["compile", "--help"])).unwrap(), Invocation::CompilerHelp);
        assert_eq!(parse("shorewallng", os(&["check", "-V"])).unwrap(), Invocation::Version);
        assert_eq!(compiler_opts(&["-6", "compile", "-4"]).family, Family::Ipv4);
        assert_eq!(parse("shorewallng6", os(&["check"])).map(|i| matches!(i, Invocation::Compiler(o) if o.family == Family::Ipv6)).ok(), Some(true));
        // compile/check options before another command
        let e = cli_err(&["--test", "show"]);
        assert_eq!(e.msg, "--test is only valid with compile and check");
        assert_eq!(cli_err(&["-r", "show"]).msg, "-r is only valid with compile and check");
        for a in [&["compile", "-r"][..], &["compile", "-t"], &["compile", "--bogus"], &["check", "-c"], &["compile", "--family=7"]] {
            assert_eq!(compiler_err(a).kind(), Some(ErrorKind::Usage), "{:?}", a);
        }
        assert_eq!(compiler_err(&["check", "-c", "/no/such/dir"]).kind(), Some(ErrorKind::File));
        assert_eq!(compiler_err(&["compile", "--update"]).kind(), Some(ErrorKind::Dropped));
        assert_eq!(compiler_err(&["compile", "-e"]).kind(), Some(ErrorKind::Dropped));
    }

    #[test]
    fn family_defaults_and_overrides() {
        assert_eq!(compiler_opts(&["compile"]).family, Family::Ipv4);
        assert!(matches!(parse("/usr/sbin/shorewallng6", os(&["compile"])), Ok(Invocation::Compiler(o)) if o.family == Family::Ipv6));
        assert!(matches!(parse("shorewallng6", os(&["-4", "compile"])), Ok(Invocation::Compiler(o)) if o.family == Family::Ipv4));
        assert_eq!(compiler_opts(&["compile", "--family=6"]).family, Family::Ipv6);
        assert_eq!(compiler_opts(&["compile", "-6"]).family, Family::Ipv6);
        assert_eq!(compiler_err(&["compile", "--family=5"]).kind(), Some(ErrorKind::Usage));
    }

    #[test]
    fn compile_and_check_forms() {
        let d = tempfile::tempdir().unwrap();
        let ds = d.path().to_str().unwrap();
        let o = compiler_opts(&["compile", "-c", ds, "-vv", "--test", "--config-path", "a:b", "out.sh"]);
        assert_eq!(o.command, Command::Compile);
        assert_eq!(o.directory.as_deref(), Some(d.path()));
        assert_eq!(o.verbosity, 3);
        assert!(o.test);
        assert_eq!(o.config_path.as_deref(), Some("a:b"));
        assert_eq!(o.output, Some(PathBuf::from("out.sh")));
        let o = compiler_opts(&["compile", "--rc", "/r", "--share-dir=/s", "--capabilities", "/c", "out"]);
        assert_eq!((o.rc, o.share_dir, o.capabilities), (Some(PathBuf::from("/r")), Some(PathBuf::from("/s")), Some(PathBuf::from("/c"))));
        let o = compiler_opts(&["check", "--preview"]);
        assert_eq!(o.command, Command::Check);
        assert!(o.preview);
        assert!(compiler_opts(&["check", "-r"]).preview);
        assert!(compiler_opts(&["-r", "check"]).preview);
        assert_eq!(compiler_err(&["compile", "-r"]).kind(), Some(ErrorKind::Usage));
        assert_eq!(compiler_err(&["-r", "compile"]).kind(), Some(ErrorKind::Usage));
        assert_eq!(compiler_err(&["check", "/no/such/dir"]).kind(), Some(ErrorKind::File));
        // directory arguments
        assert_eq!(compiler_opts(&["check", ds]).directory.as_deref(), Some(d.path()));
        let o = compiler_opts(&["compile", ds, "out.sh"]);
        assert_eq!(o.directory.as_deref(), Some(d.path()));
        assert_eq!(o.output, Some(PathBuf::from("out.sh")));
        // -c and a directory argument together
        assert_eq!(compiler_err(&["check", "-c", ds, ds]).kind(), Some(ErrorKind::Usage));
        assert_eq!(compiler_err(&["-c", ds, "check", ds]).kind(), Some(ErrorKind::Usage));
        // a file where the directory belongs
        let f = d.path().join("f");
        std::fs::write(&f, "").unwrap();
        assert!(compiler_err(&["compile", f.to_str().unwrap(), "out"]).to_string().contains("is not a directory"));
        assert!(compiler_err(&["compile", ds, "a", "b"]).to_string().contains("too many arguments: b"));
        assert!(compiler_err(&["compile", "--preview", "out"]).to_string().contains("does not write an output file"));
        // options may follow the operands
        assert!(compiler_opts(&["compile", "out", "--test"]).test);
        // the dropped options
        for a in ["-e", "--export"] {
            let e = compiler_err(&["compile", a]);
            assert_eq!(e.kind(), Some(ErrorKind::Dropped));
            assert!(e.to_string().contains("not supported in shorewallng"), "{}", e);
        }
        for a in [&["compile", "-t"][..], &["compile", "--timestamp"], &["check", "-l", "x"], &["check", "--log=x"], &["compile", "--log-verbosity=2"]] {
            assert_eq!(compiler_err(a).kind(), Some(ErrorKind::Usage), "{:?}", a);
        }
    }

    #[test]
    fn help_version_and_errors() {
        assert_eq!(parse("shorewallng", os(&[])).unwrap(), Invocation::NoCommand);
        assert_eq!(parse("shorewallng", os(&["-q"])).unwrap(), Invocation::NoCommand);
        assert_eq!(parse("shorewallng", os(&["--help"])).unwrap(), Invocation::Help);
        assert_eq!(parse("shorewallng", os(&["-h"])).unwrap(), Invocation::Help);
        assert_eq!(parse("shorewallng", os(&["-V"])).unwrap(), Invocation::Version);
        for a in [&["-e", "compile"][..], &["-ve", "show"], &["--export", "check"]] {
            let e = cli_err(a);
            assert!(e.msg.contains("not supported in shorewallng"), "{:?}: {}", a, e.msg);
            assert_eq!(e.status(), 2);
        }
        assert!(cli_err(&["--family=5", "x"]).show_usage);
        assert_eq!(cli_err(&["-c"]).msg, "The -c option requires a value");
        assert!(cli_err(&["-c", "/no/such/dir", "show"]).msg.contains("does not exist"));
        assert_eq!(cli_err(&["-z"]).msg, "invalid option '-z'");
        assert_eq!(cli_err(&["-qz", "version"]).msg, "invalid option '-z'");
        assert_eq!(cli_err(&["--bogus", "version"]).msg, "invalid option '--bogus'");
        assert!(cli_err(&["--nolock=1", "version"]).msg.contains("--nolock"));
        assert!(cli_err(&["--verbosity=3", "x"]).msg.contains("invalid verbosity"));
        let d = tempfile::tempdir().unwrap();
        for a in [vec!["-c", d.path().to_str().unwrap(), "show"], vec!["-qc", d.path().to_str().unwrap(), "show"]] {
            let (g, ..) = cmd(&a);
            assert_eq!(g.shorewalldir.as_deref(), Some(d.path()));
        }
        let (g, ..) = cmd(&[&format!("-c={}", d.path().display()), "show"]);
        assert_eq!(g.shorewalldir.as_deref(), Some(d.path()));
    }

    #[test]
    fn command_option_parsing() {
        let (o, rest) = command_options("show", &s(&["-xt", "nat", "-vv", "PREROUTING", "-x"])).unwrap();
        assert_eq!(o.letters, vec!['x', 'v', 'v']);
        assert_eq!(o.value('t'), Some("nat"));
        assert_eq!(o.count('v'), 2);
        assert_eq!(rest, s(&["PREROUTING", "-x"]));
        assert_eq!(command_options("show", &s(&["-tnat"])).unwrap().0.value('t'), Some("nat"));
        assert_eq!(command_options("show", &s(&["-x", "--", "-t"])).unwrap().1, s(&["-t"]));
        assert_eq!(command_options("safe-start", &s(&["-nt5s", "d"])).unwrap(), (CmdOpts { letters: vec!['n'], values: vec![('t', "5s".into())], long_values: vec![] }, s(&["d"])));
        // --log-file, with its value attached or as the next word, for the
        // commands that read the packet log only
        for (c, flag) in [("show", "-m"), ("list", "-m"), ("ls", "-m"), ("dump", "-m"), ("hits", "-t"), ("logwatch", "-m")] {
            let (o, rest) = command_options(c, &s(&["--log-file=/var/log/ulog", flag, "--log-file", "/x y", "log"])).unwrap();
            assert_eq!((o.long_value("log-file"), o.letters.len(), rest), (Some("/x y"), 1, s(&["log"])), "{}", c);
        }
        assert_eq!(command_options("dump", &s(&["--log-file"])).unwrap_err().msg, "The --log-file option requires a value");
        assert_eq!(command_options("status", &s(&["--log-file=/x"])).unwrap_err().msg, "The status command does not accept this option: --log-file");
        assert_eq!(command_options("hits", &s(&["--log=/x"])).unwrap_err().msg, "The hits command does not accept this option: --log");
        assert_eq!(command_options("logwatch", &s(&["-m", "--", "-30"])).unwrap().1, s(&["-30"]));
        assert_eq!(command_options("show", &s(&["-t"])).unwrap_err().msg, "The -t option requires a value");
        assert_eq!(command_options("show", &s(&["-xz"])).unwrap_err().msg, "The show command does not accept this option: -z");
        assert_eq!(command_options("restart", &s(&["--foo"])).unwrap_err().msg, "The restart command does not accept this option: --foo");
        assert!(command_options("logwatch", &s(&["-30"])).unwrap_err().msg.contains("logwatch -- -30"));
        assert!(command_options("show", &s(&["-x-", "log"])).unwrap_err().msg.contains("use -- on its own"));
        assert!(command_options("start", &s(&["-", "d"])).unwrap_err().msg.contains("use -- to end"));
        assert!(command_options("start", &s(&["-n"])).is_err());
        assert!(command_options("version", &s(&["-x"])).is_err());
    }

    #[test]
    fn table_matches_the_usage_text() {
        let u = usage("shorewallng", Family::Ipv4);
        // the command lines of a command (show also as list and ls)
        let lines_of = |c: &str| -> Vec<&str> {
            let show = SHOW.contains(&c);
            u.lines().map(str::trim_start).filter(|l| if show { l.starts_with("[ show | list | ls ]") } else { l.split(' ').next() == Some(c) }).collect()
        };
        for o in options() {
            let (Scope::Command(cs), Some(c), false) = (o.scope, o.short, o.ignored) else { continue };
            for cmd in cs {
                assert!(lines_of(cmd).iter().any(|l| l.contains(&format!("[ -{} ", c)) || l.contains(&format!("[ -{} ]", c))), "{} -{} is not in the usage text", cmd, c);
            }
        }
        for o in options() {
            let (Scope::Command(cs), Some(l)) = (o.scope, o.long) else { continue };
            for cmd in cs {
                assert!(lines_of(cmd).iter().any(|line| line.contains(&format!("[ --{}", l))), "{} --{} is not in the usage text", cmd, l);
            }
        }
        for cmd in commands_with_options() {
            for l in lines_of(cmd) {
                for w in l.split(' ').filter(|w| w.len() == 2 && w.starts_with('-')) {
                    let c = w.chars().nth(1).unwrap();
                    assert!(find_short(c, false, Some(cmd)).is_some(), "{}: {} is in the usage text but not in the table", cmd, w);
                }
                for w in l.split(' ').filter_map(|w| w.strip_prefix("--")) {
                    let name = w.split('=').next().unwrap_or(w);
                    assert!(find_long(name, false, Some(cmd)).is_some(), "{}: --{} is in the usage text but not in the table", cmd, name);
                }
            }
        }
        // every global and compile/check option is in the text, and the
        // compile/check section ends it
        for o in options().filter(|o| !matches!(o.scope, Scope::Command(_))) {
            assert!(u.contains(&format!(" {}", name_of(o, o.short.is_some()))), "{:?}", o);
        }
        let section = compiler_usage("shorewallng", Family::Ipv4);
        let section = section.split("\n\n").next().unwrap();
        assert!(u.ends_with(&format!("{}\n", section)), "{}", section);
        // the family's tool and commands
        let u6 = usage("shorewallng6", Family::Ipv6);
        assert!(u6.contains("Debug ip6tables commands") && u6.contains("Don't take the shorewallng6 lock") && !u6.contains("ipcalc"));
    }

    #[test]
    fn table_is_consistent() {
        // no two rows of one scope share a name
        let all: Vec<&Opt> = options().collect();
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                let overlap = match (a.scope, b.scope) {
                    (Scope::Command(x), Scope::Command(y)) => x.iter().any(|c| y.contains(c)),
                    (Scope::Command(_), _) | (_, Scope::Command(_)) => false,
                    _ => true,
                };
                if overlap {
                    assert!(a.short.is_none() || a.short != b.short, "{:?} {:?}", a, b);
                    assert!(a.long.is_none() || a.long != b.long, "{:?} {:?}", a, b);
                }
            }
        }
        let with_options = commands_with_options();
        for c in ["show", "list", "ls", "dump", "hits", "logwatch", "version", "status", "start", "restart", "reload", "restore", "save", "try", "safe-start", "safe-restart", "safe-reload"] {
            assert!(with_options.contains(&c), "{}", c);
        }
        for c in &with_options {
            assert!(super::super::command_names().contains(c), "{}", c);
        }
    }
}
