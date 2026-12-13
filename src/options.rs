// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Command line parsing (lexopt) for `shorewallng compile|check` (plan 7.9).

use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use std::ffi::OsString;
use std::path::PathBuf;

/// Subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Compile,
    Check,
}

/// Options shared by the subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub command: Command,
    pub family: Family,
    /// Configuration directory (`-d`); defaults to the product's config dir.
    pub directory: Option<PathBuf>,
    pub verbosity: i32,
    pub timestamp: bool,
    pub log: Option<PathBuf>,
    pub log_verbosity: Option<i32>,
    pub export: bool,
    pub config_path: Option<String>,
    /// Deterministic output: no timestamps or versions.
    pub test: bool,
    pub preview: bool,
    /// Optional shorewallngrc override.
    pub rc: Option<PathBuf>,
    /// Output script (compile only).
    pub output: Option<PathBuf>,
    /// Capabilities file to use instead of detecting capabilities (tests).
    pub capabilities: Option<PathBuf>,
    /// Parent of the `share` directory to use instead of the installed one (tests).
    pub share_parent: Option<PathBuf>,
    /// The shared-files directory itself (`--share-dir`); overrides `SHAREDIR/shorewallng`.
    pub share_dir: Option<PathBuf>,
}

impl Options {
    pub fn new(command: Command, family: Family) -> Options {
        Options {
            command,
            family,
            directory: None,
            verbosity: 1,
            timestamp: false,
            log: None,
            log_verbosity: None,
            export: false,
            config_path: None,
            test: false,
            preview: false,
            rc: None,
            output: None,
            capabilities: None,
            share_parent: None,
            share_dir: None,
        }
    }
}

/// What the command line asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Help,
    Version,
    Run(Box<Options>),
}

pub const USAGE: &str = "\
Usage: shorewallng [global-options] compile|co [options] [[directory] output-file]
       shorewallng [global-options] check|ck   [options] [-r|--preview] [directory]

Options:
  -4, -6, --family=4|6   address family (default: 6 when run as shorewallng6)
  -d, --directory=DIR    configuration directory
  -v, --verbose          more progress messages (repeatable)
  -q, --quiet            fewer messages
  -t, --timestamp        timestamp messages
  -l, --log=FILE         log messages to FILE
      --log-verbosity=N  verbosity for the log file
      --config-path=P    override CONFIG_PATH
      --test             deterministic output (no timestamps or versions)
  -r, --preview          (check) print the ruleset instead of compiling
      --rc=FILE          read installation paths from FILE
      --share-dir=DIR    use DIR instead of <SHAREDIR>/shorewallng for shared files
      --capabilities=F   read the capabilities from F (default: a 'capabilities' file
                         in the configuration directory)
  -h, --help             this text
  -V, --version          print the version

'shorewallng help' lists the other commands and the global options.
";


fn usage_error(msg: impl Into<String>) -> Error {
    Error::config(ErrorKind::Usage, msg, None)
}

fn lex_err(e: lexopt::Error) -> Error {
    usage_error(e.to_string())
}

/// Parse a command line. `argv0` selects the default family.
// Perl: compiler.pl (option processing); the interface is new in shorewallng.
pub fn parse_args<I>(argv0: &str, args: I) -> Result<Parsed>
where
    I: IntoIterator<Item = OsString>,
{
    use lexopt::prelude::*;

    let mut parser = lexopt::Parser::from_args(args);
    let default_family = Family::from_program_name(argv0);
    let mut family: Option<Family> = None;
    let mut command: Option<Command> = None;
    let mut o = Options::new(Command::Compile, default_family);
    let mut positional: Vec<String> = Vec::new();
    let mut r_flag = false;

    while let Some(arg) = parser.next().map_err(lex_err)? {
        match arg {
            Short('h') | Long("help") => return Ok(Parsed::Help),
            Short('V') | Long("version") => return Ok(Parsed::Version),
            Short('4') => family = Some(Family::Ipv4),
            Short('6') => family = Some(Family::Ipv6),
            Long("family") => {
                let v: String = parser.value().map_err(lex_err)?.string().map_err(lex_err)?;
                family = Some(
                    v.parse::<u32>()
                        .ok()
                        .and_then(Family::from_number)
                        .ok_or_else(|| usage_error(format!("invalid family '{}' (must be 4 or 6)", v)))?,
                );
            }
            Short('d') | Long("directory") => {
                o.directory = Some(PathBuf::from(parser.value().map_err(lex_err)?));
            }
            Short('v') | Long("verbose") => o.verbosity = o.verbosity.saturating_add(1).min(3),
            Short('q') | Long("quiet") => o.verbosity = o.verbosity.saturating_sub(1).max(-1),
            Short('t') | Long("timestamp") => o.timestamp = true,
            Short('l') | Long("log") => o.log = Some(PathBuf::from(parser.value().map_err(lex_err)?)),
            Long("log-verbosity") => {
                let v = parser.value().map_err(lex_err)?.string().map_err(lex_err)?;
                let n: i32 = v
                    .parse()
                    .ok()
                    .filter(|n| (-1..=3).contains(n))
                    .ok_or_else(|| usage_error(format!("invalid log verbosity '{}'", v)))?;
                o.log_verbosity = Some(n);
            }
            Short('e') | Long("export") => {
                return Err(Error::config(
                    ErrorKind::Dropped,
                    "-e/--export (compiling for Shorewall-lite) is not supported in shorewallng; compile on the target system instead",
                    None,
                ))
            }
            Long("config-path") => {
                o.config_path = Some(parser.value().map_err(lex_err)?.string().map_err(lex_err)?)
            }
            Long("test") => o.test = true,
            Long("preview") => o.preview = true,
            // Shorewall's `check -r`
            Short('r') => {
                o.preview = true;
                r_flag = true;
            }
            Long("rc") => o.rc = Some(PathBuf::from(parser.value().map_err(lex_err)?)),
            Long("share-dir") => o.share_dir = Some(PathBuf::from(parser.value().map_err(lex_err)?)),
            Long("capabilities") => o.capabilities = Some(PathBuf::from(parser.value().map_err(lex_err)?)),
            Long("update") | Short('u') => {
                return Err(Error::config(
                    ErrorKind::Dropped,
                    "--update is no longer supported; convert the configuration with Shorewall 5.2's 'shorewall update' first",
                    None,
                ))
            }
            Value(v) => {
                let v = v.string().map_err(lex_err)?;
                if command.is_none() {
                    command = Some(match v.as_str() {
                        "compile" | "co" => Command::Compile,
                        "check" | "ck" => Command::Check,
                        other => return Err(usage_error(format!("unknown command '{}'", other))),
                    });
                } else {
                    positional.push(v);
                }
            }
            other => return Err(lex_err(other.unexpected())),
        }
    }

    let command = command.ok_or_else(|| usage_error("a command (compile or check) is required"))?;
    o.command = command;
    if let Some(f) = family {
        o.family = f;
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
    Ok(Parsed::Run(Box::new(o)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(argv0: &str, a: &[&str]) -> Result<Parsed> {
        parse_args(argv0, a.iter().map(OsString::from))
    }

    fn run(argv0: &str, a: &[&str]) -> Options {
        match p(argv0, a).unwrap() {
            Parsed::Run(o) => *o,
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn family_defaults_and_overrides() {
        assert_eq!(run("shorewallng", &["compile"]).family, Family::Ipv4);
        assert_eq!(run("/usr/sbin/shorewallng6", &["compile"]).family, Family::Ipv6);
        assert_eq!(run("shorewallng6", &["-4", "compile"]).family, Family::Ipv4);
        assert_eq!(run("shorewallng", &["compile", "--family=6"]).family, Family::Ipv6);
        assert_eq!(run("shorewallng", &["compile", "-6"]).family, Family::Ipv6);
    }

    #[test]
    fn family_must_be_4_or_6() {
        let e = p("shorewallng", &["compile", "--family=5"]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Usage));
    }

    #[test]
    fn compile_options() {
        let o = run("shorewallng", &["compile", "-d", "/cfg", "-vv", "--test", "--config-path", "a:b", "out.sh"]);
        assert_eq!(o.command, Command::Compile);
        assert_eq!(o.directory, Some(PathBuf::from("/cfg")));
        assert_eq!(o.verbosity, 3);
        assert!(o.test);
        assert_eq!(o.config_path.as_deref(), Some("a:b"));
        assert_eq!(o.output, Some(PathBuf::from("out.sh")));
    }

    #[test]
    fn path_overrides() {
        let o = run("shorewallng", &["compile", "--rc", "/r", "--share-dir=/s", "--capabilities", "/c", "out"]);
        assert_eq!(o.rc, Some(PathBuf::from("/r")));
        assert_eq!(o.share_dir, Some(PathBuf::from("/s")));
        assert_eq!(o.capabilities, Some(PathBuf::from("/c")));
    }

    #[test]
    fn check_preview() {
        let o = run("shorewallng", &["check", "--preview"]);
        assert_eq!(o.command, Command::Check);
        assert!(o.preview);
        let o = run("shorewallng", &["ck", "-r"]);
        assert_eq!(o.command, Command::Check);
        assert!(o.preview);
        assert_eq!(p("shorewallng", &["compile", "-r"]).unwrap_err().kind(), Some(ErrorKind::Usage));
        assert_eq!(p("shorewallng", &["check", "/no/such/dir"]).unwrap_err().kind(), Some(ErrorKind::File));
    }

    #[test]
    fn directory_arguments() {
        let d = tempfile::tempdir().unwrap();
        let ds = d.path().to_str().unwrap();
        let o = run("shorewallng", &["check", ds]);
        assert_eq!(o.directory.as_deref(), Some(d.path()));
        let o = run("shorewallng", &["co", ds, "out.sh"]);
        assert_eq!(o.command, Command::Compile);
        assert_eq!(o.directory.as_deref(), Some(d.path()));
        assert_eq!(o.output, Some(PathBuf::from("out.sh")));
        // `-d` and a directory argument together
        assert_eq!(p("shorewallng", &["check", "-d", ds, ds]).unwrap_err().kind(), Some(ErrorKind::Usage));
        // a file where the directory belongs
        let f = d.path().join("f");
        std::fs::write(&f, "").unwrap();
        let e = p("shorewallng", &["compile", f.to_str().unwrap(), "out"]).unwrap_err();
        assert!(e.to_string().contains("is not a directory"), "{}", e);
        assert!(p("shorewallng", &["compile", ds, "a", "b"]).is_err());
    }

    #[test]
    fn update_is_rejected_as_dropped() {
        let e = p("shorewallng", &["compile", "--update"]).unwrap_err();
        assert_eq!(e.kind(), Some(ErrorKind::Dropped));
    }

    #[test]
    fn export_is_rejected_as_dropped() {
        for a in ["-e", "--export"] {
            let e = p("shorewallng", &["compile", a]).unwrap_err();
            assert_eq!(e.kind(), Some(ErrorKind::Dropped));
            assert!(e.to_string().contains("not supported in shorewallng"), "{}", e);
        }
    }

    #[test]
    fn usage_errors() {
        assert!(p("shorewallng", &[]).is_err());
        assert!(p("shorewallng", &["frobnicate"]).is_err());
        assert!(p("shorewallng", &["compile", "--bogus"]).is_err());
        assert!(p("shorewallng", &["compile", "a", "b"]).is_err());
        assert_eq!(p("shorewallng", &["--help"]).unwrap(), Parsed::Help);
        assert_eq!(p("shorewallng", &["-V"]).unwrap(), Parsed::Version);
    }
}
