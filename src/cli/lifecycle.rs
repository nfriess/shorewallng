// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The lifecycle commands (plan 5.1, 5.3, phase 11): start, stop, clear,
//! reset, restart, reload, restore, save, forget, savesets, enable, disable,
//! reenable, run, call, status, try and safe-start/restart/reload.
//!
//! Perl/shell: lib.cli shorewall_cli (the per-command preambles), lib.cli-std
//! std_start_command, std_restart_command, compiler, uptodate, safe_commands,
//! try_command, run_command, and lib.cli save_config, do_save, savesets,
//! restore_command, save_command, forget_command, status_command,
//! show_status.
//!
//! Compiling happens in-process ([`crate::compiler`]) to `$VARDIR/.start`,
//! `.restart`, `.reload` (or `.try`-less `.start`/`.reload` for try and
//! safe-*); the generated script then runs with [`Runner`] exactly as
//! `run_it` runs it, and copies itself to `$VARDIR/firewall` when it has
//! started the firewall (`define_firewall`), as in Shorewall.
//!
//! Exit statuses are the shell CLI's, including its quirks: stop, clear and
//! reset exit 0 whatever the script returns (the shell's last command is
//! mutex_off), try exits 0, safe-* exit 2 when the new configuration is
//! rejected.

use super::env::{self, Automake, CliConf, CliEnv};
use super::lock::{self, LockConfig};
use super::script::{RunFlags, Runner, DEFAULT_PATH};
use super::{only_root, CliError, Globals};
use crate::diag::Diag;
use crate::family::Family;
use crate::options::{Command, Options};
use crate::system::{RealSystem, System};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The commands of this module.
pub const COMMANDS: &[&str] = &[
    "start",
    "stop",
    "clear",
    "reset",
    "restart",
    "reload",
    "restore",
    "save",
    "forget",
    "savesets",
    "enable",
    "disable",
    "reenable",
    "run",
    "call",
    "status",
    "try",
    "safe-start",
    "safe-restart",
    "safe-reload",
];

/// Environment variable of the hidden test hook: the answer safe-* reads
/// instead of standard input (`y` accepts; anything else rejects).
pub const TEST_ANSWER: &str = "SHOREWALLNG_TEST_ANSWER";
/// Environment variable of the hidden test hook: `instant` makes timeouts
/// elapse at once (try's wait, and safe-*'s wait when no answer is injected).
pub const TEST_CLOCK: &str = "SHOREWALLNG_TEST_CLOCK";

/// The state of one lifecycle command: the shell CLI's globals.
struct Life<'a> {
    env: CliEnv,
    g: Globals,
    cc: CliConf,
    sys: &'a dyn System,
    /// COMMAND
    command: String,
    /// AUTOMAKE (cleared by `-c` and by a directory argument)
    automake: Automake,
    /// g_fast
    fast: bool,
    /// The run_it flags (g_noroutes, g_purge, g_counters, ...).
    flags: RunFlags,
    /// RESTOREFILE
    restorefile: String,
}

/// Parse `-abc` clusters the way the per-command option loops do: `letter`
/// is called for each letter; it returns `Ok(true)` when the letter consumed
/// the next argument (only safe-*'s `-t`). `--` (and a cluster `-`) ends the
/// options. Returns the remaining arguments.
fn parse_cluster_options(args: &[String], mut letter: impl FnMut(char, &str, Option<&str>) -> Result<bool, CliError>) -> Result<&[String], CliError> {
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(cluster) = a.strip_prefix('-') else { break };
        i += 1;
        let mut consumed = false;
        let mut finished = false;
        for (pos, c) in cluster.char_indices() {
            if c == '-' {
                finished = true;
                break;
            }
            if letter(c, &cluster[pos..], args.get(i).map(String::as_str))? {
                consumed = true;
                break;
            }
        }
        if consumed {
            i += 1;
        }
        if finished {
            break;
        }
    }
    Ok(&args[i..])
}

fn option_error(command: &str, rest: &str) -> CliError {
    CliError::fatal(format!("The {} command does not accept this option: -{}", command, rest))
}

fn too_many_arguments(a: &str) -> CliError {
    CliError::fatal(format!("Too many arguments: {}", a))
}

fn missing_argument() -> CliError {
    CliError::fatal("Missing argument")
}

fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
}

/// lib.core resolve_file: make a directory argument absolute.
fn resolve_dir(d: &str) -> Result<PathBuf, CliError> {
    let p = PathBuf::from(d);
    if !p.is_dir() {
        return Err(CliError::fatal(if p.exists() { format!("{} is not a directory", d) } else { format!("Directory {} does not exist", d) }));
    }
    Ok(std::path::absolute(&p).unwrap_or(p))
}

/// A timeout for try and safe-*: digits with an s, m or h suffix (the
/// shell's `egrep -q '[[:digit:]]+[smh]'`). Returns the duration.
pub fn parse_timeout(v: &str) -> Result<Duration, CliError> {
    let bad = || CliError::fatal("The timeout value must be numeric, optionally followed by a suffix (s, m or h)");
    let (num, mult) = match v.char_indices().last() {
        Some((i, 's')) => (&v[..i], 1),
        Some((i, 'm')) => (&v[..i], 60),
        Some((i, 'h')) => (&v[..i], 3600),
        _ => return Err(bad()),
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    Ok(Duration::from_secs(num.parse::<u64>().map_err(|_| bad())?.saturating_mul(mult)))
}

/// Seconds of read_yesno_with_timeout's argument: a number, or a number with
/// an s, m or h suffix.
fn yesno_timeout(v: &str) -> Duration {
    parse_timeout(v).unwrap_or_else(|_| Duration::from_secs(v.parse().unwrap_or(60)))
}

/// Is any file under `dir` (to `maxdepth` levels, `None` = unlimited,
/// following symbolic links, the directory itself included) newer than
/// `t`? (`find -L dir -maxdepth N -newer file -print -quit`)
fn newer_in(dir: &Path, maxdepth: Option<u32>, t: SystemTime, seen: &mut Vec<(u64, u64)>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = std::fs::metadata(dir) else { return false };
    if m.modified().is_ok_and(|mt| mt > t) {
        return true;
    }
    if !m.is_dir() || maxdepth == Some(0) {
        return false;
    }
    if seen.contains(&(m.dev(), m.ino())) {
        return false;
    }
    seen.push((m.dev(), m.ino()));
    let Ok(rd) = std::fs::read_dir(dir) else { return false };
    let next = maxdepth.map(|d| d - 1);
    rd.flatten().any(|e| newer_in(&e.path(), next, t, seen))
}

/// lib.cli-std uptodate: `file` is executable and no file in the
/// configuration directories is newer. AUTOMAKE sets the search depth (1 when
/// it is empty, unlimited for `recursive`).
// Perl/shell: lib.cli-std uptodate
pub fn uptodate(file: &Path, automake: Automake, dirs: &[PathBuf]) -> bool {
    if !is_executable(file) {
        return false;
    }
    let Ok(t) = std::fs::metadata(file).and_then(|m| m.modified()) else { return false };
    let depth = match automake {
        Automake::No => Some(1),
        Automake::Depth(n) => Some(n),
        Automake::Recursive => None,
    };
    !dirs.iter().any(|d| newer_in(d, depth, t, &mut Vec::new()))
}

/// Wait for a y/n answer on standard input for at most `timeout`
/// (read_yesno_with_timeout); `y` or `Y` accepts. The hidden test hook
/// ([`TEST_ANSWER`], [`TEST_CLOCK`]) replaces the input and the clock.
// Perl/shell: lib.cli-std read_yesno_with_timeout
fn read_yesno_with_timeout(timeout: Duration, sys: &dyn System) -> bool {
    if let Some(a) = sys.env(TEST_ANSWER) {
        return matches!(a.trim(), "y" | "Y");
    }
    if sys.env(TEST_CLOCK).as_deref() == Some("instant") {
        return false;
    }
    let line = read_line_with_timeout(timeout);
    matches!(line.as_deref().map(str::trim), Some("y" | "Y"))
}

/// One line from standard input, or `None` on timeout or end of file.
fn read_line_with_timeout(timeout: Duration) -> Option<String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut line = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        let mut pfd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        let ms = left.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: pfd is a valid pollfd for the duration of the call.
        let r = unsafe { libc::poll(&mut pfd, 1, ms.max(1)) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if r == 0 {
            continue;
        }
        let mut b = [0u8; 1];
        // SAFETY: reading one byte into a valid buffer.
        let n = unsafe { libc::read(0, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n <= 0 {
            return (!line.is_empty()).then(|| String::from_utf8_lossy(&line).into_owned());
        }
        if b[0] == b'\n' {
            return Some(String::from_utf8_lossy(&line).into_owned());
        }
        line.push(b[0]);
    }
}

/// The time of day for `-t` (`date +%H:%M:%S`).
pub(crate) fn timestamp(sys: &dyn System) -> String {
    let t = sys.localtime(sys.now());
    format!("{:02}:{:02}:{:02} ", t.hour, t.min, t.sec)
}

impl<'a> Life<'a> {
    fn new(family: Family, g: &Globals, sys: &'a dyn System, command: &str, starting: bool) -> Result<Life<'a>, CliError> {
        let env = CliEnv::new(family, g)?;
        let cc = env::get_config(&env, g, sys, starting)?;
        let flags = RunFlags { debugging: g.debugging, noroutes: g.noroutes, timestamp: g.timestamp, ..RunFlags::default() };
        Ok(Life { automake: cc.automake, restorefile: cc.restorefile.clone(), fast: g.fast, env, g: g.clone(), cc, sys, command: command.to_string(), flags })
    }

    fn product(&self) -> &'static str {
        self.env.display_product()
    }

    /// PATH for the script and the tools: the configuration's, or the one
    /// the shell CLI sets.
    fn path(&self) -> String {
        self.cc.path.clone().unwrap_or_else(|| DEFAULT_PATH.to_string())
    }

    fn runner(&self) -> Runner {
        Runner { shell: self.cc.shell.clone(), vardir: self.env.vardir.clone(), path: self.path(), verbosity: self.cc.verbosity, flags: self.flags, restorefile: self.restorefile.clone() }
    }

    fn vardir_file(&self, name: &str) -> PathBuf {
        self.env.vardir.join(name)
    }

    /// lib.core progress_message3.
    fn progress3(&self, msg: &str) {
        if self.cc.verbosity >= 0 {
            let ts = if self.g.timestamp { timestamp(self.sys) } else { String::new() };
            println!("{}{}", ts, msg);
        }
    }

    /// lib.common mywhich, with the configuration's PATH.
    fn mywhich(&self, name: &str) -> Option<PathBuf> {
        crate::system::which_in(name, std::env::split_paths(&self.path()))
    }

    fn product_is_started(&self) -> bool {
        product_is_started(&self.cc, self.sys)
    }

    /// lib.common mutex_on, unless -N.
    fn mutex_on(&self) -> Result<Option<lock::Mutex>, CliError> {
        mutex_on(&self.cc, &self.g, &self.path())
    }

    /// lib.common mylogger.
    fn mylogger(&self, level: &str, msg: &str) {
        if let Some(l) = self.mywhich("logger") {
            let _ = std::process::Command::new(l).args(["-p", level, msg]).env("PATH", self.path()).status();
        }
    }

    /// A directory argument (`g_shorewalldir`); the configuration is read
    /// again from it, as `compiler` does with `get_config Yes`.
    fn set_directory(&mut self, d: &str) -> Result<(), CliError> {
        if self.env.shorewalldir.is_some() {
            return Err(CliError::fatal(format!("A directory has already been specified: {}", d)));
        }
        let dir = resolve_dir(d)?;
        self.env.shorewalldir = Some(dir.clone());
        self.g.shorewalldir = Some(dir);
        Ok(())
    }

    /// Re-read the configuration after a directory argument (the shell's
    /// compiler() calls `get_config Yes`), keeping the command's own flags.
    fn reread_config(&mut self) -> Result<(), CliError> {
        if self.g.shorewalldir.is_some() {
            let cc = env::get_config(&self.env, &self.g, self.sys, false)?;
            self.cc = cc;
        }
        Ok(())
    }

    /// Compile the configuration to `file` in-process (lib.cli-std
    /// compiler), then run the postcompile user exit. Returns the failing
    /// status on error.
    // Perl/shell: lib.cli-std compiler
    fn compile(&mut self, file: &Path) -> Result<(), i32> {
        if let Err(e) = self.reread_config() {
            eprintln!("   ERROR: {}", e.msg);
            return Err(e.status as i32);
        }
        if let Err(e) = std::fs::create_dir_all(&self.env.vardir) {
            eprintln!("   ERROR: Can't create {}: {}", self.env.vardir.display(), e);
            return Err(2);
        }
        self.progress3(&format!("Compiling using {} {}...", self.product(), crate::VERSION));
        let mut o = Options::new(Command::Compile, self.env.family);
        o.directory = self.env.shorewalldir.clone();
        o.verbosity = self.cc.verbosity;
        o.timestamp = self.g.timestamp;
        if !self.cc.startup_log.is_empty() {
            o.log = Some(PathBuf::from(&self.cc.startup_log));
            o.log_verbosity = Some(self.cc.log_verbosity);
        }
        o.rc = self.g.rc.clone();
        o.share_dir = self.g.share_dir.clone();
        o.output = Some(file.to_path_buf());
        let diag = Diag::new(o.verbosity);
        let mut ctx = crate::context::Ctx::new(o, Box::new(RealSystem), diag);
        if let Err(e) = crate::compiler::compile(&mut ctx) {
            eprintln!("   ERROR: {}", e);
            return Err(1);
        }
        match self.run_postcompile(file) {
            0 => Ok(()),
            st => Err(st),
        }
    }

    /// lib.cli-std run_postcompile: source the `postcompile` file, if any.
    fn run_postcompile(&self, file: &Path) -> i32 {
        let script = self.find_file("postcompile");
        if script.is_file() {
            self.runner().source(&script, &[&file.display().to_string()])
        } else {
            0
        }
    }

    /// lib.common find_file: the first CONFIG_PATH directory with the file,
    /// else the configuration directory.
    fn find_file(&self, name: &str) -> PathBuf {
        self.cc.config_path.iter().map(|d| d.join(name)).find(|f| f.is_file()).unwrap_or_else(|| self.env.config_dir().join(name))
    }

    /// lib.common run_user_exit.
    fn run_user_exit(&self, name: &str) {
        let f = self.find_file(name);
        if f.is_file() {
            if self.cc.verbosity > 1 {
                println!("Processing {} ...", f.display());
            }
            self.runner().source(&f, &[]);
        }
    }

    fn uptodate(&self, file: &Path) -> bool {
        uptodate(file, self.automake, &self.cc.config_path)
    }

    fn not_started_error(&self) -> CliError {
        CliError::fatal(format!("{} is not running", self.product()))
    }

    fn require_startup_enabled(&self) -> Result<(), CliError> {
        if self.cc.startup_enabled_raw.is_empty() {
            return Err(CliError::not_configured("Startup is disabled"));
        }
        Ok(())
    }

    /// `-p`: the conntrack utility must exist.
    fn purge(&mut self) -> Result<(), CliError> {
        if self.sys.which("conntrack").is_none() {
            return Err(CliError::fatal("The '-p' option requires the conntrack utility which does not appear to be installed on this system"));
        }
        self.flags.purge = true;
        Ok(())
    }

    // ---------------------------------------------------------------- start

    // Perl/shell: lib.cli-std std_start_command
    fn start(&mut self, args: &[String]) -> Result<u8, CliError> {
        if self.product_is_started() {
            eprintln!("   {} is already running", self.product());
            return Ok(0);
        }
        self.require_startup_enabled()?;
        let cmd = self.command.clone();
        let mut purge = false;
        let rest = parse_cluster_options(args, |c, rest, _| {
            match c {
                // -d (Perl debugger), -T (confess) and -D (compiler trace)
                // have no meaning for the built-in compiler
                'd' | 'T' | 'D' => {}
                'f' => self.fast = true,
                'p' => purge = true,
                'c' => self.automake = Automake::No,
                'C' => self.flags.counters = true,
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        if purge {
            self.purge()?;
        }
        match rest {
            [] => {}
            [d] => {
                if self.env.shorewalldir.is_some() {
                    return Err(CliError::fatal(format!("A directory has already been specified: {}", d)));
                }
                if self.fast {
                    return Err(CliError::fatal("Directory may not be specified with the -f option"));
                }
                self.set_directory(d)?;
                self.automake = Automake::No;
            }
            [_, x, ..] => return Err(too_many_arguments(x)),
        }
        let firewall = self.env.firewall();
        if (self.fast || self.automake != Automake::No) && !self.uptodate(&firewall) {
            self.fast = false;
            self.automake = Automake::No;
        }
        let rc = if self.automake != Automake::No {
            let _m = self.mutex_on()?;
            self.runner().run(&firewall, &["start"])
        } else {
            let file = self.vardir_file(".start");
            match self.compile(&file) {
                Ok(()) => {
                    let _m = self.mutex_on()?;
                    self.runner().run(&file, &["start"])
                }
                Err(st) => {
                    self.mylogger("kern.err", &format!("ERROR:{} start failed", self.product()));
                    st
                }
            }
        };
        Ok(rc as u8)
    }

    // ------------------------------------------------------ restart / reload

    // Perl/shell: lib.cli-std std_restart_command
    fn restart(&mut self, args: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        let mut purge = false;
        let rest = parse_cluster_options(args, |c, rest, _| {
            match c {
                'd' | 'T' | 'D' | 'i' => {}
                'f' => self.fast = true,
                'c' => self.automake = Automake::No,
                'n' => self.flags.noroutes = true,
                'p' => purge = true,
                'C' => self.flags.counters = true,
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        if purge {
            self.purge()?;
        }
        match rest {
            [] => {}
            [d] => {
                self.set_directory(d)?;
                if self.fast {
                    return Err(CliError::fatal("Directory may not be specified with the -f option"));
                }
                self.automake = Automake::No;
            }
            [_, x, ..] => return Err(too_many_arguments(x)),
        }
        self.require_startup_enabled()?;
        let firewall = self.env.firewall();
        if !self.fast && self.automake != Automake::No && self.uptodate(&firewall) {
            self.fast = true;
        }
        let rc = if !self.fast {
            let file = self.vardir_file(&format!(".{}", cmd));
            match self.compile(&file) {
                Ok(()) => {
                    let _m = self.mutex_on()?;
                    self.runner().run(&file, &[&cmd])
                }
                Err(st) => {
                    self.mylogger("kern.err", &format!("ERROR:{} {} failed", self.product(), cmd));
                    st
                }
            }
        } else {
            if !is_executable(&firewall) {
                return Err(CliError::fatal(format!("No {} file found", firewall.display())));
            }
            let _m = self.mutex_on()?;
            self.runner().run(&firewall, &[&cmd])
        };
        Ok(rc as u8)
    }

    // --------------------------------------------- stop, clear, reset, enable

    /// stop and clear (shorewall_cli). The exit status is always 0, as in
    /// the shell (whose last command is mutex_off).
    fn stop_clear(&mut self, args: &[String]) -> Result<u8, CliError> {
        if let Some(a) = args.first() {
            return Err(too_many_arguments(a));
        }
        let firewall = self.env.firewall();
        if !is_executable(&firewall) {
            return Err(CliError::fatal(format!("{} has never been started", self.product())));
        }
        let _m = self.mutex_on()?;
        self.runner().run(&firewall, &[&self.command]);
        Ok(0)
    }

    /// reset [chain ...] (shorewall_cli): exit status 0, as in the shell.
    fn reset(&mut self, args: &[String]) -> Result<u8, CliError> {
        let _m = self.mutex_on()?;
        let firewall = self.env.firewall();
        if !is_executable(&firewall) {
            return Err(CliError::fatal(format!("{} has never been started", self.product())));
        }
        let mut v: Vec<&str> = vec!["reset"];
        v.extend(args.iter().map(String::as_str));
        self.runner().run(&firewall, &v);
        Ok(0)
    }

    /// enable, disable, reenable <interface>: the script does the work (and
    /// takes the lock itself).
    fn enable_disable(&mut self, args: &[String]) -> Result<u8, CliError> {
        if !self.product_is_started() {
            return Err(self.not_started_error());
        }
        let mut v: Vec<&str> = vec![&self.command];
        v.extend(args.iter().map(String::as_str));
        Ok(self.runner().run(&self.env.firewall(), &v) as u8)
    }

    // Perl/shell: lib.cli-std run_command
    fn run(&mut self, args: &[String]) -> Result<u8, CliError> {
        let firewall = self.env.firewall();
        if !is_executable(&firewall) {
            return Err(CliError::fatal(format!("{} does not exist or is not executable", firewall.display())));
        }
        if !self.uptodate(&firewall) {
            eprintln!("   WARNING: {} is not up to date", firewall.display());
        }
        let mut v: Vec<&str> = vec!["run"];
        v.extend(args.iter().map(String::as_str));
        Ok(self.runner().run(&firewall, &v) as u8)
    }

    /// call <function> [args]: the CLI's own shell functions do not exist
    /// here, so the function is always looked up in the generated script.
    fn call(&mut self, args: &[String]) -> Result<u8, CliError> {
        if args.is_empty() {
            return Err(missing_argument());
        }
        let mut v: Vec<&str> = vec!["call"];
        v.extend(args.iter().map(String::as_str));
        Ok(self.runner().run(&self.env.firewall(), &v) as u8)
    }

    // --------------------------------------------------------------- status

    // Perl/shell: lib.cli status_command, show_status, show_interfaces
    fn status(&mut self, args: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        let mut interfaces = false;
        let rest = parse_cluster_options(args, |c, rest, _| {
            match c {
                'i' => interfaces = true,
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        if !rest.is_empty() {
            return Err(missing_argument());
        }
        let mut out = String::new();
        if self.cc.verbosity >= 1 {
            let date = self.sys.run("date", &[]).map(|o| o.stdout.trim_end().to_string()).unwrap_or_default();
            out.push_str(&format!("{} {} Status at {} - {}\n\n", self.product(), crate::VERSION, self.env.hostname, date));
        }
        let (text, status) = self.show_status();
        out.push_str(&text);
        if interfaces {
            out.push_str(&show_interfaces(&self.env.vardir));
        }
        print!("{}", out);
        Ok(status)
    }

    fn show_status(&self) -> (String, u8) {
        show_status(&self.env, &self.cc, self.sys, &self.runner(), self.cc.verbosity)
    }

    // ------------------------------------------------------ save and restore

    /// Does the script support `savesets` (it lists it in its help)?
    fn script_has_savesets(&self) -> bool {
        let (_, help) = self.runner().capture(&self.env.firewall(), &["help"], false);
        help.contains("savesets")
    }

    /// lib.cli savesets1 (the `savesets` command).
    fn savesets_command(&mut self, args: &[String]) -> Result<u8, CliError> {
        if let Some(a) = args.first() {
            return Err(too_many_arguments(a));
        }
        if !self.script_has_savesets() {
            return Ok(1);
        }
        let file = self.vardir_file("ipsets.save");
        let st = self.runner().run(&self.env.firewall(), &["savesets", &file.display().to_string()]);
        if st == 0 {
            self.progress3(&format!("The ipsets have been saved to {}", file.display()));
        }
        Ok(st as u8)
    }

    /// lib.cli save_config: save the running configuration to `restorepath`.
    /// Returns 0 on success.
    // Perl/shell: lib.cli save_config
    fn save_config(&self, restorepath: &Path) -> Result<i32, CliError> {
        let iptables_save = format!("{}-save", self.cc.iptables);
        if !is_executable(Path::new(&iptables_save)) {
            eprintln!("{} does not exist or is not executable", iptables_save);
        }
        if !self.product_is_started() {
            eprintln!("{} isn't started", self.product());
            return Ok(1);
        }
        let _ = std::fs::create_dir_all(&self.env.vardir);
        if restorepath.is_file() && !is_executable(restorepath) {
            eprintln!("   ERROR: {} exists and is not a saved {} configuration", restorepath.display(), self.product());
            return Ok(1);
        }
        const RESERVED: &[&str] = &["capabilities", "chains", "default_route", "firewall", "firewall.conf", "nat", "proxyarp", "restarted", "rt_tables", "save", "state", "undo_routing", "zones"];
        if RESERVED.contains(&self.restorefile.as_str()) {
            eprintln!("   ERROR: Reserved file name: {}", self.restorefile);
            return Ok(1);
        }
        env::validate_restorefile(&self.restorefile, "RESTOREFILE")?;
        if self.do_save(restorepath, &iptables_save) == 0 {
            let _ = std::fs::remove_file(self.vardir_file("save"));
            return Ok(0);
        }
        Ok(1)
    }

    // Perl/shell: lib.cli do_save
    fn do_save(&self, restorepath: &Path, iptables_save: &str) -> i32 {
        use std::os::unix::fs::PermissionsExt;
        let mut status = 0;
        let firewall = self.env.firewall();
        let path_of = |suffix: &str| PathBuf::from(format!("{}{}", restorepath.display(), suffix));
        let set_mode = |p: &Path, m: u32| {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(m));
        };
        if firewall.is_file() {
            let mut args: Vec<&str> = Vec::new();
            if self.flags.counters {
                args.push("--counters");
            }
            let saved = self.sys.run(iptables_save, &args).map(|o| o.stdout).unwrap_or_default();
            let dynamic_accept = regex_lite::Regex::new("-A dynamic.* -j ACCEPT").expect("valid regex");
            let kept: String = saved.lines().filter(|l| !dynamic_accept.is_match(l)).map(|l| format!("{}\n", l)).collect();
            // the shell's pipeline fails when grep selects nothing
            if !kept.is_empty() && std::fs::copy(&firewall, restorepath).is_ok() && std::fs::write(path_of("-iptables"), kept).is_ok() {
                set_mode(restorepath, 0o700);
                set_mode(&path_of("-iptables"), 0o600);
                println!("   Currently-running Configuration Saved to {}", restorepath.display());
                self.run_user_exit("save");
            } else {
                eprintln!("   ERROR: Currently-running Configuration Not Saved");
                status = 1;
            }
        } else {
            eprintln!("   ERROR: {} does not exist", firewall.display());
            status = 1;
        }

        let arpfile = path_of("-arptables");
        match self.cc.conf.get("SAVE_ARPTABLES").unwrap_or("") {
            "Yes" | "yes" => {
                let configured = self.cc.conf.get("ARPTABLES").unwrap_or("").to_string();
                let name = if configured.is_empty() { "arptables".to_string() } else { configured.clone() };
                let arptables = if name.contains('/') { Some(PathBuf::from(&name)) } else { self.mywhich(&name) };
                match arptables {
                    Some(a) => {
                        if let Ok(o) = self.sys.run(&format!("{}-save", a.display()), &[]) {
                            if o.status == 0 && o.stdout.lines().any(|l| l.starts_with("-A")) && std::fs::write(&arpfile, o.stdout).is_ok() {
                                set_mode(&arpfile, 0o600);
                            }
                        }
                    }
                    None => {
                        if configured.contains('/') {
                            eprintln!("   ERROR: ARPTABLES={} does not exist or is not executable - arptables not saved", configured);
                        } else {
                            eprintln!("   ERROR: The arptables utility cannot be located - arptables not saved");
                        }
                        let _ = std::fs::remove_file(&arpfile);
                    }
                }
            }
            "" | "No" | "no" => {
                let _ = std::fs::remove_file(&arpfile);
            }
            v => eprintln!("   WARNING: Invalid value ({}) for SAVE_ARPTABLES", v),
        }

        // savesets: the script saves the ipsets itself; otherwise SAVE_IPSETS
        let saved_by_script = self.script_has_savesets() && self.runner().run(&firewall, &["savesets", &path_of("-ipsets").display().to_string()]) == 0;
        if !saved_by_script {
            match self.cc.conf.get("SAVE_IPSETS").unwrap_or("") {
                "Yes" | "yes" => {
                    let name = if self.cc.ipset.is_empty() { "ipset".to_string() } else { self.cc.ipset.clone() };
                    let ipset = if name.contains('/') {
                        if is_executable(Path::new(&name)) {
                            Some(PathBuf::from(&name))
                        } else {
                            eprintln!("   ERROR: IPSET={} does not exist or is not executable - ipsets are not saved", name);
                            None
                        }
                    } else {
                        let p = self.mywhich(&name);
                        if p.is_none() {
                            eprintln!("   ERROR: The ipset utility cannot be located - ipsets are not saved");
                        }
                        p
                    };
                    if let Some(ipset) = ipset {
                        if let Ok(o) = self.sys.run(&ipset.display().to_string(), &["-S"]) {
                            let f = path_of("-ipsets");
                            if o.status == 0 && o.stdout.lines().any(|l| l.starts_with("-N") || l.starts_with("create ")) && std::fs::write(&f, o.stdout).is_ok() {
                                set_mode(&f, 0o600);
                            }
                        }
                    }
                }
                "" | "No" | "no" | "ipv4" | "ipv6" => {}
                v => eprintln!("   WARNING: Invalid value ({}) for SAVE_IPSETS", v),
            }
        }
        status
    }

    // Perl/shell: lib.cli save_command
    fn save(&mut self, args: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        let rest = parse_cluster_options(args, |c, rest, _| {
            match c {
                'C' => self.flags.counters = true,
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        match rest {
            [] => {}
            [f] => {
                self.restorefile = f.clone();
                env::validate_restorefile(f, "<restore file>")?;
            }
            [_, x, ..] => return Err(too_many_arguments(x)),
        }
        let restorepath = self.vardir_file(&self.restorefile);
        let _m = self.mutex_on()?;
        Ok(self.save_config(&restorepath)? as u8)
    }

    // Perl/shell: lib.cli forget_command
    fn forget(&mut self, args: &[String]) -> Result<u8, CliError> {
        match args {
            [] => {}
            [f] => {
                self.restorefile = f.clone();
                env::validate_restorefile(f, "<restore file>")?;
            }
            [_, x, ..] => return Err(too_many_arguments(x)),
        }
        let restorepath = self.vardir_file(&self.restorefile);
        if is_executable(&restorepath) {
            for suffix in ["", "-iptables", "-ipsets", "-arptables"] {
                let _ = std::fs::remove_file(format!("{}{}", restorepath.display(), suffix));
            }
            println!("    {} removed", restorepath.display());
        } else if restorepath.is_file() {
            println!("   {} exists and is not a saved {} configuration", restorepath.display(), self.product());
        }
        let _ = std::fs::remove_file(self.vardir_file("save"));
        Ok(0)
    }

    // Perl/shell: lib.cli restore_command
    fn restore(&mut self, args: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        let mut purge = false;
        let rest = parse_cluster_options(args, |c, rest, _| {
            match c {
                'n' => self.flags.noroutes = true,
                'p' => purge = true,
                'C' => self.flags.counters = true,
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        if purge {
            self.purge()?;
        }
        match rest {
            [] => {}
            [f] => {
                self.restorefile = f.clone();
                env::validate_restorefile(f, "<restore file>")?;
            }
            [_, x, ..] => return Err(too_many_arguments(x)),
        }
        self.require_startup_enabled()?;
        let restorepath = self.vardir_file(&self.restorefile);
        let _m = self.mutex_on()?;
        if is_executable(&restorepath) {
            self.progress3(&format!("Restoring {}...", self.product()));
            let st = self.runner().run(&restorepath, &["restore"]);
            if st == 0 {
                self.progress3(&format!("{} restored from {}", self.product(), restorepath.display()));
            }
            Ok(st as u8)
        } else {
            println!("File {}: file not found", restorepath.display());
            Ok(2)
        }
    }

    // ------------------------------------------------------- try and safe-*

    /// Compile to `$VARDIR/.<command>`. The shell exits 0 here when the
    /// compiler fails (`if ! compiler ...; then status=$?`); shorewallng exits
    /// with the compiler's status.
    fn compile_for(&mut self, command: &str) -> Result<PathBuf, u8> {
        let file = self.vardir_file(&format!(".{}", command));
        self.compile(&file).map_err(|st| st as u8)?;
        Ok(file)
    }

    /// Wait for try's timeout (or not at all with the test clock).
    fn sleep(&self, d: Duration) {
        if self.sys.env(TEST_CLOCK).as_deref() != Some("instant") {
            std::thread::sleep(d);
        }
    }

    // Perl/shell: lib.cli-std try_command
    fn try_command(&mut self, args: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        let rest = parse_cluster_options(args, |c, rest, _| {
            match c {
                'n' => self.flags.noroutes = true,
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        let timeout = match rest {
            [] => return Err(missing_argument()),
            [d] => {
                self.set_directory(d)?;
                None
            }
            [d, t] => {
                self.set_directory(d)?;
                Some(parse_timeout(t)?)
            }
            [_, _, x, ..] => return Err(too_many_arguments(x)),
        };
        self.require_startup_enabled()?;
        let command = if self.product_is_started() { "reload" } else { "start" };
        let file = match self.compile_for(command) {
            Ok(f) => f,
            Err(st) => return Ok(st),
        };
        // the shell runs the postcompile exit once more, on `.restart`
        self.run_postcompile(&self.vardir_file(".restart"));
        if command == "start" {
            self.restorefile = "NONE".into();
            self.progress3("Starting...");
        } else {
            self.restorefile = ".try".into();
            self.save_config(&self.vardir_file(".try"))?;
            self.progress3("Reloading...");
        }
        let _m = self.mutex_on()?;
        if self.runner().run(&file, &[command]) == 0 {
            if let Some(t) = timeout {
                self.sleep(t);
                if command == "reload" {
                    self.runner().run(&self.vardir_file(".try"), &["restore"]);
                } else {
                    self.runner().run(&file, &["clear"]);
                }
            }
        }
        Ok(0)
    }

    // Perl/shell: lib.cli-std safe_commands
    fn safe(&mut self, args: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        let mut timeout = "60".to_string();
        let mut bad_timeout = None;
        let rest = parse_cluster_options(args, |c, rest, next| {
            match c {
                'n' => self.flags.noroutes = true,
                // only a cluster ending in a lone `t` takes the value
                't' if rest == "t" => {
                    let v = next.ok_or_else(|| CliError::fatal("The -t option requires a timeout value"))?;
                    if parse_timeout(v).is_err() {
                        bad_timeout = Some(v.to_string());
                    }
                    timeout = v.to_string();
                    return Ok(true);
                }
                _ => return Err(option_error(&cmd, rest)),
            }
            Ok(false)
        })?;
        if let Some(v) = bad_timeout {
            return Err(parse_timeout(&v).unwrap_err());
        }
        match rest {
            [] => {}
            [d] => self.set_directory(d)?,
            [_, x, ..] => return Err(too_many_arguments(x)),
        }
        self.require_startup_enabled()?;
        let running = self.product_is_started();
        if cmd == "safe-start" && running {
            eprintln!("   {} is already started", self.product());
            return Ok(0);
        }
        let command = if cmd == "safe-start" || !running { "start".to_string() } else { cmd.trim_start_matches("safe-").to_string() };
        let file = match self.compile_for(&command) {
            Ok(f) => f,
            Err(st) => return Ok(st),
        };
        match command.as_str() {
            "start" => {
                self.restorefile = "NONE".into();
                self.progress3("Starting...");
            }
            other => {
                self.restorefile = ".safe".into();
                self.save_config(&self.vardir_file(".safe"))?;
                self.progress3(if other == "reload" { "Reloading..." } else { "Restarting..." });
            }
        }
        let _m = self.mutex_on()?;
        if self.runner().run(&file, &[&command]) == 0 {
            use std::io::Write;
            print!("Do you want to accept the new firewall configuration? [y/n] ");
            let _ = std::io::stdout().flush();
            if read_yesno_with_timeout(yesno_timeout(&timeout), self.sys) {
                println!("New configuration has been accepted");
            } else {
                if command == "start" {
                    self.runner().run(&file, &["clear"]);
                } else {
                    self.runner().run(&self.vardir_file(".safe"), &["-r", "restore"]);
                }
                drop(_m);
                println!("New configuration has been rejected and the old one restored");
                return Ok(2);
            }
        }
        Ok(0)
    }
}

/// lib.common mutex_on for a CLI command, unless -N: the lock is released
/// when the guard is dropped and on SIGINT/SIGTERM/SIGHUP.
pub(crate) fn mutex_on(cc: &CliConf, g: &Globals, path: &str) -> Result<Option<lock::Mutex>, CliError> {
    if g.nolock {
        return Ok(None);
    }
    let cfg = LockConfig { lockfile: cc.lockfile.clone(), timeout: cc.mutex_timeout, path: std::env::split_paths(path).collect(), pid: std::process::id() };
    let m = lock::mutex_on(&cfg, &mut |w| if w.starts_with("Giving up") { eprintln!("{}", w) } else { eprintln!("   {}", w) })?;
    if let Some(m) = &m {
        lock::release_on_signals(m);
    }
    Ok(m)
}

/// lib.common product_is_started: `$g_tool -L shorewall -n` succeeds
/// (retried while it reports a busy xtables lock, status 4).
pub(crate) fn product_is_started(cc: &CliConf, sys: &dyn System) -> bool {
    if cc.iptables.is_empty() {
        return false;
    }
    for _ in 0..100 {
        match sys.run(&cc.iptables, &["-L", "shorewall", "-n"]) {
            Ok(o) if o.status == 4 => std::thread::sleep(Duration::from_millis(100)),
            Ok(o) => return o.status == 0,
            Err(_) => return false,
        }
    }
    false
}

/// lib.cli show_status: the running/stopped line and the state, with the
/// exit status of `status` (0 running, 3 stopped or cleared, 4 not running).
pub(crate) fn show_status(env: &CliEnv, cc: &CliConf, sys: &dyn System, r: &Runner, verbosity: i32) -> (String, u8) {
    let product = env.display_product();
    let mut out = String::new();
    let mut status = if product_is_started(cc, sys) {
        if verbosity >= 1 {
            out.push_str(&format!("{} is running\n", product));
        }
        0
    } else {
        if verbosity >= 1 {
            out.push_str(&format!("{} is stopped\n", product));
        }
        4
    };
    let mut state = match std::fs::read_to_string(env.vardir.join("state")) {
        Ok(s) => {
            let s = s.trim_end_matches('\n').to_string();
            if s.starts_with("Stopped") || s.starts_with("Closed") || s.starts_with("Clear") {
                status = 3;
            }
            s
        }
        Err(_) => "Unknown".to_string(),
    };
    if verbosity >= 1 {
        let fw = env.firewall();
        if fw.is_file() {
            let (_, info) = r.capture(&fw, &["info"], true);
            let info = info.trim_end();
            if info.starts_with("compiled ") {
                state = format!("{} ({} {})", state, fw.display(), info);
            } else {
                let (_, v) = r.capture(&fw, &["version"], false);
                state = format!("{} ({} compiled by Shorewall version {})", state, fw.display(), v.trim_end());
            }
        }
        out.push_str(&format!("State:{}\n\n", state));
    }
    (out, status)
}

/// lib.cli show_interfaces: `Interface X is Enabled|Disabled|Unknown` for
/// each `$VARDIR/*.status` file.
fn show_interfaces(vardir: &Path) -> String {
    let mut names: Vec<(String, PathBuf)> = std::fs::read_dir(vardir)
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str().and_then(|n| n.strip_suffix(".status")).map(|n| (n.to_string(), e.path()))).filter(|(_, p)| p.is_file()).collect())
        .unwrap_or_default();
    // the shell's glob is sorted
    names.sort();
    let mut out = String::new();
    for (name, p) in &names {
        let state = match std::fs::read_to_string(p).unwrap_or_default().trim() {
            "0" => "Enabled",
            "1" => "Disabled",
            _ => "Unknown",
        };
        out.push_str(&format!("   Interface {} is {}\n", name, state));
    }
    if !names.is_empty() {
        out.push('\n');
    }
    out
}

/// Run one lifecycle command; returns the exit status.
// Perl/shell: lib.cli shorewall_cli (the lifecycle cases), lib.cli-std compiler_command
pub fn run(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System) -> Result<u8, CliError> {
    // checks the shell makes before only_root
    match command {
        "run" if args.is_empty() => return Err(CliError::fatal("Missing function name")),
        "savesets" if !args.is_empty() => return Err(too_many_arguments(&args[0])),
        "stop" | "clear" if !args.is_empty() => return Err(too_many_arguments(&args[0])),
        _ => {}
    }
    only_root(sys, command)?;
    let starting = matches!(command, "start" | "restart" | "reload");
    let mut l = Life::new(family, g, sys, command, starting)?;
    match command {
        "start" => l.start(args),
        "restart" | "reload" => l.restart(args),
        "stop" | "clear" => l.stop_clear(args),
        "reset" => l.reset(args),
        "enable" | "disable" | "reenable" => l.enable_disable(args),
        "run" => l.run(args),
        "call" => l.call(args),
        "status" => l.status(args),
        "savesets" => l.savesets_command(args),
        "save" => l.save(args),
        "forget" => l.forget(args),
        "restore" => l.restore(args),
        "try" => l.try_command(args),
        "safe-start" | "safe-restart" | "safe-reload" => l.safe(args),
        _ => unreachable!("not a lifecycle command: {}", command),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{CmdOutput, FakeSystem};
    use std::time::SystemTime;

    #[test]
    fn timeouts() {
        assert_eq!(parse_timeout("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_timeout("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_timeout("1h").unwrap(), Duration::from_secs(3600));
        for bad in ["10", "s", "x5s", "5x", ""] {
            assert!(parse_timeout(bad).unwrap_err().msg.contains("must be numeric"), "{}", bad);
        }
        assert_eq!(yesno_timeout("60"), Duration::from_secs(60));
        assert_eq!(yesno_timeout("1m"), Duration::from_secs(60));
    }

    #[test]
    fn option_clusters() {
        let args: Vec<String> = ["-nC", "-t", "5s", "--", "-x", "dir"].iter().map(|s| s.to_string()).collect();
        let mut seen = String::new();
        let rest = parse_cluster_options(&args, |c, rest, next| {
            seen.push(c);
            if c == 't' && rest == "t" {
                assert_eq!(next, Some("5s"));
                return Ok(true);
            }
            Ok(false)
        })
        .unwrap();
        assert_eq!(seen, "nCt");
        assert_eq!(rest, ["-x", "dir"]);
        let e = parse_cluster_options(&args, |c, rest, _| if c == 'C' { Err(option_error("restart", rest)) } else { Ok(false) }).unwrap_err();
        assert_eq!(e.msg, "The restart command does not accept this option: -C");
    }

    fn set_mtime(p: &Path, t: SystemTime) {
        std::fs::File::open(p).unwrap().set_modified(t).unwrap();
    }

    #[test]
    fn uptodate_follows_automake_depth() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("cfg");
        std::fs::create_dir_all(cfg.join("sub")).unwrap();
        std::fs::write(cfg.join("rules"), "").unwrap();
        std::fs::write(cfg.join("sub/inc"), "").unwrap();
        let fw = d.path().join("firewall");
        std::fs::write(&fw, "#!/bin/sh\n").unwrap();
        let old = SystemTime::now() - Duration::from_secs(100);
        for p in [cfg.join("rules"), cfg.join("sub/inc"), cfg.join("sub"), cfg.clone()] {
            set_mtime(&p, old);
        }
        let dirs = vec![cfg.clone()];
        // not executable
        assert!(!uptodate(&fw, Automake::Depth(1), &dirs));
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(uptodate(&fw, Automake::Depth(1), &dirs));
        // a newer file two levels down: seen with depth 2 and recursive only
        set_mtime(&cfg.join("sub/inc"), SystemTime::now() + Duration::from_secs(10));
        assert!(uptodate(&fw, Automake::Depth(1), &dirs));
        assert!(uptodate(&fw, Automake::No, &dirs));
        assert!(!uptodate(&fw, Automake::Depth(2), &dirs));
        assert!(!uptodate(&fw, Automake::Recursive, &dirs));
        // a newer file at the top
        set_mtime(&cfg.join("sub/inc"), old);
        set_mtime(&cfg.join("rules"), SystemTime::now() + Duration::from_secs(10));
        assert!(!uptodate(&fw, Automake::Depth(1), &dirs));
        // missing directories do not count
        assert!(!uptodate(&fw, Automake::Depth(1), &[d.path().join("none"), cfg.clone()]));
        set_mtime(&cfg.join("rules"), old);
        assert!(uptodate(&fw, Automake::Depth(1), &[d.path().join("none"), cfg]));
    }

    #[test]
    fn yes_no_test_hook() {
        let mut sys = FakeSystem::new();
        sys.environment.insert(TEST_ANSWER.into(), "y".into());
        assert!(read_yesno_with_timeout(Duration::from_secs(60), &sys));
        sys.environment.insert(TEST_ANSWER.into(), "Y\n".into());
        assert!(read_yesno_with_timeout(Duration::from_secs(60), &sys));
        sys.environment.insert(TEST_ANSWER.into(), "n".into());
        assert!(!read_yesno_with_timeout(Duration::from_secs(60), &sys));
        sys.environment.remove(TEST_ANSWER);
        sys.environment.insert(TEST_CLOCK.into(), "instant".into());
        let t = std::time::Instant::now();
        assert!(!read_yesno_with_timeout(Duration::from_secs(60), &sys));
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    /// A scratch installation whose `$VARDIR/firewall` is a stand-in script
    /// that logs its arguments (no generated script ever runs here).
    struct Inst {
        d: tempfile::TempDir,
        g: Globals,
        sys: FakeSystem,
    }

    const FAKE_FIREWALL: &str = r#"#!/bin/sh
echo "$*" >> "$VARDIR/../log"
for a; do last=$a; done
case "$*" in
    *" help") echo "   savesets <file>" ;;
    *" info") echo "compiled today by the test" ;;
    *" savesets "*) echo sets > "$last" ;;
    *" stop") exit 3 ;;
    *" enable "*) exit 5 ;;
esac
exit 0
"#;

    impl Inst {
        fn new(conf: &str, started: bool) -> Inst {
            use std::os::unix::fs::PermissionsExt;
            let d = tempfile::tempdir().unwrap();
            let etc = d.path().join("etc/shorewallng");
            let var = d.path().join("var/shorewallng");
            std::fs::create_dir_all(&etc).unwrap();
            std::fs::create_dir_all(&var).unwrap();
            let conf = format!("IPTABLES=/bin/true\nCONFIG_PATH={}\nVERBOSITY=1\nMUTEX_TIMEOUT=5\n{}", etc.display(), conf);
            std::fs::write(etc.join("shorewallng.conf"), conf).unwrap();
            let rc = d.path().join("rc");
            std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", d.path().display())).unwrap();
            let fw = var.join("firewall");
            std::fs::write(&fw, FAKE_FIREWALL).unwrap();
            std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
            let old = SystemTime::now() - Duration::from_secs(100);
            set_mtime(&etc.join("shorewallng.conf"), old);
            set_mtime(&etc, old);
            let mut sys = FakeSystem::new();
            sys.uid = 0;
            sys.commands.insert("/bin/true -L shorewall -n".into(), CmdOutput { status: if started { 0 } else { 1 }, stdout: String::new(), stderr: String::new() });
            sys.commands.insert("date".into(), CmdOutput { status: 0, stdout: "today\n".into(), stderr: String::new() });
            Inst { g: Globals { rc: Some(rc), ..Globals::default() }, d, sys }
        }

        fn var(&self) -> PathBuf {
            self.d.path().join("var/shorewallng")
        }

        fn run(&self, c: &str, args: &[&str]) -> Result<u8, CliError> {
            let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            run(Family::Ipv4, &self.g, c, &args, &self.sys)
        }

        /// The script invocations so far (and forget them).
        fn log(&self) -> Vec<String> {
            let p = self.d.path().join("var/log");
            let v = std::fs::read_to_string(&p).unwrap_or_default().lines().map(str::to_string).collect();
            let _ = std::fs::remove_file(p);
            v
        }
    }

    #[test]
    fn start_restart_and_automake() {
        let i = Inst::new("STARTUP_ENABLED=Yes\nAUTOMAKE=Yes\n", false);
        // AUTOMAKE and an up-to-date script: no compile, the script starts
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore start"]);
        let mut g = i.g.clone();
        g.timestamp = true;
        g.debugging = Some(super::super::Debugging::Debug);
        let args: Vec<String> = vec!["-nC".into()];
        assert_eq!(run(Family::Ipv4, &g, "restart", &args, &i.sys).unwrap(), 0);
        assert_eq!(i.log(), ["-DntcV 1 -R restore restart"]);
        assert_eq!(i.run("reload", &["-f"]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore reload"]);
        // the lock is released
        assert!(!i.var().join("lock").exists());
        // errors
        assert_eq!(i.run("restart", &["-z"]).unwrap_err().msg, "The restart command does not accept this option: -z");
        assert_eq!(i.run("start", &["a", "b"]).unwrap_err().msg, "Too many arguments: b");
        assert_eq!(i.run("start", &["/no/such/dir"]).unwrap_err().msg, "Directory /no/such/dir does not exist");
        assert_eq!(i.run("restart", &["-f", i.d.path().to_str().unwrap()]).unwrap_err().msg, "Directory may not be specified with the -f option");
        assert!(i.log().is_empty());
        // already running
        let i = Inst::new("STARTUP_ENABLED=Yes\nAUTOMAKE=Yes\n", true);
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert!(i.log().is_empty());
    }

    #[test]
    fn startup_enabled() {
        let i = Inst::new("AUTOMAKE=Yes\n", false);
        let e = i.run("start", &[]).unwrap_err();
        assert_eq!((e.status, e.msg.as_str()), (6, "Startup is disabled"));
        let e = i.run("restart", &[]).unwrap_err();
        assert_eq!((e.status, e.msg.as_str()), (6, "Startup is disabled"));
        let i = Inst::new("STARTUP_ENABLED=No\nAUTOMAKE=Yes\n", false);
        let e = i.run("start", &[]).unwrap_err();
        assert_eq!(e.status, 6);
        assert!(e.msg.starts_with("Shorewallng startup is disabled. To enable startup, set STARTUP_ENABLED=Yes in "), "{}", e.msg);
        // restore only needs a non-empty value, as in the shell
        assert_eq!(i.run("restore", &[]).unwrap(), 2);
        let i = Inst::new("STARTUP_ENABLED=maybe\nAUTOMAKE=Yes\n", false);
        assert!(i.run("start", &[]).unwrap_err().msg.contains("Invalid Value for STARTUP_ENABLED: maybe"));
    }

    #[test]
    fn stop_clear_reset_enable_run_call() {
        let i = Inst::new("STARTUP_ENABLED=Yes\n", true);
        // the shell exits 0 whatever the script returns
        assert_eq!(i.run("stop", &[]).unwrap(), 0);
        assert_eq!(i.run("clear", &[]).unwrap(), 0);
        assert_eq!(i.run("reset", &["INPUT", "nat:PREROUTING"]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore stop", "-V 1 -R restore clear", "-V 1 -R restore reset INPUT nat:PREROUTING"]);
        assert_eq!(i.run("stop", &["now"]).unwrap_err().msg, "Too many arguments: now");
        // enable returns the script's status
        assert_eq!(i.run("enable", &["eth1"]).unwrap(), 5);
        assert_eq!(i.run("reenable", &["eth1"]).unwrap(), 0);
        assert_eq!(i.run("run", &["echo", "hi"]).unwrap(), 0);
        assert_eq!(i.run("call", &["info_command"]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore enable eth1", "-V 1 -R restore reenable eth1", "-V 1 -R restore run echo hi", "-V 1 -R restore call info_command"]);
        assert_eq!(i.run("run", &[]).unwrap_err().msg, "Missing function name");
        assert_eq!(i.run("call", &[]).unwrap_err().msg, "Missing argument");
        let i = Inst::new("STARTUP_ENABLED=Yes\n", false);
        assert_eq!(i.run("disable", &["eth1"]).unwrap_err().msg, "Shorewallng is not running");
        std::fs::remove_file(i.var().join("firewall")).unwrap();
        assert_eq!(i.run("stop", &[]).unwrap_err().msg, "Shorewallng has never been started");
        assert!(i.run("run", &["x"]).unwrap_err().msg.ends_with("firewall does not exist or is not executable"));
        // not root
        let mut i = Inst::new("STARTUP_ENABLED=Yes\n", true);
        i.sys.uid = 1000;
        assert_eq!(i.run("stop", &[]).unwrap_err().msg, "The 'stop' command may only be run by root");
    }

    #[test]
    fn status_codes_and_interfaces() {
        let i = Inst::new("STARTUP_ENABLED=Yes\n", true);
        assert_eq!(i.run("status", &[]).unwrap(), 0);
        std::fs::write(i.var().join("state"), "Stopped Sat Dec 12\n").unwrap();
        assert_eq!(i.run("status", &[]).unwrap(), 3);
        let i = Inst::new("STARTUP_ENABLED=Yes\n", false);
        assert_eq!(i.run("status", &[]).unwrap(), 4);
        assert_eq!(i.run("status", &["x"]).unwrap_err().msg, "Missing argument");
        assert!(i.run("status", &["-x"]).is_err());
        std::fs::write(i.var().join("eth1.status"), "1\n").unwrap();
        std::fs::write(i.var().join("eth0.status"), "0\n").unwrap();
        std::fs::write(i.var().join("eth2.status"), "x\n").unwrap();
        assert_eq!(show_interfaces(&i.var()), "   Interface eth0 is Enabled\n   Interface eth1 is Disabled\n   Interface eth2 is Unknown\n\n");
        assert_eq!(show_interfaces(&i.d.path().join("none")), "");
    }

    #[test]
    fn save_forget_restore() {
        use std::os::unix::fs::PermissionsExt;
        let mut i = Inst::new("STARTUP_ENABLED=Yes\nSAVE_ARPTABLES=No\n", true);
        i.sys.commands.insert(
            "/bin/true-save".into(),
            CmdOutput { status: 0, stdout: "*filter\n:INPUT ACCEPT [0:0]\n-A dynamic -s 1.2.3.4 -j ACCEPT\n-A INPUT -j DROP\nCOMMIT\n".into(), stderr: String::new() },
        );
        let var = i.var();
        std::fs::write(var.join("save"), "").unwrap();
        assert_eq!(i.run("save", &[]).unwrap(), 0);
        assert_eq!(std::fs::read_to_string(var.join("restore-iptables")).unwrap(), "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j DROP\nCOMMIT\n");
        assert_eq!(std::fs::metadata(var.join("restore")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(var.join("restore-iptables")).unwrap().permissions().mode() & 0o777, 0o600);
        // the script saved the ipsets
        assert_eq!(std::fs::read_to_string(var.join("restore-ipsets")).unwrap(), "sets\n");
        assert!(!var.join("save").exists());
        assert_eq!(i.log(), ["-V 1 -R restore help", &format!("-V 1 -R restore savesets {}/restore-ipsets", var.display())]);
        // a named file, with counters
        i.sys.commands.insert("/bin/true-save --counters".into(), CmdOutput { status: 0, stdout: "*filter\nCOMMIT\n".into(), stderr: String::new() });
        assert_eq!(i.run("save", &["-C", "keep"]).unwrap(), 0);
        assert!(var.join("keep-iptables").is_file());
        i.log();
        // restore runs the saved script with -R
        assert_eq!(i.run("restore", &["-C", "keep"]).unwrap(), 0);
        assert_eq!(i.log(), ["-cV 1 -R keep restore"]);
        assert_eq!(i.run("restore", &["missing"]).unwrap(), 2);
        assert!(i.run("restore", &["a/b"]).unwrap_err().msg.contains("<restore file> must specify a simple file name: a/b"));
        assert!(i.run("save", &[".x"]).unwrap_err().msg.contains("Reserved File Name: .x"));
        // reserved names and non-scripts
        assert_eq!(i.run("save", &["zones"]).unwrap(), 1);
        std::fs::write(var.join("notascript"), "").unwrap();
        assert_eq!(i.run("save", &["notascript"]).unwrap(), 1);
        // forget
        assert_eq!(i.run("forget", &["keep"]).unwrap(), 0);
        assert!(!var.join("keep").exists() && !var.join("keep-iptables").exists());
        assert_eq!(i.run("forget", &["notascript"]).unwrap(), 0);
        assert!(var.join("notascript").exists());
        assert_eq!(i.run("forget", &["a", "b"]).unwrap_err().msg, "Too many arguments: b");
        // not started: nothing saved
        let i = Inst::new("STARTUP_ENABLED=Yes\n", false);
        assert_eq!(i.run("save", &[]).unwrap(), 1);
        assert!(!i.var().join("restore").exists());
    }

    #[test]
    fn savesets_command() {
        let i = Inst::new("STARTUP_ENABLED=Yes\n", true);
        assert_eq!(i.run("savesets", &[]).unwrap(), 0);
        assert_eq!(std::fs::read_to_string(i.var().join("ipsets.save")).unwrap(), "sets\n");
        assert_eq!(i.run("savesets", &["x"]).unwrap_err().msg, "Too many arguments: x");
    }

    #[test]
    fn try_and_safe_arguments() {
        let i = Inst::new("STARTUP_ENABLED=Yes\n", true);
        assert_eq!(i.run("try", &[]).unwrap_err().msg, "Missing argument");
        let d = i.d.path().to_str().unwrap().to_string();
        assert!(i.run("try", &[&d, "10"]).unwrap_err().msg.contains("must be numeric"));
        assert_eq!(i.run("try", &[&d, "1s", "x"]).unwrap_err().msg, "Too many arguments: x");
        assert!(i.run("safe-start", &["-t", "10"]).unwrap_err().msg.contains("must be numeric"));
        assert_eq!(i.run("safe-start", &["-t"]).unwrap_err().msg, "The -t option requires a timeout value");
        assert_eq!(i.run("safe-start", &["-tn"]).unwrap_err().msg, "The safe-start command does not accept this option: -tn");
        // safe-start while running
        assert_eq!(i.run("safe-start", &[]).unwrap(), 0);
        assert!(i.log().is_empty());
        let i = Inst::new("", true);
        assert_eq!(i.run("safe-restart", &[]).unwrap_err().status, 6);
        assert_eq!(i.run("try", &[&d]).unwrap_err().status, 6);
    }
}
