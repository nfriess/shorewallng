// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The lifecycle commands: start, stop, clear,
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
//! Exit statuses follow the CLI's table ([`super::status`]): a failed
//! compile, script run or user exit is 1, also in stop, clear and reset
//! (the shell CLI exited 0 there, its last command being mutex_off), and so
//! is a rejected safe-*. run and call exit with the status of the command
//! or function ([`super::own_status`]); status exits 0, 3 or 4. The command
//! line is checked ([`command_line`]) before the root check and the
//! configuration.

use crate::config::conf::Opt;
use crate::config::environment::script_is_stale;
use super::args::{command_options, commands_with_options, CmdOpts};
use super::env::{self, Automake, CliConf, CliEnv};
use super::lock::{self, LockConfig};
use super::script::{RunFlags, Runner, DEFAULT_PATH};
use super::syslog::ErrorLog;
use super::{failure_status, only_root, own_status, status, CliError, Globals};
use crate::backend::Backend;
use crate::config::values::is_executable;
use crate::diag::Diag;
use crate::family::Family;
use crate::options::{Command, Options};
use crate::system::{RealSystem, System};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Environment variable of the hidden test hook: the answer safe-* reads
/// instead of standard input (`y` accepts; anything else rejects). Only
/// debug builds read it ([`test_hook`]).
pub const TEST_ANSWER: &str = "SHOREWALLNG_TEST_ANSWER";
/// Environment variable of the hidden test hook: `instant` makes timeouts
/// elapse at once (try's wait, and safe-*'s wait when no answer is
/// injected). Only debug builds read it ([`test_hook`]).
pub const TEST_CLOCK: &str = "SHOREWALLNG_TEST_CLOCK";

/// The value of the test hook `name` ([`TEST_ANSWER`], [`TEST_CLOCK`],
/// `log::TEST_ITERATIONS`) in a debug build, the build that every test
/// target runs. A release build (the packages) has no test hooks: this is
/// always `None` there, so a stray variable cannot change what the safe
/// commands, `try` or `logwatch` do.
#[cfg(debug_assertions)]
pub(crate) fn test_hook(sys: &dyn System, name: &str) -> Option<String> {
    sys.env(name)
}

/// The value of the test hook `name`: never one in a release build.
#[cfg(not(debug_assertions))]
pub(crate) fn test_hook(_sys: &dyn System, _name: &str) -> Option<String> {
    None
}

/// Is the test clock ([`TEST_CLOCK`]) `instant`?
pub(crate) fn instant_clock(sys: &dyn System) -> bool {
    test_hook(sys, TEST_CLOCK).as_deref() == Some("instant")
}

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
    /// Where the command's errors go besides standard error.
    errors: ErrorLog,
}

fn too_many_arguments(a: &str) -> CliError {
    CliError::usage(format!("Too many arguments: {}", a))
}

fn missing_argument() -> CliError {
    CliError::usage("Missing argument")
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
    let bad = || CliError::usage("The timeout value must be numeric, optionally followed by a suffix (s, m or h)");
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
    if let Some(a) = test_hook(sys, TEST_ANSWER) {
        return matches!(a.trim(), "y" | "Y");
    }
    if instant_clock(sys) {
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
    fn new(family: Family, g: &Globals, sys: &'a dyn System, command: &str, compiling: bool, errors: ErrorLog) -> Result<Life<'a>, CliError> {
        let env = CliEnv::new(family, g)?;
        let cc = env::get_config(&env, g, sys, compiling)?;
        env::check_vardir(&env.vardir, sys, false)?;
        let flags = RunFlags { debugging: g.debugging, noroutes: g.noroutes, timestamp: g.timestamp, ..RunFlags::default() };
        Ok(Life { automake: cc.automake, restorefile: cc.restorefile.clone(), fast: g.fast, env, g: g.clone(), cc, sys, command: command.to_string(), flags, errors })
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
        Runner {
            shell: self.cc.shell.clone(),
            vardir: self.env.vardir.clone(),
            path: self.path(),
            verbosity: self.cc.verbosity,
            flags: self.flags,
            restorefile: self.restorefile.clone(),
            syslog_errors: self.errors.enabled(),
        }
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

    /// lib.common mylogger: logger(1) from the configuration's PATH.
    fn mylogger(&self, level: &str, msg: &str) {
        if let Some(l) = self.sys.which_in_path("logger", &self.path()) {
            let _ = self.sys.run(&l.display().to_string(), &["-p", level, msg]);
        }
    }

    /// An error message: on standard error, and in the system log when
    /// nothing keeps standard error ([`ErrorLog`]).
    fn error(&self, msg: &str) {
        eprintln!("   ERROR: {}", msg);
        self.errors.error(self.sys, msg);
    }

    /// A directory argument (`g_shorewalldir`); the configuration is read
    /// again from it, as `compiler` does with `get_config Yes`. That `-c`
    /// was not also given is checked in [`command_line`].
    fn set_directory(&mut self, d: &str) -> Result<(), CliError> {
        let dir = resolve_dir(d)?;
        self.env.shorewalldir = Some(dir.clone());
        self.g.shorewalldir = Some(dir);
        Ok(())
    }

    /// Re-read the configuration after a directory argument (the shell's
    /// compiler() calls `get_config Yes`), keeping the command's own flags.
    fn reread_config(&mut self) -> Result<(), CliError> {
        if self.g.shorewalldir.is_some() {
            let cc = env::get_config(&self.env, &self.g, self.sys, true)?;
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
            self.error(&e.msg);
            return Err(e.status() as i32);
        }
        if let Err(e) = env::check_vardir(&self.env.vardir, self.sys, true) {
            self.error(&e.msg);
            return Err(2);
        }
        for w in env::config_dir_warnings(self.env.config_dir(), self.sys) {
            eprintln!("   WARNING: {}", w);
        }
        self.progress3(&format!("Compiling using {} {}...", self.product(), crate::VERSION));
        let mut o = Options::new(Command::Compile, self.env.family);
        o.directory = self.env.shorewalldir.clone();
        o.verbosity = self.cc.verbosity;
        o.rc = self.g.rc.clone();
        o.share_dir = self.g.share_dir.clone();
        o.output = Some(file.to_path_buf());
        let mut diag = Diag::new(o.verbosity);
        // get_config has given the warnings for the settings BACKEND ignores
        for w in &self.cc.backend_warnings {
            diag.shown_by_caller(w.clone());
        }
        // the environment this command was given (the process's)
        let sys = RealSystem::with_environment(self.sys.environment());
        let mut ctx = crate::context::Ctx::new(o, Box::new(sys), diag);
        if let Err(e) = crate::compiler::compile(&mut ctx) {
            self.error(&e.to_string());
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

    /// [`uptodate`], and the environment variables that the compile of
    /// `file` read still have their values (and it ran no shell code). At
    /// verbosity 1 or more, says why the environment makes it out of date.
    fn uptodate(&self, file: &Path) -> bool {
        if !uptodate(file, self.automake, &self.cc.config_path) {
            return false;
        }
        if let Some(b) = self.other_backend(file) {
            self.other_backend_message(file, b);
            return false;
        }
        let text = std::fs::read(file).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        match script_is_stale(&text, &|name: &str| self.sys.env(name)) {
            None => true,
            Some(why) => {
                if self.cc.verbosity >= 1 {
                    self.progress3(&format!("{} is not up to date: {}", file.display(), why));
                }
                false
            }
        }
    }

    /// The running firewall must not belong to the other back end
    /// ([`super::switch`]).
    fn check_switch(&self) -> Result<(), CliError> {
        let path = self.path();
        super::switch::check(&super::switch::Setting { backend: self.cc.backend, family: self.env.family, nft: &self.cc.nft, path: &path, product: self.env.product() }, self.sys)
    }

    /// The back end that the script `file` was compiled for, if it is not
    /// the configured one.
    fn other_backend(&self, file: &Path) -> Option<crate::backend::Backend> {
        let text = std::fs::read(file).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        Some(crate::backend::script_backend(&text)).filter(|b| *b != self.cc.backend)
    }

    /// Say that the script `file` was compiled for the back end `b`, at
    /// verbosity 1 or more.
    fn other_backend_message(&self, file: &Path, b: crate::backend::Backend) {
        if self.cc.verbosity >= 1 {
            self.progress3(&format!("{} was compiled for BACKEND={}; compiling", file.display(), b.as_str()));
        }
    }

    fn not_started_error(&self) -> CliError {
        CliError::fatal(format!("{} is not running", self.product()))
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
    fn start(&mut self, o: &CmdOpts, rest: &[String]) -> Result<u8, CliError> {
        if self.product_is_started() {
            eprintln!("   {} is already running", self.product());
            return Ok(0);
        }
        // -d (Perl debugger), -T (confess) and -D (compiler trace) are
        // accepted; they have no meaning for the built-in compiler
        self.fast |= o.has('f');
        if o.has('c') {
            self.automake = Automake::No;
        }
        self.flags.counters |= o.has('C');
        if o.has('p') {
            self.purge()?;
        }
        if let Some(d) = rest.first() {
            self.set_directory(d)?;
            self.automake = Automake::No;
        }
        let firewall = self.env.firewall();
        if (self.fast || self.automake != Automake::No) && !self.uptodate(&firewall) {
            self.fast = false;
            self.automake = Automake::No;
        }
        // the compile into $VARDIR/.start happens under the lock too
        let _m = self.mutex_on()?;
        self.check_switch()?;
        let rc = if self.automake != Automake::No {
            self.runner().run(&firewall, &["start"])
        } else {
            let file = self.vardir_file(".start");
            match self.compile(&file) {
                Ok(()) => self.runner().run(&file, &["start"]),
                Err(st) => {
                    self.mylogger("kern.err", &format!("ERROR:{} start failed", self.product()));
                    st
                }
            }
        };
        Ok(failure_status(rc))
    }

    // ------------------------------------------------------ restart / reload

    // Perl/shell: lib.cli-std std_restart_command
    fn restart(&mut self, o: &CmdOpts, rest: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        // -d, -T, -D and -i are accepted and ignored, as for start
        self.fast |= o.has('f');
        if o.has('c') {
            self.automake = Automake::No;
        }
        self.flags.noroutes |= o.has('n');
        self.flags.counters |= o.has('C');
        if o.has('p') {
            self.purge()?;
        }
        if let Some(d) = rest.first() {
            self.set_directory(d)?;
            self.automake = Automake::No;
        }
        let firewall = self.env.firewall();
        if !self.fast && self.automake != Automake::No && self.uptodate(&firewall) {
            self.fast = true;
        } else if self.fast && is_executable(&firewall) {
            // -f with a script of the other back end: compile
            if let Some(b) = self.other_backend(&firewall) {
                self.other_backend_message(&firewall, b);
                self.fast = false;
            }
        }
        let rc = if !self.fast {
            let file = self.vardir_file(&format!(".{}", cmd));
            // compile into $VARDIR/.restart or .reload under the lock
            let _m = self.mutex_on()?;
            self.check_switch()?;
            match self.compile(&file) {
                Ok(()) => self.runner().run(&file, &[&cmd]),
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
            self.check_switch()?;
            self.runner().run(&firewall, &[&cmd])
        };
        Ok(failure_status(rc))
    }

    // --------------------------------------------- stop, clear, reset, enable

    /// stop and clear (shorewall_cli): 1 when the script fails (the shell
    /// exited 0 whatever it returned).
    fn stop_clear(&mut self) -> Result<u8, CliError> {
        let firewall = self.env.firewall();
        if !is_executable(&firewall) {
            return Err(CliError::fatal(format!("{} has never been started", self.product())));
        }
        let _m = self.mutex_on()?;
        Ok(failure_status(self.runner().run(&firewall, &[&self.command])))
    }

    /// reset [chain ...] (shorewall_cli): 1 when the script fails, as for
    /// stop. A script of the nftables back end gets the chains' names in
    /// its table ([`super::nft::reset_chain_names`]).
    fn reset(&mut self, args: &[String]) -> Result<u8, CliError> {
        let _m = self.mutex_on()?;
        let firewall = self.env.firewall();
        if !is_executable(&firewall) {
            return Err(CliError::fatal(format!("{} has never been started", self.product())));
        }
        let text = std::fs::read(&firewall).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let chains = if crate::backend::script_backend(&text) == Backend::Nftables { super::nft::reset_chain_names(args)? } else { args.to_vec() };
        let mut v: Vec<&str> = vec!["reset"];
        v.extend(chains.iter().map(String::as_str));
        Ok(failure_status(self.runner().run(&firewall, &v)))
    }

    /// enable, disable, reenable <interface>: the script does the work (and
    /// takes the lock itself).
    fn enable_disable(&mut self, args: &[String]) -> Result<u8, CliError> {
        if !self.product_is_started() {
            return Err(self.not_started_error());
        }
        let mut v: Vec<&str> = vec![&self.command];
        v.extend(args.iter().map(String::as_str));
        Ok(failure_status(self.runner().run(&self.env.firewall(), &v)))
    }

    /// `$VARDIR/firewall`, for run and call: an error if it is not there.
    fn existing_firewall(&self) -> Result<PathBuf, CliError> {
        let firewall = self.env.firewall();
        if !is_executable(&firewall) {
            return Err(CliError::fatal(format!("{} does not exist or is not executable", firewall.display())));
        }
        Ok(firewall)
    }

    /// run <command> [args]: exits with the command's own status.
    // Perl/shell: lib.cli-std run_command
    fn run(&mut self, args: &[String]) -> Result<u8, CliError> {
        let firewall = self.existing_firewall()?;
        if !self.uptodate(&firewall) {
            eprintln!("   WARNING: {} is not up to date", firewall.display());
        }
        let mut v: Vec<&str> = vec!["run"];
        v.extend(args.iter().map(String::as_str));
        Ok(own_status(self.runner().run(&firewall, &v)))
    }

    /// call <function> [args]: the CLI's own shell functions do not exist
    /// here, so the function is always looked up in the generated script.
    /// Exits with the function's own status (the script's, when it has no
    /// such function).
    fn call(&mut self, args: &[String]) -> Result<u8, CliError> {
        let firewall = self.existing_firewall()?;
        let mut v: Vec<&str> = vec!["call"];
        v.extend(args.iter().map(String::as_str));
        Ok(own_status(self.runner().run(&firewall, &v)))
    }

    // --------------------------------------------------------------- status

    // Perl/shell: lib.cli status_command, show_status, show_interfaces
    fn status(&mut self, o: &CmdOpts) -> Result<u8, CliError> {
        let interfaces = o.has('i');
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
    fn savesets_command(&mut self) -> Result<u8, CliError> {
        if !self.script_has_savesets() {
            return Ok(status::FAILURE);
        }
        let file = self.vardir_file("ipsets.save");
        let st = self.runner().run(&self.env.firewall(), &["savesets", &file.display().to_string()]);
        if st == 0 {
            self.progress3(&format!("The ipsets have been saved to {}", file.display()));
        }
        Ok(failure_status(st))
    }

    /// lib.cli save_config: save the running configuration to `restorepath`.
    /// Returns 0 on success.
    // Perl/shell: lib.cli save_config
    fn save_config(&self, restorepath: &Path) -> Result<i32, CliError> {
        let nftables = self.cc.backend == Backend::Nftables;
        let iptables_save = format!("{}-save", self.cc.iptables);
        if nftables {
            if self.nft().is_none() {
                eprintln!("{} does not exist or is not executable", self.nft_setting());
            }
        } else if !is_executable(Path::new(&iptables_save)) {
            eprintln!("{} does not exist or is not executable", iptables_save);
        }
        if !self.product_is_started() {
            eprintln!("{} isn't started", self.product());
            return Ok(1);
        }
        env::check_vardir(&self.env.vardir, self.sys, true)?;
        if restorepath.is_file() && !is_executable(restorepath) {
            eprintln!("   ERROR: {} exists and is not a saved {} configuration", restorepath.display(), self.product());
            return Ok(1);
        }
        const RESERVED: &[&str] = &["capabilities", "chains", "default_route", "firewall", "firewall.conf", "nat", "proxyarp", "restarted", "rt_tables", "save", "state", "undo_routing", "zones"];
        if RESERVED.contains(&self.restorefile.as_str()) {
            eprintln!("   ERROR: Reserved file name: {}", self.restorefile);
            return Ok(1);
        }
        env::validate_restorefile(&self.restorefile, Opt::Restorefile.name()).map_err(CliError::fatal)?;
        let status = if nftables { self.do_save_nft(restorepath) } else { self.do_save(restorepath, &iptables_save) };
        if status == 0 {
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
            let dynamic_accept = static_re!("-A dynamic.* -j ACCEPT");
            let kept: String = saved.lines().filter(|l| !dynamic_accept.is_match(l)).map(|l| format!("{}\n", l)).collect();
            // the shell's pipeline fails when grep selects nothing
            if !kept.is_empty() && std::fs::copy(&firewall, restorepath).is_ok() && write_private(&path_of("-iptables"), &kept).is_ok() {
                set_mode(restorepath, 0o700);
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
        match &self.cc.save_arptables {
            Ok(true) => {
                let configured = self.cc.arptables.clone();
                let name = if configured.is_empty() { "arptables".to_string() } else { configured.clone() };
                let arptables = if name.contains('/') { Some(PathBuf::from(&name)) } else { self.mywhich(&name) };
                match arptables {
                    Some(a) => {
                        if let Ok(o) = self.sys.run(&format!("{}-save", a.display()), &[]) {
                            if o.status == 0 && o.stdout.lines().any(|l| l.starts_with("-A")) {
                                let _ = write_private(&arpfile, &o.stdout);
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
            Ok(false) => {
                let _ = std::fs::remove_file(&arpfile);
            }
            Err(v) => eprintln!("   WARNING: Invalid value ({}) for SAVE_ARPTABLES", v),
        }

        // savesets: the script saves the ipsets itself; otherwise SAVE_IPSETS
        let saved_by_script = self.script_has_savesets() && self.runner().run(&firewall, &["savesets", &path_of("-ipsets").display().to_string()]) == 0;
        if !saved_by_script {
            match &self.cc.save_ipsets {
                Ok(true) => {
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
                            if o.status == 0 && o.stdout.lines().any(|l| l.starts_with("-N") || l.starts_with("create ")) {
                                let _ = write_private(&f, &o.stdout);
                            }
                        }
                    }
                }
                Ok(false) => {}
                Err(v) => eprintln!("   WARNING: Invalid value ({}) for SAVE_IPSETS", v),
            }
        }
        status
    }

    /// NFT, as the configuration gives it (`nft` when it does not).
    fn nft_setting(&self) -> &str {
        if self.cc.nft.is_empty() {
            "nft"
        } else {
            &self.cc.nft
        }
    }

    /// The nft program: NFT, or `nft` from PATH.
    fn nft(&self) -> Option<PathBuf> {
        let nft = self.nft_setting();
        if nft.contains('/') {
            Some(PathBuf::from(nft)).filter(|p| is_executable(p))
        } else {
            self.mywhich(nft)
        }
    }

    /// `save` with BACKEND=nftables: the compiled script to `restorepath`
    /// and shorewallng's table, as `nft list table` lists it, to
    /// `<restorepath>-nft`, which the script's `restore` loads; for IPv4
    /// also shorewallng's arp table (the arprules entries), when there is
    /// one. The listing has the elements of the sets; it keeps the counters
    /// only with `-C`. SAVE_IPSETS adds nothing, and SAVE_ARPTABLES does
    /// not apply: the arp table is always saved. Returns 0 on success.
    fn do_save_nft(&self, restorepath: &Path) -> i32 {
        use std::os::unix::fs::PermissionsExt;
        let firewall = self.env.firewall();
        let saved = PathBuf::from(format!("{}-nft", restorepath.display()));
        if !firewall.is_file() {
            eprintln!("   ERROR: {} does not exist", firewall.display());
            return 1;
        }
        if let Some(b) = self.other_backend(&firewall) {
            eprintln!("   ERROR: {} was compiled for BACKEND={}; Currently-running Configuration Not Saved", firewall.display(), b.as_str());
            return 1;
        }
        let family = crate::backend::nftables::family_name(self.env.family);
        let listing = self.nft().and_then(|nft| self.sys.run(&nft.display().to_string(), &["list", "table", family, crate::backend::nftables::TABLE]).ok()).filter(|o| o.status == 0 && !o.stdout.is_empty());
        let Some(listing) = listing else {
            eprintln!("   ERROR: Currently-running Configuration Not Saved");
            return 1;
        };
        let mut kept = super::nft::without_opens(&listing.stdout);
        if self.env.family == crate::family::Family::Ipv4 {
            let arp = self.nft().and_then(|nft| self.sys.run(&nft.display().to_string(), &["list", "table", "arp", crate::backend::nftables::TABLE]).ok()).filter(|o| o.status == 0);
            if let Some(arp) = arp {
                kept.push_str(&arp.stdout);
            }
        }
        let text = if self.flags.counters { kept } else { zero_counters(&kept) };
        if std::fs::copy(&firewall, restorepath).is_err() || write_private(&saved, &text).is_err() {
            eprintln!("   ERROR: Currently-running Configuration Not Saved");
            return 1;
        }
        let _ = std::fs::set_permissions(restorepath, std::fs::Permissions::from_mode(0o700));
        println!("   Currently-running Configuration Saved to {}", restorepath.display());
        self.run_user_exit("save");
        0
    }

    // Perl/shell: lib.cli save_command
    fn save(&mut self, o: &CmdOpts, rest: &[String]) -> Result<u8, CliError> {
        self.flags.counters |= o.has('C');
        if let Some(f) = rest.first() {
            self.restorefile = f.clone();
        }
        let restorepath = self.vardir_file(&self.restorefile);
        let _m = self.mutex_on()?;
        Ok(self.save_config(&restorepath)? as u8)
    }

    // Perl/shell: lib.cli forget_command
    fn forget(&mut self, rest: &[String]) -> Result<u8, CliError> {
        if let Some(f) = rest.first() {
            self.restorefile = f.clone();
        }
        let restorepath = self.vardir_file(&self.restorefile);
        if is_executable(&restorepath) {
            for suffix in ["", "-iptables", "-ipsets", "-arptables", "-nft"] {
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
    fn restore(&mut self, o: &CmdOpts, rest: &[String]) -> Result<u8, CliError> {
        self.flags.noroutes |= o.has('n');
        self.flags.counters |= o.has('C');
        if o.has('p') {
            self.purge()?;
        }
        if let Some(f) = rest.first() {
            self.restorefile = f.clone();
        }
        let restorepath = self.vardir_file(&self.restorefile);
        let _m = self.mutex_on()?;
        self.check_switch()?;
        if is_executable(&restorepath) {
            // a configuration saved with the other back end
            if let Some(b) = self.other_backend(&restorepath) {
                self.error(&format!("{} was saved with BACKEND={}, and the configuration has BACKEND={}", restorepath.display(), b.as_str(), self.cc.backend.as_str()));
                return Ok(status::FAILURE);
            }
            self.progress3(&format!("Restoring {}...", self.product()));
            let st = self.runner().run(&restorepath, &["restore"]);
            if st == 0 {
                self.progress3(&format!("{} restored from {}", self.product(), restorepath.display()));
            }
            Ok(failure_status(st))
        } else {
            println!("File {}: file not found", restorepath.display());
            Ok(status::FAILURE)
        }
    }

    // ------------------------------------------------------- try and safe-*

    /// Compile to `$VARDIR/.<command>`. The shell exits 0 here when the
    /// compiler fails (`if ! compiler ...; then status=$?`); shorewallng exits
    /// 1.
    fn compile_for(&mut self, command: &str) -> Result<PathBuf, u8> {
        let file = self.vardir_file(&format!(".{}", command));
        self.compile(&file).map_err(failure_status)?;
        Ok(file)
    }

    /// Wait for try's timeout (or not at all with the test clock).
    fn sleep(&self, d: Duration) {
        if !instant_clock(self.sys) {
            std::thread::sleep(d);
        }
    }

    // Perl/shell: lib.cli-std try_command
    fn try_command(&mut self, o: &CmdOpts, rest: &[String]) -> Result<u8, CliError> {
        self.flags.noroutes |= o.has('n');
        // command_line checked that the directory is there
        self.set_directory(&rest[0])?;
        let timeout = rest.get(1).map(|t| parse_timeout(t)).transpose()?;
        // the choice of command, the compile into $VARDIR/.start or .reload,
        // the saved configuration and the script run all happen under the lock
        let _m = self.mutex_on()?;
        self.check_switch()?;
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
        if self.runner().run(&file, &[command]) != 0 {
            return Ok(status::FAILURE);
        }
        if let Some(t) = timeout {
            self.sleep(t);
            if command == "reload" {
                self.runner().run(&self.vardir_file(".try"), &["restore"]);
            } else {
                self.runner().run(&file, &["clear"]);
            }
        }
        Ok(0)
    }

    // Perl/shell: lib.cli-std safe_commands
    fn safe(&mut self, o: &CmdOpts, rest: &[String]) -> Result<u8, CliError> {
        let cmd = self.command.clone();
        self.flags.noroutes |= o.has('n');
        let timeout = o.value('t').unwrap_or("60").to_string();
        if let Some(d) = rest.first() {
            self.set_directory(d)?;
        }
        // as for try: everything from here on happens under the lock
        let _m = self.mutex_on()?;
        self.check_switch()?;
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
        if self.runner().run(&file, &[&command]) != 0 {
            return Ok(status::FAILURE);
        }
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
            return Ok(status::FAILURE);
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
    if cfg.timeout > 0 {
        lock::release_on_signals();
    }
    lock::mutex_on(&cfg, &mut |w| eprintln!("   {}", w))
}

/// lib.common product_is_started: `$g_tool -L shorewall -n` succeeds
/// (retried while it reports a busy xtables lock, status 4). With
/// BACKEND=nftables, lib.nftables product_is_started: the chain that says
/// that the firewall is started is in shorewallng's table (NFT, or `nft`
/// from the configuration's PATH, lists it).
pub(crate) fn product_is_started(cc: &CliConf, sys: &dyn System) -> bool {
    if cc.backend == crate::backend::Backend::Nftables {
        use crate::backend::nftables::{family_name, script::started_chain, TABLE};
        let nft = match cc.nft.as_str() {
            n if n.contains('/') => n.to_string(),
            n => {
                let path = cc.path.clone().unwrap_or_else(|| DEFAULT_PATH.to_string());
                match sys.which_in_path(if n.is_empty() { "nft" } else { n }, &path) {
                    Some(p) => p.display().to_string(),
                    None => return false,
                }
            }
        };
        let chain = started_chain();
        return matches!(sys.run(&nft, &["list", "chain", family_name(cc.family), TABLE, &chain]), Ok(o) if o.status == 0);
    }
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

/// The listing `text` of `nft list table` with every counter at zero.
fn zero_counters(text: &str) -> String {
    static_re!(r"packets [0-9]+ bytes [0-9]+").replace_all(text, "packets 0 bytes 0").into_owned()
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

/// The command line of a lifecycle command, checked before the root check
/// and the configuration, so that a usage error is reported whoever runs
/// the command: the options, the number of operands, and what can be
/// checked from the command line alone. Returns the options and the
/// operands.
// Perl/shell: the option loops and argument checks of lib.cli and lib.cli-std
fn command_line(command: &str, g: &Globals, args: &[String]) -> Result<(CmdOpts, Vec<String>), CliError> {
    let (o, rest) = if commands_with_options().contains(&command) { command_options(command, args)? } else { (CmdOpts::default(), args.to_vec()) };
    let at_most = |n: usize| rest.get(n).map_or(Ok(()), |a| Err(too_many_arguments(a)));
    // a directory operand, with -c or -f
    let directory = |fast: bool| -> Result<(), CliError> {
        if let Some(d) = rest.first() {
            if g.shorewalldir.is_some() {
                return Err(CliError::usage(format!("A directory has already been specified: {}", d)));
            }
            if fast {
                return Err(CliError::usage("Directory may not be specified with the -f option"));
            }
        }
        Ok(())
    };
    let restore_file = || match rest.first() {
        Some(f) => env::validate_restorefile(f, "<restore file>").map_err(CliError::usage),
        None => Ok(()),
    };
    match command {
        "run" if rest.is_empty() => return Err(CliError::usage("Missing function name")),
        "call" if rest.is_empty() => return Err(missing_argument()),
        "stop" | "clear" | "savesets" => at_most(0)?,
        // as in the shell
        "status" if !rest.is_empty() => return Err(missing_argument()),
        "start" | "restart" | "reload" => {
            at_most(1)?;
            directory(g.fast || o.has('f'))?;
        }
        "save" | "forget" | "restore" => {
            at_most(1)?;
            restore_file()?;
        }
        "try" => {
            if rest.is_empty() {
                return Err(missing_argument());
            }
            at_most(2)?;
            directory(false)?;
            if let Some(t) = rest.get(1) {
                parse_timeout(t)?;
            }
        }
        "safe-start" | "safe-restart" | "safe-reload" => {
            for (_, v) in o.values.iter().filter(|(c, _)| *c == 't') {
                parse_timeout(v)?;
            }
            at_most(1)?;
            directory(false)?;
        }
        _ => {}
    }
    Ok((o, rest))
}

/// Write `text` to `path`, a saved ruleset or set listing, with mode 0600
/// from the start: a new file is made with it, and an existing one gets it
/// before it is written.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(text.as_bytes())
}

/// Run one lifecycle command; returns the exit status.
// Perl/shell: lib.cli shorewall_cli (the lifecycle cases), lib.cli-std compiler_command
pub fn run(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System) -> Result<u8, CliError> {
    let errors = ErrorLog::new(sys, family, command);
    let r = dispatch(family, g, command, args, sys, errors);
    if let Err(e) = &r {
        errors.error(sys, &e.msg);
    }
    r
}

/// The lifecycle command, after its error log is set up.
fn dispatch(family: Family, g: &Globals, command: &str, args: &[String], sys: &dyn System, errors: ErrorLog) -> Result<u8, CliError> {
    let (o, rest) = command_line(command, g, args)?;
    only_root(sys, command)?;
    // the commands that compile: a removed option is an error for them
    let compiling = matches!(command, "start" | "restart" | "reload" | "try" | "safe-start" | "safe-restart" | "safe-reload");
    let mut l = Life::new(family, g, sys, command, compiling, errors)?;
    match command {
        "start" => l.start(&o, &rest),
        "restart" | "reload" => l.restart(&o, &rest),
        "stop" | "clear" => l.stop_clear(),
        "reset" => l.reset(&rest),
        "enable" | "disable" | "reenable" => l.enable_disable(&rest),
        "run" => l.run(&rest),
        "call" => l.call(&rest),
        "status" => l.status(&o),
        "savesets" => l.savesets_command(),
        "save" => l.save(&o, &rest),
        "forget" => l.forget(&rest),
        "restore" => l.restore(&o, &rest),
        "try" => l.try_command(&o, &rest),
        "safe-start" | "safe-restart" | "safe-reload" => l.safe(&o, &rest),
        _ => unreachable!("not a lifecycle command: {}", command),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{CmdOutput, FakeSystem};
    use std::time::SystemTime;

    /// A saved file is 0600 whether it is new or was there with another
    /// mode, whatever the umask.
    #[test]
    fn saved_files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("restore-nft");
        write_private(&f, "new\n").unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        write_private(&f, "again\n").unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "again\n");
    }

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
    *" reset nosuchchain") exit 2 ;;
    *" run exit "*|*" call exit "*) exit $last ;;
    *" call nosuchfunction") exit 2 ;;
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
            // the iptables back end unless the test sets BACKEND
            let backend = if conf.contains("BACKEND=") { "" } else { "BACKEND=iptables\n" };
            let conf = format!("IPTABLES=/bin/true\nCONFIG_PATH={}\nVERBOSITY=1\nMUTEX_TIMEOUT=5\n{}{}", etc.display(), conf, backend);
            std::fs::write(etc.join("shorewallng.conf"), conf).unwrap();
            let rc = d.path().join("rc");
            std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", d.path().display())).unwrap();
            let fw = var.join("firewall");
            std::fs::write(&fw, FAKE_FIREWALL).unwrap();
            std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
            // VARDIR as root needs it (the umask may leave it group-writable)
            std::fs::set_permissions(&var, std::fs::Permissions::from_mode(0o700)).unwrap();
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
        let i = Inst::new("AUTOMAKE=Yes\n", false);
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
        let i = Inst::new("AUTOMAKE=Yes\n", true);
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert!(i.log().is_empty());
    }

    /// AUTOMAKE reuses `$VARDIR/firewall` only while the environment
    /// variables its compile read keep their values (WAN_HAS_IP unset,
    /// then 1, then unset again; an unrelated variable does not count),
    /// and never when the compile ran shell code. A recompile here fails
    /// With PATH=/nonexistent, nothing the commands run finds logger(1).
    /// PATH=/nonexistent keeps logger(1) from being found.
    #[test]
    fn automake_follows_the_recorded_environment() {
        use crate::config::environment::RECORD_PREFIX;
        use std::os::unix::fs::PermissionsExt;
        let mut i = Inst::new("AUTOMAKE=Yes\nPATH=/nonexistent\n", false);
        let fw = i.var().join("firewall");
        let with_record = |line: &str| {
            std::fs::write(&fw, FAKE_FIREWALL.replacen("\n", &format!("\n{} {}\n", RECORD_PREFIX, line), 1)).unwrap();
            std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        with_record("WAN_HAS_IP");
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore start"]);
        i.sys.environment.insert("UNRELATED".into(), "x".into());
        assert_eq!(i.run("restart", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore restart"]);
        // set: recompiled (and the compile fails)
        i.sys.environment.insert("WAN_HAS_IP".into(), "1".into());
        assert_eq!(i.run("start", &[]).unwrap(), 1);
        assert_eq!(i.run("restart", &[]).unwrap(), 1);
        assert!(i.log().is_empty());
        // a script compiled with WAN_HAS_IP=1
        with_record("WAN_HAS_IP=1");
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore start"]);
        // unset again
        i.sys.environment.remove("WAN_HAS_IP");
        assert_eq!(i.run("start", &[]).unwrap(), 1);
        assert!(i.log().is_empty());
        // `run` warns about a script that is not up to date, and runs it
        assert_eq!(i.run("run", &["exit", "0"]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore run exit 0"]);
        // shell code ran at compile time: always recompiled, with nothing
        // changed
        with_record("(shell code ran at compile time; AUTOMAKE always recompiles)");
        assert_eq!(i.run("start", &[]).unwrap(), 1);
        assert_eq!(i.run("reload", &[]).unwrap(), 1);
        assert!(i.log().is_empty());
        // a record that cannot be read counts as a change
        with_record("1BAD");
        assert_eq!(i.run("start", &[]).unwrap(), 1);
        // -f with an explicit restart still uses the script as it is
        assert_eq!(i.run("restart", &["-f"]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore restart"]);
    }

    /// Why AUTOMAKE recompiles, as shown at verbosity 1 or more.
    /// A script compiled for the other back end is never run in the place
    /// of a compile: AUTOMAKE and `-f` compile (here the compile fails),
    /// while `stop` and `clear` still run it.
    #[test]
    fn a_script_of_the_other_back_end_is_compiled_again() {
        use std::os::unix::fs::PermissionsExt;
        let i = Inst::new("AUTOMAKE=Yes\nPATH=/nonexistent\n", false);
        let fw = i.var().join("firewall");
        std::fs::write(&fw, FAKE_FIREWALL.replacen("\n", &format!("\n{}\n", crate::backend::NFTABLES_HEADER), 1)).unwrap();
        std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(i.run("start", &[]).unwrap(), 1);
        assert_eq!(i.run("start", &["-f"]).unwrap(), 1);
        assert_eq!(i.run("restart", &[]).unwrap(), 1);
        assert_eq!(i.run("restart", &["-f"]).unwrap(), 1);
        assert_eq!(i.run("reload", &["-f"]).unwrap(), 1);
        assert!(i.log().is_empty());
        assert_eq!(i.run("clear", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore clear"]);
    }

    #[test]
    fn automake_says_why_it_recompiles() {
        use crate::config::environment::{script_is_stale, RECORD_PREFIX};
        let env = |n: &str| (n == "WAN_HAS_IP").then(|| "1".to_string());
        let why = script_is_stale(&format!("#!/bin/sh\n{} WAN_HAS_IP\n", RECORD_PREFIX), &env).unwrap();
        assert_eq!(format!("/var/lib/shorewallng/firewall is not up to date: {}", why), "/var/lib/shorewallng/firewall is not up to date: the environment variable WAN_HAS_IP has changed since the last compile");
        let why = script_is_stale(&format!("#!/bin/sh\n{} (shell code ran at compile time; AUTOMAKE always recompiles)\n", RECORD_PREFIX), &env).unwrap();
        assert_eq!(why.to_string(), "the configuration runs shell code at compile time");
    }

    /// The logger(1) runs so far, as the fake system recorded them.
    fn logged(i: &Inst) -> Vec<String> {
        i.sys.log.borrow().iter().filter(|l| l.contains("logger ")).cloned().collect()
    }

    /// A compile that fails: start and restart say so on standard error,
    /// and in the system log when nothing keeps standard error (a pipe
    /// here; not a terminal, not the journal), with the "start failed"
    /// message of mylogger. Only the fake logger is ever run.
    #[test]
    fn failed_compile_goes_to_the_system_log_when_nothing_keeps_stderr() {
        let mut i = Inst::new("", false);
        i.g.share_dir = Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("share"));
        i.sys.programs.push("logger".into());
        i.sys.stderr = crate::system::Stream { terminal: false, id: Some((14, 3)) };
        let etc = i.d.path().join("etc/shorewallng");
        std::fs::write(etc.join("capabilities"), "not a capability\n").unwrap();
        let cap = etc.join("capabilities");
        // a directory argument: as a non-root user, the compiler skips CONFDIR
        assert_eq!(i.run("start", &[etc.to_str().unwrap()]).unwrap(), 1);
        assert_eq!(
            logged(&i),
            [
                format!("/usr/sbin/logger -p daemon.err -t shorewallng ERROR: {}:1: unrecognized capabilities entry", cap.display()),
                "/usr/sbin/logger -p kern.err ERROR:Shorewallng start failed".to_string(),
            ]
        );
        assert!(i.log().is_empty());
        // an error before the compile (here a usage error) goes there too
        i.sys.log.borrow_mut().clear();
        assert!(i.run("reload", &["-z"]).is_err());
        assert_eq!(logged(&i), ["/usr/sbin/logger -p daemon.err -t shorewallng ERROR: The reload command does not accept this option: -z"]);
        // a terminal, or the journal (JOURNAL_STREAM names standard
        // error): only the "failed" message, as before
        for terminal in [true, false] {
            i.sys.log.borrow_mut().clear();
            i.sys.stderr.terminal = terminal;
            if !terminal {
                i.sys.environment.insert("JOURNAL_STREAM".into(), "14:3".into());
            }
            assert_eq!(i.run("restart", &[etc.to_str().unwrap()]).unwrap(), 1);
            assert_eq!(logged(&i), ["/usr/sbin/logger -p kern.err ERROR:Shorewallng restart failed"], "terminal {}", terminal);
        }
        // other commands never: stop's script fails here, and try's
        // compile
        i.sys.environment.clear();
        i.sys.log.borrow_mut().clear();
        assert_eq!(i.run("stop", &[]).unwrap(), 1);
        let _ = i.run("try", &[etc.to_str().unwrap()]);
        assert!(logged(&i).iter().all(|l| !l.contains("daemon.err")), "{:?}", logged(&i));
    }

    /// start, restart and reload tell the script to send its errors to the
    /// system log when nothing keeps standard error; other commands, and
    /// these on a terminal or under the journal, do not.
    #[test]
    fn the_script_is_told_where_errors_go() {
        let i = Inst::new("AUTOMAKE=Yes\n", false);
        let fw = i.var().join("firewall");
        std::fs::write(&fw, FAKE_FIREWALL.replacen("echo \"$*\"", "echo \"$* [${SW_SYSLOG_ERRORS-}]\"", 1)).unwrap();
        let mut i = i;
        i.sys.stderr = crate::system::Stream { terminal: false, id: Some((14, 3)) };
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert_eq!(i.run("reload", &[]).unwrap(), 0);
        assert_eq!(i.run("clear", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore start [Yes]", "-V 1 -R restore reload [Yes]", "-V 1 -R restore clear []"]);
        i.sys.environment.insert("JOURNAL_STREAM".into(), "14:3".into());
        assert_eq!(i.run("restart", &[]).unwrap(), 0);
        i.sys.environment.clear();
        i.sys.stderr.terminal = true;
        assert_eq!(i.run("restart", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore restart []", "-V 1 -R restore restart []"]);
    }

    #[test]
    fn compile_happens_under_the_lock() {
        // a compile here would fail, and say so in the system log
        let mut i = Inst::new("MUTEX_TIMEOUT=1\n", false);
        i.g.share_dir = Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("share"));
        i.sys.programs.push("logger".into());
        std::fs::write(i.d.path().join("etc/shorewallng/capabilities"), "not a capability\n").unwrap();
        let etc = i.d.path().join("etc/shorewallng");
        let etc = etc.to_str().unwrap();
        // PID 1 always runs: the lock is held and MUTEX_TIMEOUT runs out
        let lock = i.var().join("lock");
        std::fs::write(&lock, "1\n").unwrap();
        for (c, args) in [("start", vec![]), ("restart", vec![]), ("reload", vec![etc]), ("try", vec![etc]), ("safe-restart", vec![])] {
            let e = i.run(c, &args).unwrap_err();
            assert_eq!((e.status(), e.msg.clone()), (1, format!("Can't lock {}", lock.display())), "{}", c);
        }
        // nothing was compiled, saved or run: only the lock errors of
        // start, restart and reload were logged
        let lock_error = format!("/usr/sbin/logger -p daemon.err -t shorewallng ERROR: Can't lock {}", lock.display());
        assert_eq!(logged(&i), [lock_error.clone(), lock_error.clone(), lock_error]);
        assert!(i.log().is_empty());
        for f in [".start", ".restart", ".reload", ".try", ".safe"] {
            assert!(!i.var().join(f).exists(), "{}", f);
        }
        assert_eq!(std::fs::read_to_string(&lock).unwrap(), "1\n");
    }

    /// Whether the firewall starts at boot is the init system's business:
    /// without STARTUP_ENABLED every command that starts it does so.
    /// STARTUP_ENABLED is a removed option: with any value, a command that
    /// compiles fails with the removed-option error (status 1, never 6), and
    /// the other commands warn and go on.
    #[test]
    fn startup_is_not_guarded_and_removed_options_fail_compiling_commands() {
        let i = Inst::new("AUTOMAKE=Yes\n", false);
        assert_eq!(i.run("start", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore start"]);
        let i = Inst::new("AUTOMAKE=Yes\n", true);
        assert_eq!(i.run("restart", &[]).unwrap(), 0);
        assert_eq!(i.run("reload", &[]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore restart", "-V 1 -R restore reload"]);
        let i = Inst::new("", false);
        assert_eq!(i.run("restore", &[]).unwrap(), 1);
        for value in ["Yes", "No", "", "maybe"] {
            let i = Inst::new(&format!("AUTOMAKE=Yes\nSTARTUP_ENABLED={}\n", value), true);
            let d = i.d.path().join("etc/shorewallng");
            let d = d.to_str().unwrap();
            for (c, args) in [("start", vec![]), ("restart", vec![]), ("reload", vec![]), ("try", vec![d]), ("safe-start", vec![]), ("safe-restart", vec![]), ("safe-reload", vec![])] {
                let e = i.run(c, &args).unwrap_err();
                assert_eq!(e.status(), 1, "{} {}", c, value);
                assert!(e.msg.contains("shorewallng.conf:6: the STARTUP_ENABLED option has been removed: the init system decides"), "{}: {}", c, e.msg);
            }
            assert!(i.log().is_empty(), "{}", value);
            // stop, status, ... warn and go on (the fake script's stop
            // fails)
            assert_eq!(i.run("stop", &[]).unwrap(), 1);
            assert_eq!(i.run("status", &[]).unwrap(), 0);
            assert_eq!(i.log(), ["-V 1 -R restore stop", "-V 1 -R restore info"]);
        }
    }

    #[test]
    fn stop_clear_reset_enable_run_call() {
        let i = Inst::new("", true);
        // a failed script run is a failure, whatever the script returns
        // (the fake script's stop exits 3); the shell CLI exited 0
        assert_eq!(i.run("stop", &[]).unwrap(), 1);
        assert_eq!(i.run("clear", &[]).unwrap(), 0);
        assert_eq!(i.run("reset", &["INPUT", "nat:PREROUTING"]).unwrap(), 0);
        assert_eq!(i.run("reset", &["nosuchchain"]).unwrap(), 1);
        assert_eq!(i.log(), ["-V 1 -R restore stop", "-V 1 -R restore clear", "-V 1 -R restore reset INPUT nat:PREROUTING", "-V 1 -R restore reset nosuchchain"]);
        assert_eq!(i.run("stop", &["now"]).unwrap_err().msg, "Too many arguments: now");
        assert_eq!(i.run("enable", &["eth1"]).unwrap(), 1);
        assert_eq!(i.run("reenable", &["eth1"]).unwrap(), 0);
        assert_eq!(i.run("run", &["echo", "hi"]).unwrap(), 0);
        assert_eq!(i.run("call", &["info_command"]).unwrap(), 0);
        assert_eq!(i.log(), ["-V 1 -R restore enable eth1", "-V 1 -R restore reenable eth1", "-V 1 -R restore run echo hi", "-V 1 -R restore call info_command"]);
        // run and call exit with the status of the command or function,
        // also one that means a usage error elsewhere
        for st in ["1", "2", "3", "42", "255"] {
            assert_eq!(i.run("run", &["exit", st]).unwrap().to_string(), st);
            assert_eq!(i.run("call", &["exit", st]).unwrap().to_string(), st);
        }
        // the script's own status when it has no such function
        assert_eq!(i.run("call", &["nosuchfunction"]).unwrap(), 2);
        i.log();
        assert_eq!(i.run("run", &[]).unwrap_err().msg, "Missing function name");
        assert_eq!(i.run("call", &[]).unwrap_err().msg, "Missing argument");
        let i = Inst::new("", false);
        assert_eq!(i.run("disable", &["eth1"]).unwrap_err().msg, "Shorewallng is not running");
        std::fs::remove_file(i.var().join("firewall")).unwrap();
        assert_eq!(i.run("stop", &[]).unwrap_err().msg, "Shorewallng has never been started");
        assert_eq!(i.run("reset", &[]).unwrap_err().msg, "Shorewallng has never been started");
        for c in ["run", "call"] {
            let e = i.run(c, &["x"]).unwrap_err();
            assert_eq!(e.status(), 1, "{}", c);
            assert!(e.msg.ends_with("firewall does not exist or is not executable"), "{}: {}", c, e.msg);
        }
        assert!(i.log().is_empty());
        // not root
        let mut i = Inst::new("", true);
        i.sys.uid = 1000;
        assert_eq!(i.run("stop", &[]).unwrap_err().msg, "The 'stop' command may only be run by root");
    }

    #[test]
    fn status_codes_and_interfaces() {
        let i = Inst::new("", true);
        assert_eq!(i.run("status", &[]).unwrap(), 0);
        std::fs::write(i.var().join("state"), "Stopped Sat Dec 12\n").unwrap();
        assert_eq!(i.run("status", &[]).unwrap(), 3);
        let i = Inst::new("", false);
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
        let mut i = Inst::new("SAVE_ARPTABLES=No\n", true);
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
        assert_eq!(i.run("restore", &["missing"]).unwrap(), 1);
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
        let i = Inst::new("", false);
        assert_eq!(i.run("save", &[]).unwrap(), 1);
        assert!(!i.var().join("restore").exists());
    }

    /// save, forget and restore with BACKEND=nftables: the table as nft
    /// lists it, its counters only with -C; a configuration saved with the
    /// other back end is not restored.
    #[test]
    fn save_forget_restore_nftables() {
        use std::os::unix::fs::PermissionsExt;
        let mut i = Inst::new("BACKEND=nftables\nNFT=/bin/true\nSAVE_ARPTABLES=Yes\n", true);
        let ok = |stdout: &str| CmdOutput { status: 0, stdout: stdout.into(), stderr: String::new() };
        i.sys.commands.insert("/bin/true list chain ip shorewallng .kshorewall".into(), ok(""));
        let listing = "table ip shorewallng {\n\tset s {\n\t\ttype ipv4_addr\n\t\tflags timeout\n\t\telements = { 1.2.3.4 timeout 1h expires 59m }\n\t}\n\n\tchain INPUT {\n\t\ttcp dport 22 counter packets 12 bytes 3456 accept\n\t}\n}\n";
        i.sys.commands.insert("/bin/true list table ip shorewallng".into(), ok(listing));
        let arp = "table arp shorewallng {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiifname \"eth0\" counter packets 2 bytes 56 drop\n\t}\n}\n";
        i.sys.commands.insert("/bin/true list table arp shorewallng".into(), ok(arp));
        let listing_arp = format!("{}{}", listing, arp);
        let var = i.var();
        let fw = var.join("firewall");
        std::fs::write(&fw, FAKE_FIREWALL.replacen("\n", &format!("\n{}\n", crate::backend::NFTABLES_HEADER), 1)).unwrap();
        std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(i.run("save", &[]).unwrap(), 0);
        // the arp table after the ip table
        assert_eq!(std::fs::read_to_string(var.join("restore-nft")).unwrap(), listing_arp.replace("packets 12 bytes 3456", "packets 0 bytes 0").replace("packets 2 bytes 56", "packets 0 bytes 0"));
        assert_eq!(std::fs::metadata(var.join("restore")).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(var.join("restore-nft")).unwrap().permissions().mode() & 0o777, 0o600);
        // no ipsets or iptables files, and the script was not asked to save the sets
        for f in ["restore-iptables", "restore-ipsets", "restore-arptables"] {
            assert!(!var.join(f).exists(), "{}", f);
        }
        assert!(i.log().is_empty());
        // with counters
        assert_eq!(i.run("save", &["-C", "keep"]).unwrap(), 0);
        assert_eq!(std::fs::read_to_string(var.join("keep-nft")).unwrap(), listing_arp);
        assert_eq!(i.run("restore", &["-C", "keep"]).unwrap(), 0);
        assert_eq!(i.log(), ["-cV 1 -R keep restore"]);
        // a configuration saved with the iptables back end
        std::fs::write(var.join("old"), FAKE_FIREWALL).unwrap();
        std::fs::set_permissions(var.join("old"), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(i.run("restore", &["old"]).unwrap(), 1);
        assert!(i.log().is_empty());
        // forget removes the listing too
        assert_eq!(i.run("forget", &["keep"]).unwrap(), 0);
        assert!(!var.join("keep").exists() && !var.join("keep-nft").exists());
        // a running script of the other back end, or no table: nothing saved
        std::fs::write(&fw, FAKE_FIREWALL).unwrap();
        assert_eq!(i.run("save", &["other"]).unwrap(), 1);
        assert!(!var.join("other").exists());
        std::fs::write(&fw, FAKE_FIREWALL.replacen("\n", &format!("\n{}\n", crate::backend::NFTABLES_HEADER), 1)).unwrap();
        i.sys.commands.remove("/bin/true list table ip shorewallng");
        assert_eq!(i.run("save", &["none"]).unwrap(), 1);
        assert!(!var.join("none-nft").exists());
        // an iptables configuration does not restore a configuration saved with nftables
        let i = Inst::new("", true);
        let saved = i.var().join("nftsaved");
        std::fs::write(&saved, FAKE_FIREWALL.replacen("\n", &format!("\n{}\n", crate::backend::NFTABLES_HEADER), 1)).unwrap();
        std::fs::set_permissions(&saved, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(i.run("restore", &["nftsaved"]).unwrap(), 1);
        assert!(i.log().is_empty());
    }

    #[test]
    fn savesets_command() {
        let i = Inst::new("", true);
        assert_eq!(i.run("savesets", &[]).unwrap(), 0);
        assert_eq!(std::fs::read_to_string(i.var().join("ipsets.save")).unwrap(), "sets\n");
        assert_eq!(i.run("savesets", &["x"]).unwrap_err().msg, "Too many arguments: x");
    }

    #[test]
    fn try_and_safe_arguments() {
        let i = Inst::new("", true);
        assert_eq!(i.run("try", &[]).unwrap_err().msg, "Missing argument");
        let d = i.d.path().to_str().unwrap().to_string();
        assert!(i.run("try", &[&d, "10"]).unwrap_err().msg.contains("must be numeric"));
        assert_eq!(i.run("try", &[&d, "1s", "x"]).unwrap_err().msg, "Too many arguments: x");
        assert!(i.run("safe-start", &["-t", "10"]).unwrap_err().msg.contains("must be numeric"));
        assert_eq!(i.run("safe-start", &["-t"]).unwrap_err().msg, "The -t option requires a value");
        // an attached value is the timeout
        assert!(i.run("safe-start", &["-tn"]).unwrap_err().msg.contains("must be numeric"));
        assert!(i.run("safe-start", &["-t1s", "-t", "10"]).unwrap_err().msg.contains("must be numeric"));
        assert_eq!(i.run("safe-start", &["-x"]).unwrap_err().msg, "The safe-start command does not accept this option: -x");
        // safe-start while running
        assert_eq!(i.run("safe-start", &[]).unwrap(), 0);
        assert!(i.log().is_empty());
    }
}
