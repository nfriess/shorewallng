// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! External effects behind a trait: processes, uname, user, DNS,
//! `which`, the clock and the file system. Production uses [`RealSystem`];
//! tests use [`FakeSystem`].

use crate::family::Family;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Result of running a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Broken-down local time, as needed for the script header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub min: u32,
    pub sec: u32,
    pub wday: u32,
}

impl LocalTime {
    const DAYS: [&'static str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&'static str; 12] =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

    /// `Tue Dec  8 18:04:16 2026` (the format of `ctime(3)`).
    pub fn ctime(&self) -> String {
        format!(
            "{} {} {:2} {:02}:{:02}:{:02} {}",
            Self::DAYS[(self.wday % 7) as usize],
            Self::MONTHS[((self.month.max(1) - 1) % 12) as usize],
            self.day,
            self.hour,
            self.min,
            self.sec,
            self.year
        )
    }
}

/// What a standard stream is connected to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stream {
    /// A terminal (`[ -t 2 ]`).
    pub terminal: bool,
    /// Its device and inode numbers (`fstat`), as systemd's JOURNAL_STREAM
    /// gives them; `None` when the stream is closed.
    pub id: Option<(u64, u64)>,
}

/// Everything the compiler needs from the outside world.
pub trait System {
    /// Run a program (no shell) and capture its output.
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput>;
    /// Run a shell snippet with /bin/sh -c.
    fn run_sh(&self, script: &str, args: &[&str]) -> io::Result<CmdOutput>;
    /// Locate an executable in PATH.
    fn which(&self, name: &str) -> Option<PathBuf>;
    /// Kernel release (`uname -r`).
    fn uname_release(&self) -> String;
    /// Effective user id.
    fn euid(&self) -> u32;
    /// Name of the user for the given uid, if known.
    fn user_name(&self, uid: u32) -> Option<String>;
    /// Host name.
    fn hostname(&self) -> String;
    /// Resolve a host name to addresses of the given family, without duplicates.
    fn resolve(&self, host: &str, family: Family) -> Vec<IpAddr>;
    /// Current time as seconds since the epoch.
    fn now(&self) -> i64;
    /// Local broken-down time for an epoch value.
    fn localtime(&self, t: i64) -> LocalTime;
    /// Does the path exist?
    fn exists(&self, path: &Path) -> bool;
    /// Value of an environment variable.
    fn env(&self, name: &str) -> Option<String>;
    /// The whole environment (the variables the configuration can read).
    fn environment(&self) -> Vec<(String, String)>;
    /// Read a file (lossy UTF-8).
    fn read_file(&self, path: &Path) -> io::Result<String>;
    /// The names in a directory, sorted bytewise.
    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>>;
    /// Write a file (the reporting commands write to /proc/net/xt_recent).
    fn write_file(&self, path: &Path, data: &str) -> io::Result<()>;
    /// Run a program with `input` on its standard input (a filter).
    fn run_input(&self, program: &str, args: &[&str], input: &str) -> io::Result<CmdOutput>;
    /// Run a program and hand each line of its standard output to `f`
    /// until `f` returns false (the program is then killed). The standard
    /// error goes to ours. Returns the exit status.
    fn run_lines(&self, program: &str, args: &[&str], f: &mut dyn FnMut(&str) -> bool) -> io::Result<i32>;
    /// Locate an executable in the given PATH string (lib.common mywhich).
    fn which_in_path(&self, name: &str, path: &str) -> Option<PathBuf>;
    /// Is standard output a terminal (`[ -t 1 ]`)?
    fn stdout_is_terminal(&self) -> bool;
    /// What standard error is connected to.
    fn stderr(&self) -> Stream;
}

/// iptables' exit status while another process holds the xtables lock
/// (`RESOURCE_PROBLEM`; other problems give it too).
pub const XTABLES_LOCKED: i32 = 4;

/// Did iptables fail because another process holds the xtables lock? Status
/// 4 alone does not say so: iptables-nft also returns it for an unsupported
/// extension and when not run as root, so the message decides ("Another app
/// is currently holding the xtables lock", with or without `-w`).
pub fn xtables_lock_conflict(o: &CmdOutput) -> bool {
    o.status == XTABLES_LOCKED && o.stderr.contains("holding the xtables lock")
}

/// How long an iptables command may wait for the xtables lock: the one
/// policy for the capability probe and the CLI. A command that still
/// cannot get the lock after that has failed; nobody records a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XtablesWait {
    /// The longest wait, in seconds (`-w SECONDS` when iptables has it).
    pub seconds: u32,
    /// Without `-w`, the command is run again this often while the lock
    /// is held.
    pub interval: std::time::Duration,
}

impl XtablesWait {
    /// Ten seconds, polled every 100 ms without `-w`.
    pub const DEFAULT: XtablesWait = XtablesWait { seconds: 10, interval: std::time::Duration::from_millis(100) };

    /// Run `program args` under this policy. With `wait_option` (iptables
    /// accepts `-w SECONDS`), the command runs once as `program -w SECONDS
    /// args` and iptables waits for the lock itself; otherwise it is run
    /// again every `interval` while it reports the lock as held, until
    /// `seconds` have passed. Returns the last result: check it with
    /// [`xtables_lock_conflict`] to see whether the lock was never obtained.
    pub fn run(&self, sys: &dyn System, program: &str, args: &[&str], wait_option: bool) -> io::Result<CmdOutput> {
        if wait_option {
            let secs = self.seconds.to_string();
            let mut full = vec!["-w", secs.as_str()];
            full.extend_from_slice(args);
            return sys.run(program, &full);
        }
        let interval_ms = self.interval.as_millis().max(1);
        let attempts = (u128::from(self.seconds) * 1000).div_ceil(interval_ms).max(1);
        let mut left = attempts;
        loop {
            let r = sys.run(program, args);
            left -= 1;
            match &r {
                Ok(o) if xtables_lock_conflict(o) && left > 0 => std::thread::sleep(self.interval),
                _ => return r,
            }
        }
    }
}

/// The real system. Child processes inherit the environment; the programs
/// whose output is captured ([`System::run`], [`System::run_input`],
/// [`System::run_lines`]) run with `LC_ALL=C`, apart from `date`, whose
/// output is shown as it is.
///
/// [`RealSystem::new`] uses the process environment.
/// [`RealSystem::with_environment`] uses the given variables instead, for
/// the environment the configuration sees, for `env`, `which` and for every
/// child process: the tests use it so that their results do not depend on
/// the environment of whoever runs them.
#[derive(Debug, Default, Clone)]
pub struct RealSystem {
    environment: Option<Vec<(String, String)>>,
}

impl RealSystem {
    /// The real system with the process environment.
    pub fn new() -> RealSystem {
        RealSystem::default()
    }

    /// The real system with exactly these environment variables.
    pub fn with_environment(vars: impl IntoIterator<Item = (String, String)>) -> RealSystem {
        RealSystem { environment: Some(vars.into_iter().collect()) }
    }

    /// A command that starts with this system's environment.
    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        if let Some(vars) = &self.environment {
            c.env_clear().envs(vars.iter().map(|(k, v)| (k, v)));
        }
        c
    }

    /// A command whose output is captured: `LC_ALL=C`, except for `date`.
    fn tool(&self, program: &str) -> Command {
        let mut c = self.command(program);
        if Path::new(program).file_name().is_none_or(|n| n != "date") {
            c.env("LC_ALL", "C");
        }
        c
    }
}

impl System for RealSystem {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let out = self.tool(program).args(args).output()?;
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn run_sh(&self, script: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let mut cmd = self.command("/bin/sh");
        cmd.arg("-c").arg(script).arg("sh").args(args);
        let out = cmd.output()?;
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn which(&self, name: &str) -> Option<PathBuf> {
        let path = match &self.environment {
            Some(_) => self.env("PATH")?.into(),
            None => std::env::var_os("PATH")?,
        };
        which_in(name, std::env::split_paths(&path))
    }

    fn uname_release(&self) -> String {
        // SAFETY: `uts` is a plain-old-data struct that uname() fills in.
        unsafe {
            let mut uts: libc::utsname = std::mem::zeroed();
            if libc::uname(&mut uts) != 0 {
                return String::new();
            }
            cstr_field(&uts.release)
        }
    }

    fn euid(&self) -> u32 {
        // SAFETY: geteuid never fails and has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn user_name(&self, uid: u32) -> Option<String> {
        let mut buf = vec![0u8; 1024];
        loop {
            // SAFETY: pwd/result/buf are valid for the duration of the call.
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe {
                libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr() as *mut libc::c_char, buf.len(), &mut result)
            };
            if rc == libc::ERANGE && buf.len() < (1 << 20) {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() {
                return None;
            }
            // SAFETY: on success pw_name points to a NUL-terminated string in buf.
            let name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) };
            return Some(name.to_string_lossy().into_owned());
        }
    }

    fn hostname(&self) -> String {
        // SAFETY: uts is filled in by uname().
        unsafe {
            let mut uts: libc::utsname = std::mem::zeroed();
            if libc::uname(&mut uts) != 0 {
                return String::new();
            }
            cstr_field(&uts.nodename)
        }
    }

    fn resolve(&self, host: &str, family: Family) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = Vec::new();
        if let Ok(addrs) = (host, 0u16).to_socket_addrs() {
            for a in addrs {
                let ip = a.ip();
                if ip.is_ipv4() == family.is_v4() && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }

    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn localtime(&self, t: i64) -> LocalTime {
        let tt: libc::time_t = t as libc::time_t;
        // SAFETY: tm is POD; localtime_r fills it from the valid pointers.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::localtime_r(&tt, &mut tm) };
        if r.is_null() {
            return LocalTime { year: 1970, month: 1, day: 1, hour: 0, min: 0, sec: 0, wday: 4 };
        }
        LocalTime {
            year: tm.tm_year + 1900,
            month: (tm.tm_mon + 1) as u32,
            day: tm.tm_mday as u32,
            hour: tm.tm_hour as u32,
            min: tm.tm_min as u32,
            sec: tm.tm_sec as u32,
            wday: tm.tm_wday as u32,
        }
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn env(&self, name: &str) -> Option<String> {
        match &self.environment {
            Some(vars) => vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()),
            None => std::env::var(name).ok(),
        }
    }

    fn environment(&self) -> Vec<(String, String)> {
        match &self.environment {
            Some(vars) => vars.clone(),
            None => std::env::vars_os().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect(),
        }
    }

    fn read_file(&self, path: &Path) -> io::Result<String> {
        std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
        let mut v: Vec<String> = std::fs::read_dir(path)?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        Ok(v)
    }

    fn write_file(&self, path: &Path, data: &str) -> io::Result<()> {
        std::fs::write(path, data)
    }

    fn run_input(&self, program: &str, args: &[&str], input: &str) -> io::Result<CmdOutput> {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = self.tool(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let mut stdin = child.stdin.take();
        let data = input.as_bytes().to_vec();
        // write from another thread so a filter that writes before it has
        // read everything cannot deadlock
        let writer = std::thread::spawn(move || {
            if let Some(s) = stdin.as_mut() {
                let _ = s.write_all(&data);
            }
        });
        let out = child.wait_with_output()?;
        let _ = writer.join();
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn run_lines(&self, program: &str, args: &[&str], f: &mut dyn FnMut(&str) -> bool) -> io::Result<i32> {
        use std::io::BufRead;
        use std::process::Stdio;
        let mut child = self.tool(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
        let mut stopped = false;
        if let Some(out) = child.stdout.take() {
            let mut r = std::io::BufReader::new(out);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                if r.read_until(b'\n', &mut buf)? == 0 {
                    break;
                }
                let line = String::from_utf8_lossy(&buf);
                if !f(line.strip_suffix('\n').unwrap_or(&line)) {
                    stopped = true;
                    break;
                }
            }
        }
        if stopped {
            let _ = child.kill();
        }
        let st = child.wait()?;
        Ok(st.code().unwrap_or(if stopped { 0 } else { -1 }))
    }

    fn which_in_path(&self, name: &str, path: &str) -> Option<PathBuf> {
        which_in(name, std::env::split_paths(path))
    }

    fn stdout_is_terminal(&self) -> bool {
        // SAFETY: isatty only inspects the descriptor.
        unsafe { libc::isatty(1) == 1 }
    }

    fn stderr(&self) -> Stream {
        use std::io::IsTerminal;
        use std::os::fd::AsFd;
        use std::os::unix::fs::MetadataExt;
        let err = std::io::stderr();
        // fstat of a duplicate of descriptor 2
        let id = err.as_fd().try_clone_to_owned().ok().map(std::fs::File::from).and_then(|f| f.metadata().ok()).map(|m| (m.dev(), m.ino()));
        Stream { terminal: err.is_terminal(), id }
    }
}

fn cstr_field(field: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = field.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Search `dirs` for an executable file called `name`.
pub fn which_in<I: IntoIterator<Item = PathBuf>>(name: &str, dirs: I) -> Option<PathBuf> {
    if name.contains('/') {
        return None;
    }
    dirs.into_iter().map(|d| d.join(name)).find(|p| crate::config::values::is_executable(p))
}

/// Deterministic fake used by unit tests.
#[derive(Debug, Default, Clone)]
pub struct FakeSystem {
    /// Canned output by `program args...` (joined with spaces).
    pub commands: HashMap<String, CmdOutput>,
    /// Canned output by program, for its commands that `commands` has no
    /// entry for (a program that answers everything the same way).
    pub program_output: HashMap<String, CmdOutput>,
    /// Canned results for `run_sh`, keyed by the script text and its
    /// arguments joined with spaces (`script arg ...`), or by the script
    /// text alone.
    pub shell: HashMap<String, CmdOutput>,
    pub programs: Vec<String>,
    pub kernel: String,
    pub uid: u32,
    pub host: String,
    pub dns: HashMap<String, Vec<IpAddr>>,
    pub time: i64,
    pub files: Vec<PathBuf>,
    pub environment: HashMap<String, String>,
    /// File contents for `read_file`/`list_dir` (no real file is read).
    pub contents: HashMap<PathBuf, String>,
    /// What `stdout_is_terminal` answers.
    pub tty: bool,
    /// What `stderr` answers (by default a stream that is neither a
    /// terminal nor known by its device and inode: a closed one).
    pub stderr: Stream,
    /// Every command that was run, in order.
    pub log: std::cell::RefCell<Vec<String>>,
}

impl FakeSystem {
    pub fn new() -> FakeSystem {
        FakeSystem {
            kernel: "6.12.112".into(),
            host: "testhost".into(),
            time: 1_800_000_000,
            ..FakeSystem::default()
        }
    }
}

impl System for FakeSystem {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let key = std::iter::once(program).chain(args.iter().copied()).collect::<Vec<_>>().join(" ");
        self.log.borrow_mut().push(key.clone());
        self.commands
            .get(&key)
            .or_else(|| self.program_output.get(program))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("fake: no command {}", key)))
    }

    fn run_sh(&self, script: &str, args: &[&str]) -> io::Result<CmdOutput> {
        self.log.borrow_mut().push(format!("sh: {}", script));
        self.shell
            .get(&format!("{} {}", script, args.join(" ")))
            .or_else(|| self.shell.get(script))
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "fake: no shell script"))
    }

    fn which(&self, name: &str) -> Option<PathBuf> {
        self.programs.iter().any(|p| p == name).then(|| PathBuf::from("/usr/sbin").join(name))
    }

    fn uname_release(&self) -> String {
        self.kernel.clone()
    }

    fn euid(&self) -> u32 {
        self.uid
    }

    fn user_name(&self, uid: u32) -> Option<String> {
        (uid == 0).then(|| "root".to_string())
    }

    fn hostname(&self) -> String {
        self.host.clone()
    }

    fn resolve(&self, host: &str, _family: Family) -> Vec<IpAddr> {
        self.dns.get(host).cloned().unwrap_or_default()
    }

    fn now(&self) -> i64 {
        self.time
    }

    fn localtime(&self, _t: i64) -> LocalTime {
        LocalTime { year: 2027, month: 1, day: 15, hour: 8, min: 0, sec: 0, wday: 5 }
    }

    fn exists(&self, path: &Path) -> bool {
        self.files.iter().any(|f| f == path) || self.contents.contains_key(path)
    }

    fn env(&self, name: &str) -> Option<String> {
        self.environment.get(name).cloned()
    }

    fn environment(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self.environment.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        v.sort();
        v
    }

    fn read_file(&self, path: &Path) -> io::Result<String> {
        self.contents.get(path).cloned().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("fake: no file {}", path.display())))
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
        let mut v: Vec<String> = self.contents.keys().filter(|k| k.parent() == Some(path)).filter_map(|k| k.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
        if v.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("fake: no directory {}", path.display())));
        }
        v.sort();
        Ok(v)
    }

    fn write_file(&self, path: &Path, data: &str) -> io::Result<()> {
        self.log.borrow_mut().push(format!("write {} {}", path.display(), data));
        Ok(())
    }

    fn run_input(&self, program: &str, args: &[&str], input: &str) -> io::Result<CmdOutput> {
        let key = std::iter::once(program).chain(args.iter().copied()).collect::<Vec<_>>().join(" ");
        self.log.borrow_mut().push(format!("{} <<{}", key, input.len()));
        self.commands.get(&key).cloned().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("fake: no command {}", key)))
    }

    fn run_lines(&self, program: &str, args: &[&str], f: &mut dyn FnMut(&str) -> bool) -> io::Result<i32> {
        let out = self.run(program, args)?;
        for l in out.stdout.lines() {
            if !f(l) {
                break;
            }
        }
        Ok(out.status)
    }

    fn which_in_path(&self, name: &str, _path: &str) -> Option<PathBuf> {
        self.which(name)
    }

    fn stdout_is_terminal(&self) -> bool {
        self.tty
    }

    fn stderr(&self) -> Stream {
        self.stderr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A system whose `run` answers from a list, one entry per call, and
    /// records the command lines.
    struct Scripted {
        answers: std::cell::RefCell<Vec<CmdOutput>>,
        calls: std::cell::RefCell<Vec<String>>,
    }

    impl Scripted {
        fn new(answers: Vec<CmdOutput>) -> Scripted {
            Scripted { answers: std::cell::RefCell::new(answers), calls: Default::default() }
        }
    }

    impl System for Scripted {
        fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
            self.calls.borrow_mut().push(std::iter::once(program).chain(args.iter().copied()).collect::<Vec<_>>().join(" "));
            let mut a = self.answers.borrow_mut();
            if a.is_empty() {
                return Err(io::Error::other("no answer"));
            }
            Ok(a.remove(0))
        }
        fn run_sh(&self, _: &str, _: &[&str]) -> io::Result<CmdOutput> { unimplemented!() }
        fn which(&self, _: &str) -> Option<PathBuf> { None }
        fn uname_release(&self) -> String { String::new() }
        fn euid(&self) -> u32 { 0 }
        fn user_name(&self, _: u32) -> Option<String> { None }
        fn hostname(&self) -> String { String::new() }
        fn resolve(&self, _: &str, _: Family) -> Vec<IpAddr> { Vec::new() }
        fn now(&self) -> i64 { 0 }
        fn localtime(&self, _: i64) -> LocalTime { unimplemented!() }
        fn exists(&self, _: &Path) -> bool { false }
        fn env(&self, _: &str) -> Option<String> { None }
        fn environment(&self) -> Vec<(String, String)> { Vec::new() }
        fn read_file(&self, _: &Path) -> io::Result<String> { unimplemented!() }
        fn list_dir(&self, _: &Path) -> io::Result<Vec<String>> { unimplemented!() }
        fn write_file(&self, _: &Path, _: &str) -> io::Result<()> { unimplemented!() }
        fn run_input(&self, _: &str, _: &[&str], _: &str) -> io::Result<CmdOutput> { unimplemented!() }
        fn run_lines(&self, _: &str, _: &[&str], _: &mut dyn FnMut(&str) -> bool) -> io::Result<i32> { unimplemented!() }
        fn which_in_path(&self, _: &str, _: &str) -> Option<PathBuf> { None }
        fn stdout_is_terminal(&self) -> bool { false }
        fn stderr(&self) -> Stream { Stream::default() }
    }

    #[test]
    fn xtables_lock_policy() {
        let out = |status: i32, stderr: &str| CmdOutput { status, stdout: String::new(), stderr: stderr.into() };
        let locked = || out(XTABLES_LOCKED, "Another app is currently holding the xtables lock. Perhaps you want to use the -w option?\n");
        let fast = XtablesWait { seconds: 1, interval: std::time::Duration::from_millis(250) };
        // locked twice, then succeeds: polled again without -w
        let s = Scripted::new(vec![locked(), locked(), out(0, "")]);
        assert_eq!(fast.run(&s, "iptables", &["-N", "x"], false).unwrap().status, 0);
        assert_eq!(*s.calls.borrow(), ["iptables -N x"; 3]);
        // always locked: gives up after `seconds` (4 attempts 250 ms apart)
        let s = Scripted::new(std::iter::repeat_with(locked).take(10).collect());
        let r = fast.run(&s, "iptables", &["-N", "x"], false).unwrap();
        assert!(xtables_lock_conflict(&r));
        assert_eq!(s.calls.borrow().len(), 4);
        // status 4 without the lock message (iptables-nft: an unknown
        // extension, not root) and any other status end at once
        for o in [out(XTABLES_LOCKED, "iptables v1.8.10 (nf_tables): Couldn't load match `foo'\n"), out(1, "")] {
            let s = Scripted::new(vec![o.clone(), out(0, "")]);
            assert_eq!(fast.run(&s, "iptables", &["-N", "x"], false).unwrap(), o);
            assert!(!xtables_lock_conflict(&o));
            assert_eq!(s.calls.borrow().len(), 1);
        }
        // an error running the program ends at once
        let s = Scripted::new(vec![]);
        assert!(fast.run(&s, "iptables", &["-L"], false).is_err());
        // with -w, iptables waits itself: one run
        let s = Scripted::new(vec![locked(), out(0, "")]);
        assert!(xtables_lock_conflict(&XtablesWait::DEFAULT.run(&s, "iptables", &["-t", "nat", "-L", "-n"], true).unwrap()));
        assert_eq!(*s.calls.borrow(), ["iptables -w 10 -t nat -L -n"]);
        assert_eq!(XtablesWait::DEFAULT.interval, std::time::Duration::from_millis(100));
    }

    #[test]
    fn ctime_format() {
        let t = LocalTime { year: 2026, month: 12, day: 8, hour: 18, min: 4, sec: 16, wday: 2 };
        assert_eq!(t.ctime(), "Tue Dec  8 18:04:16 2026");
    }

    #[test]
    fn fake_system_records_commands() {
        let mut f = FakeSystem::new();
        f.commands.insert(
            "iptables -V".into(),
            CmdOutput { status: 0, stdout: "iptables v1.8.10\n".into(), stderr: String::new() },
        );
        let out = f.run("iptables", &["-V"]).unwrap();
        assert_eq!(out.stdout, "iptables v1.8.10\n");
        assert!(f.run("tc", &["-V"]).is_err());
        assert_eq!(f.log.borrow().len(), 2);
    }

    #[test]
    fn which_in_finds_executables() {
        let dir = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        let p = dir.path().join("tool");
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let plain = dir.path().join("data");
        std::fs::write(&plain, "x").unwrap();
        assert_eq!(which_in("tool", [dir.path().to_path_buf()]), Some(p));
        assert_eq!(which_in("data", [dir.path().to_path_buf()]), None);
        assert_eq!(which_in("../tool", [dir.path().to_path_buf()]), None);
    }

    #[test]
    fn real_system_basics() {
        let s = RealSystem::new();
        assert!(!s.uname_release().is_empty());
        let out = s.run_sh("echo hi", &[]).unwrap();
        assert_eq!(out.stdout, "hi\n");
        let lt = s.localtime(0);
        assert!(lt.year == 1970 || lt.year == 1969);
    }

    /// With an environment of its own, the system reports exactly those
    /// variables and gives them to every child; captured programs other
    /// than `date` also get LC_ALL=C.
    #[test]
    fn real_system_with_an_environment() {
        let s = RealSystem::with_environment([("PATH".to_string(), "/usr/bin:/bin".to_string()), ("WAN_HAS_IP".to_string(), "1".to_string())]);
        assert_eq!(s.env("WAN_HAS_IP").as_deref(), Some("1"));
        assert_eq!(s.env("HOME"), None);
        assert_eq!(s.environment().len(), 2);
        let out = s.run_sh("echo \"$WAN_HAS_IP-${HOME:-nohome}-${LC_ALL:-none}\"", &[]).unwrap();
        assert_eq!(out.stdout, "1-nohome-none\n");
        let out = s.run("sh", &["-c", "echo \"$WAN_HAS_IP $LC_ALL\""]).unwrap();
        assert_eq!(out.stdout, "1 C\n");
        let out = s.run_input("sh", &["-c", "cat; echo \" $LC_ALL\""], "in").unwrap();
        assert_eq!(out.stdout, "in C\n");
        assert!(s.which("sh").is_some());
        assert!(RealSystem::with_environment([]).which("sh").is_none());
        // the process environment
        let p = RealSystem::new();
        assert_eq!(p.env("PATH"), std::env::var("PATH").ok());
        assert!(p.environment().iter().any(|(k, _)| k == "PATH"));
    }
}
