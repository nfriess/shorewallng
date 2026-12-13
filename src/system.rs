// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! External effects behind a trait (plan 7.8): processes, uname, user, DNS,
//! `which`, the clock and the file system. Production uses [`RealSystem`];
//! tests use [`FakeSystem`].

use crate::family::Family;
use std::collections::HashMap;
use std::io;
use std::net::ToSocketAddrs;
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

    /// `Tue Dec  8 18:04:16 2026` (the format of Perl's `localtime` in scalar context).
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
    /// Resolve a host name to addresses of the given family.
    fn resolve(&self, host: &str, family: Family) -> Vec<String>;
    /// Current time as seconds since the epoch.
    fn now(&self) -> i64;
    /// Local broken-down time for an epoch value.
    fn localtime(&self, t: i64) -> LocalTime;
    /// Does the path exist?
    fn exists(&self, path: &Path) -> bool;
    /// Value of an environment variable.
    fn env(&self, name: &str) -> Option<String>;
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
}

/// The real system.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealSystem;

impl System for RealSystem {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let out = Command::new(program).args(args).output()?;
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn run_sh(&self, script: &str, args: &[&str]) -> io::Result<CmdOutput> {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg(script).arg("sh").args(args);
        let out = cmd.output()?;
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn which(&self, name: &str) -> Option<PathBuf> {
        let path = std::env::var_os("PATH")?;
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

    fn resolve(&self, host: &str, family: Family) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if let Ok(addrs) = (host, 0u16).to_socket_addrs() {
            for a in addrs {
                let ip = a.ip();
                if ip.is_ipv4() == family.is_v4() {
                    let s = ip.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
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
        std::env::var(name).ok()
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
        let mut child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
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
        let mut child = Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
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
}

fn cstr_field(field: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = field.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Search `dirs` for an executable file called `name`.
pub fn which_in<I: IntoIterator<Item = PathBuf>>(name: &str, dirs: I) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    if name.contains('/') {
        return None;
    }
    for d in dirs {
        let p = d.join(name);
        if let Ok(md) = std::fs::metadata(&p) {
            if md.is_file() && md.permissions().mode() & 0o111 != 0 {
                return Some(p);
            }
        }
    }
    None
}

/// Deterministic fake used by unit tests.
#[derive(Debug, Default, Clone)]
pub struct FakeSystem {
    /// Canned output by `program args...` (joined with spaces).
    pub commands: HashMap<String, CmdOutput>,
    /// Canned results for `run_sh`, keyed by the script text.
    pub shell: HashMap<String, CmdOutput>,
    pub programs: Vec<String>,
    pub kernel: String,
    pub uid: u32,
    pub host: String,
    pub dns: HashMap<String, Vec<String>>,
    pub time: i64,
    pub files: Vec<PathBuf>,
    pub environment: HashMap<String, String>,
    /// File contents for `read_file`/`list_dir` (no real file is read).
    pub contents: HashMap<PathBuf, String>,
    /// What `stdout_is_terminal` answers.
    pub tty: bool,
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
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("fake: no command {}", key)))
    }

    fn run_sh(&self, script: &str, _args: &[&str]) -> io::Result<CmdOutput> {
        self.log.borrow_mut().push(format!("sh: {}", script));
        self.shell
            .get(script)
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

    fn resolve(&self, host: &str, _family: Family) -> Vec<String> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let s = RealSystem;
        assert!(!s.uname_release().is_empty());
        let out = s.run_sh("echo hi", &[]).unwrap();
        assert_eq!(out.stdout, "hi\n");
        let lt = s.localtime(0);
        assert!(lt.year == 1970 || lt.year == 1969);
    }
}
