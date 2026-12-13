// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The firewall lock, compatible with `mutex_on` / `mutex_off` in lib.common,
//! so the CLI and a generated script (or the Shorewall shell CLI) exclude
//! each other (plan 5.4).
//!
//! The lock file is LOCKFILE (default `$VARDIR/lock`); MUTEX_TIMEOUT (default
//! 60) is the wait in seconds, and 0 or less means "no locking". Two forms,
//! chosen the way lib.common chooses:
//!
//! * **flock** - when the first `lock` in PATH is a symbolic link (busybox
//!   `lock`, as on OpenWrt). busybox `lock` takes an exclusive `flock(2)` on
//!   the file, so the CLI does the same. The file is never removed: a waiter
//!   may already have it open.
//! * **PID file** - otherwise. The file is created exclusively and holds the
//!   owner's PID; it is removed on release. A file whose PID is empty, 0 or
//!   not a running process is stale and is removed with a warning. With
//!   procmail's `lockfile` in PATH, the shell gives up with "Can't lock";
//!   without it, the shell prints "Giving up on lock file" and carries on
//!   without the lock. The CLI does the same.
//!
//! Differences from the shell: the PID file is created with O_EXCL (the
//! shell's fallback has a window between the test and the write), the wait
//! is polled every 100 ms, and in the flock form the wait is bounded by
//! MUTEX_TIMEOUT (busybox `lock` waits forever) and then fails with "Can't
//! lock".

use super::CliError;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::{Duration, Instant};

/// Inputs of [`mutex_on`].
#[derive(Debug, Clone)]
pub struct LockConfig {
    /// LOCKFILE, or `$VARDIR/lock`.
    pub lockfile: PathBuf,
    /// MUTEX_TIMEOUT in seconds; 0 or less disables locking.
    pub timeout: i64,
    /// Directories searched for `lock` and `lockfile` (PATH).
    pub path: Vec<PathBuf>,
    /// Our PID (written to the file).
    pub pid: u32,
}

impl LockConfig {
    pub fn new(lockfile: PathBuf, timeout: i64) -> LockConfig {
        let path = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
        LockConfig { lockfile, timeout, path, pid: std::process::id() }
    }
}

/// Which protocol the lock uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Flock,
    PidFile,
}

/// A held lock; dropping it releases the lock (`mutex_off`).
#[derive(Debug)]
pub struct Mutex {
    path: PathBuf,
    mode: Mode,
    pid: u32,
    /// The open file that carries the flock (flock form).
    file: Option<File>,
}

impl Mutex {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The PID lock file to remove if the CLI is killed by a signal (the shell's
/// `trap mutex_off EXIT`); null when no lock is registered.
static HELD: AtomicPtr<libc::c_char> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn release_and_die(sig: libc::c_int) {
    let p = HELD.swap(std::ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: unlink, signal and raise are async-signal-safe; p came from
    // CString::into_raw and is not freed here (the process is ending).
    unsafe {
        if !p.is_null() {
            libc::unlink(p);
        }
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Remove `m`'s PID lock file if the process is killed by SIGINT, SIGTERM or
/// SIGHUP before it releases the lock (a flock is released by the kernel).
pub fn release_on_signals(m: &Mutex) {
    use std::os::unix::ffi::OsStrExt;
    static INSTALL: std::sync::Once = std::sync::Once::new();
    if m.mode != Mode::PidFile {
        return;
    }
    let Ok(c) = std::ffi::CString::new(m.path.as_os_str().as_bytes()) else { return };
    let old = HELD.swap(c.into_raw(), Ordering::SeqCst);
    if !old.is_null() {
        // SAFETY: old came from CString::into_raw.
        drop(unsafe { std::ffi::CString::from_raw(old) });
    }
    INSTALL.call_once(|| {
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: installing a handler that only calls async-signal-safe functions.
            unsafe {
                libc::signal(sig, release_and_die as extern "C" fn(libc::c_int) as libc::sighandler_t);
            }
        }
    });
}

impl Drop for Mutex {
    // Perl/shell: lib.common mutex_off
    fn drop(&mut self) {
        match self.mode {
            // closing the descriptor releases the flock
            Mode::Flock => drop(self.file.take()),
            Mode::PidFile => {
                let held = HELD.load(Ordering::SeqCst);
                // SAFETY: a non-null HELD came from CString::into_raw.
                if !held.is_null() && unsafe { std::ffi::CStr::from_ptr(held) }.to_bytes() == std::os::unix::ffi::OsStrExt::as_bytes(self.path.as_os_str()) && HELD.compare_exchange(held, std::ptr::null_mut(), Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                    // SAFETY: we took ownership back from HELD.
                    drop(unsafe { std::ffi::CString::from_raw(held) });
                }
                // the shell removes the file unconditionally; only remove ours
                if std::fs::read_to_string(&self.path).map(|s| s.trim() == self.pid.to_string()).unwrap_or(false) {
                    let _ = std::fs::remove_file(&self.path);
                }
            }
        }
    }
}

/// lib.common mywhich: the first executable `name` in `path`.
fn mywhich(name: &str, path: &[PathBuf]) -> Option<PathBuf> {
    crate::system::which_in(name, path.iter().cloned())
}

/// The protocol lib.common would use with this PATH.
pub fn mode_for(path: &[PathBuf]) -> Mode {
    match mywhich("lock", path) {
        Some(p) if std::fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) => Mode::Flock,
        _ => Mode::PidFile,
    }
}

fn process_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill with signal 0 only checks for the process.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Take the lock (`mutex_on`). Returns `None` when locking is disabled
/// (MUTEX_TIMEOUT <= 0) or when the shell would give up and carry on without
/// the lock. `warn` receives the stale-lock warnings and "Giving up".
// Perl/shell: lib.common mutex_on
pub fn mutex_on(cfg: &LockConfig, warn: &mut dyn FnMut(&str)) -> Result<Option<Mutex>, CliError> {
    if cfg.timeout <= 0 {
        return Ok(None);
    }
    let lockf = &cfg.lockfile;
    if let Some(d) = lockf.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d).map_err(|e| CliError::fatal(format!("Can't create {}: {}", d.display(), e)))?;
    }
    let mode = mode_for(&cfg.path);
    let shown = lockf.display();
    if lockf.is_file() {
        let lockpid = std::fs::read_to_string(lockf).unwrap_or_default().trim().to_string();
        if lockpid.is_empty() || lockpid == "0" {
            let _ = std::fs::remove_file(lockf);
            warn(&format!("WARNING: Stale lockfile {} removed", shown));
        } else if mode == Mode::PidFile {
            if lockpid == cfg.pid.to_string() {
                return Err(CliError::fatal("Mutex_on confusion"));
            }
            if !lockpid.parse::<i32>().map(process_alive).unwrap_or(false) {
                let _ = std::fs::remove_file(lockf);
                warn(&format!("WARNING: Stale lockfile {} from pid {} removed", shown, lockpid));
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout as u64);
    let poll = Duration::from_millis(100);
    match mode {
        Mode::Flock => {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o644)
                .open(lockf)
                .map_err(|e| CliError::fatal(format!("Can't lock {}: {}", shown, e)))?;
            loop {
                // SAFETY: the descriptor is open for the duration of the call.
                if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(CliError::fatal(format!("Can't lock {}", shown)));
                }
                std::thread::sleep(poll);
            }
            // like busybox lock, record the holder's PID
            let _ = f.set_len(0);
            let _ = writeln!(f, "{}", cfg.pid);
            Ok(Some(Mutex { path: lockf.clone(), mode, pid: cfg.pid, file: Some(f) }))
        }
        Mode::PidFile => {
            let have_lockfile = mywhich("lockfile", &cfg.path).is_some();
            loop {
                match OpenOptions::new().write(true).create_new(true).mode(0o644).open(lockf) {
                    Ok(mut f) => {
                        let _ = writeln!(f, "{}", cfg.pid);
                        return Ok(Some(Mutex { path: lockf.clone(), mode, pid: cfg.pid, file: None }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(CliError::fatal(format!("Can't lock {}: {}", shown, e))),
                }
                if Instant::now() >= deadline {
                    if have_lockfile {
                        return Err(CliError::fatal(format!("Can't lock {}", shown)));
                    }
                    warn(&format!("Giving up on lock file {}", shown));
                    return Ok(None);
                }
                std::thread::sleep(poll);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path, timeout: i64, path: Vec<PathBuf>) -> LockConfig {
        LockConfig { lockfile: dir.join("sub/lock"), timeout, path, pid: std::process::id() }
    }

    fn no_warnings() -> impl FnMut(&str) {
        |w: &str| panic!("unexpected warning: {}", w)
    }

    #[test]
    fn pid_file_lock_and_release() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 5, vec![]);
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        assert_eq!(m.mode(), Mode::PidFile);
        assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap().trim(), std::process::id().to_string());
        // the same process asking again is the shell's "confusion"
        let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
        assert!(e.msg.contains("Mutex_on confusion"));
        drop(m);
        assert!(!c.lockfile.exists());
    }

    #[test]
    fn disabled_by_timeout() {
        let d = tempfile::tempdir().unwrap();
        assert!(mutex_on(&cfg(d.path(), 0, vec![]), &mut no_warnings()).unwrap().is_none());
        assert!(!d.path().join("sub/lock").exists());
    }

    #[test]
    fn stale_lock_files_are_removed() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 5, vec![]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        for (content, expect) in [("", "Stale lockfile"), ("0\n", "Stale lockfile"), ("2147483646\n", "from pid 2147483646")] {
            std::fs::write(&c.lockfile, content).unwrap();
            let mut warnings = Vec::new();
            let m = mutex_on(&c, &mut |w: &str| warnings.push(w.to_string())).unwrap();
            assert!(m.is_some());
            assert_eq!(warnings.len(), 1, "{:?}", warnings);
            assert!(warnings[0].contains(expect), "{:?}", warnings);
        }
    }

    #[test]
    fn a_live_holder_makes_us_give_up() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path(), 1, vec![]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        // PID 1 is always running
        std::fs::write(&c.lockfile, "1\n").unwrap();
        let start = Instant::now();
        let mut warnings = Vec::new();
        let m = mutex_on(&c, &mut |w: &str| warnings.push(w.to_string())).unwrap();
        assert!(m.is_none());
        assert!(start.elapsed() >= Duration::from_millis(900));
        assert_eq!(warnings, vec![format!("Giving up on lock file {}", c.lockfile.display())]);
        assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap(), "1\n");
        // with procmail's lockfile in PATH, giving up is fatal
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let lf = bin.join("lockfile");
        std::fs::write(&lf, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&lf, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        c.path = vec![bin];
        assert!(mutex_on(&c, &mut |_: &str| {}).unwrap_err().msg.contains("Can't lock"));
    }

    #[test]
    fn flock_form_with_a_lock_symlink() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink("/bin/true", bin.join("lock")).unwrap();
        let c = cfg(d.path(), 1, vec![bin.clone()]);
        assert_eq!(mode_for(&c.path), Mode::Flock);
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        assert_eq!(m.mode(), Mode::Flock);
        // flock conflicts between open file descriptions, even in one process
        let other = File::open(&c.lockfile).unwrap();
        // SAFETY: valid descriptor.
        assert_ne!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        // a second taker times out
        let mut c2 = c.clone();
        c2.pid += 1;
        assert!(mutex_on(&c2, &mut no_warnings()).unwrap_err().msg.contains("Can't lock"));
        drop(m);
        // released, and the file stays
        assert!(c.lockfile.exists());
        // SAFETY: valid descriptor.
        assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        // a plain executable called lock is not busybox: PID form
        let bin2 = d.path().join("bin2");
        std::fs::create_dir_all(&bin2).unwrap();
        std::fs::write(bin2.join("lock"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(bin2.join("lock"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert_eq!(mode_for(&[bin2]), Mode::PidFile);
    }
}
