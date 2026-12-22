// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! The firewall lock, compatible with `mutex_on` / `mutex_off` in lib.common,
//! so the CLI and a generated script (or the Shorewall shell CLI) exclude
//! each other.
//!
//! The lock file is LOCKFILE (default `$VARDIR/lock`); MUTEX_TIMEOUT (default
//! 60) is the wait in seconds, and 0 (written `00`) means "no locking". Two
//! forms, chosen the way lib.common chooses:
//!
//! * **flock** - when the first `lock` in PATH is a symbolic link (busybox
//!   `lock`, as on OpenWrt). busybox `lock` takes an exclusive `flock(2)` on
//!   the file, so the CLI does the same. The CLI never removes the file (a
//!   waiter may already have it open) and never judges it stale from its
//!   contents. Once the flock is granted, the open file must still be the
//!   one at the path (lib.common's `mutex_on` removes an empty lock file);
//!   otherwise the CLI opens the new file and waits again. The holder's PID
//!   is written over the start of the file, which is then cut to that
//!   length, so the file is not empty while it is held.
//! * **PID file** - otherwise. The file holds the owner's PID and is removed
//!   on release. The CLI writes its PID to `<lockfile>.<pid>` (created with
//!   O_EXCL) and `link(2)`s that file to the lock file's name, which fails
//!   while the lock file exists, so the lock file never appears empty. While
//!   it waits, the CLI removes a stale lock file with a warning:
//!   - a file whose PID is not a running process, once it has read the file
//!     again and found the same file (inode) with the same PID;
//!   - a file that is empty or holds `0`, only if it is still so, with the
//!     same inode, after a grace period of 1 s ([`GRACE`]): lib.common's
//!     `mutex_on` creates the file and then writes its PID, and procmail's
//!     `lockfile` leaves `0` in it until the shell writes the PID.
//!
//!   The CLIs make these checks and removals one at a time, under a flock on
//!   the lock file's directory, so two CLIs never both remove a file and then
//!   both take the lock.
//!
//! When MUTEX_TIMEOUT runs out, the CLI fails with "Can't lock <file>" (exit
//! status 1). lib.common's `mutex_on` fails too ("Can't lock <file>", logged,
//! exit status 2, the firewall left alone), in every form; with busybox
//! `lock` it tries `lock -n` once a second. The CLI polls every 100 ms.
//!
//! A lock file that is a symbolic link is refused ("Can't lock <file>: it is
//! a symbolic link"), and the lock file is never opened through one
//! (O_NOFOLLOW). The flock form writes its PID only into a regular file
//! owned by the CLI's user (root) that has no other name; a missing lock
//! directory is created with mode 0700. LOCKFILE belongs in a directory
//! that only root can write.
//!
//! If the CLI is killed by SIGINT, SIGTERM or SIGHUP, or panics, it removes
//! `<lockfile>.<pid>` and the PID lock file it holds, the latter only if it
//! is still the file it linked, holding its PID ([`remove_files_before_exit`]).

use super::CliError;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::time::{Duration, Instant};

/// How often a waiter tries again.
const POLL: Duration = Duration::from_millis(100);

/// How long an empty (or `0`) PID lock file must stay unchanged before it is
/// taken for stale.
pub const GRACE: Duration = Duration::from_secs(1);

/// Inputs of [`mutex_on`].
#[derive(Debug, Clone)]
pub struct LockConfig {
    /// LOCKFILE, or `$VARDIR/lock`.
    pub lockfile: PathBuf,
    /// MUTEX_TIMEOUT in seconds; 0 or less disables locking.
    pub timeout: i64,
    /// Directories searched for `lock` (PATH).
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

/// A file's identity: device and inode.
type FileId = (u64, u64);

fn file_id(m: &std::fs::Metadata) -> FileId {
    (m.dev(), m.ino())
}

/// The identity of the file at `p` (following symbolic links, as `open`
/// does).
fn path_id(p: &Path) -> Option<FileId> {
    std::fs::metadata(p).ok().map(|m| file_id(&m))
}

/// A held lock; dropping it releases the lock (`mutex_off`).
#[derive(Debug)]
pub struct Mutex {
    path: PathBuf,
    mode: Mode,
    pid: u32,
    /// The open file that carries the flock (flock form).
    file: Option<File>,
    /// The lock file this process created (PID form).
    id: Option<FileId>,
    /// Its registration in `HELD` (PID form; 0 if none).
    held: usize,
}

impl Mutex {
    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// A held PID lock file, as a signal handler or the panic hook sees it: the
/// file may be removed only while it is still the one this process created
/// (same device and inode) and still holds our PID.
struct Held {
    path: std::ffi::CString,
    id: FileId,
    /// The file's contents: our PID and a newline.
    text: Vec<u8>,
}

/// The PID lock file this process holds, or is about to link into place;
/// null when there is none. Owned by the [`Registration`] that published it,
/// or by whoever swaps it out (a signal handler or the panic hook, which do
/// not free it: the process is ending).
static HELD: AtomicPtr<Held> = AtomicPtr::new(std::ptr::null_mut());

/// `<lockfile>.<pid>` while it may exist; null otherwise.
static PREPARED: AtomicPtr<std::ffi::CString> = AtomicPtr::new(std::ptr::null_mut());

/// A value published in `slot` for [`remove_files_before_exit`]; dropping it
/// withdraws the value (unless a handler took it already).
struct Registration<T: 'static> {
    slot: &'static AtomicPtr<T>,
    p: *mut T,
}

impl<T: 'static> Registration<T> {
    fn publish(slot: &'static AtomicPtr<T>, v: T) -> Self {
        let p = Box::into_raw(Box::new(v));
        let old = slot.swap(p, Ordering::SeqCst);
        if !old.is_null() {
            // SAFETY: a non-null value in the slot came from Box::into_raw and
            // was owned by the slot, which we just took it from.
            drop(unsafe { Box::from_raw(old) });
        }
        Registration { slot, p }
    }

    /// Hand the registration over to a [`Mutex`] (see [`withdraw`]).
    fn into_raw(self) -> usize {
        let p = self.p as usize;
        std::mem::forget(self);
        p
    }
}

/// Withdraw the value `p` from `slot` if it is still there.
fn withdraw<T>(slot: &AtomicPtr<T>, p: *mut T) {
    if !p.is_null() && slot.compare_exchange(p, std::ptr::null_mut(), Ordering::SeqCst, Ordering::SeqCst).is_ok() {
        // SAFETY: p came from Box::into_raw and we took it back from the slot.
        drop(unsafe { Box::from_raw(p) });
    }
}

impl<T: 'static> Drop for Registration<T> {
    fn drop(&mut self) {
        withdraw(self.slot, self.p);
    }
}

/// Is the file at `h.path` still the lock file this process created, with our
/// PID in it? Only async-signal-safe calls (open, fstat, read, close).
fn still_ours(h: &Held) -> bool {
    // SAFETY: path is a valid C string; st and buf are plain buffers that the
    // calls fill in; the descriptor is closed before returning.
    unsafe {
        let fd = libc::open(h.path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let mut st: libc::stat = std::mem::zeroed();
        let mut buf = [0u8; 64];
        // st_dev and st_ino are not u64 on every target
        #[allow(clippy::unnecessary_cast)]
        let same = libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFREG && (st.st_dev as u64, st.st_ino as u64) == h.id;
        let ours = same && {
            let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
            n >= 0 && buf.get(..n as usize) == Some(&h.text[..])
        };
        libc::close(fd);
        ours
    }
}

/// Remove `<lockfile>.<pid>` and the PID lock file this process holds (only
/// if it is still the file it created), when the process is about to die: on
/// SIGINT, SIGTERM and SIGHUP, and from the panic hook. Uses only
/// async-signal-safe calls; frees nothing.
pub fn remove_files_before_exit() {
    let p = PREPARED.swap(std::ptr::null_mut(), Ordering::SeqCst);
    if !p.is_null() {
        // SAFETY: p came from Box::into_raw and is not freed (we own it now).
        unsafe { libc::unlink((*p).as_ptr()) };
    }
    let h = HELD.swap(std::ptr::null_mut(), Ordering::SeqCst);
    // SAFETY: as above.
    if let Some(h) = unsafe { h.as_ref() } {
        if still_ours(h) {
            // SAFETY: a valid C string.
            unsafe { libc::unlink(h.path.as_ptr()) };
        }
    }
}

extern "C" fn release_and_die(sig: libc::c_int) {
    remove_files_before_exit();
    // SAFETY: signal and raise are async-signal-safe.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// From now on, remove the PID lock files this process holds or prepares
/// (lock files of the flock form are left to the kernel) if it is killed by
/// SIGINT, SIGTERM or SIGHUP (the shell's `trap mutex_off EXIT`). Called
/// before the lock is taken, so that `<lockfile>.<pid>` is covered too.
pub fn release_on_signals() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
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
            // closing the descriptor releases the flock; the file stays
            Mode::Flock => drop(self.file.take()),
            Mode::PidFile => {
                // the shell removes the file unconditionally; only remove ours
                if read_lock(&self.path).is_some_and(|(id, text)| Some(id) == self.id && text.trim() == self.pid.to_string()) {
                    let _ = std::fs::remove_file(&self.path);
                }
                // after the removal: a signal in between finds no file of ours
                withdraw(&HELD, self.held as *mut Held);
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

fn expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

fn cant_lock(lockf: &Path) -> CliError {
    CliError::fatal(format!("Can't lock {}", lockf.display()))
}

fn cant_lock_because(lockf: &Path, e: std::io::Error) -> CliError {
    CliError::fatal(format!("Can't lock {}: {}", lockf.display(), e))
}

/// Take the lock (`mutex_on`). Returns `None` when locking is disabled
/// (MUTEX_TIMEOUT <= 0); fails with "Can't lock" when MUTEX_TIMEOUT runs out.
/// `warn` receives the stale-lock warnings.
// Perl/shell: lib.common mutex_on
pub fn mutex_on(cfg: &LockConfig, warn: &mut dyn FnMut(&str)) -> Result<Option<Mutex>, CliError> {
    if cfg.timeout <= 0 {
        return Ok(None);
    }
    if let Some(d) = cfg.lockfile.parent().filter(|d| !d.as_os_str().is_empty()) {
        // only root takes the lock: the directory (VARDIR by default) is
        // made for root alone
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d).map_err(|e| CliError::fatal(format!("Can't create {}: {}", d.display(), e)))?;
    }
    // never through a symbolic link: someone who can write the directory
    // could have it point at a file of root's (the opens below do not
    // follow one either, should it appear after this check)
    if std::fs::symlink_metadata(&cfg.lockfile).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CliError::fatal(format!("Can't lock {}: it is a symbolic link", cfg.lockfile.display())));
    }
    // a timeout too long for an Instant never runs out
    let deadline = Instant::now().checked_add(Duration::from_secs(cfg.timeout as u64));
    let m = match mode_for(&cfg.path) {
        Mode::Flock => flock_lock(cfg, deadline)?,
        Mode::PidFile => pid_file_lock(cfg, deadline, warn)?,
    };
    Ok(Some(m))
}

/// The flock form: an exclusive flock on the lock file, which stays.
fn flock_lock(cfg: &LockConfig, deadline: Option<Instant>) -> Result<Mutex, CliError> {
    let lockf = &cfg.lockfile;
    loop {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(lockf)
            .map_err(|e| cant_lock_because(lockf, e))?;
        // the PID is written into it: only a file of our own (root's), with
        // no other name
        let m = f.metadata().map_err(|e| cant_lock_because(lockf, e))?;
        // SAFETY: geteuid never fails and has no preconditions.
        if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.nlink() != 1 {
            return Err(CliError::fatal(format!("Can't lock {}: it is not a regular file of root's with a single name", lockf.display())));
        }
        loop {
            // SAFETY: the descriptor is open for the duration of the call.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            if expired(deadline) {
                return Err(cant_lock(lockf));
            }
            std::thread::sleep(POLL);
        }
        // the file may have been removed or replaced while we waited
        if f.metadata().ok().map(|m| file_id(&m)).is_some_and(|id| path_id(lockf) == Some(id)) {
            // like busybox lock, record the holder's PID; written over the
            // old contents and then cut, so the file is never empty
            let text = format!("{}\n", cfg.pid);
            let _ = f.write_all_at(text.as_bytes(), 0).and_then(|()| f.set_len(text.len() as u64));
            return Ok(Mutex { path: lockf.clone(), mode: Mode::Flock, pid: cfg.pid, file: Some(f), id: None, held: 0 });
        }
        drop(f);
        if expired(deadline) {
            return Err(cant_lock(lockf));
        }
    }
}

/// `<lockfile>.<pid>`: where the PID form prepares its lock file.
fn temp_name(lockf: &Path, pid: u32) -> PathBuf {
    let mut s = lockf.as_os_str().to_os_string();
    s.push(format!(".{}", pid));
    PathBuf::from(s)
}

/// `<lockfile>.<pid>` while the attempt runs: registered for
/// [`remove_files_before_exit`] before it is created, removed when the attempt
/// ends.
struct Prepared<'a> {
    path: &'a Path,
    reg: Option<Registration<std::ffi::CString>>,
}

impl<'a> Prepared<'a> {
    fn new(path: &'a Path) -> Self {
        use std::os::unix::ffi::OsStrExt;
        // a path with a NUL byte cannot be created either
        let reg = std::ffi::CString::new(path.as_os_str().as_bytes()).ok().map(|c| Registration::publish(&PREPARED, c));
        Prepared { path, reg }
    }
}

impl Drop for Prepared<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.path);
        // after the removal: a signal in between only misses the file
        drop(self.reg.take());
    }
}

/// Create `p` exclusively (never opening or following what is there). A file
/// already at the name was left by an earlier process with our PID, which
/// cannot be running: it is removed first.
fn create_exclusive(p: &Path) -> std::io::Result<File> {
    let open = || OpenOptions::new().write(true).create_new(true).mode(0o644).open(p);
    match open() {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(p)?;
            open()
        }
        r => r,
    }
}

/// The identity and the (first 64 bytes of the) contents of the regular file
/// at `p`; `None` if there is none or it cannot be read.
fn read_lock(p: &Path) -> Option<(FileId, String)> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(64).read_to_end(&mut bytes).ok()?;
    Some((file_id(&m), String::from_utf8_lossy(&bytes).into_owned()))
}

/// Remove the stale lock file `seen` if it is still at `lockf`, unchanged.
/// Other CLIs do the same one at a time: the check and the removal are made
/// under an exclusive flock on the directory. Returns whether it was removed.
fn remove_stale(lockf: &Path, seen: &(FileId, String)) -> bool {
    let dir = lockf.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let guard = File::open(dir).ok();
    if let Some(g) = &guard {
        // SAFETY: the descriptor is open for the duration of the call.
        if unsafe { libc::flock(g.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK) {
            // another CLI is checking; look again on the next round
            return false;
        }
    }
    let removed = read_lock(lockf).as_ref() == Some(seen) && std::fs::remove_file(lockf).is_ok();
    // closing the directory releases its flock
    drop(guard);
    removed
}

/// The PID form: link a prepared file holding our PID to the lock file name.
fn pid_file_lock(cfg: &LockConfig, deadline: Option<Instant>, warn: &mut dyn FnMut(&str)) -> Result<Mutex, CliError> {
    let lockf = &cfg.lockfile;
    let shown = lockf.display();
    let me = cfg.pid.to_string();
    let tmp = temp_name(lockf, cfg.pid);
    let _prepared = Prepared::new(&tmp);
    let mut f = create_exclusive(&tmp).map_err(|e| cant_lock_because(lockf, e))?;
    writeln!(f, "{}", me).map_err(|e| cant_lock_because(lockf, e))?;
    let id = f.metadata().map(|m| file_id(&m)).map_err(|e| cant_lock_because(lockf, e))?;
    drop(f);
    // registered before the link: until the lock file is the one we link,
    // its inode is not ours and a signal handler leaves it alone
    let held = {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(lockf.as_os_str().as_bytes()).map_err(|e| cant_lock_because(lockf, e.into()))?;
        Registration::publish(&HELD, Held { path, id, text: format!("{}\n", me).into_bytes() })
    };
    // an empty (or `0`) lock file, and when it was first seen
    let mut empty: Option<(FileId, Instant)> = None;
    loop {
        match std::fs::hard_link(&tmp, lockf) {
            Ok(()) => return Ok(Mutex { path: lockf.clone(), mode: Mode::PidFile, pid: cfg.pid, file: None, id: Some(id), held: held.into_raw() }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(cant_lock_because(lockf, e)),
        }
        if let Some(seen) = read_lock(lockf) {
            let lockpid = seen.1.trim().to_string();
            if lockpid.is_empty() || lockpid == "0" {
                match empty {
                    Some((first, since)) if first == seen.0 => {
                        if since.elapsed() >= GRACE && remove_stale(lockf, &seen) {
                            warn(&format!("WARNING: Stale lockfile {} removed", shown));
                            empty = None;
                            continue;
                        }
                    }
                    _ => empty = Some((seen.0, Instant::now())),
                }
            } else {
                empty = None;
                if lockpid == me {
                    return Err(CliError::fatal("Mutex_on confusion"));
                }
                if !lockpid.parse::<i32>().map(process_alive).unwrap_or(false) && remove_stale(lockf, &seen) {
                    warn(&format!("WARNING: Stale lockfile {} from pid {} removed", shown, lockpid));
                    continue;
                }
            }
        }
        if expired(deadline) {
            return Err(cant_lock(lockf));
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Barrier};

    fn cfg(dir: &Path, timeout: i64, path: Vec<PathBuf>) -> LockConfig {
        LockConfig { lockfile: dir.join("sub/lock"), timeout, path, pid: std::process::id() }
    }

    fn no_warnings() -> impl FnMut(&str) {
        |w: &str| panic!("unexpected warning: {}", w)
    }

    /// The names in the lock file's directory other than `lock` itself.
    fn others(c: &LockConfig) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(c.lockfile.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n != "lock").collect();
        v.sort();
        v
    }

    fn ino(p: &Path) -> u64 {
        std::fs::metadata(p).unwrap().ino()
    }

    fn try_flock(f: &File) -> bool {
        // SAFETY: valid descriptor.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    }

    /// A `lock` symbolic link in a bin directory under `d` (busybox).
    fn busybox_lock(d: &Path) -> PathBuf {
        let bin = d.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink("/bin/true", bin.join("lock")).unwrap();
        bin
    }

    /// A lock file that is a symbolic link is refused in both forms,
    /// dangling or not, and what it names is left alone.
    #[test]
    fn a_symbolic_link_is_never_followed() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("target");
        std::fs::write(&target, "keep\n").unwrap();
        for path in [vec![], vec![busybox_lock(d.path())]] {
            for to in [target.clone(), d.path().join("missing")] {
                let c = cfg(d.path(), 1, path.clone());
                std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&to, &c.lockfile).unwrap();
                let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
                assert_eq!(e.msg, format!("Can't lock {}: it is a symbolic link", c.lockfile.display()));
                assert!(std::fs::symlink_metadata(&c.lockfile).unwrap().file_type().is_symlink());
                std::fs::remove_file(&c.lockfile).unwrap();
            }
        }
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep\n");
        assert!(!d.path().join("missing").exists());
    }

    /// The flock form writes its PID only into a regular file of its own
    /// with no other name: not into a FIFO, nor into a file that is also
    /// linked elsewhere (which a link planted as the lock file would be).
    #[test]
    fn flock_form_writes_only_to_a_private_regular_file() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 1, vec![busybox_lock(d.path())]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        let other = d.path().join("other");
        std::fs::write(&other, "keep\n").unwrap();
        std::fs::hard_link(&other, &c.lockfile).unwrap();
        let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
        assert_eq!(e.msg, format!("Can't lock {}: it is not a regular file of root's with a single name", c.lockfile.display()));
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep\n");
        std::fs::remove_file(&c.lockfile).unwrap();
        let fifo = std::ffi::CString::new(c.lockfile.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid C string.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
        assert!(e.msg.ends_with("it is not a regular file of root's with a single name"), "{}", e.msg);
        // a file of our own is fine
        std::fs::remove_file(&c.lockfile).unwrap();
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        assert_eq!(m.mode(), Mode::Flock);
    }

    #[test]
    fn pid_file_lock_and_release() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 5, vec![]);
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        assert_eq!(m.mode(), Mode::PidFile);
        assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap(), format!("{}\n", std::process::id()));
        // linked from <lockfile>.<pid>, which is gone
        assert_eq!(std::fs::metadata(&c.lockfile).unwrap().nlink(), 1);
        assert!(others(&c).is_empty(), "{:?}", others(&c));
        // the same process asking again is the shell's "confusion"
        let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
        assert!(e.msg.contains("Mutex_on confusion"));
        assert!(others(&c).is_empty(), "{:?}", others(&c));
        drop(m);
        assert!(!c.lockfile.exists());
    }

    #[test]
    fn prepared_file_is_created_exclusively() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 5, vec![]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep\n").unwrap();
        // a symbolic link left at <lockfile>.<pid> is removed, not followed
        std::os::unix::fs::symlink(&victim, temp_name(&c.lockfile, c.pid)).unwrap();
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        assert!(!std::fs::symlink_metadata(&c.lockfile).unwrap().file_type().is_symlink());
        assert!(others(&c).is_empty(), "{:?}", others(&c));
        drop(m);
        // a lock file replaced by someone else is not removed on release
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        // (the old file is kept, so that the new one gets another inode)
        std::fs::rename(&c.lockfile, d.path().join("keep")).unwrap();
        std::fs::write(&c.lockfile, format!("{}\n", c.pid)).unwrap();
        let other = ino(&c.lockfile);
        drop(m);
        assert_eq!(ino(&c.lockfile), other);
    }

    const SIGNAL_CHILD: &str = "SW_LOCK_SIGNAL_CHILD";

    /// Run in a child process by `a_signal_removes_only_our_files` (it does
    /// nothing otherwise): wait for a lock held by a running process.
    #[test]
    fn signal_child() {
        let Some(dir) = std::env::var_os(SIGNAL_CHILD).map(PathBuf::from) else { return };
        release_on_signals();
        let c = LockConfig { lockfile: dir.join("lock"), timeout: 30, path: vec![], pid: std::process::id() };
        let _ = mutex_on(&c, &mut no_warnings());
        unreachable!("not killed");
    }

    #[test]
    fn a_signal_removes_only_our_files() {
        let d = tempfile::tempdir().unwrap();
        let lockf = d.path().join("lock");
        // PID 1 is always running
        std::fs::write(&lockf, "1\n").unwrap();
        let before = ino(&lockf);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli::lock::tests::signal_child", "--nocapture", "--test-threads=1"])
            .env(SIGNAL_CHILD, d.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // the child waits with <lockfile>.<pid> prepared
        let prepared = temp_name(&lockf, child.id());
        let start = Instant::now();
        while !prepared.exists() {
            assert!(start.elapsed() < Duration::from_secs(20), "the child never prepared its file");
            std::thread::sleep(Duration::from_millis(20));
        }
        // SAFETY: kill with a valid PID and signal.
        assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGTERM) }, 0);
        let status = child.wait().unwrap();
        assert_eq!(std::os::unix::process::ExitStatusExt::signal(&status), Some(libc::SIGTERM));
        // the prepared file is gone; the holder's lock file is untouched
        assert!(!prepared.exists());
        assert_eq!(ino(&lockf), before);
        assert_eq!(std::fs::read_to_string(&lockf).unwrap(), "1\n");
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
        // empty and `0` wait for the grace period; a dead PID does not
        for (content, expect, grace) in [("", "Stale lockfile", true), ("0\n", "Stale lockfile", true), ("2147483646\n", "from pid 2147483646", false), ("junk\n", "from pid junk", false)] {
            std::fs::write(&c.lockfile, content).unwrap();
            let start = Instant::now();
            let mut warnings = Vec::new();
            let m = mutex_on(&c, &mut |w: &str| warnings.push(w.to_string())).unwrap();
            assert!(m.is_some());
            assert_eq!(start.elapsed() >= GRACE, grace, "{:?}: {:?}", content, start.elapsed());
            assert_eq!(warnings.len(), 1, "{:?}", warnings);
            assert!(warnings[0].contains(expect), "{:?}", warnings);
            assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap(), format!("{}\n", c.pid));
        }
    }

    #[test]
    fn an_empty_file_that_is_filled_is_not_stale() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 2, vec![]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        std::fs::write(&c.lockfile, "").unwrap();
        let before = ino(&c.lockfile);
        // a shell mutex_on between its create and its write: PID 1 is always running
        let path = c.lockfile.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            std::fs::OpenOptions::new().write(true).open(&path).unwrap().write_all(b"1\n").unwrap();
        });
        let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
        writer.join().unwrap();
        assert_eq!(e.msg, format!("Can't lock {}", c.lockfile.display()));
        assert_eq!(e.status(), 1);
        assert_eq!(ino(&c.lockfile), before);
        assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap(), "1\n");
        assert!(others(&c).is_empty(), "{:?}", others(&c));
    }

    #[test]
    fn a_new_empty_file_restarts_the_grace_period() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 5, vec![]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        std::fs::write(&c.lockfile, "").unwrap();
        let path = c.lockfile.clone();
        let keep = d.path().join("keep");
        let replacer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(600));
            // keep the old inode alive so that the new file gets another one
            std::fs::rename(&path, &keep).unwrap();
            std::fs::write(&path, "").unwrap();
        });
        let start = Instant::now();
        let mut warnings = Vec::new();
        let m = mutex_on(&c, &mut |w: &str| warnings.push(w.to_string())).unwrap();
        replacer.join().unwrap();
        assert!(m.is_some());
        assert!(start.elapsed() >= Duration::from_millis(1500), "{:?}", start.elapsed());
        assert_eq!(warnings, [format!("WARNING: Stale lockfile {} removed", c.lockfile.display())]);
    }

    #[test]
    fn two_takers_racing_for_an_empty_file() {
        let d = tempfile::tempdir().unwrap();
        let base = cfg(d.path(), 5, vec![]);
        std::fs::create_dir_all(base.lockfile.parent().unwrap()).unwrap();
        std::fs::write(&base.lockfile, "").unwrap();
        let barrier = Arc::new(Barrier::new(2));
        // two running PIDs, so that each takes the other's file for live
        let takers: Vec<_> = [std::process::id(), 1]
            .into_iter()
            .map(|pid| {
                let c = LockConfig { pid, ..base.clone() };
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let mut warnings = Vec::new();
                    let m = mutex_on(&c, &mut |w: &str| warnings.push(w.to_string())).unwrap().unwrap();
                    let held = Instant::now();
                    std::thread::sleep(Duration::from_millis(400));
                    let released = Instant::now();
                    drop(m);
                    (held, released, warnings)
                })
            })
            .collect();
        let mut r: Vec<_> = takers.into_iter().map(|t| t.join().unwrap()).collect();
        r.sort_by_key(|x| x.0);
        assert!(r[0].1 <= r[1].0, "both held the lock at once");
        assert_eq!(r.iter().map(|x| x.2.len()).sum::<usize>(), 1, "{:?}", r);
        assert!(!base.lockfile.exists());
        assert!(others(&base).is_empty(), "{:?}", others(&base));
    }

    #[test]
    fn a_live_holder_makes_us_fail() {
        let d = tempfile::tempdir().unwrap();
        let mut c = cfg(d.path(), 1, vec![]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        // PID 1 is always running
        std::fs::write(&c.lockfile, "1\n").unwrap();
        let start = Instant::now();
        let e = mutex_on(&c, &mut no_warnings()).unwrap_err();
        assert!(start.elapsed() >= Duration::from_millis(900));
        assert_eq!(e.msg, format!("Can't lock {}", c.lockfile.display()));
        assert_eq!(e.status(), 1);
        assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap(), "1\n");
        assert!(others(&c).is_empty(), "{:?}", others(&c));
        // the same with procmail's lockfile in PATH
        let bin = d.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let lf = bin.join("lockfile");
        std::fs::write(&lf, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&lf, std::fs::Permissions::from_mode(0o755)).unwrap();
        c.path = vec![bin];
        assert_eq!(mutex_on(&c, &mut no_warnings()).unwrap_err().msg, format!("Can't lock {}", c.lockfile.display()));
    }

    #[test]
    fn flock_form_with_a_lock_symlink() {
        let d = tempfile::tempdir().unwrap();
        let bin = busybox_lock(d.path());
        let c = cfg(d.path(), 1, vec![bin.clone()]);
        assert_eq!(mode_for(&c.path), Mode::Flock);
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        assert_eq!(m.mode(), Mode::Flock);
        // flock conflicts between open file descriptions, even in one process
        let other = File::open(&c.lockfile).unwrap();
        assert!(!try_flock(&other));
        // a second taker times out
        let mut c2 = c.clone();
        c2.pid += 1;
        assert_eq!(mutex_on(&c2, &mut no_warnings()).unwrap_err().msg, format!("Can't lock {}", c.lockfile.display()));
        drop(m);
        // released, and the file stays
        assert!(c.lockfile.exists());
        assert!(try_flock(&other));
        // a plain executable called lock is not busybox: PID form
        let bin2 = d.path().join("bin2");
        std::fs::create_dir_all(&bin2).unwrap();
        std::fs::write(bin2.join("lock"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(bin2.join("lock"), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(mode_for(&[bin2]), Mode::PidFile);
    }

    #[test]
    fn flock_form_never_removes_the_file() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 1, vec![busybox_lock(d.path())]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        // an empty file under another holder's flock is neither stale nor removed
        std::fs::write(&c.lockfile, "").unwrap();
        let before = ino(&c.lockfile);
        let holder = File::open(&c.lockfile).unwrap();
        assert!(try_flock(&holder));
        assert_eq!(mutex_on(&c, &mut no_warnings()).unwrap_err().msg, format!("Can't lock {}", c.lockfile.display()));
        assert_eq!(ino(&c.lockfile), before);
        drop(holder);
        // contents are not judged: `0`, a dead PID or a long text is taken over in place
        for content in ["0\n", "2147483646\n", "123456789012345678901234567890\n"] {
            std::fs::write(&c.lockfile, content).unwrap();
            let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
            assert_eq!(ino(&c.lockfile), before);
            assert_eq!(std::fs::read_to_string(&c.lockfile).unwrap(), format!("{}\n", c.pid));
            drop(m);
            assert_eq!(ino(&c.lockfile), before);
        }
        assert!(others(&c).is_empty(), "{:?}", others(&c));
    }

    #[test]
    fn flock_form_follows_a_replaced_file() {
        let d = tempfile::tempdir().unwrap();
        let c = cfg(d.path(), 5, vec![busybox_lock(d.path())]);
        std::fs::create_dir_all(c.lockfile.parent().unwrap()).unwrap();
        std::fs::write(&c.lockfile, "").unwrap();
        let old = File::open(&c.lockfile).unwrap();
        assert!(try_flock(&old));
        // as a shell mutex_on would: remove the (empty) file and lock a new one;
        // then the old file's holder lets go
        let path = c.lockfile.clone();
        let swapper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            std::fs::remove_file(&path).unwrap();
            let new = File::create(&path).unwrap();
            assert!(try_flock(&new));
            drop(old);
            std::thread::sleep(Duration::from_millis(500));
            drop(new);
        });
        let start = Instant::now();
        let m = mutex_on(&c, &mut no_warnings()).unwrap().unwrap();
        // it got the lock on the new file, after its holder let go
        assert!(start.elapsed() >= Duration::from_millis(700), "{:?}", start.elapsed());
        swapper.join().unwrap();
        let check = File::open(&c.lockfile).unwrap();
        assert!(!try_flock(&check));
        drop(m);
        assert!(try_flock(&check));
    }
}
