// SPDX-License-Identifier: GPL-2.0-or-later
//! What a panic does. The release build aborts on a panic, so no `Drop` runs:
//! the hook installed by [`install`] does the cleanup that `Drop` would have
//! done, then reports the panic as an internal error and exits with status 70
//! (`EX_SOFTWARE`), whatever the build's panic strategy.
//!
//! The cleanup, best effort and in this order:
//! * the capability probe's scratch objects (the chains `fooX<pid>` and
//!   `foo1X<pid>`, and the set and nfacct object `fooX<pid>`), if a probe was
//!   running, with the probe's own cleanup and its xtables-lock policy
//!   ([`crate::config::probe::remove_scratch_objects_before_exit`]);
//! * the PID lock file this process holds (only if it is still the file it
//!   created) and its `<lockfile>.<pid>` ([`super::lock::remove_files_before_exit`]).
//!   A flock lock is released by the kernel when the process exits.

use super::status;

/// The message printed for a panic.
fn message(info: &std::panic::PanicHookInfo) -> String {
    let p = info.payload();
    let what = p.downcast_ref::<&str>().copied().or_else(|| p.downcast_ref::<String>().map(String::as_str)).unwrap_or("panic");
    match info.location() {
        Some(l) => format!("   ERROR: internal error: {} at {}:{} (please report)", what, l.file(), l.line()),
        None => format!("   ERROR: internal error: {} (please report)", what),
    }
}

/// Install the panic hook (from `main`).
pub fn install() {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("{}", message(info));
        crate::config::probe::remove_scratch_objects_before_exit();
        super::lock::remove_files_before_exit();
        std::process::exit(status::INTERNAL_ERROR.into());
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::lock::{mutex_on, LockConfig};
    use std::path::PathBuf;

    const CHILD: &str = "SW_PANIC_HOOK_CHILD";

    /// The test-only entry point: run in a child process by
    /// `a_panic_cleans_up_and_exits_70` (it does nothing otherwise). Takes
    /// the lock in the directory named by the variable, registers probe
    /// scratch objects for iptables, ipset and nfacct programs that are
    /// scripts logging their arguments, and panics.
    #[test]
    fn panic_child() {
        let Some(dir) = std::env::var_os(CHILD).map(PathBuf::from) else { return };
        install();
        let cfg = LockConfig { lockfile: dir.join("lock"), timeout: 5, path: vec![], pid: std::process::id() };
        let _m = mutex_on(&cfg, &mut |w| panic!("unexpected warning: {}", w)).unwrap().unwrap();
        let s = crate::config::probe::Scratch {
            iptables: dir.join("iptables").display().to_string(),
            wait_option: true,
            lock_wait: crate::system::XtablesWait::DEFAULT,
            silly: "fooX1".into(),
            silly1: "foo1X1".into(),
            tables: vec!["mangle", "nat", "raw"],
            ipset: Some(dir.join("ipset").display().to_string()),
            nfacct: true,
        };
        crate::config::probe::register_scratch(1, &s);
        panic!("deliberate panic");
    }

    #[test]
    fn a_panic_cleans_up_and_exits_70() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        for prog in ["iptables", "ipset", "nfacct"] {
            let p = d.path().join(prog);
            std::fs::write(&p, format!("#!/bin/sh\necho \"{} $*\" >> {}/log\n", prog, d.path().display())).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("{}:{}", d.path().display(), std::env::var("PATH").unwrap_or_default());
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli::panic_hook::tests::panic_child", "--nocapture", "--test-threads=1"])
            .env(CHILD, d.path())
            .env("PATH", path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(70), "{}", stderr);
        assert!(stderr.contains("   ERROR: internal error: deliberate panic at src/cli/panic_hook.rs:"), "{}", stderr);
        assert!(stderr.contains(" (please report)\n"), "{}", stderr);
        // the lock file and the prepared <lockfile>.<pid> are gone
        let left: Vec<String> = std::fs::read_dir(d.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("lock")).collect();
        assert!(left.is_empty(), "{:?}", left);
        // the hook removed the recorded scratch objects with the probe's
        // cleanup (with -w, as the probe had detected it)
        let log = std::fs::read_to_string(d.path().join("log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(
            lines,
            [
                "iptables -w 10 -F fooX1",
                "iptables -w 10 -X fooX1",
                "iptables -w 10 -F foo1X1",
                "iptables -w 10 -X foo1X1",
                "iptables -w 10 -t mangle -F fooX1",
                "iptables -w 10 -t mangle -X fooX1",
                "iptables -w 10 -t nat -F fooX1",
                "iptables -w 10 -t nat -X fooX1",
                "iptables -w 10 -t raw -F fooX1",
                "iptables -w 10 -t raw -X fooX1",
                "ipset -X fooX1",
                "nfacct del fooX1",
            ]
        );
    }
}
