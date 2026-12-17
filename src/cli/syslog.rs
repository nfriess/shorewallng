// SPDX-License-Identifier: GPL-2.0-or-later
//! Errors of `start`, `restart` and `reload` in the system log when nothing
//! keeps standard error.
//!
//! Under systemd the journal keeps a service's output, and on a terminal
//! someone reads it. The SysV init script, OpenWrt's init script and its
//! hotplug scripts keep nothing: at boot the output goes nowhere. So when
//! standard error is neither a terminal nor the journal, the CLI also sends
//! its error messages to the system log (`logger -p daemon.err -t
//! shorewallng`), and sets [`SCRIPT_VARIABLE`] for the generated script,
//! whose `startup_error` and `fatal_error` then send theirs through
//! `mylogger`. Under systemd nothing is logged twice.

use crate::family::Family;
use crate::system::{Stream, System};

/// The variable that asks the generated script to send its errors to the
/// system log as well.
pub const SCRIPT_VARIABLE: &str = "SW_SYSLOG_ERRORS";

/// The commands whose errors may go to the system log.
pub const COMMANDS: &[&str] = &["start", "restart", "reload"];

/// systemd's `JOURNAL_STREAM`: the device and inode numbers of the stream
/// it connected to the journal, `<device>:<inode>` in decimal.
fn journal_stream(v: &str) -> Option<(u64, u64)> {
    let (dev, ino) = v.split_once(':')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

/// Does something keep what goes to standard error: is it a terminal, or
/// the systemd journal (`JOURNAL_STREAM` names its device and inode)?
pub fn stderr_is_kept(stderr: Stream, journal: Option<&str>) -> bool {
    if stderr.terminal {
        return true;
    }
    match (stderr.id, journal.and_then(journal_stream)) {
        (Some(id), Some(j)) => id == j,
        _ => false,
    }
}

/// Where a command's error messages go besides standard error: the system
/// log, tagged with the product's name, or nowhere else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ErrorLog {
    tag: Option<&'static str>,
}

impl ErrorLog {
    /// For `command`: the system log when it is one of [`COMMANDS`] and
    /// nothing keeps standard error.
    pub fn new(sys: &dyn System, family: Family, command: &str) -> ErrorLog {
        let on = COMMANDS.contains(&command) && !stderr_is_kept(sys.stderr(), sys.env("JOURNAL_STREAM").as_deref());
        ErrorLog { tag: on.then(|| family.product()) }
    }

    /// Do the errors go to the system log?
    pub fn enabled(&self) -> bool {
        self.tag.is_some()
    }

    /// Send an error message to the system log (`logger -p daemon.err -t
    /// <product> "ERROR: <msg>"`), when enabled and logger(1) is found.
    pub fn error(&self, sys: &dyn System, msg: &str) {
        let Some(tag) = self.tag else { return };
        if let Some(logger) = sys.which("logger") {
            let _ = sys.run(&logger.display().to_string(), &["-p", "daemon.err", "-t", tag, &format!("ERROR: {}", msg)]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::FakeSystem;

    const PIPE: Stream = Stream { terminal: false, id: Some((14, 52_001)) };

    #[test]
    fn what_keeps_standard_error() {
        // a terminal
        assert!(stderr_is_kept(Stream { terminal: true, id: Some((24, 3)) }, None));
        assert!(stderr_is_kept(Stream { terminal: true, id: None }, Some("1:2")));
        // the journal: JOURNAL_STREAM names this stream
        assert!(stderr_is_kept(PIPE, Some("14:52001")));
        // a pipe or a file nobody keeps, or a stream the journal no longer
        // is (JOURNAL_STREAM inherited, standard error redirected)
        assert!(!stderr_is_kept(PIPE, None));
        assert!(!stderr_is_kept(PIPE, Some("14:52002")));
        assert!(!stderr_is_kept(PIPE, Some("15:52001")));
        for bad in ["", "14", "14:", ":52001", "14:52001:1", "x:y", " 14:52001"] {
            assert!(!stderr_is_kept(PIPE, Some(bad)), "{:?}", bad);
        }
        // a closed standard error
        assert!(!stderr_is_kept(Stream::default(), Some("14:52001")));
    }

    #[test]
    fn errors_go_to_the_system_log_only_when_nothing_keeps_them() {
        let mut sys = FakeSystem::new();
        sys.programs.push("logger".into());
        sys.stderr = PIPE;
        for c in COMMANDS {
            let l = ErrorLog::new(&sys, Family::Ipv4, c);
            assert!(l.enabled(), "{}", c);
            l.error(&sys, "rules:3: unknown zone (x)");
        }
        let l6 = ErrorLog::new(&sys, Family::Ipv6, "start");
        l6.error(&sys, "broken");
        assert_eq!(
            *sys.log.borrow(),
            [
                "/usr/sbin/logger -p daemon.err -t shorewallng ERROR: rules:3: unknown zone (x)",
                "/usr/sbin/logger -p daemon.err -t shorewallng ERROR: rules:3: unknown zone (x)",
                "/usr/sbin/logger -p daemon.err -t shorewallng ERROR: rules:3: unknown zone (x)",
                "/usr/sbin/logger -p daemon.err -t shorewallng6 ERROR: broken",
            ]
        );
        sys.log.borrow_mut().clear();
        // other commands never
        for c in ["stop", "clear", "try", "safe-restart", "status", "restore"] {
            let l = ErrorLog::new(&sys, Family::Ipv4, c);
            assert!(!l.enabled(), "{}", c);
            l.error(&sys, "x");
        }
        // a terminal or the journal keeps standard error
        sys.stderr.terminal = true;
        assert!(!ErrorLog::new(&sys, Family::Ipv4, "start").enabled());
        sys.stderr.terminal = false;
        sys.environment.insert("JOURNAL_STREAM".into(), "14:52001".into());
        assert!(!ErrorLog::new(&sys, Family::Ipv4, "restart").enabled());
        // without logger(1), nothing is run
        sys.environment.clear();
        sys.programs.clear();
        let l = ErrorLog::new(&sys, Family::Ipv4, "reload");
        assert!(l.enabled());
        l.error(&sys, "x");
        assert!(sys.log.borrow().is_empty());
    }
}
