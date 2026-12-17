// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Running a generated script (`$VARDIR/firewall`, `.start`, a saved
//! restore file, ...) the way lib.common `run_it` does:
//!
//! ```text
//! $SHOREWALL_SHELL <script> -[D|T][n][t][p][r][c]V <VERBOSITY> [-R <RESTOREFILE>] <command> ...
//! ```
//!
//! with VARDIR exported and PATH set to the configuration's PATH (the shell
//! CLI starts from a fixed PATH and then sources shorewallng.conf).

use super::Debugging;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The PATH the shell CLI sets before it reads the configuration
/// (lib.cli shorewall_cli).
pub const DEFAULT_PATH: &str = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin";

/// The `g_*` flags that `run_it` turns into script options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunFlags {
    /// -T (trace) or -D (debug iptables).
    pub debugging: Option<Debugging>,
    /// -n: `g_noroutes`
    pub noroutes: bool,
    /// -t: `g_timestamp`
    pub timestamp: bool,
    /// -p: `g_purge`
    pub purge: bool,
    /// -r: `g_recovering` (never set by the CLI, kept for completeness)
    pub recovering: bool,
    /// -c: `g_counters`
    pub counters: bool,
}

/// Everything `run_it` needs.
#[derive(Debug, Clone)]
pub struct Runner {
    /// SHOREWALL_SHELL (default /bin/sh).
    pub shell: String,
    pub vardir: PathBuf,
    /// The PATH the script runs with.
    pub path: String,
    pub verbosity: i32,
    pub flags: RunFlags,
    /// RESTOREFILE; passed as `-R` when not empty.
    pub restorefile: String,
    /// The script also sends its errors to the system log
    /// ([`super::syslog::SCRIPT_VARIABLE`] set; otherwise it is removed
    /// from the environment).
    pub syslog_errors: bool,
}

/// Exit status of a finished child, as the shell reports it (128 + signal).
pub fn status_code(st: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    match (st.code(), st.signal()) {
        (Some(c), _) => c,
        (None, Some(s)) => 128 + s,
        _ => 1,
    }
}

impl Runner {
    /// The option words `run_it` puts between the script and the command.
    // Perl/shell: lib.common run_it
    pub fn options(&self) -> Vec<String> {
        let mut o = match self.flags.debugging {
            Some(Debugging::Debug) => "-D".to_string(),
            Some(Debugging::Trace) => "-T".to_string(),
            None => "-".to_string(),
        };
        for (on, c) in [(self.flags.noroutes, 'n'), (self.flags.timestamp, 't'), (self.flags.purge, 'p'), (self.flags.recovering, 'r'), (self.flags.counters, 'c')] {
            if on {
                o.push(c);
            }
        }
        o.push('V');
        let mut v = vec![o, self.verbosity.to_string()];
        if !self.restorefile.is_empty() {
            v.push("-R".into());
            v.push(self.restorefile.clone());
        }
        v
    }

    /// The command line, ready to run.
    pub fn command(&self, script: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(&self.shell);
        c.arg(script).args(self.options()).args(args);
        self.environment(&mut c);
        c
    }

    /// VARDIR, PATH and [`super::syslog::SCRIPT_VARIABLE`] for the script
    /// and the user exits.
    fn environment(&self, c: &mut Command) {
        c.env("VARDIR", &self.vardir).env("PATH", &self.path);
        if self.syslog_errors {
            c.env(super::syslog::SCRIPT_VARIABLE, "Yes");
        } else {
            c.env_remove(super::syslog::SCRIPT_VARIABLE);
        }
    }

    /// Run the script with the CLI's standard streams; returns its exit status.
    pub fn run(&self, script: &Path, args: &[&str]) -> i32 {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        match self.command(script, args).status() {
            Ok(st) => status_code(st),
            Err(e) => {
                eprintln!("{}: {}", self.shell, e);
                127
            }
        }
    }

    /// Run the script and capture its standard output (`$(run_it ...)`).
    /// `quiet` discards its standard error (`2>/dev/null`).
    pub fn capture(&self, script: &Path, args: &[&str], quiet: bool) -> (i32, String) {
        let mut c = self.command(script, args);
        c.stdin(Stdio::null()).stdout(Stdio::piped());
        if quiet {
            c.stderr(Stdio::null());
        }
        match c.output() {
            Ok(o) => (status_code(o.status), String::from_utf8_lossy(&o.stdout).into_owned()),
            Err(_) => (127, String::new()),
        }
    }

    /// Source a user exit or the postcompile file (`. <file> [args]`) in a
    /// shell with the same environment as the script.
    pub fn source(&self, file: &Path, args: &[&str]) -> i32 {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let mut c = Command::new(&self.shell);
        c.arg("-c").arg("f=$1; shift; . \"$f\"").arg("sh").arg(file).args(args);
        self.environment(&mut c);
        match c.status() {
            Ok(st) => status_code(st),
            Err(e) => {
                eprintln!("{}: {}", self.shell, e);
                127
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner() -> Runner {
        Runner { shell: "/bin/sh".into(), vardir: PathBuf::from("/v"), path: DEFAULT_PATH.into(), verbosity: 1, flags: RunFlags::default(), restorefile: "restore".into(), syslog_errors: false }
    }

    #[test]
    fn run_it_options() {
        let mut r = runner();
        assert_eq!(r.options(), ["-V", "1", "-R", "restore"]);
        r.flags = RunFlags { debugging: Some(Debugging::Trace), noroutes: true, timestamp: true, purge: true, recovering: true, counters: true };
        r.verbosity = -1;
        r.restorefile.clear();
        assert_eq!(r.options(), ["-TntprcV", "-1"]);
        r.flags = RunFlags { debugging: Some(Debugging::Debug), counters: true, ..RunFlags::default() };
        r.restorefile = ".safe".into();
        assert_eq!(r.options(), ["-DcV", "-1", "-R", ".safe"]);
    }

    #[test]
    fn runs_with_vardir_and_path() {
        let d = tempfile::tempdir().unwrap();
        let s = d.path().join("fw");
        std::fs::write(&s, "echo \"$VARDIR|$PATH|$*\"\n[ \"$5\" = fail ] && exit 3\nexit 0\n").unwrap();
        let mut r = runner();
        r.path = "/bin:/usr/bin".into();
        let (st, out) = r.capture(&s, &["status"], true);
        assert_eq!(st, 0);
        assert_eq!(out, "/v|/bin:/usr/bin|-V 1 -R restore status\n");
        assert_eq!(r.run(&s, &["fail"]), 3);
        let u = d.path().join("exit");
        std::fs::write(&u, "echo \"sourced $1\" > \"$VARDIR/out\"\nexit 4\n").unwrap();
        r.vardir = d.path().to_path_buf();
        assert_eq!(r.source(&u, &["arg"]), 4);
        assert_eq!(std::fs::read_to_string(d.path().join("out")).unwrap(), "sourced arg\n");
    }

    /// The script sees SW_SYSLOG_ERRORS only when the runner asks for it:
    /// otherwise it is removed from the environment the CLI passes on.
    #[test]
    fn syslog_errors_variable() {
        use crate::cli::syslog::SCRIPT_VARIABLE;
        let d = tempfile::tempdir().unwrap();
        let s = d.path().join("fw");
        std::fs::write(&s, "echo \"[${SW_SYSLOG_ERRORS-unset}]\"\n").unwrap();
        let mut r = runner();
        let setting = |r: &Runner| -> Vec<Option<String>> {
            let c = r.command(&s, &[]);
            c.get_envs().filter(|(k, _)| *k == SCRIPT_VARIABLE).map(|(_, v)| v.map(|v| v.to_string_lossy().into_owned())).collect()
        };
        assert_eq!(setting(&r), [None]);
        assert_eq!(r.capture(&s, &[], true), (0, "[unset]\n".to_string()));
        r.syslog_errors = true;
        assert_eq!(setting(&r), [Some("Yes".to_string())]);
        assert_eq!(r.capture(&s, &[], true), (0, "[Yes]\n".to_string()));
    }
}
