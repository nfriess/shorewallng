//! Tests that run the real `shorewallng` binary, the way a user would.
//!
//! The semantic tests call the library with a test-only share location, so
//! they cannot catch bugs in how the binary itself finds its shared files.

#[path = "support/cases.rs"]
mod cases;

use cases::ConfigCopy;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A copy of a case's configuration without the removed options.
fn case_config(case: &str) -> ConfigCopy {
    ConfigCopy::new(&repo().join("tests/cases").join(case).join("config"))
}

fn compile_v6(case: &str, extra: &[&str], out: &Path) -> String {
    let copy = case_config(case);
    let cfg = copy.path();
    let status = cases::hermetic(&mut Command::new(env!("CARGO_BIN_EXE_shorewallng")))
        .arg("compile")
        .arg("--test")
        .arg("-6")
        .args(extra)
        .arg("-c")
        .arg(cfg)
        .arg(out)
        .output()
        .expect("run shorewallng");
    assert!(
        status.status.success(),
        "{case}: compile failed\n{}",
        String::from_utf8_lossy(&status.stderr)
    );
    std::fs::read_to_string(out).expect("read generated script")
}

/// Regression: overriding the share directory (or falling back to the source
/// tree's share/) must also move the IPv6 override directory `<share>/ipv6/`.
/// When it didn't, IPv6 picked up the IPv4 Ping macro and emitted
/// `--icmpv6-type 8` (IPv4 echo-request) instead of 128.
#[test]
fn ipv6_uses_ipv6_macros_with_share_dir_and_fallback() {
    let tmp = std::env::temp_dir().join(format!("shorewallng-cli-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let share = repo().join("share");
    let share = share.to_str().unwrap();
    for (name, extra) in [("share-dir", vec!["--share-dir", share]), ("fallback", vec![])] {
        let out = tmp.join(format!("v6-{name}.sh"));
        let script = compile_v6("v6-three-interfaces", &extra, &out);
        assert!(script.contains("--icmpv6-type 128"), "{name}: IPv6 Ping rules missing");
        assert!(!script.contains("--icmpv6-type 8 "), "{name}: IPv4 Ping macro used for IPv6");
        let ipv6_dir = format!("{share}/ipv6/");
        assert!(script.contains(&ipv6_dir), "{name}: CONFIG_PATH lacks {ipv6_dir}");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Export (`-e`, Shorewall-lite) is a dropped feature: the binary must refuse it
/// with a clear message and a non-zero exit status, and write no script.
#[test]
fn export_is_refused() {
    let tmp = std::env::temp_dir().join(format!("shorewallng-cli-e-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let copy = case_config("v4-two-interfaces");
    for flag in ["-e", "--export"] {
        let out = tmp.join("firewall");
        let o = cases::hermetic(&mut Command::new(env!("CARGO_BIN_EXE_shorewallng")))
            .args(["compile", "--test", flag, "-c"])
            .arg(copy.path())
            .arg(&out)
            .output()
            .expect("run shorewallng");
        assert!(!o.status.success(), "{flag}: should fail");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("not supported in shorewallng"), "{flag}: {err}");
        assert!(!out.exists(), "{flag}: a script was written");
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

fn ng(args: &[&str]) -> (i32, String, String) {
    let o = cases::hermetic(&mut Command::new(env!("CARGO_BIN_EXE_shorewallng"))).args(args).output().expect("run shorewallng");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// A scratch installation: `<tmp>/etc/shorewallng/shorewallng.conf` (copied
/// from a sample, without the removed options, and with the stand-in
/// logger first in its PATH, which the CLI and the generated script use)
/// and an rc file pointing CONFDIR and VARLIB into `<tmp>`.
fn scratch_install() -> (tempfile::TempDir, String) {
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc/shorewallng");
    std::fs::create_dir_all(&etc).unwrap();
    let conf = std::fs::read_to_string(repo().join("tests/cases/v4-two-interfaces/config/shorewallng.conf")).unwrap();
    let conf = cases::with_backend(&cases::drop_removed_options(&conf));
    let path = "\nPATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin\n";
    assert!(conf.contains(path));
    let conf = conf.replace(path, &format!("\nPATH={}:/sbin:/bin:/usr/sbin:/usr/bin\n", cases::stub_bin().display()));
    std::fs::write(etc.join("shorewallng.conf"), conf).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", tmp.path().display())).unwrap();
    let rc = format!("--rc={}", rc.display());
    (tmp, rc)
}

#[test]
fn usage_help_and_version() {
    // no command: a usage error; the usage text goes to standard error
    let (st, out, err) = ng(&[]);
    assert_eq!((st, out.as_str()), (2, ""));
    assert!(err.starts_with("Usage: shorewallng "), "{err}");
    // help (and --help, -h) print the same text to standard output
    let (st, help, err) = ng(&["help"]);
    assert_eq!((st, err.as_str()), (0, ""));
    assert!(help.contains("   ipcalc {"));
    assert_eq!(help, err_text_of(&[]));
    for a in ["--help", "-h"] {
        assert_eq!(ng(&[a]), (0, help.clone(), String::new()), "{a}");
    }
    // a usage error of compile or check: its section, to standard error
    let (st, out, err) = ng(&["compile", "--bogus"]);
    assert_eq!((st, out.as_str()), (2, ""));
    assert!(err.contains("compile and check:\n"), "{err}");
    // compile --help prints the compile/check section of the same text
    let (st, compile_help, _) = ng(&["compile", "--help"]);
    assert_eq!(st, 0);
    let section = compile_help.lines().take_while(|l| !l.is_empty()).map(|l| format!("{l}\n")).collect::<String>();
    assert!(section.starts_with("compile and check:\n") && help.ends_with(&section), "{compile_help}");
    assert_eq!(ng(&["check", "--help"]).1, compile_help);
    // --version, -V and version print the same bare version
    for a in [&["--version"][..], &["-V"], &["check", "-V"], &["-vvT", "version"]] {
        let (st, out, _) = ng(a);
        assert_eq!((st, out.as_str()), (0, concat!(env!("CARGO_PKG_VERSION"), "\n")), "{a:?}");
    }
}

/// Standard error of a run.
fn err_text_of(args: &[&str]) -> String {
    ng(args).2
}

/// One example of each exit status: 0 success, 1 failure, 2 usage error;
/// run and call pass on the status of the command or function.
#[test]
fn exit_statuses() {
    let (tmp, rc) = scratch_install();
    assert_eq!(ng(&[&rc, "version"]).0, 0);
    // a compile error
    let share = format!("--share-dir={}", repo().join("share").display());
    // compiled as committed: the default back end, nftables
    let caps = format!("--capabilities={}", cases::Case::load(&cases::cases_dir(), "v4-two-interfaces").nftables_capabilities_file().display());
    let broken = repo().join("tests/golden/extra/broken/config");
    let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, broken.to_str().unwrap()]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains("ERROR: ") && err.contains("rules:"), "{err}");
    // a directory that does not exist, before or after the command
    for a in [&["-c", "/nonexistent/shorewallng", "check"][..], &["check", "-c", "/nonexistent/shorewallng"], &["check", "/nonexistent/shorewallng"]] {
        let (st, _, err) = ng(a);
        assert_eq!(st, 1, "{a:?}: {err}");
        assert!(err.contains("does not exist"), "{a:?}: {err}");
    }
    // usage errors
    for a in [&["bogus"][..], &["-z"], &["check", "--bogus"], &["version", "extra"], &["ipcalc"]] {
        assert_eq!(ng(a).0, 2, "{a:?}");
    }
    // nothing guards a start any more: with STARTUP_ENABLED set (to any
    // value) start fails with the removed-option error, status 1. The
    // command needs root, so it runs as root in a user namespace (with no
    // network of its own), where it stops before it touches anything
    let conf = tmp.path().join("etc/shorewallng/shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}STARTUP_ENABLED=No\n")).unwrap();
    if !Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn is not usable here; start is not checked");
        return;
    }
    let as_root = |args: &[&str]| {
        let o = cases::hermetic(&mut Command::new("unshare")).args(["-rn"]).arg(env!("CARGO_BIN_EXE_shorewallng")).arg(&rc).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let (st, err) = as_root(&["start"]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains("the STARTUP_ENABLED option has been removed: ") && !err.contains("startup is disabled"), "{err}");
    std::fs::write(&conf, &text).unwrap();
    // run and call: the status of the command or function in
    // $VARDIR/firewall (here a stand-in for a compiled script), whatever it
    // is; 1 when there is no script
    for c in ["run", "call"] {
        let (st, err) = as_root(&[c, "true"]);
        assert_eq!(st, 1, "{c}: {err}");
        assert!(err.contains("firewall does not exist or is not executable"), "{c}: {err}");
    }
    let var = tmp.path().join("var/shorewallng");
    std::fs::create_dir_all(&var).unwrap();
    let fw = var.join("firewall");
    std::fs::write(&fw, "#!/bin/sh\nwhile [ $# -gt 0 ]; do case $1 in run|call) shift; break ;; esac; shift; done\nfunc() { return $1; }\n\"$@\"\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fw, std::fs::Permissions::from_mode(0o700)).unwrap();
    // root runs the script only from a VARDIR that group and others cannot
    // write (the umask may have made it group-writable)
    std::fs::set_permissions(&var, std::fs::Permissions::from_mode(0o775)).unwrap();
    let (st, err) = as_root(&["run", "true"]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains(&format!("VARDIR ({}) must be owned by root and not writable by group or others", var.display())), "{err}");
    std::fs::set_permissions(&var, std::fs::Permissions::from_mode(0o700)).unwrap();
    for st in [0, 1, 2, 3, 42] {
        let s = st.to_string();
        assert_eq!(as_root(&["run", "exit", &s]).0, st);
        assert_eq!(as_root(&["call", "func", &s]).0, st);
    }
}

/// The errors of start, restart and reload go to the system log (the
/// stand-in logger here) when standard error is neither a terminal nor
/// the journal: with standard error a pipe, they do; with it a terminal (a
/// pseudo-terminal) or the stream that JOURNAL_STREAM names, they do not.
/// The start fails at once (a removed option); it runs as root in a user
/// namespace with no network of its own, as in `exit_statuses`.
#[test]
fn start_errors_go_to_the_system_log_unless_stderr_is_kept() {
    use std::os::unix::fs::MetadataExt;
    use std::process::Stdio;
    let (tmp, rc) = scratch_install();
    let conf = tmp.path().join("etc/shorewallng/shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}FAST_STOP=No\n")).unwrap();
    if !Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn is not usable here; the system log is not checked");
        return;
    }
    let logged = tmp.path().join("logger");
    let run = |command: &str, stderr: Stdio, journal: Option<String>| -> String {
        let _ = std::fs::remove_file(&logged);
        let mut c = Command::new("unshare");
        cases::hermetic(&mut c).args(["-rn"]).arg(env!("CARGO_BIN_EXE_shorewallng")).args([rc.as_str(), command]).env(cases::STUB_LOGGER_FILE, &logged).stdout(Stdio::null()).stderr(stderr);
        if let Some(j) = journal {
            c.env("JOURNAL_STREAM", j);
        }
        assert_eq!(c.status().unwrap().code(), Some(1), "{command}");
        std::fs::read_to_string(&logged).unwrap_or_default()
    };
    let error = "-p daemon.err -t shorewallng ERROR: ";
    // a pipe
    for command in ["start", "restart", "reload"] {
        let log = run(command, Stdio::piped(), None);
        assert!(log.lines().any(|l| l.starts_with(error) && l.contains("the FAST_STOP option has been removed: ")), "{command}: {log}");
    }
    // check fails the same way but does not log
    assert!(!run("check", Stdio::piped(), None).contains("daemon.err"));
    // a file that is not the journal, and the same file named by
    // JOURNAL_STREAM
    let file = tmp.path().join("stderr");
    let out = std::fs::File::create(&file).unwrap();
    let m = out.metadata().unwrap();
    let log = run("start", out.try_clone().unwrap().into(), Some(format!("{}:{}", m.dev(), m.ino() + 1)));
    assert!(log.contains(error), "{log}");
    let log = run("start", out.into(), Some(format!("{}:{}", m.dev(), m.ino())));
    assert!(!log.contains("daemon.err"), "{log}");
    assert!(std::fs::read_to_string(&file).unwrap().contains("the FAST_STOP option has been removed: "));
    // a terminal
    match pty_slave() {
        Some((_master, slave)) => {
            let log = run("start", slave.into(), None);
            assert!(!log.contains("daemon.err"), "{log}");
        }
        None => eprintln!("no pseudo-terminal here; the terminal case is left to the unit tests"),
    }
}

/// A pseudo-terminal: the master (kept open while the slave is used) and
/// the slave.
fn pty_slave() -> Option<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;
    // SAFETY: plain libc calls on a descriptor this function owns;
    // ptsname's buffer is copied before any other call
    unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if fd < 0 {
            return None;
        }
        let master = std::fs::File::from_raw_fd(fd);
        if libc::grantpt(fd) != 0 || libc::unlockpt(fd) != 0 {
            return None;
        }
        let name = libc::ptsname(fd);
        if name.is_null() {
            return None;
        }
        let name = std::ffi::CStr::from_ptr(name).to_str().ok()?.to_string();
        let slave = std::os::unix::fs::OpenOptionsExt::custom_flags(std::fs::OpenOptions::new().read(true).write(true), libc::O_NOCTTY).open(name).ok()?;
        Some((master, slave))
    }
}

/// The SysV init script: an unknown command or none is a usage error
/// (status 2); the others exit with the status of the CLI. Run from a copy
/// that uses a stand-in for the CLI and not the LSB functions (which may
/// hand the command to the init system).
#[test]
fn init_script_statuses() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let cli = tmp.path().join("shorewallng");
    std::fs::write(&cli, "#!/bin/sh\necho \"$*\"\n[ -z \"$WAN_HAS_IP\" ] || echo \"WAN_HAS_IP=$WAN_HAS_IP\"\nexit 3\n").unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
    let text = std::fs::read_to_string(repo().join("pkg/init.sh")).unwrap();
    assert!(text.contains("SBINDIR=/usr/sbin\n") && text.contains("SYSCONFDIR=/etc/default\n") && text.contains("/lib/lsb/init-functions"));
    let text = text
        .replace("SBINDIR=/usr/sbin\n", &format!("SBINDIR={}\n", tmp.path().display()))
        .replace("SYSCONFDIR=/etc/default\n", &format!("SYSCONFDIR={}/default\n", tmp.path().display()))
        .replace("/lib/lsb/init-functions", "/nonexistent/init-functions");
    let script = tmp.path().join("init");
    std::fs::write(&script, text).unwrap();
    let run = |args: &[&str]| {
        let o = cases::hermetic(&mut Command::new("sh")).arg(&script).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    for a in [&[][..], &["bogus"], &["help"]] {
        let (st, out, err) = run(a);
        assert_eq!((st, out.as_str()), (2, ""), "{a:?}");
        assert!(err.starts_with("Usage: "), "{a:?}: {err}");
    }
    let (st, out, _) = run(&["status"]);
    assert_eq!((st, out.as_str()), (3, "--verbosity=0 status\n"));
    // the variables of the defaults file reach the CLI
    std::fs::create_dir_all(tmp.path().join("default")).unwrap();
    std::fs::write(tmp.path().join("default/shorewallng"), "OPTIONS=\"--verbosity=1\"\nWAN_HAS_IP=1\n").unwrap();
    let (st, out, _) = run(&["status"]);
    assert_eq!((st, out.as_str()), (3, "--verbosity=1 status\nWAN_HAS_IP=1\n"));
}

/// A configuration that still sets a removed option: check and compile
/// fail with the message (one run per option); stop, which does not
/// compile, shows it as a warning and goes on.
#[test]
fn removed_options_fail_check_and_warn_in_stop() {
    use shorewallng::config::conf::REMOVED_OPTIONS;
    use shorewallng::family::Family;
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().to_str().unwrap();
    let conf = copy.path().join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let lines = text.lines().count();
    let share = format!("--share-dir={}", repo().join("share").display());
    let caps = format!("--capabilities={}", repo().join("tests/fixtures/capabilities/ipv4.capabilities").display());
    let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
    assert_eq!(st, 0, "{err}");
    for r in REMOVED_OPTIONS {
        std::fs::write(&conf, format!("{text}{}=x\n", r.name)).unwrap();
        let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
        assert_eq!(st, 1, "{}: {err}", r.name);
        let expect = format!("ERROR: {}:{}: {}", conf.display(), lines + 1, r.message(Family::Ipv4));
        assert!(err.contains(&expect), "{}: {err}", r.name);
    }
    // compile, with the last of them still set
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fw");
    let (st, _, err) = ng(&["compile", "-q", "--test", &share, &caps, cfg, out.to_str().unwrap()]);
    assert_eq!(st, 1, "{err}");
    let last = REMOVED_OPTIONS.last().unwrap().name;
    assert!(err.contains(&format!("the {last} option has been removed: ")), "{err}");
    assert!(!out.exists());
    // stop
    let (tmp, rc) = scratch_install();
    let conf = tmp.path().join("etc/shorewallng/shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}PAGER=less\nPERL=/usr/bin/perl\n")).unwrap();
    if !Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn is not usable here; stop is not checked");
        return;
    }
    let o = cases::hermetic(&mut Command::new("unshare")).args(["-rn"]).arg(env!("CARGO_BIN_EXE_shorewallng")).args([rc.as_str(), "stop"]).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    let warning = |n: usize, name: &str| format!("   WARNING: {}:{}: the {} option has been removed: ", conf.display(), n, name);
    assert!(err.contains(&warning(lines + 1, "PAGER")) && err.contains(&warning(lines + 2, "PERL")), "{err}");
    // stop goes on: the firewall was never started here
    assert!(err.contains("has never been started"), "{err}");
}

/// A name in shorewallng.conf that is not an option: check fails with a
/// hint (a likely typo) or with the advice where user variables go; stop
/// and clear, which do not compile, show the message as a warning and go
/// on.
#[test]
fn unknown_names_fail_check_and_warn_in_stop_and_clear() {
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().to_str().unwrap();
    let conf = copy.path().join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let lines = text.lines().count();
    let share = format!("--share-dir={}", repo().join("share").display());
    let caps = format!("--capabilities={}", repo().join("tests/fixtures/capabilities/ipv4.capabilities").display());
    for (name, message) in [
        ("BLACKLIST_DISPOSITON", "Unknown configuration option (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?"),
        ("MYFEATURE", "Unknown configuration option (MYFEATURE); to define your own variable, put it in params or the environment"),
    ] {
        std::fs::write(&conf, format!("{text}{name}=DROP\n")).unwrap();
        let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
        assert_eq!(st, 1, "{name}: {err}");
        assert!(err.contains(&format!("ERROR: {}:{}: {message}", conf.display(), lines + 1)), "{name}: {err}");
    }
    let (tmp, rc) = scratch_install();
    let conf = tmp.path().join("etc/shorewallng/shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}BLACKLIST_DISPOSITON=DROP\n")).unwrap();
    if !Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn is not usable here; stop and clear are not checked");
        return;
    }
    let warning = format!("   WARNING: {}:{}: Unknown configuration option (BLACKLIST_DISPOSITON); did you mean BLACKLIST_DISPOSITION?", conf.display(), text.lines().count() + 1);
    for command in ["stop", "clear"] {
        let o = cases::hermetic(&mut Command::new("unshare")).args(["-rn"]).arg(env!("CARGO_BIN_EXE_shorewallng")).args([rc.as_str(), command]).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains(&warning), "{command}: {err}");
        // the command goes on: the firewall was never started here
        assert!(!err.contains(&format!("ERROR: {}", conf.display())), "{command}: {err}");
        assert!(err.contains("has never been started"), "{command}: {err}");
    }
}

#[test]
fn dropped_and_unimplemented_commands() {
    for c in ["remote-start", "remote-reload", "remote-restart", "remote-getrc", "remote-getcaps"] {
        let (st, _, err) = ng(&[c, "host"]);
        assert_eq!(st, 2, "{c}");
        assert!(err.contains("not supported in shorewallng; run shorewallng on the target system"), "{c}: {err}");
    }
    for a in [&["-e", "show", "vardir"][..], &["-qe", "check"], &["export"]] {
        let (st, _, err) = ng(a);
        assert_eq!(st, 2, "{a:?}");
        assert!(err.contains("not supported in shorewallng"), "{a:?}: {err}");
    }
    // the dynamic commands need root (outside a namespace): a failure
    let (st, _, err) = ng(&["drop", "1.2.3.4"]);
    assert_eq!(st, 1);
    assert!(err.contains("may only be run by root"), "{err}");
    // the reporting commands need root (outside a namespace)
    let (st, _, err) = ng(&["dump"]);
    assert_eq!(st, 1);
    assert!(err.contains("may only be run by root"), "{err}");
    let (st, _, err) = ng(&["bogus"]);
    assert_eq!(st, 2);
    assert!(err.contains("Invalid command: bogus"), "{err}");
    // -d and --directory are gone: -c names the configuration directory
    for a in [&["-d", "/x", "show", "vardir"][..], &["-d", "/x", "check"], &["check", "-d", "/x"], &["--directory=/x", "check"], &["compile", "--directory", "/x"]] {
        let (st, _, err) = ng(a);
        assert_eq!(st, 2, "{a:?}");
        assert!(err.contains("invalid option") && err.contains("use -c <directory>"), "{a:?}: {err}");
    }
    // a compile/check option before another command
    let (st, _, err) = ng(&["--test", "show", "vardir"]);
    assert_eq!(st, 2);
    assert!(err.contains("--test is only valid with compile and check"), "{err}");
    // an unknown option is an invalid option, before any command too
    for a in [&["-z"][..], &["-qz", "version"], &["--bogus"]] {
        let (st, _, err) = ng(a);
        assert_eq!(st, 2, "{a:?}");
        assert!(err.contains("invalid option '-") && !err.contains("only valid"), "{a:?}: {err}");
    }
}

/// The command-line forms that were replaced: each is a usage error that
/// names the new form.
#[test]
fn replaced_forms() {
    let (_tmp, rc) = scratch_install();
    for (a, hint) in [
        (&["-v0", "version"][..], "--verbosity=N"),
        (&["-v-1", "version"], "--verbosity=N"),
        (&["-qV2", "version"], "--verbosity=N"),
        (&["-qV", "version"], "-V means --version"),
        (&["nolock", "version"], "use --nolock or -N"),
        (&["co"], "use compile"),
        (&["ck"], "use check"),
        (&["-", "version"], "use --"),
        (&["-q-", "version"], "use -- on its own"),
        (&["version", "-"], "use --"),
    ] {
        let mut args = vec![rc.as_str()];
        args.extend(a);
        let (st, _, err) = ng(&args);
        assert_eq!(st, 2, "{a:?}: {err}");
        assert!(err.contains(hint), "{a:?}: {err}");
    }
    // the new forms
    for a in [&["--verbosity=0", "version"][..], &["--verbosity", "-1", "version"], &["--nolock", "version"], &["-qv", "version"], &["--", "version"], &["version", "--"]] {
        let mut args = vec![rc.as_str()];
        args.extend(a);
        let (st, out, err) = ng(&args);
        assert_eq!((st, out.trim()), (0, env!("CARGO_PKG_VERSION")), "{a:?}: {err}");
    }
}

/// `compile` and `check` run `sh -n` on the generated script: a syntax
/// error in a user exit fails them (status 1) with the script line and the
/// file, and compile writes no script.
#[test]
fn shell_syntax_errors_fail_compile_and_check() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("config");
    cases::copy_config(&repo().join("tests/cases/v4-two-interfaces/config"), &cfg);
    let cfg_s = cfg.to_str().unwrap();
    let out = tmp.path().join("fw");
    let out_s = out.to_str().unwrap();
    let (st, _, err) = ng(&["compile", "--test", cfg_s, out_s]);
    assert_eq!(st, 0, "{err}");
    std::fs::remove_file(&out).unwrap();
    let file = |n: &str| cfg.join(n).display().to_string();
    // (user exit, its text, what the error names)
    let cases = [
        ("init", "echo one\necho two &;\n".to_string(), format!("{}:2: the generated script fails `/bin/sh -n` at line ", file("init"))),
        ("started", "if true; then\n    echo x\n".to_string(), format!("(after the end of {})", file("started"))),
        // found at the end of the script; traced by checking each copied file alone
        ("stop", "echo \"unterminated\n".to_string(), format!("(in the lines copied from {})", file("stop"))),
        ("stopped", "echo ok\nfi\necho ok\n".to_string(), format!("{}:2: the generated script fails `/bin/sh -n` at line ", file("stopped"))),
    ];
    for (exit, text, expect) in &cases {
        std::fs::write(cfg.join(exit), text).unwrap();
        for args in [&["compile", "--test", cfg_s, out_s][..], &["check", "--test", cfg_s]] {
            let (st, _, err) = ng(args);
            assert_eq!(st, 1, "{exit} {args:?}: {err}");
            assert!(err.contains("ERROR: ") && err.contains(expect.as_str()), "{exit} {args:?}: {err}");
            assert!(!out.exists(), "{exit}: a script was written");
        }
        std::fs::remove_file(cfg.join(exit)).unwrap();
    }
}

/// A physical interface name outside the allowed set fails compile and
/// check with status 1 and an error at its line of the interfaces file.
/// IGNOREUNKNOWNVARIABLES defaults to No: without the line, an undefined
/// variable in a rule is an error at its line; with Yes it expands to
/// nothing.
#[test]
fn undefined_variables_are_errors_by_default() {
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().to_str().unwrap();
    let conf = copy.path().join("shorewallng.conf");
    let text: String = std::fs::read_to_string(&conf).unwrap().lines().filter(|l| !l.starts_with("IGNOREUNKNOWNVARIABLES=")).map(|l| format!("{l}\n")).collect();
    std::fs::write(&conf, &text).unwrap();
    let rules = copy.path().join("rules");
    let rules_text = std::fs::read_to_string(&rules).unwrap();
    std::fs::write(&rules, format!("{rules_text}ACCEPT\tnet\t$FW\ttcp\t$WPORT\n")).unwrap();
    let line = rules_text.lines().count() + 1;
    let share = format!("--share-dir={}", repo().join("share").display());
    let caps = format!("--capabilities={}", repo().join("tests/fixtures/capabilities/ipv4.capabilities").display());
    let expect = format!("ERROR: {}:{}: undefined shell variable ($WPORT)", rules.display(), line);
    for setting in ["", "IGNOREUNKNOWNVARIABLES=No\n"] {
        std::fs::write(&conf, format!("{text}{setting}")).unwrap();
        let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
        assert_eq!(st, 1, "{setting:?}: {err}");
        assert!(err.contains(&expect), "{setting:?}: {err}");
    }
    std::fs::write(&conf, format!("{text}IGNOREUNKNOWNVARIABLES=Yes\n")).unwrap();
    let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
    assert_eq!(st, 0, "{err}");
}

/// A value in shorewallng.conf that is neither bare nor wholly quoted is an
/// error at its line; the same value wholly quoted is accepted.
#[test]
fn partly_quoted_conf_values_are_errors() {
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().to_str().unwrap();
    let conf = copy.path().join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let line = text.lines().count() + 1;
    let share = format!("--share-dir={}", repo().join("share").display());
    let caps = format!("--capabilities={}", repo().join("tests/fixtures/capabilities/ipv4.capabilities").display());
    std::fs::write(&conf, format!("{text}RESTOREFILE=say\"hi\"\n")).unwrap();
    let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
    assert_eq!(st, 1, "{err}");
    let expect = format!("ERROR: {}:{}: invalid value for RESTOREFILE (say\"hi\"): write RESTOREFILE=value (no spaces or quotes), RESTOREFILE=\"value\" or RESTOREFILE='value'", conf.display(), line);
    assert!(err.contains(&expect), "{err}");
    std::fs::write(&conf, format!("{text}RESTOREFILE='say \"hi\"'\n")).unwrap();
    let (st, _, err) = ng(&["check", "-q", "--test", &share, &caps, cfg]);
    assert_eq!(st, 0, "{err}");
}

#[test]
fn invalid_interface_names_fail_compile_and_check() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fw");
    let out_s = out.to_str().unwrap();
    // a copy (BACKEND=iptables), with a capabilities file: nothing is
    // probed
    let cfg = tmp.path().join("config");
    cases::copy_config(&repo().join("tests/golden/extra/ifname/config"), &cfg);
    std::fs::copy(repo().join("tests/fixtures/capabilities/ipv4.capabilities"), cfg.join("capabilities")).unwrap();
    let cfg_s = cfg.to_str().unwrap();
    let expect = format!("ERROR: {}:18: Invalid physical interface name (eth$id)", cfg.join("interfaces").display());
    for args in [&["compile", "--test", cfg_s, out_s][..], &["check", "--test", cfg_s]] {
        let (st, _, err) = ng(args);
        assert_eq!(st, 1, "{args:?}: {err}");
        assert!(err.contains(&expect), "{args:?}: {err}");
        assert!(!out.exists(), "a script was written");
    }
}

/// compile replaces its own earlier script, but refuses (status 1) to
/// overwrite an executable that is not a compiled script, and leaves it
/// alone.
#[test]
fn compile_overwrites_only_compiled_scripts() {
    use std::os::unix::fs::PermissionsExt;
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().to_str().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fw");
    let out_s = out.to_str().unwrap();
    for _ in 0..2 {
        let (st, _, err) = ng(&["compile", "--test", cfg, out_s]);
        assert_eq!(st, 0, "{err}");
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);
    }
    let tool = "#!/bin/sh\necho important\n";
    std::fs::write(&out, tool).unwrap();
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (st, _, err) = ng(&["compile", "--test", cfg, out_s]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains(&format!("ERROR: {out_s} exists and is not a compiled script")), "{err}");
    assert_eq!(std::fs::read_to_string(&out).unwrap(), tool);
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o755);
    let names: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, ["fw"], "a temporary file was left behind");
}

#[test]
fn compile_and_check_under_the_dispatcher() {
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().to_str().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fw");
    let out = out.to_str().unwrap();
    // global flags before the command, positional directory
    let (st, _, err) = ng(&["-q", "-4", "compile", "--test", cfg, out]);
    assert_eq!(st, 0, "{err}");
    assert!(std::fs::read_to_string(out).unwrap().contains("setup_netfilter"));
    // check -r is the preview
    let (st, preview, err) = ng(&["check", "-r", "--test", "-c", cfg]);
    assert_eq!(st, 0, "{err}");
    assert!(preview.contains("*filter"), "{preview}");
    let (st, preview2, _) = ng(&["-c", cfg, "check", "--preview", "--test"]);
    assert_eq!(st, 0);
    assert_eq!(preview, preview2);
    let (st, preview3, _) = ng(&["--verbosity=-1", "check", "-r", "--test", &format!("-c{cfg}")]);
    assert_eq!(st, 0);
    assert_eq!(preview, preview3);
    // check DIR
    let (st, _, err) = ng(&["check", "--test", cfg]);
    assert_eq!(st, 0, "{err}");
    let (st, _, err) = ng(&["compile", "-r", "--test", "-c", cfg, out]);
    assert_eq!(st, 2, "{err}");
    // the options that did nothing are usage errors, before or after the command
    for a in [&["compile", "-t"][..], &["compile", "--timestamp"], &["check", "-l", "x"], &["-l", "x", "check"], &["check", "--log=x"], &["--log=x", "check"], &["compile", "--log-verbosity=2"]] {
        let mut args = a.to_vec();
        args.extend(["--test", "-c", cfg]);
        let (st, _, err) = ng(&args);
        assert_eq!(st, 2, "{a:?}: {err}");
    }
    // the global options that have no effect with compile and check
    for o in ["-t", "-x", "-n", "-f", "-p", "-T", "-D", "-N", "--nolock"] {
        for c in ["compile", "check"] {
            let (st, _, err) = ng(&[o, c, "--test", "-c", cfg]);
            assert_eq!(st, 2, "{o} {c}: {err}");
            assert!(err.contains(&format!("the global {o} option is not valid with compile or check")), "{o} {c}: {err}");
        }
    }
    // without an output file, compile writes $VARDIR/firewall (as the shell CLI)
    let (tmp2, rc) = scratch_install();
    let share = format!("--share-dir={}", repo().join("share").display());
    std::fs::create_dir_all(tmp2.path().join("var/shorewallng")).unwrap();
    let (st, _, err) = ng(&[&rc, &share, "-c", cfg, "compile", "--test"]);
    assert_eq!(st, 0, "{err}");
    assert!(std::fs::read_to_string(tmp2.path().join("var/shorewallng/firewall")).unwrap().contains("setup_netfilter"));
    // ... the vardir file's VARDIR included
    let t = tmp2.path().display().to_string();
    std::fs::create_dir_all(tmp2.path().join("state/shorewallng")).unwrap();
    std::fs::write(tmp2.path().join("etc/shorewallng/vardir"), format!("VARDIR={t}/state/shorewallng\n")).unwrap();
    let (st, _, err) = ng(&[&rc, &share, "compile", "--test", "-c", cfg]);
    assert_eq!(st, 0, "{err}");
    assert!(tmp2.path().join("state/shorewallng/firewall").is_file());
}

#[test]
fn lifecycle_commands_need_root() {
    if unsafe_euid_is_root() {
        return;
    }
    let (_tmp, rc) = scratch_install();
    for c in ["start", "stop", "clear", "reset", "restart", "reload", "restore", "save", "forget", "savesets", "enable", "disable", "reenable", "status", "safe-start", "safe-restart", "safe-reload"] {
        let (st, _, err) = ng(&[&rc, c]);
        assert_eq!(st, 1, "{c}: {err}");
        assert!(err.contains(&format!("The '{c}' command may only be run by root")), "{c}: {err}");
    }
    // usage errors come before the root check
    for (a, msg) in [
        (&["run"][..], "ERROR: Missing function name"),
        (&["stop", "now"], "ERROR: Too many arguments: now"),
        (&["try"], "ERROR: Missing argument"),
        (&["restart", "-z"], "ERROR: The restart command does not accept this option: -z"),
        (&["safe-start", "-t", "10"], "ERROR: The timeout value must be numeric, optionally followed by a suffix (s, m or h)"),
        (&["save", "a/b"], "ERROR: <restore file> must specify a simple file name: a/b"),
        (&["-f", "start", "/tmp"], "ERROR: Directory may not be specified with the -f option"),
    ] {
        let mut args = vec![rc.as_str()];
        args.extend(a);
        let (st, _, err) = ng(&args);
        assert_eq!((st, err.trim()), (2, msg), "{a:?}");
    }
    let (st, _, err) = ng(&[&rc, "try", "/tmp"]);
    assert_eq!(st, 1);
    assert!(err.contains("may only be run by root"), "{err}");
}

fn unsafe_euid_is_root() -> bool {
    Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false)
}

#[test]
fn pure_commands() {
    let (st, out, _) = ng(&["ipcalc", "192.168.1.77/24"]);
    assert_eq!(st, 0);
    assert_eq!(out, "   CIDR=192.168.1.77/24\n   NETMASK=255.255.255.0\n   NETWORK=192.168.1.0\n   BROADCAST=192.168.1.255\n");
    let (st, _, err) = ng(&["-6", "iprange", "10.0.0.0-10.0.0.3"]);
    assert_eq!(st, 2);
    assert!(err.contains("does not support the iprange command"), "{err}");
}

#[test]
fn show_vardir_rc_and_config() {
    let (tmp, rc) = scratch_install();
    let t = tmp.path().display().to_string();
    let (st, out, err) = ng(&[&rc, "show", "vardir"]);
    assert_eq!(st, 0, "{err}");
    assert_eq!(out, format!("{t}/var/shorewallng\n"));
    // the vardir file in the configuration directory
    std::fs::write(tmp.path().join("etc/shorewallng/vardir"), format!("VARDIR={t}/state/shorewallng\n")).unwrap();
    let rc2 = tmp.path().join("rc2");
    std::fs::write(&rc2, format!("CONFDIR={t}/etc\n")).unwrap();
    let (st, out, err) = ng(&[&format!("--rc={}", rc2.display()), "list", "vardir"]);
    assert_eq!(st, 0, "{err}");
    assert_eq!(out, format!("{t}/state/shorewallng\n"));
    // ... and over VARLIB in --rc (the shell sources it after shorewallrc)
    let (st, out, err) = ng(&[&rc, "show", "vardir"]);
    assert_eq!(st, 0, "{err}");
    assert_eq!(out, format!("{t}/state/shorewallng\n"));
    std::fs::remove_file(tmp.path().join("etc/shorewallng/vardir")).unwrap();
    // show rc shows the --rc file
    let (st, out, _) = ng(&[&rc, "ls", "rc"]);
    assert_eq!(st, 0);
    assert!(out.contains(&format!("VARLIB={t}/var")));
    // show config
    let (st, out, _) = ng(&[&rc, "show", "config"]);
    assert_eq!(st, 0);
    assert!(out.contains(&format!("Default CONFIG_PATH is {t}/etc/shorewallng:")), "{out}");
    let (st, out, _) = ng(&[&rc, "show", "-f", "config"]);
    assert_eq!(st, 0);
    assert!(out.contains(&format!("VARDIR={t}/var/shorewallng\n")), "{out}");
    // show needs the configuration file
    std::fs::remove_file(tmp.path().join("etc/shorewallng/shorewallng.conf")).unwrap();
    let (st, _, err) = ng(&[&rc, "show", "vardir"]);
    assert_eq!(st, 1);
    assert!(err.contains("does not exist"), "{err}");
    // the kernel-state forms need root; the file-based ones do not
    let copy = case_config("v4-two-interfaces");
    let cfg = copy.path().display().to_string();
    let (st, _, err) = ng(&[&rc, "-c", &cfg, "show", "zones"]);
    assert_eq!(st, 1);
    assert!(err.contains("may only be run by root"), "{err}");
    let (st, _, err) = ng(&[&rc, "-c", &cfg, "show", "zones", "extra"]);
    assert_eq!((st, err.trim()), (2, "ERROR: Too many arguments: extra"));
    let share = format!("--share-dir={}", repo().join("share").display());
    let (st, out, err) = ng(&[&rc, &share, "-c", &cfg, "show", "macro", "FTP"]);
    assert_eq!(st, 0, "{err}");
    assert!(out.contains("Macro FTP at ") && out.contains("FTP"), "{out}");
    let (st, out, err) = ng(&[&rc, &share, "-c", &cfg, "show", "actions"]);
    assert_eq!(st, 0, "{err}");
    assert!(out.contains("Established") && !out.contains("?if __IPV4"), "{out}");
}

/// BACKEND=nftables ignores IPSET (set here to a program that does not
/// exist): every command that reads shorewallng.conf warns once, at the
/// setting, and does not use it; a compile of a configuration with a rule
/// that the nftables writer does not support (v4-snat: a SWITCH column)
/// reads the configuration and then fails with the writer's error, and no
/// script is written. With the default back end there is no such warning.
#[test]
fn nftables_back_end_warns_once_per_command() {
    use shorewallng::backend::NFTABLES_IGNORES;
    // the writer's error for a rule it does not support (after the
    // configuration line)
    let refused = "The nftables back end (BACKEND=nftables) does not support ";
    let share = format!("--share-dir={}", repo().join("share").display());
    let case = cases::Case::load(&cases::cases_dir(), "v4-snat");
    let caps = format!("--capabilities={}", case.capabilities_file().display());
    // compile and check, which need no root
    let copy = case_config("v4-snat");
    let cfg = copy.path().to_str().unwrap();
    let conf = copy.path().join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fw");
    let out_s = out.to_str().unwrap();
    let runs = |caps: &str| -> Vec<Vec<String>> {
        [&["check", "--test", &share, caps, cfg][..], &["check", "-r", "--test", &share, caps, cfg], &["compile", "--test", &share, caps, cfg, out_s]].iter().map(|a| a.iter().map(|s| s.to_string()).collect()).collect()
    };
    for args in runs(&caps) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let args = &args[..];
        let (st, _, err) = ng(args);
        assert_eq!(st, 0, "{args:?}: {err}");
        assert!(!err.contains("BACKEND"), "{args:?}: {err}");
    }
    let _ = std::fs::remove_file(&out);
    copy.set_backend("nftables");
    std::fs::write(&conf, format!("{}IPSET=/nonexistent/ipset\n", std::fs::read_to_string(&conf).unwrap())).unwrap();
    // BACKEND=nftables in place of the copy's BACKEND=iptables (the last
    // line), IPSET after it
    let warning = format!("   WARNING: {}:{}: IPSET {}\n", conf.display(), text.lines().count() + 1, NFTABLES_IGNORES);
    // the nftables back end needs a capabilities file with the nftables
    // capabilities
    let nft_caps_file = case.nftables_capabilities_file();
    let nft_caps = format!("--capabilities={}", nft_caps_file.display());
    for args in runs(&nft_caps) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let args = &args[..];
        let (st, _, err) = ng(args);
        assert_eq!(st, 1, "{args:?}: {err}");
        assert_eq!(err.matches(&warning).count(), 1, "{args:?}: {err}");
        assert!(err.contains(refused), "{args:?}: {err}");
        assert!(!out.exists(), "{args:?}: a script was written");
    }
    std::fs::write(&conf, format!("{text}BACKEND=Nftables\n")).unwrap();
    let (st, _, err) = ng(&["check", "--test", &share, &nft_caps, cfg]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains("   ERROR: invalid value for BACKEND (Nftables): use iptables or nftables"), "{err}");

    // the other commands need root: they run as root in a user namespace
    // with no network of its own. The installed configuration is the
    // case's, with its capabilities file, so start compiles without
    // probing and stops at the nftables writer.
    let (tmp, rc) = scratch_install();
    let etc = tmp.path().join("etc/shorewallng");
    for e in std::fs::read_dir(copy.path()).unwrap() {
        let e = e.unwrap();
        if e.file_name() != "shorewallng.conf" && e.path().is_file() {
            std::fs::copy(e.path(), etc.join(e.file_name())).unwrap();
        }
    }
    std::fs::copy(&nft_caps_file, etc.join("capabilities")).unwrap();
    let conf = etc.join("shorewallng.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(&conf, format!("{text}BACKEND=nftables\nIPSET=/nonexistent/ipset\n")).unwrap();
    let warning = format!("   WARNING: {}:{}: IPSET {}\n", conf.display(), text.lines().count() + 2, NFTABLES_IGNORES);
    if !Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn is not usable here; the commands that need root are not checked");
        return;
    }
    let as_root = |args: &[&str]| {
        let o = cases::hermetic(&mut Command::new("unshare")).args(["-rn"]).arg(env!("CARGO_BIN_EXE_shorewallng")).arg(&rc).arg(&share).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    for command in ["start", "restart", "reload"] {
        let (st, err) = as_root(&[command]);
        assert_eq!(st, 1, "{command}: {err}");
        assert_eq!(err.matches(&warning).count(), 1, "{command}: {err}");
        assert!(err.contains(refused), "{command}: {err}");
        assert!(!tmp.path().join("var/shorewallng/firewall").exists(), "{command}: a script was written");
    }
    for command in ["status", "clear", "stop"] {
        let (_, err) = as_root(&[command]);
        assert_eq!(err.matches(&warning).count(), 1, "{command}: {err}");
    }
    std::fs::write(&conf, format!("{text}BACKEND=nft\n")).unwrap();
    let (st, err) = as_root(&["status"]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains("ERROR: Invalid BACKEND setting (nft): use iptables or nftables"), "{err}");

    // a configuration that the nftables writer writes completely: start,
    // restart and reload (each in a namespace of its own, so restart and
    // reload start it too) compile it and start the firewall, and the
    // script is installed as $VARDIR/firewall; tests/kernel.rs follows the
    // whole lifecycle
    let minimal = cases::Case::load(&repo().join("tests/golden/extra"), "nft-minimal");
    for e in std::fs::read_dir(&etc).unwrap() {
        let e = e.unwrap();
        if e.file_name() != "shorewallng.conf" {
            std::fs::remove_file(e.path()).unwrap();
        }
    }
    for e in std::fs::read_dir(minimal.config_dir()).unwrap() {
        let e = e.unwrap();
        if e.file_name() != "shorewallng.conf" {
            std::fs::copy(e.path(), etc.join(e.file_name())).unwrap();
        }
    }
    std::fs::copy(minimal.nftables_capabilities_file(), etc.join("capabilities")).unwrap();
    let minimal_conf = std::fs::read_to_string(minimal.config_dir().join("shorewallng.conf")).unwrap();
    let path = text.lines().find(|l| l.starts_with("PATH=")).unwrap();
    std::fs::write(&conf, format!("{minimal_conf}{path}\nBACKEND=nftables\nIPSET=/nonexistent/ipset\n")).unwrap();
    let minimal_warning = format!("   WARNING: {}:{}: IPSET {}\n", conf.display(), minimal_conf.lines().count() + 3, NFTABLES_IGNORES);
    for command in ["start", "restart", "reload"] {
        let _ = std::fs::remove_file(tmp.path().join("var/shorewallng/firewall"));
        let (st, err) = as_root(&[command]);
        assert_eq!(st, 0, "{command}: {err}");
        assert!(!err.contains("ERROR"), "{command}: {err}");
        assert_eq!(err.matches(&minimal_warning).count(), 1, "{command}: {err}");
        assert!(tmp.path().join("var/shorewallng/firewall").is_file(), "{command}: no script was installed");
    }
}

/// As root (in a user namespace, where the caller's files are root's):
/// `compile` makes a missing VARDIR with mode 0700; a VARDIR that is not
/// root's (here /tmp, which the namespace shows as nobody's) is refused
/// before anything runs; `check` warns about a configuration directory, or
/// a file in it, that others can write (not one that only group can write,
/// nor one of another owner), and says nothing as another user.
#[test]
fn directories_that_root_runs_from_are_checked() {
    use std::os::unix::fs::PermissionsExt;
    if !Command::new("unshare").args(["-rn", "true"]).status().is_ok_and(|s| s.success()) {
        eprintln!("unshare -rn is not usable here; skipping");
        return;
    }
    let (tmp, rc) = scratch_install();
    let as_root = |args: &[&str]| {
        let o = cases::hermetic(&mut Command::new("unshare")).args(["-rn"]).arg(env!("CARGO_BIN_EXE_shorewallng")).arg(&rc).args(args).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let share = format!("--share-dir={}", repo().join("share").display());
    let caps = format!("--capabilities={}", cases::Case::load(&cases::cases_dir(), "v4-two-interfaces").nftables_capabilities_file().display());
    let cfg = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    let sample = repo().join("share/Samples/ipv4/two-interfaces");
    for e in std::fs::read_dir(&sample).unwrap() {
        let e = e.unwrap();
        std::fs::copy(e.path(), cfg.join(e.file_name())).unwrap();
        std::fs::set_permissions(cfg.join(e.file_name()), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cfg_s = cfg.display().to_string();
    let warning = |p: &std::path::Path| format!("WARNING: {0} is writable by others; root runs the configuration's params file and user exits (chmod o-w {0})", p.display());

    // compile to $VARDIR/firewall: VARDIR is made with mode 0700
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o700)).unwrap();
    let var = tmp.path().join("var/shorewallng");
    let (st, err) = as_root(&["compile", "-q", "--test", &share, &caps, "-c", &cfg_s]);
    assert_eq!(st, 0, "{err}");
    assert!(!err.contains("WARNING"), "{err}");
    assert_eq!(std::fs::metadata(&var).unwrap().permissions().mode() & 0o777, 0o700);

    // readable by everyone and writable by group, and a file of another
    // owner (a link to /etc/passwd, nobody's in the namespace): no warning
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o775)).unwrap();
    std::fs::set_permissions(cfg.join("params"), std::fs::Permissions::from_mode(0o664)).unwrap();
    std::fs::set_permissions(cfg.join("rules"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", cfg.join("passwd")).unwrap();
    let (st, err) = as_root(&["check", "-q", "--test", &share, &caps, &cfg_s]);
    assert_eq!(st, 0, "{err}");
    assert!(!err.contains("WARNING"), "{err}");
    std::fs::remove_file(cfg.join("passwd")).unwrap();

    // a configuration directory and a file that others can write: warnings
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(cfg.join("params"), std::fs::Permissions::from_mode(0o666)).unwrap();
    let (st, err) = as_root(&["check", "-q", "--test", &share, &caps, &cfg_s]);
    assert_eq!(st, 0, "{err}");
    assert!(err.contains(&warning(&cfg)) && err.contains(&warning(&cfg.join("params"))) && !err.contains(&warning(&cfg.join("rules"))), "{err}");
    assert_eq!(err.matches("WARNING").count(), 2, "{err}");
    // not as root: nothing to say
    let (st, _, err) = ng(&[&rc, "check", "-q", "--test", &share, &caps, &cfg_s]);
    assert_eq!(st, 0, "{err}");
    assert!(!err.contains("WARNING"), "{err}");

    // a VARDIR that is not root's: refused before anything runs
    std::fs::write(tmp.path().join("etc/shorewallng/vardir"), "VARDIR=/tmp\n").unwrap();
    let (st, err) = as_root(&["run", "true"]);
    assert_eq!(st, 1, "{err}");
    assert!(err.contains("VARDIR (/tmp) must be owned by root and not writable by group or others"), "{err}");
}
