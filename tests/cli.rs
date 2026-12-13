//! Tests that run the real `shorewallng` binary, the way a user would.
//!
//! The semantic tests call the library with a test-only share location, so
//! they cannot catch bugs in how the binary itself finds its shared files.

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn compile_v6(case: &str, extra: &[&str], out: &Path) -> String {
    let cfg = repo().join("tests/cases").join(case).join("config");
    let status = Command::new(env!("CARGO_BIN_EXE_shorewallng"))
        .arg("compile")
        .arg("--test")
        .arg("-6")
        .args(extra)
        .arg("-d")
        .arg(&cfg)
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
    let cfg = repo().join("tests/cases/v4-two-interfaces/config");
    for flag in ["-e", "--export"] {
        let out = tmp.join("firewall");
        let o = Command::new(env!("CARGO_BIN_EXE_shorewallng"))
            .args(["compile", "--test", flag, "-d"])
            .arg(&cfg)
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
    let o = Command::new(env!("CARGO_BIN_EXE_shorewallng")).args(args).output().expect("run shorewallng");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

/// A scratch installation: `<tmp>/etc/shorewallng/shorewallng.conf` (copied
/// from a sample) and an rc file pointing CONFDIR and VARLIB into `<tmp>`.
fn scratch_install() -> (tempfile::TempDir, String) {
    let tmp = tempfile::tempdir().unwrap();
    let etc = tmp.path().join("etc/shorewallng");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::copy(repo().join("tests/cases/v4-two-interfaces/config/shorewallng.conf"), etc.join("shorewallng.conf")).unwrap();
    let rc = tmp.path().join("rc");
    std::fs::write(&rc, format!("CONFDIR={0}/etc\nVARLIB={0}/var\n", tmp.path().display())).unwrap();
    let rc = format!("--rc={}", rc.display());
    (tmp, rc)
}

#[test]
fn usage_help_and_version() {
    let (st, out, _) = ng(&[]);
    assert_eq!(st, 1);
    assert!(out.starts_with("Usage: shorewallng "), "{out}");
    let (st, out, _) = ng(&["help"]);
    assert_eq!(st, 0);
    assert!(out.contains("   ipcalc {"));
    let (st, out, _) = ng(&["-vvT", "version"]);
    assert_eq!((st, out.trim()), (0, env!("CARGO_PKG_VERSION")));
    let (st, out, _) = ng(&["--version"]);
    assert_eq!(st, 0);
    assert!(out.starts_with("shorewallng "));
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
    // the dynamic commands need root (outside a namespace)
    let (st, _, err) = ng(&["drop", "1.2.3.4"]);
    assert_eq!(st, 2);
    assert!(err.contains("may only be run by root"), "{err}");
    // the reporting commands need root (outside a namespace)
    let (st, _, err) = ng(&["dump"]);
    assert_eq!(st, 2);
    assert!(err.contains("may only be run by root"), "{err}");
    let (st, _, err) = ng(&["bogus"]);
    assert_eq!(st, 2);
    assert!(err.contains("Invalid command: bogus"), "{err}");
    let (st, _, err) = ng(&["-d", "/x", "show", "vardir"]);
    assert_eq!(st, 2);
    assert!(err.contains("only valid with compile and check"), "{err}");
}

#[test]
fn compile_and_check_under_the_dispatcher() {
    let cfg = repo().join("tests/cases/v4-two-interfaces/config");
    let cfg = cfg.to_str().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fw");
    let out = out.to_str().unwrap();
    // global flags before the command, the co abbreviation, positional directory
    let (st, _, err) = ng(&["-q", "-4", "co", "--test", cfg, out]);
    assert_eq!(st, 0, "{err}");
    assert!(std::fs::read_to_string(out).unwrap().contains("setup_netfilter"));
    // ck -r is the preview
    let (st, preview, err) = ng(&["ck", "-r", "--test", "-d", cfg]);
    assert_eq!(st, 0, "{err}");
    assert!(preview.contains("*filter"), "{preview}");
    let (st, preview2, _) = ng(&["-c", cfg, "check", "--preview", "--test"]);
    assert_eq!(st, 0);
    assert_eq!(preview, preview2);
    // check DIR
    let (st, _, err) = ng(&["check", "--test", cfg]);
    assert_eq!(st, 0, "{err}");
    let (st, _, err) = ng(&["compile", "-r", "--test", "-d", cfg, out]);
    assert_eq!(st, 2, "{err}");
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
    let (st, _, err) = ng(&[&rc, &share, "co", "--test", "-d", cfg]);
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
        assert_eq!(st, 2, "{c}: {err}");
        assert!(err.contains(&format!("The '{c}' command may only be run by root")), "{c}: {err}");
    }
    // the checks the shell makes before only_root
    let (st, _, err) = ng(&[&rc, "run"]);
    assert_eq!((st, err.trim()), (2, "ERROR: Missing function name"));
    let (st, _, err) = ng(&[&rc, "stop", "now"]);
    assert_eq!((st, err.trim()), (2, "ERROR: Too many arguments: now"));
    let (st, _, err) = ng(&[&rc, "try", "/tmp"]);
    assert_eq!(st, 2);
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
    assert_eq!(st, 2);
    assert!(err.contains("does not exist"), "{err}");
    // the kernel-state forms need root; the file-based ones do not
    let cfg = format!("{}", repo().join("tests/cases/v4-two-interfaces/config").display());
    let (st, _, err) = ng(&[&rc, "-c", &cfg, "show", "zones"]);
    assert_eq!(st, 2);
    assert!(err.contains("may only be run by root"), "{err}");
    let share = format!("--share-dir={}", repo().join("share").display());
    let (st, out, err) = ng(&[&rc, &share, "-c", &cfg, "show", "macro", "FTP"]);
    assert_eq!(st, 0, "{err}");
    assert!(out.contains("Macro FTP at ") && out.contains("FTP"), "{out}");
    let (st, out, err) = ng(&[&rc, &share, "-c", &cfg, "show", "actions"]);
    assert_eq!(st, 0, "{err}");
    assert!(out.contains("Established") && !out.contains("?if __IPV4"), "{out}");
}
