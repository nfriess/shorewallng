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
