// SPDX-License-Identifier: GPL-2.0-or-later
//! Golden tests for the pure commands `ipcalc`, `iprange` and `ipdecimal`
//! (plan 13.1): the original shell functions from Shorewall 5.2.9
//! (Shorewall-core/lib.cli, lib.core and lib.common) run under /bin/sh,
//! without privileges, and their output is compared with the binary's on an
//! address corpus. Standard output and the exit status must be equal.
//!
//! The shell tree is read-only input; when it is missing the test is skipped
//! with a message.

use std::path::{Path, PathBuf};
use std::process::Command;

fn shell_core() -> Option<PathBuf> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../old/shorewall/Shorewall-core");
    p.join("lib.cli").is_file().then_some(p)
}

/// Load lib.core (which loads lib.common) and the three commands with their
/// helpers from lib.cli, then call `<cmd>_command "$@"` as shorewall_cli does
/// (the command word is the first argument).
const HARNESS: &str = r#"
g_basedir=$1; g_family=$2; g_product=Shorewall
shift 2
. $g_basedir/lib.core
eval "$(sed -n '/^ipcalc_command()/,/^}/p; /^iprange_command()/,/^}/p; /^ipdecimal_command()/,/^}/p; /^too_many_arguments()/,/^}/p; /^missing_argument()/,/^}/p' $g_basedir/lib.cli)"
cmd=$1
${cmd}_command "$@"
"#;

/// `(family, command, arguments)`. Inputs the two implementations treat
/// differently on purpose (octets or VLSMs with a leading 0 followed by 8 or
/// 9, non-numeric ipdecimal arguments; see src/cli/addr.rs) are not here.
const CORPUS: &[(u32, &str, &[&str])] = &[
    (4, "ipcalc", &["192.168.1.77/24"]),
    (4, "ipcalc", &["10.0.0.1/8"]),
    (4, "ipcalc", &["10.1.2.3/0"]),
    (4, "ipcalc", &["10.1.2.3/32"]),
    (4, "ipcalc", &["10.1.2.3/31"]),
    (4, "ipcalc", &["172.16.5.4/12"]),
    (4, "ipcalc", &["255.255.255.255/1"]),
    (4, "ipcalc", &["0.0.0.0/0"]),
    (4, "ipcalc", &["01.2.3.4/16"]),
    (4, "ipcalc", &["1.2.3/8"]),
    (4, "ipcalc", &["1.2.3.4.5/16"]),
    (4, "ipcalc", &["1.2.3.4", "255.255.255.0"]),
    (4, "ipcalc", &["1.2.3.4", "255.255.255.255"]),
    (4, "ipcalc", &["1.2.3.4", "0.0.0.0"]),
    (4, "ipcalc", &["1.2.3.4", "128.0.0.0"]),
    (4, "ipcalc", &["192.168.7.200", "255.255.254.0"]),
    (4, "ipcalc", &["1.2.3.4", "255.0.255.0"]),
    (4, "ipcalc", &[]),
    (4, "ipcalc", &["1.2.3.4", "255.0.0.0", "extra"]),
    (4, "ipcalc", &["1.2.3.4"]),
    (4, "ipcalc", &["1.2.3.4/"]),
    (4, "ipcalc", &["1.2.3.4/33"]),
    (4, "ipcalc", &["1.2.3.400/8"]),
    (4, "ipcalc", &["1..3.4/8"]),
    (4, "ipcalc", &["x.y.z.w/8"]),
    (6, "ipcalc", &["1.2.3.4/8"]),
    (4, "iprange", &["192.168.1.4-192.168.1.9"]),
    (4, "iprange", &["10.0.0.0-10.0.0.255"]),
    (4, "iprange", &["10.0.0.0", "-", "10.0.0.255"]),
    (4, "iprange", &["10.0.0.0-", "10.0.0.255"]),
    (4, "iprange", &["0.0.0.0-255.255.255.255"]),
    (4, "iprange", &["10.0.0.5-10.0.0.5"]),
    (4, "iprange", &["10.0.0.1-10.0.1.254"]),
    (4, "iprange", &["192.168.0.255-192.168.2.0"]),
    (4, "iprange", &["127.255.255.255-128.0.0.1"]),
    (4, "iprange", &["1.0.0.0-254.255.255.255"]),
    (4, "iprange", &["1.2.3.4-1.2.3.3"]),
    (4, "iprange", &["10.0.0.6"]),
    (4, "iprange", &[]),
    (4, "iprange", &["10.0.0.6-10.0.0.300"]),
    (4, "iprange", &["10.0.0.a-10.0.0.3"]),
    (4, "iprange", &["1.2.3.4-1.2.3.5-1.2.3.6"]),
    (6, "iprange", &["10.0.0.0-10.0.0.3"]),
    (4, "ipdecimal", &["192.168.1.1"]),
    (4, "ipdecimal", &["0.0.0.0"]),
    (4, "ipdecimal", &["255.255.255.255"]),
    (4, "ipdecimal", &["1.2.3.4.5"]),
    (4, "ipdecimal", &["3232235777"]),
    (4, "ipdecimal", &["0"]),
    (4, "ipdecimal", &["4294967295"]),
    (4, "ipdecimal", &["4294967296"]),
    (4, "ipdecimal", &["-1"]),
    (4, "ipdecimal", &["-256"]),
    (4, "ipdecimal", &["0x10"]),
    (4, "ipdecimal", &["0XfF"]),
    (4, "ipdecimal", &["010"]),
    (4, "ipdecimal", &["+42"]),
    (4, "ipdecimal", &[]),
    (4, "ipdecimal", &["1", "2"]),
    (4, "ipdecimal", &["1.2.3.999"]),
    (4, "ipdecimal", &["256.0.0.1"]),
    (6, "ipdecimal", &["1.2.3.4"]),
];

fn run(cmd: &mut Command) -> (String, i32) {
    let o = cmd.output().expect("run");
    (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.code().unwrap_or(-1))
}

#[test]
fn pure_commands_match_the_shell_cli() {
    let Some(core) = shell_core() else {
        eprintln!("../old/shorewall/Shorewall-core not found; skipping the shell golden tests");
        return;
    };
    let mut failures = Vec::new();
    for (family, cmd, args) in CORPUS {
        let (sh_out, sh_status) = run(Command::new("/bin/sh").arg("-c").arg(HARNESS).arg("sh").arg(&core).arg(family.to_string()).arg(cmd).args(*args));
        let (rs_out, rs_status) = run(Command::new(env!("CARGO_BIN_EXE_shorewallng")).arg(format!("-{}", family)).arg(cmd).args(*args));
        if sh_out != rs_out || sh_status != rs_status {
            failures.push(format!("{} {} {:?}:\n  shell ({}): {:?}\n  rust  ({}): {:?}", family, cmd, args, sh_status, sh_out, rs_status, rs_out));
        }
    }
    assert!(failures.is_empty(), "{} of {} differ:\n{}", failures.len(), CORPUS.len(), failures.join("\n"));
}

/// The input the two treat differently on purpose: the shell reads a leading
/// 0 as octal in arithmetic and fails on 08/09, and evaluates a non-number as
/// a variable name; shorewallng rejects these or reads them as decimal.
#[test]
fn documented_differences() {
    let bin = env!("CARGO_BIN_EXE_shorewallng");
    let (out, status) = run(Command::new(bin).args(["ipdecimal", "abc"]));
    assert_eq!((out.as_str(), status), ("", 2));
    let (out, status) = run(Command::new(bin).args(["ipdecimal", "08"]));
    assert_eq!((out.as_str(), status), ("", 2));
    let (out, status) = run(Command::new(bin).args(["ipcalc", "1.2.3.08/24"]));
    assert_eq!(status, 0);
    assert!(out.contains("NETWORK=1.2.3.0"), "{}", out);
    let (_, status) = run(Command::new(bin).args(["ipcalc", "1.2.3.4/x"]));
    assert_eq!(status, 2);
}
