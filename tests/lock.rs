// SPDX-License-Identifier: GPL-2.0-or-later
//! Opt-in lock interoperability test: the CLI's lock
//! (`shorewallng::cli::lock`) against `mutex_on` / `mutex_off` from the
//! runtime's lib.common, the code the generated script runs. Both sides
//! contend for the default lock file, `/var/lib/shorewallng/lock`, inside an
//! unprivileged user+network+mount namespace (`unshare -rnm`) with a private
//! tmpfs on /var/lib, so nothing on the host is touched.
//!
//! The Rust side runs as this test binary's `lock_helper` test, selected by
//! the SWNG_LOCK_HELPER environment variable.
//!
//! The flock form needs a `lock` symbolic link in PATH (busybox `lock` on
//! OpenWrt). This host's busybox has no `lock` applet, so a stand-in built on
//! util-linux `flock(1)` is used: like busybox, it holds an exclusive flock(2)
//! in a background process whose PID it writes to the file, `lock -n` fails
//! at once (status 1) when the file is locked, and `lock -u` kills that
//! process.
//!
//! Run with `make test-kernel` (or `cargo test --test lock -- --ignored`).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// The Rust side. Environment: SWNG_LOCK_HELPER = milliseconds to hold the
/// lock, LOCKFILE, MUTEX_TIMEOUT. Prints `RUST HELD <waited ms> <mode> <at>`,
/// `RUST NOLOCK <waited ms>`, `RUST ERROR <msg>`, `RUST WARN <msg>` and
/// `RUST RELEASED <at>` lines; `<at>` is the wall-clock time in ms.
#[test]
#[ignore]
fn lock_helper() {
    let Ok(spec) = std::env::var("SWNG_LOCK_HELPER") else { return };
    use shorewallng::cli::lock::{mutex_on, LockConfig};
    let hold: u64 = spec.parse().expect("SWNG_LOCK_HELPER");
    let lockfile = PathBuf::from(std::env::var("LOCKFILE").expect("LOCKFILE"));
    let timeout: i64 = std::env::var("MUTEX_TIMEOUT").expect("MUTEX_TIMEOUT").parse().unwrap();
    let start = Instant::now();
    let cfg = LockConfig::new(lockfile, timeout);
    match mutex_on(&cfg, &mut |w: &str| println!("RUST WARN {}", w)) {
        Ok(Some(m)) => {
            println!("RUST HELD {} {:?} {}", start.elapsed().as_millis(), m.mode(), wall_ms());
            std::thread::sleep(Duration::from_millis(hold));
            // the time is taken before the release, so that it cannot be
            // later than the next holder's
            println!("RUST RELEASED {}", wall_ms());
            drop(m);
        }
        Ok(None) => println!("RUST NOLOCK {}", start.elapsed().as_millis()),
        Err(e) => println!("RUST ERROR {}", e.msg),
    }
}

fn wall_ms() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
}

fn namespace_usable() -> bool {
    Command::new("unshare").args(["-rnm", "sh", "-c", "mount -t tmpfs tmpfs /var/lib"]).status().map(|s| s.success()).unwrap_or(false)
}

/// Shell prelude: a private /var/lib, the lock settings, lib.common, and the
/// `helper` function that runs the Rust side.
fn prelude(timeout: u32) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let exe = std::env::current_exe().unwrap();
    format!(
        r#"mount -t tmpfs tmpfs /var/lib
VARDIR=/var/lib/shorewallng
LOCKFILE=$VARDIR/lock
MUTEX_TIMEOUT={timeout}
export VARDIR LOCKFILE MUTEX_TIMEOUT
fatal_error() {{ echo "   ERROR: $@" >&2; exit 2; }}
. {lib}
mylogger() {{ echo "LOGGED $*"; }}
COMMAND=enable
g_product=Shorewallng
now() {{ echo $(( $(date +%s%N) / 1000000 )); }}
helper() {{ SWNG_LOCK_HELPER=$1 {exe} --exact lock_helper --ignored --nocapture --test-threads=1 2>/dev/null | grep -o 'RUST .*'; }}
wait_for_file() {{ i=0; while [ ! -s "$1" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done; }}
"#,
        timeout = timeout,
        lib = root.join("share/runtime/lib.common").display(),
        exe = exe.display(),
    )
}

/// A stand-in for busybox `lock` (see the module comment), installed as a
/// symbolic link named `lock` in `$BIN`, which is put first in PATH.
const FAKE_LOCK: &str = r#"
BIN=$(mktemp -d /var/lib/bin.XXXXXX)
cat > $BIN/lock.sh <<'EOF'
#!/bin/sh
if [ "$1" = -u ]; then kill "$(cat "$2")" 2>/dev/null; exit 0; fi
nb=
if [ "$1" = -n ]; then nb=-n; shift; fi
f=$1
rm -f "$f.ready"
flock $nb "$f" sh -c 'echo $$ > "$1"; : > "$1.ready"; exec sleep 1000' sh "$f" >/dev/null 2>&1 &
pid=$!
while [ ! -e "$f.ready" ]; do
    if ! kill -0 $pid 2>/dev/null && [ ! -e "$f.ready" ]; then echo "Can't lock $f" >&2; exit 1; fi
    sleep 0.05
done
rm -f "$f.ready"
EOF
chmod +x $BIN/lock.sh
ln -s lock.sh $BIN/lock
PATH=$BIN:$PATH
export PATH
"#;

fn run_ns(script: &str) -> String {
    let out = Command::new("unshare").args(["-rnm", "sh", "-c", script]).output().expect("unshare");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "namespace script failed:\n{}\n{}", stdout, String::from_utf8_lossy(&out.stderr));
    stdout
}

fn field(out: &str, prefix: &str) -> Option<u64> {
    out.lines().find_map(|l| l.strip_prefix(prefix)).and_then(|r| r.split_whitespace().next()).and_then(|v| v.parse().ok())
}

#[test]
#[ignore]
fn lock_interoperates_with_mutex_on() {
    if !namespace_usable() {
        eprintln!("unshare -rnm with a tmpfs mount is not usable here; skipping");
        return;
    }
    if Command::new("sh").args(["-c", "command -v lockfile"]).output().map(|o| o.status.success()).unwrap_or(false) {
        eprintln!("note: procmail's lockfile is installed; the shell side uses it");
    }

    // 1. PID form: the shell holds the lock for 2 s; the CLI waits for it.
    let out = run_ns(&format!(
        "{}( mutex_on; echo \"SHELL HELD $(cat $LOCKFILE)\"; sleep 2; mutex_off; echo SHELL RELEASED ) &\n\
         wait_for_file $LOCKFILE\nhelper 0\nwait\n[ -e $LOCKFILE ] && echo LEFT OVER || echo GONE\n",
        prelude(10)
    ));
    let waited = field(&out, "RUST HELD ").unwrap_or_else(|| panic!("CLI did not get the lock:\n{}", out));
    assert!(waited >= 1000, "CLI did not wait for the shell ({} ms):\n{}", waited, out);
    assert!(out.contains("PidFile") && out.contains("RUST RELEASED") && out.contains("GONE"), "{}", out);
    assert!(!out.contains("RUST WARN"), "{}", out);

    // 2. PID form: the CLI holds the lock for 2 s; mutex_on waits, and does not
    //    take the CLI's file for a stale one.
    let out = run_ns(&format!(
        "{}helper 2000 &\nwait_for_file $LOCKFILE\necho \"FILE $(cat $LOCKFILE)\"\n\
         t0=$(now); mutex_on; echo \"SHELL HELD $(( $(now) - t0 )) [$g_havemutex]\"; mutex_off\nwait\n",
        prelude(10)
    ));
    let waited = field(&out, "SHELL HELD ").unwrap_or_else(|| panic!("shell did not get the lock:\n{}", out));
    assert!(waited >= 1000, "mutex_on did not wait for the CLI ({} ms):\n{}", waited, out);
    assert!(out.contains("[rm -f /var/lib/shorewallng/lock]"), "{}", out);
    assert!(out.contains("RUST RELEASED"), "{}", out);

    // 3. A stale lock file (a PID that is gone) is removed with a warning.
    let out = run_ns(&format!("{}mkdir -p $VARDIR\necho $(sh -c 'echo $$') > $LOCKFILE\nhelper 0\n", prelude(10)));
    assert!(out.contains("RUST WARN WARNING: Stale lockfile /var/lib/shorewallng/lock from pid"), "{}", out);
    assert!(field(&out, "RUST HELD ").is_some(), "{}", out);

    // 4. MUTEX_TIMEOUT runs out: the CLI fails with "Can't lock".
    let out = run_ns(&format!(
        "{}( mutex_on; sleep 4; mutex_off ) &\nwait_for_file $LOCKFILE\nhelper 0\necho \"FILE $(cat $LOCKFILE)\"\nwait\n",
        prelude(1)
    ));
    assert!(out.contains("RUST ERROR Can't lock /var/lib/shorewallng/lock\n"), "{}", out);
    assert!(!out.contains("RUST NOLOCK") && !out.contains("RUST HELD") && !out.contains("RUST WARN"), "{}", out);
    // the shell's lock file is left alone
    assert!(out.lines().any(|l| l.starts_with("FILE ") && l.len() > 5 && !l.contains("RUST")), "{}", out);

    // 5. flock form: the shell holds the lock with `lock`; the CLI waits.
    let out = run_ns(&format!(
        "{}{}( mutex_on; echo \"SHELL HELD [$g_havemutex]\"; sleep 2; mutex_off; echo SHELL RELEASED ) &\n\
         wait_for_file $LOCKFILE\nsleep 0.2\nhelper 0\nwait\n",
        prelude(10),
        FAKE_LOCK
    ));
    assert!(out.contains("[lock -u /var/lib/shorewallng/lock]"), "the shell did not use lock:\n{}", out);
    let waited = field(&out, "RUST HELD ").unwrap_or_else(|| panic!("CLI did not get the lock:\n{}", out));
    assert!(waited >= 1000, "CLI did not wait for `lock` ({} ms):\n{}", waited, out);
    assert!(out.contains("Flock"), "{}", out);

    // 6. flock form: the CLI holds the lock; `lock` in mutex_on waits for it.
    let out = run_ns(&format!(
        "{}{}helper 2000 &\nwait_for_file $LOCKFILE\nsleep 0.2\n\
         t0=$(now); mutex_on; echo \"SHELL HELD $(( $(now) - t0 )) [$g_havemutex]\"; mutex_off\nwait\n[ -e $LOCKFILE ] && echo KEPT\n",
        prelude(10),
        FAKE_LOCK
    ));
    let waited = field(&out, "SHELL HELD ").unwrap_or_else(|| panic!("shell did not get the lock:\n{}", out));
    assert!(waited >= 1000, "`lock` did not wait for the CLI ({} ms):\n{}", waited, out);
    assert!(out.contains("Flock") && out.contains("KEPT"), "{}", out);

    // 7. Two CLIs race for an empty lock file (PID form): one removes it
    //    after the grace period, and they hold the lock one after the other.
    let out = run_ns(&format!(
        "{}mkdir -p $VARDIR\n: > $LOCKFILE\nhelper 1000 > /var/lib/a &\nhelper 1000 > /var/lib/b &\nwait\n\
         cat /var/lib/a; echo ---; cat /var/lib/b\n[ -e $LOCKFILE ] && echo LEFT OVER || echo GONE\necho \"OTHERS $(ls $VARDIR | grep -c .)\"\n",
        prelude(10)
    ));
    let held = held_intervals(&out);
    assert_eq!(out.matches("RUST WARN WARNING: Stale lockfile /var/lib/shorewallng/lock removed").count(), 1, "{}", out);
    assert_eq!(out.matches("RUST WARN").count(), 1, "{}", out);
    assert!(held[0].0 >= 1000, "the empty file was taken before the grace period:\n{}", out);
    assert!(out.contains("GONE") && out.contains("OTHERS 0"), "{}", out);

    // 8. The same in the flock form: nothing is removed or judged stale, and
    //    the file keeps its inode.
    let out = run_ns(&format!(
        "{}{}mkdir -p $VARDIR\n: > $LOCKFILE\ni0=$(stat -c %i $LOCKFILE)\nhelper 1000 > /var/lib/a &\nhelper 1000 > /var/lib/b &\nwait\n\
         cat /var/lib/a; echo ---; cat /var/lib/b\n[ \"$(stat -c %i $LOCKFILE)\" = \"$i0\" ] && echo SAME INODE\n",
        prelude(10),
        FAKE_LOCK
    ));
    held_intervals(&out);
    assert!(out.contains("Flock") && !out.contains("RUST WARN") && out.contains("SAME INODE"), "{}", out);

    // 9. flock form: an empty lock file under another holder's flock is not
    //    removed; MUTEX_TIMEOUT runs out and the CLI fails.
    let out = run_ns(&format!(
        "{}{}mkdir -p $VARDIR\n: > $LOCKFILE\ni0=$(stat -c %i $LOCKFILE)\nflock $LOCKFILE sleep 2 &\nsleep 0.3\nhelper 0\n\
         [ \"$(stat -c %i $LOCKFILE)\" = \"$i0\" ] && echo SAME INODE\nwait\n",
        prelude(1),
        FAKE_LOCK
    ));
    assert!(out.contains("RUST ERROR Can't lock /var/lib/shorewallng/lock\n") && out.contains("SAME INODE"), "{}", out);
    assert!(!out.contains("RUST WARN"), "{}", out);

    // 10. PID form: the CLI holds the lock; MUTEX_TIMEOUT runs out in
    //     mutex_on, which fails (status 2, an error and a log message) and
    //     leaves the CLI's lock file alone.
    let out = run_ns(&format!(
        "{}helper 4000 &\nwait_for_file $LOCKFILE\nbefore=$(cat $LOCKFILE)\n\
         t0=$(now); ( mutex_on; echo \"SHELL HELD [$g_havemutex]\" ) 2>&1; echo \"SHELL STATUS $? $(( $(now) - t0 ))\"\n\
         [ \"$(cat $LOCKFILE)\" = \"$before\" ] && echo UNTOUCHED\nwait\n",
        prelude(2)
    ));
    shell_failed(&out);
    assert!(out.contains("UNTOUCHED") && out.contains("RUST RELEASED"), "{}", out);

    // 11. flock form: the same with `lock`; mutex_on tries `lock -n` until
    //     MUTEX_TIMEOUT instead of waiting for ever.
    let out = run_ns(&format!(
        "{}{}helper 4000 &\nwait_for_file $LOCKFILE\nsleep 0.2\n\
         t0=$(now); ( mutex_on; echo \"SHELL HELD [$g_havemutex]\" ) 2>&1; echo \"SHELL STATUS $? $(( $(now) - t0 ))\"\nwait\n",
        prelude(2),
        FAKE_LOCK
    ));
    shell_failed(&out);
    assert!(out.contains("Flock") && out.contains("RUST RELEASED"), "{}", out);
}

/// Checks that mutex_on in `out` failed after waiting about MUTEX_TIMEOUT (2 s).
fn shell_failed(out: &str) {
    assert!(!out.contains("SHELL HELD"), "mutex_on took a held lock:\n{}", out);
    assert!(out.contains("   ERROR: Can't lock /var/lib/shorewallng/lock\n"), "{}", out);
    assert!(out.contains("LOGGED daemon.err ERROR:Shorewallng enable failed:Can't lock /var/lib/shorewallng/lock\n"), "{}", out);
    let line = out.lines().find_map(|l| l.strip_prefix("SHELL STATUS ")).unwrap_or_else(|| panic!("{}", out));
    let v: Vec<u64> = line.split_whitespace().map(|x| x.parse().unwrap()).collect();
    assert_eq!(v[0], 2, "{}", out);
    assert!((1500..3900).contains(&v[1]), "mutex_on did not wait for MUTEX_TIMEOUT ({} ms):\n{}", v[1], out);
}

/// The `(waited, held at, released at)` of the two helpers in `out` (in the
/// order they took the lock), checked not to overlap.
fn held_intervals(out: &str) -> Vec<(u64, u128, u128)> {
    let mut v: Vec<(u64, u128, u128)> = out
        .split("---")
        .map(|part| {
            let held: Vec<&str> = part.lines().find_map(|l| l.strip_prefix("RUST HELD ")).unwrap_or_else(|| panic!("a CLI did not get the lock:\n{}", out)).split_whitespace().collect();
            let released = part.lines().find_map(|l| l.strip_prefix("RUST RELEASED ")).unwrap_or_else(|| panic!("a CLI did not release the lock:\n{}", out));
            (held[0].parse().unwrap(), held[2].parse().unwrap(), released.trim().parse().unwrap())
        })
        .collect();
    assert_eq!(v.len(), 2, "{}", out);
    v.sort_by_key(|x| x.1);
    assert!(v[0].2 <= v[1].1, "both CLIs held the lock at once:\n{}", out);
    v
}
