// SPDX-License-Identifier: GPL-2.0-or-later
//! Test cases: the directories under `tests/cases/` (and the golden-only ones
//! under `tests/golden/extra/`), their `case.toml`, and the share tree the
//! tests compile against.
//!
//! This is the only reader of `case.toml` in Rust. The integration tests
//! include it with `#[path = "support/cases.rs"] mod cases;`, and the
//! library's unit tests as `compiler::cases`. Its own tests are in
//! `tests/golden.rs`, so that they run once.
//!
//! A case directory holds `case.toml`, `config/` (a configuration directory)
//! and, for `tests/cases/`, `perl/` (the reference output).
//!
//! The configurations of `tests/cases/` are the input of the committed Perl
//! references, so they keep the options that shorewallng has removed
//! (STARTUP_ENABLED, PERL, ...), which are errors for the compiler. Tests
//! compile a [`ConfigCopy`] of them instead ([`Case::config_copy`]): a
//! temporary copy without those settings ([`drop_removed_options`]). The
//! golden-only cases under `tests/golden/extra/` do not set them.
//!
//! `case.toml` is a small subset of TOML, one `key = value` per line:
//! * blank lines and lines starting with `#` are ignored;
//! * a value is `"basic"` (no escapes), `'literal'` or unquoted
//!   (`4`, `script`); text after the closing quote, or after `#` in an
//!   unquoted value, must be a comment;
//! * a key may repeat (`accepted_command`); [`CaseToml::get`] returns the last
//!   value and [`CaseToml::get_all`] every value in order.
//!
//! The compiler and the CLI read the process environment. So that no result
//! depends on the environment of whoever runs the tests, the tests give the
//! code they test a controlled one ([`test_environment`]): PATH alone (an
//! option name, which the configuration files cannot see), plus the
//! `environment = "NAME=value"` entries of a case ([`Case::environment`]).
//! That PATH starts with [`stub_bin`], whose `logger` stands in for
//! logger(1), so that no test writes to the system log.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The crate's root directory.
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// `tests/cases`, the cases with a Perl reference.
pub fn cases_dir() -> PathBuf {
    root().join("tests/cases")
}

/// A directory whose `shorewallng` entry is the repository's `share/` tree.
pub fn share_parent() -> PathBuf {
    let parent = root().join("target/test-share");
    let _ = std::fs::create_dir_all(&parent);
    let link = parent.join("shorewallng");
    if !link.exists() {
        let _ = std::os::unix::fs::symlink(root().join("share"), &link);
    }
    parent
}

/// The stand-in for logger(1) that [`stub_bin`] holds: it appends its
/// arguments to the file named by [`STUB_LOGGER_FILE`], if set, and never
/// writes to the system log.
pub const STUB_LOGGER: &str = "#!/bin/sh\n# logger(1) for the tests: never the system log\n[ -z \"$SW_TEST_LOGGER_FILE\" ] || echo \"$*\" >> \"$SW_TEST_LOGGER_FILE\"\nexit 0\n";

/// The variable that names the file where the stand-in logger writes.
pub const STUB_LOGGER_FILE: &str = "SW_TEST_LOGGER_FILE";

/// `target/test-bin`, holding the stand-in `logger` ([`STUB_LOGGER`]),
/// which [`test_environment`] puts first in PATH.
pub fn stub_bin() -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = root().join("target/test-bin");
    let logger = dir.join("logger");
    if std::fs::read_to_string(&logger).ok().as_deref() != Some(STUB_LOGGER) {
        let _ = std::fs::create_dir_all(&dir);
        // written under a name of its own and renamed, as test binaries,
        // and the tests within one binary, run in parallel
        static N: AtomicUsize = AtomicUsize::new(0);
        let tmp = dir.join(format!(".logger.{}.{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&tmp, STUB_LOGGER).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, &logger).unwrap();
    }
    dir
}

/// Shell commands for a mount namespace (`unshare -rnm`) that put the
/// stand-in logger ([`stub_bin`]) over every logger(1) in the usual
/// directories, for the scripts and CLIs that find it through a PATH of
/// their own (the configuration's).
pub fn stub_logger_mounts() -> String {
    format!(
        "for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do if [ -f $d/logger ]; then mount --bind '{}/logger' $d/logger; fi; done",
        stub_bin().display()
    )
}

/// The environment the tests give the compiler and the CLI: PATH from the
/// test process (to find the shells and tools; the configuration files
/// cannot see it, PATH being an option) after [`stub_bin`], then `extra`.
pub fn test_environment(extra: &[(String, String)]) -> Vec<(String, String)> {
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/sbin:/usr/bin:/sbin:/bin".into());
    let mut env = vec![("PATH".to_string(), format!("{}:{}", stub_bin().display(), path))];
    env.extend(extra.iter().cloned());
    env
}

/// Make `cmd` start from [`test_environment`] (with nothing extra).
pub fn hermetic(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd.env_clear().envs(test_environment(&[]))
}

/// The names of the case directories (those with a `case.toml`) under `dir`,
/// sorted. `SW_CASES=a,b` limits the list to some cases (debugging aid).
pub fn case_names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {}", dir.display(), e))
        .filter_map(|e| e.ok())
        .filter(|e| e.path().join("case.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    if let Ok(only) = std::env::var("SW_CASES") {
        let only: Vec<&str> = only.split(',').collect();
        v.retain(|c| only.contains(&c.as_str()));
    }
    v.sort();
    v
}

/// The parsed `case.toml` of one case.
#[derive(Debug, Clone, Default)]
pub struct CaseToml {
    entries: Vec<(String, String)>,
}

impl CaseToml {
    /// Read `<dir>/case.toml`. Panics on a missing file or a malformed line.
    pub fn read(dir: &Path) -> CaseToml {
        let path = dir.join("case.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {}", path.display(), e));
        CaseToml::parse(&text).unwrap_or_else(|e| panic!("{}: {}", path.display(), e))
    }

    pub fn parse(text: &str) -> Result<CaseToml, String> {
        let mut entries = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let (k, v) = l.split_once('=').ok_or_else(|| format!("line {}: expected key = value", n + 1))?;
            let k = k.trim();
            if k.is_empty() {
                return Err(format!("line {}: empty key", n + 1));
            }
            let v = parse_value(v.trim()).map_err(|e| format!("line {}: {}", n + 1, e))?;
            entries.push((k.to_string(), v));
        }
        Ok(CaseToml { entries })
    }

    /// The last value of `key`.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Every value of `key`, in file order.
    pub fn get_all(&self, key: &str) -> Vec<&str> {
        self.entries.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect()
    }
}

fn parse_value(v: &str) -> Result<String, String> {
    let (value, rest) = match v.chars().next() {
        Some(q @ ('"' | '\'')) => {
            let body = &v[1..];
            let end = body.find(q).ok_or_else(|| format!("unterminated {} string", q))?;
            (body[..end].to_string(), body[end + 1..].trim())
        }
        _ => {
            let (val, comment) = match v.find('#') {
                Some(i) => (&v[..i], &v[i..]),
                None => (v, ""),
            };
            (val.trim().to_string(), comment)
        }
    };
    if !rest.is_empty() && !rest.starts_with('#') {
        return Err(format!("unexpected text after the value: {}", rest));
    }
    Ok(value)
}

/// The address family of a case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaseFamily {
    V4,
    V6,
}

/// One case directory.
#[derive(Debug, Clone)]
pub struct Case {
    pub name: String,
    pub dir: PathBuf,
    pub toml: CaseToml,
}

impl Case {
    /// The case `name` under `base` (`tests/cases` or `tests/golden/extra`).
    pub fn load(base: &Path, name: &str) -> Case {
        let dir = base.join(name);
        let toml = CaseToml::read(&dir);
        Case { name: name.to_string(), dir, toml }
    }

    /// Every case under `base`, sorted by name.
    pub fn all(base: &Path) -> Vec<Case> {
        case_names(base).iter().map(|n| Case::load(base, n)).collect()
    }

    /// The configuration directory, as committed. Compile a
    /// [`Case::config_copy`] of it.
    pub fn config_dir(&self) -> PathBuf {
        self.dir.join("config")
    }

    /// A temporary copy of the configuration without the settings of the
    /// removed options.
    pub fn config_copy(&self) -> ConfigCopy {
        ConfigCopy::new(&self.config_dir())
    }

    /// The environment the case is compiled with: [`test_environment`]
    /// and each `environment = "NAME=value"` of `case.toml`.
    pub fn environment(&self) -> Vec<(String, String)> {
        let extra: Vec<(String, String)> = self
            .toml
            .get_all("environment")
            .iter()
            .map(|e| {
                let (k, v) = e.split_once('=').unwrap_or_else(|| panic!("{}: environment = {:?} (must be NAME=value)", self.name, e));
                (k.to_string(), v.to_string())
            })
            .collect();
        test_environment(&extra)
    }

    /// `family = 4|6`, else from the name (`v6-...` is IPv6).
    pub fn family(&self) -> CaseFamily {
        match self.toml.get("family") {
            Some("6") => CaseFamily::V6,
            Some("4") => CaseFamily::V4,
            Some(other) => panic!("{}: family = {} (must be 4 or 6)", self.name, other),
            None if self.name.starts_with("v6") => CaseFamily::V6,
            None => CaseFamily::V4,
        }
    }

    /// The capabilities fixture: `capabilities = "<name>"` names
    /// `tests/fixtures/capabilities/<name>.capabilities`; the default is
    /// `ipv4` or `ipv6`.
    pub fn capabilities_file(&self) -> PathBuf {
        let default = if self.family() == CaseFamily::V6 { "ipv6" } else { "ipv4" };
        let name = self.toml.get("capabilities").unwrap_or(default);
        root().join("tests/fixtures/capabilities").join(format!("{}.capabilities", name))
    }
}

/// `text` (a `shorewallng.conf` or `shorewall.conf`) with every setting of
/// an option that shorewallng has removed blanked out. The line stays, empty,
/// so that the other lines keep their numbers.
pub fn drop_removed_options(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let t = line.trim_start();
        let name_len = t.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
        let removed = t.as_bytes().get(name_len) == Some(&b'=') && shorewallng::config::conf::RemovedOption::find(&t[..name_len]).is_some();
        if removed {
            if line.ends_with('\n') {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

/// Whether `name` is a main configuration file, from which
/// [`ConfigCopy`] drops the removed options.
fn is_conf_file(name: &str) -> bool {
    matches!(name, "shorewallng.conf" | "shorewallng6.conf" | "shorewall.conf" | "shorewall6.conf")
}

/// A copy of a configuration directory whose main configuration file has
/// no settings of removed options ([`drop_removed_options`]). The copy is
/// deleted when this is dropped. Nothing is written to the source.
#[derive(Debug)]
pub struct ConfigCopy {
    dir: PathBuf,
}

impl ConfigCopy {
    /// Copy `src` to a new directory under `target/test-configs`.
    pub fn new(src: &Path) -> ConfigCopy {
        static N: AtomicUsize = AtomicUsize::new(0);
        let name = src.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = root().join("target/test-configs").join(format!("{}-{}-{}", name, std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        ConfigCopy::at(src, &dir)
    }

    /// Copy `src` to `dir`, which is replaced if it exists.
    pub fn at(src: &Path, dir: &Path) -> ConfigCopy {
        let _ = std::fs::remove_dir_all(dir);
        copy_config(src, dir);
        ConfigCopy { dir: dir.to_path_buf() }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for ConfigCopy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Copy the configuration directory `from` to `to` (created), without the
/// settings of removed options in its main configuration file. The caller
/// removes `to`; a [`ConfigCopy`] does that itself.
pub fn copy_config(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap_or_else(|e| panic!("{}: {}", to.display(), e));
    for e in std::fs::read_dir(from).unwrap_or_else(|e| panic!("{}: {}", from.display(), e)) {
        let e = e.unwrap();
        let (p, name) = (e.path(), e.file_name());
        let target = to.join(&name);
        if p.is_dir() {
            copy_config(&p, &target);
        } else if is_conf_file(&name.to_string_lossy()) {
            let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
            std::fs::write(&target, drop_removed_options(&text)).unwrap();
        } else {
            std::fs::copy(&p, &target).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
        }
    }
}
