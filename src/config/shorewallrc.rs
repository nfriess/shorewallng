// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Installation paths (plan 6.3). Built-in defaults per platform, optionally
//! overridden by a `shorewallngrc` file in the style of Shorewall's `shorewallrc`.

use crate::diag::{Error, ErrorKind, Location, Result};
use crate::family::Family;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Parent directory defaults, chosen at build time.
#[cfg(not(feature = "openwrt"))]
pub const DEFAULT_VARLIB: &str = "/var/lib";
#[cfg(feature = "openwrt")]
pub const DEFAULT_VARLIB: &str = "/lib";
pub const DEFAULT_SHAREDIR: &str = "/usr/share";
pub const DEFAULT_CONFDIR: &str = "/etc";
/// Where `make install` puts the binary (shown by `show config` / `show rc`).
pub const DEFAULT_SBINDIR: &str = "/usr/sbin";
/// Name of the shared asset directory under `SHAREDIR`.
pub const SHARE_NAME: &str = "shorewallng";

/// Resolved paths for one family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// `CONFDIR` of the rc file (parent, e.g. `/etc`).
    pub confdir_parent: PathBuf,
    /// `SHAREDIR` (parent, e.g. `/usr/share`).
    pub sharedir_parent: PathBuf,
    /// `VARLIB` (parent, e.g. `/var/lib`).
    pub varlib: PathBuf,
    /// Extra variables from the rc file (name -> value).
    pub extra: BTreeMap<String, String>,
    /// Directory of the shared files when it is not `<SHAREDIR>/shorewallng`.
    pub share_override: Option<PathBuf>,
    family: Family,
}

impl Paths {
    /// Built-in defaults.
    pub fn defaults(family: Family) -> Paths {
        Paths {
            confdir_parent: DEFAULT_CONFDIR.into(),
            sharedir_parent: DEFAULT_SHAREDIR.into(),
            varlib: DEFAULT_VARLIB.into(),
            extra: BTreeMap::new(),
            share_override: None,
            family,
        }
    }

    /// Apply the text of a `shorewallngrc` file on top of the defaults.
    // Perl: Config.pm::process_shorewallrc
    pub fn from_rc(family: Family, text: &str, file: &str) -> Result<Paths> {
        let mut p = Paths::defaults(family);
        let mut vars: BTreeMap<String, String> = BTreeMap::new();
        for (i, raw) in text.lines().enumerate() {
            let loc = || Some(Location::new(file, (i + 1) as u32));
            let line = match raw.find('#') {
                Some(pos) => &raw[..pos],
                None => raw,
            }
            .trim();
            if line.is_empty() {
                continue;
            }
            let Some((var, val)) = line.split_once('=') else {
                return Err(Error::config(ErrorKind::Syntax, "unrecognized shorewallrc entry", loc()));
            };
            if !var.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(Error::config(ErrorKind::Syntax, "unrecognized shorewallrc entry", loc()));
            }
            let val = if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') { &val[1..val.len() - 1] } else { val };
            let val = expand_rc_vars(val, &vars).map_err(|m| Error::config(ErrorKind::Syntax, m, loc()))?;
            vars.insert(var.to_string(), val);
        }
        let product = family.product();
        if let Some(v) = vars.get("CONFDIR").filter(|v| !v.is_empty()) {
            p.confdir_parent = v.into();
        }
        if let Some(v) = vars.get("SHAREDIR").filter(|v| !v.is_empty()) {
            p.sharedir_parent = v.into();
        }
        // Older files contain VARDIR instead of VARLIB.
        match (vars.get("VARLIB").filter(|v| !v.is_empty()), vars.get("VARDIR").filter(|v| !v.is_empty())) {
            (Some(l), _) => p.varlib = l.into(),
            (None, Some(d)) => p.varlib = d.into(),
            _ => {}
        }
        let _ = product;
        p.extra = vars;
        Ok(p)
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// `<SHAREDIR>/shorewallng`.
    pub fn sharedir(&self) -> PathBuf {
        if let Some(o) = &self.share_override {
            return o.clone();
        }
        self.sharedir_parent.join(SHARE_NAME)
    }

    /// Default configuration directory, `<CONFDIR>/<product>`.
    pub fn confdir(&self) -> PathBuf {
        self.confdir_parent.join(self.family.product())
    }

    /// State directory, `<VARLIB>/<product>`.
    pub fn vardir(&self) -> PathBuf {
        self.varlib.join(self.family.product())
    }

    /// Default CONFIG_PATH string (a leading ':' marks the first element as the
    /// system configuration directory, which non-root users skip).
    pub fn default_config_path(&self) -> String {
        let share = self.sharedir();
        match self.family {
            Family::Ipv4 => format!(":{}:{}", self.confdir().display(), share.display()),
            Family::Ipv6 => format!(":{}:{}:{}", self.confdir().display(), share.join("ipv6").display(), share.display()),
        }
    }
}

/// The installation paths for a run: the `--rc` file or the built-in defaults,
/// then the test-only share parent, then `--share-dir`. Without any of these,
/// a binary run from a source tree (`target/<profile>/shorewallng`) whose
/// installed share directory is missing uses the repository's `share/`.
pub fn resolve_paths(family: Family, rc: Option<&Path>, share_parent: Option<&Path>, share_dir: Option<&Path>) -> Result<Paths> {
    let mut paths = match rc {
        Some(rc) => {
            let text = std::fs::read_to_string(rc).map_err(|e| Error::io(rc.display().to_string(), e))?;
            Paths::from_rc(family, &text, &rc.display().to_string())?
        }
        None => Paths::defaults(family),
    };
    if let Some(p) = share_parent {
        paths.sharedir_parent = p.to_path_buf();
    }
    if let Some(d) = share_dir {
        paths.share_override = Some(d.to_path_buf());
    } else if rc.is_none() && share_parent.is_none() && !paths.sharedir().is_dir() {
        if let Some(root) = std::env::current_exe().ok().and_then(|e| e.parent()?.parent()?.parent().map(|p| p.to_path_buf())) {
            if root.join("share/actions.std").is_file() {
                paths.share_override = Some(root.join("share"));
            }
        }
    }
    Ok(paths)
}

/// Expand `$NAME` and `${NAME}` from `vars` (unknown names expand to nothing).
pub fn expand_rc_vars(val: &str, vars: &BTreeMap<String, String>) -> std::result::Result<String, String> {
    let mut out = val.to_string();
    for _ in 0..100 {
        let Some(pos) = out.find('$') else { return Ok(out) };
        let rest = &out[pos + 1..];
        let (name, end) = if let Some(r) = rest.strip_prefix('{') {
            match r.find('}') {
                Some(e) => (&r[..e], pos + 1 + 1 + e + 1),
                None => return Err("unterminated ${ in shorewallrc".into()),
            }
        } else {
            let n = rest.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
            if n == 0 {
                return Ok(out);
            }
            (&rest[..n], pos + 1 + n)
        };
        let v = vars.get(name).cloned().unwrap_or_default();
        out.replace_range(pos..end, &v);
    }
    Err("variable expansion loop in shorewallrc".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_plan() {
        let p = Paths::defaults(Family::Ipv4);
        assert_eq!(p.confdir(), PathBuf::from("/etc/shorewallng"));
        assert_eq!(p.sharedir(), PathBuf::from("/usr/share/shorewallng"));
        let p6 = Paths::defaults(Family::Ipv6);
        assert_eq!(p6.confdir(), PathBuf::from("/etc/shorewallng6"));
        #[cfg(not(feature = "openwrt"))]
        {
            assert_eq!(p.vardir(), PathBuf::from("/var/lib/shorewallng"));
            assert_eq!(p6.vardir(), PathBuf::from("/var/lib/shorewallng6"));
        }
        #[cfg(feature = "openwrt")]
        {
            assert_eq!(p.vardir(), PathBuf::from("/lib/shorewallng"));
            assert_eq!(p6.vardir(), PathBuf::from("/lib/shorewallng6"));
        }
    }

    #[test]
    fn default_config_path() {
        assert_eq!(Paths::defaults(Family::Ipv4).default_config_path(), ":/etc/shorewallng:/usr/share/shorewallng");
        assert_eq!(
            Paths::defaults(Family::Ipv6).default_config_path(),
            ":/etc/shorewallng6:/usr/share/shorewallng/ipv6:/usr/share/shorewallng"
        );
    }

    #[test]
    fn rc_file_overrides() {
        let rc = "# comment\nPREFIX=/opt/x\nSHAREDIR=$PREFIX/share\nCONFDIR=\"$PREFIX/etc\"\nVARLIB=/tmp/v\n";
        let p = Paths::from_rc(Family::Ipv6, rc, "rc").unwrap();
        assert_eq!(p.sharedir(), PathBuf::from("/opt/x/share/shorewallng"));
        assert_eq!(p.confdir(), PathBuf::from("/opt/x/etc/shorewallng6"));
        assert_eq!(p.vardir(), PathBuf::from("/tmp/v/shorewallng6"));
    }

    #[test]
    fn share_override_wins() {
        let mut p = Paths::defaults(Family::Ipv4);
        p.share_override = Some("/repo/share".into());
        assert_eq!(p.sharedir(), PathBuf::from("/repo/share"));
        assert_eq!(p.default_config_path(), ":/etc/shorewallng:/repo/share");
    }

    #[test]
    fn rc_file_vardir_alias() {
        let p = Paths::from_rc(Family::Ipv4, "VARDIR=/old/lib\n", "rc").unwrap();
        assert_eq!(p.vardir(), PathBuf::from("/old/lib/shorewallng"));
    }

    #[test]
    fn rc_file_errors() {
        assert_eq!(Paths::from_rc(Family::Ipv4, "garbage\n", "rc").unwrap_err().kind(), Some(ErrorKind::Syntax));
        assert!(Paths::from_rc(Family::Ipv4, "A=${B\n", "rc").is_err());
    }
}
