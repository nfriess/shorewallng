// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `Ctx`: all compiler state in one place instead of Perl package globals (plan 7.1).
//! Each later phase adds one sub-struct per Perl module.

use crate::config::capabilities::Capabilities;
use crate::config::conf::Conf;
use crate::config::reader::{ConfigPath, Item, ReadEnv, Reader};
use crate::config::vars::{ActParams, ExpandEnv, Variables};
use crate::config::Configuration;
use crate::diag::{Diag, Error, ErrorKind, Location, Result};
use crate::family::Family;
use crate::options::Options;
use crate::system::System;
use crate::chains::Chains;
use crate::rules::RulesState;
use crate::zones::Zones;

/// Compiler context.
pub struct Ctx {
    pub family: Family,
    pub opts: Options,
    pub diag: Diag,
    pub sys: Box<dyn System>,
    /// Position of the line being processed (set by the reader).
    pub location: Option<Location>,
    /// Validated shorewallng.conf (`%config` and `%globals`).
    pub conf: Conf,
    pub caps: Capabilities,
    pub vars: Variables,
    pub config_path: ConfigPath,
    /// Variables set by the params file (exported into the script).
    pub params: indexmap::IndexMap<String, String>,
    pub act: ActParams,
    pub reader: Reader,
    pub zones: Zones,
    /// The chain table (Chains.pm package globals).
    pub chains: Chains,
    /// Rules.pm / Misc.pm state.
    pub rules: RulesState,
    /// Installation paths in effect (set by `load_configuration`).
    pub paths: crate::config::shorewallrc::Paths,
    /// Run-time interface variables needed by the ruleset.
    pub rt: std::cell::RefCell<crate::rtvars::RuntimeVars>,
    /// State of the match builders (Perl: Chains.pm package variables).
    pub ms: crate::domatch::MatchState,
    /// Warnings raised from `&self` contexts, flushed by the pipeline.
    pub pending_warnings: std::cell::RefCell<Vec<(Option<Location>, String)>>,
    /// Providers.pm state.
    pub prov: crate::providers::ProvState,
    /// Tc.pm state.
    pub tc: crate::tc::TcState,
}

impl Ctx {
    pub fn new(opts: Options, sys: Box<dyn System>, diag: Diag) -> Ctx {
        let family = opts.family;
        Ctx {
            family,
            opts,
            diag,
            sys,
            location: None,
            conf: Conf::new(family),
            caps: Capabilities::new(),
            vars: Variables::new(),
            config_path: ConfigPath::default(),
            params: Default::default(),
            act: ActParams::new(),
            reader: Reader::new(),
            zones: Zones::default(),
            chains: Chains::new(family, true),
            rules: RulesState::new(family),
            paths: crate::config::shorewallrc::Paths::defaults(family),
            rt: Default::default(),
            ms: Default::default(),
            pending_warnings: Default::default(),
            prov: crate::providers::ProvState::new(),
            tc: Default::default(),
        }
    }

    /// Install the result of `get_configuration`.
    pub fn set_configuration(&mut self, c: Configuration) {
        self.conf = c.conf;
        self.caps = c.caps;
        self.vars = c.vars;
        self.config_path = c.config_path;
        self.params = c.params;
    }

    /// Open a configuration file through the CONFIG_PATH. Returns false if it
    /// does not exist or is empty.
    // Perl: Config.pm::open_file
    pub fn open_file(&mut self, name: &str, max_format: u32, comments_allowed: bool, nocomment: bool, default_format: u32) -> Result<bool> {
        let r = self.reader.open_file(&self.config_path, name, max_format, comments_allowed, nocomment, default_format);
        self.location = self.reader.location();
        r
    }

    /// Read the next logical line (or section marker) of the open file.
    // Perl: Config.pm::read_a_line
    pub fn read(&mut self, options: u32) -> Result<Option<Item>> {
        let r = {
            let mut env = ReadEnv {
                ex: ExpandEnv { family: self.family, vars: &mut self.vars, act: &mut self.act, conf: &self.conf, caps: &self.caps },
                diag: &mut self.diag,
                sys: &*self.sys,
                config_path: &self.config_path,
            };
            self.reader.read(&mut env, options)
        };
        match &r {
            Ok(Some(Item::Line(l))) => self.location = Some(Location::new(l.file.clone(), l.number)),
            Ok(_) => {}
            Err(_) => {}
        }
        r
    }

    /// Build an error with the current location attached.
    // Perl: Config.pm::fatal_error
    pub fn err(&self, kind: ErrorKind, msg: impl Into<String>) -> Error {
        Error::config(kind, msg, self.location.clone())
    }

    /// Emit the warnings recorded by `diag_warn`.
    pub fn flush_warnings(&mut self) {
        for (loc, msg) in std::mem::take(&mut *self.pending_warnings.borrow_mut()) {
            self.diag.warning(loc.as_ref(), &msg);
        }
    }

    /// Emit a warning at the current location.
    // Perl: Config.pm::warning_message
    pub fn warn(&mut self, msg: &str) {
        let loc = self.location.clone();
        self.diag.warning(loc.as_ref(), msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Command;
    use crate::system::FakeSystem;

    fn ctx() -> Ctx {
        Ctx::new(Options::new(Command::Check, Family::Ipv6), Box::new(FakeSystem::new()), Diag::buffered(1))
    }

    #[test]
    fn err_carries_location() {
        let mut c = ctx();
        assert!(c.err(ErrorKind::Syntax, "x").location().is_none());
        c.location = Some(Location::new("zones", 3));
        let e = c.err(ErrorKind::Syntax, "bad");
        assert_eq!(e.to_string(), "zones:3: bad");
    }

    #[test]
    fn warn_uses_location() {
        let mut c = ctx();
        c.location = Some(Location::new("rules", 9));
        c.warn("careful");
        assert_eq!(c.diag.warnings, vec!["   WARNING: rules:9: careful".to_string()]);
        assert_eq!(c.family, Family::Ipv6);
    }
}
