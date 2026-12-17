// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! `Ctx`: the reading context shared by the compiler's stages. It holds
//! what every stage reads through (the Config and ZoneModel stages, the
//! file reader and its variables, the position of the line being read,
//! diagnostics and the system), not what a stage builds: the rule builder
//! ([`crate::ruleset::RuleBuilder`]) owns the chain table and the rest of
//! the ruleset state, and returns them as a [`crate::ruleset::RuleSet`].

use crate::config::reader::{Item, Line, ReadEnv, ReadOpts, Reader};
use crate::config::vars::{ActParams, ExpandEnv, Variables};
use crate::config::Config;
use crate::diag::{Diag, Error, ErrorKind, FrameKind, Here, Location, Result};
use crate::family::Family;
use crate::options::Options;
use crate::system::System;
use crate::zones::{VarBases, ZoneModel};
use std::rc::Rc;

/// The reading context.
pub struct Ctx {
    /// The address family (also `cfg.family`; known before anything is read).
    pub family: Family,
    /// The Config stage: the options, then (after `load_configuration`)
    /// shorewallng.conf, params and the capabilities. Read-only.
    pub cfg: Rc<Config>,
    pub diag: Diag,
    /// Shared with the capabilities, which may probe through it later.
    pub sys: Rc<dyn System>,
    /// Position of the line being processed, with the INCLUDEs and macro
    /// and action uses that led to it (set by the reader; None when no
    /// line is being processed).
    pub location: Option<Location>,
    /// The reader's variables: `cfg.vars`, then what `?SET` and the zones
    /// (`$FW`) change.
    pub vars: Variables,
    pub act: ActParams,
    pub reader: Reader,
    /// The ZoneModel stage: zones, interfaces and hosts. Read-only once
    /// `determine_zone_model` has built it.
    pub zones: Rc<ZoneModel>,
    /// Shell variable names of interfaces: `zones.var_bases`, then the
    /// names that the rule builder and the script stage give.
    pub var_bases: VarBases,
    /// The local time of this compile in `ctime` form, for the time stamps
    /// in the script and the previews (Perl: Config.pm::compiletime).
    pub compiletime: String,
}

impl Ctx {
    pub fn new(opts: Options, sys: Box<dyn System>, diag: Diag) -> Ctx {
        let family = opts.family;
        let compiletime = sys.localtime(sys.now()).ctime();
        Ctx {
            family,
            cfg: Rc::new(Config::new(opts)),
            diag,
            sys: Rc::from(sys),
            location: None,
            vars: Variables::new(),
            act: ActParams::new(),
            reader: Reader::new(),
            zones: Rc::new(ZoneModel::default()),
            var_bases: VarBases::default(),
            compiletime,
        }
    }

    /// Install the result of the Config stage. The reader starts from its
    /// variables.
    pub fn set_config(&mut self, cfg: Config) {
        self.vars = cfg.vars.clone();
        self.cfg = Rc::new(cfg);
    }

    /// Install the result of the ZoneModel stage. Later stages give
    /// interface variable names from where it stopped.
    pub fn set_zone_model(&mut self, zones: ZoneModel) {
        self.var_bases = zones.var_bases.clone();
        self.zones = Rc::new(zones);
    }

    /// The Config stage before it is loaded or shared, for tests that
    /// change an option or a setting.
    #[cfg(test)]
    pub fn cfg_mut(&mut self) -> &mut Config {
        Rc::get_mut(&mut self.cfg).expect("the configuration is not shared yet")
    }

    /// Open a configuration file through the CONFIG_PATH. Returns false if it
    /// does not exist or is empty.
    // Perl: Config.pm::open_file
    pub fn open_file(&mut self, name: &str, max_format: u32, comments_allowed: bool, nocomment: bool, default_format: u32) -> Result<bool> {
        let r = self.reader.open_file(&self.cfg.config_path, name, max_format, comments_allowed, nocomment, default_format);
        self.location = self.reader.location();
        r
    }

    /// Read the next logical line (or section marker) of the open file. The
    /// position becomes that line's, or none at the end of the file.
    // Perl: Config.pm::read_a_line
    pub fn read(&mut self, options: ReadOpts) -> Result<Option<Item>> {
        let r = {
            let mut env = ReadEnv {
                ex: ExpandEnv { family: self.family, vars: &mut self.vars, act: &mut self.act, conf: &self.cfg.conf, caps: &self.cfg.caps },
                diag: &mut self.diag,
                sys: &*self.sys,
                config_path: &self.cfg.config_path,
            };
            self.reader.read(&mut env, options)
        };
        match &r {
            Ok(Some(_)) => self.location = self.reader.line_location(),
            Ok(None) => self.location = None,
            Err(_) => {}
        }
        r
    }

    /// Read the next line of a file that is not an action file and has no
    /// sections. `?BUILTIN` is refused at its line ([`Item::into_line`]).
    pub fn read_line(&mut self, options: ReadOpts) -> Result<Option<Line>> {
        match self.read(options)? {
            Some(item) => item.into_line(self.location.as_ref()).map(Some),
            None => Ok(None),
        }
    }

    /// Open the file of a macro or an action while a line that uses it is
    /// being processed. Lines read from it are located inside it, with a
    /// frame for the using line. Returns the position to restore with
    /// [`Ctx::pop_open`].
    // Perl: Config.pm::push_open
    pub fn push_open(&mut self, kind: FrameKind, fname: &str, nocomment: bool) -> Result<Option<Location>> {
        let saved = self.location.clone();
        self.reader.push_open(kind, &self.cfg.config_path, fname, nocomment)?;
        self.location = self.reader.location();
        Ok(saved)
    }

    /// Go back to the file that [`Ctx::push_open`] interrupted, and to the
    /// position of the line that used the macro or action.
    // Perl: Config.pm::pop_open
    pub fn pop_open(&mut self, saved: Option<Location>) -> Result<()> {
        self.reader.pop_open()?;
        self.location = saved;
        Ok(())
    }

    /// Attach the current position to an error that has none. Each stage
    /// does this once for the errors that leave it, so code below a stage
    /// returns its errors as they are.
    pub fn locate(&self, e: Error) -> Error {
        e.locate(self.location.as_ref())
    }

    /// The diagnostics with the current position, for code that has no
    /// position of its own (the chain table).
    pub fn here(&mut self) -> Here<'_> {
        Here { diag: &mut self.diag, location: self.location.as_ref() }
    }

    /// Build an error with the current location attached.
    // Perl: Config.pm::fatal_error
    pub fn err(&self, kind: ErrorKind, msg: impl Into<String>) -> Error {
        Error::config(kind, msg, self.location.clone())
    }

    /// An error at the current location when an interface name from a
    /// column of another file than the interfaces file does not give a valid
    /// physical name ([`ZoneModel::interface_name_error`]).
    pub fn check_interface_name(&self, name: &str) -> Result<()> {
        match self.zones.interface_name_error(name) {
            Some(msg) => Err(self.err(ErrorKind::InvalidValue, msg)),
            None => Ok(()),
        }
    }

    /// Emit a warning at the current location.
    // Perl: Config.pm::warning_message
    pub fn warn(&mut self, msg: &str) {
        let loc = self.location.clone();
        self.diag.warning(loc.as_ref(), msg);
    }

    /// Emit a warning at the current location, unless it was already shown
    /// there ([`Diag::warning_once`]).
    pub fn warn_once(&mut self, msg: &str) {
        let loc = self.location.clone();
        self.diag.warning_once(loc.as_ref(), msg);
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
        assert_eq!(c.diag.warnings.lines(), ["   WARNING: rules:9: careful"]);
        assert_eq!(c.family, Family::Ipv6);
    }
}
