// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Errors, warnings and progress messages.

use std::fmt;
use std::io::Write;

/// Stable error classification. Tests check the kind, not the wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Malformed line or directive.
    Syntax,
    /// A value is out of range or not valid for its column / option.
    InvalidValue,
    /// A required item is missing.
    Missing,
    /// Item defined twice.
    Duplicate,
    /// Reference to something that is not defined.
    Undefined,
    /// Feature of Shorewall 5.2.9 that shorewallng no longer has (embedded
    /// Perl).
    Dropped,
    /// Input that is refused on purpose: Shorewall 5.2.9 refuses it too, or
    /// shorewallng does by design. Nothing is missing.
    Rejected,
    /// Something shorewallng does not implement (yet) although the input is
    /// valid: the message names it ([`Error::Unsupported`]).
    Unsupported,
    /// Capability needed by the configuration is not available.
    Capability,
    /// File not found, unreadable or not valid.
    File,
    /// Problem in a preprocessor directive or expression.
    Preprocessor,
    /// Command line usage.
    Usage,
}

/// How an outer position led to the file of the next inner one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameKind {
    /// An `INCLUDE` (or `?INCLUDE`) line.
    Include,
    /// A rule that uses the macro of that name.
    Macro(String),
    /// A rule (or a policy) that uses the action of that name.
    Action(String),
    /// A rule that uses the inline action of that name.
    Inline(String),
}

/// One outer position of a [`Location`]: the file and line whose
/// `INCLUDE`, macro or action led to the next inner file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: FrameKind,
    pub file: String,
    pub line: u32,
}

impl Frame {
    pub fn include(file: impl Into<String>, line: u32) -> Frame {
        Frame { kind: FrameKind::Include, file: file.into(), line }
    }
}

impl fmt::Display for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            FrameKind::Include => write!(f, "included from {}:{}", self.file, self.line),
            FrameKind::Macro(n) => write!(f, "macro {} used at {}:{}", n, self.file, self.line),
            FrameKind::Action(n) => write!(f, "action {} used at {}:{}", n, self.file, self.line),
            FrameKind::Inline(n) => write!(f, "inline action {} used at {}:{}", n, self.file, self.line),
        }
    }
}

/// A position in the configuration: file, line, and the stack of INCLUDEs
/// and macro and action uses that led there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Location {
    pub file: String,
    pub line: u32,
    /// Outer positions, outermost first.
    pub stack: Vec<Frame>,
}

impl Location {
    pub fn new(file: impl Into<String>, line: u32) -> Location {
        Location { file: file.into(), line, stack: Vec::new() }
    }
}

/// `file:line`, then each outer position, innermost first:
/// `macro.SSH:9 (macro SSH used at rules:48)`.
impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file, self.line)?;
        for frame in self.stack.iter().rev() {
            write!(f, " ({})", frame)?;
        }
        Ok(())
    }
}

/// Compiler error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}{msg}", location_prefix(.location))]
    Config { kind: ErrorKind, msg: String, location: Option<Location> },
    /// Valid input that needs something shorewallng does not implement.
    #[error("{}{feature} is not supported yet{}", location_prefix(.location), hint_suffix(.hint))]
    Unsupported { feature: String, hint: String, location: Option<Location> },
    #[error("{path}: {source}")]
    Io { path: String, #[source] source: std::io::Error },
    #[error("internal error: {0}")]
    Internal(String),
}

fn location_prefix(l: &Option<Location>) -> String {
    match l {
        Some(l) => format!("{}: ", l),
        None => String::new(),
    }
}

fn hint_suffix(h: &str) -> String {
    if h.is_empty() {
        String::new()
    } else {
        format!(" ({})", h)
    }
}

impl Error {
    pub fn config(kind: ErrorKind, msg: impl Into<String>, location: Option<Location>) -> Error {
        Error::Config { kind, msg: msg.into(), location }
    }

    /// A feature that is not implemented; `locate` adds the position.
    pub fn unsupported(feature: impl Into<String>) -> Error {
        Error::Unsupported { feature: feature.into(), hint: String::new(), location: None }
    }

    pub fn io(path: impl Into<String>, source: std::io::Error) -> Error {
        Error::Io { path: path.into(), source }
    }

    /// The classification, if the error has one.
    pub fn kind(&self) -> Option<ErrorKind> {
        match self {
            Error::Config { kind, .. } => Some(*kind),
            Error::Unsupported { .. } => Some(ErrorKind::Unsupported),
            Error::Io { .. } => Some(ErrorKind::File),
            Error::Internal(_) => None,
        }
    }

    /// Attach `loc` to a configuration error that has no location yet.
    /// The stages do this once for every error that leaves them
    /// (`Ctx::locate`), so helpers just return their errors.
    pub fn locate(self, loc: Option<&Location>) -> Error {
        match self {
            Error::Config { kind, msg, location: None } => Error::Config { kind, msg, location: loc.cloned() },
            Error::Unsupported { feature, hint, location: None } => Error::Unsupported { feature, hint, location: loc.cloned() },
            other => other,
        }
    }

    pub fn location(&self) -> Option<&Location> {
        match self {
            Error::Config { location, .. } | Error::Unsupported { location, .. } => location.as_ref(),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// One warning and where it was raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub location: Option<Location>,
    pub message: String,
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.location {
            Some(l) => write!(f, "   WARNING: {}: {}", l, self.message),
            None => write!(f, "   WARNING: {}", self.message),
        }
    }
}

/// The warnings of a run, in the order they were shown. Every warning is
/// shown when its cause is read, at its location ([`Diag::warning`]).
#[derive(Debug, Default)]
pub struct Warnings {
    shown: Vec<Warning>,
}

impl Warnings {
    /// The warnings shown so far.
    pub fn iter(&self) -> impl Iterator<Item = &Warning> {
        self.shown.iter()
    }

    pub fn len(&self) -> usize {
        self.shown.len()
    }

    pub fn is_empty(&self) -> bool {
        self.shown.is_empty()
    }

    /// The shown warnings as printed (`   WARNING: file:line: msg`).
    pub fn lines(&self) -> Vec<String> {
        self.shown.iter().map(Warning::to_string).collect()
    }
}

/// Where warnings and progress messages go.
#[derive(Debug)]
pub struct Diag {
    /// 0 quiet, 1 normal, 2 verbose progress, ...
    pub verbosity: i32,
    /// Every warning of the run goes through this sink.
    pub warnings: Warnings,
    sink: Sink,
}

enum Sink {
    Stderr,
    Buffer(Vec<u8>),
}

impl fmt::Debug for Sink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Sink::Stderr => f.write_str("Stderr"),
            Sink::Buffer(_) => f.write_str("Buffer"),
        }
    }
}

impl Diag {
    pub fn new(verbosity: i32) -> Diag {
        Diag { verbosity, warnings: Warnings::default(), sink: Sink::Stderr }
    }

    /// A diagnostic sink that keeps everything in memory (tests).
    pub fn buffered(verbosity: i32) -> Diag {
        Diag { verbosity, warnings: Warnings::default(), sink: Sink::Buffer(Vec::new()) }
    }

    /// Text captured by a buffered sink.
    pub fn captured(&self) -> String {
        match &self.sink {
            Sink::Buffer(b) => String::from_utf8_lossy(b).into_owned(),
            Sink::Stderr => String::new(),
        }
    }

    fn write_line(&mut self, line: &str) {
        match &mut self.sink {
            Sink::Stderr => {
                let _ = writeln!(std::io::stderr(), "{}", line);
            }
            Sink::Buffer(b) => {
                let _ = writeln!(b, "{}", line);
            }
        }
    }

    /// Show a warning now.
    // Perl: Config.pm::warning_message
    pub fn warning(&mut self, loc: Option<&Location>, msg: &str) {
        self.show(Warning { location: loc.cloned(), message: msg.to_string() });
    }

    /// Record a warning that the caller has shown itself (the CLI, before
    /// it compiles in-process), so that [`Diag::warning_once`] does not
    /// show it again.
    pub fn shown_by_caller(&mut self, w: Warning) {
        self.warnings.shown.push(w);
    }

    /// Show a warning unless the same one was already shown at the same
    /// place: a line that is expanded into several rules warns once.
    pub fn warning_once(&mut self, loc: Option<&Location>, msg: &str) {
        if !self.warnings.shown.iter().any(|w| w.location.as_ref() == loc && w.message == msg) {
            self.warning(loc, msg);
        }
    }

    fn show(&mut self, w: Warning) {
        let line = w.to_string();
        self.warnings.shown.push(w);
        if self.verbosity >= 0 {
            self.write_line(&line);
        }
    }

    // Perl: Config.pm::info_message
    pub fn info(&mut self, loc: Option<&Location>, msg: &str) {
        let line = match loc {
            Some(l) => format!("   INFO: {}: {}", l, msg),
            None => format!("   INFO: {}", msg),
        };
        if self.verbosity >= 0 {
            self.write_line(&line);
        }
    }

    // Perl: Config.pm::progress_message
    pub fn progress(&mut self, msg: &str) {
        if self.verbosity > 1 {
            self.write_line(msg);
        }
    }

    // Perl: Config.pm::progress_message3
    pub fn progress3(&mut self, msg: &str) {
        if self.verbosity >= 0 {
            self.write_line(msg);
        }
    }

    // Perl: Config.pm::progress_message2
    pub fn progress2(&mut self, msg: &str) {
        if self.verbosity > 0 {
            self.write_line(msg);
        }
    }
}

/// The diagnostics and the position being processed, for code that has no
/// position of its own (the chain table's logging).
pub struct Here<'a> {
    pub diag: &'a mut Diag,
    pub location: Option<&'a Location>,
}

impl Here<'_> {
    /// Show a warning raised here ([`Diag::warning`]).
    pub fn warn(&mut self, msg: &str) {
        self.diag.warning(self.location, msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_display_with_includes() {
        let mut l = Location::new("rules", 7);
        l.stack.push(Frame::include("rules", 3));
        assert_eq!(l.to_string(), "rules:7 (included from rules:3)");
    }

    /// Outer positions are listed innermost first, each saying what it is.
    #[test]
    fn location_display_with_macros_and_actions() {
        let mut l = Location::new("macro.SSH", 9);
        l.stack.push(Frame::include("rules", 48));
        l.stack.push(Frame { kind: FrameKind::Action("A".into()), file: "rules.inc".into(), line: 2 });
        l.stack.push(Frame { kind: FrameKind::Macro("SSH".into()), file: "action.A".into(), line: 5 });
        assert_eq!(l.to_string(), "macro.SSH:9 (macro SSH used at action.A:5) (action A used at rules.inc:2) (included from rules:48)");
        l.stack = vec![Frame { kind: FrameKind::Inline("I".into()), file: "rules".into(), line: 4 }];
        assert_eq!(l.to_string(), "macro.SSH:9 (inline action I used at rules:4)");
    }

    #[test]
    fn error_display_and_kind() {
        let e = Error::config(ErrorKind::Syntax, "bad column", Some(Location::new("zones", 4)));
        assert_eq!(e.to_string(), "zones:4: bad column");
        assert_eq!(e.kind(), Some(ErrorKind::Syntax));
        assert_eq!(e.location().map(|l| l.line), Some(4));
        let u = Error::Unsupported { feature: "tc".into(), hint: "supply a capabilities file".into(), location: None };
        assert_eq!(u.to_string(), "tc is not supported yet (supply a capabilities file)");
        assert_eq!(u.kind(), Some(ErrorKind::Unsupported));
    }

    /// `locate` fills a missing location only, for both kinds of
    /// configuration error.
    #[test]
    fn locate_fills_only_a_missing_location() {
        let here = Location::new("rules", 5);
        let u = Error::unsupported("x").locate(Some(&here));
        assert_eq!(u.to_string(), "rules:5: x is not supported yet");
        assert_eq!(u.location(), Some(&here));
        let e = Error::config(ErrorKind::Rejected, "no", Some(Location::new("zones", 1))).locate(Some(&here));
        assert_eq!(e.to_string(), "zones:1: no");
        assert_eq!(e.kind(), Some(ErrorKind::Rejected));
        assert!(Error::Internal("i".into()).locate(Some(&here)).location().is_none());
    }

    #[test]
    fn warnings_are_recorded_and_respect_verbosity() {
        let mut d = Diag::buffered(1);
        d.warning(Some(&Location::new("rules", 2)), "odd");
        d.progress("hidden");
        d.progress2("shown");
        assert_eq!(d.warnings.len(), 1);
        assert_eq!(d.captured(), "   WARNING: rules:2: odd\nshown\n");
    }

    /// Warnings are shown at once, in the order raised, each at its
    /// location; `Here` shows at the position it carries.
    #[test]
    fn warnings_are_shown_when_raised() {
        let mut d = Diag::buffered(1);
        let at = Location::new("policy", 2);
        Here { diag: &mut d, location: Some(&at) }.warn("table");
        assert_eq!(d.captured(), "   WARNING: policy:2: table\n");
        d.warning(None, "now");
        d.warning(Some(&Location::new("rules", 5)), "raised");
        assert_eq!(d.warnings.lines(), ["   WARNING: policy:2: table", "   WARNING: now", "   WARNING: rules:5: raised"]);
        assert_eq!(d.warnings.iter().nth(2).and_then(|w| w.location.as_ref()).map(|l| l.line), Some(5));
        assert_eq!(d.captured(), "   WARNING: policy:2: table\n   WARNING: now\n   WARNING: rules:5: raised\n");
    }
}
