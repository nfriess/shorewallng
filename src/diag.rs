// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Errors, warnings and progress messages (plan 7.3).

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
    /// Feature removed in shorewallng (plan section 8).
    Dropped,
    /// Feature not ported yet.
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

/// A position in the configuration: file, line, and the stack of INCLUDEs /
/// action expansions that led there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Location {
    pub file: String,
    pub line: u32,
    /// Outer positions (innermost last), for INCLUDE and action expansion.
    pub stack: Vec<(String, u32)>,
}

impl Location {
    pub fn new(file: impl Into<String>, line: u32) -> Location {
        Location { file: file.into(), line, stack: Vec::new() }
    }
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file, self.line)?;
        for (file, line) in self.stack.iter().rev() {
            write!(f, " (included from {}:{})", file, line)?;
        }
        Ok(())
    }
}

/// Compiler error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{}{msg}", location_prefix(.location))]
    Config { kind: ErrorKind, msg: String, location: Option<Location> },
    #[error("{feature} is not supported yet{}", hint_suffix(.hint))]
    Unsupported { feature: String, hint: String },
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

    pub fn unsupported(feature: impl Into<String>) -> Error {
        Error::Unsupported { feature: feature.into(), hint: String::new() }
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
    pub fn locate(self, loc: Option<&Location>) -> Error {
        match self {
            Error::Config { kind, msg, location: None } => Error::Config { kind, msg, location: loc.cloned() },
            other => other,
        }
    }

    pub fn location(&self) -> Option<&Location> {
        match self {
            Error::Config { location, .. } => location.as_ref(),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Where warnings and progress messages go.
#[derive(Debug)]
pub struct Diag {
    /// 0 quiet, 1 normal, 2 verbose progress, ...
    pub verbosity: i32,
    pub timestamp: bool,
    pub warnings: Vec<String>,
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
        Diag { verbosity, timestamp: false, warnings: Vec::new(), sink: Sink::Stderr }
    }

    /// A diagnostic sink that keeps everything in memory (tests).
    pub fn buffered(verbosity: i32) -> Diag {
        Diag { verbosity, timestamp: false, warnings: Vec::new(), sink: Sink::Buffer(Vec::new()) }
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

    // Perl: Config.pm::warning_message
    pub fn warning(&mut self, loc: Option<&Location>, msg: &str) {
        let line = match loc {
            Some(l) => format!("   WARNING: {}: {}", l, msg),
            None => format!("   WARNING: {}", msg),
        };
        self.warnings.push(line.clone());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_display_with_includes() {
        let mut l = Location::new("rules", 7);
        l.stack.push(("rules".into(), 3));
        assert_eq!(l.to_string(), "rules:7 (included from rules:3)");
    }

    #[test]
    fn error_display_and_kind() {
        let e = Error::config(ErrorKind::Syntax, "bad column", Some(Location::new("zones", 4)));
        assert_eq!(e.to_string(), "zones:4: bad column");
        assert_eq!(e.kind(), Some(ErrorKind::Syntax));
        assert_eq!(e.location().map(|l| l.line), Some(4));
        let u = Error::Unsupported { feature: "tc".into(), hint: "phase 8".into() };
        assert_eq!(u.to_string(), "tc is not supported yet (phase 8)");
        assert_eq!(u.kind(), Some(ErrorKind::Unsupported));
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
}
