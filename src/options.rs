// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! The options of a compile (`compile`, `check`, and the lifecycle
//! commands' in-process compile). The command line is parsed in
//! [`crate::cli::args`].

use crate::family::Family;
use std::path::PathBuf;

/// Subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Compile,
    Check,
}

/// Options shared by the subcommands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub command: Command,
    pub family: Family,
    /// Configuration directory (`-c`, or the directory argument); defaults
    /// to the product's config dir.
    pub directory: Option<PathBuf>,
    pub verbosity: i32,
    pub config_path: Option<String>,
    /// Deterministic output: no timestamps or versions.
    pub test: bool,
    pub preview: bool,
    /// Optional shorewallngrc override.
    pub rc: Option<PathBuf>,
    /// Output script (compile only).
    pub output: Option<PathBuf>,
    /// Capabilities file to use instead of detecting capabilities (tests).
    pub capabilities: Option<PathBuf>,
    /// Parent of the `share` directory to use instead of the installed one (tests).
    pub share_parent: Option<PathBuf>,
    /// The shared-files directory itself (`--share-dir`); overrides `SHAREDIR/shorewallng`.
    pub share_dir: Option<PathBuf>,
}

impl Options {
    pub fn new(command: Command, family: Family) -> Options {
        Options {
            command,
            family,
            directory: None,
            verbosity: 1,
            config_path: None,
            test: false,
            preview: false,
            rc: None,
            output: None,
            capabilities: None,
            share_parent: None,
            share_dir: None,
        }
    }
}
