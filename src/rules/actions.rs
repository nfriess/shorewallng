// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
// Modified for shorewallng since 2026.
//! Actions, inline actions and macros: the action files, action chains, macro and inline bodies, and the built-in actions.

use crate::config::capabilities::Cap;
use super::*;
use crate::chains::logging::LogRule;
use crate::chains::{ActionChain, ChainId, ChainKind, Jump, MangleChains, Match, OptFlags, Table};
use crate::config::columns::{split_column_list, split_line, split_list, split_paren_args, SplitOpts};
use crate::config::reader::{Item, Line, ReadOpts};
use crate::config::vars::ActParams;
use crate::ruleset::RuleBuilder;
use crate::diag::{ErrorKind, FrameKind, Result};
use crate::family::Family;
use std::path::PathBuf;

bitflags::bitflags! {
    /// The COMMAND of the IfEvent action and its options.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct EventCmd: u32 {
        const UPDATE = 1;
        const CHECK = 2;
        const RESET = 4;
        const REAP = 8;
        const TTL = 16;
    }
}

pub const RULE_COLUMNS: [&str; 15] = ["action", "source", "dest", "proto", "dport", "sport", "origdest", "rate", "user", "mark", "connlimit", "time", "headers", "switch", "helper"];

/// Saved state of `push_action_params`.
pub struct SavedParams {
    act: ActParams,
    act_chain: Option<ChainId>,
    action_chain: String,
    action_disposition: String,
}

/// Result of `pop_action_params`.
pub struct PopResult {
    pub modified: bool,
    pub used_caller: bool,
}

/// What a rule passes to the body of a macro or an inline action: the
/// rule's matches and
/// those added before them (`matches1`), the parameter, and the columns.
pub struct Invocation<'a> {
    pub matches: Vec<Match>,
    pub matches1: Vec<Match>,
    pub param: &'a str,
    pub c: Cols,
}

impl RuleBuilder<'_> {
    /// Locate `action.NAME` or `macro.NAME`: first in the CONFIG_PATH directories, then in their
    /// `Actions/` or `Macros/` subdirectories.
    pub fn find_asset(&self, sub: &str, fname: &str) -> Option<PathBuf> {
        for d in &self.cx.cfg.config_path.dirs {
            let f = d.join(fname);
            if f.is_file() {
                return Some(f);
            }
        }
        for d in &self.cx.cfg.config_path.dirs {
            let f = d.join(sub).join(fname);
            if f.is_file() {
                return Some(f);
            }
        }
        None
    }

    /// Copy the reader's `?COMMENT` into the chain table so new rules carry it.
    pub fn sync_comment(&mut self) {
        self.chains.comment = self.cx.reader.comment.clone();
    }

    /// Read a line of the open file (comments synchronized). The file is not
    /// an action file and has no sections: `?BUILTIN` is refused.
    pub fn read_line(&mut self) -> Result<Option<Line>> {
        let r = self.read(ReadOpts::NORMAL_READ)?;
        self.sync_comment();
        Ok(r)
    }

    /// Read an item of the open file (comments synchronized), for the files
    /// that handle `?BUILTIN` or `?SECTION` themselves: action files, and
    /// the rules and accounting files.
    pub fn read_rule_item(&mut self) -> Result<Option<Item>> {
        let r = self.read_item(ReadOpts::NORMAL_READ)?;
        self.sync_comment();
        Ok(r)
    }

    pub fn push_action_params(&mut self, action: &str, chain: ChainId, parms: &str, loglevel: &str, logtag: &str, caller: &str) -> Result<SavedParams> {
        let parms = split_params(parms)?;
        let saved = SavedParams { act: self.cx.act.clone(), act_chain: self.rules.act_chain, action_chain: self.chains.action_chain.clone(), action_disposition: self.chains.action_disposition.clone() };
        let mut a = ActParams::new();
        a.active = true;
        for (i, v) in parms.iter().enumerate() {
            let v = if v == "-" {
                String::new()
            } else if v == "--" {
                "-".to_string()
            } else {
                v.clone()
            };
            a.set(&(i + 1).to_string(), v);
        }
        a.action = action.to_string();
        a.set("loglevel", loglevel);
        a.set("logtag", logtag);
        a.set("caller", caller);
        a.set("disposition", "");
        a.call_file = self.cx.location.as_ref().map(|l| l.file.clone()).unwrap_or_default();
        a.call_line = self.cx.location.as_ref().map(|l| l.line).unwrap_or(0);
        let name: String = self.chains.get(chain).name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        a.set("chain", name.clone());
        self.cx.act = a;
        self.rules.act_chain = Some(chain);
        self.chains.action_chain = name;
        self.chains.action_disposition = String::new();
        Ok(saved)
    }

    pub fn pop_action_params(&mut self, saved: SavedParams) -> PopResult {
        let r = PopResult { modified: self.cx.act.modified, used_caller: self.cx.act.used_caller };
        self.cx.act = saved.act;
        self.rules.act_chain = saved.act_chain;
        self.chains.action_chain = saved.action_chain;
        self.chains.action_disposition = saved.action_disposition;
        r
    }

    pub fn default_action_params(&mut self, action: &str, defaults: &[String]) -> Result<()> {
        let mut i = 1;
        for val in defaults {
            let cur = self.cx.act.get(&i.to_string()).unwrap_or("").to_string();
            if cur.is_empty() {
                self.cx.act.set(&i.to_string(), val.clone());
            }
            i += 1;
        }
        if self.cx.act.get(&i.to_string()).is_some() {
            return Err(self.err(ErrorKind::InvalidValue, format!("Too Many arguments to action {}", action)));
        }
        Ok(())
    }

    pub fn get_action_params(&self, num: usize) -> Vec<Option<String>> {
        (1..=num)
            .map(|i| {
                self.cx.act.get(&i.to_string()).map(|v| {
                    if v == "-" {
                        String::new()
                    } else if v == "--" {
                        "-".to_string()
                    } else {
                        v.to_string()
                    }
                })
            })
            .collect()
    }

    fn setup_audit_action(&mut self, action: &str) -> Result<()> {
        let p = self.get_action_params(2);
        let target = p[0].clone().unwrap_or_default();
        let audit = p[1].clone().unwrap_or_default();
        if !audit.is_empty() {
            if audit != "audit" {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid parameter ({}) to action {}", audit, action)));
            }
            let t = target.strip_prefix("A_").unwrap_or(&target);
            if !matches!(t.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or(""), "ACCEPT" | "DROP" | "REJECT") {
                return Err(self.err(ErrorKind::InvalidValue, "Only ACCEPT, DROP and REJECT may be audited"));
            }
            if !target.starts_with("A_") {
                self.cx.act.set("1", format!("A_{}", target));
            }
        }
        Ok(())
    }

    // ---- processing of the actions files -----------------------------------------

    /// Read actions.std and actions.
    pub fn process_actions(&mut self) -> Result<()> {
        self.cx.diag.progress2("Locating Action Files...");
        let reject_action = self.cx.cfg.conf.reject_action.clone();
        for file in ["actions.std", "actions"] {
            if !self.open_file(file, 2, false, false, 1)? {
                continue;
            }
            while let Some(l) = self.read_line()? {
                let mut sp = split_line(&l.text, "action file", &["action", "options"], &SplitOpts { inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, ..Default::default() })?;
                let [action, options] = sp.take();
                // (an omitted ACTION is checked as written: `-` is an invalid name)
                let mut action = action.unwrap_or_else(|| "-".into());
                let mut kind = if action == reject_action && !reject_action.is_empty() { ActionKind::Inline } else { ActionKind::Action };
                let mut opts = if kind == ActionKind::Inline { ActionOpts::NOLOG } else { ActionOpts::empty() };
                let mut state = None;
                let mut proto = None;
                let mut dport = None;
                if let Some(p) = action.find(':') {
                    self.warn("Policy Actions are now specified in the configuration file");
                    action.truncate(p);
                }
                let valid_name = {
                    let a = action.strip_suffix('!').unwrap_or(&action);
                    a.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                };
                if !valid_name {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Action Name ({})", action)));
                }
                if let Some(options) = options {
                    for o in split_list(&options, "option")? {
                        if let Some(s) = o.strip_prefix("state=") {
                            if !matches!(s, "NEW" | "ESTABLISHED" | "RELATED" | "INVALID" | "UNTRACKED") {
                                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid option ({})", o)));
                            }
                            if file == "actions.std" {
                                state = Some(s.to_string());
                            } else {
                                return Err(self.err(ErrorKind::InvalidValue, "The 'state' option is reserved for use in the actions.std file"));
                            }
                        } else if let Some(p) = o.strip_prefix("proto=") {
                            let n = crate::ipaddrs::resolve_proto(self.cx.family, p)?;
                            match n {
                                Some(n) if n != 0 => proto = Some(n),
                                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Unknown Protocol ({})", p))),
                            }
                        } else if let Some(d) = o.strip_prefix("dport=") {
                            if proto.is_none() {
                                return Err(self.err(ErrorKind::InvalidValue, "The 'dport' option requires the 'proto' option"));
                            }
                            // (an empty `dport=` is no port)
                            dport = Some(d.to_string()).filter(|d| !d.is_empty());
                        } else {
                            opts |= match o.as_str() {
                                "inline" => ActionOpts::INLINE,
                                "noinline" => ActionOpts::NOINLINE,
                                "nolog" => ActionOpts::NOLOG,
                                "builtin" => ActionOpts::BUILTIN,
                                "raw" => ActionOpts::RAW,
                                "mangle" => ActionOpts::MANGLE,
                                "filter" => ActionOpts::FILTER,
                                "nat" => ActionOpts::NAT,
                                "terminating" => ActionOpts::TERMINATING,
                                "audit" => ActionOpts::AUDIT,
                                "logjump" => ActionOpts::LOGJUMP,
                                "section" => ActionOpts::SECTION,
                                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid option ({})", o))),
                            };
                        }
                    }
                    if kind != ActionKind::Inline && opts.contains(ActionOpts::INLINE) {
                        kind = ActionKind::Inline;
                    }
                    if (opts.contains(ActionOpts::NOINLINE) && kind == ActionKind::Inline) || (opts.contains(ActionOpts::INLINE) && opts.contains(ActionOpts::BUILTIN)) {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Conflicting OPTIONS ({})", options)));
                    }
                }
                let existing = self.rules.targets.get(&action).copied().unwrap_or_default();
                if !existing.is_empty() && !self.rules.actions.contains_key(&action) {
                    // a builtin target or a user-defined builtin
                    if !existing.intersects(TargetType::ACTION | TargetType::INLINE) {
                        self.warn(&format!("Duplicate Action Name ({}) Ignored", action));
                    }
                    continue;
                }
                if let Some(old) = self.rules.actions.get(&action).cloned() {
                    if old.kind == ActionKind::Action && kind == ActionKind::Inline {
                        if old.options.contains(ActionOpts::NOINLINE) {
                            self.warn(&format!("'inline' option ignored on action {} -- that action may not be in-lined", action));
                            continue;
                        }
                        proto = proto.or(old.proto);
                        dport = dport.or(old.dport);
                        self.rules.actions.shift_remove(&action);
                    } else if old.kind == ActionKind::Inline && kind == ActionKind::Action && opts.contains(ActionOpts::NOINLINE) {
                        proto = proto.or(old.proto);
                        dport = dport.or(old.dport);
                        self.rules.actions.shift_remove(&action);
                    } else {
                        continue;
                    }
                }
                if opts.contains(ActionOpts::BUILTIN) {
                    if proto.is_some() {
                        self.warn("The 'proto' option has no effect when specified on a builtin action");
                    }
                    let mut at = TargetType::USERBUILTIN | TargetType::OPTIONS;
                    if opts.contains(ActionOpts::MANGLE) {
                        at |= TargetType::MANGLE_TABLE;
                    }
                    if opts.contains(ActionOpts::RAW) {
                        at |= TargetType::RAW_TABLE;
                    }
                    if opts.contains(ActionOpts::NAT) {
                        at |= TargetType::NAT_TABLE;
                    }
                    if opts.contains(ActionOpts::FILTER) || !opts.intersects(ActionOpts::MANGLE | ActionOpts::RAW | ActionOpts::NAT) {
                        at |= TargetType::FILTER_TABLE;
                    }
                    *self.rules.builtin_target.entry(action.clone()).or_default() |= at;
                    self.rules.targets.insert(action.clone(), at);
                    self.chains.user_builtins.insert(action.clone());
                    if opts.contains(ActionOpts::TERMINATING) {
                        self.chains.terminating.insert(action.clone());
                    }
                    continue;
                }
                if opts.contains(ActionOpts::RAW) {
                    return Err(self.err(ErrorKind::InvalidValue, "The 'raw' table may not be specified for non-builtin actions"));
                }
                let mut ttype = if kind == ActionKind::Inline { TargetType::INLINE } else { TargetType::ACTION };
                if opts.contains(ActionOpts::MANGLE) {
                    ttype |= TargetType::MANGLE_TABLE;
                }
                if opts.contains(ActionOpts::NAT) {
                    if opts.contains(ActionOpts::MANGLE) {
                        return Err(self.err(ErrorKind::InvalidValue, "The 'mangle' and 'nat' options are mutually exclusive"));
                    }
                    ttype |= TargetType::NAT_TABLE;
                }
                let Some(actionfile) = self.find_asset("Actions", &format!("action.{}", action)) else {
                    return Err(self.err(ErrorKind::File, format!("Missing Action File (action.{})", action)));
                };
                if reserved_name(&action) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Reserved action name ({})", action)));
                }
                self.rules.targets.insert(action.clone(), ttype);
                self.rules.actions.insert(action.clone(), ActionDef { file: actionfile.display().to_string(), options: opts, kind, state, proto, dport, actchain: 0 });
            }
        }
        self.cx.location = None;
        if !reject_action.is_empty() {
            match self.rules.actions.get(&reject_action) {
                None => return Err(self.err(ErrorKind::Undefined, format!("REJECT_ACTION ({}) was not defined", reject_action))),
                Some(a) if a.kind != ActionKind::Inline => return Err(self.err(ErrorKind::InvalidValue, format!("REJECT_ACTION ({}) is not an action", reject_action))),
                _ => {}
            }
        }
        Ok(())
    }

    // ---- action tuples and chains -------------------------------------------------

    pub fn normalize_action(&self, action: &str, level: &str, param: &str) -> String {
        let mut it = level.splitn(2, ':');
        let mut lvl = it.next().unwrap_or("").to_string();
        let tag = it.next().unwrap_or("").to_string();
        let logjump = self.rules.actions.get(action).map(|a| a.options.contains(ActionOpts::LOGJUMP)).unwrap_or(false);
        if logjump || lvl.is_empty() {
            lvl = "none".into();
        }
        let mut p = param.to_string();
        while p.ends_with(",-") {
            p.truncate(p.len() - 2);
        }
        if p == "-" {
            p.clear();
        }
        format!("{}:{}:{}::{}", action, lvl, tag, p)
    }

    fn create_action_chain(&mut self, table: Table, normalized: &str) -> Result<ChainId> {
        let parts: Vec<&str> = normalized.splitn(5, ':').collect();
        let (target, level, tag, _caller, param) = (parts[0], parts[1], parts[2], parts[3], parts[4]);
        let simple = level == "none" && tag.is_empty() && param.is_empty();
        let chain;
        if simple {
            let exists = self.chains.find(Table::Filter, target).is_some() || self.chains.find(Table::Nat, target).is_some();
            if !exists {
                let id = self.chains.new_chain_of_kind(table, target, action_chain(normalized))?;
                self.chains.get_mut(id).referenced = true;
                self.rules.usedactions.insert(normalized.to_string(), id);
                return Ok(id);
            }
        }
        // log action chain
        let _ = level;
        let mut name: String = target.to_string();
        if name.len() > 28 {
            name.truncate(28);
        }
        if self.chains.find(table, &name).is_some() {
            // The counter starts out empty: "%Action", then "%Action1", ...
            let sfx = |n: u32| if n == 0 { String::new() } else { n.to_string() };
            let mut n = self.rules.actions.get(target).map(|a| a.actchain).unwrap_or(0);
            loop {
                while self.chains.find(Table::Filter, &format!("%{}{}", name, sfx(n))).is_some() {
                    n += 1;
                }
                if n >= 10 && name.len() == 28 {
                    name.truncate(27);
                    continue;
                }
                break;
            }
            chain = self.chains.new_chain_of_kind(table, &format!("%{}{}", name, sfx(n)), action_chain(normalized))?;
            if let Some(a) = self.rules.actions.get_mut(target) {
                a.actchain = n + 1;
            }
            if n + 1 > 99 {
                return Err(self.err(ErrorKind::InvalidValue, format!("Too many invocations of Action {}", target)));
            }
        } else {
            chain = self.chains.new_chain_of_kind(table, &name, action_chain(normalized))?;
        }
        self.chains.get_mut(chain).referenced = true;
        self.rules.usedactions.insert(normalized.to_string(), chain);
        Ok(chain)
    }

    /// Mark an action as used and create its chain. Returns the chain if it was created by this call.
    pub fn use_action(&mut self, table: Table, normalized: &str) -> Result<Option<ChainId>> {
        if self.rules.usedactions.contains_key(normalized) {
            Ok(None)
        } else {
            Ok(Some(self.create_action_chain(table, normalized)?))
        }
    }

    /// Create a policy action chain if it doesn't already exist.
    pub fn use_policy_action(&mut self, normalized: &str, caller: &str) -> Result<ChainId> {
        match self.use_action(Table::Filter, normalized)? {
            Some(chain) => {
                let mut whole = normalized.to_string();
                let mut c = chain;
                self.process_action(&mut whole, &mut c, caller)?;
                Ok(c)
            }
            None => Ok(self.rules.usedactions[normalized]),
        }
    }

    pub fn find_macro(&mut self, name: &str) -> Option<PathBuf> {
        let m = name.strip_prefix("macro.").unwrap_or(name).to_string();
        if let Some(f) = self.rules.macros.get(&m) {
            return Some(PathBuf::from(f));
        }
        let f = self.find_asset("Macros", &format!("macro.{}", m))?;
        self.rules.macros.insert(m, f.display().to_string());
        Some(f)
    }

    // ---- process_action -----------------------------------------------------------

    /// Process the body of an action.
    pub fn process_action(&mut self, wholeaction: &mut String, chainref: &mut ChainId, caller: &str) -> Result<()> {
        let tuple: Vec<String> = wholeaction.splitn(5, ':').map(str::to_string).collect();
        let (action, level, tag, param) = (tuple[0].clone(), tuple[1].clone(), tuple[2].clone(), tuple[4].clone());
        let def = self.rules.actions.get(&action).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown action ({})", action)))?;
        let param = match param.rfind('|') {
            Some(p) => param[p + 1..].to_string(),
            None => param,
        };
        let cname = self.chains.get(*chainref).name.clone();
        let def_type = self.rules.targets.get(&action).copied().unwrap_or_default();
        let table = self.chains.get(*chainref).table;
        if def_type.contains(TargetType::MANGLE_TABLE) {
            if table != Table::Mangle {
                return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may only be used in the mangle file", action)));
            }
        } else if table == Table::Mangle {
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the mangle file", action)));
        }
        if def_type.contains(TargetType::NAT_TABLE) {
            if table != Table::Nat {
                return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may only be used in the snat file", action)));
            }
        } else if table == Table::Nat {
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the snat file", action)));
        }
        self.cx.diag.progress2(&format!("Processing {} for chain {}...", def.file, cname));

        let save_matches = format!("{} ", self.rules.inline_matches);
        let saved = self.push_action_params(&action, *chainref, &param, &level, &tag, caller)?;
        let nolog = def.options.intersects(ActionOpts::NOLOG | ActionOpts::LOGJUMP);
        let actchain = *chainref;

        let nocomment = false;
        let caller_at = self.cx.push_open(FrameKind::Action(action.clone()), &def.file, nocomment)?;
        self.cx.reader.comment.clear();
        let save_comment = std::mem::take(&mut self.chains.comment);
        if def.options.contains(ActionOpts::AUDIT) {
            self.setup_audit_action(&action)?;
        }
        *self.rules.active.entry(action.clone()).or_insert(0) += 1;
        self.rules.actionstack.push(wholeaction.clone());

        while let Some(item) = self.read_rule_item()? {
            match item {
                Item::Builtin(name) => {
                    self.builtin_action(&name, actchain)?;
                }
                // invariant: an action file has no sections (the reader
                // refuses ?SECTION in a file opened by push_open)
                Item::Section(s) => unreachable!("?SECTION {} in an action file", s),
                Item::Line(l) if def_type.contains(TargetType::NAT_TABLE) => {
                    self.process_snat_action_line(&action, actchain, &l.text, nolog)?;
                    self.rules.inline_matches = save_matches.clone();
                }
                Item::Line(l) if def_type.contains(TargetType::MANGLE_TABLE) => {
                    self.process_mangle_action_line(&action, actchain, &l.text)?;
                    self.rules.inline_matches = save_matches.clone();
                }
                Item::Line(l) => {
                    let mut sp = split_line(&l.text, "action file", &RULE_COLUMNS, &SplitOpts { nopad: &[("DEFAULTS", 2)], inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, comments_allowed: true, have_comments: self.cx.cfg.caps.feature(Cap::Comments), ..Default::default() })?;
                    self.rules.inline_matches = sp.inline_matches.clone();
                    let (target, mut cols) = Cols::take(&mut sp);
                    let Some(target) = target else {
                        return Err(self.err(ErrorKind::Missing, "TARGET must be specified"));
                    };
                    if target == "DEFAULTS" {
                        let defaults = defaults_list(cols.source.as_deref())?;
                        self.default_action_params(&action, &defaults)?;
                        if let Some(state) = &def.state {
                            let a = self.get_action_params(1)[0].clone().unwrap_or_default();
                            let check = self.check_state(state)?;
                            if check != 0 {
                                let m = if check == 1 { self.state_imatch(state) } else { Vec::new() };
                                self.add_action_rule(&a, m, state, Vec::new())?;
                            }
                        }
                        continue;
                    }
                    let protos = split_column_list(cols.proto.as_deref(), "Protocol")?;
                    let users = split_column_list(cols.user.as_deref(), "User/Group")?;
                    for proto in &protos {
                        for user in &users {
                            cols.proto = proto.clone();
                            cols.user = user.clone();
                            let t = if nolog {
                                target.clone()
                            } else {
                                let sup = format!("{}:{}:{}", self.cx.act.chain(), self.cx.act.get("loglevel").unwrap_or(""), self.cx.act.get("logtag").unwrap_or(""));
                                merge_levels(&sup, &target)?
                            };
                            self.process_rule(Some(actchain), Vec::new(), Vec::new(), &t, "", cols.clone())?;
                            self.rules.inline_matches = save_matches.clone();
                        }
                    }
                }
            }
        }
        self.chains.comment = save_comment;
        if let Some(n) = self.rules.active.get_mut(&action) {
            *n -= 1;
        }
        self.rules.actionstack.pop();
        self.pop_open(caller_at)?;
        self.sync_comment();
        let result = self.pop_action_params(saved);
        if result.modified {
            self.rules.usedactions.shift_remove(wholeaction.as_str());
        } else if result.used_caller {
            let t: Vec<String> = wholeaction.splitn(5, ':').map(str::to_string).collect();
            let renorm = format!("{}:{}:{}:{}:{}", t[0], t[1], t[2], caller, t[4]);
            if let Some(c1) = self.rules.usedactions.get(&renorm).copied() {
                *chainref = c1;
            } else {
                self.rules.usedactions.insert(renorm.clone(), *chainref);
                let c = self.chains.get_mut(*chainref);
                match &mut c.kind {
                    ChainKind::Action(a) => a.action = renorm.clone(),
                    // invariant: callers pass the chain made by use_action
                    _ => unreachable!("chain {} is not an action chain", c.name),
                }
            }
            self.rules.usedactions.shift_remove(wholeaction.as_str());
            *wholeaction = renorm;
        }
        Ok(())
    }

    // ---- builtin actions ------------------------------------------------------------

    /// `?BUILTIN` in an inline action used from the mangle or snat file
    /// (`file`): refused at its line. The built-in actions are written for
    /// the filter table.
    pub(super) fn builtin_in_inline_action(&self, file: &str) -> crate::diag::Error {
        crate::diag::Error::unsupported(format!("?BUILTIN in an inline action used from the {} file", file)).locate(self.cx.location.as_ref())
    }

    /// Natively implemented actions (the shipped `?BUILTIN` blocks).
    fn builtin_action(&mut self, name: &str, chain: ChainId) -> Result<()> {
        match name {
            "Broadcast" | "Multicast" => {
                let p = self.get_action_params(2);
                let action = p[0].clone().unwrap_or_default();
                let audit = p[1].clone().unwrap_or_default();
                let level = self.cx.act.get("loglevel").unwrap_or("").to_string();
                let tag = self.cx.act.get("logtag").unwrap_or("").to_string();
                if !audit.is_empty() && audit != "audit" {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid parameter to action {}", name)));
                }
                let target = self.require_audit(&action, &audit, None)?;
                let level = if level == "none" || level.is_empty() { String::new() } else { self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &level, None)? };
                if name == "Broadcast" {
                    let list = if self.cx.family == Family::Ipv4 { "$ALL_BCASTS" } else { "$ALL_ACASTS" };
                    self.chains.add_commands(chain, &[&format!("for address in {}; do", list)]);
                    self.chains.incr_cmd_level(chain);
                    if !level.is_empty() {
                        self.chains.log_irule_limit(&mut self.cx.here(), chain, &LogRule::new(&level, "Broadcast", &action, &tag), vec![Match::d("$address")])?;
                    }
                    self.chains.add_ijump(chain, Jump::J, target.as_str(), vec![Match::d("$address")])?;
                    self.chains.decr_cmd_level(chain);
                    self.chains.add_commands(chain, &["done"]);
                } else {
                    let dest = if self.cx.family == Family::Ipv4 { crate::ipaddrs::IPV4_MULTICAST } else { crate::ipaddrs::IPV6_MULTICAST };
                    if !level.is_empty() {
                        self.chains.log_irule_limit(&mut self.cx.here(), chain, &LogRule::new(&level, "Multicast", &action, &tag), vec![Match::d(dest)])?;
                    }
                    self.chains.add_ijump(chain, Jump::J, target.as_str(), vec![Match::d(dest)])?;
                }
                Ok(())
            }
            "Limit" => self.builtin_limit(chain),
            "DropSmurfs" => self.builtin_dropsmurfs(chain),
            "forwardUPnP" => {
                self.chains.set_optflags(chain, OptFlags::DONT_OPTIMIZE);
                self.chains.add_commands(chain, &[super::common::FORWARD_UPNP_RULES]);
                Ok(())
            }
            "AutoBL" => {
                let p = self.get_action_params(7);
                let g = |i: usize| p[i].clone().unwrap_or_default();
                let num = |v: &str, nonzero: bool| !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) && (!nonzero || v.parse::<u64>().map(|n| n > 0).unwrap_or(false));
                if g(0).is_empty() {
                    return Err(self.err(ErrorKind::Missing, "The event name parameter to AutoBL is required"));
                }
                if !num(&g(1), true) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid interval ({}) passed to AutoBL", g(1))));
                }
                if !num(&g(3), false) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid successive interval ({}) passed to AutoBL", g(3))));
                }
                if !num(&g(2), true) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid packet count ({}) passed to AutoBL", g(2))));
                }
                if !num(&g(4), true) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid blacklist time ({}) passed to AutoBL", g(4))));
                }
                self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &g(6), None)?;
                Ok(())
            }
            "IfEvent" => self.builtin_ifevent(),
            "SetEvent" | "ResetEvent" => self.builtin_setevent(name == "SetEvent"),
            other => Err(self.err(ErrorKind::Undefined, format!("Unknown ?BUILTIN action ({})", other))),
        }
    }

    fn action_logging(&self) -> Result<(String, String)> {
        let level = self.cx.act.get("loglevel").unwrap_or("").to_string();
        let tag = self.cx.act.get("logtag").unwrap_or("").to_string();
        let level = if level == "none" || level.is_empty() { String::new() } else { self.cx.cfg.conf.validate_level(&self.cx.cfg.caps, &level, None)? };
        Ok((level, tag))
    }

    fn builtin_limit(&mut self, chain: ChainId) -> Result<()> {
        let p = self.get_action_params(3);
        let (level, tag) = self.action_logging()?;
        let mut param: Vec<String> = p.iter().map(|x| x.clone().unwrap_or_default()).collect();
        let mut tag = tag;
        if param.concat().is_empty() {
            param = tag.split(',').map(str::to_string).collect();
            tag = param[0].clone();
        }
        if param.len() != 3 {
            return Err(self.err(ErrorKind::InvalidValue, "Limit rules must include <set name>,<max connections>,<interval> as the log tag or as parameters"));
        }
        for v in &param[1..3] {
            if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit()) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Max connections and interval in Limit rules must be numeric (Limit:{}:{})", if level.is_empty() { "none" } else { &level }, tag)));
            }
        }
        let set = param[0].clone();
        let count: u64 = param[1].parse::<u64>().unwrap_or(0) + 1;
        self.require_capability(Cap::RecentMatch, "Limit rules", false)?;
        self.warn("The Limit action is deprecated in favor of per-IP rate limiting using the RATE LIMIT column");
        self.chains.add_ijump(chain, Jump::None, "", vec![Match::module("recent", format!("--name {} --set", set))])?;
        // The raw level is 'none' (not '') for an unlogged action.
        let rawlevel = self.cx.act.get("loglevel").unwrap_or("").to_string();
        if !rawlevel.is_empty() {
            let name = format!("{}%", self.chains.get(chain).name);
            let x = self.chains.new_chain(Table::Filter, &name)?;
            self.chains.log_irule_limit(&mut self.cx.here(), x, &LogRule::new(&level, "", "DROP", &tag), vec![])?;
            self.chains.add_ijump(x, Jump::J, "DROP", vec![])?;
            self.chains.add_ijump(chain, Jump::J, crate::chains::To::Chain(x), vec![Match::module("recent", format!("--name {} --update --seconds {} --hitcount {}", set, param[2], count))])?;
        } else {
            self.chains.add_ijump(chain, Jump::J, "DROP", vec![Match::module("recent", format!("--update --name {} --seconds {} --hitcount {}", set, param[2], count))])?;
        }
        self.chains.add_ijump(chain, Jump::J, "ACCEPT", vec![])?;
        Ok(())
    }

    // The log chain is always created: an unlogged action has the level '',
    // which is not '-'.
    fn builtin_dropsmurfs(&mut self, chain: ChainId) -> Result<()> {
        let audit = self.get_action_params(1)[0].clone().unwrap_or_default();
        let (level, tag) = self.action_logging()?;
        let table = self.chains.get(chain).table;
        let seq = self.chains.next_seq(table.name()) - 1;
        let lc = self.chains.ensure_chain(table, &format!("~log{}", seq))?;
        let cname = self.chains.get(chain).name.clone();
        self.chains.log_irule_limit(&mut self.cx.here(), lc, &LogRule::new(&level, &cname, "DROP", &tag), vec![])?;
        if !audit.is_empty() {
            if audit != "audit" {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid argument ({}) to DropSmurfs", audit)));
            }
            self.require_capability(Cap::AuditTarget, "Passing 'audit' to the DropSmurfs action", true)?;
            self.chains.add_ijump(lc, Jump::J, "AUDIT --type DROP", vec![])?;
        }
        self.chains.add_ijump(lc, Jump::J, "DROP", vec![])?;
        let target = crate::chains::To::Chain(lc);
        if self.cx.cfg.caps.feature(Cap::Addrtype) {
            self.chains.add_ijump(chain, Jump::J, "RETURN", vec![Match::s(if self.cx.family == Family::Ipv4 { "0.0.0.0" } else { "::" })])?;
            self.chains.add_ijump(chain, Jump::G, crate::chains::To::Chain(lc), vec![Match::module("addrtype", "--src-type BROADCAST")])?;
        } else {
            self.chains.add_commands(chain, &[if self.cx.family == Family::Ipv4 { "for address in $ALL_BCASTS; do" } else { "for address in $ALL_ACASTS; do" }]);
            self.chains.incr_cmd_level(chain);
            self.chains.add_ijump(chain, Jump::G, crate::chains::To::Chain(lc), vec![Match::s("$address")])?;
            self.chains.decr_cmd_level(chain);
            self.chains.add_commands(chain, &["done"]);
        }
        let mc = if self.cx.family == Family::Ipv4 { "224.0.0.0/4" } else { crate::ipaddrs::IPV6_MULTICAST };
        self.chains.add_ijump(chain, Jump::G, target, vec![Match::s(mc)])?;
        Ok(())
    }

    fn check_event_name(&self, event: &str) -> Result<()> {
        if event.is_empty() {
            return Err(self.err(ErrorKind::Missing, "An event name is required"));
        }
        // A letter or `_`, then letters, digits, `_` and `-`.
        let ok = event.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && event.chars().skip(1).all(|c| c.is_alphanumeric() || c == '_' || c == '-');
        if !ok {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid event name ({})", event)));
        }
        Ok(())
    }

    fn set_action_name_to_caller(&mut self) {
        let caller = self.cx.act.get("caller").unwrap_or("").to_string();
        self.cx.act.set("chain", caller.clone());
        self.chains.action_chain = caller;
    }

    /// A rule of an event action: `target` with `matches` (and the
    /// caller's matches `matches1`).
    fn helper_matches(&mut self, target: &str, matches: Vec<Match>, matches1: Vec<Match>) -> Result<()> {
        let m1 = self.merge_matches(&matches1.into())?;
        let m = self.merge_matches(&matches.into())?;
        self.add_action_rule(target, m, "", m1)
    }

    /// An INLINE rule of an event action, given as inline matches with
    /// their `-j` part.
    fn helper_inline(&mut self, matches: &str) -> Result<()> {
        let m = format!("{} ", matches.trim_end());
        self.add_action_inline_rule("INLINE", &m, Vec::new())
    }

    fn add_action_inline_rule(&mut self, target: &str, matches: &str, m1: Vec<Match>) -> Result<()> {
        self.rules.inline_matches = matches.trim_end().to_string();
        self.rules.helper_inline = true;
        let r = self.add_action_rule(target, Vec::new(), "", m1);
        self.rules.helper_inline = false;
        r
    }

    fn builtin_setevent(&mut self, set: bool) -> Result<()> {
        let p = self.get_action_params(4);
        let g = |i: usize| p[i].clone().unwrap_or_default();
        let (event, mut action, destination, disposition) = (g(0), g(1), g(2), g(3));
        self.require_capability(Cap::RecentMatch, "Use of events", true)?;
        self.require_capability(Cap::MarkAnywhere, "Use of events", true)?;
        self.check_event_name(&event)?;
        if destination != "src" && destination != "dst" {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Src or Dest ({})", destination)));
        }
        if !disposition.is_empty() {
            self.cx.act.set("disposition", disposition.clone());
            self.chains.action_disposition = disposition;
        }
        self.set_action_name_to_caller();
        if self.rules.targets.get(&action).copied().unwrap_or_default().contains(TargetType::NATRULE) {
            self.helper_matches(&format!("{}-", action), Vec::new(), Vec::new())?;
            action = "ACCEPT".into();
        }
        let cmd = if set { "--set" } else { "--remove" };
        let dir = if destination == "dst" { "--rdest" } else { "--rsource" };
        self.helper_matches(&action, Vec::new(), vec![Match::of("recent", &format!("--name {} {} {}", event, cmd, dir))])
    }

    fn builtin_ifevent(&mut self) -> Result<()> {
        let p = self.get_action_params(7);
        let g = |i: usize| p[i].clone().unwrap_or_default();
        let (event, mut action, duration, hitcount, destination, command, disposition) = (g(0), g(1), g(2), g(3), g(4), g(5), g(6));
        self.check_event_name(&event)?;
        let mut duration = if !duration.is_empty() {
            if !duration.chars().all(|c| c.is_ascii_digit()) {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid time limit ({})", duration)));
            }
            format!("--seconds {} ", duration)
        } else {
            String::new()
        };
        if hitcount.is_empty() || !hitcount.chars().all(|c| c.is_ascii_digit()) {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid hit count ({})", hitcount)));
        }
        if destination != "src" && destination != "dst" {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Src or Dest ({})", destination)));
        }
        let srcdst = if destination == "src" { "--rsource" } else { "--rdest" };
        let mut parts = command.split(':');
        let mut cmd = match parts.next().unwrap_or("") {
            "check" => EventCmd::CHECK,
            "update" => EventCmd::UPDATE,
            "reset" => EventCmd::RESET,
            _ => EventCmd::empty(),
        };
        if !cmd.intersects(EventCmd::CHECK | EventCmd::UPDATE | EventCmd::RESET) {
            return Err(self.err(ErrorKind::InvalidValue, "Command must be 'check', 'update' or 'reset"));
        }
        for o in parts {
            let bit = match o {
                "reap" => EventCmd::REAP,
                "ttl" => EventCmd::TTL,
                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid command option ({})", o))),
            };
            if cmd.contains(bit) {
                self.warn(&format!("Duplicate command ({})", o));
            } else {
                cmd |= bit;
            }
        }
        if !disposition.is_empty() {
            self.cx.act.set("disposition", disposition.clone());
            self.chains.action_disposition = disposition;
        }
        self.set_action_name_to_caller();
        self.require_capability(Cap::RecentMatch, "Use of events", true)?;
        if cmd.contains(EventCmd::REAP) {
            self.require_capability(Cap::ReapOption, "The 'reap' option", true)?;
            if duration.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, format!("{}reap requires a time limit", cmd.bits())));
            }
            duration.push_str("--reap ");
        }
        if cmd.contains(EventCmd::TTL) {
            duration.push_str("--rttl ");
        }
        if self.rules.targets.get(&action).copied().unwrap_or_default().contains(TargetType::NATRULE) {
            self.helper_matches(&format!("{}-", action), vec![Match::of("recent", &format!("--rcheck {}--hitcount {}", duration, hitcount))], Vec::new())?;
            action = "ACCEPT".into();
        }
        if cmd.contains(EventCmd::RESET) {
            self.require_capability(Cap::MarkAnywhere, "\"reset\"", true)?;
            let mark = self.cx.cfg.conf.globals.event_mark;
            if mark & 0xffff_ffff == 0 {
                return Err(self.err(ErrorKind::InvalidValue, "The mark layout does not permit resetting of events"));
            }
            self.helper_inline(&format!("-j MARK --and-mark {}", crate::domatch::in_hex(!mark & 0xffff_ffff)))?;
            let m = crate::domatch::in_hex(mark);
            let t = format!("-m recent --rcheck {}--hitcount {} --name {} {} -j MARK --or-mark {}", duration, hitcount, event, srcdst, m);
            self.helper_inline(&t)?;
            let matches = vec![Match::of("mark", &format!("--mark {}/{}", m, m)), Match::of("recent", &format!("--remove --name {} {}", event, srcdst))];
            self.helper_matches(&action, matches, Vec::new())
        } else if cmd.contains(EventCmd::UPDATE) {
            self.helper_matches(&action, vec![Match::of("recent", &format!("--update {}--hitcount {} --name {} {}", duration, hitcount, event, srcdst))], Vec::new())
        } else {
            self.helper_matches(&action, vec![Match::of("recent", &format!("--rcheck {}--hitcount {} --name {} {}", duration, hitcount, event, srcdst))], Vec::new())
        }
    }

    // ---- state handling for state=... actions ------------------------------------------

    /// Is the passed connection state compatible with the current section?
    /// 0: no rule; 1: rule with state match; 2: rule without.
    pub fn check_state(&mut self, state: &str) -> Result<u32> {
        if self.rules.section == Some(Section::Blacklist) {
            let bs = self.cx.cfg.conf.globals.blacklist_states.clone();
            if bs == "ALL" {
                return Ok(1);
            }
            if bs == state {
                return Ok(2);
            }
            return Ok(if bs.split(',').any(|s| s == state) { 1 } else { 0 });
        }
        let Some(chainref) = self.rules.act_chain else { return Ok(1) };
        let name = self.chains.get(chainref).name.clone();
        if let Some(c) = name.chars().next().filter(|c| matches!(c, '+' | '_' | '&')) {
            let want = match c {
                '+' => "RELATED",
                '_' => "INVALID",
                _ => "UNTRACKED",
            };
            return Ok(if state == want { 2 } else { 0 });
        }
        let rules = self.chains.get(chainref).as_rules();
        let has_sections = rules.is_some_and(|r| !r.sections.is_empty());
        let is_rules_chain = rules.is_some_and(|r| !r.sections.is_empty() || r.policy_chain.is_some() || r.sourcezone.len() + r.destzone.len() > 0);
        let passed = rules.is_some_and(|r| r.sections.contains(state));
        if state == "ESTABLISHED" {
            return Ok(if passed {
                0
            } else if self.rules.section == Some(Section::Established) {
                2
            } else {
                1
            });
        }
        let target_set = match state {
            "INVALID" => !self.cx.cfg.conf.globals.invalid_target.is_empty(),
            "UNTRACKED" => !self.cx.cfg.conf.globals.untracked_target.is_empty(),
            "RELATED" => !self.cx.cfg.conf.globals.related_target.is_empty(),
            _ => false,
        };
        if matches!(state, "INVALID" | "UNTRACKED" | "RELATED") && target_set && passed {
            let ch = self.rules.statetable.get(state).map(|e| e.char).unwrap_or('_');
            return match self.chains.find(Table::Filter, &format!("{}{}", ch, name)) {
                Some(sc) => Ok(if self.chains.get(sc).optflags.contains(OptFlags::RETURNS) || self.chains.get(sc).rules.iter().any(|r| r.target.name() == "RETURN") { 1 } else { 0 }),
                None => Ok(0),
            };
        }
        if matches!(self.rules.section, Some(Section::New | Section::PolicyAction)) {
            if state == "NEW" {
                for s in ["INVALID", "UNTRACKED"] {
                    if self.check_state(s)? != 0 {
                        return Ok(1);
                    }
                }
                Ok(2)
            } else {
                Ok(matches!(state, "INVALID" | "UNTRACKED") as u32)
            }
        } else if is_rules_chain && has_sections {
            Ok(if self.rules.section.is_some_and(|s| state == s.name()) { 2 } else { 1 })
        } else {
            Ok(1)
        }
    }

    /// May be called by (inline) action bodies to generate a rule.
    pub fn add_action_rule(&mut self, target: &str, matches: Vec<Match>, isstatematch: &str, matches1: Vec<Match>) -> Result<()> {
        let action = self.cx.act.action.clone();
        let chainref = self.rules.act_chain.ok_or_else(|| self.err(ErrorKind::Syntax, "internal error: no action chain"))?;
        let mut isstate = isstatematch.to_string();
        if !isstate.is_empty() {
            if !self.rules.statematch.is_empty() {
                if self.rules.statematch == isstate {
                    isstate.clear();
                } else {
                    return Ok(());
                }
            } else {
                self.rules.statematch = isstate.clone();
            }
        }
        if !self.rules.helper_inline {
            self.rules.inline_matches.clear();
        }
        let aref = self.rules.actions.get(&action).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown action ({})", action)))?;
        let sup = format!("{}:{}:{}", self.cx.act.chain(), self.cx.act.get("loglevel").unwrap_or(""), self.cx.act.get("logtag").unwrap_or(""));
        let t = merge_levels(&sup, target)?;
        let result = if aref.kind == ActionKind::Inline {
            let cols = self.rules.columns.clone();
            self.process_rule(Some(chainref), matches, matches1, &t, "", cols)?
        } else if self.rules.targets.get(target).copied().unwrap_or_default().contains(TargetType::NATRULE) {
            // The invocation's column when it is given and not empty, else the one of
            // the NAT columns
            let cols = &self.rules.columns;
            let nc = &self.rules.nat_columns;
            let c = Cols { dest: merge_column(&nc.dest, &cols.dest), proto: merge_column(&nc.proto, &cols.proto), ports: merge_column(&nc.ports, &cols.ports), ..Cols::default() };
            self.process_rule(Some(chainref), matches, matches1, &t, "", c)?
        } else {
            self.process_rule(Some(chainref), matches, matches1, &t, "", Cols::default())?
        };
        self.rules.actionresult = self.rules.actionresult || result;
        if !isstate.is_empty() {
            self.rules.statematch.clear();
        }
        Ok(())
    }

    // ---- macros and inline actions ----------------------------------------------------

    /// Expand a macro rule from the rules file.
    pub fn process_macro(&mut self, macro_name: &str, chainref: Option<ChainId>, target: &str, inv: Invocation) -> Result<bool> {
        let Invocation { matches, matches1, param, c } = inv;
        let mut generated = false;
        let mut param = param.to_string();
        let macrofile = self.rules.macros.get(macro_name).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown macro ({})", macro_name)))?;
        let save_matches = format!("{} ", self.rules.inline_matches);
        self.cx.diag.progress(&format!("..Expanding Macro {}...", macrofile));
        let nocomment = !self.cx.reader.comment.is_empty() || !self.cx.cfg.caps.feature(Cap::Comments);
        let caller_at = self.cx.push_open(FrameKind::Macro(macro_name.to_string()), &macrofile, nocomment)?;
        // macro_comment
        if self.cx.reader.comment.is_empty() && self.cx.cfg.caps.feature(Cap::Comments) && self.cx.cfg.conf.autocomment {
            self.cx.reader.comment = macro_name.to_string();
        }
        self.sync_comment();
        while let Some(l) = self.read_line()? {
            let mut sp = split_line(&l.text, "macro file", &RULE_COLUMNS, &SplitOpts { nopad: &[("DEFAULT", 2), ("DEFAULTS", 2)], inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, comments_allowed: true, have_comments: self.cx.cfg.caps.feature(Cap::Comments), ..Default::default() })?;
            self.rules.inline_matches = sp.inline_matches.clone();
            let (mtarget, m) = Cols::take(&mut sp);
            let Some(mut mtarget) = mtarget else {
                return Err(self.err(ErrorKind::Missing, "TARGET must be specified"));
            };
            if mtarget == "DEFAULT" || mtarget == "DEFAULTS" {
                if param.is_empty() {
                    // the parameter as written: `-` is a parameter too
                    param = m.source.unwrap_or_else(|| "-".to_string());
                }
                continue;
            }
            mtarget = merge_levels(target, &mtarget)?;
            if mtarget == "PARAM" || mtarget.starts_with("PARAM:") {
                if param.is_empty() {
                    return Err(self.err(ErrorKind::Missing, "PARAM requires a parameter to be supplied in macro invocation"));
                }
                mtarget = substitute_param(&param, &mtarget)?;
            }
            let action = isolate_basic_target(&mtarget)?;
            if !self.actiontype(&action).intersects(TargetType::ACTION | TargetType::STANDARD | TargetType::NATRULE | TargetType::MACRO | TargetType::CHAIN) {
                return Err(self.err(ErrorKind::Undefined, format!("Invalid Action ({}) in macro", mtarget)));
            }
            for cols in self.merge_body_columns(&m, &c)? {
                let g = self.process_rule(chainref, matches.clone(), matches1.clone(), &mtarget, &param, cols)?;
                generated |= g;
                self.rules.inline_matches = save_matches.clone();
            }
        }
        self.pop_open(caller_at)?;
        self.sync_comment();
        self.cx.diag.progress(&format!("..End Macro {}", macrofile));
        Ok(generated)
    }

    /// The rules of a line of a macro or inline action body: its columns
    /// merged with the invocation's, one rule per element of its PROTO and
    /// USER lists (a `-` element is not given).
    fn merge_body_columns(&self, m: &Cols, c: &Cols) -> Result<Vec<Cols>> {
        let msource = self.macro_column(m.source.as_deref(), c.source.as_deref(), c.dest.as_deref(), true);
        let mdest = self.macro_column(m.dest.as_deref(), c.source.as_deref(), c.dest.as_deref(), false);
        let protos = split_column_list(m.proto.as_deref(), "Protocol")?;
        let users = split_column_list(m.user.as_deref(), "User/Group")?;
        let mut out = Vec::new();
        for mp in &protos {
            for mu in &users {
                out.push(Cols {
                    source: msource.clone(),
                    dest: mdest.clone(),
                    proto: merge_column(mp, &c.proto),
                    ports: merge_column(&m.ports, &c.ports),
                    sports: merge_column(&m.sports, &c.sports),
                    origdest: merge_column(&m.origdest, &c.origdest),
                    rate: merge_column(&m.rate, &c.rate),
                    user: merge_column(mu, &c.user),
                    mark: merge_column(&m.mark, &c.mark),
                    connlimit: merge_column(&m.connlimit, &c.connlimit),
                    time: merge_column(&m.time, &c.time),
                    headers: merge_column(&m.headers, &c.headers),
                    condition: merge_column(&m.condition, &c.condition),
                    helper: merge_column(&m.helper, &c.helper),
                    wildcard: c.wildcard,
                });
            }
        }
        Ok(out)
    }

    /// Merge a SOURCE/DEST column of a macro/inline body with the
    /// invocation's: the invocation's when the body's is not given, empty
    /// when the body's is empty (`source=""`); `SOURCE` and `DEST` (with an
    /// optional `:address`) name the invocation's columns.
    fn macro_column(&self, body: Option<&str>, source: Option<&str>, dest: Option<&str>, is_source: bool) -> Option<String> {
        let inv = if is_source { source } else { dest };
        let Some(b) = body else {
            return inv.map(str::to_string);
        };
        if b.is_empty() {
            return Some(String::new());
        }
        let after = |r: &str| r.strip_prefix(':').unwrap_or(r).to_string();
        if is_source {
            if let Some(r) = b.strip_prefix("DEST") {
                return merge_macro_source_dest(&after(r), dest);
            }
            let b = b.strip_prefix("SOURCE").map_or_else(|| b.to_string(), after);
            merge_macro_source_dest(&b, inv)
        } else {
            if let Some(r) = b.strip_prefix("SOURCE") {
                return merge_macro_source_dest(&after(r), source);
            }
            let b = if b.contains("DEST") { after(&b.replacen("DEST", "", 1)) } else { b.to_string() };
            merge_macro_source_dest(&b, inv)
        }
    }

    /// Expand an inline action rule.
    pub fn process_inline(&mut self, inline: &str, chainref: ChainId, loglevel: &str, inv: Invocation) -> Result<bool> {
        let Invocation { matches, matches1, param, c } = inv;
        let mut generated = false;
        let mut lv = loglevel.splitn(2, ':');
        let level = lv.next().unwrap_or("").to_string();
        let tag = lv.next().unwrap_or("").to_string();
        let caller = self.chains.get(chainref).name.clone();
        let saved = self.push_action_params(inline, chainref, param, if level.is_empty() { "none" } else { &level }, &tag, &caller)?;
        let def = self.rules.actions.get(inline).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown inline action ({})", inline)))?;
        let save_matches = format!("{} ", self.rules.inline_matches);
        let nolog = def.options.contains(ActionOpts::NOLOG);
        if def.options.contains(ActionOpts::AUDIT) {
            self.setup_audit_action(inline)?;
        }
        self.cx.diag.progress(&format!("..Expanding inline action {}...", def.file));
        let caller_at = self.cx.push_open(FrameKind::Inline(inline.to_string()), &def.file, false)?;
        let save_comment = std::mem::take(&mut self.chains.comment);
        // the inline action's own comment state starts empty (push_comment)
        let saved_reader_comment = std::mem::take(&mut self.cx.reader.comment);
        let _ = saved_reader_comment;
        while let Some(item) = self.read_rule_item()? {
            let l = match item {
                Item::Line(l) => l,
                Item::Builtin(name) => {
                    // a built-in action runs with the invoking rule's columns
                    self.rules.columns = c.clone();
                    self.builtin_action(&name, chainref)?;
                    continue;
                }
                // invariant: as in an action file (process_action)
                Item::Section(s) => unreachable!("?SECTION {} in an inline action file", s),
            };
            let mut sp = split_line(&l.text, "inline action file", &RULE_COLUMNS, &SplitOpts { nopad: &[("DEFAULTS", 2)], inline: true, nft: self.cx.cfg.conf.backend == crate::config::values::Backend::Nftables, comments_allowed: true, have_comments: self.cx.cfg.caps.feature(Cap::Comments), ..Default::default() })?;
            self.rules.inline_matches = sp.inline_matches.clone();
            let (mtarget, m) = Cols::take(&mut sp);
            let Some(mut mtarget) = mtarget else {
                return Err(self.err(ErrorKind::Missing, "TARGET must be specified"));
            };
            if mtarget == "DEFAULTS" {
                let defaults = defaults_list(m.source.as_deref())?;
                self.default_action_params(inline, &defaults)?;
                if let Some(state) = &def.state {
                    let a = self.get_action_params(1)[0].clone().unwrap_or_default();
                    let check = self.check_state(state)?;
                    if check != 0 {
                        let mm = if check == 1 { self.state_imatch(state) } else { Vec::new() };
                        // columns of the invoking rule are the ones in effect
                        self.rules.columns = c.clone();
                        self.add_action_rule(&a, mm, state, Vec::new())?;
                    }
                }
                continue;
            }
            if !nolog {
                let sup = format!("{}:{}:{}", self.cx.act.chain(), self.cx.act.get("loglevel").unwrap_or(""), self.cx.act.get("logtag").unwrap_or(""));
                mtarget = merge_levels(&sup, &mtarget)?;
            }
            let action = isolate_basic_target(&mtarget)?;
            if !self.actiontype(&action).intersects(TargetType::ACTION | TargetType::STANDARD | TargetType::NATRULE | TargetType::MACRO | TargetType::CHAIN | TargetType::INLINE | TargetType::INLINERULE) {
                return Err(self.err(ErrorKind::Undefined, format!("Invalid Action ({}) in inline action", mtarget)));
            }
            for cols in self.merge_body_columns(&m, &c)? {
                let g = self.process_rule(Some(chainref), matches.clone(), matches1.clone(), &mtarget, param, cols)?;
                generated |= g;
                self.rules.inline_matches = save_matches.clone();
            }
        }
        self.chains.comment = save_comment;
        self.pop_open(caller_at)?;
        self.sync_comment();
        self.cx.diag.progress(&format!("..End inline action {}", def.file));
        self.pop_action_params(saved);
        Ok(generated)
    }
}

/// Names an action may not have.
pub fn reserved_name(name: &str) -> bool {
    matches!(name, "none" | "all" | "any" | "SOURCE" | "DEST" | "NONE" | "ALL") || name.starts_with("PARAM")
}

/// The kind of a new action chain.
fn action_chain(normalized: &str) -> ChainKind {
    ChainKind::Action(ActionChain { action: normalized.to_string(), allowedchains: MangleChains::ALLCHAINS | MangleChains::REALPREROUTING | MangleChains::ACTIONCHAIN })
}

#[allow(dead_code)]
fn _unused(_: Vec<String>) -> Result<Vec<String>> {
    split_paren_args("", "x")
}

#[cfg(test)]
mod tests {
    use crate::compiler::tests_support::{case_ctx_with, case_error, case_error_nftables};

    fn rules(line: &str) -> String {
        format!("?SECTION NEW\n{}\tnet\t$FW\ttcp\t22\n", line)
    }

    /// AutoBL's parameter errors show the value that was given.
    #[test]
    fn autobl_messages_show_the_value() {
        for (line, msg) in [
            ("AutoBL(SSH,60,5,x,300,DROP,info)", "Invalid successive interval (x) passed to AutoBL"),
            ("AutoBL(SSH,60,5,-1,300,DROP,info)", "Invalid successive interval (-1) passed to AutoBL"),
            ("AutoBL(SSH,y,5,2,300,DROP,info)", "Invalid interval (y) passed to AutoBL"),
        ] {
            let text = rules(line);
            let files = [("rules", text.as_str())];
            for e in [case_error("v4-builtins", &files), case_error_nftables("v4-builtins", &files)] {
                assert!(e.ends_with(msg), "{}: {}", line, e);
            }
        }
    }

    /// An event name starts with a letter or `_`; the other characters are
    /// letters, digits, `_` and `-`. The same check applies to IfEvent,
    /// SetEvent, ResetEvent and AutoBL (whose body uses them).
    #[test]
    fn event_names() {
        // (a backslash or a backquote cannot appear in an entry at all)
        for name in ["[x", "]x", "^x", "1x", "-x", "x.y"] {
            for action in ["IfEvent({},ACCEPT,10,1)", "SetEvent({})", "ResetEvent({})", "AutoBL({})"] {
                let line = action.replace("{}", name);
                let text = rules(&line);
                let files = [("rules", text.as_str())];
                for e in [case_error("v4-builtins", &files), case_error_nftables("v4-builtins", &files)] {
                    assert!(e.contains(&format!("Invalid event name ({}", name)), "{}: {}", line, e);
                }
            }
        }
        for name in ["x", "_x", "Ev-1_b", "Z9"] {
            for action in ["IfEvent({},ACCEPT,10,1)", "SetEvent({})", "ResetEvent({})", "AutoBL({})"] {
                let line = action.replace("{}", name);
                let (mut c, _d) = case_ctx_with("v4-builtins", &[("rules", &rules(&line))]);
                let preview = crate::compiler::compile_to_preview(&mut c).unwrap();
                assert!(preview.contains(&format!("--name {} ", name)), "{}: {}", line, preview);
            }
        }
    }
}
