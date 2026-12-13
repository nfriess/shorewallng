// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from Shorewall 5.2.9, (c) Tom Eastep and contributors.
//! Actions, inline actions and macros (Perl: Rules.pm, "functions moved from the Actions module").

use super::*;
use crate::chains::{ChainId, Jump, Match, Table};
use crate::config::columns::{split_line, split_list, split_list3, SplitOpts};
use crate::config::reader::{opt, Item};
use crate::config::vars::ActParams;
use crate::context::Ctx;
use crate::diag::{Error, ErrorKind, Result};
use crate::family::Family;
use std::path::PathBuf;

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

impl Ctx {
    /// Locate `action.NAME` or `macro.NAME`: first in the CONFIG_PATH directories, then in their
    /// `Actions/` or `Macros/` subdirectories (plan 6.2).
    pub fn find_asset(&self, sub: &str, fname: &str) -> Option<PathBuf> {
        for d in &self.config_path.dirs {
            let f = d.join(fname);
            if f.is_file() {
                return Some(f);
            }
        }
        for d in &self.config_path.dirs {
            let f = d.join(sub).join(fname);
            if f.is_file() {
                return Some(f);
            }
        }
        None
    }

    /// Copy the reader's `?COMMENT` into the chain table so new rules carry it.
    pub fn sync_comment(&mut self) {
        self.chains.comment = self.reader.comment.clone();
    }

    /// Read a line of the open file (comments synchronized).
    pub fn read_line(&mut self) -> Result<Option<Item>> {
        let r = self.read(opt::NORMAL_READ)?;
        self.sync_comment();
        Ok(r)
    }

    fn unsupported_here(&self, what: impl Into<String>) -> Error {
        Error::unsupported(what).locate(self.location.as_ref())
    }

    // Perl: Config.pm::push_action_params
    pub fn push_action_params(&mut self, action: &str, chain: ChainId, parms: &str, loglevel: &str, logtag: &str, caller: &str) -> Result<SavedParams> {
        let parms = split_params(parms).map_err(|e| e.locate(self.location.as_ref()))?;
        let saved = SavedParams { act: self.act.clone(), act_chain: self.rules.act_chain, action_chain: self.chains.action_chain.clone(), action_disposition: self.chains.action_disposition.clone() };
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
        a.call_file = self.location.as_ref().map(|l| l.file.clone()).unwrap_or_default();
        a.call_line = self.location.as_ref().map(|l| l.line).unwrap_or(0);
        let name: String = self.chains.get(chain).name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
        a.set("chain", name.clone());
        self.act = a;
        self.rules.act_chain = Some(chain);
        self.chains.action_chain = name;
        self.chains.action_disposition = String::new();
        Ok(saved)
    }

    // Perl: Config.pm::pop_action_params
    pub fn pop_action_params(&mut self, saved: SavedParams) -> PopResult {
        let r = PopResult { modified: self.act.modified, used_caller: self.act.used_caller };
        self.act = saved.act;
        self.rules.act_chain = saved.act_chain;
        self.chains.action_chain = saved.action_chain;
        self.chains.action_disposition = saved.action_disposition;
        r
    }

    // Perl: Config.pm::default_action_params
    pub fn default_action_params(&mut self, action: &str, defaults: &[String]) -> Result<()> {
        let mut i = 1;
        for val in defaults {
            let cur = self.act.get(&i.to_string()).unwrap_or("").to_string();
            if cur.is_empty() {
                self.act.set(&i.to_string(), val.clone());
            }
            i += 1;
        }
        if self.act.get(&i.to_string()).is_some() {
            return Err(self.err(ErrorKind::InvalidValue, format!("Too Many arguments to action {}", action)));
        }
        Ok(())
    }

    // Perl: Config.pm::get_action_params
    pub fn get_action_params(&self, num: usize) -> Vec<Option<String>> {
        (1..=num)
            .map(|i| {
                self.act.get(&i.to_string()).map(|v| {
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

    // Perl: Config.pm::setup_audit_action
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
                self.act.set("1", format!("A_{}", target));
            }
        }
        Ok(())
    }

    // ---- processing of the actions files -----------------------------------------

    /// Read actions.std and actions.
    // Perl: Rules.pm::process_actions
    pub fn process_actions(&mut self) -> Result<()> {
        self.diag.progress2("Locating Action Files...");
        let reject_action = self.conf.str("REJECT_ACTION").to_string();
        for file in ["actions.std", "actions"] {
            if !self.open_file(file, 2, false, false, 1)? {
                continue;
            }
            while let Some(item) = self.read_line()? {
                let Item::Line(l) = item else { continue };
                let sp = split_line(&l.text, "action file", &["action", "options"], &SplitOpts { inline: true, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
                let mut action = sp.columns[0].clone();
                let options = sp.columns[1].clone();
                let mut kind = if action == reject_action && !reject_action.is_empty() { ActionKind::Inline } else { ActionKind::Action };
                let mut opts = if kind == ActionKind::Inline { NOLOG_OPT } else { 0 };
                let mut state = String::new();
                let mut proto = String::new();
                let mut dport = String::new();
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
                if options != "-" {
                    for o in split_list(&options, "option").map_err(|e| e.locate(self.location.as_ref()))? {
                        if let Some(s) = o.strip_prefix("state=") {
                            if !matches!(s, "NEW" | "ESTABLISHED" | "RELATED" | "INVALID" | "UNTRACKED") {
                                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid option ({})", o)));
                            }
                            if file == "actions.std" {
                                state = s.to_string();
                            } else {
                                return Err(self.err(ErrorKind::InvalidValue, "The 'state' option is reserved for use in the actions.std file"));
                            }
                        } else if let Some(p) = o.strip_prefix("proto=") {
                            let n = crate::ipaddrs::resolve_proto(self.family, p).map_err(|e| e.locate(self.location.as_ref()))?;
                            match n {
                                Some(n) if n != 0 => proto = n.to_string(),
                                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Unknown Protocol ({})", p))),
                            }
                        } else if let Some(d) = o.strip_prefix("dport=") {
                            if proto.is_empty() {
                                return Err(self.err(ErrorKind::InvalidValue, "The 'dport' option requires the 'proto' option"));
                            }
                            dport = d.to_string();
                        } else {
                            opts |= match o.as_str() {
                                "inline" => INLINE_OPT,
                                "noinline" => NOINLINE_OPT,
                                "nolog" => NOLOG_OPT,
                                "builtin" => BUILTIN_OPT,
                                "raw" => RAW_OPT,
                                "mangle" => MANGLE_OPT,
                                "filter" => FILTER_OPT,
                                "nat" => NAT_OPT,
                                "terminating" => TERMINATING_OPT,
                                "audit" => AUDIT_OPT,
                                "logjump" => LOGJUMP_OPT,
                                "section" => SECTION_OPT,
                                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid option ({})", o))),
                            };
                        }
                    }
                    if kind != ActionKind::Inline && opts & INLINE_OPT != 0 {
                        kind = ActionKind::Inline;
                    }
                    if (opts & NOINLINE_OPT != 0 && kind == ActionKind::Inline) || (opts & INLINE_OPT != 0 && opts & BUILTIN_OPT != 0) {
                        return Err(self.err(ErrorKind::InvalidValue, format!("Conflicting OPTIONS ({})", options)));
                    }
                }
                let existing = self.rules.targets.get(&action).copied().unwrap_or(0);
                if existing != 0 && !self.rules.actions.contains_key(&action) {
                    // a builtin target or a user-defined builtin
                    if existing & (super::targets::ACTION | super::targets::INLINE) == 0 {
                        self.warn(&format!("Duplicate Action Name ({}) Ignored", action));
                    }
                    continue;
                }
                if let Some(old) = self.rules.actions.get(&action).cloned() {
                    if old.kind == ActionKind::Action && kind == ActionKind::Inline {
                        if old.options & NOINLINE_OPT != 0 {
                            self.warn(&format!("'inline' option ignored on action {} -- that action may not be in-lined", action));
                            continue;
                        }
                        if proto.is_empty() {
                            proto = old.proto.clone();
                        }
                        if dport.is_empty() {
                            dport = old.dport.clone();
                        }
                        self.rules.actions.shift_remove(&action);
                    } else if old.kind == ActionKind::Inline && kind == ActionKind::Action && opts & NOINLINE_OPT != 0 {
                        if proto.is_empty() {
                            proto = old.proto.clone();
                        }
                        if dport.is_empty() {
                            dport = old.dport.clone();
                        }
                        self.rules.actions.shift_remove(&action);
                    } else {
                        continue;
                    }
                }
                use super::targets as tg;
                if opts & BUILTIN_OPT != 0 {
                    if !proto.is_empty() {
                        self.warn("The 'proto' option has no effect when specified on a builtin action");
                    }
                    let mut at = tg::USERBUILTIN | tg::OPTIONS;
                    if opts & MANGLE_OPT != 0 {
                        at |= tg::MANGLE_TABLE;
                    }
                    if opts & RAW_OPT != 0 {
                        at |= tg::RAW_TABLE;
                    }
                    if opts & NAT_OPT != 0 {
                        at |= tg::NAT_TABLE;
                    }
                    if opts & FILTER_OPT != 0 || opts & (MANGLE_OPT | RAW_OPT | NAT_OPT) == 0 {
                        at |= tg::FILTER_TABLE;
                    }
                    *self.rules.builtin_target.entry(action.clone()).or_insert(0) |= at;
                    self.rules.targets.insert(action.clone(), at);
                    self.chains.user_builtins.insert(action.clone());
                    if opts & TERMINATING_OPT != 0 {
                        self.chains.terminating.insert(action.clone());
                    }
                    continue;
                }
                if opts & RAW_OPT != 0 {
                    return Err(self.err(ErrorKind::InvalidValue, "The 'raw' table may not be specified for non-builtin actions"));
                }
                let mut ttype = if kind == ActionKind::Inline { tg::INLINE } else { tg::ACTION };
                if opts & MANGLE_OPT != 0 {
                    ttype |= tg::MANGLE_TABLE;
                }
                if opts & NAT_OPT != 0 {
                    if opts & MANGLE_OPT != 0 {
                        return Err(self.err(ErrorKind::InvalidValue, "The 'mangle' and 'nat' options are mutually exclusive"));
                    }
                    ttype |= tg::NAT_TABLE;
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
        self.location = None;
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

    // Perl: Rules.pm::normalize_action
    pub fn normalize_action(&self, action: &str, level: &str, param: &str) -> String {
        let mut it = level.splitn(2, ':');
        let mut lvl = it.next().unwrap_or("").to_string();
        let tag = it.next().unwrap_or("").to_string();
        let logjump = self.rules.actions.get(action).map(|a| a.options & LOGJUMP_OPT != 0).unwrap_or(false);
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

    // Perl: Rules.pm::normalize_action_name
    pub fn normalize_action_name(&self, target: &str) -> Result<String> {
        let (action, loglevel) = split_action(target).map_err(|e| e.locate(self.location.as_ref()))?;
        Ok(self.normalize_action(&action, &loglevel, ""))
    }

    // Perl: Rules.pm::createlogactionchain / createsimpleactionchain / createactionchain
    fn create_action_chain(&mut self, table: Table, normalized: &str) -> Result<ChainId> {
        let parts: Vec<&str> = normalized.splitn(5, ':').collect();
        let (target, level, tag, _caller, param) = (parts[0], parts[1], parts[2], parts[3], parts[4]);
        let simple = level == "none" && tag.is_empty() && param.is_empty();
        let chain;
        if simple {
            let exists = self.chains.find(Table::Filter, target).is_some() || self.chains.find(Table::Nat, target).is_some();
            if !exists {
                let id = self.chains.new_chain(table, target)?;
                self.chains.get_mut(id).referenced = true;
                // Perl: new_action_chain
                self.chains.get_mut(id).allowedchains = super::mangle::ALLCHAINS | super::mangle::REALPREROUTING | super::mangle::ACTIONCHAIN;
                self.chains.get_mut(id).action = Some(normalized.to_string());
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
            // Perl's counter starts undefined, which interpolates as '' ("%Action", then "%Action1", ...)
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
            chain = self.chains.new_chain(table, &format!("%{}{}", name, sfx(n)))?;
            if let Some(a) = self.rules.actions.get_mut(target) {
                a.actchain = n + 1;
            }
            if n + 1 > 99 {
                return Err(self.err(ErrorKind::InvalidValue, format!("Too many invocations of Action {}", target)));
            }
        } else {
            chain = self.chains.new_chain(table, &name)?;
        }
        self.chains.get_mut(chain).referenced = true;
        self.chains.get_mut(chain).allowedchains = super::mangle::ALLCHAINS | super::mangle::REALPREROUTING | super::mangle::ACTIONCHAIN;
        self.chains.get_mut(chain).action = Some(normalized.to_string());
        self.rules.usedactions.insert(normalized.to_string(), chain);
        Ok(chain)
    }

    /// Mark an action as used and create its chain. Returns the chain if it was created by this call.
    // Perl: Rules.pm::use_action
    pub fn use_action(&mut self, table: Table, normalized: &str) -> Result<Option<ChainId>> {
        if self.rules.usedactions.contains_key(normalized) {
            Ok(None)
        } else {
            Ok(Some(self.create_action_chain(table, normalized)?))
        }
    }

    /// Create a policy action chain if it doesn't already exist.
    // Perl: Rules.pm::use_policy_action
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

    // Perl: Rules.pm::find_macro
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

    /// Process the body of an action (Perl: Rules.pm::process_action).
    pub fn process_action(&mut self, wholeaction: &mut String, chainref: &mut ChainId, caller: &str) -> Result<()> {
        let tuple: Vec<String> = wholeaction.splitn(5, ':').map(str::to_string).collect();
        let (action, level, tag, param) = (tuple[0].clone(), tuple[1].clone(), tuple[2].clone(), tuple[4].clone());
        let def = self.rules.actions.get(&action).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown action ({})", action)))?;
        let param = match param.rfind('|') {
            Some(p) => param[p + 1..].to_string(),
            None => param,
        };
        let cname = self.chains.get(*chainref).name.clone();
        use super::targets as tg;
        let def_type = self.rules.targets.get(&action).copied().unwrap_or(0);
        let table = self.chains.get(*chainref).table;
        if def_type & tg::MANGLE_TABLE != 0 {
            if table != Table::Mangle {
                return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may only be used in the mangle file", action)));
            }
        } else if table == Table::Mangle {
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the mangle file", action)));
        }
        if def_type & tg::NAT_TABLE != 0 {
            if table != Table::Nat {
                return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may only be used in the snat file", action)));
            }
        } else if table == Table::Nat {
            return Err(self.err(ErrorKind::InvalidValue, format!("Action {} may not be used in the snat file", action)));
        }
        self.diag.progress2(&format!("Processing {} for chain {}...", def.file, cname));

        let save_matches = format!("{} ", self.rules.inline_matches);
        let saved = self.push_action_params(&action, *chainref, &param, &level, &tag, caller)?;
        let nolog = def.options & (NOLOG_OPT | LOGJUMP_OPT) != 0;
        let actchain = *chainref;

        let nocomment = false;
        self.reader.push_open(&self.config_path, &def.file, 2, true, nocomment, 2)?;
        self.location = self.reader.location();
        self.reader.comment.clear();
        let save_comment = std::mem::take(&mut self.chains.comment);
        if def.options & AUDIT_OPT != 0 {
            self.setup_audit_action(&action)?;
        }
        *self.rules.active.entry(action.clone()).or_insert(0) += 1;
        self.rules.actionstack.push(wholeaction.clone());

        while let Some(item) = self.read_line()? {
            match item {
                Item::Builtin(name) => {
                    self.builtin_action(&name, actchain)?;
                }
                Item::Section(_) => return Err(self.err(ErrorKind::Syntax, "?SECTION is not allowed in an action file")),
                Item::Line(l) if def_type & tg::NAT_TABLE != 0 => {
                    self.process_snat_action_line(&action, actchain, &l.text, nolog)?;
                    self.rules.inline_matches = save_matches.clone();
                }
                Item::Line(l) if def_type & tg::MANGLE_TABLE != 0 => {
                    self.process_mangle_action_line(&action, actchain, &l.text)?;
                    self.rules.inline_matches = save_matches.clone();
                }
                Item::Line(l) => {
                    let sp = split_line(&l.text, "action file", &RULE_COLUMNS, &SplitOpts { nopad: &[("DEFAULTS", 2)], inline: true, comments_allowed: true, have_comments: self.caps.have("COMMENTS")?, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
                    self.rules.inline_matches = sp.inline_matches.clone();
                    let c = sp.columns;
                    let target = c[0].clone();
                    if target == "-" {
                        return Err(self.err(ErrorKind::Missing, "TARGET must be specified"));
                    }
                    if target == "DEFAULTS" {
                        let defaults = split_list(&c[1], "defaults").map_err(|e| e.locate(self.location.as_ref()))?;
                        self.default_action_params(&action, &defaults)?;
                        if !def.state.is_empty() {
                            let a = self.get_action_params(1)[0].clone().unwrap_or_default();
                            let check = self.check_state(&def.state)?;
                            if check != 0 {
                                let m = if check == 1 { self.state_imatch(&def.state) } else { Vec::new() };
                                self.perl_action_helper(&a, m, &def.state, Vec::new())?;
                            }
                        }
                        continue;
                    }
                    let mut cols = Cols { source: c[1].clone(), dest: c[2].clone(), proto: c[3].clone(), ports: c[4].clone(), sports: c[5].clone(), origdest: c[6].clone(), rate: c[7].clone(), user: c[8].clone(), mark: c[9].clone(), connlimit: c[10].clone(), time: c[11].clone(), headers: c[12].clone(), condition: c[13].clone(), helper: c[14].clone(), wildcard: false };
                    let protos = split_list(&c[3], "Protocol").map_err(|e| e.locate(self.location.as_ref()))?;
                    let users = split_list(&c[8], "User/Group").map_err(|e| e.locate(self.location.as_ref()))?;
                    for proto in &protos {
                        for user in &users {
                            cols.proto = proto.clone();
                            cols.user = user.clone();
                            let t = if nolog {
                                target.clone()
                            } else {
                                let sup = format!("{}:{}:{}", self.act.chain(), self.act.get("loglevel").unwrap_or(""), self.act.get("logtag").unwrap_or(""));
                                merge_levels(&sup, &target).map_err(|e| e.locate(self.location.as_ref()))?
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
        self.reader.pop_open()?;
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
                self.chains.get_mut(*chainref).action = Some(renorm.clone());
            }
            self.rules.usedactions.shift_remove(wholeaction.as_str());
            *wholeaction = renorm;
        }
        Ok(())
    }

    // ---- builtin actions ------------------------------------------------------------

    /// Natively implemented actions (the shipped `?BUILTIN` blocks).
    fn builtin_action(&mut self, name: &str, chain: ChainId) -> Result<()> {
        match name {
            "Broadcast" | "Multicast" => {
                let p = self.get_action_params(2);
                let action = p[0].clone().unwrap_or_default();
                let audit = p[1].clone().unwrap_or_default();
                let level = self.act.get("loglevel").unwrap_or("").to_string();
                let tag = self.act.get("logtag").unwrap_or("").to_string();
                if !audit.is_empty() && audit != "audit" {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid parameter to action {}", name)));
                }
                let target = self.require_audit(&action, &audit, None)?;
                let level = if level == "none" || level.is_empty() { String::new() } else { self.conf.validate_level(&self.caps, &level, None).map_err(|e| e.locate(self.location.as_ref()))? };
                if name == "Broadcast" {
                    let list = if self.family == Family::Ipv4 { "$ALL_BCASTS" } else { "$ALL_ACASTS" };
                    self.chains.add_commands(chain, &[&format!("for address in {}; do", list)]);
                    self.chains.incr_cmd_level(chain);
                    if !level.is_empty() {
                        self.chains.log_irule_limit(&level, chain, "Broadcast", &action, &[], &tag, false, vec![Match::d("$address")])?;
                    }
                    self.chains.add_ijump(chain, Jump::J, target.as_str(), vec![Match::d("$address")])?;
                    self.chains.decr_cmd_level(chain);
                    self.chains.add_commands(chain, &["done"]);
                } else {
                    let dest = if self.family == Family::Ipv4 { crate::ipaddrs::IPV4_MULTICAST } else { crate::ipaddrs::IPV6_MULTICAST };
                    if !level.is_empty() {
                        self.chains.log_irule_limit(&level, chain, "Multicast", &action, &[], &tag, false, vec![Match::d(dest)])?;
                    }
                    self.chains.add_ijump(chain, Jump::J, target.as_str(), vec![Match::d(dest)])?;
                }
                Ok(())
            }
            "Limit" => self.builtin_limit(chain),
            "DropSmurfs" => self.builtin_dropsmurfs(chain),
            "forwardUPnP" => {
                self.chains.set_optflags(chain, crate::chains::DONT_OPTIMIZE);
                self.chains.add_commands(chain, &["[ -f ${VARDIR}/.forwardUPnP ] && cat ${VARDIR}/.forwardUPnP >&3"]);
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
                    // Perl interpolates the misspelled $succesive (empty)
                    return Err(self.err(ErrorKind::InvalidValue, "Invalid successive interval () passed to AutoBL"));
                }
                if !num(&g(2), true) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid packet count ({}) passed to AutoBL", g(2))));
                }
                if !num(&g(4), true) {
                    return Err(self.err(ErrorKind::InvalidValue, format!("Invalid blacklist time ({}) passed to AutoBL", g(4))));
                }
                self.conf.validate_level(&self.caps, &g(6), None).map_err(|e| e.locate(self.location.as_ref()))?;
                Ok(())
            }
            "IfEvent" => self.builtin_ifevent(),
            "SetEvent" | "ResetEvent" => self.builtin_setevent(name == "SetEvent"),
            other => Err(self.unsupported_here(format!("the builtin action {}", other))),
        }
    }

    fn action_logging(&self) -> Result<(String, String)> {
        let level = self.act.get("loglevel").unwrap_or("").to_string();
        let tag = self.act.get("logtag").unwrap_or("").to_string();
        let level = if level == "none" || level.is_empty() { String::new() } else { self.conf.validate_level(&self.caps, &level, None).map_err(|e| e.locate(self.location.as_ref()))? };
        Ok((level, tag))
    }

    // Perl: action.Limit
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
        self.require_capability("RECENT_MATCH", "Limit rules", false)?;
        self.warn("The Limit action is deprecated in favor of per-IP rate limiting using the RATE LIMIT column");
        self.chains.add_ijump(chain, Jump::None, "", vec![Match::new("recent", format!("--name {} --set", set))])?;
        // Perl tests the raw level, which is 'none' (not '') for an unlogged action
        let rawlevel = self.act.get("loglevel").unwrap_or("").to_string();
        if !rawlevel.is_empty() {
            let name = format!("{}%", self.chains.get(chain).name);
            let x = self.chains.new_chain(Table::Filter, &name)?;
            self.chains.log_irule_limit(&level, x, "", "DROP", &[], &tag, false, vec![])?;
            self.chains.add_ijump(x, Jump::J, "DROP", vec![])?;
            self.chains.add_ijump(chain, Jump::J, crate::chains::To::Chain(x), vec![Match::new("recent", format!("--name {} --update --seconds {} --hitcount {}", set, param[2], count))])?;
        } else {
            self.chains.add_ijump(chain, Jump::J, "DROP", vec![Match::new("recent", format!("--update --name {} --seconds {} --hitcount {}", set, param[2], count))])?;
        }
        self.chains.add_ijump(chain, Jump::J, "ACCEPT", vec![])?;
        Ok(())
    }

    // Perl: action.DropSmurfs. Perl tests `$level ne '-'`, which is always true
    // (an unlogged action has level ''), so the log chain is always created.
    fn builtin_dropsmurfs(&mut self, chain: ChainId) -> Result<()> {
        let audit = self.get_action_params(1)[0].clone().unwrap_or_default();
        let (level, tag) = self.action_logging()?;
        let table = self.chains.get(chain).table;
        let seq = self.chains.next_seq(table.name()) - 1;
        let lc = self.chains.ensure_chain(table, &format!("~log{}", seq))?;
        let cname = self.chains.get(chain).name.clone();
        self.chains.log_irule_limit(&level, lc, &cname, "DROP", &[], &tag, false, vec![])?;
        if !audit.is_empty() {
            if audit != "audit" {
                return Err(self.err(ErrorKind::InvalidValue, format!("Invalid argument ({}) to DropSmurfs", audit)));
            }
            self.require_capability("AUDIT_TARGET", "Passing 'audit' to the DropSmurfs action", true)?;
            self.chains.add_ijump(lc, Jump::J, "AUDIT --type DROP", vec![])?;
        }
        self.chains.add_ijump(lc, Jump::J, "DROP", vec![])?;
        let target = crate::chains::To::Chain(lc);
        if self.caps.have("ADDRTYPE")? {
            self.chains.add_ijump(chain, Jump::J, "RETURN", vec![Match::s(if self.family == Family::Ipv4 { "0.0.0.0" } else { "::" })])?;
            self.chains.add_ijump(chain, Jump::G, crate::chains::To::Chain(lc), vec![Match::new("addrtype", "--src-type BROADCAST")])?;
        } else {
            self.chains.add_commands(chain, &[if self.family == Family::Ipv4 { "for address in $ALL_BCASTS; do" } else { "for address in $ALL_ACASTS; do" }]);
            self.chains.incr_cmd_level(chain);
            self.chains.add_ijump(chain, Jump::G, crate::chains::To::Chain(lc), vec![Match::s("$address")])?;
            self.chains.decr_cmd_level(chain);
            self.chains.add_commands(chain, &["done"]);
        }
        let mc = if self.family == Family::Ipv4 { "224.0.0.0/4" } else { crate::ipaddrs::IPV6_MULTICAST };
        self.chains.add_ijump(chain, Jump::G, target, vec![Match::s(mc)])?;
        Ok(())
    }

    fn check_event_name(&self, event: &str) -> Result<()> {
        if event.is_empty() {
            return Err(self.err(ErrorKind::Missing, "An event name is required"));
        }
        // Perl's class is [a-zA-z] (which includes [\]^_`)
        let ok = event.chars().next().is_some_and(|c| ('A'..='z').contains(&c)) && event.chars().skip(1).all(|c| c.is_alphanumeric() || c == '_' || c == '-');
        if !ok {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid event name ({})", event)));
        }
        Ok(())
    }

    // Perl: set_action_name_to_caller
    fn set_action_name_to_caller(&mut self) {
        let caller = self.act.get("caller").unwrap_or("").to_string();
        self.act.set("chain", caller.clone());
        self.chains.action_chain = caller;
    }

    fn helper_text(&mut self, target: &str, matches: &str, matches1: &str) -> Result<()> {
        let m1 = self.parse_matches(matches1)?;
        if target == "INLINE" || target.starts_with("INLINE:") {
            // Perl: set_inline_matches($matches); the -j part is taken from there
            let m = format!("{} ", matches.trim_end());
            self.perl_action_helper_inline(target, &m, m1)
        } else {
            let m = self.parse_matches(matches)?;
            self.perl_action_helper(target, m, "", m1)
        }
    }

    fn perl_action_helper_inline(&mut self, target: &str, matches: &str, m1: Vec<Match>) -> Result<()> {
        self.rules.inline_matches = matches.trim_end().to_string();
        self.rules.helper_inline = true;
        let r = self.perl_action_helper(target, Vec::new(), "", m1);
        self.rules.helper_inline = false;
        r
    }

    // Perl: action.SetEvent / action.ResetEvent
    fn builtin_setevent(&mut self, set: bool) -> Result<()> {
        let p = self.get_action_params(4);
        let g = |i: usize| p[i].clone().unwrap_or_default();
        let (event, mut action, destination, disposition) = (g(0), g(1), g(2), g(3));
        self.require_capability("RECENT_MATCH", "Use of events", true)?;
        self.require_capability("MARK_ANYWHERE", "Use of events", true)?;
        self.check_event_name(&event)?;
        if destination != "src" && destination != "dst" {
            return Err(self.err(ErrorKind::InvalidValue, format!("Invalid Src or Dest ({})", destination)));
        }
        if !disposition.is_empty() {
            self.act.set("disposition", disposition.clone());
            self.chains.action_disposition = disposition;
        }
        self.set_action_name_to_caller();
        if self.rules.targets.get(&action).copied().unwrap_or(0) & super::targets::NATRULE != 0 {
            self.helper_text(&format!("{}-", action), "", "")?;
            action = "ACCEPT".into();
        }
        let cmd = if set { "--set" } else { "--remove" };
        let dir = if destination == "dst" { "--rdest" } else { "--rsource" };
        self.helper_text(&action, "", &format!("-m recent --name {} {} {} ", event, cmd, dir))
    }

    // Perl: action.IfEvent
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
        const UPDATE: u32 = 1;
        const CHECK: u32 = 2;
        const RESET: u32 = 4;
        const REAP: u32 = 8;
        const TTL: u32 = 16;
        let mut parts = command.split(':');
        let mut cmd = match parts.next().unwrap_or("") {
            "check" => CHECK,
            "update" => UPDATE,
            "reset" => RESET,
            _ => 0,
        };
        if cmd & (CHECK | UPDATE | RESET) == 0 {
            return Err(self.err(ErrorKind::InvalidValue, "Command must be 'check', 'update' or 'reset"));
        }
        for o in parts {
            let bit = match o {
                "reap" => REAP,
                "ttl" => TTL,
                _ => return Err(self.err(ErrorKind::InvalidValue, format!("Invalid command option ({})", o))),
            };
            if cmd & bit != 0 {
                self.warn(&format!("Duplicate command ({})", o));
            } else {
                cmd |= bit;
            }
        }
        if !disposition.is_empty() {
            self.act.set("disposition", disposition.clone());
            self.chains.action_disposition = disposition;
        }
        self.set_action_name_to_caller();
        self.require_capability("RECENT_MATCH", "Use of events", true)?;
        if cmd & REAP != 0 {
            self.require_capability("REAP_OPTION", "The 'reap' option", true)?;
            if duration.is_empty() {
                return Err(self.err(ErrorKind::InvalidValue, format!("{}reap requires a time limit", cmd)));
            }
            duration.push_str("--reap ");
        }
        if cmd & TTL != 0 {
            duration.push_str("--rttl ");
        }
        if self.rules.targets.get(&action).copied().unwrap_or(0) & super::targets::NATRULE != 0 {
            self.helper_text(&format!("{}-", action), &format!("-m recent --rcheck {}--hitcount {}", duration, hitcount), "")?;
            action = "ACCEPT".into();
        }
        if cmd & RESET != 0 {
            self.require_capability("MARK_ANYWHERE", "\"reset\"", true)?;
            let mark = self.conf.globals.event_mark;
            if mark & 0xffff_ffff == 0 {
                return Err(self.err(ErrorKind::InvalidValue, "The mark layout does not permit resetting of events"));
            }
            self.helper_text("INLINE", &format!("-j MARK --and-mark {}", crate::domatch::in_hex(!mark & 0xffff_ffff)), "")?;
            let m = crate::domatch::in_hex(mark);
            let t = format!("-m recent --rcheck {}--hitcount {} --name {} {} -j MARK --or-mark {}", duration, hitcount, event, srcdst, m);
            self.helper_text("INLINE", &t, "")?;
            self.helper_text(&action, &format!("-m mark --mark {}/{} -m recent --remove --name {} {}", m, m, event, srcdst), "")
        } else if cmd & UPDATE != 0 {
            self.helper_text(&action, &format!("-m recent --update {}--hitcount {} --name {} {}", duration, hitcount, event, srcdst), "")
        } else {
            self.helper_text(&action, &format!("-m recent --rcheck {}--hitcount {} --name {} {}", duration, hitcount, event, srcdst), "")
        }
    }

    // ---- state handling for state=... actions ------------------------------------------

    /// Is the passed connection state compatible with the current section?
    /// 0: no rule; 1: rule with state match; 2: rule without.
    // Perl: Rules.pm::check_state
    pub fn check_state(&mut self, state: &str) -> Result<u32> {
        if self.rules.section == BLACKLIST_SECTION {
            let bs = self.conf.globals.blacklist_states.clone();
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
        let is_rules_chain = !self.chains.get(chainref).sections.is_empty() || self.chains.get(chainref).is_policy || self.chains.get(chainref).sourcezone.len() + self.chains.get(chainref).destzone.len() > 0;
        let passed = self.chains.get(chainref).sections.get(state).copied().unwrap_or(false);
        if state == "ESTABLISHED" {
            return Ok(if passed {
                0
            } else if self.rules.section == ESTABLISHED_SECTION {
                2
            } else {
                1
            });
        }
        let target_set = match state {
            "INVALID" => !self.conf.globals.invalid_target.is_empty(),
            "UNTRACKED" => !self.conf.globals.untracked_target.is_empty(),
            "RELATED" => !self.conf.globals.related_target.is_empty(),
            _ => false,
        };
        if matches!(state, "INVALID" | "UNTRACKED" | "RELATED") && target_set && passed {
            let ch = self.rules.statetable.get(state).map(|e| e.char).unwrap_or('_');
            return match self.chains.find(Table::Filter, &format!("{}{}", ch, name)) {
                Some(sc) => Ok(if self.chains.get(sc).optflags & crate::chains::RETURNS != 0 || self.chains.get(sc).rules.iter().any(|r| r.target == "RETURN") { 1 } else { 0 }),
                None => Ok(0),
            };
        }
        if self.rules.section & (NEW_SECTION | POLICYACTION_SECTION) != 0 {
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
        } else if is_rules_chain && !self.chains.get(chainref).sections.is_empty() {
            Ok(if state == section_name(self.rules.section) { 2 } else { 1 })
        } else {
            Ok(1)
        }
    }

    /// May be called by (inline) action bodies to generate a rule.
    // Perl: Rules.pm::perl_action_helper
    pub fn perl_action_helper(&mut self, target: &str, matches: Vec<Match>, isstatematch: &str, matches1: Vec<Match>) -> Result<()> {
        let action = self.act.action.clone();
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
        let sup = format!("{}:{}:{}", self.act.chain(), self.act.get("loglevel").unwrap_or(""), self.act.get("logtag").unwrap_or(""));
        let t = merge_levels(&sup, target).map_err(|e| e.locate(self.location.as_ref()))?;
        let result = if aref.kind == ActionKind::Inline {
            let cols = self.rules.columns.clone();
            self.process_rule(Some(chainref), matches, matches1, &t, "", cols)?
        } else if self.rules.targets.get(target).copied().unwrap_or(0) & super::targets::NATRULE != 0 {
            // Perl: merge_action_column of the invocation's columns and %nat_columns
            let mac = |body: &str, inv: &str| if !body.is_empty() && body != "-" { body.to_string() } else { inv.to_string() };
            let cols = self.rules.columns.clone();
            let nc = self.rules.nat_columns.clone();
            let mut c = Cols::dashes();
            c.dest = mac(&cols.dest, &nc.dest);
            c.proto = mac(&cols.proto, &nc.proto);
            c.ports = mac(&cols.ports, &nc.ports);
            self.process_rule(Some(chainref), matches, matches1, &t, "", c)?
        } else {
            self.process_rule(Some(chainref), matches, matches1, &t, "", Cols::dashes())?
        };
        self.rules.actionresult = self.rules.actionresult || result;
        if !isstate.is_empty() {
            self.rules.statematch.clear();
        }
        Ok(())
    }

    // ---- macros and inline actions ----------------------------------------------------

    /// Expand a macro rule from the rules file.
    // Perl: Rules.pm::process_macro
    #[allow(clippy::too_many_arguments, reason = "mirrors the Perl function's argument list")]
    pub fn process_macro(&mut self, macro_name: &str, chainref: Option<ChainId>, matches: Vec<Match>, matches1: Vec<Match>, target: &str, param: &str, c: Cols) -> Result<bool> {
        let mut generated = false;
        let mut param = param.to_string();
        let macrofile = self.rules.macros.get(macro_name).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown macro ({})", macro_name)))?;
        let save_matches = format!("{} ", self.rules.inline_matches);
        self.diag.progress(&format!("..Expanding Macro {}...", macrofile));
        let nocomment = !self.reader.comment.is_empty() || !self.caps.have("COMMENTS")?;
        self.reader.push_open(&self.config_path, &macrofile, 2, true, nocomment, 2)?;
        self.location = self.reader.location();
        // macro_comment
        if self.reader.comment.is_empty() && self.caps.have("COMMENTS")? && self.conf.flag("AUTOCOMMENT") {
            self.reader.comment = macro_name.to_string();
        }
        self.sync_comment();
        while let Some(item) = self.read_line()? {
            let Item::Line(l) = item else { continue };
            let sp = split_line(&l.text, "macro file", &RULE_COLUMNS, &SplitOpts { nopad: &[("DEFAULT", 2), ("DEFAULTS", 2)], inline: true, comments_allowed: true, have_comments: self.caps.have("COMMENTS")?, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
            self.rules.inline_matches = sp.inline_matches.clone();
            let m = sp.columns;
            let mut mtarget = m[0].clone();
            if mtarget == "-" {
                return Err(self.err(ErrorKind::Missing, "TARGET must be specified"));
            }
            if mtarget == "DEFAULT" || mtarget == "DEFAULTS" {
                if param.is_empty() {
                    param = m[1].clone();
                }
                continue;
            }
            mtarget = merge_levels(target, &mtarget).map_err(|e| e.locate(self.location.as_ref()))?;
            if mtarget == "PARAM" || mtarget.starts_with("PARAM:") {
                if param.is_empty() {
                    return Err(self.err(ErrorKind::Missing, "PARAM requires a parameter to be supplied in macro invocation"));
                }
                mtarget = substitute_param(&param, &mtarget).map_err(|e| e.locate(self.location.as_ref()))?;
            }
            let action = isolate_basic_target(&mtarget).map_err(|e| e.locate(self.location.as_ref()))?;
            use super::targets as tg;
            if self.actiontype(&action) & (tg::ACTION | tg::STANDARD | tg::NATRULE | tg::MACRO | tg::CHAIN) == 0 {
                return Err(self.err(ErrorKind::Undefined, format!("Invalid Action ({}) in macro", mtarget)));
            }
            let msource = self.macro_column(&m[1], &c.source, &c.dest, true);
            let mdest = self.macro_column(&m[2], &c.source, &c.dest, false);
            let protos = split_list(&m[3], "Protocol").map_err(|e| e.locate(self.location.as_ref()))?;
            let users = split_list(&m[8], "User/Group").map_err(|e| e.locate(self.location.as_ref()))?;
            for mp in &protos {
                for mu in &users {
                    let cols = Cols {
                        source: msource.clone(),
                        dest: mdest.clone(),
                        proto: merge_macro_column(mp, &c.proto),
                        ports: merge_macro_column(&m[4], &c.ports),
                        sports: merge_macro_column(&m[5], &c.sports),
                        origdest: merge_macro_column(&m[6], &c.origdest),
                        rate: merge_macro_column(&m[7], &c.rate),
                        user: merge_macro_column(mu, &c.user),
                        mark: merge_macro_column(&m[9], &c.mark),
                        connlimit: merge_macro_column(&m[10], &c.connlimit),
                        time: merge_macro_column(&m[11], &c.time),
                        headers: merge_macro_column(&m[12], &c.headers),
                        condition: merge_macro_column(&m[13], &c.condition),
                        helper: merge_macro_column(&m[14], &c.helper),
                        wildcard: c.wildcard,
                    };
                    let g = self.process_rule(chainref, matches.clone(), matches1.clone(), &mtarget, &param, cols)?;
                    generated |= g;
                    self.rules.inline_matches = save_matches.clone();
                }
            }
        }
        self.reader.pop_open()?;
        self.sync_comment();
        self.diag.progress(&format!("..End Macro {}", macrofile));
        Ok(generated)
    }

    /// Merge a SOURCE/DEST column of a macro/inline body with the invocation's.
    fn macro_column(&self, body: &str, source: &str, dest: &str, is_source: bool) -> String {
        let inv = if is_source { source } else { dest };
        let mut b = body.to_string();
        if b.is_empty() {
            return String::new();
        }
        if b == "-" {
            return inv.to_string();
        }
        if is_source {
            if let Some(r) = b.strip_prefix("DEST") {
                let r = r.strip_prefix(':').unwrap_or(r).to_string();
                return merge_macro_source_dest(&r, dest);
            }
            if let Some(r) = b.strip_prefix("SOURCE") {
                b = r.strip_prefix(':').unwrap_or(r).to_string();
            }
            merge_macro_source_dest(&b, inv)
        } else {
            if let Some(r) = b.strip_prefix("SOURCE") {
                let r = r.strip_prefix(':').unwrap_or(r).to_string();
                return merge_macro_source_dest(&r, source);
            }
            if b.contains("DEST") {
                b = b.replacen("DEST", "", 1);
                b = b.strip_prefix(':').unwrap_or(&b).to_string();
            }
            merge_macro_source_dest(&b, inv)
        }
    }

    /// Expand an inline action rule.
    // Perl: Rules.pm::process_inline
    #[allow(clippy::too_many_arguments)]
    pub fn process_inline(&mut self, inline: &str, chainref: ChainId, matches: Vec<Match>, matches1: Vec<Match>, loglevel: &str, param: &str, c: Cols) -> Result<bool> {
        let mut generated = false;
        let mut lv = loglevel.splitn(2, ':');
        let level = lv.next().unwrap_or("").to_string();
        let tag = lv.next().unwrap_or("").to_string();
        let caller = self.chains.get(chainref).name.clone();
        let saved = self.push_action_params(inline, chainref, param, if level.is_empty() { "none" } else { &level }, &tag, &caller)?;
        let def = self.rules.actions.get(inline).cloned().ok_or_else(|| self.err(ErrorKind::Undefined, format!("Unknown inline action ({})", inline)))?;
        let save_matches = format!("{} ", self.rules.inline_matches);
        let nolog = def.options & NOLOG_OPT != 0;
        if def.options & AUDIT_OPT != 0 {
            self.setup_audit_action(inline)?;
        }
        self.diag.progress(&format!("..Expanding inline action {}...", def.file));
        self.reader.push_open(&self.config_path, &def.file, 2, true, false, 2)?;
        self.location = self.reader.location();
        let save_comment = std::mem::take(&mut self.chains.comment);
        // the inline action's own comment state starts empty (push_comment)
        let saved_reader_comment = std::mem::take(&mut self.reader.comment);
        let _ = saved_reader_comment;
        while let Some(item) = self.read_line()? {
            let l = match item {
                Item::Line(l) => l,
                Item::Builtin(name) => {
                    // the embedded Perl of the original runs with the invoking rule's columns
                    self.rules.columns = c.clone();
                    self.builtin_action(&name, chainref)?;
                    continue;
                }
                Item::Section(_) => continue,
            };
            let sp = split_line(&l.text, "inline action file", &RULE_COLUMNS, &SplitOpts { nopad: &[("DEFAULTS", 2)], inline: true, comments_allowed: true, have_comments: self.caps.have("COMMENTS")?, ..Default::default() }).map_err(|e| e.locate(self.location.as_ref()))?;
            self.rules.inline_matches = sp.inline_matches.clone();
            let m = sp.columns;
            let mut mtarget = m[0].clone();
            if mtarget == "-" {
                return Err(self.err(ErrorKind::Missing, "TARGET must be specified"));
            }
            if mtarget == "DEFAULTS" {
                let defaults = split_list(&m[1], "defaults").map_err(|e| e.locate(self.location.as_ref()))?;
                self.default_action_params(inline, &defaults)?;
                if !def.state.is_empty() {
                    let a = self.get_action_params(1)[0].clone().unwrap_or_default();
                    let check = self.check_state(&def.state)?;
                    if check != 0 {
                        let mm = if check == 1 { self.state_imatch(&def.state) } else { Vec::new() };
                        // columns of the invoking rule are the ones in effect
                        self.rules.columns = c.clone();
                        self.perl_action_helper(&a, mm, &def.state, Vec::new())?;
                    }
                }
                continue;
            }
            if !nolog {
                let sup = format!("{}:{}:{}", self.act.chain(), self.act.get("loglevel").unwrap_or(""), self.act.get("logtag").unwrap_or(""));
                mtarget = merge_levels(&sup, &mtarget).map_err(|e| e.locate(self.location.as_ref()))?;
            }
            let action = isolate_basic_target(&mtarget).map_err(|e| e.locate(self.location.as_ref()))?;
            use super::targets as tg;
            if self.actiontype(&action) & (tg::ACTION | tg::STANDARD | tg::NATRULE | tg::MACRO | tg::CHAIN | tg::INLINE | tg::INLINERULE) == 0 {
                return Err(self.err(ErrorKind::Undefined, format!("Invalid Action ({}) in inline action", mtarget)));
            }
            let msource = self.macro_column(&m[1], &c.source, &c.dest, true);
            let mdest = self.macro_column(&m[2], &c.source, &c.dest, false);
            let protos = split_list(&m[3], "Protocol").map_err(|e| e.locate(self.location.as_ref()))?;
            let users = split_list(&m[8], "User/Group").map_err(|e| e.locate(self.location.as_ref()))?;
            for mp in &protos {
                for mu in &users {
                    let cols = Cols {
                        source: msource.clone(),
                        dest: mdest.clone(),
                        proto: merge_macro_column(mp, &c.proto),
                        ports: merge_macro_column(&m[4], &c.ports),
                        sports: merge_macro_column(&m[5], &c.sports),
                        origdest: merge_macro_column(&m[6], &c.origdest),
                        rate: merge_macro_column(&m[7], &c.rate),
                        user: merge_macro_column(mu, &c.user),
                        mark: merge_macro_column(&m[9], &c.mark),
                        connlimit: merge_macro_column(&m[10], &c.connlimit),
                        time: merge_macro_column(&m[11], &c.time),
                        headers: merge_macro_column(&m[12], &c.headers),
                        condition: merge_macro_column(&m[13], &c.condition),
                        helper: merge_macro_column(&m[14], &c.helper),
                        wildcard: c.wildcard,
                    };
                    let g = self.process_rule(Some(chainref), matches.clone(), matches1.clone(), &mtarget, param, cols)?;
                    generated |= g;
                    self.rules.inline_matches = save_matches.clone();
                }
            }
        }
        self.chains.comment = save_comment;
        self.reader.pop_open()?;
        self.sync_comment();
        self.diag.progress(&format!("..End inline action {}", def.file));
        self.pop_action_params(saved);
        Ok(generated)
    }
}

// Perl: Config.pm::reserved_name
pub fn reserved_name(name: &str) -> bool {
    matches!(name, "none" | "all" | "any" | "SOURCE" | "DEST" | "NONE" | "ALL") || name.starts_with("PARAM")
}

#[allow(dead_code)]
fn _unused(_: Vec<String>) -> Result<Vec<String>> {
    split_list3("", "x")
}
